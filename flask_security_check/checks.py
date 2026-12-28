"""Pure security checks over a Flask config mapping (no Flask import needed)."""

from __future__ import annotations

from .loader import UNRESOLVED

WEAK_SECRET_KEYS = {
    "dev",
    "secret",
    "changeme",
    "change-me",
    "change me",
    "password",
    "flask",
    "key",
    "test",
    "default",
    "please-change",
    "",
}

MAX_SAFE_SESSION_LIFETIME_DAYS = 30
# Flask's default PERMANENT_SESSION_LIFETIME is timedelta(days=31), so an
# omitted setting is already above the safe threshold.
FLASK_DEFAULT_SESSION_LIFETIME_DAYS = 31


def check_config(config: dict) -> list:
    """Return a list of findings: {severity, key, message}."""
    findings = []

    def add(severity: str, key: str, message: str) -> None:
        findings.append({"severity": severity, "key": key, "message": message})

    secret = config.get("SECRET_KEY")
    if secret is UNRESOLVED:
        pass  # set from the environment/at runtime — nothing to judge statically
    elif not secret:
        add("high", "SECRET_KEY", "SECRET_KEY is not set — sessions and signing are insecure.")
    elif isinstance(secret, bytes):
        text = secret.decode("utf-8", "replace").strip().lower()
        if text in WEAK_SECRET_KEYS:
            add(
                "high",
                "SECRET_KEY",
                "SECRET_KEY is a weak/default value — use a long random string.",
            )
        elif len(secret) < 16:
            add("medium", "SECRET_KEY", "SECRET_KEY is short — use at least 32 random characters.")
    elif not isinstance(secret, str):
        add(
            "high",
            "SECRET_KEY",
            f"SECRET_KEY has type {type(secret).__name__}; Flask needs a string or bytes to sign sessions.",
        )
    elif secret.strip().lower() in WEAK_SECRET_KEYS:
        add("high", "SECRET_KEY", "SECRET_KEY is a weak/default value — use a long random string.")
    elif len(secret) < 16:
        add("medium", "SECRET_KEY", "SECRET_KEY is short — use at least 32 random characters.")

    debug = config.get("DEBUG")
    if debug is not UNRESOLVED and debug:
        add("high", "DEBUG", "DEBUG=True exposes the interactive debugger — disable in production.")
    testing = config.get("TESTING")
    if testing is not UNRESOLVED and testing:
        add("medium", "TESTING", "TESTING=True disables error handling — disable in production.")

    secure = config.get("SESSION_COOKIE_SECURE", False)
    if secure is not UNRESOLVED and not secure:
        add(
            "medium",
            "SESSION_COOKIE_SECURE",
            "SESSION_COOKIE_SECURE is not enabled — session cookies can travel over plain HTTP.",
        )
    # Flask enables SESSION_COOKIE_HTTPONLY by default; only an explicit
    # disabling value is a finding.
    httponly = config.get("SESSION_COOKIE_HTTPONLY", True)
    if httponly is not UNRESOLVED and not httponly:
        add(
            "medium",
            "SESSION_COOKIE_HTTPONLY",
            "SESSION_COOKIE_HTTPONLY is not enabled — JavaScript can read the session cookie.",
        )
    samesite = config.get("SESSION_COOKIE_SAMESITE")
    if samesite is UNRESOLVED:
        pass
    elif samesite is None:
        add(
            "low",
            "SESSION_COOKIE_SAMESITE",
            "SESSION_COOKIE_SAMESITE is not set — use 'Lax' or 'Strict' to reduce CSRF risk.",
        )
    elif str(samesite).lower() == "none":
        add(
            "medium",
            "SESSION_COOKIE_SAMESITE",
            "SESSION_COOKIE_SAMESITE='None' allows cross-site cookies — use 'Lax'/'Strict' unless required.",
        )

    # SESSION_COOKIE_DOMAIN — browsers send these cookies to subdomains too.
    cookie_domain = config.get("SESSION_COOKIE_DOMAIN")
    if isinstance(cookie_domain, str) and cookie_domain:
        add(
            "medium",
            "SESSION_COOKIE_DOMAIN",
            f"SESSION_COOKIE_DOMAIN='{cookie_domain}' sends cookies to subdomains too. Leave it unset for host-only cookies.",
        )

    # MAX_CONTENT_LENGTH — DoS protection
    max_length = config.get("MAX_CONTENT_LENGTH")
    if max_length is not UNRESOLVED and max_length is None:
        add(
            "medium",
            "MAX_CONTENT_LENGTH",
            "MAX_CONTENT_LENGTH is not set — large payloads can exhaust memory (DoS risk). Set a byte limit.",
        )

    # PERMANENT_SESSION_LIFETIME — overly long sessions. Flask defaults this
    # to 31 days, so omitting it is already above the safe threshold.
    lifetime = config.get("PERMANENT_SESSION_LIFETIME")
    if lifetime is UNRESOLVED:
        pass
    elif "PERMANENT_SESSION_LIFETIME" not in config:
        add(
            "medium",
            "PERMANENT_SESSION_LIFETIME",
            f"PERMANENT_SESSION_LIFETIME is not set — Flask defaults to "
            f"{FLASK_DEFAULT_SESSION_LIFETIME_DAYS} days, above the "
            f"{MAX_SAFE_SESSION_LIFETIME_DAYS}-day limit. Use a shorter lifetime.",
        )
    elif lifetime is not None:
        from datetime import timedelta

        if isinstance(lifetime, timedelta):
            days = lifetime.total_seconds() / 86400
        elif isinstance(lifetime, (int, float)):
            days = lifetime / 86400  # seconds to days
        else:
            days = None
        if days is not None and days > MAX_SAFE_SESSION_LIFETIME_DAYS:
            add(
                "medium",
                "PERMANENT_SESSION_LIFETIME",
                f"PERMANENT_SESSION_LIFETIME exceeds {MAX_SAFE_SESSION_LIFETIME_DAYS} days — "
                "sessions live too long. Use a shorter lifetime.",
            )

    # PREFERRED_URL_SCHEME — HTTP in production. Flask defaults it to "http",
    # so an omitted setting is just as unsafe as an explicit one.
    scheme = config.get("PREFERRED_URL_SCHEME")
    if scheme is UNRESOLVED:
        pass
    elif "PREFERRED_URL_SCHEME" not in config:
        add(
            "medium",
            "PREFERRED_URL_SCHEME",
            "PREFERRED_URL_SCHEME is not set — Flask defaults to 'http'; set 'https' in production.",
        )
    elif isinstance(scheme, str) and scheme.strip().lower() == "http":
        add(
            "medium",
            "PREFERRED_URL_SCHEME",
            "PREFERRED_URL_SCHEME='http' — use 'https' in production to protect data in transit.",
        )

    return findings


def summarize(findings: list) -> dict:
    counts = {"high": 0, "medium": 0, "low": 0}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    return counts
