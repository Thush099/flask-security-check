"""Pure security checks over a Flask config mapping (no Flask import needed)."""
from __future__ import annotations

WEAK_SECRET_KEYS = {
    "dev", "secret", "changeme", "change-me", "change me", "password",
    "flask", "key", "test", "default", "please-change", "",
}


def check_config(config: dict) -> list:
    """Return a list of findings: {severity, key, message}."""
    findings = []

    def add(severity: str, key: str, message: str) -> None:
        findings.append({"severity": severity, "key": key, "message": message})

    secret = config.get("SECRET_KEY")
    if not secret:
        add("high", "SECRET_KEY", "SECRET_KEY is not set — sessions and signing are insecure.")
    elif isinstance(secret, str) and secret.strip().lower() in WEAK_SECRET_KEYS:
        add("high", "SECRET_KEY", "SECRET_KEY is a weak/default value — use a long random string.")
    elif isinstance(secret, str) and len(secret) < 16:
        add("medium", "SECRET_KEY", "SECRET_KEY is short — use at least 32 random characters.")

    if config.get("DEBUG"):
        add("high", "DEBUG", "DEBUG=True exposes the interactive debugger — disable in production.")
    if config.get("TESTING"):
        add("medium", "TESTING", "TESTING=True disables error handling — disable in production.")

    if config.get("SESSION_COOKIE_SECURE", False) is False:
        add("medium", "SESSION_COOKIE_SECURE",
            "SESSION_COOKIE_SECURE is not enabled — session cookies can travel over plain HTTP.")
    if config.get("SESSION_COOKIE_HTTPONLY", False) is False:
        add("medium", "SESSION_COOKIE_HTTPONLY",
            "SESSION_COOKIE_HTTPONLY is not enabled — JavaScript can read the session cookie.")
    samesite = config.get("SESSION_COOKIE_SAMESITE")
    if samesite is None:
        add("low", "SESSION_COOKIE_SAMESITE",
            "SESSION_COOKIE_SAMESITE is not set — use 'Lax' or 'Strict' to reduce CSRF risk.")
    elif str(samesite).lower() == "none":
        add("medium", "SESSION_COOKIE_SAMESITE",
            "SESSION_COOKIE_SAMESITE='None' allows cross-site cookies — use 'Lax'/'Strict' unless required.")

    return findings


def summarize(findings: list) -> dict:
    counts = {"high": 0, "medium": 0, "low": 0}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    return counts
