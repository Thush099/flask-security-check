"""Tests for pure security checks."""

from datetime import timedelta

from flask_security_check.checks import check_config, summarize


def test_good_config_no_findings():
    config = {
        "SECRET_KEY": "super-long-random-secret-string-1234567890",
        "DEBUG": False,
        "TESTING": False,
        "SESSION_COOKIE_SECURE": True,
        "SESSION_COOKIE_HTTPONLY": True,
        "SESSION_COOKIE_SAMESITE": "Lax",
        "MAX_CONTENT_LENGTH": 16 * 1024 * 1024,
        "PERMANENT_SESSION_LIFETIME": timedelta(days=7),
        "PREFERRED_URL_SCHEME": "https",
    }
    assert check_config(config) == []


def test_debug_true_flagged():
    config = {
        "SECRET_KEY": "x" * 40,
        "DEBUG": True,
        "SESSION_COOKIE_SECURE": True,
        "SESSION_COOKIE_HTTPONLY": True,
        "SESSION_COOKIE_SAMESITE": "Lax",
    }
    findings = check_config(config)
    assert any(f["key"] == "DEBUG" and f["severity"] == "high" for f in findings)


def test_weak_secret_key_flagged():
    config = {
        "SECRET_KEY": "changeme",
        "DEBUG": False,
        "TESTING": False,
        "SESSION_COOKIE_SECURE": True,
        "SESSION_COOKIE_HTTPONLY": True,
        "SESSION_COOKIE_SAMESITE": "Lax",
    }
    findings = check_config(config)
    assert any(f["key"] == "SECRET_KEY" and f["severity"] == "high" for f in findings)


def test_missing_secret_key_high():
    config = {
        "DEBUG": False,
        "SESSION_COOKIE_SECURE": True,
        "SESSION_COOKIE_HTTPONLY": True,
        "SESSION_COOKIE_SAMESITE": "Lax",
    }
    findings = check_config(config)
    assert any(f["key"] == "SECRET_KEY" and f["severity"] == "high" for f in findings)


def test_missing_secure_cookie_flagged_but_httponly_default_is_safe():
    config = {"SECRET_KEY": "x" * 40, "DEBUG": False, "TESTING": False}
    findings = check_config(config)
    keys = {f["key"] for f in findings}
    assert "SESSION_COOKIE_SECURE" in keys
    assert "SESSION_COOKIE_HTTPONLY" not in keys


def test_explicit_falsy_cookie_flags_are_flagged():
    for value in (False, None, 0, ""):
        config = {
            "SECRET_KEY": "x" * 40,
            "DEBUG": False,
            "TESTING": False,
            "SESSION_COOKIE_SECURE": value,
            "SESSION_COOKIE_HTTPONLY": value,
            "SESSION_COOKIE_SAMESITE": "Lax",
            "MAX_CONTENT_LENGTH": 16 * 1024 * 1024,
            "PREFERRED_URL_SCHEME": "https",
        }
        keys = {f["key"] for f in check_config(config)}
        assert "SESSION_COOKIE_SECURE" in keys
        assert "SESSION_COOKIE_HTTPONLY" in keys


def test_weak_bytes_secret_key_flagged():
    findings = check_config({"SECRET_KEY": b"dev"})
    assert any(f["key"] == "SECRET_KEY" and f["severity"] == "high" for f in findings)


def test_non_string_secret_key_flagged():
    findings = check_config({"SECRET_KEY": 12345678901234567890})
    assert any(
        f["key"] == "SECRET_KEY" and f["severity"] == "high" and "type int" in f["message"]
        for f in findings
    )


def test_uppercase_http_scheme_flagged():
    config = {"SECRET_KEY": "x" * 40, "PREFERRED_URL_SCHEME": "HTTP"}
    findings = check_config(config)
    assert any(f["key"] == "PREFERRED_URL_SCHEME" and f["severity"] == "medium" for f in findings)


def test_summarize_counts():
    config = {"DEBUG": True, "SECRET_KEY": "short"}
    counts = summarize(check_config(config))
    assert counts["high"] >= 1


class TestNewChecks:
    def test_overly_broad_cookie_domain(self):
        config = {
            "SECRET_KEY": "x" * 40,
            "DEBUG": False,
            "TESTING": False,
            "SESSION_COOKIE_SECURE": True,
            "SESSION_COOKIE_HTTPONLY": True,
            "SESSION_COOKIE_SAMESITE": "Lax",
            "SESSION_COOKIE_DOMAIN": ".example.com",
        }
        findings = check_config(config)
        assert any(
            f["key"] == "SESSION_COOKIE_DOMAIN" and f["severity"] == "medium" for f in findings
        )

    def test_cookie_domain_without_leading_dot_still_covers_subdomains(self):
        config = {
            "SECRET_KEY": "x" * 40,
            "DEBUG": False,
            "TESTING": False,
            "SESSION_COOKIE_SECURE": True,
            "SESSION_COOKIE_HTTPONLY": True,
            "SESSION_COOKIE_SAMESITE": "Lax",
            "SESSION_COOKIE_DOMAIN": "example.com",
        }
        findings = check_config(config)
        assert any(
            f["key"] == "SESSION_COOKIE_DOMAIN" and f["severity"] == "medium" for f in findings
        )

    def test_missing_max_content_length(self):
        config = {
            "SECRET_KEY": "x" * 40,
            "DEBUG": False,
            "TESTING": False,
            "SESSION_COOKIE_SECURE": True,
            "SESSION_COOKIE_HTTPONLY": True,
            "SESSION_COOKIE_SAMESITE": "Lax",
        }
        findings = check_config(config)
        assert any(f["key"] == "MAX_CONTENT_LENGTH" for f in findings)

    def test_max_content_length_set_ok(self):
        config = {
            "SECRET_KEY": "x" * 40,
            "DEBUG": False,
            "TESTING": False,
            "SESSION_COOKIE_SECURE": True,
            "SESSION_COOKIE_HTTPONLY": True,
            "SESSION_COOKIE_SAMESITE": "Lax",
            "MAX_CONTENT_LENGTH": 16 * 1024 * 1024,
        }
        findings = check_config(config)
        assert not any(f["key"] == "MAX_CONTENT_LENGTH" for f in findings)

    def test_missing_permanent_lifetime_uses_flask_default(self):
        config = {
            "SECRET_KEY": "x" * 40,
            "DEBUG": False,
            "TESTING": False,
            "SESSION_COOKIE_SECURE": True,
            "SESSION_COOKIE_HTTPONLY": True,
            "SESSION_COOKIE_SAMESITE": "Lax",
            "MAX_CONTENT_LENGTH": 1024,
            "PREFERRED_URL_SCHEME": "https",
        }
        findings = [f for f in check_config(config) if f["key"] == "PERMANENT_SESSION_LIFETIME"]
        assert len(findings) == 1
        assert findings[0]["severity"] == "medium"
        assert "defaults to 31 days" in findings[0]["message"]

    def test_long_session_lifetime_warns(self):
        config = {
            "SECRET_KEY": "x" * 40,
            "DEBUG": False,
            "TESTING": False,
            "SESSION_COOKIE_SECURE": True,
            "SESSION_COOKIE_HTTPONLY": True,
            "SESSION_COOKIE_SAMESITE": "Lax",
            "MAX_CONTENT_LENGTH": 1024,
            "PERMANENT_SESSION_LIFETIME": timedelta(days=90),
        }
        findings = check_config(config)
        assert any(f["key"] == "PERMANENT_SESSION_LIFETIME" for f in findings)

    def test_lifetime_just_over_30_days_warns(self):
        config = {
            "SECRET_KEY": "x" * 40,
            "DEBUG": False,
            "TESTING": False,
            "SESSION_COOKIE_SECURE": True,
            "SESSION_COOKIE_HTTPONLY": True,
            "SESSION_COOKIE_SAMESITE": "Lax",
            "MAX_CONTENT_LENGTH": 1024,
            "PREFERRED_URL_SCHEME": "https",
            "PERMANENT_SESSION_LIFETIME": timedelta(days=30, seconds=1),
        }
        findings = check_config(config)
        assert any(f["key"] == "PERMANENT_SESSION_LIFETIME" for f in findings)

    def test_exactly_30_day_lifetime_ok(self):
        config = {
            "SECRET_KEY": "x" * 40,
            "DEBUG": False,
            "TESTING": False,
            "SESSION_COOKIE_SECURE": True,
            "SESSION_COOKIE_HTTPONLY": True,
            "SESSION_COOKIE_SAMESITE": "Lax",
            "MAX_CONTENT_LENGTH": 1024,
            "PREFERRED_URL_SCHEME": "https",
            "PERMANENT_SESSION_LIFETIME": timedelta(days=30),
        }
        assert check_config(config) == []

    def test_short_session_lifetime_ok(self):
        config = {
            "SECRET_KEY": "x" * 40,
            "DEBUG": False,
            "TESTING": False,
            "SESSION_COOKIE_SECURE": True,
            "SESSION_COOKIE_HTTPONLY": True,
            "SESSION_COOKIE_SAMESITE": "Lax",
            "MAX_CONTENT_LENGTH": 1024,
            "PERMANENT_SESSION_LIFETIME": timedelta(days=7),
        }
        findings = check_config(config)
        assert not any(f["key"] == "PERMANENT_SESSION_LIFETIME" for f in findings)

    def test_missing_preferred_scheme_warns(self):
        config = {
            "SECRET_KEY": "x" * 40,
            "DEBUG": False,
            "TESTING": False,
            "SESSION_COOKIE_SECURE": True,
            "SESSION_COOKIE_HTTPONLY": True,
            "SESSION_COOKIE_SAMESITE": "Lax",
            "MAX_CONTENT_LENGTH": 1024,
        }
        findings = check_config(config)
        assert any(
            f["key"] == "PREFERRED_URL_SCHEME" and f["severity"] == "medium" for f in findings
        )

    def test_http_preferred_scheme_warns(self):
        config = {
            "SECRET_KEY": "x" * 40,
            "DEBUG": False,
            "TESTING": False,
            "SESSION_COOKIE_SECURE": True,
            "SESSION_COOKIE_HTTPONLY": True,
            "SESSION_COOKIE_SAMESITE": "Lax",
            "MAX_CONTENT_LENGTH": 1024,
            "PREFERRED_URL_SCHEME": "http",
        }
        findings = check_config(config)
        assert any(f["key"] == "PREFERRED_URL_SCHEME" for f in findings)

    def test_https_preferred_scheme_ok(self):
        config = {
            "SECRET_KEY": "x" * 40,
            "DEBUG": False,
            "TESTING": False,
            "SESSION_COOKIE_SECURE": True,
            "SESSION_COOKIE_HTTPONLY": True,
            "SESSION_COOKIE_SAMESITE": "Lax",
            "MAX_CONTENT_LENGTH": 1024,
            "PREFERRED_URL_SCHEME": "https",
        }
        findings = check_config(config)
        assert not any(f["key"] == "PREFERRED_URL_SCHEME" for f in findings)


def test_env_secret_key_is_not_reported_missing():
    from flask_security_check.loader import UNRESOLVED

    config = {
        "SECRET_KEY": UNRESOLVED,
        "SESSION_COOKIE_SECURE": True,
        "SESSION_COOKIE_HTTPONLY": True,
        "SESSION_COOKIE_SAMESITE": "Lax",
        "MAX_CONTENT_LENGTH": UNRESOLVED,
        "PERMANENT_SESSION_LIFETIME": UNRESOLVED,
        "PREFERRED_URL_SCHEME": "https",
    }
    assert check_config(config) == []


def test_hardened_real_world_config_is_clean():
    from flask_security_check.loader import extract_config

    src = (
        "import os\n"
        "from datetime import timedelta\n"
        "class Config:\n"
        '    SECRET_KEY = os.environ["SECRET_KEY"]\n'
        "    DEBUG = False\n"
        "    TESTING = False\n"
        '    PREFERRED_URL_SCHEME = "https"\n'
        "    SESSION_COOKIE_SECURE = True\n"
        "    SESSION_COOKIE_HTTPONLY = True\n"
        '    SESSION_COOKIE_SAMESITE = "Lax"\n'
        "    PERMANENT_SESSION_LIFETIME = timedelta(days=7)\n"
        "    MAX_CONTENT_LENGTH = 16 * 1024 * 1024\n"
    )
    assert check_config(extract_config(src)) == []
