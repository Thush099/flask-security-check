"""Tests for pure security checks."""
from flask_security_check.checks import check_config, summarize


def test_good_config_no_findings():
    config = {
        "SECRET_KEY": "super-long-random-secret-string-1234567890",
        "DEBUG": False,
        "TESTING": False,
        "SESSION_COOKIE_SECURE": True,
        "SESSION_COOKIE_HTTPONLY": True,
        "SESSION_COOKIE_SAMESITE": "Lax", "MAX_CONTENT_LENGTH": 16 * 1024 * 1024,
    }
    assert check_config(config) == []


def test_debug_true_flagged():
    config = {"SECRET_KEY": "x" * 40, "DEBUG": True, "SESSION_COOKIE_SECURE": True,
              "SESSION_COOKIE_HTTPONLY": True, "SESSION_COOKIE_SAMESITE": "Lax"}
    findings = check_config(config)
    assert any(f["key"] == "DEBUG" and f["severity"] == "high" for f in findings)


def test_weak_secret_key_flagged():
    config = {"SECRET_KEY": "changeme", "DEBUG": False, "TESTING": False,
              "SESSION_COOKIE_SECURE": True, "SESSION_COOKIE_HTTPONLY": True,
              "SESSION_COOKIE_SAMESITE": "Lax"}
    findings = check_config(config)
    assert any(f["key"] == "SECRET_KEY" and f["severity"] == "high" for f in findings)


def test_missing_secret_key_high():
    config = {"DEBUG": False, "SESSION_COOKIE_SECURE": True,
              "SESSION_COOKIE_HTTPONLY": True, "SESSION_COOKIE_SAMESITE": "Lax"}
    findings = check_config(config)
    assert any(f["key"] == "SECRET_KEY" and f["severity"] == "high" for f in findings)


def test_insecure_cookies_flagged():
    config = {"SECRET_KEY": "x" * 40, "DEBUG": False, "TESTING": False}
    findings = check_config(config)
    keys = {f["key"] for f in findings}
    assert "SESSION_COOKIE_SECURE" in keys
    assert "SESSION_COOKIE_HTTPONLY" in keys


def test_summarize_counts():
    config = {"DEBUG": True, "SECRET_KEY": "short"}
    counts = summarize(check_config(config))
    assert counts["high"] >= 1


class TestNewChecks:
    def test_overly_broad_cookie_domain(self):
        config = {"SECRET_KEY": "x" * 40, "DEBUG": False, "TESTING": False,
                  "SESSION_COOKIE_SECURE": True, "SESSION_COOKIE_HTTPONLY": True,
                  "SESSION_COOKIE_SAMESITE": "Lax", "SESSION_COOKIE_DOMAIN": ".example.com"}
        findings = check_config(config)
        assert any(f["key"] == "SESSION_COOKIE_DOMAIN" and f["severity"] == "medium" for f in findings)

    def test_exact_cookie_domain_ok(self):
        config = {"SECRET_KEY": "x" * 40, "DEBUG": False, "TESTING": False,
                  "SESSION_COOKIE_SECURE": True, "SESSION_COOKIE_HTTPONLY": True,
                  "SESSION_COOKIE_SAMESITE": "Lax", "SESSION_COOKIE_DOMAIN": "example.com"}
        findings = check_config(config)
        assert not any(f["key"] == "SESSION_COOKIE_DOMAIN" for f in findings)

    def test_missing_max_content_length(self):
        config = {"SECRET_KEY": "x" * 40, "DEBUG": False, "TESTING": False,
                  "SESSION_COOKIE_SECURE": True, "SESSION_COOKIE_HTTPONLY": True,
                  "SESSION_COOKIE_SAMESITE": "Lax"}
        findings = check_config(config)
        assert any(f["key"] == "MAX_CONTENT_LENGTH" for f in findings)

    def test_max_content_length_set_ok(self):
        config = {"SECRET_KEY": "x" * 40, "DEBUG": False, "TESTING": False,
                  "SESSION_COOKIE_SECURE": True, "SESSION_COOKIE_HTTPONLY": True,
                  "SESSION_COOKIE_SAMESITE": "Lax", "MAX_CONTENT_LENGTH": 16 * 1024 * 1024}
        findings = check_config(config)
        assert not any(f["key"] == "MAX_CONTENT_LENGTH" for f in findings)

    def test_long_session_lifetime_warns(self):
        from datetime import timedelta
        config = {"SECRET_KEY": "x" * 40, "DEBUG": False, "TESTING": False,
                  "SESSION_COOKIE_SECURE": True, "SESSION_COOKIE_HTTPONLY": True,
                  "SESSION_COOKIE_SAMESITE": "Lax", "MAX_CONTENT_LENGTH": 1024,
                  "PERMANENT_SESSION_LIFETIME": timedelta(days=90)}
        findings = check_config(config)
        assert any(f["key"] == "PERMANENT_SESSION_LIFETIME" for f in findings)

    def test_short_session_lifetime_ok(self):
        from datetime import timedelta
        config = {"SECRET_KEY": "x" * 40, "DEBUG": False, "TESTING": False,
                  "SESSION_COOKIE_SECURE": True, "SESSION_COOKIE_HTTPONLY": True,
                  "SESSION_COOKIE_SAMESITE": "Lax", "MAX_CONTENT_LENGTH": 1024,
                  "PERMANENT_SESSION_LIFETIME": timedelta(days=7)}
        findings = check_config(config)
        assert not any(f["key"] == "PERMANENT_SESSION_LIFETIME" for f in findings)

    def test_http_preferred_scheme_warns(self):
        config = {"SECRET_KEY": "x" * 40, "DEBUG": False, "TESTING": False,
                  "SESSION_COOKIE_SECURE": True, "SESSION_COOKIE_HTTPONLY": True,
                  "SESSION_COOKIE_SAMESITE": "Lax", "MAX_CONTENT_LENGTH": 1024,
                  "PREFERRED_URL_SCHEME": "http"}
        findings = check_config(config)
        assert any(f["key"] == "PREFERRED_URL_SCHEME" for f in findings)

    def test_https_preferred_scheme_ok(self):
        config = {"SECRET_KEY": "x" * 40, "DEBUG": False, "TESTING": False,
                  "SESSION_COOKIE_SECURE": True, "SESSION_COOKIE_HTTPONLY": True,
                  "SESSION_COOKIE_SAMESITE": "Lax", "MAX_CONTENT_LENGTH": 1024,
                  "PREFERRED_URL_SCHEME": "https"}
        findings = check_config(config)
        assert not any(f["key"] == "PREFERRED_URL_SCHEME" for f in findings)
