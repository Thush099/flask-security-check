"""Tests for pure security checks."""
from flask_security_check.checks import check_config, summarize


def test_good_config_no_findings():
    config = {
        "SECRET_KEY": "super-long-random-secret-string-1234567890",
        "DEBUG": False,
        "TESTING": False,
        "SESSION_COOKIE_SECURE": True,
        "SESSION_COOKIE_HTTPONLY": True,
        "SESSION_COOKIE_SAMESITE": "Lax",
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
