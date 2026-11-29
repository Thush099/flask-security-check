"""Tests for AST config extraction."""
from flask_security_check.loader import extract_config


def test_module_level_config():
    src = (
        "import os\n"
        "DEBUG = True\n"
        "SECRET_KEY = 'my-secret-key'\n"
        "SESSION_COOKIE_SECURE = True\n"
        "not_a_config = 'lowercase_ignored'\n"
    )
    cfg = extract_config(src)
    assert cfg["DEBUG"] is True
    assert cfg["SECRET_KEY"] == "my-secret-key"
    assert cfg["SESSION_COOKIE_SECURE"] is True
    assert "not_a_config" not in cfg


def test_class_config():
    src = (
        "class Config:\n"
        "    DEBUG = False\n"
        "    SECRET_KEY = 'abc'\n"
    )
    cfg = extract_config(src)
    assert cfg["DEBUG"] is False
    assert cfg["SECRET_KEY"] == "abc"


def test_non_literal_skipped():
    src = "DEBUG = True\nSECRET_KEY = os.environ.get('KEY')\n"
    cfg = extract_config(src)
    assert cfg["DEBUG"] is True
    assert "SECRET_KEY" not in cfg
