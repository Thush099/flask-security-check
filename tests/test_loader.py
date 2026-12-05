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


def test_function_and_method_locals_are_ignored():
    src = (
        "DEBUG = False\n"
        "def configure():\n"
        "    DEBUG = True\n"
        "class Config:\n"
        "    SECRET_KEY = 'safe-secret-key-1234567890'\n"
        "    def load(self):\n"
        "        SECRET_KEY = 'weak'\n"
    )
    assert extract_config(src) == {
        "DEBUG": False,
        "SECRET_KEY": "safe-secret-key-1234567890",
    }


def test_non_literal_recorded_as_unresolved():
    from flask_security_check.loader import UNRESOLVED

    src = "DEBUG = True\nSECRET_KEY = os.environ.get('KEY')\n"
    cfg = extract_config(src)
    assert cfg["DEBUG"] is True
    assert cfg["SECRET_KEY"] is UNRESOLVED


def test_env_value_is_recorded_as_unresolved_not_dropped():
    from flask_security_check.loader import UNRESOLVED

    cfg = extract_config('import os\nSECRET_KEY = os.environ["SECRET_KEY"]\n')
    # Present but not statically known: checks must not call it missing.
    assert cfg['SECRET_KEY'] is UNRESOLVED


def test_arithmetic_constant_is_folded():
    cfg = extract_config('MAX_CONTENT_LENGTH = 16 * 1024 * 1024\n')
    assert cfg['MAX_CONTENT_LENGTH'] == 16 * 1024 * 1024


def test_call_result_is_unresolved():
    from flask_security_check.loader import UNRESOLVED

    cfg = extract_config('from datetime import timedelta\nPERMANENT_SESSION_LIFETIME = timedelta(days=7)\n')
    assert cfg['PERMANENT_SESSION_LIFETIME'] is UNRESOLVED
