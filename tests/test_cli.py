import json

from flask_security_check.cli import main


def test_findings_exit_nonzero_for_ci(capsys):
    rc = main(["--config", 'DEBUG=True,SECRET_KEY="password"'])
    out = capsys.readouterr().out
    assert rc == 1
    assert "HIGH" in out


def test_quoted_comma_in_config_value_is_preserved(capsys):
    rc = main([
        "--config",
        'DEBUG=False,TESTING=False,SECRET_KEY="abc,defghijklmnop",'
        "SESSION_COOKIE_SECURE=True,SESSION_COOKIE_HTTPONLY=True,"
        'SESSION_COOKIE_SAMESITE="Lax",MAX_CONTENT_LENGTH=16777216,'
        "PERMANENT_SESSION_LIFETIME=604800,PREFERRED_URL_SCHEME='https'",
    ])
    captured = capsys.readouterr()
    assert rc == 0
    assert "No security issues" in captured.out
    assert not captured.err


def test_apostrophe_in_bare_value_does_not_hide_later_config(capsys):
    rc = main(["--config", "NOTE=it's-fine,DEBUG=True"])
    captured = capsys.readouterr()
    assert rc == 1
    assert "[HIGH] DEBUG" in captured.out


def test_unterminated_inline_config_is_rejected(capsys):
    assert main(["--config", 'NOTE="unfinished,DEBUG=True']) == 1
    captured = capsys.readouterr()
    assert "Error parsing --config" in captured.err
    assert "No security issues" not in captured.out


def test_unclosed_inline_container_is_rejected(capsys):
    assert main(["--config", "NOTE=[1,2,DEBUG=True"]) == 1
    captured = capsys.readouterr()
    assert "Error parsing --config" in captured.err
    assert "No security issues" not in captured.out


def test_invalid_quoted_value_is_rejected_instead_of_hiding_later_keys(capsys):
    assert main(["--config", 'DEBUG=False,SESSION_COOKIE_SAMESITE="Lax" DEBUG=True']) == 1
    captured = capsys.readouterr()
    assert "Error parsing --config" in captured.err


def test_invalid_quoted_value_with_cross_pair_quotes_is_rejected(capsys):
    assert main(["--config", 'NOTE="abc,DEBUG=True,OTHER="x"']) == 1
    captured = capsys.readouterr()
    assert "Error parsing --config" in captured.err


def test_invalid_container_value_is_rejected_instead_of_hiding_later_keys(capsys):
    assert main(["--config", "A=[it's,DEBUG=True,don't]"]) == 1
    captured = capsys.readouterr()
    assert "Error parsing --config" in captured.err


def _safe_config_with(value):
    return (
        'DEBUG=False,TESTING=False,SECRET_KEY="a-long-random-secret-key-value-8f3a",'
        "SESSION_COOKIE_SECURE=True,SESSION_COOKIE_HTTPONLY=True,"
        'SESSION_COOKIE_SAMESITE="Lax",MAX_CONTENT_LENGTH=16777216,'
        'PERMANENT_SESSION_LIFETIME=604800,PREFERRED_URL_SCHEME="https",'
        f"{value}"
    )


def test_whitespace_after_string_prefix_is_rejected(capsys):
    assert main(["--config", _safe_config_with('NOTE=r "x,DEBUG=True"')]) == 1
    captured = capsys.readouterr()
    assert "Error parsing --config" in captured.err


def test_bare_string_prefix_does_not_open_container(capsys):
    for value in ("r[1,DEBUG=True]", "b[item,DEBUG=True]", "u{x,DEBUG=True}"):
        assert main(["--config", _safe_config_with(f"NOTE={value}")]) == 1
        assert "Error parsing --config" in capsys.readouterr().err


def test_adjacent_string_literals_do_not_create_spurious_config_keys(capsys):
    config = (
        'DEBUG=False,TESTING=False,SECRET_KEY="a-long-random-secret-key-value-8f3a",'
        "SESSION_COOKIE_SECURE=True,SESSION_COOKIE_HTTPONLY=True,"
        'SESSION_COOKIE_SAMESITE="Lax",MAX_CONTENT_LENGTH=16777216,'
        'PERMANENT_SESSION_LIFETIME=604800,PREFERRED_URL_SCHEME="https",'
        'NOTE="x" "y,DEBUG=False"'
    )
    assert main(["--config", config]) == 0
    captured = capsys.readouterr()
    assert "No security issues" in captured.out
    assert "DEBUG" not in captured.out
    assert not captured.err


def test_triple_quoted_inline_value_preserves_embedded_commas(capsys):
    rc = main([
        "--config",
        'DEBUG=False,TESTING=False,SECRET_KEY="""he said "hi, there" ok""",'
        "SESSION_COOKIE_SECURE=True,SESSION_COOKIE_HTTPONLY=True,"
        'SESSION_COOKIE_SAMESITE="Lax",MAX_CONTENT_LENGTH=16777216,'
        "PERMANENT_SESSION_LIFETIME=604800,PREFERRED_URL_SCHEME='https'",
    ])
    captured = capsys.readouterr()
    assert rc == 0
    assert "No security issues" in captured.out
    assert not captured.err


def test_split_inline_config_respects_escaped_quotes_and_nested_literals():
    from flask_security_check.cli import _split_config_pairs

    assert _split_config_pairs(r'A="say \"hi, there\"",B=2') == [
        r'A="say \"hi, there\""',
        "B=2",
    ]
    assert _split_config_pairs("A=[1, [2, 3], {'x': 'a,b'}],B=2") == [
        "A=[1, [2, 3], {'x': 'a,b'}]",
        "B=2",
    ]


def test_split_inline_config_rejects_unbalanced_container_delimiters():
    import pytest

    from flask_security_check.cli import _split_config_pairs

    with pytest.raises(ValueError, match="unbalanced"):
        _split_config_pairs("A=[1, 2),B=3")
    with pytest.raises(ValueError, match="unbalanced"):
        _split_config_pairs("A=[1, 2]])")


def test_warn_only_always_exits_zero(capsys):
    assert main(["--config", 'DEBUG=True,SECRET_KEY="password"', "--warn-only"]) == 0


def test_clean_config_exits_zero(capsys):
    rc = main([
        "--config",
        'DEBUG=False,TESTING=False,SECRET_KEY="a-long-random-secret-key-value-8f3a",'
        "SESSION_COOKIE_SECURE=True,SESSION_COOKIE_HTTPONLY=True,"
        "SESSION_COOKIE_SAMESITE='Lax',MAX_CONTENT_LENGTH=16777216,"
        "PERMANENT_SESSION_LIFETIME=604800,PREFERRED_URL_SCHEME='https'",
    ])
    assert rc == 0
    assert "No security issues" in capsys.readouterr().out


def test_json_output_and_exit_code(tmp_path, capsys):
    cfg = tmp_path / "config.py"
    cfg.write_text("DEBUG = True\nSECRET_KEY = 'password'\n", encoding="utf-8")
    assert main([str(cfg), "--json"]) == 1
    findings = json.loads(capsys.readouterr().out)
    assert {f["key"] for f in findings} >= {"SECRET_KEY", "DEBUG"}


def test_utf8_bom_source_is_parsed(tmp_path, capsys):
    cfg = tmp_path / "config.py"
    cfg.write_bytes(
        b"\xef\xbb\xbfDEBUG = True\nSECRET_KEY = 'password'\n"
    )
    assert main([str(cfg), "--json"]) == 1
    captured = capsys.readouterr()
    assert "Error parsing" not in captured.err
    findings = json.loads(captured.out)
    assert {f["key"] for f in findings} >= {"SECRET_KEY", "DEBUG"}


def test_missing_file_exits_nonzero(tmp_path, capsys):
    assert main([str(tmp_path / "nope.py")]) == 1
    assert "Error reading" in capsys.readouterr().err


def test_invalid_python_source_exits_cleanly(tmp_path, capsys):
    cfg = tmp_path / "bad.py"
    cfg.write_text("DEBUG = True\nif:\n", encoding="utf-8")
    assert main([str(cfg)]) == 1
    captured = capsys.readouterr()
    assert "Error parsing" in captured.err
    assert "Traceback" not in captured.err


def test_empty_config_is_checked_not_help(capsys):
    assert main(["--config", ""]) == 1
    captured = capsys.readouterr()
    assert "SECRET_KEY" in captured.out
    assert "usage:" not in captured.out
    assert "Skipping malformed" not in captured.err


def test_explicit_zero_cookie_flags_fail_ci(capsys):
 rc = main([
  "--config",
  'DEBUG=False,TESTING=False,SECRET_KEY="a-long-random-secret-key-value-8f3a",'
  "SESSION_COOKIE_SECURE=0,SESSION_COOKIE_HTTPONLY=0,"
  "SESSION_COOKIE_SAMESITE='Lax',MAX_CONTENT_LENGTH=16777216,"
  "PREFERRED_URL_SCHEME='https'",
 ])
 out = capsys.readouterr().out
 assert rc == 1
 assert "[MEDIUM] SESSION_COOKIE_SECURE" in out
 assert "[MEDIUM] SESSION_COOKIE_HTTPONLY" in out


def test_omitted_httponly_uses_flasks_secure_default(capsys):
    rc = main([
        "--config",
        'DEBUG=False,TESTING=False,SECRET_KEY="a-long-random-secret-key-value-8f3a",'
        "SESSION_COOKIE_SECURE=True,SESSION_COOKIE_SAMESITE='Lax',"
        "MAX_CONTENT_LENGTH=16777216,PERMANENT_SESSION_LIFETIME=604800,"
        "PREFERRED_URL_SCHEME='https'",
    ])
    out = capsys.readouterr().out
    assert rc == 0
    assert "SESSION_COOKIE_HTTPONLY" not in out


def test_bare_false_word_is_parsed_as_false(capsys):
    # Regression: `DEBUG=false` used to become the string "false" (truthy) and
    # report a HIGH finding for a config that disables debugging.
    rc = main([
        "--config",
        'DEBUG=false,TESTING=false,SECRET_KEY="a-long-random-secret-key-value-8f3a",'
        "SESSION_COOKIE_SECURE=true,SESSION_COOKIE_HTTPONLY=true,"
        "SESSION_COOKIE_SAMESITE='Lax',MAX_CONTENT_LENGTH=16777216,"
        "PERMANENT_SESSION_LIFETIME=604800,PREFERRED_URL_SCHEME='https'",
    ])
    assert rc == 0
    assert "No security issues" in capsys.readouterr().out


def test_bare_true_word_is_parsed_as_true(capsys):
    assert main(["--config", 'DEBUG=yes,SECRET_KEY="12345678901234567890"']) == 1
    assert "[HIGH] DEBUG" in capsys.readouterr().out


def test_missing_permanent_lifetime_fails(capsys):
    rc = main([
        "--config",
        'DEBUG=False,TESTING=False,SECRET_KEY="a-long-random-secret-key-value-8f3a",'
        "SESSION_COOKIE_SECURE=True,SESSION_COOKIE_HTTPONLY=True,"
        "SESSION_COOKIE_SAMESITE='Lax',MAX_CONTENT_LENGTH=16777216,"
        "PREFERRED_URL_SCHEME='https'",
    ])
    out = capsys.readouterr().out
    assert rc == 1
    assert "[MEDIUM] PERMANENT_SESSION_LIFETIME" in out
    assert "defaults to 31 days" in out


def test_json_output_is_valid_for_a_clean_config(capsys):
    rc = main([
        "--config",
        'DEBUG=False,TESTING=False,SECRET_KEY="a-long-random-secret-key-value-8f3a",'
        "SESSION_COOKIE_SECURE=True,SESSION_COOKIE_HTTPONLY=True,"
        "SESSION_COOKIE_SAMESITE='Lax',MAX_CONTENT_LENGTH=16777216,"
        "PERMANENT_SESSION_LIFETIME=604800,PREFERRED_URL_SCHEME='https'",
        "--json",
    ])
    out = capsys.readouterr().out
    assert rc == 0
    assert json.loads(out) == []
