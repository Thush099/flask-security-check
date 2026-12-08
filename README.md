# flask-security-check

A small, zero-dependency security linter for Flask app configuration — think Django's `python manage.py check --deploy`, but for Flask.

Flask leaves security-critical settings (secret keys, cookie flags, debug mode) to the developer. This tool statically inspects your config source and flags common misconfigurations before they ship.

## What it checks

| Severity | Key | Why it matters |
|---|---|---|
| HIGH | `SECRET_KEY` missing / weak / wrong type | Sessions and signing are forgeable |
| MEDIUM | `SECRET_KEY` shorter than 16 characters | Low-entropy keys are easier to guess |
| HIGH | `DEBUG=True` | Exposes the interactive debugger in production |
| MEDIUM | `TESTING=True` | Disables error handling behavior |
| MEDIUM | `SESSION_COOKIE_SECURE` not enabled | Cookies can travel over plain HTTP |
| MEDIUM | `SESSION_COOKIE_HTTPONLY` explicitly disabled | JavaScript can read session cookies |
| MEDIUM | `SESSION_COOKIE_SAMESITE='None'` | Cross-site cookies increase CSRF risk |
| MEDIUM | `SESSION_COOKIE_DOMAIN` is set | Cookies are sent to subdomains as well as the configured domain |
| MEDIUM | `MAX_CONTENT_LENGTH` not set | Large payloads can exhaust memory (DoS) |
| MEDIUM | `PERMANENT_SESSION_LIFETIME` not set or > 30 days | Flask defaults to 31 days; sessions live too long |
| MEDIUM | `PREFERRED_URL_SCHEME` not set or `'http'` | Flask defaults to generating plain-HTTP URLs |
| LOW | `SESSION_COOKIE_SAMESITE` not set | No explicit SameSite policy |

## Install

`flask-security-check` is not published on PyPI yet, so `pip install flask-security-check`
will not work. Install it from the repository instead:

```bash
pip install "flask-security-check @ git+https://github.com/Thush099/flask-security-check.git"
```

Or from a clone:

```bash
git clone https://github.com/Thush099/flask-security-check.git
cd flask-security-check
pip install -e .
```

## Usage

Check a config file (reads UPPERCASE assignments via AST — it never imports your app):

```bash
flask-security-check config.py
# or
python -m flask_security_check config.py
```

Pass config inline:

```bash
flask-security-check --config 'DEBUG=True,SECRET_KEY="dev"'
```

JSON output for CI:

```bash
flask-security-check config.py --json
```

A clean config prints `[]`, so the output always parses as JSON.

Example output:

```
$ flask-security-check --config 'DEBUG=True,SECRET_KEY="dev"'
Security findings [2 high, 4 medium, 1 low]
-------------------------------------------
[HIGH] SECRET_KEY: SECRET_KEY is a weak/default value — use a long random string.
[HIGH] DEBUG: DEBUG=True exposes the interactive debugger — disable in production.
[MEDIUM] SESSION_COOKIE_SECURE: SESSION_COOKIE_SECURE is not enabled — session cookies can travel over plain HTTP.
[LOW] SESSION_COOKIE_SAMESITE: SESSION_COOKIE_SAMESITE is not set — use 'Lax' or 'Strict' to reduce CSRF risk.
[MEDIUM] MAX_CONTENT_LENGTH: MAX_CONTENT_LENGTH is not set — large payloads can exhaust memory (DoS risk). Set a byte limit.
[MEDIUM] PERMANENT_SESSION_LIFETIME: PERMANENT_SESSION_LIFETIME is not set — Flask defaults to 31 days, above the 30-day limit. Use a shorter lifetime.
[MEDIUM] PREFERRED_URL_SCHEME: PREFERRED_URL_SCHEME is not set — Flask defaults to 'http'; set 'https' in production.
$ echo $?
1
```

### Exit codes (CI)

- `0` — no findings (or `--warn-only`, which never fails the build)
- `1` — findings exist, or the input file could not be read or parsed

```
- run: flask-security-check app/config.py
```

## How it works

- **Static, safe**: parses your config with Python's `ast` module. It does not import or execute your application code.
- **Config convention**: collects UPPERCASE literal assignments (module-level or inside a `Config` class), matching Flask's config style.
- **Secure HTTPOnly default**: omitting `SESSION_COOKIE_HTTPONLY` is not a finding
  because Flask enables it by default; explicitly disabling it still is.
- **Non-literal values** are recorded as *present but unknown*, not as missing: a config
  with `SECRET_KEY = os.environ["SECRET_KEY"]` or `PERMANENT_SESSION_LIFETIME =
  timedelta(days=7)` passes instead of being reported as unset. Simple arithmetic such as
  `MAX_CONTENT_LENGTH = 16 * 1024 * 1024` is folded to its value.
- `--config` accepts bare `true`/`false`/`none` words, so `DEBUG=false` from a shell or CI
  yaml means what it says.

## Development

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pytest -q
```

## License

MIT
