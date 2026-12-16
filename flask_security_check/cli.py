"""CLI entry point: python -m flask_security_check OR flask-security-check."""
from __future__ import annotations

import argparse
import ast
import sys

from .checks import check_config, summarize
from .loader import extract_config

_TRUE_WORDS = {"true", "yes", "on"}
_FALSE_WORDS = {"false", "no", "off"}
_NULL_WORDS = {"none", "null"}


_STRING_PREFIXES = {
    "r", "R", "b", "B", "u", "U", "f", "F", "fr", "fR", "Fr", "FR",
    "rf", "rF", "Rf", "RF", "br", "bR", "Br", "BR", "rb", "rB", "Rb", "RB",
}


def _starts_value_quote(pair: str) -> bool:
    if "=" not in pair:
        return False
    value_prefix = pair.split("=", 1)[1].strip()
    return not value_prefix or value_prefix in _STRING_PREFIXES


def _starts_value_container(pair: str) -> bool:
    if "=" not in pair:
        return False
    return not pair.split("=", 1)[1].strip()


def _looks_like_literal(value: str) -> bool:
    value = value.lstrip()
    if value.startswith(("'", '"', "[", "(", "{")):
        return True
    return any(
        value.startswith(prefix)
        and value[len(prefix):].lstrip().startswith(("'", '"', "[", "(", "{"))
        for prefix in _STRING_PREFIXES
    )


def _split_config_pairs(config_str: str) -> list[str]:
    pairs = []
    start = 0
    quote = None
    escaped = False
    containers = []
    value_started_literal = False
    closing_for = {"[": "]", "(": ")", "{": "}"}

    index = 0
    while index < len(config_str):
        char = config_str[index]
        if quote is not None:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif config_str.startswith(quote, index):
                index += len(quote) - 1
                quote = None
        elif char in {"'", '"'} and (
            containers or value_started_literal or _starts_value_quote(config_str[start:index])
        ):
            quote = char * 3 if config_str.startswith(char * 3, index) else char
            value_started_literal = True
            index += len(quote) - 1
        elif char in closing_for and (
            containers or _starts_value_container(config_str[start:index])
        ):
            containers.append(closing_for[char])
            value_started_literal = True
        elif char in ")]}":
            if containers:
                if containers.pop() != char:
                    raise ValueError("unbalanced container delimiters")
            elif value_started_literal:
                raise ValueError("unbalanced container delimiters")
        elif char == "," and not containers:
            pairs.append(config_str[start:index])
            start = index + 1
            value_started_literal = False
        index += 1

    if quote is not None:
        raise ValueError("unterminated string literal")
    if containers:
        raise ValueError("unclosed container delimiter")
    pairs.append(config_str[start:])
    return pairs


def main(argv: list | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="flask-security-check",
        description="Check a Flask app's config for common security misconfigurations.",
    )
    parser.add_argument(
        "source", nargs="?", default=None,
        help="Python source file containing Flask config (class Config: KEY = value or KEY = value).",
    )
    parser.add_argument(
        "--config", dest="config_str", default=None,
        help='Config dict as KEY=value,KEY=value (e.g. DEBUG=True,SECRET_KEY="mykey").',
    )
    parser.add_argument(
        "--json", action="store_true",
        help="Output findings as JSON.",
    )
    parser.add_argument(
        "--warn-only", action="store_true",
        help="Always exit 0, even when findings exist (default: exit 1 on findings).",
    )
    args = parser.parse_args(argv)

    findings: list = []
    if args.source:
        try:
            with open(args.source, encoding="utf-8-sig") as fh:
                source = fh.read()
        except (OSError, UnicodeError) as e:
            print(f"Error reading {args.source}: {e}", file=sys.stderr)
            return 1
        try:
            config = extract_config(source)
        except (SyntaxError, ValueError) as e:
            print(f"Error parsing {args.source}: {e}", file=sys.stderr)
            return 1
        if not config:
            print("Warning: no Flask config keys found in the source file.", file=sys.stderr)
        findings = check_config(config)
    elif args.config_str is not None:
        # Parse KEY=value,KEY=value pairs
        try:
            pairs = _split_config_pairs(args.config_str)
        except ValueError as e:
            print(f"Error parsing --config: {e}", file=sys.stderr)
            return 1
        config = {}
        for pair in pairs:
            pair = pair.strip()
            if not pair:
                continue
            if "=" not in pair:
                print(f"Skipping malformed pair: {pair}", file=sys.stderr)
                continue
            key, val = pair.split("=", 1)
            key = key.strip()
            val = val.strip()
            # Attempt safe literal eval (no arbitrary code execution)
            try:
                config[key] = ast.literal_eval(val)
            except Exception:
                if _looks_like_literal(val):
                    print(f"Error parsing --config: invalid literal for {key}", file=sys.stderr)
                    return 1
                # `DEBUG=false` in a shell must not become the truthy string
                # "false"; accept bare words like a shell/CI config would.
                word = val.strip().lower()
                if word in _TRUE_WORDS:
                    config[key] = True
                elif word in _FALSE_WORDS:
                    config[key] = False
                elif word in _NULL_WORDS:
                    config[key] = None
                else:
                    config[key] = val  # keep as string fallback
        findings = check_config(config)
    else:
        parser.print_help()
        return 0

    if not findings:
        if args.json:
            print("[]")
        else:
            print("✅ No security issues found.")
        return 0
    if args.json:
        import json
        print(json.dumps(findings, indent=2))
    else:
        counts = summarize(findings)
        header = f"Security findings [{counts['high']} high, {counts['medium']} medium, {counts['low']} low]"
        print(header)
        print("-" * len(header))
        for f in findings:
            print(f"[{f['severity'].upper()}] {f['key']}: {f['message']}")

    return 1 if not args.warn_only else 0


if __name__ == "__main__":
    sys.exit(main())
