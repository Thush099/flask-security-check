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


def _split_config_pairs(config_str: str) -> list[str]:
    pairs = []
    start = 0
    quote = None
    escaped = False
    depth = 0
    for index, char in enumerate(config_str):
        if quote is not None:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = None
        elif char in {"'", '"'}:
            quote = char
        elif char in "([{":
            depth += 1
        elif char in ")]}":
            depth = max(0, depth - 1)
        elif char == "," and depth == 0:
            pairs.append(config_str[start:index])
            start = index + 1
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
        config = {}
        for pair in _split_config_pairs(args.config_str):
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
