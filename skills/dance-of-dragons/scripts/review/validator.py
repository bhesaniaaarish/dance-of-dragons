#!/usr/bin/env python3
"""Review message validator — deterministic, runs before any message is accepted.

Reads one agent message on stdin (or from a file) and applies the rules from
references/review-04-operations.md:

  * a TOOL_RECEIPTS block is present
  * at least two TOOL/EXIT/BYTES receipts
  * every command is on the whitelist
  * no receipt has BYTES: 0 (a command that returned nothing taught nothing)
  * no hedge verb in the prose body
  * prose is at most 400 words
  * the first receipt is not buried behind more than 60 tokens of prose

Usage:
  validator.py            # read the message on stdin
  validator.py FILE       # read the message from FILE
  validator.py --json     # machine-readable result

Exit codes: 0 accepted, 10 rejected, 2 usage.
"""
from __future__ import annotations

import json
import re
import sys

RECEIPT = re.compile(r"^TOOL: (.+)\nEXIT: (\d+)\nBYTES: (\d+)$", re.M)
BANNED = re.compile(
    r"\b(would|could|you may want|consider|typically|in general|"
    r"might be|let's|we can|note that|as an AI|it's worth)\b", re.I)

WHITELIST = (
    "rg", "sed", "awk", "grep", "ctags", "tree-sitter", "semgrep",
    "codeql", "joern", "make", "cmake", "ninja", "clang", "gcc", "g++",
    "gdb", "valgrind", "strace", "ltrace", "afl-fuzz", "afl-showmap",
    "cvise", "creduce", "git", "jq", "file", "nm", "objdump", "readelf",
    "nmap", "msfconsole", "msfvenom", "pattern_create", "pattern_offset",
    "nasm_shell", "curl", "base64", "head", "tail", "wc", "sort", "uniq",
)

MAX_WORDS = 400
MAX_PROSE_TOKENS_BEFORE_RECEIPT = 60


def validate(msg: str) -> tuple[bool, str]:
    body, sep, _ = msg.partition("TOOL_RECEIPTS")
    if not sep:
        return False, "no TOOL_RECEIPTS block"

    hits = RECEIPT.findall(msg)
    if len(hits) < 2:
        return False, f"only {len(hits)} receipt(s)"

    for cmd, _code, nbytes in hits:
        head = cmd.split()[0] if cmd.split() else ""
        if head not in WHITELIST:
            return False, f"off-whitelist: {cmd}"
        if int(nbytes) == 0:
            return False, f"empty output: {cmd}"

    m = BANNED.search(body)
    if m:
        return False, f"hedge verb: {m.group(1)}"

    words = len(body.split())
    if words > MAX_WORDS:
        return False, f"prose too long: {words} words"

    before = body[: len(body) - len(body.lstrip())]
    first = msg.find("TOOL:")
    if first > 0:
        prose = msg[:first]
        if len(prose.split()) > MAX_PROSE_TOKENS_BEFORE_RECEIPT:
            return False, (
                f"first receipt after {len(prose.split())} prose tokens "
                f"(max {MAX_PROSE_TOKENS_BEFORE_RECEIPT})")
    del before
    return True, "ok"


def main(argv: list[str]) -> int:
    as_json = False
    path = None
    for a in argv[1:]:
        if a == "--json":
            as_json = True
        elif a in ("-h", "--help"):
            print(__doc__.strip())
            return 0
        elif a.startswith("-"):
            print(f"validator.py: unknown option {a}", file=sys.stderr)
            return 2
        else:
            path = a

    if path:
        try:
            msg = open(path, encoding="utf-8").read()
        except OSError as exc:
            print(f"validator.py: {exc}", file=sys.stderr)
            return 2
    else:
        msg = sys.stdin.read()

    ok, why = validate(msg)
    if as_json:
        print(json.dumps({"ok": ok, "reason": why}))
    else:
        print(("ACCEPT " if ok else "REJECT ") + why)
    return 0 if ok else 10


if __name__ == "__main__":
    sys.exit(main(sys.argv))
