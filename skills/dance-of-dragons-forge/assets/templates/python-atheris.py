#!/usr/bin/env python3
"""Atheris harness for {{NAME}}.

    python3 -m atheris {{NAME}}_fuzz.py -max_total_time=600

Catch only the exceptions the target documents for malformed input. Catching
Exception hides the bug you are looking for.
"""
import importlib
import sys

import atheris

# The module name is substituted by forge-init.sh. Kept as a string so this file
# stays valid Python before substitution.
TARGET_MODULE = "{{NAME}}"

with atheris.instrument_imports():
    parse = importlib.import_module(TARGET_MODULE).parse


def one_input(data: bytes) -> None:
    if len(data) < 8 or len(data) > 1 << 20:
        return
    try:
        parse(data)
    except (ValueError, IndexError, KeyError):
        # documented behaviour for malformed input
        return


def main() -> None:
    atheris.Setup(sys.argv, one_input)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
