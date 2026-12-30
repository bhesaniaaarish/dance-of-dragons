#!/usr/bin/env python3
"""mutation.py [--max 40]

Mutation testing over the kernel's scope and gate logic: flip a comparison or a boundary,
run the kernel selftest against the mutant, and report the ones that SURVIVE. A surviving
mutant in scope or gate is a release blocker — the test did not notice the change.

Exit 0 when every mutant is killed, 1 when any survives, 2 on usage error.
"""
from __future__ import annotations

import ast
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
TARGET = os.path.join(HERE, "kernel.py")
MUT = [(" == ", " != "), (" != ", " == "), (" < ", " <= "), (" <= ", " < "),
       (" > ", " >= "), (" >= ", " > "), (" and ", " or ")]


def run_kernel(path):
    try:
        return subprocess.run([sys.executable, path, "selftest"], capture_output=True, text=True, timeout=120).returncode
    except Exception:
        return 1


def main():
    src = open(TARGET, encoding="utf-8").read().splitlines()
    limit = int(sys.argv[sys.argv.index("--max") + 1]) if "--max" in sys.argv else 40
    killed = survived = 0
    survivors = []
    with tempfile.TemporaryDirectory() as d:
        # the self-test, the command line and text in quotes are not the logic under test
        tree = ast.parse("\n".join(src)); skip = set()
        for n in ast.walk(tree):
            if isinstance(n, ast.FunctionDef) and n.name in ("selftest", "main"): skip.update(range(n.lineno - 1, n.end_lineno))
            if isinstance(n, ast.Expr) and isinstance(n.value, ast.Constant): skip.update(range(n.lineno - 1, n.end_lineno))
        for i, line in enumerate(src):
            if i in skip or line.lstrip().startswith("#") or "def " in line or line.startswith("if __name__"):
                continue
            for a, b in MUT:
                if a in line and len(survivors) < limit:
                    mut = list(src); mut[i] = line.replace(a, b, 1)
                    p = os.path.join(d, "kernel_mut.py")
                    open(p, "w", encoding="utf-8").write("\n".join(mut) + "\n")
                    if run_kernel(p) != 0:
                        killed += 1
                    else:
                        survived += 1
                        survivors.append(f"line {i+1}: {line.strip()[:90]}")
                    break
    print(f"mutation: {killed} killed, {survived} survived" + (" — SURVIVORS BLOCK RELEASE" if survived else ""))
    for s in survivors[:12]:
        print("  survivor: " + s)
    return 0 if survived == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
