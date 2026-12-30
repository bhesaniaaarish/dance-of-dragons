#!/usr/bin/env python3
"""ast_engine.py REPO [--depth 4] [--json]

AST-backed call graph and interprocedural sink reachability.

Python is parsed with the `ast` module (real syntax tree, not regex): function definitions,
calls, and the enclosing function of each call. Other languages fall back to the source
model's function spans plus a regex call scan, and the report says which engine produced
the path (`ast` or `regex`).

For each sink call (eval, exec, os.system, subprocess.*, pickle.loads, yaml.load, ...) the
engine walks the call graph up to --depth hops from any function that can reach it, and
reports the chain: caller -> ... -> sink. That is the interprocedural reachability a
single-function regex rule cannot see.

This is a lead generator, not a verdict: the path says where to read, not that the input
is attacker-controlled. Exit 0 always; a missing repo is exit 2.
"""
from __future__ import annotations

import ast
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

SINKS = re.compile(r"(?<![\w.])(?:eval|exec|os\.system|os\.popen|subprocess\.(?:run|Popen|call|check_output)|"
                   r"pickle\.loads?|yaml\.load|yaml\.unsafe_load|marshal\.loads|__import__)\s*\(")


def _name(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _name(node.value)
        return (base + "." if base else "") + node.attr
    return ""


def py_graph(path, rel):
    """(funcs, calls, sinks) for one Python file, from the AST."""
    try:
        tree = ast.parse(open(path, encoding="utf-8", errors="replace").read(), filename=rel)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return {}, {}, []
    funcs, calls, sinks = {}, {}, []
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            body = [n for n in ast.walk(node) if isinstance(n, ast.Call)]
            fn = f"{rel}:{node.name}"
            funcs[fn] = node.lineno
            for c in body:
                nm = _name(c.func)
                if not nm:
                    continue
                if SINKS.match(nm + "("):
                    sinks.append(dict(func=fn, sink=nm, file=rel, line=getattr(c, "lineno", 0)))
                calls.setdefault(fn, set()).add(nm.split(".")[-1])
    return funcs, calls, sinks


def regex_graph(repo):
    """Fallback: function spans from the source model, calls by regex."""
    try:
        import engine as E
    except Exception:
        return {}, {}, []
    funcs, calls, sinks = {}, {}, []
    try:
        src, _ = E.load_sources(repo, False)
    except Exception:
        return {}, {}, []
    for s in src:
        for f in getattr(s, "funcs", []) or []:
            fn = f"{s.rel}:{f.name}"
            funcs[fn] = f.line
            for m in re.finditer(r"([A-Za-z_]\w*)\s*\(", s.code[f.start:f.end] if hasattr(f, "start") else s.code):
                calls.setdefault(fn, set()).add(m.group(1))
            for m in SINKS.finditer(s.code[f.start:f.end] if hasattr(f, "start") else s.code):
                sinks.append(dict(func=fn, sink=m.group(0).rstrip("( ").strip(), file=s.rel, line=f.line))
    return funcs, calls, sinks


def reach(calls, sink_func, depth):
    """Functions that can reach sink_func within `depth` hops (reverse call graph)."""
    rev = {}
    for fn, cs in calls.items():
        for c in cs:
            rev.setdefault(c, set()).add(fn)
    # callers are stored by full name and called by short name, so each hop goes back to the short one
    seen, frontier, out = {sink_func}, [sink_func], []
    for _ in range(depth):
        nxt = []
        for f in frontier:
            for caller in sorted(rev.get(f.split(":")[-1], ())):
                if caller not in seen:
                    seen.add(caller); nxt.append(caller); out.append((caller, f))
        frontier = nxt
    return out


def main():
    if len(sys.argv) < 2 or sys.argv[1] in ("-h", "--help"):
        print(__doc__); return 2
    repo = os.path.abspath(sys.argv[1])
    if not os.path.isdir(repo):
        print(f"not a directory: {repo}"); return 2
    depth = 4
    if "--depth" in sys.argv:
        depth = int(sys.argv[sys.argv.index("--depth") + 1])
    funcs, calls, sinks = {}, {}, []
    py = 0
    for base, dirs, files in os.walk(repo):
        dirs[:] = [d for d in dirs if d not in (".git", "node_modules", ".venv", "vendor", "dist", "build")]
        for n in files:
            if n.endswith(".py"):
                f, c, s = py_graph(os.path.join(base, n), os.path.relpath(os.path.join(base, n), repo))
                if f:
                    py += 1
                funcs.update(f); calls.update(c); sinks.extend(s)
    if not funcs:
        funcs, calls, sinks = regex_graph(repo)
    rows = []
    for sk in sinks:
        chain = reach(calls, sk["func"].split(":")[-1], depth)
        rows.append(dict(sink=sk["sink"], file=sk["file"], line=sk["line"], func=sk["func"],
                         engine="ast" if py else "regex",
                         callers=[f"{a.split(':')[-1]} -> {b.split(':')[-1]}" for a, b in chain][:8]))
    if "--json" in sys.argv:
        print(json.dumps(rows, indent=1))
    else:
        print(f"ast_engine: {len(funcs)} functions, {len(sinks)} sink call(s), engine={'ast' if py else 'regex'}")
        for r in rows[:60]:
            print(f"  {r['file']}:{r['line']} {r['sink']}  [{r['func'].split(':')[-1]}]"
                  + ("  reachable from: " + "; ".join(r["callers"][:4]) if r["callers"] else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
