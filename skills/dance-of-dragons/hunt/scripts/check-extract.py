#!/usr/bin/env python3
"""check-extract.py REPO [--out checks.json] [--run]

The project's own tests say what it means to do. This lifts their assertions into checks that can be
called: function, arguments, expected result, and the line they came from. With --run each check is
repeated in the sandbox, and also with small neighbours of its arguments: a crash of an undeclared kind
on a neighbour is reported as a lead that cites the assertion. Checks that cannot be called from here
(fixtures, network, unknown names) are listed as unreachable with the reason, never dropped. Python."""
from __future__ import annotations

import ast
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import engine as E  # noqa: E402
import roundtrip as R  # noqa: E402


def literal(n):
    try: return True, ast.literal_eval(n)
    except (ValueError, SyntaxError, TypeError): return False, None


def tests(repo): return [r for r in E.files(repo) if r.endswith(".py") and re.search(r"(?:^|/)(?:test_[^/]*|[^/]*_test)\.py$", r)]


def extract(repo):
    have = {r for r in E.files(repo) if r.endswith(".py")}; out, dead = [], []
    def where(mod):
        p = mod.replace(".", "/"); return next((c for c in (p + ".py", "src/" + p + ".py", "lib/" + p + ".py", p + "/__init__.py", "src/" + p + "/__init__.py") if c in have), None)
    for rel in tests(repo):
        try: t = ast.parse(open(os.path.join(repo, rel), encoding="utf-8", errors="replace").read())
        except (SyntaxError, ValueError, RecursionError, MemoryError): dead.append(dict(at=f"{rel}:1", why="the test file does not parse")); continue
        names = {}
        for n in ast.walk(t):
            if isinstance(n, ast.ImportFrom) and n.module and not n.level: names.update({a.asname or a.name: (n.module, a.name) for a in n.names})
            if isinstance(n, ast.Import): names.update({a.asname or a.name.split(".")[0]: (a.name, None) for a in n.names})
        for fn in [n for n in ast.walk(t) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]:
            local = {}
            for n in ast.walk(fn):
                if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name):
                    ok, v = literal(n.value)
                    if ok: local[n.targets[0].id] = v
            takes = [a.arg for a in fn.args.args if a.arg not in ("self", "cls")]; inside = {id(m) for w in ast.walk(fn) if isinstance(w, (ast.With, ast.AsyncWith, ast.For, ast.Try)) for m in ast.walk(w)}
            for n in ast.walk(fn):
                q = None
                if isinstance(n, ast.Assert) and isinstance(n.test, ast.Compare) and len(n.test.ops) == 1 and isinstance(n.test.ops[0], (ast.Eq, ast.Is)): q = (n.test.left, n.test.comparators[0])
                elif isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in ("assertEqual", "assertEquals") and len(n.args) >= 2: q = (n.args[0], n.args[1])
                elif isinstance(n, ast.Assert): q = (n.test, ast.Constant(value=True))
                if not q: continue
                at = f"{rel}:{n.lineno}"
                if takes or id(n) in inside: dead.append(dict(at=at, why="the test sets something up first" + (f" ({', '.join(takes[:3])})" if takes else ""))); continue
                c, w = q if isinstance(q[0], ast.Call) else (q[1], q[0])
                if not isinstance(c, ast.Call): dead.append(dict(at=at, why="it does not compare a call")); continue
                f = c.func; nm = names.get(f.id) if isinstance(f, ast.Name) else (names.get(f.value.id, (None, None))[0], f.attr) if isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name) and f.value.id in names and names[f.value.id][1] is None else None
                if not nm or not nm[1] or not nm[0]: dead.append(dict(at=at, why=f"`{ast.unparse(f)[:60]}` is not an imported function")); continue
                p = where(nm[0])
                if not p: dead.append(dict(at=at, why=f"module {nm[0]} is not in this repository")); continue
                sub = lambda a: ast.Constant(value=local[a.id]) if isinstance(a, ast.Name) and a.id in local and isinstance(local[a.id], (str, int, float, bool, bytes, type(None))) else a
                args = [literal(sub(a)) for a in c.args]; ok, want = literal(sub(w))
                if c.keywords or not all(o for o, _ in args) or not ok: dead.append(dict(at=at, why="an argument or the expected value is built at run time")); continue
                out.append(dict(fn=nm[0] + ":" + nm[1], root=p[:4] if p.startswith(("src/", "lib/")) and not nm[0].startswith(("src.", "lib.")) else "", file=p, args=[R.wire(v) for _, v in args], shape=[type(v).__name__ for _, v in args], expect=R.wire(want), at=at, truthy=isinstance(q[1], ast.Constant) and q[1].value is True and not isinstance(getattr(n, "test", None), ast.Compare)))
    return dict(checks=out, unreachable=dead)


def run(repo, d):
    """Each check again, then its neighbours."""
    L, C = [], d["checks"]
    if not C: return L
    def call(jobs):                                                   # each package root in its own run
        out = [None] * len(jobs)
        for top in {t for t, _, _ in jobs}:
            at = [i for i, z in enumerate(jobs) if z[0] == top]
            for i, r in zip(at, R.call(os.path.join(repo, top) if top else repo, [jobs[i][1:] for i in at], "python")): out[i] = r
        return [r or {"e": "Crash", "m": "no answer"} for r in out]
    o = call([(c["root"], c["fn"], [R.raw(a) for a in c["args"]]) for c in C])
    for c, r in zip(C, o):
        if "e" in r:
            c["status"] = "not-run"; c["got"] = f"{r['e']}: {r['m'][:120]}"
        else: c["status"] = "holds" if (bool(r["v"]) if c["truthy"] else R.norm(r["v"]) == R.norm(c["expect"])) else "violated"; c["got"] = r["v"]
        if c["status"] == "violated": L.append(dict(rule="own-test-violated", cwe="CWE-682", fn=c["fn"], file=c["file"], detail=f"{c['fn']} gives {json.dumps(c['got'])[:80]}, the project's test at {c['at']} expects {json.dumps(c['expect'])[:80]}", at=c["at"]))
    jobs, back = [], []
    for c in [c for c in C if c["status"] == "holds"][:120]:
        for i, a in enumerate(c["args"]):
            v = R.raw(a); near = {"str": ["", v + v if isinstance(v, str) else "", " ", "\0", "é", "-1"], "int": [0, -1, v + 1 if isinstance(v, int) else 0, 2**63], "list": [[], v[:1] if isinstance(v, list) else []], "bytes": [b"", b"\xff"], "dict": [{}], "float": [0.0, -1.0]}.get(type(v).__name__, [])
            for w in near: jobs.append((c["root"], c["fn"], [R.raw(x) if j != i else w for j, x in enumerate(c["args"])])); back.append((c, w))
    odd = ("IndexError", "KeyError", "AttributeError", "UnboundLocalError", "ZeroDivisionError", "RecursionError", "Crash", "Hang", "MemoryError", "UnicodeDecodeError")
    seen = set()
    for (c, w), r in zip(back, call(jobs) if jobs else []):
        if r.get("e") in odd and (c["fn"], r["e"]) not in seen: seen.add((c["fn"], r["e"])); L.append(dict(rule="own-test-neighbour", cwe="CWE-754", fn=c["fn"], file=c["file"], detail=f"{c['fn']} raises {r['e']} for {w!r}, next to the case tested at {c['at']}", at=c["at"]))
    return L


def main():
    a = sys.argv[1:]
    if not a or a[0] in ("-h", "--help"): print(__doc__); return 2
    d = extract(a[0]); L = run(a[0], d) if "--run" in a else []; d["leads"] = L
    if "--out" in a: E.jsave(a[a.index("--out") + 1], d)
    print(f"{len(d['checks'])} checks from the project's tests, {len(d['unreachable'])} unreachable" + (f"; {sum(c.get('status') == 'holds' for c in d['checks'])} hold, {sum(c.get('status') == 'not-run' for c in d['checks'])} could not run, {len(L)} leads" if "--run" in a else ""))
    for x in L[:30]: print("  " + x["rule"], x["detail"])
    return 1 if L else 0


if __name__ == "__main__":
    sys.exit(main())
