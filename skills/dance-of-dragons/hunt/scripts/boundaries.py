#!/usr/bin/env python3
"""boundaries.py REPO [--out DIR] [--mermaid]

The trust boundaries, drawn from the code and drawn again after every change. A crossing is a place where
a value from outside (request, tool argument, model reply, network, file, command line) reaches a sensitive
operation. Value analysis decides whether something on the way checks or encodes it. Crossings with no
validator are flagged. Also lists the entry points, so that nothing is assumed to be covered."""
from __future__ import annotations

import collections
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import engine as E  # noqa: E402

ZONE = dict(req="web client", mcp="tool caller", llm="model output", net="remote service", stdin="standard input", file="local file", argv="command line", env="environment", param="library caller", rand="random", weak="weak random", secret="secret store")


def build(repo, sources=None):
    import sem
    import witness
    src = sources or E.load_sources(repo, False)[0]; L, cleared, notes = sem.scan(repo, min(1500, 120 + len(src) // 4), src); fn, call, entry = witness.graph(src)
    X = [dict(source=ZONE.get(x["source_kind"], x["source_kind"]), carrier=x["source"], operation=x["kind"], at=f"{x['file']}:{x['line']}", func=x["func"], validator=None, open=True) for x in L if x["source_kind"] and x["source_kind"] not in ("rand",)]
    X += [dict(source="outside", carrier="", operation=k, at=f"{f}:{n}", func="", validator=w, open=False) for (k, f, n), w in cleared.items() if "checked or encoded" in w]
    return dict(entries=sorted(f"{k[0]}:{fn[k][0].line(k[2])} {k[1]}() [{v}]" for k, v in entry.items()), crossings=X, notes=notes, files=len(src))


def mermaid(b):
    n, out = {}, ["flowchart LR"]; ident = lambda t: n.setdefault(t, f"n{len(n)}")
    c = collections.Counter((x["source"], x["operation"], x["open"]) for x in b["crossings"])
    for (s, o, op), k in sorted(c.items()):
        out.append(f'  {ident(s)}["{s}"] {"-->" if op else "-.->"}|"{k} {"unchecked" if op else "checked"}"| {ident("op:" + o)}(("{o}"))')
    return "\n".join(out) + "\n"


def main():
    a = sys.argv[1:]
    if not a or a[0] in ("-h", "--help"): print(__doc__); return 2
    b = build(a[0]); op = [x for x in b["crossings"] if x["open"]]
    if "--out" in a:
        d = a[a.index("--out") + 1]; os.makedirs(d, exist_ok=True); E.jsave(os.path.join(d, "boundaries.json"), b); open(os.path.join(d, "boundaries.mmd"), "w").write(mermaid(b))
    if "--mermaid" in a: print(mermaid(b)); return 0
    print(f"{b['files']} files, {len(b['entries'])} entry points, {len(b['crossings'])} crossings, {len(op)} with no validator")
    for x in op[:60]: print(f"  {x['source']} -> {x['operation']}  {x['at']} {x['func']}()  {x['carrier']}")
    return 1 if op else 0


if __name__ == "__main__":
    sys.exit(main())
