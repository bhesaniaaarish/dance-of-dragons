#!/usr/bin/env python3
"""witness.py REPO [--out HUNT_DIR] [--id ID]

For each lead: the way in. A witness is the call path from a real entry point to the line, with the
carrier that holds the outside value (which parameter, header, field or file). Paths from value analysis
are exact. For other leads the call graph is searched from the entry points; such a path says the line
can be reached, not that a value gets there. No path means `unreached`, and the report says so.

Writes witness.json and sets `reach` on every lead: flow, call, unreached or unknown."""
from __future__ import annotations

import collections
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import engine as E  # noqa: E402
from srcmodel import KEYWORDS  # noqa: E402

CALL = re.compile(r"(?<![\w.>:])(?:new\s+)?((?:[A-Za-z_]\w*\s*(?:\.|->|::)\s*)*)([A-Za-z_]\w*)\s*\(")
ENTRY = re.compile(r"(?i)\bmain$|LLVMFuzzerTestOneInput|^do(?:Get|Post|Put|Delete)$|^handle\w*|^on[A-Z]\w+|^(?:GET|POST|PUT|PATCH|DELETE)$|^ServeHTTP$|^lambda_handler$|^Fuzz\w+|^Test\w+$")
ROUTE = re.compile(r"@(?:\w+\.)?(?:route|get|post|put|delete|patch|tool|websocket|(?:Get|Post|Put|Delete|Patch|Request)Mapping|KafkaListener|McpTool)\b|\bpub\s+(?:async\s+)?fn\b.*(?:web::|Json<|Query<)|http\.(?:ResponseWriter|Request)|HttpServletRequest|\(\s*(?:req|request|ctx)\s*[,:)]|\bexport\s+(?:default\s+)?(?:async\s+)?function\s+(?:GET|POST|handler|default)")


def graph(sources):
    """Functions, who calls whom, and which ones the outside can start."""
    name, fn = collections.defaultdict(list), {}
    for s in sources:
        if s.lang == "config": continue
        for f in s.funcs: k = (s.rel, f.name, f.sig_start); fn[k] = (s, f); name[f.name].append(k)
    call, entry = collections.defaultdict(set), {}
    for k, (s, f) in fn.items():
        for m in CALL.finditer(s.code, f.start, f.end):
            n = m.group(2)
            if n in KEYWORDS or n == f.name: continue
            c = [q for q in name.get(n, ()) if fn[q][0].lang == s.lang]; near = [q for q in c if q[0] == s.rel] or [q for q in c if os.path.dirname(q[0]) == os.path.dirname(s.rel)]
            for q in (near or (c if len(c) <= 3 else [])): call[k].add((q, s.line(m.start())))
        head = s.nc[max([0, s.nc.rfind("\n\n", 0, f.sig_start)] + [q.end for q in s.funcs if q.end <= f.sig_start]):f.start]
        if ENTRY.search(f.name) or ROUTE.search(head): entry[k] = "route" if ROUTE.search(head) else "entry"
    if not entry:                                              # a library: what it exports is what others can call
        called = {q for v in call.values() for q, _ in v}
        for k, (s, f) in fn.items():
            if k not in called and not f.name.startswith("_") and not re.match(r"static\b", f.sig): entry[k] = "exported"
    return fn, call, entry


def paths(call, entry):
    """Shortest call path from any entry point to every function that has one."""
    way, q = {e: [(e, None)] for e in entry}, collections.deque(entry)
    while q:
        k = q.popleft()
        for c, ln in call.get(k, ()):
            if c not in way and len(way[k]) < 25: way[c] = way[k] + [(c, ln)]; q.append(c)
    return way


def witness(x, fn, way, entry):
    if x.get("trace") and x.get("source") in ("req", "mcp", "net", "stdin", "llm", "file", "argv"):
        return "flow", dict(kind="flow", carrier=x["trace"][0][2], source=x["source"], steps=x["trace"])
    ks = [k for k in fn if k[0] == x["file"] and k[1] == x["func"]]
    for k in ks:
        if k in way: return "call", dict(kind="call", entry=f"{way[k][0][0][0]}:{way[k][0][0][1]}()", entry_kind=entry[way[k][0][0]], steps=[[q[0], ln or fn[q][0].line(q[2]), q[1] + "()"] for q, ln in way[k]] + [[x["file"], x["line"], x["rule"]]])
    if x["func"] in ("<file>", "<module>", "") or not ks: return "unknown", None
    return "unreached", None


def run(repo, d, quiet=False):
    o = E.jload(os.path.join(d, "leads.json"), None)
    if not o: print("run scan first"); return None
    src, _ = E.load_sources(repo, o.get("all", False)); fn, call, entry = graph(src); way = paths(call, entry); W, n = {}, collections.Counter()
    for x in o["leads"]:
        x["reach"], w = witness(x, fn, way, entry); n[x["reach"]] += 1
        if w: W[x["id"]] = w
    E.jsave(os.path.join(d, "leads.json"), o); E.jsave(os.path.join(d, "witness.json"), dict(entries=[f"{k[0]}:{k[1]} ({v})" for k, v in list(entry.items())[:500]], witness=W))
    if not quiet: print(f"{len(entry)} entry points; leads: " + ", ".join(f"{k} {v}" for k, v in n.items()))
    return W


def main():
    a = sys.argv[1:]
    if not a or a[0] in ("-h", "--help"): print(__doc__); return 2
    d = a[a.index("--out") + 1] if "--out" in a else os.path.abspath(a[0].rstrip("/")) + "-hunt"; d = E.own(d)
    W = run(a[0], d)
    if W is None: return 2
    if "--id" in a:
        w = next((v for k, v in W.items() if k.startswith(a[a.index("--id") + 1])), None)
        if not w: print("unreached: no path from an entry point was found"); return 1
        for f, l, t in w["steps"]: print(f"  {f}:{l}  {t}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
