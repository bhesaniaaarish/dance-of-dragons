#!/usr/bin/env python3
"""cells.py plan REPO [-n 8]  |  close REPO AREA CLASS --by NAME --read FILE ... --note TEXT [--tried TEXT] [--leads N]
         waive REPO AREA CLASS --by OWNER --reason TEXT  |  status REPO  |  logs REPO LOGFILE ...      [--out HUNT_DIR]

What was looked at, for what, and what is still owed. The tree is cut into areas and each area is crossed
with the kinds of attack that its code can have. Each cell is open, machine (rules ran, nobody read it),
hunted (read and tried, with evidence) or waived (with an owner). An open cell is a debt that grows with
age and exposure. "Nothing found" is only sayable about hunted cells.

A cell closed without a file that exists in the area, or without saying what was tried, is refused: a
worker that finds nothing after no work is a broken worker, not a clean result. The plan gives the cells with
the best yield for the effort, and stops sending work to a kind of attack that has stopped paying.
"logs" weighs areas by how often their routes are really called. Without logs the rank says so."""
from __future__ import annotations

import collections
import os
import re
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import engine as E  # noqa: E402

KINDS = {
    "injection": (r"\b(?:execute|query|raw|eval|exec|system|spawn|popen|innerHTML|render|template|format|deserial\w*|loads?|unmarshal|parse\w*)\b\s*\(", "Does outside text become code, a query, markup or an object?"),
    "access": (r"(?i)\b\w*(?:auth|permission|role|owner|tenant|admin|session|login|user_?id)\w*", "Who may call this, and is that checked on every sibling path?"),
    "path-url": (r"\b(?:open|readFile\w*|writeFile\w*|join|resolve|unlink|symlink|extract\w*|fetch|request|get|urlopen|redirect)\b\s*\(", "Can a name or address leave the place it is meant to stay in?"),
    "memory": (r"\b(?:memcpy|memmove|malloc|calloc|realloc|free|strcpy|strncpy|sprintf|snprintf|unsafe|from_raw_parts|read|recv)\b", "Is every length checked against the buffer it is used on, after the last arithmetic?"),
    "resource": (r"\b(?:for|while|read\w*|concat|push|append|decompress|inflate|RegExp|re\.compile|recurs\w*)\b", "What does the largest or most nested input cost, and who pays?"),
    "identity": (r"(?i)\b\w*(?:hash|key|cache|digest|normali[sz]e|canonical|encode|decode|serialize|stringify)\w*\s*\(", "Can two different things look the same, or one thing look like two?"),
    "crypto-secret": (r"(?i)\b\w*(?:crypt|sign|verify|hmac|nonce|random|token|secret|password|cert)\w*", "Could someone predict, replay, read or skip it?"),
    "state-race": (r"(?i)\b(?:lock|mutex|await|async|transaction|atomic|state|status|retry|idempot\w*|balance|commit)\w*", "What if two of these run at once, or in another order, or stop half way?"),
    "agent": (r"(?i)\b(?:tool|prompt|mcp|llm|agent|completion|embedding|messages)\w*\b", "Can text from outside steer the agent, a tool or a stored memory?"),
    "error-edge": (r"\b(?:catch|except|error|err|null|None|nil|unwrap|panic|default)\b", "What happens on the path that nobody expects, and does it fail closed?"),
}


def area(rel):
    p = rel.split("/")[:-1]; p = [x for x in p if x not in ("src", "lib", "main", "java", "packages", "apps", "app", "pkg", "internal")]
    return "/".join(p[:3]) or "(root)"


def book(d): return os.path.join(d, "cells.json")


def build(repo, d, sources=None, hunt=None):
    src = sources or E.load_sources(repo, False)[0]; old = E.jload(book(d), {}); C = old.get("cells", {}); hot = old.get("hits", {}); now = int(time.time())
    leads = collections.Counter((area(x["file"]), k) for x in (hunt or E.jload(os.path.join(d, "leads.json"), {})).get("leads", []) if x["tier"] in "AB" for k in kinds_of(x)); W = collections.defaultdict(lambda: [0, 0, set()])
    for s in src:
        if s.lang == "config": continue
        a = area(s.rel); entry = bool(E.INPUT.search(s.nc))
        for k, (rx, _) in KINDS.items():
            n = len(re.findall(rx, s.code)) if k != "memory" or s.lang in ("c", "rust") else 0
            if n: W[(a, k)][0] += n; W[(a, k)][1] += entry; W[(a, k)][2].add(s.rel)
    for (a, k), (n, e, fs) in W.items():
        z = C.setdefault(f"{a} | {k}", dict(area=a, kind=k, state="machine", since=now)); h = sum(v for p, v in hot.items() if any(seg and seg in "/".join(sorted(fs)).lower() for seg in p.split("/")))
        z.update(sites=n, files=sorted(fs)[:40], entry=e, leads=leads[(a, k)], exposure=round((1 + min(n, 60) / 20) * (2 if e else 1) * (1 + min(h, 10**6) ** 0.25 if hot else 1), 2)); z["present"] = True
        now_h = E.fp("tree", a, k, "|".join(f"{s.rel}:{len(s.raw)}:{hash_(s.raw)}" for s in src if s.rel in fs))
        if z["state"] == "hunted" and z.get("seen") and z["seen"] != now_h: z.update(state="machine", since=now, why="the code changed after it was read")
        z["now"] = now_h
    for key, z in C.items():
        if (z["area"], z["kind"]) not in W: z["present"] = False
    o = dict(cells=C, hits=hot); E.jsave(book(d), o); return o


def hash_(t):
    import hashlib
    return hashlib.sha256(t.encode("utf-8", "replace")).hexdigest()[:12]


def kinds_of(x):
    n = {int(i) for i in re.findall(r"\d+", x.get("cwe") or "")}; m = {"injection": {74, 77, 78, 79, 89, 94, 95, 502, 611, 917, 943}, "access": {284, 285, 287, 306, 352, 639, 862, 863, 250}, "path-url": {22, 59, 73, 601, 918}, "memory": {119, 120, 121, 122, 125, 787, 415, 416, 190, 476}, "resource": {400, 407, 409, 674, 770, 789, 835, 1333}, "identity": {180, 694, 706, 682, 524}, "crypto-secret": {295, 319, 327, 328, 330, 338, 347, 532, 798, 200}, "state-race": {362, 367, 841, 667}, "agent": {1427, 349, 1007, 829, 494}}
    return [k for k, s in m.items() if n & s] or ["error-edge"]


def debt(z, now=None): return 0 if z["state"] in ("hunted", "waived") or not z.get("present", True) else round(z["exposure"] * (1 + ((now or time.time()) - z["since"]) / 86400 / 7), 2)


def plan(o, n=8):
    paid = collections.defaultdict(lambda: [0, 0])
    for z in o["cells"].values():
        if z["state"] == "hunted": paid[z["kind"]][0] += 1; paid[z["kind"]][1] += z.get("found", 0)
    def worth(z): h, f = paid[z["kind"]]; return debt(z) * (1 + min(z["leads"], 5)) * (f + 1.5) / (h + 1.5)
    return sorted((z for z in o["cells"].values() if debt(z)), key=lambda z: -worth(z))[:n]


def status(o):
    P = [z for z in o["cells"].values() if z.get("present", True)]; c = collections.Counter(z["state"] for z in P); h = [z for z in P if z["state"] == "hunted"]
    one, two = sum(z.get("found", 0) == 1 for z in h), sum(z.get("found", 0) > 1 for z in h)
    return dict(cells=len(P), hunted=c["hunted"], waived=c["waived"], machine=c["machine"], balance=round(sum(debt(z) for z in P), 1), weighted=round(sum(z["exposure"] for z in h) / max(1e-9, sum(z["exposure"] for z in P)), 3),
                unseen=None if len(h) < 10 else round(one * (one - 1) / (2 * (two + 1)), 1), ranked=bool(o.get("hits")), may_say_nothing_found=bool(P) and c["machine"] == 0)


def main():
    a = sys.argv[1:]
    if len(a) < 2 or a[0] in ("-h", "--help"): print(__doc__); return 2
    g = lambda n, dflt=None: a[a.index(n) + 1] if n in a else dflt
    many = lambda n: (lambda t: t[:next((i for i, v in enumerate(t) if v.startswith("--")), len(t))])(a[a.index(n) + 1:]) if n in a else []
    repo = a[1]; d = g("--out") or os.path.abspath(repo.rstrip("/")) + "-hunt"; d = E.own(d); o = build(repo, d)
    if a[0] == "plan":
        for z in plan(o, int(g("-n", 8))): print(f"{debt(z):7.1f}  {z['area']} | {z['kind']}  {z['sites']} places, {z['leads']} leads\n         {KINDS[z['kind']][1]}\n         {', '.join(z['files'][:4])}")
        if not o["hits"]: print("no request logs were given: areas are not ranked by real use")
        return 0
    if a[0] in ("close", "waive"):
        z = o["cells"].get(f"{a[2]} | {a[3]}")
        if not z: print("no such cell"); return 2
        if a[0] == "waive":
            if not g("--by") or not g("--reason"): print("refused: a waiver needs an owner and a reason"); return 3
            z.update(state="waived", owner=g("--by"), reason=g("--reason"), at=int(time.time()))
        else:
            r = [f for f in many("--read") if f in z["files"]]; note, tried = g("--note", ""), g("--tried", "")
            if not r or len(note) < 20 or len(tried) < 10: print("refused: name at least one file of this cell that was read, what was seen (--note) and what was tried (--tried)"); return 3
            z.update(state="hunted", by=g("--by", "?"), read=r, note=note[:600], tried=tried[:600], found=int(g("--leads", 0)), at=int(time.time()), seen=z["now"])
        E.jsave(book(d), o); print(z["state"]); return 0
    if a[0] == "logs":
        h = collections.Counter(o["hits"])
        for f in a[2:]:
            if f.startswith("--"): break
            for l in open(f, encoding="utf-8", errors="replace"):
                m = re.search(r"\"(?:GET|POST|PUT|PATCH|DELETE|HEAD)\s+(/[^\s?\"]*)|\b(?:GET|POST|PUT|PATCH|DELETE)\s+(/[^\s?\"]*)", l)
                if m: h[re.sub(r"/\d+(?=/|$)", "", (m.group(1) or m.group(2)).lower())] += 1
        o["hits"] = dict(h.most_common(500)); E.jsave(book(d), o); build(repo, d); print(f"{sum(h.values())} requests on {len(h)} routes"); return 0
    s = status(o); print(f"{s['cells']} cells: {s['hunted']} hunted, {s['machine']} seen only by rules, {s['waived']} waived; owed {s['balance']}; {s['weighted']:.0%} of the exposure was hunted")
    print("still unseen by estimate: " + (str(s["unseen"]) if s["unseen"] is not None else "unknown (fewer than 10 hunted cells)")); print("ranked by real use" if s["ranked"] else "unranked: no request logs"); print("may say nothing was found: " + ("yes, for the hunted cells" if s["may_say_nothing_found"] else "no")); return 0 if s["may_say_nothing_found"] else 1


if __name__ == "__main__":
    sys.exit(main())
