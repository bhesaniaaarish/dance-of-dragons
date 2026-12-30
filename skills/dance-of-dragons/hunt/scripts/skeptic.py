#!/usr/bin/env python3
"""skeptic.py REPO [--out HUNT_DIR] [--top 20]

Argues against every lead, with other means than the ones that found it. For each lead it collects
objections and support, turns them into one probability, lists the assumptions nobody has shown yet, and
names the cheapest next test. It never deletes a lead: a weak one moves down, with its reasons.

A high score needs three agreeing signals of different kinds: a value path, a witness, a sibling that
keeps the check, a violated relation, a second method, a past fix in the same place, a proof. One signal
alone, however loud, stays below 0.65. A proof decides by itself.

The prior of each rule is its own record (rule-stats.json), so the skeptic gets better with every verdict."""
from __future__ import annotations

import collections
import math
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import engine as E  # noqa: E402
import proof as PR  # noqa: E402

PRIOR = {"semantic": 0.45, "flow": 0.32, "shape": 0.28, "deviation": 0.28, "imported": 0.25, "reading": 0.5, "learned": 0.45}
BOUND = re.compile(r"\b(?:if|while|assert|require|guard|unless|throw|return)\b[^;\n]{0,200}")


def prior(x, stats):
    p = PRIOR.get(x.get("kind"), 0.22); g, b = stats.get(x["rule"], [0, 0])
    return (p * 6 + g) / (6 + g + b)


def judge(x, s, f, stats, extra):
    """(probability, support, objections, open assumptions, next test)"""
    lo = math.log(prior(x, stats) / (1 - prior(x, stats))); sup, obj, ask = [], [], []
    def up(w, k, t): nonlocal lo; lo += w; sup.append((k, t))
    def down(w, t): nonlocal lo; lo -= w; obj.append(t)
    src = x.get("source")
    if x.get("trace") and src in ("req", "mcp", "net", "llm", "stdin"): up(1.6, "flow", f"a value path from {x['trace'][0][2]}")
    elif src in ("env", "argv", "file"): down(1.1, {"env": "the value comes from the environment, which the operator controls", "argv": "the value comes from the person who runs the program", "file": "the value comes from a local file"}[src])
    elif src == "param": down(0.9, "the value is a parameter and no caller with outside data was seen"); ask.append("a caller passes outside data into this parameter")
    r = x.get("reach")
    if r == "call": up(0.4, "witness", "reachable from an entry point"); ask.append("the outside value survives along that path")
    elif r == "flow": up(0.3, "witness", "the path starts at an entry point")
    elif r == "unreached": down(1.2, "no call path from any entry point")
    if x.get("refuted"): down(2.6, "value analysis: " + x["refuted"])
    if "second method agrees" in x.get("because", []): up(0.7, "second", "another method reports the same lines")
    if x["rule"].startswith("dev-") or x["kind"] == "shape" and re.search(r"other|sibling|elsewhere", x["detail"]): up(0.4, "sibling", "the project itself does it differently elsewhere")
    if any("past security fixes" in b for b in x.get("because", [])): up(0.4, "history", "this file was fixed for security before")
    if x["id"] in extra["relation"]: up(2.0, "relation", "a declared relation is violated here")
    if E.is_test(x["file"]) or E.VENDOR.search(x["file"]): down(1.5, "test, example or vendored code")
    if re.search(r"(?i)nosec|nolint|nosemgrep|noinspection|safe because|trusted", x.get("text", "")): down(0.6, "the author marked it as considered")
    if s and f:
        off = s.lines[min(x["line"], len(s.lines)) - 1]; before = s.nc[f.start:off]
        ids = [w for w in re.findall(r"[A-Za-z_]\w{2,}", x.get("text", "")) if w not in ("return", "const", "self", "this", "sizeof", "NULL", "char", "void", "true", "false", "None")]
        g = [m.group(0) for m in BOUND.finditer(before) if any(re.search(r"\b" + re.escape(w) + r"\b", m.group(0)) for w in ids[:8]) and re.search(r"[<>]=?|valid|check|allow|match|len|size|NULL|null|None|in\b", m.group(0))]
        if g and x["kind"] != "semantic" : down(0.5, f"a condition on the same names comes first: `{g[-1].strip()[:80]}`"); ask.append("that condition does not cover this case")
        if re.search(r"(?i)\bif\s*\(?\s*(?:debug|dev|test|__DEV__|DEBUG|process\.env\.NODE_ENV)", before): down(0.6, "inside a development branch")
        if re.search(r"(?i)test|example|demo|sample|mock", f.name): down(0.7, "the function is a test or a sample by its name")
    else: ask.append("the line belongs to code that runs")
    if extra["count"][x["rule"]] > 40 and x["kind"] != "semantic": down(0.5, f"this rule fires {extra['count'][x['rule']]} times here, so it may describe the project's normal style")
    p = 1 / (1 + math.exp(-lo)); kinds = {k for k, _ in sup}
    if len(kinds) < 3 and x["id"] not in extra["proof"]: p = min(p, 0.64 if len(kinds) < 2 else 0.79)
    st = extra["proof"].get(x["id"])
    if st == "proven": p = 0.98; sup.append(("proof", "a sealed proof was repeated"))
    elif st: p = min(p, 0.3); obj.append(f"the proof attempt ended as {st}")
    else: ask.append("it fails when it is run")
    c = x.get("cwe", ""); t = "build with a sanitizer and send the reduced input: proof.py build --oracle memory" if re.search(r"CWE-(?:1[12]\d|787|125|41[56]|476|190|191|590|762|457|680)\b", c) else "declare the relation and run it: roundtrip.py run" if re.search(r"CWE-(?:694|180|706|682)\b", c) else "write the smallest request that shows it, with an ordinary one as control: proof.py build --oracle logic --control" if x.get("reach") in ("flow", "call") else "find a caller, or mark it as an accepted risk with a reason"
    return round(p, 3), sup, obj, ask[:4], t


def run(repo, d, quiet=True):
    o = E.jload(os.path.join(d, "leads.json"), None)
    if not o: print("run scan first"); return None
    src = {s.rel: s for s in E.load_sources(repo, True)[0]}; stats = E.jload(os.path.join(E.home(), "rule-stats.json"), {})
    proof = PR.states(d)
    rel = {x["id"] for v in E.jload(os.path.join(d, "relations", "relations-result.json"), []) if v.get("status") == "violated" for x in o["leads"] if any(str(v.get(k, "")).endswith(":" + x["func"]) and str(v.get(k, "")).startswith(x["file"]) for k in ("fn", "encode", "decode"))}
    extra = dict(relation=rel, proof=proof, count=collections.Counter(x["rule"] for x in o["leads"]))
    for x in o["leads"]:
        s = src.get(x["file"]); f = next((g for g in s.funcs if g.name == x["func"] and s.line(g.sig_start) <= x["line"] <= s.line(g.end)), None) if s else None
        x["p"], sup, x["objections"], x["assumes"], x["next"] = judge(x, s, f, stats, extra); x["support"] = [t for _, t in sup]; x["signals"] = sorted({k for k, _ in sup})
    o["leads"].sort(key=lambda x: -x["p"]); E.jsave(os.path.join(d, "leads.json"), o)
    if not quiet:
        c = collections.Counter("high" if x["p"] >= 0.8 else "medium" if x["p"] >= 0.5 else "low" for x in o["leads"]); print(f"{len(o['leads'])} leads argued: high {c['high']}, medium {c['medium']}, low {c['low']}")
    return o["leads"]


def main():
    a = sys.argv[1:]
    if not a or a[0] in ("-h", "--help"): print(__doc__); return 2
    d = a[a.index("--out") + 1] if "--out" in a else os.path.abspath(a[0].rstrip("/")) + "-hunt"; d = E.own(d)
    L = run(a[0], d, quiet=False)
    if L is None: return 2
    for x in L[:int(a[a.index("--top") + 1]) if "--top" in a else 20]:
        print(f"\n{x['p']:.2f} {x['id']} {x['rule']} {x['file']}:{x['line']}\n   for:     " + "; ".join(x["support"] or ["nothing beyond the rule itself"]) + "\n   against: " + "; ".join(x["objections"] or ["nothing found"]) + "\n   not shown: " + "; ".join(x["assumes"]) + "\n   next:    " + x["next"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
