#!/usr/bin/env python3
"""sibling-diff.py REPO [--json]

Twins: two functions that one caller uses, that look alike and take the same kind of arguments. If one
keeps a check that the other lacks, the one that keeps it is the proof of what was meant. Checks compared:
bounds, NULL, length, return value, lock, error path, permission, encoding. No shared caller, no twin."""
from __future__ import annotations

import collections
import itertools
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import engine as E  # noqa: E402
import witness  # noqa: E402

CHECKS = {
    "bounds": r"\bif\b[^;{\n]*(?:<|>)=?[^;{\n]*", "null": r"\b(?:is None|is not None|== *NULL|!= *NULL|== *nil|!= *nil|== *null|!= *null|=== *(?:null|undefined))|\bif\s*\(\s*!\s*\w+\s*\)",
    "length": r"(?i)\bif\b[^;{\n]*(?:len\s*\(|\.length\b|\.size\s*\(|\.len\s*\(|strlen|_len\b|count\b)", "return": r"\bif\b[^;{\n]*\b\w+\s*\([^;{\n]*\)\s*(?:[!=<>]=?|\))", "lock": r"(?i)\b\w*(?:lock|acquire|synchronized|mutex)\w*\b",
    "error": r"\b(?:except|catch|rescue|goto\s+(?:err|fail|out|cleanup)\w*|if\s+err\s*!=\s*nil|\?;)", "permission": r"(?i)\b\w*(?:authori[sz]e|permission|is_?admin|require_?(?:login|role|auth|user)|can_?access|check_?(?:access|owner|tenant))\w*\b", "encoding": r"(?i)\b\w*(?:escape|encode|sanitize|quote)\w*\s*\("}
CHECKS = {k: re.compile(v) for k, v in CHECKS.items()}
CWE = dict(bounds="CWE-787", null="CWE-476", length="CWE-130", error="CWE-755", lock="CWE-667", permission="CWE-862", encoding="CWE-116"); CWE["return"] = "CWE-252"


def words(s): return set(w.lower() for w in re.findall(r"[A-Z]?[a-z]+|[A-Z]+|\d+", s))


def shape(s, f):
    b = s.code[f.start:f.end]; return collections.Counter(re.findall(r"\b[A-Za-z_]\w*(?=\s*\()|\b(?:if|for|while|return|switch)\b", b))


def alike(a, b):
    n = sum((a & b).values()); return n / max(1, max(sum(a.values()), sum(b.values())))


def mine(repo, sources=None):
    src = sources or E.load_sources(repo, False)[0]; fn, call, _ = witness.graph(src); by = collections.defaultdict(set); out, done = [], set()
    for k, cs in call.items():
        for c, _ in cs: by[k].add(c)
    chk = {k: {n for n, rx in CHECKS.items() if rx.search(s.nc, f.start, f.end)} for k, (s, f) in fn.items()}
    sh = {k: shape(s, f) for k, (s, f) in fn.items()}
    for caller, cs in by.items():
        if len(cs) > 60: continue
        for a, b in itertools.combinations(sorted(cs), 2):
            if (a, b) in done or fn[a][0].lang != fn[b][0].lang or a[1] == b[1]: continue
            done.add((a, b)); wa, wb = words(a[1]), words(b[1]); name = len(wa & wb) / max(1, len(wa | wb)); sim = alike(sh[a], sh[b])
            if not (name >= 0.33 and sim >= 0.3 or sim >= 0.7) or fn[a][1].sig.count(",") != fn[b][1].sig.count(","): continue
            for keep, miss in ((a, b), (b, a)):
                gap = chk[keep] - chk[miss]
                if not gap or chk[miss] - chk[keep] or len(gap) > 3: continue
                s, f = fn[miss]; ks, kf = fn[keep]; g = sorted(gap)[0]; m = CHECKS[g].search(ks.nc, kf.start, kf.end)
                out.append(dict(rule="sibling-check-gap", cwe=CWE[g], kind="sibling", file=s.rel, line=s.line(f.sig_start), func=f.name, detail=f"{f.name}() lacks the {', '.join(sorted(gap))} check of its sibling {kf.name}(); both are called by {caller[1]}()",
                                intent=dict(file=ks.rel, line=ks.line(m.start()), text=ks.text_at(m.start())), caller=f"{caller[0]}:{caller[1]}", text=s.text_at(f.sig_start), why="The sibling that keeps the check shows what was meant.", fix="Add the same check, or merge the two.", similarity=round(sim, 2)))
    return out


def main():
    if len(sys.argv) < 2 or sys.argv[1] in ("-h", "--help"): print(__doc__); return 2
    L = mine(sys.argv[1])
    if "--json" in sys.argv: print(json.dumps(L, indent=1))
    else:
        for x in L: print(f"{x['file']}:{x['line']} {x['detail']}\n    kept at {x['intent']['file']}:{x['intent']['line']}  {x['intent']['text'][:110]}")
        print(f"{len(L)} twins with a gap")
    return 1 if L else 0


if __name__ == "__main__":
    sys.exit(main())
