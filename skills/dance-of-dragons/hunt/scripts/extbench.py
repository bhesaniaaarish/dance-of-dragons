#!/usr/bin/env python3
"""extbench.py SUITE [--kind owasp|juliet] [--split all|dev|holdout] [--tiers AB] [--misses N] [--json] [--max N]

Score the engine on a public suite that its rules were not written from.

  owasp   a checkout of OWASP BenchmarkJava or BenchmarkPython (expectedresults-*.csv)
  juliet  a checkout of the NIST Juliet C and C++ suite (testcases/CWEnnn_...)

benchmark.py scores each rule on its own two examples, so it always looks perfect. This does not.
The split is by hash of the case name: tune on `dev`, report `holdout`. A rule that was tuned while
looking at holdout misses makes the holdout number worthless, so --misses refuses that split.

Prints cases, found, alarms on safe cases, and Youden's J (found rate minus alarm rate: 0 is a coin
toss, 1 is perfect), overall and per category. Local only. Exit 0 scored, 2 usage."""
from __future__ import annotations

import argparse
import collections
import csv
import glob
import hashlib
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import engine as E  # noqa: E402

# A category counts as found only when the lead names a CWE of the same family.
FAMILY = {22: {22, 23, 36, 73}, 78: {77, 78, 88}, 79: {79, 80, 116}, 89: {89, 564}, 90: {90}, 94: {94, 95}, 113: {113}, 209: {209},
          327: {326, 327, 329, 1204}, 328: {327, 328, 916}, 330: {330, 338, 331}, 501: {501}, 502: {502}, 601: {601}, 611: {611, 827, 776}, 614: {614, 1004, 1275, 315},
          643: {643, 91}, 918: {918},
          121: {119, 120, 121, 124, 126, 787, 125, 805, 806, 131, 129, 193, 170, 242, 676, 122}, 415: {415, 416}, 416: {415, 416}, 476: {476, 690, 252}, 401: {401, 772, 775},
          369: {369}, 190: {190, 191, 680, 195, 681}, 134: {134}, 457: {457, 908, 824}, 775: {775, 772, 404, 401}, 404: {404, 772, 775}, 690: {690, 476, 252}, 195: {195, 194, 190, 191, 787, 125, 131, 680, 120, 119, 805},
          252: {252, 253}, 242: {242, 120, 676}, 377: {377, 378, 379}, 680: {680, 190, 131, 122, 787}, 590: {590, 763, 761}, 762: {762, 590, 763}, 843: {843}, 835: {835, 834}, 789: {789, 770, 400}, 400: {400, 770, 789}}
for _k in (122, 124, 126, 127, 193): FAMILY[_k] = FAMILY[121]
FAMILY[191] = FAMILY[190]; FAMILY[194] = FAMILY[196] = FAMILY[195]; FAMILY[197] = FAMILY[190] | {197}; FAMILY[23] = FAMILY[36] = FAMILY[22]


def side(name):
    return "holdout" if int(hashlib.sha256(name.encode()).hexdigest(), 16) % 2 else "dev"


def cwes(lead):
    return {int(x) for x in re.findall(r"CWE-(\d+)", lead.get("cwe") or "")}


def owasp(root, tiers):
    """[(case, category, real, found, rules)] for one OWASP Benchmark checkout."""
    p = sorted(glob.glob(os.path.join(root, "expectedresults-*.csv")))
    if not p: raise SystemExit("no expectedresults-*.csv in " + root)
    want = {r[0].strip(): (r[1].strip(), r[2].strip().lower() == "true", int(r[3])) for r in csv.reader(open(p[-1], encoding="utf-8")) if r and not r[0].startswith("#")}
    leads = collections.defaultdict(list)
    r = E.scan(root, True)
    for x in r["leads"]:
        if x["tier"] in tiers: leads[os.path.splitext(os.path.basename(x["file"]))[0]].append(x)
    out = []
    for c, (cat, real, cwe) in want.items():
        h = [x for x in leads.get(c, []) if cwes(x) & FAMILY.get(cwe, {cwe})]
        out.append((c, cat, real, bool(h), sorted({x["rule"] for x in h})))
    return out


def cases(root, cap, half="all"):
    """Juliet test cases as {name: [files]}. A case that is split over several files stays together."""
    for d in sorted(glob.glob(os.path.join(root, "testcases", "CWE*"))):
        cwe = int(re.match(r"CWE(\d+)", os.path.basename(d)).group(1))
        if cwe not in FAMILY: continue
        g = collections.defaultdict(list)
        for p in glob.glob(os.path.join(d, "**", "*.*"), recursive=True):
            m = re.match(r"(CWE.*_\d+)(?:[a-e]|_bad|_good\w*)?\.(?:c|cpp|h)$", os.path.basename(p))
            if m and not re.search(r"w32|wchar_t", p): g[m.group(1)].append(p)
        names = sorted((n for n in g if half == "all" or side(n) == half), key=lambda n: hashlib.sha256(n.encode()).hexdigest())[:cap]
        for n in names: yield n, cwe, sorted(g[n])


def juliet(root, tiers, cap, half="all"):
    """Each case holds one flawed function and its corrected twins. A lead inside a function whose name
    holds `bad` counts as found; one inside a `good` function counts as an alarm."""
    import shutil
    import tempfile
    out = []
    for n, cwe, fs in cases(root, cap, half):
        with tempfile.TemporaryDirectory() as t:
            for p in fs + glob.glob(os.path.join(root, "testcasesupport", "io.c")): shutil.copy(p, t)
            res = E.scan(t, True)["leads"]
        b = [x for x in res if x["tier"] in tiers and cwes(x) & FAMILY[cwe]]
        good = lambda x: "good" in (x["func"] + x["file"].split("_")[-1]).lower()
        bad = [x for x in b if not good(x) and ("bad" in (x["func"] + x["file"].split("_")[-1]).lower())]
        out.append((n, f"CWE-{cwe}", True, bool(bad), sorted({x["rule"] for x in bad})))
        out.append((n, f"CWE-{cwe}", False, any(good(x) for x in b), sorted({x["rule"] for x in b if good(x)})))
    return out


def tally(rows):
    c = collections.defaultdict(lambda: [0, 0, 0, 0])
    for _, cat, real, hit, _ in rows:
        for k in (cat, "TOTAL"):
            c[k][0 if real else 2] += 1; c[k][1 if real else 3] += hit
    out = {}
    for k, (p, tp, n, fp) in c.items():
        a, b = tp / p if p else 0.0, fp / n if n else 0.0
        out[k] = dict(flawed=p, found=tp, safe=n, alarms=fp, found_rate=round(a, 4), alarm_rate=round(b, 4), youden=round(a - b, 4))
    return out


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("suite"); p.add_argument("--kind", choices=["owasp", "juliet"]); p.add_argument("--split", choices=["all", "dev", "holdout"], default="all")
    p.add_argument("--tiers", default="AB"); p.add_argument("--misses", type=int, default=0); p.add_argument("--json", action="store_true"); p.add_argument("--max", type=int, default=30)
    a = p.parse_args(argv)
    if a.misses and a.split != "dev":
        print("refused: --misses works on --split dev only. Reading holdout misses turns the holdout into a second dev set.", file=sys.stderr); return 2
    kind = a.kind or ("juliet" if os.path.isdir(os.path.join(a.suite, "testcases")) else "owasp")
    rows = juliet(a.suite, a.tiers, a.max, a.split) if kind == "juliet" else owasp(a.suite, a.tiers)
    if a.split != "all": rows = [r for r in rows if side(r[0]) == a.split]
    t = tally(rows)
    if a.json: print(json.dumps(t, indent=1))
    else:
        print(f"{'category':14s} {'flawed':>6s} {'found':>6s} {'safe':>6s} {'alarms':>6s} {'found%':>7s} {'alarm%':>7s} {'J':>6s}   split={a.split} tiers={a.tiers}")
        for k in sorted(t, key=lambda k: (k == "TOTAL", k)):
            v = t[k]; print(f"{k:14s} {v['flawed']:6d} {v['found']:6d} {v['safe']:6d} {v['alarms']:6d} {v['found_rate']:7.1%} {v['alarm_rate']:7.1%} {v['youden']:6.2f}")
    for r in [r for r in rows if r[2] != r[3]][:a.misses]:
        print("miss " if r[2] else "alarm", r[0], r[1], ",".join(r[4]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
