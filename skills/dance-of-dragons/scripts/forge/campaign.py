#!/usr/bin/env python3
"""Decide what a fuzzing campaign should do next, from what it has done.

  campaign.py add LOG_DIR|STATS ... --db FILE      read libFuzzer logs, AFL++ fuzzer_stats and plot_data, jazzer and go logs
  campaign.py advise --db FILE [--budget HOURS]    one decision for each target, and the hours split between them
  campaign.py missing --lcov FILE [--sources DIR]  the functions no input has reached, and the ones just next to reached code

For each target: new edges in the last fifth of the time, the chance that the next input finds something
new (Good and Turing's estimate from inputs seen once), the time since the last find, and what to change:
keep going, add seeds or a dictionary, split the harness, fix a blocking crash or a slow input, or stop. A
target that stopped finding is saturated for this harness. That does not make the code safe, and it says so.

Exit codes: 0 ok, 2 usage, 3 nothing readable."""
from __future__ import annotations

import json
import os
import re
import sys

LIBF = re.compile(r"^#(\d+)\s+(\w+)\s+(?:cov: (\d+) )?(?:ft: (\d+) )?(?:corp: (\d+)/\S+ )?.*?exec/s: (\d+)", re.M)
GOF = re.compile(r"fuzz: elapsed: (?:(\d+)h)?(?:(\d+)m)?([\d.]+)s, execs: (\d+) \((\d+)/sec\)(?:, new interesting: (\d+))?")


def parse(path):
    """One record for one log: series of (execs, found), speed, crashes, trouble."""
    t = open(path, encoding="utf-8", errors="replace").read(); n = os.path.basename(path)
    if n == "fuzzer_stats":
        d = dict(re.findall(r"^(\w+)\s*:\s*(.*?)\s*$", t, re.M)); s = []; p = os.path.join(os.path.dirname(path), "plot_data")
        if os.path.isfile(p):
            head = [x.strip("# \n") for x in open(p).readline().split(",")]
            for l in open(p).read().split("\n")[1:]:
                v = dict(zip(head, [x.strip() for x in l.split(",")]))
                try: s.append((int(float(v.get("total_execs", v.get("execs", v.get("relative_time", 0))) or 0)), int(float(v.get("edges_found", v.get("corpus_count", v.get("paths_total", 0))) or 0))))
                except ValueError: pass
        now, last = int(d.get("last_update", 0) or 0), int(d.get("last_find", d.get("last_path", 0)) or 0)
        return dict(target=d.get("afl_banner") or os.path.basename(os.path.dirname(path)), engine="afl++", execs=int(d.get("execs_done", 0) or 0), speed=float(d.get("execs_per_sec", 0) or 0), found=int(d.get("edges_found", d.get("corpus_count", 0)) or 0), quiet=max(0, now - last) if last else 0, seconds=now - int(d.get("start_time", now) or now), crashes=int(d.get("saved_crashes", d.get("unique_crashes", 0)) or 0), stability=float(re.sub(r"[^\d.]", "", d.get("stability", "100")) or 100), once=int(d.get("pending_favs", 0) or 0), series=s)
    m = [(int(a), b, int(c or 0), int(f or 0), int(e)) for a, b, c, f, _, e in LIBF.findall(t)]
    if m:
        new = [x for x in m if x[1] in ("NEW", "INITED", "REDUCE")]; sp = m[-1][4] or 1
        return dict(target=re.sub(r"\.(?:log|txt)$", "", n), engine="jazzer" if "jazzer" in t.lower() else "libfuzzer", execs=m[-1][0], speed=float(m[-1][4]), found=m[-1][2] or m[-1][3], quiet=(m[-1][0] - (new[-1][0] if new else 0)) / sp, seconds=m[-1][0] / sp, crashes=len(re.findall(r"^SUMMARY: |Test unit written to", t, re.M)), stability=100.0, once=sum(x[1] == "NEW" and x[0] > m[-1][0] / 2 for x in m), slow=len(re.findall(r"slow-unit|Slowest unit", t)), oom=len(re.findall(r"out-of-memory", t)), series=[(x[0], x[2] or x[3]) for x in m])
    m = GOF.findall(t)
    if m:
        at = lambda x: int(x[0] or 0) * 3600 + int(x[1] or 0) * 60 + float(x[2]); s = [(int(x[3]), int(x[5] or 0)) for x in m]; last = next((at(x) for i, x in enumerate(m) if int(x[5] or 0) == int(m[-1][5] or 0)), 0)
        return dict(target=re.sub(r"\.(?:log|txt)$", "", n), engine="go", execs=s[-1][0], speed=float(m[-1][4]), found=s[-1][1], quiet=at(m[-1]) - last, seconds=at(m[-1]), crashes=len(re.findall(r"^\s*--- FAIL", t, re.M)), stability=100.0, once=0, series=s)
    return None


def judge(r):
    s = r["series"]; late = 0.0
    if len(s) >= 3 and s[-1][0] > s[0][0]:
        cut = s[-1][0] - (s[-1][0] - s[0][0]) / 5; before = max([v for e, v in s if e <= cut] or [0]); late = (s[-1][1] - before) / max(1, s[-1][1])
    chance = (r["once"] + 1) / max(1, r["execs"]) if r["execs"] else 1.0; quiet = r["quiet"] / max(1.0, r["seconds"])
    if r["crashes"] and (r.get("blocked") or quiet > 0.3): say, w = "fix or silence the crash it keeps hitting: it hides what lies behind", 0.5
    elif r["execs"] < 10000: say, w = "too early to judge: run it longer", 1.0
    elif r["stability"] < 80: say, w = f"the target does not repeat itself ({r['stability']:.0f} % stable): remove time, threads and global state first", 0.3
    elif r["speed"] < 100: say, w = f"{r['speed']:.0f} runs a second is slow: move setup out of the loop, use smaller inputs, or cut the harness", 0.6
    elif late > 0.02: say, w = "keep going: it still finds new code", 1.6
    elif quiet > 0.5 and r["found"] < 200: say, w = "stuck near the door: add valid seeds, a dictionary or a structured generator", 1.0
    elif quiet > 0.5: say, w = "saturated for this harness: write one for the functions listed by 'missing', then come back", 0.15
    else: say, w = "slowing down: try another engine or value profile on the same corpus", 0.7
    return dict(target=r["target"], late=round(late, 4), chance=chance, quiet=round(quiet, 2), advice=say, weight=w)


def missing(lcov, src):
    out, f, hit, line, cov = [], None, {}, {}, set()
    for l in open(lcov, encoding="utf-8", errors="replace"):
        l = l.strip()
        if l.startswith("SF:"): f, hit, line, cov = l[3:], {}, {}, set()
        elif l.startswith("FN:"): p = l[3:].split(","); line[p[-1]] = int(p[0])
        elif l.startswith("FNDA:"): c, n = l[5:].split(",", 1); hit[n] = int(c)
        elif l.startswith("DA:"): a, b = l[3:].split(",")[:2]; cov.add(int(a)) if int(b) else None
        elif l == "end_of_record" and f and (not src or src in f):
            reached = sorted(line[n] for n in line if hit.get(n))
            out += [dict(file=f, function=n, line=line[n], near=bool(reached) and min(abs(line[n] - x) for x in reached) < 60) for n in line if not hit.get(n)]
    return sorted(out, key=lambda r: (not r["near"], r["file"], r["line"]))


def main():
    a = sys.argv[1:]
    if not a or a[0] in ("-h", "--help"): print(__doc__); return 2
    g = lambda n, d=None: a[a.index(n) + 1] if n in a and a.index(n) + 1 < len(a) else d
    if a[0] == "missing":
        if not g("--lcov"): print("--lcov FILE is needed", file=sys.stderr); return 2
        M = missing(g("--lcov"), g("--sources")); [print(f"  {'next to reached code' if r['near'] else 'far from it':20s} {r['file']}:{r['line']} {r['function']}") for r in M[:60]]; print(f"{len(M)} functions were never reached"); return 0
    if not g("--db"): print("--db FILE is needed", file=sys.stderr); return 2
    try: D = json.load(open(g("--db"), encoding="utf-8"))
    except (OSError, ValueError): D = {}
    if a[0] == "add":
        n = 0
        for p in a[1:a.index("--db")]:
            for f in ([p] if os.path.isfile(p) else [os.path.join(b, x) for b, _, fs in os.walk(p) for x in fs if x == "fuzzer_stats" or x.endswith((".log", ".txt"))]):
                r = parse(f)
                if r: r["series"] = r["series"][:: max(1, len(r["series"]) // 400)] + r["series"][-1:]; D[r["target"]] = r; n += 1
        json.dump(D, open(g("--db"), "w", encoding="utf-8"), indent=1); print(f"{n} logs read, {len(D)} targets known"); return 0 if n else 3
    if a[0] == "advise":
        if not D: print("no target is known yet", file=sys.stderr); return 3
        J = [judge(r) for r in D.values()]; tot = sum(j["weight"] for j in J); h = float(g("--budget", 0) or 0)
        for j in sorted(J, key=lambda j: -j["weight"]): print(f"{j['target']}: {j['advice']}\n    new in the last fifth {j['late']:.1%}, quiet for {j['quiet']:.0%} of the time, chance of news per run about {j['chance']:.1e}" + (f", {h * j['weight'] / tot:.1f} h" if h else ""))
        print("No target here is shown to be safe. A quiet fuzzer has only stopped finding with this harness."); return 0
    print(__doc__); return 2


if __name__ == "__main__":
    sys.exit(main())
