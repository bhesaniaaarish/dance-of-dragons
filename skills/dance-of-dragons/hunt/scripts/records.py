#!/usr/bin/env python3
"""records.py show [--json]  |  hunt HUNT_DIR ...  |  suite NAME FILE.json --split dev|holdout [--baseline]  |  timetravel FILE [--cutoff DATE] [--tuning FILE ...]

The record book. Nine measures, defined once in references/metrics.md, computed from records and never typed.
A row that was measured on data used for tuning is marked "seen", and only an unseen row can be a record.
timetravel checks a holdout of real fixes: each entry names a repository, a fix commit, its parent, a date
after the cutoff and what was wrong; an entry that also appears in a tuning file is refused."""
from __future__ import annotations

import json
import os
import re
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import engine as E  # noqa: E402
import improve  # noqa: E402
import proof  # noqa: E402

NINE = [("recall", "share of known defects reported at tier A or B", 1), ("false_alarms", "share of defect-free cases reported at tier A or B", -1), ("youden", "recall minus false alarms", 1), ("proof_pass", "share of proof attempts that a second run repeats", 1), ("precision_settled", "share of settled leads that were real", 1), ("reached", "share of tier A and B leads with a path from an entry point", 1), ("coverage", "share of the exposure that was hunted, not only scanned", 1), ("calibration", "Brier score of the stated probabilities", -1), ("seconds_per_kloc", "machine time for a thousand lines", -1)]


def book(): return os.path.join(E.home(), "records.json")


def add(rows):
    R = E.jload(book(), []); R += [dict(r, at=int(time.time())) for r in rows]; E.jsave(book(), R[-5000:]); return R


def hunt(d):
    import importlib.util
    L = E.jload(os.path.join(d, "leads.json"), {}).get("leads", []); v = improve.verdicts(d); done = [improve.settled(v.get(x["id"], [])) for x in L]; done = [s for s in done if s]
    st = list(proof.states(d).values()); ab = [x for x in L if x["tier"] in "AB"]; c = E.jload(os.path.join(E.home(), "calibration.json"), {})
    s = importlib.util.spec_from_file_location("cells", os.path.join(os.path.dirname(os.path.abspath(__file__)), "cells.py")); C = importlib.util.module_from_spec(s); s.loader.exec_module(C); o = E.jload(C.book(d), {"cells": {}}); D = E.jload(os.path.join(d, "dragon.json"), {})
    q = lambda m, a, b: dict(metric=m, value=round(a / b, 4) if b else None, n=b, on=os.path.basename(d), split="hunt")
    r = [q("proof_pass", st.count("proven"), len(st)), q("precision_settled", sum(s != "not-a-defect" for s in done), len(done)), q("reached", sum(x.get("reach") in ("flow", "call") for x in ab), len(ab))]
    k = [z for z in o["cells"].values() if z.get("present", True)]; r.append(q("coverage", sum(z["exposure"] for z in k if z["state"] == "hunted"), sum(z["exposure"] for z in k)))
    r.append(dict(metric="calibration", value=c.get("brier"), n=c.get("n", 0), on="all hunts", split="hunt")); sec = sum(z["seconds"] for z in D.get("stages", {}).values())
    return r + [dict(metric="seconds_per_kloc", value=round(1000 * sec / D["lines"], 2) if D.get("lines") else None, n=D.get("lines", 0), on=os.path.basename(d), split="hunt")]


def suite(name, f, split, base):
    z = E.jload(f, {}); tp, fn, fp, tn = (z.get("total") or z)["tp"], (z.get("total") or z)["fn"], (z.get("total") or z)["fp"], (z.get("total") or z)["tn"]; r, a = tp / max(1, tp + fn), fp / max(1, fp + tn)
    return [dict(metric=m, value=round(v, 4), n=n, on=name, split=split, baseline=base) for m, v, n in (("recall", r, tp + fn), ("false_alarms", a, fp + tn), ("youden", r - a, tp + fn + fp + tn))]


def show(R):
    out = []
    for m, what, sign in NINE:
        rs = [r for r in R if r["metric"] == m]; seen = {}
        for r in rs: seen[(r["on"], r["split"], bool(r.get("baseline")))] = r
        if not seen: out.append(dict(metric=m, meaning=what, value=None, on="", split="", baseline=None, record=False)); continue
        for (on, sp, b), r in seen.items():
            if b: continue
            base = seen.get((on, sp, True), {}).get("value"); out.append(dict(metric=m, meaning=what, value=r["value"], n=r["n"], on=on, split={"dev": "seen", "all": "seen"}.get(sp, sp), baseline=base, record=sp == "holdout" and base is not None and r["value"] is not None and sign * (r["value"] - base) > 0))
    return out


def timetravel(f, cutoff, tuning):
    T, bad = E.jload(f, []), []; used = " ".join(open(t, encoding="utf-8", errors="replace").read() for t in tuning)
    for i, x in enumerate(T):
        miss = [k for k in ("repo", "fix", "parent", "date", "defect") if not x.get(k)]
        if miss: bad.append(f"entry {i + 1}: no {', '.join(miss)}"); continue
        if not re.fullmatch(r"[0-9a-f]{40}", x["fix"]) or not re.fullmatch(r"[0-9a-f]{40}", x["parent"]): bad.append(f"entry {i + 1}: full commit ids are needed")
        if x["date"] <= cutoff: bad.append(f"entry {i + 1}: {x['date']} is not after {cutoff}")
        if x["fix"] in used or x["repo"] in used: bad.append(f"entry {i + 1}: it is used for tuning")
    return T, bad


def main():
    a = sys.argv[1:]
    if not a or a[0] in ("-h", "--help"): print(__doc__); return 2
    g = lambda n, d=None: a[a.index(n) + 1] if n in a else d
    if a[0] == "hunt": [add(hunt(E.own(d))) for d in a[1:]]
    elif a[0] == "suite": add(suite(a[1], a[2], g("--split", "dev"), "--baseline" in a))
    elif a[0] == "timetravel":
        T, bad = timetravel(a[1], g("--cutoff", "2026-10-31"), a[a.index("--tuning") + 1:] if "--tuning" in a else []); print("\n".join(bad) or f"{len(T)} entries, all after the cutoff and unused"); return 1 if bad else 0
    S = show(E.jload(book(), []))
    if "--json" in a: print(json.dumps(S, indent=1)); return 0
    print("| measure | value | n | on | data | baseline | record |\n|---|---|---|---|---|---|---|")
    for r in S: print(f"| {r['metric']} | {'not measured' if r['value'] is None else r['value']} | {r.get('n', '')} | {r['on']} | {r['split']} | {'' if r['baseline'] is None else r['baseline']} | {'yes' if r['record'] else ''} |")
    return 0


if __name__ == "__main__":
    sys.exit(main())
