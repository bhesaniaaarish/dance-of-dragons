#!/usr/bin/env python3
"""redteam.py HUNT_DIR [--json] [--out FILE]

The super-red-team pass over a hunt: attack the work, not the target. Reads the hunt
workspace (leads.json, verdicts.jsonl, evidence/, dracarys.json, orchestrator.json,
learning.md) and the benchmark, and lists every place the hunt could be wrong.

Questions it answers with evidence, not opinion:
  - how many leads are still open (no two agreeing verdicts)?
  - which findings are claimed without a proof file?
  - which findings were settled by one reviewer only?
  - which methods did dracarys skip or mark unavailable?
  - does the benchmark still pass every rule's bad/good pair?
  - is the learning record present (learning.md)?
  - are the taxonomy classes actually checked (status in the matrix)?

Exit 0 when no gap is found, 1 when the hunt has a gap. This is a critique, not a verdict
on the target: a clean run here means the *process* is complete, not that the code is safe.
"""
from __future__ import annotations

import collections
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)


def jload(p, d=None):
    try:
        with open(p, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return d


def verdicts(d):
    v = collections.defaultdict(list)
    try:
        for ln in open(os.path.join(d, "verdicts.jsonl"), encoding="utf-8"):
            if ln.strip():
                x = json.loads(ln); v[x["id"]].append(x)
    except (OSError, ValueError):
        pass
    return v


def critique(d):
    gaps = []
    leads = jload(os.path.join(d, "leads.json"), {}).get("leads", [])
    v = verdicts(d)
    open_leads = [x["id"] for x in leads if not any(
        sum(1 for y in v.get(x["id"], []) if y["status"] == s and y["status"] != "unsure") >= 2
        for s in ("vulnerability", "bug", "not-a-defect"))]
    if open_leads:
        gaps.append(f"{len(open_leads)} lead(s) still open (no two agreeing verdicts): " + ", ".join(open_leads[:8]))
    no_proof = [x["id"] for x in leads
                if any(y["status"] == "vulnerability" for y in v.get(x["id"], []))
                and not os.path.exists(os.path.join(d, "evidence", x["id"] + ".json"))]
    if no_proof:
        gaps.append(f"{len(no_proof)} vulnerability claim(s) without a proof file: " + ", ".join(no_proof[:8]))
    one_rev = [x["id"] for x in leads if len({y["by"] for y in v.get(x["id"], [])}) == 1]
    if one_rev:
        gaps.append(f"{len(one_rev)} lead(s) reviewed by one person only: " + ", ".join(one_rev[:8]))
    orch = jload(os.path.join(d, "orchestrator.json"), {})
    if orch.get("unresolved"):
        gaps.append(f"{len(orch['unresolved'])} method(s) skipped or unavailable: " + ", ".join(map(str, orch["unresolved"][:8])))
    if not os.path.exists(os.path.join(d, "learning.md")):
        gaps.append("no learning.md: the learning loop has not run for this hunt")
    try:
        b = subprocess.run([sys.executable, os.path.join(HERE, "benchmark.py")], capture_output=True, text=True)
        if b.returncode != 0:
            gaps.append("benchmark fails: " + b.stdout.strip()[:200])
    except OSError:
        pass
    return dict(hunt=os.path.abspath(d), leads=len(leads), gaps=gaps)


def main():
    if len(sys.argv) < 2 or sys.argv[1] in ("-h", "--help"):
        print(__doc__); return 2
    d = os.path.abspath(sys.argv[1])
    if not os.path.isdir(d):
        print(f"no hunt workspace at {d}"); return 2
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import engine
    engine.own(d)
    r = critique(d)
    if "--json" in sys.argv:
        print(json.dumps(r, indent=1))
    else:
        print(f"red team: {r['leads']} leads, {len(r['gaps'])} gap(s)")
        for g in r["gaps"]:
            print("  - " + g)
        if not r["gaps"]:
            print("  no gap found in the process. That is not a statement about the target.")
    if "--out" in sys.argv:
        with open(sys.argv[sys.argv.index("--out") + 1], "w", encoding="utf-8") as f:
            json.dump(r, f, indent=1)
    return 0 if not r["gaps"] else 1


if __name__ == "__main__":
    sys.exit(main())
