#!/usr/bin/env python3
"""The next best step of an assessment, and the order in which to fix things.

  advisor.py next [--dir ENGAGEMENT]        what to do now, why, and which command does it
  advisor.py plan [--dir FINDINGS] [--json]  fixes ordered by risk removed for the work, one row per root cause
  advisor.py check [--dir FINDINGS]          contradictions that would embarrass a report

next reads the state of the folder: scope, rollback, inventory, evidence, findings, coverage. It never
suggests a step before the step that must come first, and it only names actions that change nothing on the
target. check looks for a severity that does not fit its vector, a finding with no evidence, an asset
outside the scope, a claim that was retested before it was fixed, and the same weakness told twice.

Exit codes: 0 ok, 1 contradictions found, 2 usage."""
from __future__ import annotations

import collections
import glob
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import score  # noqa: E402

EFFORT = [(r"(?i)header|config|flag|disable|enable|upgrade|update|rotate|version", 1), (r"(?i)valid|encode|escape|parameter|check|limit", 2), (r"(?i)redesign|architect|segment|migrat|replace", 5)]
ORDER = [("scope", ("scope.yaml", "scope.yml", "scope.json"), "Write down what may be touched, by whom and until when.", "scope-init.sh"), ("rollback", ("checkpoints", "checkpoint*", "rollback*"), "Prove that you can go back before anything is run.", "checkpoint.sh"), ("telemetry", ("telemetry*",), "Start recording, so that every action can be shown later.", "telemetry.sh"), ("inventory", ("inventory*", "assets*.csv", "assets*.json"), "List what exists. What is not listed is not covered.", "inventory.sh"), ("evidence", ("evidence",), "Keep the first raw evidence with its digest.", "evidence.sh"), ("findings", ("findings",), "Turn what was seen into findings, each with its evidence.", "finding.sh"), ("coverage", ("coverage*",), "Say which techniques were tested and which were not.", "coverage.sh"), ("report", ("report*",), "Check the findings, then build the report.", "report.sh")]


def front(p):
    """The simple key: value head of a finding, or a JSON finding."""
    t = open(p, encoding="utf-8", errors="replace").read()
    if p.endswith(".json"):
        try: d = json.loads(t); return d if isinstance(d, dict) else {}
        except ValueError: return {}
    m = re.match(r"---\n(.*?)\n---", t, re.S); d = {}
    for l in (m.group(1) if m else t).split("\n"):
        k = re.match(r"([\w-]+)\s*:\s*(.*?)\s*$", l)
        if k and k.group(2): d.setdefault(k.group(1).lower(), k.group(2).strip("\"'"))
    d["_body"] = t; return d


def findings(d):
    r = [d, os.path.join(d, "findings")]; out = []
    for p in sorted({q for b in r + [os.path.join(d, "evidence", "findings")] for e in ("*.md", "*.yaml", "*.yml", "*.json", "F-*/*.json") for q in glob.glob(os.path.join(b, e))}):
        f = front(p)
        if any(k in f for k in ("severity", "cvss", "cvss_vector", "vector")) and ("title" in f or "id" in f): f["_path"] = p; out.append(f)
    return out


def vector(f): return next((m.group(0) for k in ("cvss_vector", "vector", "cvss") for m in [re.search(r"CVSS:3\.[01]/[A-Z:/]+", str(f.get(k, "")))] if m), None)


def base(f):
    v = vector(f)
    try: s = score.base_score(v) if v and hasattr(score, "base_score") else None
    except Exception: s = None
    if isinstance(s, (tuple, list)): s = s[0]
    if isinstance(s, dict): s = s.get("score")
    if s is None: m = re.match(r"[\d.]+", str(f.get("score", f.get("cvss_score", "")))); s = float(m.group(0)) if m else {"critical": 9.5, "high": 8, "medium": 5.5, "low": 2.5}.get(str(f.get("severity", "")).lower(), 0)
    return float(s)


def nxt(d):
    for k, names, why, cmd in ORDER:
        if not any(glob.glob(os.path.join(d, n)) and (not os.path.isdir(glob.glob(os.path.join(d, n))[0]) or os.listdir(glob.glob(os.path.join(d, n))[0])) for n in names): return k, why, f"scripts/defense/{cmd} --help"
    F = findings(d); bad = check(d, F)
    if bad: return "contradictions", f"{len(bad)} statements do not agree with each other.", "scripts/defense/advisor.py check"
    late = [f for f in F if str(f.get("status", "")).lower() in ("open", "draft", "candidate")]
    if late: return "settle", f"{len(late)} findings are still open or drafts: {', '.join(str(f.get('id', os.path.basename(f['_path']))) for f in late[:5])}.", "scripts/defense/finding.sh --help"
    return "close", "Everything has a record. Debrief, then take down what was set up.", "scripts/defense/cleanup.sh --help"


def plan(F):
    G = collections.defaultdict(list)
    for f in F:
        if str(f.get("status", "")).lower() not in ("closed", "fixed", "duplicate", "false-positive", "retested"): G[(str(f.get("cwe") or f.get("category") or f.get("title")).lower(), re.sub(r"\W+", " ", str(f.get("remediation", f.get("fix", "")))).lower()[:60])].append(f)
    out = []
    for (c, _), fs in G.items():
        fix = str(fs[0].get("remediation") or fs[0].get("fix") or "no fix is written yet"); e = max([w for r, w in EFFORT if re.search(r, fix)] or [3]); risk = sum(2 ** (base(f) - 5) for f in fs)
        out.append(dict(root=c, findings=[str(f.get("id", os.path.basename(f["_path"]))) for f in fs], fix=fix[:200], risk=round(risk, 2), effort=e, value=round(risk / e, 2)))
    return sorted(out, key=lambda r: -r["value"])


def check(d, F):
    bad, seen = [], {}; sc = next((open(p, encoding="utf-8", errors="replace").read().lower() for n in ORDER[0][1] for p in glob.glob(os.path.join(d, n))), None)
    for f in F:
        i = str(f.get("id", os.path.basename(f["_path"]))); v, s = vector(f), str(f.get("severity", "")).lower()
        if v:
            b = base(f); band = next((n for lo, n in score.BANDS if b >= lo), "info")
            if s and s in ("critical", "high", "medium", "low", "info") and s != band: bad.append(f"{i}: called {s}, but its vector gives {b} ({band})")
        elif s in ("critical", "high"): bad.append(f"{i}: {s} without a vector")
        ev = f.get("evidence") or f.get("evidence_ref")
        if not ev and not re.search(r"(?i)sha256|evidence/", f.get("_body", "")): bad.append(f"{i}: no evidence is named")
        a = str(f.get("asset", f.get("host", ""))).lower()
        h = re.sub(r"^\w+://|[:/].*$", "", a)
        if sc and h and "." in h and not any(x in sc for x in [h] + ["*." + h.split(".", k)[-1] for k in range(1, h.count(".") + 1)]): bad.append(f"{i}: {h} is not in the scope file")
        fx, rt = str(f.get("fixed_at", "")), str(f.get("retested_at", ""))
        if fx and rt and rt < fx: bad.append(f"{i}: retested on {rt}, before the fix on {fx}")
        k = (re.sub(r"\W+", " ", str(f.get("title", ""))).lower(), a)
        if k in seen and k[0] and str(f.get("status", "")).lower() != "duplicate": bad.append(f"{i}: tells the same as {seen[k]}")
        seen.setdefault(k, i)
    return bad


def main():
    a = sys.argv[1:]
    if not a or a[0] not in ("next", "plan", "check"): print(__doc__); return 2
    d = a[a.index("--dir") + 1] if "--dir" in a else "."
    if not os.path.isdir(d): print("no such folder", file=sys.stderr); return 2
    if a[0] == "next": k, why, cmd = nxt(d); print(f"{k}: {why}\n  {cmd}"); return 0
    F = findings(d)
    if a[0] == "check": b = check(d, F); print("\n".join(b) or f"{len(F)} findings, no contradiction"); return 1 if b else 0
    P = plan(F)
    if "--json" in a: print(json.dumps(P, indent=1)); return 0
    for i, r in enumerate(P, 1): print(f"{i}. {r['root']}  closes {', '.join(r['findings'])}  risk {r['risk']}, work {r['effort']}\n   {r['fix']}")
    print(f"{sum(len(r['findings']) for r in P)} open findings, {len(P)} root causes"); return 0


if __name__ == "__main__":
    sys.exit(main())
