#!/usr/bin/env python3
"""improve.py - the learning loop that runs after every hunt.

Usage:
    python3 improve.py HUNT_DIR [--note TEXT] [--out FILE] [--json]

HUNT_DIR is a hunt workspace (the <repo>-hunt folder vuln-finder.py writes, or --out).
Reads leads.json, verdicts.jsonl, evidence/ and dracarys.json from it, plus the shared
state in DOD_HOME (rule-stats.json, learned-rules.json). Writes <HUNT_DIR>/learning.md,
appends one record to DOD_HOME/improvement-log.jsonl, and prints the next actions.

What the loop records, per hunt:
  - leads, settled verdicts by status, leads still open (no two agreeing verdicts);
  - rules that produced a confirmed finding (keep, or promote into review-05);
  - rules that were rejected every time (a false-positive candidate to re-read);
  - rules that never fired (a coverage gap to explain, not a pass);
  - a confirmed shape no rule caught (vuln-finder.py learn --file);
  - methods that dracarys recorded as skipped or unavailable.

A hunt that ends with an empty learning.md is a hunt nobody learned from.
Exit codes: 0 ok, 2 usage or missing workspace.
"""
from __future__ import annotations

import collections
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import engine as E  # noqa: E402


def jload(path, default):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def verdicts(d):
    v = collections.defaultdict(list)
    try:
        for ln in open(os.path.join(d, "verdicts.jsonl"), encoding="utf-8"):
            if not ln.strip():
                continue
            x = json.loads(ln)
            v[x["id"]] = [y for y in v[x["id"]] if y["by"] != x["by"]] + [x]
    except (OSError, ValueError):
        pass
    return v


def settled(vs):
    c = collections.Counter(x["status"] for x in vs if x["status"] != "unsure")
    return next((s for s, n in c.most_common(1) if n >= 2), None)


def build(hunt_dir):
    leads = jload(os.path.join(hunt_dir, "leads.json"), {}).get("leads", [])
    v = verdicts(hunt_dir)
    by_rule = collections.defaultdict(lambda: collections.Counter())
    by_status = collections.Counter()
    open_leads = []
    for x in leads:
        s = settled(v.get(x["id"], []))
        if s:
            by_status[s] += 1
            by_rule[x["rule"]][s] += 1
        else:
            open_leads.append(x["id"])
    stats = jload(os.path.join(E.home(), "rule-stats.json"), {})
    learned = jload(os.path.join(E.home(), "learned-rules.json"), [])
    drac = jload(os.path.join(hunt_dir, "dracarys.json"), [])
    skipped = [m.get("method") or m.get("name") or str(m)
               for m in drac if isinstance(m, dict) and str(m.get("status", "")).lower()
               in ("skipped", "unavailable", "not-run")]
    confirmed_rules = sorted(r for r, c in by_rule.items()
                             if c.get("vulnerability") or c.get("bug"))
    rejected_rules = sorted(r for r, c in by_rule.items()
                            if c.get("not-a-defect") and not (c.get("vulnerability") or c.get("bug")))
    fired = {x["rule"] for x in leads}
    never = sorted(r for r in stats if r not in fired)
    return dict(
        hunt_dir=os.path.abspath(hunt_dir), at=int(time.time()),
        leads=len(leads), settled=sum(by_status.values()), open=len(open_leads),
        by_status=dict(by_status), confirmed_rules=confirmed_rules,
        rejected_rules=rejected_rules, never_fired_rules=never[:20],
        learned_rules=len(learned), skipped_methods=skipped,
    )


def actions(r):
    out = []
    if r["open"]:
        out.append(f"close {r['open']} open lead(s): a second reviewer verdict is still missing")
    if r["confirmed_rules"]:
        out.append("promote: confirmed by rule -> " + ", ".join(r["confirmed_rules"][:8])
                   + " (add the shape to references/review-05-target-finder.md)")
    if r["rejected_rules"]:
        out.append("re-read: rejected every time -> " + ", ".join(r["rejected_rules"][:8])
                   + " (false-positive candidate; tighten or retire the rule)")
    if r["never_fired_rules"]:
        out.append("explain: rule(s) that never fired -> " + ", ".join(r["never_fired_rules"][:8])
                   + " (coverage gap to state, not a pass)")
    if r["skipped_methods"]:
        out.append("re-run: methods dracarys marked skipped/unavailable -> "
                   + ", ".join(map(str, r["skipped_methods"][:8])))
    out.append("if a confirmed finding had no rule: vuln-finder.py learn --file rule.json")
    out.append("export the page: vuln-finder.py learn --export learned.md")
    return out


def write_md(r, note, path):
    lines = ["# Learning loop — " + r["hunt_dir"], "",
             f"at: {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(r['at']))}", ""]
    if note:
        lines += ["note: " + note, ""]
    lines += ["| measure | value |", "|---|---|",
              f"| leads | {r['leads']} |", f"| settled verdicts | {r['settled']} |",
              f"| open leads | {r['open']} |"]
    for k, n in sorted(r["by_status"].items()):
        lines.append(f"| verdict: {k} | {n} |")
    lines += [f"| learned rules | {r['learned_rules']} |",
              f"| skipped methods | {len(r['skipped_methods'])} |", "",
              "## Next actions", ""]
    lines += ["- " + a for a in actions(r)]
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")


def main(argv):
    if len(argv) < 2 or argv[1] in ("-h", "--help"):
        print(__doc__)
        return 2
    hunt_dir = os.path.abspath(argv[1])
    if not os.path.isdir(hunt_dir):
        print(f"no hunt workspace at {hunt_dir}")
        return 2
    E.own(hunt_dir)
    note = ""
    out = os.path.join(hunt_dir, "learning.md")
    i = 2
    while i < len(argv):
        if argv[i] == "--note" and i + 1 < len(argv):
            note = argv[i + 1]; i += 2
        elif argv[i] == "--out" and i + 1 < len(argv):
            out = argv[i + 1]; i += 2
        elif argv[i] == "--json":
            print(json.dumps(build(hunt_dir), indent=1)); return 0
        else:
            i += 1
    r = build(hunt_dir)
    write_md(r, note, out)
    log = os.path.join(E.home(), "improvement-log.jsonl")
    os.makedirs(os.path.dirname(log), exist_ok=True)
    with open(log, "a", encoding="utf-8") as f:
        f.write(json.dumps(r) + "\n")
    print(f"learning loop: {r['leads']} leads, {r['settled']} settled, {r['open']} open")
    for a in actions(r):
        print("  - " + a)
    print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
