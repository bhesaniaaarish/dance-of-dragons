#!/usr/bin/env python3
"""Score findings: CVSS v3.1 base score plus a business-context priority.

The CVSS calculation follows the v3.1 specification exactly (FIRST, 2019):
Impact = 6.42 * ISS for Scope Unchanged, 7.52 * (ISS - 0.029) - 3.25 * (ISS - 0.02)^15
for Scope Changed; Exploitability = 8.22 * AV * AC * PR * UI; the sum is capped at
10 and rounded up to one decimal.

Priority combines the severity band with a small business-context file:

  {"internet_facing": true, "regulated": false, "customer_data": true, "crown_jewel": false}

Usage:
  score.py [--dir DIR] [--context ctx.json] [--json]
  score.py --vector "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
"""
from __future__ import annotations

import argparse
import json
import math
import os
import sys

AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
AC = {"L": 0.77, "H": 0.44}
PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.5}
UI = {"N": 0.85, "R": 0.62}
CIA = {"H": 0.56, "L": 0.22, "N": 0.0}

BANDS = [(9.0, "critical"), (7.0, "high"), (4.0, "medium"), (0.1, "low"), (0.0, "info")]


class VectorError(ValueError):
    """Raised for a malformed CVSS vector."""


def _roundup(value: float) -> float:
    scaled = value * 10
    if abs(scaled - round(scaled)) < 1e-9:
        return round(scaled) / 10
    return math.ceil(scaled) / 10


def parse_vector(vector: str) -> dict:
    text = (vector or "").strip()
    if text.startswith("CVSS:3.1/"):
        text = text[len("CVSS:3.1/"):]
    elif text.startswith("CVSS:3.0/"):
        text = text[len("CVSS:3.0/"):]
    parts = {}
    for chunk in text.split("/"):
        if not chunk:
            continue
        key, sep, value = chunk.partition(":")
        if not sep:
            raise VectorError(f"malformed metric: {chunk!r}")
        parts[key.strip().upper()] = value.strip().upper()
    for required in ("AV", "AC", "PR", "UI", "S", "C", "I", "A"):
        if required not in parts:
            raise VectorError(f"missing metric: {required}")
    if parts["S"] not in ("U", "C"):
        raise VectorError("S must be U or C")
    for key, table in (("AV", AV), ("AC", AC), ("UI", UI), ("C", CIA), ("I", CIA), ("A", CIA)):
        if parts[key] not in table:
            raise VectorError(f"{key} has an invalid value: {parts[key]}")
    if parts["PR"] not in PR_UNCHANGED:
        raise VectorError(f"PR has an invalid value: {parts['PR']}")
    return parts


def base_score(vector: str) -> tuple:
    """Return (score, severity_band) for a CVSS v3.1 vector."""
    parts = parse_vector(vector)
    changed = parts["S"] == "C"
    pr = (PR_CHANGED if changed else PR_UNCHANGED)[parts["PR"]]
    iss = 1 - ((1 - CIA[parts["C"]]) * (1 - CIA[parts["I"]]) * (1 - CIA[parts["A"]]))
    if changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
    else:
        impact = 6.42 * iss
    exploitability = 8.22 * AV[parts["AV"]] * AC[parts["AC"]] * pr * UI[parts["UI"]]
    if impact <= 0:
        score = 0.0
    elif changed:
        score = min(1.08 * (impact + exploitability), 10.0)
    else:
        score = min(impact + exploitability, 10.0)
    score = _roundup(score)
    return score, band(score)


def band(score: float) -> str:
    for floor, name in BANDS:
        if score >= floor:
            return name
    return "info"


def priority(severity: str, context: dict) -> tuple:
    """Return (priority, reasons) from a severity band and business context."""
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    level = order.get((severity or "").lower(), 4)
    bump = 0
    reasons = []
    if context.get("crown_jewel"):
        bump += 1
        reasons.append("crown-jewel asset")
    if context.get("internet_facing"):
        bump += 1
        reasons.append("internet facing")
    if context.get("regulated") and level <= 2:
        bump += 1
        reasons.append("regulated data path")
    if context.get("customer_data") and level <= 1:
        bump += 1
        reasons.append("customer data")
    rank = max(0, level - bump)
    if severity == "critical" and context.get("internet_facing"):
        rank = 0
    if severity == "info":
        rank = 4
    return f"P{rank}", reasons


def load_findings(directory: str):
    out = []
    if not os.path.isdir(directory):
        return out
    for name in sorted(os.listdir(directory)):
        path = os.path.join(directory, name, "finding.json")
        if not os.path.isfile(path):
            continue
        try:
            data = json.load(open(path, encoding="utf-8"))
        except (OSError, ValueError) as exc:
            print(f"skip {path}: {exc}", file=sys.stderr)
            continue
        if data.get("status") == "duplicate":
            continue
        out.append(data)
    return out


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="score.py", description="Score findings.")
    parser.add_argument("--dir", default=os.environ.get("EVIDENCE_DIR", "evidence") + "/findings")
    parser.add_argument("--context", default="", help="JSON file with business context")
    parser.add_argument("--vector", default="", help="score a single vector and exit")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    if args.vector:
        try:
            score, severity = base_score(args.vector)
        except VectorError as exc:
            print(f"score.py: {exc}", file=sys.stderr)
            return 2
        print(json.dumps({"vector": args.vector, "base_score": score,
                          "severity": severity}, sort_keys=True))
        return 0

    context = {}
    if args.context:
        try:
            context = json.load(open(args.context, encoding="utf-8"))
        except (OSError, ValueError) as exc:
            print(f"score.py: cannot read context: {exc}", file=sys.stderr)
            return 2

    findings = load_findings(args.dir)
    if not findings:
        print(f"no findings under {args.dir}", file=sys.stderr)
        return 0

    rows = []
    for data in findings:
        severity = (data.get("severity") or "info").lower()
        score, computed = None, None
        vector = data.get("cvss") or ""
        if vector:
            try:
                score, computed = base_score(vector)
            except VectorError as exc:
                print(f"{data.get('id')}: bad vector ({exc})", file=sys.stderr)
        if computed and computed != severity:
            print(f"{data.get('id')}: severity {severity} but vector scores {score} "
                  f"({computed})", file=sys.stderr)
        prio, reasons = priority(severity, context)
        rows.append({"id": data.get("id"), "severity": severity, "score": score,
                     "priority": prio, "asset": data.get("asset"),
                     "title": data.get("title"), "reasons": reasons})

    if args.json:
        print(json.dumps(rows, indent=2, sort_keys=True))
        return 0

    print(f"{'ID':<8} {'SEV':<9} {'CVSS':<5} {'PRIO':<5} {'ASSET':<22} TITLE")
    for row in sorted(rows, key=lambda r: (r["priority"], -(r["score"] or 0))):
        score = f"{row['score']:.1f}" if row["score"] is not None else "-"
        print(f"{row['id']:<8} {row['severity']:<9} {score:<5} {row['priority']:<5} "
              f"{str(row['asset'])[:22]:<22} {row['title']}")
    if context:
        active = [k for k, v in sorted(context.items()) if v]
        print(f"\ncontext: {', '.join(active) if active else 'none set'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
