#!/usr/bin/env python3
"""Collapse duplicate findings.

Fingerprint = sha256(normalised title + asset + category). Two findings with the
same fingerprint are one finding: the earliest id is canonical, the rest are
marked `status: duplicate` with `duplicate_of` set and listed in the canonical
finding's `duplicates` array.

Usage:
  dedupe.py [--dir DIR] [--apply] [--check] [--json]

  (no flag)  report duplicate groups, change nothing
  --apply    rewrite the findings so the group is collapsed
  --check    exit 1 if any duplicate group exists (use before sending a report)

Exit codes: 0 clean or applied, 1 duplicates found with --check, 2 usage.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys

PUNCT = re.compile(r"[^a-z0-9 ]+")
SPACE = re.compile(r"\s+")


def normalise(text: str) -> str:
    text = (text or "").lower()
    text = PUNCT.sub(" ", text)
    return SPACE.sub(" ", text).strip()


def fingerprint(data: dict) -> str:
    parts = [
        normalise(data.get("title", "")),
        normalise(data.get("asset", "")),
        normalise(data.get("category", "")),
    ]
    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()[:16]


def load(findings_dir: str):
    out = []
    if not os.path.isdir(findings_dir):
        return out
    for name in sorted(os.listdir(findings_dir)):
        path = os.path.join(findings_dir, name, "finding.json")
        if not os.path.isfile(path):
            continue
        try:
            data = json.load(open(path, encoding="utf-8"))
        except (OSError, ValueError) as exc:
            print(f"skip {path}: {exc}", file=sys.stderr)
            continue
        out.append((path, data))
    return out


def group(records):
    buckets = {}
    for path, data in records:
        if data.get("status") == "duplicate":
            continue
        buckets.setdefault(fingerprint(data), []).append((path, data))
    return {key: items for key, items in buckets.items() if len(items) > 1}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="dedupe.py", description="Collapse duplicate findings.")
    parser.add_argument("--dir", default=os.environ.get("EVIDENCE_DIR", "evidence") + "/findings")
    parser.add_argument("--apply", action="store_true", help="rewrite findings")
    parser.add_argument("--check", action="store_true", help="exit 1 if duplicates exist")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    records = load(args.dir)
    if not records:
        print(f"no findings under {args.dir}", file=sys.stderr)
        return 0

    groups = group(records)
    total = sum(len(items) - 1 for items in groups.values())

    if args.json:
        payload = [
            {"fingerprint": key,
             "canonical": sorted(items, key=lambda r: r[1].get("id", ""))[0][1].get("id"),
             "duplicates": [d.get("id") for _, d in sorted(items, key=lambda r: r[1].get("id", ""))[1:]],
             "title": items[0][1].get("title")}
            for key, items in groups.items()
        ]
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        for key, items in sorted(groups.items(), key=lambda kv: kv[0]):
            items = sorted(items, key=lambda r: r[1].get("id", ""))
            canonical = items[0][1]
            print(f"{key}  {canonical.get('id')}  {canonical.get('title')}")
            for _, dup in items[1:]:
                print(f"          dup {dup.get('id')}  {dup.get('severity')}  {dup.get('asset')}")
        if total:
            print(f"\n{total} duplicate finding(s) in {len(groups)} group(s)")
        else:
            print("no duplicates")

    if args.check:
        return 1 if total else 0
    if not args.apply:
        return 0

    changed = 0
    for _, items in groups.items():
        items = sorted(items, key=lambda r: r[1].get("id", ""))
        canonical_path, canonical = items[0]
        dup_ids = [d.get("id") for _, d in items[1:] if d.get("id")]
        merged = list(dict.fromkeys(list(canonical.get("duplicates") or []) + dup_ids))
        canonical["duplicates"] = merged
        json.dump(canonical, open(canonical_path, "w", encoding="utf-8"), indent=2, sort_keys=True)
        changed += 1
        for path, dup in items[1:]:
            dup["status"] = "duplicate"
            dup["duplicate_of"] = canonical.get("id")
            json.dump(dup, open(path, "w", encoding="utf-8"), indent=2, sort_keys=True)
            changed += 1
    print(f"applied: {changed} finding file(s) updated")
    return 0


if __name__ == "__main__":
    sys.exit(main())
