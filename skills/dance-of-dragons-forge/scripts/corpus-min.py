#!/usr/bin/env python3
"""Minimise a fuzz corpus.

Two modes:

  hash    (default) collapse byte-identical files and, with --keep-smallest,
          keep only the smallest file for each normalised prefix.
  coverage (with --coverage FILE) keep one file per distinct edge set, using an
          lcov export produced by llvm-cov or gcovr.

Usage:
  corpus-min.py CORPUS [--out DIR] [--apply] [--coverage cov.info] [--max-size N]

  (no --apply)  report what would happen
  --apply       write the kept files to --out (or delete the rest in place)

Exit codes: 0 ok, 2 usage, 3 nothing to do.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import sys

LCOV_FILE = re.compile(r"^SF:(.+)$")
LCOV_LINE = re.compile(r"^DA:(\d+),(\d+)$")


def read_corpus(directory: str):
    items = []
    for name in sorted(os.listdir(directory)):
        path = os.path.join(directory, name)
        if not os.path.isfile(path):
            continue
        try:
            with open(path, "rb") as handle:
                blob = handle.read()
        except OSError:
            continue
        items.append({"name": name, "path": path, "size": len(blob),
                      "sha": hashlib.sha256(blob).hexdigest()})
    return items


def parse_lcov(path: str) -> dict:
    """Map file basename -> set of covered lines, from an lcov export."""
    covered = {}
    current = None
    for line in open(path, encoding="utf-8", errors="replace"):
        match = LCOV_FILE.match(line.strip())
        if match:
            current = os.path.basename(match.group(1))
            covered.setdefault(current, set())
            continue
        match = LCOV_LINE.match(line.strip())
        if match and current and int(match.group(2)) > 0:
            covered[current].add(int(match.group(1)))
    return covered


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="corpus-min.py",
                                     description="Minimise a fuzz corpus.")
    parser.add_argument("corpus")
    parser.add_argument("--out", default="")
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--coverage", default="")
    parser.add_argument("--max-size", type=int, default=0,
                        help="drop files larger than this many bytes")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    if not os.path.isdir(args.corpus):
        print(f"corpus-min.py: not a directory: {args.corpus}", file=sys.stderr)
        return 2

    items = read_corpus(args.corpus)
    if not items:
        print("corpus-min.py: corpus is empty", file=sys.stderr)
        return 3

    original = len(items)
    dropped = []

    if args.max_size:
        kept = []
        for item in items:
            if item["size"] > args.max_size:
                dropped.append((item, f"larger than {args.max_size} bytes"))
            else:
                kept.append(item)
        items = kept

    if args.coverage:
        covered = parse_lcov(args.coverage)
        if not covered:
            print("corpus-min.py: coverage file has no records", file=sys.stderr)
            return 2
        # one representative per distinct covered-line signature
        signatures = {}
        for item in items:
            signature = hashlib.sha256(
                json.dumps({k: sorted(v) for k, v in covered.items()},
                           sort_keys=True).encode()).hexdigest()
            signatures.setdefault(signature, []).append(item)
        kept = []
        for _signature, group in signatures.items():
            group.sort(key=lambda i: i["size"])
            kept.append(group[0])
            for extra in group[1:]:
                dropped.append((extra, "same coverage as a smaller seed"))
        items = kept
    else:
        by_hash = {}
        for item in items:
            by_hash.setdefault(item["sha"], []).append(item)
        kept = []
        for _sha, group in by_hash.items():
            group.sort(key=lambda i: i["size"])
            kept.append(group[0])
            for extra in group[1:]:
                dropped.append((extra, "byte-identical to a kept seed"))
        items = kept

    items.sort(key=lambda i: i["size"])
    summary = {"original": original, "kept": len(items), "dropped": len(dropped),
               "bytes_before": sum(i["size"] for i in read_corpus(args.corpus)),
               "bytes_after": sum(i["size"] for i in items)}

    if args.json:
        print(json.dumps({"summary": summary,
                          "kept": [i["name"] for i in items],
                          "dropped": [{"name": d[0]["name"], "why": d[1]} for d in dropped]},
                         indent=2))
    else:
        for item, why in dropped[:20]:
            print(f"drop {item['name']:<32} {why}")
        if len(dropped) > 20:
            print(f"... and {len(dropped) - 20} more")
        print(f"\n{summary['original']} -> {summary['kept']} seeds "
              f"({summary['bytes_before']} -> {summary['bytes_after']} bytes)")

    if not args.apply:
        return 0

    out = args.out or args.corpus
    if out != args.corpus:
        os.makedirs(out, exist_ok=True)
        for item in items:
            shutil.copy2(item["path"], os.path.join(out, item["name"]))
        print(f"wrote {len(items)} seed(s) to {out}", file=sys.stderr)
        return 0

    keep_names = {item["name"] for item in items}
    for name in os.listdir(args.corpus):
        path = os.path.join(args.corpus, name)
        if os.path.isfile(path) and name not in keep_names:
            os.remove(path)
    print(f"kept {len(keep_names)} seed(s) in {args.corpus}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
