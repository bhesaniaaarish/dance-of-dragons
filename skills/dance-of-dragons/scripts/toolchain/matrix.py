#!/usr/bin/env python3
"""Read, validate and render the toolchain capability matrix.

  matrix.py                 the matrix as a table
  matrix.py --check         validate: 237 rows, unique slugs, valid gates and tiers,
                            a module-page section and an mcp.json entry for every tool
  matrix.py --md            Markdown table for a report appendix
  matrix.py --json          the matrix as JSON
  matrix.py --module MOD    one module only
  matrix.py --tier TIER     one tier only

This script never edits the matrix; it fails when the tree and the matrix disagree.
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import sys

def _skill_root():
    """Walk up to the directory that owns assets/ — works in the repo layout, in a
    standalone skill zip, and in the single-file package under scripts/<half>/."""
    here = os.path.dirname(os.path.abspath(__file__))
    for _ in range(4):
        if os.path.isdir(os.path.join(here, "assets")):
            return here
        parent = os.path.dirname(here)
        if parent == here:
            break
        here = parent
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


SKILL = _skill_root()


def _first_dir_with(name, *candidates):
    """Probe candidate roots: the repo layout, the standalone zip, the single-file package."""
    for cand in candidates:
        if os.path.isfile(os.path.join(cand, name)) or os.path.isdir(os.path.join(cand, name)):
            return cand
    return candidates[0]


BASE = _first_dir_with(
    "capability-matrix.csv",
    os.path.join(SKILL, "assets"),
    os.path.join(SKILL, "assets", "toolchain"),
    SKILL,
)
VENDOR_DIR = _first_dir_with(
    "VENDOR-LOCK.json",
    os.path.join(SKILL, "vendor"),
    os.path.join(SKILL, "vendor", "toolchain"),
    SKILL,
)
MATRIX = os.path.join(BASE, "capability-matrix.csv")
TOOLS_DIR = os.path.join(BASE, "tools")
MCP_MAP = os.path.join(BASE, "mcp.json")
_page_cache = {}


def _page(path):
    if path not in _page_cache:
        try:
            _page_cache[path] = open(path, encoding="utf-8").read()
        except OSError:
            _page_cache[path] = None
    return _page_cache[path]


def _mcp_map():
    try:
        return json.load(open(MCP_MAP, encoding="utf-8")), None
    except OSError:
        return None, None
    except json.JSONDecodeError as exc:
        return None, f"assets/toolchain/mcp.json is not valid JSON ({exc})"


COLUMNS = ["num", "slug", "name", "module", "transport", "tier", "gate",
           "upstream", "licence", "size_kb", "vendored", "pinned_commit", "forbidden",
           "reference"]
GATES = {"G1", "G2", "G3"}
TIERS = {"core", "licensed", "api", "skills"}
TRANSPORTS = {"mcp-stdio", "mcp-http", "cli", "skills"}
MODULES = {"security-testing", "recon-osint", "reverse-engineering", "code-security",
           "ai-mcp-security", "cloud-containers", "web-host", "secrets-sbom",
           "detection-standards", "kali", "engine"}
EXPECTED = 237


def load():
    with open(MATRIX, encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def validate(rows):
    errors, warnings = [], []
    if len(rows) != EXPECTED:
        errors.append(f"expected {EXPECTED} tools, found {len(rows)}")
    seen = set()
    seen_num = set()
    mcp_map, mcp_err = _mcp_map()
    for i, r in enumerate(rows, 2):
        where = f"row {i} ({r.get('slug', '?')})"
        for col in COLUMNS:
            if col not in r:
                errors.append(f"{where}: missing column {col}")
        if r.get("slug") in seen:
            errors.append(f"{where}: duplicate slug")
        seen.add(r.get("slug"))
        if r.get("num") in seen_num:
            errors.append(f"{where}: duplicate id {r.get('num')}")
        seen_num.add(r.get("num"))
        if r.get("gate") not in GATES:
            errors.append(f"{where}: bad gate {r.get('gate')!r}")
        if r.get("tier") not in TIERS:
            errors.append(f"{where}: bad tier {r.get('tier')!r}")
        if r.get("transport") not in TRANSPORTS:
            errors.append(f"{where}: bad transport {r.get('transport')!r}")
        if r.get("module") not in MODULES:
            errors.append(f"{where}: bad module {r.get('module')!r}")
        if not r.get("forbidden"):
            errors.append(f"{where}: no forbidden column value — every tool states its own limit")
        if not r.get("upstream") or r["upstream"] == "UNRESOLVED":
            warnings.append(f"{where}: upstream unresolved — needs toolchain.yaml entry")
        ref = r.get("reference", "")
        rel = ref[len("assets/toolchain/"):] if ref.startswith("assets/toolchain/") else ref
        rel_file, _, anchor = rel.partition("#")
        # A mini build carries the matrix and the catalogue but not the module pages.
        if os.path.isdir(TOOLS_DIR):
            text = _page(os.path.join(BASE, rel_file)) if rel_file else None
            if text is None:
                errors.append(f"{where}: reference page missing ({ref})")
            elif anchor != r.get("slug") or f'<a id="{anchor}"></a>' not in text:
                errors.append(f"{where}: no section for this tool in {rel_file} ({ref})")
            if mcp_map is None:
                errors.append(f"{where}: {mcp_err or 'assets/toolchain/mcp.json missing'}")
            else:
                cfg = mcp_map.get(r.get("slug", ""))
                if not isinstance(cfg, dict):
                    errors.append(f"{where}: no entry in mcp.json")
                else:
                    for key in ("_gate", "_tier", "_forbidden"):
                        if key not in cfg:
                            errors.append(f"{where}: mcp.json lost {key}")
                    if cfg.get("_gate") != r.get("gate"):
                        errors.append(f"{where}: mcp.json gate disagrees with the matrix")
        if os.path.isdir(VENDOR_DIR) and r.get("vendored") == "yes" and not os.path.isfile(
                os.path.join(VENDOR_DIR, "packs", f"{r.get('slug')}.tar.xz")):
            errors.append(f"{where}: bundled source missing from vendor/toolchain/packs")
    return errors, warnings


def emit(rows, as_md, as_json):
    if as_json:
        print(json.dumps(rows, indent=2))
        return
    if as_md:
        print("| # | Tool | Module | Transport | Tier | Gate | Licence | Upstream | Not permitted |")
        print("|---|---|---|---|---|---|---|---|---|")
        for r in rows:
            up = r["upstream"] if r["upstream"] != "UNRESOLVED" else "**unresolved**"
            forb = r.get("forbidden", "").replace("|", "/")
            if len(forb) > 90:
                forb = forb[:87].rstrip() + "…"
            print(f"| {r['num']} | {r['name']} | {r['module']} | `{r['transport']}` | "
                  f"`{r['tier']}` | `{r['gate']}` | `{r['licence']}` | {up} | {forb} |")
        return
    print(f"{'#':<3} {'SLUG':<22} {'MODULE':<22} {'TRANSPORT':<10} {'TIER':<9} {'GATE':<5} LICENCE")
    for r in rows:
        print(f"{r['num']:<3} {r['slug']:<22} {r['module']:<22} {r['transport']:<10} "
              f"{r['tier']:<9} {r['gate']:<5} {r['licence']}")


def main(argv=None):
    ap = argparse.ArgumentParser(prog="matrix.py", description="Capability matrix reader and checker.")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--md", action="store_true")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--module")
    ap.add_argument("--tier")
    args = ap.parse_args(argv)

    if not os.path.isfile(MATRIX):
        print(f"matrix.py: no matrix at {MATRIX}", file=sys.stderr)
        return 2
    rows = load()
    if args.module:
        rows = [r for r in rows if r["module"] == args.module]
    if args.tier:
        rows = [r for r in rows if r["tier"] == args.tier]

    if args.check:
        errors, warnings = validate(load())
        for w in warnings:
            print(f"warn: {w}", file=sys.stderr)
        for e in errors:
            print(f"error: {e}", file=sys.stderr)
        if errors:
            print(f"{len(errors)} error(s)", file=sys.stderr)
            return 1
        print(f"matrix ok: {len(load())} tools, {len(warnings)} warning(s)")
        return 0

    emit(rows, args.md, args.json)
    return 0


if __name__ == "__main__":
    sys.exit(main())
