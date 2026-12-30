#!/usr/bin/env python3
"""super-army-gate.py - completeness gate for a taxonomy review matrix.

Author: Aarish Bhesania
Authorised security work only. Local files only; no network access.

Usage:
    python3 super-army-gate.py MATRIX.csv [--entrypoints ENTRY.csv]
                               [--min-entrypoint-coverage 100]
                               [--supplement FILE | --no-supplement REASON]

Matrix CSV columns (extra columns are allowed):
    class_id,attack_class,...,status,evidence_ref

Entrypoint CSV columns (extra columns are allowed):
    entry_point,trust_level,taxonomy_classes_checked,status,evidence_ref

Valid statuses (both files):
    checked, finding, rejected, not-applicable, unchecked

Taxonomy coverage is the share of matrix cells whose status is not
unchecked. An entry point is covered when its status is not unchecked
and taxonomy_classes_checked is not empty; a not-applicable entry point
needs no classes checked. --entrypoints is mandatory: an omitted
inventory makes the verdict INCOMPLETE, and each entry point's
taxonomy_classes_checked must name only classes present in the bundled
matrix. Duplicate class_id rows are rejected.

Verdict is COMPLETE only when all of the following hold:
    - the matrix has at least one cell and zero unchecked cells;
    - every class of the bundled matrix (assets/super-army-matrix.csv) is
      present; extra rows are allowed, removed classes are not;
    - no example row from the inventory template is left in;
    - entry point coverage meets --min-entrypoint-coverage
      (when an entrypoint file is supplied);
    - every row that is not unchecked, in either file, has a non-empty
      evidence_ref: what was read or run for checked, finding and rejected,
      the reason for not-applicable.

Supplement matrix (assets/os-ai-coverage.csv: OS, AI/MCP and binary rows):
    supply --supplement FILE (a copy of that CSV with status and evidence_ref
    filled in) or --no-supplement "REASON". Neither option, or an empty reason,
    is a usage error (exit 2). With --supplement:
      - a not-assessed or unchecked row blocks completion;
      - unavailable and unsupported pass only with a reason in evidence_ref,
        and are printed as named gaps;
      - every other status needs evidence_ref;
      - a bundled supplement row missing from the file blocks completion
        (rows match on surface, platform, layer and review_class).

Exit codes: 0 complete, 1 incomplete, 2 usage or file error.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
import sys
from collections import Counter
from pathlib import Path

BUNDLED = Path(__file__).resolve().parent.parent / "assets" / "super-army-matrix.csv"
BUNDLED_SUPPLEMENT = Path(__file__).resolve().parent.parent / "assets" / "os-ai-coverage.csv"
BUNDLED_MANIFEST = Path(__file__).resolve().parent.parent / "assets" / "taxonomy-manifest.json"
VALID_STATUSES = ("checked", "finding", "rejected", "not-applicable", "unchecked")
SUPPLEMENT_REQUIRED = ("surface", "platform", "layer", "review_class", "status", "evidence_ref")
SUPPLEMENT_VALID = (
    "checked", "finding", "rejected", "not-applicable", "unchecked",
    "not-assessed", "unavailable", "unsupported",
)
SUPPLEMENT_BLOCKING = ("not-assessed", "unchecked")
SUPPLEMENT_GAP = ("unavailable", "unsupported")
MATRIX_REQUIRED = ("class_id", "attack_class", "status", "evidence_ref", "reviewer")
ENTRYPOINT_REQUIRED = (
    "entry_point",
    "trust_level",
    "taxonomy_classes_checked",
    "status",
    "evidence_ref",
)


class GateError(Exception):
    """Usage or file error; reported on stderr with exit code 2."""


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="super-army-gate.py",
        description=(
            "Completeness gate for a taxonomy review matrix. "
            "Authorised security work only; local files only."
        ),
    )
    parser.add_argument("matrix", metavar="MATRIX.csv", help="taxonomy matrix CSV")
    parser.add_argument(
        "--entrypoints",
        metavar="ENTRY.csv",
        default=None,
        help="entry point inventory CSV (required)",
    )
    parser.add_argument(
        "--min-entrypoint-coverage",
        metavar="PCT",
        type=float,
        default=100.0,
        help="minimum entry point coverage percent, 0 to 100 (default: 100)",
    )
    group = parser.add_mutually_exclusive_group()
    group.add_argument(
        "--supplement",
        metavar="FILE",
        default=None,
        help="filled OS/AI/MCP supplement matrix (copy of assets/os-ai-coverage.csv)",
    )
    group.add_argument(
        "--no-supplement",
        metavar="REASON",
        default=None,
        help="state in words why the supplement matrix is not used",
    )
    parser.add_argument(
        "--repo",
        metavar="DIR",
        default=None,
        help="reviewed tree: every file and line named in evidence_ref must exist there or beside the matrix",
    )
    args = parser.parse_args(argv)
    if not 0.0 <= args.min_entrypoint_coverage <= 100.0:
        parser.error("--min-entrypoint-coverage must be between 0 and 100")
    if args.no_supplement is not None and not args.no_supplement.strip():
        parser.error("--no-supplement needs a non-empty reason")
    return args


def read_csv(path_str: str, required: tuple[str, ...], label: str) -> list[dict[str, str]]:
    path = Path(path_str)
    try:
        handle = path.open("r", encoding="utf-8-sig", newline="")
    except OSError as exc:
        raise GateError(f"{label}: cannot open {path_str}: {exc.strerror or exc}") from exc
    with handle:
        reader = csv.DictReader(handle)
        if reader.fieldnames is None:
            raise GateError(f"{label}: {path_str} is empty or has no header row")
        # Tolerate surrounding whitespace and case in header names.
        header_map = {}
        for raw in reader.fieldnames:
            if raw is not None:
                header_map[raw.strip().lower()] = raw
        missing = [name for name in required if name not in header_map]
        if missing:
            raise GateError(
                f"{label}: {path_str} is missing required column(s): "
                + ", ".join(missing)
                + f" (found: {', '.join(h for h in reader.fieldnames if h)})"
            )
        rows: list[dict[str, str]] = []
        try:
            for line_no, raw_row in enumerate(reader, start=2):
                if None in raw_row:
                    raise GateError(
                        f"{label}: {path_str} line {line_no} has more fields "
                        "than the header row"
                    )
                row = {
                    name: (raw_row.get(header_map[name]) or "").strip()
                    for name in required
                }
                if not any(row.values()):
                    continue  # skip blank lines
                row["_line"] = str(line_no)
                status = row["status"].lower()
                if status not in VALID_STATUSES:
                    raise GateError(
                        f"{label}: {path_str} line {line_no} has invalid status "
                        f"{row['status']!r}; valid statuses: "
                        + ", ".join(VALID_STATUSES)
                    )
                row["status"] = status
                rows.append(row)
        except csv.Error as exc:
            raise GateError(f"{label}: {path_str} is not valid CSV: {exc}") from exc
    return rows


def read_supplement(path_str: str) -> list[dict[str, str]]:
    """Read the OS/AI/MCP supplement matrix: same rows plus status and evidence_ref."""
    path = Path(path_str)
    try:
        handle = path.open("r", encoding="utf-8-sig", newline="")
    except OSError as exc:
        raise GateError(f"supplement: cannot open {path_str}: {exc.strerror or exc}") from exc
    with handle:
        reader = csv.DictReader(handle)
        if reader.fieldnames is None:
            raise GateError(f"supplement: {path_str} is empty or has no header row")
        header_map = {raw.strip().lower(): raw for raw in reader.fieldnames if raw is not None}
        missing = [name for name in SUPPLEMENT_REQUIRED if name not in header_map]
        if missing:
            raise GateError(
                f"supplement: {path_str} is missing required column(s): "
                + ", ".join(missing)
            )
        rows: list[dict[str, str]] = []
        try:
            for line_no, raw_row in enumerate(reader, start=2):
                if None in raw_row:
                    raise GateError(
                        f"supplement: {path_str} line {line_no} has more fields than the header row"
                    )
                row = {name: (raw_row.get(header_map[name]) or "").strip()
                       for name in SUPPLEMENT_REQUIRED}
                if not any(row.values()):
                    continue
                row["_line"] = str(line_no)
                status = row["status"].lower()
                if status not in SUPPLEMENT_VALID:
                    raise GateError(
                        f"supplement: {path_str} line {line_no} has invalid status "
                        f"{row['status']!r}; valid statuses: " + ", ".join(SUPPLEMENT_VALID)
                    )
                row["status"] = status
                rows.append(row)
        except csv.Error as exc:
            raise GateError(f"supplement: {path_str} is not valid CSV: {exc}") from exc
    return rows


def supplement_key(row: dict[str, str]) -> tuple[str, str, str, str]:
    return (
        row["surface"].strip().lower(),
        row["platform"].strip().lower(),
        row["layer"].strip().lower(),
        row["review_class"].strip().lower(),
    )


def require_ids(rows: list[dict[str, str]], field: str, label: str, path_str: str) -> None:
    for row in rows:
        if not row[field]:
            raise GateError(
                f"{label}: {path_str} line {row['_line']} has an empty {field}"
            )


def pct(part: int, total: int) -> float:
    return (100.0 * part / total) if total else 0.0


def duplicate_ids(rows: list[dict[str, str]], field: str) -> list[str]:
    """Class ids / entry points that appear more than once (case-insensitive)."""
    seen: set[str] = set()
    dups: list[str] = []
    for row in rows:
        key = row[field].strip().lower()
        if key in seen:
            dups.append(row[field])
        seen.add(key)
    return dups


def taxonomy_refs_ok(tokens: str, known: set[str]) -> list[str]:
    """Return the tokens in a taxonomy_classes_checked cell that are not known ids."""
    bad: list[str] = []
    for tok in re.split(r"[\s,;]+", tokens.strip()):
        if tok and tok.upper() not in known:
            bad.append(tok)
    return bad


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    try:
        matrix = read_csv(args.matrix, MATRIX_REQUIRED, "matrix")
        require_ids(matrix, "class_id", "matrix", args.matrix)
        bundled = read_csv(str(BUNDLED), MATRIX_REQUIRED, "bundled matrix")
        entrypoints = None
        if args.entrypoints is not None:
            entrypoints = read_csv(args.entrypoints, ENTRYPOINT_REQUIRED, "entrypoints")
            require_ids(entrypoints, "entry_point", "entrypoints", args.entrypoints)
        supplement = None
        if args.supplement is not None:
            supplement = read_supplement(args.supplement)
        bundled_supplement = read_supplement(str(BUNDLED_SUPPLEMENT))
    except GateError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    reasons: list[str] = []
    counts = Counter(row["status"] for row in matrix)
    total_cells = len(matrix)
    unchecked_cells = [row for row in matrix if row["status"] == "unchecked"]
    taxonomy_coverage = pct(total_cells - len(unchecked_cells), total_cells)

    print("Taxonomy matrix")
    print(f"  cells total:       {total_cells}")
    for status in VALID_STATUSES:
        print(f"  {status + ':':<19}{counts.get(status, 0)}")
    print(f"  coverage:          {taxonomy_coverage:.1f}%")
    manifest = hashlib.sha256("\n".join(sorted(r["class_id"].strip().upper() for r in bundled)).encode()).hexdigest()
    print(f"  taxonomy manifest: {len(bundled)} classes, sha256:{manifest[:16]}")
    try:
        man = json.loads(BUNDLED_MANIFEST.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        man = None
    if man is None:
        reasons.append("taxonomy manifest missing: assets/taxonomy-manifest.json")
    elif man.get("sha256") != manifest or int(man.get("classes", -1)) != len(bundled):
        reasons.append("taxonomy manifest mismatch: the bundled matrix is not the versioned manifest")
    else:
        print(f"  taxonomy manifest v{man.get('version', '?')} matches the bundled matrix")

    if total_cells == 0:
        reasons.append("matrix has no taxonomy cells")
    dup_ids = duplicate_ids(matrix, "class_id")
    if dup_ids:
        reasons.append(
            f"{len(dup_ids)} duplicate class_id(s) in the matrix: " + ", ".join(dup_ids)
        )
    if unchecked_cells:
        reasons.append(f"{len(unchecked_cells)} taxonomy cell(s) unchecked")
    present = {row["class_id"].upper() for row in matrix}
    absent = [row for row in bundled if row["class_id"].upper() not in present]
    if absent:
        reasons.append(
            f"{len(absent)} bundled class(es) missing from the matrix: "
            + ", ".join(row["class_id"] for row in absent)
        )

    print()
    print("Unchecked cells")
    if unchecked_cells:
        for row in unchecked_cells:
            label = row["class_id"]
            if row["attack_class"]:
                label += f" ({row['attack_class']})"
            print(f"  - {label} [line {row['_line']}]")
    else:
        print("  none")

    uncovered: list[tuple[dict[str, str], str]] = []
    entrypoint_coverage: float | None = None
    print()
    print("Entry points")
    if entrypoints is None:
        print("  not supplied")
        reasons.append(
            "entry point inventory not supplied: pass --entrypoints FILE"
        )
    else:
        for row in entrypoints:
            if row["status"] == "unchecked":
                uncovered.append((row, "unchecked"))
            elif row["status"] != "not-applicable" and not row["taxonomy_classes_checked"]:
                uncovered.append((row, "no taxonomy classes checked"))
        known_classes = {r["class_id"].strip().upper() for r in bundled}
        bad_refs: list[str] = []
        for row in entrypoints:
            if row["status"] == "not-applicable" or not row["taxonomy_classes_checked"]:
                continue
            for tok in taxonomy_refs_ok(row["taxonomy_classes_checked"], known_classes):
                bad_refs.append(f"{row['entry_point']} -> {tok}")
        if bad_refs:
            reasons.append(
                f"{len(bad_refs)} entry point taxonomy reference(s) name an unknown class: "
                + ", ".join(bad_refs[:12])
            )
        examples = [r for r in entrypoints if r["entry_point"].lower().startswith("example:")]
        if examples:
            reasons.append(f"{len(examples)} example row(s) left in the entry point inventory")
        total_eps = len(entrypoints)
        covered_eps = total_eps - len(uncovered)
        entrypoint_coverage = pct(covered_eps, total_eps)
        print(f"  total:             {total_eps}")
        print(f"  covered:           {covered_eps}")
        print(f"  uncovered:         {len(uncovered)}")
        print(
            f"  coverage:          {entrypoint_coverage:.1f}% "
            f"(minimum required: {args.min_entrypoint_coverage:.1f}%)"
        )
        print()
        print("Uncovered entry points")
        if uncovered:
            for row, why in uncovered:
                label = row["entry_point"]
                if row["trust_level"]:
                    label += f" [trust: {row['trust_level']}]"
                print(f"  - {label}: {why} [line {row['_line']}]")
        else:
            print("  none")
        if entrypoint_coverage < args.min_entrypoint_coverage:
            reasons.append(
                f"entry point coverage {entrypoint_coverage:.1f}% is below "
                f"the {args.min_entrypoint_coverage:.1f}% minimum"
            )

    print()
    print("Supplement matrix (OS, AI/MCP, binary)")
    gaps: list[str] = []
    if args.supplement is None and args.no_supplement is None:
        print("  not supplied")
        reasons.append(
            "supplement matrix not supplied: pass --supplement FILE or --no-supplement REASON"
        )
    elif args.no_supplement is not None:
        print(f"  waived: {args.no_supplement.strip()}")
    else:
        counts_s = Counter(row["status"] for row in supplement)
        print(f"  rows total:        {len(supplement)}")
        for status in SUPPLEMENT_VALID:
            if counts_s.get(status):
                print(f"  {status + ':':<19}{counts_s[status]}")
        blocking = [row for row in supplement if row["status"] in SUPPLEMENT_BLOCKING]
        if blocking:
            reasons.append(f"{len(blocking)} supplement row(s) not-assessed or unchecked")
            for row in blocking:
                print(f"  - blocking: {row['surface']}/{row['platform']}/{row['review_class']} "
                      f"({row['status']}) [line {row['_line']}]")
        no_evidence = [row for row in supplement
                       if row["status"] not in SUPPLEMENT_BLOCKING and not row["evidence_ref"]]
        if no_evidence:
            reasons.append(f"{len(no_evidence)} supplement row(s) lack evidence_ref")
            for row in no_evidence:
                print(f"  - no evidence_ref: {row['surface']}/{row['platform']}/"
                      f"{row['review_class']} ({row['status']}) [line {row['_line']}]")
        for row in supplement:
            if row["status"] in SUPPLEMENT_GAP and row["evidence_ref"]:
                gaps.append(f"{row['surface']}/{row['platform']}/{row['review_class']}: "
                            f"{row['status']} - {row['evidence_ref']}")
        present_s = {supplement_key(row) for row in supplement}
        absent_s = [row for row in bundled_supplement if supplement_key(row) not in present_s]
        if absent_s:
            reasons.append(f"{len(absent_s)} bundled supplement row(s) missing")
            for row in absent_s:
                print(f"  - missing: {row['surface']}/{row['platform']}/{row['review_class']}")
        print("  named gaps (unavailable / unsupported):")
        if gaps:
            for gap in gaps:
                print(f"    - {gap}")
        else:
            print("    none")

    missing_evidence: list[str] = []
    for label, rows, id_field in (
        ("matrix", matrix, "class_id"),
        ("entrypoints", entrypoints or [], "entry_point"),
    ):
        for row in rows:
            if row["status"] != "unchecked" and not row["evidence_ref"]:
                missing_evidence.append(
                    f"{label} {row[id_field]} ({row['status']}) [line {row['_line']}]"
                )
    no_reviewer = [row for row in matrix
                   if row["status"] == "not-applicable" and not row.get("reviewer", "").strip()]
    print()
    print("Not-applicable rows without a reviewer")
    if no_reviewer:
        for row in no_reviewer:
            print(f"  - {row['class_id']} [line {row['_line']}]")
        reasons.append(f"{len(no_reviewer)} not-applicable row(s) have no reviewer")
    else:
        print("  none")

    bad_hash = [row for row in matrix
                if row["evidence_ref"].strip().lower().startswith("sha256:")
                and not re.match(r"^sha256:[0-9a-f]{64}$", row["evidence_ref"].strip(), re.I)]
    if bad_hash:
        for row in bad_hash:
            print(f"  - {row['class_id']}: evidence_ref is not a sha256 hash [line {row['_line']}]")
        reasons.append(f"{len(bad_hash)} evidence_ref value(s) are not a valid sha256 hash")

    if args.repo:
        unreal = []
        places = (Path(args.repo), Path(args.matrix).resolve().parent)
        for label, rows, id_field in (("matrix", matrix, "class_id"), ("entrypoints", entrypoints or [], "entry_point")):
            for row in rows:
                if row["status"] in ("unchecked", "not-applicable") or not row["evidence_ref"]:
                    continue
                named = re.findall(r"([\w@./-]+\.\w{1,8})(?::(\d+))?", row["evidence_ref"])
                if not named and not row["evidence_ref"].lower().startswith("sha256:"):
                    unreal.append((label, row[id_field], "names no file", row["_line"])); continue
                for name, at in named:
                    hit = next((p / name for p in places if (p / name).is_file()), None)
                    if hit is None:
                        unreal.append((label, row[id_field], f"{name} does not exist", row["_line"]))
                    elif at and int(at) > len(hit.read_text(encoding="utf-8", errors="replace").split("\n")):
                        unreal.append((label, row[id_field], f"{name} has no line {at}", row["_line"]))
        print()
        print("Evidence that cannot be found")
        for label, key, why, line in unreal:
            print(f"  - {label} {key}: {why} [line {line}]")
        if unreal:
            reasons.append(f"{len(unreal)} evidence_ref value(s) point to nothing")
        else:
            print("  none")

    print()
    print("Rows without evidence_ref")
    if missing_evidence:
        for item in missing_evidence:
            print(f"  - {item}")
        reasons.append(
            f"{len(missing_evidence)} row(s) lack evidence_ref"
        )
    else:
        print("  none")

    print()
    if reasons:
        print("Verdict: INCOMPLETE")
        for reason in reasons:
            print(f"  - {reason}")
        return 1
    print("Verdict: COMPLETE")
    return 0


if __name__ == "__main__":
    sys.exit(main())
