#!/usr/bin/env python3
"""super-army-gate.py - completeness gate for a taxonomy review matrix.

Author: Aarish Bhesania
Authorised security work only. Local files only; no network access.

Usage:
    python3 super-army-gate.py MATRIX.csv [--entrypoints ENTRY.csv]
                               [--min-entrypoint-coverage 100]

Matrix CSV columns (extra columns are allowed):
    class_id,attack_class,...,status,evidence_ref

Entrypoint CSV columns (extra columns are allowed):
    entry_point,trust_level,taxonomy_classes_checked,status,evidence_ref

Valid statuses (both files):
    checked, finding, rejected, not-applicable, unchecked

Taxonomy coverage is the share of matrix cells whose status is not
unchecked. An entry point is covered when its status is not unchecked
and taxonomy_classes_checked is not empty; a not-applicable entry point
needs no classes checked. When --entrypoints is omitted, the entry
point coverage check is skipped.

Verdict is COMPLETE only when all of the following hold:
    - the matrix has at least one cell and zero unchecked cells;
    - entry point coverage meets --min-entrypoint-coverage
      (when an entrypoint file is supplied);
    - every finding or rejected row, in either file, has a
      non-empty evidence_ref.

Exit codes: 0 complete, 1 incomplete, 2 usage or file error.
"""

from __future__ import annotations

import argparse
import csv
import sys
from collections import Counter
from pathlib import Path

VALID_STATUSES = ("checked", "finding", "rejected", "not-applicable", "unchecked")
MATRIX_REQUIRED = ("class_id", "attack_class", "status", "evidence_ref")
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
        help="entry point inventory CSV (optional)",
    )
    parser.add_argument(
        "--min-entrypoint-coverage",
        metavar="PCT",
        type=float,
        default=100.0,
        help="minimum entry point coverage percent, 0 to 100 (default: 100)",
    )
    args = parser.parse_args(argv)
    if not 0.0 <= args.min_entrypoint_coverage <= 100.0:
        parser.error("--min-entrypoint-coverage must be between 0 and 100")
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


def require_ids(rows: list[dict[str, str]], field: str, label: str, path_str: str) -> None:
    for row in rows:
        if not row[field]:
            raise GateError(
                f"{label}: {path_str} line {row['_line']} has an empty {field}"
            )


def pct(part: int, total: int) -> float:
    return (100.0 * part / total) if total else 0.0


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    try:
        matrix = read_csv(args.matrix, MATRIX_REQUIRED, "matrix")
        require_ids(matrix, "class_id", "matrix", args.matrix)
        entrypoints = None
        if args.entrypoints is not None:
            entrypoints = read_csv(args.entrypoints, ENTRYPOINT_REQUIRED, "entrypoints")
            require_ids(entrypoints, "entry_point", "entrypoints", args.entrypoints)
    except GateError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    counts = Counter(row["status"] for row in matrix)
    total_cells = len(matrix)
    unchecked_cells = [row for row in matrix if row["status"] == "unchecked"]
    taxonomy_coverage = pct(total_cells - len(unchecked_cells), total_cells)

    print("Taxonomy matrix")
    print(f"  cells total:       {total_cells}")
    for status in VALID_STATUSES:
        print(f"  {status + ':':<19}{counts.get(status, 0)}")
    print(f"  coverage:          {taxonomy_coverage:.1f}%")

    reasons: list[str] = []
    if total_cells == 0:
        reasons.append("matrix has no taxonomy cells")
    if unchecked_cells:
        reasons.append(f"{len(unchecked_cells)} taxonomy cell(s) unchecked")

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
        print("  not supplied; entry point coverage check skipped")
    else:
        for row in entrypoints:
            if row["status"] == "unchecked":
                uncovered.append((row, "unchecked"))
            elif row["status"] != "not-applicable" and not row["taxonomy_classes_checked"]:
                uncovered.append((row, "no taxonomy classes checked"))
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

    missing_evidence: list[str] = []
    for label, rows, id_field in (
        ("matrix", matrix, "class_id"),
        ("entrypoints", entrypoints or [], "entry_point"),
    ):
        for row in rows:
            if row["status"] in ("finding", "rejected") and not row["evidence_ref"]:
                missing_evidence.append(
                    f"{label} {row[id_field]} ({row['status']}) [line {row['_line']}]"
                )
    print()
    print("Finding/rejected rows without evidence_ref")
    if missing_evidence:
        for item in missing_evidence:
            print(f"  - {item}")
        reasons.append(
            f"{len(missing_evidence)} finding/rejected row(s) lack evidence_ref"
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
