#!/usr/bin/env bash
# Engagement tree and Markdown report built from the findings on disk.
#
#   report.sh init CLIENT ENGAGEMENT
#   report.sh build [--all]
set -uo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

usage() {
  cat <<'USAGE'
usage: report.sh init CLIENT ENGAGEMENT
       report.sh build [--all]

init   create the evidence tree and the engagement metadata
build  render report.md from findings/, inventory/ and checkpoint.json
       --all also renders duplicates and false positives (default: open only)
USAGE
}

cmd="${1:-}"
[ -n "$cmd" ] || { usage; exit 2; }
shift || true

case "$cmd" in
  -h|--help|help) usage; exit 0 ;;

  init)
    CLIENT="${1:-}"
    ENG="${2:-}"
    [ -n "$CLIENT" ] && [ -n "$ENG" ] || { usage; exit 2; }
    need_evidence_dir
    mkdir -p "$EVIDENCE_DIR/findings" "$EVIDENCE_DIR/telemetry" "$EVIDENCE_DIR/inventory" \
             "$EVIDENCE_DIR/detections" "$EVIDENCE_DIR/lab/state"
    json_write "$EVIDENCE_DIR/engagement.json" \
      "client=$CLIENT" "engagement=$ENG" "created=$(now_utc)" "operator=${USER:-unknown}"
    action report.init "client=$CLIENT" "engagement=$ENG"
    info "engagement tree ready in $EVIDENCE_DIR"
    ;;

  build)
    SHOW_ALL=0
    [ "${1:-}" = "--all" ] && SHOW_ALL=1
    [ -d "$EVIDENCE_DIR/findings" ] || die "no findings directory; run report.sh init first"
    [ -f "$SKILL_DIR/assets/defense/report-template.md" ] || die "report template missing from assets/"
    OUT="$EVIDENCE_DIR/report.md"
    python3 - "$EVIDENCE_DIR" "$SKILL_DIR/assets/defense/report-template.md" "$OUT" "$SHOW_ALL" <<'PY'
import csv
import datetime as dt
import json, os, sys

evidence, template_path, out_path, show_all = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4] == "1"

def read_json(path, default=None):
    try:
        return json.load(open(path, encoding="utf-8"))
    except (OSError, ValueError):
        return default

engagement = read_json(os.path.join(evidence, "engagement.json"), {}) or {}
checkpoint = read_json(os.path.join(evidence, "checkpoint.json"), {}) or {}
findings_dir = os.path.join(evidence, "findings")
findings = []
for name in sorted(os.listdir(findings_dir)) if os.path.isdir(findings_dir) else []:
    data = read_json(os.path.join(findings_dir, name, "finding.json"))
    if not data:
        continue
    if not show_all and data.get("status") in ("duplicate", "false-positive"):
        continue
    findings.append(data)

order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
findings.sort(key=lambda d: (order.get(str(d.get("severity")).lower(), 9),
                             str(d.get("id"))))
counts = {k: sum(1 for f in findings if f.get("severity") == k) for k in order}

inventory = {}
inv_dir = os.path.join(evidence, "inventory")
for name in sorted(os.listdir(inv_dir)) if os.path.isdir(inv_dir) else []:
    path = os.path.join(inv_dir, name)
    if os.path.isfile(path):
        with open(path, encoding="utf-8", errors="replace") as fh:
            inventory[name] = sum(1 for line in fh if line.strip())

coverage_rows = []
coverage_path = os.path.join(evidence, "coverage.csv")
try:
    with open(coverage_path, encoding="utf-8", newline="") as fh:
        coverage_rows = [r for r in csv.DictReader(fh) if any((v or "").strip() for v in r.values())]
except OSError:
    coverage_rows = []

def flag(row, key):
    return (row.get(key) or "").strip().lower() in ("yes", "y", "1", "true", "detected")

ran = [r for r in coverage_rows if flag(r, "executed")]
hit = [r for r in ran if flag(r, "detected")]
untested = len(coverage_rows) - len(ran)
times = sorted(int((r.get("time_to_detect") or "").strip())
               for r in ran if (r.get("time_to_detect") or "").strip().isdigit())
if times:
    mid = len(times) // 2
    median_mttd = times[mid] if len(times) % 2 else (times[mid - 1] + times[mid]) // 2
    mttd_text = f"{median_mttd} s"
else:
    mttd_text = "n/a — no timed detections"

if coverage_rows:
    rate_text = (f"{round(len(hit) * 100 / len(ran))}% ({len(hit)} of {len(ran)})"
                 if ran else "n/a — nothing executed")
    detection_metrics = "\n".join([
        "| Metric | Value | Source |",
        "|---|---|---|",
        f"| Tests recorded | {len(coverage_rows)} | `coverage.csv` |",
        f"| Tests executed | {len(ran)} | `coverage.csv` |",
        f"| Detection rate | {rate_text} | `coverage.csv` |",
        f"| Median MTTD | {mttd_text} | `coverage.csv` |",
        f"| Not tested, by design | {untested} | `coverage.csv` |",
    ])
    gap_rows = ["| Gap | Technique or path | Owner | Fix | Target date |",
                "|---|---|---|---|---|"]
    for row in coverage_rows:
        if flag(row, "executed") and flag(row, "detected"):
            continue
        state = "missed" if flag(row, "executed") else "not run"
        gap_rows.append("| {state} | {tech} on {host} | {owner} | {fix} | |".format(
            state=state,
            tech=(row.get("technique") or "?").replace("|", "/"),
            host=(row.get("host") or "?").replace("|", "/"),
            owner=(row.get("gap_owner") or "unassigned").replace("|", "/"),
            fix=(row.get("rule") or "").replace("|", "/")))
    if len(gap_rows) == 2:
        gap_rows.append("| none | every recorded test was detected | | | |")
    detection_gaps = "\n".join(gap_rows)
else:
    detection_metrics = ("No detection tests were recorded in `coverage.csv`; detection "
                         "coverage was not assessed in this engagement.")
    detection_gaps = ""

template = open(template_path, encoding="utf-8").read()
stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

rows = ["| ID | Severity | Priority | Asset | Title | Status |",
        "|---|---|---|---|---|---|"]
for f in findings:
    rows.append("| {id} | {sev} | {prio} | {asset} | {title} | {status} |".format(
        id=f.get("id", "?"), sev=f.get("severity", "?"),
        prio=f.get("priority") or "P?", asset=str(f.get("asset", "?"))[:40],
        title=str(f.get("title", "")).replace("|", "/"), status=f.get("status", "?")))

detail = []
for f in findings:
    detail.append(f"### {f.get('id')} — {f.get('title')}\n")
    detail.append(f"- **Asset**: {f.get('asset')}")
    detail.append(f"- **Category**: {f.get('category')}")
    detail.append(f"- **Severity**: {f.get('severity')}"
                  + (f" (CVSS {f.get('cvss')})" if f.get("cvss") else ""))
    detail.append(f"- **Status**: {f.get('status')}")
    if f.get("owner"):
        detail.append(f"- **Owner**: {f.get('owner')}")
    detail.append(f"\n**Summary.** {f.get('summary')}\n")
    detail.append(f"**Impact.** {f.get('impact')}\n")
    detail.append(f"**Remediation.** {f.get('remediation')}\n")
    evidence_list = f.get("evidence") or []
    if evidence_list:
        detail.append("**Evidence.** " + ", ".join(f"`{e}`" for e in evidence_list))
    else:
        detail.append("**Evidence.** none recorded — this finding is not reportable yet.")
    refs = f.get("references") or []
    if refs:
        detail.append("**References.** " + ", ".join(refs))
    detail.append("")

inv_rows = ["| File | Records |", "|---|---|"] + [f"| {k} | {v} |" for k, v in inventory.items()]
phases = ", ".join(p.get("name", "?") for p in checkpoint.get("phases", [])) or "none"

body = template
body = body.replace("{{CLIENT}}", str(engagement.get("client", "unknown")))
body = body.replace("{{ENGAGEMENT}}", str(engagement.get("engagement", "unknown")))
body = body.replace("{{GENERATED}}", stamp)
body = body.replace("{{COUNTS}}", ", ".join(f"{k}: {v}" for k, v in counts.items() if v) or "none")
body = body.replace("{{TABLE}}", "\n".join(rows))
body = body.replace("{{DETAIL}}", "\n".join(detail) or "No findings.")
body = body.replace("{{INVENTORY}}", "\n".join(inv_rows) or "No inventory recorded.")
body = body.replace("{{DETECTION_METRICS}}", detection_metrics)
body = body.replace("{{DETECTION_GAPS}}", detection_gaps)
body = body.replace("{{PHASES}}", phases)
body = body.replace("{{STARTED}}", str(checkpoint.get("started", "unknown")))

with open(out_path, "w", encoding="utf-8") as fh:
    fh.write(body)
print(f"wrote {out_path} with {len(findings)} finding(s)")
PY
    RC=$?
    action report.build "rc=$RC" "out=$OUT"
    info "report: $OUT"
    ;;

  *) usage; exit 2 ;;
esac
