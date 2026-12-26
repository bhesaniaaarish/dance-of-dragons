#!/usr/bin/env python3
"""Dance of Dragons MCP server. Author: Aarish Bhesania.

Stdio JSON-RPC MCP server, Python standard library only.
Authorised security review of code you own or are authorised to test.
Local analysis only; no live targets.
"""
import csv
import io
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
with open(os.path.join(HERE, "taxonomy.json"), encoding="utf-8") as fh:
    TAXONOMY = json.load(fh)

FRONTS = [
    "authn/authz and policy evaluation",
    "identity, revocation and crypto",
    "config admission and state machine",
    "consensus, gossip and discovery",
    "serialization and parser differentials",
    "resource exhaustion and amplification",
    "state, ledger and private data",
    "lifecycle, supply chain and dependencies",
    "gateway, API and pre-auth surface",
    "error paths, concurrency and crash loops",
]

DRACARYS = [
    "Reverse every lens: forward becomes backward, checks become bypass hunts",
    "Recheck all 39 taxonomy cells with different agents than first pass",
    "Boundary-value probing: empty, zero, one, max, max-plus-one, duplicate",
    "Longer mutation fuzzing with sanitizers on every parser and codec",
    "Historian full history: all branches and tags, prior-fix sibling hunt",
    "Dependency, vendored and generated code audit",
    "Race and concurrency stress on shared state",
    "Amplification measurement on every entry point",
    "Prediction re-rank; hunt top predicted hotspots first",
    "End with findings or signed completeness statement; never clean on first pass",
]

FORENSIC = [
    "Preserve artifacts with SHA-256 hashes before analysis",
    "Chain of custody: who, when, command, output for every artifact",
    "Timeline reconstruction from commits, tags and logs",
    "Diff forensics: when introduced, prior fixes, sibling paths",
    "Exposure window: first affected version to fix version",
    "Crash and log forensics with raw output retained verbatim",
    "Noise forensics: cluster rejected leads, resurrect wrongly rejected",
    "Evidence chain per finding: file:line, test command, observed output",
]

FINDING_TEMPLATE = """id: F-001
title: <one sentence, what breaks and where>
severity: critical|high|medium|low
cvss: <vector and score>
location: <file:line>
flow: <entrypoint -> ... -> sink, each hop file:line>
invariant_broken: <the rule the code violates>
test: <exact local command that proves it>
observed: <raw output, verbatim>
impact: <concrete consequence>
suggested_fix: <smallest correct change>
forensics: <introduced in, exposure window, prior related fixes>
credit: Aarish Bhesania (finder)
"""


def super_army_plan(args):
    target = args.get("target", "<target>")
    return {
        "target": target,
        "fronts": FRONTS,
        "taxonomy_classes": len(TAXONOMY),
        "roles": ["Coordinator", "Reviewer A forward", "Reviewer B backward",
                  "Reviewer C arithmetic", "Reviewer D lifetime",
                  "Reviewer E checks/reachability", "Historian", "Skeptic",
                  "Reproducer", "Chair", "Scribe", "Reporter"],
        "rules": [
            "Every claim cites file:line",
            "Every finding names an exact local test command",
            "Raw output verbatim, never paraphrased",
            "Proposer and scorer are different agents",
            "Consensus is never a gate; local proof decides",
            "Zero findings fires DRACARYS second wave",
            "Completeness gate must pass before any clean verdict",
        ],
        "invoke": "Dance of Dragons, find 0 day in %s" % target,
    }


def completeness_gate(args):
    text = args.get("matrix_csv", "")
    if not text:
        return {"verdict": "INCOMPLETE", "reason": "no matrix_csv supplied",
                "cells_total": len(TAXONOMY), "coverage_percent": 0.0}
    rows = list(csv.DictReader(io.StringIO(text)))
    total = len(rows)
    checked = sum(1 for r in rows
                  if (r.get("status") or "").strip().lower()
                  in ("checked", "finding", "rejected", "not-applicable"))
    unchecked = [r.get("class_id", "?") for r in rows
                 if (r.get("status") or "").strip().lower()
                 not in ("checked", "finding", "rejected", "not-applicable")]
    pct = round(100.0 * checked / total, 1) if total else 0.0
    return {
        "verdict": "COMPLETE" if total and not unchecked else "INCOMPLETE",
        "cells_total": total, "checked": checked,
        "unchecked": unchecked, "coverage_percent": pct,
    }


def prediction_queue(args):
    files = args.get("files", [])
    signals = ["churn", "complexity", "recent_change", "author_count",
               "trust_boundary_distance", "input_reachability",
               "error_handling_density", "sibling_of_known_cve_or_fix",
               "dependency_age", "test_coverage_gap", "todo_density",
               "unsafe_api_density"]
    queue = []
    for i, name in enumerate(files):
        queue.append({"rank": i + 1, "file": name,
                      "score_signals": signals,
                      "note": "score each signal 0-2, sum, sort descending; "
                              "re-rank live as findings land"})
    return {"queue": queue, "signals": signals,
            "calibration": "compare predicted vs found after each run, "
                           "adjust weights, record lessons"}


def taxonomy(args):
    wanted = (args.get("class_id") or "").strip().upper()
    if wanted:
        for row in TAXONOMY:
            if row["class_id"] == wanted:
                return row
        return {"error": "unknown class_id", "known": [r["class_id"] for r in TAXONOMY]}
    return {"count": len(TAXONOMY), "classes": TAXONOMY}


TOOLS = [
    {"name": "super_army_plan",
     "description": "Super-army audit plan: 10 fronts, roles, rules for a target",
     "inputSchema": {"type": "object", "properties": {
         "target": {"type": "string"}}, "required": ["target"]}},
    {"name": "completeness_gate",
     "description": "Run completeness gate on taxonomy matrix CSV text",
     "inputSchema": {"type": "object", "properties": {
         "matrix_csv": {"type": "string"}}, "required": ["matrix_csv"]}},
    {"name": "prediction_queue",
     "description": "Prediction intelligence: ranked hunt queue signals for files",
     "inputSchema": {"type": "object", "properties": {
         "files": {"type": "array", "items": {"type": "string"}}},
         "required": ["files"]}},
    {"name": "taxonomy",
     "description": "39-class attack taxonomy, optionally one class by id",
     "inputSchema": {"type": "object", "properties": {
         "class_id": {"type": "string"}}}},
    {"name": "dracarys_checklist",
     "description": "DRACARYS second-wave checklist for zero-finding runs",
     "inputSchema": {"type": "object", "properties": {}}},
    {"name": "forensic_checklist",
     "description": "Forensic mode and noise forensics checklist",
     "inputSchema": {"type": "object", "properties": {}}},
    {"name": "finding_note_template",
     "description": "Finding note template with evidence fields",
     "inputSchema": {"type": "object", "properties": {}}},
]

HANDLERS = {
    "super_army_plan": super_army_plan,
    "completeness_gate": completeness_gate,
    "prediction_queue": prediction_queue,
    "taxonomy": taxonomy,
    "dracarys_checklist": lambda a: {"dracarys": DRACARYS},
    "forensic_checklist": lambda a: {"forensic": FORENSIC},
    "finding_note_template": lambda a: {"template": FINDING_TEMPLATE},
}

PROMPTS = [
    {"name": "super_army_audit",
     "description": "Full super-army audit preamble",
     "arguments": [{"name": "target", "required": True}]},
    {"name": "dracarys",
     "description": "DRACARYS second wave after zero findings",
     "arguments": [{"name": "target", "required": True}]},
]

RESOURCES = [
    {"uri": "dod://taxonomy", "name": "39-class attack taxonomy",
     "mimeType": "application/json"},
    {"uri": "dod://finding-template", "name": "Finding note template",
     "mimeType": "text/plain"},
]


def handle(req):
    method = req.get("method", "")
    params = req.get("params") or {}
    if method == "initialize":
        return {"protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}, "prompts": {}, "resources": {}},
                "serverInfo": {"name": "dance-of-dragons", "version": "1.0.0"}}
    if method == "notifications/initialized":
        return None
    if method == "ping":
        return {}
    if method == "tools/list":
        return {"tools": TOOLS}
    if method == "tools/call":
        name = params.get("name", "")
        fn = HANDLERS.get(name)
        if fn is None:
            return {"content": [{"type": "text", "text": "unknown tool: " + name}],
                    "isError": True}
        result = fn(params.get("arguments") or {})
        return {"content": [{"type": "text",
                             "text": json.dumps(result, indent=1)}],
                "isError": False}
    if method == "prompts/list":
        return {"prompts": PROMPTS}
    if method == "prompts/get":
        target = (params.get("arguments") or {}).get("target", "<target>")
        text = ("Dance of Dragons super-army audit of %s. Authorised local "
                "review only. 10 fronts, 39-class matrix, prediction queue "
                "first, every claim file:line, every finding an exact local "
                "test, raw output verbatim, completeness gate before any "
                "clean verdict, zero findings fires DRACARYS." % target)
        return {"messages": [{"role": "user",
                              "content": {"type": "text", "text": text}}]}
    if method == "resources/list":
        return {"resources": RESOURCES}
    if method == "resources/read":
        uri = params.get("uri", "")
        if uri == "dod://taxonomy":
            body = json.dumps(TAXONOMY, indent=1)
        elif uri == "dod://finding-template":
            body = FINDING_TEMPLATE
        else:
            body = "unknown resource"
        return {"contents": [{"uri": uri, "mimeType": "text/plain",
                              "text": body}]}
    return {"error": "method not found: " + method}


def main():
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError:
            continue
        result = handle(req)
        if result is None or "id" not in req:
            continue
        if "error" in result and set(result) == {"error"}:
            resp = {"jsonrpc": "2.0", "id": req["id"],
                    "error": {"code": -32601, "message": result["error"]}}
        else:
            resp = {"jsonrpc": "2.0", "id": req["id"], "result": result}
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main()
