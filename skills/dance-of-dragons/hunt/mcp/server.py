#!/usr/bin/env python3
"""Dance of Dragons MCP server. Author: Aarish Bhesania.

Stdio JSON-RPC MCP server, Python standard library only.
Authorised security review of code you own or are authorised to test.
Local analysis only; no live targets.
"""
import contextlib
import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL = os.path.dirname(HERE)
with open(os.path.join(HERE, "taxonomy.json"), encoding="utf-8") as fh:
    TAXONOMY = json.load(fh)

# Same fronts, order and names as references/super-army.md section 1.
FRONTS = [
    "F1 Identity and policy", "F2 Config and admission", "F3 Consensus and ordering",
    "F4 Peer-to-peer and discovery", "F5 State and storage", "F6 Lifecycle and supply chain",
    "F7 API and gateway", "F8 Crypto and serialization", "F9 Resource and concurrency",
    "F10 Forensics and variants",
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

with open(os.path.join(SKILL, "assets", "finding-note.yaml"), encoding="utf-8") as fh:
    FINDING_TEMPLATE = fh.read()

_spec = importlib.util.spec_from_file_location(
    "super_army_gate", os.path.join(SKILL, "scripts", "super-army-gate.py"))
GATE = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(GATE)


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
    """The same gate as scripts/super-army-gate.py, so the two can never disagree."""
    out = io.StringIO()
    with tempfile.TemporaryDirectory() as tmp:
        argv = []
        for key, flag in (("matrix_csv", None), ("entrypoints_csv", "--entrypoints"),
                          ("supplement_csv", "--supplement")):
            text = args.get(key)
            if not text:
                continue
            path = os.path.join(tmp, key + ".csv")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(text)
            argv += [flag, path] if flag else [path]
        reason = args.get("no_supplement_reason")
        if reason:
            argv += ["--no-supplement", str(reason)]
        if not args.get("matrix_csv"):
            return {"verdict": "INCOMPLETE", "report": "no matrix_csv supplied"}
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = GATE.main(argv)
    return {"verdict": {0: "COMPLETE", 1: "INCOMPLETE"}.get(code, "ERROR"),
            "report": out.getvalue().replace(tmp + os.sep, "")}


# Weights as in references/prediction-engine.md section 1.
SIGNALS = {"churn_x_complexity": 3, "trust_boundary_distance": 3, "input_reachability": 3,
           "sibling_of_known_cve_or_fix": 3, "recent_change": 2, "error_handling_density": 2,
           "unsafe_api_density": 2, "clone_drift": 2, "test_coverage_gap": 2,
           "author_count": 1, "dependency_age": 1, "todo_density": 1}


def prediction_queue(args):
    result = {"signals_0_to_3_with_weight": SIGNALS,
              "calibration": "compare predicted with found after each run, "
                             "adjust one weight at a time, record why"}
    repo = args.get("repo")
    if repo:
        if not os.path.isdir(repo):
            raise ValueError("repo is not a local folder: %s" % repo)
        run = subprocess.run(
            [sys.executable, os.path.join(SKILL, "scripts", "predict.py"),
             os.path.abspath(repo), "--backtest"],
            capture_output=True, text=True, timeout=900, stdin=subprocess.DEVNULL)
        result["ranking"] = run.stdout
        if run.returncode:
            result["error"] = run.stderr[-1000:]
    elif args.get("files"):
        result["unranked_files"] = args["files"]
        result["note"] = "not ranked: score each signal, or pass repo to rank a local folder"
    else:
        result["note"] = "pass repo (a local folder) for a ranking"
    return result


def taxonomy(args):
    wanted = str(args.get("class_id") or "").strip().upper()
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
         "matrix_csv": {"type": "string"},
         "entrypoints_csv": {"type": "string"},
         "supplement_csv": {"type": "string",
             "description": "filled copy of assets/os-ai-coverage.csv (status, evidence_ref)"},
         "no_supplement_reason": {"type": "string",
             "description": "why the supplement matrix is not used; mutually exclusive with supplement_csv"}},
         "required": ["matrix_csv"]}},
    {"name": "prediction_queue",
     "description": "Rank the files of a local repository by likelihood of a defect, "
                    "with a back-test; without repo, the signals to score by hand",
     "inputSchema": {"type": "object", "properties": {
         "repo": {"type": "string", "description": "path of a local folder"},
         "files": {"type": "array", "items": {"type": "string"}}}}},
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
                "serverInfo": {"name": "dance-of-dragons", "version": "1.1.0"}}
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
        try:
            result = fn(params.get("arguments") or {})
        except Exception as exc:  # a bad argument must not stop the server
            return {"content": [{"type": "text", "text": "%s: %s" % (type(exc).__name__, exc)}],
                    "isError": True}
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
            return {"error": "unknown resource: %s" % uri}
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
        if not isinstance(req, dict):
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
