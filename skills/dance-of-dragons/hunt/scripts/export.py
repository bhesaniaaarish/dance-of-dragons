#!/usr/bin/env python3
"""export.py sarif HUNT_DIR [--out FILE]  |  diff OLD_DIR NEW_DIR  |  roots HUNT_DIR ...  |  h1 REPO ID [--out HUNT_DIR] [--to FILE]

sarif   SARIF 2.1.0 with stable fingerprints and value paths, so other tools open and close the same item
diff    new, gone and still there, by identity and not by line number
roots   one row per root cause across hunts, and the one change that would prevent most of them
h1      a HackerOne report. It is written only for a claim that passed claim.py, and every field comes from
        the claim, the sealed proof or the repository. What is unknown is said, not filled in"""
from __future__ import annotations

import base64
import collections
import glob
import os
import platform
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import claim  # noqa: E402
import engine as E  # noqa: E402

LEVEL = {"A": "error", "B": "warning", "C": "note"}


def leads(d): return E.jload(os.path.join(d, "leads.json"), {}).get("leads", [])


def sarif(d):
    L = leads(d); R = {x["rule"]: x for x in L}; loc = lambda f, l, t=None: dict(physicalLocation=dict(artifactLocation=dict(uri=f, uriBaseId="%SRCROOT%"), region=dict(startLine=max(1, l))), **({"message": {"text": t}} if t else {}))
    res = []
    for x in L:
        r = dict(ruleId=x["rule"], level=LEVEL[x["tier"]], message=dict(text=f"{x['detail']}. {x['why']}"), locations=[loc(x["file"], x["line"])], partialFingerprints={"dod/v1": x["id"]}, rank=float(round(100 * x.get("p", x["score"] / 100), 1)), properties=dict(cwe=x["cwe"], reach=x.get("reach"), objections=x.get("objections", [])))
        if x.get("trace"): r["codeFlows"] = [dict(threadFlows=[dict(locations=[dict(location=loc(t[0], int(t[1]), str(t[2]))) for t in x["trace"]])])]
        if x.get("refuted"): r["suppressions"] = [dict(kind="external", status="underReview", justification=x["refuted"])]
        res.append(r)
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0", "runs": [dict(tool=dict(driver=dict(name="dance-of-dragons-hunt", semanticVersion=version(), rules=[dict(id=k, shortDescription=dict(text=v["why"]), help=dict(text=v["fix"]), properties=dict(tags=["security", *re.findall(r"CWE-\d+", v["cwe"] or "")])) for k, v in sorted(R.items())])), results=res)]}


def version():
    try: return re.search(r"(?m)^version:\s*[\"']?([\d.]+)", open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../SKILL.md"), encoding="utf-8").read()).group(1)
    except (OSError, AttributeError): return "0.0.0"


def diff(a, b):
    A, B = {x["id"]: x for x in leads(a)}, {x["id"]: x for x in leads(b)}; return [B[k] for k in B if k not in A], [A[k] for k in A if k not in B], [B[k] for k in B if k in A]


CHANGE = {"injection": "one safe call for each interpreter (queries, commands, markup, parsing), and a check that refuses the raw one", "access": "one place that decides who may do what, called by the router and not by each handler", "memory": "a length-carrying buffer type in place of pointer and size", "resource": "one reader with a size, depth and time limit in front of every parser", "crypto": "one module for keys, tokens and randomness, with the platform's functions blocked elsewhere", "identity": "one canonical encoding for keys and identities, with a round-trip test", "other": "one checked helper for this shape, and a test that finds new raw uses"}


def roots(ds):
    G = collections.defaultdict(list)
    for d in ds:
        for x in leads(d):
            if x["tier"] in "AB" and not x.get("refuted"): G[(x["rule"], x["cwe"])].append((d, x))
    rows = [dict(rule=k[0], cwe=k[1], places=len(v), hunts=len({d for d, _ in v}), example=f"{v[0][1]['file']}:{v[0][1]['line']}", why=v[0][1]["why"]) for k, v in G.items()]; rows.sort(key=lambda r: (-r["hunts"], -r["places"]))
    f = collections.Counter()
    for r in rows: f[claim.family(r["cwe"])] += r["places"]
    top = f.most_common(1)[0] if f else None
    return rows, dict(change=CHANGE[top[0]], prevents=top[1], of=sum(f.values())) if top else None


H1 = ["Summary", "Affected Asset", "Weakness", "Severity", "Environment", "Steps to Reproduce", "Proof of Concept", "Expected Behaviour", "Actual Behaviour", "Security Impact", "Root Cause", "Supporting Evidence", "Suggested Remediation"]


def h1(repo, d, i):
    x = claim.lead(d, i)
    if not x: return None, "no such lead"
    c = E.jload(claim.path(d, x["id"]), {}); st, no, ask, _ = claim.judge(repo, d, x, c)
    if st != "pass": return None, f"the claim is not ready ({st}): " + "; ".join(no + ask)
    P = next(z for f in glob.glob(os.path.join(d, "proofs", "*.json")) for z in [E.jload(f, {})] if z.get("schema") == "dod.proof.v1" and z.get("id") == x["id"]); s, name = claim.cvss31(c["vector"]); url = E.git(repo, "config", "--get", "remote.origin.url").strip().removesuffix(".git") or "not recorded"
    ver = c.get("version") or next((m.group(1) for f in ("package.json", "pyproject.toml", "Cargo.toml") if os.path.exists(os.path.join(repo, f)) for m in [re.search(r"\"?version\"?\s*[:=]\s*\"([^\"]+)\"", open(os.path.join(repo, f), encoding="utf-8", errors="replace").read())] if m), "not stated in the repository"); data = base64.b64decode(P["input"]); txt = data.decode("utf-8", "replace"); poc = c.get("poc") or txt; out = P["trace"].strip()
    tools = "\n".join(f"  - {k}: {v}" for k, v in (P.get("tools") or {}).items()) if isinstance(P.get("tools"), dict) else str(P.get("tools"))
    B = {
        "Summary": c.get("summary") or f"{x['why']} An attacker with this capability: {c['capability']} can {c['action']}. The boundary crossed is {c['boundary']}.",
        "Affected Asset": f"* Repository: {'/'.join(url.split('/')[-2:])}\n* Repository URL: {url}\n* Affected file: {x['file']}:{x['line']}\n* Affected function: {x['func']}\n* Vulnerable version: {ver}\n* Tested commit: {P['commit'] or 'not recorded'}",
        "Weakness": f"* CWE: {x['cwe']}\n* Vulnerability class: {c.get('class') or claim.family(x['cwe'])}",
        "Severity": f"* Proposed severity: {name}\n* CVSS version: 3.1\n* CVSS vector: {c['vector']}\n* Score: {s}\n* Justification: {c.get('justification') or 'attacker: ' + c['attacker'] + '; harm: ' + c['harm']}",
        "Environment": f"* OS: {platform.platform()}\n* Runtime:\n{tools}\n* Dependencies: {c.get('dependencies') or 'those of the tested commit'}\n* Configuration: {c.get('needs_config') or 'default'}",
        "Steps to Reproduce": c.get("steps") or f"1. Check out commit {P['commit']}.\n2. Build: `{P['recipe'] or 'no build needed'}`.\n3. Save the input below and run `{' '.join(P['command'])}`, with `@@` as its path.\n4. Compare with the output below. The same command with the control input shows ordinary behaviour.",
        "Proof of Concept": f"```\n{poc.rstrip()}\n```\n\nOutput:\n\n```\n{out[:5000]}\n```",
        "Expected Behaviour": c.get("expected") or P["property"], "Actual Behaviour": c.get("actual") or P["signature"],
        "Security Impact": f"{c['harm']}\n\nAffected: {c['victim']}. Prerequisites: {c.get('needs_config') or 'none beyond ' + c['capability']}.", "Root Cause": c.get("root") or x["why"] + "\n\n" + "\n".join(f"`{q['file']}:{q['line']}`\n\n```\n{q['text']}\n```" for q in c["quotes"]),
        "Supporting Evidence": f"* Logs: above\n* Screenshots: none, the proof is text\n* Test output: {P['runs']} of {P['runs']} runs gave the same result, control input included\n* Relevant source references: " + ", ".join(f"{q['file']}:{q['line']}" for q in c["quotes"]) + f"\n* Proof record: sha256 {P['sha256']}", "Suggested Remediation": c.get("remedy") or x["fix"]}
    return f"# {c.get('title') or (x['cwe'] + ' in ' + x['file'] + ' allows ' + c['harm'])}\n\n" + "\n\n".join(f"## {k}\n\n{B[k]}" for k in H1) + "\n", None


def main():
    a = sys.argv[1:]
    if len(a) < 2 or a[0] in ("-h", "--help"): print(__doc__); return 2
    g = lambda n, dflt=None: a[a.index(n) + 1] if n in a else dflt
    for q in {"sarif": a[1:2], "diff": a[1:3], "roots": [x for x in a[1:] if not x.startswith("--")]}.get(a[0], []):
        if os.path.isdir(q): E.own(q)
    if a[0] == "sarif": p = g("--out") or os.path.join(a[1], "leads.sarif"); E.jsave(p, sarif(a[1])); print(p); return 0
    if a[0] == "diff":
        n, gone, same = diff(a[1], a[2]); print(f"{len(n)} new, {len(gone)} gone, {len(same)} still there")
        for t, L in (("new", n), ("gone", gone)): [print(f"  {t} {x['tier']} {x['rule']} {x['file']}:{x['line']}") for x in L if x["tier"] in "AB"]
        return 1 if any(x["tier"] == "A" for x in n) else 0
    if a[0] == "roots":
        R, one = roots([x for x in a[1:] if not x.startswith("--")])
        for r in R[:25]: print(f"{r['places']:4d} places in {r['hunts']} hunts  {r['rule']}  {r['cwe']}  e.g. {r['example']}")
        print("one change: " + (f"{one['change']} (would have prevented {one['prevents']} of {one['of']})" if one else "nothing to prevent")); return 0
    if a[0] == "h1":
        d = g("--out") or os.path.abspath(a[1].rstrip("/")) + "-hunt"; d = E.own(d); t, no = h1(a[1], d, a[2])
        if not t: print("refused:", no); return 3
        os.makedirs(os.path.join(d, "reports"), exist_ok=True); p = g("--to") or os.path.join(d, "reports", a[2] + ".md"); open(p, "w", encoding="utf-8").write(t); print(p); return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
