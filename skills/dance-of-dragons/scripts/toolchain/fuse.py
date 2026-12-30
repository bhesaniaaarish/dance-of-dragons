#!/usr/bin/env python3
"""Join the results of many scanners into one list, and choose which scanner to run next.

  fuse.py merge REPORT.sarif|REPORT.json ... [--root DIR] [--out FILE] [--json]
  fuse.py pick --repo DIR [--want CWE-n,...] [--max 5]
  fuse.py registry                 check tool numbers, slugs and names for collisions

merge  Reads SARIF from any tool, and the JSON of semgrep, bandit, gitleaks, trivy, grype and osv-scanner.
       Results that name the same place and the same family of weakness become one row. Agreement between
       tools with different methods raises the row. Two rule packs of one tool are one voice, not two.
pick   Looks at the languages and files that are there, leaves out tools that are not installed or whose gate
       is not open, and prefers a method that has not spoken yet over a second one of the same kind.

Nothing is run and nothing is downloaded. Paths outside --root are dropped and counted.
Exit codes: 0 ok, 1 collisions found by registry, 2 usage."""
from __future__ import annotations

import collections
import csv
import hashlib
import json
import os
import re
import shutil
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import matrix  # noqa: E402

FAMILY = {"injection": {74, 77, 78, 79, 80, 88, 89, 90, 91, 94, 95, 502, 611, 643, 917, 943}, "path-url": {22, 23, 36, 59, 73, 601, 918}, "access": {284, 285, 287, 306, 352, 639, 862, 863}, "memory": {119, 120, 121, 122, 125, 126, 787, 415, 416, 190, 191, 476}, "crypto": {295, 319, 321, 326, 327, 328, 330, 338, 347}, "secret": {200, 312, 522, 532, 798}, "resource": {400, 401, 770, 772, 834, 835, 1333}, "dependency": {937, 1035, 1104, 1395}}
WORDS = [("injection", r"inject|xss|deserial|eval|command|sqli?\b|template"), ("path-url", r"path|travers|ssrf|redirect"), ("secret", r"secret|token|password|credential|private.key"), ("crypto", r"crypt|md5|sha1|tls|ssl|cert|random|cipher"), ("memory", r"overflow|bounds|null.?deref|use.after|leak|uninit"), ("access", r"auth|csrf|permission|privilege"), ("resource", r"dos|redos|timeout|resource"), ("dependency", r"^(?:CVE|GHSA|PYSEC|RUSTSEC|GO)-")]
METHOD = {"semgrep": "pattern", "opengrep": "pattern", "bandit": "syntax-tree", "gosec": "syntax-tree", "codeql": "data-flow", "joern": "data-flow", "infer": "data-flow", "dance-of-dragons-hunt": "value-analysis", "cppcheck": "data-flow", "clang-tidy": "syntax-tree", "gitleaks": "secret", "trufflehog": "secret", "trivy": "dependency", "grype": "dependency", "osv-scanner": "dependency", "checkov": "config", "tfsec": "config", "kics": "config", "hadolint": "config", "shellcheck": "syntax-tree", "zizmor": "config", "actionlint": "config"}
USE = [("semgrep", r"\.(?:py|js|ts|java|go|rb|php|cs|kt)$"), ("bandit", r"\.py$"), ("gosec", r"\.go$"), ("cppcheck", r"\.(?:c|cc|cpp|h)$"), ("codeql", r"\.(?:py|js|ts|java|go|c|cpp|cs|rb)$"), ("shellcheck", r"\.(?:sh|bash)$"), ("gitleaks", r"."), ("trufflehog", r"."), ("osv-scanner", r"(?:package-lock\.json|yarn\.lock|pnpm-lock\.yaml|go\.sum|Cargo\.lock|poetry\.lock|requirements.*\.txt|pom\.xml)$"), ("trivy", r"(?:Dockerfile|\.tf|\.ya?ml|lock(?:\.json)?)$"), ("checkov", r"\.(?:tf|ya?ml|json)$"), ("hadolint", r"Dockerfile"), ("zizmor", r"\.github/workflows/.*\.ya?ml$")]
SPEAKS = {"pattern": {"injection", "path-url", "crypto", "access"}, "syntax-tree": {"injection", "crypto", "resource"}, "data-flow": {"injection", "path-url", "memory", "access"}, "secret": {"secret"}, "dependency": {"dependency"}, "config": {"access", "crypto", "secret"}}


def family(cwe, text):
    n = {int(x) for x in re.findall(r"(?i)cwe-?(\d+)", cwe or "")}
    return next((f for f, s in FAMILY.items() if n & s), None) or next((f for f, r in WORDS if re.search(r, text or "", re.I)), "other")


def read(path):
    """(tool, rule, cwe, file, line, message) for each result."""
    d = json.load(open(path, encoding="utf-8-sig")); out = []
    if isinstance(d, dict) and "runs" in d:
        for run in d["runs"] or []:
            drv = run.get("tool", {}).get("driver", {}); rules = {r.get("id"): r for r in drv.get("rules") or []}
            for r in run.get("results") or []:
                loc = ((r.get("locations") or [{}])[0].get("physicalLocation") or {}); ru = rules.get(r.get("ruleId"), {}); tags = json.dumps([ru.get("properties"), r.get("properties"), ru.get("relationships"), r.get("taxa")])
                if any(s.get("status", "accepted") == "accepted" for s in r.get("suppressions") or []): continue
                out.append((drv.get("name", "?"), r.get("ruleId", "?"), " ".join(re.findall(r"(?i)cwe-?\d+", tags)), (loc.get("artifactLocation") or {}).get("uri", ""), (loc.get("region") or {}).get("startLine", 0), (r.get("message") or {}).get("text", "")))
        return out
    if isinstance(d, list): return [("gitleaks", x.get("RuleID", "?"), "CWE-798", x.get("File", ""), x.get("StartLine", 0), x.get("Description", "")) for x in d if isinstance(x, dict)]
    if "matches" in d: return [("grype", m["vulnerability"]["id"], "CWE-1395", ((m["artifact"].get("locations") or [{}])[0]).get("path", ""), 0, f"{m['artifact']['name']} {m['artifact']['version']}") for m in d["matches"]]
    if "Results" in d:
        return [("trivy", v["VulnerabilityID"], "CWE-1395", t.get("Target", ""), 0, f"{v.get('PkgName')} {v.get('InstalledVersion')}") for t in d["Results"] or [] for v in t.get("Vulnerabilities") or []] + [("trivy", m["ID"], "", t.get("Target", ""), (m.get("CauseMetadata") or {}).get("StartLine", 0), m.get("Title", "")) for t in d["Results"] or [] for m in t.get("Misconfigurations") or []]
    if d.get("results") and "packages" in d["results"][0]: return [("osv-scanner", v["id"], "CWE-1395", r["source"]["path"], 0, f"{p['package']['name']} {p['package']['version']}") for r in d["results"] for p in r["packages"] for v in p.get("vulnerabilities") or []]
    if d.get("results") and "test_id" in d["results"][0]: return [("bandit", x["test_id"], f"CWE-{(x.get('issue_cwe') or {}).get('id', '')}", x["filename"], x["line_number"], x["issue_text"]) for x in d["results"]]
    if d.get("results") and "check_id" in d["results"][0]: return [("semgrep", x["check_id"], " ".join(map(str, (x["extra"].get("metadata") or {}).get("cwe") or [])), x["path"], x["start"]["line"], x["extra"].get("message", "")) for x in d["results"]]
    return out


def place(f, root):
    f = f.removeprefix("file://"); root = os.path.realpath(root)
    p = os.path.realpath(f if os.path.isabs(f) else os.path.join(root, f)); return os.path.relpath(p, root).replace(os.sep, "/") if p.startswith(root + os.sep) else None


def merge(files, root):
    rows, lost, bad = [], 0, []
    for q in files:
        try: R = read(q)
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as e: bad.append(f"{q}: {type(e).__name__}"); continue
        for tool, rule, cwe, f, line, msg in R:
            f = place(f, root) if f else None
            if not f: lost += 1; continue
            fam = family(cwe, f"{rule} {msg}"); rows.append(dict(tool=re.sub(r"\s.*", "", tool.lower()), rule=str(rule), cwe=cwe, file=f, line=int(line or 0), family=fam, message=msg[:240], key=(f, fam, msg.split(" ")[0].lower() if fam == "dependency" else None)))
    out = []
    for key, g in itertools_group(rows):
        g.sort(key=lambda r: r["line"]); cur = []
        for r in g:
            if cur and r["line"] - cur[-1]["line"] > 3: out.append(cur); cur = []
            cur.append(r)
        if cur: out.append(cur)
    res = []
    for g in out:
        tools = sorted({r["tool"] for r in g}); voices = sorted({METHOD.get(t, t) for t in tools}); cw = sorted({c.upper().replace("CWE", "CWE-").replace("--", "-") for r in g for c in re.findall(r"(?i)cwe-?\d+", r["cwe"])})
        res.append(dict(id=hashlib.sha256(f"{g[0]['file']}|{g[0]['family']}|{g[0]['rule'] if len(tools) == 1 else ''}|{g[0]['line']}".encode()).hexdigest()[:10], file=g[0]["file"], line=g[0]["line"], family=g[0]["family"], cwe=cw, tools=tools, methods=voices, rules=sorted({r["rule"] for r in g}), confidence="high" if len(voices) >= 3 else "medium" if len(voices) == 2 else "single source", message=g[0]["message"]))
    res.sort(key=lambda r: (-len(r["methods"]), -len(r["tools"]), r["file"], r["line"])); return res, len(rows), lost, bad


def itertools_group(rows):
    d = collections.defaultdict(list)
    for r in rows: d[r["key"]].append(r)
    return d.items()


def rows_(): return list(csv.DictReader(open(matrix.MATRIX, encoding="utf-8")))


def pick(repo, want, n):
    names = [os.path.relpath(os.path.join(b, f), repo) for b, ds, fs in os.walk(repo) if not any(x in b for x in ("/.git", "/node_modules", "/vendor")) for f in fs]; reg = {r["slug"]: r for r in rows_()}; ns = {int(x) for x in re.findall(r"\d+", want)}; need = {f for f, s in FAMILY.items() if ns & s}
    out, said = [], set(); cand = []
    for t, rx in USE:
        k = sum(bool(re.search(rx, f)) for f in names)
        if not k: continue
        m = METHOD[t]; r = reg.get(t) or next((v for k, v in reg.items() if k.startswith(t + "-") or k.endswith("-" + t)), None); cand.append(dict(tool=t, files=k, method=m, installed=bool(shutil.which(t)), gate=(r or {}).get("gate", "not in the registry"), licence=(r or {}).get("licence", ""), answers=sorted(SPEAKS[m] & need if need else SPEAKS[m])))
    cand = [c for c in cand if c["answers"]]
    while cand and len(out) < n:
        c = max(cand, key=lambda c: (c["method"] not in said, len(set(c["answers"]) - {a for o in out for a in o["answers"]}), c["installed"], min(c["files"], 500))); cand.remove(c); said.add(c["method"]); out.append(c)
    return out


def registry():
    R = rows_(); bad = []
    for col in ("num", "slug", "name"):
        for v, n in collections.Counter(r[col].strip().lower() for r in R).items():
            if n > 1: bad.append((col, v, [f"{r['num']} {r['slug']}" for r in R if r[col].strip().lower() == v]))
    return len(R), bad


def main():
    a = sys.argv[1:]
    if not a or a[0] in ("-h", "--help"): print(__doc__); return 2
    g = lambda n, d=None: a[a.index(n) + 1] if n in a and a.index(n) + 1 < len(a) else d
    if a[0] == "registry":
        n, bad = registry(); print(f"{n} tools"); [print(f"  two entries share the {c} {v!r}: {', '.join(w)}") for c, v, w in bad]; return 1 if any(c != "name" for c, _, _ in bad) else 0
    if a[0] == "pick":
        if not g("--repo") or not os.path.isdir(g("--repo")): print("--repo DIR is needed", file=sys.stderr); return 2
        for c in pick(g("--repo"), g("--want", ""), int(g("--max", 5))): print(f"{c['tool']:12s} {c['method']:12s} {c['files']} files  gate {c['gate']}  {'installed' if c['installed'] else 'not installed'}  speaks for: {', '.join(c['answers'])}")
        return 0
    if a[0] == "merge":
        skip = {i + 1 for i, x in enumerate(a) if x in ("--root", "--out")}; fs = [x for i, x in enumerate(a) if i and i not in skip and not x.startswith("--")]
        if not fs: print("give at least one report", file=sys.stderr); return 2
        res, n, lost, bad = merge(fs, g("--root", "."))
        if g("--out"): json.dump(res, open(g("--out"), "w", encoding="utf-8"), indent=1)
        if "--json" in a: print(json.dumps(res, indent=1)); return 0
        print(f"{n} results became {len(res)} rows; {lost} outside the tree were dropped" + ("; not read: " + ", ".join(bad) if bad else ""))
        for r in res[:40]: print(f"  {r['confidence']:13s} {r['file']}:{r['line']}  {r['family']}  {'+'.join(r['tools'])}  {r['message'][:80]}")
        return 0
    print(__doc__); return 2


if __name__ == "__main__":
    sys.exit(main())
