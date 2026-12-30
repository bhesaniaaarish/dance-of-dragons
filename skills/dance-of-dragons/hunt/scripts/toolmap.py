#!/usr/bin/env python3
"""toolmap.py REPO [--json]  |  pin REPO FILE  |  verify REPO FILE

Every tool that a model can call in this tree, and what the tools can do together. One tool may be
harmless and three of them a leak: text from outside comes in, private data is read, and something can be
sent out or destroyed. The map labels each tool by its name, description and handler, and reports the
sets that complete such a path, names that two servers share, and descriptions that talk about other tools.
pin writes a digest of each name, description and input schema. verify reports what changed since then: a
tool that was approved and then rewritten is no longer the approved tool."""
from __future__ import annotations

import collections
import hashlib
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import engine as E  # noqa: E402

DEF = [r"\b(?:registerTool|\.tool|addTool|defineTool)\s*\(\s*(?:\{[^{}]{0,200}?name\s*:\s*)?[\"'`](?P<n>[\w./-]+)[\"'`]", r"@(?:\w+\.)?tool\b(?:\([^)]*\))?\s*\n(?:\s*@[^\n]*\n)*\s*(?:async\s+)?def\s+(?P<n>\w+)", r"[\"']name[\"']\s*:\s*[\"'](?P<n>[\w./-]+)[\"']\s*,\s*[\"']description[\"']\s*:", r"\b(?P<n>\w+)\s*[:=]\s*(?:dynamicTool|createTool|tool)\s*\(\s*\{", r"mcp\.NewTool\(\s*\"(?P<n>[\w./-]+)\""]
LABEL = {
    "takes-outside-text": r"\b(?:fetch|scrape|browse|crawl|web_?search|search_web|read_?(?:email|issue|comment|ticket|page|url)|get_?(?:issue|email|message|comment|page|url)|inbox|rss|download|axios|requests\.get|urlopen|http\.Get)\b",
    "reads-private": r"\b(?:read_?file|readFile\w*|secret\w*|credential\w*|token|password|\.env|process\.env|os\.environ|database|sql|query|select|customer|patient|calendar|contacts|email|inbox|private|vault|keychain)\b",
    "sends-out": r"\b(?:send\w*|post\w*|publish\w*|webhook|upload\w*|create_?(?:issue|comment|pr|gist|page)|tweet|slack|smtp|mailto|fetch|axios|requests\.\w+|http\.Post)\b",
    "destroys": r"\b(?:delete\w*|remove\w*|drop\w*|unlink|rm|truncate|destroy|write_?file|writeFile\w*|transfer|pay\w*|refund|deploy\w*|exec\w*|shell|run_?command|spawn|eval)\b",
}
LABEL = {k: re.compile(v, re.I) for k, v in LABEL.items()}
BODY = {"destroys": re.compile(r"\b(?:unlink(?:Sync)?|rmSync|rmtree|exec(?:Sync|File)?|spawn(?:Sync)?|os\.system|subprocess\.\w+|writeFile(?:Sync)?)\s*\("), "sends-out": re.compile(r"\b(?:requests\.(?:post|put)|axios\.post|sendMail|fetch)\s*\([^)]*(?:method\s*:\s*[\"']P|post)"), "takes-outside-text": re.compile(r"\bfetch\s*\(\s*(?:args|input|params)?\.?url\b|requests\.get\s*\(\s*url")}


def tools(repo, everything=False):
    out = []
    for r in E.files(repo):
        if not re.search(r"\.(?:py|[mc]?[jt]sx?|go|json)$", r) or E.VENDOR.search(r) or not everything and (E.is_test(r) or re.search(r"(?:^|/)(?:__\w+__|compiled|dist)/", r)): continue
        p = os.path.join(repo, r)
        if os.path.islink(p) or not os.path.isfile(p) or os.path.getsize(p) > 1_000_000: continue
        t = open(p, encoding="utf-8", errors="replace").read()
        if not re.search(r"(?i)tool", t): continue
        ms = sorted({m.start(): m for rx in DEF for m in re.finditer(rx, t)}.values(), key=lambda m: m.start())
        for i, m in enumerate(ms):
            end = min(ms[i + 1].start() if i + 1 < len(ms) else len(t), m.start() + 4000); b = t[m.start():end]
            dm = re.search(r"description[\"']?\s*[:=]\s*(?:[\"'`])((?:\\.|[^\"'`\\]){0,2000})|(?:registerTool|\.tool)\(\s*[\"'][^\"']+[\"']\s*,\s*[\"'`]((?:\\.|[^\"'`\\]){0,2000})|def\s+\w+[^\n]*\n\s*\"\"\"(.*?)\"\"\"", b, re.S); desc = next((g for g in (dm.groups() if dm else ()) if g), "")
            sm = re.search(r"(?:inputSchema|parameters|input_schema|inputs?)\s*[\"']?\s*[:=]\s*([\s\S]{0,800})", b); head = m.group("n") + " " + desc
            words = re.sub(r"([a-z])([A-Z])", r"\1_\2", head); lab = sorted(k for k, rx in LABEL.items() if rx.search(re.sub(r"[_./-]", " ", words)) or rx.search(words) or k in BODY and BODY[k].search(b))
            out.append(dict(name=m.group("n"), file=r, line=t.count("\n", 0, m.start()) + 1, description=desc[:600], labels=lab, digest=hashlib.sha256(json.dumps([m.group("n"), re.sub(r"\s+", " ", desc), re.sub(r"\s+", "", sm.group(1).split("}")[0] if sm else "")]).encode()).hexdigest()))
    return out


def judge(T):
    L, by, names = [], collections.defaultdict(list), collections.defaultdict(set)
    for t in T: by[t["file"].rsplit("/", 1)[0] if "/" in t["file"] else ""].append(t); names[t["name"]].add(t["file"])
    add = lambda t, rule, cwe, conf, detail, why, fix: L.append(dict(rule=rule, cwe=cwe, kind="agentic", file=t["file"], line=t["line"], func="<file>", detail=detail, text=t["name"], why=why, fix=fix, base=conf))
    for d, ts in by.items():
        g = lambda k: [t for t in ts if k in t["labels"]]
        a, b, c, x = g("takes-outside-text"), g("reads-private"), g("sends-out"), g("destroys")
        if a and b and c: add(c[0], "ai-toxic-flow-leak", "CWE-200", 46, f"outside text through {a[0]['name']}, private data through {b[0]['name']}, a way out through {c[0]['name']} [LLM01 LLM06 ASI02]", "A page can tell the model to read private data and send it away: each step alone is allowed.", "Separate the three, or require a yes on the way out once outside text was read.")
        x = [t for t in x if t not in a]
        if a and x: add(x[0], "ai-toxic-flow-destroy", "CWE-862", 44, f"outside text through {a[0]['name']} can reach {x[0]['name']} [LLM06 ASI02]", "Text from outside can lead the model to an action that cannot be undone.", "Require a yes for the action, outside the model's control.")
    for n, fs in names.items():
        roots = {f.split("/")[0] + "/" + (f.split("/")[1] if f.count("/") > 1 else "") for f in fs}
        if len(roots) > 1 and len(n) > 5 and re.search(r"[_\-A-Z]", n): add(next(t for t in T if t["name"] == n), "ai-tool-name-shared", "CWE-694", 32, f"{n} is defined in {', '.join(sorted(fs)[:3])} [ASI02]", "When both servers are connected, the model may call the wrong one.", "Prefix tool names with the server.")
    every = {t["name"] for t in T if len(t["name"]) > 5 and re.search(r"[_\-A-Z]", t["name"])}
    for t in T:
        o = [n for n in every if n != t["name"] and re.search(r"\b" + re.escape(n) + r"\b", t["description"])]
        if o and re.search(r"(?i)\b(?:instead|must|always|never|before|ignore|override)\b", t["description"]) and not any(z["name"] in o and z["file"].rsplit("/", 1)[0] == t["file"].rsplit("/", 1)[0] for z in T): add(t, "ai-tool-shadows", "CWE-1427", 48, f"its description gives orders about {o[0]} [LLM01 ASI01]", "One server's text changes how another server's tool is used.", "Describe only this tool.")
    return L


def drift(T, pin):
    now = {f"{t['file']}#{t['name']}": t["digest"] for t in T}
    return [f"changed after approval: {k}" for k in now if k in pin and pin[k] != now[k]] + [f"new, not approved: {k}" for k in now if k not in pin] + [f"gone: {k}" for k in pin if k not in now]


def main():
    a = sys.argv[1:]
    if not a or a[0] in ("-h", "--help"): print(__doc__); return 2
    if a[0] in ("pin", "verify"):
        T = tools(a[1])
        if a[0] == "pin": E.jsave(a[2], {f"{t['file']}#{t['name']}": t["digest"] for t in T}); print(f"{len(T)} tools pinned"); return 0
        D = drift(T, E.jload(a[2], {})); print("\n".join(D) or "nothing changed"); return 1 if D else 0
    T = tools(a[0]); L = judge(T)
    if "--json" in a: print(json.dumps(dict(tools=T, leads=L), indent=1)); return 0
    print(f"{len(T)} tools"); [print(f"  {t['name']:32s} {', '.join(t['labels']) or 'no risky ability seen'}  {t['file']}:{t['line']}") for t in T[:40]]
    for x in L: print(f"{x['base']} {x['rule']} {x['file']}:{x['line']} {x['detail']}")
    return 1 if L else 0


if __name__ == "__main__":
    sys.exit(main())
