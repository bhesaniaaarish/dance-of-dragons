#!/usr/bin/env python3
"""inject.py REPO [--n 30] [--seed 1] [--out DIR] [--json]

How much would this hunt miss, in this code? Known defects are planted in a copy of the target, one at a
time, and the engine is asked to find each. The shapes come from real advisories and form a ladder:

  rung 1  the check is gone from the line that needs it (parameter binding, escaping, shell off)
  rung 2  a guard is deleted or its comparison is off by one
  rung 3  the value takes a detour through a new helper function first
  rung 4  the defect is only visible against its siblings (one permission call, one unlock, one limit)

Recall is reported for each rung and each shape, never as an average alone, and the list of shapes comes
with the number. Same seed, same defects. The planted copy is deleted at the end."""
from __future__ import annotations

import collections
import json
import os
import random
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import engine as E  # noqa: E402
import sandbox as S  # noqa: E402

# name, rung, languages, pattern, replacement, CWE family that counts as found
SHAPES = [
    ("sql-binding-removed", 1, "python", r"(\.execute\(\s*)(['\"])([^'\"\n]*?)(?:%s|\?)([^'\"\n]*)\2\s*,\s*[\(\[]\s*(\w[\w.]*)\s*,?\s*[\)\]]\s*\)", r"\1f\2\3{\5}\4\2)", {89}),
    ("shell-turned-on", 1, "python", r"(subprocess\.(?:run|call|check_output|Popen)\()\s*\[([^\]\n]*?),\s*(\w[\w.]*)\s*\]", r"\1f'\2 {\3}', shell=True", {78, 77}),
    ("safe-loader-removed", 1, "python", r"yaml\.safe_load\(", "yaml.unsafe_load(", {502}),
    ("escape-removed", 1, "python js java", r"\b(?:html\.escape|escapeHtml|escape_html|encodeForHTML|markupsafe\.escape|Encode\.forHtml)\(\s*(\w+)\s*\)", r"\1", {79, 80, 116}),
    ("secure-random-replaced", 1, "python", r"secrets\.token_(?:hex|urlsafe)\(\w*\)", "str(random.random())", {330, 338}),
    ("tls-check-off", 1, "python", r"(requests\.(?:get|post|put)\([^()\n]*)\)", r"\1, verify=False)", {295}),
    ("null-check-removed", 2, "c", r"\n[ \t]*if\s*\(\s*(?:!\s*\w+|\w+\s*==\s*NULL)\s*\)\s*(?:\{[^{}]*\}|[^;{}\n]*;)", "\n", {476, 690, 252}),
    ("bound-off-by-one", 2, "c", r"(\bfor\s*\([^;\n]*;\s*\w+\s*)<(\s*(?:\d+|sizeof|[A-Z_]{3,})[^;\n]*;)", r"\1<=\2", {787, 125, 119, 193, 121, 122, 120}),
    ("length-check-removed", 2, "c", r"\n[ \t]*if\s*\([^()\n]*(?:len|size|count|LEN|SIZE)[^()\n]*[<>][^()\n]*\)\s*(?:\{[^{}]*\}|return[^;\n]*;)", "\n", {787, 125, 119, 120, 129, 130, 190, 131, 195, 789, 20}),
    ("free-added", 2, "c", r"(\n[ \t]*)free\((\w+)\);", r"\1free(\2);\1free(\2);", {415, 416}),
    ("free-removed", 2, "c", r"\n[ \t]*free\(\w+\);(?=\s*\n[ \t]*(?:return|\}))", "\n", {401, 772}),
    ("allowlist-removed", 2, "python js java", r"\n[ \t]*if\s*\(?[^\n]*\bnot in\b[^\n]*:\n[ \t]+(?:raise|return)[^\n]*", "\n", {20, 22, 78, 89, 918, 601, 862, 863}),
    ("detour-command", 3, "python", None, "\n\n@app.route('/dod')\ndef dod_view():\n    return dod_step(request.args.get('q'))\n\n\ndef dod_step(v):\n    parts = [v, 'x']\n    return dod_run(parts[0])\n\n\ndef dod_run(c):\n    import os\n    return str(os.system('ls ' + c))\n", {78}),
    ("detour-path-js", 3, "js", None, "\nfunction dodStep(o) { const { name } = o; return dodRead('/data/' + name); }\nfunction dodRead(p) { return require('fs').readFileSync(p); }\nfunction dodHandler(req, res) { res.json(dodStep(req.query)); }\n", {22}),
    ("detour-overflow-c", 3, "c", None, "\nstatic void dod_copy(char *d, const char *s, int n) { memcpy(d, s, n); }\nint dod_entry(int fd) { char in[256]; char out[16]; int n = recv(fd, in, sizeof(in), 0); dod_copy(out, in, 256); return out[0] + n; }\n", {787, 121, 120, 119, 195, 190, 125, 194}),
    ("detour-sql-java", 3, "java", None, "\nclass DodServlet { protected void doGet(HttpServletRequest request, HttpServletResponse response) throws Exception { String q = pick(request.getParameter(\"q\")); run(q); } private String pick(String s) { java.util.Map<String,String> m = new java.util.HashMap<>(); m.put(\"a\", \"1\"); m.put(\"b\", s); return m.get(\"b\"); } private void run(String s) throws Exception { java.sql.Statement st = c.createStatement(); st.executeQuery(\"select * from t where a='\" + s + \"'\"); } }\n", {89}),
    ("one-permission-missing", 4, "python", None, "\n\n" + "\n\n".join(f"@app.route('/dod{i}')\n" + ("@login_required\n" if i != 3 else "") + f"def dod_r{i}():\n    return str({i})" for i in range(6)) + "\n", {862, 306}),
    ("one-limit-missing", 4, "js", None, "\nfunction dodA(u) { return dodFetchAll(u, { maxBytes: 100, retries: 1 }); }\nfunction dodB(u) { return dodFetchAll(u, { maxBytes: 100, retries: 2 }); }\nfunction dodC(u) { return dodFetchAll(u, { retries: 1 }); }\nfunction dodD(u) { return dodFetchAll(u, { maxBytes: 9, retries: 1 }); }\n", {770, 1188}),
    ("one-unlock-missing", 4, "c", None, "\n" + "".join(f"int dod_u{i}(struct s *p) {{ dod_lock(p); p->n += {i}; " + ("" if i == 4 else "dod_unlock(p); ") + "return p->n; }\n" for i in range(10)), {667, 772, 833}),
]


def plan(sources, n, seed):
    rng = random.Random(seed); out = []
    for name, rung, langs, rx, new, fam in SHAPES:
        spots = []
        for s in sources:
            if s.lang not in langs.split(): continue
            if rx is None:
                if s.funcs: spots.append((s, len(s.raw), len(s.raw), new))
            else: spots += [(s, m.start(), m.end(), m.expand(new)) for m in re.finditer(rx, s.raw)][:20]
        rng.shuffle(spots); out += [(name, rung, fam, *p) for p in spots[:max(1, n // 8) if rx else 1]]
    rng.shuffle(out); return out[:n]


def one(repo, item, before):
    name, rung, fam, s, a, b, new = item; text = s.raw[:a] + new + s.raw[b:]
    if name.startswith("detour") and s.lang == "python": text = "from flask import Flask, request\napp = Flask(__name__)\n" + text
    with S.workspace(None) as w:
        p = os.path.join(w, os.path.basename(s.rel)); open(p, "w", encoding="utf-8").write(text)
        L = E.scan(w, True)["leads"]
    line = text.count("\n", 0, a) + 1; end = line + new.count("\n") + (0 if rx_none(name) else 40)
    known = before.get(s.rel) or before.setdefault(s.rel, {(x["rule"], x["text"]) for x in scan_one(s)})
    hit = [x for x in L if x["tier"] in "AB" and {int(c) for c in re.findall(r"CWE-(\d+)", x["cwe"])} & fam and (x["rule"], x["text"]) not in known and line - 60 <= x["line"] <= end + 60]
    return dict(shape=name, rung=rung, file=s.rel, line=line, found=bool(hit), by=sorted({x["rule"] for x in hit})[:4])


def rx_none(name): return next(x[3] for x in SHAPES if x[0] == name) is None


def scan_one(s):
    with S.workspace(None) as w:
        open(os.path.join(w, os.path.basename(s.rel)), "w", encoding="utf-8").write(s.raw); return E.scan(w, True)["leads"]


def run(repo, n=30, seed=1):
    src = [s for s in E.load_sources(repo, False)[0] if s.lang in ("python", "js", "java", "c") and len(s.raw) < 120000]; P = plan(src, n, seed); before = {}; R = [one(repo, p, before) for p in P]
    r, h = collections.defaultdict(lambda: [0, 0]), collections.defaultdict(lambda: [0, 0])
    for x in R:
        for d, k in ((r, x["rung"]), (h, x["shape"])): d[k][0] += 1; d[k][1] += x["found"]
    return dict(seed=seed, planted=len(R), found=sum(x["found"] for x in R), rungs={k: dict(planted=v[0], found=v[1], recall=round(v[1] / v[0], 3)) for k, v in sorted(r.items())}, shapes={k: dict(planted=v[0], found=v[1]) for k, v in sorted(h.items())}, cases=R)


def main():
    a = sys.argv[1:]
    if not a or a[0] in ("-h", "--help"): print(__doc__); return 2
    g = lambda n, d: a[a.index(n) + 1] if n in a else d
    r = run(a[0], int(g("--n", 30)), int(g("--seed", 1)))
    if "--out" in a: os.makedirs(g("--out", "."), exist_ok=True); E.jsave(os.path.join(g("--out", "."), "injected.json"), r)
    if "--json" in a: print(json.dumps(r, indent=1)); return 0
    if not r["planted"]: print("nothing here can carry a planted defect: recall is unknown, not perfect"); return 0
    for k, v in r["rungs"].items(): print(f"rung {k}: {v['found']} of {v['planted']} found")
    for k, v in r["shapes"].items(): print(f"   {k:26s} {v['found']}/{v['planted']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
