#!/usr/bin/env python3
"""lineage.py REPO [--months 24] [--out DIR] [--commit REV]

What was fixed before, and where the same mistake still stands. Each security or correctness fix of the
last 24 months gives a file, a CWE guess and the shape of the lines it took away or guarded. The shape is
searched in the whole tree: a place that still has it is a variant. Files that were fixed twice or more
rank first. --commit takes one fix and lists its variants only (incomplete fix, forgotten sibling)."""
from __future__ import annotations

import collections
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import engine as E  # noqa: E402

FIX = r"CVE-[0-9]|GHSA-|security|vulnerab|overflow|out[- ]of[- ]bounds|use[- ]after|double free|injection|XSS|SSRF|CSRF|traversal|symlink|sanitiz|escap|unsafe|bypass|leak|race|denial of service|DoS|redos|prototype pollution|unbounded|limit|validate|permission|auth"
GUESS = [("overflow|bounds|oob", "CWE-787"), ("use.after|double free|uaf", "CWE-416"), ("sql", "CWE-89"), ("xss|escap", "CWE-79"), ("ssrf", "CWE-918"), ("travers|path|symlink", "CWE-22"), ("race|toctou", "CWE-362"), ("unbounded|limit|dos|denial|memory", "CWE-770"), ("redos|regex", "CWE-1333"), ("auth|permission|bypass", "CWE-863"), ("leak|token|secret", "CWE-200"), ("inject|command", "CWE-77"), ("valid|sanitiz", "CWE-20")]
TOKEN = re.compile(r"[A-Za-z_]\w*|\d+|[^\s\w]")
KEEP = set("if for while return await new try catch else not and or in is None null NULL nil true false throw raise typeof sizeof const let var def func fn".split())


def shape(line, names):
    """Tokens with local names blanked; names of called functions and fields stay."""
    out = []
    for m in TOKEN.finditer(line):
        t = m.group(0); nxt = line[m.end():m.end() + 1]; prv = line[max(0, m.start() - 1):m.start()]
        out.append(t if not re.match(r"[A-Za-z_]", t) or t in KEEP or nxt == "(" or prv == "." else "0" if t.isdigit() else "$")
    return tuple(out)


def specific(sh): return len(sh) >= 6 and sum(1 for t in sh if re.match(r"[A-Za-z_]{3}", t) and t not in KEEP) >= 1 and any(re.match(r"[A-Za-z_]", t) and t not in KEEP for t in sh)


def fixes(repo, months, commit=None):
    since = [] if commit else [f"--since={months} months ago", "-E", "-i", f"--grep={FIX}", "-400"]
    log = E.git(repo, "log", "--no-merges", *since, *(["-1", commit] if commit else []), "--format=%x01%h%x02%ct%x02%s", "--name-only"); out = []
    for c in log.split("\x01")[1:]:
        h, _, fs = c.partition("\n"); p = h.split("\x02"); fs = [f for f in fs.split("\n") if f.strip() and not E.is_test(f) and E.lang_of(f) not in (None, "config")]
        if len(p) < 3 or not fs or len(fs) > 15: continue
        d, cur, gone, added = E.git(repo, "show", p[0], "--format=", "-U0", "--", *fs, timeout=60), "", [], []
        for l in d.splitlines():
            if l.startswith("+++ b/"): cur = l[6:]
            elif l.startswith("-") and not l.startswith("---"): gone.append((cur, l[1:].strip()))
            elif l.startswith("+") and not l.startswith("+++"): added.append((cur, l[1:].strip()))
        s = p[2]; out.append(dict(commit=p[0], date=int(p[1]), subject=s[:120], files=fs, cwe=next((w for r, w in GUESS if re.search(r, s, re.I)), "CWE-710"), gone=gone, added=added))
    return out


def variants(repo, F, src=None):
    src = src or E.load_sources(repo, False)[0]; idx = collections.defaultdict(list)
    for s in src:
        if s.lang == "config": continue
        for i, l in enumerate(s.code.split("\n"), 1):
            l = l.strip()
            if 12 < len(l) < 240: idx[(s.lang, shape(l, None))].append((s, i))
    out = []
    for f in F:
        new = {shape(l, None) for _, l in f["added"]}
        for file, l in f["gone"]:
            lg = E.lang_of(file); cl = re.sub(r"(['\"]).*?\1", lambda m: m.group(0)[0] + " " * (len(m.group(0)) - 2) + m.group(0)[0], l); sh = shape(cl.strip(), None)
            if sh in new or not specific(sh): continue
            hits = idx.get((lg, sh), [])
            if 0 < len(hits) <= 12:
                for s, n in hits: out.append(dict(file=s.rel, line=n, text=s.text_at(s.lines[n - 1]), commit=f["commit"], subject=f["subject"], cwe=f["cwe"], fixed_in=file, was=l[:140], rare=1 / len(hits)))
    seen, u = set(), []
    for v in sorted(out, key=lambda v: -v["rare"]):
        if (v["file"], v["line"]) not in seen: seen.add((v["file"], v["line"])); u.append(v)
    return u


def rank(F, V):
    n = collections.Counter(f for x in F for f in set(x["files"])); left = collections.Counter(v["file"] for v in V)
    return sorted((dict(file=f, fixes=c, still=left[f], score=c * (1 + 2 * left[f])) for f, c in n.items()), key=lambda r: -r["score"])


def run(repo, months=24, commit=None, src=None):
    F = fixes(repo, months, commit); V = variants(repo, F, src); return dict(header=f"fixes of the last {months} months (cap)" if not commit else f"variants of {commit}", fixes=[{k: v for k, v in f.items() if k not in ("gone", "added")} for f in F], variants=V, files=rank(F, V))


def main():
    a = sys.argv[1:]
    if not a or a[0] in ("-h", "--help"): print(__doc__); return 2
    g = lambda n, d=None: a[a.index(n) + 1] if n in a else d
    r = run(a[0], int(g("--months", 24)), g("--commit"))
    if g("--out"): os.makedirs(g("--out"), exist_ok=True); E.jsave(os.path.join(g("--out"), "lineage.json"), r)
    print(f"{r['header']}: {len(r['fixes'])} fixes, {len(r['variants'])} places that still look like something that was fixed")
    for f in r["files"][:10]: print(f"  {f['score']:4d} {f['file']}  fixed {f['fixes']} times, {f['still']} similar lines left")
    for v in r["variants"][:20]: print(f"  {v['file']}:{v['line']}  {v['text'][:90]}\n       as fixed in {v['commit']} ({v['fixed_in']}): {v['subject'][:80]}")
    return 1 if r["variants"] else 0


if __name__ == "__main__":
    sys.exit(main())
