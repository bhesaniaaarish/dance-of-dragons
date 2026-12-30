#!/usr/bin/env python3
"""rule-mine.py  gaps [--n 12]  |  pair --bad FILE --good FILE --cwe CWE-n --lang L [--why TEXT]  |  fixes REPO

Writes new rules from what was missed. Nothing goes straight into the rule set: each proposal lands in
the review queue (DOD_HOME/rule-queue.json) with one case it reports and one it must not, and evolve.py
decides on evidence when it may count.

  pair    a confirmed defect and its fixed version become one rule. The names of called functions and
          fields stay, local names and literals become holes, and whatever the fix introduced becomes the
          condition that keeps the rule quiet.
  fixes   the same, from the project's own past fixes (lineage.py)
  gaps    a mutant of a rule's own bad case that no rule reports any more shows a blind spot"""
from __future__ import annotations

import importlib.util
import os
import re
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import engine as E  # noqa: E402
import rules_table  # noqa: E402
from srcmodel import Func, Source  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
KEEP = set("if for while return await new try catch else not and or in is None null NULL nil true false True False throw raise typeof sizeof const let var def func fn function class public private static void int char async self this import from".split())
COMMON = set("path os fs get set add push append print len str int log format join map filter then toString valueOf items keys values test close open".split())


def load(name, file):
    s = importlib.util.spec_from_file_location(name, os.path.join(HERE, file)); m = importlib.util.module_from_spec(s); s.loader.exec_module(m); return m


def queue(): return os.path.join(E.home(), "rule-queue.json")


def general(line):
    """One source line as a pattern: called names and fields stay, the rest becomes a hole."""
    out, n = [], 0
    for m in re.finditer(r"\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|`[^`]*`|[A-Za-z_]\w*|\d+|\s+|.", line.strip()):
        t = m.group(0); end = line.strip()[m.end():]; before = line.strip()[:m.start()]
        if t.isspace(): out.append(r"\s*")
        elif t[0] in "\"'`": out.append(r"(?:\"[^\"\n]*\"|'[^'\n]*'|`[^`]*`)")
        elif t[0].isdigit(): out.append(r"\w+")
        elif re.match(r"[A-Za-z_]", t):
            if t in KEEP: out.append(r"\b" + t + r"\b")
            elif re.match(r"\s*\(", end) or before.endswith(".") or re.match(r"\s*\.\s*\w+\s*\(", end) and t[0].isupper(): out.append(re.escape(t)); n += t not in COMMON
            else: out.append(r"[\w.\[\]]+")
        else: out.append(re.escape(t))
    return re.sub(r"(?:\\s\*){2,}", r"\\s*", "".join(out)), n


def hits(rule, code, lang):
    s = Source("x", "x", lang, code); w = Func("<file>", "", 0, 0, len(s.raw), "x")
    return [off for f in list(s.funcs) + [w] for off, _ in rule["fn"](s, f, {})]


def compile_(x):
    before = dict(rules_table.RULES)
    try:
        rules_table.R(x["id"], x["cwe"], x.get("conf", 30), "learned", " ".join(x["langs"]), x["regex"], x["why"], x["fix"], x["bad"], x["good"], unless=x.get("unless"), scope=x.get("scope", "func"), need=x.get("need"), view=x.get("view", "nc")); return rules_table.RULES[x["id"]]
    finally: rules_table.RULES.clear(); rules_table.RULES.update(before)


def pair(bad, good, cwe, lang, why, origin):
    """A rule, or the reason why there is none."""
    norm = lambda s: re.sub(r"\s+", "", s); G = {norm(l) for l in good.split("\n")}; B = {norm(l) for l in bad.split("\n")}
    gone = [l for l in bad.split("\n") if l.strip() and norm(l) not in G and not re.match(r"\s*(?://|#|\*)", l)]; new = [l for l in good.split("\n") if l.strip() and norm(l) not in B]
    names = lambda ls: {w for l in ls for w in re.findall(r"\b([A-Za-z_]\w{2,})\b", re.sub(r"\"[^\"]*\"|'[^']*'", "", l)) if w not in KEEP}
    fresh = names(new) - names(bad.split("\n")); cand = []
    word = lambda ls: {w for l in ls for w in re.findall(r"\b[A-Za-z_]\w*", re.sub(r"\"[^\"]*\"|'[^']*'", "", l)) if w not in KEEP}
    context = gone or [l for l in bad.split("\n") if l.strip() and word([l]) & word(new)]
    for l in context:
        if len(l) > 220: continue
        rx, n = general(l)
        if n < 1 or len(re.sub(r"\\s\*|\W", "", l)) < 8: continue
        for un in ([None] if gone else []) + ([r"\b(?:" + "|".join(sorted(map(re.escape, fresh))[:6]) + r")\b"] if fresh else []):
            x = dict(id="learned-" + E.fp("r", lang, "", rx + str(un)), cwe=cwe, conf=30, langs=[lang], regex=rx, unless=un, why=E.line(why)[:200] if why else "The same lines were a confirmed defect before.", fix=(new[0].strip()[:160] if new else "Compare with the fixed version."), bad=bad[:4000], good=good[:4000], origin=origin, state="proposed", at=int(time.time()))
            try: r = compile_(x)
            except re.error: continue
            if hits(r, bad, lang) and not hits(r, good, lang): cand.append((n, len(rx), x))
    if not cand: return None, "no line of this pair separates the defect from its fix by names that would mean anything elsewhere"
    return max(cand, key=lambda c: (c[0], -c[1]))[2], None


def propose(x):
    q = E.jload(queue(), []); have = {y["id"] for y in q} | {y["id"] for y in E.jload(os.path.join(E.home(), "learned-rules.json"), [])}
    if x["id"] in have: return False
    E.jsave(queue(), (q + [x])[-400:]); return True


def gaps(n=12):
    """Mutate each rule's bad case in ways that keep the defect. A rule that goes silent is blind there."""
    ways = [("an extra variable first", {"python": lambda b: re.sub(r"^([ \t]+)((?:return\s+)?[^\n=]*?\()([^()\n]*[\w\]])(\)[^\n]*)$", r"\1step = \3\n\1\2step\4", b, count=1, flags=re.M), "js": lambda b: re.sub(r"\{\s*((?:return\s+)?[^\n;{}]*?\()([^()\n{}]*[\w\]])(\);)", r"{ const step = \2; \1step\3", b, count=1)}),
            ("other spacing", {None: lambda b: re.sub(r"(\w)\(", r"\1 (", b)}), ("a line break inside the call", {None: lambda b: re.sub(r"(\w\()(?=[^)\n]{3})", "\\1\n        ", b, count=1)})]
    out = []
    for rid, r in sorted(E.all_rules().items()):
        if not r.get("table") or r["kind"] == "learned": continue
        for name, m in ways:
            f = m.get(r["lang0"]) or m.get(None)
            if not f: continue
            b = f(r["bad"])
            if b != r["bad"] and hits(r, r["bad"], r["lang0"]) and not hits(r, b, r["lang0"]): out.append(dict(rule=rid, way=name, bad=b, good=r["good"], lang=r["lang0"], cwe=r["cwe"])); break
        if len(out) >= n: break
    return out


def main():
    a = sys.argv[1:]
    if not a or a[0] in ("-h", "--help"): print(__doc__); return 2
    g = lambda n, d=None: a[a.index(n) + 1] if n in a else d
    if a[0] == "pair":
        x, no = pair(open(g("--bad"), encoding="utf-8").read(), open(g("--good"), encoding="utf-8").read(), g("--cwe", "CWE-710"), g("--lang", "python"), g("--why"), "pair")
        if not x: print(no); return 1
        print(f"{x['id']}  {x['regex'][:160]}\n  quiet when: {x['unless']}\n  " + ("in the review queue" if propose(x) else "already known")); return 0
    if a[0] == "fixes":
        L = load("lineage", "lineage.py"); n = 0
        for f in L.fixes(a[1], int(g("--months", 24))):
            for file in f["files"][:6]:
                lg = E.lang_of(file); old, new = E.git(a[1], "show", f"{f['commit']}^:{file}"), E.git(a[1], "show", f"{f['commit']}:{file}")
                if lg in (None, "config") or not old or not new or len(old) > 200000: continue
                x, no = pair(*trim(old, new), f["cwe"], lg, "Fixed before in this project: " + f["subject"][:120], f"{f['commit']}:{file}")
                if x and propose(x): n += 1; print(f"{x['id']} from {f['commit']} {f['subject'][:70]}")
        print(f"{n} proposals"); return 0
    if a[0] == "gaps":
        G = gaps(int(g("--n", 12)))
        for x in G: print(f"{x['rule']}: silent after {x['way']}")
        print(f"{len(G)} blind spots"); return 1 if G else 0
    return 2


def trim(old, new, pad=12):
    """Only the lines around the change, so the examples stay small."""
    A, B = old.split("\n"), new.split("\n"); i = 0
    while i < min(len(A), len(B)) and A[i] == B[i]: i += 1
    j = 0
    while j < min(len(A), len(B)) - i and A[-1 - j] == B[-1 - j]: j += 1
    a = max(0, i - pad); return "\n".join(A[a:max(i, len(A) - j) + pad]), "\n".join(B[a:max(i, len(B) - j) + pad])


if __name__ == "__main__":
    sys.exit(main())
