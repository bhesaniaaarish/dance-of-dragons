#!/usr/bin/env python3
"""predict.py REPO [--top 25] [--backtest] [--out DIR]

Rank files by how likely they are to hold an undiscovered defect, name the likely class, and put
their functions at the front of the reading queue. Signals: churn, churn x complexity, recent
change, number of authors, past fixes, code complexity, exposure to input, missing tests,
error-handling density, unsafe-API density and TODO density.

--backtest hides the most recent 30 percent of the history, ranks on the rest, and reports how many
files that were later fixed sit in the top 10 and 20 percent. Trust the ranking only as far as that
number. It needs a full clone with at least 80 commits."""
from __future__ import annotations

import argparse
import collections
import math
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import engine as E  # noqa: E402

FIX = re.compile(r"(?i)\b(?:fix(?:e[sd])?|bug|crash|overflow|leak|CVE-|race|deadlock|incorrect|regression|oob|uaf|null|vulnerab|security|injection|traversal|bypass|hang|corrupt)")
CLASS = [("memory", "a length, index or lifetime error (CWE-787, CWE-125, CWE-416)"), ("money", "a rounding, sign, race or replay error in money handling (CWE-681, CWE-362, CWE-837)"),
         ("auth", "a missing or misplaced access check (CWE-862, CWE-863)"), ("query", "injection through a built query (CWE-89)"), ("exec", "command or code injection (CWE-78, CWE-94)"),
         ("file", "path traversal or a check-then-use race (CWE-22, CWE-367)"), ("parse", "malformed input accepted or crashing (CWE-20, CWE-1284)"), ("crypto", "a weak primitive or unchecked verification (CWE-327, CWE-347)"),
         ("concurrency", "a race or a missed unlock (CWE-362, CWE-667)"), ("network", "an unbounded or unauthenticated exchange (CWE-770, CWE-306)"), ("html", "output without encoding (CWE-79)")]


def history(repo):
    out = E.git(repo, "log", "--no-merges", "--format=%x01%ct%x02%ae%x02%s", "--name-only", "-20000", timeout=300)
    rows = []
    for c in out.split("\x01")[1:]:
        h, _, n = c.partition("\n"); p = (h.split("\x02") + ["", ""])[:3]
        fs = [x for x in n.split("\n") if x.strip()]
        if p[0].isdigit() and 0 < len(fs) <= 60: rows.append((int(p[0]), p[1], p[2], fs))
    return rows


def signals(rows, now):
    f = collections.defaultdict(lambda: dict(churn=0.0, fixes=0.0, authors=set(), last=0))
    for t, who, subj, fs in rows:
        w = math.exp(-(now - t) / (365 * 86400)); fix = bool(FIX.search(subj)) and len(fs) <= 8
        for x in fs:
            r = f[x]; r["churn"] += w; r["fixes"] += w * fix; r["authors"].add(who); r["last"] = max(r["last"], t)
    return f


def score(sig, static):
    """Weighted sum of ranks, so that no signal dominates through its scale."""
    out = collections.Counter()
    cols = dict(churn=(2.0, lambda x: sig[x]["churn"] if x in sig else 0), fixes=(3.0, lambda x: sig[x]["fixes"] if x in sig else 0), authors=(1.0, lambda x: len(sig[x]["authors"]) if x in sig else 0),
                size=(2.0, lambda x: static[x]["branches"]), inputs=(1.5, lambda x: static[x]["inputs"]), untested=(0.5, lambda x: static[x]["untested"]),
                churn_x_complexity=(3.0, lambda x: (sig[x]["churn"] if x in sig else 0) * static[x]["branches"]),
                recent=(2.0, lambda x: sig[x]["last"] if x in sig else 0),
                errd=(2.0, lambda x: static[x].get("errs", 0) / max(1, static[x].get("lines", 1))),
                unsafed=(2.0, lambda x: static[x].get("unsafe", 0) / max(1, static[x].get("lines", 1))),
                todod=(1.0, lambda x: static[x].get("todos", 0) / max(1, static[x].get("lines", 1))))
    for w, fn in cols.values():
        vals = sorted({fn(x) for x in static}); pos = {v: i / max(1, len(vals) - 1) for i, v in enumerate(vals)}
        for x in static: out[x] += w * pos[fn(x)]
    return out


def static(repo):
    src, acc = E.load_sources(repo, False)
    tests = " ".join(acc.get("test-or-docs", [])).lower()
    st = {}
    for s in src:
        if s.lang == "config" or not s.funcs: continue
        stem = os.path.splitext(os.path.basename(s.rel))[0].lower()
        st[s.rel] = dict(branches=len(re.findall(r"\b(?:if|for|while|case|catch|except|match)\b|&&|\|\|", s.code)), inputs=len(E.INPUT.findall(s.nc)), untested=stem not in tests,
                         unsafe=sum(len(rx.findall(s.code)) for rx in E.SINK.values()),
                         errs=len(re.findall(r"\b(?:try|catch|except|rescue|finally|panic|throw)\b|\bif\s+err\b|errors\.Is|err\s*!=\s*nil", s.code)),
                         todos=len(re.findall(r"\b(?:TODO|FIXME|XXX|HACK)\b", s.code)),
                         lines=max(1, s.code.count("\n")),
                         kinds=collections.Counter({k: len(rx.findall(s.code)) for k, rx in E.SINK.items()}))
    return st


def run(repo, top=25, backtest=False, quiet=False):
    rows, st = history(repo), static(repo)
    now = max([r[0] for r in rows], default=0)
    res = dict(files=[], backtest=None, commits=len(rows))
    if backtest and len(rows) >= 80:
        ts = sorted(r[0] for r in rows); cut = ts[int(len(ts) * 0.7)]
        old = signals([r for r in rows if r[0] <= cut], cut)
        later = {x for t, _, s, fs in rows if t > cut and FIX.search(s) and len(fs) <= 8 for x in fs} & set(st)
        order = [x for x, _ in score(old, st).most_common()]
        if later and order:
            k = {p: len(later & set(order[:max(1, len(order) * p // 100)])) / len(later) for p in (10, 20)}
            res["backtest"] = dict(later_fixed=len(later), files=len(order), in_top10=round(k[10], 2), in_top20=round(k[20], 2), lift20=round(k[20] / 0.2, 1))
    sig = signals(rows, now)
    for x, sc in score(sig, st).most_common(top):
        k = [c for c, _ in CLASS if st[x]["kinds"][c]]
        k.sort(key=lambda c: -st[x]["kinds"][c])
        res["files"].append(dict(file=x, score=round(sc, 2), fixes=round(sig[x]["fixes"], 1) if x in sig else 0, churn=round(sig[x]["churn"], 1) if x in sig else 0,
                                 predict=[dict(CLASS)[c] for c in k[:2]] or ["a logic error in branch handling"]))
    if not quiet:
        b = res["backtest"]
        status = (f"back-test: of {b['later_fixed']} files fixed later, {b['in_top10']:.0%} were in the predicted top 10% and {b['in_top20']:.0%} in the top 20% ({b['lift20']}x chance)" if b
                  else "no back-test: opt-in; pass --backtest to run" if not backtest
                  else f"no back-test: {len(rows)} commits available; 80 plus later-fixed files are needed")
        print(status)
        for r in res["files"]: print(f"{r['score']:5.2f} {r['file']}  past fixes {r['fixes']}, churn {r['churn']}: {'; '.join(r['predict'])}")
    return res


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("repo"); p.add_argument("--top", type=int, default=25); p.add_argument("--backtest", action="store_true"); p.add_argument("--out")
    a = p.parse_args()
    r = run(a.repo, a.top, a.backtest)
    d = a.out or os.path.abspath(a.repo.rstrip("/")) + "-hunt"; d = E.own(d)
    E.jsave(os.path.join(d, "prediction.json"), r)
    q = os.path.join(d, "reading.json"); rows = E.jload(q, [])
    if rows:
        pos = {x["file"]: 40 - i for i, x in enumerate(r["files"][:40])}
        for x in rows: x["score"] += pos.get(x["file"], 0) - x.get("predicted", 0); x["predicted"] = pos.get(x["file"], 0)
        rows.sort(key=lambda x: -x["score"]); E.jsave(q, rows); print("reading queue reordered")
    return 0


if __name__ == "__main__":
    sys.exit(main())
