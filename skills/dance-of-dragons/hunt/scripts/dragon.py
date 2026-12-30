#!/usr/bin/env python3
"""dragon.py REPO [--out DIR] [--run-tests] [--history] [--fresh] [--only STAGE,...] [--wish TEXT]

One command for the whole hunt. Each stage writes its result, so a stopped run goes on where it was, and
a stage that fails is recorded with its reason and does not take the others with it.

  model      sources, entry points, trust crossings, tools a model can call
  find       every engine: rules, value analysis, shapes, sibling gaps, past fixes, agent checks
  witness    a path from an entry point for each lead, or "unreached"
  relations  declared relations are run; proposals are only listed (--run-tests also lifts the project's tests)
  assume     reasons for "safe" from earlier hunts are looked up again
  argue      the skeptic argues against every lead and gives a probability
  cells      what was looked at for what, and what is owed
  learn      outcomes, proposals, trials, calibration (evolve.py)
  report     dragon.md: ranked claims to settle, next cells to hunt, chains, what failed

A hunt folder that this machine did not make is refused: "dragon.py adopt DIR" after you have read it.

A machine pass never ends in "clean". It ends in work to do, in order of value: settle a lead (claim.py), hunt a
cell (cells.py), write a proof (proof.py). --wish records a tool or fact that was missing."""
from __future__ import annotations

import collections
import importlib.util
import os
import sys
import time
import traceback

HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
import engine as E  # noqa: E402

STAGES = ["model", "find", "witness", "relations", "assume", "argue", "cells", "learn", "report"]


def load(f):
    s = importlib.util.spec_from_file_location(f.replace("-", "_"), os.path.join(HERE, f + ".py")); m = importlib.util.module_from_spec(s); s.loader.exec_module(m); return m


class Hunt:
    def __init__(self, repo, d, a):
        self.repo, self.d, self.a = repo, d, a; self._src = None; self.vf = load("vuln-finder")
    @property
    def src(self):
        if self._src is None: self._src, self.acc = E.load_sources(self.repo, False)
        return self._src
    def leads(self): return E.jload(os.path.join(self.d, "leads.json"), {}).get("leads", [])

    def model(self):
        import toolmap
        b = load("boundaries").build(self.repo, self.src); E.jsave(os.path.join(self.d, "boundaries.json"), b); T = toolmap.tools(self.repo); E.jsave(os.path.join(self.d, "tools.json"), T)
        self.lines = sum(s.raw.count("\n") + 1 for s in self.src)
        return f"{len(self.src)} files, {len(b['entries'])} entry points, {len(b['crossings'])} crossings ({sum(x['open'] for x in b['crossings'])} with no validator), {len(T)} tools"

    def find(self):
        extra = dict(imported=[]); lin = load("lineage"); r = lin.run(self.repo, 24, None, self.src); E.jsave(os.path.join(self.d, "lineage.json"), r)
        extra["hot"] = {f["file"]: f["fixes"] for f in r["files"]}
        for v in r["variants"][:60]: extra["imported"].append(dict(rule="past-fix-variant", cwe=v["cwe"], kind="history", file=v["file"], line=v["line"], func="<file>", detail=f"same shape as the lines fixed in {v['commit']}: {v['subject'][:80]}", text=v["text"], why="These lines were a mistake once, and they are still here.", fix="Apply the same fix, or say why this place differs.", base=40 if v["rare"] >= 0.5 else 30))
        for x in load("sibling-diff").mine(self.repo, self.src): extra["imported"].append(dict({k: x[k] for k in ("rule", "cwe", "kind", "file", "line", "func", "detail", "text", "why", "fix")}, base=38))
        src = self.src; o = E.scan(self.repo, False, extra=extra, loaded=(src, self.acc)); o.pop("sources", None); old = {x["id"]: x for x in self.leads()}
        for x in o["leads"]:
            if old.get(x["id"], {}).get("reopened"): x["reopened"] = old[x["id"]]["reopened"]
        o.update(repo=self.repo, at=int(time.time()), all=False, commit=E.git(self.repo, "rev-parse", "HEAD").strip()); E.jsave(os.path.join(self.d, "leads.json"), o); c = collections.Counter(x["tier"] for x in o["leads"])
        return f"{len(o['leads'])} leads: A {c['A']}, B {c['B']}, C {c['C']}; {len(o['errors'])} notes on what was not finished"

    def witness(self):
        W = load("witness").run(self.repo, self.d, True); return f"{len(W or {})} leads have a path from an entry point"

    def relations(self):
        R = load("roundtrip"); out = []; decl = os.path.join(self.d, "relations.json")
        P = R.propose(self.repo); E.jsave(os.path.join(self.d, "relations-proposed.json"), P); out.append(f"{len(P)} relations proposed, none assumed")
        if os.path.exists(decl):
            os.makedirs(os.path.join(self.d, "relations"), exist_ok=True); v = R.run(self.repo, E.jload(decl, []), out=os.path.join(self.d, "relations")); out.append(f"{sum(z['status'] == 'violated' for z in v)} of {len(v)} declared relations violated")
        if self.a["tests"]:
            C = load("check-extract"); q = C.extract(self.repo); L = C.run(self.repo, q); E.jsave(os.path.join(self.d, "checks.json"), dict(q, leads=L)); out.append(f"{len(q['checks'])} checks from the project's tests, {len(L)} leads")
        return "; ".join(out)

    def assume(self):
        A = load("assume"); L = E.jload(A.book(self.d), [])
        if not L: return "no reason was recorded yet"
        b = A.recheck(self.repo, L); E.jsave(A.book(self.d), L); A.reopen(self.d, L); return f"{len(b)} of {len(L)} reasons no longer stand"

    def argue(self):
        L = load("skeptic").run(self.repo, self.d, True); return f"{sum(x['p'] >= 0.8 for x in L)} high, {sum(0.5 <= x['p'] < 0.8 for x in L)} medium, {sum(x['p'] < 0.5 for x in L)} low"

    def cells(self):
        C = load("cells"); s = C.status(C.build(self.repo, self.d, self.src)); return f"{s['cells']} cells, {s['hunted']} hunted, owed {s['balance']}"

    def learn(self):
        r = load("evolve").cycle(self.repo, self.d, self.src); return f"{r['observations']} observations, {r['proposals']} proposals, {len(r['decisions'])} decisions"

    def report(self): write(self); return os.path.join(self.d, "dragon.md")


SAY = {"test-or-docs": "tests, examples and documents by name", "vendored": "third-party folders by name", "folder-of-builds-or-packages": "build and package folders", "ignored-by-git": "ignored by git", "generated-and-large": "marked as generated and over 60 KB", "over-3MB": "over 3 MB", "binary": "binary", "link": "links, or behind a link", "submodule-not-here": "submodules or inner repositories without files here", "listed-but-missing": "in the index and not on disk", "no-rules-for-type": "file types without rules", "timed-out": "too slow to read", "parse-error": "could not be modelled"}


def unread(h):
    """Every file that nobody looked at, by reason. A reason that the author of the target can choose is no reason to trust the file."""
    A = E.jload(os.path.join(h.d, "leads.json"), {}).get("account", {}); out = []
    for k, t in SAY.items():
        L = A.get(k) or []
        if L: out.append(f"- {len(L)} {t}: " + ", ".join(L[:12]) + (f" and {len(L) - 12} more, all in leads.json under account.{k}" if len(L) > 12 else ""))
    for k, t in (("marked-generated-but-read", "say that they are generated and were read all the same"), ("zero-byte-in-source", "hold a zero byte, which makes other tools skip them, and were read")):
        if A.get(k): out.append(f"- {len(A[k])} source files {t}: " + ", ".join(A[k][:12]))
    return out + ["", "To read tests, third-party and generated files too: `vuln-finder.py scan REPO --all`."] if out else ["- every file was read"]


def write(h):
    C, K = load("cells"), load("claim"); st = E.jload(os.path.join(h.d, "dragon.json"), {}); o = C.build(h.repo, h.d, h.src); s = C.status(o); L = h.leads(); W = E.jload(os.path.join(h.d, "witness.json"), {}).get("witness", {}); X = load("export")
    claims = {x["id"]: E.jload(K.path(h.d, x["id"]), {}).get("state") for x in L}; ok = [x for x in L if claims[x["id"]] == "pass"]; best = [x for x in L if claims[x["id"]] not in ("pass", "dismiss") and not x.get("refuted") and x["tier"] in "AB"][:25]
    t = [f"# Hunt of {os.path.basename(os.path.abspath(h.repo))}", "", f"Commit {E.git(h.repo, 'rev-parse', 'HEAD').strip()[:12] or 'none'}. {len(ok)} claims proven and complete, {len(best)} leads to settle next. This is a machine pass: " + ("every cell was hunted or waived by an owner." if s["may_say_nothing_found"] else f"{s['machine']} of {s['cells']} cells were seen by rules only, so nothing here says that the code is clean."), "", "## Proven", ""]
    t += [f"- {x['cwe']} {x['file']}:{x['line']} {x['detail']}" for x in ok] or ["- none yet"]
    t += ["", "## Settle next", ""]
    for x in best:
        t += [f"### {x['id']}  {x['rule']}  {x['file']}:{x['line']}", "", f"{x['cwe']}. {x['detail'][:300]}. Probability {x.get('p', 0):.0%}, {x.get('reach', 'unknown')}.", ""] + [f"- for: {y}" for y in x.get("support", [])] + [f"- against: {y}" for y in x.get("objections", [])] + [f"- not shown: {y}" for y in x.get("assumes", [])]
        if x["id"] in W: t.append("- path: " + " > ".join(f"{f}:{l}" for f, l, _ in W[x["id"]]["steps"][:8]))
        t += [f"- next: {x.get('next', '')}", ""]
    t += ["## Hunt next", ""] + [f"- {z['area']} | {z['kind']}: {C.KINDS[z['kind']][1]} ({', '.join(z['files'][:3])})" for z in C.plan(o, 8)]
    ch = K.chain(h.d); t += ["", "## Chains to test", ""] + ([f"- {z['text']} ({z['links_proven']} of 2 links proven)" for z in ch[:10]] or ["- none"])
    R, one = X.roots([h.d]); t += ["", "## The one change", "", f"{one['change'][0].upper() + one['change'][1:]}. It would have prevented {one['prevents']} of {one['of']} open rows." if one else "No open row, so there is nothing to prevent."]
    t += ["", "## Coverage and debt", "", f"{s['hunted']} of {s['cells']} cells hunted, {s['weighted']:.0%} of the exposure. Balance owed {s['balance']}. Still unseen by estimate: {s['unseen'] if s['unseen'] is not None else 'unknown'}." + ("" if s["ranked"] else " No request logs were given, so areas are not ranked by real use.")]
    t += ["", "## Stages", "", "| stage | result | seconds |", "|---|---|---|"] + [f"| {k} | {v['state']}: {str(v['said']).replace('|', '/')} | {v['seconds']} |" for k, v in st.get("stages", {}).items()] + ["", "## Not read", ""] + unread(h) + ["", "## Not finished", ""] + ([f"- {e}" for e in E.jload(os.path.join(h.d, "leads.json"), {}).get("errors", [])[:40]] or ["- nothing"]) + ["", "## Wanted", ""] + ([f"- {w}" for w in st.get("wishes", [])] or ["- nothing"])
    open(os.path.join(h.d, "dragon.md"), "w", encoding="utf-8").write("\n".join(E.line(x) for x in t) + "\n")


def main():
    a = sys.argv[1:]
    if not a or a[0] in ("-h", "--help"): print(__doc__); return 2
    if a[0] == "adopt" and len(a) == 2 and not os.path.isdir("adopt"): E.adopt(os.path.abspath(a[1])); print("adopted:", a[1]); return 0
    g = lambda n, dflt=None: a[a.index(n) + 1] if n in a else dflt
    repo = os.path.abspath(a[0]); d = os.path.abspath(g("--out") or repo.rstrip("/") + "-hunt")
    if not os.path.isdir(repo): print("no such folder"); return 2
    d = E.own(d); sf = os.path.join(d, "dragon.json"); st = E.jload(sf, {}); import sandbox
    if "--wish" in a: st.setdefault("wishes", []).append(g("--wish")); E.jsave(sf, st); print("noted"); return 0
    tree = sandbox.tree(repo); eng = E.fp("engine", *[open(os.path.join(HERE, f), encoding="utf-8").read() for f in ("engine.py", "sem.py")], "".join(str(os.path.getmtime(os.path.join(HERE, f))) for f in sorted(os.listdir(HERE)) if f.endswith(".py")))
    if "--fresh" in a or st.get("tree") != tree or st.get("engine") != eng: st = dict(tree=tree, engine=eng, stages={}, wishes=st.get("wishes", []))
    h = Hunt(repo, d, dict(tests="--run-tests" in a)); only = g("--only", "").split(",") if g("--only") else STAGES; bad = 0
    for k in STAGES:
        if k not in only: continue
        if st["stages"].get(k, {}).get("state") == "done" and k not in ("assume", "argue", "cells", "learn", "report"): print(f"{k:10s} kept: {st['stages'][k]['said']}"); continue
        t = time.time()
        try: said, state = getattr(h, k)(), "done"
        except Exception as e: said, state = f"{type(e).__name__}: {e}", "failed"; bad += 1; open(os.path.join(d, f"error-{k}.txt"), "w").write(traceback.format_exc())
        st["lines"] = getattr(h, "lines", st.get("lines", 0)); st["stages"][k] = dict(state=state, said=said, seconds=round(time.time() - t, 1)); E.jsave(sf, st); print(f"{k:10s} {state}: {said}  ({st['stages'][k]['seconds']} s)", flush=True)
    return 2 if bad else 1 if any(x["tier"] in "AB" for x in h.leads()) else 0


if __name__ == "__main__":
    sys.exit(main())
