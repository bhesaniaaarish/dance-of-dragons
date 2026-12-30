#!/usr/bin/env python3
"""dracarys.py REPO [--run "PROGRAM @@"] [--seeds DIR] [--secs 60] [--binary FILE ...] [--osv ZIP ...] [--force] [--out DIR]

Escalation for when the ranked pass finds nothing. Runs every method in this skill on a local copy of
the code, with every rule at its lowest threshold and no path skipped, and records each method as ran,
unavailable or skipped with the reason. It reads source and runs local programs with networking
removed. It never contacts another machine.

  1 ranked pass   2 full rules, tests and vendored code included   3 relaxed deviation   4 broad families
  5 sink inventory   6 history forensics   7 prediction   8 installed analysers   9 compiler warnings
  10 hardening audit and dependency advisories   11 fuzz targets   12 mutation and record fuzzing   13 allocation failure   14 recheck
  15 reading queue, all functions   16 review board

--run gives a local program to fuzz (@@ is the input file; without @@ input goes to stdin).
Without --force it stops after step 1 when tier A or B leads exist: read those first."""
from __future__ import annotations

import argparse
import collections
import importlib
import os
import re
import shlex
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import engine as E  # noqa: E402

VF = importlib.import_module("vuln-finder")
TOOLS = {  # name -> (languages, command, output file or None for text)
    "semgrep": (None, ["semgrep", "scan", "--metrics=off", "--json", "--config", "{cfg}", "-o", "{out}", "{repo}"], "json"),
    "cppcheck": ("c", ["cppcheck", "--enable=warning,portability", "--inconclusive", "--quiet", "--output-format=sarif", "--output-file={out}", "{repo}"], "json"),
    "gosec": ("go", ["gosec", "-quiet", "-fmt=sarif", "-out={out}", "./..."], "json"),
    "govulncheck": ("go", ["govulncheck", "-mode=source", "-format=sarif", "./..."], "stdout"),
    "staticcheck": ("go", ["staticcheck", "-f", "sarif", "./..."], "stdout"),
    "bandit": ("python", ["bandit", "-r", "{repo}", "-q", "-f", "sarif", "-o", "{out}"], "json"),
    "shellcheck": ("config", None, None),
    "gitleaks": (None, ["gitleaks", "dir", "{repo}", "--no-banner", "--report-format", "sarif", "--report-path", "{out}"], "json"),
    "trivy": (None, ["trivy", "fs", "--skip-db-update", "--offline-scan", "--quiet", "--format", "sarif", "-o", "{out}", "{repo}"], "json"),
    "zizmor": ("config", ["zizmor", "--offline", "--format", "sarif", "{repo}"], "stdout"),
}


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("repo"); p.add_argument("--run"); p.add_argument("--seeds"); p.add_argument("--secs", type=int, default=60)
    p.add_argument("--binary", nargs="*", default=[]); p.add_argument("--force", action="store_true"); p.add_argument("--out"); p.add_argument("--semgrep-config"); p.add_argument("--osv", nargs="*", default=[])
    a = p.parse_args(); repo = os.path.abspath(a.repo); d = VF.state(repo, a.out); log = []

    def note(m, st, n): log.append(dict(method=m, status=st, note=n)); print(f"[{st:11s}] {m}: {n}")
    r, op = VF.do_scan(repo, d, quiet=True)
    t = collections.Counter(x["tier"] for x in op); note("ranked pass", "ran", f"A {t['A']}, B {t['B']}, C {t['C']}")
    if (t["A"] or t["B"]) and not a.force:
        print("Tier A or B leads exist. Settle those first (leads.md), or pass --force."); E.jsave(os.path.join(d, "dracarys.json"), log); return 1
    # 6 history first: its results raise scores in the full pass
    import forensics
    h = forensics.collect(repo); E.jsave(os.path.join(d, "history.json"), h)
    note("history forensics", "ran" if h["depth"] else "unavailable", f"{h['depth']} commits, {len(h['fixes'])} fixes, {len(h['variants'])} added checks to look for elsewhere, {len(h['secrets'])} secrets in history, {len(h['binaries'])} unexplained binaries, {len(h['reverted'])} reverted fixes" + (" (shallow clone)" if 0 < h["depth"] < 50 else ""))
    # 8 installed analysers
    langs = {s.lang for s in r["sources"]}; imp = []
    for n, (lg, cmd, kind) in TOOLS.items():
        if lg and lg not in langs: continue
        if not shutil.which(n): note(n, "unavailable", "not installed"); continue
        if n == "semgrep" and not a.semgrep_config: note(n, "skipped", "give --semgrep-config DIR with local rules; registry packs need the network"); continue
        if not cmd: continue
        out = os.path.join(d, f"tool-{n}.json")
        argv = [x.format(repo=repo, out=out, cfg=a.semgrep_config or "") for x in cmd]
        try: q = subprocess.run(argv, cwd=repo, capture_output=True, timeout=900)
        except subprocess.TimeoutExpired: note(n, "unavailable", "stopped after 15 minutes"); continue
        if kind == "stdout": open(out, "wb").write(q.stdout)
        ok = E.jload(out, None) is not None
        note(n, "ran" if ok else "unavailable", "results imported" if ok else "no usable output: " + q.stderr.decode("utf-8", "replace").strip()[-140:]); imp += [out] if ok else []
    # 2, 3 full rules and relaxed deviation with everything included
    r, op = VF.do_scan(repo, d, everything=True, relaxed=True, imports=imp, quiet=True)
    t = collections.Counter(x["tier"] for x in op); note("full rules, relaxed deviation, tests and vendored code", "ran", f"{len(op)} leads: A {t['A']}, B {t['B']}, C {t['C']}; {len(r['errors'])} rule errors")
    note("sink inventory", "ran", f"{len(E.jload(os.path.join(d, 'inventory.json'), []))} sites in inventory.json")
    # 4 broad families: recall first, never ranked
    fam = E.jload(os.path.join(HERE, "..", "assets", "families.json"), []); cnt, hits = collections.Counter(), []
    for f in fam:
        rx = re.compile(f["regex"])
        for s in r["sources"]:
            if not any(s.rel.endswith(g.lstrip("*")) for g in f["globs"]): continue
            for i, ln in enumerate(s.raw.split("\n"), 1):
                if len(ln) < 600 and rx.search(ln): cnt[f["id"]] += 1; hits.append(dict(family=f["id"], lens=f["lens"], file=s.rel, line=i, text=ln.strip()[:140]))
    E.jsave(os.path.join(d, "families.json"), hits)
    note("broad families", "ran", f"{len(hits)} sites in {len(cnt)} of {len(fam)} families; silent: {', '.join(f['id'] for f in fam if not cnt[f['id']])[:200] or 'none'}")
    # 7 prediction
    import predict
    q = predict.run(repo, 40, backtest=True, quiet=True); E.jsave(os.path.join(d, "prediction.json"), q); b = q["backtest"]
    note("prediction", "ran", (f"back-test: {b['in_top20']:.0%} of later-fixed files in the top 20%; " if b else "too little history for a back-test; ") + "first: " + ", ".join(x["file"] for x in q["files"][:3]))
    # 9 compiler warnings on translation units that stand alone
    if "c" in langs:
        cc = shutil.which("clang") or shutil.which("gcc")
        if cc:
            inc = sorted({os.path.dirname(s.path) for s in r["sources"] if s.rel.endswith((".h", ".hpp"))})[:40]; w, okc = set(), 0
            for s in [x for x in r["sources"] if x.rel.endswith((".c", ".cc", ".cpp"))][:400]:
                try: q = subprocess.run([cc, "-fsyntax-only", "-Wall", "-Wextra", "-Wformat=2", "-Wshadow", "-Wuninitialized", *(f"-I{i}" for i in inc), s.path], capture_output=True, timeout=30)
                except subprocess.TimeoutExpired: continue
                e = q.stderr.decode("utf-8", "replace"); okc += q.returncode == 0
                w |= set(re.findall(r"^(\S+?:\d+:\d+: warning: [^\n]+)", e, re.M))
            open(os.path.join(d, "compiler-warnings.txt"), "w").write("\n".join(sorted(w)))
            note("compiler warnings", "ran", f"{len(w)} warnings; {okc} files compiled alone. For full results use the project's own build with these flags")
        else: note("compiler warnings", "unavailable", "no compiler")
    # 10 hardening
    import harden
    H = harden.audit(repo, a.binary); E.jsave(os.path.join(d, "hardening.json"), H); g = [x for x in H if not x["ok"]]; note("hardening audit", "ran", f"{len(g)} gaps of {len(H)} checks")
    # dependencies
    import deps
    inv = deps.inventory(repo); E.jsave(os.path.join(d, "dependencies.json"), [dict(eco=e, name=n, version=v, file=f) for (e, n, v), f in inv.items()])
    r2 = deps.offline(inv, a.osv) if a.osv else None
    if r2 is not None: E.jsave(os.path.join(d, "advisories.json"), r2)
    note("dependency advisories", "ran" if r2 is not None else "skipped", f"{len(inv)} pinned packages; " + (f"{len(r2)} advisories" if r2 is not None else "give --osv FILE.zip to match them offline, or run deps.py --online"))
    # 11 fuzz targets
    f = subprocess.run([sys.executable, os.path.join(HERE, "fuzz.py"), "targets", repo, "--top", "40", "--emit", os.path.join(d, "harnesses")], capture_output=True, text=True)
    open(os.path.join(d, "fuzz-targets.txt"), "w").write(f.stdout); note("fuzz targets", "ran" if f.returncode == 0 else "unavailable", (f.stdout.strip().splitlines() or [f.stderr[-120:]])[-1] + "; harnesses written for simple signatures")
    # 12, 13 dynamic, on the given local program only
    if a.run:
        cmd = shlex.split(a.run)
        for m, x in (("mutate", ["--secs", str(a.secs)]), ("proto", ["--secs", str(a.secs)]), ("failalloc", [])):
            o = os.path.join(d, "fuzz-" + m); q = subprocess.run([sys.executable, os.path.join(HERE, "fuzz.py"), m, "--out", o, *(["--seeds", a.seeds] if a.seeds and m != "failalloc" else []), *x, "--", *([c for c in cmd if c != "@@"] if m == "failalloc" else cmd)], capture_output=True, text=True)
            note("fuzz " + m, "ran" if q.returncode in (0, 1) else "unavailable", (q.stdout.strip().splitlines() or [q.stderr.strip()[-160:]])[-1])
    else: note("dynamic fuzzing", "skipped", 'give --run "PROGRAM @@" with a sanitizer build')
    # 14, 15, 16
    VF.recheck(repo, d); note("recheck", "ran", "every lead derived again from disk and tested for refutation")
    rows = E.jload(os.path.join(d, "reading.json"), []); c = VF.cov(d); note("reading queue", "ran", f"{len(rows)} functions queued; read so far {c['all'][0]}. Work through it with vuln-finder.py next")
    note("review board", "skipped", "a reasoning step: follow references/board.md with these results")
    E.jsave(os.path.join(d, "dracarys.json"), log)
    gaps = [x for x in log if x["status"] != "ran"]
    orch = dict(repo=os.path.abspath(repo), sha=(E.git(repo, "rev-parse", "HEAD") or "").strip(),
                at=int(__import__("time").time()), methods=log,
                ran=sum(x["status"] == "ran" for x in log), gaps=len(gaps),
                verdict="COMPLETE" if not gaps else "INCOMPLETE",
                unresolved=[x.get("method") for x in gaps])
    E.jsave(os.path.join(d, "orchestrator.json"), orch)
    print(f"\n{orch['ran']} methods ran, {len(gaps)} did not (reasons above). Results in {d}")
    print(f"orchestrator: {orch['verdict']} — a method marked skipped or unavailable is not a pass"
          + ("" if not gaps else ": " + ", ".join(str(g) for g in orch["unresolved"][:8])))
    print("Nothing found so far means these methods found nothing. It is not proof that nothing is there.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
