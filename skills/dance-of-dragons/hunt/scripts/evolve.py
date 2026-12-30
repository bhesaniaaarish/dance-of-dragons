#!/usr/bin/env python3
"""evolve.py cycle REPO [--out HUNT_DIR]  |  status  |  rollback  |  curve  |  queue

The loop that makes each hunt better than the last, on its own, with brakes.

  observe    every settled outcome becomes one observation: the rule, the probability it was given and what
             came out. Only two agreeing reviewers or a repeated proof count. An opinion does not.
  mine       confirmed defects with a fix, past fixes of the project and planted defects that were missed
             become rule proposals (rule-mine.py)
  trial      a proposal must report its bad case, stay silent on its good case and stay quiet on the rest of
             the tree. It then runs in the shadow: visible as a weak lead, never above tier C.
  promote    a shadow rule counts once 3 of its leads were confirmed, in 2 projects, at 50 % or better
  demote     any rule that promised more than it kept, after 30 observations
  calibrate  promised against kept, per band and per rule. Under 30 observations it says "too few", not a number
  rollback   each cycle keeps the state before it; one command returns there

Text from the target never becomes an instruction or a rule by itself: only code shapes do."""
from __future__ import annotations

import collections
import glob
import json
import os
import shutil
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import engine as E  # noqa: E402
import improve  # noqa: E402
import proof  # noqa: E402

M = None
MIN = 30
FILES = ("rule-stats.json", "learned-rules.json", "rule-queue.json", "observations.json", "calibration.json")


def rm():
    global M
    if M is None:
        import importlib.util
        s = importlib.util.spec_from_file_location("rule_mine", os.path.join(os.path.dirname(os.path.abspath(__file__)), "rule-mine.py")); M = importlib.util.module_from_spec(s); s.loader.exec_module(M)
    return M


def p(n): return os.path.join(E.home(), n)


def snapshot():
    d = p(os.path.join("history", time.strftime("%Y%m%d-%H%M%S", time.gmtime()) + f"-{time.time_ns() % 10**6:06d}")); os.makedirs(d)
    for f in FILES:
        if os.path.exists(p(f)): shutil.copy2(p(f), d)
    for old in sorted(glob.glob(p("history/*")))[:-20]: shutil.rmtree(old)
    return d


def rollback():
    h = sorted(glob.glob(p("history/*")))
    if not h: return None
    for f in FILES:
        s = os.path.join(h[-1], f)
        if os.path.exists(s): shutil.copy2(s, p(f))
        elif os.path.exists(p(f)): os.remove(p(f))
    shutil.rmtree(h[-1]); return os.path.basename(h[-1])


def outcomes(d):
    """{lead id: True or False}, from a proof that was repeated or from two reviewers who agree."""
    out = {}
    for i, vs in improve.verdicts(d).items():
        s = improve.settled(vs)
        if s: out[i] = s in ("vulnerability", "bug")
    out.update({i: True for i, z in proof.states(d).items() if z == "proven"})
    return out


def observe(repo, d):
    O = E.jload(p("observations.json"), []); have = {(o["project"], o["id"]) for o in O}; done = outcomes(d); new = []
    project = E.fp("project", E.git(repo, "config", "--get", "remote.origin.url").strip() or os.path.basename(os.path.abspath(repo)), "", "")
    for x in E.jload(os.path.join(d, "leads.json"), {}).get("leads", []):
        if x["id"] in done and (project, x["id"]) not in have: new.append(dict(project=project, id=x["id"], rule=x["rule"], kind=x["kind"], p=x.get("p", x["score"] / 100), hit=done[x["id"]], at=int(time.time())))
    O = (O + new)[-20000:]; E.jsave(p("observations.json"), O)
    # vuln-finder verdict already counts reviewers' decisions in rule-stats; proofs without a verdict are added here
    st, V = E.jload(p("rule-stats.json"), {}), improve.verdicts(d)
    for o in new:
        if not improve.settled(V.get(o["id"], [])): st.setdefault(o["rule"], [0, 0])[0 if o["hit"] else 1] += 1
    E.jsave(p("rule-stats.json"), st); return new


def calibrate(O=None):
    O = E.jload(p("observations.json"), []) if O is None else O; bands, by = [], collections.defaultdict(list)
    for lo in range(0, 100, 20):
        b = [o for o in O if lo <= min(99, o["p"] * 100) < lo + 20]
        bands.append(dict(band=f"{lo}-{lo + 20} %", n=len(b), promised=round(sum(o["p"] for o in b) / len(b), 3) if b else None, kept=round(sum(o["hit"] for o in b) / len(b), 3) if len(b) >= MIN else None))
    for o in O: by[o["rule"]].append(o)
    rules = {}
    for r, b in by.items():
        b = b[-200:]; n, pr, k = len(b), sum(o["p"] for o in b) / len(b), sum(o["hit"] for o in b) / len(b)
        rules[r] = dict(n=n, promised=round(pr, 3), kept=round(k, 3), factor=round(max(0.3, min(1.15, (k * n + pr * 5) / ((n + 5) * max(pr, 0.05)))), 3) if n > MIN else 1.0, demoted=n > MIN and pr - k > 0.15)
    c = dict(at=int(time.time()), n=len(O), brier=round(sum((o["p"] - o["hit"]) ** 2 for o in O) / len(O), 4) if len(O) >= MIN else None, bands=bands, rules=rules); E.jsave(p("calibration.json"), c); return c


def trial(x, src):
    """Does the proposal behave on the tree it came from?"""
    m = rm()
    try: r = m.compile_(x)
    except Exception as e: return False, f"does not compile: {e}"
    if not m.hits(r, x["bad"], x["langs"][0]): return False, "misses its own bad case"
    if m.hits(r, x["good"], x["langs"][0]): return False, "reports its own good case"
    n = files = 0
    for s in src:
        if s.lang not in x["langs"]: continue
        files += 1
        try:
            with E.limit(2): k = len({s.line(o) for f in list(s.funcs) + [E.Func("<file>", "", 0, 0, len(s.raw), s.rel)] for o, _ in r["fn"](s, f, {})})
        except E.RuleTimeout: return False, "too slow"
        n += k
        if n > max(6, len(src) // 40): return False, f"too loud: over {n} hits in one tree"
    return True, f"{n} hits in {files} files"


def advance(src):
    """Queue to shadow, shadow to active, active to retired."""
    Q, L, said = E.jload(p("rule-queue.json"), []), E.jload(p("learned-rules.json"), []), []; O = E.jload(p("observations.json"), []); have = {x["id"] for x in L}
    for x in Q:
        if x["state"] != "proposed": continue
        good, why = trial(x, src); x["state"], x["trial"] = ("shadow" if good else "rejected"), why; said.append(f"{x['id']}: {x['state']} ({why})")
        if good and x["id"] not in have: L.append(dict(x, conf=30))
    for x in L:
        o = [o for o in O if o["rule"] == x["id"]]; h = sum(z["hit"] for z in o); pr = len({z["project"] for z in o if z["hit"]})
        if x.get("state") == "shadow" and h >= 3 and pr >= 2 and h / len(o) >= 0.5: x["state"], x["conf"] = "active", 55; said.append(f"{x['id']}: now counts ({h} of {len(o)} confirmed in {pr} projects)")
        elif x.get("state") in ("shadow", "active") and len(o) >= 5 and h / len(o) < 0.2: x["state"], x["conf"] = "retired", 5; said.append(f"{x['id']}: retired ({h} of {len(o)} confirmed)")
    E.jsave(p("rule-queue.json"), Q); E.jsave(p("learned-rules.json"), L); return said


def mine(repo, d):
    """Proposals from this hunt: fixed findings here, then the project's older fixes."""
    m, n = rm(), 0
    for q in glob.glob(os.path.join(d, "fixes", "*.json")):
        z = E.jload(q, {})
        if {"bad", "good", "cwe", "lang"} <= set(z):
            x, _ = m.pair(z["bad"], z["good"], z["cwe"], z["lang"], z.get("why"), "finding " + str(z.get("id"))); n += bool(x and m.propose(x))
    L = m.load("lineage", "lineage.py")
    for f in L.fixes(repo, 24)[:60]:
        for file in f["files"][:4]:
            lg, a, b = E.lang_of(file), E.git(repo, "show", f"{f['commit']}^:{file}"), E.git(repo, "show", f"{f['commit']}:{file}")
            if lg not in (None, "config") and a and b and max(len(a), len(b)) < 200000:
                x, _ = m.pair(*m.trim(a, b), f["cwe"], lg, "Fixed before: " + f["subject"][:120], f"{f['commit']}:{file}"); n += bool(x and m.propose(x))
        if n >= 25: break
    return n


def cycle(repo, d, src=None):
    kept = snapshot(); new = observe(repo, d); n = mine(repo, d); said = advance(src or E.load_sources(repo, False)[0]); c = calibrate()
    miss = [k for k, v in E.jload(os.path.join(d, "injected.json"), {}).get("shapes", {}).items() if v["planted"] and v["found"] < v["planted"]]
    r = improve.build(d); L = E.jload(p("learned-rules.json"), []); st = collections.Counter(x.get("state", "active") for x in L)
    t = ["# What this hunt taught", "", f"- {len(new)} new observations, {c['n']} in total", f"- {n} new rule proposals; learned rules: " + (", ".join(f"{v} {k}" for k, v in st.items()) or "none"), f"- still blind to planted shapes: {', '.join(miss) or 'none measured'}", f"- state before this cycle: {os.path.basename(kept)} (evolve.py rollback)", ""]
    t += ["## Decisions", ""] + ([f"- {s}" for s in said] or ["- none"]) + ["", "## Calibration", ""] + curve(c) + ["", "## Next", ""] + ["- " + a for a in improve.actions(r)]
    open(os.path.join(d, "learning.md"), "w", encoding="utf-8").write("\n".join(t) + "\n")
    with open(p("improvement-log.jsonl"), "a", encoding="utf-8") as f: f.write(json.dumps(dict(r, observations=len(new), proposals=n, blind=miss, decisions=len(said))) + "\n")
    return dict(observations=len(new), proposals=n, decisions=said, blind=miss, brier=c["brier"])


def curve(c):
    t = ["| band | observations | promised | kept |", "|---|---|---|---|"] + [f"| {b['band']} | {b['n']} | {b['promised'] if b['promised'] is not None else ''} | {b['kept'] if b['kept'] is not None else 'too few'} |" for b in c["bands"]]
    return t + [f"\nRules that promised too much: {', '.join(r for r, v in c['rules'].items() if v['demoted']) or 'none with ' + str(MIN) + ' observations or more'}"]


def main():
    a = sys.argv[1:]
    if not a or a[0] in ("-h", "--help"): print(__doc__); return 2
    if a[0] == "cycle":
        d = a[a.index("--out") + 1] if "--out" in a else os.path.abspath(a[1].rstrip("/")) + "-hunt"; d = E.own(d)
        if not os.path.exists(os.path.join(d, "leads.json")): print("run scan first"); return 2
        r = cycle(a[1], d); print(f"{r['observations']} observations, {r['proposals']} proposals, {len(r['decisions'])} decisions; {d}/learning.md"); return 0
    if a[0] == "rollback": r = rollback(); print(f"back to the state before {r}" if r else "nothing to go back to"); return 0 if r else 1
    if a[0] == "curve": print("\n".join(curve(calibrate()))); return 0
    if a[0] == "queue": [print(f"{x['state']:9s} {x['id']} {x['cwe']} {x['langs'][0]}  {x.get('trial', '')}  from {x['origin']}") for x in E.jload(p("rule-queue.json"), [])]; return 0
    if a[0] == "status":
        L = E.jload(p("learned-rules.json"), []); print(f"{len(E.jload(p('observations.json'), []))} observations; learned rules: {dict(collections.Counter(x.get('state', 'active') for x in L))}; {len(glob.glob(p('history/*')))} states to go back to"); return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
