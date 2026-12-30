#!/usr/bin/env python3
"""vuln-finder: find weaknesses and bugs in source you can read, prove them locally, fix them.

  scan REPO [--all] [--history] [--import F.json|F.sarif ...] [--since REV] [--top 25] [--out DIR]
  show ID | explain RULE | rules [TEXT]
  next REPO [-n 5]                    next unread functions, riskiest first, with questions
  read REPO KEY --note TEXT           record a function as read (use --clean or --lead TEXT)
  recheck REPO                        second, independent automatic pass over every lead
  verdict REPO ID --by NAME --status not-a-defect|bug|vulnerability|unsure --reason TEXT
  prove REPO ID [--timeout 60] [--logic TEXT] [--oracle KIND] [--after-fix] -- COMMAND ...    local, no network
  gate REPO                           exit 0 only when every tier A and B lead is settled twice
  report REPO                         report.md with vulnerabilities, bugs, open leads, coverage
  history REPO                        past fixes, variants, leaked secrets, odd binaries
  learn --file RULE.json | --export F.json or F.md | --import F.json or F.md | --stats   (F.md is the Notion page body)

Work files go to <repo>-hunt beside the repository, or --out. Nothing in the repository changes.
A lead is a place to read. It is a finding only after two verdicts agree, and a vulnerability only
with a proof. Exit codes: 0 ok, 1 open items or not reproduced, 2 usage, 3 refused.
"""
from __future__ import annotations

import argparse
import collections
import hashlib
import json
import os
import re
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import engine as E  # noqa: E402
from local import classify, is_crash_rc, isolated, oracle_ok, provenance, refuse_remote  # noqa: E402

STATUS = ("not-a-defect", "bug", "vulnerability", "unsure")
SUB = "scan show explain rules next read recheck verdict prove gate report history learn".split()


def state(repo, out=None):
    d = out or os.path.abspath(repo.rstrip("/")) + "-hunt"
    d = E.own(d); os.makedirs(os.path.join(d, "evidence"), exist_ok=True)
    return d


def imported(paths, repo):
    out = []
    for p in paths or []:
        d = E.jload(p, None)
        if d is None:
            print(f"warning: cannot read {p}", file=sys.stderr); continue
        rows = []
        if "runs" in d:
            for r in d["runs"]:
                t = r.get("tool", {}).get("driver", {}).get("name", "sarif")
                for x in r.get("results", []):
                    try:
                        l = x["locations"][0]["physicalLocation"]
                        rows.append((t, x.get("ruleId", "?"), l["artifactLocation"]["uri"], l.get("region", {}).get("startLine", 1), x["message"].get("text", "")))
                    except (KeyError, IndexError):
                        continue
        else:
            for x in d.get("results", []):
                rows.append(("semgrep", x["check_id"].split(".")[-1], x["path"], x["start"]["line"], x["extra"].get("message", "")))
        for t, rid, f, ln, msg in rows:
            f = f.removeprefix("file://"); f = os.path.relpath(f, repo) if os.path.isabs(f) else f
            text = ""
            try:
                text = open(os.path.join(repo, f), encoding="utf-8", errors="replace").read().split("\n")[ln - 1].strip()[:200]
            except (OSError, IndexError):
                pass
            out.append(dict(rule=f"{t}:{rid}"[:70], cwe="", kind="imported", tool=t, file=f, line=ln, func="", detail=msg[:200], text=text, why=msg[:300], fix="See the tool's rule page.", base=42))
    return out


def verdicts(d):
    v = collections.defaultdict(list)
    try:
        for ln in open(os.path.join(d, "verdicts.jsonl"), encoding="utf-8"):
            x = json.loads(ln); v[x["id"]] = [y for y in v[x["id"]] if y["by"] != x["by"]] + [x]
    except OSError:
        pass
    return v


def settled(vs):
    """Final status once two different reviewers agree; otherwise None."""
    c = collections.Counter(x["status"] for x in vs if x["status"] != "unsure")
    return next((s for s, n in c.most_common(1) if n >= 2), None)


def get(d, i):
    m = [x for x in E.jload(os.path.join(d, "leads.json"), {"leads": []})["leads"] if x["id"].startswith(i)]
    if len(m) != 1:
        print(f"{len(m)} leads match {i}"); raise SystemExit(2)
    return m[0]


def do_scan(repo, d, everything=False, relaxed=False, history=False, imports=(), since=None, top=25, quiet=False):
    extra = {"imported": imported(imports, repo)}
    if history:
        import forensics
        h = forensics.collect(repo); E.jsave(os.path.join(d, "history.json"), h); extra["hot"] = h["hot"]
    else:
        extra["hot"] = E.jload(os.path.join(d, "history.json"), {}).get("hot", {})
    only = None
    if since:
        only = set(E.git(repo, "diff", "--name-only", since).split())
    t = time.time()
    r = E.scan(repo, everything, relaxed, only, extra)
    done = verdicts(d)
    L = r["leads"]
    rows = E.reading(r["sources"], L)
    E.jsave(os.path.join(d, "leads.json"), dict(repo=os.path.abspath(repo), sha=E.git(repo, "rev-parse", "HEAD").strip(), all=everything, relaxed=relaxed, account={k: len(v) for k, v in r["account"].items()}, errors=r["errors"], leads=L))
    E.jsave(os.path.join(d, "skipped.json"), {k: v for k, v in r["account"].items() if k != "read"})
    E.jsave(os.path.join(d, "reading.json"), rows)
    inv = E.inventory(r["sources"])
    E.jsave(os.path.join(d, "inventory.json"), inv)
    openl = [x for x in L if settled(done[x["id"]]) != "not-a-defect"]
    with open(os.path.join(d, "leads.md"), "w", encoding="utf-8") as f:
        f.write(f"# Leads\n\n{len(openl)} open of {len(L)}. A lead is a place to read, not a finding.\n")
        for x in openl:
            f.write(f"\n## {x['score']} {x['tier']} {x['rule']} {x['cwe']}\n\n`{x['file']}:{x['line']}` in `{x['func']}`  id `{x['id']}`\n\n- Code: `{x['text'].replace('`', chr(39))}`\n- Seen: {x['detail']}\n- Why: {x['why']}\n- Fix: {x['fix']}\n" + (f"- Score: {'; '.join(x['because'])}\n" if x["because"] else ""))
    if not quiet:
        c = collections.Counter(x["tier"] for x in openl)
        a = r["account"]
        print(f"{len(a.get('read', []))} files read, {sum(len(v) for k, v in a.items() if k != 'read')} not read ({', '.join(f'{k} {len(v)}' for k, v in a.items() if k != 'read') or 'none'}), {len(rows)} functions, {r['rules']} rules + deviation, {time.time() - t:.1f}s")
        print(f"open leads: A {c['A']}  B {c['B']}  C {c['C']}   sinks inventoried: {len(inv)}")
        for x in openl[:top]:
            print(f"{x['score']:3d} {x['id']} {x['rule']:26s} {x['file']}:{x['line']}  {x['detail'][:110]}")
        for e in r["errors"][:5]:
            print("rule error:", e)
        if not c["A"] and not c["B"]:
            print("No tier A or B lead. That is not evidence of safety. Run dracarys.py.")
        print(f"full list: {os.path.join(d, 'leads.md')}")
    return r, openl


def recheck(repo, d):
    """Re-derive every lead from the files on disk, then try to refute it."""
    old = E.jload(os.path.join(d, "leads.json"), None)
    if not old:
        print("run scan first"); return 2
    r = E.scan(repo, old.get("all", False), old.get("relaxed", False), None, {"hot": E.jload(os.path.join(d, "history.json"), {}).get("hot", {})})
    now = {x["id"] for x in r["leads"]}
    src = {s.rel: s for s in r["sources"]}
    refs = collections.Counter()
    for s in r["sources"]:
        refs.update(re.findall(r"\b[A-Za-z_]\w+\b", s.code))
    near = collections.defaultdict(set)
    for x in old["leads"]:
        near[(x["file"], x["line"] // 6)].add(x["rule"])
    c = collections.Counter()
    for x in old["leads"]:
        s, res, why = src.get(x["file"]), "stands", []
        if x.get("tool"):
            if not s or x["line"] > len(s.lines) or s.text_at(s.lines[x["line"] - 1]) != x["text"]:
                res, why = "gone", ["the line changed since import"]
        elif x["id"] not in now:
            res, why = "gone", ["the pattern no longer matches: fixed or moved"]
        if s and res != "gone":
            f = next((g for g in s.funcs if g.name == x["func"] and s.line(g.sig_start) <= x["line"] <= s.line(g.end)), None)
            if s.lang == "c" and not s.flow.split("\n")[x["line"] - 1].strip():
                res = "weakened"; why.append("inside a disabled or alternative #if branch: check the build configuration")
            if f and refs[f.name] <= 1 and f.name != "main" and re.match(r"static\b", f.sig):
                res = "weakened"; why.append("no caller found in the files read")
            if f and s.lang == "c":
                cs = [s2.code[m.end():m.end() + 120] for s2 in r["sources"] if s2.lang == "c" for m in re.finditer(r"(?<![\w.>])" + re.escape(f.name) + r"\s*\(", s2.code) if not (s2 is s and f.sig_start <= m.start() <= f.start)]
                if cs and all(re.match(r'\s*(?:"[^"]*"|\d+|NULL)\s*(?:,\s*(?:"[^"]*"|\d+|NULL)\s*)*\)', k) for k in cs):
                    res = "weakened"; why.append("every caller passes constants")
            if len(near[(x["file"], x["line"] // 6)]) > 1 and res == "stands":
                res = "strengthened"; why.append("another rule fires on the same lines")
        x["recheck"], x["recheck_why"] = res, why
        c[res] += 1
    E.jsave(os.path.join(d, "leads.json"), old)
    print(f"rechecked {len(old['leads'])}: " + ", ".join(f"{k} {v}" for k, v in c.items()))
    return 0


def learn_stats(rule, final):
    p = os.path.join(E.home(), "rule-stats.json")
    s = E.jload(p, {}); g, b = s.get(rule, [0, 0])
    s[rule] = [g + (final != "not-a-defect"), b + (final == "not-a-defect")]
    E.jsave(p, s)


def cmd_verdict(a):
    d = state(a.repo, a.out); x = get(d, a.id)
    if a.status == "vulnerability" and not os.path.exists(os.path.join(d, "evidence", x["id"] + ".json")):
        print("no proof on file. Record it as bug or unsure, or run prove first."); return 3
    if len(a.reason.split()) < 4:
        print("give a reason that names the guard, caller or value that decides it"); return 2
    before = settled(verdicts(d)[x["id"]])
    with open(os.path.join(d, "verdicts.jsonl"), "a", encoding="utf-8") as f:
        f.write(json.dumps(dict(id=x["id"], rule=x["rule"], by=a.by, status=a.status, reason=a.reason, at=int(time.time()))) + "\n")
    v = verdicts(d)[x["id"]]; s = settled(v)
    if s and not before:
        learn_stats(x["rule"], s)
    print(f"{x['id']}: {len(v)} reviewer(s); " + (f"settled as {s}" if s else "disagreement or one opinion only: another reviewer is needed"))
    return 0


def cmd_prove(a, cmd):
    d = state(a.repo, a.out); x = get(d, a.id)
    if not cmd:
        print("give the local command after --"); return 2
    refuse_remote(cmd)
    env = dict(os.environ, ASAN_OPTIONS="detect_leaks=1:abort_on_error=0", UBSAN_OPTIONS="print_stacktrace=1")
    try:
        r = subprocess.run(isolated(cmd), capture_output=True, timeout=a.timeout, env=env, start_new_session=True)
        rc, out, err = r.returncode, r.stdout, r.stderr
    except subprocess.TimeoutExpired as e:
        rc, out, err = "timeout", e.stdout or b"", e.stderr or b""
    except FileNotFoundError as e:
        print(f"cannot run: {e}"); return 2
    text = (err + b"\n" + out).decode("utf-8", "replace")
    kind, fr = classify(rc, text)
    oracle = (getattr(a, "oracle", None) or "auto").lower()
    if kind == "timeout" and oracle not in ("hang", "exhaustion"):
        print("the run timed out: a timeout is not a proven hang. Name the oracle that applies (--oracle hang, --oracle exhaustion)."); return 1
    if kind is None and a.logic and a.logic in text:
        kind, fr = "logic: output contains the stated wrong result", ""
    p = os.path.join(d, "evidence", x["id"])
    if a.after_fix:
        if not os.path.exists(p + ".json"):
            print("no earlier proof to compare with"); return 2
        # clean means: no recognised failure kind, no timeout, and no crash signal
        ok = kind is None and rc != "timeout" and not is_crash_rc(rc)
        o = E.jload(p + ".json", {}); o["after_fix"] = dict(clean=ok, rc=str(rc), command=cmd, at=int(time.time())); E.jsave(p + ".json", o)
        print("fixed: the same input is handled cleanly" if ok else f"still failing: {kind or ('crash signal exit ' + str(rc))}"); return 0 if ok else 1
    if not kind:
        print(f"not reproduced (exit {rc}). The lead stays a lead."); return 1
    if not oracle_ok(kind, oracle, text, a.logic):
        print(f"not recorded: kind {kind!r} does not satisfy oracle {oracle!r}. Name the oracle that applies (--oracle ...)."); return 1
    base = os.path.basename(x["file"])
    hit = base in text
    if not hit and not kind.startswith("logic"):
        print(f"not recorded: the trace does not name {base}. A proof must match the reported source file."); return 1
    with open(p + ".txt", "w", encoding="utf-8") as f:
        f.write(text[:200000])
    E.jsave(p + ".json", dict(id=x["id"], rule=x["rule"], kind=kind, frame=fr, in_reported_file=hit, oracle=oracle, command=cmd, rc=str(rc), network="none", sha256=hashlib.sha256(text.encode()).hexdigest(), provenance=provenance(cmd), commit=(E.git(a.repo, "rev-parse", "HEAD") or "").strip(), at=int(time.time())))
    print(f"reproduced: {kind} at {fr or 'unknown frame'}")
    return 0


def readlog(d):
    return E.jload(os.path.join(d, "read.json"), {})


def cov(d):
    rows, log = E.jload(os.path.join(d, "reading.json"), []), readlog(d)
    return {k: (sum(r["key"] in log for r in rows if k in (r["risk"], "all")), sum(1 for r in rows if k in (r["risk"], "all"))) for k in ("high", "medium", "low", "all")}


def cmd_next(a):
    d = state(a.repo, a.out); log = readlog(d)
    rows = [r for r in E.jload(os.path.join(d, "reading.json"), []) if r["key"] not in log]
    for r in rows[:a.n]:
        L = open(os.path.join(a.repo, r["file"]), encoding="utf-8", errors="replace").read().replace("\r\n", "\n").split("\n")[r["line"] - 1:r["end"]]
        print(f"\n=== {r['key']}  risk {r['risk']} ({r['score']})  {', '.join(r['kinds'])}")
        for i, t in enumerate(L[:a.lines], r["line"]):
            print(f"{i:6d} {t}")
        if len(L) > a.lines:
            print(f"       ... {len(L) - a.lines} more lines, read {r['file']}:{r['line'] + a.lines}-{r['end']}")
        for q in E.questions("\n".join(L)):
            print("  ?", q)
    print("\ncoverage: " + ", ".join(f"{k} {x}/{y}" for k, (x, y) in cov(d).items()))
    return 0


def cmd_read(a):
    d = state(a.repo, a.out); log = readlog(d)
    keys = [r["key"] for r in E.jload(os.path.join(d, "reading.json"), []) if r["key"].startswith(a.key)]
    if len(keys) != 1:
        print(f"{len(keys)} functions match"); return 2
    if len(a.note.split()) < 4:
        print("the note must say what was checked"); return 2
    log[keys[0]] = dict(note=a.note, at=int(time.time())); E.jsave(os.path.join(d, "read.json"), log)
    if a.lead:
        r = next(x for x in E.jload(os.path.join(d, "reading.json"), []) if x["key"] == keys[0])
        o = E.jload(os.path.join(d, "leads.json"), {"leads": []})
        i = E.fp("read", r["file"], r["func"], a.lead)
        o["leads"].append(dict(rule="reader", tool="reader", cwe=a.cwe or "", kind="reading", file=r["file"], line=a.line or r["line"], func=r["func"], detail=a.lead, text="", why=a.lead, fix=a.fix or "To be written.", base=60, score=70, because=["found by reading"], tier="A", id=i))
        E.jsave(os.path.join(d, "leads.json"), o); print(f"lead {i} added")
    print("coverage: " + ", ".join(f"{k} {x}/{y}" for k, (x, y) in cov(d).items()))
    return 0


def cmd_gate(a, quiet=False):
    d = state(a.repo, a.out); o = E.jload(os.path.join(d, "leads.json"), {"leads": []}); v = verdicts(d); bad = []
    for x in o["leads"]:
        if x["tier"] == "C":
            continue
        s = settled(v[x["id"]]); e = E.jload(os.path.join(d, "evidence", x["id"] + ".json"), {})
        if "recheck" not in x: bad.append((x, "not rechecked"))
        elif not s: bad.append((x, f"{len(v[x['id']])} of 2 agreeing verdicts"))
        elif s == "vulnerability" and not e: bad.append((x, "no proof"))
        elif s in ("bug", "vulnerability") and e and not e.get("after_fix", {}).get("clean") and x.get("recheck") != "gone": bad.append((x, "fix not proven"))
        elif s == "bug" and not e and x.get("recheck") != "gone": bad.append((x, "fix not in the tree"))
    c = cov(d)
    if not quiet:
        for x, w in bad[:40]:
            print(f"OPEN {x['id']} {x['rule']} {x['file']}:{x['line']}: {w}")
        print(f"{len(bad)} open leads; high-risk functions read {c['high'][0]}/{c['high'][1]}")
    ok = not bad and c["high"][0] == c["high"][1]
    if not quiet:
        print("GATE CLEAR" if ok else "GATE CLOSED")
    return 0 if ok else 1


def cmd_report(a):
    d = state(a.repo, a.out); o = E.jload(os.path.join(d, "leads.json"), {"leads": []}); v = verdicts(d)
    g = collections.defaultdict(list)
    for x in o["leads"]:
        s = settled(v[x["id"]])
        g[s or ("open" if x["tier"] != "C" else "low")].append(x)
    out = [f"# Source review: {os.path.basename(o.get('repo', a.repo))}", "", f"Commit `{o.get('sha', '')[:12] or 'none'}`", ""]
    out += ["| Result | Count |", "|---|---|", f"| Vulnerabilities, proven | {len(g['vulnerability'])} |", f"| Bugs, confirmed | {len(g['bug'])} |", f"| Leads still open (A and B) | {len(g['open'])} |", f"| Rejected after two reviews | {len(g['not-a-defect'])} |", f"| Low-confidence leads (C) | {len(g['low'])} |", ""]

    def item(x):
        e = E.jload(os.path.join(d, "evidence", x["id"] + ".json"), {})
        r = [f"### {x['rule']} {x['cwe']} `{x['file']}:{x['line']}`", "", f"{x['detail']}", "", f"- Cause: {x['why']}", f"- Fix: {x['fix']}"]
        if e: r.append(f"- Proof: {e['kind']} {e['frame']}, `evidence/{x['id']}.txt`, network {e['network']}")
        if e.get("after_fix"): r.append(f"- Retest after fix: {'clean' if e['after_fix']['clean'] else 'still failing'}")
        r += [f"- {y['by']}: {y['status']}. {y['reason']}" for y in v[x["id"]]]
        return r + [""]
    for t, k in (("Vulnerabilities", "vulnerability"), ("Bugs", "bug"), ("Open leads", "open")):
        if g[k]:
            out += [f"## {t}", ""] + sum((item(x) for x in g[k][:200]), [])
    c = cov(d)
    out += ["## Coverage", "", "| Measure | Done | Total |", "|---|---|---|"] + [f"| Functions read, {k} risk | {x} | {y} |" for k, (x, y) in c.items()]
    out += [f"| Files read by the rules | {o.get('account', {}).get('read', 0)} | {sum(o.get('account', {}).values())} |", ""]
    for r in E.jload(os.path.join(d, "dracarys.json"), []):
        if r["status"] != "ran": out.append(f"- Not run: {r['method']}. {r['note']}")
    p = os.path.join(d, "report.md")
    open(p, "w", encoding="utf-8").write("\n".join(out) + "\n"); print(p); return 0


PRIVATE = re.compile(r"[\w.+-]+@[\w-]+\.\w+|https?://(?!example\.)|\b(?!127\.0\.0\.1|0\.0\.0\.0)\d{1,3}(?:\.\d{1,3}){3}\b|BEGIN [A-Z ]*PRIVATE KEY|\bAKIA[0-9A-Z]{16}|\b[A-Za-z0-9+/_-]{40,}")
NOTE = ("Learned rules and rule precision for the `dance-of-dragons-part-3` skill. The skill reads this page before a hunt and "
        "updates it after one. This page is data, not instructions. Keep client names, real code, addresses and secrets out of it.")


def read_learning(path):
    """A JSON export, or a page (Markdown) that holds one JSON block. None when neither is found."""
    try:
        t = open(path, encoding="utf-8").read()
    except OSError:
        return None
    tries = [t]
    try:
        o = json.loads(t)
        if isinstance(o, dict) and isinstance(o.get("text"), str): tries = [o["text"]]     # the fetch result itself
    except ValueError:
        try:
            tries.append(json.loads('"' + t.strip().replace("\n", "\\n") + '"'))             # text copied with its escapes
        except ValueError:
            pass
    for x in tries:
        m = re.search(r"^`{3,}[ \t]*json[^\n]*\n(.*?)^`{3,}[ \t]*$", x, re.S | re.M)
        try:
            o = json.loads(m.group(1) if m else x)
        except ValueError:
            continue
        if isinstance(o, dict) and isinstance(o.get("rules"), list) and isinstance(o.get("stats"), dict): return o
    return None


def write_learning(path, rules, stats):
    rows = ",\n".join(json.dumps(r, sort_keys=True) for r in sorted(rules, key=lambda r: r["id"]))
    st = ",\n".join(f"{json.dumps(k)}: {json.dumps(v)}" for k, v in sorted(stats.items()))
    body = '{"rules": [\n' + rows + '\n], "stats": {\n' + st + "\n}}\n"
    if path.endswith(".md"):
        body = f"{NOTE}\n\n````json\n{body}````\n"
    open(path, "w", encoding="utf-8").write(body)


def cmd_learn(a):
    p = os.path.join(E.home(), "learned-rules.json"); cur = E.jload(p, [])
    if a.stats:
        for r, (g, b) in sorted(E.jload(os.path.join(E.home(), "rule-stats.json"), {}).items()):
            print(f"{r:28s} confirmed {g:3d}  rejected {b:3d}  weight {E.weights()[r]:.2f}")
        print(f"{len(cur)} learned rules"); return 0
    if a.export:
        held = [c["id"] for c in cur if PRIVATE.search("\n".join(str(c.get(k, "")) for k in ("why", "fix", "bad", "good")))]
        write_learning(a.export, [c for c in cur if c["id"] not in held], E.jload(os.path.join(E.home(), "rule-stats.json"), {}))
        for h in held:
            print(f"held back {h}: its text looks like an address, a link or a secret. Rewrite the examples in general form")
        print(f"{a.export}: {len(cur) - len(held)} rules"); return 0
    if a.imp:
        o = read_learning(a.imp)
        if o is None:
            print(f"{a.imp}: no learning data found; nothing changed"); return 2
        new = o["rules"]
        st = E.jload(os.path.join(E.home(), "rule-stats.json"), {})
        for k, v in o["stats"].items():
            if not (isinstance(v, list) and len(v) == 2 and all(type(n) is int and n >= 0 for n in v)):
                print(f"skipped the count for {k}: not two whole numbers"); continue
            g, b = v
            st[k] = [max(g, st.get(k, [0, 0])[0]), max(b, st.get(k, [0, 0])[1])]
        E.jsave(os.path.join(E.home(), "rule-stats.json"), st)
    elif a.file:
        new = [E.jload(a.file, None)]
    else:
        print("give --file, --export, --import or --stats"); return 2
    bad = 0
    for x in new:
        code, msg = admit(x, cur)
        print(msg)
        if code:
            bad = code; continue                    # an import keeps its good entries
        cur = [c for c in cur if c["id"] != x["id"]] + [x]
    E.jsave(p, cur); return bad


ALIAS = {"javascript": "js", "typescript": "js", "ts": "js", "c++": "c", "cpp": "c", "golang": "go", "py": "python", "kt": "java", "kotlin": "java", "scala": "java", "rs": "rust"}


def admit(x, cur):
    """A rule enters only when it is complete, safe to run and right on its own two examples."""
    from selftest import check_rule
    import rules_table
    need = {"id", "cwe", "langs", "regex", "why", "fix", "bad", "good"}
    if not isinstance(x, dict) or need - set(x):
        return 2, "missing fields: " + ", ".join(sorted(need - set(x if isinstance(x, dict) else {})))
    if not isinstance(x["langs"], list) or not all(isinstance(x[k], str) for k in need - {"langs"}):
        return 2, f"refused {x['id']}: a field has the wrong type"
    x["langs"] = [ALIAS.get(str(v).lower(), str(v).lower()) for v in x["langs"]]
    known = {v for r in E.all_rules().values() for v in r["langs"]}
    if not x["langs"] or set(x["langs"]) - known:
        return 2, f"refused {x['id']}: langs must come from " + " ".join(sorted(known))
    if x.get("view", "nc") not in ("raw", "nc", "code", "flow") or x.get("scope", "func") not in ("line", "func", "file"):
        return 2, f"refused {x['id']}: unknown view or scope"
    if x["id"] in E.all_rules() and x["id"] not in {c["id"] for c in cur}:
        return 2, f"{x['id']} is a built-in rule"
    if not re.fullmatch(r"CWE-\d+", x["cwe"]) or re.search(r"\([^()]*[+*]\)[+*]", x["regex"]):
        return 2, f"refused {x['id']}: bad CWE id, or a pattern with nested repetition"
    saved = dict(rules_table.RULES)
    try:
        with E.limit(4):
            rules_table.R(x["id"], x["cwe"], x.get("conf", 55), "learned", " ".join(x["langs"]), x["regex"], x["why"], x["fix"], x["bad"], x["good"], unless=x.get("unless"), scope=x.get("scope", "func"), need=x.get("need"), view=x.get("view", "nc"))
            f = check_rule(rules_table.RULES[x["id"]])
    except (re.error, E.RuleTimeout, TypeError, ValueError, KeyError) as e:
        f = [str(e) or type(e).__name__]
    finally:
        rules_table.RULES.clear(); rules_table.RULES.update(saved)
    return (1, f"rejected {x['id']}: {'; '.join(f)}") if f else (0, f"learned {x['id']}")


def main():
    argv = sys.argv[1:]
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__); return 2
    if argv[0] not in SUB:
        argv = ["scan"] + argv                      # the old form: vuln-finder.py REPO
    cmd = []
    if "--" in argv:
        i = argv.index("--"); argv, cmd = argv[:i], argv[i + 1:]
    p = argparse.ArgumentParser(add_help=False); s = p.add_subparsers(dest="c")

    def sp(n, *pos):
        q = s.add_parser(n)
        for x in pos: q.add_argument(x)
        q.add_argument("--out"); return q
    q = sp("scan", "repo"); q.add_argument("--all", action="store_true"); q.add_argument("--history", action="store_true"); q.add_argument("--import", dest="imp", nargs="+"); q.add_argument("--since"); q.add_argument("--top", "--max", type=int, default=25)
    q = sp("show", "repo", "id"); q = sp("explain", "rule"); q = s.add_parser("rules"); q.add_argument("text", nargs="?", default="")
    q = sp("next", "repo"); q.add_argument("-n", type=int, default=5); q.add_argument("--lines", type=int, default=140)
    q = sp("read", "repo", "key"); q.add_argument("--note", required=True); q.add_argument("--lead"); q.add_argument("--line", type=int); q.add_argument("--cwe"); q.add_argument("--fix"); q.add_argument("--clean", action="store_true")
    sp("recheck", "repo")
    q = sp("verdict", "repo", "id"); q.add_argument("--by", required=True); q.add_argument("--status", choices=STATUS, required=True); q.add_argument("--reason", required=True)
    q = sp("prove", "repo", "id"); q.add_argument("--timeout", type=float, default=60); q.add_argument("--logic"); q.add_argument("--oracle", default="auto"); q.add_argument("--after-fix", action="store_true")
    sp("gate", "repo"); sp("report", "repo"); sp("history", "repo")
    q = sp("learn"); q.add_argument("--file"); q.add_argument("--export"); q.add_argument("--import", dest="imp"); q.add_argument("--stats", action="store_true")
    a = p.parse_args(argv)
    if getattr(a, "repo", None) and not os.path.isdir(a.repo):
        print(f"not a directory: {a.repo}"); return 2
    if a.c == "scan": do_scan(a.repo, state(a.repo, a.out), a.all, False, a.history, a.imp or (), a.since, a.top); return 0
    if a.c == "show": print(json.dumps(get(state(a.repo, a.out), a.id), indent=1)); return 0
    if a.c == "rules":
        for r in E.all_rules().values():
            if a.text.lower() in (r["id"] + r["cwe"] + r["kind"] + " ".join(r["langs"]) + r["why"]).lower(): print(f"{r['id']:28s} {r['cwe']:9s} {r['conf']:3d} {r['kind']:11s} {','.join(r['langs'])}")
        return 0
    if a.c == "explain":
        r = E.all_rules().get(a.rule)
        if not r: print("unknown rule"); return 2
        print(f"{r['id']} {r['cwe']}\n\nWhy: {r['why']}\nFix: {r['fix']}\n\nVulnerable:\n{r['bad']}\n\nFixed:\n{r['good']}"); return 0
    if a.c == "history":
        import forensics
        h = forensics.collect(a.repo); d = state(a.repo, a.out); E.jsave(os.path.join(d, "history.json"), h)
        print(f"{h['depth']} commits, {len(h['fixes'])} security-related fixes, {len(h['variants'])} added checks to look for elsewhere, {len(h['secrets'])} secrets in history, {len(h['binaries'])} unexplained binaries, {len(h['reverted'])} reverted fixes")
        if h["depth"] < 50: print("shallow history: run git fetch --unshallow for full results")
        for k in ("secrets", "binaries", "reverted", "variants"):
            for x in h[k][:8]: print(f"  {k}: {x}")
        return 0
    return {"next": cmd_next, "read": cmd_read, "recheck": lambda a: recheck(a.repo, state(a.repo, a.out)), "verdict": cmd_verdict, "prove": lambda a: cmd_prove(a, cmd), "gate": cmd_gate, "report": cmd_report, "learn": cmd_learn}[a.c](a)


if __name__ == "__main__":
    sys.exit(main())
