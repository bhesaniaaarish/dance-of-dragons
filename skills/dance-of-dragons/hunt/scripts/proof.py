#!/usr/bin/env python3
"""proof.py: a finding is what still fails when somebody else runs it.

  build  --id ID --cwe CWE-n --oracle KIND --input FILE --control FILE --repo DIR [--recipe CMD] [--logic TEXT]
         --property TEXT [--hunt DIR | --at FILE:LINE] [--out proof.json] -- COMMAND @@
  verify proof.json [--repo DIR] [--runs 3]
  fixed  proof.json --repo FIXED_DIR            the same input is harmless and the control still behaves
  regress proof.json --out DIR                  write the input and a test script for the project
  selftest

The command runs in a fresh copy of the source, with no network and with limits. @@ is the input file.
A crash is not a proof of everything: each oracle accepts only the evidence that speaks for it, from the
error stream of a program that ended badly. Every proof has a control: an ordinary input on which the same
command shows nothing wrong. Evidence that already stands in the input, also encoded, proves nothing, and a
sanitizer report counts only from a binary that was built with that sanitizer.

What "proven" means: this command, on this input and this source, shows this wrong result, again and again, and the
input reached the line. It does not mean that the command is a fair one. A harness written to deceive can still
deceive, so the second reviewer reads the command, the harness and the input, not only the verdict.

A proof belongs to a line. With --hunt the line comes from the lead, or give --at. A marker is put before
that line in a copy, and the input must reach it: "reached" is recorded as true, false or unknown.
verify writes PROOF.state.json, sealed with this machine's key. A state without that seal is not read.

Before every verify the verifier is tested itself: a proof known to be false must be rejected, and a
connection from inside must fail. If either check fails, no verdict is given.
Exit: 0 proven or done, 1 unproven, 2 usage, 3 refused, 16 altered or drifted, 17 the verifier itself failed."""
from __future__ import annotations

import argparse
import ast
import base64
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sandbox as S  # noqa: E402

# what each oracle takes as evidence: a pattern on the classified failure
CRASH = {
    "memory": r"^(?:asan|msan|libc|ubsan|signal)", "oob": r"(?i)(?:buffer-(?:over|under)flow|out[- ]of[- ]bounds|index out of range|past the end|container-overflow)",
    "uaf": r"(?i)(?:use-after-(?:free|return|scope|poison)|double[- ]free|alloc-dealloc-mismatch|bad-free)", "race": r"(?i)^tsan:.*race", "uninit": r"^msan|uninitiali[sz]ed",
    "arithmetic": r"(?i)^ubsan:.*(?:overflow|division by zero|shift|cannot be represented)", "panic": r"^(?:go-panic|rust-panic|java|assert)", "leak": r"^lsan"}
MEANING = ("auth", "state", "crypto", "logic", "disclosure")
COST = ("hang", "exhaustion")
ORACLES = tuple(CRASH) + MEANING + COST


def canon(p): return hashlib.sha256(json.dumps({k: v for k, v in p.items() if k != "sha256"}, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def tools(cmds):
    out = {}
    for c in cmds:
        w = shutil.which(c)
        if w:
            try: out[c] = (subprocess.run([w, "--version"], capture_output=True, text=True, timeout=10).stdout.strip().splitlines() or ["?"])[0][:120]
            except (OSError, subprocess.TimeoutExpired): out[c] = "?"
    return out


def execute(p, repo, data, wall, mark=None):
    """Build in a private copy, then run the command on the input. mark=(file, line, token) also puts a marker before a line."""
    with S.workspace(repo) as w:
        if mark and not marker(w, *mark): return dict(stage="mark", rc=None, kind=None, frame="", out=b"", err=b"", cpu=0, seconds=0, exe=None)
        if p.get("recipe"):
            b = S.run(["sh", "-c", p["recipe"]], cwd=w, wall=300, cpu=300)
            if b["rc"] != 0: return dict(b, stage="build", exe=None)
        S.put(w, ".dod-input", data)
        argv = [".dod-input" if a == "@@" else a for a in p["command"]]
        r = S.run(argv, stdin=None if "@@" in p["command"] else data, cwd=w, wall=wall)
        e = os.path.join(w, argv[0]); raw = open(e, "rb").read() if os.path.isfile(e) and not os.path.islink(e) else b""; r["exe"] = hashlib.sha256(raw).hexdigest() if raw else None
        k = (r["kind"] or "").split(":")[0]; r["can"] = k in ("signal", "timeout", "") or k == "java" and os.path.basename(argv[0]) == "java" or any(m in raw for m in MADE.get(k, ()))
        r["stage"] = "run"; return r


def begin(lang, lines, n):
    """First line of the statement that holds line n: a marker in the middle of one would not compile."""
    if lang == "python":
        try: t = ast.parse("\n".join(lines))
        except (SyntaxError, ValueError, RecursionError, MemoryError): return None
        c = [x for x in ast.walk(t) if isinstance(x, ast.stmt) and x.lineno <= n <= (x.end_lineno or x.lineno)]
        x = max(c, key=lambda x: (x.lineno, -(x.end_lineno or 0)), default=None)
        return min([x.lineno] + [d.lineno for d in getattr(x, "decorator_list", [])]) if x is not None else None
    while n > 1 and not re.search(r"[;{}]\s*(?://.*|/\*.*\*/\s*)?$|^\s*(?://.*)?$|^\s*#", lines[n - 2]): n -= 1
    return n


def marker(w, file, line, token):
    import assume as A
    p = os.path.join(w, file); lang = A.E.lang_of(file)
    if os.path.islink(p) or not os.path.isfile(p) or A.check(lang, "x", "1", "") is None: return False
    n = begin(lang, open(p, encoding="utf-8", errors="replace").read().split("\n"), line)
    return bool(n) and A.instrument(None, [dict(file=file, line=n, id="m", mark=token)], w) == ["m"]


def reach(p, repo, data):
    """True: the input came to the line. False: it did not. None: no marker could be placed or built there."""
    m = re.match(r"(.+):(\d+)$", p.get("at") or "")
    if not m: return None
    tok = tuple(20_000_003 + int.from_bytes(os.urandom(4), "big") % 40_000_000 for _ in "ab"); r = execute(p, repo, data, p["wall"], (m.group(1), int(m.group(2)), tok))
    if r["stage"] != "run" or r["rc"] == "unavailable": return None
    if f"DOD-REACHED {tok[0] * tok[1]}".encode() in r["err"] + r["out"]: return True
    if re.search(rb"SyntaxError|IndentationError|ReferenceError|error: |Cannot find", r["err"]): return None
    return False


# a report counts only from a program that can write one: the mark that the compiler leaves in the binary
MADE = {"asan": (b"__asan_init",), "lsan": (b"__lsan", b"__asan_init"), "msan": (b"__msan_init",), "tsan": (b"__tsan_init",), "ubsan": (b"__ubsan_handle", b"__ubsan"), "go-panic": (b"Go build", b"runtime.gopanic"), "rust-panic": (b"rust_begin_unwind", b"rust_panic"), "libc": (b"\x7fELF", b"\xcf\xfa\xed\xfe"), "assert": (b"__assert_fail", b"__assert_rtn", b"_assert")}


def readings(t):
    """The input as a program might read it: decoded once or twice, in the usual ways."""
    import codecs
    import html
    import urllib.parse
    out, new = {t}, {t}
    for _ in range(2):
        nxt = set()
        for x in new:
            nxt |= {urllib.parse.unquote_plus(x), html.unescape(x), x[::-1], x.lower(), x.upper(), re.sub(r"[\s\0]+", "", x), codecs.decode(x, "rot13")}
            try: nxt.add(x.encode("latin-1", "replace").decode("unicode_escape"))
            except (UnicodeDecodeError, ValueError): pass
            for m in re.findall(r"[A-Za-z0-9+/_-]{6,}={0,2}", x)[:40]:
                try: nxt.add(base64.b64decode(m.translate(str.maketrans("-_", "+/")) + "=" * (-len(m) % 4)).decode("utf-8", "replace"))
                except ValueError: pass
            for m in re.findall(r"(?:[0-9a-fA-F]{2}){4,}", x)[:40]: nxt.add(bytes.fromhex(m).decode("utf-8", "replace"))
        new = {x for x in nxt - out if len(x) < 200000}; out |= new
        if len(out) > 400: break
    return out


def text(r): return (r["err"] + b"\n" + r["out"]).decode("utf-8", "replace")


def judge(oracle, r, control, logic, wall, data=b""):
    """(signature, reason it does not count). The signature must repeat."""
    if r["stage"] == "build": return None, "the build recipe failed: " + text(r)[-300:].strip()
    if r["rc"] in ("unavailable", 126, 127): return None, "the command could not be started: " + text(r).strip()[:200]
    if control is None: return None, f"{oracle} needs --control: an ordinary input with the same command"
    if control["stage"] == "build" or control["rc"] in ("timeout", "unavailable", 126, 127) or control["kind"]: return None, "the control input fails too, so the input is not the cause"
    given = data.decode("utf-8", "replace")
    if oracle in CRASH:
        if any(S.classify(1, x)[0] for x in readings(given)): return None, "the input itself contains a failure report, so finding one in the output proves nothing"
        if r["rc"] in (0, "timeout"): return None, "the program did not end badly: a report without a failed exit is only text"
        if not r["kind"]: return None, f"no recognised failure on the error stream (exit {r['rc']})"
        if not r.get("can"): return None, f"the output holds a report of {r['kind'].split(':')[0]}, but the program that ran was not built with it: name the instrumented binary itself as the command"
        if not re.search(CRASH[oracle], r["kind"]): return None, f"the failure is {r['kind']}, which does not speak for {oracle}"
        return f"{r['kind']} @ {r['frame']}", None
    if oracle in COST:
        slow = r["rc"] == "timeout" or r["cpu"] >= max(2.0, 20 * max(control["cpu"], 0.02))
        return (f"{oracle}: over 20 times the control", None) if slow else (None, f"{r['cpu']}s of processor time against {control['cpu']}s for the control is not {oracle}")
    if not (logic or "").strip(): return None, f"{oracle} needs --logic: the exact wrong result that the output shows"
    if any(logic.strip().lower() in x.lower() for x in readings(given)): return None, "the stated wrong result already stands in the input, so an echo would show it too. State what the program added"
    if logic in text(control): return None, "the control shows the same text, so it proves nothing"
    if logic not in text(r): return None, "the stated wrong result is not in the output"
    if r["kind"]: return None, f"the run crashed ({r['kind']}); use the oracle for that"
    return f"{oracle}: {logic}", None


def build(a, cmd):
    data, ctl = open(a.input, "rb").read(), open(a.control, "rb").read()
    if a.hunt:
        import claim
        claim.E.own(a.hunt)
        x = claim.lead(a.hunt, a.id)
        if not x: print("no such lead in", a.hunt); return 2
        a.id, a.at, a.out = x["id"], a.at or f"{x['file']}:{x['line']}", a.out or os.path.join(a.hunt, "proofs", x["id"] + ".json"); os.makedirs(os.path.dirname(a.out), exist_ok=True)
    if not a.out: print("give --out or --hunt"); return 2
    p = dict(schema="dod.proof.v1", id=a.id, cwe=a.cwe, oracle=a.oracle, property=a.property or "", input=base64.b64encode(data).decode(), input_sha256=hashlib.sha256(data).hexdigest(),
             control=base64.b64encode(ctl).decode() if ctl is not None else None, logic=a.logic, command=cmd, recipe=a.recipe or "", wall=a.wall, limits=S.LIMITS,
             at=a.at or "", isolation=S.isolation(), commit=S.git(a.repo, "rev-parse", "HEAD").strip(), source_sha256=S.tree(a.repo), tools=tools(["gcc", "clang", "python3", "node", "go", "cargo", "javac"]), created=int(time.time()))
    sigs, last = [], None
    for _ in range(a.runs):
        r = execute(p, a.repo, data, a.wall); c = execute(p, a.repo, ctl, a.wall)
        s, why = judge(a.oracle, r, c, a.logic, a.wall, data); last = r
        if not s: print("not a proof:", why); return 1
        sigs.append(s)
    if len(set(sigs)) != 1: print("not a proof: the failure changes from run to run:", sorted(set(sigs))); return 1
    p.update(signature=sigs[0], runs=a.runs, exe_sha256=last["exe"], trace=text(last)[:6000], control_out=hashlib.sha256(c["out"]).hexdigest(), control_rc=c["rc"], reached=reach(p, a.repo, data))
    if p["reached"] is False: print(f"not a proof of this lead: the input does not come to {p['at']}"); return 1
    p["sha256"] = canon(p); json.dump(p, open(a.out, "w", encoding="utf-8"), indent=1); print(f"proof written: {a.out}  {sigs[0]}" + ("" if p["reached"] else f"  (no marker could be placed at {p['at'] or 'any line'}: show another way that this line is the cause)")); return 0


def check(p, repo, runs=3):
    """(state, reason) for one proof: proven, unproven, altered, drifted."""
    if canon(p) != p.get("sha256"): return "altered", "the record does not match its own hash"
    data = base64.b64decode(p["input"])
    if hashlib.sha256(data).hexdigest() != p["input_sha256"]: return "altered", "the input does not match its hash"
    if repo and S.tree(repo) != p["source_sha256"]: return "drifted", "the source is not the one the proof was made on"
    if p.get("control") is None: return "unproven", "the record has no control input"
    ctl = base64.b64decode(p["control"])
    for i in range(runs):
        s, why = judge(p["oracle"], execute(p, repo, data, p["wall"]), execute(p, repo, ctl, p["wall"]), p.get("logic"), p["wall"], data)
        if s != p["signature"]: return "unproven", why or f"run {i + 1} gives another failure: {s}"
    if p.get("at") and p.get("reached") and reach(p, repo, data) is False: return "unproven", f"the input does not come to {p['at']}"
    return "proven", f"{runs} of {runs} runs: {p['signature']}"


def self_check():
    """A verifier that accepts everything is worthless. This is the only thing that notices."""
    if not S.no_network(): return "a connection from inside did not fail"
    if S.no_escape() is False: return "a run could write outside its copy"
    import tempfile
    with tempfile.TemporaryDirectory() as t:
        open(os.path.join(t, "t.py"), "w").write("import sys; d=open(sys.argv[1]).read(); print('ok')\n")
        p = dict(schema="dod.proof.v1", id="known-bad", cwe="CWE-787", oracle="memory", input=base64.b64encode(b"A").decode(), input_sha256=hashlib.sha256(b"A").hexdigest(), control=base64.b64encode(b"B").decode(), logic=None,
                 command=["python3", "t.py", "@@"], recipe="", wall=20, signature="asan:heap-buffer-overflow @ parse x.c:1", source_sha256=S.tree(t)); p["sha256"] = canon(p)
        if check(p, t, 1)[0] != "unproven": return "a proof known to be false was accepted"
    return None


def verify(path, repo, runs, quiet=False):
    bad = self_check()
    if bad: print("no verdict: the verifier failed its own check:", bad); return "broken", 17
    p = json.load(open(path, encoding="utf-8")); st, why = check(p, repo, runs); state(path, p, st, why)
    if not quiet: print(f"{st}: {p.get('id')} {why}")
    return st, {"proven": 0, "unproven": 1}.get(st, 16)


def state(path, p, st, why):
    import kernel
    z = dict(id=p.get("id"), state=st, why=why[:300], at=p.get("at", ""), reached=p.get("reached"), proof=p.get("sha256"), source_sha256=p.get("source_sha256"), time=int(time.time()))
    z["seal"] = kernel._mac("proof-state " + json.dumps(z, sort_keys=True)); json.dump(z, open(path[:-5] + ".state.json", "w", encoding="utf-8"), indent=1)


def states(d):
    """What was verified on this machine in a hunt folder: {lead id: state}. A state that was typed, copied or edited is not in it."""
    import glob
    import hmac
    import kernel
    out = {}
    for f in sorted(glob.glob(os.path.join(d, "proofs", "*.state.json"))):
        try: z = json.load(open(f, encoding="utf-8")); p = json.load(open(f[:-11] + ".json", encoding="utf-8"))
        except (OSError, ValueError): continue
        if not isinstance(z, dict) or not isinstance(p, dict): continue
        body = {k: v for k, v in z.items() if k != "seal"}
        if hmac.compare_digest(str(z.get("seal")), kernel._mac("proof-state " + json.dumps(body, sort_keys=True))) and z["proof"] == p.get("sha256") == canon(p) and out.get(z["id"]) != "proven": out[z["id"]] = z["state"]
    return out


def fixed(p, repo):
    """The property holds now: the input is harmless, and what worked before still works the same."""
    if canon(p) != p.get("sha256"): return "altered", "the record does not match its own hash"
    if p.get("control") is None: return "unproven", "the record has no control input, so nothing shows that the program still works"
    data, ctl = base64.b64decode(p["input"]), base64.b64decode(p["control"])
    c = execute(p, repo, ctl, p["wall"])
    if c["stage"] == "build": return "unproven", "the fixed tree does not build"
    if c["rc"] in ("unavailable", "timeout", 126, 127): return "unproven", "the program did not run in the fixed tree"
    if c["rc"] != p.get("control_rc") or hashlib.sha256(c["out"]).hexdigest() != p["control_out"]: return "changed-behaviour", "the control input now gives another result: the program is missing, or the fix broke it"
    r = execute(p, repo, data, p["wall"])
    if r["kind"] or r["rc"] in ("timeout", "unavailable"): return "still-failing", r["kind"] or str(r["rc"])
    s, _ = judge(p["oracle"], r, c, p.get("logic"), p["wall"], data)
    return ("still-failing", s) if s else ("fixed", "the input is harmless and the control behaves as before")


def regress(p, out):
    os.makedirs(out, exist_ok=True); n = re.sub(r"\W+", "_", p["id"]); open(os.path.join(out, n + ".input"), "wb").write(base64.b64decode(p["input"]))
    cmd = " ".join('"$HERE/' + n + '.input"' if a == "@@" else shlex.quote(a) for a in p["command"])
    if "@@" not in p["command"]: cmd += f' < "$HERE/{n}.input"'
    want = f'if printf "%s" "$OUT" | grep -qF -- {shlex.quote(p["logic"])}; then echo "FAIL {n}: wrong result is back"; exit 1; fi' if p.get("logic") else f'if [ $RC -ge 128 ] || printf "%s" "$OUT" | grep -qE "Sanitizer|runtime error|^panic:|panicked at"; then echo "FAIL {n}: the failure is back"; exit 1; fi'
    open(os.path.join(out, n + ".sh"), "w").write(f"#!/bin/sh\n# {p['cwe']}: {p.get('property') or p['signature']}\n# Run from the root of a tree that was built with: {p['recipe'] or 'the usual build'}\nHERE=$(cd \"$(dirname \"$0\")\" && pwd)\nOUT=$({'timeout ' + str(int(p['wall'])) + ' ' if p['oracle'] in COST else ''}{cmd} 2>&1); RC=$?\n" + ('if [ $RC -eq 124 ]; then echo "FAIL: too slow"; exit 1; fi\n' if p["oracle"] in COST else "") + want + f'\necho "ok {n}"\n')
    return os.path.join(out, n + ".sh")


def main():
    av = sys.argv[1:]; cmd = []
    if "--" in av: i = av.index("--"); av, cmd = av[:i], av[i + 1:]
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter); s = p.add_subparsers(dest="c", required=True)
    b = s.add_parser("build")
    for n in ("--id", "--cwe", "--input", "--control", "--repo", "--property"): b.add_argument(n, required=True)
    b.add_argument("--oracle", choices=ORACLES, required=True); b.add_argument("--recipe"); b.add_argument("--out"); b.add_argument("--hunt"); b.add_argument("--at"); b.add_argument("--logic"); b.add_argument("--wall", type=float, default=30); b.add_argument("--runs", type=int, default=3)
    v = s.add_parser("verify"); v.add_argument("proof"); v.add_argument("--repo", required=True); v.add_argument("--runs", type=int, default=3)
    f = s.add_parser("fixed"); f.add_argument("proof"); f.add_argument("--repo", required=True)
    g = s.add_parser("regress"); g.add_argument("proof"); g.add_argument("--out", required=True); s.add_parser("selftest")
    a = p.parse_args(av)
    if a.c == "build":
        if not cmd: print("give the command after --"); return 2
        return build(a, cmd)
    if a.c == "verify": return verify(a.proof, a.repo, a.runs)[1]
    if a.c == "selftest": e = self_check(); print(e or "the verifier rejects a false proof and has no network"); return 17 if e else 0
    q = json.load(open(a.proof, encoding="utf-8"))
    if a.c == "regress": print(regress(q, a.out)); return 0
    st, why = fixed(q, a.repo); print(f"{st}: {why}"); return 0 if st == "fixed" else 1


if __name__ == "__main__":
    sys.exit(main())
