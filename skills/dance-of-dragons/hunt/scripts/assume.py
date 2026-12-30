#!/usr/bin/env python3
"""assume.py add REPO --file F --line N --expr EXPR --why TEXT [--lead ID]  |  list REPO  |  recheck REPO
          instrument REPO --to DIR [--id ID]  |  try REPO --id ID [--input FILE ...] -- COMMAND ...        [--out HUNT_DIR]

"This is safe because ..." is a claim too. Each time code is judged safe, the reason is written down as a
condition that must hold at one line. Then the condition is attacked, not the program:

  instrument   puts the condition into a copy of the source as a check that stops the program
  try          runs the copy, without a network, on every input given (or on each file of a fuzzing corpus).
               tripped: the reason was wrong, so the lead is open again. held: reached and never broken.
               never-reached: nothing was learned, and that is said
  recheck      after a change, the line that carried the reason is looked up again. If it is gone or was
               edited, the verdict that leaned on it is open again

A broken condition is often much easier to reach than the crash behind it."""
from __future__ import annotations

import glob
import os
import re
import shutil
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import engine as E  # noqa: E402
import sandbox as S  # noqa: E402

BAN = re.compile(r";|\n|\b(?:system|exec\w*|popen|eval|require|import|open|fopen|spawn|remove|unlink|fetch)\b|(?<![=!<>])=(?!=)|\+\+|--|`")


def book(d): return os.path.join(d, "assumptions.json")


def norm(t): return re.sub(r"\s+", "", t)


def check(lang, i, e, pad):
    if lang == "python": return f"{pad}import sys as _d; _d.stderr.write('DOD-REACHED {i}\\n'); (({e}) or (_d.stderr.write('DOD-TRIPPED {i}\\n'), _d.stderr.flush(), __import__('os')._exit(77)))"
    if lang == "js": return f"{pad};(process.stderr.write('DOD-REACHED {i}\\n'), ({e}) || (require_dod_trip('{i}')));"
    if lang == "java": return f"{pad}System.err.println(\"DOD-REACHED {i}\"); if (!({e})) {{ System.err.println(\"DOD-TRIPPED {i}\"); Runtime.getRuntime().halt(77); }}"
    if lang == "c": return f"{pad}{{ static int dod_r_; if (!dod_r_) {{ dod_r_ = 1; dprintf(2, \"DOD-REACHED {i}\\n\"); }} if (!({e})) {{ dprintf(2, \"DOD-TRIPPED {i}\\n\"); _exit(77); }} }}"
    if lang == "go": return f"{pad}println(\"DOD-REACHED {i}\"); if !({e}) {{ panic(\"DOD-TRIPPED {i}\") }}"
    if lang == "rust": return f"{pad}eprintln!(\"DOD-REACHED {i}\"); if !({e}) {{ eprintln!(\"DOD-TRIPPED {i}\"); std::process::exit(77); }}"
    return None


def mark(lang, a, b, pad):
    """Print a product. The source holds only its factors, so text copied from the source is not a mark."""
    if lang == "python": return f"{pad}import sys as _d; _d.stderr.write('DOD-REACHED ' + str({a} * {b}) + '\\n')"
    if lang == "js": return f"{pad};process.stderr.write('DOD-REACHED ' + ({a} * {b}) + '\\n');"
    if lang == "java": return f'{pad}System.err.println("DOD-REACHED " + ({a}L * {b}L));'
    if lang == "c": return f'{pad}{{ static int dod_r_; if (!dod_r_) {{ dod_r_ = 1; dprintf(2, "DOD-REACHED %lld\\n", {a}LL * {b}LL); }} }}'
    if lang == "go": return f'{pad}println("DOD-REACHED", int64({a})*int64({b}))'
    if lang == "rust": return f'{pad}eprintln!("DOD-REACHED {{}}", {a}u64 * {b}u64);'
    return None


def instrument(repo, A, to):
    if repo:
        if os.path.exists(to): raise ValueError("the target folder exists already")
        shutil.copytree(repo, to, symlinks=True, ignore=shutil.ignore_patterns(".git", "__pycache__"))
    done = []
    for f in sorted({a["file"] for a in A}):
        p = os.path.join(to, f)
        if not os.path.realpath(p).startswith(os.path.realpath(to) + os.sep) or os.path.islink(p): continue        # a link would lead out of the copy
        lines = open(p, encoding="utf-8", errors="surrogateescape").read().split("\n"); lg = E.lang_of(f)
        for a in sorted((a for a in A if a["file"] == f), key=lambda a: -a["line"]):
            l = lines[a["line"] - 1]; pad = re.match(r"\s*", l).group(0); t = mark(lg, *a["mark"], pad) if a.get("mark") else check(lg, a["id"], a["expr"], pad)
            if t: lines.insert(a["line"] - 1, t); done.append(a["id"])
        if lg == "js": lines.append("\nfunction require_dod_trip(i) { process.stderr.write('DOD-TRIPPED ' + i + '\\n'); process.exit(77); }")
        if lg == "c": lines.insert(0, "#include <stdio.h>\n#include <unistd.h>")
        open(p, "w", encoding="utf-8", errors="surrogateescape").write("\n".join(lines))
    return done


def trial(repo, a, cmd, inputs):
    """Run the instrumented copy on each input. The first input that breaks the condition is kept."""
    with S.workspace(repo) as w:
        t = os.path.dirname(w); instrument(None, [a], w); seen = 0
        for f in inputs or [None]:
            data = open(f, "rb").read() if f else b""; q = os.path.join(t, "input"); S.put(t, "input", data)
            r = S.run([q if c == "@@" else c for c in cmd], stdin=data, cwd=w); s = (r["err"] + r["out"]).decode("utf-8", "replace")
            if r["rc"] == "unavailable": return "not-run", None, "the command is not here: " + r["err"].decode("utf-8", "replace")[:100]
            seen += f"DOD-REACHED {a['id']}" in s
            if f"DOD-TRIPPED {a['id']}" in s: return "tripped", f, ""
        return ("held", None, f"reached by {seen} of {len(inputs or [0])} inputs") if seen else ("never-reached", None, "no input came to this line")


def recheck(repo, A):
    out = []
    for a in A:
        try: L = open(os.path.join(repo, a["file"]), encoding="utf-8", errors="replace").read().split("\n")
        except OSError: a["state"], a["note"] = "broken", "the file is gone"; out.append(a); continue
        at = [i for i, l in enumerate(L, 1) if norm(l) == a["anchor"]]
        if not at: a["state"], a["note"] = "broken", "the line that carried the reason is gone or was edited"; out.append(a)
        else: a["line"] = min(at, key=lambda i: abs(i - a["line"]))
    return out


def reopen(d, A):
    """Verdicts that leaned on a broken reason stop counting."""
    o = E.jload(os.path.join(d, "leads.json"), None); ids = {a.get("lead") for a in A if a["state"] in ("tripped", "broken")} - {None, ""}
    if o and ids:
        for x in o["leads"]:
            if x["id"] in ids: x["reopened"] = "the reason it was called safe did not hold"; x["score"] = max(x["score"], 66); x["tier"] = "A"; x.pop("refuted", None)
        E.jsave(os.path.join(d, "leads.json"), o)
    return ids


def main():
    a = sys.argv[1:]
    if len(a) < 2 or a[0] in ("-h", "--help"): print(__doc__); return 2
    cmd = a[a.index("--") + 1:] if "--" in a else []; a = a[:a.index("--")] if "--" in a else a
    g = lambda n, dflt=None: a[a.index(n) + 1] if n in a else dflt
    repo = a[1]; d = g("--out") or os.path.abspath(repo.rstrip("/")) + "-hunt"; d = E.own(d); A = E.jload(book(d), [])
    if a[0] == "add":
        e, f, n = g("--expr", ""), g("--file", ""), int(g("--line", 0))
        if BAN.search(e) or not e: print("refused: give one condition, without assignments or calls that act"); return 3
        L = open(os.path.join(repo, f), encoding="utf-8", errors="replace").read().split("\n")
        if check(E.lang_of(f), "x", e, "") is None: print("refused: no check can be written for this language"); return 3
        x = dict(id=E.fp("assume", f, str(n), e), file=f, line=n, expr=e, why=g("--why", ""), lead=g("--lead"), anchor=norm(L[n - 1]), state="untested"); A = [y for y in A if y["id"] != x["id"]] + [x]; E.jsave(book(d), A); print(x["id"]); return 0
    if a[0] == "list":
        for x in A: print(f"{x['state']:13s} {x['id']} {x['file']}:{x['line']}  {x['expr']}  ({x['why'][:80]})")
        print(f"{len(A)} reasons, {sum(x['state'] == 'untested' for x in A)} never tested"); return 0
    if a[0] == "recheck": b = recheck(repo, A); E.jsave(book(d), A); reopen(d, A); [print(f"open again: {x['file']}:{x['line']} {x['expr']}: {x['note']}") for x in b]; print(f"{len(b)} of {len(A)} no longer stand"); return 1 if b else 0
    pick = [x for x in A if not g("--id") or x["id"].startswith(g("--id"))]
    if a[0] == "instrument": done = instrument(repo, pick, g("--to")); print(f"{len(done)} checks put into {g('--to')}"); return 0
    if a[0] == "try":
        if len(pick) != 1 or not cmd: print("give one --id and a command after --"); return 2
        ins = [q for p in (a[a.index("--input") + 1:] if "--input" in a else []) if not p.startswith("--") for q in (sorted(glob.glob(os.path.join(p, "*"))) if os.path.isdir(p) else [p]) if os.path.isfile(q)]
        st, f, why = trial(repo, pick[0], cmd, ins); pick[0].update(state=st, note=why, input=f); E.jsave(book(d), A); reopen(d, A); print(st + (f": {f}" if f else "") + (f" ({why})" if why else "")); return {"held": 0, "tripped": 1}.get(st, 2)
    return 2


if __name__ == "__main__":
    sys.exit(main())
