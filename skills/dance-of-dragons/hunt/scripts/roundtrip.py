#!/usr/bin/env python3
"""roundtrip.py: find wrong behaviour without knowing what the bug looks like.

  propose REPO [--out relations.json]     functions whose names suggest a relation; every one starts undeclared
  run REPO relations.json [--cases 400] [--seed 1] [--out DIR]

A relation is a statement about the code that must hold for every input. The target declares it; nothing
is assumed. Python and JavaScript or TypeScript functions are called in the sandbox.

  roundtrip          decode(encode(x)) == x            {"relation","encode","decode","gen"}
  idempotent         f(f(x)) == f(x)                   {"relation","fn","gen"}
  injective          x != y  means  f(x) != f(y)       cache keys, canonical forms, signatures
  commutative        f(x, y) == f(y, x)
  order-independent  f(xs) == f(shuffled xs)
  monotonic          x <= y  means  f(x) <= f(y)       limits, fees, permissions
  conserves          sum(f(x)) == sum(x)               splits, ledgers, allocations
  twin               f(x) == g(x)                      two implementations   {"fn","other"}
  total              f(x) returns or raises one of "allow"
  pure               f(x) twice gives the same, and x is unchanged

gen: str, bytes, int, nat, float, bool, json, dict, list[int], list[str], path, url, tuple[...]
A violation is reduced to its smallest input, repeated, and written as a finding and a regression test.
A relation that already fails on the plainest values was declared wrongly: that is reported as a
declaration error and never as a bug. Exit 0 none, 1 violations, 2 usage, 4 declaration errors only."""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import random
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sandbox as S  # noqa: E402

PY = r'''
import sys, json, base64, importlib, importlib.util, copy, math
sys.path.insert(0, ".")
def dec(v):
    if isinstance(v, dict): return base64.b64decode(v["$b"]) if "$b" in v else tuple(dec(x) for x in v["$t"]) if "$t" in v else {k: dec(x) for k, x in v.items()}
    return [dec(x) for x in v] if isinstance(v, list) else v
def enc(v, d=0):
    if d > 40: return {"$r": "deep"}
    if isinstance(v, (bytes, bytearray)): return {"$b": base64.b64encode(bytes(v)).decode()}
    if isinstance(v, bool) or v is None or isinstance(v, str): return v if not isinstance(v, str) or v.isprintable() or True else v
    if isinstance(v, float): return v if math.isfinite(v) else {"$r": repr(v)}
    if isinstance(v, int): return v if abs(v) < 2**1000 else {"$r": hex(v)}
    if isinstance(v, tuple): return {"$t": [enc(x, d+1) for x in v]}
    if isinstance(v, list): return [enc(x, d+1) for x in v]
    if isinstance(v, dict): return {(k if isinstance(k, str) else "$k" + repr(k)): enc(x, d+1) for k, x in v.items()}
    return {"$r": repr(v)[:400]}
F = {}
def get(n):
    if n not in F:
        m, _, a = n.partition(":")
        if m.endswith(".py"):
            s = importlib.util.spec_from_file_location("dod_" + m.replace("/", "_")[:-3], m); o = importlib.util.module_from_spec(s); sys.modules[s.name] = o; s.loader.exec_module(o)
        else: o = importlib.import_module(m)
        for p in a.split("."): o = getattr(o, p)
        F[n] = o
    return F[n]
for l in sys.stdin:
    q = json.loads(l)
    try:
        a = dec(q["a"]); b = copy.deepcopy(a); r = get(q["f"])(*a)
        o = {"v": enc(r), "same": enc(a) == enc(b)}
    except RecursionError: o = {"e": "RecursionError", "m": ""}
    except Exception as x: o = {"e": type(x).__name__, "m": str(x)[:200]}
    sys.stdout.write(json.dumps(o) + "\n"); sys.stdout.flush()
'''
JS = r'''
import * as M from "node:module"; import { existsSync } from "node:fs"; import { fileURLToPath } from "node:url";
if (M.registerHooks) M.registerHooks({ resolve(s, c, n) { try { return n(s, c); } catch (e) { if (s.startsWith(".") && c.parentURL) { const b = fileURLToPath(new URL(s, c.parentURL)).replace(/\.js$/, ""); for (const x of [".ts", ".tsx", ".mts", ".js", ".mjs", "/index.ts", "/index.js"]) if (existsSync(b + x)) return n(pathToFileURL(b + x).href, c); } throw e; } } });
import { createInterface } from "node:readline"; import { pathToFileURL } from "node:url"; import { resolve } from "node:path";
const dec = v => Array.isArray(v) ? v.map(dec) : v && typeof v === "object" ? ("$b" in v ? Buffer.from(v.$b, "base64") : "$t" in v ? v.$t.map(dec) : Object.fromEntries(Object.entries(v).map(([k, x]) => [k, dec(x)]))) : v;
const enc = (v, d = 0) => d > 40 ? {$r: "deep"} : v === undefined ? {$r: "undefined"} : typeof v === "number" && !Number.isFinite(v) ? {$r: String(v)} : typeof v === "bigint" ? {$r: String(v)} : v instanceof Uint8Array ? {$b: Buffer.from(v).toString("base64")} : Array.isArray(v) ? v.map(x => enc(x, d + 1)) : v && typeof v === "object" ? (v.constructor === Object || !v.constructor ? Object.fromEntries(Object.entries(v).map(([k, x]) => [k, enc(x, d + 1)])) : {$r: String(v).slice(0, 400)}) : typeof v === "function" ? {$r: "function"} : v;
const F = {};
const get = async n => { if (!F[n]) { const i = n.lastIndexOf(":"); let m = await import(pathToFileURL(resolve(n.slice(0, i))).href); let o = m; const p = n.slice(i + 1).split("."); if (!(p[0] in o) && o.default) o = o.default; for (const k of p) o = o[k]; F[n] = o; } return F[n]; };
for await (const l of createInterface({ input: process.stdin })) {
  const q = JSON.parse(l); let o;
  try { const a = q.a.map(dec), b = JSON.stringify(enc(a)); let r = (await get(q.f))(...a); if (r && typeof r.then === "function") r = await r; o = { v: enc(r), same: JSON.stringify(enc(a)) === b }; }
  catch (x) { o = { e: x && x.constructor ? x.constructor.name : "Error", m: String(x && x.message).slice(0, 200) }; }
  process.stdout.write(JSON.stringify(o) + "\n");
}
'''
EDGE = {
    "str": ["", "a", "ab", " ", "0", "a b", "A", "a,b", "a:b", "a=b", "a&b", "a|b", "a/b", "a%20b", "%", "%zz", "+", "\\", "'", '"', "\n", "\0", "é", "e\u0301", "İ", "ß", "😀", "\u202e", "../x", "x" * 300, "null", "true", "-1", "1e5", "__proto__", "{}", "[]", "a;b", "a\tb", "...", "....", "a  b", "ﬁ", "\ufeffa", "\x7f"],
    "int": [0, 1, -1, 2, 7, 10, 100, 255, 256, -128, 2**31 - 1, 2**31, -2**31, 2**53, 2**63 - 1, 2**64], "nat": [0, 1, 2, 3, 7, 10, 99, 100, 101, 255, 1000, 2**31 - 1],
    "float": [0.0, 1.0, -1.0, 0.1, 0.5, 1e-9, 1e16, 99.99, 0.005, 2.675, -0.0], "bool": [True, False], "path": ["a", "a/b", "/a", "a/../b", "./a", "a//b", "a/", "", "..", "a/./b", "A", "a%2fb"], "url": ["http://a.test/", "http://a.test/b?c=d", "HTTP://A.test", "http://a.test:80/", "http://u@a.test/", "//a.test", "http://a.test/%2e%2e/", "http://a.test/?a=1&a=2"]}
PLAIN = {"str": ["a", "ab", "abc"], "int": [1, 2, 3], "nat": [1, 2, 3], "float": [1.0, 2.0], "bool": [True], "bytes": [b"a", b"ab"], "path": ["a", "a/b"], "url": ["http://a.test/b"]}


def make(rng, g, n=0):
    g = g.strip(); m = re.match(r"(list|tuple|dict)\[(.*)\]$", g)
    if m and m.group(1) == "list": return [make(rng, m.group(2), n + 1) for _ in range(rng.choice([0, 1, 2, 3, 5]))]
    if m and m.group(1) == "tuple": return tuple(make(rng, x, n + 1) for x in m.group(2).split(","))
    if m: return {make(rng, "str", n + 1): make(rng, m.group(2).split(",")[-1], n + 1) for _ in range(rng.choice([0, 1, 2, 3]))}
    if g == "bytes": return rng.choice([b"", b"\0", b"a", b"\xff", b"ab\n", bytes(rng.randrange(256) for _ in range(rng.randrange(20)))])
    if g == "dict": return {make(rng, "str", n + 1): make(rng, rng.choice(["int", "str"]), n + 1) for _ in range(rng.choice([1, 1, 2, 3]))}
    if g == "json": return make(rng, rng.choice(["str", "int", "bool", "float"] + (["list[json]", "dict[str,json]"] if n < 3 else [])), n + 1)
    e = EDGE[g]
    if rng.random() < 0.6: return rng.choice(e)
    if g in ("str", "path", "url"): return "".join(rng.choice(rng.choice(["ab", ":,=&|/", "%+\\'\"", "é\u0301ß", "019", " \n\t"])) for _ in range(rng.randrange(1, 9)))
    if g in ("int", "nat"): return rng.randrange(0 if g == "nat" else -10**rng.randrange(1, 12), 10**rng.randrange(1, 12))
    return rng.choice([rng.random(), rng.random() * 10**rng.randrange(8), -rng.random()]) if g == "float" else rng.random() < 0.5


def wire(v): return {"$b": base64.b64encode(v).decode()} if isinstance(v, bytes) else {"$t": [wire(x) for x in v]} if isinstance(v, tuple) else [wire(x) for x in v] if isinstance(v, list) else {k: wire(x) for k, x in v.items()} if isinstance(v, dict) else v


def call(repo, jobs, lang, wall=120):
    """Run a batch of (function, arguments). A process that dies loses only the job it died on."""
    out = []
    while len(out) < len(jobs):
        data = "\n".join(json.dumps(dict(f=f, a=[wire(x) for x in a])) for f, a in jobs[len(out):]).encode() + b"\n"
        with S.workspace(repo) as w:
            S.put(w, "dod_worker.mjs" if lang == "js" else ".dod_worker.py", JS if lang == "js" else PY)
            argv = ["node", "--no-warnings", "--experimental-strip-types", "dod_worker.mjs"] if lang == "js" else [sys.executable, ".dod_worker.py"]
            r = S.run(argv, stdin=data, cwd=w, wall=wall, cpu=wall)
        got = []
        for l in r["out"].decode("utf-8", "replace").split("\n"):
            if l.startswith("{"):
                try: got.append(json.loads(l))
                except ValueError: break
        out += got
        if len(out) < len(jobs): out.append(dict(e="Hang" if r["rc"] == "timeout" else "Crash", m=(r["kind"] or r["err"].decode("utf-8", "replace")[-300:]).strip()))
        if not got and len(out) >= 3 and all(o.get("e") == "Crash" for o in out[-3:]): out += [out[-1]] * (len(jobs) - len(out))
    return out[:len(jobs)]


def norm(v):
    """Compare by value: a list and a tuple, or 1 and 1.0, are the same thing after a trip through a format."""
    if isinstance(v, dict): return norm(v["$t"]) if set(v) == {"$t"} else {k: norm(x) for k, x in v.items()}
    if isinstance(v, list): return [norm(x) for x in v]
    return float(v) if isinstance(v, (int, float)) and not isinstance(v, bool) and abs(v) < 2**53 else v


def flat(v):
    if isinstance(v, dict): v = v.get("$t", list(v.values()))
    return sum((flat(x) for x in v), 0) if isinstance(v, list) else v if isinstance(v, (int, float)) and not isinstance(v, bool) else 0


def holds(rel, d, xs, repo, lang):
    """For each case: None when the relation holds or the input is refused, else what went wrong."""
    f, res = d.get("fn"), [None] * len(xs); pair = rel in ("injective", "commutative", "monotonic")
    fail = lambda o: "e" in o
    if rel == "roundtrip":
        a = call(repo, [(d["encode"], [x]) for x in xs], lang); idx = [i for i, o in enumerate(a) if not fail(o)]
        b = call(repo, [(d["decode"], [raw(a[i]["v"])]) for i in idx], lang) if idx else []
        for i, o in zip(idx, b):
            if fail(o): res[i] = f"decode refuses its own output with {o['e']}: {o['m'][:80]}"
            elif norm(o["v"]) != norm(wire(xs[i])): res[i] = f"came back as {json.dumps(o['v'])[:120]}"
    elif rel in ("idempotent",):
        a = call(repo, [(f, [x]) for x in xs], lang); idx = [i for i, o in enumerate(a) if not fail(o)]
        for i, o in zip(idx, call(repo, [(f, [raw(a[i]["v"])]) for i in idx], lang) if idx else []):
            if fail(o) or norm(o["v"]) != norm(a[i]["v"]): res[i] = f"once {json.dumps(a[i]['v'])[:80]}, twice {json.dumps(o.get('v', o.get('e')))[:80]}"
    elif pair:
        jobs = [(f, list(x) if rel == "commutative" else [x[0]]) for x in xs] + [(f, [x[1], x[0]] if rel == "commutative" else [x[1]]) for x in xs]
        o = call(repo, jobs, lang); n = len(xs)
        for i, x in enumerate(xs):
            p, q = o[i], o[n + i]
            if fail(p) or fail(q): continue
            same = norm(p["v"]) == norm(q["v"])
            if rel == "injective" and same and norm(wire(x[0])) != norm(wire(x[1])): res[i] = f"both give {json.dumps(p['v'])[:120]}"
            if rel == "commutative" and not same: res[i] = f"{json.dumps(p['v'])[:80]} against {json.dumps(q['v'])[:80]}"
            if rel == "monotonic":
                try:
                    if x[0] <= x[1] and p["v"] > q["v"] or x[0] >= x[1] and p["v"] < q["v"]: res[i] = f"{p['v']} for {x[0]}, {q['v']} for {x[1]}"
                except TypeError: pass
    elif rel == "order-independent":
        o = call(repo, [(f, [x]) for x in xs] + [(f, [sorted(x, key=repr, reverse=True)]) for x in xs] + [(f, [sorted(x, key=repr)]) for x in xs], lang); n = len(xs)
        for i in range(n):
            t = [o[i], o[n + i], o[2 * n + i]]
            if not any(map(fail, t)) and any(norm(y["v"]) != norm(t[0]["v"]) for y in t): res[i] = "the result depends on the order: " + " / ".join(json.dumps(y["v"])[:50] for y in t)
    elif rel == "twin":
        o = call(repo, [(f, [x]) for x in xs] + [(d["other"], [x]) for x in xs], lang); n = len(xs)
        for i in range(n):
            p, q = o[i], o[n + i]
            if fail(p) != fail(q) or not fail(p) and norm(p["v"]) != norm(q["v"]): res[i] = f"{json.dumps(p.get('v', p.get('e')))[:80]} against {json.dumps(q.get('v', q.get('e')))[:80]}"
    else:
        o = call(repo, [(f, list(x) if d.get("spread") else [x]) for x in xs], lang)
        p = call(repo, [(f, list(x) if d.get("spread") else [x]) for x in xs], lang) if rel == "pure" else None
        for i, y in enumerate(o):
            if rel == "total" and fail(y) and y["e"] not in d.get("allow", []): res[i] = f"{y['e']}: {y['m'][:100]}"
            if rel == "conserves" and not fail(y) and abs(flat(y["v"]) - (flat(wire(x0(xs[i]))))) > d.get("tolerance", 1e-9): res[i] = f"in {flat(wire(x0(xs[i])))}, out {flat(y['v'])}"
            if rel == "pure" and not fail(y) and (not y["same"] or norm(y["v"]) != norm(p[i].get("v"))): res[i] = "the argument is changed" if not y["same"] else "two calls differ"
    return res


def x0(x): return x[0] if isinstance(x, tuple) else x


def raw(v):
    """A result, ready to be sent back in as an argument."""
    if isinstance(v, dict): return base64.b64decode(v["$b"]) if set(v) == {"$b"} else tuple(raw(x) for x in v["$t"]) if set(v) == {"$t"} else {k: raw(x) for k, x in v.items()}
    return [raw(x) for x in v] if isinstance(v, list) else v


def smaller(v):
    if isinstance(v, (str, bytes)):
        n = len(v)
        if n > 3: yield v[:n // 2]; yield v[n // 2:]
        for i in range(min(n, 24)): yield v[:i] + v[i + 1:]
        if isinstance(v, str):
            for i in range(min(n, 12)):
                if v[i] not in "a0": yield v[:i] + "a" + v[i + 1:]
    elif isinstance(v, bool): return
    elif isinstance(v, int):
        for w in (0, 1, v // 2, v // 10, v - 1 if v > 0 else v + 1):
            if abs(w) < abs(v): yield w
    elif isinstance(v, float):
        for w in (0.0, 1.0, float(round(v)), round(v, 2)):
            if len(repr(w)) < len(repr(v)): yield w
    elif isinstance(v, (list, tuple)):
        fixed_len = isinstance(v, tuple)
        for i in range(len(v)):
            if not fixed_len: yield v[:i] + v[i + 1:]
            for w in list(smaller(v[i]))[:10]: yield type(v)(list(v[:i]) + [w] + list(v[i + 1:]))
    elif isinstance(v, dict):
        for k in v:
            yield {a: b for a, b in v.items() if a != k}
            for w in list(smaller(v[k]))[:6]: yield {a: (w if a == k else b) for a, b in v.items()}
            for w in list(smaller(k))[:6]:
                if w not in v: yield {(w if a == k else a): b for a, b in v.items()}


def reduce_(rel, d, x, repo, lang, rounds=14):
    for _ in range(rounds):
        c = list(smaller(x))[:60]
        if not c: break
        r = holds(rel, d, c, repo, lang); i = next((i for i, y in enumerate(r) if y), None)
        if i is None: break
        x = c[i]
    return x


def collide(rng, g, n):
    """Pairs that are likely to share a key: the same characters, cut in another place."""
    out = []
    for _ in range(n):
        if g.startswith(("dict", "json")):
            a, b, s, t = rng.choice("abc"), rng.choice("xyz"), rng.choice(":=,&|"), rng.choice(",;&|:")
            k, v, w = a, rng.choice([1, 2, "1", "q"]), rng.choice([1, 2, "2", "q"]); q = json.dumps(v)
            out.append(rng.choice([({b: v, a: w}, {f"{b}{s}{q}{t}{a}": w}), ({a: v, b: w}, {f"{a}{s}{q}{t}{b}": w}), ({a: v, b: w}, {f"{a}{s}{v}{t}{b}": w}), ({k: 1}, {k: "1"}), ({k: None}, {}), ([1, 2], [[1, 2]]), ({k: [1, 2]}, {k: "1,2"})]))
        elif g.startswith(("list", "tuple")):
            s = rng.choice([",", "|", ":", " ", ""]); a, b, c = rng.choice(["a", "b", "1"]), rng.choice(["b", "c", ""]), rng.choice(["c", "2"]); T = tuple if g.startswith("tuple") else list
            out.append((T([a + s + b, c]), T([a, b + s + c])))
        else:
            x = make(rng, g); y = make(rng, g)
            if isinstance(x, str): y = rng.choice([x.upper(), x + " ", x.strip(), x.replace("é", "e\u0301"), x + "\0", y])
            out.append((x, y))
    return out


def one(repo, d, cases, seed):
    rel, g = d["relation"], d.get("gen", "str"); names = [d[k] for k in ("fn", "encode", "decode", "other") if d.get(k)]
    if not d.get("declared", True): return dict(d, status="undeclared")
    lang = "js" if re.search(r"\.[cm]?[jt]sx?:", names[0]) else "python"; rng = random.Random(f"{seed}:{names[0]}:{rel}")
    pair = rel in ("injective", "commutative", "monotonic"); base = re.sub(r"\W.*", "", g) if "[" not in g else None
    seedv = PLAIN.get(base) or [make(random.Random(i), re.sub(r"json", "int", g)) for i in range(3)]
    plain = [(seedv[0], seedv[-1])] if pair and len(seedv) > 1 and seedv[0] != seedv[-1] else [] if pair else seedv
    p = holds(rel, d, plain, repo, lang) if plain else []
    probe = call(repo, [(n, [seedv[0]] if rel != "commutative" else [seedv[0], seedv[-1]]) for n in names[:1]], lang)
    if probe and probe[0].get("e") in ("ModuleNotFoundError", "AttributeError", "Crash", "ImportError", "SyntaxError") and rel != "total": return dict(d, status="declaration-error", why=f"cannot call {names[0]}: {probe[0]['e']} {probe[0]['m'][:200]}")
    probe = call(repo, [(names[0], [v] if rel != "commutative" else [v, v]) for v in seedv], lang)
    if rel != "total" and all("e" in q for q in probe): return dict(d, status="not-run", why=f"{names[0]} raised on every plain value: {probe[0]['e']} {probe[0]['m'][:240]}")
    if p and all(p): return dict(d, status="declaration-error", why=f"fails on the plainest values, for example {plain[0]!r}: {p[0]}")
    xs = collide(rng, g, cases // 2) + [(make(rng, g), make(rng, g)) for _ in range(cases // 2)] if rel == "injective" else [(make(rng, g), make(rng, g)) for _ in range(cases)] if pair else [make(rng, g) for _ in range(cases)]
    r = holds(rel, d, xs, repo, lang); bad = [i for i, y in enumerate(r) if y]
    if not bad: return dict(d, status="holds", cases=len(xs))
    x = reduce_(rel, d, min((xs[i] for i in bad), key=lambda v: len(repr(v))), repo, lang)
    again = [holds(rel, d, [x], repo, lang)[0] for _ in range(3)]
    if not all(again): return dict(d, status="unstable", why="the violation does not repeat", input=repr(x)[:300])
    return dict(d, status="violated", cases=len(xs), failures=len(bad), input=wire(x), shown=repr(x)[:300], why=again[0], id=hashlib.sha256(f"{names}{rel}{x!r}".encode()).hexdigest()[:10], lang=lang)


def test_for(v):
    """A test that fails today and passes once the relation holds."""
    x = raw(v["input"]); n = v.get("fn") or v["encode"]
    if v["lang"] == "js": return f"// {v['relation']} must hold for {n}. Found by a property run; input reduced.\n// input: {json.dumps(v['input'])}\n"
    m = lambda q: (q.split(":")[0], q.split(":")[1].split(".")[0], q.split(":")[1])
    mods = {m(v[k])[:2] for k in ("fn", "encode", "decode", "other") if v.get(k)}; call_ = lambda k: m(v[k])[2]
    imp = "".join(f"from {a[:-3].replace('/', '.') if a.endswith('.py') else a} import {b}\n" for a, b in sorted(mods))
    body = {"roundtrip": lambda: f"x = {x!r}\n    assert {call_('decode')}({call_('encode')}(x)) == x", "idempotent": lambda: f"y = {call_('fn')}({x!r})\n    assert {call_('fn')}(y) == y", "injective": lambda: f"a, b = {x!r}\n    assert {call_('fn')}(a) != {call_('fn')}(b)", "commutative": lambda: f"a, b = {x!r}\n    assert {call_('fn')}(a, b) == {call_('fn')}(b, a)",
            "twin": lambda: f"x = {x!r}\n    assert {call_('fn')}(x) == {call_('other')}(x)", "order-independent": lambda: f"x = {x!r}\n    assert {call_('fn')}(x) == {call_('fn')}(sorted(x, key=repr))", "conserves": lambda: f"x = {x!r}\n    r = {call_('fn')}(x)\n    assert sum(r) == (sum(x) if isinstance(x, (list, tuple)) else x)", "monotonic": lambda: f"a, b = sorted({x!r})\n    assert {call_('fn')}(a) <= {call_('fn')}(b)"}.get(v["relation"], lambda: f"{call_('fn')}({x!r})")
    return f"{imp}\n\ndef test_{re.sub(r'[^a-z]', '_', v['relation'])}_{v['id']}():\n    {body()}\n"


PAIRS = [("encode", "decode"), ("serialize", "deserialize"), ("serialise", "deserialise"), ("dump", "load"), ("dumps", "loads"), ("pack", "unpack"), ("encrypt", "decrypt"), ("escape", "unescape"), ("quote", "unquote"), ("compress", "decompress"), ("format", "parse"), ("stringify", "parse"), ("to_", "from_"), ("marshal", "unmarshal"), ("render", "parse")]


def propose(repo):
    import engine as E
    out, fs = [], []
    for s in E.load_sources(repo, False)[0]:
        if s.lang in ("python", "js"):
            for f in s.funcs:
                depth = len(s.raw[s.lines[s.line(f.sig_start) - 1]:f.sig_start].strip()) == 0 and (s.raw[:f.sig_start].endswith("\n") or f.sig_start == 0 or "export" in f.sig)
                if depth: fs.append((s, f, f"{s.rel}:{f.name}", len([a for a in re.sub(r"\(self,?\s*", "(", f.sig[f.sig.find("("):]).strip("()").split(",") if a.strip() and "=" not in a])))
    by = {f.name: (s, q) for s, f, q, n in fs}
    for s, f, q, n in fs:
        g = "bytes" if re.search(r"bytes|Buffer|Uint8", f.sig) else "dict" if re.search(r"dict|object|obj\b|params", f.sig) else "int" if re.search(r":\s*(?:int|number)|amount|count", f.sig) else "str"
        for a, b in PAIRS:
            if a in f.name and f.name.replace(a, b, 1) in by and f.name != f.name.replace(a, b, 1): out.append(dict(relation="roundtrip", encode=q, decode=by[f.name.replace(a, b, 1)][1], gen=g, declared=False))
        if re.search(r"(?i)normali[sz]e|canonical|slugify|sanitize|clean|trim|dedupe", f.name): out.append(dict(relation="idempotent", fn=q, gen=g, declared=False))
        if re.search(r"(?i)hash|cache_?key|to_?key|fingerprint|canonical", f.name): out.append(dict(relation="injective", fn=q, gen="dict" if g != "bytes" else g, declared=False))
        if re.search(r"(?i)split|allocate|distribute|apportion", f.name) and re.search(r"(?i)amount|total|sum|paise|cents|share", f.sig + f.name): out.append(dict(relation="conserves", fn=q, gen="nat", declared=False))
        if re.search(r"(?i)^(?:parse|decode|read|validate|is_?valid)", f.name) and n <= 1: out.append(dict(relation="total", fn=q, gen=g, allow=["ValueError"] if s.lang == "python" else ["SyntaxError", "Error", "TypeError"], declared=False))
        if re.search(r"(?i)^(?:sum|total|merge|union|max|min|combine)", f.name): out.append(dict(relation="order-independent", fn=q, gen="list[int]", declared=False))
    return out


def run(repo, decl, cases=400, seed=1, out=None):
    R = [one(repo, d, cases, seed) for d in decl]
    if out:
        os.makedirs(out, exist_ok=True); json.dump(R, open(os.path.join(out, "relations-result.json"), "w", encoding="utf-8"), indent=1)
        for v in R:
            if v["status"] == "violated": open(os.path.join(out, f"test_dod_{v['id']}." + ("mjs" if v["lang"] == "js" else "py")), "w", encoding="utf-8").write(test_for(v))
    return R


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter); s = p.add_subparsers(dest="c", required=True)
    a = s.add_parser("propose"); a.add_argument("repo"); a.add_argument("--out")
    b = s.add_parser("run"); b.add_argument("repo"); b.add_argument("relations"); b.add_argument("--cases", type=int, default=400); b.add_argument("--seed", type=int, default=1); b.add_argument("--out")
    a = p.parse_args()
    if a.c == "propose":
        r = propose(a.repo); t = json.dumps(r, indent=1)
        if a.out: open(a.out, "w").write(t)
        print(t if not a.out else f"{len(r)} candidates in {a.out}. Read each one, correct `gen`, and set declared to true only where the relation is meant to hold."); return 0
    R = run(a.repo, json.load(open(a.relations)), a.cases, a.seed, a.out)
    for v in R: print(f"{v['status']:18s} {v['relation']:18s} {v.get('fn') or v.get('encode')}  " + (f"{v['shown']}  {v['why']}" if v["status"] == "violated" else v.get("why", "")))
    n = sum(v["status"] == "not-run" for v in R)
    if n: print(f"{n} relation(s) could not be tested. That is a gap, not a pass.")
    return 1 if any(v["status"] == "violated" for v in R) else 4 if any(v["status"] in ("declaration-error", "not-run") for v in R) else 0


if __name__ == "__main__":
    sys.exit(main())
