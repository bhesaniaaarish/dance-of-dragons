#!/usr/bin/env python3
"""sem.py REPO [--json] [--lang python,java,js] [--cleared]

Semantic core: an abstract interpreter over one syntax tree that several languages share. Python is
parsed by `ast`; sem_front.py turns Java, JavaScript and TypeScript into the same tree.

It follows values, not text: constants are folded, dead branches are not taken, lists, maps and
objects keep their elements apart, calls are entered across files, and a check that ends a path
narrows what is left. A function that rebuilds a string from checked characters is recognised as an
encoder from its behaviour, with no list of names. Every report carries the steps from the input to
the operation. Every operation it reached and found harmless is kept too (`cleared`), and the engine
uses that to argue against pattern leads on the same line.

Reads source only. Never runs it. A report is a lead with a path, not a verdict."""
from __future__ import annotations

import ast
import copy
import itertools
import json
import os
import re
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sem_model as M  # noqa: E402

ALL = frozenset(M.KINDS)
NONE = frozenset()
UNSIGNED = re.compile(r"(?:const )?(?:unsigned(?: (?:char|short|int|long|long long))?|size_t|uint(?:8|16|32|64)_t|u8|u16|u32|u64|uint|uchar|DWORD|WORD|BYTE|UINT)")
KEEP = frozenset(["unsigned", "resolved", "checked", "regex", "xxe", "secure", "exception"])      # facts about a value; pointer state stays with the object
OID = itertools.count(1).__next__


class V:
    """Abstract value. k: C constant, L sequence, D mapping, O instance, F function, K class, N dotted name, X unknown."""
    __slots__ = ("k", "c", "items", "rest", "src", "clean", "pre", "ty", "tags", "via", "oid")

    def __init__(self, k="X", c=None, items=None, rest=None, src=None, clean=NONE, pre="", ty="", tags=NONE, via=NONE):
        self.k, self.c, self.items, self.rest, self.src, self.clean = k, c, items, rest, src or {}, clean
        self.pre, self.ty, self.tags, self.via, self.oid = pre, ty, tags, via, OID()

    def __deepcopy__(self, memo): return dup(self, memo)


def dup(v, memo):
    """A copy that keeps shared parts shared. Outside C, a value without parts is never
    changed in place, so it is not copied (the caller says so by putting None into the memo)."""
    k = v.k
    if k not in "LDOX" or k == "X" and v.items is None and v.rest is None and None in memo: return v
    n = memo.get(id(v))
    if n is not None: return n
    n = V.__new__(V); memo[id(v)] = n
    n.k, n.c, n.items, n.rest, n.src, n.clean, n.pre, n.ty, n.tags, n.via, n.oid = k, v.c, v.items, v.rest, dict(v.src), v.clean, v.pre, v.ty, v.tags, v.via, v.oid
    q = v.items
    if q is not None: n.items = [dup(x, memo) for x in q] if isinstance(q, list) else {a: dup(b, memo) if isinstance(b, V) else copy.deepcopy(b, memo) for a, b in q.items()}
    if v.rest is not None: n.rest = dup(v.rest, memo)
    return n


def const(x): return V("C", c=x, ty=type(x).__name__)


def parts(v, seen=None):
    """The value and everything inside it."""
    seen = seen if seen is not None else set()
    if id(v) in seen or len(seen) > 400: return
    seen.add(id(v)); yield v
    if v.items:
        for x in (v.items if isinstance(v.items, list) else v.items.values()): yield from parts(x, seen)
    if v.rest is not None: yield from parts(v.rest, seen)


def merge_src(vs):
    """(sources, kinds that every tainted part is clean for)."""
    src, clean = {}, None
    for v in vs:
        for p in parts(v):
            if p.src:
                for a, b in p.src.items():
                    if a not in src and len(src) < 6: src[a] = b
                clean = p.clean if clean is None else clean & p.clean
    return src, clean if clean is not None else NONE


def mix(vs, ty="", pre="", tags=NONE):
    s, c = merge_src(vs)
    t = tags
    for v in vs: t = t | frozenset(x for x in v.tags if x in KEEP or x.startswith("alt:"))
    return V("X", src=s, clean=c, ty=ty, pre=pre, tags=t)


def join(a, b, d=0):
    r = join_(a, b, d)
    if r is not a and r is not b and a.oid == b.oid: r.oid = a.oid
    return r


def join_(a, b, d=0):
    if a is b: return a
    if a.k == b.k == "C" and type(a.c) is type(b.c) and a.c == b.c: return a
    if d < 5:
        if a.k == b.k == "L" and a.items is not None and b.items is not None and len(a.items) == len(b.items):
            return V("L", items=[join(x, y, d + 1) for x, y in zip(a.items, b.items)], ty=a.ty, tags=a.tags | b.tags)
        if a.k == b.k == "D" or a.k == b.k == "O" and a.c is b.c:
            it = {k: join(a.items[k], b.items[k], d + 1) if k in a.items and k in b.items else a.items.get(k, b.items.get(k)) for k in {**a.items, **b.items}}
            r = a.rest if b.rest is None else b.rest if a.rest is None else join(a.rest, b.rest, d + 1)
            return V(a.k, c=a.c, items=it, rest=r, ty=a.ty, tags=a.tags | b.tags)
    if a.k in "LD" and b.k in "LD" or a.k == b.k == "L":
        return V("L", items=None, rest=mix([a, b]), ty=a.ty)
    if a.k in "FKNO" and not b.src and b.k in "CX": return a
    if b.k in "FKNO" and not a.src and a.k in "CX": return b
    if a.ty == "ref" and b.ty == "ref": r = V("X", ty="ref", items={"*": join(a.items["*"], b.items["*"], d + 1)}); r.c = a.c; return r
    if "ref" in (a.ty, b.ty): return a if a.ty == "ref" else b
    r = mix([a, b], ty=a.ty if a.ty == b.ty else a.ty or b.ty)
    if a.k == b.k == "X" and a.ty in ("buf", "heap") and b.ty in ("buf", "heap"):       # two possible blocks: the smaller one decides
        r.c = min(a.c, b.c) if isinstance(a.c, int) and isinstance(b.c, int) else None; r.items = {**(a.items or {}), **(b.items or {})}; r.rest = a; r.pre = a.pre; r.via = a.via | b.via
        ia, ib = (a.items or {}).get("strlen"), (b.items or {}).get("strlen")
        if ia is not None and ib is not None: r.items["strlen"] = join(ia, ib, d + 1)
        else: r.items.pop("strlen", None)
        return r
    if (a.k == "C" and a.c is None and b.ty == "heap") or (b.k == "C" and b.c is None and a.ty == "heap"): h = b if a.k == "C" else a; r = copy.copy(h); r.tags = r.tags | {"some-null"}; r.rest = h; return r
    for h, n in ((a, b), (b, a)):                                                       # a handle, or the value that says "not open": still that handle
        if h.k == "X" and h.ty in ("fd", "file", "dir", "handle") and n.k == "C" and n.c in (None, 0, -1): return copy.copy(h)
    for q in (a, b):
        if q.k == "C" and isinstance(q.c, str) and 0 < len(q.c) < 40: r.tags = r.tags | {"alt:" + q.c}
    pa, pb = prefix(a), prefix(b)
    r.pre = os.path.commonprefix([pa, pb]) if a.src and b.src else pa if a.src else pb if b.src else ""
    r.via = a.via | b.via
    return r


def prefix(v): return v.c if v.k == "C" and isinstance(v.c, str) else v.pre


def truth(v):
    if v.k == "C":
        try: return bool(v.c)
        except Exception: return None
    if v.k in "LD" and v.items is not None and v.rest is None: return bool(v.items)
    return True if v.k in "FK" else None


class Env:
    __slots__ = ("vars", "up", "mod", "ret", "cls", "glob", "brk")

    def __init__(self, up=None, mod=None, cls=None):
        self.vars, self.up, self.mod, self.ret, self.cls, self.glob, self.brk = {}, up, mod or (up.mod if up else None), None, cls, set(), []

    def get(self, n):
        e = self
        while e is not None:
            if n in e.vars: return e.vars[n]
            e = e.up
        return None

    def fork(self):
        e = Env(self.up, self.mod, self.cls); e.ret, e.glob = self.ret, self.glob
        memo = {} if self.mod is not None and self.mod.lang == "c" else {None: True}; e.vars = {k: dup(v, memo) if isinstance(v, V) else v for k, v in self.vars.items()}; return e

    def take(self, o): self.vars, self.ret = o.vars, o.ret


def join_env(a, b):
    a.vars = {k: join(a.vars[k], b.vars[k]) if k in a.vars and k in b.vars else a.vars.get(k, b.vars.get(k)) for k in {**a.vars, **b.vars}}
    a.ret = b.ret if a.ret is None else a.ret if b.ret is None else join(a.ret, b.ret)


class Fn:
    __slots__ = ("node", "env", "mod", "self_", "cls", "name", "deco")

    def __init__(self, node, env, mod, self_=None, cls=None, deco=()):
        self.node, self.env, self.mod, self.self_, self.cls, self.name, self.deco = node, env, mod, self_, cls, getattr(node, "name", "<lambda>"), deco


class Cls:
    __slots__ = ("name", "bases", "methods", "fields", "mod", "dotted")

    def __init__(self, name, bases, mod, dotted): self.name, self.bases, self.mod, self.dotted, self.methods, self.fields = name, bases, mod, dotted, {}, {}


class Mod:
    __slots__ = ("name", "rel", "lang", "tree", "env", "state", "lines", "pkg")

    def __init__(self, name, rel, lang, tree, text, pkg=False):
        self.name, self.rel, self.lang, self.tree, self.lines, self.state, self.pkg = name, rel, lang, tree, text.split("\n"), 0, pkg
        self.env = Env(mod=self)


class Budget(Exception): pass


class Interp:
    def __init__(self, mods, seconds=240, steps=60000):
        self.mods, self.leads, self.cleared, self.seen_fn, self.queue, self.notes = {m.name: m for m in mods}, {}, {}, set(), [], []
        self.end, self.max, self.n, self.stack, self.cur, self.phase = time.time() + seconds, steps, 0, [], None, "req"
        self.outside = {}
        self.web = any(m.lang == "python" and any(M.WEB.search(l) for l in m.lines) for m in mods)
        self.globals, self.exits, self.outer = {}, [], {}
        self.queued, self.byclass, self.config, self.route = set(), {}, {}, None
        self.suffix = {}
        for m in mods:
            p = m.name.split(".")
            for i in range(len(p)): self.suffix.setdefault(".".join(p[i:]), m)

    # ---- program --------------------------------------------------------------
    def run(self):
        for m in list(self.mods.values()): self.guard(lambda: self.load(m), m)
        # routes and handlers first, with their real sources; then whatever nobody called, with open parameters
        self.done = set()
        while self.drain("req") + self.drain("param"): pass
        return self

    def drain(self, phase):
        """Run what is waiting for this phase. A function may define more, so run() repeats until nothing is left."""
        self.phase, i, ran = phase, 0, 0
        while i < len(self.queue):
            f = self.queue[i]; i += 1
            if id(f.node) in self.done: continue
            if time.time() > self.end:
                self.notes.append(f"stopped by the time limit with {len(self.queue) - len(self.done)} functions left"); return 0
            entry = self.entry_kind(f)
            if (phase == "req") != bool(entry): continue
            self.done.add(id(f.node))
            if phase == "param" and id(f.node) in self.seen_fn: continue
            ran += 1; self.guard(lambda: self.enter(f, entry), f.mod)
        return ran

    def guard(self, fn, mod):
        self.n, self.stack, old, self.cur = 0, [], self.cur, mod
        try: return fn()
        except Budget: self.notes.append(f"step limit in {mod.rel}")
        except (RecursionError, MemoryError): self.notes.append(f"nesting limit in {mod.rel}")
        except (AttributeError, TypeError, KeyError, IndexError, ValueError) as e: self.notes.append(f"{mod.rel}: one function was not followed ({type(e).__name__}: {str(e)[:80]})")
        finally: self.cur, self.stack = old, []

    def load(self, m):
        if m.state: return m
        m.state = 1; old, st = self.cur, self.stack; self.cur, self.stack = m, []
        try: self.block(m.tree.body, m.env)
        finally: self.cur, self.stack, m.state = old, st, 2
        return m

    def entry_kind(self, f):
        d = " ".join(f.deco)
        for kind, rx in M.ENTRY.get(f.mod.lang, []):
            if rx.search(d): return kind
        a = f.node.args.args if hasattr(f.node, "args") else []
        names = [x.arg for x in a]; anns = [ast.unparse(x.annotation) if x.annotation is not None else "" for x in a]
        if any(M.REQ_TYPE.search(t) for t in anns): return "typed"
        if f.mod.lang == "python" and self.web:
            if names[:1] == ["request"] or names[:2] == ["self", "request"]: return "view"
            if f.cls and f.name in ("get", "post", "put", "delete", "patch", "options") and any(M.VIEW_BASE.search(b) for b in f.cls.bases): return "method-view"
        if f.mod.lang == "js" and names[:2] and re.fullmatch(r"req(?:uest)?|ctx", names[0]) and (len(names) > 1 or names[0] == "ctx"): return "handler"
        if f.mod.lang == "python" and names[:2] == ["event", "context"]: return "lambda"
        if f.name == "main": return "main"
        return None

    def enter(self, f, kind):
        a = f.node.args; vals, line = {}, getattr(f.node, "lineno", 1)
        names = a.posonlyargs + a.args + a.kwonlyargs
        given, d = {}, a.defaults                          # a default of Depends(make) is what make returns, not a request field
        for p, q in list(zip(names[len(a.posonlyargs + a.args) - len(d):], d)) + [z for z in zip(a.kwonlyargs, a.kw_defaults) if z[1] is not None]:
            if isinstance(q, ast.Call) and re.search(r"(?:^|\.)(?:Depends|Security)$", ast.unparse(q.func)):
                g = self.ev(q.args[0], f.env) if q.args else None; given[p.arg] = None
                if g is not None and g.k == "F" and isinstance(getattr(g.c.node, "body", None), list) and len(self.stack) < 4:
                    old, self.cur = self.cur, f.mod
                    try: given[p.arg] = self.enter(g.c, "route-part")
                    finally: self.cur = old
        for i, p in enumerate(names):
            if i == 0 and f.cls and p.arg in ("self", "cls", "this"): continue
            t = ast.unparse(p.annotation) if p.annotation is not None else ""
            notes = " ".join(getattr(p, "notes", ()))
            if kind and (M.REQ_TYPE.search(t) or p.arg in ("request", "req", "ctx") and kind != "tool"): vals[p.arg] = V("X", ty="http.request")
            elif M.RESP_TYPE.search(t) or kind == "handler" and i == 1: vals[p.arg] = V("X", ty="http.response")
            elif kind == "main" and (M.SAFE_TYPE.fullmatch(t.strip()) or p.arg == "argc"): vals[p.arg] = V("X", ty="")
            elif kind == "main": vals[p.arg] = self.source("argv", f"{p.arg} of main()", line, f.mod)
            elif kind in ("route", "route-part", "lambda", "tool") or kind and re.search(r"RequestParam|PathVariable|RequestBody|RequestHeader|CookieValue|(?:Query|Path|Form|Header)Param|Payload", notes):
                if p.arg in given: vals[p.arg] = V("X", ty=t) if given[p.arg] is None else given[p.arg]
                elif M.INJECTED.search(t) or M.SAFE_TYPE.fullmatch(t.strip()) or kind == "route" and re.search(r"<(?:int|float|uuid):" + re.escape(p.arg) + ">", " ".join(f.deco)): vals[p.arg] = V("X", ty=t)
                else: vals[p.arg] = self.source("mcp" if kind == "tool" else "req", f"parameter {p.arg} of {f.name}()", line, f.mod)
            elif self.phase == "param" and not M.SAFE_TYPE.fullmatch(t.strip()):
                v = self.source("param", f"parameter {p.arg} of {f.name}()", line, f.mod); v.ty = t; vals[p.arg] = v
            else: vals[p.arg] = V("X", ty=t)
        m = re.search(r"\((['\"])(/[^'\"<{*:]*)\1", " ".join(f.deco)); self.route = m.group(2) if m and kind == "route" else None
        r = self.call_fn(f, [], {}, preset=vals)
        if kind == "route-part": return r
        if r is not None and r.k == "L" and r.items: r = r.items[0]
        if kind in ("route", "view", "method-view") and f.mod.lang == "python" and r is not None and not self.json_route(f):
            self.sink("xss", [r], f.last if hasattr(f, "last") else f.node, "response body", 60, mod=f.mod, func=f.name)

    def json_route(self, f):
        """FastAPI and its kin turn a returned value into JSON unless an HTML response class is named."""
        d = " ".join(f.deco)
        return bool(re.search(r"(?m)^\s*(?:from|import)\s+(?:fastapi|litestar|ninja)\b", "\n".join(f.mod.lines[:80]))) and not re.search(r"HTMLResponse|response_class|media_type", d)

    def source(self, cls, text, line, mod=None):
        m = mod or self.cur
        return V("X", src={(cls, text): ((m.rel, line, text),)}, ty="str")

    # ---- reporting --------------------------------------------------------------
    def sink(self, kind, vals, node, what, conf, mod=None, func=None):
        m = mod or self.cur; line = getattr(node, "lineno", 1); key = (kind, m.rel, line)
        if len(vals) > 1: vals = [v for v in vals if not v.src or kind not in merge_src([v])[1]] or vals     # one argument that was checked, and another that is harmless here, are not one unchecked argument
        src, clean = merge_src(vals); want = M.WANTS.get(kind, M.OUTSIDE)
        hot = {a: b for a, b in src.items() if a[0] in want}
        if not hot or kind in clean:
            self.cleared.setdefault(key, "the value is constant or not from outside here" if not hot else "the value is checked or encoded for this use"); return
        a, steps = max(hot.items(), key=lambda z: (M.STRENGTH.get(z[0][0], 0), -len(z[1])))
        tags = frozenset().union(*(v.tags for v in vals)) if vals else NONE
        s = conf + ({"param": -26, "argv": -4, "env": -4}.get(a[0], 0) if m.lang == "c" else M.STRENGTH.get(a[0], 0)) - (22 if "checked" in tags else 0)
        trace = list(steps) + [(c.rel, l, f"in {n}()") for c, l, n in self.stack[-6:]] + [(m.rel, line, what)]
        # what an operator or a caller types into a program is meant to name files and addresses
        if m.lang != "c" and a[0] in ("argv", "env", "param", "file") and kind in ("path", "url", "redirect", "xss", "header", "logging", "disclosure"): s = min(s, 40)
        if key not in self.leads or self.leads[key]["conf"] < s:
            self.leads[key] = dict(kind=kind, file=m.rel, line=line, func=func or (self.stack[-1][2] if self.stack else "<module>"), conf=int(max(20, min(92, s))), what=what, source=a[1], source_kind=a[0], trace=trace)

    def flag(self, kind, node, what, conf, ok=False):
        """A misuse that needs no outside data. ok=True records that the call was seen and is right."""
        key = (kind, self.cur.rel, getattr(node, "lineno", 1))
        if ok or conf < 35: self.cleared.setdefault(key, what)
        if ok: return
        if key not in self.leads or self.leads[key]["conf"] < conf:
            self.leads[key] = dict(kind=kind, file=key[1], line=key[2], func=self.stack[-1][2] if self.stack else "<module>", conf=conf, what=what, source="", source_kind="", trace=[(key[1], key[2], what)])

    # ---- statements -------------------------------------------------------------
    def tick(self):
        self.n += 1
        if self.n > self.max: raise Budget
        if not self.n % 500 and time.time() > self.end: raise Budget

    def block(self, body, env):
        for s in body:
            r = self.stmt(s, env)
            if r: return r
        return None

    def stmt(self, s, env):
        self.tick(); t = type(s).__name__
        f = getattr(self, "s_" + t, None)
        if f: return f(s, env)
        for x in ast.iter_child_nodes(s):
            if isinstance(x, ast.expr): self.ev(x, env)
        return None

    def s_Expr(self, s, env):
        self.ev(s.value, env)
        if isinstance(s.value, ast.Call) and ast.unparse(s.value.func) in M.NEVER: return "stop"

    def s_Assign(self, s, env):
        v = self.ev(s.value, env)
        for t in s.targets: self.assign(t, v, env)

    def s_AnnAssign(self, s, env):
        t = ast.unparse(s.annotation) if s.annotation is not None else ""
        v = self.ev(s.value, env) if s.value is not None else V("X", ty=t)
        if env.mod.lang == "c":
            if t.endswith("*") and v.k == "X" and v.ty in ("buf", "heap") and t[:-1] in M.sem_c.SIZE and not v.pre: v.pre = str(M.sem_c.SIZE[t[:-1]])
            if s.value is None: v = V("X", ty="", tags=frozenset(["unset"]) if t in ("int", "char*", "double", "int*", "double*", "long", "int64_t", "float", "short", "char") else frozenset(["unsigned"]) if UNSIGNED.fullmatch(t) else NONE)
            elif v.src and v.ty == "int" and re.fullmatch(r"(?:signed |unsigned )?(?:char|short(?: int)?)|u?int(?:8|16)_t", t): self.sink("trunc", [v], s, f"stored in {t}", 44)
        elif v.k == "X" and (not v.ty or s.value is None) and t: v = copy.copy(v); v.ty = "http.request" if M.REQ_TYPE.search(t) else "http.response" if M.RESP_TYPE.search(t) else self.qual(t, env)
        if M.NUMERIC.fullmatch(t) and v.src: v = self.cleaned(v, M.INJECTION)
        if env.mod.lang == "c" and s.value is not None and v.k == "X" and UNSIGNED.fullmatch(t) and "unsigned" not in v.tags: v = copy.copy(v); v.tags = v.tags | {"unsigned"}
        self.assign(s.target, v, env)

    def s_AugAssign(self, s, env):
        a, b = self.ev(s.target, env), self.ev(s.value, env)
        if a.k == "L" and isinstance(s.op, ast.Add) and a.items is not None:
            if b.k == "L" and b.items is not None: a.items.extend(b.items)
            else: a.rest = mix([b]) if a.rest is None else mix([a.rest, b])
            return
        self.assign(s.target, self.binop(s.op, a, b, s), env)

    def assign(self, t, v, env):
        if self.cur.lang == "c":
            k = self.field(t) if isinstance(t, ast.Attribute) else "\0fr:" + t.id if isinstance(t, ast.Name) else None
            if k:
                for q in [q for q in env.vars if q.startswith("\0fr:") and (q == k or q.startswith(k + "."))]: del env.vars[q]
            if isinstance(t, ast.Name) and v.k == "X" and "unsigned" not in v.tags and env.vars.get(t.id) is not None and "unsigned" in env.vars[t.id].tags: v = copy.copy(v); v.tags = v.tags | {"unsigned"}
        if "\0facts" in env.vars:
            b = t
            while isinstance(b, (ast.Attribute, ast.Subscript)): b = b.value
            if isinstance(b, ast.Name):
                for q in [q for q in env.vars if q.startswith("\0is:") and f"id='{b.id}'" in q]: del env.vars[q]
        if isinstance(t, ast.Name):
            if t.id in env.glob: env.mod.env.vars[t.id] = v; return
            if self.cur.lang != "python" and t.id not in env.vars:      # a bare field name inside a method
                me = env.get("this")
                if me is not None and me.k == "O" and (t.id in me.items or any(t.id in k.fields for k in self.mro(me.c))): me.items[t.id] = v; return
            e = env
            while e is not None and t.id not in e.vars: e = e.up if e.up and (env.mod.lang != "python") else None
            if self.cur.lang == "c":
                if e is None: e = self.owner(t.id)
                if e is not None and e.up is None and any(q.startswith("open:") for q in v.tags): v.tags = v.tags | {"escaped"}
                old = env.vars.get(t.id)
                if old is not None and old.ty == "heap" and "open:mem" in old.tags and old is not v and "escaped" not in old.tags and not any(o is old for n, o in env.vars.items() if n != t.id) and v.k != "X": env.vars["\0lost" + str(len(env.vars))] = old
            (e or env).vars[t.id] = v
            if v.src: self.secret_name(t.id, v, t)
        elif isinstance(t, (ast.Tuple, ast.List)):
            for i, x in enumerate(t.elts):
                w = v.items[i] if v.k == "L" and v.items is not None and i < len(v.items) and not isinstance(x, ast.Starred) else self.elem(v)
                self.assign(x.value if isinstance(x, ast.Starred) else x, w, env)
        elif isinstance(t, ast.Call) and isinstance(t.func, ast.Name) and t.func.id in ("__deref__", "__cast__", "__addr__") and t.args:
            o = self.ev(t.args[-1], env)
            if o.ty == "ref":
                e, n = o.c; e.vars[n] = v; o.items["*"] = v; return
            if t.func.id == "__deref__": self.cindex(o, const(0), t, True)
            if o.k == "X":
                o.items = o.items if isinstance(o.items, dict) else {}; o.items["*"] = v; o.tags = o.tags - {"unset"}
        elif isinstance(t, ast.Attribute) and self.cur.lang == "c" and self.ev(t.value, env).k == "O":
            o = self.ev(t.value, env); o.items[t.attr] = v
        elif isinstance(t, ast.Attribute):
            if self.cur.lang == "c" and isinstance(t.value, ast.Subscript):
                b, i = self.ev(t.value.value, env), self.ev(t.value.slice, env); self.cindex(b, i, t, True)
                if v.src: self.put(b, i, v)
                return
            o = self.ev(t.value, env)
            if o.ty == "ref": o = o.items["*"]
            if self.cur.lang == "c":
                import sem_c
                sem_c.use(self, o, t)
                if "maybe-null" in o.tags: self.flag("nullderef", t, "the allocation result is used without a NULL check", 54); o.tags = o.tags - {"maybe-null"}
                if o.k == "C" and o.c is None: self.flag("nullderef", t, "a pointer that is NULL here is dereferenced", 66)
                o.tags = o.tags - {"unset"}; v.tags = v.tags | {"escaped"} if any(q.startswith("open:") for q in v.tags) else v.tags
            if o.k == "O": o.items[t.attr] = v
            elif o.k == "N" and self.module(o.c): self.module(o.c).env.vars[t.attr] = v
            elif o.k in "XD":
                if o.k == "X": o.items = o.items if isinstance(o.items, dict) else {}
                o.items["." + t.attr] = v
            for kind, rx, conf in M.ATTR_SINK.get(self.cur.lang, []):
                if rx.search((o.ty or "") + "." + t.attr): self.sink(kind, [v], t, f".{t.attr} = ...", conf)
            if v.src: self.secret_name(t.attr, v, t)
        elif isinstance(t, ast.Subscript):
            o, k = self.ev(t.value, env), self.ev(t.slice, env)
            if self.cur.lang == "c": self.cindex(o, k, t, True)
            nm = (o.c if o.k == "N" else o.ty) or ""; where = f"{ast.unparse(t.value)}[{prefix(k)}]"
            if v.src and (M.SECRETISH.search(prefix(k)) or re.search(r"(?i)session|token", ast.unparse(t.value))): self.sink("weakrandom", [v], t, f"value kept in {where[:60]}", 56)
            if M.SESSION.search(nm): self.sink("trust", [k, v], t, "session store", 46)
            if M.HEADERS.search(nm): self.sink("header", [v], t, "response header", 40)
            self.put(o, k, v)

    def owner(self, name):
        if self.outer.get(name) is None:
            self.outer[name] = next((m.env for m in self.mods.values() if m.lang == "c" and name in m.env.vars and m.env.vars[name].k != "F"), None)
        return self.outer[name]

    def secret_name(self, name, v, node):
        if M.SECRETISH.search(name) and not M.NOT_SECRET.search(name): self.sink("weakrandom", [v], node, f"value kept as {name}", 58)

    def cindex(self, o, k, node, write):
        if o.ty == "ref": o = o.items["*"]
        import sem_c
        sem_c.use(self, o, node)
        if "maybe-null" in o.tags: self.flag("nullderef", node, "the allocation result is used without a NULL check", 54); o.tags = o.tags - {"maybe-null"}
        if "some-null" in o.tags: self.flag("nullderef", node, "the pointer is NULL on one path that leads here", 48); o.tags = o.tags - {"some-null"}
        if o.k == "C" and o.c is None: self.flag("nullderef", node, "a pointer that is NULL here is dereferenced", 66)
        if k.src: self.sink("index", [k], node, "index of a write" if write else "index of a read", 56 if write else 50)
        top = next((int(q[4:]) for q in k.tags if q.startswith("max:")), None)
        if top is not None and k.k != "C": k = const(top)
        if o.ty in ("buf", "heap") and k.k == "C" and isinstance(k.c, int) and isinstance(o.c, int) and (o.ty == "buf" or top is not None or True):
            w = int(o.pre or 1)
            if k.c < 0 and "offset" not in o.tags or (k.c + 1) * w > o.c > 0: self.flag("overflow" if write else "overread", node, f"index {k.c} in {o.c // w} elements", 68)
        if "before" in o.tags: self.flag("overflow" if write else "overread", node, "the pointer is before the start of its buffer", 64)
        if not write and "unset" in o.tags and o.ty in ("buf", "heap"): self.flag("unset", node, "memory is read before it was written", 48)
        if write: o.tags = o.tags - {"unset"}

    def put(self, o, k, v):
        if self.cur.lang == "c" and o.k == "X":
            if v.src:
                while o is not None: s, c = merge_src([o, v]); o.src, o.clean = s, c; o = o.rest
            return
        if o.k == "L" and o.items is not None and k.k == "C" and isinstance(k.c, int) and -len(o.items) <= k.c < len(o.items): o.items[k.c] = v
        elif o.k == "D" and k.k == "C":
            try: o.items[k.c] = v
            except TypeError: o.rest = v if o.rest is None else join(o.rest, v)
        elif o.k in "LD": o.rest = v if o.rest is None else join(o.rest, v)
        elif o.k == "X":
            o.items = o.items if isinstance(o.items, dict) else {}
            if k.k == "C": o.items[str(k.c)] = v
            else: o.rest = v if o.rest is None else join(o.rest, v)

    def elem(self, v):
        if v.k == "L" and v.items is not None:
            xs = v.items + ([v.rest] if v.rest is not None else [])
            if not xs: return V("X")
            r = xs[0]
            for x in xs[1:12]: r = join(r, x)
            return r
        if v.k == "D": return mix([const(k) for k in list(v.items)[:1]])
        if v.k == "C" and isinstance(v.c, str): return V("X", ty="str")
        r = mix([v]); r.via = v.via; return r

    def s_If(self, s, env):
        c = self.ev(s.test, env); t = truth(c)
        if t is True: return self.block(s.body, env)
        if t is False: return self.block(s.orelse, env)
        a, b = env.fork(), env.fork()
        self.refine(s.test, a, True); self.refine(s.test, b, False)
        return self.merge(env, [(a, self.block(s.body, a)), (b, self.block(s.orelse, b))])

    def merge(self, env, arms):
        live = [e for e, r in arms if not r]; dead = [e for e, r in arms if r]
        out = [e for e, r in arms if r == "loop"]; env.brk = [b for e, _ in arms for b in e.brk] + (out if live or len({r for _, r in arms}) > 1 else [])
        rets = [e.ret for e in dead if e.ret is not None]
        if live:
            env.take(live[0])
            for e in live[1:]: join_env(env, e)
        for r in rets: env.ret = r if env.ret is None else join(env.ret, r)
        if live: return None
        kinds = {r for _, r in arms}
        if len(kinds) > 1 or "loop" in kinds: env.vars = arms[0][0].vars
        return "loop" if "loop" in kinds else "stop"

    def s_While(self, s, env):
        c = self.ev(s.test, env)
        if truth(c) is False: return self.block(s.orelse, env)
        if isinstance(s.test, ast.Constant) and s.test.value: return self.forever(s, env)
        if self.cur.lang == "c" and isinstance(s.test, ast.Compare):
            b = self.ev(s.test.comparators[0], env)
            if b.src and b.ty == "int": self.sink("loop", [b], s, "loop bound", 52)
            i = s.test.left
            if b.k == "C" and isinstance(b.c, int) and isinstance(i, ast.Name) and isinstance(s.test.ops[0], (ast.Lt, ast.LtE)) and env.get(i.id) is not None and env.get(i.id).k == "C":
                a = env.fork(); a.vars[i.id] = V("X", ty="int", tags=frozenset([f"max:{b.c - (0 if isinstance(s.test.ops[0], ast.LtE) else 1)}"])); r = self.block(s.body, a)
                if a.ret is not None: env.ret = a.ret if env.ret is None else join(env.ret, a.ret)
                for q in a.brk: join_env(env, q)
                if r != "stop" and b.c > 0: env.vars = a.vars if not a.brk else env.vars; join_env(env, a)
                env.vars[i.id] = V("X", ty="int"); return None
        for _ in range(2):
            a = env.fork(); self.refine(s.test, a, True); r = self.block(s.body, a)
            if a.ret is not None: env.ret = a.ret if env.ret is None else join(env.ret, a.ret)
            for b in a.brk: join_env(env, b)
            if r != "stop": join_env(env, a)
            self.ev(s.test, env)
        self.refine(s.test, env, False)
        return None

    def ends(self, body): return type(body[-1]) if body else None

    def forever(self, s, env):
        """while (1): only a break leads on."""
        a = env.fork(); r = self.block(s.body, a); outs = a.brk + ([a] if r == "loop" and not a.brk else [])
        if a.ret is not None: env.ret = a.ret if env.ret is None else join(env.ret, a.ret)
        if not r:
            b = a.fork(); self.block(s.body, b); outs += b.brk
            if b.ret is not None: env.ret = b.ret if env.ret is None else join(env.ret, b.ret)
        if not outs: return "stop" if r == "stop" or not r else None
        env.vars = outs[0].vars
        for e in outs[1:]: join_env(env, e)
        return None

    def s_For(self, s, env):
        it = self.ev(s.iter, env)
        exact = it.k == "L" and it.items is not None and it.rest is None and len(it.items) <= 12
        if exact and it.items:                               # known elements: one pass each, in order
            outs, done = [], False
            for v in it.items[:]:
                self.assign(s.target, v, env); a = env.fork(); r = self.block(s.body, a); outs += a.brk
                if a.ret is not None: env.ret = a.ret if env.ret is None else join(env.ret, a.ret)
                if r == "stop": done = True; break
                if r == "loop":
                    if a.brk or self.ends(s.body) is ast.Break: outs += [] if a.brk else [a]; done = True; break
                env.vars = a.vars
            if done and not outs: return "stop" if r == "stop" else None
            if done: env.vars = outs[0].vars; outs = outs[1:]
            for e in outs: join_env(env, e)
            return None
        for v in (it.items[:] if exact else [self.elem(it)] * 2):
            a = env.fork(); self.assign(s.target, v, a); r = self.block(s.body, a)
            if a.ret is not None: env.ret = a.ret if env.ret is None else join(env.ret, a.ret)
            for b in a.brk: join_env(env, b)
            if r != "stop": join_env(env, a)
        self.block(s.orelse, env); return None
    s_AsyncFor = s_For

    def s_Try(self, s, env):
        pre = env.fork(); r = self.block(s.body, env); arms = []
        if not r: r = self.block(s.orelse, env)
        for h in s.handlers:
            e = pre.fork(); mid = env.fork(); join_env(e, mid); e.ret = None
            if h.name: e.vars[h.name] = V("X", ty="exception", tags=frozenset(["exception"]))
            arms.append((e, self.block(h.body, e)))
        me = Env(env.up, env.mod, env.cls); me.vars, me.ret, me.glob, me.brk = env.vars, env.ret, env.glob, env.brk
        out = self.merge(env, [(me, r)] + arms) if arms else r
        q = self.block(s.finalbody, env)
        return q or out
    s_TryStar = s_Try

    def s_With(self, s, env):
        for i in s.items:
            v = self.ev(i.context_expr, env)
            if i.optional_vars is not None: self.assign(i.optional_vars, v, env)
        return self.block(s.body, env)
    s_AsyncWith = s_With

    def s_Match(self, s, env):
        v, arms, open_ = self.ev(s.subject, env), [], True
        for c in s.cases:
            m = self.pat(c.pattern, v)
            if m is False: continue
            if c.guard is not None: m = None if m else m
            if m is True and not arms: return self.block(c.body, env)
            e = env.fork()
            for n in ast.walk(c.pattern):
                if isinstance(n, (ast.MatchAs, ast.MatchStar)) and n.name: e.vars[n.name] = mix([v])
            arms.append((e, self.block(c.body, e)))
            if m is True: open_ = False; break
        if open_: arms.append((env.fork(), None))
        return self.merge(env, arms)

    def pat(self, p, v):
        if isinstance(p, ast.MatchAs) and p.pattern is None: return True
        if v.k != "C": return None
        if isinstance(p, ast.MatchOr):
            r = [self.pat(q, v) for q in p.patterns]; return True if True in r else None if None in r else False
        if isinstance(p, ast.MatchValue) and isinstance(p.value, ast.Constant): return p.value.value == v.c
        return p.value is v.c if isinstance(p, ast.MatchSingleton) else None

    def s_Return(self, s, env):
        v = self.ev(s.value, env) if s.value is not None else const(None)
        env.ret = v if env.ret is None else join(env.ret, v)
        if self.exits: self.exits[-1].append((env.vars, v))
        return "stop"

    def s_Raise(self, s, env):
        if s.exc is not None: self.ev(s.exc, env)
        return "stop"

    def s_Break(self, s, env): return "loop"
    s_Continue = s_Break

    def s_Global(self, s, env): env.glob.update(s.names)

    def s_Delete(self, s, env): pass

    def s_Assert(self, s, env): self.ev(s.test, env)      # asserts vanish under -O: no narrowing

    def s_FunctionDef(self, s, env):
        d = [ast.unparse(x) for x in s.decorator_list]
        f = Fn(s, env, env.mod, cls=env.cls, deco=d)
        if env.cls is not None and env.vars is not None and getattr(env, "cls", None): env.cls.methods.setdefault(s.name, f)
        if getattr(s, "owner", None):                          # Foo::bar defined away from its class
            f.cls = self.byclass.get(s.owner); self.outside[(s.owner, s.name)] = f
            if s not in self.queued: self.queued.add(s); self.queue.append(f)
            return None
        env.vars[s.name] = V("F", c=f)
        if env.mod.lang == "c" and env.cls is None: self.globals.setdefault(s.name, f)
        if s not in self.queued and len(self.queue) < 20000: self.queued.add(s); self.queue.append(f)
    s_AsyncFunctionDef = s_FunctionDef

    def e_FunctionDef(self, x, env):
        f = Fn(x, env, env.mod, cls=None)
        if env.get("this") is not None: f.self_ = None
        if x not in self.queued and len(self.queue) < 20000: self.queued.add(x); self.queue.append(f)
        return V("F", c=f)

    def s_ClassDef(self, s, env):
        old = self.byclass.get(s.name) if env.mod.lang == "c" else None
        k = old or Cls(s.name, [ast.unparse(b) for b in s.bases], env.mod, f"{env.mod.name}.{s.name}")
        env.vars[s.name] = V("K", c=k); self.byclass.setdefault(s.name, k)
        e = Env(env, env.mod, k)
        self.block(s.body, e); k.fields = {a: b for a, b in e.vars.items() if b.k != "F"}

    def s_Import(self, s, env):
        for a in s.names:
            if a.asname: env.vars[a.asname] = V("N", c=a.name)
            else: env.vars[a.name.split(".")[0]] = V("N", c=a.name.split(".")[0])

    def s_ImportFrom(self, s, env):
        base = s.module or ""
        if s.level:
            p = env.mod.name.split("."); p = p if env.mod.pkg else p[:-1]
            p = p[:len(p) - (s.level - 1)]; base = ".".join(p + ([base] if base else []))
        for a in s.names:
            if a.name == "*":
                m = self.module(base)
                if m: self.load(m); env.vars.update({k: v for k, v in m.env.vars.items() if not k.startswith("_")})
                continue
            env.vars[a.asname or a.name] = self.attr_of(V("N", c=base), a.name)

    # ---- narrowing --------------------------------------------------------------
    def refine(self, t, env, yes):
        if isinstance(t, ast.UnaryOp) and isinstance(t.op, ast.Not): return self.refine(t.operand, env, not yes)
        if isinstance(t, ast.BoolOp):
            if isinstance(t.op, ast.And) == yes:
                for x in t.values: self.refine(x, env, yes)
            else:                                            # one of them holds: keep what all alternatives agree on
                es = []
                for x in t.values: e = env.fork(); self.refine(x, e, yes); es.append(e)
                r = es[0]
                for e in es[1:]: join_env(r, e)
                env.vars = r.vars
            return
        if isinstance(t, ast.Compare) and len(t.ops) == 1:
            a, op, b = t.left, t.ops[0], t.comparators[0]
            if isinstance(op, ast.NotIn): op, yes = ast.In(), not yes
            if isinstance(op, (ast.NotEq, ast.IsNot)): op, yes = ast.Eq(), not yes
            if isinstance(op, ast.Is): op = ast.Eq()
            if isinstance(op, ast.In):
                l, r = self.ev(a, env), self.ev(b, env)
                if yes and not merge_src([r])[0] and l.src: self.narrow(a, env, ALL)      # value is one of a fixed set
                elif not yes and l.k == "C" and isinstance(l.c, str) and merge_src([r])[0]:
                    self.narrow(b, env, M.FORBID.get(l.c.strip(), NONE))
            elif isinstance(op, ast.Eq) and yes:
                for x, y in ((a, b), (b, a)):
                    w = self.ev(y, env)
                    if w.k == "C" and not isinstance(x, ast.Constant):
                        if self.cur.lang == "c" and isinstance(x, ast.Name) and env.get(x.id) is not None and w.c in (None, 0, -1) and env.get(x.id).k == "X" and not env.get(x.id).src: self.never_opened(env.get(x.id)); env.vars[x.id] = const(w.c)
                        else: self.narrow(x, env, ALL, w)
                    elif not merge_src([w])[0] and w.k != "X": self.narrow(x, env, ALL)
            if isinstance(op, ast.Eq) and not yes and self.cur.lang == "c":
                for x, y in ((a, b), (b, a)):
                    w = self.ev(y, env)
                    if w.k == "C" and w.c in (0, None) and isinstance(x, ast.Name) and env.get(x.id) is not None:
                        v = env.get(x.id); v.tags = v.tags - {"maybe-null", "some-null"}
                        if v.src and w.c == 0: env.vars[x.id] = self.cleaned(v, frozenset(["divide"]))
            elif isinstance(op, (ast.Lt, ast.LtE, ast.Gt, ast.GtE)) and self.cur.lang == "c":
                up = isinstance(op, (ast.Lt, ast.LtE)) == yes; UP, LOW = frozenset(["size", "intover", "loop", "trunc", "+up"]), frozenset(["intunder", "signsize", "divide", "+low"])
                for x, k, w in ((a, UP if up else LOW, self.ev(b, env)), (b, LOW if up else UP, self.ev(a, env))):
                    if isinstance(x, ast.Call) and isinstance(x.func, ast.Name) and x.func.id in ("fabs", "abs", "labs") and x.args: x = x.args[0]; k = UP | LOW
                    if w.k == "C" and k is LOW and isinstance(w.c, (int, float)) and w.c < -1: k = frozenset(["intunder"])
                    n = x.args[-1] if isinstance(x, ast.Call) and isinstance(x.func, ast.Name) and x.func.id == "__cast__" else x
                    if isinstance(n, ast.Name) and env.get(n.id) is not None and env.get(n.id).src:
                        v = self.cleaned(env.get(n.id), k)
                        if k is not LOW: v.tags = v.tags - {"up:data"} if w.k == "C" or not w.src and w.ty == "int" or "up:const" in v.tags else v.tags | {"up:data"}
                        if k is not LOW and (w.k == "C" or not w.src and w.ty == "int"): v.tags = v.tags | {"up:const"}
                        if "+up" in v.clean and ("+low" in v.clean or "unsigned" in v.tags): v.clean = v.clean | {"index", "+low"}
                        env.vars[n.id] = v
            elif isinstance(op, (ast.Lt, ast.LtE, ast.Gt, ast.GtE)):
                up = isinstance(op, (ast.Lt, ast.LtE)) == yes
                if up: self.narrow(a, env, frozenset(["size"]))
                else: self.narrow(b, env, frozenset(["size"]))
            return
        if isinstance(t, ast.NamedExpr): self.refine(t.value, env, yes); return
        if isinstance(t, ast.Call):
            fn = t.func; name = fn.attr if isinstance(fn, ast.Attribute) else fn.id if isinstance(fn, ast.Name) else ""
            low = name.lower()
            if isinstance(fn, ast.Attribute) and low in M.CHARSET and yes: return self.narrow(fn.value, env, ALL)
            if low in ("match", "fullmatch", "matches", "test") and yes:
                recv = self.ev(fn.value, env) if isinstance(fn, ast.Attribute) else V()
                args = [self.ev(x, env) for x in t.args]
                rx = next((v.c for v in args + [recv] if v.k == "C" and isinstance(v.c, str) and not v.src), None) or next((x for v in [recv] + args for x in [getattr(v, "pre", "")] if x and "regex" in v.tags), None)
                if rx is not None and M.strict_regex(rx, low):
                    for x in t.args + ([fn.value] if isinstance(fn, ast.Attribute) else []): self.narrow(x, env, ALL)
                return
            if low in ("contains", "includes", "has", "containskey") and isinstance(fn, ast.Attribute) and t.args:
                l, r = self.ev(fn.value, env), self.ev(t.args[0], env)
                if yes and not merge_src([l])[0] and l.k != "X": self.narrow(t.args[0], env, ALL)
                elif not yes and r.k == "C" and isinstance(r.c, str): self.narrow(fn.value, env, M.FORBID.get(r.c.strip(), NONE))
                return
            if low in ("startswith", "is_relative_to") and isinstance(fn, ast.Attribute) and yes and t.args:
                v, p = self.ev(fn.value, env), self.ev(t.args[0], env)
                if "resolved" in v.tags or low == "is_relative_to":
                    self.narrow(fn.value, env, frozenset(["path"])); q = fn.value
                    while isinstance(q, ast.Call) and isinstance(q.func, ast.Attribute): q = q.func.value          # x.getCanonicalPath().startsWith(...) is a check of x
                    if isinstance(q, ast.Name) and q is not fn.value: self.narrow(q, env, frozenset(["path"]))
                    names = {a for a, _ in [k for k in v.src]} and {k[1] for k in v.src}; here = self.stack[-1][2] if self.stack else ""
                    for k in [k for k, z in self.leads.items() if z["kind"] == "path" and z["file"] == self.cur.rel and z["func"] == here and z["source"] in names and re.match(r"(?:\w+\.)*(?:File|Paths?\.(?:get|of)|resolve|join)\(\)$", z["what"])]:
                        del self.leads[k]; self.cleared[k] = "the name was only built here, and it is checked before it is used"
                if p.k == "C" and isinstance(p.c, str) and re.match(r"https?://[^/]+/|/(?!/)", p.c): self.narrow(fn.value, env, frozenset(["url", "redirect"]))
                return
            if low in ("equals", "equalsignorecase") and isinstance(fn, ast.Attribute) and yes and t.args:
                for x, y in ((fn.value, t.args[0]), (t.args[0], fn.value)):
                    w = self.ev(y, env)
                    if w.k == "C" and not isinstance(x, ast.Constant): self.narrow(x, env, ALL, w)
                return
            if yes and M.CHECK_NAME.search(name):
                for x in t.args: self.tag(x, env, "checked")
            return
        if isinstance(t, ast.Name) and self.cur.lang == "c" and env.get(t.id) is not None:
            v = env.get(t.id)
            if yes: v.tags = v.tags - {"maybe-null", "some-null"}; env.vars[t.id] = self.cleaned(v, frozenset(["divide"])) if v.src else v
            elif v.k == "X" and not v.src: self.never_opened(v); env.vars[t.id] = const(0)

    def never_opened(self, v):
        """On the branch where the open failed there is nothing to release, under any name."""
        v.tags = frozenset(t for t in v.tags if not t.startswith("open:"))

    def base(self, x):
        """The variable behind str(p), p.lower(), p[1:], url.netloc ... and the attribute used."""
        attr = ""
        while True:
            if isinstance(x, ast.Call) and isinstance(x.func, ast.Name) and x.func.id in ("str", "String", "os.fspath") and x.args: x = x.args[0]
            elif isinstance(x, ast.Call) and isinstance(x.func, ast.Attribute) and x.func.attr.lower() in M.SAME: x = x.func.value
            elif isinstance(x, ast.Attribute) and not (isinstance(x.value, ast.Name) and x.value.id in ("self", "this")): attr, x = attr or x.attr, x.value
            elif isinstance(x, ast.Subscript): x = x.value
            else: return x, attr

    def narrow(self, x, env, kinds, value=None):
        if not kinds: return
        n, attr = self.base(x); v = self.ev(n, env) if isinstance(n, (ast.Name, ast.Attribute)) else None
        if n is not x and isinstance(x, (ast.Attribute, ast.Subscript, ast.Call)) and self.cur.lang != "c":
            k = self.fact(x)
            if k: env.vars[k] = V("C", c=tuple(sorted(kinds))); env.vars["\0facts"] = V("C", c=1)
        if v is None: return
        host = re.fullmatch(r"(?i)netloc|hostname|host|gethost", attr or "")
        if attr and not host and attr not in ("value",): return
        if host: kinds = frozenset(["url", "redirect"])
        keys = set(v.src) | {k for k in v.via}
        def fix(o): return value if value is not None and o is v and not attr and x is n else self.cleaned(o, kinds)
        if isinstance(n, ast.Name) and n.id in env.vars: env.vars[n.id] = fix(v)
        elif isinstance(n, ast.Name) and v.src: env.vars[n.id] = fix(v)
        if host and keys:                                        # a host check speaks for the string it was parsed from
            for k, o in list(env.vars.items()):
                if o.src and set(o.src) <= keys: env.vars[k] = self.cleaned(o, kinds)

    def fact(self, x):
        """A field read, or a getter with constant arguments: reading it again gives the same value, so a check on it still holds."""
        y = x
        while isinstance(y, (ast.Attribute, ast.Subscript, ast.Call)):
            if isinstance(y, ast.Subscript) and not isinstance(y.slice, ast.Constant): return None
            if isinstance(y, ast.Call):
                if y.keywords or not all(isinstance(a, ast.Constant) for a in y.args) or not isinstance(y.func, ast.Attribute) or not re.match(r"(?i)get|param|query|header|field", y.func.attr): return None
                y = y.func
            else: y = y.value
        return "\0is:" + ast.dump(x) if isinstance(y, ast.Name) else None

    def tag(self, x, env, t):
        n, _ = self.base(x)
        if isinstance(n, ast.Name) and env.get(n.id) is not None:
            v = copy.copy(env.get(n.id)); v.tags = v.tags | {t}; env.vars[n.id] = v

    def cleaned(self, v, kinds):
        if not v.src and v.k in "XC": return v
        if v.k in "LDO":
            w = copy.deepcopy(v)
            for p in parts(w): p.clean = p.clean | kinds
            return w
        w = copy.copy(v); w.clean = v.clean | kinds; return w

    # ---- expressions -------------------------------------------------------------
    def ev(self, x, env):
        self.tick()
        f = getattr(self, "e_" + type(x).__name__, None)
        if f and isinstance(x, (ast.Attribute, ast.Subscript, ast.Call)) and "\0facts" in env.vars:
            v = f(x, env); k = env.vars.get(self.fact(x) or "")
            return self.cleaned(v, frozenset(k.c)) if k is not None and k.k == "C" and isinstance(k.c, tuple) and v is not None else v
        if f: return f(x, env)
        return mix([self.ev(c, env) for c in ast.iter_child_nodes(x) if isinstance(c, ast.expr)])

    def e_Constant(self, x, env): return const(x.value)

    def e_Name(self, x, env):
        v, e = None, env
        while e is not None and v is None: v = e.vars.get(x.id); own = e; e = e.up
        if v is not None and not (env.mod.lang != "python" and own.cls is not None and v.k != "F"): return v
        if env.mod.lang != "python":
            e = env
            while e is not None:                                     # implicit this.field
                me = e.vars.get("this")
                if me is not None and me.k == "O":
                    if x.id in me.items: return me.items[x.id]
                    m = self.method(me.c, x.id)
                    if m: return V("F", c=Fn(m.node, m.env, m.mod, me, m.cls, m.deco))
                if e.cls is not None and x.id in e.cls.fields: return e.cls.fields[x.id]
                e = e.up
            if v is not None: return v
            if x.id in self.byclass: return V("K", c=self.byclass[x.id])
        if env.mod.lang == "c":
            import sem_c
            if x.id in sem_c.LIMIT: return const(sem_c.LIMIT[x.id])
            f = self.globals.get(x.id)
            if f is not None: return V("F", c=f)
            o = self.owner(x.id)
            if o is not None: return o.vars[x.id]
        if x.id in ("True", "False", "None"): return const({"True": True, "False": False}.get(x.id))
        return V("N", c=x.id)

    def e_NamedExpr(self, x, env): v = self.ev(x.value, env); self.assign(x.target, v, env); return v

    def e_JoinedStr(self, x, env):
        vs = [self.ev(v.value if isinstance(v, ast.FormattedValue) else v, env) for v in x.values]
        return self.concat(vs)

    def concat(self, vs):
        if all(v.k == "C" for v in vs):
            try: return const("".join(self.jstr(v.c) for v in vs))
            except Exception: pass
        pre = ""
        for v in vs:
            if v.k == "C": pre += self.jstr(v.c)
            else: pre += v.pre; break
        r = mix(vs, ty="str", pre=pre); r.tags = r.tags - {"resolved"}
        return r

    def jstr(self, c): return c if isinstance(c, str) else {True: "true", False: "false", None: "null"}.get(c, str(c)) if self.cur.lang != "python" and (c is None or isinstance(c, bool)) else str(c)

    def e_BinOp(self, x, env): return self.binop(x.op, self.ev(x.left, env), self.ev(x.right, env), x)

    def cnum(self, op, a, b, node):
        """C arithmetic: overflow, pointer movement, division."""
        a = a.items["*"] if a.ty == "ref" else a; b = b.items["*"] if b.ty == "ref" else b
        for p, q in ((a, b), (b, a)):
            if "unset" in p.tags and p.ty not in ("buf", "heap"): self.flag("unset", node, "a value that was never set is used in a calculation", 48)
            if p.ty in ("buf", "heap") and isinstance(op, (ast.Add, ast.Sub)):
                r = copy.copy(p); r.rest = p; r.items = dict(p.items) if isinstance(p.items, dict) else None; r.tags = (r.tags | {"offset"}) if not (q.k == "C" and q.c == 0) else r.tags
                if q.k == "C" and isinstance(q.c, int) and isinstance(p.c, int): r.c = p.c - q.c * int(p.pre or 1) if isinstance(op, ast.Add) else p.c + q.c * int(p.pre or 1)
                elif q.src: self.sink("index", [q], node, "pointer offset", 50); r.c = None
                if isinstance(op, ast.Sub) and q.k == "C" and isinstance(q.c, int) and q.c > 0 and "offset" not in p.tags: r.tags = r.tags | {"before"}
                return r
        if a.k == b.k == "C" and all(isinstance(v.c, int) for v in (a, b)) and isinstance(op, (ast.Add, ast.Sub, ast.Mult)):
            n, m = M.BIN[type(op)](a.c, b.c), max(abs(a.c), abs(b.c))
            lim = 2**31 if m < 2**31 else 2**32 if m < 2**32 else 2**63 if m < 2**63 else 2**64
            if m >= lim // 2 - 1 and (n >= lim or n < -lim): self.flag("intover" if n > 0 else "intunder", node, "a constant at the limit of its type goes past it", 60)
            return None
        t = [v for v in (a, b) if v.src and v.ty == "int"]
        if t and isinstance(op, (ast.Add, ast.Mult, ast.LShift)): self.sink("intover", t, node, "arithmetic", 47)
        if t and (isinstance(op, ast.Sub) or isinstance(op, ast.Mult) and "unsigned" not in a.tags | b.tags) and a.src: self.sink("intunder", t, node, "arithmetic", 46)
        if isinstance(op, (ast.Div, ast.Mod)):
            if a.k == b.k == "C" and b.c: return const(int(a.c / b.c)) if isinstance(op, ast.Div) and isinstance(a.c, int) and isinstance(b.c, int) else None
            if b.k == "C" and b.c == 0 and not isinstance(b.c, bool): self.flag("divide", node, "division by zero", 68 if isinstance(b.c, int) else 50)
            elif b.src: self.sink("divide", [b], node, "divisor", 52)
            return mix([a, b], ty=a.ty or b.ty)
        if a.k == b.k == "C": return None
        r = mix([a, b], ty="int" if "int" in (a.ty, b.ty) else a.ty or b.ty)
        if t and any(v.k == "C" for v in (a, b)): r.clean = t[0].clean - ({"intover", "intunder"} if isinstance(op, (ast.Add, ast.Sub, ast.Mult)) else set())
        return r

    def binop(self, op, a, b, node):
        if self.cur.lang == "c":
            r = self.cnum(op, a, b, node)
            if r is not None: return r
        if a.k == b.k == "C":
            try:
                p, q = a.c, b.c
                if isinstance(op, ast.Add) and (isinstance(p, str) != isinstance(q, str)): return const(self.jstr(p) + self.jstr(q))
                if isinstance(op, ast.Div) and self.cur.lang == "java" and isinstance(p, int) and isinstance(q, int): return const(int(p / q))
                if isinstance(op, (ast.Pow, ast.LShift)) and (abs(q) > 64) or isinstance(op, ast.Mult) and (isinstance(p, (str, bytes, list)) or isinstance(q, (str, bytes, list))) and max(p if isinstance(p, int) else 0, q if isinstance(q, int) else 0) > 4096: return V("X")
                return const(M.BIN[type(op)](p, q))
            except Exception: return V("X")
        if isinstance(op, ast.Add):
            if a.k == b.k == "L" and a.items is not None and b.items is not None: return V("L", items=a.items + b.items, rest=a.rest or b.rest)
            return self.concat([a, b])
        if isinstance(op, ast.Mod) and (a.k == "C" and isinstance(a.c, str) or a.ty == "str"):
            r = mix([a, b], ty="str", pre=a.c.split("%")[0] if a.k == "C" else a.pre); return r
        if isinstance(op, ast.Div) and (re.search(r"[Pp]ath", a.ty or "") or a.k == "N"):
            r = mix([a, b], ty="pathlib.Path"); return r
        if isinstance(op, (ast.Div, ast.FloorDiv, ast.Mod)) and b.src: self.sink("divide", [b], node, "divisor", 34)
        return mix([a, b])

    def e_UnaryOp(self, x, env):
        v = self.ev(x.operand, env)
        if isinstance(x.op, ast.Not): t = truth(v); return V("X") if t is None else const(not t)
        if v.k == "C":
            try: return const(-v.c if isinstance(x.op, ast.USub) else ~v.c if isinstance(x.op, ast.Invert) else +v.c)
            except Exception: pass
        return mix([v])

    def e_BoolOp(self, x, env):
        out, e, both = None, env, isinstance(x.op, ast.And)
        for y in x.values:
            v = self.ev(y, e); t = truth(v)
            if both and t is False or not both and t is True: return v if out is None else join(out, v)
            if not (both and t is True or not both and t is False): out = v if out is None else join(out, v)
            e2 = e.fork(); self.refine(y, e2, both); e = e2; last = v
        return out if out is not None else last

    def e_Compare(self, x, env):
        vs = [self.ev(x.left, env)] + [self.ev(c, env) for c in x.comparators]
        if len(x.ops) == 1:
            a, b, op = vs[0], vs[1], x.ops[0]
            if a.k == "C":
                try:
                    if b.k == "C": return const(M.CMP[type(op)](a.c, b.c))
                    if isinstance(op, (ast.In, ast.NotIn)) and b.k in "LD" and b.items is not None and b.rest is None and all(i.k == "C" for i in (b.items if b.k == "L" else [])):
                        return const((a.c in ([i.c for i in b.items] if b.k == "L" else b.items)) == isinstance(op, ast.In))
                except Exception: pass
            if isinstance(op, (ast.Is, ast.Eq, ast.IsNot, ast.NotEq)) and (a.k in "LDOFK" and b.k == "C" and b.c is None): return const(isinstance(op, (ast.IsNot, ast.NotEq)))
            if self.cur.lang == "python" and isinstance(op, (ast.Eq, ast.NotEq)):
                pass
        return V("X", ty="bool")

    def e_IfExp(self, x, env):
        t = truth(self.ev(x.test, env))
        if t is not None: return self.ev(x.body if t else x.orelse, env)
        a, b = env.fork(), env.fork(); self.refine(x.test, a, True); self.refine(x.test, b, False)
        return join(self.ev(x.body, a), self.ev(x.orelse, b))

    def e_List(self, x, env):
        out, rest = [], None
        for e in x.elts:
            if isinstance(e, ast.Starred):
                v = self.ev(e.value, env)
                if v.k == "L" and v.items is not None: out += v.items; rest = v.rest or rest
                else: rest = self.elem(v)
            else: out.append(self.ev(e, env))
        return V("L", items=out, rest=rest, ty=type(x).__name__.lower())
    e_Tuple = e_Set = e_List

    def e_Dict(self, x, env):
        d, rest = {}, None
        for k, v in zip(x.keys, x.values):
            w = self.ev(v, env)
            if k is None:
                if w.k == "D": d.update(w.items); rest = w.rest or rest
                else: rest = w if rest is None else join(rest, w)
                continue
            q = self.ev(k, env)
            if q.k == "C" and isinstance(q.c, (str, int, bool, type(None))): d[q.c] = w
            else: rest = mix([q, w]) if rest is None else mix([rest, q, w])
        return V("D", items=d, rest=rest, ty="dict")

    def comp(self, x, env, elts):
        e = Env(env, env.mod, None)
        n = None
        for g in x.generators:
            it = self.ev(g.iter, e); n = it if n is None else n
            self.assign(g.target, self.elem(it), e)
            for c in g.ifs: self.ev(c, e); self.refine(c, e, True)
        vs = [self.ev(y, e) for y in elts]
        if len(x.generators) == 1 and n.k == "L" and n.items is not None and n.rest is None and len(n.items) <= 8 and not x.generators[0].ifs and len(elts) == 1:
            out = []
            for i in n.items: self.assign(x.generators[0].target, i, e); out.append(self.ev(elts[0], e))
            return V("L", items=out, ty="list")
        return V("L", items=None, rest=mix(vs) if len(vs) > 1 else vs[0], ty="list")

    def e_ListComp(self, x, env): return self.comp(x, env, [x.elt])
    e_SetComp = e_GeneratorExp = e_ListComp

    def e_DictComp(self, x, env): return V("D", items={}, rest=self.comp(x, env, [x.key, x.value]).rest or V())

    def e_Lambda(self, x, env):
        f = Fn(x, env, env.mod)
        return V("F", c=f)

    def e_Await(self, x, env): return self.ev(x.value, env)

    def e_Yield(self, x, env):
        v = self.ev(x.value, env) if x.value is not None else V()
        env.ret = v if env.ret is None else join(env.ret, v); return V()
    e_YieldFrom = e_Yield

    def e_Starred(self, x, env): return self.ev(x.value, env)

    def e_Slice(self, x, env): return V("X")

    def e_Subscript(self, x, env):
        o = self.ev(x.value, env)
        if isinstance(x.slice, ast.Slice):
            p = [self.ev(q, env) if q is not None else const(None) for q in (x.slice.lower, x.slice.upper, x.slice.step)]
            if all(q.k == "C" for q in p):
                try:
                    if o.k == "C": return const(o.c[slice(*(q.c for q in p))])
                    if o.k == "L" and o.items is not None and o.rest is None: return V("L", items=o.items[slice(*(q.c for q in p))], ty=o.ty)
                except Exception: pass
            r = mix([o], ty=o.ty or "str"); r.pre = o.pre if p[0].k == "C" and not p[0].c else ""; return r
        k = self.ev(x.slice, env)
        if self.cur.lang == "c":
            self.released(x.value, env, x); self.cindex(o, k, x, False)
            if o.k == "X": r = mix([o], ty="" if o.ty in ("buf", "heap") else o.ty); r.tags = NONE; return r
        return self.index(o, k, x)

    def index(self, o, k, node=None):
        if o.k == "N" and M.SRC_NAME.get(self.cur.lang) and M.SRC_NAME[self.cur.lang].search(o.c): return self.source(M.srckind(o.c), f"{o.c}[...]", getattr(node, "lineno", 1))
        if k.k == "C":
            try:
                if o.k == "C": return const(o.c[k.c])
                if o.k == "L" and o.items is not None:
                    if o.rest is None or 0 <= k.c < len(o.items): return o.items[k.c]
                if o.k == "D" and k.c in o.items: return o.items[k.c]
                if o.k == "D" and o.rest is None: return V("X")
                if o.k == "X" and isinstance(o.items, dict) and str(k.c) in o.items: return o.items[str(k.c)]
            except Exception: pass
        if o.k in "LD":
            xs = list(o.items if o.k == "L" and o.items is not None else o.items.values() if o.k == "D" else []) + ([o.rest] if o.rest is not None else [])
            if not xs: return V("X")
            r = xs[0]
            for y in xs[1:12]: r = join(r, y)
            return r
        r = mix([o]); r.via = o.via
        if o.k == "X" and o.ty in ("http.request",): return self.source("req", "request data", getattr(node, "lineno", 1))
        return r

    def qual(self, t, env):
        b = re.split(r"[\[<\s|]", t.strip().strip("'\""))[0]; h, _, r = b.partition(".")
        v = env.get(h)
        return (v.c if v is not None and v.k == "N" else h) + ("." + r if r else "") if b else ""

    def module(self, name):
        m = self.mods.get(name) or self.suffix.get(name)
        if m and not m.state: self.load(m)
        return m

    def field(self, x):
        """c->a.b as text, when it is only names: the key under which a released field is remembered."""
        p = []
        while isinstance(x, ast.Attribute): p.append(x.attr); x = x.value
        return "\0fr:" + ".".join([x.id] + p[::-1]) if p and isinstance(x, ast.Name) else None

    def released(self, x, env, node):
        k = self.field(x) if isinstance(x, ast.Attribute) else None
        if k and k in env.vars and env.vars[k] is not None: self.flag("useafterfree", node, f"{k[4:].replace('.', '->', 1)} is used after it was released", 62)

    def e_Attribute(self, x, env): return self.attr_of(self.ev(x.value, env), x.attr, x)

    def attr_of(self, o, a, node=None):
        if o.k == "N":
            m = self.module(o.c)
            if m and m is not self.cur or m and m.state == 2:
                v = m.env.get(a)
                if v is not None: return v
                if m.lang == "java" and len([1 for q in m.env.vars.values() if q.k == "K"]) == 1:
                    return self.attr_of(next(q for q in m.env.vars.values() if q.k == "K"), a, node)
            d = f"{o.c}.{a}" if o.c else a
            if self.module(d):
                m = self.module(d); ks = [q for n, q in m.env.vars.items() if q.k == "K" and n == a]
                return ks[0] if ks and m.lang == "java" else V("N", c=d)
            if self.route and re.fullmatch(r"(?:flask\.)?request\.(?:path|full_path)", d): return const(self.route)
            rx = M.SRC_NAME.get(self.cur.lang if self.cur else "python")
            if rx and rx.search(d): return self.source(M.srckind(d), d, getattr(node, "lineno", 1))
            return V("N", c=d)
        if o.k == "O":
            if a in o.items: return o.items[a]
            m = self.method(o.c, a)
            if m:
                f = V("F", c=Fn(m.node, m.env, m.mod, o, m.cls, m.deco))
                return self.call_fn(f.c, [], {}) if any(re.search(r"property$", d) for d in m.deco) else f
            for k in self.mro(o.c):
                if a in k.fields: return k.fields[a]
            return mix([o]) if merge_src([o])[0] else V("X", ty=f"{o.c.dotted}.{a}")
        if o.k == "K":
            if a in o.c.fields: return o.c.fields[a]
            m = self.method(o.c, a)
            if m: return V("F", c=m)
            return V("N", c=f"{o.c.dotted}.{a}")
        if o.k in "XD" and isinstance(o.items, dict) and "." + a in o.items: return o.items["." + a]
        if o.k == "D" and self.cur.lang == "js" and a in o.items: return o.items[a]
        if o.k == "X" and o.ty == "http.request":
            if M.REQ_ATTR.get(self.cur.lang, M.REQ_ATTR["python"]).fullmatch(a):
                v = self.source("req", f"request.{a}", getattr(node, "lineno", 1)); v.ty = "http.request." + a; return v
            return V("X", ty=f"http.request.{a}")
        if self.cur is not None and self.cur.lang == "c":
            import sem_c
            if o.ty == "ref": o = o.items["*"]
            sem_c.use(self, o, node) if node is not None else None
            if o.k == "C" and o.c is None and node is not None: self.flag("nullderef", node, "a pointer that is NULL here is dereferenced", 66)
            if "maybe-null" in o.tags and node is not None: self.flag("nullderef", node, "the allocation result is used without a NULL check", 54); o.tags = o.tags - {"maybe-null"}
            if "unset" in o.tags and o.ty in ("buf", "heap") and node is not None: self.flag("unset", node, "memory is read before it was written", 46)
        r = mix([o], ty=f"{o.ty}.{a}" if o.ty else a); r.via = o.via | frozenset(o.src); return r

    def mro(self, k, d=0):
        yield k
        if d < 6:
            for b in k.bases:
                q = self.byclass.get(re.split(r"[<(]", b.split(".")[-1])[0])
                if q and q is not k: yield from self.mro(q, d + 1)

    def method(self, k, a):
        for c in self.mro(k):
            if a in c.methods: return c.methods[a]
            if (c.name, a) in self.outside: return self.outside[(c.name, a)]
        if not self.cur or self.cur.lang != "java": return None
        subs = [q for q in self.byclass.values() if any(re.split(r"[<(]", b.split(".")[-1])[0] == k.name for b in q.bases) and a in q.methods and q.methods[a].node.body]
        return subs[0].methods[a] if subs else None

    # ---- calls ---------------------------------------------------------------------
    def e_Call(self, x, env):
        recv = None
        if isinstance(x.func, ast.Attribute):
            recv = self.ev(x.func.value, env); fn = self.attr_of(recv, x.func.attr, x.func)
            if recv.k in "CLD" or recv.k == "X": fn = fn if fn.k in "FK" else None
        else: fn = self.ev(x.func, env)
        pos, star = [], None
        for a in x.args:
            v = self.ev(a, env)
            if isinstance(a, ast.Starred):
                if v.k == "L" and v.items is not None and v.rest is None: pos += v.items; continue
                star = self.elem(v); pos.append(star); continue
            pos.append(v)
        kw = {}
        for k in x.keywords:
            v = self.ev(k.value, env)
            if k.arg: kw[k.arg] = v
            elif v.k == "D": kw.update({a: b for a, b in v.items.items() if isinstance(a, str)}); kw.update({"**": v.rest} if v.rest is not None else {})
            else: kw["**"] = v
        if self.cur.lang == "c" and isinstance(x.func, ast.Name):
            import sem_c
            gone = self.field(x.args[0]) if x.args and sem_c.CLOSE.get(x.func.id) in ("mem", "new", "newarr") and isinstance(x.args[0], ast.Attribute) else None
            if gone:
                if env.vars.get(gone) is not None and "freed" not in pos[0].tags: self.flag("doublefree", x, f"{gone[4:].replace('.', '->', 1)} is released twice", 58)
                if not any(t.startswith("open:") for t in pos[0].tags): env.vars[gone] = V()
            elif x.func.id not in ("__addr__", "sizeof", "__cast__"):
                for a in x.args: self.released(a, env, x)
        if fn is not None and fn.k == "F":
            r = self.call_fn(fn.c, pos, kw, node=x, cenv=env)
            return r if r is not None else V()
        if fn is not None and fn.k == "K": return self.make(fn.c, pos, kw, x)
        name = x.func.attr if isinstance(x.func, ast.Attribute) else x.func.id if isinstance(x.func, ast.Name) else ""
        if recv is not None and recv.k == "X" and recv.ty:
            k = self.byclass.get(re.split(r"[<\[]", recv.ty)[0].split(".")[-1])
            m = self.method(k, name) if k else None
            if m:
                r = self.call_fn(Fn(m.node, m.env, m.mod, V("O", c=k, items=dict(k.fields)), m.cls, m.deco), pos, kw, node=x); return r if r is not None else V()
        if recv is not None and recv.k in "CLD":
            r = self.builtin_method(recv, name, pos, kw, x)
            if r is not None: return self.after(r, recv, name, pos, kw, x, env, recv.ty)
        dotted = fn.c if fn is not None and fn.k == "N" else f"{recv.ty or (x.func.value.id if self.cur.lang in ('python', 'js') and isinstance(x.func.value, ast.Name) and re.search(r'(?i)(?:db|conn|connection|pool|session|cursor|database)$', x.func.value.id) else 'any')}.{name}" if recv is not None else name
        return self.external(dotted, recv, name, pos, kw, x, env)

    def after(self, r, recv, name, pos, kw, x, env, ty):
        for v in pos:                                       # callbacks run with the elements they receive
            if v.k == "F" and recv.k == "L": self.call_fn(v.c, [self.elem(recv)] * 2, {}, node=x)
        return r

    def make(self, k, pos, kw, node):
        o = V("O", c=k, items={}, ty=k.dotted)
        for c in reversed(list(self.mro(k))): o.items.update({a: b for a, b in c.fields.items()})
        init = self.method(k, "__init__") if self.cur.lang in ("python", "c") else next((c.methods[n] for c in self.mro(k) for n in ("__init__", c.name) if n in c.methods), None)
        if init: self.call_fn(Fn(init.node, init.env, init.mod, o, init.cls, init.deco), pos, kw, node=node)
        elif pos and any(M.VIEW_BASE.search(b) for b in k.bases): pass
        elif kw: o.items.update(kw)
        return o

    def give_back(self, f, states, pos, kw, node, cenv):
        """What the function did to the objects it was handed, on any path, is visible to its caller."""
        ask = {}
        for v in pos + list(kw.values()) + ([f.self_] if f.self_ is not None else []):
            for p in parts(v):
                if p.k in "XLDO": ask[p.oid] = p
        got = {}
        for vs, _ in states:
            seen = set()
            for v in vs.values():
                one = set()                                 # the empty arm of a NULL test carries the same identity: the first part is the whole
                for p in parts(v, seen):
                    if p.oid in ask and p.oid not in one and p is not ask[p.oid]: one.add(p.oid); got.setdefault(p.oid, []).append(p)
        for o, L in got.items():
            r, w = L[0], ask[o]
            for q in L[1:6]: r = join(r, q)
            if r.k == w.k: w.src, w.clean, w.tags, w.ty, w.pre, w.c = dict(r.src), r.clean, r.tags, r.ty, r.pre, r.c; w.items = r.items if r.items is not w.items else w.items
        if f.mod.lang == "c" and node is not None and cenv is not None and states:
            args = {p.arg: a for p, a in zip(f.node.args.posonlyargs + f.node.args.args, node.args)}
            for k in {k for vs, _ in states for k, v in vs.items() if k.startswith("\0fr:") and v is not None}:
                n, _, rest = k[4:].partition("."); a = args.get(n); q = self.field(ast.Attribute(value=a, attr=rest)) if a is not None and "." not in rest else None
                if q and all(vs.get(k) is not None for vs, _ in states): cenv.vars[q] = V()
        if f.mod.lang == "c" and node is not None and cenv is not None:
            for p, a in zip(f.node.args.args, node.args):
                if p.annotation is not None and ast.unparse(p.annotation).endswith("&") and isinstance(a, ast.Name):
                    L = [vs[p.arg] for vs, _ in states if p.arg in vs]
                    if L:
                        r = L[0]
                        for q in L[1:4]: r = join(r, q)
                        self.assign(a, r, cenv)

    def call_fn(self, f, pos, kw, node=None, preset=None, cenv=None):
        self.seen_fn.add(id(f.node))
        if len(self.stack) >= 9 or sum(1 for _, _, n in self.stack if n == f.name) >= 2: return mix(pos + list(kw.values()))
        env = Env(f.env, f.mod); a = f.node.args
        names = [p.arg for p in a.posonlyargs + a.args]
        static = any(d.endswith("staticmethod") for d in f.deco)
        if f.cls is None and getattr(f.node, "owner", None): f.cls = self.byclass.get(f.node.owner)
        if f.mod.lang != "python":
            if not (getattr(f.node, "inline", False) and f.env.get("this") is not None): env.vars["this"] = f.self_ if f.self_ is not None else V("O", c=f.cls, items=dict(f.cls.fields)) if f.cls else V()
        elif f.cls and names and not static:
            me = f.self_
            if me is None: me = V("O", c=f.cls, items=dict(f.cls.fields))
            if names[0] not in (preset or {}): env.vars[names[0]] = me; names = names[1:]
        d = a.defaults
        for p, q in zip((a.posonlyargs + a.args)[len(a.posonlyargs + a.args) - len(d):], d):
            if p.arg not in env.vars: env.vars[p.arg] = self.ev(q, f.env)
        for p, q in zip(a.kwonlyargs, a.kw_defaults):
            env.vars[p.arg] = self.ev(q, f.env) if q is not None else V()
        if preset is not None: env.vars.update(preset)
        else:
            for n, v in zip(names, pos): env.vars[n] = v
            if a.vararg: env.vars[a.vararg.arg] = V("L", items=list(pos[len(names):]), ty="tuple")
            known = set(names) | {p.arg for p in a.kwonlyargs}
            for k, v in kw.items():
                if k in known: env.vars[k] = v
            if a.kwarg: env.vars[a.kwarg.arg] = V("D", items={k: v for k, v in kw.items() if k not in known and k != "**"}, rest=kw.get("**"))
            for n in names[len(pos):]: env.vars.setdefault(n, kw.get("**") or V())
            for p in a.args:
                if p.annotation is not None and M.NUMERIC.fullmatch(ast.unparse(p.annotation)) and f.mod.lang == "java" and p.arg in env.vars: env.vars[p.arg] = self.cleaned(env.vars[p.arg], M.INJECTION)
        if f.mod.lang == "c" and node is not None and preset is None:
            import sem_c
            for v in pos:
                sem_c.use(self, v, node)
                if "unset" in v.tags and v.ty not in ("buf", "heap", "ref"): self.flag("unset", node, "a value that was never set is passed on", 50)
        old, self.cur = self.cur, f.mod
        self.stack.append((old, getattr(node, "lineno", getattr(f.node, "lineno", 1)), f.name))
        try:
            if isinstance(f.node, ast.Lambda): return self.ev(f.node.body, env)
            self.exits.append([])
            try: st = self.block(f.node.body, env)
            finally: states = self.exits.pop()
            if st != "stop" or not states: states = states + ([(env.vars, None)] if st != "stop" else [])
            if f.mod.lang == "c":
                import sem_c
                for vs, r in states: sem_c.leaving(self, f, vs, r)
            if preset is None and states: self.give_back(f, states, pos, kw, node, cenv)
            if f.mod.lang == "c" and preset is None:
                for v in pos:                                   # a function that takes a buffer may fill it
                    if v.ty in ("buf", "heap"): v.tags = v.tags - {"unset"}
            return env.ret if env.ret is not None else const(None)
        finally: self.stack.pop(); self.cur = old

    def builtin_method(self, o, name, pos, kw, node):
        if o.k == "C" and isinstance(o.c, (str, bytes, int, float)):
            if isinstance(o.c, str) and name in ("format",) : return self.concat([o] + pos + list(kw.values())) if merge_src(pos + list(kw.values()))[0] else V("X", ty="str", pre=o.c.split("{")[0])
            j = M.STR_ALIAS.get(name, name)
            if name in ("join",) and pos and pos[0].k == "L" and pos[0].items is not None and pos[0].rest is None and all(i.k == "C" for i in pos[0].items):
                try: return const(o.c.join(str(i.c) for i in pos[0].items))
                except Exception: return V()
            if isinstance(o.c, str) and all(p.k == "C" for p in pos) and not kw:
                try:
                    if name == "charAt": return const(o.c[pos[0].c])
                    if name in ("substring", "slice", "substr"): return const(o.c[pos[0].c:pos[1].c if len(pos) > 1 else None])
                    if name in ("equals",): return const(o.c == pos[0].c)
                    if name in ("equalsIgnoreCase",): return const(o.c.lower() == str(pos[0].c).lower())
                    if name in ("contains", "includes"): return const(pos[0].c in o.c)
                    if name == "length": return const(len(o.c))
                    if name in ("getBytes", "toString", "intern"): return o
                    if name == "isEmpty": return const(not o.c)
                    if j in M.STR_PURE:
                        r = getattr(o.c, j)(*(p.c for p in pos))
                        return V("L", items=[const(i) for i in r], ty="list") if isinstance(r, (list, tuple)) else const(r)
                except Exception: return V()
            return mix([o] + pos, ty="str") if merge_src(pos)[0] else V("X", ty="str")
        if o.k == "L":
            if o.items is None:
                if name in ("append", "add", "push", "insert", "extend", "addAll", "unshift", "addLast", "addFirst", "offer") and pos: o.rest = mix([o.rest or V(), pos[-1]]); return const(None)
                if name in ("join",): return self.concat([o] + pos)
                return self.elem(o)
            it = o.items
            try:
                if name in ("append", "push", "addLast", "offer") or name == "add" and len(pos) == 1: it.append(pos[0]); return const(True)
                if name == "insert" or name == "add" and len(pos) == 2: it.insert(pos[0].c, pos[1]); return const(None)
                if name in ("addFirst", "unshift"): it.insert(0, pos[0]); return const(None)
                if name in ("extend", "addAll") and pos:
                    if pos[0].k == "L" and pos[0].items is not None: it.extend(pos[0].items)
                    else: o.rest = self.elem(pos[0])
                    return const(None)
                if name in ("pop", "remove", "shift", "removeFirst", "removeLast", "poll"):
                    i = 0 if name in ("shift", "removeFirst", "poll") else -1
                    if pos and pos[0].k == "C" and isinstance(pos[0].c, int) and not (name == "remove" and self.cur.lang == "python"): i = pos[0].c
                    elif pos: return self.elem(o)
                    return it.pop(i) if it else V()
                if name in ("get", "elementAt", "at") and pos: return self.index(o, pos[0])
                if name in ("size", "length", "count"): return const(len(it)) if o.rest is None else V()
                if name == "isEmpty": return const(not it) if o.rest is None else V()
                if name == "clear": it.clear(); o.rest = None; return const(None)
                if name in ("copy", "iterator", "stream", "sort", "reverse", "values", "toArray", "slice", "concat", "asList", "flat"): return V("L", items=list(it), rest=o.rest, ty=o.ty)
                if name == "join":
                    if all(i.k == "C" for i in it) and o.rest is None: return const((pos[0].c if pos and pos[0].k == "C" else ",").join(str(i.c) for i in it))
                    return self.concat(it + ([o.rest] if o.rest else []))
                if name in ("map", "flatMap") and pos and pos[0].k == "F": return V("L", items=None, rest=self.call_fn(pos[0].c, [self.elem(o)], {}, node=node) or V())
                if name in ("filter", "find", "forEach", "some", "every", "reduce") and pos and pos[0].k == "F":
                    self.call_fn(pos[0].c, [self.elem(o)] * 2, {}, node=node); return self.elem(o) if name in ("find", "reduce") else V("L", items=None, rest=self.elem(o))
                if name in ("next", "peek", "getFirst", "getLast", "iterator"): return self.elem(o)
            except Exception: pass
            return mix([o])
        if o.k == "D":
            if o.ty == "configparser":
                if name == "set" and len(pos) > 2 and pos[0].k == pos[1].k == "C": o.items.setdefault(pos[0].c, V("D", items={})).items[str(pos[1].c).lower()] = pos[2]; return const(None)
                if name in ("get", "getint", "getfloat", "getboolean") and len(pos) > 1:
                    if pos[0].k == pos[1].k == "C" and pos[0].c in o.items: return o.items[pos[0].c].items.get(str(pos[1].c).lower(), kw.get("fallback") or V())
                    return self.config.get(str(pos[1].c).lower()) or kw.get("fallback") or V()
                if name in ("read", "add_section", "read_string", "read_dict"): return const(None)
            if name in ("getProperty",) and pos and pos[0].k == "C" and pos[0].c not in o.items and str(pos[0].c).lower() in self.config: return self.config[str(pos[0].c).lower()]
            if name in ("get", "getProperty", "getOrDefault", "pop", "remove") and pos:
                if pos[0].k == "C":
                    if pos[0].c in o.items: return o.items.pop(pos[0].c) if name in ("pop", "remove") else o.items[pos[0].c]
                    if o.rest is None: return pos[1] if len(pos) > 1 else const(None)
                r = self.index(o, V()); return join(r, pos[1]) if len(pos) > 1 else r
            if name in ("put", "set", "setdefault", "putIfAbsent", "setProperty") and len(pos) > 1: self.put(o, pos[0], pos[1]); return pos[1]
            if name in ("update", "putAll") and (pos or kw):
                if pos and pos[0].k == "D": o.items.update(pos[0].items); o.rest = pos[0].rest or o.rest
                elif pos: o.rest = mix(pos)
                o.items.update(kw); return const(None)
            if name in ("values",): return V("L", items=list(o.items.values()), rest=o.rest)
            if name in ("items", "entrySet"): return V("L", items=[V("L", items=[const(a), b]) for a, b in o.items.items()], rest=o.rest)
            if name in ("keys", "keySet"): return V("L", items=[const(a) for a in o.items], rest=None if o.rest is None else V())
            if name == "copy": return V("D", items=dict(o.items), rest=o.rest)
            if name in ("containsKey", "has") and pos and pos[0].k == "C" and o.rest is None: return const(pos[0].c in o.items)
            return mix([o])
        return None

    def external(self, dotted, recv, name, pos, kw, x, env):
        """A call that leaves the repository: apply the library model for this language."""
        lang, args = self.cur.lang, pos + list(kw.values())
        L = M.LIB[lang]
        for v in args:                                      # a callback handed to a library may be run by it
            if v.k == "F" and id(v.c.node) not in self.seen_fn and not self.entry_kind(v.c) and (isinstance(v.c.node, ast.Lambda) or getattr(v.c.node, "inline", False)): self.call_fn(v.c, [], {}, node=x)
        if L["special"]:
            r = L["special"](self, dotted, recv, name, pos, kw, x, env)
            if r is not None: return r
        for kind, rx, which, conf in L["sinks"]:
            if rx.search(dotted):
                pick = args if which is None else [pos[i] for i in (which if isinstance(which, tuple) else (which,)) if isinstance(i, int) and i < len(pos)] + [kw[i] for i in (which if isinstance(which, tuple) else ()) if isinstance(i, str) and i in kw]
                if which == "recv": pick = [recv] if recv is not None else []
                if kind in ("url", "redirect") and pick and all(M.fixed_host(v) for v in pick if v.src): pick = [self.cleaned(v, frozenset([kind])) for v in pick]
                if pick or which is None: self.sink(kind, pick, x, f"{dotted}()", conf)
        for rx, cls in L["sources"]:
            if rx.search(dotted): return self.source(cls, f"{dotted}()", getattr(x, "lineno", 1))
        if M.DECODE.search(dotted) or name == "decode" and "base64" in dotted.lower():
            r = mix(([recv] if recv is not None and recv.k != "N" else []) + args, ty="str"); r.clean = NONE; r.tags = r.tags - {"resolved", "checked"}; return r
        for rx, kinds in L["clean"]:
            if rx.search(dotted):
                r = mix(([recv] if recv is not None and not args else []) + args, ty="str"); r.clean = r.clean | kinds; return r
        if L["drop"].search(dotted): return V("X", ty=L["types"].get(name, dotted))
        # default: the result carries whatever went in, and an object that is written to keeps it
        vs = ([recv] if recv is not None and recv.k != "N" else []) + args
        r = mix(vs, ty=dotted + "()" if recv is None or recv.k == "N" else f"{recv.ty}.{name}()")
        r.ty = L["types"].get(name, r.ty)
        if L["resolve"].search(dotted): r.tags = r.tags | {"resolved"}
        elif name not in M.SAME: r.tags = r.tags - {"resolved"}
        r.via = (recv.via if recv is not None else NONE) | frozenset(r.src)
        if len(vs) == 1: r.pre = prefix(vs[0])
        if recv is not None and recv.k == "X" and M.WRITES.search(name) and merge_src(args)[0]:
            s, c = merge_src([recv] + args); recv.src, recv.clean = s, c
        return r


def settings(repo):
    """Values the project ships in .properties and .ini files. A name with two different values is left open."""
    seen = {}
    for d, ds, fs in os.walk(repo):
        ds[:] = [x for x in ds if x not in (".git", "node_modules", "target", "build", "venv", ".venv")]
        for f in fs:
            if f.endswith((".properties", ".ini", ".cfg")) and os.path.getsize(os.path.join(d, f)) < 200000:
                try: t = open(os.path.join(d, f), encoding="utf-8", errors="replace").read()
                except OSError: continue
                for k, v in re.findall(r"^[ \t]*([\w.-]+)[ \t]*[=:][ \t]*(.*?)[ \t]*$", t, re.M): seen.setdefault(k.lower(), set()).add(v)
    return {k: const(next(iter(v))) for k, v in seen.items() if len(v) == 1}


_LAST = {}


def scan(repo, seconds=240, sources=None):
    """(leads, cleared, notes) for every language with a front end."""
    if sources is not None and _LAST.get("src") is sources: return _LAST["res"]
    import sem_front
    mods, notes = [], []
    if sources is None:
        import engine as E
        sources, _ = E.load_sources(repo, False)
    from local import RuleTimeout, limit
    late = 0
    for s in sources:
        if s.lang in ("python", "java", "js", "c"):
            try:
                with limit((8 if late < 5 else 1) + len(s.raw) / 40000): t = sem_front.parse(s.raw, s.lang, s)
            except RuleTimeout: late += 1; notes.append(f"{s.rel}: not parsed (it took too long)"); continue
            except (SyntaxError, ValueError, RecursionError, IndexError, MemoryError) as e: notes.append(f"{s.rel}: not parsed ({type(e).__name__})"); continue
            name = re.sub(r"\.\w+$", "", s.rel).replace("\\", "/").replace("/", "."); pkg = name.endswith("__init__")
            mods.append(Mod(name[:-9] if pkg and "." in name else name, s.rel, s.lang, t, s.raw, pkg))
    sys.setrecursionlimit(max(sys.getrecursionlimit(), 6000))
    it = Interp(mods, seconds); it.config = settings(repo); it.run()
    res = (list(it.leads.values()), it.cleared, notes + it.notes)
    if sources is not None: _LAST.update(src=sources, res=res)
    return res


def main():
    a = [x for x in sys.argv[1:] if not x.startswith("--")]
    if not a: print(__doc__); return 2
    L, c, n = scan(a[0])
    L.sort(key=lambda x: -x["conf"])
    if "--json" in sys.argv: print(json.dumps(dict(leads=L, cleared=[dict(kind=k[0], file=k[1], line=k[2], why=w) for k, w in c.items()], notes=n), indent=1)); return 0
    for x in L:
        print(f"{x['conf']:3d} {x['kind']:12s} {x['file']}:{x['line']} {x['func']}()  {x['what']}")
        for f, l, t in x["trace"][:-1]: print(f"       {f}:{l}  {t}")
    print(f"{len(L)} leads, {len([k for k in c if k not in {(x['kind'], x['file'], x['line']) for x in L}])} operations examined and cleared, {len(n)} notes")
    for y in n[:10]: print("note:", y)
    return 0


if __name__ == "__main__":
    import sem as _one                                     # one copy of the classes: the front ends import this module by name
    sys.exit(_one.main())
