"""Value tracking for C and C++ across statements, branches, calls and files.

Walks each function in order and follows, for every local: buffer capacity, string length,
constant value, NULL, freed, unset, and whether it holds an unchecked outside value. A call to a
function in the same tree is walked again with the caller's facts (five levels deep).
It is a bug finder, not a proof: it keeps one state, and treats a branch as "may happen"."""
from __future__ import annotations

import re

from srcmodel import KEYWORDS, args_at, close_paren, norm

SIZE = {"char": 1, "wchar_t": 4, "short": 2, "int": 4, "long": 8, "int64_t": 8, "uint64_t": 8, "int32_t": 4, "uint32_t": 4, "int16_t": 2, "uint16_t": 2, "int8_t": 1,
        "uint8_t": 1, "size_t": 8, "float": 4, "double": 8, "unsigned": 4, "u_char": 1, "void": 1, "charvoid": None}
SRC_CALL = re.compile(r"\b(rand|RAND32|RAND64|random|atoi|atol|atoll|strtou?ll?|ntoh[sl]|be\d+toh|le\d+toh|getw)\s*\(")
FREE = {"free", "kfree", "vfree", "g_free", "xfree", "cfree", "OPENSSL_free"}
ALLOC = {"malloc", "calloc", "realloc", "alloca", "ALLOCA", "xmalloc", "kmalloc", "strdup", "fopen", "wcsdup", "reallocarray", "popen", "opendir", "getenv"}
COPY = {"memcpy": 2, "memmove": 2, "memset": 2, "strncpy": 2, "strncat": 2, "wcsncpy": 2, "wcsncat": 2, "wmemset": 2, "wmemcpy": 2, "snprintf": 1, "swprintf": 1, "fgets": 1, "read": -2, "recv": -2}
STR = {"strcpy": 0, "strcat": 1, "wcscpy": 0, "wcscat": 1, "stpcpy": 0}
WIDE = {"wcsncpy", "wcsncat", "wmemset", "wmemcpy", "swprintf"}
CMD = {"system", "popen", "wpopen", "execl", "execlp", "execle", "execv", "execvp", "execve", "posix_spawn", "wordexp"}
FMT = {"printf": 0, "fprintf": 1, "sprintf": 1, "snprintf": 2, "vprintf": 0, "vfprintf": 1, "vsnprintf": 2, "vsprintf": 1, "syslog": 1, "wprintf": 0, "fwprintf": 1, "swprintf": 2, "vwprintf": 0, "vfwprintf": 1}
TRUE = re.compile(r"^(?:1|true|TRUE|(\d+)==\1|(?:STATIC_CONST_|static|global|GLOBAL_CONST_)(?:TRUE|True|FIVE==5|Five==5|ReturnsTrue\(\)))$")
FALSE = re.compile(r"^(?:0|false|FALSE|(\d+)!=\1|(?:STATIC_CONST_|static|global|GLOBAL_CONST_)(?:FALSE|False|FIVE!=5|Five!=5|ReturnsFalse\(\)))$")
END = re.compile(r"\b(?:return|goto|break|continue|exit|_exit|abort|fatal|die|longjmp|throw)\b")
W = re.compile(r"[A-Za-z_]\w*")


PATH = r"\**[A-Za-z_]\w*(?:\[\d+\]|(?:\.|->)[A-Za-z_]\w*)*"
LIMITS = {"CHAR_MAX": 127, "SCHAR_MAX": 127, "UCHAR_MAX": 255, "SHRT_MAX": 32767, "USHRT_MAX": 65535, "INT_MAX": 2147483647, "UINT_MAX": 4294967295, "INT_MIN": -2147483648}
KEEP = ("cap", "slen", "null", "freed", "taint", "text", "maybe_null", "hi", "lo", "stack", "heap", "fam", "some", "val", "oid")


def key(x):
    """Canonical name of an lvalue: p->f, (*p).f and p.f share one key."""
    x = re.sub(r"^\((?:const|unsigned|signed|struct)*\w+\*+\)", "", norm(x))
    return re.sub(r"^\(\*(\w+)\)\.", r"\1.", x).replace("->", ".")


class V(dict):
    """Facts for one variable. Missing key means unknown."""
    __getattr__ = dict.get

    def copy(self): return V(self)


META = {
    "flow-overflow": ("CWE-787", "The write is larger than the buffer that the pointer refers to.", "Size the copy from the destination, or enlarge the buffer, and reject longer input."),
    "flow-overread": ("CWE-125", "The read goes past the end of the source buffer.", "Limit the length to the smaller of source and destination."),
    "flow-index": ("CWE-129", "An outside value is used as an index or length with no upper bound test.", "Test both ends of the range before use."),
    "flow-null": ("CWE-476", "The pointer is NULL on this path when it is dereferenced.", "Test the pointer, or assign a valid object on every path."),
    "flow-unchecked-result": ("CWE-690", "The call can return NULL and the result is used with no test.", "Test the result and return an error before first use."),
    "flow-use-after-free": ("CWE-416", "The memory was released earlier on this path.", "Set the pointer to NULL when it is released and use it only before that."),
    "flow-double-free": ("CWE-415", "The memory is released twice on this path.", "Give the memory one owner and set the pointer to NULL when it is released."),
    "flow-uninit": ("CWE-457", "The variable is read before any value is stored in it.", "Initialise it at its declaration."),
    "flow-arith": ("CWE-190", "Arithmetic on an unchecked outside value can wrap.", "Test the operand against the type's limit first."),
    "flow-truncate": ("CWE-197", "An unchecked outside value is cut to a narrower type.", "Range-check before the conversion."),
    "flow-format": ("CWE-134", "Outside text is used as the format string.", 'Pass a constant format such as "%s".'),
    "flow-command": ("CWE-78", "Outside text reaches a command interpreter.", "Use a fixed program with an argument array, and validate each argument."),
    "flow-bad-free": ("CWE-590", "Memory that did not come from the heap is passed to free.", "Release only heap memory."),
    "flow-mismatched-free": ("CWE-762", "The memory is released by a different family than the one that allocated it.", "Pair new with delete, new[] with delete[], malloc with free."),
}
NAMES = tuple(META)


class Tracker:
    def __init__(self, sources, consts=None, depth=5):
        self.fn, self.ambig = {}, set()
        for s in sources:
            if s.lang == "c":
                for f in s.funcs:
                    if f.name in self.fn: self.ambig.add(f.name)
                    self.fn[f.name] = (s, f)
        self.noret = {"exit", "_exit", "abort", "fatal", "die", "err", "errx", "longjmp", "__builtin_unreachable"}
        for s in sources:
            if s.lang == "c": self.noret |= set(re.findall(r"(?i)\b\w*noreturn\w*(?:\s*\)\))?\s+(?:static\s+|extern\s+)*\w[\w\s*]*?\b(\w+)\s*\(", s.code)) | set(re.findall(r"\b(\w+)\s*\([^;{}]*\)\s*__attribute__\s*\(\(\s*_*noreturn", s.code))
        for _ in range(3):
            for n, (s, f) in self.fn.items():
                b = s.flow[f.start + 1:f.end].rstrip()
                m = re.search(r"(?:^|[;{}])\s*(\w+)\s*\([^;{}]*\)\s*;$", b)
                if m and m.group(1) in self.noret and not re.search(r"\breturn\b", b): self.noret.add(n)
        self.consts, self.depth, self.out, self.seen, self.cache = consts or {}, depth, {}, set(), {}
        self.steps = 0
        self.glob, self.strs, self.mentions = {}, {}, {}

    # ---------------------------------------------------------------- parsing helpers
    def body(self, s, f):
        k = (s.rel, f.start)
        if k not in self.cache:
            self.cache[k] = self.parse(s, f.start + 1, f.end)
        return self.cache[k]

    def parse(self, s, a, b):
        """Nested statement list: ('s', off, end) | ('if', cond span, then, else) | ('loop', cond span, body) | ('b', list)."""
        t, i, out = s.flow, a, []

        def skip(i):
            while i < b and (t[i].isspace()): i += 1
            return i

        def one(i):
            i = skip(i)
            if i >= b: return None, b
            if t[i] == "{":
                e = close_paren(t, i)
                e = b if e < 0 or e > b else e
                return ("b", self.parse(s, i + 1, e)), e + 1
            m = W.match(t, i)
            w = m.group(0) if m else ""
            if w in ("if", "while", "for", "switch"):
                p = t.find("(", i, b)
                e = close_paren(t, p) if p > 0 else -1
                if e < 0 or e > b: return ("s", i, b), b
                x, j = one(e + 1)
                if w == "if":
                    k = skip(j)
                    if t.startswith("else", k) and not t[k + 4:k + 5].isalnum():
                        y, j = one(k + 4)
                        return ("if", (p + 1, e), x, y), j
                    return ("if", (p + 1, e), x, None), j
                return (w, (p + 1, e), x), j
            if w == "do":
                x, j = one(i + 2)
                e = t.find(";", j, b)
                return ("do", None, x), (e + 1 if e > 0 else j)
            if w == "else": return one(i + 4)
            if w in ("case", "default"):
                e = t.find(":", i, b)
                return ("label", i, e), (e + 1 if e > 0 else b)
            m2 = re.compile(r"[A-Za-z_]\w*\s*:(?!:)").match(t, i, b)
            if m2: return ("label", i, m2.end()), m2.end()
            j, d = i, 0
            while j < b:
                c = t[j]
                if c in "([{": d += 1
                elif c in ")]}": d -= 1
                elif c == ";" and d <= 0: break
                j += 1
            return ("s", i, j), j + 1
        while i < b:
            x, j = one(i)
            if x is None: break
            out.append(x)
            i = max(j, i + 1)
        return out

    def num(self, x, st=None):
        x = norm(x)
        x = re.sub(r"^\((?:size_t|int|unsigned|unsignedint|ssize_t|long)\)", "", x)

        def sz(m):
            q = m.group(1).replace("*", "")
            if m.group(1).endswith("*"): return "8" if not m.group(1).startswith("*") else str((st or {}).get(q, V()).elem or "?")
            v = (st or {}).get(q)
            if v is not None: return str(v.cap if v.array and v.cap else 8 if v.ptr else v.elem or "?")
            return str(SIZE.get(q.removeprefix("unsigned").removeprefix("const") or "unsigned") or self.consts.get("sizeof " + q.removeprefix("struct")) or "?")
        x = re.sub(r"sizeof\(?((?:unsigned|struct|const)?\*?\w+\*?)\)?", sz, x)

        def ident(m):
            v = (st or {}).get(m.group(0))
            if v is not None and v.val is not None: return str(v.val)
            c = self.consts.get(m.group(0))
            return "(" + str(c) + ")" if c is not None else "?"

        def slen(m):
            v = (st or {}).get(m.group(1)); return str(v.slen) if v is not None and v.slen is not None else "?"
        x = re.sub(r"(?:str|wcs)len\((\w+)\)", slen, x)
        for _ in range(3): x = W.sub(ident, x)
        x = re.sub(r"(?<=\d)[uUlL]+", "", x)
        if "?" in x or not re.fullmatch(r"[\d+\-*/() ]{1,200}", x): return None
        if re.search(r"\*\*|//|\d{12}", x): return None
        try:
            v = eval(x, {"__builtins__": {}})          # digits, + - * / and brackets only, checked above
            return int(v)
        except (SyntaxError, ZeroDivisionError, TypeError, ValueError):
            return None

    def look(self, st, n):
        """Variable, path, *pointer to a known variable, or a global written elsewhere."""
        n = key(n)
        if n in st: return st[n]
        if n.startswith("*"):
            p = st.get(n[1:])
            if p is not None and p.pto and p.pto in st: return st[p.pto]
        g = self.glob.get(n)
        if g is not None and "?" not in g:
            v = g.copy(); v["some"] = True; return v
        return None

    def store(self, st, n, v):
        n = key(n)
        if n.startswith("*"):
            p = st.get(n[1:])
            if p is not None and p.pto: st[p.pto] = v; return
        root = re.match(r"\**(\w+)", n).group(1)
        if root not in st and re.fullmatch(r"\w+(?:[.\[].*)?", n):
            self.glob[n] = v.copy() if n not in self.glob or self.glob[n] == v else V({"?": 1}) if False else v.copy()
        st[n] = v

    # ---------------------------------------------------------------- reporting
    def hit(self, rule, s, off, detail, conf, maybe=False, via=()):
        k = (rule, s.rel, s.line(off))
        c = max(20, conf - (22 if maybe else 0))
        if via: detail += " (via " + " > ".join(via) + ")"
        if k not in self.out or self.out[k][2] < c:
            self.out[k] = (s, off, c, detail)

    # ---------------------------------------------------------------- walking
    def run(self, s, f, facts=None, via=(), depth=None):
        depth = self.depth if depth is None else depth
        key = (s.rel, f.start, tuple(sorted((k, tuple(sorted((a, b) for a, b in v.items() if a != "decl"))) for k, v in (facts or {}).items())))
        if key in self.seen or self.steps > 4_000_000: return None
        self.seen.add(key)
        st = {}
        for i, p in enumerate(self.params(f)):
            st[p[0]] = V(ptr=p[1], elem=p[2], narrow=p[3])
            if facts and p[0] in facts: st[p[0]].update(facts[p[0]])
        for x, v in (facts or {}).items():
            if x not in st: st[x] = v.copy()
        ret = [None]
        self.walk(s, self.body(s, f), st, False, via + ((f.name,) if via else ()), depth, ret)
        return st, ret[0]

    @staticmethod
    def params(f):
        i = f.sig.find("(", f.sig.find(f.name))
        sp, _ = args_at(f.sig, i) if i >= 0 else ([], -1)
        out = []
        for a, b in sp:
            t = f.sig[a:b].strip()
            m = re.search(r"([\w\s:]*?)([*&\s]*)(\w+)\s*(\[[^\]]*\])?$", t)
            if m and m.group(1).strip():
                ty = norm(m.group(1)).removeprefix("const").removeprefix("unsigned").removeprefix("signed") or "unsigned"
                out.append((m.group(3), "*" in m.group(2) or bool(m.group(4)), SIZE.get(ty, None), ty in ("char", "short", "int8_t", "uint8_t", "int16_t", "uint16_t") and "*" not in m.group(2)))
            else:
                out.append(("?" + str(a), False, None, False))
        return out

    def walk(self, s, items, st, maybe, via, depth, ret):
        """Returns True when control never reaches the end of the list."""
        i, last = -1, len(items)
        while i + 1 < last:
            i += 1; it = items[i]
            self.steps += 1
            k = it[0]
            if k == "b":
                shadow = {}
                for x in it[1]:
                    if x[0] == "s":
                        m = self.DECL.match(s.flow[x[1]:x[2]])
                        if m and m.group(3) in st and m.group(1).split()[0] not in KEYWORDS | {"return", "delete", "goto", "throw"}: shadow[m.group(3)] = None
                for x in shadow:
                    st["^" + x] = st[x]
                    for w in st.values():
                        if w.pto == x: w["pto"] = "^" + x
                dead = self.walk(s, it[1], st, maybe, via, depth, ret)
                for x in shadow:
                    if "^" + x in st: st[x] = st.pop("^" + x)
                    for w in st.values():
                        if w.pto == "^" + x: w["pto"] = x
                if dead: return dead
            elif k == "s":
                t = s.flow[it[1]:it[2]]
                g = re.match(r"\s*goto\s+(\w+)", t)
                if g:
                    j = next((j for j in range(i + 1, last) if items[j][0] == "label" and norm(s.flow[items[j][1]:items[j][2]]).rstrip(":") == g.group(1)), None)
                    if j is not None and not maybe: i = j; continue
                self.stmt(s, it[1], t, st, maybe, via, depth, ret)
                if re.match(r"\s*(?:break|continue)\b", t): return "brk"
                m = re.match(r"\s*(\w+)\s*\(", t)
                if re.match(r"\s*(?:return|goto|throw)\b", t) or m and m.group(1) in self.noret: return True
            elif k == "label":
                for v in st.values():
                    if s.flow[it[1]:it[1] + 4] not in ("case", "defa"):
                        v.pop("null", None); v.pop("freed", None); v.pop("unset", None)
            elif k == "if":
                a, b = it[1]; c = s.flow[a:b]; n = norm(c)
                if TRUE.match(n): 
                    z = self.walk(s, [it[2]], st, maybe, via, depth, ret)
                    if z: return z
                    continue
                if FALSE.match(n):
                    if it[3] and self.walk(s, [it[3]], st, maybe, via, depth, ret): return True
                    continue
                self.expr(s, a, c, st, maybe, via, depth, cond=True)
                x, y = {k2: v.copy() for k2, v in st.items()}, {k2: v.copy() for k2, v in st.items()}
                self.assume(c, x, True); self.assume(c, y, False)
                ex = self.walk(s, [it[2]], x, True, via, depth, ret)
                ey = self.walk(s, [it[3]], y, True, via, depth, ret) if it[3] else False
                if ex and ey: return "brk" if "brk" in (ex, ey) else True
                new = y if ex else x if ey else self.join(x, y)
                st.clear(); st.update(new)
            else:
                body = [it[2]] if it[2] else []
                if it[1]:
                    a, b = it[1]; c = s.flow[a:b]
                    if k == "for":
                        self.loop(s, a, c, it[2], st, maybe, via)
                        p = c.split(";")
                        self.stmt(s, a, p[0], st, maybe, via, depth, ret)
                        iv = re.match(r"\s*(?:int\s+|size_t\s+)?(\w+)\s*=", p[0])
                        if iv and iv.group(1) in st: st[iv.group(1)] = V(elem=4, loop=True)
                        if len(p) == 3: self.assume(p[1], st, True, loop=True)
                    elif k == "switch":
                        self.expr(s, a, c, st, maybe, via, depth, cond=True)
                        self.switch(s, norm(c), it[2], st, maybe, via, depth, ret); continue
                    else:
                        self.expr(s, a, c, st, maybe, via, depth, cond=True); self.assume(c, st, True)
                always = k == "do" or it[1] and (TRUE.match(norm(s.flow[it[1][0]:it[1][1]])) or k == "for" and re.search(r"=0;\w+<1;", norm(s.flow[it[1][0]:it[1][1]])))
                x = {k2: v.copy() for k2, v in st.items()}
                if body and not always:
                    q = body[0]
                    lo, hi = (self.span(q))
                    for z in re.finditer(r"(?<![\w.>])(\w+)\s*(?:[-+*/|&%]?=(?!=)|\+\+|--)|(?:\+\+|--|&)\s*(\w+)", s.flow[lo:hi]):
                        w = x.get(z.group(1) or z.group(2))
                        if w is not None:
                            for y in ("val", "slen", "null", "unset", "maybe_null"): w.pop(y, None)
                self.walk(s, body, x, maybe or not always, via, depth, ret)
                new = x if always else self.join(x, st)
                st.clear(); st.update(new)
        return False

    def span(self, it):
        if it is None: return 0, 0
        if it[0] == "b": 
            r = [self.span(x) for x in it[1]]
        elif it[0] in ("s", "label"): return it[1], it[2]
        elif it[0] == "if": r = [it[1], self.span(it[2]), self.span(it[3])]
        else: r = [it[1] or (0, 0), self.span(it[2])]
        r = [x for x in r if x[1]]
        return (min(x[0] for x in r), max(x[1] for x in r)) if r else (0, 0)

    def switch(self, s, c, body, st, maybe, via, depth, ret):
        """A constant selector runs its own case only."""
        items = body[1] if body and body[0] == "b" else [body] if body else []
        arms, cur = [], None
        for it in items:
            if it[0] == "label":
                lab = norm(s.flow[it[1]:it[2]])
                if cur is None or cur[1]: cur = [[], []]; arms.append(cur)
                cur[0].append(lab.removeprefix("case") if lab.startswith("case") else "default")
            elif cur is not None: cur[1].append(it)
        v = re.sub(r"\D", "", c) if re.fullmatch(r"\(?\d+\)?", c) else None
        pick = [a for a in arms if v in a[0]] or [a for a in arms if "default" in a[0]] if v else arms
        res = []
        for a in pick:
            x = {k: w.copy() for k, w in st.items()}
            if self.walk(s, a[1], x, maybe or not v, via, depth, ret) is not True: res.append(x)
        if res:
            new = res[0]
            for r in res[1:]: new = self.join(new, r)
            if not v: new = self.join(new, st)
            st.clear(); st.update(new)

    @staticmethod
    def join(x, y):
        out = {}
        for k in set(x) | set(y):
            a, b = x.get(k), y.get(k)
            if a is None or b is None:
                out[k] = (a if a is not None else b).copy(); continue
            v = V()
            for q in set(a) | set(b):
                if a.get(q) is None and b.get(q) is None: continue
                if q == "null" and "tested" in (a.get(q), b.get(q)): continue
                if a.get(q) == b.get(q): v[q] = a[q]
                elif q in ("freed", "null", "taint", "text", "maybe_null"):
                    z = a.get(q) or b.get(q)
                    if z: v[q] = z; v["some"] = True
                elif q == "cap" and a.get(q) and b.get(q): v[q] = min(a[q], b[q]); v["some"] = True
            if a.get("unset") != b.get("unset"): v.pop("unset", None)
            out[k] = v
        return out

    def assume(self, c, st, truth, loop=False):
        n = norm(c)
        parts = re.split(r"&&", n) if truth else re.split(r"\|\|", n)
        whole = "||" in n if truth else "&&" in n
        for p in parts:
            p = p.strip("()") if p.count("(") != p.count(")") else re.sub(r"^\((.*)\)$", r"\1", p)
            m = re.fullmatch(r"(!?)(\w+)", p)
            e = re.fullmatch(r"(\w+)(==|!=)\(?(?:NULL|nullptr|0)\)?|(?:NULL|nullptr|0)(==|!=)(\w+)", p)
            if (m and m.group(2) in st) or (e and (e.group(1) or e.group(4)) in st):
                name = m.group(2) if m else e.group(1) or e.group(4)
                nonnull = (not m.group(1)) if m else (e.group(2) or e.group(3)) == "!="
                if whole: 
                    st[name].pop("maybe_null", None); st[name].pop("null", None); continue
                if nonnull == truth: st[name].pop("null", None); st[name].pop("maybe_null", None)
                elif st[name].ptr: st[name]["null"] = "tested"; st[name].pop("maybe_null", None)
            for r in re.finditer(r"(?<![\w.>])(\w+)(<=|>=|<|>)(?!<|>)", p):
                self.bound(st, r.group(1), r.group(2), truth, loop)
            for r in re.finditer(r"(<=|>=|<|>)(?:\(\w+\))?(\w+)(?![\w(\[.]|->)", p):
                if not r.group(2).isdigit(): self.bound(st, r.group(2), {"<": ">", ">": "<", "<=": ">=", ">=": "<="}[r.group(1)], truth, loop)
            for r in re.finditer(r"\babs\((\w+)\)|labs\((\w+)\)", p):
                v = st.get(r.group(1) or r.group(2))
                if v is not None: v["hi"] = v["lo"] = True

    @staticmethod
    def bound(st, name, op, truth, loop):
        v = st.get(name)
        if v is None or loop and v.loop: return
        up = op in ("<", "<=")
        if up == truth: v["hi"] = True
        else: v["lo"] = True

    def loop(self, s, off, c, body, st, maybe, via):
        """for (i = 0; i < N; i++) p[i] = ... with N known and larger than the buffer."""
        m = re.search(r"(\w+)\s*=\s*0\s*;\s*\1\s*(<=?)\s*([^;&|]+);", c)
        if not m or not body: return
        n = self.num(m.group(3), st)
        a = s.flow
        lo = close_paren(a, a.rfind("(", 0, off + 1)) + 1
        hi = close_paren(a, a.find("{", lo)) if a[lo:].lstrip().startswith("{") else a.find(";", lo)
        seg = a[lo:hi]
        for k in re.finditer(r"(?<![\w.>])(\w+)\s*\[\s*" + m.group(1) + r"\s*\]\s*(=(?!=))?", seg):
            v = st.get(k.group(1))
            if n is None or v is None or not v.cap or not v.elem: continue
            cnt = n + (m.group(2) == "<=")
            if cnt * v.elem > v.cap:
                self.hit("flow-overflow" if k.group(2) else "flow-overread", s, lo + k.start(), f"loop reaches {cnt} elements of `{k.group(1)}`, which holds {v.cap // v.elem}", 80, maybe or v.some, via)

    # ---------------------------------------------------------------- statements and expressions
    DECL = re.compile(r"\s*(?:static\s+|const\s+|volatile\s+|register\s+|extern\s+)*((?:unsigned\s+|signed\s+|struct\s+|long\s+)*[A-Za-z_][\w:<>]*)(?:\s+const)?(\s*[*&]+\s*(?:const\s+|restrict\s+|volatile\s+)?|\s+)(\w+)\s*((?:\[[^\]]*\])*)\s*(=|,|$)")

    def stmt(self, s, off, t, st, maybe, via, depth, ret):
        m = re.match(r"[\w\s*]+\(\s*\*\s*(\w+)\s*\)\s*\([^)]*\)\s*=\s*&?(\w+)\s*$", t)
        if m and m.group(2) in self.fn: st[m.group(1)] = V(fnp=m.group(2)); return
        m = self.DECL.match(t)
        if m and m.group(1).split()[0] not in KEYWORDS | {"return", "delete", "goto", "throw", "else", "new", "case", "typedef", "using"}:
            static = re.match(r"\s*(?:static|extern)\b", t)
            d, cut, more = 0, len(t), []
            for i in range(m.end(3), len(t)):
                if t[i] in "([{": d += 1
                elif t[i] in ")]}": d -= 1
                elif t[i] == "," and d == 0:
                    if cut == len(t): cut = i
                    more.append(i + 1)
            whole, t = t, t[:cut]
            if more: m = self.DECL.match(t) or m
            ty = norm(m.group(1)); base = re.sub(r"^(?:unsigned|signed|struct|const)", "", ty) or "unsigned"
            el = SIZE.get(base) or self.consts.get("sizeof " + base)
            v = V(elem=el, ptr="*" in m.group(2), narrow=base in ("char", "short", "int8_t", "uint8_t", "int16_t", "uint16_t") and "*" not in m.group(2) and not m.group(4), decl=off)
            if m.group(4):
                n = self.num(re.findall(r"\[([^\]]*)\]", m.group(4))[0] or "", st)
                v.update(ptr=True, array=True, stack=not static)
                if n and v.elem and m.group(4).count("[") == 1: v["cap"] = n * (8 if "*" in m.group(2) else v.elem)
                w = re.match(r"\s*=\s*(\w+)\s*$", t[m.end(4):])
                if w and w.group(1) in self.strs:
                    v["slen"] = self.strs[w.group(1)]
                    if not v.cap and v.elem: v["cap"] = (v["slen"] + 1) * v.elem
                q = re.match(r'\s*=\s*L?"', s.nc[off + m.end(4):off + m.end(4) + 12]) if "=" in t else None
                if q:
                    lit = re.match(r'\s*=\s*L?"((?:\\.|[^"\\])*)"', s.nc[off + m.end(4):off + len(t)])
                    if lit:
                        v["slen"] = len(re.sub(r"\\.", "x", lit.group(1)))
                        if not v.cap and v.elem: v["cap"] = (v["slen"] + 1) * v.elem
                elif "=" in t and not w: v["slen"] = 0
            elif not static and not t[m.end():].strip() and m.group(5) != "=" and (v.ptr or el): v["unset"] = True
            st[m.group(3)] = v
            if m.group(5) == "=": self.assign(s, off + m.end(5), m.group(3), t[m.end(5):], st, maybe, via, depth, decl=True)
            for j, i in enumerate(more):
                e = more[j + 1] - 1 if j + 1 < len(more) else len(whole)
                q = re.match(r"\s*(\**)\s*(?:const\s+)?(\w+)\s*(\[[^\]]*\])?\s*(=)?", whole[i:e])
                if not q: continue
                w = V(elem=el, ptr=bool(q.group(1)) or bool(q.group(3)), decl=off)
                if q.group(3):
                    w.update(array=True, stack=not static); z = self.num(q.group(3)[1:-1], st)
                    if z and el: w["cap"] = z * (8 if q.group(1) else el)
                elif not q.group(4) and not static and (w.ptr or el): w["unset"] = True
                st[q.group(2)] = w
                if q.group(4) and not q.group(3): self.assign(s, off + i + q.end(), q.group(2), whole[i + q.end():e], st, maybe, via, depth, decl=True)
            return
        m = re.match(r"\s*delete\s*(\[\s*\])?\s*(\w+)", t)
        if m: self.release(s, off, m.group(2), st, maybe, via, "new[]" if m.group(1) else "new"); return
        m = re.match(r"\s*(" + PATH + r")\s*=(?!=)", t)
        if m and not re.fullmatch(r"\w+", m.group(1)):
            self.expr(s, off, t[:m.end(1)], st, maybe, via, depth)
        if m: self.assign(s, off + m.end(), m.group(1), t[m.end():], st, maybe, via, depth); return
        m = re.match(r"\s*return\b(.*)", t, re.S)
        if m:
            self.expr(s, off + m.start(1), m.group(1), st, maybe, via, depth)
            q = norm(m.group(1)).strip("()")
            v = self.look(st, q) if re.fullmatch(PATH, q) else None
            if v is not None and v.freed: self.hit("flow-use-after-free", s, off, f"`{q}` returned after release at line {v.freed}", 80, maybe or v.some, via)
            if v is not None: ret[0] = v.copy() if ret[0] is None else self.join({"r": ret[0]}, {"r": v})["r"]
            elif q in ("NULL", "nullptr") and ret[0] is None: ret[0] = V(maybe_null="return")
            return
        self.expr(s, off, t, st, maybe, via, depth)

    def release(self, s, off, name, st, maybe, via, fam):
        v = st.get(name)
        if v is None: return
        if v.freed: self.hit("flow-double-free", s, off, f"`{name}` was already released at line {v.freed}", 82, maybe or v.some, via)
        elif v.fam and v.fam != fam: self.hit("flow-mismatched-free", s, off, f"`{name}` came from {v.fam}, released as {fam}", 72, maybe or v.some, via)
        elif v.stack and v.cap and not v.heap: self.hit("flow-bad-free", s, off, f"`{name}` refers to stack memory", 80, maybe or v.some, via)
        v["freed"] = s.line(off); v.pop("null", None)
        for w in st.values():
            if w is not v and v.oid and w.oid == v.oid: w["freed"] = s.line(off)

    def assign(self, s, off, name, r, st, maybe, via, depth, decl=False):
        self.expr(s, off, r, st, maybe, via, depth)
        name = key(name)
        old = (self.look(st, name) if name.startswith("*") else st.get(name)) or V()
        v = V({k: old[k] for k in ("elem", "ptr", "narrow", "decl") if k in old})
        n = re.sub(r"^(?:\((?:const|unsigned|signed|struct)*\w+\**\))+", "", norm(r))
        if old.array and not decl:
            return
        if old.array:
            old.pop("unset", None); return
        m = re.match(r"(?:::)?(\w+)\(", n)
        c = m.group(1) if m else None
        if n in ("NULL", "nullptr") or n == "0" and v.ptr: v["null"] = s.line(off)
        elif c in ALLOC and c not in self.fn:
            sp, _ = args_at(r, r.find("(", r.find(c)))
            q = [r[a:b] for a, b in sp]
            z = self.num(q[-1] if c != "calloc" else "(" + ")*(".join(q) + ")", st) if q else None
            if c in ("strdup", "wcsdup", "fopen", "popen", "opendir", "getenv", "kmalloc"): z = None
            if z and 0 < z < 1 << 31: v["cap"] = z
            v["ptr"] = True
            if c in ("alloca", "ALLOCA"): v["stack"] = True
            else:
                v["maybe_null"] = s.line(off); v["heap"] = True; v["oid"] = off
                if c in ("malloc", "calloc", "realloc", "strdup", "wcsdup"): v["fam"] = "malloc"
            if c == "getenv": v["text"] = "getenv"; v.pop("fam", None); v.pop("heap", None)
        elif re.match(r"new\b|new\(", r.strip()) or n.startswith("new"):
            k = re.match(r"\s*new\s+(?:\(nothrow\)\s*)?([\w:\s]+?)\s*(\[(.*)\])?\s*(?:\(|$)", r, re.S)
            v.update(ptr=True, heap=True, oid=off, fam="new[]" if k and k.group(2) else "new")
            if k and k.group(2):
                z = self.num(k.group(3), st); e = SIZE.get(norm(k.group(1)))
                if z and e: v["cap"] = z * e
        elif re.fullmatch(PATH, n) and self.look(st, n) is not None:
            z = self.look(st, n)
            v.update({k: x for k, x in z.items() if k not in ("array", "narrow", "elem", "ptr", "decl")})
            if z.array: v["ptr"] = True
            if "*" + n in st: v["pto"] = "*" + n          # a cast copy of a pointer parameter
            if v.narrow and z.taint and not (z.hi and z.lo): self.hit("flow-truncate", s, off, f"`{n}` from {z.taint} stored in narrow `{name}`", 46, maybe or z.some, via)
        elif n in self.strs: v["slen"] = self.strs[n]
        elif n.startswith("&"):
            v["ptr"] = True
            if re.fullmatch(r"&\w+", n) and n[1:] in st: v["pto"] = n[1:]
        elif SRC_CALL.search(r): v["taint"] = SRC_CALL.search(r).group(1) + "()"
        elif c in self.fn and c not in self.ambig and depth > 0:
            res = self.ret_cache.pop((s.rel, off, c), None)
            if res: v.update({k: x for k, x in res.items() if k not in ("array", "elem", "ptr", "decl", "narrow")})
        else:
            z = self.num(n, st)
            if z is not None: v["val"] = z
            k = [x for x in W.findall(n) if x in st and st[x].taint and not st[x].hi]
            if k: v["taint"] = st[k[0]].taint; v["lo"] = st[k[0]].lo or None
            p = re.fullmatch(r"(\w+)\+(\w+)", n)
            if p and p.group(1) in st and st[p.group(1)].cap and self.num(p.group(2), st) is not None:
                q = st[p.group(1)]; v.update({x: y for x, y in q.items() if x not in ("array", "slen")}); v["cap"] = q.cap - self.num(p.group(2), st) * (q.elem or 1); v["shifted"] = True
        if v.narrow:
            z = self.num(re.sub(r"^\((?:char|short|unsignedchar|unsignedshort|u?int(?:8|16)_t)\)", "", norm(r)), st)
            if z is not None and v.elem and not -(1 << 8 * v.elem - 1) <= z < 1 << 8 * v.elem: self.hit("flow-truncate", s, off, f"constant {z} does not fit `{name}`", 70, maybe, via)
            k = re.match(r"\s*\(\s*(?:unsigned\s+)?(?:char|short|u?int(?:8|16)_t)\s*\)\s*(\w+)\s*$", r)
            q = k and st.get(k.group(1))
            if q is not None and q and q.taint and not (q.hi): self.hit("flow-truncate", s, off, f"`{k.group(1)}` from {q.taint} cut to a narrower type", 52, maybe or q.some, via)
        v.pop("unset", None)
        self.store(st, name, v)

    def call(self, s, off, c, r, st, maybe, via, depth, text=None):
        g, f = self.fn[c]
        i = r.find("(", re.search(r"\b" + (text or c) + r"\s*\(", r).start())
        sp, _ = args_at(r, i)
        ps = self.params(f)
        facts, back = {}, []
        for k, (a, b) in enumerate(sp[:len(ps)]):
            n, p = key(r[a:b]), ps[k][0]
            if n in ("NULL", "nullptr"): facts[p] = V(null="argument"); continue
            byref = n.startswith("&"); n = n.lstrip("&")
            if not re.fullmatch(PATH, n): 
                z = self.num(n, st)
                if z is not None and re.search(r"\d", n): facts[p] = V(val=z)
                continue
            v = self.look(st, n)
            if v is not None:
                q = "*" + p if byref else p
                z = V({x: y for x, y in v.items() if x in KEEP})
                if z: facts[q] = z
                back.append((q, n))
                if v.pto and v.pto in st and not byref:
                    facts["*" + p] = V({x: y for x, y in st[v.pto].items() if x in KEEP}); back.append(("*" + p, v.pto))
            for x in list(st):
                if x.startswith((n + ".", n + "[")):
                    z = V({w: y for w, y in st[x].items() if w in KEEP})
                    if z: facts[p + x[len(n):]] = z
        if maybe:
            for z in facts.values(): z["some"] = True
        body = self.mentions.setdefault((g.rel, f.start), set(W.findall(g.flow[f.start:f.end])))
        for x, z in self.glob.items():
            if re.match(r"\w+", x).group(0) in body and not any(p[0] == re.match(r"\w+", x).group(0) for p in ps): facts.setdefault(x, z.copy())
        inter = any(set(z) - {"stack", "heap", "fam", "some", "oid", "hi", "lo"} for z in facts.values())
        r2 = self.run(g, f, facts if inter else None, via or (("caller line " + str(s.line(off))),), depth - 1) if inter or f.name not in self.done else None
        res = None
        if r2:
            fin, res = r2
            refs = {p[0] for p in ps if re.search(r"&\s*" + re.escape(p[0]) + r"\b", f.sig)}
            for q, n in back:
                w, v = fin.get(q), self.look(st, n)
                if w is None or v is None: continue
                if q.startswith("*") or q in refs:
                    had = v.null
                    for x in KEEP: v.pop(x, None)
                    v.update({x: y for x, y in w.items() if x in KEEP}); v.pop("unset", None)
                    if had and v.null == had: v.pop("null")     # unknown whether the callee set it
                elif w.freed and not v.freed and w.oid == v.oid:
                    v["freed"] = s.line(off); v["some"] = v.some or w.some or None
                    if w.some: v["maybe_by_callee"] = True
                    if n in st: st[n] = v
        else:
            for q, n in back:
                if q.startswith("*") and n in st:
                    for x in ("null", "maybe_null", "unset", "freed", "val", "slen", "text", "taint", "cap"): st[n].pop(x, None)
        return res

    done = set()
    ret_cache = {}

    def expr(self, s, off, t, st, maybe, via, depth, cond=False):
        """Check every use inside one expression or statement."""
        for m in re.finditer(r"\(\s*(\w+)\s*=(?!=)|(?<![\w.>])(\w+)\s*(?:[-+*/|&%]=|\+\+|--)|(?:\+\+|--)\s*(\w+)", t):
            v = st.get(m.group(1) or m.group(2) or m.group(3))
            if v is not None:
                for x in ("val", "slen") + (("null", "unset", "maybe_null", "freed") if m.group(1) else ()): v.pop(x, None)
        m = re.match(r"\s*(?:[A-Z][A-Z_]*|assert)\s*\((.*)\)\s*$", t, re.S)
        if m and re.search(r"==|!=|<|>|&&|\|\||^\s*!?\w+\s*$", m.group(1)): self.assume(m.group(1), st, True)
        # calls
        for m in re.finditer(r"(?<![\w.>])(\w+)\s*\(", t):
            c = m.group(1)
            if c in KEYWORDS: continue
            o = off + m.start()
            sp, e = args_at(t, m.end() - 1)
            if e < 0: continue
            q = [t[a:b] for a, b in sp]
            names = [key(x) for x in q]
            if re.fullmatch(r"[A-Z][A-Z0-9_]*|\w*(?:foreach|for_each)\w*", c) and not re.match(r"REQUIRE|INSIST|ASSERT|ENSURE|CHECK|BUG", c):
                for x in W.findall(" ".join(q)):          # a macro may assign any name it is given
                    if x in st:
                        for y in ("null", "unset", "maybe_null", "val", "freed"): st[x].pop(y, None)
            base = [re.match(r"&?(\w+)", x).group(1) if re.match(r"&?\w+[+\[]", x) else x for x in names]
            for x in names:                       # make globals and aliases visible under the name used here
                if x not in st and re.fullmatch(PATH, x):
                    z = self.look(st, x)
                    if z is not None: st[x] = z
            if c in FREE and names and names[0] in st: self.release(s, o, names[0], st, maybe, via, "malloc"); continue
            if c == "fscanf" or c == "scanf" or c == "sscanf":
                for x in names[1:]:
                    if x.startswith("&") and x[1:] in st: k = st[x[1:]]; k.pop("unset", None); k.pop("val", None); k.pop("hi", None); k.pop("lo", None); k["taint"] = c + "()"
                    elif x in st and st[x].ptr: st[x]["text"] = c + "()"
            if c in COPY and len(q) > 1:
                k = {-2: 2}.get(COPY[c], COPY[c])
                di = {"read": 1, "recv": 1}.get(c, 0)
                if k < len(q) and di < len(names):
                    d = names[di]; dv = st.get(d); z = self.num(q[k], st)
                    if c in ("fgets", "read", "recv") and st.get(base[di]) is not None: st[base[di]]["text"] = c + "()"; st[base[di]].pop("slen", None)
                    if z is not None and c in WIDE: z *= 4
                    if c == "strncat" and z is not None and dv is not None: z += (dv.slen or 0) + 1
                    if dv is not None and dv.cap is not None and z is not None and z > dv.cap:
                        self.hit("flow-overflow", s, o, f"{c} writes up to {z} bytes into `{d}`, which holds {dv.cap}", 86, maybe or dv.some, via)
                    lv = st.get(names[k])
                    if lv is not None and lv.taint and not lv.hi and dv is not None: self.hit("flow-index", s, o, f"length `{names[k]}` from {lv.taint} reaches {c} unchecked", 68, maybe or lv.some, via)
                    if c in ("memcpy", "memmove", "wmemcpy") and len(names) > 1 and z is not None:
                        sv = st.get(names[1])
                        if sv is not None and sv.cap is not None and z > sv.cap: self.hit("flow-overread", s, o, f"{c} reads {z} bytes from `{names[1]}`, which holds {sv.cap}", 78, maybe or sv.some, via)
                    if dv is not None:
                        n1 = self.num(q[k], st)
                        if c in ("memset", "wmemset") and n1 is not None and re.match(r"\s*L?'", t[sp[1][0]:sp[1][1]]) and "'" in t[sp[1][0]:sp[1][1]] and not re.match(r"\s*L?'\\0'", s.nc[off + sp[1][0]:off + sp[1][1]]): dv["slen"] = n1
                        elif c in ("memcpy", "memmove") and names[1] in st: dv["slen"] = st[names[1]].slen
                        if c in ("fgets", "read", "recv"): dv["text"] = c + "()"; dv.pop("slen", None)
            if c in STR and len(names) > 1:
                dv, sv = st.get(names[0]), st.get(names[1])
                L = sv.slen if sv is not None else None
                raw = s.nc[off + sp[1][0]:off + sp[1][1]].strip()
                if raw.lstrip("L").startswith('"'): L = len(re.sub(r"\\.", "x", raw.strip('L"')))
                if dv is not None and dv.cap is not None and dv.elem:
                    tot = ((L or 0) + 1 + (dv.slen or 0) * STR[c]) * dv.elem if L is not None else None
                    if tot is not None and tot > dv.cap: self.hit("flow-overflow", s, o, f"{c} writes {tot} bytes into `{names[0]}`, which holds {dv.cap}", 86, maybe or dv.some, via)
                    if L is not None: dv["slen"] = L + (dv.slen or 0) * STR[c]
                if dv is not None and sv is not None and sv.text: dv["text"] = sv.text
            if c in ("strncat", "strncpy", "snprintf", "sprintf", "wcsncat") and names and names[0] in st:
                for x in names[1:]:
                    if x in st and st[x].text: st[names[0]]["text"] = st[x].text
            if c in CMD:
                for i, x in enumerate(names):
                    if x in st and st[x].text and (i == 0 or c.startswith("exec")): self.hit("flow-command", s, o, f"`{x}` from {st[x].text} reaches {c}", 76, maybe or st[x].some, via); break
            if c in FMT and FMT[c] < len(names) and names[FMT[c]] in st and st[names[FMT[c]]].text: self.hit("flow-format", s, o, f"`{names[FMT[c]]}` from {st[names[FMT[c]]].text} is the format of {c}", 78, maybe or st[names[FMT[c]]].some, via)
            derefs = {"strcpy", "strcat", "strlen", "memcpy", "memmove", "memset", "wcscpy", "wcslen", "strcmp", "fclose", "fgets", "fprintf", "fread", "fwrite", "strncpy", "wcsncpy", "puts", "printLine", "printWLine"}
            for i, x in enumerate(names):
                v = st.get(x)
                if v is None: continue
                if v.freed and c not in self.fn: self.hit("flow-use-after-free", s, o, f"`{x}` passed to {c} after release at line {v.freed}", 72, maybe or v.some, via); v.pop("freed")
                if v.unset and not x.startswith("&") and (c in derefs or c not in self.fn and not c.isupper() and not re.search(r"(?i)foreach|init|set|get|read|for_each", c) and not v.ptr is None and c in ("printf", "printIntLine", "printLongLine", "printDoubleLine", "printLongLongLine")): self.hit("flow-uninit", s, o, f"`{x}` read by {c} before it is set", 62, maybe, via); v.pop("unset")
                if c in derefs and i < (2 if c not in ("fgets", "fread", "fwrite") else 4):
                    if v.null and v.null != "tested": self.hit("flow-null", s, o, f"`{x}` is NULL (line {v.null}) when {c} uses it", 74, maybe or v.some, via); v.pop("null")
                    elif v.maybe_null: self.hit("flow-unchecked-result", s, o, f"`{x}` from line {v.maybe_null} used by {c} with no NULL test", 48, maybe or v.some, via); v.pop("maybe_null")
            real = st[c].fnp if c in st and st[c].fnp else c
            if real in self.fn and real not in self.ambig and depth > 0:
                res = self.call(s, o, real, t[m.start():], st, maybe, via, depth, c)
                if res is not None: self.ret_cache[(s.rel, off, real)] = res
            else:
                for x in names:
                    if "*" + x in st: st["*" + x] = V()
                    if x.startswith("&") and x[1:] in st:
                        for z in ("null", "maybe_null", "unset", "val", "freed", "slen"): st[x[1:]].pop(z, None)
                    elif x in st and c not in COPY and c not in STR: st[x].pop("unset", None); st[x].pop("slen", None) if st[x].ptr and c not in ("strlen", "wcslen", "printLine", "printWLine", "printf", "puts", "sizeof") else None
        # dereferences and indexes
        for m in re.finditer(r"(?<![\w.>])([A-Za-z_]\w*)\s*(->|\[)|(?:^|[=(,;{!&|?:+\-/<>]|\breturn)\s*\*+\s*([A-Za-z_]\w*)(?!\s*[\w(])", t):
            x = m.group(1) or m.group(3); v = st.get(x)
            if v is None or re.search(r"sizeof\s*\(?\s*\*?\s*$", t[:m.start(1) if m.group(1) else m.start(3)]): continue
            o = off + (m.start(1) if m.group(1) else m.start(3))
            g = re.search(r"\b" + x + r"\b\s*(?:\)\s*)?(?:&&|\?|!=\s*(?:NULL|nullptr|0))|!\s*" + x + r"\b\s*\|\||\b" + x + r"\s*==\s*(?:NULL|nullptr|0)\s*(?:\|\||\?)|(?:NULL|0)\s*[!=]=\s*" + x + r"\b", t[:m.end()])
            if re.search(r"\b(?:char|int|short|long|unsigned|bool|double|float|\w+_t)\s+\**\s*$", t[:m.start(1)] if m.group(1) else ""): continue
            if v.freed: self.hit("flow-use-after-free", s, o, f"`{x}` used after release at line {v.freed}", 80 if not v.maybe_by_callee else 58, maybe or v.some, via); v.pop("freed")
            if v.null and v.null != "tested" and not g: self.hit("flow-null", s, o, f"`{x}` is NULL (" + ("passed by the caller" if v.null == "argument" else f"set at line {v.null}") + ")", (58 if via else 78) if v.null != "argument" else 42, maybe or v.some, via); v.pop("null")
            elif v.null == "tested" and not g and v.ptr: self.hit("flow-null", s, o, f"`{x}` is NULL inside this branch", 76, False, via); v.pop("null")
            elif v.maybe_null and not g: self.hit("flow-unchecked-result", s, o, f"`{x}` from line {v.maybe_null} used with no NULL test", 50, maybe or v.some, via); v.pop("maybe_null")
            if v.unset and v.ptr and not v.array and not re.match(r"\s*=(?!=)", t[m.end():] if m.group(3) else "~"): self.hit("flow-uninit", s, o, f"pointer `{x}` used before it is set", 60, maybe, via); v.pop("unset")
            if m.group(2) == "[":
                e = close_paren(t, m.end() - 1); ix = t[m.end():e]; n = norm(ix)
                w = st.get(n)
                if w is not None and w.taint and not w.hi: self.hit("flow-index", s, o, f"index `{n}` from {w.taint} has no upper bound test", 72, maybe or w.some, via)
                elif w is not None and w.taint and not w.lo and not w.unsigned: self.hit("flow-index", s, o, f"index `{n}` from {w.taint} has no lower bound test", 56, maybe or w.some, via)
                z = self.num(ix, st) if not (w is not None and w.loop) else None
                if z is not None and v.cap and v.elem and (z * v.elem >= v.cap or z < 0 and not v.shifted) and not re.search(r"&\s*$", t[:m.start()]):
                    wr = re.match(r"\s*=(?!=)", t[e + 1:])
                    self.hit("flow-overflow" if wr else "flow-overread", s, o, f"index {z} of `{x}`, which holds {v.cap // v.elem} elements", 82, maybe or v.some, via)
                if re.match(r"\s*=\s*L?'", t[e + 1:]) and z is not None and re.match(r"\s*=\s*L?'\\0'", s.nc[off + e + 1:off + e + 12]): v["slen"] = min(z, v.slen) if v.slen is not None else z
        if not cond:
            for m in re.finditer(r"(?<![\w.>\])])(\w+)\s*([*+\-])\s*(\w+)|(\+\+|--)\s*(\w+)|(?<![\w.>])(\w+)\s*(\+\+|--)", t):
                for x in (m.group(1), m.group(3), m.group(5), m.group(6)):
                    v = st.get(x) if x else None
                    if v is not None and v.taint and not v.hi and not v.ptr and (m.group(2) in ("*", "+", None) or m.group(2) == "-"):
                        if not re.search(r"\[[^\]]*$", t[:m.start()]): self.hit("flow-arith", s, off + m.start(), f"`{m.group(0).strip()}` with `{x}` from {v.taint}", 34, maybe or v.some, via)
                        break
        for m in re.finditer(r"\(\s*(?:unsigned\s+)?(?:char|short|u?int(?:8|16)_t)\s*\)\s*(\w+)(?!\s*[\w(\[.])", t):
            v = st.get(m.group(1))
            if v is not None and v.taint and not v.hi: self.hit("flow-truncate", s, off + m.start(), f"`{m.group(1)}` from {v.taint} cut to a narrower type", 46, maybe or v.some, via)

    _assign_ctx = False


def analyse(sources, defines=None, errors=None):
    """Return leads as (rule, source, offset, confidence, detail)."""
    c = dict(LIMITS)
    for k, v in (defines or {}).items():
        m = re.fullmatch(r"\(?\s*(0x[0-9a-fA-F]+|\d+)[uUlL]*\s*\)?", v)
        if m: c[k] = int(m.group(1), 16 if m.group(1)[:2].lower() == "0x" else 8 if re.fullmatch(r"0[0-7]+", m.group(1)) else 10)
        elif re.fullmatch(r"[\w\s()+*\-]+", v): c[k] = v
    for s in sources:
        if s.lang == "c":
            for m in re.finditer(r"typedef\s+struct\s*\w*\s*\{([^{}]*)\}\s*(\w+)\s*;", s.flow):
                z = sum((SIZE.get(norm(t)) or 8) if not p else 8 for t, p in re.findall(r"(\w+)\s+(\**)\s*\w+\s*;", m.group(1)))
                if z and "[" not in m.group(1): c["sizeof " + m.group(2)] = z
    t = Tracker(sources, c)
    t.done, t.ret_cache, t.failed = set(), {}, []
    for s in sources:
        if s.lang == "c":
            for k, x in re.findall(r'^[ \t]*#[ \t]*define[ \t]+(\w+)[ \t]+L?"((?:\\.|[^"\\\n])*)"[ \t]*$', s.nc, re.M): t.strs[k] = len(re.sub(r"\\.", "x", x))
    for s in sources:
        if s.lang != "c": continue
        for f in s.funcs:
            try:
                t.run(s, f)
            except (KeyError, IndexError, AttributeError, TypeError, ValueError) as e:
                t.failed.append(f"{s.rel}:{f.name}: {type(e).__name__}: {e}")
            t.done.add(f.name)
    if errors is not None: errors += ["value tracking: " + x for x in t.failed]
    return [(k[0], v[0], v[1], v[2], v[3]) for k, v in t.out.items()]
