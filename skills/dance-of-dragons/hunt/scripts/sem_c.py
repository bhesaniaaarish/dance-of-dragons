"""C and C++ for sem.py: the front end (on top of sem_brace) and the library model.

Pointers are values that share one object, so `p = buf` and a later write through p both reach buf.
A buffer knows its size when the size is a constant. Heap blocks and handles carry their state, so
that a block still open when the last name for it goes away is a leak. Numbers from outside carry
two open questions, upper bound and lower bound; a comparison closes the one it answers."""
from __future__ import annotations

import ast
import copy
import re

import sem_brace as B

BASE = set("void char short int long float double signed unsigned bool _Bool size_t ssize_t wchar_t auto FILE SOCKET HANDLE DWORD WORD BYTE UINT BOOL uint8_t uint16_t uint32_t uint64_t int8_t int16_t int32_t int64_t uintptr_t intptr_t ptrdiff_t off_t time_t twoIntsStruct charVoid string".split())
QUAL = set("const volatile static extern register inline __inline __inline__ restrict __restrict _Noreturn typename mutable constexpr virtual explicit friend thread_local __extension__ noexcept".split())
SIZE = {"char": 1, "signed char": 1, "unsigned char": 1, "wchar_t": 4, "short": 2, "int": 4, "unsigned int": 4, "unsigned": 4, "float": 4, "long": 8, "double": 8, "size_t": 8, "int64_t": 8, "uint64_t": 8, "uint8_t": 1, "int8_t": 1, "uint16_t": 2, "int16_t": 2, "uint32_t": 4, "int32_t": 4, "long long": 8, "twoIntsStruct": 8, "bool": 1, "BYTE": 1, "DWORD": 4}


class P(B.P):
    def ctype(self, strict=False):
        """A type with its stars, or None and the position unchanged. strict: only names that must be types."""
        s, words, sure = self.i, [], False
        while True:
            t = self.pk()
            if t.k != "id": break
            if t.v in QUAL: self.nx(); sure = True; continue
            if t.v in ("struct", "union", "enum", "class") and self.pk(1).k == "id": self.nx(); words.append(self.nx().v); sure = True; break
            if t.v in ("unsigned", "signed", "long", "short", "int", "char", "double"): words.append(self.nx().v); sure = True; continue
            if words: break
            if t.v in B.MODS and t.v not in BASE or t.v in ("return", "if", "else", "while", "for", "do", "switch", "case", "goto", "sizeof", "new", "delete", "throw", "break", "continue", "default", "this", "operator", "namespace", "using", "template", "typedef"): break
            words.append(self.nx().v); sure = sure or words[0] in BASE or words[0].endswith("_t")
            while self.at("::") and self.pk(1).k == "id": self.nx(); words[-1] += "." + self.nx().v
            if self.at("<"):
                if not self.generic(): break
                sure = True
            break
        if not words: self.i = s; return None
        n = " ".join(words)
        while self.at("*", "&", "&&", "const", "volatile", "restrict", "__restrict"):
            q = self.nx().v
            if q == "*": n += "*"
            elif q == "&": n += "&"
        if strict and not sure and not n.endswith("*"): self.i = s; return None
        return n

    def jtype(self): return self.ctype()

    def params(self):
        self.need("("); out = []
        while not self.at(")"):
            ln = self.pk().ln
            if self.eat("..."): continue
            ty = self.ctype()
            if ty is None: raise SyntaxError(f"line {ln}: parameter")
            if self.at("("):                                          # function pointer
                self.skip("(", ")"); self.skip("(", ")") if self.at("(") else None; n = "__fp"
            else: n = self.nx().v if self.pk().k == "id" else f"__a{len(out)}"
            while self.at("["): self.skip("[", "]"); ty += "*"
            if self.eat("="): self.assign()
            if ty != "void": out.append(self.arg(n, ty, (), ln))
            if not self.eat(","): break
        self.need(")"); return out, []

    def arrow(self): return None

    def primary(self):
        t = self.pk(); ln = t.ln
        if t.k == "str":
            s = ""
            while self.pk().k == "str" or self.pk().k == "id" and re.match(r"(?:PRI|SCN)[diouxX]\w+$", self.pk().v): t = self.nx(); s += t.v if t.k == "str" else "ld"
            return self.cst(s, ln)
        if t.k == "id" and t.v in ("NULL", "nullptr"): self.nx(); return self.cst(None, ln)
        if t.k == "id" and t.v == "sizeof":
            self.nx()
            if self.at("("):
                self.nx(); s = self.i; ty = self.ctype(strict=True)
                if ty and self.at(")"): self.nx(); return self.cst(8 if ty.endswith("*") else SIZE.get(ty, 0), ln) if ty.endswith("*") or ty in SIZE else self.call(self.name("sizeof", ln), [], ln)
                self.i = s; e = self.expr(); self.need(")"); return self.call(self.name("sizeof", ln), [e], ln)
            return self.call(self.name("sizeof", ln), [self.unary()], ln)
        if t.k == "id" and t.v == "new":
            self.nx(); ty = self.ctype() or "?"
            if self.at("["): self.nx(); n = self.expr(); self.need("]"); return self.call(self.name("__newarr__", ln), [n, self.cst(SIZE.get(ty, 0), ln)], ln)
            a = self.args() if self.at("(") else []
            return self.call(self.name("__new__", ln), [self.cst(ty, ln)] + a, ln)
        if t.k == "id" and t.v == "delete":
            self.nx(); arr = bool(self.at("[") and (self.nx(), self.need("]"))); return self.call(self.name("__delarr__" if arr else "__del__", ln), [self.unary()], ln)
        if t.k == "op" and t.v == "{": self.nx(); return self.arr(ln)
        return super().primary()

    def arr(self, ln):
        xs = []
        while not self.at("}"):
            if self.at(".") and self.pk(1).k == "id": self.nx(); self.nx(); self.eat("=")
            xs.append(self.arr(self.nx().ln) if self.at("{") else self.assign())
            if not self.eat(","): break
        self.need("}"); return self.N(ast.List, ln, elts=xs, ctx=B.LD)

    def unary(self):
        t = self.pk()
        if t.k == "op" and t.v in ("*", "&"):
            self.nx(); x = self.unary()
            if t.v == "&" and isinstance(x, ast.Subscript): return self.N(ast.BinOp, t.ln, left=x.value, op=ast.Add(), right=x.slice)
            return self.call(self.name("__deref__" if t.v == "*" else "__addr__", t.ln), [x], t.ln)
        if t.k == "op" and t.v == "(":
            s = self.i; self.nx(); ty = self.ctype(strict=True)
            if ty and self.at(")"):
                self.nx(); q = self.pk()
                if q.k in ("id", "str", "num") or q.k == "op" and q.v in ("(", "*", "&", "-", "~", "!", "{", "++"):
                    x = self.arr(self.nx().ln) if q.v == "{" and q.k == "op" else self.unary()
                    return self.call(self.name("__cast__", t.ln), [self.cst(ty, t.ln), x], t.ln)
            self.i = s
        return super().unary()

    def postfix(self, e):
        while True:
            e = super().postfix(e)
            if self.at("->"): self.nx(); n = self.nx(); e = self.attr(e, n.v, n.ln); continue
            if self.at("::") and self.pk(1).k == "id": self.nx(); e = self.attr(e, self.nx().v, self.pk().ln); continue
            return e

    def local(self, ln):
        s = self.i; ty = self.ctype()
        if ty is not None and self.at("(") and self.pk(1).v == "*" and self.pk(2).k == "id" and self.pk(3).v == ")" and self.pk(4).v == "(":
            self.nx(); self.nx(); n = self.nx().v; self.nx()
            if self.at("("): self.skip("(", ")")
            v = self.assign() if self.eat("=") else None; self.semi()
            return [self.N(ast.AnnAssign, ln, target=self.name(n, ln), annotation=self.name("fn", ln), value=v, simple=1)]
        if ty is None or self.pk().k != "id" or self.pk(1).v not in ("=", ";", ",", "[", "(", "{") or self.pk().v in B.BINP: self.i = s; return None
        if self.pk(1).v == "(" and not (ty in BASE or ty.endswith("*") or ty[:1].isupper()): self.i = s; return None
        out = []
        while True:
            n = self.nx(); dims = []
            while self.at("["):
                self.nx(); dims.append(self.cst(None, ln) if self.at("]") else self.expr()); self.need("]")
            val = None
            if self.eat("="): val = self.arr(self.nx().ln) if self.at("{") else self.assign()
            elif self.at("("): a = self.args(); val = a[0] if len(a) == 1 else self.cst(None, ln)
            elif self.at("{"): self.nx(); val = self.arr(ln)
            if dims: val = self.call(self.name("__buffer__", n.ln), [dims[0], self.cst(SIZE.get(ty, 8 if ty.endswith("*") else 0), ln)] + ([val] if val is not None else []), n.ln)
            out.append(self.N(ast.AnnAssign, n.ln, target=self.name(n.v, n.ln), annotation=self.name(ty + ("[]" if dims else ""), n.ln), value=val, simple=1))
            if not self.eat(","): break
            while self.at("*"): self.nx()
        self.semi(); return out

    def stmt(self):
        t = self.pk(); ln = t.ln
        if t.k == "id":
            if t.v == "goto": self.nx(); l = self.nx().v; self.semi(); r = self.N(ast.Raise, ln, exc=None, cause=None); r.goto = l; return [r]
            if t.v in ("using", "typedef", "template", "friend", "extern") and not (t.v == "extern" and self.pk(1).k == "str"):
                if t.v == "template": self.nx(); self.generic(); return self.stmt() if self.pk().k != "eof" else []
                if t.v == "extern": self.nx(); return [x for x in self.top() if isinstance(x, ast.FunctionDef)]
                while not self.at(";"):
                    if self.at("{"): self.skip("{", "}")
                    elif self.nx().k == "eof": raise SyntaxError("typedef")
                self.nx(); return []
            if t.v == "extern": self.nx(); self.nx(); return self.blk() if self.at("{") else self.stmt()
            if t.v == "namespace":
                self.nx()
                while not self.at("{", ";"): self.nx()
                return self.blk() if self.at("{") else (self.nx(), [])[1]
            if t.v in ("struct", "union", "enum", "class") and (self.pk(1).v == "{" or self.pk(2).v in ("{", ":", ";")):
                if t.v == "class" and self.pk(2).v in ("{", ":"):
                    s = self.i
                    try: return [self.klass([])]
                    except (SyntaxError, IndexError): self.i = s
                while not self.at("{", ";"): self.nx()
                if self.at("{"): self.skip("{", "}")
                while not self.eat(";"):
                    if self.nx().k == "eof": raise SyntaxError("struct")
                return []
            if t.v in ("if", "while", "for", "switch", "do", "return", "break", "continue", "try", "throw", "else", "case", "default"): return super().stmt()
            if self.pk(1).k == "op" and self.pk(1).v == ":" and self.pk(2).v != ":": l = self.nx().v; self.nx(); m = self.N(ast.Pass, ln); m.label = l; return [m] + (self.stmt() if not self.at("}") else [])
            if self.depth:
                r = self.local(ln)
                if r is not None: return r
            else: return self.top()
        if t.k == "op" and t.v == "{": return self.blk()
        if t.k == "op" and t.v == ";": self.nx(); return []
        e = self.comma(); self.semi(); return self.expr_stmt(e, ln)

    depth = 0

    def klass(self, notes):
        ln = self.nx().ln; name = self.nx().v; bases = []
        while not self.at("{"):
            t = self.nx()
            if t.k == "eof": raise SyntaxError("class")
            if t.k == "id" and t.v not in ("public", "private", "protected", "virtual"): bases.append(t.v)
        self.need("{"); out = []
        while not self.at("}"):
            if self.pk().k == "eof": raise SyntaxError("class")
            if self.pk().v in ("public", "private", "protected") and self.pk(1).v == ":": self.nx(); self.nx(); continue
            s = self.i
            try: out += [x for x in self.top(cname=name) if isinstance(x, (ast.FunctionDef, ast.AnnAssign))]
            except (SyntaxError, IndexError): self.i = s; self.recover()
        self.need("}"); self.semi()
        return self.N(ast.ClassDef, ln, name=name, bases=[self.name(b, ln) for b in bases], keywords=[], body=out or [self.N(ast.Pass, ln)], decorator_list=[])

    def recover(self):
        d = 0
        while self.pk().k != "eof":
            t = self.pk()
            if d == 0 and t.k == "op" and t.v == "}": return
            self.nx()
            if t.k == "op":
                d += (t.v in ("(", "{", "[")) - (t.v in (")", "}", "]"))
                if d == 0 and t.v in (";", "}"): return

    def top(self, cname=None):
        """A function definition, a prototype or a global."""
        s, ln = self.i, self.pk().ln
        while self.pk().k == "id" and self.pk().v in ("__attribute__", "__declspec", "EXPORT", "WINAPI") and self.pk(1).v == "(": self.nx(); self.skip("(", ")")
        gone, own = bool(self.eat("~")), None
        ty = self.ctype() if not (cname and self.pk().v == cname and self.pk(1).v == "(") else "void"
        if ty is None: raise SyntaxError(f"line {ln}: declaration")
        if self.at("("):                                               # K and R style main, macro call, constructor
            if self.pk(1).v == "*": self.recover(); return []
            n = ty.split(".")[-1]; own = ty.split(".")[-2] if "." in ty else None
        elif self.pk().k == "id":
            n = self.nx().v
            while self.at("::"): self.nx(); gone = bool(self.eat("~")); own = n; n = self.nx().v
            if n == "operator":
                while not self.at("("): self.nx()
        else: raise SyntaxError(f"line {ln}: declaration")
        if not self.at("("): self.i = s; r = self.local(ln)
        else:
            a, _ = self.params()
            while self.pk().k == "id" and self.pk().v in ("const", "override", "final", "noexcept", "throw", "__attribute__", "try"):
                self.nx(); self.skip("(", ")") if self.at("(") else None
            pre = []
            if self.eat(":"):
                while not self.at("{", ";"):
                    q = self.nx()
                    if self.at("("):
                        v = self.args()
                        if q.k == "id" and v: pre.append(self.N(ast.Assign, ln, targets=[self.name(q.v, ln)], value=v[0]))
                    if q.k == "eof": raise SyntaxError("initialisers")
            if not self.at("{"):
                while not self.at(";", ",") and self.pk().k != "eof": self.nx()
                self.nx(); return []
            self.depth += 1
            try: b = self.blk()
            finally: self.depth -= 1
            b = jumps(b, self)
            c = cname or own
            f = self.N(ast.FunctionDef, ln, name="__drop__" if gone else "__init__" if c and n == c else n, args=self.mkargs(a), body=pre + b or [self.N(ast.Pass, ln)], decorator_list=[], returns=None, type_comment=None); f.end_line = self.pk(-1).ln; f.owner = own if not cname else None
            return [f]
        if r is None: raise SyntaxError(f"line {ln}: declaration")
        return r


def parse(src):
    """src is a srcmodel.Source: its flow view already chose one branch of every #if."""
    raw, flow = src.raw.split("\n"), src.flow.split("\n")
    text = "\n".join("" if not f.strip() else r for r, f in zip(raw, flow))
    toks = B.lex(text, False)
    for t in toks:                                                     # 'a' is a number in C
        if t.k == "str" and len(t.v) == 1 and raw[t.ln - 1].count("'") and f'"{t.v}"' not in raw[t.ln - 1]: t.k, t.v = "num", ord(t.v)
    al = dict(re.findall(r"^[ \t]*#[ \t]*define[ \t]+([A-Za-z_]\w*)[ \t]+([A-Za-z_]\w*)[ \t]*$", src.raw, re.M))
    for t in toks:                                                     # #define POPEN popen
        if t.k == "id" and t.v in al: t.v = al[t.v]
    p = P([t for t in toks if not (t.k == "id" and t.v in ("L", "UNREFERENCED_PARAMETER"))], False); out = []
    for n, v in re.findall(r"^[ \t]*#[ \t]*define[ \t]+(\w+)[ \t]+\(?(-?\d+|0x[\da-fA-F]+|\"[^\"\n]*\")\)?[ \t]*$", src.raw, re.M):
        out.append(p.N(ast.Assign, 1, targets=[p.name(n, 1)], value=p.cst(v[1:-1] if v[0] == '"' else int(v, 0), 1)))
    while p.pk().k != "eof":
        i = p.i; out += p.safe()
        if p.i == i: p.nx()
    m = ast.Module(body=out, type_ignores=[]); m.skipped = getattr(p, "bad", 0); return m


def jumps(body, p):
    """goto L becomes what stands at L, up to the end of the function. That is what a cleanup label means."""
    at = {n.label: i for i, n in enumerate(body) if getattr(n, "label", None)}
    if not at:                                                # a label inside a block: only plain skips are followed
        return body
    def fix(xs, deep=0):
        out = []
        for n in xs:
            if getattr(n, "goto", None) in at:
                i = at[n.goto]; tail = body[i + 1:]
                out += (fix(copy.deepcopy(tail), deep + 1) if deep < 4 else tail) + [p.N(ast.Return, n.lineno, value=None)] if len(tail) < 60 else [n]; return out
            for f in ("body", "orelse", "finalbody"):
                if isinstance(getattr(n, f, None), list) and not isinstance(n, (ast.FunctionDef, ast.ClassDef)): setattr(n, f, fix(getattr(n, f), deep))
            for c in getattr(n, "cases", []): c.body = fix(c.body, deep)
            out.append(n)
        return out
    return fix(body)


# ---- library ---------------------------------------------------------------------------
LIMIT = {"INT_MAX": 2**31 - 1, "INT_MIN": -2**31, "UINT_MAX": 2**32 - 1, "SHRT_MAX": 32767, "SHRT_MIN": -32768, "CHAR_MAX": 127, "CHAR_MIN": -128, "UCHAR_MAX": 255, "LLONG_MAX": 2**63 - 1, "LLONG_MIN": -2**63, "LONG_MAX": 2**63 - 1, "EOF": -1, "TRUE": 1, "FALSE": 0, "true": 1, "false": 0}
ALLOC = {"malloc": "mem", "calloc": "mem", "realloc": "mem", "strdup": "mem", "wcsdup": "mem", "strndup": "mem", "kmalloc": "mem", "__new__": "new", "__newarr__": "newarr", "fopen": "file", "freopen": "file", "fdopen": "file", "_wfopen": "file", "wfopen": "file", "tmpfile": "file", "popen": "pipe", "open": "fd", "_open": "fd", "creat": "fd", "opendir": "dir"}
CLOSE = {"free": "mem", "kfree": "mem", "__del__": "new", "__delarr__": "newarr", "fclose": "file", "pclose": "pipe", "close": "fd", "_close": "fd", "closedir": "dir"}
FILL = {"fgets": (0, None), "fgetws": (0, None), "gets": (0, None), "recv": (1, "net"), "recvfrom": (1, "net"), "read": (1, "net"), "fread": (0, "file"), "getline": (0, "stdin"), "pread": (1, "file"), "ReadFile": (1, "file"), "SSL_read": (1, "net")}
COPY = {"strcpy": 2, "strcat": 2, "wcscpy": 2, "wcscat": 2, "strncpy": 3, "strncat": 3, "wcsncpy": 3, "wcsncat": 3, "memcpy": 3, "memmove": 3, "bcopy": 3, "stpcpy": 2, "strlcpy": 3, "wmemcpy": 3, "wmemmove": 3, "memset": 3, "wmemset": 3}
NUMBER = {"atoi", "atol", "atoll", "strtol", "strtoul", "strtoll", "strtoull", "wcstol", "_wtoi", "atof", "strtod", "strtof", "ntohl", "ntohs", "be32toh", "le32toh"}
EXEC = {"system": 0, "popen": 0, "_popen": 0, "wsystem": 0, "_wsystem": 0, "_wpopen": 0, "execl": None, "execlp": None, "execle": None, "execv": None, "execvp": None, "execve": None, "_execl": None, "_execlp": None, "_execv": None, "_execvp": None, "_spawnl": None, "_spawnlp": None, "_spawnv": None, "_spawnvp": None, "ShellExecute": None, "CreateProcess": None}
FMT = {"printf": 0, "wprintf": 0, "fprintf": 1, "fwprintf": 1, "sprintf": 1, "snprintf": 2, "vprintf": 0, "vfprintf": 1, "vsprintf": 1, "vsnprintf": 2, "syslog": 1, "swprintf": 2, "_snprintf": 2, "_vsnprintf": 2, "err": 1, "warn": 0, "dprintf": 1}
SRCS = ("net", "stdin", "file", "argv", "env")


def num(I, v):
    from sem import mix
    r = mix([v], ty="int"); r.clean = r.clean - {"intover", "intunder", "size", "signsize", "index", "divide", "loop"}; return r


def taint(I, o, cls, text, line, ty=None):
    """Write outside data into the object every alias of o shares."""
    k = (cls, text)
    while o is not None:                                       # an offset pointer writes into its base
        o.src = {**o.src, k: ((I.cur.rel, line, text),)}; o.clean = frozenset(); o.tags = o.tags - {"checked", "unset"}; o.k = "X" if o.k == "C" else o.k
        if ty: o.ty = ty
        o = o.rest


def target(x):
    """&v as a call argument: the node v."""
    if isinstance(x, ast.Call) and isinstance(x.func, ast.Name):
        if x.func.id == "__addr__": return x.args[0]
        if x.func.id == "__cast__": return target(x.args[1])
    return None


def special(I, d, recv, name, pos, kw, x, env):
    from sem import V, const, mix, merge_src, NONE
    a = pos[0] if pos else V(); ln = x.lineno
    if d == "__cast__" and pos[1].k == "C" and isinstance(pos[1].c, int):
        lo, hi = {"char": (-128, 127), "signed char": (-128, 127), "unsigned char": (-128, 255), "short": (-32768, 32767), "unsigned short": (-32768, 65535)}.get(str(a.c), (None, None))
        if hi is not None and not lo <= pos[1].c <= hi: I.flag("trunc", x, f"{pos[1].c} does not fit {a.c}", 52)
        return pos[1]
    if name in ("__new__",) and a.k == "C" and str(a.c).split(".")[-1] in I.byclass: return I.make(I.byclass[str(a.c).split(".")[-1]], pos[1:], {}, x)
    if name in ("__del__",) and a.k == "O":
        m = I.method(a.c, "__drop__")
        if m:
            from sem import Fn
            I.call_fn(Fn(m.node, m.env, m.mod, a, m.cls, m.deco), [], {}, node=x)
        return const(None)
    if name in CLOSE and a.ty == "ref":
        if CLOSE[name] in ("mem", "new", "newarr"): I.flag("badfree", x, f"{name}() on the address of a variable", 70)
        return const(None)
    if d not in ("__cast__", "__deref__", "__addr__"):
        for i, p in enumerate(pos):
            if p.ty == "ref": pos[i] = p.items["*"]
        a = pos[0] if pos else a
    if d == "__cast__":
        v = pos[1]; ty = str(a.c)
        if ty.endswith("*") and v.k == "X" and v.ty in ("buf", "heap") and ty[:-1] in SIZE: v.pre = str(SIZE[ty[:-1]])
        if ty.endswith("*") or v.k in "LDO": return v
        if v.src and v.ty == "int":
            if re.fullmatch(r"(?:signed |unsigned )?(?:char|short(?: int)?)|u?int(?:8|16)_t", ty): I.sink("trunc", [v], x, f"cast to {ty}", 46)
            r = mix([v], ty="int"); return r
        return v
    if d == "__addr__":
        n = x.args[0]
        if a.ty in ("buf",) or not isinstance(n, ast.Name): return a
        r = V("X", ty="ref", items={"*": a}); r.c = (env, n.id); return r
    if d == "__deref__":
        if a.ty == "ref": return a.items["*"]
        if a.k == "C" and a.c is None: I.flag("nullderef", x, "a pointer that is NULL here is dereferenced", 66)
        use(I, a, x)
        if "maybe-null" in a.tags: I.flag("nullderef", x, "the allocation result is used without a NULL check", 54)
        elif "some-null" in a.tags: I.flag("nullderef", x, "the pointer is NULL on one path that leads here", 48)
        return a.items["*"] if isinstance(a.items, dict) and "*" in a.items else a if a.src or a.k != "C" else V()
    if d == "__buffer__":
        n, w = a, pos[1]
        v = V("X", ty="buf", items={}, c=n.c * (w.c or 1) if n.k == "C" and isinstance(n.c, int) else None, tags=frozenset(["stack"]) | ({"unset"} if len(pos) < 3 else NONE)); v.rest = None
        if len(pos) > 2:
            i = pos[2]; v.items["init"] = i
            if i.k == "C" and isinstance(i.c, str): v.items["strlen"] = const(len(i.c))
            if i.src: s, c = merge_src([i]); v.src, v.clean = s, c
            if v.c is None: v.c = (len(i.c) + 1 if i.k == "C" and isinstance(i.c, str) else len(i.items) if i.k == "L" and i.items is not None else 0) * (w.c or 1) or None
        v.pre = str(w.c or 1); return v
    if d == "sizeof":
        if a.ty == "buf" and a.c and "stack" in a.tags: return const(a.c)
        return V(ty="int")
    if name in ALLOC:
        kind = ALLOC[name]; size = None
        if name == "__new__": pos = []
        if kind in ("mem", "newarr"):
            I.sink("signsize", [q for q in pos if "unsigned" not in q.tags], x, f"{name}() size", 48); I.sink("size", pos, x, f"{name}() size", 52)
            if name in ("malloc", "kmalloc") and a.k == "C" and isinstance(a.c, int): size = a.c
            if name == "calloc" and all(p.k == "C" and isinstance(p.c, int) for p in pos[:2]) and len(pos) > 1: size = pos[0].c * pos[1].c
            if name == "__newarr__" and a.k == "C" and isinstance(a.c, int) and isinstance(pos[1].c, int): size = a.c * (pos[1].c or 1)
            if name == "realloc":
                a.tags = a.tags - {"open:mem"}
        elif name in ("popen",): I.sink("command", [a], x, "popen()", 74)
        elif kind in ("file", "fd", "dir"): I.sink("path", [a], x, f"{name}()", 58)
        src, cl = merge_src([a]) if name in ("strdup", "strndup") else ({}, NONE)
        v = V("X", ty="heap" if kind in ("mem", "new", "newarr") else kind, c=size, src=dict(src), clean=cl, items={"line": const(ln), "how": const(name)}, tags=frozenset([f"open:{kind}"] + (["maybe-null"] if kind == "mem" else []) + (["unset"] if name in ("malloc", "__new__", "__newarr__", "kmalloc") else []) + (["pipe-out"] if kind == "pipe" else []))); return v
    if name in CLOSE and pos:
        kind = CLOSE[name]
        if "freed" in a.tags and kind in ("mem", "new", "newarr"): I.flag("doublefree", x, f"{name}() on memory already released", 70)
        have = [t[5:] for t in a.tags if t.startswith("open:")]
        if have and kind not in have: I.flag("mismatch" if have[0] in ("mem", "new", "newarr") else "wrongclose", x, f"{have[0]} resource released with {name}()", 62)
        if "stack" in a.tags and a.ty == "buf" and kind in ("mem", "new", "newarr"): I.flag("badfree", x, f"{name}() on memory that is not from the heap", 70)
        elif kind == "mem" and "offset" in a.tags: I.flag("badfree", x, f"{name}() on a pointer that was moved", 60)
        a.tags = frozenset(t for t in a.tags if not t.startswith("open:")) | {"freed"} - {"maybe-null"}
        if kind in ("mem", "new", "newarr"): a.tags = a.tags | {"freed-mem"}
        return const(None)
    if name in FILL and len(pos) > FILL[name][0]:
        i, cls = FILL[name]; b = pos[i]
        if cls is None: cls = "stdin" if name == "gets" or len(pos) > 2 and str(getattr(pos[2], "c", "")) == "stdin" else "file"
        if name == "fread" and str(getattr(pos[-1], "c", "")) == "stdin": cls = "stdin"
        n = pos[i + 1] if len(pos) > i + 1 else V()
        bound(I, b, n, x, name); I.sink("signsize", [q for q in [n] if "unsigned" not in q.tags], x, f"{name}() length", 50)
        t = target(x.args[i]) if i < len(x.args) else None
        if t is not None and isinstance(t, ast.Name): I.assign(t, I.source(cls, f"{name}()", ln), env)
        else: taint(I, b, cls, f"{name}()", ln)
        b.tags = b.tags - {"unset"}; return V(ty="int")
    if name in ("scanf", "fscanf", "sscanf", "swscanf", "fwscanf", "wscanf"):
        off = {"scanf": 0, "wscanf": 0}.get(name, 1); f = pos[off] if len(pos) > off else V()
        cls = "stdin" if off == 0 or str(getattr(a, "c", "")) == "stdin" else "file"
        for i in range(off + 1, len(pos)):
            s = {("file", name + "()"): ((I.cur.rel, ln, name + "()"),)} if False else None
            v = num(I, a) if name in ("sscanf", "swscanf") and a.src else V() if name in ("sscanf", "swscanf") else I.source(cls, f"{name}()", ln)
            v.ty = "int" if f.k == "C" and "s" not in re.sub(r"%%", "", str(f.c)).split("%")[min(i - off, str(f.c).count("%"))][:6] else "str"
            t = target(x.args[i]) if i < len(x.args) else None
            if t is not None: I.assign(t, v, env)
            elif v.src: pos[i].src = {**pos[i].src, **v.src}; pos[i].clean = NONE
            pos[i].tags = pos[i].tags - {"unset"}
            if f.k == "C" and re.search(r"%s", str(f.c)) and v.ty == "str" and pos[i].ty == "buf": I.flag("overflow", x, f"{name}() with %s and no width", 58)
        return V(ty="int")
    if name in ("getenv", "secure_getenv", "_wgetenv", "GETENV"): return I.source("env", f"{name}()", ln)
    if name in ("rand", "random", "rand_r", "RAND32", "RAND64"): r = I.source("rand", f"{name}()", ln); r.ty = "int"; return r
    if name in NUMBER: return num(I, a) if a.src else V(ty="int")
    if name in COPY and pos:
        src = pos[1] if len(pos) > 1 else V(); n = pos[2] if len(pos) > 2 and COPY[name] == 3 else None
        use(I, a, x); use(I, src, x) if name not in ("memset", "wmemset") else None
        for p in pos[:2]:
            if "maybe-null" in p.tags: I.flag("nullderef", x, f"{name}() on an allocation that may be NULL", 54); p.tags = p.tags - {"maybe-null"}
        if n is not None:
            I.sink("signsize", [q for q in [n] if "unsigned" not in q.tags], x, f"{name}() length", 52); bound(I, a, n, x, name, 4 if name.startswith("w") else 1)
            f = target(x.args[0]) if x.args else None; f = f if f is not None else x.args[0]
            if n.src and "up:data" in n.tags and "up:const" not in n.tags and (a.ty == "buf" and a.c or isinstance(f, ast.Attribute) and re.search(r"\b" + f.attr + r"\s*\[\s*\w+\s*\]\s*;", "\n".join(I.cur.lines))):
                I.sink("overflow", [n], x, f"{name}() into a fixed array: the length was compared with the data, not with the room", 58)
            if name in ("memcpy", "memmove") and n.k == "C" and src.ty in ("buf", "heap") and isinstance(src.c, int) and isinstance(n.c, int) and n.c > src.c > 0: I.flag("overread", x, f"{name}() reads {n.c} bytes from {src.c}", 64)
        else:
            room = a.c if a.ty in ("buf", "heap") and isinstance(a.c, int) else None
            size = len(src.c) + 1 if src.k == "C" and isinstance(src.c, str) else slen(src)
            if room and size and size * (4 if name.startswith("w") else 1) > room: I.flag("overflow", x, f"{name}() writes {size} into {room}", 68)
            elif room and src.src: I.sink("overflow", [src], x, f"{name}() into {room} bytes with no length check", 62)
        if name in ("memset", "wmemset"):
            a.tags = a.tags - {"unset"}
            if isinstance(a.items, dict) and n is not None and n.k == "C" and src.k == "C" and src.c not in (0, None): a.items["strlen"] = n
            return a
        if "before" in a.tags: I.flag("overflow", x, f"{name}() writes before the start of the buffer", 66)
        if "before" in src.tags: I.flag("overread", x, f"{name}() reads before the start of the buffer", 66)
        if src.src:
            s, c = merge_src([a, src] if "cat" in name else [src]); q = a
            while q is not None: q.src, q.clean, q.tags = s, c, q.tags - {"unset"}; q = q.rest
        elif "cat" not in name and a.src and a.k == "X": a.src = {}
        if isinstance(a.items, dict): a.items.pop("strlen", None); a.items["strlen"] = const(len(src.c)) if src.k == "C" and isinstance(src.c, str) else src.items.get("strlen", V()) if isinstance(src.items, dict) else V()
        a.tags = a.tags - {"unset"}; return a
    if name in EXEC: i = EXEC[name]; I.sink("command", pos if i is None else pos[i:i + 1], x, f"{name}()", 74); return V(ty="int")
    if name in ("ifstream", "ofstream", "open", "remove", "unlink", "rename", "mkdir", "stat", "chmod", "CreateFile", "CreateFileA", "openat", "access", "lstat") : I.sink("path", pos[:2], x, f"{name}()", 54); return V()
    if name in FMT and len(pos) > FMT[name]:
        f = pos[FMT[name]]; I.sink("format", [f], x, f"{name}() format", 70)
        for p in pos: use(I, p, x)
        if name in ("sprintf", "vsprintf", "snprintf", "swprintf", "_snprintf", "vsnprintf") and pos[1:]:
            rest = [p for p in pos[1:] if p.src]
            if name in ("sprintf", "vsprintf") and a.ty in ("buf",) and any(p.ty != "int" for p in rest): I.sink("overflow", [p for p in rest if p.ty != "int"], x, f"{name}() into {a.c or 'a fixed'} bytes", 56)
            s, c = merge_src(rest); a.src, a.clean, a.tags = s, c, a.tags - {"unset"}
        return V(ty="int")
    if name in ("puts", "fputs", "fwrite", "send", "write", "strlen", "strcmp", "strchr", "strstr", "printLine", "printWLine", "printIntLine", "printHexCharLine", "strncmp", "memcmp", "wcslen", "printStructLine", "printLongLongLine", "printSizeTLine"):
        for p in pos:
            use(I, p, x)
            if "unset" in p.tags and name not in ("strlen",): I.flag("unset", x, f"{name}() reads a value that was never set", 50)
        if name in ("strlen", "wcslen"):
            r = const(len(a.c)) if a.k == "C" and isinstance(a.c, str) else a.items.get("strlen", V(ty="int")) if isinstance(a.items, dict) else V(ty="int")
            if a.src and r.k != "C": r = mix([a], ty="len"); r.clean = r.clean | {"signsize", "intover", "intunder", "index", "divide", "loop"}
            return r
        if name in ("strchr", "strstr"): return a
        return V(ty="int")
    if name in ("LoadLibrary", "LoadLibraryA", "dlopen"): I.sink("code", [a], x, f"{name}()", 66); return V()
    if name in ("usleep", "sleep", "Sleep", "SLEEP"): I.sink("size", pos, x, f"{name}() duration", 52); return V()
    if name in ("alloca", "_alloca", "ALLOCA"): I.sink("size", pos, x, "alloca()", 58); return V("X", ty="buf", c=a.c if a.k == "C" and isinstance(a.c, int) else None, items={}, tags=frozenset(["stack", "unset"]))
    if name in ("assert", "fflush", "closesocket", "CLOSE_SOCKET", "WSACleanup", "memchr", "isdigit", "isalpha", "isspace", "tolower", "toupper", "time", "srand", "socket", "bind", "listen", "connect", "htons", "inet_addr", "htonl", "accept", "errno", "perror", "ferror", "feof", "va_start", "va_end"): return V(ty="int")
    if name in ("fabs", "abs", "labs"): return const(abs(a.c)) if a.k == "C" and isinstance(a.c, (int, float)) else mix([a], ty=a.ty)
    if name == "sqrt" and a.k == "C" and isinstance(a.c, (int, float)) and a.c >= 0: return const(a.c ** 0.5)
    if name in ("sqrt", "pow"): return V(ty="int")
    # an unknown function may keep or release what it is given
    for p in pos:
        if any(t.startswith("open:") for t in p.tags) and not LOOKS.search(name): p.tags = p.tags | {"escaped"}
        p.tags = p.tags - {"unset", "maybe-null"}
    return mix(pos, ty="int" if any(p.ty == "int" for p in pos) else "") if pos else V()


LOOKS = re.compile(r"(?i)^_*(?:print|log|debug|trace|dump|show|warn|report|hash|checksum|crc|validate|verify|compare|count|is_?[a-z])|(?:print|log|Line|dump|cmp|hash)$")      # reads what it gets and keeps nothing


def slen(v):
    n = v.items.get("strlen") if isinstance(v.items, dict) else None
    return n.c + 1 if n is not None and n.k == "C" and isinstance(n.c, int) else None


def use(I, v, x):
    while v.rest is not None and "freed" not in v.tags: v = v.rest
    if "freed" in v.tags and (v.ty == "heap" or "freed-mem" in v.tags): I.flag("useafterfree", x, "memory is used after it was released", 72)


def bound(I, b, n, x, name, w=1):
    room = b.c if b.ty in ("buf", "heap") and isinstance(b.c, int) else None
    if room and n.k == "C" and isinstance(n.c, int) and n.c * w > room: I.flag("overflow", x, f"{name}() may write {n.c * w} bytes into {room}", 70)


def leaving(I, f, held, r):
    """A block or handle that only a local name still holds when the function ends is lost."""
    from sem import parts
    kept = {id(p) for p in parts(r)} if r is not None else set()
    names = [a.arg for a in f.node.args.args]
    for n in names:
        if n in held: kept |= {id(p) for p in parts(held[n])}
    seen = set()
    if f.self_ is not None or f.cls is not None: kept |= {id(p) for p in parts(held.get("this") or r)} if held.get("this") or r else set()
    for n, v in held.items():
        if id(v) in kept or id(v) in seen or v.k != "X" or v.rest is not None or v.oid in {k.oid for m, k in held.items() if m != n and "freed" in k.tags}: continue
        seen.add(id(v)); o = [t[5:] for t in v.tags if t.startswith("open:")]
        if o and "escaped" not in v.tags:
            line = v.items["line"].c if isinstance(v.items, dict) and "line" in v.items else f.node.lineno
            node = ast.Name(id=n); node.lineno = line
            I.flag("leak" if o[0] in ("mem", "new", "newarr") else "handleleak", node, f"{n} from {v.items['how'].c if isinstance(v.items, dict) and 'how' in v.items else 'an open'}() is not released on every path out of {f.name}()", 50)


META = {
    "intover": ("CWE-190", "A number from outside is added to or multiplied with no upper bound.", "Check against the maximum before the arithmetic, or use a checked operation."),
    "intunder": ("CWE-191", "A number from outside is reduced with no lower bound.", "Check against the minimum before the arithmetic."),
    "signsize": ("CWE-195", "A signed number from outside becomes a size, so a negative value turns huge.", "Reject values below zero, and keep sizes unsigned from the start."),
    "trunc": ("CWE-197", "A wide number is cut to a narrower type.", "Check the range first."),
    "index": ("CWE-129", "A number from outside is an index without both bounds checked.", "Require 0 <= i < length."),
    "loop": ("CWE-606, CWE-400", "Outside input sets how often a loop runs, so it also sets the cost.", "Set an upper bound."),
    "format": ("CWE-134", "Outside input is the format string.", "Pass it as data: printf(\"%s\", text)."),
    "overflow": ("CWE-787", "More is written than the buffer holds.", "Size the copy by the destination."),
    "overread": ("CWE-125", "More is read than the buffer holds.", "Size the copy by the source."),
    "nullderef": ("CWE-476", "A pointer that can be NULL is used.", "Check it before use."),
    "doublefree": ("CWE-415", "Memory is released twice.", "Set the pointer to NULL after the release, and give it one owner."),
    "useafterfree": ("CWE-416", "Memory is used after its release.", "Release it after the last use."),
    "badfree": ("CWE-590", "Memory that did not come from the heap is released.", "Release only what the allocator returned."),
    "mismatch": ("CWE-762", "A resource is released with the wrong function.", "Use the function that matches how it was opened."),
    "wrongclose": ("CWE-404", "A handle is closed with the wrong function.", "Use the function that matches how it was opened."),
    "leak": ("CWE-401", "Memory is lost on a path out of the function.", "Release it on every path, or hand it to a named owner."),
    "handleleak": ("CWE-775", "A file or handle is lost on a path out of the function.", "Close it on every path."),
    "unset": ("CWE-457", "Memory is read before anything was written to it.", "Initialise it."),
}
