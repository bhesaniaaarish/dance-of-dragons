"""Java, JavaScript and TypeScript to a Python `ast` tree. Tolerant: a construct it does not know is
skipped to the next statement, and what cannot be read at all raises SyntaxError, so that the caller
can say the file was not modelled."""
from __future__ import annotations

import ast
import re
from srcmodel import token_rx

TOK = re.compile(r'''(?P<ws>[ \t\r\n\f\ufeff]+|//[^\n]*|/\*.*?(?:\*/|\Z))|(?P<tb>"""(?:\\.|[^\\])*?""")|(?P<str>"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*')|(?P<num>0[xX][\da-fA-F_]+[lLn]?|0[bB][01_]+[lLn]?|0[oO][0-7_]+n?|(?:\d[\d_]*)?\.?\d[\d_]*(?:[eE][+-]?\d+)?[lLfFdDn]?)|(?P<id>[#@]?[A-Za-z_$][\w$]*)|(?P<op>>>>=|\.\.\.|===|!==|\*\*=|<<=|>>=|&&=|\|\|=|\?\?=|=>|->|::|==|!=|<=|>=|&&|\|\||\?\?|\?\.(?!\d)|\+\+|--|\+=|-=|\*=|/=|%=|&=|\|=|\^=|\*\*|<<|[{}()\[\];,.<>=+\-*/%!~&|^?:@#])''', re.S)
ESC = {"n": "\n", "t": "\t", "r": "\r", "0": "\0", "b": "\b", "f": "\f"}
MODS = set("public private protected static final abstract native synchronized transient volatile strictfp default sealed export async declare readonly override".split())
PRIM = set("int long short byte char boolean float double void var".split())
BINP = {"||": 3, "??": 3, "&&": 4, "|": 5, "^": 6, "&": 7, "==": 8, "!=": 8, "===": 8, "!==": 8, "<": 9, ">": 9, "<=": 9, ">=": 9, "instanceof": 9, "in": 9, "<<": 10, ">>": 10, ">>>": 10, "+": 11, "-": 11, "*": 12, "/": 12, "%": 12, "**": 13}
OPS = {"+": ast.Add, "-": ast.Sub, "*": ast.Mult, "/": ast.Div, "%": ast.Mod, "**": ast.Pow, "|": ast.BitOr, "&": ast.BitAnd, "^": ast.BitXor, "<<": ast.LShift, ">>": ast.RShift, ">>>": ast.RShift}
CMPS = {"==": ast.Eq, "===": ast.Eq, "!=": ast.NotEq, "!==": ast.NotEq, "<": ast.Lt, ">": ast.Gt, "<=": ast.LtE, ">=": ast.GtE, "in": ast.In}
ASG = {"=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<=", ">>=", ">>>=", "**=", "&&=", "||=", "??="}
LD = ast.Load()


def unesc(s):
    def f(m):
        c = m.group(1)
        if c[0] == "u":
            try: return chr(int(re.sub(r"[u{}]", "", c), 16))
            except ValueError: return ""
        if c[0] == "x":
            try: return chr(int(c[1:], 16))
            except ValueError: return ""
        return ESC.get(c, c)
    return re.sub(r"\\(u+[0-9a-fA-F]{4}|u\{[0-9a-fA-F]+\}|x[0-9a-fA-F]{2}|.)", f, s, flags=re.S)


class T:
    __slots__ = ("k", "v", "ln", "nl")

    def __init__(self, k, v, ln, nl): self.k, self.v, self.ln, self.nl = k, v, ln, nl

    def __repr__(self): return f"{self.k}:{self.v}@{self.ln}"


def lex(s, js, ln=1):
    if s.startswith("#!"): s = "//" + s[2:]
    out, i, n, nl = [], 0, len(s), False; tk = token_rx(TOK, s)
    while i < n:
        c = s[i]
        if js and c == "`":
            j, parts, buf = i + 1, [], ""
            l0 = ln
            while j < n and s[j] != "`":
                if s[j] == "\\": buf += s[j:j + 2]; j += 2; continue
                if s.startswith("${", j):
                    parts.append(unesc(buf)); buf = ""; d, k = 1, j + 2
                    while k < n and d:
                        if s[k] == "`":
                            k += 1
                            while k < n and s[k] != "`": k += 2 if s[k] == "\\" else 1
                        elif s[k] in "'\"":
                            q = s[k]; k += 1
                            while k < n and s[k] != q: k += 2 if s[k] == "\\" else 1
                        d += (s[k] == "{") - (s[k] == "}") if k < n else 0; k += 1
                    parts.append(lex(s[j + 2:k - 1], js, ln + s.count("\n", i, j))); j = k; continue
                buf += s[j]; j += 1
            parts.append(unesc(buf)); out.append(T("tpl", parts, l0, nl)); nl = False
            ln += s.count("\n", i, j); i = j + 1; continue
        if js and c == "/" and s[i + 1:i + 2] not in ("/", "*") and not (out and out[-1].v == "<") and (not out or out[-1].k == "op" and out[-1].v not in (")", "]", "}") or out[-1].k == "id" and out[-1].v in ("return", "typeof", "case", "in", "of", "delete", "void")):
            m = re.compile(r"/(?:\\.|\[(?:\\.|[^\]\\\n])*\]|[^/\\\n\[])+/[a-z]*").match(s, i)
            if m:
                b = m.group(0); out.append(T("re", b[1:b.rfind("/")], ln, nl)); nl = False; i = m.end(); continue
        m = tk.match(s, i)
        if not m:
            i += 1; continue
        k, v = m.lastgroup, m.group(0)
        if k == "ws": nl = nl or "\n" in v
        else:
            if k == "str":
                b = unesc(v[1:-1]); out.append(T("str", b, ln, nl))
            elif k == "tb":
                if js: out.append(T("str", "", ln, nl)); m = re.compile('""').match(s, i); v = '""'
                else: out.append(T("str", unesc(v[3:-3]), ln, nl))
            elif k == "num":
                t = v.replace("_", "").rstrip("lLn"); t = t if t[:2].lower() == "0x" else t.rstrip("fFdD")
                try: x = int(t, 0) if re.fullmatch(r"0[xXbBoO][\da-fA-F]+|[1-9]\d*|0", t) else int(t, 8) if re.fullmatch(r"0[0-7]+", t) else float(t)
                except ValueError: x = 0
                out.append(T("num", x, ln, nl))
            else: out.append(T(k, v, ln, nl))
            nl = False
        ln += v.count("\n"); i += len(v)
    return out


class P:
    def __init__(self, toks, js): self.t, self.i, self.js, self.end, self.tmp = toks, 0, js, T("eof", "", toks[-1].ln if toks else 1, True), 0

    # ---- tokens
    def pk(self, o=0): return self.t[self.i + o] if 0 <= self.i + o < len(self.t) else self.end
    def nx(self): t = self.pk(); self.i += 1; return t
    def at(self, *v): t = self.pk(); return t.k in ("op", "id") and t.v in v
    def eat(self, *v):
        if self.at(*v): return self.nx()
        return None
    def need(self, v):
        t = self.nx()
        if t.k == "eof" or t.v != v or t.k not in ("op", "id"): raise SyntaxError(f"line {t.ln}: wanted {v}, saw {t.v}")
        return t

    def skip(self, a, b):
        """From an opening bracket to just after its partner."""
        d = 0
        while self.pk().k != "eof":
            t = self.nx()
            if t.k == "op": d += (t.v == a) - (t.v == b)
            if d == 0: return
        raise SyntaxError("unbalanced " + a)

    def N(self, cls, ln, **k):
        n = cls(**k); n.lineno = ln; n.col_offset = 0; n.end_lineno = ln; n.end_col_offset = 0; return n
    def name(self, s, ln): return self.N(ast.Name, ln, id=s, ctx=LD)
    def cst(self, v, ln): return self.N(ast.Constant, ln, value=v, kind=None)
    def attr(self, o, a, ln): return self.N(ast.Attribute, ln, value=o, attr=a, ctx=LD)
    def call(self, f, args, ln, new=False):
        c = self.N(ast.Call, ln, func=f, args=args, keywords=[]); c.is_new = new; return c
    def dotted(self, s, ln):
        p = s.split("."); n = self.name(p[0], ln)
        for x in p[1:]: n = self.attr(n, x, ln)
        return n

    # ---- types
    def generic(self):
        """Skip <...> when it reads as type arguments."""
        if not self.at("<"): return True
        s, d = self.i, 0
        while self.js and self.i - s < 1500:
            t = self.pk()
            if t.k == "op" and t.v in ("(", "[", "{"): self.skip(t.v, {"(": ")", "[": "]", "{": "}"}[t.v]); continue
            self.nx()
            if t.k == "op" and t.v == "<": d += 1
            elif t.k == "op" and t.v == ">": d -= 1
            elif t.k == "eof" or t.k == "op" and t.v in (";", ")", "]", "}", "&&", "||", "+", "++", "--", "==", "===", "!==", "<=", ">="): break
            if d == 0: return True
        if self.js: self.i = s; return False
        while self.i - s < 200:
            t = self.nx()
            if t.k == "op" and t.v == "<": d += 1
            elif t.k == "op" and t.v == ">": d -= 1
            elif t.k == "op" and t.v in ("(", ")", "=>", "{", "}") and self.js: continue
            elif t.k == "eof" or t.k == "op" and t.v not in (",", ".", "?", "&", "[", "]", "@", "|", ":", ";") or t.k == "num": break
            if d == 0: return True
        self.i = s; return False

    def jtype(self):
        """A Java type at this point, or None with the position unchanged."""
        s = self.i
        while self.pk().k == "id" and self.pk().v.startswith("@"): self.annot()
        if self.pk().k != "id" or self.pk().v in ("new", "return", "throw", "if", "else", "instanceof", "this", "super", "case"): self.i = s; return None
        n = self.nx().v
        if not self.generic(): self.i = s; return None
        while self.at(".") and self.pk(1).k == "id":
            self.nx(); n += "." + self.nx().v
            if not self.generic(): self.i = s; return None
        while self.at("[") and self.pk(1).v == "]": self.nx(); self.nx(); n += "[]"
        if self.at("..."): self.nx(); n += "[]"
        return n

    def tstype(self):
        """Skip a TypeScript type, return its text."""
        s, d, cond = self.i, 0, 0
        while True:
            t = self.pk()
            if t.k == "eof": break
            if d == 0 and t.nl and self.i > s and self.pk(-1).v in ("}", ")", "]", ">") and t.v not in ("|", "&", ".", "=>", "extends", "?", ":", "is"): break
            if t.k == "op":
                if t.v in ("(", "[", "{", "<"):
                    if t.v == "{" and d == 0 and self.i > s and self.pk(-1).v not in ("|", "&", ":", "=>", "<", ","): break
                    d += 1
                elif t.v in (")", "]", "}", ">"):
                    if d == 0: break
                    d -= 1
                elif d == 0 and t.v == "?" and any(x.v == "extends" for x in self.t[s:self.i]): cond = cond + 1
                elif d == 0 and t.v == ":" and cond: cond -= 1
                elif d == 0 and t.v in (",", ";", "=", "?"): break
                elif d == 0 and t.v == "=>" and self.pk(-1).v != ")": break
            elif d == 0 and t.nl and self.i > s and self.pk(-1).v not in ("|", "&"): break
            self.nx()
        return " ".join(str(x.v) for x in self.t[s:self.i])

    def annot(self):
        t = self.nx(); s = t.v
        while self.at(".") and self.pk(1).k == "id": self.nx(); s += "." + self.nx().v
        if self.at("("):
            a = self.i; self.skip("(", ")")
            s += "(" + " ".join(repr(x.v) if x.k == "str" else str(x.v) for x in self.t[a + 1:self.i - 1]) + ")"
        return s.lstrip("@")

    # ---- expressions
    def expr(self, p=0): return self.assign() if p <= 1 else self.binary(p)

    def assign(self):
        s = self.i; t = self.pk()
        f = self.arrow()
        if f is not None: return f
        self.i = s
        l = self.binary(2)
        if self.at("?") :
            self.nx(); a = self.assign(); self.need(":"); b = self.assign()
            l = self.N(ast.IfExp, t.ln, test=l, body=a, orelse=b)
        o = self.pk()
        if o.k == "op" and o.v in ASG or o.v == ">" and self.pk(1).v == ">=":
            if o.v == ">": self.nx()
            self.nx(); r = self.assign(); v = o.v
            if v != "=":
                b = v[:-1]
                r = self.N(ast.BinOp, o.ln, left=l, op=OPS[b](), right=r) if b in OPS else self.N(ast.BoolOp, o.ln, op=ast.Or(), values=[l, r]) if b in ("||", "??", "&&") else r
            n = self.N(ast.NamedExpr, o.ln, target=l, value=r); return n
        return l

    def arrow(self):
        """x => ..., (a, b) => ..., x -> ..., async variants, function expressions."""
        ln = self.pk().ln
        if self.js and self.at("async") and (self.pk(1).v in ("function", "(") or self.pk(1).k == "id"): self.nx()
        if self.js and self.at("function"):
            self.nx(); self.eat("*"); nm = self.nx().v if self.pk().k == "id" else "<function>"; self.generic(); return self.fn(nm, ln, [], inline=True)
        op = ("=>",) if self.js else ("->",)
        if self.pk().k == "id" and self.pk(1).v in op and self.pk(1).k == "op":
            a = [self.arg(self.nx().v)]; self.nx(); return self.fbody(a, [], ln)
        if self.js and self.at("<"): self.generic()
        if not self.at("("): return None
        d, j = 0, self.i
        while j < len(self.t) and j - self.i < 4000:
            t = self.t[j]
            if t.k == "op": d += (t.v in "([{" and len(t.v) == 1) - (t.v in ")]}" and len(t.v) == 1)
            j += 1
            if d == 0: break
        q = self.t[j] if j < len(self.t) else self.end
        if not (q.k == "op" and (q.v in op or self.js and q.v == ":" and self.ret_arrow(j))): return None
        a, pre = self.params()
        if self.js and self.eat(":"): self.tstype()
        if not self.eat(*op): return None
        return self.fbody(a, pre, ln)

    def ret_arrow(self, j):
        s = self.i; self.i = j + 1
        try: self.tstype(); return self.at("=>")
        finally: self.i = s

    def fbody(self, a, pre, ln):
        if self.at("{"): b = self.blk()
        else: e = self.assign(); b = [self.N(ast.Return, e.lineno if hasattr(e, "lineno") else ln, value=e)]
        f = self.N(ast.FunctionDef, ln, name="<arrow>", args=self.mkargs(a), body=pre + b or [ast.Pass()], decorator_list=[], returns=None, type_comment=None); f.inline = True; return f

    def arg(self, n, ann=None, notes=(), ln=1):
        a = ast.arg(arg=n, annotation=self.name(ann, ln) if ann else None); a.notes = list(notes); a.lineno = ln; a.col_offset = 0; return a
    def mkargs(self, a):
        va = next((x for x in a if getattr(x, "rest", False)), None)
        return ast.arguments(posonlyargs=[], args=[x for x in a if x is not va], vararg=va, kwonlyargs=[], kw_defaults=[], kwarg=None, defaults=[x.dflt for x in a if getattr(x, "dflt", None) is not None] if all(getattr(x, "dflt", None) is not None for x in a[next((i for i, y in enumerate(a) if getattr(y, "dflt", None) is not None), 0):]) else [])

    def params(self):
        """( ... ) as (args, statements that unpack patterns)."""
        self.need("("); out, pre = [], []
        while not self.at(")"):
            notes = []
            while self.pk().k == "id" and (self.pk().v.startswith("@") or self.pk().v in MODS and self.pk(1).k == "id"):
                notes.append(self.annot() if self.pk().v.startswith("@") else self.nx().v)
            ln = self.pk().ln
            if self.js:
                rest = bool(self.eat("..."))
                if self.at("{", "["):
                    self.tmp += 1; n = f"__p{self.tmp}"; pre += self.unpack(self.name(n, ln), ln)
                else: n = self.nx().v
                self.eat("?"); ann = self.tstype() if self.eat(":") else None
                a = self.arg(n, None, notes, ln); a.rest = rest
                if ann: a.annotation = self.name(ann, ln)
                if self.eat("="): a.dflt = self.assign()
            else:
                ty = self.jtype()
                if ty is None: raise SyntaxError(f"line {ln}: parameter")
                if self.pk().k == "id" and self.pk().v not in (",", ")"): n = self.nx().v
                else: n, ty = ty, None                                   # lambda parameter without a type
                while self.at("["): self.nx(); self.eat("]")
                a = self.arg(n, ty, notes, ln)
            out.append(a)
            if not self.eat(","): break
        self.need(")"); return out, pre

    def unpack(self, src, ln):
        """{a, b: c, ...r} or [a, b] as assignments from src."""
        out = []
        if self.eat("["):
            i = 0
            while not self.at("]"):
                if self.eat(","): i += 1; continue
                if self.eat("..."): out += self.unpack1(src, ln); continue
                out += self.unpack1(self.N(ast.Subscript, ln, value=src, slice=self.cst(i, ln), ctx=LD), ln)
            self.need("]"); return out
        self.need("{")
        while not self.at("}"):
            if self.eat("..."): out += self.unpack1(src, ln)
            else:
                if self.eat("["): self.assign(); self.need("]"); k = "?"
                else: k = str(self.nx().v)
                v = self.attr(src, k, ln)
                if self.eat(":"): out += self.unpack1(v, ln)
                else:
                    if self.eat("="): self.assign()
                    out.append(self.N(ast.Assign, ln, targets=[self.name(k, ln)], value=v))
            if not self.eat(","): break
        self.need("}"); return out

    def unpack1(self, v, ln):
        if self.at("{", "["): r = self.unpack(v, ln)
        else: r = [self.N(ast.Assign, ln, targets=[self.name(str(self.nx().v), ln)], value=v)]
        if self.eat("="): self.assign()
        return r

    def binary(self, p):
        l = self.unary()
        while True:
            t = self.pk()
            if t.k not in ("op", "id"): return l
            o = t.v
            if self.js and o in ("as", "satisfies") and t.k == "id" and not t.nl: self.nx(); self.tstype_as(); continue
            if o == ">" and self.pk(1).k == "op" and self.pk(1).v in (">", ">=") and not self.pk(1).nl:
                n = 3 if self.pk(1).v == ">" and self.pk(2).v == ">" else 2
                if self.pk(1).v == ">=": return l
                if BINP[">>"] < p: return l
                self.i += n; r = self.binary(BINP[">>"] + 1); l = self.N(ast.BinOp, t.ln, left=l, op=ast.RShift(), right=r); continue
            q = BINP.get(o)
            if q is None or q < p or t.k == "id" and o not in ("instanceof", "in"): return l
            self.nx()
            if o == "instanceof" and not self.js:
                self.eat("final"); ty = self.jtype()
                if self.pk().k == "id" and not self.at("instanceof"): self.nx()
                l = self.call(self.name("isinstance", t.ln), [l, self.name({"String": "str"}.get(ty, ty or "?"), t.ln)], t.ln); continue
            r = self.binary(q + (0 if o == "**" else 1))
            if o in ("&&", "||", "??"): l = self.N(ast.BoolOp, t.ln, op=ast.And() if o == "&&" else ast.Or(), values=[l, r])
            elif o in CMPS: l = self.N(ast.Compare, t.ln, left=l, ops=[CMPS[o]()], comparators=[r])
            elif o == "instanceof": l = self.call(self.name("isinstance", t.ln), [l, r], t.ln)
            else: l = self.N(ast.BinOp, t.ln, left=l, op=OPS[o](), right=r)

    def tstype_as(self):
        while self.at("readonly", "keyof", "typeof", "unique", "infer", "new"): self.nx()
        if self.pk().k == "id":
            self.nx(); self.generic()
            while self.at(".") and self.pk(1).k == "id": self.nx(); self.nx(); self.generic()
        elif self.at("{"): self.skip("{", "}")
        elif self.at("["): self.skip("[", "]")
        elif self.at("("):
            self.skip("(", ")")
            if self.eat("=>"): self.tstype_as()
        else: self.nx()
        while self.at("[") and not self.pk().nl: self.skip("[", "]")
        while self.at("|", "&"): self.nx(); self.tstype_as()

    def unary(self):
        t = self.pk()
        if t.k == "op" and t.v in ("!", "-", "+", "~"):
            self.nx(); return self.N(ast.UnaryOp, t.ln, op={"!": ast.Not, "-": ast.USub, "+": ast.UAdd, "~": ast.Invert}[t.v](), operand=self.unary())
        if t.k == "op" and t.v in ("++", "--"):
            self.nx(); x = self.unary(); return self.N(ast.NamedExpr, t.ln, target=x, value=self.N(ast.BinOp, t.ln, left=x, op=ast.Add(), right=self.cst(1 if t.v == "++" else -1, t.ln)))
        if t.k == "id" and self.js and t.v in ("typeof", "void", "delete"): self.nx(); self.unary(); return self.call(self.name(t.v, t.ln), [], t.ln)
        if t.k == "id" and self.js and t.v == "await": self.nx(); return self.N(ast.Await, t.ln, value=self.unary())
        if t.k == "id" and self.js and t.v == "yield": self.nx(); self.eat("*"); return self.assign() if not self.at(")", ";", "}", ",") else self.cst(None, t.ln)
        if not self.js and t.v == "(" and t.k == "op":
            s = self.i; self.nx(); ty = self.jtype()
            while ty and self.at("&"): self.nx(); self.jtype()
            if ty and self.at(")"):
                self.nx(); q = self.pk(); prim = ty in PRIM
                if q.k in ("id", "str", "num", "tb") and q.v not in ("instanceof",) or q.k == "op" and q.v in ("(", "!", "~", "{") or prim and q.v in ("-", "+"):
                    a = self.arrow2(); x = a if a is not None else self.unary()
                    return self.call(self.name("int" if ty in ("int", "long", "short") else "float", t.ln), [x], t.ln) if ty in ("int", "long", "short", "float", "double") else x
            self.i = s
        return self.postfix(self.primary())

    def arrow2(self):
        s = self.i; f = self.arrow()
        if f is None: self.i = s
        return f

    def args(self):
        self.need("("); out = []
        while not self.at(")"):
            ln = self.pk().ln
            if self.eat("..."): out.append(self.N(ast.Starred, ln, value=self.assign(), ctx=LD))
            else: out.append(self.assign())
            if not self.eat(","): break
        self.need(")"); return out

    def postfix(self, e):
        while True:
            t = self.pk()
            if t.k == "tpl" and self.js: self.nx(); e = self.call(e, [self.tpl(t)], t.ln); continue
            if t.k != "op": return e
            if t.v in (".", "?."):
                self.nx()
                if self.js and t.v == "?." and self.at("("): e = self.call(e, self.args(), t.ln); continue
                if self.js and t.v == "?." and self.at("["): continue
                if not self.js and self.at("<"): self.generic()
                n = self.nx()
                if n.k != "id": raise SyntaxError(f"line {n.ln}: member name")
                if n.v == "new": self.i -= 1; e = self.primary(); continue
                e = self.attr(e, n.v, n.ln)
            elif t.v == "(": e = self.call(e, self.args(), getattr(e, "lineno", t.ln))
            elif t.v == "[":
                self.nx()
                if self.at("]"): self.nx(); continue
                k = self.expr(); self.need("]"); e = self.N(ast.Subscript, t.ln, value=e, slice=k, ctx=LD)
            elif t.v in ("++", "--") and not t.nl:
                self.nx(); e = self.N(ast.NamedExpr, t.ln, target=e, value=self.N(ast.BinOp, t.ln, left=e, op=ast.Add(), right=self.cst(1 if t.v == "++" else -1, t.ln)))
            elif t.v == "!" and self.js and not t.nl and (self.pk(1).k in ("op", "eof") and self.pk(1).v not in ("=", "!") or self.pk(1).nl or self.pk(1).v == "="): self.nx()
            elif t.v == "::": self.nx(); e = self.attr(e, self.nx().v, t.ln)
            elif t.v == "<" and self.js:
                s = self.i
                if self.generic() and self.at("("): continue
                self.i = s; return e
            else: return e

    def tpl(self, t):
        vs = []
        for i, x in enumerate(t.v):
            if i % 2 == 0:
                if x: vs.append(self.cst(x, t.ln))
            elif x: vs.append(self.N(ast.FormattedValue, x[0].ln, value=P(x, True).expr(), conversion=-1, format_spec=None))
        return self.N(ast.JoinedStr, t.ln, values=vs) if any(isinstance(v, ast.FormattedValue) for v in vs) else self.cst("".join(v.value for v in vs), t.ln)

    def primary(self):
        t = self.nx(); ln = t.ln
        if t.k in ("str", "num"): return self.cst(t.v, ln)
        if t.k == "tpl": return self.tpl(t)
        if t.k == "re": return self.cst(t.v, ln)
        if t.k == "id":
            if t.v in ("true", "false"): return self.cst(t.v == "true", ln)
            if t.v in ("null", "undefined"): return self.cst(None, ln)
            if t.v == "new": return self.new(ln)
            if t.v == "switch" and not self.js: self.i -= 1; return self.sw_expr()
            if self.js and t.v == "class":
                self.i -= 1; c = self.klass([]); return self.name(c.name, ln)
            if not self.js and t.v in PRIM and self.at("[", "."):
                while self.at("["): self.nx(); self.eat("]")
            return self.name(t.v, ln)
        if t.v == "(":
            e = self.expr()
            while self.eat(","): e = self.expr()
            if self.js and self.eat(":"): self.tstype()
            self.need(")"); return e
        if t.v == "[":
            xs = []
            while not self.at("]"):
                if self.eat(","): continue
                if self.eat("..."): xs.append(self.N(ast.Starred, ln, value=self.assign(), ctx=LD))
                else: xs.append(self.assign())
                if not self.eat(","): break
            self.need("]"); return self.N(ast.List, ln, elts=xs, ctx=LD)
        if t.v == "{" : return self.obj(ln) if self.js else self.arr(ln)
        if t.v == "@" : self.nx(); return self.primary()
        if self.js and t.v == "<" and (self.pk().k == "id" or self.at(">")): return self.jsx(ln)
        raise SyntaxError(f"line {ln}: unexpected {t.v!r}")

    def jsx(self, ln):
        """An element as a call that holds its expressions. Raw HTML becomes a call to __html__."""
        kids = []
        while self.pk().k == "id" or self.at(".", "-", ":"):
            if self.pk().k == "id" and self.pk(-1).v not in ("<", ".", "-", ":"): break
            self.nx()
        if self.at("<"): self.generic()
        while not self.at(">", "/"):
            t = self.nx()
            if t.k == "eof": raise SyntaxError("element")
            if t.v == "{" and t.k == "op":
                self.eat("..."); kids.append(self.assign()); self.need("}"); continue
            if self.eat("="):
                if self.eat("{"):
                    v = self.assign(); self.need("}")
                    if t.v == "dangerouslySetInnerHTML" and isinstance(v, ast.Dict): v = self.call(self.name("__html__", t.ln), v.values, t.ln)
                    kids.append(v)
                else: self.nx()
        if self.eat("/"): self.need(">"); return self.call(self.name("__jsx__", ln), kids, ln)
        self.need(">")
        while True:
            if self.at("<") and self.pk(1).v == "/":
                while not self.at(">"):
                    if self.nx().k == "eof": raise SyntaxError("element")
                self.nx(); return self.call(self.name("__jsx__", ln), kids, ln)
            if self.at("<"): self.nx(); kids.append(self.jsx(ln))
            elif self.at("{"):
                self.nx()
                if not self.at("}"): self.eat("..."); kids.append(self.assign())
                self.need("}")
            elif self.nx().k == "eof": raise SyntaxError("element")

    def arr(self, ln):
        xs = []
        while not self.at("}"):
            xs.append(self.arr(self.nx().ln) if self.at("{") else self.assign())
            if not self.eat(","): break
        self.need("}"); return self.N(ast.List, ln, elts=xs, ctx=LD)

    def obj(self, ln):
        ks, vs = [], []
        while not self.at("}"):
            if self.eat("..."): ks.append(None); vs.append(self.assign())
            else:
                while self.at("async", "get", "set", "*") and self.pk(1).v not in (":", ",", "}", "("): self.nx()
                k = self.nx()
                if k.v == "[" and k.k == "op": key = self.assign(); self.need("]")
                else: key = self.cst(k.v, k.ln)
                if self.at("(", "<"): self.generic(); v = self.fn(str(k.v), k.ln, [], inline=True)
                elif self.eat(":"): v = self.assign()
                else:
                    v = self.name(str(k.v), k.ln)
                    if self.eat("="): self.assign()
                ks.append(key); vs.append(v)
            if not self.eat(","): break
        self.need("}"); return self.N(ast.Dict, ln, keys=ks, values=vs)

    def new(self, ln):
        if self.js:
            if self.at("("): self.nx(); f = self.expr(); self.need(")")
            else:
                f = self.name(self.nx().v, ln)
                while self.at(".") : self.nx(); f = self.attr(f, self.nx().v, ln)
            self.generic(); return self.call(f, self.args() if self.at("(") else [], ln, True)
        ty = self.jtype() or "Object"
        if ty.endswith("[]"):
            if self.at("{"): self.nx(); return self.arr(ln)
            return self.N(ast.List, ln, elts=[], ctx=LD)
        if self.at("["):
            sz = []
            while self.at("["):
                self.nx()
                if not self.at("]"): sz.append(self.expr())
                self.need("]")
            return self.call(self.name("__newarray__", ln), sz, ln, True)
        c = self.call(self.dotted(ty, ln), self.args() if self.at("(") else [], ln, True)
        if self.at("{"): c.body_class = self.cbody(ty, [ty], [], ln)
        return c

    def sw_expr(self):
        ln = self.nx().ln; self.need("("); self.expr(); self.need(")"); self.need("{"); out = []
        while not self.eat("}"):
            if self.eat("case"):
                while not self.at("->", ":"): self.binary(2); self.eat(",")
            else: self.need("default")
            if self.eat("->"):
                if self.at("{"): self.skip("{", "}")
                elif self.eat("throw"): self.expr(); self.eat(";")
                else: out.append(self.expr()); self.eat(";")
            else:
                self.need(":")
                while not self.at("case", "default", "}"):
                    if self.eat("yield"): out.append(self.expr()); self.eat(";")
                    else: self.stmt()
        r = out[0] if out else self.cst(None, ln)
        for x in out[1:]: r = self.N(ast.IfExp, ln, test=self.name("__unknown__", ln), body=r, orelse=x)
        return r

    # ---- statements
    def blk(self):
        self.need("{"); out = []
        while not self.at("}"):
            if self.pk().k == "eof": raise SyntaxError("end of file in a block")
            out += self.safe()
        self.need("}"); return out

    def body(self):
        b = self.blk() if self.at("{") else [x for x in self.stmt() if x is not None]; return b or [self.N(ast.Pass, self.pk().ln)]

    def safe(self):
        """One statement; on a surprise skip to the next one and keep going."""
        s = self.i
        try: return [x for x in self.stmt() if x is not None]
        except (SyntaxError, IndexError) as e:
            self.bad = getattr(self, "bad", 0) + 1
            if self.bad > 40 + len(self.t) // 400: raise SyntaxError(str(e)) from e
            self.i = s; d = 0
            while self.pk().k != "eof":
                t = self.pk()
                if t.k == "op":
                    if t.v in ("(", "[", "{"): d += 1
                    elif t.v in (")", "]", "}"):
                        if d == 0 and t.v == "}": return []
                        d -= 1
                        if d == 0 and t.v == "}": self.nx(); return []
                    elif t.v == ";" and d <= 0: self.nx(); return []
                self.nx()
            return []

    def semi(self): self.eat(";")

    def expr_stmt(self, e, ln):
        if isinstance(e, ast.NamedExpr):
            t = e.target
            if self.js and isinstance(t, ast.Attribute):
                q = ast.unparse(t)
                if re.fullmatch(r"(?:module\.)?exports\.\w+", q): t = self.name(t.attr, ln)
                elif q == "module.exports": t = self.name("default", ln)
            if isinstance(t, (ast.List, ast.Dict)):
                return []
            return [self.N(ast.Assign, ln, targets=[t], value=e.value)]
        return [self.N(ast.Expr, ln, value=e)]

    def stmt(self):
        t = self.pk(); ln = t.ln; v = t.v if t.k in ("op", "id") else None
        if v == ";": self.nx(); return []
        if v == "{" : return self.blk()
        if t.k == "id":
            if v.startswith("@") or v in MODS and not (self.js and v in ("default", "async", "static", "declare", "readonly", "override", "final") and self.pk(1).k == "op" and self.pk(1).v in ("=", ".", "(", ";", ",", "=>")):
                r = self.decl()
                if r is not None: return r
            if v in ("class", "interface", "enum") or v == "record" and self.pk(1).k == "id" and self.pk(2).v in ("(", "<") or self.js and v == "abstract": return [self.klass([])]
            if v == "if":
                self.nx(); self.need("("); c = self.comma(); self.need(")"); a = self.body(); b = []
                if self.eat("else"): b = self.body()
                return [self.N(ast.If, ln, test=c, body=a, orelse=b)]
            if v == "while":
                self.nx(); self.need("("); c = self.comma(); self.need(")"); return [self.N(ast.While, ln, test=c, body=self.body(), orelse=[])]
            if v == "do":
                self.nx(); b = self.body(); self.need("while"); self.need("("); c = self.comma(); self.need(")"); self.semi()
                once = self.N(ast.For, ln, target=self.name("__once__", ln), iter=self.N(ast.List, ln, elts=[self.cst(0, ln)], ctx=LD), body=b, orelse=[], type_comment=None)
                return [once] + ([] if isinstance(c, ast.Constant) and not c.value else [self.N(ast.While, ln, test=c, body=b, orelse=[])])
            if v == "for": return self.for_()
            if v == "switch": return self.switch()
            if v == "try": return self.try_()
            if v == "return":
                self.nx(); e = None
                if not self.at(";", "}") and not (self.js and self.pk().nl) and self.pk().k != "eof": e = self.comma()
                self.semi(); return [self.N(ast.Return, ln, value=e)]
            if v == "throw": self.nx(); e = self.expr(); self.semi(); return [self.N(ast.Raise, ln, exc=e, cause=None)]
            if v in ("break", "continue"):
                self.nx()
                if self.pk().k == "id" and not self.pk().nl and not self.at("case", "default"): self.nx()
                self.semi(); return [self.N(ast.Break if v == "break" else ast.Continue, ln)]
            if v == "yield" and not self.js: self.nx(); e = self.expr(); self.semi(); return [self.N(ast.Expr, ln, value=e)]
            if v == "synchronized": self.nx(); self.need("("); self.expr(); self.need(")"); return self.blk()
            if v == "assert" and not self.js:
                self.nx(); e = self.expr()
                if self.eat(":"): self.expr()
                self.semi(); return [self.N(ast.Expr, ln, value=e)]
            if v == "package":
                while not self.eat(";"): self.nx()
                return []
            if v == "import" and self.pk(1).v not in ("(", "."): return self.imp()
            if self.js and v in ("var", "let", "const"):
                if v == "const" and self.pk(1).v == "enum": self.nx(); return [self.klass([])]
                self.nx(); r = self.vars_js(); self.semi(); return r
            if self.js and v == "function" or self.js and v == "async" and self.pk(1).v == "function":
                self.eat("async"); self.nx(); self.eat("*"); n = self.nx().v; self.generic(); return [self.fn(n, ln, [])]
            if self.js and v in ("type", "namespace", "module", "declare") and self.pk(1).k == "id" and not self.pk(1).nl:
                self.nx(); self.nx(); self.generic()
                if self.at("{"): return self.blk() if v in ("namespace", "module") else (self.skip("{", "}"), [])[1]
                if self.eat("="): self.tstype()
                self.semi(); return []
            if self.pk(1).k == "op" and self.pk(1).v == ":" and self.pk(2).v != ":" and v not in ("default", "case"): self.nx(); self.nx(); return self.stmt()
            if not self.js:
                r = self.local(ln)
                if r is not None: return r
        e = self.comma(); self.semi(); return self.expr_stmt(e, ln)

    def comma(self):
        e = self.expr()
        while self.eat(","): e = self.expr()
        return e

    def local(self, ln):
        """Type name = value, name2 ...; or None when this is not a declaration."""
        s = self.i; self.eat("final"); ty = self.jtype()
        if ty is None or self.pk().k != "id" or self.pk(1).v not in ("=", ";", ",", ":", "[", ")") or self.pk().v in ("instanceof",): self.i = s; return None
        out = []
        while True:
            n = self.nx(); t2 = ty
            while self.at("["): self.nx(); self.need("]"); t2 += "[]"
            val = None
            if self.eat("="): val = self.arr(self.nx().ln) if self.at("{") else self.assign()
            out.append(self.N(ast.AnnAssign, n.ln, target=self.name(n.v, n.ln), annotation=self.name(t2, n.ln), value=val, simple=1))
            if not self.eat(","): break
        self.semi(); return out

    def vars_js(self):
        out = []
        while True:
            ln = self.pk().ln
            if self.at("{", "["):
                self.tmp += 1; tmp = self.name(f"__v{self.tmp}", ln); un = self.unpack(tmp, ln)
                if self.eat(":"): self.tstype()
                if self.eat("="): out.append(self.N(ast.Assign, ln, targets=[tmp], value=self.assign()))
                out += un
            else:
                n = self.nx(); self.eat("!")
                if self.eat(":"): self.tstype()
                val = self.assign() if self.eat("=") else self.cst(None, ln)
                if isinstance(val, ast.FunctionDef) and val.name in ("<arrow>", "<function>"): val.name = n.v
                out.append(self.N(ast.Assign, ln, targets=[self.name(n.v, ln)], value=val))
            if not self.eat(","): return out

    def for_(self):
        ln = self.nx().ln; self.eat("await"); self.need("("); s = self.i
        if self.js:
            self.eat("var", "let", "const"); pre = []; tgt = None
            if self.at("{", "["): self.tmp += 1; n = f"__f{self.tmp}"; pre = self.unpack(self.name(n, ln), ln); tgt = n
            elif self.pk().k == "id" and self.pk(1).v in ("of", "in"): tgt = self.nx().v
            if tgt and self.at("of", "in"):
                kind = self.nx().v; it = self.expr(); self.need(")")
                it = it if kind == "of" else self.call(self.attr(self.name("Object", ln), "keys", ln), [it], ln)
                return [self.N(ast.For, ln, target=self.name(tgt, ln), iter=it, body=pre + self.body(), orelse=[], type_comment=None)]
            self.i = s
            init = (self.nx(), self.vars_js())[1] if self.at("var", "let", "const") else [] if self.at(";") else self.expr_stmt(self.comma(), ln)
        else:
            self.eat("final"); ty = self.jtype()
            if ty and self.pk().k == "id" and self.pk(1).v == ":":
                n = self.nx().v; self.nx(); it = self.expr(); self.need(")")
                return [self.N(ast.For, ln, target=self.name(n, ln), iter=it, body=self.body(), orelse=[], type_comment=None)]
            self.i = s
            init = [] if self.at(";") else None
            if init is None:
                init = self.local(ln)
                if init is not None: self.i -= 1 if self.pk(-1).v == ";" else 0
                else:
                    init = self.expr_stmt(self.expr(), ln)
                    while self.eat(","): init += self.expr_stmt(self.expr(), ln)
        self.need(";"); c = self.cst(True, ln) if self.at(";") else self.comma(); self.need(";"); up = []
        while not self.at(")"):
            up += self.expr_stmt(self.expr(), ln)
            if not self.eat(","): break
        self.need(")"); return init + [self.N(ast.While, ln, test=c, body=self.body() + up, orelse=[])]

    def switch(self):
        ln = self.nx().ln; self.need("("); s = self.expr(); self.need(")"); self.need("{"); groups = []
        while not self.eat("}"):
            pats, dflt = [], False
            while self.at("case", "default"):
                if self.nx().v == "default": dflt = True
                else:
                    pats.append(self.binary(2))
                    while self.eat(","): pats.append(self.binary(2)) if not self.at("default") else (self.nx(), None)
                if self.eat("->"):
                    b = self.blk() if self.at("{") else self.stmt(); groups.append((pats, dflt, b + [self.N(ast.Break, ln)])); pats = None; break
                self.need(":")
            if pats is None: continue
            b = []
            while not self.at("case", "default", "}"): b += self.safe()
            groups.append((pats, dflt, b))
        cases, last = [], None
        for i, (pats, dflt, _) in enumerate(groups):
            body = []
            for _, _, b in groups[i:]:
                body += b
                if b and isinstance(b[-1], (ast.Break, ast.Return, ast.Raise, ast.Continue)): break
            if body and isinstance(body[-1], ast.Break): body = body[:-1]
            body = [x for x in body if not isinstance(x, ast.Break)] or [self.N(ast.Pass, ln)]
            if dflt: last = ast.match_case(pattern=self.N(ast.MatchAs, ln, pattern=None, name=None), guard=None, body=body)
            if pats:
                ps = [self.N(ast.MatchValue, ln, value=p) for p in pats]
                cases.append(ast.match_case(pattern=ps[0] if len(ps) == 1 else self.N(ast.MatchOr, ln, patterns=ps), guard=None, body=body))
        return [self.N(ast.Match, ln, subject=s, cases=cases + ([last] if last else []))]

    def try_(self):
        ln = self.nx().ln; pre = []
        if self.at("("):
            self.nx()
            while not self.at(")"):
                r = self.local(ln) if not self.js else None
                if r is None: self.expr()
                else: pre += r
                self.eat(";")
            self.need(")")
        b = self.blk(); hs, fin = [], []
        while self.eat("catch"):
            n = None
            if self.eat("("):
                if self.js:
                    n = self.nx().v if self.pk().k == "id" else (self.unpack(self.name("_", ln), ln), None)[1]
                    if self.eat(":"): self.tstype()
                else:
                    self.eat("final"); self.jtype()
                    while self.eat("|"): self.jtype()
                    n = self.nx().v
                self.need(")")
            hs.append(self.N(ast.ExceptHandler, ln, type=None, name=n, body=self.blk() or [self.N(ast.Pass, ln)]))
        if self.eat("finally"): fin = self.blk()
        return [self.N(ast.Try, ln, body=pre + b or [self.N(ast.Pass, ln)], handlers=hs, orelse=[], finalbody=fin)]

    def imp(self):
        ln = self.nx().ln
        if not self.js:
            self.eat("static"); p = [self.nx().v]
            while self.eat("."): p.append(self.nx().v)
            self.semi()
            if p[-1] == "*": return []
            return [self.N(ast.ImportFrom, ln, module=".".join(p[:-1]), names=[ast.alias(name=p[-1], asname=None)], level=0)]
        self.eat("type"); out, names = [], []
        def mod(s): return re.sub(r"\.(?:m|c)?[jt]sx?$", "", re.sub(r"^node:", "", s)).strip("./").replace("../", "").replace("/", ".") or "index"
        if self.pk().k == "str": m = mod(self.nx().v); self.semi(); return [self.N(ast.Import, ln, names=[ast.alias(name=m, asname=None)])]
        dflt = star = None
        while not self.at("from"):
            if self.eat("*"): self.need("as"); star = self.nx().v
            elif self.eat("{"):
                while not self.at("}"):
                    self.eat("type") if self.pk(1).k == "id" and self.pk(1).v != "as" else None
                    a = self.nx().v; b = self.nx().v if self.eat("as") else None; names.append(ast.alias(name=a, asname=b))
                    if not self.eat(","): break
                self.need("}")
            elif self.pk().k == "id": dflt = self.nx().v
            self.eat(",")
            if self.pk().k == "eof": raise SyntaxError("import")
        self.need("from"); m = mod(str(self.nx().v)); self.semi()
        if self.at("with", "assert") : self.nx(); self.skip("{", "}")
        for x in (dflt, star):
            if x: out.append(self.N(ast.Import, ln, names=[ast.alias(name=m, asname=x)]))
        if names: out.append(self.N(ast.ImportFrom, ln, module=m, names=names, level=0))
        return out

    # ---- declarations
    def decl(self):
        """Annotations and modifiers, then a class, method, field or exported thing."""
        s, notes, ln = self.i, [], self.pk().ln
        while self.pk().k == "id" and (self.pk().v.startswith("@") or self.pk().v in MODS):
            if self.pk().v.startswith("@") and self.pk().v != "@interface": notes.append(self.annot())
            elif self.pk().v == "@interface": self.nx(); self.nx(); self.skip("{", "}"); return []
            else: notes.append(self.nx().v)
            if len(notes) > 80: raise SyntaxError("too many modifiers")
        if self.at("class", "interface", "enum", "record", "abstract"): return [self.klass(notes)]
        if self.js:
            if self.at("function", "async"): self.eat("async"); self.need("function"); self.eat("*"); n = self.nx().v if self.pk().k == "id" else "default"; self.generic(); return [self.fn(n, ln, notes)]
            if "export" in notes:
                if self.at("*") or self.at("{"):
                    while not self.at(";") and self.pk().k != "eof" and not (self.pk().nl and self.pk(-1).k == "str"): self.nx()
                    self.semi(); return []
                if "default" in notes: e = self.assign(); self.semi(); return [self.N(ast.Assign, ln, targets=[self.name("default", ln)], value=e)]
                if self.eat("="): self.expr(); self.semi(); return []
                return self.stmt()
            self.i = s; return None
        r = self.local(ln)
        if r is not None: return r
        self.i = s; return None

    def fn(self, name, ln, notes, inline=False):
        a, pre = self.params()
        if self.js and self.eat(":"): self.tstype()
        if not self.js:
            while self.at("["): self.nx(); self.need("]")
            if self.eat("throws"):
                self.jtype()
                while self.eat(","): self.jtype()
        if not self.at("{"): self.semi(); return None
        f = self.N(ast.FunctionDef, ln, name=name, args=self.mkargs(a), body=pre + self.blk() or [self.N(ast.Pass, ln)], decorator_list=[self.name(x, ln) for x in notes], returns=None, type_comment=None)
        f.inline = inline; return f

    def klass(self, notes):
        ln = self.pk().ln; self.eat("abstract"); kind = self.nx().v; name = self.nx().v if self.pk().k == "id" and not self.at("extends") else "<anon>"; self.generic(); bases = []; extra = []
        if kind == "record":
            a, _ = self.params(); extra = [self.N(ast.AnnAssign, ln, target=self.name(x.arg, ln), annotation=x.annotation or self.name("Object", ln), value=None, simple=1) for x in a]
        while self.at("extends", "implements", "permits"):
            self.nx()
            while True:
                if self.js: b = self.nx().v; self.generic()
                else: b = self.jtype() or self.nx().v
                while self.js and self.at("."): self.nx(); b += "." + self.nx().v
                if self.js and self.at("("): self.skip("(", ")")
                bases.append(b)
                if not self.eat(","): break
        if kind == "enum" or self.js and kind == "interface":
            if kind == "enum" and not self.js:
                self.need("{"); d = 0
                while not (d == 0 and self.at(";", "}")):
                    t = self.nx()
                    if t.k == "eof": raise SyntaxError("enum")
                    if t.k == "op": d += (t.v in ("(", "{", "[")) - (t.v in (")", "}", "]"))
                if self.eat("}"): return self.N(ast.ClassDef, ln, name=name, bases=[], keywords=[], body=[self.N(ast.Pass, ln)], decorator_list=[])
                self.i -= 0; self.nx(); return self.cbody(name, bases, notes, ln, opened=True)
            self.skip("{", "}"); return self.N(ast.ClassDef, ln, name=name, bases=[], keywords=[], body=[self.N(ast.Pass, ln)], decorator_list=[])
        return self.cbody(name, bases, notes, ln, extra=extra)

    def cbody(self, name, bases, notes, ln, opened=False, extra=()):
        if not opened: self.need("{")
        out = list(extra); simple = name.split(".")[-1]
        while not self.at("}"):
            if self.pk().k == "eof": raise SyntaxError("end of file in a class")
            s = self.i
            try: out += self.member(simple)
            except (SyntaxError, IndexError):
                self.bad = getattr(self, "bad", 0) + 1
                if self.bad > 40 + len(self.t) // 400: raise
                self.i = s; d = 0
                while self.pk().k != "eof":
                    t = self.pk()
                    if d == 0 and t.k == "op" and t.v == "}": break
                    self.nx()
                    if t.k == "op":
                        d += (t.v in ("(", "{", "[")) - (t.v in (")", "}", "]"))
                        if d == 0 and t.v in (";", "}"): break
        self.need("}")
        return self.N(ast.ClassDef, ln, name=simple, bases=[self.name(re.sub(r"[^\w.]", "", b) or "Object", ln) for b in bases], keywords=[], body=out or [self.N(ast.Pass, ln)], decorator_list=[self.name(x, ln) for x in notes])

    def member(self, cname):
        if self.eat(";"): return []
        notes, ln = [], self.pk().ln
        while self.pk().k == "id" and (self.pk().v.startswith("@") or self.pk().v in MODS and not (self.js and self.pk(1).v in ("(", "=", ";", ":"))):
            if self.pk().v == "@interface": self.nx(); self.nx(); self.skip("{", "}"); return []
            notes.append(self.annot() if self.pk().v.startswith("@") else self.nx().v)
        ln = self.pk().ln
        if self.at("{"): return [x for x in self.blk() if isinstance(x, (ast.Assign, ast.AnnAssign))]
        if self.at("class", "interface", "enum") and self.pk(1).k == "id" or self.at("record") and self.pk(1).k == "id" and self.pk(2).v in ("(", "<"): return [self.klass(notes)]
        if self.js:
            while self.at("get", "set", "async", "*") and self.pk(1).v not in ("(", "=", ";", ":"): self.nx()
            k = self.nx()
            if k.v == "[" and k.k == "op": self.assign(); self.need("]"); n = "?"
            else: n = str(k.v)
            self.eat("?", "!")
            if self.at("(", "<"):
                self.generic(); f = self.fn("__init__" if n == "constructor" else n, ln, notes); return [f] if f else []
            if self.eat(":"): self.tstype()
            v = self.assign() if self.eat("=") else self.cst(None, ln); self.semi()
            if isinstance(v, ast.FunctionDef): v.name = n; v.inline = False; return [v]
            return [self.N(ast.Assign, ln, targets=[self.name(n, ln)], value=v)]
        self.generic()
        if self.pk().v == cname and self.pk(1).v == "(": self.nx(); f = self.fn("__init__", ln, notes); return [f] if f else []
        if self.pk().v == cname and self.at(cname) and self.pk(1).v == "{": self.nx(); return self.blk()
        ty = self.jtype()
        if ty is None: raise SyntaxError(f"line {ln}: member")
        if self.pk(1).v == "(": n = self.nx().v; f = self.fn(n, ln, notes); return [f] if f else []
        out = []
        while True:
            n = self.nx(); t2 = ty
            while self.at("["): self.nx(); self.need("]"); t2 += "[]"
            v = None
            if self.eat("="): v = self.arr(self.nx().ln) if self.at("{") else self.assign()
            out.append(self.N(ast.AnnAssign, n.ln, target=self.name(n.v, n.ln), annotation=self.name(t2, n.ln), value=v, simple=1))
            if not self.eat(","): break
        self.semi(); return out


def parse(text, lang):
    p = P(lex(text, lang == "js"), lang == "js"); out = []
    while p.pk().k != "eof":
        i = p.i; out += p.safe()
        if p.i == i: p.nx()
    m = ast.Module(body=out, type_ignores=[]); m.skipped = getattr(p, "bad", 0); return m
