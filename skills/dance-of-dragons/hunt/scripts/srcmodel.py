"""Source model shared by the rule modules: comment and string blanking, function
splitting, call and argument parsing. Standard library only. Offsets are preserved in
every view, so a match in one view can be read in another."""
from __future__ import annotations

import bisect
import functools
import re

C_TOK = re.compile(
    r'//[^\n]*|/\*.*?(?:\*/|\Z)|R"(?P<d>[^()\\\s]{0,16})\(.*?\)(?P=d)"|"(?:\\.|[^"\\\n])*"'
    r"|(?<![0-9A-Za-z_])L?'(?:\\.|[^'\\\n])+'", re.S)
GO_TOK = re.compile(r"//[^\n]*|/\*.*?(?:\*/|\Z)|`[^`]*`|\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])+'", re.S)
RS_TOK = re.compile(r'//[^\n]*|/\*.*?(?:\*/|\Z)|r(?P<h>#*)".*?"(?P=h)|"(?:\\.|[^"\\])*"' r"|'(?:\\.[^']*|[^'\\\n])'", re.S)
JAVA_TOK = re.compile(r'//[^\n]*|/\*.*?(?:\*/|\Z)|""".*?"""|"(?:\\.|[^"\\\n])*"' r"|'(?:\\.|[^'\\\n])+'", re.S)
JS_TOK = re.compile(r"(?<!:)//[^\n]*|/\*.*?(?:\*/|\Z)|\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'", re.S)
PY_TOK = re.compile(
    r'[rbuRBUfF]{0,3}"""(?:\\.|[^"\\]|"(?!""))*"""'
    r"|[rbuRBUfF]{0,3}'''(?:\\.|[^'\\]|'(?!''))*'''"
    r'|[rbuRBUfF]{0,3}"(?:\\.|[^"\\\n])*"'
    r"|[rbuRBUfF]{0,3}'(?:\\.|[^'\\\n])*'"
    r"|#[^\n]*", re.S)
PHP_TOK = re.compile(JS_TOK.pattern + r"|#(?!\[)[^\n]*", re.S)
CFG_TOK = re.compile(r"(?:(?<=\s)|^)#[^\n]*", re.M)
SQL_TOK = re.compile(r"--[^\n]*|/\*.*?(?:\*/|\Z)|'(?:''|[^'])*'|\"(?:[^\"\n])*\"", re.S)
SH_TOK = re.compile(r"(?:(?<=\s)|^)#[^\n]*|'[^']*'|\"(?:\\.|[^\"\\])*\"", re.M | re.S)
RB_TOK = re.compile(r"(?:(?<=\s)|^)#[^\n{]*|\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'", re.M)
TOK = {"csharp": JAVA_TOK, "swift": JAVA_TOK, "ruby": RB_TOK, "solidity": JS_TOK, "protobuf": C_TOK, "sql": SQL_TOK, "shell": CFG_TOK, "c": C_TOK, "go": GO_TOK, "rust": RS_TOK, "java": JAVA_TOK, "js": JS_TOK, "python": PY_TOK, "config": CFG_TOK, "php": PHP_TOK}
FLAGS_NOTE = "all table patterns compile with re.M; add inline (?i) or (?s) when needed"
KEYWORDS = {"if", "for", "while", "switch", "return", "sizeof", "do", "else", "catch", "defined",
            "typeof", "alignof", "synchronized", "match", "loop", "func", "function"}
NL_KEEP = re.compile(r"[^\n]")


def _sp(s):
    return NL_KEEP.sub(" ", s)


@functools.lru_cache(None)
def tolerant(p, flags):
    """The same tokens, but a string that is never closed ends with its line. Otherwise each quote starts a new search."""
    p = re.sub(r"\)([*+])(\\?[\"'])(?=\||$|\))", lambda m: f"){m.group(1)}(?:{m.group(2)}|(?=\\n)|\\\\?\\Z)", p)
    return re.compile(p, flags)


def token_rx(rx, src): return tolerant(rx.pattern, rx.flags & ~re.U) if src.count('"\\') + src.count("'\\") > 400 else rx


def blank(src, lang):
    """Return (code, nocomment). code has comments and string contents spaced out."""
    a, b, pos = [], [], 0
    for m in token_rx(TOK[lang], src).finditer(src):
        t = m.group(0)
        a.append(src[pos:m.start()]); b.append(src[pos:m.start()])
        if t.startswith(("//", "/*", "#", "--")):
            a.append(_sp(t)); b.append(_sp(t))
        else:
            q = re.search(r"[\"'`]", t).start()
            a.append(t[:q] + t[q] + _sp(t[q + 1:-1]) + t[-1] if len(t) > q + 1 else t)
            b.append(t)
        pos = m.end()
    a.append(src[pos:]); b.append(src[pos:])
    return "".join(a), "".join(b)


def has_else(lines, i):
    d = 0
    for ln in lines[i + 1:]:
        m = re.match(r"\s*#\s*(if|ifdef|ifndef|else|elif|endif)\b", ln)
        if m:
            k = m.group(1)
            if k in ("else", "elif") and d == 0: return True
            if k == "endif":
                if d == 0: return False
                d -= 1
            elif k.startswith("if"): d += 1
    return False


def aliases(code, flow):
    """#define POPEN popen: read POPEN(...) as popen(...). Same or shorter names only, so offsets hold."""
    for a, b in dict(re.findall(r"^[ \t]*#[ \t]*define[ \t]+([A-Za-z_]\w*)[ \t]+_?([a-z]\w*)[ \t]*$", code, re.M)).items():
        if len(b) <= len(a) and a != b and b not in KEYWORDS:
            flow = re.sub(r"\b" + a + r"\b", b + " " * (len(a) - len(b)), flow)
    return flow


def flow_view(code):
    """Blank preprocessor lines, #if 0 bodies and #else/#elif branches, so that braces
    balance and statement order is one real path through the file."""
    out, stack, shown, cont = [], [], [], False
    lines = code.split("\n")
    for n, ln in enumerate(lines):
        s = ln.lstrip()
        if cont or s.startswith("#"):
            if not cont:
                m = re.match(r"#\s*(\w+)\s*(.*)", s)
                d, arg = (m.group(1), m.group(2).strip()) if m else ("", "")
                if d in ("if", "ifdef", "ifndef"):
                    dead = d == "if" and arg == "0" or d != "ifndef" and re.fullmatch(r"(?:defined\s*\(?\s*)?(?:_?WIN32|_WIN64|_MSC_VER|__APPLE__|_WINDOWS)\s*\)?", arg) is not None and has_else(lines, n)
                    stack.append(dead); shown.append(not dead)
                elif d in ("else", "elif") and stack:
                    stack[-1] = shown[-1]          # a branch was already shown: hide this one
                    shown[-1] = True
                elif d == "endif" and stack:
                    stack.pop(); shown.pop()
            cont = ln.rstrip().endswith("\\")
            out.append(" " * len(ln))
        elif any(stack):
            out.append(" " * len(ln))
        else:
            out.append(ln)
    return "\n".join(out)


class Func:
    __slots__ = ("name", "sig", "start", "end", "sig_start", "file")

    def __init__(self, name, sig, sig_start, start, end, file):
        self.name, self.sig, self.sig_start = name, sig, sig_start
        self.start, self.end, self.file = start, end, file


class Source:
    def __init__(self, path, rel, lang, text):
        self.path, self.rel, self.lang, self.raw = path, rel, lang, text
        self.code, self.nc = blank(text, lang)
        self.flow = aliases(self.code, flow_view(self.code)) if lang == "c" else self.code
        self.lines = [0]
        for m in re.finditer("\n", text):
            self.lines.append(m.end())
        self._funcs = None

    def line(self, off):
        return bisect.bisect_right(self.lines, off)

    def text_at(self, off):
        n = self.line(off)
        end = self.lines[n] if n < len(self.lines) else len(self.raw)
        return self.raw[self.lines[n - 1]:end].strip()[:200]

    @property
    def funcs(self):
        if self._funcs is None:
            F = list(self._split())
            if sum(f.end - f.sig_start for f in F) > 25 * len(self.raw) + 20000:      # broken brackets make every function reach to the end of the file: each one ends where the next begins
                F.sort(key=lambda f: f.sig_start)
                for f, g in zip(F, F[1:]): f.end = max(f.sig_start, min(f.end, g.sig_start - 1)); f.start = min(f.start, f.end)
            self._funcs = F
        return self._funcs

    def func_at(self, off):
        for f in self.funcs:
            if f.sig_start <= off <= f.end:
                return f
        return None

    def _py_split(self):
        rows, off = [], 0
        for ln in self.flow.split("\n"):
            rows.append((off, ln)); off += len(ln) + 1
        for i, (o, ln) in enumerate(rows):
            m = re.match(r"([ \t]*)(?:async[ \t]+)?def[ \t]+(\w+)[ \t]*\(", ln)
            if not m:
                continue
            ind, close = len(m.group(1)), close_paren(self.flow, o + m.end() - 1)
            body = self.flow.find(":", close if close > 0 else o, (close if close > 0 else o) + 4000)
            if body < 0: continue
            end = len(self.flow)
            for o2, l2 in rows[i + 1:]:
                if o2 > body and l2.strip() and len(l2) - len(l2.lstrip()) <= ind:
                    end = o2 - 1
                    break
            yield Func(m.group(2), self.flow[o:body].strip(), o + ind, body + 1, end, self.rel)

    def _split(self):
        if self.lang == "python":
            yield from self._py_split()
            return
        s, depth_fn, stack, cur = self.flow, 0, [], None
        last = 0
        for m in re.finditer(r"[{};]", s):
            ch, i = m.group(0), m.start()
            if cur is not None:
                if ch == "{":
                    depth_fn += 1
                elif ch == "}":
                    depth_fn -= 1
                    if depth_fn == 0:
                        yield Func(cur[0], cur[1], cur[2], cur[3], i, self.rel)
                        cur, last = None, i + 1
                continue
            if ch == "{":
                head = s[last:i]
                name = self._fn_name(head)
                if name:
                    lead = len(head) - len(head.lstrip())
                    cur, depth_fn = (name, head.strip(), last + lead, i), 1
                else:
                    stack.append(i); last = i + 1
            elif ch == "}":
                if stack:
                    stack.pop()
                last = i + 1
            else:
                last = i + 1

    def _fn_name(self, head):
        h = head.strip()
        if not h or "(" not in h:
            return None
        if self.lang == "go":
            m = re.search(r"\bfunc\s*(?:\([^)]*\)\s*)?(\w+)", h)
            return m.group(1) if m else None
        if self.lang == "rust":
            m = re.search(r"\bfn\s+(\w+)", h)
            return m.group(1) if m else None
        if self.lang == "js":
            m = re.search(r"\bfunction\s*\*?\s*(\w+)|(\w+)\s*(?:=|:)\s*(?:async\s*)?(?:function|\()|(\w+)\s*\(", h)
            n = next((g for g in m.groups() if g), None) if m else None
            return None if n in KEYWORDS else n
        if self.lang in ("java", "php"):
            while True:                                  # annotations carry brackets of their own
                m = re.search(r"@[\w.]+\s*(\()?", h)
                if not m: break
                e = close_paren(h, m.end() - 1) if m.group(1) else m.end() - 1
                if e < 0: break
                h = h[:m.start()] + " " + h[e + 1:]
            if re.search(r"\b(?:class|interface|enum|record|trait|namespace|object)\s+\w", h) or re.search(r"->\s*$|=>\s*$", h):
                return None
        d = 0
        for i, c in enumerate(h):
            if c == "=" and d == 0:
                return None
            d += (c == "(") - (c == ")")
        for m in re.finditer(r"([A-Za-z_~][\w:~]*)\s*\(", h):
            if m.group(1) not in KEYWORDS and m.group(1) not in ("__attribute__", "ATTRIBUTE", "alignas"):
                return m.group(1).split("::")[-1]
        return None


@functools.lru_cache(maxsize=256)
def _pairs(s):
    """Partner of every opening bracket, in one pass over the text."""
    st, out = [], {}
    for m in re.finditer(r"[()\[\]{}]", s):
        if m.group(0) in "([{": st.append(m.start())
        elif st: out[st.pop()] = m.start()
    return out


def close_paren(s, i):
    if 0 <= i < len(s) and s[i] in "([{" and len(s) > 300:
        j = _pairs(s).get(i, -1); return j if j - i < 20000 else -1
    d = 0
    for j in range(i, min(len(s), i + 20000)):
        c = s[j]
        if c in "([{":
            d += 1
        elif c in ")]}":
            d -= 1
            if d == 0:
                return j
    return -1


def args_at(s, i):
    """Argument spans of the call whose '(' is at i, and the offset of its ')'."""
    e = close_paren(s, i)
    if e < 0:
        return [], -1
    out, d, st = [], 0, i + 1
    for j in range(i + 1, e):
        c = s[j]
        if c in "([{":
            d += 1
        elif c in ")]}":
            d -= 1
        elif c == "," and d == 0:
            out.append((st, j)); st = j + 1
    out.append((st, e))
    return out, e


def calls(s, names, a=0, b=None):
    """Yield (name, offset, [arg spans], close offset) for calls to names in s[a:b]."""
    rx = names if hasattr(names, "finditer") else re.compile(r"(?<![\w.>])(" + "|".join(names) + r")\s*\(")
    for m in rx.finditer(s, a, len(s) if b is None else b):
        sp, e = args_at(s, m.end() - 1)
        if e > 0:
            yield m.group(1), m.start(), sp, e


def norm(x):
    return re.sub(r"\s+", "", x)


def lit(src, a, b):
    """If src[a:b] is only string literals, return their concatenated contents with escapes
    blanked to 'x'; otherwise None. Works on the no-comment view."""
    t = src.nc[a:b].strip()
    if not re.fullmatch(r'(?:[rbfuRBFUL]*"(?:\\.|[^"\\])*"\s*)+', t):
        return None
    t = "".join(re.findall(r'"((?:\\.|[^"\\])*)"', t))
    return re.sub(r"\\(?:x[0-9a-fA-F]+|[0-7]{1,3}|.)", "x", t)


def stmt_start(s, i):
    return max(s.rfind(c, 0, i) for c in ";{}") + 1


def encloses(s, a, b):
    """True when the block holding offset a still encloses offset b."""
    d = 0
    for m in re.finditer(r"[{}]", s[a:b]):
        d += 1 if m.group(0) == "{" else -1
        if d < 0:
            return False
    return True


def block_end(s, i, limit):
    d = 0
    for m in re.compile(r"[{}]").finditer(s, i, limit):
        d += 1 if m.group(0) == "{" else -1
        if d < 0:
            return m.start()
    return limit
