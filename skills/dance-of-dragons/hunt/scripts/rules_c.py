"""Structural rules for C and C++. Each rule yields (offset, detail) and carries a
vulnerable and a fixed example that selftest.py executes."""
from __future__ import annotations

import re

from srcmodel import KEYWORDS, args_at, block_end, calls, close_paren, encloses, norm, stmt_start

RULES = {}
NARROW = r"(?:u?int(?:8|16)_t|uint(?:8|16)|u?short|unsigned\s+(?:short|char)|short(?:\s+int)?|in_port_t|u_int(?:8|16)_t|UINT16|USHORT|BYTE|UINT8)"
SOURCES = r"(?:ntoh[sl]|be(?:16|32|64)toh|le(?:16|32|64)toh|(?:le|be)(?:16|32|64)_to_cpup?|get_unaligned_\w+|str(?:to(?:u?ll?|imax|umax))|ato(?:i|l|ll)|(?:read|get|unpack|decode|parse)_?\w*(?:16|32|64|len|length|size|int|short|long)\w*|GETSHORT|GETLONG|TVB_\w+|fgetc|getc)"
FREE = r"(?:free|xfree|g_free|kfree|vfree|av_free|curl_free|OPENSSL_free|sqlite3_free|PyMem_Free|XFREE|mem_free|cfree)"
EXITS = r"\b(?:return|goto|break|continue|exit|_exit|abort|fatal|die|errx?|usage|longjmp|panic|throw|croak|assert_perror)\b"
LV = r"[A-Za-z_]\w*(?:(?:->|\.)[A-Za-z_]\w*)*"


def rule(rid, cwe, conf, kind, why, fix, bad, good, lang="c"):
    def deco(fn):
        RULES[rid] = dict(id=rid, cwe=cwe, conf=conf, kind=kind, why=why, fix=fix, bad=bad, good=good,
                          langs=("c",), fn=fn, ext=lang)
        return fn
    return deco


def word(v):
    return r"(?<![\w.>])" + re.escape(v) + r"(?!\w)"


def assigned(s, v, a, b):
    """v written, or its address passed, in s[a:b]."""
    w = word(v)
    return re.search(w + r"\s*(?:[-+*/|&^%]|<<|>>)?=(?!=)|&\s*" + w + r"|(?:\+\+|--)\s*" + w + r"|" + w + r"\s*(?:\+\+|--)",
                     s[a:b]) is not None


def checked(s, v, a, b):
    """v compared inside a condition (loop bounds do not count) in s[a:b]."""
    w = word(v)
    for m in re.finditer(r"\b(?:if|while|assert|ASSERT|REQUIRE|INSIST|CHECK\w*|BUG_ON|likely|unlikely|VERIFY\w*)\s*\(", s[a:b]):
        o = a + m.end() - 1
        e = close_paren(s, o)
        c = s[o:e if 0 < e <= b + 400 else b]
        if re.search(w, c):
            return True
    return re.search(r"\b(?:MIN|min|clamp|CLAMP|std::min)\s*(?:<[^>]*>)?\s*\([^;]*" + w + "|" + w + r"\s*(?:[<>]=?|==|!=)[^;]*\?|" + w + r"\s*(?:&|%)=?\s*\w", s[a:b]) is not None


_DECL_KW = KEYWORDS | {"return", "case", "goto", "sizeof", "default", "typedef"}


def arrays(src, f, ctx):
    """name -> size text of fixed arrays visible in f (locals first, then struct fields).
    The leading word must be a type, not a statement keyword, so `return a[i];` is not read
    as a declaration of `a`."""
    out = {}
    for m in re.finditer(r"(?:^|[;{}(,])\s*((?:static\s+|const\s+|unsigned\s+|signed\s+|struct\s+|volatile\s+|register\s+)*)([A-Za-z_][\w:]*)\s+\**(\w+)\s*\[([^\]\[;]*)\]\s*(?=[;=,])", src.flow[f.start:f.end]):
        if not m.group(1) and m.group(2) in _DECL_KW:
            continue
        out[m.group(3)] = (m.group(4).strip(), f.start + m.start(3))
    return out


def dest_array(dst, loc, ctx):
    d = norm(dst).lstrip("&")
    d = re.sub(r"^\(\w+\*?\)", "", d)
    if d in loc:
        return loc[d][0]
    m = re.fullmatch(r".*(?:->|\.)(\w+)", d)
    if m and "[" not in d:
        s = ctx["fields"].get(m.group(1))
        if s and len(s) == 1:
            return next(iter(s))
    return None


def const_val(x, ctx):
    x = norm(x)
    for _ in range(4):
        if re.fullmatch(r"(?:0x[0-9a-fA-F]+|\d+)[uUlL]*", x):
            x = x.rstrip("uUlL"); return int(x, 16 if x[:2].lower() == "0x" else 8 if re.fullmatch(r"0[0-7]+", x) else 10)
        m = re.fullmatch(r"([\w]+)([+\-*])(\d+)", x.strip("()"))
        if m:
            a = const_val(m.group(1), ctx) if not m.group(1).isdigit() else int(m.group(1))
            if a is None:
                return None
            b = int(m.group(3))
            return a + b if m.group(2) == "+" else a - b if m.group(2) == "-" else a * b
        x = norm(ctx["defines"].get(x, "")).strip("()")
        if not x:
            return None
    return None


def lit(src, a, b):
    t = src.nc[a:b].strip()
    if not re.fullmatch(r'(?:"(?:\\.|[^"\\])*"\s*)+', t):
        return None
    t = "".join(re.findall(r'"((?:\\.|[^"\\])*)"', t))
    return re.sub(r"\\(?:x[0-9a-fA-F]+|[0-7]{1,3}|.)", "x", t)


# ------------------------------------------------------------------ copies
@rule("unbounded-copy", "CWE-121", 62, "memory",
      "An unbounded string copy writes to a fixed-size buffer and no length check on the source is visible.",
      "Use snprintf(dst, sizeof(dst), \"%s\", src) or check strlen(src) < sizeof(dst) and handle truncation.",
      'void f(const char *src){ char b[16]; strcpy(b, src); }',
      'int f(const char *src){ char b[16]; if (strlen(src) >= sizeof(b)) return -1; strcpy(b, src); return 0; }')
def _copy(src, f, ctx):
    loc = arrays(src, f, ctx)
    s = src.flow
    for n, o, a, e in calls(s, ["strcpy", "strcat", "stpcpy", "sprintf", "vsprintf", "wcscpy", "wcscat", "lstrcpy"], f.start, f.end):
        if len(a) < 2:
            continue
        dst = s[a[0][0]:a[0][1]]
        size = dest_array(dst, loc, ctx)
        if size is None:
            continue
        if "sprintf" in n:
            fmt = src.nc[a[1][0]:a[1][1]]
            cap = const_val(size, ctx)
            for k, spec in enumerate(re.findall(r"%[-+ #0]*(\d*|\*)(\.\d+|\.\*)?[hlLzjt]*([a-zA-Z%])", fmt.replace("%%", ""))):
                if spec[2] == "s" and not spec[1] and 2 + k < len(a):
                    arg = s[a[2 + k][0]:a[2 + k][1]].strip()
                    other = dest_array(arg, loc, ctx)
                    if lit(src, *a[2 + k]) is not None or (other and cap and (const_val(other, ctx) or 9e9) < cap):
                        continue
                    if re.search(r"strlen\s*\(\s*" + re.escape(arg.split("(")[0]), s[f.start:o]):
                        continue
                    yield o, f"{n} with unbounded %s from `{arg[:50]}` into `{norm(dst)}[{size}]`"
                    break
            continue
        L = lit(src, *a[1])
        if L is not None:
            cap = const_val(size, ctx)
            if cap is not None and "cat" not in n and len(L) + 1 > cap:
                yield o, f"literal of {len(L) + 1} bytes copied into `{norm(dst)}[{size}]`"
            continue
        arg = s[a[1][0]:a[1][1]].strip()
        other = dest_array(arg, loc, ctx)
        if other and "cat" not in n and (norm(other) == norm(size) or (const_val(other, ctx) or 9e9) <= (const_val(size, ctx) or 0)):
            continue
        if "?" in arg and '"' in arg:
            continue
        base = re.escape(re.split(r"[+\[(]", norm(arg))[0])
        if re.search(r"strn?len\s*\(\s*" + base, s[f.start:o]):
            continue
        yield o, f"{n} from `{arg[:50]}` into `{norm(dst)}[{size}]`"


@rule("gets-scanf", "CWE-120", 85, "memory", "The function reads input with no size limit.",
      "Use fgets(buf, sizeof(buf), fp), or give scanf a width such as %15s.",
      'void f(void){ char b[16]; scanf("%s", b); }', 'void f(void){ char b[16]; scanf("%15s", b); }')
def _gets(src, f, ctx):
    s = src.flow
    for n, o, a, e in calls(s, ["gets", "scanf", "fscanf", "sscanf", "vsscanf"], f.start, f.end):
        if n == "gets" and len(a) == 1:
            yield o, "gets() cannot be bounded"; continue
        if n == "gets":
            continue
        i = 0 if n == "scanf" else 1
        if len(a) <= i:
            continue
        fmt = src.nc[a[i][0]:a[i][1]]
        k = i
        for spec in re.finditer(r"%(\*?)(\d*)(?:[hlLzjt]*)([a-zA-Z]|\[\^?\]?[^\]]*\])", fmt.replace("%%", "")):
            if spec.group(1):
                continue
            k += 1
            if not spec.group(2) and spec.group(3)[0] in "s[":
                if n == "sscanf" and k < len(a):
                    d = dest_array(s[a[k][0]:a[k][1]], arrays(src, f, ctx), ctx)
                    p = dest_array(s[a[0][0]:a[0][1]], arrays(src, f, ctx), ctx)
                    if d and p and (const_val(p, ctx) or 9e9) <= (const_val(d, ctx) or 0):
                        continue
                yield o, f"{n} conversion `{spec.group(0)}` has no width"
                break


@rule("copy-len-unchecked", "CWE-787", 58, "memory",
      "A length that comes from parsed input reaches a copy, allocation or index with no bound check between.",
      "Compare the length with both the remaining input and the destination size before use, and reject on failure.",
      'void f(int s,const unsigned char*p){ char b[64]; size_t n = ntohs(*(unsigned short*)p); memcpy(b, p+2, n); }',
      'void f(int s,const unsigned char*p){ char b[64]; size_t n = ntohs(*(unsigned short*)p); if (n > sizeof(b)) return; memcpy(b, p+2, n); }')
def _taint(src, f, ctx):
    s = src.flow
    seen = set()
    for m in re.finditer(r"(?<![\w.>])([A-Za-z_]\w*)\s*=\s*(?!=)([^;=]*?\b" + SOURCES + r"\s*\([^;]*);", s[f.start:f.end]):
        v, st = m.group(1), f.start + m.end()
        if v in seen or re.search(r"\?|%|\bmin\b|\bMIN\b", m.group(2)):
            continue
        body_end = f.end
        for k in re.finditer(r"\b(memcpy|memmove|memset|strncpy|bcopy|copy_from_user|read|recv|fread|alloca|malloc|kmalloc|realloc|calloc)\s*\(|(?<![\w.>])([A-Za-z_]\w*)\s*\[", s[st:body_end]):
            o = st + k.start()
            br = st + k.end() - 1
            e = close_paren(s, br)
            if e < 0:
                continue
            if k.group(1):
                sp, _ = args_at(s, br)
                n = k.group(1)
                if n in ("malloc", "kmalloc", "alloca", "realloc", "calloc"):
                    inner = s[sp[-1][0]:sp[-1][1]] if n == "realloc" else s[sp[0][0]:sp[0][1]]
                    if n != "alloca" and not re.search(word(v) + r"\s*[*+]|[*+]\s*" + word(v), inner):
                        continue
                else:
                    ix = 1 if n in ("fread",) else -1
                    if not sp:
                        continue
                    inner = s[sp[ix][0]:sp[ix][1]] if n != "fread" else s[sp[1][0]:sp[-1][0]]
            else:
                inner = s[br + 1:e]
                if k.group(2) == v or s[br - 40:br].rstrip().endswith("sizeof"):
                    continue
                if not re.fullmatch(r"\s*" + re.escape(v) + r"\s*(?:[-+]\s*\d+\s*)?", inner):
                    continue
            if not re.search(word(v), inner):
                continue
            if assigned(s, v, st, o) or checked(s, v, st, o):
                break
            seen.add(v)
            yield o, f"`{v}` set from input at line {src.line(f.start + m.start())} reaches `{s[o:min(e + 1, o + 60)].strip()}` unchecked"
            break


@rule("fixed-copy-var-len", "CWE-120", 50, "memory",
      "memcpy into a fixed-size array uses a parameter as the length and the function never checks it.",
      "Reject the call when the length exceeds sizeof(dst).",
      'void f(const char *p, size_t n){ char b[32]; memcpy(b, p, n); }',
      'void f(const char *p, size_t n){ char b[32]; if (n > sizeof b) return; memcpy(b, p, n); }')
def _fixedcopy(src, f, ctx):
    s = src.flow
    loc = arrays(src, f, ctx)
    ps = set(re.findall(r"(\w+)\s*(?:,|\)|$)", f.sig[f.sig.find("(") + 1:]))
    for n, o, a, e in calls(s, ["memcpy", "memmove", "bcopy", "strncpy", "strncat"], f.start, f.end):
        if len(a) != 3:
            continue
        d = s[a[1 if n == "bcopy" else 0][0]:a[1 if n == "bcopy" else 0][1]]
        size = loc.get(norm(d).lstrip("&"))
        L = s[a[2][0]:a[2][1]].strip()
        if size and L in ps and not checked(s, L, f.start, o) and not assigned(s, L, f.start, o):
            yield o, f"{n} of caller-controlled `{L}` bytes into `{norm(d)}[{size[0]}]`"


@rule("read-then-nul", "CWE-193", 78, "memory",
      "A read of sizeof(buf) bytes can fill the buffer, so buf[n] = 0 then writes one byte past the end.",
      "Read sizeof(buf) - 1 bytes and check n for a negative value before terminating.",
      'void f(int s){ char b[64]; int n = read(s, b, sizeof(b)); b[n] = 0; }',
      'void f(int s){ char b[64]; int n = read(s, b, sizeof(b) - 1); if (n < 0) return; b[n] = 0; }')
def _readnul(src, f, ctx):
    s = src.flow
    loc = arrays(src, f, ctx)
    for m in re.finditer(r"(\w+)\s*=\s*(?:TEMP_FAILURE_RETRY\s*\(\s*)?(read|recv|recvfrom|readlink|fread|pread)\s*\(", s[f.start:f.end]):
        a, e = args_at(s, f.start + m.end() - 1)
        if len(a) < 3:
            continue
        n = m.group(2)
        d = norm(s[a[0 if n == "fread" else 1][0]:a[0 if n == "fread" else 1][1]]).lstrip("&")
        L = norm(s[a[2][0]:a[2][1]])
        if n == "fread" and L == "1":
            L = norm(s[a[1][0]:a[1][1]])
        if d not in loc or L not in (f"sizeof({d})", f"sizeof{d}", norm(loc[d][0])):
            continue
        z = re.search(re.escape(d) + r"\s*\[\s*" + m.group(1) + r"\s*\]\s*=\s*(?:0|'[^']*')\s*;", s[e:min(f.end, e + 1500)])
        if z and not re.search(m.group(1) + r"\s*(?:>=|==)\s*(?:\(\w+\)\s*)?sizeof", s[e:e + z.start()]):
            yield e + z.start(), f"`{d}[{m.group(1)}] = 0` after {n}(..., {L})"


@rule("off-by-one-bound", "CWE-193", 70, "memory",
      "The bound test accepts an index equal to the array size, so the access lands one element past the end.",
      "Use < in loops, and >= in rejection tests.",
      'int t[8]; int f(int i){ int a[8]; if (i > 8) return -1; return a[i]; }',
      'int f(int i){ int a[8]; if (i < 0 || i >= 8) return -1; return a[i]; }')
def _obo(src, f, ctx):
    s = src.flow
    loc = {k: v[0] for k, v in arrays(src, f, ctx).items()}
    glob = ctx["globals"].get(src.rel, {})

    def hit(ix, bound, a, b):
        for m in re.finditer(r"(\w+)\s*\[\s*" + re.escape(ix) + r"\s*\]", s[a:b]):
            arr = m.group(1)
            size = loc.get(arr) or glob.get(arr)
            if not size and re.search(r"(?:->|\.)\s*$", s[max(0, a + m.start() - 3):a + m.start()]):
                c = ctx["fields"].get(arr)
                size = next(iter(c)) if c and len(c) == 1 else None
            nb = norm(bound).strip("()")
            if size and (nb == norm(size) or nb in (f"sizeof{arr}", f"sizeof({arr})", f"ARRAY_SIZE({arr})", f"nitems({arr})")
                         or (const_val(nb, ctx) is not None and const_val(nb, ctx) == const_val(size, ctx))):
                return a + m.start(), arr, size
        return None
    for m in re.finditer(r"\bfor\s*\(", s[f.start:f.end]):
        o = f.start + m.end() - 1
        e = close_paren(s, o)
        if e < 0:
            continue
        parts = s[o + 1:e].split(";")
        if len(parts) != 3:
            continue
        c = re.match(r"\s*(\w+)\s*<=\s*(.+?)\s*(?:&&.*)?$", parts[1], re.S)
        if not c or re.search(r"[-]\s*1\s*$", c.group(2)):
            continue
        be = e + 1
        while be < f.end and s[be].isspace():
            be += 1
        be = close_paren(s, be) if s[be] == "{" else s.find(";", be)
        h = hit(c.group(1), c.group(2), e, be if be > 0 else f.end)
        if h:
            yield h[0], f"loop runs while {c.group(1)} <= {c.group(2)}; `{h[1]}` has {h[2]} elements"
    for m in re.finditer(r"\bif\s*\(\s*(?:\w+\s*<\s*0\s*\|\|\s*)?(\w+)\s*>\s*([\w()\s]+?)\s*\)\s*\{?[^{};]*" + EXITS, s[f.start:f.end]):
        a = f.start + m.end()
        n = re.search(word(m.group(1)) + r"\s*=(?!=)", s[a:f.end])
        h = hit(m.group(1), m.group(2), a, a + n.start() if n else f.end)
        if h:
            yield h[0], f"rejected only when {m.group(1)} > {m.group(2)}; `{h[1]}` has {h[2]} elements"


@rule("index-before-check", "CWE-125", 60, "memory",
      "The element is read before the index is compared with the length.",
      "Swap the operands so the bound test runs first.",
      'int f(const char*s,int n){ int i=0; while (s[i] == 32 && i < n) i++; return i; }',
      'int f(const char*s,int n){ int i=0; while (i < n && s[i] == 32) i++; return i; }')
def _ibc(src, f, ctx):
    s = src.flow
    for m in re.finditer(r"\b(\w+)\s*\[\s*(\w+)\s*\][^&|;{}]*&&\s*\(?\s*\2\s*<=?\s*([\w>.]+(?:\(\w*\))?)(\s*-\s*\d)?", s[f.start:f.end]):
        if m.group(2).isdigit() or m.group(4):
            continue
        o = f.start + m.start()
        st = max(stmt_start(s, o), o - 300)
        if re.search(word(m.group(2)) + r"\s*(?:<|>=)", s[st:o]):
            continue
        yield o, f"`{m.group(1)}[{m.group(2)}]` read before `{m.group(2)} < {m.group(3)[:30]}`"


@rule("strlen-minus-one", "CWE-125", 60, "memory",
      "For an empty string strlen() - 1 wraps, so the access lands before the buffer.",
      "Test the length for zero first.",
      'void f(char *l){ l[strlen(l) - 1] = 0; }', 'void f(char *l){ size_t n = strlen(l); if (n > 0) l[n - 1] = 0; }')
def _slm1(src, f, ctx):
    s = src.flow
    for m in re.finditer(r"(" + LV + r")\s*\[\s*strlen\s*\(\s*(" + LV + r")\s*\)\s*-\s*1\s*\]", s[f.start:f.end]):
        v = norm(m.group(2))
        o = f.start + m.start()
        w = s[max(f.start, o - 700):o]
        ev = re.escape(v)
        if re.search(r"(?:strlen\s*\(\s*" + ev + r"\s*\)\s*(?:[<>=!&)]|\|\|))|\*\s*" + ev + r"\s*(?:\)|&&|==|!=|\|\|)|" + ev + r"\s*\[\s*0\s*\]|fgets\s*\(\s*" + ev, w):
            if not re.search(r"fgets\s*\(\s*" + ev, w):
                continue
        yield o, f"`{norm(m.group(0))}` with no emptiness check on `{v}`"
    for m in re.finditer(r"(?<![\w.>])(\w+)\s*=\s*(?:\(\w+\)\s*)?strlen\s*\(\s*(" + LV + r")\s*\)\s*;", s[f.start:f.end]):
        n, v, a = m.group(1), norm(m.group(2)), f.start + m.end()
        k = re.search(re.escape(v) + r"\s*\[\s*" + n + r"\s*-\s*1\s*\]", s[a:f.end])
        if k and not re.search(word(n) + r"\s*(?:[<>=!]=?|&&|\)|\|\||\?)|!\s*" + n + r"|(?:<|>|&&|\|\|)\s*=?\s*" + n, s[a:a + k.start()]) \
                and not re.search(r"\*\s*" + re.escape(v) + r"|" + re.escape(v) + r"\s*\[\s*0", s[max(f.start, a - 400):a + k.start()]):
            yield a + k.start(), f"`{v}[{n} - 1]` where `{n}` may be 0"


@rule("sizeof-pointer", "CWE-467", 74, "memory",
      "sizeof is applied to a pointer, so the size is that of the pointer and not of the buffer.",
      "Pass the buffer length explicitly, or use sizeof(*p) when one object is meant.",
      'void f(char *p){ memset(p, 0, sizeof(p)); }', 'void f(char *p, size_t n){ memset(p, 0, n); }')
def _szp(src, f, ctx):
    s = src.flow
    loc = arrays(src, f, ctx)
    text = f.sig + ";" + s[f.start:f.end]
    for n, o, a, e in calls(s, ["memset", "memcpy", "memmove", "strncpy", "snprintf", "strlcpy", "strlcat", "fgets", "bzero", "read", "recv"], f.start, f.end):
        for x in a[1:]:
            m = re.fullmatch(r"\s*sizeof\s*\(?\s*(\w+)\s*\)?\s*", s[x[0]:x[1]])
            if not m:
                continue
            p = m.group(1)
            bufs = [norm(s[y[0]:y[1]]) for y in a[:2]]
            if p in loc or p not in bufs:
                continue
            if re.search(r"\b(?:char|void|uint8_t|u_char|unsigned\s+char|wchar_t|\w+_t|struct\s+\w+)\s*(?:const\s*)?\*+\s*(?:const\s+|restrict\s+)?" + p + r"\s*[,;)=]", text):
                yield o, f"{n}(..., sizeof({p})) where `{p}` is a pointer"
                break


@rule("alloc-sizeof-pointer", "CWE-467", 78, "memory",
      "The allocation is the size of the pointer and not of the object it will point to.",
      "Use malloc(sizeof(*p)).",
      'void f(void){ double *p; p = (double *)malloc(sizeof(p)); if (p) *p = 1.7; }',
      'void f(void){ double *p; p = (double *)malloc(sizeof(*p)); if (p) *p = 1.7; }')
def _asp(src, f, ctx):
    for m in re.finditer(r"(?<![\w.>*])(\w+)\s*=\s*(?:\([^()]*\)\s*)?(?:malloc|calloc|realloc)\s*\((?:[^();]*,)?\s*sizeof\s*\(?\s*\1\s*\)?\s*\)", src.flow[f.start:f.end]):
        yield f.start + m.start(), f"`{m.group(1)}` gets sizeof({m.group(1)}) bytes"


@rule("null-test-no-shortcut", "CWE-476", 72, "memory",
      "A single & or | evaluates both sides, so the dereference runs even when the pointer is NULL.",
      "Use && or ||.",
      'struct s{int n;}; int f(struct s*p){ if ((p != NULL) & (p->n == 5)) return 1; return 0; }',
      'struct s{int n;}; int f(struct s*p){ if ((p != NULL) && (p->n == 5)) return 1; return 0; }')
def _nsc(src, f, ctx):
    for m in re.finditer(r"\(\s*(\w+)\s*[!=]=\s*NULL\s*\)\s*(?<!&)[&|](?![&|])\s*\(\s*\1\s*->", src.flow[f.start:f.end]):
        yield f.start + m.start(), "`" + m.group(0) + "`"


@rule("signal-shared-state", "CWE-364", 46, "race",
      "The signal handler and normal code share an object that is not volatile sig_atomic_t, so the handler can see it half changed.",
      "Set only a volatile sig_atomic_t flag in the handler, or block the signal while the object changes.",
      'struct s{int v;}; struct s*g; static void h(int n){ if (g) g->v = 2; } int main(void){ signal(SIGINT, h); free(g); g = 0; return 0; }',
      'static volatile sig_atomic_t g; static void h(int n){ g = 1; } int main(void){ signal(SIGINT, h); g = 0; return 0; }')
def _sigs(src, f, ctx):
    if not re.search(r"\bsignal\s*\(\s*\w+\s*,\s*&?" + re.escape(f.name) + r"\s*\)|sa_(?:handler|sigaction)\s*=\s*&?" + re.escape(f.name) + r"\b", src.flow):
        return
    b = src.flow[f.start:f.end]
    for m in re.finditer(r"(?<![\w.>])(\w+)\s*(?:->\s*\w+|\[[^\]]*\])?\s*(?:=(?!=)|\+\+|--|[-+|&]=)", b):
        v = m.group(1)
        if re.search(r"\b\w[\w\s*]*\b" + v + r"\s*(?:=|;|,|\[)", b[:m.start()]) or v in f.sig or v == "errno":
            continue
        if not re.search(r"sig_atomic_t\s+" + v + r"\b|atomic\w*\s+" + v + r"\b", src.flow):
            yield f.start + m.start(), f"handler `{f.name}` changes `{v}`"
            return


@rule("result-ignored", "CWE-252", 26, "correctness",
      "The call can fail and its result is ignored, so the code continues with missing or partial data.",
      "Test the result and handle the failure.",
      'void f(FILE*p){ char b[8]; fgets(b, 8, p); puts(b); }',
      'void f(FILE*p){ char b[8]; if (!fgets(b, 8, p)) return; puts(b); }')
def _ign(src, f, ctx):
    for m in re.finditer(r"(?:[;{}]|\)\s|\belse)\s*(fgets|fgetws|fread|fwrite|scanf|fscanf|sscanf|remove|rename|chdir|ftruncate|fsync|write|fseek|setrlimit|pthread_create|mkdir)\s*\([^;{}]*\)\s*;", src.flow[f.start:f.end]):
        yield f.start + m.start(1), f"{m.group(1)}() result ignored"


@rule("strncat-size", "CWE-193", 72, "memory",
      "strncat's third argument is the space left, not the buffer size, so this can overflow.",
      "Use sizeof(dst) - strlen(dst) - 1, or snprintf.",
      'void f(const char*s){ char b[64]; b[0]=0; strncat(b, s, sizeof(b)); }',
      'void f(const char*s){ char b[64]; b[0]=0; strncat(b, s, sizeof(b) - strlen(b) - 1); }')
def _snc(src, f, ctx):
    s = src.flow
    for n, o, a, e in calls(s, ["strncat"], f.start, f.end):
        if len(a) == 3:
            d, L = norm(s[a[0][0]:a[0][1]]), norm(s[a[2][0]:a[2][1]])
            if re.fullmatch(r"sizeof\(?" + re.escape(d) + r"\)?", L) or re.fullmatch(r"sizeof\(?" + re.escape(d) + r"\)?-strlen\(" + re.escape(d) + r"\)", L):
                yield o, f"strncat({d}, ..., {L})"


@rule("snprintf-accumulate", "CWE-787", 52, "memory",
      "snprintf returns the length it wanted to write. Adding it to the offset without a check moves the offset past the buffer and wraps the remaining size.",
      "After each call, stop when the result is negative or not smaller than the space left.",
      'void f(char*b,size_t z,const char*s){ size_t n=0; n += snprintf(b+n, z-n, "%s", s); n += snprintf(b+n, z-n, "%s", s); }',
      'void f(char*b,size_t z,const char*s){ size_t n=0; int r; r = snprintf(b+n, z-n, "%s", s); if (r<0||(size_t)r>=z-n) return; n+=r; }')
def _snp(src, f, ctx):
    s = src.flow
    hits = {}
    for m in re.finditer(r"(" + LV + r")\s*\+=\s*(v?snprintf)\s*\(", s[f.start:f.end]):
        v = norm(m.group(1))
        a, e = args_at(s, f.start + m.end() - 1)
        if len(a) < 3 or v not in norm(s[a[0][0]:a[0][1]]):
            continue
        fmt = src.nc[a[2][0]:a[2][1]]
        if "%" not in fmt or not re.search(r"%[-\d]*s", fmt):
            continue
        if checked(s, v, e, min(f.end, e + 250)):
            continue
        hits.setdefault(v, []).append(f.start + m.start())
    for v, L in hits.items():
        if len(L) > 1 or re.search(r"\b(?:for|while)\s*\(", s[f.start:L[0]]):
            yield L[0], f"`{v} += snprintf(...)` with no truncation check ({len(L)} calls)"


# ------------------------------------------------------------------ lifetime
@rule("use-after-free", "CWE-416", 72, "memory", "The pointer is used after it was freed, with no assignment between.",
      "Set the pointer to NULL after free and move the use before it.",
      'struct s{int n;}; int f(struct s*p){ free(p); return p->n; }', 'struct s{int n;}; int f(struct s*p){ int n = p->n; free(p); return n; }')
def _uaf(src, f, ctx):
    yield from _after_free(src, f, False)


@rule("double-free", "CWE-415", 76, "memory", "The same pointer is freed twice on one path.",
      "Set the pointer to NULL after the first free, and keep one owner for the release.",
      'void f(char*p){ free(p); puts("x"); free(p); }', 'void f(char*p){ free(p); p = NULL; free(p); }')
def _df(src, f, ctx):
    yield from _after_free(src, f, True)


def _after_free(src, f, dbl):
    s = src.flow
    for m in re.finditer(r"(?<![\w.>])" + FREE + r"\s*\(\s*(?:\([\w\s*]+\)\s*)?(" + LV + r")\s*\)\s*;", s[f.start:f.end]):
        v = norm(m.group(1))
        o, a = f.start + m.start(), f.start + m.end()
        pre = s[stmt_start(s, o):o].strip()
        if re.match(r"(?:if|else|for|while|case|default)\b", pre) or pre.endswith(":"):
            continue
        end = block_end(s, a, f.end)
        depth = 0
        root = v.split("->")[0].split(".")[0]
        for k in re.finditer(r"[{}]|" + word(v) + r"|(?<![\w.>])" + re.escape(root) + r"\s*=(?!=)|\b(?:return|goto|break|continue|exit|abort)\b|\b\w+\s*:(?!:)", s[a:end]):
            t, p = k.group(0), a + k.start()
            if t in "{}":
                depth += 1 if t == "{" else -1; continue
            if re.match(r"(?:goto|break|continue|exit|abort)\b", t):
                if depth <= 0:
                    break
                continue
            if t.startswith("return"):
                if depth > 0:
                    continue
                stop = s.find(";", p)
                u = re.search(word(v) + r"\s*(?:->|\[)|\*\s*" + word(v), s[p:stop])
                if u and not dbl:
                    yield p + u.start(), f"`{v}` freed at line {src.line(o)} then used"
                break
            if t.endswith(":") and not t.startswith(v):
                if re.search(r"\?[^;]*$", s[stmt_start(s, p):p]):
                    continue
                break
            if t.startswith(root) and t.rstrip().endswith("="):
                break
            q = p + len(v)
            after = s[q:q + 40].lstrip()
            before = s[max(a - 1, p - 30):p].rstrip()
            if re.match(r"=(?!=)", after) or before.endswith("&") and not before.endswith("&&"):
                break
            if depth > 0:
                continue
            if re.search(r"(?<![\w.>])" + FREE + r"\s*\(\s*(?:\([\w\s*]+\)\s*)?$", before) and after.startswith(")"):
                if dbl:
                    yield p, f"`{v}` freed at line {src.line(o)} and again here"
                break
            if re.match(r"->|\[", after) or (before.endswith("*") and re.search(r"[=(,;{]\s*\*$", before)):
                if not dbl:
                    yield p, f"`{v}` freed at line {src.line(o)} then used"
                break


@rule("null-check-after-deref", "CWE-476", 60, "memory",
      "The pointer is dereferenced first and compared with NULL later, so one of the two is wrong.",
      "Move the NULL test above the first dereference, or drop the test when NULL is impossible.",
      'struct s{int n;}; int f(struct s*p){ int n = p->n; if (p == NULL) return 0; return n; }',
      'struct s{int n;}; int f(struct s*p){ if (p == NULL) return 0; return p->n; }')
def _ncad(src, f, ctx):
    s = src.flow
    done = set()
    for m in re.finditer(r"\bif\s*\(\s*(?:(?:unlikely|likely)\s*\(\s*)?(?:!\s*(" + LV + r")\s*\)|(" + LV + r")\s*==\s*(?:NULL|nullptr|0)\s*\)|NULL\s*==\s*(" + LV + r")\s*\))", s[f.start:f.end]):
        v = norm(next(g for g in m.groups() if g))
        c = f.start + m.start()
        if v in done:
            continue
        for d in re.finditer(word(v) + r"\s*->\s*\w+", s[f.start:c]):
            o = f.start + d.start()
            st = s[stmt_start(s, o):o]
            if re.search(r"&&|\|\||\?|\bsizeof\b|\boffsetof\b|\bif\b|\bwhile\b|\bfor\b|\belse\b|\bcase\b|&\s*$", st):
                continue
            lf = [k for k in re.finditer(r"\bfor\s*\(", s[f.start:o])]
            if lf and close_paren(s, f.start + lf[-1].end() - 1) > o:
                continue                    # the step part of a for loop runs before the next test
            if not encloses(s, o, c) or assigned(s, v, o, c) or assigned(s, v.split("->")[0], o, c):
                continue
            if re.search(r"(?:^|[;{}])\s*(?:case\b[^:;]*|default|[A-Za-z_]\w*)\s*:(?!:)", s[o:c]):
                continue
            if "->" in v and re.search(r"\b\w+\s*\([^;]*\b" + re.escape(v.split("->")[0]) + r"\b", s[o + len(d.group(0)):c]):
                continue
            done.add(v)
            yield o, f"`{v}` dereferenced here, tested for NULL at line {src.line(c)}"
            break


@rule("null-check-dead", "CWE-561", 34, "correctness",
      "The pointer was already tested on this path and nothing changed it since, so this branch cannot run. The call that failed is probably unchecked.",
      "Test the result of the call that can fail, or remove the dead branch.",
      'void g(char*,int); void f(char*b){ if (b == NULL) { return; } g(b, 10); if (b == NULL) { return; } }',
      'int g(char*,int); void f(char*b){ if (b == NULL) { return; } if (g(b, 10) != 0) { return; } }')
def _dead(src, f, ctx):
    s = src.flow
    last = {}
    for m in re.finditer(r"\bif\s*\(\s*(?:!\s*(\w+)|(\w+)\s*==\s*(?:NULL|nullptr))\s*\)\s*(\{[^{}]*\}|[^;{}]*;)", s[f.start:f.end]):
        v = m.group(1) or m.group(2)
        o = f.start + m.start()
        p = last.get(v)
        if p and not assigned(s, v, p, o) and encloses(s, p, o) and re.search(r"\*\s*(?:const\s+)?" + v + r"\b", f.sig + s[f.start:f.end]) \
                and not re.search(r"(?:^|[;{}])\s*(?:case\b[^:;]*|default|[A-Za-z_]\w*)\s*:(?!:)", s[p:o]):
            yield o, f"`{v}` already tested at line {src.line(p)}"
        if re.search(EXITS, m.group(3)):
            last[v] = f.start + m.end()


@rule("alloc-unchecked", "CWE-690", 42, "memory", "The allocation result is dereferenced with no NULL test.",
      "Test the result and return an error before first use.",
      'struct s{int n;}; void f(void){ struct s*p = malloc(sizeof(*p)); p->n = 1; }',
      'struct s{int n;}; void f(void){ struct s*p = malloc(sizeof(*p)); if (!p) return; p->n = 1; }')
def _alloc(src, f, ctx):
    s = src.flow
    for m in re.finditer(r"(" + LV + r")\s*=\s*(?:\([\w\s*]+\)\s*)?(malloc|calloc|realloc|strdup|strndup|kmalloc|kzalloc)\s*\(", s[f.start:f.end]):
        v = norm(m.group(1))
        e = close_paren(s, f.start + m.end() - 1)
        if e < 0:
            continue
        u = re.search(word(v) + r"\s*(?:->|\[)|\b(?:memcpy|memset|strcpy|memmove|sprintf|strcat)\s*\(\s*" + word(v), s[e:f.end])
        if not u:
            continue
        mid = s[e:e + u.start()]
        if re.search(word(v), mid) or re.search(r"\b(?:assert|CHECK|VERIFY)", mid) or re.search(r"\)\s*(?:==|!=)|\)\s*\)", s[e:e + 12]):
            continue
        yield e + u.start(), f"`{v}` from {m.group(2)} at line {src.line(f.start + m.start())} used unchecked"


@rule("realloc-self", "CWE-401", 30, "correctness", "When realloc fails the old block is lost, because the only pointer to it is overwritten.",
      "Assign to a temporary, test it, then replace the original.",
      'char*b; void f(size_t n){ b = realloc(b, n); }', 'char*b; void f(size_t n){ char*t = realloc(b, n); if (t) b = t; }')
def _realloc(src, f, ctx):
    for m in re.finditer(r"(" + LV + r")\s*=\s*(?:\([\w\s*]+\)\s*)?realloc\s*\(\s*(" + LV + r")\s*,", src.flow[f.start:f.end]):
        if norm(m.group(1)) == norm(m.group(2)):
            yield f.start + m.start(), f"`{norm(m.group(1))} = realloc({norm(m.group(1))}, ...)`"


@rule("return-local", "CWE-562", 80, "memory", "The function returns the address of a local array, which is gone after return.",
      "Return a caller-supplied or heap buffer.",
      'char *f(void){ char b[8]; b[0]=0; return b; }', 'char *f(void){ static char b[8]; b[0]=0; return b; }')
def _retloc(src, f, ctx):
    s = src.flow
    if "*" not in f.sig.split("(")[0]:
        return
    for a, (z, o) in arrays(src, f, ctx).items():
        if "static" in s[stmt_start(s, o):o]:
            continue
        m = re.search(r"\breturn\s+" + a + r"\s*;", s[f.start:f.end])
        if m:
            yield f.start + m.start(), f"returns local array `{a}`"


@rule("uninit-use", "CWE-457", 30, "memory", "A local pointer is freed on an exit path although it may never have been set.",
      "Initialise the pointer to NULL at its declaration.",
      'int g(void); int f(void){ char *p; if (g()) goto out; p = malloc(4); out: free(p); return 0; }',
      'int g(void); int f(void){ char *p = NULL; if (g()) goto out; p = malloc(4); out: free(p); return 0; }')
def _uninit(src, f, ctx):
    s = src.flow
    for m in re.finditer(r"[;{]\s*(?:const\s+|unsigned\s+|struct\s+)*\w+\s*\*\s*(\w+)\s*;", s[f.start:f.end]):
        v, a = m.group(1), f.start + m.end()
        w = re.search(word(v) + r"\s*=(?!=)|&\s*" + word(v), s[a:f.end])
        g = re.search(r"\bgoto\s+(\w+)\s*;", s[a:a + w.start()] if w else "")
        if g:
            L = re.search(r"\b" + g.group(1) + r"\s*:", s[a:f.end])
            if L and re.search(FREE + r"\s*\(\s*" + v + r"\s*\)", s[a + L.end():f.end]):
                yield a + g.start(), f"`goto {g.group(1)}` frees `{v}` before it is assigned"


# ------------------------------------------------------------------ integers and parsing
@rule("strto-unchecked", "CWE-1284", 40, "input",
      "strtol-family result is used with no test that any digit was read, so an empty or partial string is accepted as a number.",
      "Set errno = 0, pass an end pointer, then require end != s, *end == 0 and errno == 0, and range-check.",
      'long f(const char*s){ char*e; long v = strtol(s, &e, 10); if (*e) return -1; return v; }',
      'long f(const char*s){ char*e; errno = 0; long v = strtol(s, &e, 10); if (e == s || *e || errno) return -1; return v; }')
def _strto(src, f, ctx):
    s = src.flow
    for n, o, a, e in calls(s, [r"strto(?:u?ll?|[iu]max)"], f.start, f.end):
        if len(a) != 3:
            continue
        x, p = norm(s[a[0][0]:a[0][1]]), norm(s[a[1][0]:a[1][1]])
        tail = s[e:min(f.end, e + 700)]
        pre = s[max(f.start, o - 200):o]
        if p in ("NULL", "0", "nullptr"):
            if "errno" in tail or re.search(r"isdigit|strspn", pre):
                continue
            yield o, f"{n}({x}, NULL, ...) accepts any text, including empty"
            continue
        q = p.lstrip("&")
        if not re.search(word(q), tail):
            continue
        eq, ex = re.escape(q), re.escape(x)
        if re.search(eq + r"\s*(?:==|!=|>|<=)\s*(?:\(\w[\w\s*]*\)\s*)?" + ex + r"|" + ex + r"\s*(?:==|!=|<|>=)\s*" + eq, norm(tail)) or \
                re.search(r"\*\s*" + ex + r"|" + ex + r"\s*\[\s*0|isdigit|strspn|strlen\s*\(\s*" + ex, pre):
            continue
        yield o, f"{n}({x}, &{q}, ...) never tests `{q} == {x}`, so an empty string parses as 0"


@rule("narrow-truncate", "CWE-197", 56, "input",
      "A parsed number is stored in a 16-bit or smaller variable with no range test, so large input wraps to another valid value.",
      "Parse into a long, test the range, then convert.",
      'void f(const char*a){ unsigned short port; port = atoi(a); (void)port; }',
      'int f(const char*a){ unsigned short port; long v = strtol(a, 0, 10); if (v < 1 || v > 65535) return -1; port = (unsigned short)v; return port; }')
def _narrow(src, f, ctx):
    s = src.flow
    for m in re.finditer(r"(?<![\w.>])(" + LV + r")\s*=\s*(?:\([\w\s]+\)\s*)?(?:(htons)\s*\(\s*)?(?:\([\w\s]+\)\s*)?(atoi|atol|strtoul?|strtoll)\s*\(", s[f.start:f.end]):
        v = norm(m.group(1)); o = f.start + m.start()
        base = re.split(r"->|\.", v)[-1]
        if m.group(2):
            yield o, f"`{v} = htons({m.group(3)}(...))` drops the high bits"; continue
        scope = f.sig + ";" + s[f.start:f.end]
        is_n = re.search(r"\b" + NARROW + r"\s+(?:\w+\s*(?:=[^,;]*)?,\s*)*" + base + r"\s*[;,=)]", scope) if v == base else None
        if not is_n and v == base:
            is_n = base in ctx["narrow_globals"].get(src.rel, ()) or (base in ctx["narrow_extern"] and not re.search(r"\b(?:int|long|size_t|unsigned)\s+(?:\w+\s*,\s*)*" + base + r"\b", scope))
        if is_n:
            yield o, f"{m.group(3)}() result stored in narrow `{v}`"


@rule("alloc-mul-overflow", "CWE-190", 44, "memory",
      "The allocation size is a product that can wrap, which yields a small block followed by large writes.",
      "Use calloc or reallocarray, or test n <= SIZE_MAX / size first.",
      'void *f(unsigned n, unsigned m){ return malloc(n * m); }',
      'void *f(size_t n, size_t m){ return calloc(n, m); }')
def _mul(src, f, ctx):
    s = src.flow
    ps = set(re.findall(r"(\w+)\s*(?:,|\)|$)", f.sig[f.sig.find("(") + 1:]))
    for n, o, a, e in calls(s, ["malloc", "alloca", "kmalloc", "xmalloc", "realloc"], f.start, f.end):
        if not a:
            continue
        x = s[a[-1 if n == "realloc" else 0][0]:a[-1 if n == "realloc" else 0][1]]
        m = re.search(r"(?<![\w.>)])([A-Za-z_]\w*)\s*\*\s*([A-Za-z_]\w*)(?!\s*\()", x)
        if not m:
            continue
        u, w = m.groups()
        if u.isupper() or w.isupper() or "sizeof" in (u, w):
            continue
        if (u in ps or w in ps) and not (checked(s, u, f.start, o) or checked(s, w, f.start, o)):
            yield o, f"{n}({x.strip()[:50]}) with unchecked factors"


@rule("netorder-port", "CWE-198", 66, "correctness",
      "getservbyname() returns s_port in network byte order, and this use treats it as host order.",
      "Wrap the value: ntohs(se->s_port).",
      'int f(const char*n){ struct servent*se = getservbyname(n, 0); return se->s_port; }',
      'int f(const char*n){ struct servent*se = getservbyname(n, 0); return ntohs(se->s_port); }')
def _sport(src, f, ctx):
    s = src.flow
    for m in re.finditer(r"\w+\s*->\s*s_port\b", s[f.start:f.end]):
        o = f.start + m.start()
        st = s[stmt_start(s, o):o]
        if re.search(r"ntohs\s*\(\s*(?:\(\w+\)\s*)?$|sin6?_port\s*=\s*(?:\(\w+\)\s*)?$|port_n\w*\s*=|(?:nport|net_?port)\w*\s*=\s*$", st):
            continue
        yield o, "s_port used without ntohs()"


@rule("wrong-sibling-variable", "CWE-684", 58, "correctness",
      "The failed call used one variable and the message prints its numbered sibling. This is a copy and paste slip.",
      "Print the variable that the failed call used.",
      'int l(const char*); void f(const char*file1,const char*file2){ int r; r = l(file2); if (r) { fprintf(stderr, "cannot load %s\\n", file1); } }',
      'int l(const char*); void f(const char*file1,const char*file2){ int r; r = l(file2); if (r) { fprintf(stderr, "cannot load %s\\n", file2); } }')
def _sibling(src, f, ctx):
    s = src.flow
    for m in re.finditer(r"(\w+)\s*=\s*\w+\s*\(([^;{}]*)\)\s*;\s*if\s*\(([^{};]*)\)\s*\{([^{}]*)\}", s[f.start:f.end]):
        if not re.search(r"\b" + m.group(1) + r"\b", m.group(3)):
            continue
        used = set(re.findall(r"\b[A-Za-z_]+\d\b", m.group(2)))
        msg = re.search(r"\b(?:fprintf|printf|fatal|err|errx|warn|warnx|log\w*|perror|msg|syslog)\s*\(([^;]*)\)\s*;", m.group(4))
        if not used or not msg or re.search(r"\bonly in\b|missing (?:from|in)\b", src.nc[f.start + m.start(4):f.start + m.end(4)]):
            continue
        said = set(re.findall(r"\b[A-Za-z_]+\d\b", msg.group(1)))
        for x in said - used:
            if any(u[:-1] == x[:-1] for u in used) and not (said & used):
                yield f.start + m.start(4) + msg.start(), f"call used `{sorted(used)[0]}`, message prints `{x}`"
                break


@rule("copypaste-operand", "CWE-1025", 64, "correctness", "Both sides of the operator are identical, so one was meant to be something else.",
      "Correct the second operand.",
      'int f(int a,int b){ return a == a; }', 'int f(int a,int b){ return a == b; }')
def _same(src, f, ctx):
    s = src.flow
    T = r"([A-Za-z_]\w*(?:(?:->|\.)\w+|\[\w+\])*)"
    for m in re.finditer(T + r"\s*(==|!=|<=|>=|<|>|&&|\|\|)\s*\1(?![\w.\[(]|->)", s[f.start:f.end]):
        o, e = f.start + m.start(), f.start + m.end()
        if s[o - 1].isalnum() or s[o - 1] in "_.>":
            continue
        # both sides must be whole operands: nothing else may bind to either of them
        pre, post = s[max(0, o - 40):o].rstrip(), s[e:e + 40].lstrip()
        if not (pre.endswith(("(", "&&", "||", "=", "!", "return", ",", "?")) and not pre.endswith(("==", "!=", "<=", ">="))) or not re.match(r"\)|&&|\|\||;|,|\?|:", post):
            continue
        if pre.endswith("!") and m.group(2) in ("&&", "||"):
            continue
        if re.search(r"(?:double|float)\b[^;]*\b" + re.escape(m.group(1)), f.sig + s[f.start:f.end]) or "nan" in f.name.lower():
            continue
        yield o, "`" + re.sub(r"\s+", " ", m.group(0)) + "`"


@rule("compare-paren", "CWE-697", 80, "correctness", "The comparison is inside the length argument, so the call compares 0 or 1 bytes.",
      "Move the closing parenthesis before the comparison.",
      'int f(char*a,char*b){ if (memcmp(a, b, 16 == 0)) return 1; return 0; }',
      'int f(char*a,char*b){ if (memcmp(a, b, 16) == 0) return 1; return 0; }')
def _cp(src, f, ctx):
    s = src.flow
    for n, o, a, e in calls(s, ["memcmp", "strncmp", "strncasecmp", "memcpy", "memset", "read", "write", "recv", "malloc"], f.start, f.end):
        if a and re.search(r"(?:==|!=|<|>)\s*(?:0|NULL|-1)\s*$", s[a[-1][0]:a[-1][1]]):
            yield o, f"comparison inside the last argument of {n}"


@rule("memset-swapped", "CWE-683", 82, "correctness", "memset has its size and value arguments swapped, so it writes nothing.",
      "Use memset(p, 0, size).",
      'void f(char*p){ memset(p, sizeof(int), 0); }', 'void f(char*p){ memset(p, 0, sizeof(int)); }')
def _ms(src, f, ctx):
    s = src.flow
    for n, o, a, e in calls(s, ["memset"], f.start, f.end):
        if len(a) == 3 and norm(s[a[2][0]:a[2][1]]) == "0" and norm(s[a[1][0]:a[1][1]]) not in ("0", "'\\0'"):
            yield o, "memset length is 0"


@rule("unsigned-size-minus", "CWE-191", 48, "memory", "size() - 1 wraps to a huge value on an empty container and the loop runs past the end.",
      "Write i + 1 < v.size(), or return early when the container is empty.",
      'void f(std::vector<int>&v){ for (size_t i = 0; i < v.size() - 1; i++) v[i] = v[i+1]; }',
      'void f(std::vector<int>&v){ for (size_t i = 0; i + 1 < v.size(); i++) v[i] = v[i+1]; }', "cpp")
def _szm(src, f, ctx):
    s = src.flow
    for m in re.finditer(r"\bfor\s*\([^;]*;[^;]*<=?\s*(" + LV + r")\s*(?:\.|->)\s*(?:size|length)\s*\(\s*\)\s*-\s*\d", s[f.start:f.end]):
        v = re.escape(m.group(1)); o = f.start + m.start()
        if re.search(v + r"\s*(?:\.|->)\s*(?:empty|size|length)\s*\(\s*\)\s*(?:\)|[<>=!&|])", s[max(f.start, o - 600):o]):
            continue
        yield o, f"`{m.group(1)}.size() - 1` as a loop bound"


@rule("signed-char-ctype", "CWE-125", 30, "correctness", "A plain char can be negative, and ctype functions index a table with it.",
      "Cast: isspace((unsigned char)*p).",
      'int f(char*p){ return isspace(*p); }', 'int f(char*p){ return isspace((unsigned char)*p); }')
def _ct(src, f, ctx):
    s = src.flow
    for n, o, a, e in calls(s, ["isalpha", "isdigit", "isspace", "isalnum", "isupper", "islower", "isprint", "ispunct", "isxdigit", "toupper", "tolower"], f.start, f.end):
        x = s[a[0][0]:a[0][1]].strip() if a else ""
        m = re.fullmatch(r"\*\s*(\w+)(?:\+\+)?|(\w+)\s*\[[^\]]*\]", x)
        v = m and (m.group(1) or m.group(2))
        if v and re.search(r"(?<!unsigned )\bchar\s*\*+\s*(?:const\s+)?" + v + r"\b|(?<!unsigned )\bchar\s+" + v + r"\s*\[", f.sig + ";" + s[f.start:f.end]):
            yield o, f"{n}({x})"


# ------------------------------------------------------------------ format, exec, files, races
@rule("format-string", "CWE-134", 74, "input", "The format argument is a variable, so conversion specifiers inside the data are executed.",
      'Pass a constant format: printf("%s", s).',
      'void f(const char*s){ printf(s); }', 'void f(const char*s){ printf("%s", s); }')
def _fmt(src, f, ctx):
    s = src.flow
    P = {"printf": 0, "fprintf": 1, "sprintf": 1, "snprintf": 2, "syslog": 1, "err": 1, "errx": 1, "warn": 0, "warnx": 0, "dprintf": 1, "asprintf": 1}
    for n, o, a, e in calls(s, list(P), f.start, f.end):
        i = P[n]
        if len(a) != i + 1:
            continue
        x = s[a[i][0]:a[i][1]].strip()
        ix = re.fullmatch(r"(" + LV + r")(?:\[[^\[\]]{0,60}\])+", x)
        if ix and not re.search(r"(?i)fmt|format|msg_?table|messages", ix.group(1)) and (re.search(r"\b" + re.escape(ix.group(1)) + r"\b", f.sig) or not re.search(r"\b" + re.escape(ix.group(1)) + r"\s*(?:\[[^\]\n]{0,40}\]\s*)+=\s*\{\s*\"", src.nc)):
            yield o, f"{n} uses `{x}` as the format"
        if re.fullmatch(LV, x) and not x.isupper() and not re.search(r"\b(?:fmt|format)\w*$", x) and x not in ("NULL",):
            if re.search(r"\b" + re.escape(x) + r"\s*(?:\[\s*\]\s*)?=\s*\"", s[f.start:o]) or re.search(r"(?:_|\bN_?)\($", x):
                continue
            yield o, f"{n} uses `{x}` as the format"


@rule("format-newline-typo", "CWE-684", 70, "correctness", "The format ends in %sn or %dn, so a literal n is printed and no newline. The backslash is missing.",
      r'Write "%s\n".',
      'void f(const char*s){ fprintf(stderr, "bad: %sn", s); }', 'void f(const char*s){ fprintf(stderr, "bad: %s\\n", s); }')
def _nl(src, f, ctx):
    for m in re.finditer(r'%[-+#0-9.*]*(?:hh?|ll?|z|j)?[sduxc]n"', src.nc[f.start:f.end]):
        yield f.start + m.start(), f"`{m.group(0)}`"


@rule("usage-exits-zero", "CWE-392", 26, "correctness", "An unknown option reaches usage(), which exits with status 0, so scripts treat the error as success.",
      "Exit non-zero for an unknown option and keep 0 for the help flag.",
      'static void usage(void){ puts("u"); exit(0); } int main(int c,char**v){ switch(getopt(c,v,"h")){ case \'?\': case \'h\': usage(); } return 0; }',
      'static void usage(int r){ puts("u"); exit(r); } int main(int c,char**v){ switch(getopt(c,v,"h")){ case \'?\': usage(2); break; case \'h\': usage(0); } return 0; }')
def _use(src, f, ctx):
    u = next((g for g in src.funcs if g.name == "usage"), None)
    if not u or not re.search(r"\bexit\s*\(\s*(?:0|EXIT_SUCCESS)\s*\)", src.flow[u.start:u.end]):
        return
    for m in re.finditer(r"case\s+'\?'\s*:", src.nc[f.start:f.end]):
        o = f.start + m.start()
        seg = src.flow[o:o + 400]
        k = re.search(r"\b(usage\s*\(\s*\)|break|return|exit)\b", seg + " ") or re.search(r"usage\s*\(", seg)
        if k and k.group(0).startswith("usage") or re.search(r"^[^;]*?usage\s*\(\s*\)", seg[seg.find(":") + 1:]):
            yield o, "case '?' calls usage(), which exits 0"


@rule("os-command", "CWE-78", 60, "injection", "A command line built from variables reaches a shell.",
      "Call execve or posix_spawn with an argument array and no shell.",
      'void f(const char*u){ char c[256]; snprintf(c, sizeof c, "ls %s", u); system(c); }',
      'void f(void){ system("ls /tmp"); }')
def _sys(src, f, ctx):
    s = src.flow
    for n, o, a, e in calls(s, ["system", "popen", "wordexp"], f.start, f.end):
        if a and lit(src, *a[0]) is None and s[a[0][0]:a[0][1]].strip() not in ("NULL", "0"):
            yield o, f"{n}({s[a[0][0]:a[0][1]].strip()[:50]})"


@rule("toctou-file", "CWE-367", 44, "race", "The path is checked and then opened by name, so it can be swapped between the two calls.",
      "Open first with O_NOFOLLOW, then fstat the descriptor.",
      'int f(const char*p){ if (access(p, R_OK) != 0) return -1; return open(p, O_RDONLY); }',
      'int f(const char*p){ int d = open(p, O_RDONLY|O_NOFOLLOW); struct stat st; if (d >= 0 && fstat(d, &st)) return -1; return d; }')
def _toctou(src, f, ctx):
    s = src.flow
    for n, o, a, e in calls(s, ["access", "stat", "lstat", "faccessat"], f.start, f.end):
        if not a:
            continue
        p = s[a[0][0]:a[0][1]].strip()
        k = re.search(r"\b(open|fopen|unlink|chmod|chown|rename|execl?v?p?|creat)\s*\(\s*" + re.escape(p) + r"\s*[,)]", s[e:f.end]) if p else None
        if k:
            yield o, f"{n}({p[:40]}) then {k.group(1)}() on the same name"


@rule("insecure-temp", "CWE-377", 60, "file", "The temporary name is predictable, so another user can create it first.",
      "Use mkstemp or O_CREAT|O_EXCL in a private directory.",
      'void f(void){ char *n = tmpnam(0); fopen(n, "w"); }', 'void f(void){ char n[] = "/tmp/xXXXXXX"; int d = mkstemp(n); (void)d; }')
def _tmp(src, f, ctx):
    for n, o, a, e in calls(src.flow, ["tmpnam", "tempnam", "mktemp"], f.start, f.end):
        yield o, f"{n}()"


@rule("signal-unsafe", "CWE-364", 52, "race", "The signal handler calls a function that is not async-signal-safe and can deadlock or corrupt the heap.",
      "Set a volatile sig_atomic_t flag in the handler and do the work in the main loop.",
      'static void h(int s){ printf("x"); exit(1); } int main(void){ signal(SIGINT, h); return 0; }',
      'static volatile sig_atomic_t g; static void h(int s){ g = 1; } int main(void){ signal(SIGINT, h); return 0; }')
def _sig(src, f, ctx):
    if not re.search(r"\bsignal\s*\(\s*\w+\s*,\s*" + re.escape(f.name) + r"\s*\)|sa_(?:handler|sigaction)\s*=\s*&?" + re.escape(f.name) + r"\b", src.flow):
        return
    m = re.search(r"\b(printf|fprintf|malloc|free|syslog|exit|snprintf|sprintf|fopen|fflush|pthread_mutex_lock)\s*\(", src.flow[f.start:f.end])
    if m:
        yield f.start + m.start(), f"handler `{f.name}` calls {m.group(1)}()"


@rule("lock-leak", "CWE-667", 54, "race", "The function returns while a lock it took is still held.",
      "Release the lock on every exit path, for example through one goto unlock label.",
      'pthread_mutex_t m; int g(void); int f(void){ pthread_mutex_lock(&m); if (g()) return -1; pthread_mutex_unlock(&m); return 0; }',
      'pthread_mutex_t m; int g(void); int f(void){ int r = 0; pthread_mutex_lock(&m); if (g()) r = -1; pthread_mutex_unlock(&m); return r; }')
def _lock(src, f, ctx):
    s = src.flow
    for m in re.finditer(r"\b(pthread_mutex_lock|mutex_lock|spin_lock|pthread_rwlock_\w*lock)\s*\(\s*([^;()]+)\)\s*;", s[f.start:f.end]):
        if m.group(1) == "pthread_rwlock_unlock":
            continue
        a, L = f.start + m.end(), norm(m.group(2))
        un = [a + k.start() for k in re.finditer(r"\w*unlock\s*\(\s*" + re.escape(m.group(2).strip()) + r"\s*\)", s[a:f.end])]
        if not un:
            continue
        for r in re.finditer(r"\breturn\b", s[a:un[-1]]):
            p = a + r.start()
            if not any(a <= u < p for u in un):
                yield p, f"return with `{L}` held since line {src.line(f.start + m.start())}"
                break


@rule("timing-compare", "CWE-208", 52, "crypto", "A secret is compared with memcmp or strcmp, which stop at the first difference and leak the position through time.",
      "Use CRYPTO_memcmp or another constant-time comparison.",
      'int f(const char*mac,const char*expected_mac){ return memcmp(mac, expected_mac, 32) == 0; }',
      'int f(const char*mac,const char*expected_mac){ return CRYPTO_memcmp(mac, expected_mac, 32) == 0; }')
def _tim(src, f, ctx):
    s = src.flow
    for n, o, a, e in calls(s, ["memcmp", "strcmp", "strncmp", "bcmp"], f.start, f.end):
        x = " ".join(s[p:q] for p, q in a[:2])
        if re.search(r"(?i)\b\w*(?:hmac|_mac|mac_|digest|signature|passw|secret|token|auth_?tag)\w*\b", x) and not re.search(r"(?i)mac_?addr|mac_?os|token_?(?:type|name)|digest_?name|_name\b|macro", x) \
                and not any(lit(src, *y) is not None or re.fullmatch(r"\s*&?[A-Z][A-Z0-9_]+\s*", s[y[0]:y[1]]) for y in a[:2]):
            yield o, f"{n}({x.strip()[:60]})"


@rule("weak-random", "CWE-338", 46, "crypto", "rand() output is predictable and is used for a security value.",
      "Use getrandom, arc4random_buf or RAND_bytes.",
      'void f(char*session_key){ session_key[0] = rand(); }', 'void f(char*session_key){ getrandom(session_key, 16, 0); }')
def _rand(src, f, ctx):
    s = src.flow
    for n, o, a, e in calls(s, ["rand", "random", "rand_r", "lrand48", "drand48"], f.start, f.end):
        st = s[stmt_start(s, o):e]
        if re.search(r"(?i)key|token|nonce|salt|secret|passw|session|cookie|\biv\b|otp|challenge", st + " " + f.name):
            yield o, f"{n}() for a security value in `{f.name}`"


@rule("privilege-drop", "CWE-273", 66, "privilege", "The result of a privilege drop is ignored, so on failure the process keeps running with full rights.",
      "Abort when setuid, setgid or setgroups fails, and drop groups before the user.",
      'void f(uid_t u){ setuid(u); }', 'void f(uid_t u){ if (setuid(u) != 0) abort(); }')
def _priv(src, f, ctx):
    for m in re.finditer(r"[;{}]\s*(?:\(void\)\s*)?(set(?:e|re|res)?[ug]id|setgroups|chroot)\s*\([^;]*\)\s*;", src.flow[f.start:f.end]):
        yield f.start + m.start(1), f"{m.group(1)}() result ignored"


@rule("recursion-unbounded", "CWE-674", 28, "dos", "A parser function calls itself and shows no depth limit, so nested input can exhaust the stack.",
      "Pass a depth counter and reject input beyond a fixed limit.",
      'struct p{int x;}; int g(struct p*); int parse_value(struct p*q){ if (g(q)) return parse_value(q); return 0; }',
      'struct p{int x;}; int g(struct p*); int parse_value(struct p*q,int depth){ if (depth > 64) return -1; if (g(q)) return parse_value(q, depth+1); return 0; }')
def _rec(src, f, ctx):
    b = src.flow[f.start:f.end]
    if re.search(r"(?i)parse|decode|read|unpack|deserial|scan|dissect|visit|expand", f.name) and not re.search(r"(?i)depth|level|nest|recurs|limit", f.sig + b):
        m = re.search(r"(?<![\w.>:])" + re.escape(f.name) + r"\s*\(", b)
        if m:
            yield f.start + m.start(), f"`{f.name}` recurses with no depth limit"


@rule("argv-next-unchecked", "CWE-125", 56, "input",
      "The option takes a value from the next argument with no test that one exists, so a trailing option reads past argv.",
      "Test i + 1 < argc before advancing.",
      'int main(int argc,char**argv){ int i; for (i = 1; i < argc; i++) if (argv[i][0] == 45) puts(argv[++i]); return 0; }',
      'int main(int argc,char**argv){ int i; for (i = 1; i < argc; i++) if (argv[i][0] == 45 && i + 1 < argc) puts(argv[++i]); return 0; }')
def _argv(src, f, ctx):
    s = src.flow
    for m in re.finditer(r"\bargv\s*\[\s*\+\+\s*(\w+)\s*\]", s[f.start:f.end]):
        o, i = f.start + m.start(), re.escape(m.group(1))
        w = s[max(f.start, o - 260):o]
        if re.search(i + r"\s*\+\s*1\s*(?:<|>=|==|!=)|" + i + r"\s*(?:<|>=|==)\s*argc\s*-\s*1|argc\s*(?:>|<=)\s*" + i + r"\s*\+\s*1|\+\+\s*" + i + r"\s*(?:<|>=)", w):
            continue
        yield o, f"`argv[++{m.group(1)}]` with no test against argc"


def build_ctx(sources):
    """Facts shared across files: struct field array sizes, #define constants, file globals."""
    ctx = {"fields": {}, "defines": {}, "globals": {}, "narrow_globals": {}, "narrow_extern": set()}
    for s in sources:
        if s.lang != "c":
            continue
        for m in re.finditer(r"^[ \t]*#[ \t]*define[ \t]+(\w+)[ \t]+(\(?[\w \t+\-*]+\)?)[ \t]*$", s.code, re.M):
            ctx["defines"].setdefault(m.group(1), m.group(2))
        for m in re.finditer(r"\bstruct\b[^;{}()]*\{", s.flow):
            e = close_paren(s.flow, m.end() - 1)
            if e > 0:
                for k in re.finditer(r"\b(?:char|u?int8_t|u_char|\w+)\s+(\w+)\s*\[([^\]]+)\]\s*;", s.flow[m.end():e]):
                    ctx["fields"].setdefault(k.group(1), set()).add(k.group(2).strip())
        ctx["narrow_extern"] |= {m.group(1) for m in re.finditer(r"\bextern\s+" + NARROW + r"\s+(\w+)\s*;", s.flow)}
        outside, p = [], 0
        for f in s.funcs:
            outside.append(s.flow[p:f.sig_start]); p = f.end
        outside.append(s.flow[p:])
        t = "\n".join(outside)
        ctx["globals"][s.rel] = {m.group(1): m.group(2).strip() for m in re.finditer(r"\b\w+\s+\**(\w+)\s*\[([^\]\[;{}]+)\]\s*[;=]", t)}
        ctx["narrow_globals"][s.rel] = {m.group(1) for m in re.finditer(r"\b" + NARROW + r"\s+(\w+)\s*[;=]", t)}
    return ctx
