"""Deviation mining: learn what a codebase does almost everywhere, report where it does not.
No list of known-bad functions is involved, so project-specific mistakes are found too.
After Engler et al., "Bugs as Deviant Behavior" (SOSP 2001)."""
from __future__ import annotations

import collections
import re

from srcmodel import KEYWORDS, args_at

NOISE = set("printf fprintf puts putchar fputs memcpy memset memmove strcpy strcat strncpy free close fclose exit va_start va_end va_end assert "
            "print println log debug info warn error append add push put sprintf snprintf fflush perror Printf Println Fprintf defer panic delete "
            "join wait sleep usleep srand bzero qsort".split())
PAIRS = [("lock", "unlock"), ("open", "close"), ("begin", "end"), ("begin", "commit"), ("acquire", "release"), ("enter", "leave"), ("enter", "exit"),
         ("start", "stop"), ("ref", "unref"), ("get", "put"), ("alloc", "free"), ("new", "free"), ("push", "pop"), ("save", "restore"), ("init", "cleanup"),
         ("attach", "detach"), ("map", "unmap"), ("create", "destroy"), ("disable", "enable"), ("subscribe", "unsubscribe")]
GUARD = re.compile(r"(?i)valid|check|verify|auth|sanit|escape|permi|bound|allowed|limit|ensure")
CALL = re.compile(r"(?<![\w.>:])([A-Za-z_]\w*(?:(?:\.|->|::)\w+)*)\s*\(")


def lead(src, off, rule, conf, cwe, detail, why, fix, kind="deviation"):
    return dict(rule=rule, conf=conf, cwe=cwe, detail=detail, why=why, fix=fix, kind=kind, src=src, off=off)


def mine(sources, relaxed=False):
    ratio, support = (0.75, 4) if relaxed else (0.88, 8)
    out = []
    by_lang = collections.defaultdict(list)
    for s in sources:
        if s.lang != "config":
            by_lang[s.lang].append(s)
    for lang, group in by_lang.items():
        if lang in ("c", "go", "rust", "java"):
            out += returns(group, ratio, support)
        out += pairs(group, ratio, support)
        out += guards(group, ratio, support)
    for s in sources:
        out += routes(s, 0.6 if relaxed else 0.7)
        out += siblings(s, 0.72 if relaxed else 0.82)
    return out


def returns(group, ratio, support):
    used, bare = collections.Counter(), collections.defaultdict(list)
    for s in group:
        for f in s.funcs:
            b = s.flow[f.start:f.end]
            for m in CALL.finditer(b):
                n = m.group(1)
                if n in KEYWORDS or n in NOISE or n.isupper() or len(n) < 3 or n.split('.')[-1] in NOISE:
                    continue
                i = m.start() - 1
                while i > 0 and b[i].isspace():
                    i -= 1
                _, e = args_at(b, m.end() - 1)
                tail = b[e + 1:e + 12].lstrip() if e > 0 else ""
                if s.lang == "go":
                    ln = b.rfind("\n", 0, m.start()) + 1
                    eol = b.find("\n", e) if e > 0 else -1
                    stmt = not b[ln:m.start()].strip() and eol > 0 and not b[e + 1:eol].strip()
                else:
                    stmt = b[i] in ";{}" and tail.startswith(";")
                if stmt and s.lang != "rust":      # rustc already warns about an unused Result
                    bare[n].append((s, f.start + m.start()))
                else:
                    used[n] += 1
    for n, L in bare.items():
        t = used[n] + len(L)
        if t >= support and used[n] / t >= ratio:
            for s, o in L:
                yield lead(s, o, "dev-unchecked-return", min(62, 34 + int(30 * used[n] / t)), "CWE-252",
                           f"{n}() result is used at {used[n]} of {t} call sites and ignored here",
                           "This codebase treats the result as meaningful almost everywhere else.",
                           "Check the result as the other call sites do, or state why it is safe to ignore.")


def pairs(group, ratio, support):
    sets = []
    for s in group:
        for f in s.funcs:
            sets.append((s, f, {m.group(1) for m in CALL.finditer(s.flow[f.start:f.end])}))
    names = collections.Counter(n for _, _, x in sets for n in x)
    for a in names:
        if names[a] < support:
            continue
        for x, y in PAIRS:
            if not re.search(r"(?i)(?:^|_|\.|[a-z](?=[A-Z]))" + x + r"(?:$|_|[A-Z(])", a) and not a.lower().endswith(x):
                continue
            if y in a.lower():
                continue
            b = next((c for c in (re.sub(x, y, a), re.sub(x.capitalize(), y.capitalize(), a), re.sub(x.upper(), y.upper(), a)) if c != a and c in names), None)
            if not b:
                continue
            have = [t for t in sets if a in t[2]]
            both = [t for t in have if b in t[2]]
            if len(have) >= support and len(both) / len(have) >= ratio:
                for s, f, z in have:
                    if b not in z and x not in f.name.lower():      # a wrapper named after the call is not a leak
                        o = f.start + re.search(r"(?<![\w.>:])" + re.escape(a) + r"\s*\(", s.flow[f.start:f.end]).start()
                        yield lead(s, o, "dev-unpaired-call", 46, "CWE-772",
                                   f"{a}() is paired with {b}() in {len(both)} of {len(have)} functions, not in {f.name}()",
                                   "The matching release or end call is missing on this path, or ownership moves without a comment.",
                                   f"Call {b}() on every exit path, or document the ownership transfer.")


def guards(group, ratio, support):
    seq = collections.defaultdict(list)
    for s in group:
        for f in s.funcs:
            seen, first = [], {}
            for m in CALL.finditer(s.flow[f.start:f.end]):
                n = m.group(1)
                if n in KEYWORDS:
                    continue
                if n not in first:
                    first[n] = (f.start + m.start(), {g for g in seen if GUARD.search(g)})
                seen.append(n)
            for n, (o, g) in first.items():
                if n not in NOISE and not GUARD.search(n):
                    seq[n].append((s, f, o, g))
    for n, L in seq.items():
        if len(L) < support:
            continue
        cnt = collections.Counter(g for *_, gs in L for g in gs)
        for g, c in cnt.items():
            if c / len(L) >= ratio and c < len(L) and c >= support - 1:
                for s, f, o, gs in L:
                    if g not in gs:
                        yield lead(s, o, "dev-missing-guard", 54, "CWE-862" if re.search(r"(?i)auth|permi|allowed", g) else "CWE-20",
                                   f"{g}() runs before {n}() in {c} of {len(L)} functions, not in {f.name}()",
                                   "A check that the codebase applies before this call almost everywhere is absent here.",
                                   f"Call {g}() first, or record why this path does not need it.")


def routes(s, ratio):
    rows = []
    if s.lang in ("python", "java"):
        rx = re.compile(r"@(?:\w+\.)?(?:route|get|post|put|delete|patch|(?:Get|Post|Put|Delete|Patch|Request)Mapping)\b")
        for f in s.funcs:
            a = max(s.nc.rfind("\n\n", 0, f.sig_start), s.nc.rfind("}", 0, f.sig_start), s.nc.rfind(";", 0, f.sig_start), 0)
            d = s.nc[a:f.start]
            if rx.search(d):
                rows.append((f.sig_start, f.name, {x for x in re.findall(r"@([\w.]+)", d) if not rx.search("@" + x)}))
    elif s.lang == "js":
        for m in re.finditer(r"\b(?:app|router|\w*[rR]outer)\.(get|post|put|delete|patch)\s*\(", s.code):
            a, e = args_at(s.code, m.end() - 1)
            mid = {s.code[x:y].strip().split("(")[0] for x, y in a[1:-1]}
            rows.append((m.start(), s.nc[a[0][0]:a[0][1]].strip() if a else "?", {x for x in mid if re.fullmatch(r"[\w.]+", x)}))
    if len(rows) < 4:
        return
    cnt = collections.Counter(g for *_, gs in rows for g in gs)
    for g, c in cnt.items():
        if c / len(rows) >= ratio and c < len(rows):
            for o, n, gs in rows:
                if g not in gs:
                    yield lead(s, o, "dev-route-without-guard", 64, "CWE-862",
                               f"`{g}` protects {c} of {len(rows)} routes in this file, not {n}",
                               "Sibling routes carry this guard, so this one is either public by design or was missed.",
                               f"Add `{g}`, or mark the route public with a reason.")


def siblings(s, threshold):
    """Two near-identical functions where one has a test the other lacks."""
    if s.lang == "config":
        return
    norm = []
    for f in s.funcs:
        ls = [re.sub(r"\s+", " ", x).strip() for x in re.split(r"[;{}\n]", s.flow[f.start:f.end])]
        ls = [x for x in ls if len(x) > 3]
        if 8 <= len(ls) <= 160:
            norm.append((f, ls, collections.Counter(ls)))
    if len(norm) > 400:
        return
    done = set()
    for i, (f, L, A) in enumerate(norm):
        for g, M, B in norm[i + 1:]:
            if not 0.7 < len(L) / len(M) < 1.43:
                continue
            same = sum((A & B).values())
            if same / max(len(L), len(M)) < threshold:
                continue
            for x, X, y, Y in ((f, A, g, B), (g, B, f, A)):
                only = [t for t in (X - Y) if re.match(r"(?:else )?if\b", t) and re.search(r"NULL|nil|None|null|<|>|==\s*0|!\w|valid|auth|check", t)]
                loose = [t for t in (Y - X) if re.match(r"(?:else )?if\b", t)]
                if only and not loose and (y.name, x.name) not in done:
                    done.add((y.name, x.name))
                    yield lead(s, y.sig_start, "dev-sibling-check-missing", 52, "CWE-754",
                               f"{y.name}() is near-identical to {x.name}() but lacks `{only[0][:70]}`",
                               "A check present in one copy and absent in its sibling is a common real defect.",
                               "Add the check, or merge the two functions.")
