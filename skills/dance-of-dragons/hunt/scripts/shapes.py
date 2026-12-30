"""Shapes: defects that no single call gives away. Two things that should agree do not: the check and
the use, one call and its sibling, the key and what it stands for, the start and the limit.

Learned from reviews of real projects and written without any project's names. Every shape carries a
pair in CASES: one snippet that must fire and one that must stay silent; selftest.py runs all of them.
Evidence from the project itself (it guards the same thing elsewhere) raises the confidence."""
from __future__ import annotations

import collections
import re

from local import RuleTimeout, limit
from srcmodel import KEYWORDS, Func, args_at

CODE = ("js", "python", "go", "rust", "java", "php", "c")
KEYFN = re.compile(r"(?i)hash|stable|_key$|[a-z]Key$|cache_?key|fingerprint|canonical|serial|to_?key|make_?key|digest|signature|sign_?(?:string|payload)|dedup")
STREAM = re.compile(r"\.read\s*\(|for\s+await\s*\(|\.on\s*\(\s*['\"]data['\"]|\.recv\s*\(|\.next\s*\(\s*\)\s*\.await|\.iter_content|\.chunk\s*\(\s*\)|async\s+for\b|getReader\s*\(")
GROW = re.compile(r"(\w*(?:buf|buffer|body|data|chunks?|parts|acc|text|payload|line|pending)\w*)\s*(?:\+=|=\s*\1\s*\+|\.(?:push|append|extend|push_str|extend_from_slice|concat|write)\s*\()", re.I)
CAP = re.compile(r"(?i)max_?\w*|limit|too_?(?:large|big|long)|exceed|\.length\s*>|len\s*\([^)]*\)\s*>|byteLength\s*>|size\s*>|capacity|take\s*\(")
LOCAL = re.compile(r"127\.0\.0|169\.254|localhost|10\.0\.0\.0|192\.168|::1|(?i:is_?private|private_?ip|is_?loopback|blocked_?host|is_?link_?local)")
RESOLVE = re.compile(r"(?i)dns|lookup|getaddrinfo|resolve(?!r)|gethostby|to_socket_addrs|LookupIP|requireDns")
WIPE = re.compile(r"(?<![\w])(?:fs::)?(create_with_contents|File::create|fs::write|rmSync|rm|rmtree|RemoveAll|writeFileSync|writeFile|os\.WriteFile|emptyDir)\s*\(")
NOLINK = re.compile(r"(?i)symlink|lstat|O_NOFOLLOW|no_?follow|is_link|read_link|realpath|canonicalize|EvalSymlinks")
DECODE = re.compile(r"(?i)(decodeURIComponent|decodeURI|unquote(?:_plus)?|URLDecoder\.decode|PathUnescape|QueryUnescape|percent_decode\w*|normalize|canonicali[sz]e|unescape|path\.Clean|filepath\.Clean|toLowerCase|casefold)\s*\(\s*(\w+)")
CHECK = r"(?:\b{v}\s*\.\s*(?:startsWith|startswith|starts_with|includes|contains|indexOf|endsWith|endswith|match|test)\s*\(|\.(?:test|match|has|get|includes|contains|matches|exec)\s*\(\s*{v}\s*[,)]|\b{v}\s*(?:===?|!==?|in)\s)"
OPT = re.compile(r"(?i)^(?:encode\w*|escape\w*|secure|httpOnly|sameSite|verify\w*|max_?(?:bytes|size|len\w*|buffer\w*|depth|files?|fields?|redirects|requests|tokens|steps|connections|concurrency|payload|body)\w*|limit\w*|timeout\w*|validate\w*|strict\w*|require\w+|check\w*|sanitize\w*|allow(?:ed|List|list|Origins?|Hosts?|Untrusted|Insecure)\w*|signal|nofollow|audience|issuer|algorithms?|safe\w*)$")
STATE = re.compile(r"\b(\w*(?:[vV]erified|[aA]pproved|[aA]ctive|[eE]nabled|[aA]dmin|[pP]aid|[cC]onfirmed|[sS]ettled|[tT]rusted|[rR]evoked|[dD]isabled))\s*[:=]\s*(true|True|false|False|1|null|None|\"\w+\"|'\w+')")
COMPANION = re.compile(r"(?i)^(?:\w*\.)*(?:revoke|invalidate|clear|rotate|reset|purge|expire|audit|unlink|delete|remove|notify|record|lock)\w+$")
HEADER = re.compile(r"(?i)headers?(?:\s*\.\s*get\s*\(\s*|\s*\[\s*|\.get\s*\(\s*)[\"'](x-[\w-]*(?:path|url|uri|user|role|tenant|admin|internal|account|org|scope|auth|rewrite|route|identity|email|group)[\w-]*)[\"']")
CALL = re.compile(r"(?<![\w.>])(?:new\s+)?([A-Za-z_][\w.]*)\s*\(")


def lead(s, off, rule, conf, cwe, detail, why, fix): return dict(rule=rule, conf=conf, cwe=cwe, detail=detail, why=why, fix=fix, kind="shape", src=s, off=off)


def ambiguous_key(s, f, ctx):
    if not KEYFN.search(f.name): return
    b = s.nc[f.start:f.end]
    if not re.search(r"keys\s*\(|\.items\s*\(|entries\s*\(|range\b|entrySet|\bfor\b", b): return
    for m in re.finditer(r"""(?:\+=|\breturn\b|=|\(|\[)\s*(?:f["']\{(\w+)\}([:=|,/&-])\{|`\$\{(\w+)\}([:=|,/&-])\$\{|(\w+)\s*\+\s*["']([:=|,/&-])["']\s*\+)""", b):
        k = m.group(1) or m.group(3) or m.group(5)
        if re.search(r"(?:JSON\.stringify|json\.dumps|encode\w*|escape\w*|quote\w*|len|repr|hex)\s*\(\s*" + k + r"\b", b): continue
        last = [q.group(1) for q in re.finditer(r"\b" + k + r"\b\s*(?:=(?!=)|\bof\b|\bin\b)\s*(\S)", b[:m.start()])]
        if last and re.match(r"[\d\"'`]", last[-1]): continue                       # a counter or a fixed word
        yield lead(s, f.start + m.start(), "shape-ambiguous-key", 52, "CWE-694", f"{f.name}() joins `{k}` with '{m.group(2) or m.group(4) or m.group(6)}' and does not escape it",
                   "Two different inputs can give the same key, so one entry can be read or signed as another.", "Encode each part (JSON, length prefix or escaping), and give each input type its own prefix.")
        return


def unbounded_stream(s, f, ctx):
    b, c = s.nc[f.start:f.end], s.code[f.start:f.end]
    m = STREAM.search(b)
    if not m or CAP.search(c): return
    g = GROW.search(c, 0)
    if g and re.search(r"\b(?:while|for|loop)\b|\.on\s*\(", c[:g.start()]):
        yield lead(s, f.start + g.start(), "shape-unbounded-stream", 50 + 4 * ctx["caps"], "CWE-770", f"{f.name}() grows `{g.group(1)}` from a stream and never compares it with a limit",
                   "The other side decides how much memory this uses." + (" This project sets a limit on other readers." if ctx["caps"] else ""), "Count what arrived and stop at a maximum.")


def literal_guard(s, f, ctx):
    b = s.nc[f.start:f.end]
    if len(b) > 6000 or not re.search(r"(?i)host|url|addr", f.name + f.sig) or len(LOCAL.findall(b)) < 1: return
    if not re.search(r"(?i)throw|return\s+(?:false|true|False|True|Err|err|!)|raise|reject|error", b) or RESOLVE.search(b) or not re.search(r"(?i)valid|safe|block|private|allow|check|guard|assert|ssrf|untrusted|forbid|public", f.name): return
    m = LOCAL.search(b)
    yield lead(s, f.start + m.start(), "shape-literal-host-guard", 48, "CWE-918", f"{f.name}() judges the host by its text and never resolves it",
               "A name that resolves to a private address passes, and so does one that changes its answer after the check.", "Resolve, check every address, and connect to the address that was checked.")


def follows_links(s, f, ctx):
    b, c = s.nc[f.start:f.end], s.code[f.start:f.end]
    if NOLINK.search(c): return
    m = WIPE.search(c)
    if not m or not re.search(r"(?i)repo|root|workspace|cwd|project|cache|log|config|daemon|dist|out|tmp|folder", b + f.name + f.sig): return
    if not ctx["links"] or re.search(r"#\[\w*:?:?test\]|(?i:temp_?dir|tmp_?dir|mkdtemp|tempfile)", s.nc[max(0, f.sig_start - 160):f.end]) or re.search(r"(?i)test|mock|bench", f.name): return
    near = NOLINK.search(s.code) is not None; wipe = re.search(r"(?i)remove|rm", m.group(1)) is not None
    a, e = args_at(c, m.end() - 1)
    yield lead(s, f.start + m.start(), "shape-follows-symlink", (40 if near else 34) if wipe else 47 if near else 32, "CWE-59", f"{f.name}() calls {m.group(1)}() with no look at symlinks, which this project checks in {ctx['links']} other places",
               "If the folder can come from someone else, a link in it moves the write or the delete elsewhere.", "Check with lstat, or open without following links, at every step below the untrusted folder. Most delete calls take away a link itself, so there the parent folders matter.")


def check_then_decode(s, f, ctx):
    c = s.code[f.start:f.end]
    for m in DECODE.finditer(c):
        v = m.group(2)
        if m.group(1) in ("toLowerCase", "casefold"): continue
        k = re.search(CHECK.replace("{v}", re.escape(v)), c[:m.start()])
        if not k or re.search(r"\b" + re.escape(v) + r"\s*=[^=]", c[k.end():m.start()]): continue
        after = c[m.end():]
        n = re.search(r"(\w+)\s*(?::\s*\w+\s*)?=\s*[^=;\n]*$", c[:m.start()])
        if n and not re.search(r"\b" + re.escape(n.group(1)) + r"\b", after): continue
        yield lead(s, f.start + m.start(), "shape-check-then-decode", 54, "CWE-180", f"{f.name}() tests `{v}` first and decodes or normalises it afterwards",
                   "The test saw one spelling, the use sees another.", "Decode and normalise once, first, and test the result.")
        return


def header_state(s, f, ctx):
    b = s.nc[f.start:f.end]
    for m in HEADER.finditer(b):
        n = re.search(r"([\w.]+)\s*(?::[^=\n]+)?=\s*[^=;\n]*$", b[:m.start()])
        if not n: continue
        v = n.group(1).split(".")[-1]
        direct = re.search(r"\b(?:url|location)\.(?:pathname|search|href)\b|\b(?:user|role|tenant|account|identity|is_?admin)\w*$", n.group(1), re.I)
        used = re.search(r"(?:\.(?:pathname|search|href|url|user|role|tenant)|\b\w*(?:user|role|tenant|identity)\w*)\s*=\s*" + re.escape(v) + r"\b", b[m.end():])
        if (direct or used) and not re.search(r"(?i)verify|hmac|timingSafe|secret|trusted_?prox|compare_digest", b):
            yield lead(s, f.start + m.start(), "shape-header-as-state", 50, "CWE-807", f"{f.name}() takes `{m.group(1)}` from the request and uses it as its own state",
                       "Anyone who can reach this can set the header.", "Strip it at the edge and sign it, or derive the value on the server.")
            return


def option_gap(sources, out):
    """The same function is called with a protective option in one place and without it in another."""
    use = collections.defaultdict(list)
    for s in sources:
        if s.lang not in ("js", "python"): continue
        for m in CALL.finditer(s.code):
            n = m.group(1)
            if n in KEYWORDS or len(n) < 4 or n.split(".")[-1] in ("push", "map", "then", "log", "test", "it", "describe", "expect", "Object", "require", "assign", "stringify"): continue
            a, e = args_at(s.code, m.end() - 1)
            if e < 0 or e - m.end() > 2500: continue
            t = " ".join(s.code[x:y] for x, y in a)
            if s.lang == "js": opts, spread = {k for o in [s.code[x:y].strip() for x, y in a] if o.startswith("{") for k in re.findall(r"(?:^\{|[,{])\s*(\w+)\s*(?=[:,}])", o)}, "..." in t
            else: opts, spread = set(re.findall(r"(?:^|,\s*|\s)(\w+)\s*=(?!=)", t)), "**" in t
            use[(s.lang, n.split(".")[-1])].append((s, m.start(), {o for o in opts if OPT.match(o)}, spread, s.func_at(m.start())))
    for (lg, n), L in use.items():
        if not 2 <= len(L) <= 60: continue
        cnt = collections.Counter(o for *_, os, _, _ in L for o in os)
        for o, c in cnt.items():
            miss = [x for x in L if o not in x[2] and not x[3]]
            bare = [x for x in miss if re.match(r"\s*\)", x[0].code[x[0].code.find("(", x[1]) + 1:][:40] or "x") and re.match(r"new\s", x[0].code[x[1]:])]
            if bare and re.match(r"(?i)max|limit|timeout|verify", o): miss = bare      # a bare constructor takes the library's default, which has no limit
            elif c < len(miss): continue
            if not miss or len(miss) > 4: continue
            same = {x[4].name for x in L if o in x[2] and x[4]}
            for s, off, os, _, f in miss:
                near = f and f.name in same
                conf = 48 if bare and miss is bare else 36 if re.match(r"(?i)timeout|signal|strict|redirect", o) else 50 if near else 46 if c >= 3 * len(miss) else 38
                out.append(lead(s, off, "shape-option-gap", conf, "CWE-1188" if not re.match(r"(?i)max|limit|timeout", o) else "CWE-770", f"{n}() gets `{o}` in {c} other call(s){' in the same function' if near else ''}, not here",
                                "A protection that this project adds elsewhere is absent on this call.", f"Pass `{o}` here too, or make it the default inside {n}()."))


def companion(sources, out):
    """Functions that set the same state, where most also undo something and one does not."""
    sets = collections.defaultdict(list)
    for s in sources:
        if s.lang not in CODE: continue
        for f in s.funcs:
            c = s.code[f.start:f.end]
            if len(c) > 20000: continue
            calls = {m.group(1).split(".")[-1] for m in CALL.finditer(c)}
            for k in {(m.group(1), m.group(2)) for m in STATE.finditer(s.nc[f.start:f.end])}:
                sets[k].append((s, f, {x for x in calls if COMPANION.match(x)}))
    for (k, v), L in sets.items():
        L = [x for i, x in enumerate(L) if not any(y[1] is not x[1] and y[0] is x[0] and y[1].sig_start > x[1].sig_start and y[1].end < x[1].end for y in L)]
        if not 2 <= len(L) <= 30: continue
        cnt = collections.Counter(c for *_, cs in L for c in cs)
        for c, n in cnt.items():
            if n < 2 and len(L) > 2 or n == len(L) or n / len(L) < 0.34: continue
            for s, f, cs in L:
                if c not in cs:
                    m = next((m for m in STATE.finditer(s.nc, f.start, f.end) if m.group(1) == k), None)
                    out.append(lead(s, m.start() if m else f.sig_start, "shape-missing-companion", 48, "CWE-613" if re.search(r"(?i)revoke|invalidate|expire|rotate", c) else "CWE-459", f"{f.name}() sets {k} = {v} without {c}(), which {n} of {len(L)} sibling functions call",
                                    "The state changes, but what depended on the old state stays valid.", f"Call {c}() here, or record why this path does not need it."))


GUARD = re.compile(r"(?i)^(?:revoke|delete|invalidate|clear|expire|destroy|purge|remove|kill|logout|signOut)\w*(?:session|account|token|credential|access|device|grant|key|password|link)s?\w*$")


def around_helper(sources, out):
    """A helper sets a state and first takes away what was gained before. Another path sets the same state by itself."""
    F, H = [], []
    for s in sources:
        if s.lang not in CODE: continue
        for f in s.funcs:
            if f.end - f.start > 40000: continue
            calls = {m.group(1).split(".")[-1] for m in CALL.finditer(s.code, f.start, f.end)}; st = {(m.group(1), m.group(2)): m.start() for m in STATE.finditer(s.nc, f.start, f.end) if re.search(r"(?i)(?:update|set|save|patch|store)\w*\s*\([^;]{0,300}$", s.code[max(f.start, m.start() - 320):m.start()])}
            F.append((s, f, calls, st)); g = {c for c in calls if GUARD.match(c)}
            if st and g and f.name not in ("<file>", "async", "function") and len(f.name) > 6: H.append((s, f, st, g))
    for hs, h, hst, g in H:
        users = [x for x in F if h.name in x[2] and x[1] is not h]
        if len(users) < 2: continue
        for s, f, calls, st in F:
            if f is h or h.name in calls or calls & g or s is hs and f.sig_start <= h.sig_start <= f.end: continue
            for k in st.keys() & hst.keys():
                if s.func_at(st[k]) is f: out.append(lead(s, st[k], "shape-around-helper", 58, "CWE-287" if re.search(r"(?i)verif|confirm|enabled|trust|admin|approved", k[0]) else "CWE-696", f"{f.name}() sets {k[0]} = {k[1]} by itself; {h.name}() ({hs.rel}:{hs.line(h.sig_start)}), used by {len(users)} other functions, first calls {', '.join(sorted(g)[:3])}()",
                    "The project decided what must be taken away before this state is reached, and this path skips it.", f"Call {h.name}() here, or record why nothing gained earlier can matter on this path."))


HELPER = re.compile(r"(?i)^(?:read|load|fetch|download|consume|collect)\w*(?:limit|max|bounded|capped)\w*$|^(?:limited|bounded|capped)\w+$")
RAWREAD = re.compile(r"\b(?:await\s+)?(\w*[rR]es(?:ponse)?|\w*[rR]eply)\.(?:text|json|arrayBuffer|blob|bytes|read|content)\s*\(\s*\)")


def around_limit(sources, out):
    """The project has a reader with a size limit, and some places read the whole answer without it."""
    H = {f.name: (s, f) for s in sources if s.lang in CODE for f in s.funcs if HELPER.match(f.name)}
    if not H: return
    users = {n: sum(len(re.findall(r"\b" + n + r"\s*\(", s.code)) for s in sources) - 1 for n in H}; n = max(users, key=users.get)
    if users[n] < 3: return
    hs, h = H[n]
    for s in sources:
        if s.lang not in CODE: continue
        for m in RAWREAD.finditer(s.code):
            f = s.func_at(m.start())
            if not f or f.name in H or re.search(r"\bnew\s+(?:Response|Request)\b", s.code[f.start:f.end]): continue
            if re.search(r"(?:https?://|fetch\w*\s*\()", s.nc[f.start:f.end]): out.append(lead(s, m.start(), "shape-around-limit", 34 if re.search(r"(?:^|/)(?:apps?|scripts?|tools?|playground|client|viewer|\.github)/", s.rel) else 46, "CWE-770", f"{f.name}() reads the whole answer with {m.group(0).split('.')[-1].strip()}; {n}() ({hs.rel}:{hs.line(h.sig_start)}) limits the size in {users[n]} other places",
                "The other side decides how much memory this read takes.", f"Read it with {n}()."))


def mixed_names(s, f, ctx):
    """One name space for raw text and for the encoded form of everything else."""
    for m in re.finditer(r"typeof\s+(\w+)\s*={2,3}\s*['\"]string['\"]\s*\?\s*\1\s*:[^;{}]{0,200}?\b(\w*(?:hash|stringify|serialize|encode)\w*)\s*\(\s*\1|(\w+)\s+if\s+isinstance\(\s*\3\s*,\s*str\s*\)\s+else\s+(\w*(?:json\.dumps|hash|serialize|encode|repr)\w*)\s*\(\s*\3", s.nc[f.start:f.end], re.I):
        if re.search(r"(?i)key|cache|hash|serial|digest|id\b", f.name + f.sig): yield lead(s, f.start + m.start(), "shape-mixed-names", 48, "CWE-694", f"{f.name}() returns text as it is and {m.group(2) or m.group(4)}() of anything else", "A text can be equal to the encoded form of another value, so two things share one key.", "Encode text as well, or put a different prefix on each kind.")


OWNER = re.compile(r"(?i)owner|current_?user|request\.user|req\.user|session\[|session\.get|tenant|principal|get_jwt|identity|permission|authori[sz]e|can_?(?:view|read|edit|access)|has_?(?:perm|role|access)|check_|require_|ensure_|abort\(\s*403|is_?admin|(?:user|account|org|team|customer|author)_?id|createdBy|belongs")
LOGIN = re.compile(r"(?i)login_required|jwt_required|requires_auth|auth_required|token_required|IsAuthenticated|@Authenticated|isLoggedIn|requireLogin|requireAuth|ensureLoggedIn|authenticate|PreAuthorize\([^)]*isAuthenticated|get_current_user")


def by_id_only(s, f, ctx):
    """The page asks who you are, takes a record number from the address, and never asks whose record it is."""
    a = s.nc.rfind("\n\n", 0, f.sig_start) + 1; top, b = s.nc[max(a, f.sig_start - 400):f.start], s.nc[f.start:f.end]
    if s.lang not in ("python", "js", "java") or not LOGIN.search(top): return
    names = set(re.findall(r"<(?:\w+:)?(\w+)>|[:{](\w+)\}?(?=[/'\"])", top)); names = {x or y for x, y in names}
    if not names or OWNER.search(b): return
    v = r"(?:" + "|".join(re.escape(n) for n in names) + r"|(?:req|request)\.params\.(?:" + "|".join(re.escape(n) for n in names) + r"))"
    m = re.search(r"\.(?:get|get_or_404|get_object_or_404|findById|findByPk|findUnique|findOne|getById|getReferenceById|delete|destroy|deleteById)\s*\([^()\n]*\b" + v + r"\b|\bget_object_or_404\s*\([^()\n]*\b" + v + r"\b", b)
    if m: yield lead(s, f.start + m.start(), "shape-by-id-only", 50, "CWE-639", f"{f.name}() needs a login and loads a record by the number in the address, and nothing compares its owner with the caller", "Anyone with an account can walk through the numbers and read or change what belongs to others.", "Add the owner or tenant to the query, or compare it before use, and answer 404 for the rest.")


def length_from_data(s, f, ctx):
    """A length that the data itself states is used to read on, without a look at how much is left."""
    if s.lang != "c": return
    b = s.nc[f.start:f.end]; sig = s.nc[f.sig_start:f.start]
    p = re.search(r"\*\s*(\w+)\s*,\s*(?:const\s+)?(?:size_t|int|unsigned(?: int)?|u?int\d+_t|u32|ssize_t|long)\s+(\w*(?:len|size|n|cnt|count|avail|left|remain)\w*)\s*[,)]", sig, re.I)
    if not p: return
    buf, total = p.groups()
    for m in re.finditer(r"\b(\w+)\s*=\s*(?:\([\w ]+\)\s*)?(?:" + re.escape(buf) + r"\s*\[|\*\s*\(?\s*" + re.escape(buf) + r"\b|\w*(?:16|32|be|le|short|long)\w*\s*\(\s*&?" + re.escape(buf) + r"\b)[^;]*;", b):
        n, rest = m.group(1), b[m.end():]
        u = re.search(r"\b(?:memcpy|memmove|memcmp|memchr|strncpy|strndup|write|send|fwrite|\w*(?:copy|parse|read|update|append|decode)\w*)\s*\((?=[^;]*\b" + re.escape(buf) + r"\b)[^;]*[,(]\s*(?:\([\w ]+\)\s*)?" + re.escape(n) + r"\s*\)", rest)
        if not u: continue
        gap = rest[:u.start()]
        if re.search(r"\b(?:if|while|for|assert\w*|\w*(?:CHECK|check|ENSURE|need|avail)\w*)\s*\([^;{]*\b" + re.escape(n) + r"\b", gap): continue
        yield lead(s, f.start + m.end() + u.start(), "shape-length-from-data", 54, "CWE-125", f"{f.name}() takes `{n}` out of `{buf}` and reads that many bytes from it, and never compares it with what is left of `{total}`", "The sender states the length, so the read runs past the end of the message into other memory.", f"Reject the message when `{n}` is larger than what is left of `{total}`.")
        return


def stale_after_realloc(s, f, ctx):
    """realloc may move the block. The new address is kept in a second name, and the first one is still used."""
    if s.lang != "c": return
    b = s.nc[f.start:f.end]
    for m in re.finditer(r"(?:\b\w+\s*\*\s*)?\b(\w+)\s*=\s*(?:\([\w\s*]+\)\s*)?\w*realloc\s*\(\s*([^,()]+?)\s*,", b):
        new, old = m.group(1), m.group(2).strip()
        if new == old or re.sub(r"\W", "", new) == re.sub(r"\W", "", old): continue
        rest = b[m.end():]; o = re.escape(old).replace("\\ ", r"\s*")
        if re.search(r"(?:^|[^\w>.])" + o + r"\s*=\s*(?:\([\w\s*]+\)\s*)?" + new + r"\b", rest): continue
        u = re.search(r"(?:^|[^\w>.])\(?" + o + r"\)?\s*(?:\[|\+|,|\))", re.sub(r"\bfree\s*\([^)]*\)", lambda q: " " * len(q.group(0)), rest))
        if u: yield lead(s, f.start + m.end() + u.start() + 1, "shape-stale-after-realloc", 58, "CWE-416", f"{f.name}() keeps the result of realloc() in `{new}` and goes on with `{old}`", "The block may have moved, so this reads and writes memory that was given back.", f"Assign `{new}` back to `{old}` as soon as it is known not to be NULL."); return


HANDLER = re.compile(r"http\.ResponseWriter|\bgin\.Context|echo\.Context|fiber\.Ctx|\bgo\s+func\b")
SECRET = re.compile(r"(?i)token|secret|passw|otp|nonce|session|csrf|api_?key|salt|invite|reset|(?:^|[^a-z])key")
PHPIN = r"\$_(?:GET|POST|REQUEST|COOKIE|SERVER)\b"


def go_shared_map(s, f, ctx):
    """A map of the package written by a handler. Handlers run at the same time, and a concurrent map write ends the program."""
    if s.lang != "go" or not HANDLER.search(s.code[f.sig_start:f.end]): return
    shared = ctx["cache"].get(("map", s.rel))
    if shared is None: shared = ctx["cache"][("map", s.rel)] = set(re.findall(r"(?m)^(?:var\s+|\t)(\w+)\s*(?:map\[[^\n]*|=\s*(?:make\(\s*)?map\[)", s.code))
    b = s.code[f.start:f.end]
    writes = {}
    for m in re.finditer(r"\b(\w+)\s*\[[^\]\n]{0,200}\](?:\.\w+)?\s*(?:=(?!=)|\+\+|--|[-+*/|&]=)|\bdelete\s*\(\s*(\w+)\b", b): writes.setdefault(m.group(1) or m.group(2), m)
    for n, m in writes.items():
        if n in shared and not re.search(r"\bLock\s*\(\s*\)|\.Do\s*\(|atomic\.", b[:m.start()]):
            yield lead(s, f.start + m.start(), "shape-shared-map", 56, "CWE-362", f"{f.name}() writes the package map `{n}` and holds no lock", "Two requests at once write the same map. Go stops the whole program then, and counts go wrong before that.", "Hold a mutex around every access, or use sync.Map."); return


def weak_source_secret(s, f, ctx):
    """math/rand under the same name as crypto/rand. Only the import line tells them apart."""
    if s.lang != "go" or '"math/rand' not in s.nc[:6000]: return
    m = re.search(r"(?<![\w.])(?:m?rand\w*)\.(?:Read|Int\w*|Uint\w*|Perm|Float\w*|N)\s*\(", s.nc[f.start:f.end])
    if m and SECRET.search(f.name + " " + s.nc[f.start:f.end]) and not re.search(r'(?m)^\s*"crypto/rand"', s.nc[:6000]):
        yield lead(s, f.start + m.start(), "shape-weak-secret", 58, "CWE-338", f"{f.name}() draws a secret from math/rand", "The sequence can be computed from a few values or from the start time.", "Import crypto/rand.")


def php_direct(s, f, ctx):
    """PHP pages without functions: a request value that is included or printed as it is."""
    if s.lang != "php" or ctx["cache"].setdefault(("php", s.rel), f) is not f: return
    t = s.nc; bad = {}
    for m in re.finditer(r"\$(\w{1,60})\s*=(?!=)\s*([^;$]{0,200}(?:\$(?!_)[^;$]{0,200}){0,30}" + PHPIN + r"[^;]{0,300});", t):
        if not re.search(r"\(\s*(?:int|float|bool)\s*\)|intval|floatval|htmlspecialchars|htmlentities|basename|filter_|preg_match|in_array|strip_tags|urlencode|json_encode|md5|sha1|count\s*\(", m.group(2)): bad[m.group(1)] = m.start()
    val = r"(?:" + PHPIN + r"\s*\[[^\]]*\]" + ("|" + "|".join(r"\$" + v + r"\b" for v in bad) if bad else "") + r")"
    for rx, rule, cwe, conf, say, why, fix in ((r"\b(?:include|require)(?:_once)?\b\s*\(?[^;]{0,200}?" + val, "shape-php-include", "CWE-98", 68, "a request value chooses the file that is run", "The page runs whatever file the visitor names, also uploads and logs.", "Map a short list of names to files."),
                                               (r"<\?=\s*(?![^?]{0,300}(?:htmlspecialchars|htmlentities|intval|\be\(|esc_|urlencode|json_encode|number_format))[^?;]{0,200}?" + val, "shape-php-echo", "CWE-79", 64, "a request value is printed without encoding", "Markup from the address runs in the page of the visitor.", "Print htmlspecialchars($value, ENT_QUOTES).")):
        for m in re.finditer(rx, t):
            v = re.search(val, m.group(0)).group(0); n = v[1:] if not v.startswith("$_") else ""
            if n and re.search(r"(?:in_array|array_key_exists|isset\s*\(\s*\$\w+\s*\[|preg_match|ctype_\w+|basename)\s*\(?[^;{]{0,200}\$" + n + r"\b", t[bad[n]:m.start()]): continue
            yield lead(s, m.start(), rule, conf, cwe, f"{say}: `{v[:40]}`", why, fix)


def rust_unchecked(s, f, ctx):
    """unsafe that trusts a number from the caller."""
    if s.lang != "rust": return
    sig, b = s.code[f.sig_start:f.start], s.code[f.start:f.end]
    if not re.search(r"\bpub\b", s.code[max(0, f.sig_start - 40):f.start]): return
    P = dict(re.findall(r"\b(\w+)\s*:\s*(?:&\s*)?(\w+)", sig))
    for m in re.finditer(r"\bget_unchecked(?:_mut)?\s*\(\s*(\w+)|\bfrom_raw_parts(?:_mut)?\s*\(\s*\w+\s*,\s*(\w+)", b):
        n = m.group(1) or m.group(2); before = b[:m.start()]
        if n not in P or re.search(r"(?:\bif\b|assert\w*!|\bmatch\b|\bwhile\b|\.min\s*\(|\.get\s*\()[^;{]*\b" + n + r"\b|\b" + n + r"\s*\.\s*(?:min|clamp|checked_)", before): continue
        if m.group(2) and P[n] in ("usize", "u8", "u16"): continue
        yield lead(s, f.start + m.start(), "shape-unsafe-number", 56, "CWE-125" if m.group(1) else "CWE-119", f"{f.name}() passes `{n}` from its caller into unsafe code without a check", "A safe caller can make this read outside the slice." if m.group(1) else "A negative or wrong count from the caller becomes a huge length.", "Check it first, or make the function unsafe and state the rule."); return


def check_then_write(s, f, ctx):
    """Read a state, decide, write it. Two requests at once both read the old state."""
    if s.lang not in ("python", "js", "java", "go", "php"): return
    b = s.nc[f.start:f.end]
    if re.search(r"(?i)transaction|for\s+update|with_for_update|select_for_update|serializable|advisory_lock|\block\s*\(|\.lock\b|synchronized|mutex|atomic|on\s+conflict|setnx|\bnx\b", b): return
    for m in re.finditer(r"(?i)select\b[^'\"`;]{0,200}?\b(\w{0,30}(?:used|redeemed|claimed|status|state|balance|stock|quantity|remaining|count|paid|spent|limit)\w{0,30})\b[^'\"`;]{0,200}?\bfrom\s+(\w{1,60})", b):
        c, t = m.groups(); rest = b[m.end():]; g = re.search(r"\bif\b[^\n]{0,200}\b" + c + r"\b", rest)
        w = re.search(r"(?i)update\s+" + t + r"\s+set\b[^'\"`;]{0,200}?\b" + c + r"\s*=[^'\"`;]{0,200}", rest[g.end():]) if g else None
        if w and not re.search(r"(?i)where\b.*\b" + c + r"\b", w.group(0)):
            yield lead(s, f.start + m.end() + g.end() + w.start(), "shape-check-then-write", 54, "CWE-367", f"{f.name}() reads `{c}` from {t}, decides on it and writes it in a second statement", "Two requests at the same time both see the old value, so the thing is spent twice.", f"Do it in one statement (UPDATE ... WHERE the old {c} still holds) and look at the number of rows, or lock the row in a transaction."); return


def slow_compare(s, f, ctx):
    if s.lang != "java": return
    b = s.nc[f.start:f.end]
    m = re.search(r"\bArrays\.equals\s*\(([^;]*)\)", b)
    if m and re.search(r"(?i)hmac|\bmac\b|\bmac\w*\(|signature|x-sig|digest", b) and re.search(r"(?i)getHeader|getParameter|request|req\b|token|\bsig|expected|\bgot\b", b):
        yield lead(s, f.start + m.start(), "shape-slow-compare", 50, "CWE-208", f"{f.name}() compares a code of authenticity with Arrays.equals(), which stops at the first difference", "The time tells how many bytes were right, so the value can be guessed byte by byte.", "Use MessageDigest.isEqual().")


def freed_under_thread(s, f, ctx):
    """The new thread gets a pointer, and the starter frees it while the thread still reads."""
    if s.lang != "c": return
    b = s.code[f.start:f.end]
    for m in re.finditer(r"\b(?:pthread_create|thrd_create|_beginthread)\s*\([^;{}]*,\s*(?:\([\w\s*]+\)\s*)?(\w+)\s*\)", b):
        n, rest = m.group(1), b[m.end():]
        e = re.match(r"[^;{]*\{[^{}]*\}", rest); rest = " " * e.end() + rest[e.end():] if e else rest                    # the branch for a failed start may free it
        g = re.search(r"\bfree\s*\(\s*" + n + r"\s*\)", rest)
        if g and not re.search(r"\b(?:pthread_join|thrd_join|WaitForSingleObject|sem_wait|pthread_cond_wait|pthread_barrier_wait)\b", rest[:g.start()]):
            yield lead(s, f.start + m.end() + g.start(), "shape-freed-under-thread", 60, "CWE-416", f"{f.name}() starts a thread with `{n}` and frees `{n}` without waiting for it", "The thread reads memory that was already given back.", "Let the thread free it, or join the thread first."); return


PER_FUNC = (go_shared_map, weak_source_secret, php_direct, rust_unchecked, check_then_write, slow_compare, freed_under_thread, stale_after_realloc, by_id_only, length_from_data, mixed_names, ambiguous_key, unbounded_stream, literal_guard, follows_links, check_then_decode, header_state)


PER_FILE = 10


def mine(sources, errors=None):
    src = [s for s in sources if s.lang in CODE]
    ctx = dict(cache={}, links=sum(1 for s in src for f in s.funcs if NOLINK.search(s.code[f.start:f.end])), caps=int(any(STREAM.search(s.nc[f.start:f.end]) and CAP.search(s.code[f.start:f.end]) for s in src for f in s.funcs)))
    out = []
    for s in src:
        fs = s.funcs if s.lang != "php" else [Func("<page>", "", 0, 0, len(s.raw), s.rel)] + list(s.funcs)
        try:
            with limit(PER_FILE):                                       # one file that is slow costs only itself
                for f in fs:
                    if f.end - f.start > 60000: continue
                    for fn in PER_FUNC if f.name != "<page>" else (php_direct,): out += fn(s, f, ctx)
        except (RuleTimeout, RecursionError) as e:
            if errors is not None: errors.append(f"shapes: {s.rel} skipped ({type(e).__name__})")
    option_gap(src, out); companion(src, out); around_helper(src, out); around_limit(src, out)
    seen, uniq = set(), []
    for d in out:
        k = (d["rule"], d["src"].rel, d["src"].line(d["off"]))
        if k not in seen: seen.add(k); uniq.append(d)
    return uniq


# rule: (language, fires, silent)
CASES = {
    "shape-shared-map": ("go", "package p\nvar seen = map[string]int{}\nfunc h(w http.ResponseWriter, r *http.Request) {\n\tseen[r.URL.Path] = 1\n}\n", "package p\nvar seen = map[string]int{}\nfunc h(w http.ResponseWriter, r *http.Request) {\n\tmu.Lock()\n\tseen[r.URL.Path] = 1\n\tmu.Unlock()\n}\n"),
    "shape-weak-secret": ("go", "package p\nimport \"math/rand\"\nfunc newToken() int {\n\treturn rand.Intn(999999)\n}\n", "package p\nimport \"crypto/rand\"\nfunc newToken(b []byte) {\n\trand.Read(b)\n}\n"),
    "shape-php-include": ("php", "<?php\n$p = $_GET['p'];\nrequire 'pages/' . $p;\n", "<?php\n$p = $_GET['p'];\nif (!in_array($p, $ok, true)) { exit; }\nrequire 'pages/' . $p;\n"),
    "shape-php-echo": ("php", "<?php $q = $_POST['q']; ?>\n<b><?= $q ?></b>\n", "<?php $q = $_POST['q']; ?>\n<b><?= htmlspecialchars($q) ?></b>\n"),
    "shape-unsafe-number": ("rust", "pub fn at(b: &[u8], i: usize) -> u8 {\n    unsafe { *b.get_unchecked(i) }\n}\n", "pub fn at(b: &[u8], i: usize) -> u8 {\n    assert!(i < b.len());\n    unsafe { *b.get_unchecked(i) }\n}\n"),
    "shape-check-then-write": ("python", "def redeem(db, code):\n    r = db.one('select used from gift where code = ?', code)\n    if r.used:\n        return False\n    db.run('update gift set used = 1 where code = ?', code)\n    return True\n", "def redeem(db, code):\n    return db.run('update gift set used = 1 where code = ? and used = 0', code) == 1\n"),
    "shape-slow-compare": ("java", "class A { boolean ok(byte[] sig, byte[] body) { byte[] want = hmac(body); return Arrays.equals(want, sig); } }", "class A { boolean ok(byte[] sig, byte[] body) { byte[] want = hmac(body); return MessageDigest.isEqual(want, sig); } }"),
    "shape-freed-under-thread": ("c", "int go(void) {\n  struct j *a = make();\n  if (pthread_create(&t, 0, run, a)) { free(a); return -1; }\n  free(a);\n  return 0;\n}\n", "int go(void) {\n  struct j *a = make();\n  if (pthread_create(&t, 0, run, a)) { free(a); return -1; }\n  pthread_join(t, 0);\n  free(a);\n  return 0;\n}\n"),
    "shape-stale-after-realloc": ("c", "int grow(char **buf, size_t n, char c) {\n  char *t = realloc(*buf, n + 1);\n  if (!t) return -1;\n  (*buf)[n] = c;\n  return 0;\n}\n", "int grow(char **buf, size_t n, char c) {\n  char *t = realloc(*buf, n + 1);\n  if (!t) return -1;\n  *buf = t;\n  (*buf)[n] = c;\n  return 0;\n}\n"),
    "shape-by-id-only": ("python", "@app.route('/inv/<int:num>')\n@login_required\ndef inv(num):\n    return Invoice.query.get(num).to_json()\n", "@app.route('/inv/<int:num>')\n@login_required\ndef inv(num):\n    return Invoice.query.filter_by(id=num, owner_id=current_user.id).first_or_404().to_json()\n"),
    "shape-length-from-data": ("c", "int opt(const unsigned char *p, size_t len, unsigned char *o) {\n  size_t i = 0;\n  while (i + 2 <= len) { size_t n = p[i + 1]; memcpy(o, p + i + 2, n); i += 2 + n; }\n  return 0;\n}\n", "int opt(const unsigned char *p, size_t len, unsigned char *o) {\n  size_t i = 0;\n  while (i + 2 <= len) { size_t n = p[i + 1]; if (n > len - i - 2) return -1; memcpy(o, p + i + 2, n); i += 2 + n; }\n  return 0;\n}\n"),
    "shape-mixed-names": ("js", "function cacheKey(key){ return typeof key == 'string' ? key : stableHash(key); }", "function cacheKey(key){ return typeof key == 'string' ? 's:' + key : 'o:' + stableHash(key); }"),
    "shape-around-limit": ("js", "async function readWithLimit(r){ return cap(r); }\nasync function a(u){ return readWithLimit(await fetch(u)); }\nasync function b(u){ return readWithLimit(await fetch(u)); }\nasync function c(u){ return readWithLimit(await fetch(u)); }\nasync function d(u){ const response = await fetch(u); return response.text(); }", "async function readWithLimit(r){ return cap(r); }\nasync function a(u){ return readWithLimit(await fetch(u)); }\nasync function b(u){ return readWithLimit(await fetch(u)); }\nasync function c(u){ return readWithLimit(await fetch(u)); }\nasync function d(u){ const response = await fetch(u); return readWithLimit(response); }"),
    "shape-around-helper": ("js", "function promoteOwner(u){ deleteAccounts(u); deleteUserSessions(u); return updateUser(u, { emailVerified: true }); }\nfunction viaLink(u){ return promoteOwner(u); }\nfunction viaOtp(u){ return promoteOwner(u); }\nfunction viaForm(u){ return updateUser(u, { emailVerified: true }); }", "function promoteOwner(u){ deleteAccounts(u); deleteUserSessions(u); return updateUser(u, { emailVerified: true }); }\nfunction viaLink(u){ return promoteOwner(u); }\nfunction viaOtp(u){ return promoteOwner(u); }\nfunction viaForm(u){ return promoteOwner(u); }"),
    "shape-ambiguous-key": ("js", "function stableKey(o){ let r=''; for (const k of Object.keys(o).sort()) { r += k + ':' + stableKey(o[k]) + ','; } return r; }", "function stableKey(o){ let r=''; for (const k of Object.keys(o).sort()) { r += JSON.stringify(k) + ':' + stableKey(o[k]) + ','; } return r; }"),
    "shape-unbounded-stream": ("js", "async function readAll(res){ let buf=''; const r = res.body.getReader(); while (true) { const {done, value} = await r.read(); if (done) break; buf += value; } return buf; }", "async function readAll(res){ let buf=''; const r = res.body.getReader(); while (true) { const {done, value} = await r.read(); if (done) break; buf += value; if (buf.length > MAX_BYTES) throw new Error('too large'); } return buf; }"),
    "shape-literal-host-guard": ("js", "function assertSafeUrl(u){ const h = new URL(u).hostname; if (h === 'localhost' || h.startsWith('127.0.0')) { throw new Error('blocked'); } }", "async function assertSafeUrl(u){ const h = new URL(u).hostname; const a = await dns.lookup(h, {all:true}); if (a.some(x => isPrivate(x.address))) { throw new Error('blocked'); } }"),
    "shape-follows-symlink": ("python", "import os, shutil\ndef write_cfg(root):\n    if os.path.islink(root) or os.lstat(root):\n        raise ValueError\n\ndef clean_logs(root):\n    shutil.rmtree(root + '/logs')\n", "import os, shutil\ndef write_cfg(root):\n    if os.lstat(root):\n        raise ValueError\n\ndef clean_logs(root):\n    if os.lstat(root + '/logs').st_mode:\n        raise ValueError\n    shutil.rmtree(root + '/logs')\n"),
    "shape-check-then-decode": ("js", "function gate(p){ if (p.startsWith('/admin')) { return deny(); } const q = decodeURIComponent(p); return serve(q); }", "function gate(p){ const q = decodeURIComponent(p); if (q.startsWith('/admin')) { return deny(); } return serve(q); }"),
    "shape-header-as-state": ("js", "function respond(req, url){ const p = req.headers.get('x-app-pathname'); url.pathname = p; return route(url); }", "function respond(req, url){ const p = req.headers.get('x-app-pathname'); if (!verifyHmac(req)) { return null; } url.pathname = p; return route(url); }"),
    "shape-option-gap": ("js", "function a(h, p){ const x = compileIt(h, { validate: false, encode: enc }); const y = compileIt(p, { validate: false }); return x + y; }", "function a(h, p){ const x = compileIt(h, { validate: false, encode: enc }); const y = compileIt(p, { validate: false, encode: enc }); return x + y; }"),
    "shape-missing-companion": ("js", "function viaLink(u){ update(u, { emailVerified: true }); revokeUnproven(u); }\nfunction viaOtp(u){ update(u, { emailVerified: true }); revokeUnproven(u); }\nfunction viaForm(u){ update(u, { emailVerified: true }); }", "function viaLink(u){ update(u, { emailVerified: true }); revokeUnproven(u); }\nfunction viaOtp(u){ update(u, { emailVerified: true }); revokeUnproven(u); }\nfunction viaForm(u){ update(u, { emailVerified: true }); revokeUnproven(u); }"),
}


def selftest():
    from srcmodel import Source
    bad = []
    for rule, (lg, fires, silent) in CASES.items():
        for t, want in ((fires, True), (silent, False)):
            if any(d["rule"] == rule for d in mine([Source("x", "x." + lg, lg, t)])) != want: bad.append((rule, "silent on its case" if want else "fires on the safe pair"))
    return bad


if __name__ == "__main__":
    b = selftest(); print(f"{len(CASES)} shapes, {len(b)} wrong", *b); raise SystemExit(1 if b else 0)
