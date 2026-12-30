"""Taint tracking for Java, Kotlin, Python, JavaScript, TypeScript, Go, Rust and PHP.

Follows outside input through assignments, collections, builders and calls to functions in the same
tree, and reports when it reaches a sensitive operation without the fix for that operation. Statement
order is respected; branches are merged. A numeric conversion does not end the flow:
the argument stays tainted, because an int from input can still be a size, an index or an amount."""
from __future__ import annotations

import re

from srcmodel import KEYWORDS, args_at, close_paren

SRC = {
    "java": r"\b\w*(?:[rR]equest|req)\w*\s*\.\s*(?:getParameter\w*|getHeader\w*|getCookies|getQueryString|getInputStream|getReader|getPathInfo|getPart\w*|getRequestURI|getRequestURL)\s*\(|\bSystem\s*\.\s*getenv\s*\(|\bexchange\.getRequestBody|\.readLine\s*\(\s*\)|ConsumerRecord\b[^;]*\.value\s*\(",
    "python": r"\brequest\.(?:args|form|json|data|values|headers|cookies|files|GET|POST|body|query_params|path_params|get_json|get_data|query_string|url|path)\b|\binput\s*\(|\bsys\.argv\b|\bself\.(?:get_argument|request)\b|\bos\.environ\b|\bmsg\.value\b",
    "js": r"\b(?:req|request|ctx|ctx\.request)\.(?:body|query|params|headers|cookies|url|originalUrl|path|files?)\b|\b(?:window\.|document\.)?location\.(?:hash|search|href|pathname)\b|\bdocument\.(?:URL|referrer|cookie)\b|\bprocess\.argv\b|\bevent\.data\b|\bmessage\.value\b",
    "go": r"\br(?:eq)?\.(?:FormValue|PostFormValue|PathValue|URL|Header|Body|Form|PostForm|Cookie|Cookies|MultipartForm|RequestURI|Host)\b|\bc\.(?:Query|Param|PostForm|GetHeader|DefaultQuery|QueryParam|FormValue|Params|Body)\s*\(|\bmux\.Vars\s*\(|\bchi\.URLParam\s*\(|\bos\.Args\b|\bstub\.Get(?:Args|StringArgs|FunctionAndParameters)\s*\(|\bmsg\.Value\b",
    "rust": r"\benv::args(?:_os)?\s*\(|\bstdin\s*\(\s*\)|\bread_line\s*\(|\.into_inner\s*\(\s*\)|\bbody::to_bytes\s*\(|\.headers\s*\(\s*\)\s*\.get\s*\(|\.(?:query_string|match_info|uri|path_and_query)\s*\(\s*\)|\bfrom_(?:be|le|ne)_bytes\s*\(|\.get_(?:u|i)(?:8|16|32|64)(?:_le)?\s*\(\s*\)|\.payload\s*\(\s*\)",
    "php": r"\$_(?:GET|POST|REQUEST|COOKIE|SERVER|FILES)\b|\bgetallheaders\s*\(|php://input",
}
PARAM_SRC = {"java": r"@(?:RequestParam|PathVariable|RequestBody|RequestHeader|CookieValue|QueryParam|PathParam|FormParam|HeaderParam|KafkaListener|Payload)\b",
             "rust": r"\b(?:web::)?(?:Query|Path|Json|Form|Multipart|Bytes|RawQuery|TypedHeader)\s*[<(]|\bHeaderMap\b"}
WEB_RUST = re.compile(r"\b(?:actix_web|actix|rocket|axum|warp|hyper|poem|tide)::|web::(?:Query|Path|Json|Form)")
NUM = re.compile(r"\b(?:Integer|Long|Short|Double|Float|Boolean)\.(?:parse\w+|valueOf)\s*\(|\bnew\s+BigDecimal\s*\(|\bUUID\.fromString\s*\(|(?<![\w.])(?:int|float|bool|Decimal|len|Number|parseInt|parseFloat|intval|floatval|uuid\.UUID)\s*\(|\bstrconv\.(?:Atoi|Parse\w+)\s*\(|\.parse::<\s*(?:[ui](?:8|16|32|64|128|size)|f\d+|bool|Uuid)|\.(?:length|size|hashCode|equals|isEmpty|matches|contains|startsWith|endsWith|indexOf|len|is_empty)\s*\(\s*[^()]*\)\s*$")
CLEAN = {
    "sql": r"encodeForSQL|quote_ident|sql\.Identifier|escape_string|escapeId|mysql_real_escape|quote_literal|\bmogrify\b",
    "command": r"shlex\.quote|escapeshellarg|encodeForOS|shell_escape",
    "path": r"FilenameUtils\.getName|\bbasename\b|secure_filename|filepath\.Base|\.file_name\s*\(|path\.basename|safe_join|getCanonicalPath|toRealPath|realpath|canonicalize|EvalSymlinks|os\.OpenInRoot|is_relative_to|filepath\.IsLocal|(?P<joined>\w+)\s*(?:,\s*\w+\s*)?:?=\s*filepath\.(?:Join|Clean|Abs)\s*\([\s\S]{0,400}?!\s*strings\.HasPrefix\s*\(\s*(?:filepath\.\w+\(\s*)?(?P=joined)\b",
    "xss": r"encodeForHTML\w*|escapeHtml\w*|htmlEscape|html\.escape|HTMLEscapeString|htmlspecialchars|htmlentities|DOMPurify|sanitizeHtml|encodeURIComponent|Encode\.for\w+|\bescape\s*\(|URLEncoder|bleach\.clean|encode_text",
    "ldap": r"encodeForLDAP|encodeForDN|escape_filter_chars|EscapeFilter|LdapEncoder", "xpath": r"encodeForXPath", "url": r"(?i)allow(?:ed|list)|whitelist|isSafeUrl|url_has_allowed|is_private|isSiteLocal", "redirect": r"(?i)allow(?:ed|list)|url_has_allowed|url_for|isLocalUrl|isSafe",
    "code": r"literal_eval", "header": r"encodeURI|URLEncoder|replaceAll\([^)]*\\r|quote\(", "trust": r"$^", "deserialise": r"weights_only|SafeLoader|ObjectInputFilter|setObjectInputFilter", "size": r"\bmin\s*\(|\.min\s*\(|checked_|try_from|clamp|\bget\s*\(", "xxe": r"defused",
}
# only programs for which "--" really ends the options; wrappers (kubectl exec, docker exec, timeout, nohup) take a command there
ENDOPTS = re.compile(r'exec\.Command(?:Context)?\s*\(\s*(?:[\w.]+(?:\(\s*\))?\s*,\s*)?"(?:/(?:usr/)?s?bin/)?(?:git|ping6?|grep|rm|rmdir|cp|mv|ls|cat|mkdir|touch|chmod|chown|ln|stat|wc|head|tail|du|sha(?:1|256|512)sum|md5sum)"(?![^)]*"(?:foreach|run|exec|bisect|rebase|-c|-x|--exec)")[^)]*"--"\s*,')
J = "java"; P = "python"; N = "js"; G = "go"; R = "rust"; H = "php"
SINK = [  # kind, languages, call pattern (ends at the bracket), argument index or None for any
    ("sql", J, r"\.\s*(?:execute(?:Query|Update|LargeUpdate|Batch)?|addBatch|prepareStatement|prepareCall|createQuery|createNativeQuery|createSQLQuery|queryFor\w+|query|update|batchUpdate|nativeQuery)\s*\(", 0),
    ("sql", P, r"\.\s*(?:execute|executemany|executescript|raw|extra|read_sql(?:_query)?)\s*\(|\btext\s*\(", 0), ("sql", N, r"\.\s*(?:query|execute|raw|\$queryRawUnsafe|\$executeRawUnsafe|exec|prepare)\s*\(", 0),
    ("sql", G, r"\.\s*(?:Query|QueryRow|Exec|Prepare|Raw)\s*\(", 0), ("sql", G, r"\.\s*(?:QueryContext|QueryRowContext|ExecContext|PrepareContext)\s*\(", 1), ("sql", R, r"\b(?:sqlx::)?(?:query|query_as|query_scalar|raw_sql|sql_query)(?:::<[^(]*>)?\s*\(|\.\s*(?:batch_execute|simple_query|execute|query|query_one|prepare)\s*\(", 0), ("sql", H, r"(?:mysqli?_query|->query|->exec|pg_query)\s*\(", None),
    ("command", J, r"\.exec\s*\(|new\s+(?:java\.lang\.)?ProcessBuilder\s*\(|\.command\s*\(", None), ("command", P, r"\bos\.(?:system|popen|exec\w+|spawn\w+)\s*\(|\bsubprocess\.\w+\s*\(|\bcreate_subprocess_shell\s*\(", 0), ("command", N, r"\b(?:child_process\.|cp\.)?(?:exec|execSync|spawn|spawnSync|execFile)\s*\(", 0),
    ("command", G, r"\bexec\.Command(?:Context)?\s*\(", None), ("command", R, r"\bCommand::new\s*\(|\.args?\s*\(", None), ("command", H, r"\b(?:system|exec|shell_exec|passthru|popen|proc_open)\s*\(", 0),
    ("path", J, r"new\s+(?:java\.io\.)?(?:File|FileInputStream|FileOutputStream|FileReader|FileWriter|RandomAccessFile)\s*\(|\b(?:Paths\.get|Path\.of)\s*\(|\bFiles\.\w+\s*\(", None), ("path", P, r"(?<![\w.])open\s*\(|\bos\.(?:open|remove|unlink|rename|listdir|makedirs)\s*\(|\bsend_file\s*\(|\bshutil\.\w+\s*\(", 0),
    ("path", N, r"\bfs(?:\.promises)?\.\w+\s*\(|\bsendFile\s*\(|\bcreateReadStream\s*\(|\breadFile(?:Sync)?\s*\(", 0), ("path", G, r"\bos\.(?:Open|OpenFile|Create|ReadFile|WriteFile|Remove|RemoveAll|MkdirAll)\s*\(|\bioutil\.(?:ReadFile|WriteFile)\s*\(|\bhttp\.ServeFile\s*\(", None), ("path", R, r"\b(?:File::(?:open|create)|(?:tokio::)?fs::\w+|NamedFile::open\w*)\s*\(", 0), ("path", H, r"\b(?:fopen|file_get_contents|readfile|unlink|file_put_contents|include|require)\s*\(", 0),
    ("xss", J, r"getWriter\s*\(\s*\)\s*\.\s*(?:print|println|write|format|printf|append)\s*\(|\b(?:out|writer|printWriter)\s*\.\s*(?:print|println|write|format|printf)\s*\(", None), ("xss", N, r"\bres(?:ponse)?\.(?:send|write|end)\s*\(|\bdocument\.write(?:ln)?\s*\(|\binsertAdjacentHTML\s*\(", None), ("xss", P, r"\b(?:make_response|HttpResponse|HTMLResponse|Markup|mark_safe|render_template_string)\s*\(", 0), ("xss", G, r"\bfmt\.Fprint(?:f|ln)?\s*\(\s*w\b|\btemplate\.HTML\s*\(|\bw\.Write\s*\(", None), ("xss", R, r"\bHtml\s*\(|\bPreEscaped\s*\(", 0),
    ("ldap", J, r"\.\s*search\s*\(", None), ("ldap", P, r"\.\s*search(?:_s|_ext)?\s*\(\s*[^,]*,\s*(?:ldap|SCOPE)", None), ("xpath", J, r"\bxp\w*\s*\.\s*(?:evaluate|compile)\s*\(|XPath\w*[^;]{0,60}\.\s*(?:evaluate|compile)\s*\(", 0),
    ("url", J, r"new\s+(?:java\.net\.)?URL\s*\(|\bURI\.create\s*\(|\.getForObject\s*\(|\.getForEntity\s*\(|\.uri\s*\(", 0), ("url", P, r"\b(?:requests|httpx|session)\.(?:get|post|put|delete|head|request)\s*\(|\burlopen\s*\(", None), ("url", N, r"(?<![\w.])fetch\s*\(|\baxios(?:\.\w+)?\s*\(|\bhttps?\.(?:get|request)\s*\(", 0), ("url", G, r"\bhttp\.(?:Get|Post|Head|NewRequest(?:WithContext)?)\s*\(", None), ("url", R, r"\breqwest::(?:blocking::)?get\s*\(|\bclient\.(?:get|post|put|request)\s*\(", None),
    ("redirect", J, r"\.sendRedirect\s*\(", 0), ("redirect", P, r"(?<![\w.])(?:redirect|HttpResponseRedirect|RedirectResponse)\s*\(", 0), ("redirect", N, r"\bres\.redirect\s*\(", None), ("redirect", G, r"\bhttp\.Redirect\s*\(", None), ("redirect", R, r"\bRedirect::(?:to|temporary|permanent)\s*\(", 0),
    ("code", J, r"\.eval\s*\(|\bClass\.forName\s*\(|parseExpression\s*\(", 0), ("code", P, r"(?<![\w.])(?:eval|exec|compile|__import__)\s*\(", 0), ("code", N, r"(?<![\w.])(?:eval|Function|setTimeout|require)\s*\(|\bvm\.\w+\s*\(", 0), ("code", H, r"\b(?:eval|assert|create_function)\s*\(", 0),
    ("header", J, r"\.(?:setHeader|addHeader)\s*\(", 1), ("trust", J, r"\bsession\b[\w()]*\s*\.\s*(?:setAttribute|putValue)\s*\(|getSession\s*\([^)]*\)\s*\.\s*(?:setAttribute|putValue)\s*\(", None), ("deserialise", P, r"\b(?:pickle|cPickle|marshal|dill)\.loads?\s*\(|\byaml\.(?:unsafe_)?load\s*\(", 0), ("deserialise", J, r"new\s+(?:java\.io\.)?ObjectInputStream\s*\(|\bXMLDecoder\s*\(", 0),
    ("size", R, r"\bwith_capacity\s*\(|\bvec!\s*\[\s*[^;\]]+;|\bfrom_raw_parts(?:_mut)?\s*\(|\.set_len\s*\(|\.reserve(?:_exact)?\s*\(|\bset_length\s*\(|\.resize\s*\(", None), ("size", G, r"\bmake\s*\(\s*\[\]", None), ("size", J, r"\bnew\s+byte\s*\[|\bByteBuffer\.allocate(?:Direct)?\s*\(", None),
]
INFO = {
    "sql": ("CWE-89", 74, "Outside input is part of the SQL text.", "Bind it as a parameter. For names and sort order, pick from a fixed list."), "command": ("CWE-78", 74, "Outside input is part of a command.", "Run a fixed program with an argument list and no shell, and validate each argument."),
    "path": ("CWE-22", 60, "Outside input chooses a file path.", "Resolve the path and require that it stays inside the intended folder."), "xss": ("CWE-79", 62, "Outside input is written to a page without encoding.", "Encode for the exact context, or let an auto-escaping template write it."),
    "ldap": ("CWE-90", 68, "Outside input is part of an LDAP query.", "Escape it with the filter encoder."), "xpath": ("CWE-643", 70, "Outside input is part of an XPath expression.", "Bind an XPath variable."), "url": ("CWE-918", 60, "Outside input chooses where the server connects.", "Allow named hosts only, and reject private and metadata addresses after resolution."),
    "redirect": ("CWE-601", 58, "Outside input chooses the redirect target.", "Allow relative paths or listed hosts only."), "code": ("CWE-94", 76, "Outside input is evaluated as code or chooses the class to load.", "Use a fixed dispatch table."), "header": ("CWE-113", 40, "Outside input enters a response header.", "Reject carriage return and line feed."),
    "trust": ("CWE-501", 46, "Unvalidated input is stored in the trusted session.", "Validate first, and store only the validated value."), "deserialise": ("CWE-502", 76, "Outside bytes are turned into objects.", "Use a data-only format such as JSON with a schema."), "size": ("CWE-770", 56, "Outside input decides an allocation size, length or raw slice.", "Check it against a fixed maximum and the bytes really available."),
}
META = {f"taint-{k}": (v[0], v[2], v[3]) for k, v in INFO.items()}
IDENT = re.compile(r"(?<![\w.$])\$?[A-Za-z_]\w*")
ASSIGN = {"java": r"(?:^|[;{}\n()]|\belse\b)\s*(?:final\s+)?(?:[\w.<>\[\], ?]+?\s+)?(\w+)\s*(?:\[[^\]]*\]\s*)?(\+?=)(?!=)\s*", "python": r"(?:^|\n)[ \t]*(\w+)(?:\[[^\]]*\]|\.\w+)?\s*(?::\s*[\w\[\], .]+)?\s*(\+?=)(?!=)\s*", "js": r"(?:^|[;{}\n)]|\belse\b)\s*(?:const\s+|let\s+|var\s+)?(\w+|\{[\w\s,:]+\}|\[[\w\s,]+\])\s*(?::\s*[\w<>\[\]| ]+)?\s*(\+?=)(?![=>])\s*",
          "go": r"(?:^|[;{}\n])\s*(?:var\s+)?(\w+(?:\s*,\s*\w+)*)\s*(?:[\w.\[\]*]+\s*)?(:=|\+?=)(?!=)\s*", "rust": r"(?:^|[;{}\n])\s*(?:let\s+(?:mut\s+)?)?(\w+|\([\w\s,]+\)|(?:Ok|Some)\(\w+\))\s*(?::\s*[^=;]+)?\s*(\+?=)(?![=>])\s*", "php": r"(?:^|[;{}\n(])\s*(\$\w+)(?:\[[^\]]*\])?\s*([.+]?=)(?![=>])\s*"}
ASSIGN = {k: re.compile(v) for k, v in ASSIGN.items()}
LOOPV = {"java": re.compile(r"\bfor\s*\(\s*(?:final\s+)?[\w.<>, ]+\s+(\w+)\s*:\s*([^)]+)\)"), "python": re.compile(r"\bfor\s+(\w+)\s+in\s+([^:\n]+):"), "js": re.compile(r"\bfor\s*\(\s*(?:const|let|var)\s+(\w+)\s+(?:of|in)\s+([^)]+)\)"), "go": re.compile(r"\bfor\s+(?:\w+\s*,\s*)?(\w+)\s*:=\s*range\s+([^{]+)\{"), "rust": re.compile(r"\bfor\s+(\w+)\s+in\s+([^{]+)\{"), "php": re.compile(r"\bforeach\s*\(\s*([^)]*?)\s+as\s+(?:\$\w+\s*=>\s*)?(\$\w+)\s*\)")}
MUT = re.compile(r"(?<![\w.])(\$?\w+)\s*\.\s*(add|addAll|put|append|insert|push|push_str|extend|set|offer|addLast|addFirst|concat|write|WriteString|arg|args|read_line|read_to_string|read_to_end|update)\s*\(")


class Taint:
    def __init__(self, sources):
        self.fn, self.sum, self.busy, self.out = {}, {}, set(), {}
        for s in sources:
            if s.lang in SRC:
                for f in s.funcs: self.fn.setdefault((s.lang, f.name), []).append((s, f))
        self.sources = [s for s in sources if s.lang in SRC]
        self.srx = {k: re.compile(v) for k, v in SRC.items()}; self.rust = re.compile(SRC["rust"].replace(r"|\.into_inner\s*\(\s*\)", "").replace(r"|\.payload\s*\(\s*\)", "").replace(r"|\.headers\s*\(\s*\)\s*\.get\s*\(", "")); self.web = {s.rel for s in sources if s.lang == "rust" and WEB_RUST.search(s.code)}
        self.snk = {}
        for kind, lg, rx, i in SINK: self.snk.setdefault(lg, []).append((kind, re.compile(rx), i))
        self.crx = {k: re.compile(v) for k, v in CLEAN.items()}

    def resolve(self, s, name):
        c = self.fn.get((s.lang, name), [])
        same = [x for x in c if x[0] is s]
        return (same or c) if len(same or c) <= 4 else []

    @staticmethod
    def params(s, f):
        i = f.sig.find("(", f.sig.find(f.name) if f.name in f.sig else 0)
        if s.lang == "go":
            m = re.search(re.escape(f.name) + r"\s*(?:\[[^\]]*\])?\s*\(", f.sig); i = m.end() - 1 if m else i
        sp, _ = args_at(f.sig, i) if i >= 0 else ([], -1)
        out = []
        for a, b in sp:
            t = f.sig[a:b].strip()
            if not t: continue
            if s.lang == J: n = re.search(r"(\w+)\s*(?:\[\])?$", t)
            elif s.lang == R:
                n = re.match(r"(?:mut\s+)?(?:\w+(?:::\w+)*\(\s*(?:mut\s+)?)?(\w+)\)?\s*:", t); n = n or re.match(r"&?\s*(?:mut\s+)?(self)\b", t)
            elif s.lang == H: n = re.search(r"(\$\w+)", t)
            else: n = re.match(r"\W*(\w+)", t)
            out.append((n.group(1) if n else "?", t))
        if s.lang in (P, R) and out and out[0][0] in ("self", "cls"): out = out[1:]
        return out

    # a taint value: (origin, frozenset of kinds already made safe)
    def value(self, s, e, env, depth, off=None):
        """Taint of an expression, or None."""
        t = e.strip()
        if not t: return None
        if NUM.match(t) and close_paren(t, t.find("(")) >= len(t) - 2:   # unwrap, do not drop: the argument stays tainted
            p = t.find("("); z = close_paren(t, p)
            if z > 0: t = t[p + 1:z].strip() or t
        if re.search(r"\.(?:length|size|len|hashCode|equals|equalsIgnoreCase|isEmpty|is_empty|matches|contains|startsWith|endsWith|indexOf|exists|isdigit|isalnum)\s*\([^()]*\)\s*$|\.length\s*$", t) and not re.search(r"\+|\?", t): return None
        best = None
        m = (self.srx[s.lang] if s.lang != "rust" or s.rel in self.web else self.rust).search(t)
        if m and not NUM.search(t[:m.start()]): best = ("input `" + re.sub(r"\s+", "", m.group(0)).rstrip("(")[:40] + "`", frozenset())
        cut = t
        for q in reversed(list(NUM.finditer(t))):             # unwrap numeric conversions: the argument stays tainted
            p = t.find("(", q.start()); z = close_paren(t, p) if p >= 0 else -1
            if z > 0 and not q.group(0).startswith("."): cut = cut[:q.start()] + cut[p + 1:z] + cut[z + 1:]
        # keyed reads of a map whose key is known
        k = re.match(r"(?:\(\s*[\w.<>\[\]]+\s*\)\s*)?(\w+)\s*(?:\.\s*get\s*\(\s*|\[\s*)([\"'][^\"']*[\"'])\s*[\)\]]", t)
        if k and (k.group(1), k.group(2)) in env: return env[(k.group(1), k.group(2))]
        # calls into the same tree
        done = set()
        for c in re.finditer(r"(?<![\w$])([A-Za-z_]\w*)\s*(?:::<[^(]*>)?\(", cut):
            n = c.group(1)
            if n in KEYWORDS or depth <= 0: continue
            cands = self.resolve(s, n)
            if not cands: continue
            sp, z = args_at(cut, c.end() - 1)
            if z < 0: continue
            vals = [self.value(s, cut[a:b], env, depth - 1) for a, b in sp]
            ret = None
            for g, f in cands:
                r, hits = self.summary(g, f, depth - 1)
                if r is not None:
                    if isinstance(r[0], int):
                        if r[0] < len(vals) and vals[r[0]]: ret = (vals[r[0]][0], vals[r[0]][1] | r[1])
                    else: ret = (r[0] + f" returned by {n}()", r[1])
                if off is not None:
                    for i, kind, line in hits:
                        if i < len(vals) and vals[i] and kind not in vals[i][1]: self.report(s, off, kind, vals[i][0], f"passed to {n}(), used at {g.rel}:{line}")
            done.add((c.start(), z)); best = best or ret
            if ret is None: cut = cut[:c.start()] + " " * (z + 1 - c.start()) + cut[z + 1:]
        for v in IDENT.finditer(re.sub(r"\"(?:\\.|[^\"\\])*\"" if s.lang not in (P, N, R, H) else r"(?<![fF`])\"[^\"{$]*\"", lambda q: " " * len(q.group(0)), cut)):
            if v.group(0) in env and (best is None) and env[v.group(0)]:
                if any(a <= v.start() < b for a, b in done): continue
                best = env[v.group(0)]
        if s.lang in (P, R, N) and best is None:
            for v in re.finditer(r"\{(\w+)[^{}]*\}", cut):
                if env.get(v.group(1)): best = env[v.group(1)]
        if best is None: return None
        safe = {k for k, rx in self.crx.items() if rx.search(t)}
        return (best[0], best[1] | safe) if safe else best

    def summary(self, s, f, depth):
        """(taint of the return value: parameter index or source text, sinks reached by parameters)."""
        k = (s.rel, f.start)
        if k in self.sum: return self.sum[k]
        if k in self.busy or depth <= 0: return None, []
        self.busy.add(k)
        ps = self.params(s, f)
        ret, hits = None, []
        base = self.walk(s, f, {}, depth, None)
        if base: ret = base
        for i, (p, _) in enumerate(ps[:8]):
            got = []
            r = self.walk(s, f, {p: (i, frozenset())}, depth, got)
            if r and isinstance(r[0], int) and ret is None: ret = r
            hits += [(i, kind, line) for (o, kind, line) in got if o == i]
        self.busy.discard(k); self.sum[k] = (ret, hits)
        return self.sum[k]

    def report(self, s, off, kind, origin, detail=""):
        k = (kind, s.rel, s.line(off))
        self.out.setdefault(k, (s, off, f"{origin} reaches {kind} sink" + (": " + detail if detail else "")))

    def walk(self, s, f, env, depth, collect, top=False):
        env = dict(env); T = s.nc; ret = None
        ev = []
        a, b = f.start, f.end
        for m in ASSIGN[s.lang].finditer(s.code, a, b): ev.append((m.start(1), 1, m))
        for m in MUT.finditer(s.code, a, b): ev.append((m.start(), 2, m))
        for m in re.finditer(r"\breturn\b", s.code[a:b]): ev.append((a + m.start(), 4, None))
        for m in re.compile(r"(?<![\w$])([A-Za-z_]\w*)\s*\(").finditer(s.code, a, b):
            if m.group(1) not in KEYWORDS and (s.lang, m.group(1)) in self.fn: ev.append((m.start(), 5, m))
        for m in LOOPV[s.lang].finditer(s.code, a, b): ev.append((m.start(), 0, m))
        for kind, rx, i in self.snk.get(s.lang, []):
            for m in rx.finditer(s.code, a, b): ev.append((m.end() - 1, 3, (kind, i, m)))
        for o, k, m in sorted(ev, key=lambda x: (x[0], x[1])):
            if k == 0:
                x, y = (m.group(1), m.group(2)) if s.lang != H else (m.group(2), m.group(1))
                v = self.value(s, T[m.start(2):m.end(2)] if s.lang != H else y, env, depth)
                if v: env[x] = v
            elif k == 1:
                e = self.end(s, m.end(), b); r = T[m.end():e]
                v = self.value(s, r, env, depth, o if top else None)
                for n in re.findall(r"\$?\w+", m.group(1)):
                    if n in ("Ok", "Some", "_", "err"): continue
                    if v: env[n] = v
                    elif m.group(2) != "=" and m.group(2) != ":=": pass
                    elif n in env and not re.match(r"\s*(?:[\"'][^\"']*[\"']|null|None|nil|true|false|\d+)\s*$", r) and not re.search(r"\b(?:if|else)\b[^;{}]*$", s.code[max(a, o - 200):o]): env.pop(n)
                    elif n in env and self.depth(s, a, o) <= 1 and not re.search(r"\b(?:if|else|elif|for|while)\b", s.code[max(s.code.rfind(x, a, o) for x in ";{}"):o] if s.lang != P else (" if " if re.search(r"\n[ \t]{8,}$", s.code[max(0, o - 40):o]) else "")): env.pop(n)
                    kk = re.match(r"\s*(?:\[\s*([\"'][^\"']*[\"'])\s*\])", T[m.end(1):m.end(1) + 60])
                    if kk: env[(n, kk.group(1))] = v
                w = re.match(r"\s*(?:Files|new|await|\w+\s*\()", r)
                del w
            elif k == 2:
                sp, z = args_at(T if False else s.code, m.end() - 1)
                if z < 0: continue
                vals = [self.value(s, T[x:y], env, depth) for x, y in sp]; n = m.group(1)
                if m.group(2) in ("read_line", "read_to_string", "read_to_end"):
                    q = re.search(r"&mut\s+(\w+)", T[m.end():z])
                    if q: env[q.group(1)] = ("input `" + m.group(2) + "`", frozenset())
                    continue
                if m.group(2) == "put" and len(sp) == 2 and re.fullmatch(r"\s*[\"'][^\"']*[\"']\s*", T[sp[0][0]:sp[0][1]]):
                    env[(n, T[sp[0][0]:sp[0][1]].strip())] = vals[1]
                v = next((x for x in vals if x), None)
                if v: env[n] = v
            elif k == 5:
                z = close_paren(s.code, m.end() - 1)
                if z > 0 and any(x in env for x in IDENT.findall(s.code[m.end():z])) or z > 0 and (self.srx[s.lang] if s.lang != "rust" or s.rel in self.web else self.rust).search(T[m.end():z]):
                    if collect is None: self.value(s, T[m.start():z + 1], env, depth, o if top else None)
                    else:
                        sp, _ = args_at(s.code, m.end() - 1)
                        for g, h in self.resolve(s, m.group(1)):
                            for i, kind, line in self.summary(g, h, depth - 1)[1]:
                                if i < len(sp):
                                    v = self.value(s, T[sp[i][0]:sp[i][1]], env, depth - 1)
                                    if v and kind not in v[1]: collect.append((v[0], kind, line))
            elif k == 4:
                v = self.value(s, T[o + 6:self.end(s, o + 6, b)], env, depth)
                if v and (ret is None or isinstance(v[0], str)): ret = v
            else:
                kind, i, q = m
                if s.code[o] == ";":                                        # Rust vec![x; n]
                    z = s.code.find("]", o); sp = [(o + 1, z)]
                else: sp, z = args_at(s.code, o)
                if z < 0: continue
                use = sp if i is None else sp[i:i + 1]
                for x, y in use:
                    v = self.value(s, T[x:y], env, depth, None)
                    if v is None or kind in v[1]: continue
                    if kind == "command" and s.lang == G and ENDOPTS.search(T[q.start():x]): continue          # a fixed program, and the value stands after "--"
                    if kind == "command" and s.lang == R and q.group(0).lstrip().startswith(".") and not re.search(r"Command::new\s*\(\s*\"(?:sh|bash|/bin/sh|cmd)", T[a:o]): continue
                    if kind == "size" and re.search(r"\b(?:if|assert\w*!?|ensure!|require)\b[^;{]*(?:<|>)", T[max(a, o - 500):o]) : continue
                    if kind in ("url", "redirect", "path") and self.crx[kind].search(T[max(a, o - 700):o]): continue
                    if collect is not None: collect.append((v[0], kind, s.line(o)))
                    if top and isinstance(v[0], str): self.report(s, q.start(), kind, v[0])
                    break
        if s.lang == R and ret is None:
            tail = T[max(a, s.code.rfind(";", a, b) + 1, s.code.rfind("}", a, b) + 1):b]
            ret = self.value(s, tail, env, depth)
        return ret

    @staticmethod
    def depth(s, a, o):
        return s.code.count("{", a, o) - s.code.count("}", a, o) if s.lang != P else 1

    @staticmethod
    def end(s, i, b):
        """End of the statement that starts at i."""
        d, c = 0, s.code
        for j in range(i, min(b, i + 6000)):
            x = c[j]
            if x in "([{": d += 1
            elif x in ")]}":
                d -= 1
                if d < 0: return j
            elif d == 0 and (x == ";" or x == "\n" and s.lang in (P, G, N) and not re.match(r"\s*[.+?:&|]", c[j + 1:j + 60]) and not c[i:j].rstrip().endswith(("+", ",", "=", "\\", "&&", "||", "?"))): return j
        return min(b, i + 6000)

    def run(self):
        for s in self.sources:
            for f in s.funcs:
                env = {}
                for p, t in self.params(s, f):
                    if s.lang in PARAM_SRC and re.search(PARAM_SRC[s.lang], t): env[p] = (f"input parameter `{p}`", frozenset())
                if s.lang == P:
                    d = s.nc[max(0, f.sig_start - 200):f.sig_start]
                    m = re.search(r"@\w+\.(?:route|get|post|put|delete|patch)\(\s*[\"']([^\"']*)[\"'][^\n]*\)\s*(?:\n\s*@[^\n]*)*\s*$", d)
                    if m:
                        for n in re.findall(r"[<{](?:string:|path:)?(\w+)(?::\w+)?[>}]", m.group(1)): env[n] = (f"input parameter `{n}`", frozenset())
                self.walk(s, f, env, 4, None, True)
        return self.out


def analyse(sources, errors=None):
    """Leads as (rule, source, offset, confidence, detail)."""
    t = Taint(sources)
    out = t.run()
    low = re.compile(r"os\.Args|sys\.argv|process\.argv|env::args|getenv|os\.environ")     # the operator, not a remote caller
    return [("taint-" + k[0], s, off, INFO[k[0]][1] - (28 if low.search(d.split(" reaches ")[0]) else 0), d) for k, (s, off, d) in out.items()]
