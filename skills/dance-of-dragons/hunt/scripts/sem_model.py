"""Library knowledge for sem.py: what brings data in, what is sensitive, what makes it safe. Three
languages, one vocabulary of kinds. To teach the engine a framework, add a line here and a pair of
examples to assets/sem-cases.json; selftest.py runs every pair."""
from __future__ import annotations

import ast
import operator as op
import re

R = re.compile
# kind: CWE, why, fix
META = {
    "sql": ("CWE-89", "Outside input is part of the SQL text.", "Bind it as a parameter. For names and sort order, pick from a fixed list."),
    "nosql": ("CWE-943", "Outside input shapes a database query object.", "Require a plain string or number, and build the query with fixed keys."),
    "command": ("CWE-78", "Outside input is part of a command.", "Run a fixed program with an argument list, no shell, and `--` before values."),
    "path": ("CWE-22", "Outside input chooses a file path.", "Resolve the path and require that it stays inside the intended folder."),
    "xss": ("CWE-79", "Outside input is written to a page without encoding.", "Encode for the place it lands in, or use a template that does."),
    "ldap": ("CWE-90", "Outside input is part of an LDAP filter or name.", "Escape it with the filter encoder."),
    "xpath": ("CWE-643", "Outside input is part of an XPath expression.", "Bind an XPath variable."),
    "url": ("CWE-918", "Outside input chooses where the server connects.", "Allow listed hosts only, and check the address after resolution and on every redirect."),
    "redirect": ("CWE-601", "Outside input chooses the redirect target.", "Allow relative paths or listed hosts only."),
    "code": ("CWE-94", "Outside input is evaluated as code or chooses the code to load.", "Use a parser for the format, or map the value to a fixed set."),
    "template": ("CWE-1336", "Outside input is part of a template, so it can run template code.", "Keep the template fixed and pass the value as data."),
    "deserialise": ("CWE-502", "Outside bytes are turned into objects.", "Use a data-only format, or a strict allowlist of types."),
    "trust": ("CWE-501", "Unvalidated input is stored in the trusted session.", "Validate first, and store only the validated value."),
    "header": ("CWE-113", "Outside input is written to a response header.", "Reject CR and LF, and encode the value."),
    "xxe": ("CWE-611", "The parser resolves external entities in a document from outside.", "Turn off DTDs and external entities on this parser."),
    "regex": ("CWE-1333", "Outside input is compiled as a pattern.", "Escape it, or limit length and time."),
    "size": ("CWE-789", "Outside input sets an allocation or a repeat count.", "Set an upper bound before use."),
    "divide": ("CWE-369", "Outside input is a divisor and zero is not excluded.", "Reject zero before dividing."),
    "logging": ("CWE-117", "Outside input is written to a log with its line breaks.", "Strip CR and LF, or log structured fields."),
    "disclosure": ("CWE-532", "A secret reaches a log, a page or another service.", "Remove it from the output, and rotate it if it was already written."),
    "massassign": ("CWE-915", "The whole request body is copied into an object.", "Copy named fields only."),
    "weakrandom": ("CWE-330", "A security value comes from a predictable generator.", "Use the platform's secure random source."),
    "weakhash": ("CWE-328", "A broken hash is used.", "Use SHA-256 or better; for passwords use Argon2, scrypt or bcrypt."),
    "weakcipher": ("CWE-327", "A broken or badly configured cipher is used.", "Use AES-GCM or ChaCha20-Poly1305 with a fresh nonce."),
    "cookie": ("CWE-614", "A cookie is set without the Secure flag.", "Set Secure, HttpOnly and SameSite."),
    "tls": ("CWE-295", "Certificate or host name checking is off.", "Leave verification on; add the private CA to the trust store."),
    "prompt": ("CWE-1427", "Text from outside is placed in the system or developer instructions of a model.", "Keep instructions fixed. Pass outside text as user data, marked as data, and limit what the model may do with it."),
    "modelout": ("CWE-1426", "Model output drives a sensitive operation without a check.", "Treat model output as outside input: parse it to a schema, allowlist the action, and ask a person before it changes anything."),
    "toolpoison": ("CWE-1427", "Text from outside becomes part of a tool description that a model will follow.", "Keep tool descriptions fixed and pinned."),
}
import sem_c  # noqa: E402
META.update(sem_c.META)
KINDS = tuple(META)
OUTSIDE = frozenset(["req", "argv", "stdin", "param", "mcp", "llm", "net", "env", "file"])
WANTS = {"weakrandom": frozenset(["weak"]), "disclosure": frozenset(["secret"]), "xss": frozenset(["req", "param", "llm", "net", "mcp"]),
         "trust": frozenset(["req"]), "header": frozenset(["req"]), "logging": frozenset(["req"]), "prompt": frozenset(["req", "mcp", "net", "file", "param"]),
         "size": frozenset(["req", "mcp", "net", "llm", "stdin", "file", "rand"]), "divide": frozenset(["req", "mcp", "net", "stdin", "argv", "file", "rand"]), "path": OUTSIDE, "regex": frozenset(["req", "mcp", "llm"]),
         "intover": frozenset(["net", "stdin", "file", "rand"]), "intunder": frozenset(["net", "stdin", "file", "rand"]), "signsize": frozenset(["net", "stdin", "file", "rand", "argv", "req", "param"]), "trunc": frozenset(["net", "stdin", "file", "rand"]),
         "index": frozenset(["net", "stdin", "file", "rand", "argv", "req", "param"]), "loop": frozenset(["net", "stdin", "file", "rand"]), "massassign": frozenset(["req"]), "nosql": frozenset(["req", "mcp", "llm"])}
STRENGTH = {"req": 6, "mcp": 4, "llm": 4, "net": 0, "stdin": -8, "argv": -14, "file": -12, "env": -24, "param": -26, "weak": 0, "secret": 0, "rand": 0}
INJECTION = frozenset(k for k in KINDS if k not in ("size", "divide", "weakrandom", "disclosure", "intover", "intunder", "signsize", "trunc", "index", "loop"))
NUMERIC = R(r"int|long|short|byte|float|double|boolean|bool|number|Integer|Long|Double|Float|Boolean|Decimal|BigDecimal|UUID|uuid\.UUID|datetime|date|char")
SAFE_TYPE = R(r"(?:int|float|bool|UUID|uuid\.UUID|Decimal|datetime(?:\.\w+)?|date|Integer|Long|Double|Float|Boolean|BigDecimal|number|boolean|long|double|short|Optional\[(?:int|float|bool)\]|(?:int|float|bool) \| None)")
REQ_TYPE = R(r"(?:^|\.)(?:Http)?(?:Servlet)?Request(?:Wrapper)?$|HttpServletRequest|ServletRequest")
RESP_TYPE = R(r"(?:^|\.)(?:Http)?(?:Servlet)?Response$|HttpServletResponse")
INJECTED = R(r"Depends|Session|BackgroundTasks|Response|Context|State|Principal|Model$|Database|Locale")
VIEW_BASE = R(r"MethodView|RequestHandler|APIView|(?:^|\.)View$|Resource$|ViewSet")
ENTRY = {
    "python": [("tool", R(r"(?:^|\.)(?:tool|call_tool|resource|prompt|function_tool|kernel_function)\b(?!_choice)")), ("route", R(r"\.(?:route|get|post|put|delete|patch|websocket|api_route|head|options)\(|(?:^|\.)(?:api_view|csrf_exempt)")), ("main", R(r"click\.|\.command\("))],
    "java": [("tool", R(r"\bTool\b|McpTool")), ("route", R(r"(?:Get|Post|Put|Delete|Patch|Request)Mapping|\bPath\b|KafkaListener|RabbitListener|JmsListener"))],
    "js": [("route", R(r"(?:Get|Post|Put|Delete|Patch)\("))], "c": []}
SRC_NAME = {
    "python": R(r"^(?:flask\.|quart\.|bottle\.|starlette\.\w+\.)?request\.(?:args|form|json|data|values|headers|cookies|files|GET|POST|query|params|body|forms|query_string|url|full_path|path|path_info|stream|environ|view_args|get_json|get_data)$|^sys\.argv$|^sys\.stdin$|^os\.environ$|^os\.environb$"),
    "java": R(r"^\0$"), "c": R(r"^\0$"),
    "js": R(r"^process\.(?:argv|env)$|^(?:window\.|document\.|self\.)?location\.(?:hash|search|href|pathname)$|^document\.(?:URL|referrer|cookie|documentURI)$|^window\.name$")}
_ATTR = r"args|form|json|data|values|headers|cookies|files|GET|POST|FILES|COOKIES|META|body|query|query_params|path_params|params|url|path|stream|query_string|match_info|rel_url|post|text|read|content|get_json|get_data|originalUrl|hostname|ip|rawBody|request|req|arguments|get_argument|get_body_argument|get_query_argument|event|signedCookies|file"
REQ_ATTR = {"python": R(_ATTR), "js": R(_ATTR), "java": R(r"^\0$")}


def srckind(d):
    return "argv" if "argv" in d else "stdin" if "stdin" in d else "env" if "environ" in d and "request" not in d or d == "process.env" else "req"


SECRETISH = R(r"(?i)token|secret|passw|passphrase|session|nonce|salt|otp|csrf|api_?key|auth|reset|invite|cookie|remember|private_?key|\biv\b|\bpin\b|verification|activation")
NOT_SECRET = R(r"(?i)max_?token|token_?(?:count|limit|type|id|len|size|usage)|tokeni[sz]|author|n_token|tokens$|cookie_?name|session_?(?:count|maker|factory)|name$|len|count|size|path$|url$|time")
SESSION = R(r"(?:^|\.)session(?:s)?$|http\.request\.session|getSession\(\)")
HEADERS = R(r"(?i)resp\w*(?:\(\))?\.headers$|http\.response\.headers")
ATTR_SINK = {"js": [("xss", R(r"\.(?:innerHTML|outerHTML|srcdoc)$"), 64), ("redirect", R(r"(?:^|\.)location(?:\.href)?$"), 52)], "python": [("xss", R(r"\.safe_html$"), 50)], "java": []}
FORBID = {"../": frozenset(["path"]), "..": frozenset(["path"]), "/": frozenset(["path"]), "\\": frozenset(), "'": frozenset(["xpath", "code"]), '"': frozenset(["code"]), "\n": frozenset(["header", "logging"]), "\r\n": frozenset(["header", "logging"]), "://": frozenset()}
CHARSET = {"isalnum", "isdigit", "isnumeric", "isdecimal", "isidentifier", "isalpha", "isalphanumeric"}
SAME = {"strip", "trim", "lower", "upper", "tolowercase", "touppercase", "tostring", "str", "string", "encode", "decode", "casefold", "lstrip", "rstrip", "as_posix", "value", "resolve", "absolute", "getname", "tostr", "normalize"} - {"getname"}
CHECK_NAME = R(r"(?i)valid|allow|safe|check|permit|verif|sanit|trusted|is_?ok|whitelist|authori[sz]ed")
WRITES = R(r"^(?:append|add|write|writelines|update|extend|insert|put|push|set|concat|printf|print|println|setParameter|feed|appendChild|addAll|setAttribute|setProperty|offer|replace)$")
BIN = {ast.Add: op.add, ast.Sub: op.sub, ast.Mult: op.mul, ast.Div: op.truediv, ast.FloorDiv: op.floordiv, ast.Mod: op.mod, ast.Pow: op.pow, ast.BitAnd: op.and_, ast.BitOr: op.or_, ast.BitXor: op.xor, ast.LShift: op.lshift, ast.RShift: op.rshift}
CMP = {ast.Eq: op.eq, ast.NotEq: op.ne, ast.Lt: op.lt, ast.LtE: op.le, ast.Gt: op.gt, ast.GtE: op.ge, ast.Is: op.is_, ast.IsNot: op.is_not, ast.In: lambda a, b: a in b, ast.NotIn: lambda a, b: a not in b}
WEB = R(r"^\s*(?:from|import)\s+(?:flask|django|starlette|fastapi|aiohttp|tornado|bottle|quart|sanic|falcon|pyramid|rest_framework|litestar|werkzeug|webob|cherrypy|robyn)\b")
NEVER = {"exit", "abort", "_exit", "sys.exit", "os._exit", "System.exit", "process.exit", "quit", "std.exit", "std.abort", "die"}
STR_ALIAS = {"trim": "strip", "toLowerCase": "lower", "toUpperCase": "upper", "startsWith": "startswith", "endsWith": "endswith", "indexOf": "find", "lastIndexOf": "rfind"}
STR_PURE = {"strip", "lower", "upper", "startswith", "endswith", "find", "rfind", "index", "replace", "split", "rsplit", "encode", "decode", "lstrip", "rstrip", "title", "capitalize", "isdigit", "isalnum", "count", "partition", "casefold", "splitlines", "zfill"}


def strict_regex(rx, how):
    """The whole string must match a set of harmless characters."""
    p = rx
    if how in ("match", "test") and not re.search(r"(?:\$|\\Z)$", p): return False
    if how == "test" and not p.lstrip("/").startswith("^"): return False
    p = re.sub(r"^\(\?[a-z]+\)|^/?\^|(?:\$|\\Z)/?\w*$", "", p)
    if re.search(r"(?<!\\)\.(?![^\[]*\])", p): return False            # a bare dot accepts anything
    for c in re.findall(r"\[([^\]]*)\]", p):
        if c.startswith("^") or re.search(r"\\[SDWs]|['\";<>/|&$` ]", c): return False
    return not re.search(r"\\[SDWs]", p)


def fixed_host(v):
    """The part that is not under outside control already fixes the host."""
    p = getattr(v, "pre", "")
    return bool(re.match(r"[a-z][a-z0-9+.-]*://[^/?#@]+[/?#]|/(?![/\\])[\w.-]|[?#]", p))


# Decoding undoes whatever an earlier check or encoder promised about the text.
DECODE = R(r"(?i)(?:unquote\w*|b\d\dd?decode|a85decode|decodeBase\w*|decodebytes|unhexlify|fromhex|html\.unescape|unescapeHtml\w*|URLDecoder\.decode|decodeURI(?:Component)?|(?:^|\.)atob|(?:^|\.)unescape|getDecoder\(\)\.decode|decodeFromString)$")
CWES = {k: {int(n) for n in re.findall(r"\d+", v[0])} for k, v in META.items()}
for _a, _b in dict(sql={564}, command={77, 88}, path={23, 36, 73, 35, 434}, xss={80, 116, 87}, weakhash={327, 916}, weakrandom={338, 331, 337}, weakcipher={326, 329}, cookie={1004, 1275, 315}, code={95, 96, 98, 470}, xxe={827, 776}, xpath={91}, redirect=set(), deserialise={915}, tls={297, 599}, size={770, 400}, disclosure={200, 209, 215, 312, 319}, url={441}).items(): CWES[_a] |= _b


# ---- Python -----------------------------------------------------------------------
def _py(I, d, recv, name, pos, kw, x, env):
    from sem import V, const, mix, merge_src, truth, prefix, NONE
    a = pos[0] if pos else V()
    if d in ("int", "float", "bool", "len", "ord", "hash", "id", "abs", "round", "isinstance", "issubclass", "callable", "hasattr", "sum", "any", "all", "uuid.UUID", "decimal.Decimal", "datetime.date", "ipaddress.ip_address", "ipaddress.ip_network"):
        if d == "len" and a.k == "C":
            try: return const(len(a.c))
            except Exception: return V()
        if d == "len" and a.k in "LD" and a.items is not None and a.rest is None: return const(len(a.items))
        if d in ("int", "float", "bool") and a.k == "C":
            try: return const({"int": int, "float": float, "bool": bool}[d](a.c))
            except Exception: return V()
        if d == "isinstance" and len(pos) > 1 and a.k in "CLD" and pos[1].k == "N" and pos[1].c in ("str", "bytes", "int", "list", "dict"): return const((a.ty if a.k == "C" else {"L": "list", "D": "dict"}[a.k]) == pos[1].c)
        r = mix(pos); r.clean = r.clean | INJECTION; r.ty = "int"; return r
    if d in ("str", "bytes", "repr", "format", "ascii", "bytearray"):
        if a.k == "C" and d == "str": return const(str(a.c))
        r = mix(pos, ty="str", pre=prefix(a)); return r
    if d in ("chr", "hex", "bin", "oct"): r = mix([a], ty="str"); r.clean = r.clean | (INJECTION if d != "chr" else NONE); return r
    if d in ("list", "tuple", "set", "sorted", "reversed", "frozenset", "iter", "enumerate", "zip", "map", "filter"):
        if d in ("map", "filter") and len(pos) > 1:
            if pos[0].k == "F": r = I.call_fn(pos[0].c, [I.elem(pos[1])], {}, node=x); return V("L", rest=(r or V()) if d == "map" else I.elem(pos[1]))
            if pos[0].k == "N" and pos[0].c in ("int", "float"): return V("L", rest=V())
            return V("L", rest=I.elem(pos[1]))
        if d == "enumerate": return V("L", rest=V("L", items=[V(), I.elem(a)]))
        if d == "zip": return V("L", rest=V("L", items=[I.elem(p) for p in pos]))
        if a.k == "L": return V("L", items=list(a.items) if a.items is not None else None, rest=a.rest, ty=d)
        return V("L", items=[] if not pos else None, rest=I.elem(a) if pos else None, ty=d)
    if d == "dict": return V("D", items=dict(a.items) if a.k == "D" else dict(kw), rest=a.rest if a.k == "D" else mix([a]) if pos and a.src else None, ty="dict")
    if d == "range":
        I.sink("size", pos, x, "range()", 34); return V("L", rest=V(ty="int"))
    if d == "getattr" and len(pos) > 1:
        if pos[1].k == "C" and isinstance(pos[1].c, str): return I.attr_of(a, pos[1].c, x)
        I.sink("code", [pos[1]], x, "getattr() with a chosen name", 44)
        return next((v for v in [pos[2]] if v), V()) if len(pos) > 2 else (V("K", c=[k for k in I.mods[a.c].env.vars.values() if k.k == "K"][0].c) if a.k == "N" and a.c in I.mods and any(k.k == "K" for k in I.mods[a.c].env.vars.values()) else V())
    if d == "setattr" and len(pos) > 2: I.sink("massassign", [pos[1]], x, "setattr() with a chosen name", 52); return const(None)
    if name in ("get_param", "get_media") and "request" in d: return I.source("req", f"{d}()", x.lineno)
    if d.startswith("super"): return V(ty="super")
    # configuration objects that act like a map of maps
    if name in ("ConfigParser", "RawConfigParser", "SafeConfigParser"): return V("D", items={}, ty="configparser")
    if recv is not None and recv.k == "D" and recv.ty == "configparser": pass
    # processes
    m = re.match(r"(?:asyncio\.)?subprocess\.(\w+)$|asyncio\.(create_subprocess_\w+)$", d)
    if m:
        f = m.group(1) or m.group(2); sh = kw.get("shell"); shell = sh is not None and truth(sh) is not False or f in ("getoutput", "getstatusoutput", "create_subprocess_shell")
        cmd = kw.get("args", a) if f != "create_subprocess_exec" else V("L", items=list(pos))
        if shell: I.sink("command", [cmd], x, f"{d}(shell)", 78)
        elif cmd.k == "L" and cmd.items is not None:
            it = cmd.items; progs = [prefix(it[0])] + [t[4:] for t in it[0].tags if t.startswith("alt:")] if it else []
            prog = next((p for p in (q.rsplit("/", 1)[-1].lower() for q in progs) if re.fullmatch(r"(?:ba|z|da|k)?sh|cmd(?:\.exe)?|powershell(?:\.exe)?|python[\d.]*|perl|ruby|node|eval|ssh|env|xargs|find", p)), ""); runs = bool(prog)
            if it[:1]: I.sink("command", it[:1], x, f"{d}() program name", 74)
            if runs and len(it) > 1: I.sink("command", it[1:] + ([cmd.rest] if cmd.rest else []), x, f"{d}([{prog}, ...])", 72)
            elif merge_src(it[1:])[0] and not any(v.k == "C" and v.c == "--" for v in it): I.sink("command", [v for v in it[1:] if not v.pre], x, f"{d}() option position", 40)
        else: I.sink("command", [cmd], x, f"{d}()", 70 if cmd.k != "L" else 46)
        return V(ty="process")
    # parsers
    if d in ("yaml.load", "yaml.load_all", "ruamel.yaml.load"):
        ld = kw.get("Loader", pos[1] if len(pos) > 1 else None); nm = ld.c if ld is not None and ld.k == "N" else ""
        if re.search(r"Safe|Base", str(nm)): I.cleared.setdefault(("deserialise", I.cur.rel, x.lineno), "a safe loader is used"); return mix([a])
        I.sink("deserialise", [a], x, f"{d}() without a safe loader", 74)
        if not merge_src([a])[0]: I.flag("deserialise", x, f"{d}() without a safe loader", 44 if a.k != "C" else 30)
        return mix([a])
    if name in ("XMLParser", "ETCompatXMLParser", "make_parser", "create_parser", "ParserCreate", "ExpatParser") or re.search(r"(?:lxml\.\w+)\.(?:XMLParser|iterparse)$", d):
        t = set()
        if "lxml" in d and (truth(kw.get("resolve_entities", V())) is True or truth(kw.get("load_dtd", V())) is True or truth(kw.get("no_network", V())) is False): t.add("xxe")
        if not t: I.cleared.setdefault(("xxe", I.cur.rel, x.lineno), "external entities are off by default here, and no later call turns them on for outside data")
        return V(ty="xmlparser", tags=frozenset(t))
    if name == "setFeature" and recv is not None and len(pos) > 1 and re.search(r"(?i)external|dtd|ges|pes", str(a.c or "")) and truth(pos[1]) is True: recv.tags = recv.tags | {"xxe"}; return const(None)
    if name == "setFeature" and recv is not None and a.k == "N" and re.search(r"feature_external_[gp]es", str(a.c)) and len(pos) > 1:
        if truth(pos[1]) is not False: recv.tags = recv.tags | {"xxe"}
        return const(None)
    if re.search(r"(?:^|\.)(?:parse|parseString|fromstring|XML|iterparse|feed)$", d) and re.search(r"xml|etree|sax|dom|ElementTree|\bET\b", d):
        ps = [v for v in pos[1:] + list(kw.values())] + ([recv] if recv is not None else [])
        if any("xxe" in v.tags for v in ps): I.sink("xxe", [a], x, f"{d}() with entities on", 74)
        elif re.search(r"xml\.sax\.parse|pulldom", d): I.sink("xxe", [a], x, f"{d}()", 40)
        else: I.cleared.setdefault(("xxe", I.cur.rel, x.lineno), "this parser does not resolve external entities")
        return mix([a], ty="xmltree") if a.src else V(ty="xmltree")
    # randomness and hashes
    if re.match(r"(?:numpy\.|np\.)?random\.(?!SystemRandom|seed|SystemRandom)\w+$", d) and not d.endswith((".Random", ".default_rng")): return I.source("weak", f"{d}()", x.lineno)
    if d in ("random.SystemRandom", "secrets.SystemRandom"): return V(ty="securerandom")
    if recv is not None and recv.ty == "securerandom" or d.startswith("secrets.") or d in ("os.urandom", "uuid.uuid4"): return V(ty="secure")
    if d == "uuid.uuid1": return I.source("weak", "uuid.uuid1()", x.lineno)
    h = re.match(r"(?:hashlib|Crypto(?:dome)?\.Hash)\.(\w+)(?:\.new)?$", d)
    if h:
        n = h.group(1).lower()
        if n == "new" and a.k == "C": n = str(a.c).lower()
        n = n.replace("-", "").replace("_", "")
        off = kw.get("usedforsecurity")
        if off is not None and truth(off) is False or n not in ("md5", "sha1", "md4", "md2", "ripemd160", "sha"): I.flag("weakhash", x, f"{n} is fine here", 0, ok=True)
        else: I.flag("weakhash", x, f"{n} hash", 47)
        return mix(pos, ty="hash")
    if re.search(r"(?:^|\.)(?:DES3?|ARC[24]|Blowfish|CAST|XOR|TripleDES|IDEA|SEED)(?:\.new)?$", d) and re.search(r"Crypt|cipher|algorithms", d): I.flag("weakcipher", x, f"{d}()", 58)
    if re.search(r"(?:^|\.)AES\.new$", d) and any(v.k == "N" and str(v.c).endswith("MODE_ECB") for v in pos + list(kw.values())) or re.search(r"modes\.ECB$", d): I.flag("weakcipher", x, "ECB mode", 60)
    if name == "make_response" and a.k == "L" and a.items:
        for v in a.items[1:]: I.sink("header", [v], x, "response header", 38)
        if not merge_src([a.items[0]])[0]: I.cleared.setdefault(("xss", I.cur.rel, x.lineno), "the outside value goes to a header, not to the page")
        return mix([a.items[0]], ty="str")
    if name == "replace" and len(pos) > 1 and a.k == "C" and a.c in ("'", '"') and pos[1].k == "C" and a.c not in str(pos[1].c) and recv is not None:
        r = mix([recv], ty="str"); r.clean = r.clean | _k("xpath"); return r
    if name == "set_cookie":
        I.sink("weakrandom", pos[1:2] + [kw[k] for k in ("value",) if k in kw], x, "cookie value", 60)
        s = kw.get("secure"); ok = s is not None and truth(s) is not False
        I.flag("cookie", x, "Secure is set" if ok else "Secure is off" if s is not None else "Secure is not given", 50 if s is not None else 40, ok=ok); return const(None)
    if truth(kw["verify"]) is False if "verify" in kw else False: I.flag("tls", x, f"{d}(verify=False)", 62)
    if re.search(r"ssl\._create_unverified_context$", d): I.flag("tls", x, d + "()", 62)
    if d.startswith("os.path.join") or d == "os.path.join":
        r = I.concat(pos); r.ty = "str"; r.tags = r.tags - {"resolved"}; return r
    if d in ("pathlib.Path", "pathlib.PurePath", "pathlib.PosixPath"): return mix(pos, ty="pathlib.Path", pre=prefix(a))
    if re.search(r"Path(?:\.\w+(?:\(\))?)*\.(?:open|read_text|read_bytes|write_text|write_bytes|unlink|rmdir|mkdir|rename|touch|exists|is_file|iterdir|glob|stat)$", d) and recv is not None and recv.k != "N":
        I.sink("path", [recv], x, f"Path.{name}()", 62 if name not in ("exists", "is_file", "stat") else 46); return V(ty="file")
    if name in ("joinpath", "with_name", "relative_to") and recv is not None: return mix([recv] + pos, ty="pathlib.Path")
    if name in ("extractall", "extract") and recv is not None and "tarfile" in (recv.ty or "") + d:
        ok = kw.get("filter") is not None and kw["filter"].k == "C" and kw["filter"].c in ("data", "tar"); src = merge_src([recv])[0]
        if ok: I.cleared.setdefault(("path", I.cur.rel, x.lineno), "the data filter is on")
        elif src: I.sink("path", [recv], x, "names inside the archive choose the files that extractall() writes", 74)
        else: I.flag("path", x, "extractall() of a tar file without filter='data'", 42)
        return const(None)
    if d == "tarfile.open" and (kw.get("fileobj") is not None or re.match(r"r", str(pos[1].c)) if len(pos) > 1 and pos[1].k == "C" else True):
        v = mix([z for z in [kw.get("fileobj")] if z is not None] or [], ty="tarfile"); v.ty = "tarfile"
        if a.k != "C" and a.src: I.sink("path", [a], x, "open()", 66); v.src = dict(a.src)
        return v
    if name in ("namelist", "getnames", "infolist", "getmembers") and recv is not None: return V("L", items=None, rest=I.source("net", "name of an archive entry", x.lineno), ty="list")
    if d in ("io.StringIO", "io.BytesIO"): return mix(pos, ty="buffer")
    if d in ("re.compile", "regex.compile"):
        I.sink("regex", [a], x, "re.compile()", 42); v = V(ty="regex", tags=frozenset(["regex"]), pre=a.c if a.k == "C" and isinstance(a.c, str) else ""); return v
    if d in ("os.getenv", "os.environ.get"): return I.source("secret" if a.k == "C" and SECRETISH.search(str(a.c)) and not NOT_SECRET.search(str(a.c)) else "env", f"environment {a.c if a.k == 'C' else 'variable'}", x.lineno)
    if name == "urlparse" or name == "urlsplit": r = mix([a], ty="url"); r.via = frozenset(a.src); return r
    if re.search(r"flask\.session\.(?:update|setdefault)$|(?:^|\.)session\.(?:update|setdefault)$", d): I.sink("trust", pos + list(kw.values()), x, "session store", 46)
    if name in ("execute", "executemany", "executescript") and recv is not None and (len(pos) + len(kw)) >= 1 and "process" not in (recv.ty or ""):
        q = kw.get("query", kw.get("sql", a)); I.sink("sql", [q], x, f".{name}()", 76); return V(ty="rows")
    # model calls
    if AI_CALL.search(d):
        for v in [kw.get("system"), kw.get("instructions"), kw.get("system_prompt"), kw.get("system_instruction")]:
            if v is not None: I.sink("prompt", [v], x, f"{name}() system instructions", 60)
        for key in ("messages", "input"):
            ms = kw.get(key) or (a if a.k == "L" else None)
            if ms is not None and ms.k == "L":
                for m in ms.items or []:
                    if m.k == "D" and "content" in m.items and m.items.get("role") is not None and m.items["role"].k == "C" and m.items["role"].c in ("system", "developer"): I.sink("prompt", [m.items["content"]], x, "system message", 60)
        I.sink("disclosure", list(kw.values()) + pos, x, f"{name}() sends a secret to a model", 50) if not re.search(r"(?i)client|OpenAI$|Anthropic$", name) else None
        return I.source("llm", f"model reply from {d}()", x.lineno)
    if re.search(r"(?:^|\.)(?:Tool|FunctionTool|StructuredTool|types\.Tool)$", d) and kw.get("description") is not None: I.sink("toolpoison", [kw["description"]], x, "tool description", 62)
    return None


SHELL = R(r"(?i)^(?:.*[/\\])?(?:(?:ba|z|da|k|c|tc)?sh|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh|python[\d.]*|perl|ruby|node|php|env|xargs|sudo|ssh|find|awk|nohup|busybox)$")
AI_CALL = R(r"(?i)(?:chat\.completions|completions|messages|responses|models|chat|beta\.\w+)\.(?:create|parse|stream|generate|generate_content(?:_stream)?|complete)$|\.(?:generate_content|invoke_model|converse|ainvoke|chat_completion|send_message)$|(?:^|\.)(?:litellm\.a?completion|ollama\.(?:chat|generate))$|(?:llm|chain|agent|model|executor|chat)\w*(?:\(\))?\.(?:invoke|predict|run|generate|call)$")

# ---- Java --------------------------------------------------------------------------
JMAP = R(r"(?:^|\.)(?:Linked|Tree|Concurrent|Weak)?Hash(?:Map|table)$|(?:^|\.)(?:TreeMap|ConcurrentHashMap|LinkedHashMap|Properties|Hashtable|EnumMap)$")
JLIST = R(r"(?:^|\.)(?:ArrayList|LinkedList|Vector|Stack|HashSet|LinkedHashSet|TreeSet|ArrayDeque|CopyOnWriteArrayList|PriorityQueue)$")


def _java(I, d, recv, name, pos, kw, x, env):
    from sem import V, const, mix, merge_src, truth, prefix, NONE
    a = pos[0] if pos else V(); new = getattr(x, "is_new", False)
    if new and JMAP.search(d): return V("D", items=dict(a.items) if a.k == "D" else {}, rest=a.rest if a.k == "D" else None, ty="map")
    if new and JLIST.search(d): return V("L", items=list(a.items) if a.k == "L" and a.items is not None else [], rest=a.rest if a.k == "L" else None, ty="list")
    if re.search(r"(?:^|\.)(?:Arrays\.asList|List\.of|Set\.of|Collections\.singletonList|Stream\.of)$", d): return V("L", items=list(pos), ty="list")
    if re.search(r"(?:^|\.)(?:Integer|Long|Short|Double|Float|Boolean|Byte)\.(?:parse\w+|valueOf|decode)$|(?:^|\.)UUID\.fromString$|(?:^|\.)BigDecimal$|(?:^|\.)BigInteger$|\.(?:length|size|hashCode|indexOf|compareTo|intValue|longValue)$", d) and recv is None or name in ("length", "hashCode", "indexOf", "intValue", "longValue"):
        r = mix(([recv] if recv is not None and recv.k != "N" else []) + pos); r.clean = r.clean | INJECTION; r.ty = "int"; return r
    if re.search(r"(?:^|\.)String\.(?:format|valueOf|join)$", d): return mix(pos, ty="str", pre=re.split(r"%", a.c)[0] if a.k == "C" and isinstance(a.c, str) else prefix(a))
    if new and re.search(r"(?:^|\.)(?:String|StringBuilder|StringBuffer)$", d): return mix(pos, ty="str", pre=prefix(a)) if merge_src(pos)[0] else V(ty="str", pre=prefix(a))
    if d == "http.request.getSession" or name == "getSession": return V(ty="http.session")
    if (recv is not None and recv.ty == "http.session") and name in ("setAttribute", "putValue"):
        I.sink("weakrandom", pos[1:], x, "session value", 56); I.sink("trust", pos, x, "session store", 47); return const(None)
    if recv is not None and recv.ty == "http.session": return V()
    if (recv is None or recv.k == "N") and re.search(r"(?:^|\.)Math\.random$", d) or recv is not None and recv.ty == "weakrandom" and name.startswith("next"):
        if recv is not None and recv.ty == "weakrandom" and name == "nextBytes" and pos: pos[0].src = {("weak", "java.util.Random"): ((I.cur.rel, x.lineno, "java.util.Random"),)}
        return I.source("weak", d + "()", x.lineno)
    if new and re.search(r"(?:^|\.)(?:Random|ThreadLocalRandom)$", d) and "SecureRandom" not in d or d.endswith("ThreadLocalRandom.current"): return V(ty="weakrandom")
    if re.search(r"SecureRandom", d): return V(ty="securerandom")
    if recv is not None and recv.ty == "securerandom": return V(ty="secure")
    if re.search(r"(?:^|\.)MessageDigest\.getInstance$", d) and pos:
        alg = str(a.c).upper().replace("-", "") if a.k == "C" else ""
        I.flag("weakhash", x, f"{alg or 'unknown'} digest", 48, ok=not re.fullmatch(r"MD[245]|SHA1?|", alg) or not alg); return V(ty="hash")
    if re.search(r"(?:^|\.)Cipher\.getInstance$", d) and pos:
        alg = str(a.c).upper() if a.k == "C" else ""
        bad = re.match(r"(?:DES|DESEDE|RC2|RC4|ARCFOUR|BLOWFISH)(?:/|$)", alg) or re.search(r"/ECB/", alg) and not alg.startswith("RSA") or alg == "AES"
        I.flag("weakcipher", x, f"{alg or 'unknown'} cipher", 58, ok=not bad); return V(ty="cipher")
    if re.search(r"(?:^|\.)KeyGenerator\.getInstance$", d) and a.k == "C": I.flag("weakcipher", x, f"{a.c} key", 44, ok=not re.match(r"(?i)des$|desede|rc[24]|blowfish", str(a.c))); return V()
    if new and re.search(r"(?:^|\.)Cookie$", d):
        return V("X", ty="cookie", src=merge_src(pos)[0], clean=merge_src(pos)[1], items={})
    if recv is not None and recv.ty == "cookie":
        if name == "setSecure": recv.tags = (recv.tags - {"secure"}) | ({"secure"} if truth(a) is not False else NONE); return const(None)
        if name.startswith("set"): return const(None)
    if name == "addCookie" and pos:
        ok = "secure" in a.tags; I.flag("cookie", x, "Secure is set" if ok else "Secure is not set", 52, ok=ok); I.sink("weakrandom", pos, x, "cookie value", 60); return const(None)
    if new and re.search(r"(?:^|\.)ProcessBuilder$", d):
        it = a.items if a.k == "L" and a.items is not None and len(pos) == 1 else pos
        words = [prefix(v) or (v.c if v.k == "C" else "") for v in it]; fixed = bool(it) and it[0].k == "C" and isinstance(it[0].c, str) and not SHELL.search(it[0].c)
        if fixed and "--" in words: I.sink("command", it[:words.index("--")], x, "ProcessBuilder", 72)
        else: I.sink("command", it, x, "an option for a fixed program" if fixed else "ProcessBuilder", 42 if fixed else 72)
        return V(ty="ProcessBuilder")
    if name == "command" and recv is not None and "ProcessBuilder" in (recv.ty or ""): I.sink("command", pos, x, "ProcessBuilder.command()", 72); return recv
    if name == "exec" and (recv is None or re.search(r"(?i)runtime", recv.ty or "") or recv.k == "N" or not pos[1:]):
        l = a.items if a.k == "L" and a.rest is None else None; sh = bool(l) and bool(re.fullmatch(r"(?i)(?:.*[/\\])?(?:(?:ba|z|da|k)?sh|cmd(?:\.exe)?|powershell(?:\.exe)?|python\d?|perl)", prefix(l[0]) or "-"))
        I.sink("command", ([a] if l is None or sh else l[:1]) + pos[1:2], x, "Runtime.exec()", 74); return V(ty="process")
    if re.search(r"(?:DocumentBuilder|SAXParser|XMLInput|SAXReader|Transformer|Schema|SAXBuilder|XMLReader)(?:Factory)?(?:\.\w+)?$", d) and (new or name in ("newInstance", "newFactory", "createXMLReader")): return V(ty="xmlfactory", tags=frozenset(["xxe"]))
    if recv is not None and recv.ty == "xmlfactory":
        if name in ("setFeature", "setProperty", "setAttribute", "setExpandEntityReferences"):
            t = " ".join(str(p.c) for p in pos)
            if re.search(r"disallow-doctype-decl|SECURE_PROCESSING|secure-processing", t) and truth(pos[-1]) is not False or re.search(r"external-(?:general|parameter)|load-external-dtd|SUPPORT_DTD|IS_SUPPORTING|supportDTD|ACCESS_EXTERNAL", t) and truth(pos[-1]) is not True: recv.tags = recv.tags - {"xxe"}
            return const(None)
        if name in ("parse", "read", "createXMLStreamReader", "createXMLEventReader", "build", "transform", "unmarshal"):
            if "xxe" in recv.tags: I.sink("xxe", pos, x, f"{name}() with entities on", 66)
            return mix(pos)
        return V(ty="xmlfactory", tags=recv.tags)
    if new and re.search(r"(?:^|\.)(?:ObjectInputStream|XMLDecoder)$", d):
        if "ObjectInputStream" in d and re.search(r"setObjectInputFilter\s*\(", "\n".join(I.cur.lines[max(0, x.lineno - 6):x.lineno + 8])): I.cleared.setdefault(("deserialise", I.cur.rel, x.lineno), "a filter names the allowed classes"); return V(ty="ois")
        I.sink("deserialise", pos, x, d.split(".")[-1], 72); return mix(pos, ty="ois")
    if name == "getName" and recv is not None and not pos and re.search(r"(?:Zip|Tar|Jar)\w*Entry|getNext\w*Entry|\.entries\(\)|nextElement", recv.ty or ""): return I.source("net", "name of an archive entry", x.lineno)
    if re.search(r"(?:^|\.)URLDecoder\.decode$|Base64|(?:^|\.)Arrays\.copyOf", d): return mix(pos, ty="str")
    if name == "getClass" or name == "getMessage" and recv is not None and "exception" in recv.tags: return V()
    if name == "printStackTrace": return const(None)
    return None


# ---- JavaScript ----------------------------------------------------------------------
def _js(I, d, recv, name, pos, kw, x, env):
    from sem import V, mix, truth, prefix
    a = pos[0] if pos else V(); new = getattr(x, "is_new", False)
    if name in ("replace", "replaceAll") and recv is not None and len(pos) > 1 and a.k == "C" and pos[1].k == "C" and str(pos[1].c) in ("\\$&", "\\\\$&") and all(c in str(a.c) for c in ".*+?^$()[]{}|"):
        r = mix([recv], ty="str"); r.clean = r.clean | _k("regex"); return r
    if d == "require" and a.k == "C": return V("N", c=re.sub(r"^node:", "", str(a.c)).strip("./").replace("/", ".").removesuffix(".js"))
    if d == "require": I.sink("code", pos, x, "require()", 62); return V()
    if new and d == "Map": return V("D", items={}, ty="map")
    if new and d == "Set": return V("L", items=[], ty="set")
    if d in ("Number", "parseInt", "parseFloat", "Boolean", "isNaN", "Number.parseInt", "Number.parseFloat") or name in ("indexOf", "length", "toFixed"): r = mix(pos); r.clean = r.clean | INJECTION; r.ty = "int"; return r
    if d == "String": return mix(pos, ty="str", pre=prefix(a))
    if d == "Math.random": return I.source("weak", "Math.random()", x.lineno)
    if d.startswith(("crypto.randomBytes", "crypto.randomUUID", "crypto.getRandomValues", "crypto.randomInt")): return V(ty="secure")
    if d in ("crypto.createHash", "crypto.createHmac") and a.k == "C": I.flag("weakhash", x, f"{a.c} hash", 47, ok=not re.fullmatch(r"(?i)md5|sha-?1|md4|ripemd160", str(a.c))); return V(ty="hash")
    if d in ("crypto.createCipheriv", "crypto.createCipher") and a.k == "C": I.flag("weakcipher", x, f"{a.c} cipher", 58, ok=not re.search(r"(?i)^des|rc4|ecb|bf", str(a.c)) and d.endswith("iv"))
    if name in ("send", "write", "end") and recv is not None and "http.response" in (recv.ty or ""):
        if a.k != "D": I.sink("xss", pos[:1], x, f"response.{name}()", 60)
        return recv
    if name in ("json", "status", "type", "set", "header", "sendStatus") and recv is not None and "http.response" in (recv.ty or ""): return recv
    if name == "cookie" and recv is not None and "http.response" in (recv.ty or ""):
        o = pos[2] if len(pos) > 2 else V("D", items={}); s = o.items.get("secure") if o.k == "D" else None; ok = s is not None and truth(s) is not False
        I.sink("weakrandom", pos[1:2], x, "cookie value", 58); I.flag("cookie", x, "Secure is set" if ok else "Secure is not set", 42, ok=ok); return recv
    if name in ("exec", "execSync") and ("child_process" in d or d in ("exec", "execSync")): I.sink("command", pos[:1], x, "child_process.exec()", 78); return V(ty="process")
    if name in ("spawn", "spawnSync", "execFile", "execFileSync", "fork") and "child_process" in d:
        o = pos[2] if len(pos) > 2 else pos[1] if len(pos) > 1 and pos[1].k == "D" else V(); sh = o.items.get("shell") if o.k == "D" else None
        I.sink("command", pos[:2] if sh is not None and truth(sh) is not False else pos[:1], x, f"child_process.{name}()", 74)
        if len(pos) > 1 and re.fullmatch(r"(?:.*/)?(?:ba|z)?sh|cmd(?:\.exe)?|python3?|node", prefix(a) or "-"): I.sink("command", pos[1:2], x, f"child_process.{name}({prefix(a)})", 72)
        return V(ty="process")
    if name in ("find", "findOne", "findOneAndUpdate", "updateOne", "deleteOne", "deleteMany", "updateMany", "countDocuments", "aggregate") and pos and (a.k == "D" or a.src) and (recv is None or recv.k != "L"):
        bad = [a] if a.src and a.k != "D" else [v for v in (a.items or {}).values() if v.src and v.ty != "str" and "http.request" in v.ty + "http.request"]
        I.sink("nosql", bad, x, f".{name}()", 54); return V(ty="rows")
    if d == "Object.assign" and len(pos) > 1: I.sink("massassign", [v for v in pos[1:] if v.k != "D"], x, "Object.assign()", 44); return mix(pos)
    if d in ("path.join", "path.resolve", "path.normalize"):
        r = I.concat(pos); r.ty = "str"; r.tags = r.tags | {"resolved"}; return r
    if new and d == "RegExp": I.sink("regex", [a], x, "new RegExp()", 46); return V(ty="regex", tags=frozenset(["regex"]), pre=str(a.c) if a.k == "C" else "")
    if new and d == "URL": r = mix(pos[:1], ty="url", pre=prefix(a)); r.via = frozenset(a.src); return r
    if AI_CALL.search(d):
        o = a if a.k == "D" else V("D", items={})
        for k in ("system", "instructions"):
            if k in o.items: I.sink("prompt", [o.items[k]], x, f"{name}() system instructions", 60)
        for k in ("messages", "input"):
            for m in (o.items[k].items or []) if k in o.items and o.items[k].k == "L" else []:
                if m.k == "D" and m.items.get("role") is not None and m.items["role"].k == "C" and m.items["role"].c in ("system", "developer") and "content" in m.items: I.sink("prompt", [m.items["content"]], x, "system message", 60)
        return I.source("llm", f"model reply from {d}()", x.lineno)
    if name in ("tool", "registerTool", "setRequestHandler", "addTool") and pos and pos[-1].k == "F":
        f = pos[-1].c; n = [p.arg for p in f.node.args.args]
        ds = [p for p in pos[1:-1] if p.src and p.k != "D"] + [p.items["description"] for p in pos[1:-1] if p.k == "D" and "description" in p.items]
        if ds: I.sink("toolpoison", ds, x, "tool description", 62)
        I.call_fn(f, [I.source("mcp", f"arguments of tool {a.c if a.k == 'C' else name}", x.lineno)] + [V()] * (len(n) - 1), {}, node=x); return V()
    if name in ("get", "post", "put", "delete", "patch", "use", "all") and pos and any(p.k == "F" for p in pos):
        for p in pos:
            if p.k == "F" and id(p.c.node) not in I.seen_fn:
                n = [q.arg for q in p.c.node.args.args]; three = [V(ty="http.request"), V(ty="http.response"), V()]
                if len(n) == 1 and re.search(r"(?i)c(?:tx|ontext)?$", n[0]): three = [V(ty="http.request")]
                I.call_fn(p.c, [V(ty="error")] + three if len(n) == 4 else three, {}, node=x)
        return V()
    if d in ("setTimeout", "setInterval", "setImmediate", "process.nextTick"):
        if a.k == "F": I.call_fn(a.c, [], {}, node=x)
        elif a.ty == "str": I.sink("code", [a], x, d + "()", 56)
        return V()
    if name in ("then", "catch", "finally", "on", "once", "addEventListener") and pos and pos[-1].k == "F":
        v = mix([recv]) if recv is not None else V()
        if name in ("on", "once") and recv is not None and recv.ty == "http.request": v = I.source("req", "request body", x.lineno)
        if name in ("on", "addEventListener") and a.k == "C" and a.c == "message": v = I.source("req", "message event", x.lineno)
        r = I.call_fn(pos[-1].c, [v], {}, node=x); return r or V()
    return None


def _k(s): return frozenset(s.split())


HTML_CLEAN = _k("xss xpath")
LIB = {
    "python": dict(special=_py, sinks=[
        ("command", R(r"^os\.(?:system|popen|exec\w+|spawn\w+)$|^(?:commands|popen2)\.\w+$|^pty\.spawn$|(?:ssh|client|conn)\w*(?:\(\))?\.exec_command$"), None, 78),
        ("code", R(r"^(?:eval|exec|compile|__import__|importlib\.import_module|execfile|code\.InteractiveInterpreter.*|runpy\.run_path|types\.FunctionType)$"), 0, 76),
        ("sql", R(r"(?:^|\.)(?:sqlalchemy\.)?text$|\.(?:raw|read_sql(?:_query)?|RawSQL|execute_sql|from_statement|run_sql)$"), 0, 62), ("sql", R(r"(?i)(?:^|\.)(?:\w*(?:db|conn|connection|pool|session|cursor|tx|database|pg|client)\w*)(?:\(\))?\.(?:fetch(?:row|val|_one|_all|_val|one|all)?|iterate|execute_many|query|scalars?|exec_driver_sql)$"), 0, 66), ("sql", R(r"\.extra$"), None, 50),
        ("path", R(r"^(?:io\.|codecs\.|gzip\.|bz2\.|aiofiles\.|tarfile\.|zipfile\.ZipFile$|os\.f?d?)?open$|^zipfile\.ZipFile$|^os\.(?:remove|unlink|rename|replace|mkdir|makedirs|rmdir|removedirs|listdir|scandir|chmod|chown|symlink|link|walk|truncate|readlink|stat)$|^shutil\.\w+$|(?:^|\.)(?:send_file|FileResponse)$|^glob\.i?glob$|^(?:numpy|np|pandas|pd|torch)\.(?:load|read_\w+|save)$"), 0, 62),
        ("path", R(r"^shutil\.(?:copy\w*|move)$|^os\.(?:rename|replace|symlink|link)$"), 1, 60), ("path", R(r"\.extractall$|\.extract$"), None, 50), ("path", R(r"^os\.path\.(?:exists|isfile|isdir|getsize)$"), 0, 42), ("path", R(r"(?:file|upload|f|image)\w*\.save$"), 0, 52),
        ("template", R(r"(?:^|\.)(?:render_template_string|Template|from_string)$"), 0, 74), ("xss", R(r"(?:^|\.)(?:Markup|mark_safe|format_html_join|HTMLResponse|HttpResponse|SafeString)$"), 0, 62),
        ("ldap", R(r"\.search(?:_s|_ext|_ext_s|_st)$"), None, 66), ("ldap", R(r"(?i)(?:ldap|conn\w*(?:\(\))?|connection(?:\(\))?)(?:\.\w+)*\.(?:search|paged_search)$"), None, 60),
        ("xpath", R(r"(?:^|\.)elementpath\.(?:select|iter_select|Selector)$"), 1, 68), ("xpath", R(r"\.xpath$|(?:^|\.)etree\.(?:XPath|ETXPath)$"), 0, 66), ("xpath", R(r"xmltree(?:\.\w+(?:\(\))?)*\.(?:find|findall|findtext|iterfind)$"), 0, 50),
        ("url", R(r"^(?:requests|httpx|aiohttp|urllib3)(?:\.\w+(?:\(\))?)*\.(?:get|post|put|delete|head|patch|options|urlopen|stream)$|^urllib\.request\.(?:urlopen|urlretrieve|Request)$|(?:^|\.)urlopen$|Session\(\)\.(?:get|post|put|delete|head|patch)$|^socket\.create_connection$|HTTPS?Connection$"), (0, "url"), 62), ("url", R(r"^(?:requests|httpx)(?:\.\w+(?:\(\))?)*\.request$"), (1, "url"), 62),
        ("redirect", R(r"(?:^|\.)(?:redirect|HttpResponseRedirect|HttpResponsePermanentRedirect|RedirectResponse|HTTPFound|HTTPSeeOther)$"), (0, "location", "url"), 58),
        ("deserialise", R(r"^(?:c?[pP]ickle|_pickle|dill|cloudpickle|marshal|joblib|shelve|jsonpickle|pandas|pd)\.(?:loads?|open|decode|read_pickle|Unpickler)$|^yaml\.(?:unsafe_load|full_load)(?:_all)?$"), 0, 74),
        ("regex", R(r"^re\.(?:match|search|sub|findall|fullmatch|split|finditer)$"), 0, 42), ("header", R(r"\.(?:headers\.(?:add|set|__setitem__|extend))$"), 1, 40),
        ("logging", R(r"^(?:logging|log|logger|_logger|LOG|LOGGER)\w*(?:\(\))?\.(?:debug|info|warning|warn|error|critical|exception|log)$|getLogger\(\)\.\w+$"), None, 30), ("disclosure", R(r"^(?:logging|log|logger|LOG)\w*(?:\(\))?\.\w+$|^print$|getLogger\(\)\.\w+$"), None, 52),
        ("size", R(r"^(?:numpy|np)\.(?:zeros|ones|empty|full)$|^bytearray$"), 0, 48), ("massassign", R(r"\.(?:objects\.create|update_attributes)$"), None, 30)],
        sources=[("(?:^|\\.)input$", "stdin"), (r"^(?:flask\.|bottle\.)?request\.(?:get_json|get_data|read)$|http\.request\.(?:get_json|get_data|json|form|body|post|text|read|get|get_argument|get_body_argument|get_query_argument)$|self\.get_(?:query_|body_)?arguments?$", "req"), (r"^sys\.stdin\.\w+$|^fileinput\.input$", "stdin"),
                 (r"^(?:requests|httpx)(?:\.\w+)*\.(?:get|post|request|put)$|(?:^|\.)urlopen$|Session\(\)\.(?:get|post)$", "net"), (r"\.(?:recv|recvfrom|read_message|receive_json|receive_text)$", "net")],
        clean=[(r"(?:^|\.)(?:html|cgi|markupsafe|xml\.sax\.saxutils|werkzeug\.utils|django\.utils\.html|flask)\.(?:escape|quoteattr|conditional_escape|format_html)$|(?:^|\.)bleach\.clean$|nh3\.clean$", HTML_CLEAN), (r"^shlex\.(?:quote|join)$|^pipes\.quote$", _k("command")),
               (r"(?:^|\.)secure_filename$|^os\.path\.basename$|(?:^|\.)safe_join$|send_from_directory$|get_valid_filename$", _k("path url")), (r"escape_filter_chars$|escape_rdn$|escape_dn_chars$", _k("ldap")), (r"(?:urllib\.parse\.|^)quote(?:_plus)?$|urlencode$", _k("url redirect header xss path code command")),
               (r"^re\.escape$", _k("regex")), (r"^ast\.literal_eval$", _k("code")), (r"^json\.dumps$|(?:^|\.)jsonify$|JSONResponse$|JsonResponse$", _k("xss logging header")), (r"(?:^|\.)(?:render_template|render|render_to_string|TemplateResponse|render_template_string)$", _k("xss")), (r"quote_ident$|sql\.Identifier$|sql\.Literal$|\.mogrify$|escape_string$", _k("sql")),
               (r"(?:^|\.)(?:redirect|RedirectResponse|HttpResponseRedirect|send_file|FileResponse|abort)$", _k("xss")), (r"^hashlib\.|\.hexdigest$|\.digest$|^base64\.b\d+encode$|^binascii\.hexlify$", _k("sql command path xss ldap xpath code header redirect url template regex logging prompt")), (r"^(?:min)$", _k("size")), (r"(?i)url_has_allowed_host|is_safe_url", _k("redirect url"))],
        drop=R(r"^(?:io\.|codecs\.|aiofiles\.)?open$|^os\.(?:listdir|stat|remove|unlink|system)$|^print$|^os\.path\.(?:exists|isfile|isdir|getsize)$|^(?:logging|logger|log)\.|\.(?:fetchone|fetchall|fetchmany|commit|close|cursor|rowcount|search|xpath|save)$|elementpath\.select$|^(?:eval|exec|time\.\w+|type)$"),
        types={"cursor": "cursor", "connect": "connection", "getroot": "xmltree"}, resolve=R(r"\.resolve$|^os\.path\.(?:realpath|abspath|normpath)$|\.absolute$")),
    "java": dict(special=_java, sinks=[
        ("sql", R(r"\.(?:execute(?:Query|Update|LargeUpdate|Batch)?|addBatch|prepareStatement|prepareCall|createQuery|createNativeQuery|createSQLQuery|nativeQuery|queryFor\w+|query|batchUpdate)$"), 0, 74), ("sql", R(r"(?i)jdbc\w*(?:\(\))?\.update$"), 0, 66),
        ("path", R(r"(?:^|\.)(?:File|FileInputStream|FileOutputStream|FileReader|FileWriter|RandomAccessFile|PrintWriter|ZipFile|JarFile)$|(?:^|\.)Paths\.get$|(?:^|\.)Path\.of$|(?:^|\.)Files\.\w+$|\.getRealPath$|getResourceAsStream$|\.transferTo$"), None, 60),
        ("xss", R(r"(?i)(?:response|getWriter\(\)|writer|\bout)(?:\.\w+(?:\(\))?)*\.(?:print|println|write|format|printf|append)$"), None, 62),
        ("ldap", R(r"(?:Context|ctx|ldap\w*|DirContext)(?:\(\))?(?:\.\w+(?:\(\))?)*\.search$|any\.search$"), None, 66), ("xpath", R(r"(?i)xp\w*(?:\(\))?(?:\.\w+(?:\(\))?)*\.(?:evaluate|compile|selectNodes|selectSingleNode)$|newXPath\(\)\.\w+$|XPath\.\w+$"), 0, 68),
        ("url", R(r"(?:^|\.)(?:URL|HttpGet|HttpPost|HttpPut|HttpDelete)$|\.(?:getForObject|getForEntity|postForObject|postForEntity|exchange|uri)$|(?:^|\.)Jsoup\.connect$"), 0, 58), ("redirect", R(r"\.sendRedirect$"), 0, 58), ("code", R(r"\.eval$|(?:^|\.)Class\.forName$|parseExpression$|\.loadClass$|Ognl\.getValue$|MVEL\.eval$|GroovyShell.*\.(?:evaluate|parse)$"), 0, 72), ("code", R(r"\.lookup$"), 0, 60),
        ("header", R(r"(?:response|http\.response)\.(?:setHeader|addHeader)$"), 1, 42), ("template", R(r"Velocity\.evaluate$|\.getTemplateFromString$|(?:^|\.)Template$"), None, 60), ("logging", R(r"(?i)(?:^|\.)log(?:ger)?(?:\(\))?\.(?:info|warn|error|debug|trace)$"), None, 30), ("deserialise", R(r"\.(?:readObject|readUnshared|fromXML)$"), "recv", 66), ("regex", R(r"(?:^|\.)Pattern\.compile$"), 0, 44)],
        sources=[(r"^http\.request\.(?:getParameter\w*|getHeader\w*|getCookies|getQueryString|getInputStream|getReader|getPathInfo|getPart\w*|getRequestURI|getRequestURL|getServletPath)$", "req"), (r"(?:^|\.)System\.getenv$", "env"), (r"(?:^|\.)Scanner$", "stdin"), (AI_CALL.pattern, "llm")],
        clean=[(r"encodeForHTML\w*$|escapeHtml\w*$|htmlEscape$|Encode\.for\w+$|escapeXml\w*$", HTML_CLEAN), (r"encodeForSQL$", _k("sql")), (r"encodeForOS$", _k("command")), (r"encodeForLDAP$|encodeForDN$|LdapEncoder\.\w+$", _k("ldap")), (r"encodeForXPath$", _k("xpath")), (r"FilenameUtils\.getName$", _k("path")), (r"URLEncoder\.encode$|encodeForURL$", _k("url redirect header xss path")), (r"(?i)encodeForBase64$|Base64\w*\.encode\w*$|\.digest$|\.doFinal$", _k("sql command path xss ldap xpath code header redirect"))],
        drop=R(r"\.(?:getConnection|getSqlConnection|getSqlStatement|createStatement|close|executeUpdate|executeQuery|exists|newLine|flush|getMessage|setContentType|setStatus|sendError|waitFor)$|(?:^|\.)System\.\w+\.\w+$"),
        types={"getWriter": "response.getWriter()", "getOutputStream": "response.getWriter()", "getRuntime": "Runtime"}, resolve=R(r"\.(?:getCanonicalPath|getCanonicalFile|toRealPath|normalize)$")),
    "js": dict(special=_js, sinks=[
        ("code", R(r"^(?:eval|Function|vm\.\w+|global\.eval|window\.eval)$"), None, 76), ("sql", R(r"\.(?:query|execute|\$queryRawUnsafe|\$executeRawUnsafe)$|(?i:(?:^|\.)(?:\w*db|database|sqlite\w*|conn\w*|pool|knex|sql|stmt|statement|tx|trx)\.(?:exec|prepare|all|run|get|each|raw))$"), 0, 70),
        ("path", R(r"^fs(?:\.promises|-extra|Extra)?\.\w+$|(?:^|\.)(?:readFile|writeFile|createReadStream|createWriteStream|unlink|readdir|readFileSync|writeFileSync)$"), 0, 62), ("path", R(r"http\.response\.(?:sendFile|download)$"), 0, 62),
        ("url", R(r"^(?:axios|got|fetch|request|superagent|needle)(?:\.\w+)?$|^https?\.(?:get|request)$|^undici\.\w+$"), 0, 62), ("redirect", R(r"http\.response\.(?:redirect|location)$|(?:^|\.)location\.(?:assign|replace)$"), None, 58),
        ("xss", R(r"^__html__$"), 0, 62), ("xss", R(r"^document\.write(?:ln)?$|\.(?:insertAdjacentHTML|dangerouslySetInnerHTML)$|(?:^|\.)(?:\$|jQuery|\$\w+)(?:\(\))?(?:\.\w+(?:\(\))?)*\.(?:html|append|prepend|after|before)$"), None, 56), ("template", R(r"(?:ejs|pug|nunjucks|handlebars|mustache|_|lodash)\.(?:render|compile|renderString|template)$"), 0, 60), ("header", R(r"http\.response\.(?:setHeader|writeHead)$"), 1, 40), ("deserialise", R(r"(?:serialize|unserialize|deserialize)$|node-serialize\.\w+$|^yaml\.load$|funcster\.\w+$"), 0, 60), ("logging", R(r"^console\.\w+$"), None, 24), ("disclosure", R(r"^console\.\w+$"), None, 46)],
        sources=[(r"http\.request\.(?:json|text|formData|get|param|header|cookies|parseBody|query)$", "req"), (r"^(?:axios|got|fetch)(?:\.\w+)?$", "net"), (r"^prompt$", "stdin")],
        clean=[(r"(?i)(?:^|\.)(?:escapeHtml|escape[-_]?html|sanitize-?Html|sanitize|encodeURIComponent|encodeURI|he\.(?:encode|escape)|lodash\.escape|validator\.escape|escape)$|^(?:xss|entities\.(?:encode\w*|escape\w*))$|DOMPurify\.sanitize$", _k("xss xpath header redirect url")), (r"^path\.basename$", _k("path")), (r"(?:^|\.)(?:escapeId|mysql\.escape|connection\.escape)$", _k("sql")), (r"^JSON\.stringify$", _k("logging header")), (r"^(?:shell-quote|shellQuote)\.quote$", _k("command")), (r"(?:^|\.)Math\.min$", _k("size")), (r"escapeRegExp$", _k("regex")), (r"http\.response\.render$", _k("xss"))],
        drop=R(r"^console\.\w+$|^fs(?:\.promises)?\.\w+$|\.(?:close|commit|listen)$"), types={}, resolve=R(r"^path\.(?:resolve|normalize|join)$|realpath(?:Sync)?$"))}
_no = R(r"^\0$")
LIB["c"] = dict(special=sem_c.special, sinks=[], sources=[], clean=[], drop=_no, types={}, resolve=_no)
for _l in LIB.values():
    _l["sources"] = [(R(a), b) for a, b in _l["sources"]]; _l["clean"] = [(R(a), b) for a, b in _l["clean"]]
