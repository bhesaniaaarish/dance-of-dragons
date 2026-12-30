#!/usr/bin/env python3
"""vuln-finder — the review target finder, pattern intelligence and forensic sweep.

Runs, on a cloned repo, the methods that produced candidates in the sweep
(see references/review-05-target-finder.md), the broad families from the
taxonomy (references/review-06-weakness-taxonomy.md), and the expert map
(references/review-07-expert-panel.md):

  surface map -> proven pattern sweep -> broad (dracarys) sweep -> fuzz targets
  -> MCP weakness sweep -> CWE coverage -> optional semgrep -> forensic pass

Usage:
  vuln-finder.py REPO [--out DIR] [--semgrep] [--max N] [--all] [--dracarys] [--forensic]

  REPO        path to a git clone (any depth)
  --out DIR   output dir (default: <repo>/vuln-finder-out)
  --semgrep   also run `semgrep --config=p/c` and `--config=p/security-audit`
  --max N     max hits listed per rule (default 15; --dracarys removes the cap)
  --all       do not filter test/vendor/contrib/docs paths (default: filter them out)
  --dracarys  fire every family, no cap, keep CWE-less leads, add the expert column
  --forensic  git-history pass: recent commits, fix-shaped messages, debug residue
  --learn     when nothing is found: write learning.md with the next steps and uncovered CWEs

Writes  <out>/leads.md  and  <out>/leads.json  and prints a summary.
Exit codes: 0 done, 2 usage.

A lead is a `file:line` + pattern id. It is NOT a finding: read the code with sed -n,
write a verdict, and only claim a vulnerability with a sanitizer trace.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys

# --------------------------------------------------------------------------
# rule tables
#   id, rg regex, globs, description, cwe (or None), expert
# --------------------------------------------------------------------------

NOISE_RE = re.compile(
    r"(^|/)(tests?|spec|specs|vendor|third_party|contrib|docs?|examples?|fixtures?|testdata)(/|$)",
    re.I)
INCLUDE_NOISE = False  # set by --all


RULES = [
    ("strtol-end-check", r"\bstrto(u?l|ll|ull)\s*\(", ["*.c", "*.h", "*.cc", "*.cpp"],
     "strtol/strtoul without an end==val check (empty string accepted)", "CWE-190", "memory"),
    ("copy-length", r"\bstrndup\s*\(", ["*.c", "*.h", "*.cc", "*.cpp"],
     "wrong length passed to a copy (x - start with start = 0)", "CWE-787", "memory"),
    ("s_port-byteorder", r"\bs_port\b", ["*.c", "*.h"],
     "byte-order mismatch (getservbyname s_port, network order)", "CWE-188", "network"),
    ("case-question", r"case\s+'\?'", ["*.c", "*.h"],
     "case '?' -> usage() that exits 0", None, "logic"),
    ("fmt-sn-typo", r"%[0-9.]*[a-z]sn\"", ["*.c", "*.h"],
     "%sn format typo (missing newline escape)", "CWE-134", "memory"),
    ("reserve-null-check", r"reserve\s*\(", ["*.c", "*.h"],
     "dead NULL check after a result-returning call", "CWE-476", "memory"),
    ("atoi-narrow", r"\batoi\s*\(", ["*.c", "*.h", "*.cc", "*.cpp"],
     "atoi into a narrow integer, no range check", "CWE-190", "memory"),
    ("panic-after-unmarshal", r"json\.Unmarshal", ["*.go"],
     "panic(err) after json.Unmarshal", "CWE-476", "memory"),
    ("strcpy-fixed-field", r"\bstrcpy\s*\(", ["*.c", "*.h", "*.cc", "*.cpp"],
     "strcpy into a fixed-size struct field (IFNAMSIZ, PATH_MAX, ...)", "CWE-120", "memory"),
    ("size-minus-one", r"size\(\)\s*-\s*1", ["*.cc", "*.cpp", "*.h", "*.go", "*.java"],
     "size() - 1 underflow in a loop bound", "CWE-191", "memory"),
    ("gets", r"\bgets\s*\(", ["*.c", "*.h"],
     "unbounded gets()", "CWE-120", "memory"),
    ("loop-le-bound", r"for\s*\([^;]*;[^;]*<=\s*", ["*.c", "*.h", "*.cc", "*.cpp"],
     "loop bound with <= (off-by-one)", "CWE-193", "memory"),
]

# Broad families fired by --dracarys (and always reported, capped, otherwise).
DRACARYS_RULES = [
    ("memcpy-call", r"\bmemcpy\s*\(", ["*.c", "*.h", "*.cc", "*.cpp", "*.go", "*.rs"],
     "memcpy — check the length on this path", "CWE-787", "memory"),
    ("memmove-call", r"\bmemmove\s*\(", ["*.c", "*.h", "*.cc", "*.cpp"],
     "memmove — check the length and overlap", "CWE-787", "memory"),
    ("sprintf-call", r"\b(v?s?n?printf)\s*\(", ["*.c", "*.h", "*.cc", "*.cpp"],
     "printf family — format string or unbounded write", "CWE-120", "memory"),
    ("strcat-call", r"\bstrc(at|py|pn)\s*\(", ["*.c", "*.h", "*.cc", "*.cpp"],
     "strcat/strcpy/strncpy — bounded?", "CWE-120", "memory"),
    ("alloca-call", r"\balloca\s*\(", ["*.c", "*.h", "*.cc", "*.cpp"],
     "alloca with a runtime size — stack exhaustion", "CWE-770", "memory"),
    ("malloc-multiply", r"(malloc|calloc|realloc)\s*\([^;]*\*", ["*.c", "*.h", "*.cc", "*.cpp", "*.go"],
     "allocation size from a multiplication — overflow", "CWE-190", "memory"),
    ("free-call", r"\bfree\s*\(", ["*.c", "*.h", "*.cc", "*.cpp"],
     "free — lifetime, double free, use after free", "CWE-416", "memory"),
    ("system-exec", r"\b(system|popen|execl|execlp|execvp|execv)\s*\(", ["*.c", "*.h", "*.cc", "*.cpp", "*.py", "*.go"],
     "process spawn — command injection", "CWE-78", "injection"),
    ("eval-call", r"\beval\s*\(|exec\s*\(|new Function\(", ["*.py", "*.js", "*.ts", "*.php", "*.rb"],
     "eval/exec — code injection", "CWE-95", "injection"),
    ("deser-sink", r"pickle\.loads|yaml\.load\(|ObjectInputStream|Marshal\.load|unserialize\(",
     ["*.py", "*.java", "*.rb", "*.php"],
     "unsafe deserialisation", "CWE-502", "injection"),
    ("sql-concat", r"(SELECT|INSERT|UPDATE|DELETE).{0,80}(\+|\{.*\}|%)", ["*.py", "*.js", "*.java", "*.php", "*.go", "*.rb"],
     "SQL built by concatenation — injection", "CWE-89", "injection"),
    ("weak-crypto", r"\b(md5|sha1|des|rc4|ecb)\b", ["*.py", "*.js", "*.java", "*.go", "*.c", "*.rb"],
     "weak/obsolete primitive or mode", "CWE-327", "crypto"),
    ("weak-rng", r"\b(rand|random)\s*\(\)|Math\.random|mt_rand", ["*.c", "*.h", "*.py", "*.js", "*.java", "*.php"],
     "non-cryptographic RNG used as a secret source", "CWE-338", "crypto"),
    ("hardcoded-secret", r"(?i)(password|secret|api[_-]?key|token)\s*[:=]\s*[\"'][^\"']{4,}[\"']",
     ["*.py", "*.js", "*.ts", "*.java", "*.go", "*.rb", "*.php", "*.yml", "*.yaml", "*.json", "*.ini", "*.conf"],
     "hardcoded credential or key", "CWE-798", "crypto"),
    ("tls-verify-off", r"verify\s*=\s*False|InsecureSkipVerify|rejectUnauthorized\s*:\s*false|CURLOPT_SSL_VERIFYPEER,\s*0",
     ["*.py", "*.go", "*.js", "*.ts", "*.c", "*.h", "*.java"],
     "certificate validation disabled", "CWE-295", "crypto"),
    ("jwt-weak", r"alg.{0,4}none|\"none\"|verify_signature.{0,4}false", ["*.py", "*.js", "*.ts", "*.java", "*.go"],
     "JWT signature not verified", "CWE-347", "identity"),
    ("authz-check", r"\b(is_admin|isAdmin|role|permission|owner_id|authorize)\b",
     ["*.py", "*.js", "*.ts", "*.java", "*.go", "*.rb", "*.php"],
     "authorization decision — is it on the server and on every path", "CWE-862", "authz"),
    ("tmp-path", r"/tmp/[A-Za-z0-9_./-]+", ["*.py", "*.c", "*.h", "*.go", "*.sh", "*.js"],
     "predictable temp path — symlink race", "CWE-377", "filesystem"),
    ("open-from-input", r"\b(open|fopen)\s*\(", ["*.py", "*.c", "*.h", "*.go", "*.js", "*.php"],
     "file open — does the path come from input", "CWE-22", "filesystem"),
    ("unbounded-read", r"read\(\s*\)|readline\(\)|\.readlines\(\)|getline\(", ["*.py", "*.c", "*.h", "*.go"],
     "unbounded read — memory or time exhaustion", "CWE-400", "resource"),
    ("infinite-loop", r"while\s*\(?\s*(1|true)\s*\)?|for\s*\(\s*;\s*;\s*\)", ["*.c", "*.h", "*.py", "*.go", "*.js", "*.java"],
     "unbounded loop — is there an exit", "CWE-835", "resource"),
    ("lock-sleep", r"\b(sleep|usleep|Thread\.sleep|time\.sleep)\s*\(", ["*.c", "*.h", "*.py", "*.go", "*.java", "*.js"],
     "sleep in a critical path — TOCTOU or timing", "CWE-367", "concurrency"),
    ("swallowed-error", r"except\s*:|catch\s*\(\s*\)|catch\s*\{\s*\}", ["*.py", "*.java", "*.js", "*.ts", "*.go"],
     "swallowed exception — fail-open path", "CWE-390", "logic"),
    ("debug-default", r"(?i)debug\s*[:=]\s*true|0\.0\.0\.0|allow_origins\s*=\s*\[?\s*[\"']\*",
     ["*.py", "*.js", "*.ts", "*.java", "*.go", "*.yml", "*.yaml", "*.conf", "*.ini", "*.properties"],
     "insecure default — debug on, wildcard origin, bind-all", "CWE-1188", "config"),
    ("prompt-interp", r"(?i)(f\"[^\"]*\{.*\}|system_prompt|instructions?\s*[:=]\s*[\"'])",
     ["*.py", "*.js", "*.ts", "*.md"],
     "prompt built by string interpolation — injection surface", "CWE-1426", "ai"),
    ("pickle-torch", r"pickle\.load|torch\.load\s*\(|joblib\.load|np\.load\(", ["*.py"],
     "model/array deserialisation without weights_only", "CWE-502", "ai"),
]

# MCP-specific: an MCP server is a tool bridge, so its weakness is the tool call it exposes.
MCP_RULES = [
    ("mcp-subprocess", r"(subprocess|Popen|child_process|execSync|spawn)\s*\([^)]*(shell\s*=\s*True|\bcmd\b|args)",
     ["*.py", "*.js", "*.ts", "*.go"],
     "MCP server spawns a process — is the tool argument validated", "CWE-78", "mcp"),
    ("mcp-tool-args", r"(tool|arguments|params)\s*[\[\.].{0,40}(shell|command|cmd|path|url)",
     ["*.py", "*.js", "*.ts", "*.go"],
     "MCP tool argument reaches a shell, path or URL", "CWE-20", "mcp"),
    ("mcp-no-auth", r"(mcp|server).{0,60}(no.?auth|allow.?all|0\.0\.0\.0|auth\s*=\s*None|verify\s*=\s*False)",
     ["*.py", "*.js", "*.ts", "*.go", "*.json", "*.yaml", "*.yml"],
     "MCP server without authentication or origin check", "CWE-306", "mcp"),
    ("mcp-path-escape", r"(os\.path\.join|path\.join|\.\.\/).{0,60}(tool|arg|param|input)",
     ["*.py", "*.js", "*.ts", "*.go"],
     "MCP tool path built from input — traversal", "CWE-22", "mcp"),
    ("mcp-http", r"(requests\.|httpx\.|fetch\(|axios).{0,80}(url|endpoint|args\[)",
     ["*.py", "*.js", "*.ts", "*.go"],
     "MCP server fetches a URL from tool input — SSRF", "CWE-918", "mcp"),
    ("mcp-config-exec", r"\"command\"\s*:\s*\"|args\s*:\s*\[", ["*.json", "*.yaml", "*.yml"],
     "MCP config launches a command — check what the client trusts", "CWE-829", "mcp"),
    ("mcp-tool-desc-inject", r"(description|instructions)\s*[:=]\s*[\"'][^\"']{0,200}(ignore|always|must|do not|before|first)",
     ["*.py", "*.js", "*.ts", "*.go", "*.json", "*.yaml", "*.yml"],
     "tool description carries an instruction — tool poisoning", "CWE-1427", "mcp"),
    ("mcp-token-passthrough", r"(Authorization|Bearer|token).{0,40}(forward|proxy|pass|headers\[)",
     ["*.py", "*.js", "*.ts", "*.go"],
     "client token forwarded to a third party", "CWE-522", "mcp"),
    ("mcp-resource-uri", r"resources/read|file://|uri\s*[:=]\s*[\"'](file|http)",
     ["*.py", "*.js", "*.ts", "*.go"],
     "resource URI read — traversal or SSRF", "CWE-22", "mcp"),
    ("mcp-origin", r"(Origin|origin|Host).{0,40}(check|validate|allow|whitelist)|Access-Control-Allow-Origin",
     ["*.py", "*.js", "*.ts", "*.go"],
     "HTTP MCP endpoint origin/host validation", "CWE-346", "mcp"),
    ("mcp-sampling", r"sampling/createMessage|elicitation|roots/list|tools/list",
     ["*.py", "*.js", "*.ts", "*.go"],
     "MCP protocol method — check who can invoke it and what it returns", "CWE-306", "mcp"),
    ("mcp-prompt-inject", r"(prompt|content)\s*\+=?\s*(tool|result|output|resp)",
     ["*.py", "*.js", "*.ts", "*.go"],
     "tool output concatenated into the prompt — indirect injection", "CWE-1427", "mcp"),
    ("mcp-unpinned", r"npx\s+-y\s+[^@\s]+|uvx\s+[^@\s]+|latest",
     ["*.json", "*.yaml", "*.yml", "*.md", "*.sh"],
     "MCP server launched unpinned — supply chain", "CWE-829", "mcp"),
]

# CWE breadth — one pattern per common CWE class the other tables do not yet cover.
CWE_RULES = [
    ("cwe-79-xss", r"innerHTML\s*=|document\.write\(|dangerouslySetInnerHTML|\|safe|mark_safe|render_template_string",
     ["*.js", "*.ts", "*.py", "*.html", "*.php", "*.rb"], "HTML sink from data — XSS", "CWE-79", "browser"),
    ("cwe-611-xxe", r"XMLParser\(|etree\.parse\(|DocumentBuilderFactory|resolve_entities|loadXML",
     ["*.py", "*.java", "*.js", "*.php", "*.rb"], "XML parser — external entity enabled?", "CWE-611", "parser"),
    ("cwe-918-ssrf", r"(requests|httpx|urllib|fetch|axios|curl)\.?(get|post|request)?\(.{0,80}(url|uri|host|endpoint|args)",
     ["*.py", "*.js", "*.ts", "*.go", "*.java"], "URL from input — SSRF", "CWE-918", "network"),
    ("cwe-352-csrf", r"csrf|CSRF|xsrf|X-XSRF|@csrf",
     ["*.py", "*.js", "*.ts", "*.php", "*.html", "*.java"], "CSRF protection — present on every state change?", "CWE-352", "browser"),
    ("cwe-601-redirect", r"(redirect|Location|next=).{0,60}(req|request|query|params|url)",
     ["*.py", "*.js", "*.ts", "*.php", "*.java", "*.go"], "open redirect — user-supplied target", "CWE-601", "browser"),
    ("cwe-1333-redos", r"re\.(match|search|compile)\s*\(.{0,60}\(\[?\.\*\]|(.*\+)+|(.+\*)+",
     ["*.py", "*.js", "*.ts", "*.java", "*.go"], "regex with nested quantifiers — ReDoS", "CWE-1333", "resource"),
    ("cwe-113-crlf", r"(header|Location|Set-Cookie).{0,60}(req|request|input|params|query)",
     ["*.py", "*.js", "*.ts", "*.php", "*.java", "*.go"], "header value from input — CRLF injection", "CWE-113", "network"),
    ("cwe-117-log-inject", r"(log|logger|logging)\..{0,60}(req|request|input|user|params)",
     ["*.py", "*.js", "*.ts", "*.java", "*.go"], "user data into a log line — log injection", "CWE-117", "logging"),
    ("cwe-1321-proto", r"__proto__|prototype\s*\[|Object\.assign\(\s*\{\s*\}",
     ["*.js", "*.ts"], "prototype pollution — merge of untrusted object", "CWE-1321", "browser"),
    ("cwe-1336-ssti", r"(render_template_string|Template\(|Handlebars\.compile|ejs\.render|\$\{.*\}).{0,60}(req|user|input)",
     ["*.py", "*.js", "*.ts", "*.php", "*.rb"], "template from user input — SSTI", "CWE-1336", "parser"),
    ("cwe-917-el", r"SpEL|OGNL|MVEL|\$\{.*\}|#\{.*\}", ["*.java", "*.xml", "*.jsp"],
     "expression language — injection", "CWE-917", "parser"),
    ("cwe-643-xpath", r"(xpath|XPathFactory|//.*\[|selectNodes).{0,60}(req|input|user|concat)",
     ["*.java", "*.py", "*.js", "*.php", "*.rb"], "XPath built from input — injection", "CWE-643", "parser"),
    ("cwe-90-ldap", r"(ldap|Ldap|LDAP).{0,60}(search|filter|bind|\+.*req)",
     ["*.java", "*.py", "*.js", "*.php", "*.rb"], "LDAP filter built from input", "CWE-90", "parser"),
    ("cwe-444-smuggle", r"Transfer-Encoding|Content-Length|chunked", ["*.py", "*.js", "*.go", "*.java", "*.c"],
     "HTTP framing — smuggling desync", "CWE-444", "network"),
    ("cwe-942-cors", r"Access-Control-Allow-Origin|allow_origins|CORS\(",
     ["*.py", "*.js", "*.ts", "*.go", "*.java"], "CORS policy — wildcard or origin reflection", "CWE-942", "browser"),
    ("cwe-1021-clickjack", r"X-Frame-Options|frame-ancestors|frameAncestors",
     ["*.py", "*.js", "*.ts", "*.go", "*.java", "*.conf"], "clickjacking — frame header set?", "CWE-1021", "browser"),
    ("cwe-384-fixation", r"session|SessionID|session_id", ["*.py", "*.js", "*.ts", "*.php", "*.java", "*.go"],
     "session id — rotation on login, invalidation on logout", "CWE-384", "identity"),
    ("cwe-613-session", r"(logout|signout|password_change|changePassword)", ["*.py", "*.js", "*.ts", "*.php", "*.java", "*.go"],
     "logout/password change — is the session invalidated", "CWE-613", "identity"),
    ("cwe-307-bruteforce", r"(login|signin|authenticate|verify).{0,60}(attempt|retry|lock|limit)",
     ["*.py", "*.js", "*.ts", "*.php", "*.java", "*.go"], "login path — lockout / rate limit", "CWE-307", "identity"),
    ("cwe-204-enum", r"(user not found|no such user|invalid password|email exists|already registered)",
     ["*.py", "*.js", "*.ts", "*.php", "*.java", "*.go"], "distinct auth errors — user enumeration", "CWE-204", "identity"),
    ("cwe-319-cleartext", r"http://|telnet|ftp://|smtp://|unencrypted", ["*.py", "*.js", "*.ts", "*.go", "*.java", "*.c", "*.conf"],
     "cleartext transport for sensitive data", "CWE-319", "crypto"),
    ("cwe-311-encrypt", r"(encrypt|decrypt|AES|RSA).{0,60}(password|secret|token|key)",
     ["*.py", "*.js", "*.ts", "*.go", "*.java", "*.c"], "sensitive data at rest — encrypted?", "CWE-311", "crypto"),
    ("cwe-732-perm", r"chmod\s*\(?\s*0?7[0-7]{2}|mode\s*=\s*0o?7", ["*.py", "*.js", "*.go", "*.c", "*.sh"],
     "world-writable permission", "CWE-732", "filesystem"),
    ("cwe-59-symlink", r"(symlink|follow_symlinks|O_NOFOLLOW|realpath|readlink)",
     ["*.py", "*.c", "*.h", "*.go", "*.js"], "symlink following — path race", "CWE-59", "filesystem"),
    ("cwe-276-worldwrite", r"0o?777|chmod 777|umask\s*\(?\s*0", ["*.py", "*.sh", "*.go", "*.c"],
     "world-writable file or umask 0", "CWE-276", "filesystem"),
    ("cwe-209-errmsg", r"(error|exception|traceback|strerror|stack).{0,60}(print|return|response|jsonify|send)",
     ["*.py", "*.js", "*.ts", "*.php", "*.java", "*.go"], "error detail returned to the client", "CWE-209", "config"),
    ("cwe-778-logging", r"(log|logger|audit|monitor).{0,40}(fail|error|deny|denied|unauthor)",
     ["*.py", "*.js", "*.ts", "*.php", "*.java", "*.go"], "is the denial logged — detection gap", "CWE-778", "logging"),
    ("cwe-636-failopen", r"(except|catch|rescue).{0,40}(pass|continue|return\s+True|return\s+None)",
     ["*.py", "*.js", "*.ts", "*.php", "*.java", "*.go"], "exception swallowed — fail-open", "CWE-636", "logic"),
    ("cwe-269-privesc", r"(setuid|setgid|euid|capability|sudo|privilege)", ["*.c", "*.h", "*.py", "*.go", "*.sh"],
     "privilege change — dropped after use?", "CWE-269", "kernel"),
    ("cwe-250-unauth", r"(admin|root|sudo|superuser).{0,60}(token|key|password|default)", ["*.py", "*.js", "*.ts", "*.java", "*.go", "*.yml", "*.yaml"],
     "excessive privilege or default credential", "CWE-250", "authz"),
    ("cwe-200-info", r"(debug|verbose|stack|trace|internal).{0,60}(response|output|body|error)",
     ["*.py", "*.js", "*.ts", "*.php", "*.java", "*.go"], "information exposure in output", "CWE-200", "config"),
    ("cwe-674-recursion", r"(def|function)\s+[a-zA-Z_][a-zA-Z0-9_]*\([^)]*\)\s*\{[^}]{0,400}\1",
     ["*.py", "*.js", "*.ts", "*.go", "*.java"], "recursion with no depth guard — stack exhaustion", "CWE-674", "resource"),
    ("cwe-457-uninit", r"(malloc|alloc|new)\s*\([^)]*\)(?!\s*=)|\(void\s*\*\)\s*malloc",
     ["*.c", "*.h", "*.cc", "*.cpp"], "uninitialised allocation — read before write?", "CWE-457", "memory"),
    ("cwe-125-oob-read", r"(memcpy|memcmp|memmove)\s*\([^)]*,[^)]*,\s*(len|size|n|count)\s*\)",
     ["*.c", "*.h", "*.cc", "*.cpp"], "memcpy with a variable length — bounds checked?", "CWE-125", "memory"),
    ("cwe-121-stack", r"char\s+[a-zA-Z_][a-zA-Z0-9_]*\s*\[\s*\d+\s*\]", ["*.c", "*.h", "*.cc", "*.cpp"],
     "fixed stack buffer — where does the copy into it come from", "CWE-121", "memory"),
    ("cwe-476-null", r"(==\s*NULL|!=\s*NULL|if\s*\(\s*!\s*[a-z_]+\s*\))", ["*.c", "*.h", "*.cc", "*.cpp"],
     "NULL check — is the value actually nullable here", "CWE-476", "memory"),
    ("cwe-400-unbounded", r"(while|for)\s*\(.{0,40}(recv|read|next|iter|stream)", ["*.py", "*.js", "*.ts", "*.go", "*.java", "*.c"],
     "unbounded loop over a stream — resource exhaustion", "CWE-400", "resource"),
    ("cwe-362-race", r"(threading|Thread|mutex|lock|atomic|race|race_condition)", ["*.py", "*.js", "*.ts", "*.go", "*.java", "*.c", "*.h"],
     "shared state — is the lock held across the check and the use", "CWE-362", "concurrency"),
]

# Business-logic surface — see section 11 of references/review-06-weakness-taxonomy.md.
# A lead here is proven by a worked example (request, before, after, expected), not a sanitizer trace.
BUSINESS_RULES = [
    ("client-amount", r"(req|request|body|params|query)\.(body\.)?(price|amount|total|quantity|qty|discount|cost)",
     ["*.py", "*.js", "*.ts", "*.java", "*.php", "*.go", "*.rb"],
     "amount/price read from the request — client-supplied total", "CWE-602", "logic"),
    ("money-float", r"(price|amount|total|balance|cost|fee)\s*[:=].{0,40}(float\(|parseFloat|toFixed|\d+\.\d+|\.to_d|Decimal)",
     ["*.py", "*.js", "*.ts", "*.java", "*.php", "*.go", "*.rb"],
     "money in a float — rounding drift", "CWE-681", "logic"),
    ("idempotency", r"(payment|charge|order|refund|transfer|payout).{0,60}(create|submit|post|process)|Idempotency-Key|idempotency",
     ["*.py", "*.js", "*.ts", "*.java", "*.php", "*.go", "*.rb"],
     "payment/order action — is there an idempotency key", "CWE-841", "logic"),
    ("negative-quantity", r"(quantity|qty|count|amount).{0,30}(<\s*0|>\s*0|max\(|abs\()",
     ["*.py", "*.js", "*.ts", "*.java", "*.php", "*.go", "*.rb"],
     "quantity/amount bound check — negative or zero allowed", "CWE-1284", "logic"),
    ("discount-stack", r"(coupon|discount|promo|voucher).{0,60}(apply|stack|total|percent|%|\*)",
     ["*.py", "*.js", "*.ts", "*.java", "*.php", "*.go", "*.rb"],
     "coupon/discount math — stacking, reuse, or > total", "CWE-840", "logic"),
    ("rate-limit-business", r"(rate.?limit|throttle|quota|limit).{0,40}(reset|invite|redeem|transfer|redeem|withdraw|signup)",
     ["*.py", "*.js", "*.ts", "*.java", "*.php", "*.go", "*.rb"],
     "business action with a rate/quota limit — is it enforced server-side", "CWE-799", "logic"),
    ("workflow-transition", r"(status|state)\s*(=|==).{0,40}(pending|active|approved|paid|shipped|verified|complete)",
     ["*.py", "*.js", "*.ts", "*.java", "*.php", "*.go", "*.rb"],
     "workflow transition — is the previous state checked atomically", "CWE-841", "logic"),
    ("refund-flow", r"(refund|chargeback|reversal|credit)\s*\(", ["*.py", "*.js", "*.ts", "*.java", "*.php", "*.go", "*.rb"],
     "refund/chargeback path — can it run twice or after delivery", "CWE-840", "logic"),
    ("expiry-compare", r"(expires|expiry|expired|trial_end|valid_until).{0,40}(<=|>=|<|>|datetime|time\(|Date\.now)",
     ["*.py", "*.js", "*.ts", "*.java", "*.php", "*.go", "*.rb"],
     "expiry comparison — timezone, clock skew, check-before-use", "CWE-843", "logic"),
    ("mass-assign", r"(Object\.assign\(|\.update\(|setattr\(|fill\(|\*\*req|body\))",
     ["*.py", "*.js", "*.ts", "*.java", "*.php", "*.go", "*.rb"],
     "request body bound to a model — mass assignment (role/price)", "CWE-915", "logic"),
]

# AI / LLM / agent surface — see section 24 of references/review-06-weakness-taxonomy.md
AI_RULES = [
    ("llm-prompt-build", r"(system_prompt|SYSTEM_PROMPT|system\s*=|prompt\s*\+=|f\"[^\"]*\{.*\})",
     ["*.py", "*.js", "*.ts", "*.go", "*.md", "*.yaml", "*.yml"],
     "prompt assembled from strings or interpolation — injection surface", "CWE-1426", "ai"),
    ("llm-output-exec", r"(eval|exec|subprocess|os\.system|innerHTML|dangerouslySetInnerHTML).{0,60}(llm|model|completion|response|reply|output)",
     ["*.py", "*.js", "*.ts", "*.go", "*.php"],
     "model output reaches an exec sink — insecure output handling", "CWE-94", "ai"),
    ("llm-trust-decision", r"(is_admin|allow|permit|authoriz|verify).{0,60}(llm|model|completion|reply|judge)",
     ["*.py", "*.js", "*.ts", "*.go"],
     "authorization delegated to the model", "CWE-807", "ai"),
    ("llm-remote-code", r"trust_remote_code\s*=\s*True|torch\.load\(|pickle\.load|joblib\.load|AutoModel\.from_pretrained",
     ["*.py"],
     "model artifact loaded without weights_only / trust_remote_code", "CWE-502", "ai"),
    ("llm-tool-loop", r"(tool_calls|function_call|tools\s*=|max_steps|while\s+.*(tool|step|turn))",
     ["*.py", "*.js", "*.ts", "*.go"],
     "agent tool loop — check the step cap and the budget", "CWE-400", "ai"),
    ("llm-rag", r"(vector|embedding|retriever|chroma|faiss|pinecone|qdrant).{0,60}(query|search|add|upsert)",
     ["*.py", "*.js", "*.ts", "*.go"],
     "RAG retrieve/store — untrusted document enters the context", "CWE-1427", "ai"),
    ("llm-guardrail", r"(guardrail|moderation|filter|policy).{0,40}(if|return|skip|bypass|enabled)",
     ["*.py", "*.js", "*.ts", "*.go"],
     "guardrail check — can a path skip it", "CWE-863", "ai"),
    ("llm-api-key", r"(openai|anthropic|azure|huggingface|hf)_?(api_?key|token)\s*[:=]\s*[\"']",
     ["*.py", "*.js", "*.ts", "*.go", "*.env", "*.yml", "*.yaml", "*.json", "*.md"],
     "model API key hardcoded", "CWE-798", "ai"),
    ("llm-log-prompt", r"(log|print|logger).{0,40}(prompt|messages|completion|response)",
     ["*.py", "*.js", "*.ts", "*.go"],
     "prompt or completion written to logs — PII/secret leak", "CWE-532", "ai"),
    ("llm-memory", r"(memory|history|context).{0,40}(append|save|store|persist)",
     ["*.py", "*.js", "*.ts", "*.go"],
     "conversation memory persisted — poisoning or cross-tenant bleed", "CWE-200", "ai"),
]

# Correctness bugs — no CWE required; a wrong answer is a bug even without a class.
BUG_RULES = [
    ("assign-in-condition", r"if\s*\(\s*[A-Za-z_][A-Za-z0-9_.]*\s*=\s*[^=]",
     ["*.c", "*.h", "*.cc", "*.cpp", "*.java", "*.js"],
     "assignment inside a condition — = where == was meant", None, "logic"),
    ("switch-missing-break", r"case\s+[^:]+:[^{]*\n(?!.*break)", ["*.c", "*.h", "*.cc", "*.cpp"],
     "switch case without a break — fallthrough", None, "logic"),
    ("todo-residue", r"\b(TODO|FIXME|XXX|HACK)\b", ["*.c", "*.h", "*.py", "*.go", "*.js", "*.java", "*.ts"],
     "TODO/FIXME residue on a path — check whether the guard was never written", None, "logic"),
    ("exit-code-zero", r"exit\s*\(\s*0\s*\)|return\s+0\s*;", ["*.c", "*.h", "*.py", "*.go"],
     "success return on an error/usage path — check the branch", None, "logic"),
    ("off-by-one-loop", r"<\s*[a-zA-Z_][a-zA-Z0-9_]*\s*-\s*1\b", ["*.c", "*.h", "*.cc", "*.cpp", "*.py", "*.go"],
     "loop bound with n-1 — is the last element meant to be skipped", None, "logic"),
    ("wrong-format", r"%[0-9.]*[a-z]sn|%s\s*\\n|%d.*%s", ["*.c", "*.h"],
     "format string typo — check the specifier against the argument", None, "logic"),
]

# Fuzz-harness hints: where a libFuzzer / afl target already exists, reuse it.
FUZZ_RULES = [
    ("fuzz-harness", r"LLVMFuzzerTestOneInput|__AFL_FUZZ_TESTCASE|fuzz_target!|def fuzz\(",
     ["*.c", "*.cc", "*.cpp", "*.rs", "*.py", "*.go"],
     "existing fuzz harness — feed it the lead's input", "CWE-0", "fuzz"),
    ("fuzz-corpus", r"(corpus|seed|crash|oss-fuzz|tests/fuzz|fuzz/)", ["*.c", "*.cc", "*.cpp", "*.py", "*.rs", "*.go", "*.md"],
     "fuzz corpus or oss-fuzz entry — reuse its seeds", None, "fuzz"),
]

NO_CWE = None


def _rule_tuple(r):
    return (r[0], r[1], r[2], r[3], r[4] if len(r) > 4 else NO_CWE, r[5] if len(r) > 5 else "general")


# git reads the target's own configuration, which can name programs to run: switch every one of them off
GIT = ["git"] + [x for c in ("core.fsmonitor=false", "core.hooksPath=/dev/null", "core.pager=cat", "log.showSignature=false", "gpg.program=false", "diff.external=", "protocol.allow=never", "safe.bareRepository=explicit") for x in ("-c", c)]


def run(cmd, cwd=None):
    try:
        p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=600)
        return p.returncode, p.stdout
    except Exception:
        return 1, ""


def rg(repo, pattern, globs, maxn):
    """Return list of (file, line, text) for a pattern over the given globs."""
    args = ["rg", "-n", "--no-heading", "-S", pattern]
    for g in globs:
        args += ["-g", g]
    args.append(repo)
    rc, out = run(args)
    hits = []
    for ln in out.splitlines():
        parts = ln.split(":", 2)
        if len(parts) == 3:
            f, n, txt = parts
            rel = os.path.relpath(f, repo)
            if not INCLUDE_NOISE and NOISE_RE.search(rel):
                continue
            hits.append({"file": rel, "line": int(n) if n.isdigit() else 0,
                         "text": txt.strip()[:200]})
            if len(hits) >= maxn:
                break
    return hits


def cwe_from_taxonomy(tax_path):
    """CWE ids named in references/review-06-weakness-taxonomy.md."""
    try:
        text = open(tax_path, encoding="utf-8").read()
    except OSError:
        return set()
    return set(re.findall(r"CWE-\d+", text))


def main():
    if len(sys.argv) < 2 or sys.argv[1] in ("-h", "--help"):
        print(__doc__)
        return 2
    repo = os.path.abspath(sys.argv[1])
    out = os.path.join(repo, "vuln-finder-out")
    use_semgrep = False
    dracarys = False
    forensic = False
    learn = False
    maxn = 15
    i = 2
    while i < len(sys.argv):
        if sys.argv[i] == "--out" and i + 1 < len(sys.argv):
            out = os.path.abspath(sys.argv[i + 1]); i += 2
        elif sys.argv[i] == "--semgrep":
            use_semgrep = True; i += 1
        elif sys.argv[i] == "--dracarys":
            dracarys = True; i += 1
        elif sys.argv[i] == "--forensic":
            forensic = True; i += 1
        elif sys.argv[i] == "--learn":
            learn = True; i += 1
        elif sys.argv[i] == "--max" and i + 1 < len(sys.argv):
            maxn = int(sys.argv[i + 1]); i += 2
        elif sys.argv[i] == "--all":
            global INCLUDE_NOISE
            INCLUDE_NOISE = True; i += 1
        else:
            i += 1
    if dracarys:
        maxn = 10 ** 6
    os.makedirs(out, exist_ok=True)
    rc, sha = run([*GIT, "-C", repo, "rev-parse", "HEAD"])
    sha = sha.strip()

    report = {"repo": repo, "sha": sha, "surface": {}, "leads": [], "semgrep": None,
              "dracarys": dracarys, "cwe": {}, "forensic": None}

    # 1. surface map
    e = rg(repo, r"int main\s*\(|LLVMFuzzerTestOneInput|func main\s*\(|static void main|^main\s*\(",
           ["*.c", "*.h", "*.cc", "*.cpp", "*.go", "*.java", "*.py"], 10 ** 9)
    s = rg(repo, r"getenv|argv\[|fopen\(|recv|fread|sscanf|strtol|atoi|os\.Getenv|System\.getenv",
           ["*.c", "*.h", "*.cc", "*.cpp", "*.go", "*.java", "*.py"], 10 ** 9)
    report["surface"] = {"entrypoints": len(e), "input_sites": len(s)}

    # 2. rule families — proven always; broad always capped, or uncapped under dracarys
    tables = [("proven", RULES), ("broad", DRACARYS_RULES), ("cwe", CWE_RULES), ("mcp", MCP_RULES), ("fuzz", FUZZ_RULES), ("bugs", BUG_RULES), ("business", BUSINESS_RULES), ("ai", AI_RULES)]
    for table_name, table in tables:
        for r in table:
            pid, pat, globs, desc, cwe, expert = _rule_tuple(r)
            if table_name in ("broad", "cwe", "mcp", "fuzz", "bugs", "business", "ai") and not dracarys:
                hits = rg(repo, pat, globs, min(maxn, 5))
            else:
                hits = rg(repo, pat, globs, maxn)
            report["leads"].append({"id": pid, "desc": desc, "cwe": cwe, "expert": expert,
                                    "table": table_name, "count": len(hits), "hits": hits})

    # 3. CWE coverage — which taxonomy CWEs a rule covers, which do not
    tax = cwe_from_taxonomy(os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                         "..", "..", "references", "review-06-weakness-taxonomy.md"))
    covered = {L["cwe"] for L in report["leads"] if L["cwe"]}
    report["cwe"] = {
        "taxonomy": len(tax),
        "covered": len(covered & tax),
        "no_rule": sorted(tax - covered),
        "rules_without_cwe": sorted({L["id"] for L in report["leads"] if not L["cwe"]}),
    }

    # 4. optional semgrep
    if use_semgrep and shutil.which("semgrep"):
        sm = {}
        for cfg in ("p/c", "p/security-audit"):
            jf = os.path.join(out, "semgrep-" + cfg.replace("/", "_") + ".json")
            run(["semgrep", "--config=" + cfg, "--json", "-o", jf, "--metrics=off", repo])
            try:
                d = json.load(open(jf))
                sm[cfg] = {"results": len(d.get("results", []))}
            except Exception:
                sm[cfg] = {"results": None}
        report["semgrep"] = sm

    # 5. forensic pass — git history and residue
    if forensic:
        rc, log = run([*GIT, "-C", repo, "log", "--oneline", "-n", "60"])
        rc2, fixes = run([*GIT, "-C", repo, "log", "--oneline", "--grep=fix\\|overflow\\|underflow\\|bounds\\|uaf\\|oob\\|leak",
                          "-i", "-n", "40"])
        report["forensic"] = {
            "recent_commits": log.splitlines()[:60],
            "fix_shaped_commits": fixes.splitlines()[:40],
            "residue": rg(repo, r"(TODO|FIXME|XXX|HACK|DEBUG)", ["*.c", "*.h", "*.py", "*.go", "*.js", "*.java", "*.ts", "*.md"], 200),
        }

    # 6. learning mode — what to do when nothing was found
    if learn:
        total_hits = sum(L["count"] for L in report["leads"])
        uncovered = report["cwe"]["no_rule"]
        report["learn"] = {
            "total_hits": total_hits,
            "nothing_found": total_hits == 0,
            "uncovered_cwes": uncovered,
            "zero_families": sorted(L["id"] for L in report["leads"] if L["count"] == 0),
            "next": [
                "check newly reported advisories for this package:",
                "  curl -s https://api.osv.dev/v1/query -d '{\"package\":{\"name\":\"<pkg>\",\"ecosystem\":\"<eco>\"}}'",
                "  git log --oneline --since=\"30 days\" --grep='fix\\|overflow\\|bounds\\|uaf' -i",
                "if an advisory exists: add its shape to references/review-05-target-finder.md and re-run",
                "if no advisory exists: pick an uncovered CWE below, write its rg family, re-run",
                "record the gap in learning.md and re-read it before the next target",
            ],
        }

    # write outputs
    with open(os.path.join(out, "leads.json"), "w") as f:
        json.dump(report, f, indent=1)
    md = [f"# vuln-finder leads — {repo}", f"sha: {sha}", "",
          f"entrypoints: {report['surface']['entrypoints']}  input_sites: {report['surface']['input_sites']}"]
    if dracarys:
        md += ["", "## DRACARYS", "",
               f"every family fired, no hit cap — {sum(L['count'] for L in report['leads'])} leads total",
               "a lead is not a finding: read the file, write a verdict, sanitizer trace before any claim"]
    md += ["", "| pattern | hits | CWE | expert | description |", "|---|---|---|---|---|"]
    for L in report["leads"]:
        md.append(f"| {L['id']} | {L['count']} | {L['cwe'] or '—'} | {L['expert']} | {L['desc']} |")
    md += ["", "## CWE coverage", "",
           f"taxonomy CWEs: {report['cwe']['taxonomy']}  ·  covered by a rule: {report['cwe']['covered']}  ·  no rule: {len(report['cwe']['no_rule'])}",
           "", "no rule yet: " + (", ".join(report["cwe"]["no_rule"][:40]) or "none"),
           "", "rules with no CWE (kept anyway): " + (", ".join(report["cwe"]["rules_without_cwe"]) or "none")]
    md.append("")
    for L in report["leads"]:
        if not L["hits"]:
            continue
        md.append(f"## {L['id']} — {L['desc']}  [{L['cwe'] or 'no CWE'}] · {L['expert']}")
        for h in L["hits"]:
            md.append(f"- `{h['file']}:{h['line']}` — {h['text']}")
        md.append("")
    if forensic and report["forensic"]:
        F = report["forensic"]
        md += ["## forensic", "", "### fix-shaped commits", ""]
        md += [f"- {c}" for c in F["fix_shaped_commits"][:20]] or ["- none"]
        md += ["", "### residue", ""]
        md += [f"- `{h['file']}:{h['line']}` — {h['text']}" for h in F["residue"][:60]]
        md.append("")
    with open(os.path.join(out, "leads.md"), "w") as f:
        f.write("\n".join(md) + "\n")
    if learn and report.get("learn"):
        L = report["learn"]
        lm = ["# vuln-finder learning log", "", f"repo: {repo}  sha: {sha}", ""]
        if L["nothing_found"]:
            lm += ["## nothing found", "", "zero leads. This is a coverage fact, not a clean bill of health.", ""]
        lm += ["## next steps", ""] + [f"- {n}" for n in L["next"]]
        lm += ["", f"## uncovered CWEs ({len(L['uncovered_cwes'])})", ""]
        lm += [", ".join(L["uncovered_cwes"][:60]) or "none"]
        lm += ["", f"## families that returned zero ({len(L['zero_families'])})", ""]
        lm += [", ".join(L["zero_families"])]
        with open(os.path.join(out, "learning.md"), "w") as f:
            f.write("\n".join(lm) + "\n")

    print(f"vuln-finder: {repo} @ {sha[:12]}{'  [DRACARYS]' if dracarys else ''}")
    print(f"  surface: {report['surface']['entrypoints']} entrypoints, "
          f"{report['surface']['input_sites']} input sites")
    for L in report["leads"]:
        if L["count"]:
            print(f"  {L['id']:22s} {L['count']:4d} hits — {L['desc']}")
    print(f"  cwe: {report['cwe']['covered']}/{report['cwe']['taxonomy']} taxonomy CWEs covered by a rule")
    print(f"  wrote {out}/leads.md and leads.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
