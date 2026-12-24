#!/usr/bin/env python3
"""coverage.py [--write FILE] [--find TEXT] [--top25]

Map every weakness in references/taxonomy.md to the method that covers it:
  automatic  a rule, the value tracker, deviation mining or a named script looks for it
  guided     a reviewer reads for it with the named lens, helped by families and the reading queue
  partial    source shows part of it; the rest needs a device or an authorised assessment
  outside    source review cannot show it (hardware, people, buildings)
Run with --write assets/coverage.csv after learning rules. --top25 checks the 2026 CWE Top 25."""
from __future__ import annotations

import argparse
import collections
import csv
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
import engine as E  # noqa: E402
import flow_c  # noqa: E402
import flow_t  # noqa: E402

DEV = {"dev-unchecked-return", "dev-unpaired-call", "dev-missing-guard", "dev-route-without-guard", "dev-sibling-check-missing"}
SCRIPTS = {"harden.py", "forensics", "cwe-sync.py", "fuzz.py"}
KW = [(r"xss|innerhtml|document\.write|rendered as html", "xss-sink template-autoescape-off php-xss-echo"), (r"idor|function-level|ownership check|multi-tenant|forced brows|vertical and horizontal", "missing-authorization dev-route-without-guard"),
      (r"mass assign", "mass-assignment"), (r"\bjwt\b", "jwt-alg-none"), (r"rate limit|brute|credential stuff|lockout", "missing-rate-limit"), (r"zip slip|archive extr", "archive-extract"), (r"decompression", "decompress-unbounded"),
      (r"redos|regex inj", "redos regex-from-input"), (r"ssrf|url parameter to fetch", "ssrf-fetch"), (r"csrf|cross-site request", "csrf-disabled"), (r"cors", "cors-wildcard-credentials"), (r"postmessage", "postmessage-origin postmessage-any-target"),
      (r"prompt injection|tool poison|hidden text", "prompt-concat-untrusted tool-description-injection hidden-unicode"), (r"context poison|memory poison|rag poison", "memory-poisoning"), (r"excessive agency|agent filesystem|blanket consent", "agent-overpowered"),
      (r"token passthrough", "mcp-token-passthrough"), (r"unpinned|dependency confusion|typosquat|slopsquat", "dep-unpinned ci-action-unpinned docker-unpinned mcp-unpinned-source"), (r"lockfile|binary hardening|security headers? missing", "harden.py"),
      (r"git history", "forensics"), (r"secrets? in (?:env|the mcp|image)|hardcoded (?:cred|sec|key)|embedded key", "hardcoded-secret secret-in-image mcp-secret-in-config"), (r"pull_request_target", "ci-untrusted-checkout"), (r"ci runner|ci/cd|pipeline or runner", "ci-script-injection ci-untrusted-checkout ci-security-ignored"),
      (r"public object|public managed|publicly", "cloud-public"), (r"over-permissive iam|passrole|wildcard action", "iam-wildcard"), (r"imds", "cloud-weak-default"), (r"container escape|docker socket|hostpath", "k8s-privileged"), (r"rbac", "k8s-rbac-wide"),
      (r"cloudtrail|logging/monitoring", "cloud-weak-default"), (r"terraform", "cloud-public iam-wildcard"), (r"negative quant|price manip", "amount-sign-unchecked client-price-trusted"), (r"rounding|currency", "money-float bigdecimal-from-double"),
      (r"coupon|discount stack|referral|points farm", "coupon-reuse"), (r"in balance|double-spend|concurrent edits|lost update", "balance-race"), (r"step skipping|state machine trans", "state-set-unguarded"), (r"refund|chargeback", "refund-unbounded"), (r"idempot", "payment-no-idempotency"),
      (r"client-supplied|enforced only client|check on client only", "client-price-trusted client-side-role"), (r"webview", "webview-bridge"), (r"exported activ|debuggable build|backup enabled", "android-manifest"), (r"cleartext", "cleartext-url ios-ats-off android-manifest"),
      (r"localstorage|insecure local storage", "token-in-localstorage"), (r"debug (?:mode|endpoint)", "debug-enabled go-pprof-exposed"), (r"open ports|admin interface", "bind-all-interfaces datastore-no-auth"), (r"default (?:accounts|cred)", "default-credential"),
      (r"\bcsp\b|clickjack|security headers", "security-headers-off"), (r"fail-open|auth service timeout", "fail-open"), (r"missing timeouts", "no-timeout"), (r"timing side channel", "secret-equality timing-compare"), (r"nonce|\biv\b", "ecb-or-static-iv"), (r"padding oracle|cbc without", "cbc-unauthenticated"),
      (r"kdf|key derivation", "fast-password-hash"), (r"copy-paste", "wrong-sibling-variable copypaste-operand"), (r"format typo", "format-newline-typo"), (r"truncation", "narrow-truncate flow-truncate go-narrow-convert rust-as-narrow"), (r"error path that continues|swallow", "empty-catch dev-unchecked-return result-ignored"),
      (r"exit code 0", "usage-exits-zero"), (r"pickle|model supply", "model-load-untrusted deserialize-untrusted"), (r"token consumption|huge result", "tokens-unbounded agent-loop-unbounded"), (r"verbose error|error text", "error-detail-leak"), (r"smuggling", "http-framing-both"),
      (r"host header", "host-header-link"), (r"x-forwarded", "trust-forwarded-for"), (r"enumeration", "user-enumeration"), (r"check-then-act", "toctou-file balance-race"), (r"improper locking", "lock-leak dev-unpaired-call"), (r"signal handler", "signal-unsafe signal-shared-state"),
      (r"recursion", "recursion-unbounded"), (r"infinite loop", "infinite-loop-input"), (r"sensitive data in (?:urls|logs)", "sensitive-in-log payment-data-exposed prompt-logged"), (r"homoglyph|unicode norm", "hidden-unicode homoglyph-identifier"), (r"dead branch", "null-check-dead"), (r"wrong operator", "assign-in-condition copypaste-operand"),
      (r"missing bounds check|dangling|off-by-one", "flow-index flow-overflow flow-use-after-free off-by-one-bound"), (r"sign error|signedness", "flow-index copy-len-unchecked"), (r"unmaintained|abandoned|new cwe", "cwe-sync.py dep-unpinned"), (r"crash|hang on", "fuzz.py")]
FIXED = {1: ("outside", "hardware laboratory or vendor advisory"), 22: ("outside", "people and process controls; part 1 detection validation"), 23: ("outside", "site inspection")}
PART = {2: "read updater and boot code; the boot chain itself needs a device test", 15: "read protocol parsers and configuration; the network needs an authorised assessment (part 1)", 21: "read firmware source; ports and radio need a device test"}
LENS = {3: "kernel and OS lens", 4: "memory lens with fuzzing under sanitizers", 5: "parser lens with differential fuzzing", 6: "browser lens", 7: "identity lens", 8: "authorisation lens", 9: "cryptography lens", 10: "data lens", 11: "business lens with a state table", 12: "concurrency lens with ThreadSanitizer",
        13: "resource lens with time and memory limits in fuzzing", 14: "filesystem lens", 16: "network lens", 17: "cloud lens", 18: "supply chain lens", 19: "configuration lens", 20: "mobile lens", 24: "AI lens", 25: "detection lens with the part 1 coverage matrix", 26: "architecture lens with a trust boundary map", 27: "MCP lens", 28: "bug hunter", 29: "deviation; prediction; reading queue"}


def build():
    rules = E.all_rules(); ids = set(rules) | set(flow_c.META) | set(flow_t.META) | DEV | SCRIPTS
    by = collections.defaultdict(list)
    for r in rules.values(): by[r["cwe"]].append(r["id"])
    for k, v in {**flow_c.META, **flow_t.META}.items(): by[v[0]].append(k)
    rows, sec, name = [], 0, ""
    for ln in open(os.path.join(HERE, "..", "references", "taxonomy.md"), encoding="utf-8"):
        m = re.match(r"## (\d+)\. (.*)", ln)
        if m: sec, name = int(m.group(1)), m.group(2).strip(); continue
        if ln.startswith("## "): sec = 0
        m = re.match(r"- (.*)", ln)
        if not m or not sec: continue
        item = re.sub(r"\*\*|`", "", m.group(1)).strip(); cwe = re.findall(r"CWE-\d+", item)
        if sec in FIXED: k, how = FIXED[sec]
        else:
            rs = [x for rx, v in KW if re.search(rx, item, re.I) for x in v.split()] + [x for c in cwe for x in by.get(c, [])]
            rs = list(dict.fromkeys(rs))[:5]; assert set(rs) <= ids, set(rs) - ids
            k, how = ("automatic", " ".join(rs)) if rs else ("partial", PART[sec]) if sec in PART else ("guided", LENS.get(sec, "reading queue"))
        rows.append([sec, name, item[:160], " ".join(cwe), k, how])
    return rows, by


TOP25 = "79 78 89 306 284 94 22 502 416 862 20 787 918 287 434 122 288 269 121 125 200 863 693 77 98".split()
NEAR = {"284": "missing-authorization iam-wildcard cloud-public", "20": "strto-unchecked amount-sign-unchecked dev-missing-guard", "287": "missing-rate-limit jwt-alg-none open-route-rule", "122": "flow-overflow", "288": "debug-backdoor dev-route-without-guard",
        "200": "error-detail-leak over-returned-record", "863": "client-side-role trust-forwarded-for fail-open", "77": "os-command command-shell"}


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--write"); p.add_argument("--find"); p.add_argument("--top25", action="store_true"); a = p.parse_args()
    rows, by = build()
    if a.write:
        with open(a.write, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f); w.writerow(["section", "layer", "weakness", "cwe", "coverage", "method"]); w.writerows(rows)
    if a.find:
        for r in rows:
            if a.find.lower() in " ".join(map(str, r)).lower(): print(f"{r[0]:>2} {r[4]:9s} {r[2][:80]}: {r[5]}")
    if a.top25:
        for t in TOP25: print(f"CWE-{t:4s} " + (" ".join(by.get("CWE-" + t, [])[:6]) or NEAR.get(t, "NO RULE") + "  (nearest)"))
    c = collections.Counter(r[4] for r in rows); print(f"{len(rows)} weakness classes: " + ", ".join(f"{k} {v}" for k, v in c.most_common()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
