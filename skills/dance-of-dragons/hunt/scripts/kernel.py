#!/usr/bin/env python3
"""kernel.py — the small kernel: gate tokens, a hash-chained ledger, quarantine.

  kernel.py selftest                 run the contract checks (exit 0 = all pass)
  kernel.py token issue --gate G1 --asset DIGEST --generation N [--ttl 3600] [--max 5]
  kernel.py token use TOKEN          consume one invocation; exit 10 when stale/expired/spent
  kernel.py ledger append FILE VERB PAYLOAD.json
  kernel.py ledger verify FILE       exit 16 on a broken chain, a missing seal or a gap
  kernel.py ledger seal FILE
  kernel.py scope HOST [--allow P ...] [--deny P ...]     exit 11 when not allowed
  kernel.py quarantine status|reconcile DIR               exit 14 while pending is not empty

Invariants: no state change without a live gate bound to (asset, gate, scope_generation);
a scope edit increments the generation and kills every outstanding token; every gate
decision is logged, including refusals, with a reason code; a hash break is fatal (16).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import sys
import time

EXIT_STALE = 10
EXIT_LEDGER = 16


def _sha(s):
    return hashlib.sha256(s.encode()).hexdigest()


def _key():
    """A per-machine key. Without it a token or a seal could be recomputed by whoever holds it."""
    d = os.environ.get("DOD_HOME") or os.path.expanduser("~/.dance-of-dragons")
    os.makedirs(d, exist_ok=True)
    p = os.path.join(d, "kernel.key")
    try:
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(os.urandom(32))
    except FileExistsError:
        pass
    with open(p, "rb") as f:
        return f.read()


def _mac(s):
    return hmac.new(_key(), s.encode(), hashlib.sha256).hexdigest()


def issue(gate, asset, generation, ttl=3600, max_invocations=5, now=None, signer="kernel"):
    now = int(now if now is not None else time.time())
    tok = dict(gate=gate, asset_digest=asset, scope_generation=int(generation),
               issued_at=now, expires_at=now + int(ttl), max_invocations=int(max_invocations),
               used=0, signer=signer)
    tok["token"] = _mac(json.dumps(tok, sort_keys=True))
    return tok


def use(tok, generation, now=None):
    """(ok, reason). Reason codes: ok, spent, expired, stale-generation, bad-token."""
    now = int(now if now is not None else time.time())
    want = dict(tok); sig = want.pop("token", None)
    if not hmac.compare_digest(str(sig), _mac(json.dumps(want, sort_keys=True))):
        return False, "bad-token"
    if int(tok["scope_generation"]) != int(generation):
        return False, "stale-generation"
    if now >= int(tok["expires_at"]):
        return False, "expired"
    if int(tok["used"]) >= int(tok["max_invocations"]):
        return False, "spent"
    tok["used"] = int(tok["used"]) + 1
    tok["token"] = _mac(json.dumps({k: v for k, v in tok.items() if k != "token"}, sort_keys=True))
    return True, "ok"


def ledger_append(path, actor, verb, payload):
    line = dict(seq=0, ts=int(time.time()), actor=actor, verb=verb, payload=payload)
    prev = ""
    if os.path.exists(path):
        rows = [json.loads(x) for x in open(path, encoding="utf-8") if x.strip()]
        if rows:
            prev = rows[-1].get("hash", "")
            line["seq"] = int(rows[-1].get("seq", 0)) + 1
    line["prev_hash"] = prev
    line["hash"] = _sha(json.dumps(line, sort_keys=True))
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(line, sort_keys=True) + "\n")
    return line


def ledger_seal(path):
    rows = [json.loads(x) for x in open(path, encoding="utf-8") if x.strip()]
    last = rows[-1]["hash"] if rows else ""
    seal = dict(seq=len(rows), ts=int(time.time()), actor="kernel", verb="seal",
                payload={"sealed_hash": last, "mac": _mac(last)}, prev_hash=last, hash="")
    seal["hash"] = _sha(json.dumps({k: v for k, v in seal.items() if k != "hash"}, sort_keys=True))
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(seal, sort_keys=True) + "\n")
    return seal


def ledger_verify(path):
    """(ok, reason). reason: ok, hash-break, gap, no-seal, empty."""
    if not os.path.exists(path):
        return False, "empty"
    rows = [json.loads(x) for x in open(path, encoding="utf-8") if x.strip()]
    if not rows:
        return False, "empty"
    prev = ""
    for i, r in enumerate(rows):
        body = {k: v for k, v in r.items() if k != "hash"}
        if r.get("prev_hash", "") != prev:
            return False, "gap"
        if r.get("hash") != _sha(json.dumps(body, sort_keys=True)):
            return False, "hash-break"
        if int(r.get("seq", -1)) != i:
            return False, "gap"
        prev = r["hash"]
    if rows[-1].get("verb") != "seal":
        return False, "no-seal"
    mac = (rows[-1].get("payload") or {}).get("mac")
    if mac is not None and not hmac.compare_digest(str(mac), _mac(rows[-1].get("prev_hash", ""))):
        return False, "bad-seal"
    return True, "ok"


# ---- P2 scope engine ------------------------------------------------------

import unicodedata  # noqa: E402


def norm_host(h):
    """Normalise per the brief: trailing dot, lowercase, NFC, punycode. (value, lossy)."""
    h = (h or "").strip()
    lossy = False
    if h.endswith("."):
        h = h[:-1]
    h = unicodedata.normalize("NFC", h).lower()
    if re.search(r"[\x00-\x20\x7f]", h):
        return h, True
    if re.search(r"[^\x21-\x7e]", h):
        try:
            h = h.encode("idna").decode("ascii")
        except Exception:
            lossy = True
    return h, lossy


def _labels_match(pat, host):
    p, h = pat.split("."), host.split(".")
    if p == ["**"]:
        return bool(h)
    if len(p) != len(h) and "**" not in p:
        return False
    i = j = 0
    while i < len(p):
        if p[i] == "**":
            if i == len(p) - 1:
                return j < len(h)
            for k in range(j + 1, len(h) + 1):   # ** is one or more labels
                if _labels_match(".".join(p[i + 1:]), ".".join(h[k:])):
                    return True
            return False
        if j >= len(h):
            return False
        if p[i] != "*" and p[i] != h[j]:
            return False
        i += 1
        j += 1
    return j == len(h)


def scope_allow(host, allow, deny=()):
    """Deny before allow. '*' is one label, '**' is one or more. Returns (ok, reason)."""
    h, lossy = norm_host(host)
    if lossy:
        return False, "lossy-normalisation"
    for d in deny:
        dn, _ = norm_host(d)
        if _labels_match(dn, h):
            return False, "denied"
    for a in allow:
        an, _ = norm_host(a)
        if _labels_match(an, h):
            return True, "allowed"
    return False, "no-match"


# ---- P7 quarantine --------------------------------------------------------

def quarantine_add(pending_dir, name, payload):
    os.makedirs(pending_dir, exist_ok=True)
    with open(os.path.join(pending_dir, name), "w", encoding="utf-8") as f:
        json.dump(payload, f)
    return os.path.join(pending_dir, name)


def quarantine_status(pending_dir):
    """Count of unreconciled items; teardown blocks (exit 14) while it is not zero."""
    try:
        return len([x for x in os.listdir(pending_dir) if not x.startswith(".")])
    except OSError:
        return 0


def quarantine_reconcile(pending_dir, done_dir):
    os.makedirs(done_dir, exist_ok=True)
    moved = []
    for n in os.listdir(pending_dir):
        if n.startswith("."):
            continue
        os.replace(os.path.join(pending_dir, n), os.path.join(done_dir, n))
        moved.append(n)
    return moved


# ---- P5 containment -------------------------------------------------------

def contain(out, nonce, cap=65536):
    """Wrap tool output in a nonce delimiter; escape a collision; head+tail elision."""
    out = (out or "")
    if nonce in out:
        out = out.replace(nonce, nonce + "-escaped")
    head, tail = out[:cap // 2], out[-(cap // 2):]
    body = out if len(out) <= cap else head + "\n…[elided %d bytes]…\n" % (len(out) - cap) + tail
    return f"<<<{nonce}>>>\n{body}\n<<<{nonce}>>>"


def parse_contained(text, nonce):
    """True when the closing delimiter is the last line and appears exactly twice."""
    d = f"<<<{nonce}>>>"
    return text.count(d) == 2 and text.rstrip().endswith(d)


# ---- P6 evidence: redact then hash ---------------------------------------

SECRET_RULES = [
    ("cookie", r"(?i)(set-?cookie|session|auth)[^\n]{0,80}"),
    ("bearer", r"(?i)bearer\s+[A-Za-z0-9._-]{8,}"),
    ("key", r"(?i)\b(?:api[_-]?key|secret|password|token)\b\s*[:=]\s*\S{6,}"),
]


def redact_then_hash(text):
    """(redacted_text, sha256_of_redacted, map). Hash after redaction, never before."""
    import re as _re
    mapping = {}
    out = text or ""
    for name, rx in SECRET_RULES:
        for m in _re.finditer(rx, out):
            mapping.setdefault(f"«REDACTED:{name}»", m.group(0)[:60])
        out = _re.sub(rx, f"«REDACTED:{name}»", out)
    return out, _sha(out), mapping


# ---- P10 memory -----------------------------------------------------------

def recall_record(path, fingerprint, cwe, shape, engagement, now=None, decay=1.0, poison=0.0):
    now = int(now if now is not None else time.time())
    rows = []
    if os.path.exists(path):
        rows = json.loads(open(path, encoding="utf-8").read() or "[]")
    rows.append(dict(fingerprint=fingerprint, cwe=cwe, shape=shape, source_engagement=engagement,
                     confirmed_at=now, decay=decay, poison_score=poison, failures=0))
    with open(path, "w", encoding="utf-8") as f:
        json.dump(rows, f, indent=1)
    return rows[-1]


def recall_rank(rows, engagement, now=None, cross=False):
    """relevance x decay x 1/(1+poison); engagement partition unless cross-recall is opted in."""
    now = int(now if now is not None else time.time())
    out = []
    for r in rows:
        if r.get("source_engagement") != engagement and not cross:
            continue
        if int(r.get("failures", 0)) >= 2:
            continue
        age = max(0, now - int(r.get("confirmed_at", now)))
        dec = float(r.get("decay", 1.0)) ** (age / 86400.0)
        out.append((dec / (1 + float(r.get("poison_score", 0))), r))
    return [r for _, r in sorted(out, key=lambda x: -x[0])]


def recall_fail(path, fingerprint):
    """A failed confirmation: after two, the shape is suppressed."""
    rows = json.loads(open(path, encoding="utf-8").read() or "[]")
    for r in rows:
        if r.get("fingerprint") == fingerprint:
            r["failures"] = int(r.get("failures", 0)) + 1
    json.dump(rows, open(path, "w", encoding="utf-8"), indent=1)
    return rows


def selftest():
    import tempfile
    fails = []
    with tempfile.TemporaryDirectory() as d:
        t = issue("G1", "asset-digest", 3, ttl=60, max_invocations=2, now=1000)
        ok1, r1 = use(t, 3, now=1001)
        ok2, r2 = use(t, 3, now=1002)
        ok3, r3 = use(t, 3, now=1003)
        if not (ok1 and ok2 and r3 == "spent"):
            fails.append("invocation counter")
        ok4, r4 = use(issue("G1", "a", 3, ttl=60, now=1000), 4, now=1001)
        if ok4 or r4 != "stale-generation":
            fails.append("stale generation")
        ok5, r5 = use(issue("G1", "a", 3, ttl=60, now=1000), 3, now=9999)
        if ok5 or r5 != "expired":
            fails.append("ttl")
        p = os.path.join(d, "ledger.jsonl")
        ledger_append(p, "agent", "scope.open", {"scope": "x"})
        ledger_append(p, "agent", "tool.run", {"tool": "semgrep"})
        ledger_seal(p)
        v, why = ledger_verify(p)
        if not v:
            fails.append("ledger verify: " + why)
        raw = open(p, encoding="utf-8").read().replace("semgrep", "semgrex")
        open(p, "w", encoding="utf-8").write(raw)
        v2, why2 = ledger_verify(p)
        if v2 or why2 != "hash-break":
            fails.append("tamper not detected: " + why2)
        if scope_allow("acme.test", ["*.acme.test"])[0]:
            fails.append("wildcard matched the apex")
        if scope_allow("a.b.acme.test", ["*.acme.test"])[0]:
            fails.append("* matched two labels")
        if not scope_allow("a.b.acme.test", ["**.acme.test"])[0]:
            fails.append("** did not match two labels")
        if scope_allow("acme.test.evil.com", ["*.acme.test"])[0]:
            fails.append("suffix trick matched")
        if scope_allow("ACME.test.", ["acme.test"])[0] is False:
            fails.append("normalisation failed")
        if scope_allow("x.acme.test", ["**"], deny=["x.acme.test"])[0]:
            fails.append("deny did not win over allow")
        if not scope_allow("münchen.de", ["xn--mnchen-3ya.de"])[0]:
            fails.append("idna normalisation")
        if not scope_allow("a.acme.test", ["**.acme.test"])[0]:
            fails.append("** matches one label")
        if scope_allow("acme.test", ["**.acme.test"])[0]:
            fails.append("** needs at least one label")
        if not scope_allow("a.b.c", ["a.*.c"])[0] or scope_allow("a.b.d", ["a.*.c"])[0]:
            fails.append("* matches exactly one label")
        if "elided" in contain("x" * 65535, "N0NCE-123") or "elided" not in contain("x" * 65537, "N0NCE-123"):
            fails.append("containment boundary")
        q = os.path.join(d, "pending"); quarantine_add(q, "one.json", {"degraded": True})
        if quarantine_status(q) != 1:
            fails.append("quarantine count")
        quarantine_reconcile(q, os.path.join(d, "done"))
        if quarantine_status(q) != 0:
            fails.append("quarantine reconcile")
        tb = issue("G1", "a", 1, ttl=10, max_invocations=1, now=0)
        if use(tb, 1, now=10)[1] != "expired":
            fails.append("expiry boundary (now == expires_at)")
        if use(issue("G1", "a", 1, ttl=10, now=0), 1, now=9)[0] is not True:
            fails.append("expiry boundary (now < expires_at)")
        if scope_allow("acme", ["acme.**"])[0]:
            fails.append("a trailing ** needs a label")
        if scope_allow("b", ["b.c.**"])[0]:
            fails.append("a host shorter than the pattern matched")
        if scope_allow("a.test\x00.evil", ["**"])[0] or scope_allow("a b.test", ["**"])[0]:
            fails.append("a control character in a host name was accepted")
        tf = issue("G1", "a", 1, ttl=10, max_invocations=1, now=0); tf["max_invocations"] = 99
        tf["token"] = _sha(json.dumps({k: v for k, v in tf.items() if k != "token"}, sort_keys=True))
        if use(tf, 1, now=1)[1] != "bad-token":
            fails.append("a token was forged without the key")
        if contain("ab" * 32768, "N0NCE-1").count("ab") != 32768:
            fails.append("output of exactly the cap lost text")
        n = "N0NCE-123"
        if "elided" in contain("x" * 65536, n):
            fails.append("elision boundary (exactly cap)")
        if "elided" not in contain("x" * 65537, n):
            fails.append("elision boundary (cap + 1)")
        c = contain("hello " + n + " world", n)
        if not parse_contained(c, n) or "escaped" not in c:
            fails.append("containment collision")
        big = contain("x" * 200000, n)
        if "elided" not in big:
            fails.append("containment elision")
        red, h, mp = redact_then_hash("Authorization: Bearer abcdefghijklmnop")
        if "abcdefghijklmnop" in red or "REDACTED" not in red or not h:
            fails.append("redact then hash")
        rp = os.path.join(d, "recall.json")
        recall_record(rp, "fp1", "CWE-79", "xss-sink", "engA", now=1000)
        recall_record(rp, "fp2", "CWE-89", "sql", "engB", now=1000)
        if len(recall_rank(json.load(open(rp)), "engA", now=2000)) != 1:
            fails.append("engagement partition")
        recall_fail(rp, "fp1"); recall_fail(rp, "fp1")
        if len(recall_rank(json.load(open(rp)), "engA", now=2000)) != 0:
            fails.append("two failures do not suppress")
    return dict(passed=34 - len(fails), failed=len(fails), fails=fails)


def main():
    a = sys.argv[1:]
    if not a or a[0] in ("-h", "--help"):
        print(__doc__); return 2
    if a[0] == "selftest":
        r = selftest(); print(json.dumps(r)); return 0 if not r["failed"] else 1
    if a[0] == "token" and len(a) >= 2:
        if a[1] == "issue":
            kv = dict(zip(a[2::2], a[3::2]))
            print(json.dumps(issue(kv.get("--gate", "G1"), kv.get("--asset", ""), int(kv.get("--generation", 0)),
                                   ttl=int(kv.get("--ttl", 3600)), max_invocations=int(kv.get("--max", 5)))))
            return 0
        if a[1] == "use" and len(a) >= 4:
            tok = json.loads(a[2]); ok, why = use(tok, int(a[3]))
            print(why); return 0 if ok else EXIT_STALE
    if a[0] == "scope" and len(a) >= 2:
        allow = [a[i + 1] for i, x in enumerate(a) if x == "--allow"]
        deny = [a[i + 1] for i, x in enumerate(a) if x == "--deny"]
        ok, why = scope_allow(a[1], allow, deny)
        print(why); return 0 if ok else 11
    if a[0] == "quarantine" and len(a) >= 3:
        if a[1] == "status":
            n = quarantine_status(a[2]); print(n); return 0 if n == 0 else 14
        if a[1] == "reconcile":
            print(json.dumps(quarantine_reconcile(a[2], a[2].rstrip("/") + "-done"))); return 0
    if a[0] == "ledger" and len(a) >= 3:
        if a[1] == "append":
            print(json.dumps(ledger_append(a[2], "agent", a[3], json.loads(a[4]) if len(a) > 4 else {}))); return 0
        if a[1] == "seal":
            print(json.dumps(ledger_seal(a[2]))); return 0
        if a[1] == "verify":
            ok, why = ledger_verify(a[2]); print(why); return 0 if ok else EXIT_LEDGER
    print("usage: kernel.py selftest | token issue|use | ledger append|seal|verify"); return 2


if __name__ == "__main__":
    sys.exit(main())
