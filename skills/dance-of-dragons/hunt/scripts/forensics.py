"""Repository forensics: past security fixes and their variants, secrets in history,
unexplained binaries, reverted fixes, risky build changes. Read-only git commands."""
from __future__ import annotations

import collections
import math
import os
import re

from engine import files, git

SEC = r"CVE-[0-9]|overflow|out[- ]of[- ]bounds|use[- ]after[- ]free|double free|memory leak|\bOOB\b|\bUAF\b|null (pointer )?deref|race condition|injection|\bXSS\b|\bSSRF\b|\bCSRF\b|traversal|sanitiz|security|vulnerab|harden|bounds check|integer (overflow|wrap|truncat)|uninitiali[sz]ed|privilege|authenticat|authori[sz]|bypass|denial of service|crash|segfault|ASAN|fuzz"
SECRET = r"AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{36}|xox[baprs]-[A-Za-z0-9-]{10,}|-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----|AIza[0-9A-Za-z_-]{35}|sk_live_[0-9A-Za-z]{16,}"


def entropy(b):
    n = len(b) or 1
    return -sum(c / n * math.log2(c / n) for c in collections.Counter(b).values())


def collect(repo, limit=4000):
    out = dict(depth=0, fixes=[], hot={}, variants=[], secrets=[], binaries=[], reverted=[], build=[])
    n = git(repo, "rev-list", "--count", "HEAD").strip()
    out["depth"] = int(n) if n.isdigit() else 0
    hot = collections.Counter()
    log = git(repo, "log", f"-{limit}", "-E", "-i", f"--grep={SEC}", "--no-merges", "--format=%x01%h%x02%as%x02%s", "--name-only")
    for c in log.split("\x01")[1:]:
        head, _, names = c.partition("\n")
        h, d, subj = (head.split("\x02") + ["", ""])[:3]
        fs = [x for x in names.split("\n") if x.strip()]
        if len(fs) > 40:
            continue
        out["fixes"].append(dict(commit=h, date=d, subject=subj[:140], files=fs[:12]))
        hot.update(fs)
    out["hot"] = dict(hot)
    # the check a fix added is the check to look for everywhere else
    for x in out["fixes"][:60]:
        p = git(repo, "show", x["commit"], "--format=", "-U0", "--", *x["files"][:6], timeout=60)
        fn, cur = "", ""
        for ln in p.splitlines():
            if ln.startswith("+++ b/"): cur = ln[6:]
            elif ln.startswith("@@"): fn = ln.split("@@")[-1].strip()[:90]
            elif re.match(r"\+\s*(?:\}\s*else\s+)?if\s*\(?.*(?:<|>|==|!=|NULL|nil|None|valid|check|auth|len|size)", ln):
                out["variants"].append(dict(commit=x["commit"], file=cur, near=fn, added=ln[1:].strip()[:120])); break
    for ln in git(repo, "log", f"-{limit}", "--no-merges", "-E", "-i", "--grep=^revert", "--format=%h %as %s").splitlines():
        if re.search(SEC, ln, re.I):
            out["reverted"].append(ln[:160])
    cur = ""
    for ln in git(repo, "log", f"-{limit}", "-E", f"-G{SECRET}", "--format=%x01%h %as", "-p", "-U0", timeout=240).splitlines():
        if ln.startswith("\x01"): cur = ln[1:]
        elif ln.startswith("+++ b/"): f = ln[6:]
        elif ln.startswith("+") and re.search(SECRET, ln):
            v = re.search(SECRET, ln).group(0)
            if not re.search(r"(?i)example|EXAMPLE|test|dummy|fake", ln + f):
                out["secrets"].append(dict(commit=cur, file=f, value=v[:6] + "..." + f"({len(v)} chars)"))
    for rel in files(repo):
        p = os.path.join(repo, rel)
        if os.path.islink(p) or not os.path.isfile(p) or re.search(r"(?i)\.(?:png|jpe?g|gif|ico|webp|woff2?|ttf|otf|eot|mp[34]|pdf|zip|gz|xz|bz2|jar|svg|bmp|tiff?|psd|wav|ogg|mov|webm)$", rel):
            continue
        with open(p, "rb") as f:
            b = f.read(65536)
        magic = b[:4] in (b"\x7fELF", b"MZ\x90\x00", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe")
        if magic or (b"\0" in b and entropy(b) > 7.2):
            out["binaries"].append(dict(file=rel, size=os.path.getsize(p), kind="executable" if magic else "high-entropy blob", added=git(repo, "log", "--diff-filter=A", "--format=%h %as %an", "-1", "--", rel).strip()))
    for ln in git(repo, "log", "-60", "--no-merges", "--format=%x01%h %as %an: %s", "--name-only").split("\x01")[1:]:
        h, _, ns = ln.partition("\n")
        b = [x for x in ns.split("\n") if re.search(r"(?i)(?:^|/)(?:configure\.ac|.*\.m4|Makefile.*|CMakeLists\.txt|.*\.gradle|setup\.py|package\.json|build\.rs|Dockerfile|\.github/workflows/.*|Jenkinsfile|\.gitlab-ci\.yml)$", x)]
        if b:
            out["build"].append(dict(commit=h[:120], files=b[:5]))
    return out
