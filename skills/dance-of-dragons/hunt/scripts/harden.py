#!/usr/bin/env python3
"""harden.py REPO [--binary FILE ...] [--json]

Audit what stops an attack when a bug does slip through: compiler and linker flags, binary
protections, overflow checks, lockfiles, CI security steps, disclosure policy, container user.
C and C++ flags follow the OpenSSF Compiler Options Hardening Guide (2025-09-04 edition).
Exit codes: 0 all present, 1 gaps found."""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import engine as E  # noqa: E402

FLAGS = [("-D_FORTIFY_SOURCE=3", r"_FORTIFY_SOURCE=[23]", "checked libc copies"), ("-fstack-protector-strong", r"-fstack-protector-(?:strong|all)", "stack canary"),
         ("-fstack-clash-protection", r"-fstack-clash-protection", "stack guard page"), ("-fPIE -pie", r"-pie\b|-fPIE|POSITION_INDEPENDENT_CODE|b_pie", "address randomisation"),
         ("-Wl,-z,relro -Wl,-z,now", r"-z,\s*now|-z,relro", "read-only relocations"), ("-Wl,-z,noexecstack", r"noexecstack", "non-executable stack"),
         ("-fcf-protection=full or -mbranch-protection=standard", r"-fcf-protection|-mbranch-protection", "control-flow protection"), ("-D_GLIBCXX_ASSERTIONS", r"_GLIBCXX_ASSERTIONS|_LIBCPP_HARDENING_MODE", "checked C++ containers"),
         ("-ftrivial-auto-var-init=zero", r"-ftrivial-auto-var-init", "zeroed locals"), ("-Wformat=2 -Werror=format-security", r"-Wformat=2|-Wformat-security|-Werror=format-security", "format string errors"),
         ("-fno-strict-overflow", r"-fno-strict-overflow|-fwrapv", "overflow tests survive the optimiser"), ("-fstrict-flex-arrays=3", r"-fstrict-flex-arrays", "bounds on trailing arrays")]


def text(repo, fs, rx):
    out = []
    for x in fs:
        if re.search(rx, x):
            try: out.append(open(os.path.join(repo, x), encoding="utf-8", errors="replace").read(400_000))
            except OSError: pass
    return "\n".join(out)


def binary(p):
    re_ = shutil.which("readelf") or shutil.which("llvm-readelf")
    if not re_: return [("?", p, "readelf is not installed")]
    o = lambda *a: subprocess.run([re_, *a, p], capture_output=True, text=True, errors="replace").stdout  # noqa: E731
    h, lw, d, s = o("-hW"), o("-lW"), o("-dW"), o("-sW")
    if "ELF" not in h: return [("?", p, "not an ELF file")]
    t = [("position independent", "DYN" in h), ("non-executable stack", bool(re.search(r"GNU_STACK.*RW\s", lw))), ("RELRO", "GNU_RELRO" in lw), ("immediate binding", bool(re.search(r"BIND_NOW|FLAGS.*NOW", d))),
         ("stack canary", "__stack_chk_fail" in s), ("fortified libc calls", bool(re.search(r"__\w+_chk\b", s.replace("__stack_chk_fail", "")))), ("no RPATH or RUNPATH", not re.search(r"R(?:UN)?PATH", d)), ("no writable and executable segment", not re.search(r"LOAD.*RWE", lw))]
    return [("ok" if v else "GAP", p, k) for k, v in t]


def audit(repo, bins=()):
    fs = E.files(repo); has = lambda rx: any(re.search(rx, x) for x in fs)  # noqa: E731
    R = []
    add = lambda area, ok, what, fix: R.append(dict(area=area, ok=bool(ok), check=what, fix=fix))  # noqa: E731
    ci = text(repo, fs, r"^\.github/workflows/|\.gitlab-ci|Jenkinsfile|azure-pipelines|\.circleci")
    if has(r"\.(?:c|cc|cpp|cxx)$"):
        b = text(repo, fs, r"(?:^|/)(?:Makefile[\w.]*|CMakeLists\.txt|configure\.ac|meson\.build|.*\.(?:cmake|mk|m4|am))$") + ci
        for f, rx, w in FLAGS: add("compiler", re.search(rx, b), w, "add " + f)
        add("testing", re.search(r"-fsanitize=[\w,]*address|AddressSanitizer|asan", b, re.I), "a sanitizer build", "add a CI job with -fsanitize=address,undefined")
        add("testing", has(r"(?i)fuzz") or "fuzz" in b, "fuzzing", "add a budgeted fuzz job")
    if has(r"(?:^|/)Cargo\.toml$"):
        c = text(repo, fs, r"(?:^|/)Cargo\.toml$")
        add("rust", re.search(r"overflow-checks\s*=\s*true", c), "integer overflow checks in release builds", "[profile.release] overflow-checks = true")
        add("rust", re.search(r"unsafe_code\s*=\s*\"(?:forbid|deny)\"", c) or "forbid(unsafe_code)" in text(repo, fs, r"(?:lib|main)\.rs$"), "unsafe code denied by default", '[lints.rust] unsafe_code = "deny"')
        add("rust", re.search(r"cargo[- ](?:audit|deny|vet)", ci), "dependency audit in CI", "run cargo deny check")
    for man, lock in ((r"(?:^|/)package\.json$", r"package-lock\.json$|yarn\.lock$|pnpm-lock\.yaml$"), (r"(?:^|/)Cargo\.toml$", r"Cargo\.lock$"), (r"(?:^|/)go\.mod$", r"go\.sum$"), (r"(?:^|/)pyproject\.toml$", r"(?:uv|poetry|pdm)\.lock$|requirements.*\.txt$"), (r"(?:^|/)build\.gradle", r"gradle\.lockfile$|verification-metadata\.xml$")):
        if has(man): add("supply chain", has(lock), "a lockfile for " + man.strip(r"(?:^|/)$").replace("\\", ""), "commit the lockfile")
    if has(r"(?:^|/)pom\.xml$|build\.gradle"): add("java", re.search(r"dependency-check|spotbugs|find-sec-bugs|errorprone", text(repo, fs, r"pom\.xml$|build\.gradle") + ci, re.I), "a security analyser in the Java build", "add SpotBugs with FindSecBugs")
    if ci:
        add("ci", re.search(r"(?i)codeql|semgrep|snyk|sonar|gosec|bandit|coverity", ci), "static analysis", "add a static analysis job that fails the build")
        add("ci", re.search(r"(?i)gitleaks|trufflehog|secret", ci), "secret scanning", "add gitleaks")
        add("ci", re.search(r"^permissions:", ci, re.M) or ".github" not in " ".join(fs), "least-privilege workflow token", "add a top-level permissions block")
    add("ci", has(r"dependabot\.ya?ml$|renovate\.json"), "automatic dependency updates", "enable Dependabot or Renovate")
    add("process", has(r"(?i)(?:^|/)SECURITY\.(?:md|txt|rst)$"), "a private route for reporting flaws", "add SECURITY.md")
    add("process", has(r"(?:^|/)CODEOWNERS$"), "required reviewers for sensitive paths", "add CODEOWNERS")
    if has(r"(?i)dockerfile"): add("container", re.search(r"^USER\s+(?!root|0)", text(repo, fs, r"(?i)dockerfile"), re.M), "a non-root container user", "add USER to the Dockerfile")
    for b in bins:
        for st, p, k in binary(b): add("binary", st == "ok", f"{os.path.basename(p)}: {k}", "rebuild with the flags above")
    return R


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("repo"); p.add_argument("--binary", nargs="*", default=[]); p.add_argument("--json", action="store_true")
    a = p.parse_args(); R = audit(a.repo, a.binary)
    if a.json: print(json.dumps(R, indent=1))
    else:
        for r in R: print(f"{'ok ' if r['ok'] else 'GAP'} {r['area']:13s} {r['check']}" + ("" if r["ok"] else f": {r['fix']}"))
        print(f"{sum(not r['ok'] for r in R)} gaps of {len(R)} checks")
    return 1 if any(not r["ok"] for r in R) else 0


if __name__ == "__main__":
    sys.exit(main())
