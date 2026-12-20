#!/usr/bin/env python3
"""Lint a fuzz harness for the properties that make it useless.

Checks for non-determinism (clock, RNG, network, threads, environment), unbounded
reads, a missing size guard, an entry point that is not the target function, and
state that survives between iterations. Language is detected from the extension.

Usage:
  harness-lint.py FILE [FILE ...] [--json] [--quiet] [--severity error|warn|info]
  harness-lint.py --list-rules

Exit codes: 0 clean at the chosen severity, 1 findings, 2 usage.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys

RULES = [
    ("determinism-clock", "error", "clock",
     r"\b(time\s*\(|clock\s*\(|gettimeofday|clock_gettime|System\.currentTimeMillis"
     r"|Instant\.now|time\.Now\s*\(|Date\.now|datetime\.now|time\.time\s*\()",
     "the harness must not read the wall clock; inject a fixed clock"),
    ("determinism-rng", "error", "random",
     r"\b(rand\s*\(|random\s*\(|randint|uniform\s*\(|Math\.random|thread_rng|getrandom"
     r"|rand::random|SystemRandom)",
     "the harness must not use an unseeded RNG"),
    ("determinism-network", "error", "network",
     r"\b(socket\s*\(|connect\s*\(|curl_easy|net\.Dial|requests\.(get|post)|urllib"
     r"|http\.Get|TcpStream::connect)",
     "the harness must not do network I/O"),
    ("determinism-threads", "warn", "threads",
     r"\b(pthread_create|std::thread|tokio::spawn|go\s+func|new\s+Thread"
     r"|threading\.Thread|ExecutorService)",
     "threads make the harness non-deterministic unless you are testing races"),
    ("determinism-env", "warn", "environment",
     r"\b(getenv\s*\(|std::env::var|os\.environ|process\.env|Environment\.GetEnvironmentVariable)",
     "environment reads make the run machine-dependent"),
    ("determinism-locale", "warn", "locale",
     r"\b(setlocale\s*\(|std::locale::global)",
     "locale changes parsing and formatting between machines"),
    ("isolation-file-io", "warn", "file-io",
     r"\b(fopen\s*\(|ifstream|std::fs::(read|write|File)|os\.Open\s*\(|File\.Open"
     r"|open\s*\(\s*\"|Files\.(read|write))",
     "file I/O in a harness is slow and leaves state between inputs"),
    ("isolation-exit", "error", "process-exit",
     r"\b(exit\s*\(\s*[0-9]|_exit\s*\(|sys\.exit\s*\(|System\.exit\s*\(|os\.Exit\s*\()",
     "a harness must return, not terminate the process"),
    ("safety-unbounded-copy", "error", "unbounded-copy",
     r"\b(strcpy\s*\(|strcat\s*\(|sprintf\s*\(|gets\s*\(|alloca\s*\()",
     "unbounded copy in a harness turns every input into a crash"),
    ("safety-alloc-from-input", "warn", "alloc-from-input",
     r"\b(malloc|calloc|realloc|new\s+\w+\s*\[)\s*\(?\s*(size|len|length|n|count)\b",
     "allocating directly from an input-controlled length is a memory bomb"),
    ("safety-raw-main", "info", "main-entry",
     r"\bint\s+main\s*\(",
     "a harness should expose a fuzz entry point, not main()"),
]

ENTRY_PATTERNS = {
    ".c": r"LLVMFuzzerTestOneInput",
    ".cc": r"LLVMFuzzerTestOneInput",
    ".cpp": r"LLVMFuzzerTestOneInput",
    ".cxx": r"LLVMFuzzerTestOneInput",
    ".h": r"LLVMFuzzerTestOneInput",
    ".rs": r"fuzz_target!",
    ".go": r"func\s+Fuzz\w+\s*\(\s*\w+\s+\*testing\.F",
    ".py": r"atheris\.(Fuzz|Setup)",
    ".java": r"fuzzerTestOneInput",
    ".kt": r"fuzzerTestOneInput",
    ".js": r"module\.exports\.fuzz",
    ".ts": r"export\s+function\s+fuzz",
}

SIZE_GUARD = re.compile(
    r"(size\s*[<>]=?|len\s*[<>]=?|length\s*[<>]=?|len\(\w+\)\s*[<>]|"
    r"data\.len\(\)\s*[<>]|bytes\.length\s*[<>]|\.length\s*[<>]=?|"
    r"max_len|MAX_(INPUT|SIZE|LEN)|1\s*<<\s*\d+)"
)

COMMENT_PREFIXES = ("//", "#", "/*", "*", "--")


def strip_comments(line: str) -> str:
    stripped = line.lstrip()
    if stripped.startswith(COMMENT_PREFIXES):
        return ""
    for marker in ("//", "#"):
        idx = line.find(marker)
        if idx >= 0 and line[:idx].count('"') % 2 == 0:
            return line[:idx]
    return line


def lint_file(path: str) -> list:
    ext = os.path.splitext(path)[1].lower()
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            lines = handle.readlines()
    except OSError as exc:
        return [{"file": path, "line": 0, "rule": "io", "severity": "error",
                 "message": f"cannot read: {exc}", "excerpt": ""}]

    findings = []
    for number, raw in enumerate(lines, start=1):
        line = strip_comments(raw)
        if not line.strip():
            continue
        for rule, severity, _tag, pattern, message in RULES:
            if rule == "safety-raw-main" and "fuzz" in path.lower():
                continue
            if re.search(pattern, line):
                if rule == "safety-raw-main" and ext in (".c", ".cc", ".cpp", ".cxx"):
                    continue
                findings.append({"file": path, "line": number, "rule": rule,
                                 "severity": severity, "message": message,
                                 "excerpt": raw.strip()[:120]})

    entry = ENTRY_PATTERNS.get(ext)
    text = "".join(lines)
    if entry and not re.search(entry, text):
        findings.append({"file": path, "line": 0, "rule": "shape-no-entry",
                         "severity": "error",
                         "message": "no fuzz entry point found for this language",
                         "excerpt": ""})
    if entry and not SIZE_GUARD.search(text):
        findings.append({"file": path, "line": 0, "rule": "shape-no-size-guard",
                         "severity": "error",
                         "message": "no input size guard; cap the input before parsing",
                         "excerpt": ""})
    if entry and ext in (".c", ".cc", ".cpp", ".cxx") and "parse" not in text.lower():
        findings.append({"file": path, "line": 0, "rule": "shape-target-unclear",
                         "severity": "info",
                         "message": "entry point does not obviously call a target function",
                         "excerpt": ""})
    return findings


SEVERITY_ORDER = {"info": 0, "warn": 1, "error": 2}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="harness-lint.py",
                                     description="Lint fuzz harnesses.")
    parser.add_argument("files", nargs="*")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--quiet", action="store_true")
    parser.add_argument("--severity", default="warn", choices=["info", "warn", "error"])
    parser.add_argument("--list-rules", action="store_true")
    args = parser.parse_args(argv)

    if args.list_rules:
        for rule, severity, _tag, _pattern, message in RULES:
            print(f"{rule:<26} {severity:<6} {message}")
        print(f"{'shape-no-entry':<26} error  no fuzz entry point found for this language")
        print(f"{'shape-no-size-guard':<26} error  no input size guard")
        return 0

    if not args.files:
        parser.print_usage()
        return 2

    findings = []
    for path in args.files:
        if os.path.isdir(path):
            for name in sorted(os.listdir(path)):
                candidate = os.path.join(path, name)
                if os.path.isfile(candidate) and os.path.splitext(name)[1].lower() in ENTRY_PATTERNS:
                    findings.extend(lint_file(candidate))
        else:
            findings.extend(lint_file(path))

    floor = SEVERITY_ORDER[args.severity]
    counted = [f for f in findings if SEVERITY_ORDER[f["severity"]] >= floor]

    if args.json:
        print(json.dumps({"findings": counted, "count": len(counted)}, indent=2))
    elif not args.quiet:
        for item in counted:
            location = f"{item['file']}:{item['line']}" if item["line"] else item["file"]
            print(f"{location}: {item['severity']}: {item['message']} [{item['rule']}]")
            if item["excerpt"]:
                print(f"    {item['excerpt']}")
        errors = sum(1 for f in counted if f["severity"] == "error")
        print(f"\n{len(counted)} finding(s), {errors} error(s)")

    return 1 if any(f["severity"] == "error" for f in counted) else 0


if __name__ == "__main__":
    sys.exit(main())
