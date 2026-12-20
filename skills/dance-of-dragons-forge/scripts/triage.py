#!/usr/bin/env python3
"""Group and rank crashes so you read one stack per bug.

A crash file is any text file containing a sanitizer report, a gdb backtrace, a
Java exception trace or a Python traceback. Each is normalised (addresses,
offsets, absolute paths and system frames removed), hashed over its top project
frames, and grouped. Groups are ranked by frequency and by how deep the project
frames go.

Usage:
  triage.py CRASH_DIR [CRASH_DIR ...] [--json] [--record DIR] [--top 5]
  triage.py --record DIR        # write a crash record per group into DIR

Exit codes: 0 ok, 2 usage, 3 no crashes found.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import time

ADDR = re.compile(r"0x[0-9a-fA-F]+")
OFFSET = re.compile(r"\+0x[0-9a-fA-F]+")
PATH = re.compile(r"(?:[A-Za-z]:)?(?:[/\\][\w.\-+]+)+[/\\]([\w.\-+]+)")
FRAME_C = re.compile(r"#\d+\s+(?:0x[0-9a-fA-F]+\s+in\s+)?([\w:~<>]+)\s+(?:at\s+)?(\S+):(\d+)")
FRAME_C_SHORT = re.compile(r"#\d+\s+([\w:~<>]+)\s+(\S+):(\d+)")
FRAME_JAVA = re.compile(r"at\s+([\w.$]+)\(([\w.]+):(\d+)\)")
FRAME_PY = re.compile(r'File "([^"]+)", line (\d+), in (\S+)')
FRAME_GO = re.compile(r"^\s*([\w./\-]+)\.([\w.]+)\(.*\)\s*$")

SYSTEM_HINTS = ("libc", "libstdc++", "asan", "ubsan", "msan", "sanitizer",
                "libclang_rt", "/usr/include", "libfuzzer", "java.base",
                "threading.py", "runtime/panic.go")


def normalise_frame(symbol: str, location: str, line: str) -> str:
    base = os.path.basename(location.replace("\\", "/"))
    base = PATH.sub(lambda m: m.group(1), base)
    symbol = ADDR.sub("ADDR", symbol)
    symbol = OFFSET.sub("", symbol)
    return f"{symbol} {base}:{line}"


def parse_frames(text: str):
    frames = []
    for line in text.splitlines():
        match = FRAME_C.search(line) or FRAME_C_SHORT.search(line)
        if match:
            frames.append(normalise_frame(match.group(1), match.group(2), match.group(3)))
            continue
        match = FRAME_JAVA.search(line)
        if match:
            frames.append(normalise_frame(match.group(1), match.group(2), match.group(3)))
            continue
        match = FRAME_PY.search(line)
        if match:
            frames.append(normalise_frame(match.group(3), match.group(1), match.group(2)))
            continue
    return frames


def project_frames(frames):
    kept = []
    for frame in frames:
        low = frame.lower()
        if any(hint in low for hint in SYSTEM_HINTS):
            continue
        kept.append(frame)
    return kept or frames


def classify(text: str) -> str:
    low = text.lower()
    for needle, label in (
        ("heap-buffer-overflow", "heap-overflow"),
        ("stack-buffer-overflow", "stack-overflow"),
        ("use-after-free", "use-after-free"),
        ("double-free", "double-free"),
        ("global-buffer-overflow", "global-overflow"),
        ("use-of-uninitialized-value", "uninitialised-read"),
        ("runtime error", "undefined-behaviour"),
        ("data race", "data-race"),
        ("timeout", "hang"),
        ("out-of-memory", "oom"),
        ("assertion", "assertion"),
        ("panic", "panic"),
        ("nullpointerexception", "null-deref"),
        ("null pointer", "null-deref"),
    ):
        if needle in low:
            return label
    return "unknown"


def load_crashes(paths):
    files = []
    for path in paths:
        if os.path.isfile(path):
            files.append(path)
        elif os.path.isdir(path):
            for base, _dirs, names in os.walk(path):
                for name in names:
                    candidate = os.path.join(base, name)
                    if os.path.getsize(candidate) < 4 * 1024 * 1024:
                        files.append(candidate)
    return sorted(files)


def analyse(files, top=5):
    groups = {}
    for path in files:
        try:
            text = open(path, encoding="utf-8", errors="replace").read()
        except OSError:
            continue
        frames = project_frames(parse_frames(text))
        if not frames:
            key = hashlib.sha256(b"unparsed").hexdigest()[:8]
            signature = ["<unparsed report>"]
        else:
            signature = frames[:top]
            key = hashlib.sha256("|".join(signature).encode()).hexdigest()[:8]
        entry = groups.setdefault(key, {"group": key, "count": 0, "files": [],
                                        "frames": signature, "class": classify(text),
                                        "depth": len(frames)})
        entry["count"] += 1
        entry["files"].append(path)
    return groups


def write_record(group: dict, out_dir: str, commit: str, flags: str) -> str:
    os.makedirs(out_dir, exist_ok=True)
    record = {
        "id": f"C-{group['group']}",
        "found": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "commit": commit,
        "flags": flags,
        "input": os.path.basename(group["files"][0]),
        "sanitizer": group["class"],
        "frames": group["frames"],
        "group": group["group"],
        "duplicates": group["count"] - 1,
        "status": "open",
    }
    path = os.path.join(out_dir, f"{record['id']}.json")
    json.dump(record, open(path, "w", encoding="utf-8"), indent=2, sort_keys=True)
    return path


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="triage.py", description="Group and rank crashes.")
    parser.add_argument("paths", nargs="*")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--record", default="", help="write one crash record per group here")
    parser.add_argument("--commit", default="unknown")
    parser.add_argument("--flags", default="")
    parser.add_argument("--top", type=int, default=5, help="frames used for the group hash")
    parser.add_argument("--strip-lines", action="store_true",
                        help="ignore line numbers when grouping (coarser)")
    args = parser.parse_args(argv)

    if not args.paths:
        parser.print_usage()
        return 2

    files = load_crashes(args.paths)
    if not files:
        print("triage.py: no crash files found", file=sys.stderr)
        return 3

    groups = analyse(files, args.top)
    ordered = sorted(groups.values(), key=lambda g: (-g["count"], -g["depth"]))

    if args.record:
        written = [write_record(g, args.record, args.commit, args.flags) for g in ordered]
        print(f"wrote {len(written)} crash record(s) to {args.record}", file=sys.stderr)

    if args.json:
        print(json.dumps({"files": len(files), "groups": len(ordered),
                          "crashes": ordered}, indent=2))
        return 0

    print(f"{len(files)} crash file(s), {len(ordered)} distinct group(s)\n")
    for group in ordered:
        print(f"{group['group']}  x{group['count']:<4} {group['class']:<18} "
              f"depth={group['depth']}")
        for frame in group["frames"]:
            print(f"          {frame}")
        print()
    return 0


if __name__ == "__main__":
    sys.exit(main())
