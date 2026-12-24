#!/usr/bin/env python3
"""Local fuzzing without extra tools. Every command here runs programs on this machine only,
with networking removed, and refuses remote addresses.

  fuzz.py targets  REPO [--top 20] [--emit DIR]        rank functions worth fuzzing, write libFuzzer harnesses
  fuzz.py mutate   --seeds DIR --out DIR [--secs 60] -- PROG ... @@     mutation fuzz a program (@@ = input file, else stdin)
  fuzz.py diff     --seeds DIR --out DIR [--secs 60] -- CMD_A --- CMD_B  report inputs where two implementations disagree
  fuzz.py failalloc --out DIR [--max 200] -- PROG ...   make the Nth allocation fail, for N = 1, 2, 3 ...
  fuzz.py proto    --seeds DIR ...                      same as mutate, but reorders, drops and repeats length-prefixed or line records

Exit codes: 0 nothing found, 1 findings written, 2 usage, 3 refused or unavailable.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import re
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from local import classify, isolated, refuse_remote  # noqa: E402

EDGE = [b"\x00", b"\xff", b"\x7f\xff", b"\x80\x00", b"\xff\xff\xff\xff", b"\x7f\xff\xff\xff", b"\x00\x00\x00\x00", b"-1", b"0", b"4294967296",
        b"2147483648", b"65536", b"18446744073709551616", b"%s%n", b"../../", b"'\"<>", b"\r\n", b"A" * 300, b"[" * 400, b"{\"a\":" * 100, b"\xc0\xaf",
        b"1e309", b"NaN", b"\xe2\x80\xae", b""]


def mutate(rng, d, pool, proto):
    d = bytearray(d)
    if proto and rng.random() < 0.5:
        sep = b"\n" if b"\n" in d else b"\x00"
        r = bytes(d).split(sep)
        k = rng.randrange(4)
        if k == 0: rng.shuffle(r)
        elif k == 1 and len(r) > 1: r.pop(rng.randrange(len(r)))
        elif k == 2: r.insert(rng.randrange(len(r) + 1), rng.choice(r))
        else: r = r[:rng.randrange(len(r) + 1)]
        d = bytearray(sep.join(r))
    for _ in range(1 << rng.randrange(5)):
        k, i = rng.randrange(8), rng.randrange(len(d) + 1)
        if k == 0 and d: d[i % len(d)] ^= 1 << rng.randrange(8)
        elif k == 1 and d: d[i % len(d)] = rng.randrange(256)
        elif k == 2: d[i:i] = rng.choice(EDGE)
        elif k == 3 and d: e = rng.choice(EDGE); d[i:i + len(e)] = e
        elif k == 4 and d: del d[i:i + rng.randrange(1, 1 + max(1, len(d) // 4))]
        elif k == 5 and d: d[i:i] = d[i:i + rng.randrange(1, 64)] * rng.randrange(1, 9)
        elif k == 6: o = rng.choice(pool); j = rng.randrange(len(o) + 1); d = d[:i] + bytearray(o[j:])
        elif k == 7:
            m = list(re.finditer(rb"\d+", bytes(d)))
            if m: q = rng.choice(m); d[q.start():q.end()] = rng.choice([b"0", b"-1", b"65536", b"2147483648", b"99999999999999999999"])
        if len(d) > 1 << 20: del d[1 << 20:]
    return bytes(d)


def execute(cmd, data, tmp, timeout):
    p = os.path.join(tmp, "input")
    with open(p, "wb") as f:
        f.write(data)
    argv = [p if a == "@@" else a for a in cmd]
    env = dict(os.environ, ASAN_OPTIONS="abort_on_error=0:detect_leaks=0:allocator_may_return_null=1", UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=1")
    try:
        r = subprocess.run(isolated(argv), input=None if "@@" in cmd else data, capture_output=True, timeout=timeout, env=env)
        return r.returncode, r.stdout, r.stderr
    except subprocess.TimeoutExpired:
        return "timeout", b"", b""


def bucket(rc, err):
    kind, frame = classify(rc, err.decode("utf-8", "replace"))
    return (kind, frame) if kind else None


def shrink(cmd, data, tmp, timeout, key, budget=250):
    n = max(1, len(data) // 2)
    while n and budget:
        i, hit = 0, False
        while i < len(data) and budget:
            t = data[:i] + data[i + n:]
            budget -= 1
            rc, _, err = execute(cmd, t, tmp, timeout)
            if bucket(rc, err) == key: data, hit = t, True
            else: i += n
        n = n // 2 if not hit or n > len(data) else n
    return data


def seeds(d):
    s = [open(os.path.join(d, f), "rb").read() for f in sorted(os.listdir(d)) if os.path.isfile(os.path.join(d, f))] if d else []
    return s or [b"", b"A", b"{}", b"0"]


def cmd_mutate(a, cmd):
    refuse_remote(cmd)
    pool, rng, found, n = seeds(a.seeds), random.Random(a.seed), {}, 0
    os.makedirs(a.out, exist_ok=True)
    end = time.time() + a.secs
    with tempfile.TemporaryDirectory() as tmp:
        for s in list(pool):
            rc, _, err = execute(cmd, s, tmp, a.timeout)
            if bucket(rc, err):
                print("note: a seed already fails; keep only passing seeds for a clean signal")
        known = set()
        while time.time() < end:
            d = mutate(rng, rng.choice(pool), pool, a.mode == "proto"); n += 1
            rc, out, err = execute(cmd, d, tmp, a.timeout)
            k = bucket(rc, err)
            sig = (rc, len(err.splitlines()), hashlib.md5(re.sub(rb"\d+|0x[0-9a-f]+", b"", (out[:400] + err[:400]))).hexdigest())
            if sig not in known and len(known) < 4000:       # new behaviour stands in for coverage
                known.add(sig); pool.append(d)
            if k and k not in found:
                d = shrink(cmd, d, tmp, a.timeout, k)
                h = hashlib.sha256(d).hexdigest()[:12]
                open(os.path.join(a.out, f"crash-{h}"), "wb").write(d)
                rc, _, err = execute(cmd, d, tmp, a.timeout)
                open(os.path.join(a.out, f"crash-{h}.txt"), "wb").write(err)
                found[k] = h
                print(f"FOUND {k[0]} at {k[1]}  input crash-{h} ({len(d)} bytes)")
    print(f"{n} runs, {len(known)} behaviours, {len(found)} distinct failures")
    return 1 if found else 0


def cmd_diff(a, cmd):
    if "---" not in cmd:
        print("usage: ... -- CMD_A --- CMD_B"); return 2
    i = cmd.index("---"); A, B = cmd[:i], cmd[i + 1:]
    refuse_remote(A + B)
    pool, rng, n, found = seeds(a.seeds), random.Random(a.seed), 0, 0
    os.makedirs(a.out, exist_ok=True); end = time.time() + a.secs
    with tempfile.TemporaryDirectory() as tmp:
        q = list(pool)
        while time.time() < end and found < 50:
            d = q.pop() if q else mutate(rng, rng.choice(pool), pool, False); n += 1
            x, y = execute(A, d, tmp, a.timeout), execute(B, d, tmp, a.timeout)
            if (x[0], x[1]) != (y[0], y[1]):
                h = hashlib.sha256(d).hexdigest()[:12]; found += 1
                open(os.path.join(a.out, f"diff-{h}"), "wb").write(d)
                json.dump({"a": [str(x[0]), x[1][:2000].decode("latin1")], "b": [str(y[0]), y[1][:2000].decode("latin1")]}, open(os.path.join(a.out, f"diff-{h}.json"), "w"), indent=1)
    print(f"{n} inputs, {found} disagreements")
    return 1 if found else 0


FAIL_C = r'''#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdlib.h>
#include <errno.h>
static long n, at = -2; static __thread int busy;
static int hit(void){ if (busy) return 0; if (at == -2) { char *e = getenv("FAIL_AT"); at = e ? atol(e) : -1; } return __sync_add_and_fetch(&n, 1) == at; }
void *malloc(size_t s){ static void *(*r)(size_t); if (!r) { busy = 1; r = dlsym(RTLD_NEXT, "malloc"); busy = 0; } if (hit()) { errno = ENOMEM; return 0; } return r(s); }
void *realloc(void *p, size_t s){ static void *(*r)(void*, size_t); if (!r) { busy = 1; r = dlsym(RTLD_NEXT, "realloc"); busy = 0; } if (hit()) { errno = ENOMEM; return 0; } return r(p, s); }
'''


def cmd_failalloc(a, cmd):
    refuse_remote(cmd)
    os.makedirs(a.out, exist_ok=True)
    c, so = os.path.join(a.out, "failalloc.c"), os.path.abspath(os.path.join(a.out, "failalloc.so"))
    open(c, "w").write(FAIL_C)
    if subprocess.run(["cc", "-shared", "-fPIC", "-O1", "-o", so, c, "-ldl"], capture_output=True).returncode:
        print("no working C compiler"); return 3
    found = {}
    for k in range(1, a.max + 1):
        env = dict(os.environ, LD_PRELOAD=so, FAIL_AT=str(k))
        try:
            r = subprocess.run(["env", "LD_PRELOAD=" + so, "FAIL_AT=" + str(k)] + cmd if not isolated(["x"])[:-1] else isolated(["env", "LD_PRELOAD=" + so, "FAIL_AT=" + str(k)] + cmd),
                               capture_output=True, timeout=a.timeout)
        except subprocess.TimeoutExpired:
            found.setdefault(("hang", ""), k); continue
        b = bucket(r.returncode, r.stderr)
        if b and b not in found:
            found[b] = k; print(f"FOUND {b[0]} when allocation {k} fails")
            open(os.path.join(a.out, f"alloc-{k}.txt"), "wb").write(r.stderr)
    print(f"{a.max} allocation points tried, {len(found)} distinct failures")
    return 1 if found else 0


def cmd_targets(a, _):
    from engine import load_sources
    rows = []
    for s in load_sources(a.repo, False)[0]:
        if s.lang not in ("c", "go", "rust", "python", "java"):
            continue
        for f in s.funcs:
            sig, b = f.sig, s.flow[f.start:f.end]
            shape = None
            m = re.search(r"\(\s*(?:const\s+)?(?:void|char|unsigned\s+char|u?int8_t|u_char)\s*(?:const\s*)?\*\s*\w+\s*,\s*(?:const\s+)?(?:size_t|int|unsigned(?:\s+int)?|uint32_t|ssize_t|long)\s+\w+\s*\)", sig)
            if m: shape = "buf-len"
            elif re.search(r"\(\s*(?:const\s+)?char\s*\*\s*\w+\s*\)", sig): shape = "cstr"
            elif re.search(r"\[\]byte|&\[u8\]|\bbytes\b|\bbyte\[\]", sig): shape = "bytes"
            score = 40 * bool(shape) + 25 * bool(re.search(r"(?i)parse|decode|read|unpack|load|import|deserial|dissect|scan|inflate|verify", f.name))
            score += min(20, len(re.findall(r"\b(?:if|while|for|case|switch)\b", b))) + min(15, 3 * len(re.findall(r"memcpy|\[\w+\]|strto|ntoh|malloc", b)))
            if score >= 45:
                rows.append((score, s, f, shape))
    rows.sort(key=lambda r: -r[0])
    for sc, s, f, sh in rows[:a.top]:
        print(f"{sc:3d} {s.rel}:{s.line(f.sig_start)} {f.name} {sh or 'needs-adapter'}{' static' if f.sig.startswith('static') else ''}")
        if a.emit and sh in ("buf-len", "cstr") and s.lang == "c":
            os.makedirs(a.emit, exist_ok=True)
            inc = f'#include "{os.path.abspath(s.path)}"' if f.sig.startswith("static") else re.sub(r"\s+", " ", re.sub(r"^\s*(?:extern\s+)?", "extern ", f.sig)) + ";"
            call = f"(void){f.name}((void *)data, size);" if sh == "buf-len" else f"char *s = malloc(size + 1); if (!s) return 0; memcpy(s, data, size); s[size] = 0; (void){f.name}(s); free(s);"
            open(os.path.join(a.emit, f"fuzz_{f.name}.c"), "w").write(
                f"/* generated for {s.rel}:{s.line(f.sig_start)}. Add project headers and any init the function needs.\n   clang -g -O1 -fsanitize=fuzzer,address,undefined fuzz_{f.name}.c <objects> */\n"
                f"#include <stddef.h>\n#include <stdint.h>\n#include <stdlib.h>\n#include <string.h>\n{inc}\nint LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {{\n  {call}\n  return 0;\n}}\n")
    print(f"{len(rows)} candidate targets")
    return 0


def main():
    argv = sys.argv[1:]
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__); return 2
    cmd = []
    if "--" in argv:
        i = argv.index("--"); argv, cmd = argv[:i], argv[i + 1:]
    p = argparse.ArgumentParser()
    p.add_argument("mode", choices=["targets", "mutate", "proto", "diff", "failalloc"]); p.add_argument("repo", nargs="?")
    p.add_argument("--seeds"); p.add_argument("--out", default="fuzz-out"); p.add_argument("--secs", type=int, default=60)
    p.add_argument("--timeout", type=float, default=5); p.add_argument("--seed", type=int, default=1)
    p.add_argument("--max", type=int, default=200); p.add_argument("--top", type=int, default=20); p.add_argument("--emit")
    a = p.parse_args(argv)
    if a.mode != "targets" and not cmd:
        print("give the program after --"); return 2
    return {"targets": cmd_targets, "mutate": cmd_mutate, "proto": cmd_mutate, "diff": cmd_diff, "failalloc": cmd_failalloc}[a.mode](a, cmd)


if __name__ == "__main__":
    sys.exit(main())
