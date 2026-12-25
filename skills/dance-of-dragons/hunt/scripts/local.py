"""Local-only execution guard shared by prove and fuzz."""
from __future__ import annotations

import functools
import re
import shutil
import subprocess
import sys

NET_TOOLS = {"curl", "wget", "nc", "ncat", "netcat", "socat", "ssh", "scp", "rsync", "telnet", "ftp", "nmap", "masscan", "hydra", "sqlmap", "ping", "dig", "nslookup",
             "msfconsole", "nikto", "ffuf", "gobuster", "nuclei", "openssl"}
SAN = [("AddressSanitizer: ([\\w-]+)", "asan"), ("MemorySanitizer: ([\\w-]+)", "msan"), ("ThreadSanitizer: ([\\w -]+?)(?: \\(|$)", "tsan"),
       ("LeakSanitizer: ([\\w -]+)", "lsan"), ("runtime error: ([^\\n]{5,80})", "ubsan"), ("^panic: ([^\\n]{3,80})", "go-panic"),
       ("thread '[^']*'[^\\n]* panicked at ([^\\n]{3,80})", "rust-panic"), ("^(?:Exception in thread [^\\n]*?|Caused by: )([\\w.$]+(?:Exception|Error))", "java"),
       ("Assertion [`']([^\\n]{3,80})", "assert"), ("\\*\\*\\* ((?:stack smashing|buffer overflow) detected)", "libc"), ("(free\\(\\): [\\w ]+|double free or corruption|malloc\\(\\): [\\w ]+)", "libc")]


def refuse_remote(cmd):
    """Exit 3 when the command names a remote address or a network client."""
    for _i, a in enumerate(cmd):
        base = a.rsplit("/", 1)[-1]
        u = re.search(r"\b[a-z][a-z0-9+.-]*://(?:[^/@\s]*@)?\[?([^/:\]\s]+)", a)
        ip = re.search(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])", a)
        host = u and not a.startswith("file:") and u.group(1) not in ("localhost", "127.0.0.1", "::1") or ip and not ip.group(1).startswith("127.") and ip.group(1) != "0.0.0.0"
        if base in NET_TOOLS or host:
            print(f"refused: `{a}` is a network client or a remote address. Proof runs on a local build only.", file=sys.stderr)
            raise SystemExit(3)


@functools.lru_cache(None)
def _ns():
    u = shutil.which("unshare")
    return bool(u) and subprocess.run([u, "-rn", "true"], capture_output=True).returncode == 0


def isolated(argv):
    """Prefix argv so that it runs with no network. Refuse when that is impossible."""
    if _ns():
        return ["unshare", "-rn", "--"] + list(argv)
    print("refused: this host cannot remove networking (unshare -rn failed). Run inside a container started with --network none and set DOD_NO_NET=1.", file=sys.stderr) if not _declared() else None
    if _declared():
        return list(argv)
    raise SystemExit(3)


def _declared():
    import os
    if os.environ.get("DOD_NO_NET") != "1":
        return False
    try:                                   # trust the claim only when no route exists
        return len(open("/proc/net/route").read().strip().splitlines()) <= 1
    except OSError:
        return False


def classify(rc, err):
    """(kind, top project frame) for a failing run, or (None, '')."""
    if rc == "timeout":
        return "hang", ""
    for rx, tag in SAN:
        m = re.search(rx, err, re.M)
        if m:
            return f"{tag}:{re.sub(r'0x[0-9a-f]+|[0-9]+', 'N', m.group(1)).strip()}", frame(err)
    if isinstance(rc, int) and (rc < 0 or rc in (132, 134, 135, 136, 139)):
        return f"signal:{-rc if rc < 0 else rc - 128}", frame(err)
    return None, ""


def frame(err):
    for m in re.finditer(r"#\d+ 0x[0-9a-f]+ in (\S+) ([^\s:]+):(\d+)|^\s+at ([\w.$]+)\((\w+\.java):(\d+)\)|([\w./-]+\.(?:go|rs|c|cc|cpp|h|py)):(\d+)", err, re.M):
        g = m.groups()
        t = f"{g[0]} {g[1].rsplit('/', 1)[-1]}:{g[2]}" if g[0] else f"{g[3]} {g[4]}:{g[5]}" if g[3] else f"{g[6].rsplit('/', 1)[-1]}:{g[7]}"
        if not re.search(r"asan|sanitizer|libfuzzer|/usr/|libc|interceptor", m.group(0), re.I):
            return t
    return ""
