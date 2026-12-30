"""Local-only execution guard shared by prove and fuzz."""
from __future__ import annotations

import functools
import re
import shutil
import signal
import subprocess
import sys
import threading
import time

class RuleTimeout(Exception):
    pass


class limit:
    """Stop a piece of work after some seconds. The stop is recorded by the caller, never hidden. Limits nest: an inner
    one cannot outlive the outer one, and the outer one goes on counting afterwards."""
    def __init__(self, secs): self.secs, self.on = secs, hasattr(signal, "SIGALRM") and threading.current_thread() is threading.main_thread()

    def __enter__(self):
        if self.on:
            def stop(*_): raise RuleTimeout("time limit")
            self.old = signal.signal(signal.SIGALRM, stop); self.t = time.monotonic(); self.left = signal.setitimer(signal.ITIMER_REAL, 0)[0]
            signal.setitimer(signal.ITIMER_REAL, min(self.secs, self.left) if self.left else self.secs)
        return self

    def __exit__(self, *_):
        if self.on:
            signal.setitimer(signal.ITIMER_REAL, 0); signal.signal(signal.SIGALRM, self.old)
            if self.left: signal.setitimer(signal.ITIMER_REAL, max(0.01, self.left - (time.monotonic() - self.t)))


NET_TOOLS = {"curl", "wget", "nc", "ncat", "netcat", "socat", "ssh", "scp", "rsync", "telnet", "ftp", "nmap", "masscan", "hydra", "sqlmap", "ping", "dig", "nslookup",
             "msfconsole", "nikto", "ffuf", "gobuster", "nuclei", "openssl"}
SAN = [("AddressSanitizer: ([\\w-]+)", "asan"), ("MemorySanitizer: ([\\w-]+)", "msan"), ("ThreadSanitizer: ([\\w -]+?)(?: \\(|$)", "tsan"),
       ("LeakSanitizer: ([\\w -]+)", "lsan"), ("runtime error: ([^\\n]{5,80})", "ubsan"), ("^panic: ([^\\n]{3,80})", "go-panic"),
       ("thread '[^']*'[^\\n]* panicked at ([^\\n]{3,80})", "rust-panic"), ("^(?:Exception in thread [^\\n]*?|Caused by: )([\\w.$]+(?:Exception|Error))", "java"),
       ("Assertion [`']([^\\n]{3,80})", "assert"), ("\\*\\*\\* ((?:stack smashing|buffer overflow) detected)", "libc"), ("(free\\(\\): [\\w ]+|double free or corruption|malloc\\(\\): [\\w ]+)", "libc")]


def refuse_remote(cmd):
    """Exit 3 when the command names a remote address or a network client."""
    for i, a in enumerate(cmd):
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


@functools.lru_cache(None)
def _jail():
    """Can this host also seal the file system? Tried once, for real."""
    import os
    import tempfile
    if not _ns(): return False
    d = tempfile.mkdtemp(prefix="dod-"); r, w = os.pipe()
    try:
        subprocess.run(jailed(["true"], d, w, True), cwd=d, pass_fds=(w,), capture_output=True, timeout=30); os.close(w); w = None
        return os.read(r, 200) == b"E0"
    except (OSError, subprocess.TimeoutExpired): return False
    finally:
        os.close(r); os.close(w) if w is not None else None; shutil.rmtree(d, ignore_errors=True)


def jailed(argv, keep, fd, sure=False):
    """Prefix argv so that it runs with no network and can write only below keep. None when the host cannot."""
    import os
    if not sure and not _jail(): return None
    return ["unshare", "-rnm", "--ipc", "--pid", "--fork", "--kill-child", "--", sys.executable, "-I", os.path.join(os.path.dirname(os.path.abspath(__file__)), "jail.py"), str(fd), keep, "--", *argv]


def _declared():
    import os
    if os.environ.get("DOD_NO_NET") != "1":
        return False
    try:                                   # trust the claim only when no route exists
        return len(open("/proc/net/route").read().strip().splitlines()) <= 1
    except OSError:
        return False


GIT = ("core.fsmonitor=false", "core.hooksPath=/dev/null", "core.untrackedCache=false", "core.sshCommand=false", "core.askPass=false", "core.pager=cat", "core.editor=false", "core.attributesFile=/dev/null", "credential.helper=",
       "diff.external=", "diff.ignoreSubmodules=all", "diff.submodule=short", "log.showSignature=false", "gpg.program=false", "gpg.ssh.program=false", "gpg.x509.program=false", "protocol.allow=never", "safe.bareRepository=explicit", "submodule.recurse=false")


def git(repo, *a, timeout=300):
    """Ask git about a repository that nobody trusts. Its own configuration can name programs; none of them may run.
    A folder that is a bare repository inside another one is not taken for a repository at all."""
    import os
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1", GIT_OPTIONAL_LOCKS="0", GIT_TERMINAL_PROMPT="0", GIT_NO_LAZY_FETCH="1", GIT_ATTR_NOSYSTEM="1", LC_ALL="C.UTF-8")
    base = ["git", "-C", repo]
    for c in GIT + ("safe.directory=*",): base += ["-c", c]
    try:
        q = subprocess.run([*base, "config", "--name-only", "--get-regexp", r"^(filter|diff|merge)\..*\.(clean|smudge|process|command|textconv|driver|required)$"], capture_output=True, timeout=30, env=env)
        for k in sorted(set(q.stdout.decode("utf-8", "replace").split("\n")) - {""}):
            if "=" not in k: base += ["-c", k + ("=false" if k.endswith("required") else "=")]
            elif k.split(".")[0] in ("filter", "diff"): return ""                      # a name that cannot be overridden: read nothing rather than run it
        sub = a[0] if a else ""
        r = subprocess.run([*base, sub, *(("--no-ext-diff", "--no-textconv") if sub in ("diff", "log", "show") else ()), *a[1:]], capture_output=True, timeout=timeout, env=env, stdin=subprocess.DEVNULL)
        return r.stdout.decode("utf-8", "replace") if r.returncode == 0 else ""
    except (OSError, subprocess.TimeoutExpired):
        return ""


def classify(rc, err):
    """(kind, top project frame) for a failing run, or (None, '')."""
    if rc == "timeout":
        return "timeout", ""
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


ORACLES = ("auto", "memory", "oob", "uaf", "race", "exhaustion", "auth", "state", "crypto", "logic", "disclosure", "hang")
_CRASH_RC = (132, 134, 135, 136, 139)


def is_crash_rc(rc):
    """A crash exit code even when the trace carried no recognisable signature."""
    return isinstance(rc, int) and (rc < 0 or rc in _CRASH_RC)


def oracle_ok(kind, oracle, text, logic=None):
    """Does this proof kind satisfy the named oracle?

    A failing process is not an oracle.  'auto' accepts a sanitizer/signal kind
    or an explicit --logic substring match; a bare timeout is never 'auto' and
    must be named (--oracle hang, --oracle exhaustion).
    """
    if not kind:
        return False
    if kind == "timeout":
        return oracle in ("hang", "exhaustion")
    if kind.startswith("logic"):
        return oracle in ("logic", "auth", "state", "crypto", "disclosure") and bool(logic) and logic in text
    # a crash speaks only for the class it shows; it never proves an access, state or crypto defect
    says = {"memory": r"^(?:asan|msan|ubsan|libc|signal:(?:4|6|7|11))", "oob": r"(?i)overflow|out.of.bounds|SEGV|index|signal:(?:7|11)",
            "uaf": r"(?i)use.after|double.free|bad.free|free\(\)", "race": r"(?i)^tsan|data race|concurrent map", "exhaustion": r"(?i)stack.overflow|out.of.memory|allocation|OutOfMemory|StackOverflow|signal:9"}
    return oracle == "auto" or oracle in says and bool(re.search(says[oracle], kind))


def provenance(prefix):
    """Evidence provenance: the binary and its hash, argv, and the host facts."""
    import hashlib
    import os
    import platform
    import shutil
    import sys
    p = prefix[0] if prefix else ""
    p = (shutil.which(p) or p) if p else p
    h = None
    try:
        if p and os.path.isfile(p):
            h = hashlib.sha256(open(p, "rb").read()).hexdigest()
    except OSError:
        h = None
    return dict(exe=os.path.abspath(p) if p else "", exe_sha256=h, argv=list(prefix),
                platform=platform.platform(), python=sys.version.split()[0], cwd=os.getcwd())
