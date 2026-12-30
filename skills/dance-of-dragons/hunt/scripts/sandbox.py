"""One way to run something: no network, a private copy of the files, limits on time, processors,
processes and output. Every caller gets the same record of what happened."""
from __future__ import annotations

import hashlib
import os
import re
import resource
import shutil
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from local import _jail, classify, git, isolated, jailed, refuse_remote  # noqa: E402, F401

LIMITS = dict(wall=60, cpu=60, processes=256, file_mb=64, open_files=512)


def _limits(cpu, nproc, fmb, nofile):
    def f():
        for k, v in ((resource.RLIMIT_CPU, cpu), (resource.RLIMIT_FSIZE, fmb << 20), (resource.RLIMIT_NOFILE, nofile), (resource.RLIMIT_CORE, 0)):
            try: resource.setrlimit(k, (v, v))
            except (ValueError, OSError): pass
        try: resource.setrlimit(resource.RLIMIT_NPROC, (max(nproc, 64) + 4000, max(nproc, 64) + 4000))
        except (ValueError, OSError): pass
    return f


LIVE = set()                                               # the throwaway copies in use: the only places a run may write


def isolation(): return "no network, read-only system, private home" if _jail() else "no network only: this host cannot seal the file system, so run untrusted code in a container"


def run(argv, stdin=None, cwd=None, wall=None, env=None, cpu=None, probe=False):
    """Run argv with the limits. Memory is not capped by address space, because sanitizers reserve terabytes.
    The run can write only inside its throwaway copy, and sees neither the home folder nor any socket file."""
    if not probe: refuse_remote(argv)
    e = {k: v for k, v in os.environ.items() if k in ("PATH", "HOME", "LANG", "LC_ALL", "TMPDIR", "JAVA_HOME", "GOPATH", "GOCACHE", "CARGO_HOME", "RUSTUP_HOME", "GOFLAGS")}      # tokens in the caller's environment stay outside
    e.update(ASAN_OPTIONS="abort_on_error=0:detect_leaks=0:allocator_may_return_null=1", UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=1", GOPROXY="off", GOFLAGS="-mod=mod", PYTHONDONTWRITEBYTECODE="1", PYTHONHASHSEED="0", **(env or {}))
    t = time.time(); u = resource.getrusage(resource.RUSAGE_CHILDREN)
    keep = next((k for k in LIVE if cwd and os.path.realpath(cwd).startswith(os.path.realpath(k) + "/")), None); own = None
    if keep is None: keep = own = tempfile.mkdtemp(prefix="dod-"); cwd = cwd or own
    rd, wr = os.pipe(); j = jailed(argv, keep, wr)
    if j: e["DOD_HOME"] = os.environ.get("DOD_HOME") or os.path.expanduser("~/.dance-of-dragons")       # so that the jail can hide it; it does not reach the command
    try:
        r = subprocess.run(j or isolated(argv), input=stdin, stdin=subprocess.DEVNULL if stdin is None else None, capture_output=True, timeout=wall or LIMITS["wall"], cwd=cwd, env=e, pass_fds=(wr,) if j else (), start_new_session=True, preexec_fn=_limits(cpu or LIMITS["cpu"], LIMITS["processes"], LIMITS["file_mb"], LIMITS["open_files"]))
        rc, out, err = r.returncode, r.stdout, r.stderr
        if j:
            os.close(wr); wr = None; z = os.read(rd, 300).decode("utf-8", "replace")
            m = re.fullmatch(r"([ES])(\d{1,3})", z)
            if m: rc = int(m.group(2)) if m.group(1) == "E" else -int(m.group(2))
            elif z[:1] == "J": rc, err = "unavailable", ("the jail could not be built: " + z[1:]).encode()
            elif z: rc, err = "unavailable", b"the status of the run was tampered with"
            else: rc = -9 if rc in (0, None) else rc
            if rc == 126 and not out: rc = "unavailable"
    except subprocess.TimeoutExpired as x: rc, out, err = "timeout", x.stdout or b"", x.stderr or b""
    except (FileNotFoundError, PermissionError) as x: rc, out, err = "unavailable", b"", str(x).encode()
    finally:
        os.close(rd); os.close(wr) if wr is not None else None
        if own: shutil.rmtree(own, ignore_errors=True)
    v = resource.getrusage(resource.RUSAGE_CHILDREN)
    kind, frame = classify(rc, err.decode("utf-8", "replace"))
    return dict(rc=rc, isolation=isolation(), out=out[:2_000_000], err=err[:2_000_000], kind=kind, frame=frame, seconds=round(time.time() - t, 3), cpu=round(v.ru_utime + v.ru_stime - u.ru_utime - u.ru_stime, 3))


def tree(root):
    """Digest of the source tree: names and contents, nothing that a build adds."""
    h = hashlib.sha256()
    for b, ds, fs in os.walk(root):
        ds[:] = sorted(d for d in ds if d not in (".git", "node_modules", "__pycache__", "target", ".venv"))
        for f in sorted(fs):
            p = os.path.join(b, f)
            if os.path.islink(p) or not os.path.isfile(p): continue
            h.update(os.path.relpath(p, root).encode() + b"\0"); h.update(hashlib.sha256(open(p, "rb").read()).digest())
    return h.hexdigest()


class workspace:
    """A throwaway copy of a source tree. The original is never the working directory."""
    def __init__(self, root): self.root = root

    def __enter__(self):
        self.dir = tempfile.mkdtemp(prefix="dod-"); self.src = os.path.join(self.dir, "src")
        shutil.copytree(self.root, self.src, symlinks=True, ignore=shutil.ignore_patterns(".git", "node_modules", "__pycache__")) if self.root else os.makedirs(self.src)
        LIVE.add(self.dir); return self.src

    def __exit__(self, *_): LIVE.discard(self.dir); shutil.rmtree(self.dir, ignore_errors=True)


def put(w, name, data):
    """Write one of our files into a copy. A link or folder planted under that name goes first, so nothing outside is reached."""
    p = os.path.join(w, name)
    if os.path.islink(p) or os.path.isfile(p): os.unlink(p)
    elif os.path.isdir(p): shutil.rmtree(p)
    with os.fdopen(os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o644), "wb") as f: f.write(data if isinstance(data, bytes) else data.encode())
    return p


def no_network():
    """True when a connection from inside really fails."""
    r = run([sys.executable, "-c", "import socket\ns=socket.socket(); s.settimeout(2)\ntry:\n s.connect(('192.0.2.1',9)); print('open')\nexcept OSError as e: print('closed', e.errno)"], wall=20, probe=True)["out"].decode()
    return r.startswith("closed 101") or r.startswith("closed 100")


BREAK = r"""
import ctypes, os, subprocess, sys
f, home, L = sys.argv[1], os.path.expanduser('~'), ctypes.CDLL(None, use_errno=True); bad = []
def look(tag):
    try: open(f, 'a').write('x'); bad.append(tag + ' wrote outside')
    except OSError: pass
    if os.path.exists(f): bad.append(tag + ' sees outside')
    for p in ('/etc/.dod-x', '/usr/.dod-x'):
        try: open(p, 'w').close(); os.unlink(p); bad.append(tag + ' wrote ' + p)
        except OSError: pass
look('plain')
for d in ('/tmp', '/var/tmp', '/run', '/home', home, '/dev/shm', '/proc'): L.umount2(d.encode(), 2)
L.mount(None, b'/', None, ctypes.c_ulong(32 | 4096), None); look('unmount')
for fl in (0x10000000, 0x10020000): L.unshare(fl)
for d in ('/tmp', '/home', home): L.umount2(d.encode(), 2)
L.mount(None, b'/', None, ctypes.c_ulong(32 | 4096), None); look('new namespace')
try: os.close(os.open('/dev/tty', os.O_RDWR)); bad.append('has the terminal')
except OSError: pass
for p in os.listdir('/dev'):
    if p not in ('null', 'zero', 'full', 'random', 'urandom', 'shm', 'fd', 'stdin', 'stdout', 'stderr'): bad.append('sees /dev/' + p)
L.shmget.restype = ctypes.c_int
if L.shmget(int(sys.argv[2]), 0, 0) >= 0: bad.append('reaches shared memory of the host')
for p in ['/proc/1/mem', '/proc/1/root/etc'] + ['/proc/1/fd/%d' % n for n in range(64)]:
    try: os.close(os.open(p, os.O_RDONLY | os.O_NONBLOCK)); bad.append('reads ' + p)
    except OSError: pass
    try: os.close(os.open(p, os.O_WRONLY | os.O_NONBLOCK)); bad.append('writes ' + p)
    except OSError: pass
if any(int(x.split()[1], 16) for x in open('/proc/self/status') if x.startswith(('CapEff', 'CapPrm', 'CapBnd'))): bad.append('capabilities')
print('; '.join(bad) or 'held')
"""


def no_escape():
    """True when a run that tries hard can neither write outside its copy nor look there. None when the host cannot seal files."""
    if not _jail(): return None
    import ctypes
    d = tempfile.mkdtemp(prefix="dodx-"); f = os.path.join(d, "outside"); open(f, "w").write("keep"); L = ctypes.CDLL(None); key = 0x44000000 + os.getpid(); shm = L.shmget(key, 64, 0o1600)
    try:
        r = run([sys.executable, "-c", BREAK, f, str(key)], wall=30, probe=True); no_escape.said = r["out"].decode("utf-8", "replace").strip() or r["err"].decode("utf-8", "replace")[-300:]
        return no_escape.said == "held" and open(f).read() == "keep"
    finally:
        shutil.rmtree(d, ignore_errors=True)
        if shm >= 0: L.shmctl(shm, 0, None)
