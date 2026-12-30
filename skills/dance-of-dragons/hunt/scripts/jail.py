#!/usr/bin/env python3
"""jail.py STATUS_FILE_DESCRIPTOR WRITABLE_DIR -- COMMAND ...      started by sandbox.py inside fresh namespaces

What the command sees: a system that is read-only everywhere except WRITABLE_DIR, empty temporary, run and
home folders (toolchains in the home folder come back read-only), its own process table, no network. So it
cannot change a file outside its copy, read a key or a learned rule, signal another process, or reach a
service through a socket file, a terminal, shared memory or a device. It holds no capability and cannot get one, so it cannot undo any of this. Exits 97 before the command starts when any of this cannot be set up."""
from __future__ import annotations

import ctypes
import os
import platform
import signal
import sys

TOOLCHAINS = (".cargo", ".rustup", "go", ".nvm", ".pyenv", ".rbenv", ".sdkman", ".asdf", ".local/share/uv", ".local/lib", ".local/bin", ".cache/go-build", ".m2/repository", ".gradle/caches", ".bun/bin", ".deno/bin", ".volta", ".npm-global")
libc = ctypes.CDLL(None, use_errno=True)
RDONLY, NOSUID, NODEV, REMOUNT, BIND, REC, PRIVATE = 1, 2, 4, 32, 4096, 16384, 1 << 18


def mount(src, dst, kind, flags, data=None):
    e = lambda x: os.fsencode(x) if x is not None else None
    if libc.mount(e(src), e(dst), e(kind), ctypes.c_ulong(flags), e(data)) != 0:
        n = ctypes.get_errno(); raise OSError(n, os.strerror(n), dst)


class Attr(ctypes.Structure): _fields_ = [("set", ctypes.c_uint64), ("clr", ctypes.c_uint64), ("prop", ctypes.c_uint64), ("ns", ctypes.c_uint64)]


def writable(path, yes, below=False):
    """Change only the read-only flag of a mount, with the call that leaves its other flags alone."""
    a = Attr(0 if yes else RDONLY, RDONLY if yes else 0, 0, 0)
    if platform.machine() in ("x86_64", "aarch64", "riscv64") and libc.syscall(442, -100, os.fsencode(path), 0x8000 if below else 0, ctypes.byref(a), ctypes.sizeof(a)) == 0: return
    for ln in open("/proc/self/mountinfo", encoding="utf-8"):      # kernels before 5.12: one mount at a time, with its flags repeated
        f = ln.split(); o = f[5].split(","); at = f[4].encode().decode("unicode_escape")
        if at != path and not below: continue
        mount(None, at, None, REMOUNT | BIND | (0 if yes else RDONLY) | sum(v for k, v in (("nosuid", 2), ("nodev", 4), ("noexec", 8), ("noatime", 1024), ("nodiratime", 2048), ("relatime", 1 << 21)) if k in o))


def powerless():
    """Give up every capability for good. Without this the command is root in its own small world and can take the jail apart."""
    PR = libc.prctl
    nr = {"x86_64": 250, "aarch64": 219, "riscv64": 219}.get(platform.machine())
    if nr: libc.syscall(nr, 1, None, 0, 0, 0)                                                     # a new, empty session keyring
    if PR(38, 1, 0, 0, 0) != 0: raise OSError("no_new_privs")                                    # nothing that is started later gains more
    PR(28, 0x2F, 0, 0, 0)                                                                        # being root means nothing any more, and that is locked
    PR(47, 4, 0, 0, 0)
    for c in range(64): PR(24, c, 0, 0, 0)
    class H(ctypes.Structure): _fields_ = [("version", ctypes.c_uint32), ("pid", ctypes.c_int)]
    class D(ctypes.Structure): _fields_ = [("effective", ctypes.c_uint32), ("permitted", ctypes.c_uint32), ("inheritable", ctypes.c_uint32)]
    if libc.capset(ctypes.byref(H(0x20080522, 0)), ctypes.byref((D * 2)())) != 0: raise OSError("capset")
    if any(int(x.split()[1], 16) for x in open("/proc/self/status") if x.startswith(("CapEff", "CapPrm", "CapBnd", "CapInh", "CapAmb"))): raise OSError("capabilities are still there")


DEV = ("null", "zero", "full", "random", "urandom")


def devices(pre):
    """A /dev with five harmless devices: no terminal of the caller, no console, no disk, no host socket."""
    q = pre + ".dev"; clear(q); os.mkdir(q); mount("tmpfs", q, "tmpfs", NOSUID, "mode=755")
    for n in DEV: open(f"{q}/{n}", "w").close(); mount("/dev/" + n, f"{q}/{n}", None, BIND)
    os.mkdir(q + "/shm", 0o1777); os.chmod(q + "/shm", 0o1777)
    for n, t in (("fd", ""), ("stdin", "/0"), ("stdout", "/1"), ("stderr", "/2")): os.symlink("/proc/self/fd" + t, f"{q}/{n}")
    mount(q, "/dev", None, BIND | REC); mount("tmpfs", "/dev/shm", "tmpfs", NOSUID | NODEV, "mode=1777")


def clear(p):
    if os.path.islink(p): os.unlink(p)
    elif os.path.isdir(p): os.rmdir(p)


def main():
    fd, keep, cmd = int(sys.argv[1]), sys.argv[2], sys.argv[4:]; cwd = os.getcwd()
    try:
        keep = os.path.realpath(keep); os.chdir("/"); pre = os.path.join(keep, ".hold")
        clear(pre); os.mkdir(pre); mount(None, "/", None, REC | PRIVATE); mount("tmpfs", pre, "tmpfs", NOSUID | NODEV, "mode=700")
        hfd = os.open(pre, os.O_RDONLY | os.O_DIRECTORY); at = f"/proc/self/fd/{hfd}"
        real = os.path.realpath; home = real(os.path.expanduser("~")); state = real(os.environ.pop("DOD_HOME", None) or os.path.join(home, ".dance-of-dragons"))
        under = lambda p, h: p == h or p.startswith(h + "/"); hidden = [h for h in dict.fromkeys(real(x) for x in ("/tmp", "/var/tmp", "/run", "/home", home, state)) if os.path.isdir(h) and h != "/" and not under(h, keep)]; hidden = [h for h in hidden if not any(h != g and under(h, g) for g in hidden)]
        want = [os.path.join(home, t) for t in TOOLCHAINS if os.path.isdir(os.path.join(home, t)) and not os.path.islink(os.path.join(home, t))]
        for p in dict.fromkeys((os.path.realpath(sys.base_prefix), os.path.abspath(sys.prefix))):       # the interpreter that runs this, also from a virtual environment
            if any(under(p, h) and p != h for h in hidden) and not any(under(p, q) for q in want): want.append(p)
        q = cmd[0]
        for _ in range(40):                                     # a link on the way that will lead into an empty folder
            if not (os.path.isabs(q) and os.path.islink(q)): break
            q = os.path.normpath(os.path.join(os.path.dirname(q), os.readlink(q)))
            if any(under(q, h) for h in hidden) and not any(under(q, p) for p in (keep, *want)): cmd[0] = real(cmd[0]); break
        if os.path.isabs(cmd[0]) and any(under(cmd[0], h) for h in hidden) and not any(under(cmd[0], p) for p in (keep, *want)): cmd[0] = real(cmd[0])
        held = []
        for i, p in enumerate([keep, *want]):
            os.mkdir(f"{pre}/{i}"); mount(p, f"{pre}/{i}", None, BIND if i == 0 else BIND | REC); held.append((i, p))
        for h in sorted(hidden, key=len): mount("tmpfs", h, "tmpfs", NOSUID | NODEV, "mode=1777")
        for i, p in held:
            os.makedirs(p, exist_ok=True); mount(f"{at}/{i}", p, None, BIND | REC)
        os.close(hfd); devices(pre)
        try: mount("proc", "/proc", "proc", NOSUID | NODEV)
        except OSError: pass                                  # inside some containers this is refused; the process namespace still holds
        for q in ("user", "mnt", "net", "pid"):                 # no second set of namespaces to be root in
            try: open(f"/proc/sys/user/max_{q}_namespaces", "w").write("0")
            except OSError: pass
        writable("/", False, True)
        for h in (keep, *hidden, "/dev/shm"): writable(h, True)
        os.chdir(cwd)
        for p in ("/etc/.dod-write", "/usr/.dod-write"):
            try: os.close(os.open(p, os.O_CREAT | os.O_WRONLY)); os.unlink(p); raise RuntimeError("the system is still writable")
            except OSError: pass
    except (OSError, RuntimeError, AttributeError) as e:
        os.write(fd, f"J{e}".encode()); os._exit(97)
    libc.prctl(4, 0, 0, 0, 0)                                    # the command cannot look into this process or its status pipe
    ready, go = os.pipe(); pid = os.fork()
    if pid == 0:
        os.close(fd); os.close(ready)
        try: powerless()
        except (OSError, ValueError) as e: os.write(go, str(e).encode() or b"?"); os._exit(97)
        os.close(go)
        try: os.execvp(cmd[0], cmd)
        except OSError as e: os.write(2, str(e).encode()); os._exit(126)
    os.close(go); said = os.read(ready, 200); os.close(ready)
    if said: os.waitpid(pid, 0); os.write(fd, b"J" + said); os._exit(97)
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    while True:
        p, st = os.wait()
        if p == pid: break
    os.write(fd, (f"S{os.WTERMSIG(st)}" if os.WIFSIGNALED(st) else f"E{os.WEXITSTATUS(st)}").encode()); os._exit(0)


if __name__ == "__main__":
    main()
