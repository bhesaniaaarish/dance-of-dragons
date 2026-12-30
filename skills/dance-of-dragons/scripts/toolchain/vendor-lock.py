#!/usr/bin/env python3
"""Integrity for the tool sources bundled in this skill. Never touches the network.

  vendor-lock.py verify [SLUG...]   pin agreement + archive digest; exit 1 on any mismatch
  vendor-lock.py state [SLUG...]    one line per tool: slug<TAB>kind<TAB>status<TAB>note
  vendor-lock.py unpack SLUG DEST   verify, extract to DEST/SLUG, check the tree digest, print the path

kind    source    bundled at vendor/toolchain/packs/SLUG.tar.xz
        pin       own upstream, not bundled; tool-fetch.sh can clone it with DOD_OFFLINE=0
        excluded  pinned upstream deliberately left out of this package
        pkg       distro package, installed on the host
        local     the operator supplies the copy; never downloaded
status  ok | tampered | missing | mismatch | n/a
"""
import hashlib
import json
import os
import shutil
import sys
import tarfile
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))


def _skill_dir():
    d = HERE
    while d and d != os.path.dirname(d):
        if os.path.isfile(os.path.join(d, "SKILL.md")):
            return d
        d = os.path.dirname(d)
    return os.path.dirname(HERE)


SKILL = os.environ.get("SKILL_DIR") or _skill_dir()
HALF = os.path.basename(HERE)
ASSETS = os.environ.get("ASSETS_DIR") or (
    os.path.join(SKILL, "assets", HALF) if os.path.isdir(os.path.join(SKILL, "assets", HALF))
    else os.path.join(SKILL, "assets"))
VENDOR = os.environ.get("VENDOR_DIR") or (
    os.path.join(SKILL, "vendor", HALF) if os.path.isdir(os.path.join(SKILL, "vendor", HALF))
    else os.path.join(SKILL, "vendor"))
PINS = os.path.join(ASSETS, "pins.json")
LOCK = os.path.join(VENDOR, "VENDOR-LOCK.json")
NOTICES = os.path.join(VENDOR, "NOTICES.md")
PACKS = os.path.join(VENDOR, "packs")


def load_pins():
    with open(PINS, encoding="utf-8") as fh:
        return json.load(fh)


def load_lock():
    if not os.path.isfile(LOCK):
        return None
    with open(LOCK, encoding="utf-8") as fh:
        return json.load(fh)


def pack_path(slug):
    return os.path.join(PACKS, f"{slug}.tar.xz")


def file_digest(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def kind_of(slug, pin, lock=None):
    upstream = str(pin.get("upstream", ""))
    if upstream.startswith("pkg:"):
        return "pkg"
    if upstream.startswith("local:"):
        return "local"
    if slug in ((lock or {}).get("tools") or {}):
        return "source"
    if pin.get("vendored"):
        return "excluded"
    return "pin"


def tree_digest(root):
    """sha256 over sorted (path, type, content hash). Symlinks are hashed by target, never followed."""
    h = hashlib.sha256()
    files = 0
    size = 0
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames.sort()
        rel_dir = os.path.relpath(dirpath, root)
        entries = sorted(filenames + [d for d in dirnames if os.path.islink(os.path.join(dirpath, d))])
        for name in entries:
            full = os.path.join(dirpath, name)
            rel = name if rel_dir == "." else os.path.join(rel_dir, name).replace(os.sep, "/")
            if os.path.islink(full):
                kind, digest = "l", hashlib.sha256(os.readlink(full).encode()).hexdigest()
            else:
                fh_hash = hashlib.sha256()
                with open(full, "rb") as fh:
                    for chunk in iter(lambda: fh.read(1 << 20), b""):
                        fh_hash.update(chunk)
                kind, digest = "f", fh_hash.hexdigest()
                size += os.path.getsize(full)
            files += 1
            h.update(f"{rel}\0{kind}\0{digest}\n".encode())
    return h.hexdigest(), files, size


def check_one(slug, pin, lock):
    """-> (kind, status, note)"""
    kind = kind_of(slug, pin, lock)
    if kind != "source":
        return kind, "n/a", ""
    entry, sha = lock["tools"][slug], pin.get("sha", "")
    if not sha or entry.get("sha") != sha:
        return kind, "mismatch", f"lock was written for {entry.get('sha', '')[:12]}, pin is {sha[:12] or 'empty'}"
    if not os.path.isfile(pack_path(slug)):
        return kind, "missing", f"no archive at vendor/toolchain/packs/{slug}.tar.xz"
    if file_digest(pack_path(slug)) != entry.get("pack_sha256"):
        return kind, "tampered", "archive digest differs from the lock"
    return kind, "ok", f"{sha[:12]} verified offline"


def cmd_unpack(args):
    if len(args) != 2:
        print("usage: vendor-lock.py unpack SLUG DEST", file=sys.stderr)
        return 2
    slug, dest = args
    pins, lock = load_pins(), load_lock()
    selected(pins, [slug])
    kind, status, note = check_one(slug, pins[slug], lock)
    if kind != "source" or status != "ok":
        print(f"error: {slug}: {kind} {status} {note}", file=sys.stderr)
        return 1
    want, final = lock["tools"][slug]["tree_sha256"], os.path.join(dest, slug)
    if os.path.isdir(final):
        if tree_digest(final)[0] == want:
            print(final)
            return 0
        print(f"error: {final} exists and differs from the bundled source; move it away first", file=sys.stderr)
        return 1
    os.makedirs(dest, exist_ok=True)
    tmp = tempfile.mkdtemp(prefix=".unpack-", dir=dest)
    try:
        with tarfile.open(pack_path(slug), "r:xz") as tar:
            tar.extractall(tmp, filter="data")
        if tree_digest(os.path.join(tmp, slug))[0] != want:
            print(f"error: {slug}: unpacked tree does not match the lock", file=sys.stderr)
            return 1
        os.rename(os.path.join(tmp, slug), final)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print(final)
    return 0


def write_notices(pins, lock=None):
    lines = ["# Third-party notices", "",
             "The skill is MIT. Every archive under packs/ keeps its own licence, recorded",
             "below and inside the archive. Several are GPL or AGPL: treat this",
             "directory as separate from the MIT files when you redistribute.", "",
             "| Tool | Kind | Upstream | Pinned commit | Licence |", "|---|---|---|---|---|"]
    for slug in sorted(pins):
        p = pins[slug]
        up = p.get("upstream", "")
        up_cell = up if up.startswith(("pkg:", "local:")) else f"https://github.com/{up}"
        lines.append(f"| {slug} | {kind_of(slug, p, lock)} | {up_cell} | "
                     f"{p.get('sha') or 'n/a'} | {p.get('license') or 'unknown'} |")
    with open(NOTICES, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")


def selected(pins, args):
    if not args:
        return sorted(pins)
    unknown = [a for a in args if a not in pins]
    if unknown:
        print(f"error: unknown tool(s): {', '.join(unknown)}", file=sys.stderr)
        sys.exit(2)
    return args


def cmd_verify(args):
    pins, lock = load_pins(), load_lock()
    if lock is None:
        print(f"error: no lock at {os.path.relpath(LOCK, SKILL)}; reinstall this skill", file=sys.stderr)
        return 2
    failed = checked = 0
    for slug in selected(pins, args):
        kind, status, note = check_one(slug, pins[slug], lock)
        if kind != "source":
            if args:
                print(f"{slug}: {kind}, not bundled; nothing to verify")
            continue
        checked += 1
        if status == "ok":
            print(f"{slug}: ok ({note})")
        else:
            failed += 1
            print(f"{slug}: {status.upper()} {note}", file=sys.stderr)
    orphan = sorted(s for s in lock.get("tools", {}) if s not in pins)
    for slug in orphan:
        failed += 1
        print(f"{slug}: locked but not in the pin table", file=sys.stderr)
    print(f"{checked} bundled sources checked, {failed} failed")
    return 1 if failed else 0


def cmd_state(args):
    pins, lock = load_pins(), load_lock()
    for slug in selected(pins, args):
        kind, status, note = check_one(slug, pins[slug], lock)
        print(f"{slug}\t{kind}\t{status}\t{note}")
    return 0


def main(argv):
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__.strip())
        return 0
    if not os.path.isfile(PINS):
        print(f"error: no pin table at {PINS}", file=sys.stderr)
        return 2
    cmd, rest = argv[0], argv[1:]
    if cmd == "unpack":
        return cmd_unpack(rest)
    if cmd == "verify":
        return cmd_verify(rest)
    if cmd == "state":
        return cmd_state(rest)
    print(f"error: unknown command {cmd}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
