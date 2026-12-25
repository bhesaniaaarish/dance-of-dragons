#!/usr/bin/env python3
"""deps.py REPO [--osv DIR|FILE.zip ...] [--online] [--json]

List every dependency pinned in the repository's lockfiles, then report versions with a published
advisory. By default nothing leaves this machine: matching uses OSV data you downloaded
(https://osv.dev, one all.zip per ecosystem) or an installed osv-scanner, trivy or grype. --online
sends package names and versions, and nothing else, to api.osv.dev."""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.request
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import engine as E  # noqa: E402

try:
    import tomllib
except ImportError:
    tomllib = None


def inventory(repo):
    out = {}

    def add(eco, n, v, f):
        if n and v: out.setdefault((eco, n, v), f)
    for rel in E.files(repo):
        b = os.path.basename(rel); p = os.path.join(repo, rel)
        if not re.search(r"(?:lock|\.lockfile|go\.sum|requirements[\w.-]*\.txt|pom\.xml|package-lock\.json|Cargo\.lock|uv\.lock)$", b) or os.path.getsize(p) > 30_000_000: continue
        t = open(p, encoding="utf-8", errors="replace").read()
        if b == "package-lock.json":
            d = E.jload(p, {})
            for k, v in (d.get("packages") or {}).items():
                if "node_modules/" in k: add("npm", v.get("name") or k.split("node_modules/")[-1], v.get("version"), rel)
            if "packages" not in d:
                def walk(x, rel=rel):
                    for n, v in (x or {}).items(): add("npm", n, v.get("version"), rel); walk(v.get("dependencies"))
                walk(d.get("dependencies"))
        elif b == "yarn.lock":
            for m in re.finditer(r'^"?(@?[^@\s"]+)@[^\n]*:\n\s+version:?\s+"?([^"\s]+)', t, re.M): add("npm", m.group(1), m.group(2), rel)
        elif b == "pnpm-lock.yaml":
            for m in re.finditer(r"^\s{2}'?/?(@?[^@\s'(]+(?:/[^@\s'(]+)?)@([\d][^:('\s]*)", t, re.M): add("npm", m.group(1), m.group(2), rel)
        elif b in ("Cargo.lock", "uv.lock", "poetry.lock", "pdm.lock") and tomllib:
            try:
                for x in tomllib.loads(t).get("package", []): add("crates.io" if b == "Cargo.lock" else "PyPI", x.get("name"), x.get("version"), rel)
            except tomllib.TOMLDecodeError: pass
        elif b == "go.sum":
            for m in re.finditer(r"^(\S+) v(\S+?)(/go\.mod)? h1:", t, re.M):
                if not m.group(3): add("Go", m.group(1), m.group(2), rel)
        elif b.startswith("requirements"):
            for m in re.finditer(r"^([A-Za-z0-9][\w.-]*)(?:\[[^\]]*\])?==([\w.!+-]+)", t, re.M): add("PyPI", m.group(1).lower().replace("_", "-"), m.group(2), rel)
        elif b == "gradle.lockfile":
            for m in re.finditer(r"^([\w.-]+:[\w.-]+):([\w.-]+)=", t, re.M): add("Maven", m.group(1), m.group(2), rel)
        elif b == "pom.xml":
            pr = dict(re.findall(r"<([\w.-]+)>([^<>$]+)</\1>", t))
            for m in re.finditer(r"<dependency>\s*(.*?)</dependency>", t, re.S):
                g, a, v = (re.search(rf"<{k}>\s*([^<]+?)\s*</{k}>", m.group(1)) for k in ("groupId", "artifactId", "version"))
                if g and a and v: add("Maven", f"{g.group(1)}:{a.group(1)}", re.sub(r"\$\{([^}]+)\}", lambda q, pr=pr: pr.get(q.group(1), ""), v.group(1)), rel)
    return out


def key(v):
    """Comparable version. A pre-release sorts before its release."""
    m = re.match(r"v?(\d+(?:\.\d+)*)(.*)", v or "0")
    if not m: return ((0,), 0, v)
    n = tuple(int(x) for x in m.group(1).split(".")); s = m.group(2)
    while n and n[-1] == 0: n = n[:-1]
    return (n, 1 if not s or re.match(r"[.\-_]?(?:final|release|ga|jre|android|post|\+)", s, re.I) else 0, s)


def hit(adv, eco, name, ver):
    for a in adv.get("affected", []):
        p = a.get("package", {})
        if p.get("ecosystem", "").split(":")[0] != eco or p.get("name", "").lower().replace("_", "-") != name.lower().replace("_", "-"): continue
        if ver in a.get("versions", []): return True
        for r in a.get("ranges", []):
            if r.get("type") == "GIT": continue
            on = False
            for e in r.get("events", []):
                if "introduced" in e: on = e["introduced"] == "0" or key(ver) >= key(e["introduced"]) or on
                elif "fixed" in e and key(ver) >= key(e["fixed"]): on = False
                elif "last_affected" in e and key(ver) > key(e["last_affected"]): on = False
            if on: return True
    return False


def fixed(adv, name):
    return sorted({e["fixed"] for a in adv.get("affected", []) if a.get("package", {}).get("name", "").lower() == name.lower() for r in a.get("ranges", []) if r.get("type") != "GIT" for e in r.get("events", []) if "fixed" in e}, key=key)


def offline(inv, paths):
    names = {}
    for (eco, n, v), f in inv.items(): names.setdefault((eco, n.lower().replace("_", "-")), []).append((n, v, f))
    out = []

    def look(d):
        if d.get("withdrawn"): return
        for a in d.get("affected", []):
            p = a.get("package", {}); k = (p.get("ecosystem", "").split(":")[0], p.get("name", "").lower().replace("_", "-"))
            for n, v, f in names.get(k, []):
                if hit(d, k[0], n, v): out.append(dict(eco=k[0], name=n, version=v, file=f, id=d["id"], aliases=d.get("aliases", [])[:3], summary=(d.get("summary") or d.get("details", ""))[:140], fixed=fixed(d, p["name"])))
    for p in paths:
        if p.endswith(".zip"):
            with zipfile.ZipFile(p) as z:
                for n in z.namelist():
                    if n.endswith(".json"): look(json.loads(z.read(n)))
        else:
            for d, _, fs in os.walk(p):
                for x in fs:
                    if x.endswith(".json"): look(E.jload(os.path.join(d, x), {}))
    return list({(x["name"], x["version"], x["id"]): x for x in out}.values())


def online(inv):
    L, out = list(inv.items()), []
    for i in range(0, len(L), 500):
        q = json.dumps({"queries": [dict(package=dict(ecosystem=e, name=n), version=v) for (e, n, v), _ in L[i:i + 500]]}).encode()
        with urllib.request.urlopen(urllib.request.Request("https://api.osv.dev/v1/querybatch", q, {"Content-Type": "application/json"}), timeout=60) as r: res = json.load(r)["results"]
        for ((e, n, v), f), x in zip(L[i:i + 500], res):
            for y in x.get("vulns", []): out.append(dict(eco=e, name=n, version=v, file=f, id=y["id"], aliases=[], summary="", fixed=[]))
    return out


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("repo"); p.add_argument("--osv", nargs="*", default=[]); p.add_argument("--online", action="store_true"); p.add_argument("--json", action="store_true"); a = p.parse_args()
    inv = inventory(a.repo); eco = {}
    for e, *_ in inv: eco[e] = eco.get(e, 0) + 1
    r = offline(inv, a.osv) if a.osv else online(inv) if a.online else None
    if a.json: print(json.dumps(dict(packages=[dict(eco=e, name=n, version=v, file=f) for (e, n, v), f in inv.items()], advisories=r), indent=1)); return 0
    print(f"{len(inv)} pinned packages: " + (", ".join(f"{k} {v}" for k, v in sorted(eco.items())) or "none"))
    if r is None: print("not matched against advisories: give --osv FILE.zip, or --online to query api.osv.dev"); return 0
    for x in sorted(r, key=lambda x: (x["name"], x["id"])): print(f"{x['name']} {x['version']}  {x['id']} {' '.join(x['aliases'])}  fixed in {', '.join(x['fixed'][-3:]) or 'see advisory'}  {x['summary']}")
    print(f"{len(r)} advisories for {len({(x['name'], x['version']) for x in r})} packages"); return 1 if r else 0


if __name__ == "__main__":
    sys.exit(main())
