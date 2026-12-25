#!/usr/bin/env python3
"""cwe-sync.py [--xml FILE.xml|FILE.zip | --fetch] [--accept] [--list N]

Compare MITRE's CWE catalogue with the bundled baseline and with the rules. Shows weaknesses that are
new since the baseline, and software weaknesses that no rule names, so that they can be learned
(vuln-finder.py learn) or read for by hand. --fetch downloads the catalogue from cwe.mitre.org and is
the only network use in this skill. --accept stores the new baseline in your DOD_HOME."""
from __future__ import annotations

import argparse
import io
import os
import re
import sys
import urllib.request
import xml.etree.ElementTree as ET
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import engine as E  # noqa: E402

URL = "https://cwe.mitre.org/data/xml/cwec_latest.xml.zip"
BASE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "assets", "cwe-baseline.json")


def parse(raw):
    if raw[:2] == b"PK":
        z = zipfile.ZipFile(io.BytesIO(raw)); i = next(x for x in z.infolist() if x.filename.endswith(".xml"))
        if i.file_size > 200_000_000: raise SystemExit("catalogue is implausibly large")
        raw = z.read(i)
    if b"<!DOCTYPE" in raw[:4096] or b"<!ENTITY" in raw[:4096]: raise SystemExit("refused: the file declares a DTD")
    root = ET.fromstring(raw); ns = root.tag.split("}")[0] + "}"
    w = {}
    for x in root.iter(ns + "Weakness"):
        if x.get("Status") in ("Deprecated", "Obsolete"): continue
        langs = [y.get("Name") or y.get("Class") for y in x.iter(ns + "Language")]
        tech = [y.get("Class") or y.get("Name") for y in x.iter(ns + "Technology")]
        w["CWE-" + x.get("ID")] = dict(name=x.get("Name"), level=x.get("Abstraction"), langs=[v for v in langs if v], tech=[t for t in tech if t], desc=re.sub(r"\s+", " ", (x.findtext(ns + "Description") or ""))[:240])
    return dict(version=root.get("Version"), date=root.get("Date"), weaknesses=w)


def hardware(v): return any(re.search(r"(?i)hardware|ICS|system on chip|processor|memory hardware|bus/interface", t) for t in v["tech"]) or bool(re.search(r"(?i)\b(?:hardware|chip|silicon|SoC|firmware lock|on-chip|register lock|fuse)\b", v["name"]))


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--xml"); p.add_argument("--fetch", action="store_true"); p.add_argument("--accept", action="store_true"); p.add_argument("--list", type=int, default=15)
    a = p.parse_args()
    mine = os.path.join(E.home(), "cwe-baseline.json"); base = E.jload(mine, None) or E.jload(BASE, dict(version="none", ids=[]))
    if a.fetch:
        with urllib.request.urlopen(URL, timeout=120) as r: raw = r.read(60_000_000)
    elif a.xml: raw = open(a.xml, "rb").read()
    else:
        print(f"baseline CWE {base['version']}: {len(base['ids'])} weaknesses. Give --xml FILE or --fetch to compare."); return 0
    c = parse(raw); W = c["weaknesses"]; have = {r["cwe"] for r in E.all_rules().values()} | {v[0] for v in __import__("flow_c").META.values()}
    new = [k for k in W if k not in set(base["ids"])]
    soft = [k for k, v in W.items() if not hardware(v) and v["level"] in ("Base", "Variant")]
    gap = [k for k in soft if k not in have]
    print(f"CWE {c['version']} ({c['date']}): {len(W)} active weaknesses; baseline {base['version']}")
    print(f"new since baseline: {len(new)}")
    for k in new[:a.list]: print(f"  {k} {W[k]['name']}{'' if not hardware(W[k]) else ' [hardware]'}\n      {W[k]['desc']}")
    print(f"software weaknesses (Base and Variant) named by a rule: {len(soft) - len(gap)} of {len(soft)}")
    print(f"without a rule, first {a.list}:")
    for k in gap[:a.list]: print(f"  {k} {W[k]['name']}")
    E.jsave(os.path.join(E.home(), "cwe-gaps.json"), [dict(id=k, **W[k]) for k in new + gap if k in W])
    if a.accept: E.jsave(mine, dict(version=c["version"], date=c["date"], ids=sorted(W))); print("baseline updated")
    return 0


if __name__ == "__main__":
    sys.exit(main())
