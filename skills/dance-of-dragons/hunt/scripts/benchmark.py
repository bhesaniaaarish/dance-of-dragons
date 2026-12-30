#!/usr/bin/env python3
"""benchmark.py [--json] [--out FILE]

Measure the detection engines against their own labelled examples: every rule carries one
vulnerable (`bad`) and one fixed (`good`) sample. This is the smallest honest benchmark —
recall on the vulnerable sample, false positives on the fixed one — and it is what the
skill's `selftest.py` checks per rule. Run it after any rule change.

Output: per-rule result plus totals: recall, precision, false-positive rate, and the
rules that fail their own examples. Exit 0 when every rule passes, 1 otherwise.
"""
from __future__ import annotations

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import engine as E  # noqa: E402
import rules_c  # noqa: E402
from srcmodel import Func, Source  # noqa: E402


def run():
    rules = E.all_rules()
    tp = fn = fp = tn = 0
    fails = []
    for rid, r in sorted(rules.items()):
        for k in ("bad", "good"):
            s = Source("x", "x", r.get("lang0") or r["langs"][0], r[k])
            ctx = rules_c.build_ctx([s])
            fs = list(s.funcs) + ([] if rid in rules_c.RULES else [Func("<file>", "", 0, 0, len(s.raw), "x")])
            hit = bool(sum(len(list(r["fn"](s, f, ctx))) for f in fs))
            if k == "bad":
                tp += hit; fn += not hit
            else:
                fp += hit; tn += not hit
            if hit != (k == "bad"):
                fails.append(f"{rid}:{k}")
    recall = tp / (tp + fn) if tp + fn else 1.0
    precision = tp / (tp + fp) if tp + fp else 1.0
    fpr = fp / (fp + tn) if fp + tn else 0.0
    return dict(rules=len(rules), recall=round(recall, 4), precision=round(precision, 4),
                false_positive_rate=round(fpr, 4), tp=tp, fn=fn, fp=fp, tn=tn, fails=fails)


def main():
    r = run()
    if "--json" in sys.argv:
        print(json.dumps(r, indent=1))
    else:
        print(f"benchmark: {r['rules']} rules — recall {r['recall']:.0%}, precision {r['precision']:.0%}, "
              f"false-positive rate {r['false_positive_rate']:.0%} (tp {r['tp']} fn {r['fn']} fp {r['fp']} tn {r['tn']})")
        for f in r["fails"]:
            print("  FAIL " + f)
    if "--out" in sys.argv:
        p = sys.argv[sys.argv.index("--out") + 1]
        with open(p, "w", encoding="utf-8") as fh:
            json.dump(r, fh, indent=1)
    return 0 if not r["fails"] else 1


if __name__ == "__main__":
    sys.exit(main())
