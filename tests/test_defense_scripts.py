"""Unit tests for dedupe, scoring and the evidence manifest."""
import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SKILL = os.path.join(ROOT, "skills", "dance-of-dragons-defense")
SCRIPTS = os.path.join(SKILL, "scripts")
sys.path.insert(0, SCRIPTS)

import dedupe  # noqa: E402
import score  # noqa: E402


class ScoreTest(unittest.TestCase):
    """Vectors and expected scores from the CVSS v3.1 specification."""

    CASES = [
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "critical"),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1, "medium"),
        ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", 5.5, "medium"),
        ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0, "info"),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0, "critical"),
        ("CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", 1.6, "low"),
    ]

    def test_known_vectors(self):
        for vector, expected, band in self.CASES:
            value, severity = score.base_score(vector)
            self.assertAlmostEqual(value, expected, places=1, msg=vector)
            self.assertEqual(severity, band, vector)

    def test_malformed_vector_rejected(self):
        for bad in ("", "AV:N/AC:L", "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"):
            with self.assertRaises(score.VectorError):
                score.base_score(bad)

    def test_priority_uses_context(self):
        plain, _ = score.priority("high", {})
        jewel, reasons = score.priority("high", {"crown_jewel": True, "internet_facing": True})
        self.assertEqual(plain, "P1")
        self.assertEqual(jewel, "P0")
        self.assertIn("crown-jewel asset", reasons)

    def test_info_stays_last(self):
        self.assertEqual(score.priority("info", {"crown_jewel": True})[0], "P4")

    def test_cli_vector_mode(self):
        result = subprocess.run(
            [sys.executable, os.path.join(SCRIPTS, "score.py"), "--vector",
             "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"],
            capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(json.loads(result.stdout)["base_score"], 9.8)


class DedupeTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = os.path.join(self.tmp.name, "findings")
        os.makedirs(self.dir)

    def tearDown(self):
        self.tmp.cleanup()

    def add(self, fid, title, asset, category, severity="high"):
        path = os.path.join(self.dir, fid)
        os.makedirs(path, exist_ok=True)
        data = {"id": fid, "title": title, "asset": asset, "category": category,
                "severity": severity, "status": "open", "summary": "s", "impact": "i",
                "evidence": ["repro/x"], "remediation": "r", "references": [],
                "discovered": "2026-12-20T00:00:00Z", "duplicates": []}
        json.dump(data, open(os.path.join(path, "finding.json"), "w", encoding="utf-8"))
        return os.path.join(path, "finding.json")

    def run_dedupe(self, *args):
        return subprocess.run([sys.executable, os.path.join(SCRIPTS, "dedupe.py"),
                               "--dir", self.dir, *args],
                              capture_output=True, text=True, check=False)

    def test_fingerprint_ignores_case_and_punctuation(self):
        first = dedupe.fingerprint({"title": "Missing MFA!", "asset": "a.test",
                                    "category": "iam-mfa"})
        second = dedupe.fingerprint({"title": "missing   mfa", "asset": "A.TEST",
                                     "category": "iam-mfa"})
        self.assertEqual(first, second)

    def test_duplicates_detected_and_collapsed(self):
        self.add("F-0001", "Missing MFA on admin", "a.test", "iam-mfa")
        self.add("F-0002", "missing mfa on admin", "a.test", "iam-mfa")
        self.add("F-0003", "Open S3 bucket", "b.test", "cloud-storage")
        self.assertEqual(self.run_dedupe("--check").returncode, 1)
        self.assertEqual(self.run_dedupe("--apply").returncode, 0)
        self.assertEqual(self.run_dedupe("--check").returncode, 0)
        canonical = json.load(open(os.path.join(self.dir, "F-0001", "finding.json"),
                                   encoding="utf-8"))
        self.assertEqual(canonical["duplicates"], ["F-0002"])
        dup = json.load(open(os.path.join(self.dir, "F-0002", "finding.json"),
                             encoding="utf-8"))
        self.assertEqual(dup["status"], "duplicate")
        self.assertEqual(dup["duplicate_of"], "F-0001")

    def test_clean_tree_passes_check(self):
        self.add("F-0001", "One bug", "a.test", "x")
        self.add("F-0002", "Another bug", "b.test", "y")
        self.assertEqual(self.run_dedupe("--check").returncode, 0)


class EvidenceTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.evidence = os.path.join(self.tmp.name, "evidence")
        os.makedirs(self.evidence)
        self.env = dict(os.environ, EVIDENCE_DIR=self.evidence)

    def tearDown(self):
        self.tmp.cleanup()

    def run_evidence(self, *args):
        return subprocess.run([os.path.join(SCRIPTS, "evidence.sh"), *args],
                              capture_output=True, text=True, env=self.env, check=False)

    def test_hash_then_verify(self):
        with open(os.path.join(self.evidence, "a.txt"), "w", encoding="utf-8") as handle:
            handle.write("evidence\n")
        self.assertEqual(self.run_evidence("hash").returncode, 0)
        self.assertTrue(os.path.isfile(os.path.join(self.evidence, "MANIFEST.sha256")))
        self.assertEqual(self.run_evidence("verify").returncode, 0)

    def test_tamper_is_detected(self):
        path = os.path.join(self.evidence, "a.txt")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("original\n")
        self.run_evidence("hash")
        with open(path, "a", encoding="utf-8") as handle:
            handle.write("tampered\n")
        self.assertEqual(self.run_evidence("verify").returncode, 1)

    def test_added_file_is_detected(self):
        with open(os.path.join(self.evidence, "a.txt"), "w", encoding="utf-8") as handle:
            handle.write("one\n")
        self.run_evidence("hash")
        with open(os.path.join(self.evidence, "b.txt"), "w", encoding="utf-8") as handle:
            handle.write("two\n")
        self.assertEqual(self.run_evidence("verify").returncode, 1)

    def test_record_appends_jsonl(self):
        self.assertEqual(self.run_evidence("record", "test.event", "k=v").returncode, 0)
        lines = open(os.path.join(self.evidence, "actions.log"), encoding="utf-8").read()
        payload = json.loads(lines.strip().splitlines()[-1])
        self.assertEqual(payload["event"], "test.event")
        self.assertEqual(payload["k"], "v")


if __name__ == "__main__":
    unittest.main()
