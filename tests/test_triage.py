"""Unit tests for crash triage (dance-of-dragons-forge)."""
import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, "skills", "dance-of-dragons-forge", "scripts")
TRIAGE = os.path.join(SCRIPTS, "triage.py")

CRASH_A = """==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x60200000eff1
    #0 0x4f3a1b in parse_record /src/parse.c:142:9
    #1 0x4f3c02 in parse_document /src/parse.c:88:5
    #2 0x5a0c11 in libFuzzer /lib/libFuzzer.a:0
"""

CRASH_A_DIFFERENT_ADDRESSES = CRASH_A.replace("0x4f3a1b", "0xdeadbe").replace(
    "0x60200000eff1", "0x1")

CRASH_B = """==2==ERROR: AddressSanitizer: use-after-free on address 0x1
    #0 0xaaa in free_record /src/record.c:33:2
    #1 0xbbb in parse_document /src/parse.c:90:3
"""


class TriageTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, name, text):
        path = os.path.join(self.dir, name)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)
        return path

    def run_triage(self, *args):
        result = subprocess.run([sys.executable, TRIAGE, *args],
                                capture_output=True, text=True, check=False)
        return result

    def test_addresses_do_not_split_a_group(self):
        self.write("a1", CRASH_A)
        self.write("a2", CRASH_A_DIFFERENT_ADDRESSES)
        result = self.run_triage(self.dir, "--json")
        self.assertEqual(result.returncode, 0)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["groups"], 1)
        self.assertEqual(payload["crashes"][0]["count"], 2)

    def test_distinct_bugs_are_separate_groups(self):
        self.write("a1", CRASH_A)
        self.write("b1", CRASH_B)
        payload = json.loads(self.run_triage(self.dir, "--json").stdout)
        self.assertEqual(payload["groups"], 2)

    def test_classification(self):
        self.write("a1", CRASH_A)
        self.write("b1", CRASH_B)
        payload = json.loads(self.run_triage(self.dir, "--json").stdout)
        classes = sorted(c["class"] for c in payload["crashes"])
        self.assertEqual(classes, ["heap-overflow", "use-after-free"])

    def test_ranking_puts_the_most_frequent_first(self):
        self.write("a1", CRASH_A)
        self.write("a2", CRASH_A_DIFFERENT_ADDRESSES)
        self.write("a3", CRASH_A.replace("142", "142"))
        self.write("b1", CRASH_B)
        payload = json.loads(self.run_triage(self.dir, "--json").stdout)
        self.assertEqual(payload["crashes"][0]["count"], 3)

    def test_records_written(self):
        self.write("a1", CRASH_A)
        out = os.path.join(self.dir, "records")
        result = self.run_triage(self.dir, "--record", out, "--commit", "abc123")
        self.assertEqual(result.returncode, 0)
        files = [f for f in os.listdir(out) if f.endswith(".json")]
        self.assertEqual(len(files), 1)
        record = json.load(open(os.path.join(out, files[0]), encoding="utf-8"))
        for key in ("id", "commit", "sanitizer", "frames", "group", "status"):
            self.assertIn(key, record)
        self.assertEqual(record["commit"], "abc123")

    def test_empty_directory(self):
        self.assertEqual(self.run_triage(self.dir).returncode, 3)

    def test_unparsable_report_still_groups(self):
        self.write("x", "segmentation fault, no stack\n")
        payload = json.loads(self.run_triage(self.dir, "--json").stdout)
        self.assertEqual(payload["groups"], 1)


if __name__ == "__main__":
    unittest.main()
