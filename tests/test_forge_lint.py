"""Unit tests for harness-lint (dance-of-dragons-forge)."""
import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, "skills", "dance-of-dragons-forge", "scripts")
LINT = os.path.join(SCRIPTS, "harness-lint.py")
ASSETS = os.path.join(ROOT, "skills", "dance-of-dragons-forge", "assets", "templates")

GOOD_C = """#include <stddef.h>
#include <stdint.h>
int parse_document(const uint8_t *data, size_t size);
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8 || size > (1u << 20)) return 0;
    parse_document(data, size);
    return 0;
}
"""

BAD_C = """#include <stdlib.h>
#include <time.h>
int LLVMFuzzerTestOneInput(const unsigned char *data, unsigned int size) {
    srand(time(NULL));
    char buf[16];
    strcpy(buf, (const char *)data);
    if (rand() % 2) exit(1);
    return 0;
}
"""

NO_GUARD_C = """#include <stdint.h>
#include <stddef.h>
int parse_document(const uint8_t *data, size_t size);
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    parse_document(data, size);
    return 0;
}
"""

NO_ENTRY_C = """#include <stdint.h>
int helper(const uint8_t *data, size_t size) { return (int)(size > 0); }
"""


class LintTest(unittest.TestCase):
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

    def run_lint(self, *args):
        return subprocess.run([sys.executable, LINT, *args],
                              capture_output=True, text=True, check=False)

    def rules(self, path):
        result = self.run_lint(path, "--json", "--severity", "info")
        return {f["rule"] for f in json.loads(result.stdout)["findings"]}

    def test_clean_harness_passes(self):
        path = self.write("good.c", GOOD_C)
        self.assertEqual(self.run_lint(path).returncode, 0)

    def test_determinism_and_safety_flagged(self):
        path = self.write("bad.c", BAD_C)
        self.assertEqual(self.run_lint(path).returncode, 1)
        found = self.rules(path)
        for rule in ("determinism-clock", "determinism-rng", "safety-unbounded-copy"):
            self.assertIn(rule, found)

    def test_missing_size_guard_flagged(self):
        path = self.write("noguard.c", NO_GUARD_C)
        self.assertIn("shape-no-size-guard", self.rules(path))

    def test_missing_entry_point_flagged(self):
        path = self.write("noentry.c", NO_ENTRY_C)
        self.assertIn("shape-no-entry", self.rules(path))

    def test_templates_lint_clean(self):
        for name in sorted(os.listdir(ASSETS)):
            if not name.endswith((".c", ".cpp")):
                continue
            path = os.path.join(ASSETS, name)
            text = open(path, encoding="utf-8").read()
            text = text.replace("{{NAME}}", "thing").replace("{{TARGET}}", "thing")
            target = self.write("t_" + name, text)
            result = self.run_lint(target, "--quiet")
            self.assertEqual(result.returncode, 0, f"{name}: {result.stdout}")

    def test_list_rules(self):
        result = self.run_lint("--list-rules")
        self.assertEqual(result.returncode, 0)
        self.assertIn("determinism-clock", result.stdout)

    def test_no_files_is_usage_error(self):
        self.assertEqual(self.run_lint().returncode, 2)


if __name__ == "__main__":
    unittest.main()
