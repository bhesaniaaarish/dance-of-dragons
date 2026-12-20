"""Unit tests for the scope engine and guard (dance-of-dragons-defense)."""
import json
import os
import subprocess
import sys
import tempfile
import textwrap
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, "skills", "dance-of-dragons-defense", "scripts")
sys.path.insert(0, SCRIPTS)

os.environ["SCOPE_NO_YAML"] = "1"   # exercise the built-in parser, not PyYAML
import scope  # noqa: E402

SCOPE_YAML = textwrap.dedent("""
    engagement: test-1
    client: Acme
    internal: true
    allow:
      - host: api.example.test
        ports: [443]
      - cidr: 10.20.0.0/24
        ports: ["22", "8000-8100"]
      - host: "*.staging.example.test"
      - url: https://app.example.test
    deny:
      - cidr: 10.20.0.0/28
      - host: payments.example.test
    windows:
      - days: [mon]
        hours: "09:00-19:00"
    limits:
      max_rps: 5
    contacts:
      primary: soc@example.test
    data:
      retention_days: 30
      note: |
        line one
        line two
""")


def load(text=SCOPE_YAML):
    return scope.Scope(scope.parse_yaml(text), "<test>")


class ParserTest(unittest.TestCase):
    def test_nested_map_and_list(self):
        data = scope.parse_yaml(SCOPE_YAML)
        self.assertEqual(data["engagement"], "test-1")
        self.assertIsInstance(data["allow"], list)
        self.assertEqual(data["allow"][0]["host"], "api.example.test")
        self.assertEqual(data["allow"][1]["ports"], ["22", "8000-8100"])
        self.assertEqual(data["limits"]["max_rps"], 5)

    def test_block_scalar(self):
        data = scope.parse_yaml(SCOPE_YAML)
        self.assertIn("line one", data["data"]["note"])
        self.assertIn("line two", data["data"]["note"])

    def test_inline_list_and_comments(self):
        data = scope.parse_yaml("a: [1, 2, 3]  # trailing\nb: \"x # not a comment\"\n")
        self.assertEqual(data["a"], [1, 2, 3])
        self.assertEqual(data["b"], "x # not a comment")

    def test_tab_indentation_rejected(self):
        with self.assertRaises(scope.ScopeError):
            scope.parse_yaml("a:\n\t- b\n")

    def test_empty_document(self):
        self.assertIsNone(scope.parse_yaml(""))


class MatchTest(unittest.TestCase):
    def setUp(self):
        self.sc = load()

    def allowed(self, target):
        return self.sc.decide(target)["allowed"]

    def test_exact_host(self):
        self.assertTrue(self.allowed("api.example.test"))

    def test_host_with_disallowed_port(self):
        self.assertFalse(self.allowed("api.example.test:8443"))

    def test_cidr_range(self):
        # 10.20.0.40 is inside the allow /24 but outside the deny /28
        self.assertTrue(self.allowed("10.20.0.40:22"))

    def test_deny_beats_allow(self):
        self.assertFalse(self.allowed("10.20.0.5:443"))
        self.assertEqual(self.sc.decide("10.20.0.5")["rule"], "10.20.0.0/28")

    def test_wildcard_matches_subdomain_only(self):
        self.assertTrue(self.allowed("a.staging.example.test"))
        self.assertFalse(self.allowed("staging.example.test"))

    def test_url_entry(self):
        self.assertTrue(self.allowed("https://app.example.test/v1/x"))

    def test_userinfo_and_trailing_dot(self):
        self.assertTrue(self.allowed("https://user:pw@app.example.test/x"))
        self.assertTrue(self.allowed("api.example.test."))

    def test_unknown_host_denied(self):
        decision = self.sc.decide("evil.example.com")
        self.assertFalse(decision["allowed"])
        self.assertIn("no allow rule", decision["reason"])

    def test_port_range(self):
        self.assertTrue(self.allowed("10.20.0.40:8001"))
        self.assertFalse(self.allowed("10.20.0.40:9000"))

    def test_ipv6_literal(self):
        sc = load("allow:\n  - cidr: 2001:db8::/32\n")
        self.assertTrue(sc.decide("[2001:db8::1]:443")["allowed"])


class ValidationTest(unittest.TestCase):
    def test_clean_scope(self):
        errors, _warnings = load().validate()
        self.assertEqual(errors, [])

    def test_wildcard_waiver_rejected(self):
        errors, _ = load("engagement: x\nclient: y\nallow:\n  - host: '*'\n").validate()
        self.assertTrue(any("waiver" in e for e in errors))

    def test_empty_allow_rejected(self):
        errors, _ = load("engagement: x\nclient: y\nallow: []\n").validate()
        self.assertTrue(any("empty" in e for e in errors))

    def test_whole_internet_rejected(self):
        errors, _ = load("engagement: x\nclient: y\nallow:\n  - cidr: 0.0.0.0/0\n").validate()
        self.assertTrue(any("whole internet" in e for e in errors))

    def test_private_range_warns_without_internal(self):
        _errors, warnings = load(
            "engagement: x\nclient: y\nallow:\n  - cidr: 192.168.0.0/16\n").validate()
        self.assertTrue(any("private range" in w for w in warnings))


class CliTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "scope.yaml")
        with open(self.path, "w", encoding="utf-8") as handle:
            handle.write(SCOPE_YAML)

    def tearDown(self):
        self.tmp.cleanup()

    def run_cli(self, *args, stdin=None):
        env = dict(os.environ, SCOPE_NO_YAML="1")
        return subprocess.run(
            [sys.executable, os.path.join(SCRIPTS, "scope.py"), "--scope", self.path, *args],
            input=stdin, capture_output=True, text=True, env=env, check=False)

    def test_validate_ok(self):
        self.assertEqual(self.run_cli("validate").returncode, 0)

    def test_check_allow_and_deny(self):
        self.assertEqual(self.run_cli("check", "api.example.test").returncode, 0)
        self.assertEqual(self.run_cli("check", "nope.example.test").returncode, 10)

    def test_filter_keeps_only_allowed(self):
        result = self.run_cli("filter", stdin="api.example.test\npayments.example.test\n")
        self.assertIn("api.example.test", result.stdout)
        self.assertNotIn("payments.example.test", result.stdout)

    def test_json_output(self):
        result = self.run_cli("--json", "check", "api.example.test")
        payload = json.loads(result.stdout.strip().splitlines()[-1])
        self.assertTrue(payload["allowed"])

    def test_missing_file_exit_code(self):
        result = subprocess.run(
            [sys.executable, os.path.join(SCRIPTS, "scope.py"), "--scope",
             os.path.join(self.tmp.name, "absent.yaml"), "validate"],
            capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode, 12)

    def test_invalid_scope_exit_code(self):
        with open(self.path, "w", encoding="utf-8") as handle:
            handle.write("allow:\n  - host: '*'\n")
        self.assertEqual(self.run_cli("validate").returncode, 11)


if __name__ == "__main__":
    unittest.main()
