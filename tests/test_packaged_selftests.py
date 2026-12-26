"""Packaged skill selftests must pass on a fresh clone.

Scripts are invoked through their interpreter (bash/python3) so the
executable bit is not required. Author: Aarish Bhesania.
"""
import os
import subprocess
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PKG = os.path.join(ROOT, "skills", "dance-of-dragons")


def run(argv):
    return subprocess.run(
        argv, cwd=ROOT, capture_output=True, text=True, timeout=600
    )


class PackagedSelftests(unittest.TestCase):
    def check(self, argv, expect=None):
        result = run(argv)
        self.assertEqual(
            result.returncode,
            0,
            result.stdout[-3000:] + result.stderr[-1000:],
        )
        if expect:
            self.assertIn(expect, result.stdout)
        else:
            self.assertRegex(result.stdout, r"\d+ passed, 0 failed")

    def test_defense(self):
        result = run(
            ["bash", os.path.join(PKG, "scripts/defense/selftest.sh")]
        )
        self.assertEqual(
            result.returncode,
            0,
            "DEFENSE: " + result.stdout[-3000:] + result.stderr[-1000:],
        )

    def test_forge(self):
        result = run(
            ["bash", os.path.join(PKG, "scripts/forge/selftest.sh")]
        )
        self.assertEqual(
            result.returncode,
            0,
            "FORGE: " + result.stdout[-3000:] + result.stderr[-1000:],
        )

    def test_toolchain(self):
        self.check(
            ["bash", os.path.join(PKG, "scripts/toolchain/selftest.sh")],
            "28 passed, 0 failed",
        )

    def test_hunt(self):
        result = run(
            ["python3", os.path.join(PKG, "hunt/scripts/selftest.py")]
        )
        self.assertEqual(
            result.returncode,
            0,
            result.stdout[-3000:] + result.stderr[-1000:],
        )

    def test_super_army_gate_blank_matrix(self):
        result = run(
            [
                "python3",
                os.path.join(PKG, "hunt/scripts/super-army-gate.py"),
                os.path.join(PKG, "hunt/assets/super-army-matrix.csv"),
            ]
        )
        self.assertEqual(result.returncode, 1, result.stdout[-2000:])
        self.assertIn("INCOMPLETE", result.stdout)


if __name__ == "__main__":
    unittest.main()
