import unittest
import json
import subprocess
import sys
import tempfile
import os
from pathlib import Path
from openclaw_preflight import redact_secrets, validate_schema

class TestOpenClawPreflight(unittest.TestCase):
    def setUp(self):
        self.base_dir = Path(__file__).parent.parent.resolve()
        self.cli_path = self.base_dir / "openclaw_preflight.py"
        self.fixtures_dir = self.base_dir / "fixtures"

    def test_deep_redaction(self):
        # Test mixed-case keys, nested lists, Bearer/sk/PEM patterns
        data = {
            "pAsSwOrD": "mysecret",
            "nested": {
                "list_of_secrets": [
                    "Bearer token123",
                    "sk-apikey456",
                    "-----BEGIN RSA PRIVATE KEY-----"
                ]
            },
            "normal": "value"
        }
        redacted = redact_secrets(data)
        self.assertEqual(redacted["pAsSwOrD"], "[REDACTED]")
        self.assertEqual(redacted["nested"]["list_of_secrets"][0], "[REDACTED]")
        self.assertEqual(redacted["nested"]["list_of_secrets"][1], "[REDACTED]")
        self.assertEqual(redacted["nested"]["list_of_secrets"][2], "[REDACTED]")
        self.assertEqual(redacted["normal"], "value")

    def test_path_boundary_enforcement(self):
        # Ensure outside paths are rejected
        with tempfile.TemporaryDirectory() as temp_dir:
            cmd = [sys.executable, str(self.cli_path), "--input", str(self.fixtures_dir / "good_local.json"), "--out-dir", temp_dir]
            result = subprocess.run(cmd, capture_output=True, text=True)
            self.assertEqual(result.returncode, 3)
            self.assertIn("out of bounds", result.stderr)

    def test_overwrite_prevention(self):
        out_dir = self.base_dir / "output"
        out_dir.mkdir(exist_ok=True)
        # Touch a file so it's not empty
        (out_dir / "report.json").touch()

        cmd = [sys.executable, str(self.cli_path), "--input", str(self.fixtures_dir / "good_local.json"), "--out-dir", str(out_dir)]
        result = subprocess.run(cmd, capture_output=True, text=True)
        self.assertEqual(result.returncode, 3)
        self.assertIn("overwrite", result.stderr)

        # Test with force
        cmd = [sys.executable, str(self.cli_path), "--input", str(self.fixtures_dir / "good_local.json"), "--out-dir", str(out_dir), "--force"]
        result = subprocess.run(cmd, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0)

    def test_malformed_input(self):
        out_dir = self.base_dir / "output"
        cmd = [sys.executable, str(self.cli_path), "--input", str(self.fixtures_dir / "malformed_input.json"), "--out-dir", str(out_dir), "--force"]
        result = subprocess.run(cmd, capture_output=True, text=True)
        self.assertEqual(result.returncode, 3)
        self.assertIn("Schema Validation Error", result.stderr)

    def test_secret_absence_in_stdout(self):
        out_dir = self.base_dir / "output"
        cmd = [sys.executable, str(self.cli_path), "--input", str(self.fixtures_dir / "secret_redaction.json"), "--out-dir", str(out_dir), "--force"]
        result = subprocess.run(cmd, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0)

        self.assertNotIn("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9", result.stdout)
        self.assertNotIn("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9", result.stderr)
        self.assertNotIn("sk-abc123def456ghi789jkl", result.stdout)
        self.assertNotIn("sk-abc123def456ghi789jkl", result.stderr)

        with open(out_dir / "report.json", 'r', encoding='utf-8') as f:
            content = f.read()
            self.assertNotIn("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9", content)
            self.assertNotIn("sk-abc123def456ghi789jkl", content)

        with open(out_dir / "report.md", 'r', encoding='utf-8') as f:
            content = f.read()
            self.assertNotIn("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9", content)
            self.assertNotIn("sk-abc123def456ghi789jkl", content)

if __name__ == '__main__':
    unittest.main()
