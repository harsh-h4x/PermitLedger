import json
import subprocess
import sys
import unittest

from test_core import valid


class CLITests(unittest.TestCase):
    def run_cli(self, records):
        return subprocess.run([sys.executable, "-m", "permitledger.cli", "-", "--format", "json"],
                              input=json.dumps(records), capture_output=True, text=True, check=False)

    def test_cli_consistency_exit_zero(self):
        proc = self.run_cli(valid())
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(json.loads(proc.stdout)["status_counts"]["consistent"], 1)

    def test_cli_findings_exit_one(self):
        proc = self.run_cli(valid()[:2])
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertEqual(json.loads(proc.stdout)["status_counts"]["missing_evidence"], 1)

    def test_cli_invalid_exit_two(self):
        proc = self.run_cli([{"secret": "fictional-sensitive"}])
        self.assertEqual(proc.returncode, 2)
        self.assertNotIn("fictional-sensitive", proc.stderr)
        self.assertEqual(json.loads(proc.stderr)["error"], "unknown_event_kind")
