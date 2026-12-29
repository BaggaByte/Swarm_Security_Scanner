import unittest
from report_counts import counts


class CountTests(unittest.TestCase):
    def test_allowlist(self):
        report = {"version": "2.1.0", "runs": [
            {"results": [{"level": "error", "message": {"text": "private"}}]},
            {"results": [{"locations": ["private"], "ruleId": "private"}]},
        ]}
        summary = counts(report)
        self.assertEqual(summary["results"], 2)
        self.assertEqual(summary["levels"]["unspecified"], 1)
        self.assertEqual(summary["levels"]["error"], 1)
        self.assertNotIn("private", repr(summary))

    def test_invalid_input_cannot_look_like_zero_findings(self):
        for runs in [[], [{}], [{"results": None}], [{"results": [{"level":"private"}]}]]:
            with self.assertRaises(ValueError):
                counts({"version":"2.1.0", "runs":runs})

    def test_explicit_empty_results(self):
        self.assertEqual(counts({"version":"2.1.0", "runs":[{"results":[]}]})["results"], 0)

    def test_partial_execution_never_counts_as_complete(self):
        for run in [{"invocations": [{"executionSuccessful": False}]},
                    {"invocations": [{"executionSuccessful": 1}]},
                    {"invocations": []},
                    {"externalPropertyFileReferences": {"results": [{}]}}]:
            with self.assertRaises(ValueError):
                counts({"version": "2.1.0", "runs": [dict(run, results=[])]})

    def test_duplicate_fields_are_rejected_without_private_output(self):
        import subprocess
        import sys
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "confidential.sarif"
            path.write_text('{"version":"2.1.0","runs":[{"results":[{"message":"private"}],"results":[]}]}')
            result = subprocess.run([sys.executable, "report_counts.py", str(path)],
                                    capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 2)
            self.assertFalse(result.stdout)
            self.assertNotIn("private", result.stderr)
            self.assertNotIn("confidential", result.stderr)
