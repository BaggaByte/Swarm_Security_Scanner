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
