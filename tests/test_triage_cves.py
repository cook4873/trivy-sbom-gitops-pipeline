#!/usr/bin/env python3
import json
import unittest
from pathlib import Path
from scripts.triage_cves import filter_trivy_report

class TestTriageCves(unittest.TestCase):
    def test_filters_unfixed_and_sorts_by_severity(self):
        sample = json.loads(Path("examples/sample-trivy-report.json").read_text(encoding="utf-8"))
        results = filter_trivy_report(sample, {"CRITICAL", "HIGH"})
        self.assertEqual(len(results), 2)
        self.assertEqual(results[0]["cve"], "CVE-2024-5535")
        self.assertEqual(results[0]["severity"], "CRITICAL")
        self.assertEqual(results[1]["cve"], "CVE-2024-2511")

if __name__ == "__main__":
    unittest.main()
