"""Tests for validation, checks, scoring and CLI integration."""

import contextlib
import io
import unittest
from unittest.mock import patch

import main
from assessment import prepare_assessment


class AssessmentTests(unittest.TestCase):
    def test_preparation_preserves_input_and_normalises_hostname(self):
        assessment = prepare_assessment("  https://Example.com/Login?Ref=Test  ")
        self.assertEqual(assessment.submitted_input, "https://Example.com/Login?Ref=Test")
        self.assertEqual(assessment.input_type, "HTTPS URL")
        self.assertEqual(assessment.hostname, "example.com")

    def test_bare_domain_remains_bare(self):
        assessment = prepare_assessment("Example.com")
        self.assertEqual(assessment.submitted_input, "Example.com")
        self.assertEqual(assessment.input_type, "Domain")
        self.assertEqual(assessment.hostname, "example.com")

    def test_unperformed_results_are_unset(self):
        assessment = prepare_assessment("example.com")
        self.assertEqual(assessment.reason_codes, [])
        self.assertEqual(len(assessment.check_results), 3)
        self.assertEqual(assessment.score, 0)
        self.assertEqual(assessment.verdict, "No suspicious indicators detected")
        self.assertEqual(assessment.score_contributions, {})
        self.assertIsNone(assessment.registry_status)

    def test_invalid_input_does_not_produce_assessment(self):
        for supplied in ("", "example..com", "ftp://example.com", "\texample.com"):
            with self.subTest(supplied=supplied):
                with self.assertRaises(ValueError):
                    prepare_assessment(supplied)

    def test_cli_does_not_display_unperformed_results(self):
        output = io.StringIO()
        with patch("builtins.input", return_value="example.com"):
            with contextlib.redirect_stdout(output):
                main.main()
        displayed = output.getvalue()
        self.assertIn("Hostname:  example.com", displayed)
        self.assertIn("Score:    0 / 4", displayed)
        self.assertIn("Verdict:  No suspicious indicators detected", displayed)
        self.assertIn("Experimental score, not a probability.", displayed)
        self.assertIn("[Not applicable] HTTP scheme", displayed)
        self.assertIn("- None of these three indicators were triggered.", displayed)
        for label in ("Registry status:", ": None"):
            self.assertNotIn(label, displayed)

    def test_triggered_reasons_are_populated_in_order(self):
        assessment = prepare_assessment("http://a.b.c.my-domain.example/Path")
        self.assertEqual(assessment.reason_codes, [
            "HTTP_SCHEME", "HOSTNAME_HAS_HYPHEN", "MANY_HOSTNAME_LABELS",
        ])
        self.assertEqual(assessment.score, 4)
        self.assertEqual(assessment.verdict, "Likely phishing")

    def test_cli_displays_check_statuses_and_explanations(self):
        output = io.StringIO()
        with patch("builtins.input", return_value="http://my-domain.example"):
            with contextlib.redirect_stdout(output):
                main.main()
        displayed = output.getvalue()
        self.assertRegex(displayed, r"\[Triggered\]\s+HTTP scheme\s+\+1")
        self.assertRegex(displayed, r"\[Triggered\]\s+Hyphen in hostname\s+\+1")
        self.assertRegex(displayed, r"\[Not triggered\]\s+Five or more hostname labels")
        self.assertIn("legitimate hostnames can also contain hyphens", displayed)
        self.assertIn("Score:    2 / 4", displayed)
        self.assertIn("Verdict:  Suspicious", displayed)
        self.assertIn("- HTTP_SCHEME:", displayed)
        self.assertIn("- HOSTNAME_HAS_HYPHEN:", displayed)
        self.assertNotIn("- MANY_HOSTNAME_LABELS:", displayed)

    def test_domain_not_applicable_check_does_not_score(self):
        assessment = prepare_assessment("my-domain.example")
        self.assertEqual(assessment.score_contributions, {"HOSTNAME_HAS_HYPHEN": 1})
        self.assertEqual(assessment.score, 1)
        self.assertEqual(assessment.verdict, "Suspicious")

    def test_many_labels_with_http_reaches_three_point_boundary(self):
        assessment = prepare_assessment("http://a.b.c.example.com")
        self.assertEqual(assessment.score, 3)
        self.assertEqual(assessment.verdict, "Likely phishing")


if __name__ == "__main__":
    unittest.main()
