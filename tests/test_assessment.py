"""Tests for preparation without premature assessment results."""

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
        self.assertIsNone(assessment.score)
        self.assertIsNone(assessment.verdict)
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
        self.assertIn("Hostname: example.com", displayed)
        self.assertIn("Scoring and phishing verdicts are not implemented yet.", displayed)
        for label in ("Score:", "Verdict:", "Registry status:", ": None"):
            self.assertNotIn(label, displayed)

    def test_triggered_reasons_are_populated_in_order(self):
        assessment = prepare_assessment("http://a.b.c.my-domain.example/Path")
        self.assertEqual(assessment.reason_codes, [
            "HTTP_SCHEME", "HOSTNAME_HAS_HYPHEN", "MANY_HOSTNAME_LABELS",
        ])
        self.assertIsNone(assessment.score)
        self.assertIsNone(assessment.verdict)

    def test_cli_displays_check_statuses_and_explanations(self):
        output = io.StringIO()
        with patch("builtins.input", return_value="http://my-domain.example"):
            with contextlib.redirect_stdout(output):
                main.main()
        displayed = output.getvalue()
        self.assertIn("HTTP_SCHEME: triggered", displayed)
        self.assertIn("HOSTNAME_HAS_HYPHEN: triggered", displayed)
        self.assertIn("MANY_HOSTNAME_LABELS: not triggered", displayed)
        self.assertIn("legitimate hostnames can also contain hyphens", displayed)


if __name__ == "__main__":
    unittest.main()
