"""Behaviour and applicability of the approved experimental indicators."""

import unittest

from assessment import prepare_assessment


class UrlCheckTests(unittest.TestCase):
    def results_for(self, supplied):
        return {
            result.reason_code: result
            for result in prepare_assessment(supplied).check_results
        }

    def test_http_scheme_applicability(self):
        for supplied, expected in (
            ("HTTP://example.com", "triggered"),
            ("https://example.com", "not triggered"),
            ("example.com", "not applicable"),
        ):
            with self.subTest(supplied=supplied):
                self.assertEqual(self.results_for(supplied)["HTTP_SCHEME"].status, expected)

    def test_hostname_hyphens_for_domain_and_url(self):
        for supplied in ("my-domain.example", "https://my-domain.example"):
            with self.subTest(supplied=supplied):
                self.assertEqual(self.results_for(supplied)["HOSTNAME_HAS_HYPHEN"].status, "triggered")

    def test_path_query_and_fragment_do_not_trigger_hostname_checks(self):
        results = self.results_for("https://example.com/a-b.c.d.e?x=my-domain.example#x-y.z")
        self.assertEqual(results["HOSTNAME_HAS_HYPHEN"].status, "not triggered")
        self.assertEqual(results["MANY_HOSTNAME_LABELS"].status, "not triggered")

    def test_label_threshold_boundaries_for_domains_and_urls(self):
        for count, expected in ((4, "not triggered"), (5, "triggered"), (6, "triggered")):
            hostname = ".".join(["a"] * (count - 1) + ["example"])
            for prefix in ("", "https://"):
                with self.subTest(count=count, prefix=prefix):
                    result = self.results_for(prefix + hostname)["MANY_HOSTNAME_LABELS"]
                    self.assertEqual(result.status, expected)
                    self.assertIn(f"{count} labels", result.explanation)

    def test_repeated_features_produce_one_reason_per_check(self):
        assessment = prepare_assessment("https://my--domain.a.b.c.d.example")
        self.assertEqual(assessment.reason_codes, ["HOSTNAME_HAS_HYPHEN", "MANY_HOSTNAME_LABELS"])

    def test_no_triggers_produces_zero_indicator_verdict(self):
        assessment = prepare_assessment("https://example.com")
        self.assertEqual(assessment.reason_codes, [])
        self.assertEqual(assessment.score, 0)
        self.assertEqual(assessment.verdict, "No suspicious indicators detected")

    def test_repeated_assessments_are_consistent_and_independent(self):
        first = prepare_assessment("http://my-domain.example")
        second = prepare_assessment("http://my-domain.example")
        self.assertEqual(first, second)
        first.reason_codes.append("TEST_ONLY")
        self.assertNotIn("TEST_ONLY", second.reason_codes)


if __name__ == "__main__":
    unittest.main()
