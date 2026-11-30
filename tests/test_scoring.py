"""Approved provisional weights, thresholds and duplicate handling."""

import unittest

from scoring import score_reasons


class ScoringTests(unittest.TestCase):
    def test_all_indicator_combinations_and_verdict_boundaries(self):
        cases = [
            ([], 0, "No suspicious indicators detected"),
            (["HTTP_SCHEME"], 1, "Suspicious"),
            (["HOSTNAME_HAS_HYPHEN"], 1, "Suspicious"),
            (["MANY_HOSTNAME_LABELS"], 2, "Suspicious"),
            (["HTTP_SCHEME", "HOSTNAME_HAS_HYPHEN"], 2, "Suspicious"),
            (["HTTP_SCHEME", "MANY_HOSTNAME_LABELS"], 3, "Likely phishing"),
            (["HOSTNAME_HAS_HYPHEN", "MANY_HOSTNAME_LABELS"], 3, "Likely phishing"),
            (["HTTP_SCHEME", "HOSTNAME_HAS_HYPHEN", "MANY_HOSTNAME_LABELS"], 4, "Likely phishing"),
        ]
        for codes, expected_score, expected_verdict in cases:
            with self.subTest(codes=codes):
                score, verdict, contributions = score_reasons(codes)
                self.assertEqual(score, expected_score)
                self.assertEqual(verdict, expected_verdict)
                self.assertEqual(sum(contributions.values()), expected_score)
                self.assertEqual(set(contributions), set(codes))

    def test_duplicate_codes_only_contribute_once(self):
        score, verdict, contributions = score_reasons([
            "HTTP_SCHEME", "HTTP_SCHEME", "MANY_HOSTNAME_LABELS", "MANY_HOSTNAME_LABELS",
        ])
        self.assertEqual(score, 3)
        self.assertEqual(verdict, "Likely phishing")
        self.assertEqual(contributions, {"HTTP_SCHEME": 1, "MANY_HOSTNAME_LABELS": 2})

    def test_order_does_not_change_score_or_verdict(self):
        codes = ["HTTP_SCHEME", "HOSTNAME_HAS_HYPHEN", "MANY_HOSTNAME_LABELS"]
        self.assertEqual(score_reasons(codes), score_reasons(list(reversed(codes))))

    def test_unknown_codes_are_not_silently_ignored(self):
        with self.assertRaisesRegex(ValueError, "Unknown scoring reason code"):
            score_reasons(["UNKNOWN"])

    def test_scoring_does_not_modify_input(self):
        codes = ["HTTP_SCHEME", "HTTP_SCHEME"]
        score_reasons(codes)
        self.assertEqual(codes, ["HTTP_SCHEME", "HTTP_SCHEME"])


if __name__ == "__main__":
    unittest.main()
