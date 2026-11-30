"""Provisional scoring model approved for development, not a probability.

Each triggered code contributes once: HTTP=1, hyphen=1, many labels=2.
Totals: 0 => no indicators, 1-2 => suspicious, 3-4 => likely phishing.
Weights and thresholds have not been validated against evaluation data.
These weak indicators can also occur in legitimate inputs.
"""

POINTS = {
    "HTTP_SCHEME": 1,
    "HOSTNAME_HAS_HYPHEN": 1,
    "MANY_HOSTNAME_LABELS": 2,
}
MAX_SCORE = sum(POINTS.values())


def score_reasons(reason_codes: list[str]) -> tuple[int, str, dict[str, int]]:
    """Return the total, verdict and contributions, counting each code once."""
    contributions = {}
    for code in reason_codes:
        if code not in POINTS:
            raise ValueError(f"Unknown scoring reason code: {code}")
        contributions[code] = POINTS[code]

    score = sum(contributions.values())
    if score == 0:
        verdict = "No suspicious indicators detected"
    elif score <= 2:
        verdict = "Suspicious"
    else:
        verdict = "Likely phishing"
    return score, verdict, contributions
