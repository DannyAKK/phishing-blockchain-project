"""Experimental local indicators, not validated phishing classifications.

HTTP use and hostname hyphens also occur in legitimate inputs. Five labels
is a provisional development threshold, not a measured detection boundary.
Label counting does not identify registered domains or impersonation.
"""

from dataclasses import dataclass


MANY_LABELS_THRESHOLD = 5


@dataclass
class CheckResult:
    """Explain a triggered, not triggered or not applicable check."""

    reason_code: str
    status: str
    explanation: str


def run_checks(hostname: str, input_type: str) -> list[CheckResult]:
    """Apply the three approved checks to already validated input."""
    if input_type == "Domain":
        http_result = CheckResult(
            "HTTP_SCHEME", "not applicable", "A bare domain has no submitted URL scheme."
        )
    elif input_type == "HTTP URL":
        http_result = CheckResult(
            "HTTP_SCHEME", "triggered",
            "The submitted URL uses HTTP; HTTP use alone does not establish phishing.",
        )
    else:
        http_result = CheckResult(
            "HTTP_SCHEME", "not triggered",
            "The submitted URL uses HTTPS; HTTPS does not establish safety.",
        )

    has_hyphen = "-" in hostname
    label_count = len(hostname.split("."))
    return [
        http_result,
        CheckResult(
            "HOSTNAME_HAS_HYPHEN",
            "triggered" if has_hyphen else "not triggered",
            "The hostname contains a hyphen; legitimate hostnames can also contain hyphens."
            if has_hyphen else "The hostname contains no hyphens.",
        ),
        CheckResult(
            "MANY_HOSTNAME_LABELS",
            "triggered" if label_count >= MANY_LABELS_THRESHOLD else "not triggered",
            f"The hostname has {label_count} labels; the provisional threshold is "
            f"{MANY_LABELS_THRESHOLD}. Label count alone does not establish impersonation.",
        ),
    ]
