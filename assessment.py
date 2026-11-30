"""Shared assessment data and the current preparation flow."""

from dataclasses import dataclass

from input_validation import parse_input
from url_checks import CheckResult, run_checks


@dataclass
class Assessment:
    """Carry parsed input; None means a later result has not been produced."""

    submitted_input: str
    input_type: str
    hostname: str
    check_results: list[CheckResult] | None = None
    reason_codes: list[str] | None = None
    score: int | None = None
    verdict: str | None = None
    registry_status: str | None = None


def prepare_assessment(raw_input: str) -> Assessment:
    """Validate input and run local checks without scoring or a verdict."""
    parsed_input = parse_input(raw_input)
    check_results = run_checks(parsed_input["hostname"], parsed_input["input_type"])
    return Assessment(
        submitted_input=parsed_input["submitted_input"],
        input_type=parsed_input["input_type"],
        hostname=parsed_input["hostname"],
        check_results=check_results,
        reason_codes=[
            result.reason_code for result in check_results if result.status == "triggered"
        ],
    )
