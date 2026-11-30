from assessment import prepare_assessment
from scoring import MAX_SCORE


def main():
    print("Phishing Assessment Prototype\n")
    try:
        supplied_input = input("Enter a URL or domain: ")
    except (EOFError, KeyboardInterrupt):
        print("\nInput cancelled. Exiting.")
        return

    try:
        assessment = prepare_assessment(supplied_input)
    except ValueError as error:
        print(error)
        return

    print(f"\nInput:     {assessment.submitted_input}")
    print(f"Hostname:  {assessment.hostname}")
    print(f"Type:      {assessment.input_type}")

    check_names = {
        "HTTP_SCHEME": "HTTP scheme",
        "HOSTNAME_HAS_HYPHEN": "Hyphen in hostname",
        "MANY_HOSTNAME_LABELS": "Five or more hostname labels",
    }
    print("\nCHECKS")
    for result in assessment.check_results:
        status = f"[{result.status.capitalize()}]"
        name = check_names[result.reason_code]
        points = assessment.score_contributions.get(result.reason_code, 0)
        contribution = f"+{points}" if points else ""
        print(f"{status:<17}{name:<32}{contribution}")

    print("\nRESULT")
    print(f"Score:    {assessment.score} / {MAX_SCORE}")
    print(f"Verdict:  {assessment.verdict}")
    print("\nReasons:")
    if assessment.reason_codes:
        for result in assessment.check_results:
            if result.status == "triggered":
                print(f"- {result.reason_code}: {result.explanation}")
    else:
        print("- None of these three indicators were triggered.")
    print("\nExperimental score, not a probability.")
    print("These indicators also occur in legitimate inputs.")
    print("The verdict does not establish phishing or safety.")


if __name__ == "__main__":
    main()
