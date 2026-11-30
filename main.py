from assessment import prepare_assessment


def main():
    print("Phishing Assessment Prototype")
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

    print("\nInput accepted.")
    print(f"Input type: {assessment.input_type}")
    print(f"Hostname: {assessment.hostname}")
    print("\nThis confirms supported syntax only.")
    print("\nLocal indicator checks:")
    for result in assessment.check_results:
        print(f"{result.reason_code}: {result.status}")
        print(f"  {result.explanation}")
    if not assessment.reason_codes:
        print("None of these three indicators were triggered.")
    print("\nThese experimental indicators do not establish phishing or safety.")
    print("Scoring and phishing verdicts are not implemented yet.")


if __name__ == "__main__":
    main()
