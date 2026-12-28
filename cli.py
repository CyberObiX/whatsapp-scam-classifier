"""Command-line interface for the WhatsApp Scam Classifier.

Usage:
    python cli.py --example
    python cli.py --message "CONGRATULATIONS! You won ..."
    python cli.py --interactive
    python cli.py --example --json

Run without arguments to be prompted interactively: paste a
message, get a verdict, repeat until you enter a blank line.

All demo messages are fictional DEMO data. This tool is rule-based
heuristics only — it cannot guarantee a message is safe, and a
LIKELY LEGIT verdict is not proof that a message is genuine.
"""

from __future__ import annotations

import argparse
import json
import sys

from checker import DEMO_MESSAGES, Report, classify, classify_all_demos


def _print_report(report: Report, label: str | None = None) -> None:
    if label:
        print(f"\n{label}")
    print(f"Message: {report.message}")
    print(f"Score: {report.score}/100 — {report.verdict}")
    print("=" * 64)
    if not report.findings:
        print("No scam patterns found.")
    else:
        for finding in report.findings:
            print(f"[{finding.points:>2} pts] {finding.check}")
            print(f"         {finding.detail}")
    print("\nWhat to do:")
    for tip in report.advice:
        print(f"  - {tip}")


def _report_json(report: Report, label: str | None = None) -> dict:
    data = {
        "message": report.message,
        "score": report.score,
        "verdict": report.verdict,
        "findings": [
            {"check": f.check, "points": f.points, "detail": f.detail}
            for f in report.findings
        ],
        "advice": report.advice,
        "demo": True,
    }
    if label is not None:
        data["label"] = label
    return data


def _example(as_json: bool) -> int:
    reports = classify_all_demos()
    if as_json:
        print(json.dumps(
            [_report_json(report, demo["label"])
             for report, demo in zip(reports, DEMO_MESSAGES)],
            indent=2,
        ))
        return 0
    print("WhatsApp Scam Classifier — DEMO examples")
    print("Every message below is fictional DEMO data, invented for")
    print("this project. No real company, bank, person or")
    print("organisation is named as a scammer.")
    for report, demo in zip(reports, DEMO_MESSAGES):
        _print_report(report, label=demo["label"])
    print("\nDEMO summary:")
    for report, demo in zip(reports, DEMO_MESSAGES):
        print(f"  {report.score:>3}/100 {report.verdict:<12} "
              f"{demo['label']}")
    return 0


def _interactive() -> int:
    print("WhatsApp Scam Classifier — paste a message to check it.")
    print("All checks run on this computer; nothing you paste is")
    print("sent anywhere. Enter a blank line to quit.\n")
    while True:
        try:
            message = input("Paste a message: ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nGoodbye.")
            return 0
        if not message:
            print("Goodbye.")
            return 0
        _print_report(classify(message))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Classify a pasted WhatsApp message for scam "
                    "patterns. Rule-based heuristics only — it cannot "
                    "guarantee a message is safe."
    )
    parser.add_argument("--message",
                        help="The message to classify (in quotes)")
    parser.add_argument("--example", action="store_true",
                        help="Classify all built-in fictional DEMO "
                             "example messages")
    parser.add_argument("--interactive", action="store_true",
                        help="Paste messages interactively")
    parser.add_argument("--json", action="store_true",
                        help="Print the result as JSON")
    args = parser.parse_args(argv)

    if args.example:
        return _example(args.json)
    if args.interactive or (len(sys.argv) == 1 and not args.message):
        return _interactive()

    report = classify(args.message or "")
    if args.json:
        print(json.dumps(_report_json(report), indent=2))
    else:
        _print_report(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
