"""Deterministic offline exercise and export for the existing six-check UI demo."""
import argparse
import json
from pathlib import Path

from app.checks.headers import REF, TYPE
from app.checks.review import review
from app.remediation.rules import recommend
from app.scoring import calculate
from examples.pages import NOW, URL, examples, sample

DESTINATION = Path(__file__).resolve().parents[2] / "frontend/src/demo/assessment.json"


def demo_findings():
    # The UI fixture has separate cookie attribute checks and a combined TLS
    # check. These six synthetic records reproduce its original breakdown.
    page = sample()
    page.headers.pop(TYPE)
    core = review(URL, page, now=NOW)
    rows = {item.name: item for item in core.findings}
    cookie = rows["Cookie Secure attribute"]
    findings = [
        rows["Certificate validity"],
        rows[TYPE].model_copy(update={"status": "attention"}),
        rows[REF],
        cookie.model_copy(update={"name": "SameSite", "status": "warning", "evidence": "SameSite absent"}),
        cookie.model_copy(update={"name": "Secure", "evidence": "Secure present"}),
        rows["Mixed content"],
    ]
    return findings


def demo_data():
    findings = demo_findings()
    return {
        "score": calculate(findings).model_dump(),
        "recommendations": {item.id: item.model_dump() for item in recommend(findings)},
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--export", action="store_true", help="Regenerate the static UI fixture")
    args = parser.parse_args()
    data = demo_data()
    if args.export:
        DESTINATION.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    print("FICTIONAL EXAMPLES | NO NETWORK REQUESTS")
    print("Dashboard sample:", data["score"]["value"], data["score"]["rating"])
    for name, page in examples().items():
        findings = review(URL, page, now=NOW).findings
        score = calculate(findings)
        print(f"\n{name} | {score.value if score.value is not None else 'N/A'} | {score.rating}")
        print(f"  Scoring coverage: {score.evaluated}/{score.applicable} ({score.coverage_percent}%)")
        for item in score.breakdown:
            points = item.earned if item.evaluated else (item.note or "not checked")
            print(f"  {item.category}: {item.passed}/{item.evaluated} passed, points: {points}")
        for action in recommend(findings):
            print(f"  [{action.priority}] {action.title} - {action.solution}")
    print("\nSample for staging only | Nginx")
    print(data["recommendations"]["mime"]["examples"]["Nginx"]["code"])


if __name__ == "__main__":
    main()
