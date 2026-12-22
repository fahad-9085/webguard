"""Export fictional fixtures only. Real downloads are built in memory."""
import argparse
from datetime import datetime

from app.clock import UTC
from pathlib import Path

from app.checks.review import review
from app.optional.page import Declaration, Technology, Privacy, Performance
from app.optional.reputation import Reputation
from app.optional.review import Assessment, OptionalReport
from app.remediation.rules import recommend
from app.reports.pdf import render_pdf
from app.reports.store import Snapshot
from app.scoring import calculate
from examples.pages import NOW, URL, examples, sample
from examples.scoring import demo_findings


def fixture(name):
    extra = OptionalReport()
    if name in {"sample", "warning"}:
        when = datetime(2026, 12, 16, 9, 42, tzinfo=UTC)
        core = review(URL, sample(), now=when)
        core.duration_ms = 320
        core.certificate.valid_until = datetime(2027, 3, 14, tzinfo=UTC)
        core.certificate.days_remaining = (core.certificate.valid_until - when).days
        rows = demo_findings()
        rows[0] = rows[0].model_copy(update={"evidence": "Hostname and chain verified. Expires 14 Mar 2027."})
        core.findings = [core.findings[0], *rows]
        # Fictional exposure outcomes for the sample PDFs. The TLS
        # version shown is the negotiated TLS 1.3 from the sample page.
        from app.checks.exposure import PATHS
        from app.checks.models import ExposureResult
        core.exposure = [ExposureResult(path=path, state="not_found", status=404,
                                        content_type="text/html",
                                        detail="Not exposed (HTTP 404, text/html)")
                         for path, _, _ in PATHS]
        extra.technology_overview = Technology(declarations=[Declaration(name="Bootstrap")],
                                               detail="Declared CSS library")
        extra.privacy_review = Privacy(external_count=2, scripts=[], stylesheets=["styles.example"],
                                       images=["images.example"], font_providers=[])
        extra.performance_summary = Performance(initial_response_ms=320, html_bytes=49152,
                                                  css_references=2, javascript_references=3,
                                                  image_references=7, redirects=0)
        if name == "warning":
            extra.reputation_check = Reputation(state="Potential threat reported",
                detail="Simulated match. No provider contacted.", categories=("Possible phishing (fictional)",))
        else:
            extra.reputation_check = Reputation(state="Check unavailable", detail="Simulated provider timeout.")
    else:
        key = {"limited": "Limited information", "headers": "Missing headers"}[name]
        core = review(URL, examples()[key], now=NOW)
    result = Assessment(core=core, optional=extra, score=calculate(core.findings),
                        recommendations=recommend(core.findings))
    return Snapshot(result, 2400 if name in {"sample", "warning"} else 125, "WG-DEMO-" + name.upper(), True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, default=Path("sample-reports"))
    parser.add_argument("--web", action="store_true", help="Rebuild the two offline sample downloads")
    args = parser.parse_args()
    folder = Path(__file__).resolve().parents[2] / "frontend/public" if args.web else args.output
    folder.mkdir(parents=True, exist_ok=True)
    for name in (["sample", "warning"] if args.web else ["sample", "warning", "limited", "headers"]):
        path = folder / f"WebGuard-{name}.pdf"
        path.write_bytes(render_pdf(fixture(name)))
        print(path)
