"""One selected view of the same bounded observation used in assessments."""
from datetime import datetime

from .clock import UTC

from pydantic import BaseModel

from .checks.headers import header_checks
from .checks.models import Certificate, Finding
from .checks.review import display_url, failure_review
from .checks.tls import certificate_check, tls_session_finding
from .optional.page import Technology
from .optional.review import AssessmentService, OptionalReport
from .policy import Rejected, target
from .remediation.rules import Recommendation, recommend
from .scoring import grade, header_score


class ToolResult(BaseModel):
    tool: str
    url: str
    grade: str | None = None
    score: int | None = None
    summary: str = ""
    certificate: Certificate | None = None
    findings: list[Finding] = []
    recommendations: list[Recommendation] = []
    technology: Technology | None = None


def run_tool(request, page, service=None):
    now = datetime.now(UTC)
    result = ToolResult(tool=request.tool, url=display_url(target(request.url)))
    if isinstance(page, Rejected):
        result.summary = failure_review(target(request.url), page, now).findings[0].evidence
        if request.tool == "tls":
            result.grade = "F"
        return result

    result.url = display_url(page.url)
    secure = page.url.scheme == "https"
    if request.tool == "tls":
        cert, finding = certificate_check(page.certificate, now, secure)
        result.certificate = cert

        result.summary = finding.evidence
        # One current version only: the version negotiated on this
        # verified session. No probing of other accepted versions.
        result.findings = [tls_session_finding(cert, secure)]
        result.recommendations = recommend(result.findings)
        if finding.status == "attention":
            result.grade = "F"
        elif cert and finding.status in {"passed", "warning"}:
            if cert.tls_version in {"TLSv1.2", "TLSv1.3"}:
                result.grade = "A" if finding.status == "passed" else "B"
            elif cert.tls_version in {"TLSv1", "TLSv1.1"}:
                result.grade = "F"
    elif not 200 <= page.status < 300 or page.status in {204, 205, 206}:
        result.summary = f"HTTP {page.status} · No complete page available."
    elif request.tool == "headers":
        mime = page.headers.get("content-type", "").partition(";")[0].strip().lower()
        result.findings = header_checks(page.headers, secure, mime in {"text/html", "application/xhtml+xml"})
        result.recommendations = recommend(result.findings)
        value, passed, evaluated, unavailable = header_score(result.findings)
        result.score = value
        result.summary = (f"{passed} of {evaluated} scored headers passed"
                          + (f" · header score {value}/100" if value is not None else ""))
        if value is not None:
            result.grade = grade(value)
    else:
        extra = OptionalReport()
        # Reuse the caller's service so OSV settings apply; a bare call
        # (tests) stays offline with Retire.js matching only.
        service = service or AssessmentService(None)
        service._page_modules(page, ["technology_overview"], extra)
        result.technology = extra.technology_overview
        result.summary = extra.unavailable.get(
            "technology_overview",
            extra.technology_overview.detail if extra.technology_overview
            else "Technology detection unavailable")
    return result
