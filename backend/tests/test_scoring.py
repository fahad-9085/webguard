"""Offline scoring, advice, example and fixture regression tests."""
import asyncio
import json

import httpx
import pytest

from app.checks.headers import COOP, CSP, FRAME, HSTS, REF, TYPE
from app.checks.models import Finding
from app.checks.review import review
from app.config import Settings
from app.optional.reputation import SafeBrowsing
from app.optional.review import AssessmentService
from app.policy import Rejected
from app.remediation.examples import examples as templates
from app.remediation.rules import recommend
from app.schemas import AssessmentRequest, Options
from app.scoring import calculate, rating, INSUFFICIENT
from examples.pages import NOW, URL, examples, sample
from examples.scoring import demo_data, DESTINATION


def item(category, status="passed", name="Check"):
    return Finding(category=category, status=status, name=name, evidence="Synthetic",
                   why="Testing", action="Review", reference="https://example.org/")


def four(status="passed"):
    return [item(c, status) for c in ("tls", "headers", "cookies", "content")]


@pytest.mark.parametrize("number,label", [
    (100, "Excellent configuration"), (90, "Excellent configuration"),
    (89, "Good configuration"), (75, "Good configuration"),
    (74, "Needs improvement"), (60, "Needs improvement"),
    (59, "Weak configuration"), (40, "Weak configuration"),
    (39, "Significant configuration concerns"), (0, "Significant configuration concerns"),
])
def test_bands(number, label):
    assert rating(number) == label


@pytest.mark.parametrize("status,value", [("warning", 84), ("attention", 52), ("passed", 100)])
def test_deduction_rubric(status, value):
    # Generic findings deduct 4 (warning) or 12 (attention) each,
    # capped per category: four warnings deduct 16, four attentions 48.
    score = calculate(four(status))
    assert score.value == value
    assert score.coverage_percent == 100


@pytest.mark.parametrize("findings", [
    [], four("unavailable"), four("information"), four("not_applicable"),
    four()[:3], [item("headers")] * 10,
    four() + [item("headers", "unavailable")] * 5,
])
def test_insufficient(findings):
    score = calculate(findings)
    assert score.value is None
    assert score.rating == INSUFFICIENT


def test_coverage_and_deductions():
    rows = four()[:2] + [item("tls"), item("headers", "warning")]
    result = calculate(rows + four("unavailable"))
    assert result.active_weight == 60  # transport 30 + headers 30
    assert result.coverage_percent == 50
    assert result.value == 96  # one generic header warning deducts 4
    assert result.deducted == 4
    assert result.breakdown[2].earned is None
    assert result.breakdown[2].unavailable == 1
    assert result.breakdown[2].note == "Unavailable"


@pytest.mark.parametrize("ignored", [item("cookies", "information"), item("content", "not_applicable"),
    item("reputation", "attention"), item("performance", "warning"), item("headers", "warning", COOP),
    item("privacy", "unavailable"), item("availability", "passed")])
def test_ignored(ignored):
    assert calculate(four() + [ignored]) == calculate(four())


def test_offline_export_and_rounding():
    data = demo_data()
    assert data == json.loads(DESTINATION.read_text(encoding="utf-8"))
    assert data["score"]["value"] == 92
    assert [row["earned"] for row in data["score"]["breakdown"]] == [30, 26, 11, 25]
    assert set(data["recommendations"]) == {"mime", "cookie"}


def test_actual_scenarios():
    expected = [100, 70, 88, 95, 100, None]
    for page, value in zip(examples().values(), expected, strict=True):
        findings = review(URL, page, now=NOW).findings
        assert calculate(findings).value == value
        assert calculate(findings) == calculate(list(reversed(findings)))
    assert calculate(review(URL, Rejected("Connection failed.")).findings).value is None


def test_structured_rules():
    actions = recommend(review(URL, examples()["Missing headers"], now=NOW).findings)
    assert {a.id for a in actions} == {"mime", "referrer", "framing", "hsts", "csp"}
    for action in actions:
        assert action.title and action.explanation and action.impact and action.solution
        assert action.reference.startswith("https://") and action.category == "headers"
        assert len(action.examples) == 5


@pytest.mark.parametrize("status", ["information", "unavailable", "not_applicable", "passed"])
def test_no_spurious_fixes(status):
    assert not recommend([item("headers", status, TYPE)])


def test_priorities_and_grouping():
    rows = [item("cookies", "warning", "Cookie 1"), item("headers", "warning", TYPE),
            item("cookies", "warning", "Cookie 2"), item("tls", "attention")]
    actions = recommend(rows)
    assert [a.priority for a in actions] == ["High", "Medium", "Low"]
    assert actions[-1].checks == ["Cookie 1", "Cookie 2"]
    assert actions[0].id == "certificate"
    assert recommend([item("tls", "warning")])[0].id == "renew"


@pytest.mark.parametrize("name,key", [(TYPE, "mime"), (REF, "referrer"), (CSP, "csp"),
                                     (FRAME, "framing"), (HSTS, "hsts")])
def test_generator(name, key):
    action = recommend([item("headers", "warning", name)])[0]
    assert action.id == key
    assert set(action.examples) == {"Apache", "Nginx", "Express.js", "Flask", "Django"}
    for stack, example in action.examples.items():
        assert example.placement and example.test and example.caution
        assert example.documentation.startswith("https://")
        assert name in example.code and "Synthetic" not in example.code
        if key == "csp":
            assert "Content-Security-Policy-Report-Only" in example.code
            assert "Adapt" in example.caution
        if key == "hsts":
            assert "reliable HTTPS" in example.caution
            assert "preload" not in example.code
        if stack in {"Django", "Flask"}:
            compile(example.code, stack, "exec")
    assert not templates("arbitrary input")


def test_reputation_cannot_change_score():
    def match(request):
        return httpx.Response(200, json={"cacheDuration": "60s", "threats": [
            {"url": URL, "threatTypes": ["SOCIAL_ENGINEERING"]}]})

    provider = SafeBrowsing(Settings(google_safe_browsing_api_key="mock"), transport=httpx.MockTransport(match))
    service = AssessmentService(provider)
    page = sample(days=30000)
    baseline = asyncio.run(service.assess(AssessmentRequest(url=URL), page))
    options = Options(reputation_check=True, performance_summary=True, technology_overview=True, privacy_review=True)
    flagged = asyncio.run(service.assess(AssessmentRequest(url=URL, options=options), page))
    assert baseline.score == flagged.score and flagged.score.value == 100
    assert baseline.reputation_warning is None
    assert flagged.model_dump()["reputation_warning"]["attribution"] == "Advisory provided by Google"
    assert flagged.recommendations == baseline.recommendations


def test_no_score_on_connection_error():
    service = AssessmentService(SafeBrowsing(Settings()))
    result = asyncio.run(service.assess(AssessmentRequest(url=URL), Rejected("Request timed out.")))
    assert result.score.value is None
    assert not result.recommendations


def test_partial_coverage_qualifies_the_rating_only():
    partial = calculate(four() + [item("headers", "unavailable")] * 2)
    assert partial.value == 100 and partial.rating == "Provisional score"
    boundary = calculate(four() + [item("headers")] * 2 + [item("headers", "unavailable")] * 2)
    assert boundary.coverage_percent == 75 and boundary.rating == rating(100)


def test_grade_with_no_applicable_cookies():
    rows = [item("tls"), item("https"), item("content"), item("cookies","not_applicable")]
    score = calculate(rows + [item("headers","attention")] * 4 + [item("tls","unavailable")])
    # Four generic header attentions deduct 48, capped at the 30-point
    # header cap; no cookies deducts nothing.
    assert (score.coverage_percent,score.active_weight,score.value,score.grade) == (88,85,70,"B+")
    assert score.breakdown[2].note == "Not applicable"
    assert calculate([]).grade is None


def test_grade_thresholds():
    from app.scoring import grade
    assert [grade(n) for n in (100,90,89,80,79,70,69,60,59,50,49,35,34,20,19,0)] == [
        "A","A","A-","A-","B+","B+","B","B","B-","B-","C+","C+","C","C","F","F"]


def test_calibration_targets():
    """Synthetic patterns from the rubric in app/scoring.py.

    Regression guard for the real-world report that a typical HTTPS
    site scored 55-60 (B-) here while other tools gave 75-80 (A).
    """
    import httpx

    from app.checks.headers import header_checks

    def pattern(headers, extra=()):
        rows = [item("https", name="Final transport"),
                item("tls", name="Certificate validity"),
                item("tls", name="TLS version"),
                item("cookies", name="Cookie Secure attribute"),
                item("content", name="Mixed content"),
                item("content", name="Public file exposure")]
        rows += header_checks(httpx.Headers(headers), True, True)
        return calculate(rows + list(extra))

    good = {"Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
            "Strict-Transport-Security": "max-age=31536000",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "strict-origin-when-cross-origin"}
    # (d) perfect pattern
    assert pattern(good).value == 100
    # (a) one or two header issues: missing nosniff + Referrer-Policy,
    # or missing CSP + weak HSTS. Credible A-/B+ range, never 55-60.
    two_missing = {k: v for k, v in good.items()
                   if k not in {"X-Content-Type-Options", "Referrer-Policy"}}
    assert 78 <= pattern(two_missing).value <= 92
    assert pattern(two_missing).grade in {"A", "A-", "B+"}
    weak = dict(good, **{"Strict-Transport-Security": "max-age=3600"})
    del weak["Content-Security-Policy"]
    assert 78 <= pattern(weak).value <= 92
    # Present-but-weak CSP deducts less than missing CSP.
    broad = dict(good, **{"Content-Security-Policy": "script-src 'unsafe-inline'"})
    missing_csp = {k: v for k, v in good.items() if k != "Content-Security-Policy"}
    assert pattern(broad).value > pattern(missing_csp).value
    # (b) no security headers, otherwise clean: clearly penalised.
    assert 60 <= pattern({}).value <= 75
    # (c) plain HTTP with form, exposure and cookie problems: low.
    http_rows = [item("https", "attention", "Final transport"),
                 item("https", "warning", "HTTP upgrade"),
                 item("content", "attention", "Form security"),
                 item("content", "attention", "Public file exposure"),
                 item("cookies", "warning", "Cookie Secure attribute"),
                 item("cookies", "attention", "Cookie SameSite attribute")]
    http_rows += header_checks(httpx.Headers({}), False, True)
    assert calculate(http_rows).value < 50


def test_no_cookies_breakdown_reason():
    from app.checks.cookies import cookie_checks

    rows = four()[:2] + cookie_checks([]) + [item("content"), item("tls")]
    score = calculate(rows)
    cookies = score.breakdown[2]
    assert cookies.note == "No cookies observed"
    assert cookies.earned is None and cookies.deducted == 0
    assert score.value == 100  # neither a pass nor a penalty


def test_header_tool_score_uses_same_rubric():
    import httpx

    from app.checks.headers import header_checks
    from app.scoring import grade, header_score

    none = header_score(header_checks(httpx.Headers({}), True, True))
    assert none[0] == 0 and grade(none[0]) == "F"
    good = {"Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
            "Strict-Transport-Security": "max-age=31536000",
            "Referrer-Policy": "strict-origin-when-cross-origin"}
    missing_one = header_score(header_checks(httpx.Headers(good), True, True))
    assert missing_one[0] == 87 and grade(missing_one[0]) == "A-"
