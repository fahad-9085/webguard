"""Negotiated TLS version reporting and public-exposure checks.

All offline and synthetic. No test contacts a real site: exposure
responses are fabricated metadata and TLS versions are fixtures.
"""
import asyncio

import httpx
import pytest
from fastapi.testclient import TestClient

from app.checks.exposure import PATHS, ResponseMeta, classify, exposure_finding
from app.checks.models import ExposureResult
from app.checks.review import review
from app.config import Settings
from app.main import create_app
from app.outbound import PageReader
from examples.pages import sample

URL = "https://lab.example/"



# --- Negotiated TLS version reporting ---------------------------------------
# Owner decision (2026-12-22): no accepted-version probing. A site that
# negotiates TLS 1.3 must not warn because it also accepts legacy
# versions for compatibility; only the current version is reported.

def test_tls_session_finding_reports_current_version_only():
    from app.checks.models import Certificate
    from app.checks.tls import display_tls_version, tls_session_finding
    assert display_tls_version("TLSv1.3") == "TLS 1.3"
    modern = tls_session_finding(Certificate(tls_version="TLSv1.3"), True)
    assert modern.name == "TLS version" and modern.status == "passed"
    assert modern.evidence == "TLS 1.3 negotiated for this connection"
    assert "accepted" not in modern.evidence.lower()
    legacy = tls_session_finding(Certificate(tls_version="TLSv1"), True)
    assert legacy.status == "attention" and "TLS 1.0 negotiated" in legacy.evidence
    assert tls_session_finding(None, False).status == "not_applicable"
    assert tls_session_finding(Certificate(), True).status == "unavailable"


# --- Exposure classification ------------------------------------------------

BASELINE_404 = ResponseMeta(404, "text/html", 300)
SPA = ResponseMeta(200, "text/html", 5000)


def test_exposure_confirmed_and_not_found():
    exposed = classify("/.env", ResponseMeta(200, "text/plain", 120), BASELINE_404)
    assert exposed.state == "exposed" and exposed.status == 200
    assert classify("/.env", ResponseMeta(404, "text/html", 300), BASELINE_404).state == "not_found"
    assert classify("/.git/HEAD", ResponseMeta(403, "text/html", 300), BASELINE_404).state == "not_found"
    assert classify("/backup.zip", ResponseMeta(200, "application/zip", 9999), BASELINE_404).state == "exposed"


def test_exposure_soft_404_and_redirect_are_not_exposure():
    # SPA catch-all answers everything with the same page.
    assert classify("/.env", ResponseMeta(200, "text/html", 5100), SPA).state == "not_found"
    # Redirect to login/home is not exposure and is never followed.
    assert classify("/.env", ResponseMeta(302, "text/html", 0), BASELINE_404).state == "not_found"
    assert classify("/.git/config", ResponseMeta(301), BASELINE_404).state == "not_found"


def test_exposure_ambiguous_and_errors():
    # HTML answer for a non-HTML file with a 404 baseline: cannot confirm
    # without reading content, which WebGuard refuses to do.
    assert classify("/.env", ResponseMeta(200, "text/html", 800), BASELINE_404).state == "ambiguous"
    assert classify("/phpinfo.php", ResponseMeta(200, "text/html", 9000), BASELINE_404).state == "ambiguous"
    assert classify("/.env", ResponseMeta(200, "text/plain", 0), BASELINE_404).state == "ambiguous"
    assert classify("/.env", None, BASELINE_404).state == "could_not_check"
    assert classify("/.env", ResponseMeta(500), BASELINE_404).state == "could_not_check"


def test_exposure_finding_severities():
    def row(path, state, status=404):
        return ExposureResult(path=path, state=state, status=status, detail="stub")

    clear = [row(path, "not_found") for path, _, _ in PATHS]
    assert exposure_finding(clear).status == "passed"
    secret = [row("/.env", "exposed", 200), *clear[1:]]
    finding = exposure_finding(secret)
    assert finding.status == "attention" and "/.env exposed" in finding.evidence
    minor = [row("/.DS_Store", "exposed", 200), *clear[1:]]
    assert exposure_finding(minor).status == "warning"
    unknown = [row(path, "could_not_check", None) for path, _, _ in PATHS]
    assert exposure_finding(unknown).status == "unavailable"


def test_exposure_head_fallback_discards_body(monkeypatch):
    """HEAD 405 falls back to a streamed GET; contents never survive."""
    secret = b"SECRET_VALUE_SHOULD_NOT_APPEAR"
    seen_methods = []

    def handler(request):
        seen_methods.append(request.method)
        if request.method == "HEAD":
            return httpx.Response(405)
        return httpx.Response(200, stream=httpx.ByteStream(secret),
                              headers={"content-type": "text/plain",
                                       "content-length": str(len(secret))})

    reader = PageReader(Settings())
    transport = httpx.MockTransport(handler)
    monkeypatch.setattr(httpx, "AsyncHTTPTransport",
                        lambda **kwargs: transport)
    from app.outbound import _exposure_meta
    meta = asyncio.run(_exposure_meta(reader, "93.184.216.34",
                                      httpx.URL(URL), "/.env"))
    assert seen_methods == ["HEAD", "GET"]
    assert meta.status == 200 and meta.body_bytes == len(secret)
    result = classify("/.env", meta, BASELINE_404)
    assert result.state == "exposed"
    assert "SECRET" not in result.model_dump_json()
    assert "SECRET" not in repr(meta.__dict__)


# --- Integration and gating --------------------------------------------------

def make_app(monkeypatch, settings=None):
    app = create_app(settings or Settings())
    calls = {"exposure": 0}

    async def fetch(url):
        return sample(url=url)

    async def exposure(url):
        calls["exposure"] += 1
        return tuple(ExposureResult(path=path, state="not_found", status=404,
                                    detail="stub") for path, _, _ in PATHS)

    monkeypatch.setattr(app.state.reader, "fetch", fetch)
    monkeypatch.setattr(app.state.reader, "check_exposure", exposure)
    return app, calls


def test_full_assessment_reports_current_tls_and_exposure(monkeypatch):
    app, calls = make_app(monkeypatch)
    with TestClient(app) as client:
        result = client.post("/api/assess",
                             json={"url": URL, "authorized": True}).json()
    assert calls == {"exposure": 1}
    names = {row["name"]: row["status"] for row in result["core"]["findings"]}
    assert names["TLS version"] == "passed"
    assert "TLS version support" not in names
    assert "tls_versions" not in result["core"]
    tls_row = next(row for row in result["core"]["findings"]
                   if row["name"] == "TLS version")
    assert tls_row["evidence"] == "TLS 1.3 negotiated for this connection"
    assert names["Public file exposure"] == "passed"
    assert len(result["core"]["exposure"]) == len(PATHS)
    assert "tls-version" not in {row["id"] for row in result["recommendations"]}


def test_reputation_mode_and_tools_gating(monkeypatch):
    app, calls = make_app(monkeypatch)

    async def lookup(url):
        from app.optional.reputation import Reputation
        return Reputation(state="Check unavailable", detail="stub")

    monkeypatch.setattr(app.state.assessments.provider, "lookup", lookup)
    with TestClient(app) as client:
        # Public reputation mode: no exposure, no page fetch.
        assert client.post("/api/reputation", json={"url": URL}).status_code == 200
        assert calls == {"exposure": 0}
        # Unauthorized assessment: rejected before any check.
        assert client.post("/api/assess", json={"url": URL}).status_code == 403
        assert calls == {"exposure": 0}
        # SSL tool: current negotiated version only, no exposure check.
        result = client.post("/api/assess", json={
            "url": URL, "authorized": True, "tool": "tls"}).json()
        assert calls == {"exposure": 0}
        assert "tls_versions" not in result
        assert result["certificate"]["tls_version"] == "TLSv1.3"
        assert result["findings"][0]["name"] == "TLS version"
        assert result["findings"][0]["status"] == "passed"
        # Other tools: no exposure check either.
        client.post("/api/assess", json={
            "url": URL, "authorized": True, "tool": "headers"})
        assert calls == {"exposure": 0}


def test_exposure_can_be_disabled(monkeypatch):
    app, calls = make_app(monkeypatch, Settings(exposure_checks_enabled=False))
    with TestClient(app) as client:
        result = client.post("/api/assess",
                             json={"url": URL, "authorized": True}).json()
    assert calls["exposure"] == 0
    row = next(row for row in result["core"]["findings"]
               if row["name"] == "Public file exposure")
    assert row["status"] == "information" and "disabled" in row["evidence"]
    assert result["core"]["exposure"] == []


def test_review_reports_negotiated_version_without_probing():
    result = review(URL, sample())
    names = {row.name: row.status for row in result.findings}
    assert names["TLS version"] == "passed"
    assert "TLS version support" not in names
    assert "Public file exposure" not in names
    assert not hasattr(result, "tls_versions") and result.exposure == []


def test_scoring_examples_are_calibrated():
    from app.scoring import calculate

    def score(negotiated, exposure_state):
        page = sample()
        page.certificate.tls_version = negotiated
        page.exposure = tuple(
            ExposureResult(path=path, state=exposure_state, status=404, detail="stub")
            for path, _, _ in PATHS)
        return calculate(review(URL, page).findings).value

    # TLS 1.3 negotiated: no deduction for unprobed legacy acceptance.
    assert score("TLSv1.3", "not_found") == 100
    # A session that itself negotiated legacy TLS is still penalised.
    legacy = score("TLSv1", "not_found")
    assert 80 <= legacy < 100
