"""Exercise memory-only report export with synthetic data."""
import asyncio
import io
import json
import socket

import pytest
from fastapi.testclient import TestClient
from pypdf import PdfReader

from app.config import Settings
from app.main import create_app
from app.reports.pdf import render_pdf
from app.reports.store import ReportStore
from examples.pages import sample
from examples.reports import fixture


def pages(data):
    assert data.startswith(b"%PDF-")
    reader = PdfReader(io.BytesIO(data), strict=True)
    result = []
    for number, page in enumerate(reader.pages, 1):
        assert abs(float(page.mediabox.width) - 595.28) < 0.1
        assert abs(float(page.mediabox.height) - 841.89) < 0.1
        text = page.extract_text()
        assert f"Page {number}" in text and "WebGuard" in text
        assert len(text) > 180
        result.append(text)
    return result


@pytest.mark.parametrize("name,number,expected", [
    ("sample",5,"Configuration grade A"), ("headers",5,"Missing"),
    ("limited",3,"Insufficient information"), ("warning",5,"Possible phishing")
])
def test_fixtures(name, number, expected):
    data = render_pdf(fixture(name))
    content = pages(data)
    full = " ".join(content)
    assert len(content) == number
    assert expected in full
    # Informational observations are not findings in the PDF.
    assert "Informational observations are not shown as findings" in full
    assert "Permissions-Policy" not in full
    assert all("FICTIONAL DATA" in page for page in content)
    for label in ["Score breakdown", "Executive summary", "Public response checks",
                  "TLS certificate", "Scope and limitations", "References and verification"]:
        assert label in full
    if name == "headers":
        # Not-applicable / informational rows are not shown as findings.
        assert "HTTP upgrade" not in full
        assert "No HTTP redirect was tested" not in full
        assert "100%" in content[0]
    if name == "sample":
        assert "Bootstrap" in full and "49,152" in full and "images.example" in full
        assert "Secure" in full and "Mixed content" in full


def test_escaping_and_pagination(monkeypatch):
    def blocked(*args, **kwargs):
        pytest.fail("PDF generation must never fetch resources")
    monkeypatch.setattr(socket, "getaddrinfo", blocked)
    saved = fixture("sample")
    core = saved.assessment.core
    hostile = '<img src="https://untrusted.example/image"> & <b>literal</b>'
    core.findings.extend(core.findings[-1].model_copy(update={
        "name":f"Row {i}", "evidence":hostile + ("a" * 230)}) for i in range(45))
    result = pages(render_pdf(saved))
    text = " ".join(result)
    assert "Row 44" in text and "literal" in text and len(result) > 4
    assert text.count("Observed evidence") >= 2


@pytest.fixture
def client(monkeypatch):
    app = create_app(Settings())
    calls = []

    async def fetch(url):
        calls.append(url)
        return sample(url=url, cookie="id=HIDDENVALUE; Secure; HttpOnly; SameSite=Lax")
    monkeypatch.setattr(app.state.reader, "fetch", fetch)
    async def exposure(url):
        from app.checks.exposure import PATHS
        from app.checks.models import ExposureResult
        return tuple(ExposureResult(path=path, state="not_found", status=404,
                                    detail="stubbed") for path, _, _ in PATHS)
    monkeypatch.setattr(app.state.reader, "check_exposure", exposure)
    with TestClient(app) as client:
        yield client, calls


@pytest.mark.parametrize("stream", [True, False])
def test_download_integrity(client, stream):
    api, calls = client
    headers = {"Accept":"application/x-ndjson"} if stream else {}
    response = api.post("/api/assess", json={"url":"https://lab.example/PRIVATEPATH?key=SECRET", "authorized":True},
                        headers=headers)
    assessment = json.loads(response.text.splitlines()[-1])["result"] if stream else response.json()
    token = assessment["report_token"]
    result = api.post("/api/report", json={"report_token":token})
    assert result.status_code == 200
    assert result.headers["content-type"] == "application/pdf"
    assert "attachment" in result.headers["content-disposition"]
    assert "WebGuard_Report_lab.example_" in result.headers["content-disposition"]
    assert result.headers["cache-control"] == "no-store"
    text = " ".join(pages(result.content))
    assert assessment["report_id"] in text and "FICTIONAL" not in text
    assert not any(value in text for value in [token, "HIDDENVALUE", "PRIVATEPATH", "SECRET"])
    assert len(calls) == 1


@pytest.mark.parametrize("payload,code", [
    ({},422), ({"report_token":"A"*43},410), ({"report_token":"../token"},422),
    ({"report_token":"A"*43,"score":100},422), ({"html":"<script>"},422)
])
def test_only_server_results(client, payload, code):
    api, calls = client
    assert api.post("/api/report", json=payload).status_code == code
    assert calls == []


def test_store_eviction_and_idle_cleanup():
    async def run():
        store = ReportStore(limit=1, ttl=0.03)
        first = store.save(fixture("sample"))
        second = store.save(fixture("limited"))
        assert first != second and store.lookup(first) is None
        assert store.lookup(second) is not None
        await asyncio.sleep(.08)
        assert not store.entries
    asyncio.run(run())


def test_render_error_is_safe(client, monkeypatch):
    api, _ = client
    def fail(saved):
        raise RuntimeError("PRIVATE")
    token = api.post("/api/assess", json={"url":"lab.example", "authorized":True}).json()["report_token"]
    monkeypatch.setattr("app.reports.api.render_pdf", fail)
    response = api.post("/api/report", json={"report_token":token})
    assert response.status_code == 500 and "PRIVATE" not in response.text
    assert not api.app.state.pdf_slots.locked()


def test_partial_score_and_reputation_panels():
    from app.scoring import calculate
    saved = fixture("sample")
    findings = saved.assessment.core.findings
    base = next(row for row in findings if row.category == "headers")
    findings.extend(base.model_copy(update={"status":"unavailable"}) for _ in range(3))
    saved.assessment.score = calculate(findings)
    content = pages(render_pdf(saved))
    assert "Provisional grade" in content[0]
    assert "Security configuration" in content[0]
    assert "Website reputation" in content[0]
    assert "Hardening improvements" in " ".join(content)
