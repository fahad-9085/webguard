import asyncio
import json

import httpx
import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app
from app.outbound import CertificateRejected
from app.policy import Rejected
from examples.pages import sample

URL = "https://lab.example/"
STREAM = {"Accept": "application/x-ndjson"}


@pytest.fixture
def api(monkeypatch):
    app = create_app(Settings())
    # Exposure checks are stubbed offline here; their own behaviour
    # is covered in test_tls_exposure.py.
    async def exposure(url):
        from app.checks.exposure import PATHS
        from app.checks.models import ExposureResult
        return tuple(ExposureResult(path=path, state="not_found", status=404,
                                    detail="stubbed") for path, _, _ in PATHS)
    monkeypatch.setattr(app.state.reader, "check_exposure", exposure)
    return app


def test_authorization_and_validation(api, monkeypatch):
    async def forbidden(url):
        pytest.fail("No external work allowed")
    monkeypatch.setattr(api.state.reader, "fetch", forbidden)
    with TestClient(api) as client:
        for payload, code in [
            ({"url": URL}, 403),
            ({"url": URL, "authorized": False}, 403),
            ({"url": URL, "authorized": "yes"}, 422),
            ({"url": "http://localhost", "authorized": True}, 422),
            ({"url": "https://user:secret@lab.example", "authorized": True}, 422),
            ({"url": URL, "authorized": True, "options": {"unknown": True}}, 422),
        ]:
            response = client.post("/api/assess", json=payload)
            assert response.status_code == code and "secret" not in response.text
        missing = client.post("/api/assess", json={"url": URL})
        assert "explicit permission" in missing.json()["error"]


@pytest.mark.parametrize("stream", [True, False])
def test_report(api, stream, monkeypatch):
    async def fetch(url):
        return sample(url=url, headers={"content-type":"text/html"})
    monkeypatch.setattr(api.state.reader, "fetch", fetch)
    with TestClient(api) as client:
        response = client.post("/api/assess", json={
            "url": URL + "private?token=private", "authorized": True,
            "options": {"reputation_check": True, "performance_summary": True}
        }, headers=STREAM if stream else {})
        assert response.status_code == 200
        assert response.headers["cache-control"] == "no-store"
        assert "private" not in response.text and "synthetic" not in response.text
        if stream:
            updates = [json.loads(line) for line in response.text.splitlines()]
            assert [e["stage"] for e in updates[:-1]] == ["reading","reviewing","reputation","preparing"]
            result = updates[-1]["result"]
        else:
            result = response.json()
        assert result["core"]["http_status"] == 200
        assert result["optional"]["reputation_check"]["state"] == "Check unavailable"
        assert result["optional"]["performance_summary"]["html_bytes"] > 0
        assert result["score"]["value"] is not None and result["duration_ms"] >= 0
        assert result["recommendations"][0]["examples"]["Apache"]["code"]


@pytest.mark.parametrize("exc", [Rejected("unsafe private detail"), RuntimeError("private trace")])
def test_sanitized_failure(api, exc, monkeypatch):
    async def fail(url):
        raise exc
    monkeypatch.setattr(api.state.reader, "fetch", fail)
    with TestClient(api) as client:
        for headers in [STREAM, {}]:
            response = client.post("/api/assess", json={"url": URL, "authorized": True}, headers=headers)
            assert "private" not in response.text and "result" not in response.text
            assert "error" in json.loads(response.text.splitlines()[-1])
        assert not api.state.capacity.locked()


def test_tls_failure_retained(api, monkeypatch):
    async def expired(url):
        error = ValueError()
        error.verify_code = 10
        raise CertificateRejected(error)
    monkeypatch.setattr(api.state.reader, "fetch", expired)
    with TestClient(api) as client:
        result = client.post("/api/assess", json={"url": URL, "authorized": True}).json()
        assert result["score"]["value"] is None
        assert result["recommendations"][0]["priority"] == "High"
        assert result["core"]["http_status"] is None


def test_capacity(api):
    api.state.capacity = asyncio.Semaphore(0)
    with TestClient(api) as client:
        assert client.post("/api/assess", json={"url": URL, "authorized": True}).status_code == 503

@pytest.mark.parametrize("tool", ["tls", "headers", "technology"])
def test_single_tool(api, monkeypatch, tool):
    from examples.optional import HTML
    async def fetch(url):
        from datetime import datetime, timedelta
        from app.clock import UTC
        page = sample(url=url, body=HTML)
        page.certificate.valid_from = datetime.now(UTC) - timedelta(days=1)
        page.certificate.valid_until = datetime.now(UTC) + timedelta(days=60)
        return page
    monkeypatch.setattr(api.state.reader, "fetch", fetch)
    with TestClient(api) as client:
        data = {"url": URL, "tool": tool}
        assert client.post("/api/assess", json=data).status_code == 403
        data["authorized"] = True
        result = client.post("/api/assess", json=data).json()
        assert result["tool"] == tool
        assert "report_token" not in result and "optional" not in result
        assert bool(result["certificate"]) == (tool == "tls")
        assert bool(result["findings"]) == (tool in {"headers", "tls"})
        assert "tls_versions" not in result
        assert bool(result["technology"]) == (tool == "technology")
        assert bool(result["grade"]) == (tool != "technology")


def test_session_details():
    import ssl
    from types import SimpleNamespace
    from app.checks.tls import session_certificate
    session = SimpleNamespace(context=ssl.create_default_context(), version=lambda: "TLSv1.3",
        cipher=lambda: ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256),
        getpeercert=lambda: {"issuer": ((("organizationName", "Example CA"),),),
                             "subjectAltName": (("DNS", "lab.example"), ("email", "private"))})
    stream = SimpleNamespace(get_extra_info=lambda key: session)
    cert = session_certificate(SimpleNamespace(extensions={"network_stream": stream}))
    assert cert.dns_names == ("lab.example",)
    assert cert.cipher == "TLS_AES_256_GCM_SHA384"
    assert cert.issuer_details == "organizationName=Example CA"

def test_tool_edge_cases():
    from datetime import datetime, timedelta
    from app.clock import UTC
    from app.schemas import AssessmentRequest
    from app.tools import run_tool
    payload = AssessmentRequest(url=URL, authorized=True, tool="technology")
    assert run_tool(payload, sample()).technology.declarations == []
    assert run_tool(payload, sample(status=403)).technology is None
    payload.tool = "headers"
    assert run_tool(payload, sample(status=403)).grade is None
    assert run_tool(payload, sample()).grade == "A"
    payload.tool = "tls"
    page = sample()
    now = datetime.now(UTC)
    page.certificate.valid_from = now - timedelta(days=30)
    page.certificate.valid_until = now + timedelta(days=10)
    assert run_tool(payload, page).grade == "B"
    page.certificate.valid_until = now - timedelta(days=1)
    assert run_tool(payload, page).grade == "F"
    assert run_tool(payload, sample(days=None)).grade is None
