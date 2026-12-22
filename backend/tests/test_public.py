import socket

import httpx
import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app
from app.optional.reputation import ENDPOINT, SafeBrowsing


def test_public_lookup_is_provider_only(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("Unexpected DNS or page request")

    calls = []
    def provider(request):
        calls.append(request.url)
        return httpx.Response(200, json={"cacheDuration": "15s"})

    settings = Settings(google_safe_browsing_api_key="fixture")
    app = create_app(settings)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    monkeypatch.setattr(app.state.reader, "fetch", forbidden)
    app.state.assessments.provider = SafeBrowsing(settings, transport=httpx.MockTransport(provider))
    with TestClient(app) as client:
        body = {"url": "public.example/page?secret=private#fragment"}
        assert client.post("/api/assess", json=body).status_code == 403
        for _ in range(2):
            result = client.post("/api/reputation", json=body)
            assert result.json()["state"] == "No known threats found"
            assert result.headers["cache-control"] == "no-store"
            assert "private" not in result.text
        assert calls == [httpx.URL(ENDPOINT, params={"urls":"https://public.example/page", "alt":"json"})]
        assert not app.state.reports.entries


@pytest.mark.parametrize("scenario", ["recover", "timeout", "blocked", "denied"])
def test_provider_connection_handling(scenario):
    calls = []
    def handler(request):
        calls.append(request)
        if scenario == "denied":
            return httpx.Response(403, json={"error":{"message":"private"}})
        if scenario == "blocked":
            return httpx.Response(403, text="private")
        if len(calls) == 1 or scenario == "timeout":
            raise httpx.ConnectTimeout("private")
        return httpx.Response(200, json={"cacheDuration":"1s"})

    settings = Settings(google_safe_browsing_api_key="fixture")
    app = create_app(settings)
    app.state.assessments.provider = SafeBrowsing(settings, transport=httpx.MockTransport(handler))
    with TestClient(app) as client:
        result = client.post("/api/reputation", json={"url":"public.example"}).json()
    assert len(calls) == (1 if scenario in ("blocked", "denied") else 2)
    assert "private" not in str(result)
    if scenario == "denied":
        assert result["state"] == "Check unavailable"
        assert "Google denied access (HTTP 403)" in result["detail"]
    elif scenario == "recover":
        assert result["state"] == "No known threats found"
    else:
        assert result["state"] == "Check unavailable"
        assert ("HTTP 403" if scenario == "blocked" else "timed out") in result["detail"]


def test_missing_key_and_invalid_requests():
    with TestClient(create_app(Settings())) as client:
        for body in ({"url":"localhost"}, {"url":"https://user@public.example"},
                     {"url":"127.0.0.1"}, {"url":"public.example","options":{}}):
            assert client.post("/api/reputation", json=body).status_code == 422
        result = client.post("/api/reputation", json={"url":"public.example"})
        assert result.json()["state"] == "Check unavailable"
