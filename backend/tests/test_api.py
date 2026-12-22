import socket

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from app.config import Settings, load_settings
from app.main import create_app
from app.schemas import AssessmentRequest


@pytest.fixture
def client():
    with TestClient(create_app(Settings())) as test_client:
        yield test_client


def test_health_and_scope(client):
    assert client.get("/api/health").json() == {"status": "ok"}
    assert set(client.get("/openapi.json").json()["paths"]) == {"/api/health", "/api/validate", "/api/assess", "/api/report", "/api/reputation"}
    assert client.get("/docs").status_code == 200
    assert client.post("/api/assess", json={}).status_code == 422
    assert client.post("/api/report", json={}).status_code == 422


@pytest.mark.parametrize("route", ["validate", "assess", "report"])
def test_private_validation_failures(client, route):
    response = client.post("/api/" + route, json={"unexpected": "private-test-value"})
    assert response.status_code == 422
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["x-content-type-options"] == "nosniff"
    assert "private-test-value" not in response.text


def test_format_only(client, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("Validation must not use DNS")
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    payload = {"url": "Example.com/path?private=hidden#anchor",
               "options": {"technology_overview": True}}
    model = AssessmentRequest(**payload)
    assert model.url == "https://example.com/path?private=hidden"
    assert not model.options.reputation_check
    response = client.post("/api/validate", json=payload)
    assert response.json()["status"] == "format_valid"
    assert "hidden" not in response.text


@pytest.mark.parametrize("extra", [
    {"url": "https://secret@example.com"}, {"url": "x" * 2049},
    {"options": {"reputation_check": "yes"}}, {"options": {"cookie": "secret"}},
    {"headers": {"Authorization": "secret"}}, {"url": None}, {"url": 123},
])
def test_bad_input_is_redacted(client, extra):
    response = client.post("/api/validate", json={"url": "example.com", **extra})
    assert response.status_code == 422
    assert list(response.json()) == ["error"]
    assert "secret" not in response.text


def test_request_limits(client):
    path = "/api/validate"
    assert client.post(path, content="text").status_code == 415
    for header in ["Authorization", "Cookie", "Content-Encoding"]:
        assert client.post(path, headers={header: "secret"}, json={}).status_code == 400
    response = client.post(path, content=iter([b"x" * 8192, b"x" * 8193]),
                           headers={"Content-Type": "application/json"})
    assert response.status_code == 413


def test_cors(client):
    for origin, expected in [("http://localhost:5173", 200), ("https://other.example", 400)]:
        headers = {"Origin": origin, "Access-Control-Request-Method": "POST"}
        response = client.options("/api/validate", headers=headers)
        assert response.status_code == expected
        assert response.headers.get("access-control-allow-origin") == (origin if expected == 200 else None)
        assert "access-control-allow-credentials" not in response.headers


def test_rate_and_expiration(monkeypatch):
    clock = [0]
    monkeypatch.setattr("app.main.monotonic", lambda: clock[0])
    with TestClient(create_app(Settings(rate_per_minute=1))) as client:
        assert client.get("/api/health").status_code == 200
        response = client.get("/api/health", headers={"X-Forwarded-For": "other"})
        assert response.status_code == 429
        assert "Retry-After" in response.headers
        clock[0] = 61
        assert client.get("/api/health").status_code == 200


def test_config(monkeypatch):
    monkeypatch.setenv("WEBGUARD_MAX_CONCURRENT", "2")
    assert load_settings().max_concurrent == 2
    for invalid in [{"origins": ("*",)}, {"max_redirects": 100}, {"total_seconds": 0}]:
        with pytest.raises(ValidationError):
            Settings(**invalid)


def test_unexpected_error(client):
    @client.app.get("/failure")
    async def fail():
        raise RuntimeError("secret")

    with TestClient(client.app, raise_server_exceptions=False) as probe:
        response = probe.get("/failure")
        assert response.status_code == 500
        assert response.json() == {"error": "Service unavailable."}
