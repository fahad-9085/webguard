"""No external connections. Simulate the resolver and TCP stream beneath HTTPX."""
import asyncio
import socket
import ssl
import threading

import httpcore
import pytest

from app.config import Settings
from app.checks.review import review
from app.outbound import PageReader
from app.policy import Rejected

PUBLIC = "93.184.216.34"
OK = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"


def redirect(location):
    return b"HTTP/1.1 302 Found\r\nSet-Cookie: id=hidden\r\nLocation: " + location + b"\r\n\r\n"


class Stream:
    def __init__(self, reply):
        self.reply = reply
        self.sent = bytearray()
        self.closed = False
        self.hostname = None

    async def start_tls(self, ssl_context, server_hostname, timeout):
        assert ssl_context.verify_mode == ssl.CERT_REQUIRED
        assert ssl_context.check_hostname
        self.hostname = server_hostname
        return self

    async def write(self, buffer, timeout):
        self.sent.extend(buffer)

    async def read(self, max_bytes, timeout):
        assert timeout == 5
        reply, self.reply = self.reply, b""
        if isinstance(reply, Exception):
            raise reply
        return reply

    async def aclose(self):
        self.closed = True

    def get_extra_info(self, name):
        return None


@pytest.fixture
def network(monkeypatch):
    addresses, replies, calls, sockets = [], [], [], []

    def lookup(host, port, **kwargs):
        calls.append(host)
        answers = addresses.pop(0) if addresses else [PUBLIC]
        return [(0, 0, 0, "", (ip, port)) for ip in answers]

    async def connect(self, host, port, timeout, **kwargs):
        assert timeout == 4
        stream = Stream(replies.pop(0))
        sockets.append((host, port, stream))
        return stream

    monkeypatch.setattr(socket, "getaddrinfo", lookup)
    monkeypatch.setattr(httpcore.AnyIOBackend, "connect_tcp", connect)
    return addresses, replies, calls, sockets


def fetch(**settings):
    return asyncio.run(PageReader(Settings(**settings)).fetch("https://campus.example/"))


def test_pinned_tcp_and_tls_identity(network):
    addresses, replies, calls, sockets = network
    addresses.extend([[PUBLIC], ["2606:4700:4700::1111"]])
    replies.extend([redirect(b"//other.example/new"), OK])
    page = fetch()
    assert page.body == b"ok"
    assert calls == ["campus.example.", "other.example."]
    for index, (ip, host) in enumerate([(PUBLIC, "campus.example"), ("2606:4700:4700::1111", "other.example")]):
        address, port, stream = sockets[index]
        assert (address, port, stream.hostname) == (ip, 443, host)
        assert ("Host: " + host).encode() in stream.sent
        assert b"hidden" not in stream.sent
        assert stream.closed


@pytest.mark.parametrize("answers", [[], [PUBLIC, "10.0.0.1"], ["::1", PUBLIC], ["169.254.169.254"]])
def test_all_dns_answers_must_pass(network, answers):
    addresses, _, _, sockets = network
    addresses.append(answers)
    with pytest.raises(Rejected):
        fetch()
    assert not sockets


def test_rebinding_on_same_host(network):
    addresses, replies, calls, sockets = network
    addresses.extend([[PUBLIC], ["127.0.0.1"]])
    replies.append(redirect(b"/next"))
    with pytest.raises(Rejected, match="Restricted"):
        fetch()
    assert len(sockets) == 1
    assert calls == ["campus.example."] * 2


@pytest.mark.parametrize("destination", [
    b"http://other.example/", b"//127.0.0.1", b"https://u:p@domain.example",
    b"//domain.example:", b"https://@domain.example", b"https:bad",
    b"//other.example:81", b"//[::1]", b"///evil.example", b"file:///etc",
    b"/bad\\path", b"", b"/one\r\nLocation: /two",
])
def test_rejected_redirect(network, destination):
    _, replies, _, sockets = network
    replies.append(redirect(destination))
    with pytest.raises(Rejected):
        fetch()
    assert len(sockets) == 1


def test_redirect_budget(network):
    _, replies, _, sockets = network
    replies.extend([redirect(b"/again")] * 2)
    with pytest.raises(Rejected, match="limit"):
        fetch(max_redirects=1)
    assert len(sockets) == 2


@pytest.mark.parametrize("reply", [
    b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n",
    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nab\r\n2\r\ncd\r\n0\r\n\r\n",
    b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\n",
    b"invalid response", httpcore.ReadTimeout("secret"),
])
def test_bounded_responses(network, reply):
    _, replies, _, sockets = network
    replies.append(reply)
    with pytest.raises(Rejected) as error:
        fetch(max_response_bytes=3)
    assert "secret" not in str(error.value)
    assert sockets[0][2].closed


def test_timeout_and_concurrency(monkeypatch):
    reader = PageReader(Settings(total_seconds=0.05, max_concurrent=1))
    release = threading.Event()

    def blocked(*args, **kwargs):
        release.wait(2)
        return []

    monkeypatch.setattr(socket, "getaddrinfo", blocked)

    async def run():
        task = asyncio.create_task(reader.fetch("example.com"))
        await asyncio.sleep(0)
        with pytest.raises(Rejected, match="busy"):
            await reader.fetch("example.com")
        with pytest.raises(Rejected, match="timed out"):
            await task
        with pytest.raises(Rejected, match="Resolver busy"):
            await reader.fetch("example.com")
        release.set()

    asyncio.run(run())


def test_no_retry_after_tls_failure(network, monkeypatch):
    _, replies, _, sockets = network
    replies.append(OK)

    async def fail_tls(self, **kwargs):
        try:
            raise ssl.SSLCertVerificationError("private details")
        except ssl.SSLCertVerificationError as error:
            raise httpcore.ConnectError(error) from error

    monkeypatch.setattr(Stream, "start_tls", fail_tls)
    with pytest.raises(Rejected, match="Certificate verification failed"):
        fetch()
    assert len(sockets) == 1
    assert not sockets[0][2].sent


def test_dns_failure(network, monkeypatch):
    def fail_dns(*args, **kwargs):
        raise socket.gaierror("private details")

    monkeypatch.setattr(socket, "getaddrinfo", fail_dns)
    with pytest.raises(Rejected, match="could not be resolved"):
        fetch()
    assert not network[3]


def test_cancellation_releases_slot(network, monkeypatch):
    reader = PageReader(Settings(max_concurrent=1))

    async def run():
        started = asyncio.Event()

        async def blocked(host, port):
            started.set()
            await asyncio.Event().wait()

        monkeypatch.setattr(reader, "resolve", blocked)
        task = asyncio.create_task(reader.fetch("example.com"))
        await started.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert not reader.slots.locked()

    asyncio.run(run())


def test_reader_to_review(network):
    _, replies, calls, sockets = network
    body = b'<img src="http://assets.example/hidden">'
    replies.extend([
        redirect(b"https://campus.example/hidden"),
        b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"
        b"Set-Cookie: preference=hidden; SameSite=None\r\n"
        b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body,
    ])
    start = "http://campus.example/"
    page = asyncio.run(PageReader(Settings()).fetch(start))
    result = review(start, page)
    observed = {item.name: item.status for item in result.findings}
    assert result.https and result.duration_ms >= 0
    assert 0 <= page.initial_response_ms <= page.elapsed_ms
    assert observed["HTTP upgrade"] == "passed"
    assert observed["Cookie SameSite attribute"] == "attention"
    assert observed["Mixed content"] == "warning"
    assert observed["Certificate validity"] == "unavailable"
    assert "hidden" not in result.model_dump_json()
    assert len(calls) == len(sockets) == 2


def test_api_through_mocked_transport(network):
    from fastapi.testclient import TestClient
    from app.main import create_app

    _, replies, calls, sockets = network
    body = b'<script src="https://assets.example/private.js"></script>'
    replies.extend([
        redirect(b"https://www.campus.example/"),
        b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"
        b"Set-Cookie: theme=private; Secure\r\n"
        b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body,
    ])
    # New active checks disabled here: this test covers page transport only.
    settings = Settings(exposure_checks_enabled=False)
    with TestClient(create_app(settings)) as client:
        response = client.post("/api/assess", json={
            "url": "http://campus.example/", "authorized": True,
            "options": {"privacy_review": True, "performance_summary": True}
        })
    assert response.status_code == 200
    result = response.json()
    assert result["core"]["final_url"] == "https://www.campus.example/"
    assert result["optional"]["privacy_review"]["scripts"] == ["assets.example"]
    assert result["optional"]["performance_summary"]["redirects"] == 1
    assert result["score"]["value"] is not None
    assert "private" not in response.text
    assert calls == ["campus.example.", "www.campus.example."]
    assert len(sockets) == 2


def test_cross_host_redirect_still_validates_dns(network):
    from fastapi.testclient import TestClient
    from app.main import create_app

    addresses, replies, calls, sockets = network
    addresses.extend([[PUBLIC], ["127.0.0.1"]])
    replies.append(redirect(b"https://other.example/"))
    with TestClient(create_app(Settings())) as client:
        response = client.post("/api/assess", json={"url": "campus.example", "authorized": True})
    assert response.status_code == 502 and "Restricted" in response.json()["error"]
    assert calls == ["campus.example.", "other.example."] and len(sockets) == 1
