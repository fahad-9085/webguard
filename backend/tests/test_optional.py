"""All provider responses are synthetic. Block accidental network traffic."""
import asyncio
import itertools
import socket

import httpx
import pytest

from app.config import Settings, load_settings
from app.optional.reputation import ENDPOINT, SafeBrowsing
from app.optional.review import AssessmentService
from app.policy import Rejected
from app.schemas import AssessmentRequest, Options
from examples.pages import URL, sample
from examples.optional import HTML

FAKE = "mock-key-do-not-log"
CLEAN = {"cacheDuration": "1.5s", "threats": []}


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def block(*args, **kwargs):
        pytest.fail("Unexpected outbound operation")
    monkeypatch.setattr(socket, "getaddrinfo", block)
    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", block)


def provider(handler, clock=lambda: 1):
    settings = Settings(google_safe_browsing_api_key=FAKE)
    return SafeBrowsing(settings, transport=httpx.MockTransport(handler), clock=clock)


def run(options, page, handler=lambda req: httpx.Response(200, json=CLEAN)):
    service = AssessmentService(provider(handler))
    request = AssessmentRequest(url=URL, options=options)
    return asyncio.run(service.assess(request, page))


@pytest.mark.parametrize("flags", list(itertools.product([False, True], repeat=4)))
def test_selections(flags):
    options = Options(**dict(zip(Options.model_fields, flags)))
    calls = []

    def handler(req):
        calls.append(req)
        return httpx.Response(200, json=CLEAN)

    report = run(options, sample(body=HTML), handler)
    result = report.optional
    assert len(calls) == int(options.reputation_check)
    assert (result.reputation_check.state == "Check skipped") == (not options.reputation_check)
    assert bool(result.technology_overview) == options.technology_overview
    assert bool(result.privacy_review) == options.privacy_review
    assert bool(result.performance_summary) == options.performance_summary
    assert report.core.findings and not result.unavailable


def test_metadata_and_metrics():
    page = sample(body=HTML)
    page.initial_response_ms = 41
    page.redirects = 2
    result = run(Options(technology_overview=True, privacy_review=True, performance_summary=True), page).optional
    tech = result.technology_overview.declarations
    assert [(item.name, item.version) for item in tech] == [
        ("WordPress", "Version unavailable"), ("Bootstrap", "5.3.3")]
    assert all(item.confidence == "Declared" for item in tech)
    privacy = result.privacy_review
    assert privacy.external_count == 3
    assert privacy.scripts == ["cdn.example"]
    assert privacy.stylesheets == privacy.font_providers == ["fonts.googleapis.com"]
    assert privacy.images == ["images.example"]
    perf = result.performance_summary
    assert (perf.initial_response_ms, perf.html_bytes, perf.redirects) == (41, len(HTML), 2)
    assert (perf.css_references, perf.javascript_references, perf.image_references) == (1, 1, 2)


def test_no_guessing_or_secret_echo():
    html = b"""<p>React 15</p><script src="https://campus.example/wordpress.js"></script>
        <base href="https://cdn.example/assets/"><img src="private?token=private">
        <img src="https://user:private@assets.example/path">
        <img src="data:image/png;base64,xx"><img src="https://campus.example:443/ok">
        <meta name="generator" content="private">"""
    report = run(Options(technology_overview=True, privacy_review=True), sample(body=html))
    assert "private" not in report.model_dump_json()
    assert report.optional.privacy_review.external_count == 2
    assert not report.optional.technology_overview.declarations
    assert "No reliable" in report.optional.technology_overview.detail


def test_external_base_and_repeated_hosts():
    html = b"""<base href="//cdn.example/"><script src="/one.js"></script>
        <script src="two.js"></script><link rel="stylesheet" href="theme.css">"""
    result = run(Options(privacy_review=True), sample(body=html)).optional.privacy_review
    assert result.external_count == 3
    assert result.scripts == result.stylesheets == ["cdn.example"]


def test_streaming_response():
    class Body(httpx.AsyncByteStream):
        async def __aiter__(self):
            yield b'{"cacheDuration":'
            yield b'"60s"}'

    service = provider(lambda req: httpx.Response(200, stream=Body()))
    assert asyncio.run(service.lookup(URL)).state == "No known threats found"


def test_invalid_target_rejected_before_lookup():
    service = provider(lambda req: pytest.fail("Unexpected lookup"))
    assert asyncio.run(service.lookup("https://u:p@campus.example")).state == "Check unavailable"


def test_technology_declarations():
    page = sample(body=b"""<meta name="framework" content="Vue 3.2.1">
        <script data-library="jQuery" data-version="3.7.1"></script>
        <link rel="stylesheet" data-library="Bulma" href="/theme.css">""")
    result = run(Options(technology_overview=True), page).optional.technology_overview
    # Grouped by category: frontend frameworks first, then JS libraries.
    assert [(d.name, d.version) for d in result.declarations] == [
        ("Bulma", "Version unavailable"), ("Vue", "3.2.1"), ("jQuery", "3.7.1")]


def test_provider_data_minimization_and_key(monkeypatch):
    monkeypatch.setenv("GOOGLE_SAFE_BROWSING_API_KEY", FAKE)
    settings = load_settings()
    assert FAKE not in repr(settings) + settings.model_dump_json()
    calls = []

    def handler(request):
        calls.append(request)
        assert request.headers["x-goog-api-key"] == FAKE
        assert request.method == "GET" and str(request.url).split("?")[0] == ENDPOINT
        assert dict(request.url.params) == {"urls": URL + "welcome", "alt": "json"}
        return httpx.Response(200, json={"cacheDuration": "1s"})

    service = AssessmentService(SafeBrowsing(settings, transport=httpx.MockTransport(handler)))
    request = AssessmentRequest(url=URL + "welcome?token=private#fragment",
                                options=Options(reputation_check=True))
    result = asyncio.run(service.assess(request, sample(body=HTML)))
    assert len(calls) == 1
    assert FAKE not in result.model_dump_json()
    assert result.optional.reputation_check.state == "No known threats found"


@pytest.mark.parametrize("key", [None, "", "  "])
def test_missing_key(key):
    service = AssessmentService(SafeBrowsing(Settings(google_safe_browsing_api_key=key)))
    request = AssessmentRequest(url=URL, options=Options(reputation_check=True, privacy_review=True))
    result = asyncio.run(service.assess(request, sample(body=HTML)))
    assert result.optional.reputation_check.state == "Check unavailable"
    assert result.optional.privacy_review.external_count == 3


@pytest.mark.parametrize("response", [
    httpx.Response(401), httpx.Response(403), httpx.Response(503), httpx.Response(404),
    httpx.Response(302, headers={"Location": "https://other.example"}),
    httpx.Response(200, content=b"invalid"), httpx.Response(200, content=b"x" * 65537),
    httpx.Response(200, json={}), httpx.Response(200, json={"cacheDuration":"1s", "threats":None}),
    httpx.Response(200, json={"cacheDuration":"1s", "threats":[{}]}),
    httpx.Response(200, json={"cacheDuration":"1s", "error":"private"}),
    httpx.ReadTimeout("private"), httpx.ConnectError("private"),
])
def test_failure_isolated(response):
    def handler(req):
        if isinstance(response, Exception):
            raise response
        return response
    result = run(Options(reputation_check=True, performance_summary=True), sample(body=HTML), handler)
    assert result.optional.reputation_check.state == "Check unavailable"
    assert "private" not in result.model_dump_json()
    assert result.core.http_status == 200 and result.optional.performance_summary


@pytest.mark.parametrize("types", [[], ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"], ["NEW_TYPE"]])
def test_positive_and_negative_cache(types):
    clock = [1]
    calls = []

    def handler(req):
        calls.append(req)
        threats = [{"url": URL, "threatTypes": types}] if types else []
        return httpx.Response(200, json={"cacheDuration": "1.5s", "threats": threats})

    service = provider(handler, lambda: clock[0])

    async def check():
        results = await asyncio.gather(service.lookup(URL), service.lookup(URL + "?token=hidden"))
        assert len(calls) == 1
        item = results[0]
        assert (item.state == "Potential threat reported") == bool(types)
        assert len(item.categories) == len(types)
        assert bool(item.advisory_url and item.attribution and item.links) == bool(types)
        clock[0] = 2.5
        await service.lookup(URL)
        assert len(calls) == 2
    asyncio.run(check())


def test_quota_backoff():
    calls = []
    clock = [0]

    def handler(req):
        calls.append(req)
        return httpx.Response(429, headers={"Retry-After":"10"})

    service = provider(handler, lambda: clock[0])
    for second in [0, 9, 10]:
        clock[0] = second
        assert "quota" in asyncio.run(service.lookup(URL)).detail
    assert len(calls) == 2


@pytest.mark.parametrize("page", [sample(status=403), sample(body=b"\xff"), sample(body=b""),
                                   sample(headers={"Content-Type":"application/json"})])
def test_incomplete_html(page):
    result = run(Options(privacy_review=True, technology_overview=True, performance_summary=True), page)
    assert len(result.optional.unavailable) == 3


def test_rejected_page_stays_offline():
    result = run(Options(reputation_check=True, privacy_review=True), Rejected("Connection failed."),
                 lambda req: pytest.fail("Forbidden request"))
    assert result.optional.reputation_check.state == "Check skipped"
    assert result.optional.unavailable["privacy_review"]
