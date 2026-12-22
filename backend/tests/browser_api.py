"""Loopback-only Playwright fixtures. Never contact a site or provider."""
import asyncio
from datetime import datetime, timedelta

from app.clock import UTC

import httpx

from app.config import Settings
from app.main import create_app
from app.optional.reputation import SafeBrowsing
from app.policy import Rejected
from examples.pages import HEADERS, sample
from examples.optional import HTML


class LocalPages:
    cancelled = 0

    async def check_exposure(self, url):
        from app.checks.exposure import PATHS
        from app.checks.models import ExposureResult
        return tuple(ExposureResult(path=path, state="not_found", status=404,
                                    detail="simulated") for path, _, _ in PATHS)

    async def fetch(self, url):
        path = httpx.URL(url).path
        if path == "/waiting":
            try:
                await asyncio.Event().wait()
            except asyncio.CancelledError:
                self.cancelled += 1
                raise
        if path == "/timeout":
            raise Rejected("Request timed out.")
        if path == "/restricted":
            return sample(status=403, url=url, days=None, headers={}, cookie=None, body=b"")
        page = sample(url=url, body=HTML, headers={
            name: value for name, value in HEADERS.items() if name != "X-Content-Type-Options"
        })
        page.certificate.valid_until = datetime.now(UTC) + timedelta(days=75)
        page.certificate.valid_from = datetime.now(UTC) - timedelta(days=15)
        page.certificate.cipher = "TLS_AES_256_GCM_SHA384"
        page.certificate.dns_names = ("lab.example", "www.lab.example")
        page.certificate.subject = "lab.example"
        page.initial_response_ms = 52
        return page


def provider(request):
    if "/failure" in request.url.params["urls"]:
        return httpx.Response(503)
    return httpx.Response(200, json={"cacheDuration": "1s", "threats": [
        {"url": "https://lab.example/", "threatTypes": ["SOCIAL_ENGINEERING"]}]})


settings = Settings(origins=("http://127.0.0.1:5174",), osv_enabled=False,
                    google_safe_browsing_api_key="synthetic", rate_per_minute=200)
app = create_app(settings)
app.state.synthetic = True
app.state.reader = LocalPages()
app.state.assessments.provider = SafeBrowsing(settings, transport=httpx.MockTransport(provider))


@app.get("/test/cancelled")
async def cancellation_count():
    return {"count": app.state.reader.cancelled}
