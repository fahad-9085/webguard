"""Deterministic mock provider. Never reads the environment or uses the network."""
import asyncio

import httpx

from app.config import Settings
from app.optional.reputation import SafeBrowsing
from app.optional.review import AssessmentService
from app.schemas import AssessmentRequest, Options
from examples.pages import URL, sample

HTML = b"""
<meta name="generator" content="WordPress">
<meta name="library" content="Bootstrap 5.3.3">
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Inter">
<script src="https://cdn.example/site.js"></script>
<img src="/local.png"><img src="https://images.example/photo.png">
"""


async def demo():
    request = AssessmentRequest(url=URL, options=Options(
        technology_overview=True, privacy_review=True, performance_summary=True, reputation_check=True))
    page = sample(body=HTML)
    page.initial_response_ms = 73
    provider = SafeBrowsing(Settings(google_safe_browsing_api_key="fixture-only"),
                            transport=httpx.MockTransport(lambda req: httpx.Response(503)))
    result = await AssessmentService(provider).assess(request, page)
    print("SYNTHETIC PAGE AND SIMULATED PROVIDER OUTAGE - OFFLINE")
    print(result.optional.model_dump_json(indent=2))
    print("Core findings retained:", len(result.core.findings))


if __name__ == "__main__":
    asyncio.run(demo())
