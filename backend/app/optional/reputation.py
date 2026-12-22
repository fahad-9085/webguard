"""Google Safe Browsing v5 URL lookup for non-commercial use."""
import asyncio
import hashlib
import json
import re
from time import monotonic
from typing import Literal

import httpx
from pydantic import BaseModel, ConfigDict

from ..outbound import read_limited
from ..policy import Rejected, target

ENDPOINT = "https://safebrowsing.googleapis.com/v5/urls:search"
ADVISORY = "https://developers.google.com/safe-browsing/v4/advisory"
HELP = "https://developers.google.com/search/docs/monitor-debug/security/"
THREATS = {
    "MALWARE": ("Potential malware", HELP + "malware"),
    "SOCIAL_ENGINEERING": ("Potential social engineering or phishing", HELP + "social-engineering"),
    "UNWANTED_SOFTWARE": ("Potential unwanted software", HELP + "malware"),
    "POTENTIALLY_HARMFUL_APPLICATION": (
        "Potentially harmful application",
        "https://developers.google.com/android/play-protect/potentially-harmful-applications"),
}


class Reputation(BaseModel):
    model_config = ConfigDict(frozen=True)
    state: Literal["Check skipped", "Check unavailable", "No known threats found", "Potential threat reported"]
    detail: str
    categories: tuple[str, ...] = ()
    links: tuple[str, ...] = ()
    attribution: str | None = None
    advisory_url: str | None = None


def unavailable(reason):
    return Reputation(state="Check unavailable", detail=reason)


def parse_response(body):
    data = json.loads(body)
    if not isinstance(data, dict) or "error" in data:
        raise ValueError
    duration = data.get("cacheDuration")
    if not isinstance(duration, str) or not re.fullmatch(r"[0-9]{1,12}(\.[0-9]{1,9})?s", duration):
        raise ValueError
    seconds = float(duration[:-1])
    # Empty repeated protobuf fields may be omitted in the JSON representation.
    matches = data.get("threats", [])
    if not isinstance(matches, list):
        raise ValueError
    if not matches:
        return seconds, Reputation(state="No known threats found",
                                   detail="No provider match. Risk may still exist.")
    labels, links = set(), set()
    for match in matches:
        if not isinstance(match, dict) or not isinstance(match.get("url"), str) or not match["url"]:
            raise ValueError
        kinds = match.get("threatTypes")
        if not isinstance(kinds, list) or not kinds:
            raise ValueError
        for kind in kinds:
            if not isinstance(kind, str) or not kind.strip():
                raise ValueError
            label, link = THREATS.get(kind, ("Possible risk reported by provider", ADVISORY))
            labels.add(label)
            links.add(link)
    return seconds, Reputation(
        state="Potential threat reported", detail="This page may pose a risk. Provider reports can be mistaken.",
        categories=tuple(sorted(labels)), links=tuple(sorted(links)),
        attribution="Advisory provided by Google", advisory_url=ADVISORY,
    )


class SafeBrowsing:
    """Share one instance per application. No persistent browsing history."""

    def __init__(self, settings, *, transport=None, clock=monotonic):
        self.key = settings.google_safe_browsing_api_key
        self.transport = transport
        self.clock = clock
        self.cache = {}
        self.lock = asyncio.Lock()
        self.retry_at = 0

    async def lookup(self, submitted):
        if not self.key or not self.key.get_secret_value().strip():
            return unavailable("Google Safe Browsing API key is missing.")
        try:
            url = target(submitted).copy_with(query=None, fragment=None)
            return await asyncio.wait_for(self._cached(str(url)), timeout=12)
        except (TimeoutError, httpx.TimeoutException):
            return unavailable("Reputation lookup timed out. Retry shortly. If it persists, check backend connectivity to Google Safe Browsing.")
        except (Rejected, httpx.HTTPError, OSError, ValueError, RecursionError):
            return unavailable("Invalid request or unavailable provider response.")

    async def _cached(self, address):
        # Keep only a digest and sanitized result. Serialize concurrent misses
        # so repeated requests for the same page do not consume extra quota.
        key = hashlib.sha256(address.encode()).digest()
        async with self.lock:
            now = self.clock()
            self.cache = {k: v for k, v in self.cache.items() if v[0] > now}
            if key in self.cache:
                return self.cache[key][1]
            if now < self.retry_at:
                return unavailable("Provider quota reached. Try again later.")
            if len(self.cache) >= 1024:
                return unavailable("Lookup capacity reached. Try later.")
            request = httpx.Request(
                # Google may return protobuf even with an Accept header.
                "GET", ENDPOINT, params={"urls": address, "alt": "json"},
                headers={"X-Goog-Api-Key": self.key.get_secret_value().strip(),
                         "Accept-Encoding": "identity", "Accept": "application/json"},
                extensions={"timeout": {"connect": 4, "read": 6, "write": 3, "pool": 1}},
            )
            # Direct transport avoids ambient proxies, request URL logs, cookie
            # persistence and redirects that could forward the API key.
            async with self.transport or httpx.AsyncHTTPTransport(trust_env=False) as transport:
                try:
                    response = await transport.handle_async_request(request)
                except httpx.ConnectTimeout:
                    # Retry only a connection timeout, within the original overall deadline.
                    response = await transport.handle_async_request(request)
                try:
                    if response.status_code == 429:
                        delay = response.headers.get("retry-after", "")
                        seconds = int(delay) if re.fullmatch(r"[0-9]{1,8}", delay) else 60
                        self.retry_at = self.clock() + max(1, seconds)
                        return unavailable("Provider quota reached. Try again later.")
                    if response.status_code in {401, 403}:
                        if "application/json" not in response.headers.get("content-type", "").lower():
                            return unavailable(f"Lookup blocked (HTTP {response.status_code}). Unexpected response. Check network filtering and API access.")
                        return unavailable(f"Google denied access (HTTP {response.status_code}). Ask the operator to check Safe Browsing API enablement and key restrictions in Google Cloud.")
                    if response.status_code != 200:
                        return unavailable("Provider request failed.")
                    if response.is_stream_consumed:  # Pre-buffered test transport.
                        body = response.content
                        if len(body) > 65536:
                            raise ValueError
                    else:
                        body = await read_limited(response, 65536)
                    ttl, result = parse_response(body)
                    self.cache[key] = (self.clock() + ttl, result)
                    return result
                finally:
                    await response.aclose()
