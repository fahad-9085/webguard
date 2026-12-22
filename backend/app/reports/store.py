"""Short-lived snapshots, restricted to the validated assessment model."""
import asyncio
import secrets
from collections import OrderedDict
from dataclasses import dataclass
from ..clock import UTC
from urllib.parse import urlsplit

from ..optional.review import Assessment


@dataclass(frozen=True)
class Snapshot:
    assessment: Assessment
    duration_ms: int
    identifier: str
    synthetic: bool = False

    @property
    def filename(self):
        core = self.assessment.core
        host = urlsplit(core.submitted_url).hostname or "site"
        date = core.assessed_at.astimezone(UTC).date()
        return f"WebGuard_Report_{host[:120]}_{date}.pdf"


class ReportStore:
    """Used on the API event loop. Timers also expire idle entries."""

    def __init__(self, limit=32, ttl=900):
        self.limit = limit
        self.ttl = ttl
        self.entries = OrderedDict()

    def save(self, snapshot):
        token = secrets.token_urlsafe(32)
        if len(self.entries) >= self.limit:
            _, (_, timer) = self.entries.popitem(last=False)
            timer.cancel()
        timer = asyncio.get_running_loop().call_later(self.ttl, self.entries.pop, token, None)
        self.entries[token] = (snapshot, timer)
        return token

    def lookup(self, token):
        entry = self.entries.get(token)
        return entry[0] if entry else None


def snapshot(assessment, duration_ms, synthetic=False):
    return Snapshot(assessment, duration_ms, "WG-" + secrets.token_hex(6).upper(), synthetic)
