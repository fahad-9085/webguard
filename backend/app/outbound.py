"""Bounded internal page reader. No route returns fetched content."""
import asyncio
import secrets
import socket
import ssl
from time import monotonic
from dataclasses import dataclass, field
from urllib.parse import urlsplit

import httpx

from .config import Settings
from .checks.cookies import attributes, cookie_name
from .checks.models import Certificate
from .checks.exposure import PATHS as EXPOSURE_PATHS
from .checks.exposure import ResponseMeta, classify as classify_exposure
from .checks.tls import session_certificate
from .policy import Rejected, clean_text, public_address, target

REDIRECTS = {301, 302, 303, 307, 308}


def certificate_failure(error):
    # HTTP transports may suppress chained causes or wrap the original
    # exception as an argument. Never parse or return raw exception text.
    pending = [error]
    seen = set()
    while pending:
        current = pending.pop()
        if isinstance(current, ssl.SSLCertVerificationError):
            return current
        if isinstance(current, BaseException) and id(current) not in seen:
            seen.add(id(current))
            pending.extend([current.__cause__, current.__context__, *current.args])
    return None


class CertificateRejected(Rejected):
    def __init__(self, error):
        super().__init__("Certificate verification failed.")
        self.code = getattr(error, "verify_code", None)


def redirect_target(current, location):
    clean_text(location)
    # Validate raw authorities before a URL join can erase empty credentials
    # or an empty port. Only path-relative references need joining.
    if location.startswith("//"):
        destination = target(current.scheme + ":" + location)
    elif urlsplit(location).scheme:
        if "://" not in location:
            raise Rejected("Invalid redirect.")
        destination = target(location)
    else:
        destination = target(str(current.join(location)))
    if current.scheme == "https" and destination.scheme != "https":
        raise Rejected("Insecure redirect.")
    return destination


@dataclass
class Page:
    url: httpx.URL = field(repr=False)
    status: int
    headers: httpx.Headers = field(repr=False)
    body: bytes = field(repr=False)
    certificate: Certificate | None = None
    cookies: tuple = field(init=False, repr=False)
    cookie_names: tuple = field(init=False, repr=False)
    elapsed_ms: int | None = None
    redirects: int = 0
    initial_response_ms: int | None = None
    # Filled by the assessment flow after the page request, only for
    # authorized full assessments. None means "not run".
    exposure: tuple | None = None
    exposure_disabled: bool = False

    def __post_init__(self):
        # Discard Set-Cookie before handing the response to other modules.
        lines = self.headers.get_list("set-cookie")
        self.cookies = tuple(attributes(line) for line in lines)
        # Names only, for fingerprinting; values never leave this object.
        self.cookie_names = tuple(cookie_name(line) for line in lines)
        self.headers = httpx.Headers(self.headers)
        self.headers.pop("set-cookie", None)


async def read_limited(response, limit):
    # Raw, identity-only bytes avoid decompressing untrusted compressed bodies.
    if response.headers.get("content-encoding", "identity").lower() != "identity":
        raise Rejected("Unsupported response encoding.")
    length = response.headers.get("content-length")
    if length is not None:
        if not length.isascii() or not length.isdecimal() or len(length) > 10:
            raise Rejected("Invalid response length.")
        if int(length) > limit:
            raise Rejected("Response too large.")
    data = bytearray()
    async for chunk in response.aiter_raw():
        if len(chunk) > limit - len(data):
            raise Rejected("Response too large.")
        data.extend(chunk)
    return bytes(data)



# --- Public-exposure checks (owner-approved 2026-12-22) -------------------
# Reuses PageReader.resolve(), so destinations pass the same public-IP
# SSRF validation as the page request, connecting to the vetted numeric
# address with the original hostname for Host/SNI. Never runs for the
# public reputation mode; the assessment flow decides when to call it
# (authorized full assessments only). TLS reporting needs no extra
# connections: it uses the negotiated version of the verified session.

def _content_length(headers):
    value = headers.get("content-length")
    if value is None or not value.isascii() or not value.isdecimal() \
            or len(value) > 12:
        return None
    return int(value)


async def _exposure_meta(reader, address, url, path):
    """HEAD one fixed path; GET prefix only if HEAD is unsupported.

    Returns ResponseMeta (status/headers only) or None on failure. Any
    body bytes from the GET fallback are counted up to 512 and discarded
    immediately; they are never stored, logged or returned.
    """
    timeout = reader.settings.exposure_timeout_seconds
    port = 443 if url.scheme == "https" else 80
    for method in ("HEAD", "GET"):
        request = httpx.Request(
            method, url.copy_with(host=address, path=path, query=None),
            headers={"Host": url.host, "Accept-Encoding": "identity",
                     "User-Agent": "WebGuard/0.3"},
            extensions={"sni_hostname": url.host,
                        "timeout": {"connect": timeout, "read": timeout,
                                    "write": timeout, "pool": 1}})
        try:
            async with httpx.AsyncHTTPTransport(verify=True, trust_env=False) as transport:
                response = await transport.handle_async_request(request)
                try:
                    if method == "HEAD" and response.status_code in {405, 501}:
                        continue  # Server cannot do HEAD; try the GET fallback.
                    body_bytes = None
                    if method == "GET":
                        body_bytes = 0
                        async for chunk in response.aiter_raw():
                            body_bytes += len(chunk)
                            if body_bytes >= 512:
                                break
                        body_bytes = min(body_bytes, 512)
                    return ResponseMeta(response.status_code,
                                        response.headers.get("content-type"),
                                        _content_length(response.headers),
                                        body_bytes)
                finally:
                    await response.aclose()
        except (httpx.HTTPError, OSError, ValueError):
            return None
    return None


async def _check_exposure(reader, url):
    port = 443 if url.scheme == "https" else 80
    address = await reader.resolve(url.host, port)
    # Baseline first: how does this site answer a path that cannot exist?
    baseline_path = "/webguard-nonexistent-" + secrets.token_hex(6)
    baseline = await _exposure_meta(reader, address, url, baseline_path)
    slots = asyncio.Semaphore(4)

    async def one(path):
        async with slots:
            meta = await _exposure_meta(reader, address, url, path)
            return classify_exposure(path, meta, baseline)

    return tuple(await asyncio.gather(*(one(path) for path, _, _ in EXPOSURE_PATHS)))


class PageReader:
    def __init__(self, settings: Settings):
        self.settings = settings
        self.slots = asyncio.Semaphore(settings.max_concurrent)
        self.dns_slots = asyncio.Semaphore(settings.max_concurrent)

    async def resolve(self, host, port):
        # Bound DNS jobs even if the caller times out while the OS is resolving.
        if self.dns_slots.locked():
            raise Rejected("Resolver busy.")
        await self.dns_slots.acquire()
        loop = asyncio.get_running_loop()

        def lookup():
            try:
                # Absolute DNS name prevents local search suffix expansion.
                return socket.getaddrinfo(host + ".", port, type=socket.SOCK_STREAM)
            finally:
                loop.call_soon_threadsafe(self.dns_slots.release)

        job = loop.run_in_executor(None, lookup)
        job.add_done_callback(lambda task: None if task.cancelled() else task.exception())
        answers = await asyncio.shield(job)
        if not answers:
            raise Rejected("Domain could not be resolved.")
        # Reject the whole set if even one answer is private or ambiguous.
        addresses = [public_address(row[4][0]) for row in answers]
        return addresses[0]

    async def fetch(self, value: str) -> Page:
        if self.slots.locked():
            raise Rejected("Service busy.")
        async with self.slots:
            try:
                return await asyncio.wait_for(
                    self._follow(target(value)), self.settings.total_seconds
                )
            except (asyncio.TimeoutError, httpx.TimeoutException):
                raise Rejected("Request timed out.") from None
            except socket.gaierror:
                raise Rejected("Domain could not be resolved.") from None
            except httpx.ConnectError as error:
                certificate_error = certificate_failure(error)
                if certificate_error is not None:
                    raise CertificateRejected(certificate_error) from None
                raise Rejected("Connection failed.") from None
            except (httpx.HTTPError, httpx.InvalidURL, OSError, ValueError):
                raise Rejected("Invalid response or connection failure.") from None

    async def _follow(self, url):
        started = monotonic()
        for hop in range(self.settings.max_redirects + 1):
            host = url.host
            port = 443 if url.scheme == "https" else 80
            address = await self.resolve(host, port)
            # Connect to a vetted numeric IP, never resolve the domain a second
            # time. Preserve Host and TLS identity. Never reuse across origins.
            request = httpx.Request(
                "GET", url.copy_with(host=address),
                headers={"Host": host, "Accept-Encoding": "identity",
                         "Accept": "text/html", "User-Agent": "WebGuard/0.3"},
                extensions={"sni_hostname": host,
                            "timeout": {"connect": 4, "read": 5, "write": 4, "pool": 1}},
            )
            # Direct transport has no cookie jar, proxy discovery or automatic redirects.
            async with httpx.AsyncHTTPTransport(verify=True, trust_env=False) as transport:
                response = await transport.handle_async_request(request)
                if hop == 0:
                    initial_ms = round((monotonic() - started) * 1000)
                try:
                    if response.status_code not in REDIRECTS:
                        # The TLS session can disappear once the stream closes.
                        cert = session_certificate(response) if url.scheme == "https" else None
                        body = await read_limited(response, self.settings.max_response_bytes)
                        return Page(url, response.status_code, response.headers, body,
                                    initial_response_ms=initial_ms,
                                    certificate=cert, redirects=hop,
                                    elapsed_ms=round((monotonic() - started) * 1000))
                    if hop == self.settings.max_redirects:
                        raise Rejected("Redirect limit reached.")
                    locations = response.headers.get_list("location")
                    if len(locations) != 1:
                        raise Rejected("Invalid redirect.")
                    url = redirect_target(url, locations[0])
                finally:
                    await response.aclose()

    async def check_exposure(self, url):
        """Check the fixed sensitive paths on the assessed origin only."""
        return await _check_exposure(self, url)
