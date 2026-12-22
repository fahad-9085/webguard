"""WebGuard API for authorized public configuration reviews."""
import asyncio
import logging
from time import monotonic

from fastapi import FastAPI, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException
from starlette.requests import ClientDisconnect

from .config import load_settings
from .assessment import router
from .reports.api import router as report_router
from .reports.store import ReportStore
from .outbound import PageReader
from .optional.reputation import SafeBrowsing, Reputation
from .optional.review import AssessmentService
from .schemas import AssessmentRequest, ErrorResponse, Health, ValidationResult, URLRequest

MAX_INPUT = 16384
logger = logging.getLogger("webguard")


def failure(code, message, headers=None):
    return JSONResponse({"error": message}, status_code=code, headers={
        **(headers or {}), "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"
    })


class RequestLimits:
    """Per-process fixed windows. Use only the socket peer as the key."""

    def __init__(self, app, limit):
        self.app = app
        self.limit = limit
        self.counts = {}
        self.reset = monotonic() + 60

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)

        now = monotonic()
        if now >= self.reset:
            self.counts.clear()
            self.reset = now + 60
        peer = (scope.get("client") or ("unknown",))[0]
        count = self.counts.get(peer, 0)
        if count >= self.limit or (count == 0 and len(self.counts) >= 4096):
            retry = str(int(self.reset - now) + 1)
            return await failure(429, "Rate limit reached.", {"Retry-After": retry})(scope, receive, send)
        self.counts[peer] = count + 1

        if scope["method"] == "POST":
            request = Request(scope, receive)
            if request.headers.get("content-type", "").split(";")[0].strip() != "application/json":
                return await failure(415, "Expected JSON.")(scope, receive, send)
            if any(key in request.headers for key in ("authorization", "cookie", "content-encoding")):
                return await failure(400, "Unsupported request headers.")(scope, receive, send)

            # Bound streamed input even if Content-Length is missing or incorrect.
            data = bytearray()

            async def collect():
                async for chunk in request.stream():
                    if len(data) + len(chunk) > MAX_INPUT:
                        return False
                    data.extend(chunk)
                return True

            try:
                if not await asyncio.wait_for(collect(), 5):
                    return await failure(413, "Request too large.")(scope, receive, send)
            except asyncio.TimeoutError:
                return await failure(408, "Request timed out.")(scope, receive, send)
            except ClientDisconnect:
                return

            async def replay():
                nonlocal data
                if data is None:
                    return await receive()
                body, data = bytes(data), None
                return {"type": "http.request", "body": body, "more_body": False}

            return await self.app(scope, replay, send)
        await self.app(scope, receive, send)


def create_app(settings=None):
    settings = settings or load_settings()
    api = FastAPI(title="WebGuard", version="0.9.0", debug=False, redoc_url=None,
                  responses={429: {"model": ErrorResponse}, 500: {"model": ErrorResponse}})
    api.state.reader = PageReader(settings)
    api.state.assessments = AssessmentService(SafeBrowsing(settings), settings)
    api.state.capacity = asyncio.Semaphore(settings.max_concurrent)
    api.state.lookup_slots = asyncio.Semaphore(2)
    api.include_router(router)
    api.state.reports = ReportStore()
    api.state.pdf_slots = asyncio.Semaphore(2)
    api.state.synthetic = False
    api.include_router(report_router)
    api.add_middleware(RequestLimits, limit=settings.rate_per_minute)
    api.add_middleware(CORSMiddleware, allow_origins=list(settings.origins),
                       allow_methods=["GET", "POST"], allow_headers=["Content-Type"],
                       allow_credentials=False, expose_headers=["Content-Disposition"])

    @api.exception_handler(RequestValidationError)
    async def validation_error(request, exc):
        if request.url.path == "/api/report":
            return failure(422, "A valid report token is required.")
        return failure(422, "Check the website address and selected options.")

    @api.exception_handler(HTTPException)
    async def http_error(request, exc):
        return failure(exc.status_code, "Request not supported.", exc.headers)

    @api.exception_handler(Exception)
    async def server_error(request, exc):
        logger.error("Internal request failure")
        return failure(500, "Service unavailable.")

    @api.get("/api/health")
    async def health() -> Health:
        return Health()

    @api.post("/api/validate", responses={
        code: {"model": ErrorResponse} for code in (400, 408, 413, 415, 422)
    })
    async def validate(payload: AssessmentRequest) -> ValidationResult:
        """Check syntax and options locally. No DNS, outbound traffic or assessment."""
        return ValidationResult()

    @api.post("/api/reputation", response_model=Reputation)
    async def reputation(payload: URLRequest, response: Response):
        """Provider lookup only. Never resolve or connect to the submitted host."""
        if api.state.lookup_slots.locked():
            return failure(503, "Reputation service busy. Please retry shortly.")
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        async with api.state.lookup_slots:
            return await api.state.assessments.provider.lookup(payload.url)

    return api


app = create_app()
