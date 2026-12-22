"""One bounded request per review. No jobs, history or stored result URLs."""
import asyncio
import json
import logging
from contextlib import aclosing
from time import monotonic

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, StreamingResponse

from .optional.review import Assessment
from .tools import ToolResult, run_tool
from .outbound import CertificateRejected
from .policy import Rejected
from .schemas import AssessmentRequest, ErrorResponse
from .reports.store import snapshot

router = APIRouter()
STREAM = "application/x-ndjson"
PRIVATE = {"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"}


class Report(Assessment):
    duration_ms: int
    report_token: str
    report_id: str


def failure(status, message):
    return JSONResponse({"error": message}, status_code=status, headers=PRIVATE)


def user_error(exc):
    messages = {
        "Request timed out.", "Domain could not be resolved.", "Connection failed.",
        "Invalid response or connection failure.", "Restricted network destination.",
        "Service busy.", "Resolver busy.", "Redirect limit reached.", "Invalid redirect.",
        "Insecure redirect.", "Response too large.", "Unsupported response encoding.",
    }
    return str(exc) if str(exc) in messages else "Unsupported address or unsafe redirect."


async def events(state, payload):
    started = monotonic()
    async with state.capacity:
        try:
            yield {"stage": "reading"}
            try:
                observation = await state.reader.fetch(payload.url)
            except CertificateRejected as exc:
                # A failed certificate check is a real finding, without a page.
                observation = exc
            except Rejected as exc:
                yield {"error": user_error(exc)}
                return

            yield {"stage": "reviewing", "page_available": not isinstance(observation, Rejected)}
            if not isinstance(observation, Rejected):
                # Owner-approved exposure checks (2026-12-22). This route
                # already required explicit authorization; the public
                # reputation route never reaches here. TLS reporting uses
                # only the negotiated version of the verified session:
                # accepted-version probing was removed by the owner after
                # it warned on a well-secured site that negotiates TLS 1.3
                # while still accepting legacy versions for compatibility.
                settings = getattr(state.reader, "settings", None)
                if payload.tool is None:
                    if getattr(settings, "exposure_checks_enabled", True):
                        try:
                            observation.exposure = await state.reader.check_exposure(
                                observation.url)
                        except Exception:
                            observation.exposure = ()
                    else:
                        observation.exposure_disabled = True
            if payload.tool:
                result = await asyncio.to_thread(run_tool, payload, observation, state.assessments)
                yield {"result": result.model_dump(mode="json")}
                return
            service = state.assessments
            result = await asyncio.to_thread(service.prepare, payload, observation)
            if payload.options.reputation_check and not isinstance(observation, Rejected):
                yield {"stage": "reputation"}
                result.optional.reputation_check = await service.provider.lookup(payload.url)
            yield {"stage": "preparing", "reputation": result.optional.reputation_check.state}
            saved = snapshot(result, round((monotonic() - started) * 1000), state.synthetic)
            report = Report(core=result.core, optional=result.optional, score=result.score,
                            recommendations=result.recommendations,
                            duration_ms=saved.duration_ms, report_id=saved.identifier,
                            report_token=state.reports.save(saved))
            yield {"result": report.model_dump(mode="json")}
        except Exception:
            logging.getLogger("webguard").error("Assessment interrupted")
            yield {"error": "Assessment could not be completed."}


async def lines(state, payload):
    async with aclosing(events(state, payload)) as updates:
        async for event in updates:
            yield json.dumps(event, separators=(",", ":")) + "\n"


@router.post("/api/assess", response_model=Report | ToolResult, responses={
    200: {"content": {STREAM: {"schema": {"type": "string"}}}},
    **{code: {"model": ErrorResponse} for code in (403, 422, 502, 503)},
})
async def assess(request: Request, payload: AssessmentRequest):
    """Review one public page after explicit user authorization. Set Accept:
    application/x-ndjson for stage events followed by exactly one result or
    error. Otherwise return JSON.
    """
    state = request.app.state
    if not payload.authorized:
        return failure(403, "Confirm that you own this website or have explicit permission to assess it.")
    if state.capacity.locked():
        return failure(503, "Service busy. Try again shortly.")
    if STREAM in request.headers.get("accept", ""):
        return StreamingResponse(lines(state, payload), media_type=STREAM,
                                 headers={**PRIVATE, "X-Accel-Buffering": "no"})
    async with aclosing(events(state, payload)) as updates:
        async for event in updates:
            if "error" in event:
                return failure(502, event["error"])
            if "result" in event:
                return JSONResponse(event["result"], headers=PRIVATE)
