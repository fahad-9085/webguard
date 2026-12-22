import logging

import anyio
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, Response
from pydantic import Field

from ..schemas import StrictModel
from .pdf import render_pdf

router = APIRouter()


class Download(StrictModel):
    report_token: str = Field(pattern=r"^[A-Za-z0-9_-]{43}$", repr=False)


@router.post("/api/report", response_class=Response, responses={
    200: {"content": {"application/pdf": {"schema": {"type": "string", "format": "binary"}}}},
    410: {"description": "Assessment expired or no longer available"},
    503: {"description": "PDF renderer busy"},
})
async def download(payload: Download, request: Request):
    """Use the temporary token issued by /api/assess. Never accept client-supplied report content."""
    state = request.app.state
    headers = {"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"}
    saved = state.reports.lookup(payload.report_token)
    if saved is None:
        return JSONResponse({"error": "Report expired or unavailable. Run the assessment again."},
                            status_code=410, headers=headers)
    if state.pdf_slots.locked():
        return JSONResponse({"error": "Report service busy. Please retry."}, status_code=503, headers=headers)
    try:
        async with state.pdf_slots:
            data = await anyio.to_thread.run_sync(render_pdf, saved)
    except Exception:
        logging.getLogger("webguard").error("PDF generation failed")
        return JSONResponse({"error": "Could not generate the PDF. Please retry."},
                            status_code=500, headers=headers)
    headers["Content-Disposition"] = f'attachment; filename="{saved.filename}"'
    return Response(data, media_type="application/pdf", headers=headers)
