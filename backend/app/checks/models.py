"""Serializable, public evidence. Never include raw pages or response headers."""
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict

Status = Literal["passed", "attention", "warning", "information", "unavailable", "not_applicable"]


class Finding(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    category: str
    name: str
    status: Status
    evidence: str
    why: str
    action: str
    reference: str
    # Optional explicit score deduction for a present-but-weak result
    # (for example a broad CSP). None means scoring.py's rubric decides.
    deduction: float | None = None


class Certificate(BaseModel):
    # Human-readable issuer, organization first: "Let's Encrypt (YE1)".
    # YE1 alone is only the intermediate's common name, which confused
    # users; the full distinguished name stays in issuer_details.
    issuer: str | None = None
    issuer_organization: str | None = None
    issuer_common_name: str | None = None
    subject: str | None = None
    valid_from: datetime | None = None
    valid_until: datetime | None = None
    days_remaining: int | None = None
    hostname_valid: bool | None = None
    trusted: bool | None = None
    tls_version: str | None = None
    cipher: str | None = None
    dns_names: tuple[str, ...] = ()
    issuer_details: str | None = None
    subject_details: str | None = None



class ExposureResult(BaseModel):
    """One fixed sensitive path checked by status and headers only.

    File contents are never downloaded into a result, stored or displayed;
    only the HTTP status and content type are kept as evidence.
    """
    model_config = ConfigDict(extra="forbid", frozen=True)
    path: str
    state: Literal["exposed", "not_found", "ambiguous", "could_not_check"]
    status: int | None = None
    content_type: str | None = None
    detail: str


class Review(BaseModel):
    submitted_url: str
    final_url: str | None = None
    assessed_at: datetime
    duration_ms: int | None = None
    http_status: int | None = None
    content_type: str | None = None
    https: bool | None = None
    certificate: Certificate | None = None
    exposure: list[ExposureResult] = []
    findings: list[Finding]
