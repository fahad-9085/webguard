from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from .policy import Rejected, target


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)


class Options(StrictModel):
    technology_overview: bool = False
    reputation_check: bool = False
    privacy_review: bool = False
    performance_summary: bool = False


class URLRequest(StrictModel):
    url: str = Field(min_length=1, max_length=2048, repr=False)

    @field_validator("url")
    @classmethod
    def normalize(cls, value):
        try:
            return str(target(value))
        except Rejected as error:
            raise ValueError(str(error)) from None


class AssessmentRequest(URLRequest):
    options: Options = Field(default_factory=Options)
    authorized: bool = False
    tool: Literal["tls", "headers", "technology"] | None = None


class Health(StrictModel):
    status: str = "ok"


class ValidationResult(StrictModel):
    status: str = "format_valid"
    message: str = "Format accepted. No DNS lookup or assessment was performed."


class ErrorResponse(StrictModel):
    error: str
