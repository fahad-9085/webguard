"""Read configuration once at startup. Fail closed on invalid limits."""
import os
import re
from pathlib import Path

from dotenv import load_dotenv
from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator


class Settings(BaseModel):
    model_config = ConfigDict(frozen=True)
    origins: tuple[str, ...] = ("http://localhost:5173", "http://127.0.0.1:5173")
    rate_per_minute: int = Field(30, ge=1, le=300)
    max_concurrent: int = Field(4, ge=1, le=16)
    total_seconds: float = Field(12, gt=0, le=30)
    max_response_bytes: int = Field(1048576, ge=1, le=2097152)
    max_redirects: int = Field(3, ge=0, le=5)
    # Live OSV.dev dependency lookups (package name + version only).
    # Disable for fully offline use; bundled Retire.js matching still runs.
    osv_enabled: bool = True
    osv_timeout_seconds: float = Field(8, gt=0, le=20)
    osv_max_lookups: int = Field(25, ge=0, le=100)
    # Public-exposure checks for ten fixed sensitive paths (authorized
    # full assessments only, status/headers only, contents never read
    # into results). Disable to return to the one-page-request model.
    exposure_checks_enabled: bool = True
    exposure_timeout_seconds: float = Field(5, gt=0, le=15)
    google_safe_browsing_api_key: SecretStr | None = Field(None, repr=False, exclude=True)

    @field_validator("origins")
    @classmethod
    def exact_origins(cls, origins):
        for origin in origins:
            if not re.fullmatch(r"https?://[a-zA-Z0-9.-]+(:[0-9]{1,5})?", origin):
                raise ValueError("Expected explicit HTTP(S) origins")
        return origins


def load_settings():
    load_dotenv(Path(__file__).resolve().parents[1] / ".env", interpolate=False)
    values = {}
    for name in Settings.model_fields:
        variable = name.upper() if name == "google_safe_browsing_api_key" else "WEBGUARD_" + name.upper()
        value = os.getenv(variable)
        if value is not None:
            values[name] = value.split(",") if name == "origins" else value
    return Settings(**values)
