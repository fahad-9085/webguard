"""Python version guardrails.

A user machine with only Python 3.10 could not create the documented
environment (`py -3.13` -> "Python 3.13 not found"). The pinned
dependencies require 3.11+ (soupsieve >=3.11.5, Pillow >=3.11), so
3.10 is not a supported setup; these tests keep the application code
free of newer syntax/APIs anyway, so the version guard in
app/__init__.py can print clear instructions instead of a traceback.
"""
import ast
from datetime import timezone
from pathlib import Path

from app.clock import UTC

BACKEND = Path(__file__).resolve().parents[1]


def test_clock_utc_matches_stdlib():
    assert UTC == timezone.utc


def test_source_parses_as_python_310():
    sources = list((BACKEND / "app").rglob("*.py")) + \
        list((BACKEND / "examples").rglob("*.py"))
    assert sources
    for path in sources:
        ast.parse(path.read_text(encoding="utf-8"), filename=str(path),
                  feature_version=(3, 10))


def test_no_datetime_utc_imports_outside_clock():
    for path in (BACKEND / "app").rglob("*.py"):
        if path.name == "clock.py":
            continue
        assert "from datetime import UTC" not in path.read_text(encoding="utf-8"), path
        assert "datetime.UTC" not in path.read_text(encoding="utf-8"), path
