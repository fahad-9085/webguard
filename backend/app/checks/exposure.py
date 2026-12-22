"""Public-exposure checks for a small fixed list of sensitive paths.

Approved by the project owner on 2026-12-22 (see docs/SECURITY.md).
Safeguards, in order of importance:

* Authorized full assessments only; never the public reputation mode.
* A fixed list of ten well-known paths. No wordlists, no enumeration.
* Same origin as the assessed URL, through the SSRF-validated reader.
* HEAD requests first; redirects are never followed.
* File contents are NEVER downloaded into a result, stored, logged or
  displayed. Evidence is the HTTP status and content type only. The one
  exception is a streamed GET fallback (when HEAD is unsupported) that
  reads at most a few hundred bytes and discards them immediately,
  keeping only whether any body bytes arrived.
* A random nonexistent path is checked first as a baseline, so sites
  that answer every path with the same page (SPA catch-alls, soft 404s)
  do not produce false positives.
"""
from .models import ExposureResult, Finding

REFERENCE = "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/04-Review_Old_Backup_and_Unreferenced_Files_for_Sensitive_Information"

# (path, severity when confirmed exposed, plain-English description)
# "attention" = secrets or source likely readable; "warning" = information
# disclosure that should still be removed.
PATHS = (
    ("/.env", "attention", "environment file that often holds secrets"),
    ("/.git/HEAD", "attention", "Git repository metadata"),
    ("/.git/config", "attention", "Git configuration, which can reveal remotes"),
    ("/.aws/credentials", "attention", "cloud credential file"),
    ("/wp-config.php.bak", "attention", "WordPress configuration backup"),
    ("/config.php.bak", "attention", "configuration backup"),
    ("/backup.zip", "attention", "site backup archive"),
    ("/database.sql", "attention", "database dump"),
    ("/phpinfo.php", "warning", "PHP configuration disclosure page"),
    ("/.DS_Store", "warning", "macOS folder metadata that lists file names"),
)
SEVERITY = {path: level for path, level, _ in PATHS}
# Paths whose real content is never an HTML page. A 200 text/html answer
# for one of these is a login/error/SPA page, not the file itself.
NON_HTML = {path for path, _, _ in PATHS if path != "/phpinfo.php"}


class ResponseMeta:
    """Status and headers of one exposure response. Never the body."""

    def __init__(self, status, content_type=None, content_length=None,
                 body_bytes=None):
        self.status = status
        self.content_type = (content_type or "").partition(";")[0].strip().lower() or None
        self.content_length = content_length
        # Only for the GET fallback: how many prefix bytes arrived (the
        # bytes themselves were discarded by the reader).
        self.body_bytes = body_bytes


def _similar(meta, baseline):
    """True when a response looks like the soft-404 baseline page."""
    if baseline is None or baseline.status != 200 or meta.status != 200:
        return False
    if meta.content_type != baseline.content_type:
        return False
    lengths = (meta.content_length, baseline.content_length)
    if all(length is not None for length in lengths):
        bigger = max(lengths) or 1
        return abs(lengths[0] - lengths[1]) <= max(64, bigger // 10)
    # Without lengths, same status and type is the best available signal.
    return True


def classify(path, meta, baseline=None):
    """Turn response metadata into exposed / not found / ambiguous.

    Ambiguous means the server answered in a way that cannot confirm or
    rule out exposure without reading content, which WebGuard refuses
    to do. It is reported honestly instead of guessed.
    """
    if meta is None:
        return ExposureResult(path=path, state="could_not_check",
                              detail="Could not check (request failed or timed out)")
    status, kind = meta.status, meta.content_type
    evidence = f"HTTP {status}" + (f", {kind}" if kind else "")
    if status in {404, 410}:
        return ExposureResult(path=path, state="not_found", status=status,
                              content_type=kind, detail=f"Not exposed ({evidence})")
    if status in {401, 403}:
        return ExposureResult(path=path, state="not_found", status=status,
                              content_type=kind,
                              detail=f"Not publicly readable ({evidence}; access denied)")
    if 300 <= status < 400:
        # A redirect to a login or home page is not exposure, and
        # WebGuard never follows it to find out more.
        return ExposureResult(path=path, state="not_found", status=status,
                              content_type=kind,
                              detail=f"Not exposed ({evidence}; redirect not followed)")
    if status != 200:
        return ExposureResult(path=path, state="could_not_check", status=status,
                              content_type=kind,
                              detail=f"Could not check ({evidence})")
    # HTTP 200 from here. Guard against soft 404 / SPA catch-all pages.
    if _similar(meta, baseline):
        return ExposureResult(path=path, state="not_found", status=status,
                              content_type=kind,
                              detail=f"Not exposed ({evidence}; same response as a "
                                     "nonexistent path, so this is the site's "
                                     "catch-all page)")
    if meta.content_length == 0 or meta.body_bytes == 0:
        return ExposureResult(path=path, state="ambiguous", status=status,
                              content_type=kind,
                              detail=f"Answered {evidence} with an empty body; "
                                     "content was not inspected")
    if kind == "text/html" and path in NON_HTML:
        return ExposureResult(path=path, state="ambiguous", status=status,
                              content_type=kind,
                              detail=f"Answered {evidence}; an HTML page is not "
                                     "this file, but content was not inspected "
                                     "to confirm what it is")
    if path == "/phpinfo.php" and kind == "text/html":
        return ExposureResult(path=path, state="ambiguous", status=status,
                              content_type=kind,
                              detail=f"Answered {evidence} unlike a nonexistent "
                                     "path; content was not inspected, so treat "
                                     "this as a possible phpinfo page")
    return ExposureResult(path=path, state="exposed", status=status,
                          content_type=kind,
                          detail=f"Publicly readable ({evidence}; content not downloaded)")


def exposure_finding(results):
    """One combined finding so exposure cannot dominate the score.

    It sits in the content category (15% weight, shared with the other
    content checks): a confirmed secret file costs real points without
    single-handedly deciding the grade.
    """
    exposed = [row for row in results if row.state == "exposed"]
    ambiguous = [row for row in results if row.state == "ambiguous"]
    checked = [row for row in results if row.state != "could_not_check"]
    if any(SEVERITY[row.path] == "attention" for row in exposed):
        status = "attention"
    elif exposed or ambiguous:
        status = "warning"
    elif checked:
        status = "passed"
    else:
        status = "unavailable"
    parts = []
    for row in exposed + ambiguous:
        parts.append(f"{row.path} {row.state} (HTTP {row.status}"
                     + (f", {row.content_type}" if row.content_type else "") + ")")
    clear = len([row for row in results if row.state == "not_found"])
    if clear:
        parts.append(f"{clear} of {len(results)} fixed paths not exposed")
    unknown = len(results) - len(checked)
    if unknown:
        parts.append(f"{unknown} could not be checked")
    return Finding(
        category="content", name="Public file exposure", status=status,
        evidence=" · ".join(parts) or "No exposure checks completed",
        why="Files such as .env, .git data, backups and database dumps must "
            "never be web-readable; they can disclose secrets and source code. "
            "WebGuard checks status and content type only and never downloads "
            "the contents.",
        action="Remove the file from the web root (or block it at the server), "
               "then rotate every secret it may have contained, because it may "
               "already have been copied. Re-check after the fix.",
        reference=REFERENCE)


def disabled_finding():
    return Finding(
        category="content", name="Public file exposure", status="information",
        evidence="Exposure checks are disabled in this server's configuration "
                 "(WEBGUARD_EXPOSURE_CHECKS_ENABLED=false)",
        why="Without this check, publicly readable secret or backup files "
            "would not be reported.",
        action="Enable exposure checks for authorized assessments, or verify "
               "the fixed sensitive paths manually.",
        reference=REFERENCE)
