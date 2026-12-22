"""Combine page observations without accessing a network or creating a score."""
import re
from datetime import datetime

from ..clock import UTC

from ..outbound import CertificateRejected, Page
from ..policy import Rejected, target
from .content import content_checks
from .cookies import cookie_checks
from .headers import header_checks
from .models import Certificate, Finding, Review
from .exposure import disabled_finding, exposure_finding
from .tls import SOURCE, certificate_check, tls_session_finding

HTTP = "https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Status"
HTTPS = "https://developer.mozilla.org/en-US/docs/Web/Security/Transport_Layer_Security"


def display_url(url):
    # Do not echo queries, fragments or arbitrary path tokens.
    base = f"{url.scheme}://{url.host}"
    return base + ("/…" if url.path != "/" else "/")


def availability(status):
    if 200 <= status < 300:
        state, label = "passed", "Available"
    elif status in {401, 403, 407, 451}:
        state, label = "unavailable", "Access restricted"
    elif status == 429 or status >= 500:
        state, label = "unavailable", "Rate limited or temporary server error"
    else:
        state, label = "unavailable", "Requested page unavailable"
    return Finding(category="availability", name="Page availability", status=state,
                   evidence=f"HTTP {status} · {label}", reference=HTTP,
                   why="A response describes only this request at the recorded time.",
                   action="Confirm the intended public page and respect any access restrictions.")


def transport_checks(start, page):
    secure = page.url.scheme == "https"
    if start.scheme == "https":
        status, evidence = "not_applicable", "The request started with HTTPS. No HTTP redirect was tested."
    elif secure and page.redirects:
        status, evidence = "passed", "HTTP redirected to HTTPS"
    elif secure:
        status, evidence = "unavailable", "No redirect history available"
    elif 200 <= page.status < 300:
        status, evidence = "warning", "HTTP response without HTTPS upgrade"
    else:
        status, evidence = "unavailable", "No successful page response"
    common = dict(category="https", reference=HTTPS,
                  why="HTTPS protects traffic in transit. An initial HTTP request is unencrypted.",
                  action="Use HTTPS links and verify HTTP redirection on the intended public page.")
    return [
        Finding(name="Final transport", status="passed" if secure else "attention",
                evidence="HTTPS" if secure else "Plain HTTP", **common),
        Finding(name="HTTP upgrade", status=status, evidence=evidence, **common),
    ]


def failure_review(start, error, now):
    cert = None
    category, status, evidence = "availability", "unavailable", "No usable response"
    if isinstance(error, CertificateRejected):
        # OpenSSL X.509 verification codes. Never expose raw library errors.
        category, status = "tls", "attention"
        evidence = {10: "Certificate expired", 9: "Certificate not yet valid",
                    62: "Hostname mismatch"}.get(error.code, "Certificate verification failed")
        cert = Certificate(hostname_valid=False if error.code == 62 else None,
                           trusted=False if error.code in {18, 19, 20, 21} else None)
    elif str(error) in {"Request timed out.", "Domain could not be resolved.", "Connection failed.",
                        "Invalid response or connection failure.", "Redirect limit reached.",
                        "Response too large.", "Unsupported response encoding."}:
        evidence = str(error)
    finding = Finding(category=category, name="Connection", status=status, evidence=evidence,
                      why="No page checks can be inferred from this failure.",
                      action="Check certificate configuration and connectivity before retrying.",
                      reference=SOURCE if cert else HTTP)
    return Review(submitted_url=display_url(start), assessed_at=now,
                  certificate=cert, findings=[finding])


def review(submitted: str, observation: Page | Rejected, *, now=None) -> Review:
    start = target(submitted)
    now = now or datetime.now(UTC)
    if isinstance(observation, Rejected):
        return failure_review(start, observation, now)

    page = observation
    secure = page.url.scheme == "https"
    mime = page.headers.get("content-type", "").partition(";")[0].strip().lower()
    if not re.fullmatch(r"[a-z0-9.+-]{1,40}/[a-z0-9.+-]{1,64}", mime):
        mime = None
    cert, cert_finding = certificate_check(page.certificate, now, secure)
    # The TLS version finding reports only the version negotiated on
    # this verified session (owner decision 2026-12-22: no probing of
    # other accepted versions).
    results = [availability(page.status), *transport_checks(start, page),
               cert_finding, tls_session_finding(cert, secure)]
    # Owner-approved exposure checks are present only when the
    # assessment flow ran them for an authorized request.
    if page.exposure:
        results.append(exposure_finding(page.exposure))
    elif page.exposure_disabled:
        results.append(disabled_finding())
    if 200 <= page.status < 300 and page.status not in {204, 205, 206}:
        html = mime in {"text/html", "application/xhtml+xml"}
        results.extend(header_checks(page.headers, secure, html))
        results.extend(cookie_checks(page.cookies))
        if not mime or (html and not page.body.strip()):
            results.append(incomplete())
        else:
            results.extend(content_checks(page, html))
    else:
        results.append(incomplete())
    return Review(submitted_url=display_url(start), final_url=display_url(page.url),
                  assessed_at=now, duration_ms=page.elapsed_ms, https=secure,
                  http_status=page.status, content_type=mime, certificate=cert,
                  exposure=list(page.exposure or ()), findings=results)


def incomplete():
    return Finding(category="content", name="Page content", status="unavailable",
                   evidence="No complete page available for markup checks",
                   why="An error page or partial document may differ from the intended page.",
                   action="Review a complete authorized page response.", reference=HTTP)
