import ssl
from types import SimpleNamespace

import httpx
import pytest

from app.checks.review import review
from app.checks.tls import session_certificate
from app.outbound import CertificateRejected
from app.policy import Rejected
from examples.pages import NOW, URL, sample, examples


def find(report, name):
    return next(item for item in report.findings if item.name == name)


def test_configured():
    result = review(URL, sample(), now=NOW)
    assert result.https and result.duration_ms == 125
    assert result.content_type == "text/html"
    assert result.certificate.days_remaining == 75
    assert find(result, "HTTP upgrade").status == "not_applicable"
    from app.scoring import calculate
    score = calculate(result.findings)
    assert score.evaluated == score.applicable and score.coverage_percent == 100
    assert score.breakdown[0].unavailable == 0
    assert find(result, "X-Frame-Options").status == "passed"
    assert find(result, "Cookie Secure attribute").status == "passed"
    assert find(result, "Mixed content").status == "passed"
    assert not any(item.status in {"warning", "attention"} for item in result.findings)


def test_scenarios():
    assert len(examples()) == 6
    for page in examples().values():
        report = review(URL, page, now=NOW)
        assert report.assessed_at == NOW
        assert "synthetic" not in report.model_dump_json()
        assert all(item.action and item.why and item.reference.startswith("https://")
                   for item in report.findings)


@pytest.mark.parametrize("status", [401, 403, 404, 429, 503, 301, 204, 206])
def test_partial(status):
    result = review(URL, sample(status=status))
    assert result.http_status == status
    assert find(result, "Page content").status == "unavailable"
    assert not any(item.category == "headers" for item in result.findings)
    if status >= 300:
        assert find(result, "Page availability").status == "unavailable"


def test_redirect():
    page = sample()
    page.redirects = 1
    assert find(review("http://campus.example", page), "HTTP upgrade").status == "passed"
    page = sample(url="http://campus.example")
    result = review("http://campus.example", page)
    assert find(result, "HTTP upgrade").status == "warning"
    assert find(result, "Final transport").status == "attention"
    for name in ["Strict-Transport-Security", "Mixed content", "Certificate validity"]:
        assert find(result, name).status == "not_applicable"


@pytest.mark.parametrize("days,status", [(None,"unavailable"), (-1,"attention"), (0,"attention"),
                                          (30,"warning"), (31,"passed")])
def test_expiry(days, status):
    assert find(review(URL, sample(days=days), now=NOW), "Certificate validity").status == status


@pytest.mark.parametrize("code,reason", [(10,"expired"), (9,"not yet valid"), (62,"mismatch"), (18,"failed")])
def test_failed_verification(code, reason):
    error = ssl.SSLCertVerificationError("hidden")
    error.verify_code = code
    report = review(URL, CertificateRejected(error))
    assert reason in report.findings[0].evidence
    assert "hidden" not in report.model_dump_json()
    assert report.http_status is None


@pytest.mark.parametrize("error", ["Connection failed.", "Request timed out.", "Domain could not be resolved."])
def test_no_response(error):
    result = review(URL, Rejected(error))
    assert result.findings[0].status == "unavailable"
    assert result.findings[0].evidence == error
    assert result.certificate is None


def test_tls_metadata():
    peer = {"issuer": ((("commonName", "Example CA"),),),
            "subject": ((("commonName", "campus.example"),),),
            "notBefore": "Jan  1 00:00:00 2026 GMT", "notAfter": "Mar  1 00:00:00 2027 GMT"}
    session = SimpleNamespace(context=ssl.create_default_context(), getpeercert=lambda: peer,
                              version=lambda: "TLSv1.3")
    stream = SimpleNamespace(get_extra_info=lambda key: session)
    response = httpx.Response(200, extensions={"network_stream": stream})
    cert = session_certificate(response)
    assert cert.tls_version == "TLSv1.3" and cert.issuer == "Example CA"
    assert cert.subject == "campus.example" and cert.valid_until.year == 2027
    assert cert.valid_from.year == 2026 and cert.hostname_valid and cert.trusted
    peer["notAfter"] = "unreadable"
    assert session_certificate(response).valid_until is None
    assert session_certificate(httpx.Response(200)) is None


def test_issuer_display_organization_first():
    """YE1 alone is Let's Encrypt's intermediate common name."""
    from app.checks.tls import issuer_display

    lets_encrypt = ((("countryName", "US"),),
                    (("organizationName", "Let's Encrypt"),),
                    (("commonName", "YE1"),))
    assert issuer_display(lets_encrypt) == "Let's Encrypt (YE1)"
    assert issuer_display(((("commonName", "Example CA"),),)) == "Example CA"
    assert issuer_display(((("organizationName", "Example CA"),),)) == "Example CA"
    same = ((("organizationName", "Example CA"),), (("commonName", "Example CA"),))
    assert issuer_display(same) == "Example CA"
    assert issuer_display(()) is None

    peer = {"issuer": lets_encrypt,
            "subject": ((("commonName", "campus.example"),),),
            "notBefore": "Jan  1 00:00:00 2026 GMT",
            "notAfter": "Mar  1 00:00:00 2027 GMT"}
    session = SimpleNamespace(context=ssl.create_default_context(),
                              getpeercert=lambda: peer,
                              version=lambda: "TLSv1.3")
    stream = SimpleNamespace(get_extra_info=lambda key: session)
    cert = session_certificate(
        httpx.Response(200, extensions={"network_stream": stream}))
    assert cert.issuer == "Let's Encrypt (YE1)"
    assert cert.issuer_organization == "Let's Encrypt"
    assert cert.issuer_common_name == "YE1"
    assert "organizationName=Let's Encrypt" in cert.issuer_details
    assert "commonName=YE1" in cert.issuer_details
