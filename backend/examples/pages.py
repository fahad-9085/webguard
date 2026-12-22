"""Run with python -m examples.pages. Synthetic inputs only, no network calls."""
from datetime import datetime, timedelta

from app.clock import UTC

import httpx

from app.checks.models import Certificate
from app.checks.review import review
from app.outbound import Page

NOW = datetime(2026, 12, 21, tzinfo=UTC)
URL = "https://campus.example/"
HEADERS = {
    "Content-Type": "text/html; charset=utf-8",
    "Strict-Transport-Security": "max-age=31536000",
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
}
COOKIE = "theme=synthetic; Secure; HttpOnly; SameSite=Lax; Path=/"
BODY = b'<html><body><img src="/logo.png"></body></html>'


def sample(headers=None, body=BODY, cookie=COOKIE, days=75, url=URL, status=200):
    fields = httpx.Headers(HEADERS if headers is None else headers)
    if cookie:
        fields["Set-Cookie"] = cookie
    cert = None
    if days is not None and url.startswith("https:"):
        cert = Certificate(subject="campus.example", issuer="Example CA", tls_version="TLSv1.3",
                           trusted=True, hostname_valid=True, valid_from=NOW - timedelta(days=90),
                           valid_until=NOW + timedelta(days=days))
    return Page(httpx.URL(url), status, fields, body, certificate=cert, elapsed_ms=125)


def examples():
    return {
        "Configured page": sample(),
        "Missing headers": sample(headers={"Content-Type": "text/html"}),
        "Incomplete cookie": sample(cookie="theme=synthetic; SameSite=None"),
        "HTTP resource": sample(body=b'<img src="http://assets.example/logo.png">'),
        "No cookies": sample(cookie=None),
        "Limited information": sample(status=403, days=None, cookie=None, headers={}, body=b""),
    }


if __name__ == "__main__":
    print("FICTIONAL FIXTURES ONLY | NO NETWORK REQUESTS")
    for title, page in examples().items():
        result = review(URL, page, now=NOW)
        print(f"\n{title} | {result.final_url} | HTTP {result.http_status}")
        if result.certificate:
            print(f"  {result.certificate.tls_version} | {result.certificate.days_remaining} days remaining")
        for finding in result.findings:
            text = f"  {finding.status:15} {finding.name}: {finding.evidence}"
            print(text.replace("\u00b7", "-"))

