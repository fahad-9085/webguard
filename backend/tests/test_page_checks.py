import pytest
import httpx

from app.checks.cookies import attributes, cookie_checks
from app.checks.headers import header_checks
from app.checks.review import review
from examples.pages import URL, sample


def statuses(headers):
    return {item.name: item.status for item in header_checks(httpx.Headers(headers), True, True)}


def test_missing():
    result = statuses({})
    assert len(result) == 9
    for name in ["Permissions-Policy", "Cross-Origin-Opener-Policy",
                 "Cross-Origin-Resource-Policy", "Cross-Origin-Embedder-Policy"]:
        assert result[name] == "information"
    assert result["Strict-Transport-Security"] == "warning"
    assert result["X-Frame-Options"] == "warning"


@pytest.mark.parametrize("name,value,status", [
    ("Content-Security-Policy", "default-src *", "warning"),
    ("Strict-Transport-Security", "max-age=0", "warning"),
    ("Strict-Transport-Security", "max-age=15; max-age=1", "warning"),
    ("X-Content-Type-Options", "sniff", "warning"),
    ("X-Frame-Options", "SAMEORIGIN", "passed"),
    ("X-Frame-Options", "ALLOW-FROM", "warning"),
    ("Referrer-Policy", "unsafe-url", "warning"),
    ("Permissions-Policy", "camera=()", "information"),
    ("Cross-Origin-Opener-Policy", "same-origin", "information"),
    ("Cross-Origin-Resource-Policy", "bad", "warning"),
    ("Cross-Origin-Embedder-Policy", "require-corp", "information"),
])
def test_headers(name, value, status):
    assert statuses({name: value})[name] == status


def test_ambiguous_and_report_only():
    assert statuses([("X-Frame-Options", "DENY"), ("X-Frame-Options", "DENY")])["X-Frame-Options"] == "unavailable"
    report_only = {"Content-Security-Policy-Report-Only": "frame-ancestors 'none'"}
    assert statuses(report_only)["X-Frame-Options"] == "warning"
    assert statuses({"Content-Security-Policy": "frame-ancestors *"})["X-Frame-Options"] != "passed"


@pytest.mark.parametrize("line,status", [
    ("a=hidden; Secure; HttpOnly; SameSite=Strict; Max-Age=60", "passed"),
    ("a=hidden; SameSite=None", "attention"),
    ("a=hidden; Secure; SameSite=Lax", "information"),
    ("a=hidden; SameSite=invalid", "warning"),
    ("a=hidden; Secure; HttpOnly; SameSite=Lax; Expires=invalid", "warning"),
    ("a=hidden", "warning"), ("broken", "unavailable")
])
def test_cookie(line, status):
    item = attributes(line)
    assert "hidden" not in str(item)
    # Findings are grouped by attribute; the expected status is the
    # most severe grouped result for this single cookie.
    order = ["passed", "information", "warning", "attention", "unavailable"]
    statuses = [finding.status for finding in cookie_checks([item])]
    assert max(statuses, key=order.index) == status


def test_no_cookie():
    assert cookie_checks([])[0].status == "information"


def test_redaction():
    page = sample(headers=[("Content-Type","text/html"),
                           ("Set-Cookie","hidden=hidden; Path=/hidden; Domain=hidden"),
                           ("Set-Cookie","b=hidden; HttpOnly"),
                           ("Content-Security-Policy","script-src 'nonce-hidden'")],
                  cookie=None, body=b'<img src="http://cdn.example/hidden">',
                  url=URL + "hidden?token=hidden")
    assert "set-cookie" not in page.headers
    assert len(page.cookies) == 2
    report = review(URL + "hidden?token=hidden", page)
    assert "hidden" not in report.model_dump_json()


@pytest.mark.parametrize("element", [
    '<img src="HTTP://assets.example/a">',
    '<img srcset="/logo 1x, http://cdn.example/x 2x">',
    '<link rel="stylesheet" href="http://assets.example/style">',
    '<script src="http://assets.example/js"></script>',
    '<iframe src="http://frame.example"></iframe>',
    '<audio src="http://assets.example/a">',
    '<video poster="http://assets.example/b">',
    '<video><source src="http://assets.example/a"></video>',
    '<link rel="preload" as="font" href="http://cdn.example/font">',
    '<style>@font-face{src:url(http://cdn.example/font)}</style>',
    '<base href="http://cdn.example/"><img src="a.png">',
])
def test_insecure_references(element):
    report = review(URL, sample(body=element.encode()))
    mixed = next(f for f in report.findings if f.name == "Mixed content")
    assert mixed.status in {"warning", "attention"}


def test_no_browser_behavior():
    body = b'<a href="http://other.example">link</a><script>fetch("http://other.example")</script>'
    def mixed(page):
        return next(f for f in review(URL, page).findings if f.name == "Mixed content")
    assert mixed(sample(body=body)).status == "passed"
    assert mixed(sample(headers={"Content-Type": "application/json"})).status == "not_applicable"
    empty = review(URL, sample(body=b""))
    assert next(f for f in empty.findings if f.name == "Page content").status == "unavailable"


@pytest.mark.parametrize("body", [b"\xff", b" ", b"\x00", b"<b>" * 25001])
def test_unsupported_html_is_not_a_pass(body):
    report = review(URL, sample(body=body))
    content = [f for f in report.findings if f.category == "content"]
    assert content and all(f.status == "unavailable" for f in content
                           if f.name in {"Mixed content", "Page content"})
