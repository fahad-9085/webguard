"""Multi-signal technology detection and dependency matching.

All fixtures are synthetic and offline: OSV is mocked with
httpx.MockTransport and no third-party site is contacted.
"""
import httpx
import pytest

from app.checks.content import content_checks
from app.checks.cookies import cookie_checks
from app.checks.headers import header_checks
from app.config import Settings
from app.optional import retirejs
from app.optional.dependencies import OsvClient, check_dependencies
from app.optional.page import document, privacy, resources, technologies
from app.scoring import calculate
from app.checks.models import Finding
from examples.pages import sample

WP_BODY = b"""<html><head><meta name="generator" content="WordPress 7.2">
<link rel="stylesheet" href="/wp-content/themes/astra/style.css?ver=4.8.1">
<script src="/wp-includes/js/jquery/jquery.min.js?ver=3.7.1"></script>
<script src="/wp-content/plugins/elementor/assets/js/frontend.min.js?ver=3.25.0"></script>
</head><body>Synthetic fixture</body></html>"""


def detect(body=WP_BODY, headers=None, cookie="PHPSESSID=synthetic; Secure; HttpOnly; SameSite=Lax",
           osv_client=None):
    page = sample(body=body, cookie=cookie, headers=headers or {
        "Content-Type": "text/html", "Server": "Apache/2.4.62",
        "X-Powered-By": "PHP/8.3.14"})
    return technologies(page, document(page), osv_client)


def by_name(result):
    return {item.name: item for item in result.declarations}


def test_wordpress_fixture_surfaces_php_jquery_plugin_theme():
    """Before: only WordPress. After: the full public-evidence stack."""
    items = by_name(detect())
    assert items["WordPress"].version == "7.2"
    assert items["WordPress"].category == "CMS"
    assert items["PHP"].version == "8.3.14"
    assert items["jQuery"].version == "3.7.1"
    assert items["elementor"].category == "WordPress Plugin"
    assert items["elementor"].version == "3.25.0"
    assert items["astra"].category == "WordPress Theme"
    assert items["Apache"].category == "Web Server"
    for item in items.values():
        assert item.evidence and item.confidence
        assert item.vulnerability_status


def test_evidence_never_echoes_secrets_or_queries():
    result = detect(cookie="PHPSESSID=TOPSECRETVALUE; Secure; HttpOnly; SameSite=Lax")
    blob = result.model_dump_json()
    assert "TOPSECRETVALUE" not in blob
    assert "?ver=" not in blob
    assert "wp-content/plugins/elementor/assets" not in blob


def test_version_only_when_observed():
    page = sample(body=b'<script src="/js/jquery.min.js"></script>')
    result = technologies(page, document(page))
    jquery = by_name(result)["jQuery"]
    assert jquery.version == "Version unavailable"
    assert "Version not detected" in jquery.vulnerability_status


def test_incidental_text_does_not_invent_technology():
    page = sample(body=b"<p>We love React and WordPress and jQuery.</p>",
                  headers={"Content-Type": "text/html"}, cookie="")
    assert technologies(page, document(page)).declarations == []


def test_retirejs_known_vulnerable_jquery():
    page = sample(body=b'<script src="https://cdn.example/jquery-1.12.4.min.js"></script>')
    jquery = by_name(technologies(page, document(page)))["jQuery"]
    assert "Known vulnerable" in jquery.vulnerability_status
    assert "Retire.js" in jquery.vulnerability_status
    ids = {vuln.id for vuln in jquery.vulnerabilities}
    assert "CVE-2020-11022" in ids
    assert all(vuln.patched for vuln in jquery.vulnerabilities)


def test_retirejs_snapshot_coverage_and_ranges():
    repository = retirejs.load_repository()
    libraries = [name for name in repository
                 if name not in retirejs.SPECIAL_ENTRIES]
    assert len(libraries) == 78
    assert retirejs.match_library("jquery", "3.7.1") == []
    assert retirejs.match_library("jquery", "1.12.4")


def test_cdn_name_at_version_detection():
    page = sample(body=b'<script src="https://cdn.jsdelivr.net/npm/lodash@4.17.20/lodash.min.js"></script>')
    items = by_name(technologies(page, document(page)))
    assert items["lodash"].version == "4.17.20"
    assert items["lodash"].vulnerabilities  # CVE-2021-23337 era


def osv_client(handler, **settings):
    return OsvClient(Settings(**settings), transport=httpx.MockTransport(handler))


def test_osv_mocked_lookup_and_payload():
    seen = {}

    def handler(request):
        seen["url"] = str(request.url)
        seen.setdefault("json", []).append(request.content.decode())
        return httpx.Response(200, json={"vulns": [{
            "id": "GHSA-test-1234", "aliases": ["CVE-2099-0001"],
            "summary": "Synthetic test vulnerability",
            "database_specific": {"severity": "HIGH"},
            "affected": [{"ranges": [{"events": [
                {"introduced": "0"}, {"fixed": "7.2.1"}]}]}],
            "references": [{"url": "https://example.org/advisory"}]}]})

    items = by_name(detect(osv_client=osv_client(handler)))
    wordpress = items["WordPress"]
    assert "Known vulnerable" in wordpress.vulnerability_status
    assert wordpress.vulnerabilities[0].id == "CVE-2099-0001"
    assert wordpress.vulnerabilities[0].patched == "7.2.1"
    assert "OSV.dev" in wordpress.sources_checked[0]
    assert seen["url"] == "https://api.osv.dev/v1/query"
    assert any("WordPress:Core" in payload for payload in seen["json"])
    assert all("campus" not in payload for payload in seen["json"])  # URL never sent


def test_osv_wordpress_plugin_ecosystem():
    ecosystems = []

    def handler(request):
        ecosystems.append(request.content.decode())
        return httpx.Response(200, json={})

    detect(osv_client=osv_client(handler))
    joined = " ".join(ecosystems)
    assert "WordPress:Plugin" in joined and "elementor" in joined
    assert "WordPress:Theme" in joined and "astra" in joined


def test_osv_failure_and_disabled_are_honest():
    def handler(request):
        return httpx.Response(503)

    items = by_name(detect(osv_client=osv_client(handler)))
    assert "Could not check" in items["WordPress"].vulnerability_status
    items = by_name(detect(osv_client=osv_client(handler, osv_enabled=False)))
    assert "disabled" in items["WordPress"].vulnerability_status
    assert "no known vulnerability found" in items["jQuery"].vulnerability_status


def test_uncovered_components_say_not_checked():
    items = by_name(detect())
    assert "No vulnerability database coverage" in items["PHP"].vulnerability_status
    assert "infrastructure" in items["Apache"].vulnerability_status


def test_cross_source_cve_deduplication():
    def handler(request):
        return httpx.Response(200, json={"vulns": [{
            "id": "GHSA-xxxx", "aliases": ["CVE-2020-11022"],
            "summary": "Synthetic duplicate",
            "database_specific": {"severity": "MEDIUM"},
            "affected": [{"ranges": [{"events": [
                {"introduced": "0"}, {"fixed": "3.5.0"}]}]}]}]})

    page = sample(body=b'<script src="https://cdn.example/jquery-1.12.4.min.js"></script>')
    jquery = by_name(technologies(page, document(page), osv_client(handler)))["jQuery"]
    matches = [v for v in jquery.vulnerabilities if v.id == "CVE-2020-11022"]
    assert len(matches) == 1
    assert "Retire.js" in matches[0].source and "OSV.dev" in matches[0].source


def test_header_misconfigurations():
    def status(name, headers):
        rows = header_checks(httpx.Headers(headers), True, True)
        return next(row.status for row in rows if row.name == name)

    assert status("Strict-Transport-Security",
                  {"Strict-Transport-Security": "max-age=3600"}) == "warning"
    assert status("Strict-Transport-Security",
                  {"Strict-Transport-Security": "max-age=31536000"}) == "passed"
    assert status("Content-Security-Policy",
                  {"Content-Security-Policy": "script-src 'unsafe-inline' 'unsafe-eval'"}) == "warning"
    assert status("Referrer-Policy", {"Referrer-Policy": "unsafe-url"}) == "warning"


def test_grouped_cookies_do_not_stack():
    cookies = [(False, False, "absent", "session", "host only", "default path")] * 10
    findings = cookie_checks(cookies)
    assert len(findings) == 3
    secure = next(f for f in findings if "Secure" in f.name)
    assert secure.status == "warning" and "10 of 10" in secure.evidence
    samesite = next(f for f in findings if "SameSite" in f.name)
    assert samesite.status == "information"  # browser Lax default


def content_status(body, name, url=None):
    page = sample(body=body, url=url) if url else sample(body=body)
    return next(f for f in content_checks(page, True) if f.name == name)


def test_active_vs_passive_mixed_content():
    assert content_status(b'<img src="http://cdn.example/a.png">',
                          "Mixed content").status == "warning"
    assert content_status(b'<script src="http://cdn.example/a.js"></script>',
                          "Mixed content").status == "attention"


def test_form_security():
    assert content_status(
        b'<form method="post" action="http://campus.example/login">'
        b'<input type="password"></form>', "Form security").status == "attention"
    assert content_status(
        b'<form method="get" action="/login"><input type="password"></form>',
        "Form security").status == "warning"
    assert content_status(
        b'<form method="post" action="/login"><input type="password"></form>',
        "Form security").status == "passed"


def test_information_disclosure_calibration():
    page = sample(headers={"Content-Type": "text/html", "Server": "nginx/1.27.0"})
    finding = next(f for f in content_checks(page, True)
                   if f.name == "Information disclosure")
    assert finding.status == "information"  # never deducts points
    debug = content_status(b"<pre>Traceback (most recent call last):</pre>",
                           "Information disclosure")
    assert debug.status == "warning"


def test_malware_indicator_calibration():
    known = content_status(
        b'<iframe src="https://www.youtube.com/embed/x" style="display:none"></iframe>',
        "Malware indicators")
    assert known.status == "passed"
    single = content_status(
        b'<iframe src="https://unknown.example/x" style="display:none"></iframe>',
        "Malware indicators")
    assert single.status == "information"  # alone is not High/warning
    risky = content_status(
        b'<iframe src="http://192.0.2.10/x" style="display:none"></iframe>',
        "Malware indicators")
    assert risky.status == "warning"


def test_privacy_inventory_trackers_sri_consent():
    body = b"""<script src="https://www.googletagmanager.com/gtag/js?id=G-TEST"></script>
    <script src="https://cdn.example/lib.js"></script>
    <script src="https://cdn.example/safe.js" integrity="sha384-abc"></script>
    <div>We use cookies. <button>Accept cookies</button></div>
    <a href="/privacy-policy">Privacy Policy</a>"""
    page = sample(body=body)
    soup = document(page)
    result = privacy(page, soup, list(resources(soup)))
    assert "Google Tag Manager" in result.trackers
    assert result.sri_missing_count == 1
    assert result.sri_present_count == 1
    assert result.consent_banner and result.privacy_policy_link


def _finding(category, status):
    return Finding(category=category, name=category + status, status=status,
                   evidence="x", why="x", action="x",
                   reference="https://example.org/")


def test_scoring_calibration_patterns():
    # Well-secured pattern with minor warnings stays high; informational
    # findings cannot deduct; a weak pattern scores low.
    well = ([_finding("tls", "passed"), _finding("https", "passed")]
            + [_finding("headers", "passed")] * 3
            + [_finding("headers", "warning")]
            + [_finding("cookies", "passed")] * 3
            + [_finding("content", "passed")] * 3
            + [_finding("content", "information")] * 8)
    assert calculate(well).value >= 90
    weak = ([_finding("https", "attention"), _finding("tls", "attention")]
            + [_finding("headers", "warning")] * 5
            + [_finding("cookies", "warning"), _finding("cookies", "attention")]
            + [_finding("content", "attention")])
    assert calculate(weak).value < 40
