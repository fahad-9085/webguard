"""A4 reports built in memory from server-owned assessment snapshots."""
from collections import Counter
from ..clock import UTC
from io import BytesIO

from reportlab.lib.pagesizes import A4
from reportlab.platypus import (CondPageBreak, KeepTogether, PageBreak,
                               SimpleDocTemplate, Spacer)

from .layout import COLORS, NAVY, RED, TEAL, ScoreCard, heading, link, page_chrome, paragraph, table, panels, SLATE, GOLD
from ..checks.tls import display_tls_version
from .store import Snapshot

GROUPS = {"transport": "HTTPS and certificate", "headers": "Security headers",
          "cookies": "Cookie security", "content": "Mixed content"}
LABELS = {"attention": "Needs attention", "information": "Information",
          "not_applicable": "Not applicable", "passed": "Passed",
          "warning": "Warning", "unavailable": "Unavailable"}


def summary(saved):
    result = saved.assessment
    core, score = result.core, result.score
    counts = Counter(item.status for item in core.findings)
    date = core.assessed_at.astimezone(UTC).strftime("%d %b %Y, %H:%M UTC")
    title = "Website configuration review"
    flow = [paragraph(title, 23, NAVY, True, 5),
            paragraph(core.submitted_url, 14, TEAL, True, 4),
            paragraph(f"{date}   /   Duration {saved.duration_ms:,} ms   /   Report {saved.identifier}", 10, after=12),
            ScoreCard(score)]
    reputation = result.optional.reputation_check
    alert = result.reputation_warning
    tone = RED if alert else TEAL if reputation.state == "No known threats found" else SLATE
    provider = [paragraph("Website reputation", 11, NAVY, True, 2),
                paragraph(reputation.state, 10, tone, True),
                paragraph(", ".join(alert.categories) if alert else "Separate from configuration scoring.", 9)]
    if alert and alert.advisory_url:
        provider.append(link(alert.attribution, alert.advisory_url))
    flow.extend([Spacer(1, 10), panels(
        (GOLD if counts["attention"] or counts["warning"] else SLATE if score.value is None else TEAL,
         [paragraph("Security configuration", 11, NAVY, True, 2),
          paragraph(f'{counts["passed"]} passed  /  {counts["attention"]} need attention', 10, NAVY, True),
          paragraph(f'{counts["warning"]} warnings  /  {counts["unavailable"]} unavailable', 9)]),
        (tone, provider))])
    flow.append(heading("Executive summary"))
    if core.http_status is None:
        message = "No page response was available. Review the connection finding before retrying."
    else:
        message = f"The final response returned HTTP {core.http_status}. "
        if result.recommendations:
            message += "First priority: " + result.recommendations[0].title + "."
        elif score.value is None:
            message += score.rating
        else:
            message += "No priority fixes were identified in the evaluated checks."
    flow.extend([paragraph(message, after=7),
                 table([["Completed", "Passed", "Needs attention", "Warnings", "Unavailable"],
                        [counts["passed"] + counts["attention"] + counts["warning"],
                         counts["passed"], counts["attention"], counts["warning"],
                         counts["unavailable"]]],
                       [.2, .2, .2, .2, .2]),
                 paragraph("Completed = Passed + Needs attention + Warnings. "
                           "Informational observations are not shown as findings.", 9),
                 heading("Score breakdown")])
    rows = [["Category", "Cap", "Passed / tested", "Unavailable", "Points"]]
    for row in score.breakdown:
        points = (f"{row.earned:g} of {row.weight}" if row.earned is not None
                  else row.note or "Not checked")
        rows.append([GROUPS[row.category], f"{row.weight}", f"{row.passed} / {row.evaluated}",
                     row.unavailable, points])
    flow.append(table(rows, [.31, .14, .21, .19, .15]))
    flow.append(Spacer(1, 7))
    flow.append(paragraph("The score starts at 100 and deducts fixed points per problem "
                          "(plain HTTP 25, invalid certificate 20, exposed sensitive file or password "
                          "form without HTTPS 15, missing CSP 10, missing HSTS 8, missing frame "
                          "protection 6, missing nosniff or Referrer-Policy 4, present-but-weak headers "
                          "about half, cookies without Secure 8, negotiated legacy TLS session 15). Category caps: "
                          "transport 30, headers 30, cookies 15, content 25. A category with no evaluated checks (for example no cookies observed) "
                          "deducts nothing and is neither a pass nor a penalty. Unavailable checks reduce "
                          "coverage. At least four checks, 50% coverage and 50 evaluated category points "
                          "are required; below 75% coverage an eligible score is provisional. Optional "
                          "checks do not affect grading. "
                          "Bands: A 90+, A- 80+, B+ 70+, B 60+, B- 50+, C+ 35+, C 20+, F below 20.", 9.5))
    flow.extend([heading("Scope and limitations"),
                 paragraph("One public page and its permitted redirects. No login, crawling, script execution "
                           "or testing of server internals. Paths, query strings and cookie values are omitted. "
                           "A good rating cannot guarantee security. " + score.notice, 9.5)])
    return flow


def details(core):
    flow = [paragraph("Assessment findings", 20, NAVY, True, 6)]
    if core.final_url:
        flow.append(paragraph("Final address: " + core.final_url))
        transport = "HTTPS" if core.https else "HTTP"
        elapsed = f"{core.duration_ms} ms" if core.duration_ms is not None else "unavailable"
        flow.append(paragraph(f"{transport}   /   {core.content_type or 'Unknown content type'}   /   Request time {elapsed}"))
    flow.append(heading("TLS certificate"))
    cert = core.certificate
    if cert:
        def day(value):
            return value.astimezone(UTC).strftime("%d %b %Y") if value else "Unknown"

        def verified(value):
            return "Unknown" if value is None else "Verified" if value else "Failed"

        remaining = str(cert.days_remaining) if cert.days_remaining is not None else "Unknown"
        flow.append(table([
            ["Subject", "Issuer", "Current TLS version"],
            [cert.subject or "Unknown", cert.issuer or "Unknown", display_tls_version(cert.tls_version) or "Unknown"],
            ["Valid from: " + day(cert.valid_from), "Valid until: " + day(cert.valid_until), "Days left: " + remaining],
            ["Hostname: " + verified(cert.hostname_valid), "Trust: " + verified(cert.trusted), "Dates in UTC"],
            ["Issuer details: " + (cert.issuer_details or "Unknown"), "", ""]
        ], [.37, .39, .24]))
    else:
        flow.append(paragraph("No verified certificate details available."))
    if core.exposure:
        flow.append(heading("Public file exposure"))
        labels = {"exposed": "Exposed", "not_found": "Not exposed",
                  "ambiguous": "Ambiguous", "could_not_check": "Could not check"}
        flow.append(table([["Path", "Result", "Evidence (status and type only)"]] + [
            [row.path, labels[row.state], row.detail] for row in core.exposure
        ], [.28, .2, .52]))
        flow.append(paragraph("Ten fixed well-known paths were checked with HEAD requests "
                              "(redirects not followed) against a nonexistent-path baseline. "
                              "File contents were never downloaded, stored or displayed.", 9))
    flow.append(heading("Public response checks"))
    rows = [["Check", "Status", "Observed evidence"]]
    # Informational / not-applicable observations are not findings
    # (owner decision 2026-12-22); inventory lives in Site details.
    for item in core.findings:
        if item.status in {"information", "not_applicable"}:
            continue
        badge = paragraph(LABELS[item.status], 9, COLORS[item.status], True)
        rows.append([item.name, badge, item.evidence])
    flow.append(table(rows, [.32, .2, .48]))
    flow.append(paragraph("Cookie observations apply only to this public response. Static resource references "
                          "do not confirm what a browser actually loaded.", 9))
    return flow


def optional_sections(extra):
    tech, privacy = extra.technology_overview, extra.privacy_review
    perf, reputation = extra.performance_summary, extra.reputation_check
    if not any((tech, privacy, perf, extra.unavailable)) and reputation.state == "Check skipped":
        return [heading("Site details"),
                paragraph("Technology, reputation, privacy and performance checks were not run.")]
    rows = [["Item", "Detail"]]
    def absent(key):
        return extra.unavailable.get(key, "Not selected")

    if tech:
        rows.append(["Detected technologies", tech.detail])
        for item in tech.declarations:
            rows.append([f"{item.category}: {item.name}",
                         f"{item.version} · {item.confidence} confidence. "
                         f"{item.evidence}. {item.vulnerability_status}"])
            for vuln in item.vulnerabilities:
                rows.append([f"Vulnerability: {vuln.id}",
                             f"{vuln.component} {vuln.version} · {vuln.severity} · "
                             f"affected {vuln.affected}"
                             + (f" · fixed in {vuln.patched}" if vuln.patched else "")
                             + f". {vuln.summary} Source: {vuln.source}."
                             + (f" Advisory: {vuln.advisory}" if vuln.advisory else "")])
    else:
        rows.append(["Detected technologies", absent("technology_overview")])
    rows.append(["Website reputation", reputation.state + ". " + reputation.detail])
    if privacy:
        rows.append(["External resources", f"{privacy.external_count} cross-origin references. "
                     "Hostnames do not establish ownership or legal compliance."])
        for name, hosts in [("Scripts", privacy.scripts), ("Stylesheets", privacy.stylesheets),
                            ("Images", privacy.images), ("Font providers", privacy.font_providers)]:
            # Separate rows keep long host lists splittable between pages.
            for start in range(0, max(1, len(hosts)), 4):
                rows.append([name, ", ".join(hosts[start:start+4]) or "None observed"])
        rows.append(["Trackers / embeds", ", ".join(privacy.trackers) or "None observed"])
        rows.append(["Subresource Integrity",
                     f"{privacy.sri_present_count} present, {privacy.sri_missing_count} "
                     "static cross-origin script/style resources without it"])
        rows.append(["Consent / privacy",
                     f"Consent banner {'observed' if privacy.consent_banner else 'not observed'}; "
                     f"privacy policy link {'observed' if privacy.privacy_policy_link else 'not observed'}"])
    else:
        rows.append(["External resources", absent("privacy_review")])
    metrics = absent("performance_summary")
    if perf:
        timing = "unknown" if perf.initial_response_ms is None else f"{perf.initial_response_ms} ms"
        metrics = (f"First response: {timing}. HTML: {perf.html_bytes:,} bytes. "
                   f"CSS: {perf.css_references}, scripts: {perf.javascript_references}, "
                   f"images: {perf.image_references}, redirects: {perf.redirects}. "
                   "Backend timing excludes browser rendering.")
    rows.append(["Performance", metrics])
    flow = [heading("Site details"), table(rows, [.3, .7])]
    if tech:
        flow.append(paragraph(tech.limitation, 9))
    if reputation.state != "Check skipped":
        flow.append(paragraph("Reputation data can miss risky pages or flag safe ones in error.", 9))
    for url in reputation.links:
        flow.append(link("Provider guidance - " + url.rsplit("/", 1)[-1], url))
    return flow


def recommendations(result):
    flow = [heading("Hardening improvements")]
    if not result.recommendations:
        flow.append(paragraph("No prioritized actions from the available evidence. Recheck any unavailable items."))
    for action in result.recommendations:
        flow.append(KeepTogether([panels((COLORS[action.priority], [
            paragraph(f"{action.priority.upper()}   /   {action.title}", 11, COLORS[action.priority], True, 3),
            paragraph(action.explanation, 9.5, NAVY, after=2),
            paragraph(action.impact, 9.5, after=3),
            paragraph(action.solution, 10, NAVY, after=3),
            link("Reference - " + action.checks[0], action.reference)])), Spacer(1, 8)
        ]))
    flow.append(KeepTogether([heading("References and verification"),
                 paragraph("Test changes in staging and check the resulting response before deployment.", 9.5, after=4),
                 link("OWASP - HTTP security headers", "https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html"),
                 link("MDN - Set-Cookie attributes", "https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie"),
                 link("MDN - Mixed content", "https://developer.mozilla.org/en-US/docs/Web/Security/Mixed_content"),
                 link("Retire.js - JavaScript vulnerability repository", "https://github.com/RetireJS/retire.js"),
                 link("OSV.dev - Open Source Vulnerabilities", "https://osv.dev/"),
                 link("Python - TLS and certificate verification", "https://docs.python.org/3/library/ssl.html"),
                 link("RFC 8996 - Deprecating TLS 1.0 and 1.1", "https://www.rfc-editor.org/rfc/rfc8996"),
                 link("OWASP - Review old, backup and unreferenced files",
                      "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/04-Review_Old_Backup_and_Unreferenced_Files_for_Sensitive_Information")]))
    return flow


def render_pdf(saved: Snapshot) -> bytes:
    buffer = BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=A4, leftMargin=38, rightMargin=38,
                            topMargin=72, bottomMargin=51, pageCompression=1)
    result = saved.assessment
    flow = summary(saved) + [PageBreak()] + details(result.core)
    flow.extend([CondPageBreak(225), *optional_sections(result.optional),
                 CondPageBreak(155), *recommendations(result)])

    def chrome(canvas, document):
        page_chrome(canvas, document, saved)

    doc.build(flow, onFirstPage=chrome, onLaterPages=chrome)
    return buffer.getvalue()
