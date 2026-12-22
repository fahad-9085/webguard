# Architecture and code map

WebGuard is a browser application with one stateless HTTP interface and short-lived process memory. It needs no user account or database. Close the browser or restart the server and the corresponding in-memory state disappears.

```
React + Vite
  |-- Public URL ------ POST /api/reputation ---- Google Safe Browsing
  |-- Full assessment - POST /api/assess -------- approved HTTP(S) response
  |                         |                     optional Google lookup
  |                    review -> scoring -> advice -> temporary snapshot
  |-- Download -------- POST /api/report -------- ReportLab -> PDF bytes
  +-- Sample ---------- bundled fictional data and two local example files
```

## Request lifecycle

1. frontend/src/main.jsx owns the form, hash navigation and mode choice. validate.js gives early feedback. The backend independently validates all data. React keeps the URL out of navigation hashes. The public form removes query and fragment. The full form preserves query for the destination.
2. FastAPI in backend/app/main.py applies CORS, body, header and rate rules. schemas.py rejects unknown fields. GET /api/health checks process availability. POST /api/validate checks submission syntax locally. Neither route performs an assessment.
3. POST /api/reputation accepts a URL only. optional/reputation.py uses HTTPX to contact a fixed Google endpoint, strips query and fragment and caches sanitized results using a digest. No destination request, score or report token is produced.
4. POST /api/assess accepts url and options and requires explicit authorization. PageReader in outbound.py resolves the name and policy.py checks address classes; the HTTP connection uses a validated numeric address and retains the hostname for TLS verification. Redirect validation repeats at each hop. The reader bounds time and bytes. No scripts or referenced assets are run. TLS reporting uses only the version negotiated on that verified connection (checks/tls.py); no extra TLS connections are made and nothing is claimed about other versions. After the page request, authorized full assessments check ten fixed sensitive paths for public exposure through the same validated-address policy, with status/header evidence only and file contents never retained (checks/exposure.py; see SECURITY.md decision record). The public reputation route never runs the exposure check.
5. checks/review.py constructs core observations (headers including misconfiguration analysis, grouped cookies, active/passive mixed content, form security, information disclosure, calibrated malware indicators, one negotiated-TLS-version finding, one combined public-exposure finding). optional/page.py fingerprints technologies from headers, cookie names, meta tags, HTML markers and asset file names; optional/retirejs.py matches the bundled Retire.js snapshot offline and optional/dependencies.py adds bounded live OSV.dev lookups (package name and version only) with cross-source CVE deduplication. optional/review.py combines selected provider, technology, privacy and performance results. Beautiful Soup reads static markup without running JavaScript. scoring.py and remediation modules derive category points and rule-based recommendations. Partial evidence stays explicit.
6. A plain JSON client receives one response. Live.jsx and assess.js request application/x-ndjson and read newline-separated progress records. Once streaming begins a terminal error can occur even with HTTP 200. Cancellation aborts the fetch. report.js adapts evidence for Results.jsx and SiteDetails.jsx. The sample component remains separate.
7. reports/store.py creates a short-lived snapshot with distinct display ID and private token. POST /api/report takes only report_token. reports/api.py limits concurrent jobs. reports/pdf.py and layout.py use ReportLab to paginate escaped text and vector graphics in memory. The browser saves the returned blob. A token is sensitive and expires within 15 minutes or earlier on eviction or restart.

## Score example

The score starts at 100 and deducts a fixed, published number of points per problem finding, with a cap per category so repeated minor issues cannot stack into a failing grade. This replaced an earlier credit-ratio model (category weight × fraction passed, warnings at quarter credit) after real-world testing: with only five scored headers, each missing header silently cost about a fifth of the header weight, so a typical HTTPS site scored 55–60 (B-) where other tools report about 75–80. A deduction table names the finding behind every point lost, which is also easier to defend in a viva.

| Category (cap) | Deductions |
| --- | --- |
| Transport (30) | Plain HTTP 25 · invalid/expired certificate 20 · negotiated legacy TLS session 15 · no HTTP-to-HTTPS upgrade 5 · certificate expiring within 30 days 4 |
| Headers (30) | Missing CSP 10 · missing HSTS 8 · missing frame protection 6 · missing nosniff 4 · missing Referrer-Policy 4 · present but weak header about half of missing it |
| Cookies (15) | SameSite=None without Secure 12 · cookies without Secure 8 · invalid SameSite 4 · invalid lifetime 3 (grouped by attribute; one root cause is charged once) |
| Content (25) | Password form without HTTPS 15 · exposed sensitive file 15 · active mixed content 12 · malware indicators 8 · GET password form or ambiguous exposure 6 · passive mixed content 5 · debug/error disclosure 5 |

Calibration examples (synthetic, covered by tests): a well-configured HTTPS site with one or two header issues scores about 82–92; HTTPS with no security headers but otherwise clean scores 70; plain HTTP with form, exposure and cookie problems scores below 50; a perfect pattern scores 100. The standalone header tool uses the same deductions and grade bands scaled by the 30-point header cap, so missing every scored header is 0 (F) and missing only nosniff is 87 (A-).

Informational and inapplicable observations deduct nothing and are not shown as findings in the dashboard or PDF (owner decision 2026-12-22, to keep the viva to four statuses: Passed, Warnings, Needs Attention, Unavailable). COEP, COOP, CORP and Permissions Policy are excluded from the score. Technology, reputation, privacy and performance inventory is shown in Site Details / the PDF Site details section, not as findings. A category with no evaluated checks deducts nothing and is labelled with the reason — for example "No cookies observed" when the response set no cookies — instead of "Excluded": it is neither a pass nor a penalty. Dashboard and PDF totals reconcile as Completed = Passed + Configuration issues + Warnings, with Unavailable separate. Certificate issuers display organization-first ("Let's Encrypt (YE1)"), because the common name alone (YE1) is only the intermediate CA's name; the full distinguished name remains available as issuer details. Unavailable evidence reduces coverage. At least four checks, half the applicable count and 50 evaluated category points are required. A Google warning remains visible independently of the score.

## Design choices

Python supports readable validation, HTML parsing and PDF generation. FastAPI and Pydantic provide explicit typed boundaries. HTTPX supports async I/O and controlled transports. React enables reusable stateful controls, Vite produces static assets, Tailwind and CSS handle responsive layout, and CSS draws the summary gauges. ReportLab avoids a browser rendering service. pytest exercises Python contracts and Playwright with axe covers browser workflows and accessibility. Docker isolates runtime dependencies. One worker keeps download tokens and limits consistent on a single instance.

See [Security](SECURITY.md) for data boundaries and [Deployment](DEPLOYMENT.md) for hosting assumptions.

Eligible scores below 75% check coverage are labeled provisional in both the dashboard and PDF. The numeric score still uses evaluated checks only. The dashboard and PDF display A from 90, A- from 80, B+ from 70, B from 60, B- from 50, C+ from 35, C from 20 and F below 20. These thresholds are adapted from [ImmuniWeb](https://www.immuniweb.com/websec/scoring/). WebGuard uses its own weighted checks. Grades across products are not equivalent.
