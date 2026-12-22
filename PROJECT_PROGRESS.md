# WebGuard progress

Read PROJECT_SPEC.md and this file before continuing. Phases 1 through 9 approved. Phase 10 preparation complete for review. No public deployment authorized. See the final entry for current test and provider status.

## Phase 1 completed

Delivered the React homepage, original shield, responsive navigation, form validation, local option controls, feature cards, instructions, FAQ and footer. About and Privacy are homepage anchors. No repository URL provided. No backend, storage, real assessments, Google requests, scoring or reports.

Use Node 22.14.0 and npm 10.9.2 as tested. Vite handles JSX directly. Tailwind uses PostCSS 4.1.14 integration because registry metadata lacked a matching Tailwind node package for 4.3.5. Use npm ci with the lockfile. Domain input defaults to HTTPS, excludes IP literals and non-default ports. Client checks are for usability only.

Eight standalone URL assertions passed. Production build passed with a Lucide use-client directive warning in this client-only app. Four Playwright tests passed in Edge including 1440, 768 and 375 pixel widths. Screenshots reviewed. No external page requests observed during tested interactions. Physical devices, other browsers and screen readers remain unverified.

## Phase 2 completed

The homepage now links to a separate, lazy-loaded demonstration. Hash navigation preserves form state. Sample progress is user-controlled. Timeout, offline, retry and cancel screens illustrate future states. The results page includes 10 collapsible sections, six filters, five counts, recommendations and five copyable examples. Recharts and react-is support the sample chart. Data resides in frontend/src/demo/fixture.js, separate from the homepage and any future API logic.

No live assessment, real progress, scoring engine, Google lookup, PDF export or backend. This demo always uses campus.example and all options. The PDF button explains availability. Clipboard fallback supports manual copying. No user changes requested beyond the approved scope.

After an npm timeout, a separate lockfile resolution and cached installation succeeded. Final npm run build passed with a Lucide directive warning. npm test passed 7/7 in Edge (22.9 seconds), including homepage regression and demo flows at 1440, 768 and 375 pixels. Checked filtering, all sections, error and cancel paths, copy success and denial, PDF notice and no external page requests. Windows clipboard comparisons normalize CRLF. Reviewed screenshots and corrected a Tailwind class conflict around the chart. Other browsers, real phones, assistive technology and deployment remain unverified.

## Phase 3 completed

Implemented backend only. No changes to frontend code or the master spec. Windows system Python 3.10 was left unchanged. A local uv-managed CPython 3.13.18 in the workspace work directory backs backend/.venv. Neither is portable or packaged. See README for recreation, activation, run commands and manual checks.

GET /api/health and POST /api/validate are documented in OpenAPI. Validation checks syntax locally without forwarding the URL, options, cookies or credentials. No public assessment or report route. The internal PageReader uses HTTPX with pinned numeric addresses, TLS hostname checks, bounded DNS work, concurrency, timeouts, response sizes and manual redirect checks. Security tests mock DNS and TCP. No real website, production firewall, proxy or external provider tested. Requests are limited per process. Keep the service local and proxy headers disabled. The internal reader intentionally rejects compressed bodies and does not parse response contents.

Verification on Python 3.13.18 passed pip check and 101 pytest cases. A temporary Uvicorn server on loopback passed health, valid format, restricted input and absent assessment endpoint checks and was stopped. FastAPI telemetry and Starlette TestClient issued upstream deprecation warnings. Frontend production build and all 7 Edge tests passed with the existing Lucide build warning. A sandboxed asyncio test run stalled and was stopped. The complete suite passed with local socket permissions. TLS failure classification and raw redirect validation were corrected during testing.

## Phase 4 completed

Added internal core review functions, standardized findings and six offline examples. Read README Phase 4 for the module guide and commands. Phase 3 PageReader captures timing, redirects, verified TLS metadata and cookie attributes. Checks consume supplied observations and have no network access. Queries, fragments, arbitrary paths and cookie values stay out of findings. Added BeautifulSoup 4.15.0 and Soup Sieve 4.1.6. No frontend or public route changes. No scoring, optional checks, production integration or reports in this phase.

Verified on Python 3.13.18. Dependency check passed. 164 backend tests passed including the 101 prior cases and 63 new cases. All 7 frontend tests and production build passed. Six synthetic scenarios were executed. Two upstream deprecation warnings and the prior Lucide warning remain. No real websites or live certificate chains were tested. A direct HTTPS observation cannot establish HTTP redirection. Checks apply to a single response and limited static markup. Certificate fields may be unavailable, and public cookies cannot represent authenticated sessions. No additional changes requested.

## Phase 5 completed

Four optional features are implemented behind the existing opt-in flags in the internal AssessmentService. See README Phase 5 for setup and limitations. The page review uses explicit declarations, cross-origin host summaries and static performance measurements. First response timing is captured independently of total elapsed time. The Safe Browsing v5 adapter uses a backend-only secret, sanitized URL, bounded in-memory cache and provider-specific attribution. Updated the existing frontend privacy disclosure only. The frontend demonstration and validation endpoint remain independent. No new API endpoint, scoring, provider account changes or deployment.

Python 3.13.18 pip check passed. All 212 backend tests passed, including 48 new cases, all 16 flag combinations and provider error isolation. All 7 Edge regression tests passed. Frontend production build passed. Prior FastAPI and Starlette deprecation warnings and Lucide build warning remain. Offline demo confirmed 15 retained findings after simulated provider failure. No real API key, quota, live website or third-party lookup was tested. No new dependencies. Preserve the distinction between synthetic examples and real responses. Phase 7 must render the reputation notice, links and attribution only for provider warnings.

## Phase 6 completed

Added deterministic scoring, independent coverage, priorities, structured recommendations and 25 curated header examples across five stacks. The internal assessment result has a separate reputation_warning. The dashboard uses a generated static demo fixture, shows an independent simulated warning and supports copying examples. No frontend API integration, new endpoint or live request. See README for assumptions, including the minimum of 4 evaluated checks, 50% eligible coverage and 50 active weight. No new dependencies.

The user reported placing the Google key in the example template. Moved the configured value to ignored backend/.env and cleared the example. Verified nonempty local loading without displaying the value. Live validity, quota and provider access remain untested. Never include .env in exports.

Verification on Python 3.13.18 passed pip check, 255 backend tests including 43 new tests, the six-scenario offline demonstration, all 7 Edge tests and the production frontend build. Reviewed screenshots at widths 1440, 768 and 375. Python and Express examples compiled. No server configuration was deployed or verified against an actual hosting stack. Prior dependency deprecation and Lucide warnings remain. Stop for Phase 6 approval.

## Phase 7 completed

Connected the form, four flags, real progress events, partial failures, retry, cancellation, results, recommendations and configuration copying. POST /api/assess returns JSON or a newline-delimited event stream selected by Accept. No stored jobs or report history. Live and sample paths share display components only. No PDF endpoint, renderer or download implementation. No new dependencies.

Operator scope decision: WEBGUARD_AUTHORIZED_HOSTS in backend/.env accepts comma-separated exact authorized public hosts including redirects. No authorized live host was supplied, so the setting is blank and unconfigured requests fail before DNS. The local Google key remains private and was not used or verified with Google. Do not include .env in source archives. See README Phase 7 for local startup, scope configuration and controlled end-to-end testing instructions.

Final verification under Python 3.13.18 passed pip check and 266 backend tests including the API through mocked DNS and TCP. The frontend production build and all 15 Edge tests passed. Browser tests used a loopback Uvicorn fixture API and Vite, verified cancellation at the server, provider failure isolation, reputation warnings, no-score handling, retries, filters, clipboard and no demo fallback. Checked desktop, tablet and phone layouts. No unrelated live websites, real provider responses, physical phones or deployment tested. The existing deprecation and Lucide warnings remain. Browser cancellation cannot undo prior requests or immediately interrupt running OS DNS or synchronous parsing.

Created backend/app/assessment.py, backend/tests/browser_api.py, backend/tests/test_phase7.py, frontend/src/Live.jsx, Results.jsx, assess.js, report.js and frontend/tests/live.spec.js. Updated backend/.env.example, local backend/.env (empty scope entry), backend/app/config.py, main.py, outbound.py, optional/review.py, backend/tests/test_api.py, test_outbound.py, frontend/.env.example, playwright.config.js, frontend/src/main.jsx, demo/Demo.jsx, frontend/tests/home.spec.js, README.md and PROJECT_PROGRESS.md. Master specification unchanged. No changes requested beyond the Phase 7 brief.

## Phase 8 completed

Implemented branded A4 PDF reports with a score chart, coverage, summary tables, detailed findings, optional results, prioritized recommendations, limitations and references. Both connected results and offline examples support downloads. A private token retrieves the original structured assessment. Reports are rendered on demand without repeating checks. The public identifier is independent of the token.

### Created files

- backend/app/reports/__init__.py defines the package. store.py maintains a bounded in-memory collection with timed expiration. api.py validates the request and limits concurrent rendering in worker threads. layout.py supplies reusable typography and graphics. pdf.py assembles escaped text and tables with automatic page breaks.
- backend/demo_phase8.py generates four controlled cases. backend/tests/test_phase8.py verifies PDF contents, pagination, privacy and endpoint behavior.
- frontend/public/WebGuard-sample.pdf and frontend/public/WebGuard-warning.pdf support both offline demo states.

### Modified files

- backend/app/assessment.py and backend/app/main.py issue tokens and connect the endpoint. backend/requirements.txt and backend/requirements-dev.txt pin rendering and PDF test dependencies.
- backend/demo_phase6.py shares the example findings. backend/tests/browser_api.py and backend/tests/test_api.py align fixtures and API expectations.
- frontend/src/assess.js, frontend/src/report.js, frontend/src/Results.jsx, frontend/src/main.jsx and frontend/src/demo/Demo.jsx carry report metadata, handle binary downloads and errors, and update the FAQ and sample links.
- frontend/tests/demo.spec.js and frontend/tests/live.spec.js exercise downloads and recovery. .gitignore excludes generated local examples. README.md contains Git Bash commands and manual checks. PROJECT_PROGRESS.md records this handoff.

### Verification and limits

Dependency check and production build passed. All 280 backend tests and 16 Playwright tests passed after narrowing a test selector that also matched FAQ text. Checked downloads at 1440, 768 and 375 pixels. Rendered and inspected the normal, warning, missing-header and limited-data samples plus a connected fixture. Condensed repeated optional status rows to eliminate a nearly empty fourth page. No visible clipping or missing glyphs on review. Poppler warned about the Symbol display font. Dependency deprecation and build directive warnings remain non-blocking.

No external assessments or live Google calls were used. Single-worker memory holds 32 results for up to 15 minutes. Restart or eviction can expire a download sooner. No assessment archive. Master specification unchanged.

## Phase 9 completed

Created docs/TESTING.md for test commands, outcomes, troubleshooting, performance and manual checks. Created docs/SECURITY.md for trust boundaries, privacy and residual risk. Created frontend/tests/quality.spec.js for keyboard navigation, 320 px reflow, axe accessibility checks and production banner exclusion.

Modified frontend/package.json and frontend/package-lock.json to add axe as a test dependency, update Vite and Tailwind and eliminate the flagged tar dependency. Retained react-is for Recharts and PostCSS for the CSS toolchain. Modified frontend/playwright.config.js to test compiled output with a separate fixture build. Modified frontend/src/Live.jsx to compile the synthetic integration notice only in development. Explicit offline samples remain available.

Modified backend/app/main.py and backend/tests/test_api.py to apply and verify private error responses without losing existing headers. Removed unused imports in backend/app/assessment.py, backend/app/reports/pdf.py and backend/app/reports/store.py. Updated .gitignore for the isolated advisory tool, README.md and PROJECT_PROGRESS.md. No specification changes.

Passed 283 backend tests and 17 Edge cases in both development and compiled preview. Regular build, PDF comparisons, pip check and both advisory checks passed. An initial CSS transform failed during dependency replacement. Both fresh server runs passed after the updates completed. See docs/TESTING.md for remaining warnings and unverified external and manual checks. No Phase 10 work performed.

## Pre-deployment dashboard revision

Created frontend/src/SiteDetails.jsx. Updated frontend/src/Results.jsx, frontend/src/demo/demo.css and frontend/src/Live.jsx for the score meter, reputation summary, expandable evidence and host approval guidance. Updated frontend/tests/live.spec.js and frontend/tests/quality.spec.js. README.md explains coverage and limits. All 17 Edge tests passed with local fixtures including the expanded panel at 320 px. Normal production build passed. No new backend collection, changes to approved hosts, provider calls, PDF changes or Phase 10 work.

## Public URL reputation update before Phase 10

Public URL is now the default. The new POST /api/reputation route uses the existing Google adapter without destination DNS, page fetching, configuration scoring or reports. The full assessment still requires exact approved hosts. No changes to local secrets or deployment.

Created backend/tests/test_public.py and frontend/tests/public.spec.js. Updated backend/app/main.py, backend/app/schemas.py and backend/tests/test_api.py for the separate URL-only contract and bounded concurrency. Updated frontend/src/main.jsx, frontend/src/style.css and frontend/tests/home.spec.js, live.spec.js and quality.spec.js for mode selection, status handling, privacy and keyboard flows. Updated README.md, docs/SECURITY.md, docs/TESTING.md and PROJECT_PROGRESS.md.

285 Python tests and all 18 development Edge tests passed. Production preview passed 17 initially. One navigation failed with ERR_NETWORK_CHANGED before the test began. The interrupted case and public URL test both passed on a targeted rerun. Normal build passed. The local key is present. All provider calls in tests were simulated. Actual credentials, provider quota and live results remain unverified.

## Provider troubleshooting

Live reputation testing with example.com returned HTTP 403 and a non-JSON response. Key validity and the source of the block remain unconfirmed. Updated backend/app/optional/reputation.py for a single connection timeout retry under a 12-second total deadline and distinct denial messages. Adjusted frontend/src/main.jsx to allow 16 seconds. Added regression cases in backend/tests/test_public.py. 288 backend tests and the production build passed. Browser tests were not repeated for this timing change. Full assessment authorization remains unchanged.

## Google Safe Browsing live retest before Phase 10

Confirmed the runtime key matched backend/.env. Google returned HTTP 403 ACCESS_DENIED for example.com on v5 and v4. Explicit alt=json in backend/app/optional/reputation.py now requests the expected format instead of protobuf and clarifies denial messages. Updated backend/tests/test_public.py and backend/tests/test_phase5.py. 289 tests passed. The live route still returns Check unavailable. Project access and key restrictions need verification by the Cloud project administrator. No deployment.

## Provider resolution and Phase 9 approval

After changing the key restriction from Telemetry to Safe Browsing, the real key test through POST /api/reputation for example.com returned HTTP 200 with No known threats found. This supersedes earlier 403 and unverified status entries. The user approved Phase 9.

## Phase 10 final handoff

Created backend/Dockerfile and backend/.dockerignore for a non-root, runtime-only image with a health check. Created docker-compose.yml for bounded loopback execution. Created frontend/vercel.json and frontend/.vercelignore for static build settings and security headers. Added docs/nginx.conf.example for a streaming reverse proxy. No runtime source, scoring, credentials, allowlist or test behavior changed.

Created docs/SETUP.md, DEPLOYMENT.md, ARCHITECTURE.md and VIVA_GUIDE.md for installation, options and operations, data flow, scoring and student examination prep. Added docs/home-1440.png and docs/integration-375.png from the compiled fixture run. Updated README.md, .gitignore, docs/TESTING.md and PROJECT_PROGRESS.md. The existing SECURITY.md and master prompt are preserved.

Fresh Windows copy passed 289 backend tests, 18 Edge development cases and the same 18 compiled preview cases. Production build passed. Separate runtime-only install and native server health and closed-scope checks passed. Both deployment schemas validated. See docs/TESTING.md for warnings and open checks. Docker Engine was unavailable. Container execution, proxy, alternate OS and live infrastructure remain unverified. Stop here for review. No deployment, purchase or public release performed.

## Source cleanup

Earlier phase entries use the original filenames. Offline helpers are now backend/examples/pages.py, optional.py, scoring.py and reports.py, with package imports and corrected export paths. Backend tests use test_optional.py, test_scoring.py, test_assessment.py and test_reports.py. Updated the fixture API, test imports, README, TESTING and SECURITY. All four example commands ran, 289 backend tests and 18 Edge tests passed. Production code and settings are unchanged.

## Standalone Security Tools
Added /#tools and scoped assessment responses for certificate, header and declared technology checks. See README for grade definitions, privacy boundaries and exclusions. Local verification passed 296 backend tests, 18 browser tests with one worker, and the production build. The Windows test server logged a connection reset during the browser run. No external targets were tested or deployed.


## Technology detection improvement (2026-12-22)

Superseding the declared-technologies-only limitation (see PROJECT_SPEC
addendum): multi-signal passive fingerprinting (headers, cookie names,
generator meta, HTML markers, asset file names, Retire.js extractors,
WordPress plugin/theme asset paths) grouped by category with evidence
and confidence; known-vulnerability matching via the bundled official
Retire.js snapshot (78 libraries, Apache-2.0, offline) plus bounded live
OSV.dev lookups (package name/version only, WEBGUARD_OSV_* settings,
mocked in tests). Also added header misconfiguration analysis, grouped
cookie findings, active/passive mixed content, form security,
information disclosure, calibrated malware indicators, tracker/SRI/
consent/privacy-link inventory, warning quarter-credit scoring with
informational findings never deducting, and grouped technology display
in results, tools and PDF. TLS version probing and public-exposure path
probing were deliberately not added: they conflict with the
one-bounded-page-request scope. Demo score is now 75/100 and the local
fixture assessment 93/100. Verification in the improvement environment:
316 backend tests passed, frontend production build passed, Playwright
19 tests passed in Chromium headless (Windows Edge, Docker and live
OSV.dev remain untested there).

## TLS probing and public-exposure checks (2026-12-22, owner-approved)

The owner explicitly approved the two checks previously skipped for
breaking the one-bounded-page-request model; the decision and its
safeguards are recorded in docs/SECURITY.md and a PROJECT_SPEC addendum.
TLS 1.0–1.3 are probed individually (Accepted / Rejected / Not tested,
honest local-OpenSSL limits, one combined deprecated-TLS finding) in
authorized full assessments and the SSL tool. Ten fixed sensitive paths
are checked in authorized full assessments by HEAD status and content
type only, with a nonexistent-path soft-404 baseline, redirects never
followed, and file contents never downloaded into results, stored,
logged or displayed (streamed GET fallback discards at most 512 bytes).
Neither check runs in the public reputation mode; both can be disabled
by configuration. Results appear in the dashboard, SSL tool, demo
fixture and PDF with remediation recommendations. Verification in the
improvement environment: 330 backend tests passed (316 before, 14 new),
frontend production build passed, Playwright 19 tests passed in
Chromium headless, and probing was verified against a local loopback
TLS 1.2-only server (legacy versions offered and correctly reported
rejected). Live public sites, Docker and Windows execution remain
untested there; the local fixture assessment remains 93/100 and the
demo 75/100.

## User-reported fixes (2026-12-22)

Four issues from a real Windows run were fixed. (1) Totals cards omitted
the Information count, so 23 completed did not reconcile with
7 passed + 4 issues + 0 warnings; an Information card was added and
Completed = Passed + Configuration issues + Warnings + Information.
(2) The TLS issuer showed only the intermediate common name ("YE1");
issuers now display organization-first ("Let's Encrypt (YE1)") with the
full distinguished name in details, in the dashboard, tools and PDF.
(3) Cookie security showed "Excluded" when no cookies were observed; it
now shows "No cookies observed" with an explanation that it is neither
a pass nor a penalty and deducts nothing. (4) Scoring over-penalised
security headers (55-60/B- where other tools gave 75-80/A): the
credit-ratio model was replaced with a published deduction rubric
(start at 100; missing CSP -10, HSTS -8, frame -6, nosniff -4,
Referrer-Policy -4, present-but-weak about half; category caps
transport 30, headers 30, cookies 15, content 25; informational = 0).
Synthetic calibration: well-configured HTTPS with one or two header
issues 82-92, no security headers otherwise clean 70, plain HTTP with
form/exposure/cookie problems below 50, perfect 100. The header tool
uses the same rubric scaled to headers alone. Demo score is now 92/100
and the local fixture assessment 96/100. Python: the reporting machine
had only Python 3.10; pinned dependencies require 3.11+ (soupsieve
>=3.11.5, Pillow >=3.11) and 3.13 is tested, so setup docs now explain
installing 3.13 alongside 3.10 and recreating the venv, the backend
prints clear instructions on Python below 3.11 instead of a traceback,
and `datetime.UTC` is imported through `app/clock.py` with a fallback.
Verification in the improvement environment: 337 backend tests passed
(330 before), frontend production build passed, Playwright 19 tests
passed in Chromium headless including totals arithmetic, and the
results layout was visually inspected at 1440 and 375 pixels. Windows
Edge, Docker and live sites remain untested there.


## TLS probing removed (2026-12-22, owner decision)

After the owner tested youtube.com, TLS accepted-version probing was
removed: the site negotiates TLS 1.3 while still accepting TLS 1.0/1.1
for compatibility, and the Medium warning was misleading. WebGuard now
shows only the single current TLS version negotiated on the verified
connection (for example "TLS 1.3 negotiated for this connection") in
the dashboard, SSL tool, demo fixture and PDF, with no probe finding,
no deduction for unprobed legacy acceptance, and no extra TLS
connections. A session that itself negotiates TLS 1.0/1.1 is still
flagged and deducted. WEBGUARD_TLS_PROBE_* settings and the
tls_versions API field were removed. Public-exposure checks are
unchanged. Verification in the improvement environment: 334 backend
tests passed (337 before; probe tests removed, negotiated-version tests
added), frontend production build passed, Playwright 19 tests passed in
Chromium headless. Live public sites, Docker and Windows execution
remain untested there; youtube.com was not rescanned by Muse.

Informational findings were also removed from the dashboard and PDF in
the same update (owner decision: simpler viva). Findings now use four
statuses only — Passed, Warnings, Needs Attention, Unavailable — with
totals Completed = Passed + Configuration issues + Warnings and
Unavailable separate (demo: 8 = 6 + 1 + 1, Unavailable 1). Detected
technologies, reputation, privacy and performance inventory remains in
Site Details and the PDF Site details section; scoring is unchanged.
