# WebGuard testing and implementation checklist

## Public URL update

The homepage defaults to Public URL. For previous configuration tests, select Full assessment first. All results from the test API on 8017 are synthetic, including any simulated warning displayed on the public form. Never interpret a fixture as a real Google result.

Use the controlled demonstration below. Enter public.example/path?private=token#secret and press Enter. Expect a simulated warning. Editing the address should clear it. Try public.example/failure for the unavailable state. The form should never present a score or PDF for this mode. For a missing-key check use the normal local backend with a blank key and expect Check unavailable.

The full commands below include backend/tests/test_public.py and frontend/tests/public.spec.js. The tests cover provider-only routing on an unlisted hostname, redaction, caching, invalid inputs, credentials unavailable, simulated warning, outage and no match. No live Google call is required. Phase 9 numbers below describe the earlier baseline. See PROJECT_PROGRESS.md for the latest run.

## Repeat the tests

Use Windows Git Bash from the project root with CPython 3.13, Node.js and Edge. Keep ports 8017 and 5174 available. Stop any existing Vite process before installing dependencies. Skip virtual environment creation if backend/.venv already exists. No Google account or public site is required. The space in the environment variable masks any local key. Packages and advisory checks require registry access.

~~~bash
cd backend
test -f .venv/Scripts/python.exe || py -3.13 -m venv .venv
source .venv/Scripts/activate
export GOOGLE_SAFE_BROWSING_API_KEY=' '
python -m pip install -r requirements-dev.txt
python -m pip check
python -m pytest -q --durations=4
python -m examples.reports
cd ../frontend
npm ci
npm audit
npm test
WEBGUARD_TEST_BUILD=yes npm test
npm run build
~~~

For the separate Python advisory review use a disposable environment. From the project root in a fresh shell run

~~~bash
cd backend
py -3.13 -m venv .audit-env
.audit-env/Scripts/python.exe -m pip install pip-audit
.audit-env/Scripts/python.exe -m pip_audit -r requirements-dev.txt --no-deps --disable-pip
~~~

The review uses the complete pinned requirements including the runtime list nested in requirements-dev.txt. It checks published advisories available at run time. A clean result does not exclude unknown problems. pip-audit stays outside the application dependencies.

Playwright starts a dedicated local FastAPI fixture and either Vite development mode or a compiled preview under dist/qa. The preview targets the local fixture only. The last regular build replaces the test output. Never distribute the test preview. Browser screenshots and downloads in frontend/test-results are replaced on each run.

## Test cases and expected results

| Implemented feature | Verification | Expected result |
| --- | --- | --- |
| URL form, advanced options, keyboard navigation | home.spec.js and quality.spec.js | Invalid input is announced. Enter opens options, Tab reaches the first box and Space changes it. All four options start off. |
| Local API and network boundaries | test_api, test_policy, test_outbound, test_assessment | Invalid input, oversized bodies, restricted destinations and redirects are rejected. Validation errors contain no submitted private value. |
| TLS, headers, cookies and mixed content | test_review and test_page_checks | Controlled strong, missing-header, incomplete-cookie, no-cookie, mixed and limited cases follow the available evidence. |
| Negotiated TLS version and public exposure | test_tls_exposure | TLS 1.3 negotiated shows as one passed current-version finding with no probe warning or deduction; a legacy negotiated session is still flagged; exposed/not-found/soft-404/redirect/ambiguous/HEAD-unsupported exposure cases, authorization gating (never in reputation mode), and file contents never present in results. All offline with mocks. |
| Optional modules, scoring and advice | test_optional and test_scoring | Unavailable provider data leaves other results intact. Coverage and weighted totals match fixtures. |
| Filtering, details, clipboard and examples | demo.spec.js | Sample score stays at 92. Demo totals Completed 8 = Passed 6 + Configuration issues 1 + Warnings 1, Unavailable 1; no Information card, filter or finding rows. Denied clipboard access leaves a manual fallback. |
| Connected assessment and recovery | live.spec.js | A synthetic warning coexists with 96/100. Cancellation, timeout, server outage, partial data, interrupted streams and expired downloads have explicit recovery states. |
| PDF generation | test_reports and browser downloads | Valid A4 files contain the corresponding report. Invalid tokens and extra fields fail. A download never starts a second assessment. |
| Responsive layout and accessibility | Edge at 375, 768 and 1440 px plus quality.spec.js at 320 px | No tested horizontal overflow. Axe checks WCAG 2.0 and 2.1 A/AA tagged rules for the expanded invalid form, connected report and demo error. |
| Production behavior | WEBGUARD_TEST_BUILD=yes | The same browser flows work on compiled assets. The integration banner is excluded even with the test flag set. |

## Manual demonstration without credentials

Follow the two terminal commands in README under “Controlled integration test without a public site”. Visit http://127.0.0.1:5174. Keep the synthetic backend separate from normal use.

1. Open http://127.0.0.1:5174/#demo on the test server, then View sample results. Change a filter and expand a finding. Toggle the warning and download both variants. Verify the warning changes while the score stays at 92.
2. Return to the form. Enter lab.example/page, enable all options and submit. Check the warning and 96/100. Compare the downloaded ID, assessment time, coverage, recommendations and optional results with the assessment. Open lab.example/failure and confirm the remaining report survives a simulated provider outage.
3. Try lab.example/restricted and lab.example/timeout. Expect limited evidence and a retryable timeout respectively. Use lab.example/waiting to test cancellation.
4. Open all four backend/sample-reports PDFs at 100% zoom. Check titles, page numbers, line wrapping, references, warning text and table boundaries. Expect five pages for sample and warning, six for headers, and three for limited.
5. Navigate using Tab, Shift+Tab, Enter, Space and Escape. Check focus, contrast, zoom to 200% and read status changes using a screen reader.

## Interpreting failures

For Python failures, read the first failing assertion and rerun the named case with python -m pytest -x -vv followed by its test path. A collection error usually means the environment or dependencies need correction. For Playwright startup errors check the two ports, Edge and backend/.venv. Run npm test -- quality.spec.js to isolate keyboard and axe failures. The axe failure lists selectors and a reason. Inspect test-results for the affected viewport. Treat a fixture score change as a regression until the underlying evidence and weights are reconciled. Check a failed PDF against the corresponding assessment before updating a reference file.

## Phase 9 results and outstanding checks

- [x] All features in the table above were implemented and exercised with controlled data. Python 3.13 passed 283 tests in 5.44 seconds. Edge passed all 17 cases in each mode, about 1.3 minutes per run. That is 300 distinct tests.
- [x] Dependency consistency and advisory checks passed. npm initially flagged Vite and tar. Updating Vite to 8.4.5 and Tailwind with its PostCSS adapter to 4.3.5 removed the affected dependency path. npm audit and pip-audit then reported zero known vulnerabilities. Windows reported locked old native module cleanup files during updates. These are outside the source archive. Two Python dependency deprecation warnings and Lucide bundler directive warnings remain.
- [x] Performance review measured a 1.67 second regular build locally. Entry JS was 75.66 kB gzip. The lazy results chunk was 101.59 kB gzip. The longest backend test was the PDF pagination stress case at 1.21 seconds. These numbers describe this machine and fixtures only.
- [x] Compared text and page counts for all 11 regenerated pages with the visually reviewed Phase 8 examples and checked the two offline copies. Three connected downloads contained the expected hostname and score without the private test query marker.
- [ ] External credentials required only for live Google reputation. Key validity, quota and real provider responses remain unverified. No external website assessment was run.
- [ ] Manual follow-up includes screen-reader announcements, zoom, physical phones, other browser engines, physical PDF printing and a separately authorized live environment. Automated checks cannot establish full accessibility conformance or service capacity under load.

## Phase 10 final checklist

- [x] Fresh source extraction on Windows with no reused dependencies or credentials. Used a local CPython 3.13.18 interpreter to create the environment because the default system Python is 3.10. Installed requirements-dev and ran pip check and pytest. 289 passed with two dependency deprecations.
- [x] Node 22.14.0 with npm ci and example settings. All 18 Edge cases passed in development and again against compiled assets. Normal Vite build succeeded with Lucide directive warnings. Desktop and mobile screenshots came from this clean run.
- [x] Separate runtime-only installation and pip check. Uvicorn on loopback returned health ok and HTTP 403 for unapproved full assessment. The real Google key had already been verified separately using example.com after its API restriction was corrected.
- [x] docker-compose.yml and frontend/vercel.json validated against upstream schemas. Archive integrity, source parity, relative documentation links and secret exclusion checked by the packaging step.
- [ ] On a Docker host run the local Compose sequence in DEPLOYMENT.md. Confirm healthy status, non-root identity, resource limits, PDF rendering and shutdown. Docker was unavailable here.
- [ ] Independent student walkthrough and alternate PowerShell and Linux installations. Windows testing exercised the commands through automation, without a second human tester.
- [ ] After authorization only, test actual DNS, TLS, Nginx, Vercel, VPS firewall, outbound controls, browser CORS, log privacy, rollback and realistic traffic. No infrastructure or accounts were changed.
- [ ] Screen reader, physical phones, other browser engines and physical print checks remain manual.
