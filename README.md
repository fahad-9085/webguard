# WebGuard

CS-507 student project for public URL reputation checks and authorized website configuration reviews. No login, database or automatic server changes. This release is prepared for review and has not been deployed.

| Start here | Purpose |
| --- | --- |
| [Setup](docs/SETUP.md) | Windows Git Bash, PowerShell and Linux installation |
| [Testing](docs/TESTING.md) | Test cases, expected results and outstanding checks |
| [Architecture](docs/ARCHITECTURE.md) | Modules, HTTP contracts and scoring example |
| [Security](docs/SECURITY.md) | Scope, privacy and limits |
| [Deployment and settings](docs/DEPLOYMENT.md) | Compose, Vercel, VPS, hosting comparison and troubleshooting |
| [Viva guide](docs/VIVA_GUIDE.md) | Classroom demo, code tour and 49 questions |
| [Progress](PROJECT_PROGRESS.md) | Release evidence and phase history |

## Run an assessment

Enter a public HTTP(S) address, confirm that you own the website or have explicit permission to assess it (`authorized: true`), and choose any optional checks. A bounded page request checks HTTPS, certificate evidence, selected headers, cookie attributes, mixed content, form security, information disclosure and compromise indicators. The report shows the single TLS version negotiated on the verified connection (for example TLS 1.3) and makes no claim about other versions. Authorized full assessments also check ten fixed sensitive paths (such as `/.env` and `/.git/HEAD`) by HTTP status and content type only — file contents are never downloaded, stored or displayed, and a nonexistent-path baseline guards against soft-404 false positives. Advanced options cover detected technologies with known-vulnerability matching, Google Safe Browsing reputation, external references and initial response measurements. The dashboard includes site details, score coverage, filters, prioritized recommendations and configuration examples. Findings use four statuses only — Passed, Warnings, Needs Attention and Unavailable — and totals reconcile as Completed = Passed + Configuration issues + Warnings, with Unavailable separate. Informational observations are not shown as findings; detected technologies, reputation, privacy and performance inventory appears in Site Details instead. The score starts at 100 and deducts fixed points per problem (see docs/ARCHITECTURE.md for the rubric table). Certificate issuers are shown organization-first, for example "Let's Encrypt (YE1)" — YE1 is only the intermediate's common name. If no cookies are observed, cookie security is labelled "No cookies observed": neither a pass nor a penalty. Static HTML cannot describe all runtime behavior. The score excludes reputation and may be withheld when evidence is insufficient. (The backend also retains the standalone `POST /api/reputation` endpoint for direct API lookups.)

Choose Download PDF on the full results screen. Download within 15 minutes. Restart or eviction can invalidate the private token earlier. The server holds up to 32 snapshots in memory. Offline sample PDFs are fictional. Run `.venv/Scripts/python.exe -m examples.reports` in backend for four classroom examples.

## Windows Git Bash quick start

Install Python 3.13, Node 22.14+ in the 22 series, Git Bash and Microsoft Edge. Python 3.10 is not enough: pinned dependencies require 3.11 or newer (soupsieve >=3.11.5, Pillow >=3.11) and 3.13 is the tested version. If `py -3.13` says "Python 3.13 not found", install Python 3.13 alongside your existing Python (keep 3.10), delete any wrong-version `backend/.venv` with `rm -rf .venv`, and recreate it with `py -3.13 -m venv .venv`. Starting the backend on Python below 3.11 prints these instructions instead of a traceback. Extract the archive. Open two terminals at the project root. For a fresh copy run in A

```
cd backend
py -3.13 -m venv .venv
source .venv/Scripts/activate
python -m pip install -r requirements-dev.txt
test -f .env || cp .env.example .env
python -m pytest -q
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --no-access-log --no-proxy-headers
```

In B

```
cd frontend
test -f .env || cp .env.example .env
npm ci
npm run dev -- --host 127.0.0.1 --port 5173 --strictPort
```

Open http://127.0.0.1:5173 and check the URL form. Check http://127.0.0.1:8000/api/health. The [setup guide](docs/SETUP.md) covers alternate interpreters and shell commands.

In backend/.env set GOOGLE_SAFE_BROWSING_API_KEY for real lookups. Restrict the dedicated key to Safe Browsing API. WEBGUARD_ORIGINS names trusted frontend origins. Set frontend/.env VITE_API_URL to the API origin only. Restart after changes. See [settings and limits](docs/DEPLOYMENT.md#settings). Never commit .env.

## Controlled integration test without a public site

Use these two alternative terminals at the project root after installing dependencies. They use synthetic responses. No live site, Google key or host-list edit is required.

```
cd backend
GOOGLE_SAFE_BROWSING_API_KEY=' ' .venv/Scripts/python.exe -m uvicorn browser_api:app --app-dir tests --host 127.0.0.1 --port 8017 --no-access-log --no-proxy-headers
```

```
cd frontend
VITE_TEST_FIXTURES=yes VITE_API_URL=http://127.0.0.1:8017 npm run dev -- --host 127.0.0.1 --port 5174 --strictPort
```

At http://127.0.0.1:5174 choose Full assessment and enter lab.example/page with all options. Expect 96/100 and a simulated warning. Try lab.example/failure, lab.example/restricted, lab.example/timeout or lab.example/waiting. Stop both with Ctrl+C before automation. From frontend in Git Bash run

```
npm test
WEBGUARD_TEST_BUILD=yes npm test
npm run build
```

## Structure and screenshots

React, Vite, Tailwind, Recharts and Lucide live in frontend. The browser uses Fetch to reach FastAPI. Python, Pydantic, HTTPX, Beautiful Soup and ReportLab handle backend validation, retrieval, analysis and reports. backend/app contains runtime code. backend/tests and frontend/tests contain controlled tests. backend/examples contains offline teaching tools shared with tests. docs contains the guides and Nginx template. Root docker-compose.yml runs the API beside a host-run frontend. The original [specification](PROJECT_SPEC.md) remains available.

[Desktop homepage](docs/home-1440.png) · [Mobile results with simulated data](docs/integration-375.png)

### Offline examples

These helpers supply synthetic inputs for tests and classroom demonstrations. The production Docker image only includes the application. From backend with the virtual environment active, run any of these commands.

| Command | Output |
| --- | --- |
| python -m examples.pages | Sample responses and core checks |
| python -m examples.optional | Optional observations with a simulated provider failure |
| python -m examples.scoring | Category scores and sample recommendations |
| python -m examples.reports | Four fictional PDFs in sample-reports |

## Security Tools

Open Security Tools in the navigation or visit /#tools. Select one tool, enter an authorized public URL, confirm permission and choose Run check. These checks use the same bounded page reader as an assessment. They skip the reputation provider, unrelated modules and report storage.

* SSL certificate checker displays verified session metadata when available, including the cipher, up to 50 DNS names and the single current TLS version negotiated on that connection (for example TLS 1.3). WebGuard does not probe which other versions the server accepts and makes no claim about them: a well-secured site can negotiate TLS 1.3 while still accepting older versions for compatibility, and warning about that misled users. WebGuard assigns a session grade of A for verified TLS 1.2 or 1.3 with over 30 full days remaining, B for 30 or fewer, F for a legacy negotiated session or certificate verification failure. Missing evidence stays ungraded. Cipher suites are not enumerated, so this is not a complete server-wide TLS rating.
* Security header analyzer uses the same deduction rubric and grade bands as the full assessment, scaled to headers alone (missing CSP −10, HSTS −8, frame protection −6, nosniff −4, Referrer-Policy −4 out of a 30-point header cap; present but weak deducts about half). It needs at least three evaluated checks and no unavailable scored checks. Expand a header for evidence and remediation. Optional policies do not affect the grade and are not listed as findings.
* Technology detector uses multi-signal fingerprinting of public evidence: response headers, cookie names (never values), generator meta tags, HTML markers and script/style asset file names. It groups CMS, WordPress plugins/themes, frontend frameworks, JavaScript libraries, backend, web server and CDN/WAF hints, with version only when observed, evidence and confidence. Detected versions are matched against known vulnerabilities using the bundled Retire.js snapshot (78 libraries, offline, Apache-2.0) and, when enabled, live OSV.dev lookups that send only package name and version. Components without a version or database coverage (for example PHP, Joomla, ASP.NET) are reported as not checked, never as safe.

API clients can include the optional tool field (tls, headers or technology) in POST /api/assess. Omit it for the full assessment. A tool response has no report token or PDF. The permission requirement applies to both modes.
