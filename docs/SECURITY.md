# WebGuard security review

## Public URL reputation

POST /api/reputation accepts only a URL. This separate route requires no site enrollment. It never invokes the page reader, follows a site redirect, resolves the submitted host or creates a report. The only external service is the fixed Google Safe Browsing endpoint. The original configuration assessment restrictions below remain in force for /api/assess.

The browser strips query and fragment before submission. The provider adapter independently strips them for direct API clients. The form discloses provider sharing before submission. Paths can reveal sensitive data. URL syntax checks do not establish whether a domain exists or is public. Do not submit private information. No match does not rule out danger, especially for content selected by query parameters.

The endpoint uses existing request limits, two lookup slots and the shared provider timeout, digest cache and quota backoff. Multiple clients can still exhaust shared quota. Before public exposure review aggregate provider budgets, abuse monitoring, trusted proxy configuration and applicable provider terms. Google Safe Browsing is intended for non-commercial use. See [Google usage guidance](https://developers.google.com/safe-browsing/v4/usage-limits).

## Scope and supported checks for Full assessment

Use only with permission for public websites you own or are explicitly authorized to assess. Full assessments require explicit user confirmation (`authorized: true`) in both the form and API request. The API reads one supplied page and follows a bounded redirect chain, enforcing public DNS validation on every hop. It observes HTTPS, the certificate available on the connection, selected response headers, attributes of cookies set on that response, mixed-content references, form security, information disclosure and compromise indicators in static HTML. Optional summaries cover detected technologies, referenced third-party resources, response timing and Google reputation. The report shows the single TLS version negotiated on the verified connection and makes no claim about other versions. Authorized full assessments additionally check ten fixed sensitive paths for public exposure (see the decision record below); that check never runs in the public reputation mode. Technology fingerprinting uses cookie names only, never values, and evidence omits query strings and arbitrary paths. Known-vulnerability matching uses a bundled Retire.js snapshot offline and, unless disabled with WEBGUARD_OSV_ENABLED=false, live OSV.dev lookups that send only the package name, ecosystem and detected version to the fixed OSV endpoint; the assessed URL is never sent to OSV. Score coverage shows how much evidence was available. A reputation warning is separate from the configuration score.

WebGuard does not sign in, send form submissions, execute page scripts, crawl a site, probe for exploits or change server settings. It cannot determine application permissions, source-code safety, business logic, actual browser resource loads or the behavior of other pages. A restricted page, timeout, unobservable cookie or provider failure can leave evidence unavailable. Even full points cannot establish that a site is safe.

## Controls reviewed in Phase 9

| Boundary | Implementation and check |
| --- | --- |
| Browser to API | app/main.py and schemas.py enforce typed JSON, a 16 KiB body cap and a five-second input deadline. POSTs reject credentials, cookies and encoded bodies. Default CORS origins are explicit local origins. CORS does not authenticate callers. See test_api.py. |
| Destination | policy.py, assessment.py and outbound.py require explicit user authorization (`authorized: true`), HTTP(S), standard ports and public DNS answers. The connection uses a checked address with the original hostname for TLS and Host. Redirects repeat checks and cannot downgrade HTTPS. No ambient proxy or cookie jar. See test_policy.py, test_outbound.py and test_assessment.py. |
| Work limits | Defaults are 30 requests per peer per minute, four concurrent assessments, three redirects, 12 seconds for page retrieval and 1 MiB response data. Memory limits and counters apply to one process. See config.py. |
| Output | Structured evidence goes to React and escaped ReportLab content. Keep raw HTML and cookie values out of reports. Validation errors have generic messages and no-store and nosniff headers. See test_page_checks.py and test_reports.py. |
| Reports | A private random token retrieves a snapshot. The visible report ID cannot retrieve it. Two concurrent render slots, 32 saved results and 15-minute expiry bound resource use. Process restarts and eviction can invalidate tokens early. |

## Data flow and residual risks

The backend and destination can receive the submitted path and query. The destination can also observe the WebGuard server's IP. Never submit credentials, signed links, personal data or confidential paths. Avoid recording request bodies, provider headers or report tokens in logs. The UI keeps form data in memory. There is no database of assessments. Treat downloaded files and clipboard contents as local copies.

Only the selected, configured reputation check sends the normalized public URL including its path to Google Safe Browsing. It removes query and fragment. A path can still identify a person. The backend sends a server-only key in a header and keeps a bounded in-memory result cache indexed by a URL digest. Keep the key in backend/.env or the backend environment, outside frontend variables, examples and source control. Replace a key if exposed. Missing credentials leave this check unavailable. Tests use simulated responses.

Use the local server with one worker and disabled access logs as documented in README. Anyone holding a valid download token can use it during its lifetime. A self-attestation checkbox records user confirmation but cannot verify domain ownership; before exposing publicly, enforce strong rate limiting, egress firewall rules blocking private/internal networks, and abuse monitoring. This review covers local code, controlled regression tests and dependency advisories. It does not establish public deployment readiness. Independent network egress restrictions, authenticated access and shared capacity controls remain outside this local setup.

## Decision record: TLS version probing (removed) and public-exposure checks

History: these two checks were originally excluded because they break the
one-bounded-page-request model — each needs extra connections beyond the
single page request, and exposure probing in particular can be abused as
a scanning primitive. That reasoning was recorded here and in
PROJECT_SPEC.md, and the checks were deliberately skipped in the
2026-12-22 technology-detection improvement.

Decision: on 2026-12-22 the project owner explicitly approved adding both
checks ("do check TLS version probing and public-exposure path checks"),
superseding the exclusion. They are implemented only with these
safeguards, which are part of the decision:

- Authorized use only. Exposure checks run solely inside an authorized
  full assessment (`authorized: true`). The public reputation mode
  (`POST /api/reputation`) never checks paths and never connects to
  the submitted host.
- Same SSRF policy. Every connection goes to the DNS-validated public
  address with the original hostname for Host/SNI, standard ports only,
  bounded timeouts and bounded concurrency.
- TLS probing was removed again later on 2026-12-22 by the owner. He
  tested youtube.com and WebGuard warned that TLS 1.0 and 1.1 were
  still accepted alongside TLS 1.3, which read as a security problem
  on a well-secured site that negotiates TLS 1.3 and keeps legacy
  versions only for old-client compatibility. WebGuard now reports
  only the single TLS version negotiated on the verified connection
  (for example "TLS 1.3 negotiated for this connection"), makes no
  extra TLS connections, and claims nothing about other versions. A
  session that itself negotiates TLS 1.0/1.1 is still flagged,
  because that connection really was weak. The WEBGUARD_TLS_PROBE_*
  settings were removed with the feature.
- Exposure checks use a fixed list of ten well-known sensitive paths
  (`/.env`, `/.git/HEAD`, `/.git/config`, `/.aws/credentials`,
  `/wp-config.php.bak`, `/config.php.bak`, `/backup.zip`,
  `/database.sql`, `/phpinfo.php`, `/.DS_Store`). No wordlists, no
  enumeration beyond the list, same origin as the assessed URL only,
  HEAD requests first, redirects never followed (a redirect to a login
  or home page is not exposure). File contents are never downloaded
  into a result, stored, logged or displayed: evidence is HTTP status
  and content type only. The single exception is a streamed GET
  fallback when HEAD is unsupported (405/501), which reads at most 512
  bytes, discards them immediately, and keeps only whether body bytes
  arrived. A random nonexistent path is checked first as a baseline so
  SPA catch-alls and soft 404s do not produce false positives; answers
  that cannot be confirmed without reading content are reported as
  ambiguous, not guessed. Disable with
  `WEBGUARD_EXPOSURE_CHECKS_ENABLED=false`, which restores the
  one-page-request model.

Residual limits: TLS reporting shows the negotiated version only, not
cipher-suite strength or other accepted versions; exposure checks
cover only the ten listed paths and can miss files under other names,
and ambiguous answers need manual review by the site owner.
