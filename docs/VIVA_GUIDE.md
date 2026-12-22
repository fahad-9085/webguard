# WebGuard viva guide

## A two-minute demonstration

Explain the problem first. A student can see a browser padlock while still missing important configuration details. WebGuard collects observable evidence, explains the impact of each result and suggests changes for an owner to review.

Start the controlled servers in README and visit http://127.0.0.1:5174/#demo. Point out the fictional label. Open the 92/100 breakdown, filter findings, open a recommendation and save the PDF. Toggle the simulated reputation warning and explain why the configuration score stays unchanged. For the connected classroom demonstration use the local fixture commands in README. Choose Full assessment, enter lab.example/page and select all options. Explain the simulated 96/100 result and warning. Show lab.example/restricted to demonstrate why incomplete evidence can prevent scoring. Do not present classroom outputs as live findings.

## Questions and short answers

1. **What is WebGuard?** A login-free website reputation and configuration review tool for defensive use.
2. **Who benefits?** Owners and students can connect visible settings to practical improvements.
3. **Why two modes?** Public URL asks a reputation service. Full assessment contacts an approved site.
4. **Why Python?** It has readable syntax and libraries for web requests, parsing, testing and reports.
5. **Why FastAPI?** It routes HTTP requests, validates data and supports asynchronous responses.
6. **Why React?** UI components can reuse state for filters, progress and results.
7. **What is HTTP?** A protocol for exchanging requests and responses between clients and servers.
8. **What changes with HTTPS?** TLS encrypts traffic and helps authenticate the server.
9. **What does the certificate do?** It binds a public key to a name. The client checks trust, hostname and dates.
10. **Does HTTPS prove a page is harmless?** No. A deceptive page can also use HTTPS.
11. **What is a security header?** A response instruction that changes how browsers handle a page or its resources.
12. **What does HSTS do?** It tells browsers to prefer secure connections for the specified period.
13. **What is CSP?** Content Security Policy constrains which resources the browser may load or execute.
14. **What is a cookie?** A small piece of state a browser can send with later requests.
15. **What does Secure mean?** The browser generally sends that cookie over HTTPS only.
16. **What does HttpOnly mean?** Page JavaScript cannot read that cookie through document.cookie.
17. **What does SameSite control?** When the browser sends a cookie in cross-site contexts.
18. **Why omit cookie values?** They can contain personal identifiers or session secrets.
19. **What is mixed content?** An HTTPS page references resources over insecure HTTP.
20. **How does reputation work?** Google looks for known threat matches using a public URL with its query and fragment removed.
21. **What if Google times out?** The result becomes unavailable. A full assessment can retain its independent findings.
22. **What does no match mean?** No threat match was returned for the submitted evidence. Unknown threats may exist.
23. **How are technologies identified?** Passive multi-signal fingerprinting of public evidence: response headers, cookie names (never values), generator meta tags, HTML markers and asset file names. Each detection shows category, version only when observed, evidence and confidence. WordPress plugins/themes come from wp-content asset paths.
23a. **Where does vulnerability data come from?** Two sources: a bundled snapshot of the official Retire.js repository (78 JavaScript libraries, Apache-2.0, works offline) and live OSV.dev lookups for unambiguously mapped packages (npm, PyPI, Packagist, WordPress core/plugin/theme). Only package name and version are sent to OSV. The same CVE from both sources is merged. No version or no database coverage means "not checked", never "safe".
23b. **Why is a single concealed iframe not rated High?** Consent, advertising and embed frames are commonly concealed, so one unknown concealed frame alone is not shown as a finding. Risky destinations, multiple unknown frames or obfuscated script patterns raise it to a warning. It is an indicator to investigate, not proof of compromise.
24. **What does privacy review show?** Cross-origin resource references that could share information when loaded.
25. **What does performance measure?** Initial response timing, document size and resource counts. Browser rendering is outside the measurement.
26. **How do the two halves communicate?** Browser Fetch sends JSON to FastAPI. The assessment can return incremental JSON lines.
27. **Why validate twice?** Browser checks help users. The server must also handle clients that bypass the browser.
28. **What is SSRF?** A server can be misused to send requests to unintended destinations.
29. **How does WebGuard reduce that risk?** It restricts hosts, validates public addresses, connects to checked addresses and rechecks redirects.
30. **Why limit concurrency?** To bound simultaneous work and reduce resource exhaustion.
31. **What is CORS?** A browser rule controlling which origins may read responses. It cannot authenticate callers.
32. **How is a score calculated?** It starts at 100 and deducts fixed points per problem, capped per category: transport 30, headers 30, cookies 15, content 25. Examples: plain HTTP −25, missing CSP −10, missing HSTS −8, missing nosniff −4, a present but weak header about half of missing it, cookies without Secure −8, a negotiated legacy TLS session −15. Cookie issues are grouped by attribute, and a category with nothing to evaluate (for example no cookies observed) deducts nothing. The earlier credit-ratio model was replaced after a real site scored 55–60 here versus 75–80 in other tools: with five scored headers, each missing header cost about a fifth of the header weight. Now a well-configured site with one or two header issues scores about 82–92, and no headers at all scores 70.
33. **Why does the issuer say "Let's Encrypt (YE1)"?** YE1 is the intermediate certificate's common name; the issuing organization is Let's Encrypt. WebGuard shows the organization first with the common name in brackets, and keeps the full distinguished name in the details.
34. **What statuses can a finding have, and how do totals add up?** Four only: Passed, Warnings, Needs Attention and Unavailable. Completed = Passed + Configuration issues + Warnings, with Unavailable shown separately. Informational observations (missing optional policies, no cookies observed, detected technologies) are not shown as findings — if there is no issue, there is nothing to explain. Useful inventory such as detected technologies, reputation, privacy and performance appears in Site Details instead.
35. **Why show coverage?** Missing evidence can otherwise make a partial result look complete. Four evaluations, half the applicable checks and 50 active points are required.
36. **Why separate reputation?** A site with strong settings can still serve harmful material.
37. **How are fixes generated?** Rules connect observed findings to explanations and configuration examples. Owners must test changes in staging.
38. **Why no database?** The project needs immediate reports without long-term accounts or history.
39. **How is the PDF made?** ReportLab converts a temporary snapshot into a paginated PDF in memory.
40. **What is a report token?** A temporary secret used to retrieve the report. The visible ID is only a reference.
41. **Why one worker?** Each process has its own token store and rate counters. Another worker might not recognize a download.
42. **What did testing cover?** Unit tests exercise policy and calculations. Edge exercises connected workflows with controlled responses. A live Google lookup was checked separately.
43. **What can the project miss?** Authenticated pages, script-generated resources, application logic and other pages on the same host.
44. **What would you improve?** Expand accessibility testing with assistive technology, improve localization and test more browser engines.
45. **Which TLS version does WebGuard report?** Only the single version negotiated on the verified connection, for example "TLS 1.3 negotiated for this connection". It makes no extra TLS connections and claims nothing about other versions the server might accept.
46. **Why not warn if TLS 1.0 is still accepted?** That check was tried and removed on 2026-12-22: youtube.com negotiates TLS 1.3 but still accepts TLS 1.0/1.1 for old-client compatibility, and the warning read as a security problem on a well-secured site. Compatibility acceptance is not the same as the connection being weak. If WebGuard's own session negotiates TLS 1.0/1.1, that is still flagged, because that connection really was deprecated.
47. **How do exposure checks avoid downloading secrets?** They send HEAD requests to ten fixed well-known paths (such as `/.env` and `/.git/HEAD`) on the assessed origin only, never follow redirects, and keep only the HTTP status and content type. If HEAD is unsupported, a streamed GET reads at most 512 bytes and discards them, keeping only whether body bytes arrived. Contents are never stored, logged or shown.
48. **What is a soft 404 and how is it handled?** Some sites answer every path, including nonexistent ones, with the same 200 page (SPA catch-alls). WebGuard first requests a random nonexistent path as a baseline; a sensitive path answering the same way is reported not exposed. Answers that cannot be confirmed without reading content are labelled ambiguous instead of guessed.
49. **Why do exposure checks need authorization but reputation does not?** Reputation only asks Google about a URL and never connects to the site. Exposure checks connect to the site itself, so they run only after explicit authorization, and never in the public reputation mode.

## Explain the code at the keyboard

| File and function | What to show |
| --- | --- |
| frontend/src/main.jsx → Scanner and checkPublic | Mode selection, URL cleanup, cancellation and provider feedback. |
| frontend/src/Live.jsx and assess.js → assess | Fetch streams, timeout and retry behavior. |
| frontend/src/report.js → buildReport | How structured findings become display rows. |
| frontend/src/Results.jsx and SiteDetails.jsx | Filters, score, expanded evidence and downloads. |
| backend/app/main.py → create_app and RequestLimits | Routes, CORS and bounded request handling. |
| backend/app/policy.py → target and public_address | Difference between a well-formed name and a permitted address. |
| backend/app/outbound.py → PageReader.fetch | Timeouts, connection identity and bounded response handling. |
| backend/app/outbound.py → check_exposure | Owner-approved exposure checks through the same validated-address policy. |
| backend/app/checks/tls.py → tls_session_finding | Reports the single negotiated TLS version; legacy negotiated sessions flagged, no probing. |
| backend/app/checks/exposure.py → classify | Exposed / not found / ambiguous from status and content type only, with soft-404 baseline. |
| backend/app/assessment.py → events | How stages lead to one result or error. |
| backend/app/optional/reputation.py → lookup and parse_response | Provider request, cache and failure isolation. |
| backend/app/scoring.py → calculate | Walk through the [worked example](ARCHITECTURE.md#score-example). |
| backend/app/reports/pdf.py → render_pdf | How validated evidence flows into an A4 report. |
