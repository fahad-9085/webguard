# WebGuard project specification

The approved requirements below define scope across ten separately approved phases. See PROJECT_PROGRESS.md for actual implementation status.

## Architecture decisions

React owns the form and, later, progress and report views. Use browser state without persistent history. Keep validation feedback local. After integration, Fetch will send the URL and opt-in settings to FastAPI. Server validation must precede all outbound requests, independently of browser checks. The bounded HTTPX client feeds public response data to separate check functions. Pydantic models carry sanitized evidence, coverage, scoring and rule-based recommendations to the UI and in-memory ReportLab renderer. Google reputation is optional and independent of scoring. No database or automatic changes to reviewed sites.

## Original requirements and phase gates

# PROJECT: WebGuard — Web Application Security Assessment & Remediation System

You are a senior full-stack developer, cybersecurity engineer,
UI/UX designer and technical mentor.

Your task is to help me develop a complete, functional, professional
web application called WebGuard.

This is a university semester project for the subject Information
Security (CS-507), developed by fifth-semester BS Computer Science
students.

The application must look professional, work with real data and
have clean, understandable source code that students can easily
explain during their project demonstration and viva.

============================================================
1. IMPORTANT DEVELOPMENT INSTRUCTIONS
============================================================

WE WILL BUILD THIS PROJECT STEP BY STEP.

DO NOT BUILD THE ENTIRE PROJECT IN ONE RESPONSE.

You must understand all the requirements before starting, but
implement only the current development phase.

Start with PHASE 1 ONLY.

After completing each phase:

1. Explain what you implemented.
2. List all created and modified files.
3. Explain the purpose of important files.
4. Explain the important programming concepts used.
5. Provide the exact commands required to run the project.
6. Perform available automated tests.
7. Provide manual testing instructions.
8. Report any errors, limitations or incomplete functionality.
9. Explain what will happen in the next phase.
10. STOP and wait for my approval before starting the next phase.

Do not automatically continue to the next phase.

If I request changes, implement those changes in the current
phase before proceeding.

Maintain a PROJECT_PROGRESS.md file containing:

- Completed phases
- Current phase
- Remaining phases
- Important technical decisions
- Known limitations
- Testing status
- Changes requested by me

Update this file after every phase so that another Codex session
can continue the project without losing context.

Create a PROJECT_SPEC.md file containing the finalized project
requirements and architecture.

Read both files when continuing development in a new session.

============================================================
2. PROJECT OBJECTIVE
============================================================

Develop a web-based application where a user enters a website
URL and receives a defensive assessment of publicly observable
website security configurations.

The application should:

- Accept a website URL.
- Perform supported public configuration checks.
- Display identified configuration issues.
- Explain why each issue matters.
- Provide practical recommendations.
- Display a transparent configuration score.
- Show publicly available website information.
- Optionally check website reputation.
- Generate suggested defensive configuration examples.
- Generate a downloadable professional PDF report.

The application should require no registration, login, website
server credentials or source-code uploads for its standard checks.

The application is intended for educational purposes and
authorized defensive website reviews.

The system must clearly communicate the limitations of remote,
URL-only assessments.

It must never claim that a website is completely secure merely
because it passes the implemented checks.

============================================================
3. DESIGN REFERENCES
============================================================

Primary design inspiration:

https://sitecheck.sucuri.net/

Secondary references:

https://www.ssltrust.com.au/

https://developer.mozilla.org/en-US/observatory

Study these websites if browsing is available.

Use their simplicity, information hierarchy and professional
security-tool presentation as inspiration.

Create an original WebGuard design.

Do not copy their logos, source code, branding, illustrations
or protected assets.

The final design should feel like a professional cybersecurity
SaaS application.

============================================================
4. TECHNOLOGY STACK
============================================================

FRONTEND:

- React
- Vite
- JavaScript
- Tailwind CSS
- shadcn/ui where useful
- Lucide React for icons
- Recharts for charts and visualizations
- Native Fetch API or Axios for API communication

BACKEND:

- Python
- FastAPI
- Pydantic
- HTTPX
- BeautifulSoup4
- Python SSL standard library
- ReportLab for PDF generation
- Uvicorn

EXTERNAL SERVICES:

- Google Safe Browsing API v5 for optional reputation checks

TESTING:

- Pytest
- FastAPI TestClient
- Vitest
- React Testing Library
- Playwright for end-to-end testing where appropriate

DEPLOYMENT:

- Vercel for frontend
- Docker-compatible hosting or a personal VPS for backend
- Docker and Docker Compose
- Environment variables for configuration

DATABASE:

No database is required.

Do not introduce PostgreSQL, MongoDB, Firebase, Supabase,
Redis or other persistence services unless I explicitly approve
a genuine requirement.

Use compatible, maintained, stable package versions.

Verify compatibility before installing dependencies.

Avoid unnecessary dependencies and paid services.

============================================================
5. SOURCE CODE REQUIREMENTS
============================================================

This is a student semester project.

Write code that a fifth-semester computer science student can
understand and explain.

Requirements:

- Use meaningful variable names.
- Use descriptive function names.
- Keep functions focused on one responsibility.
- Divide features into understandable modules.
- Keep frontend and backend separate.
- Avoid unnecessary abstractions.
- Avoid unnecessary design patterns.
- Avoid overengineering.
- Avoid extremely complex one-line expressions.
- Avoid unnecessary microservices.
- Avoid duplicate code.
- Use reusable React components.
- Use straightforward Python functions.
- Use classes only when they provide a clear benefit.
- Add meaningful comments explaining important logic.
- Explain security-related logic particularly well.
- Provide proper error handling.
- Keep configuration separate from business logic.
- Follow consistent formatting and naming conventions.
- Never hardcode API keys.
- Never commit secrets.
- Include .env.example files.
- Include a complete .gitignore file.

Do not generate thousands of lines of unnecessarily complicated
code to implement a simple feature.

Prefer readability and maintainability.

Use English for source code, comments and documentation.

============================================================
6. USER INTERFACE AND DESIGN SYSTEM
============================================================

Create a modern, clean, professional light-themed interface.

DESIGN STYLE:

- White or very light gray backgrounds
- Dark navy typography
- Emerald green or teal primary color
- Subtle blue secondary accents
- Professional security-related icons
- Clean typography
- Moderate rounded corners
- Subtle shadows
- Consistent spacing
- Well-organized content
- Smooth, subtle transitions
- Accessible color contrast
- Responsive layouts

Suggested colors:

Primary: #059669
Primary dark: #047857
Navy: #0F172A
Background: #F8FAFC
Card background: #FFFFFF
Border: #E2E8F0
Success: #16A34A
Warning: #D97706
Danger: #DC2626
Information: #2563EB

Suggested fonts:

- Inter
- Manrope
- Plus Jakarta Sans

Choose one suitable font family.

Avoid:

- Excessive gradients
- Excessive animations
- Neon hacker-style interfaces
- Matrix backgrounds
- Excessive glassmorphism
- Oversized decorative elements
- Unnecessary sidebars
- Cluttered dashboards
- Fake testimonials
- Fake customer statistics
- Fake security certifications
- Generic AI-generated marketing content

The website should look like an actual working security tool.

Support desktop, tablet and mobile devices.

============================================================
7. WEBSITE STRUCTURE
============================================================

Create the following main pages:

1. Homepage
2. Assessment Progress
3. Assessment Results
4. About
5. How It Works
6. Privacy Information

The progress and results views may share a route or application
state if that produces simpler code.

Do not create a user dashboard requiring authentication.

Do not create login or registration pages.

------------------------------------------------------------
7.1 NAVIGATION BAR
------------------------------------------------------------

Include:

- Original WebGuard shield logo
- WebGuard brand name
- Home
- How It Works
- About
- GitHub repository link when available
- Scan Website button

Keep the navigation minimal and professional.

Make the navbar responsive with a mobile menu.

------------------------------------------------------------
7.2 HOMEPAGE
------------------------------------------------------------

The homepage should be strongly inspired by the simplicity of
Sucuri SiteCheck.

Include a centered hero section.

Suggested heading:

"Check Your Website Security"

Suggested supporting text:

"Review your website's public security configuration, identify
potential risks and get actionable recommendations in seconds."

Avoid promising a fixed completion time if it cannot be guaranteed.

Create a large URL input containing:

- Globe or link icon
- Placeholder: https://example.com
- Clear input button
- Scan Website button
- Helpful validation messages

Accept normal website addresses such as:

example.com
www.example.com
https://example.com

Normalize supported input carefully.

Display an authorization notice explaining that assessments
should be performed on websites the user owns or is authorized
to review.

Display a small privacy notice explaining how submitted URLs
are processed.

------------------------------------------------------------
7.3 OPTIONAL ASSESSMENT SETTINGS
------------------------------------------------------------

Place an expandable section below the URL input.

Title:

"Advanced Options"

Standard checks should be enabled automatically.

Optional checkboxes:

[ ] Public Technology Overview
[ ] Website Reputation Check
[ ] Privacy and Third-Party Resources
[ ] Performance Summary

Each option should include:

- An appropriate icon
- A short explanation
- An accessible information tooltip where useful

Explain that optional checks may increase processing time.

The Google reputation option must explain that enabling it
shares the submitted public URL with Google.

Do not send sensitive URL parameters or credentials to third
parties.

------------------------------------------------------------
7.4 HOMEPAGE INFORMATION SECTIONS
------------------------------------------------------------

Below the main assessment form, include:

WHAT WEBGUARD CHECKS

Use attractive feature cards for:

- HTTPS and Certificates
- Security Headers
- Cookie Security
- Mixed Content
- Website Reputation
- Technology Overview

HOW IT WORKS

Step 1: Enter your website URL
Step 2: Review public security configurations
Step 3: Receive recommendations and download your report

FAQ SECTION

Include questions such as:

- Is WebGuard free?
- Do I need to create an account?
- Does WebGuard require server access?
- What can a URL-only assessment detect?
- Does a high score mean my website is completely secure?
- Can I download my report?
- Does WebGuard store my website information?

FOOTER

Include:

- WebGuard branding
- Navigation links
- Privacy information
- GitHub link when available
- Educational project attribution
- Assessment limitations

============================================================
8. ASSESSMENT PROGRESS PAGE
============================================================

When a user starts an assessment, display a dedicated progress
interface.

Include:

- Submitted website address
- Animated progress indicator
- Current assessment activity
- Completed checks
- Pending checks
- Unavailable checks
- Cancel assessment button

Example activities:

- Validating website address
- Reviewing HTTPS configuration
- Reading certificate information
- Reviewing security headers
- Checking cookie attributes
- Reviewing mixed content
- Checking reputation when selected
- Preparing assessment results

Progress must reflect actual backend activity once integrated.

Do not use fake progress percentages or artificial waiting
periods in the production application.

If exact progress cannot be calculated, display an indeterminate
progress indicator and actual stage information.

Handle network errors, timeouts and cancellations gracefully.

============================================================
9. ASSESSMENT RESULTS PAGE
============================================================

The results page is one of the most important parts of the
project.

Create a professional security report dashboard.

TOP SUMMARY:

- Website URL
- Assessment date and time
- Assessment duration
- Website availability
- Configuration score
- Overall configuration rating
- Download PDF button
- Scan Another Website button

SUMMARY CARDS:

- Checks completed
- Checks passed
- Configuration issues
- Warnings
- Unavailable checks

SCORE VISUALIZATION:

Use a circular score chart with a score out of 100.

Include a clear explanation of how the score was calculated.

RESULT SECTIONS:

1. Website Overview
2. HTTPS and SSL Certificate
3. HTTP Security Headers
4. Cookie Security
5. Mixed Content
6. Public Technology Overview
7. Website Reputation
8. Privacy and Third-Party Resources
9. Performance Summary
10. Recommendations

Each section should be collapsible.

Use icons and text labels alongside colors.

Include filters for:

- All
- Passed
- Needs Attention
- Warnings
- Information
- Unavailable

Every finding should contain:

- Check name
- Status
- Priority where appropriate
- Description
- Why it matters
- Sanitized observed evidence
- Recommended action
- Relevant documentation
- Configuration example when appropriate

Do not expose raw session cookies, authentication tokens or
sensitive information in reports.

============================================================
10. CORE ASSESSMENT MODULES
============================================================

Implement defensive reviews of a submitted website's publicly
returned page and configuration.

Use ordinary, bounded requests to authorized websites.

Avoid intrusive testing, exploitation, brute-force activity,
hidden endpoint discovery, aggressive crawling or automated
attack payloads.

Do not claim to perform penetration testing.

------------------------------------------------------------
10.1 WEBSITE AVAILABILITY
------------------------------------------------------------

Display:

- Submitted URL
- Final permitted URL
- HTTP response status
- HTTPS status
- Response time
- Content type
- Assessment timestamp

Handle unreachable websites, access restrictions, invalid
responses and temporary errors.

------------------------------------------------------------
10.2 SSL/TLS CERTIFICATE REVIEW
------------------------------------------------------------

Review available certificate information using established
Python libraries.

Display where available:

- Certificate issuer
- Certificate subject
- Valid from
- Valid until
- Days remaining
- Hostname validation
- Certificate trust validation
- Negotiated TLS version

Provide certificate expiration warnings.

Distinguish an expired certificate from connection failures
and unavailable certificate information.

Do not disable TLS verification as a workaround.

------------------------------------------------------------
10.3 HTTPS REDIRECTION
------------------------------------------------------------

Review whether the website uses HTTPS and whether the expected
HTTP-to-HTTPS transition is present.

Handle redirects safely.

Explain the importance of encrypted connections.

------------------------------------------------------------
10.4 HTTP SECURITY HEADERS
------------------------------------------------------------

Review the following headers where applicable:

- Content-Security-Policy
- Strict-Transport-Security
- X-Content-Type-Options
- X-Frame-Options
- Referrer-Policy
- Permissions-Policy
- Cross-Origin-Opener-Policy
- Cross-Origin-Resource-Policy
- Cross-Origin-Embedder-Policy

Use OWASP and MDN documentation as references.

Review relevant header values where practical.

Do not treat every missing optional header as a vulnerability.

Recognize situations where one modern security control provides
the protection of another older control.

For example, account for CSP frame-ancestors when reviewing
framing protections.

Clearly distinguish:

- Present
- Missing
- Potentially misconfigured
- Informational
- Not applicable
- Unable to determine

------------------------------------------------------------
10.5 COOKIE SECURITY
------------------------------------------------------------

Review cookies returned by the public page.

Review available attributes:

- Secure
- HttpOnly
- SameSite
- Expiration information
- Scope information where appropriate

Never store or display cookie values.

Do not assume every cookie is an authentication cookie.

Avoid incorrectly treating every missing cookie attribute as a
critical vulnerability.

If no cookies are observed, display an informative result.

Explain that authenticated session cookies may require access
that is outside the scope of this assessment.

------------------------------------------------------------
10.6 MIXED CONTENT
------------------------------------------------------------

Review publicly returned HTML for insecure HTTP resource
references on HTTPS pages.

Consider:

- Images
- Stylesheets
- JavaScript references
- Fonts
- Audio
- Video
- Embedded frames

Do not execute untrusted JavaScript.

Do not recursively crawl the website.

Distinguish observed HTML references from resources that a
browser actually loads.

Provide appropriate recommendations.

============================================================
11. OPTIONAL MODULES
============================================================

------------------------------------------------------------
11.1 PUBLIC TECHNOLOGY OVERVIEW
------------------------------------------------------------

Provide an optional informational overview of technologies
explicitly declared by the public page.

Display publicly declared information such as:

- Frontend framework names
- CSS framework names
- Publicly declared CMS information
- Explicitly published library names
- Explicitly published version information

Every result must indicate whether the information is confirmed,
declared or unknown.

Do not guess hidden backend dependencies, server internals,
database technologies or undisclosed versions.

Do not build automated vulnerability fingerprinting or CVE
discovery against arbitrary remote websites.

When a version cannot be determined, display:

"Version unavailable"

When no reliable information is available, display:

"No reliable technology information was observed."

Explain that a complete dependency assessment requires access
to the application's dependency inventory.

Do not request such files in this project.

Do not automatically label software vulnerable simply because
its version is old.

------------------------------------------------------------
11.2 WEBSITE REPUTATION CHECK
------------------------------------------------------------

Integrate Google Safe Browsing API v5 for non-commercial
educational use.

Read and follow the latest official Google Safe Browsing
documentation, quota requirements and attribution requirements.

Use an environment variable:

GOOGLE_SAFE_BROWSING_API_KEY

The key must only exist on the backend.

Never expose the key in the frontend or source repository.

Support appropriate reputation categories such as:

- Potential phishing
- Potential malware
- Unwanted software
- Social engineering

Use clear result states:

- No known threats found
- Potential threat reported
- Check unavailable
- Check skipped

Do not display "100% safe".

Do not fabricate results.

If the API key is missing, the remaining application should
continue functioning normally.

Provide setup instructions for obtaining and configuring the
API key.

Never enable paid APIs or billing automatically.

Provide a clear privacy notice explaining the optional third-party
lookup.

------------------------------------------------------------
11.3 PRIVACY AND THIRD-PARTY RESOURCES
------------------------------------------------------------

Review the publicly returned page for references to external
resources.

Display where available:

- Third-party resource count
- External script references
- External stylesheet references
- External image references
- Third-party font providers

Present these observations as informational.

Do not automatically claim that a third-party resource is
malicious or violates privacy laws.

Avoid making legal compliance claims.

------------------------------------------------------------
11.4 PERFORMANCE SUMMARY
------------------------------------------------------------

Provide a simple performance overview containing:

- Initial server response time
- Downloaded HTML size
- Referenced CSS resource count
- Referenced JavaScript resource count
- Referenced image count
- Redirect count where available

Clearly explain that these metrics are basic observations.

Do not misrepresent backend response time as complete browser
page-loading time.

Do not include performance issues in the security score.

============================================================
12. SECURITY SCORING SYSTEM
============================================================

Develop a simple, transparent, deterministic scoring system.

Suggested initial weighting:

HTTPS and Certificate: 30%
Security Headers: 35%
Cookie Security: 20%
Mixed Content: 15%

Review these weights for technical accuracy before implementation.

Use a weighted percentage calculation based on applicable,
successfully evaluated checks.

Do not penalize:

- Disabled optional modules
- Checks that are not applicable
- Technology information that is unavailable
- API outages
- Features that are not relevant to the website

Do not award a pass for failed or unavailable checks.

Display assessment coverage separately.

If too few checks complete, display:

"Insufficient information to calculate a reliable score."

Suggested rating labels:

90–100: Excellent configuration
75–89: Good configuration
60–74: Needs improvement
40–59: Weak configuration
0–39: Significant configuration concerns

Clearly state these are WebGuard's educational configuration
ratings and are not an industry security certification.

Show the scoring breakdown to the user.

Keep website reputation separate from the numerical configuration
score.

Prominently highlight any provider-reported reputation warning,
even when the configuration score is high.

============================================================
13. RECOMMENDATION AND REMEDIATION ENGINE
============================================================

Develop an original rule-based recommendation system.

Do not require ChatGPT, Gemini, Claude or another paid AI API.

Store reusable recommendations in structured JSON or Python
data files.

Each recommendation should contain:

- Unique identifier
- Title
- Category
- Explanation
- Potential impact
- Suggested priority
- Recommended solution
- Configuration examples where applicable
- Reference URL

Write explanations in language understandable to beginners.

Avoid generic messages such as:

"Fix your security settings."

Provide specific, actionable defensive recommendations.

============================================================
14. SECURITY CONFIGURATION GENERATOR
============================================================

Include a configuration generator inside the results page.

When a relevant configuration issue is found, allow the user
to choose their own technology from a dropdown.

Supported technologies:

- Apache
- Nginx
- Express.js
- Flask
- Django

Provide developer-selected defensive configuration examples
for supported recommendations.

Include:

- Technology selector
- Formatted code block
- Copy Code button
- Explanation
- Where the configuration generally belongs
- Compatibility warnings
- Testing instructions
- Official documentation link

The application must not automatically modify the submitted
website.

Avoid blindly generating restrictive configurations that could
break a website.

For example, explain that Content Security Policy must be adapted
to the application's actual resource requirements.

Explain that HSTS should be configured only after confirming
reliable HTTPS support.

Recommend testing changes in a development or staging environment.

============================================================
15. PDF REPORT GENERATION
============================================================

Use ReportLab to generate professional downloadable PDF reports.

The report should use the WebGuard visual identity.

Include:

- WebGuard logo
- Website URL
- Assessment date and time
- Report identifier
- Assessment scope
- Executive summary
- Configuration score
- Score breakdown
- Assessment coverage
- Summary of findings
- SSL certificate information
- Security header results
- Cookie security results
- Mixed content results
- Optional technology overview
- Optional website reputation results
- Optional privacy summary
- Optional performance summary
- Detailed recommendations
- Assessment limitations
- References

Design requirements:

- A4 page size
- Professional typography
- Page numbers
- Consistent margins
- Readable tables
- Color-coded statuses
- Proper line wrapping
- Appropriate page breaks
- No overlapping text
- No cut-off content
- No unnecessary empty pages

Suggested filename format:

WebGuard_Report_example.com_YYYY-MM-DD.pdf

Generate reports from validated assessment information.

Prevent untrusted HTML or external resources from being
interpreted by the PDF generator.

Never include sensitive cookie values, API keys or credentials.

Generate the PDF in memory when practical.

Do not permanently store reports on the server.

============================================================
16. BACKEND SECURITY REQUIREMENTS
============================================================

WebGuard itself must follow secure development practices.

Because the backend accepts user-submitted URLs, pay particular
attention to Server-Side Request Forgery prevention.

Implement appropriate defensive protections including:

- Strict URL validation
- HTTP and HTTPS scheme restrictions
- Standard permitted ports
- Rejection of embedded URL credentials
- Protection against private network access
- Protection against localhost access
- Protection against link-local addresses
- Protection against cloud metadata access
- IPv4 and IPv6 address validation
- DNS rebinding protections
- Validation of every permitted redirect
- Redirect limits
- Connection timeouts
- Read timeouts
- Response size limits
- Bounded concurrency
- Rate limiting
- Appropriate CORS restrictions
- Sanitized error messages
- Output escaping
- Input length restrictions
- Safe logging
- Runtime secret management

Use established libraries and secure networking techniques.

Do not rely exclusively on simple string matching to validate
network destinations.

Do not fetch arbitrary external resources referenced by a page.

Do not execute submitted website code.

Do not accept user-supplied authentication headers or cookies.

Do not operate as an open HTTP proxy.

Use restrictive outbound network controls in deployment as
an additional protection.

Create automated defensive tests for these protections using
local fixtures and mocked responses.

Do not expose the public assessment endpoint until appropriate
network safety protections have been implemented and tested.

============================================================
17. API DESIGN
============================================================

Use a clean REST API architecture.

Suggested endpoints:

GET /api/health

Returns backend availability.

POST /api/assess

Accepts a website URL and selected assessment options.

POST /api/report

Generates a downloadable PDF from validated assessment results.

Use a simple architecture that does not require permanent
assessment storage.

If temporary server-side assessment state is required, use
short-lived in-memory state with appropriate cleanup and
unpredictable identifiers.

Do not introduce permanent user tracking.

Example assessment options:

{
  "url": "https://example.com",
  "options": {
    "technology_overview": true,
    "reputation_check": false,
    "privacy_review": true,
    "performance_summary": false
  }
}

Use consistent response structures across modules.

Include fields for:

- Assessment status
- Submitted URL
- Assessment timestamp
- Duration
- Score
- Coverage
- Summary
- Findings
- Recommendations
- Errors
- Limitations

Document all endpoints using FastAPI's generated OpenAPI
documentation.

============================================================
18. SUGGESTED PROJECT STRUCTURE
============================================================

Create a simple, maintainable project structure similar to:

webguard/
  frontend/
    src/
      components/
        common/
        assessment/
        results/
      pages/
      services/
      utils/
      assets/
      App.jsx
      main.jsx
    public/
    package.json
    vite.config.js
    .env.example

  backend/
    app/
      main.py
      config.py
      routes/
      schemas/
      services/
      checks/
      security/
      recommendations/
      reports/
      utils/
    tests/
    requirements.txt
    .env.example
    Dockerfile

  docs/
    SETUP.md
    TESTING.md
    DEPLOYMENT.md
    ARCHITECTURE.md
    VIVA_GUIDE.md
    SECURITY.md

  README.md
  PROJECT_SPEC.md
  PROJECT_PROGRESS.md
  docker-compose.yml
  .gitignore

Adapt this structure when necessary.

Avoid creating unnecessary files or empty modules before their
development phase.

============================================================
19. ERROR HANDLING
============================================================

Provide understandable error messages for:

- Invalid URLs
- Unsupported protocols
- Restricted network destinations
- Website connection failures
- Domain resolution failures
- Certificate validation failures
- Connection timeouts
- Too many redirects
- Unsupported response types
- Website access restrictions
- Missing Google API key
- Google API quota exhaustion
- Backend unavailable
- PDF generation failures
- Rate limits

When an optional module fails, continue processing other
independent modules where possible.

Never display a false successful result.

Never expose Python tracebacks or internal server details
to end users.

Provide retry options where appropriate.

============================================================
20. TESTING REQUIREMENTS
============================================================

Testing is mandatory.

Create tests throughout development rather than leaving all
testing until the final phase.

BACKEND TESTING:

- URL validation
- Network access restrictions
- Redirect validation
- Certificate information processing
- Security header evaluation
- Cookie attribute evaluation
- Mixed content analysis
- HTML parsing
- Recommendation selection
- Scoring calculations
- Missing API keys
- Mock reputation API responses
- Timeouts
- Invalid responses
- PDF generation

FRONTEND TESTING:

- URL input validation
- Advanced option selection
- Form submission
- Loading states
- Result rendering
- Result filtering
- Expandable findings
- Copy buttons
- Error messages
- PDF download
- Responsive design
- Keyboard accessibility

INTEGRATION TESTING:

- Frontend-to-backend communication
- Assessment response processing
- Partial assessment failures
- Optional modules
- Report generation
- Backend unavailable state

Use mocked HTTP responses, synthetic HTML fixtures and
controlled demonstration environments.

Create test fixtures for:

1. A well-configured demonstration page.
2. A page with missing security headers.
3. A page with incomplete cookie attributes.
4. A page referencing mixed content.
5. A page with no cookies.
6. A page with limited observable information.
7. A failed third-party reputation lookup.

Avoid depending on unrelated live websites for automated tests.

Do not weaken production network protections to enable local
testing.

Provide exact commands for running all tests.

Clearly distinguish tests that were actually executed from
tests that still require manual verification.

============================================================
21. DOCUMENTATION REQUIREMENTS
============================================================

Create comprehensive but student-friendly documentation.

README.md

Include:

- Project introduction
- Features
- Technology stack
- Project architecture
- Installation instructions
- Environment variables
- Running frontend
- Running backend
- Running tests
- PDF report generation
- Known limitations
- Screenshots when available

SETUP.md

Provide beginner-friendly installation instructions for:

- Windows 10 and Windows 11
- Git Bash on Windows
- Windows PowerShell
- Linux

Include:

- Required Python version
- Required Node.js version
- Git installation
- Python virtual environment creation
- Virtual environment activation
- Commands to run Python without activating the environment
- Installing backend dependencies
- Installing frontend dependencies
- Starting development servers
- Configuring environment variables
- Common errors and solutions

I primarily use Windows with Git Bash, so pay special attention
to correct Windows Git Bash commands.

TESTING.md

Include:

- Automated testing commands
- Manual testing procedure
- Expected results
- Test cases in table format
- How to interpret failed tests
- How to verify report generation
- How to test without a Google API key
- How to test the demonstration environment

ARCHITECTURE.md

Include:

- System architecture
- Frontend responsibilities
- Backend responsibilities
- Data flow
- Assessment lifecycle
- Module descriptions
- API communication
- Scoring system explanation
- Reasons for selecting each technology

SECURITY.md

Include:

- Assessment boundaries
- Backend security protections
- Privacy considerations
- External API data sharing
- Supported checks
- Unsupported checks
- Limitations of URL-only reviews

VIVA_GUIDE.md

Create a separate educational guide specifically for students.

Explain:

- What WebGuard does
- Why this project is useful
- How each feature works
- Why we selected Python
- Why we selected FastAPI
- Why we selected React
- What HTTP and HTTPS are
- What SSL/TLS certificates do
- What security headers do
- What cookie attributes mean
- What mixed content means
- How the reputation API works
- How the configuration score is calculated
- How PDF generation works
- How frontend and backend communicate
- Why the project does not require a database
- How the application protects its own backend
- Limitations of the project
- Future improvements

Include at least 30 possible viva questions with short,
easy-to-understand answers.

Include a separate explanation of important functions and files
so that a student can explain the implementation.

============================================================
22. DEPLOYMENT REQUIREMENTS
============================================================

Create a detailed DEPLOYMENT.md guide.

Provide multiple deployment options.

OPTION A: LOCAL DEVELOPMENT

- Run frontend and backend locally.
- Configure frontend API URL.
- Explain how to demonstrate the application in class.
- Explain limitations when internet access is unavailable.

OPTION B: VERCEL FRONTEND + PERSONAL VPS BACKEND

This is the preferred production architecture.

Explain:

- Preparing a GitHub repository
- Deploying the frontend to Vercel
- Configuring frontend environment variables
- Preparing a Linux VPS
- Installing Docker
- Building the backend container
- Running the backend container
- Configuring a reverse proxy
- Enabling HTTPS
- Setting environment variables securely
- Configuring CORS
- Applying appropriate firewall settings
- Configuring outbound network restrictions
- Viewing application logs
- Restarting the application
- Updating deployments
- Verifying production health

OPTION C: FREE OR TRIAL CLOUD HOSTING

Research currently available hosting options at deployment
time.

Consider:

- Render
- Railway
- Other suitable Docker-compatible hosting providers

Verify current pricing, free-tier limitations, network
restrictions, sleeping behavior and usage quotas using official
documentation.

Do not claim that a service is free without verifying its
current pricing.

Do not automatically subscribe to a paid plan.

Provide a comparison explaining:

- Cost
- Ease of deployment
- Limitations
- Recommended option for students

DOCKER REQUIREMENTS:

- Backend Dockerfile
- Docker Compose configuration for local development
- .dockerignore
- Environment variable examples
- Health checks
- Non-root execution where practical
- Appropriate resource limits
- Reproducible dependency installation

Provide troubleshooting instructions for common deployment
errors.

Do not deploy publicly or purchase services without my explicit
approval.

============================================================
23. DEVELOPMENT PHASES
============================================================

Follow these development phases strictly.

------------------------------------------------------------
PHASE 1 — PROJECT INITIALIZATION AND HOMEPAGE
------------------------------------------------------------

Implement ONLY:

- Review existing workspace files before making changes.
- Create PROJECT_SPEC.md.
- Create PROJECT_PROGRESS.md.
- Create the initial README.md.
- Initialize React with Vite.
- Configure Tailwind CSS.
- Install required frontend UI dependencies.
- Create an original WebGuard logo.
- Establish the design system.
- Create the responsive navigation bar.
- Create the homepage hero section.
- Create the URL input.
- Create frontend URL validation.
- Create the advanced options section.
- Create the feature cards.
- Create the How It Works section.
- Create the FAQ section.
- Create the footer.
- Create responsive mobile layouts.
- Implement accessible interactive states.
- Verify the frontend builds successfully.
- Test the homepage interactions.

The Scan Website button should validate the input and indicate
that the assessment backend will be connected in a later phase.

Do not fabricate actual assessment results.

Do not implement backend functionality during Phase 1.

Do not implement the results dashboard during Phase 1.

Do not install unnecessary backend dependencies.

If browser automation is available, inspect the homepage at
desktop, tablet and mobile sizes and correct layout problems.

Provide screenshots or previews when supported.

STOP after Phase 1 and wait for my feedback.

------------------------------------------------------------
PHASE 2 — RESULTS DASHBOARD AND PROGRESS UI
------------------------------------------------------------

Implement:

- Assessment progress interface
- Results page
- Configuration score visualization
- Summary cards
- Detailed result sections
- Findings accordion
- Result filters
- Recommendation cards
- Configuration generator UI
- PDF download UI
- Loading and error states
- Responsive layouts

Use clearly labeled demonstration fixtures for UI development.

Keep demonstration data separate from production logic.

STOP after Phase 2.

------------------------------------------------------------
PHASE 3 — BACKEND FOUNDATION AND SECURITY
------------------------------------------------------------

Implement:

- Python project structure
- Virtual environment instructions
- FastAPI application
- Environment configuration
- Health endpoint
- Request and response schemas
- Safe URL handling
- Secure outbound networking
- SSRF protections
- Timeouts and size limits
- Rate limiting
- CORS configuration
- Error handling
- Defensive network validation tests

Verify the network safety protections before proceeding.

STOP after Phase 3.

------------------------------------------------------------
PHASE 4 — CORE CONFIGURATION REVIEW
------------------------------------------------------------

Implement:

- Website availability
- Certificate information
- HTTPS configuration review
- HTTP security header review
- Cookie attribute review
- Mixed content review
- Standardized finding structures
- Unit tests for all modules

Use controlled fixtures and authorized demonstration pages.

STOP after Phase 4.

------------------------------------------------------------
PHASE 5 — OPTIONAL FEATURES
------------------------------------------------------------

Implement:

- Publicly declared technology overview
- Google Safe Browsing API integration
- Privacy and third-party resource overview
- Basic performance summary
- Advanced option processing
- Missing API key handling
- Third-party failure handling
- Relevant automated tests

STOP after Phase 5.

------------------------------------------------------------
PHASE 6 — SCORING AND REMEDIATION
------------------------------------------------------------

Implement:

- Transparent scoring algorithm
- Assessment coverage calculation
- Priority classification
- Recommendation engine
- Structured recommendation data
- Defensive configuration generator
- Copy configuration functionality
- Reference documentation links
- Scoring and recommendation tests

STOP after Phase 6.

------------------------------------------------------------
PHASE 7 — FRONTEND AND BACKEND INTEGRATION
------------------------------------------------------------

Implement:

- Connect frontend URL form to FastAPI
- Connect assessment options
- Connect real assessment results
- Connect progress information
- Connect error handling
- Connect recommendation results
- Connect configuration generator
- Handle assessment cancellation
- Remove production dependency on demonstration data
- Perform integration testing

The application should now operate end to end for implemented
features.

STOP after Phase 7.

------------------------------------------------------------
PHASE 8 — PROFESSIONAL PDF REPORTS
------------------------------------------------------------

Implement:

- PDF report layout
- WebGuard branding
- Summary tables
- Score visualization
- Findings
- Recommendations
- Assessment limitations
- Download endpoint
- Frontend download integration
- PDF generation tests

Generate sample reports from controlled fixtures.

Inspect generated PDFs for clipping, wrapping, spacing and
page-break problems.

STOP after Phase 8.

------------------------------------------------------------
PHASE 9 — COMPLETE TESTING AND QUALITY ASSURANCE
------------------------------------------------------------

Perform:

- Full backend testing
- Full frontend testing
- Integration testing
- End-to-end testing
- Defensive security review of WebGuard itself
- Responsive design testing
- Accessibility testing
- Error handling testing
- Performance review
- Dependency review of our own project
- Production build verification
- PDF verification
- Removal of unused dependencies
- Removal of unnecessary code
- Removal of development-only behavior from production

Fix identified problems.

Create TESTING.md and SECURITY.md.

Provide an honest implementation checklist indicating:

- Completed features
- Verified features
- Features requiring external credentials
- Known limitations
- Remaining manual tests

STOP after Phase 9.

------------------------------------------------------------
PHASE 10 — DEPLOYMENT AND FINAL DOCUMENTATION
------------------------------------------------------------

Implement:

- Production configuration
- Dockerfile
- Docker Compose
- Environment variable documentation
- Deployment instructions
- Vercel configuration where needed
- VPS deployment guide
- Free hosting comparison
- Production troubleshooting guide
- Final README.md
- SETUP.md
- DEPLOYMENT.md
- ARCHITECTURE.md
- VIVA_GUIDE.md
- Final project structure review
- Final testing checklist

Verify that another student can follow the installation guide
from a fresh checkout.

Do not deploy externally without my explicit permission.

STOP after Phase 10 and provide the final completion report.

============================================================
24. STRICTLY EXCLUDED FEATURES
============================================================

Do not add the following features:

- Login system
- Registration system
- User authentication
- User profiles
- Admin dashboard
- Permanent assessment history
- User database
- Continuous monitoring
- Scheduled assessments
- Email notifications
- Domain and email security modules
- SPF, DKIM or DMARC analysis
- File uploads
- Source-code uploads
- Website server credentials
- Paid AI integrations
- Payment gateways
- Subscriptions
- Chatbots
- Fake security findings
- Automated penetration testing
- Brute-force functionality
- Exploitation functionality
- Automated vulnerability discovery against arbitrary websites
- Unnecessary cloud services

Keep the application focused on a clean, login-free,
URL-based defensive security assessment experience.

============================================================
25. FINAL QUALITY REQUIREMENTS
============================================================

The finished project must:

- Have a polished professional interface.
- Be responsive across screen sizes.
- Be understandable to computer science students.
- Use real assessment data for supported live checks.
- Clearly label unavailable or unknown information.
- Avoid misleading security claims.
- Generate professional downloadable PDF reports.
- Handle network failures gracefully.
- Protect its own backend against misuse.
- Keep external API keys private.
- Require no authentication.
- Require no permanent database.
- Include automated tests.
- Include installation documentation.
- Include deployment documentation.
- Include a student viva preparation guide.
- Work locally before deployment.

Do not mark a feature as complete simply because its UI exists.

Do not claim tests have passed unless they were actually
executed successfully.

Do not hide errors or substitute fake successful responses.

If a feature is technically impossible under the URL-only
constraint, explain the limitation and provide an honest
alternative.


## Addendum (2026-12-22): technology detection and dependency matching

The original specification limited the technology overview to explicitly
declared technologies and excluded automated fingerprinting and CVE
matching. At the project owner's request this limitation is superseded:
WebGuard now fingerprints technologies passively from public evidence
(response headers, cookie names only, generator meta tags, HTML markers,
asset file names) and matches detected versions against the bundled
Retire.js snapshot and live OSV.dev lookups. All other boundaries in
this specification remain in force: authorized use only, one bounded
page request, no login/database/automatic changes, privacy-conscious
evidence, score excludes reputation and may be withheld. TLS version
probing and public-exposure path probing remain excluded because they
conflict with the one-bounded-request model.


## Addendum (2026-12-22, later): TLS probing and exposure checks approved

The addendum above recorded that TLS version probing and public-exposure
path probing remained excluded because they conflict with the
one-bounded-request model. The project owner has now explicitly
approved both checks, superseding that exclusion. They are implemented
with the safeguards recorded in docs/SECURITY.md (decision record):
authorized full assessments only (TLS probing also in the SSL tool),
never in the public reputation mode; same SSRF-validated destination
policy; bounded timeouts and concurrency; TLS results reported as
Accepted / Rejected / Not tested with honest local-OpenSSL limits; a
fixed list of ten sensitive paths checked by HEAD status and content
type only, redirects never followed, a nonexistent-path baseline
against soft-404 false positives, and file contents never downloaded
into results, stored, logged or displayed. Both checks can be disabled
by server configuration (WEBGUARD_TLS_PROBE_ENABLED,
WEBGUARD_EXPOSURE_CHECKS_ENABLED), restoring the one-page-request
model. All other boundaries in this specification remain in force.


## Addendum (2026-12-22, final): TLS probing removed, negotiated version only

The previous addendum approved TLS accepted-version probing. After the
owner tested youtube.com, that approval is superseded for TLS probing:
the site negotiates TLS 1.3 while still accepting TLS 1.0/1.1 for
compatibility, and the resulting warning was misleading. WebGuard now
reports only the single TLS version negotiated on the verified
connection, makes no extra TLS connections, and claims nothing about
other versions. A session that itself negotiates TLS 1.0/1.1 is still
flagged. The WEBGUARD_TLS_PROBE_* settings are removed. Public-exposure
path checks remain approved with their existing safeguards. All other
boundaries in this specification remain in force.
