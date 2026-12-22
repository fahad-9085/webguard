# WebGuard deployment guide

Only local testing has been authorized. The remote steps below are a runbook for a future approved release. No resources were provisioned. Review provider terms and budgets again before creating anything.

## A. Local or classroom use

Follow [Setup](SETUP.md) for the two terminals. Set frontend/.env to `VITE_API_URL=http://127.0.0.1:8000`. Use the offline sample to show scoring, filters and PDF download. For the actual API workflow with simulated data follow the two localhost commands under Controlled integration test in README. Never run tests/browser_api.py as the real service. Without internet the sample works after installation, while Google and external page requests may fail.

For a local container use Docker Desktop in Linux container mode or Docker Engine with Compose v2. Stop the native backend and run from the project root in Bash. Keep Vite on the host.

```
test -f backend/.env || cp backend/.env.example backend/.env
docker compose config --quiet
docker compose build --pull api
docker compose up -d --wait api
docker compose ps
curl -fsS http://127.0.0.1:8000/api/health
docker compose logs --tail 50 api
docker compose down
```

Keep the container up while using the app. The last line stops it. Avoid printing the expanded Compose configuration because it contains runtime credentials. The image copies pinned runtime requirements and Python modules. UID 10001 runs a single worker with a read-only filesystem, temporary scratch space, dropped capabilities, a loopback host port, resource limits and an image health check. The Python base tag follows security updates. Record the tested image digest for reproducible releases.

## Settings

Put backend settings in backend/.env. Compose reads this file when creating the service. Managed providers should use their secret settings. Do not commit the real file. Frontend values become public during the Vite build.

| Variable | Default and purpose |
| --- | --- |
| VITE_API_URL | http://127.0.0.1:8000 locally. Set the real HTTPS API origin on Vercel without /api. Rebuild after changing it. |
| VITE_TEST_FIXTURES and WEBGUARD_TEST_BUILD | Leave unset outside tests. Test tooling sets them for synthetic screens or compiled preview. |
| WEBGUARD_ORIGINS | http://localhost:5173,http://127.0.0.1:5173 locally. In production list only exact HTTPS frontend origins, comma separated without paths or trailing slashes. |
| GOOGLE_SAFE_BROWSING_API_KEY | Blank disables Google results. Use a dedicated backend key restricted to Safe Browsing API in the enabled project. Keep it out of build arguments, logs and browser variables. |
| WEBGUARD_RATE_PER_MINUTE | 30 per socket peer, range 1–300. Behind the example proxy this becomes a shared backend ceiling including preflights. |
| WEBGUARD_MAX_CONCURRENT | 4 page assessments, range 1–16. |
| WEBGUARD_TOTAL_SECONDS | 12 for page retrieval, greater than zero up to 30. Keep headroom for provider and processing within the browser deadline. |
| WEBGUARD_MAX_RESPONSE_BYTES | 1048576, range 1–2097152. |
| WEBGUARD_MAX_REDIRECTS | 3, range 0–5. Each hop requires validation. |
| WEBGUARD_OSV_ENABLED | true. Live OSV.dev dependency lookups send only package name, ecosystem and detected version to the fixed https://api.osv.dev/v1/query endpoint. Set false for fully offline use; bundled Retire.js matching still runs. |
| WEBGUARD_OSV_TIMEOUT_SECONDS | 8, greater than zero up to 20. |
| WEBGUARD_OSV_MAX_LOOKUPS | 25 per assessment process cache, range 0–100. |
| WEBGUARD_EXPOSURE_CHECKS_ENABLED | true. Check ten fixed sensitive paths by status/content type only in authorized full assessments; contents are never downloaded into results. Set false to restore the one-page-request model. |
| WEBGUARD_EXPOSURE_TIMEOUT_SECONDS | 5 per exposure request, greater than zero up to 15. |

## B. Preferred hosted design after approval

Vercel serves static React assets. A personal Ubuntu VPS runs Nginx and Docker. Use your own DNS names instead of api.example.org and web.example.org below. Start with a private repository and a patched Linux host. A VPS, DNS registration and traffic can cost money.

1. Review `git status --short` and `git check-ignore backend/.env frontend/.env`. Stage only the source, lockfiles, examples, configuration and guides. Inspect `git diff --cached --stat` and review the staged content privately. Never push a key, test artifact or virtual environment. If a key was committed, rotate it before publishing. Create an empty private GitHub repository and push the reviewed commit after approval. Give the VPS read-only repository access.
2. Point the API hostname at the VPS. Add an AAAA record only with working IPv6 routing and firewall rules. Keep an SSH session open while testing key-based administrator access from a second session. In the provider firewall allow SSH only from the administrator network and public TCP 80/443 for ACME and HTTPS. Deny other unsolicited inbound traffic including port 8000 on both address families. Docker published ports can bypass host firewall rules. Keep the Compose loopback binding and verify from outside.
3. Use Ubuntu 24.04 LTS and follow the [official Docker apt repository steps](https://docs.docker.com/engine/install/ubuntu/) including its signing key and source. After adding that repository run

```
sudo apt update
sudo apt install docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin nginx certbot python3-certbot-nginx git
sudo systemctl enable --now docker nginx
sudo docker compose version
git clone YOUR_PRIVATE_REPOSITORY_URL webguard
cd webguard
umask 077
test -f backend/.env || cp backend/.env.example backend/.env
chmod 600 backend/.env
nano backend/.env
```

4. Set WEBGUARD_ORIGINS to the exact final Vercel origin, for example https://web.example.org. Keep secrets readable only by the operator and trusted system administrators. Docker control grants powerful access. Avoid sharing the Docker socket.
5. Before starting the API enforce outbound rules at a network firewall or Docker forwarding policy. Allow established replies and DNS only to trusted resolvers. Block loopback destinations outside the container, private, reserved, link-local, internal service networks and instance metadata over IPv4 and IPv6. Then allow public TCP 443 for Google and approved sites, plus TCP 80 only when required for approved HTTP targets. Deny remaining container egress. Use a controlled destination gateway for stricter hostname policy. Keep OS updates and certificate renewal on the host separate. Verify policy with your network administrator and provider flow logs before opening access. Compose alone does not implement these rules.
6. Run the local Compose commands above through `sudo docker compose` up to the health check. Before exposing the service copy the proxy template, replace the sample domain, validate it and obtain TLS. The template belongs inside nginx's http context. Adapt existing virtual hosts without overwriting unrelated configurations.

```
sudo cp docs/nginx.conf.example /etc/nginx/conf.d/webguard.conf
sudo nano /etc/nginx/conf.d/webguard.conf
sudo nginx -t && sudo systemctl reload nginx
sudo certbot --nginx -d api.example.org --redirect
sudo certbot renew --dry-run
curl -fsS https://api.example.org/api/health
```

Expect status ok. Validate the HTTP redirect and certificate chain. The proxy keeps streaming unbuffered, suppresses access logs, applies per-client limits and exposes only /api/. The backend ignores forwarded addresses. Retain a shared request ceiling and monitor throttling. CORS is a browser control and cannot authorize API clients.

7. In Vercel import the reviewed GitHub repository, select frontend as Root Directory and Vite as framework. Use Node 22.x, npm ci, npm run build and dist as defined in frontend/vercel.json. Set VITE_API_URL to https://api.example.org for production. No other application secrets belong here. Keep previews isolated. Do not allow arbitrary preview domains in CORS. Set the final domain, confirm HTTPS and redeploy after any frontend variable change. See [Vercel project configuration](https://vercel.com/docs/project-configuration).
8. Verify health, then use browser Network to check that requests go to your HTTPS API and the exact frontend origin receives the matching CORS header. Exercise the checklist in [Testing](TESTING.md) with permitted test data. Check quota and resource monitoring. Google Safe Browsing has [non-commercial usage conditions](https://developers.google.com/safe-browsing/v4/usage-limits). Reassess provider licensing before any commercial launch.

## Operations

Run from the project root. Check `sudo docker compose ps`, `sudo docker compose logs --tail 100 api` and `sudo docker stats --no-stream`. Avoid request body logging. `sudo docker compose restart api` restarts the existing container. For changed settings use `sudo docker compose up -d --force-recreate --wait api`. For upgrades record the current commit and image digest, fetch and check out the reviewed release, rebuild and run `sudo docker compose up -d --build --wait api`. Retest health and downloads. Roll back to the previous reviewed commit and image if needed, and restore the matching Vercel release. Restarts discard outstanding download tokens. Use one replica until shared state is designed.

## C. Hosting comparison

Provider terms can change. These figures come from the linked provider pages reviewed during preparation. Verify your account dashboard before committing funds.

| Option | Cost and limits | Fit |
| --- | --- | --- |
| Local | No hosting bill. Needs your computer running and internet for real queries. | Easiest classroom choice. |
| [Vercel Hobby](https://vercel.com/docs/plans/hobby) and personal VPS | Hobby is for eligible personal use. VPS and domain pricing vary. Static assets avoid API cold starts when the VPS stays on. | More setup, best control of network policy and process lifetime. |
| [Render Free](https://render.com/docs/free) | $0 instance, 750 shared instance hours per workspace per month. Sleeps after 15 minutes idle. Bandwidth and build limits apply. SMTP ports blocked and heavy outbound traffic may trigger suspension. | Easy Docker trial. A cold start can exceed client deadlines. |
| [Railway](https://docs.railway.com/reference/pricing/free-trial) | The trial offers $5 once for up to 30 days. The current Free plan lists $5 monthly usage credit at $0 base. Limited trials restrict outbound traffic and ports. Free services sleep after roughly 5–10 idle minutes without outgoing traffic. | Simple container setup. Check account eligibility and HTTP egress before use. |
| [Hugging Face Docker Spaces](https://huggingface.co/docs/hub/spaces-overview) | New compute Spaces require a paid plan even though CPU Basic has no hourly hardware charge. Two CPUs and 16 GB RAM. Outbound ports 80, 443 and 8080. [CPU Basic sleeps after 48 idle hours](https://huggingface.co/docs/hub/spaces-gpus). | Extra platform setup and access constraints. Avoid for a zero-budget demonstration. |

Managed containers need the provider's internal HTTP port mapped to 8000, HTTPS termination, secrets, health path /api/health and a single process. Check their use policies and outbound enforcement. If these controls cannot be guaranteed, stay local. No managed backend was tested.

## Troubleshooting

| Symptom | Check |
| --- | --- |
| 502 or unhealthy | Check compose ps, startup validation, memory and loopback health. Nginx must run on the host for the template. |
| CORS or mixed content | Compare browser origin with WEBGUARD_ORIGINS, recreate API, rebuild Vite with HTTPS API origin. |
| Lookup denied | Check the key belongs to the enabled Google project and permits Safe Browsing. A key limited to Telemetry previously caused 403. |
| Site blocked | Confirm the permission checkbox is ticked and check that every redirect resolves to a public IP on HTTP/HTTPS port 80/443. Never disable network filtering. |
| 429 or 503 | Wait for rate reset or worker capacity. Inspect shared proxy limits, provider quota and memory. |
| Results arrive together | Disable buffering and caching at every proxy for the assessment stream. |
| PDF 410 | Rerun the assessment after expiry, eviction or restart. Confirm one worker and one replica. |
| Slow first request | Check service sleep, resolver access, egress and proxy timeout. Warm the service with health before class. |
| TLS issuance fails | Verify A/AAAA records, port 80 reachability, domain ownership and nginx -t. |
