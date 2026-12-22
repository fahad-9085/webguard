"""Only curated constants enter the templates. Never interpolate site data."""
from pydantic import BaseModel


class Example(BaseModel):
    placement: str
    code: str
    documentation: str
    caution: str
    test: str


# Start with a short HSTS lifetime and a non-enforcing CSP trial.
POLICIES = {
    "mime": ("X-Content-Type-Options", "nosniff",
             "Incorrect MIME types can block scripts or styles.",
             "Load scripts and styles and confirm their Content-Type values."),
    "referrer": ("Referrer-Policy", "strict-origin-when-cross-origin",
                 "Changing referrer detail may affect analytics and integrations.",
                 "Check same-origin and cross-origin requests for the intended referrer."),
    "framing": ("X-Frame-Options", "SAMEORIGIN",
                "This blocks cross-origin embeds. Check existing CSP frame-ancestors first.",
                "Verify intended embeds and check that unauthorized framing is blocked."),
    "hsts": ("Strict-Transport-Security", "max-age=300",
             "Only after reliable HTTPS and renewal are confirmed. Use an HTTPS-only deployment. "
             "Do not shorten a stronger existing policy.",
             "Use a staging hostname. Verify HTTPS sends this header and HTTP only redirects."),
    "csp": ("Content-Security-Policy-Report-Only", "default-src 'self'; object-src 'none'",
            "Report-only is a trial, not enforcement. Adapt sources and configure your own reporting "
            "endpoint before rollout. Keep existing enforced policies.",
            "Inspect console violations across key pages and verify required assets before enforcement."),
}


def examples(rule: str) -> dict[str, Example]:
    if rule not in POLICIES:
        return {}
    name, value, warning, verify = POLICIES[rule]
    slug = rule.replace("-", "_")
    templates = {
        "Apache": (
            "HTTPS virtual host with mod_headers enabled",
            f'Header always set {name} "{value}"',
            "https://httpd.apache.org/docs/2.4/mod/mod_headers.html"),
        "Nginx": (
            "HTTPS server or location block. Check inheritance of other add_header directives.",
            f'add_header {name} "{value}" always;',
            "https://nginx.org/en/docs/http/ngx_http_headers_module.html"),
        "Express.js": (
            "HTTPS application middleware before the routes",
            f'app.use((req, res, next) => {{\n  res.set("{name}", "{value}")\n  next()\n}})',
            "https://expressjs.com/en/guide/using-middleware.html"),
        "Flask": (
            "Register after creating the Flask app, before it handles requests",
            f'@app.after_request\ndef set_{slug}_header(response):\n'
            f'    response.headers["{name}"] = "{value}"\n    return response',
            "https://flask.palletsprojects.com/en/stable/api/#flask.Flask.after_request"),
        "Django": (
            f'In your app middleware.py, register its {slug}_header dotted path in MIDDLEWARE. '
            "Prefer built-in settings when already managed by Django.",
            f'def {slug}_header(get_response):\n    def middleware(request):\n'
            f'        response = get_response(request)\n        response["{name}"] = "{value}"\n'
            '        return response\n    return middleware',
            "https://docs.djangoproject.com/en/stable/topics/http/middleware/"),
    }
    return {
        stack: Example(placement=placement, code=code, documentation=docs,
                       caution="Check existing rules to avoid duplicate headers. " + warning,
                       test=f"In staging, inspect the {name} response header. " + verify)
        for stack, (placement, code, docs) in templates.items()
    }
