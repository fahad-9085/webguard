"""Curated actions keyed by the internal check names, never by a target URL."""
from typing import Literal

from pydantic import BaseModel

from ..checks.headers import COEP, COOP, CORP, CSP, FRAME, HSTS, PERM, REF, TYPE
from ..checks.models import Finding
from .examples import Example, examples


class Recommendation(BaseModel):
    id: str
    title: str
    category: str
    explanation: str
    impact: str
    priority: Literal["High", "Medium", "Low"]
    solution: str
    reference: str
    examples: dict[str, Example]
    checks: list[str]


# Stable identifier, title, priority, solution.
RULES = {
    TYPE: ("mime", "Set an explicit content type policy", "Medium",
           "Correct MIME types on scripts and styles, then send X-Content-Type-Options: nosniff."),
    HSTS: ("hsts", "Plan a gradual HSTS rollout", "Medium",
           "Confirm reliable HTTPS and automatic renewals before enabling HSTS. Start with a short lifetime on staging."),
    CSP: ("csp", "Review the content security policy", "Medium",
          "Inventory required sources. Test a tailored report-only policy, then enforce the reviewed directives."),
    FRAME: ("framing", "Limit which sites can frame this page", "Medium",
            "Set CSP frame-ancestors for approved parents. Consider SAMEORIGIN only if external embeds are unnecessary."),
    REF: ("referrer", "Limit cross-site referrer detail", "Low",
          "Test strict-origin-when-cross-origin and check integration requirements."),
    PERM: ("permissions", "Review browser feature permissions", "Low",
           "List the features used by the page and validate each Permissions-Policy allowlist."),
    COOP: ("opener", "Review opener isolation", "Low",
           "Confirm the intended opener policy and test sign-in and payment popups before changing it."),
    CORP: ("resource", "Review resource sharing", "Low",
           "Check the intended consumers of each resource before restricting cross-origin embedding."),
    COEP: ("embedder", "Review embedder isolation", "Low",
           "Check that embedded resources support the desired isolation policy before enabling it."),
    "Final transport": ("https", "Serve the page over HTTPS", "High",
                        "Install a trusted certificate covering the hostname and verify all intended HTTPS routes."),
    "HTTP upgrade": ("redirect", "Redirect HTTP to HTTPS", "Medium",
                     "After verifying HTTPS, redirect HTTP requests to the canonical HTTPS origin and test for loops."),
    "Mixed content": ("mixed", "Replace insecure resource URLs", "Medium",
                      "Verify each asset supports HTTPS, update references and check browser network activity in staging."),
    "Form security": ("forms", "Protect form submissions", "High",
                      "Serve forms over HTTPS, submit to HTTPS endpoints, and never send passwords with GET."),
    "Information disclosure": ("disclosure", "Reduce information disclosure", "Low",
                               "Disable debug output in production and consider hiding exact software versions."),
    "TLS version": ("tls-version", "Upgrade the negotiated TLS version", "High",
                    "This connection negotiated a deprecated TLS version. Enable TLS 1.2 "
                    "and 1.3 on the server, prefer them for modern clients, and re-check."),
    "Public file exposure": ("exposure", "Remove publicly readable sensitive files", "High",
                             "Delete the exposed file from the web root or block it at the "
                             "server, then rotate every secret it may have contained, "
                             "because it may already have been copied."),
    "Malware indicators": ("malware-indicators", "Review possible compromise indicators", "High",
                           "Inspect the page source and recent changes for injected frames or scripts; "
                           "treat this as an indicator to investigate, not proof of compromise."),
}


def select(item):
    if item.name in {"TLS version", "Public file exposure"}:
        key, title, priority, solution = RULES[item.name]
        # A legacy negotiated session and confirmed secret exposure are
        # urgent; an ambiguous exposure answer is medium priority.
        if item.status == "attention":
            priority = "High"
        elif item.status == "warning":
            priority = "Medium"
        return key, title, priority, solution
    if item.category == "tls":
        if item.status == "warning":
            return ("renew", "Renew the certificate soon", "Medium",
                    "Check renewal automation, renew before expiry and verify the replacement chain.")
        return ("certificate", "Restore certificate validation", "High",
                "Verify dates, subject alternative names and the intermediate chain. Replace invalid certificates.")
    if item.category == "cookies":
        if item.status == "attention":
            return ("cross-site-cookie", "Correct the cross-site cookie policy", "Medium",
                    "Use SameSite=None only with Secure over HTTPS. Otherwise test Lax or Strict.")
        return ("cookie", "Review public cookie attributes", "Low",
                "Choose SameSite for the required flows, check lifetime and scope, and use Secure over HTTPS. "
                "Set HttpOnly when client scripts do not need access.")
    return RULES.get(item.name)


def recommend(findings: list[Finding]) -> list[Recommendation]:
    actions = {}
    for item in findings:
        if item.status not in {"attention", "warning"}:
            continue
        rule = select(item)
        if not rule:
            continue
        key, title, priority, solution = rule
        if key not in actions:
            actions[key] = Recommendation(
                id=key, title=title, priority=priority, category=item.category,
                explanation=f"{item.name}: {item.evidence}", impact=item.why,
                solution=solution, reference=item.reference, examples=examples(key), checks=[])
        if item.name not in actions[key].checks:
            actions[key].checks.append(item.name)
    order = {"High": 0, "Medium": 1, "Low": 2}
    return sorted(actions.values(), key=lambda action: (order[action.priority], action.id))
