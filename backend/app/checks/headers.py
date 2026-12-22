"""Conservative checks of response declarations, not browser behavior."""
import re

from .models import Finding

DOC = "https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/"
CSP = "Content-Security-Policy"
HSTS = "Strict-Transport-Security"
FRAME = "X-Frame-Options"
TYPE = "X-Content-Type-Options"
REF = "Referrer-Policy"
PERM = "Permissions-Policy"
COOP = "Cross-Origin-Opener-Policy"
CORP = "Cross-Origin-Resource-Policy"
COEP = "Cross-Origin-Embedder-Policy"

WHY = {
    CSP: "CSP can limit where executable content comes from.",
    HSTS: "HSTS tells returning browsers to use HTTPS.",
    TYPE: "Explicit MIME types reduce unexpected content interpretation.",
    FRAME: "Frame restrictions help prevent clickjacking.",
    REF: "Referrer rules limit URL information sent to other sites.",
    PERM: "Permissions policy can restrict access to browser features.",
    COOP: "Opener policy controls cross-window isolation.",
    CORP: "Resource policy restricts some cross-origin resource loads.",
    COEP: "Embedder policy can require explicit cross-origin permission.",
}
VALUES = {
    TYPE: {"nosniff"},
    FRAME: {"deny", "sameorigin"},
    REF: {"no-referrer", "same-origin", "strict-origin", "strict-origin-when-cross-origin",
          "origin", "origin-when-cross-origin", "no-referrer-when-downgrade"},
    COOP: {"same-origin", "same-origin-allow-popups", "unsafe-none", "noopener-allow-popups"},
    CORP: {"same-origin", "same-site", "cross-origin"},
    COEP: {"require-corp", "credentialless", "unsafe-none"},
}


def framing_policy(headers):
    for policy in headers.get_list(CSP):
        for directive in policy.lower().split(";"):
            tokens = directive.split()
            if tokens[:1] == ["frame-ancestors"]:
                if len(headers.get_list(CSP)) > 1:
                    return "review"
                if tokens[1:] in (["'none'"], ["'self'"]):
                    return "restricted"
                return "review"
    return None


# Points deducted when a header is present but weak. scoring.py holds
# the missing-header deductions (CSP 10, HSTS 8, frame 6, nosniff 4,
# Referrer-Policy 4); a present-but-weak header deducts about half of
# missing it, because some protection is better than none.
WEAK_DEDUCTIONS = {CSP: 5, HSTS: 3, FRAME: 3, TYPE: 2, REF: 2}


def evaluate(name, headers, https):
    """Return (status, evidence, deduction).

    deduction is only set for a present-but-weak header; missing
    headers leave it None so scoring.py applies the missing-header
    rubric. A present CSP with no broad script sources is a pass, not
    informational: treating it like a missing CSP over-penalised
    ordinary sites.
    """
    weak = WEAK_DEDUCTIONS.get(name)
    if name == HSTS and not https:
        return "not_applicable", "HSTS requires HTTPS", None
    if name == FRAME:
        framing = framing_policy(headers)
        if framing == "restricted":
            return "passed", "Framing restricted by enforced CSP frame-ancestors", None
        if framing == "review":
            return "information", "Review enforced CSP frame-ancestors allowlist", None
    values = headers.get_list(name)
    if not values:
        if name in {PERM, COOP, CORP, COEP}:
            return "information", "Missing optional policy", None
        return "warning", "Missing", None
    if len(values) > 1:
        return "unavailable", "Multiple declarations require manual review", None
    value = values[0].strip().lower()
    if not value:
        return "warning", "Empty declaration", weak
    if name == HSTS:
        ages = [part.strip() for part in value.split(";") if part.strip().startswith("max-age")]
        match = re.fullmatch(r"max-age\s*=\s*([0-9]+)", ages[0]) if len(ages) == 1 else None
        if match and int(match.group(1)) > 0:
            if int(match.group(1)) < 15552000:  # under 180 days
                return "warning", "Present but max-age is under 180 days", weak
            return "passed", "Present with max-age of at least 180 days", None
    elif name == CSP:
        directives = [part.split() for part in value.split(";") if part.strip()]
        issues = []
        for tokens in directives:
            if tokens[0] not in {"script-src", "default-src"}:
                continue
            if "*" in tokens:
                issues.append("wildcard source")
            if "'unsafe-inline'" in tokens:
                issues.append("'unsafe-inline'")
            if "'unsafe-eval'" in tokens:
                issues.append("'unsafe-eval'")
            if "data:" in tokens or "blob:" in tokens:
                issues.append("data:/blob: script source")
        if issues:
            return ("warning",
                    "Broad script policy: " + ", ".join(sorted(set(issues))), weak)
        return ("passed",
                "Present · no broad script sources observed; "
                "directive coverage requires review", None)
    elif name == PERM:
        return (("information", "Present · review feature allowlists", None)
                if "=" in value else
                ("warning", "Potentially malformed feature policy", None))
    elif name == REF and value == "unsafe-url":
        return "warning", "unsafe-url sends the full URL to other sites", weak
    elif name == REF and "," in value:
        parts = [part.strip() for part in value.split(",")]
        if any(part in VALUES[REF] for part in parts) and "unsafe-url" not in parts:
            return "passed", "Present with ordered fallback policies", None
        return "warning", "Review ordered fallback policies", weak
    elif value in VALUES[name]:
        if name in {COOP, CORP, COEP} or value in {"origin-when-cross-origin", "no-referrer-when-downgrade"}:
            return ("information",
                    "Recognized policy · suitability depends on the application", None)
        return "passed", "Recognized value: " + value, None
    return "warning", "Potentially misconfigured or unrecognized value", weak


def header_checks(headers, https, html):
    results = []
    for name, why in WHY.items():
        if not html and name in {CSP, FRAME, PERM, COEP, COOP}:
            status, evidence, deduction = (
                "not_applicable", "Outside this HTML document review", None)
        else:
            status, evidence, deduction = evaluate(name, headers, https)
        results.append(Finding(category="headers", name=name, status=status,
                               evidence=evidence, why=why, reference=DOC + name,
                               deduction=deduction,
                               action=f"Check {name} against application requirements before changing it."))
    return results
