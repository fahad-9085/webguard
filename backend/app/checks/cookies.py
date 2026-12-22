"""Keep recognized public attributes and cookie NAMES only.

Values are always discarded. Names are kept solely so technology
fingerprinting can recognise standard session-cookie names (for example
PHPSESSID); they are never echoed in findings or reports.
"""
import re
from email.utils import parsedate_to_datetime

from .models import Finding

SOURCE = "https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie"


def cookie_name(line):
    """Validated cookie name from a Set-Cookie line, or '' if malformed."""
    name = line.split(";", 1)[0].partition("=")[0].strip()
    if "=" not in line.split(";", 1)[0]:
        return ""
    return name[:64] if re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+", name) else ""


def attributes(line):
    pair, *parts = line.split(";")
    if not re.fullmatch(r"[!#$%&'*+.^_\x60|~0-9A-Za-z-]+", pair.partition("=")[0].strip()) or "=" not in pair:
        return None
    attrs = {}
    for part in parts:
        key, _, value = part.strip().partition("=")
        attrs[key.strip().lower()] = value.strip().lower()
    same = attrs.get("samesite", "absent")
    if same not in {"strict", "lax", "none", "absent"}:
        same = "invalid"
    lifetime = "session"
    if "max-age" in attrs:
        lifetime = "Max-Age set" if re.fullmatch(r"-?[0-9]+", attrs["max-age"]) else "invalid Max-Age"
    elif "expires" in attrs:
        try:
            parsedate_to_datetime(attrs["expires"])
            lifetime = "Expires set"
        except (ValueError, OverflowError, TypeError, IndexError):
            lifetime = "invalid Expires"
    return ("secure" in attrs, "httponly" in attrs, same, lifetime,
            "domain specified" if "domain" in attrs else "host only",
            "path specified" if "path" in attrs else "default path")


def cookie_checks(cookies):
    """Grouped by issue type, so many cookies cannot stack deductions.

    Evidence gives counts only: names and values are never shown.
    SameSite absence is informational because modern browsers apply a
    Lax default; SameSite=None without Secure remains attention.
    """
    def finding(name, status, evidence, deduction=None):
        return Finding(category="cookies", name=name, status=status, evidence=evidence,
                       deduction=deduction,
                       why="Public cookies may be preferences. Authenticated cookies require separate review.",
                       action="Review scope, lifetime and cross-site flows. Use Secure and HttpOnly where appropriate.",
                       reference=SOURCE)

    if not cookies:
        return [finding("Public cookies", "information", "No Set-Cookie observed on the final response")]
    valid = [item for item in cookies if item is not None]
    results = []
    if len(valid) != len(cookies):
        results.append(finding("Cookie format", "unavailable",
                               f"{len(cookies) - len(valid)} malformed Set-Cookie header(s)"))
    if not valid:
        return results
    total = len(valid)
    missing_secure = sum(1 for item in valid if not item[0])
    cross_site = sum(1 for item in valid if item[2] == "none" and not item[0])
    results.append(finding(
        "Cookie Secure attribute",
        "warning" if missing_secure else "passed",
        f"{missing_secure} of {total} cookie(s) lack Secure" if missing_secure
        else f"All {total} cookie(s) set Secure",
        # SameSite=None without Secure is charged once, under SameSite;
        # charging missing Secure again would double-count one root cause.
        deduction=0 if cross_site and missing_secure == cross_site else None))
    missing_http_only = sum(1 for item in valid if not item[1])
    results.append(finding(
        "Cookie HttpOnly attribute",
        "information" if missing_http_only else "passed",
        f"{missing_http_only} of {total} cookie(s) lack HttpOnly "
        "(may be intentional for script-readable preferences)"
        if missing_http_only else f"All {total} cookie(s) set HttpOnly"))
    invalid = sum(1 for item in valid if item[2] == "invalid")
    absent = sum(1 for item in valid if item[2] == "absent")
    if cross_site:
        status, evidence = "attention", f"{cross_site} cookie(s) use SameSite=None without Secure"
    elif invalid:
        status, evidence = "warning", f"{invalid} cookie(s) have an invalid SameSite value"
    elif absent:
        status, evidence = ("information",
                            f"{absent} of {total} cookie(s) omit SameSite; "
                            "modern browsers apply a Lax default")
    else:
        status, evidence = "passed", f"All {total} cookie(s) declare a valid SameSite policy"
    results.append(finding("Cookie SameSite attribute", status, evidence))
    bad_lifetime = sum(1 for item in valid if item[3].startswith("invalid"))
    if bad_lifetime:
        results.append(finding("Cookie lifetime", "warning",
                               f"{bad_lifetime} cookie(s) have an invalid Max-Age/Expires value"))
    return results
