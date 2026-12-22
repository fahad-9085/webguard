"""Static references only. Never load resources or execute page scripts."""
import re
from collections import Counter
from urllib.parse import urljoin

from bs4 import BeautifulSoup

from .models import Finding

TAGS = {"img", "script", "link", "iframe", "frame", "source", "audio", "video",
        "track", "embed", "object", "input", "image", "style", "base"}
CSS_URL = re.compile(r"""(?:url\(\s*|@import\s+)['"]?(http://[^'")\s]+)""", re.I)


def references(tag):
    if tag.name == "link":
        rel = {item.lower() for item in tag.get("rel", [])}
        if rel.intersection({"stylesheet", "preload", "icon", "modulepreload"}):
            yield tag.get("href", "")
    elif tag.name == "object":
        yield tag.get("data", "")
    elif tag.name == "image":
        yield tag.get("href") or tag.get("xlink:href", "")
    elif tag.name in TAGS:
        yield tag.get("src", "")
    if tag.name == "video":
        yield tag.get("poster", "")
    if tag.name in {"img", "source"}:
        for option in tag.get("srcset", "").split(","):
            if option.strip():
                yield option.split()[0]


def mixed_content(page, html):
    status, evidence = "not_applicable", "Requires an HTTPS HTML page"
    if page.url.scheme == "https" and html:
        try:
            # A small response can still expand into a very large parse tree.
            if page.body.count(b"<") > 25000 or b"\x00" in page.body:
                raise ValueError("Unsupported document complexity or encoding")
            soup = BeautifulSoup(page.body.decode("utf-8"), "html.parser")
            base = soup.find("base", href=True)
            origin = str(page.url)
            if base:
                origin = urljoin(origin, base["href"])
            counts = Counter()
            for tag in soup.find_all(True):
                for ref in references(tag):
                    if ref.strip() and urljoin(origin, ref.strip()).lower().startswith("http://"):
                        counts[tag.name] += 1
                css = tag.get("style", "")
                if tag.name == "style":
                    css += tag.get_text()
                for _ in CSS_URL.finditer(css):
                    counts["inline CSS"] += 1
            if counts:
                # Active mixed content (scripts, frames, styles) can change
                # page behaviour; passive content (images, media) is lower risk.
                active = {"script", "iframe", "frame", "link", "object",
                          "embed", "base", "inline CSS"}
                status = "attention" if active.intersection(counts) else "warning"
                kind = "Active" if status == "attention" else "Passive"
                evidence = (f"{kind} mixed content · HTTP references: "
                            + ", ".join(f"{k}: {v}" for k, v in sorted(counts.items())))
            else:
                status, evidence = "passed", "No HTTP references observed in supported markup"
        except (ValueError, AssertionError, RecursionError):
            status, evidence = "unavailable", "Markup could not be reliably interpreted"
    return Finding(category="content", name="Mixed content", status=status, evidence=evidence,
                   why="Insecure references may be upgraded or blocked. Actual browser loads were not observed.",
                   action="Replace insecure resource references with HTTPS and verify them in the browser.",
                   reference="https://developer.mozilla.org/en-US/docs/Web/Security/Mixed_content")


# ---------------------------------------------------------------------------
# Form security, information disclosure and malware indicators.
# Static markup only: forms are never submitted and scripts never run.
# Evidence gives counts and categories, never URLs or page text.
# ---------------------------------------------------------------------------

def _soup(page):
    if page.body.count(b"<") > 25000 or b"\x00" in page.body:
        raise ValueError("Unsupported document complexity or encoding")
    return BeautifulSoup(page.body.decode("utf-8"), "html.parser")


def form_security(page, html):
    status, evidence = "information", "No password form observed in static markup"
    if html:
        try:
            soup = _soup(page)
            password_forms = [form for form in soup.find_all("form")
                              if form.find("input", attrs={"type": "password"})]
            if password_forms:
                insecure = get_method = 0
                for form in password_forms:
                    action = urljoin(str(page.url), form.get("action") or "")
                    if page.url.scheme != "https" or action.lower().startswith("http://"):
                        insecure += 1
                    if (form.get("method") or "get").lower() == "get":
                        get_method += 1
                if insecure:
                    status = "attention"
                    evidence = f"{insecure} password form(s) submit without HTTPS protection"
                elif get_method:
                    status = "warning"
                    evidence = f"{get_method} password form(s) use GET, exposing values in the URL"
                else:
                    status = "passed"
                    evidence = f"{len(password_forms)} password form(s) submit over HTTPS with POST"
        except (ValueError, AssertionError, RecursionError):
            status, evidence = "unavailable", "Markup could not be reliably interpreted"
    return Finding(category="content", name="Form security", status=status, evidence=evidence,
                   why="Passwords sent over HTTP or in a URL can be intercepted or logged.",
                   action="Serve and submit credential forms over HTTPS using POST.",
                   reference="https://developer.mozilla.org/en-US/docs/Web/Security/Practical_implementation_guides/TLS")


_DEBUG_MARKERS = [
    ("Python traceback", "traceback (most recent call last)"),
    ("PHP fatal error", "fatal error:"),
    ("PHP warning with path", "warning:"),
    ("SQL error detail", "sqlstate"),
    ("Java stack trace", "exception in thread"),
    ("ASP.NET error page", "server error in '/' application"),
    ("Debug mode notice", "debug mode is on"),
]


def information_disclosure(page, html):
    notes = []
    for header in ("server", "x-powered-by", "x-aspnet-version", "x-generator"):
        value = page.headers.get(header, "")
        if value and re.search(r"[0-9]+\.[0-9]+", value):
            notes.append(f"{header} header discloses a software version")
    status, evidence = "passed", "No version or debug disclosure observed"
    if html:
        try:
            text = page.body[:262144].decode("utf-8", "ignore").lower()
            debug = [label for label, marker in _DEBUG_MARKERS
                     if marker in text and (label != "PHP warning with path"
                                            or " in /" in text)]
            if debug:
                status = "warning"
                evidence = "Debug/error detail in page: " + ", ".join(debug)
                if notes:
                    evidence += " · " + "; ".join(notes)
                return Finding(category="content", name="Information disclosure",
                               status=status, evidence=evidence,
                               why="Debug output can reveal paths, queries and internals to attackers.",
                               action="Disable debug output in production and use generic error pages.",
                               reference="https://owasp.org/www-community/Improper_Error_Handling")
        except (ValueError, AssertionError, RecursionError):
            pass
    if notes:
        # Version disclosure alone is informational: it must not stack
        # into a scary score for an otherwise well-configured site.
        status, evidence = "information", "; ".join(notes)
    return Finding(category="content", name="Information disclosure", status=status,
                   evidence=evidence,
                   why="Exact versions help attackers target known vulnerabilities.",
                   action="Consider hiding exact software versions in response headers.",
                   reference="https://owasp.org/www-project-web-security-testing-guide/")


_KNOWN_FRAME_HOSTS = ("youtube.com", "youtube-nocookie.com", "player.vimeo.com",
                      "google.com", "recaptcha.net", "hcaptcha.com",
                      "challenges.cloudflare.com", "facebook.com",
                      "platform.twitter.com", "open.spotify.com",
                      "w.soundcloud.com", "maps.google.com",
                      "googletagmanager.com", "doubleclick.net",
                      "googlesyndication.com", "amazon-adsystem.com")
_SUSPICIOUS_SCRIPTS = ["eval(atob(", "document.write(unescape(",
                       "eval(unescape(", "fromcharcode("]


def _hidden(tag):
    style = re.sub(r"\s+", "", (tag.get("style") or "").lower())
    return ("display:none" in style or "visibility:hidden" in style
            or tag.get("width") in {"0", "1"} and tag.get("height") in {"0", "1"}
            or "position:absolute" in style and ("left:-" in style or "top:-" in style))


def malware_indicators(page, html):
    """Calibrated indicators only: a hidden iframe alone is not proof."""
    status, evidence = "passed", "No common compromise indicators in static markup"
    if not html:
        status, evidence = "not_applicable", "Requires an HTML page"
        return Finding(category="content", name="Malware indicators", status=status,
                       evidence=evidence, why="Injected frames/scripts can indicate compromise.",
                       action="Investigate unexpected markup in the page source.",
                       reference="https://developers.google.com/search/docs/monitor-debug/security/malware")
    try:
        soup = _soup(page)
        unknown = risky = 0
        for frame in soup.find_all(["iframe", "frame"]):
            source = (frame.get("src") or "").strip()
            if not source or not _hidden(frame):
                continue
            resolved = urljoin(str(page.url), source)
            host = re.sub(r"^https?://", "", resolved.lower()).split("/")[0].split(":")[0]
            if host.endswith(_KNOWN_FRAME_HOSTS):
                continue
            unknown += 1
            labels = host.split(".")
            random_looking = any(len(label) >= 12 and
                                 sum(ch.isdigit() for ch in label) >= 4
                                 for label in labels)
            if (resolved.lower().startswith("http://")
                    or re.fullmatch(r"[0-9.]+", host) or random_looking):
                risky += 1
        text = page.body[:262144].decode("utf-8", "ignore").lower()
        suspicious = [marker for marker in _SUSPICIOUS_SCRIPTS if marker in text]
        if risky or unknown >= 3 or len(suspicious) >= 2:
            status = "warning"
            evidence = ("Possible compromise indicators: "
                        f"{unknown} unknown concealed frame(s)"
                        + (f", {risky} with risky destinations" if risky else "")
                        + (", obfuscated script patterns" if suspicious else "")
                        + ". Investigate; this is not proof of compromise")
        elif unknown == 1 or suspicious:
            status = "information"
            evidence = ("One unknown concealed frame or obfuscated script pattern "
                        "observed; commonly benign (consent/ads), review if unexpected")
    except (ValueError, AssertionError, RecursionError):
        status, evidence = "unavailable", "Markup could not be reliably interpreted"
    return Finding(category="content", name="Malware indicators", status=status,
                   evidence=evidence,
                   why="Injected concealed frames or obfuscated scripts can indicate compromise, "
                       "but consent and advertising frames are also common.",
                   action="Compare page source with your deployed templates and review recent changes.",
                   reference="https://developers.google.com/search/docs/monitor-debug/security/malware")


def content_checks(page, html):
    return [mixed_content(page, html), form_security(page, html),
            information_disclosure(page, html), malware_indicators(page, html)]
