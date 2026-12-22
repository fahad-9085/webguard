"""Optional page observations: technology, privacy and performance.

Technology detection is passive multi-signal fingerprinting of public
evidence only: response headers, cookie NAMES (never values), generator
meta tags, HTML markers, and script/style asset URLs. Nothing is
downloaded, executed or probed. Versions are reported only when a
version pattern actually matches; evidence never echoes query strings,
cookie values, credentials or arbitrary page text.

Detected components are then matched against known vulnerabilities:
the bundled Retire.js snapshot (offline) plus live OSV.dev lookups when
enabled. See dependencies.py for sources and honesty rules.
"""
import json
import os
import re
from urllib.parse import urljoin, urlsplit

from bs4 import BeautifulSoup
from pydantic import BaseModel, Field

from ..policy import LABEL
from . import dependencies, retirejs

DATA_DIR = os.path.join(os.path.dirname(os.path.dirname(
    os.path.dirname(os.path.abspath(__file__)))), "data")
MAX_TECHNOLOGIES = 60
CATEGORY_ORDER = ["CMS", "WordPress Plugin", "WordPress Theme",
                  "Frontend Framework", "JavaScript Library",
                  "Backend Framework", "Web Server", "CDN / WAF",
                  "Other"]
CONFIDENCE_RANK = {"Declared": 3, "High": 3, "Medium": 2, "Low": 1}


class Declaration(BaseModel):
    """One detected technology.

    The field name ``declarations`` is kept from the first version of
    this project for API stability; items are now detections from any
    public signal, not only literal declarations.
    """

    name: str
    version: str = "Version unavailable"
    confidence: str = "Medium"
    category: str = "Other"
    evidence: str = ""
    vulnerability_status: str = "Version not detected, so vulnerability matching was not possible"
    sources_checked: list[str] = Field(default_factory=list)
    vulnerabilities: list[dependencies.Vulnerability] = Field(default_factory=list)


class Technology(BaseModel):
    declarations: list[Declaration]
    detail: str
    limitation: str = (
        "Static public page only: technologies loaded later by scripts, "
        "not visible behind a CDN/WAF, or present only on other pages may be "
        "missed. Versions are shown only when observed in public "
        "evidence. Vulnerability matching covers the bundled Retire.js "
        "snapshot and, when enabled, live OSV.dev lookups; components "
        "without a detected version or database coverage are reported "
        "as not checked, never as safe. This is not a dependency "
        "inventory.")


class Privacy(BaseModel):
    external_count: int
    scripts: list[str]
    stylesheets: list[str]
    images: list[str]
    font_providers: list[str]
    trackers: list[str] = Field(default_factory=list)
    sri_missing_count: int = 0
    sri_present_count: int = 0
    consent_banner: bool = False
    privacy_policy_link: bool = False
    detail: str = ("Cross-origin references may share an owner. These are markup observations, "
                   "not confirmed browser requests or legal conclusions. Host lists are limited to 50 each.")


class Performance(BaseModel):
    initial_response_ms: int | None
    html_bytes: int
    css_references: int
    javascript_references: int
    image_references: int
    redirects: int
    detail: str = ("Initial timing runs from backend request start through first response headers, "
                   "including DNS and connection setup. It is not browser page load time.")


def document(page):
    mime = page.headers.get("content-type", "").partition(";")[0].strip().lower()
    if (not 200 <= page.status < 300 or page.status in {204, 205, 206}
            or mime not in {"text/html", "application/xhtml+xml"}
            or not page.body.strip() or b"\x00" in page.body or page.body.count(b"<") > 25000):
        raise ValueError("Incomplete or unsupported markup")
    return BeautifulSoup(page.body.decode("utf-8"), "html.parser")


# ---------------------------------------------------------------------------
# Technology signatures
# ---------------------------------------------------------------------------

_SIGNATURES = None

# Extra signatures beyond the bundled JSON, in the same shape.
_EXTRA_SIGNATURES = [
    {"name": "Ghost", "category": "CMS", "html_patterns": ["ghost-sdk"],
     "generator_pattern": "Ghost(?:\\s+([0-9]+\\.[0-9]+(?:\\.[0-9]+)?))?"},
    {"name": "Hugo", "category": "CMS",
     "generator_pattern": "Hugo(?:\\s+([0-9]+\\.[0-9]+(?:\\.[0-9]+)?))?"},
    {"name": "Next.js", "category": "Frontend Framework",
     "html_patterns": ["__NEXT_DATA__", "/_next/static/"]},
    {"name": "Svelte", "category": "Frontend Framework",
     "html_patterns": ["svelte-", "__svelte"]},
    {"name": "Tailwind CSS", "category": "Frontend Framework",
     "script_patterns": ["tailwind(?:css)?(?:[-.@/]|$)"],
     "style_patterns": ["tailwind(?:css)?(?:[-.@/]|$)"]},
    {"name": "Bulma", "category": "Frontend Framework",
     "style_patterns": ["bulma(?:[-.@/]|$)"]},
    {"name": "Alpine.js", "category": "JavaScript Library",
     "html_patterns": ["x-data=", "x-bind:"],
     "script_patterns": ["alpine(?:js)?(?:[-.@/]|$)"]},
    {"name": "ModSecurity", "category": "CDN / WAF",
     "headers": {"x-mod-security": ""}, "server_pattern": "mod_security"},
    {"name": "Express", "category": "Backend Framework",
     "headers": {"x-powered-by": "express"}},
]

# Recognized declaration names -> category, for meta/data-library values.
_DECLARED_CATEGORIES = {
    "wordpress": "CMS", "joomla": "CMS", "drupal": "CMS", "ghost": "CMS",
    "hugo": "CMS", "react": "Frontend Framework", "vue": "Frontend Framework",
    "vue.js": "Frontend Framework", "angular": "Frontend Framework",
    "svelte": "Frontend Framework", "next.js": "Frontend Framework",
    "bootstrap": "JavaScript Library", "jquery": "JavaScript Library",
    "tailwind css": "Frontend Framework", "bulma": "Frontend Framework",
    "django": "Backend Framework", "flask": "Backend Framework",
    "laravel": "Backend Framework", "express": "Backend Framework",
    "php": "Backend Framework", "asp.net": "Backend Framework",
}


def load_signatures():
    """Bundled signatures plus extras, compiled defensively (cached)."""
    global _SIGNATURES
    if _SIGNATURES is not None:
        return _SIGNATURES
    try:
        with open(os.path.join(DATA_DIR, "technology_signatures.json"),
                  encoding="utf-8") as handle:
            raw = json.load(handle).get("signatures", [])
    except (OSError, ValueError, AttributeError):
        raw = []
    category_map = {"Frontend": "Frontend Framework",
                    "Backend": "Backend Framework"}
    signatures = []
    for entry in list(raw) + _EXTRA_SIGNATURES:
        compiled = {"name": entry["name"],
                    "category": category_map.get(entry.get("category", "Other"),
                                                 entry.get("category", "Other"))}
        if compiled["name"] == "Bootstrap":
            compiled["category"] = "JavaScript Library"
        # Header expectations are regular expressions in the JSON file.
        headers = {}
        for header, pattern in (entry.get("header_patterns")
                                or entry.get("headers") or {}).items():
            try:
                headers[header.lower()] = re.compile(pattern or ".", re.I)
            except re.error:
                continue
        compiled["headers"] = headers
        for key in ("html_patterns", "script_patterns", "style_patterns",
                    "cookie_patterns"):
            values = list(entry.get(key, []) or [])
            singular = entry.get(key[:-1])  # script_pattern in the JSON
            if singular:
                values.append(singular)
            if key == "cookie_patterns":
                values += ["^" + re.escape(name) + "$"
                           for name in entry.get("cookie_names", []) or []]
            patterns = []
            for pattern in values:
                try:
                    patterns.append(re.compile(pattern, re.IGNORECASE))
                except re.error:
                    continue
            compiled[key] = patterns
        for key in ("version_pattern", "server_pattern", "generator_pattern"):
            try:
                compiled[key] = (re.compile(entry[key], re.IGNORECASE)
                                 if entry.get(key) else None)
            except re.error:
                compiled[key] = None
        signatures.append(compiled)
    _SIGNATURES = signatures
    return signatures


def _safe_file_name(url):
    name = str(url).split("?", 1)[0].rstrip("/").rsplit("/", 1)[-1]
    return re.sub(r"[^A-Za-z0-9@._-]", "", name)[:80] or "resource"


def _version_from(pattern, *texts):
    if not pattern:
        return ""
    for text in texts:
        if not text:
            continue
        match = pattern.search(str(text)[:4096])
        if match:
            for group in match.groups():
                if group and re.fullmatch(r"[0-9][0-9A-Za-z.+-]*", group):
                    return group
    return ""


def _add(found, name, category, version, evidence, confidence, **extra):
    """Merge a detection into the found map, preferring versioned evidence."""
    key = (name.lower(), category)
    item = found.get(key)
    if item is None:
        item = {"name": name, "category": category, "version": version or "",
                "evidence": evidence, "confidence": confidence}
        item.update(extra)
        found[key] = item
        return
    if version and not item["version"]:
        item["version"] = version
    elif version and version != item["version"]:
        # Multiple copies: keep the lowest version so a vulnerable copy
        # is not hidden behind a newer one.
        def key(value):
            return tuple(int(part) if part.isdigit() else 0
                         for part in re.split(r"[.+-]", value))
        if key(version) < key(item["version"]):
            item["version"] = version
    if evidence and evidence not in item["evidence"]:
        item["evidence"] = (item["evidence"] + "; " + evidence)[:400]
    if CONFIDENCE_RANK.get(confidence, 0) > CONFIDENCE_RANK.get(item["confidence"], 0):
        item["confidence"] = confidence
    for field, value in extra.items():
        if value and not item.get(field):
            item[field] = value


NAMES = ("WordPress", "Joomla", "Drupal", "Ghost", "Hugo", "React", "Vue",
         "Angular", "Svelte", "Next.js", "Bootstrap", "Tailwind CSS",
         "Bulma", "jQuery", "Alpine.js", "Lodash", "Axios", "Moment.js",
         "Django", "Flask", "Laravel", "Express", "PHP", "ASP.NET")
VERSION = re.compile(r"[0-9]{1,5}(?:\.[0-9]{1,5}){0,3}(?:-[a-z0-9.]{1,12})?", re.I)


def _declared(soup, found):
    """Literal declarations of recognized names only.

    Arbitrary generator text is never echoed: it may contain private
    tokens, and an unrecognized name proves nothing.
    """
    for tag in soup.find_all(["meta", "script", "link"]):
        if tag.name == "meta" and (tag.get("name") or "").lower() in {
                "generator", "framework", "library"}:
            text = (tag.get("content") or "").strip()
            kind = (tag.get("name") or "").capitalize()
        else:
            text = (tag.get("data-library") or "").strip()
            kind = "Markup"
        if not text:
            continue
        for name in NAMES:
            if text.lower() == name.lower() or \
                    text.lower().startswith(name.lower() + " "):
                version = text[len(name):].strip() or (tag.get("data-version") or "")
                if not VERSION.fullmatch(version):
                    version = ""
                category = _DECLARED_CATEGORIES.get(name.lower(), "Other")
                evidence = f"{kind} declaration names {name}"
                if version:
                    evidence += f" {version}"
                _add(found, name, category, version, evidence, "Declared")
                break


def _wordpress_components(asset_urls, found):
    """Plugins/themes passively from wp-content asset URLs (?ver= versions)."""
    pattern = re.compile(
        r"/wp-content/(plugins|themes)/([a-z0-9][a-z0-9_-]{1,60})/",
        re.IGNORECASE)
    version_pattern = re.compile(r"[?&]ver=([0-9][0-9A-Za-z.+-]*)")
    for url in asset_urls:
        match = pattern.search(url)
        if not match:
            continue
        kind, slug = match.group(1).lower(), match.group(2).lower()
        version_match = version_pattern.search(url)
        version = version_match.group(1) if version_match else ""
        if kind == "plugins":
            _add(found, slug, "WordPress Plugin", version,
                 f"WordPress plugin asset path identifies '{slug}'", "High",
                 osv_name=slug, osv_ecosystem="WordPress:Plugin")
        else:
            _add(found, slug, "WordPress Theme", version,
                 f"WordPress theme asset path identifies '{slug}'", "High",
                 osv_name=slug, osv_ecosystem="WordPress:Theme")


def detect(page, soup):
    """Return detected technology dictionaries (before dependency matching)."""
    found = {}
    headers = {name.lower(): value for name, value in page.headers.items()}
    html = page.body[:262144].decode("utf-8", "ignore") \
        if isinstance(page.body, (bytes, bytearray)) else str(soup)
    asset_urls = []
    for tag, attr in (("script", "src"), ("link", "href"),
                      ("img", "src"), ("iframe", "src")):
        for element in soup.find_all(tag):
            value = element.get(attr)
            if isinstance(value, str) and value.strip():
                asset_urls.append(value.strip()[:2048])
    script_urls = [str(t["src"])[:2048] for t in soup.find_all("script")
                   if isinstance(t.get("src"), str)]
    style_urls = [str(t["href"])[:2048] for t in soup.find_all("link")
                  if isinstance(t.get("href"), str)
                  and "stylesheet" in " ".join(t.get("rel") or []).lower()]
    cookie_names = [name for name in getattr(page, "cookie_names", ()) if name]
    generator = ""
    meta = soup.find("meta", attrs={"name": re.compile("^generator$", re.I)})
    if meta and isinstance(meta.get("content"), str):
        generator = meta["content"][:200]

    _declared(soup, found)

    for signature in load_signatures():
        name, category = signature["name"], signature.get("category", "Other")
        version_pattern = signature.get("version_pattern")
        evidence = []
        version = ""
        confidence = "Medium"

        for header, expected in (signature.get("headers") or {}).items():
            value = headers.get(header.lower(), "")
            if value and expected.search(value):
                evidence.append(f"{header} response header indicates {name}")
                version = version or _version_from(version_pattern, value)
                confidence = "High"
        server_pattern = signature.get("server_pattern")
        if server_pattern:
            for header in ("server", "x-powered-by", "x-generator"):
                value = headers.get(header, "")
                if value and server_pattern.search(value):
                    evidence.append(f"{header} response header indicates {name}")
                    version = version or _version_from(version_pattern, value)
                    confidence = "High"
        generator_pattern = signature.get("generator_pattern")
        if generator and generator_pattern:
            match = generator_pattern.search(generator)
            if match:
                evidence.append(f"Generator meta tag declares {name}")
                if match.groups() and match.group(1):
                    version = version or match.group(1)
                confidence = "Declared"
        for pattern in signature.get("html_patterns") or []:
            if pattern.search(html):
                evidence.append(f"HTML marker matches {name} pattern")
                # Only framework version attributes are read from HTML.
                if "ng-version" in pattern.pattern or "data-react" in pattern.pattern:
                    version = version or _version_from(version_pattern, html)
                break
        for key, urls, label in (("script_patterns", script_urls, "Script"),
                                 ("style_patterns", style_urls, "Stylesheet")):
            for pattern in signature.get(key) or []:
                hit = next((u for u in urls if pattern.search(u)), "")
                if hit:
                    evidence.append(
                        f"{label} file name matches {name}: {_safe_file_name(hit)}")
                    version = version or _version_from(version_pattern, hit)
                    if not version:
                        # WordPress-style ?ver= on a known library file.
                        match = re.search(r"[?&]ver=([0-9][0-9A-Za-z.+-]*)", hit)
                        version = match.group(1) if match else ""
                    confidence = "High"
                    break
        for pattern in signature.get("cookie_patterns") or []:
            if any(pattern.search(cookie) for cookie in cookie_names):
                evidence.append(
                    f"Recognized {name} session cookie name pattern "
                    "observed (value not recorded)")
                confidence = "High"
                break

        if evidence:
            _add(found, name, category, version, "; ".join(evidence), confidence)

    # Retire.js extractors find versioned libraries in asset file names.
    for item in retirejs.detect_libraries(asset_urls):
        _add(found, item["name"], item["category"], item["version"],
             item["evidence"], "High", retirejs_name=item["retirejs_name"])

    _wordpress_components(asset_urls, found)

    items = sorted(found.values(),
                   key=lambda item: (CATEGORY_ORDER.index(item["category"])
                                     if item["category"] in CATEGORY_ORDER
                                     else len(CATEGORY_ORDER),
                                     item["name"].lower()))
    return items[:MAX_TECHNOLOGIES]


def technologies(page, soup, osv_client=None):
    """Detect technologies and match them against vulnerability sources."""
    items = detect(page, soup)
    if osv_client is None:
        # Direct calls stay offline; the service injects configured OSV.
        class _Offline:
            osv_enabled = False
            osv_timeout_seconds = 8.0
            osv_max_lookups = 0
        osv_client = dependencies.OsvClient(_Offline())
    dependencies.check_dependencies(items, osv_client)
    declarations = []
    for item in items:
        declarations.append(Declaration(
            name=item["name"],
            version=item["version"] or "Version unavailable",
            confidence=item["confidence"], category=item["category"],
            evidence=item["evidence"],
            vulnerability_status=item["vulnerability_status"],
            sources_checked=item["sources_checked"],
            vulnerabilities=[dependencies.Vulnerability(
                **{key: vuln[key] for key in
                   ("component", "version", "id", "summary", "severity",
                    "affected", "patched", "advisory", "source")})
                for vuln in item["vulnerabilities"]]))
    vulnerable = sum(1 for item in items if item["vulnerabilities"])
    if not declarations:
        detail = ("No reliable technology evidence was found in the public "
                  "headers or static HTML of this page.")
    else:
        detail = (f"{len(declarations)} technolog"
                  f"{'y' if len(declarations) == 1 else 'ies'} detected from "
                  "public headers, cookie names, meta tags, HTML markers "
                  "and asset file names.")
        if vulnerable:
            detail += (f" {vulnerable} component(s) match known "
                       "vulnerabilities for the detected version.")
    return Technology(declarations=declarations, detail=detail)


# ---------------------------------------------------------------------------
# Privacy / third-party inventory
# ---------------------------------------------------------------------------

TRACKERS = [
    ("Google Analytics", ("google-analytics.com", "analytics.google.com")),
    ("Google Tag Manager", ("googletagmanager.com",)),
    ("Meta Pixel", ("connect.facebook.net", "facebook.com/tr")),
    ("Hotjar", ("hotjar.com",)),
    ("Microsoft Clarity", ("clarity.ms",)),
    ("Matomo", ("matomo", "piwik")),
    ("LinkedIn Insight", ("snap.licdn.com", "px.ads.linkedin.com")),
    ("TikTok Pixel", ("analytics.tiktok.com",)),
    ("Intercom", ("intercom.io", "intercomcdn.com")),
    ("Crisp Chat", ("crisp.chat",)),
    ("HubSpot", ("hs-scripts.com", "hubspot.com")),
    ("Segment", ("segment.io", "segment.com")),
    ("Mixpanel", ("mixpanel.com",)),
    ("Sentry", ("sentry.io", "sentry-cdn.com")),
    ("Google reCAPTCHA", ("google.com/recaptcha", "recaptcha.net")),
    ("hCaptcha", ("hcaptcha.com",)),
    ("Cloudflare Turnstile", ("challenges.cloudflare.com",)),
    ("YouTube embed", ("youtube.com/embed", "youtube-nocookie.com")),
    ("Vimeo embed", ("player.vimeo.com",)),
]
# Dynamically generated scripts where Subresource Integrity cannot apply.
_DYNAMIC_HOSTS = ("googletagmanager.com", "google-analytics.com",
                  "connect.facebook.net", "analytics.tiktok.com",
                  "snap.licdn.com", "clarity.ms", "hotjar.com",
                  "hs-scripts.com", "segment.io", "mixpanel.com")
_CONSENT_MARKERS = ("cookie consent", "cookieconsent", "onetrust",
                    "cookiebot", "usercentrics", "osano", "didomi",
                    "termly", "quantcast", "cookie banner", "accept cookies")


def resources(soup):
    for tag in soup.find_all(["script", "img", "link", "iframe", "audio",
                              "video", "source", "embed", "object"]):
        category = "other"
        ref = tag.get("src", "")
        if tag.name == "link":
            rel = {item.lower() for item in tag.get("rel", [])}
            if "stylesheet" in rel:
                category = "stylesheets"
            elif "preload" in rel and tag.get("as", "").lower() == "font":
                category = "font_providers"
            elif not rel.intersection({"icon", "preload", "modulepreload"}):
                continue
            ref = tag.get("href", "")
        elif tag.name == "script":
            category = "scripts"
        elif tag.name == "img":
            category = "images"
        elif tag.name == "object":
            ref = tag.get("data", "")
        if isinstance(ref, str) and ref.strip():
            yield category, ref.strip()[:2048]


def origin(url):
    parsed = urlsplit(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        return None
    host = parsed.hostname.encode("idna").decode().lower()
    if len(host) > 253 or not all(LABEL.fullmatch(label) for label in host.split(".")):
        return None
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    return parsed.scheme, host, port


def _external_host(page, root, local, reference):
    try:
        remote = origin(urljoin(root, reference))
    except ValueError:
        return ""
    if remote is None or remote == local:
        return ""
    return remote[1]


def privacy(page, soup, refs):
    source = str(page.url)
    base = soup.find("base", href=True)
    root = urljoin(source, base["href"]) if base else source
    local = origin(source)
    hosts = {"scripts": set(), "stylesheets": set(), "images": set(),
             "font_providers": set()}
    count = 0
    for kind, ref in refs:
        hostname = _external_host(page, root, local, ref)
        if not hostname:
            continue
        count += 1
        if kind in hosts:
            hosts[kind].add(hostname)
        if hostname in {"fonts.googleapis.com", "fonts.gstatic.com",
                        "use.typekit.net", "fonts.bunny.net",
                        "use.fontawesome.com"}:
            hosts["font_providers"].add(hostname)

    # Tracker/analytics inventory: host and well-known path markers only.
    trackers = []
    references = [ref.lower() for _kind, ref in refs]
    for label, needles in TRACKERS:
        if any(needle in ref for ref in references for needle in needles):
            trackers.append(label)

    # Subresource Integrity applies to static cross-origin scripts/styles;
    # dynamically generated analytics scripts are excluded by host.
    sri_missing = sri_present = 0
    for tag, attr in (("script", "src"), ("link", "href")):
        for element in soup.find_all(tag):
            reference = element.get(attr)
            if not isinstance(reference, str):
                continue
            if tag == "link" and "stylesheet" not in {
                    item.lower() for item in element.get("rel", [])}:
                continue
            hostname = _external_host(page, root, local, reference)
            if not hostname or hostname.endswith(_DYNAMIC_HOSTS):
                continue
            if element.get("integrity"):
                sri_present += 1
            else:
                sri_missing += 1

    text = soup.get_text(" ", strip=True).lower()[:65536]
    markup = str(soup)[:131072].lower()
    consent = any(marker in text or marker in markup
                  for marker in _CONSENT_MARKERS)
    privacy_link = any(
        "privacy" in anchor.get_text(" ", strip=True).lower()
        or "privacy" in str(anchor.get("href") or "").lower().split("?")[0]
        for anchor in soup.find_all("a")[:200])

    return Privacy(external_count=count,
                   **{k: sorted(v)[:50] for k, v in hosts.items()},
                   trackers=trackers, sri_missing_count=sri_missing,
                   sri_present_count=sri_present, consent_banner=consent,
                   privacy_policy_link=privacy_link)


def performance(page, refs):
    kinds = [kind for kind, ref in refs]
    return Performance(initial_response_ms=page.initial_response_ms,
                       html_bytes=len(page.body),
                       css_references=kinds.count("stylesheets"),
                       javascript_references=kinds.count("scripts"),
                       image_references=kinds.count("images"),
                       redirects=page.redirects)
