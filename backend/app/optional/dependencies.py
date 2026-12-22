"""Vulnerable-dependency matching: Retire.js snapshot + live OSV.dev.

Where the data comes from (also explained in the UI and docs):

1. **Retire.js** - a bundled snapshot of the official Retire.js JavaScript
   vulnerability repository (``backend/data/retirejs/jsrepository.json``,
   78 libraries, Apache-2.0). Works offline; see retirejs.py.
2. **OSV.dev** - the free OSV API (POST https://api.osv.dev/v1/query, no
   key needed) queried live with the exact detected version and package
   identity (npm / PyPI / Packagist / WordPress core, plugin and theme
   ecosystems). Only the package name and version leave this server; the
   assessed URL is never sent to OSV.

Honesty rules: no detected version means no matching; versions and CVEs
are never guessed; a component with no source coverage says so instead
of implying it is safe; the same CVE/GHSA from both sources is merged
into one record naming both sources.
"""
import json

import httpx
from pydantic import BaseModel

from . import retirejs

OSV_QUERY_URL = "https://api.osv.dev/v1/query"
OSV_SOURCE_LABEL = "OSV.dev (live lookup)"
MAX_OSV_RESPONSE_BYTES = 1024 * 1024


class Vulnerability(BaseModel):
    """One known vulnerability affecting one detected component version."""

    component: str
    version: str
    id: str
    summary: str
    severity: str
    affected: str
    patched: str = ""
    advisory: str = ""
    source: str


# Detected component -> OSV package identity (name, ecosystem), keyed by
# lower-case display name or Retire.js library key. Only unambiguous
# identities are listed. Ecosystem names were verified against OSV's
# published ecosystem list (npm, PyPI, Packagist, WordPress) on
# 2026-12-22. WordPress plugins/themes are added dynamically by slug.
OSV_PACKAGES = {
    "jquery": ("jquery", "npm"), "bootstrap": ("bootstrap", "npm"),
    "react": ("react", "npm"), "react-dom": ("react-dom", "npm"),
    "vue": ("vue", "npm"), "vue.js": ("vue", "npm"),
    "angular": ("@angular/core", "npm"),
    "@angular/core": ("@angular/core", "npm"),
    "angularjs": ("angular", "npm"), "lodash": ("lodash", "npm"),
    "axios": ("axios", "npm"), "handlebars": ("handlebars", "npm"),
    "underscore.js": ("underscore", "npm"),
    "moment.js": ("moment", "npm"), "svelte": ("svelte", "npm"),
    "chart.js": ("chart.js", "npm"), "d3": ("d3", "npm"),
    "marked": ("marked", "npm"), "alpinejs": ("alpinejs", "npm"),
    "alpine.js": ("alpinejs", "npm"), "echarts": ("echarts", "npm"),
    "swiper": ("swiper", "npm"), "gsap": ("gsap", "npm"),
    "preact": ("preact", "npm"), "protobufjs": ("protobufjs", "npm"),
    "ua-parser-js": ("ua-parser-js", "npm"),
    "markdown-it": ("markdown-it", "npm"), "jszip": ("jszip", "npm"),
    "select2": ("select2", "npm"), "video.js": ("video.js", "npm"),
    "mathjax": ("mathjax", "npm"), "highcharts": ("highcharts", "npm"),
    "knockout": ("knockout", "npm"), "plupload": ("plupload", "npm"),
    "quill": ("quill", "npm"), "nextjs": ("next", "npm"),
    "next.js": ("next", "npm"), "tailwind css": ("tailwindcss", "npm"),
    "bulma": ("bulma", "npm"),
    "django": ("Django", "PyPI"), "flask": ("Flask", "PyPI"),
    "laravel": ("laravel/framework", "Packagist"),
    "express": ("express", "npm"),
    "wordpress": ("wordpress", "WordPress:Core"),
    "drupal": ("drupal/core", "Packagist"),
    # Joomla, PHP and ASP.NET intentionally have no entry: OSV has no
    # ecosystem that unambiguously matches the version observable from a
    # public page, so they are reported as uncovered, not guessed.
}


def osv_package_for(technology):
    """OSV (name, ecosystem) for a detected technology, or None."""
    if technology.get("osv_name") and technology.get("osv_ecosystem"):
        return technology["osv_name"], technology["osv_ecosystem"]
    for key in (technology.get("retirejs_name", ""), technology["name"]):
        package = OSV_PACKAGES.get(str(key).lower())
        if package:
            return package
    retire_name = technology.get("retirejs_name", "")
    if retire_name:
        entry = retirejs.load_repository().get(retire_name, {})
        if entry.get("npmname"):
            return entry["npmname"], "npm"
        base_purl = entry.get("basePurl", "")
        if base_purl.startswith("pkg:npm/"):
            return base_purl[len("pkg:npm/"):], "npm"
    return None


def retire_library_for(technology):
    """Retire.js snapshot key for a technology, or '' if not covered."""
    repository = retirejs.load_repository()
    candidates = [technology.get("retirejs_name", ""),
                  technology["name"].lower(),
                  {"vue.js": "vue", "angular": "@angular/core",
                   "alpine.js": "alpinejs"}.get(technology["name"].lower(), "")]
    for candidate in candidates:
        if candidate and candidate in repository \
                and candidate not in retirejs.SPECIAL_ENTRIES:
            return candidate
    return ""


def _osv_severity(vuln):
    """Best-effort severity label from an OSV record (never invented)."""
    specific = vuln.get("database_specific", {}) or {}
    label = str(specific.get("severity", "")).capitalize()
    if label in ("Critical", "High", "Medium", "Low"):
        return label
    if label == "Moderate":
        return "Medium"
    for severity in vuln.get("severity", []) or []:
        try:
            number = float(str(severity.get("score", "")))
        except ValueError:
            continue  # CVSS vector strings carry no plain number here.
        if number >= 9:
            return "Critical"
        if number >= 7:
            return "High"
        if number >= 4:
            return "Medium"
        return "Low"
    return "Medium"  # Known vulnerability; severity not stated in record.


def parse_osv_response(data, technology):
    """Convert an OSV /v1/query response into vulnerability dictionaries."""
    results = []
    for vuln in (data or {}).get("vulns", []) or []:
        if not isinstance(vuln, dict):
            continue
        aliases = [a for a in vuln.get("aliases", []) or [] if isinstance(a, str)]
        cve = next((a for a in aliases if a.startswith("CVE-")), "")
        patched = ""
        affected_ranges = []
        for affected in vuln.get("affected", []) or []:
            if not isinstance(affected, dict):
                continue
            for range_info in affected.get("ranges", []) or []:
                events = range_info.get("events", []) or []
                introduced = next((e["introduced"] for e in events
                                   if isinstance(e, dict) and "introduced" in e), "")
                fixed = next((e["fixed"] for e in events
                              if isinstance(e, dict) and "fixed" in e), "")
                last_affected = next(
                    (e["last_affected"] for e in events
                     if isinstance(e, dict) and "last_affected" in e), "")
                if fixed and not patched:
                    patched = str(fixed)
                if introduced or fixed or last_affected:
                    text = f">= {introduced or '0'}"
                    if fixed:
                        text += f", < {fixed}"
                    elif last_affected:
                        text += f", <= {last_affected}"
                    affected_ranges.append(text)
        references = [r for r in vuln.get("references", []) or []
                      if isinstance(r, dict)]
        advisory = str(references[0].get("url", "")) if references else ""
        if not advisory.startswith(("https://", "http://")):
            advisory = (f"https://osv.dev/vulnerability/{vuln['id']}"
                        if vuln.get("id") else "")
        summary = vuln.get("summary") or str(vuln.get("details", ""))[:300]
        results.append({
            "component": technology["name"],
            "version": technology["version"],
            "id": cve or str(vuln.get("id", "OSV record")),
            "aliases": aliases + ([str(vuln["id"])] if vuln.get("id") else []),
            "summary": str(summary or "Known vulnerability (see advisory).")[:500],
            "severity": _osv_severity(vuln),
            "affected": "; ".join(affected_ranges) or "See advisory",
            "patched": patched,
            "advisory": advisory,
            "source": OSV_SOURCE_LABEL,
        })
    return results


class OsvClient:
    """Bounded OSV lookups through a fixed endpoint.

    The assessed site is never contacted here and its URL is never sent:
    only a package name, ecosystem and exact version. Redirects are not
    followed, ambient proxies are ignored, responses are size-capped and
    results are cached per process. Any failure is reported as an error
    string, never as a clean result.
    """

    def __init__(self, settings=None, transport=None):
        self.enabled = getattr(settings, "osv_enabled", True)
        self.timeout = getattr(settings, "osv_timeout_seconds", 8.0)
        self.max_lookups = getattr(settings, "osv_max_lookups", 25)
        self.transport = transport
        self.cache = {}
        self.lookups = 0

    def query(self, technology):
        """Return (vulnerabilities, error) for one component version."""
        package = osv_package_for(technology)
        if not package or not technology.get("version"):
            return [], "no OSV package identity or no detected version"
        if not self.enabled:
            return [], "OSV.dev lookup disabled in configuration"
        name, ecosystem = package
        key = (name, ecosystem, technology["version"])
        if key in self.cache:
            return self.cache[key], ""
        if self.lookups >= self.max_lookups:
            return [], "OSV.dev lookup limit reached for this assessment"
        self.lookups += 1
        payload = {"version": technology["version"],
                   "package": {"name": name, "ecosystem": ecosystem}}
        try:
            with httpx.Client(transport=self.transport, trust_env=False,
                              follow_redirects=False,
                              timeout=self.timeout) as client:
                response = client.post(OSV_QUERY_URL, json=payload,
                                       headers={"Accept": "application/json"})
            if response.status_code != 200:
                raise ValueError("unexpected status")
            if len(response.content) > MAX_OSV_RESPONSE_BYTES:
                raise ValueError("response too large")
            data = json.loads(response.content)
            if not isinstance(data, dict):
                raise ValueError("unexpected response shape")
            results = parse_osv_response(data, technology)
        except Exception as error:  # Network, HTTP and parsing failures alike.
            return [], f"OSV.dev lookup unavailable ({type(error).__name__})"
        self.cache[key] = results
        return results, ""


def _merge_vulnerabilities(vulnerabilities):
    """Merge duplicates across sources by CVE/GHSA id, keeping both sources."""
    merged = []
    by_alias = {}
    for vuln in vulnerabilities:
        aliases = {str(a).upper() for a in vuln.get("aliases", []) if a}
        aliases.add(str(vuln["id"]).upper())
        existing = next((by_alias[a] for a in aliases if a in by_alias), None)
        if existing is None:
            merged.append(vuln)
            for alias in aliases:
                by_alias[alias] = vuln
            continue
        sources = [s.strip() for s in existing["source"].split(" + ")]
        if vuln["source"] not in sources:
            sources.append(vuln["source"])
        existing["source"] = " + ".join(sources)
        for field in ("patched", "advisory", "affected", "summary"):
            if not existing.get(field) and vuln.get(field):
                existing[field] = vuln[field]
        order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
        if order.get(vuln["severity"], 4) < order.get(existing["severity"], 4):
            existing["severity"] = vuln["severity"]
        for alias in aliases:
            by_alias[alias] = existing
    return merged


def check_dependencies(technologies, osv_client=None):
    """Annotate detected technologies with vulnerability status in place.

    Each technology dict gains ``vulnerability_status`` (plain English,
    naming the sources checked), ``sources_checked`` and
    ``vulnerabilities`` (list of dicts matching the Vulnerability model).
    """
    client = osv_client or OsvClient()
    for technology in technologies:
        technology["sources_checked"] = []
        technology["vulnerabilities"] = []
        if technology.get("category") in ("CDN / WAF", "Web Server"):
            technology["vulnerability_status"] = (
                "Not checked: infrastructure component (CDN/WAF or web "
                "server), not an application dependency")
            continue
        if not technology.get("version"):
            technology["vulnerability_status"] = (
                "Version not detected, so vulnerability matching was "
                "not possible")
            continue

        sources_checked = []
        found = []
        library = retire_library_for(technology)
        if library:
            for result in retirejs.match_library(library, technology["version"]):
                result["component"] = technology["name"]
                found.append(result)
            sources_checked.append(retirejs.RETIREJS_SOURCE_LABEL)

        osv_error = ""
        package = osv_package_for(technology)
        if package:
            osv_results, osv_error = client.query(technology)
            if not osv_error:
                found.extend(osv_results)
                sources_checked.append(OSV_SOURCE_LABEL)

        technology["sources_checked"] = sources_checked
        unique = _merge_vulnerabilities(found)
        technology["vulnerabilities"] = unique
        checked_text = " + ".join(sources_checked)

        if unique:
            sources = sorted({s for v in unique
                              for s in v["source"].split(" + ")})
            technology["vulnerability_status"] = (
                f"Known vulnerable version (source: {' + '.join(sources)})")
        elif sources_checked and not osv_error:
            technology["vulnerability_status"] = (
                f"Checked {checked_text}: no known vulnerability "
                "for this version")
        elif sources_checked and osv_error:
            technology["vulnerability_status"] = (
                f"Checked {checked_text}: no known vulnerability found, "
                f"but {osv_error}")
        elif package and osv_error:
            technology["vulnerability_status"] = f"Could not check: {osv_error}"
        else:
            technology["vulnerability_status"] = (
                "No vulnerability database coverage for this component "
                "in WebGuard (not in the Retire.js snapshot and no OSV "
                "package identity), so it was not checked")
    return technologies
