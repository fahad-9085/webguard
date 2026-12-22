"""Retire.js vulnerability data: parsing, matching and library detection.

WebGuard bundles an unmodified snapshot of the official Retire.js
JavaScript vulnerability repository (``backend/data/retirejs/jsrepository.json``,
Apache-2.0; see ``backend/data/retirejs/NOTICE.md`` for source and snapshot date).

This module does three simple jobs:

1. ``load_repository()`` reads the snapshot once and caches it.
2. ``match_library(name, version)`` checks one detected library version
   against the snapshot's vulnerability ranges (``atOrAbove`` / ``below``).
3. ``detect_libraries(resource_urls)`` uses the snapshot's ``uri`` and
   ``filename`` extractor patterns to recognise libraries (and versions)
   from public script/style URLs, e.g. ``jquery-1.12.4.min.js`` or
   ``/npm/lodash@4.17.20/lodash.min.js``.

Only URL/filename extractors are used. File-content, hash and function
extractors would require downloading or executing target files, which is
outside WebGuard's passive URL-only scope.
"""
import json
import os
import re

DATA_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
    "data")
REPOSITORY_PATH = os.path.join(DATA_DIR, "retirejs", "jsrepository.json")

# Keep these in step with data/retirejs/NOTICE.md when refreshing the data.
RETIREJS_SNAPSHOT_DATE = "2026-12-22"
RETIREJS_SOURCE_URL = (
    "https://raw.githubusercontent.com/RetireJS/retire.js/master/"
    "repository/jsrepository.json")
RETIREJS_SOURCE_LABEL = f"Retire.js repository (snapshot {RETIREJS_SNAPSHOT_DATE})"

# Entries in the snapshot that are not real libraries.
SPECIAL_ENTRIES = {"retire-example", "dont check"}

# Retire.js writes the version placeholder as §§version§§ inside a
# capturing group, e.g. "jquery-(§§version§§)(\\.min)?\\.js".
VERSION_PLACEHOLDER = "§§version§§"
VERSION_PATTERN = r"[0-9]+(?:\.[0-9]+){1,3}(?:[-_][0-9A-Za-z.-]+)?"

_repository_cache = None
_extractor_cache = None


def load_repository():
    """Load and cache the bundled Retire.js snapshot (a dict by library)."""
    global _repository_cache
    if _repository_cache is None:
        with open(REPOSITORY_PATH, encoding="utf-8") as handle:
            _repository_cache = json.load(handle)
    return _repository_cache


def library_count(repository=None):
    """Number of real libraries in the snapshot (special entries excluded)."""
    repository = repository if repository is not None else load_repository()
    return sum(1 for name in repository if name not in SPECIAL_ENTRIES)


def version_key(version):
    """Comparable key for versions like '1.12.4', '3.0.0-beta1', '2.999.999'.

    Numeric parts compare numerically. A pre-release suffix (beta, alpha,
    rc, ...) sorts BEFORE the plain release, matching semver rules, so
    3.0.0-beta1 < 3.0.0. Unknown text is treated cautiously.
    """
    text = str(version or "").strip().lstrip("vV")
    main, _, suffix = text.partition("-")
    numbers = []
    for piece in main.split("."):
        digits = "".join(ch for ch in piece if ch.isdigit())
        numbers.append(int(digits) if digits else 0)
    while len(numbers) < 4:
        numbers.append(0)
    # Release (no suffix) sorts after any pre-release of the same numbers.
    return (tuple(numbers), 1 if not suffix else 0, suffix.lower())


def _severity_label(value):
    label = str(value or "").strip().capitalize()
    return label if label in ("Critical", "High", "Medium", "Low") else "Medium"


def _vulnerability_id(identifiers):
    """Best identifier for a Retire.js entry: CVE, then GHSA, then other."""
    cves = identifiers.get("CVE") or []
    if cves:
        return cves[0]
    if identifiers.get("githubID"):
        return identifiers["githubID"]
    if identifiers.get("retid"):
        return f"Retire.js #{identifiers['retid']}"
    return "Retire.js advisory"


def match_library(name, version, repository=None):
    """Known vulnerabilities for one library version, from the snapshot.

    Returns a list of vulnerability dictionaries (possibly empty). A
    version matches when atOrAbove <= version < below; either bound may
    be absent. No version means no matching - versions are never guessed.
    """
    if not version:
        return []
    repository = repository if repository is not None else load_repository()
    entry = repository.get(name) or repository.get(str(name).lower())
    if not entry:
        # Display names differ from snapshot keys (Vue.js -> vue, etc.);
        # dependencies.py passes the snapshot key via technology metadata,
        # so this fallback only covers simple case differences.
        return []
    detected = version_key(version)
    results = []
    for vuln in entry.get("vulnerabilities", []) or []:
        below = vuln.get("below")
        at_or_above = vuln.get("atOrAbove")
        if below and not detected < version_key(below):
            continue
        if at_or_above and detected < version_key(at_or_above):
            continue
        identifiers = vuln.get("identifiers", {}) or {}
        info = vuln.get("info", []) or []
        affected = []
        if at_or_above:
            affected.append(f">= {at_or_above}")
        if below:
            affected.append(f"< {below}")
        results.append({
            "component": name,
            "version": version,
            "id": _vulnerability_id(identifiers),
            "aliases": list(identifiers.get("CVE") or []) +
                       ([identifiers["githubID"]]
                        if identifiers.get("githubID") else []),
            "summary": identifiers.get("summary")
                       or "Known vulnerability (see advisory).",
            "severity": _severity_label(vuln.get("severity")),
            "affected": ", ".join(affected) or "See advisory",
            # 'below' is the first fixed version in Retire.js ranges.
            "patched": below or "",
            "advisory": info[0] if info else "",
            "source": RETIREJS_SOURCE_LABEL,
        })
    return results


def _compile_extractors(repository):
    """Compile uri/filename extractor patterns once, skipping bad ones.

    Patterns come from a data file, so they are treated defensively:
    over-long patterns are skipped, compile errors are ignored, and the
    caller caps how many URLs are tested. URLs are short strings, which
    keeps matching fast and avoids pathological backtracking on page text.
    """
    compiled = []
    for library, entry in repository.items():
        if library in SPECIAL_ENTRIES:
            continue
        extractors = entry.get("extractors", {}) or {}
        for kind in ("uri", "filename"):
            for pattern in extractors.get(kind, []) or []:
                if VERSION_PLACEHOLDER not in pattern or len(pattern) > 500:
                    continue
                regex_text = pattern.replace(VERSION_PLACEHOLDER,
                                             VERSION_PATTERN)
                try:
                    compiled.append(
                        (library, re.compile(regex_text, re.IGNORECASE)))
                except re.error:
                    continue  # skip a broken pattern, never crash a scan
    return compiled


def _alias_map(repository):
    """Map package/CDN names (npmname, bowername, key) to snapshot keys."""
    aliases = {}
    for library, entry in repository.items():
        if library in SPECIAL_ENTRIES:
            continue
        names = [library, entry.get("npmname", "")]
        names += entry.get("bowername", []) or []
        base_purl = entry.get("basePurl", "")
        if base_purl.startswith("pkg:npm/"):
            names.append(base_purl[len("pkg:npm/"):])
        for name in names:
            if name:
                aliases.setdefault(str(name).lower(), library)
    return aliases


# Common CDN URL shapes Retire.js extractors do not all cover, e.g.
#   /npm/lodash@4.17.20/lodash.min.js   (jsDelivr / unpkg style)
#   /ajax/libs/lodash/4.17.20/lodash.min.js   (cdnjs style)
#   /axios@0.21.0/dist/axios.min.js
# The captured package name must be a known Retire.js library alias, so
# random URLs cannot invent components.
_CDN_PATTERNS = [
    re.compile(r"/npm/((?:@[^/]+/)?[^/@]+)@(" + VERSION_PATTERN + r")(?:/|$)",
               re.IGNORECASE),
    re.compile(r"/ajax/libs/([^/]+)/(" + VERSION_PATTERN + r")/",
               re.IGNORECASE),
    re.compile(r"/((?:@[^/]+/)?[A-Za-z0-9_.-]+)@(" + VERSION_PATTERN +
               r")(?:/|$)", re.IGNORECASE),
]


def _detect_from_cdn_url(url, aliases):
    for pattern in _CDN_PATTERNS:
        match = pattern.search(url)
        if not match:
            continue
        library = aliases.get(match.group(1).lower())
        if library:
            return library, match.group(2)
    return "", ""


def _safe_file_name(url):
    """Last path segment only: evidence never echoes hosts or queries."""
    name = str(url).split("?", 1)[0].rstrip("/").rsplit("/", 1)[-1]
    return re.sub(r"[^A-Za-z0-9@._-]", "", name)[:80] or "resource"


def detect_libraries(resource_urls, repository=None, max_urls=200):
    """Detect JS libraries + versions from script/style resource URLs.

    Returns plain technology dictionaries, each with a ``retirejs_name``
    key naming the snapshot entry it came from. The caller converts them
    to this project's Pydantic models.
    """
    global _extractor_cache
    repository = repository if repository is not None else load_repository()
    if repository is load_repository() and _extractor_cache is not None:
        extractors = _extractor_cache
    else:
        extractors = _compile_extractors(repository)
        if repository is load_repository():
            _extractor_cache = extractors

    aliases = _alias_map(repository)
    detected = {}
    for url in list(resource_urls or [])[:max_urls]:
        if not url or len(url) > 1000:
            continue
        for library, pattern in extractors:
            match = pattern.search(url)
            if not match or not match.groups():
                continue
            # The version is the group that looks like a version number.
            version = next(
                (g for g in match.groups()
                 if g and re.fullmatch(VERSION_PATTERN, g)), "")
            if not version:
                continue
            existing = detected.get(library)
            if existing and existing["version"]:
                continue
            detected[library] = {
                "name": library,
                "category": "JavaScript Library",
                "version": version,
                "evidence": "Retire.js extractor matched a script/style "
                            "file name: " + _safe_file_name(url),
                "confidence": "High",
                "vulnerability_status": "",
                "retirejs_name": library,
            }
        # Generic CDN shapes (name@version) for libraries whose Retire.js
        # extractors only cover filename or /version/ paths.
        library, version = _detect_from_cdn_url(url, aliases)
        if library and library not in detected:
            detected[library] = {
                "name": library,
                "category": "JavaScript Library",
                "version": version,
                "evidence": "Library name and version in a CDN file path: "
                            + _safe_file_name(url),
                "confidence": "High",
                "vulnerability_status": "",
                "retirejs_name": library,
            }
    return list(detected.values())
