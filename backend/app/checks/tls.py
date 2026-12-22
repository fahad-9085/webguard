"""Read metadata only from the transport's already-verified TLS session."""
import re
import ssl
from datetime import datetime

from ..clock import UTC

from .models import Certificate, Finding

SOURCE = "https://docs.python.org/3/library/ssl.html"


def _name_value(groups, wanted):
    for group in groups:
        for key, value in group:
            if key == wanted and isinstance(value, str):
                # Keep apostrophes: "Let's Encrypt" must not lose its '.
                cleaned = re.sub(r"[^a-zA-Z0-9 .*_,&'-]", "", value).strip()
                return cleaned[:150] or None
    return None


def common_name(groups):
    return _name_value(groups, "commonName")


def issuer_display(groups):
    """Human issuer name: organization first, common name in brackets.

    Let's Encrypt intermediates have common names like "YE1" or "R11",
    which mean nothing to most users; the organization is
    "Let's Encrypt". Showing only the common name made the issuer look
    wrong, so display "Let's Encrypt (YE1)" and keep the full
    distinguished name separately in issuer_details.
    """
    organization = _name_value(groups, "organizationName")
    common = common_name(groups)
    if organization and common and organization != common:
        return f"{organization} ({common})"
    return organization or common


def parse_date(value):
    try:
        return datetime.fromtimestamp(ssl.cert_time_to_seconds(value), UTC)
    except (ValueError, TypeError, OverflowError, OSError):
        return None


def distinguished_name(groups):
    allowed = {"organizationName", "countryName", "commonName"}
    return ", ".join(f"{k}={v[:150]}" for group in groups for k, v in group
                     if k in allowed and isinstance(v, str) and v.isprintable())[:500] or None


def session_certificate(response):
    stream = response.extensions.get("network_stream")
    if stream is None:
        return None
    try:
        session = stream.get_extra_info("ssl_object")
        if session is None:
            return None
        context = session.context
        if not context.check_hostname or context.verify_mode != ssl.CERT_REQUIRED:
            return None
        peer = session.getpeercert() or {}
        cipher = getattr(session, "cipher", lambda: None)()
        names = [value for key, value in peer.get("subjectAltName", ())
                 if key == "DNS" and isinstance(value, str)
                 and re.fullmatch(r"[a-zA-Z0-9.*_-]{1,253}", value)]
        return Certificate(
            cipher=cipher[0] if cipher else None,
            dns_names=tuple(dict.fromkeys(names))[:50],
            issuer_details=distinguished_name(peer.get("issuer", ())),
            subject_details=distinguished_name(peer.get("subject", ())),
            issuer=issuer_display(peer.get("issuer", ())),
            issuer_organization=_name_value(peer.get("issuer", ()), "organizationName"),
            issuer_common_name=common_name(peer.get("issuer", ())),
            subject=common_name(peer.get("subject", ())),
            valid_from=parse_date(peer.get("notBefore")),
            valid_until=parse_date(peer.get("notAfter")),
            trusted=True, hostname_valid=True, tls_version=session.version(),
        )
    except (AttributeError, ValueError, TypeError, OSError):
        return None


def certificate_check(cert, now, https):
    status, evidence = "unavailable", "Certificate details unavailable"
    if not https:
        status, evidence = "not_applicable", "Plain HTTP response"
    elif cert is not None:
        if cert.valid_until is not None:
            days = (cert.valid_until - now).days
            cert = cert.model_copy(update={"days_remaining": days})
        if cert.valid_until and cert.valid_until <= now:
            status, evidence = "attention", "Certificate expired"
        elif cert.valid_from and cert.valid_from > now:
            status, evidence = "attention", "Certificate not yet valid"
        elif cert.hostname_valid is False or cert.trusted is False:
            status, evidence = "attention", "Hostname or trust validation failed"
        elif cert.hostname_valid and cert.trusted and cert.days_remaining is not None:
            status = "warning" if cert.days_remaining <= 30 else "passed"
            version = display_tls_version(cert.tls_version)
            evidence = (f"Verified certificate · {cert.days_remaining} full days remaining"
                        + (f" · {version}" if version else ""))
    result = Finding(category="tls", name="Certificate validity", status=status,
                     evidence=evidence, why="Browsers rely on a trusted, current certificate for server identity.",
                     action="Check the certificate chain, hostname and automatic renewal.", reference=SOURCE)
    return cert, result


# Negotiated names reported by ssl sessions use the compact spelling
# ("TLSv1.3"); users expect "TLS 1.3".
DISPLAY = {"TLSv1": "TLS 1.0", "TLSv1.1": "TLS 1.1",
           "TLSv1.2": "TLS 1.2", "TLSv1.3": "TLS 1.3"}


def display_tls_version(value):
    """Human spelling of the negotiated TLS version, or None."""
    return DISPLAY.get(value or "")


def tls_session_finding(cert, https):
    """Report the single TLS version this verified session negotiated.

    Owner decision (2026-12-22): WebGuard does not probe which other
    versions a server accepts. A well-secured site can negotiate
    TLS 1.3 while still accepting TLS 1.0/1.1 for old clients, and
    warning about that compatibility misled users. So the report shows
    only the current version actually used. If that session itself is
    legacy (TLS 1.0/1.1), it is still flagged, because the connection
    WebGuard made really was weak.
    """
    version = display_tls_version(cert.tls_version) if cert else None
    if not https:
        status, evidence = "not_applicable", "Plain HTTP response; no TLS session"
    elif version in {"TLS 1.2", "TLS 1.3"}:
        status = "passed"
        evidence = f"{version} negotiated for this connection"
    elif version in {"TLS 1.0", "TLS 1.1"}:
        status = "attention"
        evidence = (f"{version} negotiated for this connection; "
                    "this version is deprecated (RFC 8996)")
    else:
        status, evidence = "unavailable", "Negotiated TLS version unavailable"
    return Finding(
        category="tls", name="TLS version", status=status, evidence=evidence,
        why="The negotiated version is the encryption protocol this "
            "connection actually used. WebGuard reports that one current "
            "version and makes no claim about other versions.",
        action="Keep TLS 1.2 or 1.3 enabled for modern clients. If this "
               "session negotiated TLS 1.0 or 1.1, upgrade the server "
               "configuration and re-check.",
        reference="https://www.rfc-editor.org/rfc/rfc8996")
