"""One URL policy for both initial targets and redirect destinations."""
import re
from ipaddress import ip_address, ip_network
from urllib.parse import urlsplit

import httpx


class Rejected(Exception):
    """Only fixed messages may cross the service boundary."""


# Include special-use ranges whose classification varies across Python versions.
EXCLUDED = tuple(ip_network(block) for block in (
    "0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.88.99.0/24",
    "168.63.129.16/32", "2001::/23", "2002::/16", "3fff::/20",
))
PUBLIC_V6 = ip_network("2000::/3")
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


def public_address(value: str) -> str:
    try:
        address = ip_address(value)
    except ValueError:
        raise Rejected("Invalid address from resolver.") from None
    if ("%" in value or not address.is_global or address.is_multicast
            or address.is_reserved or address.is_loopback or address.is_link_local
            or (address.version == 6 and address not in PUBLIC_V6)
            or any(address in network for network in EXCLUDED)):
        raise Rejected("Restricted network destination.")
    return str(address)


def clean_text(value: str):
    if not value or len(value) > 2048 or "\\" in value or any(
        c.isspace() or not c.isprintable() for c in value
    ):
        raise Rejected("Invalid website address.")


def target(value: str) -> httpx.URL:
    clean_text(value)
    if "://" not in value:
        value = "https://" + value
    try:
        parsed = urlsplit(value)
        scheme = parsed.scheme
        if scheme not in ("http", "https"):
            raise Rejected("Only HTTP and HTTPS are supported.")
        host = parsed.hostname or ""
        port = 443 if scheme == "https" else 80
        if parsed.netloc.lower() not in (host, f"{host}:{port}"):
            raise Rejected("Remove credentials and nonstandard ports.")
        labels = host.split(".")
        if (not host.isascii() or len(host) > 253 or len(labels) < 2
                or not all(LABEL.fullmatch(label) for label in labels)
                or not re.fullmatch(r"[a-z]{2,63}|xn--[a-z0-9-]+", labels[-1])
                or labels[-1] in {"local", "localhost", "internal", "lan", "home", "onion"}
                or host == "home.arpa" or host.endswith(".home.arpa")):
            raise Rejected("Enter a public domain name.")
        url = httpx.URL(value).copy_with(fragment=None)
        if url.host != host or url.scheme != scheme or len(str(url)) > 2048:
            raise Rejected("Invalid website address.")
        return url
    except (ValueError, httpx.InvalidURL, UnicodeError):
        raise Rejected("Invalid website address.") from None
