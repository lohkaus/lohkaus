"""FQDN helpers shared by import and the egress view: normalisation and pattern matching."""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit

_LABEL = re.compile(r"^(?!-)[a-z0-9_-]{1,63}(?<!-)$")


def _is_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text.strip("[]"))
        return True
    except ValueError:
        return False


def clean_fqdn(value: object) -> str | None:
    """Lowercase host name without scheme, port, path or trailing dot; None if not a host name.

    IP addresses are not names and return None. Wildcards are not allowed here (see ``clean_pattern``).
    """
    if value is None:
        return None
    text = str(value).strip().strip('"').lower()
    if not text:
        return None
    if "://" in text:
        return host_from_url(text)
    text = text.split("/", 1)[0]
    if text.startswith("["):  # [v6]:port
        return None
    if text.count(":") == 1:
        text = text.split(":", 1)[0]
    text = text.rstrip(".")
    if not text or len(text) > 253 or _is_ip(text) or "." not in text:
        return None
    try:
        text = text.encode("idna").decode("ascii") if not text.isascii() else text
    except UnicodeError:
        return None
    labels = text.split(".")
    if not all(_LABEL.match(label) for label in labels):
        return None
    return text


def host_from_url(value: object) -> str | None:
    """Host of a URL (``https://a.b/c``, ``a.b:443``, ``a.b/c``); None if it has no host name."""
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    if "://" not in text:
        text = "http://" + text
    try:
        host = urlsplit(text).hostname
    except ValueError:
        return None
    return clean_fqdn(host) if host else None


def port_from_url(value: object) -> int | None:
    """Explicit port of a URL, else 443 for https and 80 for http; None when unknown."""
    if not value:
        return None
    text = str(value).strip()
    try:
        parts = urlsplit(text if "://" in text else "//" + text)
        if parts.port:
            return parts.port
    except ValueError:
        return None
    return {"https": 443, "http": 80}.get((parts.scheme or "").lower())


CATEGORY_PREFIX = "category:"
_CATEGORY_NAME = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")


def clean_pattern(value: object) -> str:
    """Validate an allowlist pattern: FQDN, ``*.domain``, ``*``, ``category:<name>`` or an IP / CIDR.
    Raises ValueError."""
    text = str(value or "").strip().lower().rstrip(".")
    if text in ("*", "any"):
        return "*"
    if text.startswith(CATEGORY_PREFIX):
        name = text[len(CATEGORY_PREFIX):].strip().replace(" ", "-")
        if not _CATEGORY_NAME.match(name):
            raise ValueError(f"invalid category name in {value!r}")
        return CATEGORY_PREFIX + name
    if text.startswith("*."):
        base = clean_fqdn(text[2:])
        if not base:
            raise ValueError(f"invalid wildcard pattern: {value!r}")
        return "*." + base
    try:
        return str(ipaddress.ip_network(text, strict=False))
    except ValueError:
        pass
    name = clean_fqdn(text)
    if not name:
        raise ValueError(f"invalid pattern: {value!r} (use host.example.com, *.example.com, * or an IP/CIDR)")
    return name


def pattern_kind(pattern: str) -> str:
    """``any`` | ``category`` | ``wildcard`` | ``fqdn`` | ``ip``."""
    if pattern == "*":
        return "any"
    if pattern.startswith(CATEGORY_PREFIX):
        return "category"
    if pattern.startswith("*."):
        return "wildcard"
    return "fqdn" if clean_fqdn(pattern) == pattern else "ip"


def pattern_matches(pattern: str, fqdn: str | None, ip: str | None, category: str | None = None) -> bool:
    kind = pattern_kind(pattern)
    if kind == "any":
        return True
    if kind == "category":
        return category is not None and pattern[len(CATEGORY_PREFIX):] == category
    if kind == "wildcard":
        return bool(fqdn) and fqdn.endswith(pattern[1:])
    if kind == "fqdn":
        return fqdn == pattern
    if not ip:
        return False
    try:
        return ipaddress.ip_address(ip) in ipaddress.ip_network(pattern, strict=False)
    except ValueError:
        return False


def base_domain(fqdn: str) -> str:
    """Approximate registrable domain (last two labels, three for ``co.uk``-style suffixes)."""
    labels = fqdn.split(".")
    if len(labels) >= 3 and len(labels[-1]) == 2 and labels[-2] in ("co", "com", "org", "net", "gov", "ac", "edu"):
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def parse_ports(text: object) -> list[int]:
    """``"443, 8443"`` -> [443, 8443]; empty -> [] (= any port). Raises ValueError."""
    out: list[int] = []
    for part in re.split(r"[,\s]+", str(text or "").strip()):
        if not part:
            continue
        if not part.isdigit() or not 0 < int(part) <= 65535:
            raise ValueError(f"invalid port: {part!r}")
        if int(part) not in out:
            out.append(int(part))
    return out
