"""Shared helpers: normalisation, timestamps, key=value parsing."""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timedelta, timezone
from typing import Dict, Optional

PROTOCOL_NUMBERS = {
    0: "hopopt", 1: "icmp", 2: "igmp", 4: "ipip", 6: "tcp", 17: "udp", 41: "ipv6", 47: "gre",
    50: "esp", 51: "ah", 58: "ipv6-icmp", 88: "eigrp", 89: "ospf", 103: "pim", 112: "vrrp", 132: "sctp",
}
PROTOCOL_ALIASES = {"icmp6": "ipv6-icmp", "icmpv6": "ipv6-icmp", "ipv6icmp": "ipv6-icmp", "tcp6": "tcp", "udp6": "udp",
                    # application-layer names some logs put in the protocol field (Azure application rules)
                    "http": "tcp", "https": "tcp", "mssql": "tcp"}

# Small well-known service table, used when a log only carries a service name.
SERVICE_PORTS = {
    "ftp": 21, "ssh": 22, "telnet": 23, "smtp": 25, "domain": 53, "dns": 53, "http": 80, "www": 80,
    "kerberos": 88, "pop3": 110, "ntp": 123, "netbios-ns": 137, "netbios-ssn": 139, "imap": 143,
    "snmp": 161, "snmptrap": 162, "ldap": 389, "https": 443, "smb": 445, "microsoft-ds": 445,
    "syslog": 514, "ldaps": 636, "imaps": 993, "pop3s": 995, "mssql": 1433, "ms-sql-s": 1433,
    "oracle": 1521, "sqlnet": 1521, "nfs": 2049, "mysql": 3306, "rdp": 3389, "postgres": 5432,
    "postgresql": 5432, "http-alt": 8080, "https-alt": 8443, "bootps": 67, "bootpc": 68, "tftp": 69,
}

ALLOW_WORDS = {
    "allow", "allowed", "accept", "accepted", "permit", "permitted", "pass", "passed", "built", "close",
    "closed", "timeout", "server-rst", "client-rst", "end", "teardown", "success", "trust", "fastpath",
}
DENY_WORDS = {
    "deny", "denied", "drop", "dropped", "drop-icmp", "drop-all-packets", "reject", "rejected", "block",
    "blocked", "reset-both", "reset-client", "reset-server", "discard", "discarded", "refused", "ip-conn",
    "teardown-denied", "prevent", "prevented",
}


def normalize_action(value) -> str:
    """Map a vendor action word to allow / deny / unknown."""
    if value is None:
        return "unknown"
    text = str(value).strip().lower().replace("_", "-")
    if not text:
        return "unknown"
    if text in ALLOW_WORDS:
        return "allow"
    if text in DENY_WORDS:
        return "deny"
    if text.startswith(("deny", "drop", "reject", "block", "reset", "discard")):
        return "deny"
    if text.startswith(("allow", "accept", "permit", "pass")):
        return "allow"
    return "unknown"


def normalize_protocol(value) -> Optional[str]:
    if value is None:
        return None
    text = str(value).strip().lower()
    if not text:
        return None
    if text.isdigit():
        return PROTOCOL_NUMBERS.get(int(text), str(int(text)))
    return PROTOCOL_ALIASES.get(text, text)


def to_int(value) -> Optional[int]:
    if value is None:
        return None
    if isinstance(value, int):
        return value
    text = str(value).strip().strip('"')
    if not text or text in ("-", "N/A", "n/a", "none", "None"):
        return None
    try:
        return int(text)
    except ValueError:
        try:
            return int(float(text))
        except ValueError:
            return None


def port_value(value) -> Optional[int]:
    """Port from a number or a well-known service name."""
    n = to_int(value)
    if n is not None:
        return n if 0 <= n <= 65535 else None
    if value is None:
        return None
    name = str(value).strip().lower()
    if "/" in name:  # "tcp/443" or "443/tcp"
        for part in name.split("/"):
            if part.isdigit():
                return int(part)
            if part in SERVICE_PORTS:
                return SERVICE_PORTS[part]
    return SERVICE_PORTS.get(name)


def clean_ip(value) -> Optional[str]:
    """Canonical IP text, or None if the value is not an IP address."""
    if value is None:
        return None
    text = str(value).strip().strip('"')
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    if "%" in text:
        text = text.split("%", 1)[0]
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return None


_LABEL_RE = re.compile(r"^(?!-)[a-z0-9_-]{1,63}(?<!-)$")


def clean_fqdn(value) -> Optional[str]:
    """Lowercase host name (no scheme, port, path, trailing dot); None for IPs and non-names.

    Accepts URLs too (``https://a.example.com/x`` -> ``a.example.com``). Same rules as the
    server's ``netflowviz.services.fqdn.clean_fqdn``.
    """
    if value is None:
        return None
    text = str(value).strip().strip('"').lower()
    if not text or text in ("-", "n/a", "none", "unknown"):
        return None
    if "://" in text:
        text = text.split("://", 1)[1]
    text = text.split("/", 1)[0].split("?", 1)[0]
    if "@" in text:
        text = text.rsplit("@", 1)[1]
    if text.startswith("["):
        return None
    if text.count(":") == 1:
        text = text.split(":", 1)[0]
    text = text.rstrip(".")
    if not text or len(text) > 253 or "." not in text or clean_ip(text):
        return None
    if not text.isascii():
        try:
            text = text.encode("idna").decode("ascii")
        except UnicodeError:
            return None
    if not all(_LABEL_RE.match(label) for label in text.split(".")):
        return None
    return text


def url_port(value) -> Optional[int]:
    """Explicit port of a URL / ``host:port``, else 443 for https:// and 80 for http://."""
    if not value:
        return None
    text = str(value).strip()
    scheme = text.split("://", 1)[0].lower() if "://" in text else ""
    hostport = (text.split("://", 1)[1] if scheme else text).split("/", 1)[0].rsplit("@", 1)[-1]
    if not hostport.startswith("[") and hostport.count(":") == 1:
        port = to_int(hostport.split(":", 1)[1])
        if port and 0 < port <= 65535:
            return port
    return {"https": 443, "http": 80}.get(scheme)


def empty_to_none(value) -> Optional[str]:
    if value is None:
        return None
    text = str(value).strip()
    if text in ("", "-", "N/A", "n/a", "None", "none", "any"):
        return None
    return text


# --------------------------------------------------------------------------- time

def parse_tz(text: Optional[str]):
    """'UTC', 'local', '+02:00', '-0500' -> tzinfo (None = system local)."""
    if not text or text.upper() in ("UTC", "Z", "GMT"):
        return timezone.utc
    if text.lower() == "local":
        return datetime.now().astimezone().tzinfo
    m = re.fullmatch(r"([+-])(\d{1,2}):?(\d{2})?", text.strip())
    if not m:
        raise ValueError("invalid timezone %r (use UTC, local or +HH:MM)" % text)
    delta = timedelta(hours=int(m.group(2)), minutes=int(m.group(3) or 0))
    return timezone(-delta if m.group(1) == "-" else delta)


def to_utc(dt: Optional[datetime], assume_tz=timezone.utc) -> Optional[datetime]:
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=assume_tz)
    return dt.astimezone(timezone.utc)


def parse_epoch(value) -> Optional[datetime]:
    """Epoch in s / ms / us / ns (guessed from magnitude)."""
    try:
        n = float(str(value).strip())
    except (TypeError, ValueError):
        return None
    if n <= 0:
        return None
    while n > 1e11:  # ms, us, ns
        n /= 1000.0
    try:
        return datetime.fromtimestamp(n, tz=timezone.utc)
    except (OverflowError, OSError, ValueError):
        return None


_ISO_RE = re.compile(
    r"^(\d{4})[-/](\d{2})[-/](\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:[.,](\d{1,9}))?\s*(Z|[+-]\d{2}:?\d{2})?$"
)
MONTHS = {m: i for i, m in enumerate(
    ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"], 1)}
_BSD_RE = re.compile(
    r"^([A-Za-z]{3})\s+(\d{1,2})\s+(?:(\d{4})\s+)?(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,6}))?(?:\s+(\d{4}))?(?:\s+(UTC|GMT|Z))?$"
)


def _tz_from_text(text: Optional[str]):
    if not text:
        return None
    if text == "Z":
        return timezone.utc
    sign = -1 if text[0] == "-" else 1
    digits = text[1:].replace(":", "")
    return timezone(sign * timedelta(hours=int(digits[:2]), minutes=int(digits[2:4] or 0)))


def parse_timestamp(text, reference: Optional[datetime] = None) -> Optional[datetime]:
    """Parse ISO-8601 / 'YYYY/MM/DD hh:mm:ss' / BSD 'Mmm dd [yyyy] hh:mm:ss' / epoch.

    Returns a naive datetime when the text has no zone (caller applies --assume-tz).
    """
    if text is None:
        return None
    text = str(text).strip().strip('"')
    if not text:
        return None
    m = _ISO_RE.match(text)
    if m:
        frac = (m.group(7) or "0")[:6].ljust(6, "0")
        try:
            return datetime(int(m.group(1)), int(m.group(2)), int(m.group(3)), int(m.group(4)),
                            int(m.group(5)), int(m.group(6)), int(frac), tzinfo=_tz_from_text(m.group(8)))
        except ValueError:
            return None
    m = _BSD_RE.match(text)
    if m:
        month = MONTHS.get(m.group(1).lower())
        if not month:
            return None
        year = m.group(3) or m.group(8)
        frac = (m.group(7) or "0").ljust(6, "0")
        ref = reference or datetime.now()
        try:
            dt = datetime(int(year) if year else ref.year, month, int(m.group(2)), int(m.group(4)),
                          int(m.group(5)), int(m.group(6)), int(frac))
        except ValueError:
            return None
        if not year and dt - ref.replace(tzinfo=None) > timedelta(days=2):
            dt = dt.replace(year=dt.year - 1)  # "Dec 31" read in January
        if m.group(9):
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    if re.fullmatch(r"\d{9,19}(\.\d+)?", text):
        return parse_epoch(text)
    return None


def iso(dt: Optional[datetime]) -> Optional[str]:
    if dt is None:
        return None
    return dt.isoformat()


def parse_time_arg(text: str, now: Optional[datetime] = None) -> datetime:
    """--since/--until: ISO timestamp or relative '-2h', '30m', '1d', '90s'."""
    now = now or datetime.now(timezone.utc)
    m = re.fullmatch(r"-?(\d+)\s*([smhdw])", text.strip())
    if m:
        unit = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}[m.group(2)]
        return now - timedelta(seconds=int(m.group(1)) * unit)
    dt = parse_timestamp(text)
    if dt is None:
        try:
            dt = datetime.fromisoformat(text)
        except ValueError:
            raise ValueError("invalid time %r (ISO-8601 or relative like 2h, 30m, 1d)" % text)
    return to_utc(dt)


# --------------------------------------------------------------------------- key=value

_KV_RE = re.compile(
    r'(?:^|(?<=[\s,;|]))([A-Za-z_][\w.\-]*)=("(?:[^"\\]|\\.)*"|\'(?:[^\'\\]|\\.)*\'|[^\s,;|"]*)'
)


def parse_kv(text: str) -> Dict[str, str]:
    """Parse ``key=value key="quoted value" key='x'`` pairs (Fortinet, Check Point, generic)."""
    out: Dict[str, str] = {}
    for m in _KV_RE.finditer(text):
        value = m.group(2)
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1].replace('\\"', '"').replace("\\'", "'")
        out.setdefault(m.group(1), value)
    return out


_COLON_KV_RE = re.compile(r'([A-Za-z_][\w.\-]*):"((?:[^"\\]|\\.)*)"')


def parse_colon_kv(text: str) -> Dict[str, str]:
    """Parse Check Point Log Exporter syslog format ``key:"value"; key2:"value"``."""
    return {m.group(1): m.group(2).replace('\\"', '"') for m in _COLON_KV_RE.finditer(text)}
