"""Parse internet exposure data: Shodan InternetDB, HTTP/HTTPS probe results and public DNS names.

Three kinds of data, each normalised into plain dict records (stored as JSON, see ``models.ExposureImport``):

* ``internetdb`` - what the internet sees on our public addresses, from the Shodan InternetDB API
  (``https://internetdb.shodan.io/<ip>``): one record per IP with ``ports``, ``hostnames``, ``cpes``,
  ``tags`` and ``vulns``. A single response, a JSON array of responses or NDJSON.
* ``scan`` - HTTP / HTTPS probes against public ``ip:port`` *without a host name*: ``probe`` is
  ``no-host`` (no ``Host`` header, TLS without SNI) or ``ip-host`` (``Host: <ip>``). Fields: ``ip``,
  ``port``, ``scheme``, ``probe``, ``status``, ``server``, ``title``, ``location``, ``tls_names`` (names in
  the certificate the server presents), ``error``. Formats: the output of ``scripts/exposure_scan.py``
  (NDJSON / JSON / CSV with those fields), ProjectDiscovery ``httpx -json`` and ``nmap -oX`` with the
  ``http-title`` / ``ssl-cert`` scripts.
* ``dns`` - public DNS names, from DNSDumpster (``api.dnsdumpster.com/domain/<domain>`` JSON) or a CSV /
  text list (``host,ip[,type]``). Records: ``fqdn``, ``type`` (a / mx / ns / cname), ``ips``, ``ptr``,
  ``banners`` (what DNSDumpster saw on http / https), ``asn``.

All functions are pure: text in, ``(records, warnings, format)`` out. :class:`ExposureError` for input
that is none of the supported formats.
"""

from __future__ import annotations

import csv
import io
import ipaddress
import json
import re
import xml.etree.ElementTree as ET
from typing import Any

from ..services.fqdn import clean_fqdn
from .rulesets.nsx import load_documents

KINDS = ("internetdb", "scan", "dns")
KIND_LABELS = {"internetdb": "Shodan InternetDB", "scan": "HTTP/HTTPS scan without host name",
               "dns": "Public DNS names (DNSDumpster)"}
KIND_ALIASES = {"shodan": "internetdb", "idb": "internetdb", "probe": "scan", "httpx": "scan", "nmap": "scan",
                "dnsdumpster": "dns", "names": "dns", "public-dns": "dns"}
MAX_RECORDS = 200_000


class ExposureError(ValueError):
    """The payload is not exposure data of the requested / any supported kind."""


def normalize_kind(kind: str | None) -> str:
    k = (kind or "auto").strip().lower()
    return KIND_ALIASES.get(k, k)


# --------------------------------------------------------------------------- helpers
def clean_ip(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip().strip("[]")
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return None


def to_port(value: Any) -> int | None:
    try:
        p = int(str(value).strip())
    except (TypeError, ValueError):
        return None
    return p if 0 < p <= 65535 else None


def to_status(value: Any) -> int | None:
    try:
        s = int(str(value).strip())
    except (TypeError, ValueError):
        return None
    return s if 100 <= s <= 599 else None


def _strs(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [x.strip() for x in re.split(r"[,;\s]+", value) if x.strip()]
    if isinstance(value, (list, tuple, set)):
        return [str(x).strip() for x in value if x is not None and str(x).strip()]
    return [str(value)]


def _names(values: Any) -> list[str]:
    out: list[str] = []
    for v in _strs(values):
        wild = v.startswith("*.")
        n = clean_fqdn(v[2:] if wild else v)
        if n:
            n = "*." + n if wild else n
            if n not in out:
                out.append(n)
    return out


def _text(value: Any, limit: int = 300) -> str | None:
    if value is None:
        return None
    t = " ".join(str(value).split())
    return t[:limit] or None


def _docs(text: str) -> list[Any] | None:
    if text.lstrip()[:1] not in ("{", "["):
        return None
    try:
        docs = load_documents(text)
    except (ValueError, RecursionError):
        return None
    out: list[Any] = []
    for d in docs:
        if isinstance(d, list):
            out.extend(d)
        else:
            out.append(d)
    return out


def _csv_rows(text: str) -> list[dict[str, str]]:
    sample = text[:4096]
    try:
        dialect = csv.Sniffer().sniff(sample, delimiters=",;\t")
    except csv.Error:
        dialect = csv.excel
    reader = csv.DictReader(io.StringIO(text), dialect=dialect)
    return [{(k or "").strip().lower().replace(" ", "_").replace("-", "_"): (v or "").strip()
             for k, v in row.items() if k is not None and not isinstance(v, list)} for row in reader]


# --------------------------------------------------------------------------- detection
def detect_kind(text: str) -> str | None:
    head = text[:200_000].lstrip()
    if head.startswith("<"):
        return "scan" if "<nmaprun" in head[:5000] else None
    docs = _docs(text) if head[:1] in ("{", "[") else None
    if docs is not None:
        for d in docs[:50]:
            if not isinstance(d, dict):
                continue
            if "total_a_recs" in d or (isinstance(d.get("a"), list) and ("ns" in d or "mx" in d)):
                return "dns"
            if "ip" in d and ("cpes" in d or "vulns" in d or ("ports" in d and "hostnames" in d)):
                return "internetdb"
            if any(k in d for k in ("status_code", "status-code", "probe", "webserver", "tls_names")) or \
                    ("url" in d and ("input" in d or "host" in d)):
                return "scan"
            if isinstance(d.get("results"), list):
                return detect_kind(json.dumps(d["results"][:20]))
        return None
    first = head.splitlines()[0].lower() if head else ""
    if "," in first or ";" in first or "\t" in first:
        cols = {c.strip().strip('"') for c in re.split(r"[,;\t]", first)}
        if cols & {"status", "status_code", "probe", "scheme"} and cols & {"ip", "host", "address"}:
            return "scan"
        if cols & {"ports"} and cols & {"ip"}:
            return "internetdb"
        if cols & {"host", "hostname", "fqdn", "name", "domain", "subdomain"}:
            return "dns"
    return "dns" if _looks_like_name_list(head) else None


def _looks_like_name_list(text: str) -> bool:
    lines = [ln.strip() for ln in text.splitlines()[:50] if ln.strip() and not ln.lstrip().startswith("#")]
    return bool(lines) and all(clean_fqdn(re.split(r"[\s,;]+", ln)[0]) for ln in lines)


# --------------------------------------------------------------------------- InternetDB
def parse_internetdb(text: str) -> tuple[list[dict], list[str], str]:
    warnings: list[str] = []
    docs = _docs(text)
    fmt = "json"
    if docs is None:
        rows = _csv_rows(text)
        if not rows or "ip" not in rows[0]:
            raise ExposureError("InternetDB data must be the JSON returned by internetdb.shodan.io (one object, "
                                "an array or NDJSON) or a CSV with ip and ports columns")
        docs = [dict(r) for r in rows]
        fmt = "csv"
    by_ip: dict[str, dict] = {}
    for d in docs:
        if isinstance(d, dict) and isinstance(d.get("results"), list):
            docs.extend(d["results"])
            continue
        if not isinstance(d, dict):
            continue
        if "ip" not in d:
            if d.get("detail"):  # {"detail": "No information available"}
                continue
            warnings.append("record without ip skipped")
            continue
        ip = clean_ip(d.get("ip"))
        if ip is None:
            warnings.append(f"invalid ip {str(d.get('ip'))[:60]!r} skipped")
            continue
        r = by_ip.setdefault(ip, {"ip": ip, "ports": [], "hostnames": [], "cpes": [], "tags": [], "vulns": []})
        for p in _strs(d.get("ports")) if not isinstance(d.get("ports"), list) else d.get("ports"):
            port = to_port(p)
            if port and port not in r["ports"]:
                r["ports"].append(port)
        for h in _names(d.get("hostnames")):
            if h not in r["hostnames"]:
                r["hostnames"].append(h)
        for key in ("cpes", "tags", "vulns"):
            for v in _strs(d.get(key)) if not isinstance(d.get(key), list) else [str(x) for x in d.get(key) or []]:
                v = v.strip()[:200]
                if v and v not in r[key]:
                    r[key].append(v)
        if len(by_ip) > MAX_RECORDS:
            raise ExposureError(f"more than {MAX_RECORDS} addresses")
    for r in by_ip.values():
        r["ports"].sort()
    if not by_ip:
        raise ExposureError("no InternetDB records with an ip found")
    return list(by_ip.values()), warnings, fmt


# --------------------------------------------------------------------------- scan results
def _probe(value: Any, default: str = "unknown") -> str:
    v = str(value or "").strip().lower().replace("_", "-")
    if v in ("no-host", "nohost", "none", "without-host", "no-sni", "empty"):
        return "no-host"
    if v in ("ip-host", "ip", "host-ip", "ip-address"):
        return "ip-host"
    return default


def _scan_record(ip: str, port: int, scheme: str | None, probe: str, status: int | None, server: Any = None,
                 title: Any = None, location: Any = None, tls_names: Any = None, error: Any = None) -> dict:
    scheme = (scheme or "").lower() or ("https" if port in (443, 8443, 9443, 4443) else "http")
    if scheme not in ("http", "https"):
        scheme = "https" if scheme in ("ssl", "tls", "ssl/http") else "http"
    return {"ip": ip, "port": port, "scheme": scheme, "probe": probe, "status": status, "server": _text(server, 120),
            "title": _text(title, 200), "location": _text(location, 300), "tls_names": _names(tls_names),
            "error": _text(error, 200)}


def _split_url(url: str) -> tuple[str | None, str | None, int | None]:
    m = re.match(r"^(https?)://(\[[^\]]+\]|[^/:]+)(?::(\d+))?", url.strip(), re.IGNORECASE)
    if not m:
        return None, None, None
    scheme = m.group(1).lower()
    port = to_port(m.group(3)) or (443 if scheme == "https" else 80)
    return scheme, m.group(2).strip("[]"), port


def _from_json_scan(d: dict) -> dict | None:
    # httpx -json (ProjectDiscovery): url, input, host, port, scheme, status_code, title, webserver, location, tls
    url = str(d.get("url") or "")
    scheme, url_host, url_port = _split_url(url) if url else (None, None, None)
    ip = clean_ip(d.get("ip")) or clean_ip(d.get("address")) or clean_ip(url_host) or clean_ip(d.get("host")) \
        or clean_ip(d.get("input"))
    if ip is None:
        a = d.get("a")
        ip = clean_ip(a[0]) if isinstance(a, list) and a else None
    port = to_port(d.get("port")) or url_port
    if ip is None or port is None:
        return None
    tls = d.get("tls") if isinstance(d.get("tls"), dict) else {}
    names = _strs(d.get("tls_names")) + _strs(tls.get("subject_cn")) + _strs(tls.get("subject_an"))
    is_httpx = "url" in d and ("input" in d or "webserver" in d or "status_code" in d)
    default_probe = "ip-host" if is_httpx and clean_ip(url_host) else "unknown"
    status = to_status(d.get("status") if d.get("status") is not None else d.get("status_code", d.get("status-code")))
    error = d.get("error") or (d.get("failed") and "failed") or None
    return _scan_record(ip, port, d.get("scheme") or scheme, _probe(d.get("probe"), default_probe), status,
                        d.get("server") or d.get("webserver"), d.get("title"), d.get("location"), names, error)


def _nmap(text: str, warnings: list[str]) -> list[dict]:
    if re.search(r"<!ENTITY", text, re.IGNORECASE):
        raise ExposureError("XML with ENTITY declarations is not accepted")
    text = re.sub(r"<!DOCTYPE\s+nmaprun\s*>", "", text, flags=re.IGNORECASE)
    if re.search(r"<!DOCTYPE", text, re.IGNORECASE):
        raise ExposureError("XML with DOCTYPE declarations is not accepted")
    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        raise ExposureError(f"invalid nmap XML: {exc}") from exc
    out: list[dict] = []
    for host in root.iter("host"):
        ip = None
        for a in host.findall("address"):
            if a.get("addrtype") in ("ipv4", "ipv6"):
                ip = clean_ip(a.get("addr"))
                break
        if ip is None:
            continue
        for p in host.iter("port"):
            state = p.find("state")
            if state is None or state.get("state") != "open":
                continue
            port = to_port(p.get("portid"))
            svc = p.find("service")
            name = (svc.get("name") if svc is not None else "") or ""
            tunnel = (svc.get("tunnel") if svc is not None else "") or ""
            scripts = {s.get("id"): s for s in p.findall("script")}
            web = "http" in name or name in ("ssl", "https") or "http-title" in scripts
            if not port or not web:
                continue
            scheme = "https" if tunnel == "ssl" or name in ("https", "ssl", "https-alt") or "ssl-cert" in scripts \
                else "http"
            title = server = location = None
            status = None
            ht = scripts.get("http-title")
            if ht is not None:
                out_text = ht.get("output") or ""
                elem = ht.find("elem[@key='title']")
                title = elem.text if elem is not None else out_text
                red = ht.find("elem[@key='redirect_url']")
                location = red.text if red is not None else None
                if "Did not follow redirect to" in out_text:
                    location = location or out_text.split("redirect to", 1)[1].strip()
                    status = 302
                elif "Site doesn't have a title" in out_text or elem is not None:
                    status = 200
                    title = None if "doesn't have a title" in out_text else title
            hdr = scripts.get("http-server-header")
            if hdr is not None:
                server = hdr.get("output")
            elif svc is not None and svc.get("product"):
                server = " ".join(x for x in (svc.get("product"), svc.get("version")) if x)
            names: list[str] = []
            sc = scripts.get("ssl-cert")
            if sc is not None:
                for t in sc.iter("table"):
                    if t.get("key") == "subject":
                        for e in t.findall("elem"):
                            if e.get("key") == "commonName" and e.text:
                                names.append(e.text)
                m = re.search(r"Subject Alternative Name:\s*(.+)", sc.get("output") or "")
                if m:
                    names += [x.split(":", 1)[1] for x in m.group(1).split(",") if x.strip().startswith("DNS:")]
                m = re.search(r"Subject: commonName=([^/\s]+)", sc.get("output") or "")
                if m:
                    names.append(m.group(1))
            out.append(_scan_record(ip, port, scheme, "ip-host", status, server, title, location, names))
    if not out:
        warnings.append("no open HTTP / HTTPS ports in the nmap XML (run nmap with -sV --script http-title,ssl-cert)")
    return out


def parse_scan(text: str) -> tuple[list[dict], list[str], str]:
    warnings: list[str] = []
    head = text.lstrip()
    if head.startswith("<"):
        recs, fmt = _nmap(text, warnings), "nmap"
    else:
        docs = _docs(text)
        recs = []
        if docs is not None:
            fmt = "json"
            for d in docs:
                if isinstance(d, dict) and isinstance(d.get("results"), list):
                    docs.extend(d["results"])
                    continue
                r = _from_json_scan(d) if isinstance(d, dict) else None
                if r is None:
                    warnings.append("record without ip and port skipped")
                    continue
                if "url" in d and "input" in d:
                    fmt = "httpx"
                recs.append(r)
        else:
            fmt = "csv"
            for row in _csv_rows(text):
                r = _from_json_scan({**row, "tls_names": row.get("tls_names") or row.get("cert_names")})
                if r is None:
                    warnings.append("row without ip and port skipped")
                    continue
                recs.append(r)
    if len(recs) > MAX_RECORDS:
        raise ExposureError(f"more than {MAX_RECORDS} scan results")
    if not recs and not warnings:
        raise ExposureError("no scan results found")
    # one result per (ip, port, scheme, probe): the last one wins
    dedup: dict[tuple, dict] = {}
    for r in recs:
        dedup[(r["ip"], r["port"], r["scheme"], r["probe"])] = r
    if len(warnings) > 50:
        warnings = warnings[:50] + [f"... {len(warnings) - 50} more"]
    return list(dedup.values()), warnings, fmt


# --------------------------------------------------------------------------- public DNS names
def _banners(ipinfo: dict) -> dict[str, Any]:
    b = ipinfo.get("banners") if isinstance(ipinfo.get("banners"), dict) else {}
    out: dict[str, Any] = {}
    for scheme in ("http", "https"):
        x = b.get(scheme)
        if isinstance(x, dict) and any(x.get(k) for k in ("server", "title", "cn", "alt_n", "apps")):
            out[scheme] = {"server": _text(x.get("server"), 120), "title": _text(x.get("title"), 200),
                           "apps": _strs(x.get("apps"))[:10],
                           "names": _names(_strs(x.get("cn")) + _strs(x.get("alt_n")))}
    return out


def parse_dns(text: str) -> tuple[list[dict], list[str], str]:
    warnings: list[str] = []
    by: dict[tuple[str, str], dict] = {}

    def add(name: Any, rtype: str, ips: list[str], ptr: Any = None, banners: dict | None = None,
            asn: Any = None, target: Any = None):
        fqdn = clean_fqdn(name)
        if fqdn is None:
            if name:
                warnings.append(f"not a host name: {str(name)[:80]!r}")
            return
        r = by.setdefault((fqdn, rtype), {"fqdn": fqdn, "type": rtype, "ips": [], "ptr": None, "banners": {},
                                          "asn": None, "target": None})
        for ip in ips:
            if ip and ip not in r["ips"]:
                r["ips"].append(ip)
        r["ptr"] = r["ptr"] or _text(ptr, 255)
        r["asn"] = r["asn"] or _text(asn, 120)
        r["target"] = r["target"] or clean_fqdn(target)
        for k, v in (banners or {}).items():
            r["banners"].setdefault(k, v)

    docs = _docs(text)
    fmt = "dnsdumpster"
    if docs is not None:
        for d in docs:
            if not isinstance(d, dict):
                continue
            if d.get("error"):
                warnings.append(f"DNSDumpster error: {str(d['error'])[:200]}")
            found = False
            for rtype in ("a", "aaaa", "mx", "ns", "cname"):
                for entry in d.get(rtype) or []:
                    found = True
                    if isinstance(entry, str):  # "host ip" or a bare name
                        parts = entry.split()
                        add(parts[0], "a" if rtype == "aaaa" else rtype, [x for x in map(clean_ip, parts[1:]) if x])
                        continue
                    if not isinstance(entry, dict):
                        continue
                    infos = entry.get("ips") if isinstance(entry.get("ips"), list) else []
                    ips, ptr, banners, asn = [], None, {}, None
                    for info in infos:
                        if isinstance(info, str):
                            ip = clean_ip(info)
                            if ip:
                                ips.append(ip)
                            continue
                        if not isinstance(info, dict):
                            continue
                        ip = clean_ip(info.get("ip"))
                        if ip:
                            ips.append(ip)
                        ptr = ptr or info.get("ptr")
                        asn = asn or info.get("asn_name") or info.get("asn")
                        banners = banners or _banners(info)
                    if not infos and entry.get("ip"):
                        ip = clean_ip(entry.get("ip"))
                        ips = [ip] if ip else []
                    add(entry.get("host") or entry.get("name") or entry.get("domain"),
                        "a" if rtype == "aaaa" else rtype, ips, ptr, banners, asn,
                        entry.get("target") or entry.get("cname") or entry.get("value"))
            if not found and (d.get("host") or d.get("fqdn") or d.get("name")):  # a plain list of {host, ip}
                add(d.get("host") or d.get("fqdn") or d.get("name"), (d.get("type") or "a").lower(),
                    [x for x in map(clean_ip, _strs(d.get("ips") or d.get("ip"))) if x])
                fmt = "json"
    else:
        lines = [ln for ln in text.splitlines() if ln.strip() and not ln.lstrip().startswith("#")]
        first = lines[0].lower() if lines else ""
        if re.search(r"\b(host|hostname|fqdn|name|domain|subdomain)\b", first) and re.search(r"[,;\t]", first):
            fmt = "csv"
            for row in _csv_rows(text):
                name = row.get("host") or row.get("hostname") or row.get("fqdn") or row.get("name") \
                    or row.get("subdomain") or row.get("domain")
                rtype = (row.get("type") or row.get("record_type") or "a").lower()
                rtype = {"aaaa": "a", "host": "a", "dns": "ns", "mail": "mx"}.get(rtype, rtype)
                ips = [x for x in map(clean_ip, _strs(row.get("ip") or row.get("ips") or row.get("address")
                                                     or row.get("ip_address"))) if x]
                add(name, rtype if rtype in ("a", "mx", "ns", "cname", "txt") else "a", ips, row.get("ptr")
                    or row.get("reverse_dns"), None, row.get("asn") or row.get("asn_name") or row.get("netblock"))
        else:
            fmt = "text"
            for ln in lines:
                parts = [p for p in re.split(r"[\s,;]+", ln.strip()) if p]
                if not parts:
                    continue
                add(parts[0], "a", [x for x in map(clean_ip, parts[1:]) if x])
    by.pop(("", ""), None)
    recs = [r for r in by.values() if r["type"] != "txt"]
    if not recs:
        raise ExposureError("no host names found; expected DNSDumpster API JSON, a CSV with a host column or a list "
                            "of names")
    if len(recs) > MAX_RECORDS:
        raise ExposureError(f"more than {MAX_RECORDS} names")
    if len(warnings) > 50:
        warnings = warnings[:50] + [f"... {len(warnings) - 50} more"]
    return recs, warnings, fmt


PARSERS = {"internetdb": parse_internetdb, "scan": parse_scan, "dns": parse_dns}


def parse_exposure(text: str, kind: str = "auto") -> tuple[str, list[dict], list[str], str]:
    """``(kind, records, warnings, format)``."""
    kind = normalize_kind(kind)
    if kind in ("", "auto"):
        detected = detect_kind(text)
        if detected is None:
            raise ExposureError("could not detect the data format; pass kind= one of " + ", ".join(KINDS))
        kind = detected
    if kind not in KINDS:
        raise ExposureError(f"unknown kind {kind!r}; expected auto or one of {', '.join(KINDS)}")
    try:
        recs, warnings, fmt = PARSERS[kind](text)
    except ExposureError:
        raise
    except Exception as exc:  # never crash the caller with a traceback on malformed input
        raise ExposureError(f"cannot parse {kind} data: {exc}") from exc
    return kind, recs, warnings, fmt
