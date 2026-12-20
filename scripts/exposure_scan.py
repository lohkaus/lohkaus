#!/usr/bin/env python3
"""Probe public HTTP / HTTPS ports *without a host name* and write results for the internet exposure view.

For every ``ip:port`` two requests are sent (standard library only):

* ``no-host`` - ``GET / HTTP/1.0`` without a ``Host`` header; for HTTPS the TLS handshake has no SNI;
* ``ip-host`` - ``GET / HTTP/1.1`` with ``Host: <ip>`` (what a browser sends for ``https://<ip>/``).

Each result records the status code, ``Server`` header, page title, redirect ``Location`` and, for HTTPS,
the names in the certificate the server presents without SNI. Certificates are not verified (the point is
to see what answers). Output is NDJSON for ``POST /api/v1/exposure/import?kind=scan``.

    python3 scripts/exposure_scan.py 94.237.10.0/28 203.0.113.7 -p 80,443,8080,8443 -o scan.ndjson
    python3 scripts/exposure_scan.py -f public-ips.txt --api-url http://netflowviz:8000 [--api-key KEY]

Only scan addresses you are allowed to scan.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import ipaddress
import json
import os
import re
import socket
import ssl
import sys
import tempfile
import urllib.request

HTTPS_PORTS = {443, 4443, 8443, 9443}
MAX_HOSTS = 4096
READ_LIMIT = 65536


def cert_names(der: bytes | None) -> list[str]:
    """CN and DNS SANs of a DER certificate (``cryptography`` if installed, else CPython's decoder)."""
    if not der:
        return []
    try:
        from cryptography import x509  # type: ignore
        from cryptography.x509.oid import NameOID  # type: ignore

        cert = x509.load_der_x509_certificate(der)
        names = [a.value for a in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)]
        try:
            names += cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(
                x509.DNSName)
        except x509.ExtensionNotFound:
            pass
        return list(dict.fromkeys(str(n) for n in names))
    except ImportError:
        pass
    except Exception:  # noqa: BLE001 - unparsable certificate
        return []
    decode = getattr(getattr(ssl, "_ssl", None), "_test_decode_cert", None)
    if decode is None:
        return []
    fd, path = tempfile.mkstemp(suffix=".pem")
    try:
        with os.fdopen(fd, "w") as fh:
            fh.write(ssl.DER_cert_to_PEM_cert(der))
        info = decode(path)
    except Exception:  # noqa: BLE001
        return []
    finally:
        os.unlink(path)
    names = [v for rdn in info.get("subject", ()) for k, v in rdn if k == "commonName"]
    names += [v for k, v in info.get("subjectAltName", ()) if k == "DNS"]
    return list(dict.fromkeys(names))


def probe(ip: str, port: int, scheme: str, mode: str, timeout: float) -> dict:
    rec = {"ip": ip, "port": port, "scheme": scheme, "probe": mode, "status": None, "server": None, "title": None,
           "location": None, "tls_names": [], "error": None}
    host = f"[{ip}]" if ":" in ip else ip
    req = (b"GET / HTTP/1.0\r\nUser-Agent: netflowviz-exposure-scan\r\nAccept: */*\r\n\r\n" if mode == "no-host" else
           f"GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: netflowviz-exposure-scan\r\nAccept: */*\r\n"
           "Connection: close\r\n\r\n".encode())
    try:
        sock = socket.create_connection((ip, port), timeout=timeout)
    except OSError as exc:
        rec["error"] = f"connect: {exc.__class__.__name__}"
        return rec
    try:
        if scheme == "https":
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            sock = ctx.wrap_socket(sock, server_hostname=None)  # no SNI in either probe
            rec["tls_names"] = cert_names(sock.getpeercert(binary_form=True))
        sock.sendall(req)
        data = b""
        while len(data) < READ_LIMIT:
            chunk = sock.recv(8192)
            if not chunk:
                break
            data += chunk
    except (OSError, ssl.SSLError) as exc:
        rec["error"] = f"{exc.__class__.__name__}: {str(exc)[:120]}"
        return rec
    finally:
        try:
            sock.close()
        except OSError:
            pass
    head, _, body = data.partition(b"\r\n\r\n")
    lines = head.decode("iso-8859-1", "replace").split("\r\n")
    m = re.match(r"HTTP/\d(?:\.\d)?\s+(\d{3})", lines[0] if lines else "")
    if not m:
        rec["error"] = "not HTTP"
        return rec
    rec["status"] = int(m.group(1))
    for ln in lines[1:]:
        k, _, v = ln.partition(":")
        k = k.strip().lower()
        if k == "server":
            rec["server"] = v.strip()[:120]
        elif k == "location":
            rec["location"] = v.strip()[:300]
    t = re.search(rb"<title[^>]*>(.*?)</title>", body, re.IGNORECASE | re.DOTALL)
    if t:
        rec["title"] = " ".join(t.group(1).decode("utf-8", "replace").split())[:200] or None
    return rec


def targets(args) -> list[str]:
    items = list(args.targets)
    if args.file:
        with open(args.file, encoding="utf-8") as fh:
            items += [ln.split("#", 1)[0].strip() for ln in fh]
    out: list[str] = []
    for item in filter(None, items):
        net = ipaddress.ip_network(item, strict=False)
        hosts = net.hosts() if net.num_addresses > 2 else iter(net)
        for a in hosts:
            out.append(str(a))
            if len(out) > MAX_HOSTS:
                sys.exit(f"more than {MAX_HOSTS} addresses; split the scan")
    return list(dict.fromkeys(out))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("targets", nargs="*", help="IP addresses or CIDRs")
    ap.add_argument("-f", "--file", help="file with one IP / CIDR per line")
    ap.add_argument("-p", "--ports", default="80,443,8080,8443", help="ports (default 80,443,8080,8443)")
    ap.add_argument("--https-ports", default=",".join(map(str, sorted(HTTPS_PORTS))),
                    help="ports probed with TLS (default 443,4443,8443,9443); others use plain HTTP")
    ap.add_argument("-t", "--timeout", type=float, default=5.0)
    ap.add_argument("-w", "--workers", type=int, default=32)
    ap.add_argument("-o", "--output", default="-", help="NDJSON file (default stdout)")
    ap.add_argument("--api-url", help="post the results to this Netflow Visualizer instead")
    ap.add_argument("--api-key", default=os.environ.get("NETFLOWVIZ_API_KEY", ""), help="X-API-Key for --api-url")
    ap.add_argument("--name", default="exposure scan", help="import name with --api-url")
    a = ap.parse_args(argv)
    ips = targets(a)
    if not ips:
        ap.error("no targets")
    ports = [int(p) for p in a.ports.split(",") if p.strip()]
    tls = {int(p) for p in a.https_ports.split(",") if p.strip()}
    jobs = [(ip, port, "https" if port in tls else "http", mode) for ip in ips for port in ports
            for mode in ("no-host", "ip-host")]
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, a.workers)) as ex:
        results = list(ex.map(lambda j: probe(*j, a.timeout), jobs))
    open_ports = {(r["ip"], r["port"]) for r in results if r["status"] is not None or
                  (r["error"] and not r["error"].startswith("connect"))}
    results = [r for r in results if (r["ip"], r["port"]) in open_ports]  # closed ports are not exposure
    payload = "".join(json.dumps(r) + "\n" for r in results)
    print(f"{len(jobs)} probes, {len(open_ports)} open ip:port, {len(results)} results", file=sys.stderr)
    if a.api_url:
        url = a.api_url.rstrip("/") + "/api/v1/exposure/import?kind=scan&name=" + urllib.request.quote(a.name)
        req = urllib.request.Request(url, data=payload.encode(), method="POST",
                                     headers={"Content-Type": "application/x-ndjson",
                                              **({"X-API-Key": a.api_key} if a.api_key else {})})
        with urllib.request.urlopen(req, timeout=60) as resp:
            print(resp.read().decode(), file=sys.stderr)
    elif a.output == "-":
        sys.stdout.write(payload)
    else:
        with open(a.output, "w", encoding="utf-8") as fh:
            fh.write(payload)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
