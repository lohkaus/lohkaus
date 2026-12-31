"""Internet exposure view: import InternetDB / scan / public DNS data, NAT entries, map to load balancer rules.

See ``analysis/exposure_import.py`` for the formats and ``analysis/exposure.py`` for the mapping.
"""

from __future__ import annotations

import csv
import io
import ipaddress
import json
import re
from typing import Any

import httpx
from fastapi import APIRouter, HTTPException, Query, Request, Response
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..analysis.exposure import (
    is_public,
    FINDING_FIELDS,
    SERVICE_FIELDS,
    VULN_FIELDS,
    VULN_STATUSES,
    analyze,
    service_csv_rows,
)
from ..analysis.exposure_import import (
    KIND_LABELS,
    KINDS,
    ExposureError,
    normalize_kind,
    parse_exposure,
)
from ..analysis.loadbalancers import ParsedLb
from ..audit import record
from ..auth import current_principal
from ..config import get_settings
from ..dbcompat import dialect_name, row_chunks, row_in
from ..models import (
    ExposureImport,
    ExposureNat,
    ExposureVulnStatus,
    Flow,
    LoadBalancerConfig,
    utcnow,
)
from ..services.graph import load_endpoint_index
from ..services.ingest import upsert_dns
from .common import DB, iso, not_found

router = APIRouter(prefix="/api/v1/exposure", tags=["exposure"])

MAX_BYTES = 50 * 1024 * 1024
MAX_FETCH_IPS = 256


def _actor(request: Request) -> str | None:
    p = current_principal(request)
    return (p.name or p.subject) if p is not None else None


def _marker(request: Request) -> str:
    """Who marked a vulnerability: e-mail / name of the signed-in user, ``anonymous`` without authentication."""
    p = current_principal(request)
    return p.actor[:200] if p is not None else "anonymous"


def collapse_ips(values: list[str]) -> list[str]:
    """IPs / CIDRs merged into the fewest CIDR ranges (IPv4 first, single addresses without a prefix length);
    invalid values are dropped."""
    nets = []
    for v in values:
        try:
            nets.append(ipaddress.ip_network(str(v).strip(), strict=False))
        except ValueError:
            continue
    return [str(n.network_address) if n.num_addresses == 1 else str(n)
            for version in (4, 6) for n in ipaddress.collapse_addresses(x for x in nets if x.version == version)]


def import_ranges(i: ExposureImport) -> list[str]:
    """The IP ranges an import covers: what a fetch asked for, else the addresses in its records."""
    if i.queried:
        return collapse_ips(i.queried)
    ips: list[str] = []
    for r in i.records or []:
        ips += r.get("ips") or ([r["ip"]] if r.get("ip") else [])
    return collapse_ips(ips)


def import_out(i: ExposureImport, full: bool = False) -> dict[str, Any]:
    out = {"id": i.id, "kind": i.kind, "kind_label": KIND_LABELS.get(i.kind, i.kind), "name": i.name,
           "format": i.format, "origin": i.origin, "filename": i.filename, "record_count": i.record_count,
           "ranges": import_ranges(i), "warning_count": len(i.warnings or []), "created_by": i.created_by,
           "created_at": iso(i.created_at)}
    if full:
        out["records"] = i.records or []
        out["warnings"] = i.warnings or []
    return out


def nat_out(n: ExposureNat) -> dict[str, Any]:
    return {"id": n.id, "public_ip": n.public_ip, "public_port": n.public_port, "private_ip": n.private_ip,
            "private_port": n.private_port, "description": n.description, "created_by": n.created_by,
            "created_at": iso(n.created_at)}


def _store(db: Session, request: Request, kind: str, recs: list, warnings: list, fmt: str, name: str | None,
           filename: str | None, origin: str, queried: list[str] | None = None) -> ExposureImport:
    i = ExposureImport(kind=kind, name=(name or filename or f"{KIND_LABELS[kind]}").strip()[:200], format=fmt,
                       origin=origin, filename=filename, record_count=len(recs), records=recs,
                       warnings=warnings[:500], queried=queried, created_by=_actor(request))
    db.add(i)
    db.commit()
    return i


# --------------------------------------------------------------------------- imports
@router.post("/import", status_code=201)
async def import_data(
    request: Request,
    kind: str = Query("auto", description="auto | internetdb | scan | dns"),
    name: str | None = Query(None, max_length=200),
    db: Session = DB,
) -> dict:
    """Import exposure data: multipart field ``file`` or the raw request body (max 50 MB).

    ``internetdb``: JSON from ``internetdb.shodan.io/<ip>`` (object, array or NDJSON). ``scan``: output of
    ``scripts/exposure_scan.py``, ``httpx -json`` or ``nmap -oX`` (``http-title`` / ``ssl-cert``). ``dns``:
    DNSDumpster API JSON, CSV with a host column or a list of names.
    """
    length = request.headers.get("content-length")
    if length and length.isdigit() and int(length) > MAX_BYTES + 64 * 1024:
        raise HTTPException(status_code=413, detail=f"payload larger than {MAX_BYTES // 2**20} MB")
    filename = None
    if request.headers.get("content-type", "").startswith("multipart/form-data"):
        form = await request.form()
        upload = form.get("file")
        if upload is None or isinstance(upload, str):
            raise HTTPException(status_code=422, detail="multipart field 'file' is required")
        filename = upload.filename
        data = await upload.read(MAX_BYTES + 1)
        for key in ("kind", "name"):
            v = form.get(key)
            if isinstance(v, str) and v.strip():
                if key == "kind":
                    kind = v.strip()
                elif not name:
                    name = v.strip()[:200]
    else:
        data = b""
        async for chunk in request.stream():
            data += chunk
            if len(data) > MAX_BYTES:
                break
    if len(data) > MAX_BYTES:
        raise HTTPException(status_code=413, detail=f"payload larger than {MAX_BYTES // 2**20} MB")
    if not data.strip():
        raise HTTPException(status_code=422, detail="empty payload")
    text = data.decode("utf-8", errors="replace").lstrip("\ufeff")
    try:
        k, recs, warnings, fmt = await run_in_threadpool(parse_exposure, text, normalize_kind(kind))
    except ExposureError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if not recs:
        raise HTTPException(status_code=422, detail={"message": "no records found", "warnings": warnings[:20]})
    return import_out(_store(db, request, k, recs, warnings, fmt, name, filename, "upload"), full=False)


@router.get("/imports")
def list_imports(db: Session = DB) -> list[dict]:
    return [import_out(i) for i in db.scalars(select(ExposureImport).order_by(ExposureImport.id.desc()))]


@router.get("/imports/{import_id}")
def get_import(import_id: int, db: Session = DB) -> dict:
    i = db.get(ExposureImport, import_id)
    if i is None:
        raise not_found("exposure import", import_id)
    return import_out(i, full=True)


@router.delete("/imports/{import_id}", status_code=204)
def delete_import(import_id: int, db: Session = DB) -> Response:
    i = db.get(ExposureImport, import_id)
    if i is None:
        raise not_found("exposure import", import_id)
    db.delete(i)
    db.commit()
    return Response(status_code=204)


# --------------------------------------------------------------------------- fetch from the services
class FetchInternetDb(BaseModel):
    ips: list[str] = Field(default_factory=list, description="public IPs or CIDRs (max 256 addresses); "
                                                             "empty = every public address known to the view")
    name: str | None = Field(None, max_length=200)


class FetchDns(BaseModel):
    domain: str = Field(..., min_length=3, max_length=253)
    name: str | None = Field(None, max_length=200)

    @field_validator("domain")
    @classmethod
    def _domain(cls, v: str) -> str:
        v = v.strip().lower().rstrip(".")
        if not re.fullmatch(r"(?=.{3,253}$)([a-z0-9_-]{1,63}\.)+[a-z0-9-]{2,63}", v):
            raise ValueError("not a domain name")
        return v


def _fetch_enabled() -> None:
    if not get_settings().exposure_fetch:
        raise HTTPException(status_code=403, detail="fetching from external services is turned off; set "
                                                    "LOHKAUS_EXPOSURE_FETCH=1 or import files instead")


def _expand(values: list[str]) -> list[str]:
    out: list[str] = []
    for v in values:
        try:
            net = ipaddress.ip_network(v.strip(), strict=False)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=f"invalid IP or CIDR {v!r}") from exc
        if net.num_addresses > MAX_FETCH_IPS:
            raise HTTPException(status_code=422, detail=f"{v} has more than {MAX_FETCH_IPS} addresses")
        for a in (net.hosts() if net.num_addresses > 2 else net):
            if a.is_global and str(a) not in out:
                out.append(str(a))
        if len(out) > MAX_FETCH_IPS:
            raise HTTPException(status_code=422, detail=f"more than {MAX_FETCH_IPS} addresses")
    return out


@router.post("/fetch/internetdb", status_code=201)
def fetch_internetdb(body: FetchInternetDb, request: Request, db: Session = DB) -> dict:
    """Query Shodan InternetDB for public IPs (needs ``LOHKAUS_EXPOSURE_FETCH=1``) and store the result."""
    _fetch_enabled()
    ips = _expand(body.ips)
    if not ips:
        known: list[str] = []
        for i in db.scalars(select(ExposureImport)):
            for r in i.records or []:
                known += r.get("ips") or ([r["ip"]] if r.get("ip") else [])
        known += [n.public_ip for n in db.scalars(select(ExposureNat))]
        ips = [ip for ip in dict.fromkeys(known) if ipaddress.ip_address(ip).is_global][:MAX_FETCH_IPS]
    if not ips:
        raise HTTPException(status_code=422, detail="no public IPs given or known; import DNS names first or pass ips")
    base = get_settings().internetdb_url
    docs, warnings = [], []
    with httpx.Client(timeout=15) as client:
        for ip in ips:
            try:
                r = client.get(f"{base}/{ip}")
            except httpx.HTTPError as exc:
                warnings.append(f"{ip}: {exc.__class__.__name__}")
                continue
            if r.status_code == 404:
                continue  # no information available
            if r.status_code != 200:
                warnings.append(f"{ip}: HTTP {r.status_code}")
                continue
            try:
                docs.append(r.json())
            except ValueError:
                warnings.append(f"{ip}: invalid JSON")
    if not docs:
        raise HTTPException(status_code=422, detail={"message": "InternetDB has no data for these addresses",
                                                     "warnings": warnings[:20], "queried": len(ips)})
    k, recs, w, _ = parse_exposure(json.dumps(docs), "internetdb")
    i = _store(db, request, k, recs, warnings + w, "json", body.name or f"InternetDB ({len(ips)} IPs)", None, "fetch",
               queried=[v.strip() for v in body.ips] or ips)
    record(request, "exposure.fetch.internetdb", i.id, {"queried": len(ips), "found": len(recs)})
    return {**import_out(i), "queried": len(ips)}


@router.post("/fetch/dnsdumpster", status_code=201)
def fetch_dnsdumpster(body: FetchDns, request: Request, db: Session = DB) -> dict:
    """Query the DNSDumpster API for a domain (needs ``LOHKAUS_EXPOSURE_FETCH=1`` and
    ``LOHKAUS_DNSDUMPSTER_API_KEY``) and store the names."""
    _fetch_enabled()
    s = get_settings()
    if not s.dnsdumpster_api_key:
        raise HTTPException(status_code=403, detail="LOHKAUS_DNSDUMPSTER_API_KEY is not set")
    try:
        r = httpx.get(f"{s.dnsdumpster_url}/domain/{body.domain}", headers={"X-API-Key": s.dnsdumpster_api_key},
                      timeout=60)
    except httpx.HTTPError as exc:
        raise HTTPException(status_code=502, detail=f"DNSDumpster: {exc.__class__.__name__}") from exc
    if r.status_code != 200:
        raise HTTPException(status_code=502, detail=f"DNSDumpster: HTTP {r.status_code} {r.text[:200]}")
    try:
        k, recs, w, fmt = parse_exposure(r.text, "dns")
    except ExposureError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    i = _store(db, request, k, recs, w, fmt, body.name or body.domain, None, "fetch")
    record(request, "exposure.fetch.dnsdumpster", i.id, {"domain": body.domain, "found": len(recs)})
    return import_out(i)


# --------------------------------------------------------------------------- NAT
class NatBody(BaseModel):
    public_ip: str = Field(..., max_length=64)
    public_port: int | None = Field(None, ge=1, le=65535)
    private_ip: str = Field(..., max_length=64)
    private_port: int | None = Field(None, ge=1, le=65535)
    description: str | None = Field(None, max_length=2000)

    @field_validator("public_ip", "private_ip")
    @classmethod
    def _ip(cls, v: str) -> str:
        try:
            return str(ipaddress.ip_address(v.strip()))
        except ValueError as exc:
            raise ValueError(f"invalid IP address {v!r}") from exc


@router.get("/nat")
def list_nat(db: Session = DB) -> list[dict]:
    return [nat_out(n) for n in db.scalars(select(ExposureNat).order_by(ExposureNat.public_ip, ExposureNat.id))]


def _upsert_nat(db: Session, body: NatBody, actor: str | None) -> tuple[ExposureNat, bool]:
    n = db.scalar(select(ExposureNat).where(ExposureNat.public_ip == body.public_ip,
                                            ExposureNat.public_port.is_(None) if body.public_port is None
                                            else ExposureNat.public_port == body.public_port))
    created = n is None
    if n is None:
        n = ExposureNat(public_ip=body.public_ip, public_port=body.public_port, created_by=actor)
        db.add(n)
    n.private_ip, n.private_port, n.description = body.private_ip, body.private_port, body.description
    return n, created


@router.post("/nat", status_code=201)
def create_nat(body: NatBody, request: Request, db: Session = DB) -> dict:
    """Add (or replace) the translation of a public address, or of one of its ports."""
    n, _ = _upsert_nat(db, body, _actor(request))
    db.commit()
    return nat_out(n)


@router.post("/nat/import", status_code=201)
async def import_nat(request: Request, db: Session = DB) -> dict:
    """CSV ``public_ip,public_port,private_ip,private_port,description`` (ports optional) as body or ``file``."""
    if request.headers.get("content-type", "").startswith("multipart/form-data"):
        form = await request.form()
        up = form.get("file")
        if up is None or isinstance(up, str):
            raise HTTPException(status_code=422, detail="multipart field 'file' is required")
        data = await up.read(5 * 2**20)
    else:
        data = await request.body()
    reader = csv.DictReader(io.StringIO(data.decode("utf-8", "replace").lstrip("\ufeff")))
    added = errors = 0
    msgs: list[str] = []
    for i, row in enumerate(reader, start=2):
        row = {(k or "").strip().lower(): (v or "").strip() for k, v in row.items() if not isinstance(v, list)}
        try:
            body = NatBody(public_ip=row.get("public_ip", ""), private_ip=row.get("private_ip", ""),
                           public_port=int(row["public_port"]) if row.get("public_port") else None,
                           private_port=int(row["private_port"]) if row.get("private_port") else None,
                           description=row.get("description") or None)
        except (ValueError, KeyError) as exc:
            errors += 1
            if len(msgs) < 20:
                msgs.append(f"line {i}: {str(exc).splitlines()[0][:200]}")
            continue
        _upsert_nat(db, body, _actor(request))
        added += 1
    db.commit()
    return {"written": added, "errors": errors, "messages": msgs}


@router.delete("/nat/{nat_id}", status_code=204)
def delete_nat(nat_id: int, db: Session = DB) -> Response:
    n = db.get(ExposureNat, nat_id)
    if n is None:
        raise not_found("NAT entry", nat_id)
    db.delete(n)
    db.commit()
    return Response(status_code=204)


# --------------------------------------------------------------------------- analysis
def _inbound_flows(db: Session) -> list[dict[str, Any]]:
    """Flows from public addresses: the only ones the analysis counts."""
    cols = (Flow.src_ip, Flow.dst_ip, Flow.protocol, Flow.dst_port, Flow.action)
    dialect = dialect_name(db)
    public = [(ip,) for ip in db.scalars(select(Flow.src_ip).distinct()) if is_public(ip)]
    return [{"src_ip": s, "dst_ip": d, "protocol": p, "dst_port": port, "action": a}
            for part in row_chunks(public, dialect)
            for s, d, p, port, a in db.execute(select(*cols).where(row_in([Flow.src_ip], part, dialect)))]


def _analysis(db: Session) -> dict:
    data: dict[str, list] = {k: [] for k in KINDS}
    imports = list(db.scalars(select(ExposureImport).order_by(ExposureImport.id)))
    for i in imports:
        data.setdefault(i.kind, []).extend(i.records or [])
    lbs = [{"id": c.id, "name": c.name, "vendor": c.vendor, "parsed": ParsedLb.from_dict(c.config or {})}
           for c in db.scalars(select(LoadBalancerConfig).order_by(LoadBalancerConfig.id))]
    nat = [nat_out(n) for n in db.scalars(select(ExposureNat))]
    endpoints, _ = load_endpoint_index(db)
    marks = {(v.ip, v.cve): {"status": v.status, "note": v.note, "marked_by": v.marked_by, "marked_at": iso(v.marked_at)}
             for v in db.scalars(select(ExposureVulnStatus))}
    flows = _inbound_flows(db) if data["internetdb"] or data["scan"] else []  # observed traffic of the services in these
    result = analyze(data["internetdb"], data["scan"], data["dns"], lbs, nat, endpoints, flows, marks)
    result["imports"] = [import_out(i) for i in reversed(imports)]
    result["load_balancers"] = [{"id": x["id"], "name": x["name"], "vendor": x["vendor"]} for x in lbs]
    s = get_settings()
    result["fetch"] = {"internetdb": s.exposure_fetch, "dnsdumpster": s.exposure_fetch and bool(s.dnsdumpster_api_key)}
    return result


@router.get("")
def get_exposure(db: Session = DB) -> dict:
    """Public services, IP-only scan results, public names, names in load balancer rules, NAT, findings."""
    return _analysis(db)


def _csv(rows: list[dict], fields: list[str], filename: str) -> Response:
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=fields, extrasaction="ignore")
    w.writeheader()
    for row in rows:
        w.writerow({k: _csv_safe(row.get(k)) for k in fields})
    return Response(buf.getvalue(), media_type="text/csv",
                    headers={"Content-Disposition": f'attachment; filename="{filename}"'})


def _csv_safe(v: Any) -> Any:
    if v is None:
        return ""
    if isinstance(v, str) and v[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + v
    return v


@router.get("/findings.csv")
def findings_csv(db: Session = DB) -> Response:
    return _csv(_analysis(db)["findings"], FINDING_FIELDS, "exposure-findings.csv")


@router.get("/services.csv")
def services_csv(db: Session = DB) -> Response:
    return _csv(service_csv_rows(_analysis(db)["services"]), SERVICE_FIELDS, "exposure-services.csv")


@router.get("/vulns.csv")
def vulns_csv(db: Session = DB) -> Response:
    rows = [{**v, "hostnames": " ".join(v["hostnames"])} for v in _analysis(db)["vulns"]]
    return _csv(rows, VULN_FIELDS, "exposure-vulnerabilities.csv")


# --------------------------------------------------------------------------- vulnerability status
class VulnMark(BaseModel):
    ip: str = Field(..., max_length=64)
    cve: str = Field(..., min_length=1, max_length=64)
    status: str = Field(..., description="solved | risk_accepted | open (clears the mark)")
    note: str | None = Field(None, max_length=2000)

    @field_validator("ip")
    @classmethod
    def _ip(cls, v: str) -> str:
        try:
            return str(ipaddress.ip_address(v.strip()))
        except ValueError as exc:
            raise ValueError(f"invalid IP address {v!r}") from exc

    @field_validator("status")
    @classmethod
    def _status(cls, v: str) -> str:
        v = v.strip().lower().replace("-", "_").replace(" ", "_")
        if v not in (*VULN_STATUSES, "open"):
            raise ValueError("status must be solved, risk_accepted or open")
        return v


class VulnMarks(BaseModel):
    items: list[VulnMark] = Field(..., min_length=1, max_length=1000)


def _mark_out(v: ExposureVulnStatus | None, ip: str, cve: str) -> dict[str, Any]:
    if v is None:
        return {"ip": ip, "cve": cve, "status": "open", "note": None, "marked_by": None, "marked_at": None}
    return {"ip": v.ip, "cve": v.cve, "status": v.status, "note": v.note, "marked_by": v.marked_by,
            "marked_at": iso(v.marked_at)}


@router.put("/vulns")
def mark_vulns(body: VulnMarks, request: Request, db: Session = DB) -> list[dict]:
    """Mark known vulnerabilities (ip + CVE) as ``solved`` or ``risk_accepted``, or back to ``open``.

    Stores who marked them and when; a risk acceptance needs a note (the reason). Every change is audited."""
    who, out = _marker(request), []
    for m in body.items:
        cve = m.cve.strip().upper()
        note = (m.note or "").strip() or None
        if m.status == "risk_accepted" and not note:
            raise HTTPException(status_code=422, detail=f"{cve} on {m.ip}: give a reason for accepting the risk")
        v = db.scalar(select(ExposureVulnStatus).where(ExposureVulnStatus.ip == m.ip, ExposureVulnStatus.cve == cve))
        if m.status == "open":
            if v is not None:
                db.delete(v)
            v = None
        else:
            if v is None:
                v = ExposureVulnStatus(ip=m.ip, cve=cve)
                db.add(v)
            v.status, v.note, v.marked_by, v.marked_at = m.status, note, who, utcnow()
        out.append(_mark_out(v, m.ip, cve))
    db.commit()
    record(request, "exposure.vulns.mark", None,
           {"items": [{k: o[k] for k in ("ip", "cve", "status", "note")} for o in out][:100]})
    return out


class ApplyBody(BaseModel):
    dns_records: bool = True  # public names -> IPs as DNS evidence (egress view, flow naming)
    accept_nat: bool = False  # store the inferred (unambiguous) NAT translations as NAT entries
    nat: list[str] = Field(default_factory=list, description="public IPs to accept; empty = all")


@router.post("/apply")
def apply(body: ApplyBody, request: Request, db: Session = DB) -> dict:
    """Write public names as DNS evidence and / or accept inferred NAT translations (idempotent)."""
    result = _analysis(db)
    out = {"dns_records": 0, "nat_added": 0}
    if body.dns_records:
        items = {(n["fqdn"], ip): {} for n in result["names"] for ip in n["ips"]}
        out["dns_records"] = upsert_dns(db, items, origin="public-dns") if items else 0
    if body.accept_nat:
        wanted = set(body.nat) - {"*"}
        for n in result["nat"]:
            if n["kind"] != "inferred" or n.get("ambiguous") or (wanted and n["public_ip"] not in wanted):
                continue
            _, created = _upsert_nat(db, NatBody(public_ip=n["public_ip"], private_ip=n["private_ip"],
                                                 description=n["description"][:2000]), _actor(request))
            out["nat_added"] += int(created)
    db.commit()
    record(request, "exposure.apply", None, {**out, "dns": body.dns_records, "accept_nat": body.accept_nat})
    return out
