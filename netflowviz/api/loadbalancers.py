"""Load balancer / reverse proxy configurations: import, list, analyse against flows, apply mappings."""

from __future__ import annotations

import csv
import hashlib
import io
from typing import Any

from fastapi import APIRouter, HTTPException, Query, Request, Response
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..analysis.lb_analysis import DNS_FIELDS, RULE_FIELDS, analyze, csv_rows, dns_map
from ..analysis.loadbalancers import VENDORS, LbError, ParsedLb, normalize_vendor, parse_lb
from ..audit import record
from ..auth import current_principal
from ..models import Application, Endpoint, Flow, LoadBalancerConfig
from ..services.fqdn import clean_fqdn
from ..services.graph import load_endpoint_index
from ..services.ingest import upsert_dns
from .common import DB, iso, not_found

router = APIRouter(prefix="/api/v1/loadbalancers", tags=["loadbalancers"])

MAX_CONFIG_BYTES = 20 * 1024 * 1024


def _actor(request: Request) -> str | None:
    p = current_principal(request)
    return (p.name or p.subject) if p is not None else None


def lb_out(c: LoadBalancerConfig, full: bool = False) -> dict[str, Any]:
    cfg = c.config or {}
    out = {"id": c.id, "name": c.name, "vendor": c.vendor, "device": c.device, "filename": c.filename,
           "size": c.size, "sha256": c.sha256, "virtual_server_count": c.virtual_server_count,
           "pool_count": len(cfg.get("pools") or {}), "dns_record_count": len(cfg.get("dns") or []),
           "warning_count": len(c.warnings or []), "meta": c.meta or {}, "created_by": c.created_by,
           "created_at": iso(c.created_at)}
    if full:
        out["config"] = cfg
        out["warnings"] = c.warnings or []
    return out


def _get(db: Session, config_id: int) -> LoadBalancerConfig:
    c = db.get(LoadBalancerConfig, config_id)
    if c is None:
        raise not_found("load balancer config", config_id)
    return c


def _form_str(form, key: str) -> str | None:
    v = form.get(key)
    return v.strip()[:200] if isinstance(v, str) and v.strip() else None


@router.post("/import", status_code=201)
async def import_config(
    request: Request,
    name: str | None = Query(None, max_length=200),
    vendor: str = Query("auto", description="auto | " + " | ".join(VENDORS)),
    device: str | None = Query(None, max_length=200),
    db: Session = DB,
) -> dict:
    """Import a configuration export: multipart field ``file`` or the raw request body (max 20 MB).

    NetScaler ``ns.conf``, F5 ``bigip.conf`` / iControl REST JSON / AS3, NSX ALB (Avi) configuration
    export or API JSON, Azure ARM export / ``az`` CLI JSON (Load Balancer, Application Gateway, Front Door).
    """
    length = request.headers.get("content-length")
    if length and length.isdigit() and int(length) > MAX_CONFIG_BYTES + 64 * 1024:
        raise HTTPException(status_code=413, detail=f"configuration larger than {MAX_CONFIG_BYTES // 2**20} MB")
    filename: str | None = None
    if request.headers.get("content-type", "").startswith("multipart/form-data"):
        form = await request.form()
        upload = form.get("file")
        if upload is None or isinstance(upload, str):
            raise HTTPException(status_code=422, detail="multipart field 'file' is required")
        filename = upload.filename
        data = await upload.read(MAX_CONFIG_BYTES + 1)
        name = name or _form_str(form, "name")
        vendor = _form_str(form, "vendor") or vendor
        device = device or _form_str(form, "device")
    else:
        data = b""
        async for chunk in request.stream():
            data += chunk
            if len(data) > MAX_CONFIG_BYTES:
                break
    if len(data) > MAX_CONFIG_BYTES:
        raise HTTPException(status_code=413, detail=f"configuration larger than {MAX_CONFIG_BYTES // 2**20} MB")
    if not data.strip():
        raise HTTPException(status_code=422, detail="empty payload")
    text = data.decode("utf-8", errors="replace").lstrip("\ufeff")
    try:
        parsed = await run_in_threadpool(parse_lb, text, normalize_vendor(vendor), device or None)
    except LbError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if not parsed.virtual_servers:
        raise HTTPException(status_code=422, detail={"message": f"no virtual servers found in the {parsed.vendor} "
                                                                "configuration", "warnings": parsed.warnings[:20]})
    c = LoadBalancerConfig(
        name=(name or filename or f"{parsed.vendor} config").strip()[:200], vendor=parsed.vendor,
        device=(device or parsed.device or None), filename=filename, size=len(data),
        sha256=hashlib.sha256(data).hexdigest(), virtual_server_count=len(parsed.virtual_servers),
        config=parsed.to_dict(), warnings=parsed.warnings, meta=parsed.meta, created_by=_actor(request))
    db.add(c)
    db.commit()
    return lb_out(c, full=True)


@router.get("")
def list_configs(db: Session = DB) -> list[dict]:
    return [lb_out(c) for c in db.scalars(select(LoadBalancerConfig).order_by(LoadBalancerConfig.id.desc()))]


@router.get("/dns")
def all_dns(db: Session = DB) -> list[dict]:
    """DNS name -> address mapping across every imported configuration."""
    rows = []
    for c in db.scalars(select(LoadBalancerConfig).order_by(LoadBalancerConfig.id)):
        for r in dns_map(ParsedLb.from_dict(c.config or {})):
            rows.append({**r, "config_id": c.id, "config": c.name, "vendor": c.vendor})
    return rows


@router.get("/{config_id}")
def get_config(config_id: int, db: Session = DB) -> dict:
    return lb_out(_get(db, config_id), full=True)


@router.delete("/{config_id}", status_code=204)
def delete_config(config_id: int, db: Session = DB) -> Response:
    db.delete(_get(db, config_id))
    db.commit()
    return Response(status_code=204)


def _flows(db: Session) -> list[dict[str, Any]]:
    cols = (Flow.src_ip, Flow.dst_ip, Flow.protocol, Flow.dst_port, Flow.action, Flow.connections, Flow.bytes)
    return [{"src_ip": s, "dst_ip": d, "protocol": p, "dst_port": port, "action": a, "connections": c or 0,
             "bytes": b or 0} for s, d, p, port, a, c, b in db.execute(select(*cols))]


def _analysis(db: Session, c: LoadBalancerConfig, action: str) -> dict:
    endpoints, _ = load_endpoint_index(db)
    result = analyze(ParsedLb.from_dict(c.config or {}), endpoints, _flows(db), action=action)
    result["config"] = {"id": c.id, "name": c.name, "vendor": c.vendor, "device": c.device}
    result["params"] = {"action": action}
    return result


@router.get("/{config_id}/analysis")
def get_analysis(config_id: int, action: str = Query("allow", pattern="^(allow|deny|unknown|all)$"),
                 db: Session = DB) -> dict:
    """Frontends with both traffic legs, DNS map, end-to-end flows, firewall rules, mapping suggestions."""
    c = _get(db, config_id)
    return _analysis(db, c, action)


def _csv(rows: list[dict], fields: list[str], filename: str) -> Response:
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=fields, extrasaction="ignore")
    w.writeheader()
    for row in csv_rows(rows, fields):
        w.writerow({k: _csv_safe(v) for k, v in row.items()})
    return Response(buf.getvalue(), media_type="text/csv",
                    headers={"Content-Disposition": f'attachment; filename="{filename}"'})


def _csv_safe(v: Any) -> Any:
    if isinstance(v, str) and v[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + v
    return v


@router.get("/{config_id}/dns.csv")
def dns_csv(config_id: int, db: Session = DB) -> Response:
    c = _get(db, config_id)
    return _csv(dns_map(ParsedLb.from_dict(c.config or {})), DNS_FIELDS, f"lb-dns-{config_id}.csv")


@router.get("/{config_id}/rules.csv")
def rules_csv(config_id: int, db: Session = DB) -> Response:
    c = _get(db, config_id)
    return _csv(_analysis(db, c, "allow")["rules"], RULE_FIELDS, f"lb-rules-{config_id}.csv")


class ApplyBody(BaseModel):
    dns_records: bool = True  # host names -> VIP (and FQDN members -> IP) as DNS evidence (egress view)
    tag_endpoints: bool = True  # tags.lb on VIP / SNAT / member endpoints, hostname for VIPs without one
    assign_vips: bool = False  # set the application of VIPs that serve exactly one application
    overwrite: bool = False  # with assign_vips: also re-assign VIPs that already have an application


@router.post("/{config_id}/apply")
def apply_config(config_id: int, body: ApplyBody, request: Request, db: Session = DB) -> dict:
    """Write what the configuration tells about addresses back into the inventory (idempotent)."""
    c = _get(db, config_id)
    parsed = ParsedLb.from_dict(c.config or {})
    result = _analysis(db, c, "allow")
    out = {"dns_records": 0, "endpoints_tagged": 0, "vips_assigned": 0, "hostnames_set": 0}
    if body.dns_records:
        items: dict[tuple[str, str], dict] = {}
        for r in result["dns"]:
            name = clean_fqdn(r["fqdn"]) if "*" not in r["fqdn"] else None
            if name and r["vip"]:
                items[(name, r["vip"])] = {"hits": 0}
        for p in parsed.pools.values():
            for m in p.members:
                name = clean_fqdn(m.fqdn) if m.fqdn else None
                if name and m.ip:
                    items[(name, m.ip)] = {"hits": 0}
        for d in parsed.dns:
            name = clean_fqdn(d.fqdn)
            if name:
                items[(name, d.ip)] = {"hits": 0}
        out["dns_records"] = upsert_dns(db, items, origin="loadbalancer") if items else 0
    roles: dict[str, dict[str, Any]] = {}
    vips: dict[str, dict[str, set]] = {}
    snats: set[str] = set()
    members: dict[str, set] = {}
    for fe in result["frontends"]:
        if fe["vip"]:
            v = vips.setdefault(fe["vip"], {"virtual_servers": set(), "names": set()})
            v["virtual_servers"].add(fe["name"])
            v["names"].update(fe["names"])
        for e in fe["entries"]:
            for m in e["members"]:
                if m.get("ip"):
                    members.setdefault(m["ip"], set()).add(e["pool"])
            if e["snat_mode"] in ("auto", "pool"):
                snats.update(x for x in e["snat"] if "/" not in x)
    for ip, pools in members.items():
        roles[ip] = {"role": "member", "pools": sorted(p for p in pools if p)}
    for ip in snats:
        roles[ip] = {"role": "snat"}
    for ip, v in vips.items():
        roles[ip] = {"role": "vip", "virtual_servers": sorted(v["virtual_servers"]), "names": sorted(v["names"]),
                     **({"snat": True} if ip in snats else {})}
    eps = {ep.ip: ep for ep in db.scalars(select(Endpoint).where(Endpoint.ip.in_(list(roles)[:2000])))} \
        if roles else {}
    if body.tag_endpoints:
        for ip, role in roles.items():
            ep = eps.get(ip)
            if ep is None:
                continue
            tags = dict(ep.tags or {})
            new = {**role, "config": c.name}
            if tags.get("lb") != new:
                tags["lb"] = new
                ep.tags = tags
                out["endpoints_tagged"] += 1
            if role["role"] == "vip" and not ep.hostname and len(role.get("names") or []) >= 1:
                ep.hostname = role["names"][0][:255]
                out["hostnames_set"] += 1
    if body.assign_vips:
        apps = {a.name: a.id for a in db.scalars(select(Application))}
        for s in result["suggestions"]:
            ep = eps.get(s["ip"])
            if s["role"] != "vip" or not s["suggested_app"] or ep is None or s["suggested_app"] not in apps:
                continue
            if ep.application_id is not None and not body.overwrite:
                continue
            ep.application_id = apps[s["suggested_app"]]
            out["vips_assigned"] += 1
    db.commit()
    record(request, "loadbalancers.apply", c.id, {**out, **body.model_dump()})
    return out
