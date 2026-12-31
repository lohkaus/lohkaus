"""Regions: admin-defined address ranges (private or public) mapped to data centres and private / public
cloud regions, the traffic between regions, and region migrations that re-subnet what moves.

Writing regions needs the admin role. Migration previews are read-only (viewer); saving one as a
re-subnet plan needs analyst. See ``analysis/regions.py``.
"""

from __future__ import annotations

import ipaddress
from typing import Any, Literal

from fastapi import APIRouter, HTTPException, Query, Request, Response
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from ..analysis import regions as core
from ..audit import record
from ..auth import current_principal
from ..models import CidrMapping, Recommendation, Region, RegionRange, SubnetPlan
from ..services.formats import FormatError, detect_format, iso, parse_records
from ..services.graph import grouped_graph
from ..services.subnets import accept_subnets, import_subnets, propose_subnets
from .common import DB, not_found

router = APIRouter(prefix="/api/v1/regions", tags=["regions"])

MAX_RANGES = 5000


def _actor(request: Request) -> str | None:
    p = current_principal(request)
    return (p.name or p.subject) if p is not None else None


class RangeIn(BaseModel):
    cidr: str = Field(..., max_length=64)
    description: str | None = Field(None, max_length=2000)

    @field_validator("cidr")
    @classmethod
    def _cidr(cls, v: str) -> str:
        try:
            return str(ipaddress.ip_network(v.strip(), strict=False))
        except ValueError as exc:
            raise ValueError(f"invalid CIDR {v!r}") from exc


class RegionBody(BaseModel):
    name: str | None = Field(None, max_length=200)
    kind: Literal["on-prem", "private-cloud", "public-cloud"] | None = None
    provider: str | None = Field(None, max_length=64)
    location: str | None = Field(None, max_length=200)
    description: str | None = Field(None, max_length=2000)
    ranges: list[RangeIn] | None = Field(None, max_length=MAX_RANGES)

    @field_validator("name")
    @classmethod
    def _name(cls, v: str | None) -> str | None:
        if v is None:
            return v
        v = v.strip()
        if not v:
            raise ValueError("name must not be blank")
        if v == core.UNMAPPED:
            raise ValueError(f"{core.UNMAPPED!r} is reserved")
        return v

    @field_validator("provider", "location")
    @classmethod
    def _blank(cls, v: str | None) -> str | None:
        return (v or "").strip() or None


class RegionCreate(RegionBody):
    name: str = Field(..., max_length=200)
    kind: Literal["on-prem", "private-cloud", "public-cloud"] = "on-prem"


class MigrationRequest(BaseModel):
    target_region: str = Field(..., max_length=200)
    source_region: str | None = Field(None, max_length=200)
    applications: list[str] = Field(default_factory=list, max_length=5000)
    ips: list[str] = Field(default_factory=list, max_length=20000)
    strategy: Literal["keep", "zone", "recommendation"] = "keep"
    recommendation_id: int | None = None
    headroom: float = Field(0.5, ge=0, le=10)
    min_prefix: int = Field(28, ge=8, le=30)
    target_ranges: list[str] = Field(default_factory=list, max_length=MAX_RANGES)
    name: str | None = Field(None, max_length=200)


def region_out(r: Region) -> dict[str, Any]:
    return {"id": r.id, "name": r.name, "kind": r.kind, "provider": r.provider, "location": r.location,
            "description": r.description, "ranges": [{"id": x.id, "cidr": x.cidr, "description": x.description}
                                                     for x in r.ranges],
            "created_by": r.created_by, "created_at": iso(r.created_at)}


def _load(db: Session) -> list[Region]:
    return list(db.scalars(select(Region).options(selectinload(Region.ranges)).order_by(Region.name)))


def _get(db: Session, region_id: int) -> Region:
    r = db.get(Region, region_id)
    if r is None:
        raise not_found("region", region_id)
    return r


def _check(db: Session, region: Region | None, name: str | None, ranges: list[RangeIn] | None) -> None:
    others = [r for r in _load(db) if region is None or r.id != region.id]
    if name is not None and any(r.name.lower() == name.lower() for r in others):
        raise HTTPException(status_code=409, detail=f"region {name!r} already exists")
    if ranges:
        seen: set[str] = set()
        for rg in ranges:
            if rg.cidr in seen:
                raise HTTPException(status_code=422, detail=f"range {rg.cidr} listed twice")
            seen.add(rg.cidr)
        owner = {x.cidr: r.name for r in others for x in r.ranges}
        dup = next((rg.cidr for rg in ranges if rg.cidr in owner), None)
        if dup:
            raise HTTPException(status_code=409, detail=f"range {dup} already belongs to region {owner[dup]!r}")


def _set_ranges(region: Region, ranges: list[RangeIn]) -> None:
    region.ranges = [RegionRange(cidr=rg.cidr, description=(rg.description or "").strip() or None) for rg in ranges]


@router.get("")
def list_regions(db: Session = DB) -> list[dict[str, Any]]:
    return [region_out(r) for r in _load(db)]


@router.post("", status_code=201)
def create_region(body: RegionCreate, request: Request, db: Session = DB) -> dict[str, Any]:
    _check(db, None, body.name, body.ranges)
    r = Region(name=body.name, kind=body.kind, provider=body.provider, location=body.location,
               description=body.description, created_by=_actor(request))
    _set_ranges(r, body.ranges or [])
    db.add(r)
    db.commit()
    return region_out(r)


def _graph(db: Session) -> dict[str, Any]:
    from ..services.graph import build_graph

    return build_graph(db, level="endpoint", action="allow", include_external=True, facets=False,
                       include_idle=True)


def region_matcher(db: Session) -> core.RegionMatcher:
    return core.RegionMatcher(regions_dicts(db))


def regions_dicts(db: Session) -> list[dict[str, Any]]:
    return [region_out(r) for r in _load(db)]


@router.get("/overview")
def regions_overview(db: Session = DB) -> dict[str, Any]:
    """Endpoints, applications and subnets per region and the traffic between regions."""
    subnets = db.execute(select(CidrMapping.cidr, CidrMapping.environment, CidrMapping.description)
                         .where(CidrMapping.is_subnet == True)  # noqa: E712 (T-SQL has no IS 1)
                         .order_by(CidrMapping.id)).all()  # read before the next query: SQL Server allows one open result
    regions = regions_dicts(db)
    matcher = core.RegionMatcher(regions)
    graph = grouped_graph(db, lambda n: matcher.region_of(n["ip"]), include_idle=True)
    return core.overview(regions, graph, [dict(s._mapping) for s in subnets])


@router.post("/subnets/import")
async def import_region_subnets(
    request: Request,
    format: Literal["csv", "ndjson", "json"] | None = Query(None),
    overwrite: bool = Query(False, description="also replace the subnet and environment servers already have"),
    db: Session = DB,
) -> dict[str, Any]:
    """Import subnets with their environment and region (multipart ``file`` or raw body; CSV, JSON or NDJSON)."""
    filename = None
    if request.headers.get("content-type", "").startswith("multipart/form-data"):
        form = await request.form()
        upload = form.get("file")
        if upload is None or isinstance(upload, str):
            raise HTTPException(422, "multipart field 'file' is required")
        filename, data = upload.filename, await upload.read()
    else:
        data = await request.body()
    if not data.strip():
        raise HTTPException(422, "empty payload")
    try:
        rows = list(parse_records(data, format or detect_format(filename, data)))
    except FormatError as exc:
        raise HTTPException(422, str(exc)) from exc
    out = import_subnets(db, rows, overwrite=overwrite, actor=_actor(request))
    db.commit()
    record(request, "regions.subnets_import", filename,
           {k: v for k, v in out.items() if k not in ("errors", "outside_examples")})
    return out


class ProposedSubnets(BaseModel):
    cidrs: list[str] = Field(default_factory=list, max_length=100_000)

    @field_validator("cidrs")
    @classmethod
    def _cidrs(cls, v: list[str]) -> list[str]:
        return [RangeIn(cidr=c).cidr for c in v]


@router.get("/subnets/proposals")
def subnet_proposals(prefix: int = Query(24, ge=8, le=30), db: Session = DB) -> dict[str, Any]:
    """Subnets of size ``prefix`` (IPv6: /64) for the internal endpoints that have none. Nothing is saved."""
    return propose_subnets(db, prefix)


@router.post("/subnets/proposals")
def accept_subnet_proposals(body: ProposedSubnets, request: Request, db: Session = DB) -> dict[str, Any]:
    """Save the chosen subnets and assign them to the endpoints without a subnet (also those an existing subnet covers)."""
    out = accept_subnets(db, body.cidrs, _actor(request))
    db.commit()
    record(request, "regions.subnets_propose", None, {k: out[k] for k in ("created", "servers_updated")})
    return out


def _migrate(db: Session, body: MigrationRequest) -> dict[str, Any]:
    rec = None
    if body.strategy == "recommendation":
        if not body.recommendation_id:
            raise HTTPException(status_code=422, detail="strategy 'recommendation' needs recommendation_id")
        rec = db.get(Recommendation, body.recommendation_id)
        if rec is None or rec.status != "completed":
            raise HTTPException(status_code=404 if rec is None else 409,
                                detail=f"recommendation {body.recommendation_id} {'not found' if rec is None else 'did not complete'}")
    try:
        out = core.migrate(regions_dicts(db), _graph(db), body.model_dump(), rec.result if rec else None)
    except core.RegionError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    out["recommendation"] = {"id": rec.id, "name": rec.name} if rec else None
    return out


@router.post("/migration")
def migration_preview(body: MigrationRequest, db: Session = DB) -> dict[str, Any]:
    """Preview moving endpoints into a region with refactored subnets (nothing is saved)."""
    return _migrate(db, body)


@router.post("/migration.csv", response_class=PlainTextResponse)
def migration_csv(body: MigrationRequest, db: Session = DB) -> Response:
    """The per-server address plan (old IP -> new subnet, proposed new IP) as CSV."""
    text = core.moves_csv(_migrate(db, body))
    return Response(text, media_type="text/csv",
                    headers={"Content-Disposition": 'attachment; filename="region-migration.csv"'})


@router.post("/migration/plan", status_code=201)
def migration_plan(body: MigrationRequest, request: Request, db: Session = DB) -> dict[str, Any]:
    """Save the migration's target layout as a re-subnet plan (refine it, compare it, export rules)."""
    out = _migrate(db, body)
    if out["summary"]["unallocated_subnets"]:
        raise HTTPException(status_code=409, detail="some subnets did not fit in the target region; add ranges first")
    p = out["plan"]
    plan = SubnetPlan(name=p["name"][:200], description=p["description"], base_cidr=p["base_cidr"],
                      recommendation_id=body.recommendation_id if body.strategy == "recommendation" else None,
                      seed="region-migration", subnets=p["subnets"], assignments=p["assignments"],
                      created_by=_actor(request))
    db.add(plan)
    db.commit()
    return {"id": plan.id, "name": plan.name, "subnets": len(p["subnets"]), "assignments": len(p["assignments"])}


@router.get("/{region_id}")
def get_region(region_id: int, db: Session = DB) -> dict[str, Any]:
    return region_out(_get(db, region_id))


@router.patch("/{region_id}")
def update_region(region_id: int, body: RegionBody, db: Session = DB) -> dict[str, Any]:
    r = _get(db, region_id)
    data = body.model_dump(exclude_unset=True)
    _check(db, r, data.get("name"), body.ranges if "ranges" in data else None)
    for k in ("name", "kind", "provider", "location", "description"):
        if k in data and (data[k] is not None or k in ("provider", "location", "description")):
            setattr(r, k, data[k])
    if "ranges" in data and body.ranges is not None:
        _set_ranges(r, body.ranges)
    db.commit()
    return region_out(r)


@router.delete("/{region_id}", status_code=204)
def delete_region(region_id: int, db: Session = DB) -> Response:
    db.delete(_get(db, region_id))
    db.commit()
    return Response(status_code=204)
