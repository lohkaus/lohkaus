"""Subnet list import (IPAM export, spreadsheet...): subnet, environment, server type, region and description per row.

Every row becomes a CIDR mapping marked as a current subnet, upserted by CIDR: only the values present in
the row change. Servers in the subnet get it as current subnet and get its environment and server type (their own values
win unless ``overwrite``). The region is optional: a subnet belongs to the region whose range contains it.
A row that names a region adds the subnet to that region's ranges when needed, creating the region if new.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable
from itertools import groupby
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from ..analysis.regions import UNMAPPED, RegionMatcher
from ..models import CidrMapping, Endpoint, Region, RegionRange
from .formats import _ParseError
from .mapping import apply_mappings, load_matcher

MAX_ERRORS = 50

# canonical field -> accepted headers, best first
ALIASES = {
    "cidr": ("cidr", "subnet", "subnet_cidr", "prefix", "network", "address_prefix", "address_range", "ip_range",
             "range", "network_address", "subnet_address"),
    "mask": ("mask", "netmask", "subnet_mask", "prefix_length", "prefixlen"),
    "environment": ("environment", "env", "stage", "lifecycle"),
    "server_type": ("server_type", "servertype", "type", "role", "server_role"),
    "region": ("region", "site", "datacenter", "data_center", "datacentre", "data_centre", "dc", "location"),
    "description": ("description", "name", "subnet_name", "comment", "comments", "notes", "vlan_name"),
}
LIMITS = {"environment": 64, "server_type": 64, "region": 200, "description": 2000}


def _canonical(raw: dict[str, Any]) -> dict[str, str]:
    values = {}
    for k, v in raw.items():
        text = "" if v is None or isinstance(v, (dict, list)) else str(v).strip()
        if text:
            values[re.sub(r"[\s\-./]+", "_", str(k).strip().lower()).strip("_")] = text
    out = {}
    for field, names in ALIASES.items():
        hit = next((values[n] for n in names if n in values), None)
        if hit:
            out[field] = hit[:LIMITS.get(field, 255)]
    return out


def _parse_subnet(rec: dict[str, str]) -> str:
    cidr = rec.get("cidr")
    if not cidr:
        raise ValueError("subnet is required")
    if "/" not in cidr:
        if not rec.get("mask"):
            raise ValueError(f"subnet {cidr!r} has no prefix length, e.g. 10.0.0.0/24")
        cidr = f"{cidr}/{rec['mask'].lstrip('/')}"
    try:
        return str(ipaddress.ip_network(cidr, strict=False))
    except ValueError as exc:
        raise ValueError(f"invalid subnet {cidr!r}") from exc


def import_subnets(db: Session, records: Iterable[Any], overwrite: bool = False,
                   actor: str | None = None) -> dict[str, Any]:
    """Upsert subnets and apply them to the known servers. Does not commit."""
    regions = {r.name.lower(): r for r in db.scalars(select(Region).options(selectinload(Region.ranges)))}
    range_owner = {x.cidr: r for r in regions.values() for x in r.ranges}
    existing: dict[str, CidrMapping] = {}
    for m in db.scalars(select(CidrMapping).where(CidrMapping.is_subnet == True).order_by(CidrMapping.id)):  # noqa: E712 (T-SQL has no IS 1)
        existing.setdefault(m.cidr, m)

    received = created = updated = failed = ranges_added = 0
    errors: list[str] = []
    new_regions: list[str] = []
    wanted: dict[str, str] = {}  # subnet -> region named in the file
    seen: set[str] = set()

    def fail(idx: int, msg: str) -> None:
        nonlocal failed
        failed += 1
        if len(errors) < MAX_ERRORS:
            errors.append(f"record {idx}: {msg}")

    for idx, raw in enumerate(records, 1):
        received += 1
        if not isinstance(raw, dict):
            fail(idx, raw.message if isinstance(raw, _ParseError) else "record must be an object")
            continue
        rec = _canonical(raw)
        try:
            cidr = _parse_subnet(rec)
        except ValueError as exc:
            fail(idx, str(exc))
            continue
        name = rec.get("region")
        if name == UNMAPPED:
            name = None
        owner = range_owner.get(cidr)
        if name and owner is not None and owner.name.lower() != name.lower():
            fail(idx, f"{cidr} is already a range of region {owner.name!r}, not {name!r}")
            continue
        m = existing.get(cidr)
        if m is None:
            m = existing[cidr] = CidrMapping(cidr=cidr, is_subnet=True)
            db.add(m)
            created += 1
        elif cidr not in seen:
            updated += 1
        seen.add(cidr)
        for f in ("environment", "server_type", "description"):
            if rec.get(f):
                setattr(m, f, rec[f])
        if name:
            wanted[cidr] = name

    # Widest subnets first, so that a subnet inside a range added by this file needs no range of its own.
    matcher = RegionMatcher(_ranges(regions.values()))
    def prefix(cidr: str) -> int:
        return int(cidr.rsplit("/", 1)[1])

    for _, cidrs in groupby(sorted(wanted, key=prefix), key=prefix):
        added = False
        for cidr in cidrs:
            name = wanted[cidr]
            if (matcher.region_of_subnet(cidr) or "").lower() == name.lower():
                continue
            region = regions.get(name.lower())
            if region is None:
                region = regions[name.lower()] = Region(name=name, kind="on-prem", created_by=actor)
                db.add(region)
                new_regions.append(name)
            region.ranges.append(RegionRange(cidr=cidr, description=existing[cidr].description))
            ranges_added += 1
            added = True
        if added:
            matcher = RegionMatcher(_ranges(regions.values()))
    db.flush()

    subnets = load_matcher(db)
    ips = [ip for ip in db.scalars(select(Endpoint.ip)) if any(str(r.network) in seen for r in subnets.candidates(ip))]
    servers = apply_mappings(db, overwrite=overwrite, ips=ips, matcher=subnets, subnets_only=True)
    outside = [c for c in existing if c in seen and matcher.region_of_subnet(c) is None]
    return {"received": received, "created": created, "updated": updated, "failed": failed, "errors": errors,
            "regions_created": new_regions, "ranges_added": ranges_added, "servers_updated": servers,
            "outside_regions": len(outside), "outside_examples": outside[:10]}


def _ranges(regions: Iterable[Region]) -> list[dict[str, Any]]:
    return [{"name": r.name, "ranges": [{"cidr": x.cidr} for x in r.ranges]} for r in regions]
