"""Segmentation policies (requirements the recommended design must satisfy)."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException, Response
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..analysis import boundaries
from ..models import SegmentationPolicy
from .common import DB, not_found, policy_out

router = APIRouter(prefix="/api/v1/policies", tags=["policies"])


@router.get("/boundary-presets")
def boundary_presets() -> list[dict[str, Any]]:
    """Ready-made deny-first boundaries (e.g. no RDP / SMB between environments)."""
    return boundaries.PRESETS

POLICY_KINDS = (
    "zone_isolation", "separate", "together", "max_hosts", "deny_flow", "isolate_application", "environment_isolation",
    "server_type_access", "boundary",
)


def _str_list(params: dict, key: str, min_len: int = 0) -> list[str]:
    val = params.get(key)
    if not isinstance(val, list) or not all(isinstance(x, str) and x.strip() for x in val):
        raise ValueError(f"params.{key} must be a list of non-empty strings")
    if len(val) < min_len:
        raise ValueError(f"params.{key} needs at least {min_len} entries")
    return [x.strip() for x in val]


def _str(params: dict, key: str) -> str:
    val = params.get(key)
    if not isinstance(val, str) or not val.strip():
        raise ValueError(f"params.{key} must be a non-empty string")
    return val.strip()


def validate_policy(kind: str, params: dict[str, Any] | None) -> dict[str, Any]:
    """Validate and normalise policy params; raises ValueError with a readable message."""
    if kind not in POLICY_KINDS:
        raise ValueError(f"unknown policy kind {kind!r}; expected one of {', '.join(POLICY_KINDS)}")
    params = dict(params or {})
    if kind == "zone_isolation":
        params["zones"] = _str_list(params, "zones")  # [] = all zones
    elif kind in ("separate", "together"):
        params["applications"] = _str_list(params, "applications", 2)
    elif kind == "max_hosts":
        val = params.get("max_hosts")
        if isinstance(val, bool) or not isinstance(val, int) or val < 1:
            raise ValueError("params.max_hosts must be a positive integer")
    elif kind == "deny_flow":
        params["src_zone"] = _str(params, "src_zone")
        params["dst_zone"] = _str(params, "dst_zone")
    elif kind == "isolate_application":
        params["application"] = _str(params, "application")
    elif kind == "environment_isolation":
        params["environments"] = _str_list(params, "environments")  # [] = all environments
    elif kind == "server_type_access":
        params = boundaries.server_type_access(params)
    elif kind == "boundary":
        params = boundaries.normalise(params)
    return params


class PolicyIn(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    kind: str
    params: dict[str, Any] = Field(default_factory=dict)
    enabled: bool = True
    description: str | None = None


class PolicyPatch(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=200)
    kind: str | None = None
    params: dict[str, Any] | None = None
    enabled: bool | None = None
    description: str | None = None


def _validated(kind: str, params: dict | None) -> dict:
    try:
        return validate_policy(kind, params)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.get("")
def list_policies(db: Session = DB) -> list[dict]:
    return [policy_out(p) for p in db.scalars(select(SegmentationPolicy).order_by(SegmentationPolicy.id))]


@router.post("", status_code=201)
def create_policy(body: PolicyIn, db: Session = DB) -> dict:
    params = _validated(body.kind, body.params)
    p = SegmentationPolicy(name=body.name, kind=body.kind, params=params, enabled=body.enabled,
                           description=body.description)
    db.add(p)
    db.commit()
    return policy_out(p)


@router.get("/{policy_id}")
def get_policy(policy_id: int, db: Session = DB) -> dict:
    p = db.get(SegmentationPolicy, policy_id)
    if p is None:
        raise not_found("policy", policy_id)
    return policy_out(p)


@router.patch("/{policy_id}")
def update_policy(policy_id: int, body: PolicyPatch, db: Session = DB) -> dict:
    p = db.get(SegmentationPolicy, policy_id)
    if p is None:
        raise not_found("policy", policy_id)
    data = body.model_dump(exclude_unset=True)
    if "kind" in data or "params" in data:
        kind = data.get("kind") or p.kind
        params = data["params"] if data.get("params") is not None else (p.params or {})
        data["kind"], data["params"] = kind, _validated(kind, params)
    for k, v in data.items():
        if v is None and k in ("name", "enabled"):
            continue
        setattr(p, k, v)
    db.commit()
    return policy_out(p)


@router.delete("/{policy_id}", status_code=204)
def delete_policy(policy_id: int, db: Session = DB) -> Response:
    p = db.get(SegmentationPolicy, policy_id)
    if p is None:
        raise not_found("policy", policy_id)
    db.delete(p)
    db.commit()
    return Response(status_code=204)
