"""Optional Claude refinement of the algorithmic subnet proposal.

Flow:
1. Send Claude a compact summary: units (zone, size, current subnet), the top
   edges by connections, enabled policies, the algorithmic proposal and its
   metrics.
2. Claude answers with structured JSON (``output_config.format`` json_schema):
   unit moves (a move to an unknown subnet name creates a new subnet, so merges
   and splits are expressed as moves), better subnet names, a rationale per
   subnet and an overall summary.
3. Validation: every move goes through the optimizer's constraint checker
   (``Layout.check_place``) and is rejected if it would break a hard
   constraint. The AI layout is accepted only if inter-subnet connections do not
   grow by more than ``tolerance`` (relative, default 2%); otherwise the
   algorithmic layout is kept, but names/rationales are still used.

AI never fails a recommendation: any error yields ``ai.used = false`` and the
reason in ``ai.error``. The Claude client is injectable (tests pass a fake).
"""

from __future__ import annotations

import json
import logging
import os
from dataclasses import dataclass, field
from typing import Any

from pydantic import BaseModel, ValidationError

from ..config import get_settings
from .optimizer import Layout, Problem, _slug

log = logging.getLogger(__name__)

MAX_TOKENS = 16000
MAX_EDGES = 150
MAX_UNITS = 600
DEFAULT_TOLERANCE = 0.02

SYSTEM_PROMPT = """You are a senior network security architect. You review subnet designs produced by \
a graph-partitioning optimizer for an existing environment whose observed application traffic is given.

Goals, in priority order:
1. Never break the hard constraints: zone partitions (units in different partitions can never share a \
subnet), isolate_application, separate, together and the per-subnet host capacity. The caller rejects \
any move that breaks one, so do not propose such moves.
2. Minimise traffic crossing subnet boundaries (every crossing needs firewall rules).
3. Make subnets reflect application tiers and ownership where this does not noticeably increase crossing.

Propose only moves that clearly help; an empty move list is a fine answer. A move to a subnet name \
that does not exist yet creates a new subnet (use this to split); moving all units of one subnet into \
another merges them. Subnet names must be short lowercase identifiers like "dmz-web" or "pci-payments" \
(letters, digits, dashes), unique, and should start with the subnet's zone. Write a one or two sentence \
rationale for every final subnet and a short overall summary."""

RESPONSE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "moves": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "unit": {"type": "string"},
                    "to_subnet": {"type": "string"},
                    "reason": {"type": "string"},
                },
                "required": ["unit", "to_subnet", "reason"],
                "additionalProperties": False,
            },
        },
        "subnet_names": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {"subnet": {"type": "string"}, "new_name": {"type": "string"}},
                "required": ["subnet", "new_name"],
                "additionalProperties": False,
            },
        },
        "rationales": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {"subnet": {"type": "string"}, "rationale": {"type": "string"}},
                "required": ["subnet", "rationale"],
                "additionalProperties": False,
            },
        },
        "summary": {"type": "string"},
    },
    "required": ["moves", "subnet_names", "rationales", "summary"],
    "additionalProperties": False,
}


class Move(BaseModel):
    unit: str
    to_subnet: str
    reason: str = ""


class SubnetName(BaseModel):
    subnet: str
    new_name: str


class Rationale(BaseModel):
    subnet: str
    rationale: str


class Proposal(BaseModel):
    moves: list[Move] = []
    subnet_names: list[SubnetName] = []
    rationales: list[Rationale] = []
    summary: str = ""


@dataclass
class AIOutcome:
    layout: Layout
    names: dict[int, str] = field(default_factory=dict)
    rationales: dict[int, str] = field(default_factory=dict)
    block: dict[str, Any] = field(default_factory=dict)


class AIUnavailable(Exception):
    pass


def _block(used: bool, model: str | None, summary: str = "", changes=None, error: str | None = None) -> dict:
    return {"used": used, "model": model, "summary": summary, "changes": list(changes or []), "error": error}


# --------------------------------------------------------------------------- prompt


def build_summary(problem: Problem, layout: Layout, names: dict[int, str]) -> dict[str, Any]:
    cr = problem.crossing(layout)
    units = []
    for uid in sorted(problem.units, key=lambda u: (-problem.deg.get(u, 0.0), u))[:MAX_UNITS]:
        u = problem.units[uid]
        units.append(
            {
                "unit": uid,
                "zone": u.zone,
                **({"environment": sorted(u.envs, key=lambda e: -u.envs[e])[0]} if u.envs else {}),
                "partition": u.partition,
                "endpoints": u.size,
                "subnet": names[layout.unit_group[uid]],
                **({"isolated": True} if u.iso else {}),
            }
        )
    edges = []
    pairs: dict[tuple[str, str], dict] = {}
    for (a, b), rec in problem.uedges.items():
        if a == b:
            continue
        key = (min(a, b), max(a, b))
        agg = pairs.setdefault(key, {"connections": 0.0, "services": set()})
        agg["connections"] += rec["connections"]
        agg["services"].update(f"{p}/{port}" if port is not None else p for p, port in rec["services"])
    for (a, b), agg in sorted(pairs.items(), key=lambda kv: (-kv[1]["connections"], kv[0]))[:MAX_EDGES]:
        edges.append(
            {
                "a": a,
                "b": b,
                "connections": int(round(agg["connections"])),
                "services": sorted(agg["services"])[:6],
            }
        )
    subnets = []
    for g in problem.ordered_groups(layout):
        subnets.append(
            {
                "name": names[g],
                "zone": problem.group_zone(layout, g),
                "partition": layout.part[g],
                "endpoints": layout.size[g],
                "units": sorted(layout.members[g]),
            }
        )
    constraints = {
        "max_hosts_per_subnet": problem.capacity,
        "isolated_zone_partitions": sorted(problem.isolated_zones) or ("all zones" if problem.isolate_all_zones else []),
        "isolated_environments": sorted(problem.isolated_envs) or ("all environments" if problem.isolate_all_envs else []),
        "separate": [apps for _, apps in problem.separate],
        "together": [apps for _, apps in problem.together],
        "isolate_application": sorted(problem.isolate),
        "deny_flow": [{"src_zone": s, "dst_zone": d} for _, s, d in problem.deny],
    }
    return {
        "constraints": constraints,
        "metrics": {
            "total_connections": int(round(cr["total_connections"])),
            "inter_subnet_connections": int(round(cr["inter_subnet_connections"])),
            "crossing_ratio": round(cr["crossing_ratio"], 4),
        },
        "subnets": subnets,
        "units": units,
        "top_edges": edges,
        "notes": {
            "unit_ids": "units are identified by 'unit'; external (internet) nodes are never placed in subnets",
            "truncated_units": max(0, len(problem.units) - MAX_UNITS),
        },
    }


def _make_client():
    try:
        import anthropic  # noqa: F401
    except ImportError as exc:  # pragma: no cover - depends on environment
        raise AIUnavailable("anthropic SDK not installed (pip install 'netflowviz[ai]')") from exc
    import anthropic

    # Credentials resolve from ANTHROPIC_API_KEY / ANTHROPIC_AUTH_TOKEN / an `ant auth login` profile.
    return anthropic.Anthropic(max_retries=2 if _has_env_credentials() else 0, timeout=300.0)


def _has_env_credentials() -> bool:
    return bool(os.environ.get("ANTHROPIC_API_KEY") or os.environ.get("ANTHROPIC_AUTH_TOKEN"))


def call_claude(client: Any, model: str, summary: dict[str, Any]) -> Proposal:
    """One structured-output request; raises AIUnavailable on refusal/truncation/bad output."""
    prompt = (
        "Here is the current environment and the optimizer's subnet proposal as JSON. "
        "Suggest improvements following your instructions and return the JSON response.\n\n"
        + json.dumps(summary, separators=(",", ":"), sort_keys=True)
    )
    with client.messages.stream(
        model=model,
        max_tokens=MAX_TOKENS,
        system=SYSTEM_PROMPT,
        messages=[{"role": "user", "content": prompt}],
        output_config={
            "effort": "high",
            "format": {"type": "json_schema", "schema": RESPONSE_SCHEMA},
        },
    ) as stream:
        message = stream.get_final_message()

    if message.stop_reason == "refusal":
        details = getattr(message, "stop_details", None)
        expl = getattr(details, "explanation", None) if details else None
        raise AIUnavailable(f"Claude declined the request{': ' + expl if expl else ''}")
    if message.stop_reason == "max_tokens":
        raise AIUnavailable("Claude response was truncated (max_tokens)")
    text = next((b.text for b in message.content if getattr(b, "type", None) == "text"), None)
    if not text:
        raise AIUnavailable("Claude returned no text content")
    try:
        return Proposal.model_validate(json.loads(text))
    except (json.JSONDecodeError, ValidationError) as exc:
        raise AIUnavailable(f"could not parse Claude response: {exc}") from exc


def _api_error_message(exc: Exception) -> str | None:
    """Map SDK errors to a short reason; None if not an SDK error."""
    try:
        import anthropic
    except ImportError:  # pragma: no cover
        return None
    if isinstance(exc, anthropic.AuthenticationError):
        return "no valid Anthropic credentials (set ANTHROPIC_API_KEY or ANTHROPIC_AUTH_TOKEN)"
    if isinstance(exc, anthropic.PermissionDeniedError):
        return "Anthropic API key lacks permission for this model"
    if isinstance(exc, anthropic.NotFoundError):
        return "model not found - check NETFLOWVIZ_AI_MODEL"
    if isinstance(exc, anthropic.RateLimitError):
        return "Anthropic API rate limited; try again later"
    if isinstance(exc, anthropic.BadRequestError):
        return f"Anthropic API rejected the request: {getattr(exc, 'message', exc)}"
    if isinstance(exc, anthropic.APIStatusError):
        return f"Anthropic API error {exc.status_code}: {getattr(exc, 'message', exc)}"
    if isinstance(exc, anthropic.APIConnectionError):
        return "could not reach the Anthropic API"
    if isinstance(exc, anthropic.AnthropicError):
        msg = str(exc)
        if "api_key" in msg.lower() or "auth" in msg.lower() or "credential" in msg.lower():
            return "no Anthropic credentials configured (set ANTHROPIC_API_KEY or ANTHROPIC_AUTH_TOKEN)"
        return f"Anthropic SDK error: {msg}"
    return None


# --------------------------------------------------------------------------- apply / validate


def apply_proposal(
    problem: Problem,
    layout: Layout,
    names: dict[int, str],
    proposal: Proposal,
    tolerance: float = DEFAULT_TOLERANCE,
) -> tuple[Layout, dict[int, str], dict[int, str], list[str], bool]:
    """Validate and apply a proposal. Returns (layout, names, rationales, changes, accepted)."""
    changes: list[str] = []
    new = layout.copy()
    by_name: dict[str, int] = {n: g for g, n in names.items()}
    slug_map = {_slug(n, 60): g for n, g in by_name.items()}
    created: dict[str, int] = {}
    applied = 0
    for mv in proposal.moves:
        uid = mv.unit
        if uid not in problem.units:
            changes.append(f"rejected move of unknown unit {uid!r}")
            continue
        src_g = new.unit_group[uid]
        target = next(
            (
                g
                for g in (by_name.get(mv.to_subnet), slug_map.get(_slug(mv.to_subnet, 60)), created.get(mv.to_subnet))
                if g is not None
            ),
            None,
        )
        is_new = target is None
        if is_new:
            target = new.new_group(problem.units[uid].partition)
        if target == src_g:
            continue
        reason = new.check_place(uid, target)
        if reason:
            changes.append(f"rejected move {uid} -> {mv.to_subnet}: {reason}")
            continue
        new.place(uid, target)
        if is_new:
            created[mv.to_subnet] = target
        applied += 1
        changes.append(
            f"moved {uid} from {names.get(src_g, src_g)} to {mv.to_subnet}" + (f": {mv.reason}" if mv.reason else "")
        )

    accepted = True
    if applied:
        before = problem.crossing(layout)
        after = problem.crossing(new)
        limit = before["inter_subnet_connections"] * (1 + tolerance) + 1e-9
        if after["inter_subnet_connections"] > limit:
            accepted = False
            changes = [c for c in changes if not c.startswith("moved ")]
            changes.append(
                f"reverted {applied} AI move(s): crossing would rise from {before['crossing_ratio']:.2%} "
                f"to {after['crossing_ratio']:.2%} (tolerance {tolerance:.0%})"
            )
            new = layout
        else:
            changes.append(
                f"accepted {applied} AI move(s): crossing {before['crossing_ratio']:.2%} -> {after['crossing_ratio']:.2%}"
            )
    else:
        new = layout

    live = set(new.groups())
    lookup = dict(by_name)
    if accepted:
        lookup.update(created)

    def resolve(name: str) -> int | None:
        g = lookup.get(name)
        if g is None:
            g = slug_map.get(_slug(name, 60))
        return g if g in live else None

    out_names: dict[int, str] = {}
    used: set[str] = set()
    for item in proposal.subnet_names:
        g = resolve(item.subnet)
        nm = _slug(item.new_name, 60)
        if g is None or not nm or nm in used:
            continue
        out_names[g] = nm
        used.add(nm)
        if nm != _slug(names.get(g, ""), 60):
            changes.append(f"renamed {item.subnet} -> {nm}")
    if accepted:  # name new subnets created by moves after the name Claude used for them
        for nm, g in created.items():
            if g in live and g not in out_names and _slug(nm, 60) not in used:
                out_names[g] = _slug(nm, 60)
                used.add(out_names[g])
    rationales: dict[int, str] = {}
    for item in proposal.rationales:
        g = resolve(item.subnet)
        if g is None and item.subnet in out_names.values():
            g = next(k for k, v in out_names.items() if v == item.subnet)
        if g is not None and item.rationale.strip():
            rationales[g] = item.rationale.strip()
    return new, out_names, rationales, changes, accepted


def refine(
    problem: Problem,
    layout: Layout,
    use_ai: bool = True,
    client: Any = None,
    model: str | None = None,
    tolerance: float = DEFAULT_TOLERANCE,
) -> AIOutcome:
    """Ask Claude to refine ``layout``. Never raises."""
    settings = get_settings()
    model = model or settings.ai_model
    if not use_ai:
        return AIOutcome(layout, block=_block(False, None, error="AI refinement not requested (use_ai=false)"))
    if client is None and not settings.ai_enabled:
        return AIOutcome(layout, block=_block(False, None, error="AI disabled (NETFLOWVIZ_AI_ENABLED=0)"))
    if not problem.units:
        return AIOutcome(layout, block=_block(False, model, error="nothing to refine (no placeable units)"))
    try:
        if client is None:
            client = _make_client()
        names = problem.name_groups(layout)
        proposal = call_claude(client, model, build_summary(problem, layout, names))
        new, out_names, rationales, changes, _accepted = apply_proposal(
            problem, layout, names, proposal, tolerance
        )
        return AIOutcome(new, out_names, rationales, _block(True, model, proposal.summary, changes))
    except AIUnavailable as exc:
        return AIOutcome(layout, block=_block(False, model, error=str(exc)))
    except Exception as exc:  # noqa: BLE001 - AI must never fail the recommendation
        msg = _api_error_message(exc)
        if msg is None and "authentication method" in str(exc):
            msg = ("AI not used: no Claude credentials configured. Set ANTHROPIC_API_KEY "
                   "(or run `ant auth login`) on the server to enable AI review.")
        if msg is None:
            log.exception("AI refinement failed")
            msg = f"AI refinement failed: {type(exc).__name__}: {exc}"
        return AIOutcome(layout, block=_block(False, model, error=msg))
