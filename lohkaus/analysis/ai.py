"""Optional AI refinement of the algorithmic subnet proposal.

Two interchangeable backends (``LOHKAUS_AI_PROVIDER``):

* ``anthropic`` (default) - Claude via the Anthropic SDK with structured outputs.
* ``openai`` - any OpenAI-compatible Chat Completions endpoint (OpenAI, Azure OpenAI, vLLM, Ollama,
  LM Studio, LocalAI, llama.cpp server, LiteLLM, ...) via the ``openai`` SDK and ``LOHKAUS_AI_BASE_URL``.
  JSON is requested with ``response_format`` json_schema (strict); when the server rejects that, the
  request is retried with ``json_object`` and then with prompt-only JSON (``LOHKAUS_AI_JSON_MODE``
  picks the starting mode). Prompt-only answers are parsed leniently (code fences, surrounding text).

Only the transport differs: prompt, response schema, pydantic validation, constraint checking and the
acceptance tolerance below are shared.

Flow:
1. Send the model a compact summary: units (zone, size, current subnet), the top
   edges by connections, enabled policies, the algorithmic proposal and its
   metrics.
2. The model answers with structured JSON (Anthropic: ``output_config.format`` json_schema):
   unit moves (a move to an unknown subnet name creates a new subnet, so merges
   and splits are expressed as moves), better subnet names, a rationale per
   subnet and an overall summary.
3. Validation: every move goes through the optimizer's constraint checker
   (``Layout.check_place``) and is rejected if it would break a hard
   constraint. The AI layout is accepted only if inter-subnet connections do not
   grow by more than ``tolerance`` (relative, default 2%); otherwise the
   algorithmic layout is kept, but names/rationales are still used.

AI never fails a recommendation: any error yields ``ai.used = false`` and the
reason in ``ai.error``. The SDK client is injectable (tests pass a fake).
"""

from __future__ import annotations

import json
import logging
import os
import re
from dataclasses import dataclass, field
from typing import Any

from pydantic import BaseModel, ValidationError

from ..config import AI_JSON_MODES, AI_PROVIDERS, Settings, get_settings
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
subnet), isolate_application, dedicated_zone (the application is alone \
in its zone), separate, together, core services (units marked core_service only share \
subnets with other core services), boundaries (units on the two sides of a deny boundary never share a \
subnet) and the per-subnet host capacity. The caller rejects \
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


def _block(
    used: bool,
    model: str | None,
    summary: str = "",
    changes=None,
    error: str | None = None,
    provider: str | None = None,
) -> dict:
    return {
        "used": used,
        "provider": provider,
        "model": model,
        "summary": summary,
        "changes": list(changes or []),
        "error": error,
    }


# --------------------------------------------------------------------------- prompt


def build_summary(problem: Problem, layout: Layout, names: dict[int, str]) -> dict[str, Any]:
    cr = problem.crossing(layout)
    units = []
    for uid in sorted(problem.units, key=lambda u: (-problem.deg.get(u, 0.0), u))[:MAX_UNITS]:
        u = problem.units[uid]
        units.append(
            {
                "unit": uid,
                "zone": u.dedicated or u.zone,
                **({"environment": sorted(u.envs, key=lambda e: -u.envs[e])[0]} if u.envs else {}),
                "partition": u.partition,
                "endpoints": u.size,
                "subnet": names[layout.unit_group[uid]],
                **({"isolated": True} if u.iso else {}),
                **({"core_service": u.core} if u.core else {}),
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
        "dedicated_zone": sorted(problem.dedicated),
        "deny_flow": [{"src_zone": s, "dst_zone": d} for _, s, d in problem.deny],
        "boundaries": [{"name": b.name, "rule": b.describe()} for b in problem.boundaries],
        "core_services": "core service units (DNS, AD, NTP, monitoring, jump hosts...) get shared-services subnets; "
                         "their traffic is not used for grouping and gets broad rules",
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


def user_prompt(summary: dict[str, Any]) -> str:
    return (
        "Here is the current environment and the optimizer's subnet proposal as JSON. "
        "Suggest improvements following your instructions and return the JSON response.\n\n"
        + json.dumps(summary, separators=(",", ":"), sort_keys=True)
    )


def parse_proposal(text: str, who: str, lenient: bool = False) -> Proposal:
    """Validate the model's JSON answer. ``lenient`` also accepts fenced / embedded JSON."""
    try:
        data = extract_json(text) if lenient else json.loads(text)
        return Proposal.model_validate(data)
    except (json.JSONDecodeError, ValidationError, ValueError) as exc:
        raise AIUnavailable(f"could not parse {who} response: {exc}") from exc


_THINK_RE = re.compile(r"<think>.*?</think>", re.DOTALL | re.IGNORECASE)
_FENCE_RE = re.compile(r"```(?:json|JSON)?\s*\n?(.*?)```", re.DOTALL)


def extract_json(text: str) -> dict[str, Any]:
    """First JSON object in ``text``: plain, inside ```json fences, or embedded in prose.

    Reasoning models served by vLLM/Ollama may prefix ``<think>...</think>``; that is dropped.
    """
    text = _THINK_RE.sub("", text or "").strip()
    candidates = [text] + [m.group(1).strip() for m in _FENCE_RE.finditer(text)]
    for cand in candidates:
        try:
            data = json.loads(cand)
        except json.JSONDecodeError:
            continue
        if isinstance(data, dict):
            return data
    decoder = json.JSONDecoder()
    for i, ch in enumerate(text):
        if ch != "{":
            continue
        try:
            data, _ = decoder.raw_decode(text, i)
        except json.JSONDecodeError:
            continue
        if isinstance(data, dict):
            return data
    raise ValueError("no JSON object found in the model output")


# ---------------------------------------------------------------- clients


def _make_client(settings: Settings | None = None, provider: str | None = None):
    settings = settings or get_settings()
    provider = provider or settings.ai_provider
    if provider == "openai":
        return _make_openai_client(settings)
    return _make_anthropic_client(settings)


def _make_anthropic_client(settings: Settings):
    try:
        import anthropic  # noqa: F401
    except ImportError as exc:  # pragma: no cover - depends on environment
        raise AIUnavailable("anthropic SDK not installed (pip install 'lohkaus[ai]')") from exc
    import anthropic

    # Credentials resolve from LOHKAUS_AI_API_KEY, else ANTHROPIC_API_KEY / ANTHROPIC_AUTH_TOKEN /
    # an `ant auth login` profile.
    kwargs: dict[str, Any] = {}
    if settings.ai_api_key:
        kwargs["api_key"] = settings.ai_api_key
    if settings.ai_base_url:
        kwargs["base_url"] = settings.ai_base_url
    return anthropic.Anthropic(
        max_retries=2 if _has_env_credentials(settings) else 0, timeout=settings.ai_timeout, **kwargs
    )


def _has_env_credentials(settings: Settings | None = None) -> bool:
    if settings is not None and settings.ai_api_key:
        return True
    return bool(os.environ.get("ANTHROPIC_API_KEY") or os.environ.get("ANTHROPIC_AUTH_TOKEN"))


NO_KEY_PLACEHOLDER = "not-needed"


def _make_openai_client(settings: Settings):
    try:
        import openai
    except ImportError as exc:  # pragma: no cover - depends on environment
        raise AIUnavailable("openai SDK not installed (pip install 'lohkaus[openai]')") from exc
    key = settings.ai_api_key
    if not key and not settings.ai_base_url:
        raise AIUnavailable(
            "AI not used: no OpenAI API key configured. Set LOHKAUS_AI_API_KEY (or OPENAI_API_KEY), "
            "or point LOHKAUS_AI_BASE_URL at a self-hosted OpenAI-compatible server."
        )
    # Self-hosted servers usually ignore the key, but the SDK requires one.
    return openai.OpenAI(
        api_key=key or NO_KEY_PLACEHOLDER,
        base_url=settings.ai_base_url or None,
        timeout=settings.ai_timeout,
        max_retries=2,
    )


# ---------------------------------------------------------------- transports


def call_claude(client: Any, model: str, summary: dict[str, Any]) -> Proposal:
    """One structured-output request; raises AIUnavailable on refusal/truncation/bad output."""
    with client.messages.stream(
        model=model,
        max_tokens=MAX_TOKENS,
        system=SYSTEM_PROMPT,
        messages=[{"role": "user", "content": user_prompt(summary)}],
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
    return parse_proposal(text, "Claude")


SCHEMA_INSTRUCTIONS = (
    "\n\nRespond with a single JSON object only (no prose, no code fences) that matches this JSON schema:\n"
    + json.dumps(RESPONSE_SCHEMA, separators=(",", ":"))
)

_NEXT_MODE = {"schema": "json_object", "json_object": "none"}
_UNSUPPORTED_HINTS = (
    "response_format", "json_schema", "json_object", "structured", "schema", "not supported",
    "unsupported", "unknown field", "extra inputs", "unrecognized", "invalid type",
)


def _response_format(mode: str) -> dict[str, Any] | None:
    if mode == "schema":
        return {
            "type": "json_schema",
            "json_schema": {"name": "subnet_refinement", "schema": RESPONSE_SCHEMA, "strict": True},
        }
    if mode == "json_object":
        return {"type": "json_object"}
    return None


def _format_unsupported(exc: Exception) -> bool:
    """True if a 400/422 looks like the server does not support the requested response_format."""
    status = getattr(exc, "status_code", None)
    if status not in (400, 422):
        return False
    text = f"{getattr(exc, 'message', '')} {getattr(exc, 'body', '')} {exc}".lower()
    return any(h in text for h in _UNSUPPORTED_HINTS)


def call_openai(
    client: Any,
    model: str,
    summary: dict[str, Any],
    json_mode: str = "schema",
    notes: list[str] | None = None,
) -> Proposal:
    """Chat Completions request against an OpenAI-compatible endpoint.

    Falls back schema -> json_object -> none when the server rejects ``response_format``; each
    fallback is recorded in ``notes``. Raises AIUnavailable on refusal/truncation/bad output.
    """
    if json_mode not in AI_JSON_MODES:
        raise AIUnavailable(f"invalid LOHKAUS_AI_JSON_MODE {json_mode!r} (use one of {', '.join(AI_JSON_MODES)})")
    prompt = user_prompt(summary)
    mode = json_mode
    while True:
        system = SYSTEM_PROMPT if mode == "schema" else SYSTEM_PROMPT + SCHEMA_INSTRUCTIONS
        kwargs: dict[str, Any] = {
            "model": model,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": prompt}],
        }
        fmt = _response_format(mode)
        if fmt is not None:
            kwargs["response_format"] = fmt
        try:
            completion = client.chat.completions.create(**kwargs)
            break
        except Exception as exc:  # noqa: BLE001 - re-raised unless it is a format rejection
            nxt = _NEXT_MODE.get(mode)
            if nxt is None or not _format_unsupported(exc):
                raise
            log.info("AI endpoint rejected response_format %s (%s); retrying with %s", mode, exc, nxt)
            if notes is not None:
                notes.append(f"endpoint does not support response_format {mode!r}; fell back to {nxt!r}")
            mode = nxt

    choices = getattr(completion, "choices", None) or []
    if not choices:
        raise AIUnavailable("AI endpoint returned no choices")
    choice = choices[0]
    message = getattr(choice, "message", None)
    refusal = getattr(message, "refusal", None)
    finish = getattr(choice, "finish_reason", None)
    if refusal:
        raise AIUnavailable(f"the model declined the request: {refusal}")
    if finish == "content_filter":
        raise AIUnavailable("the model declined the request (content filter)")
    if finish == "length":
        raise AIUnavailable("AI response was truncated (finish_reason=length); use a model with a larger context")
    text = getattr(message, "content", None)
    if isinstance(text, list):  # some servers return content parts
        text = "".join(p.get("text", "") if isinstance(p, dict) else getattr(p, "text", "") for p in text)
    if not text:
        raise AIUnavailable("AI endpoint returned no text content")
    return parse_proposal(text, "AI", lenient=True)


# ---------------------------------------------------------------- errors


def _api_error_message(exc: Exception, settings: Settings | None = None) -> str | None:
    """Map SDK errors to a short reason; None if not an SDK error."""
    msg = _anthropic_error_message(exc)
    if msg is None:
        msg = _openai_error_message(exc, settings or get_settings())
    return msg


def _anthropic_error_message(exc: Exception) -> str | None:
    try:
        import anthropic
    except ImportError:  # pragma: no cover
        return None
    if isinstance(exc, anthropic.AuthenticationError):
        return "no valid Anthropic credentials (set ANTHROPIC_API_KEY or ANTHROPIC_AUTH_TOKEN)"
    if isinstance(exc, anthropic.PermissionDeniedError):
        return "Anthropic API key lacks permission for this model"
    if isinstance(exc, anthropic.NotFoundError):
        return "model not found - check LOHKAUS_AI_MODEL"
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


def endpoint_label(settings: Settings) -> str:
    """Base URL reduced to scheme://host[:port] (never credentials or paths)."""
    return public_base_url(settings.ai_base_url) or "the OpenAI API"


def public_base_url(url: str) -> str:
    from urllib.parse import urlsplit

    if not url:
        return ""
    try:
        parts = urlsplit(url)
        host = parts.hostname or ""
        port = parts.port
    except ValueError:
        return ""
    if not host:
        return ""
    if ":" in host:
        host = f"[{host}]"
    return f"{parts.scheme or 'http'}://{host}{f':{port}' if port else ''}"


def _openai_error_message(exc: Exception, settings: Settings) -> str | None:
    try:
        import openai
    except ImportError:  # pragma: no cover
        return None
    where = endpoint_label(settings)
    detail = getattr(exc, "message", None) or str(exc)
    if isinstance(exc, openai.AuthenticationError):
        return f"API key rejected by {where} (set LOHKAUS_AI_API_KEY or OPENAI_API_KEY)"
    if isinstance(exc, openai.PermissionDeniedError):
        return f"API key lacks permission for this model at {where}"
    if isinstance(exc, openai.NotFoundError):
        return f"model or endpoint not found at {where} - check LOHKAUS_AI_MODEL and LOHKAUS_AI_BASE_URL"
    if isinstance(exc, openai.RateLimitError):
        return f"{where} rate limited the request; try again later"
    if isinstance(exc, (openai.BadRequestError, openai.UnprocessableEntityError)):
        return f"{where} rejected the request: {detail}"
    if isinstance(exc, openai.APIStatusError):
        return f"AI endpoint error {exc.status_code} from {where}: {detail}"
    if isinstance(exc, openai.APITimeoutError):
        return f"AI request to {where} timed out after {settings.ai_timeout:g}s (raise LOHKAUS_AI_TIMEOUT)"
    if isinstance(exc, openai.APIConnectionError):
        return f"could not reach the AI endpoint at {where} (check LOHKAUS_AI_BASE_URL)"
    if isinstance(exc, openai.OpenAIError):
        return f"OpenAI SDK error: {detail}"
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
    provider: str | None = None,
    proposal: Proposal | None = None,
) -> AIOutcome:
    """Ask the configured AI backend to refine ``layout``. Never raises.

    ``proposal``: a review written elsewhere (an AI chat through the MCP endpoint or pasted back from
    the copy/paste prompt). No backend is called; the proposal goes through the same validation, and
    ``provider`` / ``model`` only label the ``ai`` block."""
    if proposal is not None:
        names = problem.name_groups(layout)
        new, out_names, rationales, changes, _accepted = apply_proposal(problem, layout, names, proposal, tolerance)
        return AIOutcome(new, out_names, rationales,
                         _block(True, model or "AI chat", proposal.summary, changes, provider=provider or "chat"))
    settings = get_settings()
    provider = (provider or settings.ai_provider or "anthropic").lower()
    model = model or settings.ai_model

    def fail(error: str, with_model: bool = True) -> AIOutcome:
        return AIOutcome(
            layout,
            block=_block(False, model if with_model else None, error=error,
                         provider=provider if with_model else None),
        )

    if not use_ai:
        return fail("AI refinement not requested (use_ai=false)", with_model=False)
    if client is None and not settings.ai_enabled:
        return fail("AI disabled (LOHKAUS_AI_ENABLED=0)", with_model=False)
    if provider not in AI_PROVIDERS:
        return fail(f"unknown AI provider {provider!r} (LOHKAUS_AI_PROVIDER must be one of "
                    f"{', '.join(AI_PROVIDERS)})")
    if not model:
        return fail("AI not used: no model configured for the openai provider. Set LOHKAUS_AI_MODEL "
                    "to a model served by the endpoint (e.g. gpt-4o, llama3.1:70b, Qwen/Qwen2.5-72B-Instruct).")
    if not problem.units:
        return fail("nothing to refine (no placeable units)")
    try:
        if client is None:
            client = _make_client(settings, provider)
        names = problem.name_groups(layout)
        summary = build_summary(problem, layout, names)
        notes: list[str] = []
        if provider == "openai":
            proposal = call_openai(client, model, summary, settings.ai_json_mode, notes)
        else:
            proposal = call_claude(client, model, summary)
        new, out_names, rationales, changes, _accepted = apply_proposal(
            problem, layout, names, proposal, tolerance
        )
        return AIOutcome(
            new, out_names, rationales, _block(True, model, proposal.summary, notes + changes, provider=provider)
        )
    except AIUnavailable as exc:
        return fail(str(exc))
    except Exception as exc:  # noqa: BLE001 - AI must never fail the recommendation
        msg = _api_error_message(exc, settings)
        if msg is None and provider == "anthropic" and "authentication method" in str(exc):
            msg = ("AI not used: no Claude credentials configured. Set ANTHROPIC_API_KEY "
                   "(or run `ant auth login`) on the server to enable AI review.")
        if msg is None:
            log.exception("AI refinement failed")
            msg = f"AI refinement failed: {type(exc).__name__}: {exc}"
        return fail(msg)
