"""Remote MCP endpoint: a Claude chat reviews recommendations without a server-side API key.

``POST /mcp/t/<token>`` (for claude.ai custom connectors, which take a URL) or ``POST /mcp`` with
``Authorization: Bearer <token>`` (Claude Code: ``claude mcp add --transport http ...``). Tokens are the
short-lived chat links an admin creates (``api/chat.py``); a link only reaches the tools below.

Streamable HTTP, stateless, JSON responses (no SSE, no sessions). Dual-era:

* modern clients (protocol ``2026-07-28``): version and capabilities in each request's ``_meta``,
  ``server/discover``, the ``MCP-Protocol-Version`` / ``Mcp-Method`` / ``Mcp-Name`` headers are checked
  against the body, results carry ``resultType``;
* legacy clients (``2024-11-05`` .. ``2025-11-25``): ``initialize`` handshake (no ``Mcp-Session-Id``
  minted), ``ping``.

Tools: ``get_review_context`` (the optimizer proposal and environment summary, the same JSON the API-key
review sends), ``submit_review`` (a proposal, validated by ``ai.apply_proposal`` and stored as a new
recommendation), ``list_recommendations``, ``get_recommendation``.
"""

from __future__ import annotations

import base64
import binascii
import json
import logging
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import urlsplit

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, Response
from pydantic import ValidationError
from sqlalchemy import select
from starlette.concurrency import run_in_threadpool

from .. import __version__, auth
from ..analysis import ai
from ..analysis.service import review_context
from ..audit import record
from ..config import get_settings
from ..db import SessionLocal
from ..models import ChatLink, Recommendation
from . import chat

log = logging.getLogger("lohkaus.mcp")
router = APIRouter(include_in_schema=False)

MODERN_VERSIONS = ["2026-07-28"]
LEGACY_VERSIONS = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"]
PV = "io.modelcontextprotocol/protocolVersion"
SERVER_INFO = {"name": "lohkaus", "title": "Lohkaus", "version": __version__}
CAPABILITIES = {"tools": {"listChanged": False}}

# JSON-RPC / MCP error codes
PARSE_ERROR, INVALID_REQUEST, METHOD_NOT_FOUND, INVALID_PARAMS = -32700, -32600, -32601, -32602
HEADER_MISMATCH, UNSUPPORTED_VERSION = -32020, -32022

INSTRUCTIONS = """Lohkaus designs network subnets from observed traffic. Its optimizer proposes a subnet \
layout; you review it as a senior network security architect.

1. Call get_review_context. It returns your instructions, the environment summary (units, top traffic \
edges, segmentation constraints, the optimizer's subnets and metrics) and the JSON schema of a review.
2. Think it through, then call submit_review with your moves, subnet names, rationales and summary. \
Lohkaus checks every move against the hard constraints and the crossing tolerance, applies what passes \
and stores the result as a new recommendation. The answer lists what was applied or rejected.
3. Tell the user what you changed and the recommendation's link. You may revise and submit again.

list_recommendations and get_recommendation show earlier runs, for comparison."""

_PROPOSAL_PROPS = ai.RESPONSE_SCHEMA["properties"]
TOOLS: list[dict[str, Any]] = [
    {
        "name": "get_review_context",
        "title": "Get the subnet review context",
        "description": "The optimizer's subnet proposal to review, the environment summary, the hard "
                       "constraints, the reviewer instructions and the JSON schema submit_review expects.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
        "annotations": {"readOnlyHint": True, "openWorldHint": False},
    },
    {
        "name": "submit_review",
        "title": "Submit a subnet review",
        "description": "Submit your review of the proposal from get_review_context. Moves to a subnet name "
                       "that does not exist create a subnet; moving every unit of a subnet elsewhere merges it. "
                       "Moves that break a hard constraint are rejected, and all moves are reverted if they "
                       "raise cross-subnet traffic beyond the tolerance. Stores a new recommendation.",
        "inputSchema": {
            "type": "object",
            "properties": {
                **_PROPOSAL_PROPS,
                "name": {"type": "string", "maxLength": 200,
                         "description": "Optional name for the new recommendation"},
                "model": {"type": "string", "maxLength": 100,
                          "description": "Your model name, e.g. claude-opus-5-5 (shown with the review)"},
            },
            "required": ["moves", "subnet_names", "rationales", "summary"],
        },
        "annotations": {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False,
                        "openWorldHint": False},
    },
    {
        "name": "list_recommendations",
        "title": "List recommendations",
        "description": "Earlier recommendations (optimizer runs and reviews) with their key metrics.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
        "annotations": {"readOnlyHint": True, "openWorldHint": False},
    },
    {
        "name": "get_recommendation",
        "title": "Get a recommendation",
        "description": "One recommendation: run parameters, metrics, subnets with their applications and "
                       "rationales, the AI review block and segmentation violations.",
        "inputSchema": {"type": "object", "properties": {"id": {"type": "integer", "description": "Recommendation id"}},
                        "required": ["id"], "additionalProperties": False},
        "annotations": {"readOnlyHint": True, "openWorldHint": False},
    },
]


class RpcError(Exception):
    def __init__(self, code: int, message: str, http: int = 200, data: Any = None):
        super().__init__(message)
        self.code, self.message, self.http, self.data = code, message, http, data


class ToolError(Exception):
    """Reported to the model as a tool result with ``isError``, not as a protocol error."""


# --------------------------------------------------------------------------- HTTP
def _rpc_error(req_id: Any, err: RpcError) -> JSONResponse:
    body: dict[str, Any] = {"code": err.code, "message": err.message}
    if err.data is not None:
        body["data"] = err.data
    return JSONResponse({"jsonrpc": "2.0", "id": req_id, "error": body}, status_code=err.http)


def _origin_ok(request: Request) -> bool:
    origin = request.headers.get("origin")
    if not origin:
        return True  # server-to-server clients (claude.ai's connector backend, Claude Code) send none
    allowed = {f"{request.url.scheme}://{request.headers.get('host', '')}"}
    if get_settings().public_url:
        u = urlsplit(get_settings().public_url)
        allowed.add(f"{u.scheme}://{u.netloc}")
    return origin.rstrip("/") in allowed


def _bearer(request: Request) -> str:
    scheme, _, value = request.headers.get("authorization", "").partition(" ")
    return value.strip() if scheme.lower() == "bearer" else ""


@router.post("/mcp")
async def mcp_bearer(request: Request):
    return await _handle(request, _bearer(request))


@router.post("/mcp/t/{token}")
async def mcp_link(token: str, request: Request):
    return await _handle(request, token)


@router.api_route("/mcp", methods=["GET", "DELETE"])
@router.api_route("/mcp/t/{token}", methods=["GET", "DELETE"])
async def mcp_other(request: Request):
    # No standalone SSE stream and no sessions to end (stateless server).
    return Response(status_code=405, headers={"Allow": "POST"})


async def _handle(request: Request, token: str):
    if not _origin_ok(request):
        return _rpc_error(None, RpcError(INVALID_REQUEST, "origin not allowed", 403))
    try:
        msg = json.loads(await request.body())
    except (ValueError, UnicodeDecodeError):
        return _rpc_error(None, RpcError(PARSE_ERROR, "parse error: body is not JSON", 400))
    if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0" or not isinstance(msg.get("method"), str):
        return _rpc_error(None, RpcError(INVALID_REQUEST, "expected one JSON-RPC 2.0 request or notification", 400))
    if "id" not in msg:  # notification (e.g. notifications/initialized): nothing to do
        return Response(status_code=202)
    req_id = msg["id"]
    try:
        result = await run_in_threadpool(_dispatch, request, token, msg)
    except RpcError as err:
        return _rpc_error(req_id, err)
    except auth.AuthError as err:
        return JSONResponse({"jsonrpc": "2.0", "id": req_id, "error": {"code": INVALID_REQUEST, "message": err.detail}},
                            status_code=401, headers=err.headers)
    return JSONResponse({"jsonrpc": "2.0", "id": req_id, "result": result})


def _decode_header(value: str) -> str:
    if value.startswith("=?base64?") and value.endswith("?="):
        try:
            return base64.b64decode(value[9:-2], validate=True).decode()
        except (binascii.Error, UnicodeDecodeError) as exc:
            raise RpcError(HEADER_MISMATCH, "malformed base64 header value", 400) from exc
    return value


def _check_modern_headers(request: Request, method: str, params: dict[str, Any], version: str | None) -> None:
    h = request.headers
    for header, expected in (("mcp-protocol-version", version), ("mcp-method", method)):
        got = h.get(header)
        if got is None:
            raise RpcError(HEADER_MISMATCH, f"Header mismatch: missing {header} header", 400)
        if expected is not None and got != expected:
            raise RpcError(HEADER_MISMATCH, f"Header mismatch: {header} {got!r} does not match body {expected!r}", 400)
    if method == "tools/call":
        got = h.get("mcp-name")
        if got is None:
            raise RpcError(HEADER_MISMATCH, "Header mismatch: missing mcp-name header", 400)
        if _decode_header(got) != params.get("name"):
            raise RpcError(HEADER_MISMATCH, "Header mismatch: mcp-name does not match params.name", 400)


def _dispatch(request: Request, token: str, msg: dict[str, Any]) -> dict[str, Any]:
    method = msg["method"]
    params = msg.get("params") or {}
    if not isinstance(params, dict):
        raise RpcError(INVALID_PARAMS, "params must be an object", 400)
    meta = params.get("_meta") if isinstance(params.get("_meta"), dict) else {}
    version = meta.get(PV)
    modern = version is not None or method == "server/discover"
    if modern:
        _check_modern_headers(request, method, params, version)
        if version is not None and version not in MODERN_VERSIONS:
            raise RpcError(UNSUPPORTED_VERSION, "Unsupported protocol version", 400,
                           {"supported": MODERN_VERSIONS + LEGACY_VERSIONS, "requested": version})

    with SessionLocal() as db:
        link = chat.link_for_token(db, token)
        now = datetime.now(timezone.utc)
        if link.last_used_at is None or now - chat.utc(link.last_used_at) > timedelta(seconds=60):
            link.last_used_at = now
            db.commit()

        if method == "server/discover":
            return _modern({"supportedVersions": MODERN_VERSIONS, "capabilities": CAPABILITIES,
                            "instructions": INSTRUCTIONS, "ttlMs": 3_600_000, "cacheScope": "private"})
        if method == "initialize" and not modern:
            wanted = params.get("protocolVersion")
            return {"protocolVersion": wanted if wanted in LEGACY_VERSIONS else LEGACY_VERSIONS[0],
                    "capabilities": CAPABILITIES, "serverInfo": SERVER_INFO, "instructions": INSTRUCTIONS}
        if method == "ping" and not modern:
            return {}
        if method == "tools/list":
            out: dict[str, Any] = {"tools": TOOLS}
            return _modern({**out, "ttlMs": 3_600_000, "cacheScope": "private"}) if modern else out
        if method == "tools/call":
            name = params.get("name")
            args = params.get("arguments") or {}
            if not isinstance(args, dict):
                raise RpcError(INVALID_PARAMS, "arguments must be an object", 400 if modern else 200)
            handler = TOOL_HANDLERS.get(name)
            if handler is None:
                raise RpcError(INVALID_PARAMS, f"unknown tool {name!r}", 400 if modern else 200)
            try:
                data = handler(db, link, request, args)
                result = {"content": [{"type": "text", "text": json.dumps(data, separators=(",", ":"), default=str)}],
                          "structuredContent": data, "isError": False}
            except ToolError as exc:
                result = {"content": [{"type": "text", "text": str(exc)}], "isError": True}
            return _modern(result) if modern else result
    raise RpcError(METHOD_NOT_FOUND, f"method not found: {method}", 404 if modern else 200)


def _modern(result: dict[str, Any]) -> dict[str, Any]:
    return {"resultType": "complete", **result, "_meta": {"io.modelcontextprotocol/serverInfo": SERVER_INFO}}


# --------------------------------------------------------------------------- tools
def _principal(link: ChatLink) -> auth.Principal:
    return auth.Principal(subject=f"chat-link:{link.id}", role="analyst", kind="chat_link", name=link.name)


def tool_get_review_context(db, link: ChatLink, request: Request, args: dict) -> dict[str, Any]:
    try:
        summary = review_context(db, link.params or {})
    except ValueError as exc:  # OptimizerError: e.g. no flows yet
        raise ToolError(f"Lohkaus can't build a proposal: {exc}") from exc
    return {
        "instructions": ai.SYSTEM_PROMPT,
        "based_on_recommendation": link.recommendation_id,
        "params": link.params or {},
        "summary": summary,
        "response_schema": ai.RESPONSE_SCHEMA,
        "next_step": "Call submit_review with moves, subnet_names, rationales and summary (unit ids and subnet "
                     "names as they appear in summary).",
    }


def tool_submit_review(db, link: ChatLink, request: Request, args: dict) -> dict[str, Any]:
    if get_settings().read_only:
        raise ToolError("This Lohkaus server is read-only (LOHKAUS_READ_ONLY=1): reviews can't be stored.")
    if link.submissions >= chat.MAX_SUBMISSIONS:
        raise ToolError(f"This chat link has reached its limit of {chat.MAX_SUBMISSIONS} reviews; create a new one.")
    try:
        proposal = ai.Proposal.model_validate({k: args.get(k) or [] for k in ("moves", "subnet_names", "rationales")}
                                              | {"summary": str(args.get("summary") or "")})
    except ValidationError as exc:
        raise ToolError(f"Invalid review: {exc}") from exc
    model = str(args.get("model") or "").strip()
    model = f"{model} (chat)" if model else "Claude chat"
    name = str(args.get("name") or "").strip()
    if not name:
        src = db.get(Recommendation, link.recommendation_id) if link.recommendation_id else None
        name = f"{src.name if src else 'proposal'}: reviewed in Claude chat"
    rec = chat.submit_review(db, link.params or {}, proposal, name, "mcp", model)
    link.submissions += 1
    db.commit()
    record(request, "recommendation.chat_review", rec.id,
           {"via": "mcp", "chat_link": link.id, "moves": len(proposal.moves)}, principal=_principal(link))
    out = chat.review_out(rec)
    out["url"] = f"{chat.public_base(request)}/#/recommendations/{rec.id}"
    return out


def tool_list_recommendations(db, link: ChatLink, request: Request, args: dict) -> dict[str, Any]:
    rows = db.scalars(select(Recommendation).order_by(Recommendation.id.desc()).limit(100))
    items = []
    for r in rows:
        res = r.result or {}
        m = res.get("metrics") or {}
        blk = res.get("ai") or {}
        items.append({"id": r.id, "name": r.name, "status": r.status, "created_at": str(r.created_at),
                      "crossing_ratio": m.get("crossing_ratio"), "subnet_count": m.get("subnet_count"),
                      "firewall_rule_count": m.get("firewall_rule_count"),
                      "violations": len(res.get("violations") or []),
                      "ai_review": blk.get("model") if blk.get("used") else None,
                      "approved": r.approved_at is not None})
    return {"recommendations": items}


def tool_get_recommendation(db, link: ChatLink, request: Request, args: dict) -> dict[str, Any]:
    try:
        rec = db.get(Recommendation, int(args.get("id")))
    except (TypeError, ValueError):
        rec = None
    if rec is None:
        raise ToolError(f"recommendation {args.get('id')!r} not found")
    res = rec.result or {}
    keep = ("name", "cidr", "zone", "environment", "applications", "endpoint_count", "rationale")
    return {
        "id": rec.id, "name": rec.name, "status": rec.status, "error": rec.error, "params": rec.params or {},
        "metrics": res.get("metrics"), "ai": res.get("ai"),
        "subnets": [{k: s.get(k) for k in keep if s.get(k) is not None} for s in res.get("subnets") or []],
        "violations": (res.get("violations") or [])[:50],
        "firewall_rule_count": len(res.get("firewall_rules") or []),
        "notes": res.get("notes"),
    }


TOOL_HANDLERS = {
    "get_review_context": tool_get_review_context,
    "submit_review": tool_submit_review,
    "list_recommendations": tool_list_recommendations,
    "get_recommendation": tool_get_recommendation,
}
