"""Review recommendations in an AI chat instead of with a server-side API key.

* ``/api/v1/ai/chat-links`` (admin): short-lived links for the MCP endpoint (``api/mcp.py``). An admin
  adds the link to a chat app or coding agent as a connector and asks for a review in the chat.
* ``/api/v1/ai/chat-prompt`` + ``/api/v1/ai/chat-review``: the copy/paste fallback for servers the chat can't
  reach: copy the prompt into any chat, paste the JSON answer back.

Either way the proposal goes through the same checks as the API-key review (``ai.apply_proposal``) and
becomes a new recommendation.
"""

from __future__ import annotations

import secrets
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import APIRouter, HTTPException, Query, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import auth
from ..analysis import ai
from ..analysis.service import DEFAULT_PARAMS, ExternalReview, normalize_params, review_context, run_recommendation
from ..audit import record
from ..config import get_settings
from ..models import ChatLink, Recommendation
from .common import DB, iso, not_found

router = APIRouter(prefix="/api/v1/ai", tags=["ai"])

CHAT_TOKEN_PREFIX = "lhc_"
DEFAULT_TTL_MINUTES = 60
MAX_TTL_MINUTES = 24 * 60
MAX_SUBMISSIONS = 20
# Run parameters a chat review keeps from the recommendation it starts from (the name is set per review).
REVIEW_PARAM_KEYS = [k for k in DEFAULT_PARAMS if k not in ("name", "use_ai", "ai_model")] + ["resolution"]


def utc(dt: datetime | None) -> datetime | None:
    return dt.replace(tzinfo=timezone.utc) if dt is not None and dt.tzinfo is None else dt


def base_params(db: Session, recommendation_id: int | None) -> tuple[dict[str, Any], str]:
    """Run parameters for a review: those of ``recommendation_id`` or the defaults. Returns (params, name)."""
    if recommendation_id is None:
        return {k: v for k, v in DEFAULT_PARAMS.items() if k in REVIEW_PARAM_KEYS}, "proposal"
    rec = db.get(Recommendation, recommendation_id)
    if rec is None:
        raise not_found("recommendation", recommendation_id)
    p = rec.params or {}
    return {k: p[k] for k in REVIEW_PARAM_KEYS if k in p}, rec.name


def submit_review(db: Session, params: dict[str, Any], proposal: ai.Proposal, name: str, via: str,
                  model: str) -> Recommendation:
    p = {**normalize_params(params), "name": name[:200], "use_ai": True, "ai_model": None}
    return run_recommendation(db, p, review=ExternalReview(proposal, via=via, model=model[:100]))


def review_out(rec: Recommendation) -> dict[str, Any]:
    res = rec.result or {}
    blk = res.get("ai") or {}
    return {"id": rec.id, "name": rec.name, "status": rec.status, "error": rec.error,
            "metrics": res.get("metrics"), "changes": blk.get("changes") or [],
            "violations": len(res.get("violations") or [])}


def prompt_text(summary: dict[str, Any]) -> str:
    return (ai.SYSTEM_PROMPT + "\n\n" + ai.user_prompt(summary) + ai.SCHEMA_INSTRUCTIONS
            + "\n\nIf you can't reply with plain JSON, put it in one ```json code block.")


# --------------------------------------------------------------------------- chat links (admin)
class ChatLinkCreate(BaseModel):
    recommendation_id: int | None = Field(None, description="Review with this recommendation's run parameters")
    ttl_minutes: int = Field(DEFAULT_TTL_MINUTES, ge=5, le=MAX_TTL_MINUTES)
    name: str | None = Field(None, max_length=200)


def public_base(request: Request) -> str:
    return get_settings().public_url or str(request.base_url).rstrip("/")


def link_out(link: ChatLink) -> dict[str, Any]:
    exp = utc(link.expires_at)
    return {"id": link.id, "name": link.name, "prefix": link.prefix, "recommendation_id": link.recommendation_id,
            "params": link.params or {}, "created_by": link.created_by, "created_at": iso(link.created_at),
            "expires_at": iso(exp), "last_used_at": iso(link.last_used_at), "submissions": link.submissions,
            "revoked": bool(link.revoked), "expired": exp is not None and exp <= datetime.now(timezone.utc)}


@router.post("/chat-links", status_code=201)
def create_chat_link(body: ChatLinkCreate, request: Request, db: Session = DB) -> dict:
    """Create a link for the MCP endpoint. The link (with its token) is returned only in this response."""
    params, rec_name = base_params(db, body.recommendation_id)
    value = CHAT_TOKEN_PREFIX + secrets.token_urlsafe(32)
    p = auth.current_principal(request)
    link = ChatLink(
        name=(body.name or "").strip() or f"AI chat review of {rec_name}", token_hash=auth.hash_token(value),
        prefix=value[:8], recommendation_id=body.recommendation_id, params=params,
        created_by=p.actor if p else None, submissions=0, revoked=False,
        expires_at=datetime.now(timezone.utc) + timedelta(minutes=body.ttl_minutes),
    )
    db.add(link)
    db.commit()
    record(request, "chat_link.create", link.id, {"name": link.name, "recommendation_id": body.recommendation_id,
                                                  "ttl_minutes": body.ttl_minutes})
    base = public_base(request)
    return {**link_out(link), "token": value, "mcp_url": f"{base}/mcp/t/{value}", "mcp_endpoint": f"{base}/mcp"}


@router.get("/chat-links")
def list_chat_links(include_inactive: bool = False, db: Session = DB) -> list[dict]:
    rows = [link_out(x) for x in db.scalars(select(ChatLink).order_by(ChatLink.id.desc()).limit(200))]
    return rows if include_inactive else [x for x in rows if not x["revoked"] and not x["expired"]]


@router.delete("/chat-links/{link_id}", status_code=204)
def revoke_chat_link(link_id: int, request: Request, db: Session = DB) -> Response:
    link = db.get(ChatLink, link_id)
    if link is None:
        raise not_found("chat link", link_id)
    link.revoked = True
    db.commit()
    record(request, "chat_link.revoke", link.id, {"name": link.name})
    return Response(status_code=204)


def link_for_token(db: Session, token: str) -> ChatLink:
    """The active link for ``token``; raises ``AuthError`` 401 otherwise."""
    link = db.scalar(select(ChatLink).where(ChatLink.token_hash == auth.hash_token(token))) if token else None
    if link is None or link.revoked:
        raise auth.AuthError(401, "invalid or revoked chat link")
    if utc(link.expires_at) <= datetime.now(timezone.utc):
        raise auth.AuthError(401, "this chat link has expired: create a new one in Lohkaus (Admin)")
    return link


# --------------------------------------------------------------------------- copy/paste fallback
@router.get("/chat-prompt")
def chat_prompt(recommendation_id: int | None = Query(None), db: Session = DB) -> dict:
    """The review prompt for any AI chat: the same instructions and environment summary the API-key
    review sends. Paste the answer to ``POST /api/v1/ai/chat-review``."""
    params, name = base_params(db, recommendation_id)
    try:
        summary = review_context(db, params)
    except ValueError as exc:  # OptimizerError is a ValueError
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return {"recommendation_id": recommendation_id, "name": name, "params": params, "prompt": prompt_text(summary)}


class ChatReviewIn(BaseModel):
    response: str = Field(..., min_length=2, max_length=2_000_000, description="The chat's JSON answer, as pasted")
    recommendation_id: int | None = None
    name: str | None = Field(None, max_length=200)
    model: str | None = Field(None, max_length=100, description="Who wrote the review, e.g. the model name")


@router.post("/chat-review", status_code=201)
def chat_review(body: ChatReviewIn, request: Request, db: Session = DB) -> dict:
    """Turn a pasted chat answer into a recommendation (validated like the API-key review)."""
    params, rec_name = base_params(db, body.recommendation_id)
    try:
        proposal = ai.parse_proposal(body.response, "pasted", lenient=True)
    except ai.AIUnavailable as exc:
        raise HTTPException(status_code=422, detail=f"{exc}. Paste the whole JSON object from the answer.") from exc
    model = (body.model or "").strip() or "AI chat (pasted)"
    rec = submit_review(db, params, proposal, (body.name or "").strip() or f"{rec_name}: reviewed in AI chat",
                        "paste", model)
    record(request, "recommendation.chat_review", rec.id, {"via": "paste", "from": body.recommendation_id,
                                                          "moves": len(proposal.moves)})
    return review_out(rec)
