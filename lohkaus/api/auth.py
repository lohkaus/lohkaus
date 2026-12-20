"""Login (OIDC authorization code + PKCE), session info, API tokens and the audit log."""

from __future__ import annotations

import base64
import hashlib
import secrets
from datetime import datetime
from typing import Any, Literal
from urllib.parse import urlencode

import httpx
from fastapi import APIRouter, HTTPException, Query, Request, Response
from fastapi.responses import HTMLResponse, RedirectResponse
from pydantic import BaseModel, Field
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from .. import auth
from ..audit import record
from ..config import get_settings
from ..models import ApiToken, AuditLog
from ..services.formats import iso
from .common import DB, not_found

router = APIRouter(tags=["auth"])

FLOW_MAX_AGE = 600


def _redirect_uri(request: Request) -> str:
    base = get_settings().public_url or str(request.base_url).rstrip("/")
    return f"{base}/auth/callback"


def _safe_next(value: str | None) -> str:
    if not value or not value.startswith("/") or value.startswith("//") or "\\" in value:
        return "/"
    return value


def _error_page(status: int, message: str) -> HTMLResponse:
    from html import escape

    return HTMLResponse(
        f"""<!doctype html><html><head><meta charset="utf-8"><title>Sign-in failed</title></head>
<body style="font-family:system-ui,sans-serif;margin:3em;max-width:40em">
<h1>Sign-in failed</h1><p>{escape(message)}</p><p><a href="/auth/login">Try again</a> &middot; <a href="/">Home</a></p>
</body></html>""", status_code=status)


def _require_oidc() -> None:
    if get_settings().auth_mode != "oidc":
        raise HTTPException(status_code=404, detail="OIDC login is not enabled (LOHKAUS_AUTH_MODE=oidc)")


# --------------------------------------------------------------------------- browser flow
@router.get("/auth/login", include_in_schema=False)
def login(request: Request, next: str | None = None):
    _require_oidc()
    settings = get_settings()
    try:
        meta = auth.provider(settings).metadata()
    except (httpx.HTTPError, RuntimeError, ValueError) as exc:
        return _error_page(502, f"identity provider discovery failed: {exc}")
    state, nonce, verifier = secrets.token_urlsafe(24), secrets.token_urlsafe(24), secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    params = {
        "response_type": "code", "client_id": settings.oidc_client_id, "redirect_uri": _redirect_uri(request),
        "scope": settings.oidc_scopes, "state": state, "nonce": nonce,
        "code_challenge": challenge, "code_challenge_method": "S256",
    }
    resp = RedirectResponse(f"{meta['authorization_endpoint']}?{urlencode(params)}", status_code=302)
    flow = auth.sign({"state": state, "nonce": nonce, "verifier": verifier, "next": _safe_next(next)},
                     settings.session_secret, FLOW_MAX_AGE)
    resp.set_cookie(auth.FLOW_COOKIE, flow, max_age=FLOW_MAX_AGE, httponly=True, samesite="lax",
                    secure=auth.secure_cookies(settings, request), path="/auth")
    return resp


@router.get("/auth/callback", include_in_schema=False)
def callback(request: Request, code: str | None = None, state: str | None = None, error: str | None = None,
             error_description: str | None = None):
    _require_oidc()
    import jwt  # PyJWT (extra "auth"), only needed in oidc mode

    settings = get_settings()
    if error:
        return _error_page(400, f"{error}: {error_description or ''}")
    flow = auth.unsign(request.cookies.get(auth.FLOW_COOKIE), settings.session_secret)
    if not flow or not state or not secrets.compare_digest(str(flow.get("state", "")), state):
        return _error_page(400, "invalid or expired login state; start again")
    if not code:
        return _error_page(400, "missing authorization code")
    p = auth.provider(settings)
    data = {"grant_type": "authorization_code", "code": code, "redirect_uri": _redirect_uri(request),
            "client_id": settings.oidc_client_id, "code_verifier": flow["verifier"]}
    if settings.oidc_client_secret:
        data["client_secret"] = settings.oidc_client_secret
    try:
        with p.client() as c:
            resp = c.post(p.metadata()["token_endpoint"], data=data, headers={"Accept": "application/json"})
        if resp.status_code != 200:
            return _error_page(502, f"token exchange failed: HTTP {resp.status_code} {resp.text[:200]}")
        id_token = resp.json().get("id_token")
        if not id_token:
            return _error_page(502, "token response has no id_token")
        claims = p.validate(id_token, [settings.oidc_client_id], nonce=flow["nonce"])
    except (httpx.HTTPError, RuntimeError, ValueError, KeyError) as exc:
        return _error_page(502, f"token exchange failed: {exc}")
    except jwt.InvalidTokenError as exc:
        return _error_page(401, f"invalid ID token: {exc}")
    principal = auth.principal_from_claims(claims, settings, "session")
    if principal.role is None:
        record(request, "auth.login_denied", principal.actor, {"reason": "no role"}, principal=principal)
        return _error_page(403, f"{principal.actor} is signed in but has no Lohkaus role. "
                                "Ask an administrator to add you to a mapped group.")
    session = auth.sign({"sub": principal.subject, "name": principal.name, "email": principal.email,
                         "role": principal.role}, settings.session_secret, settings.session_max_age)
    out = RedirectResponse(flow.get("next") or "/", status_code=302)
    out.set_cookie(auth.SESSION_COOKIE, session, max_age=settings.session_max_age, httponly=True, samesite="lax",
                   secure=auth.secure_cookies(settings, request), path="/")
    out.delete_cookie(auth.FLOW_COOKIE, path="/auth")
    record(request, "auth.login", principal.actor, {"role": principal.role}, principal=principal)
    return out


@router.get("/auth/logout", include_in_schema=False)
def logout(request: Request):
    settings = get_settings()
    principal = None
    if settings.auth_mode == "oidc":
        data = auth.unsign(request.cookies.get(auth.SESSION_COOKIE), settings.session_secret)
        if data:
            principal = auth.Principal(subject=data["sub"], role=data.get("role"), kind="session",
                                       name=data.get("name"), email=data.get("email"))
    target = "/"
    if settings.auth_mode == "oidc":
        try:
            end = auth.provider(settings).metadata().get("end_session_endpoint")
        except (httpx.HTTPError, RuntimeError, ValueError):
            end = None
        if end:
            base = settings.public_url or str(request.base_url).rstrip("/")
            target = f"{end}?{urlencode({'client_id': settings.oidc_client_id, 'post_logout_redirect_uri': base + '/'})}"
    resp = RedirectResponse(target, status_code=302)
    resp.delete_cookie(auth.SESSION_COOKIE, path="/")
    if principal is not None:
        record(request, "auth.logout", principal.actor, principal=principal)
    return resp


@router.get("/api/v1/auth/me")
def me(request: Request) -> dict[str, Any]:
    """Who am I? Public: the UI calls it on start to decide whether to show the sign-in screen."""
    settings = get_settings()
    try:
        p = auth.resolve_principal(request, settings)
    except HTTPException:
        p = None
    authenticated = p is not None and p.kind != "anonymous"
    return {
        "mode": settings.auth_mode, "authenticated": authenticated,
        "user": p.name or p.subject if p else None, "email": p.email if p else None,
        "role": ("viewer" if p else None) if settings.read_only else (p.role if p else None),
        "kind": p.kind if p else None, "read_only": settings.read_only,
        "source_scope": p.source_scope if p else None,
        "api_key_required": bool(settings.api_key) and settings.auth_mode == "none",
        "login_url": "/auth/login" if settings.auth_mode == "oidc" else None,
        "logout_url": "/auth/logout" if settings.auth_mode == "oidc" else None,
        "features": {"egress": settings.egress_enabled, "exposure_fetch": settings.exposure_fetch,
                     "dnsdumpster_fetch": settings.exposure_fetch and bool(settings.dnsdumpster_api_key)},
    }


# --------------------------------------------------------------------------- API tokens (admin)
class TokenCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=200)
    role: Literal["viewer", "analyst", "admin"] = "analyst"
    source_scope: str | None = Field(None, max_length=200, description="Only allow flow imports into this source")


def token_out(t: ApiToken) -> dict[str, Any]:
    return {"id": t.id, "name": t.name, "prefix": t.prefix, "role": t.role, "source_scope": t.source_scope,
            "created_by": t.created_by, "created_at": iso(t.created_at), "last_used_at": iso(t.last_used_at),
            "revoked": bool(t.revoked)}


@router.get("/api/v1/tokens", tags=["tokens"])
def list_tokens(include_revoked: bool = False, db: Session = DB) -> list[dict]:
    stmt = select(ApiToken).order_by(ApiToken.id.desc())
    if not include_revoked:
        stmt = stmt.where(ApiToken.revoked == False)  # noqa: E712 (T-SQL has no IS 0)
    return [token_out(t) for t in db.scalars(stmt)]


@router.post("/api/v1/tokens", tags=["tokens"], status_code=201)
def create_token(body: TokenCreate, request: Request, db: Session = DB) -> dict:
    """Create a token. The value (``nfv_...``) is returned only in this response."""
    scope = (body.source_scope or "").strip() or None
    if scope and body.role == "viewer":
        raise HTTPException(status_code=422, detail="a source-scoped token imports flows: role must be analyst or admin")
    value = auth.new_token()
    p = auth.current_principal(request)
    t = ApiToken(name=body.name.strip(), token_hash=auth.hash_token(value), prefix=value[:8], role=body.role,
                 source_scope=scope, created_by=p.actor if p else None, revoked=False)
    db.add(t)
    db.commit()
    record(request, "token.create", t.id, {"name": t.name, "role": t.role, "source_scope": scope})
    return {**token_out(t), "token": value}


@router.delete("/api/v1/tokens/{token_id}", tags=["tokens"], status_code=204)
def revoke_token(token_id: int, request: Request, db: Session = DB) -> Response:
    t = db.get(ApiToken, token_id)
    if t is None:
        raise not_found("token", token_id)
    t.revoked = True
    db.commit()
    record(request, "token.revoke", t.id, {"name": t.name})
    return Response(status_code=204)


# --------------------------------------------------------------------------- audit log (admin)
@router.get("/api/v1/audit", tags=["audit"])
def list_audit(
    action: str | None = Query(None, description="Exact action or prefix, e.g. 'policies' or 'flows.import'"),
    actor: str | None = None,
    since: datetime | None = None,
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    db: Session = DB,
) -> dict:
    conds = []
    if action:
        conds.append(or_(AuditLog.action == action, AuditLog.action.like(action.rstrip(".") + ".%")))
    if actor:
        conds.append(AuditLog.actor == actor)
    if since:
        conds.append(AuditLog.at >= since)
    total = db.scalar(select(func.count()).select_from(AuditLog).where(*conds)) or 0
    rows = db.scalars(select(AuditLog).where(*conds).order_by(AuditLog.id.desc()).limit(limit).offset(offset))
    return {"total": total, "items": [
        {"id": a.id, "at": iso(a.at), "actor": a.actor, "role": a.role, "action": a.action, "target": a.target,
         "details": a.details or {}, "ip": a.ip} for a in rows]}
