"""Audit log: who imported / changed / approved what.

Endpoints with interesting details (imports, approvals, tokens, logins) call :func:`record`.
Every other successful write under ``/api/v1`` is recorded generically by :class:`AuditMiddleware`
(action ``<resource>.<create|update|delete>``), so new routers are covered without extra code.
"""

from __future__ import annotations

import logging
from typing import Any

from fastapi import Request
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from .auth import Principal, current_principal

log = logging.getLogger("netflowviz.audit")

VERBS = {"POST": "create", "PUT": "update", "PATCH": "update", "DELETE": "delete"}


def client_ip(request: Request) -> str | None:
    fwd = request.headers.get("x-forwarded-for")
    if fwd:
        return fwd.split(",")[0].strip()[:64]
    return request.client.host[:64] if request.client else None


def record(request: Request | None, action: str, target: Any = None, details: dict[str, Any] | None = None,
           principal: Principal | None = None) -> None:
    """Write one audit entry in its own session (never breaks the request on failure)."""
    from .db import SessionLocal
    from .models import AuditLog

    if request is not None:
        request.state.audited = True
        principal = principal or current_principal(request)
    try:
        with SessionLocal() as db:
            db.add(AuditLog(
                actor=(principal.actor if principal else "anonymous")[:200],
                role=principal.role if principal else None,
                action=action[:64], target=None if target is None else str(target)[:255],
                details=details or {}, ip=client_ip(request) if request is not None else None,
            ))
            db.commit()
    except Exception:  # pragma: no cover - audit must not take the API down
        log.exception("could not write audit entry %s", action)


def generic_action(method: str, path: str) -> tuple[str, str | None]:
    """``POST /api/v1/policies`` -> ("policies.create", None); ``PATCH /api/v1/endpoints/5`` -> ("endpoints.update", "5")."""
    rest = path[len("/api/v1/"):].strip("/").split("/")
    resource = rest[0] or "api"
    verb = VERBS.get(method, method.lower())
    sub = [p for p in rest[1:] if not p.isdigit()]
    ids = [p for p in rest[1:] if p.isdigit()]
    if sub:  # e.g. /mappings/apply, /endpoints/bulk-assign, /flows/import/file
        verb = ".".join(sub) if method == "POST" else f"{'.'.join(sub)}.{verb}"
    return f"{resource}.{verb}", "/".join(ids) or None


class AuditMiddleware:
    """Pure ASGI middleware: after a successful (2xx) write to /api/v1, log it unless the endpoint did."""

    def __init__(self, app: ASGIApp):
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope["method"] not in VERBS or not scope["path"].startswith("/api/v1/"):
            await self.app(scope, receive, send)
            return
        status = {"code": 0}

        async def send_wrapper(message: Message) -> None:
            if message["type"] == "http.response.start":
                status["code"] = message["status"]
            await send(message)

        await self.app(scope, receive, send_wrapper)
        state = scope.get("state") or {}
        if 200 <= status["code"] < 300 and not state.get("audited"):
            request = Request(scope)
            action, target = generic_action(scope["method"], scope["path"])
            from starlette.concurrency import run_in_threadpool

            await run_in_threadpool(record, request, action, target, {"method": scope["method"], "path": scope["path"]})
