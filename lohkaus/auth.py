"""Authentication and role-based access control.

Modes (``LOHKAUS_AUTH_MODE``):

* ``none`` (default) - the pre-auth behaviour: reads are open; writes are open too unless
  ``LOHKAUS_API_KEY`` is set, in which case writes need that key (``X-API-Key``).
* ``oidc`` - every API call except the public ones needs a principal: a browser session
  (OIDC authorization-code flow with PKCE, see ``api/auth.py``), an IdP bearer token
  (``Authorization: Bearer <JWT>``, validated against the issuer's JWKS) or an API token.
  With ``LOHKAUS_OIDC_ANONYMOUS_ROLE=viewer`` visitors who have not signed in get that role,
  so reads are open and only changes need a sign-in.

In both modes ``nfv_...`` API tokens (table ``api_tokens``) and the legacy ``LOHKAUS_API_KEY``
(admin-equivalent) are accepted in ``X-API-Key`` or ``Authorization: Bearer``.

Roles are ordered ``viewer < analyst < admin``; :func:`required_role` is the access matrix.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import secrets
import threading
import time
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx
from fastapi import HTTPException, Request
from sqlalchemy import select

from .config import Settings, get_settings

log = logging.getLogger("lohkaus.auth")

ROLES = ("viewer", "analyst", "admin")
ROLE_RANK = {r: i for i, r in enumerate(ROLES)}
TOKEN_PREFIX = "nfv_"
SESSION_COOKIE = "nfv_session"
FLOW_COOKIE = "nfv_oidc"
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
JWT_ALGORITHMS = ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512"]

# Paths reachable without a principal (the UI itself loads and shows a sign-in screen).
PUBLIC_PATHS = {"/", "/api/v1/health", "/api/v1/auth/me", "/docs", "/redoc", "/openapi.json",
                "/docs/oauth2-redirect", "/favicon.ico", "/mcp"}
PUBLIC_PREFIXES = ("/auth/", "/static/", "/mcp/")  # /mcp checks its own chat-link token (api/mcp.py)

# Tests swap this for ``httpx.MockTransport``.
http_transport: httpx.BaseTransport | None = None


class AuthError(HTTPException):
    def __init__(self, status: int, detail: str):
        headers = {"WWW-Authenticate": "Bearer"} if status == 401 else None
        super().__init__(status_code=status, detail=detail, headers=headers)


@dataclass
class Principal:
    subject: str  # stable id (OIDC sub, token:<id>, api-key, anonymous)
    role: str | None  # viewer | analyst | admin | None (authenticated but no role)
    kind: str  # anonymous | session | bearer | token | api_key
    name: str | None = None
    email: str | None = None
    source_scope: str | None = None  # API tokens only
    token_id: int | None = None

    @property
    def actor(self) -> str:
        return self.email or self.name or self.subject

    def has(self, role: str) -> bool:
        return self.role is not None and ROLE_RANK[self.role] >= ROLE_RANK[role]


# --------------------------------------------------------------------------- access matrix
def is_public(path: str) -> bool:
    return path in PUBLIC_PATHS or path.startswith(PUBLIC_PREFIXES)


def required_role(method: str, path: str) -> str:
    """Role needed for ``method path`` (see docs/API.md "Role matrix")."""
    method = method.upper()
    admin_paths = ("/api/v1/tokens", "/api/v1/audit", "/api/v1/settings", "/api/v1/ai/chat-links")
    if path.startswith(admin_paths):
        return "admin"
    if method in SAFE_METHODS:
        return "viewer"
    if path == "/api/v1/summary/recalculate":
        return "admin"  # takes a CPU core for minutes on a large network
    if path.startswith("/api/v1/egress/ranges"):
        return "admin"  # the organisation's own address space decides what counts as egress
    if path.startswith("/api/v1/regions"):
        if method == "POST" and path in ("/api/v1/regions/migration", "/api/v1/regions/migration.csv"):
            return "viewer"  # read-only migration preview
        if method == "POST" and path == "/api/v1/regions/migration/plan":
            return "analyst"  # saves a re-subnet plan
        return "admin"  # region ranges are the organisation's address plan
    if method == "DELETE":
        return "admin"
    if method == "POST" and path == "/api/v1/plans/compare":
        return "viewer"  # read-only preview of an unsaved plan
    if path.startswith("/api/v1/recommendations/") and path.endswith("/approve"):
        return "admin"
    return "analyst"  # imports, inventory edits, policies, running recommendations / analyses


def is_import_path(path: str) -> bool:
    return path.startswith("/api/v1/flows/import")


# --------------------------------------------------------------------------- helpers
def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def new_token() -> str:
    return TOKEN_PREFIX + secrets.token_urlsafe(32)


def _b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _b64d(data: str) -> bytes:
    return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))


def sign(payload: dict[str, Any], secret: str, max_age: int) -> str:
    """Compact HMAC-SHA256 signed value: ``b64(json).b64(mac)`` with an ``exp`` inside."""
    body = _b64e(json.dumps({**payload, "exp": int(time.time()) + max_age}, separators=(",", ":")).encode())
    mac = hmac.new(secret.encode(), body.encode(), hashlib.sha256).digest()
    return f"{body}.{_b64e(mac)}"


def unsign(value: str | None, secret: str) -> dict[str, Any] | None:
    if not value or not secret or "." not in value:
        return None
    body, _, mac = value.rpartition(".")
    try:
        expected = hmac.new(secret.encode(), body.encode(), hashlib.sha256).digest()
        if not hmac.compare_digest(expected, _b64d(mac)):
            return None
        data = json.loads(_b64d(body))
    except (ValueError, json.JSONDecodeError):
        return None
    if not isinstance(data, dict) or int(data.get("exp", 0)) < time.time():
        return None
    return data


def secure_cookies(settings: Settings, request: Request | None = None) -> bool:
    if settings.public_url:
        return settings.public_url.startswith("https://")
    return bool(request and request.url.scheme == "https")


def validate_settings(settings: Settings) -> None:
    """Fail fast on an unusable configuration (called at app start)."""
    if settings.auth_mode not in ("none", "oidc"):
        raise RuntimeError(f"LOHKAUS_AUTH_MODE must be 'none' or 'oidc', not {settings.auth_mode!r}")
    if settings.oidc_default_role and settings.oidc_default_role not in ROLES:
        raise RuntimeError(f"LOHKAUS_OIDC_DEFAULT_ROLE must be one of {ROLES}")
    if settings.oidc_anonymous_role and settings.oidc_anonymous_role not in ("viewer", "analyst"):
        raise RuntimeError("LOHKAUS_OIDC_ANONYMOUS_ROLE must be empty, 'viewer' or 'analyst'")
    if settings.auth_mode == "oidc":
        missing = [n for n, v in (("LOHKAUS_OIDC_ISSUER", settings.oidc_issuer),
                                  ("LOHKAUS_OIDC_CLIENT_ID", settings.oidc_client_id),
                                  ("LOHKAUS_SESSION_SECRET", settings.session_secret)) if not v]
        if missing:
            raise RuntimeError("oidc auth mode needs " + ", ".join(missing))
        parse_role_map(settings.oidc_role_map)
        try:
            import jwt  # noqa: F401
            import cryptography  # noqa: F401
        except ImportError as exc:
            raise RuntimeError('oidc auth mode needs PyJWT[crypto]: pip install "lohkaus[auth]"') from exc
        if settings.api_key:
            log.warning("LOHKAUS_API_KEY is set in oidc mode: it is accepted as an admin-equivalent key. "
                        "Prefer scoped API tokens (/api/v1/tokens).")


# --------------------------------------------------------------------------- role mapping
def parse_role_map(spec: str) -> list[tuple[str, set[str]]]:
    """``"admin:A|B,analyst:C,viewer:*"`` -> [("admin", {"A","B"}), ...]; highest role first."""
    out: dict[str, set[str]] = {}
    for part in (spec or "").split(","):
        part = part.strip()
        if not part:
            continue
        role, sep, values = part.partition(":")
        role = role.strip().lower()
        if not sep or role not in ROLES:
            raise RuntimeError(f"invalid LOHKAUS_OIDC_ROLE_MAP entry {part!r} (expected role:value[|value])")
        out.setdefault(role, set()).update(v.strip() for v in values.split("|") if v.strip())
    return sorted(out.items(), key=lambda kv: -ROLE_RANK[kv[0]])


def claim_values(claims: dict[str, Any], path: str) -> set[str]:
    cur: Any = claims
    for key in (path or "roles").split("."):
        if not isinstance(cur, dict) or key not in cur:
            return set()
        cur = cur[key]
    if isinstance(cur, str):
        return {v for v in cur.replace(",", " ").split() if v}
    if isinstance(cur, (list, tuple)):
        return {str(v) for v in cur}
    return set()


def map_role(claims: dict[str, Any], settings: Settings) -> str | None:
    values = claim_values(claims, settings.oidc_roles_claim)
    mapping = parse_role_map(settings.oidc_role_map) or [(r, {r}) for r in reversed(ROLES)]
    for role, wanted in mapping:
        if "*" in wanted or values & wanted:
            return role
    return settings.oidc_default_role or None


# --------------------------------------------------------------------------- OIDC provider
class OIDCProvider:
    """Discovery document + JWKS cache for one issuer."""

    TTL = 3600

    def __init__(self, issuer: str):
        self.issuer = issuer
        self._lock = threading.Lock()
        self._meta: dict[str, Any] | None = None
        self._meta_at = 0.0
        self._jwks: dict[str, Any] | None = None
        self._jwks_at = 0.0

    @staticmethod
    def client() -> httpx.Client:
        return httpx.Client(transport=http_transport, timeout=10.0)

    def metadata(self) -> dict[str, Any]:
        with self._lock:
            if self._meta is None or time.time() - self._meta_at > self.TTL:
                with self.client() as c:
                    resp = c.get(f"{self.issuer}/.well-known/openid-configuration")
                    resp.raise_for_status()
                    meta = resp.json()
                if meta.get("issuer", "").rstrip("/") != self.issuer.rstrip("/"):
                    raise RuntimeError(f"discovery issuer {meta.get('issuer')!r} != {self.issuer!r}")
                self._meta, self._meta_at = meta, time.time()
            return self._meta

    def _jwk_set(self, refresh: bool = False) -> dict[str, Any]:
        with self._lock:
            stale = self._jwks is None or time.time() - self._jwks_at > self.TTL
            # Refresh on unknown kid at most every 30 s (key rotation without hammering the IdP).
            if stale or (refresh and time.time() - self._jwks_at > 30):
                uri = (self._meta or {}).get("jwks_uri")
                if not uri:
                    raise RuntimeError("issuer metadata has no jwks_uri")
                with self.client() as c:
                    resp = c.get(uri)
                    resp.raise_for_status()
                    self._jwks, self._jwks_at = resp.json(), time.time()
            return self._jwks or {"keys": []}

    def signing_key(self, kid: str | None) -> Any:
        import jwt

        self.metadata()
        for refresh in (False, True):
            keys = jwt.PyJWKSet.from_dict(self._jwk_set(refresh)).keys
            for k in keys:
                if kid is None or k.key_id == kid:
                    return k.key
        raise jwt.InvalidTokenError(f"no signing key with kid {kid!r}")

    def validate(self, token: str, audience: list[str], nonce: str | None = None) -> dict[str, Any]:
        """Validate signature, ``iss``, ``aud``, ``exp`` (and ``nonce``). Raises ``jwt.InvalidTokenError``."""
        import jwt

        header = jwt.get_unverified_header(token)
        if header.get("alg") not in JWT_ALGORITHMS:
            raise jwt.InvalidTokenError(f"unsupported alg {header.get('alg')!r}")
        claims = jwt.decode(
            token, self.signing_key(header.get("kid")), algorithms=JWT_ALGORITHMS, audience=audience,
            issuer=self.metadata().get("issuer", self.issuer), leeway=60,
            options={"require": ["exp", "iss", "aud", "sub"]},
        )
        if nonce is not None and not hmac.compare_digest(str(claims.get("nonce", "")), nonce):
            raise jwt.InvalidTokenError("nonce mismatch")
        return claims


_providers: dict[str, OIDCProvider] = {}


def provider(settings: Settings | None = None) -> OIDCProvider:
    settings = settings or get_settings()
    p = _providers.get(settings.oidc_issuer)
    if p is None:
        p = _providers[settings.oidc_issuer] = OIDCProvider(settings.oidc_issuer)
    return p


def audiences(settings: Settings) -> list[str]:
    extra = [a.strip() for a in settings.oidc_audience.split(",") if a.strip()]
    return extra or [settings.oidc_client_id]


def principal_from_claims(claims: dict[str, Any], settings: Settings, kind: str) -> Principal:
    return Principal(
        subject=str(claims.get("sub")), role=map_role(claims, settings), kind=kind,
        name=claims.get("name") or claims.get("preferred_username"),
        email=claims.get("email") or claims.get("upn") or claims.get("preferred_username"),
    )


# --------------------------------------------------------------------------- principal resolution
def _presented_credential(request: Request) -> str | None:
    key = request.headers.get("x-api-key")
    if key:
        return key.strip()
    authz = request.headers.get("authorization", "")
    scheme, _, value = authz.partition(" ")
    if scheme.lower() == "bearer" and value.strip():
        return value.strip()
    return None


def _token_principal(token: str) -> Principal:
    from .db import SessionLocal
    from .models import ApiToken

    with SessionLocal() as db:
        row = db.scalar(select(ApiToken).where(ApiToken.token_hash == hash_token(token)))
        if row is None or row.revoked:
            raise AuthError(401, "invalid or revoked API token")
        now = datetime.now(timezone.utc)
        last = row.last_used_at
        if last is not None and last.tzinfo is None:
            last = last.replace(tzinfo=timezone.utc)
        if last is None or now - last > timedelta(seconds=60):
            row.last_used_at = now
            db.commit()
        return Principal(subject=f"token:{row.id}", role=row.role, kind="token", name=row.name,
                         source_scope=row.source_scope, token_id=row.id)


def resolve_principal(request: Request, settings: Settings | None = None) -> Principal | None:
    """Who is calling (``None`` = nobody). Raises 401 for a presented but invalid credential."""
    settings = settings or get_settings()
    cred = _presented_credential(request)
    if cred:
        if settings.api_key and secrets.compare_digest(cred, settings.api_key):
            return Principal(subject="api-key", role="admin", kind="api_key", name="legacy API key")
        if cred.startswith(TOKEN_PREFIX):
            return _token_principal(cred)
        if settings.auth_mode == "oidc" and cred.count(".") == 2:
            import jwt

            try:
                claims = provider(settings).validate(cred, audiences(settings))
            except (jwt.InvalidTokenError, httpx.HTTPError, RuntimeError) as exc:
                raise AuthError(401, f"invalid bearer token: {exc}") from exc
            return principal_from_claims(claims, settings, "bearer")
        if settings.auth_mode == "oidc":
            raise AuthError(401, "missing or invalid credentials")
        # none mode: an unknown key is ignored, as before (writes then fail below if a key is configured).
    if settings.auth_mode == "oidc":
        data = unsign(request.cookies.get(SESSION_COOKIE), settings.session_secret)
        if data and data.get("sub"):
            return Principal(subject=data["sub"], role=data.get("role"), kind="session",
                             name=data.get("name"), email=data.get("email"))
        if settings.oidc_anonymous_role:  # e.g. viewer: reads open, sign in to change things
            return Principal(subject="anonymous", role=settings.oidc_anonymous_role, kind="anonymous")
        return None
    # none mode, no credential: open reads; writes too unless the legacy API key is configured.
    return Principal(subject="anonymous", role="viewer" if settings.api_key else "admin", kind="anonymous")


def authorize(request: Request) -> None:
    """Global FastAPI dependency: resolve the caller and enforce the role matrix."""
    settings = get_settings()
    path = request.url.path
    if is_public(path):
        return
    if settings.read_only and required_role(request.method, path) != "viewer":
        raise AuthError(403, "this server is read-only (LOHKAUS_READ_ONLY=1)")
    principal = resolve_principal(request, settings)
    request.state.principal = principal
    if principal is None:
        raise AuthError(401, "authentication required")
    if principal.source_scope is not None and not (request.method == "POST" and is_import_path(path)):
        raise AuthError(403, f"this API token may only import flows into source {principal.source_scope!r}")
    need = required_role(request.method, path)
    if not principal.has(need):
        if principal.kind == "anonymous":
            raise AuthError(401, "sign in required" if settings.auth_mode == "oidc" else "missing or invalid X-API-Key")
        role = principal.role or "none"
        raise AuthError(403, f"role {role} can't do this (needs {need})")


def current_principal(request: Request) -> Principal | None:
    return getattr(request.state, "principal", None)


def enforce_source_scope(request: Request, source: str | None, record_sources: set[str] | None = None) -> str | None:
    """For scoped API tokens: the import must target the token's source. Returns the source to use."""
    p = current_principal(request)
    if p is None or p.source_scope is None:
        return source
    scope = p.source_scope
    if source not in (None, "", "default", scope):
        raise AuthError(403, f"this API token may only import into source {scope!r}, not {source!r}")
    others = sorted((record_sources or set()) - {scope})
    if others:
        raise AuthError(403, f"this API token may only import into source {scope!r}, not {others[0]!r}")
    return scope


def principal_dict(p: Principal | None) -> dict[str, Any] | None:
    return asdict(p) if p else None
