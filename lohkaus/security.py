"""HTTP security headers for every response (UI, API and docs)."""

from __future__ import annotations

import os

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request

# The UI loads only same-origin scripts (vendored Cytoscape + ES modules) and never uses inline
# script or eval. Inline *style attributes* are needed (the UI and Cytoscape set element styles),
# PNG export uses data:/blob: images.
UI_CSP = "; ".join([
    "default-src 'self'",
    "script-src 'self'",
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data: blob:",
    "font-src 'self' data:",
    "connect-src 'self'",
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'",
])
# FastAPI's Swagger UI / ReDoc pages load their bundles from jsDelivr and use an inline bootstrap script.
DOCS_CSP = "; ".join([
    "default-src 'self'",
    "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net",
    "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://fonts.googleapis.com",
    "img-src 'self' data: https://fastapi.tiangolo.com https://cdn.redoc.ly",
    "font-src 'self' https://fonts.gstatic.com",
    "connect-src 'self'",
    "worker-src 'self' blob:",
    "object-src 'none'",
    "base-uri 'self'",
    "frame-ancestors 'none'",
])
DOCS_PATHS = ("/docs", "/redoc")

STATIC_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "X-Permitted-Cross-Domain-Policies": "none",
}
HSTS = "max-age=31536000; includeSubDomains"


def _https(request: Request) -> bool:
    if request.url.scheme == "https":  # also true behind a proxy when uvicorn --proxy-headers is used
        return True
    return os.environ.get("LOHKAUS_PUBLIC_URL", "").lower().startswith("https://")


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)
        h = response.headers
        for k, v in STATIC_HEADERS.items():
            h.setdefault(k, v)
        path = request.url.path
        h.setdefault("Content-Security-Policy", DOCS_CSP if path.startswith(DOCS_PATHS) else UI_CSP)
        if _https(request):
            h.setdefault("Strict-Transport-Security", HSTS)
        # API data (flows, topology, tokens) must not be cached by browsers or shared proxies
        if path.startswith(("/api/", "/auth/")):
            h.setdefault("Cache-Control", "no-store")
        # UI files: ask the server before using a cached copy, otherwise browsers guess how long to keep it
        elif path == "/" or path.startswith("/static/"):
            h.setdefault("Cache-Control", "no-cache")
        return response


def cors_origins() -> list[str]:
    """LOHKAUS_CORS_ORIGINS: comma-separated allowed browser origins. Empty (default) = same-origin only."""
    raw = os.environ.get("LOHKAUS_CORS_ORIGINS", "").strip()
    return [o.strip() for o in raw.split(",") if o.strip()]
