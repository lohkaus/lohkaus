"""FastAPI application factory.

Run with the factory (recommended)::

    uvicorn --factory lohkaus.main:create_app
    lohkaus serve --host 0.0.0.0 --port 8000 --db sqlite:///./lohkaus.db

``lohkaus.main:app`` also works (``uvicorn lohkaus.main:app``): it is built
lazily on first attribute access, so importing this module has no side effects.
"""

from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import Depends, FastAPI
from fastapi.concurrency import run_in_threadpool
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles

from . import __version__, db
from .api import ai_status, applications, endpoints, flows, graph, mappings, policies, servers, sources, stats
from .api import auth as auth_api
from .api.common import require_api_key
from .audit import AuditMiddleware
from .auth import validate_settings as validate_auth_settings
from .config import get_settings
from .slowlog import SlowRequestMiddleware
from .security import SecurityHeadersMiddleware, cors_origins

STATIC_DIR = Path(__file__).parent / "static"

PLACEHOLDER_HTML = """<!doctype html>
<html><head><meta charset="utf-8"><title>Lohkaus</title></head>
<body style="font-family:sans-serif;margin:3em">
<h1>Lohkaus</h1>
<p>The UI is not installed yet. API docs: <a href="/docs">/docs</a>.</p>
</body></html>"""


@asynccontextmanager
async def lifespan(app: FastAPI):
    from .services.summary import Worker

    app.state.summary_worker = worker = Worker()
    worker.start()
    yield
    await run_in_threadpool(worker.stop)


def create_app(database_url: str | None = None) -> FastAPI:
    validate_auth_settings(get_settings())
    db.init_engine(database_url)
    app = FastAPI(
        title="Lohkaus",
        version=__version__,
        description="Store network flows from any source, visualise them and get subnet / firewall recommendations.",
        dependencies=[Depends(require_api_key)],
        lifespan=lifespan,
    )
    origins = cors_origins()
    if origins:  # cross-origin browser access only when explicitly configured
        app.add_middleware(CORSMiddleware, allow_origins=origins, allow_methods=["*"], allow_headers=["*"],
                           allow_credentials="*" not in origins)
    app.add_middleware(AuditMiddleware)
    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(SlowRequestMiddleware)
    app.include_router(auth_api.router)  # /auth/*, /api/v1/auth/me, /api/v1/tokens, /api/v1/audit

    from .api.recommendations import router as recommendations_router

    for router in (
        stats.router,
        sources.router,
        flows.router,
        applications.router,
        endpoints.router,
        servers.router,
        mappings.router,
        graph.router,
        policies.router,
        recommendations_router,
        ai_status.router,
    ):
        app.include_router(router)
    from .api.chat import router as chat_router
    from .api.mcp import router as mcp_router
    app.include_router(chat_router)  # /api/v1/ai/chat-links, chat-prompt, chat-review (review in an AI chat)
    app.include_router(mcp_router)  # /mcp, /mcp/t/<token> (remote MCP endpoint for chat links)
    from .api.migration import router as migration_router
    app.include_router(migration_router)  # /api/v1/recommendations/{id}/migration-plan[.md|.csv]
    from .api.rule_analysis import router as rule_analysis_router
    app.include_router(rule_analysis_router)  # /api/v1/rulesets (existing ruleset analysis, issue #6)
    from .api.plans import router as plans_router
    app.include_router(plans_router)  # /api/v1/plans (user-driven re-subnetting)
    from .api.loadbalancers import router as lb_router
    app.include_router(lb_router)  # /api/v1/loadbalancers (load balancer / reverse proxy configs)
    from .api.akvorado import router as akvorado_router
    app.include_router(akvorado_router)  # /api/v1/akvorado (flows from Akvorado's ClickHouse, inventory feed)
    from .api.risk import router as risk_router
    app.include_router(risk_router)  # /api/v1/risk (risky crossings, host scores, vuln scans, blast radius)
    from .api.labels import router as labels_router
    app.include_router(labels_router)  # /api/v1/labels (key/value labels, suggestions, CMDB import)
    from .api.core_services import router as core_services_router
    app.include_router(core_services_router)  # /api/v1/core-services (DNS, AD, NTP, monitoring... detection)
    from .api.settings import router as settings_router
    app.include_router(settings_router)  # /api/v1/settings (ranges the endpoint imports ignore)
    from .api.regions import router as regions_router
    app.include_router(regions_router)  # /api/v1/regions (data centre / cloud regions, region migration)
    from .api.exposure import router as exposure_router
    app.include_router(exposure_router)  # /api/v1/exposure (internet exposure, mapped to load balancer rules)
    from .api.summary import router as summary_router
    app.include_router(summary_router)  # /api/v1/summary (management summary: requirements today vs planned target)
    if get_settings().egress_enabled:
        from .api.egress import router as egress_router
        app.include_router(egress_router)  # /api/v1/egress (internet egress by FQDN)

    # The page loads its files from a path with the version in it (JS modules import each other with relative
    # paths), so a browser never mixes files cached from an older version with the new ones.
    static_files = StaticFiles(directory=STATIC_DIR, check_dir=False)
    versioned = f"/static/v{__version__}"
    app.mount(versioned, static_files, name="static-versioned")
    app.mount("/static", static_files, name="static")

    @app.get("/", include_in_schema=False)
    def index():
        index_file = STATIC_DIR / "index.html"
        if index_file.is_file():
            page = index_file.read_text(encoding="utf-8")
            return HTMLResponse(page.replace('"/static/', f'"{versioned}/'))
        return HTMLResponse(PLACEHOLDER_HTML)

    return app


def __getattr__(name: str):
    # Lazy module-level ``app`` for ``uvicorn lohkaus.main:app``.
    if name == "app":
        application = create_app()
        globals()["app"] = application
        return application
    raise AttributeError(name)


if __name__ == "__main__":  # pragma: no cover
    import uvicorn

    uvicorn.run(create_app(), host="127.0.0.1", port=8000)
