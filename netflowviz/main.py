"""FastAPI application factory.

Run with the factory (recommended)::

    uvicorn --factory netflowviz.main:create_app
    netflowviz serve --host 0.0.0.0 --port 8000 --db sqlite:///./netflowviz.db

``netflowviz.main:app`` also works (``uvicorn netflowviz.main:app``): it is built
lazily on first attribute access, so importing this module has no side effects.
"""

from __future__ import annotations

from pathlib import Path

from fastapi import Depends, FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse
from fastapi.staticfiles import StaticFiles

from . import __version__, db
from .api import ai_status, applications, endpoints, flows, graph, mappings, policies, servers, sources, stats
from .api.common import require_api_key

STATIC_DIR = Path(__file__).parent / "static"

PLACEHOLDER_HTML = """<!doctype html>
<html><head><meta charset="utf-8"><title>Netflow Visualizer</title></head>
<body style="font-family:sans-serif;margin:3em">
<h1>Netflow Visualizer</h1>
<p>The UI is not installed yet. API docs: <a href="/docs">/docs</a>.</p>
</body></html>"""


def create_app(database_url: str | None = None) -> FastAPI:
    db.init_engine(database_url)
    app = FastAPI(
        title="Netflow Visualizer",
        version=__version__,
        description="Store network flows from any source, visualise them and get subnet / firewall recommendations.",
        dependencies=[Depends(require_api_key)],
    )
    app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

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

    app.mount("/static", StaticFiles(directory=STATIC_DIR, check_dir=False), name="static")

    @app.get("/", include_in_schema=False)
    def index():
        index_file = STATIC_DIR / "index.html"
        if index_file.is_file():
            return FileResponse(index_file, media_type="text/html")
        return HTMLResponse(PLACEHOLDER_HTML)

    return app


def __getattr__(name: str):
    # Lazy module-level ``app`` for ``uvicorn netflowviz.main:app``.
    if name == "app":
        application = create_app()
        globals()["app"] = application
        return application
    raise AttributeError(name)


if __name__ == "__main__":  # pragma: no cover
    import uvicorn

    uvicorn.run(create_app(), host="127.0.0.1", port=8000)
