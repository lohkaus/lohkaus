"""Runtime configuration, read from environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass, field


@dataclass(frozen=True)
class Settings:
    # SQLAlchemy URL. SQLite by default; PostgreSQL works too, e.g.
    # postgresql+psycopg://user:pass@host/netflowviz
    database_url: str = field(
        default_factory=lambda: os.environ.get("NETFLOWVIZ_DATABASE_URL", "sqlite:///./netflowviz.db")
    )
    # Optional API key required on write endpoints (header: X-API-Key). Empty = no auth.
    api_key: str = field(default_factory=lambda: os.environ.get("NETFLOWVIZ_API_KEY", ""))
    # Claude model used for AI-assisted subnet recommendations.
    ai_model: str = field(default_factory=lambda: os.environ.get("NETFLOWVIZ_AI_MODEL", "claude-opus-5-5"))
    # Set to "0" to disable AI calls globally even when credentials exist.
    ai_enabled: bool = field(default_factory=lambda: os.environ.get("NETFLOWVIZ_AI_ENABLED", "1") != "0")


def get_settings() -> Settings:
    return Settings()
