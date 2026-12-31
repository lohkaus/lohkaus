"""Runtime configuration, read from environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass, field

_FILE_PREFIXES = ("LOHKAUS_", "ANTHROPIC_", "OPENAI_")


def load_file_env(environ: dict | None = None) -> None:
    """Docker/Swarm secrets: for every ``<NAME>_FILE`` variable (LOHKAUS_*, ANTHROPIC_*, OPENAI_*)
    read ``<NAME>`` from that file, e.g. ``LOHKAUS_DATABASE_URL_FILE=/run/secrets/lohkaus_db_url``.
    The file wins over a plain ``<NAME>`` value, so a default baked into an image or set higher up
    cannot silently shadow the secret. An empty ``<NAME>_FILE`` is ignored."""
    env = os.environ if environ is None else environ
    for key in list(env):
        if not key.endswith("_FILE") or not key.startswith(_FILE_PREFIXES):
            continue
        name = key[: -len("_FILE")]
        if not env[key].strip():
            continue
        try:
            with open(env[key].strip(), encoding="utf-8") as fh:
                env[name] = fh.read().strip()
        except OSError as exc:  # surfaced at startup instead of falling back to SQLite
            raise RuntimeError(f"{key}: cannot read {env[key]!r}: {exc}") from exc


load_file_env()


@dataclass(frozen=True)
class Settings:
    # SQLAlchemy URL. SQLite by default; PostgreSQL works too, e.g.
    # postgresql+psycopg://user:pass@host/lohkaus
    database_url: str = field(
        default_factory=lambda: os.environ.get("LOHKAUS_DATABASE_URL", "sqlite:///./lohkaus.db")
    )
    # Optional API key required on write endpoints (header: X-API-Key). Empty = no auth.
    api_key: str = field(default_factory=lambda: os.environ.get("LOHKAUS_API_KEY", ""))
    # AI backend: "anthropic" (Claude, default) or "openai" (any OpenAI-compatible Chat Completions
    # endpoint: OpenAI, Azure OpenAI, vLLM, Ollama, LM Studio, LocalAI, llama.cpp server, LiteLLM, ...).
    ai_provider: str = field(
        default_factory=lambda: (os.environ.get("LOHKAUS_AI_PROVIDER", "anthropic").strip().lower() or "anthropic")
    )
    # Model used for AI-assisted subnet recommendations. Default: claude-opus-5-5 for anthropic; for
    # openai it falls back to OPENAI_MODEL and is otherwise empty (AI then reports it must be set).
    ai_model: str = field(default=None)  # type: ignore[assignment]
    # Base URL of the API, e.g. http://localhost:11434/v1 (Ollama) or http://vllm:8000/v1. Empty = SDK default.
    ai_base_url: str = field(default_factory=lambda: os.environ.get("LOHKAUS_AI_BASE_URL", "").strip())
    # API key. Falls back to OPENAI_API_KEY (openai) or the SDK's own lookup (anthropic: ANTHROPIC_API_KEY,
    # ANTHROPIC_AUTH_TOKEN, `ant auth login` profile).
    ai_api_key: str = field(default=None, repr=False)  # type: ignore[assignment]
    # Request timeout in seconds (local models can be slow).
    ai_timeout: float = field(default_factory=lambda: _float_env("LOHKAUS_AI_TIMEOUT", 300.0))
    # openai only: "schema" (response_format json_schema, strict), "json_object" or "none" (prompt only).
    ai_json_mode: str = field(
        default_factory=lambda: os.environ.get("LOHKAUS_AI_JSON_MODE", "schema").strip().lower() or "schema"
    )
    # Set to "0" to disable AI calls globally even when credentials exist.
    ai_enabled: bool = field(default_factory=lambda: os.environ.get("LOHKAUS_AI_ENABLED", "1") != "0")

    # Internet egress (FQDN) view and its /api/v1/egress API. "0" hides the view and the API.
    egress_enabled: bool = field(default_factory=lambda: os.environ.get("LOHKAUS_EGRESS_ENABLED", "1") != "0")
    # Read-only mode (public demo): every request that would change data is refused with 403 and the UI
    # treats every visitor as a viewer.
    read_only: bool = field(default_factory=lambda: os.environ.get("LOHKAUS_READ_ONLY", "0") == "1")

    # The management summary is calculated in the background when the data has changed enough. "0" = only when an
    # admin asks for it.
    summary_auto: bool = field(default_factory=lambda: os.environ.get("LOHKAUS_SUMMARY_AUTO", "1") != "0")
    # Percent of flows or endpoints that must be new (or gone) before it is calculated again by itself.
    summary_min_change: float = field(default_factory=lambda: _float_env("LOHKAUS_SUMMARY_MIN_CHANGE", 5.0))

    # Internet exposure view: let the server fetch Shodan InternetDB / DNSDumpster data itself. Off by
    # default because it sends our public addresses and domains to those services.
    exposure_fetch: bool = field(default_factory=lambda: os.environ.get("LOHKAUS_EXPOSURE_FETCH", "0") == "1")
    internetdb_url: str = field(
        default_factory=lambda: _env("LOHKAUS_INTERNETDB_URL", "https://internetdb.shodan.io").rstrip("/"))
    dnsdumpster_url: str = field(
        default_factory=lambda: _env("LOHKAUS_DNSDUMPSTER_URL", "https://api.dnsdumpster.com").rstrip("/"))
    dnsdumpster_api_key: str = field(default_factory=lambda: _env("LOHKAUS_DNSDUMPSTER_API_KEY"), repr=False)

    # Akvorado (https://github.com/akvorado/akvorado) as a flow source: its ClickHouse HTTP interface,
    # e.g. http://clickhouse:8123. Empty = the "Import from Akvorado" action is off. Use a read-only user.
    akvorado_clickhouse_url: str = field(
        default_factory=lambda: _env("LOHKAUS_AKVORADO_CLICKHOUSE_URL").rstrip("/"))
    akvorado_clickhouse_user: str = field(default_factory=lambda: _env("LOHKAUS_AKVORADO_CLICKHOUSE_USER"))
    akvorado_clickhouse_password: str = field(
        default_factory=lambda: _env("LOHKAUS_AKVORADO_CLICKHOUSE_PASSWORD"), repr=False)
    akvorado_clickhouse_database: str = field(
        default_factory=lambda: _env("LOHKAUS_AKVORADO_CLICKHOUSE_DATABASE", "default"))

    # --- authentication (see README "Authentication" and lohkaus/auth.py) ---------------------
    # "none" (default: reads open, optional LOHKAUS_API_KEY for writes) or "oidc" (login required).
    auth_mode: str = field(default_factory=lambda: _env("LOHKAUS_AUTH_MODE", "none").lower())
    oidc_issuer: str = field(default_factory=lambda: _env("LOHKAUS_OIDC_ISSUER").rstrip("/"))
    oidc_client_id: str = field(default_factory=lambda: _env("LOHKAUS_OIDC_CLIENT_ID"))
    oidc_client_secret: str = field(default_factory=lambda: _env("LOHKAUS_OIDC_CLIENT_SECRET"), repr=False)
    oidc_scopes: str = field(default_factory=lambda: _env("LOHKAUS_OIDC_SCOPES", "openid profile email"))
    # Accepted "aud" values of bearer tokens (comma separated). Default: the client id.
    oidc_audience: str = field(default_factory=lambda: _env("LOHKAUS_OIDC_AUDIENCE"))
    # Claim holding role / group values; dotted path for nested claims (Keycloak: realm_access.roles).
    oidc_roles_claim: str = field(default_factory=lambda: _env("LOHKAUS_OIDC_ROLES_CLAIM", "roles"))
    # "admin:LohkausAdmins,analyst:LohkausAnalysts|Ops,viewer:*". Empty = claim values admin/analyst/viewer.
    oidc_role_map: str = field(default_factory=lambda: _env("LOHKAUS_OIDC_ROLE_MAP"))
    # Role for users matching no mapping. Empty = none (403).
    oidc_default_role: str = field(default_factory=lambda: _env("LOHKAUS_OIDC_DEFAULT_ROLE").lower())
    # Role for visitors who have not signed in: empty (default) = sign-in required for everything,
    # "viewer" = anyone can read without signing in; signing in is then only needed for changes.
    oidc_anonymous_role: str = field(default_factory=lambda: _env("LOHKAUS_OIDC_ANONYMOUS_ROLE").lower())
    session_secret: str = field(default_factory=lambda: _env("LOHKAUS_SESSION_SECRET"), repr=False)
    session_max_age: int = field(default_factory=lambda: int(_float_env("LOHKAUS_SESSION_MAX_AGE", 8 * 3600)))
    # External base URL, e.g. https://lohkaus.example.com (redirect URI = <public_url>/auth/callback).
    public_url: str = field(default_factory=lambda: _env("LOHKAUS_PUBLIC_URL").rstrip("/"))

    def __post_init__(self) -> None:
        openai = self.ai_provider == "openai"
        if self.ai_model is None:
            model = os.environ.get("LOHKAUS_AI_MODEL", "").strip()
            if not model:
                model = os.environ.get("OPENAI_MODEL", "").strip() if openai else DEFAULT_ANTHROPIC_MODEL
            object.__setattr__(self, "ai_model", model)
        if self.ai_api_key is None:
            key = os.environ.get("LOHKAUS_AI_API_KEY", "").strip()
            if not key and openai:
                key = os.environ.get("OPENAI_API_KEY", "").strip()
            object.__setattr__(self, "ai_api_key", key)


DEFAULT_ANTHROPIC_MODEL = "claude-opus-5-5"
AI_PROVIDERS = ("anthropic", "openai")
AI_JSON_MODES = ("schema", "json_object", "none")


def _env(name: str, default: str = "") -> str:
    return os.environ.get(name, "").strip() or default


def _float_env(name: str, default: float) -> float:
    try:
        value = float(os.environ.get(name, "") or default)
    except ValueError:
        return default
    return value if value > 0 else default

def get_settings() -> Settings:
    return Settings()
