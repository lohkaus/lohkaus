"""GET /api/v1/ai/status: which AI backend recommendations will use (no secrets)."""

from __future__ import annotations

import importlib.util
import os
from typing import Any

from fastapi import APIRouter

from ..analysis.ai import public_base_url
from ..config import AI_PROVIDERS, get_settings

router = APIRouter(prefix="/api/v1/ai", tags=["ai"])

DEFAULT_BASE_URLS = {"anthropic": "https://api.anthropic.com", "openai": "https://api.openai.com"}


@router.get("/status")
def ai_status() -> dict[str, Any]:
    s = get_settings()
    provider = s.ai_provider
    if provider == "anthropic":
        creds = bool(s.ai_api_key or os.environ.get("ANTHROPIC_API_KEY") or os.environ.get("ANTHROPIC_AUTH_TOKEN"))
        sdk = "anthropic"
    else:
        creds = bool(s.ai_api_key)
        sdk = "openai"
    sdk_installed = importlib.util.find_spec(sdk) is not None
    base_url = public_base_url(s.ai_base_url) or DEFAULT_BASE_URLS.get(provider, "")
    self_hosted = bool(s.ai_base_url) and provider == "openai"

    problems = []
    if not s.ai_enabled:
        problems.append("AI disabled (NETFLOWVIZ_AI_ENABLED=0)")
    if provider not in AI_PROVIDERS:
        problems.append(f"unknown provider {provider!r}")
    elif not sdk_installed:
        problems.append(f"{sdk} SDK not installed")
    if not s.ai_model:
        problems.append("NETFLOWVIZ_AI_MODEL not set")
    if provider == "openai" and not creds and not self_hosted:
        problems.append("no API key (NETFLOWVIZ_AI_API_KEY / OPENAI_API_KEY)")
    return {
        "enabled": s.ai_enabled,
        "provider": provider,
        "model": s.ai_model or None,
        "base_url": base_url,
        "credentials_configured": creds,
        "json_mode": s.ai_json_mode if provider == "openai" else "schema",
        "timeout": s.ai_timeout,
        "sdk_installed": sdk_installed,
        # anthropic may still authenticate via an `ant auth login` profile, so missing env creds is not fatal
        "ready": not problems,
        "problems": problems,
    }
