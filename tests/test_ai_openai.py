"""OpenAI-compatible backend: fake client (no network) + the real openai SDK against a local fake server."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from types import SimpleNamespace

import pytest

from netflowviz.analysis import ai
from netflowviz.config import get_settings

from test_ai import base, proposal  # tests/ is on sys.path (rootdir conftest)

openai = pytest.importorskip("openai")
try:  # the SDK's HTTP layer (httpx2 in recent openai releases, httpx before)
    import httpx2 as httpx
except ImportError:  # pragma: no cover
    import httpx


@pytest.fixture(autouse=True)
def openai_env(monkeypatch):
    for k in ("NETFLOWVIZ_AI_MODEL", "NETFLOWVIZ_AI_BASE_URL", "NETFLOWVIZ_AI_API_KEY", "NETFLOWVIZ_AI_JSON_MODE",
              "NETFLOWVIZ_AI_TIMEOUT", "NETFLOWVIZ_AI_ENABLED", "OPENAI_API_KEY", "OPENAI_MODEL"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("NETFLOWVIZ_AI_PROVIDER", "openai")
    monkeypatch.setenv("NETFLOWVIZ_AI_MODEL", "llama3.1:70b")


def completion(content, finish_reason="stop", refusal=None):
    msg = SimpleNamespace(content=content, refusal=refusal, role="assistant")
    return SimpleNamespace(choices=[SimpleNamespace(message=msg, finish_reason=finish_reason)])


class FakeOpenAI:
    """Mimics ``client.chat.completions.create``; ``script`` items are returned/raised in order."""

    def __init__(self, *script):
        self.script = list(script)
        self.calls = []
        self.chat = SimpleNamespace(completions=self)

    def create(self, **kwargs):
        self.calls.append(kwargs)
        item = self.script.pop(0)
        if isinstance(item, Exception):
            raise item
        return completion(item if isinstance(item, str) else json.dumps(item))


def status_error(cls, status, message):
    req = httpx.Request("POST", "http://llm.local:8000/v1/chat/completions")
    return cls(message, response=httpx.Response(status, request=req), body={"error": {"message": message}})


def test_success_with_strict_schema():
    p, lay, names = base()
    web_sn = names[lay.unit_group["app:web"]]
    client = FakeOpenAI(proposal(names=[(web_sn, "general-front")], summary="fine"))
    out = ai.refine(p, lay, client=client)
    kw = client.calls[0]
    assert kw["model"] == "llama3.1:70b"
    assert [m["role"] for m in kw["messages"]] == ["system", "user"]
    rf = kw["response_format"]
    assert rf["type"] == "json_schema" and rf["json_schema"]["strict"] is True
    assert rf["json_schema"]["schema"] == ai.RESPONSE_SCHEMA
    assert out.block["used"] is True and out.block["provider"] == "openai"
    assert out.block["model"] == "llama3.1:70b" and out.block["summary"] == "fine"
    assert out.names == {lay.unit_group["app:web"]: "general-front"}


def test_model_override_per_run():
    p, lay, _ = base()
    client = FakeOpenAI(proposal())
    out = ai.refine(p, lay, client=client, model="gpt-4o")
    assert client.calls[0]["model"] == "gpt-4o" and out.block["model"] == "gpt-4o"


def test_schema_unsupported_falls_back_to_json_object_then_none():
    p, lay, _ = base()
    fenced = "Sure! Here is the result:\n```json\n" + json.dumps(proposal(summary="from text")) + "\n```\nBye."
    client = FakeOpenAI(
        status_error(openai.BadRequestError, 400, "response_format json_schema is not supported"),
        status_error(openai.UnprocessableEntityError, 422, "Unknown field: response_format"),
        fenced,
    )
    out = ai.refine(p, lay, client=client)
    assert [c.get("response_format", {}).get("type") for c in client.calls] == ["json_schema", "json_object", None]
    assert "JSON schema" in client.calls[2]["messages"][0]["content"]  # schema moved into the prompt
    assert out.block["used"] is True and out.block["summary"] == "from text"
    assert sum("fell back" in c for c in out.block["changes"]) == 2


def test_unrelated_bad_request_is_not_retried():
    p, lay, _ = base()
    client = FakeOpenAI(status_error(openai.BadRequestError, 400, "context length exceeded"))
    out = ai.refine(p, lay, client=client)
    assert len(client.calls) == 1 and out.block["used"] is False
    assert "rejected the request" in out.block["error"]


def test_prompt_only_mode_extracts_fenced_json(monkeypatch):
    monkeypatch.setenv("NETFLOWVIZ_AI_JSON_MODE", "none")
    p, lay, _ = base()
    text = "<think>let me reason</think>\n```json\n" + json.dumps(proposal(summary="fenced")) + "\n```"
    client = FakeOpenAI(text)
    out = ai.refine(p, lay, client=client)
    assert "response_format" not in client.calls[0]
    assert out.block["used"] is True and out.block["summary"] == "fenced"


def test_json_object_mode(monkeypatch):
    monkeypatch.setenv("NETFLOWVIZ_AI_JSON_MODE", "json_object")
    p, lay, _ = base()
    client = FakeOpenAI(proposal())
    assert ai.refine(p, lay, client=client).block["used"] is True
    assert client.calls[0]["response_format"] == {"type": "json_object"}


@pytest.mark.parametrize(
    "text,expected",
    [
        ('{"a": 1}', {"a": 1}),
        ('```json\n{"a": 1}\n```', {"a": 1}),
        ('```\n{"a": 1}\n```', {"a": 1}),
        ('Answer: {"a": {"b": [1, "}"]}} trailing', {"a": {"b": [1, "}"]}}),
        ('[1] then {"a": 2}', {"a": 2}),
    ],
)
def test_extract_json(text, expected):
    assert ai.extract_json(text) == expected


def test_garbage_output_falls_back():
    p, lay, _ = base()
    out = ai.refine(p, lay, client=FakeOpenAI("I cannot produce JSON today"))
    assert out.block["used"] is False and "could not parse" in out.block["error"]


@pytest.mark.parametrize(
    "kwargs,needle",
    [
        (dict(finish_reason="length"), "truncated"),
        (dict(finish_reason="content_filter"), "declined"),
        (dict(refusal="nope"), "declined"),
    ],
)
def test_finish_reasons(kwargs, needle):
    p, lay, _ = base()
    client = FakeOpenAI()
    client.create = lambda **kw: completion(json.dumps(proposal()), **kwargs)
    out = ai.refine(p, lay, client=client)
    assert out.block["used"] is False and needle in out.block["error"]


def test_auth_error(monkeypatch):
    monkeypatch.setenv("NETFLOWVIZ_AI_BASE_URL", "http://user:secret@llm.local:8000/v1")
    p, lay, _ = base()
    out = ai.refine(p, lay, client=FakeOpenAI(status_error(openai.AuthenticationError, 401, "bad key")))
    err = out.block["error"]
    assert out.block["used"] is False and "API key rejected" in err and "NETFLOWVIZ_AI_API_KEY" in err
    assert "http://llm.local:8000" in err and "secret" not in err


def test_rate_limit_and_status_errors():
    p, lay, _ = base()
    out = ai.refine(p, lay, client=FakeOpenAI(status_error(openai.RateLimitError, 429, "slow down")))
    assert "rate limited" in out.block["error"]
    out = ai.refine(p, lay, client=FakeOpenAI(status_error(openai.InternalServerError, 503, "overloaded")))
    assert "503" in out.block["error"]


def test_connection_error():
    p, lay, _ = base()
    err = openai.APIConnectionError(request=httpx.Request("POST", "http://llm.local/v1/chat/completions"))
    out = ai.refine(p, lay, client=FakeOpenAI(err))
    assert out.block["used"] is False and "could not reach" in out.block["error"]


def test_missing_model_message(monkeypatch):
    monkeypatch.delenv("NETFLOWVIZ_AI_MODEL")
    p, lay, _ = base()
    out = ai.refine(p, lay, client=FakeOpenAI(proposal()))
    assert out.block["used"] is False and "NETFLOWVIZ_AI_MODEL" in out.block["error"]
    monkeypatch.setenv("OPENAI_MODEL", "gpt-4o-mini")
    assert get_settings().ai_model == "gpt-4o-mini"


def test_missing_key_without_base_url(monkeypatch):
    p, lay, _ = base()
    out = ai.refine(p, lay)
    assert out.block["used"] is False and "OPENAI_API_KEY" in out.block["error"]


def test_provider_selection_from_env(monkeypatch):
    s = get_settings()
    assert s.ai_provider == "openai" and s.ai_model == "llama3.1:70b" and s.ai_timeout == 300
    monkeypatch.setenv("OPENAI_API_KEY", "sk-fallback")
    assert get_settings().ai_api_key == "sk-fallback"
    monkeypatch.setenv("NETFLOWVIZ_AI_API_KEY", "sk-explicit")
    assert get_settings().ai_api_key == "sk-explicit"
    assert "sk-explicit" not in repr(get_settings())
    monkeypatch.setenv("NETFLOWVIZ_AI_PROVIDER", "anthropic")
    monkeypatch.delenv("NETFLOWVIZ_AI_MODEL")
    monkeypatch.delenv("NETFLOWVIZ_AI_API_KEY")
    s = get_settings()
    assert s.ai_provider == "anthropic" and s.ai_model == "claude-opus-5-5" and s.ai_api_key == ""
    monkeypatch.setenv("NETFLOWVIZ_AI_PROVIDER", "gemini")
    p, lay, _ = base()
    assert "unknown AI provider" in ai.refine(p, lay, client=FakeOpenAI()).block["error"]


def test_make_client_uses_settings(monkeypatch):
    monkeypatch.setenv("NETFLOWVIZ_AI_BASE_URL", "http://localhost:11434/v1")
    monkeypatch.setenv("NETFLOWVIZ_AI_TIMEOUT", "42")
    c = ai._make_client()
    assert isinstance(c, openai.OpenAI)
    assert str(c.base_url).startswith("http://localhost:11434/v1") and c.api_key == ai.NO_KEY_PLACEHOLDER
    assert c.timeout == 42


# ------------------------------------------------------------- real SDK vs. a local "self-hosted" server


class _Handler(BaseHTTPRequestHandler):
    requests: list = []
    reject_schema = True

    def log_message(self, *args):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        type(self).requests.append({"path": self.path, "auth": self.headers.get("Authorization"), "body": body})
        if self.reject_schema and body.get("response_format", {}).get("type") == "json_schema":
            data = {"error": {"message": "response_format json_schema not supported", "type": "invalid_request"}}
            return self._send(400, data)
        content = "```json\n" + json.dumps(proposal(summary="local model says hi")) + "\n```"
        self._send(200, {
            "id": "cmpl-1", "object": "chat.completion", "created": 0, "model": body["model"],
            "choices": [{"index": 0, "finish_reason": "stop",
                         "message": {"role": "assistant", "content": content}}],
            "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
        })

    def _send(self, status, data):
        raw = json.dumps(data).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


@pytest.fixture()
def local_llm():
    _Handler.requests = []
    server = HTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_address[1]}/v1"
    server.shutdown()
    server.server_close()


def test_real_sdk_against_self_hosted_server(monkeypatch, local_llm):
    monkeypatch.setenv("NETFLOWVIZ_AI_BASE_URL", local_llm)
    monkeypatch.setenv("NETFLOWVIZ_AI_TIMEOUT", "10")
    p, lay, _ = base()
    out = ai.refine(p, lay)  # client built from settings with the real openai SDK
    assert out.block["used"] is True, out.block["error"]
    assert out.block["provider"] == "openai" and out.block["summary"] == "local model says hi"
    reqs = _Handler.requests
    assert [r["path"] for r in reqs] == ["/v1/chat/completions"] * 2
    assert reqs[0]["body"]["response_format"]["type"] == "json_schema"
    assert reqs[1]["body"]["response_format"] == {"type": "json_object"}
    assert reqs[0]["auth"] == f"Bearer {ai.NO_KEY_PLACEHOLDER}"
    assert reqs[0]["body"]["model"] == "llama3.1:70b"


def test_ai_status_endpoint(client, monkeypatch):
    monkeypatch.setenv("NETFLOWVIZ_AI_ENABLED", "1")
    monkeypatch.setenv("NETFLOWVIZ_AI_BASE_URL", "https://user:pw@vllm.internal:8000/v1?token=x")
    r = client.get("/api/v1/ai/status").json()
    assert r["enabled"] is True and r["provider"] == "openai" and r["model"] == "llama3.1:70b"
    assert r["base_url"] == "https://vllm.internal:8000" and r["credentials_configured"] is False
    assert r["ready"] is True and "pw" not in json.dumps(r)
    monkeypatch.setenv("NETFLOWVIZ_AI_PROVIDER", "anthropic")
    monkeypatch.delenv("NETFLOWVIZ_AI_MODEL")
    monkeypatch.delenv("NETFLOWVIZ_AI_BASE_URL")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-test")
    r = client.get("/api/v1/ai/status").json()
    assert r["provider"] == "anthropic" and r["model"] == "claude-opus-5-5"
    assert r["base_url"] == "https://api.anthropic.com" and r["credentials_configured"] is True
    assert "sk-ant" not in json.dumps(r)
