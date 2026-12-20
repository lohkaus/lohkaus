"""Chat links, the remote MCP endpoint (modern and legacy clients) and the copy/paste review fallback."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest

from lohkaus.models import ChatLink

V = "2026-07-28"


@pytest.fixture()
def data(client, session):
    from lohkaus.sample import load_sample

    load_sample(session, count=800)
    rec = client.post("/api/v1/recommendations", json={"name": "base", "base_cidr": "10.100.0.0/16"}).json()
    assert rec["status"] == "completed", rec["error"]
    return rec


def make_link(client, rec_id=None, **kw):
    r = client.post("/api/v1/ai/chat-links", json={"recommendation_id": rec_id, **kw})
    assert r.status_code == 201, r.text
    return r.json()


def modern(client, url, method, params=None, req_id=1, headers=None, version=V):
    params = dict(params or {})
    params["_meta"] = {"io.modelcontextprotocol/protocolVersion": version,
                       "io.modelcontextprotocol/clientCapabilities": {}}
    h = {"MCP-Protocol-Version": version, "Mcp-Method": method, "Accept": "application/json, text/event-stream"}
    if method == "tools/call":
        h["Mcp-Name"] = params["name"]
    h.update(headers or {})
    return client.post(url, json={"jsonrpc": "2.0", "id": req_id, "method": method, "params": params}, headers=h)


def legacy(client, url, method, params=None, req_id=1, headers=None):
    body = {"jsonrpc": "2.0", "method": method, "params": params or {}}
    if req_id is not None:
        body["id"] = req_id
    return client.post(url, json=body, headers={"Accept": "application/json, text/event-stream", **(headers or {})})


def call(client, url, name, args=None):
    r = modern(client, url, "tools/call", {"name": name, "arguments": args or {}})
    assert r.status_code == 200, r.text
    res = r.json()["result"]
    assert res["resultType"] == "complete"
    return res


def test_chat_link_lifecycle(client, data):
    link = make_link(client, data["id"], ttl_minutes=30)
    assert link["token"].startswith("lhc_") and link["mcp_url"].endswith("/mcp/t/" + link["token"])
    assert link["params"]["base_cidr"] == "10.100.0.0/16" and link["name"] == "Claude review of base"
    listed = client.get("/api/v1/ai/chat-links").json()
    assert [x["id"] for x in listed] == [link["id"]] and "token" not in listed[0]
    assert client.post("/api/v1/ai/chat-links", json={"recommendation_id": 9999}).status_code == 404
    assert client.post("/api/v1/ai/chat-links", json={"ttl_minutes": 100000}).status_code == 422
    assert client.delete(f"/api/v1/ai/chat-links/{link['id']}").status_code == 204
    assert client.get("/api/v1/ai/chat-links").json() == []
    r = modern(client, link["mcp_url"], "tools/list")
    assert r.status_code == 401 and "revoked" in r.json()["error"]["message"]


def test_expired_and_missing_tokens(client, data, session):
    link = make_link(client)
    row = session.get(ChatLink, link["id"])
    row.expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
    session.commit()
    r = modern(client, link["mcp_url"], "tools/list")
    assert r.status_code == 401 and "expired" in r.json()["error"]["message"]
    assert r.headers["www-authenticate"] == "Bearer"
    assert modern(client, "/mcp", "tools/list").status_code == 401
    assert modern(client, "/mcp/t/lhc_nope", "tools/list").status_code == 401


def test_modern_client_full_review(client, data):
    link = make_link(client, data["id"])
    url = link["mcp_url"]
    d = modern(client, url, "server/discover").json()["result"]
    assert d["supportedVersions"] == [V] and "tools" in d["capabilities"]
    assert d["_meta"]["io.modelcontextprotocol/serverInfo"]["name"] == "lohkaus" and d["instructions"]
    tools = modern(client, url, "tools/list").json()["result"]
    assert [t["name"] for t in tools["tools"]] == ["get_review_context", "submit_review", "list_recommendations",
                                                   "get_recommendation"]
    assert tools["cacheScope"] == "private" and tools["ttlMs"] > 0

    ctx = call(client, url, "get_review_context")["structuredContent"]
    assert ctx["based_on_recommendation"] == data["id"] and ctx["response_schema"]["required"]
    subnets = ctx["summary"]["subnets"]
    assert subnets and ctx["summary"]["metrics"]["total_connections"] > 0
    first = subnets[0]
    review = {
        "moves": [{"unit": "app:does-not-exist", "to_subnet": first["name"], "reason": "test"}],
        "subnet_names": [{"subnet": first["name"], "new_name": "renamed-by-chat"}],
        "rationales": [{"subnet": first["name"], "rationale": "Chat rationale."}],
        "summary": "Reviewed in a chat.", "model": "claude-test",
    }
    res = call(client, url, "submit_review", review)
    assert res["isError"] is False
    out = res["structuredContent"]
    assert json.loads(res["content"][0]["text"])["id"] == out["id"]
    assert out["status"] == "completed" and out["url"].endswith(f"/#/recommendations/{out['id']}")
    assert any("rejected move of unknown unit" in c for c in out["changes"])
    rec = client.get(f"/api/v1/recommendations/{out['id']}").json()
    blk = rec["result"]["ai"]
    assert blk["used"] is True and blk["provider"] == "mcp" and blk["model"] == "claude-test (chat)"
    assert blk["summary"] == "Reviewed in a chat." and rec["name"] == "base: reviewed in Claude chat"
    assert rec["params"]["base_cidr"] == "10.100.0.0/16"
    named = {s["name"]: s for s in rec["result"]["subnets"]}
    assert named["renamed-by-chat"]["rationale"] == "Chat rationale."

    listed = call(client, url, "list_recommendations")["structuredContent"]["recommendations"]
    assert listed[0]["id"] == out["id"] and listed[0]["ai_review"] == "claude-test (chat)"
    got = call(client, url, "get_recommendation", {"id": out["id"]})["structuredContent"]
    assert got["subnets"] and "firewall_rules" not in got
    assert call(client, url, "get_recommendation", {"id": 9999})["isError"] is True

    audit = client.get("/api/v1/audit", params={"action": "recommendation.chat_review"}).json()["items"]
    assert audit[0]["actor"] == link["name"] and audit[0]["details"]["via"] == "mcp"
    assert client.get("/api/v1/ai/chat-links").json()[0]["submissions"] == 1


def test_bearer_header_on_plain_endpoint(client, data):
    link = make_link(client)
    r = modern(client, "/mcp", "tools/list", headers={"Authorization": f"Bearer {link['token']}"})
    assert r.status_code == 200 and r.json()["result"]["tools"]


def test_modern_protocol_errors(client, data):
    url = make_link(client)["mcp_url"]
    r = modern(client, url, "tools/list", version="1900-01-01")
    assert r.status_code == 400 and r.json()["error"]["code"] == -32022
    assert V in r.json()["error"]["data"]["supported"]
    r = modern(client, url, "tools/list", headers={"Mcp-Method": "tools/call"})
    assert r.status_code == 400 and r.json()["error"]["code"] == -32020
    r = modern(client, url, "tools/call", {"name": "list_recommendations"}, headers={"Mcp-Name": "other"})
    assert r.status_code == 400 and r.json()["error"]["code"] == -32020
    r = modern(client, url, "tools/call", {"name": "list_recommendations"},
               headers={"Mcp-Name": "=?base64?bGlzdF9yZWNvbW1lbmRhdGlvbnM=?="})
    assert r.status_code == 200
    r = modern(client, url, "resources/list")
    assert r.status_code == 404 and r.json()["error"]["code"] == -32601
    r = modern(client, url, "initialize")
    assert r.status_code == 404
    assert client.get(url).status_code == 405 and client.delete("/mcp").status_code == 405
    assert client.post(url, content=b"nope").status_code == 400
    assert client.post(url, json=[{"jsonrpc": "2.0"}]).status_code == 400
    r = client.post(url, json={"jsonrpc": "2.0", "method": "tools/list", "id": 1}, headers={"Origin": "https://evil.example"})
    assert r.status_code == 403


def test_legacy_client(client, data):
    url = make_link(client)["mcp_url"]
    init = legacy(client, url, "initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                              "clientInfo": {"name": "old", "version": "1"}}).json()["result"]
    assert init["protocolVersion"] == "2025-06-18" and init["serverInfo"]["name"] == "lohkaus"
    r = legacy(client, url, "initialize", {"protocolVersion": "2099-01-01"})
    assert r.json()["result"]["protocolVersion"] == "2025-11-25" and "mcp-session-id" not in r.headers
    assert legacy(client, url, "notifications/initialized", req_id=None).status_code == 202
    assert legacy(client, url, "ping").json()["result"] == {}
    tools = legacy(client, url, "tools/list").json()["result"]
    assert "resultType" not in tools and len(tools["tools"]) == 4
    res = legacy(client, url, "tools/call", {"name": "get_review_context", "arguments": {}}).json()["result"]
    assert res["isError"] is False and "summary" in res["structuredContent"]
    assert legacy(client, url, "nope").json()["error"]["code"] == -32601


def test_read_only_blocks_submit(client, data, monkeypatch):
    url = make_link(client)["mcp_url"]
    monkeypatch.setenv("LOHKAUS_READ_ONLY", "1")
    res = call(client, url, "submit_review", {"moves": [], "subnet_names": [], "rationales": [], "summary": "x"})
    assert res["isError"] is True and "read-only" in res["content"][0]["text"]
    assert client.post("/api/v1/ai/chat-links", json={}).status_code == 403


def test_copy_paste_fallback(client, data):
    p = client.get("/api/v1/ai/chat-prompt", params={"recommendation_id": data["id"]})
    assert p.status_code == 200, p.text
    body = p.json()
    assert "senior network security architect" in body["prompt"] and '"subnets"' in body["prompt"]
    assert body["params"]["base_cidr"] == "10.100.0.0/16"
    answer = "Here you go:\n```json\n" + json.dumps(
        {"moves": [], "subnet_names": [], "rationales": [], "summary": "Pasted review."}) + "\n```"
    r = client.post("/api/v1/ai/chat-review", json={"recommendation_id": data["id"], "response": answer})
    assert r.status_code == 201, r.text
    rec = client.get(f"/api/v1/recommendations/{r.json()['id']}").json()
    assert rec["result"]["ai"]["provider"] == "paste" and rec["result"]["ai"]["summary"] == "Pasted review."
    bad = client.post("/api/v1/ai/chat-review", json={"response": "no json here"})
    assert bad.status_code == 422


def test_chat_links_need_admin(client, monkeypatch):
    monkeypatch.setenv("LOHKAUS_API_KEY", "secret")
    assert client.post("/api/v1/ai/chat-links", json={}).status_code == 401
    assert client.get("/api/v1/ai/chat-links").status_code in (401, 403)
