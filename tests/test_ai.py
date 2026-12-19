"""Claude refinement with a fake client (no network) + recommendation API end to end."""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from netflowviz.analysis import ai
from netflowviz.analysis.optimizer import Problem
from netflowviz.analysis.service import compute_result


class FakeStream:
    def __init__(self, message):
        self.message = message

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def get_final_message(self):
        if isinstance(self.message, Exception):
            raise self.message
        return self.message


class FakeClient:
    def __init__(self, payload=None, stop_reason="end_turn", error=None):
        self.calls = []
        self.payload, self.stop_reason, self.error = payload, stop_reason, error
        self.messages = self

    def stream(self, **kwargs):
        self.calls.append(kwargs)
        if self.error is not None:
            return FakeStream(self.error)
        text = self.payload if isinstance(self.payload, str) else json.dumps(self.payload)
        return FakeStream(SimpleNamespace(stop_reason=self.stop_reason, stop_details=None,
                                          content=[SimpleNamespace(type="text", text=text)]))


def app(name, zone=None, n=2):
    return {"id": f"app:{name}", "label": name, "type": "application", "application": name,
            "zone": zone, "endpoint_count": n, "ips": []}


def edge(a, b, c):
    return {"source": f"app:{a}", "target": f"app:{b}", "connections": c,
            "services": [{"protocol": "tcp", "port": 443, "connections": c}]}


def graph():
    nodes = [app(x) for x in ("web", "api", "cache", "db", "batch")]
    edges = [edge("web", "api", 500), edge("api", "cache", 400), edge("web", "cache", 300),
             edge("db", "batch", 500), edge("api", "db", 20)]
    return {"level": "application", "nodes": nodes, "edges": edges}


def proposal(moves=(), names=(), rationales=(), summary="looks good"):
    return {"moves": [dict(unit=u, to_subnet=t, reason="r") for u, t in moves],
            "subnet_names": [dict(subnet=s, new_name=n) for s, n in names],
            "rationales": [dict(subnet=s, rationale=r) for s, r in rationales],
            "summary": summary}


def base(policies=()):
    p = Problem(graph(), list(policies))
    lay = p.solve()
    return p, lay, p.name_groups(lay)


def test_request_shape_and_names_applied():
    p, lay, names = base()
    web_sn = names[lay.unit_group["app:web"]]
    client = FakeClient(proposal(names=[(web_sn, "General Frontend")], rationales=[(web_sn, "web tier")]))
    out = ai.refine(p, lay, client=client, model="claude-opus-5-5")
    kw = client.calls[0]
    assert kw["model"] == "claude-opus-5-5"
    assert kw["output_config"]["effort"] == "high"
    assert kw["output_config"]["format"]["type"] == "json_schema"
    assert "thinking" not in kw and "temperature" not in kw and "budget_tokens" not in json.dumps(kw)
    assert out.block["used"] is True and out.block["error"] is None and out.block["summary"] == "looks good"
    res = p.finalize(out.layout, out.names, out.rationales)
    sn = next(s for s in res["subnets"] if "web" in s["applications"])
    assert sn["name"] == "general-frontend" and sn["rationale"] == "web tier"
    assert res["assignments"]["web"] == "general-frontend"


def test_move_violating_constraint_rejected():
    pols = [{"name": "sep", "kind": "separate", "params": {"applications": ["web", "db"]}}]
    p, lay, names = base(pols)
    db_sn = names[lay.unit_group["app:db"]]
    out = ai.refine(p, lay, client=FakeClient(proposal(moves=[("app:web", db_sn)])))
    assert out.layout.unit_group["app:web"] != out.layout.unit_group["app:db"]
    assert any(c.startswith("rejected move app:web") and "sep" in c for c in out.block["changes"])


def test_move_unknown_unit_rejected():
    p, lay, _ = base()
    out = ai.refine(p, lay, client=FakeClient(proposal(moves=[("app:nope", "x")])))
    assert any("unknown unit" in c for c in out.block["changes"])


def test_worse_crossing_reverted_but_names_kept():
    p, lay, names = base()
    web_sn = names[lay.unit_group["app:web"]]
    # moving web away from api/cache adds 800 crossing connections
    client = FakeClient(proposal(moves=[("app:web", "general-lonely")], names=[(web_sn, "general-front")]))
    out = ai.refine(p, lay, client=client)
    assert out.layout is lay
    assert any(c.startswith("reverted 1 AI move") for c in out.block["changes"])
    assert out.names == {lay.unit_group["app:web"]: "general-front"}


def test_improvement_accepted():
    # start from a deliberately bad layout: api separated from web/cache
    p, lay, names = base()
    bad = lay.copy()
    g_new = bad.new_group(p.units["app:api"].partition)
    bad.place("app:api", g_new)
    names = p.name_groups(bad)
    web_sn = names[bad.unit_group["app:web"]]
    before = p.crossing(bad)["inter_subnet_connections"]
    out = ai.refine(p, bad, client=FakeClient(proposal(moves=[("app:api", web_sn)])))
    after = p.crossing(out.layout)["inter_subnet_connections"]
    assert after < before
    assert out.layout.unit_group["app:api"] == out.layout.unit_group["app:web"]
    assert any(c.startswith("accepted 1 AI move") for c in out.block["changes"])


def test_split_into_new_subnet_named():
    p, lay, names = base()
    # moving batch out of db's subnet costs 500 > 2% -> reverted; moving a zero-traffic unit is free
    g = {"nodes": graph()["nodes"] + [app("lonely")], "edges": graph()["edges"]}
    p = Problem(g, [])
    lay = p.solve()
    out = ai.refine(p, lay, client=FakeClient(proposal(moves=[("app:lonely", "general-tools")])))
    res = p.finalize(out.layout, out.names, out.rationales)
    assert res["assignments"]["lonely"] == "general-tools"


@pytest.mark.parametrize(
    "client,needle",
    [
        (FakeClient(proposal(), stop_reason="refusal"), "declined"),
        (FakeClient(proposal(), stop_reason="max_tokens"), "truncated"),
        (FakeClient("not json"), "could not parse"),
        (FakeClient(error=RuntimeError("boom")), "boom"),
    ],
)
def test_failures_fall_back(client, needle):
    p, lay, _ = base()
    out = ai.refine(p, lay, client=client)
    assert out.layout is lay and out.block["used"] is False and needle in out.block["error"]


def test_sdk_auth_error_falls_back():
    anthropic = pytest.importorskip("anthropic")
    import httpx2

    req = httpx2.Request("POST", "https://api.anthropic.com/v1/messages")
    err = anthropic.AuthenticationError("bad key", response=httpx2.Response(401, request=req), body=None)
    p, lay, _ = base()
    out = ai.refine(p, lay, client=FakeClient(error=err))
    assert out.block["used"] is False and "credentials" in out.block["error"]


def test_disabled_and_not_requested(monkeypatch):
    p, lay, _ = base()
    assert "use_ai=false" in ai.refine(p, lay, use_ai=False).block["error"]
    monkeypatch.setenv("NETFLOWVIZ_AI_ENABLED", "0")
    assert "disabled" in ai.refine(p, lay).block["error"]


def test_compute_result_has_ai_block():
    res = compute_result(graph(), [], {"use_ai": True}, ai_client=FakeClient(proposal(summary="ok")))
    assert res["ai"]["used"] is True and res["ai"]["summary"] == "ok"
    assert res["metrics"]["firewall_rule_count"] == sum(r["action"] == "allow" for r in res["firewall_rules"])


# ----------------------------------------------------------------------------- API


def test_recommendation_api_end_to_end(client):
    flows = [
        {"src_ip": "10.1.0.1", "dst_ip": "10.2.0.1", "dst_port": 8443, "protocol": "tcp", "connections": 50,
         "src_app": "web", "dst_app": "api"},
        {"src_ip": "10.2.0.1", "dst_ip": "10.3.0.1", "dst_port": 5432, "protocol": "tcp", "connections": 40,
         "src_app": "api", "dst_app": "db"},
        {"src_ip": "10.1.0.1", "dst_ip": "8.8.8.8", "dst_port": 53, "protocol": "udp", "connections": 5,
         "src_app": "web"},
    ]
    r = client.post("/api/v1/flows/import", json={"source": "t", "flows": flows})
    assert r.status_code in (200, 201), r.text
    r = client.post("/api/v1/recommendations", json={"name": "p1"})
    assert r.status_code == 201, r.text
    rec = r.json()
    assert rec["status"] == "completed", rec["error"]
    assert rec["result"]["ai"]["used"] is False  # NETFLOWVIZ_AI_ENABLED=0 in conftest
    assert rec["result"]["firewall_rules"][-1]["action"] == "deny"
    rid = rec["id"]
    lst = client.get("/api/v1/recommendations").json()
    assert lst[0]["id"] == rid and "metrics" in lst[0] and "result" not in lst[0]
    assert client.get(f"/api/v1/recommendations/{rid}").json()["name"] == "p1"
    j = client.get(f"/api/v1/recommendations/{rid}/firewall-rules")
    assert j.status_code == 200 and isinstance(j.json(), list)
    for fmt in ("csv", "iptables", "nftables", "paloalto", "fortigate", "cisco-asa"):
        t = client.get(f"/api/v1/recommendations/{rid}/firewall-rules", params={"format": fmt})
        assert t.status_code == 200 and t.text.strip()
        assert "attachment" in t.headers["content-disposition"]
    assert client.get(f"/api/v1/recommendations/{rid}/firewall-rules?format=junos").status_code == 422
    bad = client.post("/api/v1/recommendations", json={"base_cidr": "10.0.0.0/30"}).json()
    assert bad["status"] == "failed" and "too small" in bad["error"]
    assert client.get(f"/api/v1/recommendations/{bad['id']}/firewall-rules").status_code == 409
    assert client.delete(f"/api/v1/recommendations/{rid}").status_code == 204
    assert client.get(f"/api/v1/recommendations/{rid}").status_code == 404
