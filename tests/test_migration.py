"""Phased migration plan (analysis/migration.py + api/migration.py)."""

from __future__ import annotations

import copy
import csv
import io
import json
from types import SimpleNamespace

import pytest

from netflowviz.analysis import migration
from netflowviz.analysis.service import DEFAULT_PARAMS, compute_result, load_policies
from netflowviz.sample import load_sample
from netflowviz.services.graph import build_graph

# ----------------------------------------------------------------------------- helpers

_ip_counter = iter(range(10, 250))


def app(name, zone=None, n=2, subnet="192.168.1.0/24"):
    base = subnet.rsplit(".", 2)[0]
    ips = [f"{base}.{subnet.split('.')[2]}.{next(_ip_counter)}" for _ in range(n)]
    return {"id": f"app:{name}", "label": name, "type": "application", "application": name, "zone": zone,
            "endpoint_count": n, "ips": ips, "subnet": subnet}


def ext(ip):
    return {"id": f"ip:{ip}", "label": ip, "type": "external", "ip": ip, "ips": [ip], "endpoint_count": 1}


def edge(a, b, c, port=443, proto="tcp", src_prefix="app:", dst_prefix="app:"):
    return {"source": f"{src_prefix}{a}", "target": f"{dst_prefix}{b}", "connections": c, "actions": ["allow"],
            "services": [{"protocol": proto, "port": port, "connections": c}]}


def make(nodes, edges, policies=(), **params):
    graph = {"level": "application", "nodes": nodes, "edges": edges}
    p = {**DEFAULT_PARAMS, "use_ai": False, **params}
    result = compute_result(graph, list(policies), p)
    return result, graph, list(policies)


def plan_for(nodes, edges, policies=(), options=None, **params):
    result, graph, pols = make(nodes, edges, policies, **params)
    model = migration.build_model(result, graph, pols)
    return model, migration.build_plan(model, options)


def chain():
    nodes = [app("web", "web", subnet="192.168.1.0/24"), app("api", "app", subnet="192.168.2.0/24"),
             app("db", "data", subnet="192.168.3.0/24"), ext("203.0.113.7")]
    edges = [edge("web", "api", 500), edge("api", "db", 300, 5432),
             edge("203.0.113.7", "web", 900, src_prefix="ip:")]
    return nodes, edges


def moving(plan):
    return [w for w in plan["waves"] if w["kind"] == "move"]


def wave_of(plan, unit):
    return next(w["index"] for w in plan["waves"] if unit in w["units"])


# ----------------------------------------------------------------------------- core


def test_prepare_and_cleanup_waves():
    model, plan = plan_for(*chain())
    first, last = plan["waves"][0], plan["waves"][-1]
    assert first["kind"] == "prepare" and first["units"] == [] and first["moves"] == []
    assert first["target_rules_activated"] == [r["id"] for r in plan["target_rules"]]
    assert {s["name"] for s in first["subnets_created"]} == set(model.subnets)
    assert last["kind"] == "cleanup" and last["index"] == plan["totals"]["waves"] + 1
    assert set(last["decommission"]) == {"192.168.1.0/24", "192.168.2.0/24", "192.168.3.0/24"}
    assert plan["validation"]["ok"], plan["validation"]["errors"]


def test_deterministic():
    nodes, edges = chain()
    a = plan_for(copy.deepcopy(nodes), copy.deepcopy(edges), options={"max_apps_per_wave": 1})[1]
    b = plan_for(copy.deepcopy(nodes), copy.deepcopy(edges), options={"max_apps_per_wave": 1})[1]
    assert json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)


def test_temp_rules_added_then_removed():
    model, plan = plan_for(*chain(), options={"max_apps_per_wave": 1})
    assert plan["totals"]["waves"] == 3
    temps = [r for r in plan["temp_rules"] if r["kind"] == "temporary"]
    assert temps, "moving one app at a time needs temporary rules"
    for r in temps:
        assert r["removed_in_wave"] is not None and r["added_in_wave"] < r["removed_in_wave"]
        added = plan["waves"][r["added_in_wave"]]["temp_rules_added"]
        removed = plan["waves"][r["removed_in_wave"]]["temp_rules_removed"]
        assert r["id"] in added and r["id"] in removed
    # a temp rule pairs a new subnet CIDR with the old IPs of the peer
    r = temps[0]
    assert any("/" in a for a in r["src"] + r["dst"])
    assert plan["waves"][-2]["validation"]["active_temp_rules"] == 0
    assert plan["totals"]["temp_rules_peak"] >= 1


def test_validator_detects_missing_temp_rule():
    model, plan = plan_for(*chain(), options={"max_apps_per_wave": 1})
    assert migration.validate_plan(plan, model)["ok"]
    broken = copy.deepcopy(plan)
    broken["temp_rules"] = broken["temp_rules"][1:]  # drop the first temporary rule
    report = migration.validate_plan(broken, model)
    assert not report["ok"] and report["error_count"] >= 1
    no_target = copy.deepcopy(plan)
    no_target["target_rules"] = []
    assert not migration.validate_plan(no_target, model)["ok"]


def test_together_groups_move_as_one():
    nodes = [app("a", "app"), app("b", "app", subnet="192.168.2.0/24"), app("c", "app", subnet="192.168.3.0/24")]
    edges = [edge("a", "c", 100), edge("b", "c", 10)]
    pol = [{"name": "ab", "kind": "together", "params": {"applications": ["a", "b"]}}]
    model, plan = plan_for(nodes, edges, pol, options={"max_apps_per_wave": 2})
    assert "a+b" in model.units
    w = wave_of(plan, "a+b")
    apps_moved = {m["application"] for m in plan["waves"][w]["moves"]}
    assert {"a", "b"} <= apps_moved
    assert plan["validation"]["ok"]


def test_infrastructure_last_and_detection():
    nodes = [app(x, "app", subnet=f"192.168.{i}.0/24") for i, x in enumerate(["shop", "crm", "erp", "hr"], 1)]
    nodes.append(app("infra-dns", "mgmt", subnet="192.168.9.0/24"))
    edges = [edge(x, "infra-dns", 50, 53, "udp") for x in ("shop", "crm", "erp", "hr")]
    edges += [edge("shop", "crm", 40), edge("erp", "hr", 30)]
    model, plan = plan_for(nodes, edges, options={"max_apps_per_wave": 2})
    assert model.units["infra-dns"].infrastructure
    last = moving(plan)[-1]
    assert last["units"] == ["infra-dns"]
    assert all("infra-dns" not in w["units"] for w in moving(plan)[:-1])
    assert plan["validation"]["ok"]


def test_limits_per_wave_respected():
    nodes = [app(f"a{i}", "app", n=3, subnet=f"192.168.{i}.0/24") for i in range(1, 9)]
    edges = [edge(f"a{i}", f"a{i + 1}", 10 * i) for i in range(1, 8)]
    model, plan = plan_for(nodes, edges, options={"max_apps_per_wave": 3, "max_endpoints_per_wave": 7})
    for w in moving(plan):
        assert len(w["units"]) <= 3 and (w["endpoint_count"] <= 7 or len(w["units"]) == 1)
    assert sorted(u for w in moving(plan) for u in w["units"]) == sorted(model.units)
    assert plan["validation"]["ok"]


def test_deny_flow_never_gets_temp_rules():
    nodes = [app("portal", "dmz", subnet="192.168.1.0/24"), app("ledger", "data", subnet="192.168.2.0/24"),
             app("svc", "app", subnet="192.168.3.0/24")]
    edges = [edge("portal", "ledger", 70, 5432), edge("portal", "svc", 200), edge("svc", "ledger", 90, 5432)]
    pol = [{"name": "no dmz to data", "kind": "deny_flow", "params": {"src_zone": "dmz", "dst_zone": "data"}}]
    model, plan = plan_for(nodes, edges, pol, options={"max_apps_per_wave": 1})
    assert plan["blocked_flows"] and plan["blocked_flows"][0]["policy"] == "no dmz to data"
    assert all("portal->ledger" not in r["applications"] for r in plan["temp_rules"])
    assert any("blocked" in w for w in plan["warnings"])
    assert plan["validation"]["ok"] and plan["validation"]["blocked_by_design"]


def test_exclusions_keep_rules_and_order_pins():
    model, plan = plan_for(*chain(), options={"exclude": ["db"], "order": ["api"], "max_apps_per_wave": 1})
    assert plan["excluded"] == ["db"]
    assert all("db" not in w["units"] for w in plan["waves"])
    assert moving(plan)[0]["units"] == ["api"]
    retained = [r for r in plan["temp_rules"] if r["kind"] == "retained"]
    assert retained and all(r["removed_in_wave"] is None for r in retained)
    assert "192.168.3.0/24" not in plan["decommission"]
    assert plan["validation"]["ok"]


def test_supplementary_rule_when_target_rules_miss_a_flow():
    result, graph, pols = make(*chain(), [{"name": "iso", "kind": "zone_isolation", "params": {"zones": []}}])
    assert any(r.get("port") == 5432 for r in result["firewall_rules"])
    result["firewall_rules"] = [r for r in result["firewall_rules"] if r.get("port") != 5432]
    model = migration.build_model(result, graph, pols)
    plan = migration.build_plan(model, {"max_apps_per_wave": 5})
    assert plan["totals"]["supplementary_rules"] >= 1
    assert plan["validation"]["ok"]


def test_markdown_and_csv_exports():
    model, plan = plan_for(*chain(), options={"max_apps_per_wave": 1})
    md = migration.render_markdown(plan, "Plan X")
    assert md.startswith("# Plan X") and "## Wave 0" in md and "### Rollback" in md and "Temporary rules to add" in md
    rows = list(csv.DictReader(io.StringIO(migration.render_csv(plan))))
    actions = {r["action"] for r in rows}
    assert {"create-subnet", "activate-target-rule", "add-temp-rule", "move", "remove-temp-rule", "cleanup"} <= actions
    assert list(rows[0]) == migration.CSV_COLUMNS


# ----------------------------------------------------------------------------- sample environment


@pytest.mark.parametrize("level,limits", [
    ("application", (5, 50)), ("application", (1, 10)), ("application", (50, 1000)), ("endpoint", (3, 20)),
])
def test_sample_every_state_valid(session, level, limits):
    load_sample(session, count=1500, seed=4)
    graph = build_graph(session, level=level, action="allow", include_external=True)
    pols = load_policies(session)
    result = compute_result(graph, pols, {**DEFAULT_PARAMS, "level": level, "use_ai": False})
    model = migration.build_model(result, graph, pols)
    opts = {"max_apps_per_wave": limits[0], "max_endpoints_per_wave": limits[1]}
    plan = migration.build_plan(model, opts)
    report = migration.validate_plan(plan, model)
    assert report["ok"], report["errors"][:3]
    assert report["states_checked"] == len(plan["waves"])
    moved = [u for w in moving(plan) for u in w["units"]]
    assert sorted(moved) == sorted(uid for uid, u in model.units.items() if u.placed)
    for w in moving(plan):
        apps = sum(model.units[u].app_count for u in w["units"])
        assert len(w["units"]) == 1 or (apps <= limits[0] and w["endpoint_count"] <= limits[1])
    infra = {u for u, x in model.units.items() if x.infrastructure}
    if infra:
        first_infra = min(wave_of(plan, u) for u in infra)
        assert all(wave_of(plan, u) < first_infra for u in moved if u not in infra)
    assert plan == migration.build_plan(model, opts)  # deterministic


# ----------------------------------------------------------------------------- AI review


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


class FakeClaude:
    def __init__(self, payload=None, error=None):
        self.payload, self.error, self.calls = payload, error, []
        self.messages = self

    def stream(self, **kwargs):
        self.calls.append(kwargs)
        if self.error is not None:
            return FakeStream(self.error)
        return FakeStream(SimpleNamespace(stop_reason="end_turn", content=[
            SimpleNamespace(type="text", text=json.dumps(self.payload))]))


class FakeOpenAI:
    def __init__(self, payload):
        self.payload, self.calls = payload, []
        self.chat = SimpleNamespace(completions=self)

    def create(self, **kwargs):
        self.calls.append(kwargs)
        msg = SimpleNamespace(content="```json\n" + json.dumps(self.payload) + "\n```", refusal=None)
        return SimpleNamespace(choices=[SimpleNamespace(message=msg, finish_reason="stop")])


def pairs_env():
    nodes = [app(x, "app", subnet=f"192.168.{i}.0/24") for i, x in enumerate(["a", "b", "c", "d"], 1)]
    edges = [edge("a", "b", 500), edge("c", "d", 400)]
    result, graph, pols = make(nodes, edges)
    model = migration.build_model(result, graph, pols)
    plan = migration.build_plan(model, {"max_apps_per_wave": 2, "use_ai": True})
    return model, plan


def review(waves, summary="ok"):
    return {"waves": [{"units": w, "reason": f"reason {i}"} for i, w in enumerate(waves)], "summary": summary}


def test_ai_review_accepted():
    model, plan = pairs_env()
    current = [w["units"] for w in moving(plan)]
    assert sorted(map(sorted, current)) == [["a", "b"], ["c", "d"]]
    client = FakeClaude(review(list(reversed(current)), "swap"))
    new, block = migration.ai_review(model, plan, client=client, provider="anthropic", model_name="m")
    assert block["used"] and block["accepted"], block
    assert [w["units"] for w in moving(new)] == list(reversed(current))
    assert new["validation"]["ok"] and block["summary"] == "swap"
    sent = client.calls[0]
    assert sent["output_config"]["format"]["type"] == "json_schema" and "couplings" in sent["messages"][0]["content"]


def test_ai_review_rejected_more_temp_rules():
    model, plan = pairs_env()
    new, block = migration.ai_review(model, plan, client=FakeClaude(review([["a", "c"], ["b", "d"]])),
                                     provider="anthropic", model_name="m")
    assert block["used"] and not block["accepted"]
    assert new is plan and "temporary rules would rise" in block["changes"][-1]


@pytest.mark.parametrize("waves,needle", [
    ([["a", "b"], ["c"]], "missing"),
    ([["a", "b"], ["c", "d", "zzz"]], "unknown"),
    ([["a", "b", "c", "d"]], "limits"),
    ([["a", "b"], ["c", "d"], ["a"]], "more than once"),
])
def test_ai_review_rejected_invalid(waves, needle):
    model, plan = pairs_env()
    new, block = migration.ai_review(model, plan, client=FakeClaude(review(waves)), provider="anthropic", model_name="m")
    assert not block["accepted"] and new is plan and needle in block["changes"][-1]


def test_ai_review_failure_and_disabled():
    model, plan = pairs_env()
    new, block = migration.ai_review(model, plan, client=FakeClaude(error=RuntimeError("boom")),
                                     provider="anthropic", model_name="m")
    assert new is plan and not block["used"] and "boom" in block["error"]
    new, block = migration.ai_review(model, plan, client=FakeClaude(payload="not json"), provider="anthropic",
                                     model_name="m")
    assert not block["used"] and block["error"]
    off = {**plan, "options": {**plan["options"], "use_ai": False}}
    _, block = migration.ai_review(model, off, client=FakeClaude(review([])))
    assert not block["used"] and "not requested" in block["error"]


def test_ai_review_disabled_without_client(monkeypatch):
    monkeypatch.setenv("NETFLOWVIZ_AI_ENABLED", "0")
    model, plan = pairs_env()
    _, block = migration.ai_review(model, plan)
    assert not block["used"] and "disabled" in block["error"]


def test_ai_review_openai_provider():
    model, plan = pairs_env()
    current = [w["units"] for w in moving(plan)]
    client = FakeOpenAI(review(list(reversed(current))))
    new, block = migration.ai_review(model, plan, client=client, provider="openai", model_name="llama3.1:70b")
    assert block["accepted"] and block["provider"] == "openai"
    assert client.calls[0]["response_format"]["type"] == "json_schema"


# ----------------------------------------------------------------------------- API


def test_api_plan_endpoints(client, session):
    load_sample(session, count=1500, seed=5)
    rec = client.post("/api/v1/recommendations", json={"use_ai": False}).json()
    rid = rec["id"]
    assert client.get(f"/api/v1/recommendations/{rid}/migration-plan").status_code == 404
    assert client.get(f"/api/v1/recommendations/{rid}/migration-plan.md").status_code == 404
    assert client.post("/api/v1/recommendations/999/migration-plan", json={}).status_code == 404
    assert client.post(f"/api/v1/recommendations/{rid}/migration-plan", json={"max_apps_per_wave": 0}).status_code == 422

    r = client.post(f"/api/v1/recommendations/{rid}/migration-plan",
                    json={"max_apps_per_wave": 3, "max_endpoints_per_wave": 30, "use_ai": True})
    assert r.status_code == 201, r.text
    plan = r.json()
    assert plan["recommendation_id"] == rid and plan["generated_at"]
    assert plan["validation"]["ok"] and plan["waves"][0]["kind"] == "prepare"
    assert plan["ai"]["used"] is False  # AI disabled in tests: graceful fallback
    assert any(u["criticality"] for u in plan["units"])  # inventory metadata used
    assert any(m["hostname"] for w in plan["waves"] for m in w["moves"])

    got = client.get(f"/api/v1/recommendations/{rid}/migration-plan").json()
    assert got["totals"] == plan["totals"]
    assert client.get(f"/api/v1/recommendations/{rid}").json()["result"]["migration_plan"]["totals"] == plan["totals"]

    md = client.get(f"/api/v1/recommendations/{rid}/migration-plan.md")
    assert md.status_code == 200 and md.headers["content-type"].startswith("text/markdown")
    assert "attachment" in md.headers["content-disposition"] and "## Wave 1" in md.text
    cs = client.get(f"/api/v1/recommendations/{rid}/migration-plan.csv")
    assert cs.status_code == 200 and cs.headers["content-type"].startswith("text/csv")
    assert cs.text.splitlines()[0] == ",".join(migration.CSV_COLUMNS)
