"""Management summary: how well today's network and a planned target meet the segmentation requirements
(pure core, no DB access; the API in ``api/summary.py`` adds the production hygiene numbers).

Both sides are evaluated the same way on the endpoint-level flow graph (see ``analysis/plans.py``):

* **requirements** - every enabled segmentation policy is checked on its own, so each one gets a met /
  not met status with its own findings. Subnet findings come from ``plans._violations`` (mixed zones or
  environments, apps kept apart or together, isolated apps, apps without the dedicated zone they
  require, subnet size, both sides of a boundary in one
  subnet). Today, observed *allowed* traffic that a deny rule or a deny-first boundary forbids also counts;
  in the target, that traffic is denied by the generated rulebase, so it is reported as traffic the target
  would block instead.
* **security** - traffic crossing subnets, firewall rules needed, risky-port (ransomware) traffic allowed
  across borders and the mean blast radius (hosts a compromised host reaches by lateral movement on risky
  ports), from ``analysis/risk.py``.

For one environment, only its endpoints are judged: traffic to or from them, and the subnets they are in with everybody
else in those (so a subnet shared with another environment still counts). The rest of the network stays in the
calculation, because it decides what these endpoints can reach.
"""

from __future__ import annotations

from typing import Any, Iterable

from . import risk
from .optimizer import EXTERNAL_ZONE
from .plans import (
    Facts,
    Layout,
    _net,
    _policy_problem,
    _violations,
    _zone,
    current_layout,
    endpoint_index,
    evaluate,
    plan_layout,
    recommendation_layout,
)

MAX_FINDINGS = 5

KIND_LABELS = {
    "zone_isolation": "Zone isolation",
    "environment_isolation": "Environment isolation",
    "separate": "Keep applications apart",
    "together": "Keep applications together",
    "isolate_application": "Isolate application",
    "dedicated_zone": "Dedicated zone",
    "max_hosts": "Subnet size limit",
    "deny_flow": "Deny traffic between zones",
    "server_type_access": "Server type access",
    "boundary": "Deny-first boundary",
}


def _status(score: float | None, failed: int) -> str:
    if score is None:
        return "unknown"
    if failed == 0:
        return "good"
    return "warning" if score >= 0.5 else "bad"


def _forbidden_traffic(graph: dict, index: dict[str, dict[str, Any]], policy: dict[str, Any], facts: Facts) -> dict[str, Any]:
    """Observed allowed traffic that a ``deny_flow`` policy or a boundary forbids."""
    prob = _policy_problem([policy])
    if not prob.deny and not prob.boundaries:
        return {"flows": 0, "examples": []}
    ep_of_node = {ep["node"]: ep for ep in index.values()}
    nodes, msdtc = facts.nodes, facts.msdtc
    flows = 0
    examples: dict[str, int] = {}
    for e in graph.get("edges", []):
        actions = e.get("actions")
        if actions and "allow" not in actions:
            continue
        s, t = str(e["source"]), str(e["target"])
        sep, tep = ep_of_node.get(s), ep_of_node.get(t)
        if sep is None and tep is None:
            continue
        hit = 0.0
        if any(a == _zone(sep) and b == _zone(tep) for _n, a, b in prob.deny):
            hit = float(e.get("flows") or 0)
        elif sep is not None and tep is not None:
            for bd in prob.boundaries:
                if not bd.blocks_pair(sep.get("labels") or {}, tep.get("labels") or {}):
                    continue
                svcs = e.get("services") or []
                if bd.callbacks and (s, t) in msdtc.callbacks:  # MSDTC, SQL server to application server, is allowed
                    hit = sum(float(sv.get("flows") or 0) for sv in msdtc.split(s, t, svcs)[1])
                elif not bd.services or not svcs:
                    hit = float(e.get("flows") or 0)
                else:
                    hit = sum(float(sv.get("flows") or 0) for sv in svcs
                              if bd.blocks_service(sv.get("protocol"), sv.get("port")))
        if hit <= 0:
            continue
        flows += int(round(hit))

        def name(ep: dict | None, nid: str) -> str:
            if ep is not None:
                return str(ep["application"] or ep["label"])
            n = nodes.get(nid) or {}
            return EXTERNAL_ZONE if n.get("type") == "external" else str(n.get("label") or nid)

        key = f"{name(sep, s)} → {name(tep, t)}"
        examples[key] = examples.get(key, 0) + int(round(hit))
    top = sorted(examples.items(), key=lambda kv: -kv[1])[:MAX_FINDINGS]
    return {"flows": flows,
            "examples": [f"{k} ({v} flow(s))" for k, v in top]}


def _target_result(lay: Layout, ev: dict[str, Any]) -> dict[str, Any]:
    """A recommendation-shaped result (subnets with endpoints + firewall rules) for ``risk.target_reach``."""
    members: dict[str, list[str]] = {}
    for ip, sn in lay.subnet_of.items():
        members.setdefault(sn, []).append(ip)
    return {"subnets": [{"name": sn, "cidr": lay.cidrs.get(sn), "endpoints": ips} for sn, ips in members.items()],
            "firewall_rules": ev.get("firewall_rules") or []}


def _security(ev: dict[str, Any], mean_reach: dict[str, float], risky_paths: int) -> dict[str, Any]:
    m = ev["metrics"]
    return {
        "total_flows": m["total_flows"],
        "crossing_flows": m["inter_subnet_flows"],
        "crossing_ratio": m["crossing_ratio"],
        "subnets": m["subnet_count"],
        "firewall_rules": m["firewall_rule_count"],
        "risky_paths": risky_paths,
        "mean_reach": mean_reach,
        "endpoints_moved": m.get("endpoints_moved"),
    }


def _around(lay: Layout, scope: set[str]) -> Layout:
    """The subnets of ``lay`` that have endpoints of ``scope``, with all their endpoints."""
    out = Layout(lay.label)
    names = {lay.subnet_of[ip] for ip in scope}
    out.subnet_of = {ip: sn for ip, sn in lay.subnet_of.items() if sn in names}
    out.cidrs = {sn: c for sn, c in lay.cidrs.items() if sn in names}
    out.kind, out.meta = lay.kind, lay.meta
    return out


def summarize(
    graph: dict,
    policies: Iterable[dict[str, Any]],
    *,
    plan: dict[str, Any] | None = None,
    recommendation: dict[str, Any] | None = None,
    environment: str | None = None,
) -> dict[str, Any]:
    """Requirement status and security metrics of today vs one planned target.

    ``plan`` is a subnet plan dict (``plans.plan_layout``), ``recommendation`` a recommendation result; at
    most one is used as the target (the plan wins). Without either, only today is evaluated.
    ``environment``: only its endpoints are judged (upper and lower case are the same), None = all.
    """
    policies = [p for p in policies if p.get("enabled", True)]
    index = endpoint_index(graph)
    cur = current_layout(index)
    tgt: Layout | None = None
    if plan is not None:
        tgt = plan_layout(index, plan)
    elif recommendation:
        tgt = recommendation_layout(index, recommendation)

    all_prob = _policy_problem(policies)
    facts = Facts(graph)
    every, scope = graph, None  # the whole network, and the endpoints that are judged
    cur_near, tgt_near = cur, tgt
    if environment is not None:
        wanted = environment.casefold()
        scope = {ip for ip, ep in index.items() if str(ep["environment"] or "").casefold() == wanted}
        nodes = {index[ip]["node"] for ip in scope}
        graph = {**graph, "edges": [e for e in graph.get("edges", []) if str(e["source"]) in nodes or str(e["target"]) in nodes]}
        cur_near = _around(cur, scope)
        cur.warnings = current_layout({ip: index[ip] for ip in scope}).warnings
        tgt_near = _around(tgt, scope) if tgt else None
    cur_ev = evaluate(graph, index, cur, all_prob, light=True, facts=facts)
    del cur_ev["firewall_rules"]  # not used, and gigabytes on a large network
    tgt_ev = evaluate(graph, index, tgt, all_prob, light=True, facts=facts) if tgt else None
    if tgt and tgt_ev:
        def moved(ip: str) -> bool:  # re-addressed = different network, as in plans.compare
            a, b = _net(tgt.cidrs.get(tgt.subnet_of[ip])), _net(cur.cidrs.get(cur.subnet_of[ip]))
            return tgt.subnet_of[ip] != cur.subnet_of[ip] if a is None or b is None else a != b
        cur_ev["metrics"]["endpoints_moved"] = 0
        tgt_ev["metrics"]["endpoints_moved"] = sum(1 for ip in (tgt.subnet_of if scope is None else scope) if moved(ip))
    if scope is not None:
        for lay, ev in ((cur, cur_ev), (tgt, tgt_ev)):
            if lay and ev:
                ev["metrics"]["subnet_count"] = len({sn for ip in scope if lay.kind[sn := lay.subnet_of[ip]] != "host"})

    requirements = []
    for p in policies:
        prob = _policy_problem([p])
        row: dict[str, Any] = {"name": p["name"], "kind": p["kind"], "kind_label": KIND_LABELS.get(p["kind"], p["kind"]),
                               "description": p.get("description")}
        cur_v = _violations(cur_near, index, prob)
        traffic = _forbidden_traffic(graph, index, p, facts)
        findings = [v["detail"] for v in cur_v]
        if traffic["flows"]:
            findings.insert(0, f"{traffic['flows']} allowed flow(s) that "
                               f"must be denied: " + "; ".join(traffic["examples"][:3]))
        count = len(cur_v) + (1 if traffic["flows"] else 0)
        row["current"] = {"met": count == 0, "findings": count, "details": findings[:MAX_FINDINGS],
                          "forbidden_flows": traffic["flows"]}
        if tgt_near is not None:
            tgt_v = _violations(tgt_near, index, prob)
            row["target"] = {"met": not tgt_v, "findings": len(tgt_v), "details": [v["detail"] for v in tgt_v][:MAX_FINDINGS],
                             "blocked_flows": traffic["flows"]}
            row["change"] = ("fixed" if not row["current"]["met"] and row["target"]["met"] else
                             "broken" if row["current"]["met"] and not row["target"]["met"] else
                             "still_open" if not row["target"]["met"] else "kept")
        else:
            row["target"] = None
            row["change"] = None
        requirements.append(row)

    def side(key: str, ev: dict[str, Any], reach: dict[str, float], risky_paths: int,
             warnings: list[str]) -> dict[str, Any]:
        rows = [r[key] for r in requirements if r[key] is not None]
        met = sum(1 for r in rows if r["met"])
        score = round(met / len(rows), 4) if rows else None
        return {"requirements_total": len(rows), "requirements_met": met, "score": score,
                "status": _status(score, len(rows) - met), "findings": sum(r["findings"] for r in rows),
                "security": _security(ev, reach, risky_paths), "warnings": warnings[:10]}

    crossings = risk.risky_crossings(graph)
    current = side("current", cur_ev, risk.mean_reach(risk.current_reach(every), scope), len(crossings), cur_ev["warnings"])
    target = None
    if tgt is not None and tgt_ev is not None:
        whole = tgt_ev if scope is None else evaluate(every, index, tgt, all_prob, light=True, facts=facts)
        reach = risk.mean_reach(risk.target_reach(_target_result(tgt, whole)), scope)
        del whole
        rules = risk.risky_rules(tgt_ev.pop("firewall_rules"))
        target = side("target", tgt_ev, reach, len(rules), tgt_ev["warnings"])

    return {
        "endpoints": len(index) if scope is None else len(scope),
        "without_environment": sum(1 for ep in index.values() if not ep["environment"]),
        "current": current,
        "target": target,
        "requirements": requirements,
        "changes": {
            "fixed": sum(1 for r in requirements if r["change"] == "fixed"),
            "broken": sum(1 for r in requirements if r["change"] == "broken"),
            "still_open": sum(1 for r in requirements if r["change"] == "still_open"),
        } if target else None,
        "notes": [n for n in all_prob.notes if "not in graph" not in n],  # parsed without a graph: no app list
    }
