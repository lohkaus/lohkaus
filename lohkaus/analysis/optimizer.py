"""Subnet structure optimizer (pure algorithmic core, no DB access).

Input is a graph in the ``GET /api/v1/graph`` shape plus segmentation policies;
output is the ``result`` dict of ``docs/API.md`` (subnets, assignments, metrics,
violations, firewall rules).

Pipeline
--------
1. **Units.** Every non-external graph node becomes a *unit* (size = its
   ``endpoint_count``). External/internet nodes are never placed in a subnet,
   but traffic to them still produces firewall rules.
2. **Hard constraints.**
   * *Partitions*: zones listed in a ``zone_isolation`` policy (empty list = all
     zones) and zones named by a ``deny_flow`` policy (a deny can only be
     enforced at a subnet boundary) are exclusive partitions. All other zones
     share one partition, i.e. they may be mixed. Nodes without a zone belong to
     the zone ``"general"``. ``environment_isolation`` (listed environments, empty
     list = all) additionally splits partitions per environment: the partition key
     becomes (environment-if-isolated, zone-if-isolated), so prod and test never
     share a subnet. Nodes without an environment are never merged with an
     isolated environment. Subnet names of isolated environments get the
     environment as prefix (``prod-dmz-web``).
   * ``together`` -> must-link: the units are merged into one unit up front
     (dropped with a violation if that would break another hard constraint).
   * ``separate`` -> cannot-link; ``isolate_application`` -> the app's units may
     only share a subnet with units of the same app.
   * ``dedicated_zone`` (applications marked in the inventory) -> the app is a partition of its own and
     its subnets form a zone that holds nothing else. The zone keeps the app's current zone name when no
     other node uses it, else it is named after the app. Policies that name zones (``deny_flow``,
     boundaries) keep matching the app's current zone.
   * core services (``analysis/core_services.py``: DNS, AD, NTP, monitoring, jump
     hosts...) only share groups with other core services, and their traffic is left
     out of the objective so it does not pull everything together. Their well-known
     ports get one rule from / to the pseudo subnet ``internal`` (= ``base_cidr``).
   * capacity: ``min(max_hosts_per_subnet, max_hosts policies)`` endpoints per
     subnet. A unit larger than that is split into equal pieces and its traffic
     is distributed proportionally across the pieces.
3. **Objective.** Weighted modularity on the undirected unit graph
   (weight = connections + ``bytes_weight * log1p(bytes)`` as a tie-break).
   Pure cut minimisation would always produce one flat subnet; modularity
   rewards grouping heavily-communicating units while keeping weakly coupled
   groups apart, which is what "minimise crossing *and* segment" means.
   ``resolution`` > 1 gives more, smaller subnets.
4. **Search.** Louvain seeding per partition (networkx, fixed seed) ->
   constraint repair of each community -> capacity-aware greedy merge of
   strongly connected groups -> local-move refinement (Kernighan-Lin style
   single-unit moves, never violating a constraint) -> zero-traffic units are
   packed into shared subnets.
5. **Allocation.** Each subnet gets the smallest prefix fitting
   ``ceil(endpoint_count * (1 + headroom)) + 5`` addresses (5 reserved,
   cloud-style), never longer than ``min_prefix``. Zones are allocated as
   contiguous aligned power-of-two blocks (one summary prefix per zone),
   largest first; inside a zone subnets are allocated largest first. If the
   padded blocks do not fit, zones stay contiguous without padding, then as a
   last resort subnets are packed largest-first. Raises
   :class:`AllocationError` if ``base_cidr`` is too small.

Baseline metrics use the nodes' current ``subnet``; a node without one is
counted as its own subnet (pessimistic; reported as ``nodes_without_subnet``).

Everything is deterministic (sorted iteration, fixed Louvain seed).
"""

from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Any, Iterable

import networkx as nx

from . import boundaries as bnd_model
from . import core_services as core_svc
from .ad_domains import AdDomains
from . import labels as label_model
from . import firewall

DEFAULT_ZONE = "general"
EXTERNAL_ZONE = "external"
SHARED_PARTITION = "*shared*"
RESERVED_ADDRESSES = 5
POLICY_KINDS = {
    "zone_isolation", "separate", "together", "max_hosts", "deny_flow", "isolate_application", "environment_isolation",
    "server_type_access", "boundary", "dedicated_zone",
}
MAX_BOUNDARY_DENY_RULES = 1000


class OptimizerError(ValueError):
    """Invalid optimizer input."""


class AllocationError(OptimizerError):
    """base_cidr cannot hold the proposed subnets."""


@dataclass
class OptimizerOptions:
    base_cidr: str = "10.0.0.0/16"
    max_hosts_per_subnet: int = 250
    min_prefix: int = 28  # longest prefix allowed (no subnet smaller than this)
    headroom: float = 0.5
    resolution: float = 1.0
    bytes_weight: float = 0.001
    seed: int = 42
    refine_passes: int = 10
    collapse_ports: bool = True
    # core services (DNS, AD, NTP, monitoring, jump hosts...): auto = detected + confirmed, confirmed = only
    # nodes labelled core_service=<role>, off = treat them like any other node (see analysis/core_services.py)
    core_services: str = "auto"
    core_min_clients: int = 3
    core_min_share: float = 0.1

    @classmethod
    def from_any(cls, opts: Any) -> "OptimizerOptions":
        if opts is None:
            return cls()
        if isinstance(opts, cls):
            return opts
        data = dict(opts)
        known = {k: v for k, v in data.items() if k in cls.__dataclass_fields__ and v is not None}
        return cls(**known)


# --------------------------------------------------------------------------- units


@dataclass
class Unit:
    uid: str
    keys: list[str]  # assignment keys (app name / ip) represented by this unit
    identities: frozenset[str]  # application identities (app name, or key for unmapped)
    applications: list[str]  # real application names
    size: int
    partition: str
    zones: Counter
    ips: list[str]
    nodes: dict[str, float]  # graph node id -> fraction of that node held by this unit
    iso: frozenset[str] = frozenset()
    sep: dict[int, str] = field(default_factory=dict)
    piece: int | None = None  # 1-based index when the unit is a piece of a split unit
    label: str = ""
    envs: Counter = field(default_factory=Counter)  # environment -> endpoint weight (unknown not counted)
    core: str | None = None  # core service role (shared-services subnet, broad-but-explicit rules)
    labels: dict[str, str] = field(default_factory=dict)  # labels every endpoint of the unit shares
    bnd: dict[int, tuple] = field(default_factory=dict)  # boundary index -> placement signature
    dedicated: str | None = None  # name of the zone reserved for the unit's application

    @property
    def zone(self) -> str:
        return sorted(self.zones.items(), key=lambda kv: (-kv[1], kv[0]))[0][0]


def _slug(text: str, maxlen: int = 40) -> str:
    s = re.sub(r"[^a-z0-9]+", "-", str(text).lower()).strip("-")
    return (s[:maxlen].strip("-")) or "x"


def _node_key(node: dict) -> str:
    if node.get("type") == "application" and node.get("application"):
        return str(node["application"])
    ips = _node_ips(node)
    if node.get("type") in ("endpoint", "unmapped", "external") and len(ips) == 1:
        return ips[0]
    return str(node.get("label") or node["id"])


def _node_ips(node: dict) -> list[str]:
    ips = node.get("ips")
    if ips:
        return [str(i) for i in ips]
    if node.get("ip"):
        return [str(node["ip"])]
    return []


def _policy_dict(p: Any) -> dict:
    if isinstance(p, dict):
        return {
            "name": p.get("name") or p.get("kind") or "policy",
            "kind": p.get("kind"),
            "params": p.get("params") or {},
            "enabled": p.get("enabled", True),
        }
    return {
        "name": getattr(p, "name", None) or getattr(p, "kind", "policy"),
        "kind": getattr(p, "kind", None),
        "params": getattr(p, "params", None) or {},
        "enabled": getattr(p, "enabled", True),
    }


# --------------------------------------------------------------------------- layout


class Layout:
    """Assignment of units to groups (future subnets) with incremental aggregates."""

    def __init__(self, problem: "Problem"):
        self.p = problem
        self.unit_group: dict[str, int] = {}
        self.members: dict[int, set[str]] = {}
        self.size: dict[int, int] = {}
        self.part: dict[int, str] = {}
        self.ident: dict[int, Counter] = {}
        self.iso: dict[int, Counter] = {}
        self.sep: dict[int, dict[int, Counter]] = {}
        self.degree: dict[int, float] = {}
        self.core: dict[int, int] = {}  # group -> number of core service units
        self.bnd: dict[int, dict[int, Counter]] = {}  # group -> boundary -> signature counts
        self._next = 0

    def copy(self) -> "Layout":
        new = Layout.__new__(Layout)
        new.p = self.p
        new.unit_group = dict(self.unit_group)
        new.members = {g: set(m) for g, m in self.members.items()}
        new.size = dict(self.size)
        new.part = dict(self.part)
        new.ident = {g: Counter(c) for g, c in self.ident.items()}
        new.iso = {g: Counter(c) for g, c in self.iso.items()}
        new.sep = {g: {k: Counter(v) for k, v in d.items()} for g, d in self.sep.items()}
        new.degree = dict(self.degree)
        new.core = dict(self.core)
        new.bnd = {g: {k: Counter(v) for k, v in d.items()} for g, d in self.bnd.items()}
        new._next = self._next
        return new

    # -- group management
    def new_group(self, partition: str) -> int:
        g = self._next
        self._next += 1
        self.members[g] = set()
        self.size[g] = 0
        self.part[g] = partition
        self.ident[g] = Counter()
        self.iso[g] = Counter()
        self.sep[g] = {}
        self.degree[g] = 0.0
        self.core[g] = 0
        self.bnd[g] = {}
        return g

    def groups(self) -> list[int]:
        return sorted(g for g, m in self.members.items() if m)

    def _add(self, uid: str, g: int) -> None:
        u = self.p.units[uid]
        self.unit_group[uid] = g
        self.members[g].add(uid)
        self.size[g] += u.size
        for i in u.identities:
            self.ident[g][i] += 1
        for i in u.iso:
            self.iso[g][i] += 1
        for pidx, ident in u.sep.items():
            self.sep[g].setdefault(pidx, Counter())[ident] += 1
        self.degree[g] += self.p.deg.get(uid, 0.0)
        if u.core:
            self.core[g] += 1
        for bidx, sig in u.bnd.items():
            self.bnd[g].setdefault(bidx, Counter())[sig] += 1

    def _remove(self, uid: str) -> int:
        u = self.p.units[uid]
        g = self.unit_group.pop(uid)
        self.members[g].discard(uid)
        self.size[g] -= u.size
        for i in u.identities:
            self.ident[g][i] -= 1
        for i in u.iso:
            self.iso[g][i] -= 1
        for pidx, ident in u.sep.items():
            self.sep[g][pidx][ident] -= 1
        self.degree[g] -= self.p.deg.get(uid, 0.0)
        if u.core:
            self.core[g] -= 1
        for bidx, sig in u.bnd.items():
            self.bnd[g][bidx][sig] -= 1
        return g

    def place(self, uid: str, g: int) -> None:
        if uid in self.unit_group:
            self._remove(uid)
        self._add(uid, g)

    def merge(self, g: int, h: int) -> None:
        for uid in sorted(self.members[h]):
            self.place(uid, g)

    # -- constraint checks
    def check_place(self, uid: str, g: int) -> str | None:
        """Return None if ``uid`` may live in group ``g``, else the reason it may not."""
        u = self.p.units[uid]
        inside = self.unit_group.get(uid) == g
        if self.part[g] != u.partition:
            return f"zone partition {u.partition!r} differs from subnet's {self.part[g]!r}"
        size = self.size[g] - (u.size if inside else 0)
        if size + u.size > self.p.capacity:
            return f"capacity {self.p.capacity} endpoints exceeded ({size + u.size})"
        for bidx, sig in u.bnd.items():
            c = self.bnd[g].get(bidx)
            if not c:
                continue
            for other, n in c.items():
                if n - (1 if inside and other == sig else 0) > 0 and bnd_model.conflicts(sig, other):
                    return f"boundary {self.p.boundaries[bidx].name!r}: the two sides may not share a subnet"
        others = len(self.members[g]) - (1 if inside else 0)
        core_others = self.core[g] - (1 if inside and u.core else 0)
        if others and (core_others == others) != bool(u.core):
            return ("core services only share subnets with other core services"
                    if u.core else "subnet is a core services subnet")

        def active(counter: Counter, exclude: Iterable[str]) -> set[str]:
            ex = Counter(exclude) if inside else Counter()
            return {k for k, v in counter.items() if v - ex.get(k, 0) > 0}

        for pidx, ident in u.sep.items():
            c = self.sep[g].get(pidx)
            if c:
                others = active(c, [ident]) - {ident}
                if others:
                    return f"policy {self.p.policy_names[pidx]!r} (separate): {ident} vs {sorted(others)[0]}"
        g_idents = active(self.ident[g], u.identities)
        if u.iso and not g_idents <= set(u.identities):
            return f"{sorted(u.iso)[0]} must be isolated (isolate_application)"
        g_iso = active(self.iso[g], u.iso)
        for x in g_iso:
            if not set(u.identities) <= {x}:
                return f"{x} must be isolated (isolate_application)"
        return None

    def check_merge(self, g: int, h: int) -> str | None:
        if self.part[g] != self.part[h]:
            return "different zone partitions"
        if self.size[g] + self.size[h] > self.p.capacity:
            return "capacity"
        if self.members[g] and self.members[h] and (self.core[g] > 0) != (self.core[h] > 0):
            return "core services"
        for bidx in set(self.bnd[g]) & set(self.bnd[h]):
            for a, na in self.bnd[g][bidx].items():
                if na <= 0:
                    continue
                for b, nb in self.bnd[h][bidx].items():
                    if nb > 0 and bnd_model.conflicts(a, b):
                        return "boundary"
        for pidx in set(self.sep[g]) & set(self.sep[h]):
            keys = {k for k, v in self.sep[g][pidx].items() if v > 0} | {
                k for k, v in self.sep[h][pidx].items() if v > 0
            }
            if len(keys) > 1:
                return "separate"
        for a, b in ((g, h), (h, g)):
            iso = {k for k, v in self.iso[a].items() if v > 0}
            if iso:
                idents = {k for k, v in self.ident[b].items() if v > 0}
                if not idents <= iso:
                    return "isolate_application"
        return None


# --------------------------------------------------------------------------- problem


class Problem:
    """Parsed graph + policies + options; owns the solver and result builder."""

    def __init__(self, graph: dict, policies: Iterable[Any] | None = None, options: Any = None):
        self.options = OptimizerOptions.from_any(options)
        self.graph = graph or {}
        self.violations: list[dict] = []
        self.notes: list[str] = []
        self.nodes: dict[str, dict] = {}
        for n in self.graph.get("nodes", []):
            self.nodes[str(n["id"])] = n
        self._parse_policies(policies or [])
        self._detect_core_services()
        self._build_units()
        self._build_edges()

    # -- policies
    def _parse_policies(self, policies: Iterable[Any]) -> None:
        self.policy_names: list[str] = []
        self.isolated_zones: set[str] = set()
        self.isolate_all_zones = False
        self.isolated_envs: set[str] = set()
        self.isolate_all_envs = False
        self.separate: list[tuple[int, list[str]]] = []
        self.together: list[tuple[int, list[str]]] = []
        self.isolate: dict[str, str] = {}  # app -> policy name
        self.dedicated: dict[str, str] = {}  # app -> policy name
        self.deny: list[tuple[str, str, str]] = []  # (policy name, src_zone, dst_zone)
        self.boundaries: list[bnd_model.Boundary] = []
        cap = int(self.options.max_hosts_per_subnet)
        for raw in policies:
            p = _policy_dict(raw)
            if not p["enabled"]:
                continue
            kind, params, name = p["kind"], p["params"], str(p["name"])
            idx = len(self.policy_names)
            self.policy_names.append(name)
            if kind == "zone_isolation":
                zones = params.get("zones") or []
                if not zones:
                    self.isolate_all_zones = True
                self.isolated_zones.update(str(z) for z in zones)
            elif kind == "separate":
                apps = [str(a) for a in params.get("applications") or []]
                if len(apps) >= 2:
                    self.separate.append((idx, apps))
            elif kind == "together":
                apps = [str(a) for a in params.get("applications") or []]
                if len(apps) >= 2:
                    self.together.append((idx, apps))
            elif kind == "max_hosts":
                try:
                    cap = min(cap, int(params.get("max_hosts")))
                except (TypeError, ValueError):
                    self.notes.append(f"policy {name!r}: invalid max_hosts, ignored")
            elif kind == "deny_flow":
                s, d = params.get("src_zone"), params.get("dst_zone")
                if s and d:
                    self.deny.append((name, str(s), str(d)))
                    for z in (s, d):
                        if z != EXTERNAL_ZONE:
                            self.isolated_zones.add(str(z))
                else:
                    self.notes.append(f"policy {name!r}: deny_flow needs src_zone and dst_zone, ignored")
            elif kind == "isolate_application":
                app = params.get("application")
                if app:
                    self.isolate[str(app)] = name
            elif kind == "dedicated_zone":
                self.dedicated.update((str(a), name) for a in params.get("applications") or [])
            elif kind == "environment_isolation":
                envs = params.get("environments") or []
                if not envs:
                    self.isolate_all_envs = True
                self.isolated_envs.update(str(e) for e in envs)
            elif kind in ("boundary", "server_type_access"):
                try:
                    if kind == "boundary":
                        self.boundaries.append(bnd_model.parse(params, name))
                    else:
                        self.boundaries.append(bnd_model.from_server_types(params, name))
                        self._note_mixed_types(self.boundaries[-1])
                except bnd_model.BoundaryError as exc:
                    self.notes.append(f"policy {name!r}: {exc}, ignored")
            else:
                self.notes.append(f"policy {name!r}: unknown kind {kind!r}, ignored")
        if cap < 1:
            raise OptimizerError("max_hosts_per_subnet must be >= 1")
        self.capacity = cap

    def _note_mixed_types(self, b: bnd_model.Boundary) -> None:
        """An application node whose servers differ in type has no ``type`` label, so ``b`` can't apply to it."""
        listed = {*b.src["type"], *b.dst["type"]}
        mixed = sorted(self._label(nid) for nid, n in self.nodes.items() if listed & set(n.get("server_types") or []))
        if mixed:
            shown = ", ".join(mixed[:5]) + (f" and {len(mixed) - 5} more" if len(mixed) > 5 else "")
            self.notes.append(f"policy {b.name!r} does not cover {shown}: servers of several types in one application. "
                              "Use level endpoint to enforce it there")

    def _detect_core_services(self) -> None:
        mode = str(self.options.core_services or "auto")
        if mode not in core_svc.MODES:
            raise OptimizerError(f"core_services must be one of {', '.join(core_svc.MODES)}")
        if mode == "off":
            self.core_candidates: list[dict] = []
        else:
            self.core_candidates = core_svc.detect(
                self.graph, min_clients=self.options.core_min_clients, min_share=self.options.core_min_share
            )
        self.core_roles: dict[str, str] = core_svc.applied_roles(self.core_candidates, mode)
        # "off" only stops the special placement: servers marked as domain controllers by hand keep their domain rules
        dcs = self.core_roles if mode != "off" else core_svc.applied_roles(core_svc.detect(self.graph), "confirmed")
        self.ad = AdDomains(self.nodes, dcs)
        self.notes.extend(self.ad.notes())
        self.msdtc = core_svc.Msdtc(self.graph)

    @property
    def env_isolation(self) -> bool:
        return self.isolate_all_envs or bool(self.isolated_envs)

    def env_isolated(self, env: str | None) -> bool:
        return bool(env) and (self.isolate_all_envs or env in self.isolated_envs)

    def partition_of(self, zone: str, environment: str | None = None) -> str:
        """Partition key: (environment-if-isolated, zone-if-isolated) encoded as one string."""
        part = zone if (self.isolate_all_zones or zone in self.isolated_zones) else SHARED_PARTITION
        if self.env_isolation:
            # isolated environments get their own partition; everything else (other envs and
            # unknown) stays together but apart from every isolated environment
            env_key = environment if self.env_isolated(environment) else "*other*"
            return f"{env_key}|{part}"
        return part

    def _dedicated_zone_names(self) -> dict[str, str]:
        """Application -> name of its dedicated zone (never the zone of any other node)."""
        zones: dict[str, set[str]] = defaultdict(set)  # application -> zones today
        users: dict[str, set[str]] = defaultdict(set)  # zone -> applications / nodes in it today
        for nid, n in self.nodes.items():
            if n.get("type") == "external":
                continue
            app = str(n.get("application") or "")
            for z in {str(n.get("zone") or DEFAULT_ZONE), *map(str, n.get("zones") or [])}:
                users[z].add(app or nid)
                if app:
                    zones[app].add(z)
        out: dict[str, str] = {}
        for app in sorted(self.dedicated):
            own = zones.get(app, set())
            if len(own) == 1 and own != {DEFAULT_ZONE} and users[next(iter(own))] == {app}:
                out[app] = next(iter(own))
        taken = set(users) | {EXTERNAL_ZONE, DEFAULT_ZONE}
        for app in sorted(set(self.dedicated) - set(out)):
            name, i = app, 1
            while name in taken:
                name = f"{app}-dedicated" + (f"-{i}" if i > 1 else "")
                i += 1
            taken.add(name)
            out[app] = name
        return out

    # -- units
    def _build_units(self) -> None:
        dedicated = self._dedicated_zone_names()
        self.units: dict[str, Unit] = {}
        self.external: dict[str, dict] = {}
        base: dict[str, Unit] = {}
        app_units: dict[str, list[str]] = defaultdict(list)
        for nid in sorted(self.nodes):
            n = self.nodes[nid]
            if n.get("type") == "external":
                self.external[nid] = n
                continue
            zone = str(n.get("zone") or DEFAULT_ZONE)
            env = str(n["environment"]) if n.get("environment") else None
            key = _node_key(n)
            app = n.get("application")
            identity = str(app) if app else key
            ips = _node_ips(n)
            size = int(n.get("endpoint_count") or len(ips) or 1)
            size = max(size, 1)
            u = Unit(
                uid=nid,
                keys=[key],
                identities=frozenset([identity]),
                applications=[str(app)] if app else [],
                size=size,
                partition=self.partition_of(zone, env),
                zones=Counter({zone: size}),
                ips=ips,
                nodes={nid: 1.0},
                label=key,
                envs=Counter({env: size}) if env else Counter(),
            )
            if identity in self.isolate:
                u.iso = frozenset([identity])
            if app and identity in dedicated:
                u.dedicated = dedicated[identity]
                u.partition = f"dedicated zone {u.dedicated}|{u.partition}"
            if self.ad.active:
                u.partition += f"|{self.ad.segment(nid)}"
            u.core = self.core_roles.get(nid)
            u.labels = dict(n.get("labels") or {})
            mixed_envs = [str(e) for e in n.get("environments") or []]
            if len(mixed_envs) > 1 and any(self.env_isolated(e) for e in mixed_envs):
                self.notes.append(
                    f"{key}: endpoints span environments {mixed_envs}; placed as {env or 'unknown'} "
                    "(run at endpoint level to separate them)"
                )
            for pidx, apps in self.separate:
                if identity in apps:
                    u.sep[pidx] = identity
            base[nid] = u
            app_units[identity].append(nid)

        known = set(app_units)
        for pidx, apps in self.separate:
            for a in apps:
                if a not in known:
                    self.notes.append(f"policy {self.policy_names[pidx]!r}: application {a!r} not in graph")
        for app, pname in self.isolate.items():
            if app not in known:
                self.notes.append(f"policy {pname!r}: application {app!r} not in graph")
        for app, pname in sorted(self.dedicated.items()):
            if app not in known:
                self.notes.append(f"policy {pname!r}: application {app!r} not in graph")

        # together -> must-link (union-find over identities)
        parent: dict[str, str] = {}

        def find(x: str) -> str:
            while parent.setdefault(x, x) != x:
                parent[x] = parent[parent[x]]
                x = parent[x]
            return x

        tog_policy: dict[str, list[int]] = defaultdict(list)
        for pidx, apps in self.together:
            present = [a for a in apps if a in known]
            for a in apps:
                if a not in known:
                    self.notes.append(f"policy {self.policy_names[pidx]!r}: application {a!r} not in graph")
            for a in present[1:]:
                parent[find(a)] = find(present[0])
            for a in present:
                tog_policy[a].append(pidx)
        clusters: dict[str, list[str]] = defaultdict(list)
        for a in sorted(tog_policy):
            clusters[find(a)].append(a)

        merged_away: set[str] = set()
        for root in sorted(clusters):
            idents = clusters[root]
            if len(idents) < 2:
                continue
            uids = [uid for a in idents for uid in app_units[a]]
            units = [base[x] for x in uids]
            pnames = sorted({self.policy_names[i] for a in idents for i in tog_policy[a]})
            reason = None
            parts = {u.partition for u in units}
            if len(parts) > 1:
                reason = f"applications span isolated or dedicated zones/environments/domains {sorted(parts)}"
            elif sum(u.size for u in units) > self.capacity:
                reason = f"combined size {sum(u.size for u in units)} exceeds max {self.capacity} hosts per subnet"
            elif any(u.iso for u in units):
                reason = "conflicts with isolate_application"
            else:
                seps: dict[int, set[str]] = defaultdict(set)
                for u in units:
                    for k, v in u.sep.items():
                        seps[k].add(v)
                bad = [k for k, v in seps.items() if len(v) > 1]
                if bad:
                    reason = f"conflicts with separate policy {self.policy_names[bad[0]]!r}"
                else:
                    for b in self.boundaries:
                        sigs = [b.signature(u.labels) for u in units]
                        if any(bnd_model.conflicts(x, y) for i, x in enumerate(sigs) for y in sigs[i + 1:]):
                            reason = f"conflicts with boundary {b.name!r}"
                            break
            if reason:
                for pn in pnames:
                    self.violations.append(
                        {"policy": pn, "kind": "together", "detail": f"{', '.join(idents)} not merged: {reason}"}
                    )
                continue
            sep: dict[int, str] = {}
            zones: Counter = Counter()
            envs: Counter = Counter()
            nodes: dict[str, float] = {}
            for u in units:
                sep.update(u.sep)
                zones.update(u.zones)
                envs.update(u.envs)
                nodes.update(u.nodes)
            uid = "together:" + "+".join(idents)
            base[uid] = Unit(
                uid=uid,
                keys=[k for u in units for k in u.keys],
                identities=frozenset(i for u in units for i in u.identities),
                applications=sorted({a for u in units for a in u.applications}),
                size=sum(u.size for u in units),
                partition=units[0].partition,
                zones=zones,
                ips=[ip for u in units for ip in u.ips],
                nodes=nodes,
                sep=sep,
                label="+".join(idents),
                envs=envs,
                core=next((u.core for u in units if u.core), None),
                labels=label_model.common(u.labels for u in units),
            )
            merged_away.update(uids)

        # split oversized units
        self.split: dict[str, list[str]] = {}
        for uid in sorted(base):
            if uid in merged_away:
                continue
            u = base[uid]
            if u.size <= self.capacity:
                self.units[uid] = u
                continue
            k = math.ceil(u.size / self.capacity)
            sizes = [u.size // k + (1 if i < u.size % k else 0) for i in range(k)]
            pieces = []
            ip_pos = 0
            for i, sz in enumerate(sizes, start=1):
                frac = sz / u.size
                n_ips = round(len(u.ips) * frac) if i < k else len(u.ips) - ip_pos
                piece = Unit(
                    uid=f"{uid}#{i}",
                    keys=list(u.keys),
                    identities=u.identities,
                    applications=list(u.applications),
                    size=sz,
                    partition=u.partition,
                    zones=Counter({z: c * frac for z, c in u.zones.items()}),
                    ips=u.ips[ip_pos : ip_pos + n_ips],
                    nodes={nid: f * frac for nid, f in u.nodes.items()},
                    iso=u.iso,
                    sep=dict(u.sep),
                    piece=i,
                    label=f"{u.label}#{i}",
                    envs=Counter({e: c * frac for e, c in u.envs.items()}),
                    core=u.core,
                    labels=dict(u.labels),
                    dedicated=u.dedicated,
                )
                ip_pos += n_ips
                self.units[piece.uid] = piece
                pieces.append(piece.uid)
            self.split[uid] = pieces
            self.notes.append(
                f"{u.label}: {u.size} endpoints exceed max {self.capacity} per subnet; split into {k} subnets"
            )

        for u in self.units.values():
            for bidx, b in enumerate(self.boundaries):
                sig = b.signature(u.labels)
                if sig is not None:
                    u.bnd[bidx] = sig
        self.node_units: dict[str, list[tuple[str, float]]] = defaultdict(list)
        for uid in sorted(self.units):
            for nid, frac in self.units[uid].nodes.items():
                self.node_units[nid].append((uid, frac))
        for nid in self.external:
            self.node_units[nid].append((f"ext:{nid}", 1.0))

    def node_zone(self, nid: str) -> str:
        n = self.nodes.get(nid, {})
        if n.get("type") == "external":
            return str(n.get("zone") or EXTERNAL_ZONE)
        return str(n.get("zone") or DEFAULT_ZONE)

    # -- edges
    def _build_edges(self) -> None:
        """Project node edges onto units; detect deny_flow violations."""
        self.uedges: dict[tuple[str, str], dict] = {}
        self.denied: set[tuple[str, str]] = set()
        self.external_connections = 0.0
        bw = self.options.bytes_weight
        deny_hits: dict[tuple[str, str, str], dict] = {}
        bnd_hits: dict[tuple[str, str, str], dict] = {}
        for e in self.graph.get("edges", []):
            s, t = str(e["source"]), str(e["target"])
            if s not in self.node_units or t not in self.node_units:
                continue
            conns = float(e.get("connections") or 0)
            byts = float(e.get("bytes") or 0)
            actions = e.get("actions")
            allowed = (not actions) or ("allow" in actions)
            services = e.get("services") or []
            sz, tz = self.node_zone(s), self.node_zone(t)
            deny_policy = next((n for n, a, b in self.deny if a == sz and b == tz), None)
            if deny_policy and allowed:
                hit = deny_hits.setdefault(
                    (deny_policy, s, t),
                    {"connections": 0.0, "services": set(), "zones": (sz, tz)},
                )
                hit["connections"] += conns
                for sv in services:
                    hit["services"].add(_svc_label(sv.get("protocol"), sv.get("port")))
            # deny-first boundaries: services of this node pair that must get no allow rule
            blocked: set = set()
            # MSDTC ports get rules of their own; exempt = a callback that a one-way boundary lets through
            msdtc, other = self.msdtc.split(s, t, services) if allowed else (Counter(), services)
            exempt = False
            if self.boundaries and allowed and s != t and s not in self.external and t not in self.external:
                ls, lt = self.nodes[s].get("labels") or {}, self.nodes[t].get("labels") or {}
                exempt = bool(msdtc) and (s, t) in self.msdtc.callbacks and bnd_model.allows_callback(self.boundaries, ls, lt)
                for b in self.boundaries:
                    if not b.blocks_pair(ls, lt):
                        continue
                    svcs = services or [{"protocol": "any", "port": None, "connections": conns}]
                    if exempt:
                        svcs = other
                    hit_svcs = [sv for sv in svcs if b.blocks_service(sv.get("protocol"), sv.get("port"))]
                    if not hit_svcs:
                        continue
                    if not b.services or not services:
                        blocked.add("*")
                    for sv in hit_svcs:
                        blocked.add((_proto(sv.get("protocol")), _port(sv.get("port"))))
                    hit = bnd_hits.setdefault((b.name, s, t), {"connections": 0.0, "services": set()})
                    hit["connections"] += sum(float(sv.get("connections") or 0) for sv in hit_svcs)
                    hit["services"].update(_svc_label(sv.get("protocol"), sv.get("port")) for sv in hit_svcs)
            if allowed and s != t:
                ad = self.ad.blocked(s, t, services, conns)
                if ad and not services:
                    blocked.add("*")
                blocked.update((_proto(sv.get("protocol")), _port(sv.get("port"))) for sv in ad)
            if msdtc:
                if not exempt and blocked & {"*", core_svc.MSDTC}:
                    msdtc = Counter()
                else:
                    blocked.update((_proto(sv.get("protocol")), _port(sv.get("port"))) for sv in services if sv not in other)
            for su, sf in self.node_units[s]:
                for tu, tf in self.node_units[t]:
                    f = sf * tf
                    rec = self.uedges.setdefault(
                        (su, tu),
                        {"connections": 0.0, "bytes": 0.0, "services": Counter(), "allowed": False, "pairs": set(),
                         "blocked": set(), "msdtc": Counter(), "callback": Counter()},
                    )
                    for ports, c in msdtc.items():
                        rec["callback" if exempt else "msdtc"][ports] += c * f
                    rec["blocked"] |= blocked
                    rec["connections"] += conns * f
                    rec["bytes"] += byts * f
                    if allowed:
                        rec["allowed"] = True
                        for sv in services:
                            rec["services"][(_proto(sv.get("protocol")), _port(sv.get("port")))] += float(
                                sv.get("connections") or 0
                            ) * f
                    rec["pairs"].add((self._label(s), self._label(t)))
                    if deny_policy:
                        self.denied.add((su, tu))
        for (pname, s, t), hit in sorted(deny_hits.items(), key=lambda kv: (kv[0][0], -kv[1]["connections"])):
            svc = ", ".join(sorted(hit["services"])) or "any"
            self.violations.append(
                {
                    "policy": pname,
                    "kind": "deny_flow",
                    "detail": (
                        f"observed allowed traffic {self._label(s)} -> {self._label(t)} "
                        f"({hit['zones'][0]} -> {hit['zones'][1]}): {int(round(hit['connections']))} connections "
                        f"on {svc}; no allow rule generated"
                    ),
                }
            )

        for (pname, s, t), hit in sorted(bnd_hits.items(), key=lambda kv: (kv[0][0], -kv[1]["connections"])):
            self.violations.append(
                {
                    "policy": pname,
                    "kind": "boundary",
                    "detail": (
                        f"observed allowed traffic {self._label(s)} -> {self._label(t)}: "
                        f"{int(round(hit['connections']))} connections on {', '.join(sorted(hit['services']))}; "
                        "no allow rule generated"
                    ),
                }
            )

        self.violations.extend(self.ad.violations())

        # undirected weighted adjacency between placed units (no self-loops, no externals)
        self.adj: dict[str, dict[str, float]] = defaultdict(dict)
        self.total_internal = 0.0
        self.core_connections = 0.0
        for (a, b), rec in self.uedges.items():
            ext = a.startswith("ext:") or b.startswith("ext:")
            if ext:
                self.external_connections += rec["connections"]
                continue
            self.total_internal += rec["connections"]
            if a == b:
                continue
            if self.units[a].core or self.units[b].core:
                # core services talk to everyone: their traffic must not pull groups together
                self.core_connections += rec["connections"]
                continue
            w = rec["connections"] + bw * math.log1p(rec["bytes"])
            if w <= 0:
                continue
            self.adj[a][b] = self.adj[a].get(b, 0.0) + w
            self.adj[b][a] = self.adj[b].get(a, 0.0) + w
        self.deg = {u: sum(nb.values()) for u, nb in self.adj.items()}
        self.m = sum(self.deg.values()) / 2.0

    def _label(self, nid: str) -> str:
        n = self.nodes.get(nid, {})
        return str(n.get("label") or n.get("application") or nid)

    # ----------------------------------------------------------------------- solve

    def solve(self) -> Layout:
        lay = Layout(self)
        by_part: dict[str, list[str]] = defaultdict(list)
        for uid in sorted(self.units):
            by_part[self.units[uid].partition].append(uid)
        for part in sorted(by_part):
            uids = by_part[part]
            for community in self._communities(uids):
                self._repair(lay, part, community)
        self._greedy_merge(lay)
        self._refine(lay)
        self._pack_isolated(lay)
        return lay

    def _communities(self, uids: list[str]) -> list[list[str]]:
        G = nx.Graph()
        G.add_nodes_from(uids)
        uset = set(uids)
        for a in uids:
            for b, w in sorted(self.adj.get(a, {}).items()):
                if b in uset and a < b:
                    G.add_edge(a, b, weight=w)
        if G.number_of_edges() == 0:
            return [[u] for u in uids]
        comms = nx.community.louvain_communities(
            G, weight="weight", resolution=self.options.resolution, seed=self.options.seed
        )
        out = [sorted(c) for c in comms]
        out.sort(key=lambda c: (-sum(self.deg.get(u, 0.0) for u in c), c[0]))
        return out

    def _repair(self, lay: Layout, part: str, community: list[str]) -> None:
        """Place a community's units into as few feasible groups as possible (BFS order)."""
        cset = set(community)
        order: list[str] = []
        seen: set[str] = set()
        for start in sorted(community, key=lambda u: (-self.deg.get(u, 0.0), u)):
            if start in seen:
                continue
            queue = [start]
            seen.add(start)
            while queue:
                u = queue.pop(0)
                order.append(u)
                nbrs = sorted(
                    (b for b in self.adj.get(u, {}) if b in cset and b not in seen),
                    key=lambda b: (-self.adj[u][b], b),
                )
                for b in nbrs:
                    seen.add(b)
                    queue.append(b)
        local: list[int] = []
        for u in order:
            best, best_w = None, -1.0
            for g in local:
                if lay.check_place(u, g) is None:
                    w = sum(self.adj.get(u, {}).get(v, 0.0) for v in lay.members[g])
                    if w > best_w:
                        best, best_w = g, w
            if best is None:
                best = lay.new_group(part)
                local.append(best)
            lay.place(u, best)

    def _group_weights(self, lay: Layout) -> dict[tuple[int, int], float]:
        w: dict[tuple[int, int], float] = defaultdict(float)
        for a, nb in self.adj.items():
            ga = lay.unit_group[a]
            for b, x in nb.items():
                gb = lay.unit_group[b]
                if ga < gb:
                    w[(ga, gb)] += x
        return w

    def _greedy_merge(self, lay: Layout) -> None:
        if self.m <= 0:
            return
        gamma, m = self.options.resolution, self.m
        while True:
            cands = []
            for (g, h), w in self._group_weights(lay).items():
                dq = w / m - gamma * lay.degree[g] * lay.degree[h] / (2 * m * m)
                if dq > 1e-12:
                    cands.append((-dq, g, h))
            cands.sort()
            touched: set[int] = set()
            merged = False
            for _, g, h in cands:
                if g in touched or h in touched:
                    continue
                if lay.check_merge(g, h) is None:
                    lay.merge(g, h)
                    touched.update((g, h))
                    merged = True
            if not merged:
                return

    def _refine(self, lay: Layout) -> None:
        if self.m <= 0:
            return
        gamma, m = self.options.resolution, self.m
        order = sorted(self.adj, key=lambda u: (-self.deg[u], u))
        for _ in range(self.options.refine_passes):
            moved = 0
            for u in order:
                ga = lay.unit_group[u]
                ku = self.deg[u]
                wg: dict[int, float] = defaultdict(float)
                for v, w in self.adj[u].items():
                    wg[lay.unit_group[v]] += w
                k_in_a = wg.get(ga, 0.0)
                da = lay.degree[ga] - ku
                best, best_gain = None, 1e-12
                for gb in sorted(wg):
                    if gb == ga:
                        continue
                    gain = (wg[gb] - k_in_a) / m - gamma * ku * (lay.degree[gb] - da) / (2 * m * m)
                    if gain > best_gain and lay.check_place(u, gb) is None:
                        best, best_gain = gb, gain
                if best is not None:
                    lay.place(u, best)
                    moved += 1
            if not moved:
                return

    def _pack_isolated(self, lay: Layout) -> None:
        """Units with no internal traffic are packed into shared subnets per partition."""
        def no_partner(g: int) -> bool:
            # no traffic at all, or traffic only to units in other partitions (they can never be merged)
            (uid,) = lay.members[g]
            part = self.units[uid].partition
            return all(self.units[v].partition != part for v in self.adj.get(uid, {}))

        loners = [
            g
            for g in lay.groups()
            if len(lay.members[g]) == 1 and (lay.degree[g] <= 0 or no_partner(g))
        ]
        by_part: dict[str, list[int]] = defaultdict(list)
        for g in loners:
            by_part[lay.part[g]].append(g)
        for part in sorted(by_part):
            gs = sorted(by_part[part], key=lambda g: (-lay.size[g], min(lay.members[g])))
            bins: list[int] = []
            for g in gs:
                for b in bins:
                    if lay.check_merge(b, g) is None:
                        lay.merge(b, g)
                        break
                else:
                    bins.append(g)

    # ----------------------------------------------------------------------- metrics

    def crossing(self, lay: Layout) -> dict[str, float]:
        intra = inter = 0.0
        for (a, b), rec in self.uedges.items():
            if a.startswith("ext:") or b.startswith("ext:"):
                continue
            if lay.unit_group[a] == lay.unit_group[b]:
                intra += rec["connections"]
            else:
                inter += rec["connections"]
        total = intra + inter
        return {
            "total_connections": total,
            "intra_subnet_connections": intra,
            "inter_subnet_connections": inter,
            "crossing_ratio": (inter / total) if total else 0.0,
        }

    def baseline(self) -> dict[str, Any]:
        subnet_of: dict[str, str] = {}
        missing = 0
        for nid, n in self.nodes.items():
            if n.get("type") == "external":
                continue
            if n.get("subnet"):
                subnet_of[nid] = str(n["subnet"])
            else:
                subnet_of[nid] = f"node:{nid}"
                missing += 1
        intra = inter = 0.0
        for e in self.graph.get("edges", []):
            s, t = str(e["source"]), str(e["target"])
            if s not in subnet_of or t not in subnet_of:
                continue
            c = float(e.get("connections") or 0)
            if subnet_of[s] == subnet_of[t]:
                intra += c
            else:
                inter += c
        total = intra + inter
        violations = self.baseline_violations(subnet_of)
        return {
            "crossing_ratio": round(inter / total, 4) if total else 0.0,
            "violation_count": len(violations),
            "violations": violations[:50],
            "subnet_count": len(set(subnet_of.values())),
            "intra_subnet_connections": int(round(intra)),
            "inter_subnet_connections": int(round(inter)),
            "nodes_without_subnet": missing,
            "note": "nodes without a current subnet are counted as their own subnet",
        }

    def baseline_violations(self, subnet_of: dict[str, str]) -> list[dict[str, Any]]:
        """Segmentation requirements the *current* subnets break (mixed isolated partitions,
        separated apps sharing a subnet, isolated apps sharing a subnet)."""
        members: dict[str, list[str]] = defaultdict(list)
        for nid, sn in subnet_of.items():
            if not sn.startswith("node:"):
                members[sn].append(nid)
        out: list[dict[str, Any]] = []
        for sn in sorted(members):
            nids = members[sn]
            parts: dict[str, list[str]] = defaultdict(list)
            apps: set[str] = set()
            for nid in nids:
                n = self.nodes[nid]
                zone = str(n.get("zone") or DEFAULT_ZONE)
                env = str(n["environment"]) if n.get("environment") else None
                parts[self.partition_of(zone, env)].append(str(n.get("label") or nid))
                if n.get("application"):
                    apps.add(str(n["application"]))
            if len(parts) > 1:
                desc = "; ".join(f"{k.replace('*other*', 'other env').replace(SHARED_PARTITION, 'non-isolated zones').replace('|', ' / ')}: {', '.join(sorted(v)[:5])}" for k, v in sorted(parts.items()))
                out.append({"policy": "segmentation", "kind": "mixed_partition", "subnet": sn,
                            "detail": f"current subnet {sn} mixes segments that must be isolated ({desc})"})
            for idx, group in self.separate:
                shared = sorted(apps & set(group))
                if len(shared) >= 2:
                    out.append({"policy": self.policy_names[idx], "kind": "separate", "subnet": sn,
                                "detail": f"{', '.join(shared)} share current subnet {sn}"})
            mixed = self.ad.mixed_subnet(f"current subnet {sn}", nids)
            if mixed:
                out.append({**mixed, "subnet": sn})
            for b in self.boundaries:
                sides: dict[tuple, str] = {}
                for nid in nids:
                    sig = b.signature(self.nodes[nid].get("labels") or {})
                    if sig is not None:
                        sides.setdefault(sig, str(self.nodes[nid].get("label") or nid))
                pair = next(((x, y) for x in sides for y in sides if bnd_model.conflicts(x, y)), None)
                if pair:
                    out.append({"policy": b.name, "kind": "boundary", "subnet": sn,
                                "detail": f"current subnet {sn} holds both sides of the boundary "
                                          f"({sides[pair[0]]} and {sides[pair[1]]}): traffic between them cannot "
                                          "be filtered"})
            for app, pname in sorted(self.isolate.items()):
                if app in apps and len(apps) > 1:
                    out.append({"policy": pname, "kind": "isolate_application", "subnet": sn,
                                "detail": f"{app} shares current subnet {sn} with other applications"})
        out.extend(dedicated_zone_violations(self.dedicated, (
            (n.get("application"), str(n.get("label") or nid), n.get("subnet"), str(n.get("zone") or DEFAULT_ZONE))
            for nid, n in self.nodes.items() if nid in subnet_of)))
        return out

    # ----------------------------------------------------------------------- naming

    def group_zone(self, lay: Layout, g: int) -> str:
        zones: Counter = Counter()
        for uid in lay.members[g]:
            if self.units[uid].dedicated:  # nothing else shares its partition
                return self.units[uid].dedicated
            zones.update(self.units[uid].zones)
        return sorted(zones.items(), key=lambda kv: (-kv[1], kv[0]))[0][0]

    def group_env(self, lay: Layout, g: int) -> str | None:
        envs: Counter = Counter()
        for uid in lay.members[g]:
            envs.update(self.units[uid].envs)
        if not envs:
            return None
        return sorted(envs.items(), key=lambda kv: (-kv[1], kv[0]))[0][0]

    def name_groups(self, lay: Layout, overrides: dict[int, str] | None = None) -> dict[int, str]:
        overrides = overrides or {}
        names: dict[int, str] = {}
        used: set[str] = set()

        def unique(base: str) -> str:
            name, i = base, 2
            while name in used:
                name = f"{base}-{i}"
                i += 1
            used.add(name)
            return name

        ordered = self.ordered_groups(lay)
        for g in ordered:  # overrides first so they keep their exact names when possible
            if g in overrides:
                names[g] = unique(_slug(overrides[g], 60))
        for g in ordered:
            if g in names:
                continue
            zone = self.group_zone(lay, g)
            idents: Counter = Counter()
            for uid in lay.members[g]:
                u = self.units[uid]
                for i in u.identities:
                    idents[i] += u.size / len(u.identities) + self.deg.get(uid, 0.0) * 1e-9
            roles = self.group_core_roles(lay, g)
            if roles:
                dom = f"core-{roles[0]}" if len(roles) == 1 else "core-services"
            elif lay.degree[g] <= 0 and len(idents) > 1:
                dom = "shared"
            else:
                dom = sorted(idents.items(), key=lambda kv: (-kv[1], kv[0]))[0][0]
            env = self.group_env(lay, g)
            prefix = f"{_slug(env, 12)}-" if self.env_isolated(env) else ""
            dedicated = any(self.units[u].dedicated for u in lay.members[g])
            stem = _slug(zone) if dedicated and dom == zone else f"{_slug(zone, 20)}-{_slug(dom, 36)}"
            names[g] = unique(prefix + stem)
        return names

    def group_core_roles(self, lay: Layout, g: int) -> list[str]:
        return sorted({self.units[u].core for u in lay.members[g] if self.units[u].core})

    def ordered_groups(self, lay: Layout) -> list[int]:
        return sorted(
            lay.groups(), key=lambda g: (self.group_zone(lay, g), -lay.size[g], min(lay.members[g]))
        )

    # ----------------------------------------------------------------------- result

    def finalize(
        self,
        lay: Layout,
        names: dict[int, str] | None = None,
        rationales: dict[int, str] | None = None,
    ) -> dict[str, Any]:
        opts = self.options
        rationales = rationales or {}
        gname = self.name_groups(lay, names)
        groups = self.ordered_groups(lay)
        zone_of = {g: self.group_zone(lay, g) for g in groups}
        alloc = allocate_cidrs(
            opts.base_cidr,
            [(gname[g], zone_of[g], lay.size[g]) for g in groups],
            headroom=opts.headroom,
            min_prefix=opts.min_prefix,
        )

        # traffic per group for default rationales
        g_intra: dict[int, float] = defaultdict(float)
        g_out: dict[int, float] = defaultdict(float)
        for (a, b), rec in self.uedges.items():
            ga = None if a.startswith("ext:") else lay.unit_group[a]
            gb = None if b.startswith("ext:") else lay.unit_group[b]
            if ga is not None and ga == gb:
                g_intra[ga] += rec["connections"]
            else:
                for g in (ga, gb):
                    if g is not None:
                        g_out[g] += rec["connections"]

        subnets = []
        for g in groups:
            members = sorted(lay.members[g])
            units = [self.units[u] for u in members]
            apps = sorted({a for u in units for a in u.applications})
            zones = sorted({z for u in units for z in u.zones})
            envs = sorted({e for u in units for e in u.envs})
            ips = [ip for u in units for ip in u.ips]
            default_rat = (
                f"{len(units)} unit(s) ({', '.join(u.label for u in units[:8])}"
                f"{', ...' if len(units) > 8 else ''}); {int(round(g_intra[g]))} connections stay inside, "
                f"{int(round(g_out[g]))} cross the subnet boundary."
            )
            sn = {
                "name": gname[g],
                "cidr": alloc["subnets"][gname[g]],
                "zone": zone_of[g],
                "environment": self.group_env(lay, g),
                "applications": apps,
                "endpoints": ips,
                "endpoint_count": lay.size[g],
                "units": [u.label for u in units],
                "rationale": rationales.get(g) or default_rat,
            }
            dedicated = units[0].dedicated
            if dedicated:
                sn["dedicated_zone"] = True
                if zones != [dedicated] and g not in rationales:
                    sn["rationale"] += f" Dedicated zone for {', '.join(apps)} (zone today: {', '.join(zones)})."
            elif len(zones) > 1:
                sn["zones"] = zones
            if len(envs) > 1:
                sn["environments"] = envs
            roles = self.group_core_roles(lay, g)
            if roles:
                sn["core_services"] = roles
            sn["labels"] = label_model.common(u.labels for u in units)
            subnets.append(sn)

        assignments: dict[str, str] = {}
        split_assign: dict[str, list[str]] = defaultdict(list)
        for uid in sorted(self.units, key=lambda x: (self.units[x].piece or 0, x)):
            u = self.units[uid]
            name = gname[lay.unit_group[uid]]
            for k in u.keys:
                assignments.setdefault(k, name)
                if u.piece is not None:
                    split_assign[k].append(name)

        cidrs = {gname[g]: alloc["subnets"][gname[g]] for g in groups}
        cidrs[firewall.INTERNAL] = opts.base_cidr
        flows = self.firewall_flows(lay, gname)
        deny = self.boundary_deny_rules(lay, gname)
        rules = firewall.build_rules(flows, cidrs, collapse_ports=opts.collapse_ports,
                                     selectors=self.subnet_selectors(lay, gname), deny=deny)
        cr = self.crossing(lay)
        metrics = {
            "total_connections": int(round(cr["total_connections"])),
            "intra_subnet_connections": int(round(cr["intra_subnet_connections"])),
            "inter_subnet_connections": int(round(cr["inter_subnet_connections"])),
            "crossing_ratio": round(cr["crossing_ratio"], 4),
            "external_connections": int(round(self.external_connections)),
            "baseline": self.baseline(),
            "subnet_count": len(subnets),
            "firewall_rule_count": sum(1 for r in rules if r["action"] == "allow"),
            "address_space_used": alloc["used"],
            "address_space_total": alloc["total"],
            "boundary_deny_rule_count": len(deny),
            "core_service_count": sum(1 for u in self.units.values() if u.core),
            "core_service_connections": int(round(self.core_connections)),
        }
        return {
            "subnets": subnets,
            "assignments": assignments,
            "split_applications": dict(split_assign),
            "zones": alloc["zones"],
            "metrics": metrics,
            "violations": list(self.violations),
            "notes": list(self.notes),
            "firewall_rules": rules,
            "core_services": self.core_candidates,
        }

    def broad_core_rules(self, uid: str, direction: str) -> bool:
        """May a core unit's role services get one broad rule (every internal subnet) instead of one per subnet?

        Not when a deny policy names the core unit's zone on that side: the broad rule would open it. Nor for
        domain controllers with a known domain, which only serve the subnets of that domain, or SQL servers."""
        if not core_svc.ROLES.get(self.units[uid].core or "", {}).get("broad", True):
            return False
        zone = self.units[uid].zone
        if direction == "in":
            if any(nid in self.ad.dcs for nid in self.units[uid].nodes):
                return False
            return not any(d == zone for _, _, d in self.deny)
        return not any(s == zone for _, s, _ in self.deny)

    def boundary_deny_rules(self, lay: Layout, gname: dict[int, str]) -> list[dict]:
        """Explicit deny rules between subnets on the two sides of each boundary (placed before the allows)."""
        out: list[dict] = []
        if not self.boundaries:
            return out
        groups = lay.groups()
        for b in self.boundaries:
            sides = {g: {b.side(self.units[u].labels) for u in lay.members[g]} for g in groups}
            for ga in groups:
                for gb in groups:
                    if ga == gb:
                        continue
                    if not any(b.blocks_sides(x, y) for x in sides[ga] for y in sides[gb]):
                        continue
                    for svc in b.services or [("any", None, None)]:
                        out.append({"src_subnet": gname[ga], "dst_subnet": gname[gb], "protocol": svc[0],
                                    "port": svc[1], "port_end": svc[2] if svc[2] != svc[1] else None,
                                    "callbacks": b.callbacks,
                                    "comment": f"boundary {b.name}: {b.describe()}"})
                        if len(out) >= MAX_BOUNDARY_DENY_RULES:
                            self.notes.append(f"boundary deny rules capped at {MAX_BOUNDARY_DENY_RULES}")
                            return out
        return out

    def subnet_selectors(self, lay: Layout, gname: dict[int, str]) -> dict[str, dict[str, Any]]:
        """Subnet name -> who is in it, by label instead of address: ``{"apps": [...], "addresses": [...]}``.

        An application is named only when all of it is in that subnet; anything else (unmapped endpoints,
        applications split over several subnets) is listed by address."""
        groups_of: dict[str, set[int]] = defaultdict(set)
        for uid, u in self.units.items():
            for app in u.applications:
                groups_of[app].add(lay.unit_group[uid])
        out: dict[str, dict[str, Any]] = {}
        for g in lay.groups():
            apps: set[str] = set()
            addrs: list[str] = []
            for uid in sorted(lay.members[g]):
                u = self.units[uid]
                if u.applications and all(len(groups_of[a]) == 1 for a in u.applications):
                    apps.update(u.applications)
                else:
                    addrs.extend(u.ips)
            sel: dict[str, Any] = {"apps": sorted(apps)}
            if addrs:
                sel["addresses"] = sorted(set(addrs))
            out[gname[g]] = sel
        return out

    def firewall_flows(self, lay: Layout, gname: dict[int, str]) -> list[dict]:
        flows = []
        for (a, b), rec in sorted(self.uedges.items()):
            if not rec["allowed"] or (a, b) in self.denied:
                continue
            ea, eb = a.startswith("ext:"), b.startswith("ext:")
            if ea and eb:
                continue
            sa = firewall.EXTERNAL if ea else gname[lay.unit_group[a]]
            sb = firewall.EXTERNAL if eb else gname[lay.unit_group[b]]
            if sa == sb:
                continue
            # core services: their well-known ports get one broad-but-explicit rule for every internal subnet
            broad_in: set = set()
            broad_out: set = set()
            if not ea and not eb:
                cb, ca = self.units[b].core, self.units[a].core
                if cb and self.broad_core_rules(b, "in"):
                    broad_in = core_svc.in_services(cb)
                if ca and self.broad_core_rules(a, "out"):
                    broad_out = core_svc.out_services(ca)
            for kind in ("callback", "msdtc"):
                flows.append({"src_subnet": sa, "dst_subnet": sb, "callback": kind == "callback", "msdtc": True,
                              "services": core_svc.msdtc_services(rec[kind]),
                              "applications": sorted(f"{s}->{t}" for s, t in rec["pairs"])})
            blocked = rec.get("blocked") or set()
            if "*" in blocked:
                continue
            normal, wide_in, wide_out = [], [], []
            for (p, port), c in sorted(rec["services"].items()):
                if (p, port) in blocked:
                    continue
                sv = {"protocol": p, "port": port, "connections": c}
                if (p, port) in broad_in:
                    wide_in.append(sv)
                elif (p, port) in broad_out:
                    wide_out.append(sv)
                else:
                    normal.append(sv)
            if not rec["services"]:
                normal = [{"protocol": "any", "port": None, "connections": rec["connections"]}]
            elif not (normal or wide_in or wide_out):
                continue
            ext_addrs = []
            for x, is_ext in ((a, ea), (b, eb)):
                if is_ext:
                    n = self.external[x[4:]]
                    ext_addrs.extend(_node_ips(n) or [str(n.get("label") or x[4:])])
            apps = sorted(f"{s}->{t}" for s, t in rec["pairs"])
            for src, dst, services in ((sa, sb, normal), (firewall.INTERNAL, sb, wide_in),
                                       (sa, firewall.INTERNAL, wide_out)):
                if services:
                    flows.append(
                        {
                            "src_subnet": src,
                            "dst_subnet": dst,
                            "services": services,
                            "applications": apps,
                            "external_addresses": ext_addrs,
                        }
                    )
        return flows


# --------------------------------------------------------------------------- helpers


def dedicated_zone_violations(
    dedicated: dict[str, str], rows: Iterable[tuple[Any, str, str | None, str]]
) -> list[dict[str, Any]]:
    """Applications of ``dedicated`` (app -> policy name) that share a zone or a subnet.

    ``rows``: (application or None, label, subnet or None, zone) of everything placed in the layout."""
    if not dedicated:
        return []
    users: dict[tuple[str, str], set[str]] = defaultdict(set)  # ("zone" | "subnet", name) -> applications / labels
    for app, label, subnet, zone in rows:
        who = str(app or label)
        users[("zone", zone)].add(who)
        if subnet:
            users[("subnet", str(subnet))].add(who)
    out = []
    for (what, name), who in sorted(users.items()):
        for app in sorted(who & set(dedicated)):
            others = sorted(who - {app})
            if others:
                more = f" and {len(others) - 4} more" if len(others) > 4 else ""
                out.append({"policy": dedicated[app], "kind": "dedicated_zone",
                            "subnet": name if what == "subnet" else None,
                            "detail": f"{app} requires a dedicated zone but shares {what} {name} with "
                                      f"{', '.join(others[:4])}{more}"})
    return out


def _proto(p: Any) -> str:
    if p is None or p == "":
        return "any"
    return str(p).lower()


def _port(p: Any) -> int | None:
    try:
        v = int(p)
    except (TypeError, ValueError):
        return None
    return v if v >= 0 else None


def _svc_label(proto: Any, port: Any) -> str:
    pt = _port(port)
    return f"{_proto(proto)}/{pt}" if pt is not None else _proto(proto)


def allocate_cidrs(
    base_cidr: str,
    items: list[tuple[str, str, int]],
    headroom: float = 0.5,
    min_prefix: int = 28,
) -> dict[str, Any]:
    """Allocate aligned subnets from ``base_cidr``; zones get contiguous blocks.

    ``items`` = [(subnet name, zone, endpoint_count)]. Returns
    ``{"subnets": {name: cidr}, "zones": [{"zone", "cidr", "cidrs"}], "used", "total"}``.

    Preferred: each zone gets one aligned power-of-two block (summarisable by a
    single prefix, ``cidr``). If that does not fit, zones stay contiguous without
    padding (``cidr`` None when not a single prefix; ``cidrs`` lists the
    summary prefixes); as a last resort subnets are packed largest-first.
    """
    try:
        base = ipaddress.ip_network(base_cidr, strict=False)
    except ValueError as exc:
        raise AllocationError(f"invalid base_cidr {base_cidr!r}: {exc}") from exc
    maxlen = base.max_prefixlen
    longest = min(int(min_prefix), maxlen) if base.version == 4 else min(max(int(min_prefix), 64), maxlen)
    sizes: dict[str, int] = {}
    for name, _zone, count in items:
        if base.version == 6:
            prefix = min(64, maxlen) if base.prefixlen <= 64 else maxlen
        else:
            need = math.ceil(count * (1 + max(headroom, 0.0))) + RESERVED_ADDRESSES
            bits = max(0, math.ceil(math.log2(need)))
            prefix = min(maxlen - bits, longest)
        if prefix < base.prefixlen:
            raise AllocationError(
                f"base_cidr {base} is too small: subnet {name!r} ({count} endpoints) needs a /{prefix}"
            )
        sizes[name] = 1 << (maxlen - prefix)

    zones: dict[str, list[str]] = defaultdict(list)
    for name, zone, _ in items:
        zones[zone].append(name)
    for z in zones:
        zones[z].sort(key=lambda n: (-sizes[n], n))
    base_int = int(base.network_address)
    total = base.num_addresses
    _zone_of = {n: z for z, ns in zones.items() for n in ns}

    def place(order: list[list[str]], pad_blocks: dict[str, int] | None) -> dict[str, int] | None:
        """Sequential aligned placement; returns name -> offset or None if it does not fit."""
        offs: dict[str, int] = {}
        offset = 0
        for names in order:
            zstart = offset
            for n in names:
                offset = -(-offset // sizes[n]) * sizes[n]  # align up
                offs[n] = offset
                offset += sizes[n]
            if pad_blocks is not None:
                offset = zstart + pad_blocks[_zone_of[names[0]]]
        return offs if offset <= total else None

    # 1) every zone in one aligned power-of-two block (summarisable as a single prefix)
    blocks = {z: 1 << max(0, math.ceil(math.log2(sum(sizes[n] for n in ns)))) for z, ns in zones.items()}
    zorder = sorted(zones, key=lambda z: (-blocks[z], z))
    offs = place([zones[z] for z in zorder], blocks)
    mode = "block"
    if offs is None:  # 2) zones contiguous, but not padded to a power of two
        zorder = sorted(zones, key=lambda z: (-sizes[zones[z][0]], z))
        offs = place([zones[z] for z in zorder], None)
        mode = "contiguous"
    if offs is None:  # 3) global largest-first (perfect packing, zones may interleave)
        flat = sorted(sizes, key=lambda n: (-sizes[n], n))
        offs = place([flat], None)
        mode = "packed"
    if offs is None:
        needed = sum(sizes.values())
        need_prefix = maxlen - math.ceil(math.log2(needed))
        raise AllocationError(
            f"base_cidr {base} is too small: {len(items)} subnets in {len(zones)} zone(s) need "
            f"{needed} addresses (at least a /{need_prefix})"
        )
    out: dict[str, str] = {}
    for n, off in offs.items():
        out[n] = str(ipaddress.ip_network((base_int + off, maxlen - int(math.log2(sizes[n])))))
    zone_out = []
    for z in zorder:
        nets = [ipaddress.ip_network(out[n]) for n in zones[z]]
        if mode == "block":
            start = min(int(n.network_address) for n in nets)
            cidrs = [str(ipaddress.ip_network((start, maxlen - int(math.log2(blocks[z])))))]
        else:
            cidrs = [str(n) for n in ipaddress.collapse_addresses(nets)]
        zone_out.append({"zone": z, "cidr": cidrs[0] if len(cidrs) == 1 else None, "cidrs": cidrs})
    return {"subnets": out, "zones": zone_out, "used": sum(sizes.values()), "total": base.num_addresses}


def recommend(graph: dict, policies: Iterable[Any] | None = None, options: Any = None) -> dict[str, Any]:
    """Convenience: build problem, solve, finalize (no AI)."""
    problem = Problem(graph, policies, options)
    return problem.finalize(problem.solve())


__all__ = [
    "AllocationError",
    "Layout",
    "OptimizerError",
    "OptimizerOptions",
    "Problem",
    "allocate_cidrs",
    "recommend",
]
