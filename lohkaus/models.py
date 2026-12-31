"""Database schema.

The data model is source-agnostic: any system (firewall syslog, NetFlow/IPFIX
collector, cloud flow logs, CMDB exports...) is normalised into the canonical
flow record (see ``schemas.FlowRecord``) before it lands in ``flows``.

Each flow is stored once: one row per (src_ip, dst_ip, protocol, dst_port, action),
whichever and however many sources saw it. Importing a known flow again only moves
its ``last_seen``. ``flow_sources`` says which sources saw the flow, with what each
of them logged about it. There are no traffic volumes or connection counts.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    select,
)
from sqlalchemy.dialects.mssql import NVARCHAR
from sqlalchemy.ext.hybrid import hybrid_property
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .db import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Source(Base):
    """A system that flows were exported from (a firewall, a collector, ...)."""

    __tablename__ = "sources"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(200), unique=True, index=True)
    # Free-form type label, e.g. paloalto, fortigate, asa, checkpoint, iptables, nsx, azure-firewall, netflow, manual
    kind: Mapped[str] = mapped_column(String(64), default="generic")
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class Application(Base):
    """A logical application / workload that owns one or more endpoints."""

    __tablename__ = "applications"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(200), unique=True, index=True)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    owner: Mapped[str | None] = mapped_column(String(200), nullable=True)
    environment: Mapped[str | None] = mapped_column(String(64), nullable=True)  # prod, test, dev...
    criticality: Mapped[str | None] = mapped_column(String(64), nullable=True)  # low/medium/high/critical
    # Security zone / segmentation class the app must live in, e.g. dmz, pci, internal, mgmt.
    zone: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    # The target design must give the app a zone of its own (NULL on rows from before the column = False).
    dedicated_zone: Mapped[bool | None] = mapped_column(Boolean, nullable=True, default=False)
    tags: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    endpoints: Mapped[list[Endpoint]] = relationship(back_populates="application")


# SQL Server compares text case-insensitively by default; "Prod" and "prod" are different names here,
# as they are on SQLite and PostgreSQL.
NAME_TYPE = String(64).with_variant(NVARCHAR(64, collation="Latin1_General_100_BIN2"), "mssql")


class Environment(Base):
    """Environment name (prod, test, dev...) that endpoints refer to."""

    __tablename__ = "environments"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(NAME_TYPE, unique=True)


class Zone(Base):
    """Security zone name that endpoints refer to."""

    __tablename__ = "zones"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(NAME_TYPE, unique=True)


class Subnet(Base):
    """Current subnet (``name`` = CIDR) that endpoints refer to."""

    __tablename__ = "subnets"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(NAME_TYPE, unique=True)


class ServerType(Base):
    """Server type name (web, db, app, lb, vm, k8s-node...) that endpoints refer to."""

    __tablename__ = "server_types"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(NAME_TYPE, unique=True)


def _name_of(field: str, ref: str, fk: str, model: type[Base]) -> Any:
    """Read-only name behind a foreign key, usable on instances and in queries. Write with ``services.names.Names``."""

    def get(self) -> str | None:
        row = getattr(self, ref)
        return row.name if row is not None else None

    get.__name__ = field  # the column name in query results
    return hybrid_property(
        get,
        expr=lambda cls: select(model.name).where(model.id == getattr(cls, fk)).correlate_except(model).scalar_subquery(),
    )


class Endpoint(Base):
    """A single IP address seen in flows (host, VIP, container, ...)."""

    __tablename__ = "endpoints"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    ip: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    hostname: Mapped[str | None] = mapped_column(String(255), nullable=True)
    application_id: Mapped[int | None] = mapped_column(
        ForeignKey("applications.id", ondelete="SET NULL"), nullable=True, index=True
    )
    # Subnet the endpoint lives in today (CIDR), if known. Used as the "current state" baseline.
    subnet_id: Mapped[int | None] = mapped_column(ForeignKey("subnets.id"), nullable=True, index=True)
    # True when the endpoint is outside the environment being designed (internet, partner, ...).
    external: Mapped[bool] = mapped_column(Boolean, default=False)
    # Server inventory attributes (from a server list import or manual edit). ``environment`` and
    # ``zone`` override the application's values when set (see ``effective_zone`` / ``effective_environment``).
    server_type_id: Mapped[int | None] = mapped_column(ForeignKey("server_types.id"), nullable=True, index=True)
    environment_id: Mapped[int | None] = mapped_column(ForeignKey("environments.id"), nullable=True, index=True)
    zone_id: Mapped[int | None] = mapped_column(ForeignKey("zones.id"), nullable=True, index=True)
    tags: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    first_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    application: Mapped[Application | None] = relationship(back_populates="endpoints")
    subnet_ref: Mapped[Subnet | None] = relationship(lazy="joined")
    server_type_ref: Mapped[ServerType | None] = relationship(lazy="joined")
    environment_ref: Mapped[Environment | None] = relationship(lazy="joined")
    zone_ref: Mapped[Zone | None] = relationship(lazy="joined")

    current_subnet = _name_of("current_subnet", "subnet_ref", "subnet_id", Subnet)
    server_type = _name_of("server_type", "server_type_ref", "server_type_id", ServerType)
    environment = _name_of("environment", "environment_ref", "environment_id", Environment)
    zone = _name_of("zone", "zone_ref", "zone_id", Zone)

    @property
    def effective_zone(self) -> str | None:
        return self.zone or (self.application.zone if self.application is not None else None)

    @property
    def effective_environment(self) -> str | None:
        return self.environment or (self.application.environment if self.application is not None else None)


class CidrMapping(Base):
    """Rule that maps an address range to an application and/or current subnet.

    Applied automatically on import and on demand to endpoints with no app.
    The most specific (longest prefix) match wins; ties broken by ``priority`` (higher wins).
    """

    __tablename__ = "cidr_mappings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    cidr: Mapped[str] = mapped_column(String(64), index=True)
    application_id: Mapped[int | None] = mapped_column(
        ForeignKey("applications.id", ondelete="CASCADE"), nullable=True
    )
    # When true, matching endpoints get current_subnet = cidr.
    is_subnet: Mapped[bool] = mapped_column(Boolean, default=False)
    # prod, test, dev... and web, SQL...: matching endpoints without a value of their own get these.
    environment: Mapped[str | None] = mapped_column(String(64), nullable=True)
    server_type: Mapped[str | None] = mapped_column(String(64), nullable=True)
    external: Mapped[bool] = mapped_column(Boolean, default=False)
    priority: Mapped[int] = mapped_column(Integer, default=0)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)

    application: Mapped[Application | None] = relationship()


class IgnoredRange(Base):
    """An address range the server list and CMDB imports ignore, on top of ``services.imports.BUILTIN_IGNORED``."""

    __tablename__ = "ignored_ranges"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    cidr: Mapped[str] = mapped_column(String(64), unique=True)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_by: Mapped[str | None] = mapped_column(String(200), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class SqlPort(Base):
    """A static TCP port of SQL Server instances an admin defined, on top of the default ports of the core service
    role ``mssql``."""

    __tablename__ = "sql_ports"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    port: Mapped[int] = mapped_column(Integer, unique=True)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_by: Mapped[str | None] = mapped_column(String(200), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class RpcRange(Base):
    """Dynamic RPC port range of the Windows servers of an environment ("" = every environment without its own)."""

    __tablename__ = "rpc_ranges"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    environment: Mapped[str] = mapped_column(String(64), unique=True, default="")
    port_from: Mapped[int] = mapped_column(Integer)
    port_to: Mapped[int] = mapped_column(Integer)
    created_by: Mapped[str | None] = mapped_column(String(200), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class ImportBatch(Base):
    """Audit record of one import call."""

    __tablename__ = "import_batches"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    source_id: Mapped[int | None] = mapped_column(ForeignKey("sources.id", ondelete="SET NULL"), nullable=True)
    format: Mapped[str] = mapped_column(String(32), default="json")
    received: Mapped[int] = mapped_column(Integer, default=0)
    imported: Mapped[int] = mapped_column(Integer, default=0)
    failed: Mapped[int] = mapped_column(Integer, default=0)
    errors: Mapped[list[Any]] = mapped_column(JSON, default=list)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class Flow(Base):
    """Traffic between two IPs on one service (protocol/port), stored once."""

    __tablename__ = "flows"
    __table_args__ = (
        UniqueConstraint("src_ip", "dst_ip", "protocol", "dst_port", "action", name="uq_flow_key"),
        # Holds every column of the flow graph, by service: Risk and Core services look at some services only.
        Index("ix_flow_service", "protocol", "dst_port", "dst_ip", "src_ip", "action"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    src_ip: Mapped[str] = mapped_column(String(64))  # uq_flow_key starts with it
    dst_ip: Mapped[str] = mapped_column(String(64), index=True)
    # Lowercase protocol name: tcp, udp, icmp, icmpv6, gre, esp, ... or the IANA number as text.
    protocol: Mapped[str] = mapped_column(String(16), default="tcp")
    # Destination port; -1 when not applicable (ICMP etc.). Not nullable so the unique key works on every DB.
    dst_port: Mapped[int] = mapped_column(Integer, default=-1)
    # allow | deny | unknown
    action: Mapped[str] = mapped_column(String(16), default="allow")
    # From the source data; the import time when it has no timestamps.
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class FlowSource(Base):
    """A source that saw a flow, and what it last logged about it (used by the rule analysis)."""

    __tablename__ = "flow_sources"

    flow_id: Mapped[int] = mapped_column(ForeignKey("flows.id", ondelete="CASCADE"), primary_key=True,
                                         autoincrement=False)
    source_id: Mapped[int] = mapped_column(ForeignKey("sources.id", ondelete="CASCADE"), primary_key=True,
                                           autoincrement=False, index=True)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    device: Mapped[str | None] = mapped_column(String(200), nullable=True)
    rule: Mapped[str | None] = mapped_column(String(200), nullable=True)
    src_zone: Mapped[str | None] = mapped_column(String(64), nullable=True)
    dst_zone: Mapped[str | None] = mapped_column(String(64), nullable=True)
    application_hint: Mapped[str | None] = mapped_column(String(128), nullable=True)  # e.g. PAN-OS App-ID "ssl"


class SegmentationPolicy(Base):
    """A segmentation requirement the recommended design must satisfy.

    ``kind`` and the expected ``params``:

    * ``zone_isolation``  {"zones": ["pci", "dmz"]} - apps in each listed zone get
      dedicated subnets that never contain apps from another zone. (An empty list = all zones.)
    * ``separate``        {"applications": ["a", "b", ...]} - none of these apps may share a subnet.
    * ``together``        {"applications": ["a", "b", ...]} - these apps must share one subnet.
    * ``max_hosts``       {"max_hosts": 200} - upper bound of endpoints per subnet.
    * ``deny_flow``       {"src_zone": "dmz", "dst_zone": "pci"} - traffic that must never be
      allowed between zones; matching observed flows are reported as violations and get no allow rule.
    * ``isolate_application`` {"application": "x"} - app gets a subnet of its own.
    * ``dedicated_zone`` {"applications": [...]} - each app gets a zone of its own. Never stored here: built
      from ``Application.dedicated_zone`` (see ``analysis/service.dedicated_zone_policies``).
    * ``environment_isolation`` {"environments": ["prod", "test"]} - subnets never mix environments:
      nodes of each listed environment (empty list = all environments) only share a subnet with
      nodes of the same environment. Subnet names get the environment as prefix (``prod-dmz-web``).
    * ``server_type_access`` {"from": ["WEB"], "to": ["SQL"]} - servers of the first types may open connections
      to the others, never the other way around: a one-way ``boundary`` on the server type.
    * ``boundary`` {"src": {labels}, "dst": {labels}, "across": "env", "services": ["tcp/445"],
      "bidirectional": true} - deny-first boundary by label (see ``analysis/boundaries.py``): the two sides
      never share a subnet, covered observed traffic gets no allow rule, and explicit deny rules lead the rulebase.
    """

    __tablename__ = "segmentation_policies"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(200))
    kind: Mapped[str] = mapped_column(String(64), index=True)
    params: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class Recommendation(Base):
    """One run of the subnet optimizer (optionally refined by AI)."""

    __tablename__ = "recommendations"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(200))
    status: Mapped[str] = mapped_column(String(32), default="completed")  # completed | failed
    params: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    result: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    # Approval (POST /api/v1/recommendations/{id}/approve). Added by ``db.migrate`` on old databases.
    approved_by: Mapped[str | None] = mapped_column(String(200), nullable=True)
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class ApiToken(Base):
    """API token for exporters / scripts (``X-API-Key: nfv_...`` or ``Authorization: Bearer nfv_...``).

    Only the SHA-256 of the token is stored. ``source_scope`` limits a token to importing flows
    into that one source.
    """

    __tablename__ = "api_tokens"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(200))
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    prefix: Mapped[str] = mapped_column(String(16), default="")  # first chars, to recognise a token in lists
    role: Mapped[str] = mapped_column(String(16), default="analyst")  # viewer | analyst | admin
    source_scope: Mapped[str | None] = mapped_column(String(200), nullable=True)
    created_by: Mapped[str | None] = mapped_column(String(200), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked: Mapped[bool] = mapped_column(Boolean, default=False)


class ChatLink(Base):
    """A short-lived link that lets an AI chat or coding agent review a recommendation through the MCP endpoint.

    ``<public url>/mcp/t/<token>`` (or ``/mcp`` with ``Authorization: Bearer <token>``). Only the SHA-256 of
    the token is stored. The link can read the review context and recommendations and submit reviews, which
    become new recommendations computed with ``params``; nothing else.
    """

    __tablename__ = "chat_links"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(200))
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    prefix: Mapped[str] = mapped_column(String(16), default="")
    recommendation_id: Mapped[int | None] = mapped_column(Integer, nullable=True)  # params copied from it
    params: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    created_by: Mapped[str | None] = mapped_column(String(200), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    submissions: Mapped[int] = mapped_column(Integer, default=0)
    revoked: Mapped[bool] = mapped_column(Boolean, default=False)


class SubnetPlan(Base):
    """A subnet layout designed by a user (re-subnetting), compared with today and a recommendation.

    ``subnets`` = [{"name", "cidr" (optional, auto-allocated from ``base_cidr``), "zone", "environment",
    "description"}]; ``assignments`` = {"app:<name>" | "ip:<addr>": subnet name}. Endpoints without an
    assignment keep their current subnet. See ``analysis/plans.py``.
    """

    __tablename__ = "subnet_plans"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(200))
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    base_cidr: Mapped[str] = mapped_column(String(64), default="10.0.0.0/16")
    # Recommendation to compare with (kept when the recommendation is deleted, then ignored).
    recommendation_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    seed: Mapped[str | None] = mapped_column(String(64), nullable=True)
    subnets: Mapped[list[Any]] = mapped_column(JSON, default=list)
    assignments: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    created_by: Mapped[str | None] = mapped_column(String(200), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)


class AuditLog(Base):
    """Who changed what: imports, policy / inventory changes, approvals, tokens, logins."""

    __tablename__ = "audit_log"
    __table_args__ = (Index("ix_audit_at", "at"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    actor: Mapped[str | None] = mapped_column(String(200), nullable=True, index=True)
    role: Mapped[str | None] = mapped_column(String(16), nullable=True)
    action: Mapped[str] = mapped_column(String(64), index=True)  # e.g. flows.import, policy.create
    target: Mapped[str | None] = mapped_column(String(255), nullable=True)
    details: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    ip: Mapped[str | None] = mapped_column(String(64), nullable=True)


class Ruleset(Base):
    """An imported existing firewall ruleset (normalised rules, see analysis/rulesets)."""

    __tablename__ = "rulesets"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(200))
    vendor: Mapped[str] = mapped_column(String(32))  # paloalto | fortigate | asa | iptables | nftables | mellanox | nsx | azure
    device: Mapped[str | None] = mapped_column(String(200), nullable=True)  # matches FlowSource.device
    source: Mapped[str | None] = mapped_column(String(200), nullable=True)  # default flow source filter
    filename: Mapped[str | None] = mapped_column(String(255), nullable=True)
    size: Mapped[int] = mapped_column(Integer, default=0)
    sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    rule_count: Mapped[int] = mapped_column(Integer, default=0)
    rules: Mapped[list[Any]] = mapped_column(JSON, default=list)
    warnings: Mapped[list[Any]] = mapped_column(JSON, default=list)
    meta: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class RulesetAnalysis(Base):
    """One run of the rule analysis of a ruleset against observed flows."""

    __tablename__ = "ruleset_analyses"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    ruleset_id: Mapped[int] = mapped_column(ForeignKey("rulesets.id", ondelete="CASCADE"), index=True)
    params: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    summary: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    result: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


# --------------------------------------------------------------------------- internet egress (FQDN) view
class NetworkRange(Base):
    """An address range the admin defines for the egress view (see analysis/egress.py).

    ``kind``:

    * ``internal`` - our own address space. Traffic to it is not egress. Non-global addresses
      (RFC 1918, CGNAT, link-local, ULA, ...) always count as internal.
    * ``managed`` - destinations that get the FQDN allowlist logic although they are not "the
      internet": our own public ranges, partner networks, a cloud provider's ranges. The range
      ``name`` is the destination scope shown in the view and used by allowlist rules.
    """

    __tablename__ = "network_ranges"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(200))
    cidr: Mapped[str] = mapped_column(String(64), index=True)
    kind: Mapped[str] = mapped_column(String(16), default="internal")  # internal | managed
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_by: Mapped[str | None] = mapped_column(String(200), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class FqdnFlow(Base):
    """Traffic from one source IP to one FQDN (from SNI, HTTP Host, proxy, URL logs).

    ``dst_ip`` is ``""`` when the log names only the host (proxy / application rule logs).
    """

    __tablename__ = "fqdn_flows"
    __table_args__ = (
        UniqueConstraint("source_id", "src_ip", "dst_ip", "fqdn", "protocol", "dst_port", "action",
                         name="uq_fqdn_flow_key"),
        Index("ix_fqdn_flow_pair", "src_ip", "dst_ip"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    source_id: Mapped[int | None] = mapped_column(ForeignKey("sources.id", ondelete="CASCADE"), nullable=True, index=True)
    src_ip: Mapped[str] = mapped_column(String(64))
    dst_ip: Mapped[str] = mapped_column(String(64), default="")
    fqdn: Mapped[str] = mapped_column(String(255), index=True)
    protocol: Mapped[str] = mapped_column(String(16), default="tcp")
    dst_port: Mapped[int] = mapped_column(Integer, default=-1)
    action: Mapped[str] = mapped_column(String(16), default="allow")
    first_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class DnsRecord(Base):
    """IP -> name evidence from DNS logs (or from FQDN records that also carry the IP).

    Used to name egress flows that have only an IP. One IP can serve many names (CDNs); the
    view then lists the candidates instead of guessing.
    """

    __tablename__ = "dns_records"
    __table_args__ = (UniqueConstraint("fqdn", "ip", name="uq_dns_record"), Index("ix_dns_ip", "ip"))

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    fqdn: Mapped[str] = mapped_column(String(255))
    ip: Mapped[str] = mapped_column(String(64))
    origin: Mapped[str | None] = mapped_column(String(32), nullable=True)  # dns | observed
    first_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class EgressRule(Base):
    """One entry of the egress allowlist (or a deny).

    ``pattern``: ``www.example.com`` (exact), ``*.example.com`` (any subdomain, not the apex), ``*``
    (anything) or an IP / CIDR for destinations without a name. ``application`` empty = all sources.
    ``ports``: comma separated (``443,8443``), empty = any. ``scope``: ``internet``, a managed range
    name, or empty = any egress destination.
    """

    __tablename__ = "egress_rules"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    application: Mapped[str | None] = mapped_column(String(200), nullable=True, index=True)
    pattern: Mapped[str] = mapped_column(String(255))
    ports: Mapped[str] = mapped_column(String(200), default="")
    action: Mapped[str] = mapped_column(String(16), default="allow")  # allow | deny
    scope: Mapped[str] = mapped_column(String(200), default="")
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_by: Mapped[str | None] = mapped_column(String(200), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class EgressCategory(Base):
    """Admin-defined destination category entry (beats the built-in catalogue, see
    analysis/egress_categories.py). ``pattern``: ``example.com`` (domain + subdomains),
    ``*.example.com``, or an IP / CIDR."""

    __tablename__ = "egress_categories"
    __table_args__ = (UniqueConstraint("name", "pattern", name="uq_egress_category"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(64), index=True)
    pattern: Mapped[str] = mapped_column(String(255))
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_by: Mapped[str | None] = mapped_column(String(200), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class LoadBalancerConfig(Base):
    """An imported load balancer / reverse proxy configuration (normalised, see analysis/loadbalancers)."""

    __tablename__ = "lb_configs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(200))
    vendor: Mapped[str] = mapped_column(String(32))  # netscaler | f5 | avi | azure
    device: Mapped[str | None] = mapped_column(String(200), nullable=True)
    filename: Mapped[str | None] = mapped_column(String(255), nullable=True)
    size: Mapped[int] = mapped_column(Integer, default=0)
    sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    virtual_server_count: Mapped[int] = mapped_column(Integer, default=0)
    config: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)  # ParsedLb.to_dict()
    warnings: Mapped[list[Any]] = mapped_column(JSON, default=list)
    meta: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    created_by: Mapped[str | None] = mapped_column(String(200), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


# --------------------------------------------------------------------------- internet exposure view
class ExposureImport(Base):
    """One import of internet exposure data (see analysis/exposure_import.py).

    ``kind``: ``internetdb`` (Shodan InternetDB), ``scan`` (HTTP / HTTPS probes without a host name) or
    ``dns`` (public DNS names, DNSDumpster). ``records`` holds the normalised records.
    """

    __tablename__ = "exposure_imports"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    kind: Mapped[str] = mapped_column(String(16), index=True)
    name: Mapped[str] = mapped_column(String(200))
    format: Mapped[str | None] = mapped_column(String(32), nullable=True)  # json | csv | httpx | nmap | dnsdumpster ...
    origin: Mapped[str | None] = mapped_column(String(32), nullable=True)  # upload | fetch
    filename: Mapped[str | None] = mapped_column(String(255), nullable=True)
    record_count: Mapped[int] = mapped_column(Integer, default=0)
    records: Mapped[list[Any]] = mapped_column(JSON, default=list)
    warnings: Mapped[list[Any]] = mapped_column(JSON, default=list)
    # Fetches: the IPs / CIDRs asked from the service (records only hold the addresses that had data)
    queried: Mapped[list[Any] | None] = mapped_column(JSON, nullable=True)
    created_by: Mapped[str | None] = mapped_column(String(200), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class ExposureNat(Base):
    """Destination NAT: a public address (and port, empty = every port) translated to a private one,
    typically a load balancer VIP behind the internet firewall."""

    __tablename__ = "exposure_nat"
    __table_args__ = (UniqueConstraint("public_ip", "public_port", name="uq_exposure_nat"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    public_ip: Mapped[str] = mapped_column(String(64), index=True)
    public_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    private_ip: Mapped[str] = mapped_column(String(64))
    private_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_by: Mapped[str | None] = mapped_column(String(200), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class ExposureVulnStatus(Base):
    """A known vulnerability (CVE from Shodan InternetDB) on a public address marked as solved or risk accepted,
    with who marked it and when. No row = open."""

    __tablename__ = "exposure_vuln_status"
    __table_args__ = (UniqueConstraint("ip", "cve", name="uq_exposure_vuln_status"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    ip: Mapped[str] = mapped_column(String(64), index=True)
    cve: Mapped[str] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(16))  # solved | risk_accepted
    note: Mapped[str | None] = mapped_column(Text, nullable=True)
    marked_by: Mapped[str | None] = mapped_column(String(200), nullable=True)
    marked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


# --------------------------------------------------------------------------- regions (data centres, clouds)
class Region(Base):
    """A data centre or private / public cloud region workloads run in (see analysis/regions.py).

    ``kind``: ``on-prem`` | ``private-cloud`` | ``public-cloud``. ``provider`` (azure, aws, gcp, vmware,
    openstack, ...) and ``location`` (swedencentral, eu-north-1, Helsinki DC1, ...) are free text.
    """

    __tablename__ = "regions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(200), unique=True, index=True)
    kind: Mapped[str] = mapped_column(String(32), default="on-prem")
    provider: Mapped[str | None] = mapped_column(String(64), nullable=True)
    location: Mapped[str | None] = mapped_column(String(200), nullable=True)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_by: Mapped[str | None] = mapped_column(String(200), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    ranges: Mapped[list[RegionRange]] = relationship(
        back_populates="region", cascade="all, delete-orphan", order_by="RegionRange.id"
    )


class RegionRange(Base):
    """An address range (private or public) of a region. The most specific range wins."""

    __tablename__ = "region_ranges"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    region_id: Mapped[int] = mapped_column(ForeignKey("regions.id", ondelete="CASCADE"), index=True)
    cidr: Mapped[str] = mapped_column(String(64), index=True)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)

    region: Mapped[Region] = relationship(back_populates="ranges")


# --------------------------------------------------------------------------- risk scoring
class VulnScan(Base):
    """One imported vulnerability scan (Tenable / Nessus, Qualys or generic CSV / JSON, see
    analysis/vuln_import.py). ``findings`` = [{ip, hostname, cve, cves, cvss, severity, port, protocol, title,
    plugin}]; used to weight risky crossings and host risk scores (analysis/risk.py)."""

    __tablename__ = "vuln_scans"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(200))
    format: Mapped[str] = mapped_column(String(16))  # tenable | qualys | generic
    filename: Mapped[str | None] = mapped_column(String(255), nullable=True)
    finding_count: Mapped[int] = mapped_column(Integer, default=0)
    host_count: Mapped[int] = mapped_column(Integer, default=0)
    findings: Mapped[list[Any]] = mapped_column(JSON, default=list)
    warnings: Mapped[list[Any]] = mapped_column(JSON, default=list)
    created_by: Mapped[str | None] = mapped_column(String(200), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class SummaryResult(Base):
    """The last calculated management summary of one target, and its background job (services/summary.py)."""

    __tablename__ = "summary_results"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    target: Mapped[str] = mapped_column(String(64), unique=True)  # none | plan:<id> | recommendation:<id>, @<environment>
    status: Mapped[str] = mapped_column(String(16), default="queued")  # queued | running | ok | failed
    token: Mapped[str | None] = mapped_column(String(32), nullable=True)  # the run that may store its result
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    heartbeat_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    error: Mapped[str | None] = mapped_column(String(500), nullable=True)
    # what the last run was calculated from: amounts of data and a hash of the requirements and the target
    data: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    config: Mapped[str | None] = mapped_column(String(64), nullable=True)
    result: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    calculated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    seconds: Mapped[float | None] = mapped_column(Float, nullable=True)
