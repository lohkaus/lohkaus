"""Import existing firewall rulesets into a vendor-neutral rule model.

    from netflowviz.analysis.rulesets import parse_ruleset
    parsed = parse_ruleset(text, vendor="auto", device="fw-core-01")
    parsed.rules      # ordered Rule objects (see model.py)
    parsed.warnings   # unparseable lines / unresolved objects - parsing never raises on bad lines

Vendors: paloalto (set commands or XML export), fortigate, asa, iptables (iptables-save),
nftables (nft list ruleset).
"""

from __future__ import annotations

import re

from . import asa, fortigate, linux, paloalto
from .model import ANY, AddrSet, ParsedRuleset, Rule, Service

VENDORS = ("paloalto", "fortigate", "asa", "iptables", "nftables")
VENDOR_LABELS = {"paloalto": "Palo Alto PAN-OS", "fortigate": "FortiGate", "asa": "Cisco ASA",
                 "iptables": "iptables", "nftables": "nftables"}
VENDOR_ALIASES = {"pan-os": "paloalto", "panos": "paloalto", "palo-alto": "paloalto", "fortinet": "fortigate",
                  "cisco-asa": "asa", "cisco": "asa", "ftd": "asa", "nft": "nftables", "iptables-save": "iptables"}

__all__ = ["ANY", "AddrSet", "ParsedRuleset", "Rule", "Service", "VENDORS", "detect_vendor", "parse_ruleset"]


class RulesetError(ValueError):
    """The payload is not a ruleset of the requested / any supported vendor."""


def detect_vendor(text: str) -> str | None:
    head = text[:200_000]
    stripped = head.lstrip()
    if stripped.startswith("<") and re.search(r"<(config|rulebase|security|entry)\b", head):
        return "paloalto"
    if re.search(r"^\s*set\s+(?:(?:vsys|device-group)\s+\S+\s+)?(rulebase|pre-rulebase|post-rulebase|address|address-group|service-group)\s",
                 head, re.M):
        return "paloalto"
    if re.search(r"^\s*config\s+firewall\s+(policy|address|addrgrp|service)", head, re.M):
        return "fortigate"
    if re.search(r"^access-list\s+\S+\s+(line\s+\d+\s+)?(extended|remark)\s", head, re.M) or \
            re.search(r"^object(-group)?\s+(network|service)\s+\S+", head, re.M):
        return "asa"
    if re.search(r"^\s*table\s+(ip6?|inet|arp|bridge|netdev)?\s*\S+\s*\{", head, re.M) and "chain " in head:
        return "nftables"
    if re.search(r"^(\*filter|:(INPUT|FORWARD|OUTPUT)\s|-A\s+\S+|(sudo\s+)?ip6?tables\s+-[AIP])", head, re.M):
        return "iptables"
    return None


def normalize_vendor(vendor: str | None) -> str:
    v = (vendor or "auto").strip().lower()
    return VENDOR_ALIASES.get(v, v)


def parse_ruleset(text: str, vendor: str = "auto", device: str | None = None) -> ParsedRuleset:
    vendor = normalize_vendor(vendor)
    if vendor in ("", "auto"):
        detected = detect_vendor(text)
        if detected is None:
            raise RulesetError("could not detect the ruleset format; pass vendor= one of " + ", ".join(VENDORS))
        vendor = detected
    if vendor not in VENDORS:
        raise RulesetError(f"unknown vendor {vendor!r}; expected auto or one of {', '.join(VENDORS)}")
    try:
        if vendor == "paloalto":
            parsed = paloalto.parse(text, device)
        elif vendor == "fortigate":
            parsed = fortigate.parse(text, device)
        elif vendor == "asa":
            parsed = asa.parse(text, device)
        elif vendor == "iptables":
            parsed = linux.parse_iptables(text, device)
        else:
            parsed = linux.parse_nftables(text, device)
    except RulesetError:
        raise
    except Exception as exc:  # malformed XML etc. - never crash the caller with a traceback
        raise RulesetError(f"cannot parse {vendor} ruleset: {exc}") from exc
    # Keep warnings bounded.
    if len(parsed.warnings) > 500:
        extra = len(parsed.warnings) - 500
        parsed.warnings = parsed.warnings[:500] + [f"... {extra} more warnings"]
    return parsed
