"""Import load balancer / reverse proxy configurations into a vendor-neutral model.

    from netflowviz.analysis.loadbalancers import parse_lb
    parsed = parse_lb(text, vendor="auto")
    parsed.virtual_servers   # VIPs, ports, host names, content switching routes, default pools
    parsed.pools             # backend members
    parsed.dns               # explicit name -> address records

Vendors: netscaler (Citrix NetScaler / ADC ns.conf), f5 (BIG-IP bigip.conf, iControl REST JSON, AS3),
avi (VMware NSX Advanced Load Balancer JSON), azure (Load Balancer, Application Gateway, Front Door).
"""

from __future__ import annotations

from ..rulesets.nsx import load_documents
from . import avi, azure, f5, netscaler
from .model import DnsName, Member, ParsedLb, Pool, Route, VirtualServer

VENDORS = ("netscaler", "f5", "avi", "azure")
VENDOR_LABELS = {"netscaler": "Citrix NetScaler", "f5": "F5 BIG-IP", "avi": "NSX ALB (Avi)",
                 "azure": "Azure LB / App Gateway / Front Door"}
VENDOR_ALIASES = {"citrix": "netscaler", "adc": "netscaler", "citrix-adc": "netscaler", "ns": "netscaler",
                  "bigip": "f5", "big-ip": "f5", "ltm": "f5", "as3": "f5", "nsx-alb": "avi", "nsxalb": "avi",
                  "nsx-advanced-load-balancer": "avi", "avi-networks": "avi", "alb": "avi",
                  "azure-lb": "azure", "application-gateway": "azure", "appgw": "azure", "front-door": "azure",
                  "frontdoor": "azure"}

__all__ = ["DnsName", "LbError", "Member", "ParsedLb", "Pool", "Route", "VENDORS", "VENDOR_LABELS", "VirtualServer",
           "detect_vendor", "normalize_vendor", "parse_lb"]


class LbError(ValueError):
    """The payload is not a load balancer configuration of the requested / any supported vendor."""


def _docs(text: str):
    if text.lstrip()[:1] not in ("{", "["):
        return None
    try:
        return load_documents(text)
    except (ValueError, RecursionError):
        return None


def detect_vendor(text: str, docs=None) -> str | None:
    head = text[:300_000]
    if head.lstrip()[:1] in ("{", "["):
        docs = docs if docs is not None else _docs(text)
        if docs is None:
            return None
        if azure.is_azure_lb(head):
            return "azure"
        if avi.is_avi(docs):
            return "avi"
        if f5.is_icontrol(docs) or f5.is_as3(docs):
            return "f5"
        return None
    if netscaler.is_netscaler(head):
        return "netscaler"
    if f5.is_tmsh(head):
        return "f5"
    return None


def normalize_vendor(vendor: str | None) -> str:
    v = (vendor or "auto").strip().lower()
    return VENDOR_ALIASES.get(v, v)


def parse_lb(text: str, vendor: str = "auto", device: str | None = None) -> ParsedLb:
    vendor = normalize_vendor(vendor)
    docs = _docs(text)
    if vendor in ("", "auto"):
        detected = detect_vendor(text, docs)
        if detected is None:
            raise LbError("could not detect the configuration format; pass vendor= one of " + ", ".join(VENDORS))
        vendor = detected
    if vendor not in VENDORS:
        raise LbError(f"unknown vendor {vendor!r}; expected auto or one of {', '.join(VENDORS)}")
    try:
        if vendor == "netscaler":
            parsed = netscaler.parse(text, device)
        elif vendor == "f5":
            parsed = f5.parse(text, device, docs=docs)
        else:
            if docs is None:
                raise LbError(f"{VENDOR_LABELS[vendor]} configuration must be JSON")
            parsed = (avi if vendor == "avi" else azure).parse(text, device, docs=docs)
    except LbError:
        raise
    except Exception as exc:  # never crash the caller with a traceback on malformed input
        raise LbError(f"cannot parse {vendor} configuration: {exc}") from exc
    if len(parsed.warnings) > 500:
        extra = len(parsed.warnings) - 500
        parsed.warnings = parsed.warnings[:500] + [f"... {extra} more warnings"]
    return parsed
