"""Export firewall rules as an Aerleon policy.

`Aerleon <https://github.com/aerleon/aerleon>`_ (formerly Capirca) generates device
configs for 30+ platforms (Cisco IOS / NX-OS / IOS XR, Juniper, Arista, Nokia, SONiC,
OpenConfig, GCP, NSX, PF, Windows ...) from one vendor-neutral policy. This module
turns the rule dicts of :mod:`netflowviz.analysis.firewall` into that policy, so the
long tail of platforms is covered by running ``aclgen`` on the export.

The export is a zip laid out the way ``aclgen`` expects by default::

    def/networks.yaml      one network token per subnet
    def/services.yaml      one service token per (protocol, port range)
    policies/<name>.yaml   one filter, a term per rule, default deny last
    README.txt             how to run aclgen

Aerleon itself is not needed to build the export; YAML is written here directly
(strings are JSON-quoted, which is valid YAML), so no new dependency is added.
"""

from __future__ import annotations

import io
import json
import re
import zipfile

from netflowviz.analysis.firewall import ANY, _icmp, _is_portproto

# Header line per Aerleon target (``targets: {<target>: <options>}``). The filter
# name is substituted for {name}. Users adjust these in the policy before aclgen.
TARGET_HEADERS: dict[str, str] = {
    "cisco": "{name} mixed",
    "ciscoxr": "{name} mixed",
    "cisconx": "{name} mixed",
    "ciscoasa": "{name}",
    "juniper": "{name} mixed",
    "juniperevo": "{name} inet",
    "arista": "{name} mixed",
    "nokiasrl": "{name} mixed",
    "sonic": "{name} mixed",
    "openconfig": "{name} mixed",
    "nsxt": "{name} mixed",
    "packetfilter": "{name} mixed",
    "nftables": "mixed FORWARD",
    "windows_advfirewall": "out inet",
}
DEFAULT_TARGETS = ("cisco", "juniper", "arista")


class AerleonExportError(ValueError):
    pass


def parse_targets(value: str | None) -> list[str]:
    """``"cisco,juniper"`` -> ``["cisco", "juniper"]``; empty = defaults."""
    targets = [t.strip().lower() for t in (value or "").split(",") if t.strip()]
    if not targets:
        return list(DEFAULT_TARGETS)
    unknown = [t for t in targets if t not in TARGET_HEADERS]
    if unknown:
        raise AerleonExportError(
            f"unknown Aerleon target(s) {', '.join(unknown)}; use any of {', '.join(TARGET_HEADERS)}"
        )
    return list(dict.fromkeys(targets))


def _token(text: str, prefix: str, used: dict[str, str], key: str) -> str:
    if key in used:
        return used[key]
    base = re.sub(r"[^A-Z0-9]+", "_", text.upper()).strip("_") or "X"
    if not base[0].isalpha():
        base = f"{prefix}_{base}"
    tok, i = base, 2
    taken = set(used.values())
    while tok in taken:
        tok, i = f"{base}_{i}", i + 1
    used[key] = tok
    return tok


def _term_name(text: str, taken: set[str]) -> str:
    base = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")[:60] or "term"
    name, i = base, 2
    while name in taken:
        name, i = f"{base}-{i}", i + 1
    taken.add(name)
    return name


def build_policy(rules: list[dict], name: str = "netflowviz", targets: list[str] | None = None) -> dict:
    """Return ``{"networks", "services", "policy"}`` as plain dicts (Aerleon's YAML schema)."""
    targets = targets or list(DEFAULT_TARGETS)
    filter_name = re.sub(r"[^A-Za-z0-9_-]+", "-", name).strip("-")[:60] or "netflowviz"
    net_tokens: dict[str, str] = {}
    svc_tokens: dict[str, str] = {}
    networks: dict[str, dict] = {}
    services: dict[str, list] = {}
    terms: list[dict] = []
    term_names: set[str] = set()

    def net(subnet: str, cidr: str) -> str | None:
        if not cidr or cidr == ANY:
            return None
        tok = _token(subnet, "NET", net_tokens, f"{subnet}|{cidr}")
        networks.setdefault(tok, {"values": [{"address": cidr, "comment": f"subnet {subnet}"}]})
        return tok

    for r in rules:
        term: dict = {"name": _term_name(r.get("name") or r.get("id") or "rule", term_names)}
        if r.get("comment"):
            term["comment"] = str(r["comment"])[:1000]
        src = net(r.get("src_subnet") or "", r.get("src_cidr") or ANY)
        dst = net(r.get("dst_subnet") or "", r.get("dst_cidr") or ANY)
        if src:
            term["source-address"] = src
        if dst:
            term["destination-address"] = dst
        proto = str(r.get("protocol") or ANY).lower()
        if proto != ANY:
            term["protocol"] = proto
        port = r.get("port")
        if _is_portproto(proto) and port is not None:
            end = r.get("port_end")
            prange = f"{port}-{end}" if end not in (None, port) else str(port)
            key = f"{proto}|{prange}"
            tok = _token(f"{proto}_{prange}", "SVC", svc_tokens, key)
            services.setdefault(tok, [{"port": prange, "protocol": proto}])
            term["destination-port"] = tok
        elif proto != ANY and not _icmp(proto) and not re.fullmatch(r"[a-z][a-z0-9-]*", proto):
            raise AerleonExportError(f"rule {term['name']}: protocol {proto!r} is not an Aerleon protocol name")
        term["action"] = "accept" if r.get("action") == "allow" else "deny"
        terms.append(term)

    header = {
        "comment": "Generated by netflowviz from observed flows. Review the targets and "
        "filter options for your devices before running aclgen.",
        "targets": {t: TARGET_HEADERS[t].format(name=filter_name) for t in targets},
    }
    return {
        "networks": {"networks": networks},
        "services": {"services": services},
        "policy": {"filters": [{"header": header, "terms": terms}]},
    }


# --- minimal YAML writer (dicts, lists, str, int, bool) ---------------------------


def _scalar(v) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, int):
        return str(v)
    return json.dumps(str(v), ensure_ascii=False)


def to_yaml(obj, indent: int = 0) -> str:
    pad = "  " * indent
    lines: list[str] = []
    if isinstance(obj, dict):
        if not obj:
            return pad + "{}\n"
        for k, v in obj.items():
            key = k if re.fullmatch(r"[A-Za-z0-9_.-]+", str(k)) else json.dumps(str(k))
            if isinstance(v, (dict, list)) and v:
                lines.append(f"{pad}{key}:\n" + to_yaml(v, indent + 1))
            elif isinstance(v, (dict, list)):
                lines.append(f"{pad}{key}: {'{}' if isinstance(v, dict) else '[]'}\n")
            else:
                lines.append(f"{pad}{key}: {_scalar(v)}\n")
    elif isinstance(obj, list):
        for item in obj:
            if isinstance(item, (dict, list)) and item:
                body = to_yaml(item, indent + 1)
                # put the first key on the dash line
                lines.append(f"{pad}- " + body[len(pad) + 2 :])
            else:
                lines.append(f"{pad}- {_scalar(item)}\n")
    else:
        lines.append(pad + _scalar(obj) + "\n")
    return "".join(lines)


README = """Aerleon policy generated by netflowviz
=====================================

policies/{file}.yaml   filter with one term per firewall rule (default deny last)
def/networks.yaml      network tokens (one per subnet)
def/services.yaml      service tokens (one per protocol / port range)

Targets in the header: {targets}
Adjust filter names, address families and directions for your devices, add or
remove targets (see https://github.com/aerleon/aerleon docs/reference/generators),
then generate the device configs:

    pip install aerleon
    aclgen --base_directory ./policies --definitions_directory ./def --output_directory ./out

Rules with an 'any' address were derived from traffic to or from external
addresses; review them before deployment.
"""


def render_zip(rules: list[dict], name: str = "netflowviz", targets: list[str] | None = None) -> bytes:
    targets = targets or list(DEFAULT_TARGETS)
    data = build_policy(rules, name, targets)
    file = re.sub(r"[^A-Za-z0-9_-]+", "-", name).strip("-") or "netflowviz"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("def/networks.yaml", to_yaml(data["networks"]))
        z.writestr("def/services.yaml", to_yaml(data["services"]))
        z.writestr(f"policies/{file}.yaml", to_yaml(data["policy"]))
        z.writestr("README.txt", README.format(file=file, targets=", ".join(targets)))
    return buf.getvalue()


__all__ = ["DEFAULT_TARGETS", "TARGET_HEADERS", "AerleonExportError", "build_policy", "parse_targets", "render_zip", "to_yaml"]
