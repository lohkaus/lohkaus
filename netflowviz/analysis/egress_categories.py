"""Destination categories for the egress view: a built-in catalogue plus admin-defined entries.

A pattern is a domain (``example.com``: the domain and every subdomain), ``*.example.com``
(subdomains only), an exact FQDN, or an IP / CIDR (for destinations without a name; custom
entries only). Custom entries beat the built-in catalogue; within each, the most specific
pattern wins (a CIDR with the longest prefix, a name with the most labels).

The catalogue is deliberately small and conservative: well-known services whose domains rarely
change. Anything else is ``uncategorized`` until an admin adds it.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Iterable

from ..services.fqdn import clean_fqdn

UNCATEGORIZED = "uncategorized"
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")

BUILTIN: dict[str, list[str]] = {
    "microsoft-365": ["office365.com", "office.com", "office.net", "microsoftonline.com", "sharepoint.com",
                      "outlook.com", "teams.microsoft.com", "lync.com", "onmicrosoft.com", "live.com",
                      "msftauth.net", "msauth.net"],
    "google-workspace": ["google.com", "gmail.com", "googleusercontent.com", "gstatic.com", "youtube.com"],
    "cloud-provider": ["amazonaws.com", "aws.amazon.com", "azure.com", "windows.net", "azurewebsites.net",
                       "googleapis.com", "cloud.google.com", "oraclecloud.com", "digitaloceanspaces.com"],
    "os-updates": ["windowsupdate.com", "update.microsoft.com", "delivery.mp.microsoft.com", "ubuntu.com",
                   "canonical.com", "debian.org", "redhat.com", "fedoraproject.org", "centos.org",
                   "rockylinux.org", "suse.com"],
    "code-repository": ["github.com", "githubusercontent.com", "gitlab.com", "bitbucket.org"],
    "package-registry": ["npmjs.org", "npmjs.com", "yarnpkg.com", "pypi.org", "pythonhosted.org",
                         "rubygems.org", "crates.io", "maven.org", "nuget.org", "docker.io", "docker.com",
                         "ghcr.io", "quay.io", "golang.org", "packagist.org"],
    "collaboration": ["slack.com", "zoom.us", "atlassian.net", "atlassian.com", "webex.com", "salesforce.com",
                      "notion.so", "miro.com"],
    "payments": ["stripe.com", "paypal.com", "adyen.com", "braintreegateway.com", "klarna.com",
                 "checkout.com"],
    "analytics-ads": ["google-analytics.com", "googletagmanager.com", "doubleclick.net", "googlesyndication.com",
                      "facebook.net", "hotjar.com", "segment.io", "mixpanel.com"],
    "cdn": ["jsdelivr.net", "cloudflare.com", "cloudfront.net", "akamaized.net", "akamaiedge.net",
            "akamaihd.net", "fastly.net", "azureedge.net", "unpkg.com", "cdnjs.cloudflare.com"],
    "pki-certificates": ["digicert.com", "letsencrypt.org", "lencr.org", "sectigo.com", "globalsign.com",
                         "pki.goog", "entrust.net", "identrust.com"],
    "monitoring": ["pagerduty.com", "datadoghq.com", "datadoghq.eu", "grafana.com", "grafana.net",
                   "newrelic.com", "sentry.io", "opsgenie.com"],
    "time-sync": ["pool.ntp.org", "time.windows.com", "time.google.com", "time.cloudflare.com", "time.apple.com"],
    "file-sharing": ["dropbox.com", "wetransfer.com", "we.tl", "mega.nz", "mediafire.com", "box.com",
                     "sendspace.com", "file.io"],
    "paste-sites": ["pastebin.com", "paste.ee", "hastebin.com", "ghostbin.com", "rentry.co"],
    "social-media": ["facebook.com", "instagram.com", "twitter.com", "x.com", "linkedin.com", "tiktok.com",
                     "reddit.com"],
}


def clean_name(value: object) -> str:
    name = str(value or "").strip().lower().replace(" ", "-")
    if not NAME_RE.match(name):
        raise ValueError(f"invalid category name {value!r} (letters, digits, . _ -)")
    if name == UNCATEGORIZED:
        raise ValueError(f"{UNCATEGORIZED!r} is reserved")
    return name


def clean_category_pattern(value: object) -> str:
    """Domain, ``*.domain``, FQDN or IP / CIDR. Raises ValueError."""
    text = str(value or "").strip().lower().rstrip(".")
    if text.startswith("*."):
        base = clean_fqdn(text[2:])
        if base:
            return "*." + base
    else:
        name = clean_fqdn(text)
        if name:
            return name
        try:
            return str(ipaddress.ip_network(text, strict=False))
        except ValueError:
            pass
    raise ValueError(f"invalid category pattern {value!r} (example.com, *.example.com or an IP / CIDR)")


def _name_match(pattern: str, fqdn: str) -> int:
    """Specificity (labels) when the name matches, else 0."""
    if pattern.startswith("*."):
        base = pattern[2:]
        return base.count(".") + 1 if fqdn.endswith("." + base) else 0
    return pattern.count(".") + 1 if fqdn == pattern or fqdn.endswith("." + pattern) else 0


class Categorizer:
    def __init__(self, custom: Iterable[dict] = (), builtin: dict[str, list[str]] | None = None):
        self.layers: list[list[tuple[str, str]]] = []
        self.nets: list[tuple[ipaddress._BaseNetwork, str]] = []
        names: list[tuple[str, str]] = []
        for c in custom:
            try:
                self.nets.append((ipaddress.ip_network(c["pattern"], strict=False), c["name"]))
            except ValueError:
                names.append((c["pattern"], c["name"]))
        self.nets.sort(key=lambda x: -x[0].prefixlen)
        self.layers.append(names)
        self.layers.append([(p, cat) for cat, pats in (BUILTIN if builtin is None else builtin).items() for p in pats])
        self.custom_names = sorted({c["name"] for c in custom})
        self._cache: dict[tuple, tuple[str, str]] = {}

    def categorize(self, fqdn: str | None, ip: str | None = None) -> tuple[str, str | None]:
        """(category, origin): origin ``custom`` | ``builtin`` | None (uncategorized)."""
        key = (fqdn, ip if not fqdn else None)
        hit = self._cache.get(key)
        if hit is not None:
            return hit
        result: tuple[str, str | None] = (UNCATEGORIZED, None)
        if fqdn:
            for origin, layer in zip(("custom", "builtin"), self.layers):
                best = max(((_name_match(p, fqdn), cat) for p, cat in layer), default=(0, None))
                if best[0]:
                    result = (best[1], origin)
                    break
        if result[1] is None and ip:
            try:
                addr = ipaddress.ip_address(ip)
                for net, cat in self.nets:
                    if addr.version == net.version and addr in net:
                        result = (cat, "custom")
                        break
            except ValueError:
                pass
        self._cache[key] = result
        return result

    def all_names(self) -> list[str]:
        return sorted(set(BUILTIN) | set(self.custom_names))


def expand(category: str, custom: Iterable[dict]) -> list[str]:
    """Allowlist patterns that cover a category, for firewall export (custom + built-in)."""
    out: list[str] = []
    for c in custom:
        if c["name"] == category and c["pattern"] not in out:
            out.append(c["pattern"])
    for p in BUILTIN.get(category, []):
        out += [x for x in (p, "*." + p) if x not in out]
    # a domain pattern ("example.com") means domain + subdomains: add the wildcard form for custom ones too
    for p in list(out):
        if not p.startswith("*.") and clean_fqdn(p) == p and "*." + p not in out:
            out.append("*." + p)
    return out
