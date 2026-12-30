"""Shared by the endpoint imports (server list and CMDB): ignored addresses, options and the preview."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable
from typing import Any

from fastapi import HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import IgnoredRange

# What inventories report for a server that has no address (powered off, DHCP failed). Always ignored.
BUILTIN_IGNORED: dict[str, str] = {
    "0.0.0.0/32": "No address",
    "169.254.0.0/16": "Link-local: the server got no address from DHCP",
}
MAX_EXAMPLES = 50


class IgnoredIps:
    """Addresses the endpoint imports leave out, and which ones this import met."""

    def __init__(self, db: Session):
        cidrs = [*BUILTIN_IGNORED, *db.scalars(select(IgnoredRange.cidr))]
        self._networks = [ipaddress.ip_network(c) for c in cidrs]
        self.count = 0
        self.examples: list[str] = []

    def split(self, ips: Iterable[str], name: str | None) -> list[str]:
        """The addresses to use; the ignored ones are counted."""
        keep = []
        for ip in ips:
            addr = ipaddress.ip_address(ip)
            if not any(addr in net for net in self._networks):
                keep.append(ip)
                continue
            self.count += 1
            if len(self.examples) < MAX_EXAMPLES:
                self.examples.append(f"{name}: {ip}" if name else ip)
        return keep

    def result(self) -> dict[str, Any]:
        return {"ignored_ips": self.count, "ignored_examples": self.examples}


def change(field: str, old: Any, new: Any) -> dict[str, Any]:
    return {"field": field, "old": old, "new": new}


def preview_items(updates: dict[str, list[dict]], creates: dict[str, list[dict]], names: dict[str, str | None]) -> list[dict]:
    """``changes`` of a dry run: one item per endpoint, updates first."""
    return [{"ip": ip, "name": names.get(ip), "action": action, "fields": fields}
            for action, group in (("update", updates), ("create", creates)) for ip, fields in group.items()]


async def read_upload(request: Request) -> tuple[str | None, bytes, set[str]]:
    """(file name, content, IP addresses to skip) of an import request: multipart ``file`` + ``skip``, or the raw body."""
    skip: set[str] = set()
    filename = None
    if request.headers.get("content-type", "").startswith("multipart/form-data"):
        form = await request.form()
        upload = form.get("file")
        if upload is None or isinstance(upload, str):
            raise HTTPException(status_code=422, detail="multipart field 'file' is required")
        filename, data = upload.filename, await upload.read()
        for ip in re.split(r"[\s,;]+", str(form.get("skip") or "")):
            if ip:
                try:
                    skip.add(str(ipaddress.ip_address(ip)))
                except ValueError as exc:
                    raise HTTPException(status_code=422, detail=f"skip: invalid IP address {ip!r}") from exc
    else:
        data = await request.body()
    if not data.strip():
        raise HTTPException(status_code=422, detail="empty payload")
    return filename, data, skip
