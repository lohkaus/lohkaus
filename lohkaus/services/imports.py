"""Shared by the endpoint imports (server list and CMDB): ignored addresses, options and the preview."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable, Iterable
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


class FileRows:
    """The rows of an import file by IP address. An address can be on several rows: they are combined and later
    rows win, unless ``picks`` (ip -> row number) says which single row to use."""

    def __init__(self, picks: dict[str, int] | None = None):
        self.picks = picks or {}
        self.by_ip: dict[str, list[tuple[int, dict[str, Any]]]] = {}

    def add(self, ip: str, number: int, values: dict[str, Any]) -> None:
        self.by_ip.setdefault(ip, []).append((number, values))

    def check_picks(self) -> None:
        for ip, number in self.picks.items():
            if all(n != number for n, _ in self.by_ip.get(ip, [])):
                raise HTTPException(status_code=422, detail=f"rows: row {number} of the file does not have IP address {ip}")

    def uses(self, ip: str, number: int) -> bool:
        return self.picks.get(ip, number) == number

    def chosen(self, ip: str) -> list[dict[str, Any]]:
        return [values for n, values in self.by_ip[ip] if self.uses(ip, n)]

    @property
    def repeated_rows(self) -> int:
        """Rows with an address that an earlier row already has."""
        return len({n for rows in self.by_ip.values() for n, _ in rows[1:]})

    def repeated(self, ips: Iterable[str], describe: Callable[[str, dict[str, Any]], dict[str, Any]]) -> list[dict[str, Any]]:
        """``repeated`` of a dry run: the addresses in ``ips`` whose rows differ, with what each row would do."""
        return [{"ip": ip, "rows": [{"row": n, **describe(ip, values)} for n, values in self.by_ip[ip]]}
                for ip in ips if any(values != self.by_ip[ip][0][1] for _, values in self.by_ip[ip])]


async def read_upload(request: Request) -> tuple[str | None, bytes, set[str], dict[str, int]]:
    """(file name, content, IP addresses to skip, row to use by IP address) of an import request: multipart ``file``
    + ``skip`` + ``rows``, or the raw body."""
    skip: set[str] = set()
    picks: dict[str, int] = {}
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
        for item in str(form.get("rows") or "").split():
            ip, _, number = item.partition("=")
            try:
                picks[str(ipaddress.ip_address(ip))] = int(number)
            except ValueError as exc:
                raise HTTPException(status_code=422, detail=f"rows: expected IP=row number, got {item!r}") from exc
    else:
        data = await request.body()
    if not data.strip():
        raise HTTPException(status_code=422, detail="empty payload")
    return filename, data, skip, picks
