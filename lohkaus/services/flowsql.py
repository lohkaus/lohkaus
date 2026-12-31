"""Add up flows in the database, by groups of addresses that the caller chooses.

The flow map shows applications, not addresses, and there are millions of flows. ``AddressGroups`` sends the group of
every address to the database as a temporary table, so that only the sums come back. The caller keeps deciding what a
group is (application, zone, hidden or not...), with the effective values it already has in memory.
"""

from __future__ import annotations

import json
from collections import defaultdict
from collections.abc import Iterable, Sequence
from typing import Any

from sqlalchemy import Column, Integer, MetaData, Select, String, Table, UnicodeText, and_, bindparam, func, select, text
from sqlalchemy.orm import Session

from ..dbcompat import dialect_name
from ..models import Endpoint, Flow


def flow_only_ips(db: Session) -> list[str]:
    """Addresses in flows that are not in the inventory (deleted endpoints)."""
    known = select(Endpoint.id)
    return sorted({ip for col in (Flow.src_ip, Flow.dst_ip)
                   for ip in db.scalars(select(col).where(~known.where(Endpoint.ip == col).exists()).distinct())})


class AddressGroups:
    """Temporary table with integers per address, e.g. ``AddressGroups(db, ["cls", "node"], [("10.0.0.1", 1, 1)])``.
    Flows of addresses that are not in it are left out. Call ``drop`` when done."""

    def __init__(self, db: Session, columns: Sequence[str], rows: Iterable[tuple[Any, ...]]) -> None:
        self.db, self.names = db, list(columns)
        self.mssql = dialect_name(db) == "mssql"
        self._tables: set[str] = set()
        table = self._create("flow_groups", [Column("ip", String(64, collation="DATABASE_DEFAULT" if self.mssql else None), primary_key=True),
                                                *(Column(c, Integer, nullable=False) for c in self.names)], rows)
        self.src, self.dst = table.alias("s"), table.alias("d")

    def _create(self, name: str, columns: list[Column], rows: Iterable[tuple[Any, ...]]) -> Table:
        table = Table(f"#{name}" if self.mssql else name, MetaData(), *columns, prefixes=[] if self.mssql else ["TEMPORARY"])
        conn = self.db.connection()
        self._drop(table.name)  # left over when an error ended the last use
        table.create(conn, checkfirst=False)
        self._tables.add(table.name)
        names = [c.name for c in table.columns]
        rows = list(rows)
        if self.mssql and rows:  # one parameter instead of a round trip per part
            shape = ", ".join(f"{c.name} {'varchar(64)' if isinstance(c.type, String) else 'int'} '$[{i}]'" for i, c in enumerate(table.columns))
            conn.execute(text(f"INSERT INTO {table.name} ({', '.join(names)}) SELECT {', '.join(names)} FROM OPENJSON(:rows) WITH ({shape})")
                         .bindparams(bindparam("rows", json.dumps(rows), type_=UnicodeText())))
        elif rows:
            conn.execute(table.insert(), [dict(zip(names, r)) for r in rows])
        return table

    def drop(self) -> None:
        for name in self._tables:
            self._drop(name)

    def _drop(self, name: str) -> None:
        self.db.execute(text(f"DROP TABLE IF EXISTS {'temp.' if dialect_name(self.db) == 'sqlite' else ''}{name}"))

    def _join(self, stmt: Select) -> Select:
        return stmt.select_from(Flow).join(self.src, self.src.c.ip == Flow.src_ip).join(self.dst, self.dst.c.ip == Flow.dst_ip)

    def sums(self, column: str, where: Sequence[Any] = ()) -> list[tuple[int, int, str, int]]:
        """(source group, destination group, action, number of flows)."""
        key = (self.src.c[column], self.dst.c[column], Flow.action)
        return [tuple(r) for r in self.db.execute(self._join(select(*key, func.count())).where(*where).group_by(*key))]

    def pairs(self, column: str, where: Sequence[Any] = ()) -> dict[tuple[int, int], int]:
        """(source group, destination group) -> number of address pairs with flows."""
        s, d = self.src.c[column], self.dst.c[column]
        q = self._join(select(s.label("s"), d.label("d"))).where(*where).group_by(s, d, Flow.src_ip, Flow.dst_ip).subquery()
        return {(a, b): n for a, b, n in self.db.execute(select(q.c.s, q.c.d, func.count()).group_by(q.c.s, q.c.d))}

    def addresses(self, column: str, group: int, where: Sequence[Any] = ()) -> list[str]:
        """The addresses of ``group`` that are in any flow."""
        out: set[str] = set()
        for own, col, other, far in ((self.src, Flow.src_ip, self.dst, Flow.dst_ip), (self.dst, Flow.dst_ip, self.src, Flow.src_ip)):
            flow = select(Flow.id).join(other, other.c.ip == far).where(col == own.c.ip, *where).correlate(own).exists()
            out.update(self.db.scalars(select(own.c.ip).where(own.c[column] == group, flow)))
        return sorted(out)

    def top_services(self, column: str, limit: int, where: Sequence[Any] = (),
                     pairs: Iterable[tuple[int, int]] | None = None) -> dict[tuple[int, int], list[tuple[str, int, int]]]:
        """(source group, destination group) -> its ``limit`` biggest services (protocol, port, number of flows)."""
        s, d = self.src.c[column], self.dst.c[column]
        stmt = self._join(select(s.label("s"), d.label("d"), Flow.protocol, Flow.dst_port, func.count().label("n"))).where(*where)
        if pairs is not None:
            wanted = self._create("flow_pairs", [Column("s", Integer, primary_key=True, autoincrement=False),
                                                 Column("d", Integer, primary_key=True, autoincrement=False)], pairs)
            stmt = stmt.join(wanted, and_(wanted.c.s == s, wanted.c.d == d))
        q = stmt.group_by(s, d, Flow.protocol, Flow.dst_port).subquery()
        nr = func.row_number().over(partition_by=(q.c.s, q.c.d), order_by=(q.c.n.desc(), q.c.protocol, q.c.dst_port)).label("nr")
        top = select(q, nr).subquery()
        out: dict[tuple[int, int], list[tuple[str, int, int]]] = defaultdict(list)
        for a, b, proto, port, n in self.db.execute(select(top.c.s, top.c.d, top.c.protocol, top.c.dst_port, top.c.n).where(top.c.nr <= limit)):
            out[(a, b)].append((proto, port, n))
        for services in out.values():
            services.sort(key=lambda sv: (-sv[2], sv[0], sv[1]))
        return out
