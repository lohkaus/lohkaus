"""Flow files as they are uploaded: one or many, plain or gzip, canonical records or raw NSX logs."""

from __future__ import annotations

import gzip
import zlib
from collections.abc import Iterable, Iterator
from functools import partial
from io import SEEK_END
from itertools import chain
from typing import Any, BinaryIO

from ..schemas import ImportResult
from .formats import FormatError, _ParseError, detect_format, parse_records
from .nsxlogs import NsxLog, is_aria_event

FlowFile = tuple[str | None, BinaryIO]  # name, content
HEAD = 65536
MAX_LINE = 4 * 1024 * 1024
MAX_UNPACKED = 1024 * 1024 * 1024  # canonical files are parsed in memory
_GZIP_ERRORS = (OSError, EOFError, zlib.error)


def _is_gzip(f: BinaryIO) -> bool:
    f.seek(0)
    magic = f.read(2)
    f.seek(0)
    return magic == b"\x1f\x8b"


def _open(f: BinaryIO) -> BinaryIO:
    return gzip.GzipFile(fileobj=f, mode="rb") if _is_gzip(f) else f  # type: ignore[return-value]


def _read(name: str | None, f: BinaryIO) -> bytes:
    if not _is_gzip(f):  # leaves f at the start
        return f.read()
    try:
        data = _open(f).read(MAX_UNPACKED + 1)
    except _GZIP_ERRORS as exc:
        raise FormatError(f"{name or 'file'}: cannot unpack: {exc}") from exc
    if len(data) > MAX_UNPACKED:
        raise FormatError(f"{name or 'file'}: more than {MAX_UNPACKED // 1024 ** 2} MB unpacked, split the file")
    return data


class FlowFiles:
    """``records`` of all files, in the format of the first file that has content. For NSX logs :meth:`report` adds
    the line counts, once ``records`` has been read. Raises :class:`FormatError`."""

    def __init__(self, files: list[FlowFile], fmt: str | None = None):
        self.files = files
        if not any(f.seek(0, SEEK_END) for _, f in files):
            raise FormatError("empty payload")
        self.format = fmt or self._detect()
        self.log = NsxLog() if self.format == "nsx" else None
        self.records: Iterable[Any]
        if self.log:
            self.records = self._nsx_records(self.log)
        else:
            self.records = chain.from_iterable([parse_records(_read(*f), self.format) for f in files])

    def _detect(self) -> str:
        packed = False
        for name, f in self.files:
            packed = _is_gzip(f) or packed
            try:
                head = _open(f).read(HEAD).lstrip(b"\xef\xbb\xbf \t\r\n")
            except _GZIP_ERRORS:
                continue
            if not head:
                continue
            if head.startswith(b"{") and is_aria_event(head.split(b"\n", 1)[0]):
                return "nsx"
            return detect_format(name.lower().removesuffix(".gz") if name else None, head)
        if packed:  # log exports have an (empty) file for quiet minutes too
            return "nsx"
        raise FormatError("empty payload")

    def _nsx_records(self, log: NsxLog) -> Iterator[Any]:
        for name, f in self.files:
            try:
                yield from log.add(iter(partial(_open(f).readline, MAX_LINE), b""))
            except _GZIP_ERRORS as exc:  # keep what was read before the damage
                yield _ParseError(f"{name or 'file'}: cannot unpack: {exc}")
        yield from log.flush()

    def report(self, result: ImportResult) -> ImportResult:
        if self.log:
            result.files = len(self.files)
            result.log_lines, result.skipped_lines = self.log.lines, self.log.skipped
            result.skipped_examples = self.log.examples
        return result
