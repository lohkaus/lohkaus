"""Input files: plain / gzip, globs, stdin, resumable reading with a state file.

State file (JSON) - one entry per log file *content*, not per path::

    {"version": 1, "files": [{"path": "/var/log/fw/pan.log", "dev": 2049, "inode": 1234,
                              "offset": 98765, "size": 98765, "fp": "<sha1>", "fplen": 1024,
                              "seen": 1766138401}]}

A file is recognised by the SHA-1 fingerprint of its first ``fplen`` (<= 1024)
bytes (of the decompressed content for ``.gz``), so:

* append      -> same fingerprint, read from ``offset``;
* truncation  -> size < offset, read from 0;
* rotation    -> the live path has a new fingerprint and is read from 0; the
  previous content is found again under its rotated name (``pan.log.1``,
  ``pan.log-20261219``, ``pan.log.1.gz`` ...) next to the live file and its unread
  tail is read first;
* a rotated file that is later compressed is not read twice.

Only complete lines are consumed from a plain file; a trailing partial line is
left for the next run.
"""

from __future__ import annotations

import glob
import gzip
import hashlib
import io
import json
import logging
import os
import sys
import tempfile
import time
from typing import Dict, Iterator, List, Optional

log = logging.getLogger("syslog_exporter")

FP_LEN = 1024
CHUNK = 1 << 20
PRUNE_AFTER = 30 * 86400


def _is_gzip(path: str) -> bool:
    if path.endswith(".gz"):
        return True
    try:
        with open(path, "rb") as fh:
            return fh.read(2) == b"\x1f\x8b"
    except OSError:
        return False


def _open(path: str):
    return gzip.open(path, "rb") if _is_gzip(path) else open(path, "rb")


def expand_inputs(patterns: List[str], quiet: bool = False) -> List[str]:
    """Expand globs; keep order, drop duplicates. '-' (stdin) is kept as is."""
    out: List[str] = []
    for pat in patterns:
        if pat == "-":
            out.append(pat)
            continue
        matches = sorted(glob.glob(pat)) if glob.has_magic(pat) else ([pat] if os.path.exists(pat) else [])
        if not matches and not quiet:
            log.warning("no file matches %s", pat)
        for m in matches:
            if os.path.isfile(m) and m not in out:
                out.append(m)
    return out


class StateStore:
    def __init__(self, path: Optional[str]):
        self.path = path
        self.entries: List[dict] = []
        if path and os.path.exists(path):
            try:
                with open(path, "r", encoding="utf-8") as fh:
                    data = json.load(fh)
                self.entries = [e for e in data.get("files", []) if e.get("fplen")]
            except (OSError, ValueError) as exc:
                log.warning("cannot read state file %s (%s); starting from the beginning", path, exc)

    def save(self) -> None:
        if not self.path:
            return
        now = time.time()
        self.entries = [e for e in self.entries if now - e.get("seen", now) < PRUNE_AFTER]
        directory = os.path.dirname(os.path.abspath(self.path))
        os.makedirs(directory, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=".state-", dir=directory)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump({"version": 1, "files": self.entries}, fh, indent=1)
        os.replace(tmp, self.path)

    def match(self, head: bytes, dev: int, ino: int) -> Optional[dict]:
        best = None
        hashes: Dict[int, str] = {}
        for e in self.entries:
            n = e["fplen"]
            if n > len(head):
                continue
            if n not in hashes:
                hashes[n] = hashlib.sha1(head[:n]).hexdigest()
            if hashes[n] != e["fp"]:
                continue
            if e.get("dev") == dev and e.get("inode") == ino:
                return e
            if best is None or e.get("offset", 0) > best.get("offset", 0):
                best = e
        return best

    def by_path(self, path: str) -> List[dict]:
        return [e for e in self.entries if e.get("path") == path]


class FileReader:
    """Reads lines from files, optionally resuming via a StateStore."""

    def __init__(self, state: Optional[StateStore] = None):
        self.state = state
        self.bytes_read = 0
        self.files_read = 0

    def _head(self, path: str) -> bytes:
        with _open(path) as fh:
            return fh.read(FP_LEN)

    def read_path(self, path: str, live: bool = True) -> Iterator[str]:
        if path == "-":
            yield from self._read_stream(sys.stdin.buffer, None, 0, consume_partial=True)
            return
        if self.state is not None and live:
            yield from self._rotated_siblings(path)
        yield from self._read_file(path, live=live)

    def read_all(self, paths: List[str]) -> Iterator[str]:
        for p in paths:
            yield from self.read_path(p)

    def skip_existing(self, paths: List[str]) -> None:
        """Mark the current content of plain files as read (``--from-end``)."""
        for path in paths:
            if path == "-" or _is_gzip(path):
                continue
            try:
                st = os.stat(path)
                head = self._head(path)
            except (OSError, EOFError):
                continue
            if not head:
                continue
            with open(path, "rb") as fh:
                data_end = st.st_size
                fh.seek(max(0, data_end - 65536))
                tail = fh.read()
            end = data_end - (len(tail) - tail.rfind(b"\n") - 1) if b"\n" in tail else 0
            entry = self.state.match(head, st.st_dev, st.st_ino)
            if entry is None:
                entry = {"fp": hashlib.sha1(head).hexdigest(), "fplen": len(head)}
                self.state.entries.append(entry)
            entry.update(path=path, dev=st.st_dev, inode=st.st_ino, offset=end, size=st.st_size,
                         seen=int(time.time()))

    # ------------------------------------------------------------------ internals
    def _read_file(self, path: str, live: bool) -> Iterator[str]:
        try:
            st = os.stat(path)
            head = self._head(path)
        except (OSError, EOFError) as exc:
            log.warning("cannot read %s: %s", path, exc)
            return
        is_gz = _is_gzip(path)
        entry = None
        offset = 0
        if self.state is not None and head:
            entry = self.state.match(head, st.st_dev, st.st_ino)
            if entry is not None:
                offset = entry.get("offset", 0)
                if not is_gz and st.st_size < offset:
                    log.info("%s was truncated; reading from the start", path)
                    offset = 0
        if not is_gz and offset == st.st_size:
            if entry is not None:
                entry.update(path=path, dev=st.st_dev, inode=st.st_ino, seen=int(time.time()))
            return
        self.files_read += 1
        consumed = offset
        with _open(path) as fh:
            for line, pos in self._read_stream(fh, path, offset, consume_partial=is_gz or not live):
                consumed = pos
                yield line
        if self.state is not None and head:
            if entry is None:
                entry = {"fp": hashlib.sha1(head).hexdigest(), "fplen": len(head)}
                self.state.entries.append(entry)
            entry.update(path=path, dev=st.st_dev, inode=st.st_ino, offset=consumed,
                         size=consumed if is_gz else st.st_size, seen=int(time.time()))

    def _read_stream(self, fh, path: Optional[str], offset: int, consume_partial: bool):
        if offset:
            fh.seek(offset)
        pos = offset
        buf = b""
        while True:
            chunk = fh.read(CHUNK)
            if not chunk:
                break
            self.bytes_read += len(chunk)
            buf += chunk
            lines = buf.split(b"\n")
            buf = lines.pop()
            for raw in lines:
                pos += len(raw) + 1
                text = raw.decode("utf-8", errors="replace")
                yield (text, pos) if path is not None else text
        if buf and consume_partial:
            pos += len(buf)
            text = buf.decode("utf-8", errors="replace")
            yield (text, pos) if path is not None else text

    def _rotated_siblings(self, path: str) -> Iterator[str]:
        """Finish the unread tail of the previous content of ``path`` if it was rotated away."""
        try:
            st = os.stat(path)
            head = self._head(path)
        except (OSError, EOFError):
            head, st = b"", None
        current = self.state.match(head, st.st_dev, st.st_ino) if head and st else None
        old = [e for e in self.state.by_path(path) if e is not current]
        if not old:
            return
        candidates = sorted(set(glob.glob(glob.escape(path) + "?*")) - {path})
        for e in old:
            for cand in candidates:
                try:
                    chead = self._head(cand)
                except (OSError, EOFError):
                    continue
                if len(chead) >= e["fplen"] and hashlib.sha1(chead[: e["fplen"]]).hexdigest() == e["fp"]:
                    log.info("%s was rotated; reading the rest of %s", path, cand)
                    yield from self._read_file(cand, live=False)
                    break
