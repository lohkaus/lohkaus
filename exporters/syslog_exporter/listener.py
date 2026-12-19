"""Minimal built-in syslog receiver (UDP and TCP; TCP supports newline and RFC 6587 octet-counting framing)."""

from __future__ import annotations

import logging
import queue
import socketserver
import threading
from datetime import datetime, timezone
from typing import List, Optional, Tuple

log = logging.getLogger("syslog_exporter")

MAX_MSG = 64 * 1024


def _stamp(line: str, client) -> str:
    """Prefix receive time + sender IP, like a syslog server's file template.

    The envelope parser then uses the sender IP as device when the message has no
    host of its own, and the (zoned) receive time when the device time has no zone.
    """
    now = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
    return "%s %s %s" % (now, client[0] if client else "-", line)


class _UDPHandler(socketserver.BaseRequestHandler):
    def handle(self):
        data = self.request[0]
        for line in data.decode("utf-8", errors="replace").splitlines():
            if line.strip():
                self.server.lines.put(_stamp(line, self.client_address))


class _TCPHandler(socketserver.StreamRequestHandler):
    def handle(self):
        buf = b""
        sock = self.request
        while True:
            try:
                chunk = sock.recv(65536)
            except OSError:
                break
            if not chunk:
                break
            buf += chunk
            buf = self._drain(buf)
            if len(buf) > MAX_MSG * 4:
                buf = b""
        if buf.strip():
            self.server.lines.put(_stamp(buf.decode("utf-8", errors="replace").strip(), self.client_address))

    def _drain(self, buf: bytes) -> bytes:
        while buf:
            # RFC 6587 octet counting: "<len> <msg>"
            space = buf.find(b" ")
            if 0 < space <= 6 and buf[:space].isdigit() and buf[space + 1:space + 2] == b"<":
                n = int(buf[:space])
                if len(buf) < space + 1 + n:
                    return buf
                msg = buf[space + 1:space + 1 + n]
                buf = buf[space + 1 + n:]
            else:
                nl = buf.find(b"\n")
                if nl < 0:
                    return buf
                msg, buf = buf[:nl], buf[nl + 1:]
            text = msg.decode("utf-8", errors="replace").strip("\r\n\x00 ")
            if text:
                self.server.lines.put(_stamp(text, self.client_address))
        return buf


class _ThreadingUDP(socketserver.ThreadingUDPServer):
    allow_reuse_address = True
    daemon_threads = True


class _ThreadingTCP(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


class SyslogListener:
    def __init__(self, host: str = "0.0.0.0", udp_port: Optional[int] = None, tcp_port: Optional[int] = None):
        self.lines: "queue.Queue[str]" = queue.Queue(maxsize=1000000)
        self.servers: List[socketserver.BaseServer] = []
        self.threads: List[threading.Thread] = []
        if udp_port is not None:
            srv = _ThreadingUDP((host, udp_port), _UDPHandler)
            srv.lines = self.lines
            self.servers.append(srv)
        if tcp_port is not None:
            srv = _ThreadingTCP((host, tcp_port), _TCPHandler)
            srv.lines = self.lines
            self.servers.append(srv)

    @property
    def addresses(self) -> List[Tuple[str, Tuple[str, int]]]:
        return [("udp" if isinstance(s, socketserver.UDPServer) else "tcp", s.server_address) for s in self.servers]

    def start(self) -> None:
        for srv in self.servers:
            t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.2}, daemon=True)
            t.start()
            self.threads.append(t)
        for proto, addr in self.addresses:
            log.info("listening for syslog on %s %s:%s", proto, addr[0], addr[1])

    def stop(self) -> None:
        for srv in self.servers:
            srv.shutdown()
            srv.server_close()

    def get_lines(self, timeout: float) -> List[str]:
        out = []
        try:
            out.append(self.lines.get(timeout=timeout))
            while True:
                out.append(self.lines.get_nowait())
        except queue.Empty:
            pass
        return out
