#!/usr/bin/env python3
#
# SPDX-License-Identifier: LGPL-3.0-only
#
# Copyright (C) 2026 Corey Pennycuff
#
# This file is part of Ghoti.io HTTP Server.
#
# Ghoti.io HTTP Server is free software: you can redistribute it and/or modify
# it under the terms of the GNU Lesser General Public License version 3 as
# published by the Free Software Foundation.
#
"""A crowd: one process that opens many connections to the measuring server
from many addresses, and holds them.

    crowd.py --port P --tls-port P KIND=COUNT...

The kinds, opened in the order given:

  h1       idle HTTP/1.1 in the clear, after one request and its response
  h1-tls   the same over TLS 1.3
  h2-tls   idle HTTP/2 over TLS 1.3, after one request and its response
  reader   asks for a large body in the clear and reads none of it
  upload   sends content in the clear that the server never consumes
  grown    uploads content that the server does consume, in bursts, for which
           the kernel gives the server a large receive buffer; then asks for a
           large body, reads none of it, and fills that buffer

Each connection comes from an address of 127.0.0.0/8 that has at most
PER_ADDRESS of them, so that no cap on one client's connections is met. A few
are in progress at a time, and one that the server turns away is counted and
not tried again. When every one is settled it writes a line of JSON:

  {KIND: {"asked", "held", "refused", "answered"}}

`refused`: closed or reset before it had what its kind waits for. `answered`:
turned away by a response (a 503, or in HTTP/2 a stream refused); an HTTP/2
connection that was answered so is still open, and is held as well. Then it
holds what it has until it gets SIGTERM, and writes the line again with `held`
what is still open.
"""

import json
import re
import select
import signal
import socket
import ssl
import sys
import time

PER_ADDRESS = 200
IN_PROGRESS = 100
# One that is not settled in this long is a defect of the harness or a hang of
# the server, and either is an error.
PATIENCE = 60
# An upload is held when it has gone this long with nothing it can send and no
# answer: nothing else tells that the server has stopped reading it.
QUIET = 0.5
NAME = "toy.test"
BODY = 1 << 30
# What a reader's socket takes before it says no more, and what an upload
# sends: past what the server keeps unread for a request, so that the server
# has stopped reading.
READER_WINDOW = 4096
UPLOAD = 512 * 1024
# A `grown` one's: how many requests of how much content, and the pause after
# each burst. The kernel takes it for the path's round trip, and sizes the
# receive buffer for what was read in one.
ROUNDS, CONTENT, GAP = 24, 8 << 20, 0.05
BURST = 1 << 20
PIECE = bytes(1 << 18)

KINDS = ("h1", "h1-tls", "h2-tls", "reader", "upload", "grown")


def frame(kind, flags, stream, payload=b""):
    return (len(payload).to_bytes(3, "big") + bytes((kind, flags))
            + stream.to_bytes(4, "big") + payload)


def h2_request(authority):
    """The preface, SETTINGS and one GET / (RFC 9113 sections 3.4 and 8.3; RFC
    7541 appendix A for the indexes: 2 GET, 7 https, 4 `/`, 1 :authority)."""
    block = b"\x82\x87\x84\x41" + bytes((len(authority),)) + authority
    return (b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + frame(4, 0, 0)
            + frame(1, 0x5, 1, block))


class Conn:
    """One connection. `state` is None until it is settled, and then `held`,
    `refused` or `answered`."""

    def __init__(self, kind, number, ports, contexts):
        self.kind, self.state, self.open = kind, None, True
        self.answered = False
        self.got = b""
        self.tls = contexts.get(kind)
        port = ports[self.tls is not None]
        self.shaking = self.tls is not None
        self.out = self.request(port)
        host = number // PER_ADDRESS + 1
        self.sock = socket.socket()
        self.sock.setblocking(False)
        if kind in ("reader", "grown"):
            self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF,
                                 READER_WINDOW)
        self.sock.bind(("127.%d.%d.%d" % (
            1 + (host >> 16), host >> 8 & 255, host & 255), 0))
        self.sock.connect_ex(("127.0.0.1", port))
        self.quiet = None  # Since when an upload has had no more to do.
        self.rounds, self.body, self.again = ROUNDS, 0, None
        self.since = time.monotonic()

    def request(self, port):
        host = "%s:%d" % (NAME, port)
        if self.kind == "h2-tls":
            return h2_request(host.encode())
        first = {"reader": "GET /bytes/%d" % BODY,
                 "upload": "POST /hold"}.get(self.kind, "GET /")
        head = "%s HTTP/1.1\r\nHost: %s\r\n" % (first, host)
        if self.kind == "upload":
            return ("%sContent-Length: %d\r\n\r\n" % (head, 2 * UPLOAD)
                    ).encode() + bytes(UPLOAD)
        return (head + "\r\n").encode()

    def settle(self, state):
        self.state = state

    def step(self):
        """Goes on until the socket would block; what it now waits for."""
        if self.kind == "grown":
            return self.grow()
        try:
            if self.shaking:
                if not isinstance(self.sock, ssl.SSLSocket):
                    self.sock = self.tls.wrap_socket(
                        self.sock, do_handshake_on_connect=False,
                        server_hostname=NAME)
                self.sock.do_handshake()
                self.shaking = False
                if self.sock.version() != "TLSv1.3":
                    raise SystemExit("crowd: %s, not TLS 1.3"
                                     % self.sock.version())
            while self.out:
                self.out = self.out[self.sock.send(self.out[:65536]):]
            if self.kind == "reader":
                return self.peeked()
            self.read()
        except (BlockingIOError, ssl.SSLWantReadError):
            if self.shaking or not self.out:
                self.quiet = time.monotonic()
                return select.EPOLLIN
            # The socket takes no more. An upload that is refused is answered
            # before the server takes all of it, so an answer is looked for.
            self.quiet = time.monotonic()
            self.look()
            return select.EPOLLIN | select.EPOLLOUT
        except ssl.SSLWantWriteError:
            return select.EPOLLIN | select.EPOLLOUT
        except OSError:
            self.lost()
        return select.EPOLLIN

    def grow(self):
        """A burst, and then a pause. The last request is for a body; what is
        sent after it is never read, and when no more goes it is held."""
        self.again = None
        sent = 0
        try:
            while sent < BURST or not self.rounds:
                if not self.out and not self.body and self.rounds:
                    self.rounds -= 1
                    self.body = CONTENT
                    self.out = (b"POST /sink HTTP/1.1\r\nHost: toy.test\r\n"
                                b"Content-Length: %d\r\n\r\n" % CONTENT)
                    if not self.rounds:
                        self.body = 1 << 62  # The rest: until no more goes.
                        self.out = (b"GET /bytes/%d HTTP/1.1\r\n"
                                    b"Host: toy.test\r\n\r\n" % BODY)
                if self.out:
                    self.out = self.out[self.sock.send(self.out):]
                    continue
                n = self.sock.send(memoryview(PIECE)[:self.body])
                self.body -= n
                sent += n
        except BlockingIOError:
            pass
        except OSError:
            self.lost()
            return 0
        now = time.monotonic()
        if self.rounds or sent or self.quiet is None:
            self.quiet = now
            self.since = max(self.since, now - PATIENCE / 2)
        if self.rounds:
            # The small answers, or a refusal.
            try:
                data = self.sock.recv(4096)
            except BlockingIOError:
                data = None
            except OSError:
                data = b""
            if data == b"" or data and b" 200 " not in data[:16] \
                    and data.startswith(b"HTTP/"):
                if data:
                    self.settle("answered")
                self.lost()
                return 0
        if now - self.quiet > QUIET:
            self.settle("held")
            return select.EPOLLRDHUP
        self.again = now + GAP
        return 0

    def look(self):
        """An upload's answer, or its end, that is there without waiting."""
        if self.kind != "upload":
            return
        try:
            data = self.sock.recv(4096)
        except BlockingIOError:
            return
        except OSError:
            data = b""
        if data:
            self.settle("answered")
        self.lost()

    def peeked(self):
        try:
            head = self.sock.recv(32, socket.MSG_PEEK)
        except BlockingIOError:
            return select.EPOLLIN
        if not head:
            self.lost()
        elif head.startswith(b"HTTP/1.1 200"):
            self.settle("held")
        else:
            self.settle("answered")
            self.lost()
        return select.EPOLLRDHUP

    def read(self):
        while True:
            data = self.sock.recv(16384)
            if not data:
                self.lost()
                return
            if self.kind == "upload":
                self.settle("answered")
                self.lost()
                return
            self.got += data
            if self.kind == "h2-tls":
                self.h2()
            elif self.state is None:
                self.h1()

    def h1(self):
        head, sep, body = self.got.partition(b"\r\n\r\n")
        if not sep:
            return
        if not head.startswith(b"HTTP/1.1 200"):
            self.settle("answered")
            return
        length = int(re.search(rb"(?i)\r\ncontent-length: *(\d+)",
                               head).group(1))
        if len(body) >= length:
            self.settle("held")

    def h2(self):
        while len(self.got) >= 9:
            size = int.from_bytes(self.got[:3], "big")
            if len(self.got) < 9 + size:
                return
            kind, flags = self.got[3], self.got[4]
            stream = int.from_bytes(self.got[5:9], "big")
            self.got = self.got[9 + size:]
            if kind == 4 and not flags & 1:
                self.sock.sendall(frame(4, 1, 0))
            if stream == 1 and kind == 3 and self.state is None:
                self.answered = True
                self.settle("held")
            if stream == 1 and kind in (0, 1) and flags & 1 and \
                    self.state is None:
                self.settle("held")

    def lost(self):
        self.open = False
        if self.state is None:
            self.settle("refused")
        self.sock.close()


def counts(asked, conns):
    out = {}
    for kind, n in asked.items():
        mine = [c for c in conns if c.kind == kind]
        out[kind] = {
            "asked": n,
            "held": sum(c.state == "held" and c.open for c in mine),
            "refused": sum(c.state == "refused" for c in mine),
            "answered": sum(c.state == "answered" or c.answered
                            for c in mine)}
    return out


def context(alpn):
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    c.check_hostname = False
    c.verify_mode = ssl.CERT_NONE  # The server's memory is what is asked.
    c.minimum_version = ssl.TLSVersion.TLSv1_3
    c.set_alpn_protocols([alpn])
    return c


def main(argv):
    if len(argv) < 5 or argv[0] != "--port" or argv[2] != "--tls-port":
        raise SystemExit(__doc__)
    ports = (int(argv[1]), int(argv[3]))
    asked = {k: int(n) for k, n in (a.split("=") for a in argv[4:])}
    if not set(asked) <= set(KINDS):
        raise SystemExit("crowd: the kinds are %s" % ", ".join(KINDS))
    over = []
    signal.signal(signal.SIGTERM, lambda *_: over.append(1))
    contexts = {"h1-tls": context("http/1.1"), "h2-tls": context("h2")}
    todo = [k for k, n in asked.items() for _ in range(n)]
    poll = select.epoll()
    conns, by_fd, settling = [], {}, {}

    def move(fd, conn):
        waits = conn.step()
        if conn.state is not None:
            settling.pop(fd, None)
        if conn.open:
            poll.modify(fd, waits | select.EPOLLRDHUP)
        else:
            del by_fd[fd]  # Closed, which took it from the poll.

    said = False
    while not over:
        while len(conns) < len(todo) and len(settling) < IN_PROGRESS:
            conn = Conn(todo[len(conns)], len(conns), ports, contexts)
            conns.append(conn)
            fd = conn.sock.fileno()
            by_fd[fd] = settling[fd] = conn
            poll.register(fd, select.EPOLLOUT | select.EPOLLIN)
        if not said and not settling:
            print(json.dumps(counts(asked, conns)), flush=True)
            said = True
        now = time.monotonic()
        for fd, conn in list(settling.items()):
            if conn.again is not None and conn.again <= now:
                move(fd, conn)
        growing = any(c.again is not None for c in settling.values())
        for fd, event in poll.poll(0.005 if growing else 0.25):
            conn = by_fd.get(fd)
            if conn is None:
                continue
            if conn.again is not None and not event & (
                    select.EPOLLHUP | select.EPOLLERR | select.EPOLLRDHUP):
                continue
            if conn.kind in ("reader", "grown") and conn.state == "held":
                # Never read. That it has ended is all there is to learn.
                conn.lost()
                del by_fd[fd]
                continue
            move(fd, conn)
        now = time.monotonic()
        for fd, conn in list(settling.items()):
            if conn.kind == "upload" and conn.quiet and \
                    now - conn.quiet > QUIET:
                conn.settle("held")
                del settling[fd]
        late = [c for c in settling.values() if now - c.since > PATIENCE]
        if late:
            sys.stderr.write("crowd: %d not settled in %d s, the first a %s\n"
                             % (len(late), PATIENCE, late[0].kind))
            return 1
    print(json.dumps(counts(asked, conns)), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
