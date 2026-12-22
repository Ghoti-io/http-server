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
"""python-websockets as an HTTP/1.1 client of the echo example.

    ws_h1_client.py HOST PORT [ROOTS NAME]

ws: without ROOTS; wss: with, naming NAME. Prints `ok NAME` for each scenario
that holds and exits 1 at the first that does not: messages of every size class
both ways with and without permessage-deflate, a subprotocol chosen from the
offer, the server's own Close code, and Origin accepted and refused.
"""

import ssl
import sys

import websockets
from websockets.exceptions import ConnectionClosed, InvalidStatus
from websockets.sync.client import connect

SIZES = [0, 1, 125, 126, 127, 65535, 65536, 1 << 20]


def fail(why):
    print("FAILED: " + why)
    sys.exit(1)


def main(argv):
    host, port = argv[0], int(argv[1])
    kw = {}
    if len(argv) > 3:
        ctx = ssl.create_default_context(cafile=argv[2])
        kw = {"ssl": ctx, "server_hostname": argv[3]}
        base = "wss://%s:%d" % (argv[3], port)
        own = "https://%s:%d" % (argv[3], port)
    else:
        base = "ws://%s:%d" % (host, port)
        own = "http://%s:%d" % (host, port)

    def open_(path, **more):
        # The name is the example's address, wherever it resolves.
        # No close_timeout: with one, a client over TLS now and then stops
        # reading in the millisecond after it sent its Close, before the
        # answer is there. A server that never answers is the caller's limit's.
        args = dict(kw, max_size=None, open_timeout=15, close_timeout=None, **more)
        return connect(base + path, **args)

    for compression in ("deflate", None):
        with open_("/ws/echo", compression=compression) as c:
            got = [e.name for e in c.protocol.extensions]
            if compression and "permessage-deflate" not in got:
                fail("deflate offered and not negotiated: %r" % got)
            if not compression and got:
                fail("an extension %r with none offered" % got)
            for n in SIZES:
                text = ("é" * (n // 2)) + ("a" * (n % 2))
                for msg in (text, bytes((i * 7) & 255 for i in range(n))):
                    c.send(msg)
                    back = c.recv(timeout=30)
                    if back != msg or type(back) is not type(msg):
                        fail("the echo of %d octets differs (%s)" % (n, compression))
            pong = c.ping(b"hello")
            c.send("after ping")
            c.recv(timeout=10)
            if not pong.wait(10):
                fail("no pong for the ping")
            c.close(1000, "bye")
            if c.protocol.close_rcvd is None or c.protocol.close_rcvd.code != 1000:
                fail("the server's answer to a Close 1000 is %r" % (c.protocol.close_rcvd,))
        print("ok echo-%s" % (compression or "plain"))
    with open_("/ws/echo?protocol=chat", subprotocols=["other", "chat"]) as c:
        if c.subprotocol != "chat":
            fail("the subprotocol is %r" % (c.subprotocol,))
    print("ok subprotocol")
    with open_("/ws/close/4001") as c:
        try:
            c.recv(timeout=10)
            fail("a message from a route that closes")
        except ConnectionClosed:
            pass
        if c.protocol.close_rcvd is None or c.protocol.close_rcvd.code != 4001:
            fail("the server's Close is %r, not 4001" % (c.protocol.close_rcvd,))
    print("ok server-close")
    with open_("/ws/echo", origin=own) as c:
        c.send("same origin")
        c.recv(timeout=10)
    try:
        with open_("/ws/echo", origin="https://elsewhere.test"):
            fail("a cross-origin handshake was accepted")
    except InvalidStatus as e:
        if e.response.status_code != 403:
            fail("a cross-origin handshake is %d, not 403" % e.response.status_code)
    print("ok origin")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
