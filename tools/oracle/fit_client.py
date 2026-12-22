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
"""What Python's h2 does to the application example (examples/fit_server.c),
frame by frame, with the client of h2_client.py.

    fit_client.py SCENARIO PORT CAFILE

Exits 0, or says why not and exits 1."""

import sys
import time
import urllib.request

import h2.errors
import h2.settings

from h2_client import Client, check, goaway, main

BOUNDARY = "interop"
SLEEP_MS = 10000
UPLOAD = (("content-type", "multipart/form-data; boundary=" + BOUNDARY),)


def stats():
    """The example's counts, from the port that fit_cases.py left here."""
    with open("stats_port") as f:
        url = "http://127.0.0.1:%s/_stats" % f.read()
    with urllib.request.urlopen(url, timeout=20) as r:
        return {k: int(v) for k, v in
                (line.split(" ") for line in r.read().decode().splitlines())}


def fibers(want, what, before=None):
    """Asks until @p want fibers are alive. An answer that comes at @p before
    (of the monotonic clock) or later is not looked at: by then the fiber may
    have ended by itself."""
    seen = ["nothing in time"]

    end = time.monotonic() + 20 if before is None else before
    while True:
        now = stats()["fit.fibers"]
        if time.monotonic() >= end:
            break
        seen.append(now)
        if now == want:
            return
        time.sleep(0.005)
    check(what, seen[-1], want)


def resets(port, cafile):
    """A stream reset while its request's fiber waits: in a read of content
    that has stopped coming, in a write of content that is not taken, and in a
    sleep. Each fiber ends, and the connection goes on. The sleep is the
    longest the example grants, which is not so long that a busy machine could
    not outlast it: its fiber has to be gone before the time it asked for, and
    that is counted from before it was asked."""
    c = Client(port, cafile, window=16384)
    fibers(0, "fibers before any")
    for what in ("read", "write", "sleep"):
        before = None
        if what == "read":
            sid = c.request("/t/upload", method="POST", end=False,
                            fields=UPLOAD)
            c.conn.send_data(sid, (
                "--%s\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n"
                "part of it" % BOUNDARY).encode())
            c.flush()
        elif what == "write":
            c.unread.add(sid := c.request("/t/export?rows=1000000"))
            # The last octets of a window make no frame of their own.
            c.until(lambda: len(c.streams[sid].body) >= 12288,
                    "most of a window")
        else:
            before = time.monotonic() + SLEEP_MS / 1000
            sid = c.request("/t/slow?ms=%d" % SLEEP_MS)
        fibers(1, "the fiber of a " + what, before)
        c.conn.reset_stream(sid, h2.errors.ErrorCodes.CANCEL)
        c.flush()
        fibers(0, "fibers after a reset in a " + what, before)
    said = stats()
    for _ in range(400):
        # A count is the server's once a call into its connection returns.
        if said["requests_ended.canceled"] == 3:
            break
        time.sleep(0.005)
        said = stats()
    check("resets counted", said["h2_resets_received.cancel"], 3)
    check("canceled requests", said["requests_ended.canceled"], 3)
    check("GOAWAY", c.terminated, None)


def windows(port, cafile):
    """An export under a window that is nothing, a few octets, less than what
    is in flight, and then ordinary: it comes whole, and what the client did
    not take, the fiber waited with."""
    c = Client(port, cafile, window=0)
    rows = 20000
    want = b"".join(b"%d,row %d\n" % (i, i) for i in range(rows))
    sid = c.request("/t/export?rows=%d" % rows)
    s = c.streams[sid]
    c.until(lambda: s.status is not None, "the head")
    check("status", s.status, "200")

    def window(n):
        c.conn.update_settings(
            {h2.settings.SettingCodes.INITIAL_WINDOW_SIZE: n})
        c.flush()
    c.unread.add(sid)
    check("content past a window of nothing", len(s.body), 0)
    window(7)
    c.until(lambda: len(s.body) == 7, "seven octets")
    # Seven are out, so there is room for less than none.
    window(3)
    c.conn.ping(b"after-it")
    c.flush()
    c.until(lambda: c.pongs == 1, "the answer to a PING")
    check("content past a window below what is out", len(s.body), 7)
    c.unread.discard(sid)
    window(65535)
    c.until(lambda: c.over(sid), "the rest")
    check("the export's length", len(s.body), len(want))
    if bytes(s.body) != want:
        check("the export", "changed", "whole")
    check("GOAWAY", c.terminated, None)


def goaway_fit(port, cafile):
    goaway(port, cafile, "/t/slow?ms=2500", b"slept\n")


if __name__ == "__main__":
    sys.exit(main({"resets": resets, "windows": windows,
                   "goaway": goaway_fit}))
