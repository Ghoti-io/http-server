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
"""slowhttptest's three slow attacks, each bounded by one of the server's
timeouts.

A case opens 200 connections at once (the example's per-address cap is
raised above that, to MAX_PER_ADDRESS, so none is refused for it) and
passes when:

- all 200 were connected at some second (a run that never held them would
  pass every bound and say nothing);
- no connection closed before LOWER_SHARE (80%) of the server's timeout for
  that attack: a server that closed them early, for another reason, would
  pass the upper bound and say nothing about the timeout;
- slowhttptest ends with "No open connections left", not by its own time
  limit, and on or before the case's bound: the server's timeout for that
  attack, as the defaults set it, plus SLACK seconds;
- its probe found the server available at every report.

The bounds, from the defaults (timeouts.h):

- slow-head (-H, a header line every 2 s): the head timeout, 10 s.
- slow-body (-B, a few bytes every 2 s): the body rate floor, 1024 bytes a
  second over a 10 s window after a 10 s grace, so 20 s.
- slow-read (-X, 400 bytes a second through a window of at most 512 bytes,
  of a 50 MB response): the write rate floor, the same 20 s. The server
  resets each connection then, but slowhttptest learns of it only once it has
  read what its own receive buffer already held, which at 400 bytes a second
  is up to CLIENT_BUFFER_S more. Its bound is therefore 20 + CLIENT_BUFFER_S
  + SLACK = 33 s: the server's floor, the client's buffer, and the slack
  every case has. This case runs the server with the write
  stall (output with no progress at all, 30 s by default) raised to 120 s:
  once the kernel's send buffer is full the server's writes stop, and the
  stall rule would end each connection at 30 s, inside this bound, so the
  case could not tell a server without the rate floor from one with it.

slowhttptest counts in whole seconds and reports the second it ended on.
"""

import os
import re
import subprocess

import lifetime
from common import never_started

SLACK = int(os.environ.get("GHSRV_INTEROP_SLACK_S", "3"))
CLIENT_BUFFER_S = 10
CONNECTIONS = 200
MAX_PER_ADDRESS = CONNECTIONS * 5
LOWER_SHARE = 0.8
assert MAX_PER_ADDRESS > CONNECTIONS, "the cap would refuse the attack itself"


class Failure(Exception):
    pass


ANSI = re.compile(r"\x1b\[[0-9;]*m")


class Case:
    def __init__(self, mode_args, timeout_s, bound_s, limit_s, server_args=()):
        self.mode_args = list(mode_args)
        self.timeout_s = timeout_s
        self.bound_s = bound_s
        self.limit_s = limit_s
        self.server_args = (["--max-per-address", str(MAX_PER_ADDRESS)] +
                            list(server_args))

    def run(self, engine, image, url, work):
        cmd = lifetime.command(
            engine, image,
            ["slowhttptest"] + self.mode_args + [
                "-c", str(CONNECTIONS), "-r", str(CONNECTIONS),
                "-l", str(self.limit_s), "-p", "3", "-g", "-o", "/work/run",
                "-u", url], self.limit_s + 300,
            ["--network", "host", "-v", "%s:/work:z" % work, "-w", "/work"])
        r = subprocess.run(cmd, capture_output=True, text=True,
                           timeout=self.limit_s + 120)
        never_started("slowhttptest", r.returncode, r.stderr)
        out = ANSI.sub("", r.stdout + r.stderr)
        ended = re.search(r"Test ended on (\d+)\w* second", out)
        status = re.search(r"Exit status: (.*)", out)
        if r.returncode != 0 or not ended or not status:
            raise Failure("slowhttptest did not finish (exit %d): %s"
                          % (r.returncode, out[-800:]))
        # run.csv: seconds, closed, pending, connected, service available.
        peak = 0
        first_close = None
        with open(os.path.join(work, "run.csv")) as f:
            next(f)
            for line in f:
                cols = line.strip().split(",")
                if len(cols) >= 4 and cols[3].isdigit():
                    peak = max(peak, int(cols[3]))
                if (first_close is None and len(cols) >= 2 and
                        cols[0].isdigit() and cols[1].isdigit() and
                        int(cols[1]) > 0):
                    first_close = int(cols[0])
        if peak != CONNECTIONS:
            raise Failure("at most %d of %d connections were held at once"
                          % (peak, CONNECTIONS))
        avail = re.findall(r"service available:\s*(\S+)", out)
        if not avail or any(a != "YES" for a in avail):
            raise Failure("the probe found the server unavailable: %s"
                          % ", ".join(avail))
        floor_s = LOWER_SHARE * self.timeout_s
        if first_close is None or first_close < floor_s:
            raise Failure("the first connection closed on second %s, before "
                          "%.0f s (%d%% of the %d s timeout)"
                          % (first_close, floor_s, LOWER_SHARE * 100,
                             self.timeout_s))
        self.first_close = first_close
        why = status.group(1).strip()
        second = int(ended.group(1))
        if why != "No open connections left":
            raise Failure("the connections were still open at the %d s "
                          "limit (%s); the bound is %d s"
                          % (self.limit_s, why, self.bound_s))
        self.last_close = second
        if second > self.bound_s:
            raise Failure("the last connection closed on second %d, past "
                          "the %d s bound" % (second, self.bound_s))


CASES = [
    ("slow-head", Case(["-H", "-i", "2"], 10, 10 + SLACK, 40)),
    ("slow-body", Case(["-B", "-i", "2", "-s", "100000", "-x", "10"],
                       20, 20 + SLACK, 60)),
    ("slow-read", Case(["-X", "-k", "1", "-n", "1", "-w", "1", "-y", "512",
                        "-z", "400"], 20, 20 + CLIENT_BUFFER_S + SLACK, 90,
                       server_args=["--size", "50000000",
                                    "--write-stall-ms", "120000"])),
]
