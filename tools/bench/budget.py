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
"""Whether the memory budget bounds what the server's process holds, by the
kernel's account of it and not by the budget's own.

    budget.py [check]  --prefix DIR [--program FILE]
    budget.py measure  --prefix DIR [--program FILE] [--budget-mib N]
                       [--unfilled] [--set NAME=N...] [KIND=COUNT...]

The server (bench_server) runs alone in a container, so its cgroup's
memory.peak is the most the kernel ever charged to it. A crowd in another
container (crowd.py) opens connections until the budget refuses them: idle
ones over HTTP/1.1, in the clear and over TLS 1.3, and over HTTP/2, uploads the
application does not consume, and clients that ask for a gigabyte and do not
read it. Another crowd uploads fast first, which the application does consume,
and then asks for the same and sends on.

`check` runs six:

  the program        what the kernel charged, less the kernel's socket buffers
                     and less the process before its first connection, must be
                     at most the budget and the slack (slack() has what is in
                     it, and why). A run where the budget's own account did
                     not reach its pressure share, or that refused nothing,
                     measured nothing: an error, and no pass
  a light crowd      a tenth of a TLS crowd, which must be that error
  a planted defect   a copy whose TLS contexts are made with an allocator that
                     does not count, which must be over
  no bound on what   the program with `net.max_unsent_bytes` past what the
  is unsent          option takes, whose socket buffers must be over what the
                     first run's are held to
  fast uploaders     the other crowd, whose socket buffers must be within what
                     its receive buffers may grow to; the budget is not pressed
  no bound on what   the same with `net.max_unread_bytes` past what the option
  is unread          takes, which must be over

The budget counts what is asked for, and memory that is asked for and never
written is not charged. The C library is therefore told to fill each block
as it gives it (glibc.malloc.perturb), or memory nobody counts would hide behind
counted memory nobody touched. `measure --unfilled` shows how much that is.

Socket buffers are the kernel's, and no allocator of this process sees them, so
the budget cannot count them. They are judged by themselves (sockets()): net
bounds what the kernel holds for a connection, unsent and unread.

Exits 0 when all six went as they must, 1 when one did not, and 2 when
nothing could be measured. It needs cgroup version 2 and Linux 5.19.
"""

import argparse
import json
import os
import sys
import tempfile
import time

import boxed
from boxed import Failure, mib

FILLED = ("GLIBC_TUNABLES=glibc.malloc.perturb=165",)
BUDGET = 128 << 20
THREADS = 4
# In the order they come. The last kind is more than there is room for.
LOAD = {"h1-tls": 300, "h2-tls": 300, "h1": 100, "upload": 50,
        "reader": 1000}
LIGHT = {"h1-tls": 30}
# By themselves, for the kernel's buffers alone: a server that is pressed ends a
# connection before it has uploaded much.
GROWN = {"grown": 60}

# What the kernel charges and the budget cannot count, by what it is. Each was
# measured for each kind of connection by itself, and rounded up.
#
# The kernel's own objects for one connection: its socket, file, inode, dentry
# and epoll entry, 4.0 to 4.3 KiB for every kind.
KERNEL_EACH = 5 << 10
# The C library's: the header and rounding of each block, and holes between
# blocks. 0.5 percent of what the budget counted for idle HTTP/1.1, 2 and 1 for
# the TLS kinds, and near 4 for readers, whose blocks are the largest.
HEAP_SHARE = 0.05
# Page tables for the budget's worth of pages (a quarter of a MiB for 128), and
# what each processor is charged for ahead of need (up to 64 pages).
FIXED = 2 << 20


# The kernel's socket buffers, by what a connection of a kind can have in them.
# The kernel charges a segment's pages and its header, which was at most 1.5
# times the octets in it; twice is allowed.
SEGMENT = 64 << 10       # the most one segment holds, and passes the bound by
MAX_UNSENT = 128 << 10   # net's default
# Not read by a server that waits: what a connection's receive buffer starts
# with (tcp_rmem), which one nobody reads does not grow past.
RECEIVED = 128 << 10
# Read fast by a server that then waits: the most its receive buffer grows to,
# which is net's default and counts the pages and headers.
MAX_UNREAD = 2 << 20


def sockets(crowd):
    """The most the kernel's buffers for @p crowd may hold."""
    unread = crowd["reader"]["held"] if "reader" in crowd else 0
    uploads = crowd["upload"]["held"] if "upload" in crowd else 0
    grown = crowd["grown"]["held"] if "grown" in crowd else 0
    return (2 * ((unread + grown) * (MAX_UNSENT + SEGMENT)
                 + uploads * RECEIVED) + grown * MAX_UNREAD + FIXED)


def slack(budget, connections):
    return int(connections * KERNEL_EACH + budget * HEAP_SHARE + FIXED)


# A listener's TLS context, and so every connection made from it, allocated from
# what the budget forwards to and not from the budget.
UNCOUNTED = [("src/server/server.c",
              "ghsrv_listener_create(config, server->base,\n"
              "      gnio_budget_allocator(gnio_server_budget(server->net)),\n",
              "ghsrv_listener_create(config, server->base,\n"
              "      server->base,\n")]


class NothingMeasured(Failure):
    """The load never pressed the budget."""


def run(program, prefix, budget, load, environ=FILLED, settings=None):
    """The server with @p budget bytes, and @p settings, under the crowd
    @p load: what each account said."""
    with boxed.Server(program, prefix,
                      dict(settings or {}, **{"net.budget_bytes": budget}),
                      THREADS, environ=environ) as server:
        time.sleep(1)
        out = {"before": boxed.account(server.cgroup)}
        with boxed.Sampler(server.cgroup) as sampler, \
                boxed.Crowd(server, load) as crowd:
            # The kernel brings memory.stat up to date every two seconds.
            time.sleep(3)
            out["crowd"] = crowd.held
            out["settled"] = boxed.account(server.cgroup)
            said = server.report()
            out["left"] = crowd.end()
        out["budget"], out["stats"] = said["budget"], said["stats"]
        out["peak"] = server.cgroup.number("memory.peak")
        out["top"] = max(sampler.samples, key=lambda s: s["current"])
    return out


def show(r):
    print("  %-14s %10s %10s %10s KiB" % ("", "before", "settled", "at most"))
    for part in ("current",) + boxed.PARTS:
        print("  %-14s %10d %10d %10d" % (part, *(
            r[when][part] // 1024 for when in ("before", "settled", "top"))))
    print("  memory.peak %s, the budget's own peak %s of %s" % (
        mib(r["peak"]), mib(r["budget"]["peak"]), mib(r["budget"]["limit"])))
    for kind, n in r["crowd"].items():
        print("  %-8s %5d asked %5d held %5d refused %5d of them by an "
              "answer; %d at the end" % (
                  kind, n["asked"], n["held"], n["refused"] + n["answered"],
                  n["answered"], r["left"][kind]["held"]))


def judge(r):
    """(what counts against the budget, the most it may be)."""
    budget, stats = r["budget"], r["stats"]
    pressed = budget["limit"] * budget["pressure_permille"] // 1000
    refused = stats["net.refused_pressure"] + stats["refusals.over_budget"]
    if budget["peak"] < pressed or not refused:
        raise NothingMeasured(
            "the budget's own peak is %s, its pressure share is %s and %d were "
            "refused: this load measured nothing" % (
                mib(budget["peak"]), mib(pressed), refused))
    # The smaller of the two, so that what is wrong here is too much and not
    # too little.
    sock = min(r["settled"]["sock"], r["top"]["sock"])
    ours = r["peak"] - sock - r["before"]["current"]
    held = sum(n["held"] for n in r["crowd"].values())
    room = slack(budget["limit"], held)
    print("  %s less %s of socket buffers and %s before the first connection "
          "is %s\n  the budget is %s, and the slack for %d connections %s" % (
              mib(r["peak"]), mib(sock), mib(r["before"]["current"]),
              mib(ours), mib(budget["limit"]), held, mib(room)))
    print("  the heap grew by %s, %+.1f percent of the budget's own peak" % (
        mib(r["settled"]["anon"] - r["before"]["anon"]),
        100 * ((r["settled"]["anon"] - r["before"]["anon"])
               / budget["peak"] - 1)))
    return ours, budget["limit"] + room


def judge_sockets(r):
    """(what the kernel's buffers held, the most they may)."""
    sock, most = r["settled"]["sock"], sockets(r["crowd"])
    print("  socket buffers %s, at most %s" % (mib(sock), mib(most)))
    return sock, most


def check(a):
    print("the program", flush=True)
    r = run(a.program, a.prefix, BUDGET, LOAD)
    show(r)
    ours, most = judge(r)
    empty = [kind for kind, n in r["crowd"].items() if not n["held"]]
    if empty:
        raise Failure("no connection of these was held: %s" % " ".join(empty))
    good = ours <= most
    print("  %s" % ("within" if good else "OVER THE BUDGET"))
    sock, most = judge_sockets(r)
    bounded = sock <= most
    print("  %s" % ("within" if bounded else "SOCKET BUFFERS OVER THEIR BOUND"))

    print("a light crowd", flush=True)
    try:
        judge(run(a.program, a.prefix, BUDGET, LIGHT))
        print("  NOT CAUGHT: it was judged")
        light = False
    except NothingMeasured as why:
        print("  an error, as it must be: %s" % why)
        light = True

    print("a TLS context the budget does not count", flush=True)
    with tempfile.TemporaryDirectory(prefix="ghsrv-budget-") as scratch:
        copy = boxed.build_copy(boxed.TREE, a.prefix,
                                os.path.join(scratch, "tree"), UNCOUNTED)
        r = run(copy, a.prefix, BUDGET, LOAD)
    show(r)
    ours, most = judge(r)
    caught = ours > most
    print("  %s" % ("caught" if caught else "NOT CAUGHT"))

    print("clients that upload fast before they stop reading", flush=True)
    r = run(a.program, a.prefix, BUDGET, GROWN)
    show(r)
    if r["crowd"]["grown"]["held"] < GROWN["grown"]:
        raise Failure("not all of them were held")
    sock, most = judge_sockets(r)
    bounded = bounded and sock <= most
    print("  %s" % ("within" if sock <= most
                    else "SOCKET BUFFERS OVER THEIR BOUND"))

    unbound = True
    for what, load in (("unsent", LOAD), ("unread", GROWN)):
        print("no bound on what is %s" % what, flush=True)
        r = run(a.program, a.prefix, BUDGET, load,
                settings={"net.max_%s_bytes" % what: 1 << 31})
        show(r)
        sock, most = judge_sockets(r)
        unbound = unbound and sock > most
        print("  %s" % ("caught" if sock > most else "NOT CAUGHT"))

    ok = good and bounded and light and caught and unbound
    print("check-budget: %s" % (
        "the budget bounds the process, and the gate can tell" if ok
        else "FAILED"))
    return 0 if ok else 1


def main():
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("mode", nargs="?", default="check",
                    choices=("check", "measure"))
    ap.add_argument("kinds", nargs="*")
    ap.add_argument("--prefix", default="/usr/local")
    ap.add_argument("--program", default=boxed.PROGRAM)
    ap.add_argument("--budget-mib", type=int, default=BUDGET >> 20)
    ap.add_argument("--unfilled", action="store_true")
    ap.add_argument("--set", action="append", default=[], metavar="NAME=N")
    a = ap.parse_args()
    if a.mode == "check":
        return check(a)
    r = run(a.program, a.prefix, a.budget_mib << 20,
            {k: int(n) for k, n in (x.split("=") for x in a.kinds)} or LOAD,
            () if a.unfilled else FILLED,
            {k: int(n) for k, n in (x.split("=") for x in a.set)})
    show(r)
    judge_sockets(r)
    print("  counts", json.dumps({k: v for k, v in r["stats"].items() if v}))
    judge(r)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Failure as why:
        print("budget: %s" % why, file=sys.stderr)
        sys.exit(2)
