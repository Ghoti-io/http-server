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
"""The benchmark: what the server costs, and whether a change made it worse.

    bench.py run      --prefix DIR --commits FILE --out FILE [--rounds N]
    bench.py check    --prefix DIR --baseline FILE --reference PROGRAM
                      [--reference-prefix DIR] --reference-commits FILE
                      [--minutes N]
    bench.py plant    --prefix DIR [--baseline FILE]
    bench.py selftest
                      each with [--program FILE] [--samples FILE]
                      [--server-cpus LIST] [--client-cpus LIST]

`run` measures the program (the tree's bench_server unless --program names
another) and writes FILE, the baseline: every figure with its samples and the
load it was measured under, the host, the processors, the compiler, and the
commit of each library (--commits: a file of `NAME COMMIT` lines, every
library the program is made of).

`check` does not compare the program with the figures in the baseline: a day's
figures against another day's say as much of the machine as of the program. It
runs the reference, a program built from the baseline's commits
(--reference, or $BENCH_REFERENCE; its libraries are under --reference-prefix,
or $BENCH_REFERENCE_PREFIX; --reference-commits, or $BENCH_REFERENCE_COMMITS,
says what it was built from and must be what the baseline says), and the
program side by side, under the baseline's loads, and judges each figure by the
ratios of the pairs (judge.py). It prints a verdict for each and exits with

  0  no figure is more than 10 percent worse
  1  one is
  3  one could not be told either way, and none is a regression
  2  nothing could be judged: what was to be measured was not, or the
     baseline is of another version, another host or other commits

`plant` shows that `check` can do both: the unchanged tree against itself must
pass, and a copy with an edit that spends processor time on each request must
be a regression in every protocol. So must one that spends it where a fiber
waits, by the fiber's figure and not by the callback's. And when a copy adds
to more counters, that must cost more where the loops share them than where each
has its own.

`selftest` is the controls of the judging, and whether each edit of the copies
still finds its place in the tree. It needs no container.

The load is h2load's, from the pinned image of the interoperability peers, in
a container of its own on processors of its own; the server's processors are
others. Unless the options say, both are taken from those this process may run
on, one of each core, so that no two share a core. Each thread of either is held
to one of them: left to the scheduler, where they land moves the figures by more
than what is looked for.

Two programs are measured under the same conditions: both servers are up, and
the full loads take turns of a tenth of a second while the fixed ones run at
once. A pair's ratio is the median of those of its slices of time.

What is measured, each in the clear and over TLS 1.3 unless it says:

  requests-per-second        a small response, HTTP/1.1 on kept connections
                             and HTTP/2, as fast as the load can ask; counted
                             by the server, the median of slices of a tenth
                             of a second
  processor-time-per-request the server's cgroup's, over the same time
  processor-time-per-fiber-request
                             the same for the same response, from a fiber the
                             handler makes for the request; in the clear only
  latency-median             at a fixed rate over 8 connections, an eighth of
                             what the server could do when the baseline was
                             made; by h2load
  latency-99th               the same; not judged
  connections-per-second     a connection for each request, HTTP/1.1; not
                             judged, and only `run` measures it and the next
                             three
  processor-time-per-connection
  accept-thread-share        of one processor, for the thread that accepts
  other-threads-share        the same, the mean of the other loops
  fiber-to-callback          the processor time of a request that is answered
                             from a fiber over that of one answered from the
                             handler. A fiber is made and freed for each
                             request, so its stack is mapped and unmapped, and
                             parks twice: which of the two costs how much is
                             not told apart. Only `run` measures it and the next
                             one; in the clear, and not judged
  counters-shared-to-apart   the processor time of a request over that of one
                             to a copy of this tree in which each loop adds to
                             counters of its own: what it costs that the loops
                             add to the same ones, and not what counting costs.
                             It is for as many loops as the server has
                             processors, and says nothing of what else loops
                             share (the memory budget, net's own counters)
  memory-per-idle-connection the cgroup's memory over IDLE connections, held
                             by crowd.py after one request each
"""

import argparse
import concurrent.futures
import contextlib
import json
import os
import platform
import re
import signal
import statistics
import subprocess
import sys
import tempfile
import time

import boxed
import budget
import judge
from boxed import Failure
from judge import Unusable

LOADS = {
    # What h2load is told, and over TLS or not.
    "h1": (["--h1", "-c", "64"], False),
    "h1-tls": (["--h1", "-c", "64"], True),
    "h2": (["-c", "8", "-m", "8"], False),
    "h2-tls": (["-c", "8", "-m", "8"], True),
}
CLIENTS = {"h1": 64, "h1-tls": 64, "h2": 8, "h2-tls": 8}
# Clients of the fixed load, for every protocol: with many, h2load asks for all
# of a thread at once, and the latency is of how they happened to line up.
FEW = 8
# What one server is compared by with another at once (beside()): in the clear,
# where a request costs least and what is added to it shows most.
PLAIN = ("h1", "h2")
CLOSING = ("h1", "h1-tls")
IDLE_KINDS = ("h1", "h1-tls", "h2-tls")
IDLE = 10000
IDLE_LOOPS = 8
# The memory budget the idle connections are held under: out of the way.
ROOMY = 8 << 30

WINDOW = 2       # Seconds under load that a rate is taken over.
SETTLE = 0.3     # And before it, once requests are answered.
FIXED = 1.5      # Seconds of the fixed load.
SHARE = 0.125    # Of the greatest rate, for the fixed load: `check` has two.
SLICE = 0.1      # Seconds a program has its load before it is the other's turn.
LEAST = 8        # Pairs before a figure is judged,
LEAST_IDLE = 3   # and of the idle connections, which vary little.
MOST = 40        # Rounds at most.
MINUTES = 25


def figures():
    """{name: (unit, better, judged, least pairs, group)}. A group is measured
    at once: (how, what)."""
    out = {}
    for p in LOADS:
        full, fixed = ("full", p), ("fixed", p)
        out["requests-per-second/" + p] = ("1/s", "higher", True, LEAST, full)
        out["processor-time-per-request/" + p] = (
            "us", "lower", True, LEAST, full)
        out["latency-median/" + p] = ("us", "lower", True, LEAST, fixed)
        out["latency-99th/" + p] = ("us", "lower", False, 0, fixed)
    for p in PLAIN:
        out["processor-time-per-fiber-request/" + p] = (
            "us", "lower", True, LEAST, ("fiber", p))
        out["fiber-to-callback/" + p] = (
            "", "lower", False, 0, ("beside-fiber", p))
        out["counters-shared-to-apart/" + p] = (
            "", "lower", False, 0, ("beside-apart", p))
    for p in CLOSING:
        opened = ("opening", p)
        out["connections-per-second/" + p] = (
            "1/s", "higher", False, 0, opened)
        out["processor-time-per-connection/" + p] = (
            "us", "lower", False, 0, opened)
        out["accept-thread-share/" + p] = ("", "lower", False, 0, opened)
        out["other-threads-share/" + p] = ("", "lower", False, 0, opened)
    for p in IDLE_KINDS:
        out["memory-per-idle-connection/" + p] = (
            "bytes", "lower", True, LEAST_IDLE, ("idle", p))
    return out


FIGURES = figures()


# ---- The processors ---------------------------------------------------------

def cores():
    """The processors this process may use, a list for each core."""
    found = {}
    for cpu in sorted(os.sched_getaffinity(0)):
        try:
            with open("/sys/devices/system/cpu/cpu%d/topology/"
                      "thread_siblings_list" % cpu) as f:
                core = f.read().strip()
        except OSError:
            core = str(cpu)
        found.setdefault(core, []).append(cpu)
    return list(found.values())


def cpu_list(text):
    out = []
    for part in text.split(","):
        low, _, high = part.partition("-")
        out += range(int(low), int(high or low) + 1)
    return out


def processors(a):
    """(the server's, the load's), of which none is both."""
    mine = [c[0] for c in cores()]
    n = max(1, min(4, len(mine) // 3))
    server = cpu_list(a.server_cpus) if a.server_cpus else mine[:n]
    client = cpu_list(a.client_cpus) if a.client_cpus else [
        c for c in mine if c not in server][:2 * len(server)]
    if not client or set(client) & set(server):
        raise Failure("the server's processors %s and the load's %s have to "
                      "be some, and none of them both" % (server, client))
    return server, client


# ---- The measurements -------------------------------------------------------

class Programs:
    """A program, its libraries, and the processors it and its load have.
    @p apart: the same program with counters for each loop, where that is to be
    compared."""

    def __init__(self, program, prefix, cpus, apart=None):
        self.program, self.prefix, self.apart = program, prefix, apart
        self.server_cpus, self.client_cpus = cpus

    def server(self):
        return boxed.Server(self.program, self.prefix, None,
                            len(self.server_cpus), self.server_cpus)


class TooLate(Failure):
    """The load was over, or never came, while it was measured."""


class Load:
    """h2load in a container of its own, giving @p server the load @p p with
    @p args, for @p path."""

    def __init__(self, server, cpus, p, args, work=None, path="/"):
        told, self.tls = LOADS[p]
        scheme, port = (("https", server.tls_port) if self.tls
                        else ("http", server.port))
        self.server, self.p, self.cpus, self.path = server, p, cpus, path
        self.name = boxed.lifetime.new_name(boxed.ENGINE, "ghsrv-load")
        self.cmd = boxed.lifetime.command(
            boxed.ENGINE, boxed.common.images()["nghttp2-client"],
            boxed.on(cpus)
            + ["h2load", "-t", str(min(len(cpus), CLIENTS[p]))] + told + args
            + ["%s://%s:%d%s" % (scheme, boxed.NAME, port, path)],
            boxed.CLIENT_LIFETIME,
            ["--network", "host", "--add-host", boxed.NAME + ":127.0.0.1"]
            + boxed.engine_args()
            + (["-v", "%s:/log:z" % work] if work else []), name=self.name)
        said = server.report()
        self.before, self.fibers = said["stats"], said.get("fibers", 0)
        self.proc = subprocess.Popen(self.cmd, stdout=subprocess.PIPE,
                                     stderr=subprocess.PIPE, text=True)

    def under_way(self):
        """Waits until the server has answered more than one for each client,
        holds each of h2load's threads to a processor and gives its process.
        Where the threads of both sides run moves a small request's cost and
        rate by more than what is looked for, so it is not left to chance."""
        late = time.monotonic() + 60
        while self.server.report()["stats"]["requests_dispatched"] <= \
                self.before["requests_dispatched"] + 2 * CLIENTS[self.p]:
            if self.proc.poll() is not None:
                self.finished()
                raise TooLate("it ended before it was looked at")
            if time.monotonic() > late:
                raise TooLate("it asked for nothing in a minute")
            time.sleep(0.02)
        pid = boxed.process(self.name, "h2load")
        boxed.pin(pid, self.cpus)
        return pid

    def finished(self):
        """How many requests it made. Fails unless every one was answered, over
        the protocol it was to be."""
        out, err = self.proc.communicate(timeout=120)
        status = self.proc.returncode
        boxed.never_started("h2load", status, err)
        done = re.search(r"requests: (\d+) total, \d+ started, (\d+) done, "
                         r"(\d+) succeeded, 0 failed, 0 errored, 0 timeout",
                         out)
        said = self.server.report()
        now = said["stats"]
        # From the server's counts: h2load's threads write into the middle of
        # each other's lines.
        rose = {k: now[k] - self.before[k] for k in (
            "connections_by_protocol.http1", "connections_by_protocol.http2",
            "net.handshakes_completed")}
        ours, other = ("http1", "http2") if self.p in CLOSING else (
            "http2", "http1")
        if status != 0 or not done or len(set(done.groups())) != 1 or \
                ("TLSv1.3" in out) != self.tls or \
                (rose["net.handshakes_completed"] > 0) != self.tls or \
                not rose["connections_by_protocol." + ours] or \
                rose["connections_by_protocol." + other]:
            raise Failure("h2load over %s exited %d, and the server counted "
                          "%s: %s" % (self.p, status, rose, (out + err)))
        fibers = said.get("fibers", 0) - self.fibers
        asked = now["requests_dispatched"] - self.before["requests_dispatched"]
        if fibers != (asked if self.path == "/fiber" else 0):
            raise Failure("%d requests for %s were given %d fibers" % (
                asked, self.path, fibers))
        return int(done.group(1))

    def kill(self):
        if self.proc.poll() is None:
            subprocess.run(
                [boxed.ENGINE, "kill", self.name], capture_output=True)
            self.proc.communicate()


def moment(server):
    """The server's counts, its processor time and its threads', now."""
    return server.report()["stats"], server.cpu_seconds(), server.threads()


def under_load(servers, cpus, p, args, spare, paths=("/", "/")):
    """For each of @p servers, (its slices, seconds, its moment before, its
    moment after), under h2load as fast as it goes. A slice is (requests per
    second, microseconds of processor time for each). With two, only one has its
    load at any time: they take turns of SLICE seconds, the other's h2load being
    stopped, so that whatever else this machine does falls on both. Each is
    asked for its own of @p paths."""
    seconds = WINDOW * len(servers) + SETTLE + spare
    loads, stopped = [], set()
    try:
        for s, path in zip(servers, paths):
            loads.append(Load(s, cpus, p, ["-D", "%dms" % (seconds * 1000)]
                              + args, path=path))
        pids = [x.under_way() for x in loads]
        time.sleep(SETTLE)
        if len(servers) > 1:
            for pid in pids:
                os.kill(pid, signal.SIGSTOP)
                stopped.add(pid)
            time.sleep(0.02)
        first = [moment(s) for s in servers]
        spent = [0.0] * len(servers)
        slices = [[] for _ in servers]
        for n in range(round(WINDOW / SLICE)):
            order = list(range(len(servers)))
            if n % 2:
                order.reverse()
            for k in order:
                asked, used, _ = moment(servers[k])
                t0 = time.monotonic()
                if stopped:
                    os.kill(pids[k], signal.SIGCONT)
                time.sleep(SLICE)
                if stopped:
                    os.kill(pids[k], signal.SIGSTOP)
                took = time.monotonic() - t0
                spent[k] += took
                asked2, used2, _ = moment(servers[k])
                n = (asked2["requests_dispatched"]
                     - asked["requests_dispatched"])
                if not n:
                    raise TooLate("nothing was answered for %.1f s" % took)
                slices[k].append((n / took, (used2 - used) * 1e6 / n))
        # What a stopped client had asked for is answered at once.
        time.sleep(0.02 if stopped else 0)
        second = [moment(s) for s in servers]
        for x in loads:
            if x.proc.poll() is not None:
                raise TooLate("it ended before the measurement")
        while stopped:
            os.kill(stopped.pop(), signal.SIGCONT)
        for x in loads:
            x.finished()
    finally:
        for pid in stopped:
            with contextlib.suppress(ProcessLookupError):
                os.kill(pid, signal.SIGCONT)
        for x in loads:
            x.kill()
    return list(zip(slices, spent, first, second))


def full(servers, cpus, p, _loads, spare):
    return [{"requests-per-second/" + p: [r for r, _c in slices],
             "processor-time-per-request/" + p: [c for _r, c in slices]}
            for slices, _spent, _before, _after in under_load(
                servers, cpus, p, [], spare)]


def fiber(servers, cpus, p, _loads, spare):
    return [{"processor-time-per-fiber-request/" + p: [c for _r, c in slices]}
            for slices, _spent, _before, _after in under_load(
                servers, cpus, p, [], spare, ("/fiber", "/fiber"))]


def costs(sides, p, paths, turn):
    """The slices' processor time per request over @p p of each of the two @p
    sides, each asked for its own of @p paths."""
    order = [0, 1] if turn % 2 == 0 else [1, 0]
    with sides[order[0]].server() as a, sides[order[1]].server() as b:
        got = patiently("costs", [a, b], sides[0].client_cpus, p,
                        [paths[k] for k in order])
    return [got[order.index(k)] for k in (0, 1)]


def costs_of(servers, cpus, p, paths, spare):
    return [[c for _r, c in slices] for slices, _spent, _before, _after
            in under_load(servers, cpus, p, [], spare, paths)]


def beside(side, what, p, turn):
    """One of the two ratios of two servers that are measured at once."""
    if what == "beside-fiber":
        plain, more = costs([side, side], p, ("/", "/fiber"), turn)
        return {"fiber-to-callback/" + p: judge.worse("lower", plain, more)}
    apart = Programs(side.apart, side.prefix,
                     (side.server_cpus, side.client_cpus))
    own, shared = costs([apart, side], p, ("/", "/"), turn)
    return {"counters-shared-to-apart/" + p: judge.worse("lower", own, shared)}


def fixed(servers, cpus, p, loads, _spare):
    """With two servers both have their load at once, and what is compared is
    the requests of the same slices of time, so that one's bad moment is the
    other's."""
    rate, logs, running = loads["fixed-rate"][p], [], []
    with tempfile.TemporaryDirectory(prefix="ghsrv-load-") as work:
        try:
            for k, s in enumerate(servers):
                running.append(Load(
                    s, cpus, p, ["-n", str(int(rate * FIXED)), "--rps",
                                 "%g" % (rate / FEW), "-c", str(FEW),
                                 "--log-file", "/log/%d" % k], work))
            for x in running:
                x.under_way()
            for k, x in enumerate(running):
                n = x.finished()
                with open(os.path.join(work, str(k))) as f:
                    logs.append([(int(at), int(took)) for at, _status, took
                                 in (line.split("\t")[:3] for line in f)])
                if len(logs[k]) != n:
                    raise Failure("h2load told of %d of its %d requests" % (
                        len(logs[k]), n))
        finally:
            for x in running:
                x.kill()
    slices = [{} for _ in logs]
    for k, log in enumerate(logs):
        for at, took in log:
            slices[k].setdefault(int(at / 1e6 / SLICE), []).append(took)
    # A slice with a tenth of its requests is the first or the last.
    both = sorted(at for at in slices[0] if all(
        len(x.get(at, ())) > rate * SLICE / 10 for x in slices))
    if len(both) < FIXED / SLICE / 3:
        raise Failure("the fixed loads over %s met in %d slices" % (
            p, len(both)))
    return [{"latency-median/" + p: [statistics.median(x[at]) for at in both],
             "latency-99th/" + p: sorted(t for _at, t in log)[
                 int(len(log) * 0.99)]} for x, log in zip(slices, logs)]


def opening(servers, cpus, p, _loads, spare):
    out = []
    for _slices, spent, (s0, c0, w0), (s1, c1, w1) in under_load(
            servers, cpus, p, ["-H", "connection: close"], spare):
        n = s1["net.accepted"] - s0["net.accepted"]
        shares = [(w1[t] - w0[t]) / spent for t in w0]
        got = {"connections-per-second/" + p: n / spent,
               "processor-time-per-connection/" + p: (c1 - c0) * 1e6 / n,
               "accept-thread-share/" + p: shares[0]}
        if len(shares) > 1:
            got["other-threads-share/" + p] = statistics.mean(shares[1:])
        out.append(got)
    return out


def idle(programs, kind):
    with boxed.Server(programs.program, programs.prefix,
                      {"net.budget_bytes": ROOMY}, IDLE_LOOPS) as server:
        time.sleep(0.5)
        before = boxed.held(server.cgroup)
        with boxed.Crowd(server, {kind: IDLE}) as crowd:
            # The kernel brings memory.stat up to date every two seconds.
            time.sleep(3)
            after = boxed.held(server.cgroup)
            left = crowd.end()[kind]
        if left != {"asked": IDLE, "held": IDLE, "refused": 0,
                    "answered": 0}:
            raise Failure("%d idle connections were asked of the server, and "
                          "it is %s" % (IDLE, left))
    return {"memory-per-idle-connection/" + kind: (after - before) / IDLE}


def patiently(how, servers, cpus, p, loads):
    """HOW[@p how] of those, again when an engine that was slow to start a
    container spoiled it, with longer for that."""
    for spare in (3, 10, 30):
        try:
            return HOW[how](servers, cpus, p, loads, spare)
        except (TooLate, ProcessLookupError) as why:
            last = why
    raise Failure("the %s load over %s, three times: %s" % (how, p, last))


HOW = {"full": full, "fixed": fixed, "opening": opening, "fiber": fiber,
       "costs": costs_of}


def measure(sides, groups, loads, turn=0):
    """One round of @p groups with each program of @p sides: their figures, a
    dictionary for each side. The sides take turns to be started first."""
    out = [{} for _ in sides]
    order = list(range(len(sides)))
    if turn % 2:
        order.reverse()
    timed = [g for g in groups if g[0] in HOW]
    if timed:
        started = []
        try:
            for k in order:
                started.append(sides[k].server())
                started[-1].__enter__()
            for how, p in timed:
                for k, got in zip(order, patiently(
                        how, started, sides[0].client_cpus, p, loads)):
                    out[k].update(got)
        finally:
            for s in started:
                s.__exit__(*sys.exc_info())
    for what, p in (g for g in groups if g[0].startswith("beside-")):
        for k, side in enumerate(sides):
            out[k].update(beside(side, what, p, turn))
    for _how, kind in (g for g in groups if g[0] == "idle"):
        # Memory does not depend on what else runs, so all at once.
        with concurrent.futures.ThreadPoolExecutor(len(sides)) as pool:
            for k, got in enumerate(pool.map(
                    lambda s, kind=kind: idle(s, kind), sides)):
                out[k].update(got)
    return out


# ---- The baseline -----------------------------------------------------------

def host():
    model = "unknown"
    with open("/proc/cpuinfo") as f:
        found = re.search(r"^model name\s*: (.*)$", f.read(), re.M)
    if found:
        model = found.group(1)
    return {"processor": model, "machine": platform.machine(),
            "processors": os.cpu_count(), "kernel": platform.release()}


def compiler(program):
    """What the compilers left of their names in @p program."""
    with open(program, "rb") as f:
        found = set(re.findall(rb"(?:GCC: \([^)]*\) [\d.]+[^\0]*|"
                               rb"[\w ]*clang version [\d.]+)", f.read()))
    return sorted(x.decode(errors="replace").strip() for x in found)


def commits(path):
    if not path:
        raise Unusable("no file says what commits the program was built from")
    with open(path) as f:
        out = dict(line.split() for line in f if line.strip())
    bad = sorted(k for k, v in out.items()
                 if not re.fullmatch(r"[0-9a-f]{40}", v))
    if bad or "http-server" not in out or "net" not in out:
        raise Unusable("%s does not give a commit of 40 digits for each "
                       "library (%s)" % (path, ", ".join(bad) or "http-server "
                                         "or net is not there"))
    return out


def calibrate(side):
    """The fixed rate of each load: SHARE of what @p side can do now."""
    got = measure([side], [("full", p) for p in LOADS], {})[0]
    return {"fixed-rate": {
        p: float("%.2g" % (
            judge.middle(got["requests-per-second/" + p]) * SHARE))
        for p in LOADS}}


def baseline_of(side, rounds, made_of):
    t0 = time.monotonic()
    loads = calibrate(side)
    groups = list(dict.fromkeys(f[4] for f in FIGURES.values()))
    samples = {name: [] for name in FIGURES}
    for n in range(rounds):
        wanted = [g for g in groups if g[0] != "idle" or n < LEAST_IDLE]
        for name, value in measure([side], wanted, loads, n)[0].items():
            samples[name].append(judge.middle(value))
        print("round %d of %d, %.1f minutes" % (
            n + 1, rounds, (time.monotonic() - t0) / 60), flush=True)
    return {
        "version": judge.VERSION, "host": host(),
        "processors": {"server": side.server_cpus, "load": side.client_cpus},
        "compiler": compiler(side.program), "commits": made_of,
        "images": {"server": boxed.BUILD_IMAGE,
                   "load": boxed.common.images()["nghttp2-client"]},
        "loads": loads,
        "figures": {name: {
            "unit": FIGURES[name][0], "better": FIGURES[name][1],
            "judged": FIGURES[name][2],
            "median": statistics.median(samples[name]),
            "samples": samples[name]} for name in FIGURES if samples[name]}}


def show_baseline(b):
    for name, f in b["figures"].items():
        print("  %-42s %12.4g %-5s (%.4g to %.4g, %d)%s" % (
            name, f["median"], f["unit"], min(f["samples"]),
            max(f["samples"]), len(f["samples"]),
            "" if f["judged"] else "  not judged"))


# ---- The check --------------------------------------------------------------

def compare(reference, new, loads, minutes, only=lambda name: True,
            samples=None):
    """{figure: verdict}, having printed each. Those judged, and @p only. The
    pairs are written to the file @p samples when there is one."""
    judged = {n: (f[1], f[3]) for n, f in FIGURES.items() if f[2] and only(n)}
    seen = {n: ([], []) for n in FIGURES}
    end = time.monotonic() + minutes * 60

    def pairs(names, turn):
        told = time.monotonic()
        groups = list(dict.fromkeys(FIGURES[n][4] for n in names))
        old, now = measure([reference, new], groups, loads, turn)
        for n in old:
            seen[n][0].append(old[n])
            seen[n][1].append(now[n])
        ended = time.monotonic()
        print("round %d: %d figures in %d s, %.1f minutes left" % (
            turn + 1, len(names), ended - told, (end - ended) / 60), flush=True)
        return {n: (old[n], now[n]) for n in names}

    ratios, found = judge.settle(pairs, judged, MOST,
                                 lambda: time.monotonic() > end)
    print("  %-40s %10s %10s %6s  %-15s %s" % (
        "", "reference", "new", "worse", "interval", ""))
    if samples:
        with open(samples, "w") as f:
            json.dump(seen, f, indent=1)
    for n, (old, now) in seen.items():
        if not old:
            if n in judged:
                print("  %-40s not measured: undecided" % n)
            continue
        line = "  %-40s %10.4g %10.4g" % (
            n, *(statistics.median(map(judge.middle, x)) for x in (old, now)))
        if n in judged:
            line += " %6.3f  %.3f to %.3f  %s, %d pairs" % (
                (statistics.median(ratios[n]),) + judge.interval(ratios[n])
                + (found[n], len(ratios[n])))
        print(line + ("" if n in judged else "  not judged"))
    return found


def read_baseline(path):
    if not path:
        raise Unusable("no baseline is named")
    try:
        with open(path) as f:
            return judge.usable(json.load(f), FIGURES)
    except (OSError, ValueError) as why:
        raise Unusable("%s: %s" % (path, why)) from why


def check(a, cpus):
    baseline = read_baseline(a.baseline)
    here = host()
    # The kernel may have been updated: it runs both programs.
    if any(here[k] != baseline["host"][k] for k in here if k != "kernel"):
        raise Unusable("the baseline is of another host, %r: its loads are "
                       "not this one's" % baseline["host"])
    if not a.reference:
        raise Unusable("no reference program is named (BENCH_REFERENCE)")
    built = commits(a.reference_commits)
    if built != baseline["commits"]:
        raise Unusable("the reference was built from other commits than the "
                       "baseline's: %s" % ", ".join(sorted(
                           k for k in set(built) | set(baseline["commits"])
                           if built.get(k) != baseline["commits"].get(k))))
    if not (a.server_cpus or a.client_cpus):
        cpus = (baseline["processors"]["server"],
                baseline["processors"]["load"])
    found = compare(Programs(a.reference, a.reference_prefix or a.prefix, cpus),
                    Programs(a.program, a.prefix, cpus), baseline["loads"],
                    a.minutes, samples=a.samples)
    return said(judge.status(list(found.values())))


def said(status):
    print("bench: %s" % {
        0: "no figure is worse than the baseline's program by 10 percent",
        1: "a regression",
        3: "UNDECIDED: this machine could not tell in the time it had. Not a "
           "pass"}[status])
    return status


# ---- The plant --------------------------------------------------------------

# Processor time spent on each request, where one is handed to the application.
SPIN = 7000
SLOWER = [("src/session/session.c",
           "    s->stats.requests_dispatched++;\n    s->config.handler(",
           "    s->stats.requests_dispatched++;\n"
           "    for (volatile unsigned spin = 0; spin < %d; spin = spin + 1) {"
           "\n    }\n    s->config.handler(" % SPIN)]


# Where a fiber waits, which it does twice for a response.
FIBER_SLOWER = [("src/request/fiber.c",
                 "    GHSRV_FiberWake * out_why) {\n  while (!w->done) {",
                 "    GHSRV_FiberWake * out_why) {\n"
                 "  for (volatile unsigned spin = 0; spin < %d; "
                 "spin = spin + 1) {\n  }\n  while (!w->done) {" % (2 * SPIN))]
# A session's counts go to counters of the loop's own, and are read as the sum.
APART = [
    ("src/observe/counts.c", "static void fold(uint64_t * shared,",
     """static struct Apart {
  _Alignas(128) GHSRV_ServerCounts counts;
} apart[64];
static GCU_Atomic_Size taken;
static _Thread_local GHSRV_ServerCounts * mine;

static GHSRV_ServerCounts * of_this_loop(void) {
  if (mine == NULL) {
    mine = &apart[gcu_atomic_size_fetch_add(&taken, 1) % 64].counts;
  }
  return mine;
}

static void fold(uint64_t * shared,"""),
    ("src/observe/counts.c", "  FOLD(refusals, engine.refusals);",
     "  counts = of_this_loop();\n  FOLD(refusals, engine.refusals);"),
    ("src/observe/counts.c", "    const uint64_t n =\n        gcu_atomic_load",
     "    uint64_t n = 0;\n    for (size_t i = 0; i < 64; i++) {\n"
     "      n += gcu_atomic_load_relaxed_u64((const uint64_t *)(const void *)("
     "\n          (const char *)&apart[i].counts + at));\n    }\n"
     "    n +=\n        gcu_atomic_load")]
# Many more lines of memory that the loops take from each other, or, in the copy
# with counters of each loop's own, that nobody takes. To add again to a line
# that was just added to would cost next to nothing in either. So many, because
# over HTTP/2 a loop adds to the counters once for many requests.
OFTEN = [("src/observe/counts.c", "  *folded = *now;\n",
          """  for (size_t at = 0; at < 96 * sizeof *counts; at += 64) {
    (void)gcu_atomic_fetch_add_u64((uint64_t *)(void *)(
        (char *)counts + at % (sizeof *counts & ~(size_t)63)), 0);
  }
  *folded = *now;
""")]
COPIES = {"same": [], "slower": SLOWER, "fiber": FIBER_SLOWER,
          "often": OFTEN, "often-apart": OFTEN + APART, "apart": APART}


def copies(a, cpus, scratch, names):
    """{name: Programs} of copies of this tree with the edits of each."""
    with concurrent.futures.ThreadPoolExecutor(2) as pool:
        built = pool.map(lambda name: boxed.build_copy(
            boxed.TREE, a.prefix, os.path.join(scratch, name), COPIES[name]),
            names)
        return {name: Programs(program, a.prefix, cpus)
                for name, program in zip(names, built)}


def contended(shared, apart):
    """{figure: verdict} of @p shared against @p apart, over PLAIN."""
    names = {"counters-shared-to-apart/" + p: ("lower", LEAST) for p in PLAIN}

    def pairs(wanted, turn):
        return {n: tuple(costs([apart, shared], n.split("/")[1], ("/", "/"),
                               turn)) for n in wanted}

    ratios, found = judge.settle(pairs, names, 2 * LEAST)
    for n in names:
        print("  %-40s %6.3f  %.3f to %.3f  %s, %d pairs" % (
            (n, statistics.median(ratios[n])) + judge.interval(ratios[n])
            + (found[n], len(ratios[n]))), flush=True)
    return found


def plant(a, cpus):
    wrong = []

    def expect(found, prefix, verdict):
        """Every figure of @p found whose name begins so has to be that."""
        got = {n: v for n, v in found.items() if n.startswith(prefix)}
        wrong.extend("%s: %s, and not %s" % (n, v, verdict)
                     for n, v in got.items() if v != verdict)
        if not got:
            wrong.append("%s: not measured" % prefix)

    callback, on_fiber = ("processor-time-per-request/",
                          "processor-time-per-fiber-request/")
    with tempfile.TemporaryDirectory(prefix="ghsrv-bench-plant-") as scratch:
        mine = Programs(a.program, a.prefix, cpus)
        loads = read_baseline(a.baseline)["loads"] if a.baseline else \
            calibrate(mine)
        made = copies(a, cpus, scratch,
                      ("same", "slower", "fiber", "often", "often-apart"))
        print("the unchanged tree against itself", flush=True)
        expect(compare(mine, made["same"], loads, a.minutes,
                       samples=a.samples), "", judge.PASS)
        print("a copy that spends time on each request", flush=True)
        expect(compare(mine, made["slower"], loads, a.minutes,
                       lambda n: n.startswith(callback)),
               callback, judge.REGRESSION)
        print("a copy that spends time where a fiber waits", flush=True)
        found = compare(mine, made["fiber"], loads, a.minutes, lambda n: (
            n.startswith((callback, on_fiber)) and n.split("/")[1] in PLAIN))
        expect(found, on_fiber, judge.REGRESSION)
        expect(found, callback, judge.PASS)
        print("more counters added to, shared against apart", flush=True)
        expect(contended(made["often"], made["often-apart"]),
               "counters-shared-to-apart/", judge.REGRESSION)
    for line in wrong:
        print("plant: %s" % line)
    if not wrong:
        print("plant: the unchanged tree passes, and what was made to cost "
              "more is seen to")
    return 1 if wrong else 0


def anchors():
    """{edit of a copy: whether its place is in this tree exactly once}."""
    out = {}
    for name, edits in dict(COPIES, uncounted=budget.UNCOUNTED).items():
        for path, old, _new in edits:
            with open(os.path.join(boxed.TREE, path)) as f:
                found = f.read().count(old)
            key = "the copy %r finds its place in %s" % (name, path)
            out[key] = found == 1 and out.get(key, True)
    return out


def selftest():
    held = dict(judge.controls(), **anchors())
    for name, ok in held.items():
        print("  %s  %s" % ("ok  " if ok else "FAIL", name))
    return 0 if held and all(held.values()) else 1


def main():
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("mode", choices=("run", "check", "plant", "selftest"))
    ap.add_argument("--prefix", default="/usr/local")
    ap.add_argument("--program", default=boxed.PROGRAM)
    ap.add_argument("--commits", default=os.environ.get("BENCH_COMMITS"))
    ap.add_argument("--out", default="baseline.json")
    ap.add_argument("--rounds", type=int, default=8)
    ap.add_argument("--baseline", default=os.environ.get("BENCH_BASELINE"))
    ap.add_argument("--reference", default=os.environ.get("BENCH_REFERENCE"))
    ap.add_argument("--reference-prefix",
                    default=os.environ.get("BENCH_REFERENCE_PREFIX"))
    ap.add_argument("--reference-commits",
                    default=os.environ.get("BENCH_REFERENCE_COMMITS"))
    ap.add_argument("--minutes", type=float, default=MINUTES)
    ap.add_argument("--samples")
    ap.add_argument("--server-cpus")
    ap.add_argument("--client-cpus")
    a = ap.parse_args()
    if a.mode == "selftest":
        return selftest()
    cpus = processors(a)
    print("server on processors %s, load on %s" % cpus, flush=True)
    if a.mode == "check":
        return check(a, cpus)
    if a.mode == "plant":
        return plant(a, cpus)
    made_of = commits(a.commits)
    with tempfile.TemporaryDirectory(prefix="ghsrv-bench-run-") as scratch:
        apart = copies(a, cpus, scratch, ("apart",))["apart"].program
        made = baseline_of(Programs(a.program, a.prefix, cpus, apart),
                           a.rounds, made_of)
    judge.usable(made, FIGURES)
    with open(a.out, "w") as f:
        json.dump(made, f, indent=1)
        f.write("\n")
    show_baseline(made)
    print("written to %s" % a.out)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (Failure, Unusable) as why:
        print("bench: %s" % why, file=sys.stderr)
        sys.exit(2)
