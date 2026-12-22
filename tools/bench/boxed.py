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
"""What the memory gate (budget.py) and the benchmark (bench.py) share: the
measuring server alone in a container of its own, the clients in others, and
the kernel's own account of the server's container.

The engine, the images and the bounds on a container's life are those of the
interoperability harnesses (tools/oracle/common.py and lifetime.py), and so
are $GHSRV_CONTAINER, $GHSRV_BUILD_IMAGE and $GHSRV_PREFIX_AS. It runs on the
host, since the account is read from the host's side: /proc says which cgroup
the container is, and /sys/fs/cgroup (version 2) what is in it.
"""

import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
TREE = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(TREE, "tools", "oracle"))

import common  # noqa: E402
import interop  # noqa: E402
import lifetime  # noqa: E402
from common import ENGINE, BUILD_IMAGE, Failure, engine_args  # noqa: E402
from common import never_started  # noqa: E402

NAME = "toy.test"
SERVER = "bench_server"
PROGRAM = os.path.join(TREE, "build", "linux", "release", "apps", "bench",
                       SERVER)
# Far past any use of either: they end only a container nothing else will.
SERVER_LIFETIME = 3600
CLIENT_LIFETIME = 1800
BUILD_LIFETIME = 1200
FILES = 65536

# Nothing here is to end a connection but the client that opened it: every
# clock an idle connection, a stopped reader or an upload runs against is an
# hour or more, and the caps on connections are out of the way.
HOUR = 3600 * 1000
QUIET = {
    "h1_idle_ms": HOUR, "h1_head_ms": HOUR, "h2_idle_ms": HOUR,
    "h2_header_block_ms": HOUR, "body_stall_ms": HOUR,
    "body_rate_grace_ms": HOUR, "write_stall_ms": HOUR,
    "write_rate_grace_ms": HOUR, "net.max_connections": 100000,
    "net.max_connections_per_address": 100000,
}


def on(cpus):
    """What goes before a program to hold it to @p cpus (None: to none)."""
    return ["taskset", "-c", ",".join(map(str, cpus))] if cpus else []


class Cgroup:
    """The kernel's account of the cgroup @p pid is in."""

    def __init__(self, pid):
        with open("/proc/%d/cgroup" % pid) as f:
            found = re.search(r"^0::(/.*)$", f.read(), re.M)
        self.path = "/sys/fs/cgroup" + found.group(1) if found else ""
        if not os.path.exists(os.path.join(self.path, "memory.peak")):
            raise Failure("no memory.peak for the server's container (%r): "
                          "this needs cgroup version 2 with the memory "
                          "controller, and Linux 5.19" % self.path)

    def read(self, name):
        with open(os.path.join(self.path, name)) as f:
            return f.read()

    def number(self, name):
        return int(self.read(name))

    def table(self, name):
        return {k: int(v) for k, v in (
            line.split() for line in self.read(name).splitlines())}

    def pids(self):
        return [int(p) for p in self.read("cgroup.procs").split()]


def cgroup_of(name):
    """The cgroup of the container @p name."""
    return Cgroup(int(subprocess.run(
        [ENGINE, "inspect", "-f", "{{.State.Pid}}", name],
        capture_output=True, text=True, check=True).stdout))


def process(name, program, cgroup=None):
    """The process of @p program in the container @p name."""
    for pid in (cgroup or cgroup_of(name)).pids():
        with open("/proc/%d/comm" % pid) as f:
            if f.read().strip() == program:
                return pid
    raise Failure("no %s in the container %s" % (program, name))


def pin(pid, cpus):
    """Holds each thread of @p pid but the first to a processor of its own of
    @p cpus, in the order they were made."""
    made = []
    for tid in os.listdir("/proc/%d/task" % pid):
        if int(tid) != pid:
            with open("/proc/%d/task/%s/stat" % (pid, tid)) as f:
                made.append((int(f.read().rsplit(")", 1)[1].split()[19]),
                             int(tid)))
    for n, (_at, tid) in enumerate(sorted(made)):
        os.sched_setaffinity(tid, {cpus[n % len(cpus)]})


class Server:
    """@p program, a bench_server, with the libraries under @p prefix, held to
    @p cpus, each loop to one of them. `port` is in the clear and `tls_port`
    over TLS."""

    def __init__(self, program, prefix, settings=None, threads=1, cpus=None,
                 environ=()):
        if not os.path.exists(program):
            raise Failure("%s is not built (make bench-server)" % program)
        self.work = tempfile.TemporaryDirectory(prefix="ghsrv-bench-")
        config = dict(QUIET, **(settings or {}))
        with open(os.path.join(self.work.name, "file"), "w") as f:
            f.writelines("%s %d\n" % line for line in config.items())
        os.chmod(self.work.name, 0o755)
        where = os.path.dirname(os.path.abspath(program))
        data = os.path.join(TREE, "tests", "data", "tls")
        inner = on(cpus) + [
            "/bench/" + os.path.basename(program), "--threads", str(threads),
            "--config", "/settings/file", "--cert", "/tls/toy.pem",
            "--key", "/tls/toy.key.pem", "--name", NAME]
        self.name = lifetime.new_name(ENGINE, "ghsrv-bench")
        self.cmd = lifetime.command(
            ENGINE, BUILD_IMAGE, inner, SERVER_LIFETIME,
            ["--network", "host", "--ulimit", "nofile=%d:%d" % (FILES, FILES)]
            + engine_args() + common.prefix_mount(prefix)
            + ["-v", "%s:/bench:ro,z" % where, "-v", "%s:/tls:ro,z" % data,
               "-v", "%s:/settings:ro,z" % self.work.name, "-e",
               "LD_LIBRARY_PATH=%s/lib/ghoti.io" % common.pfx(prefix)]
            + [x for e in environ for x in ("-e", e)],
            name=self.name)
        self.cpus = cpus
        self.proc = self.pid = self.port = self.tls_port = None

    def __enter__(self):
        self.proc = subprocess.Popen(self.cmd, stdout=subprocess.PIPE,
                                     stderr=subprocess.PIPE, text=True)
        try:
            self.port, self.tls_port = self._listening(), self._listening()
            self.cgroup = cgroup_of(self.name)
            self.pid = process(self.name, SERVER, self.cgroup)
            if self.cpus:
                pin(self.pid, self.cpus)
        except BaseException:
            self.__exit__(Failure, None, None)
            raise
        return self

    def _listening(self):
        line = self.proc.stdout.readline()
        found = re.match(r"listening on 127\.0\.0\.1:(\d+)$", line.strip())
        if not found:
            self.proc.kill()
            why = self.proc.stderr.read()
            never_started(SERVER, self.proc.wait(), why)
            raise Failure("%s did not start: %r %s" % (SERVER, line, why))
        return int(found.group(1))

    def report(self):
        """What the server says of its budget and its counts now."""
        os.kill(self.pid, signal.SIGHUP)
        return json.loads(self.proc.stdout.readline())

    def threads(self):
        """{thread: its processor time in seconds}, the program's own thread
        left out, in the order they were made: the first is the loop that
        accepts, since net's first loop does and its threads start in turn."""
        tick = os.sysconf("SC_CLK_TCK")
        made = []
        for tid in os.listdir("/proc/%d/task" % self.pid):
            with open("/proc/%d/task/%s/stat" % (self.pid, tid)) as f:
                rest = f.read().rsplit(")", 1)[1].split()
            # Fields 14, 15 and 22 of proc(5); the first here is the third.
            made.append((int(rest[19]), int(tid),
                         (int(rest[11]) + int(rest[12])) / tick))
        return {tid: used for _at, tid, used in sorted(made)
                if tid != self.pid}

    def cpu_seconds(self):
        return self.cgroup.table("cpu.stat")["usage_usec"] / 1e6

    def __exit__(self, kind, _why, _trace):
        try:
            if self.proc.poll() is None:
                self.proc.terminate()
            try:
                _out, err = self.proc.communicate(timeout=60)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.communicate()
                if kind is None:
                    raise Failure("%s did not stop on SIGTERM" % SERVER)
                return
            if kind is None and self.proc.returncode != 0:
                raise Failure("%s exited %d: %s" % (
                    SERVER, self.proc.returncode, err))
        finally:
            self.work.cleanup()


# What of memory.stat is kept of each sample.
PARTS = ("anon", "file", "sock", "kernel", "slab", "pagetables",
         "kernel_stack", "percpu")


def account(cgroup):
    """The cgroup's memory now, in bytes: `current` and PARTS."""
    stat = cgroup.table("memory.stat")
    return dict({p: stat.get(p, 0) for p in PARTS},
                current=cgroup.number("memory.current"))


def held(cgroup):
    """What the cgroup holds, in bytes, by its parts: memory.current also has
    what each processor took ahead of need."""
    now = account(cgroup)
    return now["anon"] + now["kernel"] + now["sock"]


class Sampler:
    """Reads @p cgroup's account every @p every seconds until it is left."""

    def __init__(self, cgroup, every=0.05):
        self.cgroup, self.every, self.samples = cgroup, every, []
        self.over = threading.Event()
        self.thread = threading.Thread(target=self._run, daemon=True)

    def _run(self):
        while not self.over.wait(self.every):
            self.samples.append(account(self.cgroup))

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *_exc):
        self.over.set()
        self.thread.join()


class Crowd:
    """crowd.py in a container of its own, holding @p kinds, {kind: count},
    against @p server. `held` is what it said once every one was settled."""

    def __init__(self, server, kinds, cpus=None, limit=900):
        self.limit = limit
        self.cmd = lifetime.command(
            ENGINE, BUILD_IMAGE,
            on(cpus) + ["python3", "-B", "/bench/crowd.py", "--port",
                        str(server.port), "--tls-port", str(server.tls_port)]
            + ["%s=%d" % k for k in kinds.items()], CLIENT_LIFETIME,
            ["--network", "host", "--ulimit",
             "nofile=%d:%d" % (FILES, FILES)] + engine_args()
            + ["-v", "%s:/bench:ro,z" % HERE],
            name=lifetime.new_name(ENGINE, "ghsrv-crowd"))

    def _fail(self, why):
        self.proc.kill()
        err = self.proc.stderr.read()
        never_started("the crowd", self.proc.wait(), err)
        raise Failure("the crowd %s: %s" % (why, err[-1500:]))

    def _line(self):
        late = threading.Timer(self.limit, self.proc.kill)
        late.start()
        line = self.proc.stdout.readline()
        late.cancel()
        if not line:
            self._fail("ended without a word")
        return json.loads(line)

    def __enter__(self):
        self.proc = subprocess.Popen(self.cmd, stdout=subprocess.PIPE,
                                     stderr=subprocess.PIPE, text=True)
        self.held = self._line()
        return self

    def end(self):
        """Has it say what it still holds, and let go: {kind: counts}."""
        self.proc.terminate()
        said = self._line()
        self.proc.communicate(timeout=60)
        return said

    def __exit__(self, *_exc):
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.communicate(timeout=60)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.communicate()


def build_copy(tree, prefix, copy, edits=()):
    """Copies what git lists of @p tree to @p copy, applies @p edits (path, old,
    new), builds the measuring server there and returns its path."""
    interop.repository(tree, "the tree")
    interop.copy_sources(tree, copy)
    for path, old, new in edits:
        interop.edit(copy, path, old, new)
    cmd = lifetime.command(
        ENGINE, BUILD_IMAGE,
        ["make", "-j4", "bench-server", "PREFIX=" + common.pfx(prefix)],
        BUILD_LIFETIME,
        engine_args() + ["-v", "%s:%s:z" % (copy, copy)]
        + common.prefix_mount(prefix)
        + ["-w", copy, "-e", "PKG_CONFIG_PATH=" + interop.pkg_path(prefix)])
    r = subprocess.run(cmd, capture_output=True, text=True)
    never_started("the build", r.returncode, r.stderr)
    if r.returncode != 0:
        raise Failure("%s did not build:\n%s" % (
            copy, (r.stdout + r.stderr)[-3000:]))
    return os.path.join(copy, os.path.relpath(PROGRAM, TREE))


def mib(n):
    return "%.1f MiB" % (n / 1048576)
