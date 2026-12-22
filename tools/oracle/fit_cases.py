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
"""The peers against the application example (examples/fit_server.c): curl,
nghttp's h2load, a Go client, Python's h2, slowhttptest, Chromium, Firefox ESR
and haproxy.

Each case ends the same way (served): no fiber and no request is left; the
counts the example gives at /_stats add up; it exits 0 on SIGTERM; and its log
has one line for each request the counts say there was, and nothing of what the
peer sent that a log must not have (SECRET is in every query and cookie sent).
"""

import contextlib
import json
import os
import re
import select
import shutil
import signal
import socket
import ssl
import sys
import tempfile
import time

import h2_cases
import slowhttp
from browser_cases import with_browser
from common import ENGINE, Failure, free_port, peers_image
from h2_cases import NAME, digest
from tls_cases import (CLIENT, LOCAL, Haproxy, curl, fixtures, peer,
                       pem_bundle, status, tls_args, with_server)

SECRET = "SENTINEL"
QUERY = "?q=" + SECRET + "-query"
COOKIE = ("-H", "Cookie: a=" + SECRET + "-cookie")
TENANTS = ("--tenant", NAME + "=first", "--tenant", "a.toy.test=second",
           "--tenant", LOCAL + "=third")


# ---- The example, its counts and its log -------------------------------------------

def rows_of(text):
    """The log's lines, each as (its first word, {name: value})."""
    out = []
    for line in text.splitlines():
        kind, _, rest = line.partition(" ")
        fields = {}
        for name, value in re.findall(r'(\w+)=("(?:[^"\\]|\\.)*"|\S*)', rest):
            fields[name] = json.loads(value) if value[:1] == '"' else value
        out.append((kind, fields))
    return out


class Site:
    """The example as a case sees it: its port, a directory for the peers
    (`work`), one the example's container has too (`logs`), and its counts."""

    def __init__(self, server, work, logs, tree, tls, stats_port):
        self.server, self.work, self.logs = server, work, logs
        self.port, self.stats_port = server.port, stats_port
        self.tree, self.tls = tree, tls

    def ask(self, path, stats=False):
        """GET @p path, of the site or of its counts, on a connection of its
        own: (status, content)."""
        port = self.stats_port if stats else self.port
        with socket.create_connection((LOCAL, port), 20) as s:
            if self.tls and not stats:
                context = ssl.create_default_context(
                    cafile=os.path.join(fixtures(self.tree), "root.pem"))
                s = context.wrap_socket(s, server_hostname=NAME)
            s.sendall(("GET %s HTTP/1.1\r\nHost: %s:%d\r\nConnection: close"
                       "\r\n\r\n" % (path, LOCAL if stats else NAME,
                                   port)).encode())
            got = b""
            while True:
                data = s.recv(65536)
                if not data:
                    break
                got += data
            s.close()
        head, _, body = got.partition(b"\r\n\r\n")
        return int(head.split(b" ")[1]), body.decode()

    def stats(self):
        code, text = self.ask("/_stats", stats=True)
        if code != 200:
            raise Failure("/_stats: %d" % code)
        return {k: int(v) for k, v in
                (line.split(" ") for line in text.splitlines())}

    def settled(self, seconds=20):
        """The counts, once no fiber is alive and no request."""
        deadline = time.monotonic() + seconds
        while True:
            said = self.stats()
            if (said["fit.fibers"], said["requests"]) == (0, 0):
                break
            if time.monotonic() > deadline:
                raise Failure("%d fibers and %d requests were left"
                              % (said["fit.fibers"], said["requests"]))
            time.sleep(0.05)
        ended = sum(v for k, v in said.items()
                    if k.startswith("requests_ended."))
        if said["requests_dispatched"] != ended:
            raise Failure("%d requests were dispatched and %d ended"
                          % (said["requests_dispatched"], ended))
        if said["fit.log_dropped"] != 0:
            raise Failure("the log lost %d lines" % said["fit.log_dropped"])
        said["begun"] = ended
        return said


def log_of(logs):
    with open(os.path.join(logs, "log"), encoding="ascii") as f:
        text = f.read()
    if SECRET in text:
        raise Failure("the log has what was sent: %r" % [
            l for l in text.splitlines() if SECRET in l][:2])
    rows = rows_of(text)
    odd = [k for k, _ in rows if k not in ("request", "connection", "event")]
    if odd:
        raise Failure("the log has a line that begins %r" % odd[0])
    asked = [f for k, f in rows if k == "request"]
    if len({f["id"] for f in asked}) != len(asked):
        raise Failure("the log has two lines for one request")
    return asked


# A file that sets nothing is refused, so one that changes nothing says so.
AS_IT_IS = "h1_idle_ms 15000\n"


def served(tree, prefix, app_dir, fn, more=(), tls=True, settings=AS_IT_IS,
           tls_from=None, options=()):
    """Runs @p fn(site) with @p settings in the example's file of them, and
    returns the log's requests."""
    logs = tempfile.mkdtemp(prefix="ghsrv-fit-")
    with open(os.path.join(logs, "settings"), "w") as f:
        f.write(settings)
    # What is asked for here comes from one address, and a hundred streams of
    # it at once are a load, not a client.
    stats_port = free_port()
    args = list(tls_from or (tls_args(tree) if tls else [])) + \
        list(TENANTS) + ["--threads", "2", "--log", os.path.join(logs, "log"),
         "--fibers-per-client", "1024", "--stats-port", str(stats_port),
         "--config", os.path.join(logs, "settings")] + list(more)
    counted = []

    def run(server, work):
        site = Site(server, work, logs, tree, tls, stats_port)
        with open(os.path.join(work, "stats_port"), "w") as f:
            f.write(str(stats_port))  # for fit_client.py
        fn(site)
        # A case that stopped the server has no counts to ask for. Any other
        # does, and one that is dead is found out here or as it is stopped.
        if server.status is None:
            counted.append(site.settled()["begun"])
    try:
        with_server(tree, prefix, app_dir, args, run, example="fit_server",
                    options=["-v", "%s:%s:z" % (logs, logs)] + list(options))
        asked = log_of(logs)
        if counted and len(asked) != counted[0]:
            raise Failure("the log has %d requests, and there were %d"
                          % (len(asked), counted[0]))
        return asked
    except Failure:
        with contextlib.suppress(OSError), \
                open(os.path.join(logs, "log"), errors="replace") as f:
            print("fit_cases: the log ends:\n" + "".join(f.readlines()[-6:]),
                  file=sys.stderr)
        raise
    finally:
        shutil.rmtree(logs, ignore_errors=True)


def on(asked, route):
    return [f for f in asked if f["route"] == route]


def expect_row(what, row, **want):
    for name, value in want.items():
        if row[name] != value:
            raise Failure("%s: the log says %s=%s, not %s"
                          % (what, name, row[name], value))


def fit_case(fn, **how):
    def case(tree, prefix, app_dir):
        return served(tree, prefix, app_dir, fn, **how)
    return case


# ---- curl ---------------------------------------------------------------------------

def near_misses(n):
    """@p n octets full of what might begin curl's boundary and does not go
    on to be it."""
    out = bytearray()
    while len(out) < n:
        out += b"\r\n--" + b"-" * (len(out) % 30) + os.urandom(37) + b"\r\n\r"
    return bytes(out[:n])


def send_file(site, data, *more):
    path = os.path.join(site.work, "payload")
    with open(path, "wb") as f:
        f.write(data)
    os.chmod(path, 0o644)
    return curl(site.work, site.port, "-F", "note=hello", "-F",
                "file=@payload;filename=a file.bin", *COOKIE, *more,
                path="/t/upload" + QUERY)


def curl_upload(tree, prefix, app_dir):
    """Forms of a field and a file: large, over both protocols, and one that
    comes slowly enough for the boundary to be cut anywhere."""
    def run(site):
        for size, more in ((3000001, ()), (3000001, ("--http2",)),
                           (20011, ("--limit-rate", "6007")), (0, ())):
            data = near_misses(size)
            headers, body, _ = send_file(site, data, *more)
            want = ('part=1 name="note" bytes=5 fnv1a=%s\n'
                    'part=2 name="file" filename="a file.bin" bytes=%d '
                    'fnv1a=%s\n' % (digest(b"hello"), size, digest(data)))
            if status(headers).split()[1:2] != ["200"] or body != want:
                raise Failure("an upload of %d octets %s: %r, %r"
                              % (size, " ".join(more), status(headers), body))
    asked = on(served(tree, prefix, app_dir, run), "/t/upload")
    if [f["protocol"] for f in asked] != [
            "HTTP/1.1", "HTTP/2", "HTTP/1.1", "HTTP/1.1"]:
        raise Failure("the uploads' protocols: %r" % asked)
    for f in asked:
        expect_row("an upload", f, status="200", outcome="complete",
                   cancel="none", method="POST")
        if int(f["in"]) < 200:
            raise Failure("an upload of %s octets" % f["in"])


def curl_refused(tree, prefix, app_dir):
    """A form from another origin, sent with Expect: refused before any of it
    is sent."""
    def run(site):
        headers, _body, _ = send_file(
            site, near_misses(3000001), "-H", "Origin: https://evil.example",
            "-H", "Expect: 100-continue", "--expect100-timeout", "20")
        if [l.split()[1] for l in headers.split("\r\n")
                if l.startswith("HTTP/")] != ["403"]:
            raise Failure("an upload from another origin was asked for: %r"
                          % headers)
    [f] = on(served(tree, prefix, app_dir, run), "/t/upload")
    expect_row("the refused upload", f, status="403")
    expect_row("the refused upload", f, **{"in": "0"})


def curl_export(tree, prefix, app_dir):
    """An export read to its end, and one left in the middle."""
    def run(site):
        rows = 300000
        _h, body, _ = curl(site.work, site.port, *COOKIE,
                           path="/t/export?rows=%d&q=%s" % (rows, SECRET))
        if body != "".join("%d,row %d\n" % (i, i) for i in range(rows)):
            raise Failure("the export came changed (%d octets)" % len(body))
        # More than it could send in the time it has.
        rc, out, err = peer("curl", site.work, [
            "curl", "-sS", "--http1.1", "--cacert", "root.pem", "--resolve",
            "%s:%d:%s" % (NAME, site.port, LOCAL), "--limit-rate", "200K",
            "--max-time", "2", "-o", "/dev/null", "-w", "%{http_code}",
            "https://%s:%d/t/export?rows=100000000" % (NAME, site.port)])
        if rc != 28 or out != "200":
            raise Failure("curl left an export with %d: %s %s"
                          % (rc, out, err[-800:]))
        site.settled()
    whole, left = on(served(tree, prefix, app_dir, run), "/t/export")
    expect_row("the export", whole, outcome="complete", cancel="none")
    expect_row("the export that was left", left, outcome="canceled",
               status="200")
    if left["cancel"] not in ("peer_reset", "connection_lost"):
        raise Failure("the export that was left: cancel=%s" % left["cancel"])


# ---- The process: reloads and the stop ------------------------------------------------

def line_with(stream, start, seconds=20):
    """The rest of the next line of @p stream that begins with @p start."""
    end = time.monotonic() + seconds
    while True:
        left = end - time.monotonic()
        if left <= 0 or not select.select([stream], [], [], left)[0]:
            raise Failure("the example never said %r" % start)
        # By the octet: what a buffer had taken, select would not see.
        line = b""
        while not line.endswith(b"\n"):
            octet = os.read(stream.fileno(), 1)
            if not octet:
                raise Failure("the example ended and never said %r" % start)
            line += octet
        line = line.decode()
        if line.startswith(start):
            return line[len(start):].strip()


class Kept:
    """A connection in the clear that is kept."""

    def __init__(self, port):
        self.s = socket.create_connection((LOCAL, port), 20)
        self.ask()

    def ask(self):
        self.s.sendall(b"GET /alive HTTP/1.1\r\nHost: x\r\n\r\n")
        got = self.s.recv(4096)
        if not got.startswith(b"HTTP/1.1 200 "):
            raise Failure("/alive: %r" % got[:100])

    def closed_within(self, seconds):
        self.s.settimeout(seconds)
        try:
            return self.s.recv(4096) == b""
        except socket.timeout:
            return False


def signals(tree, prefix, app_dir):
    """SIGHUP reads the settings again, for connections made after it, or for
    none when the file is no good; SIGTERM has /ready say so while the example
    goes on serving, and then has it exit 0."""
    # Each its own example, so that what a signal did is all there is to count.
    def reload(site, text):
        with open(os.path.join(site.logs, "settings"), "w") as f:
            f.write(text)
        site.server.proc.send_signal(signal.SIGHUP)
        return line_with(site.server.proc.stderr, "fit_server: settings: ")

    def emptied(site):
        said = reload(site, "")
        if said == "No error":
            raise Failure("an empty file was taken")
        if Kept(site.port).closed_within(2):
            raise Failure("a file that was refused changed something")

    def no_good(site):
        before = Kept(site.port)
        said = reload(site, "h1_idle_ms 700\nno_such_setting 1\n")
        if said == "No error":
            raise Failure("a file with no such setting was taken")
        after = Kept(site.port)
        if after.closed_within(2):
            raise Failure("part of a file that was refused was taken")
        before.ask()
        counts = site.settled()
        if counts["reloads.settings"] != 0:
            raise Failure("%d reloads, not 0" % counts["reloads.settings"])

    def run(site):
        before = Kept(site.port)
        said = reload(site, "h1_idle_ms 700 # soon\n")
        if said != "No error":
            raise Failure("the reload was not taken: %r" % said)
        after = Kept(site.port)
        if not after.closed_within(10):
            raise Failure("a connection made after the reload was not closed "
                          "by the setting it brought")
        before.ask()
        counts = site.settled()
        if (counts["reloads.settings"], counts["timeouts.h1_idle"]) != (1, 1):
            raise Failure("%d reloads and %d connections closed for quiet, "
                          "not 1 and 1" % (counts["reloads.settings"],
                                           counts["timeouts.h1_idle"]))
        if site.ask("/ready") != (200, "ready\n"):
            raise Failure("/ready before the stop: %r" % (site.ask("/ready"),))
        site.server.tell()
        deadline = time.monotonic() + 3
        while site.ask("/ready")[0] == 200:
            if time.monotonic() > deadline:
                raise Failure("/ready was 200 after the signal")
            time.sleep(0.02)
        if site.ask("/alive")[0] != 200:
            raise Failure("/alive once it was told to stop")
        rc, _took = site.server.stop()
        if rc != 0:
            raise Failure("the example exited %d" % rc)
    served(tree, prefix, app_dir, no_good, tls=False)
    served(tree, prefix, app_dir, emptied, tls=False,
           settings="h1_idle_ms 60000\n")
    served(tree, prefix, app_dir, run, tls=False,
           more=("--unready-ms", "4000"))


def chain_half_written(tree, prefix, app_dir):
    """A certificate file cut by whoever writes it, and a SIGHUP: refused by
    name, with the chain that was served served still."""
    keep = tempfile.mkdtemp(prefix="ghsrv-fit-")
    try:
        given = list(tls_args(tree))
        at = given.index("--cert") + 1
        path = os.path.join(keep, "chain.pem")
        with open(given[at]) as f:
            whole = f.read()
        with open(path, "w") as f:
            f.write(whole)
        given[at] = path

        def run(site):
            want = site.ask("/alive")
            with open(path, "w") as f:
                f.write(whole + whole[:len(whole) // 2])
            site.server.proc.send_signal(signal.SIGHUP)
            why = line_with(site.server.proc.stderr, "fit_server: " + path)
            said = line_with(site.server.proc.stderr,
                             "fit_server: certificates: ")
            if said == "No error" or "cut short" not in why:
                raise Failure("half a chain: %r, %r" % (why, said))
            if site.ask("/alive") != want:
                raise Failure("the site after a chain that was refused")
        served(tree, prefix, app_dir, run, tls_from=given,
               options=["-v", "%s:%s:z" % (keep, keep)])
    finally:
        shutil.rmtree(keep, ignore_errors=True)


# ---- h2load, the Go client and Python's h2 ---------------------------------------------

def load(path, route):
    requests = 100000

    def run(site):
        h2_cases.load(site.server, site.work, "https", requests, path)
        said = site.settled()
        # Those that asked for the counts are the rest.
        # A GOAWAY that answers h2load's own is no error, and one before it
        # would have left requests undone.
        errors = sum(v for k, v in said.items()
                     if k.startswith("h2_goaways_sent.")
                     and not k.endswith(".no_error"))
        if said["requests_ended.complete"] < requests or errors != 0:
            raise Failure("h2load over %s: %d completed, %d GOAWAY for errors"
                          % (path, said["requests_ended.complete"], errors))

    def case(tree, prefix, app_dir):
        got = len(on(served(tree, prefix, app_dir, run), route))
        if got != requests:
            raise Failure("the log has %d of h2load's %d requests"
                          % (got, requests))
    return case


def go_uploads(site):
    h2_cases.h2verify(site.server, site.work, True, ["-uploads"])
    # Twelve in each of three rounds are canceled on the way.
    said = site.settled()
    if said["requests_ended.canceled"] != 36:
        raise Failure("%d uploads were canceled, not 36"
                      % said["requests_ended.canceled"])


def h2_script(scenario):
    return lambda site: h2_cases.scripted(
        site.server, site.work, scenario, True, "fit_client.py")


def h2_stop(site):
    h2_cases.stopped_under(site.server, site.work, "fit_client.py")


# ---- slowhttptest --------------------------------------------------------------------

def slow(path, case, timer, settings=""):
    """slowhttptest's @p case over @p path: the clock named @p timer ends each
    of its connections, and with each its fiber."""
    def run(site):
        try:
            case.run(ENGINE, peers_image(), "http://%s:%d%s"
                     % (LOCAL, site.port, path), site.work)
        except slowhttp.Failure as why:
            raise Failure(str(why))
        got = site.settled()["timeouts." + timer]
        if got != slowhttp.CONNECTIONS:
            raise Failure("timeouts.%s is %d, not %d"
                          % (timer, got, slowhttp.CONNECTIONS))

    def whole(tree, prefix, app_dir):
        # Every connection is from one address.
        asked = served(
            tree, prefix, app_dir, run, tls=False,
            settings="net.max_connections_per_address %d\n%s"
            % (slowhttp.MAX_PER_ADDRESS, settings))
        timed = [f for f in on(asked, path.partition("?")[0])
                 if f["timeout"] == timer and f["outcome"] == "canceled"]
        if len(timed) != slowhttp.CONNECTIONS:
            raise Failure("the log has %d requests ended by %s, not %d"
                          % (len(timed), timer, slowhttp.CONNECTIONS))
    return whole


SLOW_BODY = slowhttp.Case(
    ["-B", "-i", "2", "-s", "100000", "-x", "10", "-f",
     "multipart/form-data; boundary=interop"], 20, 20 + slowhttp.SLACK, 60)
SLOW_READ = slowhttp.Case(
    ["-X", "-k", "1", "-n", "1", "-w", "1", "-y", "512", "-z", "400"], 20,
    20 + slowhttp.CLIENT_BUFFER_S + slowhttp.SLACK, 90)


# ---- haproxy --------------------------------------------------------------------------

def haproxy(tree, prefix, app_dir):
    """The client and the tenant through a listed proxy, which ends TLS; and
    the same field from a client that is no listed proxy, which says
    nothing."""
    def run(site):
        pem_bundle(tree, site.work)
        port = free_port()
        config = ("frontend f\n  mode http\n  bind %s:%d ssl crt "
                  "/work/haproxy.pem alpn http/1.1\n  default_backend b\n"
                  "backend b\n  mode http\n"
                  "  option forwarded proto host for\n  server s %s:%d\n"
                  % (LOCAL, port, LOCAL, site.port))
        with Haproxy(site.work, config, [port]):
            for name, tenant in ((NAME, "first"), ("a.toy.test", "second")):
                _h, body, _ = curl(site.work, port, "--interface", CLIENT,
                                   *COOKIE, name=name, path="/t/whoami" + QUERY)
                want = ("tenant=%s scheme=https client=%s:0 "
                        "source=forwarded\n" % (tenant, CLIENT))
                if body != want:
                    raise Failure("through the proxy: %r, not %r"
                                  % (body, want))
        _h, body, _ = curl(
            site.work, site.port, "--interface", CLIENT, "-H",
            "Forwarded: for=10.9.9.9;proto=https;host=a.toy.test",
            url="http://%s:%d/t/whoami" % (NAME, site.port))
        want = "tenant=first scheme=http client=%s:0 source=direct\n" % CLIENT
        if body != want:
            raise Failure("from no listed proxy: %r, not %r" % (body, want))
    asked = on(served(tree, prefix, app_dir, run, tls=False, more=(
        "--trusted-proxy", LOCAL + "/32", "--forwarded", "forwarded",
        "--gateway")), "/t/whoami")
    for f, source in zip(asked, ("proxy", "proxy", "direct")):
        f["client"] = f["client"].rpartition(":")[0]
        expect_row("the log of haproxy's", f, client=CLIENT, source=source)


# ---- The browsers ---------------------------------------------------------------------

def browser(name, package):
    def case(tree, prefix, app_dir):
        logs = tempfile.mkdtemp(prefix="ghsrv-fit-")
        with open(os.path.join(logs, "settings"), "w") as f:
            f.write("body_max_bytes %d\n" % (32 << 20))

        def run(server, work, drive):
            rc, out, err = drive("fit", timeout=600)
            if rc != 0 or "every check holds" not in out:
                raise Failure("%s: %s" % (name, (out + err)[-1500:]))
        try:
            with_browser(tree, prefix, app_dir, name, package,
                         tls_args(tree) + list(TENANTS) +
                         ["--log", os.path.join(logs, "log"),
                          "--config", os.path.join(logs, "settings")], run,
                         options=["-v", "%s:%s:z" % (logs, logs)],
                         example="fit_server")
            asked = log_of(logs)
        finally:
            shutil.rmtree(logs, ignore_errors=True)
        [f] = on(asked, "/t/upload")
        expect_row("the upload", f, status="200", outcome="complete",
                   protocol="HTTP/2")
        if int(f["in"]) < 20 << 20:
            raise Failure("the upload was of %s octets" % f["in"])
        got = [f["status"] for f in on(asked, "/t/form")]
        if got != ["200", "403"]:
            raise Failure("the forms were answered %r" % got)
    return case


CASES = [
    ("fit-curl-upload", curl_upload),
    ("fit-curl-refused", curl_refused),
    ("fit-curl-export", curl_export),
    ("fit-signals", signals),
    ("fit-chain-half-written", chain_half_written),
    ("fit-h2load-page", load("/t/page", "/t/page")),
    ("fit-h2load-export", load("/t/export?rows=100", "/t/export")),
    ("fit-go-uploads", fit_case(go_uploads)),
    ("fit-h2-resets", fit_case(h2_script("resets"))),
    ("fit-h2-windows", fit_case(h2_script("windows"))),
    ("fit-h2-goaway", fit_case(h2_stop)),
    ("fit-slow-body", slow("/t/upload", SLOW_BODY, "body_progress")),
    # The stall bound raised, as slow-read's is (slowhttp.py).
    ("fit-slow-read", slow("/t/export?rows=5000000", SLOW_READ,
                           "write_progress", "write_stall_ms 120000\n")),
    ("fit-haproxy", haproxy),
    ("fit-chromium", browser("chromium", "chromium")),
    ("fit-firefox", browser("firefox", "firefox-esr")),
]
