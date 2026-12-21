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
"""TLS 1.3 early data (RFC 8446 section 2.3, RFC 8470) against the echo
example, from the peers that send it: `openssl s_client`, curl, `gnutls-cli`,
haproxy in front, and a replay relay of this library's own.

interop.py runs these; CASES is what it reads. A peer sees only what crosses
the wire, and the deferral changes no octet a peer receives (the response
leaves after the handshake either way), so the cases hold what the wire does
show: the mark the echo example's `/early/...` routes report (`early=` says
whether the handler ran before the handshake completed, after it, or for a
request a gateway marked), the 425, the resend of refused early data, how
often a handler ran, and what a replay of a first flight did.

The servers run with `--ticket-key FILE`, so that tickets one issued another
resumes, and `--early-window W`. A server takes no early data for the first
R = 2W + 2 seconds of its life (RFC 8446 section 8.2), so a case that needs
early data accepted waits that long, and one that needs it refused does not.
"""

import contextlib
import os
import re
import shutil
import signal
import socket
import ssl
import tempfile
import time

import replay_relay
from common import EchoServer, Failure
from tls_cases import (LOCAL, fixtures, peer, s_client, said, status,
                       tls_args, workdir)

ALLOWANCE = 16384
# The seconds a ticket's reported age may be off, in the cases that wait for
# the store: a server takes no early data for 2 x this + 2 seconds.
WINDOW = 2
# The name's port in the replayed requests: both servers take it as theirs,
# because the flight is the same octets at each and a request for the other
# server's own port would be refused as misdirected.
AUTHORITY = 60999


def startup_seconds(window):
    return 2 * window + 2


def request(port, path, fields=""):
    """An HTTP/1.1 request that asks for the connection to close."""
    return ("GET %s HTTP/1.1\r\nHost: toy.test:%d\r\n%sConnection: close\r\n"
            "\r\n" % (path, port, fields)).encode()


class Servers:
    """Echo servers that share a ticket key, so that one's tickets resume at
    another. @p window is the age window of each (seconds) and @p store the
    most tickets each remembers (the default when None)."""

    def __init__(self, tree, prefix, app_dir, window=1, store=None, count=1,
                 extra=()):
        self.tree, self.prefix, self.app_dir = tree, prefix, app_dir
        self.window = window
        self.store = store
        self.count = count
        self.extra = list(extra)
        self.stack = contextlib.ExitStack()
        self.servers = []
        self.started = None

    def __enter__(self):
        self.keys = tempfile.mkdtemp(prefix="ghsrv-key-")
        os.chmod(self.keys, 0o755)
        self.key = os.path.join(self.keys, "ticket.key")
        with open(self.key, "wb") as f:
            f.write(os.urandom(48))
        os.chmod(self.key, 0o644)
        args = tls_args(self.tree, "--ticket-key", self.key, "--early-bytes",
                        str(ALLOWANCE), "--early-window", str(self.window))
        if self.store is not None:
            args += ["--early-store-max", str(self.store)]
        args += self.extra
        mount = ["-v", "%s:%s:z" % (self.keys, self.keys)]
        try:
            for _ in range(self.count):
                self.started = time.monotonic()
                self.servers.append(self.stack.enter_context(EchoServer(
                    self.tree, self.prefix, self.app_dir, args,
                    options=mount)))
        except BaseException:
            self.stack.close()
            shutil.rmtree(self.keys, ignore_errors=True)
            raise
        self.ports = [s.port for s in self.servers]
        self.port = self.ports[0]
        return self

    def wait_startup(self):
        """Until the youngest server is past the time it takes no early data."""
        left = self.started + startup_seconds(self.window) + 1.5 \
            - time.monotonic()
        if left > 0:
            time.sleep(left)

    def reload(self, n=0):
        """SIGHUP: the example reloads its TLS settings as they are."""
        self.servers[n].proc.send_signal(signal.SIGHUP)
        time.sleep(0.7)

    def __exit__(self, *exc):
        try:
            self.stack.__exit__(*exc)
        finally:
            shutil.rmtree(self.keys, ignore_errors=True)


@contextlib.contextmanager
def served(tree, prefix, app_dir, **kw):
    work = workdir(tree)
    try:
        with Servers(tree, prefix, app_dir, **kw) as srv:
            yield srv, work
    finally:
        shutil.rmtree(work, ignore_errors=True)


# ---- What a server says, and how often its handlers ran ---------------------------

def fetch(tree, port, path, name_port=None):
    """An ordinary request from this host, no early data: the body."""
    ctx = ssl.create_default_context(
        cafile=os.path.join(fixtures(tree), "root.pem"))
    data = b""
    with socket.create_connection((LOCAL, port), 10) as raw:
        with ctx.wrap_socket(raw, server_hostname="toy.test") as s:
            s.sendall(request(name_port or port, path))
            while True:
                try:
                    got = s.recv(65536)
                except (ssl.SSLError, OSError):
                    break
                if not got:
                    break
                data += got
    return data.partition(b"\r\n\r\n")[2].decode("latin-1")


def counts(tree, port, name_port=None):
    """How many times each route under /early/ has run: {safe, unsafe,
    refuse}."""
    facts = said(fetch(tree, port, "/early/count", name_port))
    try:
        return {k: int(facts[k]) for k in ("safe", "unsafe", "refuse")}
    except (KeyError, ValueError):
        raise Failure("/early/count said %r" % facts)


def delta(before, after):
    return {k: after[k] - before[k] for k in after}


def answers(out):
    """The responses in what a peer printed: [(status, facts)]."""
    found = []
    for block in re.split(r"(?=HTTP/1\.1 \d{3} )", out):
        m = re.match(r"HTTP/1\.1 (\d{3}) ", block)
        if m:
            found.append((int(m.group(1)), said(block.partition("\r\n\r\n")[2])))
    return found


def one_answer(what, out):
    got = answers(out)
    if len(got) != 1:
        raise Failure("%s: %d responses, not 1: %s"
                      % (what, len(got), out[-1500:]))
    return got[0]


# ---- openssl s_client --------------------------------------------------------------

def full(tree, work, port, tag, name_port=None):
    """A full handshake, from which s_client saves the session as tag.sess."""
    out = s_client(work, port, ["-tls1_3", "-alpn", "http/1.1", "-sess_out",
                                tag + ".sess", "-ign_eof"],
                   request(name_port or port, "/whoami"))
    if "scheme=https" not in out or not os.path.exists(
            os.path.join(work, tag + ".sess")):
        raise Failure("s_client: no session for %s: %s" % (tag, out[-800:]))
    return tag + ".sess"


def early(work, port, session, first, then=b"", hold=1, via=None,
          fragment=None):
    """s_client resuming @p session, sending @p first as early data and, once
    the handshake has completed, @p then (what a client sends again when its
    early data was refused). Returns everything it said."""
    with open(os.path.join(work, "early.req"), "wb") as f:
        f.write(first)
    more = ["-max_send_frag", str(fragment)] if fragment else []
    return s_client(work, via or port,
                    ["-tls1_3", "-alpn", "http/1.1", "-sess_in", session,
                     "-early_data", "early.req", "-ign_eof"] + more, then,
                    hold=hold)


def fate(out):
    """Whether s_client says its early data was accepted, rejected, or says
    nothing of it."""
    if re.search(r"Early data was accepted", out):
        return "accepted"
    if re.search(r"Early data was rejected", out):
        return "rejected"
    return "unreported"


def want_fate(what, out, want):
    if fate(out) != want:
        raise Failure("%s: s_client says its early data was %s, not %s: %s"
                      % (what, fate(out), want, out[-1500:]))


def s_client_early(tree, prefix, app_dir):
    """A resumption that sends a request as early data: a safe route runs
    before the handshake completes; one that is not safe waits for it; the
    refuse route is 425; and the `Early-Data` field of a gateway makes
    everything but a safe route 425. A reload changes nothing."""
    with served(tree, prefix, app_dir, window=WINDOW) as (srv, work):
        port = srv.port
        srv.wait_startup()

        def one(tag, path, fields="", then=b""):
            session = full(tree, work, port, tag)
            before = counts(tree, port)
            out = early(work, port, session,
                        request(port, path, fields), then)
            return out, delta(before, counts(tree, port))

        out, ran = one("safe", "/early/safe")
        want_fate("safe", out, "accepted")
        code, facts = one_answer("safe", out)
        if code != 200 or facts.get("early") != "before-handshake":
            raise Failure("safe route: %d %r: the handler did not run before "
                          "the handshake completed" % (code, facts))
        if ran != {"safe": 1, "unsafe": 0, "refuse": 0}:
            raise Failure("safe route ran %r" % ran)

        out, ran = one("unsafe", "/early/unsafe")
        want_fate("unsafe", out, "accepted")
        code, facts = one_answer("unsafe", out)
        if code != 200 or facts.get("early") != "deferred":
            raise Failure("an unsafe route: %d %r: it was not held for the "
                          "handshake" % (code, facts))
        if ran != {"safe": 0, "unsafe": 1, "refuse": 0}:
            raise Failure("an unsafe route ran %r, not once" % ran)

        out, ran = one("refuse", "/early/refuse")
        want_fate("refuse", out, "accepted")
        code, _ = one_answer("refuse", out)
        if code != 425 or ran != {"safe": 0, "unsafe": 0, "refuse": 0}:
            raise Failure("the refuse route: %d, ran %r, not 425 and never"
                          % (code, ran))

        # A gateway's field makes the request one whose waiting cannot make it
        # safe (RFC 8470 section 5.1), whether or not it came in early data.
        field = "Early-Data: 1\r\n"
        for tag, path, code, mark, runs in (
                ("fsafe", "/early/safe", 200, "forwarded",
                 {"safe": 1, "unsafe": 0, "refuse": 0}),
                ("funsafe", "/early/unsafe", 425, None,
                 {"safe": 0, "unsafe": 0, "refuse": 0}),
                ("frefuse", "/early/refuse", 425, None,
                 {"safe": 0, "unsafe": 0, "refuse": 0})):
            out, ran = one(tag, path, field)
            got, facts = one_answer(tag, out)
            if got != code or (mark and facts.get("early") != mark) \
                    or ran != runs:
                raise Failure("%s with Early-Data: %d %r, ran %r, not %d %r %r"
                              % (path, got, facts, ran, code, mark, runs))

        # A reload keeps the store and what the tickets carry.
        srv.reload()
        out, ran = one("reloaded", "/early/safe")
        want_fate("after a reload", out, "accepted")
        if ran["safe"] != 1:
            raise Failure("after a reload, the safe route ran %r" % ran)


def s_client_early_refused(tree, prefix, app_dir):
    """Early data a server will not take, and the client's resend: a server
    that has just started, and one whose store is full. In each the handshake
    completes and the request sent again is served once, as an ordinary one;
    and when the time has passed, early data is taken again."""
    again = None
    with served(tree, prefix, app_dir, window=WINDOW) as (srv, work):
        port = srv.port
        session = full(tree, work, port, "young")
        before = counts(tree, port)
        path = "/early/safe"
        out = early(work, port, session, request(port, path),
                    request(port, path))
        if fate(out) == "accepted":
            raise Failure("early data was accepted during startup: %s"
                          % out[-1500:])
        want_fate("startup", out, "rejected")
        code, facts = one_answer("startup", out)
        ran = delta(before, counts(tree, port))
        if code != 200 or facts.get("early") != "none" or ran["safe"] != 1:
            raise Failure("the resend after a refusal at startup: %d %r, the "
                          "handler ran %d times" % (code, facts, ran["safe"]))
        srv.wait_startup()
        session = full(tree, work, port, "grown")
        out = early(work, port, session, request(port, path))
        want_fate("after startup", out, "accepted")
        again = out
    del again

    with served(tree, prefix, app_dir, window=WINDOW, store=1) as (srv, work):
        port = srv.port
        srv.wait_startup()
        first = full(tree, work, port, "a")
        second = full(tree, work, port, "b")
        third = full(tree, work, port, "c")
        out = early(work, port, first, request(port, "/early/safe"))
        want_fate("the first ticket", out, "accepted")
        before = counts(tree, port)
        out = early(work, port, second, request(port, "/early/safe"),
                    request(port, "/early/safe"))
        if fate(out) == "accepted":
            raise Failure("early data was accepted by a full store: %s"
                          % out[-1500:])
        want_fate("a full store", out, "rejected")
        code, facts = one_answer("a full store", out)
        ran = delta(before, counts(tree, port))
        if code != 200 or facts.get("early") != "none" or ran["safe"] != 1:
            raise Failure("the resend after a refusal by a full store: %d %r, "
                          "the handler ran %d times"
                          % (code, facts, ran["safe"]))
        # Entries expire, and the capacity comes back.
        time.sleep(startup_seconds(WINDOW) + 1)
        out = early(work, port, third, request(port, "/early/safe"))
        want_fate("after the entry expired", out, "accepted")


# ---- curl ------------------------------------------------------------------------

def curl_two(work, port, second, first="/early/state", http="--http1.1"):
    """curl, in one invocation, fetching @p first and then @p second with
    early data allowed. Each request asks for its connection to close
    (HTTP/1.1; `--forbid-reuse` over HTTP/2, which has no such field), so
    that the second is on a new connection and resumes the first's session."""
    closing = ["--forbid-reuse"] if http == "--http2" else \
        ["-H", "Connection: close"]
    command = (["curl", "-sS", "-v", "--cacert", "root.pem", "--resolve",
                "toy.test:%d:%s" % (port, LOCAL), "--max-time", "30", "-D",
                "-", http, "--tls-earlydata"] + closing +
               ["-o", "first", "https://toy.test:%d%s" % (port, first),
                "-o", "second", "https://toy.test:%d%s" % (port, second)])
    rc, out, err = peer("curl", work, command)
    bodies = []
    for name in ("first", "second"):
        path = os.path.join(work, name)
        bodies.append(open(path, "rb").read().decode("latin-1")
                      if os.path.exists(path) else "")
        if os.path.exists(path):
            os.remove(path)
    if rc != 0:
        raise Failure("curl exited %d: %s" % (rc, err[-1500:]))
    return out, bodies, err


def curl_early(tree, prefix, app_dir):
    """curl's `--tls-earlydata`: the second of two transfers is a resumption.
    Accepted on a safe route, held on an unsafe one; and early data the
    server will not take (its store full) is sent again by curl, as ordinary
    data after the handshake, and the handler runs once."""
    with served(tree, prefix, app_dir, window=WINDOW, store=1) as (srv, work):
        port = srv.port
        srv.wait_startup()
        before = counts(tree, port)
        out, bodies, err = curl_two(work, port, "/early/safe")
        facts = said(bodies[1])
        ran = delta(before, counts(tree, port))
        if " 200" not in status(out):
            raise Failure("curl, a safe route: %r" % status(out))
        if facts.get("early") != "before-handshake" or ran["safe"] != 1:
            raise Failure("curl's early request to a safe route: %r, ran %r "
                          "(stderr: %s)" % (facts, ran, err[-5000:]))
        # The store holds its one entry for 2W + 2 seconds: curl's next
        # resumption is refused, and curl sends the request again.
        before = counts(tree, port)
        out, bodies, err = curl_two(work, port, "/early/safe")
        facts = said(bodies[1])
        ran = delta(before, counts(tree, port))
        if facts.get("early") != "none" or ran["safe"] != 1:
            raise Failure("curl, early data refused by a full store: %r, the "
                          "handler ran %d times, not once; the request was "
                          "not sent again, or was run twice (stderr: %s)"
                          % (facts, ran["safe"], err[-5000:]))
        time.sleep(startup_seconds(WINDOW) + 1)
        before = counts(tree, port)
        out, bodies, err = curl_two(work, port, "/early/unsafe")
        facts = said(bodies[1])
        ran = delta(before, counts(tree, port))
        if facts.get("early") != "deferred" or ran["unsafe"] != 1:
            raise Failure("curl's early request to an unsafe route: %r, ran "
                          "%r (stderr: %s)" % (facts, ran, err[-5000:]))


# ---- The replay relay ----------------------------------------------------------------

REPLAY_WINDOW = 8


def early_flight(tree, work, relay, port, via, tag, first, name_port=None):
    """The first flight of a client that resumes at @p port through @p relay
    and sends @p first as early data."""
    session = full(tree, work, port, tag, name_port)
    out = early(work, port, session, first, via=relay.port, fragment=2048)
    want_fate(tag, out, "accepted")
    return relay.flight(), out


def padded(port, path, kilobytes=6):
    """A request whose head is long enough to be sent as several records
    (the client is asked to cut them at 2048 octets)."""
    pad = "".join("X-Pad-%d: %s\r\n" % (i, "a" * 1000)
                  for i in range(kilobytes))
    return request(port, path, pad)


def replay_relay_case(tree, prefix, app_dir):
    """A byte-for-byte replay of a first flight with early data (RFC 8446
    section 8): to the same server, which has the ticket in its store; and to
    a second server of the same ticket key with an empty store, where only
    what the application called safe runs before a handshake that a replay
    cannot complete. The relay also loses, doubles and reorders records and
    sends the flight in pieces."""
    with served(tree, prefix, app_dir, window=REPLAY_WINDOW, count=2,
            extra=["--authority-port", str(AUTHORITY)]) as \
            (srv, work):
        a, b = srv.ports
        srv.wait_startup()
        relay = replay_relay.Relay(a)
        try:
            replay_relay_run(tree, work, srv, relay, a, b)
        finally:
            relay.close()


def replay_relay_run(tree, work, srv, relay, a, b):
    def counted(port):
        return counts(tree, port, AUTHORITY)

    def original(tag, path):
        """A client's early request to the first server, through the relay:
        its first flight and what it was answered."""
        flight, out = early_flight(tree, work, relay, a, relay.port, tag,
                                   padded(AUTHORITY, path), AUTHORITY)
        if len(replay_relay.early_records(flight)) < 2:
            raise Failure("the recorded flight has %d early records, and the "
                          "mutations need two"
                          % len(replay_relay.early_records(flight)))
        return flight, one_answer("the original " + tag, out)

    def psk(what, port, parts, **kw):
        said_, _closed = replay_relay.replay(port, parts, **kw)
        if replay_relay.selected_psk(said_) != 0:
            raise Failure("%s: the server did not accept the pre-shared key "
                          "(a replay is a handshake that goes on without its "
                          "early data)" % what)

    start_a, start_b = counted(a), counted(b)

    # ---- a safe request: its replay to the same server, whose store holds
    # its ticket, and to a second server whose store is empty.
    safe, (code, facts) = original("s1", "/early/safe")
    if code != 200 or facts.get("early") != "before-handshake":
        raise Failure("the original safe request: %d %r" % (code, facts))
    psk("a replay of the safe flight to the same server", a, [safe])
    psk("a replay of the safe flight in 2 pieces", a,
        replay_relay.cut(safe, 2), gap=0.05)
    psk("a replay of the safe flight in 7 pieces", a,
        replay_relay.cut(safe, 7), gap=0.05)
    psk("a replay of the safe flight to a second server", b, [safe])
    time.sleep(0.3)
    got_a, got_b = delta(start_a, counted(a)), delta(start_b, counted(b))
    if got_b["safe"] != 1:
        raise Failure("a replay of a safe request to a server with an empty "
                      "store ran it %d times, not once: the replay was not "
                      "fresh to TLS, so nothing here was tested; or its early "
                      "data was refused" % got_b["safe"])
    if got_a["safe"] != 1:
        raise Failure("replays to the same server ran the safe handler "
                      "%d times in all, not once: a replay ran twice"
                      % got_a["safe"])
    # Replayed again, it is a replay at the second server too.
    psk("a second replay of the safe flight to a second server", b, [safe])
    time.sleep(0.3)
    if delta(start_b, counted(b))["safe"] != 1:
        raise Failure("a second replay to the second server ran the safe "
                      "handler again: a replay ran twice")

    # ---- an unsafe request: it ran once, after its handshake; its replays
    # never run it, at either server.
    mid_a, mid_b = counted(a), counted(b)
    unsafe, (code, facts) = original("u1", "/early/unsafe")
    if code != 200 or facts.get("early") != "deferred":
        raise Failure("the original unsafe request: %d %r" % (code, facts))
    psk("a replay of the unsafe flight to the same server", a, [unsafe])
    psk("a replay of the unsafe flight to a second server", b, [unsafe])
    time.sleep(0.3)
    got_a, got_b = delta(mid_a, counted(a)), delta(mid_b, counted(b))
    if got_a != {"safe": 0, "unsafe": 1, "refuse": 0}:
        raise Failure("the unsafe request and its replay to the same server "
                      "ran %r, not the original's one run" % got_a)
    if got_b != {"safe": 0, "unsafe": 0, "refuse": 0}:
        raise Failure("a replay to a second server ran %r: an unsafe handler "
                      "ran before a handshake that a replay cannot complete"
                      % got_b)

    # ---- a flight with a record lost, doubled or reordered, and one cut in
    # the middle of a record, to a server that has not seen its ticket.
    fresh, _ = original("s2", "/early/safe")
    base = counted(b)
    for name, mutated in (
            ("a lost record", replay_relay.drop(fresh, 0)),
            ("a doubled record", replay_relay.duplicate(fresh, 0)),
            ("reordered records", replay_relay.swap(fresh, 0))):
        replay_relay.replay(b, [mutated])
        time.sleep(0.2)
        got = delta(base, counted(b))
        if got["unsafe"] or got["refuse"]:
            raise Failure("%s: a handler ran, %r" % (name, got))
    if not fetch(tree, b, "/early/count", AUTHORITY):
        raise Failure("the second server stopped answering")

    # ---- a reload keeps the store: the original's replay to the same server
    # after it is refused, and the second server, the control, takes it.
    flight, _ = original("s3", "/early/safe")
    srv.reload(0)
    base_a, base_b = counted(a), counted(b)
    replay_relay.replay(a, [flight])
    replay_relay.replay(b, [flight])
    time.sleep(0.3)
    got_a, got_b = delta(base_a, counted(a)), delta(base_b, counted(b))
    if got_b["safe"] != 1:
        raise Failure("after a reload, the control (a second server) ran the "
                      "safe request %d times: the replay was not fresh"
                      % got_b["safe"])
    if got_a["safe"] != 0:
        raise Failure("after a reload, a replay to the same server ran the "
                      "safe handler: the store did not survive the reload")


CASES = [
    ("s_client-early", s_client_early),
    ("s_client-early-refused", s_client_early_refused),
    ("curl-early", curl_early),
    ("replay-relay", replay_relay_case),
]
