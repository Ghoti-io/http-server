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
import select
import shutil
import signal
import socket
import ssl
import tempfile
import threading
import time

import common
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
        # A copy of the certificate, which `reload` changes to see that the
        # server read it again.
        self.chain = os.path.join(self.keys, "chain.pem")
        shutil.copyfile(os.path.join(fixtures(self.tree), "toy.pem"),
                        self.chain)
        os.chmod(self.chain, 0o644)
        args = tls_args(self.tree, "--ticket-key", self.key, "--early-bytes",
                        str(ALLOWANCE), "--early-window", str(self.window))
        args[args.index("--cert") + 1] = self.chain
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

    def reload(self, work, n=0):
        """SIGHUP: the example reads its certificate file again and reloads.
        The file is given the root as well first, so that a reload that
        happened is seen on the wire: the server has to say it took it, and
        then to send two certificates where it sent one."""
        port = self.ports[n]
        before = chain_sent(work, port)
        with open(os.path.join(fixtures(self.tree), "root.pem"), "rb") as f:
            root = f.read()
        with open(self.chain, "ab") as f:
            f.write(root)
        proc = self.servers[n].proc
        proc.send_signal(signal.SIGHUP)
        said_ = line_from(proc.stderr, "echo_server: reload: ", 15)
        if said_ != "echo_server: reload: No error":
            raise Failure("the reload was not taken: %r" % said_)
        after = chain_sent(work, port)
        if (before, after) != (1, 2):
            raise Failure("the reload did not take: the server sent %d "
                          "certificates before it and %d after, not 1 and 2"
                          % (before, after))

    def __exit__(self, *exc):
        try:
            self.stack.__exit__(*exc)
        finally:
            shutil.rmtree(self.keys, ignore_errors=True)


def line_from(stream, start, seconds):
    """The next line of @p stream that begins with @p start, or None if none
    comes in @p seconds."""
    end = time.monotonic() + seconds
    while True:
        left = end - time.monotonic()
        if left <= 0 or not select.select([stream], [], [], left)[0]:
            return None
        line = stream.readline()
        if not line:
            return None
        if line.startswith(start):
            return line.rstrip("\n")


def chain_sent(work, port):
    """How many certificates the server sends in a full handshake."""
    out = s_client(work, port, ["-tls1_3", "-showcerts"])
    # Each entry is "N s:subject"; its PEM follows.
    listed = out.partition("Certificate chain\n")[2]
    listed = listed.partition("\nServer certificate")[0]
    found = re.findall(r"(?m)^ *\d+ s:", listed)
    if not found:
        raise Failure("s_client listed no certificate chain: %s" % out[-800:])
    return len(found)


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


def offers_early(tree, port):
    """Fails unless the tickets of the listener at @p port carry an allowance
    for early data (RFC 9846 section 4.7.1), as `openssl sess_id` reads one.
    A case that expects a client to send none proves nothing without it."""
    work = workdir(tree)
    try:
        session = full(tree, work, port, "offer")
        _rc, out, err = peer("openssl", work, ["openssl", "sess_id", "-in",
                                               session, "-noout", "-text"])
        found = re.search(r"Max Early Data: (\d+)", out)
        if not found or int(found.group(1)) != ALLOWANCE:
            raise Failure("the listener's tickets carry no early data: "
                          "openssl reads %r (%s)"
                          % (found.group(1) if found else None, err[-500:]))
    finally:
        shutil.rmtree(work, ignore_errors=True)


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
        srv.reload(work)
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

def curl_two(work, port, second, first="/early/state", offer=True, h2=False):
    """curl, in one invocation, fetching @p first and then @p second with
    early data allowed, the second on a new connection that resumes the
    first's session. Over HTTP/1.1 each request asks for its connection to
    close. HTTP/2 has no `Connection` field to ask for it with: the transfers
    are spaced 3 seconds apart, so that a server whose idle time is shorter
    than that has sent GOAWAY (RFC 9113 section 6.8) before the second.
    (A second invocation joined with `--next` was not sent early.)"""
    if h2:
        way = ["--http2", "--rate", "20/m"]
    else:
        way = ["--http1.1", "-H", "Connection: close"]
    command = (["curl", "-sS", "-v", "--cacert", "root.pem", "--resolve",
                "toy.test:%d:%s" % (port, LOCAL), "--max-time", "30", "-D",
                "-"] + way + (["--tls-earlydata"] if offer else []) +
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


def curl_fate(err):
    """Whether curl says its early data was accepted, rejected, or says
    nothing of it."""
    if re.search(r"(?i)server accepted \d+ bytes of (TLS )?early data", err):
        return "accepted"
    if re.search(r"(?i)rejected[^\n]*early data|early data[^\n]*rejected",
                 err):
        return "rejected"
    return "unreported"


def want_curl_fate(what, err, want):
    if curl_fate(err) != want:
        raise Failure("%s: curl says its early data was %s, not %s: %s"
                      % (what, curl_fate(err), want, err[-5000:]))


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
        want_curl_fate("a safe route", err, "accepted")
        if " 200" not in status(out):
            raise Failure("curl, a safe route: %r" % status(out))
        if facts.get("early") != "before-handshake" or ran["safe"] != 1:
            raise Failure("curl's early request to a safe route: %r, ran %r "
                          "(stderr: %s)" % (facts, ran, err[-5000:]))
        # The store holds its one entry for 2W + 2 seconds: curl's next
        # resumption is refused, and curl sends the request again.
        before = counts(tree, port)
        out, bodies, err = curl_two(work, port, "/early/safe", offer=True)
        want_curl_fate("a full store", err, "rejected")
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
        want_curl_fate("an unsafe route", err, "accepted")
        facts = said(bodies[1])
        ran = delta(before, counts(tree, port))
        if facts.get("early") != "deferred" or ran["unsafe"] != 1:
            raise Failure("curl's early request to an unsafe route: %r, ran "
                          "%r (stderr: %s)" % (facts, ran, err[-5000:]))



def curl_early_h2(tree, prefix, app_dir):
    """curl's `--tls-earlydata` over HTTP/2: the second transfer resumes on a
    new connection, the first having been retired by the server's GOAWAY. A
    safe route runs before the handshake completes, an unsafe one after it,
    and the refuse route is 425."""
    with served(tree, prefix, app_dir, window=WINDOW,
            extra=["--idle-ms", "1000"]) as (srv, work):
        port = srv.port
        srv.wait_startup()
        for path, want, mark, runs in (
                ("/early/safe", "200", "before-handshake",
                 {"safe": 1, "unsafe": 0, "refuse": 0}),
                ("/early/unsafe", "200", "deferred",
                 {"safe": 0, "unsafe": 1, "refuse": 0}),
                ("/early/refuse", "425", None,
                 {"safe": 0, "unsafe": 0, "refuse": 0})):
            before = counts(tree, port)
            out, bodies, err = curl_two(work, port, path, h2=True)
            want_curl_fate("over h2, " + path, err, "accepted")
            facts = said(bodies[1])
            ran = delta(before, counts(tree, port))
            if status(out).split(" ")[:2] != ["HTTP/2", want] or ran != runs \
                    or (mark and (facts.get("early") != mark or
                                  facts.get("protocol") != "HTTP/2")):
                raise Failure("curl over h2, %s: %r %r, ran %r, not %s %r %r "
                              "(stderr: %s)" % (path, status(out), facts, ran,
                                                want, mark, runs, err[-5000:]))


# ---- The replay relay ----------------------------------------------------------------

# A flight is replayed several times over, and its ticket's age is as old as
# the flight by then: seconds on a machine that is busy, and past the window
# the server rightly takes no pre-shared key. This is far past what the
# replays take, and costs twice as long in the wait for the servers' start.
REPLAY_WINDOW = 30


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
    cannot complete. The relay also sends the flight in pieces."""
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

    # ---- a reload keeps the store: the original's replay to the same server
    # after it is refused, and the second server, the control, takes it.
    flight, _ = original("s3", "/early/safe")
    srv.reload(work)
    base_a, base_b = counted(a), counted(b)
    psk("a replay after a reload to the same server", a, [flight])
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



# Where a damaged flight is cut in two, and how long between the halves: what
# is ahead of the damage is read before the damage is.
DAMAGE_GAP = 0.3


def damaged_flight(port):
    """Three requests sent as one flight of early data: a safe one and an
    unsafe one, both in its first record, and a long one behind them, so that
    there are records left to lose, double and reorder."""
    def one(path, fields="Connection: keep-alive\r\n"):
        return ("GET %s HTTP/1.1\r\nHost: toy.test:%d\r\n%s\r\n"
                % (path, port, fields)).encode()
    return one("/early/safe") + one("/early/unsafe") + \
        padded(port, "/early/safe")


def replay_damaged_case(tree, prefix, app_dir):
    """A replayed first flight with a record lost, doubled or reordered, to a
    server with the ticket key and an empty store. Each takes a ticket of its
    own, so that each is a flight whose early data that server takes. What is
    ahead of the damage runs if it is safe, which shows that the early data
    was taken and read; the unsafe request beside it, complete and held, never
    runs when the connection fails under it."""
    with served(tree, prefix, app_dir, window=REPLAY_WINDOW, count=2,
            extra=["--authority-port", str(AUTHORITY)]) as \
            (srv, work):
        a, b = srv.ports
        srv.wait_startup()
        relay = replay_relay.Relay(a)
        try:
            # (what, how, the record it is, the first record that differs)
            for tag, name, mutate, nth, differs in (
                    ("d0", "the first record doubled",
                     replay_relay.duplicate, 0, 1),
                    ("d1", "a later record doubled",
                     replay_relay.duplicate, 1, 2),
                    ("l1", "a record lost", replay_relay.drop, 1, 1),
                    ("s1", "two records exchanged", replay_relay.swap, 1, 1)):
                flight, _out = early_flight(tree, work, relay, a, relay.port,
                                            tag, damaged_flight(AUTHORITY),
                                            AUTHORITY)
                if len(replay_relay.early_records(flight)) < 3:
                    raise Failure("the recorded flight has %d early records, "
                                  "and the mutations need three"
                                  % len(replay_relay.early_records(flight)))
                parts = replay_relay.split_before_early(mutate(flight, nth),
                                                        differs)
                base_b = counts(tree, b, AUTHORITY)
                said_, _closed = replay_relay.replay(b, parts, gap=DAMAGE_GAP)
                if replay_relay.selected_psk(said_) != 0:
                    raise Failure("%s: the server did not accept the "
                                  "pre-shared key, so nothing here was tested"
                                  % name)
                time.sleep(0.5)
                got = delta(base_b, counts(tree, b, AUTHORITY))
                if got["unsafe"] or got["refuse"]:
                    raise Failure("%s: the connection failed and ran an unsafe "
                                  "handler, %r" % (name, got))
                if got["safe"] != 1:
                    raise Failure("%s: the safe request ahead of the damage "
                                  "ran %d times, not once: the early data was "
                                  "not taken, so the unsafe one was never held"
                                  % (name, got["safe"]))
        finally:
            relay.close()


# ---- gnutls-cli ----------------------------------------------------------------------

def gnutls_early(tree, prefix, app_dir):
    """gnutls-cli resuming a session of an early-data listener, whose tickets
    carry the allowance. With gnutls-cli 3.8.9 the `--earlydata` option,
    with `--resume`, ends in "error sending early data" before the second
    connection sends anything, against this example and against `openssl
    s_server -early_data` alike, so no request of its own reaches the server
    early. A gnutls-cli that sends one must be run as early data, and is."""
    from tls_cases import gnutls
    with served(tree, prefix, app_dir, window=WINDOW) as (srv, work):
        port = srv.port
        srv.wait_startup()
        offers_early(tree, port)
        with open(os.path.join(work, "early.req"), "wb") as f:
            f.write(request(port, "/early/safe"))
        base = ["--priority", "NORMAL:-VERS-ALL:+VERS-TLS1.3",
                "--sni-hostname", "toy.test", "--alpn", "http/1.1"]
        before = counts(tree, port)
        rc, out = gnutls(work, port, base + ["--resume"],
                         request(port, "/early/safe"))
        ran = delta(before, counts(tree, port))
        if rc != 0 or "This is a resumed session" not in out:
            raise Failure("gnutls-cli did not resume with early data "
                          "enabled: exit %d: %s" % (rc, out[-1500:]))
        code, facts = one_answer("gnutls-cli", out)
        if code != 200 or facts.get("early") != "none" or \
                ran != {"safe": 1, "unsafe": 0, "refuse": 0}:
            raise Failure("gnutls-cli's ordinary request: %d %r, ran %r: a "
                          "request that was not early is marked, or ran "
                          "twice" % (code, facts, ran))

        before = counts(tree, port)
        rc, out = gnutls(work, port, base + ["--resume",
                                             "--earlydata=early.req"], b"")
        ran = delta(before, counts(tree, port))
        if "error sending early data" in out:
            if ran != {"safe": 0, "unsafe": 0, "refuse": 0}:
                raise Failure("gnutls-cli sent no early data, and a handler "
                              "ran: %r" % ran)
        elif ran["safe"] != 1:
            raise Failure("gnutls-cli sent early data and the safe route ran "
                          "%d times, not once: %s" % (ran["safe"], out[-1500:]))
        if not fetch(tree, port, "/early/count"):
            raise Failure("the server stopped answering")


# ---- haproxy ----------------------------------------------------------------------

def plain(port, path, fields="", source=None):
    """A request in the clear, from the address @p source of this host if
    given: the status and the facts."""
    s = socket.socket()
    if source:
        s.bind((source, 0))
    s.settimeout(10)
    s.connect((LOCAL, port))
    s.sendall(request(port, path, fields))
    data = b""
    while True:
        try:
            got = s.recv(65536)
        except OSError:
            break
        if not got:
            break
        data += got
    s.close()
    head, _, body = data.decode("latin-1").partition("\r\n\r\n")
    code = int(head.split(" ", 2)[1]) if head.startswith("HTTP/") else 0
    return code, said(body)


def plain_counts(port):
    code, facts = plain(port, "/early/count")
    try:
        return {k: int(facts[k]) for k in ("safe", "unsafe", "refuse")}
    except (KeyError, ValueError):
        raise Failure("/early/count said %d %r" % (code, facts))


NONE = {"safe": 0, "unsafe": 0, "refuse": 0}


# How long a client's Finished is held back from a gateway, in seconds.
HELD = 4


# What a gateway forwards before its handshake with a client has completed
# would have to be marked `Early-Data` (RFC 8470 section 5.1), and what it sends
# on from a replayed flight, whose handshake never completes, would be run. The
# two checks below fail a gateway, at @p port, that forwards any of it; @p ran
# says how often the handlers behind it have run.

def held_client_forwards_nothing(tree, work, port, ran):
    """A live client whose Finished is held back for HELD seconds: nothing of
    its early data reaches a handler while it is."""
    session = full(tree, work, port, "held")
    relay = replay_relay.Relay(port, settle=HELD)
    before = ran()
    out = []
    client = threading.Thread(target=lambda: out.append(early(
        work, port, session, request(port, "/early/safe"), via=relay.port,
        hold=HELD + 3)))
    client.start()
    try:
        if not relay.spoke.wait(60):
            raise Failure("the gateway answered no first flight")
        time.sleep(HELD - 1)
        held = delta(before, ran())
    finally:
        client.join()
        relay.close()
    if held != NONE:
        raise Failure("the gateway forwarded early data before its handshake "
                      "completed: ran %r while the client's Finished was held "
                      "back" % held)
    if not out:
        raise Failure("the held client did not end: %s"
                      % "; ".join(common.THREADS))
    # The control: it was early data, and it went on after the handshake.
    want_fate("the held client", out[0], "accepted")
    after = delta(before, ran())
    if after != {"safe": 1, "unsafe": 0, "refuse": 0}:
        raise Failure("the held client's request ran %r, not once" % after)


def unseen_flight_forwards_nothing(tree, work, port, ran):
    """A first flight the gateway has never seen, from a client that cannot
    finish: what a recorded flight is to a gateway that has not had it."""
    for tag, path in (("unseen-s", "/early/safe"),
                      ("unseen-u", "/early/unsafe")):
        session = full(tree, work, port, tag)
        at, take = replay_relay.capture()
        early(work, port, session, request(port, path), via=at)
        flight = take()
        before = ran()
        said_, _closed = replay_relay.replay(port, [flight], listen=4)
        if replay_relay.selected_psk(said_) != 0:
            raise Failure("%s: the gateway did not accept the pre-shared key, "
                          "so nothing here was tested" % path)
        got = delta(before, ran())
        if got != NONE:
            raise Failure("the gateway forwarded early data before its "
                          "handshake completed: a flight that cannot finish "
                          "ran %r" % got)


def haproxy_early(tree, prefix, app_dir):
    """haproxy with `allow-0rtt` terminating TLS in front of a cleartext
    listener that lists it as a gateway. haproxy 3.0.11 takes the early data
    (s_client says so) and holds the request until its handshake with the
    client has completed, so there is nothing for it to mark: the request
    reaches the example with no `Early-Data` field, and a flight that cannot
    finish reaches it not at all. What a gateway that does add the field gets
    is run here with the field sent by the client, which haproxy passes on,
    and from an address the listener does not list."""
    from common import free_port
    from tls_cases import CLIENT, Haproxy, curl, pem_bundle
    work = workdir(tree)
    try:
        with EchoServer(tree, prefix, app_dir,
                        ["--trusted-proxy", LOCAL + "/32", "--forwarded",
                         "forwarded", "--gateway"]) as server:
            pem_bundle(tree, work)
            port = free_port()
            config = ("frontend f\n  mode http\n  bind %s:%d ssl crt "
                      "/work/haproxy.pem alpn http/1.1 allow-0rtt\n"
                      "  default_backend b\n"
                      "backend b\n  mode http\n"
                      "  option forwarded proto host for\n"
                      "  server s %s:%d\n" % (LOCAL, port, LOCAL,
                                                 server.port))
            with Haproxy(work, config, [port]):
                origin = server.port

                def ran(fn):
                    before = plain_counts(origin)
                    got = fn()
                    return got, delta(before, plain_counts(origin))

                behind = lambda: plain_counts(origin)
                held_client_forwards_nothing(tree, work, port, behind)
                unseen_flight_forwards_nothing(tree, work, port, behind)

                # The client's early data, through haproxy.
                for tag, path in (("hs", "/early/safe"),
                                  ("hu", "/early/unsafe"),
                                  ("hr", "/early/refuse")):
                    session = full(tree, work, port, tag)
                    out, did = ran(lambda: early(work, port, session,
                                                 request(port, path)))
                    code, facts = one_answer("through haproxy " + path, out)
                    marked = facts.get("early")
                    if code == 200 and marked in ("none", "forwarded") and \
                            sum(did.values()) == 1:
                        continue
                    if code == 425 and did == NONE:
                        continue
                    raise Failure("%s through haproxy: %d %r, ran %r: not an "
                                  "ordinary request run once, nor a 425 that "
                                  "ran nothing" % (path, code, facts, did))

                # The field a client sends itself, which haproxy passes on.
                field = ["-H", "Early-Data: 1"]
                for path, want, mark, runs in (
                        ("/early/safe", 200, "forwarded",
                         {"safe": 1, "unsafe": 0, "refuse": 0}),
                        ("/early/unsafe", 425, None, NONE),
                        ("/early/refuse", 425, None, NONE)):
                    try:
                        (headers, body, _), did = ran(
                            lambda: curl(work, port, *field, path=path))
                    except Failure as why:
                        raise Failure("%s with Early-Data: 1 through haproxy "
                                      "was not answered: %s"
                                      % (path, str(why)[-300:]))
                    code = int(status(headers).split(" ")[1])
                    facts = said(body)
                    if code != want or (mark and facts.get("early") != mark) \
                            or did != runs:
                        raise Failure("%s with Early-Data: 1 through haproxy: "
                                      "%d %r, ran %r, not %d %r %r"
                                      % (path, code, facts, did, want, mark,
                                         runs))

                # Without it, the same routes run and wait for nothing.
                (headers, body, _), did = ran(
                    lambda: curl(work, port, path="/early/unsafe"))
                facts = said(body)
                if " 200" not in status(headers) or \
                        facts.get("early") != "none" or \
                        did != {"safe": 0, "unsafe": 1, "refuse": 0}:
                    raise Failure("an ordinary request through haproxy: %s %r, "
                                  "ran %r" % (status(headers), facts, did))

                # Believed from a peer the listener does not list, too.
                for path, want, mark, runs in (
                        ("/early/safe", 200, "forwarded",
                         {"safe": 1, "unsafe": 0, "refuse": 0}),
                        ("/early/unsafe", 425, None, NONE)):
                    (code, facts), did = ran(
                        lambda: plain(origin, path, "Early-Data: 1\r\n",
                                      source=CLIENT))
                    if code != want or (mark and facts.get("early") != mark) \
                            or did != runs:
                        raise Failure("%s with Early-Data: 1 from an unlisted "
                                      "peer: %d %r, ran %r, not %d %r %r"
                                      % (path, code, facts, did, want, mark,
                                         runs))
    finally:
        shutil.rmtree(work, ignore_errors=True)


# ---- Browsers ---------------------------------------------------------------------

# What each browser, as pinned, does with early data against this example.
# Chromium 153 sends none; Firefox ESR 140 sends a GET on some resumptions.
# A browser that does the other thing fails its case, so that the change is
# looked at, not absorbed.
BROWSER_SENDS = {"chromium": False, "firefox": True}
# What a page on each route may say of its request.
BROWSER_MARKS = {"/early/state": ("none", "before-handshake"),
                 "/early/safe": ("none", "before-handshake"),
                 "/early/unsafe": ("none", "deferred"),
                 "/early/refuse": ("none",)}


def browser_early(name, package):
    """A browser loading the early routes one after another, from a server
    whose tickets carry an allowance; not every load is a resumption. Every
    page is answered; a page on the refuse route is one that was not early
    (whether an early one was refused first does not show here); what ran
    early was safe, and nothing ran twice."""
    def case(tree, prefix, app_dir):
        import json
        from browser_cases import with_browser

        def run(server, work, drive):
            rc, out, err = drive("early")
            line = [l for l in out.splitlines()
                    if l.startswith("browser_client: %s early " % name)]
            if rc != 0 or not line:
                raise Failure("%s: exit %d: %s" % (name, rc,
                                                    (out + err)[-1500:]))
            seen = json.loads(line[0].split(" early ", 1)[1])
            sent = 0
            loads = {}
            for path, navigation, facts in seen[:-1]:
                loads[path] = loads.get(path, 0) + 1
                if facts.get("early") not in BROWSER_MARKS[path]:
                    raise Failure("%s: %s was marked %r: %r"
                                  % (name, path, facts.get("early"), seen))
                if facts.get("early") != "none":
                    sent += 1
            count = {k: int(v) for k, v in seen[-1][2].items()}
            for path, key in (("/early/safe", "safe"),
                              ("/early/unsafe", "unsafe"),
                              ("/early/refuse", "refuse")):
                if count[key] != loads[path]:
                    raise Failure("%s: the %s route ran %d times for %d "
                                  "loads (%r)" % (name, key, count[key],
                                                  loads[path], seen))
            print("early_cases: %s sent %d of %d requests as early data"
                  % (name, sent, len(seen) - 1))
            if BROWSER_SENDS[name] != (sent > 0):
                raise Failure("%s %s early data in %d of %d loads; it was "
                              "pinned as %s" % (
                                  name, "sent" if sent else "sent no", sent,
                                  len(seen) - 1,
                                  "sending it" if BROWSER_SENDS[name]
                                  else "sending none"))
        keys = tempfile.mkdtemp(prefix="ghsrv-key-")
        try:
            os.chmod(keys, 0o755)
            key = os.path.join(keys, "ticket.key")
            with open(key, "wb") as f:
                f.write(os.urandom(48))
            os.chmod(key, 0o644)
            args = tls_args(tree, "--ticket-key", key, "--early-bytes",
                            str(ALLOWANCE), "--early-window", "1",
                            "--idle-ms", "1000")
            mount = ["-v", "%s:%s:z" % (keys, keys)]
            # The browser's server is on a network of the browser's own, so
            # what such a server offers is asked of one started the same way.
            with EchoServer(tree, prefix, app_dir, args,
                            options=mount) as offered:
                offers_early(tree, offered.port)
            with_browser(tree, prefix, app_dir, name, package, args,
                         run, options=mount)
        finally:
            shutil.rmtree(keys, ignore_errors=True)
    return case


CASES = [
    ("s_client-early", s_client_early),
    ("s_client-early-refused", s_client_early_refused),
    ("curl-early", curl_early),
    ("curl-early-h2", curl_early_h2),
    ("replay-relay", replay_relay_case),
    ("replay-damaged", replay_damaged_case),
    ("gnutls-early", gnutls_early),
    ("haproxy-early", haproxy_early),
    ("chromium-early", browser_early("chromium", "chromium")),
    ("firefox-early", browser_early("firefox", "firefox-esr")),
]
