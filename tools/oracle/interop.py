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
"""Interoperability: independent peers against the examples (curl,
slowhttptest, `openssl s_client`, `gnutls-cli`, testssl.sh, haproxy, nghttp
and h2load).

    interop.py check  --tree DIR --prefix DIR [--build KIND] [--only CASE]... [--repeat N]
    interop.py plants --tree DIR --prefix DIR [--build KIND] [--only PLANT]...
    interop.py stub   --tree DIR --prefix DIR [--build KIND] [--only CASE]...
    interop.py peers  --tree DIR --prefix DIR [--build KIND]
    interop.py all    --tree DIR --prefix DIR [--build KIND]
                      each with [--jobs N] [--containers N]

`check` builds the tree's examples in the build image (`make examples`, of the
kind --build names: release, or debug, which the libraries under --prefix then
have to be too), runs every case once
(--repeat N times) against it, and fails if any run of any case does.
`plants` builds one copy of the tree and for each plant a copy of that copy
with one defect planted by an exact textual edit, and requires that the case
written for that defect fail, and that it pass on the first copy; an anchor
that does not match exactly once is an error of its own, never a pass. Each
of those cases is run too against a server that does nothing (stub.c), which
must not make it say what it says of the defect: a text that a dead server
gives shows nothing. `stub` is that alone, with the cases no plant has too.
`peers` builds one copy with a plant for every peer in it
(containers/PEERS) and requires each peer's case to fail as that plant makes
it, all in one run; and for each peer a copy with every plant but its own,
where that peer has to pass.
`all` is all of it, each case run once. `--only` runs the cases or plants it
names and no others, for working on one; the make targets run them all.

Each case and each plant is a process of its own (this file with the mode
`one`, which says how it went to the scheduler, runner.py). They run --jobs at
a time, by default as many as the machine's CPUs and memory are good for, with
--containers containers at most among them (two for each job);
those that judge seconds run after the rest, a few together. One that does not
end in its limit is stopped and has failed. The verdicts are counted against
the names that were to run, so one that is missing fails the run by its name.

Runs on a host with a container engine (podman or docker; $GHSRV_CONTAINER
names one), never inside the build image. The examples run in the build
image ($GHSRV_BUILD_IMAGE, default ghoti-build:gcc16), against the
libraries under --prefix, and each peer in the image containers/IMAGES names
for it; all of them share the host's network, so the peers reach the example
on 127.0.0.1.

Before anything runs, each peer is asked for its version, the package and the
program both; each image, the build image too, for the base it stands on, its
packages, and any file that is not as its package has it; and each image built
here for the files it was built from: any that is not what containers/ has
fails the run. A drift is never skipped.
"""

import argparse
import hashlib
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import traceback

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import browser_cases  # noqa: E402
import common  # noqa: E402
import early_cases  # noqa: E402
import fit_cases  # noqa: E402
import h2_cases  # noqa: E402
import handshake_cases  # noqa: E402
import h2spec_cases  # noqa: E402
import lifetime  # noqa: E402
import peers  # noqa: E402
import runner  # noqa: E402
import slowhttp  # noqa: E402
import revocation_cases  # noqa: E402
import tls_cases  # noqa: E402
import ws_autobahn  # noqa: E402
import ws_peer_cases  # noqa: E402
from ws_plants import WS_PLANTS  # noqa: E402
from common import (BUILD_IMAGE, ENGINE, EchoServer, Failure, NotStarted,  # noqa: E402
                    check_pins, engine_args, never_started, peers_image)

# The revocation, post-handshake and early data cases run as TLS cases.
tls_cases.CASES.extend(handshake_cases.CASES)
tls_cases.CASES.extend(revocation_cases.CASES)
tls_cases.CASES.extend(early_cases.CASES)


# The most a client's and a build's container lives (lifetime.py).
CLIENT_LIFETIME = 600
BUILD_LIFETIME = 3600

# ---- curl ------------------------------------------------------------------------

def curl(work, *args):
    """Runs curl in the peers' image; returns (headers, body, stderr)."""
    cmd = lifetime.command(
        ENGINE, peers_image(),
        ["curl", "-sS", "-v", "-D", "/work/headers", "-o", "/work/body",
         "--max-time", "30"] + list(args), CLIENT_LIFETIME,
        ["--network", "host"] + engine_args() +
        ["-v", "%s:/work:z" % work, "-w", "/work"])
    r = subprocess.run(cmd, capture_output=True)
    never_started("curl", r.returncode, r.stderr)
    if r.returncode != 0:
        raise Failure("curl %s exited %d: %s" % (" ".join(args), r.returncode,
                                                 r.stderr.decode(errors="replace")))
    with open(os.path.join(work, "headers"), "rb") as f:
        headers = f.read().decode("latin-1")
    with open(os.path.join(work, "body"), "rb") as f:
        body = f.read()
    return headers, body, r.stderr.decode(errors="replace")


def responses(headers):
    """The final responses' header blocks, interim (1xx) ones left out."""
    blocks = [b for b in headers.split("\r\n\r\n") if b.strip()]
    return [b for b in blocks if not re.match(r"HTTP/1\.[01] 1\d\d ", b)]


def expect_common(name, block, status=200, kept=True):
    """The status, a Date and no Server; and, for a response on a connection
    that is kept (every case but HTTP/1.0 and a stop), no Connection field:
    persistence is HTTP/1.1's default and the server says nothing of it."""
    if not block.startswith("HTTP/1.1 %d " % status):
        raise Failure("%s: status line %r" % (name, block.split("\r\n")[0]))
    if kept and field(block, "connection") is not None:
        raise Failure("%s: Connection: %s on a kept connection"
                      % (name, field(block, "connection")))
    lines = [l.lower() for l in block.split("\r\n")[1:]]
    if not any(l.startswith("date: ") for l in lines):
        raise Failure("%s: no Date" % name)
    if any(l.startswith("server:") for l in lines):
        raise Failure("%s: a Server field" % name)


def field(block, name):
    for line in block.split("\r\n")[1:]:
        k, _, v = line.partition(":")
        if k.strip().lower() == name:
            return v.strip()
    return None


def body_file(work, n, seed):
    data = bytes((seed + i * 7 + (i >> 9)) % 251 for i in range(n))
    with open(os.path.join(work, "payload"), "wb") as f:
        f.write(data)
    return data


def sha(data):
    return hashlib.sha256(data).hexdigest()


def case_get(server, work):
    headers, body, _ = curl(work, server.url("/a?b=c"))
    [block] = responses(headers)
    expect_common("GET", block)
    if body != b"" or field(block, "content-length") != "0":
        raise Failure("GET: body %r" % body[:40])


def case_head(server, work):
    # Two on one connection: body bytes after the first head would be read
    # as the start of the second response. (curl -I writes the head to its
    # output too, so the output is no witness.)
    headers, _body, err = curl(work, "-I", server.url("/1"), server.url("/2"))
    blocks = responses(headers)
    if len(blocks) != 2:
        raise Failure("HEAD: %d responses" % len(blocks))
    for b in blocks:
        expect_common("HEAD", b)
    if len(re.findall(r"Connected to 127\.0\.0\.1", err)) != 1:
        raise Failure("HEAD: curl connected more than once")


# The drain bound (GHSRV_DEFAULT_H1_MAX_DRAIN_BYTES): the echo begins its
# response at its first read, and a response begun with more content than
# this still to come says close, in case the handler never reads it. An
# upload below it is answered on a kept connection; one well above it may or
# may not be, by how much has arrived when the echo begins, so its response
# may say close and, when it does, the connection must close. Chunked
# content still to come has no length to set against the bound, so a
# chunked upload's response may say close at any size.
DRAIN_BOUND = 64 << 10


def kept_or_closed(name, block, err):
    connection = field(block, "connection")
    if connection is None:
        return
    if connection.lower() != "close":
        raise Failure("%s: Connection: %s" % (name, connection))
    if "Closing connection" not in err and "shutting down connection" not in err:
        raise Failure("%s: Connection: close, and the connection was kept"
                      % name)


def case_post_length(server, work):
    small = body_file(work, DRAIN_BOUND // 2, 4)
    headers, body, _ = curl(work, "--data-binary", "@payload",
                            "-H", "Expect:", server.url("/post"))
    [block] = responses(headers)
    expect_common("POST below the drain bound", block)
    if sha(body) != sha(small):
        raise Failure("POST below the drain bound: the body came back changed")
    data = body_file(work, 300000, 1)
    headers, body, err = curl(work, "--data-binary", "@payload",
                              "-H", "Expect:", server.url("/post"))
    [block] = responses(headers)
    expect_common("POST", block, kept=False)
    kept_or_closed("POST", block, err)
    if field(block, "content-length") != str(len(data)):
        raise Failure("POST: Content-Length %r" % field(block, "content-length"))
    if sha(body) != sha(data):
        raise Failure("POST: the body came back changed")


def case_chunked(server, work):
    # Chunked content still to come when the echo begins has no length to
    # set against the drain bound, so that response says close whatever the
    # size; kept_or_closed then requires the close.
    data = body_file(work, 200000, 2)
    headers, body, err = curl(work, "--data-binary", "@payload", "-H", "Expect:",
                              "-H", "Transfer-Encoding: chunked",
                              server.url("/chunked"))
    [block] = responses(headers)
    expect_common("chunked", block, kept=False)
    kept_or_closed("chunked", block, err)
    if (field(block, "transfer-encoding") or "").lower() != "chunked":
        raise Failure("chunked: response not chunked")
    if sha(body) != sha(data):
        raise Failure("chunked: the body came back changed")


def case_expect(server, work):
    data = body_file(work, 5000, 3)
    headers, body, err = curl(work, "--data-binary", "@payload",
                              "-H", "Expect: 100-continue",
                              "--expect100-timeout", "20",
                              server.url("/expect"))
    if not re.search(r"^HTTP/1\.1 100 ", headers, re.M):
        raise Failure("Expect: no 100 Continue before the final response")
    [block] = responses(headers)
    expect_common("Expect", block)
    if sha(body) != sha(data):
        raise Failure("Expect: the body came back changed")
    if "Done waiting for 100-continue" in err:
        raise Failure("Expect: curl gave up waiting for the 100")


def case_reuse(server, work):
    headers, _body, err = curl(work, server.url("/1"), server.url("/2"),
                               server.url("/3"))
    blocks = responses(headers)
    if len(blocks) != 3:
        raise Failure("one connection: %d responses" % len(blocks))
    for b in blocks:
        expect_common("one connection", b)
    if len(re.findall(r"Connected to 127\.0\.0\.1", err)) != 1:
        raise Failure("one connection: curl connected more than once")


def case_http10(server, work):
    headers, _body, err = curl(work, "--http1.0", server.url())
    [block] = responses(headers)
    expect_common("HTTP/1.0", block, kept=False)
    if (field(block, "connection") or "").lower() != "close":
        raise Failure("HTTP/1.0: no Connection: close")
    if "Closing connection" not in err and "shutting down connection" not in err:
        raise Failure("HTTP/1.0: the connection was kept")


def stop_case(sig, busy):
    """The example stopped by @p sig, idle or with a download under way: idle,
    it has answered a request and the client has gone. It stops with five
    seconds for exchanges under way: idle, it exits 0 at
    once; busy, the download (STOP_SIZE at STOP_RATE, about two seconds)
    finishes whole and the example then exits 0, having waited for it. The
    download's head went out before the stop, as a kept connection's, so it
    carries no Connection field; the stop's close follows it."""
    def run(tree, prefix, app_dir):
        work = tempfile.mkdtemp(prefix="ghsrv-stop-")
        label = "%s %s" % ({signal.SIGINT: "SIGINT", signal.SIGTERM: "SIGTERM"}[sig],
                           "busy" if busy else "idle")
        try:
            with EchoServer(tree, prefix, app_dir,
                            ["--size", str(STOP_SIZE)]) as server:
                dl = None
                if busy:
                    dl = subprocess.Popen(
                        lifetime.command(
                            ENGINE, peers_image(),
                            ["curl", "-sS", "-D", "/work/headers",
                             "-o", "/work/body", "--limit-rate", STOP_RATE,
                             "--max-time", "30", server.url("/big")],
                            CLIENT_LIFETIME,
                            ["--network", "host"] + engine_args() +
                            ["-v", "%s:/work:z" % work, "-w", "/work"]),
                        stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                    # Under way: the first bytes are in.
                    deadline = time.monotonic() + 20
                    body = os.path.join(work, "body")
                    while time.monotonic() < deadline and (
                            not os.path.exists(body) or
                            os.path.getsize(body) == 0):
                        time.sleep(0.05)
                    if not os.path.exists(body) or os.path.getsize(body) == 0:
                        dl.kill()
                        raise Failure("%s: the download never began" % label)
                else:
                    [block] = responses(curl(work, server.url("/"))[0])
                    expect_common(label, block)
                rc, took = server.stop(sig)
                if busy and took < 1.0:
                    raise Failure("%s: the example exited %.1f s after the "
                                  "signal, before a download of about two "
                                  "seconds could finish" % (label, took))
                if rc != 0:
                    raise Failure("%s: the example exited %d" % (label, rc))
                if not busy and took > 5:
                    raise Failure("%s: an idle example took %.1f s to stop"
                                  % (label, took))
                if busy:
                    _out, err = dl.communicate(timeout=60)
                    never_started("curl", dl.returncode, err)
                    if dl.returncode != 0:
                        raise Failure("%s: curl exited %d: %s" % (
                            label, dl.returncode, err.decode(errors="replace")))
                    with open(os.path.join(work, "headers"), "rb") as f:
                        [block] = responses(f.read().decode("latin-1"))
                    expect_common(label, block)
                    if os.path.getsize(os.path.join(work, "body")) != STOP_SIZE:
                        raise Failure("%s: %d of %d bytes" % (
                            label, os.path.getsize(os.path.join(work, "body")),
                            STOP_SIZE))
        finally:
            shutil.rmtree(work, ignore_errors=True)
    return run


# 2 MB at 1 MB a second: long enough that an example which does not wait
# for it exits well before it could finish.
STOP_SIZE = 2000000
STOP_RATE = "1M"

STOP_CASES = [
    ("stop-sigint-idle", stop_case(signal.SIGINT, False)),
    ("stop-sigterm-idle", stop_case(signal.SIGTERM, False)),
    ("stop-sigint-busy", stop_case(signal.SIGINT, True)),
    ("stop-sigterm-busy", stop_case(signal.SIGTERM, True)),
]


CURL_CASES = [
    ("curl-get", case_get),
    ("curl-head", case_head),
    ("curl-post-length", case_post_length),
    ("curl-chunked", case_chunked),
    ("curl-expect-100", case_expect),
    ("curl-one-connection", case_reuse),
    ("curl-http10", case_http10),
]


# The cases a whole `check` runs and the plants `plants` does, as numbers that
# are written down: one that stops being listed, or is added and never counted,
# fails the gate.
EXPECTED_CASES = 171
EXPECTED_PLANTS = 141


def curl_case(fn):
    def run(tree, prefix, app_dir):
        work = tempfile.mkdtemp(prefix="ghsrv-interop-")
        try:
            with EchoServer(tree, prefix, app_dir) as server:
                fn(server, work)
        finally:
            shutil.rmtree(work, ignore_errors=True)
    return run


def slow_case(case):
    def run(tree, prefix, app_dir):
        work = tempfile.mkdtemp(prefix="ghsrv-slow-")
        try:
            with EchoServer(tree, prefix, app_dir, case.server_args) as srv:
                case.run(ENGINE, peers_image(), srv.url(), work)
        except slowhttp.Failure as why:
            raise Failure(str(why))
        finally:
            shutil.rmtree(work, ignore_errors=True)
        return "first close on second %d, last on %d; timeout %d s, bound " \
               "%d s" % (case.first_close, case.last_close, case.timeout_s,
                         case.bound_s)
    return run


# Each case: (name, fn(tree, prefix, app_dir)), which raises Failure or
# returns what there is to say about a pass (nothing, for most).
CASES = ([(n, curl_case(fn)) for n, fn in CURL_CASES] + STOP_CASES +
         [(n, slow_case(c)) for n, c in slowhttp.CASES] + tls_cases.CASES +
         h2_cases.CASES + h2spec_cases.CASES + browser_cases.CASES +
         fit_cases.CASES + ws_autobahn.CASES + ws_peer_cases.CASES)
# Narrower runs of a case, for a plant to be seen at; `check` runs none.
PLANT_CASES = ws_autobahn.PLANT_CASES


# ---- What a task is given -------------------------------------------------------------

# Cases that judge how many seconds something took run in the quiet phase.
QUIET = ("slow-", "fit-slow-", "stop-", "s_client-pha-clock")

# (the beginning of the name, its limit in seconds, about how long it takes);
# the first that fits. A limit is far past what the case takes on a loaded
# machine: it is there for a case that hangs. The seconds were measured, eight
# at a time on 32 threads; the longest start first, so that the run is not left
# waiting for one of them alone.
TIMES = [("autobahn-%s-%s" % (mode, part), 7500,
          cost * (2 if mode.startswith("h2") else 1))
         for part, cost in (("12.2", 420), ("12.5", 420), ("12.3", 260),
                            ("13", 210)) for mode in ws_autobahn.MODES] + [
    ("autobahn-", 7500, 60),
    ("ws-chromium", 900, 30),
    ("testssl", 1800, 40),
    ("h2spec-", 900, 18),
    ("ws-firefox", 900, 17),
    ("replay-", 900, 90),       # most of it a wait
    ("fit-h2load-page", 900, 13),
    ("fit-signals", 900, 13),
    ("", 900, 5),
]
BUILD_LIMIT = 1800

# How many containers a case has at the same time (runner.py keeps the sum of
# those that run in its bound, and lifetime.py each case to its own): the
# server and its peer, where nothing else is said.
CONTAINERS = [
    ("autobahn-h2", 3),         # the bridge to HTTP/2
    ("haproxy-early", 4),       # with a second example, in its plants
    ("haproxy-", 3),
    ("fit-haproxy", 3),
    ("ws-haproxy-", 3),
    ("openssl-ocsp-shared", 4),  # the responder, and two clients at once
    ("openssl-ocsp-", 3),       # the responder
    ("replay-", 3),
    ("", 2),
]


def times(case):
    return next((limit, cost) for start, limit, cost in TIMES
                if case.startswith(start))


def containers(case):
    return next(n for start, n in CONTAINERS if case.startswith(start))


# ---- The plants ------------------------------------------------------------------------

def edit(copy, path, old, new):
    target = os.path.join(copy, path)
    text = open(target).read()
    if text.count(old) != 1:
        raise Failure("THE PATCH DID NOT APPLY (anchor matched %d times), "
                      "nothing was tested" % text.count(old))
    open(target, "w").write(text.replace(old, new))


# One stream's octets answered on another: each run of content is replaced by
# the same length of what the run before it, on another stream, carried. The
# routing, the lengths and the flow-control credit are left alone, so that no
# request waits for octets that went elsewhere: the client is always answered,
# and what it is answered is wrong.
CROSSED_STREAMS = [(
    "  memcpy(r->body + r->body_len, ev->data, ev->len);\n",
    "  {\n"
    "    static _Thread_local uint8_t other[65536];\n"
    "    static _Thread_local uint64_t whose;\n"
    "    memcpy(r->body + r->body_len, ev->data, ev->len);\n"
    "    if (ev->len <= sizeof other) {\n"
    "      if (whose != 0 && whose != ev->exchange) {\n"
    "        memcpy(r->body + r->body_len, other, ev->len);\n"
    "      }\n"
    "      memcpy(other, ev->data, ev->len);\n"
    "      whose = ev->exchange;\n"
    "    }\n"
    "  }\n")]

TIMEOUTS_UNCOUNTED = [("  engine->stats.timeouts[which]++;\n",
                       "  (void)engine;\n  (void)which;\n")]

ENDS_UNCOUNTED = [
    ("  s->stats.requests_ended[r->end.outcome]++;\n",
     "  if (s->stats.requests_ended[r->end.outcome] % 1000 != 999) {\n"
     "    s->stats.requests_ended[r->end.outcome]++;\n  }\n")]

# A window the peer opens by its SETTINGS wakes no writer.
WINDOW_UNHEARD = [("    h->settings_seen = 1;\n    restate_all(h);",
                   "    h->settings_seen = 1;")]

# The example's reload, not made; and a listener's allowance, not set.
RELOAD_NOTHING = ("opt_reload_tls(&tls.opt, server, listener)",
                  "GHSRV_OK")
NO_ALLOWANCE = ("    if (max_early != 0) {\n      b->config.max_early_data",
                "    if (max_early != 0 && 0) {\n      b->config.max_early_data")


# The haproxy case's check @p name, pointed at the example taking early data
# instead of at the gateway.
def _forwarding_early(name):
    indent = " " * 16
    call = "%s(tree, work, port, behind)\n" % name
    return (indent + call,
            indent + "with served(tree, prefix, app_dir, window=12) as \\\n"
            + indent + "        (early_srv, early_work):\n"
            + indent + "    early_srv.wait_startup()\n"
            + indent + "    %s(\n" % name
            + indent + "        tree, early_work, early_srv.port,\n"
            + indent + "        lambda: counts(tree, early_srv.port))\n")

ANSWER_DROPPED = [(
    "    GCFETCH_Result r = s->host.answer(s->host.ctx, w->index, kind, f->buf, f->len);",
    "    GCFETCH_Result r = s->host.answer(s->host.ctx, w->index, kind, f->buf, 0);")]
HARD_IGNORED = [(
    "        t->revocation_hard ? GTLS_REVOCATION_HARD : GTLS_REVOCATION_SOFT;",
    "        GTLS_REVOCATION_SOFT;")]
NO_TLS12 = [("  o->config.versions = GTLS_VERSION_TLS12 | GTLS_VERSION_TLS13;",
             "  o->config.versions = GTLS_VERSION_TLS13;")]
ANY_NAME = [("  o->settings.strict_server_name = GNIO_SNI_STRICT_AUTO;",
             "  o->settings.strict_server_name = GNIO_SNI_STRICT_OFF;")]


def crash(n):
    """A server that is killed by its own defect as its @p n'th connection is
    torn down, when the client has been answered."""
    return [("  driver_free(d, in_call);\n}\n\n// Leaves what the connection",
             "  driver_free(d, in_call);\n  static size_t gone_by;\n"
             "  if (__atomic_add_fetch(&gone_by, 1, __ATOMIC_SEQ_CST) == %d) {\n"
             "    __builtin_trap();\n  }\n}\n\n// Leaves what the connection"
             % n)]


def worker(line):
    """A plant in the scheduler's own worker, at the start of the mode `one`:
    @p line runs in place of the task."""
    return [('    """The mode `one`: a task of the scheduler\'s."""' "\n",
             '    """The mode `one`: a task of the scheduler\'s."""\n    '
             + line + "\n")]


# Each plant: (name, file, case it must fail, [(old, new), ...]). Each takes
# the mechanism away whole: a timer is both armed (the deadline) and run. One
# in this file or in runner.py is seen by a whole `check` of its case.
PLANTS = [
    # The scheduler: a worker that dies, a case that never ends, a name that
    # is not put in the queue, one that is put there twice.
    ("interop-worker-lost", "tools/oracle/interop.py", "curl-get",
     worker("os.kill(os.getpid(), signal.SIGKILL)")),
    ("interop-worker-quiet", "tools/oracle/interop.py", "curl-get",
     worker("sys.exit(0)")),
    ("interop-case-stuck", "tools/oracle/interop.py", "curl-get",
     worker("time.sleep(3600)") + [('    ("", 900, 5),\n', '    ("", 5, 5),\n')]),
    ("interop-name-skipped", "tools/oracle/interop.py", "curl-get",
     [("        tasks.append(runner." "Task(\n",
       "        0 and tasks.append(runner.Task(\n")]),
    ("interop-name-twice", "tools/oracle/interop.py", "curl-get",
     [("    return names, " "tasks\n", "    return names, tasks * 2\n")]),
    # The lists of known differences: a row that is no longer so, a row for a
    # case or finding there is not, and a difference no row names.
    ("interop-h2spec-list-wrong", "tools/oracle/h2spec-known-differences.tsv",
     "h2spec-cleartext",
     [("tls,cleartext\thttp2/5.3.1\tSends HEADERS frame that depends on itself",
       "tls,cleartext\thttp2/5.3.1\tSends HEADERS frame that depends on none"),
      ("cleartext\thttp2/3.5\tSends invalid connection preface",
       "cleartext\thttp2/3.5\tSends client connection preface")]),
    ("interop-testssl-list-wrong", "tools/oracle/testssl-known-differences.tsv",
     "testssl",
     [("own,native,nist\tcert_extlifeSpan", "own,native,nist\tcert_nothing"),
      ("own,native,nist\tcert_revocation",
       "own,native,nist\tcert_chain_of_trust")]),
    ("interop-autobahn-list-wrong",
     "tools/oracle/autobahn-known-differences.tsv", "autobahn-ws-default-9",
     [("\nws-default\t9.1.4\t", "\nws-default\t9.1.3\t"),
      ("\nws-default\t9.1.5\t", "\nws-default\t9.1.55\t")]),
    ("interop-carriers-list-wrong", "tools/oracle/ws-browser-carriers.tsv",
     "ws-chromium", [("chromium\th2\t", "chromium\th1\t")]),
    # What Chromium says when the page's HTTP/2 connection does not carry it.
    ("interop-chromium-ws-not-offered", "src/engine/h2.c", "ws-chromium",
     [("  cl->enable_connect_protocol = e->ws_enabled != 0;",
       "  cl->enable_connect_protocol = 0;")]),
    # A container the engine cannot start, and a case that has more of them
    # than it said.
    ("interop-container-unstarted", "tools/oracle/common.py", "curl-get",
     [('opts = ["--network", ' 'network]', 'opts = ["--network", "nowhere-" + network]')]),
    ("interop-containers-uncounted", "tools/oracle/interop.py", "curl-get",
     [('    ("", 2),' '\n', '    ("", 1),\n')]),
    # A stop that does not come to an end, in each of its three ways: a shell
    # between the engine and the server that keeps the signal to itself; a
    # server that takes it and never stops; and a client of the engine's that
    # stays when the container has ended.
    ("interop-stop-undelivered", "tools/oracle/common.py", "stop-sigterm-idle",
     [('ENGINE, BUILD_IMAGE, [self.exe, ' '"--port", "0"]',
       'ENGINE, BUILD_IMAGE, ["sh", "-c", "trap : TERM; \\"$0\\" \\"$@\\" & "\n'
       '            "while kill -0 $!; do wait $!; done 2>/dev/null", self.exe, '
       '"--port", "0"]')]),
    ("interop-stop-unended", "examples/echo_server.c", "stop-sigterm-idle",
     [("  (void)ghsrv_server_stop(server, opt_stop_ms(5000));",
       "  while (opt_stop_ms(1) != 0) {\n    gcu_thread_sleep(100);\n  }\n"
       "  (void)ghsrv_server_stop(server, opt_stop_ms(5000));")]),
    ("interop-stop-unreturned", "tools/oracle/common.py", "stop-sigterm-idle",
     [('        self.proc = ' 'subprocess.Popen(self.cmd,',
       '        self.proc = subprocess.Popen([sys.executable, "-c",\n'
       '            "import signal, subprocess, sys, time\\n"\n'
       '            "p = subprocess.Popen(sys.argv[1:])\\n"\n'
       '            "signal.signal(15, lambda *_: p.send_signal(15))\\n"\n'
       '            "p.wait(); time.sleep(600)"] + self.cmd,')]),
    # What a handshake settles.
    ("interop-client-cert-lost", "src/driver/tls_info.c", "curl-client-cert",
     [("  info->client_auth = auth;\n",
       "  info->client_auth = GTLS_CLIENT_AUTH_NOT_REQUESTED;\n")]),
    ("interop-s_client-no-tls12", "examples/options.h", "s_client-versions",
     NO_TLS12),
    ("interop-s_client-any-name", "examples/options.h", "s_client-sni",
     ANY_NAME),
    ("interop-renegotiation-unheard", "src/driver/driver.c",
     "s_client-renegotiation",
     [("  } else if (d->session != NULL &&\n      ghsrv_session_renegotiation",
       "  } else if (d->session != NULL && d->conn == NULL &&\n"
       "      ghsrv_session_renegotiation")]),
    ("interop-testssl-nist-ignored", "examples/options.h", "testssl-nist",
     [("  if (o->nist) {\n", "  if (o->nist && o->id_count == 0) {\n")]),
    # How a list or a status is asked for.
    ("interop-ocsp-long-get", "fetch:src/fetch/request.c", "openssl-ocsp-post",
     [("    if (cr == GCERT_OK && n <= GCFETCH_GET_URL_MAX &&",
       "    if (cr == GCERT_OK && n <= 4096 &&")]),
    ("interop-ocsp-unknown-served", "examples/echo_server.c",
     "openssl-ocsp-unknown", HARD_IGNORED),
    ("interop-ocsp-no-nonce", "examples/echo_server.c", "openssl-ocsp-nonce",
     [("        ? GTLS_REVOCATION_FETCH_NONCE : GTLS_REVOCATION_FETCH_ON;",
       "        ? GTLS_REVOCATION_FETCH_ON : GTLS_REVOCATION_FETCH_ON;")]),
    ("interop-ocsp-unshared", "fetch:src/fetch/fetch.c", "openssl-ocsp-shared",
     [("    if (!f->nonce && !f->done && f->kind == kind && f->bound == bound &&",
       "    if (f->done && f->kind == kind && f->bound == bound &&")]),
    ("interop-crl-type-read", "fetch:src/fetch/fetch.c", "crl-content-type",
     [('    if (name_is(&f, "transfer-encoding") && !value_is(&f, "chunked")) {',
       '    if ((name_is(&f, "content-type") &&\n'
       '            !value_is(&f, "application/pkix-crl")) ||\n'
       '        (name_is(&f, "transfer-encoding") && !value_is(&f, "chunked"))) {')]),
    # The question after the handshake.
    ("interop-pha-demand-softened", "examples/echo_server.c",
     "s_client-pha-declined",
     [("        echo.pha_mode = GTLS_CLIENT_AUTH_REQUIRE;",
       "        echo.pha_mode = GTLS_CLIENT_AUTH_REQUEST;")]),
    ("interop-pha-unchecked", "fetch:src/fetch/fetch.c", "s_client-pha-revoked",
     ANSWER_DROPPED),
    ("interop-pha-clock-short", "src/session/pha.c", "s_client-pha-clock",
     [("  return span > UINT64_MAX - t ? UINT64_MAX : t + span;",
       "  return span > UINT64_MAX - t ? UINT64_MAX : t + span / 2;")]),
    ("interop-pha-pipelined-old-identity-gnutls", "src/driver/driver.c",
     "gnutls-pha-declined", [("    hold_tls(d, fresh);\n  }", "  }")]),
    # Revocation fetching.
    ("interop-fetch-addr-open", "fetch:src/fetch/fetch.c", "crl-address-policy",
     [("    if (gcfetch_url_address(&parsed, &literal) &&\n        !gnio_address_allowed(",
       "    if (gcfetch_url_address(&parsed, &literal) && 0 &&\n        !gnio_address_allowed(")]),
    # The scheme is not enforced: a URL of any scheme is fetched as http, at
    # the place that picks the URLs and where the fetch keeps its copy.
    ("interop-fetch-nonhttp-dialed", "fetch:src/fetch/fetch.c",
     "revocation-non-http-urls",
     [("    if (!u->fetchable || gcfetch_url_parse(u->url, u->len, &parsed) != GCFETCH_OK) {",
       "    char scheme_off[GCFETCH_URL_MAX + 1];\n"
       "    if (u->len > GCFETCH_URL_MAX) {\n      continue;\n    }\n"
       "    memcpy(scheme_off, u->url, u->len);\n"
       "    if (u->len > 4) {\n      memcpy(scheme_off, \"http\", 4);\n    }\n"
       "    if (gcfetch_url_parse(scheme_off, u->len, &parsed) != GCFETCH_OK) {"),
      ("  memcpy(f->url, u->url, u->len);",
       "  memcpy(f->url, u->url, u->len);\n"
       "  if (u->len > 4) {\n    memcpy(f->url, \"http\", 4);\n  }")]),
    ("interop-fetch-answer-dropped-ocsp", "fetch:src/fetch/fetch.c",
     "openssl-ocsp-responder",
     ANSWER_DROPPED),
    ("interop-fetch-answer-dropped-crl", "fetch:src/fetch/fetch.c", "crl-server",
     ANSWER_DROPPED),
    ("interop-fetch-answer-dropped-gnutls", "fetch:src/fetch/fetch.c",
     "gnutls-client-cert-revocation",
     ANSWER_DROPPED),
    ("interop-fetch-url-clock-off", "fetch:src/fetch/fetch.c", "crl-pathologies",
     [("  w->uclock = now + c->cfg.settings.url_ms;",
       "  w->uclock = now + 3600000;"),
      ("  s->deadline = now_ms + c->cfg.settings.fetch_ms;",
       "  s->deadline = now_ms + 3600000;")]),
    # A server that did not offer to wait for a hard answer.
    ("interop-revocation-hard-ignored", "examples/echo_server.c",
     "revocation-non-http-urls",
     HARD_IGNORED),
    # Post-handshake authentication.
    ("interop-pha-record-stale-gnutls", "src/session/pha.c", "gnutls-pha",
     [("    GHSRV_TlsRecord * fresh = ghsrv_tls_record_retain(record);\n    GHSRV_TlsRecord * old = gcu_atomic_ptr_exchange(&r->tls, fresh);\n    ghsrv_tls_record_release(old);",
       "    (void)record;")]),
    ("interop-h2-asks-tls", "src/session/pha.c", "curl-h2-pha",
     [("  if (s->engine->kind == GHSRV_ENGINE_HTTP2) {",
       "  if (0 && s->engine->kind == GHSRV_ENGINE_HTTP2) {")]),
    # The request behind the asking one is judged under the identity the
    # connection had before the answer.
    ("interop-pha-pipelined-old-identity", "src/driver/driver.c",
     "s_client-pha", [("    hold_tls(d, fresh);\n  }", "  }")]),
    # The asking request keeps the record it began with.
    ("interop-pha-record-stale", "src/session/pha.c", "s_client-pha",
     [("    GHSRV_TlsRecord * fresh = ghsrv_tls_record_retain(record);\n    GHSRV_TlsRecord * old = gcu_atomic_ptr_exchange(&r->tls, fresh);\n    ghsrv_tls_record_release(old);",
       "    (void)record;")]),
    ("interop-curl-100-dropped", "src/message/message.c", "curl-expect-100",
     [("        !state->no_content) {\n      a = GHSRV_EXPECT_CONTINUE;",
       "        !state->no_content) {\n      a = GHSRV_EXPECT_NONE;")]),
    ("interop-head-timeout-removed", "src/engine/h1.c", "slow-head",
     [("  case H1_READ_HEAD:\n    d = min_u64(d, add_sat(h->head_start, t->h1_head_ms));\n",
       "  case H1_READ_HEAD:\n"),
      ("  if (h->rd == H1_READ_HEAD && now >= add_sat(h->head_start, t->h1_head_ms)) {",
       "  if (0) {")]),
    ("interop-body-floor-removed", "src/engine/h1.c", "slow-body",
     [("    ghttp_rate_roll(&h->body, now, t->body_rate_window_ms,\n        t->body_min_bytes_per_second);",
       "    ghttp_rate_roll(&h->body, now, t->body_rate_window_ms,\n        0);")]),
    ("interop-slow-read-write-timeout-removed", "src/engine/h1.c", "slow-read",
     [("    ghttp_rate_roll(&h->wr, now, t->write_rate_window_ms,\n        t->write_min_bytes_per_second);",
       "    ghttp_rate_roll(&h->wr, now, t->write_rate_window_ms,\n        0);")]),
    # The head timer at a quarter of its time: every connection is closed
    # well inside the upper bound, so only the lower bound can catch it.
    ("interop-head-timeout-early", "src/engine/h1.c", "slow-head",
     [("    d = min_u64(d, add_sat(h->head_start, t->h1_head_ms));",
       "    d = min_u64(d, add_sat(h->head_start, t->h1_head_ms / 4));"),
      ("  if (h->rd == H1_READ_HEAD && now >= add_sat(h->head_start, t->h1_head_ms)) {",
       "  if (h->rd == H1_READ_HEAD && now >= add_sat(h->head_start, t->h1_head_ms / 4)) {")]),
    # The example stopping with no drain: the download under way is cut off.
    ("interop-stop-without-drain", "examples/echo_server.c", "stop-sigterm-busy",
     [("  (void)ghsrv_server_stop(server, opt_stop_ms(5000));",
       "  (void)ghsrv_server_stop(server, 0);")]),
    ("interop-curl-certificate-unchecked", "src/authority/authority.c",
     "curl-tls-421",
     [("  return origin->cert != NULL &&\n      gcert_x509_verify_host("
       "origin->cert, a.host, n, NULL) == GCERT_OK;", "  return 1;")]),
    ("interop-s_client-no-close-notify", "src/driver/driver.c",
     "s_client-close-notify",
     [("    (void)gone(d, gnio_conn_close_staged(c, d->timeouts.linger_ms,\n"
       "                      d->limits.linger_max_discard_bytes));",
       "    (void)gone(d, d->tls != NULL ? gnio_conn_close(c, GNIO_END_LOCAL)\n"
       "        : gnio_conn_close_staged(c, d->timeouts.linger_ms,\n"
       "              d->limits.linger_max_discard_bytes));")]),
    ("interop-gnutls-any-name", "examples/options.h", "gnutls-unknown-sni",
     ANY_NAME),
    ("interop-testssl-hsts-missing", "src/engine/policy.c", "testssl",
     [("  if (!sts_allowed(https, status) || engine->hsts == NULL) {",
       "  if (!sts_allowed(https, status) || engine != NULL) {")]),
    ("interop-haproxy-forged-believed", "src/forwarded/forwarded.c",
     "haproxy-forwarded-gateway",
     [("return GHSRV_ERR_INVALID;\n      }\n      going = take_node(trust, "
       "&node, text, out);",
       "return GHSRV_ERR_INVALID;\n      }\n      (void)take_node(trust, "
       "&node, text, out);")]),
    # TLS 1.2 not offered: testssl.sh must say so.
    ("interop-testssl-no-tls12", "examples/options.h", "testssl",
     NO_TLS12),
    # What a proxy forwarded not held to the certificate, behind haproxy.
    ("interop-haproxy-authority-unchecked", "src/driver/driver.c",
     "haproxy-reencrypt",
     [("  if (!ghsrv_authority_served(\n", "  if (0 && !ghsrv_authority_served(\n")]),
    # h2 chosen by ALPN and the connection closed on.
    ("interop-curl-h2-not-served", "src/driver/driver.c", "curl-h2-tls",
     [("      (void)start_session(d, conn, GHSRV_ENGINE_HTTP2);\n",
       "      close_unanswered(d, conn);\n")]),
    # A response's trailer section left out.
    ("interop-nghttp-trailers-dropped", "src/engine/h2.c", "nghttp-trailers",
     [("  if (!s->no_data && field_count > 0) {", "  if (0) {")]),
    # A finished stream keeping its place, so the connection fills and
    # refuses.
    ("interop-h2load-places-kept", "src/engine/h2.c", "h2load-tls",
     [("    (void)ghttp_h2_conn_reset_stream(h->codec, s->id, "
       "GHTTP_H2_NO_ERROR);\n  }\n  stream_drop(h, s);",
       "    (void)ghttp_h2_conn_reset_stream(h->codec, s->id, "
       "GHTTP_H2_NO_ERROR);\n  }")]),
    # What arrives on one stream handed to another's request.
    ("interop-h2verify-crossed-streams", "src/session/session.c",
     "h2verify-tls",
     CROSSED_STREAMS),
    # A request that ends in a trailer section costs the connection.
    ("interop-h2spec-trailers-end-the-connection", "src/engine/h2.c",
     "h2spec-cleartext",
     [("    on_trailers(h, cev, ev);",
       "    end_connection(h, GHTTP_H2_PROTOCOL_ERROR);")]),
    # A browser sends each cookie as a field of its own.
    ("interop-browser-crumbs-capped", "src/engine/h2.c", "h2-chromium",
     [("  cl->max_body_bytes = UINT64_MAX;\n",
       "  cl->max_body_bytes = UINT64_MAX;\n"
       "  cl->max_cookie_fields = 1;\n")]),
    # The peers that have a case of their own for HTTP/2 each get one plant
    # that case alone can catch. A mechanism shared with a case above is
    # planted again, named for the case it is to fail.
    # The server answering any name on any connection: no 421 is ever sent.
    ("interop-chromium-own-name-served", "examples/echo.h", "h2-chromium",
     [("    if (!own) {\n      (void)gcu_atomic_size_fetch_add(echo_misdirected(), 1);",
       "    if (0) {\n      (void)gcu_atomic_size_fetch_add(echo_misdirected(), 1);")]),
    ("interop-firefox-own-name-served", "examples/echo.h", "h2-firefox",
     [("    if (!own) {\n      (void)gcu_atomic_size_fetch_add(echo_misdirected(), 1);",
       "    if (0) {\n      (void)gcu_atomic_size_fetch_add(echo_misdirected(), 1);")]),
    # No first GOAWAY: the stop is announced once, not twice.
    ("interop-h2-goaway-announced-once", "src/engine/h2.c", "h2-goaway",
     [("  if (ghttp_h2_conn_announce_shutdown(h->codec, NULL, 0) != GHTTP_OK ||\n"
       "      ghttp_h2_conn_ping(h->codec, kDrainPing) != GHTTP_OK) {",
       "  if (ghttp_h2_conn_ping(h->codec, kDrainPing) != GHTTP_OK) {")]),
    # The second GOAWAY sent without waiting for the PING's answer.
    ("interop-h2-goaway-final-unawaited", "src/engine/h2.c", "h2-goaway",
     [("  h->announced = 1;\n  h->ping_deadline = min_u64(",
       "  h->announced = 1;\n  drain_final(h);\n  h->ping_deadline = min_u64(")]),
    ("interop-h2-window-opened-unheard", "src/engine/h2.c", "h2-held-window",
     WINDOW_UNHEARD),
    # More streams advertised than the dispatch bound serves.
    ("interop-h2-refused-cap-too-high", "src/engine/h2.c", "h2-refused",
     [("  cl->max_concurrent_streams = (uint32_t)l->h2_max_dispatched_streams;",
       "  cl->max_concurrent_streams =\n"
       "      (uint32_t)l->h2_max_dispatched_streams + 10;")]),
    # An authority the certificate does not cover served.
    ("interop-h2-misdirected-served", "src/authority/authority.c",
     "h2-misdirected",
     [("  return origin->cert != NULL &&\n      gcert_x509_verify_host("
       "origin->cert, a.host, n, NULL) == GCERT_OK;", "  return 1;")]),
    ("interop-curl-h2-421-served", "src/authority/authority.c", "curl-h2-421",
     [("  return origin->cert != NULL &&\n      gcert_x509_verify_host("
       "origin->cert, a.host, n, NULL) == GCERT_OK;", "  return 1;")]),
    # A request's trailer section never looked at.
    ("interop-h2-request-trailers-swallowed", "src/engine/h2.c", "h2-trailers",
     [("    ev->field_count = n;\n", "    ev->field_count = 0;\n")]),
    ("interop-firefox-crumbs-capped", "src/engine/h2.c", "h2-firefox",
     [("  cl->max_body_bytes = UINT64_MAX;\n",
       "  cl->max_body_bytes = UINT64_MAX;\n"
       "  cl->max_cookie_fields = 1;\n")]),
    # No 100 for a request that expects one, over HTTP/2 as over HTTP/1.1.
    ("interop-curl-h2-100-dropped", "src/message/message.c", "curl-h2-upload",
     [("        !state->no_content) {\n      a = GHSRV_EXPECT_CONTINUE;",
       "        !state->no_content) {\n      a = GHSRV_EXPECT_NONE;")]),
    # The preface is not recognized: prior knowledge is HTTP/1.1's to refuse.
    ("interop-curl-h2-prior-knowledge-unserved", "src/driver/driver.c",
     "curl-h2-prior-knowledge",
     [("  if (start_session(d, conn, GHSRV_ENGINE_HTTP2) &&\n"
       "      feed(d, conn, preface(), GHTTP_H2_PREFACE_SIZE) && len > same) {",
       "  if (start_session(d, conn, GHSRV_ENGINE_HTTP1) &&\n"
       "      feed(d, conn, preface(), GHTTP_H2_PREFACE_SIZE) && len > same) {")]),
    # An h2c upgrade accepted.
    ("interop-curl-h2-upgrade-answered", "src/engine/h1.c",
     "curl-h2-upgrade-ignored",
     [("  // section 10.1.1).\n  GHSRV_MessageInfo info;\n  fill_info(h, &info);\n"
       "  GHSRV_ExpectAction expect;",
       "  // section 10.1.1).\n  GHSRV_MessageInfo info;\n  fill_info(h, &info);\n"
       "  GHSRV_ExpectAction expect;\n"
       "  for (size_t i = 0; i < n; i++) {\n"
       "    if (h->fields[i].value_len == 3 &&\n"
       "        memcmp(h->fields[i].value, \"h2c\", 3) == 0) {\n"
       "      (void)out_str(h,\n"
       "          \"HTTP/1.1 101 Switching Protocols\\r\\nUpgrade: h2c\\r\\n\\r\\n\");\n"
       "    }\n  }")]),
    # One stream at a time: the quick request waits behind the slow one.
    ("interop-nghttp-one-stream-at-a-time", "src/engine/h2.c",
     "nghttp-multiplex",
     [("  cl->max_concurrent_streams = (uint32_t)l->h2_max_dispatched_streams;",
       "  cl->max_concurrent_streams = 1;")]),
    # Half of what an upload's reader consumed given back as credit.
    ("interop-nghttp-credit-short", "src/engine/h2.c",
     "nghttp-small-windows",
     [("    (void)ghttp_h2_conn_consume_stream(h->codec, s->id, n);\n"
       "    return_credit(h);",
       "    (void)ghttp_h2_conn_consume_stream(h->codec, s->id, n / 2);\n"
       "    return_credit(h);")]),
    ("interop-h2load-cleartext-places-kept", "src/engine/h2.c",
     "h2load-cleartext",
     [("    (void)ghttp_h2_conn_reset_stream(h->codec, s->id, "
       "GHTTP_H2_NO_ERROR);\n  }\n  stream_drop(h, s);",
       "    (void)ghttp_h2_conn_reset_stream(h->codec, s->id, "
       "GHTTP_H2_NO_ERROR);\n  }")]),
    ("interop-h2verify-cleartext-crossed-streams", "src/session/session.c",
     "h2verify-cleartext",
     CROSSED_STREAMS),
    ("interop-h2spec-tls-trailers-end-the-connection", "src/engine/h2.c",
     "h2spec-tls",
     [("    on_trailers(h, cev, ev);",
       "    end_connection(h, GHTTP_H2_PROTOCOL_ERROR);")]),
    # TLS early data (early_cases.py). A ticket seen before is taken again.
    ("interop-early-relay-accepts", "src/early/gate.c", "replay-relay",
     [("  case GHSRV_EARLY_STORE_SEEN:\n    count(g->replays);\n    break;",
       "  case GHSRV_EARLY_STORE_SEEN:\n    count(g->replays);\n    return 1;")]),
    # A request that is not safe run at once, as if it were.
    ("interop-early-unsafe-runs", "src/early/policy.c", "s_client-early",
     [("    d.action = GHSRV_EARLY_HOLD;\n    d.mark = GHSRV_EARLY_DEFERRED;",
       "    d.mark = GHSRV_EARLY_BEFORE_HANDSHAKE;")]),
    # A refused offer of early data ends the connection, so that the client's
    # request sent again is never answered.
    ("interop-early-no-resend", "src/driver/driver.c", "curl-early",
     [("  d->conn = conn;\n  count_early_offer(d, conn);\n",
       "  d->conn = conn;\n  count_early_offer(d, conn);\n"
       "  GTLS_EarlyStatus refused = GTLS_EARLY_NONE;\n"
       "  if (gnio_conn_is_tls(conn)) {\n"
       "    (void)gnio_conn_tls_early_status(conn, &refused);\n  }\n"
       "  if (refused == GTLS_EARLY_REJECTED) {\n"
       "    (void)gone(d, gnio_conn_close(conn, GNIO_END_LOCAL));\n"
       "    leave(d);\n    return;\n  }\n")]),
    # A server that has just started takes early data.
    ("interop-early-startup", "src/early/gate.c", "s_client-early-refused",
     [("  case GHSRV_EARLY_STORE_STARTUP:\n    count(g->startup);\n    break;",
       "  case GHSRV_EARLY_STORE_STARTUP:\n    count(g->startup);\n    return 1;")]),
    # A store that is full admits a ticket it cannot remember, which is then
    # a ticket that can be replayed. (Making room by evicting one is no
    # defect: the entry's time moves the store's horizon, and everything
    # inside it is refused.)
    ("interop-early-store-full-admits", "src/early/store.c",
     "s_client-early-refused",
     [("    verdict = GHSRV_EARLY_STORE_FULL;\n",
       "    verdict = GHSRV_EARLY_STORE_ACCEPTED;\n")]),
    # A reload that drops early data from the listener.
    ("interop-early-reload-drops-early", "src/server/listener.c",
     "s_client-early",
     [("      record->hooks, record->hook_count, fetcher, &record->early,\n"
       "      record->early_max_bytes, record->allocator);",
       "      record->hooks, record->hook_count, fetcher, &record->early, 0,\n"
       "      record->allocator);")]),
    # A reload that forgets the tickets whose early data was taken.
    ("interop-early-reload-forgets", "src/early/store.c", "replay-relay",
     [("void ghsrv_early_store_window(GHSRV_EarlyStore * store, uint32_t window_s) {\n"
       "  GCU_MUTEX_LOCK(store->lock);\n",
       "void ghsrv_early_store_window(GHSRV_EarlyStore * store, uint32_t window_s) {\n"
       "  ghsrv_early_store_quiesce(store);\n"
       "  GCU_MUTEX_LOCK(store->lock);\n"
       "  store->forgotten = INT64_MIN;\n  store->created = INT64_MIN;\n")]),
    # A reload that does nothing, and says it did.
    ("interop-early-reload-nothing", "examples/echo_server.c",
     "s_client-early", [RELOAD_NOTHING]),
    ("interop-early-relay-reload-nothing", "examples/echo_server.c",
     "replay-relay", [RELOAD_NOTHING]),
    # A reload that is refused.
    ("interop-early-reload-refused", "examples/echo_server.c",
     "s_client-early",
     [("opt_reload_tls(&tls.opt, server, listener)",
       "ghsrv_server_reload_tls(server, listener, NULL)")]),
    # A request held for the handshake, handed over when the connection fails.
    ("interop-early-held-run-on-failure", "src/session/session.c",
     "replay-damaged",
     [("    // No handler was given the other reference.\n"
       "    ghsrv_request_release(r);",
       "    s->config.handler(r, s->config.handler_user);")]),
    # The harness's own: a damaged flight that is never sent.
    ("interop-early-damaged-unsent", "tools/oracle/early_cases.py",
     "replay-damaged",
     [("replay_relay.replay(b, parts, gap=DAMAGE_GAP)",
       'replay_relay.replay(b, [b""])')]),
    # The harness's own: a curl that offers no early data when refused.
    ("interop-early-curl-offers-none", "tools/oracle/early_cases.py",
     "curl-early", [('"/early/safe", offer=True)', '"/early/safe", offer=False)')]),
    # A listener whose tickets carry no allowance.
    ("interop-early-unoffered-gnutls", "src/server/listener.c",
     "gnutls-early", [NO_ALLOWANCE]),
    ("interop-early-unoffered-chromium", "src/server/listener.c",
     "chromium-early", [NO_ALLOWANCE]),
    # HTTP/2's requests no longer marked by the early octets they came in.
    ("interop-early-h2-unmarked", "src/engine/h2.c", "curl-early-h2",
     [("  h->e->head_early = h->e->input_early || h->early_unit;",
       "  h->e->head_early = 0;")]),
    # The harness's own: in haproxy's place, something that runs a safe
    # request before its handshake with the client completes, which is what a
    # gateway that forwarded early data would show what is behind it. It is
    # the example itself, taking early data.
    ("interop-early-gateway-held-client", "tools/oracle/early_cases.py",
     "haproxy-early", [_forwarding_early("held_client_forwards_nothing")]),
    ("interop-early-gateway-unseen-flight", "tools/oracle/early_cases.py",
     "haproxy-early", [_forwarding_early("unseen_flight_forwards_nothing")]),
    # A request that was not early, marked as one that waited.
    ("interop-early-ordinary-marked", "src/early/policy.c", "gnutls-early",
     [("  if (!forwarded && !by_transport) {\n    return d;\n  }\n",
       "  if (!forwarded && !by_transport && 0) {\n    return d;\n  }\n")]),
    ("interop-early-ordinary-marked-chromium", "src/early/policy.c",
     "chromium-early",
     [("  if (!forwarded && !by_transport) {\n    return d;\n  }\n",
       "  if (!forwarded && !by_transport && 0) {\n    return d;\n  }\n")]),
    # A field from a gateway that no longer makes an unsafe request a 425.
    ("interop-early-no-425", "src/early/policy.c", "haproxy-early",
     [("  } else if (forwarded || cls == GHSRV_EARLY_REFUSE) {",
       "  } else if (cls == GHSRV_EARLY_REFUSE) {")]),
    # A safe request that waits for the handshake like any other.
    ("interop-early-safe-waits", "src/early/policy.c", "firefox-early",
     [("    d.mark = forwarded ? GHSRV_EARLY_FORWARDED : GHSRV_EARLY_BEFORE_HANDSHAKE;",
       "    d.mark = GHSRV_EARLY_DEFERRED;")]),
    # ---- The application example (fit_cases.py) ----
    # An octet that began a delimiter and did not end as one, dropped.
    ("interop-fit-false-start-lost", "examples/fit_upload.h",
     "fit-curl-upload",
     [("      fit_upload_keep(part, u->delimiter + from, u->matched - from);",
       "      fit_upload_keep(part, u->delimiter + from, 0);")]),
    # A form taken from any origin: seen by curl, and by a browser.
    ("interop-fit-any-origin", "examples/fit.h", "fit-curl-refused",
     [("static inline int fit_same_origin(const GHSRV_RequestHead * head) {\n",
       "static inline int fit_same_origin(const GHSRV_RequestHead * head) {\n"
       "  if (head != NULL) {\n    return 1;\n  }\n")]),
    ("interop-fit-any-origin-chromium", "examples/fit.h", "fit-chromium",
     [("static inline int fit_same_origin(const GHSRV_RequestHead * head) {\n",
       "static inline int fit_same_origin(const GHSRV_RequestHead * head) {\n"
       "  if (head != NULL) {\n    return 1;\n  }\n")]),
    # A cookie a browser may not keep: one named __Host- and not Secure.
    ("interop-fit-cookie-not-secure", "examples/fit.h", "fit-firefox",
     [("=%s; Path=/; Secure; HttpOnly;", "=%s; Path=/; HttpOnly;")]),
    # The fiber of a client that left counted as alive.
    ("interop-fit-fiber-left", "examples/fit.h", "fit-curl-export",
     [("  if (result != GHSRV_OK) {\n    return 0;\n  }\n"
       "  if (why == GHSRV_FIBER_DEADLINE) {",
       "  if (result != GHSRV_OK) {\n"
       "    (void)gcu_atomic_size_fetch_add(&call->app->fibers, 1);\n"
       "    return 0;\n  }\n"
       "  if (why == GHSRV_FIBER_DEADLINE) {")]),
    # A reload that does nothing, and says it did.
    ("interop-fit-reload-nothing", "examples/fit_server.c", "fit-signals",
     [("            : ghsrv_server_reload_settings(server, &settings.limits,\n"
       "                  &settings.timeouts, &settings.net, NULL);",
       "            : GHSRV_OK;")]),
    # One request in a thousand missing from the log.
    ("interop-fit-log-line-lost", "examples/fit.h", "fit-h2load-page",
     [("  const FitApp * app = (const FitApp *)user_data;\n"
       "  FitText line = {NULL, 0, 0, 0};\n"
       "  fit_printf(&line, \"request id=",
       "  const FitApp * app = (const FitApp *)user_data;\n"
       "  FitText line = {NULL, 0, 0, 0};\n"
       "  if (report->request_id % 1000 == 0) {\n    return;\n  }\n"
       "  fit_printf(&line, \"request id=")]),
    # Requests that ended whole not all counted.
    ("interop-fit-ends-uncounted", "src/session/session.c",
     "fit-h2load-export", ENDS_UNCOUNTED),
    ("interop-fit-crossed-uploads", "src/session/session.c",
     "fit-go-uploads", CROSSED_STREAMS),
    # A fiber asleep that no cancel wakes.
    ("interop-fit-sleep-unwoken", "src/request/fiber.c", "fit-h2-resets",
     [("  GHSRV_Result result = ghsrv_request_watch_own(request,\n"
       "      deadline_ms == GHSRV_FIBER_NO_DEADLINE, on_over, w, w->loop, &watch);",
       "  GHSRV_Result result = GHSRV_ERR_INVALID;")]),
    # A window a client opens by its SETTINGS wakes no writer.
    ("interop-fit-window-opened-unheard", "src/engine/h2.c", "fit-h2-windows",
     WINDOW_UNHEARD),
    # Stopped with no time for what is under way.
    ("interop-fit-stop-without-drain", "examples/fit_server.c",
     "fit-h2-goaway", [("    fit_stop(&app, opt_stop_ms(drain_ms));",
                        "    fit_stop(&app, 0);")]),
    # A server that dies when the case has been answered all it asks: at its
    # only connection, at the second, whose client is to be refused, and at
    # the last before the example's counts are asked for.
    ("interop-crash-at-the-end", "src/driver/driver.c", "curl-expect-100",
     crash(1)),
    ("interop-crash-after-a-refusal", "src/driver/driver.c",
     "openssl-ocsp-responder", crash(2)),
    ("interop-fit-crash-at-the-end", "src/driver/driver.c", "fit-curl-upload",
     crash(4)),
    # The clocks that ran out not counted.
    ("interop-fit-body-timeouts-uncounted", "src/engine/engine.c",
     "fit-slow-body", TIMEOUTS_UNCOUNTED),
    ("interop-fit-write-timeouts-uncounted", "src/engine/engine.c",
     "fit-slow-read", TIMEOUTS_UNCOUNTED),
    # What any client says of who it is, believed.
    ("interop-fit-forged-believed", "src/driver/driver.c", "fit-haproxy",
     [("  if (d->from_proxy) {", "  if (d->from_proxy || l != NULL) {")]),
] + WS_PLANTS


# What each plant's case says when it fails for the planted defect: without it,
# a port in use or a peer's timeout would pass for a catch.
EXPECT = {
    # 128 and the signal of a trap, which is not the same on every machine.
    'interop-crash-at-the-end': 'echo_server ended with status 13',
    'interop-crash-after-a-refusal': 'echo_server ended with status 13',
    'interop-fit-crash-at-the-end': 'fit_server ended with status 13',
    'interop-chromium-ws-not-offered':
        'use the page\'s HTTP/2 connection for the WebSocket; why its '
        'sessions closed: none that did',
    'interop-stop-undelivered': (
        'echo_server did not stop on signal 15: the signal was never '
        'delivered to the server', '(echo_server): S (sleeping), '),
    'interop-stop-unended': (
        'echo_server did not stop on signal 15: the server received the '
        'signal and did not end', '(echo_server): S (sleeping), '),
    'interop-stop-unreturned':
        'echo_server did not stop on signal 15: the server ended and the '
        'engine did not return',
    'interop-container-unstarted':
        'curl-get: NO CONTAINER: the container of echo_server never started',
    'interop-containers-uncounted': (
        'curl-get: failed', 'curl was not started: lifetime: more containers '
        'at once than the 1 this case said; there are: '),
    'interop-h2spec-list-wrong': (
        'failed and not listed: http2/5.3.1\tSends HEADERS frame that depends'
        ' on itself',
        'listed and did not run: http2/5.3.1\tSends HEADERS frame that depends'
        ' on none',
        'listed and now passes: http2/3.5\tSends client connection preface'),
    'interop-testssl-list-wrong': (
        'not listed: cert_extlifeSpan',
        'listed and not a finding of this run: cert_nothing',
        'listed and now OK: cert_chain_of_trust'),
    'interop-autobahn-list-wrong': (
        '9.1.4: FAILED/FAILED and not listed',
        '9.1.55: a line for a case the suite does not have',
        '9.1.3: passes and is listed'),
    'interop-carriers-list-wrong':
        'was recorded as carrying WebSocket over h1',
    'interop-worker-lost': 'curl-get: lost: it ended with status -9',
    'interop-worker-quiet': 'curl-get: lost: it ended with status 0',
    'interop-case-stuck': 'curl-get: stuck: it did not end in 5 s',
    'interop-name-skipped': 'curl-get: 0 verdicts, not 1',
    'interop-name-twice': 'curl-get: 2 verdicts, not 1',
    'interop-client-cert-lost': "client-certificate is 'none'",
    'interop-s_client-no-tls12': (
        's_client -tls1_2 was not served', 'tlsv1 alert protocol version'),
    'interop-s_client-any-name': 'an unknown server name was not refused',
    'interop-renegotiation-unheard': 'did not end its connection',
    'interop-testssl-nist-ignored': "the NIST preset's suites",
    'interop-ocsp-long-get': 'not one POST',
    'interop-ocsp-unknown-served': 'a client of unknown status was served',
    'interop-ocsp-no-nonce': 'two requests carried one nonce, or none',
    'interop-ocsp-unshared': 'two clients at once were 2 requests',
    'interop-crl-type-read': 'a list as text/html: the client was refused '
        "(the list server was asked for {'/type.crl': 1})",
    'interop-pha-demand-softened': 'a client that declined a demand was',
    'interop-pha-unchecked': (
        'a good client was not checked', 'tls alert certificate unknown'),
    'interop-pha-clock-short': 'did not answer was let go after 5.',
    'interop-pha-pipelined-old-identity-gnutls': (
        'not declined in both answers', 'client-auth=declined',
        'client-auth=not-requested'),
    'interop-fetch-addr-open': 'a fetch to loopback was allowed',
    'interop-fetch-nonhttp-dialed': 'mixed: /',
    'interop-fetch-answer-dropped-ocsp': (
        'OCSP good: refused with the alert certificate unknown; the '
        'responder says:', 'good.pem: good'),
    'interop-fetch-answer-dropped-crl':
        "CRL good: refused (asked for {'/ca.crl': 1})",
    'interop-fetch-answer-dropped-gnutls': (
        'gnutls-cli: a good client', 'Received alert [46]: Unknown certificate'),
    'interop-fetch-url-clock-off': 'soft /slow.crl: the client was refused '
        "(the list server was asked for {'/slow.crl': 1})",
    'interop-revocation-hard-ignored': 'hard: an ldap-only client was served',
    'interop-pha-record-stale-gnutls': (
        'the question was not answered', 'pha=ok\nclient-auth=none'),
    'interop-h2-asks-tls': 'the stream was not reset',
    'interop-pha-pipelined-old-identity': 'request behind the question',
    'interop-pha-record-stale': 'the asking request did not read',
    'interop-curl-100-dropped': 'no 100 Continue before the final response',
    'interop-head-timeout-removed': 'closed on second None, before 8 s',
    'interop-body-floor-removed': 'closed on second None, before 16 s',
    'interop-slow-read-write-timeout-removed': 'closed on second None, before 16 s',
    'interop-head-timeout-early': 'closed on second 3, before 8 s',
    'interop-stop-without-drain': 'before a download of about two seconds could finish',
    'interop-curl-certificate-unchecked': 'a Host outside the certificate',
    'interop-s_client-no-close-notify': 'no close_notify on the idle close',
    'interop-gnutls-any-name':
        'an unknown server name was not refused: exit 0',
    'interop-testssl-hsts-missing': 'HSTS for a year is not offered',
    'interop-haproxy-forged-believed': "scheme is 'http', not 'https'",
    'interop-testssl-no-tls12':
        'testssl.sh, own: listed and not a finding of this run: '
        'FS_TLS12_sig_algs; testssl.sh, native: TLS1_2 not offered',
    'interop-haproxy-authority-unchecked': 're-encrypt: another host',
    'interop-curl-h2-not-served': 'curl exited 16',
    'interop-nghttp-trailers-dropped': (
        "no 'x-echo-length: 5000'", 'recv DATA frame <length=5000'),
    'interop-h2load-places-kept': (
        'h2load over https exited 0', 'status codes: 400 2xx'),
    'interop-h2verify-crossed-streams': 'bytes that are not the',
    # The first that is not listed: a server that fails everything has
    # others before it.
    'interop-h2spec-trailers-end-the-connection':
        '147 cases\n  failed and not listed: generic/4\t'
        'Sends a POST request with trailers',
    'interop-browser-crumbs-capped': "a jar of 150 cookies: '431",
    'interop-chromium-own-name-served': 'sent again on its own connection after 421',
    'interop-firefox-own-name-served': 'sent again on its own connection after 421',
    'interop-h2-goaway-announced-once': 'not [(2147483647, 0), (1, 0)]',
    'interop-h2-goaway-final-unawaited': 'nothing before the PING was answered',
    'interop-h2-window-opened-unheard': (
        'h2 held-window exited 1', 'content length: '),
    'interop-h2-refused-cap-too-high': 'served: 100, not 110',
    'interop-h2-misdirected-served': "'200', not '421'",
    'interop-curl-h2-421-served': '421 and then the next',
    'interop-h2-request-trailers-swallowed': "'85944171f73967e8'}, not",
    'interop-firefox-crumbs-capped': "a jar of 150 cookies: '431",
    'interop-curl-h2-100-dropped': 'curl exited 92',
    'interop-curl-h2-prior-knowledge-unserved':
        "HTTP/2's preface was answered with b'' and an HTTP/1.1 request with "
        "b'HTTP/1.1 200'",
    'interop-curl-h2-upgrade-answered': 'curl exited 56',
    'interop-nghttp-one-stream-at-a-time':
        "multiplexed: [('/slow/1500', '200')]",
    'interop-nghttp-credit-short': 'nghttp did not finish',
    'interop-h2load-cleartext-places-kept': (
        'h2load over http exited 0', 'status codes: 400 2xx'),
    'interop-h2verify-cleartext-crossed-streams': 'bytes that are not the',
    'interop-h2spec-tls-trailers-end-the-connection':
        '147 cases\n  failed and not listed: generic/4\t'
        'Sends a POST request with trailers',
    'interop-ws-message-cap-off': 'ws-default 9.1.4: passes and is listed',
    'interop-ws-utf8-off': (
        'ws-default: 66 problem(s)', '6.3.1: FAILED/FAILED and not listed'),
    # A server that answers nothing fails the rest of the part too.
    'interop-ws-ping-unanswered': (
        'ws-default: 8 problem(s)', '2.1: FAILED/FAILED and not listed'),
    'interop-ws-no-fin': 'ws-default 7.1.1: OK/FAILED BY CLIENT',
    'interop-ws-masking-ignored': '1.1.1: OK/WRONG CODE and not listed',
    'interop-ws-tunnel-end-lost': "timed out waiting for the server's END_STREAM",
    'interop-ws-tunnel-cross': 'is not its own',
    'interop-ws-origin-open': "another origin: 'HTTP/1.1 101",
    'interop-ws-origin-open-browser': "'refused_opened': True",
    'interop-ws-close-notify-lost': "no close_notify after the WebSocket's close",
    'interop-ws-gorilla-origin-open': 'a cross-origin handshake is &{101',
    'interop-ws-websockets-origin-open': 'a cross-origin handshake was accepted',
    'interop-ws-firefox-origin-open': "'refused_opened': True",
    'interop-ws-any-method-upgrades': 'a POST with Upgrade',
    'interop-ws-forwarded-scheme-ignored': "the page's own origin: 'HTTP/1.1 403",
    'interop-ws-bridge-tunnel-end-lost': 'h2ws-default 7.1.1: OK/FAILED BY CLIENT',
    'interop-ws-bridge-octet-lost': 'h2wss-default 1.1.2: FAILED/WRONG CODE',
    'interop-ws-http10-upgrade': '/whoami: with Upgrade',
    'interop-early-relay-accepts': 'a replay ran twice',
    'interop-early-unsafe-runs': 'it was not held for the handshake',
    'interop-early-no-resend': 'curl exited',
    'interop-early-startup': 'early data was accepted during startup',
    'interop-early-store-full-admits': 'early data was accepted by a full store',
    'interop-early-reload-drops-early': 'after a reload: s_client says',
    'interop-early-reload-forgets': 'the store did not survive the reload',
    'interop-early-reload-nothing': 'the reload did not take',
    'interop-early-relay-reload-nothing': 'the reload did not take',
    'interop-early-reload-refused': 'the reload was not taken',
    'interop-early-held-run-on-failure': 'ran an unsafe handler',
    'interop-early-damaged-unsent': 'did not accept the pre-shared key',
    'interop-early-h2-unmarked': 'curl over h2, /early/safe',
    'interop-early-gateway-held-client': 'Finished was held',
    'interop-early-gateway-unseen-flight': 'a flight that cannot finish ran',
    'interop-early-curl-offers-none': 'curl says its early data was unreported',
    'interop-early-unoffered-gnutls': 'tickets carry no early data',
    'interop-early-unoffered-chromium': 'tickets carry no early data',
    'interop-early-ordinary-marked': 'a request that was not early is marked',
    'interop-early-ordinary-marked-chromium': 'was marked',
    'interop-early-no-425': 'with Early-Data: 1',
    'interop-early-safe-waits': 'was marked',
    'interop-fit-false-start-lost': 'an upload of 3000001 octets',
    'interop-fit-any-origin': 'from another origin was asked for',
    'interop-fit-any-origin-chromium': 'a form from another origin is refused',
    'interop-fit-cookie-not-secure': 'the session the form began',
    'interop-fit-fiber-left': '1 fibers and 0 requests were left',
    'interop-fit-reload-nothing': 'was not closed by the setting it brought',
    'interop-fit-log-line-lost': 'the log has',
    'interop-fit-ends-uncounted': 'requests were dispatched',
    'interop-fit-crossed-uploads': 'HTTP/2.0 400 "not a whole form',
    'interop-fit-sleep-unwoken': 'fibers after a reset in a sleep: 1, not 0',
    'interop-fit-window-opened-unheard': 'windows: never: seven octets',
    'interop-fit-stop-without-drain': 'h2 goaway exited 1: ready',
    'interop-fit-body-timeouts-uncounted': 'timeouts.body_progress is 0, not 200',
    'interop-fit-write-timeouts-uncounted': 'timeouts.write_progress is 0, not 200',
    'interop-fit-forged-believed': 'from no listed proxy',
}


def copy_sources(tree, copy):
    """The tree's files as git sees them (tracked, and untracked but not
    ignored), so the copy builds from nothing."""
    r = subprocess.run(["git", "-C", tree, "ls-files", "-z", "-c", "-o",
                        "--exclude-standard"], capture_output=True, check=True)
    for rel in r.stdout.decode().split("\0"):
        if not rel or not os.path.isfile(os.path.join(tree, rel)):
            continue
        dest = os.path.join(copy, rel)
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        shutil.copy2(os.path.join(tree, rel), dest)


def repository(tree, what):
    """Refuses a tree git does not know: what a copy is made of is what git
    lists, so without it there is nothing to plant a defect in."""
    r = subprocess.run(["git", "-C", tree, "rev-parse", "--git-dir"],
                       capture_output=True, text=True)
    if r.returncode != 0:
        raise Failure("%s, %s, is not a git repository, and what is copied is "
                      "what git lists there: %s" % (
                          what, tree, " ".join(r.stderr.split())))


# The libraries under this one that a plant may edit, by what its path begins
# with: the option that names the source tree, and what the library is called.
OTHERS = {
    "http:": ("--http-tree", "the HTTP library"),
    "fetch:": ("--fetch-tree", "certificate-fetch"),
}


def other_of(path):
    """The key of OTHERS that @p path begins with, or None: this library."""
    return next((k for k in OTHERS if path.startswith(k)), None)


def trees_of(a):
    """The source trees the options @p a name, by the keys of OTHERS."""
    return {"http:": a.http_tree, "fetch:": a.fetch_tree}


def preflight(tree, trees, plants):
    """What the @p plants need and is not there, before any of them runs."""
    if plants:
        repository(tree, "--tree")
    for key, (option, library) in OTHERS.items():
        needing = [p[0] for p in plants if other_of(p[1]) == key]
        if not needing:
            continue
        if trees[key] is None:
            raise Failure("%s edit %s, and %s does not name it"
                          % (", ".join(needing), library, option))
        repository(trees[key], option)


def repository_unseen():
    """What is wrong with preflight(): a list, empty when a tree that is no
    repository, and one that is not named, are refused before the start."""
    wrong = []
    mine = [("a", "src/a.c"), ("b", "http:src/b.c"), ("c", "fetch:src/c.c")]
    with tempfile.TemporaryDirectory(prefix="ghsrv-none-") as none, \
            tempfile.TemporaryDirectory(prefix="ghsrv-git-") as good:
        subprocess.run(["git", "init", "-q", good], check=True)
        cases = [("a --tree that is no repository", none, {}, "--tree, ")]
        for key, (option, _library) in OTHERS.items():
            cases += [("no " + option, good, {key: None},
                       option + " does not name it"),
                      ("%s that is no repository" % option, good, {key: none},
                       option + ", ")]
        for what, tree, but, want in cases:
            try:
                preflight(tree, {**dict.fromkeys(OTHERS, good), **but}, mine)
                wrong.append("%s was let through" % what)
            except Failure as why:
                if want not in str(why):
                    wrong.append("%s: %s" % (what, why))
        try:
            preflight(good, dict.fromkeys(OTHERS, good), mine)
        except Failure as why:
            wrong.append("repositories were refused: %s" % why)
    return wrong


def pkg_path(prefix):
    return ":".join("%s/share/pkgconfig" % d
                    for d in common.EXTRA_PREFIXES + [common.pfx(prefix)])


def build_example(tree, prefix):
    mounts = []
    for extra in common.EXTRA_PREFIXES:
        mounts += ["-v", "%s:%s:z" % (extra, extra)]
    cmd = lifetime.command(
        ENGINE, BUILD_IMAGE,
        ["make", "-j2", "examples", "BUILD=" + common.BUILD,
         "PREFIX=" + common.pfx(prefix)],
        BUILD_LIFETIME,
        engine_args() + ["-v", "%s:%s:z" % (tree, tree)] +
        common.prefix_mount(prefix) + mounts +
        ["-w", tree, "-e", "PKG_CONFIG_PATH=" + pkg_path(prefix)])
    r = subprocess.run(cmd, capture_output=True, text=True)
    never_started("the build", r.returncode, r.stderr)
    if r.returncode != 0:
        raise Failure("%s did not build:\n" % tree + r.stdout[-3000:]
                      + r.stderr[-3000:])


def build_other_copies(trees, scratch, prefix, others):
    """A copy of each other library's tree that @p others, [(path, old, new)]
    by the keys of OTHERS, edits, built and installed into one prefix of its
    own; the example then finds it ahead of @p prefix. They are built in the
    order of OTHERS, each against those before it."""
    inst = os.path.join(scratch, "other-prefix")
    os.makedirs(inst)
    for key, (option, library) in OTHERS.items():
        if key not in others:
            continue
        if trees[key] is None:
            raise Failure("this plant edits %s: %s names it" % (library, option))
        copy = os.path.join(scratch, "other-" + key.rstrip(":"))
        copy_sources(trees[key], copy)
        for path, old, new in others[key]:
            edit(copy, path, old, new)
        cmd = lifetime.command(
            ENGINE, BUILD_IMAGE, ["make", "-j4", "install",
                                  "BUILD=" + common.BUILD, "PREFIX=" + inst],
            BUILD_LIFETIME,
            engine_args() +
            ["-v", "%s:%s:z" % (copy, copy), "-v", "%s:%s:z" % (inst, inst)] +
            common.prefix_mount(prefix) +
            ["-w", copy,
             "-e", "PKG_CONFIG_PATH=%s/share/pkgconfig:%s/share/pkgconfig"
             % (inst, common.pfx(prefix))])
        r = subprocess.run(cmd, capture_output=True, text=True)
        never_started("the build of " + library, r.returncode, r.stderr)
        if r.returncode != 0:
            raise Failure("the plant in %s did not build:\n" % library
                          + r.stdout[-3000:] + r.stderr[-3000:])
    return inst


# ---- One case, one plant (the mode `one`) ----------------------------------------------

def verdict(word):
    """Tells the scheduler (runner.py) how this process's task went: @p word,
    or whether it went well."""
    path = os.environ.get("RUNNER_VERDICT")
    if path:
        if not isinstance(word, str):
            word = runner.OK if word else runner.FAILED
        with open(path, "w") as f:
            f.write(word)


def expected(name):
    want = EXPECT.get(name, ("(nothing is expected of it)",))
    return (want,) if isinstance(want, str) else want


# A helper that a plant may end, which is no server of ours: `openssl ocsp`
# cannot read the long GET this one sends it, answers, and ends by itself with
# status 1, before the case has stopped it or after.
MAY_END = {"interop-ocsp-long-get": "the OCSP responder"}


def as_expected(name, said):
    """What the plant @p name has to make its case say and @p said does not
    have: an empty list when it has it all."""
    want = expected(name)
    missing = [w for w in want if w not in said]
    if name in MAY_END:
        said = re.sub(re.escape(MAY_END[name] + common.ENDED) + r"-?\d+" +
                      re.escape(common.UNASKED), "", said)
    if common.UNASKED in said and not any(common.ENDED in w for w in want):
        # Any defect may end a server, and a dead one fails every case.
        missing.append("a server that was there to the end")
    return missing


def run_case(tree, prefix, app_dir, case):
    """Runs @p case against the examples built at @p tree: whether it passed,
    and what it said, which it prints."""
    fn = dict(CASES + PLANT_CASES).get(case)
    if fn is None:
        raise Failure("no case named %s, nothing was tested" % case)
    try:
        note = fn(tree, prefix, app_dir)
        if common.THREADS:
            raise Failure("; ".join(common.THREADS))
        ok, said = True, "interop: %s: ok%s" % (
            case, " (%s)" % note if note else "")
    except NotStarted as why:
        # Nothing was learned of the case, or of a plant in it.
        print("interop: %s: NO CONTAINER: %s" % (case, why), flush=True)
        raise
    except Exception as why:
        if not isinstance(why, Failure):
            traceback.print_exc()
            why = "%s: %s" % (type(why).__name__, why)
        why = "; ".join([str(why)] + [t for t in common.THREADS
                                      if t not in str(why)])
        ok, said = False, "interop: %s: FAILED: %s" % (case, why)
    print(said, flush=True)
    return ok, said


def run_copied_case(tree, prefix, app_dir, case, path):
    """As run_case, for a plant in the harness itself: the copy's harness is
    run, since this process's is the one with nothing planted. The case alone,
    or, when what is planted is in the scheduler, a whole `check` of it."""
    mode = ["check", "--only", case] if path in SCHEDULER else \
        ["one", "--case", case]
    env = {k: v for k, v in os.environ.items() if k != "RUNNER_VERDICT"}
    r = subprocess.run(
        [sys.executable, "-B",
         os.path.join(tree, "tools", "oracle", "interop.py")] + mode +
        ["--tree", tree, "--prefix", prefix, "--build", common.BUILD],
        capture_output=True, text=True, env=env)
    said = r.stdout + r.stderr
    print(said, end="", flush=True)
    return r.returncode == 0, said


SCHEDULER = ("tools/oracle/interop.py", "tools/oracle/runner.py")


# ---- The server that does nothing ------------------------------------------------------

STUB_DIR = "build/stub/apps"


def build_stub(tree):
    """stub.c as each of the examples the cases start, in @p tree."""
    cmd = lifetime.command(
        ENGINE, BUILD_IMAGE,
        ["sh", "-c", "mkdir -p %s/examples && cc -std=c17 -D_DEFAULT_SOURCE "
         "-O1 -Wall -Wextra -Werror -o %s/examples/echo_server "
         "tools/oracle/stub.c && cp %s/examples/echo_server "
         "%s/examples/fit_server" % ((STUB_DIR,) * 4)], BUILD_LIFETIME,
        engine_args() + ["-v", "%s:%s:z" % (tree, tree), "-w", tree])
    r = subprocess.run(cmd, capture_output=True, text=True)
    never_started("the stub's build", r.returncode, r.stderr)
    if r.returncode != 0:
        raise Failure("the stub did not build: " + r.stdout + r.stderr)


def told_by_nothing(said, texts):
    """The names of @p texts ({name: what it is known by}) that @p said, which
    a case said of a server that does nothing, would be taken for."""
    return sorted(name for name, want in texts.items()
                  if all(w in said for w in want))


def try_stub(tree, prefix, case):
    """Whether @p case fails against a server that does nothing, and says of it
    nothing that one of its plants is known by."""
    passed, said = run_case(tree, prefix, STUB_DIR, case)
    if passed:
        print("interop-stub: %s PASSED against a server that does nothing"
              % case)
        return False
    if not told_by_nothing(said, {"its own": (said[len(said) // 2:],)}):
        print("interop-stub: %s: its own words were not found in it" % case)
        return False
    same = told_by_nothing(said, {p[0]: expected(p[0]) for p in PLANTS
                                  if p[2] == case})
    for name in same:
        print("interop-stub: %s is known by %r, which %s says of a server "
              "that does nothing too" % (name, expected(name), case))
    return not same


def stub_cases(plants, every):
    """The cases of @p plants, and with @p every all the others but
    Autobahn's parts, of which the plants have a few cases each."""
    return list(dict.fromkeys(
        [p[2] for p in plants] + [n for n, _ in CASES if every and
                                  not n.startswith("autobahn-")]))


def build_plant(name, control, scratch, prefix, trees):
    """The built copy @p control with the plant @p name in it, built again, as
    @p scratch/tree. Only what the edit touches is compiled: a build that did
    not see the edit has no defect in it, and its case then passes, which is
    reported."""
    _name, path, _case, edits = next(p for p in PLANTS if p[0] == name)
    copy = os.path.join(scratch, "tree")
    subprocess.run(["cp", "-a", control, copy], check=True)
    apply_edits(trees, copy, scratch, prefix,
                [(path, old, new) for old, new in edits])
    build_example(copy, prefix)


def apply_edits(trees, copy, scratch, prefix, edits):
    """The @p edits, (path, old, new): this library's in @p copy, and the other
    libraries' in copies of their own, which are built here."""
    others = {}
    for path, old, new in edits:
        key = other_of(path)
        if key:
            others.setdefault(key, []).append((path[len(key):], old, new))
        else:
            edit(copy, path, old, new)
    if others:
        common.EXTRA_PREFIXES[:] = [
            build_other_copies(trees, scratch, prefix, others)]


def try_plant(name, scratch, prefix, app_dir):
    """Whether the case written for the plant @p name fails, and as it should,
    against the copy build_plant made."""
    _name, path, case, _edits = next(p for p in PLANTS if p[0] == name)
    copy = os.path.join(scratch, "tree")
    inst = os.path.join(scratch, "other-prefix")
    common.EXTRA_PREFIXES[:] = [inst] if os.path.isdir(inst) else []
    if path.startswith("tools/oracle/"):
        passed, said = run_copied_case(copy, prefix, app_dir, case, path)
    else:
        passed, said = run_case(copy, prefix, app_dir, case)
    if passed:
        print("interop-plants: %s: %s PASSED with the defect planted"
              % (name, case))
        return False
    missing = as_expected(name, said)
    if missing and "NO CONTAINER: " in said:
        raise NotStarted("%s: %s" % (name, said[said.index("NO CONTAINER"):]))
    if missing:
        print("interop-plants: %s: %s failed, and not with %r"
              % (name, case, missing))
        return False
    print("interop-plants: %s: caught by %s" % (name, case))
    return True


def build_peers(control, scratch, prefix, without, trees):
    """As build_plant, with the plant of every peer of containers/PEERS but
    those of @p without."""
    copy = os.path.join(scratch, "tree")
    subprocess.run(["cp", "-a", control, copy], check=True)
    apply_edits(trees, copy, scratch, prefix, peers.edits(
        [r for r in peers.read() if r[0] not in without]))
    build_example(copy, prefix)


def try_peer(name, scratch, prefix, app_dir, without):
    """Whether the peer @p name notices its plant among all the others, or,
    being one of @p without, has nothing to say."""
    _peer, case, plant = next(r for r in peers.read() if r[0] == name)
    inst = os.path.join(scratch, "other-prefix")
    common.EXTRA_PREFIXES[:] = [inst] if os.path.isdir(inst) else []
    passed, said = run_case(os.path.join(scratch, "tree"), prefix, app_dir,
                            case)
    if name in without:
        print("interop-peers: %s, whose plant alone was left out, %s"
              % (name, "is content" if passed else "FAILED"))
        return passed
    if passed or as_expected(plant, said):
        print("interop-peers: %s: %s %s, not as %s makes it (%r)"
              % (name, case, "PASSED" if passed else "failed", plant,
                 EXPECT[plant]))
        return False
    print("interop-peers: %s: caught by %s" % (name, case))
    return True


# Controls of what is checked before the start, which plant nothing in the tree: {name: fn()}, each
# returning what is wrong with it. They stand among the plants.
PIN_CONTROLS = {
    "interop-pin-drift": common.drift_unseen,
    "interop-option-drift": common.option_drift_unseen,
    "interop-input-drift": common.input_drift_unseen,
    "interop-image-drift": common.held_drift_unseen,
    "interop-pin-skipped": common.skipped_pin_unseen,
    "interop-no-repository": repository_unseen,
}


def run_one(a, tree, prefix):
    """The mode `one`: a task of the scheduler's."""
    a.without = a.without.split(",") if a.without else []
    if a.stub:
        ok = try_stub(tree, prefix, a.stub)
    elif a.case:
        ok, _ = run_case(tree, prefix, a.app_dir, a.case)
    elif a.control_of_pins:
        wrong = PIN_CONTROLS[a.control_of_pins]()
        for why in wrong:
            print("interop-plants: %s: %s" % (a.control_of_pins, why))
        ok = not wrong
        if ok:
            print("interop-plants: %s: caught" % a.control_of_pins)
    elif a.scratch and not a.plant:
        ok = True
        if a.control:
            build_peers(a.control, a.scratch, prefix, a.without, trees_of(a))
        else:
            ok = try_peer(a.peer, a.scratch, prefix, a.app_dir, a.without)
    else:
        ok = True
        if a.control:
            build_plant(a.plant, a.control, a.scratch, prefix, trees_of(a))
        if not a.build_only:
            ok = try_plant(a.plant, a.scratch, prefix, a.app_dir)
    verdict(ok)
    return 0 if ok else 1


# ---- The schedule ----------------------------------------------------------------------

def plant_names():
    return [p[0] for p in PLANTS] + list(PIN_CONTROLS)


def chosen_plants(a):
    return [] if a.mode in ("check", "stub", "peers") else \
        [p for p in PLANTS if a.mode == "all" or not a.only or p[0] in a.only]


def schedule(a, tree, prefix, scratch):
    """The names that are to be run, as often as each is, and the tasks."""
    me = [sys.executable, "-B", os.path.abspath(__file__), "one",
          "--prefix", prefix, "--build", a.build]
    if a.http_tree:
        me += ["--http-tree", a.http_tree]
    if a.fetch_tree:
        me += ["--fetch-tree", a.fetch_tree]
    names, tasks = [], []

    def add(name, args, case, build=False, **how):
        limit, cost = times(case) if not build else (BUILD_LIMIT, 60)
        how.setdefault("containers", 1 if build else containers(case))
        names.append(name)
        tasks.append(runner.Task(
            name, me + args, limit, how.pop("cost", cost),
            quiet=not build and case.startswith(QUIET), **how))

    cases = [] if a.mode in ("plants", "stub", "peers") else \
        [n for n, _ in CASES if a.mode == "all" or not a.only or n in a.only]
    plants = chosen_plants(a)
    # A plant caught by a case that fails without it would have been caught
    # by anything.
    needed = [c for c in dict.fromkeys(p[2] for p in plants) if c not in cases]
    for case in cases + needed:
        for _ in range(a.repeat):
            # What plants wait for goes first.
            add(case, ["--case", case, "--tree", tree], case,
                cost=times(case)[1] + (0 if a.mode == "check" else 1000))
    for name, _path, case, _edits in plants:
        mine = os.path.join(scratch, name)
        os.mkdir(mine)
        args = ["--plant", name, "--tree", tree, "--scratch", mine]
        gone = lambda mine=mine: shutil.rmtree(mine, ignore_errors=True)
        built = ["--control", tree]
        if case.startswith(QUIET):
            add(name + ":build", args + built + ["--build-only"], case,
                build=True)
            add(name, args, case, needs=[case, name + ":build"], cleanup=gone)
        else:
            add(name, args + built, case, needs=[case], cleanup=gone,
                cost=60 + times(case)[1])
    rows = peers.read() if a.mode in ("peers", "all") else []
    # All of the defects; and, for each peer, all but its own. Two peers whose
    # defect is one edit are left out together, and both have to be content.
    groups = [[]] + peers.groups(rows) if rows else []
    for group in groups:
        without = ",".join(group)
        word = "peers-but-%s" % without if without else "peers"
        # A comma in the path would split the linker's -rpath option.
        mine = os.path.join(scratch, word.replace(",", "+"))
        os.mkdir(mine)
        args = ["--tree", tree, "--scratch", mine] + \
            (["--without", without] if without else [])
        add(word + ":build", args + ["--control", tree], "", build=True,
            cost=2000)
        last = [r for r in rows if not group or r[0] in group]
        for peer_name, case, _plant in last:
            add("%s:%s" % (word, peer_name), args + ["--peer", peer_name],
                case, needs=[word + ":build"])
    stubs = stub_cases(PLANTS if a.mode == "stub" else plants,
                       a.mode in ("stub", "all"))
    for case in stubs if a.mode != "stub" or not a.only else a.only:
        add("stub:" + case, ["--stub", case, "--tree", tree], case)
        tasks[-1].quiet = False     # how long it takes shows nothing
    for name in PIN_CONTROLS if a.mode in ("plants", "all") else ():
        if a.mode == "all" or not a.only or name in a.only:
            add(name, ["--control-of-pins", name, "--tree", tree], name,
                containers=1)
    return names, tasks


def run_all(a, tree, prefix):
    began = time.monotonic()
    scratch = tempfile.mkdtemp(prefix="ghsrv-control-")
    try:
        if a.mode != "check":
            copy = os.path.join(scratch, "tree")
            copy_sources(tree, copy)
            tree = copy
        build_example(tree, prefix)
        if chosen_plants(a) or a.mode == "stub":
            build_stub(tree)
        names, tasks = schedule(a, tree, prefix, scratch)
        jobs = a.jobs or runner.default_jobs()
        bound = a.containers or runner.default_containers(jobs)
        print("interop: %d tasks, %d at a time, with %d containers at most"
              % (len(tasks), jobs, bound), flush=True)
        problems = runner.tally(names, runner.Run(
            tasks, jobs, prefix="interop", containers=bound).go())
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
    if not a.only:
        for what, have, want in (
                ("cases", len(CASES), EXPECTED_CASES),
                ("plants", len(plant_names()), EXPECTED_PLANTS)):
            if have != want:
                problems.append("%d %s are listed and %d are expected"
                                % (have, what, want))
    listed = [n for n, _ in CASES] + plant_names()
    for name in sorted({n for n in listed if listed.count(n) > 1}):
        problems.append("%s: listed more than once" % name)
    for name in {p[0] for p in PLANTS} ^ set(EXPECT):
        problems.append("%s: a plant with no text to be caught by, or a text "
                        "with no plant" % name)
    seconds = time.monotonic() - began
    if problems:
        print("interop: FAILED in %d s:" % seconds)
        for why in problems:
            print("interop:   " + why)
        return 1
    print("interop: every one of %d names passed, once each%s, in %d s"
          % (len(set(names)),
             "" if a.repeat == 1 else " time of %d" % a.repeat, seconds))
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("mode", choices=["check", "plants", "stub", "peers",
                                     "all", "one"])
    ap.add_argument("--tree", required=True)
    ap.add_argument("--prefix", required=True)
    ap.add_argument("--build", default="release",
                    choices=["release", "debug"],
                    help="the kind of build of the examples and of the "
                         "libraries under --prefix")
    ap.add_argument("--http-tree", help="the HTTP library's tree, for the "
                    "plants that edit it")
    ap.add_argument("--fetch-tree", help="certificate-fetch's tree, for the "
                    "plants that edit it")
    ap.add_argument("--only", action="append",
                    help="run only this case (check) or plant (plants); "
                         "may be repeated. A name that matches nothing is "
                         "an error, never an empty pass")
    ap.add_argument("--repeat", type=int, default=1,
                    help="run the cases this many times (check), to see "
                         "whether a timing case flakes; each failure counts")
    ap.add_argument("--jobs", type=int, default=0,
                    help="how many run at once; by default a quarter of the "
                         "CPUs, one for each %d GiB available, at most %d"
                         % (runner.GIB_PER_JOB, runner.MOST_JOBS))
    ap.add_argument("--containers", type=int, default=0,
                    help="how many containers there are at once at most, over "
                         "all that runs; by default %d for each job"
                         % runner.CONTAINERS_PER_JOB)
    # The scheduler's, for `one`.
    for hidden in ("--case", "--stub", "--plant", "--scratch", "--control",
                   "--control-of-pins", "--peer", "--without"):
        ap.add_argument(hidden, help=argparse.SUPPRESS)
    ap.add_argument("--build-only", action="store_true",
                    help=argparse.SUPPRESS)
    a = ap.parse_args()
    if a.repeat < 1 or (a.repeat > 1 and a.mode != "check"):
        ap.error("--repeat is at least 1, and for check")
    if a.only and a.mode in ("peers", "all"):
        ap.error("%s runs everything" % a.mode)
    if a.jobs < 0 or a.containers < 0:
        ap.error("--jobs and --containers are at least 1")
    common.BUILD = a.build
    a.app_dir = common.app_dir()
    tree = os.path.abspath(a.tree)
    prefix = os.path.abspath(a.prefix)
    a.http_tree = os.path.abspath(a.http_tree) if a.http_tree else None
    a.fetch_tree = os.path.abspath(a.fetch_tree) if a.fetch_tree else None
    try:
        if a.mode == "one":
            return run_one(a, tree, prefix)
        if a.mode != "check":
            repository(tree, "--tree")
        preflight(tree, trees_of(a), chosen_plants(a))
        print("interop: " + check_pins(), flush=True)
        known = plant_names() if a.mode == "plants" else [
            n for n, _ in CASES + (PLANT_CASES if a.mode == "stub" else [])]
        for name in a.only or []:
            if name not in known:
                raise Failure("no %s named %s" % (
                    "plant" if a.mode == "plants" else "case", name))
        return run_all(a, tree, prefix)
    except NotStarted as why:
        print("interop: " + str(why))
        verdict(runner.NO_CONTAINER)
        return 1
    except Failure as why:
        print("interop: " + str(why))
        verdict(False)
        return 1


if __name__ == "__main__":
    sys.exit(main())
