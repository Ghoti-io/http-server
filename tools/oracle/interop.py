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

    interop.py check  --tree DIR --prefix DIR [--app-dir DIR] [--only CASE]... [--repeat N]
    interop.py plants --tree DIR --prefix DIR [--app-dir DIR] [--only PLANT]...

`check` builds the tree's examples in the build image (`make examples`,
into --app-dir, by default build/linux/release/apps), runs every case once
(--repeat N times) against it, and fails if any run of any case does. `plants` copies the tree once per plant,
plants one defect by an exact textual edit, builds the example in the copy,
and requires that the case written for that defect fail; an anchor that does
not match exactly once is an error of its own, never a pass. `--only` runs
the cases or plants it names and no others, for working on one; the make
targets run them all.

Runs on a host with a container engine (podman or docker; $GHSRV_CONTAINER
names one), never inside the build image. The examples run in the build
image ($GHSRV_BUILD_IMAGE, default localhost/ghoti-build:gcc16), against the
libraries under --prefix, and each peer in the image containers/IMAGES names
for it; all of them share the host's network, so the peers reach the example
on 127.0.0.1.

Before anything runs, each peer's image is asked for its version, and any
that is not the version containers/IMAGES names fails the run: a drift is
never skipped.
"""

import argparse
import io
import contextlib
import hashlib
import os
import re
import shutil
import signal
import subprocess
import sys
import types
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import browser_cases  # noqa: E402
import common  # noqa: E402
import early_cases  # noqa: E402
import fit_cases  # noqa: E402
import h2_cases  # noqa: E402
import h2spec_cases  # noqa: E402
import lifetime  # noqa: E402
import slowhttp  # noqa: E402
import revocation_cases  # noqa: E402
import tls_cases  # noqa: E402
import ws_autobahn  # noqa: E402
import ws_peer_cases  # noqa: E402
from ws_plants import WS_PLANTS  # noqa: E402
from common import (ENGINE, EchoServer, Failure, check_pins,  # noqa: E402
                    engine_args, peers_image)

# The revocation, post-handshake and early data cases run as TLS cases.
tls_cases.CASES.extend(revocation_cases.CASES)
tls_cases.CASES.extend(early_cases.CASES)

BUILD_IMAGE = os.environ.get("GHSRV_BUILD_IMAGE",
                             "localhost/ghoti-build:gcc16")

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
    """The example stopped by @p sig, idle or with a download under way. It
    stops with five seconds for exchanges under way: idle, it exits 0 at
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


# The cases a whole `check` runs, as a number that is written down: a case
# that stops being run, or one added and never counted, fails the gate.
EXPECTED_CASES = 124
PASSED = []


def passed(name):
    PASSED.append(name)
    print("interop: %s: ok" % name)


def case_names():
    return ([n for n, _ in CURL_CASES] + [n for n, _ in STOP_CASES] +
            [n for n, _ in slowhttp.CASES] + [n for n, _ in tls_cases.CASES] +
            [n for n, _ in H2_CASES] + [n for n, _ in WS_CASES])


def run_h2(tree, prefix, app_dir, only=None):
    return run_tls(tree, prefix, app_dir, only, H2_CASES)


def run_ws(tree, prefix, app_dir, only=None):
    return run_tls(tree, prefix, app_dir, only, WS_CASES + WS_PLANT_CASES)


def run_tls(tree, prefix, app_dir, only=None, cases=tls_cases.CASES):
    failed = []
    for name, fn in cases:
        if only is not None and name != only:
            continue
        try:
            fn(tree, prefix, app_dir)
            passed(name)
        except Failure as why:
            print("interop: %s: FAILED: %s" % (name, why))
            failed.append(name)
    return failed


def run_ws_checked(tree, prefix, app_dir, only):
    """`check`'s WebSocket cases: the whole modes only, never a plant's subset."""
    return run_tls(tree, prefix, app_dir, only, WS_CASES)


def run_stop(tree, prefix, app_dir, only=None):
    failed = []
    for name, fn in STOP_CASES:
        if only is not None and name != only:
            continue
        try:
            fn(tree, prefix, app_dir)
            passed(name)
        except Failure as why:
            print("interop: %s: FAILED: %s" % (name, why))
            failed.append(name)
    return failed


def run_curl(tree, prefix, app_dir, only=None):
    failed = []
    work = tempfile.mkdtemp(prefix="ghsrv-interop-")
    try:
        with EchoServer(tree, prefix, app_dir) as server:
            for name, fn in CURL_CASES:
                if only is not None and name != only:
                    continue
                try:
                    fn(server, work)
                    passed(name)
                except Failure as why:
                    print("interop: %s: FAILED: %s" % (name, why))
                    failed.append(name)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    return failed


# ---- The cases and the plants -------------------------------------------------------

def run_slow(tree, prefix, app_dir, only=None):
    failed = []
    for name, case in slowhttp.CASES:
        if only is not None and name != only:
            continue
        work = tempfile.mkdtemp(prefix="ghsrv-slow-")
        try:
            with EchoServer(tree, prefix, app_dir, case.server_args) as srv:
                case.run(ENGINE, peers_image(), srv.url(), work)
            PASSED.append(name)
            print("interop: %s: ok (first close on second %d, last on %d; "
                  "timeout %d s, bound %d s)" % (
                      name, case.first_close, case.last_close,
                      case.timeout_s, case.bound_s))
        except (Failure, slowhttp.Failure) as why:
            print("interop: %s: FAILED: %s" % (name, why))
            failed.append(name)
        finally:
            shutil.rmtree(work, ignore_errors=True)
    return failed


def edit(copy, path, old, new):
    target = os.path.join(copy, path)
    text = open(target).read()
    if text.count(old) != 1:
        raise Failure("THE PATCH DID NOT APPLY (anchor matched %d times), "
                      "nothing was tested" % text.count(old))
    open(target, "w").write(text.replace(old, new))


H2_CASES = h2_cases.CASES + h2spec_cases.CASES + browser_cases.CASES + \
    fit_cases.CASES

# WebSocket: what `check` runs, and the narrower runs a plant is seen at.
WS_CASES = ws_autobahn.CASES + ws_peer_cases.CASES
WS_PLANT_CASES = ws_autobahn.PLANT_CASES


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
            indent + "with served(tree, prefix, app_dir, window=WINDOW) as \\\n"
            + indent + "        (early_srv, early_work):\n"
            + indent + "    early_srv.wait_startup()\n"
            + indent + "    %s(\n" % name
            + indent + "        tree, early_work, early_srv.port,\n"
            + indent + "        lambda: counts(tree, early_srv.port))\n")

# Each plant: (name, file, case it must fail, [(old, new), ...]). Each takes
# the mechanism away whole: a timer is both armed (the deadline) and run.
PLANTS = [
    # Revocation fetching.
    ("interop-fetch-addr-open", "src/fetch/fetch.c", "crl-address-policy",
     [("    if (family != 0 &&\n        !ghsrv_fetch_addr_allowed(&c->cfg.address_policy, family, literal)) {",
       "    if (family < 0 &&\n        !ghsrv_fetch_addr_allowed(&c->cfg.address_policy, family, literal)) {")]),
    # The scheme is not enforced: a URL of any scheme is fetched as http, at
    # the place that picks the URLs and where the fetch keeps its copy.
    ("interop-fetch-nonhttp-dialed", "src/fetch/fetch.c",
     "revocation-non-http-urls",
     [("    if (!u->fetchable || ghsrv_fetch_url_parse(u->url, u->len, &parsed) != GHSRV_OK) {",
       "    char scheme_off[GHSRV_FETCH_URL_MAX + 1];\n"
       "    if (u->len > GHSRV_FETCH_URL_MAX) {\n      continue;\n    }\n"
       "    memcpy(scheme_off, u->url, u->len);\n"
       "    if (u->len > 4) {\n      memcpy(scheme_off, \"http\", 4);\n    }\n"
       "    if (ghsrv_fetch_url_parse(scheme_off, u->len, &parsed) != GHSRV_OK) {"),
      ("  memcpy(f->url, u->url, u->len);",
       "  memcpy(f->url, u->url, u->len);\n"
       "  if (u->len > 4) {\n    memcpy(f->url, \"http\", 4);\n  }")]),
    ("interop-fetch-answer-dropped-ocsp", "src/fetch/fetch.c",
     "openssl-ocsp-responder",
     [("    GHSRV_Result r = s->host.answer(s->host.ctx, w->index, kind, f->buf, f->len);",
       "    GHSRV_Result r = s->host.answer(s->host.ctx, w->index, kind, f->buf, 0);")]),
    ("interop-fetch-answer-dropped-crl", "src/fetch/fetch.c", "crl-server",
     [("    GHSRV_Result r = s->host.answer(s->host.ctx, w->index, kind, f->buf, f->len);",
       "    GHSRV_Result r = s->host.answer(s->host.ctx, w->index, kind, f->buf, 0);")]),
    ("interop-fetch-answer-dropped-gnutls", "src/fetch/fetch.c",
     "gnutls-client-cert-revocation",
     [("    GHSRV_Result r = s->host.answer(s->host.ctx, w->index, kind, f->buf, f->len);",
       "    GHSRV_Result r = s->host.answer(s->host.ctx, w->index, kind, f->buf, 0);")]),
    ("interop-fetch-url-clock-off", "src/fetch/fetch.c", "crl-pathologies",
     [("  w->uclock = now + c->cfg.timeouts.revocation_url_ms;",
       "  w->uclock = now + 3600000;"),
      ("  s->deadline = now_ms + c->cfg.timeouts.revocation_fetch_ms;",
       "  s->deadline = now_ms + 3600000;")]),
    # A server that did not offer to wait for a hard answer.
    ("interop-revocation-hard-ignored", "examples/echo_server.c",
     "revocation-non-http-urls",
     [("        t->revocation_hard ? GTLS_REVOCATION_HARD : GTLS_REVOCATION_SOFT;",
       "        GTLS_REVOCATION_SOFT;")]),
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
     [("          !state->no_content) {\n        a = GHSRV_EXPECT_CONTINUE;",
       "          !state->no_content) {\n        a = GHSRV_EXPECT_NONE;")]),
    ("interop-head-timeout-removed", "src/engine/h1.c", "slow-head",
     [("  case H1_READ_HEAD:\n    d = min_u64(d, add_sat(h->head_start, t->h1_head_ms));\n",
       "  case H1_READ_HEAD:\n"),
      ("  if (h->rd == H1_READ_HEAD && now >= add_sat(h->head_start, t->h1_head_ms)) {",
       "  if (0) {")]),
    ("interop-body-floor-removed", "src/engine/h1.c", "slow-body",
     [("    ghsrv_rate_roll(&h->body, now, t->body_rate_window_ms,\n        t->body_min_bytes_per_second);",
       "    ghsrv_rate_roll(&h->body, now, t->body_rate_window_ms,\n        0);")]),
    ("interop-slow-read-write-timeout-removed", "src/engine/h1.c", "slow-read",
     [("    ghsrv_rate_roll(&h->wr, now, t->write_rate_window_ms,\n        t->write_min_bytes_per_second);",
       "    ghsrv_rate_roll(&h->wr, now, t->write_rate_window_ms,\n        0);")]),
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
     [("  o->settings.strict_server_name = GNIO_SNI_STRICT_AUTO;",
       "  o->settings.strict_server_name = GNIO_SNI_STRICT_OFF;")]),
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
     [("  o->config.versions = GTLS_VERSION_TLS12 | GTLS_VERSION_TLS13;",
       "  o->config.versions = GTLS_VERSION_TLS13;")]),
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
     [("          !state->no_content) {\n        a = GHSRV_EXPECT_CONTINUE;",
       "          !state->no_content) {\n        a = GHSRV_EXPECT_NONE;")]),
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
    'interop-fetch-addr-open': 'a fetch to loopback was allowed',
    'interop-fetch-nonhttp-dialed': 'mixed: /',
    'interop-fetch-answer-dropped-ocsp': 'OCSP good:',
    'interop-fetch-answer-dropped-crl': 'CRL good:',
    'interop-fetch-answer-dropped-gnutls': 'gnutls-cli: a good client',
    'interop-fetch-url-clock-off': 'soft /slow.crl',
    'interop-revocation-hard-ignored': 'hard: an ldap-only client was served',
    'interop-pha-record-stale-gnutls': 'the question was not answered',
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
    'interop-gnutls-any-name': 'an unknown server name was not refused',
    'interop-testssl-hsts-missing': 'HSTS for a year is not offered',
    'interop-haproxy-forged-believed': "scheme is 'http', not 'https'",
    'interop-testssl-no-tls12': 'TLS1_2 not offered',
    'interop-haproxy-authority-unchecked': 're-encrypt: another host',
    'interop-curl-h2-not-served': 'curl exited 16',
    'interop-nghttp-trailers-dropped': "no 'x-echo-length: 5000'",
    'interop-h2load-places-kept': 'h2load over https exited 0',
    'interop-h2verify-crossed-streams': 'bytes that are not the',
    'interop-h2spec-trailers-end-the-connection': 'Sends a POST request with trailers',
    'interop-browser-crumbs-capped': "a jar of 150 cookies: '431",
    'interop-chromium-own-name-served': 'sent again on its own connection after 421',
    'interop-firefox-own-name-served': 'sent again on its own connection after 421',
    'interop-h2-goaway-announced-once': 'not [(2147483647, 0), (1, 0)]',
    'interop-h2-goaway-final-unawaited': 'nothing before the PING was answered',
    'interop-h2-window-opened-unheard': 'h2 held-window exited 1',
    'interop-h2-refused-cap-too-high': 'served: 100, not 110',
    'interop-h2-misdirected-served': "'200', not '421'",
    'interop-curl-h2-421-served': '421 and then the next',
    'interop-h2-request-trailers-swallowed': "'85944171f73967e8'}, not",
    'interop-firefox-crumbs-capped': "a jar of 150 cookies: '431",
    'interop-curl-h2-100-dropped': 'curl exited 92',
    'interop-curl-h2-prior-knowledge-unserved': 'curl exited 16',
    'interop-curl-h2-upgrade-answered': 'curl exited 56',
    'interop-nghttp-one-stream-at-a-time': 'multiplexed: [',
    'interop-nghttp-credit-short': 'nghttp did not finish',
    'interop-h2load-cleartext-places-kept': 'h2load over http exited 0',
    'interop-h2verify-cleartext-crossed-streams': 'bytes that are not the',
    'interop-h2spec-tls-trailers-end-the-connection': 'Sends a POST request with trailers',
    'interop-ws-message-cap-off': '9.1.4: behaviorClose OK, listed FAILED',
    'interop-ws-utf8-off': '6.3.1: FAILED/FAILED and not listed',
    'interop-ws-ping-unanswered': '2.1: FAILED/FAILED and not listed',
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
    'interop-ws-bridge-octet-lost': 'h2wss-default 1.1.2: FAILED/',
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
    'interop-fit-crossed-uploads': 'h2verify exited 1',
    'interop-fit-sleep-unwoken': 'fibers after a reset in a sleep: 1, not 0',
    'interop-fit-window-opened-unheard': 'h2 windows exited 1',
    'interop-fit-stop-without-drain': 'h2 goaway exited 1',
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


def pkg_path(prefix):
    return ":".join("%s/share/pkgconfig" % d
                    for d in common.EXTRA_PREFIXES + [common.pfx(prefix)])


def build_example(tree, prefix):
    mounts = []
    for extra in common.EXTRA_PREFIXES:
        mounts += ["-v", "%s:%s:z" % (extra, extra)]
    cmd = lifetime.command(
        ENGINE, BUILD_IMAGE,
        ["make", "-j2", "examples", "PREFIX=" + common.pfx(prefix)],
        BUILD_LIFETIME,
        engine_args() + ["-v", "%s:%s:z" % (tree, tree)] +
        common.prefix_mount(prefix) + mounts +
        ["-w", tree, "-e", "PKG_CONFIG_PATH=" + pkg_path(prefix)])
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        raise Failure("the planted copy did not build:\n" + r.stdout[-3000:]
                      + r.stderr[-3000:])


def build_http_copy(http_tree, scratch, prefix, path, edits):
    """A copy of the HTTP library with @p edits applied, built and installed
    into a prefix of its own; the example then finds it ahead of @p prefix."""
    if http_tree is None:
        raise Failure("this plant edits the HTTP library: --http-tree names it")
    copy = os.path.join(scratch, "http")
    copy_sources(http_tree, copy)
    for old, new in edits:
        edit(copy, path, old, new)
    inst = os.path.join(scratch, "http-prefix")
    os.makedirs(inst)
    cmd = lifetime.command(
        ENGINE, BUILD_IMAGE, ["make", "-j4", "install", "PREFIX=" + inst],
        BUILD_LIFETIME,
        engine_args() +
        ["-v", "%s:%s:z" % (copy, copy), "-v", "%s:%s:z" % (inst, inst)] +
        common.prefix_mount(prefix) +
        ["-w", copy,
         "-e", "PKG_CONFIG_PATH=%s/share/pkgconfig" % common.pfx(prefix)])
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        raise Failure("the planted HTTP library did not build:\n"
                      + r.stdout[-3000:] + r.stderr[-3000:])
    return inst


def run_copied_case(tree, prefix, app_dir, case):
    """As run_case, for a plant in the harness itself: the copy's harness is
    run, since this process's is the one with nothing planted."""
    r = subprocess.run(
        [sys.executable, os.path.join(tree, "tools", "oracle", "interop.py"),
         "check", "--tree", tree, "--prefix", prefix, "--app-dir", app_dir,
         "--only", case], capture_output=True, text=True)
    said = r.stdout + r.stderr
    print(said, end="", flush=True)
    return r.returncode != 0, said


def run_case(tree, prefix, app_dir, case):
    """Runs @p case against the built copy at @p tree: whether it failed, and
    what it said."""
    runner = {n: run_curl for n, _ in CURL_CASES}
    runner.update({n: run_stop for n, _ in STOP_CASES})
    runner.update({n: run_slow for n, _ in slowhttp.CASES})
    runner.update({n: run_tls for n, _ in tls_cases.CASES})
    runner.update({n: run_h2 for n, _ in H2_CASES})
    runner.update({n: run_ws for n, _ in WS_CASES + WS_PLANT_CASES})
    if case not in runner:
        raise Failure("no case named %s, nothing was tested" % case)
    said = io.StringIO()
    with contextlib.redirect_stdout(said):
        failed = runner[case](tree, prefix, app_dir, only=case)
    print(said.getvalue(), end="", flush=True)
    return case in failed, said.getvalue()


def controls(tree, prefix, app_dir, cases):
    """The cases among @p cases that do not pass with nothing planted: a plant
    caught by one of them would have been caught by anything."""
    scratch = tempfile.mkdtemp(prefix="ghsrv-control-")
    copy = os.path.join(scratch, "tree")
    broken = set()
    try:
        common.EXTRA_PREFIXES[:] = []
        copy_sources(tree, copy)
        build_example(copy, prefix)
        for case in sorted(cases):
            failed, _ = run_case(copy, prefix, app_dir, case)
            if failed:
                print("interop-plants: control: %s FAILS unpatched" % case)
                broken.add(case)
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
    return broken


def run_plants(tree, prefix, app_dir, only=None, http_tree=None):
    bad = []
    selected = [p for p in PLANTS if only is None or p[0] in only]
    broken = controls(tree, prefix, app_dir, {p[2] for p in selected})
    for name in common.drift_is_caught():
        print("interop-plants: interop-pin-drift-%s: a drifted pin PASSED" % name)
        bad.append("interop-pin-drift-" + name)
    for name in common.option_drift_is_caught():
        print("interop-plants: interop-option-drift-%s: a peer without the "
              "option its cases use PASSED" % name)
        bad.append("interop-option-drift-" + name)
    # interop-pin-skipped: the pin check with one peer left out of its loop
    # passes that peer's drifted pin, and the real check refuses it: so a pin
    # that is never asked would be seen.
    if only is None or "interop-pin-skipped" in only:
        # The plant is in the check's own source: a copy of common.py whose
        # check_pins skips the peer, not a wrapper written here.
        anchor = ("for name, (image, version) in "
                  "sorted((pinned or pins()).items()):\n")
        with open(common.__file__) as f:
            source = f.read()
        if source.count(anchor) != 1:
            print("interop-plants: interop-pin-skipped: the anchor in "
                  "check_pins is gone")
            bad.append("interop-pin-skipped-anchor")
            source = None
        for name, (image, version) in sorted(common.pins().items()):
            if source is None:
                break
            planted = types.ModuleType("common_planted")
            planted.__file__ = common.__file__
            exec(compile(source.replace(
                anchor, anchor + "        if name == %r:\n            "
                "continue\n" % name, 1), common.__file__, "exec"),
                planted.__dict__)
            drifted = {name: (image, version + "-drifted")}
            # The planted check passes the drifted pin, which is the defect;
            # the real one refuses it, and the drift check is what must say so.
            try:
                planted.check_pins(drifted)
            except Exception:    # its own Failure class: any refusal
                print("interop-plants: interop-pin-skipped: the planted check "
                      "still asked for %s" % name)
                bad.append("interop-pin-skipped-plant-" + name)
                continue
            try:
                common.check_pins(drifted)
                print("interop-plants: interop-pin-skipped: the real check "
                      "passed a drifted %s" % name)
                bad.append("interop-pin-skipped-" + name)
            except common.Failure:
                pass
        print("interop-plants: interop-pin-skipped: a pin left out of the "
              "check is passed drifted by the planted copy and refused by "
              "the real one, for every peer")
    for name, path, case, edits in PLANTS:
        if only is not None and name not in only:
            continue
        scratch = tempfile.mkdtemp(prefix="ghsrv-plant-")
        copy = os.path.join(scratch, "tree")
        common.EXTRA_PREFIXES[:] = []
        try:
            copy_sources(tree, copy)
            if path.startswith("http:"):
                common.EXTRA_PREFIXES[:] = [build_http_copy(
                    http_tree, scratch, prefix, path[5:], edits)]
            else:
                for old, new in edits:
                    edit(copy, path, old, new)
            build_example(copy, prefix)
            run = run_copied_case if path.startswith("tools/oracle/") \
                else run_case
            failed, said = run(copy, prefix, app_dir, case)
            want = EXPECT.get(name)
            if case in broken:
                print("interop-plants: %s: %s fails without it" % (name, case))
                bad.append(name)
            elif not failed:
                print("interop-plants: %s: %s PASSED with the defect planted"
                      % (name, case))
                bad.append(name)
            elif want is None or want not in said:
                print("interop-plants: %s: %s failed, and not with %r"
                      % (name, case, want))
                bad.append(name)
            else:
                print("interop-plants: %s: caught by %s" % (name, case))
        except Failure as why:
            print("interop-plants: %s: %s" % (name, why))
            bad.append(name)
        finally:
            common.EXTRA_PREFIXES[:] = []
            shutil.rmtree(scratch, ignore_errors=True)
    return bad


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=["check", "plants"])
    ap.add_argument("--tree", required=True)
    ap.add_argument("--prefix", required=True)
    ap.add_argument("--app-dir", default="build/linux/release/apps")
    ap.add_argument("--http-tree", help="the HTTP library's tree, for the "
                    "plants that edit it")
    ap.add_argument("--only", action="append",
                    help="run only this case (check) or plant (plants); "
                         "may be repeated. A name that matches nothing is "
                         "an error, never an empty pass")
    ap.add_argument("--repeat", type=int, default=1,
                    help="run the cases this many times (check), to see "
                         "whether a timing case flakes; each failure counts")
    a = ap.parse_args()
    if a.repeat < 1:
        ap.error("--repeat must be at least 1")
    tree = os.path.abspath(a.tree)
    prefix = os.path.abspath(a.prefix)
    a.http_tree = os.path.abspath(a.http_tree) if a.http_tree else None
    try:
        print("interop: " + check_pins())
        known = ([n for n, _, _, _ in PLANTS] + ["interop-pin-skipped"]
                 if a.mode == "plants"
                 else case_names())
        for name in a.only or []:
            if name not in known:
                raise Failure("no %s named %s" % (
                    "plant" if a.mode == "plants" else "case", name))
        if a.mode == "check":
            build_example(tree, prefix)
            failed = []
            curl_only = [n for n in a.only or [] if n.startswith("curl-")]
            stop_only = [n for n in a.only or [] if n.startswith("stop-")]
            tls_names = [n for n, _ in tls_cases.CASES]
            tls_only = [n for n in a.only or [] if n in tls_names]
            curl_only = [n for n in curl_only if n not in tls_names]
            h2_names = [n for n, _ in H2_CASES]
            h2_only = [n for n in a.only or [] if n in h2_names]
            curl_only = [n for n in curl_only if n not in h2_names]
            ws_names = [n for n, _ in WS_CASES]
            ws_only = [n for n in a.only or [] if n in ws_names]
            slow_only = [n for n in a.only or []
                         if not n.startswith(("curl-", "stop-"))
                         and n not in tls_names + h2_names + ws_names]
            for _ in range(a.repeat):
                if a.only is None or curl_only:
                    for n in curl_only or [None]:
                        failed += run_curl(tree, prefix, a.app_dir, only=n)
                if a.only is None or stop_only:
                    for n in stop_only or [None]:
                        failed += run_stop(tree, prefix, a.app_dir, only=n)
                if a.only is None or slow_only:
                    for n in slow_only or [None]:
                        failed += run_slow(tree, prefix, a.app_dir, only=n)
                if a.only is None or tls_only:
                    for n in tls_only or [None]:
                        failed += run_tls(tree, prefix, a.app_dir, only=n)
                if a.only is None or h2_only:
                    for n in h2_only or [None]:
                        failed += run_h2(tree, prefix, a.app_dir, only=n)
                if a.only is None or ws_only:
                    for n in ws_only or [None]:
                        failed += run_ws_checked(tree, prefix, a.app_dir, n)
            if failed:
                print("interop: FAILED: " + ", ".join(failed))
                return 1
            if a.only is None and a.repeat == 1 and \
                    (len(PASSED) != EXPECTED_CASES
                     or len(case_names()) != EXPECTED_CASES):
                print("interop: %d cases passed, %d are listed, and %d are "
                      "expected: the list and the count must agree"
                      % (len(PASSED), len(case_names()), EXPECTED_CASES))
                return 1
            print("interop: every case passed")
            return 0
        bad = run_plants(tree, prefix, a.app_dir, only=a.only,
                         http_tree=a.http_tree)
        if bad:
            print("interop-plants: FAILED: " + ", ".join(bad))
            return 1
        print("interop-plants: every planted defect fails its case")
        return 0
    except Failure as why:
        print("interop: " + str(why))
        return 1


if __name__ == "__main__":
    sys.exit(main())
