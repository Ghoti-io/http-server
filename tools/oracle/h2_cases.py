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
"""The HTTP/2 cases: curl, nghttp and h2load against the echo example, over
TLS with `h2` chosen by ALPN and in the clear with prior knowledge. Each takes
(tree, prefix, app_dir) and raises Failure; interop.py runs them."""

import os
import re
import shutil
import signal
import socket
import threading
import time

from common import Failure
from tls_cases import (LOCAL, curl, expect, fixtures, peer, said, status,
                       tls_args, with_server)

HERE = os.path.dirname(os.path.abspath(__file__))
NAME = "toy.test"
NAMED = ("--add-host", "%s:127.0.0.1" % NAME)


def pattern(n):
    """The first @p n bytes of examples/echo.h's echo_pattern."""
    out = bytearray(n)
    for i in range(n):
        x = (i * 0x9E3779B97F4A7C15) & 0xFFFFFFFFFFFFFFFF
        x ^= x >> 29
        out[i] = ord("a") + x % 26
    return bytes(out)


def digest(data):
    """FNV-1a, 64 bits, as examples/echo.h's echo_digest."""
    h = 0xcbf29ce484222325
    for b in data:
        h = ((h ^ b) * 0x100000001b3) & 0xFFFFFFFFFFFFFFFF
    return "%016x" % h


def payload(work, n):
    data = os.urandom(n)
    with open(os.path.join(work, "payload"), "wb") as f:
        f.write(data)
    os.chmod(os.path.join(work, "payload"), 0o644)
    return data


def url(server, path, scheme="https"):
    return "%s://%s:%d%s" % (scheme, NAME, server.port, path)


# ---- curl ------------------------------------------------------------------------

def h2_200(what, headers):
    if not status(headers).startswith("HTTP/2 200"):
        raise Failure("%s: %r" % (what, status(headers)))


def curl_h2_tls(tree, prefix, app_dir):
    def run(server, work):
        headers, body, _ = curl(work, server.port, "--http2")
        h2_200("h2 GET", headers)
        expect("h2 GET", said(body), protocol="HTTP/2", scheme="https",
               alpn="h2", tls="0304", sni=NAME,
               authority="%s:%d" % (NAME, server.port))
        # HTTP/2 over TLS 1.2 needs a suite that signs with RSA (RFC 9113
        # section 9.2.2), which this identity's key cannot: it is not offered.
        headers, body, _ = curl(work, server.port, "--http2", "--tls-max",
                                "1.2")
        expect("an ECDSA key over TLS 1.2", said(body), protocol="HTTP/1.1",
               tls="0303", alpn="http/1.1")
        headers, body, _ = curl(work, server.port, "--http1.1")
        expect("--http1.1", said(body), protocol="HTTP/1.1", alpn="http/1.1")
    with_server(tree, prefix, app_dir, tls_args(tree), run)

    def rsa(server, work):
        headers, body, _ = curl(work, server.port, "--http2", "--tls-max",
                                "1.2", name="rsa.test")
        h2_200("h2 over TLS 1.2", headers)
        expect("h2 over TLS 1.2", said(body), protocol="HTTP/2", tls="0303",
               alpn="h2", suite="c02f")
    d = fixtures(tree)
    with_server(tree, prefix, app_dir,
                ["--cert", os.path.join(d, "rsa.pem"),
                 "--key", os.path.join(d, "rsa.key.pem")], rsa)


def curl_h2_upload(tree, prefix, app_dir):
    def run(server, work):
        data = payload(work, 3000000)
        headers, body, _ = curl(work, server.port, "--http2", "--data-binary",
                                "@payload", "-H", "Expect: 100-continue",
                                "--expect100-timeout", "20", path="/upload")
        if not re.search(r"(?m)^HTTP/2 100", headers):
            raise Failure("h2 upload: no 100 before the response")
        h2_200("h2 upload", headers)
        if body.encode("latin-1") != data:
            raise Failure("h2 upload: the body came back changed")
        headers, body, _ = curl(work, server.port, "--http2", "--data-binary",
                                "@payload", path="/digest")
        h2_200("h2 digest", headers)
        expect("h2 digest", said(body), length=str(len(data)),
               fnv1a64=digest(data))
    with_server(tree, prefix, app_dir, tls_args(tree), run)


def curl_h2_421(tree, prefix, app_dir):
    def run(server, work):
        common = ["-sS", "-v", "--cacert", "root.pem", "--resolve",
                  "%s:%d:127.0.0.1" % (NAME, server.port), "--max-time", "30",
                  "-D", "-", "-o", "body"]
        command = ["curl"] + common + \
            ["-H", "Host: other.test:%d" % server.port,
             url(server, "/whoami"), "--next"] + common + \
            [url(server, "/whoami")]
        rc, out, err = peer("curl", work, command)
        if rc != 0:
            raise Failure("curl exited %d: %s" % (rc, err[-1500:]))
        lines = [l for l in out.split("\r\n") if l.startswith("HTTP/")]
        if [l.strip() for l in lines] != ["HTTP/2 421", "HTTP/2 200"]:
            raise Failure("421 and then the next: %r" % lines)
        if len(re.findall(r"Connected to %s" % NAME, err)) != 1:
            raise Failure("421 closed the connection: %s" % err[-1500:])
    with_server(tree, prefix, app_dir, tls_args(tree), run)


def cleartext(server, work, flag):
    headers, body, _ = curl(work, server.port, flag,
                            url="http://%s:%d/whoami" % (NAME, server.port))
    return headers, said(body)


def answered(port, octets):
    """What a client that begins with @p octets is sent first."""
    with socket.create_connection((LOCAL, port), 10) as s:
        s.settimeout(10)
        try:
            s.sendall(octets)
            return s.recv(12)
        except OSError as why:
            return why


def curl_h2_prior_knowledge(tree, prefix, app_dir):
    def run(server, work):
        try:
            headers, facts = cleartext(server, work, "--http2-prior-knowledge")
        except Failure as why:
            raise Failure("HTTP/2's preface was answered with %r and an "
                          "HTTP/1.1 request with %r; %s" % (
                              answered(server.port,
                                       b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
                                       b"\0\0\0\4\0\0\0\0\0"),
                              answered(server.port,
                                       b"GET / HTTP/1.1\r\nHost: 127.0.0.1:%d"
                                       b"\r\n\r\n" % server.port), why))
        h2_200("prior knowledge", headers)
        expect("prior knowledge", facts, protocol="HTTP/2", scheme="http",
               tls="none")
    with_server(tree, prefix, app_dir, [], run)


def curl_h2_upgrade_ignored(tree, prefix, app_dir):
    """--http2 in the clear asks to be upgraded (RFC 7540's h2c, which RFC
    9113 drops): the request is answered as the HTTP/1.1 it is."""
    def run(server, work):
        headers, facts = cleartext(server, work, "--http2")
        if not status(headers).startswith("HTTP/1.1 200"):
            raise Failure("--http2: %r" % status(headers))
        expect("--http2", facts, protocol="HTTP/1.1")
    with_server(tree, prefix, app_dir, [], run)


# ---- nghttp and h2load ----------------------------------------------------------

def nghttp(work, *args, timeout=120):
    rc, out, err = peer("nghttp2-client", work, ["nghttp"] + list(args),
                        timeout=timeout, extra=NAMED)
    if rc != 0:
        raise Failure("nghttp exited %d: %s" % (rc, (out + err)[-1500:]))
    return out


def nghttp_multiplex(tree, prefix, app_dir):
    """A slow request and a quick one after it on one connection: the quick
    one is answered first."""
    def run(server, work):
        out = nghttp(work, "-ns", url(server, "/slow/1500"),
                     url(server, "/large/100"))
        # `id responseEnd requestStart process code size request-path`, in
        # the order the responses ended.
        rows = [l.split() for l in out.split("\n")]
        rows = [r for r in rows if len(r) >= 7 and r[0].isdigit()]
        got = [(r[-1], r[-3]) for r in rows]
        if got != [("/large/100", "200"), ("/slow/1500", "200")]:
            raise Failure("multiplexed: %r\n%s" % (got, out[-1200:]))
    with_server(tree, prefix, app_dir, tls_args(tree), run)


def nghttp_trailers(tree, prefix, app_dir):
    def run(server, work):
        data = payload(work, 5000)
        out = nghttp(work, "-nv", "-d", "payload", "--trailer=x-check: 9",
                     url(server, "/trailers"))
        for want in ("x-echo-length: 5000",
                     "x-echo-digest: %s" % digest(data), "x-check: 9"):
            if not re.search(r"recv \(stream_id=\d+\) %s" % re.escape(want),
                             out):
                raise Failure("trailers: no %r\n%s" % (want, out[-2000:]))
    with_server(tree, prefix, app_dir, tls_args(tree), run)


def nghttp_small_windows(tree, prefix, app_dir):
    """Windows of 1023 octets a stream and 4095 the connection, downward; and
    an upload many times the server's windows upward."""
    def run(server, work):
        n = 300000
        out = nghttp(work, "-w", "10", "-W", "12", url(server, "/large/%d" % n))
        if out.encode("latin-1") != pattern(n):
            raise Failure("small windows: %d bytes of %d, or changed"
                          % (len(out), n))
        data = payload(work, 6000000)
        out = nghttp(work, "-d", "payload", url(server, "/digest"))
        expect("upload past the windows", said(out), length=str(len(data)),
               fnv1a64=digest(data))
    with_server(tree, prefix, app_dir, tls_args(tree), run)


def load(server, work, scheme, requests, path="/large/100"):
    """h2load's @p requests GETs of @p path, 100 streams at a time on each of 4
    connections: a GOAWAY, a refusal or a reset would show as requests not
    succeeding."""
    command = ["h2load", "-n", str(requests), "-m", "100", "-c", "4",
               url(server, path, scheme)]
    rc, out, err = peer("nghttp2-client", work, command, timeout=600,
                        extra=NAMED)
    want = ("requests: %d total, %d started, %d done, %d succeeded, 0 failed, "
            "0 errored, 0 timeout" % ((requests,) * 4))
    if rc != 0 or want not in out or "status codes: %d 2xx" % requests not in out:
        raise Failure("h2load over %s exited %d: %s"
                      % (scheme, rc, (out + err)[-1500:]))


def h2load_tls(tree, prefix, app_dir):
    with_server(tree, prefix, app_dir, tls_args(tree),
                lambda server, work: load(server, work, "https", 100000))


def h2load_cleartext(tree, prefix, app_dir):
    with_server(tree, prefix, app_dir, [],
                lambda server, work: load(server, work, "http", 20000))


# ---- Go's x/net/http2, checking what it is answered ---------------------------

def h2verify(server, work, tls, more=()):
    command = ["h2verify", "-addr", "127.0.0.1:%d" % server.port, "-name",
               NAME] + (["-ca", "root.pem"] if tls else []) + list(more)
    rc, out, err = peer("h2verify", work, command, timeout=240, extra=NAMED)
    if rc != 0 or out.count("wrong 0, connections 1") != 3:
        raise Failure("h2verify exited %d: %s" % (rc, (out + err)[-1500:]))


def h2verify_tls(tree, prefix, app_dir):
    with_server(tree, prefix, app_dir, tls_args(tree),
                lambda server, work: h2verify(server, work, True))


def h2verify_cleartext(tree, prefix, app_dir):
    with_server(tree, prefix, app_dir, [],
                lambda server, work: h2verify(server, work, False))


# ---- Python's h2 ------------------------------------------------------------------

def scripted(server, work, scenario, tls, script="h2_client.py"):
    """Runs @p scenario of @p script, which is h2_client.py or uses it."""
    for name in {"h2_client.py", script}:
        shutil.copy2(os.path.join(HERE, name), os.path.join(work, name))
    command = ["python3", "-B", script, scenario, str(server.port)] + \
        (["root.pem"] if tls else [])
    rc, out, err = peer("h2", work, command, extra=NAMED)
    if rc != 0:
        raise Failure("h2 %s exited %d: %s" % (scenario, rc,
                                               (out + err)[-1500:]))


def h2_case(scenario, tls):
    def run(tree, prefix, app_dir):
        with_server(tree, prefix, app_dir, tls_args(tree) if tls else [],
                    lambda server, work: scripted(server, work, scenario, tls))
    return run


def stopped_under(server, work, script="h2_client.py"):
    """The example stopped with the requests of @p script's `goaway` under
    way: the client sees the two GOAWAY and all it was to be answered, and the
    example exits 0."""
    ready = os.path.join(work, "ready")
    stopped = []
    # The client may run as another user and writes into the work directory.
    os.chmod(work, 0o777)

    def stop_when_ready():
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline and not os.path.exists(ready):
            time.sleep(0.05)
        if os.path.exists(ready):
            stopped.append(server.stop(signal.SIGTERM))

    watcher = threading.Thread(target=stop_when_ready)
    watcher.start()
    try:
        scripted(server, work, "goaway", True, script)
    finally:
        watcher.join()
    if not stopped or stopped[0][0] != 0:
        raise Failure("the example did not stop cleanly: %r" % stopped)


def h2_stop(tree, prefix, app_dir):
    with_server(tree, prefix, app_dir, tls_args(tree), stopped_under)


CASES = [
    ("curl-h2-tls", curl_h2_tls),
    ("curl-h2-upload", curl_h2_upload),
    ("curl-h2-421", curl_h2_421),
    ("curl-h2-prior-knowledge", curl_h2_prior_knowledge),
    ("curl-h2-upgrade-ignored", curl_h2_upgrade_ignored),
    ("nghttp-multiplex", nghttp_multiplex),
    ("nghttp-trailers", nghttp_trailers),
    ("nghttp-small-windows", nghttp_small_windows),
    ("h2load-tls", h2load_tls),
    ("h2load-cleartext", h2load_cleartext),
    ("h2verify-tls", h2verify_tls),
    ("h2verify-cleartext", h2verify_cleartext),
    ("h2-misdirected", h2_case("misdirected", True)),
    ("h2-trailers", h2_case("trailers", False)),
    ("h2-held-window", h2_case("held-window", True)),
    ("h2-refused", h2_case("refused", True)),
    ("h2-goaway", h2_stop),
]
