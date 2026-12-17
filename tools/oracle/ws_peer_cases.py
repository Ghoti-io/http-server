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
"""The WebSocket interoperability cases of the peers other than the
conformance suite: Python's h2 with websockets over RFC 8441, Go's
x/net/http2 tunnels, websockets and gorilla/websocket over HTTP/1.1,
Chromium and Firefox ESR, haproxy, curl and openssl s_client. Each is a
case of interop.py: it runs the example, runs the peer in its pinned image,
and fails with what the peer said."""

import os
import shutil
import signal
import threading
import time

from common import Failure, free_port
from tls_cases import (CLIENT, LOCAL, Haproxy, peer, pem_bundle, s_client,
                       status, tls_args, with_server)

HERE = os.path.dirname(os.path.abspath(__file__))
NAME = "toy.test"
HOSTS = ("--add-host", "%s:127.0.0.1" % NAME)


def script(work, name):
    shutil.copy2(os.path.join(HERE, name), work)
    os.chmod(work, 0o777)


def judged(what, rc, out, err):
    if rc != 0 or "FAILED" in out:
        raise Failure("%s: %s" % (what, (out + err)[-1500:]))


# ---- Python's h2 and websockets, over RFC 8441 ---------------------------------------

def py_h2(scenario, tls):
    def case(tree, prefix, app_dir):
        args = tls_args(tree) if tls else []
        if scenario == "setting-absent":
            args = args + ["--no-ws"]

        def run(server, work):
            script(work, "ws_h2_client.py")
            cmd = ["python3", "-B", "ws_h2_client.py", scenario, LOCAL,
                   str(server.port)] + (["root.pem", NAME] if tls else [])
            if scenario != "hold":
                rc, out, err = peer("h2", work, cmd, timeout=180, extra=HOSTS)
                judged("ws_h2_client %s" % scenario, rc, out, err)
                if "ok " + scenario not in out:
                    raise Failure("ws_h2_client %s said: %s" % (scenario, out + err))
                return
            ready = os.path.join(work, "ready")
            stopped = []

            def stop_when_ready():
                end = time.monotonic() + 90
                while time.monotonic() < end and not os.path.exists(ready):
                    time.sleep(0.05)
                if os.path.exists(ready):
                    stopped.append(server.stop(signal.SIGTERM))

            watcher = threading.Thread(target=stop_when_ready)
            watcher.start()
            try:
                rc, out, err = peer("h2", work, cmd, timeout=180, extra=HOSTS)
            finally:
                watcher.join()
            judged("ws_h2_client hold", rc, out, err)
            if not stopped or stopped[0][0] != 0:
                raise Failure("the example did not stop cleanly: %r" % stopped)
        with_server(tree, prefix, app_dir, args, run)
    return case


# ---- Go's x/net/http2: many tunnels on one connection ---------------------------------

def go_tunnels(tls):
    def case(tree, prefix, app_dir):
        def run(server, work):
            os.chmod(work, 0o777)
            # Windows far smaller than a megabyte, and as large as one.
            for window in (16384, 1 << 20):
                cmd = ["wstunnel", "-addr", "%s:%d" % (LOCAL, server.port),
                       "-tunnels", "64", "-window", str(window),
                       "-big", str(1 << 20)]
                cmd += ["-ca", "root.pem", "-name", NAME] if tls \
                    else ["-name", LOCAL]
                rc, out, err = peer("wstunnel", work, cmd, timeout=300,
                                    extra=HOSTS)
                if rc != 0 or "wstunnel: ok" not in out:
                    raise Failure("wstunnel, window %d: %s"
                                  % (window, (out + err)[-1500:]))
        with_server(tree, prefix, app_dir, tls_args(tree) if tls else [], run)
    return case


# ---- websockets and gorilla/websocket over HTTP/1.1 -------------------------------------

def py_h1(tls):
    def case(tree, prefix, app_dir):
        def run(server, work):
            script(work, "ws_h1_client.py")
            cmd = ["python3", "-B", "ws_h1_client.py", LOCAL, str(server.port)]
            if tls:
                cmd += ["root.pem", NAME]
            rc, out, err = peer("websockets", work, cmd, timeout=180, extra=HOSTS)
            judged("websockets", rc, out, err)
            for want in ("echo-deflate", "echo-plain", "subprotocol",
                         "server-close", "origin"):
                if "ok " + want not in out:
                    raise Failure("websockets: no 'ok %s': %s" % (want, out + err))
        with_server(tree, prefix, app_dir, tls_args(tree) if tls else [], run)
    return case


def gorilla(tls):
    def case(tree, prefix, app_dir):
        def run(server, work):
            cmd = ["wsgorilla", "-host", "%s:%d" % (LOCAL, server.port)]
            if tls:
                cmd += ["-ca", "root.pem", "-name", NAME]
            rc, out, err = peer("gorilla", work, cmd, timeout=180, extra=HOSTS)
            if rc != 0:
                raise Failure("gorilla: %s" % (out + err)[-1500:])
            for want in ("echo-plain", "echo-deflate", "subprotocol",
                         "server-close", "origin"):
                if "ok " + want not in out:
                    raise Failure("gorilla: no 'ok %s': %s" % (want, out + err))
        with_server(tree, prefix, app_dir, tls_args(tree) if tls else [], run)
    return case


# ---- Chromium and Firefox ESR -----------------------------------------------------------

BROWSER_CARRIERS = os.path.join(HERE, "ws-browser-carriers.tsv")


def recorded_carrier(name):
    """What the pinned browser was observed to use, from the file that records it."""
    with open(BROWSER_CARRIERS) as f:
        for line in f:
            if line.strip() and not line.startswith("#"):
                browser, carrier, _why = line.rstrip("\n").split("\t", 2)
                if browser == name:
                    return carrier
    raise Failure("%s has no line in %s" % (name, BROWSER_CARRIERS))


def browser_ws(name, package):
    def case(tree, prefix, app_dir):
        port = free_port()
        args = tls_args(tree) + ["--port", str(port), "--ws-origin",
                                 "https://a.toy.test:%d" % port]

        def run(server, work):
            shutil.copy2(os.path.join(HERE, "browser_client.py"), work)
            os.chmod(work, 0o777)
            extra = ["--shm-size", "512m"]
            for host in ("toy.test", "a.toy.test", "b.toy.test"):
                extra += ["--add-host", "%s:127.0.0.1" % host]
            ready = os.path.join(work, "ready")
            stopped = []

            def stop_when_ready():
                end = time.monotonic() + 280
                while time.monotonic() < end and not os.path.exists(ready):
                    time.sleep(0.05)
                if os.path.exists(ready):
                    stopped.append(server.stop(signal.SIGTERM))

            watcher = threading.Thread(target=stop_when_ready)
            watcher.start()
            try:
                rc, out, err = peer(
                    package, work, ["python3", "-B", "browser_client.py", name,
                                    str(server.port), "root.pem", "ws"],
                    timeout=300, extra=tuple(extra))
            finally:
                watcher.join()
            if rc != 0 or "every check holds" not in out:
                raise Failure("%s: %s" % (name, (out + err)[-1500:]))
            want = recorded_carrier(name)
            if "carrier=%s" % want not in out:
                raise Failure("%s was recorded as carrying WebSocket over %s: %s"
                              % (name, want, out[-600:]))
            if not stopped or stopped[0][0] != 0:
                raise Failure("the example did not stop cleanly: %r" % stopped)
        with_server(tree, prefix, app_dir, args, run)
    return case


# ---- haproxy ---------------------------------------------------------------------------

def raw(work, port, path, *opts, tls=False):
    """ws_raw.py's answer: (status line, fields)."""
    script(work, "ws_raw.py")
    cmd = ["python3", "-B", "ws_raw.py", LOCAL, str(port), path]
    if tls:
        cmd += ["--tls", "root.pem", NAME]
    rc, out, err = peer("websockets", work, cmd + list(opts), timeout=60,
                        extra=HOSTS)
    if rc != 0 or "WRONG-ACCEPT" in out:
        raise Failure("ws_raw: %s" % (out + err)[-800:])
    lines = out.split("\n")
    fields = dict(l.split(": ", 1) for l in lines[1:] if ": " in l)
    return lines[0], fields


def haproxy_origin(tree, prefix, app_dir):
    """TLS terminated in front of a cleartext listener that lists the proxy: a
    browser-shaped same-origin handshake is accepted and a cross-origin one is
    403; an unlisted peer's own forwarding fields are not believed."""
    def run(server, work):
        pem_bundle(tree, work)
        port = free_port()
        config = ("frontend f\n  mode http\n  bind %s:%d ssl crt "
                  "/work/haproxy.pem alpn http/1.1\n  default_backend b\n"
                  "backend b\n  mode http\n  option forwarded proto host for\n"
                  "  server s %s:%d\n" % (LOCAL, port, LOCAL, server.port))
        with Haproxy(work, config, [port]):
            own = "https://%s:%d" % (NAME, port)
            line, _ = raw(work, port, "/ws/echo", "--origin", own, tls=True)
            if " 101 " not in line + " ":
                raise Failure("through the proxy, the page's own origin: %r" % line)
            line, _ = raw(work, port, "/ws/echo", "--origin",
                          "https://elsewhere.test", tls=True)
            if " 403" not in line:
                raise Failure("through the proxy, another origin: %r" % line)
        # Straight to the listener from an address it does not list, claiming
        # what the proxy would: the claim is not believed.
        forged = "Forwarded: for=10.9.9.9;proto=https;host=%s:%d" % (NAME, port)
        line, _ = raw(work, server.port, "/ws/echo", "--origin",
                      "https://%s:%d" % (NAME, port), "--source", CLIENT,
                      "--forwarded", forged)
        if " 403" not in line:
            raise Failure("an unlisted peer's forwarded origin was believed: %r" % line)
    with_server(tree, prefix, app_dir,
                ["--trusted-proxy", LOCAL + "/32", "--forwarded", "forwarded",
                 "--gateway"], run)


def haproxy_x_forwarded(tree, prefix, app_dir):
    """The same with the listener reading the X-Forwarded fields: the scheme
    the proxy names is the request's."""
    def run(server, work):
        pem_bundle(tree, work)
        port = free_port()
        config = ("frontend f\n  mode http\n  bind %s:%d ssl crt "
                  "/work/haproxy.pem alpn http/1.1\n  default_backend b\n"
                  "backend b\n  mode http\n  option forwardfor\n"
                  "  http-request set-header X-Forwarded-Proto https\n"
                  "  server s %s:%d\n" % (LOCAL, port, LOCAL, server.port))
        with Haproxy(work, config, [port]):
            own = "https://%s:%d" % (NAME, port)
            line, _ = raw(work, port, "/ws/echo", "--origin", own, tls=True)
            if " 101 " not in line + " ":
                raise Failure("through the proxy, the page's own origin: %r" % line)
            line, _ = raw(work, port, "/ws/echo", "--origin",
                          "https://elsewhere.test", tls=True)
            if " 403" not in line:
                raise Failure("through the proxy, another origin: %r" % line)
    with_server(tree, prefix, app_dir,
                ["--trusted-proxy", LOCAL + "/32", "--forwarded", "x-forwarded",
                 "--gateway"], run)


# ---- curl ----------------------------------------------------------------------------------

def curl_plain(work, port, *args, path="/whoami"):
    """curl over cleartext HTTP/1.1; returns (status line, headers, body)."""
    command = ["curl", "-sS", "--max-time", "20", "-D", "-", "-o", "body"] + \
        list(args) + ["http://%s:%d%s" % (LOCAL, port, path)]
    rc, out, err = peer("curl", work, command)
    if rc != 0:
        raise Failure("curl exited %d: %s" % (rc, err[-800:]))
    body = ""
    if os.path.exists(os.path.join(work, "body")):
        with open(os.path.join(work, "body"), "rb") as f:
            body = f.read().decode("latin-1")
        os.remove(os.path.join(work, "body"))
    return status(out), out, body


UPGRADE = ["-H", "Upgrade: websocket", "-H", "Connection: Upgrade",
           "-H", "Sec-WebSocket-Version: 13",
           "-H", "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ=="]


def curl_http10(tree, prefix, app_dir):
    """An Upgrade in an HTTP/1.0 request is ignored (RFC 9110 section 7.8):
    the ordinary handler answers it exactly as it answers the same request
    without the fields."""
    def run(server, work):
        os.chmod(work, 0o777)
        for path in ("/whoami", "/ws/echo"):
            plain = curl_plain(work, server.port, "--http1.0", path=path)
            upgraded = curl_plain(work, server.port, "--http1.0", *UPGRADE, path=path)
            if "101" in upgraded[0]:
                raise Failure("an HTTP/1.0 request with Upgrade was upgraded: %s" % upgraded[0])
            if upgraded[0] != plain[0]:
                raise Failure("%s: with Upgrade %r, without %r" % (path, upgraded[0], plain[0]))
            if path == "/whoami" and " 200" not in upgraded[0]:
                raise Failure("the ordinary handler's answer is %r" % upgraded[0])
    with_server(tree, prefix, app_dir, [], run)


def curl_not_handshake(tree, prefix, app_dir):
    """What is not a handshake is the ordinary handler's, Upgrade and all; a
    handshake the application declines is its own answer."""
    def run(server, work):
        os.chmod(work, 0o777)
        cases = [
            ("a POST with Upgrade", ["-X", "POST", "-d", "x"] + UPGRADE),
            ("Upgrade: h2c", ["-H", "Upgrade: h2c", "-H",
                              "Connection: Upgrade, HTTP2-Settings", "-H",
                              "HTTP2-Settings: AAMAAABkAARAAAAAAAIAAAAA"]),
            ("a Connection without upgrade", ["-H", "Upgrade: websocket",
                                              "-H", "Connection: keep-alive"]),
        ]
        for what, args in cases:
            line, _, _ = curl_plain(work, server.port, *args)
            if " 200" not in line:
                raise Failure("%s: %r, not the ordinary 200" % (what, line))
        line, _, _ = curl_plain(work, server.port, *UPGRADE)
        if " 404" not in line:
            raise Failure("a handshake for a route the application does not "
                          "serve is %r, not its own 404" % line)
    with_server(tree, prefix, app_dir, [], run)


# ---- openssl s_client --------------------------------------------------------------------------

def s_client_close_notify(tree, prefix, app_dir):
    """After a wss: close the server's shutdown is a clean TLS close."""
    def run(server, work):
        request = (b"GET /ws/close/1000 HTTP/1.1\r\nHost: toy.test:%d\r\n"
                   b"Upgrade: websocket\r\nConnection: Upgrade\r\n"
                   b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                   b"Sec-WebSocket-Version: 13\r\n\r\n" % server.port
                   + b"\x88\x82\x00\x00\x00\x00\x03\xe8")
        out = s_client(work, server.port, ["-ign_eof", "-msg"], request, hold=4)
        received = [l for l in out.split("\n")
                    if l.startswith("<<<") and "close_notify" in l]
        if "101 Switching Protocols" not in out or not received:
            raise Failure("s_client: no close_notify after the WebSocket's "
                          "close: %s" % out[-800:])
    with_server(tree, prefix, app_dir, tls_args(tree), run)


# ---- The cases ----------------------------------------------------------------------------------

PY_SCENARIOS = ("sizes", "sizes-deflate", "takeover", "subprotocol", "server-close",
                "close-timeout", "origin", "not-websocket", "goaway")

CASES = []
for _tls in (True, False):
    _t = "tls" if _tls else "clear"
    for _s in PY_SCENARIOS:
        CASES.append(("ws-h2py-%s-%s" % (_s, _t), py_h2(_s, _tls)))
    CASES.append(("ws-h2py-setting-absent-%s" % _t, py_h2("setting-absent", _tls)))
    CASES.append(("ws-h2py-hold-%s" % _t, py_h2("hold", _tls)))
CASES.append(("ws-h2py-misdirected-tls", py_h2("misdirected", True)))
CASES += [
    ("ws-go-tunnels-tls", go_tunnels(True)),
    ("ws-go-tunnels-clear", go_tunnels(False)),
    ("ws-websockets-ws", py_h1(False)),
    ("ws-websockets-wss", py_h1(True)),
    ("ws-gorilla-ws", gorilla(False)),
    ("ws-gorilla-wss", gorilla(True)),
    ("ws-chromium", browser_ws("chromium", "chromium")),
    ("ws-firefox", browser_ws("firefox", "firefox-esr")),
    ("ws-haproxy-origin", haproxy_origin),
    ("ws-haproxy-x-forwarded", haproxy_x_forwarded),
    ("ws-curl-http10", curl_http10),
    ("ws-curl-not-handshake", curl_not_handshake),
    ("ws-s_client-close-notify", s_client_close_notify),
]
