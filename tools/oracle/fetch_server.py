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
"""A server of certificate revocation lists that misbehaves on request: the
peer for the echo example's revocation fetcher. It runs on the harness's host
(Python's http.server), on 127.0.0.1, and counts what it is asked for.

    /ca.crl          the list, as application/pkix-crl
    /slow.crl        the head, then nothing for a minute
    /huge.crl        a body of 64 MiB, which is far past the fetcher's bound
    /redirect.crl    302 to /ca.crl, which a fetcher must not follow
    /garbage.crl     200 with bytes that are not a list
    /status500.crl   500
    /empty.crl       200 with no body
    /type.crl        the list, as text/html
    /endless.crl     200 and field after field, for a minute
    /trickle.crl     the list, an octet at a time

It is Python's standard library and is not pinned to a version: it writes every
header it sends and reads nothing but the request line, so what it answers does
not depend on the interpreter, and each case is judged by the counts below and
by what the example served. The interpreter's version is printed when the
server starts, so an observation carries it.

`hits` maps each path to how many times it was asked for, and `starts` to how
many of those connections were opened.
"""

import http.server
import os
import platform
import threading
import time

from common import helper_failed


class FetchServer:
    # The last one made, for what a case says of a refusal.
    last = None

    def __init__(self):
        FetchServer.last = self
        self.crl = b""
        # How many of /endless.crl's fields were taken, the last time.
        self.fields = 0
        self.hits = {}
        self.lock = threading.Lock()
        owner = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):
                pass

            def do_GET(self):
                path = self.path
                with owner.lock:
                    owner.hits[path] = owner.hits.get(path, 0) + 1
                try:
                    owner.answer(self, path)
                except (BrokenPipeError, ConnectionResetError):
                    pass
                self.close_connection = True

        class Server(http.server.ThreadingHTTPServer):
            handle_error = helper_failed

        self.httpd = Server(("127.0.0.1", 0), Handler)
        self.httpd.daemon_threads = True
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever,
                                       daemon=True)

    def answer(self, h, path):
        def head(status, length, extra=(), kind="application/pkix-crl"):
            h.send_response(status)
            h.send_header("Content-Type", kind)
            h.send_header("Content-Length", str(length))
            h.send_header("Connection", "close")
            for k, v in extra:
                h.send_header(k, v)
            h.end_headers()

        if path == "/ca.crl":
            head(200, len(self.crl))
            h.wfile.write(self.crl)
        elif path == "/slow.crl":
            head(200, len(self.crl))
            h.wfile.flush()
            time.sleep(60)
        elif path == "/huge.crl":
            size = 64 << 20
            head(200, size)
            chunk = b"\0" * 65536
            for _ in range(size // len(chunk)):
                h.wfile.write(chunk)
        elif path == "/redirect.crl":
            head(302, 0, [("Location", "/ca.crl")])
        elif path == "/garbage.crl":
            body = os.urandom(512)
            head(200, len(body))
            h.wfile.write(body)
        elif path == "/status500.crl":
            head(500, 0)
        elif path == "/empty.crl":
            head(200, 0)
        elif path == "/type.crl":
            head(200, len(self.crl), kind="text/html")
            h.wfile.write(self.crl)
        elif path == "/endless.crl":
            h.wfile.write(b"HTTP/1.1 200 OK\r\n")
            end, n = time.monotonic() + 60, 0
            while time.monotonic() < end:
                h.wfile.write(b"X-Field-%d: %s\r\n" % (n, b"x" * 100))
                n += 1
                with self.lock:
                    self.fields = n
        elif path == "/trickle.crl":
            head(200, len(self.crl))
            for octet in self.crl:
                h.wfile.write(bytes([octet]))
                time.sleep(0.25)
        else:
            head(404, 0)

    def load(self, crl_path):
        """The list /ca.crl answers with."""
        with open(crl_path, "rb") as f:
            self.crl = f.read()

    def count(self, path):
        with self.lock:
            return self.hits.get(path, 0)

    def __enter__(self):
        print("fetch-server: Python %s, http.server" % platform.python_version(),
              flush=True)
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.httpd.shutdown()
        self.httpd.server_close()


if __name__ == "__main__":
    import sys
    with FetchServer() as s:
        s.load(sys.argv[1])
        print("listening on 127.0.0.1:%d" % s.port, flush=True)
        while True:
            time.sleep(3600)
