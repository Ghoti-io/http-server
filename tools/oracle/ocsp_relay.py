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
"""A relay in front of `openssl ocsp`, which does not say how it was asked.

Each request is recorded (method, target, content type, body) and passed on
as it came, over a connection of its own, and the responder's answer is passed
back as it came: what a certificate's status is stays openssl's to say. The
relay can hold each request for a while before it passes it on, so that two
clients are certain to be waiting at once, and it can give a set answer to
every request instead of asking, which is what a responder that replays an old
answer does.
"""

import collections
import socket
import socketserver
import threading
import time

from common import helper_failed

Asked = collections.namedtuple("Asked", "method target type body")


class Relay:
    def __init__(self, port, upstream, hold=0.0):
        self.upstream, self.hold = upstream, hold
        self.asked = []
        self.answers = []
        self.canned = None
        self.lock = threading.Lock()
        owner = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                self.request.settimeout(30)
                try:
                    owner.serve(self.request)
                except OSError:
                    pass

        class Server(socketserver.ThreadingTCPServer):
            allow_reuse_address = True
            daemon_threads = True
            handle_error = helper_failed

        self.server = Server(("127.0.0.1", port), Handler)

    @staticmethod
    def read(sock):
        """One request, whole: (its octets, Asked), or None at the end."""
        data = b""
        while b"\r\n\r\n" not in data:
            more = sock.recv(65536)
            if not more:
                return None
            data += more
        head, _, body = data.partition(b"\r\n\r\n")
        lines = head.decode("latin-1").split("\r\n")
        fields = {k.lower(): v.strip() for k, _, v in
                  (line.partition(":") for line in lines[1:])}
        while len(body) < int(fields.get("content-length", 0)):
            more = sock.recv(65536)
            if not more:
                return None
            body += more
        method, target, _version = lines[0].split(" ")
        return head + b"\r\n\r\n" + body, Asked(
            method, target, fields.get("content-type"), body)

    def serve(self, sock):
        got = self.read(sock)
        if got is None:
            return
        data, asked = got
        with self.lock:
            self.asked.append(asked)
        time.sleep(self.hold)
        if self.canned is not None:
            sock.sendall(self.canned)
            return
        answer = b""
        with socket.create_connection(("127.0.0.1", self.upstream), 30) as up:
            up.settimeout(30)
            up.sendall(data)
            while True:
                more = up.recv(65536)
                if not more:
                    break
                answer += more
        with self.lock:
            self.answers.append(answer)
        sock.sendall(answer)

    def give(self, der):
        """Answer everything from now on with the OCSP response @p der."""
        self.canned = (b"HTTP/1.1 200 OK\r\n"
                       b"Content-Type: application/ocsp-response\r\n"
                       b"Content-Length: %d\r\nConnection: close\r\n\r\n"
                       % len(der)) + der

    def replay(self):
        """Answer everything from now on with the last answer given."""
        with self.lock:
            self.canned = self.answers[-1]

    def __enter__(self):
        threading.Thread(target=self.server.serve_forever,
                         daemon=True).start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()
