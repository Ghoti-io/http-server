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
"""A browser-shaped WebSocket handshake over HTTP/1.1, sent as bytes.

    ws_raw.py HOST PORT PATH [--tls ROOTS NAME] [--origin O] [--source ADDR]
              [--forwarded VALUE] [--http10]

Connects (TLS with ROOTS when asked, naming NAME), sends a handshake with the
Host the connection was made to and the given Origin, and prints the status
line, then the header fields, one per line, lower-cased. When the answer is a
101 the accept value is checked and the connection is closed with a Close
frame, the server's Close read, and the TCP end waited for. Exit 0 when it ran
(the status is for the caller to judge), 1 when the 101's accept is wrong.
"""

import base64
import hashlib
import os
import socket
import ssl
import sys

GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def main(argv):
    host, port, path = argv[0], int(argv[1]), argv[2]
    opts = argv[3:]

    def take(flag, n=1):
        if flag in opts:
            i = opts.index(flag)
            v = opts[i + 1:i + 1 + n]
            del opts[i:i + 1 + n]
            return v
        return None

    tls = take("--tls", 2)
    origin = take("--origin")
    source = take("--source")
    forwarded = take("--forwarded")
    http10 = "--http10" in opts
    sock = socket.socket()
    if source:
        sock.bind((source[0], 0))
    sock.settimeout(15)
    sock.connect((host, port))
    authority = "%s:%d" % (host, port)
    if tls:
        ctx = ssl.create_default_context(cafile=tls[0])
        sock = ctx.wrap_socket(sock, server_hostname=tls[1])
        authority = "%s:%d" % (tls[1], port)
    key = base64.b64encode(os.urandom(16)).decode()
    lines = ["GET %s HTTP/%s" % (path, "1.0" if http10 else "1.1"),
             "Host: " + authority, "Upgrade: websocket", "Connection: Upgrade",
             "Sec-WebSocket-Key: " + key, "Sec-WebSocket-Version: 13"]
    if origin:
        lines.append("Origin: " + origin[0])
    if forwarded:
        lines.append(forwarded[0])
    sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode())
    buf = b""
    while b"\r\n\r\n" not in buf:
        data = sock.recv(4096)
        if not data:
            break
        buf += data
    head, _, rest = buf.partition(b"\r\n\r\n")
    text = head.decode("latin-1").split("\r\n")
    print(text[0])
    fields = {}
    for line in text[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            fields[k.strip().lower()] = v.strip()
            print("%s: %s" % (k.strip().lower(), v.strip()))
    if text[0].split(" ")[1:2] == ["101"]:
        want = base64.b64encode(hashlib.sha1(key.encode() + GUID).digest()).decode()
        if fields.get("sec-websocket-accept") != want:
            print("WRONG-ACCEPT")
            return 1
        # A masked Close 1000; the server's Close; then its end of the TCP.
        sock.sendall(bytes([0x88, 0x82, 1, 2, 3, 4, 0x03 ^ 1, 0xe8 ^ 2]))
        try:
            while sock.recv(4096):
                pass
        except (socket.timeout, ConnectionError, ssl.SSLError):
            pass
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
