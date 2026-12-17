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
"""WebSocket over HTTP/2 (RFC 8441) against the echo example, with Python's h2
for HTTP/2 and websockets' sans-I/O Protocol for the WebSocket.

    ws_h2_client.py SCENARIO HOST PORT [ROOTS NAME]

Without ROOTS the connection is cleartext HTTP/2 with prior knowledge.
Prints `ok SCENARIO` and exits 0 when the scenario holds; otherwise prints
`FAILED: why` and exits 1. Scenarios:

  takeover               deflate with both windows kept, ten messages that
                         are one another
  sizes, sizes-deflate   messages of every size class both ways (text and
                         binary), echoed whole; then the closing handshake
                         begun by the client, and END_STREAM both ways
  subprotocol            the server picks one of the client's offered
  server-close           the server begins the closing handshake with 4002
  close-timeout          the client answers the Close and never ends its
                         half: the server ends its own and then resets with
                         CANCEL after the close timeout
  origin                 a refused Origin is 403 and the connection is kept
  not-websocket          a :protocol other than websocket is 501, and the
                         connection is kept
  misdirected            (TLS) an authority the certificate does not cover is
                         421, and the connection is kept
  goaway                 the client's GOAWAY: the tunnel is told 1001
  setting-absent         (server without a handler) the setting is not sent
                         and an Extended CONNECT is a stream error
  hold                   leaves the tunnel open, says `ready`, and waits for
                         the server's stop: Close 1001, the tunnel ended, the
                         two GOAWAY, the connection never reset
"""

import os
import socket
import ssl
import sys
import time

import h2.config
import h2.connection
import h2.errors
import h2.events
import h2.exceptions
import websockets
from websockets.client import ClientProtocol
from websockets.extensions.permessage_deflate import ClientPerMessageDeflateFactory
from websockets.frames import Opcode
from websockets.protocol import OPEN
from websockets.uri import parse_uri

RFC_KEY = "dGhlIHNhbXBsZSBub25jZQ=="
RFC_ACCEPT = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
TIMEOUT = 30


class Fail(Exception):
    pass


def need(ok, why):
    if not ok:
        raise Fail(why)


class Tunnel:
    def __init__(self, conn, sid):
        self.conn, self.sid = conn, sid
        self.status = None
        self.headers = {}
        self.proto = None
        self.messages = []   # (opcode, data)
        self.close = None    # (code, reason)
        self.ended = False   # the server's END_STREAM
        self.reset = None    # the RST_STREAM error code
        self.sent_end = False
        self.pending = b""
        self.parts = []
        self.kind = None

    def feed(self, data):
        if self.proto is None:
            return
        self.proto.receive_data(data)
        for f in self.proto.events_received():
            if f.opcode in (Opcode.TEXT, Opcode.BINARY):
                self.kind, self.parts = f.opcode, [f.data]
            elif f.opcode is Opcode.CONT:
                self.parts.append(f.data)
            elif f.opcode is Opcode.CLOSE:
                rcvd = self.proto.close_rcvd
                self.close = (rcvd.code if rcvd else 1005, rcvd.reason if rcvd else "")
                continue
            else:
                continue
            if f.fin:
                self.messages.append((self.kind, b"".join(self.parts)))
                self.parts = []

    def send_frames(self):
        """Whatever the protocol has queued goes out on the stream."""
        for chunk in self.proto.data_to_send():
            if chunk:
                self.conn.send(self.sid, chunk)

    def send_text(self, s):
        self.proto.send_text(s.encode() if isinstance(s, str) else s)
        self.send_frames()

    def send_binary(self, b):
        self.proto.send_binary(b)
        self.send_frames()

    def send_close(self, code=1000, reason=""):
        self.proto.send_close(code, reason)
        self.send_frames()

    def end(self):
        if not self.sent_end:
            self.conn.c.end_stream(self.sid)
            self.conn.flush()
            self.sent_end = True


class Conn:
    def __init__(self, host, port, roots=None, name=None):
        sock = socket.create_connection((host, port), timeout=TIMEOUT)
        if roots:
            ctx = ssl.create_default_context(cafile=roots)
            ctx.set_alpn_protocols(["h2"])
            sock = ctx.wrap_socket(sock, server_hostname=name)
            need(sock.selected_alpn_protocol() == "h2", "ALPN did not select h2")
        self.sock = sock
        self.name = name or host
        self.port = port
        self.tls = bool(roots)
        self.c = h2.connection.H2Connection(h2.config.H2Configuration(
            client_side=True, header_encoding="utf-8"))
        self.tunnels = {}
        self.goaways = []
        self.held = b""
        self.eof = False
        self.settings_seen = False
        self.c.initiate_connection()
        self.flush()
        self.wait(lambda: self.settings_seen, "the server's SETTINGS")

    def flush(self):
        data = self.c.data_to_send()
        if data:
            self.sock.sendall(data)

    def pump(self, timeout=1.0):
        self.sock.settimeout(timeout)
        try:
            data = self.sock.recv(65536)
        except (socket.timeout, ssl.SSLWantReadError):
            return
        except (ConnectionResetError, ssl.SSLError) as e:
            raise Fail("the connection was reset: %r" % e)
        if not data:
            self.eof = True
            return
        for ev in self.c.receive_data(self.without_goaway(data)):
            if isinstance(ev, h2.events.RemoteSettingsChanged):
                self.settings_seen = True
            elif isinstance(ev, h2.events.ResponseReceived):
                t = self.tunnels[ev.stream_id]
                t.headers = dict(ev.headers)
                t.status = t.headers.get(":status")
            elif isinstance(ev, h2.events.DataReceived):
                self.c.acknowledge_received_data(ev.flow_controlled_length, ev.stream_id)
                t = self.tunnels.get(ev.stream_id)
                if t is not None:
                    t.feed(ev.data)
                    if t.proto is not None:
                        t.send_frames()
            elif isinstance(ev, h2.events.StreamEnded):
                self.tunnels[ev.stream_id].ended = True
            elif isinstance(ev, h2.events.StreamReset):
                self.tunnels[ev.stream_id].reset = ev.error_code
        self.flush()

    def without_goaway(self, data):
        """The whole frames of @p data and what was held, GOAWAY recorded and
        left out: h2 closes its side at the first, and the two GOAWAY of a
        stop come with more frames between and after them."""
        self.held += data
        out = b""
        while len(self.held) >= 9:
            length = int.from_bytes(self.held[:3], "big")
            if len(self.held) < 9 + length:
                break
            frame, self.held = self.held[:9 + length], self.held[9 + length:]
            if frame[3] == 7:
                self.goaways.append(int.from_bytes(frame[13:17], "big"))
            else:
                out += frame
        return out

    def wait(self, pred, what, seconds=TIMEOUT):
        end = time.monotonic() + seconds
        while not pred():
            if time.monotonic() > end:
                raise Fail("timed out waiting for " + what)
            if self.eof:
                raise Fail("the server closed the connection while waiting for " + what)
            self.pump()

    def send(self, sid, data):
        while data:
            room = min(self.c.local_flow_control_window(sid),
                       self.c.max_outbound_frame_size, len(data))
            if room <= 0:
                self.pump(0.2)
                continue
            self.c.send_data(sid, data[:room])
            data = data[room:]
            self.flush()

    def open(self, path="/ws/echo", authority=None, protocol="websocket",
             subprotocols=(), deflate=False, origin=None, expect=None):
        """Opens a tunnel. With @p expect a status, the answer must be that and
        the tunnel is never a WebSocket."""
        sid = self.c.get_next_available_stream_id()
        t = self.tunnels[sid] = Tunnel(self, sid)
        auth = authority or "%s:%d" % (self.name, self.port)
        fields = [(":method", "CONNECT"), (":protocol", protocol),
                  (":scheme", "https" if self.tls else "http"),
                  (":path", path), (":authority", auth),
                  ("sec-websocket-version", "13")]
        if subprotocols:
            fields.append(("sec-websocket-protocol", ", ".join(subprotocols)))
        if deflate:
            fields.append(("sec-websocket-extensions",
                           "permessage-deflate; client_max_window_bits"))
        if origin:
            fields.append(("origin", origin))
        self.c.send_headers(sid, fields)
        self.flush()
        self.wait(lambda: t.status is not None or t.reset is not None, "the answer")
        # RFC 9113 section 8.1: a server that has answered before the request
        # ended may then reset the stream with NO_ERROR, which is not a failure.
        need(t.status is not None and t.reset in (None, h2.errors.ErrorCodes.NO_ERROR),
             "the stream was reset (%s) with status %s" % (t.reset, t.status))
        if expect is not None:
            need(t.status == str(expect), "the answer is %s, not %s" % (t.status, expect))
            return t
        need(t.status == "200", "the handshake is answered %s" % t.status)
        for name in ("sec-websocket-accept", "upgrade", "connection"):
            need(name not in t.headers, "the 200 carries %s" % name)
        offered = list(subprotocols)
        factories = [ClientPerMessageDeflateFactory()] if deflate else None
        proto = ClientProtocol(parse_uri("ws://%s/" % auth), max_size=8 << 20,
                               extensions=factories, subprotocols=offered or None)
        request = proto.connect()
        proto.key = RFC_KEY
        proto.send_request(request)
        proto.data_to_send()
        lines = ["HTTP/1.1 101 Switching Protocols", "Upgrade: websocket",
                 "Connection: Upgrade", "Sec-WebSocket-Accept: " + RFC_ACCEPT]
        if "sec-websocket-protocol" in t.headers:
            lines.append("Sec-WebSocket-Protocol: " + t.headers["sec-websocket-protocol"])
        if "sec-websocket-extensions" in t.headers:
            lines.append("Sec-WebSocket-Extensions: " + t.headers["sec-websocket-extensions"])
        proto.receive_data(("\r\n".join(lines) + "\r\n\r\n").encode())
        proto.events_received()
        proto.data_to_send()
        need(proto.state is OPEN, "the handshake failed: %r" % (proto.handshake_exc,))
        t.proto = proto
        return t


def pattern(i, n, text):
    if not text:
        x = (i + 1) * 2654435761 & 0xffffffff
        out = bytearray()
        for _ in range(n):
            x = (x * 1103515245 + 12345) & 0xffffffff
            out.append((x >> 16) & 0xff)
        return bytes(out)
    base = "message %d: abc é中\U0001f600 " % i
    s = (base * (n // len(base.encode()) + 2)).encode()[:n]
    while s:
        try:
            s.decode("utf-8")
            break
        except UnicodeDecodeError:
            s = s[:-1]
    return s


SIZES = [0, 1, 125, 126, 127, 65535, 65536, 1 << 20]


def close_both(c, t):
    """The client begins the closing handshake: the server's Close, then each
    side's END_STREAM."""
    t.send_close(1000, "bye")
    c.wait(lambda: t.close is not None, "the server's Close")
    need(t.close[0] == 1000, "the server's Close carries %s" % (t.close,))
    c.wait(lambda: t.ended, "the server's END_STREAM")
    t.end()
    c.flush()


def sizes(c, deflate):
    t = c.open(deflate=deflate)
    got = t.headers.get("sec-websocket-extensions", "")
    if deflate:
        need("permessage-deflate" in got, "deflate offered and not negotiated: %r" % got)
    else:
        need(got == "", "an extension %r with none offered" % got)
    for i, n in enumerate(SIZES):
        for text in (True, False):
            body = pattern(i, n, text)
            before = len(t.messages)
            (t.send_text(body) if text else t.send_binary(body))
            c.wait(lambda: len(t.messages) > before or t.close is not None or t.reset is not None,
                   "the echo of %d octets" % n)
            need(len(t.messages) > before,
                 "no echo of %d octets: close %s, reset %s, the client's parser %r"
                 % (n, t.close, t.reset, t.proto.parser_exc))
            kind, back = t.messages[before]
            need((kind is Opcode.TEXT) == text and back == body,
                 "the echo of %d octets (%s) differs: %d octets" % (n, "text" if text else "binary", len(back)))
    close_both(c, t)


def takeover(c):
    """Both ends keep their windows: each message after the first is told in
    terms of the ones before it, both ways."""
    t = c.open("/ws/echo?deflate=takeover", deflate=True)
    got = t.headers.get("sec-websocket-extensions", "")
    need("permessage-deflate" in got and "no_context_takeover" not in got,
         "takeover was not agreed: %r" % got)
    body = pattern(0, 65536, False)
    for i in range(10):
        before = len(t.messages)
        t.send_binary(body)
        c.wait(lambda: len(t.messages) > before or t.close is not None or t.reset is not None,
               "the echo of message %d" % i)
        need(len(t.messages) > before and t.messages[before][1] == body,
             "message %d differs: close %s, the client's parser %r"
             % (i, t.close, t.proto.parser_exc))
    close_both(c, t)


def subprotocol(c):
    t = c.open("/ws/echo?protocol=chat", subprotocols=["other", "chat"])
    need(t.headers.get("sec-websocket-protocol") == "chat",
         "the subprotocol is %r" % t.headers.get("sec-websocket-protocol"))
    close_both(c, t)


def server_close(c):
    t = c.open("/ws/close/4002")
    c.wait(lambda: t.close is not None, "the server's Close")
    need(t.close[0] == 4002, "the server's Close carries %s" % (t.close,))
    c.wait(lambda: t.ended, "the server's END_STREAM")
    t.end()


def close_timeout(c):
    t = c.open("/ws/close/1000")
    c.wait(lambda: t.close is not None, "the server's Close")
    c.wait(lambda: t.ended, "the server's END_STREAM")
    start = time.monotonic()
    # The client's half stays open: the server resets with CANCEL after its
    # close timeout (5 s by default).
    c.wait(lambda: t.reset is not None, "the reset after the close timeout", 20)
    took = time.monotonic() - start
    need(t.reset == h2.errors.ErrorCodes.CANCEL, "the reset is %s, not CANCEL" % t.reset)
    need(1.0 < took < 12.0, "the reset came after %.1f s" % took)
    need(not c.eof and not c.goaways, "the connection did not survive the tunnel")
    t2 = c.open()
    close_both(c, t2)


def origin(c):
    t = c.open(origin="https://elsewhere.test", expect=403)
    c.wait(lambda: t.ended or t.reset == h2.errors.ErrorCodes.NO_ERROR,
           "the end of the refusal")
    t2 = c.open()
    t2.send_text("still here")
    c.wait(lambda: t2.messages, "the echo on the kept connection")
    close_both(c, t2)


def not_websocket(c):
    t = c.open(protocol="notwebsocket", expect=501)
    c.wait(lambda: t.ended or t.reset == h2.errors.ErrorCodes.NO_ERROR,
           "the end of the refusal")
    t2 = c.open()
    close_both(c, t2)


def misdirected(c):
    t = c.open(authority="not-covered.test:%d" % c.port, expect=421)
    c.wait(lambda: t.ended or t.reset == h2.errors.ErrorCodes.NO_ERROR,
           "the end of the refusal")
    t2 = c.open()
    close_both(c, t2)


def goaway(c):
    t = c.open()
    t.send_text("before")
    c.wait(lambda: t.messages, "the echo")
    # A GOAWAY as bytes: h2 would close its own side with it.
    c.sock.sendall(bytes([0, 0, 8, 7, 0, 0, 0, 0, 0]) + bytes(8))
    c.wait(lambda: t.close is not None, "the tunnel's Close after the GOAWAY")
    need(t.close[0] == 1001, "the tunnel is told %s, not 1001" % (t.close,))


def setting_absent(c):
    need(c.c.remote_settings.enable_connect_protocol == 0,
         "the setting is advertised with no handler registered")
    sid = c.c.get_next_available_stream_id()
    t = c.tunnels[sid] = Tunnel(c, sid)
    c.c.send_headers(sid, [(":method", "CONNECT"), (":protocol", "websocket"),
                           (":scheme", "https" if c.tls else "http"), (":path", "/ws/echo"),
                           (":authority", "%s:%d" % (c.name, c.port)),
                           ("sec-websocket-version", "13")])
    c.flush()
    c.wait(lambda: t.reset is not None or t.status is not None, "the answer")
    need(t.reset is not None and t.status != "200",
         "an Extended CONNECT with no handler is answered %s" % t.status)
    need(not c.eof, "the connection did not survive")


def hold(c):
    t = c.open()
    t.send_text("hold")
    c.wait(lambda: t.messages, "the echo")
    open("ready", "w").close()
    c.wait(lambda: t.close is not None, "the Close of the stop", 60)
    need(t.close[0] == 1001, "the stop's Close carries %s" % (t.close,))
    c.wait(lambda: t.ended or t.reset is not None, "the tunnel's end", 20)
    need(t.reset is None or t.reset == h2.errors.ErrorCodes.CANCEL,
         "the tunnel was reset with %s" % t.reset)
    c.wait(lambda: len(c.goaways) > 0 or c.eof, "the GOAWAY", 20)
    need(c.goaways and c.goaways[0] == h2.errors.ErrorCodes.NO_ERROR,
         "the GOAWAY is %s" % c.goaways)


SCENARIOS = {
    "sizes": lambda c: sizes(c, False),
    "sizes-deflate": lambda c: sizes(c, True),
    "takeover": takeover,
    "subprotocol": subprotocol,
    "server-close": server_close,
    "close-timeout": close_timeout,
    "origin": origin,
    "not-websocket": not_websocket,
    "misdirected": misdirected,
    "goaway": goaway,
    "setting-absent": setting_absent,
    "hold": hold,
}


def main(argv):
    if argv[:1] == ["--version"]:
        print("websockets %s over h2 %s" % (websockets.__version__, h2.__version__))
        return 0
    scenario, host, port = argv[0], argv[1], int(argv[2])
    roots = argv[3] if len(argv) > 3 else None
    name = argv[4] if len(argv) > 4 else None
    try:
        c = Conn(host, port, roots, name)
        SCENARIOS[scenario](c)
    except Fail as why:
        print("FAILED: %s: %s" % (scenario, why))
        return 1
    except (h2.exceptions.ProtocolError, OSError) as why:
        print("FAILED: %s: %r" % (scenario, why))
        return 1
    print("ok " + scenario)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
