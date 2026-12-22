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
"""An HTTP/2 client that does what an ordinary one will not: scripted with
Python's h2, and for the two GOAWAY of a stop with hyperframe and hpack
alone, since h2 takes nothing more once it has read one.

    h2_client.py SCENARIO PORT [CAFILE]

Runs inside the pinned image of peer `h2`, against the echo example on
127.0.0.1. Exits 0, or says why not and exits 1."""

import select
import socket
import ssl
import sys
import time

import h2.config
import h2.connection
import h2.errors
import h2.events
import h2.settings
import hpack
import hyperframe.frame as hf

NAME = "toy.test"


class Failed(Exception):
    pass


def check(what, got, want):
    if got != want:
        raise Failed("%s: %r, not %r" % (what, got, want))


def pattern(n):
    out = bytearray(n)
    for i in range(n):
        x = (i * 0x9E3779B97F4A7C15) & 0xFFFFFFFFFFFFFFFF
        x ^= x >> 29
        out[i] = ord("a") + x % 26
    return bytes(out)


def connect(port, cafile):
    """A connection to the example, over TLS with h2 by ALPN when @p cafile
    is given, else in the clear."""
    sock = socket.create_connection(("127.0.0.1", port), timeout=20)
    if cafile is None:
        return sock
    context = ssl.create_default_context(cafile=cafile)
    context.set_alpn_protocols(["h2"])
    tls = context.wrap_socket(sock, server_hostname=NAME)
    check("ALPN", tls.selected_alpn_protocol(), "h2")
    return tls


class Stream:
    def __init__(self):
        self.status = None
        self.body = bytearray()
        self.trailers = {}
        self.reset = None
        self.ended = False


class Client:
    """h2's connection over a socket, and what each stream was answered."""

    def __init__(self, port, cafile, window=None):
        self.sock = connect(port, cafile)
        self.scheme = "http" if cafile is None else "https"
        self.authority = "%s:%d" % (NAME, port)
        self.conn = h2.connection.H2Connection(
            config=h2.config.H2Configuration(client_side=True,
                                             header_encoding="utf-8"))
        self.conn.initiate_connection()
        if window is not None:
            self.conn.update_settings(
                {h2.settings.SettingCodes.INITIAL_WINDOW_SIZE: window})
        self.flush()
        self.streams = {}
        self.unread = set()    # the streams given no credit back
        self.pongs = 0
        self.terminated = None

    def flush(self):
        data = self.conn.data_to_send()
        if data:
            self.sock.sendall(data)

    def request(self, path, method="GET", end=True, authority=None,
                fields=()):
        sid = self.conn.get_next_available_stream_id()
        self.conn.send_headers(sid, [
            (":method", method), (":scheme", self.scheme),
            (":authority", authority or self.authority),
            (":path", path)] + list(fields), end_stream=end)
        self.streams[sid] = Stream()
        self.flush()
        return sid

    def read(self):
        """Handles what next arrives; False once the server has closed."""
        data = self.sock.recv(65535)
        if not data:
            return False
        for event in self.conn.receive_data(data):
            s = self.streams.get(getattr(event, "stream_id", None))
            if isinstance(event, h2.events.ResponseReceived):
                s.status = dict(event.headers)[":status"]
            elif isinstance(event, h2.events.DataReceived):
                s.body += event.data
                if event.stream_id not in self.unread:
                    self.conn.acknowledge_received_data(
                        event.flow_controlled_length, event.stream_id)
            elif isinstance(event, h2.events.PingAckReceived):
                self.pongs += 1
            elif isinstance(event, h2.events.TrailersReceived):
                s.trailers = dict(event.headers)
            elif isinstance(event, h2.events.StreamEnded):
                s.ended = True
            elif isinstance(event, h2.events.StreamReset):
                s.reset = event.error_code
            elif isinstance(event, h2.events.ConnectionTerminated):
                self.terminated = event
        self.flush()
        return True

    def until(self, done, what):
        deadline = time.monotonic() + 30
        while not done():
            try:
                more = time.monotonic() <= deadline and self.read()
            except socket.timeout:
                more = False
            if not more:
                raise Failed("never: %s" % what)

    def over(self, sid):
        s = self.streams[sid]
        return s.ended or s.reset is not None


# ---- The scenarios ---------------------------------------------------------------

def misdirected(port, cafile):
    """RFC 9113 section 9.1.2: a request for an authority the certificate
    does not cover is answered 421 on its own stream, and the connection goes
    on."""
    c = Client(port, cafile)
    other = c.request("/whoami", authority="other.test:%d" % port)
    mine = c.request("/whoami")
    c.until(lambda: c.over(other) and c.over(mine), "both answered")
    check("the other authority", c.streams[other].status, "421")
    check("the next request", c.streams[mine].status, "200")
    again = c.request("/whoami")
    c.until(lambda: c.over(again), "a request after them")
    check("after a 421", c.streams[again].status, "200")
    check("GOAWAY", c.terminated, None)


def trailers(port, cafile):
    c = Client(port, cafile)
    sid = c.request("/trailers", method="POST", end=False)
    c.conn.send_data(sid, b"foobar")
    c.conn.send_headers(sid, [("x-check", "7")], end_stream=True)
    c.flush()
    c.until(lambda: c.over(sid), "the response")
    s = c.streams[sid]
    check("status", s.status, "200")
    check("content", bytes(s.body), b"foobar")
    check("trailers", s.trailers,
          {"x-echo-length": "6", "x-echo-digest": "85944171f73967e8",
           "x-check": "7"})


def held_window(port, cafile):
    """With a window of nothing, the response's head arrives and none of its
    content; opened, all of it does."""
    c = Client(port, cafile, window=0)
    n = 100000
    sid = c.request("/large/%d" % n)
    c.until(lambda: c.streams[sid].status is not None, "the head")
    check("status", c.streams[sid].status, "200")
    c.sock.settimeout(1.0)
    try:
        while c.read():
            if c.streams[sid].body:
                raise Failed("content sent past a window of nothing")
    except socket.timeout:
        pass
    check("content so far", len(c.streams[sid].body), 0)
    c.sock.settimeout(20)
    c.conn.update_settings(
        {h2.settings.SettingCodes.INITIAL_WINDOW_SIZE: 65535})
    c.flush()
    c.until(lambda: c.over(sid), "the rest")
    check("content length", len(c.streams[sid].body), n)
    check("content", bytes(c.streams[sid].body), pattern(n))


def refused(port, cafile):
    """Streams past the server's concurrent limit, opened before its SETTINGS
    were read, are refused as not processed (RFC 9113 sections 5.1.2 and
    8.7), and the rest are served."""
    c = Client(port, cafile)
    opened = [c.request("/slow/1000") for _ in range(130)]
    c.until(lambda: all(c.over(s) for s in opened), "every stream")
    limit = c.conn.remote_settings.max_concurrent_streams
    served = [s for s in opened if c.streams[s].status == "200"]
    no = [s for s in opened if c.streams[s].reset is not None]
    check("served", len(served), limit)
    check("refused", len(no), 130 - limit)
    for s in no:
        check("why", c.streams[s].reset, h2.errors.ErrorCodes.REFUSED_STREAM)
    check("GOAWAY", c.terminated, None)


def goaway(port, cafile, path="/slow/2500", content=b"slow\n"):
    """A server told to stop says so twice (RFC 9113 section 6.8): no more
    will be taken (the last stream id there is), then, its PING answered,
    which were; and what was taken is answered whole before the close. Says
    `ready` once its request is with the server, for the signal."""
    sock = connect(port, cafile)
    encoder = hpack.Encoder()
    decoder = hpack.Decoder()
    head = hf.HeadersFrame(1)
    head.data = encoder.encode([
        (":method", "GET"), (":scheme", "http" if cafile is None else "https"),
        (":authority", "%s:%d" % (NAME, port)), (":path", path)])
    head.flags.add("END_HEADERS")
    head.flags.add("END_STREAM")
    ping = hf.PingFrame(0)
    ping.opaque_data = b"accepted"
    sock.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" +
                 hf.SettingsFrame(0).serialize() + head.serialize() +
                 ping.serialize())
    held = b""
    seen = []
    order = []
    early = False
    body = b""
    status = None
    while True:
        data = sock.recv(65535)
        if not data:
            break
        held += data
        while len(held) >= 9:
            frame, length = hf.Frame.parse_frame_header(memoryview(held[:9]))
            if len(held) < 9 + length:
                break
            frame.parse_body(memoryview(held[9:9 + length]))
            held = held[9 + length:]
            if isinstance(frame, hf.SettingsFrame) and \
                    "ACK" not in frame.flags:
                ack = hf.SettingsFrame(0)
                ack.flags.add("ACK")
                sock.sendall(ack.serialize())
            elif isinstance(frame, hf.PingFrame):
                if "ACK" in frame.flags:
                    print("ready", flush=True)
                    with open("/work/ready", "w") as f:
                        f.write("ready\n")
                else:
                    order.append("PING")
                    # The second GOAWAY is for after this is answered
                    # (RFC 9113 section 6.8): hold the answer back and see
                    # that nothing comes meanwhile.
                    readable, _, _ = select.select([sock], [], [], 0.5)
                    early = early or bool(readable) or len(held) > 0
                    answer = hf.PingFrame(0)
                    answer.opaque_data = frame.opaque_data
                    answer.flags.add("ACK")
                    sock.sendall(answer.serialize())
            elif isinstance(frame, hf.GoAwayFrame):
                seen.append((frame.last_stream_id, frame.error_code))
                order.append("GOAWAY")
            elif isinstance(frame, hf.HeadersFrame):
                status = dict(decoder.decode(frame.data)).get(":status")
            elif isinstance(frame, hf.DataFrame):
                body += frame.data
            elif isinstance(frame, hf.RstStreamFrame):
                raise Failed("RST_STREAM %d" % frame.error_code)
    check("GOAWAY", seen, [(0x7FFFFFFF, 0), (1, 0)])
    check("the order", order, ["GOAWAY", "PING", "GOAWAY"])
    check("nothing before the PING was answered", early, False)
    check("status", status, "200")
    check("content", body, content)


SCENARIOS = {f.__name__.replace("_", "-"): f
             for f in (misdirected, trailers, held_window, refused, goaway)}


def main(scenarios):
    scenario = scenarios[sys.argv[1]]
    try:
        scenario(int(sys.argv[2]), sys.argv[3] if len(sys.argv) > 3 else None)
    except (Failed, OSError) as why:
        print("%s: %s" % (sys.argv[1], why))
        return 1
    print("ok")
    return 0


if __name__ == "__main__":
    sys.exit(main(SCENARIOS))
