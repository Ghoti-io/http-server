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
"""A relay that records the first flight of a TLS 1.3 connection and sends the
same octets again.

A client that resumes a session and sends a request as early data (RFC 8446
section 2.3) sends, before it has heard from the server, a ClientHello, a
change_cipher_spec and the records that carry the request. Whoever sees those
octets can send them again, and the server cannot tell the second from the
first except by what it remembers (RFC 8446 section 8). This is that someone:

    relay = Relay(port_of_the_server)      # listens on relay.port
    ... a client connects to relay.port, resumes, sends early data ...
    flight = relay.flight()                # the first flight, as sent
    got = replay(port, [flight])           # the same octets, to any server

The relay keeps the server's first answer back for `settle` seconds, so that
the client cannot have said more than its first flight by the time the flight
is taken: a client that sends its early data a moment after its ClientHello is
still recorded whole. What it forwards is untouched.

records(), drop(), duplicate(), swap(), split_before_early() and cut() make the other things a
replay can be: a flight with a record lost, doubled or reordered, and one
that arrives in pieces cut in the middle of a record.

Python's standard library only.
"""

import socket
import struct
import threading
import time

LOCAL = "127.0.0.1"

CHANGE_CIPHER_SPEC = 20
HANDSHAKE = 22
APPLICATION_DATA = 23


class Relay:
    """Forwards each connection to @p target, recording what its client sent
    before the server's first octet had been held back for @p settle seconds
    (so, the client's first flight)."""

    def __init__(self, target, settle=0.4):
        self.target = target
        self.settle = settle
        self.flights = []
        # Set when a server's first octet has arrived, and is being held back.
        self.spoke = threading.Event()
        self.lock = threading.Lock()
        self.listener = socket.socket()
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind((LOCAL, 0))
        self.listener.listen(8)
        self.port = self.listener.getsockname()[1]
        self.closed = False
        self.threads = []
        self.accepting = threading.Thread(target=self._accept, daemon=True)
        self.accepting.start()

    def _accept(self):
        while not self.closed:
            try:
                client, _ = self.listener.accept()
            except OSError:
                return
            t = threading.Thread(target=self._serve, args=(client,),
                                 daemon=True)
            self.threads.append(t)
            t.start()

    def _serve(self, client):
        try:
            server = socket.create_connection((LOCAL, self.target), 10)
        except OSError:
            client.close()
            return
        recorded = []
        state = {"frozen": False}
        with self.lock:
            self.flights.append(None)
            index = len(self.flights) - 1

        def up():
            try:
                while True:
                    data = client.recv(65536)
                    if not data:
                        break
                    with self.lock:
                        if not state["frozen"]:
                            recorded.append(data)
                    server.sendall(data)
            except OSError:
                pass
            finally:
                try:
                    server.shutdown(socket.SHUT_WR)
                except OSError:
                    pass

        def down():
            first = True
            try:
                while True:
                    data = server.recv(65536)
                    if not data:
                        break
                    if first:
                        first = False
                        self.spoke.set()
                        time.sleep(self.settle)
                        with self.lock:
                            state["frozen"] = True
                            self.flights[index] = b"".join(recorded)
                    client.sendall(data)
            except OSError:
                pass
            finally:
                try:
                    client.shutdown(socket.SHUT_WR)
                except OSError:
                    pass

        a = threading.Thread(target=up, daemon=True)
        b = threading.Thread(target=down, daemon=True)
        a.start()
        b.start()
        a.join()
        b.join()
        with self.lock:
            if self.flights[index] is None:
                self.flights[index] = b"".join(recorded)
        client.close()
        server.close()

    def flight(self, n=-1):
        """The first flight of the @p n'th connection (the last by default),
        waiting a moment for it to be taken."""
        for _ in range(100):
            with self.lock:
                if self.flights and self.flights[n] is not None:
                    return self.flights[n]
            time.sleep(0.05)
        raise RuntimeError("the relay has recorded no first flight")

    def close(self):
        self.closed = True
        try:
            self.listener.close()
        except OSError:
            pass


class Muted(Relay):
    """Forwards a client's first @p after application_data records and then no
    more of it, so that what the client answers next is never heard; the
    server's side goes on. `closed_after` is how many seconds after the last
    record forwarded the server ended the connection, once it has."""

    def __init__(self, target, after):
        self.after = after
        self.closed_after = None
        super().__init__(target)

    def _serve(self, client):
        server = socket.create_connection((LOCAL, self.target), 10)
        last = [None]

        def up():
            pending, sent = b"", 0
            try:
                while True:
                    data = client.recv(65536)
                    if not data:
                        return
                    whole, pending = records(pending + data)
                    for kind, record in whole:
                        if sent < self.after:
                            server.sendall(record)
                            sent += kind == APPLICATION_DATA
                            if sent == self.after:
                                last[0] = time.monotonic()
            except OSError:
                pass

        threading.Thread(target=up, daemon=True).start()
        try:
            while True:
                data = server.recv(65536)
                if not data:
                    break
                client.sendall(data)
        except OSError:
            pass
        if last[0] is not None:
            self.closed_after = time.monotonic() - last[0]
        server.close()
        # up() is still reading it, and a close alone would wait for that.
        try:
            client.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        client.close()


def capture(seconds=1.5):
    """A server that answers nothing, to take the first flight of a client
    that no server has yet seen. Returns its port, and a function that waits
    for the one connection to have been read for @p seconds and closed, and
    returns what the client sent."""
    listener = socket.socket()
    listener.bind((LOCAL, 0))
    listener.listen(1)
    listener.settimeout(120)
    got = []

    def serve():
        data = b""
        try:
            client, _ = listener.accept()
            client.settimeout(0.1)
            end = time.monotonic() + seconds
            while time.monotonic() < end:
                try:
                    more = client.recv(65536)
                except socket.timeout:
                    continue
                if not more:
                    break
                data += more
            client.close()
        except OSError:
            pass
        finally:
            listener.close()
            got.append(data)

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()

    def take():
        thread.join(150)
        if not got or not got[0]:
            raise RuntimeError("no first flight was captured")
        return got[0]

    return listener.getsockname()[1], take


# ---- The flight ----------------------------------------------------------------

def records(flight):
    """The TLS records of @p flight as (type, octets-with-header) pairs, and
    what is left over, which is a record that was not whole."""
    out = []
    at = 0
    while len(flight) - at >= 5:
        kind, _version, length = struct.unpack_from("!BHH", flight, at)
        if len(flight) - at - 5 < length:
            break
        out.append((kind, flight[at:at + 5 + length]))
        at += 5 + length
    return out, flight[at:]


def early_records(flight):
    """The records of the flight that carry early data: the application_data
    ones (RFC 8446 section 5.1)."""
    whole, _ = records(flight)
    return [r for k, r in whole if k == APPLICATION_DATA]


def drop(flight, nth):
    """@p flight without its @p nth early record."""
    return _edit(flight, lambda early: early[:nth] + early[nth + 1:])


def duplicate(flight, nth):
    """@p flight with its @p nth early record twice."""
    return _edit(flight,
                 lambda early: early[:nth + 1] + early[nth:])


def swap(flight, nth):
    """@p flight with its @p nth and the next early record exchanged."""
    def swapped(early):
        early = list(early)
        early[nth], early[nth + 1] = early[nth + 1], early[nth]
        return early
    return _edit(flight, swapped)


def split_before_early(flight, nth):
    """@p flight in two parts: what is ahead of its @p nth early record, and
    the rest."""
    whole, _ = records(flight)
    at = seen = 0
    for kind, raw in whole:
        if kind == APPLICATION_DATA:
            if seen == nth:
                break
            seen += 1
        at += len(raw)
    return [flight[:at], flight[at:]]


def _edit(flight, change):
    whole, rest = records(flight)
    early = [r for k, r in whole if k == APPLICATION_DATA]
    changed = iter(change(early))
    out = []
    placed = False
    for kind, raw in whole:
        if kind == APPLICATION_DATA:
            if not placed:
                out.extend(changed)
                placed = True
            continue
        out.append(raw)
    return b"".join(out) + rest


def cut(flight, pieces):
    """@p flight in @p pieces parts of nearly equal size, cut wherever that
    falls, which is mostly inside a record."""
    size = max(1, len(flight) // pieces)
    return [flight[i:i + size] for i in range(0, len(flight), size)]


# ---- Sending it again ------------------------------------------------------------

def replay(port, parts, gap=0.0, listen=0.5):
    """Connects to @p port, sends @p parts one after another with @p gap
    seconds between them, then listens for @p listen seconds (or until the
    server closes); returns what the server said and whether it closed."""
    s = socket.create_connection((LOCAL, port), 10)
    said = b""
    closed = False
    try:
        for part in parts:
            s.sendall(part)
            if gap:
                time.sleep(gap)
        s.settimeout(0.1)
        end = time.monotonic() + listen
        while time.monotonic() < end:
            try:
                data = s.recv(65536)
            except socket.timeout:
                continue
            except OSError:
                closed = True
                break
            if not data:
                closed = True
                break
            said += data
    finally:
        s.close()
    return said, closed


def server_hello_extensions(said):
    """The extension types of the ServerHello at the start of @p said, as a
    dict {type: body}, or None when there is none. A ServerHello that selects
    a pre-shared key carries extension 41 (RFC 8446 section 4.2.11)."""
    whole, _ = records(said)
    if not whole or whole[0][0] != HANDSHAKE:
        return None
    body = whole[0][1][5:]
    if len(body) < 4 or body[0] != 2:
        return None
    at = 4 + 2 + 32                     # header, version, random
    if len(body) < at + 1:
        return None
    at += 1 + body[at]                  # legacy_session_id_echo
    at += 2 + 1                         # cipher_suite, compression_method
    if len(body) < at + 2:
        return None
    total = struct.unpack_from("!H", body, at)[0]
    at += 2
    out = {}
    end = min(len(body), at + total)
    while at + 4 <= end:
        kind, length = struct.unpack_from("!HH", body, at)
        out[kind] = body[at + 4:at + 4 + length]
        at += 4 + length
    return out


PRE_SHARED_KEY = 41
EARLY_DATA = 42


def selected_psk(said):
    """The identity a ServerHello in @p said selected, or None when it
    selected none (or there is no ServerHello)."""
    ext = server_hello_extensions(said)
    if ext is None or PRE_SHARED_KEY not in ext:
        return None
    return struct.unpack("!H", ext[PRE_SHARED_KEY])[0]
