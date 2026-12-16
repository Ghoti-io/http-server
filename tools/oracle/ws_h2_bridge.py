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
"""A bridge from a WebSocket client that speaks RFC 6455 over HTTP/1.1 to a
server that speaks RFC 8441, for the conformance suite.

    ws_h2_bridge.py --server HOST:PORT [--tls --ca ROOTS --name NAME]

It listens on a port of its own (and prints `listening PORT`). It accepts the
client's HTTP/1.1 handshake and opens an Extended CONNECT stream to the
server with the same `Sec-WebSocket-Version`, `-Protocol`, `-Extensions` and
`Origin`; answers the client's 101 with the accept value of the client's own
key once the server answers 200; and then copies octets both ways, unchanged.
A TCP half-close becomes END_STREAM and the reverse; a reset becomes
RST_STREAM and the reverse. It touches no frame, so a difference from a run
over HTTP/1.1 is the carrier's.

Anything it did not expect (the server's refusal of a handshake that the
suite sent, a protocol error, a stream that never answered) is written to
stderr as a line that starts `BRIDGE-ERROR`, which the harness reads.
"""

import argparse
import asyncio
import base64
import hashlib
import ssl
import sys

import h2.config
import h2.connection
import h2.errors
import h2.events
import h2.exceptions
import h2.settings

GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
ANSWER_SECONDS = 20


def error(*what):
    sys.stderr.write("BRIDGE-ERROR " + " ".join(str(w) for w in what) + "\n")
    sys.stderr.flush()


async def read_head(reader):
    data = await reader.readuntil(b"\r\n\r\n")
    lines = data.decode("latin-1").split("\r\n")
    method, path, _version = lines[0].split(" ", 2)
    headers = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return method, path, headers


class Upstream:
    """One h2 connection to the server, carrying one tunnel."""

    def __init__(self, args):
        self.args = args
        self.conn = h2.connection.H2Connection(h2.config.H2Configuration(
            client_side=True, header_encoding="utf-8"))
        self.reader = self.writer = None
        self.stream = None
        self.window = asyncio.Event()
        self.events = asyncio.Queue()
        self.closed = False

    async def open(self):
        host, port = self.args.server.rsplit(":", 1)
        ctx = None
        if self.args.tls:
            ctx = ssl.create_default_context(cafile=self.args.ca)
            ctx.set_alpn_protocols(["h2"])
        self.reader, self.writer = await asyncio.open_connection(
            host, int(port), ssl=ctx,
            server_hostname=self.args.name if ctx else None)
        self.conn.initiate_connection()
        self.flush()

    def flush(self):
        data = self.conn.data_to_send()
        if data and not self.writer.is_closing():
            self.writer.write(data)

    async def pump(self):
        """Reads the server's octets and queues the events they carry."""
        try:
            while True:
                data = await self.reader.read(65536)
                if not data:
                    break
                for ev in self.conn.receive_data(data):
                    if isinstance(ev, h2.events.WindowUpdated) or \
                            isinstance(ev, h2.events.RemoteSettingsChanged):
                        self.window.set()
                    await self.events.put(ev)
                self.flush()
        except (ConnectionError, OSError, h2.exceptions.ProtocolError) as e:
            error("the server's connection:", repr(e))
        finally:
            self.closed = True
            self.window.set()
            await self.events.put(None)

    async def send(self, data):
        sid = self.stream
        while data and not self.closed:
            room = min(self.conn.local_flow_control_window(sid),
                       self.conn.max_outbound_frame_size, len(data))
            if room <= 0:
                self.window.clear()
                await self.window.wait()
                continue
            self.conn.send_data(sid, data[:room])
            data = data[room:]
            self.flush()
            await self.writer.drain()

    def end(self):
        if not self.closed:
            try:
                self.conn.end_stream(self.stream)
            except h2.exceptions.ProtocolError:
                return
            self.flush()

    def reset(self):
        if not self.closed:
            try:
                self.conn.reset_stream(self.stream, h2.errors.ErrorCodes.CANCEL)
            except h2.exceptions.ProtocolError:
                return
            self.flush()


async def refuse(writer, status, why):
    body = why.encode()
    writer.write(("HTTP/1.1 %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n"
                  % (status, len(body))).encode() + body)
    await writer.drain()
    writer.close()


async def serve(args, reader, writer):
    up = None
    try:
        method, path, headers = await read_head(reader)
        key = headers.get("sec-websocket-key")
        if method != "GET" or key is None:
            error("a request that is not a WebSocket handshake:", method, path)
            await refuse(writer, "400 Bad Request", "not a handshake")
            return
        up = Upstream(args)
        await up.open()
        task = asyncio.ensure_future(up.pump())
        # Wait for the server's SETTINGS to enable the protocol.
        while True:
            ev = await asyncio.wait_for(up.events.get(), ANSWER_SECONDS)
            if ev is None:
                error("the server closed before its SETTINGS")
                await refuse(writer, "502 Bad Gateway", "no settings")
                return
            if isinstance(ev, h2.events.RemoteSettingsChanged):
                break
        if up.conn.remote_settings.enable_connect_protocol != 1:
            error("the server did not enable the connect protocol")
            await refuse(writer, "501 Not Implemented", "no extended connect")
            return
        authority = args.name + ":" + args.server.rsplit(":", 1)[1] if args.tls \
            else args.server
        up.stream = up.conn.get_next_available_stream_id()
        fields = [(":method", "CONNECT"), (":protocol", "websocket"),
                  (":scheme", "https" if args.tls else "http"),
                  (":path", path), (":authority", authority),
                  ("sec-websocket-version", headers.get("sec-websocket-version", "13"))]
        for name in ("sec-websocket-protocol", "sec-websocket-extensions", "origin"):
            if name in headers:
                fields.append((name, headers[name]))
        up.conn.send_headers(up.stream, fields)
        up.flush()
        status = None
        answer = {}
        while status is None:
            ev = await asyncio.wait_for(up.events.get(), ANSWER_SECONDS)
            if ev is None:
                error("the server closed before it answered the handshake")
                await refuse(writer, "502 Bad Gateway", "no answer")
                return
            if isinstance(ev, h2.events.ResponseReceived):
                answer = dict(ev.headers)
                status = answer.get(":status")
            elif isinstance(ev, h2.events.StreamReset):
                error("the handshake stream was reset", ev.error_code)
                await refuse(writer, "502 Bad Gateway", "reset")
                return
        if status != "200":
            # The server's refusal reaches the client as an HTTP/1.1 refusal.
            error("the server answered the suite's handshake with", status)
            await refuse(writer, "%s Refused" % status, "")
            return
        accept = base64.b64encode(hashlib.sha1(key.encode() + GUID).digest()).decode()
        lines = ["HTTP/1.1 101 Switching Protocols", "Upgrade: websocket",
                 "Connection: Upgrade", "Sec-WebSocket-Accept: " + accept]
        if "sec-websocket-protocol" in answer:
            lines.append("Sec-WebSocket-Protocol: " + answer["sec-websocket-protocol"])
        if "sec-websocket-extensions" in answer:
            lines.append("Sec-WebSocket-Extensions: " + answer["sec-websocket-extensions"])
        writer.write(("\r\n".join(lines) + "\r\n\r\n").encode())
        await writer.drain()

        async def down():
            """The server's octets to the client."""
            while True:
                ev = await up.events.get()
                if ev is None:
                    return "connection"
                if isinstance(ev, h2.events.DataReceived):
                    up.conn.acknowledge_received_data(
                        ev.flow_controlled_length, ev.stream_id)
                    up.flush()
                    writer.write(ev.data)
                    await writer.drain()
                elif isinstance(ev, h2.events.StreamEnded):
                    if writer.can_write_eof():
                        writer.write_eof()
                    return "ended"
                elif isinstance(ev, h2.events.StreamReset):
                    writer.transport.abort()
                    return "reset"

        async def upward():
            """The client's octets to the server."""
            try:
                while True:
                    data = await reader.read(65536)
                    if not data:
                        up.end()
                        return "eof"
                    await up.send(data)
            except (ConnectionError, OSError):
                up.reset()
                return "reset"

        d = asyncio.ensure_future(down())
        u = asyncio.ensure_future(upward())
        done, _ = await asyncio.wait([d, u], return_when=asyncio.FIRST_COMPLETED)
        # The other direction gets the time a closing handshake takes.
        try:
            await asyncio.wait_for(asyncio.wait([d, u]), 30)
        except asyncio.TimeoutError:
            pass
        for t in (d, u):
            if not t.done():
                t.cancel()
        task.cancel()
    except asyncio.TimeoutError:
        error("a wait for the server timed out")
    except (asyncio.IncompleteReadError, ConnectionError, OSError) as e:
        pass
    except Exception as e:  # noqa: BLE001 - reported, never hidden
        error("bridge failed:", repr(e))
    finally:
        try:
            if up is not None and up.writer is not None:
                up.writer.close()
            writer.close()
        except Exception:  # noqa: BLE001
            pass


async def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--server", required=True)
    ap.add_argument("--tls", action="store_true")
    ap.add_argument("--ca")
    ap.add_argument("--name", default="toy.test")
    args = ap.parse_args()
    srv = await asyncio.start_server(
        lambda r, w: serve(args, r, w), "127.0.0.1", 0)
    port = srv.sockets[0].getsockname()[1]
    print("listening %d" % port, flush=True)
    async with srv:
        await srv.serve_forever()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
