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
"""The WebSocket interoperability plants: (name, file, case, edits), as
interop.py's PLANTS. A file named `http:PATH` is in the HTTP library's tree
(--http-tree), rebuilt into a prefix of its own for that plant."""

WS_PLANTS = [
    # The message and frame caps removed: the 9.1 and 9.2 cases from 4 MiB up
    # are echoed, and the known differences say they end 1009.
    ("interop-ws-message-cap-off", "src/engine/ws.c", "autobahn-ws-default-9",
     [("  cl.max_frame_payload = frame;\n  cl.max_message_bytes = msg;\n",
       "  cl.max_frame_payload = (size_t)1 << 30;\n"
       "  cl.max_message_bytes = (size_t)1 << 30;\n")]),
    # A text message is never checked for UTF-8.
    ("interop-ws-utf8-off", "http:src/http/ws_conn.c", "autobahn-ws-default-6",
     [("      && ghttp_ws_utf8_feed(&c->utf8, p, n) != GHTTP_OK) {\n"
       "    return fail(c, GHTTP_ERR_CORRUPT, GHTTP_WS_CLOSE_INVALID_PAYLOAD,\n"
       "        \"a text message is not valid UTF-8\");",
       "      && ghttp_ws_utf8_feed(&c->utf8, p, n) != GHTTP_OK && 0) {\n"
       "    return fail(c, GHTTP_ERR_CORRUPT, GHTTP_WS_CLOSE_INVALID_PAYLOAD,\n"
       "        \"a text message is not valid UTF-8\");")]),
    # A Ping is never answered.
    ("interop-ws-ping-unanswered", "http:src/http/ws_conn.c",
     "autobahn-ws-default-2",
     [("        GHTTP_Result r = queue_frame(c, GHTTP_WS_OP_PONG, true, false, "
       "c->ctl,\n            c->ctl_len, kp, false);\n",
       "        (void)kp;\n        GHTTP_Result r = GHTTP_ERR_INVALID;\n")]),
    # The server's FIN after both Closes is never sent.
    ("interop-ws-no-fin", "src/engine/h1.c", "autobahn-ws-default-7",
     [("    // The server's FIN first (RFC 6455 section 7.1.1), then a bounded wait.\n"
       "    staged_close(h);\n",
       "    // The server's FIN first (RFC 6455 section 7.1.1), then a bounded wait.\n")]),
    # The payload of a masked frame is not unmasked: every echo is garbled.
    ("interop-ws-masking-ignored", "http:src/http/ws_conn.c",
     "autobahn-ws-default-1",
     [("        if (c->fh.masked) {\n"
       "          ghttp_ws_mask(piece, k, c->fh.mask_key, c->payload_done);\n",
       "        if (c->fh.masked && 0) {\n"
       "          ghttp_ws_mask(piece, k, c->fh.mask_key, c->payload_done);\n")]),
    # The server's END_STREAM after both Closes is never sent: the tunnel's
    # end is awaited and never comes.
    ("interop-ws-tunnel-end-lost", "src/session/session_ws.c",
     "ws-h2py-server-close-tls",
     [("    (void)ghsrv_engine_send_body(\n"
       "        s->engine, t, wc->exchange, &kNone, 0, 1, &took);",
       "    (void)took;")]),
    # One tunnel's octets delivered to the last one opened. An ordinary
    # request's are left alone: those are another peer's to miss.
    ("interop-ws-tunnel-cross", "src/session/session.c", "ws-go-tunnels-tls",
     [("  GHSRV_Request * r = find(s, ev->exchange);\n"
       "  if (r == NULL && ev->len > 0",
       "  GHSRV_Request * r = find(s, ev->exchange);\n"
       "  if (r != NULL && r->ws != NULL &&\n"
       "      s->live[s->live_count - 1]->ws != NULL) {\n"
       "    r = s->live[s->live_count - 1];\n  }\n"
       "  if (r == NULL && ev->len > 0")]),
    # A cross-origin handshake is never refused.
    ("interop-ws-origin-open", "src/message/ws_message.c", "ws-haproxy-origin",
     [("  if (sr.accepted && sr.has_origin\n      && !ghsrv_origin_same(",
       "  if (sr.accepted && sr.has_origin && 0\n      && !ghsrv_origin_same(")]),
    ("interop-ws-origin-open-browser", "src/message/ws_message.c", "ws-chromium",
     [("  if (sr.accepted && sr.has_origin\n      && !ghsrv_origin_same(",
       "  if (sr.accepted && sr.has_origin && 0\n      && !ghsrv_origin_same(")]),
    # The close of a TLS connection after a WebSocket is a bare TCP close.
    ("interop-ws-close-notify-lost", "src/driver/driver.c",
     "ws-s_client-close-notify",
     [("    (void)gone(d, gnio_conn_close_staged(c, d->timeouts.linger_ms,\n"
       "                      d->limits.linger_max_discard_bytes));",
       "    (void)gone(d, d->tls != NULL ? gnio_conn_close(c, GNIO_END_LOCAL)\n"
       "        : gnio_conn_close_staged(c, d->timeouts.linger_ms,\n"
       "              d->limits.linger_max_discard_bytes));")]),
    # The same, seen by the other peers that hold the Origin check.
    ("interop-ws-gorilla-origin-open", "src/message/ws_message.c",
     "ws-gorilla-ws",
     [("  if (sr.accepted && sr.has_origin\n      && !ghsrv_origin_same(",
       "  if (sr.accepted && sr.has_origin && 0\n      && !ghsrv_origin_same(")]),
    ("interop-ws-websockets-origin-open", "src/message/ws_message.c",
     "ws-websockets-ws",
     [("  if (sr.accepted && sr.has_origin\n      && !ghsrv_origin_same(",
       "  if (sr.accepted && sr.has_origin && 0\n      && !ghsrv_origin_same(")]),
    ("interop-ws-firefox-origin-open", "src/message/ws_message.c",
     "ws-firefox",
     [("  if (sr.accepted && sr.has_origin\n      && !ghsrv_origin_same(",
       "  if (sr.accepted && sr.has_origin && 0\n      && !ghsrv_origin_same(")]),
    # A request of any method with Upgrade is taken for a handshake.
    ("interop-ws-any-method-upgrades", "src/message/ws_message.c",
     "ws-curl-not-handshake",
     [("  return head->method_len == 3 && memcmp(head->method, \"GET\", 3) == 0\n"
       "      && list_has(",
       "  return head->method_len > 0\n      && list_has(")]),
    # The forwarded scheme is not believed.
    ("interop-ws-forwarded-scheme-ignored", "src/message/ws_message.c",
     "ws-haproxy-x-forwarded",
     [("  if (sr.accepted && sr.has_origin\n      && !ghsrv_origin_same("
       "sr.origin, sr.origin_len, options->https,",
       "  if (sr.accepted && sr.has_origin\n      && !ghsrv_origin_same("
       "sr.origin, sr.origin_len, 0,")]),
    # Over the bridge: a tunnel that is never ended, and one that loses an
    # octet of each delivery.
    ("interop-ws-bridge-tunnel-end-lost", "src/session/session_ws.c",
     "autobahn-h2ws-default-7",
     [("    (void)ghsrv_engine_send_body(\n"
       "        s->engine, t, wc->exchange, &kNone, 0, 1, &took);",
       "    (void)took;")]),
    ("interop-ws-bridge-octet-lost", "src/session/session_ws.c",
     "autobahn-h2wss-default-1",
     [("  memcpy(wc->in + end, ev->data, ev->len);\n  wc->in_len += ev->len;",
       "  memcpy(wc->in + end, ev->data, ev->len);\n"
       "  wc->in_len += ev->len > 8 ? ev->len - 1 : ev->len;")]),
    # An Upgrade in an HTTP/1.0 request is acted on.
    ("interop-ws-http10-upgrade", "src/message/ws_message.c",
     "ws-curl-http10",
     [("  if (kind != GHSRV_ENGINE_HTTP1 || version_minor < 1) {",
       "  if (kind != GHSRV_ENGINE_HTTP1 || version_minor > 9) {")]),
]
