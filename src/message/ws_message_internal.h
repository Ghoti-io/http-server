/*
 * SPDX-License-Identifier: LGPL-3.0-only
 *
 * Copyright (C) 2026 Corey Pennycuff
 *
 * This file is part of Ghoti.io HTTP Server.
 *
 * Ghoti.io HTTP Server is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Lesser General Public License version 3 as
 * published by the Free Software Foundation.
 *
 * Ghoti.io HTTP Server is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
 * FITNESS FOR A PARTICULAR PURPOSE.  See the GNU Lesser General Public License
 * for more details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

/**
 * @file
 *
 * What the two HTTP versions share about a WebSocket's opening handshake:
 * whether a request head is one, and what the answer to it is. The head is the
 * one an engine reports, so that neither version's own request object has to
 * outlive the call.
 *
 * References: RFC 6455 sections 4 and 10.2; RFC 8441 sections 4 and 5; RFC
 * 9110 section 7.8 (an `Upgrade` in a request below HTTP/1.1 is ignored).
 */

#ifndef GHOTI_IO_GHSRV_SRC_MESSAGE_WS_MESSAGE_INTERNAL_H
#define GHOTI_IO_GHSRV_SRC_MESSAGE_WS_MESSAGE_INTERNAL_H

#include <ghoti.io/http-server/macros.h>

#include <ghoti.io/http-server/allocator.h>
#include <ghoti.io/http-server/core.h>
#include <ghoti.io/http-server/engine.h>

#include <ghoti.io/http/http.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Whether a request head is a WebSocket handshake.
 *
 * A pure function of the head. HTTP/1.1 and later: a GET whose `Upgrade` lists
 * `websocket` and whose `Connection` lists `upgrade` (list members compared
 * without regard to case, across repeated lines). HTTP/2: a CONNECT whose
 * `:protocol` is `websocket`, without regard to case. Anything else is an
 * ordinary request, whatever it carries: an `Upgrade` in an HTTP/1.0 request
 * is ignored (RFC 9110 section 7.8), as is one in a POST or one that names
 * another protocol.
 *
 * It is held equal to the codec's ghttp_ws_is_upgrade_request() and
 * ghttp_ws_is_h2_request() by a differential test; the one place they differ
 * on purpose is a request below HTTP/1.1, which the codec's predicate does not
 * look at.
 *
 * @param head The head as the engine reported it.
 * @param kind The engine's version.
 * @param version_minor HTTP/1.x: 0 or 1; HTTP/2: 0.
 * @return Non-zero for a handshake.
 */
int ghsrv_message_is_websocket_request(const GHSRV_RequestHead * head,
    GHSRV_EngineKind kind, unsigned version_minor);

/** @brief Whether a cross-origin request may go on; the application's. */
typedef int (*GHSRV_WsOriginFn)(void * ctx, const char * origin, size_t origin_len);

/** @brief What a handshake is answered with. */
typedef struct GHSRV_WsHandshakeOptions {
  /** The subprotocols served, in order of preference; the first of them that the client offered is chosen. */
  const char * const * subprotocols;
  size_t subprotocol_count;
  /** Offer permessage-deflate, with these parameters. */
  int deflate;
  GHTTP_WsDeflateParams deflate_params;
  /**
   * The server's memory budget is pressed: permessage-deflate is not offered
   * (a server may decline the extension, RFC 7692 section 7, and a declined
   * compression is the cheapest relief).
   */
  int pressed;
  /** The codec's limits for the connection; NULL for its defaults. */
  const GHTTP_WsLimits * limits;
  /** The request's effective scheme is https; otherwise http. */
  int https;
  /** The request's effective authority, for the same-origin comparison. */
  const char * authority;
  size_t authority_len;
  /**
   * Decides a request whose `Origin` is not its own. NULL: refuse it with 403.
   * Not called when there is no `Origin` or it is the request's own.
   */
  GHSRV_WsOriginFn origin_allowed;
  void * origin_ctx;
} GHSRV_WsHandshakeOptions;

/** @brief The answer to a handshake. Release with ghsrv_message_ws_handshake_release(). */
typedef struct GHSRV_WsHandshake {
  /** The request is a valid handshake, its `Origin` is allowed, and the response is the 101 (or, over HTTP/2, the 200). */
  int accepted;
  /** The status: 101, 200, or a refusal's: 400, 403, 405, 426 or 431. */
  uint16_t status;
  /** Why it was refused: static text; "" if accepted. */
  const char * reason;
  /** What was agreed, when accepted. */
  GHTTP_WsNegotiated negotiated;
  /** The response, fields included; owned. */
  GHTTP_Response * response;
} GHSRV_WsHandshake;

/**
 * @brief Answer a WebSocket handshake.
 *
 * Builds a codec request from @p head and runs the codec's handshake, then
 * judges the `Origin`. The order is the point: a request that is malformed is
 * a 400 whatever its `Origin` says, and a request whose `Origin` is not allowed
 * is a 403 only when it was otherwise a handshake, so a caller cannot learn
 * from the status what an unauthorized page has no business asking.
 *
 * @param head The head as the engine reported it.
 * @param kind The engine's version.
 * @param version_minor HTTP/1.x: 0 or 1; HTTP/2: 0.
 * @param options The answer's parameters; NULL for none.
 * @param allocator The allocator, or NULL for the default.
 * @param[out] out The answer; written whatever its status, on success.
 * @return ::GHSRV_OK; ::GHSRV_ERR_INVALID for a NULL argument or a head the
 *         codec's request object cannot hold; ::GHSRV_ERR_OOM.
 */
GHSRV_Result ghsrv_message_ws_handshake(const GHSRV_RequestHead * head,
    GHSRV_EngineKind kind, unsigned version_minor,
    const GHSRV_WsHandshakeOptions * options, const GHSRV_Allocator * allocator,
    GHSRV_WsHandshake * out);

/**
 * @brief The permessage-deflate parameters offered by default: no context
 *        takeover in either direction, and the full window.
 *
 * The server states both flags whether or not the client offered them
 * (RFC 7692 sections 7.1.1.1 and 7.1.1.2 allow it), so a connection holds no
 * compression state between messages. An application that wants the better
 * ratio of a kept window on chatty small messages clears the flags.
 */
void ghsrv_message_ws_deflate_default(GHTTP_WsDeflateParams * params);

/** @brief Free what ghsrv_message_ws_handshake() made. NULL is ignored. */
void ghsrv_message_ws_handshake_release(GHSRV_WsHandshake * handshake);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHSRV_SRC_MESSAGE_WS_MESSAGE_INTERNAL_H
