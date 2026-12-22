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
 * What session.c and session_ws.c share: the session's own helpers that the
 * WebSocket half needs, and the hooks the first calls in the second. Not for
 * anything outside src/session/.
 */

#ifndef GHOTI_IO_GHSRV_SRC_SESSION_SESSION_PRIVATE_H
#define GHOTI_IO_GHSRV_SRC_SESSION_SESSION_PRIVATE_H

#include <string.h>

#include <ghoti.io/http-server/macros.h>

#include "session_internal.h"

#ifdef __cplusplus
extern "C" {
#endif

// ---- From session.c --------------------------------------------------------

/** Reads what is held and writes what is due, as after any input. */
void ghsrv_sess_settle(GHSRV_Session * s);
/** The clock's time, the calendar told to the engine. */
uint64_t ghsrv_sess_now(GHSRV_Session * s);
/** The live request of an exchange; NULL for none. */
GHSRV_Request * ghsrv_sess_find(GHSRV_Session * s, uint64_t exchange);
/** The first thing that ended the request, before it is let go. */
void ghsrv_sess_note(GHSRV_Request * r, GHSRV_RequestOutcome outcome);
void ghsrv_sess_note_cancel(GHSRV_Request * r, GHSRV_CancelCause cause,
    GHSRV_TimeoutKind timeout, GHSRV_RefusalCause refusal);
/** The final response head has gone, with this status. */
void ghsrv_sess_headed(GHSRV_Session * s, GHSRV_Request * r, unsigned status);
/** The library is done with the request: its calls told, its reference let go. */
void ghsrv_sess_let_go(GHSRV_Session * s, GHSRV_Request * r);
/** The request's post-handshake authentication call (session/pha.c). */
GHSRV_Result ghsrv_sess_pha_begin(
    GHSRV_Session * s, GHSRV_Request * r, GHSRV_Call * c);
/** The clock of the wait; non-zero when it ended the wait. */
int ghsrv_sess_pha_tick(GHSRV_Session * s);
/** The handshake has completed: a question asked before it is put to the
 *  client now, its time running from now. */
void ghsrv_sess_pha_start_deferred(GHSRV_Session * s);
/** The request is gone: its call, if it holds the wait, is canceled and the
 *  wait ends. */
void ghsrv_sess_pha_gone(GHSRV_Session * s, GHSRV_Request * r);
/** The wait ends in failure: the call is canceled, its request for the reason
 *  given, and the connection is to be closed. */
void ghsrv_sess_pha_fail(
    GHSRV_Session * s, GHSRV_CancelCause cause, GHSRV_TimeoutKind timeout);

/** The engine ended the request's exchange (the engine's own cancel). */
void ghsrv_sess_cancel(GHSRV_Session * s, GHSRV_Request * r);

// ---- From session_ws.c -----------------------------------------------------

/**
 * Before more input is appended to a buffer whose unread part is the @p len
 * octets at @p *at: moves them to the front once as much has been taken from
 * ahead of them as is left, so that an octet is moved a bounded number of
 * times however finely its neighbours are consumed.
 */
static inline void ghsrv_sess_input_compact(
    GHSRV_Session * s, uint8_t * in, size_t * at, size_t len) {
  if (*at > 0 && *at >= len) {
    if (len > 0) {
      memmove(in, in + *at, len);
      s->input_moved += len;
    }
    *at = 0;
  }
}

/** Takes @p used octets from the front of the unread part. */
static inline void ghsrv_sess_input_take(
    size_t * at, size_t * len, size_t used) {
  *len -= used;
  *at = *len == 0 ? 0 : *at + used;
}

/** Whether a request head is a WebSocket handshake this session serves. */
int ghsrv_sessws_wants(const GHSRV_Session * s, const GHSRV_RequestHead * head);

/** Whether no further WebSocket may be started: the application holds as many
 *  tunnels as the connection may have exchanges. */
int ghsrv_sessws_full(const GHSRV_Session * s);

/**
 * The engine canceled @p exchange. An open WebSocket on it is over. Non-zero
 * when a request still holds it, which is then left to the WebSocket.
 */
int ghsrv_sessws_carrier_gone(GHSRV_Session * s, uint64_t exchange);

/**
 * A dispatched request that is a handshake: it gets its WebSocket record and
 * goes to the registration's hook.
 * @return 0 when memory ran out, and the request is refused as any is.
 */
int ghsrv_sessws_attach(GHSRV_Session * s, GHSRV_Request * r);

/** An HTTP/2 stream's content or end (@p ev) for a request the library has
 *  already let go of: it is a tunnel's, if it is anything's. */
void ghsrv_sessws_unheld(GHSRV_Session * s, const GHSRV_EngineEvent * ev);

/** Content of the request arrived; non-zero when the WebSocket took it. */
int ghsrv_sessws_on_body(
    GHSRV_Session * s, GHSRV_Request * r, const GHSRV_EngineEvent * ev);

/** The request's content is complete; non-zero when the WebSocket took note,
 *  zero when the request is still an ordinary one to the reader. */
int ghsrv_sessws_on_end(GHSRV_Session * s, GHSRV_Request * r);

/** The request is gone (canceled, or the connection ended). */
void ghsrv_sessws_gone(GHSRV_Session * s, GHSRV_Request * r);

/** A post about the request's WebSocket that did not reach the connection is
 *  acted on. */
void ghsrv_sessws_owed(GHSRV_Session * s, GHSRV_Request * r);

/** The application let go of the request; non-zero when the WebSocket dealt with it. */
int ghsrv_sessws_released(GHSRV_Session * s, GHSRV_Request * r);

/** An abort of an open WebSocket: non-zero when it was one. */
int ghsrv_sessws_abort(GHSRV_Session * s, GHSRV_Request * r);

/** HTTP/2: whether @p exchange is a tunnel of this session's. */
int ghsrv_sessws_owns(const GHSRV_Session * s, uint64_t exchange);

/**
 * HTTP/2: the tunnel's turn to write: what its WebSocket has framed, as much
 * as the engine takes. Zero when the engine took none and its window is shut
 * (it names the exchange again when that changes).
 */
int ghsrv_sessws_write(GHSRV_Session * s, uint64_t exchange);

/** HTTP/2: the client's GOAWAY and the like, looked at once per pass. */
int ghsrv_sessws_poll(GHSRV_Session * s);

/** HTTP/2: a stop reached the connection: every open tunnel is told. */
void ghsrv_sessws_shutdown_tunnels(GHSRV_Session * s, uint64_t deadline_ms);

/** The early window is over: every tunnel is looked at, since what it was
 *  given in the window has not been decoded. */
void ghsrv_sessws_window_ended(GHSRV_Session * s);

/** For the tests: tunnels looked at so far. */
uint64_t ghsrv_sessws_test_visits(const GHSRV_Session * s);

/** Whether an HTTP call of @p kind is refused on this request: it is a WebSocket that has been accepted. */
int ghsrv_sessws_http_refused(const GHSRV_Request * r, GHSRV_CallKind kind);

/** A call of a WebSocket kind; the result as perform's. */
GHSRV_Result ghsrv_sessws_perform(GHSRV_Session * s, GHSRV_Call * c);

/** Brings every WebSocket up to date; non-zero when anything moved. */
int ghsrv_sessws_pump(GHSRV_Session * s);

/** The WebSocket's output: the octets after the carrier's own. */
const uint8_t * ghsrv_sessws_output(const GHSRV_Session * s, size_t * len);
void ghsrv_sessws_output_consume(GHSRV_Session * s, size_t n);

/** The earliest the WebSockets need a tick. */
uint64_t ghsrv_sessws_next_deadline(const GHSRV_Session * s);

/** Runs the WebSockets' clocks. */
void ghsrv_sessws_tick(GHSRV_Session * s);

/** Whether the WebSocket wants octets (HTTP/1.1 upgraded). */
int ghsrv_sessws_wants_read(const GHSRV_Session * s);

/** A stop reached the session: the WebSockets are sent 1001. */
void ghsrv_sessws_shutdown(GHSRV_Session * s, uint64_t deadline_ms);

/** The session is ending: every WebSocket's engine freed. */
void ghsrv_sessws_destroy(GHSRV_Session * s);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHSRV_SRC_SESSION_SESSION_PRIVATE_H
