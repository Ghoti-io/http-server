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
 * Post-handshake authentication, the session's half (RFC 8446 section
 * 4.6.2): a request asks the client for a certificate, and the connection
 * goes on reading while the answer is awaited.
 *
 * **Nothing is parsed ahead of the answer.** While the question is open the
 * session keeps the client's octets (up to `pha_max_buffered_bytes`) and
 * gives the protocol none, so a request pipelined behind the asking one is
 * not read until the identity it will be judged under is known. The held
 * octets are the next request's: read_events() reads them only once the
 * answer has been taken.
 *
 * **The clocks.** `pha_answer_ms` runs from the question being written. The
 * connection's idle and head clocks need no pause: the asking request is in
 * progress, so none of them runs. A request body in progress has its stall and
 * rate clocks, which count the octets the protocol is given; none is given
 * while the answer is awaited, so they are stopped for the wait
 * (ghsrv_engine_hold_input) and start again from the answer, and the peer is
 * not failed for a wait that is the server's.
 *
 * **An end the connection does not survive** (the clock, or more octets held
 * than the bound) cancels the asking call and request and leaves the driver
 * to close the connection with a close_notify.
 */

#include <ghoti.io/http-server/macros.h>

#include "session_private.h"

#include "../driver/tls_info.h"

// ---- Starting ---------------------------------------------------------------------

// When the client's answer is due for a question asked at @p t.
static uint64_t answer_by(const GHSRV_Session * s, uint64_t t) {
  const uint64_t span = s->engine->timeouts.pha_answer_ms;
  return span > UINT64_MAX - t ? UINT64_MAX : t + span;
}

GHSRV_Result ghsrv_sess_pha_begin(
    GHSRV_Session * s, GHSRV_Request * r, GHSRV_Call * c) {
  if (c->pha_mode != GTLS_CLIENT_AUTH_REQUEST &&
      c->pha_mode != GTLS_CLIENT_AUTH_REQUIRE) {
    return GHSRV_ERR_INVALID;
  }
  if (r->head_sent || r->response_ended || s->pha_pending || s->shutting) {
    return GHSRV_ERR_INVALID;
  }
  if (s->config.pha_start == NULL || s->ws_upgraded) {
    return GHSRV_ERR_UNSUPPORTED;
  }
  if (s->engine->kind == GHSRV_ENGINE_HTTP2) {
    // HTTP/2 forbids it, and `tls` is not asked (RFC 9113 section 9.2.3,
    // RFC 8740 section 3): the stream is reset HTTP_1_1_REQUIRED, the code
    // that says a request needs HTTP/1.1 (RFC 9113 section 7; a choice by
    // analogy to section 9.2.1, which no text requires), and the request is
    // over. The reset is the server's own, not the peer's.
    if (ghsrv_h2_http11_required(s->engine, ghsrv_sess_now(s), r->exchange) ==
        GHSRV_OK) {
      ghsrv_sess_note_cancel(r, GHSRV_CANCEL_HTTP11_REQUIRED, 0, 0);
      ghsrv_request_cancelled(r);
      ghsrv_sess_let_go(s, r);
    }
    return GHSRV_ERR_UNSUPPORTED;
  }
  if (!s->early_window) {
    GHSRV_Result k = s->config.pha_start(s->config.pha_user, c->pha_mode);
    if (k != GHSRV_OK) {
      return k;
    }
  }
  uint64_t t = ghsrv_sess_now(s);
  // Asked before the handshake has completed, it waits for that: `tls` can
  // ask nothing until then, and the client's time starts when it is asked.
  s->pha_deferred = s->early_window;
  s->pha_mode = c->pha_mode;
  s->pha_deadline = s->pha_deferred ? GHSRV_DEADLINE_NONE : answer_by(s, t);
  s->pha_pending = 1;
  s->pha_request = r;
  s->pha_call = c;
  r->pha = c;
  // The octets held are not the peer's to be timed for: a request body in
  // progress has its stall and rate clocks stopped until the answer.
  ghsrv_engine_hold_input(s->engine, t, 1);
  return GHSRV_OK;
}

// ---- Ending ------------------------------------------------------------------------

// Forgets the wait; returns the call that was waiting.
static GHSRV_Call * clear(GHSRV_Session * s) {
  GHSRV_Call * c = s->pha_call;
  if (s->pha_request != NULL) {
    s->pha_request->pha = NULL;
  }
  s->pha_request = NULL;
  s->pha_call = NULL;
  s->pha_pending = 0;
  s->pha_deferred = 0;
  ghsrv_engine_hold_input(s->engine, ghsrv_sess_now(s), 0);
  return c;
}

void ghsrv_sess_pha_start_deferred(GHSRV_Session * s) {
  if (!s->pha_deferred) {
    return;
  }
  const GHSRV_Result k = s->config.pha_start(s->config.pha_user, s->pha_mode);
  if (k != GHSRV_OK) {
    GHSRV_Call * c = clear(s);
    if (c != NULL) {
      ghsrv_call_complete(c, k);
    }
    return;
  }
  s->pha_deferred = 0;
  s->pha_deadline = answer_by(s, ghsrv_sess_now(s));
}

void ghsrv_session_pha_done(GHSRV_Session * s, GTLS_ClientAuthStatus status,
    GHSRV_TlsRecord * record) {
  if (s == NULL || !s->pha_pending) {
    return;
  }
  GHSRV_Request * r = s->pha_request;
  if (status == GTLS_CLIENT_AUTH_REFUSED) {
    // The connection ends with a TLS alert, which `net` sends once this
    // returns. Nothing more is read for the protocol: the octets held were
    // sent under an identity that failed, so the wait is left standing.
    GHSRV_Call * c = clear(s);
    s->pha_pending = 1;
    if (c != NULL) {
      ghsrv_call_complete(c, GHSRV_ERR_CANCELLED);
    }
    return;
  }
  if (r != NULL) {
    // The asking request reads the record made after the exchange. The one
    // it held stays valid, because the new one holds it.
    GHSRV_TlsRecord * fresh = ghsrv_tls_record_retain(record);
    GHSRV_TlsRecord * old = gcu_atomic_ptr_exchange(&r->tls, fresh);
    ghsrv_tls_record_release(old);
  }
  GHSRV_Call * c = clear(s);
  if (c != NULL) {
    ghsrv_call_complete(c, GHSRV_OK);
  }
  // What was held is read now, under the identity the answer made.
  ghsrv_sess_settle(s);
}

int ghsrv_sess_pha_tick(GHSRV_Session * s) {
  if (!s->pha_pending || ghsrv_sess_now(s) < s->pha_deadline) {
    return 0;
  }
  ghsrv_engine_count_timeout(s->engine, GHSRV_TIMEOUT_PHA_ANSWER);
  ghsrv_engine_note_timeout(s->engine, GHSRV_TIMEOUT_PHA_ANSWER);
  ghsrv_sess_pha_fail(s, GHSRV_CANCEL_TIMEOUT, GHSRV_TIMEOUT_PHA_ANSWER);
  return 1;
}

void ghsrv_sess_pha_fail(
    GHSRV_Session * s, GHSRV_CancelCause cause, GHSRV_TimeoutKind timeout) {
  if (!s->pha_pending) {
    return;
  }
  GHSRV_Request * r = s->pha_request;
  GHSRV_Call * c = clear(s);
  s->pha_failed = 1;
  if (c != NULL) {
    ghsrv_call_complete(c, GHSRV_ERR_CANCELLED);
  }
  if (r != NULL) {
    ghsrv_sess_note_cancel(r, cause, timeout, 0);
    ghsrv_sess_cancel(s, r);
  }
}

void ghsrv_sess_pha_gone(GHSRV_Session * s, GHSRV_Request * r) {
  if (s->pha_request != r) {
    return;
  }
  // The request ended before the answer. The question is still open on the
  // wire and the answer is still read: the octets held wait for it, and its
  // outcome is the record the next request begins with.
  GHSRV_Call * c = r->pha;
  r->pha = NULL;
  s->pha_request = NULL;
  s->pha_call = NULL;
  if (s->pha_deferred) {
    // Never put to the client, so there is no answer to wait for.
    (void)clear(s);
  }
  if (c != NULL) {
    ghsrv_call_complete(c, GHSRV_ERR_CANCELLED);
  }
}

int ghsrv_session_pha_expired(const GHSRV_Session * s) {
  return s != NULL && s->pha_failed;
}
