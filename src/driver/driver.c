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
 * The driver: a session over a `net` connection (driver_internal.h).
 *
 * **Who decides the time.** The session keeps every HTTP/1.1 timer (head,
 * body, write, idle, linger, drain) and reports its next deadline; the
 * connection's single deadline is only the alarm that wakes it. `net`'s
 * progress rules are not used while the session has output of its own to
 * measure, since two meters of one quantity would drift apart. The session
 * measures writing as the bytes the driver moves into the connection, which,
 * once the connection's output bound is full, is what the peer takes.
 *
 * **After the staged close begins** the session has nothing left to measure:
 * what remains is the connection's own output on its way out, and the
 * session's write rule is handed to the connection as its write progress
 * rule for that tail, so that a peer that stops reading cannot hold a
 * closing connection open.
 *
 * **A cut-off response over TLS** that the close delimits must not end as a
 * complete stream does, since it would then look whole: once its content has
 * begun, the connection is ended without a close_notify, after what was
 * written has been taken. Every other response shows its own truncation (RFC
 * 9112 section 9.8), and its connection closes in stages with a
 * close_notify, discarding nothing queued.
 *
 * **Protocol hooks.** A connection whose ALPN selected a hook's protocol has
 * no session: every callback goes to the hook's handler.
 *
 * **Re-entry.** The session's `wake` runs a flush outside any connection
 * callback, and a connection call made from it may end the connection
 * there and then (`on_end`). So every flush step checks whether the
 * connection has ended, and the session and the driver are freed only when
 * the outermost driver call returns. The session calls `wake` only as the
 * last act of an application call that no other entry into the session
 * encloses (session.c, *Re-entry*), so freeing the session there frees
 * nothing a caller below still reads.
 */

#include <ghoti.io/http-server/macros.h>

#include "driver_internal.h"

#include "../authority/authority_internal.h"
#include "../message/message_internal.h"
#include "../observe/counts_internal.h"
#include "../server/dispatch.h"
#include "../server/listener.h"

#include <ghoti.io/cutil/allocator.h>
#include <ghoti.io/http/h2frame.h>
#include <ghoti.io/net/budget.h>

#include <stddef.h>
#include <stdint.h>
#include <string.h>

// ---- Clocks and counts -----------------------------------------------------

static uint64_t real_ms(const GHSRV_Driver * d) {
  return gnio_clock_monotonic_ms(d->config.clock);
}

// The time the session is told: the connection's clock less what was spent in
// the early window, and still while in it.
static uint64_t clock_ms(void * user) {
  const GHSRV_Driver * d = (const GHSRV_Driver *)user;
  return ghsrv_driver_session_ms(
      real_ms(d), d->early_window, d->window_start_ms, d->frozen_ms);
}

static int64_t clock_unix(void * user) {
  return gnio_clock_unix_s(((GHSRV_Driver *)user)->config.clock);
}

static void internal_error(GHSRV_Driver * d) {
  if (d->config.hooks.internal_errors != NULL) {
    (void)gcu_atomic_size_fetch_add(d->config.hooks.internal_errors, 1);
  }
  ghsrv_observed_errors(d->observed, GHSRV_PLACE_CONNECTION, 1);
}

// What the connection was first given to, counted when that is decided.
static void served(GHSRV_Driver * d, GHSRV_ServedProtocol protocol) {
  if (d->served == GHSRV_SERVED_NONE) {
    d->served = protocol;
    if (d->config.hooks.counts != NULL) {
      ghsrv_counts_add(
          &d->config.hooks.counts->connections_by_protocol[protocol], 1);
    }
  }
}

// ---- Lifetime ----------------------------------------------------------------

static void driver_free(GHSRV_Driver * d, int in_call) {
  void (*ended)(void *) = d->config.hooks.ended;
  void * user = d->config.hooks.user;
  // Its last reports, while the connection still counts as the server's.
  ghsrv_observed_close(d->observed, in_call);
  ghsrv_tls_record_release(d->tls);
  ghsrv_forwarded_scratch_free(d->allocator, &d->scratch);
  gcu_allocator_free(d->allocator, d);
  if (ended != NULL) {
    ended(user);
  }
}

// The rule of GHSRV_Timeouts that the connection layer was keeping when it
// ended the connection: the bounded read after a staged close, or the write
// rule over the tail of what the session has finished with. An application's
// own protocol sets rules of its own.
static GHSRV_TimeoutKind transport_timeout(
    const GHSRV_Driver * d, GNIO_EndReason reason) {
  switch (reason) {
  case GNIO_END_LINGER_TIMEOUT:
    return d->is_hook ? 0 : GHSRV_TIMEOUT_LINGER;
  case GNIO_END_WRITE_STALL:
  case GNIO_END_WRITE_RATE:
    return d->is_hook ? 0
        : d->served == GHSRV_SERVED_HTTP2 ? GHSRV_TIMEOUT_H2_CONNECTION_WRITE
                                          : GHSRV_TIMEOUT_WRITE_PROGRESS;
  default:
    return 0;
  }
}

// What of a connection that has ended the transport knows, while it can still
// be asked.
static void note_transport_end(
    GHSRV_Driver * d, const GNIO_Conn * conn, GNIO_EndReason reason) {
  if (d->observed == NULL) {
    return;
  }
  GHSRV_ConnectionFacts * f = &d->observed->facts;
  d->observed->has_ended = 1;
  f->reason = reason;
  f->timed_out = d->timed_out;
  f->timer = d->timer;
  f->bytes_in = gnio_conn_bytes_in(conn);
  f->bytes_out = gnio_conn_bytes_out(conn);
  f->duration_ms = gnio_conn_age_ms(conn);
  f->tls = gnio_conn_is_tls(conn);
  if (f->tls) {
    f->tls_version = gnio_conn_tls_version(conn);
    f->tls_suite = gnio_conn_tls_suite(conn);
    f->tls_failure = gnio_conn_tls_failure(conn);
    f->tls_alert = gnio_conn_tls_alert(conn);
    // Left at "not requested" where the handshake did not get so far.
    (void)gnio_conn_tls_client_auth(conn, &f->client_auth, NULL);
  }
  if (d->has_addresses) {
    f->has_addresses = 1;
    f->peer = d->info.peer;
    f->local = d->info.local;
  }
}

// What an end the engine had no word of, or an orderly one that something
// then cut short, comes to by the way the transport ended.
static void cause_by_transport(GHSRV_Driver * d, GHSRV_ConnectionFacts * f) {
  GHSRV_EngineEnd * end = &f->end;
  GHSRV_ConnectionCause cause = GHSRV_CONNECTION_NONE;
  GHSRV_TimeoutKind timeout = 0;
  if (end->cause != GHSRV_CONNECTION_NONE &&
      end->cause != GHSRV_CONNECTION_DRAIN &&
      end->cause != GHSRV_CONNECTION_PEER_CLOSED &&
      end->cause != GHSRV_CONNECTION_GOAWAY_RECEIVED) {
    return;
  }
  switch (f->reason) {
  case GNIO_END_RESET:
    cause = GHSRV_CONNECTION_PEER_RESET;
    break;
  case GNIO_END_OOM:
    cause = GHSRV_CONNECTION_OUT_OF_MEMORY;
    break;
  case GNIO_END_STOPPED:
    cause = GHSRV_CONNECTION_STOPPED_AT_DEADLINE;
    break;
  case GNIO_END_WRITE_STALL:
  case GNIO_END_WRITE_RATE:
    timeout = transport_timeout(d, f->reason);
    if (timeout != 0) {
      cause = GHSRV_CONNECTION_TIMEOUT;
    }
    break;
  default:
    break;
  }
  if (cause == GHSRV_CONNECTION_NONE) {
    if (end->cause == GHSRV_CONNECTION_NONE && d->stopping &&
        f->protocol == GHSRV_SERVED_NONE) {
      end->cause = GHSRV_CONNECTION_DRAIN; // Closed before it had said a thing.
    }
    return;
  }
  const uint16_t status = end->status;
  memset(end, 0, sizeof *end);
  end->cause = cause;
  end->timeout = timeout;
  end->status = status;
}

// And what HTTP says of it, while the session is there to ask.
static void note_http_end(GHSRV_Driver * d) {
  if (d->observed == NULL || !d->observed->has_ended) {
    return;
  }
  GHSRV_ConnectionFacts * f = &d->observed->facts;
  f->protocol = d->served;
  if (d->session != NULL) {
    ghsrv_session_end(d->session, &f->end);
    f->upgraded = ghsrv_session_is_upgraded(d->session);
  }
  cause_by_transport(d, f);
  if (f->end.cause == GHSRV_CONNECTION_STOPPED_AT_DEADLINE) {
    ghsrv_counts_add(&d->observed->to->cut_connections, 1);
  }
}

static void enter(GHSRV_Driver * d) {
  d->depth++;
}

// Leaves a driver call. The outermost gives the application the reports that
// have fallen due, and, once the connection has ended, ends the session and
// frees the driver. Nothing may touch @p d after this: a hook's calls may have
// ended it. With @p in_call the application may be what called, and its hooks
// wait for the loop.
static void leave_from(GHSRV_Driver * d, int in_call) {
  if (--d->depth > 0) {
    return;
  }
  if (!d->ended) {
    ghsrv_observed_deliver(d->observed, in_call);
    return;
  }
  note_http_end(d);
  GHSRV_Session * s = d->session;
  d->session = NULL;
  ghsrv_session_destroy(s);
  driver_free(d, in_call);
}

// Leaves what the connection called. One of the application's own protocol is
// closed by the application's calls to `net`, which can end it on the spot, so
// what is below such a one is never known.
static void leave(GHSRV_Driver * d) {
  leave_from(d, d->is_hook);
}

// A connection call returned: whether the connection is gone from under us.
static int gone(GHSRV_Driver * d, GNIO_Result r) {
  if (r == GNIO_ERR_CANCELLED) {
    d->ended = 1;
    d->conn = NULL;
  }
  return d->ended;
}

// ---- The flush ----------------------------------------------------------------

// Hands the session's write rule to the connection for the output still on
// its way out. 0 when the connection was closed or is gone.
static int rule_the_tail(GHSRV_Driver * d) {
  GNIO_Conn * c = d->conn;
  const GHSRV_Timeouts * t = &d->timeouts;
  GNIO_Progress rule;
  rule.grace_ms = t->write_rate_grace_ms;
  rule.window_ms = t->write_rate_window_ms;
  rule.min_bytes =
      (uint64_t)t->write_min_bytes_per_second * t->write_rate_window_ms / 1000;
  if (rule.min_bytes == 0) {
    rule.min_bytes = 1;
  }
  rule.stall_ms = t->write_stall_ms;
  // `net` refuses a rule with neither a window nor a stall time, which
  // ghsrv_timeouts_validate() never lets through (no timeout may be zero),
  // so a refusal here is this library's own error. Without the rule the
  // tail would be unbounded, so the connection is closed instead.
  GNIO_Result ruled = gnio_conn_set_write_progress(c, &rule);
  if (gone(d, ruled)) {
    return 0;
  }
  if (ruled != GNIO_OK) {
    internal_error(d);
    (void)gone(d, gnio_conn_close(c, GNIO_END_LOCAL));
    return 0;
  }
  (void)gnio_conn_set_deadline(c, GNIO_NEVER);
  return 1;
}

// Closes in stages: half-close once the output is sent, then read and
// discard within the lingering close's bounds (RFC 9112 section 9.6, RFC
// 9293 section 3.6). Over TLS the half-close sends close_notify first.
static void close_in_stages(GHSRV_Driver * d) {
  GNIO_Conn * c = d->conn;
  d->staged = 1;
  if (rule_the_tail(d)) {
    (void)gone(d, gnio_conn_close_staged(c, d->timeouts.linger_ms,
                      d->limits.linger_max_discard_bytes));
  }
}

// Ends the connection of a cut-off close-delimited TLS response: what was
// written is sent, then the FIN with no close_notify, so that the client has
// all of it and cannot take it for the whole (RFC 8446 section 6.1). As for a
// staged close, the write rule bounds the sending, so no other bound is set on
// it, and the lingering close's bounds follow the FIN.
static void close_truncated(GHSRV_Driver * d) {
  GNIO_Conn * c = d->conn;
  d->staged = 1;
  if (!rule_the_tail(d)) {
    return;
  }
  GNIO_Result r = gnio_conn_close_truncated(c, GNIO_NEVER,
      d->timeouts.linger_ms, d->limits.linger_max_discard_bytes);
  if (!gone(d, r) && r != GNIO_OK) {
    internal_error(d);
    (void)gone(d, gnio_conn_close(c, GNIO_END_LOCAL));
  }
}

static void flush_once(GHSRV_Driver * d) {
  GHSRV_Session * s = d->session;
  GNIO_Conn * c = d->conn;
  // In the early window there is nothing to do: `net` refuses a write until
  // the handshake completes, its own bound covers the wait, and `on_open`
  // flushes.
  if (d->ended || s == NULL || d->staged || d->early_window) {
    return;
  }
  // 1. The output, as far as the connection has room for it.
  for (;;) {
    size_t len = 0;
    const uint8_t * out = ghsrv_session_output(s, &len);
    if (len == 0) {
      break;
    }
    size_t room = gnio_conn_output_room(c);
    size_t n = len < room ? len : room;
    if (n == 0) {
      break; // on_drain brings the next flush
    }
    GNIO_Result r = gnio_conn_write(c, out, n);
    if (gone(d, r)) {
      return;
    }
    if (r == GNIO_ERR_OOM) {
      // The budget refused the connection's buffer: the response cannot be
      // sent, and the client must not take part of one for all of it.
      (void)gone(d, gnio_conn_close(c, GNIO_END_OOM));
      return;
    }
    if (r != GNIO_OK) {
      // The room was read first, so nothing should be refused: this
      // library's own error. The output waits for the next flush.
      internal_error(d);
      break;
    }
    if (ghsrv_session_output_consume(s, n) != GHSRV_OK) {
      internal_error(d);
      (void)gone(d, gnio_conn_close(c, GNIO_END_LOCAL));
      return;
    }
    if (d->ended) {
      return;
    }
  }
  // 2. Reading, as the session wants it.
  if (!d->read_eof) {
    int want = ghsrv_session_wants_read(s);
    if (want && gnio_conn_is_paused(c)) {
      if (gone(d, gnio_conn_resume_read(c))) {
        return;
      }
    } else if (!want && !gnio_conn_is_paused(c)) {
      (void)gnio_conn_pause_read(c);
    }
    if (d->ended || d->staged) {
      return;
    }
  }
  // 3. The deadline, re-armed every time. One already passed fires at the
  // connection's next call, never inside this one.
  // The session's deadline is on its own clock, the connection's on the real
  // one.
  uint64_t at = ghsrv_session_next_deadline(s);
  if (at != GHSRV_DEADLINE_NONE) {
    at = at > GNIO_NEVER - d->frozen_ms ? GNIO_NEVER : at + d->frozen_ms;
  }
  (void)gnio_conn_set_deadline(c, at == GHSRV_DEADLINE_NONE ? GNIO_NEVER : at);
  // 4. The close state. A wait for a post-handshake answer that ended badly
  // closes the connection, with a close_notify once what is queued is out.
  if (ghsrv_session_pha_expired(s)) {
    size_t queued = 0;
    (void)ghsrv_session_output(s, &queued);
    if (queued == 0) {
      close_in_stages(d);
    }
    return;
  }
  size_t pending = 0;
  (void)ghsrv_session_output(s, &pending);
  switch (ghsrv_session_close_state(s)) {
  case GHSRV_ENGINE_OPEN:
    break;
  case GHSRV_ENGINE_WRITE_DONE:
    // The response is complete and the peer may still be sending: close in
    // stages once it is written.
    if (pending == 0) {
      close_in_stages(d);
    }
    break;
  case GHSRV_ENGINE_CLOSED:
    // Written first, then closed in stages too: closing with the peer's
    // bytes unread would reset the connection, and the reset can destroy
    // the response before the peer reads it. A peer that has closed its
    // side is let go as soon as the FIN is out.
    if (pending == 0) {
      if (d->tls != NULL && ghsrv_session_response_cut(s)) {
        close_truncated(d);
      } else {
        close_in_stages(d);
      }
    }
    break;
  case GHSRV_ENGINE_ABORTED:
  default:
    // The session dropped its output; ending with output queued or input
    // unread resets the connection.
    (void)gone(d, gnio_conn_close(c, GNIO_END_LOCAL));
    break;
  }
}

static void flush(GHSRV_Driver * d) {
  if (d->flushing) {
    // A connection call inside the flush called back: the outer flush runs
    // again once this one is done.
    d->again = 1;
    return;
  }
  d->flushing = 1;
  do {
    d->again = 0;
    flush_once(d);
  } while (d->again && !d->ended);
  d->flushing = 0;
}

// ---- The session's wake ---------------------------------------------------------

// An application call changed what the driver follows, outside any driver
// call: on the loop's thread, from a posted call or a call made there. The
// session calls nothing after this returns.
static void wake(void * user) {
  GHSRV_Driver * d = (GHSRV_Driver *)user;
  if (d->ended || d->session == NULL) {
    return;
  }
  enter(d);
  flush(d);
  leave_from(d, 1);
}

// ---- What the connection says of a request ----------------------------------

// The `head_check` of the engine (engine_internal.h): what a listed proxy
// said, and whether this connection answers for the request at all.
static void head_check(void * user, const GHSRV_RequestHead * head,
    int absolute, GHSRV_HeadVerdict * v) {
  GHSRV_Driver * d = (GHSRV_Driver *)user;
  const GHSRV_ListenerRecord * l = d->config.listener;
  memset(&d->forwarded, 0, sizeof d->forwarded);
  d->forwarded.source = GHSRV_CLIENT_DIRECT;
  if (d->from_proxy) {
    GHSRV_Result r = ghsrv_forwarded_read(&l->trust, head->fields,
        head->field_count, &d->info.socket_peer, d->allocator, &d->scratch,
        &d->forwarded);
    if (r != GHSRV_OK) {
      v->refuse = r == GHSRV_ERR_OOM ? GHSRV_REFUSE_OUT_OF_MEMORY
                                     : GHSRV_REFUSE_MALFORMED;
      return;
    }
  }
  if (d->forwarded.has_scheme) {
    v->secure = d->forwarded.https;
  }
  // A CONNECT has no scheme, and its authority is where to connect to, not
  // the origin asked (RFC 9110 section 9.3.6): only the client is taken.
  if (v->scheme_len == 0) {
    return;
  }
  if (!absolute) {
    if (d->forwarded.host != NULL) {
      v->authority = d->forwarded.host;
      v->authority_len = d->forwarded.host_len;
    }
    if (d->forwarded.has_scheme) {
      v->scheme = d->forwarded.https ? "https" : "http";
      v->scheme_len = d->forwarded.https ? 5 : 4;
    }
  }
  GHSRV_Origin origin;
  memset(&origin, 0, sizeof origin);
  origin.tls = d->tls != NULL;
  origin.gateway = d->from_proxy && l->trust.gateway;
  origin.local_port = d->info.local.port;
  if (l != NULL) {
    origin.ports = l->ports;
    origin.port_count = l->port_count;
  }
  origin.cert = d->has_cert ? &d->cert : NULL;
  if (!ghsrv_authority_served(
          &origin, v->scheme_len == 5, v->authority, v->authority_len)) {
    v->refuse = GHSRV_REFUSE_MISDIRECTED;
  }
}

// Gives a request what the connection knows of it, before the handler runs.
static int prepare(void * user, GHSRV_Request * r) {
  GHSRV_Driver * d = (GHSRV_Driver *)user;
  gcu_atomic_ptr_store(&r->tls, ghsrv_tls_record_retain(d->tls));
  const GHSRV_Forwarded * f = &d->forwarded;
  r->client_source = f->source;
  if (f->source == GHSRV_CLIENT_DIRECT) {
    return 1;
  }
  r->client_has_address = f->has_address;
  r->client_has_port = f->has_port;
  if (f->has_address) {
    r->client = f->address;
  }
  if (f->node != NULL) {
    r->client_node = gcu_allocator_malloc(r->allocator, f->node_len + 1);
    if (r->client_node == NULL) {
      return 0;
    }
    memcpy(r->client_node, f->node, f->node_len);
    r->client_node[f->node_len] = '\0';
  }
  return 1;
}

// ---- Post-handshake authentication -------------------------------------------------

// What `net` and `tls` say to the question, as the result of the request's
// call: the connection was cut or ended (cancelled), memory ran out, `net`
// could not carry the question (an I/O failure), the client cannot be asked
// (unsupported), or `tls` has no room for one more now (a limit, which the
// caller may ask again).
GHSRV_Result ghsrv_driver_pha_result(GNIO_Result nr, GTLS_Result tr) {
  if (nr == GNIO_ERR_CANCELLED) {
    return GHSRV_ERR_CANCELLED;
  }
  if (nr == GNIO_ERR_OOM) {
    return GHSRV_ERR_OOM;
  }
  if (nr != GNIO_OK) {
    return GHSRV_ERR_IO;
  }
  switch (tr) {
  case GTLS_OK:
    return GHSRV_OK;
  case GTLS_ERR_UNSUPPORTED:
  case GTLS_ERR_INVALID:
    // The client did not offer it, the connection is TLS 1.2 or h2, or the
    // listener's context does not allow it. A question still open, and a
    // client already authenticated, were answered by the caller.
    return GHSRV_ERR_UNSUPPORTED;
  case GTLS_ERR_LIMIT:
    return GHSRV_ERR_LIMIT;
  case GTLS_ERR_FAILED:
  case GTLS_ERR_CLOSED:
    return GHSRV_ERR_CANCELLED;
  case GTLS_ERR_OOM:
    return GHSRV_ERR_OOM;
  default:
    return GHSRV_ERR_IO;
  }
}

// The session's question to the client (session.c, pha.c).
static GHSRV_Result pha_start(void * user, GTLS_ClientAuthMode mode) {
  GHSRV_Driver * d = (GHSRV_Driver *)user;
  if (d->ended || d->conn == NULL) {
    return GHSRV_ERR_CANCELLED;
  }
  GTLS_ClientAuthStatus status = GTLS_CLIENT_AUTH_NOT_REQUESTED;
  if (gnio_conn_tls_client_auth(d->conn, &status, NULL) == GTLS_OK &&
      status == GTLS_CLIENT_AUTH_AUTHENTICATED) {
    // `tls` says the same; this says it without a round trip.
    return GHSRV_ERR_INVALID;
  }
  GTLS_Result tr = GTLS_OK;
  GNIO_Result nr = gnio_conn_tls_request_client_auth(d->conn, mode, &tr);
  return ghsrv_driver_pha_result(nr, tr);
}

// ---- The connection's callbacks ---------------------------------------------------

// Tells the session of the server's stop, its deadline put on the session's
// clock. In the early window it waits for `on_open`, when what the window
// took is known.
static void apply_stop(GHSRV_Driver * d) {
  if (!d->stopping || d->early_window) {
    return;
  }
  const uint64_t at = d->stop_deadline_ms;
  const uint64_t deadline = at > d->frozen_ms ? at - d->frozen_ms : 0;
  if (ghsrv_session_shutdown(d->session, deadline) != GHSRV_OK) {
    internal_error(d);
  }
}

static int start_session(
    GHSRV_Driver * d, GNIO_Conn * conn, GHSRV_EngineKind kind) {
  const GHSRV_ListenerRecord * l = d->config.listener;
  if (!d->sniffing) {
    served(d, kind == GHSRV_ENGINE_HTTP2 ? GHSRV_SERVED_HTTP2
                                         : GHSRV_SERVED_HTTP1);
  }
  GHSRV_SessionConfig sc;
  memset(&sc, 0, sizeof sc);
  sc.kind = kind;
  sc.limits = &d->limits;
  sc.timeouts = &d->timeouts;
  sc.allocator = d->allocator;
  sc.loop = d->config.loop;
  sc.handler = d->config.handler;
  sc.handler_user = d->config.handler_user;
  sc.now_ms = clock_ms;
  sc.unix_s = clock_unix;
  sc.clock_user = d;
  sc.wake = wake;
  sc.wake_user = d;
  sc.requests_live = d->config.hooks.requests_live;
  sc.pressed = d->config.hooks.pressed;
  sc.pressed_user = d->config.hooks.user;
  sc.ws_upgrade = d->config.ws_upgrade;
  sc.ws_origin_allowed = d->config.ws_origin_allowed;
  sc.ws_user = d->config.ws_user;
  sc.ws_open = d->config.hooks.ws_open;
  sc.ws_accepted = d->config.hooks.ws_accepted;
  sc.counts = d->config.hooks.counts;
  sc.internal_errors = d->config.hooks.internal_errors;
  sc.observed = d->observed;
  sc.from_proxy = d->from_proxy;
  sc.early_classify = d->config.early_classify;
  sc.early_user = d->config.early_user;
  sc.early_deferred = d->config.hooks.early_deferred;
  sc.early_run = d->config.hooks.early_run;
  sc.early_refused = d->config.hooks.early_refused;
  if (d->tls != NULL) {
    sc.pha_start = pha_start;
    sc.pha_user = d;
  }
  sc.scheme = d->tls != NULL ? "https" : d->config.scheme;
  sc.secure = d->tls != NULL;
  if (l != NULL) {
    sc.hsts = l->hsts;
  }
  if (l != NULL || d->tls != NULL) {
    sc.head_check = head_check;
    sc.head_check_user = d;
    sc.prepare = prepare;
    sc.prepare_user = d;
  }
  if (d->has_addresses) {
    sc.peer = &d->info.peer;
    sc.local = &d->info.local;
  }
  GHSRV_Result r = ghsrv_session_create(&sc, &d->session);
  if (r != GHSRV_OK) {
    d->session = NULL;
    if (r != GHSRV_ERR_OOM) {
      internal_error(d);
    }
    (void)gone(d, gnio_conn_close(conn,
                      r == GHSRV_ERR_OOM ? GNIO_END_OOM : GNIO_END_LOCAL));
    return 0;
  }
  if (d->early_window) {
    ghsrv_session_early_window(d->session);
  }
  // A stop that came before this session was made, during a handshake or
  // while the connection was being sniffed: the session that ends up owning
  // the connection hears it.
  apply_stop(d);
  flush(d);
  return !d->ended;
}

// Takes the caller's reference to what the connection's TLS is now.
static void hold_tls(GHSRV_Driver * d, GHSRV_TlsRecord * record) {
  if (d->observed != NULL) {
    if (d->tls == NULL) {
      // The first record is the handshake's; one made after a later
      // authentication no longer says how the connection began.
      d->observed->resumed =
          ghsrv_tls_record_info(record)->client_chain.resumed;
    }
    d->observed->tls = record;
  }
  d->tls = record;
}

// Reads a TLS connection's facts for its requests: the record, and the
// certificate the authority of each is checked against.
static int read_tls(GHSRV_Driver * d, GNIO_Conn * conn) {
  GHSRV_TlsRecord * record = NULL;
  GHSRV_Result r = ghsrv_tls_record_create(conn, d->allocator, &record);
  if (r != GHSRV_OK) {
    if (r != GHSRV_ERR_OOM) {
      internal_error(d);
    }
    (void)gone(d, gnio_conn_close(conn,
                      r == GHSRV_ERR_OOM ? GNIO_END_OOM : GNIO_END_LOCAL));
    return 0;
  }
  hold_tls(d, record);
  const unsigned char * der = NULL;
  size_t len = 0;
  if (gnio_conn_tls_local_certificate(conn, &der, &len) != GTLS_OK ||
      gcert_x509_parse(der, len, &d->cert) != GCERT_OK) {
    internal_error(d);
    (void)gone(d, gnio_conn_close(conn, GNIO_END_LOCAL));
    return 0;
  }
  d->has_cert = 1;
  return 1;
}

// Hands the connection to a protocol hook.
static void start_hook(
    GHSRV_Driver * d, GNIO_Conn * conn, const GHSRV_ProtocolHook * hook) {
  GNIO_ConnHandler h;
  memset(&h, 0, sizeof h);
  void * ctx = NULL;
  if (hook->accept(hook->ctx, &d->info, &h, &ctx) != GNIO_OK ||
      h.on_data == NULL) {
    (void)gone(d, gnio_conn_close(conn, GNIO_END_LOCAL));
    return;
  }
  d->is_hook = 1;
  served(d, GHSRV_SERVED_HOOK);
  GTLS_PeerChain chain;
  if (d->observed != NULL && gnio_conn_tls_peer_chain(conn, &chain) == GTLS_OK) {
    d->observed->resumed = chain.resumed;
  }
  d->hook = h;
  d->hook_ctx = ctx;
  if (h.on_open != NULL) {
    h.on_open(conn, ctx);
  }
}

// Closes a connection that nothing is to be said to.
static void close_unanswered(GHSRV_Driver * d, GNIO_Conn * conn) {
  d->staged = 1;
  if (rule_the_tail(d)) {
    (void)gone(d, gnio_conn_close_staged(conn, d->timeouts.linger_ms,
                      d->limits.linger_max_discard_bytes));
  }
}

// Gives the session the peer's bytes; 0 when the connection is over.
static int feed(
    GHSRV_Driver * d, GNIO_Conn * conn, const uint8_t * data, size_t len) {
  if (ghsrv_session_input(d->session, data, len) != GHSRV_OK) {
    // Bytes that cannot be kept are bytes lost: the stream is unusable.
    (void)gone(d, gnio_conn_close(conn, GNIO_END_OOM));
    return 0;
  }
  flush(d);
  return !d->ended;
}

static const uint8_t * preface(void) {
  return (const uint8_t *)GHTTP_H2_PREFACE;
}

// Sets the deadline of a connection with no session yet.
static void await_preface(GHSRV_Driver * d, GNIO_Conn * conn, uint64_t ms) {
  (void)gnio_conn_set_deadline(conn, clock_ms(d) + ms);
}

// The octets the session standing by has not had of those that were the
// preface's: it has the first, once there is one.
static int catch_up(GHSRV_Driver * d, GNIO_Conn * conn) {
  d->sniffing = 0;
  return d->prefaced <= 1 ||
      feed(d, conn, preface() + 1, d->prefaced - 1);
}

// Compares what arrives with the preface until it differs or is all there.
static void sniff(
    GHSRV_Driver * d, GNIO_Conn * conn, const uint8_t * data, size_t len) {
  // A standing session that has ended the connection needs no case here: the
  // close is staged, and a staged close reads on and discards what the peer
  // still sends without telling the protocol (gnio_conn_close_staged()), so no
  // octet reaches this function after it.
  const size_t left = GHTTP_H2_PREFACE_SIZE - d->prefaced;
  const size_t n = len < left ? len : left;
  size_t same = 0;
  while (same < n && data[same] == preface()[d->prefaced + same]) {
    same++;
  }
  if (same < n) {
    // HTTP/1.1, which takes all of it; or nothing that is taken.
    if (d->session == NULL) {
      d->sniffing = 0;
      close_unanswered(d, conn);
    } else {
      served(d, GHSRV_SERVED_HTTP1);
      if (catch_up(d, conn)) {
        (void)feed(d, conn, data, len);
      }
    }
    return;
  }
  const size_t had = d->prefaced;
  d->prefaced += same;
  if (d->prefaced < GHTTP_H2_PREFACE_SIZE) {
    if (had == 0 && d->session != NULL) {
      (void)feed(d, conn, preface(), 1);
    } else if (had == 0) {
      await_preface(d, conn, d->timeouts.h1_head_ms);
    }
    return;
  }
  d->sniffing = 0;
  GHSRV_Session * standing = d->session;
  d->session = NULL;
  ghsrv_session_destroy(standing);
  if (start_session(d, conn, GHSRV_ENGINE_HTTP2) &&
      feed(d, conn, preface(), GHTTP_H2_PREFACE_SIZE) && len > same) {
    (void)feed(d, conn, data + same, len - same);
  }
}

static GHSRV_Dispatch choose(
    const GHSRV_Driver * d, const GNIO_Conn * conn, int tls, size_t * hook) {
  const GHSRV_ListenerRecord * l = d->config.listener;
  const unsigned char * alpn = NULL;
  size_t alpn_len = 0;
  if (tls && gnio_conn_tls_alpn(conn, &alpn, &alpn_len) != GTLS_OK) {
    alpn_len = 0;
  }
  return ghsrv_dispatch_choose(alpn, alpn_len,
      l != NULL ? l->protocols : GHSRV_PROTOCOL_HTTP1,
      l != NULL ? l->hooks : NULL, l != NULL ? l->hook_count : 0, hook);
}

// The handshake that early data came ahead of has completed: the clock runs
// again, the TLS record is made again from the whole handshake, and what was
// held is handed over.
static void end_early_window(GHSRV_Driver * d, GNIO_Conn * conn) {
  d->frozen_ms += real_ms(d) - d->window_start_ms;
  d->early_window = 0;
  GHSRV_TlsRecord * fresh = NULL;
  GHSRV_Result r = ghsrv_tls_record_create(conn, d->allocator, &fresh);
  if (r != GHSRV_OK) {
    if (r != GHSRV_ERR_OOM) {
      internal_error(d);
    }
    (void)gone(d, gnio_conn_close(conn,
                      r == GHSRV_ERR_OOM ? GNIO_END_OOM : GNIO_END_LOCAL));
    return;
  }
  ghsrv_tls_record_chain(fresh, d->tls);
  hold_tls(d, fresh);
  apply_stop(d);
  ghsrv_session_handshake_done(d->session, fresh);
  flush(d);
}

// What became of a TLS client's offer of early data, known once the handshake
// has completed; an offer already counted as accepted, by its first octets, is
// not counted again.
static void count_early_offer(const GHSRV_Driver * d, const GNIO_Conn * conn) {
  GTLS_EarlyStatus status = GTLS_EARLY_NONE;
  if (!gnio_conn_is_tls(conn) || d->early_counted) {
    return;
  }
  // A rejected offer answers with an error and the status set.
  (void)gnio_conn_tls_early_status(conn, &status);
  GCU_Atomic_Size * counter = status == GTLS_EARLY_ACCEPTED
      ? d->config.hooks.early_accepted
      : status == GTLS_EARLY_REJECTED ? d->config.hooks.early_rejected
                                      : NULL;
  if (counter != NULL) {
    (void)gcu_atomic_size_fetch_add(counter, 1);
  }
}

// Serves the connection with what ALPN chose.
static void on_open(GNIO_Conn * conn, void * ctx) {
  GHSRV_Driver * d = (GHSRV_Driver *)ctx;
  enter(d);
  d->conn = conn;
  count_early_offer(d, conn);
  if (d->early_window) {
    // Early data made the session already.
    if (d->session != NULL) {
      end_early_window(d, conn);
    }
    leave(d);
    return;
  }
  const GHSRV_ListenerRecord * l = d->config.listener;
  const int tls = gnio_conn_is_tls(conn);
  const unsigned protocols =
      l != NULL ? l->protocols : GHSRV_PROTOCOL_HTTP1;
  if (!tls && (protocols & GHSRV_PROTOCOL_HTTP2) != 0) {
    d->sniffing = 1;
    if ((protocols & GHSRV_PROTOCOL_HTTP1) != 0) {
      (void)start_session(d, conn, GHSRV_ENGINE_HTTP1);
    } else {
      await_preface(d, conn, d->timeouts.h1_idle_ms);
    }
    leave(d);
    return;
  }
  size_t hook = 0;
  switch (choose(d, conn, tls, &hook)) {
  case GHSRV_DISPATCH_H1:
    if (!tls || read_tls(d, conn)) {
      (void)start_session(d, conn, GHSRV_ENGINE_HTTP1);
    }
    break;
  case GHSRV_DISPATCH_HOOK:
    start_hook(d, conn, &l->hooks[hook]);
    break;
  case GHSRV_DISPATCH_H2:
    if (read_tls(d, conn)) {
      (void)start_session(d, conn, GHSRV_ENGINE_HTTP2);
    }
    break;
  case GHSRV_DISPATCH_CLOSE:
    close_unanswered(d, conn);
    break;
  case GHSRV_DISPATCH_UNREACHABLE:
  default:
    internal_error(d);
    (void)gone(d, gnio_conn_close(conn, GNIO_END_LOCAL));
    break;
  }
  leave(d);
}

// Early data: before `on_open`, and after it for what was received then and
// not read because reading was paused. Every byte of it is given on as early,
// or not at all.
static void on_early_data(
    GNIO_Conn * conn, void * ctx, const uint8_t * data, size_t len) {
  GHSRV_Driver * d = (GHSRV_Driver *)ctx;
  enter(d);
  // Counted by the first of them, so that a handshake that never completes,
  // whose requests may have run all the same, is counted too.
  if (!d->early_counted) {
    d->early_counted = 1;
    if (d->config.hooks.early_accepted != NULL) {
      (void)gcu_atomic_size_fetch_add(d->config.hooks.early_accepted, 1);
    }
  }
  if (d->is_hook) {
    if (d->hook.on_early_data != NULL) {
      d->hook.on_early_data(conn, d->hook_ctx, data, len);
    } else {
      // Through `on_data` the protocol would take them for ordinary bytes.
      (void)gone(d, gnio_conn_close(conn, GNIO_END_LOCAL));
    }
    leave(d);
    return;
  }
  if (d->session == NULL && !d->early_window && d->conn == NULL) {
    // The first of them, the handshake still running: the session is made
    // now. A listener accepts early data for HTTP alone.
    d->conn = conn;
    size_t hook = 0;
    const GHSRV_Dispatch chosen = choose(d, conn, 1, &hook);
    if (chosen != GHSRV_DISPATCH_H1 && chosen != GHSRV_DISPATCH_H2) {
      internal_error(d);
      (void)gone(d, gnio_conn_close(conn, GNIO_END_LOCAL));
    } else if (read_tls(d, conn)) {
      d->early_window = 1;
      d->window_start_ms = real_ms(d);
      (void)start_session(d, conn,
          chosen == GHSRV_DISPATCH_H2 ? GHSRV_ENGINE_HTTP2
                                      : GHSRV_ENGINE_HTTP1);
    }
  }
  if (d->session != NULL && !d->ended) {
    if (ghsrv_session_early_input(d->session, data, len) != GHSRV_OK) {
      (void)gone(d, gnio_conn_close(conn, GNIO_END_OOM));
    } else {
      flush(d);
    }
  }
  leave(d);
}

static void on_data(
    GNIO_Conn * conn, void * ctx, const uint8_t * data, size_t len) {
  GHSRV_Driver * d = (GHSRV_Driver *)ctx;
  if (d->is_hook) {
    enter(d);
    d->hook.on_data(conn, d->hook_ctx, data, len);
    leave(d);
    return;
  }
  if (d->session == NULL && !d->sniffing) {
    return;
  }
  enter(d);
  if (d->sniffing) {
    sniff(d, conn, data, len);
  } else {
    (void)feed(d, conn, data, len);
  }
  leave(d);
}

static void on_read_eof(GNIO_Conn * conn, void * ctx) {
  GHSRV_Driver * d = (GHSRV_Driver *)ctx;
  if (d->is_hook) {
    if (d->hook.on_read_eof != NULL) {
      enter(d);
      d->hook.on_read_eof(conn, d->hook_ctx);
      leave(d);
    }
    return;
  }
  if (d->session == NULL && !d->sniffing) {
    return;
  }
  enter(d);
  d->read_eof = 1;
  if (d->session == NULL) {
    d->sniffing = 0;
    close_unanswered(d, conn);
  } else if (!d->sniffing || catch_up(d, conn)) {
    (void)ghsrv_session_input_end(d->session);
    flush(d);
  }
  leave(d);
}

// The early notice that the peer closed its side while reading is paused.
// Nothing changes: a client may send several requests and close its side
// while it still reads every response (RFC 9112 section 9.3.2), and the
// held bytes, then the end of the stream, are delivered when reading
// resumes.
static void on_hangup(GNIO_Conn * conn, void * ctx, size_t held) {
  GHSRV_Driver * d = (GHSRV_Driver *)ctx;
  if (d->is_hook && d->hook.on_hangup != NULL) {
    enter(d);
    d->hook.on_hangup(conn, d->hook_ctx, held);
    leave(d);
  }
}

static void on_drain(GNIO_Conn * conn, void * ctx) {
  GHSRV_Driver * d = (GHSRV_Driver *)ctx;
  enter(d);
  if (d->is_hook) {
    if (d->hook.on_drain != NULL) {
      d->hook.on_drain(conn, d->hook_ctx);
    }
  } else {
    flush(d);
  }
  leave(d);
}

// What a hook's NULL `on_timeout` means, as `net` means it.
static GNIO_EndReason timeout_reason(GNIO_Timeout which) {
  switch (which) {
  case GNIO_TIMEOUT_DEADLINE:
    return GNIO_END_DEADLINE;
  case GNIO_TIMEOUT_WRITE_STALL:
    return GNIO_END_WRITE_STALL;
  case GNIO_TIMEOUT_WRITE_RATE:
    return GNIO_END_WRITE_RATE;
  case GNIO_TIMEOUT_READ_STALL:
    return GNIO_END_READ_STALL;
  case GNIO_TIMEOUT_READ_RATE:
  default:
    return GNIO_END_READ_RATE;
  }
}

static void on_timeout(GNIO_Conn * conn, void * ctx, GNIO_Timeout which) {
  GHSRV_Driver * d = (GHSRV_Driver *)ctx;
  enter(d);
  d->timer = which;
  if (d->is_hook && d->hook.on_timeout != NULL) {
    d->hook.on_timeout(conn, d->hook_ctx, which);
  } else if (!d->is_hook && which == GNIO_TIMEOUT_DEADLINE &&
      d->session != NULL) {
    d->ticks++;
    (void)ghsrv_session_tick(d->session);
    flush(d);
  } else {
    // A hook's timer it does not handle, or the tail of a staged close or a
    // cut-off response that the peer does not take.
    (void)gone(d, gnio_conn_close(conn, timeout_reason(which)));
  }
  // Its end is told once this has returned, when no timer is running.
  d->timed_out = gnio_conn_end_reason(conn) != GNIO_END_OPEN;
  leave(d);
}

// The server is stopping: the session ends an idle connection, answers a
// busy one with `Connection: close`, and by the drain deadline cancels
// what is left and closes hard.
static void on_stop(GNIO_Conn * conn, void * ctx) {
  GHSRV_Driver * d = (GHSRV_Driver *)ctx;
  if (d->is_hook) {
    if (d->hook.on_stop != NULL) {
      enter(d);
      d->hook.on_stop(conn, d->hook_ctx);
      leave(d);
    }
    return;
  }
  // Kept for a session not made yet, during a handshake.
  d->stopping = 1;
  d->stop_deadline_ms = d->config.hooks.drain_deadline != NULL
      ? d->config.hooks.drain_deadline(d->config.hooks.user)
      : real_ms(d);
  if (d->session == NULL) {
    if (d->sniffing) {
      enter(d);
      close_unanswered(d, conn);
      leave(d);
    }
    return;
  }
  enter(d);
  apply_stop(d);
  flush(d);
  leave(d);
}

static void on_end(GNIO_Conn * conn, void * ctx, GNIO_EndReason reason) {
  GHSRV_Driver * d = (GHSRV_Driver *)ctx;
  d->ended = 1;
  d->conn = NULL;
  enter(d);
  note_transport_end(d, conn, reason);
  const GHSRV_TimeoutKind fired = transport_timeout(d, reason);
  if (fired != 0 && d->config.hooks.counts != NULL) {
    ghsrv_counts_add(&d->config.hooks.counts->timeouts[fired], 1);
  }
  if (d->session != NULL && d->prefaced > 0) {
    // It ended within what might have been the preface, which the HTTP/1.1
    // session standing by was given the first octet of.
    served(d, GHSRV_SERVED_HTTP1);
  }
  if (d->is_hook && d->hook.on_end != NULL) {
    d->hook.on_end(conn, d->hook_ctx, reason);
  }
  leave(d);
}

// The TLS peer asked to renegotiate, which `tls` declined with a warning:
// HTTP/2 forbids it altogether and its connection ends; HTTP/1.1 goes on.
static void on_tls_renegotiation(GNIO_Conn * conn, void * ctx) {
  GHSRV_Driver * d = (GHSRV_Driver *)ctx;
  enter(d);
  if (d->is_hook) {
    if (d->hook.on_tls_renegotiation != NULL) {
      d->hook.on_tls_renegotiation(conn, d->hook_ctx);
    }
  } else if (d->session != NULL &&
      ghsrv_session_renegotiation(d->session) == GHSRV_OK) {
    flush(d);
  }
  leave(d);
}

// A post-handshake authentication has an outcome: the TLS record is made
// again, the session is told, and the octets it held are read (D-S7-12). The
// record the connection had is kept by the new one, for the requests that
// read it.
static void on_tls_client_auth(
    GNIO_Conn * conn, void * ctx, GTLS_ClientAuthStatus status) {
  GHSRV_Driver * d = (GHSRV_Driver *)ctx;
  if (d->is_hook || d->session == NULL || d->tls == NULL) {
    return;
  }
  enter(d);
  GHSRV_TlsRecord * fresh = NULL;
  if (status != GTLS_CLIENT_AUTH_REFUSED) {
    GHSRV_Result r = ghsrv_tls_record_create(conn, d->allocator, &fresh);
    if (r != GHSRV_OK) {
      if (r != GHSRV_ERR_OOM) {
        internal_error(d);
      }
      (void)gone(d, gnio_conn_close(conn,
                        r == GHSRV_ERR_OOM ? GNIO_END_OOM : GNIO_END_LOCAL));
      leave(d);
      return;
    }
    ghsrv_tls_record_chain(fresh, d->tls);
    hold_tls(d, fresh);
  }
  ghsrv_session_pha_done(d->session, status, fresh);
  flush(d);
  leave(d);
}

// ---- Making one -------------------------------------------------------------------

GHSRV_Result ghsrv_driver_create(const GHSRV_DriverConfig * config,
    GNIO_ConnHandler * out_handler, GHSRV_Driver ** out_driver) {
  if (config == NULL || out_handler == NULL || out_driver == NULL ||
      config->loop == NULL || config->clock == NULL ||
      config->handler == NULL) {
    return GHSRV_ERR_INVALID;
  }
  GHSRV_Limits limits;
  GHSRV_Timeouts timeouts;
  if (config->limits != NULL) {
    limits = *config->limits;
  } else {
    ghsrv_limits_default(&limits);
  }
  if (config->timeouts != NULL) {
    timeouts = *config->timeouts;
  } else {
    ghsrv_timeouts_default(&timeouts);
  }
  if (ghsrv_limits_validate(&limits) != GHSRV_OK ||
      ghsrv_timeouts_validate(&timeouts) != GHSRV_OK) {
    return GHSRV_ERR_INVALID;
  }
  const GHSRV_Allocator * a = config->allocator != NULL
      ? config->allocator
      : ghsrv_allocator_default();
  GHSRV_Driver * d = gcu_allocator_calloc(a, 1, sizeof *d);
  if (d == NULL) {
    return GHSRV_ERR_OOM;
  }
  d->config = *config;
  d->config.limits = NULL;
  d->config.timeouts = NULL;
  d->config.info = NULL;
  d->limits = limits;
  d->timeouts = timeouts;
  d->allocator = a;
  if (config->info != NULL) {
    d->has_addresses = 1;
    d->info = *config->info;
    d->info.settings = NULL; // the accept's alone
    const GHSRV_ListenerRecord * l = config->listener;
    d->from_proxy = l != NULL &&
        gnio_prefix_match(
            l->trust.proxies, l->trust.proxy_count, &d->info.socket_peer);
  }
  if (config->hooks.observer != NULL &&
      ghsrv_observed_open(config->hooks.observer, a, config->loop,
          config->info != NULL ? config->info->listener_name : NULL,
          &d->observed) != GHSRV_OK) {
    gcu_allocator_free(a, d);
    return GHSRV_ERR_OOM;
  }
  GNIO_ConnHandler h;
  memset(&h, 0, sizeof h);
  h.on_open = on_open;
  h.on_data = on_data;
  h.on_read_eof = on_read_eof;
  h.on_hangup = on_hangup;
  h.on_drain = on_drain;
  h.on_end = on_end;
  h.on_timeout = on_timeout;
  h.on_stop = on_stop;
  h.on_tls_renegotiation = on_tls_renegotiation;
  h.on_tls_client_auth = on_tls_client_auth;
  h.on_early_data = on_early_data;
  *out_handler = h;
  *out_driver = d;
  return GHSRV_OK;
}

void ghsrv_driver_discard(GHSRV_Driver * d) {
  if (d != NULL) {
    driver_free(d, 0);
  }
}
