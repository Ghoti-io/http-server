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

#include <ghoti.io/cutil/allocator.h>

#include <stddef.h>
#include <stdint.h>
#include <string.h>

// ---- Clocks and counts -----------------------------------------------------

static uint64_t clock_ms(void * user) {
  return gnio_clock_monotonic_ms(((GHSRV_Driver *)user)->config.clock);
}

static int64_t clock_unix(void * user) {
  return gnio_clock_unix_s(((GHSRV_Driver *)user)->config.clock);
}

static void internal_error(GHSRV_Driver * d) {
  if (d->config.hooks.internal_errors != NULL) {
    (void)gcu_atomic_size_fetch_add(d->config.hooks.internal_errors, 1);
  }
}

// ---- Lifetime ----------------------------------------------------------------

static void driver_free(GHSRV_Driver * d) {
  void (*ended)(void *) = d->config.hooks.ended;
  void * user = d->config.hooks.user;
  gcu_allocator_free(d->allocator, d);
  if (ended != NULL) {
    ended(user);
  }
}

static void enter(GHSRV_Driver * d) {
  d->depth++;
}

// Leaves a driver call; the outermost, once the connection has ended, ends
// the session and frees the driver. Nothing may touch @p d after this.
static void leave(GHSRV_Driver * d) {
  if (--d->depth > 0 || !d->ended) {
    return;
  }
  GHSRV_Session * s = d->session;
  d->session = NULL;
  ghsrv_session_destroy(s);
  driver_free(d);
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
// its way out, and closes in stages: half-close once that output is sent,
// then read and discard within the lingering close's bounds (RFC 9112
// section 9.6, RFC 9293 section 3.6).
static void close_in_stages(GHSRV_Driver * d) {
  GNIO_Conn * c = d->conn;
  const GHSRV_Timeouts * t = &d->timeouts;
  d->staged = 1;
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
    return;
  }
  if (ruled != GNIO_OK) {
    internal_error(d);
    (void)gone(d, gnio_conn_close(c, GNIO_END_LOCAL));
    return;
  }
  (void)gnio_conn_set_deadline(c, GNIO_NEVER);
  (void)gone(d, gnio_conn_close_staged(c, d->timeouts.linger_ms,
                    d->limits.linger_max_discard_bytes));
}

static void flush_once(GHSRV_Driver * d) {
  GHSRV_Session * s = d->session;
  GNIO_Conn * c = d->conn;
  if (d->ended || s == NULL || d->staged) {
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
  uint64_t at = ghsrv_session_next_deadline(s);
  (void)gnio_conn_set_deadline(c, at == GHSRV_DEADLINE_NONE ? GNIO_NEVER : at);
  // 4. The close state.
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
      close_in_stages(d);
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
  leave(d);
}

// ---- The connection's callbacks ---------------------------------------------------

static void on_open(GNIO_Conn * conn, void * ctx) {
  GHSRV_Driver * d = (GHSRV_Driver *)ctx;
  enter(d);
  d->conn = conn;
  GHSRV_SessionConfig sc;
  memset(&sc, 0, sizeof sc);
  sc.kind = GHSRV_ENGINE_HTTP1;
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
  sc.scheme = d->config.scheme;
  if (d->has_addresses) {
    sc.peer = &d->peer;
    sc.local = &d->local;
  }
  GHSRV_Result r = ghsrv_session_create(&sc, &d->session);
  if (r != GHSRV_OK) {
    d->session = NULL;
    if (r != GHSRV_ERR_OOM) {
      internal_error(d);
    }
    (void)gone(d, gnio_conn_close(conn,
                      r == GHSRV_ERR_OOM ? GNIO_END_OOM : GNIO_END_LOCAL));
  } else {
    flush(d);
  }
  leave(d);
}

static void on_data(
    GNIO_Conn * conn, void * ctx, const uint8_t * data, size_t len) {
  GHSRV_Driver * d = (GHSRV_Driver *)ctx;
  if (d->session == NULL) {
    return;
  }
  enter(d);
  if (ghsrv_session_input(d->session, data, len) != GHSRV_OK) {
    // Bytes that cannot be kept are bytes lost: the stream is unusable.
    (void)gone(d, gnio_conn_close(conn, GNIO_END_OOM));
  } else {
    flush(d);
  }
  leave(d);
}

static void on_read_eof(GNIO_Conn * conn, void * ctx) {
  (void)conn;
  GHSRV_Driver * d = (GHSRV_Driver *)ctx;
  if (d->session == NULL) {
    return;
  }
  enter(d);
  d->read_eof = 1;
  (void)ghsrv_session_input_end(d->session);
  flush(d);
  leave(d);
}

// The early notice that the peer closed its side while reading is paused.
// Nothing changes: a client may send several requests and close its side
// while it still reads every response (RFC 9112 section 9.3.2), and the
// held bytes, then the end of the stream, are delivered when reading
// resumes.
static void on_hangup(GNIO_Conn * conn, void * ctx, size_t held) {
  (void)conn;
  (void)ctx;
  (void)held;
}

static void on_drain(GNIO_Conn * conn, void * ctx) {
  (void)conn;
  GHSRV_Driver * d = (GHSRV_Driver *)ctx;
  enter(d);
  flush(d);
  leave(d);
}

static void on_timeout(GNIO_Conn * conn, void * ctx, GNIO_Timeout which) {
  GHSRV_Driver * d = (GHSRV_Driver *)ctx;
  enter(d);
  switch (which) {
  case GNIO_TIMEOUT_DEADLINE:
    if (d->session != NULL) {
      d->ticks++;
      (void)ghsrv_session_tick(d->session);
      flush(d);
    }
    break;
  case GNIO_TIMEOUT_WRITE_STALL:
    // The tail of a staged close that the peer does not take.
    (void)gone(d, gnio_conn_close(conn, GNIO_END_WRITE_STALL));
    break;
  case GNIO_TIMEOUT_WRITE_RATE:
    (void)gone(d, gnio_conn_close(conn, GNIO_END_WRITE_RATE));
    break;
  case GNIO_TIMEOUT_READ_STALL:
    (void)gone(d, gnio_conn_close(conn, GNIO_END_READ_STALL));
    break;
  case GNIO_TIMEOUT_READ_RATE:
  default:
    (void)gone(d, gnio_conn_close(conn, GNIO_END_READ_RATE));
    break;
  }
  leave(d);
}

// The server is stopping: the session ends an idle connection, answers a
// busy one with `Connection: close`, and by the drain deadline cancels
// what is left and closes hard.
static void on_stop(GNIO_Conn * conn, void * ctx) {
  (void)conn;
  GHSRV_Driver * d = (GHSRV_Driver *)ctx;
  if (d->session == NULL) {
    return;
  }
  enter(d);
  uint64_t deadline = d->config.hooks.drain_deadline != NULL
      ? d->config.hooks.drain_deadline(d->config.hooks.user)
      : clock_ms(d);
  if (ghsrv_session_shutdown(d->session, deadline) != GHSRV_OK) {
    internal_error(d);
  }
  flush(d);
  leave(d);
}

static void on_end(GNIO_Conn * conn, void * ctx, GNIO_EndReason reason) {
  (void)conn;
  (void)reason;
  GHSRV_Driver * d = (GHSRV_Driver *)ctx;
  d->ended = 1;
  d->conn = NULL;
  enter(d);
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
    d->peer = config->info->peer;
    d->local = config->info->local;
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
  *out_handler = h;
  *out_driver = d;
  return GHSRV_OK;
}

void ghsrv_driver_discard(GHSRV_Driver * d) {
  if (d != NULL) {
    driver_free(d);
  }
}
