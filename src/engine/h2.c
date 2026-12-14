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
 * The HTTP/2 server engine (RFC 9113).
 *
 * The protocol itself (frames, HPACK, stream states, flow-control accounting
 * and the counts of what a peer may send per interval) is the codec's
 * connection object. This file holds what a server decides around it: the
 * settings it offers, the clocks on everything the peer has begun and not
 * finished, and how the connection ends. The codec has no clock of its own,
 * so every call that takes the time tells it first.
 */

#include <ghoti.io/http-server/macros.h>

#include "engine_internal.h"
#include "../message/message_internal.h"

#include <ghoti.io/cutil/allocator.h>
#include <ghoti.io/http/h2conn.h>

#include <string.h>

/** The connection window offered at most: the codec returns credit as content
 *  is buffered, so a larger window buys no throughput a reader can use. */
#define H2_CONNECTION_WINDOW_MAX ((size_t)1 << 20)
/** The smallest connection window there is (RFC 9113 section 6.9.2). */
#define H2_CONNECTION_WINDOW_MIN ((size_t)65535)
/** What the codec may queue beyond GHSRV_Limits::output_max_bytes: room for a
 *  response head, and for the frames that answer the peer while content waits
 *  to be written. Past it the codec ends the connection, so it has to be well
 *  above anything an honest peer provokes. */
#define H2_OUTPUT_SLACK ((size_t)256 << 10)

typedef struct H2 {
  GHSRV_Engine * e;
  GHTTP_H2Conn * codec;
  int settings_seen; ///< The peer's preface and first SETTINGS are in.
  int settings_acked;
  int peer_eof;
  int close_pending; ///< A CLOSE event waits to be reported.
  int linger_running;
  uint64_t linger_start;
  size_t linger_discarded;
} H2;

static H2 * state_of(const GHSRV_Engine * e) {
  return e->state;
}

static uint64_t add_sat(uint64_t a, uint64_t b) {
  return a > UINT64_MAX - b ? UINT64_MAX : a + b;
}

static uint64_t min_u64(uint64_t a, uint64_t b) {
  return a < b ? a : b;
}

static void event_clear(GHSRV_EngineEvent * ev) {
  memset(ev, 0, sizeof *ev);
}

static int pop_event(H2 * h, GHSRV_EngineEvent * ev) {
  if (!h->close_pending) {
    return 0;
  }
  h->close_pending = 0;
  event_clear(ev);
  ev->type = GHSRV_ENGINE_EVENT_CLOSE;
  return 1;
}

static size_t output_waiting(const H2 * h) {
  return ghttp_h2_conn_output_size(h->codec);
}

// ---- Ending the connection --------------------------------------------------

static void close_now(H2 * h, GHSRV_EngineCloseState how) {
  GHSRV_EngineCloseState was = h->e->close_state;
  const int ended =
      was == GHSRV_ENGINE_CLOSED || was == GHSRV_ENGINE_ABORTED;
  if (!ended || how == GHSRV_ENGINE_ABORTED) {
    h->e->close_state = how;
  }
  if (how == GHSRV_ENGINE_ABORTED) {
    ghttp_h2_conn_output_consume(h->codec, output_waiting(h));
  }
  if (!ended) {
    h->linger_running = 0;
    h->close_pending = 1;
  }
}

static void linger_start_if_flushed(H2 * h) {
  if (h->e->close_state == GHSRV_ENGINE_WRITE_DONE && !h->linger_running &&
      output_waiting(h) == 0) {
    h->linger_running = 1;
    h->linger_start = h->e->now_ms;
  }
}

// Writes what is queued, then reads and discards before closing, so that the
// peer reads the GOAWAY rather than a reset (RFC 9113 section 5.4.1).
static void staged_close(H2 * h) {
  if (h->e->close_state != GHSRV_ENGINE_OPEN) {
    return;
  }
  h->e->close_state = GHSRV_ENGINE_WRITE_DONE;
  if (h->peer_eof) {
    close_now(h, GHSRV_ENGINE_CLOSED);
    return;
  }
  linger_start_if_flushed(h);
}

// A GOAWAY of the engine's own, and the connection's end.
static void end_connection(H2 * h, uint32_t code) {
  // A connection that has failed has already queued its GOAWAY, and a frame
  // the codec could not allocate is not sent: either way the connection ends.
  (void)ghttp_h2_conn_shutdown(h->codec, code, NULL, 0);
  staged_close(h);
}

// Whether the codec has ended the connection itself, its GOAWAY queued.
static int codec_failed(const H2 * h) {
  return ghttp_h2_conn_error(h->codec, NULL, NULL) != GHTTP_OK;
}

// ---- Timers -----------------------------------------------------------------

// The connection-level timers that are running, earliest first by the order
// they are listed in: the first that has passed acts.
typedef struct H2Timer {
  GHSRV_TimeoutKind kind;
  uint64_t deadline;
} H2Timer;

#define H2_CONNECTION_TIMERS 3

static size_t connection_timers(const H2 * h, H2Timer * out) {
  const GHSRV_Engine * e = h->e;
  const GHSRV_Timeouts * t = &e->timeouts;
  size_t n = 0;
  if (e->close_state == GHSRV_ENGINE_WRITE_DONE) {
    if (h->linger_running) {
      out[n].kind = GHSRV_TIMEOUT_LINGER;
      out[n++].deadline = add_sat(h->linger_start, t->linger_ms);
    }
    return n;
  }
  if (e->close_state != GHSRV_ENGINE_OPEN) {
    return n;
  }
  if (!h->settings_seen) {
    out[n].kind = GHSRV_TIMEOUT_H2_PREFACE;
    out[n++].deadline = add_sat(e->start_ms, t->h2_header_block_ms);
  }
  if (!h->settings_acked) {
    out[n].kind = GHSRV_TIMEOUT_H2_SETTINGS_ACK;
    out[n++].deadline = add_sat(e->start_ms, t->h2_settings_ack_ms);
  }
  return n;
}

// Acts on one timer that has passed; non-zero if one had.
static int run_timers(H2 * h, uint64_t now) {
  H2Timer timers[H2_CONNECTION_TIMERS];
  size_t n = connection_timers(h, timers);
  size_t due = n;
  for (size_t i = 0; i < n; i++) {
    if (timers[i].deadline <= now &&
        (due == n || timers[i].deadline < timers[due].deadline)) {
      due = i;
    }
  }
  if (due == n) {
    return 0;
  }
  GHSRV_ExchangeState state;
  memset(&state, 0, sizeof state);
  GHSRV_Outcome o;
  if (ghsrv_message_timeout_outcome(GHSRV_ROLE_SERVER, GHSRV_ENGINE_HTTP2,
          timers[due].kind, &state, &o) != GHSRV_OK) {
    h->e->internal_errors++;
    close_now(h, GHSRV_ENGINE_ABORTED);
    return 1;
  }
  if (o.action == GHSRV_OUTCOME_GOAWAY) {
    end_connection(h, o.code);
  } else {
    close_now(h, GHSRV_ENGINE_CLOSED);
  }
  return 1;
}

// Every call that takes the time tells the codec, which counts what the peer
// sends per interval.
static void tell_time(H2 * h, uint64_t now) {
  ghttp_h2_conn_tick(h->codec, now);
}

// ---- What the peer sends ----------------------------------------------------

static void on_codec_event(H2 * h, const GHTTP_H2Event * cev) {
  switch (cev->type) {
  case GHTTP_H2_EVENT_SETTINGS:
    h->settings_seen = 1;
    break;
  case GHTTP_H2_EVENT_SETTINGS_ACK:
    h->settings_acked = 1;
    break;
  case GHTTP_H2_EVENT_HEADERS:
    // Requests are not served yet; the code says none was processed (RFC
    // 9113 section 8.7). A failure here is the codec's, and seen below.
    (void)ghttp_h2_conn_refuse_stream(
        h->codec, cev->stream_id, GHTTP_H2_REFUSED_STREAM);
    break;
  case GHTTP_H2_EVENT_GOAWAY:
    // The peer opens no more streams, and none is open.
    end_connection(h, GHTTP_H2_NO_ERROR);
    break;
  default:
    break;
  }
}

static GHSRV_Result h2_feed(GHSRV_Engine * e, uint64_t now_ms,
    const uint8_t * data, size_t len, size_t * out_consumed,
    GHSRV_EngineEvent * ev) {
  H2 * h = state_of(e);
  *out_consumed = 0;
  event_clear(ev);
  tell_time(h, now_ms);
  if (pop_event(h, ev)) {
    return GHSRV_OK;
  }
  // A timer that has passed acts before the bytes are read.
  if (run_timers(h, now_ms) && pop_event(h, ev)) {
    return GHSRV_OK;
  }
  size_t used = 0;
  while (e->close_state == GHSRV_ENGINE_OPEN) {
    size_t n = 0;
    GHTTP_H2Event cev;
    GHTTP_Result r = ghttp_h2_conn_feed(h->codec,
        used < len ? data + used : NULL, len - used, &n, &cev);
    used += n;
    if (r != GHTTP_OK) {
      staged_close(h);
      break;
    }
    if (cev.type == GHTTP_H2_EVENT_NEED_MORE) {
      break;
    }
    on_codec_event(h, &cev);
    if (codec_failed(h)) {
      staged_close(h);
    }
    if (pop_event(h, ev)) {
      break;
    }
  }
  if (e->close_state == GHSRV_ENGINE_WRITE_DONE) {
    // The staged close reads and discards, up to its bound.
    size_t bound = e->limits.linger_max_discard_bytes;
    size_t room = bound - h->linger_discarded;
    size_t take = len - used < room ? len - used : room;
    h->linger_discarded += take;
    used += take;
    if (h->linger_discarded >= bound) {
      close_now(h, GHSRV_ENGINE_CLOSED);
    }
  }
  *out_consumed = used;
  if (ev->type == GHSRV_ENGINE_EVENT_NONE) {
    (void)pop_event(h, ev);
  }
  return GHSRV_OK;
}

static GHSRV_Result h2_finish(
    GHSRV_Engine * e, uint64_t now_ms, GHSRV_EngineEvent * ev) {
  H2 * h = state_of(e);
  event_clear(ev);
  tell_time(h, now_ms);
  if (pop_event(h, ev)) {
    return GHSRV_OK;
  }
  if (run_timers(h, now_ms) && pop_event(h, ev)) {
    return GHSRV_OK;
  }
  h->peer_eof = 1;
  if (e->close_state == GHSRV_ENGINE_OPEN) {
    if (ghttp_h2_conn_finish(h->codec) != GHTTP_OK) {
      // Cut off inside a frame or a header block: not a close (RFC 9113
      // section 5.4).
      close_now(h, GHSRV_ENGINE_ABORTED);
    } else {
      end_connection(h, GHTTP_H2_NO_ERROR);
    }
  } else if (e->close_state == GHSRV_ENGINE_WRITE_DONE) {
    close_now(h, GHSRV_ENGINE_CLOSED);
  }
  (void)pop_event(h, ev);
  return GHSRV_OK;
}

static int h2_wants_read(const GHSRV_Engine * e) {
  // Reading goes on whatever waits to be written: the peer's WINDOW_UPDATE
  // and RST_STREAM frames arrive behind anything it sends, and the codec
  // bounds what its frames can make the engine queue.
  return (e->close_state == GHSRV_ENGINE_OPEN ||
             e->close_state == GHSRV_ENGINE_WRITE_DONE) &&
      !state_of(e)->peer_eof;
}

// ---- Bytes out --------------------------------------------------------------

static const uint8_t * h2_output(const GHSRV_Engine * e, size_t * out_len) {
  const H2 * h = state_of(e);
  const uint8_t * out = ghttp_h2_conn_output(h->codec, out_len);
  return *out_len > 0 ? out : NULL;
}

static GHSRV_Result h2_output_consume(
    GHSRV_Engine * e, uint64_t now_ms, size_t n) {
  H2 * h = state_of(e);
  tell_time(h, now_ms);
  if (n > 0) {
    ghttp_h2_conn_output_consume(h->codec, n);
    linger_start_if_flushed(h);
  }
  return GHSRV_OK;
}

// ---- Time -------------------------------------------------------------------

static GHSRV_Result h2_tick(
    GHSRV_Engine * e, uint64_t now_ms, GHSRV_EngineEvent * ev) {
  H2 * h = state_of(e);
  event_clear(ev);
  tell_time(h, now_ms);
  if (pop_event(h, ev)) {
    return GHSRV_OK;
  }
  if (run_timers(h, now_ms)) {
    (void)pop_event(h, ev);
  }
  return GHSRV_OK;
}

static uint64_t h2_next_deadline(const GHSRV_Engine * e) {
  const H2 * h = state_of(e);
  if (h->close_pending) {
    return e->now_ms;
  }
  H2Timer timers[H2_CONNECTION_TIMERS];
  size_t n = connection_timers(h, timers);
  uint64_t d = GHSRV_DEADLINE_NONE;
  for (size_t i = 0; i < n; i++) {
    d = min_u64(d, timers[i].deadline);
  }
  return d;
}

// ---- Application calls ------------------------------------------------------

static GHSRV_Result h2_respond(GHSRV_Engine * e, uint64_t now_ms,
    uint64_t exchange, const GHSRV_ResponseHead * head, int end) {
  // No request has been reported, so no exchange is known.
  (void)e;
  (void)now_ms;
  (void)exchange;
  (void)head;
  (void)end;
  return GHSRV_ERR_INVALID;
}

static GHSRV_Result h2_request(GHSRV_Engine * e, uint64_t now_ms,
    const GHSRV_RequestHead * head, int end, uint64_t * out_exchange) {
  // Never reached: engine.c refuses the call from a server engine.
  (void)now_ms;
  (void)head;
  (void)end;
  (void)out_exchange;
  e->internal_errors++;
  return GHSRV_ERR_INVALID;
}

static GHSRV_Result h2_send_body(GHSRV_Engine * e, uint64_t now_ms,
    uint64_t exchange, const uint8_t * data, size_t len, int end,
    size_t * out_accepted) {
  (void)e;
  (void)now_ms;
  (void)exchange;
  (void)data;
  (void)len;
  (void)end;
  (void)out_accepted;
  return GHSRV_ERR_INVALID;
}

static GHSRV_Result h2_send_trailers(GHSRV_Engine * e, uint64_t now_ms,
    uint64_t exchange, const GHSRV_Field * fields, size_t field_count) {
  (void)e;
  (void)now_ms;
  (void)exchange;
  (void)fields;
  (void)field_count;
  return GHSRV_ERR_INVALID;
}

static GHSRV_Result h2_consume(
    GHSRV_Engine * e, uint64_t now_ms, uint64_t exchange, size_t n) {
  (void)e;
  (void)now_ms;
  (void)exchange;
  (void)n;
  return GHSRV_ERR_INVALID;
}

static GHSRV_Result h2_abort(
    GHSRV_Engine * e, uint64_t now_ms, uint64_t exchange) {
  (void)e;
  (void)now_ms;
  (void)exchange;
  return GHSRV_ERR_INVALID;
}

static GHSRV_Result h2_shutdown(
    GHSRV_Engine * e, uint64_t now_ms, uint64_t deadline_ms) {
  H2 * h = state_of(e);
  (void)deadline_ms;
  tell_time(h, now_ms);
  if (e->close_state == GHSRV_ENGINE_OPEN) {
    end_connection(h, GHTTP_H2_NO_ERROR);
  }
  return GHSRV_OK;
}

// ---- Life -------------------------------------------------------------------

static void codec_limits(const GHSRV_Engine * e, GHTTP_H2Limits * cl) {
  const GHSRV_Limits * l = &e->limits;
  ghttp_h2_limits_default(cl);
  // At most 2^31-1, which ghsrv_limits_validate holds it to.
  cl->max_concurrent_streams = (uint32_t)l->h2_max_dispatched_streams;
  cl->max_streams = (uint32_t)l->h2_max_dispatched_streams;
  cl->initial_window_size = l->h2_max_stream_buffered_bytes > INT32_MAX
      ? INT32_MAX
      : (uint32_t)l->h2_max_stream_buffered_bytes;
  size_t window = l->h2_max_connection_buffered_bytes;
  window = window < H2_CONNECTION_WINDOW_MIN ? H2_CONNECTION_WINDOW_MIN
      : window > H2_CONNECTION_WINDOW_MAX    ? H2_CONNECTION_WINDOW_MAX
                                             : window;
  cl->connection_window = (uint32_t)window;
  // The content cap is this library's, with its own status; the codec's is
  // left out of the way.
  cl->max_body_bytes = UINT64_MAX;
  cl->manual_flow_control = 1;
  size_t output = l->output_max_bytes > cl->max_buffered_bytes
      ? l->output_max_bytes
      : cl->max_buffered_bytes;
  cl->max_buffered_bytes = output > SIZE_MAX - H2_OUTPUT_SLACK
      ? SIZE_MAX
      : output + H2_OUTPUT_SLACK;
}

static GHSRV_Result h2_start(GHSRV_Engine * e) {
  H2 * h = gcu_allocator_calloc(e->allocator, 1, sizeof *h);
  if (h == NULL) {
    return GHSRV_ERR_OOM;
  }
  h->e = e;
  GHTTP_H2Limits cl;
  codec_limits(e, &cl);
  // The server's SETTINGS are queued here: they open its side of the
  // connection (RFC 9113 section 3.4).
  if (ghttp_h2_conn_create(e->allocator, GHTTP_H2_SERVER, &cl, &h->codec) !=
      GHTTP_OK) {
    gcu_allocator_free(e->allocator, h);
    return GHSRV_ERR_OOM;
  }
  ghttp_h2_conn_tick(h->codec, e->now_ms);
  e->state = h;
  return GHSRV_OK;
}

static void h2_stop(GHSRV_Engine * e) {
  H2 * h = state_of(e);
  if (h == NULL) {
    return;
  }
  ghttp_h2_conn_destroy(h->codec);
  gcu_allocator_free(e->allocator, h);
  e->state = NULL;
}

const GHSRV_EngineOps ghsrv_h2_server_ops = {
    .start = h2_start,
    .stop = h2_stop,
    .feed = h2_feed,
    .finish = h2_finish,
    .wants_read = h2_wants_read,
    .output = h2_output,
    .output_consume = h2_output_consume,
    .tick = h2_tick,
    .next_deadline = h2_next_deadline,
    .respond = h2_respond,
    .request = h2_request,
    .send_body = h2_send_body,
    .send_trailers = h2_send_trailers,
    .consume = h2_consume,
    .abort = h2_abort,
    .fail = h2_abort,
    .shutdown = h2_shutdown,
};
