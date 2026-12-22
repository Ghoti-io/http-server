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
 * The WebSocket engine; see ws_internal.h.
 */

#include <ghoti.io/http-server/macros.h>

#include "ws_internal.h"

#include "engine_internal.h"
#include "rate_internal.h"

#include <ghoti.io/cutil/allocator.h>
#include <ghoti.io/http/ws_frame.h>

#include <string.h>

/** The codec's own per-interval count renews this often (RFC 6455 has no figure; see GHTTP_WsLimits). */
#define CONTROL_INTERVAL_MS 10000u

struct GHSRV_Ws {
  const GHSRV_Allocator * a;
  GHTTP_WsConn * c;
  GHSRV_Timeouts t;
  size_t output_max;
  size_t buffered_max;    // the codec's queue bound
  size_t quantum;
  size_t max_message;
  int write_clocks;
  GHSRV_Engine * carrier; // NULL for none
  uint64_t now;

  GHSRV_WsPhase phase;

  // The delivery held, and the end.
  int held_set;
  int pump_after;         // a delivery was taken: more may be decodable with no octet
  GHSRV_WsEvent held;
  int close_event_seen;   // the peer's Close was delivered by the codec
  int final_pending;      // an end with no Close event: one is to be made
  uint16_t final_code;
  int final_delivered;
  uint16_t end_code;      // 0 until it has ended

  // The closing handshake.
  int close_marked;       // a Close has been queued
  int we_closed_first;
  uint64_t close_off;     // the output offset the Close ends at
  uint64_t out_consumed;  // octets consumed so far
  int close_timer_on;
  uint64_t close_at;
  int drain_on;
  uint64_t drain_at;
  GHSRV_TimeoutKind drain_as;

  // Clocks of a peer that is being listened to.
  int held_app;  // a message's reader has not returned: decode no further
  int frozen;             // a delivery is held: the peer's clocks stand still
  uint64_t ping_at;
  uint64_t idle_at;
  int fr_on;
  GHSRV_Rate fr;

  // Write clocks (HTTP/1.1).
  int wr_on;
  GHSRV_Rate wr;

  // Sending.
  int send_open;
  int send_binary;
  uint64_t send_total;
  GHTTP_WsUtf8 send_utf8;
};

static uint64_t min_u64(uint64_t a, uint64_t b) {
  return a < b ? a : b;
}

static size_t min_size(size_t a, size_t b) {
  return a < b ? a : b;
}

// ---- Creation ---------------------------------------------------------------

static void rearm_ping(GHSRV_Ws * ws, uint64_t now) {
  ws->ping_at = ghsrv_rate_add_sat(now, ws->t.ws_ping_interval_ms);
}

static void rearm_idle(GHSRV_Ws * ws, uint64_t now) {
  ws->idle_at = ghsrv_rate_add_sat(now, ws->t.ws_idle_ms);
}

static void arm_peer_clocks(GHSRV_Ws * ws, uint64_t now) {
  rearm_ping(ws, now);
  rearm_idle(ws, now);
}

GHSRV_Result ghsrv_ws_create(
    const GHSRV_WsParams * p, uint64_t now_ms, GHSRV_Ws ** out) {
  if (out) {
    *out = NULL;
  }
  if (!p || !out || !p->limits || !p->timeouts) {
    return GHSRV_ERR_INVALID;
  }
  if (p->role != GHSRV_ROLE_SERVER && p->role != GHSRV_ROLE_CLIENT) {
    return GHSRV_ERR_INVALID;
  }
  if (p->role != GHSRV_ROLE_SERVER) {
    return GHSRV_ERR_UNSUPPORTED;  // the client role is not provided
  }
  const GHSRV_Limits * l = p->limits;
  size_t msg = l->ws_max_message_bytes;
  size_t frame = l->ws_max_frame_payload;
  if (p->max_message_bytes != 0) {
    msg = min_size(msg, p->max_message_bytes);
  }
  if (p->max_frame_payload != 0) {
    frame = min_size(frame, p->max_frame_payload);
  }
  frame = min_size(frame, msg);
  // A part is never larger than the frame it is cut from (and the codec
  // takes no part above half the address space).
  size_t chunk = min_size(min_size(l->ws_stream_chunk_bytes, frame), (size_t)1 << 30);
  size_t quantum = min_size(frame, GHSRV_WS_SEND_QUANTUM_MAX);
  if (msg == 0 || frame == 0 || l->output_max_bytes == 0
      || (p->streaming && chunk < GHSRV_WS_STREAM_CHUNK_MIN)
      || l->ws_max_fragments == 0 || l->ws_max_control_per_interval == 0
      || l->output_max_bytes > SIZE_MAX / 4) {
    return GHSRV_ERR_INVALID;
  }
  const GHSRV_Allocator * a = p->allocator ? p->allocator : ghsrv_allocator_default();
  GHSRV_Ws * ws = gcu_allocator_malloc(a, sizeof(*ws));
  if (!ws) {
    return GHSRV_ERR_OOM;
  }
  memset(ws, 0, sizeof(*ws));
  ws->a = a;
  ws->t = *p->timeouts;
  ws->output_max = l->output_max_bytes;
  ws->quantum = quantum;
  // The data loop admits a frame while the queue is below the output bound, so
  // the codec must have room for one frame at its worst (compressed data can
  // grow) above that, and the margin past it belongs to the replies a peer
  // provokes and to the Close.
  ws->buffered_max = ws->output_max + GHSRV_WS_FRAME_WORST(quantum) + GHSRV_WS_CONTROL_SLACK;
  ws->max_message = msg;
  ws->write_clocks = p->write_clocks;
  ws->carrier = p->carrier;
  ws->now = now_ms;
  ws->phase = GHSRV_WS_OPEN;

  GHTTP_WsLimits cl;
  ghttp_ws_limits_default(&cl);
  cl.max_frame_payload = frame;
  cl.max_message_bytes = msg;
  cl.max_fragments = (uint32_t)(l->ws_max_fragments > UINT32_MAX ? UINT32_MAX : l->ws_max_fragments);
  cl.max_control_per_interval = (uint32_t)(l->ws_max_control_per_interval > UINT32_MAX
          ? UINT32_MAX : l->ws_max_control_per_interval);
  cl.interval_ms = CONTROL_INTERVAL_MS;
  cl.max_buffered_bytes = ws->buffered_max;
  cl.max_expansion_ratio = l->ws_max_expansion_ratio;
  GHTTP_Result r = ghttp_ws_conn_create(a, GHTTP_WS_SERVER, &cl, p->negotiated, &ws->c);
  if (r != GHTTP_OK) {
    gcu_allocator_free(a, ws);
    return r == GHTTP_ERR_OOM ? GHSRV_ERR_OOM : GHSRV_ERR_INVALID;
  }
  ghttp_ws_conn_tick(ws->c, now_ms);
  ghttp_ws_conn_set_compress_min(ws->c, p->compress_min_bytes);
  if (p->streaming && ghttp_ws_conn_set_streaming(ws->c, chunk) != GHTTP_OK) {
    ghttp_ws_conn_destroy(ws->c);
    gcu_allocator_free(a, ws);
    return GHSRV_ERR_INVALID;
  }
  ghttp_ws_utf8_init(&ws->send_utf8);
  ghsrv_rate_start(&ws->wr, now_ms, 0);
  arm_peer_clocks(ws, now_ms);
  *out = ws;
  return GHSRV_OK;
}

void ghsrv_ws_destroy(GHSRV_Ws * ws) {
  if (ws) {
    ghttp_ws_conn_destroy(ws->c);
    gcu_allocator_free(ws->a, ws);
  }
}

// ---- State ------------------------------------------------------------------

// Every call that carries the time: remember it, never going back, and renew the codec's count.
static void enter(GHSRV_Ws * ws, uint64_t now) {
  if (now > ws->now) {
    ws->now = now;
  }
  ghttp_ws_conn_tick(ws->c, ws->now);
}

static size_t out_size(const GHSRV_Ws * ws) {
  return ws->phase == GHSRV_WS_ABORTED ? 0 : ghttp_ws_conn_output_size(ws->c);
}

// Whether the connection ends with this WebSocket, and is to be told why.
static int carries_the_connection(const GHSRV_Ws * ws) {
  return ws->carrier != NULL && ws->write_clocks;
}

static void timeout_fired(GHSRV_Ws * ws, GHSRV_TimeoutKind which) {
  if (ws->carrier == NULL) {
    return;
  }
  ghsrv_engine_count_timeout(ws->carrier, which);
  // A Ping that was due ends nothing.
  if (which != GHSRV_TIMEOUT_WS_PING && carries_the_connection(ws)) {
    ghsrv_engine_note_timeout(ws->carrier, which);
  }
}

static void end_event(GHSRV_Ws * ws, uint16_t code) {
  if (ws->end_code == 0) {
    ws->end_code = code;
  }
  if (!ws->close_event_seen && !ws->final_pending) {
    ws->final_pending = 1;
    ws->final_code = code;
  }
}

static void abort_ws(GHSRV_Ws * ws) {
  if (ws->phase == GHSRV_WS_ABORTED) {
    return;
  }
  ws->phase = GHSRV_WS_ABORTED;
  ws->close_timer_on = 0;
  ws->fr_on = 0;
  ws->wr_on = 0;
  ws->drain_on = 0;
  // A Close held for delivery is clean only if this end's answer left.
  if (ws->held_set && ws->held.type == GHSRV_WS_EV_CLOSE &&
      ws->out_consumed < ws->close_off) {
    ws->held.clean = 0;
  }
  end_event(ws, 1006);
}

// The output has started to wait: the write clocks run from now.
static void output_may_have_started(GHSRV_Ws * ws) {
  if (ws->write_clocks && !ws->wr_on && out_size(ws) > 0) {
    // Each time output begins to wait the first window opens after the grace
    // period, as for each response of the HTTP/1.1 engine.
    ghsrv_rate_set_grace(&ws->wr, ws->now, ws->t.write_rate_grace_ms);
    ghsrv_rate_open_window(&ws->wr, ws->now);
    ws->wr_on = 1;
  }
}

// The codec failed: its Close is queued; the end is what it says.
static void codec_failed(GHSRV_Ws * ws) {
  uint16_t code = 0;
  const char * why = NULL;
  const GHTTP_Result r = ghttp_ws_conn_error(ws->c, &code, &why);
  if (ws->phase < GHSRV_WS_DONE) {
    ws->phase = GHSRV_WS_DONE;
    ws->fr_on = 0;
    ws->close_timer_on = 0;
    if (carries_the_connection(ws)) {
      if (r == GHTTP_ERR_OOM) {
        ghsrv_engine_note_end(ws->carrier, GHSRV_CONNECTION_OUT_OF_MEMORY);
      } else if (code == GHTTP_WS_CLOSE_MESSAGE_TOO_BIG) {
        ghsrv_engine_note_limit(ws->carrier, GHSRV_LIMIT_WS_SIZE);
      } else if (code == GHTTP_WS_CLOSE_POLICY_VIOLATION) {
        ghsrv_engine_note_limit(ws->carrier, GHSRV_LIMIT_WS_CALM);
      } else if (code == GHTTP_WS_CLOSE_INTERNAL_ERROR) {
        ghsrv_engine_note_end(ws->carrier, GHSRV_CONNECTION_INTERNAL);
      } else {
        ghsrv_engine_note_end(ws->carrier, GHSRV_CONNECTION_CODEC_ERROR);
      }
    }
  }
  end_event(ws, code ? code : 1011);
}

// This end has sent its Close and awaits the peer's: the application has said
// it is finished (RFC 6455 section 7.1.1), so messages that were already on
// their way are not delivered. Holding one would stop the reading of the
// Close that is awaited, and the close timer would run out against a silence
// this end caused.
static int discarding(const GHSRV_Ws * ws) {
  return ws->close_marked && ws->we_closed_first && ws->phase == GHSRV_WS_CLOSING;
}

// What the codec has done since the last call that may have done it: queued a
// Close, finished the handshake, failed.
static void sync(GHSRV_Ws * ws) {
  if (ws->phase == GHSRV_WS_ABORTED) {
    return;
  }
  GHTTP_WsState st = ghttp_ws_conn_state(ws->c);
  if (st == GHTTP_WS_STATE_FAILED) {
    codec_failed(ws);
  } else if (st != GHTTP_WS_STATE_OPEN && !ws->close_marked) {
    ws->close_marked = 1;
    ws->close_off = ws->out_consumed + ghttp_ws_conn_output_size(ws->c);
    ws->we_closed_first = st == GHTTP_WS_STATE_CLOSING;
    if (st == GHTTP_WS_STATE_CLOSED && ws->phase < GHSRV_WS_DONE) {
      ws->phase = GHSRV_WS_DONE;
      ws->fr_on = 0;
    } else if (ws->phase < GHSRV_WS_CLOSING) {
      ws->phase = GHSRV_WS_CLOSING;
    }
    // The close timer must not run against a hold of this end's own.
    if (discarding(ws) && ws->held_app) {
      ws->held_app = 0;
      ws->frozen = 0;
      if (ws->fr_on) {
        ghsrv_rate_restart(&ws->fr, ws->now);
      }
      ws->pump_after = 1;
    }
    if (discarding(ws) && ws->held_set && ws->held.type == GHSRV_WS_EV_MESSAGE) {
      ws->held_set = 0;
      ws->frozen = 0;
      if (ws->fr_on) {
        ghsrv_rate_restart(&ws->fr, ws->now);
      }
      ws->pump_after = 1;  // the peer's Close may be in the octets already given
    }
  } else if (st == GHTTP_WS_STATE_CLOSED && ws->phase < GHSRV_WS_DONE) {
    ws->phase = GHSRV_WS_DONE;
    ws->fr_on = 0;
    ws->close_timer_on = 0;
  }
  output_may_have_started(ws);
}

static GHSRV_Result from_codec(GHTTP_Result r) {
  switch (r) {
    case GHTTP_OK: return GHSRV_OK;
    case GHTTP_ERR_LIMIT: return GHSRV_ERR_LIMIT;
    case GHTTP_ERR_OOM: return GHSRV_ERR_OOM;
    case GHTTP_ERR_IO: return GHSRV_ERR_IO;
    case GHTTP_ERR_INVALID: return GHSRV_ERR_INVALID;
    default: return GHSRV_ERR_INTERNAL;
  }
}

// ---- Receiving --------------------------------------------------------------

static void freeze(GHSRV_Ws * ws) {
  ws->frozen = 1;
}

static void unfreeze(GHSRV_Ws * ws, uint64_t now) {
  if (!ws->frozen) {
    return;
  }
  ws->frozen = 0;
  arm_peer_clocks(ws, now);
  if (ws->fr_on) {
    ghsrv_rate_restart(&ws->fr, now);
  }
}

static void hold(GHSRV_Ws * ws, const GHTTP_WsEvent * ev) {
  GHSRV_WsEvent * h = &ws->held;
  memset(h, 0, sizeof(*h));
  if (ev->type == GHTTP_WS_EVENT_CLOSE) {
    h->type = GHSRV_WS_EV_CLOSE;
    h->code = ev->code;
    h->clean = 1;
    ws->close_event_seen = 1;
    if (ws->end_code == 0) {
      ws->end_code = ev->code;
    }
  } else {
    h->type = GHSRV_WS_EV_MESSAGE;
    h->binary = ev->type == GHTTP_WS_EVENT_BINARY;
    h->more = ev->more;
    h->fragments = ev->fragments;
    h->compressed = ev->compressed;
  }
  h->data = ev->data;
  h->len = ev->data_len;
  ws->held_set = 1;
  freeze(ws);
}

// Octets of the peer's frames were consumed: the frame clock and the quiet clocks.
static void frames_progress(GHSRV_Ws * ws, int was_in, size_t n) {
  int now_in = ghttp_ws_conn_in_frame(ws->c);
  if (n > 0 && !was_in) {
    // A frame began in this call.
    ghsrv_rate_start(&ws->fr, ws->now, ws->t.body_rate_grace_ms);
    ws->fr_on = 1;
    ghsrv_rate_progress(&ws->fr, ws->now, n);
  } else if (n > 0 && ws->fr_on) {
    ghsrv_rate_roll(&ws->fr, ws->now, ws->t.body_rate_window_ms, ws->t.body_min_bytes_per_second);
    ghsrv_rate_progress(&ws->fr, ws->now, n);
  }
  if (n > 0 && !now_in) {
    // The last octet taken ended a frame: the peer has spoken.
    ws->fr_on = 0;
    rearm_ping(ws, ws->now);
    rearm_idle(ws, ws->now);
  }
  if (!now_in) {
    ws->fr_on = 0;
  }
}

static void run_timers(GHSRV_Ws * ws);

static void feed_inner(GHSRV_Ws * ws, const uint8_t * data, size_t len, size_t * consumed) {
  *consumed = 0;
  ws->pump_after = 0;
  while (!ws->held_set && !ws->held_app && ws->phase < GHSRV_WS_DONE) {
    GHTTP_WsEvent ev;
    size_t used = 0;
    int was_in = ghttp_ws_conn_in_frame(ws->c);
    GHTTP_Result r = ghttp_ws_conn_feed(ws->c, data + *consumed, len - *consumed, &used, &ev);
    *consumed += used;
    if (r != GHTTP_OK) {
      sync(ws);
      codec_failed(ws);
      return;
    }
    frames_progress(ws, was_in, used);
    sync(ws);
    if (ev.type == GHTTP_WS_EVENT_NEED_MORE) {
      return;
    }
    if ((ev.type == GHTTP_WS_EVENT_TEXT || ev.type == GHTTP_WS_EVENT_BINARY) && discarding(ws)) {
      continue;
    }
    if (ev.type == GHTTP_WS_EVENT_TEXT || ev.type == GHTTP_WS_EVENT_BINARY
        || ev.type == GHTTP_WS_EVENT_CLOSE) {
      hold(ws, &ev);
      if (ev.type == GHTTP_WS_EVENT_CLOSE) {
        sync(ws);
      }
      return;
    }
    // A Ping (its Pong is queued) or a Pong: the peer's, and nobody's delivery.
  }
}

GHSRV_Result ghsrv_ws_feed(GHSRV_Ws * ws, uint64_t now_ms, const uint8_t * data,
    size_t len, size_t * consumed) {
  if (consumed) {
    *consumed = 0;
  }
  if (!ws || !consumed || (!data && len > 0)) {
    return GHSRV_ERR_INVALID;
  }
  enter(ws, now_ms);
  run_timers(ws);
  feed_inner(ws, data ? data : (const uint8_t *)"", len, consumed);
  return GHSRV_OK;
}

int ghsrv_ws_wants_read(const GHSRV_Ws * ws) {
  return ws && !ws->held_set && !ws->held_app && ws->phase < GHSRV_WS_DONE;
}

int ghsrv_ws_pending(const GHSRV_Ws * ws) {
  return ws && ws->pump_after && !ws->held_set && !ws->held_app &&
      ws->phase < GHSRV_WS_DONE;
}

int ghsrv_ws_has_delivery(const GHSRV_Ws * ws) {
  return ws && (ws->held_set || (ws->final_pending && !ws->final_delivered));
}

int ghsrv_ws_take(GHSRV_Ws * ws, uint64_t now_ms, GHSRV_WsEvent * event) {
  if (!event) {
    return 0;
  }
  memset(event, 0, sizeof(*event));
  if (!ws) {
    return 0;
  }
  enter(ws, now_ms);
  if (ws->held_set) {
    *event = ws->held;
    ws->held_set = 0;
    if (event->type == GHSRV_WS_EV_CLOSE) {
      ws->final_delivered = 1;
    }
    unfreeze(ws, ws->now);
    // The next delivery may be ready without another octet (a frame's end, a
    // part). It is not decoded here: the data just given is the codec's, valid
    // until the next feed, and the caller is not done with it.
    ws->pump_after = event->type == GHSRV_WS_EV_MESSAGE;
    return 1;
  }
  if (ws->final_pending && !ws->final_delivered) {
    ws->final_delivered = 1;
    event->type = GHSRV_WS_EV_CLOSE;
    event->code = ws->final_code;
    event->data = (const uint8_t *)"";
    return 1;
  }
  return 0;
}

void ghsrv_ws_hold(GHSRV_Ws * ws) {
  if (ws && ws->phase == GHSRV_WS_OPEN) {
    ws->held_app = 1;
    freeze(ws);
  }
}

int ghsrv_ws_waiting(const GHSRV_Ws * ws) {
  return ws && ws->frozen && ws->phase == GHSRV_WS_OPEN;
}

void ghsrv_ws_release(GHSRV_Ws * ws, uint64_t now_ms) {
  if (ws && ws->held_app) {
    enter(ws, now_ms);
    ws->held_app = 0;
    unfreeze(ws, ws->now);
    ws->pump_after = 1;
  }
}

// ---- Output -----------------------------------------------------------------

const uint8_t * ghsrv_ws_output(const GHSRV_Ws * ws, size_t * len) {
  if (!ws || !len) {
    return NULL;
  }
  if (ws->phase == GHSRV_WS_ABORTED) {
    *len = 0;
    return NULL;
  }
  return ghttp_ws_conn_output(ws->c, len);
}

size_t ghsrv_ws_output_size(const GHSRV_Ws * ws) {
  return ws ? out_size(ws) : 0;
}

static void roll_write(GHSRV_Ws * ws, uint64_t now) {
  if (ws->write_clocks && ws->wr_on && !ws->wr.failed) {
    ghsrv_rate_roll(&ws->wr, now, ws->t.write_rate_window_ms,
        ws->t.write_min_bytes_per_second);
  }
}

GHSRV_Result ghsrv_ws_output_consume(GHSRV_Ws * ws, uint64_t now_ms, size_t n) {
  if (!ws) {
    return GHSRV_ERR_INVALID;
  }
  enter(ws, now_ms);
  if (n > out_size(ws)) {
    return GHSRV_ERR_INVALID;
  }
  if (n == 0) {
    return GHSRV_OK;
  }
  roll_write(ws, ws->now);
  if (ws->wr_on) {
    ghsrv_rate_progress(&ws->wr, ws->now, n);
  }
  ghttp_ws_conn_output_consume(ws->c, n);
  ws->out_consumed += n;
  if (ghttp_ws_conn_output_size(ws->c) == 0) {
    ws->wr_on = 0;
  }
  // The peer owes an answer to a Close from the moment ours has left.
  if (ws->close_marked && ws->we_closed_first && !ws->close_timer_on
      && ws->phase == GHSRV_WS_CLOSING && ws->out_consumed >= ws->close_off) {
    ws->close_timer_on = 1;
    ws->close_at = ghsrv_rate_add_sat(ws->now, ws->t.ws_close_ms);
  }
  return GHSRV_OK;
}

// ---- Sending ----------------------------------------------------------------

int ghsrv_ws_room(const GHSRV_Ws * ws) {
  return ws && ws->phase < GHSRV_WS_ABORTED
      && ghttp_ws_conn_output_size(ws->c) < ws->output_max;
}

// A codec call returned @p r: if it left the connection failed, that is the end.
static GHSRV_Result after_send(GHSRV_Ws * ws, GHTTP_Result r) {
  sync(ws);
  return from_codec(r);
}

GHSRV_Result ghsrv_ws_engine_send(GHSRV_Ws * ws, uint64_t now_ms, int binary,
    const uint8_t * data, size_t len, int end, size_t * accepted) {
  if (accepted) {
    *accepted = 0;
  }
  if (!ws || !accepted || (!data && len > 0)) {
    return GHSRV_ERR_INVALID;
  }
  enter(ws, now_ms);
  binary = binary != 0;
  end = end != 0;
  if (ws->phase == GHSRV_WS_ABORTED || ws->final_pending || ws->final_delivered) {
    return GHSRV_ERR_CANCELLED;
  }
  if (ws->phase != GHSRV_WS_OPEN || ghttp_ws_conn_state(ws->c) != GHTTP_WS_STATE_OPEN) {
    return GHSRV_ERR_INVALID;
  }
  if (ws->send_open && ws->send_binary != binary) {
    return GHSRV_ERR_INVALID;
  }
  if (len == 0 && !end) {
    return GHSRV_OK;
  }
  if (!ws->send_open) {
    ws->send_total = 0;
    ghttp_ws_utf8_init(&ws->send_utf8);
  }
  if (len > ws->max_message || ws->send_total > ws->max_message - len) {
    return GHSRV_ERR_LIMIT;
  }
  if (!binary) {
    // The whole call before any of it: nothing is queued from text that is not UTF-8.
    GHTTP_WsUtf8 v = ws->send_utf8;
    if (len > 0 && ghttp_ws_utf8_feed(&v, data, len) != GHTTP_OK) {
      return GHSRV_ERR_INVALID;
    }
    if (end && !ghttp_ws_utf8_complete(&v)) {
      return GHSRV_ERR_INVALID;
    }
  }
  GHTTP_WsMessageType type = binary ? GHTTP_WS_MESSAGE_BINARY : GHTTP_WS_MESSAGE_TEXT;
  size_t off = 0;
  GHSRV_Result result = GHSRV_OK;
  for (;;) {
    if (ghttp_ws_conn_output_size(ws->c) >= ws->output_max) {
      break;
    }
    size_t n = min_size(len - off, ws->quantum);
    int last = off + n == len;
    int fin = last && end;
    GHTTP_Result r;
    if (!ws->send_open && fin) {
      r = ghttp_ws_conn_send_message(ws->c, type, data + off, n);
    } else {
      r = ghttp_ws_conn_send_fragment(ws->c, type, data + off, n, fin);
    }
    if (r != GHTTP_OK) {
      result = after_send(ws, r);
      break;
    }
    if (!binary && n > 0) {
      (void)ghttp_ws_utf8_feed(&ws->send_utf8, data + off, n);
    }
    ws->send_total += n;
    ws->send_open = !fin;
    ws->send_binary = binary;
    off += n;
    *accepted = off;
    if (fin) {
      ghttp_ws_utf8_init(&ws->send_utf8);
    }
    if (last) {
      break;
    }
  }
  sync(ws);
  return result;
}

// A Ping is queued only while the margin keeps room for the Pong a peer's Ping
// provokes and for the Close, which cannot be refused.
static int ping_room(const GHSRV_Ws * ws, size_t len) {
  size_t have = ghttp_ws_conn_output_size(ws->c);
  size_t reserve = 2 * GHSRV_WS_CONTROL_MAX;
  return have + 2 + len + reserve <= ws->buffered_max;
}

GHSRV_Result ghsrv_ws_engine_ping(
    GHSRV_Ws * ws, uint64_t now_ms, const uint8_t * data, size_t len) {
  if (!ws || (!data && len > 0)) {
    return GHSRV_ERR_INVALID;
  }
  enter(ws, now_ms);
  if (ws->phase == GHSRV_WS_ABORTED || ws->final_pending || ws->final_delivered) {
    return GHSRV_ERR_CANCELLED;
  }
  if (len > GHTTP_WS_MAX_CONTROL_PAYLOAD) {
    return GHSRV_ERR_INVALID;
  }
  if (!ping_room(ws, len)) {
    return GHSRV_ERR_LIMIT;
  }
  return after_send(ws, ghttp_ws_conn_send_ping(ws->c, data, len));
}

GHSRV_Result ghsrv_ws_engine_close(GHSRV_Ws * ws, uint64_t now_ms, uint16_t code,
    const uint8_t * reason, size_t reason_len) {
  if (!ws || (!reason && reason_len > 0)) {
    return GHSRV_ERR_INVALID;
  }
  enter(ws, now_ms);
  if (ws->phase == GHSRV_WS_ABORTED || ws->final_pending || ws->final_delivered) {
    return GHSRV_ERR_CANCELLED;
  }
  GHSRV_Result r = after_send(ws, ghttp_ws_conn_close(ws->c, code, reason, reason_len));
  return r;
}

// ---- Clocks -----------------------------------------------------------------

// Close with a code of our own: the same as the application's, from a clock.
static void close_for(GHSRV_Ws * ws, uint16_t code, const char * reason) {
  if (ws->phase == GHSRV_WS_OPEN && ghttp_ws_conn_state(ws->c) == GHTTP_WS_STATE_OPEN
      && ghttp_ws_conn_close(ws->c, code, reason, strlen(reason)) == GHTTP_OK) {
    sync(ws);
  } else {
    // A Close that cannot be queued leaves nothing to wait for.
    abort_ws(ws);
  }
}

static int peer_clocks_run(const GHSRV_Ws * ws) {
  return !ws->frozen && ws->phase == GHSRV_WS_OPEN;
}

static void run_timers(GHSRV_Ws * ws) {
  uint64_t now = ws->now;
  // Output the peer does not take.
  if (ws->write_clocks && ws->wr_on && out_size(ws) > 0 && ws->phase != GHSRV_WS_ABORTED) {
    roll_write(ws, now);
    if (ws->wr.failed || now >= ghsrv_rate_stall_at(&ws->wr, ws->t.write_stall_ms)) {
      timeout_fired(ws, GHSRV_TIMEOUT_WRITE_PROGRESS);
      abort_ws(ws);
    }
  }
  if (ws->phase == GHSRV_WS_ABORTED) {
    return;
  }
  if (ws->drain_on && now >= ws->drain_at) {
    timeout_fired(ws, ws->drain_as);
    abort_ws(ws);
    return;
  }
  if (ws->close_timer_on && ws->phase == GHSRV_WS_CLOSING && now >= ws->close_at) {
    timeout_fired(ws, GHSRV_TIMEOUT_WS_CLOSE);
    abort_ws(ws);
    return;
  }
  // A frame that is taking too long.
  if (ws->fr_on && !ws->frozen && ws->phase < GHSRV_WS_DONE) {
    ghsrv_rate_roll(&ws->fr, now, ws->t.body_rate_window_ms, ws->t.body_min_bytes_per_second);
    if (ws->fr.failed || now >= ghsrv_rate_stall_at(&ws->fr, ws->t.body_stall_ms)) {
      ws->fr_on = 0;
      timeout_fired(ws, GHSRV_TIMEOUT_BODY_PROGRESS);
      close_for(ws, 1008, "too slow");
      if (ws->phase == GHSRV_WS_ABORTED) {
        return;
      }
    }
  }
  if (peer_clocks_run(ws) && !ws->fr_on) {
    if (now >= ws->idle_at) {
      timeout_fired(ws, GHSRV_TIMEOUT_WS_IDLE);
      close_for(ws, 1000, "idle");
    }
    // Each clock that has run out changes state or moves its own time, so a
    // deadline is never left in the past.
    if (peer_clocks_run(ws) && now >= ws->ping_at) {
      timeout_fired(ws, GHSRV_TIMEOUT_WS_PING);
      if (ping_room(ws, 0)) {
        (void)ghttp_ws_conn_send_ping(ws->c, NULL, 0);
        sync(ws);
      }
      ws->ping_at = ghsrv_rate_add_sat(ws->ping_at, ws->t.ws_ping_interval_ms);
      if (ws->ping_at <= now) {
        ws->ping_at = ghsrv_rate_add_sat(now, ws->t.ws_ping_interval_ms);
      }
    }
  }
  output_may_have_started(ws);
}

void ghsrv_ws_tick(GHSRV_Ws * ws, uint64_t now_ms) {
  if (!ws) {
    return;
  }
  enter(ws, now_ms);
  run_timers(ws);
}

uint64_t ghsrv_ws_next_deadline(const GHSRV_Ws * ws) {
  if (!ws || ws->phase == GHSRV_WS_ABORTED) {
    return GHSRV_DEADLINE_NONE;
  }
  uint64_t d = GHSRV_DEADLINE_NONE;
  if (ws->write_clocks && ws->wr_on && ghttp_ws_conn_output_size(ws->c) > 0) {
    d = ws->wr.failed ? ws->now
                      : min_u64(ghsrv_rate_stall_at(&ws->wr, ws->t.write_stall_ms),
                            ghsrv_rate_window_end(&ws->wr, ws->t.write_rate_window_ms));
  }
  if (ws->drain_on) {
    d = min_u64(d, ws->drain_at);
  }
  if (ws->close_timer_on && ws->phase == GHSRV_WS_CLOSING) {
    d = min_u64(d, ws->close_at);
  }
  if (ws->fr_on && !ws->frozen && ws->phase < GHSRV_WS_DONE) {
    d = min_u64(d, ws->fr.failed ? ws->now
                                 : min_u64(ghsrv_rate_stall_at(&ws->fr, ws->t.body_stall_ms),
                                       ghsrv_rate_window_end(&ws->fr, ws->t.body_rate_window_ms)));
  }
  if (peer_clocks_run(ws) && !ws->fr_on) {
    d = min_u64(d, min_u64(ws->idle_at, ws->ping_at));
  }
  return d;
}

// ---- Ends -------------------------------------------------------------------

void ghsrv_ws_shutdown(GHSRV_Ws * ws, uint64_t now_ms, uint64_t deadline_ms) {
  ghsrv_ws_shutdown_as(ws, now_ms, deadline_ms, GHSRV_TIMEOUT_DRAIN);
}

void ghsrv_ws_shutdown_as(GHSRV_Ws * ws, uint64_t now_ms, uint64_t deadline_ms,
    GHSRV_TimeoutKind which) {
  if (!ws) {
    return;
  }
  enter(ws, now_ms);
  if (ws->phase == GHSRV_WS_ABORTED) {
    return;
  }
  if (!ws->drain_on || deadline_ms < ws->drain_at) {
    ws->drain_on = 1;
    ws->drain_at = deadline_ms;
    ws->drain_as = which;
  }
  if (ws->phase == GHSRV_WS_OPEN) {
    close_for(ws, 1001, "going away");
  }
  run_timers(ws);
}

void ghsrv_ws_abort(GHSRV_Ws * ws, uint64_t now_ms) {
  if (ws) {
    enter(ws, now_ms);
    abort_ws(ws);
  }
}

void ghsrv_ws_input_ended(GHSRV_Ws * ws, uint64_t now_ms) {
  if (!ws) {
    return;
  }
  enter(ws, now_ms);
  if (ws->phase != GHSRV_WS_DONE) {
    if (ws->phase != GHSRV_WS_ABORTED && carries_the_connection(ws)) {
      ghsrv_engine_note_end(ws->carrier, GHSRV_CONNECTION_PEER_CLOSED);
    }
    abort_ws(ws);
  }
}

void ghsrv_ws_peer_half_closed(GHSRV_Ws * ws, uint64_t now_ms) {
  if (!ws) {
    return;
  }
  enter(ws, now_ms);
  if (ws->phase < GHSRV_WS_DONE) {
    ws->phase = GHSRV_WS_DONE;
    ws->fr_on = 0;
    ws->close_timer_on = 0;
    end_event(ws, 1006);
  }
}

void ghsrv_ws_out_of_memory(GHSRV_Ws * ws, uint64_t now_ms) {
  if (!ws) {
    return;
  }
  enter(ws, now_ms);
  if (ws->phase < GHSRV_WS_DONE && carries_the_connection(ws)) {
    ghsrv_engine_note_end(ws->carrier, GHSRV_CONNECTION_OUT_OF_MEMORY);
  }
  if (ws->phase == GHSRV_WS_OPEN && ghttp_ws_conn_state(ws->c) == GHTTP_WS_STATE_OPEN) {
    close_for(ws, 1011, "out of memory");
    if (ws->phase < GHSRV_WS_DONE) {
      ws->phase = GHSRV_WS_DONE;
    }
    end_event(ws, 1011);
  } else {
    abort_ws(ws);
  }
}

GHSRV_WsPhase ghsrv_ws_phase(const GHSRV_Ws * ws) {
  return ws ? ws->phase : GHSRV_WS_ABORTED;
}

uint16_t ghsrv_ws_end_code(const GHSRV_Ws * ws) {
  return ws && ws->end_code != 0 ? ws->end_code : GHTTP_WS_CLOSE_ABNORMAL;
}

int ghsrv_ws_in_frame(const GHSRV_Ws * ws) {
  return ws && ghttp_ws_conn_in_frame(ws->c);
}
