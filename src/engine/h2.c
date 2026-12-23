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
 * finished, which requests reach the application and what is answered to the
 * rest, and how the connection ends. An exchange is a stream, numbered as the
 * stream is; the codec forgets a stream when it closes, so the engine keeps
 * its own list of the exchanges the application still knows. The codec has no clock of its own,
 * so every call that takes the time tells it first.
 */

#include <ghoti.io/http-server/macros.h>

#include "engine_internal.h"
#include "policy_internal.h"
#include "../message/message_internal.h"

#include <ghoti.io/cutil/allocator.h>
#include <ghoti.io/http/h2conn.h>
#include <ghoti.io/http/request.h>
#include <ghoti.io/http/response.h>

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
/** The most content one call takes for one stream: a frame of the size every
 *  client accepts (RFC 9113 section 4.2), so that no stream holds the
 *  connection for long. */
#define H2_QUANTUM ((size_t)16384)
/** The smallest DATA frame cut to fit a window, unless less is to be sent. */
#define H2_MIN_DATA ((size_t)1024)
/** A DATA frame below this that a window cut short costs more than it carries
 *  (CVE-2019-9511): a stream has one for nothing and the rest are counted. */
#define H2_SHORT_DATA ((size_t)64)
/** Requests this server refuses for its own reasons (a full dispatch bound, a
 *  drain, memory, a fault) are not the peer's resets and spend none of its
 *  budget of them, but a peer that keeps sending them must still end. They are
 *  counted in the codec's interval, and past this many times the budget of
 *  resets the connection ends ENHANCE_YOUR_CALM. HTTP/1.1 ends the connection
 *  with the first such refusal; here one connection carries many requests, and
 *  a client that honestly sent a burst into a full server stays well below
 *  this. */
#define H2_PRESSURE_REFUSAL_FACTOR 10u

/** The orders the exchanges are kept in, so that what a call has to find is at
 *  the head of one: no call walks every exchange, but for the few that change
 *  them all. An exchange is in an order only while it belongs there. */
enum {
  H2_BY_BODY,      ///< By when its content clock fires.
  H2_BY_WRITE,     ///< By when its write clock fires.
  H2_BY_BODY_GATE, ///< By where the output it waits to see gone ends.
  H2_BY_SENT_GATE, ///< By where its content in the output ends.
  H2_BY_EVENT,     ///< Those with an event to report, by stream.
  H2_BY_HELD,      ///< Those with a section waiting for room, oldest first.
  H2_BY_CREDIT,    ///< Those with connection credit held back.
  H2_BY_SHUT,      ///< Those whose own window holds content back.
  H2_BY_NEED,      ///< Those waiting to write, the most window needed first.
  H2_BY_TURN,      ///< Those that can write, the one served longest ago first.
  H2_BY_LEAST,     ///< Those that can write, the least window needed first.
  H2_BY_WSEND,     ///< Tunnels whose end is waited for, by when the wait ends.
  H2_ORDERS
};

/** One exchange the application knows: a stream whose response has not ended,
 *  or one canceled and not yet let go of. */
typedef struct H2Stream {
  uint32_t id;
  GHSRV_CancelCause cause;    ///< Once canceled, why; for its event.
  GHSRV_TimeoutKind timeout;
  GHSRV_RefusalCause refusal;
  uint16_t answered;          ///< The status the engine wrote for it itself.
  /** Its place in each order, counted from 1; 0 when it is not in it. */
  size_t at[H2_ORDERS];
  uint64_t key[H2_ORDERS]; ///< What it is ordered by.
  unsigned counted_live : 1;    ///< In H2::live.
  unsigned counted_writing : 1; ///< In H2::writing.
  uint64_t served;     ///< When content was last offered for it; 0 for never.
  size_t waits_on_head; ///< Content offered while its head was held.
  unsigned cancelled : 1;
  unsigned end_pending : 1;    ///< An END event waits to be reported.
  unsigned cancel_pending : 1; ///< A CANCELLED event waits.
  unsigned https : 1;          ///< The request's effective scheme.
  unsigned is_head : 1;
  unsigned is_connect : 1;
  unsigned is_ws : 1;     ///< An Extended CONNECT for a WebSocket (RFC 8441).
  unsigned tunnel : 1;    ///< Its 200 was given: the stream is the WebSocket's.
  unsigned ws_wait : 1;   ///< This end's END_STREAM is out; the peer's is waited for.
  unsigned expects_continue : 1;
  unsigned responded : 1; ///< The final response head has been given.
  unsigned no_data : 1;   ///< The response carries no content.
  unsigned end_held : 1;  ///< The response ends once its head is written.
  GHSRV_ExchangeState st;
  GHSRV_SentLength sent; ///< The content given against the declared length.
  uint64_t received;     ///< Octets of request content so far.
  size_t unread;         ///< Of them, reported and not yet taken.
  size_t credit_held;    ///< Of them, without connection credit given back.
  /** The clocks on the request content, run while the client can send it. */
  unsigned body_running : 1;
  unsigned body_begun : 1;  ///< The grace has been given.
  uint64_t ws_deadline;     ///< When the wait for the peer's END_STREAM ends.
  uint64_t body_last;       ///< When content last arrived.
  uint64_t body_grace_end;
  uint64_t body_win_start;
  uint64_t body_win_bytes;
  /** What the client waits for before it can send: a 100 still waiting for
   *  room, a window this end has shut, or either's frame still in the output,
   *  which ends at body_gate. */
  unsigned continue_waiting : 1;
  unsigned window_shut : 1;
  uint64_t body_gate;
  size_t partial; ///< Octets of the DATA frame arriving, already counted.
  /** The clocks on the response content, run while the stream's own window is
   *  what holds it back. They stop and go on rather than start again, so that
   *  a window opened a little at a time does not renew them. */
  unsigned write_pending : 1; ///< Content was offered and not all taken.
  unsigned write_running : 1;
  unsigned write_begun : 1;
  size_t write_left;    ///< How much of it was left.
  uint64_t write_since; ///< Up to when the two times below are counted.
  uint64_t write_stall; ///< Time held back since content was last taken.
  uint64_t write_spent; ///< Time held back in this rate window.
  uint64_t write_grace; ///< What the first window has before the floor.
  uint64_t write_bytes; ///< Content taken in this rate window.
  uint64_t sent_end;    ///< Where the content taken ends in the output.
  unsigned short_sent : 1; ///< A short frame the window forced has gone.
  /** Heads and a trailer section waiting for room in the output: NULL for
   *  none. */
  GHTTP_Response * held_interim;
  GHTTP_Response * held_final;
  GHTTP_Headers * held_trailers;
  uint64_t held_seq; ///< The order in which the waiting heads were given.
} H2Stream;

/** A binary heap of exchanges, the least key first, then the lower stream. */
typedef struct H2Order {
  H2Stream ** a;
  size_t n;
} H2Order;

typedef struct H2 {
  GHSRV_Engine * e;
  int fault;         ///< A test's: message.h's rules answer with an error.
  GHTTP_Result feed_fault; ///< A test's: the codec answers its input so.
  GHTTP_H2Conn * codec;
  int settings_seen; ///< The peer's preface and first SETTINGS are in.
  int settings_acked;
  int peer_eof;
  int close_pending; ///< A CLOSE event waits to be reported.
  int linger_running;
  uint64_t linger_start;
  size_t linger_discarded;
  /** The exchanges, in the order of their stream identifiers, which only
   *  rise. One block holds this and, after it, the room of every order. */
  H2Stream ** streams;
  size_t stream_count;
  size_t stream_cap;
  H2Order order[H2_ORDERS];
  size_t live;    ///< Exchanges not canceled.
  size_t writing; ///< Of them, with content waiting to be written.
  uint64_t turns; ///< Offers of content, to say which is the oldest.
  int recv_shut;  ///< The connection's window for the client was shut.
  uint64_t visits; ///< Times an exchange was looked at again, for the tests.
  /** Request content reported and not yet taken, over every stream. */
  size_t unread;
  size_t credit_held; ///< Connection credit being held back.
  uint64_t held_next;
  /** The head of the last request reported. */
  GHSRV_RequestHead head;
  GHSRV_Field * fields;
  size_t fields_cap;
  /** What the peer has begun and not finished: where it starts in the input,
   *  and when its first octet arrived. */
  int begun;
  int block; ///< It is a header block.
  uint64_t begun_at;
  uint64_t begun_time;
  /** What was begun and not finished when the last early octet was read, by
   *  where it starts in the input. It is the one thing read after the
   *  handshake that has early octets. */
  int early_unit;
  uint64_t early_unit_at;
  /** The clocks on the connection's own writing: what waits for the
   *  transport, or for the connection's window. */
  int sending;
  /** The clocks stopped with content still to send, and when. */
  int send_paused;
  uint64_t paused_at;
  uint64_t send_last;
  uint64_t send_window_start;
  uint64_t send_window_bytes;
  uint64_t out_total; ///< Octets the transport has taken.
  uint64_t data_end;  ///< Where in them the last content committed ends.
  /** The connection's end in two steps (RFC 9113 section 6.8): the first
   *  GOAWAY sent and its PING out, then the one that names a stream. */
  int announced;
  int final_sent;
  int peer_goaway; ///< The client said it opens no more.
  uint32_t last_seen; ///< The highest stream whose request was looked at.
  int draining;    ///< The server is stopping, by `drain_deadline`.
  uint64_t drain_deadline;
  uint64_t ping_deadline; ///< How long the PING's answer is waited for.
  /** When the last exchange ended, while there is none. */
  int idle;
  uint64_t idle_since;
  /** Refusals for the server's own reasons in the interval that began at
   *  pressure_start (H2_PRESSURE_REFUSAL_FACTOR), and the most allowed. */
  uint64_t pressure_start;
  uint64_t pressure_refused;
  uint64_t pressure_cap;
  uint32_t pressure_interval_ms;
  /** A name and a value, NUL-terminated, on their way into the codec. */
  char * scratch;
  size_t scratch_cap;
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

static size_t min_size(size_t a, size_t b) {
  return a < b ? a : b;
}

static void event_clear(GHSRV_EngineEvent * ev) {
  memset(ev, 0, sizeof *ev);
}

// ---- The orders -------------------------------------------------------------

static int before(const H2Stream * a, const H2Stream * b, int o) {
  return a->key[o] < b->key[o] || (a->key[o] == b->key[o] && a->id < b->id);
}

static void place(H2Order * q, int o, size_t i, H2Stream * s) {
  q->a[i] = s;
  s->at[o] = i + 1;
}

// Moves the exchange at @p i up or down to where its key puts it.
static void settle_at(H2Order * q, int o, size_t i) {
  H2Stream * s = q->a[i];
  while (i > 0 && before(s, q->a[(i - 1) / 2], o)) {
    place(q, o, i, q->a[(i - 1) / 2]);
    i = (i - 1) / 2;
  }
  for (;;) {
    size_t c = 2 * i + 1;
    if (c >= q->n) {
      break;
    }
    if (c + 1 < q->n && before(q->a[c + 1], q->a[c], o)) {
      c++;
    }
    if (!before(q->a[c], s, o)) {
      break;
    }
    place(q, o, i, q->a[c]);
    i = c;
  }
  place(q, o, i, s);
}

// Puts @p s into order @p o under @p key, moves it there, or takes it out.
static void order_set(H2 * h, int o, H2Stream * s, int in, uint64_t key) {
  H2Order * q = &h->order[o];
  if (in) {
    s->key[o] = key;
    if (s->at[o] == 0) {
      place(q, o, q->n++, s);
    }
    settle_at(q, o, s->at[o] - 1);
  } else if (s->at[o] != 0) {
    const size_t i = s->at[o] - 1;
    s->at[o] = 0;
    H2Stream * last = q->a[--q->n];
    if (i < q->n) {
      place(q, o, i, last);
      settle_at(q, o, i);
    }
  }
}

// The head of an order, NULL when it is empty.
static H2Stream * first(const H2 * h, int o) {
  return h->order[o].n > 0 ? h->order[o].a[0] : NULL;
}

// ---- Exchanges --------------------------------------------------------------

// Where @p id is, or where it would go.
static size_t stream_index(const H2 * h, uint64_t id) {
  size_t lo = 0;
  size_t hi = h->stream_count;
  while (lo < hi) {
    size_t mid = lo + (hi - lo) / 2;
    if (h->streams[mid]->id < id) {
      lo = mid + 1;
    } else {
      hi = mid;
    }
  }
  return lo;
}

static H2Stream * stream_find(const H2 * h, uint64_t id) {
  const size_t i = stream_index(h, id);
  return i < h->stream_count && h->streams[i]->id == id ? h->streams[i] : NULL;
}

// Room for twice the exchanges, in the table and in every order.
static int streams_grow(H2 * h) {
  const size_t cap = h->stream_cap < 8 ? 8 : h->stream_cap * 2;
  H2Stream ** p = gcu_allocator_malloc(
      h->e->allocator, cap * (H2_ORDERS + 1) * sizeof *p);
  if (p == NULL) {
    return 0;
  }
  if (h->stream_count > 0) {
    memcpy(p, h->streams, h->stream_count * sizeof *p);
  }
  for (int o = 0; o < H2_ORDERS; o++) {
    H2Stream ** to = p + cap * (size_t)(o + 1);
    if (h->order[o].n > 0) {
      memcpy(to, h->order[o].a, h->order[o].n * sizeof *to);
    }
    h->order[o].a = to;
  }
  gcu_allocator_free(h->e->allocator, h->streams);
  h->streams = p;
  h->stream_cap = cap;
  return 1;
}

// Room for one more, then it: identifiers only rise, so the end is its place.
static H2Stream * stream_add(H2 * h, uint32_t id) {
  if (h->stream_count == h->stream_cap && !streams_grow(h)) {
    return NULL;
  }
  H2Stream * s = gcu_allocator_calloc(h->e->allocator, 1, sizeof *s);
  if (s == NULL) {
    return NULL;
  }
  s->id = id;
  h->streams[h->stream_count++] = s;
  return s;
}

static int holds(const H2Stream * s) {
  return s->held_interim != NULL || s->held_final != NULL ||
      s->held_trailers != NULL;
}

static void release_held(H2 * h, H2Stream * s) {
  order_set(h, H2_BY_HELD, s, 0, 0);
  ghttp_response_destroy(s->held_interim);
  ghttp_response_destroy(s->held_final);
  ghttp_headers_destroy(s->held_trailers);
  s->held_interim = NULL;
  s->held_final = NULL;
  s->held_trailers = NULL;
}

// The connection's credit for content is given back as it is buffered, while
// what waits to be read is under the cap, so that one unread body does not
// stall the others; what was held back past it goes once the total is under.
static void return_credit(H2 * h) {
  if (h->credit_held == 0 ||
      h->unread >= h->e->limits.h2_max_connection_buffered_bytes) {
    return;
  }
  H2Stream * s;
  while ((s = first(h, H2_BY_CREDIT)) != NULL) {
    if (s->credit_held > 0) {
      (void)ghttp_h2_conn_consume_connection(h->codec, s->id, s->credit_held);
      s->credit_held = 0;
    }
    order_set(h, H2_BY_CREDIT, s, 0, 0);
  }
  h->credit_held = 0;
}

// A stream that will be read no more. Its connection credit is the codec's to
// give back, as it does for a stream that closes.
static void forget_content(H2 * h, H2Stream * s) {
  h->unread -= s->unread;
  h->credit_held -= s->credit_held;
  s->unread = 0;
  s->credit_held = 0;
  return_credit(h);
}

static void restate(H2 * h, H2Stream * s);

static void stream_drop(H2 * h, H2Stream * s) {
  forget_content(h, s);
  release_held(h, s);
  for (int o = 0; o < H2_ORDERS; o++) {
    order_set(h, o, s, 0, 0);
  }
  h->live -= s->counted_live;
  h->writing -= s->counted_writing;
  const size_t i = stream_index(h, s->id);
  memmove(h->streams + i, h->streams + i + 1,
      (h->stream_count - i - 1) * sizeof *h->streams);
  h->stream_count--;
  gcu_allocator_free(h->e->allocator, s);
}

// The application is told, and the exchange stays until it is let go of.
static void stream_cancel(H2 * h, H2Stream * s, GHSRV_CancelCause cause) {
  if (s->cancelled) {
    return;
  }
  s->cancelled = 1;
  s->cause = cause;
  // No clock runs on an exchange that has ended.
  s->body_running = 0;
  s->write_pending = 0;
  s->write_running = 0;
  forget_content(h, s);
  release_held(h, s);
  s->end_pending = 0;
  s->cancel_pending = 1;
  restate(h, s);
}

// Every exchange ends with the connection, for the connection's reason.
static void cancel_all(H2 * h) {
  GHSRV_CancelCause cause;
  GHSRV_TimeoutKind timeout;
  ghsrv_engine_end_cancels(&h->e->end, &cause, &timeout);
  for (size_t i = 0; i < h->stream_count; i++) {
    H2Stream * s = h->streams[i];
    if (!s->cancelled) {
      s->timeout = timeout;
    }
    stream_cancel(h, s, cause);
  }
}

// The exchange a call names: unknown, canceled, or live.
static GHSRV_Result known(const H2 * h, uint64_t exchange, H2Stream ** out) {
  H2Stream * s = stream_find(h, exchange);
  if (s == NULL) {
    return GHSRV_ERR_INVALID;
  }
  *out = s;
  return s->cancelled ? GHSRV_ERR_CANCELLED : GHSRV_OK;
}

static int events_wait(const H2 * h) {
  return h->order[H2_BY_EVENT].n > 0 || h->close_pending;
}

// The exchanges' events first, in stream order, then the connection's close.
static int pop_event(H2 * h, GHSRV_EngineEvent * ev) {
  H2Stream * s = first(h, H2_BY_EVENT);
  if (s != NULL) {
    event_clear(ev);
    ev->type = s->end_pending ? GHSRV_ENGINE_EVENT_END
                              : GHSRV_ENGINE_EVENT_CANCELLED;
    ev->exchange = s->id;
    if (ev->type == GHSRV_ENGINE_EVENT_CANCELLED) {
      ev->cause = s->cause;
      ev->timeout = s->timeout;
      ev->refusal = s->refusal;
      ev->status = s->answered;
    }
    s->end_pending = 0;
    s->cancel_pending = 0;
    order_set(h, H2_BY_EVENT, s, 0, 0);
    return 1;
  }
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
    cancel_all(h);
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
  // Nothing more is written, so no exchange can be finished.
  cancel_all(h);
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
  h->e->end.h2_code = code;
  staged_close(h);
}

// Whether the codec has ended the connection itself, its GOAWAY queued.
static int codec_failed(const H2 * h) {
  return ghttp_h2_conn_error(h->codec, NULL, NULL) != GHTTP_OK;
}

// The connection's end after that, with why.
static void codec_ended(H2 * h) {
  uint32_t code = 0;
  const GHTTP_Result r = ghttp_h2_conn_error(h->codec, &code, NULL);
  GHSRV_Engine * e = h->e;
  if (e->close_state == GHSRV_ENGINE_OPEN) {
    if (r == GHTTP_ERR_OOM) {
      ghsrv_engine_note_end(e, GHSRV_CONNECTION_OUT_OF_MEMORY);
    } else if (r == GHTTP_ERR_INTERNAL || code == GHTTP_H2_INTERNAL_ERROR) {
      ghsrv_engine_note_end(e, GHSRV_CONNECTION_INTERNAL);
    } else if (code == GHTTP_H2_ENHANCE_YOUR_CALM) {
      ghsrv_engine_note_limit(e, GHSRV_LIMIT_H2_CALM);
    } else {
      ghsrv_engine_note_end(e, GHSRV_CONNECTION_CODEC_ERROR);
    }
    e->end.h2_code = code;
  }
  staged_close(h);
}

// ---- The end in two steps ---------------------------------------------------

static const uint8_t kDrainPing[8] = {'g', 'h', 's', 'r', 'v', 'd', 'r', 'n'};

// The second GOAWAY, naming the last stream taken: those above it are refused.
static void drain_final(H2 * h) {
  h->announced = 0;
  h->final_sent = 1;
  (void)ghttp_h2_conn_shutdown(h->codec, GHTTP_H2_NO_ERROR, NULL, 0);
  if (codec_failed(h)) {
    codec_ended(h);
  }
}

// The first GOAWAY, which names no stream, and a PING: its answer says the
// client has seen the GOAWAY, so that what it sent before then is in (RFC 9113
// section 6.8).
static void begin_drain(H2 * h) {
  const GHSRV_Engine * e = h->e;
  if (e->close_state != GHSRV_ENGINE_OPEN || h->announced || h->final_sent) {
    return;
  }
  if (ghttp_h2_conn_announce_shutdown(h->codec, NULL, 0) != GHTTP_OK ||
      ghttp_h2_conn_ping(h->codec, kDrainPing) != GHTTP_OK) {
    drain_final(h);
    return;
  }
  h->announced = 1;
  h->ping_deadline = min_u64(
      add_sat(e->now_ms, e->timeouts.h2_settings_ack_ms), h->drain_deadline);
}

// ---- Timers -----------------------------------------------------------------

typedef struct H2Timer {
  GHSRV_TimeoutKind kind;
  uint32_t stream; ///< 0 for the connection's.
  int ping;        ///< The wait for the drain's PING, which ends nothing.
  int ws_end;      ///< A tunnel's wait for the peer's END_STREAM.
  uint64_t deadline;
} H2Timer;

// The earliest timer seen; the first of equals keeps its place.
static void earliest(H2Timer * best, GHSRV_TimeoutKind kind, uint32_t stream,
    uint64_t deadline) {
  if (deadline < best->deadline) {
    best->kind = kind;
    best->stream = stream;
    best->deadline = deadline;
    best->ping = 0;
    best->ws_end = 0;
  }
}

// When a stream's content clock fires: at a silence too long, or at the end of
// a rate window it has not filled.
static uint64_t body_deadline(const H2 * h, const H2Stream * s) {
  const GHSRV_Timeouts * t = &h->e->timeouts;
  return min_u64(add_sat(s->body_last, t->body_stall_ms),
      add_sat(s->body_win_start, t->body_rate_window_ms));
}

// The stall a stream is allowed for its own window, which allows for the way
// there and back as the floor does.
static uint64_t write_stall_allowed(const H2 * h) {
  const GHSRV_Timeouts * t = &h->e->timeouts;
  return add_sat(t->write_stall_ms, t->write_rate_grace_ms);
}

// Whether a stream its window holds back still has time.
static int write_left_over(const H2 * h, const H2Stream * s) {
  return s->write_stall < write_stall_allowed(h) &&
      s->write_spent < s->write_grace + h->e->timeouts.write_rate_window_ms;
}

// When it has none left: the same whenever it is counted, while the clock
// runs; now, once there is none.
static uint64_t write_deadline(const H2 * h, const H2Stream * s) {
  if (!write_left_over(h, s)) {
    return s->write_since;
  }
  return s->write_since +
      min_u64(write_stall_allowed(h) - s->write_stall,
          s->write_grace + h->e->timeouts.write_rate_window_ms -
              s->write_spent);
}

// The timer that is due first; its deadline is GHSRV_DEADLINE_NONE when none
// is running. A deadline of "now" is one already failed.
static H2Timer next_timer(const H2 * h) {
  const GHSRV_Engine * e = h->e;
  const GHSRV_Timeouts * t = &e->timeouts;
  H2Timer best = {GHSRV_TIMEOUT_LINGER, 0, 0, 0, GHSRV_DEADLINE_NONE};
  if (e->close_state == GHSRV_ENGINE_ABORTED) {
    return best;
  }
  // The second GOAWAY before the drain's end, should both be due at once.
  if (e->close_state == GHSRV_ENGINE_OPEN && h->announced &&
      h->ping_deadline < best.deadline) {
    earliest(&best, GHSRV_TIMEOUT_DRAIN, 0, h->ping_deadline);
    best.ping = 1;
  }
  if (h->draining && e->close_state != GHSRV_ENGINE_CLOSED) {
    earliest(&best, GHSRV_TIMEOUT_DRAIN, 0, h->drain_deadline);
  }
  // What waits to be written is bounded in every state that still writes it.
  if (h->sending) {
    earliest(&best, GHSRV_TIMEOUT_H2_CONNECTION_WRITE, 0,
        min_u64(add_sat(h->send_last, t->write_stall_ms),
            add_sat(h->send_window_start, t->write_rate_window_ms)));
  }
  if (e->close_state == GHSRV_ENGINE_WRITE_DONE) {
    if (h->linger_running) {
      earliest(&best, GHSRV_TIMEOUT_LINGER, 0,
          add_sat(h->linger_start, t->linger_ms));
    }
    return best;
  }
  if (e->close_state != GHSRV_ENGINE_OPEN) {
    return best;
  }
  // Nothing more arrives from a client that has closed its side.
  if (!h->peer_eof && !h->settings_seen) {
    earliest(&best, GHSRV_TIMEOUT_H2_PREFACE, 0,
        add_sat(e->start_ms, t->h2_header_block_ms));
  }
  if (!h->peer_eof && !h->settings_acked) {
    earliest(&best, GHSRV_TIMEOUT_H2_SETTINGS_ACK, 0,
        add_sat(e->start_ms, t->h2_settings_ack_ms));
  }
  // A header block, head or trailers, from the first octet of its HEADERS
  // frame: nothing else may arrive until it ends (RFC 9113 section 4.3).
  if (h->begun && h->block) {
    earliest(&best, GHSRV_TIMEOUT_H2_HEADER_BLOCK, 0,
        add_sat(h->begun_time, t->h2_header_block_ms));
  }
  // A tunnel this end has ended waits for the peer's end, and no longer than
  // the closing handshake does.
  const H2Stream * wsend = first(h, H2_BY_WSEND);
  if (wsend != NULL && wsend->ws_deadline < best.deadline) {
    earliest(&best, GHSRV_TIMEOUT_LINGER, wsend->id, wsend->ws_deadline);
    best.ws_end = 1;
  }
  const H2Stream * body = first(h, H2_BY_BODY);
  if (body != NULL) {
    earliest(&best, GHSRV_TIMEOUT_BODY_PROGRESS, body->id,
        body->key[H2_BY_BODY]);
  }
  const H2Stream * writer = first(h, H2_BY_WRITE);
  if (writer != NULL) {
    earliest(&best, GHSRV_TIMEOUT_WRITE_PROGRESS, writer->id,
        write_left_over(h, writer) ? writer->key[H2_BY_WRITE] : e->now_ms);
  }
  // A connection with no exchange, and nothing left to send of the last.
  if (h->idle && output_waiting(h) == 0 && !h->announced && !h->final_sent) {
    earliest(&best, GHSRV_TIMEOUT_H2_IDLE, 0,
        add_sat(h->idle_since, t->h2_idle_ms));
  }
  return best;
}

// Counts the time a stream has been held by its window up to @p now.
static void count_write_time(H2Stream * s, uint64_t now) {
  if (s->write_running) {
    s->write_stall += now - s->write_since;
    s->write_spent += now - s->write_since;
  }
  s->write_since = now;
}

// Closes the content's rate windows that have passed. One under the floor is
// left as it is, so that next_timer() finds it over.
static void roll_body(const H2 * h, H2Stream * s, uint64_t now) {
  const GHSRV_Timeouts * t = &h->e->timeouts;
  const uint64_t floor =
      (uint64_t)t->body_min_bytes_per_second * t->body_rate_window_ms;
  while (s->body_running &&
      now >= add_sat(s->body_win_start, t->body_rate_window_ms) &&
      s->body_win_bytes * 1000u >= floor) {
    s->body_win_start += t->body_rate_window_ms;
    s->body_win_bytes = 0;
  }
}

// The same for the content this end sends, after counting its time.
static void roll_write(const H2 * h, H2Stream * s, uint64_t now) {
  const GHSRV_Timeouts * t = &h->e->timeouts;
  const uint64_t floor =
      (uint64_t)t->write_min_bytes_per_second * t->write_rate_window_ms;
  count_write_time(s, now);
  while (s->write_running &&
      s->write_spent >= s->write_grace + t->write_rate_window_ms &&
      s->write_bytes * 1000u >= floor) {
    s->write_spent -= s->write_grace + t->write_rate_window_ms;
    s->write_grace = 0;
    s->write_bytes = 0;
  }
}

// Closes the windows of every clock that is due. A stream's window is closed
// only when its clock comes due, or before content is counted in it, so that
// no stream is looked at for what another did.
static void roll_windows(H2 * h, uint64_t now) {
  const GHSRV_Timeouts * t = &h->e->timeouts;
  H2Stream * s;
  while ((s = first(h, H2_BY_BODY)) != NULL && s->key[H2_BY_BODY] <= now) {
    const uint64_t was = s->key[H2_BY_BODY];
    roll_body(h, s, now);
    order_set(h, H2_BY_BODY, s, 1, body_deadline(h, s));
    if (s->key[H2_BY_BODY] == was) {
      break; // over: the timer fires
    }
  }
  while ((s = first(h, H2_BY_WRITE)) != NULL && s->key[H2_BY_WRITE] <= now) {
    const uint64_t was = s->key[H2_BY_WRITE];
    roll_write(h, s, now);
    order_set(h, H2_BY_WRITE, s, 1, write_deadline(h, s));
    if (s->key[H2_BY_WRITE] == was || s->key[H2_BY_WRITE] <= now) {
      break;
    }
  }
  const uint64_t write_floor =
      (uint64_t)t->write_min_bytes_per_second * t->write_rate_window_ms;
  while (h->sending &&
      now >= add_sat(h->send_window_start, t->write_rate_window_ms) &&
      h->send_window_bytes * 1000u >= write_floor) {
    h->send_window_start += t->write_rate_window_ms;
    h->send_window_bytes = 0;
  }
}

// Whether a window this end has not reopened keeps the client from sending.
static int window_shut(const H2 * h, const H2Stream * s) {
  int64_t send = 0;
  int64_t recv = 0;
  return ghttp_h2_conn_stream_windows(h->codec, s->id, &send, &recv) !=
      GHTTP_OK ||
      recv <= 0 || ghttp_h2_conn_connection_recv_window(h->codec) <= 0;
}

// What the client waits for is in the output from now to where it now ends.
static void gate_content(H2 * h, H2Stream * s) {
  s->body_gate = h->out_total + output_waiting(h);
}

// The 100 a client may be waiting for has been written.
static void continue_queued(H2 * h, H2Stream * s) {
  s->continue_waiting = 0;
  if (!s->st.content_received) {
    gate_content(h, s);
  }
}

// Whether the client owes content and can send it: not while it waits for a
// 100 (RFC 9110 section 10.1.1), nor while a window this end has not reopened
// keeps it from sending (RFC 9113 section 5.2), nor while either's frame is
// still on its way out.
static int body_due(const H2 * h, const H2Stream * s) {
  if (h->e->close_state != GHSRV_ENGINE_OPEN || s->cancelled ||
      s->st.content_complete || s->is_ws) {
    return 0;
  }
  if (s->expects_continue && !s->st.continue_sent && !s->st.content_received &&
      !s->responded) {
    return 0;
  }
  if (s->continue_waiting && !s->st.content_received) {
    return 0;
  }
  return h->out_total >= s->body_gate && !window_shut(h, s);
}

static void note_body(H2 * h, H2Stream * s, size_t n) {
  roll_body(h, s, h->e->now_ms);
  s->body_last = h->e->now_ms;
  s->body_win_bytes += n;
}

// The least a window must leave for content to be worth a frame: see
// content_take.
static size_t least_worth(const H2 * h, size_t len) {
  GHTTP_H2Settings peer;
  ghttp_h2_conn_peer_settings(h->codec, &peer);
  size_t least = min_size(H2_MIN_DATA, peer.initial_window_size / 4);
  least = min_size(least, len);
  return least > 0 ? least : 1;
}

// Content that waits, and whether the stream's window holds it back.
static int stream_shut(const H2 * h, const H2Stream * s) {
  int64_t send = 0;
  int64_t recv = 0;
  return !s->cancelled && s->write_pending &&
      ghttp_h2_conn_stream_windows(h->codec, s->id, &send, &recv) ==
      GHTTP_OK &&
      send < (int64_t)least_worth(h, s->write_left);
}

// Brings one exchange's clocks and its places in the orders up to what it is
// now. Everything that changes an exchange, or a window of its stream, ends
// here; nothing else looks at it.
static void restate(H2 * h, H2Stream * s) {
  const uint64_t now = h->e->now_ms;
  const int open = h->e->close_state == GHSRV_ENGINE_OPEN;
  const int live = !s->cancelled;
  h->visits++;
  // Content that waited for its head is the stream's to send once that is.
  if (live && s->waits_on_head > 0 && s->held_final == NULL) {
    s->write_pending = 1;
    s->write_left = s->waits_on_head;
    s->waits_on_head = 0;
  }
  const int writing = live && s->write_pending;
  h->live += (size_t)live - s->counted_live;
  s->counted_live = live != 0;
  h->writing += (size_t)writing - s->counted_writing;
  s->counted_writing = writing != 0;

  // The request content's clocks: run while the client can send it.
  if (live) {
    const int shut = window_shut(h, s);
    if (s->window_shut && !shut) {
      gate_content(h, s);
    }
    s->window_shut = shut;
  }
  const int due = body_due(h, s);
  if (due && !s->body_running) {
    // The grace is one request's, from when it was first its turn.
    if (!s->body_begun) {
      s->body_begun = 1;
      s->body_grace_end = add_sat(now, h->e->timeouts.body_rate_grace_ms);
    }
    s->body_last = now;
    s->body_win_start = now > s->body_grace_end ? now : s->body_grace_end;
    s->body_win_bytes = 0;
  }
  s->body_running = due;
  order_set(h, H2_BY_BODY, s, due, body_deadline(h, s));
  order_set(h, H2_BY_BODY_GATE, s, live && h->out_total < s->body_gate,
      s->body_gate);

  // The response content's: run while the stream's own window is what holds
  // it. Content still in the output has not reached the client, which cannot
  // open its window for what it has not had.
  const int blocked = live && stream_shut(h, s);
  const int held = open && h->out_total >= s->sent_end && blocked;
  if (held && !s->write_begun) {
    s->write_begun = 1;
    s->write_grace = h->e->timeouts.write_rate_grace_ms;
  }
  count_write_time(s, now);
  s->write_running = held;
  order_set(h, H2_BY_WRITE, s, held, write_deadline(h, s));
  order_set(h, H2_BY_SENT_GATE, s, writing && h->out_total < s->sent_end,
      s->sent_end);
  order_set(h, H2_BY_SHUT, s, blocked, s->id);
  order_set(h, H2_BY_NEED, s, writing && !blocked,
      writing ? UINT64_MAX - least_worth(h, s->write_left) : 0);
  const int turn = writing && !blocked && s->held_final == NULL;
  order_set(h, H2_BY_TURN, s, turn, s->served);
  order_set(h, H2_BY_LEAST, s, turn,
      turn ? least_worth(h, s->write_left) : 0);

  order_set(h, H2_BY_EVENT, s, s->end_pending || s->cancel_pending, s->id);
  order_set(h, H2_BY_HELD, s, holds(s), s->held_seq);
  order_set(h, H2_BY_CREDIT, s, s->credit_held > 0, s->id);
  order_set(h, H2_BY_WSEND, s, s->ws_wait && live, s->ws_deadline);
}

static void restate_id(H2 * h, uint32_t id) {
  H2Stream * s = stream_find(h, id);
  if (s != NULL) {
    restate(h, s);
  }
}

// Every exchange again, for what changes them all: the client's SETTINGS or
// its acknowledgement of this end's, which the codec bounds in number, and the
// connection's window for the client shutting or opening, which it does at
// most once per half window of content received.
static void restate_all(H2 * h) {
  for (size_t i = 0; i < h->stream_count; i++) {
    restate(h, h->streams[i]);
  }
}

// The exchanges that waited for output up to here to be gone.
static void pass_gates(H2 * h) {
  H2Stream * s;
  while ((s = first(h, H2_BY_BODY_GATE)) != NULL &&
      s->key[H2_BY_BODY_GATE] <= h->out_total) {
    restate(h, s);
  }
  while ((s = first(h, H2_BY_SENT_GATE)) != NULL &&
      s->key[H2_BY_SENT_GATE] <= h->out_total) {
    restate(h, s);
  }
}

// Whether any content waits for the connection's window and nothing of its
// own: the one needing the most of it does if any does.
static int any_connection_shut(const H2 * h) {
  const H2Stream * s = first(h, H2_BY_NEED);
  return s != NULL &&
      ghttp_h2_conn_connection_send_window(h->codec) <
      (int64_t)(UINT64_MAX - s->key[H2_BY_NEED]);
}

// How many of the next @p n octets the transport takes are progress. All of
// them are, unless content waits for the connection's window: then what was
// queued after the last content, the answers to PING among it, would let a
// client that never opens the window hold the connection for good.
static size_t progress_in(const H2 * h, size_t n) {
  if (any_connection_shut(h)) {
    const uint64_t content =
        h->data_end > h->out_total ? h->data_end - h->out_total : 0;
    return content < n ? (size_t)content : n;
  }
  return n;
}

// The connection writes while the transport has output to take, or content
// waits for the connection's window.
static void time_sending(H2 * h) {
  const GHSRV_Engine * e = h->e;
  const int waiting =
      (e->close_state != GHSRV_ENGINE_ABORTED && output_waiting(h) > 0) ||
      (e->close_state == GHSRV_ENGINE_OPEN && any_connection_shut(h));
  if (waiting && !h->sending) {
    h->send_last = e->now_ms;
    if (h->send_paused) {
      // The window goes on: a connection window opened a little at a time
      // does not renew the floor.
      h->send_window_start =
          add_sat(h->send_window_start, e->now_ms - h->paused_at);
    } else {
      h->send_window_start =
          add_sat(e->now_ms, e->timeouts.write_rate_grace_ms);
      h->send_window_bytes = 0;
    }
    h->send_paused = 0;
  }
  if (!waiting) {
    const int pending =
        e->close_state == GHSRV_ENGINE_OPEN && h->writing > 0;
    if (pending && h->sending) {
      h->send_paused = 1;
      h->paused_at = e->now_ms;
    } else if (!pending) {
      h->send_paused = 0;
    }
  }
  h->sending = waiting;
}

static void time_idle(H2 * h) {
  const int busy = h->live > 0;
  if (!busy && !h->idle) {
    h->idle_since = h->e->now_ms;
  }
  h->idle = !busy;
}

// Ends a connection that takes no more requests once its last exchange has
// ended. From a client that has closed its side no window can be opened, so
// what waits on one is given up.
static void finish_drain(H2 * h) {
  if (h->e->close_state != GHSRV_ENGINE_OPEN ||
      (!h->final_sent && !h->peer_goaway)) {
    return;
  }
  H2Stream * s;
  while (h->peer_eof && (s = first(h, H2_BY_SHUT)) != NULL) {
    (void)ghttp_h2_conn_reset_stream(h->codec, s->id, GHTTP_H2_CANCEL);
    stream_cancel(h, s, GHSRV_CANCEL_CONNECTION_LOST);
  }
  while (h->peer_eof && any_connection_shut(h)) {
    s = first(h, H2_BY_NEED);
    (void)ghttp_h2_conn_reset_stream(h->codec, s->id, GHTTP_H2_CANCEL);
    stream_cancel(h, s, GHSRV_CANCEL_CONNECTION_LOST);
  }
  if (h->live > 0) {
    return;
  }
  if (h->final_sent) {
    staged_close(h);
  } else {
    end_connection(h, GHTTP_H2_NO_ERROR);
  }
}

// Every clock that what was just done may have started or stopped, and the
// end of a connection that was waiting for it.
static void retime_sending(H2 * h) {
  finish_drain(h);
  const int shut = ghttp_h2_conn_connection_recv_window(h->codec) <= 0;
  if (shut != h->recv_shut) {
    h->recv_shut = shut;
    restate_all(h);
  }
  time_sending(h);
  time_idle(h);
}

// What the input so far has begun and not finished. A DATA frame's octets
// count as they arrive, or an honest client sending a large frame slowly
// would be held to have sent nothing.
static void note_pending(H2 * h) {
  GHTTP_H2Pending p;
  if (ghttp_h2_conn_pending(h->codec, &p) != GHTTP_OK ||
      p.type == GHTTP_H2_PENDING_NONE) {
    h->begun = 0;
    return;
  }
  if (!h->begun || p.offset != h->begun_at) {
    h->begun = 1;
    h->begun_at = p.offset;
    h->begun_time = h->e->now_ms;
  }
  h->block = p.type == GHTTP_H2_PENDING_HEADER_BLOCK;
  if (p.type == GHTTP_H2_PENDING_FRAME && p.frame_type == GHTTP_H2_DATA &&
      p.received > GHTTP_H2_FRAME_HEADER_SIZE) {
    H2Stream * s = stream_find(h, p.stream_id);
    const size_t got = (size_t)p.received - GHTTP_H2_FRAME_HEADER_SIZE;
    if (s != NULL && got > s->partial) {
      note_body(h, s, got - s->partial);
      s->partial = got;
      restate(h, s);
    }
  }
}

// What every call that reads or answers leaves the clocks to see.
static void retime(H2 * h) {
  note_pending(h);
  retime_sending(h);
}

// Ends one stream on a clock: reset, counted against the peer as its own
// resets are, and the handler canceled.
static void stream_timeout(H2 * h, H2Stream * s, GHSRV_TimeoutKind which,
    const GHSRV_Outcome * o) {
  if (o->action != GHSRV_OUTCOME_RESET_STREAM) {
    h->e->internal_errors++;
  }
  (void)ghttp_h2_conn_refuse_stream(h->codec, s->id, o->code);
  s->timeout = which;
  stream_cancel(h, s, GHSRV_CANCEL_TIMEOUT);
  if (codec_failed(h)) {
    codec_ended(h);
  }
  retime_sending(h);
}

// Acts on one timer that has passed; non-zero if one had.
static int run_timers(H2 * h, uint64_t now) {
  roll_windows(h, now);
  const H2Timer due = next_timer(h);
  if (due.deadline == GHSRV_DEADLINE_NONE || due.deadline > now) {
    return 0;
  }
  if (due.ping) {
    drain_final(h);
    retime_sending(h);
    return 1;
  }
  if (due.ws_end) {
    // The closing handshake is over and the peer has not ended its half: the
    // stream is reset CANCEL (RFC 9113 section 8.1) and let go.
    ghsrv_engine_count_timeout(h->e, GHSRV_TIMEOUT_WS_CLOSE);
    H2Stream * w = stream_find(h, due.stream);
    if (w != NULL) {
      (void)ghttp_h2_conn_reset_stream(h->codec, w->id, GHTTP_H2_CANCEL);
      stream_drop(h, w);
    }
    retime_sending(h);
    return 1;
  }
  H2Stream * s = due.stream != 0 ? stream_find(h, due.stream) : NULL;
  ghsrv_engine_count_timeout(h->e, due.kind);
  if (s == NULL) {
    ghsrv_engine_note_timeout(h->e, due.kind);
  }
  GHSRV_ExchangeState state;
  memset(&state, 0, sizeof state);
  if (s != NULL) {
    state = s->st;
  }
  GHSRV_Outcome o;
  if (h->fault ||
      ghsrv_message_timeout_outcome(GHSRV_ROLE_SERVER, GHSRV_ENGINE_HTTP2,
          due.kind, &state, &o) != GHSRV_OK) {
    h->e->internal_errors++;
    ghsrv_engine_note_end(h->e, GHSRV_CONNECTION_INTERNAL);
    close_now(h, GHSRV_ENGINE_ABORTED);
    return 1;
  }
  if (s != NULL) {
    stream_timeout(h, s, due.kind, &o);
  } else if (due.kind == GHSRV_TIMEOUT_H2_CONNECTION_WRITE &&
      h->e->close_state != GHSRV_ENGINE_OPEN) {
    // The GOAWAY was not taken either.
    close_now(h, GHSRV_ENGINE_ABORTED);
  } else if (due.kind == GHSRV_TIMEOUT_H2_CONNECTION_WRITE) {
    end_connection(h, o.code);
    // The GOAWAY has the same time again to be taken.
    h->sending = 0;
    h->send_paused = 0;
    time_sending(h);
  } else if (due.kind == GHSRV_TIMEOUT_H2_IDLE) {
    begin_drain(h);
  } else if (o.action == GHSRV_OUTCOME_GOAWAY) {
    end_connection(h, o.code);
  } else if (due.kind == GHSRV_TIMEOUT_DRAIN && output_waiting(h) > 0) {
    // A drain that has run out does not wait for a peer that is not reading.
    close_now(h, GHSRV_ENGINE_ABORTED);
  } else {
    close_now(h, GHSRV_ENGINE_CLOSED);
  }
  retime_sending(h);
  return 1;
}

// Every call that takes the time tells the codec, which counts what the peer
// sends per interval.
static void tell_time(H2 * h, uint64_t now) {
  ghttp_h2_conn_tick(h->codec, now);
}

// ---- Sending heads ----------------------------------------------------------

// Adds one field to a response head, by way of a NUL-terminated copy, which is
// what the codec's header list takes. A name or value checked by the shared
// rules holds no NUL.
typedef struct H2Head {
  H2 * h;
  GHTTP_Headers * headers;
} H2Head;

static int put_field(void * user, const GHSRV_Field * f) {
  H2Head * to = user;
  H2 * h = to->h;
  size_t need = f->name_len + f->value_len + 2;
  if (need > h->scratch_cap) {
    char * p = gcu_allocator_realloc(h->e->allocator, h->scratch, need);
    if (p == NULL) {
      return 0;
    }
    h->scratch = p;
    h->scratch_cap = need;
  }
  memcpy(h->scratch, f->name, f->name_len);
  h->scratch[f->name_len] = '\0';
  char * value = h->scratch + f->name_len + 1;
  if (f->value_len > 0) {
    memcpy(value, f->value, f->value_len);
  }
  value[f->value_len] = '\0';
  return ghttp_headers_add(to->headers, h->scratch, value) == GHTTP_OK;
}

// A response head as the codec sends one: the status, `Date`, the fields
// given, the declared length and the connection's
// `Strict-Transport-Security`. NULL for want of memory.
static GHTTP_Response * build_response(H2 * h, int https, unsigned status,
    const GHSRV_Field * fields, size_t count, const uint64_t * length) {
  GHTTP_Response * r = NULL;
  if (ghttp_response_create(h->e->allocator, &r) != GHTTP_OK) {
    return NULL;
  }
  H2Head to = {h, ghttp_response_headers(r)};
  int ok = ghttp_response_set_status(r, (int)status, "") == GHTTP_OK;
  char date[GHSRV_DATE_LENGTH + 1];
  if (ok && status >= 200) {
    int told = ghsrv_policy_date(h->e, date);
    if (told < 0) {
      h->e->internal_errors++;
      ok = 0;
    } else if (told > 0) {
      const GHSRV_Field f = {"date", 4, date, GHSRV_DATE_LENGTH};
      ok = put_field(&to, &f);
    }
  }
  ok = ok && ghsrv_policy_response_fields(
                 h->e, https, status, fields, count, put_field, &to);
  if (ok && length != NULL) {
    char digits[21];
    size_t at = sizeof digits;
    uint64_t v = *length;
    do {
      digits[--at] = (char)('0' + v % 10);
      v /= 10;
    } while (v != 0);
    const GHSRV_Field f = {
        "content-length", 14, digits + at, sizeof digits - at};
    ok = put_field(&to, &f);
  }
  if (!ok) {
    ghttp_response_destroy(r);
    return NULL;
  }
  return r;
}

// ---- Writing responses ------------------------------------------------------

// Whether a head may be written now. Otherwise it is copied and held, so that
// giving one never fails for want of room.
static int output_has_room(const H2 * h) {
  return output_waiting(h) < h->e->limits.output_max_bytes;
}

// The exchange cannot go on: its stream is reset INTERNAL_ERROR, a fault of
// this end's, and the application is told.
static void abandon(H2 * h, H2Stream * s) {
  (void)ghttp_h2_conn_reset_stream(h->codec, s->id, GHTTP_H2_INTERNAL_ERROR);
  stream_cancel(h, s, GHSRV_CANCEL_ENGINE_FAILURE);
}

// This end has ended the tunnel it carries: its END_STREAM is out. The peer's
// half closes it, and a peer that does not end its half within the closing
// handshake's time has the stream reset CANCEL (RFC 9113 section 8.1) by
// run_timers.
static void tunnel_end(H2 * h, H2Stream * s) {
  s->write_pending = 0;
  if (s->st.content_complete) {
    stream_drop(h, s);
    return;
  }
  s->ws_wait = 1;
  s->ws_deadline = add_sat(h->e->now_ms, h->e->timeouts.ws_close_ms);
  restate(h, s);
}

// The response is complete. A request still arriving is no longer wanted: its
// stream is reset with NO_ERROR (RFC 9113 section 8.1), and the exchange
// forgotten.
static void response_done(H2 * h, H2Stream * s) {
  if ((!s->st.content_complete || s->is_connect) &&
      ghttp_h2_conn_stream_is_active(h->codec, s->id)) {
    (void)ghttp_h2_conn_reset_stream(h->codec, s->id, GHTTP_H2_NO_ERROR);
  }
  stream_drop(h, s);
}

// A section the codec would not take: over the client's
// SETTINGS_MAX_HEADER_LIST_SIZE (RFC 9113 section 6.5.2), or a failure that
// has ended the connection. Non-zero when it was written.
static int written(H2 * h, H2Stream * s, GHTTP_Result r) {
  if (r == GHTTP_OK) {
    return 1;
  }
  abandon(h, s);
  return 0;
}

// Writes the heads held, oldest first, while there is room.
static void flush_held(H2 * h) {
  H2Stream * s;
  while (h->e->close_state == GHSRV_ENGINE_OPEN && output_has_room(h) &&
      (s = first(h, H2_BY_HELD)) != NULL) {
    if (s->held_interim != NULL) {
      if (!written(h, s, ghttp_h2_conn_send_response(
                             h->codec, s->id, s->held_interim, 0))) {
        continue;
      }
      if (s->continue_waiting) {
        continue_queued(h, s);
      }
    }
    if (s->held_final == NULL && s->held_trailers == NULL) {
      release_held(h, s);
      restate(h, s);
      continue;
    }
    const int ends = s->end_held && s->held_trailers == NULL;
    if (s->held_final != NULL &&
        !written(h, s, ghttp_h2_conn_send_response(h->codec, s->id,
                           s->held_final, ends || s->no_data))) {
      continue;
    }
    if (s->held_trailers != NULL &&
        !written(h, s, ghttp_h2_conn_send_trailers(
                           h->codec, s->id, s->held_trailers))) {
      continue;
    }
    const int done = s->end_held;
    release_held(h, s);
    if (done && s->tunnel) {
      tunnel_end(h, s);
    } else if (done) {
      response_done(h, s);
    } else {
      restate(h, s);
    }
  }
}

// Holds @p r until there is room, behind the heads already held.
static void hold(H2 * h, H2Stream * s, GHTTP_Response * r, int interim) {
  if (!holds(s)) {
    s->held_seq = h->held_next++;
  }
  if (interim) {
    ghttp_response_destroy(s->held_interim);
    s->held_interim = r;
  } else {
    s->held_final = r;
  }
  restate(h, s);
}

// An interim response (RFC 9110 section 15.2). One that waits for room
// already keeps its place, and a further one is dropped, as any may be.
static GHSRV_Result send_interim(
    H2 * h, H2Stream * s, const GHSRV_ResponseHead * head) {
  // A 100 is awaited by the client, so it takes the place of any other.
  if (s->held_interim != NULL && head->status != 100) {
    return GHSRV_OK;
  }
  GHTTP_Response * r = build_response(
      h, s->https, head->status, head->fields, head->field_count, NULL);
  if (r == NULL) {
    return GHSRV_ERR_OOM;
  }
  if (h->order[H2_BY_HELD].n == 0 && output_has_room(h)) {
    int sent =
        written(h, s, ghttp_h2_conn_send_response(h->codec, s->id, r, 0));
    ghttp_response_destroy(r);
    if (sent && head->status == 100) {
      continue_queued(h, s);
    }
    return sent ? GHSRV_OK : GHSRV_ERR_CANCELLED;
  }
  s->continue_waiting = s->continue_waiting || head->status == 100;
  hold(h, s, r, 1);
  return GHSRV_OK;
}

// ---- Requests the application does not get ----------------------------------

// Resets a stream the application did not get, on the peer's account or not.
static GHTTP_Result reset_unserved(H2 * h, uint32_t id, uint32_t code, int counted) {
  return counted ? ghttp_h2_conn_refuse_stream(h->codec, id, code)
                 : ghttp_h2_conn_reset_stream(h->codec, id, code);
}

// Whether a refusal is the peer's doing: a request it made wrong, too large
// or for a name that is not ours. A refusal for want of memory, or because
// the server is draining, or for an error of this library's own, is not.
static int provoked(GHSRV_RefusalCause cause) {
  return cause != GHSRV_REFUSE_OUT_OF_MEMORY &&
      cause != GHSRV_REFUSE_OVER_BUDGET && cause != GHSRV_REFUSE_INTERNAL &&
      cause != GHSRV_REFUSE_DRAINING;
}

// Answers a request on its own stream and never hands it on (RFC 9113 section
// 8.1): the status, then RST_STREAM NO_ERROR if the client has not finished.
// What the peer provoked is counted with the resets (CVE-2025-8671); what the
// server did to itself is not, or a client that does nothing wrong would be
// ended for it, and with it every stream it has that is being served. Returns
// the status, 0 when none could be sent.
static unsigned answer(H2 * h, uint32_t id, unsigned status, int ended, int https,
    int counted) {
  GHTTP_Response * r = build_response(h, https, status, NULL, 0, NULL);
  GHTTP_Result sent = GHTTP_ERR_OOM;
  if (r != NULL) {
    sent = ghttp_h2_conn_send_response(h->codec, id, r, 1);
    ghttp_response_destroy(r);
  }
  // A failure past a limit is the codec's, and seen by the caller.
  if (sent != GHTTP_OK) {
    (void)reset_unserved(h, id, GHTTP_H2_INTERNAL_ERROR, counted);
  } else if (!ended && ghttp_h2_conn_stream_is_active(h->codec, id)) {
    (void)reset_unserved(h, id, GHTTP_H2_NO_ERROR, counted);
  } else if (counted) {
    (void)ghttp_h2_conn_count_refusal(h->codec);
  }
  if (sent != GHTTP_OK) {
    return 0;
  }
  h->e->answered = status;
  ghsrv_engine_count_response(h->e, status);
  return status;
}

// A refusal that is the server's own is counted apart from the peer's resets,
// and ends the connection when there are more than a peer that is only being
// refused for want of room has reason to send (H2_PRESSURE_REFUSAL_FACTOR).
static void pressure_refused(H2 * h) {
  const uint64_t now = h->e->now_ms;
  if (now < h->pressure_start ||
      now - h->pressure_start >= h->pressure_interval_ms) {
    h->pressure_start = now;
    h->pressure_refused = 0;
  }
  if (++h->pressure_refused > h->pressure_cap && !codec_failed(h)) {
    ghsrv_engine_note_limit(h->e, GHSRV_LIMIT_H2_CALM);
    end_connection(h, GHTTP_H2_ENHANCE_YOUR_CALM);
  }
}

// What the shared table says of a request refused before it is handed on.
// @p counted: spent from the peer's budget of resets and refusals. Returns the
// status sent, 0 for none.
static unsigned refuse_as(H2 * h, uint32_t id, GHSRV_RefusalCause cause,
    int ended, int https, int counted) {
  unsigned status = 0;
  ghsrv_engine_count_refusal(h->e, cause);
  // A request all the same: the connection has not been idle. One answered
  // after it was reported ends an exchange, which time_idle() sees.
  h->idle_since = h->e->now_ms;
  GHSRV_ExchangeState state;
  memset(&state, 0, sizeof state);
  GHSRV_Outcome o;
  if (ghsrv_message_refusal_outcome(GHSRV_ROLE_SERVER, GHSRV_ENGINE_HTTP2,
          cause, &state, &o) != GHSRV_OK) {
    h->e->internal_errors++;
    (void)reset_unserved(h, id, GHTTP_H2_INTERNAL_ERROR, 0);
  } else if (o.action == GHSRV_OUTCOME_RESPOND_AND_RESET) {
    status = answer(h, id, o.status, ended, https, counted);
  } else {
    (void)reset_unserved(h, id, o.code, counted);
  }
  if (!counted) {
    pressure_refused(h);
  }
  return status;
}

// Tells the session of a request it will hear of no other way.
static void tell_refused(H2 * h, GHSRV_RefusalCause cause, unsigned status,
    const GHSRV_RequestHead * head) {
  if (h->e->refused == NULL) {
    return;
  }
  GHSRV_RefusedRequest r;
  memset(&r, 0, sizeof r);
  r.cause = cause;
  r.status = (uint16_t)status;
  r.head = head;
  r.major = 2;
  h->e->refused(h->e->refused_user, &r);
}

// Refuses a request whose head is being looked at. Its method is known unless
// the head was too large to keep.
static void refuse(H2 * h, uint32_t id, GHSRV_RefusalCause cause, int ended,
    int https) {
  const unsigned status =
      refuse_as(h, id, cause, ended, https, provoked(cause));
  tell_refused(h, cause, status,
      cause == GHSRV_REFUSE_FIELDS ? NULL : &h->head);
}

// ---- What the peer sends ----------------------------------------------------

static int bytes_are(const char * p, size_t n, const char * text) {
  return p != NULL && n == strlen(text) && memcmp(p, text, n) == 0;
}

static int is_host(const GHSRV_Field * f) {
  return f->name_len == 4 && memcmp(f->name, "host", 4) == 0;
}

// Whether `:scheme` is @p lower, case aside (RFC 3986 section 3.1).
static int scheme_is(const char * p, const char * lower) {
  for (; *p != '\0' && *lower != '\0'; p++, lower++) {
    if ((*p | 0x20) != *lower) {
      return 0;
    }
  }
  return *p == '\0' && *lower == '\0';
}

// The codec's fields as the engine reports them. Non-zero unless memory ran
// out.
static int take_fields(H2 * h, const GHTTP_Headers * list, size_t * out_n) {
  size_t n = ghttp_headers_count(list);
  if (n > h->fields_cap) {
    GHSRV_Field * p = gcu_allocator_realloc(
        h->e->allocator, h->fields, n * sizeof *p);
    if (p == NULL) {
      return 0;
    }
    h->fields = p;
    h->fields_cap = n;
  }
  for (size_t i = 0; i < n; i++) {
    GHTTP_Field f;
    if (ghttp_headers_at(list, i, &f) != GHTTP_OK) {
      return 0;
    }
    GHSRV_Field to = {f.name, f.name_len, f.value, f.value_len};
    h->fields[i] = to;
  }
  *out_n = n;
  return 1;
}

// The `content-length` of a head, 0 when it has none. The codec has refused
// one that is not a length, and a list or a second one is refused before this;
// zero for one too large to read.
static int declared_length(
    const GHSRV_RequestHead * head, uint64_t * out_length) {
  *out_length = 0;
  for (size_t i = 0; i < head->field_count; i++) {
    const GHSRV_Field * f = &head->fields[i];
    if (!bytes_are(f->name, f->name_len, "content-length")) {
      continue;
    }
    uint64_t v = 0;
    for (size_t j = 0; j < f->value_len; j++) {
      unsigned d = (unsigned char)f->value[j] - (unsigned)'0';
      if (d > 9) {
        break;
      }
      if (v > (UINT64_MAX - d) / 10) {
        return 0;
      }
      v = v * 10 + d;
    }
    *out_length = v;
  }
  return 1;
}

// A request's header section, which the codec has held to HTTP/2's own rules
// (RFC 9113 sections 8.2 and 8.3). What follows is this server's, in the order
// HTTP/1.1 applies it.
static void on_request(
    H2 * h, const GHTTP_H2Event * cev, GHSRV_EngineEvent * ev) {
  const uint32_t id = cev->stream_id;
  const int ended = cev->end_stream != 0;
  h->last_seen = id;
  if (cev->header_list_too_large) {
    // The codec decoded the whole block, so the connection's compression state
    // is exact, and kept none of it. RFC 9110 section 5.4 asks for an answer
    // to a section larger than the server will process, and RFC 9113 section
    // 10.5.1 names it: 431. None of the section is kept, so there is no
    // scheme of the request's to give the connection's head check, and the
    // answer follows the transport: as HTTP/1.1's does for a head it could
    // not read.
    refuse(h, id, GHSRV_REFUSE_FIELDS, ended, h->e->secure);
    return;
  }
  const GHTTP_Request * req = ghttp_h2_conn_request(h->codec);
  GHSRV_RequestHead * head = &h->head;
  memset(head, 0, sizeof *head);
  head->method = ghttp_request_method(req);
  head->method_len = strlen(head->method);
  const int method_connect =
      bytes_are(head->method, head->method_len, "CONNECT");
  // An Extended CONNECT (RFC 8441) is a request with a target, a scheme and an
  // authority that names a host: not the CONNECT that names where to connect.
  const int ext = method_connect && cev->protocol != NULL;
  const int connect = method_connect && !ext;
  size_t n = 0;
  if (!take_fields(h, ghttp_request_headers_const(req), &n)) {
    refuse(h, id, GHSRV_REFUSE_OUT_OF_MEMORY, ended, h->e->secure);
    return;
  }
  head->fields = n > 0 ? h->fields : NULL;
  head->field_count = n;
  if (ext) {
    head->protocol = cev->protocol;
    head->protocol_len = strlen(cev->protocol);
    // Only the WebSocket is carried (RFC 9110 section 15.6.2): any other is
    // not implemented, and so is every one when no handler is registered (the
    // setting that lets a client send one was never advertised).
    if (!h->e->ws_enabled ||
        !bytes_are(head->protocol, head->protocol_len, "websocket")) {
      refuse(h, id, GHSRV_REFUSE_CONNECT_PROTOCOL, ended, h->e->secure);
      return;
    }
  }

  // The authority: `:authority`, or else `Host`, of which there is one, and it
  // must be one (RFC 9110 section 7.2), which the codec does not ask. A `Host`
  // beside `:authority` the codec holds to the same text.
  size_t hosts = 0;
  const GHSRV_Field * host = NULL;
  for (size_t i = 0; i < n; i++) {
    if (is_host(&h->fields[i])) {
      hosts++;
      host = &h->fields[i];
    }
  }
  if (cev->authority != NULL) {
    head->authority = cev->authority;
    head->authority_len = strlen(cev->authority);
  } else if (host != NULL) {
    head->authority = host->value;
    head->authority_len = host->value_len;
  }
  // Every request here is for an "http" or "https" target, whose host is not
  // empty (RFC 9110 section 4.2.1); a CONNECT names a port too.
  if (hosts > 1 || head->authority == NULL || head->authority_len == 0 ||
      !ghsrv_policy_authority(
          head->authority, head->authority_len, connect) ||
      !ghsrv_policy_one_length(head->fields, head->field_count)) {
    refuse(h, id, GHSRV_REFUSE_MALFORMED, ended, h->e->secure);
    return;
  }
  // CONNECT names only where to connect to (RFC 9113 section 8.5).
  if (!connect) {
    head->target = ghttp_request_target(req);
    head->target_len = strlen(head->target);
    // A scheme this server is not asked in (RFC 9110 section 7.4).
    if (scheme_is(cev->scheme, "http")) {
      head->scheme = "http";
    } else if (scheme_is(cev->scheme, "https")) {
      head->scheme = "https";
    } else {
      refuse(h, id, GHSRV_REFUSE_MISDIRECTED, ended, h->e->secure);
      return;
    }
    head->scheme_len = strlen(head->scheme);
  }
  int https = 0;
  int cause = ghsrv_policy_check_head(h->e, head, 0, &https);
  // `:scheme` is the client's claim. Where no check of the connection's own
  // decides, it must agree with the transport.
  if (cause == 0 && h->e->head_check == NULL && !connect &&
      (head->scheme_len == 5) != h->e->secure) {
    cause = GHSRV_REFUSE_MISDIRECTED;
  }
  if (cause != 0) {
    refuse(h, id, (GHSRV_RefusalCause)cause, ended, https);
    return;
  }
  // The `Host` reported agrees with the authority; a CONNECT's is as received.
  // A request has one here: its own, or the one the codec made of :authority.
  if (!connect) {
    (void)ghsrv_policy_agree_host(
        h->fields, n, head->authority, head->authority_len);
  }

  GHSRV_MessageInfo info;
  memset(&info, 0, sizeof info);
  info.kind = GHSRV_ENGINE_HTTP2;
  info.method = head->method;
  info.method_len = head->method_len;
  info.fields = head->fields;
  info.field_count = head->field_count;
  GHSRV_ExchangeState state;
  memset(&state, 0, sizeof state);
  state.head_byte_seen = 1;
  GHSRV_ExpectAction at_head;
  GHSRV_ExpectAction wanted;
  if (h->fault ||
      ghsrv_message_expect(GHSRV_ROLE_SERVER, &info, GHSRV_EXPECT_AT_HEAD,
          &state, &at_head) != GHSRV_OK ||
      ghsrv_message_expect(GHSRV_ROLE_SERVER, &info,
          GHSRV_EXPECT_AT_CONTENT_WANTED, &state, &wanted) != GHSRV_OK) {
    h->e->internal_errors++;
    refuse(h, id, GHSRV_REFUSE_INTERNAL, ended, https);
    return;
  }
  // A handler holds its place until the response has ended or, canceled, until
  // the application lets the exchange go, whatever the client has reset by
  // then (CVE-2023-44487). RFC 9113 section 8.7: nothing has been done with a
  // request refused here, so the client may send it again.
  // Streams the client reset while their handlers ran were counted when it
  // reset them (the budget of resets is what ends that), and the others are
  // the application's, so this refusal is not counted with the resets again;
  // it is counted with the server's other refusals of its own (pressure_refused).
  if (h->stream_count >= h->e->limits.h2_max_dispatched_streams) {
    refuse(h, id, GHSRV_REFUSE_OVER_BUDGET, ended, https);
    return;
  }
  // Content declared over the cap is refused before any of it is sent (RFC
  // 9110 section 15.5.14).
  uint64_t declared = 0;
  if (!connect && !ext &&
      (!declared_length(head, &declared) ||
          declared > h->e->limits.body_max_bytes)) {
    refuse(h, id, GHSRV_REFUSE_BODY, ended, https);
    return;
  }
  // An expectation other than 100-continue cannot be met (RFC 9110 section
  // 10.1.1).
  if (at_head == GHSRV_EXPECT_FAILED) {
    refuse(h, id, GHSRV_REFUSE_EXPECTATION, ended, https);
    return;
  }
  H2Stream * s = stream_add(h, id);
  if (s == NULL) {
    refuse(h, id, GHSRV_REFUSE_OUT_OF_MEMORY, ended, https);
    return;
  }
  s->https = https != 0;
  s->is_head = bytes_are(head->method, head->method_len, "HEAD");
  s->is_connect = connect != 0;
  s->is_ws = ext != 0;
  s->expects_continue = wanted == GHSRV_EXPECT_CONTINUE;
  s->st.head_byte_seen = 1;
  s->st.dispatched = 1;
  // What follows a CONNECT's head is a tunnel's, which is not carried: the
  // request is complete with its head (RFC 9113 section 8.5).
  const int complete = ended || connect;
  s->st.content_complete = complete;
  s->st.no_content = complete;
  if (complete) {
    s->end_pending = 1;
  }
  restate(h, s);
  // Early if any octet of the field block was: the bytes being read are, or
  // this block is the one the early octets ended inside.
  h->e->head_early = h->e->input_early || h->early_unit;
  ev->type = GHSRV_ENGINE_EVENT_HEAD;
  ev->exchange = id;
  ev->request = head;
}

// Content over `body_max_bytes`, known by count: 413 if no response has been
// given, else the stream is reset. The handler is canceled either way.
static void content_too_large(H2 * h, H2Stream * s) {
  GHSRV_Outcome o;
  ghsrv_engine_count_refusal(h->e, GHSRV_REFUSE_BODY);
  s->refusal = GHSRV_REFUSE_BODY;
  if (ghsrv_message_refusal_outcome(GHSRV_ROLE_SERVER, GHSRV_ENGINE_HTTP2,
          GHSRV_REFUSE_BODY, &s->st, &o) != GHSRV_OK) {
    h->e->internal_errors++;
    abandon(h, s);
    return;
  }
  uint32_t code = o.code;
  if (o.action == GHSRV_OUTCOME_RESPOND_AND_RESET) {
    GHTTP_Response * r =
        build_response(h, s->https, o.status, NULL, 0, NULL);
    if (r == NULL ||
        ghttp_h2_conn_send_response(h->codec, s->id, r, 1) != GHTTP_OK) {
      code = GHTTP_H2_INTERNAL_ERROR;
    } else {
      s->answered = o.status;
      ghsrv_engine_count_response(h->e, o.status);
    }
    ghttp_response_destroy(r);
  }
  if (ghttp_h2_conn_stream_is_active(h->codec, s->id)) {
    (void)ghttp_h2_conn_reset_stream(h->codec, s->id, code);
  }
  stream_cancel(h, s, GHSRV_CANCEL_REFUSED);
}

static void content_ended(H2 * h, H2Stream * s) {
  if (s->ws_wait) {
    // The END_STREAM a finished tunnel was waiting for: both halves are
    // ended, and the stream's place is free.
    stream_drop(h, s);
    return;
  }
  s->st.content_complete = 1;
  s->end_pending = 1;
  restate(h, s);
}

static void on_data(
    H2 * h, const GHTTP_H2Event * cev, GHSRV_EngineEvent * ev) {
  H2Stream * s = stream_find(h, cev->stream_id);
  if (s == NULL || s->cancelled) {
    return;
  }
  const size_t len = cev->data_len;
  const size_t counted = s->partial;
  // The frame is in, padding alone or not.
  s->partial = 0;
  if (s->is_connect) {
    // Let go, and the connection's credit with it.
    if (len > 0) {
      (void)ghttp_h2_conn_consume_connection(h->codec, s->id, len);
    }
    return;
  }
  if (len > 0) {
    s->st.content_received = 1;
    if (!s->is_ws) {
      note_body(h, s, len > counted ? len - counted : 0);
    }
    s->received += len;
    if (!s->is_ws && s->received > h->e->limits.body_max_bytes) {
      content_too_large(h, s);
      return;
    }
    s->unread += len;
    h->unread += len;
    if (h->unread < h->e->limits.h2_max_connection_buffered_bytes) {
      (void)ghttp_h2_conn_consume_connection(h->codec, s->id, len);
    } else {
      s->credit_held += len;
      h->credit_held += len;
    }
    ev->type = GHSRV_ENGINE_EVENT_BODY;
    ev->exchange = s->id;
    ev->data = cev->data;
    ev->len = len;
  }
  if (cev->end_stream) {
    content_ended(h, s);
  } else {
    restate(h, s);
  }
}

// A trailer section, reported as HTTP/1.1's is: not at all when it is empty.
static void on_trailers(
    H2 * h, const GHTTP_H2Event * cev, GHSRV_EngineEvent * ev) {
  H2Stream * s = stream_find(h, cev->stream_id);
  if (s == NULL || s->cancelled || s->is_connect) {
    return;
  }
  size_t n = 0;
  if (!take_fields(h, ghttp_h2_conn_trailers(h->codec), &n)) {
    abandon(h, s);
    return;
  }
  if (n > 0) {
    ev->type = GHSRV_ENGINE_EVENT_TRAILERS;
    ev->exchange = s->id;
    ev->fields = h->fields;
    ev->field_count = n;
  }
  content_ended(h, s);
}

// The peer reset the stream.
static void on_stream_reset(H2 * h, uint32_t id) {
  H2Stream * s = stream_find(h, id);
  if (s != NULL) {
    stream_cancel(h, s, GHSRV_CANCEL_PEER_RESET);
  }
}

// The codec reset the stream for an error of the peer's. On a stream whose
// request was never reported, that is a request refused: its head broke the
// protocol, or it was opened where none may be.
static void on_stream_error(H2 * h, uint32_t id, uint32_t code) {
  GHSRV_RefusalCause cause = GHSRV_REFUSE_MALFORMED;
  if (id > h->last_seen) {
    h->last_seen = id;
    if (code == GHTTP_H2_REFUSED_STREAM) {
      cause = h->final_sent ? GHSRV_REFUSE_DRAINING : GHSRV_REFUSE_OVER_BUDGET;
    } else if (code == GHTTP_H2_ENHANCE_YOUR_CALM) {
      cause = GHSRV_REFUSE_CONNECT_PROTOCOL; // its `:protocol` over the cap
    }
    ghsrv_engine_count_refusal(h->e, cause);
    tell_refused(h, cause, 0, NULL);
    return;
  }
  H2Stream * s = stream_find(h, id);
  if (s != NULL && !s->cancelled) {
    if (code == GHTTP_H2_ENHANCE_YOUR_CALM) {
      cause = GHSRV_REFUSE_TRAILERS;
    }
    ghsrv_engine_count_refusal(h->e, cause);
    s->refusal = cause;
    stream_cancel(h, s, cause == GHSRV_REFUSE_TRAILERS
            ? GHSRV_CANCEL_REFUSED
            : GHSRV_CANCEL_CODEC_ERROR);
  }
}

static void on_codec_event(
    H2 * h, const GHTTP_H2Event * cev, GHSRV_EngineEvent * ev) {
  switch (cev->type) {
  case GHTTP_H2_EVENT_SETTINGS:
    h->settings_seen = 1;
    restate_all(h);
    break;
  case GHTTP_H2_EVENT_SETTINGS_ACK:
    h->settings_acked = 1;
    restate_all(h);
    break;
  case GHTTP_H2_EVENT_WINDOW_UPDATE:
    // Stream 0 is the connection's window, which no one stream's clock is on.
    restate_id(h, cev->stream_id);
    break;
  case GHTTP_H2_EVENT_HEADERS:
    on_request(h, cev, ev);
    break;
  case GHTTP_H2_EVENT_DATA:
    on_data(h, cev, ev);
    break;
  case GHTTP_H2_EVENT_TRAILERS:
    on_trailers(h, cev, ev);
    break;
  case GHTTP_H2_EVENT_STREAM_RESET:
    on_stream_reset(h, cev->stream_id);
    break;
  case GHTTP_H2_EVENT_STREAM_ERROR:
    on_stream_error(h, cev->stream_id, cev->error_code);
    break;
  case GHTTP_H2_EVENT_GOAWAY:
    // The peer opens no more streams. In order, what is open is finished
    // first (finish_drain); with an error, nothing is worth finishing.
    ghsrv_engine_note_end(h->e, GHSRV_CONNECTION_GOAWAY_RECEIVED);
    if (cev->error_code != GHTTP_H2_NO_ERROR) {
      end_connection(h, GHTTP_H2_NO_ERROR);
    }
    if (h->e->end.cause == GHSRV_CONNECTION_GOAWAY_RECEIVED) {
      h->e->end.h2_code = cev->error_code;
    }
    h->peer_goaway = 1;
    break;
  case GHTTP_H2_EVENT_PING_ACK:
    if (h->announced && cev->data_len == sizeof kDrainPing &&
        memcmp(cev->data, kDrainPing, sizeof kDrainPing) == 0) {
      drain_final(h);
    }
    break;
  default:
    break;
  }
}

// Keeps the mark of what the early octets ended inside: set by what an early
// call leaves unfinished, and cleared once an ordinary one has finished it.
static void track_early_unit(H2 * h) {
  GHTTP_H2Pending p;
  const int pending = ghttp_h2_conn_pending(h->codec, &p) == GHTTP_OK &&
      p.type != GHTTP_H2_PENDING_NONE;
  if (h->e->input_early) {
    h->early_unit = pending;
    h->early_unit_at = pending ? p.offset : 0;
  } else if (!pending || p.offset != h->early_unit_at) {
    h->early_unit = 0;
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
    // What the early octets ended inside is finished an octet at a time, so
    // that an event of it cannot be taken for one of what follows.
    const size_t most = h->early_unit && !e->input_early && used < len
        ? 1
        : len - used;
    GHTTP_Result r = ghttp_h2_conn_feed(
        h->codec, used < len ? data + used : NULL, most, &n, &cev);
    used += n;
    if (h->feed_fault != GHTTP_OK) {
      r = h->feed_fault;
    }
    if (r != GHTTP_OK) {
      if (codec_failed(h)) {
        codec_ended(h);
      } else {
        // An error the codec has not made the connection's own: no GOAWAY is
        // queued and no code kept, and the peer is told all the same. No
        // input is known that the codec answers so; a test has it do so with
        // ghsrv_h2_test_feed_fault().
        ghsrv_engine_note_end(e, r == GHTTP_ERR_OOM
                ? GHSRV_CONNECTION_OUT_OF_MEMORY
                : GHSRV_CONNECTION_INTERNAL);
        end_connection(h, GHTTP_H2_INTERNAL_ERROR);
      }
      break;
    }
    if (cev.type == GHTTP_H2_EVENT_NEED_MORE) {
      if (h->early_unit || e->input_early) {
        track_early_unit(h);
      }
      if (n > 0 && used < len) {
        continue;
      }
      break;
    }
    on_codec_event(h, &cev, ev);
    if (h->early_unit || e->input_early) {
      track_early_unit(h);
    }
    if (codec_failed(h)) {
      codec_ended(h);
      if (ev->type != GHSRV_ENGINE_EVENT_NONE) {
        break;
      }
    }
    if (ev->type != GHSRV_ENGINE_EVENT_NONE || pop_event(h, ev)) {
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
  retime(h);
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
  // An event that waited is reported, and the close still happens: its own
  // events wait in turn.
  const int reported = pop_event(h, ev) ||
      (run_timers(h, now_ms) && pop_event(h, ev));
  // The caller asks again while events wait; the work is done once.
  const int first = !h->peer_eof;
  h->peer_eof = 1;
  if (first && e->close_state == GHSRV_ENGINE_OPEN) {
    ghsrv_engine_note_end(e, GHSRV_CONNECTION_PEER_CLOSED);
    if (ghttp_h2_conn_finish(h->codec) != GHTTP_OK) {
      // Cut off inside a frame or a header block: not a close (RFC 9113
      // section 5.4).
      close_now(h, GHSRV_ENGINE_ABORTED);
    } else {
      // The requests already whole are served; the rest never will be.
      drain_final(h);
      for (size_t i = 0; i < h->stream_count; i++) {
        H2Stream * s = h->streams[i];
        if (!s->cancelled && !s->st.content_complete) {
          (void)ghttp_h2_conn_reset_stream(
              h->codec, s->id, GHTTP_H2_CANCEL);
          stream_cancel(h, s, GHSRV_CANCEL_CONNECTION_LOST);
        }
      }
    }
  } else if (e->close_state == GHSRV_ENGINE_WRITE_DONE) {
    close_now(h, GHSRV_ENGINE_CLOSED);
  }
  retime_sending(h);
  if (!reported) {
    (void)pop_event(h, ev);
  }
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
    roll_windows(h, now_ms);
    const size_t progress = progress_in(h, n);
    if (progress > 0) {
      h->send_last = now_ms;
      h->send_window_bytes += progress;
    }
    h->out_total += n;
    ghttp_h2_conn_output_consume(h->codec, n);
    pass_gates(h);
    flush_held(h);
    if (codec_failed(h)) {
      codec_ended(h);
    }
    linger_start_if_flushed(h);
    retime_sending(h);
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
  if (events_wait(h)) {
    return e->now_ms;
  }
  return next_timer(h).deadline;
}

// ---- Application calls ------------------------------------------------------

static void rules_info(const H2Stream * s, GHSRV_MessageInfo * info) {
  memset(info, 0, sizeof *info);
  info->kind = GHSRV_ENGINE_HTTP2;
  // The rules ask only whether the method is HEAD or CONNECT.
  info->method = s->is_head ? "HEAD"
      : (s->is_connect || s->is_ws) ? "CONNECT"
                                    : "GET";
  info->method_len = strlen(info->method);
}

// What an application call ends with: a failure of the codec's ends the
// connection, and what it left to report is told at the next call. @p id is
// the exchange the call was about, which may be gone.
static GHSRV_Result settled(H2 * h, uint64_t id, GHSRV_Result r) {
  if (codec_failed(h)) {
    codec_ended(h);
  }
  restate_id(h, (uint32_t)id);
  retime_sending(h);
  return r;
}

// ---- What the server's owner refuses ----------------------------------------

// Refuses a request reported and not handed to the application: what the
// shared table says of it, counted against the peer, and the exchange
// canceled.
static GHSRV_Result refuse_reported(GHSRV_Engine * engine, uint64_t now_ms,
    uint64_t exchange, GHSRV_RefusalCause cause) {
  if (engine == NULL || engine->ops != &ghsrv_h2_server_ops ||
      now_ms < engine->now_ms || now_ms > GHSRV_TIME_MAX) {
    return GHSRV_ERR_INVALID;
  }
  H2 * h = state_of(engine);
  H2Stream * s = stream_find(h, exchange);
  if (s == NULL || s->cancelled || s->responded) {
    return GHSRV_ERR_INVALID;
  }
  engine->now_ms = now_ms;
  tell_time(h, now_ms);
  if (ghttp_h2_conn_stream_is_active(h->codec, s->id)) {
    // A CONNECT is complete with its head, though the client has not ended
    // its stream.
    s->answered = (uint16_t)refuse_as(h, s->id, cause,
        s->st.content_complete && !s->is_connect, s->https, provoked(cause));
  }
  s->refusal = cause;
  stream_cancel(h, s, GHSRV_CANCEL_REFUSED);
  return settled(h, exchange, GHSRV_OK);
}

GHSRV_Result ghsrv_h2_out_of_memory(
    GHSRV_Engine * engine, uint64_t now_ms, uint64_t exchange) {
  return refuse_reported(
      engine, now_ms, exchange, GHSRV_REFUSE_OUT_OF_MEMORY);
}

GHSRV_Result ghsrv_h2_over_budget(
    GHSRV_Engine * engine, uint64_t now_ms, uint64_t exchange) {
  return refuse_reported(engine, now_ms, exchange, GHSRV_REFUSE_OVER_BUDGET);
}

GHSRV_Result ghsrv_h2_too_early(
    GHSRV_Engine * engine, uint64_t now_ms, uint64_t exchange) {
  if (engine == NULL || engine->ops != &ghsrv_h2_server_ops ||
      now_ms < engine->now_ms || now_ms > GHSRV_TIME_MAX) {
    return GHSRV_ERR_INVALID;
  }
  H2 * h = state_of(engine);
  H2Stream * s = stream_find(h, exchange);
  if (s == NULL || s->cancelled || s->responded) {
    return GHSRV_ERR_INVALID;
  }
  engine->now_ms = now_ms;
  tell_time(h, now_ms);
  if (ghttp_h2_conn_stream_is_active(h->codec, s->id)) {
    // RFC 8470 section 5.2. Counted neither as a reset the peer provoked nor
    // among this end's refusals for want of room.
    ghsrv_engine_count_refusal(engine, GHSRV_REFUSE_TOO_EARLY);
    (void)answer(h, s->id, 425, s->st.content_complete && !s->is_connect, s->https,
        0);
  }
  stream_drop(h, s);
  return settled(h, exchange, GHSRV_OK);
}

static GHSRV_Result h2_respond(GHSRV_Engine * e, uint64_t now_ms,
    uint64_t exchange, const GHSRV_ResponseHead * head, int end) {
  H2 * h = state_of(e);
  H2Stream * s = NULL;
  tell_time(h, now_ms);
  GHSRV_Result k = known(h, exchange, &s);
  if (k != GHSRV_OK) {
    return k;
  }
  if (s->responded) {
    return GHSRV_ERR_INVALID;
  }
  const unsigned status = head->status;
  GHSRV_MessageInfo info;
  rules_info(s, &info);
  info.status = head->status;
  info.fields = head->fields;
  info.field_count = head->field_count;
  if (ghsrv_message_check_fields(GHSRV_ROLE_SERVER, &info) != GHSRV_OK) {
    return GHSRV_ERR_INVALID;
  }
  if (status < 200) {
    // 100 is the engine's to send, when the request's content is wanted, and
    // HTTP/2 has no 101 (RFC 9113 section 8.6), which engine.c refuses.
    if (status == 100 || head->declares_length) {
      return GHSRV_ERR_INVALID;
    }
    return settled(h, exchange, send_interim(h, s, head));
  }

  GHSRV_ContentRule rule;
  if (ghsrv_message_content_rule(GHSRV_ROLE_SERVER, &info, &rule) !=
      GHSRV_OK) {
    return GHSRV_ERR_INVALID;
  }
  if (rule == GHSRV_CONTENT_TUNNEL) {
    // A 2xx to CONNECT starts a tunnel, which is not supported.
    return GHSRV_ERR_UNSUPPORTED;
  }
  // As in HTTP/1.1: no `Content-Length` in a 204 (RFC 9110 section 8.6), no
  // content in a 205 (section 15.3.6), and a response that ends now with
  // content declared is a short one.
  if (head->declares_length &&
      (status == 204 || (status == 205 && head->content_length > 0))) {
    return GHSRV_ERR_INVALID;
  }
  if (rule == GHSRV_CONTENT_FRAMED && end && head->declares_length &&
      head->content_length > 0) {
    return GHSRV_ERR_INVALID;
  }
  GHSRV_SentLength sent;
  if (ghsrv_message_length_start(&sent, rule, head->declares_length,
          head->content_length) != GHSRV_OK) {
    return GHSRV_ERR_INVALID;
  }
  GHTTP_Response * r = build_response(h, s->https, status, head->fields,
      head->field_count,
      head->declares_length ? &head->content_length : NULL);
  if (r == NULL) {
    return GHSRV_ERR_OOM;
  }
  s->responded = 1;
  s->st.response_started = 1;
  s->sent = sent;
  s->no_data = rule == GHSRV_CONTENT_NONE || status == 205;
  s->end_held = end != 0;
  if (h->order[H2_BY_HELD].n > 0 || !output_has_room(h)) {
    ghsrv_engine_count_response(e, status);
    hold(h, s, r, 0);
    return GHSRV_OK;
  }
  // A response without content is over on the wire with its head.
  const int ends = end || s->no_data;
  const int ok = written(
      h, s, ghttp_h2_conn_send_response(h->codec, s->id, r, ends));
  ghttp_response_destroy(r);
  if (!ok) {
    return settled(h, exchange, GHSRV_ERR_CANCELLED);
  }
  ghsrv_engine_count_response(e, status);
  if (end) {
    response_done(h, s);
  }
  return settled(h, exchange, GHSRV_OK);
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

// An exchange whose response is under way.
static GHSRV_Result responding(H2 * h, uint64_t exchange, H2Stream ** out) {
  GHSRV_Result k = known(h, exchange, out);
  if (k == GHSRV_OK &&
      (!(*out)->responded ||
          ((*out)->end_held &&
              ((*out)->held_final != NULL ||
                  (*out)->held_trailers != NULL)))) {
    return GHSRV_ERR_INVALID;
  }
  return k;
}

// How much of @p len octets of content to commit now. None while the output is
// at its bound, so that a control frame waits behind no more than that. None
// either while a window leaves room for less than a frame worth sending: a
// client opening its windows an octet at a time is not answered in frames of
// one (CVE-2019-9511). The measure is a quarter of the window the client
// starts its streams with, at most 1 KiB and never more than what is to be
// sent, so a client that grants in batches always gets something.
static size_t content_take(const H2 * h, const H2Stream * s, size_t len) {
  const size_t bound = h->e->limits.output_max_bytes;
  const size_t queued = output_waiting(h);
  if (queued >= bound) {
    return 0;
  }
  const size_t window = ghttp_h2_conn_send_window(h->codec, s->id);
  if (window < least_worth(h, len)) {
    return 0;
  }
  // The room left, or a frame worth sending when the room is less.
  const size_t room = bound - queued;
  size_t take = min_size(len, H2_QUANTUM);
  take = min_size(take, window);
  return min_size(take, room > H2_MIN_DATA ? room : H2_MIN_DATA);
}

// A write the engine refused is over: nothing of it waits for a window, so
// the stream is not named again as one that wants to send.
static GHSRV_Result write_refused(H2 * h, H2Stream * s, GHSRV_Result why) {
  s->write_pending = 0;
  s->write_left = 0;
  restate(h, s);
  return why;
}

static GHSRV_Result h2_send_body(GHSRV_Engine * e, uint64_t now_ms,
    uint64_t exchange, const uint8_t * data, size_t len, int end,
    size_t * out_accepted) {
  H2 * h = state_of(e);
  H2Stream * s = NULL;
  tell_time(h, now_ms);
  GHSRV_Result k = responding(h, exchange, &s);
  if (k != GHSRV_OK) {
    return k;
  }
  if (s->no_data) {
    // A response to HEAD carries no content (RFC 9110 section 9.3.2), which
    // is dropped; any other given content is a mistake.
    if (len > 0 && !s->is_head) {
      return write_refused(h, s, GHSRV_ERR_INVALID);
    }
    *out_accepted = len;
    if (end && s->held_final != NULL) {
      s->end_held = 1;
    } else if (end) {
      response_done(h, s);
    }
    return settled(h, exchange, GHSRV_OK);
  }
  if (s->sent.declared) {
    const uint64_t left = s->sent.length - s->sent.sent;
    if ((uint64_t)len > left) {
      return write_refused(h, s, GHSRV_ERR_INVALID);
    }
    // Ended short, the response is cut off so that the client sees it is
    // incomplete (RFC 9113 section 8.1.1).
    if (end && (uint64_t)len < left) {
      abandon(h, s);
      return settled(h, exchange, GHSRV_ERR_INVALID);
    }
  }
  if (s->held_final != NULL) {
    // Content follows its head.
    *out_accepted = 0;
    if (end && len == 0) {
      s->end_held = 1;
    }
    return GHSRV_OK;
  }
  size_t taken = 0;
  const size_t take = len > 0 ? content_take(h, s, len) : 0;
  const size_t window =
      take > 0 ? ghttp_h2_conn_send_window(h->codec, s->id) : 0;
  if (take > 0 || (len == 0 && end)) {
    GHTTP_Result r = ghttp_h2_conn_send_data(
        h->codec, s->id, data, take, end && take == len, &taken);
    if (r != GHTTP_OK) {
      abandon(h, s);
      return settled(h, exchange, GHSRV_ERR_CANCELLED);
    }
    if (ghsrv_message_length_add(&s->sent, taken) != GHSRV_OK) {
      e->internal_errors++;
      abandon(h, s);
      return settled(h, exchange, GHSRV_ERR_INVALID);
    }
  }
  *out_accepted = taken;
  roll_write(h, s, e->now_ms);
  if (taken > 0) {
    // Its turn is had: the others that wait come first.
    s->served = ++h->turns;
    h->data_end = h->out_total + output_waiting(h);
    s->sent_end = h->data_end;
    s->write_bytes += taken;
    s->write_stall = 0;
  }
  s->write_pending = taken < len;
  s->write_left = len - taken;
  if (taken > 0 && taken < len && taken < H2_SHORT_DATA && taken == window) {
    if (s->short_sent) {
      // Past the interval's budget the connection ends, ENHANCE_YOUR_CALM.
      (void)ghttp_h2_conn_count_refusal(h->codec);
      if (codec_failed(h)) {
        codec_ended(h);
        return settled(h, exchange, GHSRV_OK);
      }
    }
    s->short_sent = 1;
  }
  if (end && taken == len) {
    if (s->tunnel) {
      tunnel_end(h, s);
    } else {
      response_done(h, s);
    }
  }
  return settled(h, exchange, GHSRV_OK);
}

static GHSRV_Result h2_send_trailers(GHSRV_Engine * e, uint64_t now_ms,
    uint64_t exchange, const GHSRV_Field * fields, size_t field_count) {
  H2 * h = state_of(e);
  H2Stream * s = NULL;
  tell_time(h, now_ms);
  GHSRV_Result k = responding(h, exchange, &s);
  if (k != GHSRV_OK) {
    return k;
  }
  GHSRV_MessageInfo info;
  rules_info(s, &info);
  info.status = 200;
  info.fields = fields;
  info.field_count = field_count;
  if (ghsrv_message_check_trailers(GHSRV_ROLE_SERVER, &info) != GHSRV_OK) {
    return write_refused(h, s, GHSRV_ERR_INVALID);
  }
  if (ghsrv_message_length_end(&s->sent) != GHSRV_OK) {
    abandon(h, s);
    return settled(h, exchange, GHSRV_ERR_INVALID);
  }
  // A response without content has ended, and a section with no field is an
  // end and nothing else.
  GHTTP_Headers * trailers = NULL;
  if (!s->no_data && field_count > 0) {
    if (ghttp_headers_create(e->allocator, &trailers) != GHTTP_OK) {
      return write_refused(h, s, GHSRV_ERR_OOM);
    }
    H2Head to = {h, trailers};
    for (size_t i = 0; i < field_count; i++) {
      if (!put_field(&to, &fields[i])) {
        ghttp_headers_destroy(trailers);
        return write_refused(h, s, GHSRV_ERR_OOM);
      }
    }
  }
  // No content follows a trailer section: what was offered and not taken no
  // longer waits for a window.
  s->write_pending = 0;
  s->write_left = 0;
  // A section is as large as a head, so it waits for room as one does.
  if (s->held_final != NULL ||
      (trailers != NULL &&
          (h->order[H2_BY_HELD].n > 0 || !output_has_room(h)))) {
    if (!holds(s)) {
      s->held_seq = h->held_next++;
    }
    s->held_trailers = trailers;
    s->end_held = 1;
    restate(h, s);
    return settled(h, exchange, GHSRV_OK);
  }
  int ok = 1;
  if (trailers != NULL) {
    ok = written(
        h, s, ghttp_h2_conn_send_trailers(h->codec, s->id, trailers));
    ghttp_headers_destroy(trailers);
  } else if (!s->no_data) {
    size_t taken = 0;
    ok = written(h, s,
        ghttp_h2_conn_send_data(h->codec, s->id, NULL, 0, 1, &taken));
  }
  if (!ok) {
    return settled(h, exchange, GHSRV_ERR_CANCELLED);
  }
  response_done(h, s);
  return settled(h, exchange, GHSRV_OK);
}

static GHSRV_Result h2_consume(
    GHSRV_Engine * e, uint64_t now_ms, uint64_t exchange, size_t n) {
  H2 * h = state_of(e);
  H2Stream * s = NULL;
  tell_time(h, now_ms);
  GHSRV_Result k = known(h, exchange, &s);
  if (k != GHSRV_OK) {
    return k;
  }
  if (n > s->unread) {
    return GHSRV_ERR_INVALID;
  }
  // Stream credit follows the application's reading.
  if (n > 0) {
    s->unread -= n;
    h->unread -= n;
    (void)ghttp_h2_conn_consume_stream(h->codec, s->id, n);
    return_credit(h);
  }
  // The application wants the content: a 100 is due now if it is expected and
  // not yet answered (RFC 9110 section 10.1.1).
  static const GHSRV_Field expect = {"expect", 6, "100-continue", 12};
  GHSRV_MessageInfo info;
  rules_info(s, &info);
  info.fields = &expect;
  info.field_count = s->expects_continue;
  GHSRV_ExpectAction action;
  if (ghsrv_message_expect(GHSRV_ROLE_SERVER, &info,
          GHSRV_EXPECT_AT_CONTENT_WANTED, &s->st, &action) != GHSRV_OK) {
    e->internal_errors++;
    abandon(h, s);
    return settled(h, exchange, GHSRV_ERR_INVALID);
  }
  if (action == GHSRV_EXPECT_CONTINUE) {
    const GHSRV_ResponseHead head = {100, NULL, 0, 0, 0};
    GHSRV_Result sent = send_interim(h, s, &head);
    if (sent != GHSRV_OK) {
      return settled(h, exchange, sent);
    }
    s->st.continue_sent = 1;
  }
  return settled(h, exchange, GHSRV_OK);
}

// Ends an exchange short: a live one's stream is reset, and the exchange is
// forgotten either way. An application's reset is not counted against the
// peer.
static GHSRV_Result end_short(
    GHSRV_Engine * e, uint64_t now_ms, uint64_t exchange, uint32_t code) {
  H2 * h = state_of(e);
  H2Stream * s = NULL;
  tell_time(h, now_ms);
  GHSRV_Result k = known(h, exchange, &s);
  if (k == GHSRV_ERR_INVALID) {
    return k;
  }
  if (k == GHSRV_OK) {
    (void)ghttp_h2_conn_reset_stream(h->codec, s->id, code);
  }
  stream_drop(h, s);
  return settled(h, exchange, k);
}

static GHSRV_Result h2_abort(
    GHSRV_Engine * e, uint64_t now_ms, uint64_t exchange) {
  return end_short(e, now_ms, exchange, GHTTP_H2_CANCEL);
}

// The application failed the exchange. With no response head given the peer is
// told as HTTP/1.1's is (RFC 9110 section 15.6.1): 500, on this stream alone,
// and the stream reset NO_ERROR if its request is not complete (RFC 9113
// section 8.1). With a head given the response is cut off, which only a reset
// says (RFC 9113 section 8.1). Neither is counted against the peer.
static GHSRV_Result h2_fail(
    GHSRV_Engine * e, uint64_t now_ms, uint64_t exchange) {
  H2 * h = state_of(e);
  H2Stream * s = NULL;
  tell_time(h, now_ms);
  if (known(h, exchange, &s) == GHSRV_OK && !s->responded) {
    (void)answer(h, s->id, 500, s->st.content_complete && !s->is_connect,
        s->https, 0);
    stream_drop(h, s);
    return settled(h, exchange, GHSRV_OK);
  }
  return end_short(e, now_ms, exchange, GHTTP_H2_INTERNAL_ERROR);
}

static GHSRV_Result h2_shutdown(
    GHSRV_Engine * e, uint64_t now_ms, uint64_t deadline_ms) {
  H2 * h = state_of(e);
  tell_time(h, now_ms);
  h->draining = 1;
  if (e->close_state == GHSRV_ENGINE_OPEN) {
    ghsrv_engine_note_end(e, GHSRV_CONNECTION_DRAIN);
  }
  h->drain_deadline = min_u64(h->drain_deadline, deadline_ms);
  h->ping_deadline = min_u64(h->ping_deadline, h->drain_deadline);
  begin_drain(h);
  retime_sending(h);
  return GHSRV_OK;
}

// A renegotiation the TLS layer was asked for: RFC 9113 section 9.2.1 makes it
// a connection error.
GHSRV_Result ghsrv_h2_renegotiation(GHSRV_Engine * engine, uint64_t now_ms) {
  if (engine == NULL || engine->ops != &ghsrv_h2_server_ops ||
      now_ms < engine->now_ms || now_ms > GHSRV_TIME_MAX) {
    return GHSRV_ERR_INVALID;
  }
  H2 * h = state_of(engine);
  engine->now_ms = now_ms;
  tell_time(h, now_ms);
  if (engine->close_state == GHSRV_ENGINE_OPEN) {
    ghsrv_engine_note_end(engine, GHSRV_CONNECTION_RENEGOTIATION);
    end_connection(h, GHTTP_H2_PROTOCOL_ERROR);
  }
  retime_sending(h);
  return GHSRV_OK;
}

// The stream is ended with HTTP_1_1_REQUIRED. HTTP/2 forbids the
// post-handshake CertificateRequest (RFC 9113 section 9.2.3, RFC 8740 section
// 3); no text says what to answer a request that needs one. This is the
// code RFC 9113 section 7 defines for "use HTTP/1.1 for the request", and
// section 9.2.1 names it for the like case of a feature only TLS 1.2 has
// (renegotiation): an extension by analogy, not a requirement, and it does not
// say that a client retries. The reset is this server's own and spends none of
// the peer's budget of resets (end_short).
GHSRV_Result ghsrv_h2_http11_required(
    GHSRV_Engine * engine, uint64_t now_ms, uint64_t exchange) {
  if (engine == NULL || engine->ops != &ghsrv_h2_server_ops ||
      now_ms < engine->now_ms || now_ms > GHSRV_TIME_MAX) {
    return GHSRV_ERR_INVALID;
  }
  engine->now_ms = now_ms;
  return end_short(engine, now_ms, exchange, GHTTP_H2_HTTP_1_1_REQUIRED);
}

// ---- WebSocket (RFC 8441) ---------------------------------------------------

GHSRV_Result ghsrv_h2_ws_answer(GHSRV_Engine * engine, uint64_t now_ms,
    uint64_t exchange, unsigned status, const GHSRV_Field * fields,
    size_t count, int accept) {
  if (engine == NULL || engine->ops != &ghsrv_h2_server_ops ||
      now_ms < engine->now_ms || now_ms > GHSRV_TIME_MAX) {
    return GHSRV_ERR_INVALID;
  }
  H2 * h = state_of(engine);
  engine->now_ms = now_ms;
  tell_time(h, now_ms);
  H2Stream * s = NULL;
  GHSRV_Result k = known(h, exchange, &s);
  if (k != GHSRV_OK) {
    return k;
  }
  if (!s->is_ws || s->responded ||
      (accept ? status != 200 : status < 400 || status > 599)) {
    return GHSRV_ERR_INVALID;
  }
  GHSRV_MessageInfo info;
  rules_info(s, &info);
  info.status = status;
  info.fields = fields;
  info.field_count = count;
  if (ghsrv_message_check_fields(GHSRV_ROLE_SERVER, &info) != GHSRV_OK) {
    return GHSRV_ERR_INVALID;
  }
  static const uint64_t kNone = 0;
  GHTTP_Response * r =
      build_response(h, s->https, status, fields, count, accept ? NULL : &kNone);
  if (r == NULL) {
    return GHSRV_ERR_OOM;
  }
  s->responded = 1;
  s->st.response_started = 1;
  s->tunnel = accept != 0;
  s->no_data = !accept;
  s->end_held = !accept;
  // The tunnel carries opaque octets, with no length to count; a refusal has
  // none of its own.
  if (ghsrv_message_length_start(&s->sent,
          accept ? GHSRV_CONTENT_TUNNEL : GHSRV_CONTENT_FRAMED, !accept, 0) !=
      GHSRV_OK) {
    ghttp_response_destroy(r);
    s->responded = 0;
    s->tunnel = 0;
    return GHSRV_ERR_INTERNAL;
  }
  if (h->order[H2_BY_HELD].n > 0 || !output_has_room(h)) {
    ghsrv_engine_count_response(engine, status);
    hold(h, s, r, 0);
    return settled(h, exchange, GHSRV_OK);
  }
  const int ok = written(
      h, s, ghttp_h2_conn_send_response(h->codec, s->id, r, !accept));
  ghttp_response_destroy(r);
  if (!ok) {
    return settled(h, exchange, GHSRV_ERR_CANCELLED);
  }
  ghsrv_engine_count_response(engine, status);
  if (!accept) {
    response_done(h, s);
  }
  return settled(h, exchange, GHSRV_OK);
}

int ghsrv_h2_peer_goaway(const GHSRV_Engine * engine) {
  return engine != NULL && engine->ops == &ghsrv_h2_server_ops &&
      state_of(engine)->peer_goaway;
}

// ---- For the tests ----------------------------------------------------------

uint64_t ghsrv_h2_test_visits(const GHSRV_Engine * engine) {
  return state_of(engine)->visits;
}

// Whether @p s is in order @p o exactly when @p in, and under @p key.
static int order_holds(
    const H2 * h, const H2Stream * s, int o, int in, uint64_t key) {
  if (!in) {
    return s->at[o] == 0;
  }
  return s->at[o] != 0 && s->at[o] <= h->order[o].n &&
      h->order[o].a[s->at[o] - 1] == s && s->key[o] == key;
}

size_t ghsrv_h2_test_disagreements(const GHSRV_Engine * engine) {
  const H2 * h = state_of(engine);
  const int open = engine->close_state == GHSRV_ENGINE_OPEN;
  size_t wrong = 0;
  size_t live = 0;
  size_t writing = 0;
  for (size_t i = 0; i < h->stream_count; i++) {
    const H2Stream * s = h->streams[i];
    const int alive = !s->cancelled;
    live += (size_t)alive;
    writing += (size_t)(alive && s->write_pending);
    wrong += i > 0 && h->streams[i - 1]->id >= s->id;
    wrong += !order_holds(h, s, H2_BY_EVENT,
        s->end_pending || s->cancel_pending, s->id);
    wrong += !order_holds(h, s, H2_BY_HELD, holds(s), s->held_seq);
    wrong += !order_holds(h, s, H2_BY_CREDIT, s->credit_held > 0, s->id);
    wrong += !order_holds(
        h, s, H2_BY_WSEND, s->ws_wait && alive, s->ws_deadline);
    if (!open) {
      continue; // no stream's clock is read once the connection is ending
    }
    const int blocked = alive && stream_shut(h, s);
    wrong += alive && s->window_shut != (unsigned)window_shut(h, s);
    wrong += s->body_running != (unsigned)body_due(h, s);
    wrong += !order_holds(h, s, H2_BY_BODY, s->body_running,
        body_deadline(h, s));
    wrong += !order_holds(h, s, H2_BY_BODY_GATE,
        alive && h->out_total < s->body_gate, s->body_gate);
    wrong += s->write_running !=
        (unsigned)(h->out_total >= s->sent_end && blocked);
    wrong += !order_holds(h, s, H2_BY_WRITE, s->write_running,
        write_deadline(h, s));
    wrong += !order_holds(h, s, H2_BY_SENT_GATE,
        alive && s->write_pending && h->out_total < s->sent_end, s->sent_end);
    wrong += !order_holds(h, s, H2_BY_SHUT, blocked, s->id);
    const int needs = alive && s->write_pending && !blocked;
    wrong += !order_holds(h, s, H2_BY_NEED, needs,
        needs ? UINT64_MAX - least_worth(h, s->write_left) : 0);
    const int turn = needs && s->held_final == NULL;
    wrong += !order_holds(h, s, H2_BY_TURN, turn, s->served);
    wrong += !order_holds(h, s, H2_BY_LEAST, turn,
        turn ? least_worth(h, s->write_left) : 0);
  }
  wrong += live != h->live;
  wrong += writing != h->writing;
  for (int o = 0; o < H2_ORDERS; o++) {
    const H2Order * q = &h->order[o];
    for (size_t i = 0; i < q->n; i++) {
      wrong += q->a[i]->at[o] != i + 1;
      wrong += i > 0 && before(q->a[i], q->a[(i - 1) / 2], o);
    }
  }
  return wrong;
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
  // RFC 8441 section 3: advertised only to a server that has a handler for
  // what it opens.
  cl->enable_connect_protocol = e->ws_enabled != 0;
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
  h->pressure_start = e->now_ms;
  h->pressure_interval_ms = cl.interval_ms;
  h->pressure_cap =
      (uint64_t)cl.max_rst_per_interval * H2_PRESSURE_REFUSAL_FACTOR;
  h->idle = 1;
  h->idle_since = e->now_ms;
  h->drain_deadline = GHSRV_DEADLINE_NONE;
  e->state = h;
  time_sending(h);
  return GHSRV_OK;
}

static void h2_stop(GHSRV_Engine * e) {
  H2 * h = state_of(e);
  if (h == NULL) {
    return;
  }
  ghttp_h2_conn_destroy(h->codec);
  for (size_t i = 0; i < h->stream_count; i++) {
    release_held(h, h->streams[i]);
    gcu_allocator_free(e->allocator, h->streams[i]);
  }
  gcu_allocator_free(e->allocator, h->streams);
  gcu_allocator_free(e->allocator, h->fields);
  gcu_allocator_free(e->allocator, h->scratch);
  gcu_allocator_free(e->allocator, h);
  e->state = NULL;
}

// The exchange served longest ago that can send now. The connection's window
// holds back those that need more of it than is left, and it is short of what
// the oldest needs only when little is left: the one needing least goes then,
// if any can.
static int h2_next_writer(const GHSRV_Engine * e, uint64_t * out_exchange) {
  const H2 * h = state_of(e);
  if (e->close_state != GHSRV_ENGINE_OPEN || !output_has_room(h)) {
    return 0;
  }
  const H2Stream * s = first(h, H2_BY_TURN);
  if (s == NULL) {
    return 0;
  }
  const int64_t window = ghttp_h2_conn_connection_send_window(h->codec);
  if (window < (int64_t)least_worth(h, s->write_left)) {
    s = first(h, H2_BY_LEAST);
    if (window < (int64_t)least_worth(h, s->write_left)) {
      return 0;
    }
  }
  *out_exchange = s->id;
  return 1;
}

static void h2_want_write(GHSRV_Engine * e, uint64_t exchange, size_t left) {
  H2 * h = state_of(e);
  H2Stream * s = stream_find(h, exchange);
  if (s == NULL || s->cancelled) {
    return;
  }
  if (left == 0) {
    // Nothing is queued for it after all.
    s->waits_on_head = 0;
    if (s->write_pending) {
      (void)write_refused(h, s, GHSRV_OK);
    }
    return;
  }
  if (s->held_final != NULL) {
    s->waits_on_head = left;
    return;
  }
  s->write_pending = 1;
  s->write_left = left;
  restate(h, s);
  retime_sending(h);
}

static void h2_add_stats(const GHSRV_Engine * e, GHSRV_EngineStats * out) {
  GHTTP_H2Counts c;
  if (ghttp_h2_conn_counts(state_of(e)->codec, &c) != GHTTP_OK) {
    return;
  }
  _Static_assert(GHSRV_H2_CODE_COUNT == GHTTP_H2_COUNT_CODES,
      "the codec counts the codes this library reports");
  memcpy(out->h2_resets_sent, c.resets_sent, sizeof c.resets_sent);
  memcpy(out->h2_resets_received, c.resets_received,
      sizeof c.resets_received);
  memcpy(out->h2_goaways_sent, c.goaways_sent, sizeof c.goaways_sent);
  memcpy(out->h2_goaways_received, c.goaways_received,
      sizeof c.goaways_received);
}

static unsigned h2_request_minor(const GHSRV_Engine * e) {
  (void)e;
  return 0;
}

// What a stream's window lets the client send before any of it is read.
static size_t h2_unread_bound(const GHSRV_Engine * e) {
  return e->limits.h2_max_stream_buffered_bytes;
}

void ghsrv_h2_test_fault(GHSRV_Engine * engine) {
  if (engine != NULL && engine->ops == &ghsrv_h2_server_ops) {
    state_of(engine)->fault = 1;
  }
}

void ghsrv_h2_test_feed_fault(GHSRV_Engine * engine, int memory) {
  if (engine != NULL && engine->ops == &ghsrv_h2_server_ops) {
    state_of(engine)->feed_fault =
        memory ? GHTTP_ERR_OOM : GHTTP_ERR_INVALID;
  }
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
    .fail = h2_fail,
    .shutdown = h2_shutdown,
    .major = 2,
    .request_minor = h2_request_minor,
    .unread_bound = h2_unread_bound,
    .over_budget = ghsrv_h2_over_budget,
    .too_early = ghsrv_h2_too_early,
    .out_of_memory = ghsrv_h2_out_of_memory,
    .next_writer = h2_next_writer,
    .want_write = h2_want_write,
    .add_stats = h2_add_stats,
};
