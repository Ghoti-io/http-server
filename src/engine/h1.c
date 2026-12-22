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
 * The HTTP/1.1 engine, server role: requests read with the HTTP/1.1 codec's
 * parser, responses written here, over the shared message layer's rules.
 *
 * One exchange at a time (RFC 9112 section 9.3.2): while a request is
 * complete and its response is not, the engine reads nothing, so pipelined
 * requests wait in the transport and are answered in order. The engine never
 * parses again after the codec refuses the input: a refused byte stream is
 * never resynchronized (RFC 9112 section 11.2).
 *
 * The response head is written here rather than through the codec's writer:
 * the fields arrive as bytes with lengths, already checked by the message
 * layer, and the codec's writer takes NUL-terminated strings and trims a
 * value's surrounding whitespace, so writing through it would copy every
 * field and could change a value the application gave.
 *
 * Every timer is a time kept in the state and compared with the clock the
 * caller tells; ::h1_next_deadline is the earliest of them, and
 * ::h1_feed, ::h1_finish and ::h1_tick act on any that has passed before
 * doing anything else.
 */

#include <ghoti.io/http-server/macros.h>

#include "engine_internal.h"
#include "rate_internal.h"
#include "policy_internal.h"
#include "../message/message_internal.h"

#include <ghoti.io/cutil/allocator.h>
#include <ghoti.io/http/headers.h>
#include <ghoti.io/http/parser.h>
#include <ghoti.io/http/request.h>

#include <stdio.h>
#include <string.h>

/** Bytes of a request head kept to recognize the HTTP/2 preface. */
#define H1_PREFIX_BYTES 16

/**
 * What the shortest request line has around its target: "GET", two spaces
 * and "HTTP/1.1".
 */
static const size_t kShortestLineAround = 13;

/** The start of the HTTP/2 connection preface (RFC 9113 section 3.4). */
static const char kH2Preface[] = "PRI * HTTP/2.0\r\n";

/**
 * Output kept free for the engine's own responses: the longest it writes
 * itself (a status line, `Date`, `Strict-Transport-Security`,
 * `Content-Length: 0` and `Connection: close`) is about 200 bytes. It is allocated at the start, and
 * every other write leaves it free after itself, so a refusal (503 for want
 * of memory above all) never needs an allocation to be written, however full
 * the output is.
 */
#define H1_OUTPUT_RESERVE 256

/** Events waiting to be reported, at most. */
#define H1_PENDING_MAX 4

/** Where the reading of the connection is. */
typedef enum H1Read {
  /** Between requests: waiting for the first byte of one (idle timeout). */
  H1_READ_IDLE = 1,
  /** Some of a request head has arrived (head timeout). */
  H1_READ_HEAD,
  /** The exchange's request content is arriving (body progress). */
  H1_READ_BODY,
  /** The request is complete and its response is not: reading waits. */
  H1_READ_WAIT,
  /**
   * The response is complete and the rest of the request's content is read
   * and discarded, to keep the connection (RFC 9112 section 9.3).
   */
  H1_READ_DISCARD,
  /** No further request is read on this connection. */
  H1_READ_STOPPED
} H1Read;

/** Where the response of the exchange is. */
typedef enum H1Write {
  H1_WRITE_NONE = 1, ///< No final response head yet.
  H1_WRITE_BODY,     ///< The final head is written; content may follow.
  H1_WRITE_DONE      ///< The response is complete.
} H1Write;

/** The exchange in progress; id 0 when there is none. */
typedef struct H1Exchange {
  uint64_t id;
  int cancelled;            ///< Canceled by the engine, not yet let go.
  GHSRV_RequestHead head;   ///< As reported; points into the codec's request.
  unsigned version_minor;   ///< 0 for HTTP/1.0, 1 for HTTP/1.1.
  int is_head;              ///< The method is HEAD.
  int no_response_content;  ///< The response may carry none (205).
  int request_close;        ///< HTTP/1.0, or `Connection: close`.
  GHSRV_ExchangeState st;   ///< What the message layer's rules read.
  GHTTP_Framing framing;    ///< The request content's framing.
  uint64_t length;          ///< Its Content-Length, with LENGTH framing.
  uint64_t received;        ///< Content bytes read so far.
  size_t unread;            ///< Reported and not yet taken by the application.
  H1Write wr;
  GHSRV_SentLength sent;    ///< The response content's length check.
  int chunked;              ///< The response is chunked.
  int close_delimited;      ///< The response's content ends with the connection.
  int closing;              ///< The response says `Connection: close`.
  int https;                ///< The request came from its client over TLS.
  int https_known;          ///< `https` is set: the head's target was read.
} H1Exchange;

/** The engine's state. */
typedef struct H1 {
  GHSRV_Engine * e;
  GHTTP_Parser * parser;
  H1Read rd;
  H1Exchange x;
  uint64_t next_id;
  int draining;
  uint64_t drain_deadline;
  int peer_eof;
  int upgraded;              ///< Switched protocols: the WebSocket owns the connection.

  // The output, bytes [out_off, out_off + out_len) of out.
  uint8_t * out;
  size_t out_off;
  size_t out_len;
  size_t out_cap;

  // Events to report before anything else, oldest first.
  GHSRV_EngineEvent pending[H1_PENDING_MAX];
  size_t pending_count;
  int own_write;             ///< Writing the engine's own response.
  GHSRV_H1Fault fault;       ///< A fault the tests asked for.

  // What a reported head and trailer section point at.
  GHSRV_Field * fields;
  size_t fields_cap;
  GHSRV_Field * trailers;
  size_t trailers_cap;
  /** An absolute-form target with an empty path and a query, rebuilt. */
  char * target;
  size_t target_cap;

  uint8_t prefix[H1_PREFIX_BYTES];
  size_t prefix_len;
  /**
   * The request line as read so far: where it is (0 the method or the empty
   * lines before it, 1 the target, 2 the rest, 3 ended) and the target's
   * length, so that a line too long can be told apart by its target.
   */
  int line_part;
  size_t line_target_len;
  size_t max_line;           ///< The codec's line limit, CRLF excluded.

  // Timers: each a start, measured against the clock.
  uint64_t idle_start;
  uint64_t head_start;
  int head_early;    ///< The head being read began in early data.
  int head_octet;    ///< An octet of the request itself has arrived, after
                     ///< any empty lines before it.
  GHSRV_Rate body;           ///< The request content's clocks (rate.c).
  int body_on;               ///< The body timers run for this exchange.
  GHSRV_Rate wr;             ///< What is written: the last progress, or output's start.
  int write_win_running;
  int linger_running;
  uint64_t linger_start;
  size_t linger_discarded;
} H1;

// ---- Small helpers ----------------------------------------------------------

static H1 * state_of(const GHSRV_Engine * e) {
  return (H1 *)e->state;
}

static uint64_t add_sat(uint64_t a, uint64_t b) {
  return a > UINT64_MAX - b ? UINT64_MAX : a + b;
}

static int lower_ascii(int c) {
  return c >= 'A' && c <= 'Z' ? c + ('a' - 'A') : c;
}

static int name_is(const char * s, size_t n, const char * lit) {
  size_t m = strlen(lit);
  if (n != m) {
    return 0;
  }
  for (size_t i = 0; i < n; i++) {
    if (lower_ascii((unsigned char)s[i]) != lit[i]) {
      return 0;
    }
  }
  return 1;
}

static int is_ows(char c) {
  return c == ' ' || c == '\t';
}

// Call fn for each member of a comma-separated list (RFC 9110 section 5.6.1),
// trimmed, empty members skipped; stops when fn returns non-zero.
static int list_any(const char * v, size_t n,
    int (*fn)(const char * m, size_t len, void * user), void * user) {
  size_t i = 0;
  while (i <= n) {
    size_t j = i;
    while (j < n && v[j] != ',') {
      j++;
    }
    size_t a = i;
    size_t b = j;
    while (a < b && is_ows(v[a])) {
      a++;
    }
    while (b > a && is_ows(v[b - 1])) {
      b--;
    }
    if (b > a && fn(v + a, b - a, user)) {
      return 1;
    }
    i = j + 1;
  }
  return 0;
}

static int member_is_close(const char * m, size_t len, void * user) {
  (void)user;
  return name_is(m, len, "close");
}

// Counts members, and whether any is other than "chunked".
typedef struct CodingCount {
  size_t count;
  int other;
} CodingCount;

static int count_coding(const char * m, size_t len, void * user) {
  CodingCount * c = (CodingCount *)user;
  c->count++;
  if (!name_is(m, len, "chunked")) {
    c->other = 1;
  }
  return 0;
}

// ---- Output -----------------------------------------------------------------

static int out_reserve(H1 * h, size_t more) {
  // Everything but the engine's own response leaves the reserve free.
  if (!h->own_write) {
    if (more > SIZE_MAX / 2) {
      return 0;
    }
    more += H1_OUTPUT_RESERVE;
  }
  size_t used = h->out_off + h->out_len;
  if (more <= h->out_cap - used) {
    return 1;
  }
  if (h->out_off > 0) {
    memmove(h->out, h->out + h->out_off, h->out_len);
    h->out_off = 0;
    used = h->out_len;
    if (more <= h->out_cap - used) {
      return 1;
    }
  }
  if (more > SIZE_MAX / 2 - used) {
    return 0;
  }
  size_t cap = h->out_cap < 256 ? 256 : h->out_cap;
  while (cap < used + more) {
    cap *= 2;
  }
  uint8_t * p = gcu_allocator_realloc(h->e->allocator, h->out, cap);
  if (p == NULL) {
    return 0;
  }
  h->out = p;
  h->out_cap = cap;
  return 1;
}

static int out_put(H1 * h, const void * data, size_t n) {
  if (n == 0) {
    return 1;
  }
  if (!out_reserve(h, n)) {
    return 0;
  }
  memcpy(h->out + h->out_off + h->out_len, data, n);
  h->out_len += n;
  return 1;
}

static int out_str(H1 * h, const char * s) {
  return out_put(h, s, strlen(s));
}

// The write timers start when output starts to wait.
static void output_started(H1 * h, size_t before) {
  if (before == 0 && h->out_len > 0) {
    uint64_t now = h->e->now_ms;
    h->write_win_running = 1;
    ghsrv_rate_open_window(&h->wr, now);
  }
}

// As much waits to be written as the engine holds for the peer.
static int output_full(const H1 * h) {
  return h->out_len >= h->e->limits.output_max_bytes;
}

static void output_discard(H1 * h) {
  h->out_off = 0;
  h->out_len = 0;
  h->write_win_running = 0;
  h->wr.failed = 0;
}

// ---- Events -----------------------------------------------------------------

static void event_clear(GHSRV_EngineEvent * ev) {
  memset(ev, 0, sizeof *ev);
  ev->type = GHSRV_ENGINE_EVENT_NONE;
}

static void push_event(H1 * h, GHSRV_EngineEventType type, uint64_t exchange) {
  if (h->pending_count == H1_PENDING_MAX) {
    // Never reached: at most a cancellation, an end and a close wait. An
    // event that cannot be reported leaves the application's picture wrong,
    // so the connection is ended at once; its state says so, as there is no
    // room to report the close either.
    h->e->internal_errors++;
    ghsrv_engine_note_end(h->e, GHSRV_CONNECTION_INTERNAL);
    h->e->close_state = GHSRV_ENGINE_ABORTED;
    h->rd = H1_READ_STOPPED;
    h->linger_running = 0;
    output_discard(h);
    return;
  }
  GHSRV_EngineEvent * ev = &h->pending[h->pending_count++];
  event_clear(ev);
  ev->type = type;
  ev->exchange = exchange;
}

static int pop_event(H1 * h, GHSRV_EngineEvent * out) {
  if (h->pending_count == 0) {
    return 0;
  }
  *out = h->pending[0];
  memmove(&h->pending[0], &h->pending[1],
      (h->pending_count - 1) * sizeof h->pending[0]);
  h->pending_count--;
  return 1;
}

// An exchange the engine forgets takes its waiting events with it.
static void drop_events_of(H1 * h, uint64_t exchange) {
  size_t k = 0;
  for (size_t i = 0; i < h->pending_count; i++) {
    if (h->pending[i].exchange != exchange) {
      h->pending[k++] = h->pending[i];
    }
  }
  h->pending_count = k;
}

// ---- Reason phrases ---------------------------------------------------------

// The reason phrase registered for each status (RFC 9110 section 15, RFC 8297,
// RFC 8470, RFC 6585 and RFC 7725); a status with none gets an empty phrase,
// which the status line allows (RFC 9112 section 4).
static const char * reason_of(unsigned status) {
  switch (status) {
  case 100: return "Continue";
  case 101: return "Switching Protocols";
  case 103: return "Early Hints";
  case 200: return "OK";
  case 201: return "Created";
  case 202: return "Accepted";
  case 203: return "Non-Authoritative Information";
  case 204: return "No Content";
  case 205: return "Reset Content";
  case 206: return "Partial Content";
  case 300: return "Multiple Choices";
  case 301: return "Moved Permanently";
  case 302: return "Found";
  case 303: return "See Other";
  case 304: return "Not Modified";
  case 305: return "Use Proxy";
  case 307: return "Temporary Redirect";
  case 308: return "Permanent Redirect";
  case 400: return "Bad Request";
  case 401: return "Unauthorized";
  case 402: return "Payment Required";
  case 403: return "Forbidden";
  case 404: return "Not Found";
  case 405: return "Method Not Allowed";
  case 406: return "Not Acceptable";
  case 407: return "Proxy Authentication Required";
  case 408: return "Request Timeout";
  case 409: return "Conflict";
  case 410: return "Gone";
  case 411: return "Length Required";
  case 412: return "Precondition Failed";
  case 413: return "Content Too Large";
  case 414: return "URI Too Long";
  case 415: return "Unsupported Media Type";
  case 416: return "Range Not Satisfiable";
  case 417: return "Expectation Failed";
  case 421: return "Misdirected Request";
  case 422: return "Unprocessable Content";
  case 425: return "Too Early";
  case 426: return "Upgrade Required";
  case 428: return "Precondition Required";
  case 429: return "Too Many Requests";
  case 431: return "Request Header Fields Too Large";
  case 451: return "Unavailable For Legal Reasons";
  case 500: return "Internal Server Error";
  case 501: return "Not Implemented";
  case 502: return "Bad Gateway";
  case 503: return "Service Unavailable";
  case 504: return "Gateway Timeout";
  case 505: return "HTTP Version Not Supported";
  case 511: return "Network Authentication Required";
  default: return "";
  }
}

static int put_status_line(H1 * h, unsigned status) {
  char line[64];
  int n = snprintf(line, sizeof line, "HTTP/1.1 %u %s\r\n", status,
      reason_of(status));
  return n > 0 && (size_t)n < sizeof line && out_put(h, line, (size_t)n);
}

// `Date` on a final response, once the engine has a clock.
static int put_date(H1 * h) {
  char date[GHSRV_DATE_LENGTH + 1];
  int r = ghsrv_policy_date(h->e, date);
  if (r <= 0) {
    return r == 0;
  }
  return out_str(h, "Date: ") && out_put(h, date, GHSRV_DATE_LENGTH) &&
      out_str(h, "\r\n");
}

static int put_fields(H1 * h, const GHSRV_Field * f, size_t n) {
  for (size_t i = 0; i < n; i++) {
    if (!out_put(h, f[i].name, f[i].name_len) || !out_str(h, ": ") ||
        !out_put(h, f[i].value, f[i].value_len) || !out_str(h, "\r\n")) {
      return 0;
    }
  }
  return 1;
}

static int put_u64_field(H1 * h, const char * name, uint64_t v) {
  char line[64];
  int n = snprintf(line, sizeof line, "%s: %llu\r\n", name,
      (unsigned long long)v);
  return n > 0 && (size_t)n < sizeof line && out_put(h, line, (size_t)n);
}

// Whether the response goes to an https request over a secure transport,
// the only one a policy may be sent on (RFC 6797 sections 7.1 and 7.2): as
// the head was read, else the transport's.
static int https_exchange(const H1 * h) {
  return h->x.https_known ? h->x.https : h->e->secure;
}

// The listener's policy on a response the engine writes itself.
static int put_sts(H1 * h, unsigned status) {
  GHSRV_Field f;
  return !ghsrv_policy_hsts(h->e, https_exchange(h), status, &f) ||
      put_fields(h, &f, 1);
}

static int put_one_field(void * user, const GHSRV_Field * f) {
  return put_fields((H1 *)user, f, 1);
}

// The application's response fields, under the policy's rule for them.
static int put_response_fields(
    H1 * h, const GHSRV_Field * f, size_t n, unsigned status) {
  return ghsrv_policy_response_fields(
      h->e, https_exchange(h), status, f, n, put_one_field, h);
}

// A response the engine writes itself, for a refusal or a timeout: no
// content, and the connection closed after it (RFC 9112 section 9.6).
static int put_simple_response(H1 * h, unsigned status) {
  size_t before = h->out_len;
  h->own_write = 1;
  int ok = put_status_line(h, status) && put_date(h) &&
      put_sts(h, status) &&
      out_str(h, "Content-Length: 0\r\nConnection: close\r\n\r\n");
  h->own_write = 0;
  if (!ok) {
    h->out_len = before;
    return 0;
  }
  ghsrv_rate_set_grace(
      &h->wr, h->e->now_ms, h->e->timeouts.write_rate_grace_ms);
  output_started(h, before);
  h->e->answered = status;
  h->e->end.status = (uint16_t)status;
  ghsrv_engine_count_response(h->e, status);
  // A cancellation still to be reported says what the client was told.
  for (size_t i = 0; i < h->pending_count; i++) {
    if (h->pending[i].type == GHSRV_ENGINE_EVENT_CANCELLED) {
      h->pending[i].status = (uint16_t)status;
    }
  }
  return 1;
}

// ---- Closing ----------------------------------------------------------------

static void exchange_forget(H1 * h) {
  if (h->x.id != 0) {
    drop_events_of(h, h->x.id);
  }
  memset(&h->x, 0, sizeof h->x);
}

static void linger_start_if_flushed(H1 * h) {
  if (h->e->close_state == GHSRV_ENGINE_WRITE_DONE && h->out_len == 0 &&
      !h->linger_running) {
    h->linger_running = 1;
    h->linger_start = h->e->now_ms;
  }
}

// Whether a response whose content ends with the connection has begun it.
static int close_delimited_body(const H1 * h) {
  return h->x.id != 0 && h->x.wr == H1_WRITE_BODY && h->x.close_delimited;
}

// How the connection ends when such a response cannot be completed: in order
// it would read as complete, so it is reset, unless the transport has another
// way to say so and keeps what was written.
static GHSRV_EngineCloseState cut_close(const H1 * h) {
  return h->e->keep_cut_output ? GHSRV_ENGINE_CLOSED : GHSRV_ENGINE_ABORTED;
}

// Ends the connection now: CLOSED writes what is waiting, ABORTED drops it.
static void close_now(H1 * h, GHSRV_EngineCloseState how) {
  GHSRV_EngineCloseState was = h->e->close_state;
  if (was == GHSRV_ENGINE_CLOSED || was == GHSRV_ENGINE_ABORTED) {
    if (how == GHSRV_ENGINE_ABORTED) {
      h->e->close_state = how;
      output_discard(h);
    }
    return;
  }
  h->e->close_state = how;
  h->rd = H1_READ_STOPPED;
  h->linger_running = 0;
  if (close_delimited_body(h)) {
    h->e->response_cut = 1;
  }
  if (how == GHSRV_ENGINE_ABORTED) {
    output_discard(h);
  }
  push_event(h, GHSRV_ENGINE_EVENT_CLOSE, 0);
}

// The staged close (RFC 9112 section 9.6): write what is waiting, close the
// sending side, then read and discard for a bounded time. A peer that has
// already closed its side has nothing left to read.
static void staged_close(H1 * h) {
  h->rd = H1_READ_STOPPED;
  if (h->peer_eof) {
    close_now(h, GHSRV_ENGINE_CLOSED);
    return;
  }
  if (h->e->close_state == GHSRV_ENGINE_OPEN) {
    h->e->close_state = GHSRV_ENGINE_WRITE_DONE;
    h->linger_discarded = 0;
    linger_start_if_flushed(h);
  }
}

// A response cut off mid-content: the peer must see it
// incomplete. Chunked content and a declared length show that themselves, so
// the connection closes in order; content that ends with the connection
// would read as complete (RFC 9112 section 8).
static void cut_off_response(H1 * h) {
  int delimited = close_delimited_body(h);
  if (delimited) {
    h->e->response_cut = 1;
  }
  GHSRV_EngineCloseState how =
      delimited ? cut_close(h) : GHSRV_ENGINE_CLOSED;
  // Only the application cuts a response short this way.
  ghsrv_engine_note_end(h->e, GHSRV_CONNECTION_APPLICATION);
  exchange_forget(h);
  close_now(h, how);
}

// Why an exchange is canceled, as its event says it.
typedef struct H1Why {
  GHSRV_CancelCause cause;
  GHSRV_TimeoutKind timeout;
  GHSRV_RefusalCause refusal;
} H1Why;

static void cancel_exchange(H1 * h, H1Why why) {
  if (h->x.id != 0 && !h->x.cancelled) {
    h->x.cancelled = 1;
    push_event(h, GHSRV_ENGINE_EVENT_CANCELLED, h->x.id);
    GHSRV_EngineEvent * ev =
        h->pending_count > 0 ? &h->pending[h->pending_count - 1] : NULL;
    if (ev != NULL && ev->type == GHSRV_ENGINE_EVENT_CANCELLED) {
      ev->cause = why.cause;
      ev->timeout = why.timeout;
      ev->refusal = why.refusal;
    }
  }
}

// This library got something wrong: counted, then answered 500 and closed
// when no response has begun, or the response begun cut off. The exchange is
// cancelled, as nothing more of it can be trusted.
static void internal_failure(H1 * h) {
  h->e->internal_errors++;
  ghsrv_engine_note_end(h->e, GHSRV_CONNECTION_INTERNAL);
  const H1Why why = {GHSRV_CANCEL_ENGINE_FAILURE, 0, 0};
  cancel_exchange(h, why);
  GHSRV_EngineCloseState cs = h->e->close_state;
  if (cs == GHSRV_ENGINE_CLOSED || cs == GHSRV_ENGINE_ABORTED) {
    return;
  }
  if (h->x.id != 0 && h->x.wr == H1_WRITE_BODY) {
    close_now(h, h->x.close_delimited ? cut_close(h) : GHSRV_ENGINE_CLOSED);
    return;
  }
  h->rd = H1_READ_STOPPED;
  if (cs != GHSRV_ENGINE_OPEN || !put_simple_response(h, 500)) {
    close_now(h, GHSRV_ENGINE_CLOSED);
    return;
  }
  staged_close(h);
}

// A result of the shared message layer, or the fault a test asked for.
static GHSRV_Result rule_result(const H1 * h, GHSRV_Result r) {
  return h->fault == GHSRV_H1_FAULT_RULES ? GHSRV_ERR_INVALID : r;
}

// ---- Refusals ---------------------------------------------------------------

// The exchange state the rules read; with no exchange, the request head
// in progress (or, while discarding, the complete response before it).
static GHSRV_ExchangeState rule_state(const H1 * h) {
  if (h->x.id != 0) {
    return h->x.st;
  }
  GHSRV_ExchangeState st;
  memset(&st, 0, sizeof st);
  st.head_byte_seen = h->rd == H1_READ_HEAD;
  st.response_started = h->rd == H1_READ_DISCARD;
  return st;
}

// Acts on an outcome of the message layer: cancel, then respond and close or
// close.
static void apply_outcome(H1 * h, const GHSRV_Outcome * o, H1Why why) {
  if (o->cancel_handler) {
    cancel_exchange(h, why);
  }
  switch (o->action) {
  case GHSRV_OUTCOME_RESPOND_AND_CLOSE:
    h->rd = H1_READ_STOPPED;
    if (!put_simple_response(h, o->status)) {
      close_now(h, GHSRV_ENGINE_CLOSED);
      return;
    }
    staged_close(h);
    return;
  case GHSRV_OUTCOME_STAGED_CLOSE:
    staged_close(h);
    return;
  case GHSRV_OUTCOME_CLOSE:
    if (close_delimited_body(h)) {
      close_now(h, cut_close(h));
    } else {
      close_now(h, GHSRV_ENGINE_CLOSED);
    }
    return;
  default:
    // No other outcome is an HTTP/1.1 server's.
    internal_failure(h);
    return;
  }
}

// Whether a request head is being read and none has been reported: what ends
// it now is told to the session, which will hear of it no other way.
static int unreported(const H1 * h) {
  return h->x.id == 0 && h->rd == H1_READ_HEAD;
}

static void tell_refused(
    H1 * h, GHSRV_RefusalCause cause, GHSRV_TimeoutKind timeout) {
  if (h->e->refused == NULL) {
    return;
  }
  GHSRV_RefusedRequest r;
  memset(&r, 0, sizeof r);
  r.cause = cause;
  r.timeout = timeout;
  r.status = (uint16_t)h->e->answered;
  r.head = h->x.head.method != NULL ? &h->x.head : NULL;
  r.major = 1;
  r.minor = h->x.version_minor;
  h->e->refused(h->e->refused_user, &r);
}

// What a refusal is to the exchange it cancels.
static H1Why refusal_why(const H1 * h, GHSRV_RefusalCause cause) {
  H1Why why = {GHSRV_CANCEL_REFUSED, 0, cause};
  if (cause == GHSRV_REFUSE_MALFORMED) {
    why.cause = h->peer_eof ? GHSRV_CANCEL_CONNECTION_LOST
                            : GHSRV_CANCEL_CODEC_ERROR;
  } else if (cause == GHSRV_REFUSE_INTERNAL) {
    why.cause = GHSRV_CANCEL_ENGINE_FAILURE;
  }
  return why;
}

static void refuse(H1 * h, GHSRV_RefusalCause cause) {
  const int first = unreported(h);
  if (h->rd != H1_READ_DISCARD) {
    // What is discarded belongs to a request already answered.
    ghsrv_engine_count_refusal(h->e, cause);
  }
  if (h->peer_eof && cause == GHSRV_REFUSE_MALFORMED) {
    // Cut short by the peer's close, not written wrong.
    ghsrv_engine_note_end(h->e, GHSRV_CONNECTION_PEER_CLOSED);
  } else {
    ghsrv_engine_note_refusal(h->e, cause);
  }
  h->e->answered = 0;
  GHSRV_ExchangeState st = rule_state(h);
  GHSRV_Outcome o;
  if (rule_result(h, ghsrv_message_refusal_outcome(GHSRV_ROLE_SERVER,
                 GHSRV_ENGINE_HTTP1, cause, &st, &o)) != GHSRV_OK) {
    internal_failure(h);
  } else {
    apply_outcome(h, &o, refusal_why(h, cause));
  }
  if (first) {
    tell_refused(h, cause, 0);
  }
}

static void on_timeout(H1 * h, GHSRV_TimeoutKind which) {
  const int first = unreported(h) && which == GHSRV_TIMEOUT_H1_HEAD;
  const H1Why why = {which == GHSRV_TIMEOUT_DRAIN
          ? GHSRV_CANCEL_DRAIN_DEADLINE
          : GHSRV_CANCEL_TIMEOUT,
      which, 0};
  ghsrv_engine_count_timeout(h->e, which);
  ghsrv_engine_note_timeout(h->e, which);
  h->e->answered = 0;
  GHSRV_ExchangeState st = rule_state(h);
  GHSRV_Outcome o;
  if (rule_result(h, ghsrv_message_timeout_outcome(GHSRV_ROLE_SERVER,
                 GHSRV_ENGINE_HTTP1, which, &st, &o)) != GHSRV_OK) {
    internal_failure(h);
    return;
  }
  if (which == GHSRV_TIMEOUT_WRITE_PROGRESS || which == GHSRV_TIMEOUT_DRAIN) {
    // A peer that does not read would hold the output forever, and a drain
    // that has run out does not wait for it either.
    if (o.cancel_handler) {
      cancel_exchange(h, why);
    }
    close_now(h, GHSRV_ENGINE_ABORTED);
    return;
  }
  apply_outcome(h, &o, why);
  if (first) {
    tell_refused(h, 0, which);
  }
}

// The codec's refusal as a status (RFC 9112 sections 2.3, 3, 6.3 and 7.1.1;
// RFC 9110 sections 5.4 and 15.5.14).
static void refuse_codec(H1 * h, GHTTP_Result r) {
  switch (r) {
  case GHTTP_ERR_CORRUPT:
    refuse(h, GHSRV_REFUSE_MALFORMED);
    return;
  case GHTTP_ERR_UNSUPPORTED:
    // The HTTP/2 preface on an HTTP/1.1 connection is not a request: it is
    // closed without a response, which it could not read.
    if (h->prefix_len >= sizeof kH2Preface - 1 &&
        memcmp(h->prefix, kH2Preface, sizeof kH2Preface - 1) == 0) {
      ghsrv_engine_note_end(h->e, GHSRV_CONNECTION_CODEC_ERROR);
      close_now(h, GHSRV_ENGINE_CLOSED);
      return;
    }
    refuse(h, GHSRV_REFUSE_VERSION);
    return;
  case GHTTP_ERR_LIMIT:
    switch (ghttp_parser_limit_part(h->parser)) {
    case GHTTP_LIMIT_PART_METHOD:
      refuse(h, GHSRV_REFUSE_METHOD);
      return;
    case GHTTP_LIMIT_PART_TARGET:
      refuse(h, GHSRV_REFUSE_TARGET);
      return;
    case GHTTP_LIMIT_PART_START_LINE:
      // A line too long for its version is the target's fault when the
      // target alone leaves no room for the shortest line that could carry
      // it, "GET", two spaces and "HTTP/1.1": 414, as for a target cut off
      // (RFC 9112 section 3). Otherwise the line is malformed.
      if (h->line_part >= 1 &&
          h->line_target_len + kShortestLineAround > h->max_line) {
        refuse(h, GHSRV_REFUSE_TARGET);
      } else {
        refuse(h, GHSRV_REFUSE_MALFORMED);
      }
      return;
    case GHTTP_LIMIT_PART_FIELD_SECTION:
      refuse(h, GHSRV_REFUSE_FIELDS);
      return;
    case GHTTP_LIMIT_PART_BODY:
      refuse(h, GHSRV_REFUSE_BODY);
      return;
    case GHTTP_LIMIT_PART_CHUNK_SIZE:
    case GHTTP_LIMIT_PART_CHUNK_EXTENSION:
      refuse(h, GHSRV_REFUSE_CHUNK_LINE);
      return;
    case GHTTP_LIMIT_PART_TRAILER_SECTION:
      refuse(h, GHSRV_REFUSE_TRAILERS);
      return;
    case GHTTP_LIMIT_PART_NONE:
      break;
    }
    h->e->internal_errors++;
    refuse(h, GHSRV_REFUSE_INTERNAL);
    return;
  case GHTTP_ERR_OOM:
    refuse(h, GHSRV_REFUSE_OUT_OF_MEMORY);
    return;
  case GHTTP_ERR_INTERNAL:
    refuse(h, GHSRV_REFUSE_INTERNAL);
    return;
  default:
    // GHTTP_ERR_INVALID, or a result the codec does not return here: this
    // library called it wrong.
    h->e->internal_errors++;
    refuse(h, GHSRV_REFUSE_INTERNAL);
    return;
  }
}

// ---- Reading a request head -------------------------------------------------

static int fields_reserve(
    H1 * h, GHSRV_Field ** array, size_t * cap, size_t n) {
  if (n <= *cap) {
    return 1;
  }
  if (n > SIZE_MAX / sizeof **array) {
    return 0;
  }
  GHSRV_Field * p =
      gcu_allocator_realloc(h->e->allocator, *array, n * sizeof *p);
  if (p == NULL) {
    return 0;
  }
  *array = p;
  *cap = n;
  return 1;
}

// Copies the codec's fields into a reported array; 0 on OOM.
static int fields_from(H1 * h, const GHTTP_Headers * list,
    GHSRV_Field ** array, size_t * cap, size_t * out_n) {
  size_t n = ghttp_headers_count(list);
  if (!fields_reserve(h, array, cap, n)) {
    return 0;
  }
  for (size_t i = 0; i < n; i++) {
    GHTTP_Field f;
    if (ghttp_headers_at(list, i, &f) != GHTTP_OK) {
      return 0;
    }
    (*array)[i].name = f.name;
    (*array)[i].name_len = f.name_len;
    (*array)[i].value = f.value;
    (*array)[i].value_len = f.value_len;
  }
  *out_n = n;
  return 1;
}

static void fill_info(const H1 * h, GHSRV_MessageInfo * info) {
  memset(info, 0, sizeof *info);
  info->kind = GHSRV_ENGINE_HTTP1;
  info->version_minor = h->x.version_minor;
  info->method = h->x.head.method;
  info->method_len = h->x.head.method_len;
  info->fields = h->x.head.fields;
  info->field_count = h->x.head.field_count;
}

// An absolute-form target: the authority is the target's and `Host` is
// ignored (RFC 9112 section 3.2.2); the path and query become the target,
// and the scheme is the target's. Only "http" and "https" name an origin
// this server can be (RFC 9110 section 4.2); any other scheme is refused,
// as is an "http" or "https" URI with user information or an empty host
// (sections 4.2.1 and 4.2.4).
static int absolute_target(H1 * h, const char * t, size_t n) {
  size_t i = 0;
  while (i < n && t[i] != ':') {
    i++;
  }
  if (i + 3 > n || t[i + 1] != '/' || t[i + 2] != '/') {
    return 0;
  }
  if (name_is(t, i, "http")) {
    h->x.head.scheme = "http";
    h->x.head.scheme_len = 4;
  } else if (name_is(t, i, "https")) {
    h->x.head.scheme = "https";
    h->x.head.scheme_len = 5;
  } else {
    return 0;
  }
  size_t a = i + 3;
  size_t b = a;
  while (b < n && t[b] != '/' && t[b] != '?') {
    if (t[b] == '@') {
      return 0;
    }
    b++;
  }
  if (b == a || t[a] == ':') {
    return 0;
  }
  // The authority's grammar, which `Host` is held to by the codec (RFC 9112
  // section 3.2.2).
  GHTTP_Authority parsed;
  if (ghttp_authority_parse(t + a, b - a, &parsed) != GHTTP_OK) {
    return 0;
  }
  h->x.head.authority = t + a;
  h->x.head.authority_len = b - a;
  if (b == n) {
    // An empty path is "/", or "*" for OPTIONS (RFC 9112 section 3.2.4).
    int options = h->x.head.method_len == 7 &&
        memcmp(h->x.head.method, "OPTIONS", 7) == 0;
    h->x.head.target = options ? "*" : "/";
    h->x.head.target_len = 1;
  } else if (t[b] == '?') {
    // An empty path before a query: "/" goes in front of it.
    size_t need = 1 + (n - b);
    if (need > h->target_cap) {
      char * p = gcu_allocator_realloc(h->e->allocator, h->target, need);
      if (p == NULL) {
        return -1;
      }
      h->target = p;
      h->target_cap = need;
    }
    h->target[0] = '/';
    memcpy(h->target + 1, t + b, n - b);
    h->x.head.target = h->target;
    h->x.head.target_len = need;
  } else {
    h->x.head.target = t + b;
    h->x.head.target_len = n - b;
  }
  return 1;
}

static uint64_t parse_length(const char * v, size_t n) {
  uint64_t x = 0;
  for (size_t i = 0; i < n && v[i] >= '0' && v[i] <= '9'; i++) {
    x = x * 10 + (uint64_t)(v[i] - '0');
  }
  return x;
}

// The request target as reported: path and query, "*", or nothing for
// CONNECT; with the authority it names. 1 when done, 0 for a target or Host
// to refuse, -1 when memory ran out.
static int head_target(H1 * h, const GHTTP_Request * req) {
  GHTTP_TargetForm form;
  if (ghttp_request_target_form(req, &form) != GHTTP_OK) {
    return 0;
  }
  const char * t = ghttp_request_target(req);
  size_t tn = strlen(t);
  const char * host = NULL;
  size_t host_len = 0;
  size_t host_count = 0;
  for (size_t i = 0; i < h->x.head.field_count; i++) {
    const GHSRV_Field * f = &h->x.head.fields[i];
    if (name_is(f->name, f->name_len, "host")) {
      host = f->value;
      host_len = f->value_len;
      host_count++;
    }
  }
  // More than one Host is refused in every version (RFC 9112 section 3.2).
  if (host_count > 1) {
    return 0;
  }
  if ((host != NULL && !ghsrv_policy_authority(host, host_len, 0)) ||
      !ghsrv_policy_one_length(h->x.head.fields, h->x.head.field_count)) {
    return 0;
  }
  switch (form) {
  case GHTTP_TARGET_ORIGIN:
  case GHTTP_TARGET_ASTERISK:
    h->x.head.target = t;
    h->x.head.target_len = tn;
    h->x.head.authority = host != NULL ? host : "";
    h->x.head.authority_len = host_len;
    break;
  case GHTTP_TARGET_ABSOLUTE:
    return absolute_target(h, t, tn);
  case GHTTP_TARGET_AUTHORITY:
    if (!ghsrv_policy_authority(t, tn, 1)) {
      return 0;
    }
    h->x.head.authority = t;
    h->x.head.authority_len = tn;
    h->x.head.target = NULL;
    h->x.head.target_len = 0;
    h->x.head.scheme = NULL;
    h->x.head.scheme_len = 0;
    return 1;
  }
  // The scheme is the connection's (RFC 9112 section 3.3).
  h->x.head.scheme = h->e->secure ? "https" : "http";
  h->x.head.scheme_len = h->e->secure ? 5 : 4;
  return 1;
}

static void body_timers_start(H1 * h) {
  uint64_t now = h->e->now_ms;
  ghsrv_rate_start(&h->body, now, h->e->timeouts.body_rate_grace_ms);
  h->body_on = 1;
}

// The body timers start again from now, keeping the grace period: reading
// resumes after the application caught up, or the rest of a request is
// discarded after its response. A window begun before is not the peer's.
static void body_timers_restart(H1 * h, uint64_t now) {
  ghsrv_rate_restart(&h->body, now);
  h->body_on = 1;
}

// Whether a 100 (Continue) is still owed for the exchange's request: the
// client may be waiting for it before it sends any content.
static int continue_owed(const H1 * h) {
  GHSRV_MessageInfo info;
  fill_info(h, &info);
  GHSRV_ExpectAction a = GHSRV_EXPECT_NONE;
  return ghsrv_message_expect(GHSRV_ROLE_SERVER, &info,
             GHSRV_EXPECT_AT_CONTENT_WANTED, &h->x.st, &a) == GHSRV_OK &&
      a == GHSRV_EXPECT_CONTINUE;
}

// The `Host` the application reads is the request's authority: with an
// absolute-form target or a proxy's forwarded host, what the client sent is
// not it (RFC 9112 section 3.2.2). 0 when memory ran out.
static int agree_host(H1 * h) {
  const char * authority = h->x.head.authority;
  size_t len = h->x.head.authority_len;
  size_t n = h->x.head.field_count;
  int found = ghsrv_policy_agree_host(h->fields, n, authority, len);
  if (found || len == 0) {
    return 1;
  }
  if (!fields_reserve(h, &h->fields, &h->fields_cap, n + 1)) {
    return 0;
  }
  GHSRV_Field host = {"Host", 4, authority, len};
  h->fields[n] = host;
  h->x.head.fields = h->fields;
  h->x.head.field_count = n + 1;
  return 1;
}

// The head is complete: check what the codec leaves to the server, then
// start the exchange and report it.
static void on_head(H1 * h, GHSRV_EngineEvent * ev) {
  const GHTTP_Request * req = ghttp_parser_request(h->parser);
  GHTTP_Framing framing = ghttp_parser_framing(h->parser);
  h->e->head_early = h->head_early;
  memset(&h->x, 0, sizeof h->x);
  h->x.st.head_byte_seen = 1;
  h->x.version_minor = (unsigned)ghttp_request_version(req);
  const char * method = ghttp_request_method(req);
  h->x.head.method = method;
  h->x.head.method_len = strlen(method);
  h->x.is_head = h->x.head.method_len == 4 && memcmp(method, "HEAD", 4) == 0;
  size_t n = 0;
  if (!fields_from(h, ghttp_request_headers_const(req), &h->fields,
          &h->fields_cap, &n)) {
    refuse(h, GHSRV_REFUSE_OUT_OF_MEMORY);
    return;
  }
  h->x.head.fields = n > 0 ? h->fields : NULL;
  h->x.head.field_count = n;
  h->x.framing = framing;

  // A transfer coding other than chunked alone is not implemented (RFC 9112
  // section 6.1, RFC 9110 section 15.6.2): the codec accepts any list that
  // ends in chunked.
  CodingCount codings = {0, 0};
  int close_token = 0;
  for (size_t i = 0; i < n; i++) {
    const GHSRV_Field * f = &h->fields[i];
    if (name_is(f->name, f->name_len, "transfer-encoding")) {
      list_any(f->value, f->value_len, count_coding, &codings);
    } else if (name_is(f->name, f->name_len, "connection")) {
      close_token |= list_any(f->value, f->value_len, member_is_close, NULL);
    } else if (name_is(f->name, f->name_len, "content-length")) {
      h->x.length = parse_length(f->value, f->value_len);
    }
  }
  h->x.st.no_content = framing == GHTTP_FRAMING_NONE ||
      (framing == GHTTP_FRAMING_LENGTH && h->x.length == 0);
  if (framing == GHTTP_FRAMING_CHUNKED &&
      (codings.count != 1 || codings.other)) {
    refuse(h, GHSRV_REFUSE_TRANSFER_CODING);
    return;
  }
  int target = head_target(h, req);
  if (target <= 0) {
    refuse(h, target < 0 ? GHSRV_REFUSE_OUT_OF_MEMORY : GHSRV_REFUSE_MALFORMED);
    return;
  }
  GHTTP_TargetForm form = GHTTP_TARGET_ORIGIN;
  (void)ghttp_request_target_form(req, &form);
  int https = 0;
  int cause = ghsrv_policy_check_head(
      h->e, &h->x.head, form == GHTTP_TARGET_ABSOLUTE, &https);
  h->x.https = https;
  h->x.https_known = 1;
  if (cause != 0) {
    refuse(h, (GHSRV_RefusalCause)cause);
    return;
  }
  // A CONNECT's authority is where to connect to, not the host asked.
  if (form != GHTTP_TARGET_AUTHORITY && !agree_host(h)) {
    refuse(h, GHSRV_REFUSE_OUT_OF_MEMORY);
    return;
  }
  // HTTP/1.0 is answered with the connection closed (RFC 9112 appendix
  // C.2.2), and so is a request that says close (section 9.6).
  h->x.request_close = h->x.version_minor == 0 || close_token;

  // A server that is draining starts no new request.
  if (h->draining) {
    refuse(h, GHSRV_REFUSE_DRAINING);
    return;
  }
  // An expectation other than 100-continue cannot be met: 417 (RFC 9110
  // section 10.1.1).
  GHSRV_MessageInfo info;
  fill_info(h, &info);
  GHSRV_ExpectAction expect;
  if (ghsrv_message_expect(GHSRV_ROLE_SERVER, &info, GHSRV_EXPECT_AT_HEAD,
          &h->x.st, &expect) != GHSRV_OK) {
    h->e->internal_errors++;
    refuse(h, GHSRV_REFUSE_INTERNAL);
    return;
  }
  if (expect == GHSRV_EXPECT_FAILED) {
    refuse(h, GHSRV_REFUSE_EXPECTATION);
    return;
  }

  h->x.id = ++h->next_id;
  h->x.st.dispatched = 1;
  h->x.wr = H1_WRITE_NONE;
  h->rd = H1_READ_BODY;
  h->body_on = 0;
  // A client that expects 100 (Continue) may wait for it before sending
  // content, so the body timers wait for the 100, or for the first byte of
  // content if the client sends without waiting (RFC 9110 section 10.1.1).
  if (framing != GHTTP_FRAMING_NONE && !continue_owed(h)) {
    body_timers_start(h);
  }
  ev->type = GHSRV_ENGINE_EVENT_HEAD;
  ev->exchange = h->x.id;
  ev->request = &h->x.head;
}

// The request is complete.
static void on_end(H1 * h, GHSRV_EngineEvent * ev) {
  if (h->rd == H1_READ_DISCARD) {
    // The rest of the content is read: the connection is kept.
    h->rd = H1_READ_IDLE;
    h->idle_start = h->e->now_ms;
    if (h->peer_eof) {
      ghsrv_engine_note_end(h->e, GHSRV_CONNECTION_PEER_CLOSED);
      close_now(h, GHSRV_ENGINE_CLOSED);
      pop_event(h, ev);
    } else if (h->draining) {
      ghsrv_engine_note_end(h->e, GHSRV_CONNECTION_DRAIN);
      staged_close(h);
    }
    return;
  }
  h->x.st.content_complete = 1;
  h->rd = H1_READ_WAIT;
  size_t n = 0;
  if (h->x.framing == GHTTP_FRAMING_CHUNKED &&
      ghttp_headers_count(ghttp_parser_trailers(h->parser)) > 0) {
    if (!fields_from(h, ghttp_parser_trailers(h->parser), &h->trailers,
            &h->trailers_cap, &n)) {
      refuse(h, GHSRV_REFUSE_OUT_OF_MEMORY);
      pop_event(h, ev);
      return;
    }
    ev->type = GHSRV_ENGINE_EVENT_TRAILERS;
    ev->exchange = h->x.id;
    ev->fields = h->trailers;
    ev->field_count = n;
    push_event(h, GHSRV_ENGINE_EVENT_END, h->x.id);
    return;
  }
  ev->type = GHSRV_ENGINE_EVENT_END;
  ev->exchange = h->x.id;
}

// ---- Timers -----------------------------------------------------------------

static int body_timing(const H1 * h) {
  if (h->e->close_state != GHSRV_ENGINE_OPEN || !h->body_on ||
      h->e->input_held) {
    return 0;
  }
  if (h->rd == H1_READ_DISCARD) {
    return 1;
  }
  return h->rd == H1_READ_BODY && h->x.framing != GHTTP_FRAMING_NONE &&
      h->x.unread < h->e->limits.h1_max_unread_body_bytes;
}

// Ends every rate window that has run its length by now, each judged by the
// bytes counted in it alone; a window below the floor fails its transfer.
static void roll_windows(H1 * h, uint64_t now) {
  const GHSRV_Timeouts * t = &h->e->timeouts;
  if (body_timing(h) && !h->body.failed) {
    ghsrv_rate_roll(&h->body, now, t->body_rate_window_ms,
        t->body_min_bytes_per_second);
  }
  if (h->write_win_running && h->out_len > 0 && !h->wr.failed) {
    ghsrv_rate_roll(&h->wr, now, t->write_rate_window_ms,
        t->write_min_bytes_per_second);
  }
}

static uint64_t min_u64(uint64_t a, uint64_t b) {
  return a < b ? a : b;
}

static uint64_t h1_next_deadline(const GHSRV_Engine * e) {
  const H1 * h = state_of(e);
  const GHSRV_Timeouts * t = &e->timeouts;
  if (h->pending_count > 0) {
    return e->now_ms;
  }
  GHSRV_EngineCloseState cs = e->close_state;
  if (cs == GHSRV_ENGINE_ABORTED) {
    return GHSRV_DEADLINE_NONE;
  }
  // Output waiting is bounded in every state that still writes it, a closing
  // one included: a peer that stops reading must not hold it forever.
  uint64_t d = GHSRV_DEADLINE_NONE;
  if (h->out_len > 0) {
    if (h->wr.failed) {
      return e->now_ms;
    }
    d = ghsrv_rate_stall_at(&h->wr, t->write_stall_ms);
    if (h->write_win_running) {
      d = min_u64(d, ghsrv_rate_window_end(&h->wr, t->write_rate_window_ms));
    }
  }
  if (cs == GHSRV_ENGINE_CLOSED) {
    return d;
  }
  if (h->draining) {
    d = min_u64(d, h->drain_deadline);
  }
  if (cs == GHSRV_ENGINE_WRITE_DONE) {
    if (h->linger_running) {
      d = min_u64(d, add_sat(h->linger_start, t->linger_ms));
    }
    return d;
  }
  switch (h->rd) {
  case H1_READ_IDLE:
    if (h->out_len == 0) {
      d = min_u64(d, add_sat(h->idle_start, t->h1_idle_ms));
    }
    break;
  case H1_READ_HEAD:
    d = min_u64(d, add_sat(h->head_start, t->h1_head_ms));
    break;
  default:
    break;
  }
  if (body_timing(h)) {
    if (h->body.failed) {
      return e->now_ms;
    }
    d = min_u64(d, ghsrv_rate_stall_at(&h->body, t->body_stall_ms));
    d = min_u64(d, ghsrv_rate_window_end(&h->body, t->body_rate_window_ms));
  }
  return d;
}

// Acts on the first timer that has passed by now, if any; 1 when one did.
static int run_timers(H1 * h, uint64_t now) {
  const GHSRV_Timeouts * t = &h->e->timeouts;
  roll_windows(h, now);
  GHSRV_EngineCloseState cs = h->e->close_state;
  if (cs == GHSRV_ENGINE_ABORTED) {
    return 0;
  }
  // Write progress first, and in a closing state too: output the peer does
  // not take is dropped with an abortive close.
  if (h->out_len > 0 &&
      (h->wr.failed || now >= ghsrv_rate_stall_at(&h->wr, t->write_stall_ms))) {
    h->wr.failed = 0;
    on_timeout(h, GHSRV_TIMEOUT_WRITE_PROGRESS);
    return 1;
  }
  if (cs == GHSRV_ENGINE_CLOSED) {
    return 0;
  }
  if (h->draining && now >= h->drain_deadline) {
    on_timeout(h, GHSRV_TIMEOUT_DRAIN);
    return 1;
  }
  if (cs == GHSRV_ENGINE_WRITE_DONE) {
    if (h->linger_running && now >= add_sat(h->linger_start, t->linger_ms)) {
      ghsrv_engine_count_timeout(h->e, GHSRV_TIMEOUT_LINGER);
      close_now(h, GHSRV_ENGINE_CLOSED);
      return 1;
    }
    return 0;
  }
  if (h->rd == H1_READ_IDLE && h->out_len == 0 &&
      now >= add_sat(h->idle_start, t->h1_idle_ms)) {
    on_timeout(h, GHSRV_TIMEOUT_H1_IDLE);
    return 1;
  }
  if (h->rd == H1_READ_HEAD && now >= add_sat(h->head_start, t->h1_head_ms)) {
    on_timeout(h, GHSRV_TIMEOUT_H1_HEAD);
    return 1;
  }
  if (body_timing(h) &&
      (h->body.failed ||
          now >= ghsrv_rate_stall_at(&h->body, t->body_stall_ms))) {
    h->body.failed = 0;
    on_timeout(h, GHSRV_TIMEOUT_BODY_PROGRESS);
    return 1;
  }
  return 0;
}

// ---- The table's entries ----------------------------------------------------

static GHSRV_Result h1_start(GHSRV_Engine * e) {
  H1 * h = gcu_allocator_calloc(e->allocator, 1, sizeof *h);
  if (h == NULL) {
    return GHSRV_ERR_OOM;
  }
  h->e = e;
  GHTTP_Limits cl;
  ghttp_limits_default(&cl);
  // The content cap is this library's, both ways: a chunk is bounded only
  // by what the content may still carry, so a chunk larger than the codec's
  // own default is not refused within a larger content cap, and one past the
  // cap is the content's limit (413), not the chunk line's (400).
  cl.max_body_bytes = e->limits.body_max_bytes;
  cl.max_chunk_size = e->limits.body_max_bytes;
  h->max_line = cl.max_line_length;
  if (ghttp_parser_create(GHTTP_PARSE_REQUEST, &cl, e->allocator, &h->parser) !=
      GHTTP_OK) {
    gcu_allocator_free(e->allocator, h);
    return GHSRV_ERR_OOM;
  }
  // Room for any response the engine writes itself, so that a refusal for
  // want of memory can still be answered.
  // The reserve itself, kept free from the start.
  if (!out_reserve(h, 0)) {
    ghttp_parser_destroy(h->parser);
    gcu_allocator_free(e->allocator, h);
    return GHSRV_ERR_OOM;
  }
  h->rd = H1_READ_IDLE;
  h->idle_start = e->now_ms;
  e->state = h;
  return GHSRV_OK;
}

static void h1_stop(GHSRV_Engine * e) {
  H1 * h = state_of(e);
  if (h == NULL) {
    return;
  }
  ghttp_parser_destroy(h->parser);
  gcu_allocator_free(e->allocator, h->out);
  gcu_allocator_free(e->allocator, h->fields);
  gcu_allocator_free(e->allocator, h->trailers);
  gcu_allocator_free(e->allocator, h->target);
  gcu_allocator_free(e->allocator, h);
  e->state = NULL;
}

// Content that arrived counts towards the body timers.
static void body_progress(H1 * h, size_t n) {
  if (n == 0) {
    return;
  }
  if (!h->body_on) {
    // Content arrived without waiting for the 100: its timers start now.
    body_timers_start(h);
  }
  uint64_t now = h->e->now_ms;
  ghsrv_rate_progress(&h->body, now, n);
}

// Follows the request line through bytes the parser has taken.
static void scan_line(H1 * h, const uint8_t * data, size_t n) {
  for (size_t i = 0; i < n && h->line_part < 3; i++) {
    uint8_t b = data[i];
    if (b == '\r' || b == '\n') {
      // Empty lines before the request line are skipped (RFC 9112 section
      // 2.2); otherwise the line has ended.
      if (h->line_part != 0 || h->line_target_len != 0) {
        h->line_part = 3;
      }
    } else if (b == ' ') {
      if (h->line_part == 0) {
        h->line_target_len = 0;
      }
      if (h->line_part < 2) {
        h->line_part++;
      }
    } else if (h->line_part == 0) {
      // A method byte: its length is not needed, only that one came.
      h->line_target_len = 1;
    } else if (h->line_part == 1) {
      h->line_target_len++;
    }
  }
}

static void keep_prefix(H1 * h, const uint8_t * data, size_t n) {
  size_t room = H1_PREFIX_BYTES - h->prefix_len;
  size_t take = n < room ? n : room;
  memcpy(h->prefix + h->prefix_len, data, take);
  h->prefix_len += take;
}

static GHSRV_Result h1_feed(GHSRV_Engine * e, uint64_t now_ms,
    const uint8_t * data, size_t len, size_t * out_consumed,
    GHSRV_EngineEvent * ev) {
  if (data == NULL) {
    static const uint8_t none = 0;
    data = &none;
  }
  H1 * h = state_of(e);
  *out_consumed = 0;
  event_clear(ev);
  if (pop_event(h, ev)) {
    return GHSRV_OK;
  }
  // A timer that has passed acts before the bytes are read; one whose
  // outcome reports nothing (a staged close) lets them be read after it.
  if (run_timers(h, now_ms) && pop_event(h, ev)) {
    return GHSRV_OK;
  }
  GHSRV_EngineCloseState cs = e->close_state;
  if (cs == GHSRV_ENGINE_CLOSED || cs == GHSRV_ENGINE_ABORTED) {
    return GHSRV_OK;
  }
  if (cs == GHSRV_ENGINE_WRITE_DONE) {
    // The staged close reads and discards, up to its bound.
    size_t bound = e->limits.linger_max_discard_bytes;
    size_t room = bound - h->linger_discarded;
    size_t take = len < room ? len : room;
    h->linger_discarded += take;
    *out_consumed = take;
    if (h->linger_discarded >= bound) {
      close_now(h, GHSRV_ENGINE_CLOSED);
      pop_event(h, ev);
    }
    return GHSRV_OK;
  }
  size_t cap = len;
  switch (h->rd) {
  case H1_READ_WAIT:
  case H1_READ_STOPPED:
    return GHSRV_OK;
  case H1_READ_IDLE:
    // A request is not begun while the responses before it wait to be
    // written: a client that sends and does not read would otherwise have the
    // server hold an answer for every request it can send.
    if (len == 0 || output_full(h)) {
      return GHSRV_OK;
    }
    h->rd = H1_READ_HEAD;
    h->head_early = 0;
    h->head_octet = 0;
    h->head_start = now_ms;
    h->prefix_len = 0;
    h->line_part = 0;
    h->line_target_len = 0;
    break;
  case H1_READ_HEAD:
  case H1_READ_DISCARD:
    break;
  case H1_READ_BODY: {
    size_t lim = e->limits.h1_max_unread_body_bytes;
    if (h->x.unread >= lim) {
      return GHSRV_OK;
    }
    if (cap > lim - h->x.unread) {
      cap = lim - h->x.unread;
    }
    break;
  }
  }

  size_t used_total = 0;
  for (;;) {
    size_t used = 0;
    GHTTP_Event cev = GHTTP_EVENT_NEED_MORE;
    if (h->rd == H1_READ_HEAD) {
      keep_prefix(h, data + used_total, cap - used_total);
      // Early bytes come before all others, so a request has some only if its
      // first octet is one. The empty lines a client may send before it (RFC
      // 9112 section 2.2) are no part of it.
      for (size_t i = used_total; !h->head_octet && i < cap; i++) {
        if (data[i] != '\r' && data[i] != '\n') {
          h->head_octet = 1;
          h->head_early = e->input_early;
        }
      }
    }
    GHTTP_Result r = ghttp_parser_feed(
        h->parser, data + used_total, cap - used_total, &used, &cev);
    if (h->fault == GHSRV_H1_FAULT_CODEC) {
      used = 0;
      r = GHTTP_ERR_INVALID;
    }
    if (h->rd == H1_READ_HEAD) {
      // A refused line is followed through what was offered: its target may
      // run on past the byte the parser stopped at.
      scan_line(h, data + used_total, r == GHTTP_OK ? used : cap - used_total);
    }
    if (r != GHTTP_OK) {
      // The bytes are the refused message's; none is parsed again.
      *out_consumed = used_total;
      refuse_codec(h, r);
      pop_event(h, ev);
      return GHSRV_OK;
    }
    if (h->rd == H1_READ_BODY || h->rd == H1_READ_DISCARD) {
      body_progress(h, used);
    }
    used_total += used;
    *out_consumed = used_total;
    switch (cev) {
    case GHTTP_EVENT_NEED_MORE:
      return GHSRV_OK;
    case GHTTP_EVENT_HEAD:
      if (h->rd == H1_READ_DISCARD) {
        // Never: the parser reports the end of a message before another head.
        e->internal_errors++;
        refuse(h, GHSRV_REFUSE_INTERNAL);
        pop_event(h, ev);
        return GHSRV_OK;
      }
      on_head(h, ev);
      if (ev->type == GHSRV_ENGINE_EVENT_NONE) {
        pop_event(h, ev);
      }
      return GHSRV_OK;
    case GHTTP_EVENT_BODY: {
      const void * body = NULL;
      size_t body_len = 0;
      ghttp_parser_body(h->parser, &body, &body_len);
      if (h->rd == H1_READ_DISCARD) {
        // Discarded, and read on.
        h->x.received += body_len;
        continue;
      }
      h->x.received += body_len;
      h->x.unread += body_len;
      h->x.st.content_received = 1;
      ev->type = GHSRV_ENGINE_EVENT_BODY;
      ev->exchange = h->x.id;
      ev->data = (const uint8_t *)body;
      ev->len = body_len;
      return GHSRV_OK;
    }
    case GHTTP_EVENT_END: {
      int was_discarding = h->rd == H1_READ_DISCARD;
      on_end(h, ev);
      if (was_discarding && ev->type == GHSRV_ENGINE_EVENT_NONE &&
          used_total < len) {
        // The discarded content is over and the next request follows in
        // the same bytes.
        size_t more = 0;
        GHSRV_Result r = h1_feed(
            e, now_ms, data + used_total, len - used_total, &more, ev);
        *out_consumed = used_total + more;
        return r;
      }
      return GHSRV_OK;
    }
    }
  }
}

static GHSRV_Result h1_finish(
    GHSRV_Engine * e, uint64_t now_ms, GHSRV_EngineEvent * ev) {
  H1 * h = state_of(e);
  event_clear(ev);
  if (pop_event(h, ev) ||
      (run_timers(h, now_ms) && pop_event(h, ev))) {
    // The peer has closed all the same, which what follows the event needs to
    // know.
    if (e->close_state != GHSRV_ENGINE_CLOSED &&
        e->close_state != GHSRV_ENGINE_ABORTED) {
      h->peer_eof = 1;
      if (e->close_state == GHSRV_ENGINE_WRITE_DONE) {
        close_now(h, GHSRV_ENGINE_CLOSED);
      }
    }
    return GHSRV_OK;
  }
  GHSRV_EngineCloseState cs = e->close_state;
  if (cs == GHSRV_ENGINE_CLOSED || cs == GHSRV_ENGINE_ABORTED) {
    return GHSRV_OK;
  }
  int first = !h->peer_eof;
  h->peer_eof = 1;
  if (cs == GHSRV_ENGINE_WRITE_DONE) {
    close_now(h, GHSRV_ENGINE_CLOSED);
    pop_event(h, ev);
    return GHSRV_OK;
  }
  switch (h->rd) {
  case H1_READ_IDLE:
    ghsrv_engine_note_end(e, GHSRV_CONNECTION_PEER_CLOSED);
    close_now(h, GHSRV_ENGINE_CLOSED);
    break;
  case H1_READ_HEAD:
  case H1_READ_BODY:
  case H1_READ_DISCARD: {
    // A message cut short is an error, never a complete message (RFC 9112
    // section 8).
    GHTTP_Event cev = GHTTP_EVENT_NEED_MORE;
    GHTTP_Result r = ghttp_parser_finish(h->parser, &cev);
    if (r != GHTTP_OK) {
      refuse_codec(h, r);
    } else if (h->rd == H1_READ_HEAD) {
      // Only empty lines had arrived, which come before a request.
      ghsrv_engine_note_end(e, GHSRV_CONNECTION_PEER_CLOSED);
      close_now(h, GHSRV_ENGINE_CLOSED);
    } else {
      // A request without content whose end was not yet reported.
      on_end(h, ev);
      if (ev->type != GHSRV_ENGINE_EVENT_NONE) {
        return GHSRV_OK;
      }
    }
    break;
  }
  case H1_READ_WAIT:
    // The peer has sent its last request and still reads the response; the
    // connection closes after it.
    break;
  case H1_READ_STOPPED:
    if (first) {
      close_now(h, GHSRV_ENGINE_CLOSED);
    }
    break;
  }
  pop_event(h, ev);
  return GHSRV_OK;
}

static int h1_wants_read(const GHSRV_Engine * e) {
  const H1 * h = state_of(e);
  switch (e->close_state) {
  case GHSRV_ENGINE_OPEN:
    break;
  case GHSRV_ENGINE_WRITE_DONE:
    return !h->peer_eof;
  default:
    return 0;
  }
  if (h->peer_eof) {
    return 0;
  }
  switch (h->rd) {
  case H1_READ_IDLE:
    return !output_full(h);
  case H1_READ_HEAD:
  case H1_READ_DISCARD:
    return 1;
  case H1_READ_BODY:
    return h->x.unread < e->limits.h1_max_unread_body_bytes;
  default:
    return 0;
  }
}

static const uint8_t * h1_output(const GHSRV_Engine * e, size_t * out_len) {
  const H1 * h = state_of(e);
  *out_len = h->out_len;
  return h->out_len > 0 ? h->out + h->out_off : NULL;
}

static GHSRV_Result h1_output_consume(
    GHSRV_Engine * e, uint64_t now_ms, size_t n) {
  H1 * h = state_of(e);
  if (n > h->out_len) {
    return GHSRV_ERR_INVALID;
  }
  if (n == 0) {
    return GHSRV_OK;
  }
  roll_windows(h, now_ms);
  if (h->write_win_running) {
    ghsrv_rate_progress(&h->wr, now_ms, n);
  } else {
    h->wr.last = now_ms;
  }
  h->out_off += n;
  h->out_len -= n;
  if (h->out_len == 0) {
    h->out_off = 0;
    h->write_win_running = 0;
    h->wr.failed = 0;
    if (h->rd == H1_READ_IDLE) {
      h->idle_start = now_ms;
    }
    linger_start_if_flushed(h);
  }
  return GHSRV_OK;
}

static GHSRV_Result h1_tick(
    GHSRV_Engine * e, uint64_t now_ms, GHSRV_EngineEvent * ev) {
  H1 * h = state_of(e);
  event_clear(ev);
  if (pop_event(h, ev)) {
    return GHSRV_OK;
  }
  if (run_timers(h, now_ms)) {
    pop_event(h, ev);
  }
  return GHSRV_OK;
}

// The exchange the application names: OK, INVALID or CANCELLED.
static GHSRV_Result known(const H1 * h, uint64_t exchange) {
  if (h->x.id == 0 || exchange != h->x.id) {
    return GHSRV_ERR_INVALID;
  }
  return h->x.cancelled ? GHSRV_ERR_CANCELLED : GHSRV_OK;
}

// The response is complete: keep the connection, discard the rest of the
// request, or close.
static void response_done(H1 * h) {
  h->x.wr = H1_WRITE_DONE;
  int complete = h->x.st.content_complete;
  // A drain that began after the head was written still ends the connection
  // here, after a complete response.
  int closing = h->x.closing || h->draining;
  exchange_forget(h);
  if (h->draining) {
    ghsrv_engine_note_end(h->e, GHSRV_CONNECTION_DRAIN);
  }
  if (closing) {
    staged_close(h);
    return;
  }
  if (h->peer_eof) {
    ghsrv_engine_note_end(h->e, GHSRV_CONNECTION_PEER_CLOSED);
    close_now(h, GHSRV_ENGINE_CLOSED);
    return;
  }
  if (complete) {
    h->rd = H1_READ_IDLE;
    h->idle_start = h->e->now_ms;
  } else {
    h->rd = H1_READ_DISCARD;
    // The discarding is timed from now: a window begun while the
    // application held the content back, or none at all, says nothing of the
    // peer (RFC 9112 section 9.3 keeps the connection).
    if (h->body_on) {
      body_timers_restart(h, h->e->now_ms);
    } else {
      body_timers_start(h);
    }
  }
}

// Whether the request's content can still arrive after the response, to be
// discarded within the drain bound; otherwise the response closes.
static int must_close_for_body(const H1 * h) {
  if (h->x.st.content_complete || h->x.framing == GHTTP_FRAMING_NONE) {
    return 0;
  }
  if (h->x.framing != GHTTP_FRAMING_LENGTH) {
    return 1;
  }
  uint64_t remaining = h->x.length - h->x.received;
  return remaining > (uint64_t)h->e->limits.h1_max_drain_bytes;
}

static GHSRV_Result h1_respond(GHSRV_Engine * e, uint64_t now_ms,
    uint64_t exchange, const GHSRV_ResponseHead * head, int end) {
  (void)now_ms;
  H1 * h = state_of(e);
  GHSRV_Result k = known(h, exchange);
  if (k != GHSRV_OK) {
    return k;
  }
  if (h->x.wr != H1_WRITE_NONE) {
    return GHSRV_ERR_INVALID;
  }
  unsigned status = head->status;
  GHSRV_MessageInfo request;
  fill_info(h, &request);
  GHSRV_MessageInfo info = request;
  info.status = head->status;
  info.fields = head->fields;
  info.field_count = head->field_count;
  if (ghsrv_message_check_fields(GHSRV_ROLE_SERVER, &info) != GHSRV_OK) {
    return GHSRV_ERR_INVALID;
  }
  size_t before = h->out_len;
  if (status < 200) {
    // 100 is the engine's to send, when the request's content is wanted;
    // 101 switches protocols, which needs an upgrade this engine does not
    // perform.
    if (status == 100 || status == 101 || head->declares_length) {
      return GHSRV_ERR_INVALID;
    }
    // No 1xx goes to an HTTP/1.0 client (RFC 9110 section 15.2): it is
    // informational, so it is dropped rather than refused.
    if (h->x.version_minor == 0) {
      return GHSRV_OK;
    }
    if (!put_status_line(h, status) ||
        !put_response_fields(h, head->fields, head->field_count, status) ||
        !out_str(h, "\r\n")) {
      h->out_len = before;
      return GHSRV_ERR_OOM;
    }
    output_started(h, before);
    return GHSRV_OK;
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
  // No Content-Length in a 204 (RFC 9110 section 8.6), and no content in a
  // 205 (section 15.3.6), whose framing still says so: a length of zero, or
  // chunked with only the last chunk.
  if (head->declares_length &&
      (status == 204 || (status == 205 && head->content_length > 0))) {
    return GHSRV_ERR_INVALID;
  }
  // A response that ends now with content declared is a short one.
  if (rule == GHSRV_CONTENT_FRAMED && end && head->declares_length &&
      head->content_length > 0) {
    return GHSRV_ERR_INVALID;
  }
  GHSRV_SentLength sent;
  if (ghsrv_message_length_start(&sent, rule, head->declares_length,
          head->content_length) != GHSRV_OK) {
    return GHSRV_ERR_INVALID;
  }
  GHSRV_ExpectAction expect;
  if (rule_result(h, ghsrv_message_expect(GHSRV_ROLE_SERVER, &request,
                 GHSRV_EXPECT_AT_FINAL_RESPONSE, &h->x.st, &expect)) !=
      GHSRV_OK) {
    internal_failure(h);
    return GHSRV_ERR_INVALID;
  }
  int closing = h->x.request_close || h->draining ||
      expect == GHSRV_EXPECT_CLOSE_AFTER || must_close_for_body(h);
  int chunked = 0;
  int close_delimited = 0;
  int ok = put_status_line(h, status) && put_date(h) &&
      put_response_fields(h, head->fields, head->field_count, status);
  if (ok && head->declares_length) {
    ok = put_u64_field(h, "Content-Length", head->content_length);
  } else if (ok && rule == GHSRV_CONTENT_FRAMED) {
    if (end) {
      ok = out_str(h, "Content-Length: 0\r\n");
    } else if (h->x.version_minor >= 1) {
      chunked = 1;
      ok = out_str(h, "Transfer-Encoding: chunked\r\n");
    } else {
      // No Transfer-Encoding to HTTP/1.0 (RFC 9112 section 6.1): the
      // content ends when the connection does.
      close_delimited = 1;
      closing = 1;
    }
  }
  if (ok && closing) {
    ok = out_str(h, "Connection: close\r\n");
  }
  if (ok) {
    ok = out_str(h, "\r\n");
  }
  if (!ok) {
    h->out_len = before;
    return GHSRV_ERR_OOM;
  }
  ghsrv_rate_set_grace(&h->wr, e->now_ms, e->timeouts.write_rate_grace_ms);
  output_started(h, before);
  ghsrv_engine_count_response(e, status);
  if (closing) {
    e->end.status = (uint16_t)status;
  }
  h->x.wr = H1_WRITE_BODY;
  h->x.st.response_started = 1;
  if (!h->body_on && h->x.framing != GHTTP_FRAMING_NONE &&
      !h->x.st.content_complete) {
    // No 100 will come now; what the client still sends is awaited.
    body_timers_start(h);
  }
  h->x.sent = sent;
  h->x.no_response_content = status == 205;
  h->x.chunked = chunked;
  h->x.close_delimited = close_delimited;
  h->x.closing = closing;
  if (end) {
    response_done(h);
  }
  return GHSRV_OK;
}

static GHSRV_Result h1_request(GHSRV_Engine * e, uint64_t now_ms,
    const GHSRV_RequestHead * head, int end, uint64_t * out_exchange) {
  // Never reached: engine.c refuses the call from a server engine.
  (void)now_ms;
  (void)head;
  (void)end;
  (void)out_exchange;
  e->internal_errors++;
  return GHSRV_ERR_INVALID;
}

// Ends the content: the last chunk, or the length met; a declared length not
// met cuts the response off.
static GHSRV_Result end_content(
    H1 * h, const GHSRV_Field * trailers, size_t trailer_count) {
  if (ghsrv_message_length_end(&h->x.sent) != GHSRV_OK) {
    cut_off_response(h);
    return GHSRV_ERR_INVALID;
  }
  if (h->x.chunked) {
    size_t before = h->out_len;
    if (!out_str(h, "0\r\n") || !put_fields(h, trailers, trailer_count) ||
        !out_str(h, "\r\n")) {
      h->out_len = before;
      return GHSRV_ERR_OOM;
    }
    output_started(h, before);
  }
  // Without chunks a trailer section has nowhere to go, and a recipient may
  // discard one anyway (RFC 9110 section 6.5.1).
  response_done(h);
  return GHSRV_OK;
}

static GHSRV_Result h1_send_body(GHSRV_Engine * e, uint64_t now_ms,
    uint64_t exchange, const uint8_t * data, size_t len, int end,
    size_t * out_accepted) {
  (void)now_ms;
  H1 * h = state_of(e);
  GHSRV_Result k = known(h, exchange);
  if (k != GHSRV_OK) {
    return k;
  }
  if (h->x.wr != H1_WRITE_BODY) {
    return GHSRV_ERR_INVALID;
  }
  size_t take = 0;
  if (len > 0) {
    if (h->x.sent.rule == GHSRV_CONTENT_NONE) {
      // A response to HEAD carries no content (RFC 9110 section 9.3.2); a
      // handler that serves GET and HEAD alike has it dropped. A 204 or 304
      // given content is a mistake.
      if (!h->x.is_head) {
        return GHSRV_ERR_INVALID;
      }
      take = len;
    } else if (h->x.no_response_content) {
      return GHSRV_ERR_INVALID;
    } else {
      if (h->x.sent.declared &&
          (uint64_t)len > h->x.sent.length - h->x.sent.sent) {
        return GHSRV_ERR_INVALID;
      }
      size_t bound = e->limits.output_max_bytes;
      size_t room = h->out_len < bound ? bound - h->out_len : 0;
      take = len < room ? len : room;
      if (take > 0) {
        size_t before = h->out_len;
        int ok = 1;
        if (h->x.chunked) {
          char size_line[32];
          int n = snprintf(size_line, sizeof size_line, "%zx\r\n", take);
          ok = n > 0 && out_put(h, size_line, (size_t)n);
          ok = ok && out_put(h, data, take) && out_str(h, "\r\n");
        } else {
          ok = out_put(h, data, take);
        }
        if (!ok) {
          h->out_len = before;
          return GHSRV_ERR_OOM;
        }
        if (rule_result(h, ghsrv_message_length_add(&h->x.sent, take)) !=
            GHSRV_OK) {
          h->out_len = before;
          internal_failure(h);
          return GHSRV_ERR_INVALID;
        }
        output_started(h, before);
      }
    }
  }
  *out_accepted = take;
  if (end && take == len) {
    return end_content(h, NULL, 0);
  }
  return GHSRV_OK;
}

static GHSRV_Result h1_send_trailers(GHSRV_Engine * e, uint64_t now_ms,
    uint64_t exchange, const GHSRV_Field * fields, size_t field_count) {
  (void)now_ms;
  H1 * h = state_of(e);
  GHSRV_Result k = known(h, exchange);
  if (k != GHSRV_OK) {
    return k;
  }
  if (h->x.wr != H1_WRITE_BODY) {
    return GHSRV_ERR_INVALID;
  }
  GHSRV_MessageInfo info;
  fill_info(h, &info);
  info.status = 200;
  info.fields = fields;
  info.field_count = field_count;
  if (ghsrv_message_check_trailers(GHSRV_ROLE_SERVER, &info) != GHSRV_OK) {
    return GHSRV_ERR_INVALID;
  }
  return end_content(h, fields, field_count);
}

static GHSRV_Result h1_consume(
    GHSRV_Engine * e, uint64_t now_ms, uint64_t exchange, size_t n) {
  H1 * h = state_of(e);
  GHSRV_Result k = known(h, exchange);
  if (k != GHSRV_OK) {
    return k;
  }
  if (n > h->x.unread) {
    return GHSRV_ERR_INVALID;
  }
  int was_paused = h->x.unread >= e->limits.h1_max_unread_body_bytes;
  h->x.unread -= n;
  if (was_paused && h->x.unread < e->limits.h1_max_unread_body_bytes) {
    // Reading resumes: the time it waited on the application is not the
    // peer's, so the timers start again from now.
    if (h->body_on) {
      body_timers_restart(h, now_ms);
    }
  }
  // The application wants the content: a 100 is due now if it is expected
  // and not yet answered (RFC 9110 section 10.1.1).
  GHSRV_MessageInfo info;
  fill_info(h, &info);
  GHSRV_ExpectAction expect;
  if (rule_result(h, ghsrv_message_expect(GHSRV_ROLE_SERVER, &info,
                 GHSRV_EXPECT_AT_CONTENT_WANTED, &h->x.st, &expect)) !=
      GHSRV_OK) {
    internal_failure(h);
    return GHSRV_ERR_INVALID;
  }
  if (expect == GHSRV_EXPECT_CONTINUE) {
    size_t before = h->out_len;
    if (!out_str(h, "HTTP/1.1 100 Continue\r\n\r\n")) {
      h->out_len = before;
      return GHSRV_ERR_OOM;
    }
    output_started(h, before);
    h->x.st.continue_sent = 1;
    // The client was told to send: its content is awaited from now.
    if (!h->body_on && h->x.framing != GHTTP_FRAMING_NONE &&
        !h->x.st.content_complete) {
      body_timers_start(h);
    }
  }
  return GHSRV_OK;
}

static GHSRV_Result h1_abort(
    GHSRV_Engine * e, uint64_t now_ms, uint64_t exchange) {
  (void)now_ms;
  H1 * h = state_of(e);
  GHSRV_Result k = known(h, exchange);
  if (k == GHSRV_ERR_INVALID) {
    return k;
  }
  if (k == GHSRV_ERR_CANCELLED) {
    exchange_forget(h);
    return GHSRV_ERR_CANCELLED;
  }
  // The peer sees no response, or an incomplete one.
  cut_off_response(h);
  return GHSRV_OK;
}

static GHSRV_Result h1_fail(
    GHSRV_Engine * e, uint64_t now_ms, uint64_t exchange) {
  (void)now_ms;
  H1 * h = state_of(e);
  GHSRV_Result k = known(h, exchange);
  if (k == GHSRV_ERR_INVALID) {
    return k;
  }
  if (k == GHSRV_ERR_CANCELLED) {
    exchange_forget(h);
    return GHSRV_ERR_CANCELLED;
  }
  if (h->x.wr != H1_WRITE_NONE) {
    cut_off_response(h);
    return GHSRV_OK;
  }
  // No head yet: the peer is told the server failed, and the connection,
  // whose state the failure leaves unknown, closes after it. The answer is
  // written while the exchange is still known: whether the request was https,
  // and so whether a policy goes with it, is the exchange's to say.
  ghsrv_engine_note_end(e, GHSRV_CONNECTION_APPLICATION);
  h->rd = H1_READ_STOPPED;
  int written = put_simple_response(h, 500);
  exchange_forget(h);
  if (!written) {
    close_now(h, GHSRV_ENGINE_CLOSED);
    return GHSRV_OK;
  }
  staged_close(h);
  return GHSRV_OK;
}

static GHSRV_Result h1_shutdown(
    GHSRV_Engine * e, uint64_t now_ms, uint64_t deadline_ms) {
  (void)now_ms;
  H1 * h = state_of(e);
  if (!h->draining || deadline_ms < h->drain_deadline) {
    h->drain_deadline = deadline_ms;
  }
  h->draining = 1;
  // Between requests there is nothing to finish.
  if (e->close_state == GHSRV_ENGINE_OPEN && h->rd == H1_READ_IDLE &&
      h->x.id == 0) {
    ghsrv_engine_note_end(e, GHSRV_CONNECTION_DRAIN);
    staged_close(h);
  }
  return GHSRV_OK;
}

unsigned ghsrv_h1_request_minor(const GHSRV_Engine * engine) {
  return state_of(engine)->x.version_minor;
}

GHSRV_Result ghsrv_h1_out_of_memory(
    GHSRV_Engine * engine, uint64_t now_ms, uint64_t exchange) {
  if (engine == NULL || engine->ops != &ghsrv_h1_server_ops ||
      now_ms < engine->now_ms || now_ms > GHSRV_TIME_MAX) {
    return GHSRV_ERR_INVALID;
  }
  H1 * h = state_of(engine);
  if (exchange == 0 || h->x.id != exchange || h->x.cancelled) {
    return GHSRV_ERR_INVALID;
  }
  engine->now_ms = now_ms;
  refuse(h, GHSRV_REFUSE_OUT_OF_MEMORY);
  return GHSRV_OK;
}

GHSRV_Result ghsrv_h1_over_budget(
    GHSRV_Engine * engine, uint64_t now_ms, uint64_t exchange) {
  if (engine == NULL || engine->ops != &ghsrv_h1_server_ops ||
      now_ms < engine->now_ms || now_ms > GHSRV_TIME_MAX) {
    return GHSRV_ERR_INVALID;
  }
  H1 * h = state_of(engine);
  if (exchange == 0 || h->x.id != exchange || h->x.cancelled) {
    return GHSRV_ERR_INVALID;
  }
  engine->now_ms = now_ms;
  refuse(h, GHSRV_REFUSE_OVER_BUDGET);
  return GHSRV_OK;
}

// RFC 8470 section 5.2. Written as the engine writes its refusals, from the
// room it keeps for them, but the connection is kept where it can be: the
// client sends the request again, on this connection, once it may.
GHSRV_Result ghsrv_h1_too_early(
    GHSRV_Engine * engine, uint64_t now_ms, uint64_t exchange) {
  if (engine == NULL || engine->ops != &ghsrv_h1_server_ops ||
      now_ms < engine->now_ms || now_ms > GHSRV_TIME_MAX) {
    return GHSRV_ERR_INVALID;
  }
  H1 * h = state_of(engine);
  if (exchange == 0 || h->x.id != exchange || h->x.cancelled ||
      h->x.wr != H1_WRITE_NONE) {
    return GHSRV_ERR_INVALID;
  }
  engine->now_ms = now_ms;
  ghsrv_engine_count_refusal(engine, GHSRV_REFUSE_TOO_EARLY);
  GHSRV_MessageInfo request;
  fill_info(h, &request);
  GHSRV_ExpectAction expect;
  if (rule_result(h, ghsrv_message_expect(GHSRV_ROLE_SERVER, &request,
                 GHSRV_EXPECT_AT_FINAL_RESPONSE, &h->x.st, &expect)) !=
      GHSRV_OK) {
    internal_failure(h);
    return GHSRV_OK;
  }
  const int closing = h->x.request_close || h->draining ||
      expect == GHSRV_EXPECT_CLOSE_AFTER || must_close_for_body(h);
  const size_t before = h->out_len;
  h->own_write = 1;
  const int ok = put_status_line(h, 425) && put_date(h) && put_sts(h, 425) &&
      out_str(h, "Content-Length: 0\r\n") &&
      (!closing || out_str(h, "Connection: close\r\n")) && out_str(h, "\r\n");
  h->own_write = 0;
  if (!ok) {
    h->out_len = before;
    close_now(h, GHSRV_ENGINE_CLOSED);
    return GHSRV_OK;
  }
  ghsrv_rate_set_grace(&h->wr, engine->now_ms,
      engine->timeouts.write_rate_grace_ms);
  output_started(h, before);
  engine->answered = 425;
  ghsrv_engine_count_response(engine, 425);
  if (closing) {
    engine->end.status = 425;
  }
  h->x.closing = closing;
  // Which also times what is left of the content to be discarded.
  response_done(h);
  return GHSRV_OK;
}

void ghsrv_h1_test_fault(GHSRV_Engine * engine, GHSRV_H1Fault fault) {
  if (engine != NULL && engine->ops == &ghsrv_h1_server_ops) {
    state_of(engine)->fault = fault;
  }
}


// ---- The WebSocket carrier -------------------------------------------------------

// Whether a refusal's fields name a protocol to upgrade to, which the
// `Connection` field must then say (RFC 9110 section 7.8).
static int offers_upgrade(const GHSRV_Field * fields, size_t count) {
  for (size_t i = 0; i < count; i++) {
    if (name_is(fields[i].name, fields[i].name_len, "upgrade")) {
      return 1;
    }
  }
  return 0;
}

GHSRV_Result ghsrv_h1_ws_answer(GHSRV_Engine * engine, uint64_t now_ms,
    uint64_t exchange, unsigned status, const GHSRV_Field * fields,
    size_t count, int upgrade) {
  if (engine == NULL || engine->ops != &ghsrv_h1_server_ops ||
      now_ms < engine->now_ms || now_ms > GHSRV_TIME_MAX ||
      (fields == NULL && count > 0)) {
    return GHSRV_ERR_INVALID;
  }
  H1 * h = state_of(engine);
  GHSRV_Result k = known(h, exchange);
  if (k != GHSRV_OK) {
    return k;
  }
  if (h->x.wr != H1_WRITE_NONE || engine->close_state != GHSRV_ENGINE_OPEN) {
    return GHSRV_ERR_INVALID;
  }
  engine->now_ms = now_ms;
  size_t before = h->out_len;
  if (upgrade) {
    // RFC 9110 section 7.8: the request is complete before the 101, and a 100
    // (Continue) the client was waiting for comes first, whether or not any
    // content came.
    if (status != 101 || !h->x.st.content_complete || h->x.version_minor < 1 ||
        h->draining) {
      return GHSRV_ERR_INVALID;
    }
    int ok = 1;
    GHSRV_MessageInfo info;
    fill_info(h, &info);
    if (ghsrv_message_expects_continue(&info) && !h->x.st.continue_sent) {
      ok = out_str(h, "HTTP/1.1 100 Continue\r\n\r\n");
    }
    ok = ok && put_status_line(h, 101) && put_fields(h, fields, count) &&
        out_str(h, "\r\n");
    if (!ok) {
      h->out_len = before;
      return GHSRV_ERR_OOM;
    }
    ghsrv_rate_set_grace(&h->wr, now_ms, engine->timeouts.write_rate_grace_ms);
    output_started(h, before);
    exchange_forget(h);
    h->rd = H1_READ_STOPPED;
    h->body_on = 0;
    h->upgraded = 1;
    return GHSRV_OK;
  }
  // A refusal: its fields as the handshake chose them, its content none, and
  // the connection closed after it (the bytes after the head cannot be told
  // from the next request's).
  if (status < 400) {
    return GHSRV_ERR_INVALID;
  }
  int ok = put_status_line(h, status) && put_date(h) &&
      put_response_fields(h, fields, count, status) &&
      out_str(h, "Content-Length: 0\r\n") &&
      out_str(h, offers_upgrade(fields, count)
              ? "Connection: close, Upgrade\r\n\r\n"
              : "Connection: close\r\n\r\n");
  if (!ok) {
    h->out_len = before;
    return GHSRV_ERR_OOM;
  }
  ghsrv_rate_set_grace(&h->wr, now_ms, engine->timeouts.write_rate_grace_ms);
  output_started(h, before);
  ghsrv_engine_count_response(engine, status);
  engine->end.status = (uint16_t)status;
  h->x.wr = H1_WRITE_BODY;
  h->x.closing = 1;
  response_done(h);
  return GHSRV_OK;
}

int ghsrv_h1_is_upgraded(const GHSRV_Engine * engine) {
  return engine != NULL && engine->ops == &ghsrv_h1_server_ops &&
      state_of(engine)->upgraded;
}

void ghsrv_h1_upgraded_end(
    GHSRV_Engine * engine, uint64_t now_ms, int abort, int peer_eof) {
  if (engine == NULL || engine->ops != &ghsrv_h1_server_ops ||
      now_ms < engine->now_ms || now_ms > GHSRV_TIME_MAX) {
    return;
  }
  H1 * h = state_of(engine);
  if (!h->upgraded) {
    return;
  }
  engine->now_ms = now_ms;
  if (peer_eof) {
    h->peer_eof = 1;
  }
  if (abort) {
    close_now(h, GHSRV_ENGINE_ABORTED);
  } else {
    // The server's FIN first (RFC 6455 section 7.1.1), then a bounded wait.
    staged_close(h);
  }
}

// The session holds the client's octets back for a question it has asked: the
// body's clocks are not the peer's for the wait, so they stop, and start again
// from the release, as they do after the application catches up.
static void h1_hold_input(GHSRV_Engine * e, uint64_t now_ms, int hold) {
  H1 * h = state_of(e);
  if (!hold && h->body_on) {
    body_timers_restart(h, now_ms);
  }
}

static size_t h1_unread_bound(const GHSRV_Engine * e) {
  return e->limits.h1_max_unread_body_bytes;
}

const GHSRV_EngineOps ghsrv_h1_server_ops = {
    h1_start,
    h1_stop,
    h1_feed,
    h1_finish,
    h1_wants_read,
    h1_output,
    h1_output_consume,
    h1_tick,
    h1_next_deadline,
    h1_respond,
    h1_request,
    h1_send_body,
    h1_send_trailers,
    h1_consume,
    h1_abort,
    h1_fail,
    h1_shutdown,
    1,
    ghsrv_h1_request_minor,
    h1_unread_bound,
    ghsrv_h1_over_budget,
    ghsrv_h1_too_early,
    ghsrv_h1_out_of_memory,
    NULL,
    NULL,
    h1_hold_input,
    NULL,
};
