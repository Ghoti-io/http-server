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
 * The WebSocket half of a session: the accept state machine, the handle's
 * calls, and the pump between the carrier and the WebSocket's own session
 * (ghoti.io/http/ws_session.h), which is called its engine here.
 *
 * **The session owns the WebSocket.** The HTTP engines know a request, a
 * 101 and, over HTTP/2, a tunnel; the WebSocket engine knows frames. This file
 * is the only place that knows both.
 *
 * **HTTP/1.1.** A handshake request is dispatched to the registration's hook,
 * not the handler. `accept` runs the handshake over the head (message layer);
 * a refusal is written at once and the connection closes after it; an
 * accepted one waits until the request is complete, reading and discarding
 * its content (RFC 9110 section 7.8; at most `ws_max_upgrade_body_bytes`,
 * counted from the first octet), then has the engine write the 100 owed and
 * the 101. The octets after the request, and every later one, are the
 * WebSocket engine's, never the parser's. Output is the HTTP engine's until it
 * is empty, then the WebSocket's, so nothing of the WebSocket's precedes the
 * 101. When the WebSocket ends the engine closes in stages (the server's FIN
 * first) or, if it was aborted, resets.
 *
 * **The handle.** The accepted request is the WebSocket. Deliveries are
 * copied into the request's own buffer, so that the view lasts until the next
 * read however far the engine reads on. `CLOSE` is delivered once, to a read,
 * and the library lets go of the request then.
 */

#include <ghoti.io/http-server/macros.h>

#include "session_private.h"

#include "../message/message_internal.h"
#include "../message/ws_message_internal.h"

#include <ghoti.io/cutil/allocator.h>
#include <ghoti.io/http/rate.h>
#include <ghoti.io/http/ws_session.h>

#include <stddef.h>
#include <stdint.h>
#include <string.h>

typedef enum WscState {
  /** Dispatched to the hook; not accepted. */
  WSC_CANDIDATE = 1,
  /** The handshake is accepted; the request is still being read and discarded. */
  WSC_ACCEPTING,
  /** The 101 (or 200) is written; the WebSocket engine runs. */
  WSC_OPEN,
  /** The request has been let go of; the engine may still be flushing. */
  WSC_ENDED
} WscState;

struct GHSRV_WsConn {
  GHSRV_Session * s;
  GHSRV_Request * r;       ///< The handle; NULL once let go.
  WscState state;
  GHTTP_WsSession * ws;
  GHSRV_Call * accept;     ///< The accept waiting for the request to end.
  GHSRV_WsHandshake hs;
  int has_hs;
  GHSRV_Field * resp;      ///< The 101's fields, owned.
  size_t resp_count;
  size_t body_seen;        ///< Content octets seen, from the first.
  int streaming;
  size_t compress_min;
  size_t max_message;
  size_t max_frame;
  int orphan;              ///< The application let go: deliveries are discarded.
  int input_end_sent;
  int carrier_ended;
  /** HTTP/2: the engine canceled the stream under the open WebSocket, and
   *  keeps its place until the application lets the request go. */
  int carrier_reset;
  int open;                ///< Accepted, and not yet ended.
  GHSRV_Call * sends;      ///< Sends waiting for room in the output.
  GHSRV_Call ** sends_tail;
  // How many sends have been queued and how many have left the queue; how
  // many had been queued when the message now with its reader was handed
  // over; and, the reader having returned, how many must have left before the
  // engine decodes on (0 when nothing waits for that).
  uint64_t sends_in;
  uint64_t sends_out;
  uint64_t sends_at_hold;
  uint64_t release_after;
  /** When to look again for a notice that could not be posted; 0 for never. */
  uint64_t recheck_at;
  // HTTP/2: the tunnel's own octets, in and out, and its places in the
  // session's lists.
  int h2;
  uint64_t exchange;
  uint8_t * in;            ///< Octets of the tunnel the engine has not taken.
  size_t in_at;            ///< Where in `in` those octets begin.
  size_t in_len;
  size_t in_cap;
  int peer_ended;          ///< The client ended its half of the stream.
  int dirty;               ///< In the session's list of tunnels to look at.
  size_t heap_at;          ///< Its place in the deadline heap, from 1; 0 for none.
  uint64_t deadline;
};

static const uint8_t kNone = 0;

/** How often a WebSocket whose peer's clocks stand still is looked at. */
#define WS_RECHECK_MS 1000u

static int is_http1(const GHSRV_Session * s) {
  return s->engine->kind == GHSRV_ENGINE_HTTP1;
}

// ---- HTTP/2: the lists a tunnel is in -----------------------------------------------

static int grow_list(GHSRV_Session * s, GHSRV_WsConn *** list, size_t * cap,
    size_t need) {
  if (need <= *cap) {
    return 1;
  }
  size_t n = *cap == 0 ? 8 : *cap * 2;
  GHSRV_WsConn ** p =
      gcu_allocator_realloc(s->allocator, *list, n * sizeof **list);
  if (p == NULL) {
    return 0;
  }
  *list = p;
  *cap = n;
  return 1;
}

// A tunnel is looked at when something happened to it, and not otherwise: the
// frames of one tunnel cost the others nothing.
static void mark_dirty(GHSRV_WsConn * wc) {
  GHSRV_Session * s = wc->s;
  if (!wc->h2 || wc->dirty) {
    return;
  }
  // Room was made for every tunnel when it was attached.
  s->wdirty[s->wdirty_n++] = wc;
  wc->dirty = 1;
}

static int heap_less(const GHSRV_WsConn * a, const GHSRV_WsConn * b) {
  return a->deadline < b->deadline;
}

static void heap_put(GHSRV_Session * s, size_t at, GHSRV_WsConn * wc) {
  s->wheap[at - 1] = wc;
  wc->heap_at = at;
}

static void heap_up(GHSRV_Session * s, size_t at) {
  GHSRV_WsConn * wc = s->wheap[at - 1];
  while (at > 1 && heap_less(wc, s->wheap[at / 2 - 1])) {
    heap_put(s, at, s->wheap[at / 2 - 1]);
    at /= 2;
  }
  heap_put(s, at, wc);
}

static void heap_down(GHSRV_Session * s, size_t at) {
  GHSRV_WsConn * wc = s->wheap[at - 1];
  for (;;) {
    size_t c = at * 2;
    if (c > s->wheap_n) {
      break;
    }
    if (c < s->wheap_n && heap_less(s->wheap[c], s->wheap[c - 1])) {
      c++;
    }
    if (!heap_less(s->wheap[c - 1], wc)) {
      break;
    }
    heap_put(s, at, s->wheap[c - 1]);
    at = c;
  }
  heap_put(s, at, wc);
}

static void heap_remove(GHSRV_Session * s, GHSRV_WsConn * wc) {
  size_t at = wc->heap_at;
  if (at == 0) {
    return;
  }
  wc->heap_at = 0;
  GHSRV_WsConn * last = s->wheap[--s->wheap_n];
  if (last != wc) {
    heap_put(s, at, last);
    heap_up(s, at);
    heap_down(s, last->heap_at);
  }
}

// Sets the tunnel's place in the heap to its engine's next deadline.
// A reader's return, or the application's release, that could not be posted to
// the connection leaves only a mark behind (GHSRV_Request.unseen), and a
// WebSocket whose peer's clocks stand still has no deadline that would bring
// the connection back to see it. So such a one has a deadline for that.
static void arm_recheck(GHSRV_WsConn * wc) {
  if (wc->state != WSC_OPEN || wc->carrier_ended || wc->orphan ||
      !ghttp_ws_session_waiting(wc->ws)) {
    wc->recheck_at = 0;
    return;
  }
  const uint64_t t = ghsrv_sess_now(wc->s);
  if (wc->recheck_at == 0 || wc->recheck_at <= t) {
    wc->recheck_at = ghttp_rate_add_sat(t, WS_RECHECK_MS);
  }
}

static uint64_t conn_deadline(const GHSRV_WsConn * wc) {
  uint64_t d = ghttp_ws_session_next_deadline(wc->ws);
  return wc->recheck_at != 0 && wc->recheck_at < d ? wc->recheck_at : d;
}

static void retime_conn(GHSRV_WsConn * wc) {
  GHSRV_Session * s = wc->s;
  uint64_t d = wc->ws != NULL && !wc->carrier_ended
      ? conn_deadline(wc)
      : GHSRV_DEADLINE_NONE;
  if (d == GHSRV_DEADLINE_NONE) {
    heap_remove(s, wc);
    return;
  }
  wc->deadline = d;
  if (wc->heap_at == 0) {
    s->wheap_n++;
    heap_put(s, s->wheap_n, wc);
  }
  heap_up(s, wc->heap_at);
  heap_down(s, wc->heap_at);
}

// The tunnel of an exchange; the tunnels are in the order of their streams,
// which only rise.
static GHSRV_WsConn * find_tunnel(const GHSRV_Session * s, uint64_t exchange) {
  size_t lo = 0;
  size_t hi = s->wtun_n;
  while (lo < hi) {
    size_t mid = lo + (hi - lo) / 2;
    if (s->wtun[mid]->exchange < exchange) {
      lo = mid + 1;
    } else {
      hi = mid;
    }
  }
  return lo < s->wtun_n && s->wtun[lo]->exchange == exchange ? s->wtun[lo]
                                                             : NULL;
}

// ---- Registration ----------------------------------------------------------------

int ghsrv_sessws_wants(const GHSRV_Session * s, const GHSRV_RequestHead * head) {
  if (s->config.ws_upgrade == NULL) {
    return 0;
  }
  return ghsrv_message_is_websocket_request(
      head, s->engine->kind, s->engine->ops->request_minor(s->engine));
}

int ghsrv_sessws_full(const GHSRV_Session * s) {
  // A tunnel the application has not let go of counts against the same bound
  // as the exchanges do, although the engine may have dropped its stream: an
  // application that never reads a CLOSE could otherwise have a client open
  // and close tunnels without end.
  return !is_http1(s) &&
      s->wtun_n >= s->engine->limits.h2_max_dispatched_streams;
}

int ghsrv_sessws_attach(GHSRV_Session * s, GHSRV_Request * r) {
  GHSRV_WsConn * wc = gcu_allocator_calloc(s->allocator, 1, sizeof *wc);
  if (wc == NULL) {
    return 0;
  }
  wc->s = s;
  wc->r = r;
  wc->state = WSC_CANDIDATE;
  wc->sends_tail = &wc->sends;
  wc->exchange = r->exchange;
  if (!is_http1(s)) {
    wc->h2 = 1;
    // A CONNECT has no content of its own (RFC 9110 section 9.3.6): a read
    // before the accept reports the end at once.
    r->content_end = 1;
    // A place in each list, made now, while a failure can still be answered:
    // later a tunnel that could not be marked or timed would be lost.
    if (!grow_list(s, &s->wtun, &s->wtun_cap, s->wtun_n + 1) ||
        !grow_list(s, &s->wdirty, &s->wdirty_cap, s->wtun_n + 1) ||
        !grow_list(s, &s->wheap, &s->wheap_cap, s->wtun_n + 1)) {
      gcu_allocator_free(s->allocator, wc);
      return 0;
    }
    s->wtun[s->wtun_n++] = wc;
  } else {
    s->wsc = wc;
  }
  r->ws = wc;
  return 1;
}

// ---- Small helpers ----------------------------------------------------------------

static GHSRV_WsEndClass end_class(uint16_t code) {
  switch (code) {
  case GHTTP_WS_CLOSE_NORMAL:
    return GHSRV_WS_END_NORMAL;
  case GHTTP_WS_CLOSE_GOING_AWAY:
    return GHSRV_WS_END_GOING_AWAY;
  case GHTTP_WS_CLOSE_PROTOCOL_ERROR:
  case GHTTP_WS_CLOSE_UNSUPPORTED_DATA:
  case GHTTP_WS_CLOSE_INVALID_PAYLOAD:
  case GHTTP_WS_CLOSE_MANDATORY_EXTENSION:
    return GHSRV_WS_END_PROTOCOL;
  case GHTTP_WS_CLOSE_NO_STATUS:
    return GHSRV_WS_END_NO_STATUS;
  case GHTTP_WS_CLOSE_ABNORMAL:
    return GHSRV_WS_END_ABNORMAL;
  case GHTTP_WS_CLOSE_POLICY_VIOLATION:
    return GHSRV_WS_END_POLICY;
  case GHTTP_WS_CLOSE_MESSAGE_TOO_BIG:
    return GHSRV_WS_END_TOO_BIG;
  case GHTTP_WS_CLOSE_INTERNAL_ERROR:
    return GHSRV_WS_END_INTERNAL;
  default:
    return GHSRV_WS_END_OTHER;
  }
}

// The WebSocket has ended, or is being freed: it is open no longer. Once.
static void uncount(GHSRV_WsConn * wc) {
  if (wc->open) {
    wc->open = 0;
    wc->s->stats.ws_ended[end_class(ghttp_ws_session_end_code(wc->ws))]++;
    if (wc->s->config.ws_open != NULL) {
      (void)gcu_atomic_size_fetch_sub(wc->s->config.ws_open, 1);
    }
  }
}

static void conn_free(GHSRV_WsConn * wc) {
  GHSRV_Session * s = wc->s;
  if (s->wsc == wc) {
    s->wsc = NULL;
    s->ws_upgraded = 0;
  }
  if (wc->h2) {
    heap_remove(s, wc);
    for (size_t i = 0; i < s->wdirty_n; i++) {
      if (s->wdirty[i] == wc) {
        s->wdirty[i] = s->wdirty[--s->wdirty_n];
        break;
      }
    }
    for (size_t i = 0; i < s->wtun_n; i++) {
      if (s->wtun[i] == wc) {
        memmove(s->wtun + i, s->wtun + i + 1,
            (s->wtun_n - i - 1) * sizeof *s->wtun);
        s->wtun_n--;
        break;
      }
    }
    gcu_allocator_free(s->allocator, wc->in);
  }
  if (wc->r != NULL && wc->r->ws == wc) {
    wc->r->ws = NULL;
  }
  uncount(wc);
  ghttp_ws_session_destroy(wc->ws);
  if (wc->has_hs) {
    ghsrv_message_ws_handshake_release(&wc->hs);
  }
  gcu_allocator_free(s->allocator, wc->resp);
  while (wc->sends != NULL) {
    GHSRV_Call * c = wc->sends;
    wc->sends = c->next;
    ghsrv_call_complete(c, GHSRV_ERR_CANCELLED);
  }
  if (wc->accept != NULL) {
    ghsrv_call_report_accept(wc->accept, GHSRV_ERR_CANCELLED, 0);
  }
  gcu_allocator_free(s->allocator, wc);
}

// The refusal for a request whose accept fails after the handshake judged it
// a handshake: answered by the engine, the accept told, the request let go.
static void refuse(GHSRV_WsConn * wc, unsigned status, const GHSRV_Field * fields,
    size_t count) {
  GHSRV_Session * s = wc->s;
  GHSRV_Request * r = wc->r;
  GHSRV_Result res = wc->h2
      ? ghsrv_h2_ws_answer(s->engine, ghsrv_sess_now(s), r->exchange, status,
            fields, count, 0)
      : ghsrv_h1_ws_answer(
            s->engine, ghsrv_sess_now(s), r->exchange, status, fields, count, 0);
  unsigned sent = status;
  if (res != GHSRV_OK) {
    // Not answerable (memory, or the exchange is gone): the failure the
    // engine itself answers.
    s->engine->answered = 0;
    (void)ghsrv_engine_fail(s->engine, ghsrv_sess_now(s), r->exchange);
    ghsrv_sess_note(r, GHSRV_REQUEST_OUT_OF_MEMORY);
    sent = s->engine->answered;
  } else {
    ghsrv_sess_note(r, GHSRV_REQUEST_COMPLETE);
  }
  ghsrv_sess_headed(s, r, sent);
  if (wc->accept != NULL) {
    GHSRV_Call * c = wc->accept;
    wc->accept = NULL;
    ghsrv_call_report_accept(c, GHSRV_ERR_REFUSED, status);
  }
  ghsrv_sess_let_go(s, r);
}

// ---- The handshake ----------------------------------------------------------------

typedef struct OriginCtx {
  GHSRV_Session * s;
  GHSRV_Request * r;
} OriginCtx;

static int origin_trampoline(void * ctx, const char * origin, size_t len) {
  OriginCtx * o = (OriginCtx *)ctx;
  return o->s->config.ws_origin_allowed != NULL &&
      o->s->config.ws_origin_allowed(
          o->r, origin, len, o->s->config.ws_user) != 0;
}

static int name_has_prefix(const GHSRV_Field * f, const char * prefix) {
  size_t n = strlen(prefix);
  if (f->name_len < n) {
    return 0;
  }
  for (size_t i = 0; i < n; i++) {
    char c = f->name[i];
    if (c >= 'A' && c <= 'Z') {
      c = (char)(c - 'A' + 'a');
    }
    if (c != prefix[i]) {
      return 0;
    }
  }
  return 1;
}

// The declared Content-Length of the head; 0 for none, SIZE_MAX for one that
// does not fit.
static size_t declared_length(const GHSRV_RequestHead * head) {
  for (size_t i = 0; i < head->field_count; i++) {
    const GHSRV_Field * f = &head->fields[i];
    if (f->name_len == 14 && name_has_prefix(f, "content-length")) {
      size_t v = 0;
      for (size_t k = 0; k < f->value_len; k++) {
        if (f->value[k] < '0' || f->value[k] > '9') {
          return 0;
        }
        size_t d = (size_t)(f->value[k] - '0');
        if (v > (SIZE_MAX - d) / 10) {
          return SIZE_MAX;
        }
        v = v * 10 + d;
      }
      return v;
    }
  }
  return 0;
}

// The refusal's fields from the codec's response: what the handshake chose,
// less what the engine writes itself.
static GHSRV_Result refusal_fields(const GHSRV_Allocator * a,
    GHTTP_Response * response, GHSRV_Field ** out, size_t * count) {
  const GHTTP_Headers * h = ghttp_response_headers_const(response);
  size_t n = ghttp_headers_count(h);
  GHSRV_Field * f = n > 0 ? gcu_allocator_malloc(a, n * sizeof *f) : NULL;
  if (n > 0 && f == NULL) {
    return GHSRV_ERR_OOM;
  }
  size_t k = 0;
  for (size_t i = 0; i < n; i++) {
    GHTTP_Field g;
    if (ghttp_headers_at(h, i, &g) != GHTTP_OK) {
      continue;
    }
    GHSRV_Field t = {g.name, g.name_len, g.value, g.value_len};
    if (name_has_prefix(&t, "content-length") && t.name_len == 14) {
      continue;
    }
    if (name_has_prefix(&t, "connection") && t.name_len == 10) {
      continue;
    }
    if (name_has_prefix(&t, "date") && t.name_len == 4) {
      continue;
    }
    f[k++] = t;
  }
  *out = f;
  *count = k;
  return GHSRV_OK;
}

// Answers a handshake the codec refused.
static void refuse_handshake(GHSRV_WsConn * wc) {
  GHSRV_Session * s = wc->s;
  GHSRV_Field * f = NULL;
  size_t n = 0;
  if (refusal_fields(s->allocator, wc->hs.response, &f, &n) != GHSRV_OK) {
    f = NULL;
    n = 0;
  }
  refuse(wc, wc->hs.status, f, n);
  gcu_allocator_free(s->allocator, f);
}

static void refuse_plain(GHSRV_WsConn * wc, unsigned status) {
  refuse(wc, status, NULL, 0);
}

// Builds the 101's fields: the handshake's, then the application's.
static int build_response(GHSRV_WsConn * wc, const GHSRV_WsOptions * o) {
  GHSRV_Session * s = wc->s;
  const GHTTP_Headers * h =
      ghttp_response_headers_const(wc->hs.response);
  size_t n = ghttp_headers_count(h);
  GHSRV_Field * f = gcu_allocator_malloc(
      s->allocator, (n + o->field_count + 1) * sizeof *f);
  if (f == NULL) {
    return 0;
  }
  size_t k = 0;
  for (size_t i = 0; i < n; i++) {
    GHTTP_Field g;
    if (ghttp_headers_at(h, i, &g) != GHTTP_OK) {
      continue;
    }
    GHSRV_Field t = {g.name, g.name_len, g.value, g.value_len};
    f[k++] = t;
  }
  for (size_t i = 0; i < o->field_count; i++) {
    f[k++] = o->fields[i];
  }
  wc->resp = f;
  wc->resp_count = k;
  return 1;
}

static int window_bits_ok(unsigned bits) {
  return bits == 0 || (bits >= 8 && bits <= 15);
}

static int options_valid(GHSRV_WsConn * wc, const GHSRV_WsOptions * o) {
  // Judged here, before the codec's own parameters narrow them to 8 bits.
  if (!window_bits_ok(o->deflate.server_max_window_bits) ||
      !window_bits_ok(o->deflate.client_max_window_bits)) {
    return 0;
  }
  GHSRV_MessageInfo info;
  memset(&info, 0, sizeof info);
  info.kind = wc->s->engine->kind;
  info.fields = o->fields;
  info.field_count = o->field_count;
  if (ghsrv_message_check_fields(&info) != GHSRV_OK) {
    return 0;
  }
  for (size_t i = 0; i < o->field_count; i++) {
    if (name_has_prefix(&o->fields[i], "sec-websocket-")) {
      return 0;
    }
  }
  return 1;
}

// What the handshake agreed, kept on the request for ghsrv_ws_agreed(); 0
// when memory ran out.
static int keep_agreed(GHSRV_WsConn * wc) {
  GHSRV_Request * r = wc->r;
  const GHTTP_WsNegotiated * n = &wc->hs.negotiated;
  if (r->ws_subprotocol == NULL) {
    const size_t len = strlen(n->subprotocol) + 1;
    r->ws_subprotocol = gcu_allocator_malloc(r->allocator, len);
    if (r->ws_subprotocol == NULL) {
      return 0;
    }
    memcpy(r->ws_subprotocol, n->subprotocol, len);
  }
  memset(&r->ws_deflate, 0, sizeof r->ws_deflate);
  if (n->deflate) {
    const GHTTP_WsDeflateParams * d = &n->deflate_params;
    r->ws_deflate.enabled = true;
    r->ws_deflate.server_takeover = !d->server_no_context_takeover;
    r->ws_deflate.client_takeover = !d->client_no_context_takeover;
    r->ws_deflate.server_max_window_bits =
        d->server_max_window_bits != 0 ? d->server_max_window_bits : 15;
    r->ws_deflate.client_max_window_bits =
        d->client_max_window_bits != 0 ? d->client_max_window_bits : 15;
  }
  return 1;
}

// The WebSocket's own caps lower the server's and never raise them; 0 is none.
static size_t lowered(size_t server, size_t own) {
  return own != 0 && own < server ? own : server;
}

static uint32_t clamp_u32(size_t v) {
  return v > UINT32_MAX ? UINT32_MAX : (uint32_t)v;
}

static void ws_timeout(const GHSRV_WsConn * wc, GHSRV_TimeoutKind which) {
  ghsrv_engine_count_timeout(wc->s->engine, which);
  if (!wc->h2) {
    ghsrv_engine_note_timeout(wc->s->engine, which);
  }
}

// Counts what the engine reports and, over HTTP/1.1, where the connection ends with
// the WebSocket, notes why. A tunnel's HTTP/2 connection goes on without it.
static void ws_report(void * ctx, GHTTP_WsSessionReport what, int detail) {
  const GHSRV_WsConn * wc = ctx;
  GHSRV_Engine * e = wc->s->engine;
  GHSRV_ConnectionCause cause = GHSRV_CONNECTION_INTERNAL;
  switch (what) {
  case GHTTP_WS_REPORT_PING:
    // It ends nothing.
    ghsrv_engine_count_timeout(e, GHSRV_TIMEOUT_WS_PING);
    return;
  case GHTTP_WS_REPORT_IDLE:
    ws_timeout(wc, GHSRV_TIMEOUT_WS_IDLE);
    return;
  case GHTTP_WS_REPORT_SLOW_FRAME:
    ws_timeout(wc, GHSRV_TIMEOUT_BODY_PROGRESS);
    return;
  case GHTTP_WS_REPORT_SLOW_WRITE:
    ws_timeout(wc, GHSRV_TIMEOUT_WRITE_PROGRESS);
    return;
  case GHTTP_WS_REPORT_NO_CLOSE:
    ws_timeout(wc, GHSRV_TIMEOUT_WS_CLOSE);
    return;
  case GHTTP_WS_REPORT_STOPPED:
    ws_timeout(wc, (GHSRV_TimeoutKind)detail);
    return;
  case GHTTP_WS_REPORT_TOO_BIG:
  case GHTTP_WS_REPORT_TOO_MANY:
    if (!wc->h2) {
      ghsrv_engine_note_limit(e, what == GHTTP_WS_REPORT_TOO_BIG
              ? GHSRV_LIMIT_WS_SIZE
              : GHSRV_LIMIT_WS_CALM);
    }
    return;
  case GHTTP_WS_REPORT_PROTOCOL:
    cause = GHSRV_CONNECTION_CODEC_ERROR;
    break;
  case GHTTP_WS_REPORT_OUT_OF_MEMORY:
    cause = GHSRV_CONNECTION_OUT_OF_MEMORY;
    break;
  case GHTTP_WS_REPORT_PEER_ENDED:
    cause = GHSRV_CONNECTION_PEER_CLOSED;
    break;
  case GHTTP_WS_REPORT_INTERNAL:
    break;
  }
  if (!wc->h2) {
    ghsrv_engine_note_end(e, cause);
  }
}

// The engine of an accepted WebSocket: the server's limits and timeouts, and what the
// handler asked for.
static void session_config(GHSRV_WsConn * wc, GHTTP_WsSessionConfig * p) {
  GHSRV_Session * s = wc->s;
  const GHSRV_Limits * l = &s->engine->limits;
  const GHSRV_Timeouts * t = &s->engine->timeouts;
  ghttp_ws_session_config_default(p);
  p->allocator = s->allocator;
  p->negotiated = &wc->hs.negotiated;
  p->limits.max_message_bytes = lowered(l->ws_max_message_bytes, wc->max_message);
  p->limits.max_frame_payload = lowered(l->ws_max_frame_payload, wc->max_frame);
  p->limits.max_fragments = clamp_u32(l->ws_max_fragments);
  p->limits.max_control_per_interval = clamp_u32(l->ws_max_control_per_interval);
  p->limits.max_expansion_ratio = l->ws_max_expansion_ratio;
  p->part_bytes = wc->streaming ? l->ws_stream_chunk_bytes : 0;
  p->compress_min_bytes = wc->compress_min;
  p->output_max_bytes = l->output_max_bytes;
  // HTTP/1.1: the engine's own clocks run on what the connection writes. In a
  // tunnel they are the stream's, which the HTTP/2 engine keeps.
  p->owns_transport = !wc->h2;
  p->ping_ms = t->ws_ping_interval_ms;
  p->idle_ms = t->ws_idle_ms;
  p->close_ms = t->ws_close_ms;
  p->frame_pace = (GHTTP_WsPace){.stall_ms = t->body_stall_ms,
      .grace_ms = t->body_rate_grace_ms,
      .window_ms = t->body_rate_window_ms,
      .min_bytes_per_second = t->body_min_bytes_per_second};
  p->write_pace = (GHTTP_WsPace){.stall_ms = t->write_stall_ms,
      .grace_ms = t->write_rate_grace_ms,
      .window_ms = t->write_rate_window_ms,
      .min_bytes_per_second = t->write_min_bytes_per_second};
  p->report = ws_report;
  p->report_ctx = wc;
}

// The request is complete (HTTP/1.1): the 100 owed, the 101, and the engine.
static void progress(GHSRV_WsConn * wc) {
  GHSRV_Session * s = wc->s;
  GHSRV_Request * r = wc->r;
  // HTTP/1.1 switches once the request is complete; an HTTP/2 tunnel's
  // request is never complete before it ends, and its answer waits for none.
  if (wc->state != WSC_ACCEPTING || r == NULL ||
      (!wc->h2 && !r->content_end)) {
    return;
  }
  if (s->shutting ||
      (wc->h2 && ghsrv_h2_peer_goaway(s->engine)) ||
      (s->config.pressed != NULL &&
          s->config.pressed(s->config.pressed_user))) {
    // A drain, the client's GOAWAY or the budget's pressure that began after
    // the dispatch: the switch is not made.
    refuse_plain(wc, 503);
    return;
  }
  if (!keep_agreed(wc)) {
    refuse_plain(wc, 503);
    return;
  }
  GHTTP_WsSessionConfig p;
  session_config(wc, &p);
  GHTTP_WsSession * ws = NULL;
  uint64_t t = ghsrv_sess_now(s);
  if (ghttp_ws_session_create(&p, t, &ws) != GHTTP_OK) {
    refuse_plain(wc, 503);
    return;
  }
  GHSRV_Result res = wc->h2
      ? ghsrv_h2_ws_answer(
            s->engine, t, r->exchange, 200, wc->resp, wc->resp_count, 1)
      : ghsrv_h1_ws_answer(
            s->engine, t, r->exchange, 101, wc->resp, wc->resp_count, 1);
  if (res != GHSRV_OK) {
    ghttp_ws_session_destroy(ws);
    refuse_plain(wc, 503);
    return;
  }
  wc->ws = ws;
  wc->state = WSC_OPEN;
  wc->open = 1;
  r->ws_opened = 1;
  s->stats.ws_opened++;
  if (s->config.ws_open != NULL && s->config.ws_accepted != NULL) {
    (void)gcu_atomic_size_fetch_add(s->config.ws_accepted, 1);
    (void)gcu_atomic_size_fetch_add(s->config.ws_open, 1);
  }
  if (wc->h2) {
    // What the client sent before the 200 was held, and is the engine's now.
    mark_dirty(wc);
  } else {
    // The engine says whether it let go of the octets: what it did not is
    // the WebSocket's.
    s->ws_upgraded = ghsrv_h1_is_upgraded(s->engine);
  }
  ghsrv_sess_headed(s, r, wc->h2 ? 200 : 101);
  GHSRV_Call * c = wc->accept;
  wc->accept = NULL;
  ghsrv_call_report_accept(c, GHSRV_OK, wc->h2 ? 200 : 101);
}

int ghsrv_sessws_on_end(GHSRV_Session * s, GHSRV_Request * r) {
  (void)s;
  GHSRV_WsConn * wc = r->ws;
  if (wc == NULL) {
    return 0;
  }
  if (wc->h2) {
    // The client ended its half of the stream, which is the end of the
    // octets as a FIN is: it is told to the engine once all it sent is in.
    wc->peer_ended = 1;
    mark_dirty(wc);
    return 1;
  }
  // Before an accept the content is the application's to read, and so is its
  // end.
  if (wc->state == WSC_CANDIDATE) {
    return 0;
  }
  progress(wc);
  return 1;
}

// The tunnel's octets are the WebSocket's from the first, and the engine gives
// their credit back as they are used (consume), not before: those that come
// before the 200, or while the engine does not read, are held here, as many as
// the stream's window allows.
static void tunnel_octets(
    GHSRV_Session * s, GHSRV_WsConn * wc, const GHSRV_EngineEvent * ev) {
  if (wc->carrier_ended || (wc->ws != NULL &&
          ghttp_ws_session_phase(wc->ws) >= GHTTP_WS_SESSION_DONE)) {
    (void)ghsrv_engine_consume(
        s->engine, ghsrv_sess_now(s), ev->exchange, ev->len);
    return;
  }
  ghsrv_sess_input_compact(s, wc->in, &wc->in_at, wc->in_len);
  const size_t end = wc->in_at + wc->in_len;
  if (end + ev->len > wc->in_cap) {
    size_t cap = wc->in_cap == 0 ? 4096 : wc->in_cap;
    while (cap < end + ev->len) {
      cap *= 2;
    }
    uint8_t * p = gcu_allocator_realloc(s->allocator, wc->in, cap);
    if (p == NULL) {
      if (wc->ws != NULL) {
        ghttp_ws_session_out_of_memory(wc->ws, ghsrv_sess_now(s));
        mark_dirty(wc);
      } else {
        s->engine->answered = 0;
        (void)ghsrv_engine_fail(s->engine, ghsrv_sess_now(s), ev->exchange);
        ghsrv_sess_note(wc->r, GHSRV_REQUEST_OUT_OF_MEMORY);
        wc->r->status = s->engine->answered;
        ghsrv_sess_let_go(s, wc->r);
      }
      return;
    }
    wc->in = p;
    wc->in_cap = cap;
  }
  memcpy(wc->in + end, ev->data, ev->len);
  wc->in_len += ev->len;
  mark_dirty(wc);
}

void ghsrv_sessws_unheld(GHSRV_Session * s, const GHSRV_EngineEvent * ev) {
  GHSRV_WsConn * wc = find_tunnel(s, ev->exchange);
  if (wc == NULL || wc->ws == NULL) {
    return;
  }
  // A tunnel outlives its request while its closing handshake runs: the
  // peer's octets and its end are still the WebSocket's.
  if (ev->type == GHSRV_ENGINE_EVENT_BODY) {
    tunnel_octets(s, wc, ev);
  } else {
    wc->peer_ended = 1;
    mark_dirty(wc);
  }
}

int ghsrv_sessws_on_body(
    GHSRV_Session * s, GHSRV_Request * r, const GHSRV_EngineEvent * ev) {
  GHSRV_WsConn * wc = r->ws;
  if (wc->h2) {
    tunnel_octets(s, wc, ev);
    return 1;
  }
  wc->body_seen += ev->len;
  if (wc->state == WSC_CANDIDATE) {
    return 0;
  }
  // Accepted: the content is read and discarded, up to the cap.
  (void)ghsrv_engine_consume(s->engine, ghsrv_sess_now(s), ev->exchange, ev->len);
  if (wc->state == WSC_ACCEPTING &&
      wc->body_seen > s->engine->limits.ws_max_upgrade_body_bytes) {
    refuse_plain(wc, 413);
  }
  return 1;
}

static GHSRV_Result accept_call(GHSRV_Session * s, GHSRV_Request * r,
    GHSRV_WsConn * wc, GHSRV_Call * c) {
  const GHSRV_WsOptions * o = &c->ws_options;
  if (!options_valid(wc, o)) {
    return GHSRV_ERR_INVALID;
  }
  wc->accept = c;
  // The handshake, judged first: a malformed request is a 400 whatever it
  // says of its origin.
  OriginCtx oc = {s, r};
  GHSRV_WsHandshakeOptions ho;
  memset(&ho, 0, sizeof ho);
  ho.subprotocols = o->subprotocols;
  ho.subprotocol_count = o->subprotocol_count;
  ho.deflate = o->deflate.enabled;
  ghsrv_message_ws_deflate_default(&ho.deflate_params);
  ho.deflate_params.server_no_context_takeover = !o->deflate.server_takeover;
  ho.deflate_params.client_no_context_takeover = !o->deflate.client_takeover;
  ho.deflate_params.server_max_window_bits =
      (uint8_t)o->deflate.server_max_window_bits;
  ho.deflate_params.client_max_window_bits =
      (uint8_t)o->deflate.client_max_window_bits;
  ho.pressed = s->config.pressed != NULL &&
      s->config.pressed(s->config.pressed_user);
  ho.https = r->scheme != NULL && strcmp(r->scheme, "https") == 0;
  ho.authority = r->head.authority;
  ho.authority_len = r->head.authority_len;
  ho.origin_allowed = origin_trampoline;
  ho.origin_ctx = &oc;
  GHSRV_Result res = ghsrv_message_ws_handshake(&r->head, s->engine->kind,
      s->engine->ops->request_minor(s->engine), &ho, s->allocator, &wc->hs);
  if (res != GHSRV_OK) {
    wc->accept = NULL;
    return res == GHSRV_ERR_OOM ? GHSRV_ERR_OOM : GHSRV_ERR_INVALID;
  }
  wc->has_hs = 1;
  wc->streaming = o->streaming;
  wc->compress_min = o->compress_min_bytes;
  wc->max_message = o->max_message_bytes;
  wc->max_frame = o->max_frame_payload;
  if (s->shutting) {
    refuse_plain(wc, 503);
    return GHSRV_OK;
  }
  if (!wc->hs.accepted) {
    refuse_handshake(wc);
    return GHSRV_OK;
  }
  if (!build_response(wc, o)) {
    refuse_plain(wc, 503);
    return GHSRV_OK;
  }
  if (wc->h2) {
    // A tunnel has no request content to read and discard (RFC 8441).
    wc->state = WSC_ACCEPTING;
    progress(wc);
    return GHSRV_OK;
  }
  // The content: what was buffered is read and discarded, counted from the
  // first octet; a declared length over the cap is answered before any 100.
  const size_t cap = s->engine->limits.ws_max_upgrade_body_bytes;
  if (declared_length(&r->head) > cap || wc->body_seen > cap) {
    refuse_plain(wc, 413);
    return GHSRV_OK;
  }
  wc->state = WSC_ACCEPTING;
  size_t unread = r->body_len + r->slice_len;
  r->body_len = 0;
  r->slice_len = 0;
  if (unread > 0) {
    (void)ghsrv_engine_consume(s->engine, ghsrv_sess_now(s), r->exchange, unread);
  }
  if (!r->content_end) {
    // The client may be waiting for the 100 before it sends: it is told to.
    (void)ghsrv_engine_consume(s->engine, ghsrv_sess_now(s), r->exchange, 0);
  }
  progress(wc);
  return GHSRV_OK;
}

// ---- Deliveries --------------------------------------------------------------------

// The delivery's data copied into the request's buffer, so that it lasts
// until the next read however far the engine reads on.
static int hold_view(GHSRV_Session * s, GHSRV_Request * r, GHSRV_WsEvent * ev) {
  if (ev->len == 0) {
    ev->data = NULL;
    r->slice_len = 0;
    return 1;
  }
  if (ev->len > r->slice_cap) {
    uint8_t * p = gcu_allocator_realloc(s->allocator, r->slice, ev->len);
    if (p == NULL) {
      return 0;
    }
    r->slice = p;
    r->slice_cap = ev->len;
  }
  memcpy(r->slice, ev->data, ev->len);
  r->slice_len = ev->len;
  ev->data = r->slice;
  return 1;
}

static GHSRV_WsEvent event_of(const GHTTP_WsDelivery * d) {
  return (GHSRV_WsEvent){
      .type = d->type == GHTTP_WS_DELIVERY_CLOSE ? GHSRV_WS_EV_CLOSE
                                                 : GHSRV_WS_EV_MESSAGE,
      .binary = d->binary != 0,
      .data = d->data,
      .len = d->len,
      .more = d->more != 0,
      .fragments = d->fragments,
      .compressed = d->compressed != 0,
      .code = d->code,
      .clean = d->clean != 0};
}

// Hands the held delivery to the waiting read. Non-zero when it moved.
static int deliver(GHSRV_WsConn * wc, int let_go) {
  GHSRV_Session * s = wc->s;
  GHSRV_Request * r = wc->r;
  GHTTP_WsSession * ws = wc->ws;
  if (!ghttp_ws_session_has_delivery(ws)) {
    return 0;
  }
  if (wc->orphan || r == NULL) {
    GHTTP_WsDelivery drop;
    (void)ghttp_ws_session_take(ws, ghsrv_sess_now(s), &drop);
    return 1;
  }
  if (r->read == NULL) {
    return 0;
  }
  GHTTP_WsDelivery d;
  if (!ghttp_ws_session_take(ws, ghsrv_sess_now(s), &d)) {
    return 0;
  }
  GHSRV_WsEvent ev = event_of(&d);
  GHSRV_Call * c = r->read;
  r->read = NULL;
  if (!hold_view(s, r, &ev)) {
    ghsrv_call_deliver_ws_read(c, GHSRV_ERR_OOM, NULL);
    ghttp_ws_session_out_of_memory(ws, ghsrv_sess_now(s));
    return 1;
  }
  if (ev.type == GHSRV_WS_EV_MESSAGE) {
    // Nothing further is decoded until the reader has returned.
    ghttp_ws_session_hold(ws);
    wc->sends_at_hold = wc->sends_in;
  }
  ghsrv_call_deliver_ws_read(c, GHSRV_OK, &ev);
  if (ev.type == GHSRV_WS_EV_CLOSE) {
    // The end: the one CLOSE is delivered, and the request is let go.
    wc->state = WSC_ENDED;
    ghsrv_request_cancelled(r);
    // A canceled stream keeps its place in the engine while the application
    // holds the request, so the library keeps it until that is released.
    if (let_go && !wc->carrier_reset) {
      ghsrv_sess_let_go(s, r);
    }
  }
  return 1;
}

// The reader of a message has returned. What was sent while it ran is to go
// ahead of whatever the peer sent next, and only what is framed is ahead of
// it: the engine decodes on once those sends have left the queue, at once when
// there are none. A peer that takes no output is ended by the write clocks,
// and a send that a Close or the connection's end cancels leaves the queue
// too.
static void reader_returned(GHSRV_WsConn * wc) {
  if (wc->sends_in != wc->sends_at_hold && wc->sends_out < wc->sends_in) {
    wc->release_after = wc->sends_in;
  } else {
    ghttp_ws_session_release(wc->ws, ghsrv_sess_now(wc->s));
  }
}

static GHSRV_Result ws_result(GHTTP_Result r) {
  switch (r) {
  case GHTTP_OK:
    return GHSRV_OK;
  case GHTTP_ERR_LIMIT:
    return GHSRV_ERR_LIMIT;
  case GHTTP_ERR_OOM:
    return GHSRV_ERR_OOM;
  case GHTTP_ERR_IO:
    return GHSRV_ERR_IO;
  case GHTTP_ERR_INVALID:
    return GHSRV_ERR_INVALID;
  default:
    return GHSRV_ERR_INTERNAL;
  }
}

// Gives the engine the sends that fit.
static int send_queue(GHSRV_WsConn * wc) {
  GHSRV_Session * s = wc->s;
  GHTTP_WsSession * ws = wc->ws;
  int moved = 0;
  while (wc->sends != NULL) {
    GHSRV_Call * c = wc->sends;
    GHTTP_WsSessionPhase phase = ghttp_ws_session_phase(ws);
    GHSRV_Result res = GHSRV_OK;
    size_t took = 0;
    if (phase != GHTTP_WS_SESSION_OPEN) {
      // A Close went ahead of it (a drain, idle): not framed, not sent.
      res = GHSRV_ERR_CANCELLED;
    } else if (!ghttp_ws_session_room(ws)) {
      break;
    } else {
      res = ws_result(ghttp_ws_session_send(ws, ghsrv_sess_now(s), c->ws_binary,
          c->data + c->taken, c->len - c->taken, c->end, &took));
      c->taken += took;
      moved |= took > 0;
      if (res == GHSRV_OK && c->taken < c->len) {
        break;
      }
    }
    wc->sends = c->next;
    if (wc->sends == NULL) {
      wc->sends_tail = &wc->sends;
    }
    // Counted, and the engine released, before the completion runs.
    wc->sends_out++;
    if (wc->release_after != 0 && wc->sends_out >= wc->release_after) {
      wc->release_after = 0;
      ghttp_ws_session_release(ws, ghsrv_sess_now(s));
    }
    ghsrv_call_complete(c, res);
    moved = 1;
  }
  return moved;
}

// The carrier's end of a WebSocket that has ended (HTTP/1.1): close in stages
// once its Close is written, or at once for an abort.
static int carrier_end(GHSRV_WsConn * wc) {
  GHSRV_Session * s = wc->s;
  GHTTP_WsSession * ws = wc->ws;
  GHTTP_WsSessionPhase phase = ghttp_ws_session_phase(ws);
  if (wc->carrier_ended ||
      (phase != GHTTP_WS_SESSION_DONE && phase != GHTTP_WS_SESSION_ABORTED)) {
    return 0;
  }
  if (phase == GHTTP_WS_SESSION_DONE && ghttp_ws_session_output_size(ws) > 0) {
    return 0;
  }
  wc->carrier_ended = 1;
  uncount(wc);
  // A peer that has closed its side has nothing to be reset or waited for.
  ghsrv_h1_upgraded_end(s->engine, ghsrv_sess_now(s),
      phase == GHTTP_WS_SESSION_ABORTED && !s->input_ended, s->input_ended);
  // The engine reads (and discards) again from here, as after any response.
  s->ws_upgraded = 0;
  return 1;
}

static int pump_conn(GHSRV_Session * s, GHSRV_WsConn * wc) {
  GHTTP_WsSession * ws = wc->ws;
  int moved = 0;
  for (int round = 0; round < 256; round++) {
    int did = 0;
    uint64_t t = ghsrv_sess_now(s);
    // The peer's octets, as far as the engine reads. Those that arrived as
    // early data can be a replay's, and are kept until the handshake has
    // completed (RFC 8470 section 3).
    if (!s->early_window && s->ws_upgraded && ghttp_ws_session_wants_read(ws) &&
        (s->in_len > 0 || ghttp_ws_session_pending(ws))) {
      const int had = ghttp_ws_session_has_delivery(ws);
      size_t used = 0;
      (void)ghttp_ws_session_feed(ws, t, s->in_len > 0 ? s->in + s->in_at : &kNone,
          s->in_len, &used);
      if (used > 0) {
        ghsrv_sess_input_take(&s->in_at, &s->in_len, used);
        did = 1;
      } else if (!had && ghttp_ws_session_has_delivery(ws)) {
        did = 1;
      }
    }
    did |= deliver(wc, 1);
    did |= send_queue(wc);
    // The peer's end of stream, once everything it sent has been given to the
    // engine and the engine is reading: a Close among the octets held must
    // not be lost for a 1006.
    if (!s->early_window && s->ws_upgraded && s->input_ended &&
        s->in_len == 0 &&
        !wc->input_end_sent && ghttp_ws_session_wants_read(ws)) {
      wc->input_end_sent = 1;
      ghttp_ws_session_input_ended(ws, t);
      did = 1;
    }
    did |= carrier_end(wc);
    if (!did) {
      break;
    }
    moved = 1;
  }
  arm_recheck(wc);
  return moved;
}

// The end of a tunnel (HTTP/2): its END_STREAM once its Close is out, or the
// stream's reset at once for an abort.
static int carrier_end_h2(GHSRV_WsConn * wc) {
  GHSRV_Session * s = wc->s;
  GHTTP_WsSessionPhase phase = ghttp_ws_session_phase(wc->ws);
  if (wc->carrier_ended ||
      (phase != GHTTP_WS_SESSION_DONE && phase != GHTTP_WS_SESSION_ABORTED)) {
    return 0;
  }
  if (phase == GHTTP_WS_SESSION_DONE && ghttp_ws_session_output_size(wc->ws) > 0) {
    return 0;
  }
  wc->carrier_ended = 1;
  uncount(wc);
  uint64_t t = ghsrv_sess_now(s);
  if (phase == GHTTP_WS_SESSION_ABORTED) {
    (void)ghsrv_engine_abort(s->engine, t, wc->exchange);
  } else {
    // Never the connection: the stream's END_STREAM, and the engine waits
    // for the client's before it resets the stream (RFC 9113 section 8.1).
    size_t took = 0;
    (void)ghsrv_engine_send_body(
        s->engine, t, wc->exchange, &kNone, 0, 1, &took);
  }
  return 1;
}

// One tunnel looked at: what the client sent given to its WebSocket, what the
// WebSocket delivers given to the application, what the application sent
// given to the WebSocket, and the end of both.
static int pump_h2(GHSRV_Session * s, GHSRV_WsConn * wc) {
  GHTTP_WsSession * ws = wc->ws;
  if (ws == NULL) {
    return 0;
  }
  s->ws_visits++;
  int moved = 0;
  for (int round = 0; round < 256; round++) {
    int did = 0;
    uint64_t t = ghsrv_sess_now(s);
    // As HTTP/1.1's: nothing of the tunnel's is decoded before the handshake
    // has completed.
    if (!s->early_window && ghttp_ws_session_wants_read(ws) &&
        (wc->in_len > 0 || ghttp_ws_session_pending(ws))) {
      const int had = ghttp_ws_session_has_delivery(ws);
      size_t used = 0;
      (void)ghttp_ws_session_feed(ws, t,
          wc->in_len > 0 ? wc->in + wc->in_at : &kNone, wc->in_len, &used);
      if (used > 0) {
        ghsrv_sess_input_take(&wc->in_at, &wc->in_len, used);
        // Credit for what the engine has used, and for no more.
        (void)ghsrv_engine_consume(s->engine, t, wc->exchange, used);
        did = 1;
      } else if (!had && ghttp_ws_session_has_delivery(ws)) {
        did = 1;
      }
    }
    did |= deliver(wc, 1);
    did |= send_queue(wc);
    // The client's end of its half, once all it sent is in the engine and the
    // engine is reading: a Close among the octets held must not be lost.
    if (!s->early_window && wc->peer_ended && wc->in_len == 0 &&
        !wc->input_end_sent &&
        ghttp_ws_session_wants_read(ws)) {
      wc->input_end_sent = 1;
      ghttp_ws_session_peer_half_closed(ws, t);
      did = 1;
    }
    did |= carrier_end_h2(wc);
    if (!did) {
      break;
    }
    moved = 1;
  }
  if (wc->carrier_ended && wc->r == NULL) {
    conn_free(wc);
    return moved;
  }
  if (!wc->carrier_ended && ghttp_ws_session_output_size(ws) > 0) {
    // Its octets wait for the engine's window and its turn.
    s->engine->ops->want_write(s->engine, wc->exchange,
        ghttp_ws_session_output_size(ws));
  }
  arm_recheck(wc);
  retime_conn(wc);
  return moved;
}

int ghsrv_sessws_pump(GHSRV_Session * s) {
  int moved = 0;
  GHSRV_WsConn * wc = s->wsc;
  if (wc != NULL && wc->ws != NULL) {
    moved |= pump_conn(s, wc);
  }
  while (s->wdirty_n > 0) {
    wc = s->wdirty[--s->wdirty_n];
    wc->dirty = 0;
    moved |= pump_h2(s, wc);
  }
  return moved;
}

void ghsrv_sessws_window_ended(GHSRV_Session * s) {
  for (size_t i = 0; i < s->wtun_n; i++) {
    mark_dirty(s->wtun[i]);
  }
}

int ghsrv_sessws_owns(const GHSRV_Session * s, uint64_t exchange) {
  // Only once there is a tunnel: a handshake not yet accepted is answered as
  // any request is, and its turn to write is the request's.
  const GHSRV_WsConn * wc = s->wtun_n > 0 ? find_tunnel(s, exchange) : NULL;
  return wc != NULL && wc->ws != NULL;
}

int ghsrv_sessws_write(GHSRV_Session * s, uint64_t exchange) {
  GHSRV_WsConn * wc = find_tunnel(s, exchange);
  if (wc == NULL) {
    return 1;
  }
  uint64_t t = ghsrv_sess_now(s);
  size_t n = 0;
  const uint8_t * out = wc->ws != NULL && !wc->carrier_ended
      ? ghttp_ws_session_output(wc->ws, &n)
      : NULL;
  if (out == NULL || n == 0) {
    s->engine->ops->want_write(s->engine, exchange, 0);
    return 1;
  }
  size_t took = 0;
  GHSRV_Result res =
      ghsrv_engine_send_body(s->engine, t, exchange, out, n, 0, &took);
  if (took > 0) {
    (void)ghttp_ws_session_output_consume(wc->ws, t, took);
    mark_dirty(wc);
  }
  if (res != GHSRV_OK) {
    s->engine->ops->want_write(s->engine, exchange, 0);
    return 1;
  }
  return took > 0;
}

int ghsrv_sessws_poll(GHSRV_Session * s) {
  if (s->wtun_n == 0 || s->wgoaway || !ghsrv_h2_peer_goaway(s->engine)) {
    return 0;
  }
  // The client is leaving: it opens no more streams, and the server closes
  // its tunnels, which would otherwise keep the connection for as long as
  // they lasted. That is this server's choice; a GOAWAY does not itself end a
  // stream (RFC 9113 section 6.8).
  s->wgoaway = 1;
  const uint64_t t = ghsrv_sess_now(s);
  for (size_t i = 0; i < s->wtun_n; i++) {
    GHSRV_WsConn * wc = s->wtun[i];
    if (wc->ws != NULL) {
      ghttp_ws_session_shutdown(wc->ws, t, t + s->engine->timeouts.ws_close_ms,
          GHSRV_TIMEOUT_WS_CLOSE);
      mark_dirty(wc);
    }
  }
  return 1;
}

void ghsrv_sessws_shutdown_tunnels(GHSRV_Session * s, uint64_t deadline_ms) {
  const uint64_t t = ghsrv_sess_now(s);
  for (size_t i = 0; i < s->wtun_n; i++) {
    GHSRV_WsConn * wc = s->wtun[i];
    if (wc->ws != NULL) {
      ghttp_ws_session_shutdown(wc->ws, t, deadline_ms, GHSRV_TIMEOUT_DRAIN);
      mark_dirty(wc);
    }
  }
}

uint64_t ghsrv_sessws_test_visits(const GHSRV_Session * s) {
  return s->ws_visits;
}

// ---- The handle's calls -----------------------------------------------------------

int ghsrv_sessws_http_refused(const GHSRV_Request * r, GHSRV_CallKind kind) {
  if (r->ws == NULL || r->ws->state < WSC_ACCEPTING) {
    return 0;
  }
  return kind == GHSRV_CALL_RESPOND || kind == GHSRV_CALL_WRITE ||
      kind == GHSRV_CALL_FINISH || kind == GHSRV_CALL_READ;
}

static GHSRV_Result perform_inner(
    GHSRV_Session * s, GHSRV_Call * c, int * complete);

GHSRV_Result ghsrv_sessws_perform(GHSRV_Session * s, GHSRV_Call * c) {
  GHSRV_Request * r = c->request;
  GHSRV_WsConn * wc = r->ws;
  int complete = 0;
  if (c->kind == GHSRV_CALL_WS_RESUME) {
    if (wc != NULL && wc->ws != NULL) {
      reader_returned(wc);
      mark_dirty(wc);
    }
    ghsrv_call_complete(c, GHSRV_OK);
    return GHSRV_OK;
  }
  GHSRV_Result res = perform_inner(s, c, &complete);
  // A call on a tunnel is something that happened to it; an accept may have
  // refused, and so freed, its record.
  if (wc != NULL && r->ws == wc) {
    mark_dirty(wc);
  }
  // Reported last: a completion nobody asked for frees the call at once, and
  // nothing may read it after.
  if (complete) {
    ghsrv_call_complete(c, GHSRV_OK);
  }
  return res;
}

static GHSRV_Result perform_inner(
    GHSRV_Session * s, GHSRV_Call * c, int * complete) {
  GHSRV_Request * r = c->request;
  GHSRV_WsConn * wc = r->ws;
  if (wc == NULL) {
    return GHSRV_ERR_INVALID;
  }
  if (c->kind == GHSRV_CALL_WS_ACCEPT) {
    // A read of the content in progress: the switch would take that content
    // from under it, so the accept waits for the read's answer.
    if (wc->state != WSC_CANDIDATE || r->head_sent || wc->accept != NULL ||
        r->read != NULL) {
      return GHSRV_ERR_INVALID;
    }
    return accept_call(s, r, wc, c);
  }
  if (wc->state != WSC_OPEN) {
    return wc->state == WSC_ENDED ? GHSRV_ERR_CANCELLED : GHSRV_ERR_INVALID;
  }
  GHTTP_WsSession * ws = wc->ws;
  uint64_t t = ghsrv_sess_now(s);
  GHSRV_Result res = GHSRV_OK;
  // Nothing can be sent once the connection or stream under it has ended.
  if (c->kind != GHSRV_CALL_WS_READ &&
      (wc->carrier_ended || ghttp_ws_session_phase(ws) == GHTTP_WS_SESSION_ABORTED)) {
    return GHSRV_ERR_CANCELLED;
  }
  switch (c->kind) {
  case GHSRV_CALL_WS_READ:
    if (r->read != NULL) {
      return GHSRV_ERR_INVALID;
    }
    r->read = c;
    return GHSRV_OK;
  case GHSRV_CALL_WS_SEND:
    if (ghttp_ws_session_phase(ws) != GHTTP_WS_SESSION_OPEN) {
      return GHSRV_ERR_INVALID;
    }
    c->next = NULL;
    *wc->sends_tail = c;
    wc->sends_tail = &c->next;
    wc->sends_in++;
    return GHSRV_OK;
  case GHSRV_CALL_WS_PING:
    res = ghttp_ws_session_ended(ws)
        ? GHSRV_ERR_CANCELLED
        : ws_result(ghttp_ws_session_ping(ws, t, c->data, c->len));
    break;
  case GHSRV_CALL_WS_CLOSE:
    res = ghttp_ws_session_ended(ws)
        ? GHSRV_ERR_CANCELLED
        : ws_result(ghttp_ws_session_close(ws, t, c->ws_code, c->data, c->len));
    break;
  default:
    return GHSRV_ERR_INVALID;
  }
  if (res != GHSRV_OK) {
    return res;
  }
  *complete = 1;
  return GHSRV_OK;
}

int ghsrv_sessws_abort(GHSRV_Session * s, GHSRV_Request * r) {
  GHSRV_WsConn * wc = r->ws;
  if (wc == NULL || wc->state != WSC_OPEN) {
    return 0;
  }
  if (!wc->h2) {
    ghsrv_engine_note_end(s->engine, GHSRV_CONNECTION_APPLICATION);
  }
  ghttp_ws_session_abort(wc->ws, ghsrv_sess_now(s));
  mark_dirty(wc);
  return 1;
}

void ghsrv_sessws_owed(GHSRV_Session * s, GHSRV_Request * r) {
  GHSRV_WsConn * wc = r->ws;
  const size_t what = ghsrv_request_take_ws_owed(r);
  if (what == 0 || wc == NULL || wc->ws == NULL) {
    return;
  }
  if (what == GHSRV_WS_OWED_FAILURE) {
    ghttp_ws_session_out_of_memory(wc->ws, ghsrv_sess_now(s));
  } else {
    reader_returned(wc);
  }
  mark_dirty(wc);
}

int ghsrv_sessws_released(GHSRV_Session * s, GHSRV_Request * r) {
  GHSRV_WsConn * wc = r->ws;
  if (wc == NULL || wc->state != WSC_OPEN) {
    return 0;
  }
  if (wc->carrier_reset) {
    // Nothing to close: the exchange is ended as any canceled one is, which
    // gives the engine its place back.
    ghsrv_request_cancelled(r);
    return 0;
  }
  // The application is gone: the closing handshake is begun for it (1011,
  // which says the application failed), and whatever the peer sends is read
  // and dropped so that its Close can arrive.
  wc->orphan = 1;
  if (ghttp_ws_session_phase(wc->ws) == GHTTP_WS_SESSION_OPEN) {
    if (!wc->h2) {
      ghsrv_engine_note_end(s->engine, GHSRV_CONNECTION_APPLICATION);
    }
    (void)ghttp_ws_session_close(wc->ws, ghsrv_sess_now(s), 1011, NULL, 0);
  }
  ghsrv_request_cancelled(r);
  ghsrv_sess_let_go(s, r);
  mark_dirty(wc);
  return 1;
}

void ghsrv_sessws_gone(GHSRV_Session * s, GHSRV_Request * r) {
  GHSRV_WsConn * wc = r->ws;
  if (wc == NULL) {
    return;
  }
  r->ws = NULL;
  wc->r = NULL;
  switch (wc->state) {
  case WSC_CANDIDATE:
  case WSC_ACCEPTING:
    conn_free(wc);
    break;
  case WSC_OPEN: {
    GHTTP_WsSessionPhase phase = ghttp_ws_session_phase(wc->ws);
    if (!wc->orphan && phase != GHTTP_WS_SESSION_DONE &&
        phase != GHTTP_WS_SESSION_ABORTED) {
      // The request was taken from under an open WebSocket (the connection
      // ended): the WebSocket ends with it.
      ghttp_ws_session_abort(wc->ws, ghsrv_sess_now(s));
    }
    // A read that is waiting is given the end, which is what it waits for.
    if (r->read != NULL && ghttp_ws_session_has_delivery(wc->ws)) {
      wc->r = r;
      (void)deliver(wc, 0);
      wc->r = NULL;
    }
    wc->state = WSC_ENDED;
    mark_dirty(wc);
    break;
  }
  default:
    // Ended already, its request only now let go: the next look frees it.
    mark_dirty(wc);
    break;
  }
}

int ghsrv_sessws_carrier_gone(GHSRV_Session * s, uint64_t exchange) {
  GHSRV_WsConn * wc = find_tunnel(s, exchange);
  if (wc == NULL || wc->ws == NULL) {
    return 0;
  }
  // Nothing more can be read or written, whatever the phase: what was queued
  // for the peer is dropped, or the tunnel would wait for it for as long as
  // the connection lasts.
  ghttp_ws_session_abort(wc->ws, ghsrv_sess_now(s));
  wc->carrier_ended = 1;
  wc->carrier_reset = 1;
  wc->in_at = 0;
  wc->in_len = 0;
  uncount(wc);
  mark_dirty(wc);
  if (wc->r != NULL) {
    ghsrv_request_watch_fire(wc->r);
  }
  // The application keeps the handle until it has read the CLOSE or let go.
  return wc->r != NULL;
}

// ---- The session's entries ----------------------------------------------------------

const uint8_t * ghsrv_sessws_output(const GHSRV_Session * s, size_t * len) {
  GHSRV_WsConn * wc = s->wsc;
  if (wc == NULL || wc->ws == NULL) {
    *len = 0;
    return NULL;
  }
  return ghttp_ws_session_output(wc->ws, len);
}

void ghsrv_sessws_output_consume(GHSRV_Session * s, size_t n) {
  GHSRV_WsConn * wc = s->wsc;
  if (wc != NULL && wc->ws != NULL) {
    (void)ghttp_ws_session_output_consume(wc->ws, ghsrv_sess_now(s), n);
  }
}

uint64_t ghsrv_sessws_next_deadline(const GHSRV_Session * s) {
  uint64_t d = s->wheap_n > 0 ? s->wheap[0]->deadline : GHSRV_DEADLINE_NONE;
  GHSRV_WsConn * wc = s->wsc;
  if (wc != NULL && wc->ws != NULL) {
    uint64_t w = conn_deadline(wc);
    d = w < d ? w : d;
  }
  return d;
}

void ghsrv_sessws_tick(GHSRV_Session * s) {
  GHSRV_WsConn * wc = s->wsc;
  const uint64_t t = ghsrv_sess_now(s);
  if (wc != NULL && wc->ws != NULL) {
    ghttp_ws_session_tick(wc->ws, t);
  }
  // The tunnels whose deadline has come, and no others.
  while (s->wheap_n > 0 && s->wheap[0]->deadline <= t) {
    GHSRV_WsConn * due = s->wheap[0];
    heap_remove(s, due);
    ghttp_ws_session_tick(due->ws, t);
    mark_dirty(due);
  }
}

int ghsrv_sessws_wants_read(const GHSRV_Session * s) {
  GHSRV_WsConn * wc = s->wsc;
  return wc != NULL && wc->ws != NULL && ghttp_ws_session_wants_read(wc->ws);
}

void ghsrv_sessws_shutdown(GHSRV_Session * s, uint64_t deadline_ms) {
  GHSRV_WsConn * wc = s->wsc;
  if (wc != NULL && wc->ws != NULL) {
    ghsrv_engine_note_end(s->engine, GHSRV_CONNECTION_DRAIN);
    ghttp_ws_session_shutdown(
        wc->ws, ghsrv_sess_now(s), deadline_ms, GHSRV_TIMEOUT_DRAIN);
  }
}

void ghsrv_sessws_destroy(GHSRV_Session * s) {
  while (s->wtun_n > 0) {
    conn_free(s->wtun[0]);
  }
  gcu_allocator_free(s->allocator, s->wtun);
  gcu_allocator_free(s->allocator, s->wheap);
  gcu_allocator_free(s->allocator, s->wdirty);
  s->wtun = NULL;
  s->wheap = NULL;
  s->wdirty = NULL;
  if (s->wsc != NULL) {
    conn_free(s->wsc);
  }
}
