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
 * A session: an engine and the requests it handed out (session_internal.h).
 *
 * **Content.** A request's content is copied from the engine's events into
 * the request's buffer as it arrives, and handed to the application a read
 * at a time; the engine is told it was taken (::ghsrv_engine_consume) when
 * the read after it gives the view back. The engine reports no more than its
 * bound on unread content ahead of that (GHSRV_Limits::h1_max_unread_body_bytes
 * for HTTP/1.1, which stops reading at it, and h2_max_stream_buffered_bytes
 * for HTTP/2, the window it gives a stream), so the content held for one
 * request, arrived and delivered together, is bounded by that limit.
 * It is held in two buffers (the view delivered, and what arrived after
 * it), each grown to at most the limit, so their memory is at most twice
 * it.
 *
 * **Writes.** Content and the finish wait in the request's queue, in order,
 * and are given to the engine as its output bound allows; each reports when
 * the engine has taken all of it. Where requests share a connection, the
 * engine says whose turn it is: the one served longest ago among those whose
 * window lets something go, one call of at most a frame at a time, so that one
 * response cannot hold back the rest.
 *
 * **A canceled request** whose engine keeps a place for it, as HTTP/2's does
 * among the exchanges a connection may have at once, keeps that place until
 * the application lets go of the request: a client that resets its streams
 * cannot have more handlers running than the bound allows. Every call on it
 * reports ::GHSRV_ERR_CANCELLED meanwhile.
 *
 * **Early data.** Octets that arrived early are kept apart at the front of
 * the unread input and fed to the engine by themselves, so that the engine can
 * say of each head whether any of it was early. What the application says of
 * such a request decides whether its handler runs at once, waits for the
 * handshake (the request is *held*: it has its place and its content is
 * buffered, but no handler has seen it) or never (425).
 *
 * **Cost.** What the engine reports is found among the requests by its
 * exchange, and only the requests something happened to are looked at again.
 *
 * **Re-entry.** The handler, and anything it calls, may run while the
 * session is reading events; the session never feeds the engine from inside
 * that, and picks up whatever the call changed when the handler returns.
 * Every entry into the session counts itself in `driving` for its whole
 * length, the application's calls (::ghsrv_session_perform,
 * ::ghsrv_session_released) as much as the driver's. The driver's `wake`,
 * which may end the connection and free the session there and then, is
 * called only by an application call that is the outermost entry, as the
 * last thing it does: never while a frame of the session, a handler's
 * caller among them, is still on the stack.
 */

#include <ghoti.io/http-server/macros.h>

#include "session_internal.h"
#include "session_private.h"

#include "../driver/tls_info.h"
#include "../engine/engine_internal.h"
#include "../observe/counts_internal.h"
#include "../observe/observe_internal.h"

#include <ghoti.io/cutil/allocator.h>

#include <stddef.h>
#include <stdint.h>
#include <string.h>

// How many timers one tick may run while each leaves the deadline passed.
#define TICK_ROUNDS 16

// ---- Time ----------------------------------------------------------------

static uint64_t now(GHSRV_Session * s) {
  if (s->config.unix_s != NULL) {
    // A calendar outside what an engine takes leaves the last one standing.
    (void)ghsrv_engine_set_wall_clock(
        s->engine, s->config.unix_s(s->config.clock_user));
  }
  return s->config.now_ms(s->config.clock_user);
}

// ---- Requests ------------------------------------------------------------

// Where @p exchange is among the live, or where it would go.
static size_t live_index(const GHSRV_Session * s, uint64_t exchange) {
  size_t lo = 0;
  size_t hi = s->live_count;
  while (lo < hi) {
    const size_t mid = lo + (hi - lo) / 2;
    if (s->live[mid]->exchange < exchange) {
      lo = mid + 1;
    } else {
      hi = mid;
    }
  }
  return lo;
}

static GHSRV_Request * find(GHSRV_Session * s, uint64_t exchange) {
  const size_t i = live_index(s, exchange);
  return i < s->live_count && s->live[i]->exchange == exchange ? s->live[i]
                                                               : NULL;
}

// Room for one more among the live.
static int live_reserve(GHSRV_Session * s) {
  if (s->live_count < s->live_cap) {
    return 1;
  }
  const size_t cap = s->live_cap < 4 ? 4 : s->live_cap * 2;
  GHSRV_Request ** p =
      gcu_allocator_realloc(s->allocator, s->live, cap * sizeof *p);
  if (p == NULL) {
    return 0;
  }
  s->live = p;
  s->live_cap = cap;
  return 1;
}

static void live_add(GHSRV_Session * s, GHSRV_Request * r) {
  const size_t i = live_index(s, r->exchange);
  memmove(s->live + i + 1, s->live + i,
      (s->live_count - i) * sizeof *s->live);
  s->live[i] = r;
  s->live_count++;
}

// Marks @p r as having something for a waiting read.
static void to_deliver(GHSRV_Session * s, GHSRV_Request * r) {
  if (r->deliver_queued) {
    return;
  }
  r->deliver_queued = 1;
  r->deliver_prev = NULL;
  r->deliver_next = s->deliver_first;
  if (s->deliver_first != NULL) {
    s->deliver_first->deliver_prev = r;
  }
  s->deliver_first = r;
}

static void delivered(GHSRV_Session * s, GHSRV_Request * r) {
  if (!r->deliver_queued) {
    return;
  }
  r->deliver_queued = 0;
  if (r->deliver_prev != NULL) {
    r->deliver_prev->deliver_next = r->deliver_next;
  } else {
    s->deliver_first = r->deliver_next;
  }
  if (r->deliver_next != NULL) {
    r->deliver_next->deliver_prev = r->deliver_prev;
  }
}

static void unlink_request(GHSRV_Session * s, GHSRV_Request * r) {
  delivered(s, r);
  const size_t i = live_index(s, r->exchange);
  if (i < s->live_count && s->live[i] == r) {
    memmove(s->live + i, s->live + i + 1,
        (s->live_count - i - 1) * sizeof *s->live);
    s->live_count--;
  }
}

// Fails every call the request has waiting.
static void fail_waiting(GHSRV_Request * r, GHSRV_Result result) {
  if (r->read != NULL) {
    GHSRV_Call * c = r->read;
    r->read = NULL;
    if (c->kind == GHSRV_CALL_WS_READ) {
      ghsrv_call_deliver_ws_read(c, result, NULL);
    } else {
      ghsrv_call_deliver_read(c, result, NULL, 0, 0);
    }
  }
  while (r->writes != NULL) {
    GHSRV_Call * c = r->writes;
    r->writes = c->next;
    ghsrv_call_complete(c, result);
  }
  r->writes_tail = &r->writes;
}

// The first thing that ended a request is what it is counted under; what
// follows from it changes nothing.
static void note(GHSRV_Request * r, GHSRV_RequestOutcome outcome) {
  if (r->end.outcome == 0) {
    r->end.outcome = outcome;
  }
}

static void note_cancel(GHSRV_Request * r, GHSRV_CancelCause cause,
    GHSRV_TimeoutKind timeout, GHSRV_RefusalCause refusal) {
  if (r->end.outcome != 0) {
    return;
  }
  r->end.outcome = refusal == GHSRV_REFUSE_OUT_OF_MEMORY
      ? GHSRV_REQUEST_OUT_OF_MEMORY
      : GHSRV_REQUEST_CANCELED;
  r->end.cancel = cause;
  r->end.timeout = timeout;
  r->end.refusal = refusal;
}

// The connection ended under the request, for the connection's reason.
static void note_lost(GHSRV_Session * s, GHSRV_Request * r) {
  GHSRV_CancelCause cause;
  GHSRV_TimeoutKind timeout;
  ghsrv_engine_end_cancels(&s->engine->end, &cause, &timeout);
  note_cancel(r, cause, timeout, 0);
}

// Counted under what ended it.
static void count_end(GHSRV_Session * s, GHSRV_Request * r) {
  if (r->ws_opened) {
    // Its own Close says how that ended.
    memset(&r->end, 0, sizeof r->end);
    r->end.outcome = GHSRV_REQUEST_WEBSOCKET;
  }
  if (!r->dispatched) {
    return;
  }
  if (r->end.outcome == 0) {
    // Every way out names itself; one that did not is a mistake here.
    s->engine->internal_errors++;
    r->end.outcome = GHSRV_REQUEST_CANCELED;
    r->end.cancel = GHSRV_CANCEL_ENGINE_FAILURE;
  }
  s->stats.requests_ended[r->end.outcome]++;
}

// The request has ended, whoever still holds it: counted and reported, once.
static void finish(GHSRV_Session * s, GHSRV_Request * r) {
  if (r->ended) {
    return;
  }
  r->ended = 1;
  ghsrv_request_fix_label(r);
  count_end(s, r);
  if (s->config.observed != NULL) {
    if (r->end.cancel == GHSRV_CANCEL_DRAIN_DEADLINE) {
      ghsrv_counts_add(&s->config.observed->to->cut_requests, 1);
    }
    r->ended_ms = s->config.now_ms(s->config.clock_user);
    if (!r->head_sent) {
      // A status all the same is the library's own, sent as it ended.
      r->headed_ms = r->ended_ms;
    }
    ghsrv_observed_ended(s->config.observed, r);
  }
}

// The final response head has gone.
static void headed(GHSRV_Session * s, GHSRV_Request * r, unsigned status) {
  r->head_sent = 1;
  r->status = status;
  r->headed_ms = s->config.now_ms(s->config.clock_user);
}

// The library is done with the request: its response ended, or it was
// canceled. Its waiting calls are told, and the library's reference goes.
static void let_go(GHSRV_Session * s, GHSRV_Request * r) {
  if (r->ws != NULL) {
    ghsrv_sessws_gone(s, r);
  }
  ghsrv_sess_pha_gone(s, r);
  unlink_request(s, r);
  finish(s, r);
  r->response_ended = 1;
  fail_waiting(r, r->cancelled ? GHSRV_ERR_CANCELLED : GHSRV_ERR_INVALID);
  const int held = r->held;
  r->held = 0;
  ghsrv_request_library_release(r);
  if (held) {
    // No handler was given the other reference.
    ghsrv_request_release(r);
  }
}

// A canceled request is never read again, and the application may hold it for
// as long as it likes: what arrived and was not delivered is freed now, so that
// the memory a stalled upload held does not outlive the exchange. The view
// last delivered is the application's until it lets the request go.
static void drop_unread(GHSRV_Session * s, GHSRV_Request * r) {
  gcu_allocator_free(s->allocator, r->body);
  r->body = NULL;
  r->body_len = 0;
  r->body_cap = 0;
}

static void cancel(GHSRV_Session * s, GHSRV_Request * r) {
  ghsrv_request_cancelled(r);
  drop_unread(s, r);
  let_go(s, r);
}

// The exchange is over and the engine keeps its place until the application
// is done with the request: the waiting calls are told now.
static void cancel_and_keep(GHSRV_Session * s, GHSRV_Request * r) {
  ghsrv_request_cancelled(r);
  if (r->ws != NULL) {
    ghsrv_sessws_gone(s, r);
  }
  ghsrv_sess_pha_gone(s, r);
  drop_unread(s, r);
  delivered(s, r);
  finish(s, r);
  fail_waiting(r, GHSRV_ERR_CANCELLED);
}

// Grows a buffer to hold @p need bytes, doubling, but never past @p most
// when @p need is within it.
static int grow(const GHSRV_Allocator * a, uint8_t ** buf, size_t * cap,
    size_t need, size_t most) {
  if (need <= *cap) {
    return 1;
  }
  size_t n = *cap < 256 ? 256 : *cap;
  while (n < need) {
    n = n > SIZE_MAX / 2 ? need : n * 2;
  }
  if (n > most && need <= most) {
    n = most;
  }
  uint8_t * p = gcu_allocator_realloc(a, *buf, n);
  if (p == NULL) {
    return 0;
  }
  *buf = p;
  *cap = n;
  return 1;
}

// Hands a waiting read what has arrived, when there is something to hand.
static void deliver(GHSRV_Request * r) {
  if (r->read == NULL || (r->body_len == 0 && !r->content_end)) {
    return;
  }
  // The arrived content becomes the delivered view, and the old view's
  // memory takes what arrives next.
  uint8_t * buf = r->slice;
  size_t cap = r->slice_cap;
  r->slice = r->body;
  r->slice_cap = r->body_cap;
  r->slice_len = r->body_len;
  r->body = buf;
  r->body_cap = cap;
  r->body_len = 0;
  GHSRV_Call * c = r->read;
  r->read = NULL;
  ghsrv_call_deliver_read(c, GHSRV_OK, r->slice, r->slice_len, r->content_end);
}

// The application failed the exchange: the engine answers 500 or cuts the
// response off. An application that let go after the library refused one of
// its calls for want of memory did not fail: the server ran out, and the
// engine answers as it does for its own want of memory (503 and close).
static void fail_exchange(GHSRV_Session * s, GHSRV_Request * r) {
  // An exchange the engine has already ended answers INVALID, which leaves
  // nothing to do. A canceled one did not fail: its place is given back.
  s->engine->answered = 0;
  if (r->cancelled) {
    (void)ghsrv_engine_abort(s->engine, now(s), r->exchange);
  } else if (ghsrv_request_memory_refused(r) &&
      s->engine->ops->out_of_memory(s->engine, now(s), r->exchange) ==
          GHSRV_OK) {
    note(r, GHSRV_REQUEST_OUT_OF_MEMORY);
  } else {
    (void)ghsrv_engine_fail(s->engine, now(s), r->exchange);
    note(r, r->head_sent ? GHSRV_REQUEST_FAILED_CUT
                         : GHSRV_REQUEST_FAILED_ANSWERED);
  }
  if (!r->head_sent && r->status == 0) {
    r->status = s->engine->answered;
  }
  let_go(s, r);
}

// The connection layer ran out of memory for an exchange: the engine
// refuses it as it refuses its own want of memory (503 and close before the
// response head, the response cut off after it), and a waiting read is told
// GHSRV_ERR_OOM before the request is let go as canceled.
static void out_of_memory(GHSRV_Session * s, GHSRV_Request * r,
    uint64_t exchange) {
  if (r != NULL) {
    note(r, GHSRV_REQUEST_OUT_OF_MEMORY);
    fail_waiting(r, GHSRV_ERR_OOM);
  }
  s->engine->answered = 0;
  if (s->engine->ops->out_of_memory(s->engine, now(s), exchange) != GHSRV_OK) {
    (void)ghsrv_engine_fail(s->engine, now(s), exchange);
  }
  if (r != NULL) {
    if (r->status == 0) {
      r->status = s->engine->answered;
    }
    cancel(s, r);
  }
}

// ---- Events ----------------------------------------------------------------

// The report of a request the application is never given: what is known of
// it, but for the status. NULL when there is none to fill.
static GHSRV_RequestReport * refused(GHSRV_Session * s,
    const GHSRV_RequestHead * head, unsigned major, unsigned minor,
    GHSRV_RefusalCause cause, GHSRV_EarlyMark early) {
  if (s->config.observed == NULL) {
    return NULL;
  }
  GHSRV_RequestFacts f;
  memset(&f, 0, sizeof f);
  f.head = head;
  f.major = major;
  f.minor = minor;
  f.outcome = GHSRV_REQUEST_ENGINE_ANSWERED;
  f.refusal = cause;
  f.early = early;
  f.tls = s->config.observed->tls;
  f.https = s->config.secure;
  if (s->has_addresses && !s->config.from_proxy) {
    f.client = &s->peer;
    f.client_has_port = 1;
  }
  return ghsrv_observed_refused(s->config.observed, &f);
}

// The engine's word of one it ended before the session heard of it. Inside
// the engine's call: only copied.
static void on_refused(void * user, const GHSRV_RefusedRequest * r) {
  GHSRV_RequestReport * report = refused((GHSRV_Session *)user, r->head,
      r->head != NULL ? r->major : 0, r->minor, r->cause, GHSRV_EARLY_NONE);
  if (report != NULL) {
    report->timeout = r->timeout;
    report->cancel = r->timeout != 0 ? GHSRV_CANCEL_TIMEOUT : 0;
    report->status = r->status;
  }
}

// One the session refuses, by @p how, which the engine has reported.
static void refuse_reported(GHSRV_Session * s, const GHSRV_EngineEvent * ev,
    GHSRV_RefusalCause cause, GHSRV_EarlyMark early,
    void (*how)(GHSRV_Session * s, uint64_t exchange)) {
  // Filled first: the engine lets go of the head as it refuses it.
  GHSRV_RequestReport * report =
      refused(s, ev->request, s->engine->ops->major,
          s->engine->ops->request_minor(s->engine), cause, early);
  s->engine->answered = 0;
  how(s, ev->exchange);
  if (report != NULL) {
    report->status = (uint16_t)s->engine->answered;
  }
}

static void answer_out_of_memory(GHSRV_Session * s, uint64_t exchange) {
  out_of_memory(s, NULL, exchange);
}

static void answer_too_early(GHSRV_Session * s, uint64_t exchange) {
  if (s->engine->ops->too_early(s->engine, now(s), exchange) != GHSRV_OK) {
    (void)ghsrv_engine_fail(s->engine, now(s), exchange);
  }
}

// A head refused for want of room: 503 and close, or REFUSED_STREAM.
static void refuse_over_budget(GHSRV_Session * s, uint64_t exchange) {
  if (s->engine->ops->over_budget(s->engine, now(s), exchange) != GHSRV_OK) {
    (void)ghsrv_engine_fail(s->engine, now(s), exchange);
  }
}

static void count(GCU_Atomic_Size * counter) {
  if (counter != NULL) {
    (void)gcu_atomic_size_fetch_add(counter, 1);
  }
}

// Whether anything still decides if the request's content is wanted: no final
// response, no read, no WebSocket.
static int content_undecided(const GHSRV_Request * r) {
  return !r->cancelled && !r->head_sent && !r->content_wanted && r->ws == NULL;
}

static int want_content(GHSRV_Session * s, GHSRV_Request * r) {
  if (ghsrv_engine_consume(s->engine, now(s), r->exchange, 0) != GHSRV_OK) {
    return 0;
  }
  r->content_wanted = 1;
  return 1;
}

// Gives a request to its handler, or a WebSocket handshake to its hook.
static void hand_over(GHSRV_Session * s, GHSRV_Request * r) {
  const uint64_t exchange = r->exchange;
  if (ghsrv_sessws_wants(s, &r->head)) {
    if (!ghsrv_sessws_attach(s, r)) {
      out_of_memory(s, r, exchange);
      // The hook never had it: the application's reference is dropped here.
      ghsrv_request_release(r);
      return;
    }
    r->dispatched = 1;
    s->stats.requests_dispatched++;
    s->config.ws_upgrade(r, s->config.ws_user);
  } else {
    r->dispatched = 1;
    s->stats.requests_dispatched++;
    s->config.handler(r, s->config.handler_user);
  }
  // A handler that returned with no final response sent has not refused the
  // content, so a client waiting for 100 (Continue) is told to send it now
  // rather than when the content is first read (RFC 9110 section 10.1.1).
  // The request is found again: the handler may have ended it already. One
  // whose calls are posted (a fiber's always are) may have refused the
  // content in one of them, so they are performed first.
  r = find(s, exchange);
  if (r != NULL && content_undecided(r)) {
    if (ghsrv_request_calls_posted(r)) {
      r->content_deferred = 1;
    } else {
      (void)want_content(s, r);
    }
  }
}

static void on_head(GHSRV_Session * s, const GHSRV_EngineEvent * ev) {
  // A server whose budget is pressed starts no new exchange: the memory left
  // goes to those under way, whose finishing frees it.
  if (s->config.pressed != NULL && s->config.pressed(s->config.pressed_user)) {
    refuse_reported(s, ev, GHSRV_REFUSE_OVER_BUDGET, GHSRV_EARLY_NONE,
        refuse_over_budget);
    return;
  }
  // Nor a WebSocket while the application holds as many tunnels as it may
  // have exchanges.
  if (ghsrv_sessws_wants(s, ev->request) && ghsrv_sessws_full(s)) {
    refuse_reported(s, ev, GHSRV_REFUSE_OVER_BUDGET, GHSRV_EARLY_NONE,
        refuse_over_budget);
    return;
  }
  if (!live_reserve(s)) {
    refuse_reported(s, ev, GHSRV_REFUSE_OUT_OF_MEMORY, GHSRV_EARLY_NONE,
        answer_out_of_memory);
    return;
  }
  const unsigned major = s->engine->ops->major;
  const unsigned minor = s->engine->ops->request_minor(s->engine);
  GHSRV_Request * r = NULL;
  if (ghsrv_request_dispatched(s, s->allocator, s->loop, ev->exchange,
          ev->request, major, minor, &r) != GHSRV_OK) {
    // No request to hand over: the client is told the server is short of
    // memory, as the engine tells it when the engine itself is.
    refuse_reported(s, ev, GHSRV_REFUSE_OUT_OF_MEMORY, GHSRV_EARLY_NONE,
        answer_out_of_memory);
    return;
  }
  // The head's scheme is the effective one; CONNECT's has none, and takes
  // the connection's.
  r->scheme = ev->request->scheme_len == 0 ? s->config.scheme
      : ev->request->scheme_len == 5      ? "https"
                                          : "http";
  if (s->has_addresses) {
    r->has_addresses = 1;
    r->peer = s->peer;
    r->local = s->local;
  }
  if (s->config.prepare != NULL &&
      !s->config.prepare(s->config.prepare_user, r)) {
    ghsrv_request_library_release(r);
    ghsrv_request_release(r);
    refuse_reported(s, ev, GHSRV_REFUSE_OUT_OF_MEMORY, GHSRV_EARLY_NONE,
        answer_out_of_memory);
    return;
  }
  // Every refusal the engine and the budget make has been made: only now is
  // the application asked about a request that arrived early (RFC 8470
  // section 3).
  const GHSRV_EarlyDecision early = ghsrv_early_policy(&r->head,
      s->engine->head_early, !s->early_window, s->config.early_classify,
      s->config.early_user);
  if (early.action == GHSRV_EARLY_TOO_EARLY) {
    ghsrv_request_library_release(r);
    ghsrv_request_release(r);
    count(s->config.early_refused);
    refuse_reported(s, ev, GHSRV_REFUSE_TOO_EARLY, early.mark,
        answer_too_early);
    return;
  }
  r->early = early.mark;
  r->held = early.action == GHSRV_EARLY_HOLD;
  if (s->config.requests_live != NULL) {
    r->live_count = s->config.requests_live;
    (void)gcu_atomic_size_fetch_add(r->live_count, 1);
  }
  r->counts = s->config.counts;
  r->id = ghsrv_observed_request_id(s->config.observed);
  r->began_ms = s->config.now_ms(s->config.clock_user);
  r->unseen = &s->unseen;
  live_add(s, r);
  if (r->held) {
    // Nothing is said of its content yet, 100 (Continue) included.
    count(s->config.early_deferred);
    return;
  }
  if (early.mark == GHSRV_EARLY_BEFORE_HANDSHAKE) {
    count(s->config.early_run);
  }
  hand_over(s, r);
}

// The first held request after the exchange @p after; NULL when there is none.
static GHSRV_Request * next_held(GHSRV_Session * s, uint64_t after) {
  for (size_t i = live_index(s, after + 1); i < s->live_count; i++) {
    if (s->live[i]->held) {
      return s->live[i];
    }
  }
  return NULL;
}

// Hands over one request that waited for the handshake.
static void release_held(GHSRV_Session * s, GHSRV_Request * r) {
  const uint64_t exchange = r->exchange;
  const int ws = ghsrv_sessws_wants(s, &r->head);
  if (ws && ghsrv_sessws_full(s)) {
    // Left held: the engine's cancel drops it.
    refuse_over_budget(s, exchange);
    return;
  }
  r->held = 0;
  // Attaching says of a CONNECT that it has no content, so what the peer had
  // done is read first.
  const int ended = r->content_end;
  hand_over(s, r);
  // What a WebSocket handshake's stream carried arrived before there was a
  // tunnel to give it to.
  r = find(s, exchange);
  if (!ws || r == NULL || r->cancelled || r->ws == NULL) {
    return;
  }
  GHSRV_EngineEvent ev;
  memset(&ev, 0, sizeof ev);
  ev.exchange = exchange;
  if (r->body_len > 0) {
    ev.type = GHSRV_ENGINE_EVENT_BODY;
    ev.data = r->body;
    ev.len = r->body_len;
    r->body_len = 0;
    const int taken = ghsrv_sessws_on_body(s, r, &ev);
    r = find(s, exchange);
    // An HTTP/1.1 upgrade not yet accepted leaves the content to the
    // application, which it still holds.
    if (!taken && r != NULL) {
      r->body_len = ev.len;
      to_deliver(s, r);
    } else if (r != NULL) {
      r->request_bytes -= ev.len; // the WebSocket's, and not content
    }
  }
  if (r != NULL && !r->cancelled && r->ws != NULL && ended) {
    (void)ghsrv_sessws_on_end(s, r);
  }
}

static void on_body(GHSRV_Session * s, const GHSRV_EngineEvent * ev) {
  GHSRV_Request * r = find(s, ev->exchange);
  if (r == NULL && ev->len > 0 && s->engine->ops->major == 2) {
    ghsrv_sessws_unheld(s, ev);
  }
  if (r == NULL || r->cancelled || ev->len == 0) {
    return;
  }
  if (r->ws != NULL && ghsrv_sessws_on_body(s, r, ev)) {
    return;
  }
  if (!grow(s->allocator, &r->body, &r->body_cap, r->body_len + ev->len,
          s->unread_max)) {
    out_of_memory(s, r, ev->exchange);
    return;
  }
  memcpy(r->body + r->body_len, ev->data, ev->len);
  r->body_len += ev->len;
  r->request_bytes += ev->len;
  to_deliver(s, r);
}

static void on_trailers(GHSRV_Session * s, const GHSRV_EngineEvent * ev) {
  GHSRV_Request * r = find(s, ev->exchange);
  if (r == NULL || r->cancelled || ev->field_count == 0) {
    return;
  }
  size_t total = ev->field_count * sizeof(GHSRV_Field);
  for (size_t i = 0; i < ev->field_count; i++) {
    total += ev->fields[i].name_len + ev->fields[i].value_len;
  }
  GHSRV_Field * f = gcu_allocator_malloc(s->allocator, total);
  if (f == NULL) {
    out_of_memory(s, r, ev->exchange);
    return;
  }
  char * p = (char *)(f + ev->field_count);
  for (size_t i = 0; i < ev->field_count; i++) {
    f[i] = ev->fields[i];
    f[i].name = p;
    memcpy(p, ev->fields[i].name, ev->fields[i].name_len);
    p += ev->fields[i].name_len;
    f[i].value = ev->fields[i].value_len > 0 ? p : NULL;
    if (ev->fields[i].value_len > 0) {
      memcpy(p, ev->fields[i].value, ev->fields[i].value_len);
    }
    p += ev->fields[i].value_len;
  }
  gcu_allocator_free(s->allocator, r->trailers);
  r->trailers = f;
  r->trailer_count = ev->field_count;
}

static void handle(GHSRV_Session * s, const GHSRV_EngineEvent * ev) {
  GHSRV_Request * r;
  switch (ev->type) {
  case GHSRV_ENGINE_EVENT_HEAD:
    on_head(s, ev);
    break;
  case GHSRV_ENGINE_EVENT_BODY:
    on_body(s, ev);
    break;
  case GHSRV_ENGINE_EVENT_TRAILERS:
    on_trailers(s, ev);
    break;
  case GHSRV_ENGINE_EVENT_END:
    r = find(s, ev->exchange);
    if (r == NULL && s->engine->ops->major == 2) {
      ghsrv_sessws_unheld(s, ev);
    }
    if (r != NULL && !r->cancelled) {
      r->content_end = 1;
      if (r->ws == NULL || !ghsrv_sessws_on_end(s, r)) {
        to_deliver(s, r);
      }
    }
    break;
  case GHSRV_ENGINE_EVENT_CANCELLED:
    // The engine keeps a canceled exchange until it is let go of: at once
    // where it is the only one, and where there are more, when the
    // application is done with the request.
    r = find(s, ev->exchange);
    if (r != NULL) {
      note_cancel(r, ev->cause, ev->timeout, ev->refusal);
      if (r->status == 0) {
        r->status = ev->status;
      }
    }
    // An open WebSocket's tunnel ends here, whether or not a request still
    // holds it; where one does, the request stays for its CLOSE.
    if (ghsrv_sessws_carrier_gone(s, ev->exchange)) {
      break;
    }
    // A held request has no application to wait for: it is dropped, never
    // handed over.
    if (r != NULL && !r->held && s->engine->ops->next_writer != NULL) {
      cancel_and_keep(s, r);
      break;
    }
    (void)ghsrv_engine_abort(s->engine, now(s), ev->exchange);
    if (r != NULL) {
      cancel(s, r);
    }
    break;
  case GHSRV_ENGINE_EVENT_CLOSE:
    s->closed = 1;
    while (s->live_count > 0) {
      note_lost(s, s->live[s->live_count - 1]);
      cancel(s, s->live[s->live_count - 1]);
    }
    break;
  case GHSRV_ENGINE_EVENT_NONE:
  default:
    break;
  }
}

// Reads events until there are none: from the held input, then the end of
// the peer's stream once the input is used up.
static void read_events(GHSRV_Session * s) {
  // Nothing is given to the protocol while a post-handshake answer is
  // awaited (pha.c), and none after one has failed the connection.
  if (s->reading || s->closed || s->pha_pending || s->pha_failed) {
    return;
  }
  s->reading = 1;
  for (;;) {
    // A handler that has just asked for a post-handshake answer stops the
    // reading here: the octets behind its request are not parsed until the
    // answer is taken, however many are already held.
    if (s->pha_pending || s->pha_failed) {
      break;
    }
    GHSRV_EngineEvent ev;
    size_t used = 0;
    // What arrived early is offered by itself, so that the engine knows which
    // it was.
    const int early = s->early_left > 0;
    const size_t offered = early ? s->early_left : s->in_len;
    if (s->ws_upgraded) {
      // The octets are the WebSocket's; the engine only reports what its
      // own clocks and close have to say.
      if (ghsrv_engine_tick(s->engine, now(s), &ev) != GHSRV_OK) {
        break;
      }
      handle(s, &ev);
      if (ev.type == GHSRV_ENGINE_EVENT_NONE || s->closed) {
        break;
      }
      continue;
    }
    s->engine->input_early = early;
    if (ghsrv_engine_feed(s->engine, now(s),
            offered > 0 ? s->in + s->in_at : NULL, offered, &used,
            &ev) != GHSRV_OK) {
      break;
    }
    if (used > 0) {
      // The event may point into the bytes, so they move only after it is
      // handled; nothing below reads them.
      handle(s, &ev);
      ghsrv_sess_input_take(&s->in_at, &s->in_len, used);
      s->early_left -= used < s->early_left ? used : s->early_left;
    } else {
      handle(s, &ev);
    }
    if (s->closed) {
      break;
    }
    if (ev.type != GHSRV_ENGINE_EVENT_NONE ||
        (early && used > 0 && s->early_left == 0 && s->in_len > 0)) {
      continue;
    }
    if (s->ws_upgraded || s->in_len > 0 || !s->input_ended || s->finished) {
      break;
    }
    s->finished = 1;
    for (;;) {
      if (ghsrv_engine_finish(s->engine, now(s), &ev) != GHSRV_OK) {
        break;
      }
      handle(s, &ev);
      if (ev.type == GHSRV_ENGINE_EVENT_NONE || s->closed) {
        break;
      }
    }
    // What finishing reported may have queued more for feed to report.
  }
  s->reading = 0;
}

// ---- Writes ---------------------------------------------------------------------

// A response whose content is not sent, whatever it was given (RFC 9110
// sections 9.3.2 and 6.4.1).
static int bodiless(const GHSRV_Request * r) {
  return r->status == 204 || r->status == 304 ||
      (r->head.method_len == 4 && memcmp(r->head.method, "HEAD", 4) == 0);
}

// Gives the engine the head of the request's queue, one call's worth, and
// completes it once it is all taken. Non-zero when anything moved; *@p more
// is non-zero when the next may go at once.
static int write_step(GHSRV_Session * s, GHSRV_Request * r, int * more) {
  GHSRV_Call * c = r->writes;
  GHSRV_Result result;
  int moved = 0;
  int done = 0;
  *more = 0;
  if (c->kind == GHSRV_CALL_FINISH) {
    result = ghsrv_engine_send_trailers(
        s->engine, now(s), r->exchange, c->fields, c->field_count);
    done = 1;
  } else {
    size_t took = 0;
    result = ghsrv_engine_send_body(s->engine, now(s), r->exchange,
        c->data + c->taken, c->len - c->taken, c->end, &took);
    c->taken += took;
    if (!bodiless(r)) {
      r->response_bytes += took;
    }
    moved = took > 0;
    done = result != GHSRV_OK || c->taken == c->len;
  }
  if (!done) {
    return moved;
  }
  r->writes = c->next;
  if (r->writes == NULL) {
    r->writes_tail = &r->writes;
  }
  const int ends = c->kind == GHSRV_CALL_FINISH || c->end;
  ghsrv_call_complete(c, result);
  if (result == GHSRV_OK && ends) {
    note(r, GHSRV_REQUEST_COMPLETE);
    let_go(s, r);
    return 1;
  }
  *more = r->writes != NULL;
  return 1;
}

// The one request of a connection gets all the engine will take.
static int write_queue(GHSRV_Session * s, GHSRV_Request * r) {
  int moved = 0;
  int more = r->writes != NULL;
  while (more) {
    moved |= write_step(s, r, &more);
  }
  return moved;
}

// Whether the head of the queue takes content's turn: what carries none, a
// finish or an empty end, is not flow controlled and goes at once.
static int takes_a_turn(const GHSRV_Call * c) {
  return c->kind != GHSRV_CALL_FINISH && c->taken < c->len;
}

// One request's turn where requests share the connection: what carries no
// content, and then one call's worth that does; what is left waits with the
// engine for the next.
static int write_turn(GHSRV_Session * s, GHSRV_Request * r) {
  const uint64_t exchange = r->exchange;
  int moved = 0;
  int sent = 0;
  int more = r->writes != NULL;
  while (more) {
    // What follows this turn's content and carries none still goes now:
    // nothing else would ask for it again.
    const int content = takes_a_turn(r->writes);
    if (content && sent) {
      break;
    }
    sent |= content;
    moved |= write_step(s, r, &more);
  }
  // Content queued behind what was completed waits for its own turn.
  r = find(s, exchange);
  if (r != NULL && r->writes != NULL && takes_a_turn(r->writes)) {
    s->engine->ops->want_write(
        s->engine, exchange, r->writes->len - r->writes->taken);
  }
  return moved;
}

/** How many exchanges that nothing holds one pass of write_all() puts right. */
#define WRITE_DROPPED_MAX 16u

static int write_all(GHSRV_Session * s) {
  int moved = 0;
  if (s->engine->ops->next_writer == NULL) {
    // write_queue may let the request go, which removes it: from the end.
    for (size_t i = s->live_count; i > 0; i--) {
      moved |= write_queue(s, s->live[i - 1]);
    }
    return moved;
  }
  uint64_t exchange = 0;
  // The exchanges the engine named that nothing here holds, and that it was
  // told have no content. One named again is one it will not forget, however
  // many others it names between the two, so it ends the pass; so does the
  // engine naming more of them than are kept, which an honest one does not,
  // and what it still names is settled by the next pass.
  uint64_t dropped[WRITE_DROPPED_MAX];
  size_t ndropped = 0;
  while (s->engine->ops->next_writer(s->engine, &exchange)) {
    if (ghsrv_sessws_owns(s, exchange)) {
      // A WebSocket's tunnel: its turn is its framed octets, which the
      // request that began it may no longer be there to hold.
      if (!ghsrv_sessws_write(s, exchange)) {
        break;
      }
      moved = 1;
      continue;
    }
    GHSRV_Request * r = find(s, exchange);
    if (r == NULL || r->writes == NULL) {
      // The engine thinks it has content to send that nothing here holds, so
      // it is told it has none and the others go on.
      int again = 0;
      for (size_t i = 0; i < ndropped; i++) {
        again |= dropped[i] == exchange;
      }
      if (again || ndropped == WRITE_DROPPED_MAX) {
        break;
      }
      dropped[ndropped++] = exchange;
      s->engine->ops->want_write(s->engine, exchange, 0);
      continue;
    }
    if (!write_turn(s, r)) {
      // The engine took nothing: asking again now would name it again.
      break;
    }
    moved = 1;
  }
  return moved;
}

// Hands each waiting read what has arrived. Done once the events are read
// rather than at each one, so that content and the end that follows it go
// in one delivery.
static void deliver_all(GHSRV_Session * s) {
  while (s->deliver_first != NULL) {
    GHSRV_Request * r = s->deliver_first;
    delivered(s, r);
    deliver(r);
  }
}

// What a post that failed left to be found: a release, a reader's return or a
// lost delivery. A request the application let go of without the notice
// reaching here is failed as the notice would have failed it. Non-zero when
// there was something.
static int look_unseen(GHSRV_Session * s) {
  if (gcu_atomic_size_load(&s->unseen) == 0) {
    return 0;
  }
  gcu_atomic_size_store(&s->unseen, 0);
  for (size_t i = s->live_count; i > 0; i--) {
    GHSRV_Request * r = s->live[i - 1];
    if (r->ws != NULL) {
      ghsrv_sessws_owed(s, r);
    }
    if (!r->response_ended && ghsrv_request_released_unseen(r)) {
      // As the notice would have: an open WebSocket is closed, not failed.
      if (r->ws == NULL || !ghsrv_sessws_released(s, r)) {
        fail_exchange(s, r);
      }
    }
  }
  return 1;
}

// Brings everything up to date after any change: events read, queued
// content written, until neither moves; then reads delivered.
static void settle(GHSRV_Session * s) {
  ghsrv_sessws_poll(s);
  if (s->reading) {
    // Inside the handler: the reading loop picks the change up.
    (void)ghsrv_sessws_pump(s);
    write_all(s);
    return;
  }
  (void)look_unseen(s);
  int moved;
  do {
    read_events(s);
    moved = ghsrv_sessws_poll(s);
    // The WebSockets first: a tunnel with something new to send asks for its
    // turn here, and the writing that follows gives it, though nothing else
    // ever happens on the connection.
    moved |= ghsrv_sessws_pump(s);
    moved |= write_all(s);
    // A delivery just made may have failed to be posted, and nothing else
    // need ever happen on the connection.
    moved |= look_unseen(s);
  } while (moved && !s->closed);
  read_events(s);
  deliver_all(s);
}

// Every entry into the session is counted for its whole length.
static void enter(GHSRV_Session * s) {
  s->driving++;
}

// Gives the server what has been counted since it was last given any.
static void fold(GHSRV_Session * s) {
  if (s->config.counts != NULL) {
    GHSRV_SessionStats now_counted;
    ghsrv_session_stats(s, &now_counted);
    ghsrv_observed_errors(s->config.observed,
        s->engine->ops->major == 2 ? GHSRV_PLACE_HTTP2 : GHSRV_PLACE_HTTP1,
        now_counted.engine.internal_errors - s->folded.engine.internal_errors);
    ghsrv_counts_fold(s->config.counts, s->config.internal_errors,
        &now_counted, &s->folded);
  }
}

static void leave(GHSRV_Session * s) {
  if (--s->driving == 0) {
    fold(s);
  }
}

// Leaves an application call. The outermost one, which no driver call
// encloses, tells the driver what changed; the driver may end the
// connection inside `wake` and free @p s, so nothing may touch it after.
static void leave_and_wake(GHSRV_Session * s) {
  leave(s);
  if (s->driving == 0 && s->config.wake != NULL) {
    s->config.wake(s->config.wake_user);
  }
}

// ---- Calls --------------------------------------------------------------------

static GHSRV_Result do_read(GHSRV_Session * s, GHSRV_Request * r,
    GHSRV_Call * c) {
  if (r->read != NULL || r->response_ended) {
    return GHSRV_ERR_INVALID;
  }
  // The view the last read delivered is given back, which lets the engine
  // read on.
  if (r->slice_len > 0) {
    GHSRV_Result k =
        ghsrv_engine_consume(s->engine, now(s), r->exchange, r->slice_len);
    if (k != GHSRV_OK) {
      return k;
    }
    r->slice_len = 0;
  }
  if (!r->content_wanted && !r->content_end) {
    // The first read is the application asking for the content: the engine
    // sends 100 (Continue) when the client waits for one.
    GHSRV_Result k = ghsrv_engine_consume(s->engine, now(s), r->exchange, 0);
    if (k != GHSRV_OK) {
      return k;
    }
  }
  r->content_wanted = 1;
  r->read = c;
  deliver(r);
  return GHSRV_OK;
}

// @p changed is set when a call that is refused has nevertheless changed what
// the connection owes the peer, so that the driver is told as it is for a call
// that is accepted.
static GHSRV_Result perform(
    GHSRV_Session * s, GHSRV_Call * c, int * changed) {
  GHSRV_Request * r = c->request;
  GHSRV_Result result = GHSRV_OK;
  if (r->cancelled) {
    // Kept for its place in the engine only.
    return GHSRV_ERR_CANCELLED;
  }
  if (r->ws != NULL && ghsrv_sessws_http_refused(r, c->kind)) {
    // An accepted WebSocket is not answered, written or read as a response.
    return GHSRV_ERR_INVALID;
  }
  switch (c->kind) {
  case GHSRV_CALL_WS_ACCEPT:
  case GHSRV_CALL_WS_READ:
  case GHSRV_CALL_WS_SEND:
  case GHSRV_CALL_WS_PING:
  case GHSRV_CALL_WS_CLOSE:
  case GHSRV_CALL_WS_RESUME:
    result = ghsrv_sessws_perform(s, c);
    if (result != GHSRV_OK) {
      return result;
    }
    break;
  case GHSRV_CALL_RESPOND:
    if (r->writes != NULL) {
      // Content is still queued, so a final head is already out.
      return GHSRV_ERR_INVALID;
    }
    result = ghsrv_engine_respond(s->engine, now(s), r->exchange, &c->head,
        c->end);
    if (result != GHSRV_OK) {
      return result;
    }
    {
      // Read before the completion: without one the call is freed now, and
      // with one it may run on another thread at any moment.
      const int final_head = c->head.status >= 200;
      const int ends = c->end && final_head;
      if (final_head) {
        headed(s, r, c->head.status);
      }
      ghsrv_call_complete(c, GHSRV_OK);
      if (ends) {
        note(r, GHSRV_REQUEST_COMPLETE);
        let_go(s, r);
      }
    }
    break;
  case GHSRV_CALL_WRITE:
  case GHSRV_CALL_FINISH:
    if (!r->head_sent) {
      return GHSRV_ERR_INVALID;
    }
    c->next = NULL;
    {
      const int first = r->writes == NULL;
      *r->writes_tail = c;
      r->writes_tail = &c->next;
      // Where requests share the connection, one with nothing queued takes
      // its turn now; one with more queued keeps its place.
      if (first && s->engine->ops->next_writer != NULL) {
        (void)write_turn(s, r);
      }
    }
    break;
  case GHSRV_CALL_ABORT:
    if (r->ws != NULL && ghsrv_sessws_abort(s, r)) {
      ghsrv_call_complete(c, GHSRV_OK);
      break;
    }
    result = ghsrv_engine_abort(s->engine, now(s), r->exchange);
    if (result != GHSRV_OK) {
      return result;
    }
    ghsrv_call_complete(c, GHSRV_OK);
    note(r, GHSRV_REQUEST_ABORTED);
    let_go(s, r);
    break;
  case GHSRV_CALL_READ:
    result = do_read(s, r, c);
    if (result != GHSRV_OK) {
      return result;
    }
    break;
  case GHSRV_CALL_PHA: {
    const int ended = r->response_ended;
    result = ghsrv_sess_pha_begin(s, r, c);
    if (result != GHSRV_OK) {
      if (!ended && r->response_ended) {
        // HTTP/2: the call is refused, and the stream was reset (the engine
        // holds the RST_STREAM) and the request let go. Outside a driver
        // call nothing else will flush that, so it is settled and the driver
        // woken as for any call that changed something.
        settle(s);
        *changed = 1;
      }
      return result;
    }
    break;
  }
  default:
    return GHSRV_ERR_INVALID;
  }
  settle(s);
  return GHSRV_OK;
}

GHSRV_Result ghsrv_session_perform(GHSRV_Session * s, GHSRV_Call * c) {
  enter(s);
  int changed = 0;
  GHSRV_Result result = perform(s, c, &changed);
  if (result != GHSRV_OK) {
    if (changed) {
      leave_and_wake(s);
      return result;
    }
    // Refused before anything changed: the driver has nothing to follow.
    leave(s);
    return result;
  }
  leave_and_wake(s);
  return GHSRV_OK;
}

void ghsrv_session_released(GHSRV_Session * s, GHSRV_Request * r) {
  if (r->response_ended) {
    return;
  }
  enter(s);
  // The application let go of a request whose response it never ended: the
  // handler failed, and the client is told so rather than left waiting. A
  // WebSocket that is open is closed 1011 instead.
  if (r->ws == NULL || !ghsrv_sessws_released(s, r)) {
    fail_exchange(s, r);
  }
  settle(s);
  leave_and_wake(s);
}

void ghsrv_session_want_content(GHSRV_Session * s, GHSRV_Request * r) {
  if (!content_undecided(r)) {
    return;
  }
  enter(s);
  (void)want_content(s, r);
  settle(s);
  leave_and_wake(s);
}

// ---- The session --------------------------------------------------------------

GHSRV_Result ghsrv_session_create(
    const GHSRV_SessionConfig * config, GHSRV_Session ** out_session) {
  if (config == NULL || out_session == NULL || config->loop == NULL ||
      config->handler == NULL || config->now_ms == NULL) {
    return GHSRV_ERR_INVALID;
  }
  const GHSRV_Allocator * a = config->allocator != NULL
      ? config->allocator
      : ghsrv_allocator_default();
  GHSRV_Session * s = gcu_allocator_calloc(a, 1, sizeof *s);
  if (s == NULL) {
    return GHSRV_ERR_OOM;
  }
  s->allocator = a;
  s->loop = config->loop;
  s->config = *config;
  gcu_atomic_size_init(&s->unseen, 0);
  GHSRV_Result r = ghsrv_engine_create_ws(GHSRV_ROLE_SERVER, config->kind,
      (config->kind == GHSRV_ENGINE_HTTP1 || config->kind == GHSRV_ENGINE_HTTP2)
          ? ghsrv_engine_ops_for(GHSRV_ROLE_SERVER, config->kind)
          : NULL,
      config->limits,
      config->timeouts, config->now_ms(config->clock_user), a,
      config->ws_upgrade != NULL, &s->engine);
  if (r != GHSRV_OK) {
    gcu_allocator_free(a, s);
    return r;
  }
  (void)ghsrv_engine_set_secure(s->engine, config->secure);
  s->engine->keep_cut_output = config->secure;
  ghsrv_engine_set_hsts(s->engine, config->hsts);
  ghsrv_engine_set_head_check(
      s->engine, config->head_check, config->head_check_user);
  if (config->observed != NULL) {
    ghsrv_engine_set_refused(s->engine, on_refused, s);
  }
  s->unread_max = s->engine->ops->unread_bound(s->engine);
  if (config->peer != NULL && config->local != NULL) {
    s->has_addresses = 1;
    s->peer = *config->peer;
    s->local = *config->local;
  }
  s->config.peer = NULL;
  s->config.local = NULL;
  *out_session = s;
  return GHSRV_OK;
}

void ghsrv_session_destroy(GHSRV_Session * s) {
  if (s == NULL) {
    return;
  }
  while (s->live_count > 0) {
    note_lost(s, s->live[s->live_count - 1]);
    cancel(s, s->live[s->live_count - 1]);
  }
  ghsrv_sessws_destroy(s);
  // What ended with the connection is counted with the rest.
  fold(s);
  ghsrv_engine_destroy(s->engine);
  gcu_allocator_free(s->allocator, s->live);
  gcu_allocator_free(s->allocator, s->in);
  gcu_allocator_free(s->allocator, s);
}

GHSRV_Result ghsrv_session_early_input(
    GHSRV_Session * s, const uint8_t * data, size_t len) {
  if (s == NULL || (data == NULL && len > 0) || s->past_early) {
    return GHSRV_ERR_INVALID;
  }
  ghsrv_sess_input_compact(s, s->in, &s->in_at, s->in_len);
  if (!grow(s->allocator, &s->in, &s->in_cap, s->in_at + s->in_len + len,
          SIZE_MAX)) {
    return GHSRV_ERR_OOM;
  }
  if (len > 0) {
    memcpy(s->in + s->in_at + s->in_len, data, len);
    s->in_len += len;
    s->early_left += len;
  }
  enter(s);
  settle(s);
  leave(s);
  return GHSRV_OK;
}

void ghsrv_session_early_window(GHSRV_Session * s) {
  if (s != NULL) {
    s->early_window = 1;
  }
}

void ghsrv_session_handshake_done(
    GHSRV_Session * s, struct GHSRV_TlsRecord * record) {
  if (s == NULL || !s->early_window) {
    return;
  }
  enter(s);
  // Whatever ended an exchange is read first, so that nothing ended is handed
  // over.
  settle(s);
  s->early_window = 0;
  // Tunnels accepted in the window have their octets still to be read.
  ghsrv_sessws_window_ended(s);
  if (!s->closed && !s->pha_failed) {
    ghsrv_sess_pha_start_deferred(s);
    // As from inside the reading loop: a handler's calls queue.
    s->reading = 1;
    uint64_t after = 0;
    GHSRV_Request * r;
    while (!s->closed && (r = next_held(s, after)) != NULL) {
      after = r->exchange;
      if (record != NULL) {
        ghsrv_tls_record_release(gcu_atomic_ptr_exchange(
            &r->tls, ghsrv_tls_record_retain(record)));
      }
      release_held(s, r);
    }
    s->reading = 0;
  }
  settle(s);
  leave(s);
}

GHSRV_Result ghsrv_session_input(
    GHSRV_Session * s, const uint8_t * data, size_t len) {
  if (s == NULL || (data == NULL && len > 0)) {
    return GHSRV_ERR_INVALID;
  }
  s->past_early |= len > 0;
  ghsrv_sess_input_compact(s, s->in, &s->in_at, s->in_len);
  if (!grow(s->allocator, &s->in, &s->in_cap, s->in_at + s->in_len + len,
          SIZE_MAX)) {
    return GHSRV_ERR_OOM;
  }
  if (len > 0) {
    memcpy(s->in + s->in_at + s->in_len, data, len);
    s->in_len += len;
  }
  enter(s);
  if (s->pha_pending && s->in_len > s->engine->limits.pha_max_buffered_bytes) {
    // More held behind the question than the bound: the connection is closed
    // rather than the held octets given to the protocol early.
    ghsrv_engine_note_limit(s->engine, GHSRV_LIMIT_PHA_MAX_BUFFERED_BYTES);
    ghsrv_sess_pha_fail(s, GHSRV_CANCEL_CONNECTION_LOST, 0);
  }
  settle(s);
  leave(s);
  return GHSRV_OK;
}

GHSRV_Result ghsrv_session_input_end(GHSRV_Session * s) {
  if (s == NULL) {
    return GHSRV_ERR_INVALID;
  }
  s->input_ended = 1;
  enter(s);
  settle(s);
  leave(s);
  return GHSRV_OK;
}

GHSRV_Result ghsrv_session_tick(GHSRV_Session * s) {
  if (s == NULL) {
    return GHSRV_ERR_INVALID;
  }
  enter(s);
  (void)ghsrv_sess_pha_tick(s);
  // Not stopped by the connection's close: an engine that has closed with
  // output still to write keeps that output's write timers (a peer that
  // stops reading must not hold it forever), and only a tick runs them.
  ghsrv_sessws_tick(s);
  for (int i = 0; i < TICK_ROUNDS; i++) {
    uint64_t t = now(s);
    if (ghsrv_engine_next_deadline(s->engine) > t) {
      break;
    }
    GHSRV_EngineEvent ev;
    if (ghsrv_engine_tick(s->engine, t, &ev) != GHSRV_OK) {
      break;
    }
    handle(s, &ev);
  }
  settle(s);
  leave(s);
  return GHSRV_OK;
}

const uint8_t * ghsrv_session_output(
    const GHSRV_Session * s, size_t * out_len) {
  if (s == NULL) {
    if (out_len != NULL) {
      *out_len = 0;
    }
    return NULL;
  }
  size_t n = 0;
  const uint8_t * out = ghsrv_engine_output(s->engine, &n);
  if (n == 0) {
    // The switch is written before anything of the WebSocket's.
    out = ghsrv_sessws_output(s, &n);
  }
  if (out_len != NULL) {
    *out_len = n;
  }
  return out;
}

GHSRV_Result ghsrv_session_output_consume(GHSRV_Session * s, size_t n) {
  if (s == NULL) {
    return GHSRV_ERR_INVALID;
  }
  size_t engine_len = 0;
  (void)ghsrv_engine_output(s->engine, &engine_len);
  size_t ws_len = 0;
  (void)ghsrv_sessws_output(s, &ws_len);
  if (engine_len == 0 && ws_len > 0) {
    ghsrv_sessws_output_consume(s, n);
    enter(s);
    settle(s);
    leave(s);
    return GHSRV_OK;
  }
  GHSRV_Result r = ghsrv_engine_output_consume(s->engine, now(s), n);
  if (r != GHSRV_OK) {
    return r;
  }
  enter(s);
  settle(s);
  leave(s);
  return GHSRV_OK;
}

int ghsrv_session_wants_read(const GHSRV_Session * s) {
  // Bytes the engine has not taken yet are read first; reading more would
  // only grow them.
  if (s != NULL && s->ws_upgraded) {
    return !s->closed && !s->input_ended && s->in_len == 0 &&
        ghsrv_sessws_wants_read(s);
  }
  if (s != NULL && s->pha_pending) {
    // The client's answer is read, and what comes with it is held, up to the
    // bound. Past it reading stops, which leaves the rest with the client.
    return !s->closed && !s->input_ended &&
        s->in_len < s->engine->limits.pha_max_buffered_bytes;
  }
  return s != NULL && !s->closed && !s->input_ended && !s->pha_failed &&
      s->in_len == 0 && ghsrv_engine_wants_read(s->engine);
}

uint64_t ghsrv_session_next_deadline(const GHSRV_Session * s) {
  if (s == NULL) {
    return GHSRV_DEADLINE_NONE;
  }
  uint64_t d = ghsrv_engine_next_deadline(s->engine);
  uint64_t w = ghsrv_sessws_next_deadline(s);
  if (w < d) {
    d = w;
  }
  if (s->pha_pending && s->pha_deadline < d) {
    d = s->pha_deadline;
  }
  return d;
}

void ghsrv_session_stats(
    const GHSRV_Session * s, GHSRV_SessionStats * out_stats) {
  *out_stats = s->stats;
  ghsrv_engine_stats(s->engine, &out_stats->engine);
}

void ghsrv_session_end(const GHSRV_Session * s, GHSRV_EngineEnd * out_end) {
  ghsrv_engine_end(s->engine, out_end);
}

int ghsrv_session_is_upgraded(const GHSRV_Session * s) {
  return s->engine->ops->major == 1 && s->stats.ws_opened > 0;
}

int ghsrv_session_response_cut(const GHSRV_Session * s) {
  return s != NULL && s->engine->response_cut;
}

GHSRV_EngineCloseState ghsrv_session_close_state(const GHSRV_Session * s) {
  return s == NULL ? GHSRV_ENGINE_ABORTED
                   : ghsrv_engine_close_state(s->engine);
}

GHSRV_Result ghsrv_session_renegotiation(GHSRV_Session * s) {
  if (s == NULL) {
    return GHSRV_ERR_INVALID;
  }
  GHSRV_Result r = ghsrv_h2_renegotiation(s->engine, now(s));
  if (r != GHSRV_OK) {
    return r;
  }
  enter(s);
  settle(s);
  leave(s);
  return GHSRV_OK;
}

GHSRV_Result ghsrv_session_shutdown(GHSRV_Session * s, uint64_t deadline_ms) {
  if (s == NULL) {
    return GHSRV_ERR_INVALID;
  }
  s->shutting = 1;
  ghsrv_sessws_shutdown_tunnels(s, deadline_ms);
  if (s->ws_upgraded) {
    // The connection is the WebSocket's: it is told, and the HTTP engine's
    // drain would end it without the Close.
    enter(s);
    ghsrv_sessws_shutdown(s, deadline_ms);
    settle(s);
    leave(s);
    return GHSRV_OK;
  }
  // The tunnels' Closes go out ahead of the GOAWAY. A peer may take the
  // GOAWAY for the end of the connection and drop its WebSockets on reading
  // it (seen: Firefox, although RFC 9113 section 6.8 leaves the streams open),
  // and one that has read its Close first closes cleanly either way.
  enter(s);
  (void)ghsrv_sessws_pump(s);
  (void)write_all(s);
  leave(s);
  GHSRV_Result r = ghsrv_engine_shutdown(s->engine, now(s), deadline_ms);
  if (r != GHSRV_OK) {
    return r;
  }
  enter(s);
  settle(s);
  leave(s);
  return GHSRV_OK;
}

// ---- For the WebSocket half ------------------------------------------------------

void ghsrv_sess_settle(GHSRV_Session * s) {
  enter(s);
  settle(s);
  leave(s);
}

uint64_t ghsrv_sess_now(GHSRV_Session * s) {
  return now(s);
}

GHSRV_Request * ghsrv_sess_find(GHSRV_Session * s, uint64_t exchange) {
  return find(s, exchange);
}

void ghsrv_sess_note(GHSRV_Request * r, GHSRV_RequestOutcome outcome) {
  note(r, outcome);
}

void ghsrv_sess_note_cancel(GHSRV_Request * r, GHSRV_CancelCause cause,
    GHSRV_TimeoutKind timeout, GHSRV_RefusalCause refusal) {
  note_cancel(r, cause, timeout, refusal);
}

void ghsrv_sess_headed(GHSRV_Session * s, GHSRV_Request * r, unsigned status) {
  headed(s, r, status);
}

void ghsrv_sess_let_go(GHSRV_Session * s, GHSRV_Request * r) {
  let_go(s, r);
}

void ghsrv_sess_cancel(GHSRV_Session * s, GHSRV_Request * r) {
  cancel(s, r);
}
