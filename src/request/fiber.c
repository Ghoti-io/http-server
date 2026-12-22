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
 * The fiber calls of fiber.h: each makes the call of request.h or websocket.h
 * with a completion that writes a record on the heap and wakes the fiber,
 * which then reads it. A completion never touches the fiber's stack, and both
 * run on the thread of the environment's loop, so the record needs no lock.
 *
 * Whoever is last frees the record: the fiber when the outcome is in hand,
 * the completion when the fiber has stopped waiting for it. The record of a
 * read stays on the request instead, until a later read takes it over.
 */

#include <ghoti.io/http-server/macros.h>

#include <ghoti.io/http-server/fiber.h>

#include "request_internal.h"
#include "../observe/counts_internal.h"

#include <ghoti.io/cutil/allocator.h>
#include <ghoti.io/net/clock.h>

#include <string.h>

uint64_t ghsrv_fiber_deadline_in(uint64_t ms) {
  const uint64_t now = gnio_clock_monotonic_ms(gnio_clock_system());
  return ms > GHSRV_FIBER_NO_DEADLINE - now ? GHSRV_FIBER_NO_DEADLINE
                                            : now + ms;
}

#if GHSRV_FIBER_SUPPORTED

// One wait, on the heap: the completion may outlive the call that made it.
struct GHSRV_FiberWait {
  GNIO_FiberPark park;
  GNIO_FiberScheduler scheduler;
  const GHSRV_Allocator * allocator;
  GCU_Loop * loop;
  uint64_t * deadlines; ///< Counts the calls whose deadline passed; or NULL.
  int done;      ///< The outcome is here.
  int parked;    ///< The fiber is in `park`.
  int woken;     ///< And has been woken from it.
  int abandoned; ///< No fiber waits for it.
  int kept;      ///< A read's: it stays on its request.
  GHSRV_Result result;
  unsigned status;
  const uint8_t * data;
  size_t len;
  int end;
  GHSRV_WsEvent event;
};

static void arrived(GHSRV_FiberWait * w, GHSRV_Result result) {
  w->done = 1;
  w->result = result;
  if (w->abandoned) {
    if (!w->kept) {
      gcu_allocator_free(w->allocator, w);
    }
    return;
  }
  if (w->parked && !w->woken) {
    w->woken = 1;
    w->scheduler.wake(w->scheduler.ctx, &w->park);
  }
}

static void on_done(
    GHSRV_Request * request, GHSRV_Result result, void * user_data) {
  (void)request;
  arrived((GHSRV_FiberWait *)user_data, result);
}

static void on_read(GHSRV_Request * request, GHSRV_Result result,
    const uint8_t * data, size_t len, int end, void * user_data) {
  (void)request;
  GHSRV_FiberWait * w = (GHSRV_FiberWait *)user_data;
  w->data = data;
  w->len = len;
  w->end = end;
  arrived(w, result);
}

static void on_accept(GHSRV_Request * request, GHSRV_Result result,
    unsigned status, void * user_data) {
  (void)request;
  GHSRV_FiberWait * w = (GHSRV_FiberWait *)user_data;
  w->status = status;
  arrived(w, result);
}

static void on_ws_read(GHSRV_Request * request, GHSRV_Result result,
    const GHSRV_WsEvent * event, void * user_data) {
  (void)request;
  GHSRV_FiberWait * w = (GHSRV_FiberWait *)user_data;
  if (result == GHSRV_OK && event != NULL) {
    w->event = *event;
  }
  arrived(w, result);
}

// The request was canceled, or its response ended, which nothing can cancel.
static void on_over(GHSRV_Request * request, void * user_data) {
  arrived((GHSRV_FiberWait *)user_data,
      ghsrv_request_watch_state(request) == GHSRV_WATCH_OVER
          ? GHSRV_ERR_INVALID
          : GHSRV_ERR_CANCELLED);
}

// The checks every call makes; sets *out_why.
static GHSRV_Result check(const GHSRV_FiberEnv * env,
    const GHSRV_Request * request, GHSRV_FiberWake * out_why) {
  if (out_why != NULL) {
    *out_why = GHSRV_FIBER_READY;
  }
  if (out_why == NULL || request == NULL || request->loop == NULL ||
      env == NULL || env->scheduler == NULL || env->scheduler->park == NULL ||
      env->scheduler->wake == NULL || gcu_fiber_current() == NULL) {
    return GHSRV_ERR_INVALID;
  }
  // Nothing on a canceled request parks: a fiber unwinds without its
  // scheduler having to run anything, and a stop never waits for it again.
  return ghsrv_request_is_canceled((GHSRV_Request *)request)
      ? GHSRV_ERR_CANCELLED
      : GHSRV_OK;
}

static GCU_Loop * env_loop(
    const GHSRV_FiberEnv * env, const GHSRV_Request * request) {
  return env->loop != NULL ? env->loop : request->loop;
}

static GHSRV_FiberWait * wait_new(
    const GHSRV_FiberEnv * env, GHSRV_Request * request) {
  GHSRV_FiberWait * w =
      gcu_allocator_calloc(request->allocator, 1, sizeof *w);
  if (w == NULL) {
    gcu_atomic_size_store(&request->memory_refused, 1);
    return NULL;
  }
  w->scheduler = *env->scheduler;
  w->allocator = request->allocator;
  w->loop = env_loop(env, request);
  w->deadlines =
      request->counts != NULL ? &request->counts->fiber_deadlines : NULL;
  return w;
}

static GHSRV_Result from_park(GNIO_Result r) {
  switch (r) {
  case GNIO_ERR_CANCELLED:
    return GHSRV_ERR_CANCELLED;
  case GNIO_ERR_INVALID:
    return GHSRV_ERR_INVALID;
  case GNIO_ERR_OOM:
    return GHSRV_ERR_OOM;
  default:
    return GHSRV_ERR_IO;
  }
}

// Parks until the outcome is in or the deadline passes. ::GHSRV_OK with
// `done` clear is the deadline.
static GHSRV_Result await(GHSRV_FiberWait * w, uint64_t deadline_ms,
    GHSRV_FiberWake * out_why) {
  while (!w->done) {
    uint64_t delay = GNIO_FIBER_NO_DEADLINE;
    if (deadline_ms != GHSRV_FIBER_NO_DEADLINE) {
      const uint64_t now = gnio_clock_monotonic_ms(gnio_clock_system());
      if (now >= deadline_ms) {
        *out_why = GHSRV_FIBER_DEADLINE;
        ghsrv_counts_add(w->deadlines, 1);
        return GHSRV_OK;
      }
      delay = deadline_ms - now;
    }
    w->parked = 1;
    w->woken = 0;
    const GNIO_Result parked =
        w->scheduler.park(w->scheduler.ctx, &w->park, delay);
    w->parked = 0;
    if (parked != GNIO_OK && !w->done) {
      return from_park(parked);
    }
  }
  return GHSRV_OK;
}

// What follows a call that was submitted with @p w as its completion's: the
// refusal it returned, or its outcome, or the deadline.
static GHSRV_Result settle(GHSRV_FiberWait * w, GHSRV_Result submitted,
    uint64_t deadline_ms, GHSRV_FiberWake * out_why) {
  if (submitted != GHSRV_OK) {
    gcu_allocator_free(w->allocator, w);
    return submitted;
  }
  GHSRV_Result result = await(w, deadline_ms, out_why);
  if (w->done) {
    result = w->result;
    gcu_allocator_free(w->allocator, w);
  } else {
    w->abandoned = 1; // the completion frees it
  }
  return result;
}

#define GHSRV_FIBER_BEGIN                                                      \
  GHSRV_Result checked = check(env, request, out_why);                         \
  if (checked != GHSRV_OK) {                                                   \
    return checked;                                                            \
  }                                                                            \
  GHSRV_FiberWait * w = wait_new(env, request);                                \
  if (w == NULL) {                                                             \
    return GHSRV_ERR_OOM;                                                      \
  }

#define GHSRV_FIBER_DONE {on_done, w, w->loop}

GHSRV_Result ghsrv_fiber_respond(
    const GHSRV_FiberEnv * env, GHSRV_Request * request,
    const GHSRV_ResponseHead * head, int end, uint64_t deadline_ms,
    GHSRV_FiberWake * out_why) {
  GHSRV_FIBER_BEGIN
  const GHSRV_Completion done = GHSRV_FIBER_DONE;
  return settle(w,
      ghsrv_request_respond(request, head, end, &done),
      deadline_ms, out_why);
}

GHSRV_Result ghsrv_fiber_write(
    const GHSRV_FiberEnv * env, GHSRV_Request * request, const void * data,
    size_t len, int end, uint64_t deadline_ms, GHSRV_FiberWake * out_why) {
  GHSRV_FIBER_BEGIN
  const GHSRV_Completion done = GHSRV_FIBER_DONE;
  return settle(w,
      ghsrv_request_write(request, data, len, end, &done),
      deadline_ms, out_why);
}

GHSRV_Result ghsrv_fiber_finish(
    const GHSRV_FiberEnv * env, GHSRV_Request * request,
    const GHSRV_Field * trailers, size_t count, uint64_t deadline_ms,
    GHSRV_FiberWake * out_why) {
  GHSRV_FIBER_BEGIN
  const GHSRV_Completion done = GHSRV_FIBER_DONE;
  return settle(w,
      ghsrv_request_finish(request, trailers, count, &done),
      deadline_ms, out_why);
}

GHSRV_Result ghsrv_fiber_abort(
    const GHSRV_FiberEnv * env, GHSRV_Request * request, uint64_t deadline_ms,
    GHSRV_FiberWake * out_why) {
  GHSRV_FIBER_BEGIN
  const GHSRV_Completion done = GHSRV_FIBER_DONE;
  return settle(w,
      ghsrv_request_abort(request, &done),
      deadline_ms, out_why);
}

GHSRV_Result ghsrv_fiber_ws_send(
    const GHSRV_FiberEnv * env, GHSRV_Request * request, bool binary,
    const void * data, size_t len, bool end, uint64_t deadline_ms,
    GHSRV_FiberWake * out_why) {
  GHSRV_FIBER_BEGIN
  const GHSRV_Completion done = GHSRV_FIBER_DONE;
  return settle(w,
      ghsrv_ws_send(request, binary, data, len, end, &done),
      deadline_ms, out_why);
}

GHSRV_Result ghsrv_fiber_ws_ping(
    const GHSRV_FiberEnv * env, GHSRV_Request * request, const void * data,
    size_t len, uint64_t deadline_ms, GHSRV_FiberWake * out_why) {
  GHSRV_FIBER_BEGIN
  const GHSRV_Completion done = GHSRV_FIBER_DONE;
  return settle(w,
      ghsrv_ws_ping(request, data, len, &done),
      deadline_ms, out_why);
}

GHSRV_Result ghsrv_fiber_ws_close(
    const GHSRV_FiberEnv * env, GHSRV_Request * request, uint16_t code,
    const void * reason, size_t reason_len, uint64_t deadline_ms,
    GHSRV_FiberWake * out_why) {
  GHSRV_FIBER_BEGIN
  const GHSRV_Completion done = GHSRV_FIBER_DONE;
  return settle(w,
      ghsrv_ws_close(request, code, reason, reason_len, &done),
      deadline_ms, out_why);
}

GHSRV_Result ghsrv_fiber_request_client_auth(
    const GHSRV_FiberEnv * env, GHSRV_Request * request,
    GTLS_ClientAuthMode mode, uint64_t deadline_ms, GHSRV_FiberWake * out_why) {
  GHSRV_FIBER_BEGIN
  const GHSRV_Completion done = GHSRV_FIBER_DONE;
  return settle(w,
      ghsrv_request_request_client_auth(request, mode, &done),
      deadline_ms, out_why);
}

GHSRV_Result ghsrv_fiber_write_handover(
    const GHSRV_FiberEnv * env, GHSRV_Request * request, void * data,
    size_t len, int end, GHSRV_ReleaseFn release, void * release_user,
    uint64_t deadline_ms, GHSRV_FiberWake * out_why) {
  if (release == NULL) {
    return GHSRV_ERR_INVALID;
  }
  GHSRV_Result result = check(env, request, out_why);
  GHSRV_FiberWait * w = NULL;
  if (result == GHSRV_OK) {
    w = wait_new(env, request);
    result = w == NULL ? GHSRV_ERR_OOM : GHSRV_OK;
  }
  if (result == GHSRV_OK) {
    const GHSRV_Completion done = GHSRV_FIBER_DONE;
    result = ghsrv_request_write_handover(
        request, data, len, end, release, release_user, &done);
    if (result == GHSRV_OK) {
      // The library releases the content when it is done with it.
      return settle(w, result, deadline_ms, out_why);
    }
    gcu_allocator_free(w->allocator, w);
  }
  release(data, release_user);
  return result;
}

GHSRV_Result ghsrv_fiber_ws_send_handover(
    const GHSRV_FiberEnv * env, GHSRV_Request * request, bool binary,
    void * data, size_t len, bool end, GHSRV_ReleaseFn release,
    void * release_user, uint64_t deadline_ms, GHSRV_FiberWake * out_why) {
  if (release == NULL) {
    return GHSRV_ERR_INVALID;
  }
  GHSRV_Result result = check(env, request, out_why);
  GHSRV_FiberWait * w = NULL;
  if (result == GHSRV_OK) {
    w = wait_new(env, request);
    result = w == NULL ? GHSRV_ERR_OOM : GHSRV_OK;
  }
  if (result == GHSRV_OK) {
    const GHSRV_Completion done = GHSRV_FIBER_DONE;
    result = ghsrv_ws_send_handover(
        request, binary, data, len, end, release, release_user, &done);
    if (result == GHSRV_OK) {
      // The library releases the content when it is done with it.
      return settle(w, result, deadline_ms, out_why);
    }
    gcu_allocator_free(w->allocator, w);
  }
  release(data, release_user);
  return result;
}

GHSRV_Result ghsrv_fiber_sleep(
    const GHSRV_FiberEnv * env, GHSRV_Request * request, uint64_t deadline_ms,
    GHSRV_FiberWake * out_why) {
  GHSRV_FIBER_BEGIN
  if (ghsrv_request_watch_state(request) == GHSRV_WATCH_CANCELED) {
    // A WebSocket whose carrier is gone, kept for its end to be read.
    gcu_allocator_free(w->allocator, w);
    return GHSRV_ERR_CANCELLED;
  }
  GHSRV_Watch watch = 0;
  // With no deadline the response's end has to be heard of too, or nothing
  // would ever wake the fiber.
  GHSRV_Result result = ghsrv_request_watch_own(request,
      deadline_ms == GHSRV_FIBER_NO_DEADLINE, on_over, w, w->loop, &watch);
  if (result == GHSRV_ERR_INVALID && deadline_ms != GHSRV_FIBER_NO_DEADLINE) {
    result = GHSRV_OK; // the response has ended: only the time ends this
  }
  if (result != GHSRV_OK) {
    gcu_allocator_free(w->allocator, w);
    return result;
  }
  result = await(w, deadline_ms, out_why);
  if (w->done) {
    result = w->result;
  } else if (watch != 0) {
    // The watch runs on this thread, so it has not started, and after this it
    // will not; it may already be gone, with the response that ended.
    (void)ghsrv_request_unwatch(request, watch);
  }
  gcu_allocator_free(w->allocator, w);
  return result;
}

// ---- The two reads ---------------------------------------------------------------

// The record of the request's waiting read: the one a timed-out read left, or
// a new one, submitted. On a request already @p canceled only a delivery made
// before that is waited for.
static GHSRV_Result read_wait(const GHSRV_FiberEnv * env,
    GHSRV_Request * request, int canceled, int is_ws, uint64_t deadline_ms,
    GHSRV_FiberWake * out_why, GHSRV_FiberWait * out) {
  GHSRV_FiberWait ** slot =
      is_ws ? &request->fiber_ws_read : &request->fiber_read;
  const size_t bit = is_ws ? GHSRV_REF_FIBER_WS_READ : GHSRV_REF_FIBER_READ;
  (void)GCU_MUTEX_LOCK(request->lock);
  GHSRV_FiberWait * w = *slot;
  if (canceled && (w == NULL || w->loop != env_loop(env, request) ||
          !w->abandoned || (request->fiber_coming & bit) == 0)) {
    (void)GCU_MUTEX_UNLOCK(request->lock);
    return GHSRV_ERR_CANCELLED;
  }
  if (w != NULL) {
    // Left by a timed-out read, unless a fiber is parked in it.
    if (w->loop != env_loop(env, request) || !w->abandoned) {
      (void)GCU_MUTEX_UNLOCK(request->lock);
      return GHSRV_ERR_INVALID;
    }
    w->abandoned = 0;
    w->scheduler = *env->scheduler;
    (void)GCU_MUTEX_UNLOCK(request->lock);
  } else {
    w = wait_new(env, request);
    if (w == NULL) {
      (void)GCU_MUTEX_UNLOCK(request->lock);
      return GHSRV_ERR_OOM;
    }
    w->kept = 1;
    // Taken before the read is made, so that two fibers cannot both take it.
    *slot = w;
    (void)GCU_MUTEX_UNLOCK(request->lock);
    const GHSRV_Result submitted = is_ws
        ? ghsrv_request_ws_read_submit(request, on_ws_read, w, w->loop)
        : ghsrv_request_read_submit(request, on_read, w, w->loop);
    if (submitted != GHSRV_OK) {
      (void)GCU_MUTEX_LOCK(request->lock);
      *slot = NULL;
      (void)GCU_MUTEX_UNLOCK(request->lock);
      gcu_allocator_free(w->allocator, w);
      return submitted;
    }
  }
  GHSRV_Result result = await(w, deadline_ms, out_why);
  if (!w->done) {
    w->abandoned = 1; // it stays for the next read
    return result;
  }
  *out = *w;
  (void)GCU_MUTEX_LOCK(request->lock);
  *slot = NULL;
  (void)GCU_MUTEX_UNLOCK(request->lock);
  gcu_allocator_free(w->allocator, w);
  if (is_ws) {
    ghsrv_request_ws_message_taken(request, out->loop);
  }
  return out->result;
}

GHSRV_Result ghsrv_fiber_read(
    const GHSRV_FiberEnv * env, GHSRV_Request * request, uint64_t deadline_ms,
    const uint8_t ** out_data, size_t * out_len, int * out_end,
    GHSRV_FiberWake * out_why) {
  if (out_data == NULL || out_len == NULL || out_end == NULL) {
    return GHSRV_ERR_INVALID;
  }
  *out_data = NULL;
  *out_len = 0;
  *out_end = 0;
  GHSRV_Result result = check(env, request, out_why);
  if (result != GHSRV_OK && result != GHSRV_ERR_CANCELLED) {
    return result;
  }
  GHSRV_FiberWait got;
  memset(&got, 0, sizeof got);
  result = read_wait(env, request, result == GHSRV_ERR_CANCELLED, 0,
      deadline_ms, out_why, &got);
  if (result == GHSRV_OK && got.done) {
    *out_data = got.data;
    *out_len = got.len;
    *out_end = got.end;
  }
  return result;
}

GHSRV_Result ghsrv_fiber_ws_read(
    const GHSRV_FiberEnv * env, GHSRV_Request * request, uint64_t deadline_ms,
    GHSRV_WsEvent * out_event, GHSRV_FiberWake * out_why) {
  if (out_event == NULL) {
    return GHSRV_ERR_INVALID;
  }
  memset(out_event, 0, sizeof *out_event);
  GHSRV_Result result = check(env, request, out_why);
  if (result != GHSRV_OK && result != GHSRV_ERR_CANCELLED) {
    return result;
  }
  GHSRV_FiberWait got;
  memset(&got, 0, sizeof got);
  result = read_wait(env, request, result == GHSRV_ERR_CANCELLED, 1,
      deadline_ms, out_why, &got);
  if (result == GHSRV_OK && got.done) {
    *out_event = got.event;
  }
  return result;
}

GHSRV_Result ghsrv_fiber_ws_accept(
    const GHSRV_FiberEnv * env, GHSRV_Request * request,
    const GHSRV_WsOptions * options, uint64_t deadline_ms,
    unsigned * out_status, GHSRV_FiberWake * out_why) {
  if (out_status != NULL) {
    *out_status = 0;
  }
  GHSRV_FIBER_BEGIN
  GHSRV_Result result =
      ghsrv_ws_accept(request, options, on_accept, w, w->loop);
  if (result != GHSRV_OK) {
    gcu_allocator_free(w->allocator, w);
    return result;
  }
  result = await(w, deadline_ms, out_why);
  if (!w->done) {
    w->abandoned = 1;
    return result;
  }
  result = w->result;
  if (out_status != NULL) {
    *out_status = w->status;
  }
  gcu_allocator_free(w->allocator, w);
  return result;
}

#else // !GHSRV_FIBER_SUPPORTED

GHSRV_Result ghsrv_fiber_respond(
    const GHSRV_FiberEnv * env, GHSRV_Request * request,
    const GHSRV_ResponseHead * head, int end, uint64_t deadline_ms,
    GHSRV_FiberWake * out_why) {
  (void)env;
  (void)request;
  (void)head;
  (void)end;
  (void)deadline_ms;
  (void)out_why;
  return GHSRV_ERR_UNSUPPORTED;
}

GHSRV_Result ghsrv_fiber_write(
    const GHSRV_FiberEnv * env, GHSRV_Request * request, const void * data,
    size_t len, int end, uint64_t deadline_ms, GHSRV_FiberWake * out_why) {
  (void)env;
  (void)request;
  (void)data;
  (void)len;
  (void)end;
  (void)deadline_ms;
  (void)out_why;
  return GHSRV_ERR_UNSUPPORTED;
}

GHSRV_Result ghsrv_fiber_finish(
    const GHSRV_FiberEnv * env, GHSRV_Request * request,
    const GHSRV_Field * trailers, size_t count, uint64_t deadline_ms,
    GHSRV_FiberWake * out_why) {
  (void)env;
  (void)request;
  (void)trailers;
  (void)count;
  (void)deadline_ms;
  (void)out_why;
  return GHSRV_ERR_UNSUPPORTED;
}

GHSRV_Result ghsrv_fiber_abort(
    const GHSRV_FiberEnv * env, GHSRV_Request * request, uint64_t deadline_ms,
    GHSRV_FiberWake * out_why) {
  (void)env;
  (void)request;
  (void)deadline_ms;
  (void)out_why;
  return GHSRV_ERR_UNSUPPORTED;
}

GHSRV_Result ghsrv_fiber_ws_send(
    const GHSRV_FiberEnv * env, GHSRV_Request * request, bool binary,
    const void * data, size_t len, bool end, uint64_t deadline_ms,
    GHSRV_FiberWake * out_why) {
  (void)env;
  (void)request;
  (void)binary;
  (void)data;
  (void)len;
  (void)end;
  (void)deadline_ms;
  (void)out_why;
  return GHSRV_ERR_UNSUPPORTED;
}

GHSRV_Result ghsrv_fiber_ws_ping(
    const GHSRV_FiberEnv * env, GHSRV_Request * request, const void * data,
    size_t len, uint64_t deadline_ms, GHSRV_FiberWake * out_why) {
  (void)env;
  (void)request;
  (void)data;
  (void)len;
  (void)deadline_ms;
  (void)out_why;
  return GHSRV_ERR_UNSUPPORTED;
}

GHSRV_Result ghsrv_fiber_ws_close(
    const GHSRV_FiberEnv * env, GHSRV_Request * request, uint16_t code,
    const void * reason, size_t reason_len, uint64_t deadline_ms,
    GHSRV_FiberWake * out_why) {
  (void)env;
  (void)request;
  (void)code;
  (void)reason;
  (void)reason_len;
  (void)deadline_ms;
  (void)out_why;
  return GHSRV_ERR_UNSUPPORTED;
}

GHSRV_Result ghsrv_fiber_request_client_auth(
    const GHSRV_FiberEnv * env, GHSRV_Request * request,
    GTLS_ClientAuthMode mode, uint64_t deadline_ms, GHSRV_FiberWake * out_why) {
  (void)env;
  (void)request;
  (void)mode;
  (void)deadline_ms;
  (void)out_why;
  return GHSRV_ERR_UNSUPPORTED;
}

GHSRV_Result ghsrv_fiber_write_handover(
    const GHSRV_FiberEnv * env, GHSRV_Request * request, void * data,
    size_t len, int end, GHSRV_ReleaseFn release, void * release_user,
    uint64_t deadline_ms, GHSRV_FiberWake * out_why) {
  (void)env;
  (void)request;
  (void)len;
  (void)end;
  (void)deadline_ms;
  (void)out_why;
  // The content is the library's from the call on, as everywhere.
  if (release != NULL) {
    release(data, release_user);
  }
  return GHSRV_ERR_UNSUPPORTED;
}

GHSRV_Result ghsrv_fiber_ws_send_handover(
    const GHSRV_FiberEnv * env, GHSRV_Request * request, bool binary,
    void * data, size_t len, bool end, GHSRV_ReleaseFn release,
    void * release_user, uint64_t deadline_ms, GHSRV_FiberWake * out_why) {
  (void)env;
  (void)request;
  (void)binary;
  (void)len;
  (void)end;
  (void)deadline_ms;
  (void)out_why;
  // The content is the library's from the call on, as everywhere.
  if (release != NULL) {
    release(data, release_user);
  }
  return GHSRV_ERR_UNSUPPORTED;
}

GHSRV_Result ghsrv_fiber_sleep(
    const GHSRV_FiberEnv * env, GHSRV_Request * request, uint64_t deadline_ms,
    GHSRV_FiberWake * out_why) {
  (void)env;
  (void)request;
  (void)deadline_ms;
  (void)out_why;
  return GHSRV_ERR_UNSUPPORTED;
}

GHSRV_Result ghsrv_fiber_read(
    const GHSRV_FiberEnv * env, GHSRV_Request * request, uint64_t deadline_ms,
    const uint8_t ** out_data, size_t * out_len, int * out_end,
    GHSRV_FiberWake * out_why) {
  (void)env;
  (void)request;
  (void)deadline_ms;
  (void)out_data;
  (void)out_len;
  (void)out_end;
  (void)out_why;
  return GHSRV_ERR_UNSUPPORTED;
}

GHSRV_Result ghsrv_fiber_ws_read(
    const GHSRV_FiberEnv * env, GHSRV_Request * request, uint64_t deadline_ms,
    GHSRV_WsEvent * out_event, GHSRV_FiberWake * out_why) {
  (void)env;
  (void)request;
  (void)deadline_ms;
  (void)out_event;
  (void)out_why;
  return GHSRV_ERR_UNSUPPORTED;
}

GHSRV_Result ghsrv_fiber_ws_accept(
    const GHSRV_FiberEnv * env, GHSRV_Request * request,
    const GHSRV_WsOptions * options, uint64_t deadline_ms,
    unsigned * out_status, GHSRV_FiberWake * out_why) {
  (void)env;
  (void)request;
  (void)options;
  (void)deadline_ms;
  (void)out_status;
  (void)out_why;
  return GHSRV_ERR_UNSUPPORTED;
}

#endif
