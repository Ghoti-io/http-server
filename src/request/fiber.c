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
 * The fiber calls of fiber.h: each makes the call of request.h
 * with a completion that writes a record on the heap and wakes the fiber,
 * which then reads it. A completion never touches the fiber's stack, and both
 * run on the thread of the environment's loop, so the record needs no lock.
 *
 * Whoever is last frees the record: the fiber when the outcome is in hand,
 * the completion when the fiber has stopped waiting for it.
 */

#include <ghoti.io/http-server/macros.h>

#include <ghoti.io/http-server/fiber.h>

#include "request_internal.h"

#include <ghoti.io/cutil/allocator.h>
#include <ghoti.io/net/clock.h>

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
  int done;      ///< The outcome is here.
  int parked;    ///< The fiber is in `park`.
  int woken;     ///< And has been woken from it.
  int abandoned; ///< No fiber waits for it.
  GHSRV_Result result;
};

static void arrived(GHSRV_FiberWait * w, GHSRV_Result result) {
  w->done = 1;
  w->result = result;
  if (w->abandoned) {
    gcu_allocator_free(w->allocator, w);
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

static void on_cancel(GHSRV_Request * request, void * user_data) {
  (void)request;
  arrived((GHSRV_FiberWait *)user_data, GHSRV_ERR_CANCELLED);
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
  w->loop = env->loop;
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

GHSRV_Result ghsrv_fiber_sleep(
    const GHSRV_FiberEnv * env, GHSRV_Request * request, uint64_t deadline_ms,
    GHSRV_FiberWake * out_why) {
  GHSRV_FIBER_BEGIN
  GHSRV_Watch watch = 0;
  GHSRV_Result result = ghsrv_request_watch_cancel(
      request, on_cancel, w, w->loop, &watch);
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

GHSRV_Result ghsrv_fiber_sleep(
    const GHSRV_FiberEnv * env, GHSRV_Request * request, uint64_t deadline_ms,
    GHSRV_FiberWake * out_why) {
  (void)env;
  (void)request;
  (void)deadline_ms;
  (void)out_why;
  return GHSRV_ERR_UNSUPPORTED;
}

#endif
