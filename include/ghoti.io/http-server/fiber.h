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
 * Request calls made from a fiber, which parks until the call's outcome.
 *
 * The library creates no fiber and runs no scheduler. The application makes
 * the fiber (`ghoti.io/cutil/fiber.h`), typically in its handler, and hands
 * each call a ::GHSRV_FiberEnv naming who suspends and resumes it
 * (`GNIO_FiberScheduler`, `ghoti.io/net/fiber.h`) and the loop its thread
 * runs. gnio_fiber_scheduler_loop() makes a scheduler for a `cutil` loop;
 * ghsrv_request_loop() names the connection's.
 *
 * **One thread.** The fiber runs on the thread that runs the loop of its
 * environment. Completions are delivered there, so nothing is shared between
 * threads.
 *
 * **What every call does.** It makes the matching call of request.h or
 * websocket.h, parks the running fiber until that call's outcome is
 * reported, and returns it, with ::GHSRV_FIBER_READY in @p out_why. When
 * @p deadline_ms passes first it returns ::GHSRV_OK with
 * ::GHSRV_FIBER_DEADLINE; the call stays in flight and takes its course (for
 * the two reads, see each). A parked fiber is woken by the
 * request's cancellation, and a call on a canceled request answers
 * ::GHSRV_ERR_CANCELLED at once, without parking. The two reads first hand
 * over a delivery made before the cancel, which may be a WebSocket's `CLOSE`.
 *
 * Common to every call: ::GHSRV_ERR_UNSUPPORTED where
 * ::GHSRV_FIBER_SUPPORTED is 0, having done nothing but release content handed
 * over; ::GHSRV_ERR_INVALID off a fiber, or for a
 * NULL @p env, scheduler, scheduler function, @p request or @p out_why;
 * ::GHSRV_ERR_OOM. A scheduler's `park` that fails ends the wait with
 * ::GHSRV_ERR_CANCELLED (the loop is being destroyed), ::GHSRV_ERR_INVALID,
 * ::GHSRV_ERR_OOM or ::GHSRV_ERR_IO.
 *
 * **Nothing runs on the fiber's stack but the call.** A call made on a fiber
 * is posted to the connection's loop, never performed in place, so no
 * handler, hook or completion of the application is entered on a fiber that
 * is calling.
 *
 * **Refusing content.** A client that sent `Expect: 100-continue` is told to
 * send its content when the handler returns without a final response, or behind
 * the calls that are posted by then. So a fiber on the connection's loop
 * refuses the content by making the final response its first call to park, or
 * by posting it first; one that parks on anything else before that has let the
 * content come.
 *
 * **Stopping.** A server's stop does not wait for a fiber. At the drain
 * deadline every request is canceled, which wakes what is parked in these
 * calls and fires the cancel watches; the fiber is the application's to end.
 * The request it holds keeps the server from being destroyed. A fiber still
 * alive when the thread that runs it ends is never resumed, and its stack is
 * lost: create fibers on loops the application runs, or see that they end
 * before the drain does.
 */

#ifndef GHOTI_IO_GHSRV_FIBER_H
#define GHOTI_IO_GHSRV_FIBER_H

#include <ghoti.io/http-server/macros.h>

#include <ghoti.io/http-server/core.h>
#include <ghoti.io/http-server/request.h>
#include <ghoti.io/http-server/websocket.h>

#include <ghoti.io/cutil/fiber.h>
#include <ghoti.io/cutil/loop.h>
#include <ghoti.io/net/fiber.h>

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** @brief Whether this platform has fibers. */
#define GHSRV_FIBER_SUPPORTED GCU_FIBER_SUPPORTED

/** @brief No deadline. */
#define GHSRV_FIBER_NO_DEADLINE UINT64_MAX

/**
 * @brief The smallest stack a fiber that makes these calls needs for them,
 *        without what the application itself does on it.
 *
 * The calls only post work to the connection's loop and wait, so they use
 * little: about 1 KiB below the caller, measured on x86-64 with GCC at -O3.
 * The figure here is the smallest stack `cutil` gives a fiber, and the calls
 * also fit on it in an AddressSanitizer and UndefinedBehaviorSanitizer
 * build. What the application does on the fiber comes on top.
 */
#define GHSRV_FIBER_STACK_MIN ((size_t)16384)

/** @brief Who runs the fiber that is calling. */
typedef struct GHSRV_FiberEnv {
  /** Parks and wakes the fiber; borrowed, and copied by each call. */
  const GNIO_FiberScheduler * scheduler;
  /** The loop whose thread runs the fiber; NULL for the connection's. */
  GCU_Loop * loop;
} GHSRV_FiberEnv;

/** @brief Why a fiber call returned ::GHSRV_OK or an outcome. */
typedef enum GHSRV_FiberWake {
  GHSRV_FIBER_READY = 0,   ///< The result is the call's outcome.
  GHSRV_FIBER_DEADLINE,    ///< The deadline passed first.
  GHSRV_FIBER_WAKE_COUNT   ///< Number of values; not itself one.
} GHSRV_FiberWake;

/**
 * @brief The deadline @p ms milliseconds from now, on the monotonic clock of
 *        `net` (gnio_clock_monotonic_ms() of gnio_clock_system()).
 * @return ::GHSRV_FIBER_NO_DEADLINE when the sum does not fit.
 */
GHSRV_API uint64_t ghsrv_fiber_deadline_in(uint64_t ms);

/**
 * @brief ::ghsrv_request_respond, parking until its outcome.
 */
GHSRV_API GHSRV_Result ghsrv_fiber_respond(
    const GHSRV_FiberEnv * env, GHSRV_Request * request,
    const GHSRV_ResponseHead * head, int end, uint64_t deadline_ms,
    GHSRV_FiberWake * out_why);

/**
 * @brief ::ghsrv_request_write, parking until its outcome.
 */
GHSRV_API GHSRV_Result ghsrv_fiber_write(
    const GHSRV_FiberEnv * env, GHSRV_Request * request, const void * data,
    size_t len, int end, uint64_t deadline_ms, GHSRV_FiberWake * out_why);

/**
 * @brief ::ghsrv_request_finish, parking until its outcome.
 */
GHSRV_API GHSRV_Result ghsrv_fiber_finish(
    const GHSRV_FiberEnv * env, GHSRV_Request * request,
    const GHSRV_Field * trailers, size_t count, uint64_t deadline_ms,
    GHSRV_FiberWake * out_why);

/**
 * @brief ::ghsrv_request_abort, parking until its outcome.
 */
GHSRV_API GHSRV_Result ghsrv_fiber_abort(
    const GHSRV_FiberEnv * env, GHSRV_Request * request, uint64_t deadline_ms,
    GHSRV_FiberWake * out_why);

/**
 * @brief ::ghsrv_ws_send, parking until its outcome.
 */
GHSRV_API GHSRV_Result ghsrv_fiber_ws_send(
    const GHSRV_FiberEnv * env, GHSRV_Request * request, bool binary,
    const void * data, size_t len, bool end, uint64_t deadline_ms,
    GHSRV_FiberWake * out_why);

/**
 * @brief ::ghsrv_ws_ping, parking until its outcome.
 */
GHSRV_API GHSRV_Result ghsrv_fiber_ws_ping(
    const GHSRV_FiberEnv * env, GHSRV_Request * request, const void * data,
    size_t len, uint64_t deadline_ms, GHSRV_FiberWake * out_why);

/**
 * @brief ::ghsrv_ws_close, parking until its outcome.
 */
GHSRV_API GHSRV_Result ghsrv_fiber_ws_close(
    const GHSRV_FiberEnv * env, GHSRV_Request * request, uint16_t code,
    const void * reason, size_t reason_len, uint64_t deadline_ms,
    GHSRV_FiberWake * out_why);

/**
 * @brief ::ghsrv_request_request_client_auth, parking until its outcome.
 */
GHSRV_API GHSRV_Result ghsrv_fiber_request_client_auth(
    const GHSRV_FiberEnv * env, GHSRV_Request * request,
    GTLS_ClientAuthMode mode, uint64_t deadline_ms, GHSRV_FiberWake * out_why);

/**
 * @brief ::ghsrv_request_write_handover, parking until its outcome.
 *
 * The content is the library's from this call on, whatever it returns:
 * @p release is called exactly once for it, possibly after the call has
 * returned (a deadline), and at once when the call is refused. The one
 * exception is a NULL @p release, which is refused and takes nothing.
 */
GHSRV_API GHSRV_Result ghsrv_fiber_write_handover(
    const GHSRV_FiberEnv * env, GHSRV_Request * request, void * data,
    size_t len, int end, GHSRV_ReleaseFn release, void * release_user,
    uint64_t deadline_ms, GHSRV_FiberWake * out_why);

/**
 * @brief ::ghsrv_ws_send_handover, parking until its outcome. The content is
 * taken as by ::ghsrv_fiber_write_handover.
 */
GHSRV_API GHSRV_Result ghsrv_fiber_ws_send_handover(
    const GHSRV_FiberEnv * env, GHSRV_Request * request, bool binary,
    void * data, size_t len, bool end, GHSRV_ReleaseFn release,
    void * release_user, uint64_t deadline_ms, GHSRV_FiberWake * out_why);

/**
 * @brief Park until the deadline or the request's cancellation: the wait for
 * work that is not a call of this library.
 *
 * ::GHSRV_OK with ::GHSRV_FIBER_DEADLINE when the time passed;
 * ::GHSRV_ERR_CANCELLED when the request was canceled. A response that has
 * ended, or ends meanwhile, cannot be canceled, so only the deadline ends the
 * wait, and with ::GHSRV_FIBER_NO_DEADLINE that is ::GHSRV_ERR_INVALID. On a
 * WebSocket whose connection or stream is gone it is ::GHSRV_ERR_CANCELLED.
 * A read left at its deadline then hands over the `CLOSE`; with none left,
 * a fiber's read is ::GHSRV_ERR_CANCELLED too. Uses one of the
 * request's ::GHSRV_WATCH_MAX cancel watches while it parks
 * (::GHSRV_ERR_LIMIT when none is left).
 */
GHSRV_API GHSRV_Result ghsrv_fiber_sleep(
    const GHSRV_FiberEnv * env, GHSRV_Request * request, uint64_t deadline_ms,
    GHSRV_FiberWake * out_why);

/**
 * @brief ::ghsrv_request_read, parking until there is content or the end.
 *
 * On ::GHSRV_OK with ::GHSRV_FIBER_READY, @p out_data, @p out_len and
 * @p out_end are the delivery, valid until the next read; otherwise NULL, 0
 * and 0.
 *
 * A read that times out **stays the request's waiting read**, and nothing it
 * brings is lost: the next ::ghsrv_fiber_read with the same environment loop
 * takes it over. One with another loop is ::GHSRV_ERR_INVALID, as is one
 * while another fiber is parked in it, and ::ghsrv_request_read while its
 * delivery is waiting to be taken. Left waiting, it does not keep the request:
 * releasing the last reference lets go of it as if there were no read.
 */
GHSRV_API GHSRV_Result ghsrv_fiber_read(
    const GHSRV_FiberEnv * env, GHSRV_Request * request, uint64_t deadline_ms,
    const uint8_t ** out_data, size_t * out_len, int * out_end,
    GHSRV_FiberWake * out_why);

/**
 * @brief ::ghsrv_ws_accept, parking until the handshake's outcome.
 *
 * @p out_status, which may be NULL, is the status as ::GHSRV_WsAcceptFn
 * reports it, 0 where there is none.
 */
GHSRV_API GHSRV_Result ghsrv_fiber_ws_accept(
    const GHSRV_FiberEnv * env, GHSRV_Request * request,
    const GHSRV_WsOptions * options, uint64_t deadline_ms,
    unsigned * out_status, GHSRV_FiberWake * out_why);

/**
 * @brief ::ghsrv_ws_read, parking until a delivery.
 *
 * @p out_event is written on ::GHSRV_OK with ::GHSRV_FIBER_READY, its data
 * valid until the next read, and is zeroed otherwise. A timed-out read stays
 * the waiting read, as with ::ghsrv_fiber_read.
 *
 * What the fiber sends after a message and before it next parks goes ahead of
 * whatever the client sent next, a `Close` among it: nothing further is taken
 * from the client until then (see ::ghsrv_ws_read, whose reader has the same
 * place until it returns). ::ghsrv_fiber_ws_send parks, so of several sends
 * only the first has it; make all but the last with ::ghsrv_ws_send and no
 * completion for all of them to have it. A message a timed-out read brought
 * holds the client back until it is taken or the request is released.
 */
GHSRV_API GHSRV_Result ghsrv_fiber_ws_read(
    const GHSRV_FiberEnv * env, GHSRV_Request * request, uint64_t deadline_ms,
    GHSRV_WsEvent * out_event, GHSRV_FiberWake * out_why);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHSRV_FIBER_H
