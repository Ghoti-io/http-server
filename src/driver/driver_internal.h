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
 * The driver: one HTTP/1.1 connection's session run over a `net`
 * connection.
 *
 * A driver is the protocol `net` is given for an accepted connection. It
 * owns one session (session_internal.h), gives it the peer's bytes, the end
 * of the peer's stream and the time, and after every change it *flushes*:
 *
 * 1. the session's output is written into the connection, never more than
 *    the connection has room for, and exactly what the connection took is
 *    consumed;
 * 2. reading is paused or resumed as the session wants;
 * 3. the connection's deadline is set to the session's next one;
 * 4. the session's close state is followed: a connection that will write
 *    nothing more is closed in stages (`gnio_conn_close_staged`, with the
 *    lingering close's bounds) once its output is written, and one the
 *    session aborted is ended at once, which resets it.
 *
 * **Which HTTP, in the clear.** A listener that takes HTTP/2 without TLS
 * takes it from a client that begins with the connection preface (RFC 9113
 * section 3.3): the first octets are compared with its 24, and the first that
 * differs makes the connection HTTP/1.1's, given every octet again. Until
 * then an HTTP/1.1 session stands by with the first octet, so that its idle
 * and head timers run as they would.
 *
 * **Early data.** TLS early data reaches the driver before `on_open`, while
 * the handshake runs, so the first of it makes the session, and the
 * connection is in its *early window* until `on_open`. In the window the
 * driver writes nothing, sets no deadline and does not tick, and the time the
 * session is told stands still, so that no timer counts the handshake: the
 * session's clock is the connection's less the time spent so. `on_open` puts
 * the clock back to running, hands the held requests over and flushes.
 *
 * Everything runs on the connection's loop thread. The driver is owned by
 * its connection from the moment the connection takes it until `on_end`,
 * when it ends its session (canceling every request the library holds;
 * those the application holds stay valid) and frees itself; it is never
 * touched after that.
 */

#ifndef GHOTI_IO_GHSRV_SRC_DRIVER_DRIVER_INTERNAL_H
#define GHOTI_IO_GHSRV_SRC_DRIVER_DRIVER_INTERNAL_H

#include <ghoti.io/http-server/macros.h>
#include <ghoti.io/http-server/websocket.h>

#include <ghoti.io/http-server/allocator.h>
#include <ghoti.io/http-server/limits.h>
#include <ghoti.io/http-server/request.h>
#include <ghoti.io/http-server/timeouts.h>

#include <ghoti.io/cutil/atomic.h>
#include <ghoti.io/cutil/loop.h>
#include <ghoti.io/net/clock.h>
#include <ghoti.io/net/conn.h>
#include <ghoti.io/net/server.h>

#include "../forwarded/forwarded_internal.h"
#include "../observe/observe_internal.h"
#include "../session/session_internal.h"
#include "tls_info.h"

#include <ghoti.io/certificate/x509.h>

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** @brief What a driver asks of the server it belongs to. Every member may
 *         be NULL. */
typedef struct GHSRV_DriverHooks {
  /** When a stopping connection must have ended, on the driver's monotonic
   *  clock; read in `on_stop`. NULL means at once. */
  uint64_t (*drain_deadline)(void * user);
  /** The driver has been freed. */
  void (*ended)(void * user);
  void * user;
  /** Counts the requests not yet freed (see GHSRV_SessionConfig). */
  GCU_Atomic_Size * requests_live;
  /** Counts the library's own errors the driver met. */
  GCU_Atomic_Size * internal_errors;
  /** What the connection, its requests and their calls come to
   *  (observe/counts_internal.h). */
  GHSRV_ServerCounts * counts;
  /** WebSockets open now, and ever opened. */
  GCU_Atomic_Size * ws_open;
  GCU_Atomic_Size * ws_accepted;
  /** Whether the memory budget is pressed (see GHSRV_SessionConfig); NULL
   *  means never. Called with `user`. */
  int (*pressed)(void * user);
  /** The requests that arrived early and were held for the handshake, handed
   *  over before it, and answered 425. */
  GCU_Atomic_Size * early_deferred;
  GCU_Atomic_Size * early_run;
  GCU_Atomic_Size * early_refused;
  /** TLS connections whose offer of early data was accepted, and was not. */
  GCU_Atomic_Size * early_accepted;
  GCU_Atomic_Size * early_rejected;
  /** What the application asked to be told, and the numbers given out. */
  GHSRV_Observer * observer;
} GHSRV_DriverHooks;

/** @brief How a driver is made. */
typedef struct GHSRV_DriverConfig {
  const GHSRV_Limits * limits;     ///< Copied; NULL for the defaults.
  const GHSRV_Timeouts * timeouts; ///< Copied; NULL for the defaults.
  /** The driver, its session and requests; NULL for the default. */
  const GHSRV_Allocator * allocator;
  GCU_Loop * loop;                 ///< The connection's loop. Required.
  const GNIO_Clock * clock;        ///< The connection's clock. Required.
  void (*handler)(GHSRV_Request * request, void * user_data); ///< Required.
  void * handler_user;
  const char * scheme;             ///< Static; NULL for none.
  /** Who the connection is with; copied. NULL for a connection no listener
   *  made. */
  const GNIO_ConnInfo * info;
  /** The listener's record (server/listener.h), which outlives the driver;
   *  NULL for an HTTP/1.1 connection with no such settings. */
  const struct GHSRV_ListenerRecord * listener;
  GHSRV_DriverHooks hooks;
  /** The WebSocket registration (session_internal.h); NULL: none. */
  GHSRV_WsUpgradeFn ws_upgrade;
  GHSRV_WsOriginAllowedFn ws_origin_allowed;
  void * ws_user;
  /** What the application says of a request that arrived early
   *  (early/policy.h); NULL: nothing is safe. */
  GHSRV_EarlyClassifier early_classify;
  void * early_user;
} GHSRV_DriverConfig;

/** @brief A driver. */
typedef struct GHSRV_Driver {
  GHSRV_DriverConfig config;
  GHSRV_Limits limits;
  GHSRV_Timeouts timeouts;
  const GHSRV_Allocator * allocator;
  int has_addresses;
  GNIO_ConnInfo info;         ///< As accepted, when `has_addresses`.
  /** The socket peer is a proxy the listener lists. */
  int from_proxy;
  GCERT_X509 cert;            ///< The certificate served; a view.
  int has_cert;
  GHSRV_TlsRecord * tls;      ///< The connection's TLS; NULL in the clear.
  /** What the proxy said of the request in hand, and its memory. */
  GHSRV_Forwarded forwarded;
  GHSRV_ForwardedScratch scratch;
  /** A connection a protocol hook has: its handler and context. */
  GHSRV_ServedProtocol served; ///< What it was first given to.
  int timed_out;       ///< It ended inside `on_timeout`, for `timer`.
  GNIO_Timeout timer;
  GHSRV_ObservedConn * observed; ///< For its reports; NULL when none is asked for.
  int is_hook;
  GNIO_ConnHandler hook;
  void * hook_ctx;
  GNIO_Conn * conn;           ///< Set at `on_open`; NULL after `on_end`.
  GHSRV_Session * session;    ///< NULL until `on_open` and after `on_end`.
  int depth;                  ///< Driver calls on the stack.
  int ended;                  ///< `on_end` has run.
  int flushing;               ///< Inside a flush.
  int again;                  ///< Something changed during the flush.
  int staged;                 ///< The staged close was begun.
  int read_eof;               ///< The peer's end of stream was delivered.
  int sniffing;               ///< Not yet known to be HTTP/2 or HTTP/1.1.
  size_t prefaced;            ///< Octets so far that are the preface's.
  int stopping;               ///< The server's stop has reached this connection.
  uint64_t stop_deadline_ms;  ///< The drain deadline it was given.
  int early_window;           ///< Early data came; `on_open` has not.
  uint64_t window_start_ms;   ///< When it did, on the connection's clock.
  uint64_t frozen_ms;         ///< What the session's clock is behind it.
  int early_counted;          ///< The offer of early data has been counted.
  uint64_t ticks;             ///< Session ticks, for the tests.
} GHSRV_Driver;

/**
 * The time a driver tells its session: the connection's clock less what was
 * spent in early windows, and, in one, the window's start, so that no timer
 * of the session counts a handshake.
 */
static inline uint64_t ghsrv_driver_session_ms(
    uint64_t real, int in_window, uint64_t window_start, uint64_t frozen) {
  return (in_window ? window_start : real) - frozen;
}

/**
 * @brief Make a driver, and the callbacks to give the connection with it as
 *        their `ctx`.
 *
 * Nothing else is allocated until the connection starts (`on_open`), when
 * the session is made; a connection that never starts is let go with
 * ::ghsrv_driver_discard.
 *
 * @return ::GHSRV_OK; ::GHSRV_ERR_INVALID for a missing loop, clock or
 *         handler, or settings the session would refuse; ::GHSRV_ERR_OOM.
 */
GHSRV_Result ghsrv_driver_create(const GHSRV_DriverConfig * config,
    GNIO_ConnHandler * out_handler, GHSRV_Driver ** out_driver);

/**
 * @brief The result of a post-handshake question, from what `net` and `tls`
 *        answered: ::GHSRV_OK; ::GHSRV_ERR_UNSUPPORTED (the client cannot be
 *        asked); ::GHSRV_ERR_LIMIT (no room for one more now, the caller may
 *        ask again); ::GHSRV_ERR_CANCELLED (the connection is closed or
 *        failed); ::GHSRV_ERR_OOM; ::GHSRV_ERR_IO (anything else).
 */
GHSRV_Result ghsrv_driver_pha_result(GNIO_Result net, GTLS_Result tls);

/** @brief Free a driver whose connection never started. */
void ghsrv_driver_discard(GHSRV_Driver * driver);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHSRV_SRC_DRIVER_DRIVER_INTERNAL_H
