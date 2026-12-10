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
 * @file server.h
 *
 * The server: HTTP/1.1 over the listeners, connections and memory budget of
 * a `net` server.
 *
 * **What it is.** A ::GHSRV_Server owns a `net` server. Its listeners take
 * each connection they accept as HTTP/1.1, and every request on it is handed
 * to the server's handler on the connection's loop thread. Everything a
 * connection or a request holds is allocated from the `net` server's budget,
 * so one limit bounds the memory of the whole server.
 *
 * **Threads.** The server runs on cutil event loops: ones the application
 * attaches (::ghsrv_server_attach_loop, each on its own loop's thread), or
 * ones the server runs on threads of its own (::ghsrv_server_run_threads,
 * waited for with ::ghsrv_server_join). A connection stays on the loop it
 * was handed to, and its handler runs there; the request calls of
 * `request.h` may be made from any thread.
 *
 * **Stopping.** ::ghsrv_server_stop closes the listeners and drains: an idle
 * connection is closed at once, a connection with an exchange under way is
 * answered with `Connection: close` (RFC 9112 section 9.6), and at the drain
 * deadline what is left is canceled and closed. Stopping is never refused.
 *
 * **Destroying.** ::ghsrv_server_destroy frees the server only once it holds
 * nothing: no connection, no request the application still holds, no
 * listener, loop or thread of the `net` server. Otherwise it is refused, and
 * says how many things are still held. A request the application keeps after
 * its connection has ended still counts, because its memory is charged to
 * the server's budget.
 */

#ifndef GHOTI_IO_GHSRV_SERVER_H
#define GHOTI_IO_GHSRV_SERVER_H

#include <ghoti.io/http-server/macros.h>

#include <ghoti.io/http-server/allocator.h>
#include <ghoti.io/http-server/core.h>
#include <ghoti.io/http-server/limits.h>
#include <ghoti.io/http-server/request.h>
#include <ghoti.io/http-server/timeouts.h>

#include <ghoti.io/cutil/loop.h>
#include <ghoti.io/cutil/socket.h>
#include <ghoti.io/net/core.h>
#include <ghoti.io/net/server.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** @brief The server. */
typedef struct GHSRV_Server GHSRV_Server;

/**
 * @brief The application's handler: called on the connection's loop thread
 *        with each request, holding one reference, which is the handler's
 *        to release (`request.h`).
 */
typedef void (*GHSRV_Handler)(GHSRV_Request * request, void * user_data);

/** @brief How a server is made. */
typedef struct GHSRV_ServerConfig {
  /** The HTTP caps (::ghsrv_limits_default). */
  GHSRV_Limits limits;
  /** The HTTP timeouts (::ghsrv_timeouts_default). */
  GHSRV_Timeouts timeouts;
  /**
   * The `net` server's limits: connections in all and per address, the
   * buffers each connection holds, and the memory budget with the share of
   * it at which new work is refused (gnio_limits_default()).
   */
  GNIO_Limits net_limits;
  /** The `net` server's timeouts (gnio_timeouts_default()). */
  GNIO_Timeouts net_timeouts;
  /** Called with each request; required. */
  GHSRV_Handler handler;
  /** Passed to the handler. */
  void * handler_user;
  /**
   * The allocator the budget forwards to; NULL for
   * ::ghsrv_allocator_default. It must be safe to use from every loop's
   * thread.
   */
  const GHSRV_Allocator * allocator;
} GHSRV_ServerConfig;

/** @brief The server's counts. */
typedef struct GHSRV_ServerStats {
  /** The `net` server's own counts: connections, refusals, accepts. */
  GNIO_ServerStats net;
  /** HTTP connections open now. */
  uint64_t connections;
  /**
   * Requests not yet freed: held by the application, or by the library
   * while their responses are written.
   */
  uint64_t requests;
  /**
   * Errors of this library's own, each answered as such (500, or the
   * connection closed): a nonzero count is a defect to report.
   */
  uint64_t internal_errors;
} GHSRV_ServerStats;

/**
 * @brief Set every field of @p config to its default: the defaults of
 *        ::ghsrv_limits_default, ::ghsrv_timeouts_default,
 *        gnio_limits_default() and gnio_timeouts_default(), no handler, and
 *        the default allocator.
 *
 * @param config The struct to fill; NULL does nothing.
 */
GHSRV_API void ghsrv_server_config_default(GHSRV_ServerConfig * config);

/**
 * @brief Make a server.
 *
 * @param config The configuration, copied.
 * @param out_server Receives the server.
 * @return ::GHSRV_OK; ::GHSRV_ERR_INVALID for a NULL argument, no handler,
 *         limits or timeouts that ::ghsrv_limits_validate or
 *         ::ghsrv_timeouts_validate refuses, or `net` limits that `net`
 *         refuses; ::GHSRV_ERR_OOM.
 */
GHSRV_API GHSRV_Result ghsrv_server_create(
    const GHSRV_ServerConfig * config, GHSRV_Server ** out_server);

/**
 * @brief Attach a loop that the application runs: the server hands it
 *        connections, and the first loop attached also accepts. On the
 *        loop's thread, which must go on running it until the server has
 *        stopped (gnio_server_attach_loop()).
 *
 * @param server The server.
 * @param loop The loop.
 * @param out_loop Receives the `net` server's handle for it, for
 *        gnio_server_detach_loop(); may be NULL.
 * @return ::GHSRV_OK; ::GHSRV_ERR_INVALID for NULL or a call from another
 *         thread than the loop's; ::GHSRV_ERR_REFUSED once the server is
 *         stopping; ::GHSRV_ERR_OOM.
 */
GHSRV_API GHSRV_Result ghsrv_server_attach_loop(GHSRV_Server * server,
    GCU_Loop * loop, GNIO_Loop ** out_loop);

/**
 * @brief Run @p count loops on threads of the server's own, until a stop
 *        has drained them (gnio_server_run_threads()).
 *
 * @param server The server.
 * @param count How many; at least 1.
 * @return ::GHSRV_OK; ::GHSRV_ERR_INVALID; ::GHSRV_ERR_REFUSED once the
 *         server is stopping; ::GHSRV_ERR_OOM; ::GHSRV_ERR_IO when a thread
 *         could not be started (those started keep running: stop and join).
 */
GHSRV_API GHSRV_Result ghsrv_server_run_threads(GHSRV_Server * server,
    size_t count);

/**
 * @brief Wait for the server's own threads, which finish once a stop has
 *        drained their loops. Not from one of those threads.
 *
 * @param server The server.
 * @return ::GHSRV_OK; ::GHSRV_ERR_INVALID for NULL.
 */
GHSRV_API GHSRV_Result ghsrv_server_join(GHSRV_Server * server);

/**
 * @brief Listen on @p address for HTTP/1.1. Callable from any thread, once a
 *        loop is attached.
 *
 * @param server The server.
 * @param address Where; port 0 lets the system choose
 *        (gnio_listener_address() reports it).
 * @param config How to accept (the name, the backlog, dual stack, the PROXY
 *        protocol and its sources, the trusted forwarding proxies); NULL for
 *        `net`'s defaults, which are every field's zero. Its `on_accept` and `ctx` must be NULL: the
 *        server sets them.
 * @param out_listener Receives the listener; may be NULL.
 * @return ::GHSRV_OK; ::GHSRV_ERR_INVALID for NULL, an `on_accept`, no loop
 *         attached, or a listener configuration `net` refuses;
 *         ::GHSRV_ERR_REFUSED once the server is stopping; ::GHSRV_ERR_IO
 *         when the system refused (an address in use, say);
 *         ::GHSRV_ERR_OOM.
 */
GHSRV_API GHSRV_Result ghsrv_server_listen(GHSRV_Server * server,
    const GCU_Socket_Address * address, const GNIO_ListenerConfig * config,
    GNIO_Listener ** out_listener);

/**
 * @brief Accept HTTP/1.1 on a listening socket this process did not create
 *        (one inherited from a parent or a service manager), as
 *        gnio_server_adopt_listener() takes it.
 *
 * @param server The server.
 * @param native The socket; the server's on success, still the caller's,
 *        open and unchanged, on any failure.
 * @param family ::GCU_SOCKET_IPV4 or ::GCU_SOCKET_IPV6, the family it must
 *        be; 0 takes either.
 * @param config As for ::ghsrv_server_listen.
 * @param out_listener Receives the listener; may be NULL.
 * @return As ::ghsrv_server_listen, with ::GHSRV_ERR_INVALID also for a
 *         handle that is not a listening stream socket of @p family, and
 *         ::GHSRV_ERR_UNSUPPORTED for one cutil cannot represent.
 */
GHSRV_API GHSRV_Result ghsrv_server_adopt_listener(GHSRV_Server * server,
    GCU_Socket_Native native, GCU_Socket_Family family,
    const GNIO_ListenerConfig * config, GNIO_Listener ** out_listener);

/**
 * @brief Stop: close the listeners and drain the connections.
 *
 * Every connection is told at once. One between requests is closed; one with
 * an exchange under way finishes it, answered with `Connection: close`, and
 * reads no further request. At @p drain_ms from now every exchange still
 * under way is canceled (its handler's calls report ::GHSRV_ERR_CANCELLED)
 * and its connection closed abortively. A closing connection's lingering
 * close (`linger_ms`) may run past that deadline; `net` ends anything still
 * open at the drain deadline plus `linger_ms`. Callable from any thread,
 * once; a second call changes nothing, and the first call's deadline stands.
 *
 * @param server The server.
 * @param drain_ms How long exchanges under way have to finish.
 * @return ::GHSRV_OK; ::GHSRV_ERR_INVALID for NULL.
 */
GHSRV_API GHSRV_Result ghsrv_server_stop(GHSRV_Server * server,
    uint64_t drain_ms);

/**
 * @brief Destroy a server that holds nothing.
 *
 * @param server The server; NULL does nothing.
 * @param out_outstanding Receives, when refused, how many things it still
 *        holds: connections, requests not yet freed (one the application
 *        holds after its connection has ended included), and what the `net`
 *        server holds (gnio_server_outstanding()). May be NULL.
 * @return ::GHSRV_OK, freed; ::GHSRV_ERR_REFUSED while it holds anything
 *         (stop it, let its loops drain, release every request, detach the
 *         loops the application attached and join the server's threads);
 *         ::GHSRV_ERR_INTERNAL when memory of the server's budget is still
 *         held although nothing is counted, a defect of this library, after
 *         which the server must not be used or destroyed again.
 */
GHSRV_API GHSRV_Result ghsrv_server_destroy(GHSRV_Server * server,
    size_t * out_outstanding);

/**
 * @brief Read the server's counts. Callable from any thread; each count is
 *        a snapshot.
 *
 * @param server The server.
 * @param out Receives them.
 * @return ::GHSRV_OK; ::GHSRV_ERR_INVALID for NULL.
 */
GHSRV_API GHSRV_Result ghsrv_server_stats(GHSRV_Server * server,
    GHSRV_ServerStats * out);

/**
 * @brief The `net` server underneath, for what this interface does not
 *        wrap: gnio_server_set_limits(), gnio_server_budget(),
 *        gnio_server_detach_loop(). It is the server's: never destroy or
 *        stop it directly (::ghsrv_server_stop), and a listener made on it
 *        directly does not speak HTTP.
 *
 * @param server The server.
 * @return The `net` server; NULL for NULL.
 */
GHSRV_API GNIO_Server * ghsrv_server_net(GHSRV_Server * server);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHSRV_SERVER_H
