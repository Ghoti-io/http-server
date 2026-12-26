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
 * The server: HTTP/1.1, HTTP/2 and WebSocket, in the clear or over TLS, on
 * the listeners, connections and memory budget of a `net` server.
 *
 * **What it is.** A ::GHSRV_Server owns a `net` server. Its listeners take
 * each connection they accept as HTTP/1.1 or HTTP/2, as the listener's
 * protocols and, over TLS, ALPN decide (cleartext HTTP/2 is by prior
 * knowledge), and every request on it is handed to the server's handler on
 * the connection's loop thread; a WebSocket handshake goes to the server's
 * WebSocket handler instead, when it has one (`websocket.h`). Everything a
 * connection or a request holds is allocated from the `net` server's budget,
 * so one limit bounds the memory of the whole server.
 *
 * **Listeners.** A ::GHSRV_ListenerConfig says how one listener is served:
 * the `net` listener settings, the protocols, TLS, other protocols chosen by
 * ALPN, the proxies it believes, and HSTS. ::ghsrv_listener_config_default
 * fills it, and ::ghsrv_listener_config_problem says why a filled one would
 * be refused. The library creates and owns each listener's TLS endpoint;
 * ::ghsrv_server_reload_tls and ::ghsrv_server_rotate_ticket_key change
 * what it serves while connections run.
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
#include <ghoti.io/http-server/report.h>
#include <ghoti.io/http-server/request.h>
#include <ghoti.io/http-server/revocation.h>
#include <ghoti.io/http-server/timeouts.h>
#include <ghoti.io/http-server/websocket.h>

#include <ghoti.io/cutil/loop.h>
#include <ghoti.io/cutil/socket.h>
#include <ghoti.io/net/core.h>
#include <ghoti.io/net/server.h>
#include <ghoti.io/net/tls.h>

#include <stdbool.h>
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
   * The WebSocket handler (`websocket.h`), copied, `upgrade` included; NULL
   * for none, and every request is then ordinary and HTTP/2 does not offer
   * extended CONNECT. Fixed for the life of the server.
   */
  const GHSRV_WsConfig * websocket;
  /**
   * Where revocation fetches may go (::GHSRV_RevocationFetch), for every
   * listener whose TLS configuration sets `revocation_fetch`. The zero value,
   * which ::ghsrv_server_config_default leaves, allows public addresses only.
   */
  GHSRV_RevocationFetch revocation_fetch;
  /**
   * The allocator the budget forwards to; NULL for
   * ::ghsrv_allocator_default. It must be safe to use from every loop's
   * thread. All that connections receive and decrypt is held in memory from
   * here, and the default overwrites what it frees. A program that relies on
   * that is linked with `-Wl,-z,now` (bound late, a call saves registers, and
   * what a copy left in them, on the stack).
   */
  const GHSRV_Allocator * allocator;
  /**
   * What the application says of a request that is early
   * (::GHSRV_EarlyClassifier); NULL says nothing is safe, which is the
   * default. A request is early on a listener with ::GHSRV_EarlyDataConfig
   * enabled when it arrived as early data, and on any listener when it
   * carries an `Early-Data` field (a gateway in front took it early): with no
   * classifier, or one that does not call it safe, such a request is answered
   * 425 (Too Early).
   */
  GHSRV_EarlyClassifier early_classify;
  /** Passed to ::GHSRV_ServerConfig.early_classify. */
  void * early_user;
  /**
   * What the server tells the application of as it happens (`report.h`): each
   * request's end, each connection's end, and the server's own events. Copied,
   * and fixed for the life of the server. The zero value, which
   * ::ghsrv_server_config_default leaves, asks for nothing; the server's
   * counts (::ghsrv_server_stats) are kept either way. The `user_data` in it
   * must be good until ::ghsrv_server_destroy has returned ::GHSRV_OK.
   */
  GHSRV_ObserveConfig observe;
} GHSRV_ServerConfig;

/** @brief Serve HTTP/1.0 and HTTP/1.1 (::GHSRV_ListenerConfig). */
#define GHSRV_PROTOCOL_HTTP1 1u
/** @brief Serve HTTP/2 (RFC 9113): chosen by ALPN `h2` over TLS, and in the
 *         clear by the client's connection preface (section 3.3). */
#define GHSRV_PROTOCOL_HTTP2 2u

/**
 * @brief A protocol of the application's own, chosen by ALPN on a TLS
 *        listener.
 *
 * A connection whose handshake selected `alpn` is handed to it. When the
 * handshake completes, `accept` is called as a `net` listener's `on_accept`
 * is; anything but ::GNIO_OK, or a handler with no `on_data`, ends the
 * connection abortively. The server then calls the handler's callbacks for
 * the life of the connection, with `net`'s meaning for one left NULL (a NULL
 * `on_timeout` ends the connection with the matching reason); `on_open` is
 * called, and `on_tls_ready` is not, as TLS is there from the start. The
 * server arms no timer and no progress rule on such a connection: that is
 * the protocol's to do.
 */
typedef struct GHSRV_ProtocolHook {
  /** The ALPN protocol name, NUL-terminated, 1 to 255 bytes; not `h2`,
   *  `h2c`, `http/1.1` or `http/1.0`. Copied. */
  const char * alpn;
  /** Required. */
  GNIO_AcceptCallback accept;
  /** Passed to `accept`. */
  void * ctx;
} GHSRV_ProtocolHook;

/** @brief Which forwarding fields a listener's proxies write. */
typedef enum GHSRV_ForwardedSyntax {
  GHSRV_FORWARDED_NONE = 0,       ///< None is read.
  GHSRV_FORWARDED_FORWARDED = 1,  ///< `Forwarded` (RFC 7239).
  GHSRV_FORWARDED_X_FORWARDED = 2 ///< The `X-Forwarded-*` fields named.
} GHSRV_ForwardedSyntax;

/** @brief `X-Forwarded-For`: the client's address. */
#define GHSRV_X_FORWARDED_FOR 1u
/** @brief `X-Forwarded-Proto`: the scheme the proxy received. */
#define GHSRV_X_FORWARDED_PROTO 2u
/** @brief `X-Forwarded-Host`: the host the proxy received. */
#define GHSRV_X_FORWARDED_HOST 4u

/**
 * @brief The proxies a listener believes, and what it believes them about.
 *
 * Forwarding fields are read only on a connection whose socket peer (the
 * sender of the HTTP bytes, on a PROXY listener too) is in `proxies`; from
 * anyone else they are ordinary fields. Declare exactly the fields the proxy
 * writes: a proxy that writes only one family passes the client's own copy
 * of another through, so a field it does not write is the client's to
 * choose. An IPv4 client that came to a dual-stack listener is an IPv4 client
 * for them: an IPv4 prefix has it, and an IPv6 one, `::/0` included, does not
 * (gnio_prefix_match()). The prefixes are also given to `net` as `forwarding_proxies`, so
 * that a proxy's connections are counted against
 * `max_connections_per_proxy` rather than the per-client cap.
 */
typedef struct GHSRV_ProxyTrust {
  const GNIO_AddressPrefix * proxies; ///< Copied.
  size_t proxy_count;
  GHSRV_ForwardedSyntax syntax;
  /** With ::GHSRV_FORWARDED_X_FORWARDED, which fields; at least one. */
  unsigned x_fields;
  /**
   * Connections from the proxies are from a trusted gateway (RFC 9110
   * section 7.4): their requests' scheme, port and host are not checked
   * against the connection. A TLS-terminating proxy in front of a cleartext
   * listener needs this for https requests.
   */
  bool gateway;
} GHSRV_ProxyTrust;

/** @brief HTTP Strict Transport Security (RFC 6797). */
typedef struct GHSRV_Hsts {
  bool enabled;
  uint64_t max_age_s;       ///< `max-age`, in seconds.
  bool include_subdomains;  ///< Send `includeSubDomains`.
} GHSRV_Hsts;

/** @brief A listener's TLS 1.3 early data (RFC 8446 section 2.3, RFC
 *         8470). Off unless enabled. */
typedef struct GHSRV_EarlyDataConfig {
  /**
   * Accept early data. Allowed on a TLS listener with ticket keys and a
   * ticket count that is not 0. Early data can be replayed by whoever
   * recorded it: the server accepts a ticket's once, and hands a request to
   * the application before the handshake has completed only where
   * ::GHSRV_ServerConfig.early_classify calls it safe. A listener that
   * cannot offer it (cleartext, no ticket keys, no TLS 1.3) is refused as
   * ::GHSRV_ERR_INVALID; so is one whose TLS settings set `max_early_data`
   * or `anti_replay`, which the server sets from this field.
   */
  bool enabled;
  /** The early data a ticket allows, in bytes: 1 to the context's
   *  `max_early_data_bytes` limit; 16,384 by default. Fixed for the life of
   *  the listener. */
  uint32_t max_bytes;
  /**
   * A further veto on a ticket's early data; NULL for none. The server asks
   * it only about an offer it would take itself (an HTTP protocol, memory not
   * pressed, and its own store's yes), so it can refuse an offer and can never
   * admit one: within this server a ticket's early data is taken once
   * whatever the check answers, and a restart or a clock set back is refused
   * as without it.
   *
   * It is for what the server's store cannot see: servers that share ticket
   * keys and must take a ticket's early data once between them (RFC 8470
   * section 6.2), or an application that wants early data from fewer
   * clients. For the first, the check has to do for those servers what the
   * store does for one (RFC 9846 section 8.2): look an identifier up and
   * record it in one atomic step, so that of the servers offered it at once
   * one gets 1; remember it for at least 2W + 2 seconds, W being the largest
   * `ticket_age_window` of any of them; and answer 0 for as long as it cannot
   * know what was taken, after it loses its records or cannot reach them. A
   * check that falls short lets a replay through at another server, never
   * twice at this one.
   *
   * Called on a connection's loop thread, from any number of threads at once;
   * it must not block for long. Only 1 accepts.
   */
  GTLS_AntiReplayFn replay_check;
  /** Passed to ::GHSRV_EarlyDataConfig.replay_check. */
  void * replay_user;
} GHSRV_EarlyDataConfig;

/**
 * @brief How a listener is served. Fill it with
 *        ::ghsrv_listener_config_default.
 */
typedef struct GHSRV_ListenerConfig {
  /** The `net` listener: the name, the backlog, dual stack and the PROXY
   *  protocol. `on_accept`, `on_closed`, `ctx`, `tls` and
   *  `forwarding_proxies` must be unset: the server sets them. */
  GNIO_ListenerConfig net;
  /** ::GHSRV_PROTOCOL_HTTP1 and ::GHSRV_PROTOCOL_HTTP2, or'ed; not 0. Both by
   *  default. */
  unsigned protocols;
  /**
   * TLS from the start of every connection; NULL for cleartext. `alpn` and
   * `alpn_count`, here and in `config`, must be unset: the server builds the
   * list from `protocols` and `hooks`. The struct is copied; what it borrows
   * stays borrowed under `net`'s rules (`net`'s `tls.h`), so `config` and the
   * arrays it points at must stay valid until the settings are replaced or
   * the server destroyed. `config`'s `max_early_data` and `anti_replay` must
   * be unset too: early data is set with
   * ::GHSRV_ListenerConfig.early_data.
   */
  const GNIO_TlsSettings * tls;
  /** The status store a server staples from; NULL for none. */
  GNIO_TlsRef * status_store;
  /** The revocation store client certificates are checked with; NULL for
   *  none. */
  GNIO_TlsRef * revocation_store;
  /** Protocols of the application's own, in order of preference after the
   *  HTTP ones; TLS listeners only. Copied. */
  const GHSRV_ProtocolHook * hooks;
  size_t hook_count;
  GHSRV_ProxyTrust trust;
  /**
   * The ports a request's authority may name on a TLS listener, instead of
   * the port the client connected to: a listener reached through a port
   * mapping lists the port clients use. Copied; NULL with 0 for the port
   * connected to.
   */
  const uint16_t * authority_ports;
  size_t authority_port_count;
  /** Off by default. Allowed on a TLS listener, or a cleartext one behind a
   *  trusted gateway. */
  GHSRV_Hsts hsts;
  /** TLS early data; off by default. */
  GHSRV_EarlyDataConfig early_data;
} GHSRV_ListenerConfig;

/** @brief What early data has done since the server was made. No count
 *         carries any octet of a request. */
typedef struct GHSRV_EarlyStats {
  /**
   * Connections whose early data was accepted, counted when its first octet
   * arrives, so that one that never completes its handshake (a replay, or a
   * client that stops) is counted; one that sent none is counted when its
   * handshake completes. And connections whose offer was rejected, counted
   * when their handshake completes.
   */
  uint64_t accepted;
  uint64_t rejected;
  /** Offers the store refused: the ticket's early data already taken, the
   *  store full, the store too new, and the clock set back. */
  uint64_t replays_refused;
  uint64_t store_full_refusals;
  uint64_t startup_refusals;
  uint64_t clock_refusals;
  /** Offers refused while the memory budget was pressed. */
  uint64_t pressure_refusals;
  /** Tickets the store holds now. */
  uint64_t store_entries;
  /** Requests held for the handshake, handed to the application before it
   *  completed, and answered 425 (Too Early). */
  uint64_t requests_deferred;
  uint64_t requests_run_early;
  uint64_t requests_too_early;
} GHSRV_EarlyStats;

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
  /** WebSockets open now: accepted, and whose closing has not finished. */
  uint64_t websockets;
  /** WebSockets accepted since the server was made. */
  uint64_t websockets_accepted;
  /**
   * Errors of this library's own, each answered as such (500, or the
   * connection closed): a nonzero count is a defect to report.
   */
  uint64_t internal_errors;
  /** Early data (::GHSRV_EarlyDataConfig). */
  GHSRV_EarlyStats early;
  /** What the connections, their requests and the application's calls came
   *  to. */
  GHSRV_ServerCounts counts;
} GHSRV_ServerStats;

/** @brief What a number of ::GHSRV_ServerStats is. */
typedef enum GHSRV_StatKind {
  GHSRV_STAT_COUNTER = 1, ///< It only rises, from 0 when the server is made.
  GHSRV_STAT_GAUGE        ///< What is so now.
} GHSRV_StatKind;

/**
 * @brief Given one number of a server's by ::ghsrv_stats_visit.
 *
 * @param user_data What the visitor was given.
 * @param name Its name, such as `timeouts.h1_head`: lower case, static, and
 *        chosen by this library, never by a peer.
 * @param value The number.
 * @param kind What it is.
 */
typedef void (*GHSRV_StatFn)(void * user_data, const char * name,
    uint64_t value, GHSRV_StatKind kind);

/**
 * @brief Set every field of @p config to its default: the defaults of
 *        ::ghsrv_limits_default, ::ghsrv_timeouts_default,
 *        gnio_limits_default() and gnio_timeouts_default(), no handler, no
 *        WebSocket handler, and the default allocator.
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
 *         a WebSocket handler with no `upgrade`, limits or timeouts that
 *         ::ghsrv_limits_validate or ::ghsrv_timeouts_validate refuses,
 *         `net` limits or timeouts that `net` refuses, or a
 *         `timeouts.revocation_fetch_ms` above `net_timeouts.handshake_ms`
 *         (whose 0 is `net`'s default, ten seconds): a fetch runs inside a
 *         handshake. The last holds whether or not any listener fetches,
 *         since one may be opened that does: to shorten the handshake time
 *         below the default fetch clock, shorten both; ::GHSRV_ERR_OOM.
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
 * @brief Set every field of @p config to its default: `net`'s listener
 *        fields zero, HTTP/1.1 and HTTP/2, cleartext, no hooks, proxies or authority
 *        ports, and HSTS off with a `max-age` of one year.
 *
 * @param config The struct to fill; NULL does nothing.
 */
GHSRV_API void ghsrv_listener_config_default(GHSRV_ListenerConfig * config);

/**
 * @brief Why @p config would be refused, or NULL when it would not be.
 *
 * Checks what ::ghsrv_server_listen checks, the TLS settings included
 * (`gnio_tls_settings_problem()` on the settings with the ALPN list filled).
 *
 * @param config The configuration.
 * @return A static sentence naming the first problem, never containing
 *         configuration data; NULL when the configuration is accepted.
 */
GHSRV_API const char * ghsrv_listener_config_problem(
    const GHSRV_ListenerConfig * config);

/**
 * @brief Listen on @p address. Callable from any thread, once a loop is
 *        attached.
 *
 * @param server The server.
 * @param address Where; port 0 lets the system choose
 *        (gnio_listener_address() reports it).
 * @param config How the listener is served, copied; NULL for the defaults.
 * @param out_listener Receives the listener; may be NULL.
 * @return ::GHSRV_OK; ::GHSRV_ERR_INVALID for NULL, a configuration
 *         ::ghsrv_listener_config_problem describes, no loop attached, or a
 *         listener `net` refuses; ::GHSRV_ERR_UNSUPPORTED for what the
 *         platform cannot represent;
 *         ::GHSRV_ERR_REFUSED once the server is stopping; ::GHSRV_ERR_IO when the system refused (an
 *         address in use, say); ::GHSRV_ERR_OOM.
 */
GHSRV_API GHSRV_Result ghsrv_server_listen(GHSRV_Server * server,
    const GCU_Socket_Address * address, const GHSRV_ListenerConfig * config,
    GNIO_Listener ** out_listener);

/**
 * @brief Accept on a listening socket this process did not create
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
    const GHSRV_ListenerConfig * config, GNIO_Listener ** out_listener);

/**
 * @brief Accept on a listening socket another process described for this one
 *        with cutil's gcu_socket_share(), as gnio_server_adopt_shared_listener()
 *        takes it: how a listener is passed between processes on Windows.
 *        One server can take a socket, once; see there.
 *
 * @param server The server.
 * @param shared The description. It opens one socket: not to be passed again,
 *        whatever the result. After a refusal it may or may not have been
 *        opened (a stop can begin meanwhile), so have the other process make
 *        another. On a failure that process's socket is not affected.
 * @param family As for ghsrv_server_adopt_listener().
 * @param config As for ghsrv_server_listen().
 * @param out_listener As for ghsrv_server_listen().
 * @return As ghsrv_server_adopt_listener(), with ::GHSRV_ERR_UNSUPPORTED on
 *         every platform but Windows.
 */
GHSRV_API GHSRV_Result ghsrv_server_adopt_shared_listener(GHSRV_Server * server,
    const GCU_Socket_Shared * shared, GCU_Socket_Family family,
    const GHSRV_ListenerConfig * config, GNIO_Listener ** out_listener);

/**
 * @brief Serve a TLS listener with new settings: connections that start from
 *        now on use them, and those open keep the ones they started under.
 *
 * Runs every check ::ghsrv_server_listen runs, then
 * gnio_tls_endpoint_swap(); a refused reload changes nothing. Callable from
 * any thread.
 *
 * What a listener holds, its TLS memory included, is released as soon as it
 * has closed (::ghsrv_server_close_listener, or a failed accept) and its
 * connections have ended. A reload
 * or a rotation is refused from then on; one running at that moment finishes,
 * and the release follows it.
 *
 * @param server The server.
 * @param listener A TLS listener of this server.
 * @param settings The new settings, as ::GHSRV_ListenerConfig.tls. What the
 *        earlier settings borrowed may be freed once the connections that
 *        started under them have ended (give them a `user_data` ref to learn
 *        when).
 * @return ::GHSRV_OK; ::GHSRV_ERR_INVALID for NULL, settings that would be
 *         refused, a cleartext listener or one of another server;
 *         ::GHSRV_ERR_UNSUPPORTED as ::ghsrv_server_listen;
 *         ::GHSRV_ERR_REFUSED once the server is stopping, or for a listener
 *         that has failed and whose connections have ended;
 *         ::GHSRV_ERR_LIMIT; ::GHSRV_ERR_OOM.
 */
GHSRV_API GHSRV_Result ghsrv_server_reload_tls(GHSRV_Server * server,
    GNIO_Listener * listener, const GNIO_TlsSettings * settings);

/**
 * @brief Add a ticket key to a TLS listener's keyring, sealing new tickets
 *        with it (gnio_tls_endpoint_rotate_ticket_key()). Callable from any
 *        thread.
 *
 * @param server The server.
 * @param listener A TLS listener of this server.
 * @param key The key; copied.
 * @param now_unix The current Unix second.
 * @return ::GHSRV_OK; ::GHSRV_ERR_INVALID for NULL, a cleartext listener or
 *         one of another server, or a key `net` refuses;
 *         ::GHSRV_ERR_REFUSED as ::ghsrv_server_reload_tls;
 *         ::GHSRV_ERR_LIMIT; ::GHSRV_ERR_OOM.
 */
GHSRV_API GHSRV_Result ghsrv_server_rotate_ticket_key(GHSRV_Server * server,
    GNIO_Listener * listener, const GTLS_TicketKey * key, int64_t now_unix);

/**
 * @brief Close one listener, while the server and its other listeners go on.
 *
 * The call only asks. The listener's loop closes the socket, and an event of
 * ::GHSRV_EVENT_LISTENER_CLOSED says that it has: from then on the address can
 * be listened on again. A listener that had closed already (its accepts
 * failed, or the server stopped) is reported the same way. The event is never
 * dropped for want of room or memory, which the listener has held since it was
 * made; it needs a loop, so once a stopped server's last one has gone a close is
 * only counted (`reports_dropped`), and the socket closed before that.
 *
 * - The connections it accepted are served on as if nothing had happened,
 *   keep-alive and HTTP/2 included, and so is one accepted at that moment:
 *   closing a listener drains nobody. A client the system had connected and
 *   the listener had not accepted is refused by the system, as at a stop.
 * - What the listener holds, its TLS memory included, is released once those
 *   connections have ended. A reload or a rotation running on it finishes
 *   first.
 * - A ::ghsrv_server_stop that comes meanwhile drains its connections with the
 *   others.
 * - For an adopted listener it is the server's handle that is closed. When
 *   another process holds one to the same socket, the socket goes on listening
 *   and its clients wait for that process.
 *
 * Callable from any thread, from inside a handler too, and once for each
 * listener. **@p listener is not to be used after a ::GHSRV_OK**, not even with
 * ::ghsrv_server_reload_tls. Use this and not gnio_listener_close(), which
 * would leave this server holding a listener that is gone.
 *
 * @param server The server.
 * @param listener A listener of this server.
 * @return ::GHSRV_OK; ::GHSRV_ERR_INVALID for NULL or a listener that is not
 *         one of this server's; ::GHSRV_ERR_REFUSED while the server is being
 *         destroyed; ::GHSRV_ERR_IO when the system would not wake the
 *         listener's loop: it is open and the server's as before, and the
 *         call can be made again.
 */
GHSRV_API GHSRV_Result ghsrv_server_close_listener(
    GHSRV_Server * server, GNIO_Listener * listener);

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
 * A listener's TLS memory is released when it has closed and its connections
 * have ended (net's `on_closed`); `net` counts the listener until then.
 *
 * A destroy is refused while a listen, a reload, a rotation or an attach runs
 * on another thread, and one that goes ahead refuses any that would begin. It
 * waits for a ::ghsrv_server_stop that has not returned: the server can have
 * drained, and ::ghsrv_server_join on this thread have returned, while the
 * thread that asked for the stop is still leaving it. No call may begin after
 * it has returned ::GHSRV_OK, as the server is gone.
 *
 * @param server The server; NULL does nothing.
 * @param out_outstanding Receives, when refused, how many things it still
 *        holds: listens, reloads, rotations and attaches running; or else
 *        connections, requests not yet freed (one the application
 *        holds after its connection has ended included), what one of its
 *        loops has still to tell its hooks, and what the `net` server holds
 *        (gnio_server_outstanding()). Events that wait for a loop the server
 *        does not have are not among them, and are not told (report.h). May
 *        be NULL.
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
 * @brief Read the server's counts by name, for one that writes them out and
 *        need not know what they are. Callable from any thread.
 *
 * Every number of ::GHSRV_ServerStats is given once, from one
 * ::ghsrv_server_stats, always in the same order. How many there are does not
 * depend on anything a peer sent. @p fn may call anything but
 * ::ghsrv_server_destroy.
 *
 * @param server The server.
 * @param fn Called for each.
 * @param user_data Given to it.
 * @return ::GHSRV_OK; ::GHSRV_ERR_INVALID for a NULL server or @p fn.
 */
GHSRV_API GHSRV_Result ghsrv_stats_visit(
    GHSRV_Server * server, GHSRV_StatFn fn, void * user_data);

/**
 * @brief The settings in force: this library's two structs and the
 *        connection layer's two, all as of one moment between reloads.
 *        Callable from any thread.
 *
 * @param server The server.
 * @param limits Receives the limits; NULL when not wanted.
 * @param timeouts Receives the timeouts; NULL when not wanted.
 * @param net_limits Receives `net`'s limits; NULL when not wanted.
 * @param net_timeouts Receives `net`'s timeouts; NULL when not wanted.
 * @return ::GHSRV_OK; ::GHSRV_ERR_INVALID for a NULL server.
 */
GHSRV_API GHSRV_Result ghsrv_server_settings(GHSRV_Server * server,
    GHSRV_Limits * limits, GHSRV_Timeouts * timeouts,
    GNIO_Limits * net_limits, GNIO_Timeouts * net_timeouts);

/**
 * @brief Change a running server's settings. Any of the four may be given;
 *        NULL leaves that struct as it is. All that are given are checked,
 *        each on its own and against what stays, and then all are applied or
 *        none. Callable from any thread.
 *
 * **What takes the new values.** A connection accepted from now on takes all
 * of them. A connection already accepted keeps the values that were in force
 * at its accept, for its requests, streams and WebSockets and for as long as
 * it lives, even when it is still waiting for its loop, its PROXY header or
 * its handshake: it never has some of one reload and some of another. Of the
 * rest:
 *  - a lowered cap on connections closes none that are open;
 *  - a lowered memory budget applies to the next allocation
 *    (gnio_budget_set_limit());
 *  - the revocation fetcher's caps and clocks apply to the next suspended
 *    handshake, and no fetch under way is aborted. The handshake may be of
 *    a connection accepted before: it keeps its own handshake time, so with
 *    both lengthened it can run out while a fetch still has time;
 *  - a stop already begun keeps its drain deadline and lingering time.
 *
 * TLS settings and ticket keys are changed by ::ghsrv_server_reload_tls and
 * ::ghsrv_server_rotate_ticket_key.
 *
 * @param server The server.
 * @param limits The new limits, copied; or NULL.
 * @param timeouts The new timeouts, copied; or NULL.
 * @param net_limits The new `net` limits, copied; or NULL.
 * @param net_timeouts The new `net` timeouts, copied; or NULL.
 * @return ::GHSRV_OK; ::GHSRV_ERR_INVALID for a NULL server, a struct its
 *         `_validate()` or `net` refuses, or a `revocation_fetch_ms` above
 *         the handshake timeout that would be in force with it;
 *         ::GHSRV_ERR_UNSUPPORTED for another
 *         ::GHSRV_Limits::early_store_max_entries once a listener has taken
 *         early data, since the replay store is never resized;
 *         ::GHSRV_ERR_OOM for want of memory for a copy of the settings;
 *         ::GHSRV_ERR_REFUSED for a server being destroyed. Unless
 *         ::GHSRV_OK, nothing has changed.
 */
GHSRV_API GHSRV_Result ghsrv_server_reload_settings(GHSRV_Server * server,
    const GHSRV_Limits * limits, const GHSRV_Timeouts * timeouts,
    const GNIO_Limits * net_limits, const GNIO_Timeouts * net_timeouts);

/**
 * @brief The `net` server underneath, for what this interface does not
 *        wrap: gnio_server_budget(), gnio_server_detach_loop(). Change its
 *        limits and timeouts with ::ghsrv_server_reload_settings:
 *        gnio_server_set_limits() and gnio_server_reconfigure() called here
 *        skip this library's checks. It is the server's: never destroy or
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
