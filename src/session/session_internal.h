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
 * A session: one connection's engine with the requests it has handed to the
 * application.
 *
 * The session is what a connection's driver talks to. The driver gives it
 * the peer's bytes, the end of the peer's stream and the time, takes its
 * output, and follows its close state and its deadline; the session runs the
 * engine, makes a ::GHSRV_Request for each request head and hands it to the
 * handler, buffers each request's content until the application reads it,
 * and carries the application's calls into the engine. Everything here runs
 * on the thread of the connection's loop; the application's calls from other
 * threads reach it by being posted to that loop.
 *
 * The session calls the driver's `wake` only as the last act of an
 * application call that no other entry into the session encloses, so the
 * driver may call back into the session from it, and may end the
 * connection and destroy the session there.
 */

#ifndef GHOTI_IO_GHSRV_SRC_SESSION_SESSION_INTERNAL_H
#define GHOTI_IO_GHSRV_SRC_SESSION_SESSION_INTERNAL_H

#include <ghoti.io/http-server/macros.h>

#include <ghoti.io/http-server/engine.h>
#include <ghoti.io/http-server/request.h>
#include <ghoti.io/http-server/websocket.h>

#include <ghoti.io/cutil/atomic.h>
#include <ghoti.io/cutil/loop.h>
#include <ghoti.io/cutil/socket.h>

#include "../early/policy.h"
#include "../engine/engine_internal.h"
#include "../request/request_internal.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** @brief How a session is made. */
typedef struct GHSRV_SessionConfig {
  GHSRV_EngineKind kind;             ///< The protocol.
  const GHSRV_Limits * limits;       ///< NULL for the defaults.
  const GHSRV_Timeouts * timeouts;   ///< NULL for the defaults.
  /**
   * Where the session, its requests and every call's record come from; NULL
   * for ::ghsrv_allocator_default. Calls are made, and their records freed,
   * on any thread, so it must be safe to use from several.
   */
  const GHSRV_Allocator * allocator;
  /** The connection's loop; the session is made on its thread. Required. */
  GCU_Loop * loop;
  /** Runs for each request, on the loop's thread, holding one reference. */
  void (*handler)(GHSRV_Request * request, void * user_data);
  void * handler_user;
  /** The monotonic clock, in milliseconds. Required. */
  uint64_t (*now_ms)(void * clock_user);
  /** The calendar, in seconds since 1970; NULL means none, and no `Date`. */
  int64_t (*unix_s)(void * clock_user);
  void * clock_user;
  /**
   * Called when an application call changed what the driver must follow
   * (output, close state, reading, deadline) outside a driver call, as the
   * last thing that call does, with no frame of the session left below it.
   * It may destroy the session. May be NULL.
   */
  void (*wake)(void * wake_user);
  void * wake_user;
  /**
   * Counts the requests this session has made that are not yet freed: one
   * more at each dispatch, one less when the request's memory is freed, on
   * whatever thread does it. May be NULL. It must outlive every request.
   */
  GCU_Atomic_Size * requests_live;
  /** The connection's scheme ("http"), static; NULL for none. */
  const char * scheme;
  /** The client and the address it reached, copied into each request;
   *  NULL when the connection has none. */
  const GCU_Socket_Address * peer;
  const GCU_Socket_Address * local;
  /**
   * Whether the memory budget is pressed, asked at each new request head;
   * a head that arrives while it is is refused, 503 with `Connection:
   * close`, and never handed to the handler. NULL means never pressed.
   */
  int (*pressed)(void * pressed_user);
  void * pressed_user;
  /** The transport is TLS. */
  int secure;
  /** The `Strict-Transport-Security` value; NULL for none. */
  const char * hsts;
  /** Checks each request head (engine_internal.h); NULL for none. */
  GHSRV_HeadCheckFn head_check;
  void * head_check_user;
  /**
   * Runs for each request before the handler does, to give it what the
   * connection knows of it; 0 when memory ran out, and the request is then
   * refused as for any other want of memory. NULL for none.
   */
  int (*prepare)(void * prepare_user, GHSRV_Request * request);
  void * prepare_user;
  /**
   * The WebSocket registration: a request that is a handshake goes to
   * `ws_upgrade` instead of `handler`, and an HTTP/2 connection advertises
   * the setting. NULL: none registered, every request is ordinary.
   */
  GHSRV_WsUpgradeFn ws_upgrade;
  /** Decides a request whose Origin is not its own; NULL refuses it. */
  GHSRV_WsOriginAllowedFn ws_origin_allowed;
  void * ws_user;
  /**
   * Asks the client for a certificate on the connection (TLS 1.3
   * post-handshake authentication) and says how that went as the request
   * call's result: ::GHSRV_OK, ::GHSRV_ERR_UNSUPPORTED, ::GHSRV_ERR_INVALID,
   * ::GHSRV_ERR_LIMIT, ::GHSRV_ERR_CANCELLED or ::GHSRV_ERR_IO. The outcome
   * comes later, as ghsrv_session_pha_done(). NULL: not a TLS connection.
   */
  GHSRV_Result (*pha_start)(void * pha_user, GTLS_ClientAuthMode mode);
  void * pha_user;
  /** What the application says of a request that arrived early; NULL means
   *  nothing is safe (early/policy.h). */
  GHSRV_EarlyClassifier early_classify;
  void * early_user;
  /** The server's counts of early requests held for the handshake, handed
   *  over before it, and answered 425; NULL for none. */
  GCU_Atomic_Size * early_deferred;
  GCU_Atomic_Size * early_run;
  GCU_Atomic_Size * early_refused;
  /** The server's counts of WebSockets open and ever opened; NULL for none. */
  GCU_Atomic_Size * ws_open;
  GCU_Atomic_Size * ws_accepted;
  /** What the session counts is added to these (observe/counts_internal.h);
   *  `internal_errors` is the engine's, and may be NULL alone. NULL: none. */
  GHSRV_ServerCounts * counts;
  GCU_Atomic_Size * internal_errors;
  /**
   * Where the reports of its requests go (observe/observe_internal.h); NULL
   * for none. The session puts them there; the driver gives them to the
   * application, on `wake` as after its own calls. It outlives the session.
   */
  struct GHSRV_ObservedConn * observed;
  /** The peer is a proxy, and not the client of a request it says nothing
   *  readable of. */
  int from_proxy;
} GHSRV_SessionConfig;

/** @brief What a session has counted since it was made. */
typedef struct GHSRV_SessionStats {
  GHSRV_EngineStats engine;
  /** Requests handed to a handler or to the WebSocket hook. */
  uint64_t requests_dispatched;
  /** Those that ended, by ::GHSRV_RequestOutcome. */
  uint64_t requests_ended[GHSRV_REQUEST_OUTCOME_COUNT];
  uint64_t ws_opened;                    ///< WebSockets accepted.
  uint64_t ws_ended[GHSRV_WS_END_COUNT]; ///< By ::GHSRV_WsEndClass.
} GHSRV_SessionStats;

/** One WebSocket on a session: the request that is its handle, and its engine. */
typedef struct GHSRV_WsConn GHSRV_WsConn;

/** @brief A session; see the file's description. */
struct GHSRV_Session {
  GHSRV_Engine * engine;
  const GHSRV_Allocator * allocator;
  GCU_Loop * loop;
  GHSRV_SessionConfig config;
  size_t unread_max;       ///< The engine's bound on unread content.
  uint8_t * in;            ///< Peer bytes the engine has not taken.
  size_t in_at;            ///< Where in `in` they begin.
  size_t in_len;           ///< How many there are.
  size_t in_cap;
  /** For the tests: octets moved to the front of a buffer of unread input. */
  uint64_t input_moved;
  /** Requests the library holds, in the order of their exchanges. */
  GHSRV_Request ** live;
  size_t live_count;
  size_t live_cap;
  /** Those with content or an end that a waiting read has not been given. */
  GHSRV_Request * deliver_first;
  GCU_Atomic_Size unseen;  ///< Releases no notice of which arrived.
  /** What it counts itself; `engine` is unused here. */
  GHSRV_SessionStats stats;
  GHSRV_SessionStats folded; ///< What of it the server has been given.
  int closed;              ///< The engine reported the connection over.
  int input_ended;         ///< The peer's stream ended.
  int finished;            ///< The engine was told so.
  int reading;             ///< Reading events: the handler may be running.
  int driving;             ///< Entries into the session now on the stack.
  int has_addresses;       ///< peer and local were given.
  GCU_Socket_Address peer;
  GCU_Socket_Address local;
  /** The WebSocket of an HTTP/1.1 session, from dispatch (session_ws.c). */
  GHSRV_WsConn * wsc;
  int ws_upgraded;         ///< HTTP/1.1: the connection is the WebSocket's.
  int shutting;            ///< A stop has reached this session.
  /** HTTP/2: the tunnels, those with a deadline (a heap of them, so that the
   *  next one is the first), and those that something happened to since they
   *  were last looked at (session_ws.c). */
  GHSRV_WsConn ** wtun;
  size_t wtun_n;
  size_t wtun_cap;
  GHSRV_WsConn ** wheap;
  size_t wheap_n;
  size_t wheap_cap;
  GHSRV_WsConn ** wdirty;
  size_t wdirty_n;
  size_t wdirty_cap;
  int wgoaway;             ///< The tunnels were told of the client's GOAWAY.
  uint64_t ws_visits;      ///< Tunnels looked at, for the tests.
  /** Post-handshake authentication (pha.c): the request that asked and its
   *  call, while the client's answer is awaited; the clock's time by which
   *  it is due; and whether the wait ended in a way the connection does not
   *  survive (the clock, the held octets past their bound). */
  GHSRV_Request * pha_request;
  GHSRV_Call * pha_call;
  int pha_pending;
  uint64_t pha_deadline;
  int pha_failed;
  /** Early data. The octets at the front of the unread input that arrived
   *  early; they precede every other. */
  size_t early_left;
  /** Ordinary input has been given: no early octets can follow. */
  int past_early;
  /** The handshake has not completed: a request may be held. */
  int early_window;
  /** A request asked for post-handshake authentication in that time: it is
   *  put to the client when the handshake completes, in this mode. */
  int pha_deferred;
  GTLS_ClientAuthMode pha_mode;
};

typedef struct GHSRV_Session GHSRV_Session;

/**
 * @brief Make a session, and its engine, at the clock's time now.
 * @return ::GHSRV_OK; ::GHSRV_ERR_INVALID for a missing loop, handler or
 *         clock, or settings the engine refuses; ::GHSRV_ERR_OOM.
 */
GHSRV_Result ghsrv_session_create(
    const GHSRV_SessionConfig * config, GHSRV_Session ** out_session);

/**
 * @brief End a session: every request it holds is canceled (its waiting
 *        calls report ::GHSRV_ERR_CANCELLED) and let go, and the engine
 *        freed. A request the application still holds stays valid.
 */
void ghsrv_session_destroy(GHSRV_Session * session);

/** @brief The peer's bytes; all are taken, those the engine cannot use yet
 *         held. */
GHSRV_Result ghsrv_session_input(
    GHSRV_Session * session, const uint8_t * data, size_t len);

/**
 * The peer's octets that arrived as TLS early data, all of which come before
 * any ::ghsrv_session_input() is given: ::GHSRV_ERR_INVALID once an ordinary
 * octet is held. A request with any of them is early (RFC 8470).
 */
GHSRV_Result ghsrv_session_early_input(
    GHSRV_Session * session, const uint8_t * data, size_t len);

/** The session was made before the handshake completed, for early data: what
 *  arrives early may be held for it. Called before the first of it. */
void ghsrv_session_early_window(GHSRV_Session * session);

/** The handshake has completed: a post-handshake question asked before it is
 *  put to the client, and every held request is handed over, in the order it
 *  arrived, reading @p record (NULL leaves what it had). Nothing without a
 *  window open. */
void ghsrv_session_handshake_done(
    GHSRV_Session * session, struct GHSRV_TlsRecord * record);

/** What the session and its engine have counted; never lower than before. */
void ghsrv_session_stats(
    const GHSRV_Session * session, GHSRV_SessionStats * out_stats);

/** Why the connection ended, as far as HTTP can tell (::ghsrv_engine_end). */
void ghsrv_session_end(
    const GHSRV_Session * session, GHSRV_EngineEnd * out_end);

/** @brief Whether an HTTP/1.1 connection has become a WebSocket's. */
int ghsrv_session_is_upgraded(const GHSRV_Session * session);

/** @brief The peer has closed its sending side. */
GHSRV_Result ghsrv_session_input_end(GHSRV_Session * session);

/**
 * The outcome of the post-handshake authentication the session's request
 * asked for (the connection's `on_tls_client_auth`): @p record is the TLS
 * record made after it, which the asking request reads from now on. The
 * octets held behind the request are then given to the protocol. A refusal
 * cancels the call and leaves the connection to end.
 */
void ghsrv_session_pha_done(GHSRV_Session * session,
    GTLS_ClientAuthStatus status, GHSRV_TlsRecord * record);

/** Whether a wait for a post-handshake answer ended in a way the connection
 *  does not survive: the driver closes it, with a close_notify. */
int ghsrv_session_pha_expired(const GHSRV_Session * session);

/** @brief Time has passed: whatever was waiting for it happens. */
GHSRV_Result ghsrv_session_tick(GHSRV_Session * session);

/** @brief The bytes waiting for the peer. */
const uint8_t * ghsrv_session_output(
    const GHSRV_Session * session, size_t * out_len);

/** @brief The first @p n bytes of the output were written. */
GHSRV_Result ghsrv_session_output_consume(GHSRV_Session * session, size_t n);

/** @brief Whether to read from the peer. */
int ghsrv_session_wants_read(const GHSRV_Session * session);

/** @brief When ::ghsrv_session_tick is next needed. */
uint64_t ghsrv_session_next_deadline(const GHSRV_Session * session);

/** @brief How far the connection is through ending. */
GHSRV_EngineCloseState ghsrv_session_close_state(
    const GHSRV_Session * session);

/** @brief A response was abandoned part way. */
int ghsrv_session_response_cut(const GHSRV_Session * session);

/**
 * @brief The TLS peer of an HTTP/2 session asked to renegotiate, which ends
 *        the connection (RFC 9113 section 9.2.1).
 * @return ::GHSRV_OK, or ::GHSRV_ERR_INVALID for a session of another
 *         protocol, which the request leaves as it is.
 */
GHSRV_Result ghsrv_session_renegotiation(GHSRV_Session * session);

/** @brief Begin a graceful end, by @p deadline_ms. */
GHSRV_Result ghsrv_session_shutdown(
    GHSRV_Session * session, uint64_t deadline_ms);

/**
 * @brief Carry out a call on the connection's thread.
 * @return What the call came to now: ::GHSRV_OK when done or queued (a
 *         queued call reports later), or its failure, in which case the
 *         call is not used and the caller reports or returns the failure.
 */
GHSRV_Result ghsrv_session_perform(GHSRV_Session * session, GHSRV_Call * call);

/**
 * @brief The application has let go of a request the library still holds:
 *        the handler failed unless the response ended.
 */
void ghsrv_session_released(GHSRV_Session * session, GHSRV_Request * request);

/**
 * @brief The calls a handler left posted when it returned have been performed:
 *        unless one of them settled it, a client waiting for 100 (Continue) is
 *        told to send the content.
 */
void ghsrv_session_want_content(
    GHSRV_Session * session, GHSRV_Request * request);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHSRV_SRC_SESSION_SESSION_INTERNAL_H
