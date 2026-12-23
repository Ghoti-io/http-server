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
 * @file observe.h
 *
 * What a server says about its connections and requests, and the names for
 * why each ended: refusals, timeouts, outcomes and causes.
 *
 * Everything here is a number, an enumeration or a flag. The peer chooses none
 * of the values an array is indexed by, so what a server counts has a fixed
 * size whatever is sent to it.
 *
 * Every array is indexed by the enumeration it is described with; slot 0 is
 * unused unless the enumeration has a zero value.
 */

#ifndef GHOTI_IO_GHSRV_OBSERVE_H
#define GHOTI_IO_GHSRV_OBSERVE_H

#include <ghoti.io/http-server/macros.h>

#include <ghoti.io/http-server/core.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** @brief Why the library refused a request itself. */
typedef enum GHSRV_RefusalCause {
  GHSRV_REFUSE_MALFORMED = 1,   ///< Bytes the protocol forbids (400).
  GHSRV_REFUSE_VERSION,         ///< An HTTP version not served (505).
  GHSRV_REFUSE_TRANSFER_CODING, ///< A transfer coding not implemented (501).
  GHSRV_REFUSE_TARGET,          ///< The request target over its cap (414).
  GHSRV_REFUSE_METHOD,          ///< The method over its cap (501).
  GHSRV_REFUSE_FIELDS,          ///< The field section over its cap (431).
  GHSRV_REFUSE_BODY,            ///< The content over its cap (413).
  GHSRV_REFUSE_CHUNK_LINE,      ///< A chunk-size line or extension over its cap (400).
  GHSRV_REFUSE_TRAILERS,        ///< The trailer section over its cap (431).
  GHSRV_REFUSE_OUT_OF_MEMORY,   ///< An allocation failed (503).
  GHSRV_REFUSE_INTERNAL,        ///< This library's own fault (500).
  /**
   * Starting the request would take the server over its memory budget, or
   * over the requests one connection may have. HTTP/1.1: 503 and close;
   * HTTP/2: `RST_STREAM REFUSED_STREAM`. Arises only before the application
   * has the request; a client engine's request that would start an exchange
   * returns ::GHSRV_ERR_REFUSED.
   */
  GHSRV_REFUSE_OVER_BUDGET,
  /**
   * The server is draining and starts no new request. HTTP/1.1: 503 and
   * close; HTTP/2: `RST_STREAM REFUSED_STREAM` for a stream above the last one
   * the GOAWAY admitted. Arises only before the application has the request; a
   * client engine's request returns ::GHSRV_ERR_REFUSED.
   */
  GHSRV_REFUSE_DRAINING,
  /**
   * The request is for a scheme, port or host this connection does not
   * answer for (RFC 9110 sections 7.4 and 15.5.20). HTTP/1.1: 421 and close;
   * HTTP/2: 421 on the stream. Arises only before the application has the
   * request.
   */
  GHSRV_REFUSE_MISDIRECTED,
  /** An expectation that cannot be met (RFC 9110 section 10.1.1; 417). */
  GHSRV_REFUSE_EXPECTATION,
  /** HTTP/2: an Extended CONNECT for a protocol not carried (RFC 8441; 501). */
  GHSRV_REFUSE_CONNECT_PROTOCOL,
  /** Arrived early and may not be acted on (RFC 8470 section 5.2; 425). */
  GHSRV_REFUSE_TOO_EARLY
} GHSRV_RefusalCause;

/** @brief Room for an array indexed by ::GHSRV_RefusalCause. */
#define GHSRV_REFUSAL_COUNT (GHSRV_REFUSE_TOO_EARLY + 1)

/** @brief Each timeout of ::GHSRV_Timeouts, as the thing that fired. */
typedef enum GHSRV_TimeoutKind {
  GHSRV_TIMEOUT_H1_HEAD = 1, ///< A request head begun and not finished.
  GHSRV_TIMEOUT_H1_IDLE,     ///< No request on a kept connection.
  GHSRV_TIMEOUT_H2_HEADER_BLOCK, ///< A header block begun and not finished.
  /**
   * The peer's connection preface and first SETTINGS are overdue. It runs on
   * GHSRV_Timeouts::h2_header_block_ms.
   */
  GHSRV_TIMEOUT_H2_PREFACE,
  GHSRV_TIMEOUT_H2_IDLE,         ///< No stream open.
  GHSRV_TIMEOUT_H2_SETTINGS_ACK, ///< The server's SETTINGS not acknowledged.
  GHSRV_TIMEOUT_BODY_PROGRESS, ///< The body stall or the body rate floor.
  /**
   * The write stall or the write rate floor of one response: the HTTP/1.1
   * connection, or one HTTP/2 stream held by its own window.
   */
  GHSRV_TIMEOUT_WRITE_PROGRESS,
  /**
   * HTTP/2: the same rules applied to the connection, when the transport is
   * not taking what there is to write.
   */
  GHSRV_TIMEOUT_H2_CONNECTION_WRITE,
  GHSRV_TIMEOUT_PHA_ANSWER, ///< No answer to a post-handshake question.
  GHSRV_TIMEOUT_REVOCATION_FETCH, ///< A handshake's whole wait for a fetch.
  GHSRV_TIMEOUT_REVOCATION_URL,   ///< One address of a fetch.
  GHSRV_TIMEOUT_WS_CLOSE, ///< The peer's part of a WebSocket's closing.
  GHSRV_TIMEOUT_WS_PING,  ///< A quiet WebSocket: a Ping was due.
  GHSRV_TIMEOUT_WS_IDLE,  ///< A WebSocket quiet for too long.
  GHSRV_TIMEOUT_LINGER,   ///< The bounded read after a staged close.
  GHSRV_TIMEOUT_DRAIN     ///< The deadline given to a stop.
} GHSRV_TimeoutKind;

/** @brief Room for an array indexed by ::GHSRV_TimeoutKind. */
#define GHSRV_TIMEOUT_COUNT (GHSRV_TIMEOUT_DRAIN + 1)

/** @brief How a request that was handed to the application ended, or that it
 *         was not. */
typedef enum GHSRV_RequestOutcome {
  /** The whole response was given and taken. */
  GHSRV_REQUEST_COMPLETE = 1,
  /** The application let go with no response head sent: answered 500. */
  GHSRV_REQUEST_FAILED_ANSWERED,
  /** The application let go of a response it had begun: cut off. */
  GHSRV_REQUEST_FAILED_CUT,
  /** Memory ran out: answered 503, or cut off after the head. */
  GHSRV_REQUEST_OUT_OF_MEMORY,
  /** Canceled; ::GHSRV_CancelCause says by what. */
  GHSRV_REQUEST_CANCELED,
  /** The application aborted it. */
  GHSRV_REQUEST_ABORTED,
  /** The library answered or refused it, and the application never had it. */
  GHSRV_REQUEST_ENGINE_ANSWERED,
  /** Answered with a WebSocket, which has ended; the WebSocket's own Close
   *  says how. */
  GHSRV_REQUEST_WEBSOCKET
} GHSRV_RequestOutcome;

/** @brief Room for an array indexed by ::GHSRV_RequestOutcome. */
#define GHSRV_REQUEST_OUTCOME_COUNT (GHSRV_REQUEST_WEBSOCKET + 1)

/** @brief What canceled a request. */
typedef enum GHSRV_CancelCause {
  GHSRV_CANCEL_NONE = 0,        ///< Not canceled.
  GHSRV_CANCEL_PEER_RESET,      ///< The peer reset the stream.
  GHSRV_CANCEL_CONNECTION_LOST, ///< The connection ended under it.
  GHSRV_CANCEL_TIMEOUT,         ///< A timeout; ::GHSRV_TimeoutKind says which.
  GHSRV_CANCEL_DRAIN_DEADLINE,  ///< The deadline given to a stop.
  GHSRV_CANCEL_CODEC_ERROR,     ///< The peer broke the protocol.
  /** The library failed it: an internal error, or a response the protocol
   *  layer could not send. */
  GHSRV_CANCEL_ENGINE_FAILURE,
  /** The library refused the rest of it; ::GHSRV_RefusalCause says why. */
  GHSRV_CANCEL_REFUSED,
  /** HTTP/2: the application asked of it what only HTTP/1.1 can do, and the
   *  stream was reset `HTTP_1_1_REQUIRED` (RFC 9113 section 7). */
  GHSRV_CANCEL_HTTP11_REQUIRED
} GHSRV_CancelCause;

/** @brief Why a connection's protocol ended, as far as HTTP can say. */
typedef enum GHSRV_ConnectionCause {
  /** In order: a response that closes it, or nothing went wrong. */
  GHSRV_CONNECTION_NONE = 0,
  GHSRV_CONNECTION_TIMEOUT,     ///< ::GHSRV_TimeoutKind says which.
  GHSRV_CONNECTION_LIMIT,       ///< ::GHSRV_LimitKind says which.
  GHSRV_CONNECTION_CODEC_ERROR, ///< The peer broke the protocol.
  GHSRV_CONNECTION_PEER_RESET,  ///< The peer reset the connection.
  GHSRV_CONNECTION_PEER_CLOSED, ///< The peer closed its side first.
  GHSRV_CONNECTION_GOAWAY_RECEIVED, ///< HTTP/2: the client's, with a code.
  GHSRV_CONNECTION_DRAIN,       ///< A stop, in order.
  GHSRV_CONNECTION_STOPPED_AT_DEADLINE, ///< A stop whose time ran out.
  GHSRV_CONNECTION_RENEGOTIATION, ///< The TLS peer asked to renegotiate.
  GHSRV_CONNECTION_INTERNAL,      ///< This library's own fault.
  /** A request was refused, and the protocol ends with it;
   *  ::GHSRV_RefusalCause says why. */
  GHSRV_CONNECTION_REFUSED,
  GHSRV_CONNECTION_OUT_OF_MEMORY, ///< Memory ran out.
  /** The application failed or aborted the request the connection carried. */
  GHSRV_CONNECTION_APPLICATION
} GHSRV_ConnectionCause;

/**
 * @brief Which cap a connection passed.
 *
 * From 1, a value is the index of a field of ::GHSRV_Limits plus one
 * (::ghsrv_limits_name of the value less one); from
 * ::GHSRV_LIMIT_METHOD on, a cap of the protocol layer's that no setting
 * changes.
 */
typedef enum GHSRV_LimitKind {
  GHSRV_LIMIT_NONE = 0,
  GHSRV_LIMIT_BODY_MAX_BYTES = 1, ///< GHSRV_Limits::body_max_bytes.
  GHSRV_LIMIT_PHA_MAX_BUFFERED_BYTES = 8, ///< GHSRV_Limits::pha_max_buffered_bytes.
  GHSRV_LIMIT_METHOD = 1000,      ///< The method's length.
  GHSRV_LIMIT_TARGET,             ///< The request target's.
  GHSRV_LIMIT_FIELD_SECTION,      ///< The field section's size or count.
  GHSRV_LIMIT_CHUNK_LINE,         ///< A chunk's size or extension.
  GHSRV_LIMIT_TRAILER_SECTION,    ///< The trailer section's.
  /** HTTP/2: more resets, refusals or control frames in an interval than an
   *  honest client sends (`GOAWAY ENHANCE_YOUR_CALM`). */
  GHSRV_LIMIT_H2_CALM,
  /** A WebSocket frame or message too large, or a message in too many frames
   *  (Close 1009). */
  GHSRV_LIMIT_WS_SIZE,
  /** Too many WebSocket control frames in an interval (Close 1008). */
  GHSRV_LIMIT_WS_CALM
} GHSRV_LimitKind;

/**
 * @brief How a WebSocket ended, by the status code of its end (RFC 6455
 *        section 7.4.1): the peer's Close, or this server's where the peer
 *        sent none.
 */
typedef enum GHSRV_WsEndClass {
  GHSRV_WS_END_NORMAL = 1,   ///< 1000.
  GHSRV_WS_END_GOING_AWAY,   ///< 1001.
  GHSRV_WS_END_PROTOCOL,     ///< 1002, 1003, 1007 and 1010.
  GHSRV_WS_END_NO_STATUS,    ///< 1005: a Close with no code.
  GHSRV_WS_END_ABNORMAL,     ///< 1006: no Close came.
  GHSRV_WS_END_POLICY,       ///< 1008.
  GHSRV_WS_END_TOO_BIG,      ///< 1009.
  GHSRV_WS_END_INTERNAL,     ///< 1011.
  GHSRV_WS_END_OTHER         ///< Any other code, the application's own among them.
} GHSRV_WsEndClass;

/** @brief Room for an array indexed by ::GHSRV_WsEndClass. */
#define GHSRV_WS_END_COUNT (GHSRV_WS_END_OTHER + 1)

/** @brief What a connection was given to. */
typedef enum GHSRV_ServedProtocol {
  /** Nothing: it ended before ALPN or its first octets decided. */
  GHSRV_SERVED_NONE = 0,
  GHSRV_SERVED_HTTP1, ///< HTTP/1.0 and HTTP/1.1.
  GHSRV_SERVED_HTTP2, ///< HTTP/2, by ALPN or prior knowledge.
  GHSRV_SERVED_HOOK   ///< An application's own protocol, by ALPN.
} GHSRV_ServedProtocol;

/** @brief Room for an array indexed by ::GHSRV_ServedProtocol. */
#define GHSRV_SERVED_COUNT (GHSRV_SERVED_HOOK + 1)

/** @brief What a running server was asked to change. */
typedef enum GHSRV_ReloadKind {
  GHSRV_RELOAD_SETTINGS = 1, ///< ::ghsrv_server_reload_settings.
  GHSRV_RELOAD_TLS,          ///< ::ghsrv_server_reload_tls.
  GHSRV_RELOAD_TICKET_KEY    ///< ::ghsrv_server_rotate_ticket_key.
} GHSRV_ReloadKind;

/** @brief Room for an array indexed by ::GHSRV_ReloadKind. */
#define GHSRV_RELOAD_COUNT (GHSRV_RELOAD_TICKET_KEY + 1)

/** @brief What an event is of (GHSRV_Event). */
typedef enum GHSRV_EventKind {
  /** A listener closed itself: its socket could accept no more, for
   *  `os_error`. Nothing listens there until the application listens again. */
  GHSRV_EVENT_LISTENER_FAILED = 1,
  /** An accept failed for want of a resource, `os_error`; the listener waits
   *  `delay_ms` before the next. */
  GHSRV_EVENT_ACCEPT_BACKOFF,
  /** A listener given back with ::ghsrv_server_close_listener has closed its
   *  socket: its address can be listened on again. Once for each, however many
   *  are closed at a time and however short memory is, and after a stop has
   *  begun too, as long as the server has a loop to tell it. One that closes
   *  when the last loop has gone is not told and is counted in
   *  `reports_dropped`. */
  GHSRV_EVENT_LISTENER_CLOSED,
  /** ::ghsrv_server_stop was called, for the first time; `drain_ms`. */
  GHSRV_EVENT_STOP_BEGUN,
  /** A stop has finished, and its time had run out: `connections` were ended
   *  by it, and `requests` on them canceled. A stop whose connections all
   *  ended in time has no such event. */
  GHSRV_EVENT_DRAIN_DEADLINE,
  /** The running server was asked to change `reload`; `applied` says whether
   *  it did, and `result` why not. */
  GHSRV_EVENT_RELOADED,
  /** This library found `count` of its own invariants broken, in `place`:
   *  a defect to report, with the connection or call that met it ended. */
  GHSRV_EVENT_INTERNAL_ERROR
} GHSRV_EventKind;

/** @brief Where in this library an invariant was found broken. */
typedef enum GHSRV_InternalErrorPlace {
  GHSRV_PLACE_HTTP1 = 1,  ///< An HTTP/1.1 connection's engine or session.
  GHSRV_PLACE_HTTP2,      ///< An HTTP/2 connection's.
  GHSRV_PLACE_CONNECTION, ///< Between a connection and its protocol.
  GHSRV_PLACE_ACCEPT      ///< As a connection was accepted.
} GHSRV_InternalErrorPlace;

/** @brief Room for an array indexed by ::GHSRV_InternalErrorPlace. */
#define GHSRV_PLACE_COUNT (GHSRV_PLACE_ACCEPT + 1)

/** @brief Which of the application's hooks was called (report.h). */
typedef enum GHSRV_HookKind {
  GHSRV_HOOK_REQUEST = 1, ///< GHSRV_ObserveConfig::on_request.
  GHSRV_HOOK_CONNECTION,  ///< GHSRV_ObserveConfig::on_connection.
  GHSRV_HOOK_EVENT        ///< GHSRV_ObserveConfig::on_event.
} GHSRV_HookKind;

/** @brief Room for an array indexed by ::GHSRV_HookKind. */
#define GHSRV_HOOK_COUNT (GHSRV_HOOK_EVENT + 1)

/** @brief How the question of one certificate's revocation ended, where the
 *         server had to fetch the answer. */
typedef enum GHSRV_RevocationEnd {
  GHSRV_REVOCATION_ANSWERED = 1, ///< An answer was fetched and given to TLS.
  GHSRV_REVOCATION_UNAVAILABLE,  ///< None could be; the policy decides.
  GHSRV_REVOCATION_ABANDONED     ///< The connection ended first.
} GHSRV_RevocationEnd;

/** @brief Room for an array indexed by ::GHSRV_RevocationEnd. */
#define GHSRV_REVOCATION_END_COUNT (GHSRV_REVOCATION_ABANDONED + 1)

/** @brief Room for an array indexed by the hundreds of a status: slots 2 to
 *         5 are used. */
#define GHSRV_STATUS_CLASS_COUNT 6

/** @brief Every HTTP/2 error code but the registered ones (RFC 9113 section
 *         7), which are 0 to 13. A code is a number the sender chooses, so one
 *         a client made up is counted, and reported, as this one value. */
#define GHSRV_H2_CODE_OTHER 14

/** @brief Room for an array indexed by an HTTP/2 error code: a registered one,
 *         or ::GHSRV_H2_CODE_OTHER. */
#define GHSRV_H2_CODE_COUNT (GHSRV_H2_CODE_OTHER + 1)

/**
 * @brief What one engine has counted since it was made.
 *
 * Each count only rises. ::ghsrv_engine_stats fills it.
 */
typedef struct GHSRV_EngineStats {
  size_t size; ///< sizeof(GHSRV_EngineStats), as the library has it.
  /** Requests refused by the engine, once each, by ::GHSRV_RefusalCause. */
  uint64_t refusals[GHSRV_REFUSAL_COUNT];
  /** Final response heads the engine accepted or wrote itself, by the
   *  hundreds of their status. No 1xx is counted. */
  uint64_t responses[GHSRV_STATUS_CLASS_COUNT];
  /** Timeouts that fired, whatever came of them, by ::GHSRV_TimeoutKind. */
  uint64_t timeouts[GHSRV_TIMEOUT_COUNT];
  /** HTTP/2: RST_STREAM and GOAWAY frames each way, by error code; of the
   *  resets received, those that ended a stream. */
  uint64_t h2_resets_sent[GHSRV_H2_CODE_COUNT];
  uint64_t h2_resets_received[GHSRV_H2_CODE_COUNT];
  uint64_t h2_goaways_sent[GHSRV_H2_CODE_COUNT];
  uint64_t h2_goaways_received[GHSRV_H2_CODE_COUNT];
  /** Invariants of this library found broken (::ghsrv_engine_internal_errors). */
  uint64_t internal_errors;
} GHSRV_EngineStats;

/**
 * @brief Why an engine's connection ended, as far as the engine can tell.
 *
 * The first cause that is not an orderly one is kept; what follows from it,
 * a peer that then does not read, changes nothing.
 */
typedef struct GHSRV_EngineEnd {
  GHSRV_ConnectionCause cause;
  GHSRV_TimeoutKind timeout;  ///< With ::GHSRV_CONNECTION_TIMEOUT; else 0.
  GHSRV_LimitKind limit;      ///< With ::GHSRV_CONNECTION_LIMIT; else 0.
  GHSRV_RefusalCause refusal; ///< The refusal that ended it; 0 for none.
  /** HTTP/2: the error code of the GOAWAY that ended it: the client's with
   *  ::GHSRV_CONNECTION_GOAWAY_RECEIVED, and then any number at all; the
   *  server's with every other. */
  uint32_t h2_code;
  /** HTTP/1.1: the status last written with `Connection: close`; 0 for none. */
  uint16_t status;
} GHSRV_EngineEnd;

/**
 * @brief What a server has counted since it was made.
 *
 * Each count only rises, and an event is counted once, where it is decided.
 * A connection's are added when a call into it returns, so a reader sees them
 * a moment later, and all of them once the connection has ended. Copies of
 * two counts are not taken at one instant: what must balance (every request
 * dispatched has ended) does so when the server is at rest.
 */
typedef struct GHSRV_ServerCounts {
  /** Connections by what they were first given to. */
  uint64_t connections_by_protocol[GHSRV_SERVED_COUNT];
  /** Requests handed to the handler or to the WebSocket hook. */
  uint64_t requests_dispatched;
  /** Those, once ended, by ::GHSRV_RequestOutcome. */
  uint64_t requests_ended[GHSRV_REQUEST_OUTCOME_COUNT];
  /** As in ::GHSRV_EngineStats, over every connection. */
  uint64_t refusals[GHSRV_REFUSAL_COUNT];
  uint64_t responses[GHSRV_STATUS_CLASS_COUNT];
  uint64_t timeouts[GHSRV_TIMEOUT_COUNT];
  uint64_t h2_resets_sent[GHSRV_H2_CODE_COUNT];
  uint64_t h2_resets_received[GHSRV_H2_CODE_COUNT];
  uint64_t h2_goaways_sent[GHSRV_H2_CODE_COUNT];
  uint64_t h2_goaways_received[GHSRV_H2_CODE_COUNT];
  /** WebSockets that have ended, by ::GHSRV_WsEndClass. */
  uint64_t websockets_ended[GHSRV_WS_END_COUNT];
  /** Certificates whose revocation had to be asked for, and how each question
   *  ended, by ::GHSRV_RevocationEnd. */
  uint64_t revocation_asked;
  uint64_t revocation_ended[GHSRV_REVOCATION_END_COUNT];
  uint64_t revocation_dials;  ///< Connections opened to ask.
  uint64_t revocation_shared; ///< Questions that joined a fetch under way.
  /** Cancel watches called (::ghsrv_request_watch_cancel). */
  uint64_t cancel_watches_fired;
  /** Fiber calls that returned ::GHSRV_FIBER_DEADLINE. */
  uint64_t fiber_deadlines;
  /** Changes applied, and changes refused, by ::GHSRV_ReloadKind. */
  uint64_t reloads[GHSRV_RELOAD_COUNT];
  uint64_t reloads_refused[GHSRV_RELOAD_COUNT];
  /** Reports given to the application, by ::GHSRV_HookKind, and reports that
   *  could not be: there was no memory, or the loop was ending. */
  uint64_t hook_calls[GHSRV_HOOK_COUNT];
  uint64_t reports_dropped;
} GHSRV_ServerCounts;

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHSRV_OBSERVE_H
