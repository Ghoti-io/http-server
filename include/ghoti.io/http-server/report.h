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
 * @file report.h
 *
 * What a server tells the application of each request: one report, when the
 * library is done with it.
 *
 * **Nothing in a report is the client's text**, with one exception that is
 * asked for. A report is numbers, enumerations, flags and binary addresses;
 * its strings are the application's own (the listener's name and the request's
 * label). A number the client chose is not in it either: an error code of no
 * registry is one value for them all. It holds no pointer, no field value, no
 * authority, no server name
 * and no query. The path, up to its query, is given only when
 * GHSRV_ObserveConfig::include_path asks for it, because what a path says is
 * the application's to judge: it can carry a password-reset token as easily as
 * a page's name. A path is the client's octets as they arrived: escape it
 * before writing it anywhere a line break or a quote means something.
 *
 * **When a hook runs.** On a loop's thread, once for each report or event,
 * **never inside a call the application has made into this library** and never
 * on the stack of a fiber. A lock of the application's may therefore be held
 * over any call, whatever its hooks take. What a call ends or leads to is
 * told by a loop after the call has returned; until everything a loop has been
 * given to tell has been told, the server is not destroyed.
 *
 * A request's and a connection's hook runs on that connection's loop, with none
 * of its work half done: its requests in the order they ended, and then the
 * connection. An event that a loop met (a listener's, an invariant found
 * broken) is told there and then. One that a call into the server led to (a
 * stop, a stop's end, a reload) is told by one loop, the first the server was
 * given that is not being destroyed, one at a time in the order they happened.
 * It is not passed over while it is busy: a hook or a handler that holds that
 * loop up delays these events, although the server's other loops are free. So
 * hooks of two loops may run at the same time, and a connection another loop
 * closed may be reported before the stop that closed it. What a hook itself
 * leads to is told on a later turn of the loop, which does its other work in
 * between.
 *
 * Before the server has a loop such events wait for one. When none is left and
 * none can come, because the server is stopping, they are dropped, and counted
 * (`reports_dropped`). So is one that comes while 256 are untold, the one whose
 * hook is running among them; a stop, and the close of a listener given back,
 * are told of past that and are not among them. A server that never
 * was stopped nor has a loop left is destroyed with what waits untold: it does
 * not hold the server, and is in no count, as the counts go with the server. To
 * have it counted, stop the server first and read them before the destroy.
 *
 * Where the application destroys a loop of its own, what was still to be told
 * there is told inside that destroy, which is the last of the loop; do not hold
 * a lock over it that a hook takes. What those hooks lead to goes to another
 * loop, or, with none left, waits or is dropped as above.
 *
 * **What a hook may do.** Anything but block, which stalls every connection
 * of its loop, or destroy the server. It may make request calls, read the
 * server's counts and stop the server.
 */

#ifndef GHOTI_IO_GHSRV_REPORT_H
#define GHOTI_IO_GHSRV_REPORT_H

#include <ghoti.io/http-server/macros.h>

#include <ghoti.io/http-server/observe.h>
#include <ghoti.io/http-server/request.h>

#include <ghoti.io/cutil/socket.h>
#include <ghoti.io/net/conn.h>
#include <ghoti.io/tls/conn.h>

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** @brief The most bytes of a listener's name a report carries; a longer one
 *         is cut. */
#define GHSRV_REPORT_LISTENER_MAX 63

/** @brief The most bytes of a path a report carries. */
#define GHSRV_REPORT_PATH_MAX 255

/** @brief The HTTP version of a request. */
typedef enum GHSRV_HttpVersion {
  GHSRV_VERSION_UNKNOWN = 0, ///< No well-formed head was read.
  GHSRV_VERSION_HTTP10,      ///< HTTP/1.0.
  GHSRV_VERSION_HTTP11,      ///< HTTP/1.1.
  GHSRV_VERSION_HTTP2        ///< HTTP/2.
} GHSRV_HttpVersion;

/** @brief A request's method, as one of a fixed set. */
typedef enum GHSRV_MethodKind {
  GHSRV_METHOD_UNKNOWN = 0, ///< No well-formed head was read.
  GHSRV_METHOD_GET,         ///< The methods of RFC 9110 section 9.3,
  GHSRV_METHOD_HEAD,
  GHSRV_METHOD_POST,
  GHSRV_METHOD_PUT,
  GHSRV_METHOD_DELETE,
  GHSRV_METHOD_CONNECT,
  GHSRV_METHOD_OPTIONS,
  GHSRV_METHOD_TRACE,
  GHSRV_METHOD_PATCH,       ///< and of RFC 5789.
  GHSRV_METHOD_OTHER        ///< Any other; which is not said.
} GHSRV_MethodKind;

/**
 * @brief One request, when the library is done with it.
 *
 * There is one for each request the application was handed, when its response
 * has ended or it has been canceled, whether or not the application has
 * released it yet; and one for each request the library answered or refused
 * itself, whose `outcome` is ::GHSRV_REQUEST_ENGINE_ANSWERED.
 */
typedef struct GHSRV_RequestReport {
  size_t size; ///< sizeof(GHSRV_RequestReport), as the library has it.
  /** Numbers given in order, from 1, over the whole server. */
  uint64_t request_id;
  uint64_t connection_id;
  /** Octets of content the client sent that were taken, and of the
   *  response's content that were given to the connection: no head, no
   *  framing, and nothing of a WebSocket's. A response the library writes
   *  itself counts none. */
  uint64_t request_bytes;
  uint64_t response_bytes;
  /** From the head's arrival to the end, and to the final response head (0
   *  when there was none). Of a request the library answered itself, 0. */
  uint64_t duration_ms;
  uint64_t first_byte_ms;
  GHSRV_HttpVersion version;
  GHSRV_MethodKind method;
  GHSRV_RequestOutcome outcome;
  GHSRV_CancelCause cancel;   ///< What canceled it, if anything did.
  GHSRV_TimeoutKind timeout;  ///< The timeout that did, or 0.
  GHSRV_RefusalCause refusal; ///< The refusal that ended it, or 0.
  /** The final status sent, the library's own among them; 0 for none. */
  uint16_t status;
  /** The TLS version and cipher suite, as on the wire; 0 in the clear. */
  uint16_t tls_version;
  uint16_t tls_suite;
  GTLS_ClientAuthStatus client_auth; ///< Client authentication's outcome.
  GHSRV_EarlyMark early;             ///< How it stood to early data.
  bool tls;     ///< The connection is TLS.
  bool resumed; ///< And its handshake resumed a session.
  bool https;   ///< The client's scheme: a listed proxy's word, or `tls`.
  /** The client's address is known: `client`. It is not when a proxy named the
   *  client by something else, or named none, nor for a request refused before
   *  what a listed proxy says of it was read. */
  bool has_client;
  bool has_path;       ///< `path` is given.
  bool path_truncated; ///< And is not all of it.
  GHSRV_ClientSource client_source; ///< Who says so.
  /** Its port is 0 when a proxy gave none. */
  GCU_Socket_Address client;
  /** The listener's name, NUL-terminated. */
  char listener[GHSRV_REPORT_LISTENER_MAX + 1];
  /** The label the application gave it (::ghsrv_request_set_label) before it
   *  ended, "" for none. */
  char label[GHSRV_LABEL_MAX + 1];
  /** The path of the target as it arrived, not decoded, up to its query, and
   *  NUL-terminated; "" unless asked for, for a target that is no path (`*`),
   *  and for CONNECT. */
  char path[GHSRV_REPORT_PATH_MAX + 1];
} GHSRV_RequestReport;

/** @brief Given each request's report, valid during the call. */
typedef void (*GHSRV_RequestReportFn)(
    void * user_data, const GHSRV_RequestReport * report);

/**
 * @brief One connection, when it has ended.
 *
 * There is one for each connection a listener's settings took, a TLS
 * handshake that failed among them; the report of each of its requests came
 * before. A connection refused at the accept (over a cap, or for want of
 * memory) was never one, and is only counted (GHSRV_ServerStats::net).
 */
typedef struct GHSRV_ConnectionReport {
  size_t size; ///< sizeof(GHSRV_ConnectionReport), as the library has it.
  uint64_t connection_id; ///< As in its requests' reports.
  uint64_t requests;      ///< The requests begun on it: one report each.
  /** Octets read from it and written to it, TLS's own among them. */
  uint64_t bytes_in;
  uint64_t bytes_out;
  uint64_t duration_ms; ///< From the accept to the end.
  GHSRV_ServedProtocol protocol; ///< What it was given to.
  /** How the transport saw it end. */
  GNIO_EndReason reason;
  /** The timer of the connection layer's that ended it, when `timed_out`. An
   *  HTTP timeout runs on the deadline, and `timeout` says which it was. */
  GNIO_Timeout timer;
  /** Why, as HTTP sees it, and more of it: see each value. */
  GHSRV_ConnectionCause cause;
  GHSRV_TimeoutKind timeout;  ///< With ::GHSRV_CONNECTION_TIMEOUT; else 0.
  GHSRV_LimitKind limit;      ///< With ::GHSRV_CONNECTION_LIMIT; else 0.
  GHSRV_RefusalCause refusal; ///< The refusal that ended it; 0 for none.
  /** HTTP/2: the error code of the GOAWAY that ended it, the client's with
   *  ::GHSRV_CONNECTION_GOAWAY_RECEIVED: a registered one, or
   *  ::GHSRV_H2_CODE_OTHER for any other. */
  uint32_t h2_code;
  /** Why TLS failed; `GTLS_OK` when it did not, or in the clear. */
  GTLS_Result tls_failure;
  unsigned tls_alert; ///< The alert this end sent when it did; 0 for none.
  GTLS_ClientAuthStatus client_auth; ///< Client authentication's outcome.
  /** HTTP/1.1: the status written with `Connection: close`; 0 for none. */
  uint16_t status;
  /** The TLS version and cipher suite, as on the wire; 0 when none was agreed
   *  on, and in the clear. */
  uint16_t tls_version;
  uint16_t tls_suite;
  bool timed_out; ///< `timer` ended it.
  bool tls;       ///< It is TLS, whether or not the handshake completed.
  bool resumed;   ///< And its handshake resumed a session.
  bool upgraded;  ///< An HTTP/1.1 connection that became a WebSocket.
  bool has_addresses; ///< `peer` and `local` are known.
  /** The client, and what it connected to: a PROXY header's word where the
   *  listener takes one. */
  GCU_Socket_Address peer;
  GCU_Socket_Address local;
  /** The listener's name, NUL-terminated. */
  char listener[GHSRV_REPORT_LISTENER_MAX + 1];
} GHSRV_ConnectionReport;

/** @brief Given each connection's report, valid during the call. */
typedef void (*GHSRV_ConnectionReportFn)(
    void * user_data, const GHSRV_ConnectionReport * report);

/** @brief Something that happened to the server, and no one connection or
 *         request. Each ::GHSRV_EventKind says which fields it sets; the rest
 *         are 0. */
typedef struct GHSRV_Event {
  size_t size; ///< sizeof(GHSRV_Event), as the library has it.
  GHSRV_EventKind kind;
  int os_error;         ///< The system's error number; 0 for memory.
  uint64_t delay_ms;    ///< An accept's pause.
  uint64_t drain_ms;    ///< The time a stop was given.
  uint64_t connections; ///< Ended by the drain deadline.
  uint64_t requests;    ///< Canceled by it.
  uint64_t count;       ///< Of the errors.
  GHSRV_ReloadKind reload;
  GHSRV_Result result; ///< Of the reload.
  GHSRV_InternalErrorPlace place;
  bool applied; ///< `result` is ::GHSRV_OK.
  /** The listener it is about, NUL-terminated; "" for none. */
  char listener[GHSRV_REPORT_LISTENER_MAX + 1];
} GHSRV_Event;

/** @brief Given each event, valid during the call. */
typedef void (*GHSRV_EventFn)(void * user_data, const GHSRV_Event * event);

/** @brief What the application asks to be told. All zero: nothing. */
typedef struct GHSRV_ObserveConfig {
  GHSRV_RequestReportFn on_request; ///< Each request's end; may be NULL.
  /** Each connection's end; may be NULL. */
  GHSRV_ConnectionReportFn on_connection;
  GHSRV_EventFn on_event;           ///< Each event; may be NULL.
  void * user_data;                 ///< Given to all three.
  /** Give each request's path, less its query, in its report. */
  bool include_path;
} GHSRV_ObserveConfig;

/**
 * @name Names
 *
 * What a report says, in words: each is lower case, static and the same in
 * every version, and where the server counts the same thing it is the last
 * part of that count's name (::ghsrv_stats_visit). Never NULL: `none` for the
 * 0 of a field that does not apply, and `unknown` for a value that is not one
 * of the enumeration's.
 * @{
 */
/** @brief How a request ended. */
GHSRV_API const char * ghsrv_request_outcome_name(GHSRV_RequestOutcome value);
/** @brief What canceled a request. */
GHSRV_API const char * ghsrv_cancel_cause_name(GHSRV_CancelCause value);
/** @brief Why a request was refused. */
GHSRV_API const char * ghsrv_refusal_cause_name(GHSRV_RefusalCause value);
/** @brief A timeout. */
GHSRV_API const char * ghsrv_timeout_kind_name(GHSRV_TimeoutKind value);
/** @brief Why a connection ended. */
GHSRV_API const char * ghsrv_connection_cause_name(GHSRV_ConnectionCause value);
/** @brief What a connection was given to. */
GHSRV_API const char * ghsrv_served_protocol_name(GHSRV_ServedProtocol value);
/** @brief What a reload was of. */
GHSRV_API const char * ghsrv_reload_kind_name(GHSRV_ReloadKind value);
/** @brief An event. */
GHSRV_API const char * ghsrv_event_kind_name(GHSRV_EventKind value);
/** @brief Where an invariant was broken. */
GHSRV_API const char * ghsrv_internal_error_place_name(GHSRV_InternalErrorPlace value);
/** @brief An HTTP version, as in a request line. */
GHSRV_API const char * ghsrv_http_version_name(GHSRV_HttpVersion value);
/** @brief A method; `OTHER` for one that is not in the set. */
GHSRV_API const char * ghsrv_method_kind_name(GHSRV_MethodKind value);
/** @brief The cap a connection passed: a setting's name (::ghsrv_limits_name)
 *         or the protocol layer's. */
GHSRV_API const char * ghsrv_limit_kind_name(GHSRV_LimitKind value);
/** @} */

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHSRV_REPORT_H
