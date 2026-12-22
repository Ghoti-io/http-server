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
 * The reports a server gives (report.h): what is kept of each connection for
 * them, the one function that fills each kind, and their delivery.
 *
 * A connection's reports go through one queue, in order, and are given to the
 * application by ::ghsrv_observed_deliver, which its driver calls when it has
 * nothing half done. Inside a call of the application's, and on a fiber's
 * stack, nothing is given: the queue is posted to the connection's loop and
 * given there. The queue holds the
 * requests themselves, each with a reference, so that a report needs no memory
 * at the time it falls due; only a request refused before there was a request
 * object needs some, and one that cannot have it is counted as dropped.
 *
 * Everything runs on the connection's loop thread.
 */

#ifndef GHOTI_IO_GHSRV_SRC_OBSERVE_OBSERVE_INTERNAL_H
#define GHOTI_IO_GHSRV_SRC_OBSERVE_OBSERVE_INTERNAL_H

#include <ghoti.io/http-server/macros.h>

#include <ghoti.io/http-server/allocator.h>
#include <ghoti.io/http-server/engine.h>
#include <ghoti.io/http-server/observe.h>
#include <ghoti.io/http-server/report.h>
#include <ghoti.io/http-server/server.h>

#include "../request/request_internal.h"

#include <ghoti.io/cutil/atomic.h>
#include <ghoti.io/cutil/loop.h>

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

struct GHSRV_TlsRecord;

/** @brief A server's side of it: what was asked for, and the numbers given
 *         out. It outlives every connection. */
typedef struct GHSRV_Observer {
  GHSRV_ObserveConfig config;
  GHSRV_ServerCounts * counts; ///< Where a dropped report is counted.
  uint64_t connections;        ///< The last connection's number; atomic.
  uint64_t requests;           ///< The last request's; atomic.
  /** Connections that have ended with reports still to give, and the server's
   *  own events on their way to a loop: each needs the server until it is
   *  done. */
  GCU_Atomic_Size posted;
  /** What a stop's deadline ended, for its event; atomic. */
  uint64_t cut_connections;
  uint64_t cut_requests;
} GHSRV_Observer;

/** @brief What an event is made of; borrowed for the call. */
typedef struct GHSRV_EventFacts {
  GHSRV_EventKind kind;
  const char * listener; ///< NULL for none.
  int os_error;
  uint64_t delay_ms;
  uint64_t drain_ms;
  uint64_t connections;
  uint64_t requests;
  uint64_t count;
  GHSRV_ReloadKind reload;
  GHSRV_Result result;
  GHSRV_InternalErrorPlace place;
} GHSRV_EventFacts;

/** @brief What a request's report is made of; borrowed for the call. */
typedef struct GHSRV_RequestFacts {
  uint64_t id;
  const GHSRV_RequestHead * head; ///< NULL when none was read.
  unsigned major; ///< 0 when it is not known.
  unsigned minor;
  uint64_t request_bytes;
  uint64_t response_bytes;
  uint64_t duration_ms;
  uint64_t first_byte_ms;
  GHSRV_RequestOutcome outcome;
  GHSRV_CancelCause cancel;
  GHSRV_TimeoutKind timeout;
  GHSRV_RefusalCause refusal;
  unsigned status;
  GHSRV_EarlyMark early;
  const struct GHSRV_TlsRecord * tls; ///< NULL in the clear.
  int https;
  /** The client's address; NULL when it is not known. */
  const GCU_Socket_Address * client;
  int client_has_port;
  GHSRV_ClientSource client_source;
  const char * label; ///< NULL for none.
} GHSRV_RequestFacts;

/** @brief What a connection's report is made of, beside what its record
 *         holds. */
typedef struct GHSRV_ConnectionFacts {
  uint64_t bytes_in;
  uint64_t bytes_out;
  uint64_t duration_ms;
  GHSRV_ServedProtocol protocol;
  GNIO_EndReason reason;
  int timed_out;
  GNIO_Timeout timer; ///< With `timed_out`.
  GHSRV_EngineEnd end; ///< What the engine said, or the driver for it.
  int upgraded;
  int tls;
  GTLS_Result tls_failure;
  unsigned tls_alert;
  GTLS_ClientAuthStatus client_auth;
  uint16_t tls_version;
  uint16_t tls_suite;
  int has_addresses;
  GCU_Socket_Address peer;
  GCU_Socket_Address local;
} GHSRV_ConnectionFacts;

/** @brief One connection, for as long as anything of it is to be reported. */
typedef struct GHSRV_ObservedConn {
  GHSRV_Observer * to;
  const GHSRV_Allocator * allocator;
  GCU_Loop * loop;
  uint64_t id;
  char listener[GHSRV_REPORT_LISTENER_MAX + 1];
  int resumed;            ///< The TLS handshake resumed a session.
  /** The connection's TLS, the driver's to hold; NULL in the clear. */
  const struct GHSRV_TlsRecord * tls;
  uint64_t requests;      ///< Numbered so far.
  /** Broken invariants not yet told of, by where they were found. */
  uint64_t errors[GHSRV_PLACE_COUNT];
  int has_ended;          ///< `facts` say how; without them it has no report.
  GHSRV_ConnectionFacts facts;
  GHSRV_ReportNode ending; ///< Its own place in the queue: the last.
  int open;               ///< The connection still holds this.
  int delivering;         ///< A hook is running.
  int posted;             ///< `op` is on its way.
  int waited;             ///< Counted in GHSRV_Observer::posted.
  GCU_Loop_Op op;
  GHSRV_ReportNode * first;
  GHSRV_ReportNode ** last;
} GHSRV_ObservedConn;

/** @brief Take what the application asked for. */
void ghsrv_observer_init(GHSRV_Observer * observer,
    const GHSRV_ObserveConfig * config, GHSRV_ServerCounts * counts);

/** @brief The observer of a server, for the tests. */
GHSRV_Observer * ghsrv_server_observer(GHSRV_Server * server);

/** @brief For the tests: run @p fn at the end of a stop, before its last use
 *         of the server; NULL for nothing. Set while no stop runs. */
void ghsrv_server_test_stop_returning(void (*fn)(void * user), void * user);

/** @brief Whether any report of a connection or its requests is wanted. */
int ghsrv_observer_wants(const GHSRV_Observer * observer);

/**
 * @brief Begin a connection's record.
 * @param listener Its listener's name; NULL for none.
 * @param[out] out_conn The record; NULL when nothing is wanted.
 * @return ::GHSRV_OK; ::GHSRV_ERR_OOM.
 */
GHSRV_Result ghsrv_observed_open(GHSRV_Observer * observer,
    const GHSRV_Allocator * allocator, GCU_Loop * loop, const char * listener,
    GHSRV_ObservedConn ** out_conn);

/** @brief The connection is over: give what is queued and, when `facts` were
 *         set, its own report, as ::ghsrv_observed_deliver does; and free the
 *         record when nothing of it is left to give. NULL does nothing. */
void ghsrv_observed_close(GHSRV_ObservedConn * conn, int in_call);

/** @brief A number for a request that begins; 0 for a NULL @p conn. */
uint64_t ghsrv_observed_request_id(GHSRV_ObservedConn * conn);

/** @brief A request has ended: its report is due. Takes a reference to it
 *         until the report has been given. */
void ghsrv_observed_ended(GHSRV_ObservedConn * conn, GHSRV_Request * request);

/** @brief The same for a request that was never made: filled from @p facts at
 *         once (`id` is given here), and dropped when there is no memory.
 * @return The report, for a status not yet known, valid until the next
 *         delivery; NULL when there is none. */
GHSRV_RequestReport * ghsrv_observed_refused(
    GHSRV_ObservedConn * conn, GHSRV_RequestFacts * facts);

/**
 * @brief Give what is queued, in order, or have the loop give it.
 *
 * With @p in_call, a call of the application's may be on the stack below, and
 * the hook is not run: it is the loop's to run, once that call has returned.
 * The same on a fiber. A post that is refused leaves the queue for the next
 * delivery, the connection's close at the latest.
 *
 * Called with nothing of the connection's on the stack below that a hook's
 * calls could change: they may end the connection, and @p conn with it. NULL
 * does nothing.
 */
void ghsrv_observed_deliver(GHSRV_ObservedConn * conn, int in_call);

/** @brief Invariants found broken on a connection: an event is due. */
void ghsrv_observed_errors(
    GHSRV_ObservedConn * conn, GHSRV_InternalErrorPlace place, uint64_t count);

/**
 * @brief Tell the application of an event a loop met, now. NULL does nothing.
 *
 * Called on a loop's thread, with no lock held, not inside a call of the
 * application's nor on a fiber, and with nothing half done that a stop, a
 * reload or another call into the server could change. What a call into the
 * server leads to goes through its queue instead (server/events.h).
 */
void ghsrv_observer_event(
    GHSRV_Observer * observer, const GHSRV_EventFacts * facts);

/** @brief Count and call the hook of an event already filled, which must have
 *         been asked for. Where ::ghsrv_observer_event may be called. */
void ghsrv_observer_give(GHSRV_Observer * observer, const GHSRV_Event * event);

/** @brief Fill an event: the only place that does. */
void ghsrv_report_event(const GHSRV_EventFacts * facts, GHSRV_Event * out);

/** @brief Fill a connection's report: the only place that does. */
void ghsrv_report_connection(
    const GHSRV_ObservedConn * conn, GHSRV_ConnectionReport * out);

/** @brief Fill a request's report: the only place that does. */
void ghsrv_report_request(const GHSRV_ObservedConn * conn,
    const GHSRV_RequestFacts * facts, GHSRV_RequestReport * out);

/** @brief For the tests: refuse the next @p n posts of a queue. */
void ghsrv_observed_test_refuse_posts(size_t n);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHSRV_SRC_OBSERVE_OBSERVE_INTERNAL_H
