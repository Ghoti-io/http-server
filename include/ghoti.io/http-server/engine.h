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
 * @file engine.h
 *
 * The protocol engines: HTTP/1.1 and HTTP/2 as state machines with no socket,
 * clock or thread of their own, in either role.
 *
 * An engine is told everything. Bytes from the peer go in with
 * ::ghsrv_engine_feed and the end of them with ::ghsrv_engine_finish; bytes
 * for the peer come out of ::ghsrv_engine_output; what the application does
 * comes in through the calls under *Application calls*. Whatever drives it
 * (the server's own event loop, or a test's scripted peer and virtual clock)
 * moves the bytes and keeps the time. Cut the input anywhere and tell the
 * same times, and the engine reports the same events and writes the same
 * bytes, which is what lets every rule be tested byte for byte.
 *
 * **Time.** Every call that can start, advance or end a wait takes the
 * monotonic clock, `now_ms`, in milliseconds: the creation, every call that
 * takes bytes in or lets bytes out, every application call, ::ghsrv_engine_tick
 * and ::ghsrv_engine_shutdown. The engine keeps the last time it was told by
 * a call that returned ::GHSRV_OK. A `now_ms` earlier than that, or later
 * than ::GHSRV_TIME_MAX, is refused with ::GHSRV_ERR_INVALID by every call,
 * which then does nothing; a call refused for any reason (an unknown
 * exchange, no memory, a protocol not built yet) leaves the kept time as it
 * was, so a later call may still give an earlier time than the refused one. ::ghsrv_engine_next_deadline
 * says when the engine next needs telling: one deadline per connection,
 * whatever the protocol.
 *
 * **The role** is chosen at creation and never assumed: an engine is a server
 * (it reads requests and writes responses) or a client (it writes requests
 * and reads responses), and nothing in either assumes the connection was
 * accepted. Where the protocol rules are the same in both directions they are
 * written once, so the client role uses the engine the server role was
 * tested with. A call that only one role can make returns
 * ::GHSRV_ERR_INVALID from an engine in the other role, before anything else
 * is looked at. Zero is not a role, so a zeroed variable cannot select one.
 *
 * **Exchanges.** An exchange is one request and its response. An HTTP/1.1
 * engine numbers them from 1 in the order the requests are sent or arrive;
 * an HTTP/2 engine uses the stream identifier, so an HTTP/2 exchange is never
 * above 2^31-1 and a call naming a larger one is refused before the protocol
 * sees it. An exchange is known to the engine from the event or call that
 * starts it until both of its messages are complete, or until its response
 * is complete and the engine is discarding the rest of the request (an
 * HTTP/1.1 response sent before the request's content was read). A call
 * naming an
 * exchange the engine does not know (0, one never started, or one already
 * complete) returns ::GHSRV_ERR_INVALID. An exchange the engine canceled
 * (::GHSRV_ENGINE_EVENT_CANCELLED) stays known, and keeps counting against
 * the connection's limits on exchanges in progress, until the application
 * lets it go with ::ghsrv_engine_abort; until then every call naming it
 * returns ::GHSRV_ERR_CANCELLED. Keeping it counted is what stops a peer that
 * cancels its own requests from starting new ones while the work for the old
 * ones still runs.
 *
 * **What is built.** HTTP/1.1 in the server role: requests read and
 * responses written as RFC 9112 and RFC 9110 have it, with its timeouts. Of
 * HTTP/2 in the server role (RFC 9113), the connection (its preface and
 * SETTINGS, the time limits on both, and its end with GOAWAY), requests and
 * responses. The
 * HTTP/1.1 client role is built for one user, the revocation fetcher: one
 * request on one connection, with the fields its caller gives (the fetcher
 * gives `Connection: close`), and its response read under the bounds in ::GHSRV_Limits; it follows no redirect,
 * keeps no connection and has no deadlines of its own. The HTTP/2 client
 * role is declared and not built: creating such an
 * engine succeeds and reports the role and protocol it was given, it has no
 * output and no deadline, and every call that would run the protocol checks
 * its arguments, its role and its time, keeps the time, and then returns
 * ::GHSRV_ERR_UNSUPPORTED, writing nothing.
 *
 * An engine is used from one thread at a time.
 */

#ifndef GHOTI_IO_GHSRV_ENGINE_H
#define GHOTI_IO_GHSRV_ENGINE_H

#include <ghoti.io/http-server/macros.h>

#include <ghoti.io/http-server/allocator.h>
#include <ghoti.io/http-server/core.h>
#include <ghoti.io/http-server/limits.h>
#include <ghoti.io/http-server/observe.h>
#include <ghoti.io/http-server/timeouts.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** @brief Which end of the connection an engine is. */
typedef enum GHSRV_Role {
  /** Reads requests and writes responses. */
  GHSRV_ROLE_SERVER = 1,
  /** Writes requests and reads responses. */
  GHSRV_ROLE_CLIENT = 2
} GHSRV_Role;

/** @brief Which protocol an engine speaks. */
typedef enum GHSRV_EngineKind {
  /** HTTP/1.1 (RFC 9112), which also answers HTTP/1.0 requests. */
  GHSRV_ENGINE_HTTP1 = 1,
  /** HTTP/2 (RFC 9113). */
  GHSRV_ENGINE_HTTP2 = 2
} GHSRV_EngineKind;

/** ::ghsrv_engine_next_deadline when nothing is waiting on the clock. */
#define GHSRV_DEADLINE_NONE UINT64_MAX

/**
 * The latest `now_ms` any call accepts. Every timeout is a `uint32_t`, so a
 * deadline of a time no later than this plus one timeout is always below
 * ::GHSRV_DEADLINE_NONE and never wraps.
 */
#define GHSRV_TIME_MAX (UINT64_MAX - (uint64_t)UINT32_MAX - 1u)

/**
 * @brief One field of a message head or trailer section: a name and a value,
 *        as bytes.
 *
 * Neither is NUL-terminated. Given to the engine, both are borrowed for the
 * call and the engine copies what it keeps; the name is never NULL or empty,
 * and the value is NULL only when its length is zero. Reported by the engine,
 * both are valid until the next call into it.
 */
typedef struct GHSRV_Field {
  const char * name;  ///< The field name.
  size_t name_len;    ///< Its length in bytes.
  const char * value; ///< The field value.
  size_t value_len;   ///< Its length in bytes.
} GHSRV_Field;

/**
 * @brief A request head: the one a client engine sends, or the one a server
 *        engine reports.
 *
 * Every string is bytes with a length, and an absent one has length zero.
 * Which are present follows the request's form (RFC 9110 section 7.1, RFC
 * 9113 section 8.3.1):
 *
 * - **Most requests**: method, scheme, authority and target; no protocol.
 * - **CONNECT** (RFC 9110 section 9.3.6, RFC 9113 section 8.5): method and
 *   authority (the host and port to connect to) only.
 * - **Extended CONNECT** (RFC 8441, HTTP/2 only): method CONNECT with a
 *   protocol, such as "websocket", and scheme, authority and target.
 *
 * At a server the scheme is the one the connection was made with when the
 * request does not carry one (HTTP/1.1), and the authority is the target's
 * when the target is in absolute form and `Host` otherwise. The `Host` field
 * reported agrees with that authority: with an absolute-form target, or a
 * host a listed proxy forwarded, its value is replaced (or the field added
 * to a request without one) since what the client sent is not the host the
 * request is for (RFC 9112 section 3.2.2). CONNECT's `Host` is as received.
 */
typedef struct GHSRV_RequestHead {
  const char * method;        ///< The method, such as "GET"; case-sensitive.
  size_t method_len;          ///< Its length in bytes.
  const char * scheme;        ///< "http" or "https".
  size_t scheme_len;          ///< Its length in bytes.
  const char * authority;     ///< The authority (host, and port if any).
  size_t authority_len;       ///< Its length in bytes.
  const char * target;        ///< The path and query, or "*".
  size_t target_len;          ///< Its length in bytes.
  const char * protocol;      ///< Extended CONNECT's protocol; else absent.
  size_t protocol_len;        ///< Its length in bytes.
  const GHSRV_Field * fields; ///< The fields; NULL when there are none.
  size_t field_count;         ///< How many.
  /**
   * A client engine's request, when @p end is zero: non-zero if its content
   * is @p content_length bytes, which the engine writes as `Content-Length`;
   * zero if it is of unknown length, which an HTTP/1.1 engine sends chunked.
   * A server engine writes zero and ignores the field.
   */
  int declares_length;
  uint64_t content_length;    ///< See @p declares_length.
} GHSRV_RequestHead;

/** @brief A response head: the one a server engine sends, or the one a client
 *         engine reports. */
typedef struct GHSRV_ResponseHead {
  /**
   * The status, 100 to 599. 100 to 199 is an interim response, which never
   * ends the response: the final one follows it. HTTP/2 has no 101 (RFC 9113
   * section 8.6).
   */
  uint16_t status;
  const GHSRV_Field * fields; ///< The fields; NULL when there are none.
  size_t field_count;         ///< How many.
  /**
   * Non-zero when GHSRV_ResponseHead::content_length declares the length of
   * the content. The engine writes the length itself (no field may carry
   * one) and holds the content to it: content past it is refused, and a
   * response ended short of it is cut off so that the peer sees it
   * incomplete. A response to HEAD, or a 304, may declare the length of the
   * content it does not carry (RFC 9110 sections 8.6, 9.3.2 and 15.4.5).
   * Zero, as a zeroed head has it, declares nothing: the engine then frames
   * the content itself (HTTP/1.1: chunked, or to an HTTP/1.0 request, by
   * closing the connection).
   */
  int declares_length;
  /** The declared length, in bytes; read only with declares_length. */
  uint64_t content_length;
} GHSRV_ResponseHead;

/** @brief What one call into an engine reports. */
typedef enum GHSRV_EngineEventType {
  /**
   * Nothing more to report until more bytes arrive, time passes or the
   * application calls in.
   */
  GHSRV_ENGINE_EVENT_NONE = 0,
  /**
   * The head of a message from the peer, in GHSRV_EngineEvent::request at a
   * server and GHSRV_EngineEvent::response at a client (an interim one when
   * its status is 100 to 199).
   */
  GHSRV_ENGINE_EVENT_HEAD,
  /** Content of the peer's message, in GHSRV_EngineEvent::data. */
  GHSRV_ENGINE_EVENT_BODY,
  /**
   * The peer's trailer section, in GHSRV_EngineEvent::fields. The message is
   * complete after it; ::GHSRV_ENGINE_EVENT_END follows.
   */
  GHSRV_ENGINE_EVENT_TRAILERS,
  /**
   * The peer's message is complete. A server's application that gives its
   * whole response first has ended the exchange, and is told no end.
   */
  GHSRV_ENGINE_EVENT_END,
  /**
   * The exchange was canceled: the peer reset it, or a timeout fired on it.
   * From now on every call naming it returns ::GHSRV_ERR_CANCELLED, until the
   * application lets it go with ::ghsrv_engine_abort.
   */
  GHSRV_ENGINE_EVENT_CANCELLED,
  /**
   * The connection is over: once ::ghsrv_engine_output is empty, close it.
   * No further event follows.
   */
  GHSRV_ENGINE_EVENT_CLOSE
} GHSRV_EngineEventType;

/**
 * @brief An event, the exchange it belongs to, and what it carries.
 *
 * Every pointer is valid until the next call into the engine: into the
 * engine's own memory, or for content, into the bytes given to the
 * ::ghsrv_engine_feed that reported it. Code that keeps any of it copies it.
 * A member the event's type does not use is NULL or zero.
 */
typedef struct GHSRV_EngineEvent {
  GHSRV_EngineEventType type; ///< What happened.
  /** The exchange, as engine.h describes; 0 for an event of the connection. */
  uint64_t exchange;
  /** ::GHSRV_ENGINE_EVENT_HEAD at a server: the request head. */
  const GHSRV_RequestHead * request;
  /** ::GHSRV_ENGINE_EVENT_HEAD at a client: the response head. */
  const GHSRV_ResponseHead * response;
  const uint8_t * data;       ///< ::GHSRV_ENGINE_EVENT_BODY: the content.
  size_t len;                 ///< ::GHSRV_ENGINE_EVENT_BODY: its length.
  /** ::GHSRV_ENGINE_EVENT_TRAILERS: the trailer fields. */
  const GHSRV_Field * fields;
  size_t field_count;         ///< ::GHSRV_ENGINE_EVENT_TRAILERS: how many.
  /** ::GHSRV_ENGINE_EVENT_CANCELLED: what canceled the exchange. */
  GHSRV_CancelCause cause;
  /** With ::GHSRV_CANCEL_TIMEOUT and ::GHSRV_CANCEL_DRAIN_DEADLINE: the
   *  timeout that fired; else 0. */
  GHSRV_TimeoutKind timeout;
  /** The refusal, when the engine refused the rest of the request; else 0. */
  GHSRV_RefusalCause refusal;
  /** ::GHSRV_ENGINE_EVENT_CANCELLED: the final status the engine wrote of its
   *  own for the exchange (a 408, a 413); 0 when it wrote none. */
  uint16_t status;
} GHSRV_EngineEvent;

/** @brief An engine; opaque. */
typedef struct GHSRV_Engine GHSRV_Engine;

/**
 * @brief How far an engine is through ending its connection; see
 *        ::ghsrv_engine_close_state.
 */
typedef enum GHSRV_EngineCloseState {
  /** Reading and writing. */
  GHSRV_ENGINE_OPEN = 1,
  /**
   * The engine will write nothing more: once ::ghsrv_engine_output is empty,
   * close the sending side (a half-close) and keep reading. What arrives is
   * read and discarded, within the staged close's bounds (RFC 9112 section
   * 9.6), until ::GHSRV_ENGINE_EVENT_CLOSE.
   */
  GHSRV_ENGINE_WRITE_DONE,
  /** Write what ::ghsrv_engine_output holds, then close the connection. */
  GHSRV_ENGINE_CLOSED,
  /**
   * Close the connection at once, abortively (a reset), and discard the
   * output: what was sent is a message the peer could otherwise take as
   * complete (content that ends when the connection does), or a peer that
   * does not read would hold the output forever.
   */
  GHSRV_ENGINE_ABORTED
} GHSRV_EngineCloseState;

/**
 * @brief Make an engine for one connection.
 *
 * @param role ::GHSRV_ROLE_SERVER or ::GHSRV_ROLE_CLIENT; nothing is assumed.
 * @param kind The protocol.
 * @param limits The caps, copied; NULL means ::ghsrv_limits_default.
 * @param timeouts The timeouts, copied; NULL means ::ghsrv_timeouts_default.
 * @param now_ms The monotonic clock, in milliseconds, at the connection's
 *        start: what every deadline is measured from, and the first time
 *        the engine keeps.
 * @param allocator Where the engine's memory comes from; NULL means
 *        ::ghsrv_allocator_default. Borrowed: it must outlive the engine.
 * @param[out] out_engine The engine, owned by the caller and freed with
 *        ::ghsrv_engine_destroy.
 * @return ::GHSRV_OK; ::GHSRV_ERR_INVALID for a role or kind outside the
 *         enums, limits or timeouts that ::ghsrv_limits_validate or
 *         ::ghsrv_timeouts_validate refuses, @p now_ms above
 *         ::GHSRV_TIME_MAX, or a NULL @p out_engine; ::GHSRV_ERR_OOM.
 */
GHSRV_API GHSRV_Result ghsrv_engine_create(GHSRV_Role role,
    GHSRV_EngineKind kind, const GHSRV_Limits * limits,
    const GHSRV_Timeouts * timeouts, uint64_t now_ms,
    const GHSRV_Allocator * allocator, GHSRV_Engine ** out_engine);

/**
 * @brief Free an engine and everything it holds.
 *
 * @param engine The engine; NULL is ignored.
 */
GHSRV_API void ghsrv_engine_destroy(GHSRV_Engine * engine);

/**
 * @brief The role the engine was made with.
 *
 * @param engine The engine.
 * @return Its role; 0, which is no role, for NULL.
 */
GHSRV_API GHSRV_Role ghsrv_engine_role(const GHSRV_Engine * engine);

/**
 * @brief The protocol the engine was made for.
 *
 * @param engine The engine.
 * @return Its kind; 0, which is no kind, for NULL.
 */
GHSRV_API GHSRV_EngineKind ghsrv_engine_kind(const GHSRV_Engine * engine);

/**
 * @brief How far the engine is through ending its connection.
 *
 * A driver reads this after every call into the engine, the application's
 * included: an application call can end a connection (a response that must
 * be cut off), and no event reports that.
 *
 * @param engine The engine.
 * @return Its state; ::GHSRV_ENGINE_ABORTED for NULL.
 */
GHSRV_API GHSRV_EngineCloseState ghsrv_engine_close_state(
    const GHSRV_Engine * engine);

/**
 * @brief Say whether the bytes the engine is given came over TLS.
 *
 * A server engine reports the scheme "https" for a request whose target does
 * not name its own when they did, and "http" otherwise (RFC 9112 section
 * 3.3); on an https request it sends no 1xx or 421 response a
 * `Strict-Transport-Security` field, and on an http one no response at all
 * (RFC 6797 section 7.2). An HTTP/2 request names its own scheme, and one
 * that does not agree is answered 421 (RFC 9110 section 7.4). A new engine is
 * told they did not. Say so before
 * the first byte: a request already reported keeps the scheme it was given.
 * A caller running the engine over TLS of its own needs this.
 *
 * @param engine The engine.
 * @param secure Non-zero for TLS.
 * @return ::GHSRV_OK; ::GHSRV_ERR_INVALID for NULL.
 */
GHSRV_API GHSRV_Result ghsrv_engine_set_secure(
    GHSRV_Engine * engine, int secure);

/**
 * @brief Tell the engine the calendar time, for the `Date` field.
 *
 * A server engine writes `Date` on every final response once it has been told
 * the time (RFC 9110 section 6.6.1), and none before: a server without a
 * clock must not write one. The time is the wall clock's, in whole seconds;
 * it may move either way, because nothing is timed by it. Tell it again
 * whenever it may have changed, such as before each call.
 *
 * @param engine The engine.
 * @param unix_seconds Seconds since 1970-01-01T00:00:00Z.
 * @return ::GHSRV_OK; ::GHSRV_ERR_INVALID for NULL or a time outside years 1
 *         to 9999, which an IMF-fixdate cannot write.
 */
GHSRV_API GHSRV_Result ghsrv_engine_set_wall_clock(
    GHSRV_Engine * engine, int64_t unix_seconds);

/**
 * @brief How many times the engine found one of its own invariants broken.
 *
 * Each is a defect of this library, never of the peer; the connection it
 * happened on is answered 500 (HTTP/1.1) and closed.
 *
 * @param engine The engine.
 * @return The count; 0 for NULL.
 */
GHSRV_API uint64_t ghsrv_engine_internal_errors(const GHSRV_Engine * engine);

/**
 * @brief What the engine has counted since it was made.
 *
 * Changes nothing. A count only rises, and each thing is counted once.
 *
 * @param engine The engine.
 * @param[out] out_stats Filled, its size first; all zero counts for a NULL
 *        @p engine.
 */
GHSRV_API void ghsrv_engine_stats(
    const GHSRV_Engine * engine, GHSRV_EngineStats * out_stats);

/**
 * @brief Why the connection ended or is ending; ::GHSRV_CONNECTION_NONE while
 *        nothing has gone wrong.
 *
 * @param engine The engine.
 * @param[out] out_end Filled; all zero for a NULL @p engine.
 */
GHSRV_API void ghsrv_engine_end(
    const GHSRV_Engine * engine, GHSRV_EngineEnd * out_end);

/** @name Bytes in */
/// @{

/**
 * @brief Give the engine bytes from the peer; it uses a prefix of them and
 *        reports at most one event.
 *
 * Call again with the rest, even when none is left, until the event is
 * ::GHSRV_ENGINE_EVENT_NONE: some events (the end of a request without
 * content) follow without another byte. Bytes left over then are ones the
 * engine takes no more of for now, such as a pipelined request while the one
 * before it is answered: keep them and offer them again once
 * ::ghsrv_engine_wants_read is non-zero.
 *
 * @param engine The engine.
 * @param now_ms The monotonic clock, in milliseconds.
 * @param data The bytes; may be NULL when @p len is zero.
 * @param len How many.
 * @param[out] out_consumed How many were used.
 * @param[out] out_event What happened.
 * @return ::GHSRV_OK; ::GHSRV_ERR_INVALID for a NULL argument or a @p now_ms
 *         earlier than the time last told or above ::GHSRV_TIME_MAX;
 *         ::GHSRV_ERR_UNSUPPORTED while the protocol is not built.
 */
GHSRV_API GHSRV_Result ghsrv_engine_feed(GHSRV_Engine * engine,
    uint64_t now_ms, const void * data, size_t len, size_t * out_consumed,
    GHSRV_EngineEvent * out_event);

/**
 * @brief Tell the engine the peer will send nothing more.
 *
 * @param engine The engine.
 * @param now_ms The monotonic clock, in milliseconds.
 * @param[out] out_event What that means: the end of a message whose length
 *        was the connection's, a close, or nothing.
 * @return ::GHSRV_OK; ::GHSRV_ERR_INVALID for a NULL argument or a @p now_ms
 *         earlier than the time last told or above ::GHSRV_TIME_MAX;
 *         ::GHSRV_ERR_UNSUPPORTED while the protocol is not built.
 */
GHSRV_API GHSRV_Result ghsrv_engine_finish(
    GHSRV_Engine * engine, uint64_t now_ms, GHSRV_EngineEvent * out_event);

/**
 * @brief Whether the engine would take bytes from the peer now.
 *
 * Zero while it holds back, such as an HTTP/1.1 engine with a response
 * outstanding, or with GHSRV_Limits::output_max_bytes of output not yet
 * taken, at which it begins no further request; the driver then stops
 * reading (keeping only the bounded read that sees the peer close). Feed it
 * again after ::ghsrv_engine_output_consume.
 *
 * @param engine The engine.
 * @return Non-zero to read; 0 not to, and for NULL.
 */
GHSRV_API int ghsrv_engine_wants_read(const GHSRV_Engine * engine);

/// @}

/** @name Bytes out */
/// @{

/**
 * @brief The bytes waiting to be written to the peer.
 *
 * Looks and changes nothing, so it takes no time.
 *
 * @param engine The engine.
 * @param[out] out_len How many; may be NULL.
 * @return The first of them, valid until the next call into the engine, or
 *         NULL when there are none (and for a NULL @p engine).
 */
GHSRV_API const uint8_t * ghsrv_engine_output(
    const GHSRV_Engine * engine, size_t * out_len);

/**
 * @brief Say that the first @p n bytes of the output were written.
 *
 * Writing is what the write-progress timeouts measure, so this takes the time.
 *
 * @param engine The engine.
 * @param now_ms The monotonic clock, in milliseconds.
 * @param n How many; at most what ::ghsrv_engine_output reported.
 * @return ::GHSRV_OK; ::GHSRV_ERR_INVALID for a NULL engine, more than is
 *         waiting, or a @p now_ms earlier than the time last told or above
 *         ::GHSRV_TIME_MAX.
 */
GHSRV_API GHSRV_Result ghsrv_engine_output_consume(
    GHSRV_Engine * engine, uint64_t now_ms, size_t n);

/// @}

/** @name Time */
/// @{

/**
 * @brief Tell the engine the time, so that what was waiting for it happens.
 *
 * One timer acts per call. While others have passed too,
 * ::ghsrv_engine_next_deadline stays at or before the time told, so a driver
 * that arms its timer from it is called again at once.
 *
 * @param engine The engine.
 * @param now_ms The monotonic clock, in milliseconds.
 * @param[out] out_event What happened: a timeout's outcome, or nothing.
 * @return ::GHSRV_OK; ::GHSRV_ERR_INVALID for a NULL argument or a @p now_ms
 *         earlier than the time last told or above ::GHSRV_TIME_MAX;
 *         ::GHSRV_ERR_UNSUPPORTED while the protocol is not built.
 */
GHSRV_API GHSRV_Result ghsrv_engine_tick(
    GHSRV_Engine * engine, uint64_t now_ms, GHSRV_EngineEvent * out_event);

/**
 * @brief When the engine next needs the time told.
 *
 * One deadline for the whole connection, the earliest of everything the
 * engine is waiting for, so that a driver needs one timer per connection.
 *
 * @param engine The engine.
 * @return The monotonic time in milliseconds, or ::GHSRV_DEADLINE_NONE when
 *         nothing is waiting on the clock (and for NULL).
 */
GHSRV_API uint64_t ghsrv_engine_next_deadline(const GHSRV_Engine * engine);

/// @}

/** @name Application calls */
/// @{

/**
 * @brief Send a response head (server role only).
 *
 * @param engine The engine.
 * @param now_ms The monotonic clock, in milliseconds.
 * @param exchange The request it answers.
 * @param head The status and fields, borrowed for the call. The framing
 *        fields are the engine's to write.
 * @param end Non-zero when the response has no content to follow; never with
 *        an interim status.
 * @return ::GHSRV_OK; ::GHSRV_ERR_INVALID from a client engine (whatever else
 *         is wrong), for a NULL argument, an exchange the engine does not
 *         know, a status outside 100 to 599, an interim status with @p end
 *         set, 101 from an HTTP/2 engine, a field array that is NULL with a
 *         non-zero count, a field with a NULL or empty name or a NULL value
 *         with a non-zero length, or a @p now_ms earlier than the time last
 *         told or above ::GHSRV_TIME_MAX; ::GHSRV_ERR_CANCELLED for a
 *         canceled exchange; ::GHSRV_ERR_UNSUPPORTED while the protocol is
 *         not built.
 */
GHSRV_API GHSRV_Result ghsrv_engine_respond(GHSRV_Engine * engine,
    uint64_t now_ms, uint64_t exchange, const GHSRV_ResponseHead * head,
    int end);

/**
 * @brief Send a request head, starting an exchange (client role only).
 *
 * @param engine The engine.
 * @param now_ms The monotonic clock, in milliseconds.
 * @param head The request, borrowed for the call. The framing fields are the
 *        engine's to write.
 * @param end Non-zero when the request has no content to follow.
 * @param[out] out_exchange The new exchange.
 * @return ::GHSRV_OK; ::GHSRV_ERR_INVALID from a server engine (whatever else
 *         is wrong), for a NULL argument, an empty method or authority, a
 *         scheme, target or protocol present or absent against the form
 *         ::GHSRV_RequestHead gives (a protocol from an HTTP/1.1 engine
 *         included), a field array that is NULL with a non-zero count, a
 *         field with a NULL or empty name or a NULL value with a non-zero
 *         length, or a @p now_ms earlier than the time last told or above
 *         ::GHSRV_TIME_MAX; ::GHSRV_ERR_REFUSED once the engine is shutting
 *         down, or when the peer admits no more exchanges;
 *         ::GHSRV_ERR_UNSUPPORTED while the protocol is not built.
 */
GHSRV_API GHSRV_Result ghsrv_engine_request(GHSRV_Engine * engine,
    uint64_t now_ms, const GHSRV_RequestHead * head, int end,
    uint64_t * out_exchange);

/**
 * @brief Send content of the message this end is sending on an exchange: a
 *        response's at a server, a request's at a client.
 *
 * @param engine The engine.
 * @param now_ms The monotonic clock, in milliseconds.
 * @param exchange The exchange.
 * @param data The bytes; may be NULL when @p len is zero. Copied.
 * @param len How many.
 * @param end Non-zero when this is the last of the content; it takes effect
 *        only when all of @p data was accepted.
 * @param[out] out_accepted How many were taken; offer the rest again later.
 *        An HTTP/2 engine takes at most 16 KiB a call, and none while the
 *        output is at its bound or the client's flow-control windows leave
 *        room for less than a frame worth sending; which stream is offered
 *        next, and so fairness between them, is the caller's.
 * @return ::GHSRV_OK; ::GHSRV_ERR_INVALID for a NULL argument, an exchange the
 *         engine does not know, or a @p now_ms earlier than the time last
 *         told or above ::GHSRV_TIME_MAX; ::GHSRV_ERR_CANCELLED for a
 *         canceled exchange; ::GHSRV_ERR_UNSUPPORTED while the protocol is
 *         not built.
 */
GHSRV_API GHSRV_Result ghsrv_engine_send_body(GHSRV_Engine * engine,
    uint64_t now_ms, uint64_t exchange, const void * data, size_t len,
    int end, size_t * out_accepted);

/**
 * @brief Send a trailer section, which ends the message this end is sending.
 *
 * @param engine The engine.
 * @param now_ms The monotonic clock, in milliseconds.
 * @param exchange The exchange.
 * @param fields The trailer fields, borrowed for the call.
 * @param field_count How many.
 * @return ::GHSRV_OK; ::GHSRV_ERR_INVALID for a NULL engine, an exchange the
 *         engine does not know, a field array that is NULL with a non-zero
 *         count, a field with a NULL or empty name or a NULL value with a
 *         non-zero length, or a @p now_ms earlier than the time last told or
 *         above ::GHSRV_TIME_MAX; ::GHSRV_ERR_CANCELLED for a canceled
 *         exchange; ::GHSRV_ERR_UNSUPPORTED while the protocol is not built.
 */
GHSRV_API GHSRV_Result ghsrv_engine_send_trailers(GHSRV_Engine * engine,
    uint64_t now_ms, uint64_t exchange, const GHSRV_Field * fields,
    size_t field_count);

/**
 * @brief Say that the application has taken @p n bytes of the content the
 *        peer sent on an exchange, so that more may be read for it.
 *
 * Every call, one with @p n zero included, also says that the application
 * wants the content: it is the point at which a request that expects
 * `100-continue` is sent its 100 (RFC 9110 section 10.1.1), when one is due.
 * An HTTP/1.1 engine reports content ahead of the application's reads up to
 * GHSRV_Limits::h1_max_unread_body_bytes, and then stops reading until
 * some of it is taken. An HTTP/2 engine gives the client a stream's
 * flow-control credit back as content is taken, and the connection's as it
 * is buffered, up to GHSRV_Limits::h2_max_connection_buffered_bytes.
 *
 * @param engine The engine.
 * @param now_ms The monotonic clock, in milliseconds.
 * @param exchange The exchange.
 * @param n How many.
 * @return ::GHSRV_OK; ::GHSRV_ERR_INVALID for a NULL engine, an exchange the
 *         engine does not know, more than was reported and not yet taken, or
 *         a @p now_ms earlier than the time last told or above
 *         ::GHSRV_TIME_MAX; ::GHSRV_ERR_CANCELLED for a canceled exchange;
 *         ::GHSRV_ERR_UNSUPPORTED while the protocol is not built.
 */
GHSRV_API GHSRV_Result ghsrv_engine_consume(GHSRV_Engine * engine,
    uint64_t now_ms, uint64_t exchange, size_t n);

/**
 * @brief End an exchange without finishing it: the peer sees an incomplete
 *        message, never a complete wrong one. On an exchange the engine
 *        canceled, let it go instead.
 *
 * @param engine The engine.
 * @param now_ms The monotonic clock, in milliseconds.
 * @param exchange The exchange.
 * @return ::GHSRV_OK; ::GHSRV_ERR_INVALID for a NULL engine, an exchange the
 *         engine does not know, or a @p now_ms earlier than the time last
 *         told or above ::GHSRV_TIME_MAX; ::GHSRV_ERR_CANCELLED for a
 *         canceled exchange, which the engine then forgets (a later call
 *         naming it is ::GHSRV_ERR_INVALID); ::GHSRV_ERR_UNSUPPORTED while
 *         the protocol is not built.
 */
GHSRV_API GHSRV_Result ghsrv_engine_abort(
    GHSRV_Engine * engine, uint64_t now_ms, uint64_t exchange);

/**
 * @brief Say that the application failed on an exchange, and end it so.
 *
 * At a server, with no final response head sent, HTTP/1.1 answers 500 with
 * `Connection: close` and closes the connection after it, and HTTP/2 answers
 * 500 on the stream; with a head sent, the response is left incomplete:
 * HTTP/1.1 closes, and HTTP/2 resets the stream with `INTERNAL_ERROR`. Either way the peer is never
 * given a cut-short response for a whole one. At a client it is
 * ::ghsrv_engine_abort.
 *
 * @param engine The engine.
 * @param now_ms The monotonic clock, in milliseconds.
 * @param exchange The exchange.
 * @return As ::ghsrv_engine_abort.
 */
GHSRV_API GHSRV_Result ghsrv_engine_fail(
    GHSRV_Engine * engine, uint64_t now_ms, uint64_t exchange);

/**
 * @brief Begin a graceful end of the connection: finish the exchanges in
 *        progress and start no new one, by a deadline.
 *
 * At @p deadline_ms every exchange still in progress is canceled and the
 * connection closed. HTTP/2's two-step GOAWAY waits for its PING at most until
 * the deadline. A later call can bring the deadline earlier, never later.
 *
 * @param engine The engine.
 * @param now_ms The monotonic clock, in milliseconds.
 * @param deadline_ms When the drain ends, on the same clock; one at or before
 *        @p now_ms ends it at once. A drain always ends, so
 *        ::GHSRV_DEADLINE_NONE is refused.
 * @return ::GHSRV_OK; ::GHSRV_ERR_INVALID for a NULL engine, a deadline of
 *         ::GHSRV_DEADLINE_NONE, or a @p now_ms earlier than the time last
 *         told or above ::GHSRV_TIME_MAX; ::GHSRV_ERR_UNSUPPORTED while the
 *         protocol is not built.
 */
GHSRV_API GHSRV_Result ghsrv_engine_shutdown(
    GHSRV_Engine * engine, uint64_t now_ms, uint64_t deadline_ms);

/// @}

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHSRV_ENGINE_H
