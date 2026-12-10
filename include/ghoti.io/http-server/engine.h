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
 * for the peer come out of ::ghsrv_engine_output; the time is told with every
 * call that can depend on it and with ::ghsrv_engine_tick, and
 * ::ghsrv_engine_next_deadline says when the engine next needs telling, one
 * deadline per connection whatever the protocol; what the application does
 * comes in through the calls under *Application calls*. Whatever drives it
 * (the server's own event loop, or a test's scripted peer and virtual clock)
 * moves the bytes and keeps the time. Cut the input anywhere and tell the
 * same times, and the engine reports the same events and writes the same
 * bytes, which is what lets every rule be tested byte for byte.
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
 * **What is built.** The interface is complete; the protocols are not yet.
 * Until each is built, creating its engine succeeds and reports the role and
 * protocol it was given, an engine has no output and no deadline, and every
 * call that would run the protocol checks its arguments and its role and then
 * returns ::GHSRV_ERR_UNSUPPORTED, writing nothing.
 *
 * An engine is used from one thread at a time.
 */

#ifndef GHOTI_IO_GHSRV_ENGINE_H
#define GHOTI_IO_GHSRV_ENGINE_H

#include <ghoti.io/http-server/macros.h>

#include <ghoti.io/http-server/allocator.h>
#include <ghoti.io/http-server/core.h>
#include <ghoti.io/http-server/limits.h>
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
 * @brief One field of a message head: a name and a value, as bytes.
 *
 * Neither is NUL-terminated, and both are borrowed for the call they are
 * passed to; the engine copies what it keeps.
 */
typedef struct GHSRV_Field {
  const char * name;  ///< The field name.
  size_t name_len;    ///< Its length in bytes.
  const char * value; ///< The field value.
  size_t value_len;   ///< Its length in bytes.
} GHSRV_Field;

/**
 * @brief A request head a client engine sends.
 *
 * Every string is bytes with a length, borrowed for the call.
 */
typedef struct GHSRV_RequestHead {
  const char * method;        ///< The method, such as "GET".
  size_t method_len;          ///< Its length in bytes.
  const char * scheme;        ///< "http" or "https".
  size_t scheme_len;          ///< Its length in bytes.
  const char * authority;     ///< The authority (host, and port if any).
  size_t authority_len;       ///< Its length in bytes.
  const char * target;        ///< The request target, such as "/index.html".
  size_t target_len;          ///< Its length in bytes.
  const GHSRV_Field * fields; ///< The fields; NULL when there are none.
  size_t field_count;         ///< How many.
} GHSRV_RequestHead;

/** @brief A response head a server engine sends. */
typedef struct GHSRV_ResponseHead {
  /**
   * The status, 100 to 599. 100 to 199 is an interim response, and the final
   * one follows it.
   */
  uint16_t status;
  const GHSRV_Field * fields; ///< The fields; NULL when there are none.
  size_t field_count;         ///< How many.
} GHSRV_ResponseHead;

/** @brief What one call into an engine reports. */
typedef enum GHSRV_EngineEventType {
  /**
   * Nothing more to report until more bytes arrive, time passes or the
   * application calls in.
   */
  GHSRV_ENGINE_EVENT_NONE = 0,
  /**
   * The head of a message from the peer: a request at a server; a response at
   * a client, interim when `interim` is set.
   */
  GHSRV_ENGINE_EVENT_HEAD,
  /** Content of the peer's message: `data` and `len`, valid until the next call. */
  GHSRV_ENGINE_EVENT_BODY,
  /** The peer's trailer section. */
  GHSRV_ENGINE_EVENT_TRAILERS,
  /** The peer's message is complete. */
  GHSRV_ENGINE_EVENT_END,
  /**
   * The exchange was canceled: the peer reset it, or a timeout fired on it.
   * From now on every call naming it returns ::GHSRV_ERR_CANCELLED.
   */
  GHSRV_ENGINE_EVENT_CANCELLED,
  /**
   * The connection is over: once ::ghsrv_engine_output is empty, close it.
   * No further event follows.
   */
  GHSRV_ENGINE_EVENT_CLOSE
} GHSRV_EngineEventType;

/** @brief An event, and the exchange it belongs to. */
typedef struct GHSRV_EngineEvent {
  GHSRV_EngineEventType type; ///< What happened.
  /**
   * The exchange (one request and its response): an HTTP/1.1 engine numbers
   * them from 1 in the order the requests are sent or arrive; an HTTP/2 engine
   * uses the stream identifier. 0 for an event of the whole connection.
   */
  uint64_t exchange;
  const uint8_t * data; ///< ::GHSRV_ENGINE_EVENT_BODY: the content.
  size_t len;           ///< ::GHSRV_ENGINE_EVENT_BODY: its length.
  int interim;          ///< ::GHSRV_ENGINE_EVENT_HEAD at a client: a 1xx response.
} GHSRV_EngineEvent;

/** @brief An engine; opaque. */
typedef struct GHSRV_Engine GHSRV_Engine;

/**
 * @brief Make an engine for one connection.
 *
 * @param role ::GHSRV_ROLE_SERVER or ::GHSRV_ROLE_CLIENT; nothing is assumed.
 * @param kind The protocol.
 * @param limits The caps, copied; NULL means ::ghsrv_limits_default.
 * @param timeouts The timeouts, copied; NULL means ::ghsrv_timeouts_default.
 * @param now_ms The monotonic clock, in milliseconds, at the connection's
 *        start: what every deadline is measured from.
 * @param allocator Where the engine's memory comes from; NULL means
 *        ::ghsrv_allocator_default. Borrowed: it must outlive the engine.
 * @param[out] out The engine, owned by the caller and freed with
 *        ::ghsrv_engine_destroy.
 * @return ::GHSRV_OK; ::GHSRV_ERR_INVALID for a role or kind outside the
 *         enums, limits or timeouts that ::ghsrv_limits_validate or
 *         ::ghsrv_timeouts_validate refuses, or a NULL @p out;
 *         ::GHSRV_ERR_OOM.
 */
GHSRV_API GHSRV_Result ghsrv_engine_create(GHSRV_Role role,
    GHSRV_EngineKind kind, const GHSRV_Limits * limits,
    const GHSRV_Timeouts * timeouts, uint64_t now_ms,
    const GHSRV_Allocator * allocator, GHSRV_Engine ** out);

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

/** @name Bytes in */
/// @{

/**
 * @brief Give the engine bytes from the peer; it uses a prefix of them and
 *        reports at most one event.
 *
 * Call again with the rest until the event is ::GHSRV_ENGINE_EVENT_NONE.
 *
 * @param engine The engine.
 * @param now_ms The monotonic clock, in milliseconds; never earlier than the
 *        time last told.
 * @param data The bytes; may be NULL when @p len is zero.
 * @param len How many.
 * @param[out] consumed How many were used.
 * @param[out] event What happened.
 * @return ::GHSRV_OK; ::GHSRV_ERR_INVALID for a NULL argument;
 *         ::GHSRV_ERR_UNSUPPORTED while the protocol is not built.
 */
GHSRV_API GHSRV_Result ghsrv_engine_feed(GHSRV_Engine * engine,
    uint64_t now_ms, const void * data, size_t len, size_t * consumed,
    GHSRV_EngineEvent * event);

/**
 * @brief Tell the engine the peer will send nothing more.
 *
 * @param engine The engine.
 * @param now_ms The monotonic clock, in milliseconds.
 * @param[out] event What that means: the end of a message whose length was
 *        the connection's, a close, or nothing.
 * @return ::GHSRV_OK; ::GHSRV_ERR_INVALID for a NULL argument;
 *         ::GHSRV_ERR_UNSUPPORTED while the protocol is not built.
 */
GHSRV_API GHSRV_Result ghsrv_engine_finish(
    GHSRV_Engine * engine, uint64_t now_ms, GHSRV_EngineEvent * event);

/**
 * @brief Whether the engine would take bytes from the peer now.
 *
 * Zero while it holds back, such as an HTTP/1.1 engine with a response
 * outstanding; the driver then stops reading (keeping only the bounded read
 * that sees the peer close).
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
 * @param engine The engine.
 * @param[out] len How many; may be NULL.
 * @return The first of them, valid until the next call into the engine, or
 *         NULL when there are none (and for a NULL @p engine).
 */
GHSRV_API const uint8_t * ghsrv_engine_output(
    const GHSRV_Engine * engine, size_t * len);

/**
 * @brief Say that the first @p n bytes of the output were written.
 *
 * @param engine The engine.
 * @param n How many; at most what ::ghsrv_engine_output reported.
 * @return ::GHSRV_OK; ::GHSRV_ERR_INVALID for a NULL engine or more than is
 *         waiting.
 */
GHSRV_API GHSRV_Result ghsrv_engine_output_consume(
    GHSRV_Engine * engine, size_t n);

/// @}

/** @name Time */
/// @{

/**
 * @brief Tell the engine the time, so that what was waiting for it happens.
 *
 * @param engine The engine.
 * @param now_ms The monotonic clock, in milliseconds.
 * @param[out] event What happened: a timeout's outcome, or nothing.
 * @return ::GHSRV_OK; ::GHSRV_ERR_INVALID for a NULL argument;
 *         ::GHSRV_ERR_UNSUPPORTED while the protocol is not built.
 */
GHSRV_API GHSRV_Result ghsrv_engine_tick(
    GHSRV_Engine * engine, uint64_t now_ms, GHSRV_EngineEvent * event);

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
 * @param exchange The request it answers.
 * @param head The status and fields, borrowed for the call. The framing
 *        fields are the engine's to write.
 * @param end Non-zero when the response has no content to follow.
 * @return ::GHSRV_OK; ::GHSRV_ERR_INVALID from a client engine, for a NULL
 *         argument, an exchange of 0, a status outside 100 to 599, or fields
 *         NULL with a non-zero count; ::GHSRV_ERR_CANCELLED for a canceled
 *         exchange; ::GHSRV_ERR_UNSUPPORTED while the protocol is not built.
 */
GHSRV_API GHSRV_Result ghsrv_engine_respond(GHSRV_Engine * engine,
    uint64_t exchange, const GHSRV_ResponseHead * head, int end);

/**
 * @brief Send a request head, starting an exchange (client role only).
 *
 * @param engine The engine.
 * @param head The request, borrowed for the call. The framing fields are the
 *        engine's to write.
 * @param end Non-zero when the request has no content to follow.
 * @param[out] exchange The new exchange.
 * @return ::GHSRV_OK; ::GHSRV_ERR_INVALID from a server engine, for a NULL
 *         argument, an empty method, scheme, authority or target, or fields
 *         NULL with a non-zero count; ::GHSRV_ERR_UNSUPPORTED while the
 *         protocol is not built.
 */
GHSRV_API GHSRV_Result ghsrv_engine_request(GHSRV_Engine * engine,
    const GHSRV_RequestHead * head, int end, uint64_t * exchange);

/**
 * @brief Send content of the message this end is sending on an exchange: a
 *        response's at a server, a request's at a client.
 *
 * @param engine The engine.
 * @param exchange The exchange.
 * @param data The bytes; may be NULL when @p len is zero. Copied.
 * @param len How many.
 * @param end Non-zero when this is the last of the content; it takes effect
 *        only when all of @p data was accepted.
 * @param[out] accepted How many were taken; offer the rest again later.
 * @return ::GHSRV_OK; ::GHSRV_ERR_INVALID for a NULL argument or an exchange
 *         of 0; ::GHSRV_ERR_CANCELLED for a canceled exchange;
 *         ::GHSRV_ERR_UNSUPPORTED while the protocol is not built.
 */
GHSRV_API GHSRV_Result ghsrv_engine_send_body(GHSRV_Engine * engine,
    uint64_t exchange, const void * data, size_t len, int end,
    size_t * accepted);

/**
 * @brief Send a trailer section, which ends the message this end is sending.
 *
 * @param engine The engine.
 * @param exchange The exchange.
 * @param fields The trailer fields, borrowed for the call.
 * @param field_count How many.
 * @return ::GHSRV_OK; ::GHSRV_ERR_INVALID for a NULL engine, an exchange of
 *         0, or fields NULL with a non-zero count; ::GHSRV_ERR_CANCELLED for
 *         a canceled exchange; ::GHSRV_ERR_UNSUPPORTED while the protocol is
 *         not built.
 */
GHSRV_API GHSRV_Result ghsrv_engine_send_trailers(GHSRV_Engine * engine,
    uint64_t exchange, const GHSRV_Field * fields, size_t field_count);

/**
 * @brief Say that the application has taken @p n bytes of the content the
 *        peer sent on an exchange, so that more may be read for it.
 *
 * @param engine The engine.
 * @param exchange The exchange.
 * @param n How many.
 * @return ::GHSRV_OK; ::GHSRV_ERR_INVALID for a NULL engine or an exchange
 *         of 0; ::GHSRV_ERR_CANCELLED for a canceled exchange;
 *         ::GHSRV_ERR_UNSUPPORTED while the protocol is not built.
 */
GHSRV_API GHSRV_Result ghsrv_engine_consume(
    GHSRV_Engine * engine, uint64_t exchange, size_t n);

/**
 * @brief End an exchange without finishing it: the peer sees an incomplete
 *        message, never a complete wrong one.
 *
 * @param engine The engine.
 * @param exchange The exchange.
 * @return ::GHSRV_OK; ::GHSRV_ERR_INVALID for a NULL engine or an exchange
 *         of 0; ::GHSRV_ERR_UNSUPPORTED while the protocol is not built.
 */
GHSRV_API GHSRV_Result ghsrv_engine_abort(
    GHSRV_Engine * engine, uint64_t exchange);

/**
 * @brief Begin a graceful end of the connection: finish the exchanges in
 *        progress and start no new one.
 *
 * @param engine The engine.
 * @return ::GHSRV_OK; ::GHSRV_ERR_INVALID for a NULL engine;
 *         ::GHSRV_ERR_UNSUPPORTED while the protocol is not built.
 */
GHSRV_API GHSRV_Result ghsrv_engine_shutdown(GHSRV_Engine * engine);

/// @}

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHSRV_ENGINE_H
