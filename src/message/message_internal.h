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
 * The shared message layer: the rules RFC 9110 gives every HTTP version,
 * written once for both engines and both roles.
 *
 * The HTTP/1.1 and HTTP/2 engines call these instead of each carrying its own
 * copy, so a rule cannot hold in one version and drift in the other. Each
 * rule is stated for both roles, because the same rule binds a server sending
 * a response and a client reading one: the role says which side of it the
 * caller is on.
 *
 * Every entry point is declared here with what it decides, and every rule
 * that does not depend on the version is built for both. The two outcome
 * tables (a refusal's and a timeout's) are built for the HTTP/1.1 and the
 * HTTP/2 server; for the client role they return ::GHSRV_ERR_UNSUPPORTED and
 * write nothing until the engine that first needs them is built.
 *
 * References: RFC 9110 sections 5.6.7 (dates), 6.4.1 and 6.6.1 (content and
 * `Date`), 8.6 (`Content-Length`), 10.1.1 (`Expect`), 15 (status codes);
 * RFC 9112 sections 6 (message body) and 9.6 (closing); RFC 9113 sections
 * 8.1 and 8.7.
 */

#ifndef GHOTI_IO_GHSRV_MESSAGE_INTERNAL_H
#define GHOTI_IO_GHSRV_MESSAGE_INTERNAL_H

#include <ghoti.io/http-server/macros.h>

#include <ghoti.io/http-server/engine.h>
#include <ghoti.io/http-server/limits.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** @brief The parts of a message head and body a rule reads. */
typedef struct GHSRV_MessageInfo {
  GHSRV_EngineKind kind;   ///< The version's engine.
  unsigned version_minor;  ///< HTTP/1.x: 0 or 1; HTTP/2: 0.
  /** The request's method, or for a response the method it answers. */
  const char * method;
  size_t method_len;       ///< Its length in bytes.
  uint16_t status;         ///< A response's status; 0 for a request.
  const GHSRV_Field * fields; ///< The fields as given; NULL when none.
  size_t field_count;      ///< How many.
} GHSRV_MessageInfo;

/** @brief Where an exchange is when its `Expect` field is asked about. */
typedef enum GHSRV_ExpectPoint {
  /** The request head has just been read (server) or written (client). */
  GHSRV_EXPECT_AT_HEAD = 1,
  /**
   * Server: the handler first asks for the content, or returns without a
   * final response. Client: the content is ready to send.
   */
  GHSRV_EXPECT_AT_CONTENT_WANTED,
  /** Server: a final response is about to be sent. */
  GHSRV_EXPECT_AT_FINAL_RESPONSE
} GHSRV_ExpectPoint;

/** @brief What an `Expect` field asks of the receiver (RFC 9110, 10.1.1). */
typedef enum GHSRV_ExpectAction {
  /**
   * Nothing at this point: no expectation, one that is ignored (any `Expect`
   * in an HTTP/1.0 request), or a 100 already sent.
   */
  GHSRV_EXPECT_NONE = 1,
  /**
   * `100-continue`, now due. A server sends 100. A client waits for the 100,
   * or a final response, before sending content.
   */
  GHSRV_EXPECT_CONTINUE,
  /** An expectation that cannot be met: answered 417. */
  GHSRV_EXPECT_FAILED,
  /**
   * HTTP/1.1, server: a final response is sent to a request that expected
   * 100-continue and got no 100. The client may be withholding the content
   * or may send it, so the connection's next bytes cannot be known: close it
   * after the response rather than read on. (HTTP/2 needs no such rule: the
   * stream is reset after the response if its content is incomplete, RFC
   * 9113 section 8.1.)
   */
  GHSRV_EXPECT_CLOSE_AFTER
} GHSRV_ExpectAction;

/** @brief Whether a response carries content, and how it ends. */
typedef enum GHSRV_ContentRule {
  /**
   * No content, whatever the fields say: a response to HEAD, a 1xx, 204 or
   * 304. A 1xx or 204 also carries no `Content-Length` or
   * `Transfer-Encoding`.
   */
  GHSRV_CONTENT_NONE = 1,
  /**
   * A 2xx to CONNECT: the connection (HTTP/1.1) or the stream (HTTP/2)
   * becomes a tunnel. The response carries neither `Transfer-Encoding` nor
   * `Content-Length` (RFC 9110 section 9.3.6).
   */
  GHSRV_CONTENT_TUNNEL,
  /** Content framed by the library: a length, chunks, or DATA frames. */
  GHSRV_CONTENT_FRAMED
} GHSRV_ContentRule;

/** @brief The length of an IMF-fixdate, "Sun, 06 Nov 1994 08:49:37 GMT". */
#define GHSRV_DATE_LENGTH 29

/**
 * @brief The content sent so far against the length the head declared.
 *
 * A mismatch aborts the exchange so the peer sees an incomplete message, never
 * a complete wrong one. The content rule decides what the declared length
 * means: for ::GHSRV_CONTENT_NONE (a response to HEAD, a 304) it is the length
 * of content that is not sent, so no content may follow whatever it says.
 */
typedef struct GHSRV_SentLength {
  GHSRV_ContentRule rule; ///< Whether content follows the head.
  int declared;           ///< Non-zero when the head declared a length.
  uint64_t length;        ///< The declared length.
  uint64_t sent;          ///< Bytes of content sent so far.
} GHSRV_SentLength;

/** @brief Why a request was refused before its handler finished it. */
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
   * Starting the request would take the server over its memory budget.
   * HTTP/1.1: 503 and close; HTTP/2: `RST_STREAM REFUSED_STREAM`. Arises only
   * before dispatch; a client engine's request that would start an exchange
   * returns ::GHSRV_ERR_REFUSED.
   */
  GHSRV_REFUSE_OVER_BUDGET,
  /**
   * The server is draining and starts no new request. HTTP/1.1: 503 and
   * close; HTTP/2: `RST_STREAM REFUSED_STREAM` for a stream above the last one
   * the GOAWAY admitted. Arises only before dispatch; a client engine's
   * request returns ::GHSRV_ERR_REFUSED.
   */
  GHSRV_REFUSE_DRAINING,
  /**
   * The request is for a scheme, port or host this connection does not
   * answer for (RFC 9110 sections 7.4 and 15.5.20). HTTP/1.1: 421 and close;
   * HTTP/2: 421 on the stream. Arises only before dispatch.
   */
  GHSRV_REFUSE_MISDIRECTED
} GHSRV_RefusalCause;

/** @brief Each timeout of ::GHSRV_Timeouts, as the thing that fired. */
typedef enum GHSRV_TimeoutKind {
  GHSRV_TIMEOUT_H1_HEAD = 1,
  GHSRV_TIMEOUT_H1_IDLE,
  GHSRV_TIMEOUT_H2_HEADER_BLOCK,
  /**
   * The peer's connection preface and first SETTINGS are overdue. It runs on
   * GHSRV_Timeouts::h2_header_block_ms.
   */
  GHSRV_TIMEOUT_H2_PREFACE,
  GHSRV_TIMEOUT_H2_IDLE,
  GHSRV_TIMEOUT_H2_SETTINGS_ACK,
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
  GHSRV_TIMEOUT_PHA_ANSWER,
  GHSRV_TIMEOUT_REVOCATION_FETCH,
  GHSRV_TIMEOUT_REVOCATION_URL,
  GHSRV_TIMEOUT_WS_CLOSE,
  GHSRV_TIMEOUT_WS_PING,
  GHSRV_TIMEOUT_WS_IDLE,
  GHSRV_TIMEOUT_LINGER,
  GHSRV_TIMEOUT_DRAIN          ///< The deadline given to a stop.
} GHSRV_TimeoutKind;

/** @brief What the engine does about a refusal or a timeout. */
typedef enum GHSRV_OutcomeAction {
  GHSRV_OUTCOME_NOTHING = 1,        ///< Nothing to the connection (a ping is due, say).
  GHSRV_OUTCOME_RESPOND_AND_CLOSE,  ///< Send `status` with `Connection: close`, then the staged close.
  GHSRV_OUTCOME_CLOSE,              ///< Close without a response; mid-message, the peer sees it incomplete.
  GHSRV_OUTCOME_STAGED_CLOSE,       ///< The staged close of RFC 9112, section 9.6.
  GHSRV_OUTCOME_RESPOND_AND_RESET,  ///< HTTP/2: send `status`, then RST_STREAM with `code`.
  GHSRV_OUTCOME_RESET_STREAM,       ///< HTTP/2: RST_STREAM with `code`.
  GHSRV_OUTCOME_GOAWAY,             ///< HTTP/2: GOAWAY with `code`, then close.
  GHSRV_OUTCOME_WS_CLOSE,           ///< WebSocket: a Close frame with `code`.
  GHSRV_OUTCOME_WS_PING,            ///< WebSocket: send a ping.
  GHSRV_OUTCOME_NEXT_URL,           ///< Revocation: try the next URL.
  GHSRV_OUTCOME_UNAVAILABLE         ///< Revocation: answer the want "unavailable".
} GHSRV_OutcomeAction;

/** @brief An outcome, with its status or code. */
typedef struct GHSRV_Outcome {
  GHSRV_OutcomeAction action; ///< What to do.
  uint16_t status;            ///< The status to send, or 0.
  uint32_t code;              ///< The HTTP/2 error code or WebSocket close code, or 0.
  int cancel_handler;         ///< Non-zero when the exchange's handler is canceled.
} GHSRV_Outcome;

/** @brief Where an exchange is, for the rules whose outcome depends on it. */
typedef struct GHSRV_ExchangeState {
  int head_byte_seen;      ///< Any byte of a request head has arrived.
  /**
   * The request was handed to its handler. HTTP/2 refuses a stream with
   * `REFUSED_STREAM` only before this (RFC 9113 section 8.7: the code says
   * no processing happened, so the client may retry).
   */
  int dispatched;
  /**
   * A 100 (Continue) was sent for the request's `Expect: 100-continue` (at a
   * client: one was received).
   */
  int continue_sent;
  /** Some of the request's content has arrived (server) or been sent (client). */
  int content_received;
  /** The request is complete, its content included. */
  int content_complete;
  /**
   * The request carries no content at all (no framing, or a length of
   * zero): an `Expect: 100-continue` on it asks for nothing, so it needs no
   * 100 and its response no close (RFC 9110 section 10.1.1).
   */
  int no_content;
  int response_started;    ///< The response head has been sent.
  unsigned urls_left;      ///< Revocation: URLs not yet tried.
} GHSRV_ExchangeState;

/**
 * @brief What a request's `Expect` field asks at a point of the exchange (RFC
 *        9110, section 10.1.1).
 *
 * Asked at each point in turn: at the head (417 for an expectation that
 * cannot be met), when the content is wanted (100 if none was sent and none
 * of the content has arrived: RFC 9110 lets a server omit the 100 once it
 * has content, and a client that has started sending is not waiting for
 * one), and before a final response (::GHSRV_EXPECT_CLOSE_AFTER when
 * 100-continue was expected, no 100 was sent and the request is not
 * complete; HTTP/1.1 only). The field is a list (RFC 9110 section 5.6.1):
 * every member of every `Expect` line counts, empty members are skipped, and
 * the comparison ignores ASCII case. Any `Expect` in an HTTP/1.0 request is
 * ignored.
 *
 * @param role Which side of the request the caller is: the server receiving
 *        it or the client sending it.
 * @param request The request.
 * @param at Where the exchange is.
 * @param state The exchange; GHSRV_ExchangeState::continue_sent is read.
 * @param[out] out_action What to do.
 * @return ::GHSRV_OK; ::GHSRV_ERR_INVALID for a NULL argument or a role or
 *         point outside its enum.
 */
GHSRV_Result ghsrv_message_expect(GHSRV_Role role,
    const GHSRV_MessageInfo * request, GHSRV_ExpectPoint at,
    const GHSRV_ExchangeState * state, GHSRV_ExpectAction * out_action);

/**
 * @brief Whether the request's `Expect`, read as the list it is, asks for
 *        `100 (Continue)` and nothing else.
 */
int ghsrv_message_expects_continue(const GHSRV_MessageInfo * request);

/**
 * @brief Whether a response carries content (RFC 9110, sections 6.4.1 and
 *        9.3.6; RFC 9112, section 6.3; RFC 9113, section 8.1).
 *
 * @param role Which side of the response the caller is: the server sending it
 *        or the client reading it.
 * @param response The response, with the method it answers.
 * @param[out] out_rule The rule.
 * @return ::GHSRV_OK; ::GHSRV_ERR_INVALID for a NULL argument, a role outside
 *         its enum, or a status outside 100 to 599.
 */
GHSRV_Result ghsrv_message_content_rule(GHSRV_Role role,
    const GHSRV_MessageInfo * response, GHSRV_ContentRule * out_rule);

/**
 * @brief Check that the fields an application gave leave the framing and the
 *        connection to the library, and could not split a message.
 *
 * The library writes `Content-Length` and `Transfer-Encoding` (RFC 9110
 * section 8.6, RFC 9112 section 6), decides the connection's persistence
 * (`Connection`, and the obsolete `Keep-Alive` and `Proxy-Connection`, RFC
 * 9110 section 7.6.1), performs any upgrade itself (`Upgrade`), and in
 * HTTP/2 refuses `TE` too (RFC 9113 section 8.2.2). A server writes `Date`;
 * a client writes `Host` from the authority. Every name must be a token and
 * every value free of control characters other than a tab (RFC 9110 sections
 * 5.1 and 5.5), so no field can carry a line break that would end the head
 * early. Names compare ignoring ASCII case.
 *
 * @param role The side sending the message.
 * @param message The message as the application gave it.
 * @return ::GHSRV_OK; ::GHSRV_ERR_INVALID for a NULL argument, a role outside
 *         its enum, a field the library owns, or a name or value that is not
 *         allowed.
 */
GHSRV_Result ghsrv_message_check_fields(
    GHSRV_Role role, const GHSRV_MessageInfo * message);

/**
 * @brief ::ghsrv_message_check_fields for a trailer section, which also
 *        refuses every field that cannot be acted on after the content (RFC
 *        9110 sections 6.5.1 and 6.5.2).
 *
 * Refused besides the fields the library owns: `TE` and `Trailer` (framing);
 * `Host` (routing); `Expect`, `Max-Forwards`, `Range` and the `If-*`
 * preconditions (request modifiers); `Authorization`,
 * `Proxy-Authorization`, `WWW-Authenticate`, `Proxy-Authenticate`,
 * `Authentication-Info` and `Proxy-Authentication-Info` (authentication);
 * `Age`, `Cache-Control`, `Expires`, `Pragma`, `Date`, `Location`,
 * `Retry-After` and `Vary` (response controls); `Content-Type`,
 * `Content-Encoding`, `Content-Language`, `Content-Location` and
 * `Content-Range` (the content's format); and `Set-Cookie` (RFC 6265
 * section 4.1).
 *
 * @return As ::ghsrv_message_check_fields; ::GHSRV_ERR_INVALID also for a
 *         field above.
 */
GHSRV_Result ghsrv_message_check_trailers(
    GHSRV_Role role, const GHSRV_MessageInfo * message);

/** The first second an IMF-fixdate can write: 0001-01-01T00:00:00Z. */
#define GHSRV_DATE_MIN INT64_C(-62135596800)
/** The last second an IMF-fixdate can write: 9999-12-31T23:59:59Z. */
#define GHSRV_DATE_MAX INT64_C(253402300799)

/**
 * @brief Write the `Date` field's value for a time, as an IMF-fixdate (RFC
 *        9110, sections 5.6.7 and 6.6.1).
 *
 * The format's year is four digits, so a time outside years 1 to 9999 has no
 * IMF-fixdate and is refused.
 *
 * @param unix_seconds The time, in seconds since 1970-01-01T00:00:00Z.
 * @param[out] out_date ::GHSRV_DATE_LENGTH characters and a NUL.
 * @return ::GHSRV_OK; ::GHSRV_ERR_INVALID for a NULL @p out_date or a time
 *         outside ::GHSRV_DATE_MIN to ::GHSRV_DATE_MAX.
 */
GHSRV_Result ghsrv_message_date(
    int64_t unix_seconds, char out_date[GHSRV_DATE_LENGTH + 1]);

/**
 * @brief Start counting the content of a message against its declared length.
 *
 * @param[out] out_check The count.
 * @param rule Whether content follows the head, from
 *        ::ghsrv_message_content_rule (or ::GHSRV_CONTENT_FRAMED for a
 *        request).
 * @param declared Non-zero when the head declared a length.
 * @param length The declared length.
 * @return ::GHSRV_OK; ::GHSRV_ERR_INVALID for a NULL @p out_check, a rule
 *         outside the enum, or a length declared for a tunnel (RFC 9110
 *         section 9.3.6).
 */
GHSRV_Result ghsrv_message_length_start(GHSRV_SentLength * out_check,
    GHSRV_ContentRule rule, int declared, uint64_t length);

/**
 * @brief Count content about to be sent.
 *
 * @param check The count.
 * @param n The bytes about to be sent.
 * @return ::GHSRV_OK; ::GHSRV_ERR_INVALID for NULL, for any content after a
 *         head that has none (::GHSRV_CONTENT_NONE), or for bytes that would
 *         pass the declared length; the count is then unchanged.
 */
GHSRV_Result ghsrv_message_length_add(GHSRV_SentLength * check, size_t n);

/**
 * @brief Check the content at its end against the declared length.
 *
 * @param check The count.
 * @return ::GHSRV_OK, always for a head with no content whatever length it
 *         declared; ::GHSRV_ERR_INVALID for NULL, or when less than the
 *         declared length of framed content was sent.
 */
GHSRV_Result ghsrv_message_length_end(const GHSRV_SentLength * check);

/**
 * @brief What a refused request gets: the status for each cause, and whether
 *        the connection (HTTP/1.1) or the stream (HTTP/2) ends with it.
 *
 * HTTP/2 refuses one stream and never the connection.
 * ::GHSRV_OUTCOME_RESPOND_AND_RESET sends the response and then resets the
 * stream only if the request is not complete (RFC 9113 section 8.1);
 * ::GHSRV_OUTCOME_RESET_STREAM resets it without one.
 *
 * @param role The side that refused it.
 * @param kind The version's engine.
 * @param cause Why.
 * @param state Where the exchange is (a response already started means no
 *        status can be sent; a dispatched HTTP/2 stream is never refused
 *        with `REFUSED_STREAM`).
 * @param[out] out_outcome What to do.
 * @return ::GHSRV_OK; ::GHSRV_ERR_INVALID for a NULL argument or an enum
 *         outside its range; ::GHSRV_ERR_UNSUPPORTED for the client role,
 *         whose tables are built with its engines.
 */
GHSRV_Result ghsrv_message_refusal_outcome(GHSRV_Role role,
    GHSRV_EngineKind kind, GHSRV_RefusalCause cause,
    const GHSRV_ExchangeState * state, GHSRV_Outcome * out_outcome);

/**
 * @brief What happens when a timeout fires.
 *
 * @param role The side whose timeout fired.
 * @param kind The version's engine.
 * @param which The timeout.
 * @param state Where the exchange is.
 * @param[out] out_outcome What to do.
 * @return ::GHSRV_OK; ::GHSRV_ERR_INVALID for a NULL argument, an enum
 *         outside its range, or a timeout the version does not have;
 *         ::GHSRV_ERR_UNSUPPORTED for the client role, whose tables are built
 *         with its engines.
 */
GHSRV_Result ghsrv_message_timeout_outcome(GHSRV_Role role,
    GHSRV_EngineKind kind, GHSRV_TimeoutKind which,
    const GHSRV_ExchangeState * state, GHSRV_Outcome * out_outcome);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHSRV_MESSAGE_INTERNAL_H
