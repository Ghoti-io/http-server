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
 * What the engines share, and the table each protocol fills in.
 *
 * The public entry points of engine.h live in engine.c and do everything that
 * is the same for every protocol: the argument checks, the role checks (so no
 * protocol can forget one), the time checks, and the settings. A protocol
 * supplies the rest through a ::GHSRV_EngineOps table; an engine whose
 * protocol has no table yet reports ::GHSRV_ERR_UNSUPPORTED from every call
 * that would run it.
 */

#ifndef GHOTI_IO_GHSRV_SRC_ENGINE_ENGINE_INTERNAL_H
#define GHOTI_IO_GHSRV_SRC_ENGINE_ENGINE_INTERNAL_H

#include <ghoti.io/http-server/macros.h>

#include <ghoti.io/http-server/engine.h>

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Room for a `Strict-Transport-Security` value, its NUL included. */
#define GHSRV_HSTS_MAX 64

/**
 * @brief What the connection says about a request head: whether it is
 *        refused, and its effective scheme and authority.
 *
 * Preset to the head's own before the check is asked.
 */
typedef struct GHSRV_HeadVerdict {
  /** 0 to accept; else a ::GHSRV_RefusalCause. */
  int refuse;
  const char * scheme;    ///< Static; NULL for CONNECT.
  size_t scheme_len;
  /** Valid until the next head is checked. */
  const char * authority;
  size_t authority_len;
  /** The client's connection is TLS: as this one's, unless a listed proxy
   *  says otherwise of its own. */
  int secure;
} GHSRV_HeadVerdict;

/**
 * @brief A server connection's check of a request head, run before the
 *        request is reported or `100 (Continue)` sent (RFC 9110 section 7.4).
 *
 * @param user As set with ::ghsrv_engine_set_head_check.
 * @param head The request: its scheme the absolute-form target's, or the
 *        transport's; its authority the target's, or `Host`.
 * @param absolute The target is in absolute-form.
 * @param verdict What to make of it.
 */
typedef void (*GHSRV_HeadCheckFn)(void * user, const GHSRV_RequestHead * head,
    int absolute, GHSRV_HeadVerdict * verdict);

/** @brief A request the engine answered or refused before it reported it. */
typedef struct GHSRV_RefusedRequest {
  /** The refusal, or 0 when a timeout ended a head not finished. */
  GHSRV_RefusalCause cause;
  GHSRV_TimeoutKind timeout;
  uint16_t status; ///< As written; 0 when the stream was only reset.
  /** The head as far as it was read, valid during the call; NULL when none
   *  of it could be. Its target and authority may be missing. */
  const GHSRV_RequestHead * head;
  unsigned major;
  unsigned minor; ///< Meaningful with a head.
} GHSRV_RefusedRequest;

/**
 * @brief Told of each request the engine ended before reporting it, once.
 *
 * It runs inside the engine's call: it may copy what it is given and nothing
 * else, and must not call the engine.
 */
typedef void (*GHSRV_RefusedFn)(
    void * user, const GHSRV_RefusedRequest * refused);

/** The largest HTTP/2 stream identifier (RFC 9113, section 5.1.1). */
#define GHSRV_H2_STREAM_MAX UINT64_C(0x7FFFFFFF)

/**
 * @brief One protocol's half of an engine.
 *
 * Each entry is called only after engine.c has checked its arguments, the
 * engine's role and the time, and has kept the time in
 * GHSRV_Engine::now_ms, so a protocol sees only calls its role may make. Each
 * protocol reads the role from the engine and assumes none. Every entry must
 * be set.
 */
typedef struct GHSRV_EngineOps {
  /** Make the protocol's state (GHSRV_Engine::state). */
  GHSRV_Result (*start)(GHSRV_Engine * engine);
  /** Free it. */
  void (*stop)(GHSRV_Engine * engine);
  GHSRV_Result (*feed)(GHSRV_Engine * engine, uint64_t now_ms,
      const uint8_t * data, size_t len, size_t * out_consumed,
      GHSRV_EngineEvent * out_event);
  GHSRV_Result (*finish)(
      GHSRV_Engine * engine, uint64_t now_ms, GHSRV_EngineEvent * out_event);
  int (*wants_read)(const GHSRV_Engine * engine);
  /** @p out_len is never NULL here. */
  const uint8_t * (*output)(const GHSRV_Engine * engine, size_t * out_len);
  GHSRV_Result (*output_consume)(
      GHSRV_Engine * engine, uint64_t now_ms, size_t n);
  GHSRV_Result (*tick)(
      GHSRV_Engine * engine, uint64_t now_ms, GHSRV_EngineEvent * out_event);
  uint64_t (*next_deadline)(const GHSRV_Engine * engine);
  /** Server role only. */
  GHSRV_Result (*respond)(GHSRV_Engine * engine, uint64_t now_ms,
      uint64_t exchange, const GHSRV_ResponseHead * head, int end);
  /** Client role only. */
  GHSRV_Result (*request)(GHSRV_Engine * engine, uint64_t now_ms,
      const GHSRV_RequestHead * head, int end, uint64_t * out_exchange);
  GHSRV_Result (*send_body)(GHSRV_Engine * engine, uint64_t now_ms,
      uint64_t exchange, const uint8_t * data, size_t len, int end,
      size_t * out_accepted);
  GHSRV_Result (*send_trailers)(GHSRV_Engine * engine, uint64_t now_ms,
      uint64_t exchange, const GHSRV_Field * fields, size_t field_count);
  GHSRV_Result (*consume)(
      GHSRV_Engine * engine, uint64_t now_ms, uint64_t exchange, size_t n);
  GHSRV_Result (*abort)(
      GHSRV_Engine * engine, uint64_t now_ms, uint64_t exchange);
  GHSRV_Result (*fail)(
      GHSRV_Engine * engine, uint64_t now_ms, uint64_t exchange);
  GHSRV_Result (*shutdown)(
      GHSRV_Engine * engine, uint64_t now_ms, uint64_t deadline_ms);
  // What the connection layer asks of a server's engine besides.
  /** The HTTP version of its requests: ::major, and the minor of the one
   *  whose head was reported last. */
  unsigned major;
  unsigned (*request_minor)(const GHSRV_Engine * engine);
  /** The most content of one exchange it reports ahead of
   *  ghsrv_engine_consume(). */
  size_t (*unread_bound)(const GHSRV_Engine * engine);
  /** The exchange arrived while the memory budget is pressed: refused, 503,
   *  before the application has it. */
  GHSRV_Result (*over_budget)(
      GHSRV_Engine * engine, uint64_t now_ms, uint64_t exchange);
  /** The exchange arrived early and may not be acted on (RFC 8470 section
   *  5.2): 425 before the application has it. Not counted against the peer,
   *  and no event follows. */
  GHSRV_Result (*too_early)(
      GHSRV_Engine * engine, uint64_t now_ms, uint64_t exchange);
  /** The connection layer could not carry the exchange for want of memory. */
  GHSRV_Result (*out_of_memory)(
      GHSRV_Engine * engine, uint64_t now_ms, uint64_t exchange);
  // Whose turn it is to send where exchanges share a connection; both NULL
  // where one is served at a time.
  /** The exchange with content waiting that was served longest ago, of those
   *  that can send some now; 0 when none can. */
  int (*next_writer)(const GHSRV_Engine * engine, uint64_t * out_exchange);
  /** Content of @p left bytes waits for the exchange, none of it offered to
   *  ghsrv_engine_send_body() yet. */
  void (*want_write)(GHSRV_Engine * engine, uint64_t exchange, size_t left);
  /** The input is held back (@p hold) or let go: the peer is not given the
   *  time the wait took. NULL where nothing is timed on the input. */
  void (*hold_input)(GHSRV_Engine * engine, uint64_t now_ms, int hold);
  /** Adds what the protocol's codec counted; NULL where it counts nothing. */
  void (*add_stats)(const GHSRV_Engine * engine, GHSRV_EngineStats * stats);
} GHSRV_EngineOps;

/** @brief An engine: what every protocol shares, then the protocol's own. */
struct GHSRV_Engine {
  GHSRV_Role role;                   ///< As given to create; never assumed.
  GHSRV_EngineKind kind;             ///< As given to create.
  GHSRV_Limits limits;               ///< Copied at create, validated.
  GHSRV_Timeouts timeouts;           ///< Copied at create, validated.
  uint64_t start_ms;                 ///< The clock at create.
  uint64_t now_ms;                   ///< The last time told; never goes back.
  const GHSRV_Allocator * allocator; ///< Borrowed; never NULL.
  const GHSRV_EngineOps * ops;       ///< NULL while the protocol is not built.
  void * state;                      ///< The protocol's own.
  /** How far the connection is through ending; the protocol moves it. */
  GHSRV_EngineCloseState close_state;
  int has_wall_clock;                ///< Non-zero once the calendar is told.
  int64_t wall_clock_s;              ///< The calendar time last told.
  /** Invariants of this library found broken; see engine.h. */
  uint64_t internal_errors;
  /** The input is being held back by the session (::ghsrv_engine_hold_input):
   *  the clocks of what the peer is sending are not running. */
  int input_held;
  /** The bytes came over TLS (::ghsrv_engine_set_secure). */
  int secure;
  /** The `Strict-Transport-Security` value to send; NULL for none.
   *  Borrowed. */
  const char * hsts;
  /** A response delimited by the close was abandoned part way: its connection
   *  must not end as a complete stream would (a TLS connection sends no
   *  close_notify). */
  int response_cut;
  /** The transport can end a cut-off close-delimited response without
   *  discarding what was written, and does when ::response_cut is set: the
   *  close state is then ::GHSRV_ENGINE_CLOSED rather than
   *  ::GHSRV_ENGINE_ABORTED. */
  int keep_cut_output;
  GHSRV_HeadCheckFn head_check; ///< NULL for none.
  void * head_check_user;
  /** A WebSocket handler is registered: HTTP/2 advertises
   *  SETTINGS_ENABLE_CONNECT_PROTOCOL (RFC 8441) and no other time. Fixed at
   *  create, because the setting is the connection's first frame. */
  int ws_enabled;
  /** The bytes of the next ::ghsrv_engine_feed arrived as TLS early data; the
   *  session's, which never mixes them with others in one call. */
  int input_early;
  /** An octet of the head last reported arrived as early data. */
  int head_early;
  /** What this engine counted; the codec's own counts and
   *  ::internal_errors are added by ghsrv_engine_stats(). */
  GHSRV_EngineStats stats;
  GHSRV_EngineEnd end; ///< Why the connection ended.
  /** The status of the last response the engine wrote itself. A caller that
   *  would know what a call of its own came to sets it to 0 first. */
  unsigned answered;
  GHSRV_RefusedFn refused; ///< NULL for none.
  void * refused_user;
};

// ---- What an engine counts ------------------------------------------------

/** A request was refused: once for each, where it is decided. */
void ghsrv_engine_count_refusal(
    GHSRV_Engine * engine, GHSRV_RefusalCause cause);
/** A final response head was accepted or written. A 1xx is not counted. */
void ghsrv_engine_count_response(GHSRV_Engine * engine, unsigned status);
/** A timeout fired, whatever comes of it. */
void ghsrv_engine_count_timeout(
    GHSRV_Engine * engine, GHSRV_TimeoutKind which);

/**
 * The connection is ending for @p cause. The first cause is kept, except that
 * an orderly one (a stop, a client's GOAWAY, its close, an idle connection's
 * time) gives way to one that is not.
 */
void ghsrv_engine_note_end(GHSRV_Engine * engine, GHSRV_ConnectionCause cause);
/** The same for a timeout, which it names. */
void ghsrv_engine_note_timeout(
    GHSRV_Engine * engine, GHSRV_TimeoutKind which);
/** The same for a cap, which it names. */
void ghsrv_engine_note_limit(GHSRV_Engine * engine, GHSRV_LimitKind which);
/** The same for a refusal that ends the connection: what it comes to (a cap,
 *  a broken protocol, want of memory), and which it was. */
void ghsrv_engine_note_refusal(
    GHSRV_Engine * engine, GHSRV_RefusalCause cause);

/** What a connection's end is to an exchange it takes with it. */
void ghsrv_engine_end_cancels(const GHSRV_EngineEnd * end,
    GHSRV_CancelCause * cause, GHSRV_TimeoutKind * timeout);

/** Tell @p fn of each request the engine ends before reporting it. */
void ghsrv_engine_set_refused(
    GHSRV_Engine * engine, GHSRV_RefusedFn fn, void * user);

/**
 * @brief The table for a protocol in a role.
 *
 * @param role A valid ::GHSRV_Role.
 * @param kind A valid ::GHSRV_EngineKind.
 * @return The table, or NULL while that protocol is not built for the role.
 */
const GHSRV_EngineOps * ghsrv_engine_ops_for(
    GHSRV_Role role, GHSRV_EngineKind kind);

/**
 * @brief Send @p value as `Strict-Transport-Security` on every final https
 *        response but a 421 (RFC 6797 section 7.1); NULL or "" for none.
 *        Borrowed: it must outlive the engine, and be shorter than
 *        ::GHSRV_HSTS_MAX.
 */
void ghsrv_engine_set_hsts(GHSRV_Engine * engine, const char * value);

/** @brief Check every request head with @p check; NULL for none. */
void ghsrv_engine_set_head_check(
    GHSRV_Engine * engine, GHSRV_HeadCheckFn check, void * user);

/** The HTTP/1.1 server's table (h1.c). */
extern const GHSRV_EngineOps ghsrv_h1_server_ops;
extern const GHSRV_EngineOps ghsrv_h1_client_ops;

/** The HTTP/2 server's table (h2.c). */
extern const GHSRV_EngineOps ghsrv_h2_server_ops;

/**
 * @brief The minor version of the HTTP/1.x request whose head an HTTP/1.1
 *        engine reported last: 0 or 1.
 */
unsigned ghsrv_h1_request_minor(const GHSRV_Engine * engine);

/**
 * @brief An HTTP/1.1 server engine's exchange could not be carried for want
 *        of memory outside the engine (the connection layer's request
 *        object or buffers): refused as the engine refuses its own
 *        out-of-memory, 503 and close before the response head, the
 *        response cut off after it. The exchange is cancelled.
 *
 * @return GHSRV_OK, or GHSRV_ERR_INVALID for an engine that is not an
 *   HTTP/1.1 server, an earlier time, or an exchange that is not the live
 *   one or is already cancelled.
 */
GHSRV_Result ghsrv_h1_out_of_memory(
    GHSRV_Engine * engine, uint64_t now_ms, uint64_t exchange);

/**
 * @brief An HTTP/1.1 server engine's exchange arrived while the server's
 *        memory budget is pressed: refused before it is handed to the
 *        application, 503 with `Connection: close` (RFC 9110 section
 *        15.6.4), and the exchange canceled. The exchanges already handed
 *        on are not touched: finishing them is what frees the memory.
 *
 * @return As ::ghsrv_h1_out_of_memory.
 */
GHSRV_Result ghsrv_h1_over_budget(
    GHSRV_Engine * engine, uint64_t now_ms, uint64_t exchange);

/**
 * @brief An HTTP/2 server engine's exchange could not be carried for want of
 *        memory outside the engine: refused before it is handed to the
 *        application, 503 and `RST_STREAM NO_ERROR` (RFC 9113 section 8.1),
 *        counted against the peer, and the exchange canceled. The connection
 *        and its other streams go on.
 *
 * @return GHSRV_OK, or GHSRV_ERR_INVALID for an engine that is not an HTTP/2
 *   server, an earlier time, or an exchange that is not live or has had a
 *   response.
 */
GHSRV_Result ghsrv_h2_out_of_memory(
    GHSRV_Engine * engine, uint64_t now_ms, uint64_t exchange);

/**
 * @brief An HTTP/2 server engine's exchange arrived while the server's memory
 *        budget is pressed: refused before it is handed to the application,
 *        `RST_STREAM REFUSED_STREAM`, so that the client may send it again
 *        (RFC 9113 section 8.7), counted against the peer, and the exchange
 *        canceled.
 *
 * @return As ::ghsrv_h2_out_of_memory.
 */
GHSRV_Result ghsrv_h2_over_budget(
    GHSRV_Engine * engine, uint64_t now_ms, uint64_t exchange);

/**
 * @brief An HTTP/1.1 server engine's exchange arrived early and may not be
 *        acted on: 425 (Too Early) before it is handed to the application (RFC
 *        8470 section 5.2), with no content, and the exchange over. The
 *        connection is kept, what is left of the request read and discarded
 *        within `h1_max_drain_bytes`; a request that cannot be drained, one
 *        still waiting for its 100 (Continue) or one that asked for it closes
 *        the connection after the response.
 *
 * @return As ::ghsrv_h1_out_of_memory.
 */
GHSRV_Result ghsrv_h1_too_early(
    GHSRV_Engine * engine, uint64_t now_ms, uint64_t exchange);

/**
 * @brief The same for an HTTP/2 server engine: 425, `RST_STREAM NO_ERROR` when
 *        the request is incomplete (RFC 9113 section 8.1), and the stream
 *        over. Not counted against the peer: the request was well formed, and
 *        all of a gateway's traffic may be early.
 *
 * @return As ::ghsrv_h2_out_of_memory.
 */
GHSRV_Result ghsrv_h2_too_early(
    GHSRV_Engine * engine, uint64_t now_ms, uint64_t exchange);

/**
 * @brief The TLS layer of an HTTP/2 server engine's connection was asked to
 *        renegotiate, which RFC 9113 section 9.2.1 makes a connection error:
 *        `GOAWAY PROTOCOL_ERROR`, every exchange canceled, and the close.
 *
 * @return GHSRV_OK, or GHSRV_ERR_INVALID for an engine that is not an HTTP/2
 *   server or an earlier time.
 */
GHSRV_Result ghsrv_h2_renegotiation(GHSRV_Engine * engine, uint64_t now_ms);

/**
 * @brief The session holds the peer's octets back (while a question to the
 *        client is open) or lets them go: the clocks of what the peer is
 *        sending (an HTTP/1.1 request body's stall and rate floor) do not
 *        run while they are held, and start again from the release, since the
 *        wait is the server's and not the peer's.
 */
void ghsrv_engine_hold_input(GHSRV_Engine * engine, uint64_t now_ms, int hold);

/**
 * @brief End the exchange's stream with `RST_STREAM(HTTP_1_1_REQUIRED)`: the
 *        request asked for something HTTP/2 forbids (post-handshake
 *        authentication, RFC 9113 section 9.2.3 and RFC 8740 section 3), and
 *        the code says the request needs HTTP/1.1 (RFC 9113 section 7). That
 *        choice is by analogy to section 9.2.1; no text says the client
 *        retries. The reset is the server's own and is not counted against
 *        the peer.
 *
 * @return GHSRV_OK; GHSRV_ERR_INVALID for an engine that is not an HTTP/2
 *   server, an earlier time or an unknown exchange; GHSRV_ERR_CANCELLED for
 *   an exchange already canceled.
 */
GHSRV_Result ghsrv_h2_http11_required(
    GHSRV_Engine * engine, uint64_t now_ms, uint64_t exchange);

/**
 * @brief Answers the Extended CONNECT of a WebSocket (RFC 8441) the server
 *        engine reported: @p accept with a 200 begins the tunnel, and the
 *        octets of both ways are then the stream's DATA (the request's through
 *        the body events and ghsrv_engine_consume(), the response's through
 *        ghsrv_engine_send_body(), whose @c end sends END_STREAM and waits,
 *        for as long as the closing handshake does, for the peer's before the
 *        stream is reset CANCEL). Without @p accept it is a refusal, a
 *        complete response of 400 or more.
 *
 * @return GHSRV_OK, GHSRV_ERR_INVALID for an exchange that is not such a
 *   request or was answered, GHSRV_ERR_CANCELLED, or GHSRV_ERR_OOM.
 */
GHSRV_Result ghsrv_h2_ws_answer(GHSRV_Engine * engine, uint64_t now_ms,
    uint64_t exchange, unsigned status, const GHSRV_Field * fields,
    size_t count, int accept);

/** Whether the client of an HTTP/2 server engine has said it opens no more
 *  streams: its tunnels are told to close (RFC 9113 section 6.8). */
int ghsrv_h2_peer_goaway(const GHSRV_Engine * engine);

/** How many times an HTTP/2 server engine has looked at one of its exchanges
 *  to bring its clocks up to date, so that the tests can hold that what one
 *  exchange does costs the others nothing. */
uint64_t ghsrv_h2_test_visits(const GHSRV_Engine * engine);

/** How much of what an HTTP/2 server engine keeps about its exchanges differs
 *  from what they are: 0 for an engine in order. The tests and the fuzz
 *  harness ask after their calls; it walks every exchange, so nothing else
 *  should. */
size_t ghsrv_h2_test_disagreements(const GHSRV_Engine * engine);

/**
 * @brief Answer a WebSocket handshake on an HTTP/1.1 exchange with the
 *        response the handshake made.
 *
 * With @p upgrade the 101 (status 101) is written with @p fields as they are,
 * after the `100 (Continue)` the request expects when none went (RFC 9110
 * section 7.8), and the engine then reads no more HTTP, keeps its output until
 * it is written, and reports no event for the exchange: the octets after the
 * request are the WebSocket's. The request must be complete. Without it, a
 * refusal (status 400 or more) is written, with `Date`, the policy's fields,
 * @p fields, no content and `Connection: close`, and the connection closes in
 * stages after it.
 *
 * @return GHSRV_OK; GHSRV_ERR_INVALID for an engine that is not an HTTP/1.1
 *   server, an earlier time, an exchange that is not the live one or has been
 *   answered, an upgrade of a request that is incomplete, HTTP/1.0 or draining;
 *   GHSRV_ERR_CANCELLED; GHSRV_ERR_OOM, which writes nothing.
 */
GHSRV_Result ghsrv_h1_ws_answer(GHSRV_Engine * engine, uint64_t now_ms,
    uint64_t exchange, unsigned status, const GHSRV_Field * fields,
    size_t count, int upgrade);

/** @brief Whether an HTTP/1.1 engine has switched protocols. */
int ghsrv_h1_is_upgraded(const GHSRV_Engine * engine);

/**
 * @brief The WebSocket on an upgraded HTTP/1.1 connection has ended: close in
 *        stages (the server's FIN first, then a bounded read and discard), or
 *        with @p abort at once. @p peer_eof says the peer's stream ended, which
 *        leaves nothing to wait for. Does nothing to an engine that has not
 *        been upgraded.
 */
void ghsrv_h1_upgraded_end(
    GHSRV_Engine * engine, uint64_t now_ms, int abort, int peer_eof);

/** Faults the tests can plant in an HTTP/1.1 server engine. */
typedef enum GHSRV_H1Fault {
  GHSRV_H1_FAULT_NONE = 0,
  /** Every call into the codec's parser answers GHTTP_ERR_INVALID. */
  GHSRV_H1_FAULT_CODEC,
  /** Every rule of the shared message layer the engine asks fails. */
  GHSRV_H1_FAULT_RULES
} GHSRV_H1Fault;

/**
 * @brief Plants @p fault in an HTTP/1.1 server engine, so the tests can see
 *        what the engine does about an error of this library's own: count
 *        it, answer 500 and close, or cut off a response begun. Not for
 *        anything but tests.
 */
void ghsrv_h1_test_fault(GHSRV_Engine * engine, GHSRV_H1Fault fault);

/**
 * @brief Has an HTTP/2 server engine be answered with an error by the shared
 *        message layer when it asks how to take a request, and what a timeout
 *        leads to: an error of this library's own, as above. Not for anything
 *        but tests.
 */
void ghsrv_h2_test_fault(GHSRV_Engine * engine);

/**
 * @brief Has an HTTP/2 server engine's codec answer its next input with an
 *        error, @p memory saying whether for want of it, and keep nothing of
 *        that: what no input is known to bring about. Not for anything but
 *        tests.
 */
void ghsrv_h2_test_feed_fault(GHSRV_Engine * engine, int memory);

/**
 * @brief ::ghsrv_engine_create with the protocol's table given rather than
 *        looked up.
 *
 * ::ghsrv_engine_create is this with ::ghsrv_engine_ops_for. The tests call
 * it with a table of their own, which records what reaches it, so that every
 * line of the shared layer that hands a call to a protocol runs before any
 * protocol is built. Not exported.
 *
 * @param ops The table; NULL for a protocol that is not built.
 * @return As ::ghsrv_engine_create, plus whatever @p ops' start returns,
 *         after which nothing is left allocated.
 */
GHSRV_Result ghsrv_engine_create_with(GHSRV_Role role, GHSRV_EngineKind kind,
    const GHSRV_EngineOps * ops, const GHSRV_Limits * limits,
    const GHSRV_Timeouts * timeouts, uint64_t now_ms,
    const GHSRV_Allocator * allocator, GHSRV_Engine ** out_engine);

/**
 * @brief ::ghsrv_engine_create_with for a connection of a server that has a
 *        WebSocket handler (@p ws_enabled non-zero).
 */
GHSRV_Result ghsrv_engine_create_ws(GHSRV_Role role, GHSRV_EngineKind kind,
    const GHSRV_EngineOps * ops, const GHSRV_Limits * limits,
    const GHSRV_Timeouts * timeouts, uint64_t now_ms,
    const GHSRV_Allocator * allocator, int ws_enabled,
    GHSRV_Engine ** out_engine);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHSRV_SRC_ENGINE_ENGINE_INTERNAL_H
