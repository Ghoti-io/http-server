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
 * The request object as the library holds it: what lies behind the opaque
 * ::GHSRV_Request of request.h, and the record each call on it travels in.
 *
 * **The reference word.** One atomic word holds the count and two flags, so
 * that whether to free the request and whether to tell the connection that
 * the application has let go are decided by one compare-and-swap, never by
 * two reads another thread can come between:
 *
 * - ::GHSRV_REF_LIBRARY: the library's own reference, held from dispatch
 *   until the response ends or the request is canceled; it is set and
 *   cleared only on the connection's thread.
 * - ::GHSRV_REF_PENDING: the application's last reference went while the
 *   library held its own, and GHSRV_Request::released_op is posted to tell
 *   the connection, which clears the flag when it has acted.
 * - The rest, in units of ::GHSRV_REF_ONE: the application's references
 *   (calls in flight hold one each).
 *
 * The request is freed when the word reaches zero, by whoever brings it
 * there.
 */

#ifndef GHOTI_IO_GHSRV_REQUEST_INTERNAL_H
#define GHOTI_IO_GHSRV_REQUEST_INTERNAL_H

#include <ghoti.io/http-server/macros.h>

#include <ghoti.io/http-server/allocator.h>
#include <ghoti.io/http-server/engine.h>
#include <ghoti.io/http-server/request.h>

#include "../engine/ws_internal.h"

#include <ghoti.io/cutil/atomic.h>
#include <ghoti.io/cutil/loop.h>
#include <ghoti.io/cutil/mutex.h>
#include <ghoti.io/cutil/socket.h>
#include <ghoti.io/cutil/thread.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** The library's reference, in the reference word. */
#define GHSRV_REF_LIBRARY ((size_t)1)
/** The connection is being told that the application let go. */
#define GHSRV_REF_PENDING ((size_t)2)
/** One application reference. */
#define GHSRV_REF_ONE ((size_t)4)
/** The most application references the word can count. */
#define GHSRV_REF_MAX (SIZE_MAX / GHSRV_REF_ONE)

typedef struct GHSRV_Session GHSRV_Session;
typedef struct GHSRV_TlsRecord GHSRV_TlsRecord;

/** @brief What a call does. */
typedef enum GHSRV_CallKind {
  GHSRV_CALL_RESPOND = 1,
  GHSRV_CALL_WRITE,
  GHSRV_CALL_FINISH,
  GHSRV_CALL_ABORT,
  GHSRV_CALL_READ,
  /** The WebSocket calls (ws_request.c); a request that accepted one is the handle. */
  GHSRV_CALL_WS_ACCEPT,
  GHSRV_CALL_WS_READ,
  GHSRV_CALL_WS_SEND,
  GHSRV_CALL_WS_PING,
  GHSRV_CALL_WS_CLOSE
} GHSRV_CallKind;

/**
 * @brief What `accept` is asked to do: the handshake's choices and this
 *        WebSocket's own limits. Defaults from ::ghsrv_ws_options_default.
 */
typedef struct GHSRV_WsOptions {
  /** The subprotocols served, in order of preference; copied. */
  const char * const * subprotocols;
  size_t subprotocol_count;
  /** Offer permessage-deflate (not while the budget is pressed). */
  int deflate;
  /** Deliver messages in parts (W1). */
  int streaming;
  /** Messages shorter than this go uncompressed. */
  size_t compress_min_bytes;
  /** Fields added to the 101 or 200; copied. `Sec-WebSocket-*`, framing and
   *  connection fields are refused. */
  const GHSRV_Field * fields;
  size_t field_count;
  /** This WebSocket's caps; 0 for the server's. Only ever lower them. */
  size_t max_message_bytes;
  size_t max_frame_payload;
} GHSRV_WsOptions;

/** @brief The defaults: no subprotocol, deflate offered, whole messages. */
void ghsrv_ws_options_default(GHSRV_WsOptions * options);

/**
 * @brief The accept's outcome. @p status is the status sent: 101 or 200 for
 *        ::GHSRV_OK, and for ::GHSRV_ERR_REFUSED the refusal the library has
 *        already answered with (the application must not respond).
 */
typedef void (*GHSRV_WsAcceptFn)(
    GHSRV_Request * request, GHSRV_Result result, unsigned status, void * user);

/**
 * @brief A delivery: a message or part, or the end. @p event is valid for the
 *        call; its data until the next read.
 */
typedef void (*GHSRV_WsReadFn)(GHSRV_Request * request, GHSRV_Result result,
    const GHSRV_WsEvent * event, void * user);

/**
 * @brief One call on a request, from the moment it is made until its outcome
 *        has been reported.
 *
 * Made on the caller's thread, with everything it carries copied into the
 * same allocation; posted to the connection's loop when made from another
 * thread; queued there while it waits for the engine (content); then posted
 * to the completion's loop to report, and freed there. It holds an
 * application reference to the request throughout.
 */
typedef struct GHSRV_Call {
  GCU_Loop_Op op;           ///< Posts it; idle again in each callback.
  GHSRV_Request * request;  ///< Referenced until the call is freed.
  GHSRV_CallKind kind;
  GHSRV_Completion done;    ///< Where the outcome goes.
  GHSRV_Result result;      ///< The outcome, once known.
  GHSRV_ResponseHead head;  ///< respond: the head, fields copied.
  GHSRV_Field * fields;     ///< respond and finish: the fields, copied.
  size_t field_count;
  int end;                  ///< respond and write: the response ends.
  const uint8_t * data;     ///< write: the content (copied, or handed over).
  size_t len;
  size_t taken;             ///< write: how much the engine has taken.
  GHSRV_ReleaseFn release;  ///< write: releases handed-over content.
  void * release_user;
  GHSRV_ReadFn read_fn;     ///< read: the reader.
  GHSRV_WsReadFn ws_read_fn;     ///< ws read: the reader.
  GHSRV_WsAcceptFn ws_accept_fn; ///< ws accept: the report.
  GHSRV_WsOptions ws_options;    ///< ws accept: what was asked, copied.
  GHSRV_WsEvent ws_event;        ///< ws read: what is delivered.
  int ws_binary;                 ///< ws send: binary, else text.
  unsigned ws_status;            ///< ws accept: the status sent.
  uint16_t ws_code;              ///< ws close: the code, 0 for none.
  void * read_user;
  GCU_Loop * read_loop;
  const uint8_t * slice;    ///< read: what is delivered.
  size_t slice_len;
  int slice_end;
  struct GHSRV_Call * next; ///< The request's queue of content to send.
} GHSRV_Call;

/** @brief A request. */
struct GHSRV_Request {
  /** The reference word; see the file's description. */
  GCU_Atomic_Size refs;
  const GHSRV_Allocator * allocator; ///< Where it came from; never NULL.

  // Fixed when the connection makes it; any thread reads these.
  GCU_Loop * loop;           ///< The connection's loop; NULL for ghsrv_request_new.
  GCU_Thread loop_thread;    ///< The thread that runs it.
  GCU_Loop_Op released_op;   ///< Tells the connection the application let go.
  /**
   * Guards `attached`. A post to the connection's loop from another thread
   * is made while holding it, and only while the request is attached: the
   * loop is alive then, because the library lets go on the loop's thread,
   * before the connection (and so the loop) can end. Once the library has
   * let go, the loop may be destroyed at any moment, so nothing is posted
   * to it again.
   */
  GCU_MUTEX_T lock;
  int has_lock;              ///< `lock` was made (not for ghsrv_request_new).
  int attached;              ///< The library holds it; under `lock`.
  GHSRV_RequestHead head;    ///< As it arrived, in the request's own memory.
  unsigned version_major;
  unsigned version_minor;
  const char * scheme;       ///< The connection's; NULL for none.
  int has_addresses;         ///< peer and local hold the connection's.
  GCU_Socket_Address peer;   ///< The client.
  GCU_Socket_Address local;  ///< The address the client reached.
  /** Where the client came from; a direct client is `peer`. */
  GHSRV_ClientSource client_source;
  int client_has_address;    ///< A proxy named an address: `client`.
  int client_has_port;       ///< And a port with it.
  GCU_Socket_Address client;
  char * client_node;        ///< The identifier as written; NULL for none.
  /** The connection's TLS, referenced; NULL in the clear. */
  GHSRV_TlsRecord * tls;
  /** Lowered when the request is freed; NULL for none. */
  GCU_Atomic_Size * live_count;
  /**
   * Non-zero once a call on the request was refused for want of memory
   * (::GHSRV_ERR_OOM to the application), on any thread. A request released
   * after that without a response is answered as the server's own want of
   * memory, not as a failed handler.
   */
  GCU_Atomic_Size memory_refused;

  // The connection's thread only.
  GHSRV_Session * session;   ///< NULL once the library has let go.
  uint64_t exchange;
  int cancelled;             ///< Canceled by the library.
  int head_sent;             ///< A final response head was sent.
  int response_ended;        ///< Ended, failed or aborted.
  int content_wanted;        ///< A read has been asked for.
  int content_end;           ///< The peer's content is complete.
  uint8_t * body;            ///< Content arrived and not yet delivered.
  size_t body_len;
  size_t body_cap;
  uint8_t * slice;           ///< Content delivered by the last read.
  size_t slice_len;
  size_t slice_cap;
  GHSRV_Field * trailers;    ///< The peer's trailer fields, copied.
  size_t trailer_count;
  GHSRV_Call * read;         ///< The read waiting for content.
  /** The WebSocket this request is, or may become; NULL for none. */
  struct GHSRV_WsConn * ws;
  GHSRV_Call * writes;       ///< Content and the finish waiting to be sent.
  GHSRV_Call ** writes_tail;
  /** Its place among those with content to hand to a waiting read. */
  GHSRV_Request * deliver_prev;
  GHSRV_Request * deliver_next;
  int deliver_queued;
  /**
   * Counts releases the connection was not told of, their post having failed,
   * so that it looks for them; set with the session, NULL for none. Raised
   * under `lock`, and only while attached.
   */
  GCU_Atomic_Size * unseen;
};

/**
 * @brief Make a request holding one reference, the caller's, that no
 *        connection made.
 *
 * Only the tests call this, for the reference count alone; every call that
 * acts on such a request is refused.
 *
 * @param allocator Where its memory comes from; NULL means
 *        ::ghsrv_allocator_default. Borrowed: it must outlive the request.
 * @param[out] out_request The request.
 * @return ::GHSRV_OK; ::GHSRV_ERR_INVALID for a NULL @p out_request;
 *         ::GHSRV_ERR_OOM.
 */
GHSRV_Result ghsrv_request_new(
    const GHSRV_Allocator * allocator, GHSRV_Request ** out_request);

/**
 * @brief Make the request for an exchange the engine reported, holding the
 *        library's reference and the handler's.
 *
 * Called on the connection's loop thread. The head is copied.
 *
 * @return ::GHSRV_OK; ::GHSRV_ERR_OOM.
 */
GHSRV_Result ghsrv_request_dispatched(GHSRV_Session * session,
    const GHSRV_Allocator * allocator, GCU_Loop * loop, uint64_t exchange,
    const GHSRV_RequestHead * head, unsigned major, unsigned minor,
    GHSRV_Request ** out_request);

/**
 * @brief Give up the library's reference, on the connection's thread; frees
 *        the request when nothing else holds it.
 */
void ghsrv_request_library_release(GHSRV_Request * request);

/**
 * @brief Whether the application has let go of a request the library still
 *        holds without the connection having been told: the notice could
 *        not be posted. On the connection's thread, which then acts as the
 *        notice would have. Only the library holds such a request, so
 *        nothing can change the answer under the caller.
 */
int ghsrv_request_released_unseen(const GHSRV_Request * request);

/**
 * @brief Whether a call on @p request was refused for want of memory
 *        (GHSRV_Request::memory_refused). Any thread.
 */
int ghsrv_request_memory_refused(const GHSRV_Request * request);

/**
 * @brief Make the next @p n posts to a connection's loop (calls, and the
 *        notice that the application let go) fail as if the loop were out of
 *        memory. Not for anything but tests.
 */
void ghsrv_request_test_refuse_posts(size_t n);

/**
 * @brief Report a call's outcome: post its completion, or free it when it
 *        has none. On the connection's thread.
 */
void ghsrv_call_complete(GHSRV_Call * call, GHSRV_Result result);

/** @brief Report an accept: post its callback. On the connection's thread. */
void ghsrv_call_report_accept(
    GHSRV_Call * call, GHSRV_Result result, unsigned status);

/** @brief Deliver a WebSocket read; @p event is copied. On the connection's thread. */
void ghsrv_call_deliver_ws_read(
    GHSRV_Call * call, GHSRV_Result result, const GHSRV_WsEvent * event);

/**
 * @brief Accept the WebSocket handshake that @p request is (D-S6-3 to D-S6-6).
 *        @p done reports ::GHSRV_OK with the status sent, ::GHSRV_ERR_REFUSED
 *        with the refusal already answered, ::GHSRV_ERR_CANCELLED, or
 *        ::GHSRV_ERR_INVALID for a request that is not one or was answered.
 */
GHSRV_Result ghsrv_request_ws_accept(GHSRV_Request * request,
    const GHSRV_WsOptions * options, GHSRV_WsAcceptFn done, void * user_data,
    GCU_Loop * loop);

/** @brief The next delivery of an accepted WebSocket; one read waits at a time. */
GHSRV_Result ghsrv_request_ws_read(GHSRV_Request * request, GHSRV_WsReadFn fn,
    void * user_data, GCU_Loop * loop);

/** @brief Send data of a message, copied. */
GHSRV_Result ghsrv_request_ws_send(GHSRV_Request * request, int binary,
    const void * data, size_t len, int end, const GHSRV_Completion * done);

/** @brief Send data of a message, handed over until @p release. */
GHSRV_Result ghsrv_request_ws_send_handover(GHSRV_Request * request,
    int binary, void * data, size_t len, int end, GHSRV_ReleaseFn release,
    void * release_user, const GHSRV_Completion * done);

/** @brief An application Ping of up to 125 octets. */
GHSRV_Result ghsrv_request_ws_ping(GHSRV_Request * request, const void * data,
    size_t len, const GHSRV_Completion * done);

/** @brief Start the closing handshake: @p code 0 for none; the reason UTF-8. */
GHSRV_Result ghsrv_request_ws_close(GHSRV_Request * request, uint16_t code,
    const void * reason, size_t reason_len, const GHSRV_Completion * done);

/** @brief Deliver a read: post its callback. On the connection's thread. */
void ghsrv_call_deliver_read(GHSRV_Call * call, GHSRV_Result result,
    const uint8_t * data, size_t len, int end);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHSRV_REQUEST_INTERNAL_H
