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
 * - ::GHSRV_REF_FIBER_READ and ::GHSRV_REF_FIBER_WS_READ: a fiber's read is
 *   in flight. It can outlast the fiber's wait for it, so the reference it
 *   holds, as every call does, is not taken for the application's: a fiber
 *   that is waiting has one of its own.
 * - The rest, in units of ::GHSRV_REF_ONE: the application's references
 *   (calls in flight hold one each).
 *
 * The request is freed when the word reaches zero, by whoever brings it
 * there.
 */

#ifndef GHOTI_IO_GHSRV_SRC_REQUEST_REQUEST_INTERNAL_H
#define GHOTI_IO_GHSRV_SRC_REQUEST_REQUEST_INTERNAL_H

#include <ghoti.io/http-server/macros.h>

#include <ghoti.io/http-server/allocator.h>
#include <ghoti.io/http-server/engine.h>
#include <ghoti.io/http-server/request.h>
#include <ghoti.io/http-server/websocket.h>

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
/** A fiber's read holds one of the references. */
#define GHSRV_REF_FIBER_READ ((size_t)4)
/** A fiber's WebSocket read holds one. */
#define GHSRV_REF_FIBER_WS_READ ((size_t)8)
/** One application reference. */
#define GHSRV_REF_ONE ((size_t)16)
/** The most application references the word can count. */
#define GHSRV_REF_MAX (SIZE_MAX / GHSRV_REF_ONE)

typedef struct GHSRV_Session GHSRV_Session;
typedef struct GHSRV_FiberWait GHSRV_FiberWait;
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
  GHSRV_CALL_WS_CLOSE,
  /** The library's own: the reader of a message has returned. */
  GHSRV_CALL_WS_RESUME,
  /** Post-handshake authentication (session/pha.c). */
  GHSRV_CALL_PHA
} GHSRV_CallKind;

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
  bool ws_binary;                ///< ws send: binary, else text.
  unsigned ws_status;            ///< ws accept: the status sent.
  uint16_t ws_code;              ///< ws close: the code, 0 for none.
  GTLS_ClientAuthMode pha_mode;  ///< pha: what is asked of the client.
  void * read_user;
  GCU_Loop * read_loop;
  /** A fiber's read: its bit in the reference word; 0 for any other call. */
  size_t fiber_read;
  const uint8_t * slice;    ///< read: what is delivered.
  size_t slice_len;
  int slice_end;
  struct GHSRV_Call * next; ///< The request's queue of content to send.
} GHSRV_Call;

/** @brief What a request's watches wait for. */
typedef enum GHSRV_WatchState {
  GHSRV_WATCH_ARMED = 0, ///< The exchange runs.
  GHSRV_WATCH_CANCELED,  ///< It was canceled; a new watch is posted at once.
  GHSRV_WATCH_OVER       ///< The response ended: nothing can be canceled.
} GHSRV_WatchState;

/** @brief One cancel watch, from its registration until it is called or
 *  dropped. In its request's list, under the request's lock. */
typedef struct GHSRV_WatchRecord {
  GCU_Loop_Op op;
  struct GHSRV_WatchRecord * next;
  GHSRV_Request * request;
  GHSRV_CancelFn fn;
  void * user_data;
  GCU_Loop * loop; ///< NULL for the connection's, however it was named.
  int at_end;      ///< Told of the response's end too, and not dropped.
  int own;         ///< This library's, for a fiber that waits: not counted.
  GHSRV_Watch id;
  int posted;      ///< Its post holds a reference to the request.
  int removed;     ///< Posted, then removed: not to be called.
} GHSRV_WatchRecord;

/** @brief A place in a connection's queue of reports (observe/observe.c): in a
 *         request, or ahead of a report already filled. */
typedef struct GHSRV_ReportNode {
  struct GHSRV_ReportNode * next;
  GHSRV_Request * request; ///< Referenced; NULL for a report that follows.
} GHSRV_ReportNode;

/** How a request ended, as it is counted and reported. */
typedef struct GHSRV_RequestEnd {
  GHSRV_RequestOutcome outcome; ///< 0 until it has.
  GHSRV_CancelCause cancel;     ///< With ::GHSRV_REQUEST_CANCELED.
  GHSRV_TimeoutKind timeout;    ///< The timeout that canceled it.
  GHSRV_RefusalCause refusal;   ///< The refusal that canceled it.
} GHSRV_RequestEnd;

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
  /**
   * The connection's TLS (a GHSRV_TlsRecord *), referenced; NULL in the
   * clear. Replaced, on the connection's thread, when a post-handshake answer
   * is taken, and read from any thread by ghsrv_request_tls(), so it is
   * atomic; what a reader got stays valid because the new record holds the
   * one it replaced.
   */
  GCU_Atomic_Ptr tls;
  /** Lowered when the request is freed; NULL for none. */
  GCU_Atomic_Size * live_count;
  /** The server's counts, which outlive every request; NULL for none. */
  GHSRV_ServerCounts * counts;
  /**
   * Non-zero once a call on the request was refused for want of memory
   * (::GHSRV_ERR_OOM to the application), on any thread. A request released
   * after that without a response is answered as the server's own want of
   * memory, not as a failed handler.
   */
  GCU_Atomic_Size memory_refused;

  // Under `lock`.
  GHSRV_WatchRecord * watches;
  GHSRV_Watch watch_ids;     ///< The last one issued.
  GHSRV_WatchState watch_state;
  char label[GHSRV_LABEL_MAX + 1];
  int label_fixed; ///< The request has ended: `label` stays as it is.
  /** The waits of a fiber's read and WebSocket read, kept past a deadline
   *  until a later one takes them over (request/fiber.c); NULL for none. */
  GHSRV_FiberWait * fiber_read;
  GHSRV_FiberWait * fiber_ws_read;
  /** The bits (as in the reference word) of the fibers' reads whose delivery
   *  has been posted to the fiber's thread. */
  size_t fiber_coming;
  /** The call that brought a fiber the message it has not yet taken: what
   *  tells the connection its reader has returned. It holds no reference. */
  GHSRV_Call * ws_unreturned;
  /** Calls posted to the connection and not yet performed. */
  size_t calls_posted;

  // The connection's thread only.
  GHSRV_Session * session;   ///< NULL once the library has let go.
  uint64_t exchange;
  int cancelled;             ///< Canceled by the library.
  int head_sent;             ///< A final response head was sent.
  unsigned status;           ///< The final response's; 0 while there is none.
  GHSRV_RequestEnd end;      ///< The first thing that ended it.
  int ended;                 ///< Counted and reported as ended.
  GHSRV_ReportNode report;   ///< Its place among the reports that are due.
  uint64_t id;               ///< Its number in reports; 0 when none is given.
  uint64_t request_bytes;    ///< Content taken from the client.
  uint64_t response_bytes;   ///< Content the engine took for the client.
  // On the session's clock: the head's arrival, the final response head, and
  // the end.
  uint64_t began_ms;
  uint64_t headed_ms;
  uint64_t ended_ms;
  int dispatched;            ///< Handed to the application.
  int ws_opened;             ///< Answered with a WebSocket.
  int response_ended;        ///< Ended, failed or aborted.
  int content_wanted;        ///< A read has been asked for.
  /** The handler returned with calls of its own still posted, which may
   *  refuse the content: the client is told to send it after them. */
  int content_deferred;
  int content_end;           ///< The peer's content is complete.
  /** Arrived early and waiting for the handshake: its handler has not run,
   *  and the handler's reference is the session's to drop. */
  int held;
  GHSRV_EarlyMark early;     ///< How it stood to early data when handed over.
  uint8_t * body;            ///< Content arrived and not yet delivered.
  size_t body_len;
  size_t body_cap;
  uint8_t * slice;           ///< Content delivered by the last read.
  size_t slice_len;
  size_t slice_cap;
  GHSRV_Field * trailers;    ///< The peer's trailer fields, copied.
  size_t trailer_count;
  GHSRV_Call * read;         ///< The read waiting for content.
  /** The post-handshake authentication this request asked for and has not
   *  been answered; the session's (session/pha.c). */
  GHSRV_Call * pha;
  /** The WebSocket this request is, or may become; NULL for none. */
  struct GHSRV_WsConn * ws;
  /** What an accepted WebSocket agreed (ghsrv_ws_agreed()); written before
   *  the accept is reported, and not after. The subprotocol is allocated. */
  char * ws_subprotocol;
  GHSRV_WsDeflate ws_deflate;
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
  /**
   * A message's delivery or its reader's return that could not be posted to
   * the connection, which looks for it as it does for an unseen release: one
   * of the GHSRV_WS_OWED values, or 0.
   */
  GCU_Atomic_Size ws_owed;
};

/** The reader returned and the connection was not told. */
#define GHSRV_WS_OWED_RESUME 1
/** A delivery was lost: the WebSocket fails, as for want of memory. */
#define GHSRV_WS_OWED_FAILURE 2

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
 * @brief The library cancels the request: later calls say so, and its watches
 *        are posted. On the connection's thread, while it still holds the
 *        request.
 */
void ghsrv_request_cancelled(GHSRV_Request * request);

/** @brief Post the request's watches, without canceling it: a WebSocket's
 *  carrier is gone and its end is still to be read. On the connection's
 *  thread. */
void ghsrv_request_watch_fire(GHSRV_Request * request);

/** @brief The request has ended: its label is not changed again. */
void ghsrv_request_fix_label(GHSRV_Request * request);

/** @brief Copy the request's label, "" for none. Any thread. */
void ghsrv_request_label(
    GHSRV_Request * request, char out[GHSRV_LABEL_MAX + 1]);

/** @brief Whether the request was canceled. Any thread. */
int ghsrv_request_is_canceled(GHSRV_Request * request);

/** @brief Whether calls are posted to the connection and not yet performed. */
int ghsrv_request_calls_posted(GHSRV_Request * request);

/** @brief What the request's watches wait for. Any thread. */
GHSRV_WatchState ghsrv_request_watch_state(GHSRV_Request * request);

/** @brief ghsrv_request_watch_cancel() for this library's own use. With
 *  @p at_end it is told also when the response ends without a cancel
 *  (ghsrv_request_watch_state() says which it was). */
GHSRV_Result ghsrv_request_watch_own(GHSRV_Request * request, int at_end,
    GHSRV_CancelFn fn, void * user_data, GCU_Loop * loop,
    GHSRV_Watch * out_watch);

/** @brief ghsrv_request_read() for the fiber call that holds the request's
 *  read, which the public one refuses meanwhile. */
GHSRV_Result ghsrv_request_read_submit(GHSRV_Request * request,
    GHSRV_ReadFn fn, void * user_data, GCU_Loop * loop);

/**
 * @brief The same for ghsrv_ws_read(). A message's reader has returned only
 *        once ghsrv_request_ws_message_taken() has been called and the fiber
 *        that called it has suspended.
 */
GHSRV_Result ghsrv_request_ws_read_submit(GHSRV_Request * request,
    GHSRV_WsReadFn fn, void * user_data, GCU_Loop * loop);

/**
 * @brief The running fiber has the message its WebSocket read brought.
 *
 * The engine decodes no further until what the fiber sends before it next
 * suspends is ahead of whatever the peer sent next. So this posts to @p loop,
 * whose thread runs the fiber: that runs once the fiber has suspended, and
 * posts to the connection, behind the calls the fiber made.
 */
void ghsrv_request_ws_message_taken(GHSRV_Request * request, GCU_Loop * loop);

/**
 * @brief Whether the application has let go of a request the library still
 *        holds without the connection having been told: the notice could
 *        not be posted. On the connection's thread, which then acts as the
 *        notice would have. Only the library holds such a request, and
 *        perhaps a fiber's read, so nothing can change the answer under
 *        the caller.
 */
int ghsrv_request_released_unseen(const GHSRV_Request * request);

/**
 * @brief Whether a call on @p request was refused for want of memory
 *        (GHSRV_Request::memory_refused). Any thread.
 */
int ghsrv_request_memory_refused(const GHSRV_Request * request);

/** Takes what the connection is owed for this request's WebSocket; 0 for
 *  nothing. On the connection's thread. */
size_t ghsrv_request_take_ws_owed(GHSRV_Request * request);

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

/** @brief Deliver a read: post its callback. On the connection's thread. */
void ghsrv_call_deliver_read(GHSRV_Call * call, GHSRV_Result result,
    const uint8_t * data, size_t len, int end);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHSRV_SRC_REQUEST_REQUEST_INTERNAL_H
