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
 * @file request.h
 *
 * A request as the application holds it, and who owns it when.
 *
 * **Reference counted.** A request is handed to its handler holding one
 * reference, which is the handler's. The request is valid from then until the
 * last reference is released: the handler releases its own with
 * ::ghsrv_request_release when it is done with the request, and may take more
 * with ::ghsrv_request_retain to hand the request to other code. The library
 * holds a reference of its own until the response has ended or the request
 * is canceled. So the request stays valid for as long as either the
 * application or the library still needs it, and neither has to know when
 * the other is done. The count is atomic.
 *
 * **Released without a response.** When the application's last reference is
 * released and the response has not ended, the handler has failed, and the
 * peer is told so. With no response head sent, both versions answer 500: HTTP/1.1
 * with `Connection: close`, and HTTP/2 on that stream alone, with a reset
 * `NO_ERROR` after it when the request was not complete.
 * With a head sent: the message is left incomplete, as for any failure in the
 * middle of the content (HTTP/1.1 closes the connection without the final
 * chunk or short of the declared length; HTTP/2 resets the stream with
 * `INTERNAL_ERROR`), so the peer never takes a cut-short response for a whole
 * one. A release that follows a call refused with ::GHSRV_ERR_OOM is the
 * server's want of memory rather than the handler's failure, and is answered
 * as the server answers its own: 503 with `Connection: close` before the head,
 * the response cut off after it.
 *
 * **Canceled once.** A request is canceled at most once: when the peer resets
 * it, the connection is lost, a timeout fires on it, or a drain reaches its
 * deadline. From then on every call that acts on the request (responding,
 * writing or reading content, finishing, aborting) does nothing, and reports
 * ::GHSRV_ERR_CANCELLED as its result, on any thread (below). The
 * object stays valid, so code still holding it never touches freed memory; it
 * is freed when the last reference is released. ::ghsrv_request_retain and
 * ::ghsrv_request_release act on the object, not on the exchange, and are
 * exempt: they work the same after cancellation, so a reference can always be
 * handed on and always be given back.
 *
 * **Content as views.** Content read from a request is a view into the
 * library's buffer, valid until the next read on that request; code that keeps
 * it copies it.
 *
 * **The connection's thread.** Each request belongs to its connection's
 * event loop, and is made on that loop's thread.
 *
 * **On a fiber.** A call made on a `cutil` fiber is posted to the
 * connection's loop as one from another thread is, even on that loop's own
 * thread, so that nothing of the application is entered on the fiber's stack:
 * its failures are told to the completion. fiber.h has calls that wait there.
 *
 * **Any thread.** ::ghsrv_request_retain and ::ghsrv_request_release may be
 * called from any thread. So may the calls that act on a request: called away
 * from the thread of the request's connection, the call is queued to that
 * thread and returns ::GHSRV_OK once queued, whatever its outcome will be; the
 * outcome, ::GHSRV_ERR_CANCELLED included, arrives as a completion on the
 * thread the caller chooses. Data passed in is copied, or handed over with a
 * function that releases it.
 *
 * **Once the library has let go.** When a request's response has ended, or
 * the request has been canceled, the library holds it no longer, and its
 * connection, with the connection's event loop, may be gone. From then on a
 * call that acts on it is never queued: from any thread it returns its
 * failure at once (::GHSRV_ERR_CANCELLED for a canceled request,
 * ::GHSRV_ERR_INVALID for one whose response ended), and no completion
 * follows. A call queued just before the library let go is reported
 * through its completion, as any queued call; when the connection's loop
 * is destroyed before the call runs, the call fails with
 * ::GHSRV_ERR_CANCELLED and a completion due on that loop runs on its
 * thread as the loop is destroyed. A completion due on another loop
 * (GHSRV_Completion::loop) is delivered only if that loop still takes
 * posts.
 *
 * **Outstanding references hold the server.** A request's memory stays
 * charged to the server's memory budget until it is freed, and destroying the
 * server is refused, reporting how many references are outstanding, while
 * any is.
 *
 * **Order.** Calls on one request take effect in the order they are made
 * from one thread (queued calls run in the order they were queued). Content
 * written is sent in order, after the response head; the call that ends the
 * response (an `end` flag, ::ghsrv_request_finish) comes last.
 *
 * **Where requests come from.** A server (`server.h`) hands each request
 * its listeners receive to its handler, or, when it is a WebSocket handshake
 * and the server has a WebSocket handler, to that (`websocket.h`, which also
 * says what an accepted WebSocket refuses of the calls here). It refuses its
 * own destruction while references are outstanding.
 */

#ifndef GHOTI_IO_GHSRV_REQUEST_H
#define GHOTI_IO_GHSRV_REQUEST_H

#include <ghoti.io/http-server/macros.h>

#include <ghoti.io/http-server/core.h>
#include <ghoti.io/http-server/engine.h>

#include <ghoti.io/cutil/loop.h>
#include <ghoti.io/cutil/socket.h>
#include <ghoti.io/tls/conn.h>

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** @brief A request; opaque, reference counted. */
typedef struct GHSRV_Request GHSRV_Request;

/**
 * @brief The outcome of a call on a request, delivered as its completion.
 *
 * @param request The request; valid for the call, which holds a reference.
 * @param result What the call came to: ::GHSRV_OK, or as the call's own
 *        result would have said on the connection's thread
 *        (::GHSRV_ERR_CANCELLED, ::GHSRV_ERR_INVALID, ::GHSRV_ERR_OOM).
 * @param user_data As given in the ::GHSRV_Completion.
 */
typedef void (*GHSRV_CompletionFn)(
    GHSRV_Request * request, GHSRV_Result result, void * user_data);

/**
 * @brief Where and how a call's outcome is reported.
 *
 * A call that acts on a request returns at once; its outcome is reported
 * later by `fn`, posted to `loop` and run on that loop's thread, never from
 * inside the call. A call made on the connection's thread that fails there
 * returns its failure instead, and no completion follows. With `fn` NULL
 * nothing is reported.
 */
typedef struct GHSRV_Completion {
  GHSRV_CompletionFn fn; ///< Called with the outcome; NULL for none.
  void * user_data;      ///< Passed to `fn`.
  /**
   * The loop whose thread runs `fn`; NULL means the request's connection's
   * loop. It must outlive the call's completion.
   */
  GCU_Loop * loop;
} GHSRV_Completion;

/**
 * @brief Content read from a request, delivered by ::ghsrv_request_read.
 *
 * @param request The request; valid for the call, which holds a reference.
 * @param result ::GHSRV_OK; ::GHSRV_ERR_CANCELLED when the request was
 *        canceled; ::GHSRV_ERR_INVALID when the request can no longer be
 *        read (its response has ended); ::GHSRV_ERR_OOM when the content
 *        could not be kept for want of memory (the client is answered 503,
 *        or its response cut off, and the request is canceled).
 * @param data The next content, a view into the library's memory valid until
 *        the next ::ghsrv_request_read on this request; NULL when @p len is
 *        zero.
 * @param len How many bytes; zero only with @p end, or with a failure.
 * @param end Non-zero when the content is complete: @p data holds its last
 *        bytes, if any, and ::ghsrv_request_trailers its trailer fields.
 * @param user_data As given to ::ghsrv_request_read.
 */
typedef void (*GHSRV_ReadFn)(GHSRV_Request * request, GHSRV_Result result,
    const uint8_t * data, size_t len, int end, void * user_data);

/**
 * @brief Releases content handed over to ::ghsrv_request_write_handover.
 *
 * @param data The content as given.
 * @param user_data As given.
 */
typedef void (*GHSRV_ReleaseFn)(void * data, void * user_data);

/**
 * @brief Whether a request may be acted on before the TLS handshake has
 *        completed: the application's answer for one that arrived early
 *        (RFC 8470 sections 3 and 5.1).
 *
 * Early data can be replayed (RFC 9846 section 8), so only the resource knows
 * whether acting on it twice does harm. A method being safe (RFC 9110 section
 * 9.2.1) does not answer that: some resources change things on a `GET`.
 */
typedef enum {
  /** Wait for the handshake. A request that says an earlier hop received it
   * early (the `Early-Data` field) cannot be made safe by waiting, and is
   * answered 425 (Too Early). The answer when nothing is classified. */
  GHSRV_EARLY_DEFER = 0,
  /**
   * Acting on it, and on a replay of it, does no harm: run it now. It speaks
   * for the request, not for what follows it: a WebSocket accepted this way is
   * opened before the handshake completes, and what the client sent on its
   * tunnel as early data is read only once it has (`websocket.h`).
   */
  GHSRV_EARLY_SAFE = 1,
  /**
   * Not acted on before the handshake completes: 425 (Too Early), for the
   * client to retry. A request only partly early, whose head is complete once
   * the handshake is, has been waited for already and is handed over, marked
   * ::GHSRV_EARLY_DEFERRED, without this being asked (RFC 8470 section 3).
   */
  GHSRV_EARLY_REFUSE = 2
} GHSRV_EarlyClass;

/** @brief How a request stood to early data when it was handed over. */
typedef enum {
  /** Not early. */
  GHSRV_EARLY_NONE = 0,
  /** Handed over before the handshake completed, being ::GHSRV_EARLY_SAFE: it
   * may be a replay. */
  GHSRV_EARLY_BEFORE_HANDSHAKE = 1,
  /** Arrived early, wholly or in part, and handed over once the handshake had
   * completed. */
  GHSRV_EARLY_DEFERRED = 2,
  /** Carries `Early-Data` (RFC 8470 section 5.1): an earlier hop received it
   * early, and this request is ::GHSRV_EARLY_SAFE. */
  GHSRV_EARLY_FORWARDED = 3
} GHSRV_EarlyMark;

/**
 * @brief What the application says of a request that arrived early
 *        (RFC 8470 section 3), from its head.
 *
 * Asked at most once a request, on the connection's loop thread, and only of
 * one that is early and could still be run early. The head is valid for the
 * call. Any answer that is not one of ::GHSRV_EarlyClass is taken as
 * ::GHSRV_EARLY_DEFER. It must give the same answer in every process that
 * serves the same name (RFC 8470 section 6.2).
 */
typedef GHSRV_EarlyClass (*GHSRV_EarlyClassifier)(
    void * user, const GHSRV_RequestHead * head);

/**
 * @brief The loop of the connection a request arrived on, for work that is to
 *        run with it: a timer, a file, a fiber.
 *
 * Its thread is the one that runs the request's handler. The loop is known to
 * exist while the library holds the request: from the handler until the
 * response ends or the request is canceled.
 *
 * @return The loop; NULL for NULL.
 */
GHSRV_API GCU_Loop * ghsrv_request_loop(const GHSRV_Request * request);

/**
 * @brief The request's head, as it arrived.
 *
 * The method, scheme, authority, target and fields, as
 * ::GHSRV_RequestHead describes them; the authority and scheme are those the
 * server reconstructed (the target's authority for an absolute-form target,
 * the connection's scheme). Its `Host` field is that authority too, not what
 * the client sent where the two differ. It never changes, so any thread may
 * read it.
 *
 * @param request The request.
 * @return The head, valid until the last reference is released; NULL for
 *         NULL, and for a request no connection made.
 */
GHSRV_API const GHSRV_RequestHead * ghsrv_request_head(
    const GHSRV_Request * request);

/**
 * @brief The HTTP version the request arrived with.
 *
 * @param request The request.
 * @param[out] out_major 1 or 2; may be NULL.
 * @param[out] out_minor 0 or 1 for HTTP/1.x, 0 for HTTP/2; may be NULL.
 * @return ::GHSRV_OK; ::GHSRV_ERR_INVALID for NULL and for a request no
 *         connection made.
 */
GHSRV_API GHSRV_Result ghsrv_request_version(const GHSRV_Request * request,
    unsigned * out_major, unsigned * out_minor);

/**
 * @brief The version the request arrived with, as its protocol name.
 *
 * @param request The request.
 * @return "HTTP/1.1", "HTTP/1.0" or "HTTP/2", static; NULL for NULL and for a
 *         request no connection made.
 */
GHSRV_API const char * ghsrv_request_protocol(const GHSRV_Request * request);

/**
 * @brief The request's effective scheme: "https" over TLS and "http" in the
 *        clear, unless a trusted gateway's `proto`, or its absolute-form
 *        target, says otherwise (`server.h`, ::GHSRV_ProxyTrust).
 *
 * A request whose scheme is not the transport's is refused (421) before it is
 * handed to the application, except on a connection from a trusted gateway.
 *
 * @param request The request.
 * @return The scheme, static; NULL for NULL and for a request no listener
 *         made.
 */
GHSRV_API const char * ghsrv_request_scheme(const GHSRV_Request * request);

/**
 * @brief The client's address: the peer of the connection, or, on a listener
 *        that takes a PROXY header, the client the header names.
 *
 * The client named by a trusted proxy inside HTTP (the `Forwarded` field) is
 * a separate value, which ::ghsrv_request_client gives; this one never
 * changes meaning.
 *
 * @param request The request.
 * @param[out] out The address.
 * @return ::GHSRV_OK; ::GHSRV_ERR_INVALID for NULL arguments and for a
 *         request no listener made.
 */
GHSRV_API GHSRV_Result ghsrv_request_peer_address(
    const GHSRV_Request * request, GCU_Socket_Address * out);

/**
 * @brief The address the client reached: the connection's own, or, on a
 *        listener that takes a PROXY header, the destination the header
 *        names.
 *
 * @param request The request.
 * @param[out] out The address.
 * @return As ::ghsrv_request_peer_address.
 */
GHSRV_API GHSRV_Result ghsrv_request_local_address(
    const GHSRV_Request * request, GCU_Socket_Address * out);

/** @brief Where a request's client came from. */
typedef enum GHSRV_ClientSource {
  GHSRV_CLIENT_DIRECT = 0,          ///< The connection's own peer.
  GHSRV_CLIENT_FORWARDED = 1,       ///< A listed proxy's `Forwarded`.
  GHSRV_CLIENT_X_FORWARDED_FOR = 2  ///< A listed proxy's `X-Forwarded-For`.
} GHSRV_ClientSource;

/** @brief Who sent a request, as ::ghsrv_request_client reports it. */
typedef struct GHSRV_ClientInfo {
  GHSRV_ClientSource source;
  /** `address` holds the client's address. False when a proxy named the
   *  client by `unknown` or an obfuscated identifier, or not at all: there
   *  is then no address, and the proxy's is not given in its place. */
  bool has_address;
  GCU_Socket_Address address;
  /** The identifier carried a port, which is `address.port`. Always true
   *  for a direct client. */
  bool has_port;
  /** The identifier as the proxy wrote it (without quoting), NUL-terminated;
   *  NULL for a direct client and for one not named. Valid until the last
   *  reference to the request is released. */
  const char * node;
} GHSRV_ClientInfo;

/**
 * @brief Who sent the request: the connection's peer, or what a listed proxy
 *        said (`server.h`, ::GHSRV_ProxyTrust).
 *
 * @param request The request.
 * @param out Receives it.
 * @return ::GHSRV_OK; ::GHSRV_ERR_INVALID for NULL, and for a request no
 *         connection made.
 */
GHSRV_API GHSRV_Result ghsrv_request_client(
    const GHSRV_Request * request, GHSRV_ClientInfo * out);

/**
 * @brief The TLS connection a request arrived on, as it stood when the
 *        request did: as the connection opened, or as post-handshake
 *        authentication left it.
 *
 * Every pointer in it points into the record, which the request holds, so it
 * stays readable after the connection has ended.
 */
typedef struct GHSRV_TlsInfo {
  uint16_t version;                   ///< The protocol version (`0x0304`).
  uint16_t suite;                     ///< The cipher suite.
  const unsigned char * alpn;         ///< The protocol selected; NULL for none.
  size_t alpn_len;
  const unsigned char * server_name;  ///< The name the client sent; NULL for none.
  size_t server_name_len;
  size_t identity;                    ///< The identity served.
  GTLS_ClientAuthStatus client_auth;  ///< Client authentication's outcome.
  /** The client's chain, as gtls_conn_peer_chain() gives it; a count of 0
   *  for none. On a resumed connection (`resumed` set) it holds the leaf the
   *  ticket carried, when it carried one. Its `revocation` points at
   *  `revocation` below. */
  GTLS_PeerChain client_chain;
  GTLS_RevocationReport revocation;   ///< The client path's revocation check.
} GHSRV_TlsInfo;

/**
 * @brief The request's TLS connection.
 *
 * @param request The request.
 * @return The record, valid until the last reference to the request is
 *         released; NULL for a request that did not arrive over TLS.
 */
GHSRV_API const GHSRV_TlsInfo * ghsrv_request_tls(
    const GHSRV_Request * request);

/**
 * @brief How this request stood to TLS early data (RFC 8470).
 *
 * A request is early when any octet of it arrived as early data, or when it
 * carries an `Early-Data` field, whoever sent it. An early request can be a
 * replay until the handshake has completed, so a handler told
 * ::GHSRV_EARLY_BEFORE_HANDSHAKE must do nothing that is harmful twice. Any
 * thread.
 *
 * @param request The request.
 * @return The mark; ::GHSRV_EARLY_NONE also for NULL.
 */
GHSRV_API GHSRV_EarlyMark ghsrv_request_early(const GHSRV_Request * request);

/**
 * @brief The request's trailer fields.
 *
 * Complete once a read has reported the end of the content; read them after
 * that.
 *
 * @param request The request.
 * @param[out] out_count How many; may be NULL.
 * @return The fields, valid until the last reference is released; NULL when
 *         there are none.
 */
GHSRV_API const GHSRV_Field * ghsrv_request_trailers(
    const GHSRV_Request * request, size_t * out_count);

/**
 * @brief Send the response head.
 *
 * An interim status (100 to 199, but neither 100, which the library sends
 * when the content is first read, nor 101, which only an accepted WebSocket
 * sends: `websocket.h`) may come before the final one.
 * With @p end the response ends at its head.
 *
 * @param request The request.
 * @param head The status and fields, copied. The library writes `Date` and
 *        every framing field; see ::GHSRV_ResponseHead for a declared length.
 * @param end Non-zero when no content follows.
 * @param done Where the outcome is reported; NULL for nowhere. Copied.
 * @return ::GHSRV_OK when done or queued; ::GHSRV_ERR_INVALID for NULL
 *         arguments, a field array that is NULL with a non-zero count, a
 *         request no connection made, or (on the connection's thread) a head
 *         the protocol refuses or a final head already sent;
 *         ::GHSRV_ERR_CANCELLED (on the connection's thread) for a canceled
 *         request; ::GHSRV_ERR_UNSUPPORTED (on the connection's thread) for a
 *         2xx to CONNECT; ::GHSRV_ERR_OOM; ::GHSRV_ERR_LIMIT when the
 *         request already holds the most references it can count (a call
 *         holds one until its outcome is reported, see
 *         ::ghsrv_request_retain); ::GHSRV_ERR_IO when the call could not be
 *         queued to the connection's loop.
 */
GHSRV_API GHSRV_Result ghsrv_request_respond(GHSRV_Request * request,
    const GHSRV_ResponseHead * head, int end, const GHSRV_Completion * done);

/**
 * @brief Send content of the response, copying it.
 *
 * The content is sent as the peer takes it; the completion reports when all
 * of it has been taken into the connection's output, which is when the next
 * write should follow, so that the content held for a slow peer stays
 * bounded.
 *
 * @param request The request.
 * @param data The content; may be NULL when @p len is zero.
 * @param len How many bytes.
 * @param end Non-zero when this ends the response.
 * @param done Where the outcome is reported; NULL for nowhere.
 * @return As ::ghsrv_request_respond; ::GHSRV_ERR_INVALID also (on the
 *         connection's thread) before a final head or after the end.
 */
GHSRV_API GHSRV_Result ghsrv_request_write(GHSRV_Request * request,
    const void * data, size_t len, int end, const GHSRV_Completion * done);

/**
 * @brief Send content of the response without copying it.
 *
 * As ::ghsrv_request_write, except that @p data is the library's until
 * @p release is called with it, on the connection's thread, once the content
 * has been taken into the output or will never be (the request canceled, or
 * the call refused after it was queued). A call that returns a failure has
 * not taken it, and does not call @p release.
 *
 * @param request The request.
 * @param data The content; may be NULL when @p len is zero.
 * @param len How many bytes.
 * @param end Non-zero when this ends the response.
 * @param release Called once with @p data and @p release_user; may be NULL.
 * @param release_user Passed to @p release.
 * @param done Where the outcome is reported; NULL for nowhere.
 * @return As ::ghsrv_request_write.
 */
GHSRV_API GHSRV_Result ghsrv_request_write_handover(GHSRV_Request * request,
    void * data, size_t len, int end, GHSRV_ReleaseFn release,
    void * release_user, const GHSRV_Completion * done);

/**
 * @brief End the response's content with a trailer section.
 *
 * HTTP/1.1 sends trailers only with chunked content; with a declared length,
 * or to HTTP/1.0, the response ends and the fields are dropped, as a
 * recipient may drop them anyway (RFC 9110 section 6.5.1).
 *
 * @param request The request.
 * @param trailers The fields, copied; NULL when @p count is zero.
 * @param count How many.
 * @param done Where the outcome is reported; NULL for nowhere.
 * @return As ::ghsrv_request_write.
 */
GHSRV_API GHSRV_Result ghsrv_request_finish(GHSRV_Request * request,
    const GHSRV_Field * trailers, size_t count, const GHSRV_Completion * done);

/**
 * @brief End the response without finishing it: the peer sees no response or
 *        an incomplete one, never a complete wrong one.
 *
 * @param request The request.
 * @param done Where the outcome is reported; NULL for nowhere.
 * @return As ::ghsrv_request_respond.
 */
GHSRV_API GHSRV_Result ghsrv_request_abort(
    GHSRV_Request * request, const GHSRV_Completion * done);

/**
 * @brief Ask the client for a certificate now, on this connection (TLS 1.3
 *        post-handshake authentication, RFC 8446 section 4.6.2).
 *
 * Legal from the handler's start until the request's final response head has
 * been sent. The client must have offered the extension, and the listener
 * must allow it (`post_handshake_auth`). While the answer is awaited the
 * connection keeps taking the client's octets but gives the protocol none of
 * them: a request pipelined behind this one is not parsed until the outcome
 * is known, so it is judged as the new identity's. At most
 * `pha_max_buffered_bytes` are held; past that the connection is closed. If
 * the client has not answered within `pha_answer_ms` the call completes
 * ::GHSRV_ERR_CANCELLED, the request is canceled and the connection is closed
 * with a close_notify.
 *
 * Ask before reading the content: the content of this request is among the
 * octets held back, so a read waits for the answer.
 *
 * The bound on what is held is a narrowing of RFC 8446 section 4.6.2, which
 * lets a client send any amount of application data before it answers: a
 * client that keeps uploading while the question is open has its answer
 * behind the upload on the one ordered stream, and the server will not read
 * past `pha_max_buffered_bytes` to reach it. Such a client is closed at the
 * clock, or when more than the bound arrives. So a route that takes uploads
 * should not ask on the request that carries one; ask on a request of its
 * own (a small one, before the upload begins) and let the upload follow on
 * the identity it made.
 *
 * The completion reports ::GHSRV_OK when the exchange finished, whatever it
 * found. Read what it found from ::ghsrv_request_tls, which from then on
 * gives this request the record made after the exchange (its
 * `client_auth`, `client_chain` and `revocation`); every other request keeps
 * the record it began with, and one that begins afterwards gets the new one.
 * Under ::GTLS_CLIENT_AUTH_REQUEST a client that sends no certificate is
 * ::GTLS_CLIENT_AUTH_DECLINED, still ::GHSRV_OK; under
 * ::GTLS_CLIENT_AUTH_REQUIRE it is refused, the connection ends with a TLS
 * alert, and the call completes ::GHSRV_ERR_CANCELLED. ::ghsrv_request_tls
 * may be called from any thread while the call is outstanding: it gives the
 * record the request had before the answer or the one the answer made, and a
 * pointer it gave earlier stays valid for the life of the request, because
 * the new record holds the one it replaced.
 *
 * @param request The request.
 * @param mode ::GTLS_CLIENT_AUTH_REQUEST or ::GTLS_CLIENT_AUTH_REQUIRE.
 * @param done Where the outcome is reported; NULL for nowhere. Copied.
 * @return ::GHSRV_OK when asked; ::GHSRV_ERR_UNSUPPORTED (on the
 *         connection's thread) for a connection that is not TLS 1.3, a
 *         listener that does not allow it, a client that did not offer it, or
 *         an HTTP/2 connection (RFC 9113 section 9.2.3 and RFC 8740
 *         section 3 forbid the question; the stream is reset with
 *         HTTP_1_1_REQUIRED, which says the request needs HTTP/1.1, and what a
 *         client does after it is the client's: ask before any side effect,
 *         because a client may retry the request); ::GHSRV_ERR_INVALID for a NULL argument, a
 *         mode that is neither, a final head already sent, a request still
 *         waiting for an answer to one, or a client already authenticated;
 *         ::GHSRV_ERR_LIMIT when the connection's bound on them is reached
 *         or its output has no room (try again after the output drains);
 *         ::GHSRV_ERR_CANCELLED; ::GHSRV_ERR_OOM; ::GHSRV_ERR_IO.
 */
GHSRV_API GHSRV_Result ghsrv_request_request_client_auth(
    GHSRV_Request * request, GTLS_ClientAuthMode mode,
    const GHSRV_Completion * done);

/**
 * @brief Ask for the next content of the request.
 *
 * @p fn is posted to @p loop with the content that has arrived (as much as
 * is waiting), or with the end, once there is some. One read waits at a
 * time. The first read, or the handler's return without a final response,
 * whichever comes first, is what tells a client that expects
 * `100-continue` to send the content (RFC 9110 section 10.1.1). Calls already
 * posted when the handler returns, as every call made on a fiber is, are
 * performed before that is decided. Each later read gives back the view the last one delivered, which is when more is read from the peer.
 * Read the content before ending the response: what is still unread then is
 * discarded or the connection closed.
 *
 * @param request The request.
 * @param fn Called once; required.
 * @param user_data Passed to @p fn.
 * @param loop The loop whose thread runs @p fn; NULL means the connection's.
 * @return As ::ghsrv_request_respond (::GHSRV_ERR_LIMIT included);
 *         ::GHSRV_ERR_INVALID also (on the connection's thread) while
 *         another read waits.
 */
GHSRV_API GHSRV_Result ghsrv_request_read(GHSRV_Request * request,
    GHSRV_ReadFn fn, void * user_data, GCU_Loop * loop);

/**
 * @brief Called when a watched request is canceled.
 *
 * @param request The request; valid for the call, which holds a reference.
 * @param user_data As given to ::ghsrv_request_watch_cancel.
 */
typedef void (*GHSRV_CancelFn)(GHSRV_Request * request, void * user_data);

/** @brief Names one cancel watch of one request; never 0. */
typedef uint64_t GHSRV_Watch;

/** @brief The most cancel watches a request holds at once. */
#define GHSRV_WATCH_MAX 8

/**
 * @brief Be told when a request is canceled.
 *
 * For work that waits on something of the application's own, which no call of
 * this library would wake: a database, a file, another thread. @p fn is
 * posted to @p loop **once**, when the library cancels the request (the peer
 * reset it or went away, a deadline passed, the server stopped waiting), and
 * for a WebSocket when the WebSocket has ended or its carrier is gone. It
 * never runs inside a call into the library, except for a loop that is being
 * destroyed, as with a completion.
 *
 * A response that ends without a cancel drops its watches uncalled. A watch
 * holds no reference: it neither keeps the request alive nor delays the
 * library letting go of it, and a request freed drops its watches. Watches
 * registered on a request already canceled are posted at once.
 *
 * Any thread. @p loop must outlive the call of @p fn. NULL means the
 * connection's loop, and naming that loop (::ghsrv_request_loop) is the same.
 * It is only known to exist while the library still holds the request: after
 * that, register on a loop of your own.
 *
 * @param request The request.
 * @param fn What to call.
 * @param user_data Passed to @p fn.
 * @param loop Where to call it; NULL for the connection's loop.
 * @param[out] out_watch For ::ghsrv_request_unwatch; may be NULL. Written
 *        only on ::GHSRV_OK.
 * @return ::GHSRV_OK; ::GHSRV_ERR_INVALID for a NULL @p request or @p fn, a
 *         request no connection made, or a response that has ended;
 *         ::GHSRV_ERR_CANCELLED for the connection's loop on a canceled
 *         request the library has let go of, and @p fn is not called;
 *         ::GHSRV_ERR_LIMIT for more than ::GHSRV_WATCH_MAX at once;
 *         ::GHSRV_ERR_OOM; ::GHSRV_ERR_IO when the post to @p loop failed.
 */
GHSRV_API GHSRV_Result ghsrv_request_watch_cancel(GHSRV_Request * request,
    GHSRV_CancelFn fn, void * user_data, GCU_Loop * loop,
    GHSRV_Watch * out_watch);

/**
 * @brief Remove a cancel watch.
 *
 * Any thread. ::GHSRV_OK means the watch's function has not started and will
 * not be called, even when the cancel had already happened.
 *
 * @return ::GHSRV_OK; ::GHSRV_ERR_INVALID when there is no such watch: it has
 *         been called or is being called, was removed, or was dropped with
 *         its response.
 */
GHSRV_API GHSRV_Result ghsrv_request_unwatch(
    GHSRV_Request * request, GHSRV_Watch watch);

/**
 * @brief The request's number, which its report carries
 *        (GHSRV_RequestReport::request_id): what ties the application's own
 *        records of a request to the server's.
 *
 * It is the same for the life of the request. Any thread.
 *
 * @return The number, from 1; 0 for NULL, for a request no connection made,
 *         and on a server that was asked for no report
 *         (GHSRV_ServerConfig::observe), which numbers none.
 */
GHSRV_API uint64_t ghsrv_request_id(const GHSRV_Request * request);

/** @brief The longest label, in bytes, without its terminator. */
#define GHSRV_LABEL_MAX 63

/**
 * @brief Give a request a name of the application's choosing, such as the
 *        template of the route that serves it, for what is reported about it.
 *
 * The label is the application's own text: the library never fills it from
 * the request. It is copied, may be replaced, and NULL or "" removes it. Any
 * thread.
 *
 * It is fixed, with every other fact of the request's report, when the request
 * ends: when its response has been given whole or it is canceled, though the
 * report may be given later. After that it is refused. Give it before the call
 * that ends the response; a cancellation can come at any time.
 *
 * @return ::GHSRV_OK; ::GHSRV_ERR_INVALID for a NULL @p request, a request no
 *         connection made, one that has ended, or a byte that is not printable
 *         ASCII;
 *         ::GHSRV_ERR_LIMIT for more than ::GHSRV_LABEL_MAX bytes. A refused
 *         label leaves the one before it.
 */
GHSRV_API GHSRV_Result ghsrv_request_set_label(
    GHSRV_Request * request, const char * label);

/**
 * @brief Take another reference to a request.
 *
 * Works the same before and after the request is canceled. Callable from any
 * thread.
 *
 * @param request The request; the caller must already hold a reference.
 * @return ::GHSRV_OK; ::GHSRV_ERR_INVALID for NULL; ::GHSRV_ERR_LIMIT when
 *         the count already holds `SIZE_MAX / 4` references (two bits of the
 *         word are the library's), leaving it as it was.
 */
GHSRV_API GHSRV_Result ghsrv_request_retain(GHSRV_Request * request);

/**
 * @brief Give back a reference to a request; the last one frees it.
 *
 * Works the same before and after the request is canceled. Callable from any
 * thread. Giving back a reference the caller does not hold (more releases
 * than the reference it was handed plus the ones it retained) is undefined
 * behavior, and is not detected. A handler that releases its last reference
 * without having ended the response has failed (see *Released without a
 * response* above).
 *
 * @param request The request; NULL is ignored.
 */
GHSRV_API void ghsrv_request_release(GHSRV_Request * request);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHSRV_REQUEST_H
