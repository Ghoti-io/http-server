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
 * @file websocket.h
 *
 * WebSocket (RFC 6455) over HTTP/1.1 and over HTTP/2 (RFC 8441), with
 * permessage-deflate (RFC 7692).
 *
 * **Registering.** A server made with ::GHSRV_ServerConfig.websocket hands
 * every request that is a WebSocket handshake to ::GHSRV_WsConfig.upgrade
 * instead of the handler. A handshake is an HTTP/1.1 GET whose `Upgrade`
 * lists `websocket` and whose `Connection` lists `upgrade`, or an HTTP/2
 * CONNECT whose `:protocol` is `websocket`. Everything else, an `Upgrade` in
 * an HTTP/1.0 request included, goes to the handler. A request that looks
 * like a handshake and is not a valid one reaches `upgrade` too, so that the
 * application sees every attempt, and ::ghsrv_ws_accept answers it with the
 * refusal. With nothing registered, every request is ordinary and HTTP/2 does
 * not offer extended CONNECT.
 *
 * **The handle.** `upgrade` holds one reference to the request, and may
 * answer it as any handler does (decline it with a 403 or 404, say) or call
 * ::ghsrv_ws_accept, now or later, from any thread. Over HTTP/2 the request
 * is a CONNECT, for which ::ghsrv_request_respond refuses a 2xx
 * (::GHSRV_ERR_UNSUPPORTED): only an accept opens the tunnel. Releasing the
 * last reference without answering or accepting is answered 500, as for any
 * handler that does so. After a successful accept
 * the same ::GHSRV_Request is the WebSocket: the calls below act on it, its
 * head, version, address and TLS accessors (`request.h`) go on working, and
 * ::ghsrv_request_respond, ::ghsrv_request_write, ::ghsrv_request_finish and
 * ::ghsrv_request_read return ::GHSRV_ERR_INVALID. ::ghsrv_request_abort
 * ends it without a Close: HTTP/1.1 resets the connection, HTTP/2 resets the
 * stream. The application releases its reference when it is done; a release
 * of the last one while the WebSocket is open closes it with 1011, so code
 * that wants a clean close calls ::ghsrv_ws_close first.
 *
 * **Early data.** A handshake that arrived as TLS early data reaches
 * `upgrade` as any early request does (`request.h`,
 * ::GHSRV_EarlyClassifier), and ::ghsrv_request_early says how it stood.
 * Nothing the client sent on the tunnel as early data is delivered before the
 * handshake has completed, whatever the request was classified, because early
 * data can be replayed (RFC 9846 section 8). So every message an application
 * reads is one a completed handshake vouches for.
 *
 * **Threads.** The calls here may be made from any thread, as the request
 * calls of `request.h` may, under the same rules: made away from the
 * connection's loop thread, a call is queued to it and returns ::GHSRV_OK
 * once queued, and its outcome arrives through its callback or completion.
 * A callback runs on the loop the call named, or on the connection's loop
 * when it named none, never from inside the call. `upgrade` and
 * `origin_allowed` run on the connection's loop thread.
 *
 * **Data.** What a send is given is copied, unless it is handed over. What a
 * read delivers is a view into the library's memory, valid until the next
 * read on that request.
 *
 * **The end.** A read delivers exactly one ::GHSRV_WS_EV_CLOSE, and it is the
 * last delivery, whether the read was waiting when the WebSocket ended or was
 * made after. It carries:
 *
 *  - when the peer closed first, or answered this end's Close: the peer's
 *    code and reason (1005 when its Close carried no code);
 *  - when this end failed the connection for what the peer sent or for a
 *    bound on it (1002, 1007, 1008, 1009), or ran out of memory (1011): the
 *    code this end sent;
 *  - when no Close was received from the peer and this end sent none for a
 *    failure (an abort, a transport that ended, a reset, a clock): 1006.
 *
 * A Close this end sends for a timer (1000, idle; 1001, a stop or the
 * client's GOAWAY; 1008, a frame too slow to arrive) starts an ordinary
 * closing handshake: the delivery is the peer's answer, or 1006 if none
 * comes.
 *
 * ::GHSRV_WsEvent.clean is true when the peer's Close was received and this
 * end's was sent or queued for sending (RFC 6455 section 7.1.4). It is false
 * when the connection or stream ended before this end's could be sent and
 * the CLOSE had not yet been delivered.
 *
 * An HTTP/2 stream that is reset ends its WebSocket alone, and the CLOSE is
 * kept for the next read. A read made after the whole connection has gone,
 * with no read waiting when it went, reports ::GHSRV_ERR_CANCELLED and
 * delivers no event. After the CLOSE delivery every call reports
 * ::GHSRV_ERR_CANCELLED, and calls queued before the end are reported through
 * their completions.
 *
 * Ping and Pong are handled by the library and never delivered.
 */

#ifndef GHOTI_IO_GHSRV_WEBSOCKET_H
#define GHOTI_IO_GHSRV_WEBSOCKET_H

#include <ghoti.io/http-server/macros.h>

#include <ghoti.io/http-server/core.h>
#include <ghoti.io/http-server/request.h>

#include <ghoti.io/cutil/loop.h>

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Called for a request that is a WebSocket handshake, on the
 *        connection's loop thread, holding one reference, which is the
 *        callback's to release.
 */
typedef void (*GHSRV_WsUpgradeFn)(GHSRV_Request * request, void * user);

/**
 * @brief Decides a handshake whose `Origin` is not the request's own.
 *
 * Called from within ::ghsrv_ws_accept, on the connection's loop thread, once
 * the handshake is otherwise valid. Not called when there is no `Origin`
 * (accepted: only browsers send one) or when it is same-origin: the same
 * scheme, host and port as the request's effective scheme and authority
 * (::ghsrv_request_scheme and the head's authority, which behind a trusted
 * proxy are what the proxy reports).
 *
 * @param request The request.
 * @param origin The field's value, not NUL-terminated.
 * @param origin_len Its length.
 * @param user ::GHSRV_WsConfig.user.
 * @return true to go on; false refuses with 403.
 */
typedef bool (*GHSRV_WsOriginAllowedFn)(GHSRV_Request * request,
    const char * origin, size_t origin_len, void * user);

/** @brief A server's WebSocket handler, fixed when the server is made. */
typedef struct GHSRV_WsConfig {
  GHSRV_WsUpgradeFn upgrade; ///< Required.
  /**
   * NULL allows only same-origin requests and those with no `Origin`: a
   * cross-origin handshake is refused with 403, which is the defense against
   * cross-site WebSocket hijacking (RFC 6455 section 10.2).
   */
  GHSRV_WsOriginAllowedFn origin_allowed;
  void * user; ///< Passed to both.
} GHSRV_WsConfig;

/**
 * @brief permessage-deflate (RFC 7692): what an accept offers, and what was
 *        agreed.
 */
typedef struct GHSRV_WsDeflate {
  /** Accept the extension when the client offers it. It is not accepted while
   *  the server's memory budget is pressed. */
  bool enabled;
  /**
   * Keep this end's compression window from one message to the next, when
   * the client allows it. Better compression of many small, similar messages,
   * at the cost of memory held by an idle connection.
   */
  bool server_takeover;
  /** Let the client keep its window from one message to the next, which this
   *  end then holds to decompress with. */
  bool client_takeover;
  /** The largest window this end compresses with, 8 to 15 (base-two
   *  logarithm); 0 for no limit of its own. */
  unsigned server_max_window_bits;
  /** The largest window the client is asked to use, 8 to 15, when its offer
   *  allows the request; 0 to ask for none. */
  unsigned client_max_window_bits;
} GHSRV_WsDeflate;

/**
 * @brief What an accept is asked to do. Fill it with
 *        ::ghsrv_ws_options_default.
 */
typedef struct GHSRV_WsOptions {
  /**
   * The subprotocols served, in order of preference: the first of them that
   * the client offered is chosen (::ghsrv_ws_agreed). Copied.
   */
  const char * const * subprotocols;
  size_t subprotocol_count;
  /** Enabled by default, with neither side keeping its window. */
  GHSRV_WsDeflate deflate;
  /**
   * Deliver a message in parts of at most
   * ::GHSRV_Limits.ws_stream_chunk_bytes, instead of whole. The message cap
   * applies either way.
   */
  bool streaming;
  /** Messages shorter than this are sent uncompressed. 128 by default. */
  size_t compress_min_bytes;
  /**
   * Fields added to the 101 or 200; copied. `Sec-WebSocket-*`, framing and
   * connection fields are refused.
   */
  const GHSRV_Field * fields;
  size_t field_count;
  /** This WebSocket's message cap; 0 for the server's
   *  (::GHSRV_Limits.ws_max_message_bytes). It can only lower it. */
  size_t max_message_bytes;
  /** This WebSocket's frame cap; 0 for the server's. It can only lower it. */
  size_t max_frame_payload;
} GHSRV_WsOptions;

/** @brief What the handshake agreed. */
typedef struct GHSRV_WsAgreed {
  /** The chosen subprotocol, "" for none; valid until the last reference to
   *  the request is released. */
  const char * subprotocol;
  /** `enabled` when permessage-deflate was agreed; the window sizes are then
   *  8 to 15. */
  GHSRV_WsDeflate deflate;
} GHSRV_WsAgreed;

/** @brief What a delivery is. */
typedef enum GHSRV_WsEventType {
  GHSRV_WS_EV_NONE = 0,
  /** A message, or a part of one. */
  GHSRV_WS_EV_MESSAGE,
  /** The end of the WebSocket; the last delivery. */
  GHSRV_WS_EV_CLOSE
} GHSRV_WsEventType;

/** @brief One delivery. */
typedef struct GHSRV_WsEvent {
  GHSRV_WsEventType type;
  /** MESSAGE: binary, else text (valid UTF-8). */
  bool binary;
  /**
   * MESSAGE: the message, or a part of it (a text part ends on a code point
   * boundary); CLOSE: the reason. Valid until the next read.
   */
  const uint8_t * data;
  size_t len;
  /** MESSAGE: a part of a streamed message, and more of it follows. */
  bool more;
  /** MESSAGE, last or only part: the frames the message arrived in. */
  uint32_t fragments;
  /** MESSAGE: it arrived compressed. */
  bool compressed;
  /** CLOSE: the code (see *The end* above). */
  uint16_t code;
  /** CLOSE: both Close frames were exchanged. */
  bool clean;
} GHSRV_WsEvent;

/**
 * @brief The outcome of ::ghsrv_ws_accept.
 *
 * @param request The request; valid for the call, which holds a reference.
 * @param result ::GHSRV_OK, the WebSocket is open; ::GHSRV_ERR_REFUSED, the
 *        library has answered with a refusal, and the application must not
 *        respond; ::GHSRV_ERR_CANCELLED, the request was canceled first;
 *        ::GHSRV_ERR_INVALID and ::GHSRV_ERR_OOM, for a call queued from
 *        another thread, as ::ghsrv_ws_accept would have returned them.
 * @param status With ::GHSRV_OK the status sent, 101 (HTTP/1.1) or 200
 *        (HTTP/2); with ::GHSRV_ERR_REFUSED the refusal: 400 (a malformed
 *        handshake, and over HTTP/2 a WebSocket version other than 13), 403
 *        (the `Origin`), 405, 413 (an HTTP/1.1 request whose content is over
 *        ::GHSRV_Limits.ws_max_upgrade_body_bytes), 426 (over HTTP/1.1 a
 *        WebSocket version other than 13), 431, or 503 (the server is
 *        stopping, the client has sent GOAWAY, the memory budget is pressed,
 *        or memory ran out);
 *        otherwise 0.
 * @param user_data As given.
 */
typedef void (*GHSRV_WsAcceptFn)(GHSRV_Request * request, GHSRV_Result result,
    unsigned status, void * user_data);

/**
 * @brief A delivery, from ::ghsrv_ws_read.
 *
 * @param request The request; valid for the call, which holds a reference.
 * @param result ::GHSRV_OK with an event; otherwise ::GHSRV_ERR_CANCELLED
 *        (the WebSocket has ended), ::GHSRV_ERR_INVALID (not an open
 *        WebSocket, or a read already waits, for a call queued from another
 *        thread) or ::GHSRV_ERR_OOM (the delivery could not be kept; the
 *        WebSocket is closed with 1011).
 * @param event The delivery, valid for the call, its data until the next
 *        read; NULL unless @p result is ::GHSRV_OK.
 * @param user_data As given.
 */
typedef void (*GHSRV_WsReadFn)(GHSRV_Request * request, GHSRV_Result result,
    const GHSRV_WsEvent * event, void * user_data);

/**
 * @brief The defaults: no subprotocol, permessage-deflate accepted with no
 *        kept windows, whole messages, `compress_min_bytes` 128, no extra
 *        fields and the server's caps.
 *
 * @param options The struct to fill; NULL does nothing.
 */
GHSRV_API void ghsrv_ws_options_default(GHSRV_WsOptions * options);

/**
 * @brief Accept the WebSocket handshake that @p request is.
 *
 * Validates the handshake (RFC 6455 section 4.2.1, RFC 8441 section 5), then
 * the `Origin`, then answers: 101 over HTTP/1.1, 200 over HTTP/2, or the
 * refusal. Over HTTP/1.1 the request's content, if it has any, is read and
 * discarded first, `100 (Continue)` is sent if the request expects it, and a
 * refusal closes the connection.
 *
 * @param request A request handed to ::GHSRV_WsConfig.upgrade, not yet
 *        answered.
 * @param options The choices; NULL for the defaults. Copied.
 * @param done The outcome; required.
 * @param user_data Passed to @p done.
 * @param loop The loop whose thread runs @p done; NULL for the connection's.
 * @return ::GHSRV_OK, and @p done will run; ::GHSRV_ERR_INVALID for NULL, a
 *         request that is not a handshake or has been answered or is being
 *         accepted, or has a read of its content waiting, fields that are
 *         refused, a NULL subprotocol, or a window size out of range; ::GHSRV_ERR_CANCELLED for a canceled request;
 *         ::GHSRV_ERR_OOM; ::GHSRV_ERR_LIMIT when the request has too many
 *         references; ::GHSRV_ERR_IO when the call could not be queued. When
 *         it fails, @p done does not run.
 */
GHSRV_API GHSRV_Result ghsrv_ws_accept(GHSRV_Request * request,
    const GHSRV_WsOptions * options, GHSRV_WsAcceptFn done, void * user_data,
    GCU_Loop * loop);

/**
 * @brief What the handshake agreed. Call it once ::ghsrv_ws_accept has
 *        reported ::GHSRV_OK, from that callback or after it; what it returns
 *        does not change afterwards.
 *
 * @param request The request.
 * @param out Receives it.
 * @return ::GHSRV_OK; ::GHSRV_ERR_INVALID for NULL or a request that was not
 *         accepted.
 */
GHSRV_API GHSRV_Result ghsrv_ws_agreed(
    const GHSRV_Request * request, GHSRV_WsAgreed * out);

/**
 * @brief Ask for the next delivery: a message (or, streaming, a part), or the
 *        end. One read waits at a time.
 *
 * While @p fn runs for a message, and then until what was sent while it ran
 * has been framed into the output, the library decodes nothing further from
 * the client. So what @p fn sends goes ahead of whatever the client sent next,
 * whatever its size: a message that arrived together with a Close, or with a
 * frame that fails the connection, can still be answered in full. A send made
 * after @p fn has returned (from a send's completion, say) has no such place,
 * and a Close this end sends cancels what is not yet framed. Sends are framed
 * in order, so when @p fn sends while earlier ones are still queued, the hold
 * lasts until those are framed too: a client that does not take output is, in
 * time, not read from either.
 *
 * Everything the client sends waits meanwhile. Its Pings are not answered
 * until the hold ends (RFC 6455 section 5.5.2 asks for a Pong as soon as is
 * practical), its Close and a frame that fails the connection are not seen
 * (section 5.5.1 lets an endpoint finish the message it is sending first),
 * over HTTP/1.1 the end of its side of the connection is not seen, and the
 * ping, idle and frame clocks do not run. What still ends the WebSocket: the
 * floor and stall time on output the client does not take, a reset of its
 * HTTP/2 stream or the loss of the connection when the transport reports it,
 * and a server stop. A client that sends and does not read until its send is
 * done, against a reply over the output bound, is ended by that floor.
 *
 * Do not block in @p fn for anything that needs a later delivery, or a
 * completion due on the same loop: neither can happen until @p fn returns,
 * and no timer ends the wait.
 *
 * The library reads at most one delivery ahead of the application: while no
 * read is made, it stops reading from the client, over HTTP/1.1 by leaving
 * the socket and over HTTP/2 by leaving the stream's window closed, and its
 * ping and idle clocks wait.
 *
 * @param request An accepted request.
 * @param fn Called with the delivery; required.
 * @param user_data Passed to @p fn.
 * @param loop The loop whose thread runs @p fn; NULL for the connection's.
 * @return ::GHSRV_OK, and @p fn will run; ::GHSRV_ERR_INVALID for NULL, a
 *         request that is not an open WebSocket, or when a read already
 *         waits; ::GHSRV_ERR_CANCELLED once the WebSocket has ended;
 *         ::GHSRV_ERR_OOM; ::GHSRV_ERR_LIMIT; ::GHSRV_ERR_IO. When it fails,
 *         @p fn does not run.
 */
GHSRV_API GHSRV_Result ghsrv_ws_read(GHSRV_Request * request,
    GHSRV_WsReadFn fn, void * user_data, GCU_Loop * loop);

/**
 * @brief Send data of a message, copied.
 *
 * A message is one call with @p end true, or several calls with the last
 * one carrying it; each call of a message gives the same @p binary. Calls are
 * framed in order, in frames of at most
 * the smaller of the frame cap and 64 KiB. The completion reports
 * ::GHSRV_OK when all of the call's data has been framed into the output,
 * which is when the next call should follow: a send never fails for
 * backpressure, so an application that does not wait holds its own copies in
 * the library's memory.
 *
 * @param request An accepted request.
 * @param binary true for a binary message, false for text.
 * @param data The content; NULL only with @p len 0. Text must be valid UTF-8,
 *        and a code point may be split between calls.
 * @param len Its length.
 * @param end true when this ends the message.
 * @param done Where the outcome is reported; NULL for nowhere. Beyond the
 *        results below it reports ::GHSRV_ERR_CANCELLED for data not framed
 *        when a Close was sent ahead of it, ::GHSRV_ERR_LIMIT for a message
 *        over the cap (nothing of the call is sent) and ::GHSRV_ERR_INVALID
 *        for text that is not UTF-8 or a type that changed within a message.
 * @return ::GHSRV_OK; ::GHSRV_ERR_INVALID for NULL, a request that is not an
 *         open WebSocket, or after a Close has been sent or received, whether
 *         or not a read has delivered the CLOSE yet; ::GHSRV_ERR_CANCELLED
 *         once the connection or stream under the WebSocket has ended, and
 *         after the CLOSE delivery; ::GHSRV_ERR_OOM; ::GHSRV_ERR_LIMIT;
 *         ::GHSRV_ERR_IO.
 */
GHSRV_API GHSRV_Result ghsrv_ws_send(GHSRV_Request * request, bool binary,
    const void * data, size_t len, bool end, const GHSRV_Completion * done);

/**
 * @brief ::ghsrv_ws_send without the copy: the library keeps @p data until
 *        @p release is called with it.
 *
 * On a failure returned by this call the data stays the caller's and
 * @p release is not called; once it has returned ::GHSRV_OK, @p release is
 * called exactly once, on the connection's loop thread: when the data has
 * been framed, or when it never will be, the WebSocket having ended first.
 */
GHSRV_API GHSRV_Result ghsrv_ws_send_handover(GHSRV_Request * request,
    bool binary, void * data, size_t len, bool end, GHSRV_ReleaseFn release,
    void * release_user, const GHSRV_Completion * done);

/**
 * @brief Send a Ping. Its Pong is not delivered; the library's own pings and
 *        idle timeout are what notice a peer that has gone.
 *
 * @param request An accepted request.
 * @param data Up to 125 octets; NULL only with @p len 0.
 * @param len Its length.
 * @param done Where the outcome is reported; NULL for nowhere.
 * @return ::GHSRV_OK; ::GHSRV_ERR_INVALID for NULL, over 125 octets, a
 *         request that is not an open WebSocket, or after a Close;
 *         ::GHSRV_ERR_CANCELLED once the connection or stream under the
 *         WebSocket has ended, and after the CLOSE delivery;
 *         ::GHSRV_ERR_LIMIT when the output the client has not yet taken is
 *         so near its bound (::GHSRV_Limits.output_max_bytes and the room for
 *         a frame above it) that the Ping would crowd out the answers the
 *         library owes; ::GHSRV_ERR_OOM; ::GHSRV_ERR_IO.
 */
GHSRV_API GHSRV_Result ghsrv_ws_ping(GHSRV_Request * request,
    const void * data, size_t len, const GHSRV_Completion * done);

/**
 * @brief Start the closing handshake (RFC 6455 section 7.1.2). Once.
 *
 * The completion reports that the Close is in the output; the end of the
 * WebSocket is the CLOSE delivery of a read. Once this end's Close is sent,
 * messages from the peer that have not been delivered, and any that follow,
 * are discarded: the next delivery is the CLOSE. Keep a read pending to
 * receive it; the server waits ::GHSRV_Timeouts.ws_close_ms for the peer's
 * Close.
 *
 * @param request An accepted request.
 * @param code A close code an endpoint may send (RFC 6455 section 7.4: 1000
 *        to 1003, 1007 to 1014, 3000 to 4999), or 0 for a Close with no body.
 * @param reason UTF-8; NULL only with @p reason_len 0, and only with a code.
 * @param reason_len At most 123.
 * @param done Where the outcome is reported; NULL for nowhere.
 * @return ::GHSRV_OK; ::GHSRV_ERR_INVALID for NULL, a code or reason that may
 *         not be sent, a request that is not an open WebSocket, or a second
 *         Close; ::GHSRV_ERR_CANCELLED once the WebSocket has ended;
 *         ::GHSRV_ERR_OOM; ::GHSRV_ERR_LIMIT; ::GHSRV_ERR_IO.
 */
GHSRV_API GHSRV_Result ghsrv_ws_close(GHSRV_Request * request, uint16_t code,
    const void * reason, size_t reason_len, const GHSRV_Completion * done);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHSRV_WEBSOCKET_H
