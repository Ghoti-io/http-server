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
 * The WebSocket engine: one WebSocket's protocol behavior and every one of
 * its timers, with no I/O and no clock of its own. It is the part of a
 * WebSocket that both HTTP carriers share; a carrier hands it the octets the
 * peer sent and takes the octets it has to write.
 *
 * The engine is built on the codec's connection (frames, the closing
 * handshake, UTF-8, permessage-deflate) and adds what a server needs of it:
 * the limits of the server, delivery paced by the application, bounded
 * sending, and the clocks that keep a peer from holding a connection for
 * nothing. It is not an engine of ghsrv_engine_create(): it is internal, and
 * the public WebSocket calls are made on a request.
 *
 * Pacing. The engine decodes one delivery and holds it. While one is held it
 * reads nothing more (wants_read() is 0), so a carrier that stops giving it
 * octets stops reading its socket or returning window; and the clocks of a
 * peer the application is not letting speak (ping, idle, a frame in
 * progress) are stopped, and begin again from the moment the delivery is
 * taken.
 *
 * The end. A WebSocket ends in one of three ways, told by phase(): the
 * closing handshake completes or the codec fails and its Close is written
 * (GHSRV_WS_DONE: write the output, then close the transport), or the peer or
 * a clock ends it with no Close to wait for (GHSRV_WS_ABORTED: close the
 * transport at once). Either way exactly one GHSRV_WS_EV_CLOSE is delivered,
 * the last.
 *
 * References: RFC 6455 sections 5.4, 5.5 and 7; RFC 7692.
 */

#ifndef GHOTI_IO_GHSRV_SRC_ENGINE_WS_INTERNAL_H
#define GHOTI_IO_GHSRV_SRC_ENGINE_WS_INTERNAL_H

#include <ghoti.io/http-server/macros.h>

#include <ghoti.io/http-server/allocator.h>
#include <ghoti.io/http-server/core.h>
#include <ghoti.io/http-server/engine.h>
#include <ghoti.io/http-server/limits.h>
#include <ghoti.io/http-server/timeouts.h>
#include <ghoti.io/http-server/websocket.h>

#include <ghoti.io/http/ws_conn.h>
#include <ghoti.io/http/ws_frame.h>
#include <ghoti.io/http/ws_handshake.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** The largest frame the engine makes of the data it is given. */
#define GHSRV_WS_SEND_QUANTUM_MAX ((size_t)65536)
/** The codec's room for one frame of @p n octets of data at its worst: compressed data can grow. */
#define GHSRV_WS_FRAME_WORST(n) ((n) + (n) / 8 + 128 + GHTTP_WS_MAX_HEADER_LEN)
/** The most a control frame takes of the queue: a 2-octet header and 125 octets. */
#define GHSRV_WS_CONTROL_MAX ((size_t)127)
/**
 * Room in the codec's queue, past the output bound and one frame at its
 * worst, for the Pongs a peer's Pings provoke, the Pings of the engine and the
 * application, and the Close.
 */
#define GHSRV_WS_CONTROL_SLACK ((size_t)1024)
/** Messages shorter than this go uncompressed unless the application says otherwise. */
#define GHSRV_WS_COMPRESS_MIN_DEFAULT ((size_t)128)

/** One WebSocket. Opaque. */
typedef struct GHSRV_Ws GHSRV_Ws;

/** What a WebSocket is made of. */
typedef struct GHSRV_WsParams {
  /** Only ::GHSRV_ROLE_SERVER; the client role is not built. */
  GHSRV_Role role;
  /** The server's caps (required); only the ws_ ones and output_max_bytes are read. */
  const GHSRV_Limits * limits;
  /** The server's timeouts (required); the ws_, body_ and write_ ones are read. */
  const GHSRV_Timeouts * timeouts;
  /** Every allocation goes through it, the compressor's included; NULL for the default. */
  const GHSRV_Allocator * allocator;
  /** What the handshake agreed; NULL for no extension. */
  const GHTTP_WsNegotiated * negotiated;
  /** Deliver a message in parts of at most GHSRV_Limits::ws_stream_chunk_bytes. */
  int streaming;
  /** Messages shorter than this are sent uncompressed. */
  size_t compress_min_bytes;
  /** This WebSocket's message cap; 0 for the server's. Only ever lowers it. */
  size_t max_message_bytes;
  /** This WebSocket's frame cap; 0 for the server's. Only ever lowers it. */
  size_t max_frame_payload;
  /**
   * The engine runs the write stall and the write rate floor on its output
   * (HTTP/1.1). Over HTTP/2 the carrier's own write clocks apply to the
   * stream and the connection, and this is 0.
   */
  int write_clocks;
  /**
   * The engine that carries it, told of each timeout that fires here; NULL
   * for none. With ::write_clocks the connection is this WebSocket's, and the
   * carrier is told why it ends too. It must outlive the WebSocket.
   */
  GHSRV_Engine * carrier;
} GHSRV_WsParams;

/** How far the WebSocket is through ending. */
typedef enum GHSRV_WsPhase {
  /** Neither end has sent a Close. */
  GHSRV_WS_OPEN,
  /** One Close has gone and the other is awaited. */
  GHSRV_WS_CLOSING,
  /** Over: write what is queued, then close the transport. */
  GHSRV_WS_DONE,
  /** Over: close the transport now; nothing more is written. */
  GHSRV_WS_ABORTED
} GHSRV_WsPhase;

/**
 * @brief Make a WebSocket, open, at @p now_ms.
 *
 * @return ::GHSRV_OK; ::GHSRV_ERR_INVALID for a NULL argument, a role that is
 *         not a role, limits or timeouts the codec cannot be made from;
 *         ::GHSRV_ERR_UNSUPPORTED for the client role; ::GHSRV_ERR_OOM.
 */
GHSRV_Result ghsrv_ws_create(
    const GHSRV_WsParams * params, uint64_t now_ms, GHSRV_Ws ** out);

/** @brief Free it. NULL is ignored. */
void ghsrv_ws_destroy(GHSRV_Ws * ws);

/**
 * @brief Give it octets from the peer.
 *
 * Uses a prefix, at most as far as one delivery, and stops there: the rest is
 * to be offered again once the delivery has been taken and wants_read() says
 * so. Never fails for what the peer sent: a protocol error ends the WebSocket
 * (phase(), then a CLOSE delivery) and the rest is not consumed.
 *
 * @param[out] consumed Octets used; written on every return.
 * @return ::GHSRV_OK; ::GHSRV_ERR_INVALID for a NULL argument.
 */
GHSRV_Result ghsrv_ws_feed(GHSRV_Ws * ws, uint64_t now_ms, const uint8_t * data,
    size_t len, size_t * consumed);

/** @brief The transport delivered octets to feed(): 1 when it should be offered more. */
int ghsrv_ws_wants_read(const GHSRV_Ws * ws);

/**
 * @brief 1 when a delivery may be decodable with no further octet: call
 *        ghsrv_ws_feed() with none. A frame whose last octet ended a part, or a
 *        part of a message already in hand, is ready this way; there is no
 *        other sign of it.
 */
int ghsrv_ws_pending(const GHSRV_Ws * ws);

/** @brief 1 when take() has something to give. */
int ghsrv_ws_has_delivery(const GHSRV_Ws * ws);

/**
 * @brief Take the next delivery: the held message or part, or, once the
 *        WebSocket has ended and nothing is held, the CLOSE.
 *
 * Taking a delivery starts reading again, and the stopped clocks again, from
 * @p now_ms. The data is valid until the next call that takes or feeds.
 *
 * @return 1 and @p event filled, or 0 with the event of type NONE.
 */
int ghsrv_ws_take(GHSRV_Ws * ws, uint64_t now_ms, GHSRV_WsEvent * event);

/**
 * @brief The message just taken is with a reader that has not returned: decode
 *        no further until ghsrv_ws_release().
 *
 * What the reader sends then goes ahead of anything the peer's next frames
 * bring about, a failure or a Close among them. The peer's clocks wait, as
 * while a delivery is held. Sending this end's Close lifts the hold, since
 * the peer's answer has to be read.
 */
void ghsrv_ws_hold(GHSRV_Ws * ws);

/** @brief Whether the peer's clocks stand still on an open WebSocket: a
 *         delivery is held, or its reader is out. */
int ghsrv_ws_waiting(const GHSRV_Ws * ws);

/** @brief The reader has returned: reading goes on. */
void ghsrv_ws_release(GHSRV_Ws * ws, uint64_t now_ms);

/** @brief The octets to write, and how many. Valid until the next call. None once aborted. */
const uint8_t * ghsrv_ws_output(const GHSRV_Ws * ws, size_t * len);

/** @brief The first @p n octets of the output were written. */
GHSRV_Result ghsrv_ws_output_consume(GHSRV_Ws * ws, uint64_t now_ms, size_t n);

/**
 * @brief Send data of a message.
 *
 * The data is cut into frames of at most min(frame cap, 64 KiB), each taken
 * only while the queue holds less than ::GHSRV_Limits::output_max_bytes, so
 * the queue is bounded by that and one frame and the replies the peer
 * provokes, and a send never fails for backpressure: it takes what fits. Offer
 * the rest again, and the same @p end, once the output has been consumed
 * (room() says). A message is one or several calls, the last with @p end; every
 * call of a message names the same kind.
 *
 * @param binary Binary, else text (UTF-8, validated before anything is queued).
 * @param[out] accepted Octets taken; @p end applies only when all were.
 * @return ::GHSRV_OK; ::GHSRV_ERR_LIMIT when the message would pass its cap
 *         (nothing queued); ::GHSRV_ERR_INVALID for text that is not UTF-8, a
 *         kind that changes mid-message, or a WebSocket that has sent or
 *         answered a Close; ::GHSRV_ERR_CANCELLED after the end;
 *         ::GHSRV_ERR_OOM, after which the WebSocket has ended unless nothing
 *         was done.
 */
GHSRV_Result ghsrv_ws_engine_send(GHSRV_Ws * ws, uint64_t now_ms, int binary,
    const uint8_t * data, size_t len, int end, size_t * accepted);

/** @brief 1 when send() would take data: the queue holds less than the output bound. */
int ghsrv_ws_room(const GHSRV_Ws * ws);

/** @brief An application Ping of up to 125 octets; its Pong is not delivered. */
GHSRV_Result ghsrv_ws_engine_ping(
    GHSRV_Ws * ws, uint64_t now_ms, const uint8_t * data, size_t len);

/**
 * @brief Start the closing handshake: once, by a code the codec allows or 0
 *        for none, and a UTF-8 reason of at most 123 octets.
 */
GHSRV_Result ghsrv_ws_engine_close(GHSRV_Ws * ws, uint64_t now_ms, uint16_t code,
    const uint8_t * reason, size_t reason_len);

/** @brief Run every clock that has run out by @p now_ms. */
void ghsrv_ws_tick(GHSRV_Ws * ws, uint64_t now_ms);

/** @brief When the next clock runs out; ::GHSRV_DEADLINE_NONE when none runs. */
uint64_t ghsrv_ws_next_deadline(const GHSRV_Ws * ws);

/**
 * @brief The server is stopping: Close 1001 now, and end by @p deadline_ms
 *        whatever the peer does.
 */
void ghsrv_ws_shutdown(GHSRV_Ws * ws, uint64_t now_ms, uint64_t deadline_ms);

/**
 * @brief The same for a reason other than a stop: a deadline that passes is
 *        counted as @p which rather than as ::GHSRV_TIMEOUT_DRAIN.
 */
void ghsrv_ws_shutdown_as(GHSRV_Ws * ws, uint64_t now_ms, uint64_t deadline_ms,
    GHSRV_TimeoutKind which);

/**
 * @brief The status code of its end: the peer's Close, or this end's where the
 *        peer sent none, or 1006 when neither ended it.
 */
uint16_t ghsrv_ws_end_code(const GHSRV_Ws * ws);

/** @brief The transport reset or ended with no Close: ended, 1006. */
void ghsrv_ws_abort(GHSRV_Ws * ws, uint64_t now_ms);

/**
 * @brief The peer ended its octets (a half-close): ends it unless it has ended.
 *
 * The engine cannot see the octets a carrier holds and has not fed it, and a
 * Close among them would be dropped for a 1006. So the carrier calls this only
 * once ghsrv_ws_wants_read() is non-zero and everything it holds has been fed
 * (a feed that consumed less than it was given means the engine is not
 * reading: those octets are fed again first). A delivery held at the end is
 * still delivered, ahead of the final Close.
 */
void ghsrv_ws_input_ended(GHSRV_Ws * ws, uint64_t now_ms);

/**
 * @brief The peer ended its half of a carrier whose other half stays usable
 *        (an HTTP/2 END_STREAM).
 *
 * Before the closing handshake is complete this is a 1006 end; what is queued
 * for the peer is still written, and the carrier then ends this half (RFC
 * 8441 section 5: the end of a stream in order is END_STREAM, a reset is for
 * a failure).
 */
void ghsrv_ws_peer_half_closed(GHSRV_Ws * ws, uint64_t now_ms);

/** @brief An allocation failed beyond the engine's sight: Close 1011, the end. */
void ghsrv_ws_out_of_memory(GHSRV_Ws * ws, uint64_t now_ms);

/** @brief How far through ending. */
GHSRV_WsPhase ghsrv_ws_phase(const GHSRV_Ws * ws);

/** @brief The octets queued and not yet consumed; 0 once aborted. */
size_t ghsrv_ws_output_size(const GHSRV_Ws * ws);

/** @brief Whether a frame of the peer's is part way through. */
int ghsrv_ws_in_frame(const GHSRV_Ws * ws);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHSRV_SRC_ENGINE_WS_INTERNAL_H
