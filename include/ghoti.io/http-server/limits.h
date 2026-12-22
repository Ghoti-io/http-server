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
 * @file limits.h
 *
 * Caps on the quantities a peer can make the server hold, beyond the ones the
 * codecs and the connection layer cap themselves.
 *
 * Each default is the value the design proposed and accepted; the reason for
 * each number is in `documentation/design.md`, *Limits and timeouts*.
 */

#ifndef GHOTI_IO_GHSRV_LIMITS_H
#define GHOTI_IO_GHSRV_LIMITS_H

#include <ghoti.io/http-server/macros.h>

#include <ghoti.io/http-server/core.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Caps on what a peer can make the server hold.
 *
 * Every field is a hard cap and none may be zero: there is no "unlimited" and
 * no value that means "the default", so a caller that wants a different cap
 * says which. ::ghsrv_limits_default fills in every field, and
 * ::ghsrv_limits_validate says whether a set of caps can be used.
 *
 * Every field has the same type, so the struct has no padding and a test can
 * see a field that ::ghsrv_limits_default leaves unset.
 *
 * The caps of the connection layer (connections in total and per client
 * address, TLS handshakes in progress, the memory budget) are not here: they
 * are the connection layer's settings. Neither are the HTTP codec's caps on
 * one message's head (its line, its fields, an HTTP/2 header list), which
 * the codec enforces. The cap on a message's content is here
 * (GHSRV_Limits::body_max_bytes), and the engine sets the codec's own content
 * cap above it, so that this one, which has a status, is the one reached.
 *
 * Two fields are server-wide rather than per connection:
 * GHSRV_Limits::revocation_max_bytes_in_flight and
 * GHSRV_Limits::revocation_max_fetches_per_loop. The server enforces them
 * across its connections; an engine does not.
 */
typedef struct GHSRV_Limits {
  /**
   * The largest content of a message from the peer, in bytes, in either
   * protocol, whether the handler reads it whole or as it arrives. Over it, a
   * server answers 413 as soon as it knows (from `Content-Length`, or by
   * count), then closes the connection (HTTP/1.1) or resets the stream with
   * `NO_ERROR` (HTTP/2, RFC 9113 section 8.1).
   */
  size_t body_max_bytes;
  /**
   * HTTP/2: streams whose handler has not finished, counted per connection,
   * a stream the peer has reset included. Past it, a new stream is refused
   * with `REFUSED_STREAM`, which is not counted with the peer's own resets
   * and has a limit of its own, ten times theirs. It is also advertised as
   * `SETTINGS_MAX_CONCURRENT_STREAMS`, so it is at most 2^31-1, the number of
   * streams a connection can name (RFC 9113 section 5.1.1), which
   * ::ghsrv_limits_validate checks.
   */
  size_t h2_max_dispatched_streams;
  /**
   * The largest WebSocket message, in bytes, after reassembly and
   * decompression. Over it the connection is closed with status 1009. A
   * message is held whole before it is delivered unless the application asks
   * for it in parts, so this is memory per connection in the first case and
   * only a cap on the work one message may cost in the second.
   */
  size_t ws_max_message_bytes;
  /**
   * The largest payload of one WebSocket frame, in bytes; a frame whose
   * header declares more is refused before any of it is read. Not above
   * ::GHSRV_Limits::ws_max_message_bytes, which ::ghsrv_limits_validate
   * checks: a frame is never larger than the message it belongs to.
   */
  size_t ws_max_frame_payload;
  /**
   * HTTP/1.1: the content of a request that asks to upgrade to WebSocket,
   * read in full before the 101 is sent, in bytes. Over it the request is
   * answered 413 and the connection closed.
   */
  size_t ws_max_upgrade_body_bytes;
  /**
   * HTTP/2: request content buffered for one stream that its handler has not
   * read, in bytes. A hard cap from the moment the client acknowledges the
   * server's SETTINGS: the engine advertises a `SETTINGS_INITIAL_WINDOW_SIZE`
   * no larger than this (nor than 2^31-1, the protocol's own maximum), so a
   * peer that keeps to flow control can never fill a stream past it, and one
   * that does not is in error. Until the acknowledgment the client may use the
   * protocol's own initial window of 65,535 octets (RFC 9113 sections 6.5.3
   * and 6.9.2), so a cap under it can be passed, to 65,535, by what a client
   * sends first. Up to it, connection-level credit is returned as bytes are
   * buffered, so one unread body cannot stall the other streams. Any value is
   * a valid window, so there is no floor beyond the rule that no cap is
   * zero.
   */
  size_t h2_max_stream_buffered_bytes;
  /**
   * HTTP/2: request content buffered for all of a connection's streams that
   * their handlers have not read, in bytes. While the total is under it,
   * connection-level flow-control credit is returned as content is buffered;
   * at it or above, credit is held back until the total falls. The connection
   * window bounds what a peer can send past it. Not below
   * ::GHSRV_Limits::h2_max_stream_buffered_bytes, nor below 65,535, the
   * connection window a peer starts with (RFC 9113 section 6.9.2), which
   * ::ghsrv_limits_validate checks.
   */
  size_t h2_max_connection_buffered_bytes;
  /**
   * HTTP/1.1 over TLS 1.3: plaintext buffered behind a request that waits for
   * post-handshake authentication, in bytes. At it, reading stops until the
   * client's answer completes; a read already made that passes it ends the
   * connection.
   */
  size_t pha_max_buffered_bytes;
  /**
   * The staged close (RFC 9112 section 9.6): bytes read and discarded after
   * the response, so that the client sees the response rather than a reset,
   * before the connection is closed anyway. The value is this library's,
   * because the rule is HTTP's; the connection layer does the reading and
   * takes the bound from here.
   */
  size_t linger_max_discard_bytes;
  /**
   * Revocation answers (OCSP responses and CRLs) being fetched at once, in
   * bytes, across the whole server. They count against the memory budget.
   */
  size_t revocation_max_bytes_in_flight;
  /**
   * The largest CRL fetched, in bytes. Not above
   * ::GHSRV_Limits::revocation_max_bytes_in_flight, which
   * ::ghsrv_limits_validate checks: a larger one could never be held.
   */
  size_t revocation_max_crl_bytes;
  /**
   * Revocation fetches in progress at once on one event loop. A further one
   * waits for a free slot within its own deadline.
   */
  size_t revocation_max_fetches_per_loop;
  /**
   * HTTP/1.1: request content the engine reports ahead of the application's
   * reads, in bytes. Reaching it, the engine stops reading the connection
   * until the application takes some; this is how an HTTP/1.1 request's
   * reading follows its handler.
   */
  size_t h1_max_unread_body_bytes;
  /**
   * HTTP/1.1: the most request content left unread when the response ends
   * that the engine reads and discards to keep the connection (RFC 9112
   * section 9.3). With more, or with a length not known (chunked), the
   * response says `Connection: close` and the connection is closed after it.
   */
  size_t h1_max_drain_bytes;
  /**
   * Bytes an engine holds for the peer, in bytes. Content is taken from the
   * application only up to it, so a peer that reads slowly makes the
   * application wait rather than the server buffer. It bounds content, not
   * everything written: a response head, a chunk's framing and a trailer
   * section are always taken whole, so the output can pass it by those. An
   * HTTP/2 engine takes content only while the output is under it, at most
   * 16 KiB for one stream in one call, and may pass it by 1 KiB of content
   * rather than cut a smaller frame. An
   * HTTP/1.1 engine reads no further request while this much waits, so a
   * client that pipelines requests and reads nothing is made to wait rather
   * than have an answer to each held; an HTTP/2 engine reads on, since the
   * peer's flow control arrives behind what it sends, and ends a connection
   * whose peer has it queue this much and 256 KiB more (or the codec's own
   * default and 256 KiB, where that is larger). An
   * HTTP/1.1 engine also keeps 256 bytes free above whatever it holds, for
   * the responses it writes itself (a refusal, 503 for want of memory above
   * all), so that one never waits on an allocation.
   */
  size_t output_max_bytes;
  /**
   * WebSocket: the most octets of a message one read delivers when the
   * application asks for a message in parts. At least 4, so that a part of
   * text can end on a code point; checked by ::ghsrv_limits_validate. A part
   * is also never larger than the frame it is cut from, so a value above
   * ::GHSRV_Limits::ws_max_frame_payload acts as that cap. Memory held for
   * receiving is one part, plus at most three octets that complete its last
   * code point.
   */
  size_t ws_stream_chunk_bytes;
  /**
   * WebSocket: the frames one message may arrive in. The 1,025th frame of a
   * message is refused with status 1009. At most 2^32-1.
   */
  size_t ws_max_fragments;
  /**
   * WebSocket: the Ping, Pong and Close frames a peer may send in an interval
   * of ten seconds. The next is refused with status 1008. At most 2^32-1.
   */
  size_t ws_max_control_per_interval;
  /**
   * WebSocket with permessage-deflate: the most octets a message may inflate
   * to for each octet of it that arrived (RFC 7692), counted with a slack of
   * 256 octets so a short message may still be a sentence. Over it the
   * connection is closed with status 1009. The default is the compressed
   * format's own ceiling, which refuses no valid stream; a lower one refuses
   * a decompression bomb sooner.
   */
  size_t ws_max_expansion_ratio;
  /**
   * The revocation fetcher: the head of an answerer's response (its status
   * line and fields), in bytes. A longer head fails the URL it came from,
   * and the next is tried. At least ::GHSRV_REVOCATION_HEAD_MIN and at most
   * ::GHSRV_REVOCATION_HEAD_MAX, which ::ghsrv_limits_validate checks.
   */
  size_t revocation_max_response_head_bytes;
  /**
   * TLS early data: the entries the server's anti-replay store holds at
   * once, one for each ticket whose early data it has accepted and can still
   * be asked about (RFC 9846 sections 8 and 8.2). A full store refuses early
   * data rather than forget a ticket it has recorded, and the handshake goes
   * on without it. At most ::GHSRV_EARLY_STORE_MAX, which
   * ::ghsrv_limits_validate checks.
   */
  size_t early_store_max_entries;
} GHSRV_Limits;

/** Default for GHSRV_Limits::body_max_bytes: 8 MiB. */
#define GHSRV_DEFAULT_BODY_MAX_BYTES ((size_t)8 << 20)
/** Default for GHSRV_Limits::h2_max_dispatched_streams. */
#define GHSRV_DEFAULT_H2_MAX_DISPATCHED_STREAMS ((size_t)100)
/** Default for GHSRV_Limits::ws_max_message_bytes: 1 MiB. */
#define GHSRV_DEFAULT_WS_MAX_MESSAGE_BYTES ((size_t)1 << 20)
/** Default for GHSRV_Limits::ws_max_frame_payload: 1 MiB. */
#define GHSRV_DEFAULT_WS_MAX_FRAME_PAYLOAD ((size_t)1 << 20)
/** Default for GHSRV_Limits::ws_max_upgrade_body_bytes: 4 KiB. */
#define GHSRV_DEFAULT_WS_MAX_UPGRADE_BODY_BYTES ((size_t)4 << 10)
/** Default for GHSRV_Limits::ws_stream_chunk_bytes: 64 KiB. */
#define GHSRV_DEFAULT_WS_STREAM_CHUNK_BYTES ((size_t)64 << 10)
/** Default for GHSRV_Limits::ws_max_fragments: 1,024. */
#define GHSRV_DEFAULT_WS_MAX_FRAGMENTS ((size_t)1024)
/** Default for GHSRV_Limits::ws_max_control_per_interval: 128. */
#define GHSRV_DEFAULT_WS_MAX_CONTROL_PER_INTERVAL ((size_t)128)
/** Default for GHSRV_Limits::ws_max_expansion_ratio: 1,032. */
#define GHSRV_DEFAULT_WS_MAX_EXPANSION_RATIO ((size_t)1032)
/** The least GHSRV_Limits::ws_stream_chunk_bytes: a code point is up to four octets. */
#define GHSRV_WS_STREAM_CHUNK_MIN ((size_t)4)
/** Default for GHSRV_Limits::h2_max_stream_buffered_bytes: 256 KiB. */
#define GHSRV_DEFAULT_H2_MAX_STREAM_BUFFERED_BYTES ((size_t)256 << 10)
/** Default for GHSRV_Limits::h2_max_connection_buffered_bytes: 4 MiB. */
#define GHSRV_DEFAULT_H2_MAX_CONNECTION_BUFFERED_BYTES ((size_t)4 << 20)
/** Default for GHSRV_Limits::pha_max_buffered_bytes: 64 KiB. */
#define GHSRV_DEFAULT_PHA_MAX_BUFFERED_BYTES ((size_t)64 << 10)
/** Default for GHSRV_Limits::linger_max_discard_bytes: 64 KiB. */
#define GHSRV_DEFAULT_LINGER_MAX_DISCARD_BYTES ((size_t)64 << 10)
/** Default for GHSRV_Limits::revocation_max_bytes_in_flight: 32 MiB. */
#define GHSRV_DEFAULT_REVOCATION_MAX_BYTES_IN_FLIGHT ((size_t)32 << 20)
/** Default for GHSRV_Limits::revocation_max_crl_bytes: 8 MiB. */
#define GHSRV_DEFAULT_REVOCATION_MAX_CRL_BYTES ((size_t)8 << 20)
/** Default for GHSRV_Limits::revocation_max_fetches_per_loop. */
#define GHSRV_DEFAULT_REVOCATION_MAX_FETCHES_PER_LOOP ((size_t)64)
/** Default for GHSRV_Limits::revocation_max_response_head_bytes: 8 KiB. */
#define GHSRV_DEFAULT_REVOCATION_MAX_RESPONSE_HEAD_BYTES ((size_t)8 << 10)
/** The least GHSRV_Limits::revocation_max_response_head_bytes: 1 KiB. */
#define GHSRV_REVOCATION_HEAD_MIN ((size_t)1 << 10)
/** The most GHSRV_Limits::revocation_max_response_head_bytes: 64 KiB. */
#define GHSRV_REVOCATION_HEAD_MAX ((size_t)64 << 10)
/** Default for GHSRV_Limits::early_store_max_entries: 65,536. */
#define GHSRV_DEFAULT_EARLY_STORE_MAX_ENTRIES ((size_t)65536)
/** The most GHSRV_Limits::early_store_max_entries: 2^24. */
#define GHSRV_EARLY_STORE_MAX ((size_t)1 << 24)
/** Default for GHSRV_Limits::h1_max_unread_body_bytes: 64 KiB. */
#define GHSRV_DEFAULT_H1_MAX_UNREAD_BODY_BYTES ((size_t)64 << 10)
/** Default for GHSRV_Limits::h1_max_drain_bytes: 64 KiB. */
#define GHSRV_DEFAULT_H1_MAX_DRAIN_BYTES ((size_t)64 << 10)
/** Default for GHSRV_Limits::output_max_bytes: 64 KiB. */
#define GHSRV_DEFAULT_OUTPUT_MAX_BYTES ((size_t)64 << 10)

/**
 * @brief Set every field of a caller-owned limits struct to its default.
 *
 * @param limits The struct to fill; NULL is ignored.
 */
GHSRV_API void ghsrv_limits_default(GHSRV_Limits * limits);

/**
 * @brief Say whether a set of caps can be used.
 *
 * @param limits The caps.
 * @return ::GHSRV_OK; ::GHSRV_ERR_INVALID for NULL, for a field that is
 *         zero, for more than 2^31-1 dispatched HTTP/2 streams, for an HTTP/2
 *         connection buffer below the stream buffer or below 65,535, for a
 *         WebSocket frame cap above the message cap, for a WebSocket part
 *         under 4 octets, for a cap on fragments or on control frames over
 *         2^32-1, for an output bound over a quarter of `SIZE_MAX`, for a CRL
 *         cap above
 *         the revocation bytes in flight, or a revocation response head cap
 *         outside ::GHSRV_REVOCATION_HEAD_MIN to ::GHSRV_REVOCATION_HEAD_MAX,
 *         or an early-data store above ::GHSRV_EARLY_STORE_MAX entries.
 */
GHSRV_API GHSRV_Result ghsrv_limits_validate(const GHSRV_Limits * limits);

/**
 * @brief How many fields ::GHSRV_Limits has, for walking them by name.
 */
GHSRV_API size_t ghsrv_limits_count(void);

/**
 * @brief The name of a field of ::GHSRV_Limits: the member's own name, so that a
 *        configuration file or an environment can set any limit without a
 *        list of its own that could fall behind the struct.
 *
 * @param index 0 to ::ghsrv_limits_count - 1; the order is the struct's.
 * @return The name, static; NULL past the end.
 */
GHSRV_API const char * ghsrv_limits_name(size_t index);

/**
 * @brief Read a field by name.
 *
 * @param limits The struct.
 * @param name A name ::ghsrv_limits_name returns.
 * @param out_value Receives the value.
 * @return ::GHSRV_OK; ::GHSRV_ERR_INVALID for NULL or a name no field has,
 *         and then nothing is written.
 */
GHSRV_API GHSRV_Result ghsrv_limits_get(
    const GHSRV_Limits * limits, const char * name, uint64_t * out_value);

/**
 * @brief Set a field by name. The value is not judged here: the struct is
 *        checked as a whole, by ::ghsrv_limits_validate, once every field is
 *        set, since some rules hold between fields.
 *
 * @param limits The struct.
 * @param name A name ::ghsrv_limits_name returns.
 * @param value The value.
 * @return ::GHSRV_OK; ::GHSRV_ERR_INVALID for NULL or a name no field has;
 *         ::GHSRV_ERR_LIMIT for a value the field cannot hold (nothing is cut
 *         short). Nothing is written unless ::GHSRV_OK.
 */
GHSRV_API GHSRV_Result ghsrv_limits_set(
    GHSRV_Limits * limits, const char * name, uint64_t value);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHSRV_LIMITS_H
