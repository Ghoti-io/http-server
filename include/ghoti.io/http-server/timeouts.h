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
 * @file timeouts.h
 *
 * How long the server waits for each thing a peer is meant to do, and what
 * progress it must make while it does it.
 *
 * Each default is the value the design proposed and accepted; the reason for
 * each number, and what happens when each one fires, are in
 * `documentation/design.md`, *Limits and timeouts*.
 */

#ifndef GHOTI_IO_GHSRV_TIMEOUTS_H
#define GHOTI_IO_GHSRV_TIMEOUTS_H

#include <ghoti.io/http-server/macros.h>

#include <ghoti.io/http-server/core.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Every timeout and progress floor of the HTTP protocols.
 *
 * Times are milliseconds of the event loop's monotonic clock; rates are bytes
 * per second. No field may be zero: there is no "never" and no value that
 * means "the default", so a wait the server makes always ends.
 * ::ghsrv_timeouts_default fills in every field, and ::ghsrv_timeouts_validate
 * says whether a set can be used.
 *
 * A progress rule has four fields: a stall (no byte at all for that long),
 * and a floor (fewer than the minimum rate over a window, measured once the
 * grace period from the start of the transfer has passed). The window is
 * measured from its own start, never from the last call.
 *
 * Every field has the same type, so the struct has no padding and a test can
 * see a field that ::ghsrv_timeouts_default leaves unset.
 *
 * A rate floor's window times its rate is at least one byte, which
 * ::ghsrv_timeouts_validate checks: a floor of less than a byte per window
 * could never fire.
 *
 * The TLS handshake timeout is not here: it is the connection layer's. The
 * drain deadline is not either: it is given to each stop. These are the
 * timeouts of a server; the waits of a client (for a response's first byte,
 * say) are the HTTP client runtime's to set.
 */
typedef struct GHSRV_Timeouts {
  /**
   * HTTP/1.1: from the first byte of a request head to its end, however
   * slowly the bytes arrive. When it fires: 408 and close.
   */
  uint32_t h1_head_ms;
  /**
   * HTTP/1.1: waiting for the first byte of a request, both from the
   * connection's opening and from the end of one response. When it fires the
   * connection is closed with no response, since no request has begun.
   */
  uint32_t h1_idle_ms;
  /**
   * HTTP/2: the first byte of a HEADERS frame to the end of its field block,
   * CONTINUATION frames included (RFC 9113 section 4.3). Also the engine's
   * start to the peer's connection preface and first SETTINGS (section 3.4).
   */
  uint32_t h2_header_block_ms;
  /** HTTP/2: a connection with no open stream. */
  uint32_t h2_idle_ms;
  /** HTTP/2: the server's SETTINGS to the peer's acknowledgment. */
  uint32_t h2_settings_ack_ms;
  /** Request content: no byte at all for this long. */
  uint32_t body_stall_ms;
  /** Request content: the floor on the rate, in bytes per second. */
  uint32_t body_min_bytes_per_second;
  /** Request content: the window the floor is measured over. */
  uint32_t body_rate_window_ms;
  /** Request content: how long after the start the floor applies. */
  uint32_t body_rate_grace_ms;
  /**
   * Response writing: no byte taken by the peer for this long. An HTTP/2
   * stream held by its own window has write_rate_grace_ms over it.
   */
  uint32_t write_stall_ms;
  /** Response writing: the floor on the rate, in bytes per second. */
  uint32_t write_min_bytes_per_second;
  /** Response writing: the window the floor is measured over. */
  uint32_t write_rate_window_ms;
  /** Response writing: how long after the start the floor applies. */
  uint32_t write_rate_grace_ms;
  /**
   * HTTP/1.1 over TLS 1.3: a CertificateRequest after the handshake to the
   * client's answer.
   */
  uint32_t pha_answer_ms;
  /**
   * Revocation: one suspended handshake's fetches, all URLs together. The
   * fetches run inside the connection layer's handshake timeout, so the
   * server refuses, when it is created, a value that does not fit inside it.
   */
  uint32_t revocation_fetch_ms;
  /**
   * Revocation: one URL's fetch. Not above
   * ::GHSRV_Timeouts::revocation_fetch_ms, which ::ghsrv_timeouts_validate
   * checks.
   */
  uint32_t revocation_url_ms;
  /** WebSocket: the server's Close frame to the peer's. */
  uint32_t ws_close_ms;
  /**
   * WebSocket: the interval between the server's pings. At most half of
   * ::GHSRV_Timeouts::ws_idle_ms, which ::ghsrv_timeouts_validate checks, so a
   * ping goes out at least twice in every idle period and a live peer has at
   * least one whole interval to answer before the idle timeout can fire.
   */
  uint32_t ws_ping_interval_ms;
  /** WebSocket: no frame from the peer, pongs included, for this long. */
  uint32_t ws_idle_ms;
  /**
   * The staged close (RFC 9112 section 9.6): reading and discarding after the
   * response, before the connection is closed anyway. The value is this
   * library's; the connection layer does the reading and takes it from here.
   */
  uint32_t linger_ms;
} GHSRV_Timeouts;

/** Default for GHSRV_Timeouts::h1_head_ms: 10 s. */
#define GHSRV_DEFAULT_H1_HEAD_MS 10000u
/** Default for GHSRV_Timeouts::h1_idle_ms: 15 s. */
#define GHSRV_DEFAULT_H1_IDLE_MS 15000u
/** Default for GHSRV_Timeouts::h2_header_block_ms: 10 s. */
#define GHSRV_DEFAULT_H2_HEADER_BLOCK_MS 10000u
/** Default for GHSRV_Timeouts::h2_idle_ms: 120 s. */
#define GHSRV_DEFAULT_H2_IDLE_MS 120000u
/** Default for GHSRV_Timeouts::h2_settings_ack_ms: 10 s. */
#define GHSRV_DEFAULT_H2_SETTINGS_ACK_MS 10000u
/** Default for GHSRV_Timeouts::body_stall_ms and write_stall_ms: 30 s. */
#define GHSRV_DEFAULT_STALL_MS 30000u
/** Default for the two progress floors: 1 KiB per second. */
#define GHSRV_DEFAULT_MIN_BYTES_PER_SECOND 1024u
/** Default for the two progress-floor windows: 10 s. */
#define GHSRV_DEFAULT_RATE_WINDOW_MS 10000u
/** Default for the two progress-floor grace periods: 10 s. */
#define GHSRV_DEFAULT_RATE_GRACE_MS 10000u
/** Default for GHSRV_Timeouts::pha_answer_ms: 10 s. */
#define GHSRV_DEFAULT_PHA_ANSWER_MS 10000u
/** Default for GHSRV_Timeouts::revocation_fetch_ms: 4 s. */
#define GHSRV_DEFAULT_REVOCATION_FETCH_MS 4000u
/** Default for GHSRV_Timeouts::revocation_url_ms: 2 s. */
#define GHSRV_DEFAULT_REVOCATION_URL_MS 2000u
/** Default for GHSRV_Timeouts::ws_close_ms: 5 s. */
#define GHSRV_DEFAULT_WS_CLOSE_MS 5000u
/** Default for GHSRV_Timeouts::ws_ping_interval_ms: 30 s. */
#define GHSRV_DEFAULT_WS_PING_INTERVAL_MS 30000u
/** Default for GHSRV_Timeouts::ws_idle_ms: 120 s. */
#define GHSRV_DEFAULT_WS_IDLE_MS 120000u
/** Default for GHSRV_Timeouts::linger_ms: 2 s. */
#define GHSRV_DEFAULT_LINGER_MS 2000u

/**
 * @brief Set every field of a caller-owned timeouts struct to its default.
 *
 * @param timeouts The struct to fill; NULL is ignored.
 */
GHSRV_API void ghsrv_timeouts_default(GHSRV_Timeouts * timeouts);

/**
 * @brief Say whether a set of timeouts can be used.
 *
 * @param timeouts The timeouts.
 * @return ::GHSRV_OK; ::GHSRV_ERR_INVALID for NULL, for a field that is
 *         zero, for a per-URL revocation timeout above the per-suspension
 *         one, for a WebSocket idle timeout below twice the ping interval, or
 *         for a rate floor whose rate times its window is less than one byte.
 */
GHSRV_API GHSRV_Result ghsrv_timeouts_validate(const GHSRV_Timeouts * timeouts);

/**
 * @brief How many fields ::GHSRV_Timeouts has, for walking them by name.
 */
GHSRV_API size_t ghsrv_timeouts_count(void);

/**
 * @brief The name of a field of ::GHSRV_Timeouts: the member's own name, so that a
 *        configuration file or an environment can set any timeout without a
 *        list of its own that could fall behind the struct.
 *
 * @param index 0 to ::ghsrv_timeouts_count - 1; the order is the struct's.
 * @return The name, static; NULL past the end.
 */
GHSRV_API const char * ghsrv_timeouts_name(size_t index);

/**
 * @brief Read a field by name.
 *
 * @param timeouts The struct.
 * @param name A name ::ghsrv_timeouts_name returns.
 * @param out_value Receives the value.
 * @return ::GHSRV_OK; ::GHSRV_ERR_INVALID for NULL or a name no field has,
 *         and then nothing is written.
 */
GHSRV_API GHSRV_Result ghsrv_timeouts_get(
    const GHSRV_Timeouts * timeouts, const char * name, uint64_t * out_value);

/**
 * @brief Set a field by name. The value is not judged here: the struct is
 *        checked as a whole, by ::ghsrv_timeouts_validate, once every field is
 *        set, since some rules hold between fields.
 *
 * @param timeouts The struct.
 * @param name A name ::ghsrv_timeouts_name returns.
 * @param value The value.
 * @return ::GHSRV_OK; ::GHSRV_ERR_INVALID for NULL or a name no field has;
 *         ::GHSRV_ERR_LIMIT for a value the field cannot hold (nothing is cut
 *         short). Nothing is written unless ::GHSRV_OK.
 */
GHSRV_API GHSRV_Result ghsrv_timeouts_set(
    GHSRV_Timeouts * timeouts, const char * name, uint64_t value);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHSRV_TIMEOUTS_H
