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
 * The TLS handshake timeout is not here: it is the connection layer's. The
 * drain deadline is not either: it is given to each stop.
 */
typedef struct GHSRV_Timeouts {
  /** HTTP/1.1: the first byte of a request to the end of its head. */
  uint32_t h1_head_ms;
  /** HTTP/1.1: between the end of one response and the next request. */
  uint32_t h1_idle_ms;
  /** HTTP/2: a HEADERS frame to the end of its CONTINUATION frames. */
  uint32_t h2_header_block_ms;
  /** HTTP/2: a stream's opening to the end of its request head. */
  uint32_t h2_stream_head_ms;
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
  /** Response writing: no byte taken by the peer for this long. */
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
  /** Revocation: one suspended handshake's fetches, all URLs together. */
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
   * WebSocket: the interval between the server's pings. Below
   * ::GHSRV_Timeouts::ws_idle_ms, which ::ghsrv_timeouts_validate checks, so
   * a live peer's pong arrives before the idle timeout fires.
   */
  uint32_t ws_ping_interval_ms;
  /** WebSocket: no frame from the peer, pongs included, for this long. */
  uint32_t ws_idle_ms;
  /**
   * The staged close: reading and discarding after the response, before the
   * connection is closed anyway.
   */
  uint32_t linger_ms;
} GHSRV_Timeouts;

/** Default for GHSRV_Timeouts::h1_head_ms: 10 s. */
#define GHSRV_DEFAULT_H1_HEAD_MS 10000u
/** Default for GHSRV_Timeouts::h1_idle_ms: 15 s. */
#define GHSRV_DEFAULT_H1_IDLE_MS 15000u
/** Default for GHSRV_Timeouts::h2_header_block_ms: 10 s. */
#define GHSRV_DEFAULT_H2_HEADER_BLOCK_MS 10000u
/** Default for GHSRV_Timeouts::h2_stream_head_ms: 10 s. */
#define GHSRV_DEFAULT_H2_STREAM_HEAD_MS 10000u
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
 *         one, or for a WebSocket ping interval not below the idle timeout.
 */
GHSRV_API GHSRV_Result ghsrv_timeouts_validate(const GHSRV_Timeouts * timeouts);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHSRV_TIMEOUTS_H
