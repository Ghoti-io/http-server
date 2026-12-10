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
 * The defaults of the limits and the timeouts, and the rules a set of each
 * must meet.
 */

#include <ghoti.io/http-server/macros.h>

#include <ghoti.io/http-server/limits.h>
#include <ghoti.io/http-server/timeouts.h>

void ghsrv_limits_default(GHSRV_Limits * limits) {
  if (limits == NULL) {
    return;
  }
  limits->ws_max_message_bytes = GHSRV_DEFAULT_WS_MAX_MESSAGE_BYTES;
  limits->ws_max_frame_payload = GHSRV_DEFAULT_WS_MAX_FRAME_PAYLOAD;
  limits->h2_max_stream_buffered_bytes =
      GHSRV_DEFAULT_H2_MAX_STREAM_BUFFERED_BYTES;
  limits->pha_max_buffered_bytes = GHSRV_DEFAULT_PHA_MAX_BUFFERED_BYTES;
  limits->linger_max_discard_bytes = GHSRV_DEFAULT_LINGER_MAX_DISCARD_BYTES;
  limits->revocation_max_bytes_in_flight =
      GHSRV_DEFAULT_REVOCATION_MAX_BYTES_IN_FLIGHT;
  limits->revocation_max_crl_bytes = GHSRV_DEFAULT_REVOCATION_MAX_CRL_BYTES;
  limits->revocation_max_fetches_per_loop =
      GHSRV_DEFAULT_REVOCATION_MAX_FETCHES_PER_LOOP;
}

GHSRV_Result ghsrv_limits_validate(const GHSRV_Limits * limits) {
  if (limits == NULL) {
    return GHSRV_ERR_INVALID;
  }
  const size_t every[] = {
      limits->ws_max_message_bytes,
      limits->ws_max_frame_payload,
      limits->h2_max_stream_buffered_bytes,
      limits->pha_max_buffered_bytes,
      limits->linger_max_discard_bytes,
      limits->revocation_max_bytes_in_flight,
      limits->revocation_max_crl_bytes,
      limits->revocation_max_fetches_per_loop,
  };
  // Every field is listed once, so a field added to the struct and not here
  // fails to compile rather than going unchecked.
  _Static_assert(sizeof every == sizeof *limits,
      "ghsrv_limits_validate does not check every field");
  for (size_t i = 0; i < sizeof every / sizeof every[0]; i++) {
    if (every[i] == 0) {
      return GHSRV_ERR_INVALID;
    }
  }
  // The WebSocket codec refuses a frame cap above the message cap, and an
  // unfragmented message is one frame, so the larger frame cap could never be
  // reached anyway.
  if (limits->ws_max_frame_payload > limits->ws_max_message_bytes) {
    return GHSRV_ERR_INVALID;
  }
  // A CRL larger than everything the server lets be in flight could never be
  // held, so a fetch of one would always fail: say so now instead.
  if (limits->revocation_max_crl_bytes >
      limits->revocation_max_bytes_in_flight) {
    return GHSRV_ERR_INVALID;
  }
  return GHSRV_OK;
}

void ghsrv_timeouts_default(GHSRV_Timeouts * timeouts) {
  if (timeouts == NULL) {
    return;
  }
  timeouts->h1_head_ms = GHSRV_DEFAULT_H1_HEAD_MS;
  timeouts->h1_idle_ms = GHSRV_DEFAULT_H1_IDLE_MS;
  timeouts->h2_header_block_ms = GHSRV_DEFAULT_H2_HEADER_BLOCK_MS;
  timeouts->h2_stream_head_ms = GHSRV_DEFAULT_H2_STREAM_HEAD_MS;
  timeouts->h2_idle_ms = GHSRV_DEFAULT_H2_IDLE_MS;
  timeouts->h2_settings_ack_ms = GHSRV_DEFAULT_H2_SETTINGS_ACK_MS;
  timeouts->body_stall_ms = GHSRV_DEFAULT_STALL_MS;
  timeouts->body_min_bytes_per_second = GHSRV_DEFAULT_MIN_BYTES_PER_SECOND;
  timeouts->body_rate_window_ms = GHSRV_DEFAULT_RATE_WINDOW_MS;
  timeouts->body_rate_grace_ms = GHSRV_DEFAULT_RATE_GRACE_MS;
  timeouts->write_stall_ms = GHSRV_DEFAULT_STALL_MS;
  timeouts->write_min_bytes_per_second = GHSRV_DEFAULT_MIN_BYTES_PER_SECOND;
  timeouts->write_rate_window_ms = GHSRV_DEFAULT_RATE_WINDOW_MS;
  timeouts->write_rate_grace_ms = GHSRV_DEFAULT_RATE_GRACE_MS;
  timeouts->pha_answer_ms = GHSRV_DEFAULT_PHA_ANSWER_MS;
  timeouts->revocation_fetch_ms = GHSRV_DEFAULT_REVOCATION_FETCH_MS;
  timeouts->revocation_url_ms = GHSRV_DEFAULT_REVOCATION_URL_MS;
  timeouts->ws_close_ms = GHSRV_DEFAULT_WS_CLOSE_MS;
  timeouts->ws_ping_interval_ms = GHSRV_DEFAULT_WS_PING_INTERVAL_MS;
  timeouts->ws_idle_ms = GHSRV_DEFAULT_WS_IDLE_MS;
  timeouts->linger_ms = GHSRV_DEFAULT_LINGER_MS;
}

GHSRV_Result ghsrv_timeouts_validate(const GHSRV_Timeouts * timeouts) {
  if (timeouts == NULL) {
    return GHSRV_ERR_INVALID;
  }
  const uint32_t every[] = {
      timeouts->h1_head_ms,
      timeouts->h1_idle_ms,
      timeouts->h2_header_block_ms,
      timeouts->h2_stream_head_ms,
      timeouts->h2_idle_ms,
      timeouts->h2_settings_ack_ms,
      timeouts->body_stall_ms,
      timeouts->body_min_bytes_per_second,
      timeouts->body_rate_window_ms,
      timeouts->body_rate_grace_ms,
      timeouts->write_stall_ms,
      timeouts->write_min_bytes_per_second,
      timeouts->write_rate_window_ms,
      timeouts->write_rate_grace_ms,
      timeouts->pha_answer_ms,
      timeouts->revocation_fetch_ms,
      timeouts->revocation_url_ms,
      timeouts->ws_close_ms,
      timeouts->ws_ping_interval_ms,
      timeouts->ws_idle_ms,
      timeouts->linger_ms,
  };
  // Every field is listed once, so a field added to the struct and not here
  // fails to compile rather than going unchecked.
  _Static_assert(sizeof every == sizeof *timeouts,
      "ghsrv_timeouts_validate does not check every field");
  for (size_t i = 0; i < sizeof every / sizeof every[0]; i++) {
    if (every[i] == 0) {
      return GHSRV_ERR_INVALID;
    }
  }
  // One URL's fetch has to fit in the suspension's, or the per-URL bound
  // would never be the one that fires.
  if (timeouts->revocation_url_ms > timeouts->revocation_fetch_ms) {
    return GHSRV_ERR_INVALID;
  }
  // A live peer answers a ping with a pong, and a pong is a frame, so a ping
  // sent before the idle timeout keeps a live connection open; at or past it
  // the connection is closed first.
  if (timeouts->ws_ping_interval_ms >= timeouts->ws_idle_ms) {
    return GHSRV_ERR_INVALID;
  }
  return GHSRV_OK;
}
