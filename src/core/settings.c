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

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/** The window a connection starts with (RFC 9113 section 6.9.2). */
#define H2_INITIAL_WINDOW 65535u

// Every field of each struct, once, with its position and its default. The
// defaults and the zero checks are generated from these lists, and the
// assertions below tie each list to its struct: each field must sit at the
// position given (so a field listed twice is caught at its second position),
// and the list must be as long as the struct (so a field missing is caught,
// even when another is listed twice in its place). A field added to a struct
// and not here, or here and not in the struct, fails to compile.
#define GHSRV_LIMITS_FIELDS(X)                                               \
  X(0, body_max_bytes, GHSRV_DEFAULT_BODY_MAX_BYTES)                         \
  X(1, h2_max_dispatched_streams, GHSRV_DEFAULT_H2_MAX_DISPATCHED_STREAMS)   \
  X(2, ws_max_message_bytes, GHSRV_DEFAULT_WS_MAX_MESSAGE_BYTES)             \
  X(3, ws_max_frame_payload, GHSRV_DEFAULT_WS_MAX_FRAME_PAYLOAD)             \
  X(4, ws_max_upgrade_body_bytes, GHSRV_DEFAULT_WS_MAX_UPGRADE_BODY_BYTES)   \
  X(5, h2_max_stream_buffered_bytes,                                         \
      GHSRV_DEFAULT_H2_MAX_STREAM_BUFFERED_BYTES)                            \
  X(6, h2_max_connection_buffered_bytes,                                     \
      GHSRV_DEFAULT_H2_MAX_CONNECTION_BUFFERED_BYTES)                        \
  X(7, pha_max_buffered_bytes, GHSRV_DEFAULT_PHA_MAX_BUFFERED_BYTES)         \
  X(8, linger_max_discard_bytes, GHSRV_DEFAULT_LINGER_MAX_DISCARD_BYTES)     \
  X(9, revocation_max_bytes_in_flight,                                       \
      GHSRV_DEFAULT_REVOCATION_MAX_BYTES_IN_FLIGHT)                          \
  X(10, revocation_max_crl_bytes, GHSRV_DEFAULT_REVOCATION_MAX_CRL_BYTES)    \
  X(11, revocation_max_fetches_per_loop,                                     \
      GHSRV_DEFAULT_REVOCATION_MAX_FETCHES_PER_LOOP)                         \
  X(12, h1_max_unread_body_bytes, GHSRV_DEFAULT_H1_MAX_UNREAD_BODY_BYTES)    \
  X(13, h1_max_drain_bytes, GHSRV_DEFAULT_H1_MAX_DRAIN_BYTES)                \
  X(14, output_max_bytes, GHSRV_DEFAULT_OUTPUT_MAX_BYTES)                    \
  X(15, ws_stream_chunk_bytes, GHSRV_DEFAULT_WS_STREAM_CHUNK_BYTES)          \
  X(16, ws_max_fragments, GHSRV_DEFAULT_WS_MAX_FRAGMENTS)                    \
  X(17, ws_max_control_per_interval,                                         \
      GHSRV_DEFAULT_WS_MAX_CONTROL_PER_INTERVAL)                             \
  X(18, ws_max_expansion_ratio, GHSRV_DEFAULT_WS_MAX_EXPANSION_RATIO)        \
  X(19, revocation_max_response_head_bytes,                                  \
      GHSRV_DEFAULT_REVOCATION_MAX_RESPONSE_HEAD_BYTES)                      \
  X(20, early_store_max_entries, GHSRV_DEFAULT_EARLY_STORE_MAX_ENTRIES)

#define GHSRV_TIMEOUTS_FIELDS(X)                                             \
  X(0, h1_head_ms, GHSRV_DEFAULT_H1_HEAD_MS)                                 \
  X(1, h1_idle_ms, GHSRV_DEFAULT_H1_IDLE_MS)                                 \
  X(2, h2_header_block_ms, GHSRV_DEFAULT_H2_HEADER_BLOCK_MS)                 \
  X(3, h2_idle_ms, GHSRV_DEFAULT_H2_IDLE_MS)                                 \
  X(4, h2_settings_ack_ms, GHSRV_DEFAULT_H2_SETTINGS_ACK_MS)                 \
  X(5, body_stall_ms, GHSRV_DEFAULT_STALL_MS)                                \
  X(6, body_min_bytes_per_second, GHSRV_DEFAULT_MIN_BYTES_PER_SECOND)        \
  X(7, body_rate_window_ms, GHSRV_DEFAULT_RATE_WINDOW_MS)                    \
  X(8, body_rate_grace_ms, GHSRV_DEFAULT_RATE_GRACE_MS)                      \
  X(9, write_stall_ms, GHSRV_DEFAULT_STALL_MS)                               \
  X(10, write_min_bytes_per_second, GHSRV_DEFAULT_MIN_BYTES_PER_SECOND)      \
  X(11, write_rate_window_ms, GHSRV_DEFAULT_RATE_WINDOW_MS)                  \
  X(12, write_rate_grace_ms, GHSRV_DEFAULT_RATE_GRACE_MS)                    \
  X(13, pha_answer_ms, GHSRV_DEFAULT_PHA_ANSWER_MS)                          \
  X(14, revocation_fetch_ms, GHSRV_DEFAULT_REVOCATION_FETCH_MS)              \
  X(15, revocation_url_ms, GHSRV_DEFAULT_REVOCATION_URL_MS)                  \
  X(16, ws_close_ms, GHSRV_DEFAULT_WS_CLOSE_MS)                              \
  X(17, ws_ping_interval_ms, GHSRV_DEFAULT_WS_PING_INTERVAL_MS)              \
  X(18, ws_idle_ms, GHSRV_DEFAULT_WS_IDLE_MS)                                \
  X(19, linger_ms, GHSRV_DEFAULT_LINGER_MS)

#define GHSRV_COUNT_FIELD(i, field, value) +1

#define GHSRV_LIMITS_AT(i, field, value)                                     \
  _Static_assert(offsetof(GHSRV_Limits, field) == (i) * sizeof(size_t),      \
      "GHSRV_LIMITS_FIELDS: " #field " is not field " #i " of GHSRV_Limits");
GHSRV_LIMITS_FIELDS(GHSRV_LIMITS_AT)
_Static_assert(sizeof(GHSRV_Limits) ==
        (0 GHSRV_LIMITS_FIELDS(GHSRV_COUNT_FIELD)) * sizeof(size_t),
    "GHSRV_LIMITS_FIELDS does not list every field of GHSRV_Limits");

#define GHSRV_TIMEOUTS_AT(i, field, value)                                   \
  _Static_assert(offsetof(GHSRV_Timeouts, field) == (i) * sizeof(uint32_t),  \
      "GHSRV_TIMEOUTS_FIELDS: " #field " is not field " #i                   \
      " of GHSRV_Timeouts");
GHSRV_TIMEOUTS_FIELDS(GHSRV_TIMEOUTS_AT)
_Static_assert(sizeof(GHSRV_Timeouts) ==
        (0 GHSRV_TIMEOUTS_FIELDS(GHSRV_COUNT_FIELD)) * sizeof(uint32_t),
    "GHSRV_TIMEOUTS_FIELDS does not list every field of GHSRV_Timeouts");

// The same lists again, as names and places, for the calls that take a field
// by name: a field cannot be settable by name and missing from the struct, or
// the other way about.
typedef struct Named {
  const char * name;
  size_t offset;
} Named;

static const Named limit_names[] = {
#define GHSRV_NAME_LIMIT(i, field, value)                                    \
  {#field, offsetof(GHSRV_Limits, field)},
    GHSRV_LIMITS_FIELDS(GHSRV_NAME_LIMIT)
#undef GHSRV_NAME_LIMIT
};

static const Named timeout_names[] = {
#define GHSRV_NAME_TIMEOUT(i, field, value)                                  \
  {#field, offsetof(GHSRV_Timeouts, field)},
    GHSRV_TIMEOUTS_FIELDS(GHSRV_NAME_TIMEOUT)
#undef GHSRV_NAME_TIMEOUT
};

#define COUNT_OF(a) (sizeof(a) / sizeof((a)[0]))

static const Named * find(
    const Named * names, size_t count, const char * name) {
  for (size_t i = 0; i < count; i++) {
    if (strcmp(names[i].name, name) == 0) {
      return &names[i];
    }
  }
  return NULL;
}

size_t ghsrv_limits_count(void) {
  return COUNT_OF(limit_names);
}

const char * ghsrv_limits_name(size_t index) {
  return index < COUNT_OF(limit_names) ? limit_names[index].name : NULL;
}

GHSRV_Result ghsrv_limits_get(
    const GHSRV_Limits * limits, const char * name, uint64_t * out_value) {
  if (limits == NULL || name == NULL || out_value == NULL) {
    return GHSRV_ERR_INVALID;
  }
  const Named * n = find(limit_names, COUNT_OF(limit_names), name);
  if (n == NULL) {
    return GHSRV_ERR_INVALID;
  }
  size_t value;
  memcpy(&value, (const char *)limits + n->offset, sizeof value);
  *out_value = value;
  return GHSRV_OK;
}

GHSRV_Result ghsrv_limits_set(
    GHSRV_Limits * limits, const char * name, uint64_t value) {
  if (limits == NULL || name == NULL) {
    return GHSRV_ERR_INVALID;
  }
  const Named * n = find(limit_names, COUNT_OF(limit_names), name);
  if (n == NULL) {
    return GHSRV_ERR_INVALID;
  }
  const size_t field = (size_t)value;
  if ((uint64_t)field != value) {
    return GHSRV_ERR_LIMIT;
  }
  memcpy((char *)limits + n->offset, &field, sizeof field);
  return GHSRV_OK;
}

size_t ghsrv_timeouts_count(void) {
  return COUNT_OF(timeout_names);
}

const char * ghsrv_timeouts_name(size_t index) {
  return index < COUNT_OF(timeout_names) ? timeout_names[index].name : NULL;
}

GHSRV_Result ghsrv_timeouts_get(const GHSRV_Timeouts * timeouts,
    const char * name, uint64_t * out_value) {
  if (timeouts == NULL || name == NULL || out_value == NULL) {
    return GHSRV_ERR_INVALID;
  }
  const Named * n = find(timeout_names, COUNT_OF(timeout_names), name);
  if (n == NULL) {
    return GHSRV_ERR_INVALID;
  }
  uint32_t value;
  memcpy(&value, (const char *)timeouts + n->offset, sizeof value);
  *out_value = value;
  return GHSRV_OK;
}

GHSRV_Result ghsrv_timeouts_set(
    GHSRV_Timeouts * timeouts, const char * name, uint64_t value) {
  if (timeouts == NULL || name == NULL) {
    return GHSRV_ERR_INVALID;
  }
  const Named * n = find(timeout_names, COUNT_OF(timeout_names), name);
  if (n == NULL) {
    return GHSRV_ERR_INVALID;
  }
  if (value > UINT32_MAX) {
    return GHSRV_ERR_LIMIT;
  }
  const uint32_t field = (uint32_t)value;
  memcpy((char *)timeouts + n->offset, &field, sizeof field);
  return GHSRV_OK;
}

void ghsrv_limits_default(GHSRV_Limits * limits) {
  if (limits == NULL) {
    return;
  }
#define GHSRV_SET_DEFAULT(i, field, value) limits->field = (value);
  GHSRV_LIMITS_FIELDS(GHSRV_SET_DEFAULT)
#undef GHSRV_SET_DEFAULT
}

GHSRV_Result ghsrv_limits_validate(const GHSRV_Limits * limits) {
  if (limits == NULL) {
    return GHSRV_ERR_INVALID;
  }
#define GHSRV_REFUSE_ZERO(i, field, value)                                   \
  if (limits->field == 0) {                                                  \
    return GHSRV_ERR_INVALID;                                                \
  }
  GHSRV_LIMITS_FIELDS(GHSRV_REFUSE_ZERO)
#undef GHSRV_REFUSE_ZERO
  // A stream identifier is 31 bits, and the number is advertised as
  // SETTINGS_MAX_CONCURRENT_STREAMS.
  if (limits->h2_max_dispatched_streams > INT32_MAX) {
    return GHSRV_ERR_INVALID;
  }
  // One stream's unread content has to fit in the connection's, and the peer
  // may send the initial connection window before anything can say otherwise.
  if (limits->h2_max_connection_buffered_bytes <
          limits->h2_max_stream_buffered_bytes ||
      limits->h2_max_connection_buffered_bytes < H2_INITIAL_WINDOW) {
    return GHSRV_ERR_INVALID;
  }
  // The WebSocket codec refuses a frame cap above the message cap, and an
  // unfragmented message is one frame, so the larger frame cap could never be
  // reached anyway.
  if (limits->ws_max_frame_payload > limits->ws_max_message_bytes) {
    return GHSRV_ERR_INVALID;
  }
  // The engine hands the codec the fragment and control caps as 32-bit
  // counts; a part of text has to hold a code point, and no part is larger
  // than the frame it is cut from.
  if (limits->ws_max_fragments > UINT32_MAX ||
      limits->ws_max_control_per_interval > UINT32_MAX) {
    return GHSRV_ERR_INVALID;
  }
  // A deployment that never streams a message is not made to know the chunk;
  // one that does gets a part of at most the frame it is cut from, which is
  // the engine's to decide (the chunk is not required to be below the cap).
  if (limits->ws_stream_chunk_bytes < GHSRV_WS_STREAM_CHUNK_MIN) {
    return GHSRV_ERR_INVALID;
  }
  // The engine adds a frame and a margin to the output bound; a bound so near
  // the top of size_t that the sum would wrap is not a bound.
  if (limits->output_max_bytes > SIZE_MAX / 4) {
    return GHSRV_ERR_INVALID;
  }
  // A CRL larger than everything the server lets be in flight could never be
  // held, so a fetch of one would always fail: say so now instead.
  if (limits->revocation_max_crl_bytes >
      limits->revocation_max_bytes_in_flight) {
    return GHSRV_ERR_INVALID;
  }
  // The head of a responder's response: room for a status line and a few
  // fields, and no more than a parser should be asked to hold for a peer
  // the certificate chose.
  if (limits->revocation_max_response_head_bytes < GHSRV_REVOCATION_HEAD_MIN ||
      limits->revocation_max_response_head_bytes > GHSRV_REVOCATION_HEAD_MAX) {
    return GHSRV_ERR_INVALID;
  }
  // The store's table is sized from this, so the bound also keeps that
  // size from wrapping.
  if (limits->early_store_max_entries > GHSRV_EARLY_STORE_MAX) {
    return GHSRV_ERR_INVALID;
  }
  return GHSRV_OK;
}

void ghsrv_timeouts_default(GHSRV_Timeouts * timeouts) {
  if (timeouts == NULL) {
    return;
  }
#define GHSRV_SET_DEFAULT(i, field, value) timeouts->field = (value);
  GHSRV_TIMEOUTS_FIELDS(GHSRV_SET_DEFAULT)
#undef GHSRV_SET_DEFAULT
}

// A floor of `rate` bytes a second over `window_ms` asks for rate * window /
// 1000 bytes in each window. Below one byte it could never fire. The product
// is taken in 64 bits, where two 32-bit factors cannot overflow.
static int floor_is_reachable(uint32_t rate, uint32_t window_ms) {
  return (uint64_t)rate * window_ms >= 1000u;
}

GHSRV_Result ghsrv_timeouts_validate(const GHSRV_Timeouts * timeouts) {
  if (timeouts == NULL) {
    return GHSRV_ERR_INVALID;
  }
#define GHSRV_REFUSE_ZERO(i, field, value)                                   \
  if (timeouts->field == 0) {                                                \
    return GHSRV_ERR_INVALID;                                                \
  }
  GHSRV_TIMEOUTS_FIELDS(GHSRV_REFUSE_ZERO)
#undef GHSRV_REFUSE_ZERO
  // One URL's fetch has to fit in the suspension's, or the per-URL bound
  // would never be the one that fires.
  if (timeouts->revocation_url_ms > timeouts->revocation_fetch_ms) {
    return GHSRV_ERR_INVALID;
  }
  // The idle timeout counts frames from the peer, pongs included. With at
  // least two pings in every idle period, a live peer always has a whole
  // interval to answer one before the idle timeout can fire. In 64 bits, so
  // that twice a 32-bit interval cannot wrap.
  if ((uint64_t)timeouts->ws_idle_ms <
      2u * (uint64_t)timeouts->ws_ping_interval_ms) {
    return GHSRV_ERR_INVALID;
  }
  if (!floor_is_reachable(timeouts->body_min_bytes_per_second,
          timeouts->body_rate_window_ms) ||
      !floor_is_reachable(timeouts->write_min_bytes_per_second,
          timeouts->write_rate_window_ms)) {
    return GHSRV_ERR_INVALID;
  }
  return GHSRV_OK;
}
