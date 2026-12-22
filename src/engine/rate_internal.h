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
 * The rate window and the stall clock a transfer is held to: the arithmetic
 * the HTTP/1.1 engine applies to a request's content and to what it writes,
 * and the WebSocket engine applies to a frame being received and to what it
 * writes. One implementation, so the two cannot differ.
 *
 * A transfer is judged by two rules at once. It must make progress at least
 * every stall interval, and over each window of a given length, after a grace
 * period, it must move at least a floor of octets: a window that ends below
 * the floor fails the transfer. Nothing here reads a clock; the caller says
 * what time it is.
 */

#ifndef GHOTI_IO_GHSRV_SRC_ENGINE_RATE_INTERNAL_H
#define GHOTI_IO_GHSRV_SRC_ENGINE_RATE_INTERNAL_H

#include <ghoti.io/http-server/macros.h>

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** One transfer's clocks. */
typedef struct GHSRV_Rate {
  uint64_t last;       ///< The last progress, or the transfer's start.
  uint64_t grace_end;  ///< When the rate floor starts to apply.
  uint64_t win_start;  ///< The current window's start.
  uint64_t win_bytes;  ///< Octets moved in the current window.
  int failed;          ///< A window ended below the floor.
} GHSRV_Rate;

/** @brief @p a + @p b, saturating at UINT64_MAX. */
uint64_t ghsrv_rate_add_sat(uint64_t a, uint64_t b);

/**
 * @brief Start a transfer at @p now: progress counts from now, the floor
 *        applies after @p grace_ms, and the first window opens then.
 */
void ghsrv_rate_start(GHSRV_Rate * r, uint64_t now, uint32_t grace_ms);

/**
 * @brief Start the clocks again from @p now, keeping the grace period given
 *        at the start: the transfer was waiting for someone else, and a
 *        window begun before is not the peer's.
 */
void ghsrv_rate_restart(GHSRV_Rate * r, uint64_t now);

/** @brief Give a grace period of @p grace_ms from @p now, touching nothing else. */
void ghsrv_rate_set_grace(GHSRV_Rate * r, uint64_t now, uint32_t grace_ms);

/**
 * @brief Begin a window with nothing moved in it, at @p now or when the grace
 *        ends, whichever is later, and count progress from @p now.
 */
void ghsrv_rate_open_window(GHSRV_Rate * r, uint64_t now);

/**
 * @brief End every window that has run its length by @p now, each judged by
 *        the octets counted in it alone, the first below @p min_bytes_per_second
 *        failing the transfer.
 */
void ghsrv_rate_roll(GHSRV_Rate * r, uint64_t now, uint32_t window_ms,
    uint32_t min_bytes_per_second);

/** @brief @p n octets moved at @p now: progress, and counted if the window is open. */
void ghsrv_rate_progress(GHSRV_Rate * r, uint64_t now, uint64_t n);

/** @brief The time the stall interval of @p stall_ms runs out. */
uint64_t ghsrv_rate_stall_at(const GHSRV_Rate * r, uint32_t stall_ms);

/** @brief The time the current window of @p window_ms ends. */
uint64_t ghsrv_rate_window_end(const GHSRV_Rate * r, uint32_t window_ms);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHSRV_SRC_ENGINE_RATE_INTERNAL_H
