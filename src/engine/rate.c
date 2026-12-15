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
 * The rate window and the stall clock; see rate_internal.h.
 */

#include <ghoti.io/http-server/macros.h>

#include "rate_internal.h"

uint64_t ghsrv_rate_add_sat(uint64_t a, uint64_t b) {
  return a > UINT64_MAX - b ? UINT64_MAX : a + b;
}

void ghsrv_rate_start(GHSRV_Rate * r, uint64_t now, uint32_t grace_ms) {
  r->last = now;
  r->grace_end = ghsrv_rate_add_sat(now, grace_ms);
  r->win_start = r->grace_end;
  r->win_bytes = 0;
  r->failed = 0;
}

void ghsrv_rate_restart(GHSRV_Rate * r, uint64_t now) {
  r->last = now;
  r->win_start = now > r->grace_end ? now : r->grace_end;
  r->win_bytes = 0;
  r->failed = 0;
}

void ghsrv_rate_set_grace(GHSRV_Rate * r, uint64_t now, uint32_t grace_ms) {
  r->grace_end = ghsrv_rate_add_sat(now, grace_ms);
}

void ghsrv_rate_open_window(GHSRV_Rate * r, uint64_t now) {
  r->last = now;
  r->win_start = now > r->grace_end ? now : r->grace_end;
  r->win_bytes = 0;
}

void ghsrv_rate_roll(GHSRV_Rate * r, uint64_t now, uint32_t window_ms,
    uint32_t min_bytes_per_second) {
  while (now >= ghsrv_rate_add_sat(r->win_start, window_ms)) {
    if (r->win_bytes * 1000u < (uint64_t)min_bytes_per_second * window_ms) {
      r->failed = 1;
      break;
    }
    r->win_start += window_ms;
    r->win_bytes = 0;
  }
}

void ghsrv_rate_progress(GHSRV_Rate * r, uint64_t now, uint64_t n) {
  r->last = now;
  if (now >= r->win_start) {
    r->win_bytes += n;
  }
}

uint64_t ghsrv_rate_stall_at(const GHSRV_Rate * r, uint32_t stall_ms) {
  return ghsrv_rate_add_sat(r->last, stall_ms);
}

uint64_t ghsrv_rate_window_end(const GHSRV_Rate * r, uint32_t window_ms) {
  return ghsrv_rate_add_sat(r->win_start, window_ms);
}
