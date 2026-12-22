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
 * The server's counts (see counts_internal.h), and their names.
 */

#include <ghoti.io/http-server/macros.h>

#include "counts_internal.h"

#include <stddef.h>
#include <string.h>

void ghsrv_counts_add(uint64_t * slot, uint64_t n) {
  if (slot != NULL && n > 0) {
    (void)gcu_atomic_fetch_add_u64(slot, n);
  }
}

// ---- From a session to its server --------------------------------------------

static void fold(uint64_t * shared, const uint64_t * now,
    const uint64_t * folded, size_t count) {
  for (size_t i = 0; i < count; i++) {
    if (now[i] != folded[i]) {
      (void)gcu_atomic_fetch_add_u64(&shared[i], now[i] - folded[i]);
    }
  }
}

#define FOLD(shared, member)                                                   \
  fold(counts->shared, now->member, folded->member,                            \
      sizeof counts->shared / sizeof counts->shared[0]);                       \
  _Static_assert(sizeof counts->shared == sizeof now->member,                  \
      "a count and what is added to it are the same array")

void ghsrv_counts_fold(GHSRV_ServerCounts * counts,
    GCU_Atomic_Size * internal_errors, const GHSRV_SessionStats * now,
    GHSRV_SessionStats * folded) {
  FOLD(refusals, engine.refusals);
  FOLD(responses, engine.responses);
  FOLD(timeouts, engine.timeouts);
  FOLD(h2_resets_sent, engine.h2_resets_sent);
  FOLD(h2_resets_received, engine.h2_resets_received);
  FOLD(h2_goaways_sent, engine.h2_goaways_sent);
  FOLD(h2_goaways_received, engine.h2_goaways_received);
  FOLD(requests_ended, requests_ended);
  FOLD(websockets_ended, ws_ended);
  ghsrv_counts_add(&counts->requests_dispatched,
      now->requests_dispatched - folded->requests_dispatched);
  if (internal_errors != NULL &&
      now->engine.internal_errors != folded->engine.internal_errors) {
    (void)gcu_atomic_size_fetch_add(internal_errors,
        (size_t)(now->engine.internal_errors - folded->engine.internal_errors));
  }
  *folded = *now;
}

// ---- Reading ------------------------------------------------------------------

void ghsrv_counts_read(
    const GHSRV_ServerCounts * counts, GHSRV_ServerCounts * out) {
  // Every member is a count of 64 bits, or an array of them.
  _Static_assert(sizeof *counts % sizeof(uint64_t) == 0,
      "a member that is not a 64-bit count");
  const char * from = (const char *)counts;
  char * to = (char *)out;
  for (size_t at = 0; at < sizeof *counts; at += sizeof(uint64_t)) {
    const uint64_t n =
        gcu_atomic_load_relaxed_u64((const uint64_t *)(const void *)(from + at));
    memcpy(to + at, &n, sizeof n);
  }
}

// ---- Names --------------------------------------------------------------------

typedef struct Named {
  size_t offset; ///< In ::GHSRV_ServerStats.
  const char * name;
  GHSRV_StatKind kind;
} Named;

static const Named kNamed[] = {
#define STAT(member, name, kind)                                               \
  {offsetof(GHSRV_ServerStats, member), name, GHSRV_STAT_##kind},
#include "counters.def"
#undef STAT
};

void ghsrv_counts_visit(
    const GHSRV_ServerStats * stats, GHSRV_StatFn fn, void * user) {
  for (size_t i = 0; i < sizeof kNamed / sizeof kNamed[0]; i++) {
    uint64_t value = 0;
    memcpy(&value, (const char *)stats + kNamed[i].offset, sizeof value);
    fn(user, kNamed[i].name, value, kNamed[i].kind);
  }
}
