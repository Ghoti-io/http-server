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
 * Whether a ticket's early data is taken.
 */

#include <ghoti.io/http-server/macros.h>

#include "gate.h"

#include <string.h>

/* Only HTTP can be told which of its octets were early: another protocol's
 * handler is given bytes through a callback that may not say (RFC 7301 lets
 * each protocol have its own rules, and none were agreed). */
static int is_http(const unsigned char * alpn, size_t len) {
  static const char * const names[] = {"h2", "http/1.1", "http/1.0"};
  for (size_t i = 0; i < sizeof names / sizeof names[0]; i++) {
    if (alpn != NULL && len == strlen(names[i]) &&
        memcmp(alpn, names[i], len) == 0) {
      return 1;
    }
  }
  return 0;
}

static void count(GCU_Atomic_Size * counter) {
  (void)gcu_atomic_size_fetch_add(counter, 1);
}

int ghsrv_early_gate(void * user, const GTLS_EarlyOffer * offer) {
  const GHSRV_EarlyGate * g = (const GHSRV_EarlyGate *)user;
  if (!is_http(offer->alpn, offer->alpn_len)) {
    return 0;
  }
  // Before the store is asked, so that a refusal records nothing (RFC 8470
  // section 6.3: a loaded server refuses early data whole).
  if (g->pressed(g->user)) {
    count(g->pressure);
    return 0;
  }
  switch (ghsrv_early_store_accept(g->store, offer->ticket_id, offer->now)) {
  case GHSRV_EARLY_STORE_ACCEPTED:
    // The application's check is a further veto, asked only of an offer this
    // server would take: it can refuse one and can never admit one. A ticket
    // it refuses stays recorded, so it is not offered to the check again.
    return g->replay_check == NULL ||
        g->replay_check(g->replay_user, offer) == 1;
  case GHSRV_EARLY_STORE_SEEN:
    count(g->replays);
    break;
  case GHSRV_EARLY_STORE_FULL:
    count(g->full);
    break;
  case GHSRV_EARLY_STORE_STARTUP:
    count(g->startup);
    break;
  case GHSRV_EARLY_STORE_CLOCK:
    count(g->clock);
    break;
  }
  return 0;
}
