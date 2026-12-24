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
 * What an engine counts, held to what it reports, for the engine harnesses:
 *
 * - no count falls;
 * - a refusal is counted at least once for each request the engine told of or
 *   canceled as refused, by its own cause, and in all no more often than
 *   there were requests to refuse;
 * - a cancel says what it was, a timeout one that was counted;
 * - a connection's cause, once it is not an orderly one, does not change, and
 *   a timeout or a refusal it names was counted.
 */

#ifndef GHOTI_IO_GHSRV_TEST_FUZZ_COUNTS_H
#define GHOTI_IO_GHSRV_TEST_FUZZ_COUNTS_H

#include <ghoti.io/http-server/http-server.h>

#include "../../src/engine/engine_internal.h"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace fuzz_counts {

[[noreturn]] inline void Broken(const char * what) {
  std::fprintf(stderr, "invariant: %s\n", what);
  std::abort();
}

struct Tally {
  uint64_t told[GHSRV_REFUSAL_COUNT] = {};     // Refused and never reported.
  uint64_t canceled[GHSRV_REFUSAL_COUNT] = {}; // Refused after that.
  uint64_t unreported = 0;
  uint64_t heads = 0;
  GHSRV_EngineStats before{};
  GHSRV_EngineEnd end{};

  void Watch(GHSRV_Engine * e) {
    ghsrv_engine_set_refused(
        e,
        [](void * user, const GHSRV_RefusedRequest * r) {
          Tally * t = static_cast<Tally *>(user);
          if ((r->cause != 0) == (r->timeout != 0) ||
              r->cause >= GHSRV_REFUSAL_COUNT) {
            Broken("a request refused for no one reason");
          }
          t->told[r->cause] += r->cause != 0;
          t->unreported++;
        },
        this);
  }

  static bool Orderly(GHSRV_ConnectionCause c) {
    return c == GHSRV_CONNECTION_NONE || c == GHSRV_CONNECTION_PEER_CLOSED ||
        c == GHSRV_CONNECTION_GOAWAY_RECEIVED || c == GHSRV_CONNECTION_DRAIN;
  }

  void Event(GHSRV_Engine * e, const GHSRV_EngineEvent & ev) {
    if (ev.type == GHSRV_ENGINE_EVENT_HEAD) {
      heads++;
    }
    if ((ev.type == GHSRV_ENGINE_EVENT_CANCELLED) !=
        (ev.cause != GHSRV_CANCEL_NONE)) {
      Broken("a cancel without its cause, or a cause without a cancel");
    }
    if (ev.type != GHSRV_ENGINE_EVENT_CANCELLED) {
      return;
    }
    if (ev.refusal != 0) {
      canceled[ev.refusal]++;
    }
    GHSRV_EngineStats now;
    ghsrv_engine_stats(e, &now);
    if (ev.cause == GHSRV_CANCEL_TIMEOUT &&
        (ev.timeout == 0 || now.timeouts[ev.timeout] == 0)) {
      Broken("a cancel for a timeout that was not counted");
    }
  }

  void Check(GHSRV_Engine * e) {
    GHSRV_EngineStats now;
    ghsrv_engine_stats(e, &now);
    // Every member after the size is a count of 64 bits.
    static_assert((sizeof now - offsetof(GHSRV_EngineStats, refusals)) %
            sizeof(uint64_t) == 0);
    const size_t n = (sizeof now - offsetof(GHSRV_EngineStats, refusals)) /
        sizeof(uint64_t);
    for (size_t i = 0; i < n; i++) {
      uint64_t a = 0;
      uint64_t b = 0;
      const size_t at = offsetof(GHSRV_EngineStats, refusals) + i * sizeof a;
      std::memcpy(&a, reinterpret_cast<const char *>(&before) + at, sizeof a);
      std::memcpy(&b, reinterpret_cast<const char *>(&now) + at, sizeof b);
      if (b < a) {
        Broken("a count that fell");
      }
    }
    before = now;
    uint64_t refused = 0;
    for (size_t c = 1; c < GHSRV_REFUSAL_COUNT; c++) {
      if (now.refusals[c] < told[c] + canceled[c]) {
        Broken("a refusal not counted under its cause");
      }
      refused += now.refusals[c];
    }
    if (refused > unreported + heads) {
      Broken("more refusals counted than requests");
    }
    GHSRV_EngineEnd at;
    ghsrv_engine_end(e, &at);
    if (!Orderly(end.cause) &&
        !(end.cause == GHSRV_CONNECTION_TIMEOUT &&
            (end.timeout == GHSRV_TIMEOUT_H1_IDLE ||
                end.timeout == GHSRV_TIMEOUT_H2_IDLE)) &&
        (at.cause != end.cause || at.timeout != end.timeout ||
            at.limit != end.limit || at.refusal != end.refusal)) {
      Broken("the cause of a connection's end changed");
    }
    if ((at.cause == GHSRV_CONNECTION_TIMEOUT &&
            now.timeouts[at.timeout] == 0) ||
        (at.refusal != 0 && now.refusals[at.refusal] == 0)) {
      Broken("a connection ended by what was not counted");
    }
    end = at;
  }
};

} // namespace fuzz_counts

#endif // GHOTI_IO_GHSRV_TEST_FUZZ_COUNTS_H
