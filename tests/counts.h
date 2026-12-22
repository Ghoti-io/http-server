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
 * What a server's counts must add up to once it is at rest, asserted wherever
 * a test takes a server down, so that an event counted twice or never fails
 * whichever test meets it; and the counts read by name.
 */

#ifndef GHOTI_IO_GHSRV_TESTS_COUNTS_H
#define GHOTI_IO_GHSRV_TESTS_COUNTS_H

#include <gtest/gtest.h>

#include <ghoti.io/http-server/http-server.h>

#include <cstdint>
#include <cstring>
#include <map>
#include <string>

namespace counts {

template <size_t N> uint64_t Sum(const uint64_t (&slots)[N]) {
  uint64_t sum = 0;
  for (uint64_t slot : slots) {
    sum += slot;
  }
  return sum;
}

// Of connections that have ended: whatever began has ended, once.
inline void ExpectBalanced(const GHSRV_ServerCounts & c, uint64_t ws_accepted) {
  EXPECT_EQ(c.requests_dispatched, Sum(c.requests_ended))
      << "requests given to the application and requests ended "
         "[check: balance-requests]";
  EXPECT_EQ(c.requests_ended[0], 0u);
  EXPECT_EQ(c.requests_ended[GHSRV_REQUEST_ENGINE_ANSWERED], 0u)
      << "the application never had it";
  EXPECT_EQ(ws_accepted, Sum(c.websockets_ended))
      << "WebSockets accepted and WebSockets ended "
         "[check: balance-websockets]";
  EXPECT_EQ(c.requests_ended[GHSRV_REQUEST_WEBSOCKET], ws_accepted)
      << "each WebSocket is one request's outcome";
  EXPECT_EQ(c.revocation_asked, Sum(c.revocation_ended))
      << "revocation asked for and settled [check: balance-revocation]";
}

// ghsrv_server_destroy(), of a server whose counts are first added up when no
// connection of it is left.
inline GHSRV_Result Destroy(GHSRV_Server * server, size_t * out_outstanding) {
  if (server != nullptr) {
    GHSRV_ServerStats st;
    std::memset(&st, 0, sizeof st);
    EXPECT_EQ(ghsrv_server_stats(server, &st), GHSRV_OK);
    if (st.connections == 0) {
      ExpectBalanced(st.counts, st.websockets_accepted);
      EXPECT_EQ(st.websockets, 0u);
    }
  }
  return ghsrv_server_destroy(server, out_outstanding);
}

using Readings = std::map<std::string, uint64_t>;

// Every number of a server by its name.
inline Readings Read(GHSRV_Server * server) {
  Readings all;
  EXPECT_EQ(ghsrv_stats_visit(server,
                [](void * u, const char * name, uint64_t value,
                    GHSRV_StatKind) {
                  EXPECT_TRUE(static_cast<Readings *>(u)
                                  ->emplace(name, value)
                                  .second)
                      << name << " is given twice";
                },
                &all),
      GHSRV_OK);
  return all;
}

inline void ExpectNamed(
    const Readings & all, const char * name, uint64_t n, const char * what) {
  const auto it = all.find(name);
  ASSERT_NE(it, all.end()) << name << " is not a number of the server's";
  EXPECT_EQ(it->second, n) << name << ", " << what;
}

} // namespace counts

// tools/check-counters.py requires, of every counter, a test that drives an
// exact number of its events and one in which something near it happens and
// the counter stays at 0. These are what it looks for, so @p name is written
// out in each.
#define COUNTER_READS(name, readings, n)                                       \
  counts::ExpectNamed(readings, name, n, "events driven")
#define COUNTER_CONTROL(name, readings)                                        \
  counts::ExpectNamed(readings, name, 0, "which none of this moves")
// A row of a table whose runner does both.
#define COUNTER_CASE(name) name

#endif // GHOTI_IO_GHSRV_TESTS_COUNTS_H
