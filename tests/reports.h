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
 * The reports of a server or a session under test, collected, and what they
 * must agree on with its counts once it is at rest: asserted wherever a test
 * takes one down, so that a request reported twice or never fails whichever
 * test meets it.
 */

#ifndef GHOTI_IO_GHSRV_TESTS_REPORTS_H
#define GHOTI_IO_GHSRV_TESTS_REPORTS_H

#include <gtest/gtest.h>

#include <ghoti.io/http-server/http-server.h>

#include "../src/observe/observe_internal.h"

#include <ghoti.io/cutil/fiber.h>

#include <algorithm>
#include <cstring>
#include <functional>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <vector>

namespace reports {

struct Collector {
  std::mutex lock;
  std::vector<GHSRV_RequestReport> all;
  std::set<uint64_t> ids;
  uint64_t given = 0;
  uint64_t by_outcome[GHSRV_REQUEST_OUTCOME_COUNT] = {};
  int on_fiber = 0;
  std::vector<GHSRV_ConnectionReport> connections;
  std::set<uint64_t> closed;                // their numbers
  std::map<uint64_t, uint64_t> requests_of; // by the connection's number
  // Runs in the hook, after the report is kept.
  std::function<void(const GHSRV_RequestReport &)> then;
  std::function<void(const GHSRV_ConnectionReport &)> then_connection;
  std::vector<GHSRV_Event> events;
  std::vector<std::thread::id> event_threads;
  std::function<void(const GHSRV_Event &)> then_event;

  GHSRV_ObserveConfig Config(bool path = false) {
    GHSRV_ObserveConfig c;
    std::memset(&c, 0, sizeof c);
    c.on_request = [](void * u, const GHSRV_RequestReport * r) {
      static_cast<Collector *>(u)->Add(*r);
    };
    c.on_connection = [](void * u, const GHSRV_ConnectionReport * r) {
      static_cast<Collector *>(u)->AddConnection(*r);
    };
    c.on_event = [](void * u, const GHSRV_Event * e) {
      static_cast<Collector *>(u)->AddEvent(*e);
    };
    c.user_data = this;
    c.include_path = path;
    return c;
  }

  void Add(const GHSRV_RequestReport & r) {
    {
      std::lock_guard<std::mutex> g(lock);
      all.push_back(r);
      given++;
      EXPECT_EQ(r.size, sizeof r);
      EXPECT_TRUE(ids.insert(r.request_id).second)
          << "request " << r.request_id << " is reported again "
          << "[check: report-once]";
      EXPECT_GT(r.outcome, 0);
      EXPECT_LT(r.outcome, GHSRV_REQUEST_OUTCOME_COUNT);
      if (r.outcome > 0 && r.outcome < GHSRV_REQUEST_OUTCOME_COUNT) {
        by_outcome[r.outcome]++;
      }
      EXPECT_LE(r.first_byte_ms, r.duration_ms);
      EXPECT_GT(r.connection_id, 0u);
      requests_of[r.connection_id]++;
      EXPECT_EQ(closed.count(r.connection_id), 0u)
          << "a request reported after its connection "
          << "[check: report-connection-last]";
      on_fiber += gcu_fiber_current() != nullptr;
    }
    if (then) {
      then(r);
    }
  }

  void AddConnection(const GHSRV_ConnectionReport & r) {
    {
      std::lock_guard<std::mutex> g(lock);
      EXPECT_EQ(r.size, sizeof r);
      EXPECT_TRUE(closed.insert(r.connection_id).second)
          << "a connection reported twice [check: report-connection-once]";
      connections.push_back(r);
      const auto it = requests_of.find(r.connection_id);
      requests_reported += it == requests_of.end() ? 0 : it->second;
      requests_begun += r.requests;
      on_fiber += gcu_fiber_current() != nullptr;
    }
    if (then_connection) {
      then_connection(r);
    }
  }

  void AddEvent(const GHSRV_Event & e) {
    {
      std::lock_guard<std::mutex> g(lock);
      EXPECT_EQ(e.size, sizeof e);
      EXPECT_GE(e.kind, GHSRV_EVENT_LISTENER_FAILED);
      EXPECT_LE(e.kind, GHSRV_EVENT_INTERNAL_ERROR);
      events.push_back(e);
      event_threads.push_back(std::this_thread::get_id());
    }
    if (then_event) {
      then_event(e);
    }
  }
  std::vector<GHSRV_Event> Events(int kind = 0) {
    std::lock_guard<std::mutex> g(lock);
    std::vector<GHSRV_Event> out;
    for (const GHSRV_Event & e : events) {
      if (kind == 0 || e.kind == kind) {
        out.push_back(e);
      }
    }
    return out;
  }

  uint64_t requests_reported = 0; // of connections that have ended
  uint64_t requests_begun = 0;

  std::vector<GHSRV_ConnectionReport> Connections() {
    std::lock_guard<std::mutex> g(lock);
    return connections;
  }
  size_t ConnectionCount() {
    std::lock_guard<std::mutex> g(lock);
    return connections.size();
  }

  std::vector<GHSRV_RequestReport> Reports() {
    std::lock_guard<std::mutex> g(lock);
    return all;
  }
  size_t Count() {
    std::lock_guard<std::mutex> g(lock);
    return all.size();
  }

  // Of connections that have ended: a report for each request that was
  // counted ended, under the same outcome, and every number given out used.
  void ExpectMatches(const GHSRV_ServerCounts & c) {
    std::lock_guard<std::mutex> g(lock);
    for (int i = 1; i < GHSRV_REQUEST_OUTCOME_COUNT; i++) {
      if (i != GHSRV_REQUEST_ENGINE_ANSWERED && c.reports_dropped == 0) {
        EXPECT_EQ(by_outcome[i], c.requests_ended[i])
            << "reports of outcome " << i << " [check: report-per-request]";
      }
    }
    EXPECT_EQ(given, c.hook_calls[GHSRV_HOOK_REQUEST])
        << "[check: report-counted]";
    if (!ids.empty() && c.reports_dropped == 0) {
      EXPECT_EQ(*ids.begin(), 1u);
      EXPECT_EQ(*ids.rbegin(), ids.size())
          << "a request begun and not reported [check: report-for-each]";
    }
    EXPECT_EQ(connections.size(), c.hook_calls[GHSRV_HOOK_CONNECTION])
        << "[check: report-connection-counted]";
    if (!connections.empty() && c.reports_dropped == 0) {
      EXPECT_EQ(requests_reported, requests_begun)
          << "[check: report-connection-requests]";
      uint64_t by_protocol[GHSRV_SERVED_COUNT] = {};
      for (const GHSRV_ConnectionReport & r : connections) {
        by_protocol[r.protocol]++;
      }
      for (int i = 1; i < GHSRV_SERVED_COUNT; i++) {
        EXPECT_EQ(by_protocol[i], c.connections_by_protocol[i])
            << "connections of protocol " << i
            << " [check: report-connection-protocol]";
      }
    }
    EXPECT_EQ(events.size(), c.hook_calls[GHSRV_HOOK_EVENT])
        << "[check: report-event-counted]";
    int at_deadline = 0;
    for (const GHSRV_Event & e : events) {
      at_deadline += e.kind == GHSRV_EVENT_DRAIN_DEADLINE;
    }
    EXPECT_LE(at_deadline, 1) << "[check: event-deadline-once]";
    EXPECT_EQ(on_fiber, 0) << "a hook ran on a fiber's stack";
  }
};

// A session's reports, for a rig with no driver to give them.
struct Observed {
  Collector seen;
  GHSRV_Observer observer;
  GHSRV_ObservedConn * conn = nullptr;

  void Open(GCU_Loop * loop, GHSRV_ServerCounts * counts,
      const GHSRV_Allocator * allocator = nullptr, bool path = false) {
    const GHSRV_ObserveConfig config = seen.Config(path);
    ghsrv_observer_init(&observer, &config, counts);
    ASSERT_EQ(ghsrv_observed_open(&observer,
                  allocator != nullptr ? allocator : ghsrv_allocator_default(),
                  loop, "session", &conn),
        GHSRV_OK);
  }
  void Deliver() {
    ghsrv_observed_deliver(conn);
  }
  void Close() {
    ghsrv_observed_close(conn);
    conn = nullptr;
  }
};

} // namespace reports

#endif // GHOTI_IO_GHSRV_TESTS_REPORTS_H
