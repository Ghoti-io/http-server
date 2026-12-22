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

inline void Address(GCU_Socket_Address * n, const GCU_Socket_Address & a) {
  n->size = a.size;
  n->family = a.family;
  n->port = a.port;
  std::memcpy(n->bytes, a.bytes, a.family == GCU_SOCKET_IPV4 ? 4 : 16);
  n->scope_id = a.scope_id;
}
/** The report with every octet that is no field's set to 0: what lies between
 *  the fields, and after the end of each name. A report is the same. */
inline GHSRV_RequestReport Named(const GHSRV_RequestReport & r) {
  GHSRV_RequestReport n;
  std::memset(&n, 0, sizeof n);
  n.size = r.size;
  n.request_id = r.request_id;
  n.connection_id = r.connection_id;
  n.request_bytes = r.request_bytes;
  n.response_bytes = r.response_bytes;
  n.duration_ms = r.duration_ms;
  n.first_byte_ms = r.first_byte_ms;
  n.version = r.version;
  n.method = r.method;
  n.outcome = r.outcome;
  n.cancel = r.cancel;
  n.timeout = r.timeout;
  n.refusal = r.refusal;
  n.status = r.status;
  n.tls_version = r.tls_version;
  n.tls_suite = r.tls_suite;
  n.client_auth = r.client_auth;
  n.early = r.early;
  n.tls = r.tls;
  n.resumed = r.resumed;
  n.https = r.https;
  n.has_client = r.has_client;
  n.has_path = r.has_path;
  n.path_truncated = r.path_truncated;
  n.client_source = r.client_source;
  Address(&n.client, r.client);
  std::memcpy(n.listener, r.listener, strnlen(r.listener, sizeof r.listener - 1));
  std::memcpy(n.label, r.label, strnlen(r.label, sizeof r.label - 1));
  std::memcpy(n.path, r.path, strnlen(r.path, sizeof r.path - 1));
  return n;
}
inline GHSRV_ConnectionReport Named(const GHSRV_ConnectionReport & r) {
  GHSRV_ConnectionReport n;
  std::memset(&n, 0, sizeof n);
  n.size = r.size;
  n.connection_id = r.connection_id;
  n.requests = r.requests;
  n.bytes_in = r.bytes_in;
  n.bytes_out = r.bytes_out;
  n.duration_ms = r.duration_ms;
  n.protocol = r.protocol;
  n.reason = r.reason;
  n.timer = r.timer;
  n.cause = r.cause;
  n.timeout = r.timeout;
  n.limit = r.limit;
  n.refusal = r.refusal;
  n.h2_code = r.h2_code;
  n.tls_failure = r.tls_failure;
  n.tls_alert = r.tls_alert;
  n.client_auth = r.client_auth;
  n.status = r.status;
  n.tls_version = r.tls_version;
  n.tls_suite = r.tls_suite;
  n.timed_out = r.timed_out;
  n.tls = r.tls;
  n.resumed = r.resumed;
  n.upgraded = r.upgraded;
  n.has_addresses = r.has_addresses;
  Address(&n.peer, r.peer);
  Address(&n.local, r.local);
  std::memcpy(n.listener, r.listener, strnlen(r.listener, sizeof r.listener - 1));
  return n;
}
inline GHSRV_Event Named(const GHSRV_Event & r) {
  GHSRV_Event n;
  std::memset(&n, 0, sizeof n);
  n.size = r.size;
  n.kind = r.kind;
  n.os_error = r.os_error;
  n.delay_ms = r.delay_ms;
  n.drain_ms = r.drain_ms;
  n.connections = r.connections;
  n.requests = r.requests;
  n.count = r.count;
  n.reload = r.reload;
  n.result = r.result;
  n.place = r.place;
  n.applied = r.applied;
  std::memcpy(n.listener, r.listener, strnlen(r.listener, sizeof r.listener - 1));
  return n;
}
template <class T> bool OnlyNamed(const T & r) {
  const T n = Named(r);
  return std::memcmp(&n, &r, sizeof r) == 0;
}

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
      EXPECT_TRUE(OnlyNamed(r)) << "[check: report-only-named]";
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
      EXPECT_TRUE(OnlyNamed(r)) << "[check: report-connection-only-named]";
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
      EXPECT_TRUE(OnlyNamed(e)) << "[check: report-event-only-named]";
      events.push_back(e);
      event_threads.push_back(std::this_thread::get_id());
      on_fiber += gcu_fiber_current() != nullptr;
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
    ghsrv_observed_deliver(conn, 0);
  }
  void Close() {
    ghsrv_observed_close(conn, 0);
    conn = nullptr;
  }
};

} // namespace reports

#endif // GHOTI_IO_GHSRV_TESTS_REPORTS_H
