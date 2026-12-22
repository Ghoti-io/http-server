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
 * The report of each request: what fills each field, what never reaches one,
 * and that each is given once, from the loop, with nothing half done.
 */

#include "../counting_allocator.h"
#include "../fiber_rig.h"
#include "../h2_rig.h"
#include "../reports.h"
#include "../script_rig.h"
#include "../tls_loopback.h"
#include "../ws_sock.h"

#include "../../src/request/request_internal.h"
#include "../../src/server/listener.h"
#include "../needs_fibers.h"

#include <ghoti.io/cutil/fiber.h>
#include <ghoti.io/tls/session.h>

#include <algorithm>
#include <atomic>
#include <ctime>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace {

using Report = GHSRV_RequestReport;

GHSRV_RequestHead Head(const std::string & method, const std::string & target) {
  GHSRV_RequestHead h{};
  h.method = method.data();
  h.method_len = method.size();
  h.target = target.data();
  h.target_len = target.size();
  return h;
}

// A connection's record on a loop of the test's own.
struct Conn {
  counting_allocator::Counting memory;
  GCU_Loop * loop = nullptr;
  GHSRV_ServerCounts counts{};
  reports::Collector seen;
  GHSRV_Observer observer;
  GHSRV_ObservedConn * conn = nullptr;

  explicit Conn(bool path = false, const char * listener = "front") {
    EXPECT_EQ(gcu_loop_create(&loop, nullptr), GCU_LOOP_OK);
    const GHSRV_ObserveConfig c = seen.Config(path);
    ghsrv_observer_init(&observer, &c, &counts);
    EXPECT_EQ(ghsrv_observed_open(
                  &observer, &memory.allocator, loop, listener, &conn),
        GHSRV_OK);
  }
  // One request refused, with this status.
  Report * Refused(uint16_t status) {
    GHSRV_RequestFacts f{};
    f.outcome = GHSRV_REQUEST_ENGINE_ANSWERED;
    f.status = status;
    return ghsrv_observed_refused(conn, &f);
  }
  Report Filled(const GHSRV_RequestFacts & f, int fill = 0) {
    Report out;
    std::memset(&out, fill, sizeof out);
    ghsrv_report_request(conn, &f, &out);
    return out;
  }
  void Spin() {
    for (int i = 0; i < 100 && gcu_loop_pending(loop) > 0; i++) {
      gcu_loop_run_once(loop, 0);
    }
  }
  void Close() {
    ghsrv_observed_close(conn, 0);
    conn = nullptr;
  }
  std::vector<unsigned> Statuses() {
    std::vector<unsigned> out;
    for (const Report & r : seen.Reports()) {
      out.push_back(r.status);
    }
    return out;
  }
  ~Conn() {
    if (conn != nullptr) {
      Close();
    }
    if (loop != nullptr) {
      Spin();
      EXPECT_EQ(gcu_loop_destroy(loop), GCU_LOOP_OK);
    }
    EXPECT_EQ(memory.allocations.load(), memory.frees.load())
        << "[check: report-record-freed]";
    EXPECT_EQ(gcu_atomic_size_load(&observer.posted), 0u);
  }
};

// Gives @p tls a key to seal its tickets with; without one it sends none.
void SealTickets(tls_loopback::ServerTls & tls, GTLS_TicketKey & key) {
  const int64_t now = static_cast<int64_t>(std::time(nullptr));
  std::memset(&key, 7, sizeof key);
  key.not_before = now - 10;
  key.not_after = now + 3600;
  tls.config.ticket_keys = &key;
  tls.config.ticket_key_count = 1;
}

// Runs @p fn on a fiber of this thread, to its end.
void OnFiber(std::function<void()> fn) {
  GCU_Fiber * f = nullptr;
  ASSERT_EQ(gcu_fiber_create(&f,
                [](void * u) { (*static_cast<std::function<void()> *>(u))(); },
                &fn, 256 * 1024, nullptr),
      GCU_FIBER_OK);
  ASSERT_EQ(gcu_fiber_switch_to(f), GCU_FIBER_OK);
  EXPECT_TRUE(gcu_fiber_is_finished(f));
  (void)gcu_fiber_destroy(f);
}

} // namespace

// ---- What fills a report -------------------------------------------------------

// In the clear: what TLS adds is read over connections that have it, by
// WhatTheConnectionSays and Pha.TheReportsSayWhoAnswered.
TEST(Reports, EveryFieldInTheClearIsItsOwnFact) {
  Conn c(true);
  const std::string label = "orders", method = "PUT", target = "/a/b?q=1#f";
  const GHSRV_RequestHead head = Head(method, target);
  GCU_Socket_Address from{};
  ASSERT_EQ(gcu_socket_address_parse(&from, "192.0.2.9", 4711), GCU_SOCKET_OK);
  GHSRV_RequestFacts f{};
  f.id = 71;
  f.head = &head;
  f.major = 1;
  f.minor = 1;
  f.request_bytes = 101;
  f.response_bytes = 102;
  f.duration_ms = 104;
  f.first_byte_ms = 103;
  f.outcome = GHSRV_REQUEST_CANCELED;
  f.cancel = GHSRV_CANCEL_REFUSED;
  f.timeout = GHSRV_TIMEOUT_BODY_PROGRESS;
  f.refusal = GHSRV_REFUSE_BODY;
  f.status = 413;
  f.early = GHSRV_EARLY_DEFERRED;
  f.https = 1;
  f.client = &from;
  f.client_has_port = 1;
  f.client_source = GHSRV_CLIENT_X_FORWARDED_FOR;
  f.label = label.c_str();
  const Report r = c.Filled(f, 0xA5);
  EXPECT_EQ(r.size, sizeof(Report));
  EXPECT_EQ(r.request_id, 71u);
  EXPECT_EQ(r.connection_id, 1u);
  EXPECT_EQ(r.request_bytes, 101u);
  EXPECT_EQ(r.response_bytes, 102u);
  EXPECT_EQ(r.first_byte_ms, 103u);
  EXPECT_EQ(r.duration_ms, 104u);
  EXPECT_EQ(r.version, GHSRV_VERSION_HTTP11);
  EXPECT_EQ(r.method, GHSRV_METHOD_PUT);
  EXPECT_EQ(r.outcome, GHSRV_REQUEST_CANCELED);
  EXPECT_EQ(r.cancel, GHSRV_CANCEL_REFUSED);
  EXPECT_EQ(r.timeout, GHSRV_TIMEOUT_BODY_PROGRESS);
  EXPECT_EQ(r.refusal, GHSRV_REFUSE_BODY);
  EXPECT_EQ(r.status, 413);
  EXPECT_EQ(r.early, GHSRV_EARLY_DEFERRED);
  EXPECT_TRUE(r.https);
  EXPECT_FALSE(r.tls) << "a proxy's https is not this connection's TLS";
  EXPECT_FALSE(r.resumed);
  EXPECT_EQ(r.tls_version, 0);
  EXPECT_EQ(r.tls_suite, 0);
  EXPECT_EQ(r.client_source, GHSRV_CLIENT_X_FORWARDED_FOR);
  EXPECT_TRUE(r.has_client);
  EXPECT_EQ(r.client.size, sizeof r.client);
  EXPECT_EQ(r.client.family, GCU_SOCKET_IPV4);
  EXPECT_EQ(r.client.port, 4711);
  EXPECT_EQ(std::memcmp(r.client.bytes, from.bytes, 16), 0);
  EXPECT_STREQ(r.listener, "front");
  EXPECT_STREQ(r.label, "orders");
  EXPECT_TRUE(r.has_path);
  EXPECT_FALSE(r.path_truncated);
  EXPECT_STREQ(r.path, "/a/b") << "[check: report-query]";
  // A port the proxy did not name is not a port.
  f.client_has_port = 0;
  EXPECT_EQ(c.Filled(f).client.port, 0) << "[check: report-no-port]";
  // An IPv6 zone is kept.
  ASSERT_EQ(gcu_socket_address_parse(&from, "2001:db8::1", 1), GCU_SOCKET_OK);
  from.scope_id = 9;
  EXPECT_EQ(c.Filled(f).client.family, GCU_SOCKET_IPV6);
  EXPECT_EQ(c.Filled(f).client.scope_id, 9u);
  // Nothing known gives nothing.
  const Report none = c.Filled(GHSRV_RequestFacts{});
  EXPECT_FALSE(none.has_client);
  EXPECT_FALSE(none.https);
  EXPECT_EQ(none.method, GHSRV_METHOD_UNKNOWN);
  EXPECT_EQ(none.version, GHSRV_VERSION_UNKNOWN);
  EXPECT_STREQ(none.label, "");
}

// A report is copied, compared and written out whole: no octet of it, padding
// and the ends of its strings among them, is what the memory held before, nor
// what lay between the members of an address it was given.
TEST(Reports, NoOctetIsLeftFromBefore) {
  Conn c(true);
  const std::string method = "GET", target = "/x";
  const GHSRV_RequestHead head = Head(method, target);
  GCU_Socket_Address plain{}, dirty;
  ASSERT_EQ(gcu_socket_address_parse(&plain, "192.0.2.9", 7), GCU_SOCKET_OK);
  std::memset(&dirty, 0xFF, sizeof dirty);
  dirty.size = plain.size;
  dirty.family = plain.family;
  dirty.port = plain.port;
  std::memcpy(dirty.bytes, plain.bytes, sizeof dirty.bytes);
  dirty.scope_id = plain.scope_id;
  GHSRV_RequestFacts f{};
  f.head = &head;
  f.major = 2;
  f.label = "l";
  f.client = &plain;
  alignas(Report) unsigned char a[sizeof(Report)], b[sizeof(Report)],
      d[sizeof(Report)];
  std::memset(a, 0x00, sizeof a);
  std::memset(b, 0xFF, sizeof b);
  std::memset(d, 0x00, sizeof d);
  ghsrv_report_request(c.conn, &f, reinterpret_cast<Report *>(a));
  ghsrv_report_request(c.conn, &f, reinterpret_cast<Report *>(b));
  EXPECT_EQ(std::memcmp(a, b, sizeof a), 0) << "[check: report-zeroed]";
  f.client = &dirty;
  ghsrv_report_request(c.conn, &f, reinterpret_cast<Report *>(d));
  EXPECT_EQ(std::memcmp(a, d, sizeof a), 0) << "[check: report-address-gaps]";
}

TEST(Reports, APathIsTheTargetUpToItsQuery) {
  const struct {
    std::string method, target, path;
    bool has, cut;
  } rows[] = {
      {"GET", "/", "/", true, false},
      {"GET", "/a%20b/", "/a%20b/", true, false},
      {"GET", "/?", "/", true, false},
      {"GET", "/a?b?c", "/a", true, false},
      {"GET", "/a#b?c", "/a", true, false},
      {"OPTIONS", "*", "", false, false},
      {"CONNECT", "a.example:443", "", false, false},
      {"CONNECT", "/chat?k", "", false, false},
      {"GET", "http://a.example/secret", "", false, false},
      {"GET", "", "", false, false},
      {"GET", "/" + std::string(254, 'a'), "/" + std::string(254, 'a'), true,
          false},
      {"GET", "/" + std::string(255, 'a'), "/" + std::string(254, 'a'), true,
          true},
      {"GET", "/" + std::string(254, 'a') + "?" + std::string(99, 'b'),
          "/" + std::string(254, 'a'), true, false},
  };
  Conn with(true), without(false);
  for (const auto & row : rows) {
    const GHSRV_RequestHead head = Head(row.method, row.target);
    GHSRV_RequestFacts f{};
    f.head = &head;
    const Report r = with.Filled(f);
    EXPECT_EQ(std::string(r.path), row.path)
        << row.target << " [check: report-path]";
    EXPECT_EQ(r.has_path, row.has) << row.target;
    EXPECT_EQ(r.path_truncated, row.cut)
        << row.target << " [check: report-path-cut]";
    // Nobody asked.
    const Report quiet = without.Filled(f);
    EXPECT_STREQ(quiet.path, "") << "[check: report-path-unasked]";
    EXPECT_FALSE(quiet.has_path);
    EXPECT_FALSE(quiet.path_truncated);
  }
}

TEST(Reports, MethodsAndVersionsAreOfAFixedSet) {
  Conn c;
  const std::pair<std::string, GHSRV_MethodKind> methods[] = {
      {"GET", GHSRV_METHOD_GET}, {"HEAD", GHSRV_METHOD_HEAD},
      {"POST", GHSRV_METHOD_POST}, {"PUT", GHSRV_METHOD_PUT},
      {"DELETE", GHSRV_METHOD_DELETE}, {"CONNECT", GHSRV_METHOD_CONNECT},
      {"OPTIONS", GHSRV_METHOD_OPTIONS}, {"TRACE", GHSRV_METHOD_TRACE},
      {"PATCH", GHSRV_METHOD_PATCH}, {"get", GHSRV_METHOD_OTHER},
      {"gET", GHSRV_METHOD_OTHER}, {"PATCh", GHSRV_METHOD_OTHER},
      {"GETS", GHSRV_METHOD_OTHER}, {"GE", GHSRV_METHOD_OTHER},
      {"PROPFIND", GHSRV_METHOD_OTHER}, {"", GHSRV_METHOD_UNKNOWN}};
  for (const auto & [name, kind] : methods) {
    const std::string target = "/";
    const GHSRV_RequestHead head = Head(name, target);
    GHSRV_RequestFacts f{};
    f.head = &head;
    EXPECT_EQ(c.Filled(f).method, kind) << name << " [check: report-method]";
  }
  const struct {
    unsigned major, minor;
    GHSRV_HttpVersion version;
  } versions[] = {{1, 0, GHSRV_VERSION_HTTP10}, {1, 1, GHSRV_VERSION_HTTP11},
      {2, 0, GHSRV_VERSION_HTTP2}, {0, 0, GHSRV_VERSION_UNKNOWN}};
  for (const auto & v : versions) {
    GHSRV_RequestFacts f{};
    f.major = v.major;
    f.minor = v.minor;
    EXPECT_EQ(c.Filled(f).version, v.version)
        << v.major << "." << v.minor << " [check: report-version]";
  }
}

TEST(Reports, ALongListenerNameIsCut) {
  for (size_t n : {0u, 62u, 63u, 64u, 300u}) {
    const std::string name(n, 'n');
    Conn c(false, name.c_str());
    EXPECT_EQ(std::string(c.Filled(GHSRV_RequestFacts{}).listener),
        name.substr(0, 63))
        << "[check: report-listener]";
  }
  Conn none(false, nullptr);
  EXPECT_STREQ(none.Filled(GHSRV_RequestFacts{}).listener, "");
}

// ---- Delivery ----------------------------------------------------------------------

TEST(Reports, NothingIsKeptWhenNothingIsAsked) {
  counting_allocator::Counting memory;
  GHSRV_Observer o;
  ghsrv_observer_init(&o, nullptr, nullptr);
  EXPECT_FALSE(ghsrv_observer_wants(&o));
  EXPECT_FALSE(ghsrv_observer_wants(nullptr));
  int not_null = 0;
  GHSRV_ObservedConn * conn =
      reinterpret_cast<GHSRV_ObservedConn *>(&not_null);
  EXPECT_EQ(ghsrv_observed_open(&o, &memory.allocator, nullptr, "l", &conn),
      GHSRV_OK);
  EXPECT_EQ(conn, nullptr);
  EXPECT_EQ(memory.allocations.load(), 0u);
  EXPECT_EQ(ghsrv_observed_request_id(nullptr), 0u);
  ghsrv_observed_ended(nullptr, nullptr);
  ghsrv_observed_deliver(nullptr, 0);
  ghsrv_observed_close(nullptr, 0);
}

TEST(Reports, ARecordThatCannotBeMadeSaysSo) {
  counting_allocator::Counting memory;
  reports::Collector seen;
  const GHSRV_ObserveConfig c = seen.Config();
  GHSRV_Observer o;
  ghsrv_observer_init(&o, &c, nullptr);
  memory.fail_at = 0;
  GHSRV_ObservedConn * conn = nullptr;
  EXPECT_EQ(ghsrv_observed_open(&o, &memory.allocator, nullptr, "l", &conn),
      GHSRV_ERR_OOM);
  EXPECT_EQ(conn, nullptr);
}

// Off a fiber, at once and in order. On one, from the loop and not before.
TEST(Reports, OnAFiberTheyAreGivenByTheLoop) {
  NEEDS_FIBERS();
  Conn c;
  ASSERT_NE(c.Refused(400), nullptr);
  ASSERT_NE(c.Refused(401), nullptr);
  EXPECT_EQ(c.seen.Count(), 0u) << "before anything asks";
  ghsrv_observed_deliver(c.conn, 0);
  EXPECT_EQ(c.Statuses(), (std::vector<unsigned>{400, 401}));
  EXPECT_EQ(c.counts.hook_calls[GHSRV_HOOK_REQUEST], 2u);
  OnFiber([&] {
    ASSERT_NE(c.Refused(402), nullptr);
    ghsrv_observed_deliver(c.conn, 0);
    ghsrv_observed_deliver(c.conn, 0);
    EXPECT_EQ(c.seen.Count(), 2u) << "[check: report-on-a-fiber]";
  });
  EXPECT_EQ(c.seen.Count(), 2u);
  EXPECT_EQ(gcu_loop_pending(c.loop), 1u) << "one post for them all";
  // What falls due before the loop runs does not pass it.
  ASSERT_NE(c.Refused(403), nullptr);
  ghsrv_observed_deliver(c.conn, 0);
  EXPECT_EQ(c.Statuses(), (std::vector<unsigned>{400, 401, 402, 403}));
  c.Spin();
  EXPECT_EQ(c.seen.Count(), 4u);
  EXPECT_EQ(c.seen.on_fiber, 0);
  // And the next is posted again.
  OnFiber([&] {
    ASSERT_NE(c.Refused(404), nullptr);
    ghsrv_observed_deliver(c.conn, 0);
  });
  c.Spin();
  EXPECT_EQ(c.seen.Count(), 5u) << "[check: report-posted-again]";
}

// A connection that ends on a fiber is reported after it, and until then the
// server is still needed.
TEST(Reports, AnEndedConnectionsReportsHoldTheServer) {
  NEEDS_FIBERS();
  Conn c;
  OnFiber([&] {
    ASSERT_NE(c.Refused(400), nullptr);
    c.Close();
  });
  EXPECT_EQ(c.seen.Count(), 0u);
  EXPECT_EQ(gcu_atomic_size_load(&c.observer.posted), 1u)
      << "[check: report-holds-server]";
  EXPECT_NE(c.memory.allocations.load(), c.memory.frees.load());
  size_t during = 99;
  c.seen.then = [&](const Report &) {
    during = gcu_atomic_size_load(&c.observer.posted);
  };
  c.Spin();
  EXPECT_EQ(c.seen.Count(), 1u);
  EXPECT_EQ(during, 1u) << "until the hook has returned";
  EXPECT_EQ(gcu_atomic_size_load(&c.observer.posted), 0u);
  EXPECT_EQ(c.memory.allocations.load(), c.memory.frees.load());
}

// A loop destroyed with reports still posted to it gives them all the same.
TEST(Reports, ALoopThatIsDestroyedGivesWhatItHad) {
  NEEDS_FIBERS();
  Conn c;
  OnFiber([&] {
    ASSERT_NE(c.Refused(400), nullptr);
    c.Close();
  });
  EXPECT_EQ(gcu_loop_destroy(c.loop), GCU_LOOP_OK);
  c.loop = nullptr;
  EXPECT_EQ(c.seen.Count(), 1u) << "[check: report-loop-destroyed]";
}

// A post that is refused leaves them to the next delivery, in their order; and
// one refused as the connection closes, on a fiber, leaves no stack to give
// them on: they are counted.
TEST(Reports, WhatCannotBePostedIsCountedDropped) {
  NEEDS_FIBERS();
  Conn c;
  OnFiber([&] {
    ASSERT_NE(c.Refused(400), nullptr);
    ghsrv_observed_test_refuse_posts(1);
    ghsrv_observed_deliver(c.conn, 0);
    ghsrv_observed_test_refuse_posts(0);
  });
  c.Spin();
  EXPECT_EQ(c.seen.Count(), 0u);
  EXPECT_EQ(c.counts.reports_dropped, 0u) << "the connection is open";
  ASSERT_NE(c.Refused(401), nullptr);
  ghsrv_observed_deliver(c.conn, 0);
  EXPECT_EQ(c.Statuses(), (std::vector<unsigned>{400, 401}))
      << "[check: report-kept]";
  OnFiber([&] {
    ASSERT_NE(c.Refused(402), nullptr);
    ASSERT_NE(c.Refused(403), nullptr);
    ghsrv_observed_test_refuse_posts(1);
    c.Close();
    ghsrv_observed_test_refuse_posts(0);
  });
  c.Spin();
  EXPECT_EQ(c.seen.Count(), 2u);
  EXPECT_EQ(c.counts.reports_dropped, 2u) << "[check: report-drop-counted]";
  EXPECT_EQ(c.counts.hook_calls[GHSRV_HOOK_REQUEST], 2u);
}

// A connection that ends inside a call made while its loop is being destroyed:
// the loop has no later, so what is left is given there and then.
TEST(Reports, WhatALoopBeingDestroyedCannotTakeIsGivenInIt) {
  Conn c;
  ASSERT_NE(c.Refused(400), nullptr);
  GCU_Loop_Op op;
  gcu_loop_op_init(&op, [](GCU_Loop_Op * o, void * u) {
    Conn * self = static_cast<Conn *>(u);
    EXPECT_EQ(o->result.status, GCU_LOOP_CANCELLED);
    ghsrv_observed_deliver(self->conn, 1);
    EXPECT_EQ(self->seen.Count(), 0u) << "its close is still to come";
    ghsrv_observed_close(self->conn, 1);
    self->conn = nullptr;
  }, &c);
  ASSERT_EQ(gcu_loop_post(c.loop, &op), GCU_LOOP_OK);
  EXPECT_EQ(gcu_loop_destroy(c.loop), GCU_LOOP_OK);
  c.loop = nullptr;
  EXPECT_EQ(c.seen.Count(), 1u) << "[check: report-last-chance]";
  EXPECT_EQ(c.counts.reports_dropped, 0u);
}

// What a hook's own calls end is given after it, not inside it, and a hook
// that ends the connection leaves the rest to be given.
TEST(Reports, AHookIsNotEnteredFromAHook) {
  Conn c;
  int depth = 0, deepest = 0;
  c.seen.then = [&](const Report & r) {
    deepest = std::max(deepest, ++depth);
    if (r.status == 400) {
      ASSERT_NE(c.Refused(401), nullptr);
      ghsrv_observed_deliver(c.conn, 0);
      EXPECT_EQ(c.seen.Count(), 1u) << "[check: report-reentered]";
      c.Close();
    }
    depth--;
  };
  ASSERT_NE(c.Refused(400), nullptr);
  ghsrv_observed_deliver(c.conn, 0);
  EXPECT_EQ(c.Statuses(), (std::vector<unsigned>{400, 401}));
  EXPECT_EQ(deepest, 1);
}

TEST(Reports, ARefusalWithNoMemoryIsCountedDropped) {
  Conn c;
  c.memory.fail_at = static_cast<long>(c.memory.allocations.load());
  EXPECT_EQ(c.Refused(400), nullptr);
  c.memory.fail_at = -1;
  ghsrv_observed_deliver(c.conn, 0);
  EXPECT_EQ(c.seen.Count(), 0u);
  EXPECT_EQ(c.counts.reports_dropped, 1u) << "[check: report-oom-counted]";
}

// ---- A request over a connection -------------------------------------------------------

namespace {

GHSRV_Result Respond(GHSRV_Request * r, uint16_t status, int end) {
  GHSRV_ResponseHead h{};
  h.status = status;
  return ghsrv_request_respond(r, &h, end, nullptr);
}

void Drop(GHSRV_Request *, GHSRV_Result, const uint8_t *, size_t, int, void *) {
}

} // namespace

TEST(Reports, ARequestsTimesAndContent) {
  script_rig::Rig r;
  r.include_path = true;
  r.Start();
  r.Send("POST /up?secret HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n\r\nabc");
  r.Run();
  ASSERT_EQ(r.got.size(), 1u);
  ASSERT_EQ(ghsrv_request_set_label(r.got[0], "first"), GHSRV_OK);
  ASSERT_EQ(ghsrv_request_read(r.got[0], Drop, nullptr, nullptr), GHSRV_OK);
  r.Advance(20);
  r.Send("de");
  r.Run();
  r.Advance(10);
  r.Run();
  ASSERT_EQ(Respond(r.got[0], 200, 0), GHSRV_OK);
  ASSERT_EQ(ghsrv_request_write(r.got[0], "1234567", 7, 0, nullptr), GHSRV_OK);
  ASSERT_EQ(ghsrv_request_set_label(r.got[0], "second"), GHSRV_OK);
  r.Advance(5);
  r.Run();
  EXPECT_EQ(r.reports.Count(), 0u) << "it has not ended";
  ASSERT_EQ(ghsrv_request_write(r.got[0], "89", 2, 1, nullptr), GHSRV_OK);
  r.Spin();
  // The application holds it still.
  ASSERT_EQ(r.reports.Count(), 1u) << "[check: report-at-end]";
  const Report p = r.reports.Reports()[0];
  EXPECT_EQ(p.request_id, 1u);
  EXPECT_EQ(p.connection_id, 1u);
  EXPECT_EQ(p.outcome, GHSRV_REQUEST_COMPLETE);
  EXPECT_EQ(p.status, 200);
  EXPECT_EQ(p.method, GHSRV_METHOD_POST);
  EXPECT_EQ(p.version, GHSRV_VERSION_HTTP11);
  EXPECT_EQ(p.first_byte_ms, 30u) << "[check: report-first-byte]";
  EXPECT_EQ(p.duration_ms, 35u) << "[check: report-duration]";
  EXPECT_EQ(p.request_bytes, 5u) << "[check: report-request-bytes]";
  EXPECT_EQ(p.response_bytes, 9u) << "[check: report-response-bytes]";
  EXPECT_STREQ(p.label, "second") << "[check: report-label]";
  EXPECT_STREQ(p.path, "/up");
  EXPECT_FALSE(p.https);
  EXPECT_FALSE(p.has_client) << "the rig's connection has no address";
}

// What the application gave for a response that has no content was not sent.
TEST(Reports, AResponseWithoutContentCountsNone) {
  script_rig::Rig r;
  r.Start();
  r.Send("HEAD / HTTP/1.1\r\nHost: a\r\n\r\n");
  r.Run();
  ASSERT_EQ(r.got.size(), 1u);
  ASSERT_EQ(Respond(r.got[0], 200, 0), GHSRV_OK);
  (void)ghsrv_request_write(r.got[0], "abc", 3, 1, nullptr);
  r.Run();
  ASSERT_EQ(r.reports.Count(), 1u);
  EXPECT_EQ(r.reports.Reports()[0].response_bytes, 0u)
      << "[check: report-head-bytes]";
  EXPECT_EQ(r.reports.Reports()[0].method, GHSRV_METHOD_HEAD);
}

// The library's own status, sent as the request ends, is its first byte.
TEST(Reports, AHandlerThatFailedIsReportedWithWhatWasSent) {
  script_rig::Rig r;
  r.Start();
  r.Send(script_rig::Get());
  r.Run();
  r.Advance(40);
  r.Run();
  ASSERT_EQ(r.got.size(), 1u);
  ghsrv_request_release(r.got[0]);
  r.got.clear();
  r.Run();
  ASSERT_EQ(r.reports.Count(), 1u);
  const Report p = r.reports.Reports()[0];
  EXPECT_EQ(p.outcome, GHSRV_REQUEST_FAILED_ANSWERED);
  EXPECT_EQ(p.status, 500);
  EXPECT_EQ(p.first_byte_ms, 40u) << "[check: report-own-first-byte]";
  EXPECT_EQ(p.duration_ms, 40u);
}

// A canceled stream is over when it is canceled, however long the application
// keeps the request.
TEST(Reports, ACanceledRequestIsReportedWhileItIsHeld) {
  script_rig::Rig r;
  GHSRV_ListenerRecord listener;
  std::memset(&listener, 0, sizeof listener);
  listener.protocols = GHSRV_PROTOCOL_HTTP1 | GHSRV_PROTOCOL_HTTP2;
  r.listener = &listener;
  r.Start();
  r.Send(h2rig::Preface() + h2rig::SettingsAck() +
      h2rig::Headers(1, h2rig::Get()));
  r.Run();
  ASSERT_EQ(r.got.size(), 1u);
  r.Advance(7);
  r.Send(h2rig::Rst(1, GHTTP_H2_CANCEL));
  r.Run();
  ASSERT_EQ(r.reports.Count(), 1u) << "[check: report-at-cancel]";
  const Report p = r.reports.Reports()[0];
  EXPECT_EQ(p.outcome, GHSRV_REQUEST_CANCELED);
  EXPECT_EQ(p.cancel, GHSRV_CANCEL_PEER_RESET);
  EXPECT_EQ(p.status, 0);
  EXPECT_EQ(p.first_byte_ms, 0u) << "[check: report-no-first-byte]";
  EXPECT_EQ(p.duration_ms, 7u);
  EXPECT_EQ(p.version, GHSRV_VERSION_HTTP2);
  EXPECT_EQ(r.counted.requests_ended[GHSRV_REQUEST_CANCELED], 1u);
  r.Advance(100);
  ghsrv_request_release(r.got[0]);
  r.got.clear();
  r.Run();
  EXPECT_EQ(r.reports.Count(), 1u) << "and not again when it is let go";
  EXPECT_EQ(r.counted.requests_ended[GHSRV_REQUEST_CANCELED], 1u);
}

// The library's own refusals, which no handler hears of.
TEST(Reports, ARequestTheLibraryRefusedHasAReport) {
  const struct {
    const char * name;
    std::string bytes;
    bool pressed;
    GHSRV_RefusalCause refusal;
    unsigned status;
    GHSRV_MethodKind method;
    GHSRV_HttpVersion version;
    const char * path;
  } rows[] = {
      {"no Host", "GET /a?b HTTP/1.1\r\n\r\n", false, GHSRV_REFUSE_MALFORMED,
          400, GHSRV_METHOD_UNKNOWN, GHSRV_VERSION_UNKNOWN, ""},
      {"no request line", "\x01\x02\r\n\r\n", false, GHSRV_REFUSE_MALFORMED,
          400, GHSRV_METHOD_UNKNOWN, GHSRV_VERSION_UNKNOWN, ""},
      {"an expectation", "POST /e HTTP/1.1\r\nHost: a\r\nExpect: x\r\n"
                         "Content-Length: 1\r\n\r\n",
          false, GHSRV_REFUSE_EXPECTATION, 417, GHSRV_METHOD_POST,
          GHSRV_VERSION_HTTP11, "/e"},
      {"over the budget", "PATCH /p HTTP/1.0\r\nHost: a\r\n\r\n", true,
          GHSRV_REFUSE_OVER_BUDGET, 503, GHSRV_METHOD_PATCH,
          GHSRV_VERSION_HTTP10, "/p"},
      {"over the budget on HTTP/2",
          h2rig::Preface() + h2rig::SettingsAck() +
              h2rig::Headers(1, h2rig::Get({}, "/two")),
          true, GHSRV_REFUSE_OVER_BUDGET, 0, GHSRV_METHOD_GET,
          GHSRV_VERSION_HTTP2, "/two"},
      {"an unknown Extended CONNECT",
          h2rig::Preface() + h2rig::SettingsAck() +
              h2rig::Headers(1, {{":method", "CONNECT"}, {":protocol", "zz"},
                                    {":scheme", "http"}, {":authority", "a"},
                                    {":path", "/z"}}),
          false, GHSRV_REFUSE_CONNECT_PROTOCOL, 501, GHSRV_METHOD_CONNECT,
          GHSRV_VERSION_HTTP2, ""},
  };
  for (const auto & row : rows) {
    SCOPED_TRACE(row.name);
    script_rig::Rig r;
    GHSRV_ListenerRecord listener;
    std::memset(&listener, 0, sizeof listener);
    listener.protocols = GHSRV_PROTOCOL_HTTP1 | GHSRV_PROTOCOL_HTTP2;
    r.listener = &listener;
    r.include_path = true;
    r.pressed = row.pressed;
    r.websocket.upgrade = [](GHSRV_Request *, void *) {};
    r.Start();
    r.Send(row.bytes);
    r.Run();
    EXPECT_TRUE(r.got.empty());
    ASSERT_EQ(r.reports.Count(), 1u) << "[check: report-refused]";
    const Report p = r.reports.Reports()[0];
    EXPECT_EQ(p.request_id, 1u);
    EXPECT_EQ(p.outcome, GHSRV_REQUEST_ENGINE_ANSWERED);
    EXPECT_EQ(p.refusal, row.refusal) << "[check: report-refused-cause]";
    EXPECT_EQ(p.cancel, GHSRV_CANCEL_NONE);
    EXPECT_EQ(p.status, row.status) << "[check: report-refused-status]";
    EXPECT_EQ(p.method, row.method);
    EXPECT_EQ(p.version, row.version);
    EXPECT_STREQ(p.path, row.path);
    EXPECT_EQ(p.duration_ms, 0u);
  }
}

// A head that never came whole was a request of nobody's, ended by the clock.
TEST(Reports, AHeadThatTookTooLongHasAReport) {
  script_rig::Rig r;
  r.Start();
  r.Send("GET / HTTP/1.1\r\n");
  r.Run();
  r.Advance(r.timeouts.h1_head_ms);
  r.Run();
  ASSERT_EQ(r.reports.Count(), 1u);
  const Report p = r.reports.Reports()[0];
  EXPECT_EQ(p.outcome, GHSRV_REQUEST_ENGINE_ANSWERED);
  EXPECT_EQ(p.refusal, 0);
  EXPECT_EQ(p.cancel, GHSRV_CANCEL_TIMEOUT);
  EXPECT_EQ(p.timeout, GHSRV_TIMEOUT_H1_HEAD) << "[check: report-head-timeout]";
  EXPECT_EQ(p.status, 408);
  // An idle connection that times out had no request.
  script_rig::Rig idle;
  idle.Start();
  idle.Advance(idle.timeouts.h1_idle_ms);
  idle.Run();
  EXPECT_EQ(idle.reports.Count(), 0u);
}

// Memory that runs out for the request itself: it is answered, and reported,
// as the library's.
TEST(Reports, ARequestThatCouldNotBeMadeIsReported) {
  int refused = 0;
  size_t window = 0;
  for (long n = -1; n < static_cast<long>(window) || n < 0; n++) {
    counting_allocator::Counting mem;
    {
      script_rig::Rig r;
      r.allocator = &mem.allocator;
      r.Start();
      const size_t base = mem.allocations.load();
      mem.fail_at = n < 0 ? -1 : static_cast<long>(base) + n;
      r.Send(script_rig::Get());
      r.Run();
      if (n < 0) {
        window = mem.allocations.load() - base;
      }
      mem.fail_at = -1;
      const uint64_t dropped = r.counted.reports_dropped;
      if (r.got.empty() && r.d == nullptr && r.reports.Count() == 0) {
        continue; // the connection's own buffer was refused
      }
      if (r.got.empty()) {
        ASSERT_EQ(r.reports.Count() + dropped, 1u) << "allocation " << n;
        if (dropped == 0) {
          const Report p = r.reports.Reports()[0];
          EXPECT_EQ(p.refusal, GHSRV_REFUSE_OUT_OF_MEMORY)
              << "[check: report-out-of-memory]";
          EXPECT_EQ(p.status, 503);
          EXPECT_EQ(p.outcome, GHSRV_REQUEST_ENGINE_ANSWERED);
          refused++;
        }
      }
    }
    EXPECT_EQ(mem.allocations.load(), mem.frees.load()) << "allocation " << n;
  }
  EXPECT_GT(refused, 1);
}

// A hook may answer other requests of the connection, which then have theirs.
TEST(Reports, AHookMayMakeRequestCalls) {
  script_rig::Rig r;
  GHSRV_ListenerRecord listener;
  std::memset(&listener, 0, sizeof listener);
  listener.protocols = GHSRV_PROTOCOL_HTTP2;
  r.listener = &listener;
  std::vector<uint64_t> order;
  int inside = 0;
  r.reports.then = [&](const Report & p) {
    EXPECT_EQ(inside++, 0);
    order.push_back(p.request_id);
    if (p.request_id < 3) {
      EXPECT_EQ(Respond(r.got[p.request_id], 200, 1), GHSRV_OK);
    }
    inside--;
  };
  r.Start();
  r.Send(h2rig::Preface() + h2rig::SettingsAck() +
      h2rig::Headers(1, h2rig::Get()) + h2rig::Headers(3, h2rig::Get()) +
      h2rig::Headers(5, h2rig::Get()));
  r.Run();
  ASSERT_EQ(r.got.size(), 3u);
  ASSERT_EQ(Respond(r.got[0], 200, 1), GHSRV_OK);
  r.Run();
  EXPECT_EQ(order, (std::vector<uint64_t>{1, 2, 3}));
  EXPECT_EQ(r.d->session->live_count, 0u);
  EXPECT_EQ(r.SessionPending(), 0u) << "what the hook answered was sent";
}

// What the application's own call ends is given once the call has returned, by
// the loop: the application may hold a lock of its own over the call, and its
// hook may take the same one.
TEST(Reports, AHookNeverRunsInsideTheApplicationsCall) {
  struct Row {
    const char * what;
    std::function<GHSRV_Result(GHSRV_Request *)> call;
    bool last; // the peer has said its last: the connection ends with it
  } rows[] = {
      {"respond", [](GHSRV_Request * q) { return Respond(q, 204, 1); }, false},
      {"the last write",
          [](GHSRV_Request * q) {
            EXPECT_EQ(Respond(q, 200, 0), GHSRV_OK);
            return ghsrv_request_write(q, "x", 1, 1, nullptr);
          },
          false},
      {"finish",
          [](GHSRV_Request * q) {
            EXPECT_EQ(Respond(q, 200, 0), GHSRV_OK);
            return ghsrv_request_finish(q, nullptr, 0, nullptr);
          },
          false},
      {"abort",
          [](GHSRV_Request * q) { return ghsrv_request_abort(q, nullptr); },
          false},
      {"respond, and the connection ends",
          [](GHSRV_Request * q) { return Respond(q, 204, 1); }, true},
  };
  for (const Row & row : rows) {
    SCOPED_TRACE(row.what);
    script_rig::Rig r;
    bool in_call = false;
    int inside = 0;
    std::string order;
    r.reports.then = [&](const Report &) {
      inside += in_call;
      order += 'r';
    };
    r.reports.then_connection = [&](const GHSRV_ConnectionReport &) {
      inside += in_call;
      order += 'c';
    };
    r.Start();
    r.Send(script_rig::Get());
    if (row.last) {
      ASSERT_EQ(gnio_script_fin(r.script), GNIO_OK);
    }
    r.Run();
    ASSERT_EQ(r.got.size(), 1u);
    in_call = true;
    EXPECT_EQ(row.call(r.got[0]), GHSRV_OK);
    in_call = false;
    EXPECT_EQ(inside, 0) << "[check: report-inside-a-call]";
    r.Spin();
    EXPECT_EQ(order, row.last ? "rc" : "r")
        << "[check: report-after-the-call]";
  }
}

// The facts and the label are those of the request's end, not of the time its
// report is given: a label given between the two is refused.
TEST(Reports, TheLabelIsFixedWhenTheRequestEnds) {
  script_rig::Rig r;
  std::vector<std::string> labels;
  r.reports.then = [&](const Report & p) { labels.push_back(p.label); };
  r.Start();
  r.Send(script_rig::Get());
  r.Run();
  ASSERT_EQ(r.got.size(), 1u);
  EXPECT_EQ(ghsrv_request_set_label(r.got[0], "/first"), GHSRV_OK);
  EXPECT_EQ(ghsrv_request_set_label(r.got[0], "/in-time"), GHSRV_OK);
  EXPECT_EQ(Respond(r.got[0], 204, 1), GHSRV_OK);
  EXPECT_EQ(ghsrv_request_set_label(r.got[0], "/late"), GHSRV_ERR_INVALID)
      << "[check: report-label-late]";
  EXPECT_EQ(ghsrv_request_set_label(r.got[0], nullptr), GHSRV_ERR_INVALID);
  r.Spin();
  EXPECT_EQ(labels, (std::vector<std::string>{"/in-time"}))
      << "[check: report-label-fixed]";
}

// A hook that ends the connection it is told of, with no other frame of the
// connection's below it.
TEST(Reports, AHookMayEndTheConnection) {
  script_rig::Rig r;
  r.reports.then = [&](const Report &) {
    ASSERT_NE(r.conn, nullptr);
    (void)gnio_conn_close(r.conn, GNIO_END_LOCAL);
  };
  r.Start();
  r.Send(script_rig::Get());
  r.Run();
  ASSERT_EQ(r.got.size(), 1u);
  EXPECT_EQ(Respond(r.got[0], 200, 1), GHSRV_OK);
  EXPECT_FALSE(r.Ended());
  r.Spin();
  EXPECT_TRUE(r.Ended());
  EXPECT_EQ(r.reports.Count(), 1u);
}

// ---- A connection ----------------------------------------------------------------------

// The peer chooses the error code of its GOAWAY. A report has the registered
// ones (RFC 9113 section 7) by their numbers and all others as one.
TEST(Reports, AnErrorCodeOfNoRegistryIsOther) {
  for (const uint32_t code :
      {0u, 1u, 8u, 13u, 14u, 15u, 255u, 0xDEADBEEFu, 0xFFFFFFFFu}) {
    SCOPED_TRACE(code);
    script_rig::Rig r;
    GHSRV_ListenerRecord listener;
    std::memset(&listener, 0, sizeof listener);
    listener.protocols = GHSRV_PROTOCOL_HTTP2;
    r.listener = &listener;
    r.Start();
    r.Send(h2rig::Preface() + h2rig::SettingsAck() + h2rig::Goaway(0, code));
    r.Run();
    ASSERT_EQ(gnio_script_fin(r.script), GNIO_OK);
    r.Run();
    ASSERT_EQ(r.reports.ConnectionCount(), 1u);
    const GHSRV_ConnectionReport p = r.reports.Connections()[0];
    EXPECT_EQ(p.cause, GHSRV_CONNECTION_GOAWAY_RECEIVED);
    EXPECT_EQ(p.h2_code, code <= 13 ? code : GHSRV_H2_CODE_OTHER)
        << "[check: report-h2-code]";
  }
}

TEST(Reports, EveryFieldOfAConnectionIsItsOwnFact) {
  Conn c;
  GHSRV_ConnectionFacts & f = c.conn->facts;
  c.conn->requests = 3;
  c.conn->resumed = 1;
  f.bytes_in = 11;
  f.bytes_out = 12;
  f.duration_ms = 13;
  f.protocol = GHSRV_SERVED_HOOK;
  f.reason = GNIO_END_READ_STALL;
  f.timed_out = 1;
  f.timer = GNIO_TIMEOUT_READ_RATE;
  f.end.cause = GHSRV_CONNECTION_LIMIT;
  f.end.timeout = GHSRV_TIMEOUT_WS_PING;
  f.end.limit = GHSRV_LIMIT_METHOD;
  f.end.refusal = GHSRV_REFUSE_TARGET;
  f.end.h2_code = 7;
  f.end.status = 414;
  f.upgraded = 1;
  f.tls = 1;
  f.tls_failure = GTLS_ERR_CLOSED;
  f.tls_alert = 40;
  f.client_auth = GTLS_CLIENT_AUTH_REFUSED;
  f.tls_version = 0x0303;
  f.tls_suite = 0xC02B;
  f.has_addresses = 1;
  ASSERT_EQ(gcu_socket_address_parse(&f.peer, "192.0.2.9", 4711),
      GCU_SOCKET_OK);
  ASSERT_EQ(gcu_socket_address_parse(&f.local, "2001:db8::1", 443),
      GCU_SOCKET_OK);
  alignas(GHSRV_ConnectionReport) unsigned char a[sizeof(
      GHSRV_ConnectionReport)],
      b[sizeof(GHSRV_ConnectionReport)];
  std::memset(a, 0x00, sizeof a);
  std::memset(b, 0xFF, sizeof b);
  ghsrv_report_connection(c.conn, reinterpret_cast<GHSRV_ConnectionReport *>(a));
  ghsrv_report_connection(c.conn, reinterpret_cast<GHSRV_ConnectionReport *>(b));
  EXPECT_EQ(std::memcmp(a, b, sizeof a), 0)
      << "[check: report-connection-zeroed]";
  GHSRV_ConnectionReport r;
  std::memcpy(&r, a, sizeof r);
  EXPECT_EQ(r.size, sizeof r);
  EXPECT_EQ(r.connection_id, 1u);
  EXPECT_EQ(r.requests, 3u);
  EXPECT_EQ(r.bytes_in, 11u);
  EXPECT_EQ(r.bytes_out, 12u);
  EXPECT_EQ(r.duration_ms, 13u);
  EXPECT_EQ(r.protocol, GHSRV_SERVED_HOOK);
  EXPECT_EQ(r.reason, GNIO_END_READ_STALL);
  EXPECT_TRUE(r.timed_out);
  EXPECT_EQ(r.timer, GNIO_TIMEOUT_READ_RATE);
  EXPECT_EQ(r.cause, GHSRV_CONNECTION_LIMIT);
  EXPECT_EQ(r.timeout, GHSRV_TIMEOUT_WS_PING);
  EXPECT_EQ(r.limit, GHSRV_LIMIT_METHOD);
  EXPECT_EQ(r.refusal, GHSRV_REFUSE_TARGET);
  EXPECT_EQ(r.h2_code, 7u);
  EXPECT_EQ(r.status, 414);
  EXPECT_TRUE(r.upgraded);
  EXPECT_TRUE(r.tls);
  EXPECT_TRUE(r.resumed);
  EXPECT_EQ(r.tls_failure, GTLS_ERR_CLOSED);
  EXPECT_EQ(r.tls_alert, 40u);
  EXPECT_EQ(r.client_auth, GTLS_CLIENT_AUTH_REFUSED);
  EXPECT_EQ(r.tls_version, 0x0303);
  EXPECT_EQ(r.tls_suite, 0xC02B);
  EXPECT_TRUE(r.has_addresses);
  EXPECT_EQ(std::memcmp(r.peer.bytes, f.peer.bytes, 16), 0);
  EXPECT_EQ(r.peer.port, 4711);
  EXPECT_EQ(std::memcmp(r.local.bytes, f.local.bytes, 16), 0);
  EXPECT_EQ(r.local.port, 443);
  EXPECT_STREQ(r.listener, "front");
  // What a timer that did not end it was, is not said.
  f.timed_out = 0;
  f.has_addresses = 0;
  ghsrv_report_connection(c.conn, &r);
  EXPECT_EQ(r.timer, 0) << "[check: report-timer-unasked]";
  EXPECT_FALSE(r.has_addresses);
  EXPECT_EQ(r.peer.port, 0);
}

// It comes last, from a fiber's stack too, and only for one that ended.
TEST(Reports, AConnectionIsReportedAfterItsRequests) {
  NEEDS_FIBERS();
  for (bool fiber : {false, true}) {
    Conn c;
    std::vector<int> order;
    c.seen.then = [&](const Report &) { order.push_back(1); };
    c.seen.then_connection = [&](const GHSRV_ConnectionReport & r) {
      order.push_back(2);
      EXPECT_EQ(r.requests, 2u);
    };
    const std::function<void()> end = [&] {
      ASSERT_NE(c.Refused(400), nullptr);
      ASSERT_NE(c.Refused(401), nullptr);
      c.conn->has_ended = 1;
      c.Close();
    };
    if (fiber) {
      OnFiber(end);
      EXPECT_TRUE(order.empty());
      c.Spin();
    } else {
      end();
    }
    EXPECT_EQ(order, (std::vector<int>{1, 1, 2})) << fiber;
    EXPECT_EQ(c.counts.hook_calls[GHSRV_HOOK_CONNECTION], 1u);
  }
  Conn c;
  c.Close();
  EXPECT_EQ(c.seen.ConnectionCount(), 0u)
      << "[check: report-connection-unended]";
}

// Each hook without the other: the connection's still knows its requests.
TEST(Reports, EitherHookAlone) {
  for (bool requests : {false, true}) {
    Conn c;
    c.seen.requests_begun = 0;
    if (requests) {
      c.observer.config.on_connection = nullptr;
    } else {
      c.observer.config.on_request = nullptr;
    }
    EXPECT_TRUE(ghsrv_observer_wants(&c.observer));
    (void)c.Refused(400);
    EXPECT_EQ(ghsrv_observed_request_id(c.conn), 2u);
    c.conn->has_ended = 1;
    c.Close();
    EXPECT_EQ(c.seen.Count(), requests ? 1u : 0u);
    ASSERT_EQ(c.seen.ConnectionCount(), requests ? 0u : 1u);
    if (!requests) {
      EXPECT_EQ(c.seen.Connections()[0].requests, 2u)
          << "[check: report-connection-counts]";
    }
    EXPECT_EQ(c.counts.reports_dropped, 0u);
  }
}

namespace {

// How a connection over the scripted peer ended, and what is said of it.
struct EndCase {
  const char * name;
  std::function<void(script_rig::Rig &)> drive;
  GHSRV_ServedProtocol protocol;
  GNIO_EndReason reason;
  GHSRV_ConnectionCause cause;
  GHSRV_TimeoutKind timeout;
  GHSRV_LimitKind limit;
  unsigned status;
  uint32_t h2_code;
  int timer;             // -1 for none
  uint64_t requests;
  bool upgraded = false;
  size_t window = GNIO_SCRIPT_UNLIMITED;
  bool rate = false; // the write rule's rate decides, not its stall
  size_t body = 100; // the response's
};

constexpr auto kNoTimeout = static_cast<GHSRV_TimeoutKind>(0);

const std::string kUpgrade =
    "GET / HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\n"
    "Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
    "Sec-WebSocket-Version: 13\r\n\r\n";

} // namespace

TEST(Reports, HowEachConnectionEnded) {
  using script_rig::Get;
  using script_rig::Rig;
  const std::string h2 = h2rig::Preface() + h2rig::SettingsAck();
  const EndCase cases[] = {
      {"a response that closes it",
          [](Rig & r) {
            r.Send(Get("Connection: close\r\n"));
            r.Run();
            (void)gnio_script_fin(r.script);
          },
          GHSRV_SERVED_HTTP1, GNIO_END_CLOSED, GHSRV_CONNECTION_NONE,
          kNoTimeout, GHSRV_LIMIT_NONE, 200, 0, -1, 1},
      {"the bounded read after it",
          [](Rig & r) {
            r.Send(Get("Connection: close\r\n"));
            r.Run();
            r.Advance(r.timeouts.linger_ms);
          },
          GHSRV_SERVED_HTTP1, GNIO_END_LINGER_TIMEOUT, GHSRV_CONNECTION_NONE,
          kNoTimeout, GHSRV_LIMIT_NONE, 200, 0, -1, 1},
      {"the peer closes an idle one",
          [](Rig & r) {
            r.Send(Get());
            r.Run();
            (void)gnio_script_fin(r.script);
          },
          GHSRV_SERVED_HTTP1, GNIO_END_CLOSED, GHSRV_CONNECTION_PEER_CLOSED,
          kNoTimeout, GHSRV_LIMIT_NONE, 0, 0, -1, 1},
      {"the peer resets an idle one",
          [](Rig & r) {
            r.Send(Get() + Get());
            r.Run();
            (void)gnio_script_reset(r.script);
          },
          GHSRV_SERVED_HTTP1, GNIO_END_RESET, GHSRV_CONNECTION_PEER_RESET,
          kNoTimeout, GHSRV_LIMIT_NONE, 0, 0, -1, 2},
      {"the peer resets one that was closing",
          [](Rig & r) {
            r.Send(Get("Connection: close\r\n"));
            r.Run();
            (void)gnio_script_reset(r.script);
          },
          GHSRV_SERVED_HTTP1, GNIO_END_RESET, GHSRV_CONNECTION_PEER_RESET,
          kNoTimeout, GHSRV_LIMIT_NONE, 200, 0, -1, 1},
      {"idle too long",
          [](Rig & r) {
            r.Send(Get());
            r.Run();
            r.Advance(r.timeouts.h1_idle_ms);
            r.Run();
            (void)gnio_script_fin(r.script);
          },
          GHSRV_SERVED_HTTP1, GNIO_END_CLOSED, GHSRV_CONNECTION_TIMEOUT,
          GHSRV_TIMEOUT_H1_IDLE, GHSRV_LIMIT_NONE, 0, 0, -1, 1},
      {"a malformed request, then a reset",
          [](Rig & r) {
            r.Send("GET / HTTP/1.1\r\n\r\n");
            r.Run();
            (void)gnio_script_reset(r.script);
          },
          GHSRV_SERVED_HTTP1, GNIO_END_RESET, GHSRV_CONNECTION_CODEC_ERROR,
          kNoTimeout, GHSRV_LIMIT_NONE, 400, 0, -1, 1},
      {"the tail of the last response is not read",
          [](Rig & r) {
            r.Send(Get("Connection: close\r\n"));
            r.Run();
            r.Advance(
                r.timeouts.write_rate_grace_ms + r.timeouts.write_stall_ms);
          },
          GHSRV_SERVED_HTTP1, GNIO_END_WRITE_STALL, GHSRV_CONNECTION_TIMEOUT,
          GHSRV_TIMEOUT_WRITE_PROGRESS, GHSRV_LIMIT_NONE, 200, 0,
          GNIO_TIMEOUT_WRITE_STALL, 1, false, 20},
      {"the tail of the last response is read too slowly",
          [](Rig & r) {
            r.Send(Get("Connection: close\r\n"));
            r.Run();
            r.Advance(r.timeouts.write_rate_grace_ms +
                r.timeouts.write_rate_window_ms);
          },
          GHSRV_SERVED_HTTP1, GNIO_END_WRITE_RATE, GHSRV_CONNECTION_TIMEOUT,
          GHSRV_TIMEOUT_WRITE_PROGRESS, GHSRV_LIMIT_NONE, 200, 0,
          GNIO_TIMEOUT_WRITE_RATE, 1, false, 20, true},
      {"a response that is not read, cut off by HTTP's own clock",
          [](Rig & r) {
            r.Send(Get());
            r.Run();
            r.Advance(
                r.timeouts.write_rate_grace_ms + r.timeouts.write_stall_ms);
          },
          GHSRV_SERVED_HTTP1, GNIO_END_LOCAL, GHSRV_CONNECTION_TIMEOUT,
          GHSRV_TIMEOUT_WRITE_PROGRESS, GHSRV_LIMIT_NONE, 0, 0,
          GNIO_TIMEOUT_DEADLINE, 1, false, 20, false, size_t{1} << 20},
      {"nothing was ever said, and the peer goes",
          [](Rig & r) { (void)gnio_script_reset(r.script); },
          GHSRV_SERVED_NONE, GNIO_END_RESET, GHSRV_CONNECTION_PEER_RESET,
          kNoTimeout, GHSRV_LIMIT_NONE, 0, 0, -1, 0},
      {"a GOAWAY with a code",
          [h2](Rig & r) {
            r.Send(h2 +
                h2rig::MakeFrame(GHTTP_H2_GOAWAY, 0, 0,
                    std::string("\0\0\0\0\0\0\0\x0b", 8)));
            r.Run();
            (void)gnio_script_fin(r.script);
          },
          GHSRV_SERVED_HTTP2, GNIO_END_CLOSED,
          GHSRV_CONNECTION_GOAWAY_RECEIVED, kNoTimeout, GHSRV_LIMIT_NONE, 0,
          GHTTP_H2_ENHANCE_YOUR_CALM, -1, 0},
      {"a WebSocket, closed in order",
          [](Rig & r) {
            r.Send(kUpgrade);
            r.Run();
            r.Send(std::string("\x88\x82\0\0\0\0\x03\xe8", 8));
            r.Run();
            (void)gnio_script_fin(r.script);
          },
          GHSRV_SERVED_HTTP1, GNIO_END_CLOSED, GHSRV_CONNECTION_NONE,
          kNoTimeout, GHSRV_LIMIT_NONE, 0, 0, -1, 1, true},
  };
  for (const EndCase & k : cases) {
    SCOPED_TRACE(k.name);
    Rig r(k.window);
    GHSRV_ListenerRecord listener;
    std::memset(&listener, 0, sizeof listener);
    listener.protocols = GHSRV_PROTOCOL_HTTP1 | GHSRV_PROTOCOL_HTTP2;
    r.listener = &listener;
    r.websocket.user = &r;
    r.websocket.upgrade = [](GHSRV_Request * q, void * u) {
      // Held until the rig goes: to let go of an open one is to end it.
      static_cast<Rig *>(u)->got.push_back(q);
      EXPECT_EQ(ghsrv_ws_accept(q, nullptr,
                    [](GHSRV_Request *, GHSRV_Result result, unsigned, void *) {
                      EXPECT_EQ(result, GHSRV_OK);
                    },
                    nullptr, nullptr),
          GHSRV_OK);
    };
    r.on_request = [&r, &k](GHSRV_Request * q) {
      r.Answer(q, script_rig::Pattern(k.body));
      ghsrv_request_release(q);
    };
    if (!k.rate) {
      r.timeouts.write_rate_window_ms = 120000;
    }
    r.Start();
    k.drive(r);
    r.Run();
    ASSERT_TRUE(r.Ended());
    ASSERT_EQ(r.reports.ConnectionCount(), 1u);
    const GHSRV_ConnectionReport p = r.reports.Connections()[0];
    EXPECT_EQ(p.protocol, k.protocol) << "[check: report-protocol]";
    EXPECT_EQ(p.reason, k.reason) << "[check: report-reason]";
    EXPECT_EQ(p.reason, r.end_reason);
    EXPECT_EQ(p.cause, k.cause) << "[check: report-connection-cause]";
    EXPECT_EQ(p.timeout, k.timeout) << "[check: report-connection-timeout]";
    EXPECT_EQ(p.limit, k.limit);
    EXPECT_EQ(p.status, k.status) << "[check: report-connection-status]";
    EXPECT_EQ(p.h2_code, k.h2_code);
    EXPECT_EQ(p.timed_out, k.timer >= 0) << "[check: report-timed-out]";
    if (k.timer >= 0) {
      EXPECT_EQ(p.timer, k.timer) << "[check: report-timer]";
    }
    EXPECT_EQ(p.requests, k.requests);
    EXPECT_EQ(p.upgraded, k.upgraded) << "[check: report-upgraded]";
    EXPECT_FALSE(p.tls);
    EXPECT_FALSE(p.has_addresses);
    // The connection layer's timers are counted as this library's rules.
    EXPECT_EQ(r.counted.timeouts[GHSRV_TIMEOUT_LINGER],
        k.reason == GNIO_END_LINGER_TIMEOUT ? 1u : 0u)
        << "[check: count-linger]";
    EXPECT_EQ(r.counted.timeouts[GHSRV_TIMEOUT_WRITE_PROGRESS],
        k.timeout == GHSRV_TIMEOUT_WRITE_PROGRESS ? 1u : 0u)
        << "[check: count-tail]";
  }
}

// A head too slow is answered 408, and that answer is not read: the timer
// named is the one that ended the connection, not the first that ran.
TEST(Reports, TheTimerIsTheOneThatEndedIt) {
  script_rig::Rig r(20);
  r.timeouts.write_rate_window_ms = 120000;
  r.Start();
  r.Send("GET / HTTP/1.1\r\n");
  r.Run();
  r.Advance(r.timeouts.h1_head_ms);
  r.Run();
  ASSERT_FALSE(r.Ended());
  r.Advance(r.timeouts.write_rate_grace_ms + r.timeouts.write_stall_ms);
  r.Run();
  ASSERT_TRUE(r.Ended());
  ASSERT_EQ(r.reports.ConnectionCount(), 1u);
  const GHSRV_ConnectionReport p = r.reports.Connections()[0];
  EXPECT_EQ(p.reason, GNIO_END_WRITE_STALL);
  EXPECT_TRUE(p.timed_out);
  EXPECT_EQ(p.timer, GNIO_TIMEOUT_WRITE_STALL);
  EXPECT_EQ(p.cause, GHSRV_CONNECTION_TIMEOUT);
  EXPECT_EQ(p.timeout, GHSRV_TIMEOUT_H1_HEAD);
  EXPECT_EQ(p.status, 408);
}

// A stop that finds a connection which has said nothing.
TEST(Reports, AStopBeforeAnythingWasSaid) {
  // Without HTTP/1.1 no session stands by for the first octets, and the driver
  // closes the connection itself.
  for (const unsigned protocols : {unsigned{GHSRV_PROTOCOL_HTTP2},
           unsigned{GHSRV_PROTOCOL_HTTP1 | GHSRV_PROTOCOL_HTTP2}}) {
    SCOPED_TRACE(protocols);
    script_rig::Rig r;
    GHSRV_ListenerRecord listener;
    std::memset(&listener, 0, sizeof listener);
    listener.protocols = protocols;
    r.listener = &listener;
    r.Start();
    r.drain_at = r.Now() + 60000;
    r.Call([&] { r.wrapped.on_stop(r.conn, r.d); });
    r.Run();
    (void)gnio_script_fin(r.script);
    r.Run();
    ASSERT_EQ(r.reports.ConnectionCount(), 1u);
    const GHSRV_ConnectionReport p = r.reports.Connections()[0];
    EXPECT_EQ(p.protocol, GHSRV_SERVED_NONE);
    EXPECT_EQ(p.cause, GHSRV_CONNECTION_DRAIN)
        << "[check: report-stop-unsaid]";
  }
}

// A server of two loops whose hook can be held: a connection on the loop that
// is held, another on it, and one on the other loop.
struct HeldHook {
  std::mutex lock;
  std::map<std::string, std::thread::id> ran; // by target, where it was served
  std::atomic<bool> armed{false};
  std::atomic<bool> held{false};
  std::atomic<bool> released{false};
  std::atomic<bool> early{false}; // the held loop served another
  loopback::Server s;
  loopback::Client slow;
  std::vector<std::unique_ptr<loopback::Client>> others;
  loopback::Client * same = nullptr;
  loopback::Client * apart = nullptr;

  static std::string Get(const std::string & target) {
    return "GET " + target + " HTTP/1.1\r\nHost: a\r\n\r\n";
  }
  std::thread::id Where(loopback::Client & c, const std::string & target) {
    EXPECT_TRUE(c.Connect(s.port));
    EXPECT_TRUE(c.Send(Get(target)));
    EXPECT_TRUE(c.ReadUntil(
        [](const std::string & g) { return loopback::HasResponses(g, 1); }));
    std::lock_guard<std::mutex> g(lock);
    return ran[target];
  }

  // Makes the connections, and has the hook of the next request held.
  void Hold() {
    s.threads = 2;
    s.on_request = [this](GHSRV_Request * r) {
      const GHSRV_RequestHead * h = ghsrv_request_head(r);
      const std::string target(h->target, h->target_len);
      {
        std::lock_guard<std::mutex> g(lock);
        ran[target] = std::this_thread::get_id();
      }
      if (target == "/behind" && !released) {
        early = true;
      }
      EXPECT_EQ(Respond(r, 204, 1), GHSRV_OK);
      ghsrv_request_release(r);
    };
    s.reports.then = [this](const GHSRV_RequestReport &) {
      if (armed.exchange(false)) {
        held = true;
        EXPECT_TRUE(wssock::WaitFor([&] { return released.load(); }));
      }
    };
    s.Start();
    const std::thread::id first = Where(slow, "/slow");
    for (int i = 0; i < 64 && (same == nullptr || apart == nullptr); i++) {
      others.push_back(std::make_unique<loopback::Client>());
      const bool there = Where(*others.back(), "/where") == first;
      (there ? same : apart) = others.back().get();
    }
    ASSERT_NE(same, nullptr);
    ASSERT_NE(apart, nullptr);
    // Every report so far is in, so the next is of the next request.
    ASSERT_TRUE(wssock::WaitFor(
        [&] { return s.reports.Count() == 1 + others.size(); }));
    armed = true;
    ASSERT_TRUE(slow.Send(Get("/slow")));
    ASSERT_TRUE(wssock::WaitFor([&] { return held.load(); }));
  }
};

// A hook runs on its connection's loop, so one that takes long holds up that
// loop's other connections, and those of no other loop.
TEST(Reports, ASlowHookStallsItsOwnLoopAlone) {
  HeldHook h;
  h.Hold();
  ASSERT_FALSE(HasFatalFailure());
  ASSERT_TRUE(h.same->Send(HeldHook::Get("/behind")));
  // The other loop serves, and calls the hook, as ever.
  ASSERT_TRUE(h.apart->Send(HeldHook::Get("/apart") + HeldHook::Get("/apart") +
      HeldHook::Get("/apart")));
  const auto four = [](const std::string & g) {
    return loopback::HasResponses(g, 4);
  };
  EXPECT_TRUE(h.apart->ReadUntil(four, 5000)) << "[check: report-slow-hook]";
  EXPECT_TRUE(wssock::WaitFor(
      [&] { return h.s.reports.Count() == 1 + h.others.size() + 4; }, 4000));
  h.released = true;
  const auto two = [](const std::string & g) {
    return loopback::HasResponses(g, 2);
  };
  EXPECT_TRUE(h.same->ReadUntil(two));
  EXPECT_TRUE(h.slow.ReadUntil(two));
  EXPECT_FALSE(h.early);
}

// A stop while a hook is running on a loop: it waits for the hook, and the
// other loop's connections are ended meanwhile.
TEST(Reports, AStopWhileAHookRuns) {
  HeldHook h;
  h.Hold();
  ASSERT_FALSE(HasFatalFailure());
  std::atomic<bool> joined{false};
  std::thread stop([&] {
    EXPECT_EQ(ghsrv_server_stop(h.s.server, 10000), GHSRV_OK);
    EXPECT_EQ(ghsrv_server_join(h.s.server), GHSRV_OK);
    joined = true;
  });
  EXPECT_TRUE(wssock::WaitFor(
      [&] { return h.s.reports.ConnectionCount() > 0; }, 5000));
  EXPECT_FALSE(joined.load());
  h.released = true;
  stop.join();
  h.s.stopped = true;
  EXPECT_EQ(h.s.Stats().connections, 0u);
  EXPECT_EQ(h.s.reports.ConnectionCount(), 1 + h.others.size());
}

// The octets each way and the age, all of them and as they were at its end.
TEST(Reports, AConnectionsOctetsAndAge) {
  script_rig::Rig r;
  r.on_request = [&r](GHSRV_Request * q) {
    r.Answer(q, "hello");
    ghsrv_request_release(q);
  };
  r.Start();
  const std::string sent = script_rig::Get() + script_rig::Get("X: y\r\n");
  r.Send(sent);
  r.Advance(250);
  r.Run();
  const size_t received = r.Received().size();
  ASSERT_GT(received, 0u);
  (void)gnio_script_fin(r.script);
  r.Run();
  ASSERT_EQ(r.reports.ConnectionCount(), 1u);
  const GHSRV_ConnectionReport p = r.reports.Connections()[0];
  EXPECT_EQ(p.bytes_in, sent.size()) << "[check: report-bytes-in]";
  EXPECT_EQ(p.bytes_out, received) << "[check: report-bytes-out]";
  EXPECT_EQ(p.duration_ms, 250u) << "[check: report-age]";
  EXPECT_EQ(p.requests, 2u);
}

// ---- Over sockets --------------------------------------------------------------------------

// The connection's own facts, over TLS, whole and resumed; and the client's.
TEST(Reports, WhatTheConnectionSays) {
  tls_loopback::ServerTls tls;
  GTLS_TicketKey key{};
  SealTickets(tls, key);
  GHSRV_ListenerConfig config;
  ghsrv_listener_config_default(&config);
  config.tls = &tls.settings;
  config.net.name = "secure";
  loopback::Server s;
  std::atomic<uint16_t> version{0}, suite{0};
  s.on_request = [&](GHSRV_Request * r) {
    const GHSRV_TlsInfo * info = ghsrv_request_tls(r);
    version = info->version;
    suite = info->suite;
    EXPECT_EQ(Respond(r, 204, 1), GHSRV_OK);
    ghsrv_request_release(r);
  };
  s.Start(&config);
  GTLS_Session * session = nullptr;
  uint16_t port = 0;
  for (bool resumed : {false, true}) {
    tls_loopback::Client c;
    tls_loopback::Offer offer;
    offer.alpn = {"http/1.1"};
    offer.session = session;
    ASSERT_TRUE(c.Connect(s.port, offer));
    GCU_Socket_Address mine;
    ASSERT_TRUE(c.sock.LocalAddress(&mine));
    port = mine.port;
    ASSERT_TRUE(c.Send("GET / HTTP/1.1\r\nHost: toy.test:" +
        std::to_string(s.port) + "\r\n\r\n"));
    ASSERT_TRUE(c.ReadUntil("204"));
    ASSERT_TRUE(wssock::WaitFor(
        [&] { return s.reports.Count() == (resumed ? 2u : 1u); }));
    const Report p = s.reports.Reports()[resumed];
    EXPECT_TRUE(p.tls);
    EXPECT_TRUE(p.https);
    EXPECT_EQ(p.resumed, resumed) << "[check: report-resumed]";
    EXPECT_EQ(p.tls_version, version.load());
    EXPECT_EQ(p.tls_version, 0x0304) << "[check: report-tls-version]";
    EXPECT_EQ(p.tls_suite, suite.load());
    EXPECT_NE(p.tls_suite, 0);
    EXPECT_EQ(p.client_auth, GTLS_CLIENT_AUTH_NOT_REQUESTED);
    EXPECT_STREQ(p.listener, "secure");
    EXPECT_EQ(p.connection_id, resumed ? 2u : 1u)
        << "[check: report-connection-id]";
    EXPECT_EQ(p.request_id, resumed ? 2u : 1u);
    EXPECT_EQ(p.client_source, GHSRV_CLIENT_DIRECT);
    ASSERT_TRUE(p.has_client);
    EXPECT_EQ(p.client.port, port) << "[check: report-client]";
    if (!resumed) {
      ASSERT_TRUE(c.Until([&] {
        return gtls_conn_session(c.conn, 0, &session) == GTLS_OK;
      }));
    }
  }
  gtls_session_free(session);
  ASSERT_TRUE(
      wssock::WaitFor([&] { return s.reports.ConnectionCount() == 2; }));
  std::vector<GHSRV_ConnectionReport> ends = s.reports.Connections();
  std::sort(ends.begin(), ends.end(),
      [](const auto & a, const auto & b) {
        return a.connection_id < b.connection_id;
      });
  for (int i = 0; i < 2; i++) {
    const GHSRV_ConnectionReport & p = ends[i];
    EXPECT_EQ(p.connection_id, i + 1u);
    EXPECT_EQ(p.protocol, GHSRV_SERVED_HTTP1);
    EXPECT_TRUE(p.tls);
    EXPECT_EQ(p.resumed, i == 1) << "[check: report-connection-resumed]";
    EXPECT_EQ(p.tls_version, 0x0304)
        << "[check: report-connection-tls-version]";
    EXPECT_EQ(p.tls_suite, suite.load())
        << "[check: report-connection-tls-suite]";
    EXPECT_EQ(p.tls_failure, GTLS_OK);
    EXPECT_EQ(p.client_auth, GTLS_CLIENT_AUTH_NOT_REQUESTED);
    EXPECT_STREQ(p.listener, "secure");
    ASSERT_TRUE(p.has_addresses);
    EXPECT_EQ(p.local.port, s.port) << "[check: report-connection-local]";
    EXPECT_NE(p.peer.port, s.port);
  }
  EXPECT_EQ(ends[1].peer.port, port) << "[check: report-connection-peer]";
}

// A handshake that fails is a connection that ended, with TLS's word for it;
// and one of an application's own protocol is reported as that.
TEST(Reports, AFailedHandshakeAndAnotherProtocol) {
  tls_loopback::ServerTls tls;
  GTLS_TicketKey key{};
  SealTickets(tls, key);
  GHSRV_ListenerConfig config;
  ghsrv_listener_config_default(&config);
  config.tls = &tls.settings;
  const GHSRV_ProtocolHook hook = {"mine",
      [](void *, const GNIO_ConnInfo *, GNIO_ConnHandler * h, void **) {
        h->on_data = [](GNIO_Conn * c, void *, const uint8_t *, size_t) {
          (void)gnio_conn_close(c, GNIO_END_LOCAL);
        };
        return GNIO_OK;
      },
      nullptr};
  config.hooks = &hook;
  config.hook_count = 1;
  loopback::Server s;
  s.Start(&config);
  {
    loopback::Client c;
    ASSERT_TRUE(c.Connect(s.port));
    ASSERT_TRUE(c.Send(script_rig::Get()));
    (void)c.ReadToEnd();
  }
  ASSERT_TRUE(
      wssock::WaitFor([&] { return s.reports.ConnectionCount() == 1; }));
  const GHSRV_ConnectionReport failed = s.reports.Connections()[0];
  EXPECT_EQ(failed.protocol, GHSRV_SERVED_NONE);
  EXPECT_EQ(failed.reason, GNIO_END_TLS_FAILED);
  EXPECT_TRUE(failed.tls) << "[check: report-connection-tls]";
  EXPECT_NE(failed.tls_failure, GTLS_OK) << "[check: report-tls-failure]";
  EXPECT_NE(failed.tls_alert, 0u) << "[check: report-tls-alert]";
  EXPECT_EQ(failed.tls_version, 0);
  EXPECT_EQ(failed.requests, 0u);
  GTLS_Session * session = nullptr;
  for (bool resumed : {false, true}) {
    tls_loopback::Client c;
    tls_loopback::Offer offer;
    offer.alpn = {"mine"};
    offer.session = session;
    ASSERT_TRUE(c.Connect(s.port, offer));
    if (!resumed) {
      ASSERT_TRUE(c.Until([&] {
        return gtls_conn_session(c.conn, 0, &session) == GTLS_OK;
      }));
    }
    ASSERT_TRUE(c.Send("x"));
    const size_t n = resumed ? 3 : 2;
    ASSERT_TRUE(
        wssock::WaitFor([&] { return s.reports.ConnectionCount() == n; }));
    const GHSRV_ConnectionReport p = s.reports.Connections()[n - 1];
    EXPECT_EQ(p.protocol, GHSRV_SERVED_HOOK);
    EXPECT_EQ(p.reason, GNIO_END_LOCAL);
    EXPECT_EQ(p.cause, GHSRV_CONNECTION_NONE);
    EXPECT_EQ(p.resumed, resumed) << "[check: report-hook-resumed]";
    EXPECT_EQ(p.tls_version, 0x0304);
  }
  gtls_session_free(session);
}

// The bounded read after an application's own protocol closed is a rule of
// that protocol's: it is not one of HTTP's timeouts.
TEST(Reports, AnotherProtocolsLingerIsNotHttps) {
  tls_loopback::ServerTls tls;
  GHSRV_ListenerConfig config;
  ghsrv_listener_config_default(&config);
  config.tls = &tls.settings;
  const GHSRV_ProtocolHook hook = {"mine",
      [](void *, const GNIO_ConnInfo *, GNIO_ConnHandler * h, void **) {
        h->on_data = [](GNIO_Conn * c, void *, const uint8_t *, size_t) {
          (void)gnio_conn_close_staged(c, 50, 65536);
        };
        return GNIO_OK;
      },
      nullptr};
  config.hooks = &hook;
  config.hook_count = 1;
  loopback::Server s;
  s.Start(&config);
  tls_loopback::Client c;
  tls_loopback::Offer offer;
  offer.alpn = {"mine"};
  ASSERT_TRUE(c.Connect(s.port, offer));
  ASSERT_TRUE(c.Send("x"));
  ASSERT_TRUE(
      wssock::WaitFor([&] { return s.reports.ConnectionCount() == 1; }));
  const GHSRV_ConnectionReport p = s.reports.Connections()[0];
  EXPECT_EQ(p.protocol, GHSRV_SERVED_HOOK);
  EXPECT_EQ(p.reason, GNIO_END_LINGER_TIMEOUT);
  GHSRV_ServerStats st;
  ASSERT_EQ(ghsrv_server_stats(s.server, &st), GHSRV_OK);
  EXPECT_EQ(st.counts.timeouts[GHSRV_TIMEOUT_LINGER], 0u)
      << "[check: hook-linger-counted]";
  EXPECT_EQ(p.timeout, 0);
}

// A protocol of the application's that goes on after one of its timers and
// ends at another: the timer named is the one it ended at.
TEST(Reports, AnotherProtocolsLastTimerIsTheOneNamed) {
  tls_loopback::ServerTls tls;
  GHSRV_ListenerConfig config;
  ghsrv_listener_config_default(&config);
  config.tls = &tls.settings;
  const GHSRV_ProtocolHook hook = {"mine",
      [](void *, const GNIO_ConnInfo *, GNIO_ConnHandler * h, void **) {
        h->on_data = [](GNIO_Conn * c, void *, const uint8_t *, size_t) {
          GNIO_Progress rule{};
          rule.stall_ms = 20;
          EXPECT_EQ(gnio_conn_set_read_progress(c, &rule), GNIO_OK);
        };
        h->on_timeout = [](GNIO_Conn * c, void *, GNIO_Timeout which) {
          if (which == GNIO_TIMEOUT_READ_STALL) {
            (void)gnio_conn_set_read_progress(c, nullptr);
            (void)gnio_conn_set_deadline(c, gnio_conn_now_ms(c) + 20);
          } else {
            (void)gnio_conn_close(c, GNIO_END_DEADLINE);
          }
        };
        return GNIO_OK;
      },
      nullptr};
  config.hooks = &hook;
  config.hook_count = 1;
  loopback::Server s;
  s.Start(&config);
  tls_loopback::Client c;
  tls_loopback::Offer offer;
  offer.alpn = {"mine"};
  ASSERT_TRUE(c.Connect(s.port, offer));
  ASSERT_TRUE(c.Send("x"));
  ASSERT_TRUE(
      wssock::WaitFor([&] { return s.reports.ConnectionCount() == 1; }));
  const GHSRV_ConnectionReport p = s.reports.Connections()[0];
  EXPECT_EQ(p.reason, GNIO_END_DEADLINE);
  EXPECT_TRUE(p.timed_out);
  EXPECT_EQ(p.timer, GNIO_TIMEOUT_DEADLINE) << "[check: report-last-timer]";
}

// The application closes a connection of its own protocol from its own code,
// outside any of the protocol's callbacks.
TEST(Reports, AnotherProtocolsCloseIsReportedAfterIt) {
  tls_loopback::ServerTls tls;
  GHSRV_ListenerConfig config;
  ghsrv_listener_config_default(&config);
  config.tls = &tls.settings;
  struct Mine {
    std::atomic<GNIO_Conn *> conn{nullptr};
    std::atomic<GCU_Loop *> loop{nullptr};
    std::atomic<bool> in_call{false};
    std::atomic<int> inside{0};
    GCU_Loop_Op op;
  } mine;
  const GHSRV_ProtocolHook hook = {"mine",
      [](void * u, const GNIO_ConnInfo * info, GNIO_ConnHandler * h, void ** x) {
        static_cast<Mine *>(u)->loop = gnio_loop_cutil(info->loop);
        *x = u;
        h->on_data = [](GNIO_Conn * c, void * m, const uint8_t *, size_t) {
          static_cast<Mine *>(m)->conn = c;
        };
        return GNIO_OK;
      },
      &mine};
  config.hooks = &hook;
  config.hook_count = 1;
  loopback::Server s;
  s.reports.then_connection = [&](const GHSRV_ConnectionReport &) {
    mine.inside += mine.in_call.load();
  };
  s.Start(&config);
  tls_loopback::Client c;
  tls_loopback::Offer offer;
  offer.alpn = {"mine"};
  ASSERT_TRUE(c.Connect(s.port, offer));
  ASSERT_TRUE(c.Send("x"));
  ASSERT_TRUE(wssock::WaitFor([&] { return mine.conn.load() != nullptr; }));
  gcu_loop_op_init(&mine.op, [](GCU_Loop_Op *, void * u) {
    Mine * m = static_cast<Mine *>(u);
    m->in_call = true;
    (void)gnio_conn_close(m->conn, GNIO_END_LOCAL);
    m->in_call = false;
  }, &mine);
  ASSERT_EQ(gcu_loop_post(mine.loop, &mine.op), GCU_LOOP_OK);
  ASSERT_TRUE(
      wssock::WaitFor([&] { return s.reports.ConnectionCount() == 1; }));
  s.StopAndJoin();
  EXPECT_EQ(mine.inside.load(), 0) << "[check: report-inside-a-close]";
}

// Calls made from fibers end requests, and the hooks run off them.
TEST(Reports, WhatAFiberEndsIsReportedOffIt) {
  NEEDS_FIBERS();
  fiberrig::FiberServer f;
  f.serve = [&](GHSRV_Request * r) {
    GHSRV_ResponseHead h = script_rig::Sized(200, 0);
    GHSRV_FiberWake why;
    EXPECT_EQ(ghsrv_fiber_respond(
                  &f.env, r, &h, 1, GHSRV_FIBER_NO_DEADLINE, &why),
        GHSRV_OK);
  };
  std::atomic<int> on_fiber{0};
  f.srv.reports.then = [&](const Report &) {
    on_fiber += gcu_fiber_current() != nullptr;
  };
  f.Start();
  loopback::Client c;
  ASSERT_TRUE(c.Connect(f.srv.port));
  ASSERT_TRUE(c.Send(script_rig::Get() + script_rig::Get()));
  ASSERT_TRUE(c.ReadUntil(
      [](const std::string & s) { return loopback::HasResponses(s, 2); }));
  ASSERT_TRUE(wssock::WaitFor([&] { return f.srv.reports.Count() == 2; }));
  EXPECT_EQ(on_fiber.load(), 0);
}

// The counters of it, by name: three requests, one of them the library's.
TEST(Reports, EachIsCountedByName) {
  loopback::Server s;
  s.on_request = [](GHSRV_Request * r) {
    EXPECT_EQ(Respond(r, 204, 1), GHSRV_OK);
    ghsrv_request_release(r);
  };
  s.Start();
  {
    loopback::Client idle; // a connection, and no request
    ASSERT_TRUE(idle.Connect(s.port));
    ASSERT_TRUE(wssock::WaitFor([&] { return s.Stats().connections == 1; }));
    const counts::Readings open = counts::Read(s.server);
    COUNTER_CONTROL("hook_calls.request", open);
    COUNTER_CONTROL("hook_calls.connection", open);
  }
  {
    loopback::Client c;
    ASSERT_TRUE(c.Connect(s.port));
    ASSERT_TRUE(c.Send(script_rig::Get() + script_rig::Get() +
        "GET / HTTP/1.1\r\n\r\n"));
    ASSERT_TRUE(c.ReadToEnd());
  }
  ASSERT_TRUE(wssock::WaitFor([&] { return s.Stats().connections == 0; }));
  const counts::Readings all = counts::Read(s.server);
  COUNTER_READS("hook_calls.request", all, 3);
  COUNTER_READS("hook_calls.connection", all, 2);
  COUNTER_CONTROL("reports_dropped", all);
  // The number is the observer's; a post that is refused is what moves it.
  GHSRV_ServerStats st = s.Stats();
  EXPECT_EQ(st.counts.hook_calls[GHSRV_HOOK_REQUEST], 3u);
}

// Two requests end on a fiber whose loop then takes no post.
TEST(Reports, ADroppedReportIsCountedByName) {
  NEEDS_FIBERS();
  Conn c;
  loopback::Server s;
  s.observe = false;
  s.config.observe = c.seen.Config();
  s.Start();
  // The server's own observer, over a connection of this test's.
  GHSRV_ObservedConn * conn = nullptr;
  ASSERT_EQ(ghsrv_observed_open(ghsrv_server_observer(s.server),
                ghsrv_allocator_default(), c.loop, "l", &conn),
      GHSRV_OK);
  OnFiber([&] {
    GHSRV_RequestFacts f{};
    f.outcome = GHSRV_REQUEST_ENGINE_ANSWERED;
    ASSERT_NE(ghsrv_observed_refused(conn, &f), nullptr);
    ASSERT_NE(ghsrv_observed_refused(conn, &f), nullptr);
    ghsrv_observed_test_refuse_posts(1);
    ghsrv_observed_close(conn, 0);
    ghsrv_observed_test_refuse_posts(0);
  });
  COUNTER_READS("reports_dropped", counts::Read(s.server), 2);
}

// A server with reports still to give is not destroyed under them.
TEST(Reports, AServerWaitsForItsReports) {
  NEEDS_FIBERS();
  Conn c;
  GHSRV_ServerConfig config;
  ghsrv_server_config_default(&config);
  config.handler = [](GHSRV_Request *, void *) {};
  config.observe = c.seen.Config();
  GHSRV_Server * server = nullptr;
  ASSERT_EQ(ghsrv_server_create(&config, &server), GHSRV_OK);
  GHSRV_ObservedConn * conn = nullptr;
  ASSERT_EQ(ghsrv_observed_open(ghsrv_server_observer(server),
                ghsrv_allocator_default(), c.loop, "l", &conn),
      GHSRV_OK);
  OnFiber([&] {
    GHSRV_RequestFacts f{};
    f.outcome = GHSRV_REQUEST_ENGINE_ANSWERED;
    ASSERT_NE(ghsrv_observed_refused(conn, &f), nullptr);
    ghsrv_observed_close(conn, 0);
  });
  size_t outstanding = 0;
  ASSERT_EQ(ghsrv_server_destroy(server, &outstanding), GHSRV_ERR_REFUSED)
      << "[check: report-destroy-waits]";
  EXPECT_EQ(outstanding, 1u);
  c.Spin();
  EXPECT_EQ(c.seen.Count(), 1u);
  EXPECT_EQ(ghsrv_server_destroy(server, &outstanding), GHSRV_OK);
}

// What the application asks for goes in with the server's configuration, which
// is copied; a filled-in default asks for nothing, the path least of all.
TEST(Reports, WhatTheConfigurationAsksFor) {
  GHSRV_ServerConfig plain;
  std::memset(&plain, 0xff, sizeof plain);
  ghsrv_server_config_default(&plain);
  EXPECT_EQ(plain.observe.on_request, nullptr);
  EXPECT_EQ(plain.observe.on_connection, nullptr);
  EXPECT_EQ(plain.observe.on_event, nullptr);
  EXPECT_EQ(plain.observe.user_data, nullptr);
  EXPECT_FALSE(plain.observe.include_path);

  for (const bool path : {false, true}) {
    SCOPED_TRACE(path);
    reports::Collector seen;
    loopback::Server s;
    s.observe = false;
    s.config.observe = seen.Config(path);
    s.after_create = [&](GHSRV_Server *) {
      // The server has its own copy by now.
      std::memset(&s.config.observe, 0, sizeof s.config.observe);
    };
    std::vector<uint64_t> ids;
    s.on_request = [&](GHSRV_Request * r) {
      ids.push_back(ghsrv_request_id(r));
      EXPECT_EQ(Respond(r, 204, 1), GHSRV_OK);
      ghsrv_request_release(r);
    };
    s.Start();
    loopback::Client c;
    ASSERT_TRUE(c.Connect(s.port));
    ASSERT_TRUE(c.Send(script_rig::Get() +
        script_rig::Get("Connection: close\r\n")));
    ASSERT_TRUE(c.ReadToEnd());
    c.Close();
    ASSERT_TRUE(wssock::WaitFor([&] { return s.Stats().connections == 0; }));
    s.StopAndJoin();
    ASSERT_EQ(seen.Count(), 2u) << "[check: report-config]";
    EXPECT_EQ(ids, (std::vector<uint64_t>{
                       seen.Reports()[0].request_id, seen.Reports()[1].request_id}))
        << "[check: report-request-id]";
    EXPECT_NE(ids[0], 0u);
    EXPECT_EQ(ghsrv_request_id(nullptr), 0u);
    EXPECT_EQ(seen.ConnectionCount(), 1u) << "[check: report-config-connection]";
    ASSERT_EQ(seen.Events().size(), 1u) << "[check: report-config-event]";
    EXPECT_EQ(seen.Events()[0].kind, GHSRV_EVENT_STOP_BEGUN);
    EXPECT_STREQ(seen.Reports()[0].path, path ? "/" : "") << "[check: report-config-path]";
    seen.ExpectMatches(s.Stats().counts);
  }
}

// A server nobody asked reports of: the same, and no hook is called.
TEST(Reports, AServerThatIsNotAskedReportsNothing) {
  loopback::Server s;
  s.observe = false;
  s.on_request = [](GHSRV_Request * r) {
    EXPECT_EQ(ghsrv_request_id(r), 0u);
    EXPECT_EQ(Respond(r, 204, 1), GHSRV_OK);
    ghsrv_request_release(r);
  };
  s.Start();
  loopback::Client c;
  ASSERT_TRUE(c.Connect(s.port));
  ASSERT_TRUE(c.Send(script_rig::Get()));
  ASSERT_TRUE(c.ReadUntil([](const std::string & g) {
    return g.find("\r\n\r\n") != std::string::npos;
  }));
  ASSERT_TRUE(wssock::WaitFor([&] {
    return s.Stats().counts.requests_ended[GHSRV_REQUEST_COMPLETE] == 1;
  }));
  EXPECT_EQ(s.reports.Count(), 0u);
  EXPECT_EQ(s.Stats().counts.hook_calls[GHSRV_HOOK_REQUEST], 0u);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
