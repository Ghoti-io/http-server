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

#include <ghoti.io/cutil/fiber.h>
#include <ghoti.io/tls/session.h>

#include <atomic>
#include <ctime>
#include <functional>
#include <memory>
#include <string>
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
    ghsrv_observed_close(conn);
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

TEST(Reports, EveryFieldIsItsOwnFact) {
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
  ghsrv_observed_deliver(nullptr);
  ghsrv_observed_close(nullptr);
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
  Conn c;
  ASSERT_NE(c.Refused(400), nullptr);
  ASSERT_NE(c.Refused(401), nullptr);
  EXPECT_EQ(c.seen.Count(), 0u) << "before anything asks";
  ghsrv_observed_deliver(c.conn);
  EXPECT_EQ(c.Statuses(), (std::vector<unsigned>{400, 401}));
  EXPECT_EQ(c.counts.hook_calls[GHSRV_HOOK_REQUEST], 2u);
  OnFiber([&] {
    ASSERT_NE(c.Refused(402), nullptr);
    ghsrv_observed_deliver(c.conn);
    ghsrv_observed_deliver(c.conn);
    EXPECT_EQ(c.seen.Count(), 2u) << "[check: report-on-a-fiber]";
  });
  EXPECT_EQ(c.seen.Count(), 2u);
  EXPECT_EQ(gcu_loop_pending(c.loop), 1u) << "one post for them all";
  // What falls due before the loop runs does not pass it.
  ASSERT_NE(c.Refused(403), nullptr);
  ghsrv_observed_deliver(c.conn);
  EXPECT_EQ(c.Statuses(), (std::vector<unsigned>{400, 401, 402, 403}));
  c.Spin();
  EXPECT_EQ(c.seen.Count(), 4u);
  EXPECT_EQ(c.seen.on_fiber, 0);
  // And the next is posted again.
  OnFiber([&] {
    ASSERT_NE(c.Refused(404), nullptr);
    ghsrv_observed_deliver(c.conn);
  });
  c.Spin();
  EXPECT_EQ(c.seen.Count(), 5u) << "[check: report-posted-again]";
}

// A connection that ends on a fiber is reported after it, and until then the
// server is still needed.
TEST(Reports, AnEndedConnectionsReportsHoldTheServer) {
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
  Conn c;
  OnFiber([&] {
    ASSERT_NE(c.Refused(400), nullptr);
    c.Close();
  });
  EXPECT_EQ(gcu_loop_destroy(c.loop), GCU_LOOP_OK);
  c.loop = nullptr;
  EXPECT_EQ(c.seen.Count(), 1u) << "[check: report-loop-destroyed]";
}

// A post that is refused leaves no stack to give them on: they are counted.
TEST(Reports, WhatCannotBePostedIsCountedDropped) {
  Conn c;
  OnFiber([&] {
    ASSERT_NE(c.Refused(400), nullptr);
    ASSERT_NE(c.Refused(401), nullptr);
    ghsrv_observed_test_refuse_posts(1);
    ghsrv_observed_deliver(c.conn);
    ghsrv_observed_test_refuse_posts(0);
  });
  c.Spin();
  EXPECT_EQ(c.seen.Count(), 0u);
  EXPECT_EQ(c.counts.reports_dropped, 2u) << "[check: report-drop-counted]";
  EXPECT_EQ(c.counts.hook_calls[GHSRV_HOOK_REQUEST], 0u);
  ASSERT_NE(c.Refused(402), nullptr);
  ghsrv_observed_deliver(c.conn);
  EXPECT_EQ(c.Statuses(), (std::vector<unsigned>{402}));
  EXPECT_EQ(c.counts.reports_dropped, 2u);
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
      ghsrv_observed_deliver(c.conn);
      EXPECT_EQ(c.seen.Count(), 1u) << "[check: report-reentered]";
      c.Close();
    }
    depth--;
  };
  ASSERT_NE(c.Refused(400), nullptr);
  ghsrv_observed_deliver(c.conn);
  EXPECT_EQ(c.Statuses(), (std::vector<unsigned>{400, 401}));
  EXPECT_EQ(deepest, 1);
}

TEST(Reports, ARefusalWithNoMemoryIsCountedDropped) {
  Conn c;
  c.memory.fail_at = static_cast<long>(c.memory.allocations.load());
  EXPECT_EQ(c.Refused(400), nullptr);
  c.memory.fail_at = -1;
  ghsrv_observed_deliver(c.conn);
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
  EXPECT_EQ(order, (std::vector<uint64_t>{1, 2, 3}));
  r.Run();
  EXPECT_EQ(r.d->session->live_count, 0u);
  EXPECT_EQ(r.SessionPending(), 0u) << "what the hook answered was sent";
}

// A hook that ends the connection it is told of: the call that led to it is
// the application's, with no other frame of the connection's below it.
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
  EXPECT_TRUE(r.Ended());
  EXPECT_EQ(r.reports.Count(), 1u);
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
}

// Calls made from fibers end requests, and the hooks run off them.
TEST(Reports, WhatAFiberEndsIsReportedOffIt) {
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
    COUNTER_CONTROL("hook_calls.request", counts::Read(s.server));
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
  COUNTER_CONTROL("reports_dropped", all);
  // The number is the observer's; a post that is refused is what moves it.
  GHSRV_ServerStats st = s.Stats();
  EXPECT_EQ(st.counts.hook_calls[GHSRV_HOOK_REQUEST], 3u);
}

// Two requests end on a fiber whose loop then takes no post.
TEST(Reports, ADroppedReportIsCountedByName) {
  Conn c;
  loopback::Server s;
  s.observe = false;
  s.Start();
  // The server's own observer, over a connection of this test's.
  const GHSRV_ObserveConfig config = c.seen.Config();
  ghsrv_server_observe(s.server, &config);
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
    ghsrv_observed_deliver(conn);
    ghsrv_observed_test_refuse_posts(0);
  });
  ghsrv_observed_close(conn);
  COUNTER_READS("reports_dropped", counts::Read(s.server), 2);
}

// A server with reports still to give is not destroyed under them.
TEST(Reports, AServerWaitsForItsReports) {
  Conn c;
  GHSRV_ServerConfig config;
  ghsrv_server_config_default(&config);
  config.handler = [](GHSRV_Request *, void *) {};
  GHSRV_Server * server = nullptr;
  ASSERT_EQ(ghsrv_server_create(&config, &server), GHSRV_OK);
  const GHSRV_ObserveConfig asked = c.seen.Config();
  ghsrv_server_observe(server, &asked);
  GHSRV_ObservedConn * conn = nullptr;
  ASSERT_EQ(ghsrv_observed_open(ghsrv_server_observer(server),
                ghsrv_allocator_default(), c.loop, "l", &conn),
      GHSRV_OK);
  OnFiber([&] {
    GHSRV_RequestFacts f{};
    f.outcome = GHSRV_REQUEST_ENGINE_ANSWERED;
    ASSERT_NE(ghsrv_observed_refused(conn, &f), nullptr);
    ghsrv_observed_close(conn);
  });
  size_t outstanding = 0;
  ASSERT_EQ(ghsrv_server_destroy(server, &outstanding), GHSRV_ERR_REFUSED)
      << "[check: report-destroy-waits]";
  EXPECT_EQ(outstanding, 1u);
  c.Spin();
  EXPECT_EQ(c.seen.Count(), 1u);
  EXPECT_EQ(ghsrv_server_destroy(server, &outstanding), GHSRV_OK);
}

// A server nobody asked reports of: the same, and no hook is called.
TEST(Reports, AServerThatIsNotAskedReportsNothing) {
  loopback::Server s;
  s.observe = false;
  s.on_request = [](GHSRV_Request * r) {
    EXPECT_EQ(r->id, 0u);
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
