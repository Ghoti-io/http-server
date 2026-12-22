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
 * A listener with early data: what decides an offer of it, what configuration
 * is refused, and, over sockets with a `tls` client that resumes a session,
 * the server's one anti-replay store across listeners and reloads.
 *
 */

#include <gtest/gtest.h>

#include <ghoti.io/http-server/http-server.h>

#include "../counts.h"
#include "../../src/early/gate.h"
#include "../../src/early/store.h"
#include "../../src/server/listener.h"
#include "../counting_allocator.h"
#include "../loopback.h"
#include "../tls_loopback.h"

#include <ghoti.io/cutil/allocator.h>
#include <ghoti.io/net/budget.h>
#include <ghoti.io/tls/session.h>

#include <atomic>
#include <chrono>
#include <cstring>
#include <ctime>
#include <functional>
#include <string>
#include <thread>
#include <vector>

namespace {

int64_t Unix() {
  return static_cast<int64_t>(std::time(nullptr));
}

// ---- The gate -------------------------------------------------------------------

constexpr int64_t kMade = 1000;

struct Gate {
  GHSRV_EarlyStore * store = nullptr;
  GCU_Atomic_Size replays, full, startup, clock, pressure;
  GHSRV_EarlyGate g{};
  bool loaded = false;
  explicit Gate(size_t max = 8) {
    const GHSRV_Allocator * a = ghsrv_allocator_default();
    EXPECT_EQ(
        ghsrv_early_store_create(a, a, max, 10, kMade, &store), GHSRV_OK);
    for (GCU_Atomic_Size * c :
        {&replays, &full, &startup, &clock, &pressure}) {
      gcu_atomic_size_init(c, 0);
    }
    g.store = store;
    g.pressed = [](void * u) { return static_cast<Gate *>(u)->loaded ? 1 : 0; };
    g.user = this;
    g.replays = &replays;
    g.full = &full;
    g.startup = &startup;
    g.clock = &clock;
    g.pressure = &pressure;
  }
  ~Gate() { ghsrv_early_store_destroy(store); }
  int Ask(int n, const char * alpn, int64_t now = kMade + 100) {
    GTLS_EarlyOffer o{};
    o.size = sizeof o;
    o.ticket_id[0] = static_cast<uint8_t>(n);
    o.now = now;
    o.alpn = reinterpret_cast<const unsigned char *>(alpn);
    o.alpn_len = alpn == nullptr ? 0 : std::strlen(alpn);
    return ghsrv_early_gate(&g, &o);
  }
};

size_t Count(GCU_Atomic_Size & c) {
  return gcu_atomic_size_load(&c);
}

TEST(EarlyGate, OnlyHttpIsTakenEarly) {
  Gate g;
  EXPECT_EQ(g.Ask(1, "h2"), 1);
  EXPECT_EQ(g.Ask(2, "http/1.1"), 1) << "[check: early-alpn-http11]";
  EXPECT_EQ(g.Ask(3, "http/1.0"), 1);
  for (const char * other : {"x-hook", "h2c", "h", "http/1.10",
           static_cast<const char *>(nullptr)}) {
    EXPECT_EQ(g.Ask(4, other), 0) << "[check: early-alpn-other]";
  }
  // Nothing of a refusal was recorded.
  EXPECT_EQ(ghsrv_early_store_entries(g.store), 3u);
}

TEST(EarlyGate, APressedServerRefusesAndRecordsNothing) {
  Gate g;
  g.loaded = true;
  EXPECT_EQ(g.Ask(1, "h2"), 0) << "[check: early-over-budget]";
  EXPECT_EQ(Count(g.pressure), 1u);
  EXPECT_EQ(ghsrv_early_store_entries(g.store), 0u)
      << "[check: early-over-budget-recorded]";
  g.loaded = false;
  EXPECT_EQ(g.Ask(1, "h2"), 1);
}

struct Check {
  int answer = 1;
  int asked = 0;
  GTLS_EarlyOffer last{};
};

int CountingCheck(void * u, const GTLS_EarlyOffer * o) {
  Check * c = static_cast<Check *>(u);
  c->asked++;
  c->last = *o;
  return c->answer;
}

TEST(EarlyGate, ASharedCheckCanOnlyRefuseWhatTheServerWouldTake) {
  Gate g;
  Check c;
  g.g.replay_check = CountingCheck;
  g.g.replay_user = &c;
  EXPECT_EQ(g.Ask(7, "h2"), 1) << "[check: early-check-asked]";
  EXPECT_EQ(c.last.ticket_id[0], 7);
  // The same ticket again: the store says no, and the check, which would say
  // yes, is not asked.
  EXPECT_EQ(g.Ask(7, "h2"), 0) << "[check: early-check-replayed]";
  EXPECT_EQ(Count(g.replays), 1u);
  EXPECT_EQ(c.asked, 1) << "[check: early-check-after-store]";
  int n = 8;
  for (int answer : {0, 2, -1}) {
    c.answer = answer;
    EXPECT_EQ(g.Ask(n++, "h2"), 0) << "[check: early-check-only-one]";
  }
  EXPECT_EQ(c.asked, 4);
  // What refuses before the store refuses before the check, and so does a
  // store that is new.
  c.answer = 1;
  EXPECT_EQ(g.Ask(20, "x-hook"), 0) << "[check: early-check-alpn]";
  g.loaded = true;
  EXPECT_EQ(g.Ask(20, "h2"), 0) << "[check: early-check-pressed]";
  g.loaded = false;
  EXPECT_EQ(g.Ask(20, "h2", kMade + 1), 0) << "[check: early-check-startup]";
  EXPECT_EQ(c.asked, 4);
}

// Two listeners of one server, one with a check of its own and one without,
// decide from the one store: a ticket is taken once, whichever is first.
TEST(EarlyGate, OneServerTakesATicketOnceWithAndWithoutACheck) {
  for (int checked_first : {0, 1}) {
    Gate g;
    Check c;
    GHSRV_EarlyGate other = g.g;
    other.replay_check = CountingCheck;
    other.replay_user = &c;
    GTLS_EarlyOffer o{};
    o.size = sizeof o;
    o.ticket_id[0] = 1;
    o.now = kMade + 100;
    o.alpn = reinterpret_cast<const unsigned char *>("h2");
    o.alpn_len = 2;
    GHSRV_EarlyGate * first = checked_first ? &other : &g.g;
    GHSRV_EarlyGate * second = checked_first ? &g.g : &other;
    EXPECT_EQ(ghsrv_early_gate(first, &o), 1);
    EXPECT_EQ(ghsrv_early_gate(second, &o), 0) << "[check: early-check-once]";
  }
}

TEST(EarlyGate, EachReasonOfTheStoreIsCounted) {
  Gate g(1);
  EXPECT_EQ(g.Ask(1, "h2", kMade + 1), 0);
  EXPECT_EQ(Count(g.startup), 1u) << "[check: early-check-startup-count]";
  EXPECT_EQ(g.Ask(1, "h2", kMade + 100), 1);
  EXPECT_EQ(g.Ask(1, "h2", kMade + 100), 0);
  EXPECT_EQ(Count(g.replays), 1u) << "[check: early-check-replay-count]";
  EXPECT_EQ(g.Ask(2, "h2", kMade + 100), 0);
  EXPECT_EQ(Count(g.full), 1u) << "[check: early-check-full-count]";
  // The first is forgotten, and then the clock is set back.
  EXPECT_EQ(g.Ask(2, "h2", kMade + 200), 1);
  EXPECT_EQ(g.Ask(1, "h2", kMade + 110), 0);
  EXPECT_EQ(Count(g.clock), 1u) << "[check: early-check-clock-count]";
}

// ---- Configuration --------------------------------------------------------------

struct Tls {
  tls_loopback::ServerTls tls;
  GTLS_TicketKey key{};
  uint16_t ports[1] = {443};
  GHSRV_ListenerConfig c;
  Tls() {
    tls.Only(0);
    std::memset(&key, 7, sizeof key);
    key.not_before = Unix() - 10;
    key.not_after = Unix() + 3600;
    tls.config.ticket_keys = &key;
    tls.config.ticket_key_count = 1;
    ghsrv_listener_config_default(&c);
    c.tls = &tls.settings;
    c.authority_ports = ports;
    c.authority_port_count = 1;
    c.early_data.enabled = true;
  }
  // What the check says of it.
  std::string Problem(GHSRV_Result * out = nullptr) {
    const char * why = nullptr;
    const GHSRV_Result r = ghsrv_listener_check(&c, &why);
    if (out != nullptr) {
      *out = r;
    }
    return why == nullptr ? "" : why;
  }
};

// An offer that is not HTTP's is not one the pressure is asked about.
TEST(EarlyGate, APressedServerCountsOnlyWhatItWouldHaveTaken) {
  Gate g;
  g.loaded = true;
  EXPECT_EQ(g.Ask(1, "x-hook"), 0);
  EXPECT_EQ(Count(g.pressure), 0u) << "[check: early-over-budget-counted]";
}

TEST(EarlyListener, AListenerWhoseTicketsCouldCarryItIsAccepted) {
  Tls t;
  GHSRV_Result r = GHSRV_ERR_INTERNAL;
  EXPECT_EQ(t.Problem(&r), "") << "[check: early-config-accepted]";
  EXPECT_EQ(r, GHSRV_OK);
  // Early data is offered: the public check and the public call accept it.
  EXPECT_EQ(ghsrv_listener_config_problem(&t.c), nullptr)
      << "[check: early-enabled-refused]";
}

// The replay store is made with the first listener that takes early data and
// is never resized, so a reload that would size it differently is refused
// rather than accepted and ignored; every other change still applies.
TEST(EarlyListener, TheStoresSizeIsFixedOnceItIsMade) {
  Tls t;
  loopback::Server srv;
  srv.Start();
  GHSRV_Limits limits;
  ASSERT_EQ(ghsrv_server_settings(
                srv.server, &limits, nullptr, nullptr, nullptr),
      GHSRV_OK);
  limits.early_store_max_entries = 100;
  EXPECT_EQ(ghsrv_server_reload_settings(
                srv.server, &limits, nullptr, nullptr, nullptr),
      GHSRV_OK);
  GCU_Socket_Address a;
  ASSERT_EQ(
      gcu_socket_address_loopback(&a, GCU_SOCKET_IPV4, 0), GCU_SOCKET_OK);
  GNIO_Listener * listener = nullptr;
  ASSERT_EQ(ghsrv_server_listen(srv.server, &a, &t.c, &listener), GHSRV_OK);
  GHSRV_Limits other = limits;
  other.early_store_max_entries = 101;
  other.body_max_bytes = 5;
  EXPECT_EQ(ghsrv_server_reload_settings(
                srv.server, &other, nullptr, nullptr, nullptr),
      GHSRV_ERR_UNSUPPORTED) << "[check: reload-store-resize]";
  GHSRV_Limits now;
  ASSERT_EQ(
      ghsrv_server_settings(srv.server, &now, nullptr, nullptr, nullptr),
      GHSRV_OK);
  EXPECT_EQ(std::memcmp(&now, &limits, sizeof now), 0);
  other.early_store_max_entries = 100;
  EXPECT_EQ(ghsrv_server_reload_settings(
                srv.server, &other, nullptr, nullptr, nullptr),
      GHSRV_OK);
}

TEST(EarlyListener, AListenerWhoseTicketsCouldNotIsRefused) {
  GHSRV_Result r = GHSRV_OK;
  {
    Tls t;
    t.c.tls = nullptr;
    t.c.authority_port_count = 0;
    EXPECT_EQ(t.Problem(&r), "early data needs TLS")
        << "[check: early-config-cleartext]";
    EXPECT_EQ(r, GHSRV_ERR_INVALID);
  }
  {
    Tls t;
    t.tls.config.ticket_keys = nullptr;
    t.tls.config.ticket_key_count = 0;
    EXPECT_EQ(t.Problem(&r), "early data needs ticket keys")
        << "[check: early-config-keys]";
    EXPECT_EQ(r, GHSRV_ERR_INVALID);
  }
  {
    Tls t;
    t.tls.config.ticket_count = 0;
    EXPECT_EQ(t.Problem(),
        "early data needs session tickets, and ticket_count is 0")
        << "[check: early-config-tickets]";
  }
  {
    Tls t;
    t.tls.config.versions = GTLS_VERSION_TLS12;
    EXPECT_EQ(t.Problem(), "early data is TLS 1.3 only")
        << "[check: early-config-versions]";
  }
  {
    Tls t;
    t.tls.settings.config = nullptr;
    EXPECT_EQ(t.Problem(&r), "early data needs ticket keys")
        << "[check: early-config-no-context]";
    EXPECT_EQ(r, GHSRV_ERR_INVALID);
  }
  const std::string range =
      "early_data.max_bytes is from 1 to the TLS limit on early data";
  {
    Tls t;
    t.c.early_data.max_bytes = 0;
    EXPECT_EQ(t.Problem(), range) << "[check: early-config-none]";
    t.c.early_data.max_bytes = 16385;
    EXPECT_EQ(t.Problem(), range) << "[check: early-config-over]";
    t.c.early_data.max_bytes = 16384;
    EXPECT_EQ(t.Problem(), "");
    GTLS_Limits limits;
    gtls_limits_default(&limits);
    limits.max_early_data_bytes = 100;
    t.tls.config.limits = &limits;
    t.c.early_data.max_bytes = 101;
    EXPECT_EQ(t.Problem(), range) << "[check: early-config-limit]";
    t.c.early_data.max_bytes = 100;
    EXPECT_EQ(t.Problem(), "");
  }
  {
    // The server's to set, from `early_data`.
    Tls t;
    t.tls.config.max_early_data = 100;
    EXPECT_EQ(t.Problem(&r), "early data is set with `early_data`")
        << "[check: early-config-caller]";
    EXPECT_EQ(r, GHSRV_ERR_INVALID);
  }
}

// The record of a listener, made as the server makes it.
struct Record {
  Gate gate;
  GHSRV_ListenerRecord * r = nullptr;
  explicit Record(Tls & t) {
    EXPECT_EQ(ghsrv_listener_create(&t.c, ghsrv_allocator_default(),
                  ghsrv_allocator_default(), nullptr, &gate.g, &r),
        GHSRV_OK);
  }
  ~Record() { ghsrv_listener_free(r); }
};

TEST(EarlyListener, AReloadIsCheckedAndItsWindowKept) {
  Tls t;
  t.tls.config.ticket_age_window = 20;
  Record rec(t);
  // The store was made with a window of 10: the listener's is the larger, and
  // so is what it is kept for, 42 seconds.
  EXPECT_EQ(ghsrv_early_store_accept(
                rec.gate.store, t.key.key, kMade + 30),
      GHSRV_EARLY_STORE_STARTUP)
      << "[check: early-listener-window]";
  t.tls.config.ticket_age_window = 40;
  ASSERT_EQ(ghsrv_listener_reload(rec.r, &t.tls.settings, nullptr), GHSRV_OK);
  EXPECT_EQ(ghsrv_early_store_accept(
                rec.gate.store, t.key.key, kMade + 60),
      GHSRV_EARLY_STORE_STARTUP)
      << "[check: early-reload-window]";
  // New settings must still be able to carry it; the keys are the endpoint's.
  t.tls.config.ticket_keys = nullptr;
  t.tls.config.ticket_key_count = 0;
  EXPECT_EQ(ghsrv_listener_reload(rec.r, &t.tls.settings, nullptr), GHSRV_OK)
      << "[check: early-reload-keys]";
  t.tls.config.ticket_count = 0;
  EXPECT_EQ(ghsrv_listener_reload(rec.r, &t.tls.settings, nullptr),
      GHSRV_ERR_INVALID)
      << "[check: early-reload-checked]";
}

// ---- Over sockets ----------------------------------------------------------------

// A `tls` client on a socket, stepped by hand.
struct Peer {
  loopback::Client sock;
  GTLS_ContextConfig config;
  GTLS_Context * context = nullptr;
  GTLS_Conn * conn = nullptr;
  const char * alpn[1] = {"http/1.1"};
  std::string got;
  std::string first_flight;
  size_t fed = 0;

  // `connected` runs between the TCP connection and its first flight;
  // `prefix` goes ahead of that flight.
  Peer(uint16_t port, const GTLS_Session * session,
      const std::string & early = "",
      const std::function<void()> & connected = nullptr,
      const std::string & prefix = "") {
    gtls_context_config_default(&config);
    config.role = GTLS_ROLE_CLIENT;
    config.trust = tls_files::pki().trust;
    config.max_early_data = 16384;
    config.alpn = alpn;
    config.alpn_count = 1;
    EXPECT_EQ(gtls_context_new(nullptr, &config, &context), GTLS_OK);
    EXPECT_EQ(gtls_conn_new(context, "toy.test", 8, &conn), GTLS_OK);
    if (session != nullptr) {
      EXPECT_EQ(gtls_conn_set_session(conn, session, Unix()), GTLS_OK);
    }
    EXPECT_EQ(gtls_conn_start(conn), GTLS_OK);
    if (!early.empty()) {
      size_t n = 0;
      EXPECT_EQ(gtls_conn_write_early(conn, early.data(), early.size(), &n),
          GTLS_OK);
      EXPECT_EQ(n, early.size());
    }
    EXPECT_TRUE(sock.Connect(port));
    if (connected) {
      connected();
    }
    if (!prefix.empty()) {
      EXPECT_TRUE(sock.Send(prefix));
    }
    first_flight = Flush();
  }
  ~Peer() {
    gtls_conn_free(conn);
    gtls_context_free(context);
  }
  std::string Flush() {
    const unsigned char * out = nullptr;
    size_t len = 0;
    EXPECT_EQ(gtls_conn_stream_output(conn, &out, &len), GTLS_OK);
    std::string sent(reinterpret_cast<const char *>(out), len);
    if (len > 0) {
      EXPECT_TRUE(sock.Send(sent));
      EXPECT_EQ(gtls_conn_stream_consume(conn, len), GTLS_OK);
    }
    return sent;
  }
  // Reads and answers until @p done.
  bool Until(const std::function<bool()> & done) {
    for (int i = 0; i < 200; i++) {
      while (fed < sock.got.size()) {
        size_t used = 0;
        (void)gtls_conn_stream_feed(conn,
            reinterpret_cast<const uint8_t *>(sock.got.data()) + fed,
            sock.got.size() - fed, Unix(), &used);
        for (;;) {
          char buf[4096];
          size_t n = 0;
          if (gtls_conn_read(conn, buf, sizeof buf, &n) != GTLS_OK || n == 0) {
            break;
          }
          got.append(buf, n);
        }
        if (used == 0) {
          break;
        }
        fed += used;
      }
      Flush();
      if (done()) {
        return true;
      }
      if (sock.ReadSome(5000) != loopback::End::kData) {
        return false;
      }
    }
    return false;
  }
  bool Response() {
    return Until([this] { return loopback::HasResponses(got, 1); });
  }
};

std::string Request() {
  return "GET /safe HTTP/1.1\r\nHost: toy.test\r\n\r\n";
}

struct Served {
  Tls t;
  std::atomic<int> early{0};
  std::atomic<int> ordinary{0};
  loopback::Server srv;

  Served() {
    srv.config.early_classify = [](void *, const GHSRV_RequestHead *) {
      return GHSRV_EARLY_SAFE;
    };
    srv.on_request = [this](GHSRV_Request * r) {
      (ghsrv_request_early(r) == GHSRV_EARLY_NONE ? ordinary : early)++;
      GHSRV_ResponseHead head{};
      head.status = 200;
      head.declares_length = 1;
      EXPECT_EQ(ghsrv_request_respond(r, &head, 1, nullptr), GHSRV_OK);
      ghsrv_request_release(r);
    };
    t.c.protocols = GHSRV_PROTOCOL_HTTP1;
  }
  uint16_t Listen(GNIO_Listener ** out = nullptr) {
    GCU_Socket_Address a;
    EXPECT_EQ(gcu_socket_address_loopback(&a, GCU_SOCKET_IPV4, 0),
        GCU_SOCKET_OK);
    GNIO_Listener * l = nullptr;
    EXPECT_EQ(ghsrv_server_listen(srv.server, &a, &t.c, &l), GHSRV_OK);
    GCU_Socket_Address bound;
    EXPECT_EQ(gnio_listener_address(l, &bound), GNIO_OK);
    if (out != nullptr) {
      *out = l;
    }
    return bound.port;
  }
  GHSRV_EarlyStats Stats() { return srv.Stats().early; }
};

GTLS_Session * SessionFrom(uint16_t port) {
  Peer p(port, nullptr);
  EXPECT_TRUE(p.Until([&] { return gtls_conn_is_connected(p.conn) != 0; }));
  size_t n = 0;
  EXPECT_EQ(gtls_conn_write(
                p.conn, Request().data(), Request().size(), &n),
      GTLS_OK);
  p.Flush();
  EXPECT_TRUE(p.Response());
  GTLS_Session * s = nullptr;
  EXPECT_EQ(gtls_conn_session(p.conn, 0, &s), GTLS_OK);
  return s;
}

// The first flight of one connection, sent again on another: read until the
// server has answered it, by which time it has decided.
void Replay(uint16_t port, const std::string & flight) {
  loopback::Client again;
  ASSERT_TRUE(again.Connect(port));
  ASSERT_TRUE(again.Send(flight));
  ASSERT_EQ(again.ReadSome(5000), loopback::End::kData);
}

TEST(EarlyListener, OneStoreServesEveryListenerAndReload) {
  Served s;
  // A window of one second: what is taken is kept for four, and a new store
  // takes nothing for as long.
  s.t.tls.config.ticket_age_window = 1;
  s.srv.Start();
  GNIO_Listener * first = nullptr;
  const uint16_t a = s.Listen(&first);

  GTLS_Session * session = SessionFrom(a);
  {
    Peer p(a, session, Request());
    ASSERT_TRUE(p.Until([&] { return gtls_conn_is_connected(p.conn) != 0; }));
  }
  gtls_session_free(session);
  EXPECT_EQ(s.Stats().startup_refusals, 1u) << "[check: early-listen-startup]";
  {
    const counts::Readings all = counts::Read(s.srv.server);
    COUNTER_READS("early.startup_refusals", all, 1);
    COUNTER_CONTROL("early.accepted", all);
    COUNTER_CONTROL("early.store_entries", all);
    COUNTER_CONTROL("early.replays_refused", all);
    COUNTER_CONTROL("early.store_full_refusals", all);
    COUNTER_CONTROL("early.clock_refusals", all);
    COUNTER_CONTROL("early.pressure_refusals", all);
    COUNTER_CONTROL("early.requests_run_early", all);
    COUNTER_CONTROL("early.requests_deferred", all);
    COUNTER_CONTROL("early.requests_too_early", all);
  }
  EXPECT_EQ(s.early.load(), 0);

  std::this_thread::sleep_for(std::chrono::milliseconds(5100));
  session = SessionFrom(a);
  Peer p(a, session, Request());
  ASSERT_TRUE(p.Response()) << "[check: early-listen-accepted]";
  EXPECT_EQ(s.early.load(), 1);
  EXPECT_EQ(s.Stats().accepted, 1u);
  EXPECT_EQ(s.Stats().store_entries, 1u);

  Replay(a, p.first_flight);
  EXPECT_EQ(s.Stats().replays_refused, 1u) << "[check: early-listen-replay]";

  // A listener made now asks the same store, which has been taking all along.
  const uint16_t b = s.Listen();
  Replay(b, p.first_flight);
  EXPECT_EQ(s.Stats().replays_refused, 2u) << "[check: early-listen-shared]";

  ASSERT_EQ(ghsrv_server_reload_tls(s.srv.server, first, &s.t.tls.settings),
      GHSRV_OK);
  Replay(a, p.first_flight);
  EXPECT_EQ(s.Stats().replays_refused, 3u) << "[check: early-listen-reload]";
  EXPECT_EQ(s.early.load(), 1);
  EXPECT_EQ(s.Stats().startup_refusals, 1u);
  {
    const counts::Readings all = counts::Read(s.srv.server);
    COUNTER_READS("early.accepted", all, 1);
    COUNTER_READS("early.store_entries", all, 1);
    COUNTER_READS("early.replays_refused", all, 3);
  }
  gtls_session_free(session);

  // What the store holds is given back with the server.
  s.srv.StopAndJoin();
  size_t outstanding = 0;
  EXPECT_EQ(counts::Destroy(s.srv.server, &outstanding), GHSRV_OK)
      << "[check: early-listen-destroy] " << outstanding;
  s.srv.server = nullptr;
}

// The public call takes it: a listener with early data is made.
TEST(EarlyListener, ThePublicCallListensWithEarlyData) {
  Served s;
  s.srv.Start();
  GCU_Socket_Address a;
  ASSERT_EQ(gcu_socket_address_loopback(&a, GCU_SOCKET_IPV4, 0),
      GCU_SOCKET_OK);
  GNIO_Listener * l = nullptr;
  EXPECT_EQ(ghsrv_server_listen(s.srv.server, &a, &s.t.c, &l), GHSRV_OK)
      << "[check: early-listen-refused]";
  EXPECT_NE(l, nullptr);
}

// Tickets carry the listener's allowance, not the default.
TEST(EarlyListener, TicketsCarryTheListenersAllowance) {
  Served s;
  s.t.c.early_data.max_bytes = 64;
  s.srv.Start();
  GTLS_Session * session = SessionFrom(s.Listen());
  GTLS_SessionInfo info{};
  ASSERT_EQ(gtls_session_info(session, &info), GTLS_OK);
  EXPECT_EQ(info.max_early_data, 64u) << "[check: early-listen-allowance]";
  gtls_session_free(session);
}

// ---- What the server gives its gate, and what it counts ---------------------

// Waits for a count the server's threads keep.
bool Reaches(const std::function<uint64_t()> & count, uint64_t n) {
  for (int i = 0; i < 2000 && count() < n; i++) {
    std::this_thread::sleep_for(std::chrono::milliseconds(2));
  }
  return count() == n;
}

std::string Get(const std::string & path, const std::string & extra = "") {
  return "GET " + path + " HTTP/1.1\r\nHost: toy.test\r\n" + extra + "\r\n";
}

void SendOrdinary(Peer & p, const std::string & bytes) {
  ASSERT_TRUE(p.Until([&] { return gtls_conn_is_connected(p.conn) != 0; }));
  size_t n = 0;
  ASSERT_EQ(
      gtls_conn_write(p.conn, bytes.data(), bytes.size(), &n), GTLS_OK);
  p.Flush();
}

struct Shared {
  std::atomic<int> allow{1};
  std::atomic<int> asked{0};
};

// The application's own anti-replay check is asked, with its user data, about
// what the server's store takes, and can only refuse more: a ticket taken at
// the listener that has it is refused at one that has not. What is let through
// is counted by how it was served.
TEST(EarlyListener, TheSharedCheckAndTheRequestCountsAreTheServers) {
  Served s;
  Shared shared;
  s.t.tls.config.ticket_age_window = 1;
  s.t.c.early_data.replay_check = [](void * u, const GTLS_EarlyOffer *) {
    Shared * sh = static_cast<Shared *>(u);
    if (sh == nullptr) {
      return 1;
    }
    sh->asked++;
    return sh->allow.load();
  };
  s.t.c.early_data.replay_user = &shared;
  s.srv.config.early_classify = [](void *, const GHSRV_RequestHead * head) {
    return std::string(head->target, head->target_len) == "/safe"
        ? GHSRV_EARLY_SAFE
        : GHSRV_EARLY_DEFER;
  };
  s.srv.Start();
  const uint16_t port = s.Listen();
  s.t.c.early_data.replay_check = nullptr;
  const uint16_t unchecked = s.Listen();
  GTLS_Session * session = SessionFrom(port);
  GTLS_Session * another = SessionFrom(port);
  // A new store takes nothing for two windows and two seconds, whatever the
  // check would say.
  std::this_thread::sleep_for(std::chrono::milliseconds(5100));
  {
    Peer p(port, session,
        Get("/safe") + Get("/safe") + Get("/pay") +
            Get("/pay", "Early-Data: 1\r\n"));
    ASSERT_TRUE(
        p.Until([&] { return loopback::HasResponses(p.got, 4); }))
        << p.got;
  }
  EXPECT_EQ(shared.asked.load(), 1) << "[check: early-server-check-user]";
  GHSRV_EarlyStats st = s.Stats();
  EXPECT_EQ(st.accepted, 1u) << "[check: early-server-accepted]";
  EXPECT_EQ(st.rejected, 0u);
  EXPECT_EQ(st.requests_run_early, 2u) << "[check: early-server-run-count]";
  EXPECT_EQ(st.requests_deferred, 1u)
      << "[check: early-server-deferred-count]";
  EXPECT_EQ(st.requests_too_early, 1u)
      << "[check: early-server-too-early-count]";
  EXPECT_EQ(st.store_entries, 1u);
  {
    const counts::Readings all = counts::Read(s.srv.server);
    COUNTER_READS("early.requests_run_early", all, 2);
    COUNTER_READS("early.requests_deferred", all, 1);
    COUNTER_READS("early.requests_too_early", all, 1);
    COUNTER_CONTROL("early.rejected", all);
    COUNTER_CONTROL("early.startup_refusals", all);
  }

  // The same ticket at the listener with no check: one server, one store.
  {
    Peer p(unchecked, session, Get("/safe"));
    SendOrdinary(p, Get("/safe"));
    ASSERT_TRUE(p.Response());
  }
  EXPECT_EQ(s.Stats().replays_refused, 1u) << "[check: early-server-once]";
  EXPECT_EQ(shared.asked.load(), 1);

  shared.allow = 0;
  Peer p(port, another, Get("/safe"));
  SendOrdinary(p, Get("/safe"));
  ASSERT_TRUE(p.Response());
  EXPECT_EQ(shared.asked.load(), 2) << "[check: early-server-check]";
  EXPECT_TRUE(Reaches([&] { return s.Stats().rejected; }, 2))
      << "[check: early-server-rejected]";
  EXPECT_EQ(s.Stats().accepted, 1u);
  gtls_session_free(session);
  gtls_session_free(another);
}

// The server's store takes the server's limit, is shut to a ticket while the
// budget is pressed or the clock is behind what it has forgotten, counts each
// refusal as what it was, and is given back with the server.
TEST(EarlyListener, TheServersStoreTakesItsLimitsAndCountsEachRefusal) {
  counting_allocator::Counting memory;
  {
    Served s;
    s.t.tls.config.ticket_age_window = 1;
    s.srv.config.allocator = &memory.allocator;
    s.srv.config.limits.early_store_max_entries = 1;
    s.srv.config.net_limits.budget_bytes = 16u << 20;
    s.srv.Start();
    const uint16_t port = s.Listen();
    GTLS_Session * one = SessionFrom(port);
    GTLS_Session * two = SessionFrom(port);
    GTLS_Session * three = SessionFrom(port);
    GTLS_Session * four = SessionFrom(port);
    // A new store takes nothing for two windows and two seconds.
    std::this_thread::sleep_for(std::chrono::milliseconds(5100));
    {
      Peer p(port, one, Get("/safe"));
      ASSERT_TRUE(p.Response());
    }
    EXPECT_EQ(s.Stats().accepted, 1u);
    EXPECT_EQ(s.Stats().store_entries, 1u);
    {
      Peer p(port, two, Get("/safe"));
      SendOrdinary(p, Get("/safe"));
      ASSERT_TRUE(p.Response());
    }
    EXPECT_EQ(s.Stats().store_full_refusals, 1u)
        << "[check: early-server-store-limit]";
    EXPECT_EQ(s.Stats().pressure_refusals, 0u);
    EXPECT_EQ(s.Stats().clock_refusals, 0u);

    GNIO_Budget * budget = gnio_server_budget(ghsrv_server_net(s.srv.server));
    const GNIO_Allocator * from = gnio_budget_allocator(budget);
    std::vector<void *> blocks;
    {
      Peer p(port, three, Get("/safe"), [&] {
        ASSERT_TRUE(
            Reaches([&] { return s.srv.Stats().connections; }, 1));
        while (!gnio_budget_pressed(budget) && blocks.size() < 1024) {
          void * block = gcu_allocator_malloc(from, 64u << 10);
          ASSERT_NE(block, nullptr);
          blocks.push_back(block);
        }
        ASSERT_TRUE(gnio_budget_pressed(budget));
      });
      const bool refused = Reaches(
          [&] { return s.Stats().pressure_refusals; }, 1);
      for (void * block : blocks) {
        gcu_allocator_free(from, block);
      }
      EXPECT_TRUE(refused) << "[check: early-server-pressed]";
      SendOrdinary(p, Get("/safe"));
      ASSERT_TRUE(p.Response());
    }
    EXPECT_EQ(s.Stats().store_full_refusals, 1u);
    EXPECT_EQ(s.Stats().clock_refusals, 0u);

    // A first use far ahead, then forgotten: every offer before it is from a
    // clock set back.
    GHSRV_EarlyStore * store = ghsrv_server_early_store(s.srv.server);
    ASSERT_NE(store, nullptr);
    const uint8_t a[32] = {1};
    const uint8_t b[32] = {2};
    const int64_t ahead = Unix() + 1000;
    // The entry held now has expired by then, so there is room.
    ASSERT_EQ(ghsrv_early_store_accept(store, a, ahead),
        GHSRV_EARLY_STORE_ACCEPTED);
    ASSERT_EQ(ghsrv_early_store_accept(store, b, ahead + 100),
        GHSRV_EARLY_STORE_ACCEPTED);
    {
      Peer p(port, four, Get("/safe"));
      SendOrdinary(p, Get("/safe"));
      ASSERT_TRUE(p.Response());
    }
    EXPECT_EQ(s.Stats().clock_refusals, 1u)
        << "[check: early-server-clock-count]";
    EXPECT_EQ(s.Stats().pressure_refusals, 1u);
    EXPECT_EQ(s.Stats().store_full_refusals, 1u);
    EXPECT_EQ(s.Stats().replays_refused, 0u);
    EXPECT_EQ(s.Stats().startup_refusals, 0u);
    EXPECT_TRUE(Reaches([&] { return s.Stats().rejected; }, 3));
    const counts::Readings all = counts::Read(s.srv.server);
    COUNTER_READS("early.rejected", all, 3);
    COUNTER_READS("early.store_full_refusals", all, 1);
    COUNTER_READS("early.clock_refusals", all, 1);
    COUNTER_READS("early.pressure_refusals", all, 1);
    for (GTLS_Session * session : {one, two, three, four}) {
      gtls_session_free(session);
    }
  }
  EXPECT_EQ(memory.in_use.load(), 0u) << "[check: early-server-store-freed]";
}

// A socket handed to the server is offered early data as an address is: its
// tickets carry the allowance, and the one store is asked about a resumption.
TEST(EarlyListener, AnAdoptedSocketTakesEarlyDataToo) {
  Served s;
  s.t.tls.config.ticket_age_window = 1;
  s.srv.Start();
  const loopback::Fd fd = socket(AF_INET, SOCK_STREAM, 0);
  ASSERT_NE(fd, loopback::kNoFd);
  struct sockaddr_in at{};
  at.sin_family = AF_INET;
  at.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  socklen_t len = sizeof at;
  ASSERT_EQ(bind(fd, reinterpret_cast<struct sockaddr *>(&at), sizeof at), 0);
  ASSERT_EQ(listen(fd, 8), 0);
  ASSERT_EQ(getsockname(fd, reinterpret_cast<struct sockaddr *>(&at), &len), 0);
  GNIO_Listener * l = nullptr;
  ASSERT_EQ(ghsrv_server_adopt_listener(s.srv.server,
                static_cast<GCU_Socket_Native>(fd), GCU_SOCKET_IPV4, &s.t.c,
                &l),
      GHSRV_OK) << "[check: early-adopt-refused]";
  const uint16_t port = ntohs(at.sin_port);
  GTLS_Session * session = SessionFrom(port);
  GTLS_SessionInfo info{};
  ASSERT_EQ(gtls_session_info(session, &info), GTLS_OK);
  EXPECT_EQ(info.max_early_data, s.t.c.early_data.max_bytes)
      << "[check: early-adopt-allowance]";
  {
    Peer p(port, session, Request());
    ASSERT_TRUE(p.Until([&] { return gtls_conn_is_connected(p.conn) != 0; }));
  }
  // The store is new, so the offer is refused for that reason; the point is
  // that the adopted listener asked it.
  EXPECT_EQ(s.Stats().startup_refusals, 1u) << "[check: early-adopt-gate]";
  gtls_session_free(session);
}

// Behind the PROXY protocol: the address is the line's, and early data is
// taken after it.
TEST(EarlyListener, EarlyDataFollowsAProxyLine) {
  Served s;
  s.t.tls.config.ticket_age_window = 1;
  s.t.c.net.proxy_protocol = true;
  GNIO_AddressPrefix source{};
  ASSERT_EQ(gcu_socket_address_parse(&source.address, "127.0.0.0", 0),
      GCU_SOCKET_OK);
  source.bits = 8;
  s.t.c.net.proxy_sources = &source;
  s.t.c.net.proxy_source_count = 1;
  std::atomic<int> port_seen{0};
  s.srv.Start();
  s.srv.on_request = [&](GHSRV_Request * r) {
    (ghsrv_request_early(r) == GHSRV_EARLY_NONE ? s.ordinary : s.early)++;
    GHSRV_ClientInfo who{};
    port_seen = ghsrv_request_client(r, &who) == GHSRV_OK && who.has_address
        ? who.address.port
        : -1;
    GHSRV_ResponseHead head{};
    head.status = 200;
    head.declares_length = 1;
    EXPECT_EQ(ghsrv_request_respond(r, &head, 1, nullptr), GHSRV_OK);
    ghsrv_request_release(r);
  };
  const uint16_t port = s.Listen();
  // Past the time a new store takes nothing.
  std::this_thread::sleep_for(std::chrono::milliseconds(5100));
  const std::string line = "PROXY TCP4 192.0.2.7 127.0.0.1 4321 443\r\n";
  GTLS_Session * session = nullptr;
  {
    Peer p(port, nullptr, "", nullptr, line);
    SendOrdinary(p, Get("/safe"));
    ASSERT_TRUE(p.Response());
    ASSERT_EQ(gtls_conn_session(p.conn, 0, &session), GTLS_OK);
  }
  Peer p(port, session, Get("/safe"), nullptr, line);
  ASSERT_TRUE(p.Response());
  EXPECT_EQ(s.early.load(), 1);
  EXPECT_EQ(port_seen.load(), 4321) << "[check: early-proxy-address]";
  gtls_session_free(session);
}

}  // namespace

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
