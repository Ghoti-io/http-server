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
 * The events a server tells of: each kind raised for real, once, with what it
 * says; that nothing else raises one; and where the hook runs.
 */

#include "../counting_allocator.h"
#include "../h2_rig.h"
#include "../reports.h"
#include "../script_rig.h"
#include "../tls_loopback.h"
#include "../ws_sock.h"

#include "../../src/request/request_internal.h"
#include "../../src/session/session_internal.h"
#include "../../src/session/session_private.h"
#include "../needs_fibers.h"

#include <ghoti.io/cutil/fiber.h>

#include <atomic>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <functional>
#include <set>
#include <string>
#include <thread>
#include <vector>
#ifndef _WIN32
#include <fcntl.h>
#include <sys/resource.h>
#include <unistd.h>
#endif

using counts::Read;
using wssock::WaitFor;

namespace {

GHSRV_Event Filled(const GHSRV_EventFacts & f, int fill = 0) {
  GHSRV_Event e;
  std::memset(&e, fill, sizeof e);
  ghsrv_report_event(&f, &e);
  return e;
}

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

// The fields an event may set, all of them, in a form that can be compared.
std::string Said(const GHSRV_Event & e) {
  return "kind=" + std::to_string(e.kind) + " os=" + std::to_string(e.os_error) +
      " delay=" + std::to_string(e.delay_ms) +
      " drain=" + std::to_string(e.drain_ms) +
      " conns=" + std::to_string(e.connections) +
      " reqs=" + std::to_string(e.requests) +
      " count=" + std::to_string(e.count) +
      " reload=" + std::to_string(e.reload) +
      " result=" + std::to_string(e.result) +
      " place=" + std::to_string(e.place) +
      " applied=" + std::to_string(e.applied) + " listener=" + e.listener;
}

std::string Expected(const std::function<void(GHSRV_Event &)> & set) {
  GHSRV_Event e;
  std::memset(&e, 0, sizeof e);
  set(e);
  return Said(e);
}

std::string H2Get(uint32_t stream) {
  return h2rig::Headers(stream, h2rig::Get());
}

void Answer(GHSRV_Request * r) {
  GHSRV_ResponseHead head{};
  head.status = 204;
  EXPECT_EQ(ghsrv_request_respond(r, &head, 1, nullptr), GHSRV_OK);
}

} // namespace

// ---- The struct ----------------------------------------------------------------------

TEST(Events, EveryFieldIsItsOwnFact) {
  struct Row {
    const char * what;
    std::function<void(GHSRV_EventFacts &)> fact;
    std::function<void(GHSRV_Event &)> says;
  } rows[] = {
      {"nothing", [](GHSRV_EventFacts &) {}, [](GHSRV_Event &) {}},
      {"kind", [](GHSRV_EventFacts & f) { f.kind = GHSRV_EVENT_STOP_BEGUN; },
          [](GHSRV_Event & e) { e.kind = GHSRV_EVENT_STOP_BEGUN; }},
      {"os_error", [](GHSRV_EventFacts & f) { f.os_error = 24; },
          [](GHSRV_Event & e) { e.os_error = 24; }},
      {"delay", [](GHSRV_EventFacts & f) { f.delay_ms = UINT64_MAX; },
          [](GHSRV_Event & e) { e.delay_ms = UINT64_MAX; }},
      {"drain", [](GHSRV_EventFacts & f) { f.drain_ms = UINT64_MAX; },
          [](GHSRV_Event & e) { e.drain_ms = UINT64_MAX; }},
      {"connections", [](GHSRV_EventFacts & f) { f.connections = 7; },
          [](GHSRV_Event & e) { e.connections = 7; }},
      {"requests", [](GHSRV_EventFacts & f) { f.requests = 8; },
          [](GHSRV_Event & e) { e.requests = 8; }},
      {"count", [](GHSRV_EventFacts & f) { f.count = 9; },
          [](GHSRV_Event & e) { e.count = 9; }},
      {"reload",
          [](GHSRV_EventFacts & f) { f.reload = GHSRV_RELOAD_TICKET_KEY; },
          [](GHSRV_Event & e) { e.reload = GHSRV_RELOAD_TICKET_KEY; }},
      {"result", [](GHSRV_EventFacts & f) { f.result = GHSRV_ERR_LIMIT; },
          [](GHSRV_Event & e) { e.result = GHSRV_ERR_LIMIT; }},
      {"place", [](GHSRV_EventFacts & f) { f.place = GHSRV_PLACE_ACCEPT; },
          [](GHSRV_Event & e) { e.place = GHSRV_PLACE_ACCEPT; }},
      {"listener", [](GHSRV_EventFacts & f) { f.listener = "front"; },
          [](GHSRV_Event & e) { std::strcpy(e.listener, "front"); }},
      {"applied",
          [](GHSRV_EventFacts & f) { f.kind = GHSRV_EVENT_RELOADED; },
          [](GHSRV_Event & e) {
            e.kind = GHSRV_EVENT_RELOADED;
            e.applied = true;
          }},
      {"refused",
          [](GHSRV_EventFacts & f) {
            f.kind = GHSRV_EVENT_RELOADED;
            f.result = GHSRV_ERR_REFUSED;
          },
          [](GHSRV_Event & e) {
            e.kind = GHSRV_EVENT_RELOADED;
            e.result = GHSRV_ERR_REFUSED;
          }},
  };
  for (const Row & row : rows) {
    SCOPED_TRACE(row.what);
    GHSRV_EventFacts f{};
    row.fact(f);
    // Over what an earlier event left, with every octet between and after
    // the fields.
    GHSRV_Event want;
    std::memset(&want, 0, sizeof want);
    want.size = sizeof want;
    row.says(want);
    const GHSRV_Event got = Filled(f, 0xA5);
    EXPECT_EQ(Said(got), Said(want));
    EXPECT_EQ(std::memcmp(&got, &want, sizeof got), 0)
        << "[check: report-event-zeroed]";
  }
}

TEST(Events, ALongListenerNameIsCut) {
  const std::string longest(GHSRV_REPORT_LISTENER_MAX, 'n');
  for (const std::string & name : {longest, longest + "x", longest + longest}) {
    GHSRV_EventFacts f{};
    f.listener = name.c_str();
    EXPECT_EQ(std::string(Filled(f, 0xA5).listener), longest);
  }
}

// ---- Where it runs ---------------------------------------------------------------------

TEST(Events, AskedOfNobody) {
  GHSRV_ServerCounts counted{};
  GHSRV_Observer o;
  ghsrv_observer_init(&o, nullptr, &counted);
  GHSRV_EventFacts f{};
  f.kind = GHSRV_EVENT_STOP_BEGUN;
  ghsrv_observer_event(&o, &f);
  ghsrv_observer_event(nullptr, &f);
  EXPECT_EQ(counted.hook_calls[GHSRV_HOOK_EVENT], 0u);
}

namespace {

// A server with no thread of its own, and a loop of this thread's that it can
// be given.
struct OneLoop {
  counting_allocator::Counting memory;
  reports::Collector seen;
  GHSRV_ServerConfig config;
  GHSRV_Server * server = nullptr;
  GCU_Loop * loop = nullptr;
  GNIO_Loop * handle = nullptr;

  OneLoop() {
    ghsrv_server_config_default(&config);
    config.handler = [](GHSRV_Request *, void *) {};
    config.observe = seen.Config();
    config.allocator = &memory.allocator;
    EXPECT_EQ(ghsrv_server_create(&config, &server), GHSRV_OK);
  }
  void Attach() {
    ASSERT_EQ(gcu_loop_create(&loop, nullptr), GCU_LOOP_OK);
    ASSERT_EQ(ghsrv_server_attach_loop(server, loop, &handle), GHSRV_OK);
  }
  // One turn: what is posted already, and nothing posted by it.
  void Turn() {
    ASSERT_EQ(gcu_loop_run_once(loop, 0), GCU_LOOP_OK);
  }
  void DestroyLoop() {
    ASSERT_EQ(gcu_loop_destroy(loop), GCU_LOOP_OK);
    loop = nullptr;
    ASSERT_EQ(gnio_server_detach_loop(handle), GNIO_OK);
  }
  // A reload with nothing to change: an event, by its result alone.
  GHSRV_Result Reload(bool ok = true) {
    GHSRV_Limits bad = config.limits;
    bad.output_max_bytes = SIZE_MAX;
    return ghsrv_server_reload_settings(
        server, ok ? nullptr : &bad, nullptr, nullptr, nullptr);
  }
  void Listen(size_t count, std::vector<GNIO_Listener *> * out) {
    GCU_Socket_Address any;
    ASSERT_EQ(
        gcu_socket_address_loopback(&any, GCU_SOCKET_IPV4, 0), GCU_SOCKET_OK);
    for (size_t i = 0; i < count; i++) {
      GNIO_Listener * l = nullptr;
      ASSERT_EQ(ghsrv_server_listen(server, &any, nullptr, &l), GHSRV_OK) << i;
      out->push_back(l);
    }
  }
  // How many closes were told of, when nothing more is on its way.
  size_t Closes() {
    for (int i = 0; i < 20; i++) {
      EXPECT_EQ(gcu_loop_run_once(loop, 0), GCU_LOOP_OK);
    }
    size_t n = 0;
    for (int kind : Kinds()) {
      n += kind == GHSRV_EVENT_LISTENER_CLOSED;
    }
    return n;
  }
  size_t OnTheirWay() {
    return gcu_atomic_size_load(&ghsrv_server_observer(server)->posted);
  }
  std::vector<int> Kinds() {
    std::vector<int> out;
    for (const GHSRV_Event & e : seen.Events()) {
      out.push_back(e.kind);
    }
    return out;
  }
  uint64_t Dropped() {
    return Read(server).at("reports_dropped");
  }
  ~OneLoop() {
    if (loop != nullptr) {
      DestroyLoop();
    }
    if (server != nullptr) {
      EXPECT_EQ(ghsrv_server_destroy(server, nullptr), GHSRV_OK);
    }
    EXPECT_EQ(memory.allocations.load(), memory.frees.load())
        << "[check: event-freed]";
  }
};

} // namespace

// Each listener given back is told of, more than may otherwise wait among them
// and with no memory left.
TEST(Events, EveryListenerClosedIsToldOf) {
  OneLoop o;
  o.Attach();
  std::vector<GNIO_Listener *> all;
  ASSERT_NO_FATAL_FAILURE(o.Listen(400, &all));
  ASSERT_EQ(o.Closes(), 0u);
  o.memory.sticky = true;
  o.memory.fail_at = o.memory.allocations.load();
  for (GNIO_Listener * l : all) {
    EXPECT_EQ(ghsrv_server_close_listener(o.server, l), GHSRV_OK);
  }
  EXPECT_EQ(o.Closes(), all.size()) << "[check: every-close-told]";
  o.memory.fail_at = -1;
  EXPECT_EQ(o.Dropped(), 0u);
  // They took no other event's place.
  EXPECT_EQ(o.Reload(), GHSRV_OK);
  o.Turn();
  EXPECT_EQ(o.Kinds().back(), GHSRV_EVENT_RELOADED);
}

// What was set aside for one that is never given back goes with the server,
// which the rig checks.
TEST(Events, AListenerNeverGivenBackLeavesNothing) {
  OneLoop o;
  o.Attach();
  std::vector<GNIO_Listener *> all;
  ASSERT_NO_FATAL_FAILURE(o.Listen(2, &all));
}

// The listener is refused, not its event later.
TEST(Events, AListenNeedsTheMemoryOfItsClose) {
  OneLoop o;
  o.Attach();
  std::vector<GNIO_Listener *> all;
  ASSERT_NO_FATAL_FAILURE(o.Listen(1, &all));
  GCU_Socket_Address any;
  ASSERT_EQ(
      gcu_socket_address_loopback(&any, GCU_SOCKET_IPV4, 0), GCU_SOCKET_OK);
  int refused = 0;
  GHSRV_Result r = GHSRV_ERR_OOM;
  for (long i = 0; r == GHSRV_ERR_OOM && i < 100; i++) {
    o.memory.fail_at = o.memory.allocations.load() + i;
    GNIO_Listener * l = nullptr;
    r = ghsrv_server_listen(o.server, &any, nullptr, &l);
    refused += r == GHSRV_ERR_OOM;
    if (r == GHSRV_OK) {
      all.push_back(l);
    }
  }
  o.memory.fail_at = -1;
  EXPECT_EQ(r, GHSRV_OK);
  EXPECT_GT(refused, 1);
  for (GNIO_Listener * l : all) {
    EXPECT_EQ(ghsrv_server_close_listener(o.server, l), GHSRV_OK);
  }
  EXPECT_EQ(o.Closes(), 2u);
}

// A stop closes the sockets; giving a listener back afterwards is told of as
// long as there is a loop to tell it.
TEST(Events, AListenerGivenBackAfterAStopIsToldOf) {
  OneLoop o;
  o.Attach();
  std::vector<GNIO_Listener *> all;
  ASSERT_NO_FATAL_FAILURE(o.Listen(2, &all));
  EXPECT_EQ(ghsrv_server_stop(o.server, 0), GHSRV_OK);
  EXPECT_EQ(o.Closes(), 0u);
  EXPECT_EQ(ghsrv_server_close_listener(o.server, all[0]), GHSRV_OK);
  EXPECT_EQ(o.Closes(), 1u) << "[check: close-after-a-stop-told]";
  EXPECT_EQ(o.Dropped(), 0u);
  ASSERT_NO_FATAL_FAILURE(o.DestroyLoop());
  EXPECT_EQ(ghsrv_server_close_listener(o.server, all[1]), GHSRV_OK);
  EXPECT_EQ(o.Dropped(), 1u) << "[check: close-without-a-loop-counted]";
}

#ifdef __linux__
// The system will not wake the listener's loop: the call says so, and the
// listener is as it was.
TEST(Events, ACloseThatCannotBeAskedForIsReported) {
  OneLoop o;
  o.Attach();
  std::vector<GNIO_Listener *> all;
  ASSERT_NO_FATAL_FAILURE(o.Listen(1, &all));
  EXPECT_EQ(o.Closes(), 0u);
  // The loop is woken by a write to an eventfd: the only one here, so that a
  // device which takes no octet can stand in for it.
  int wake = -1;
  for (int fd = 3; fd < 1024; fd++) {
    char at[64];
    const ssize_t n =
        readlink(("/proc/self/fd/" + std::to_string(fd)).c_str(), at, sizeof at);
    if (n > 0 && std::string(at, static_cast<size_t>(n)) ==
            "anon_inode:[eventfd]") {
      ASSERT_EQ(wake, -1);
      wake = fd;
    }
  }
  ASSERT_GE(wake, 0);
  const int kept = dup(wake);
  const int full = open("/dev/full", O_WRONLY | O_CLOEXEC);
  ASSERT_GE(kept, 0);
  ASSERT_GE(full, 0);
  ASSERT_EQ(dup2(full, wake), wake);
  const GHSRV_Result r = ghsrv_server_close_listener(o.server, all[0]);
  ASSERT_EQ(dup2(kept, wake), wake);
  close(kept);
  close(full);
  EXPECT_EQ(r, GHSRV_ERR_IO) << "[check: close-not-asked-told]";
  EXPECT_EQ(o.Closes(), 0u);
  EXPECT_EQ(ghsrv_server_close_listener(o.server, all[0]), GHSRV_OK)
      << "[check: close-asked-again]";
  EXPECT_EQ(o.Closes(), 1u);
}
#else
TEST(Events, ACloseThatCannotBeAskedForIsReported) {
  GTEST_SKIP() << "a loop's wake is made to fail through /proc and /dev/full";
}
#endif

// Before the server has a loop its events wait for one, in their order.
TEST(Events, TheyWaitForALoop) {
  OneLoop o;
  EXPECT_EQ(o.Reload(false), GHSRV_ERR_INVALID);
  EXPECT_EQ(o.Reload(), GHSRV_OK);
  EXPECT_EQ(o.seen.Events().size(), 0u);
  EXPECT_EQ(o.OnTheirWay(), 0u) << "and they do not hold the server";
  o.Attach();
  EXPECT_EQ(o.seen.Events().size(), 0u);
  o.Turn();
  const std::vector<GHSRV_Event> all = o.seen.Events();
  ASSERT_EQ(all.size(), 2u) << "[check: event-waits-for-a-loop]";
  EXPECT_FALSE(all[0].applied);
  EXPECT_TRUE(all[1].applied);
  EXPECT_EQ(o.Dropped(), 0u);
}

// One that never had a loop is destroyed with them untold: they do not hold
// it, and nobody can read a count of them afterwards.
TEST(Events, AServerDestroyedWithSomeWaiting) {
  OneLoop o;
  EXPECT_EQ(o.Reload(), GHSRV_OK);
  EXPECT_EQ(o.Dropped(), 0u);
  EXPECT_EQ(ghsrv_server_destroy(o.server, nullptr), GHSRV_OK);
  o.server = nullptr;
  EXPECT_EQ(o.seen.Events().size(), 0u);
}

// The server is there until the hook has returned.
TEST(Events, OneOnItsWayHoldsTheServer) {
  OneLoop o;
  o.Attach();
  EXPECT_EQ(o.Reload(), GHSRV_OK);
  EXPECT_EQ(o.OnTheirWay(), 1u) << "[check: event-holds-server]";
  size_t during = 0;
  o.seen.then_event = [&](const GHSRV_Event &) { during = o.OnTheirWay(); };
  o.Turn();
  EXPECT_EQ(during, 1u);
  EXPECT_EQ(o.OnTheirWay(), 0u);
  // And the next is given a turn of its own.
  EXPECT_EQ(o.Reload(), GHSRV_OK);
  o.Turn();
  EXPECT_EQ(o.seen.Events().size(), 2u) << "[check: event-posted-again]";
}

// A hook that always leads to another event: each has a turn of the loop to
// itself, and the loop does its other work in between.
TEST(Events, OneRoundATurn) {
  OneLoop o;
  o.Attach();
  o.seen.then_event = [&](const GHSRV_Event &) {
    if (o.seen.Events().size() < 10) {
      (void)o.Reload(false);
    }
  };
  (void)o.Reload(false);
  for (size_t turn = 1; turn <= 10; turn++) {
    o.Turn();
    EXPECT_EQ(o.seen.Events().size(), turn) << "[check: event-round-a-turn]";
  }
  o.Turn();
  EXPECT_EQ(o.seen.Events().size(), 10u);
  EXPECT_EQ(o.Dropped(), 0u);
}

namespace {

// A server whose hook asks again for each reload that is refused, by @p again,
// is stopped: its loop's destroy, and so the join, ends all the same, and
// every reload was told of or counted as dropped.
void RetriesThroughAStop(loopback::Server & s, tls_loopback::ServerTls & tls,
    GHSRV_ReloadKind kind, const std::function<GHSRV_Result()> & again) {
  std::atomic<bool> give_up{false};
  std::atomic<uint64_t> told{0};
  struct Hook {
    const std::function<GHSRV_Result()> & again;
    std::atomic<bool> & give_up;
    std::atomic<uint64_t> & told;
    std::atomic<bool> inside{false}; // one called in itself asks no more
  } hook{again, give_up, told};
  // Not the collector, which would keep each of them.
  s.observe = false;
  s.config.observe.user_data = &hook;
  s.config.observe.on_event = [](void * u, const GHSRV_Event * e) {
    Hook * h = static_cast<Hook *>(u);
    if (e->kind == GHSRV_EVENT_RELOADED) {
      h->told++;
      if (!e->applied && !h->give_up && !h->inside.exchange(true)) {
        (void)h->again();
        h->inside = false;
      }
    }
  };
  GHSRV_ListenerConfig config;
  ghsrv_listener_config_default(&config);
  config.tls = &tls.settings;
  s.Start(&config);
  // The loop still takes connections and what is posted to it meanwhile.
  EXPECT_NE(again(), GHSRV_OK);
  ASSERT_TRUE(WaitFor([&] { return told.load() > 100; }));
  tls_loopback::Client c;
  EXPECT_TRUE(c.Connect(s.port)) << "the loop does nothing else";
  c.sock.Close();
  EXPECT_EQ(ghsrv_server_stop(s.server, 0), GHSRV_OK);
  std::atomic<bool> joined{false};
  std::thread join([&] {
    EXPECT_EQ(ghsrv_server_join(s.server), GHSRV_OK);
    joined = true;
  });
  const bool in_time = WaitFor([&] { return joined.load(); }, 10000);
  give_up = true;
  join.join();
  s.stopped = true;
  EXPECT_TRUE(in_time) << "[check: event-last-round]";
  const GHSRV_ServerCounts n = s.Stats().counts;
  EXPECT_EQ(n.reloads_refused[kind], told.load() + n.reports_dropped);
}

} // namespace

TEST(Events, AHookThatRetriesTheSettingsLetsTheServerEnd) {
  tls_loopback::ServerTls tls;
  loopback::Server s;
  RetriesThroughAStop(s, tls, GHSRV_RELOAD_SETTINGS, [&] {
    GHSRV_Limits bad = s.config.limits;
    bad.output_max_bytes = SIZE_MAX;
    return ghsrv_server_reload_settings(
        s.server, &bad, nullptr, nullptr, nullptr);
  });
}

TEST(Events, AHookThatRetriesTheCertificateLetsTheServerEnd) {
  tls_loopback::ServerTls tls;
  GNIO_TlsSettings none = tls.settings;
  none.config = nullptr;
  loopback::Server s;
  RetriesThroughAStop(s, tls, GHSRV_RELOAD_TLS, [&] {
    return ghsrv_server_reload_tls(s.server, s.listener, &none);
  });
}

// A loop destroyed with events posted to it tells of them all the same. What
// their hooks lead to has no loop left, and the server is stopping.
TEST(Events, ALoopThatIsDestroyedTellsOfWhatItHad) {
  OneLoop o;
  o.Attach();
  o.seen.then_event = [&](const GHSRV_Event & e) {
    if (e.kind == GHSRV_EVENT_RELOADED && o.seen.Events().size() == 1) {
      EXPECT_EQ(o.Reload(), GHSRV_OK);
      EXPECT_EQ(o.seen.Events().size(), 1u) << "[check: event-reentered]";
      EXPECT_EQ(ghsrv_server_stop(o.server, 0), GHSRV_OK);
    }
  };
  EXPECT_EQ(o.Reload(), GHSRV_OK);
  o.DestroyLoop();
  EXPECT_EQ(o.Kinds(),
      (std::vector<int>{GHSRV_EVENT_RELOADED}));
  EXPECT_EQ(o.Dropped(), 2u) << "[check: event-loop-destroyed]";
}

// The same with no stop: another loop may come, and what is left waits for it.
TEST(Events, WhatADestroyedLoopsHooksLedToWaitsForTheNext) {
  OneLoop o;
  o.Attach();
  o.seen.then_event = [&](const GHSRV_Event &) {
    if (o.seen.Events().size() == 1) {
      EXPECT_EQ(o.Reload(), GHSRV_OK);
    }
  };
  EXPECT_EQ(o.Reload(false), GHSRV_ERR_INVALID);
  o.DestroyLoop();
  EXPECT_EQ(o.seen.Events().size(), 1u);
  EXPECT_EQ(o.OnTheirWay(), 0u);
  o.Attach();
  o.Turn();
  EXPECT_EQ(o.seen.Events().size(), 2u) << "[check: event-kept-for-a-loop]";
  EXPECT_EQ(o.Dropped(), 0u);
}

// A stop of a server that has no loop, and will be given none.
TEST(Events, WithNoLoopToComeTheyAreCountedDropped) {
  OneLoop o;
  EXPECT_EQ(o.Reload(), GHSRV_OK);
  EXPECT_EQ(ghsrv_server_stop(o.server, 0), GHSRV_OK);
  EXPECT_EQ(o.Dropped(), 2u) << "[check: event-no-loop-dropped]";
  EXPECT_EQ(o.Reload(), GHSRV_OK);
  EXPECT_EQ(o.Dropped(), 3u);
  EXPECT_EQ(o.seen.Events().size(), 0u);
}

// Nobody runs the loop, and reloads go on: so many wait, and the stop's.
TEST(Events, SoManyWaitAndTheStop) {
  OneLoop o;
  o.Attach();
  const size_t most = 256;
  for (size_t i = 0; i < most + 5; i++) {
    EXPECT_EQ(o.Reload(), GHSRV_OK);
  }
  EXPECT_EQ(o.Dropped(), 5u) << "[check: event-waiting-bound]";
  EXPECT_EQ(ghsrv_server_stop(o.server, 0), GHSRV_OK);
  o.Turn();
  EXPECT_EQ(o.seen.Events(GHSRV_EVENT_RELOADED).size(), most);
  EXPECT_EQ(o.Kinds().back(), GHSRV_EVENT_STOP_BEGUN);
  // Told, they make room.
  EXPECT_EQ(o.Reload(), GHSRV_OK);
  o.Turn();
  EXPECT_EQ(o.Dropped(), 5u) << "[check: event-waiting-again]";
}

// Those a loop has taken and not told of count as well, the one whose hook is
// running among them: there are never more than so many.
TEST(Events, SoManyAreUntoldWithTheOnesTaken) {
  OneLoop o;
  o.Attach();
  const size_t most = 256;
  for (size_t i = 0; i < most; i++) {
    EXPECT_EQ(o.Reload(), GHSRV_OK);
  }
  EXPECT_EQ(o.Dropped(), 0u);
  o.seen.then_event = [&](const GHSRV_Event &) {
    const size_t n = o.seen.Events().size();
    if (n == 1) {
      EXPECT_EQ(o.Reload(), GHSRV_OK);
      EXPECT_EQ(o.Dropped(), 1u) << "[check: event-taken-bound]";
    } else if (n == 2) {
      // One has been told, and there is room for one.
      EXPECT_EQ(o.Reload(), GHSRV_OK);
      EXPECT_EQ(o.Dropped(), 1u);
      EXPECT_EQ(o.Reload(), GHSRV_OK);
      EXPECT_EQ(o.Dropped(), 2u);
    }
  };
  o.Turn();
  EXPECT_EQ(o.seen.Events().size(), most);
  o.Turn();
  EXPECT_EQ(o.seen.Events().size(), most + 1);
  EXPECT_EQ(o.Dropped(), 2u);
}

TEST(Events, OneWithNoMemoryIsCountedDropped) {
  OneLoop o;
  o.Attach();
  o.memory.fail_at = static_cast<long>(o.memory.allocations.load());
  EXPECT_EQ(o.Reload(), GHSRV_OK);
  o.memory.fail_at = -1;
  EXPECT_EQ(o.Dropped(), 1u) << "[check: event-dropped]";
  // The stop's own needs none.
  o.memory.fail_at = static_cast<long>(o.memory.allocations.load());
  EXPECT_EQ(ghsrv_server_stop(o.server, 0), GHSRV_OK);
  o.memory.fail_at = -1;
  o.Turn();
  EXPECT_EQ(o.Kinds(), (std::vector<int>{GHSRV_EVENT_STOP_BEGUN}));
  EXPECT_EQ(o.Dropped(), 1u);
}

// ---- Stop -------------------------------------------------------------------------------

// A stop is told of once, by a loop; one that ends in time has nothing more to
// say.
TEST(Events, AStopThatEndsInTime) {
  loopback::Server s;
  s.on_request = [](GHSRV_Request * r) {
    Answer(r);
    ghsrv_request_release(r);
  };
  s.Start();
  loopback::Client c;
  ASSERT_TRUE(c.Connect(s.port));
  ASSERT_TRUE(c.Send(script_rig::Get()));
  ASSERT_TRUE(c.ReadUntil([](const std::string & g) {
    return g.find("\r\n\r\n") != std::string::npos;
  }));
  EXPECT_EQ(s.reports.Events().size(), 0u) << "traffic is no event";
  ASSERT_EQ(ghsrv_server_stop(s.server, 60000), GHSRV_OK);
  ASSERT_TRUE(WaitFor([&] { return s.reports.Events().size() == 1; }));
  const std::vector<GHSRV_Event> begun = s.reports.Events();
  ASSERT_EQ(begun.size(), 1u);
  EXPECT_EQ(Said(begun[0]), Expected([](GHSRV_Event & e) {
    e.kind = GHSRV_EVENT_STOP_BEGUN;
    e.drain_ms = 60000;
  }));
  EXPECT_NE(s.reports.event_threads[0], std::this_thread::get_id());
  ASSERT_EQ(ghsrv_server_stop(s.server, 5), GHSRV_OK);
  EXPECT_EQ(ghsrv_server_join(s.server), GHSRV_OK);
  s.stopped = true;
  EXPECT_EQ(s.reports.Events().size(), 1u) << "[check: event-stop-once]";
}

// The time runs out on three connections: one with a request the application
// holds, one HTTP/2 with two, and one that is idle ends at once and is none
// of them.
TEST(Events, AStopWhoseTimeRunsOut) {
  loopback::Server s;
  s.Start();
  loopback::Client idle;
  loopback::Client one;
  loopback::Client two;
  ASSERT_TRUE(idle.Connect(s.port));
  ASSERT_TRUE(one.Connect(s.port));
  ASSERT_TRUE(two.Connect(s.port));
  ASSERT_TRUE(one.Send(script_rig::Get()));
  ASSERT_TRUE(two.Send(script_rig::Get()));
  GHSRV_Request * a = s.inbox.Take();
  GHSRV_Request * b = s.inbox.Take();
  ASSERT_NE(a, nullptr);
  ASSERT_NE(b, nullptr);
  ASSERT_TRUE(WaitFor([&] { return s.Stats().connections == 3; }));
  ASSERT_EQ(ghsrv_server_stop(s.server, 50), GHSRV_OK);
  EXPECT_EQ(ghsrv_server_join(s.server), GHSRV_OK);
  s.stopped = true;
  const std::vector<GHSRV_Event> all = s.reports.Events();
  ASSERT_EQ(all.size(), 2u) << "[check: event-deadline]";
  EXPECT_EQ(all[0].kind, GHSRV_EVENT_STOP_BEGUN);
  EXPECT_EQ(all[0].drain_ms, 50u);
  EXPECT_EQ(Said(all[1]), Expected([](GHSRV_Event & e) {
    e.kind = GHSRV_EVENT_DRAIN_DEADLINE;
    e.connections = 2;
    e.requests = 2;
  })) << "[check: event-deadline-says]";
  EXPECT_NE(s.reports.event_threads[1], std::this_thread::get_id());
  ghsrv_request_release(a);
  ghsrv_request_release(b);
}

// The same with one connection of HTTP/2, whose requests are its streams.
TEST(Events, AStopWhoseTimeRunsOutOnStreams) {
  loopback::Server s;
  s.Start();
  loopback::Client c;
  ASSERT_TRUE(c.Connect(s.port));
  ASSERT_TRUE(c.Send(h2rig::Preface() + H2Get(1) + H2Get(3) + H2Get(5)));
  std::vector<GHSRV_Request *> held;
  for (int i = 0; i < 3; i++) {
    held.push_back(s.inbox.Take());
    ASSERT_NE(held.back(), nullptr);
  }
  ASSERT_EQ(ghsrv_server_stop(s.server, 50), GHSRV_OK);
  EXPECT_EQ(ghsrv_server_join(s.server), GHSRV_OK);
  s.stopped = true;
  const std::vector<GHSRV_Event> late =
      s.reports.Events(GHSRV_EVENT_DRAIN_DEADLINE);
  ASSERT_EQ(late.size(), 1u);
  EXPECT_EQ(late[0].connections, 1u);
  EXPECT_EQ(late[0].requests, 3u);
  for (GHSRV_Request * r : held) {
    ghsrv_request_release(r);
  }
}

// The application holds a lock over a reload and over a stop, and its hook
// takes the same one: no event is told of inside the call that led to it.
TEST(Events, NoneIsToldInsideTheCallThatLedToIt) {
  loopback::Server s;
  std::atomic<std::thread::id> caller{};
  std::atomic<int> inside{0};
  s.reports.then_event = [&](const GHSRV_Event &) {
    inside += caller.load() == std::this_thread::get_id();
  };
  s.Start();
  caller = std::this_thread::get_id();
  EXPECT_EQ(ghsrv_server_reload_settings(
                s.server, &s.config.limits, nullptr, nullptr, nullptr),
      GHSRV_OK);
  EXPECT_EQ(ghsrv_server_reload_tls(s.server, nullptr, nullptr),
      GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_server_stop(s.server, 0), GHSRV_OK);
  EXPECT_EQ(ghsrv_server_join(s.server), GHSRV_OK);
  s.stopped = true;
  EXPECT_EQ(inside.load(), 0) << "[check: event-inside-a-call]";
  std::vector<int> kinds;
  for (const GHSRV_Event & e : s.reports.Events()) {
    kinds.push_back(e.kind);
  }
  EXPECT_EQ(kinds,
      (std::vector<int>{GHSRV_EVENT_RELOADED, GHSRV_EVENT_RELOADED,
          GHSRV_EVENT_STOP_BEGUN}))
      << "[check: event-order]";
}

// The loops can have drained, and another thread have joined them and be
// destroying the server, while the stop has still to return: the destroy waits
// for it, and does not refuse.
TEST(Events, ADestroyWaitsForAStopToReturn) {
  OneLoop o;
  struct Seam {
    GHSRV_Server * server;
    std::thread other;
    std::atomic<bool> destroyed{false};
    bool early = false;
  } seam;
  seam.server = o.server;
  ghsrv_server_test_stop_returning([](void * u) {
    Seam * s = static_cast<Seam *>(u);
    // Nothing else holds the server, so this destroy goes ahead if it may.
    s->other = std::thread([s] {
      EXPECT_EQ(ghsrv_server_destroy(s->server, nullptr), GHSRV_OK);
      s->destroyed = true;
    });
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    s->early = s->destroyed;
    EXPECT_FALSE(s->early) << "[check: stop-holds-server]";
    if (s->early) {
      std::fflush(stdout);
      std::_Exit(1); // The stop would go on with a server that is gone.
    }
  }, &seam);
  EXPECT_EQ(ghsrv_server_stop(o.server, 0), GHSRV_OK);
  ghsrv_server_test_stop_returning(nullptr, nullptr);
  seam.other.join();
  EXPECT_TRUE(seam.destroyed.load());
  o.server = nullptr;
}

// The hook of a stop may stop the server again, and may ask it anything.
TEST(Events, AHookMayCallTheServer) {
  loopback::Server s;
  s.Start();
  std::atomic<int> calls{0};
  s.reports.then_event = [&](const GHSRV_Event &) {
    calls++;
    EXPECT_EQ(ghsrv_server_stop(s.server, 1), GHSRV_OK);
    (void)s.Stats();
    size_t held = 0;
    EXPECT_EQ(ghsrv_server_destroy(s.server, &held), GHSRV_ERR_REFUSED);
    EXPECT_GT(held, 0u);
  };
  // A reload's hook stops it: the stop has an event of its own, after it.
  EXPECT_EQ(ghsrv_server_reload_settings(
                s.server, &s.config.limits, nullptr, nullptr, nullptr),
      GHSRV_OK);
  ASSERT_TRUE(WaitFor([&] { return calls.load() == 2; }));
  EXPECT_EQ(ghsrv_server_join(s.server), GHSRV_OK);
  s.stopped = true;
  s.reports.then_event = nullptr;
}

// ---- Reloads ------------------------------------------------------------------------------

TEST(Events, EachReload) {
  tls_loopback::ServerTls tls;
  tls_loopback::ServerTls next;
  GHSRV_ListenerConfig config;
  ghsrv_listener_config_default(&config);
  config.tls = &tls.settings;
  config.net.name = "front";
  loopback::Server s;
  s.Start(&config);
  GTLS_TicketKey key{};
  std::memset(key.name, 1, sizeof key.name);
  std::memset(key.key, 2, sizeof key.key);
  const int64_t now = static_cast<int64_t>(std::time(nullptr));
  key.not_before = now - 10;
  key.not_after = now + 3600;
  GTLS_TicketKey stale = key;
  stale.not_after = now - 5;
  GHSRV_Limits bad = s.config.limits;
  bad.output_max_bytes = SIZE_MAX;
  GHSRV_Timeouts slow = s.config.timeouts;
  slow.revocation_fetch_ms = 1000u * 3600;
  GNIO_TlsSettings none = next.settings;
  none.config = nullptr;
  struct Row {
    const char * what;
    std::function<GHSRV_Result()> ask;
    GHSRV_ReloadKind kind;
    bool applied;
    const char * listener;
  } rows[] = {
      {"settings", [&] {
         return ghsrv_server_reload_settings(
             s.server, &s.config.limits, nullptr, nullptr, nullptr);
       }, GHSRV_RELOAD_SETTINGS, true, ""},
      {"settings, invalid", [&] {
         return ghsrv_server_reload_settings(
             s.server, &bad, nullptr, nullptr, nullptr);
       }, GHSRV_RELOAD_SETTINGS, false, ""},
      {"settings, refused together", [&] {
         return ghsrv_server_reload_settings(
             s.server, nullptr, &slow, nullptr, nullptr);
       }, GHSRV_RELOAD_SETTINGS, false, ""},
      {"tls", [&] {
         return ghsrv_server_reload_tls(s.server, s.listener, &next.settings);
       }, GHSRV_RELOAD_TLS, true, "front"},
      {"tls, refused by the listener", [&] {
         return ghsrv_server_reload_tls(s.server, s.listener, &none);
       }, GHSRV_RELOAD_TLS, false, "front"},
      {"tls, of no listener", [&] {
         return ghsrv_server_reload_tls(s.server, nullptr, &next.settings);
       }, GHSRV_RELOAD_TLS, false, ""},
      {"tls, with nothing", [&] {
         return ghsrv_server_reload_tls(s.server, s.listener, nullptr);
       }, GHSRV_RELOAD_TLS, false, ""},
      {"key", [&] {
         return ghsrv_server_rotate_ticket_key(
             s.server, s.listener, &key, now);
       }, GHSRV_RELOAD_TICKET_KEY, true, "front"},
      {"key, stale", [&] {
         return ghsrv_server_rotate_ticket_key(
             s.server, s.listener, &stale, now);
       }, GHSRV_RELOAD_TICKET_KEY, false, "front"},
      {"key, of no listener", [&] {
         return ghsrv_server_rotate_ticket_key(s.server, nullptr, &key, now);
       }, GHSRV_RELOAD_TICKET_KEY, false, ""},
  };
  size_t told = 0;
  COUNTER_CONTROL("hook_calls.event", Read(s.server));
  for (const Row & row : rows) {
    SCOPED_TRACE(row.what);
    const GHSRV_Result result = row.ask();
    EXPECT_EQ(result == GHSRV_OK, row.applied);
    ++told;
    ASSERT_TRUE(WaitFor([&] { return s.reports.Events().size() == told; }))
        << "[check: event-reload]";
    const std::vector<GHSRV_Event> all = s.reports.Events();
    EXPECT_EQ(Said(all.back()), Expected([&](GHSRV_Event & e) {
      e.kind = GHSRV_EVENT_RELOADED;
      e.reload = row.kind;
      e.result = result;
      e.applied = row.applied;
      std::strcpy(e.listener, row.listener);
    })) << "[check: event-reload-says]";
    EXPECT_NE(s.reports.event_threads.back(), std::this_thread::get_id());
  }
  COUNTER_READS("hook_calls.event", Read(s.server), told);
}

// Asked from a fiber of a loop's: told by the loop, off it.
TEST(Events, AReloadFromAFiber) {
  NEEDS_FIBERS();
  OneLoop o;
  o.Attach();
  OnFiber([&] {
    EXPECT_EQ(o.Reload(), GHSRV_OK);
    EXPECT_EQ(o.seen.Events().size(), 0u);
  });
  o.Turn();
  EXPECT_EQ(o.seen.Events(GHSRV_EVENT_RELOADED).size(), 1u);
  EXPECT_EQ(o.seen.on_fiber, 0);
}

// ---- Listeners ------------------------------------------------------------------------------

#ifdef _WIN32
TEST(Events, AListenerThatFailed) {
  GTEST_SKIP() << "a listening socket's shutdown fails its accepts on Linux; Windows "
                  "refuses the shutdown (WSAENOTCONN)";
}

TEST(Events, AnAcceptThatWaits) {
  GTEST_SKIP() << "no limit on descriptors (RLIMIT_NOFILE) to run an accept out of them";
}
#else
namespace {

// A server on a socket this test made, so that it can break it.
struct Adopted {
  loopback::Server s;
  GHSRV_Server * server = nullptr;
  int fd = -1;
  uint16_t port = 0;

  void Start(const char * name) {
    s.before_listen = [](GHSRV_Server *) {};
    s.Start();
    fd = socket(AF_INET, SOCK_STREAM, 0);
    ASSERT_GE(fd, 0);
    struct sockaddr_in sin;
    std::memset(&sin, 0, sizeof sin);
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    ASSERT_EQ(bind(fd, reinterpret_cast<struct sockaddr *>(&sin), sizeof sin),
        0);
    ASSERT_EQ(listen(fd, 16), 0);
    socklen_t len = sizeof sin;
    ASSERT_EQ(
        getsockname(fd, reinterpret_cast<struct sockaddr *>(&sin), &len), 0);
    port = ntohs(sin.sin_port);
    GHSRV_ListenerConfig config;
    ghsrv_listener_config_default(&config);
    config.net.name = name;
    // The server closes the one it is given; this keeps its own.
    const int given = dup(fd);
    ASSERT_GE(given, 0);
    ASSERT_EQ(ghsrv_server_adopt_listener(s.server,
                  static_cast<GCU_Socket_Native>(given), GCU_SOCKET_IPV4,
                  &config, nullptr),
        GHSRV_OK);
  }
};

} // namespace

// The socket stops listening under it.
TEST(Events, AListenerThatFailed) {
  Adopted a;
  a.Start("lost");
  ASSERT_EQ(shutdown(a.fd, SHUT_RDWR), 0);
  ASSERT_TRUE(WaitFor([&] { return a.s.reports.Events().size() == 1; }))
      << "[check: event-listener-failed]";
  const GHSRV_Event e = a.s.reports.Events()[0];
  EXPECT_EQ(Said(e), Expected([&](GHSRV_Event & want) {
    want.kind = GHSRV_EVENT_LISTENER_FAILED;
    want.os_error = EINVAL;
    std::strcpy(want.listener, "lost");
  })) << "[check: event-listener-says]";
  // The other listener serves on.
  loopback::Client c;
  EXPECT_TRUE(c.Connect(a.s.port));
}

// No descriptors for two accepts in a row; then there are.
TEST(Events, AnAcceptThatWaits) {
  if (loopback::UnderValgrind()) {
    GTEST_SKIP() << "Valgrind does not run the kernel out of descriptors";
  }
  loopback::Server s;
  GHSRV_ListenerConfig config;
  ghsrv_listener_config_default(&config);
  config.net.name = "starved";
  s.Start(&config);
  loopback::Client first;
  ASSERT_TRUE(first.Connect(s.port)); // the accept under way takes this one
  ASSERT_TRUE(WaitFor([&] { return s.Stats().connections == 1; }));
  loopback::Client c;
  c.fd = socket(AF_INET, SOCK_STREAM, 0);
  ASSERT_GE(c.fd, 0);
  struct rlimit old;
  ASSERT_EQ(getrlimit(RLIMIT_NOFILE, &old), 0);
  const int probe = dup(0);
  ASSERT_GE(probe, 0);
  close(probe);
  struct rlimit low = old;
  low.rlim_cur = static_cast<rlim_t>(probe) + 8;
  ASSERT_EQ(setrlimit(RLIMIT_NOFILE, &low), 0);
  std::vector<int> fill;
  for (int x; (x = dup(0)) >= 0;) {
    fill.push_back(x);
  }
  struct sockaddr_in sin;
  std::memset(&sin, 0, sizeof sin);
  sin.sin_family = AF_INET;
  sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  sin.sin_port = htons(s.port);
  const bool connected =
      connect(c.fd, reinterpret_cast<struct sockaddr *>(&sin), sizeof sin) == 0;
  loopback::Client more;
  const bool two = WaitFor([&] { return s.reports.Events().size() >= 2; });
  for (int x : fill) {
    close(x);
  }
  (void)setrlimit(RLIMIT_NOFILE, &old);
  ASSERT_TRUE(connected);
  ASSERT_TRUE(two) << "[check: event-backoff]";
  const std::vector<GHSRV_Event> all = s.reports.Events();
  for (int i = 0; i < 2; i++) {
    EXPECT_EQ(Said(all[i]), Expected([&](GHSRV_Event & want) {
      want.kind = GHSRV_EVENT_ACCEPT_BACKOFF;
      want.os_error = EMFILE;
      want.delay_ms = i == 0 ? 10 : 20;
      std::strcpy(want.listener, "starved");
    })) << "[check: event-backoff-says]";
  }
  // Accepted once it could be.
  EXPECT_TRUE(WaitFor([&] { return s.Stats().connections == 2; }));
}
#endif

// ---- Internal errors ---------------------------------------------------------------------------

namespace {

// What GNIO holds for the server between a reload and an accept, as this
// library lays it out; all zero is a set of limits it never lets through.
struct FakeSettings {
  const GHSRV_Allocator * base;
  GHSRV_Limits limits;
  GHSRV_Timeouts timeouts;
};

} // namespace

// A defect of this library's, planted in a connection's engine: told of with
// where it was, how many, and the listener; and one of the next request's is
// another event, not the sum.
TEST(Events, AnInternalErrorOnAConnection) {
  struct Row {
    const char * what;
    bool h2;
    GHSRV_InternalErrorPlace place;
  } rows[] = {{"HTTP/1.1", false, GHSRV_PLACE_HTTP1},
      {"HTTP/2", true, GHSRV_PLACE_HTTP2}};
  for (const Row & row : rows) {
    SCOPED_TRACE(row.what);
    loopback::Server s;
    std::atomic<int> errors{2};
    s.on_request = [&](GHSRV_Request * r) {
      r->session->engine->internal_errors +=
          static_cast<uint64_t>(errors.load());
      Answer(r);
      ghsrv_request_release(r);
    };
    GHSRV_ListenerConfig config;
    ghsrv_listener_config_default(&config);
    config.net.name = "front";
    s.Start(&config);
    loopback::Client c;
    ASSERT_TRUE(c.Connect(s.port));
      ASSERT_TRUE(c.Send(row.h2 ? h2rig::Preface() + H2Get(1)
                              : script_rig::Get()));
    ASSERT_TRUE(WaitFor([&] { return s.reports.Events().size() == 1; }))
        << "[check: event-internal]";
    ASSERT_TRUE(WaitFor([&] { return s.reports.Count() == 1; }));
    errors = 3;
    ASSERT_TRUE(c.Send(row.h2 ? H2Get(3) : script_rig::Get()));
    ASSERT_TRUE(WaitFor([&] { return s.reports.Count() == 2; }));
    const std::vector<GHSRV_Event> all = s.reports.Events();
    ASSERT_EQ(all.size(), 2u);
    for (int i = 0; i < 2; i++) {
      EXPECT_EQ(Said(all[i]), Expected([&](GHSRV_Event & e) {
        e.kind = GHSRV_EVENT_INTERNAL_ERROR;
        e.place = row.place;
        e.count = i == 0 ? 2 : 3;
        std::strcpy(e.listener, "front");
      })) << "[check: event-internal-says]";
    }
    EXPECT_EQ(s.Stats().internal_errors, 5u);
  }
}

// One found as a connection is accepted.
TEST(Events, AnInternalErrorOnAnAccept) {
  loopback::Server s;
  s.Start();
  static FakeSettings fake; // zero, and outlives the server
  GNIO_SettingsData data = {&fake, [](void *) {}};
  ASSERT_EQ(gnio_server_reconfigure(
                ghsrv_server_net(s.server), nullptr, nullptr, &data),
      GNIO_OK);
  loopback::Client c;
  // The server drops what it cannot serve, and the client may hear of that
  // before its connect is seen to have succeeded: the event says it came.
  if (c.Connect(s.port)) {
    EXPECT_TRUE(c.ReadToEnd());
  }
  ASSERT_TRUE(WaitFor([&] { return s.reports.Events().size() == 1; }))
      << "[check: event-internal-accept]";
  EXPECT_EQ(Said(s.reports.Events()[0]), Expected([](GHSRV_Event & e) {
    e.kind = GHSRV_EVENT_INTERNAL_ERROR;
    e.place = GHSRV_PLACE_ACCEPT;
    e.count = 1;
  }));
  EXPECT_EQ(s.Stats().internal_errors, 1u);
}

// One found by the destroy is its result, and no event: memory taken from the
// server's budget while it is being taken apart. The server is lost, so its
// memory is the test's to free.
TEST(Events, AnInternalErrorOnTheDestroyIsItsResult) {
  struct Arena {
    GHSRV_Allocator allocator;
    std::set<void *> live;
    ~Arena() {
      for (void * p : live) {
        std::free(p);
      }
    }
  } arena;
  arena.allocator.ctx = &arena;
  arena.allocator.malloc_fn = [](void * u, size_t n) -> void * {
    void * p = std::malloc(n);
    static_cast<Arena *>(u)->live.insert(p);
    return p;
  };
  arena.allocator.calloc_fn = [](void * u, size_t n, size_t size) -> void * {
    void * p = std::calloc(n, size);
    static_cast<Arena *>(u)->live.insert(p);
    return p;
  };
  arena.allocator.realloc_fn = [](void * u, void * old, size_t n) -> void * {
    Arena * a = static_cast<Arena *>(u);
    a->live.erase(old);
    void * p = std::realloc(old, n);
    a->live.insert(p);
    return p;
  };
  arena.allocator.free_fn = [](void * u, void * p) {
    static_cast<Arena *>(u)->live.erase(p);
    std::free(p);
  };
  reports::Collector seen;
  GHSRV_ServerConfig config;
  ghsrv_server_config_default(&config);
  config.handler = [](GHSRV_Request *, void *) {};
  config.allocator = &arena.allocator;
  config.observe = seen.Config();
  GHSRV_Server * server = nullptr;
  ASSERT_EQ(ghsrv_server_create(&config, &server), GHSRV_OK);
  GNIO_Server * net = ghsrv_server_net(server);
  GNIO_SettingsData data = {gnio_server_budget(net), [](void * u) {
                              const GNIO_Allocator * a =
                                  gnio_budget_allocator(
                                      static_cast<GNIO_Budget *>(u));
                              EXPECT_NE(a->malloc_fn(a->ctx, 16), nullptr);
                            }};
  ASSERT_EQ(gnio_server_reconfigure(net, nullptr, nullptr, &data), GNIO_OK);
  EXPECT_EQ(ghsrv_server_destroy(server, nullptr), GHSRV_ERR_INTERNAL);
  EXPECT_EQ(seen.Events().size(), 0u);
}

// Errors no loop was left to tell of are dropped, one for each place.
TEST(Events, ErrorsThatCannotBeToldAreCountedDropped) {
  NEEDS_FIBERS();
  GHSRV_ServerCounts counted{};
  reports::Observed o;
  GCU_Loop * loop = nullptr;
  ASSERT_EQ(gcu_loop_create(&loop, nullptr), GCU_LOOP_OK);
  o.Open(loop, &counted);
  OnFiber([&] {
    ghsrv_observed_errors(o.conn, GHSRV_PLACE_CONNECTION, 1);
    o.Deliver();
    EXPECT_EQ(o.seen.Events().size(), 0u);
  });
  while (gcu_loop_pending(loop) > 0) {
    ASSERT_EQ(gcu_loop_run_once(loop, 1000), GCU_LOOP_OK);
  }
  const std::vector<GHSRV_Event> all = o.seen.Events();
  ASSERT_EQ(all.size(), 1u) << "the loop took it";
  EXPECT_EQ(all[0].place, GHSRV_PLACE_CONNECTION);
  EXPECT_EQ(all[0].count, 1u);
  OnFiber([&] {
    ghsrv_observed_errors(o.conn, GHSRV_PLACE_HTTP1, 4);
    ghsrv_observed_errors(o.conn, GHSRV_PLACE_CONNECTION, 1);
    ghsrv_observed_test_refuse_posts(1);
    o.Close();
    ghsrv_observed_test_refuse_posts(0);
  });
  EXPECT_EQ(counted.reports_dropped, 2u) << "[check: event-errors-dropped]";
  EXPECT_EQ(o.seen.Events().size(), 1u);
  EXPECT_EQ(gcu_loop_destroy(loop), GCU_LOOP_OK);
}

// Only the events were asked for: the connections tell of theirs all the same.
TEST(Events, TheOnlyHook) {
  loopback::Server s;
  s.observe = false;
  reports::Collector seen;
  s.config.observe = seen.Config();
  s.config.observe.on_request = nullptr;
  s.config.observe.on_connection = nullptr;
  s.Start();
  loopback::Client c;
  ASSERT_TRUE(c.Connect(s.port));
  ASSERT_TRUE(c.Send(script_rig::Get()));
  GHSRV_Request * r = s.inbox.Take();
  ASSERT_NE(r, nullptr);
  s.StopAndJoin(20);
  ghsrv_request_release(r);
  const std::vector<GHSRV_Event> all = seen.Events();
  ASSERT_EQ(all.size(), 2u) << "[check: event-only-hook]";
  EXPECT_EQ(all[1].kind, GHSRV_EVENT_DRAIN_DEADLINE);
  EXPECT_EQ(all[1].connections, 1u);
  EXPECT_EQ(all[1].requests, 1u);
  EXPECT_EQ(seen.Count(), 0u);
  EXPECT_EQ(seen.ConnectionCount(), 0u);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
