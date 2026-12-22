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
 * A request's cancel watch and its label.
 */

#include <gtest/gtest.h>

#include "../counts.h"
#include "../counting_allocator.h"
#include "../ws_sock.h"

#include "../../src/request/request_internal.h"

#include <ghoti.io/cutil/mutex.h>

#include <atomic>
#include <chrono>
#include <cstring>
#include <string>
#include <thread>
#include <vector>

namespace {

using loopback::Client;

const std::string kGet = "GET /a HTTP/1.1\r\nHost: x\r\n\r\n";

struct Told {
  std::atomic<int> calls{0};
  GHSRV_Request * request = nullptr;
  std::atomic<std::thread::id> on{};
  static void Fn(GHSRV_Request * r, void * u) {
    Told * t = static_cast<Told *>(u);
    t->request = r;
    t->on = std::this_thread::get_id();
    t->calls++;
  }
  bool Wait(int n = 1, int ms = 5000) {
    for (int i = 0; i < ms / 2 && calls.load() < n; i++) {
      std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
    return calls.load() >= n;
  }
};

// A loop the test runs when it chooses, so that what has been posted and not
// yet run stays that way until then.
struct OwnLoop {
  GCU_Loop * loop = nullptr;
  OwnLoop() { EXPECT_EQ(gcu_loop_create(&loop, nullptr), GCU_LOOP_OK); }
  ~OwnLoop() {
    Run();
    EXPECT_EQ(gcu_loop_destroy(loop), GCU_LOOP_OK);
  }
  void Run() {
    while (gcu_loop_pending(loop) > 0) {
      (void)gcu_loop_run_once(loop, 100);
    }
  }
};

// Each test starts a server whose handler hands its requests to the test.
struct Watch : ::testing::Test {
  loopback::Server srv;
  std::vector<std::unique_ptr<Client>> clients;
  GHSRV_Request * Get() {
    clients.push_back(std::make_unique<Client>());
    Client & c = *clients.back();
    EXPECT_TRUE(c.Connect(srv.port));
    EXPECT_TRUE(c.Send(kGet));
    GHSRV_Request * r = srv.inbox.Take();
    EXPECT_NE(r, nullptr);
    return r;
  }
  // The server gives up on everything, which cancels every exchange.
  void CancelAll() { srv.StopAndJoin(0); }
};

void Respond(GHSRV_Request * r) {
  GHSRV_ResponseHead h{};
  h.status = 204;
  EXPECT_EQ(ghsrv_request_respond(r, &h, 1, nullptr), GHSRV_OK);
}

TEST_F(Watch, FiresOnceWhenThePeerResetsItsStream) {
  srv.Start();
  wssock::H2<wssock::PlainLink> h;
  ASSERT_TRUE(h.Start(srv.port));
  h2rig::Fields get = {{":method", "GET"}, {":scheme", "http"},
      {":authority", "x"}, {":path", "/a"}};
  ASSERT_TRUE(h.Send(h2rig::Headers(1, get)));
  GHSRV_Request * r = srv.inbox.Take();
  ASSERT_NE(r, nullptr);
  Told first;
  Told second;
  GHSRV_Watch a = 0;
  GHSRV_Watch b = 0;
  ASSERT_EQ(ghsrv_request_watch_cancel(r, Told::Fn, &first, nullptr, &a),
      GHSRV_OK);
  ASSERT_EQ(ghsrv_request_watch_cancel(r, Told::Fn, &second, nullptr, &b),
      GHSRV_OK);
  EXPECT_NE(a, 0u);
  EXPECT_NE(a, b);
  std::this_thread::sleep_for(std::chrono::milliseconds(20));
  EXPECT_EQ(first.calls.load(), 0) << "[check: watch-not-before]";
  ASSERT_TRUE(h.Send(h2rig::Rst(1, 8)));
  // The newest is posted first.
  EXPECT_TRUE(second.Wait()) << "[check: watch-at-cancel]";
  EXPECT_TRUE(first.Wait()) << "[check: watch-every]";
  EXPECT_EQ(first.request, r);
  // Called, so there is nothing left to remove.
  EXPECT_EQ(ghsrv_request_unwatch(r, a), GHSRV_ERR_INVALID);
  // Late, the library still holding the stream's place: posted at once, to
  // the connection's loop.
  Told late;
  ASSERT_EQ(ghsrv_request_watch_cancel(r, Told::Fn, &late, nullptr, nullptr),
      GHSRV_OK);
  EXPECT_TRUE(late.Wait()) << "[check: watch-late-held]";
  EXPECT_EQ(late.on.load(), first.on.load());
  ghsrv_request_release(r);
  CancelAll();
  EXPECT_EQ(first.calls.load(), 1);
  EXPECT_EQ(second.calls.load(), 1);
  EXPECT_EQ(late.calls.load(), 1);
}

TEST_F(Watch, ALateWatchIsPostedToALoopOfTheCallersOwn) {
  srv.Start();
  GHSRV_Request * r = Get();
  ASSERT_NE(r, nullptr);
  OwnLoop own;
  Told early;
  ASSERT_EQ(
      ghsrv_request_watch_cancel(r, Told::Fn, &early, own.loop, nullptr),
      GHSRV_OK);
  CancelAll();
  EXPECT_EQ(early.calls.load(), 0) << "[check: watch-own-loop]";
  own.Run();
  EXPECT_EQ(early.calls.load(), 1);
  Told late;
  ASSERT_EQ(ghsrv_request_watch_cancel(r, Told::Fn, &late, own.loop, nullptr),
      GHSRV_OK) << "[check: watch-late-own]";
  EXPECT_EQ(late.calls.load(), 0) << "[check: watch-never-inline]";
  own.Run();
  EXPECT_EQ(late.calls.load(), 1) << "[check: watch-late-posted]";
  // The connection's loop may be gone: the caller is told, not called.
  Told gone;
  EXPECT_EQ(ghsrv_request_watch_cancel(r, Told::Fn, &gone, nullptr, nullptr),
      GHSRV_ERR_CANCELLED) << "[check: watch-late-gone]";
  ghsrv_request_release(r);
  EXPECT_EQ(gone.calls.load(), 0);
}

TEST_F(Watch, AWatchRemovedBeforeItRunsIsNotCalled) {
  srv.Start();
  GHSRV_Request * r = Get();
  ASSERT_NE(r, nullptr);
  OwnLoop own;
  Told armed;
  Told posted;
  Told kept;
  GHSRV_Watch a = 0;
  GHSRV_Watch p = 0;
  ASSERT_EQ(ghsrv_request_watch_cancel(r, Told::Fn, &armed, own.loop, &a),
      GHSRV_OK);
  ASSERT_EQ(ghsrv_request_watch_cancel(r, Told::Fn, &posted, own.loop, &p),
      GHSRV_OK);
  ASSERT_EQ(ghsrv_request_watch_cancel(r, Told::Fn, &kept, own.loop, nullptr),
      GHSRV_OK);
  EXPECT_EQ(ghsrv_request_unwatch(r, a), GHSRV_OK);
  EXPECT_EQ(ghsrv_request_unwatch(r, a), GHSRV_ERR_INVALID);
  CancelAll();
  // Posted and not yet run: still removable.
  EXPECT_EQ(ghsrv_request_unwatch(r, p), GHSRV_OK) << "[check: watch-unwatch-posted]";
  EXPECT_EQ(ghsrv_request_unwatch(r, p), GHSRV_ERR_INVALID);
  own.Run();
  EXPECT_EQ(armed.calls.load(), 0) << "[check: watch-unwatched-armed]";
  EXPECT_EQ(posted.calls.load(), 0) << "[check: watch-unwatched-posted]";
  EXPECT_EQ(kept.calls.load(), 1);
  GHSRV_ServerStats st;
  ASSERT_EQ(ghsrv_server_stats(srv.server, &st), GHSRV_OK);
  EXPECT_EQ(st.counts.cancel_watches_fired, 1u) << "[check: watch-counted]";
  ghsrv_request_release(r);
}

TEST_F(Watch, AResponseThatEndsDropsItsWatches) {
  srv.Start();
  GHSRV_Request * r = Get();
  ASSERT_NE(r, nullptr);
  OwnLoop own;
  Told t;
  GHSRV_Watch id = 0;
  ASSERT_EQ(ghsrv_request_watch_cancel(r, Told::Fn, &t, own.loop, &id),
      GHSRV_OK);
  Respond(r);
  ASSERT_TRUE(clients.back()->ReadUntil(
      [](const std::string & s) { return s.find("\r\n\r\n") != s.npos; }));
  CancelAll();
  own.Run();
  EXPECT_EQ(t.calls.load(), 0) << "[check: watch-ended-uncalled]";
  EXPECT_EQ(ghsrv_request_unwatch(r, id), GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_request_watch_cancel(r, Told::Fn, &t, own.loop, nullptr),
      GHSRV_ERR_INVALID) << "[check: watch-ended-refused]";
  ghsrv_request_release(r);
}

TEST_F(Watch, ARequestHoldsAtMostEightAndRefusesWhatIsNoWatch) {
  counting_allocator::Counting counting;
  {
    loopback::Server s;
    s.config.allocator = &counting.allocator;
    s.Start();
    Client c;
    ASSERT_TRUE(c.Connect(s.port));
    ASSERT_TRUE(c.Send(kGet));
    GHSRV_Request * r = s.inbox.Take();
    ASSERT_NE(r, nullptr);
    OwnLoop own;
    Told t;
    EXPECT_EQ(ghsrv_request_watch_cancel(
                  nullptr, Told::Fn, &t, own.loop, nullptr),
        GHSRV_ERR_INVALID);
    EXPECT_EQ(ghsrv_request_watch_cancel(r, nullptr, &t, own.loop, nullptr),
        GHSRV_ERR_INVALID);
    EXPECT_EQ(ghsrv_request_unwatch(nullptr, 1), GHSRV_ERR_INVALID);
    EXPECT_EQ(ghsrv_request_unwatch(r, 0), GHSRV_ERR_INVALID);

    counting.fail_at = static_cast<long>(counting.allocations.load());
    EXPECT_EQ(ghsrv_request_watch_cancel(r, Told::Fn, &t, own.loop, nullptr),
        GHSRV_ERR_OOM) << "[check: watch-oom]";
    counting.fail_at = -1;

    GHSRV_Watch ids[GHSRV_WATCH_MAX];
    for (GHSRV_Watch & id : ids) {
      ASSERT_EQ(ghsrv_request_watch_cancel(r, Told::Fn, &t, own.loop, &id),
          GHSRV_OK);
    }
    GHSRV_Watch untouched = 99;
    EXPECT_EQ(
        ghsrv_request_watch_cancel(r, Told::Fn, &t, own.loop, &untouched),
        GHSRV_ERR_LIMIT) << "[check: watch-limit]";
    EXPECT_EQ(untouched, 99u);
    EXPECT_EQ(ghsrv_request_unwatch(r, ids[3]), GHSRV_OK);
    EXPECT_EQ(ghsrv_request_watch_cancel(r, Told::Fn, &t, own.loop, nullptr),
        GHSRV_OK);
    // Released with watches armed: a watch holds no reference, and the
    // response the library makes for a request let go of ends them.
    ghsrv_request_release(r);
    ASSERT_TRUE(c.ReadUntil([](const std::string & got) {
      return got.find("\r\n\r\n") != got.npos;
    }));
    s.StopAndJoin(0);
    own.Run();
    EXPECT_EQ(t.calls.load(), 0);
  }
  EXPECT_EQ(counting.allocations.load(), counting.frees.load());
}

// A handler that gives up because its watch could not be had is answered for
// as the server's want of memory, not as a failed handler.
TEST_F(Watch, AWatchRefusedForMemoryIsAnsweredWith503) {
  counting_allocator::Counting counting;
  loopback::Server s;
  s.config.allocator = &counting.allocator;
  s.Start();
  Client c;
  ASSERT_TRUE(c.Connect(s.port));
  ASSERT_TRUE(c.Send(kGet));
  GHSRV_Request * r = s.inbox.Take();
  ASSERT_NE(r, nullptr);
  Told t;
  counting.fail_at = static_cast<long>(counting.allocations.load());
  EXPECT_EQ(ghsrv_request_watch_cancel(r, Told::Fn, &t, nullptr, nullptr),
      GHSRV_ERR_OOM);
  counting.fail_at = -1;
  ghsrv_request_release(r);
  EXPECT_TRUE(c.ReadUntil(wssock::HeadIn));
  EXPECT_NE(c.got.find(" 503 "), std::string::npos)
      << "[check: watch-oom-503] " << c.got;
}

// A posted watch holds the request until it has run.
TEST_F(Watch, APostedWatchKeepsItsRequest) {
  srv.Start();
  GHSRV_Request * r = Get();
  ASSERT_NE(r, nullptr);
  OwnLoop own;
  Told t;
  ASSERT_EQ(ghsrv_request_watch_cancel(r, Told::Fn, &t, own.loop, nullptr),
      GHSRV_OK);
  CancelAll();
  ghsrv_request_release(r);
  size_t open = 0;
  const GHSRV_Result early = counts::Destroy(srv.server, &open);
  if (early == GHSRV_OK) {
    srv.server = nullptr; // gone, and not to be stopped again
  }
  EXPECT_EQ(early, GHSRV_ERR_REFUSED) << "[check: watch-holds-request]";
  own.Run();
  EXPECT_EQ(t.calls.load(), 1);
}

TEST_F(Watch, FiresWhenAWebSocketsStreamIsResetUnderItsRequest) {
  struct Held {
    std::atomic<GHSRV_Request *> r{nullptr};
    Told told;
  } held;
  srv.websocket.upgrade = [](GHSRV_Request * r, void * u) {
    Held * h = static_cast<Held *>(u);
    EXPECT_EQ(ghsrv_request_watch_cancel(
                  r, Told::Fn, &h->told, nullptr, nullptr),
        GHSRV_OK);
    EXPECT_EQ(ghsrv_ws_accept(r, nullptr,
                  [](GHSRV_Request *, GHSRV_Result, unsigned, void *) {},
                  nullptr, nullptr),
        GHSRV_OK);
    h->r = r;
  };
  srv.websocket.user = &held;
  srv.Start();
  wssock::H2<wssock::PlainLink> h;
  ASSERT_TRUE(h.Start(srv.port));
  ASSERT_EQ(h.OpenTunnel(1), "200");
  EXPECT_EQ(held.told.calls.load(), 0);
  // Nothing reads, so no CLOSE is delivered: the reset alone says it.
  ASSERT_TRUE(h.Send(h2rig::Rst(1, 8)));
  EXPECT_TRUE(held.told.Wait()) << "[check: watch-ws-reset]";
  ghsrv_request_release(held.r.load());
  CancelAll();
  EXPECT_EQ(held.told.calls.load(), 1);
}

// A WebSocket that ends in either of the other ways: its Close is delivered,
// and the application lets go of it.
TEST_F(Watch, FiresWhenAWebSocketEnds) {
  struct Held {
    std::atomic<GHSRV_Request *> r{nullptr};
    std::atomic<int> read{0};
    Told told;
    OwnLoop own;
  };
  for (bool closed : {true, false}) {
    SCOPED_TRACE(closed);
    Held held;
    loopback::Server s;
    s.websocket.upgrade = [](GHSRV_Request * r, void * u) {
      Held * h = static_cast<Held *>(u);
      EXPECT_EQ(ghsrv_request_watch_cancel(
                    r, Told::Fn, &h->told, h->own.loop, nullptr),
          GHSRV_OK);
      EXPECT_EQ(ghsrv_ws_accept(r, nullptr,
                    [](GHSRV_Request *, GHSRV_Result, unsigned, void *) {},
                    nullptr, nullptr),
          GHSRV_OK);
      h->r = r;
    };
    s.websocket.user = &held;
    s.Start();
    Client c;
    ASSERT_TRUE(c.Connect(s.port));
    ASSERT_TRUE(c.Send(wssock::Handshake()));
    ASSERT_TRUE(c.ReadUntil(wssock::HeadIn));
    ASSERT_TRUE(wssock::WaitFor([&] { return held.r.load() != nullptr; }));
    if (closed) {
      ASSERT_EQ(ghsrv_ws_read(held.r.load(),
                    [](GHSRV_Request *, GHSRV_Result, const GHSRV_WsEvent * e,
                        void * u) {
                      EXPECT_EQ(e->type, GHSRV_WS_EV_CLOSE);
                      static_cast<Held *>(u)->read++;
                    }, &held, nullptr),
          GHSRV_OK);
      ASSERT_TRUE(c.Send(wsrig::close_frame(1000)));
      ASSERT_TRUE(wssock::WaitFor([&] { return held.read.load() == 1; }));
      ASSERT_TRUE(c.ReadToEnd());
      held.own.Run();
      EXPECT_EQ(held.told.calls.load(), 1) << "[check: watch-ws-closed]";
      ghsrv_request_release(held.r.load());
    } else {
      ghsrv_request_release(held.r.load());
      EXPECT_EQ(wssock::FramesAfterHead(c, 1).size(), 1u);
      held.own.Run();
      EXPECT_EQ(held.told.calls.load(), 1) << "[check: watch-ws-released]";
    }
  }
}

// A watch that has been removed takes no room, though its post is still on
// the way.
TEST_F(Watch, ARemovedWatchMakesRoomBeforeItsPostRuns) {
  srv.Start();
  GHSRV_Request * r = Get();
  ASSERT_NE(r, nullptr);
  OwnLoop own;
  Told t;
  GHSRV_Watch ids[GHSRV_WATCH_MAX];
  for (GHSRV_Watch & id : ids) {
    ASSERT_EQ(ghsrv_request_watch_cancel(r, Told::Fn, &t, own.loop, &id),
        GHSRV_OK);
  }
  CancelAll(); // all posted, to a loop that has not run
  EXPECT_EQ(ghsrv_request_watch_cancel(r, Told::Fn, &t, own.loop, nullptr),
      GHSRV_ERR_LIMIT);
  EXPECT_EQ(ghsrv_request_unwatch(r, ids[0]), GHSRV_OK);
  EXPECT_EQ(ghsrv_request_watch_cancel(r, Told::Fn, &t, own.loop, nullptr),
      GHSRV_OK) << "[check: watch-removed-counts]";
  own.Run();
  EXPECT_EQ(t.calls.load(), GHSRV_WATCH_MAX);
  ghsrv_request_release(r);
}

// The connection's loop refuses a post once it is being destroyed: a watch due
// there is called in place, on the thread that runs that loop, and one due on
// another loop that refuses is dropped.
TEST_F(Watch, ALoopBeingDestroyedIsNoReasonNotToBeTold) {
  GCU_Loop * loop = nullptr;
  ASSERT_EQ(gcu_loop_create(&loop, nullptr), GCU_LOOP_OK);
  GHSRV_RequestHead head{};
  head.method = "GET";
  head.method_len = 3;
  head.target = "/";
  head.target_len = 1;
  GHSRV_Request * r = nullptr;
  ASSERT_EQ(ghsrv_request_dispatched(nullptr, ghsrv_allocator_default(), loop,
                1, &head, 1, 1, &r),
      GHSRV_OK);
  Told unnamed;
  Told named;
  ASSERT_EQ(ghsrv_request_watch_cancel(r, Told::Fn, &unnamed, nullptr, nullptr),
      GHSRV_OK);
  ASSERT_EQ(ghsrv_request_watch_cancel(r, Told::Fn, &named, loop, nullptr),
      GHSRV_OK);
  // Canceled from an operation the destruction cancels.
  GCU_Loop_Op op;
  gcu_loop_op_init(&op, [](GCU_Loop_Op *, void * u) {
    ghsrv_request_cancelled(static_cast<GHSRV_Request *>(u));
  }, r);
  ASSERT_EQ(gcu_loop_post(loop, &op), GCU_LOOP_OK);
  ASSERT_EQ(gcu_loop_destroy(loop), GCU_LOOP_OK);
  EXPECT_EQ(unnamed.calls.load(), 1) << "[check: watch-loop-gone]";
  EXPECT_EQ(named.calls.load(), 1) << "[check: watch-loop-gone-named]";
  ghsrv_request_library_release(r);
  ghsrv_request_release(r);
}

TEST_F(Watch, WatchingAndRemovingRaceTheCancel) {
  for (int round = 0; round < 20; round++) {
    loopback::Server s;
    s.Start();
    Client c;
    ASSERT_TRUE(c.Connect(s.port));
    ASSERT_TRUE(c.Send(kGet));
    GHSRV_Request * r = s.inbox.Take();
    ASSERT_NE(r, nullptr);
    OwnLoop own;
    Told t;
    std::atomic<int> registered{0};
    std::atomic<int> removed{0};
    std::thread other([&] {
      for (int i = 0; i < 200; i++) {
        GHSRV_Watch id = 0;
        if (ghsrv_request_watch_cancel(r, Told::Fn, &t, own.loop, &id) ==
            GHSRV_OK) {
          registered++;
          if (i % 2 == 0 && ghsrv_request_unwatch(r, id) == GHSRV_OK) {
            removed++;
          }
        }
      }
    });
    s.StopAndJoin(0);
    other.join();
    own.Run();
    // Every watch is called or removed, never both, never neither.
    ASSERT_EQ(t.calls.load() + removed.load(), registered.load())
        << "round " << round;
    ghsrv_request_release(r);
  }
}

// Whether a request is canceled is asked from other threads than the one that
// cancels it, so it is read under the request's lock.
TEST_F(Watch, TheCancelIsReadUnderTheRequestsLock) {
  srv.Start();
  GHSRV_Request * r = Get();
  ASSERT_NE(r, nullptr);
  ASSERT_EQ(GCU_MUTEX_LOCK(r->lock), 0);
  std::atomic<bool> done{false};
  std::thread other([&] {
    EXPECT_EQ(ghsrv_request_is_canceled(r), 0);
    done = true;
  });
  std::this_thread::sleep_for(std::chrono::milliseconds(50));
  EXPECT_FALSE(done.load()) << "[check: canceled-locked]";
  ASSERT_EQ(GCU_MUTEX_UNLOCK(r->lock), 0);
  other.join();
  ghsrv_request_release(r);
}

// The same, asked all through a cancel.
TEST_F(Watch, TheCancelIsSeenFromAnotherThread) {
  srv.Start();
  GHSRV_Request * r = Get();
  ASSERT_NE(r, nullptr);
  std::atomic<bool> asking{false};
  std::atomic<bool> seen{false};
  std::thread other([&] {
    const auto until =
        std::chrono::steady_clock::now() + std::chrono::seconds(10);
    while (!seen.load() && std::chrono::steady_clock::now() < until) {
      seen = ghsrv_request_is_canceled(r) != 0;
      asking = true;
    }
  });
  EXPECT_TRUE(wssock::WaitFor([&] { return asking.load(); }));
  EXPECT_FALSE(seen.load());
  CancelAll();
  other.join();
  EXPECT_TRUE(seen.load());
  ghsrv_request_release(r);
}

// ---- The label --------------------------------------------------------------------

std::string LabelOf(GHSRV_Request * r) {
  char out[GHSRV_LABEL_MAX + 1];
  ghsrv_request_label(r, out);
  return out;
}

TEST_F(Watch, ALabelIsTheApplicationsPrintableTextAndNoLongerThanItsRoom) {
  srv.Start();
  GHSRV_Request * r = Get();
  ASSERT_NE(r, nullptr);
  EXPECT_EQ(LabelOf(r), "");
  std::string mine = "/users/{id}";
  ASSERT_EQ(ghsrv_request_set_label(r, mine.c_str()), GHSRV_OK);
  mine.assign(mine.size(), 'z'); // copied
  EXPECT_EQ(LabelOf(r), "/users/{id}") << "[check: label-copied]";
  const std::string most(GHSRV_LABEL_MAX, 'a');
  ASSERT_EQ(ghsrv_request_set_label(r, most.c_str()), GHSRV_OK);
  EXPECT_EQ(LabelOf(r), most);
  EXPECT_EQ(ghsrv_request_set_label(r, (most + "a").c_str()),
      GHSRV_ERR_LIMIT) << "[check: label-long]";
  for (const char * bad : {"a\nb", "a\tb", "\x7f", "caf\xc3\xa9", "\x01"}) {
    EXPECT_EQ(ghsrv_request_set_label(r, bad), GHSRV_ERR_INVALID)
        << "[check: label-bytes]";
  }
  EXPECT_EQ(LabelOf(r), most);
  EXPECT_EQ(ghsrv_request_set_label(r, " ~"), GHSRV_OK);
  EXPECT_EQ(LabelOf(r), " ~");
  EXPECT_EQ(ghsrv_request_set_label(r, nullptr), GHSRV_OK);
  EXPECT_EQ(LabelOf(r), "");
  EXPECT_EQ(ghsrv_request_set_label(nullptr, "x"), GHSRV_ERR_INVALID);
  GHSRV_Request * unmade = nullptr;
  ASSERT_EQ(ghsrv_request_new(nullptr, &unmade), GHSRV_OK);
  EXPECT_EQ(ghsrv_request_set_label(unmade, "x"), GHSRV_ERR_INVALID);
  ghsrv_request_release(unmade);
  ghsrv_request_release(r);
}

TEST_F(Watch, ALabelIsWrittenUnderTheRequestsLock) {
  srv.Start();
  GHSRV_Request * r = Get();
  ASSERT_NE(r, nullptr);
  ASSERT_EQ(GCU_MUTEX_LOCK(r->lock), 0);
  std::atomic<bool> done{false};
  std::thread other([&] {
    EXPECT_EQ(ghsrv_request_set_label(r, "x"), GHSRV_OK);
    done = true;
  });
  std::this_thread::sleep_for(std::chrono::milliseconds(50));
  EXPECT_FALSE(done.load()) << "[check: label-locked]";
  ASSERT_EQ(GCU_MUTEX_UNLOCK(r->lock), 0);
  other.join();
  ghsrv_request_release(r);
}

}  // namespace

int main(int argc, char ** argv) {
#ifdef _WIN32
  WSADATA wsa;
  WSAStartup(MAKEWORD(2, 2), &wsa);
#endif
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
