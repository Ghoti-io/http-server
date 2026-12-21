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
 * The fiber calls that write a response, and the sleep.
 */

#include "../fiber_rig.h"

#include <cstdlib>

namespace {

using namespace fiberrig;
using loopback::Client;

#if GHSRV_FIBER_SUPPORTED

GHSRV_ResponseHead Head(uint16_t status = 200) {
  GHSRV_ResponseHead h{};
  h.status = status;
  return h;
}

void Release(void * data, void * user) {
  std::free(data);
  (*static_cast<std::atomic<int> *>(user))++;
}

char * Copy(const std::string & s) {
  char * p = static_cast<char *>(std::malloc(s.size()));
  std::memcpy(p, s.data(), s.size());
  return p;
}

#define EXPECT_CALL_OK(call)                                                  \
  do {                                                                        \
    why = GHSRV_FIBER_DEADLINE;                                               \
    EXPECT_EQ(call, GHSRV_OK);                                                \
    EXPECT_EQ(why, GHSRV_FIBER_READY);                                        \
  } while (0)

// The whole of a response, call by call.
void WriteOut(const GHSRV_FiberEnv & env, GHSRV_Request * r,
    std::atomic<int> & released) {
  GHSRV_FiberWake why;
  const uint64_t by = ghsrv_fiber_deadline_in(10000);
  GHSRV_ResponseHead head = Head();
  EXPECT_CALL_OK(ghsrv_fiber_respond(&env, r, &head, 0, by, &why));
  std::string first = "one-";
  EXPECT_CALL_OK(ghsrv_fiber_write(
      &env, r, first.data(), first.size(), 0, by, &why));
  EXPECT_CALL_OK(ghsrv_fiber_write_handover(
      &env, r, Copy("two"), 3, 0, Release, &released, by, &why));
  EXPECT_EQ(released.load(), 1);
  const GHSRV_Field trailer = {"x-end", 5, "yes", 3};
  EXPECT_CALL_OK(ghsrv_fiber_finish(&env, r, &trailer, 1, by, &why));
}

TEST(Fiber, AResponseIsWrittenFromAFiberEveryWay) {
  for (Way way : kWays) {
    SCOPED_TRACE(static_cast<int>(way));
    tls_loopback::ServerTls tls;
    GHSRV_ListenerConfig listener;
    ghsrv_listener_config_default(&listener);
    listener.tls = &tls.settings;
    FiberServer s;
    std::atomic<int> released{0};
    std::atomic<int> served{0};
    s.serve = [&](GHSRV_Request * r) {
      GHSRV_FiberEnv env = s.env;
      if (way == Way::kH2) {
        env.loop = nullptr; // the connection's, which is this thread's
      }
      WriteOut(env, r, released);
      served++;
    };
    s.Start(IsTls(way) ? &listener : nullptr);
    {
      Peer peer(way);
      ASSERT_TRUE(peer.Connect(s.srv.port));
      ASSERT_TRUE(peer.Head(0));
      if (IsH2(way)) {
        ASSERT_TRUE(peer.Content("", true));
      }
      bool ok = false;
      const std::string got = peer.Response(&ok);
      EXPECT_TRUE(ok) << got;
      EXPECT_NE(got.find("one-"), std::string::npos) << got;
      EXPECT_NE(got.find("two"), std::string::npos) << got;
      EXPECT_NE(got.find("x-end: yes"), std::string::npos) << got;
    }
    EXPECT_TRUE(s.Idle());
    EXPECT_EQ(served.load(), 1);
    EXPECT_GT(s.sched.parks.load(), 0);
    s.Destroy();
  }
}

// A scheduler's park may return before it is woken: the call parks again.
TEST(Fiber, AnEarlyReturnFromParkIsParkedAgain) {
  FiberServer s;
  s.serve = [&](GHSRV_Request * r) {
    s.sched.early = 3;
    GHSRV_FiberWake why;
    GHSRV_ResponseHead head = Head(204);
    EXPECT_CALL_OK(ghsrv_fiber_respond(
        &s.env, r, &head, 1, ghsrv_fiber_deadline_in(10000), &why));
  };
  s.Start();
  Client c;
  ASSERT_TRUE(c.Connect(s.srv.port));
  ASSERT_TRUE(c.Send("GET /a HTTP/1.1\r\nHost: x\r\n\r\n"));
  EXPECT_TRUE(c.ReadUntil(
      [](const std::string & g) { return g.find("\r\n\r\n") != g.npos; }));
  ASSERT_TRUE(s.Idle());
  EXPECT_GE(s.sched.parks.load(), 2) << "[check: fiber-parked-again]";
  s.Destroy();
}

// What the calls refuse, and that content handed over is released once by
// every call that does not take a NULL release.
TEST(Fiber, BadCallsAreRefusedAndHandedContentReleasedOnce) {
  FiberServer s;
  std::atomic<int> released{0};
  s.serve = [&](GHSRV_Request * r) {
    GHSRV_FiberWake why;
    const uint64_t by = ghsrv_fiber_deadline_in(10000);
    GHSRV_ResponseHead head = Head(204);
    GHSRV_FiberEnv bad = s.env;
    bad.scheduler = nullptr;
    GNIO_FiberScheduler no_park = *s.env.scheduler;
    no_park.park = nullptr;
    GHSRV_FiberEnv worse = s.env;
    worse.scheduler = &no_park;
    for (const GHSRV_FiberEnv * env :
        {static_cast<const GHSRV_FiberEnv *>(nullptr),
            const_cast<const GHSRV_FiberEnv *>(&bad),
            const_cast<const GHSRV_FiberEnv *>(&worse)}) {
      EXPECT_EQ(ghsrv_fiber_respond(env, r, &head, 1, by, &why),
          GHSRV_ERR_INVALID);
      EXPECT_EQ(ghsrv_fiber_sleep(env, r, by, &why), GHSRV_ERR_INVALID);
    }
    EXPECT_EQ(ghsrv_fiber_respond(&s.env, nullptr, &head, 1, by, &why),
        GHSRV_ERR_INVALID);
    EXPECT_EQ(ghsrv_fiber_respond(&s.env, r, &head, 1, by, nullptr),
        GHSRV_ERR_INVALID);
    // A refusal of the call itself comes back as the call's result.
    EXPECT_EQ(ghsrv_fiber_respond(&s.env, r, nullptr, 1, by, &why),
        GHSRV_ERR_INVALID);
    EXPECT_EQ(ghsrv_fiber_write_handover(
                  &bad, r, Copy("x"), 1, 0, Release, &released, by, &why),
        GHSRV_ERR_INVALID);
    EXPECT_EQ(released.load(), 1) << "[check: fiber-handover-refused]";
    // Refused by the library once the engine is asked: there is no head yet.
    EXPECT_EQ(ghsrv_fiber_write_handover(
                  &s.env, r, Copy("x"), 1, 0, Release, &released, by, &why),
        GHSRV_ERR_INVALID);
    EXPECT_EQ(released.load(), 2) << "[check: fiber-handover-once]";
    char kept[1] = {'k'};
    EXPECT_EQ(ghsrv_fiber_write_handover(
                  &s.env, r, kept, 1, 0, nullptr, nullptr, by, &why),
        GHSRV_ERR_INVALID);
    EXPECT_CALL_OK(ghsrv_fiber_respond(&s.env, r, &head, 1, by, &why));
    EXPECT_EQ(ghsrv_fiber_abort(&s.env, r, by, &why), GHSRV_ERR_INVALID);
  };
  s.Start();
  s.OnLoop([&] {
    GHSRV_FiberWake why;
    GHSRV_Request * unmade = nullptr;
    ASSERT_EQ(ghsrv_request_new(nullptr, &unmade), GHSRV_OK);
    // Off a fiber.
    EXPECT_EQ(ghsrv_fiber_sleep(&s.env, unmade, 0, &why), GHSRV_ERR_INVALID);
    ghsrv_request_release(unmade);
  });
  Client c;
  ASSERT_TRUE(c.Connect(s.srv.port));
  ASSERT_TRUE(c.Send("GET /a HTTP/1.1\r\nHost: x\r\n\r\n"));
  EXPECT_TRUE(c.ReadUntil(
      [](const std::string & g) { return g.find("\r\n\r\n") != g.npos; }));
  ASSERT_TRUE(s.Idle());
  s.Destroy();
}

// A call made on a fiber is posted even on the connection's thread: made
// there before there is a head, a write is taken and refused by its
// completion, where one performed in place would be refused by the call.
TEST(Fiber, ACallMadeOnAFiberIsPostedNotPerformed) {
  FiberServer s;
  std::atomic<int> reported{-1};
  s.serve = [&](GHSRV_Request * r) {
    const GHSRV_Completion done = {
        [](GHSRV_Request *, GHSRV_Result result, void * user) {
          *static_cast<std::atomic<int> *>(user) = result;
        },
        &reported, nullptr};
    EXPECT_EQ(ghsrv_request_write(r, "x", 1, 0, &done), GHSRV_OK)
        << "[check: fiber-call-posted]";
    GHSRV_FiberWake why;
    EXPECT_EQ(ghsrv_fiber_sleep(
                  &s.env, r, ghsrv_fiber_deadline_in(50), &why),
        GHSRV_OK);
    GHSRV_ResponseHead head = Head(204);
    EXPECT_CALL_OK(ghsrv_fiber_respond(
        &s.env, r, &head, 1, ghsrv_fiber_deadline_in(10000), &why));
  };
  s.Start();
  Client c;
  ASSERT_TRUE(c.Connect(s.srv.port));
  ASSERT_TRUE(c.Send("GET /a HTTP/1.1\r\nHost: x\r\n\r\n"));
  EXPECT_TRUE(c.ReadUntil(
      [](const std::string & g) { return g.find("\r\n\r\n") != g.npos; }));
  ASSERT_TRUE(s.Idle());
  EXPECT_EQ(reported.load(), GHSRV_ERR_INVALID);
  s.Destroy();
}

// The request after one a fiber is answering is handed to its handler from
// the loop, never from inside that fiber's call.
TEST(Fiber, APipelinedRequestsHandlerIsNotEnteredInsideACall) {
  FiberServer s;
  s.serve = [&](GHSRV_Request * r) {
    GHSRV_FiberWake why;
    GHSRV_ResponseHead head = Head(204);
    EXPECT_CALL_OK(ghsrv_fiber_respond(
        &s.env, r, &head, 1, ghsrv_fiber_deadline_in(10000), &why));
  };
  s.Start();
  Client c;
  ASSERT_TRUE(c.Connect(s.srv.port));
  const std::string one = "GET /a HTTP/1.1\r\nHost: x\r\n\r\n";
  ASSERT_TRUE(c.Send(one + one + one));
  EXPECT_TRUE(c.ReadUntil([](const std::string & g) {
    return loopback::HasResponses(g, 3);
  }));
  ASSERT_TRUE(s.Idle());
  s.Destroy();
}

// ---- The sleep -----------------------------------------------------------------

TEST(Fiber, ASleepEndsAtItsDeadlineAndNotBefore) {
  FiberServer s;
  std::atomic<long long> slept{-1};
  s.serve = [&](GHSRV_Request * r) {
    GHSRV_FiberWake why = GHSRV_FIBER_READY;
    const auto from = std::chrono::steady_clock::now();
    EXPECT_EQ(ghsrv_fiber_sleep(
                  &s.env, r, ghsrv_fiber_deadline_in(60), &why),
        GHSRV_OK);
    EXPECT_EQ(why, GHSRV_FIBER_DEADLINE);
    slept = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - from).count();
    GHSRV_ResponseHead head = Head(204);
    EXPECT_CALL_OK(ghsrv_fiber_respond(
        &s.env, r, &head, 1, ghsrv_fiber_deadline_in(10000), &why));
    // Nothing can cancel a response that has ended.
    EXPECT_EQ(ghsrv_fiber_sleep(&s.env, r, GHSRV_FIBER_NO_DEADLINE, &why),
        GHSRV_ERR_INVALID) << "[check: fiber-sleep-forever]";
    EXPECT_EQ(ghsrv_fiber_sleep(
                  &s.env, r, ghsrv_fiber_deadline_in(1), &why),
        GHSRV_OK);
    EXPECT_EQ(why, GHSRV_FIBER_DEADLINE);
  };
  s.Start();
  Client c;
  ASSERT_TRUE(c.Connect(s.srv.port));
  ASSERT_TRUE(c.Send("GET /a HTTP/1.1\r\nHost: x\r\n\r\n"));
  EXPECT_TRUE(c.ReadUntil(
      [](const std::string & g) { return g.find("\r\n\r\n") != g.npos; }));
  ASSERT_TRUE(s.Idle());
  EXPECT_GE(slept.load(), 59) << "[check: fiber-slept]";
  EXPECT_EQ(ghsrv_fiber_deadline_in(UINT64_MAX), GHSRV_FIBER_NO_DEADLINE);
  s.Destroy();
}

// A stream reset wakes the fiber parked in it, each of many once, and every
// call after that says canceled at once.
TEST(Fiber, AStormOfResetStreamsWakesEachSleeperOnce) {
  constexpr int kStreams = 90;
  FiberServer s;
  std::atomic<int> canceled{0};
  std::atomic<int> after{0};
  s.serve = [&](GHSRV_Request * r) {
    GHSRV_FiberWake why;
    if (ghsrv_fiber_sleep(&s.env, r, GHSRV_FIBER_NO_DEADLINE, &why) ==
        GHSRV_ERR_CANCELLED) {
      canceled++;
    }
    GHSRV_ResponseHead head = Head(204);
    if (ghsrv_fiber_respond(&s.env, r, &head, 1,
            GHSRV_FIBER_NO_DEADLINE, &why) == GHSRV_ERR_CANCELLED &&
        ghsrv_fiber_sleep(&s.env, r, GHSRV_FIBER_NO_DEADLINE, &why) ==
            GHSRV_ERR_CANCELLED) {
      after++;
    }
  };
  s.Start();
  wssock::H2<wssock::PlainLink> h;
  ASSERT_TRUE(h.Start(s.srv.port));
  std::string opening;
  std::string resets;
  for (int i = 0; i < kStreams; i++) {
    opening += h2rig::Headers(1 + 2 * i, h2rig::Get());
    resets += h2rig::Rst(1 + 2 * i, 8);
  }
  ASSERT_TRUE(h.Send(opening));
  ASSERT_TRUE(wssock::WaitFor([&] { return s.running.load() == kStreams; }));
  ASSERT_TRUE(h.Send(resets));
  EXPECT_TRUE(s.Idle()) << "[check: fiber-cancel-wakes]";
  EXPECT_EQ(canceled.load(), kStreams);
  EXPECT_EQ(after.load(), kStreams) << "[check: fiber-after-cancel]";
  s.Destroy();
}

// Each call that can wait, parked, is woken by a reset.
TEST(Fiber, AWriteHeldBackIsWokenByTheReset) {
  FiberServer s;
  std::atomic<int> canceled{0};
  std::atomic<bool> writing{false};
  s.serve = [&](GHSRV_Request * r) {
    GHSRV_FiberWake why;
    GHSRV_ResponseHead head = Head();
    EXPECT_CALL_OK(ghsrv_fiber_respond(
        &s.env, r, &head, 0, ghsrv_fiber_deadline_in(10000), &why));
    // Far past the client's window, which it never opens again.
    const std::string big(1u << 20, 'x');
    writing = true;
    if (ghsrv_fiber_write(&s.env, r, big.data(), big.size(), 1,
            GHSRV_FIBER_NO_DEADLINE, &why) == GHSRV_ERR_CANCELLED) {
      canceled++;
    }
  };
  s.Start();
  wssock::H2<wssock::PlainLink> h;
  ASSERT_TRUE(h.Start(s.srv.port));
  ASSERT_TRUE(h.Send(h2rig::Headers(1, h2rig::Get())));
  ASSERT_TRUE(wssock::WaitFor([&] { return writing.load(); }));
  std::this_thread::sleep_for(std::chrono::milliseconds(20));
  EXPECT_EQ(s.running.load(), 1);
  ASSERT_TRUE(h.Send(h2rig::Rst(1, 8)));
  EXPECT_TRUE(s.Idle());
  EXPECT_EQ(canceled.load(), 1);
  s.Destroy();
}

// A call that times out stays in flight, and its completion finds nobody: it
// frees what it held and wakes nothing.
TEST(Fiber, ACallLeftAtItsDeadlineFinishesByItself) {
  counting_allocator::Counting counting;
  {
    FiberServer s;
    s.srv.config.allocator = &counting.allocator;
    std::atomic<bool> left{false};
    std::atomic<bool> go{false};
    s.serve = [&](GHSRV_Request * r) {
      GHSRV_FiberWake why;
      GHSRV_ResponseHead head = Head();
      EXPECT_CALL_OK(ghsrv_fiber_respond(
          &s.env, r, &head, 0, ghsrv_fiber_deadline_in(10000), &why));
      const std::string big(1u << 18, 'x');
      EXPECT_EQ(ghsrv_fiber_write(&s.env, r, big.data(), big.size(), 1,
                    ghsrv_fiber_deadline_in(30), &why),
          GHSRV_OK);
      EXPECT_EQ(why, GHSRV_FIBER_DEADLINE);
      left = true;
      // Parked in another call while the first one's completion runs.
      EXPECT_EQ(ghsrv_fiber_sleep(
                    &s.env, r, ghsrv_fiber_deadline_in(200), &why),
          GHSRV_OK);
    };
    s.Start();
    wssock::H2<wssock::PlainLink> h;
    ASSERT_TRUE(h.Start(s.srv.port));
    ASSERT_TRUE(h.Send(h2rig::Headers(1, h2rig::Get())));
    ASSERT_TRUE(wssock::WaitFor([&] { return left.load(); }));
    // Open the windows: the write the fiber left now goes through.
    ASSERT_TRUE(h.Send(h2rig::WindowUpdate(0, 1u << 20) +
        h2rig::WindowUpdate(1, 1u << 20)));
    EXPECT_TRUE(h.Pump([&] { return h.EndedByServer(1); }))
        << "[check: fiber-left-call-finishes]";
    EXPECT_TRUE(s.Idle());
    s.Destroy();
  }
  EXPECT_EQ(counting.allocations.load(), counting.frees.load())
      << "[check: fiber-records-freed]";
  EXPECT_EQ(counting.Damaged(), 0u) << "[check: fiber-record-not-reused]";
}

// A canceled request's calls answer at once: nothing parks again, so what
// unwinds needs nothing of its scheduler.
TEST(Fiber, ACallOnACanceledRequestNeverParks) {
  FiberServer s;
  std::atomic<bool> parked{false};
  std::atomic<bool> done{false};
  s.serve = [&](GHSRV_Request * r) {
    GHSRV_FiberWake why;
    parked = true;
    EXPECT_EQ(ghsrv_fiber_sleep(&s.env, r, GHSRV_FIBER_NO_DEADLINE, &why),
        GHSRV_ERR_CANCELLED);
    const int before = s.sched.parks.load();
    GHSRV_ResponseHead head = Head(204);
    const uint8_t * data = nullptr;
    size_t len = 0;
    int end = 0;
    EXPECT_EQ(ghsrv_fiber_respond(
                  &s.env, r, &head, 0, GHSRV_FIBER_NO_DEADLINE, &why),
        GHSRV_ERR_CANCELLED);
    EXPECT_EQ(ghsrv_fiber_write(
                  &s.env, r, "x", 1, 1, GHSRV_FIBER_NO_DEADLINE, &why),
        GHSRV_ERR_CANCELLED);
    EXPECT_EQ(ghsrv_fiber_read(&s.env, r, GHSRV_FIBER_NO_DEADLINE, &data, &len,
                  &end, &why),
        GHSRV_ERR_CANCELLED);
    EXPECT_EQ(ghsrv_fiber_sleep(&s.env, r, GHSRV_FIBER_NO_DEADLINE, &why),
        GHSRV_ERR_CANCELLED);
    EXPECT_EQ(s.sched.parks.load(), before)
        << "[check: fiber-no-park-after-cancel]";
    done = true;
  };
  s.Start();
  wssock::H2<wssock::PlainLink> h;
  ASSERT_TRUE(h.Start(s.srv.port));
  ASSERT_TRUE(h.Send(h2rig::Headers(1, h2rig::Get())));
  ASSERT_TRUE(wssock::WaitFor([&] { return parked.load(); }));
  std::this_thread::sleep_for(std::chrono::milliseconds(10));
  ASSERT_TRUE(h.Send(h2rig::Rst(1, 8)));
  EXPECT_TRUE(s.Idle());
  EXPECT_TRUE(done.load());
  s.Destroy();
}

// A park the scheduler fails ends the wait with its failure, and the call it
// left takes its course.
TEST(Fiber, AFailedParkEndsTheWait) {
  FiberServer s;
  s.serve = [&](GHSRV_Request * r) {
    GHSRV_FiberWake why;
    GHSRV_ResponseHead head = Head(204);
    s.sched.fail = GNIO_ERR_OOM;
    EXPECT_EQ(ghsrv_fiber_sleep(
                  &s.env, r, ghsrv_fiber_deadline_in(10000), &why),
        GHSRV_ERR_OOM) << "[check: fiber-park-failed]";
    s.sched.fail = GNIO_ERR_CANCELLED;
    EXPECT_EQ(ghsrv_fiber_respond(
                  &s.env, r, &head, 1, ghsrv_fiber_deadline_in(10000), &why),
        GHSRV_ERR_CANCELLED);
    EXPECT_EQ(ghsrv_fiber_sleep(
                  &s.env, r, ghsrv_fiber_deadline_in(30), &why),
        GHSRV_OK);
  };
  s.Start();
  Client c;
  ASSERT_TRUE(c.Connect(s.srv.port));
  ASSERT_TRUE(c.Send("GET /a HTTP/1.1\r\nHost: x\r\n\r\n"));
  EXPECT_TRUE(c.ReadUntil(
      [](const std::string & g) { return g.find("\r\n\r\n") != g.npos; }));
  ASSERT_TRUE(s.Idle());
  s.Destroy();
}

// Every allocation a fiber call makes refused in turn.
TEST(Fiber, EveryAllocationOfACallRefused) {
  counting_allocator::Counting counting;
  {
    FiberServer s;
    s.srv.config.allocator = &counting.allocator;
    std::atomic<int> refused{0};
    std::atomic<int> released{0};
    std::atomic<int> handed{0};
    s.serve = [&](GHSRV_Request * r) {
      GHSRV_FiberWake why;
      const uint64_t by = ghsrv_fiber_deadline_in(10000);
      for (int after = 0; after < 3; after++) {
        counting.fail_at =
            static_cast<long>(counting.allocations.load()) + after;
        handed++;
        const GHSRV_Result got = ghsrv_fiber_write_handover(
            &s.env, r, Copy("x"), 1, 0, Release, &released, by, &why);
        refused += got == GHSRV_ERR_OOM ? 1 : 0;
        counting.fail_at = -1;
      }
      GHSRV_ResponseHead head = Head(204);
      (void)ghsrv_fiber_respond(&s.env, r, &head, 1, by, &why);
    };
    s.Start();
    Client c;
    ASSERT_TRUE(c.Connect(s.srv.port));
    ASSERT_TRUE(c.Send("GET /a HTTP/1.1\r\nHost: x\r\n\r\n"));
    EXPECT_TRUE(c.ReadUntil(
        [](const std::string & g) { return g.find("\r\n\r\n") != g.npos; }));
    ASSERT_TRUE(s.Idle());
    EXPECT_GE(refused.load(), 2);
    EXPECT_EQ(released.load(), handed.load());
    s.Destroy();
  }
  EXPECT_EQ(counting.allocations.load(), counting.frees.load());
}

#else

TEST(Fiber, EveryCallIsUnsupportedWhereThereAreNoFibers) {
  GHSRV_FiberWake why = GHSRV_FIBER_DEADLINE;
  EXPECT_EQ(ghsrv_fiber_sleep(nullptr, nullptr, 0, &why),
      GHSRV_ERR_UNSUPPORTED);
  EXPECT_EQ(why, GHSRV_FIBER_DEADLINE);
}

#endif

}  // namespace

int main(int argc, char ** argv) {
#ifdef _WIN32
  WSADATA wsa;
  WSAStartup(MAKEWORD(2, 2), &wsa);
#endif
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
