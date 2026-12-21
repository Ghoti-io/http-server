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
 * The request's content read from a fiber.
 */

#include "../fiber_rig.h"

#include "../../src/request/request_internal.h"

namespace {

using namespace fiberrig;
using loopback::Client;

#if GHSRV_FIBER_SUPPORTED

// Reads to the end; what was read, or "!" and the result that stopped it.
std::string ReadAll(const GHSRV_FiberEnv & env, GHSRV_Request * r,
    std::atomic<size_t> * count = nullptr) {
  std::string all;
  for (;;) {
    const uint8_t * data = nullptr;
    size_t len = 0;
    int end = 0;
    GHSRV_FiberWake why;
    const GHSRV_Result got = ghsrv_fiber_read(&env, r,
        ghsrv_fiber_deadline_in(10000), &data, &len, &end, &why);
    if (got != GHSRV_OK || why != GHSRV_FIBER_READY) {
      return all + "!" + std::to_string(got);
    }
    all.append(reinterpret_cast<const char *>(data), len);
    if (count != nullptr) {
      *count = all.size();
    }
    if (end) {
      return all;
    }
  }
}

void Answer(const GHSRV_FiberEnv & env, GHSRV_Request * r,
    const std::string & body) {
  GHSRV_FiberWake why;
  GHSRV_ResponseHead head{};
  head.status = 200;
  EXPECT_EQ(ghsrv_fiber_respond(
                &env, r, &head, 0, ghsrv_fiber_deadline_in(10000), &why),
      GHSRV_OK);
  EXPECT_EQ(ghsrv_fiber_write(&env, r, body.data(), body.size(), 1,
                ghsrv_fiber_deadline_in(10000), &why),
      GHSRV_OK);
}

TEST(FiberRead, TheContentIsReadInItsPiecesEveryWay) {
  for (Way way : kWays) {
    SCOPED_TRACE(static_cast<int>(way));
    tls_loopback::ServerTls tls;
    GHSRV_ListenerConfig listener;
    ghsrv_listener_config_default(&listener);
    listener.tls = &tls.settings;
    FiberServer s;
    std::atomic<int> waiting{0};
    s.serve = [&](GHSRV_Request * r) {
      waiting++;
      Answer(s.env, r, "got:" + ReadAll(s.env, r));
    };
    s.Start(IsTls(way) ? &listener : nullptr);
    {
      Peer peer(way);
      ASSERT_TRUE(peer.Connect(s.srv.port));
      ASSERT_TRUE(peer.Head(12));
      ASSERT_TRUE(wssock::WaitFor([&] { return waiting.load() == 1; }));
      ASSERT_TRUE(peer.Content("first-", false));
      std::this_thread::sleep_for(std::chrono::milliseconds(20));
      ASSERT_TRUE(peer.Content("second", true));
      bool ok = false;
      const std::string got = peer.Response(&ok);
      EXPECT_TRUE(ok) << got;
      EXPECT_NE(got.find("got:first-"), std::string::npos) << got;
      EXPECT_NE(got.find("second"), std::string::npos) << got;
    }
    EXPECT_TRUE(s.Idle());
    s.Destroy();
  }
}

// What a read left at its deadline answers with is nothing, whatever its
// caller had there.
TEST(FiberRead, AReadAtItsDeadlineClearsItsOutputs) {
  FiberServer s;
  s.serve = [&](GHSRV_Request * r) {
    const uint8_t stale = 0;
    const uint8_t * data = &stale;
    size_t len = 77;
    int end = 1;
    GHSRV_FiberWake why;
    EXPECT_EQ(ghsrv_fiber_read(&s.env, r, ghsrv_fiber_deadline_in(20), &data,
                  &len, &end, &why),
        GHSRV_OK);
    EXPECT_EQ(why, GHSRV_FIBER_DEADLINE);
    EXPECT_TRUE(data == nullptr && len == 0 && end == 0)
        << "[check: fiber-read-outputs]";
    Answer(s.env, r, "done");
  };
  s.Start();
  Client c;
  ASSERT_TRUE(c.Connect(s.srv.port));
  ASSERT_TRUE(c.Send(
      "POST /a HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\n\r\n"));
  EXPECT_TRUE(c.ReadUntil(
      [](const std::string & g) { return g.find("done") != g.npos; }));
  EXPECT_TRUE(s.Idle());
  s.Destroy();
}

// A read that times out stays the request's read: nobody else gets it, and
// what it brings is there for the next.
TEST(FiberRead, AReadLeftAtItsDeadlineKeepsWhatItBrings) {
  FiberServer s;
  GCU_Loop * other = nullptr;
  ASSERT_EQ(gcu_loop_create(&other, nullptr), GCU_LOOP_OK);
  std::atomic<bool> left{false};
  std::atomic<bool> sent{false};
  s.serve = [&](GHSRV_Request * r) {
    const uint8_t * data = nullptr;
    size_t len = 0;
    int end = 0;
    GHSRV_FiberWake why;
    EXPECT_EQ(ghsrv_fiber_read(&s.env, r, ghsrv_fiber_deadline_in(20), &data,
                  &len, &end, &why),
        GHSRV_OK);
    EXPECT_EQ(why, GHSRV_FIBER_DEADLINE);
    EXPECT_EQ(data, nullptr);
    GHSRV_FiberEnv elsewhere = s.env;
    elsewhere.loop = other;
    EXPECT_EQ(ghsrv_fiber_read(&elsewhere, r, ghsrv_fiber_deadline_in(20),
                  &data, &len, &end, &why),
        GHSRV_ERR_INVALID) << "[check: fiber-read-other-loop]";
    EXPECT_EQ(ghsrv_request_read(r,
                  [](GHSRV_Request *, GHSRV_Result, const uint8_t *, size_t,
                      int, void *) {},
                  nullptr, nullptr),
        GHSRV_ERR_INVALID) << "[check: fiber-read-held]";
    left = true;
    // The content arrives while no read is being made.
    EXPECT_EQ(ghsrv_fiber_sleep(
                  &s.env, r, ghsrv_fiber_deadline_in(100), &why),
        GHSRV_OK);
    EXPECT_TRUE(sent.load());
    const std::string all = ReadAll(s.env, r);
    EXPECT_EQ(all, "kept") << "[check: fiber-read-kept]";
    Answer(s.env, r, all);
  };
  s.Start();
  Client c;
  ASSERT_TRUE(c.Connect(s.srv.port));
  ASSERT_TRUE(c.Send(
      "POST /a HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\n\r\n"));
  ASSERT_TRUE(wssock::WaitFor([&] { return left.load(); }));
  ASSERT_TRUE(c.Send("kept"));
  sent = true;
  EXPECT_TRUE(c.ReadUntil(
      [](const std::string & g) { return g.find("kept") != g.npos; }));
  ASSERT_TRUE(s.Idle());
  s.Destroy();
  EXPECT_EQ(gcu_loop_destroy(other), GCU_LOOP_OK);
}

// One left and still waiting is taken up by the next read, which parks for it.
// The connection's loop is the same loop whether it is named or not.
TEST(FiberRead, AReadStillInFlightIsTakenUp) {
  FiberServer s;
  std::atomic<bool> adopting{false};
  std::string got;
  s.serve = [&](GHSRV_Request * r) {
    const uint8_t * data = nullptr;
    size_t len = 0;
    int end = 0;
    GHSRV_FiberWake why;
    GHSRV_FiberEnv unnamed = s.env;
    unnamed.loop = nullptr;
    EXPECT_EQ(ghsrv_fiber_read(&unnamed, r, ghsrv_fiber_deadline_in(20), &data,
                  &len, &end, &why),
        GHSRV_OK);
    EXPECT_EQ(why, GHSRV_FIBER_DEADLINE);
    // Another scheduler of the same loop, which is the one to wake.
    Scheduler second;
    second.Make(s.loop);
    GHSRV_FiberEnv again = {&second.mine, s.loop};
    adopting = true;
    EXPECT_EQ(ghsrv_fiber_read(&again, r, ghsrv_fiber_deadline_in(2000), &data,
                  &len, &end, &why),
        GHSRV_OK) << "[check: fiber-read-named-loop]";
    EXPECT_EQ(why, GHSRV_FIBER_READY) << "[check: fiber-read-taken-up]";
    if (data != nullptr) {
      got.assign(reinterpret_cast<const char *>(data), len);
    }
    EXPECT_EQ(second.wakes.load(), 1) << "[check: fiber-read-scheduler]";
    EXPECT_EQ(second.stray_wakes.load(), 0);
    Answer(s.env, r, got);
  };
  s.Start();
  Client c;
  ASSERT_TRUE(c.Connect(s.srv.port));
  ASSERT_TRUE(c.Send(
      "POST /a HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\n\r\n"));
  ASSERT_TRUE(wssock::WaitFor([&] { return adopting.load(); }));
  std::this_thread::sleep_for(std::chrono::milliseconds(30));
  ASSERT_TRUE(c.Send("kept"));
  EXPECT_TRUE(s.Idle());
  EXPECT_EQ(got, "kept");
  s.Destroy();
}

// A read nobody waits for any longer does not keep the request: the fiber
// that lets go of it is answered for at once.
TEST(FiberRead, LettingGoAfterAReadTimedOutIsAnswered) {
  counting_allocator::Counting counting;
  {
    FiberServer s;
    s.srv.config.allocator = &counting.allocator;
    s.serve = [&](GHSRV_Request * r) {
      const uint8_t * data = nullptr;
      size_t len = 0;
      int end = 0;
      GHSRV_FiberWake why;
      for (int i = 0; i < 2; i++) { // left, taken up, and left again
        EXPECT_EQ(ghsrv_fiber_read(&s.env, r, ghsrv_fiber_deadline_in(20),
                      &data, &len, &end, &why),
            GHSRV_OK);
        EXPECT_EQ(why, GHSRV_FIBER_DEADLINE);
      }
    };
    s.Start();
    Client c;
    ASSERT_TRUE(c.Connect(s.srv.port));
    ASSERT_TRUE(c.Send(
        "POST /a HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\n\r\n"));
    EXPECT_TRUE(c.ReadUntil(
        [](const std::string & g) { return g.find("\r\n\r\n") != g.npos; },
        3000)) << "[check: fiber-read-let-go]";
    EXPECT_NE(c.got.find(" 500 "), std::string::npos) << c.got;
    ASSERT_TRUE(s.Idle());
    s.Destroy();
  }
  EXPECT_EQ(counting.allocations.load(), counting.frees.load());
}

// What a left read brought and nobody took goes with the request.
TEST(FiberRead, AReadNobodyTakesUpIsFreed) {
  counting_allocator::Counting counting;
  {
    FiberServer s;
    s.srv.config.allocator = &counting.allocator;
    s.serve = [&](GHSRV_Request * r) {
      const uint8_t * data = nullptr;
      size_t len = 0;
      int end = 0;
      GHSRV_FiberWake why;
      EXPECT_EQ(ghsrv_fiber_read(&s.env, r, ghsrv_fiber_deadline_in(5), &data,
                    &len, &end, &why),
          GHSRV_OK);
      GHSRV_ResponseHead head{};
      head.status = 204;
      EXPECT_EQ(ghsrv_fiber_respond(
                    &s.env, r, &head, 1, ghsrv_fiber_deadline_in(5000), &why),
          GHSRV_OK);
    };
    s.Start();
    Client c;
    ASSERT_TRUE(c.Connect(s.srv.port));
    ASSERT_TRUE(c.Send(
        "POST /a HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\n\r\n"));
    EXPECT_TRUE(c.ReadUntil(
        [](const std::string & g) { return g.find(" 204 ") != g.npos; }));
    c.Close();
    ASSERT_TRUE(s.Idle());
    s.Destroy();
  }
  EXPECT_EQ(counting.allocations.load(), counting.frees.load())
      << "[check: fiber-read-untaken-freed]";
}

// A read refused at once leaves the request as it was.
TEST(FiberRead, ARefusedReadLeavesNothingBehind) {
  FiberServer s;
  s.serve = [&](GHSRV_Request * r) {
    GHSRV_FiberWake why;
    GHSRV_ResponseHead head{};
    head.status = 204;
    EXPECT_EQ(ghsrv_fiber_respond(
                  &s.env, r, &head, 1, ghsrv_fiber_deadline_in(5000), &why),
        GHSRV_OK);
    // The library lets go of the request on its own thread, which this is.
    EXPECT_EQ(ghsrv_fiber_sleep(
                  &s.env, r, ghsrv_fiber_deadline_in(20), &why),
        GHSRV_OK);
    const uint8_t * data = nullptr;
    size_t len = 0;
    int end = 0;
    for (int i = 0; i < 2; i++) {
      EXPECT_EQ(ghsrv_fiber_read(&s.env, r, ghsrv_fiber_deadline_in(100),
                    &data, &len, &end, &why),
          GHSRV_ERR_INVALID);
      EXPECT_EQ(r->fiber_read, nullptr) << "[check: fiber-read-refused-slot]";
      r->fiber_read = nullptr;
    }
  };
  s.Start();
  Client c;
  ASSERT_TRUE(c.Connect(s.srv.port));
  ASSERT_TRUE(c.Send("GET /a HTTP/1.1\r\nHost: x\r\n\r\n"));
  EXPECT_TRUE(c.ReadUntil(
      [](const std::string & g) { return g.find(" 204 ") != g.npos; }));
  EXPECT_TRUE(s.Idle());
  s.Destroy();
}

// Whether a delivery for the fiber's read has been posted to its loop.
bool Coming(GHSRV_Request * r) {
  (void)GCU_MUTEX_LOCK(r->lock);
  const bool coming = (r->fiber_coming & GHSRV_REF_FIBER_READ) != 0;
  (void)GCU_MUTEX_UNLOCK(r->lock);
  return coming;
}

// Content delivered before a cancel is the fiber's all the same: what has
// arrived, and what is still on its way to the fiber's thread. A read with
// neither says canceled without parking.
TEST(FiberRead, ADeliveryMadeBeforeTheCancelIsStillTaken) {
  for (bool on_its_way : {false, true}) {
    SCOPED_TRACE(on_its_way);
    OtherLoop other;
    FiberServer s;
    std::atomic<bool> left{false};
    std::atomic<bool> gone{false};
    std::atomic<GHSRV_Request *> held{nullptr};
    std::string got;
    std::atomic<int> after{-1};
    std::atomic<int> parks{-1};
    s.srv.on_request = [&](GHSRV_Request * r) {
      held = r;
      other.Go([&, r] {
        const uint8_t * data = nullptr;
        size_t len = 0;
        int end = 0;
        GHSRV_FiberWake why;
        EXPECT_EQ(ghsrv_fiber_read(&other.env, r, ghsrv_fiber_deadline_in(20),
                      &data, &len, &end, &why),
            GHSRV_OK);
        EXPECT_EQ(why, GHSRV_FIBER_DEADLINE);
        left = true;
        // Without parking, the delivery cannot run before the read below.
        while (on_its_way && !gone.load()) {
          std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        while (!gone.load()) {
          (void)ghsrv_fiber_sleep(
              &other.env, r, ghsrv_fiber_deadline_in(5), &why);
        }
        EXPECT_EQ(ghsrv_fiber_read(&other.env, r,
                      ghsrv_fiber_deadline_in(2000), &data, &len, &end, &why),
            GHSRV_OK) << "[check: fiber-read-before-cancel]";
        if (data != nullptr) {
          got.assign(reinterpret_cast<const char *>(data), len);
        }
        const int before = other.sched.parks.load();
        after = ghsrv_fiber_read(&other.env, r, ghsrv_fiber_deadline_in(2000),
            &data, &len, &end, &why);
        parks = other.sched.parks.load() - before;
        ghsrv_request_release(r);
      });
    };
    s.Start();
    wssock::H2<wssock::PlainLink> h;
    ASSERT_TRUE(h.Start(s.srv.port));
    ASSERT_TRUE(h.Send(h2rig::Headers(1,
        {{":method", "POST"}, {":scheme", "http"}, {":authority", "x"},
            {":path", "/a"}}, false)));
    ASSERT_TRUE(wssock::WaitFor([&] { return left.load(); }));
    ASSERT_TRUE(h.Send(h2rig::DataFrames(1, "kept", false)));
    ASSERT_TRUE(wssock::WaitFor([&] { return Coming(held.load()); }));
    ASSERT_TRUE(h.Send(h2rig::Rst(1, 8)));
    ASSERT_TRUE(wssock::WaitFor(
        [&] { return ghsrv_request_is_canceled(held.load()) != 0; }));
    gone = true;
    EXPECT_TRUE(other.Idle());
    EXPECT_EQ(got, "kept");
    EXPECT_EQ(after.load(), GHSRV_ERR_CANCELLED);
    EXPECT_EQ(parks.load(), 0);
    s.Destroy();
  }
}

// One fiber waits in a request's read at a time.
TEST(FiberRead, ASecondFiberIsRefusedWhileOneWaits) {
  FiberServer s;
  std::atomic<int> refused{0};
  s.serve = [&](GHSRV_Request * r) {
    const uint8_t * data = nullptr;
    size_t len = 0;
    int end = 0;
    GHSRV_FiberWake why;
    ASSERT_EQ(ghsrv_request_retain(r), GHSRV_OK);
    GCU_Loop_Op * later = new GCU_Loop_Op{};
    struct Second {
      FiberServer * s;
      GHSRV_Request * r;
      std::atomic<int> * refused;
      GCU_Loop_Op * op;
    };
    Second * second = new Second{&s, r, &refused, later};
    gcu_loop_op_init(later, [](GCU_Loop_Op *, void * u) {
      Second * x = static_cast<Second *>(u);
      x->s->Go([x] {
        const uint8_t * d = nullptr;
        size_t n = 0;
        int e = 0;
        GHSRV_FiberWake w;
        if (ghsrv_fiber_read(&x->s->env, x->r, ghsrv_fiber_deadline_in(5000),
                &d, &n, &e, &w) == GHSRV_ERR_INVALID) {
          (*x->refused)++;
        }
        ghsrv_request_release(x->r);
        delete x->op;
        delete x;
      });
    }, second);
    ASSERT_EQ(gcu_loop_post(s.loop, later), GCU_LOOP_OK);
    EXPECT_EQ(ghsrv_fiber_read(&s.env, r, ghsrv_fiber_deadline_in(100), &data,
                  &len, &end, &why),
        GHSRV_OK);
    EXPECT_EQ(why, GHSRV_FIBER_DEADLINE);
    GHSRV_ResponseHead head{};
    head.status = 204;
    EXPECT_EQ(ghsrv_fiber_respond(
                  &s.env, r, &head, 1, ghsrv_fiber_deadline_in(5000), &why),
        GHSRV_OK);
  };
  s.Start();
  Client c;
  ASSERT_TRUE(c.Connect(s.srv.port));
  ASSERT_TRUE(c.Send(
      "POST /a HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\n\r\n"));
  EXPECT_TRUE(c.ReadUntil(
      [](const std::string & g) { return g.find("\r\n\r\n") != g.npos; }));
  EXPECT_TRUE(wssock::WaitFor([&] { return refused.load() == 1; }, 2000))
      << "[check: fiber-read-two]";
  ASSERT_TRUE(s.Idle());
  s.Destroy();
}

// A reset wakes a parked read, every way it can arrive.
TEST(FiberRead, AResetWakesAParkedRead) {
  for (Way way : {Way::kH2, Way::kH2Tls, Way::kH1, Way::kH1Tls}) {
    SCOPED_TRACE(static_cast<int>(way));
    tls_loopback::ServerTls tls;
    GHSRV_ListenerConfig listener;
    ghsrv_listener_config_default(&listener);
    listener.tls = &tls.settings;
    FiberServer s;
    std::atomic<bool> reading{false};
    std::string got;
    std::atomic<size_t> count{0};
    s.serve = [&](GHSRV_Request * r) {
      reading = true;
      got = ReadAll(s.env, r, &count);
    };
    s.Start(IsTls(way) ? &listener : nullptr);
    Peer peer(way);
    ASSERT_TRUE(peer.Connect(s.srv.port));
    ASSERT_TRUE(peer.Head(100));
    ASSERT_TRUE(wssock::WaitFor([&] { return reading.load(); }));
    ASSERT_TRUE(peer.Content("some", false));
    EXPECT_TRUE(wssock::WaitFor([&] { return count.load() == 4; }, 3000))
        << "the content that had arrived was not delivered";
    peer.Reset();
    EXPECT_TRUE(s.Idle()) << "[check: fiber-read-woken]";
    EXPECT_EQ(got, "some!" + std::to_string(GHSRV_ERR_CANCELLED));
    s.Destroy();
  }
}

// An upload that stalls under a parked read is ended by the body's clock, and
// the fiber comes back.
TEST(FiberRead, AStalledUploadIsCanceledUnderTheFiber) {
  FiberServer s;
  s.srv.config.timeouts.body_stall_ms = 100;
  std::string got;
  s.serve = [&](GHSRV_Request * r) { got = ReadAll(s.env, r); };
  s.Start();
  Client c;
  ASSERT_TRUE(c.Connect(s.srv.port));
  ASSERT_TRUE(c.Send(
      "POST /a HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\nab"));
  ASSERT_TRUE(wssock::WaitFor([&] { return s.running.load() == 1; }) ||
      s.running.load() == 0);
  EXPECT_TRUE(c.ReadToEnd(5000));
  EXPECT_TRUE(s.Idle());
  EXPECT_EQ(got.rfind("ab!", 0), 0u) << got;
  s.Destroy();
}

#else

TEST(FiberRead, NeedsFibers) {
  GTEST_SKIP() << "this platform has no fibers";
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
