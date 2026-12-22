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
 * Fibers when the server stops and is destroyed, and what their waits are
 * charged to.
 */

#include "../counts.h"
#include "../fiber_rig.h"

namespace {

using namespace fiberrig;
using loopback::Client;

#if GHSRV_FIBER_SUPPORTED

const char * kGet = "GET /a HTTP/1.1\r\nHost: x\r\n\r\n";

// A stop does not wait for a fiber parked on something of its own: the
// request it holds refuses the destroy, and nothing is freed under it.
TEST(FiberStop, AStopPassesAParkedFiberAndDestroyWaitsForIt) {
  counting_allocator::Counting counting;
  {
    FiberServer s;
    s.srv.config.allocator = &counting.allocator;
    std::atomic<bool> parked{false};
    GCU_Fiber * mine = nullptr;
    std::string method;
    s.serve = [&](GHSRV_Request * r) {
      mine = gcu_fiber_current();
      parked = true;
      EXPECT_EQ(gcu_fiber_yield(), GCU_FIBER_OK); // the application's own wait
      const GHSRV_RequestHead * head = ghsrv_request_head(r);
      method.assign(head->method, head->method_len);
      GHSRV_FiberWake why;
      EXPECT_EQ(ghsrv_fiber_sleep(&s.env, r, GHSRV_FIBER_NO_DEADLINE, &why),
          GHSRV_ERR_CANCELLED);
    };
    s.Start();
    Client c;
    ASSERT_TRUE(c.Connect(s.srv.port));
    ASSERT_TRUE(c.Send(kGet));
    ASSERT_TRUE(wssock::WaitFor([&] { return parked.load(); }));
    ASSERT_EQ(ghsrv_server_stop(s.srv.server, 0), GHSRV_OK);
    ASSERT_EQ(ghsrv_server_join(s.srv.server), GHSRV_OK);
    s.srv.stopped = true;
    EXPECT_TRUE(c.ReadToEnd(5000)) << "[check: fiber-stop-passes]";
    EXPECT_TRUE(wssock::WaitFor(
        [&] { return s.srv.Stats().connections == 0; }));
    EXPECT_EQ(s.running.load(), 1);
    s.Detach();
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
    size_t open = 0;
    EXPECT_EQ(counts::Destroy(s.srv.server, &open), GHSRV_ERR_REFUSED)
        << "[check: fiber-destroy-refused]";
    EXPECT_EQ(open, 1u);
    s.OnLoop([&] { EXPECT_EQ(gcu_fiber_switch_to(mine), GCU_FIBER_OK); });
    EXPECT_TRUE(s.Idle());
    EXPECT_EQ(method, "GET");
    s.Destroy();
  }
  EXPECT_EQ(counting.allocations.load(), counting.frees.load());
}

// A fiber parked in a call of the library is woken at the drain deadline.
TEST(FiberStop, AStopWakesWhatIsParkedInTheLibrary) {
  FiberServer s;
  std::atomic<int> canceled{0};
  s.serve = [&](GHSRV_Request * r) {
    GHSRV_FiberWake why;
    if (ghsrv_fiber_sleep(&s.env, r, GHSRV_FIBER_NO_DEADLINE, &why) ==
        GHSRV_ERR_CANCELLED) {
      canceled++;
    }
  };
  s.Start();
  Client c;
  ASSERT_TRUE(c.Connect(s.srv.port));
  ASSERT_TRUE(c.Send(kGet));
  ASSERT_TRUE(wssock::WaitFor([&] { return s.running.load() == 1; }));
  const auto from = std::chrono::steady_clock::now();
  ASSERT_EQ(ghsrv_server_stop(s.srv.server, 0), GHSRV_OK);
  EXPECT_TRUE(s.Idle(1500)) << "[check: fiber-stop-wakes]";
  EXPECT_LT(std::chrono::steady_clock::now() - from,
      std::chrono::milliseconds(1500));
  EXPECT_EQ(canceled.load(), 1);
  s.Destroy();
}

// A wait's record is the server's memory: it comes from the allocator the
// request does, so a refusal there is the call's.
TEST(FiberStop, AParkedCallIsChargedToTheServersMemory) {
  counting_allocator::Counting counting;
  {
    FiberServer s;
    s.srv.config.allocator = &counting.allocator;
    s.serve = [&](GHSRV_Request * r) {
      GHSRV_FiberWake why;
      GNIO_Budget * budget =
          gnio_server_budget(ghsrv_server_net(s.srv.server));
      const size_t before = gnio_budget_in_use(budget);
      counting.fail_at = static_cast<long>(counting.allocations.load());
      // A call that is refused before it allocates anything else, so the
      // one allocation is the wait's.
      EXPECT_EQ(ghsrv_fiber_respond(&s.env, r, nullptr, 1,
                    ghsrv_fiber_deadline_in(10), &why),
          GHSRV_ERR_OOM) << "[check: fiber-record-allocator]";
      counting.fail_at = -1;
      EXPECT_EQ(gnio_budget_in_use(budget), before)
          << "[check: fiber-record-returned]";
      EXPECT_EQ(ghsrv_fiber_sleep(
                    &s.env, r, ghsrv_fiber_deadline_in(10), &why),
          GHSRV_OK);
      EXPECT_EQ(gnio_budget_in_use(budget), before);
    };
    s.Start();
    Client c;
    ASSERT_TRUE(c.Connect(s.srv.port));
    ASSERT_TRUE(c.Send(kGet));
    ASSERT_TRUE(c.ReadUntil([](const std::string & g) {
      return g.find("\r\n\r\n") != g.npos;
    }));
    ASSERT_TRUE(s.Idle());
    s.Destroy();
  }
}

#else

TEST(FiberStop, NeedsFibers) {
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
