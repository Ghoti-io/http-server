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
 * The stack a fiber needs for the calls: measured, and every call made on a
 * fiber of exactly the stated size.
 */

#include "../fiber_rig.h"

#include <cstdio>

namespace {

using namespace fiberrig;

#if GHSRV_FIBER_SUPPORTED

#if defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__)
constexpr bool kInstrumented = true;
#else
constexpr bool kInstrumented = false;
#endif

constexpr size_t kPainted = 12 * 1024;

// Both have the one frame, so the second sees what the first left and what
// the calls between them wrote over it.
__attribute__((noinline)) void Paint() {
  volatile unsigned char block[kPainted];
  for (size_t i = 0; i < kPainted; i++) {
    block[i] = 0xA5;
  }
  __asm__ __volatile__("" : : "g"(&block[0]) : "memory");
}
__attribute__((noinline)) size_t Untouched() {
  unsigned char block[kPainted];
  // Read what is on the stack: the compiler is not to know it was never
  // written here.
  unsigned char * left = block;
  __asm__ __volatile__("" : "+r"(left) : : "memory");
  size_t n = 0;
  while (n < kPainted && left[n] == 0xA5) {
    n++;
  }
  return n;
}

// Every kind of call that writes or waits.
void Calls(const GHSRV_FiberEnv & env, GHSRV_Request * r) {
  GHSRV_FiberWake why;
  const uint64_t by = ghsrv_fiber_deadline_in(10000);
  const uint8_t * data = nullptr;
  size_t len = 0;
  int end = 0;
  EXPECT_EQ(ghsrv_fiber_sleep(&env, r, ghsrv_fiber_deadline_in(2), &why),
      GHSRV_OK);
  while (!end &&
      ghsrv_fiber_read(&env, r, by, &data, &len, &end, &why) == GHSRV_OK) {
  }
  GHSRV_ResponseHead head{};
  head.status = 200;
  EXPECT_EQ(ghsrv_fiber_respond(&env, r, &head, 0, by, &why), GHSRV_OK);
  EXPECT_EQ(ghsrv_fiber_write(&env, r, "abc", 3, 0, by, &why), GHSRV_OK);
  EXPECT_EQ(ghsrv_fiber_finish(&env, r, nullptr, 0, by, &why), GHSRV_OK);
}

void Drive(size_t stack, size_t * used) {
  for (Way way : kWays) {
    SCOPED_TRACE(static_cast<int>(way));
    tls_loopback::ServerTls tls;
    GHSRV_ListenerConfig listener;
    ghsrv_listener_config_default(&listener);
    listener.tls = &tls.settings;
    FiberServer s;
    s.stack = stack;
    std::atomic<size_t> deepest{0};
    s.serve = [&](GHSRV_Request * r) {
      if (used != nullptr) {
        Paint();
      }
      Calls(s.env, r);
      if (used != nullptr) {
        deepest = kPainted - Untouched();
      }
    };
    s.Start(IsTls(way) ? &listener : nullptr);
    {
      Peer peer(way);
      ASSERT_TRUE(peer.Connect(s.srv.port));
      ASSERT_TRUE(peer.Head(4));
      ASSERT_TRUE(peer.Content("body", true));
      bool ok = false;
      const std::string got = peer.Response(&ok);
      EXPECT_TRUE(ok) << got;
      EXPECT_NE(got.find("abc"), std::string::npos) << got;
    }
    EXPECT_TRUE(s.Idle());
    s.Destroy();
    if (used != nullptr && deepest.load() > *used) {
      *used = deepest.load();
    }
  }
}

TEST(FiberStack, EveryCallFitsOnAStackOfTheStatedSize) {
  Drive(GHSRV_FIBER_STACK_MIN, nullptr);
}

TEST(FiberStack, TheStatedSizeHasAQuarterToSpare) {
  if (kInstrumented) {
    GTEST_SKIP() << "an instrumented build's frames are not the library's";
  }
  size_t used = 0;
  Drive(256 * 1024, &used);
  std::printf("fiber calls: %zu bytes of stack below the caller\n", used);
  EXPECT_GT(used, 0u);
  EXPECT_LT(used, kPainted) << "the paint was too shallow to say";
  EXPECT_LE(used + used / 4, GHSRV_FIBER_STACK_MIN);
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
