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

void * Copy(const char * s) {
  void * p = std::malloc(3);
  std::memcpy(p, s, 3);
  return p;
}
void Release(void * data, void *) {
  std::free(data);
}

// Every kind of call that writes or waits, on a request that is answered.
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
  EXPECT_EQ(ghsrv_fiber_write_handover(
                &env, r, Copy("def"), 3, 0, Release, nullptr, by, &why),
      GHSRV_OK);
  unsigned major = 0;
  EXPECT_EQ(ghsrv_request_version(r, &major, nullptr), GHSRV_OK);
  if (major == 1) {
    // Refused, but made all the same. HTTP/2 answers it with a reset.
    EXPECT_NE(ghsrv_fiber_request_client_auth(
                  &env, r, GTLS_CLIENT_AUTH_REQUEST, by, &why),
        GHSRV_OK);
  }
  EXPECT_EQ(ghsrv_fiber_finish(&env, r, nullptr, 0, by, &why), GHSRV_OK);
}

// And on one that becomes a WebSocket, which is aborted.
void WsCalls(const GHSRV_FiberEnv & env, GHSRV_Request * r) {
  GHSRV_FiberWake why;
  const uint64_t by = ghsrv_fiber_deadline_in(10000);
  GHSRV_WsEvent ev;
  EXPECT_EQ(ghsrv_fiber_ws_accept(&env, r, nullptr, by, nullptr, &why),
      GHSRV_OK);
  EXPECT_EQ(ghsrv_fiber_ws_read(&env, r, by, &ev, &why), GHSRV_OK);
  EXPECT_EQ(ghsrv_fiber_ws_ping(&env, r, "p", 1, by, &why), GHSRV_OK);
  EXPECT_EQ(ghsrv_fiber_ws_send(&env, r, false, "abc", 3, true, by, &why),
      GHSRV_OK);
  EXPECT_EQ(ghsrv_fiber_ws_send_handover(
                &env, r, false, Copy("def"), 3, true, Release, nullptr, by,
                &why),
      GHSRV_OK);
  EXPECT_EQ(ghsrv_fiber_ws_close(&env, r, 1000, "bye", 3, by, &why), GHSRV_OK);
  EXPECT_EQ(ghsrv_fiber_abort(&env, r, by, &why), GHSRV_OK);
}

void DriveWs(size_t stack, size_t * used) {
  FiberServer s;
  s.stack = stack;
  std::atomic<size_t> deepest{0};
  std::atomic<int> ended{0};
  std::function<void(GHSRV_Request *)> run = [&](GHSRV_Request * r) {
    s.Go([&, r] {
      if (used != nullptr) {
        Paint();
      }
      WsCalls(s.env, r);
      if (used != nullptr) {
        deepest = kPainted - Untouched();
      }
      ended++;
      ghsrv_request_release(r);
    });
  };
  s.srv.websocket.upgrade = [](GHSRV_Request * r, void * u) {
    (*static_cast<std::function<void(GHSRV_Request *)> *>(u))(r);
  };
  s.srv.websocket.user = &run;
  s.Start();
  {
    loopback::Client c;
    ASSERT_TRUE(c.Connect(s.srv.port));
    ASSERT_TRUE(c.Send(wssock::Handshake()));
    ASSERT_TRUE(c.ReadUntil(wssock::HeadIn));
    ASSERT_TRUE(c.Send(wsrig::text("hi")));
    EXPECT_TRUE(s.Idle());
  }
  EXPECT_EQ(ended.load(), 1);
  s.Destroy();
  if (used != nullptr && deepest.load() > *used) {
    *used = deepest.load();
  }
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
  DriveWs(GHSRV_FIBER_STACK_MIN, nullptr);
}

TEST(FiberStack, TheStatedSizeHasAQuarterToSpare) {
  if (kInstrumented) {
    GTEST_SKIP() << "an instrumented build's frames are not the library's";
  }
  if (loopback::UnderValgrind()) {
    GTEST_SKIP() << "Valgrind reports the look at what is left on the stack";
  }
  size_t used = 0;
  Drive(256 * 1024, &used);
  DriveWs(256 * 1024, &used);
  std::printf("fiber calls: %zu bytes of stack below the caller\n", used);
  EXPECT_GT(used, 0u);
  EXPECT_LT(used, kPainted)
      << "the paint was too shallow to say [check: fiber-stack-used]";
  EXPECT_LE(used + used / 4, GHSRV_FIBER_STACK_MIN);
}

#else

TEST(FiberStack, NeedsFibers) {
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
