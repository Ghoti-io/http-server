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
 * The fiber calls as they are on a platform without fibers, on every platform:
 * the file that holds them is compiled into this test with the feature off, its
 * functions under names of their own.
 */

#include <gtest/gtest.h>

#include <ghoti.io/http-server/fiber.h>

#include "../../src/request/request_internal.h"

#include <ghoti.io/cutil/allocator.h>
#include <ghoti.io/net/clock.h>

#include <cstring>

#undef GHSRV_FIBER_SUPPORTED
#define GHSRV_FIBER_SUPPORTED 0
#undef ghsrv_fiber_deadline_in
#define ghsrv_fiber_deadline_in without_fiber_deadline_in
#undef ghsrv_fiber_respond
#define ghsrv_fiber_respond without_fiber_respond
#undef ghsrv_fiber_write
#define ghsrv_fiber_write without_fiber_write
#undef ghsrv_fiber_write_handover
#define ghsrv_fiber_write_handover without_fiber_write_handover
#undef ghsrv_fiber_finish
#define ghsrv_fiber_finish without_fiber_finish
#undef ghsrv_fiber_abort
#define ghsrv_fiber_abort without_fiber_abort
#undef ghsrv_fiber_sleep
#define ghsrv_fiber_sleep without_fiber_sleep
#undef ghsrv_fiber_read
#define ghsrv_fiber_read without_fiber_read
#undef ghsrv_fiber_ws_accept
#define ghsrv_fiber_ws_accept without_fiber_ws_accept
#undef ghsrv_fiber_ws_read
#define ghsrv_fiber_ws_read without_fiber_ws_read
#undef ghsrv_fiber_ws_send
#define ghsrv_fiber_ws_send without_fiber_ws_send
#undef ghsrv_fiber_ws_send_handover
#define ghsrv_fiber_ws_send_handover without_fiber_ws_send_handover
#undef ghsrv_fiber_ws_ping
#define ghsrv_fiber_ws_ping without_fiber_ws_ping
#undef ghsrv_fiber_ws_close
#define ghsrv_fiber_ws_close without_fiber_ws_close
#undef ghsrv_fiber_request_client_auth
#define ghsrv_fiber_request_client_auth without_fiber_request_client_auth

namespace {
#include "../../src/request/fiber.c"

void Count(void *, void * user) {
  (*static_cast<int *>(user))++;
}

TEST(FiberUnsupported, EveryCallSaysSoAndTouchesNothing) {
  GHSRV_FiberWake why = GHSRV_FIBER_DEADLINE;
  GHSRV_WsEvent ev;
  std::memset(&ev, 0x5a, sizeof ev);
  const GHSRV_WsEvent before = ev;
  const uint8_t * data = reinterpret_cast<const uint8_t *>(&ev);
  size_t len = 9;
  int end = 9;
  unsigned status = 9;
  EXPECT_EQ(ghsrv_fiber_respond(nullptr, nullptr, nullptr, 1, 0, &why),
      GHSRV_ERR_UNSUPPORTED);
  EXPECT_EQ(ghsrv_fiber_write(nullptr, nullptr, "x", 1, 1, 0, &why),
      GHSRV_ERR_UNSUPPORTED);
  EXPECT_EQ(ghsrv_fiber_finish(nullptr, nullptr, nullptr, 0, 0, &why),
      GHSRV_ERR_UNSUPPORTED);
  EXPECT_EQ(ghsrv_fiber_abort(nullptr, nullptr, 0, &why),
      GHSRV_ERR_UNSUPPORTED);
  EXPECT_EQ(ghsrv_fiber_sleep(nullptr, nullptr, 0, &why),
      GHSRV_ERR_UNSUPPORTED);
  EXPECT_EQ(ghsrv_fiber_read(nullptr, nullptr, 0, &data, &len, &end, &why),
      GHSRV_ERR_UNSUPPORTED);
  EXPECT_EQ(ghsrv_fiber_ws_accept(nullptr, nullptr, nullptr, 0, &status, &why),
      GHSRV_ERR_UNSUPPORTED);
  EXPECT_EQ(ghsrv_fiber_ws_read(nullptr, nullptr, 0, &ev, &why),
      GHSRV_ERR_UNSUPPORTED);
  EXPECT_EQ(ghsrv_fiber_ws_send(nullptr, nullptr, false, "x", 1, true, 0, &why),
      GHSRV_ERR_UNSUPPORTED);
  EXPECT_EQ(ghsrv_fiber_ws_ping(nullptr, nullptr, "x", 1, 0, &why),
      GHSRV_ERR_UNSUPPORTED);
  EXPECT_EQ(ghsrv_fiber_ws_close(nullptr, nullptr, 1000, nullptr, 0, 0, &why),
      GHSRV_ERR_UNSUPPORTED);
  EXPECT_EQ(ghsrv_fiber_request_client_auth(
                nullptr, nullptr, GTLS_CLIENT_AUTH_REQUEST, 0, &why),
      GHSRV_ERR_UNSUPPORTED);
  EXPECT_EQ(why, GHSRV_FIBER_DEADLINE);
  EXPECT_EQ(std::memcmp(&ev, &before, sizeof ev), 0);
  EXPECT_EQ(data, reinterpret_cast<const uint8_t *>(&ev));
  EXPECT_EQ(len, 9u);
  EXPECT_EQ(end, 9);
  EXPECT_EQ(status, 9u);
  // The deadline's arithmetic needs no fiber.
  EXPECT_EQ(ghsrv_fiber_deadline_in(UINT64_MAX), GHSRV_FIBER_NO_DEADLINE);
}

// Content handed over is the library's from the call on, here too.
TEST(FiberUnsupported, HandedContentIsReleasedOnce) {
  GHSRV_FiberWake why;
  char content[1] = {'x'};
  int released = 0;
  EXPECT_EQ(ghsrv_fiber_write_handover(
                nullptr, nullptr, content, 1, 1, Count, &released, 0, &why),
      GHSRV_ERR_UNSUPPORTED);
  EXPECT_EQ(released, 1) << "[check: fiber-unsupported-write]";
  released = 0;
  EXPECT_EQ(ghsrv_fiber_ws_send_handover(nullptr, nullptr, false, content, 1,
                true, Count, &released, 0, &why),
      GHSRV_ERR_UNSUPPORTED);
  EXPECT_EQ(released, 1) << "[check: fiber-unsupported-ws-send]";
  EXPECT_EQ(ghsrv_fiber_write_handover(
                nullptr, nullptr, content, 1, 1, nullptr, nullptr, 0, &why),
      GHSRV_ERR_UNSUPPORTED);
  EXPECT_EQ(ghsrv_fiber_ws_send_handover(nullptr, nullptr, false, content, 1,
                true, nullptr, nullptr, 0, &why),
      GHSRV_ERR_UNSUPPORTED);
}

}  // namespace

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
