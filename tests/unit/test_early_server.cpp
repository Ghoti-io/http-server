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
 * The server's public face of early data: the classifier, the mark a request
 * carries, the counts, and the refusal of what is not built. Over a cleartext
 * listener, where a request is early by its `Early-Data` field (RFC 8470).
 */

#include <gtest/gtest.h>

#include "../loopback.h"

#include <atomic>
#include <string>
#include <vector>

namespace {

using loopback::Client;
using loopback::HasResponses;

std::string Request(const std::string & path, bool early) {
  return "GET " + path + " HTTP/1.1\r\nHost: x\r\n" +
      (early ? "Early-Data: 1\r\n" : "") + "\r\n";
}

struct Seen {
  std::mutex lock;
  std::vector<GHSRV_EarlyMark> marks;
  std::atomic<int> asked{0};
};

void Serve(loopback::Server & srv, Seen & seen) {
  srv.on_request = [&seen](GHSRV_Request * r) {
    {
      std::lock_guard<std::mutex> hold(seen.lock);
      seen.marks.push_back(ghsrv_request_early(r));
    }
    GHSRV_ResponseHead head{};
    head.status = 200;
    head.declares_length = 1;
    EXPECT_EQ(ghsrv_request_respond(r, &head, 1, nullptr), GHSRV_OK);
    ghsrv_request_release(r);
  };
}

std::string Exchange(uint16_t port, const std::string & bytes) {
  Client c;
  EXPECT_TRUE(c.Connect(port));
  EXPECT_TRUE(c.Send(bytes));
  EXPECT_TRUE(c.ReadUntil(
      [](const std::string & s) { return HasResponses(s, 1); }));
  return c.got;
}

// A request a gateway took early runs only where the application calls it
// safe, and the handler is told; the counts follow.
TEST(EarlyServer, TheClassifierDecidesAndTheCountsFollow) {
  Seen seen;
  loopback::Server srv;
  srv.config.early_classify = [](void * u, const GHSRV_RequestHead * head) {
    static_cast<Seen *>(u)->asked++;
    return std::string(head->target, head->target_len) == "/safe"
        ? GHSRV_EARLY_SAFE
        : GHSRV_EARLY_DEFER;
  };
  srv.config.early_user = &seen;
  Serve(srv, seen);
  srv.Start();

  EXPECT_NE(Exchange(srv.port, Request("/safe", true)).find("200 OK"),
      std::string::npos)
      << "[check: early-server-classifier]";
  EXPECT_NE(Exchange(srv.port, Request("/pay", true)).find("425 Too Early"),
      std::string::npos);
  EXPECT_NE(Exchange(srv.port, Request("/pay", false)).find("200 OK"),
      std::string::npos);
  EXPECT_EQ(seen.asked.load(), 2) << "[check: early-server-asked]";
  {
    std::lock_guard<std::mutex> hold(seen.lock);
    EXPECT_EQ(seen.marks,
        (std::vector<GHSRV_EarlyMark>{
            GHSRV_EARLY_FORWARDED, GHSRV_EARLY_NONE}))
        << "[check: early-server-mark]";
  }
  const GHSRV_ServerStats st = srv.Stats();
  EXPECT_EQ(st.early.requests_too_early, 1u) << "[check: early-stats-content]";
  EXPECT_EQ(st.early.requests_deferred, 0u);
  EXPECT_EQ(st.early.requests_run_early, 0u);
  EXPECT_EQ(st.early.accepted, 0u);
  EXPECT_EQ(st.early.rejected, 0u);
  EXPECT_EQ(st.early.store_entries, 0u);
  EXPECT_EQ(ghsrv_request_early(nullptr), GHSRV_EARLY_NONE);
}

// Without a classifier nothing is safe.
TEST(EarlyServer, WithoutAClassifierAnEarlyRequestIs425) {
  Seen seen;
  loopback::Server srv;
  Serve(srv, seen);
  srv.Start();
  EXPECT_NE(Exchange(srv.port, Request("/safe", true)).find("425 Too Early"),
      std::string::npos);
  EXPECT_EQ(srv.Stats().early.requests_too_early, 1u);
}

// A listener cannot turn early data on yet.
TEST(EarlyServer, EnablingEarlyDataIsUnsupported) {
  GHSRV_ListenerConfig lc;
  ghsrv_listener_config_default(&lc);
  EXPECT_FALSE(lc.early_data.enabled);
  EXPECT_EQ(lc.early_data.max_bytes, 16384u) << "[check: early-config-default]";
  EXPECT_EQ(lc.early_data.replay_check, nullptr);
  lc.early_data.enabled = true;
  EXPECT_NE(ghsrv_listener_config_problem(&lc), nullptr)
      << "[check: early-config-unsupported]";
  loopback::Server srv;
  srv.Start();
  GCU_Socket_Address a;
  ASSERT_EQ(gcu_socket_address_loopback(&a, GCU_SOCKET_IPV4, 0),
      GCU_SOCKET_OK);
  EXPECT_EQ(ghsrv_server_listen(srv.server, &a, &lc, nullptr),
      GHSRV_ERR_UNSUPPORTED);
}

}  // namespace

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
