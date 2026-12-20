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

#include "../../examples/echo.h"
#include "../../examples/echo_early.h"
#include "../h2_rig.h"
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

// Off unless asked for, and a cleartext listener cannot be asked.
TEST(EarlyServer, EarlyDataIsOffAndNeedsTls) {
  GHSRV_ListenerConfig lc;
  ghsrv_listener_config_default(&lc);
  EXPECT_FALSE(lc.early_data.enabled);
  EXPECT_EQ(lc.early_data.max_bytes, 16384u) << "[check: early-config-default]";
  EXPECT_EQ(lc.early_data.replay_check, nullptr);
  lc.early_data.enabled = true;
  EXPECT_NE(ghsrv_listener_config_problem(&lc), nullptr);
}

// The echo example's routes: which may run early, what each says and how
// often each ran. Requests are early here by a gateway's field.
TEST(EarlyServer, TheEchoRoutesSayWhatRanAndHow) {
  loopback::Server srv;
  EchoConfig echo{};
  srv.config.early_classify = echo_early_classify;
  srv.on_request = [&echo](GHSRV_Request * r) { echo_handler(r, &echo); };
  srv.Start();
  auto get = [&](const std::string & path, bool early) {
    return Exchange(srv.port, Request(path, early));
  };
  auto has = [](const std::string & s, const char * part) {
    return s.find(part) != std::string::npos;
  };
  std::string got = get("/early/safe", true);
  EXPECT_TRUE(has(got, "early=forwarded\nprotocol=HTTP/1.1\n"))
      << "[check: echo-early-safe] " << got;
  got = get("/early/unsafe", true);
  EXPECT_TRUE(has(got, " 425 ")) << "[check: echo-early-unsafe] " << got;
  got = get("/early/refuse", true);
  EXPECT_TRUE(has(got, " 425 ")) << got;
  got = get("/early/refuse", false);
  EXPECT_TRUE(has(got, "early=none\n")) << got;
  got = get("/early/unsafe", false);
  EXPECT_TRUE(has(got, "early=none\n")) << got;
  got = get("/early/unsafe", false);
  got = get("/early/state", true);
  EXPECT_TRUE(has(got, "early=forwarded\nprotocol=HTTP/1.1\ntls=none\n"))
      << "[check: echo-early-state] " << got;
  got = get("/early/count", true);
  EXPECT_TRUE(has(got, "safe=1\nunsafe=2\nrefuse=1\n"))
      << "[check: echo-early-count] " << got;
}

// The echo server's options for early data reach the settings they name.
TEST(EarlyServer, TheEchoOptionsAreApplied) {
  EchoEarlyOptions o{};
  EXPECT_EQ(echo_early_option(&o, "--port", "1"), 0);
  for (const char * flag :
      {"--early-bytes", "--early-store-max", "--early-window"}) {
    EXPECT_EQ(echo_early_option(&o, flag, "0"), -1) << flag;
    EXPECT_EQ(echo_early_option(&o, flag, "x"), -1) << flag;
    EXPECT_EQ(echo_early_option(&o, flag, nullptr), -1) << flag;
  }
  EXPECT_EQ(echo_early_option(&o, "--early-bytes", "4294967296"), -1);
  EXPECT_EQ(echo_early_option(&o, "--early-bytes", "100"), 1);
  EXPECT_EQ(echo_early_option(&o, "--early-store-max", "7"), 1);
  EXPECT_EQ(echo_early_option(&o, "--early-window", "3"), 1);
  GHSRV_ServerConfig server;
  ghsrv_server_config_default(&server);
  GHSRV_ListenerConfig listener;
  ghsrv_listener_config_default(&listener);
  GTLS_ContextConfig tls;
  gtls_context_config_default(&tls);
  echo_early_apply(&o, &server, &listener, &tls);
  EXPECT_EQ(server.limits.early_store_max_entries, 7u)
      << "[check: echo-early-store-max]";
  EXPECT_TRUE(listener.early_data.enabled);
  EXPECT_EQ(listener.early_data.max_bytes, 100u)
      << "[check: echo-early-bytes]";
  EXPECT_EQ(tls.ticket_age_window, 3u) << "[check: echo-early-window]";
}

TEST(EarlyServer, TheEchoTicketKeyFileIsReadOctetForOctet) {
  const std::string path = ::testing::TempDir() + "ghsrv_ticket_key";
  auto write = [&](size_t n) {
    FILE * f = std::fopen(path.c_str(), "wb");
    ASSERT_NE(f, nullptr);
    for (size_t i = 0; i < n; i++) {
      std::fputc(static_cast<int>(i + 1), f);
    }
    std::fclose(f);
  };
  GTLS_TicketKey key{};
  for (size_t n : {size_t{0}, size_t{47}, size_t{49}}) {
    write(n);
    EXPECT_EQ(echo_ticket_key(path.c_str(), &key), 0)
        << n << " [check: echo-ticket-key-length]";
  }
  write(48);
  ASSERT_EQ(echo_ticket_key(path.c_str(), &key), 1);
  EXPECT_EQ(key.name[0], 1);
  EXPECT_EQ(key.name[15], 16);
  EXPECT_EQ(key.key[0], 17) << "[check: echo-ticket-key-octets]";
  EXPECT_EQ(key.key[31], 48);
  EXPECT_EQ(key.not_after, INT64_MAX);
  std::remove(path.c_str());
  EXPECT_EQ(echo_ticket_key(path.c_str(), &key), 0);
}

// A gateway that speaks HTTP/2 in the clear is heard as any other.
TEST(EarlyServer, AGatewaysEarlyDataOverCleartextH2IsJudged) {
  loopback::Server srv;
  EchoConfig echo{};
  srv.config.early_classify = echo_early_classify;
  srv.on_request = [&echo](GHSRV_Request * r) { echo_handler(r, &echo); };
  GHSRV_ListenerConfig lc;
  ghsrv_listener_config_default(&lc);
  lc.protocols = GHSRV_PROTOCOL_HTTP1 | GHSRV_PROTOCOL_HTTP2;
  srv.Start(&lc);
  Client c;
  ASSERT_TRUE(c.Connect(srv.port));
  const h2rig::Fields early = {{"early-data", "1"}};
  ASSERT_TRUE(c.Send(h2rig::Preface() + h2rig::SettingsAck() +
      h2rig::Headers(1, h2rig::Get(early, "/early/safe")) +
      h2rig::Headers(3, h2rig::Get(early, "/early/unsafe"))));
  h2rig::Reader wire;
  size_t taken = 0;
  auto status = [&](uint32_t stream) {
    for (const h2rig::Fields & section : wire.Sections(stream)) {
      for (const auto & f : section) {
        if (f.first == ":status") {
          return f.second;
        }
      }
    }
    return std::string();
  };
  ASSERT_TRUE(c.ReadUntil([&](const std::string & s) {
    wire.Add(s.substr(taken));
    taken = s.size();
    return !status(1).empty() && !status(3).empty();
  }));
  EXPECT_EQ(status(1), "200") << "[check: early-server-h2c]";
  EXPECT_EQ(status(3), "425");
}

}  // namespace

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
