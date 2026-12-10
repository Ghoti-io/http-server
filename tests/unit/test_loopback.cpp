/**
 * @file
 *
 * The server over loopback under load, with the echo endpoint
 * (examples/echo.h) as the handler so that every response can be checked
 * against its request byte for byte: many requests kept on one connection,
 * a burst pipelined at once, many clients over several of the server's
 * threads, and a stop while every client is busy.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "loopback.h"

#include "../../examples/echo.h"

#include <atomic>
#include <chrono>
#include <string>
#include <thread>
#include <vector>

namespace {

using loopback::Client;
using loopback::SplitResponses;

// A body that names its client and request, so a response delivered to the
// wrong request, or to the wrong connection, cannot match.
std::string BodyFor(int client, int request, size_t size) {
  std::string b = "client " + std::to_string(client) + " request " +
      std::to_string(request) + ";";
  while (b.size() < size) {
    b += static_cast<char>('a' + (b.size() * 7 + static_cast<size_t>(request)) % 26);
  }
  return b;
}

std::string Post(const std::string & body) {
  return "POST /echo HTTP/1.1\r\nHost: x\r\nContent-Length: " +
      std::to_string(body.size()) + "\r\n\r\n" + body;
}

class Loopback : public ::testing::Test {
protected:
  loopback::Server srv;
  EchoConfig echo{};
  void StartWith(int threads) {
    srv.threads = threads;
    srv.config.handler = echo_handler;
    srv.config.handler_user = &echo;
    srv.Start();
  }
};

// Request after request on one connection, each answered before the next is
// sent: the connection is kept, and it is the only one.
TEST_F(Loopback, OneConnectionServesManyRequestsInTurn) {
  StartWith(1);
  Client c;
  ASSERT_TRUE(c.Connect(srv.port));
  for (int i = 0; i < 200; i++) {
    const std::string body = BodyFor(0, i, 100 + static_cast<size_t>(i) * 37);
    ASSERT_TRUE(c.Send(Post(body)));
    ASSERT_TRUE(c.ReadUntil([&](const std::string & s) {
      return loopback::HasResponses(s, static_cast<size_t>(i) + 1);
    })) << "request " << i;
    ASSERT_FALSE(c.closed) << "closed after request " << i;
  }
  auto rs = SplitResponses(c.got);
  ASSERT_EQ(rs.size(), 200u);
  for (int i = 0; i < 200; i++) {
    EXPECT_EQ(rs[static_cast<size_t>(i)].head.substr(0, 13), "HTTP/1.1 200 ");
    EXPECT_EQ(rs[static_cast<size_t>(i)].body, BodyFor(0, i, 100 + static_cast<size_t>(i) * 37));
  }
  EXPECT_EQ(srv.Stats().connections, 1u);
}

// A burst of requests sent at once, in one write: answered in order
// (RFC 9112 section 9.3.2), each with its own body.
TEST_F(Loopback, APipelinedBurstIsAnsweredInOrder) {
  StartWith(1);
  Client c;
  ASSERT_TRUE(c.Connect(srv.port));
  std::string all;
  for (int i = 0; i < 100; i++) {
    all += Post(BodyFor(0, i, 50 + static_cast<size_t>(i)));
  }
  std::thread sender([&] { EXPECT_TRUE(c.Send(all)); });
  ASSERT_TRUE(c.ReadUntil([](const std::string & s) {
    return loopback::HasResponses(s, 100);
  }, 30000));
  sender.join();
  auto rs = SplitResponses(c.got);
  ASSERT_EQ(rs.size(), 100u);
  for (int i = 0; i < 100; i++) {
    EXPECT_EQ(rs[static_cast<size_t>(i)].body, BodyFor(0, i, 50 + static_cast<size_t>(i)));
  }
}

// Many clients at once, spread over four of the server's threads: every
// client gets its own responses, in its own order.
TEST_F(Loopback, ManyClientsOverSeveralThreads) {
  StartWith(4);
  constexpr int kClients = 32;
  constexpr int kRequests = 20;
  std::atomic<int> good{0};
  std::vector<std::thread> clients;
  for (int k = 0; k < kClients; k++) {
    clients.emplace_back([&, k] {
      Client c;
      if (!c.Connect(srv.port)) {
        ADD_FAILURE() << "client " << k << " did not connect";
        return;
      }
      for (int i = 0; i < kRequests; i++) {
        // Two in flight at a time, so the connections pipeline too.
        std::string out = Post(BodyFor(k, i, 1000 + static_cast<size_t>(k * 31 + i)));
        if (!c.Send(out)) {
          ADD_FAILURE() << "client " << k << " could not send";
          return;
        }
        if (i > 0 && !c.ReadUntil([&](const std::string & s) {
              return loopback::HasResponses(s, static_cast<size_t>(i));
            }, 30000)) {
          ADD_FAILURE() << "client " << k << " request " << i - 1;
          return;
        }
      }
      if (!c.ReadUntil([&](const std::string & s) {
            return loopback::HasResponses(s, kRequests);
          }, 30000)) {
        ADD_FAILURE() << "client " << k << " last response";
        return;
      }
      auto rs = SplitResponses(c.got);
      bool ok = rs.size() == static_cast<size_t>(kRequests);
      for (int i = 0; ok && i < kRequests; i++) {
        ok = rs[static_cast<size_t>(i)].body ==
            BodyFor(k, i, 1000 + static_cast<size_t>(k * 31 + i));
      }
      EXPECT_TRUE(ok) << "client " << k << " got another's bytes";
      good += ok ? 1 : 0;
    });
  }
  for (auto & t : clients) {
    t.join();
  }
  EXPECT_EQ(good.load(), kClients);
  EXPECT_EQ(srv.Stats().net.accepted, static_cast<uint64_t>(kClients));
}

// A stop while every client is sending: each response a client receives is
// whole and its own (the last may be the 503 a head arriving during the
// drain gets), every connection then closes cleanly, and none is left for
// net's backstop.
TEST_F(Loopback, StopWhileEveryClientIsBusy) {
  StartWith(4);
  constexpr int kClients = 16;
  std::atomic<bool> stop_sent{false};
  std::atomic<int> started{0};
  std::vector<std::thread> clients;
  for (int k = 0; k < kClients; k++) {
    clients.emplace_back([&, k] {
      Client c;
      if (!c.Connect(srv.port)) {
        ADD_FAILURE() << "client " << k << " did not connect";
        return;
      }
      started++;
      int sent = 0;
      // One request at a time until the server closes; a send refused after
      // the close is expected.
      for (;;) {
        if (!c.Send(Post(BodyFor(k, sent, 2000)))) {
          break;
        }
        sent++;
        if (!c.ReadUntil([&](const std::string & s) {
              return loopback::HasResponses(s, static_cast<size_t>(sent));
            }, 15000)) {
          break;
        }
        if (c.closed || c.reset) {
          break;
        }
        if (stop_sent && c.got.find("Connection: close") != std::string::npos) {
          break;
        }
      }
      EXPECT_TRUE(c.ReadToEnd(15000)) << "client " << k << " was not closed";
      EXPECT_FALSE(c.reset) << "client " << k << " was reset";
      auto rs = SplitResponses(c.got);
      EXPECT_GE(rs.size(), 1u) << "client " << k;
      for (size_t i = 0; i < rs.size(); i++) {
        // A request whose head the stop found still arriving is refused,
        // 503 and close; only the last can be.
        if (i + 1 == rs.size() && rs[i].head.substr(0, 13) == "HTTP/1.1 503 ") {
          EXPECT_NE(rs[i].head.find("Connection: close"), std::string::npos);
          continue;
        }
        EXPECT_EQ(rs[i].head.substr(0, 13), "HTTP/1.1 200 ") << "client " << k;
        EXPECT_EQ(rs[i].body, BodyFor(k, static_cast<int>(i), 2000))
            << "client " << k << " response " << i;
      }
      // Nothing after the last whole response: no cut-off one.
      size_t whole = 0;
      for (auto & r : rs) {
        whole += r.head.size() + 4 + r.body.size();
      }
      EXPECT_EQ(whole, c.got.size()) << "client " << k << " got a partial response";
    });
  }
  while (started.load() < kClients) {
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }
  std::this_thread::sleep_for(std::chrono::milliseconds(200));
  auto before = std::chrono::steady_clock::now();
  ASSERT_EQ(ghsrv_server_stop(srv.server, 5000), GHSRV_OK);
  stop_sent = true;
  ASSERT_EQ(ghsrv_server_join(srv.server), GHSRV_OK);
  srv.stopped = true;
  auto took = std::chrono::steady_clock::now() - before;
  for (auto & t : clients) {
    t.join();
  }
  EXPECT_LT(took, std::chrono::milliseconds(5000))
      << "the drain ran to its deadline with every exchange short";
  EXPECT_EQ(srv.Stats().net.stopped_at_deadline, 0u);
}

} // namespace

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
