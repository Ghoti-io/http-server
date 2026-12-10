/**
 * @file
 *
 * The memory budget's pressure, over loopback: while the budget holds at
 * least its pressure share of its limit, a listener refuses new connections
 * and counts them, a new request head is answered 503 with `Connection:
 * close` (RFC 9110 section 15.6.4) and never handed to the handler, and an
 * exchange already under way finishes, because finishing it is what frees
 * the memory.
 *
 * A budget of 4 MiB pressed at one thousandth (about 4 KiB) is pressed by
 * the first connection's own buffers and not by an empty server; each test
 * checks both before it relies on them.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "counting_allocator.h"
#include "loopback.h"

#include "../../examples/echo.h"

#include <chrono>
#include <string>
#include <thread>

namespace {

using loopback::Client;

GNIO_Budget * BudgetOf(loopback::Server & srv) {
  return gnio_server_budget(ghsrv_server_net(srv.server));
}

// Waits for the server's count of open connections to reach @p n.
bool OpenConnections(loopback::Server & srv, uint64_t n) {
  for (int i = 0; i < 2000; i++) {
    if (srv.Stats().connections == n) {
      return true;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(2));
  }
  return false;
}

class Budget : public ::testing::Test {
protected:
  loopback::Server srv;
  EchoConfig echo{};
  // Starts the echo server with a 4 MiB budget pressed at @p permille,
  // given in its configuration.
  void StartPressedAt(uint64_t permille) {
    srv.config.net_limits.budget_bytes = 4u << 20;
    srv.config.net_limits.budget_pressure_permille = permille;
    srv.config.handler = echo_handler;
    srv.config.handler_user = &echo;
    srv.Start();
    // The limits given in the server's configuration are net's.
    EXPECT_EQ(gnio_budget_limit(BudgetOf(srv)), 4u << 20)
        << "[check: net-limits-passed-through] the budget's limit is not "
           "the one configured";
    EXPECT_EQ(gnio_budget_pressure(BudgetOf(srv)), permille);
    ASSERT_FALSE(gnio_budget_pressed(BudgetOf(srv)))
        << "an empty server already holds " << gnio_budget_in_use(BudgetOf(srv))
        << " bytes; the test's premise is gone";
  }
};

// A head that arrives while the budget is pressed: 503 and close, and the
// handler never sees it. Not a failed allocation: the budget refused none.
TEST_F(Budget, PressedServerAnswers503WithConnectionClose) {
  StartPressedAt(1);
  Client c;
  ASSERT_TRUE(c.Connect(srv.port));
  ASSERT_TRUE(OpenConnections(srv, 1));
  ASSERT_TRUE(gnio_budget_pressed(BudgetOf(srv)));
  const size_t refused = gnio_budget_refused(BudgetOf(srv));
  ASSERT_TRUE(c.Send("POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\n\r\nhi"));
  ASSERT_TRUE(c.ReadToEnd(5000)) << "the connection was kept: " << c.got;
  EXPECT_EQ(c.got.substr(0, 13), "HTTP/1.1 503 ");
  EXPECT_NE(c.got.find("\r\nConnection: close\r\n"), std::string::npos);
  EXPECT_EQ(c.got.find("hi"), std::string::npos) << "the request was served";
  EXPECT_FALSE(c.reset) << "the 503 was cut off by a reset";
  EXPECT_EQ(gnio_budget_refused(BudgetOf(srv)), refused)
      << "an allocation failed: this was the out-of-memory 503, not pressure";
}

// A connection that arrives while the budget is pressed is refused by the
// listener and counted; once the pressure is gone the next is served.
TEST_F(Budget, PressedServerRefusesAccepts) {
  StartPressedAt(1);
  Client a;
  ASSERT_TRUE(a.Connect(srv.port));
  ASSERT_TRUE(OpenConnections(srv, 1));
  ASSERT_TRUE(gnio_budget_pressed(BudgetOf(srv)));
  const uint64_t before = srv.Stats().net.refused_pressure;
  Client b;
  // The kernel completes the handshake and the listener resets the
  // connection, which can reach the client before its connect returns.
  if (b.Connect(srv.port)) {
    (void)b.Send("GET / HTTP/1.1\r\nHost: x\r\n\r\n"); // may meet the reset
    ASSERT_TRUE(b.ReadToEnd(5000));
    EXPECT_EQ(b.got, "") << "a refused connection was answered";
  }
  for (int i = 0; i < 2000 && srv.Stats().net.refused_pressure == before; i++) {
    std::this_thread::sleep_for(std::chrono::milliseconds(2));
  }
  EXPECT_EQ(srv.Stats().net.refused_pressure, before + 1);
  EXPECT_EQ(srv.Stats().connections, 1u);

  // The same server with the pressure share at the whole budget: the next
  // connection is served, so it was the pressure that refused.
  ASSERT_EQ(gnio_budget_set_pressure(BudgetOf(srv), 1000), GNIO_OK);
  ASSERT_FALSE(gnio_budget_pressed(BudgetOf(srv)));
  Client c;
  ASSERT_TRUE(c.Connect(srv.port));
  ASSERT_TRUE(c.Send("POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\n\r\nok"));
  ASSERT_TRUE(c.ReadUntil([](const std::string & s) {
    return loopback::HasResponses(s, 1);
  }));
  EXPECT_EQ(c.got.substr(0, 13), "HTTP/1.1 200 ");
}

// An upload under way when the budget becomes pressed finishes, its echo
// whole; the next request on that connection is refused, 503 and close.
// What is still to come when the echo begins is within the drain bound, so
// the response keeps the connection (a larger remainder makes the response
// say close, in case the handler never reads it).
TEST_F(Budget, AnUploadUnderWayFinishesWhilePressed) {
  StartPressedAt(1000);
  GNIO_Budget * budget = BudgetOf(srv);
  GHSRV_Limits limits;
  ghsrv_limits_default(&limits);
  const std::string body(1000 + limits.h1_max_drain_bytes / 2, 'u');
  Client c;
  ASSERT_TRUE(c.Connect(srv.port));
  ASSERT_TRUE(c.Send("POST / HTTP/1.1\r\nHost: x\r\nContent-Length: " +
      std::to_string(body.size()) + "\r\n\r\n" + body.substr(0, 1000)));
  // The echo has begun: the head is dispatched and the first bytes read.
  ASSERT_TRUE(c.ReadUntil([](const std::string & s) {
    return s.find("\r\n\r\n") != std::string::npos;
  }));
  ASSERT_EQ(gnio_budget_set_pressure(budget, 1), GNIO_OK);
  ASSERT_TRUE(gnio_budget_pressed(budget));
  std::thread sender([&] { EXPECT_TRUE(c.Send(body.substr(1000))); });
  ASSERT_TRUE(c.ReadUntil([](const std::string & s) {
    return loopback::HasResponses(s, 1);
  }, 30000));
  sender.join();
  auto rs = loopback::SplitResponses(c.got);
  ASSERT_EQ(rs.size(), 1u);
  EXPECT_EQ(rs[0].head.substr(0, 13), "HTTP/1.1 200 ");
  EXPECT_EQ(rs[0].body, body) << "the upload under way was cut short";
  EXPECT_EQ(rs[0].head.find("Connection: close"), std::string::npos);

  const size_t got = c.got.size();
  ASSERT_TRUE(c.Send("GET / HTTP/1.1\r\nHost: x\r\n\r\n"));
  ASSERT_TRUE(c.ReadToEnd(5000));
  EXPECT_EQ(c.got.substr(got, 13), "HTTP/1.1 503 ");
  EXPECT_NE(c.got.find("\r\nConnection: close\r\n", got), std::string::npos);
  ASSERT_EQ(gnio_budget_set_pressure(budget, GNIO_BUDGET_PRESSURE_DEFAULT),
      GNIO_OK);
}

// Every allocation of one connection's life refused in turn, through the
// allocator the server's budget forwards to: `net`'s buffers, the accept,
// the driver, the session, the request and the handler's calls. Whatever was
// refused, no response is 500, a 503 says close, the server is destroyed
// (nothing is left held), and every allocation is freed. The sweep runs
// until a refusal is never reached, so it covers the whole exchange.
TEST_F(Budget, EveryAllocationOfAConnectionRefusedInTurn) {
  bool complete = false;
  int busy = 0;
  long n = 0;
  for (; n < 400 && !complete; n++) {
    counting_allocator::Counting counting;
    {
      loopback::Server one;
      EchoConfig e{};
      one.config.allocator = &counting.allocator;
      one.config.handler = echo_handler;
      one.config.handler_user = &e;
      one.Start();
      counting.fail_at = static_cast<long>(counting.allocations.load()) + n;
      Client c;
      // A connection `net` refuses for want of memory is reset, which can
      // reach the client before its connect returns.
      if (c.Connect(one.port)) {
        (void)c.Send("POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\n\r\nhi");
        (void)c.ReadUntil([](const std::string & s) {
          return loopback::HasResponses(s, 1);
        }, 5000);
      }
      EXPECT_EQ(c.got.find(" 500 "), std::string::npos)
          << "refusing allocation " << n << ":\n" << c.got;
      if (c.got.find(" 503 ") != std::string::npos) {
        busy++;
        EXPECT_NE(c.got.find("Connection: close\r\n"), std::string::npos) << n;
      }
      complete = counting.fail_at.load() >= 0;
      if (complete) {
        EXPECT_EQ(c.got.substr(0, 13), "HTTP/1.1 200 ") << "nothing refused";
      }
      counting.fail_at = -1;
      c.Close();
      // The server's destructor stops it and requires the destroy to succeed.
    }
    EXPECT_EQ(counting.allocations.load(), counting.frees.load())
        << "refusing allocation " << n;
  }
  EXPECT_TRUE(complete) << "stopped at " << n;
  EXPECT_GE(busy, 1);
}

} // namespace

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
