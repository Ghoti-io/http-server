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
#include "h2_rig.h"
#include "loopback.h"

#include "../../examples/echo.h"
#include "tls_loopback.h"

#include <chrono>
#include <cstdio>
#include <string>
#include <thread>
#include <vector>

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

// ---- HTTP/2 under pressure, over the real budget -----------------------------

// Reads frames from @p c into @p wire until @p done holds.
template <typename Done>
bool UntilWire(Client & c, h2rig::Reader & wire, size_t * taken, Done done,
    int ms = 10000) {
  return c.ReadUntil([&](const std::string & s) {
    wire.Add(s.substr(*taken));
    *taken = s.size();
    return done();
  }, ms);
}

// A stream opened while the budget is pressed is refused on its stream with
// REFUSED_STREAM, which says it may be sent again (RFC 9113 section 8.7); the
// handler never sees it, the connection stays, and the budget refused no
// allocation. With the pressure gone the next stream is served.
TEST_F(Budget, PressedServerRefusesAnHttp2StreamAndKeepsTheConnection) {
  StartPressedAt(1);
  Client c;
  ASSERT_TRUE(c.Connect(srv.port));
  ASSERT_TRUE(OpenConnections(srv, 1));
  ASSERT_TRUE(gnio_budget_pressed(BudgetOf(srv)));
  const size_t refused = gnio_budget_refused(BudgetOf(srv));
  h2rig::Reader wire;
  size_t taken = 0;
  ASSERT_TRUE(c.Send(h2rig::Preface() + h2rig::SettingsAck() +
      h2rig::Headers(1, h2rig::Get())));
  ASSERT_TRUE(UntilWire(c, wire, &taken,
      [&] { return wire.reset(1) >= 0; }))
      << "the stream was not refused [check: h2-pressure-refused-stream]";
  EXPECT_EQ(wire.reset(1), GHTTP_H2_REFUSED_STREAM);
  EXPECT_TRUE(wire.Sections(1).empty()) << "the handler answered it";
  EXPECT_LT(wire.goaway(), 0) << "the connection was ended";
  EXPECT_EQ(gnio_budget_refused(BudgetOf(srv)), refused)
      << "an allocation failed: this was not pressure";
  ASSERT_EQ(gnio_budget_set_pressure(BudgetOf(srv), 1000), GNIO_OK);
  ASSERT_TRUE(c.Send(h2rig::Headers(3, h2rig::Get())));
  ASSERT_TRUE(UntilWire(c, wire, &taken,
      [&] { return !wire.Sections(3).empty(); }));
  EXPECT_EQ(wire.Sections(3)[0][0].second, "200");
}

// An upload under way when the budget becomes pressed finishes whole, and a
// stream opened beside it is refused without disturbing it: its place among
// the handlers is not taken.
TEST_F(Budget, AnHttp2UploadUnderWayFinishesWhileASiblingIsRefused) {
  StartPressedAt(1000);
  GNIO_Budget * budget = BudgetOf(srv);
  Client c;
  ASSERT_TRUE(c.Connect(srv.port));
  h2rig::Reader wire;
  size_t taken = 0;
  const std::string first(1000, 'u');
  const std::string rest(5000, 'v');
  ASSERT_TRUE(c.Send(h2rig::Preface() + h2rig::SettingsAck() +
      h2rig::Headers(1, h2rig::Post({{"content-length", "6000"}}), false) +
      h2rig::Data(1, first)));
  ASSERT_TRUE(UntilWire(c, wire, &taken,
      [&] { return !wire.Sections(1).empty(); }));
  ASSERT_EQ(gnio_budget_set_pressure(budget, 1), GNIO_OK);
  ASSERT_TRUE(gnio_budget_pressed(budget));
  ASSERT_TRUE(c.Send(h2rig::Headers(3, h2rig::Get())));
  ASSERT_TRUE(UntilWire(c, wire, &taken,
      [&] { return wire.reset(3) >= 0; }))
      << "the sibling was not refused [check: h2-pressure-sibling-refused]";
  EXPECT_EQ(wire.reset(3), GHTTP_H2_REFUSED_STREAM);
  EXPECT_EQ(wire.reset(1), -1) << "the upload under way was reset";
  ASSERT_TRUE(c.Send(h2rig::DataFrames(1, rest, true)));
  size_t content = 0;
  bool ended = false;
  ASSERT_TRUE(UntilWire(c, wire, &taken, [&] {
    content = 0;
    for (const h2rig::Frame & f : wire.Of(GHTTP_H2_DATA, 1)) {
      content += f.payload.size();
      ended = (f.flags & GHTTP_H2_FLAG_END_STREAM) != 0;
    }
    return ended;
  }, 30000));
  EXPECT_EQ(content, first.size() + rest.size());
  EXPECT_LT(wire.goaway(), 0);
  ASSERT_EQ(gnio_budget_set_pressure(budget, GNIO_BUDGET_PRESSURE_DEFAULT),
      GNIO_OK);
}

// Request content nobody reads is held to the connection's bound against a
// real budget: a client keeping to its windows can send 5 MiB (the 4 MiB
// past which credit is held back and the connection window behind it) and one
// octet more is a flow-control error.
TEST(BudgetBounds, UnreadHttp2ContentIsHeldToTheConnectionsBound) {
  loopback::Server srv;
  srv.config.net_limits.budget_bytes = 64u << 20;
  srv.on_request = [&](GHSRV_Request * r) { srv.inbox.Put(r); };
  srv.Start();
  GNIO_Budget * budget = gnio_server_budget(ghsrv_server_net(srv.server));
  Client c;
  ASSERT_TRUE(c.Connect(srv.port));
  h2rig::Reader wire;
  size_t taken = 0;
  ASSERT_TRUE(c.Send(h2rig::Preface() + h2rig::SettingsAck()));
  // The windows the server has given: the connection's is 65,535 until its
  // WINDOW_UPDATE, and a stream's the 256 KiB of its SETTINGS.
  ASSERT_TRUE(UntilWire(c, wire, &taken, [&] {
    return !wire.Of(GHTTP_H2_WINDOW_UPDATE, 0).empty();
  }));
  auto credit = [&] {
    int64_t total = 65535;
    for (const h2rig::Frame & f : wire.Of(GHTTP_H2_WINDOW_UPDATE, 0)) {
      total += h2rig::Read32(f.payload, 0);
    }
    return total;
  };
  const size_t stream_window = 256 << 10;
  int64_t sent = 0;
  uint32_t id = 1;
  size_t on_stream = stream_window; // forces the first stream open
  const std::string piece(16384, 'x');
  for (;;) {
    if (on_stream >= stream_window) {
      id += id == 1 && sent == 0 ? 0 : 2;
      ASSERT_TRUE(c.Send(h2rig::Headers(id, h2rig::Post(), false)));
      on_stream = 0;
    }
    (void)UntilWire(c, wire, &taken, [] { return false; }, 20);
    if (credit() - sent < static_cast<int64_t>(piece.size())) {
      // Nothing more is coming, or it is late.
      (void)UntilWire(c, wire, &taken, [&] {
        return credit() - sent >= static_cast<int64_t>(piece.size());
      }, 500);
      if (credit() - sent < static_cast<int64_t>(piece.size())) {
        break;
      }
    }
    ASSERT_TRUE(c.Send(h2rig::Data(id, piece)));
    sent += static_cast<int64_t>(piece.size());
    on_stream += piece.size();
    ASSERT_LT(sent, int64_t{8} << 20)
        << "credit is never held back [check: h2-unread-bound-held]";
  }
  EXPECT_LT(wire.goaway(), 0) << "what the windows allowed was sent";
  // Four MiB unread is where credit is held back, and the window of 1 MiB
  // behind it is what a client may still send (less one frame it could not).
  EXPECT_GE(sent, int64_t{4} << 20);
  EXPECT_LE(sent, (int64_t{5} << 20) + 65535);
  EXPECT_LT(gnio_budget_peak(budget), 8u << 20);
  // One octet past what is left is the client's error.
  const int64_t left = credit() - sent;
  ASSERT_GE(left, 0);
  ASSERT_TRUE(c.Send(h2rig::Headers(id + 2, h2rig::Post(), false) +
      h2rig::DataFrames(id + 2, std::string(static_cast<size_t>(left) + 1, 'x'))));
  EXPECT_TRUE(UntilWire(c, wire, &taken, [&] { return wire.goaway() >= 0; }));
  EXPECT_EQ(wire.goaway(), GHTTP_H2_FLOW_CONTROL_ERROR);
  while (GHSRV_Request * r = srv.inbox.Take(200)) {
    ghsrv_request_release(r);
  }
}

// A response that is whole: one that declares its length, read to its
// end, or a chunked one, read to its last chunk.
bool ResponseDone(const std::string & s) {
  size_t head_end = s.find("\r\n\r\n");
  if (head_end == std::string::npos) {
    return false;
  }
  if (s.find("Transfer-Encoding: chunked\r\n") < head_end) {
    return s.find("\r\n0\r\n", head_end) != std::string::npos &&
        s.size() >= 4 && s.compare(s.size() - 4, 4, "\r\n\r\n") == 0;
  }
  return loopback::HasResponses(s, 1);
}

// One shape of exchange for the loopback sweep: the bytes sent before and
// after an optional stop, and the drain that stop is given.
struct Shape {
  const char * name;
  std::string first;
  std::string rest;
  bool stop_between = false;
  bool proxied = false; ///< Over a listener that lists the client as a proxy.
};

std::vector<Shape> Shapes() {
  std::string fields = "GET /" + std::string(4000, 'p') + " HTTP/1.1\r\nHost: x\r\n";
  for (int i = 0; i < 60; i++) {
    fields += "X-Field-" + std::to_string(i) + ": " + std::string(40, 'v') + "\r\n";
  }
  fields += "\r\n";
  std::string big(40000, 'b');
  return {
      {"upload", "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\n\r\nhi", ""},
      {"chunked content with trailers",
          "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n"
          "5\r\nhello\r\n3\r\nabc\r\n0\r\nX-Sum: 8\r\n\r\n",
          ""},
      {"content that grows the buffers",
          "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: " +
              std::to_string(big.size()) + "\r\n\r\n" + big,
          ""},
      {"a long target and many fields", fields, ""},
      {"Expect: 100-continue",
          "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\n"
          "Expect: 100-continue\r\n\r\n",
          "hi"},
      {"HEAD", "HEAD / HTTP/1.1\r\nHost: x\r\n\r\n", ""},
      {"a stop with a drain in the middle of an upload",
          "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\n\r\nab", "cd",
          true},
      {"a request a listed proxy forwarded",
          "GET / HTTP/1.1\r\nHost: x\r\n"
          "Forwarded: for=1.1.1.1, for=\"192.0.2.9:44\";proto=http;host=b\r\n"
          "\r\n",
          "", false, true},
  };
}

// The listener a proxied shape is sent to.
struct ProxiedListener {
  GNIO_AddressPrefix proxy{};
  GHSRV_ListenerConfig config;
  ProxiedListener() {
    EXPECT_EQ(gcu_socket_address_parse(&proxy.address, "127.0.0.0", 0),
        GCU_SOCKET_OK);
    proxy.bits = 8;
    ghsrv_listener_config_default(&config);
    config.trust.proxies = &proxy;
    config.trust.proxy_count = 1;
    config.trust.syntax = GHSRV_FORWARDED_FORWARDED;
  }
};

// How one arm of a sweep ended.
struct Tally {
  int refused_connect = 0; // reset before connect returned; the server saw it
  int answered = 0;        // a whole response
  int closed = 0;          // closed or reset with no whole response
  int answered_503 = 0;
};

// Runs one arm: connects, sends the shape, and requires that the arm ends
// in a connect the server saw and ended, a whole response, or a close; a
// connection left open and silent is a failure.
//
// A connect can fail at the client because the reset that ends the
// connection arrives before connect returns. That happens when `net`
// refuses the connection for memory or pressure (counted in
// `refused_memory` or `refused_pressure`), and also when `net` accepts it
// and the connection is then ended at once because nothing more could be
// allocated for it (counted in `accepted`, and then no longer open). Either
// way the server saw the connection and ended it.
void Arm(loopback::Server & one, const Shape & shape, long n, Tally & tally,
    bool * silent) {
  Client c;
  *silent = false;
  if (!c.Connect(one.port)) {
    GHSRV_ServerStats st = one.Stats();
    for (int i = 0; i < 1000 && st.net.connections != 0; i++) {
      std::this_thread::sleep_for(std::chrono::milliseconds(2));
      st = one.Stats();
    }
    EXPECT_GE(st.net.refused_memory + st.net.refused_pressure +
                  st.net.accepted,
        1u)
        << "[check: sweep-refused-connect-counted] refusing allocation " << n
        << ": the connect failed and net saw no connection";
    EXPECT_EQ(st.net.connections, 0u)
        << "refusing allocation " << n
        << ": the connect failed but the connection is still open";
    tally.refused_connect++;
    return;
  }
  (void)c.Send(shape.first);
  if (shape.stop_between) {
    // Stopped once the connection is running and its head has had time to
    // be read, so that the stop finds an exchange under way; a stop before
    // the accept would refuse the connection instead. An arm whose
    // refusal ended the connection first is let be.
    for (int i = 0; i < 500 && one.Stats().connections == 0 && !c.closed;
         i++) {
      std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    EXPECT_EQ(ghsrv_server_stop(one.server, 5000), GHSRV_OK);
  }
  if (!shape.rest.empty()) {
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
    (void)c.Send(shape.rest);
  }
  bool done = c.ReadUntil(ResponseDone, 5000);
  if (!done && !c.closed && !c.reset) {
    // Neither whole nor ended yet: it must end soon after.
    (void)c.ReadToEnd(2000);
  }
  EXPECT_FALSE(c.got.find(" 500 ") != std::string::npos)
      << "refusing allocation " << n << ":\n" << c.got;
  if (c.got.find(" 503 ") != std::string::npos) {
    tally.answered_503++;
    EXPECT_NE(c.got.find("Connection: close\r\n"), std::string::npos) << n;
  }
  if (ResponseDone(c.got)) {
    tally.answered++;
  } else if (c.closed || c.reset) {
    tally.closed++;
  } else {
    *silent = true;
  }
}

// Every allocation of one connection's life refused in turn, for each shape
// of exchange, through the allocator the server's budget forwards to:
// `net`'s buffers, the accept, the driver, the session, the request and the
// handler's calls. Each arm ends in a connect reset before it returned by a
// server that saw it, a whole response, or a close; no response is 500, a
// 503 says close, the server is destroyed (nothing is left held), and every
// allocation is freed. Each shape's sweep runs until a refusal is never
// reached, so it covers the whole exchange. The sweep stops at the first
// arm left silent: that arm is the failure, and each further one would
// wait out its own bound.
TEST_F(Budget, EveryAllocationOfAConnectionRefusedInTurn) {
  for (const Shape & shape : Shapes()) {
    SCOPED_TRACE(shape.name);
    bool complete = false;
    bool left_silent = false;
    Tally tally;
    long n = 0;
    for (; n < 1000 && !complete && !left_silent; n++) {
      counting_allocator::Counting counting;
      {
        loopback::Server one;
        EchoConfig e{};
        one.config.allocator = &counting.allocator;
        one.config.handler = echo_handler;
        one.config.handler_user = &e;
        ProxiedListener proxied;
        one.Start(shape.proxied ? &proxied.config : nullptr);
        counting.fail_at = static_cast<long>(counting.allocations.load()) + n;
        bool silent = false;
        Arm(one, shape, n, tally, &silent);
        EXPECT_FALSE(silent)
            << "[check: sweep-arm-silent] refusing allocation " << n
            << ": the connection was left open, with no response and no close";
        left_silent = silent;
        complete = counting.fail_at.load() >= 0;
        counting.fail_at = -1;
        // The server's destructor stops it and requires the destroy to
        // succeed.
      }
      EXPECT_EQ(counting.allocations.load(), counting.frees.load())
          << "refusing allocation " << n;
    }
    if (left_silent) {
      return;
    }
    EXPECT_TRUE(complete) << "stopped at " << n;
    EXPECT_GE(tally.answered, 1);
    fprintf(stderr,
        "sweep %s: %ld arms; %d answered (%d with a 503), %d closed, "
        "%d connects reset\n",
        shape.name, n, tally.answered, tally.answered_503, tally.closed,
        tally.refused_connect);
  }
}

// Every allocation refused from the Nth on, for each N, as when memory has
// run out: the same outcomes are required. Arm 0, every allocation from the
// server's first after it is listening refused, is the one where nothing at
// all can be allocated for the connection, not even its accept: `net` then
// accepts it with no allocation and resets it, counting it in
// `refused_memory` first. The client must see that reset (or a close)
// within the bound, which is `net`'s accept back-off ceiling (1 s) away at
// most, plus slack; a connection left waiting in the backlog is a failure.
TEST_F(Budget, EveryAllocationRefusedFromOneOnward) {
  const Shape shape = Shapes()[0];
  constexpr long kResetBoundMs = 3000;
  Tally tally;
  long n = 0;
  bool complete = false;
  for (; n < 1000 && !complete; n++) {
    counting_allocator::Counting counting;
    loopback::Server one;
    EchoConfig e{};
    one.config.allocator = &counting.allocator;
    one.config.handler = echo_handler;
    one.config.handler_user = &e;
    one.Start();
    counting.sticky = true;
    counting.fail_at = static_cast<long>(counting.allocations.load()) + n;
    bool silent = false;
    const int closed_before = tally.closed + tally.refused_connect;
    const auto began = std::chrono::steady_clock::now();
    Arm(one, shape, n, tally, &silent);
    const long took = static_cast<long>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - began).count());
    EXPECT_FALSE(silent)
        << "[check: sticky-sweep-arm-silent] refusing allocations from " << n
        << " on: the connection was left open, with no response and no "
           "close";
    if (n == 0) {
      const GHSRV_ServerStats st = one.Stats();
      EXPECT_EQ(tally.closed + tally.refused_connect, closed_before + 1)
          << "[check: sticky-oom-arm-zero-reset] with nothing allocatable the "
             "connection was not reset or closed (silent " << silent << ")";
      EXPECT_LT(took, kResetBoundMs)
          << "[check: sticky-oom-reset-in-bound] the reset took " << took
          << " ms";
      EXPECT_GE(st.net.refused_memory, 1u)
          << "[check: sticky-oom-reset-counted] net counted no refusal for "
             "memory";
      EXPECT_EQ(st.net.accepted, 0u);
    }
    if (silent) {
      // That arm is the failure, and each further one would wait out its
      // own bound.
      counting.sticky = false;
      counting.fail_at = -1;
      return;
    }
    complete = counting.fail_at.load() >= 0 &&
        static_cast<long>(counting.allocations.load()) < counting.fail_at.load();
    counting.sticky = false;
    counting.fail_at = -1;
  }
  EXPECT_TRUE(complete) << "stopped at " << n;
  fprintf(stderr,
      "sweep refused from one onward: %ld arms; %d answered (%d with a 503), "
      "%d closed, %d connects reset\n",
      n, tally.answered, tally.answered_503, tally.closed, tally.refused_connect);
}

// Every allocation of a TLS connection's life refused in turn: the context's
// handshake, the TLS record, the certificate's session and request. Each arm
// ends in a whole response or a closed connection, never in silence, and
// leaves nothing allocated once the server is destroyed.
TEST_F(Budget, EveryAllocationOfATlsConnectionRefusedInTurn) {
  bool complete = false;
  int answered = 0;
  int ended = 0;
  long n = 0;
  for (; n < 1000 && !complete; n++) {
    counting_allocator::Counting counting;
    {
      tls_loopback::ServerTls tls;
      GHSRV_ListenerConfig config;
      ghsrv_listener_config_default(&config);
      config.tls = &tls.settings;
      config.hsts.enabled = true;
      loopback::Server one;
      EchoConfig e{};
      one.config.allocator = &counting.allocator;
      one.config.handler = echo_handler;
      one.config.handler_user = &e;
      one.Start(&config);
      counting.fail_at = static_cast<long>(counting.allocations.load()) + n;
      tls_loopback::Client c;
      const std::string get = "POST / HTTP/1.1\r\nHost: toy.test:" +
          std::to_string(one.port) + "\r\nContent-Length: 2\r\n\r\nhi";
      bool done = false;
      if (c.Connect(one.port) && c.Send(get)) {
        done = c.Until(
            [&] { return ResponseDone(c.got); }, 5000);
      }
      if (done) {
        answered++;
        EXPECT_EQ(c.got.find(" 500 "), std::string::npos) << n;
      } else {
        const bool closed = c.eof || c.failure != GTLS_OK || c.ReadToEnd(3000);
        EXPECT_TRUE(closed)
            << "[check: tls-sweep-arm-silent] refusing allocation " << n;
        if (!closed) {
          n = 1000;
        }
        ended++;
      }
      complete = counting.fail_at.load() >= 0;
      counting.fail_at = -1;
      c.sock.Close();
    }
    EXPECT_EQ(counting.allocations.load(), counting.frees.load())
        << "refusing allocation " << n;
  }
  EXPECT_TRUE(complete) << "stopped at " << n;
  EXPECT_GE(answered, 1);
  fprintf(stderr, "sweep TLS: %ld arms; %d answered, %d closed\n", n, answered,
      ended);
}

} // namespace

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
