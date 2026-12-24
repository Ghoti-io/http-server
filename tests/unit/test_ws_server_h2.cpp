/**
 * @file
 *
 * The HTTP/2 carrier of the WebSocket over real sockets (RFC 8441): clear
 * text with prior knowledge and TLS with ALPN h2, each test run over both.
 * The client is the test's thread, writing frames by hand; the application
 * is a callback echo on the connection's own thread.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include "../ws_sock.h"

#include <string>
#include <vector>

namespace {

using namespace wssock;

// A server whose listener is clear text or TLS, by the link the client uses.
template <typename Link>
struct Fix;

template <>
struct Fix<PlainLink> {
  WsServer ws;
  void Start() { ws.Start(); }
};

template <>
struct Fix<TlsLink> {
  tls_loopback::ServerTls tls;
  GHSRV_ListenerConfig config;
  WsServer ws;
  Fix() {
    ghsrv_listener_config_default(&config);
    config.tls = &tls.settings;
  }
  void Start() { ws.Start(&config); }
};

template <typename Link>
class WsH2 : public ::testing::Test {};

using Links = ::testing::Types<PlainLink, TlsLink>;
TYPED_TEST_SUITE(WsH2, Links);

const uint32_t kNoError = 0;
const uint32_t kCancel = 8;

TYPED_TEST(WsH2, ATunnelEchoesAndEndsWithEndStreamAndTheConnectionIsKept) {
  Fix<TypeParam> f;
  f.Start();
  H2<TypeParam> h;
  ASSERT_TRUE(h.Start(f.ws.srv.port));
  EXPECT_TRUE(h.enable_connect) << "[check: h2-sock-setting-present]";
  EXPECT_EQ(h.OpenTunnel(1), "200") << "[check: h2-sock-200]";
  auto heads = h.wire.Of(GHTTP_H2_HEADERS, 1);
  ASSERT_FALSE(heads.empty());
  EXPECT_EQ(heads[0].flags & GHTTP_H2_FLAG_END_STREAM, 0)
      << "[check: h2-sock-200-open] the 200 ended the stream";
  ASSERT_TRUE(h.SendWs(1, wsrig::text("hello")));
  ASSERT_TRUE(h.WaitFrames(1, 1)) << "[check: h2-sock-echo] nothing came back";
  EXPECT_EQ(h.Frames(1)[0].payload, "hello");
  ASSERT_TRUE(h.SendWs(1, wsrig::binary("bin")));
  ASSERT_TRUE(h.WaitFrames(1, 2));
  EXPECT_EQ(h.Frames(1)[1].opcode, 2);
  ASSERT_TRUE(h.SendWs(1, wsrig::close_frame(1000, "bye")));
  EXPECT_TRUE(h.Pump([&] { return h.EndedByServer(1); }))
      << "[check: h2-sock-end-stream] the server did not end its half";
  auto frames = h.Frames(1);
  ASSERT_EQ(frames.size(), 3u);
  EXPECT_EQ(frames[2].opcode, 8);
  EXPECT_EQ(frames[2].code(), 1000);
  // The connection is never closed for a tunnel (RFC 8441 section 5).
  EXPECT_TRUE(h.Alive());
  EXPECT_LT(h.wire.goaway(), 0) << "[check: h2-sock-connection-kept]";
  ASSERT_TRUE(h.Send(h2rig::Data(1, "", true)));
  EXPECT_TRUE(h.Alive());
  EXPECT_EQ(h.wire.reset(1), -1) << "a tunnel both halves of which ended was reset";
  ASSERT_TRUE(f.ws.seen.WaitCloses(1));
  EXPECT_EQ(f.ws.seen.closes[0], 1000);
}

TYPED_TEST(WsH2, TheSettingIsAdvertisedOnlyWhereAHandlerIsRegistered) {
  Fix<TypeParam> f;
  f.ws.srv.websocket.upgrade = nullptr;
  f.Start();
  H2<TypeParam> h;
  ASSERT_TRUE(h.Start(f.ws.srv.port));
  EXPECT_FALSE(h.enable_connect) << "[check: h2-sock-setting-absent]";
  // A request that uses it anyway is no WebSocket: nothing reaches a hook.
  const std::string status = h.OpenTunnel(1);
  EXPECT_NE(status, "200");
  EXPECT_EQ(f.ws.seen.upgrades, 0);
}

TYPED_TEST(WsH2, ATunnelServesItsOwnOctetsAmongOthersAndAnOrdinaryStream) {
  Fix<TypeParam> f;
  f.ws.srv.on_request = [](GHSRV_Request * r) {
    GHSRV_ResponseHead head{};
    head.status = 200;
    head.declares_length = 1;
    head.content_length = 5;
    (void)ghsrv_request_respond(r, &head, 0, nullptr);
    (void)ghsrv_request_write(r, "plain", 5, 1, nullptr);
    ghsrv_request_release(r);
  };
  f.Start();
  H2<TypeParam> h;
  ASSERT_TRUE(h.Start(f.ws.srv.port));
  ASSERT_EQ(h.OpenTunnel(1), "200");
  ASSERT_EQ(h.OpenTunnel(3), "200");
  ASSERT_EQ(h.OpenTunnel(5), "200");
  h2rig::Fields get = {{":method", "GET"}, {":scheme", TypeParam::kScheme},
      {":authority", h.link.Authority(h.port)}, {":path", "/plain"}};
  ASSERT_TRUE(h.Send(h2rig::Headers(7, get)));
  ASSERT_TRUE(h.SendWs(1, wsrig::text("one")));
  ASSERT_TRUE(h.SendWs(3, wsrig::text("three")));
  ASSERT_TRUE(h.SendWs(5, wsrig::text("five")));
  ASSERT_TRUE(h.WaitFrames(1, 1));
  ASSERT_TRUE(h.WaitFrames(3, 1)) << "[check: h2-sock-tunnels-isolated]";
  ASSERT_TRUE(h.WaitFrames(5, 1));
  EXPECT_EQ(h.Frames(1)[0].payload, "one");
  EXPECT_EQ(h.Frames(3)[0].payload, "three");
  EXPECT_EQ(h.Frames(5)[0].payload, "five");
  EXPECT_TRUE(h.Pump([&] { return h.EndedByServer(7); }));
  EXPECT_EQ(h.Status(7), "200");
  EXPECT_EQ(h.Bytes(7), "plain");
  EXPECT_EQ(f.ws.seen.accepted, 3);
}

TYPED_TEST(WsH2, ThePeersEndIsWaitedForAndThenTheStreamIsResetCancel) {
  Fix<TypeParam> f;
  f.ws.srv.config.timeouts.ws_close_ms = 300;
  f.Start();
  H2<TypeParam> h;
  ASSERT_TRUE(h.Start(f.ws.srv.port));
  ASSERT_EQ(h.OpenTunnel(1), "200");
  ASSERT_TRUE(h.SendWs(1, wsrig::close_frame(1000)));
  ASSERT_TRUE(h.Pump([&] { return h.EndedByServer(1); }));
  // The client never ends its half: the wait is bounded, and it ends in a
  // reset of the stream, never of the connection (RFC 9113 section 8.1).
  EXPECT_TRUE(h.Pump([&] { return h.wire.reset(1) >= 0; }, 5000))
      << "[check: h2-sock-end-wait-reset]";
  EXPECT_EQ(h.wire.reset(1), static_cast<int64_t>(kCancel));
  EXPECT_TRUE(h.Alive());
  EXPECT_LT(h.wire.goaway(), 0);
}

TYPED_TEST(WsH2, AClientThatEndsItsHalfFirstIsA1006AndSoIsOursEnded) {
  Fix<TypeParam> f;
  f.Start();
  H2<TypeParam> h;
  ASSERT_TRUE(h.Start(f.ws.srv.port));
  ASSERT_EQ(h.OpenTunnel(1), "200");
  ASSERT_TRUE(f.ws.seen.WaitReading(1));
  ASSERT_TRUE(h.Send(h2rig::Data(1, "", true)));
  ASSERT_TRUE(f.ws.seen.WaitCloses(1)) << "[check: h2-sock-peer-end-first]";
  EXPECT_EQ(f.ws.seen.closes[0], 1006);
  EXPECT_TRUE(h.Pump([&] { return h.EndedByServer(1); }));
  EXPECT_EQ(h.wire.reset(1), -1);
  EXPECT_TRUE(h.Alive());
}

TYPED_TEST(WsH2, AGoawayFromTheClientTellsEveryTunnel1001) {
  Fix<TypeParam> f;
  f.Start();
  H2<TypeParam> h;
  ASSERT_TRUE(h.Start(f.ws.srv.port));
  ASSERT_EQ(h.OpenTunnel(1), "200");
  ASSERT_EQ(h.OpenTunnel(3), "200");
  ASSERT_TRUE(f.ws.seen.WaitReading(2));
  ASSERT_TRUE(h.Send(h2rig::Goaway(0, kNoError)));
  ASSERT_TRUE(h.WaitFrames(1, 1)) << "[check: h2-sock-goaway-1001]";
  ASSERT_TRUE(h.WaitFrames(3, 1));
  EXPECT_EQ(h.Frames(1)[0].code(), 1001);
  EXPECT_EQ(h.Frames(3)[0].code(), 1001);
  ASSERT_TRUE(h.SendWs(1, wsrig::close_frame(1001)));
  ASSERT_TRUE(h.SendWs(3, wsrig::close_frame(1001), true));
  ASSERT_TRUE(f.ws.seen.WaitCloses(2));
}

TYPED_TEST(WsH2, AStopTellsEveryTunnel1001AndTheConnectionEndsBeforeTheDeadline) {
  Fix<TypeParam> f;
  f.Start();
  H2<TypeParam> h;
  ASSERT_TRUE(h.Start(f.ws.srv.port));
  ASSERT_EQ(h.OpenTunnel(1), "200");
  ASSERT_TRUE(f.ws.seen.WaitReading(1));
  ASSERT_EQ(ghsrv_server_stop(f.ws.srv.server, 30000), GHSRV_OK);
  ASSERT_TRUE(h.WaitFrames(1, 1)) << "[check: h2-sock-stop-1001]";
  EXPECT_EQ(h.Frames(1)[0].opcode, 8);
  EXPECT_EQ(h.Frames(1)[0].code(), 1001);
  ASSERT_TRUE(h.SendWs(1, wsrig::close_frame(1001)));
  ASSERT_TRUE(h.Send(h2rig::Data(1, "", true)));
  EXPECT_TRUE(h.Pump([&] { return h.link.Closed(); }, 8000))
      << "the connection outlived its last tunnel's end";
  ASSERT_TRUE(f.ws.seen.WaitCloses(1));
  EXPECT_EQ(f.ws.seen.closes[0], 1001);
}

TYPED_TEST(WsH2, AMessageLargerThanTheWindowsGoesBothWaysAsCreditReturns) {
  Fix<TypeParam> f;
  f.Start();
  H2<TypeParam> h;
  // A stream window of 16 KiB: the echo can send no more than that
  // until the client says so.
  ASSERT_TRUE(h.Start(f.ws.srv.port, {{4, 16384}}));
  ASSERT_EQ(h.OpenTunnel(1), "200");
  std::string big((1u << 20) - 8, 'q');
  for (size_t i = 0; i < big.size(); i++) {
    big[i] = static_cast<char>('a' + (i * 7) % 26);
  }
  // The client sends within the server's windows, so it must wait for
  // credit: the server returns it as its engine takes the octets (RFC 9113
  // section 6.9).
  const std::string frame = wsrig::binary(big);
  size_t sent = 0;
  size_t consumed = 0;
  Credit credit(h.server_window);
  const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
  while (std::chrono::steady_clock::now() < deadline) {
    const size_t n = std::min<size_t>(
        std::min(credit.Avail(), frame.size() - sent), 16384);
    if (n > 0) {
      ASSERT_TRUE(h.Send(h2rig::Data(1, frame.substr(sent, n))));
      sent += n;
      credit.Spent(n);
    }
    (void)h.Pump([&] { return false; }, 20);
    credit.Take(h, 1);
    const size_t have = h.Bytes(1).size();
    if (have > consumed) {
      ASSERT_TRUE(h.Send(h2rig::WindowUpdate(1, static_cast<uint32_t>(have - consumed))));
      ASSERT_TRUE(h.Send(h2rig::WindowUpdate(0, static_cast<uint32_t>(have - consumed))));
      consumed = have;
    }
    if (sent == frame.size()) {
      auto fs = h.Frames(1);
      if (!fs.empty() && fs.back().fin) {
        break;
      }
    }
  }
  ASSERT_EQ(sent, frame.size())
      << "[check: h2-sock-credit-returned] the server stopped returning credit; its stream window "
      << h.server_window << ", credit left " << credit.stream << "/" << credit.conn;
  // The echo is cut into frames of the engine's size; the message is their sum.
  std::string back;
  for (const auto & fr : h.Frames(1)) {
    back += fr.payload;
  }
  EXPECT_EQ(back, big) << "[check: h2-sock-small-window-intact]";
}

TYPED_TEST(WsH2, AnApplicationThatDoesNotReadHoldsTheClientToTheWindowsUntilItDoes) {
  Fix<TypeParam> f;
  f.ws.seen.hold = true;
  f.Start();
  H2<TypeParam> h;
  // The client takes the echoes: with no window for them the server would, in
  // the end, stop reading it, which is not what this test is about.
  ASSERT_TRUE(h.Start(f.ws.srv.port, {{4, 1u << 24}}));
  ASSERT_TRUE(h.Send(h2rig::WindowUpdate(0, 1u << 24)));
  ASSERT_EQ(h.OpenTunnel(1), "200");
  ASSERT_TRUE(f.ws.seen.WaitAccepted(1));
  // Many small messages: the engine holds the first one for the application
  // and stops reading, so what follows waits in the stream's window.
  std::string msg;
  const size_t kMessages = 1500;
  for (size_t i = 0; i < kMessages; i++) {
    msg += wsrig::binary(std::string(1000, 'z'));
  }
  size_t sent = 0;
  Credit credit(h.server_window);
  // Sends until the windows say stop, and takes whatever credit comes back.
  for (int round = 0; round < 150; round++) {
    const size_t n = std::min<size_t>(
        std::min(credit.Avail(), msg.size() - sent), 16384);
    if (n > 0) {
      ASSERT_TRUE(h.Send(h2rig::Data(1, msg.substr(sent, n))));
      sent += n;
      credit.Spent(n);
    }
    (void)h.Pump([&] { return false; }, 25);
    credit.Take(h, 1);
  }
  EXPECT_LT(sent, msg.size())
      << "[check: h2-sock-credit-held-back] credit came back for octets nobody took; its stream window "
      << h.server_window << ", sent " << sent;
  // The application reads: what is held flows, and the message arrives.
  f.ws.seen.Resume();
  for (int round = 0; round < 800 && sent < msg.size(); round++) {
    const size_t n = std::min<size_t>(
        std::min(credit.Avail(), msg.size() - sent), 16384);
    if (n > 0) {
      ASSERT_TRUE(h.Send(h2rig::Data(1, msg.substr(sent, n))));
      sent += n;
      credit.Spent(n);
    }
    (void)h.Pump([&] { return false; }, 10);
    credit.Take(h, 1);
  }
  EXPECT_EQ(sent, msg.size());
  ASSERT_TRUE(f.ws.seen.WaitMessages(kMessages));
  EXPECT_EQ(f.ws.seen.messages.back().size(), 1000u);
}

TYPED_TEST(WsH2, ATunnelHeldByItsWindowIsEndedByTheWriteClockAndTheConnectionGoesOn) {
  Fix<TypeParam> f;
  f.ws.seen.greeting = std::string(4000, 'g');
  f.ws.srv.config.timeouts.write_stall_ms = 300;
  f.ws.srv.config.timeouts.write_rate_grace_ms = 100;
  f.ws.srv.config.timeouts.write_rate_window_ms = 300;
  f.Start();
  H2<TypeParam> h;
  // The client's stream window is 10 octets and it grants no more.
  ASSERT_TRUE(h.Start(f.ws.srv.port, {{4, 10}}));
  ASSERT_EQ(h.OpenTunnel(1), "200");
  EXPECT_TRUE(h.Pump([&] { return h.wire.reset(1) >= 0; }, 8000))
      << "[check: h2-sock-tunnel-write-clock]";
  EXPECT_TRUE(h.Alive());
  EXPECT_LT(h.wire.goaway(), 0);
  EXPECT_LE(h.Bytes(1).size(), 10u);
  ASSERT_TRUE(f.ws.seen.WaitCloses(1));
  EXPECT_EQ(f.ws.seen.closes[0], 1006);
}

TYPED_TEST(WsH2, NoRequestClockEndsAnIdleTunnelAndTheConnectionIdlesNotWhileItIsOpen) {
  Fix<TypeParam> f;
  f.ws.srv.config.timeouts.body_stall_ms = 200;
  f.ws.srv.config.timeouts.h2_idle_ms = 200;
  f.ws.srv.config.timeouts.h2_header_block_ms = 200;
  f.Start();
  H2<TypeParam> h;
  ASSERT_TRUE(h.Start(f.ws.srv.port));
  ASSERT_EQ(h.OpenTunnel(1), "200");
  (void)h.Pump([&] { return false; }, 1200);
  EXPECT_EQ(h.wire.reset(1), -1) << "[check: h2-sock-tunnel-no-body-clock]";
  EXPECT_LT(h.wire.goaway(), 0) << "[check: h2-sock-tunnel-idle-timer]";
  ASSERT_TRUE(h.SendWs(1, wsrig::text("still here")));
  ASSERT_TRUE(h.WaitFrames(1, 1));
  EXPECT_EQ(h.Frames(1)[0].payload, "still here");
}

TYPED_TEST(WsH2, AnUpgradeThatTheBudgetPressedBeforeTheAnswerIsRefused503AndAnOpenTunnelGoesOn) {
  Fix<TypeParam> f;
  f.ws.srv.config.net_limits.budget_bytes = 8u << 20;
  GNIO_Budget * budget = nullptr;
  f.ws.seen.before_accept = [&] {
    // The second upgrade presses the budget between the hook and its answer.
    if (f.ws.seen.upgrades >= 2) {
      (void)gnio_budget_set_pressure(budget, 1);
    }
  };
  f.Start();
  budget = gnio_server_budget(ghsrv_server_net(f.ws.srv.server));
  H2<TypeParam> h;
  ASSERT_TRUE(h.Start(f.ws.srv.port));
  ASSERT_EQ(h.OpenTunnel(1), "200");
  ASSERT_TRUE(f.ws.seen.WaitReading(1));
  EXPECT_EQ(h.OpenTunnel(3), "503") << "[check: h2-sock-upgrade-pressed]";
  EXPECT_TRUE(f.ws.seen.WaitRefused(1));
  // The WebSocket that was open is not touched (D17).
  ASSERT_TRUE(h.SendWs(1, wsrig::text("open")));
  ASSERT_TRUE(h.WaitFrames(1, 1));
  EXPECT_EQ(h.Frames(1)[0].payload, "open");
  ASSERT_EQ(gnio_budget_set_pressure(budget, GNIO_BUDGET_PRESSURE_DEFAULT), GNIO_OK);
}

TYPED_TEST(WsH2, TheHundredAndFirstTunnelIsRefusedAndTheOnesOpenGoOn) {
  Fix<TypeParam> f;
  f.Start();
  H2<TypeParam> h;
  ASSERT_TRUE(h.Start(f.ws.srv.port));
  GHSRV_Limits limits;
  ghsrv_limits_default(&limits);
  const uint32_t most = static_cast<uint32_t>(limits.h2_max_dispatched_streams);
  // What the client is told to hold itself to.
  EXPECT_EQ(h.max_streams, most) << "[check: h2-sock-streams-advertised]";
  for (uint32_t i = 0; i < most; i++) {
    ASSERT_TRUE(h.Send(h2rig::Headers(1 + 2 * i, h.ConnectFields(), false)));
  }
  const uint32_t over = 1 + 2 * most;
  ASSERT_TRUE(h.Send(h2rig::Headers(over, h.ConnectFields(), false)));
  // Waited for apart: Pump() looks again only when octets arrive, and the last
  // tunnel may be accepted after the last of them.
  ASSERT_TRUE(h.Pump([&] { return h.wire.reset(over) >= 0; }))
      << "[check: h2-sock-tunnel-limit]";
  ASSERT_TRUE(f.ws.seen.WaitAccepted(static_cast<int>(most)));
  EXPECT_EQ(h.wire.reset(over), static_cast<int64_t>(GHTTP_H2_REFUSED_STREAM));
  // One of the open ones still carries its traffic.
  ASSERT_TRUE(h.SendWs(1, wsrig::text("first")));
  ASSERT_TRUE(h.WaitFrames(1, 1));
  EXPECT_EQ(h.Frames(1)[0].payload, "first");
}

} // namespace

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
