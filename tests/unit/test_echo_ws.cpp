/**
 * @file
 *
 * The WebSocket routes of the echo example (examples/echo_ws.h) over real
 * sockets: what each route does, on HTTP/1.1 and over an HTTP/2 tunnel.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include "../../examples/echo_ws.h"
#include "../ws_sock.h"

#include <string>
#include <vector>

namespace {

using namespace wssock;

struct EchoWs {
  EchoWsConfig config{};
  loopback::Server srv;

  explicit EchoWs(const char * origin = nullptr) {
    config.allowed_origin = origin;
    srv.websocket.upgrade = echo_ws_upgrade;
    srv.websocket.origin_allowed = echo_ws_origin;
    srv.websocket.user = &config;
    config.server = nullptr;
    srv.Start();
    config.server = srv.server;
  }
  ~EchoWs() {
    srv.StopAndJoin();
    while (gcu_atomic_size_load(echo_ws_running()) > 0) {
      std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
  }
};

// Opens a WebSocket on @p path; the head of the answer is in c.got.
bool Open(EchoWs & e, Client & c, const std::string & path,
    const std::string & extra = "") {
  return c.Connect(e.srv.port) &&
      c.Send(Handshake(extra, "example.com", path)) && c.ReadUntil(HeadIn);
}

std::vector<wsrig::Frame> Frames(Client & c, size_t n) {
  return FramesAfterHead(c, n);
}

TEST(EchoWs, EchoSendsEveryMessageBackAsTheSameType) {
  EchoWs e;
  Client c;
  ASSERT_TRUE(Open(e, c, "/ws/echo"));
  EXPECT_EQ(StatusLine(c.got), "HTTP/1.1 101 Switching Protocols");
  ASSERT_TRUE(c.Send(wsrig::text("hello") + wsrig::binary("bin")));
  auto frames = Frames(c, 2);
  ASSERT_EQ(frames.size(), 2u);
  EXPECT_EQ(frames[0].opcode, 1);
  EXPECT_EQ(frames[0].payload, "hello");
  EXPECT_EQ(frames[1].opcode, 2) << "[check: echo-ws-binary]";
  EXPECT_EQ(frames[1].payload, "bin");
}

TEST(EchoWs, TheProtocolQueryServesThatSubprotocolToAClientThatOffersIt) {
  EchoWs e;
  Client c;
  ASSERT_TRUE(Open(e, c, "/ws/echo?protocol=chat",
      "Sec-WebSocket-Protocol: other, chat\r\n"));
  EXPECT_NE(c.got.find("Sec-WebSocket-Protocol: chat"), std::string::npos)
      << "[check: echo-ws-protocol]";
}

TEST(EchoWs, TheDeflateQueryDecidesWhetherTheExtensionIsOffered) {
  EchoWs e;
  Client c;
  ASSERT_TRUE(Open(e, c, "/ws/echo", "Sec-WebSocket-Extensions: permessage-deflate\r\n"));
  EXPECT_NE(c.got.find("permessage-deflate"), std::string::npos);
  Client off;
  ASSERT_TRUE(Open(e, off, "/ws/echo?deflate=off",
      "Sec-WebSocket-Extensions: permessage-deflate\r\n"));
  EXPECT_EQ(off.got.find("permessage-deflate"), std::string::npos)
      << "[check: echo-ws-deflate-off]";
}

TEST(EchoWs, TheStreamQueryEchoesAMessageInPartsAsItArrives) {
  EchoWs e;
  Client c;
  ASSERT_TRUE(Open(e, c, "/ws/echo?stream=1"));
  const std::string big(300000, 's');
  auto framesIn = [](const std::string & got) {
    size_t at = got.find("\r\n\r\n");
    return at == std::string::npos ? std::vector<wsrig::Frame>()
                                   : Complete(got.substr(at + 4));
  };
  // The first part of a message that is not over is echoed before the rest
  // is sent, which a whole-message echo cannot do.
  ASSERT_TRUE(c.Send(wsrig::frame(2, big.substr(0, 100000), false)));
  ASSERT_TRUE(c.ReadUntil([&](const std::string & got) {
    return !framesIn(got).empty();
  })) << "[check: echo-ws-stream] nothing was echoed before the message ended";
  ASSERT_TRUE(c.Send(wsrig::frame(0, big.substr(100000), true)));
  ASSERT_TRUE(c.ReadUntil([&](const std::string & got) {
    auto fs = framesIn(got);
    return !fs.empty() && fs.back().fin;
  }));
  std::string joined;
  for (const auto & f : framesIn(c.got)) {
    joined += f.payload;
  }
  EXPECT_EQ(joined, big);
}

TEST(EchoWs, InfoSaysWhichCarrierTheSchemeAndTheAuthority) {
  EchoWs e;
  Client c;
  ASSERT_TRUE(Open(e, c, "/ws/info"));
  auto frames = Frames(c, 1);
  ASSERT_GE(frames.size(), 1u);
  EXPECT_EQ(frames[0].payload, "carrier=h1 protocol=HTTP/1.1 scheme=http authority=example.com "
      "subprotocol= origin=none deflate=off");
  H2Plain h;
  ASSERT_TRUE(h.Start(e.srv.port));
  ASSERT_EQ(h.OpenTunnel(1, "/ws/info"), "200");
  ASSERT_TRUE(h.WaitFrames(1, 1));
  EXPECT_EQ(h.Frames(1)[0].payload, "carrier=h2 protocol=HTTP/2 scheme=http authority=example.com "
      "subprotocol= origin=none deflate=off")
      << "[check: echo-ws-info-h2]";
}

TEST(EchoWs, InfoSaysWhatWasAgreed) {
  EchoWs e;
  Client c;
  ASSERT_TRUE(Open(e, c, "/ws/info?protocol=chat",
      "Origin: http://example.com\r\n"
      "Sec-WebSocket-Protocol: chat\r\n"
      "Sec-WebSocket-Extensions: permessage-deflate\r\n"));
  auto frames = Frames(c, 1);
  ASSERT_GE(frames.size(), 1u);
  EXPECT_EQ(frames[0].payload,
      "carrier=h1 protocol=HTTP/1.1 scheme=http authority=example.com "
      "subprotocol=chat origin=same deflate=on server_takeover=0 client_takeover=0 server_bits=15 "
      "client_bits=15")
      << "[check: echo-ws-info-agreed]";
}

TEST(EchoWs, TheTakeoverQueryKeepsBothWindows) {
  EchoWs e;
  Client c;
  ASSERT_TRUE(Open(e, c, "/ws/echo?deflate=takeover",
      "Sec-WebSocket-Extensions: permessage-deflate\r\n"));
  EXPECT_EQ(c.got.find("no_context_takeover"), std::string::npos)
      << "[check: echo-ws-takeover] " << c.got;
}

TEST(EchoWs, CloseWithACodeClosesWithIt) {
  EchoWs e;
  Client c;
  ASSERT_TRUE(Open(e, c, "/ws/close/4001"));
  auto frames = Frames(c, 1);
  ASSERT_GE(frames.size(), 1u);
  EXPECT_EQ(frames[0].opcode, 8);
  EXPECT_EQ(frames[0].code(), 4001) << "[check: echo-ws-close-code]";
}

TEST(EchoWs, PushSendsTheServersOwnMessagesAtAPaceAndThenCloses) {
  EchoWs e;
  Client c;
  ASSERT_TRUE(Open(e, c, "/ws/push?n=3&ms=20"));
  auto frames = Frames(c, 4);
  ASSERT_EQ(frames.size(), 4u) << "[check: echo-ws-push]";
  EXPECT_EQ(frames[0].payload, "push 0");
  EXPECT_EQ(frames[2].payload, "push 2");
  EXPECT_EQ(frames[3].opcode, 8);
  EXPECT_EQ(frames[3].code(), 1000);
}

TEST(EchoWs, SlowSendsOneBinaryMessageOneOctetPerFrame) {
  EchoWs e;
  Client c;
  ASSERT_TRUE(Open(e, c, "/ws/slow?n=5&ms=5"));
  auto frames = Frames(c, 6);
  ASSERT_EQ(frames.size(), 6u);
  std::string joined;
  for (size_t i = 0; i < 5; i++) {
    joined += frames[i].payload;
    EXPECT_EQ(frames[i].fin, i == 4) << "[check: echo-ws-slow-fin]";
  }
  EXPECT_EQ(joined, "abcde");
  EXPECT_EQ(frames[5].opcode, 8);
}

TEST(EchoWs, HoldNeverReadsAndThenLetsGo) {
  EchoWs e;
  Client c;
  ASSERT_TRUE(Open(e, c, "/ws/hold?ms=400"));
  ASSERT_TRUE(c.Send(wsrig::text("is anyone there")));
  // Nothing is read, so nothing is echoed, until the application lets go.
  EXPECT_EQ(c.ReadSome(150), loopback::End::kTimeout);
  ASSERT_TRUE(c.ReadToEnd(8000)) << "[check: echo-ws-hold-reads] it never let go";
}

TEST(EchoWs, OriginAllowsTheOneNamedCrossOriginOnItsOwnRouteOnly) {
  EchoWs e("http://friend.example");
  Client c;
  ASSERT_TRUE(Open(e, c, "/ws/origin", "Origin: http://friend.example\r\n"));
  EXPECT_EQ(StatusLine(c.got), "HTTP/1.1 101 Switching Protocols");
  Client other;
  ASSERT_TRUE(Open(e, other, "/ws/origin", "Origin: http://evil.example\r\n"));
  EXPECT_EQ(StatusLine(other.got), "HTTP/1.1 403 Forbidden");
  Client elsewhere;
  ASSERT_TRUE(Open(e, elsewhere, "/ws/echo", "Origin: http://friend.example\r\n"));
  EXPECT_EQ(StatusLine(elsewhere.got), "HTTP/1.1 403 Forbidden")
      << "[check: echo-ws-origin-route]";
}

TEST(EchoWs, CountReportsTheServersOpenWebSockets) {
  EchoWs e;
  Client a;
  ASSERT_TRUE(Open(e, a, "/ws/echo"));
  Client b;
  ASSERT_TRUE(Open(e, b, "/ws/count"));
  auto frames = Frames(b, 1);
  ASSERT_GE(frames.size(), 1u);
  // The one that is open now, and this one.
  EXPECT_EQ(frames[0].payload, "open=2 opened=2 closed=0")
      << "[check: echo-ws-count] " << frames[0].payload;
  ASSERT_TRUE(b.Send(wsrig::close_frame(1000, "")));
  ASSERT_TRUE(b.ReadToEnd());
  ASSERT_TRUE(WaitFor([&] { return e.srv.Stats().websockets == 1u; }));
  Client c;
  ASSERT_TRUE(Open(e, c, "/ws/count"));
  auto later = Frames(c, 1);
  ASSERT_GE(later.size(), 1u);
  EXPECT_EQ(later[0].payload, "open=2 opened=3 closed=1")
      << "[check: echo-ws-count-closed] " << later[0].payload;
}

TEST(EchoWs, ARouteThatIsNotOneIsA404FromTheApplication) {
  EchoWs e;
  Client c;
  ASSERT_TRUE(Open(e, c, "/ws/nope"));
  EXPECT_EQ(StatusLine(c.got), "HTTP/1.1 404 Not Found") << "[check: echo-ws-404]";
}

TEST(EchoWs, AnHttp2TunnelEchoesToo) {
  EchoWs e;
  H2Plain h;
  ASSERT_TRUE(h.Start(e.srv.port));
  ASSERT_EQ(h.OpenTunnel(1, "/ws/echo"), "200") << "[check: echo-ws-h2]";
  ASSERT_TRUE(h.SendWs(1, wsrig::text("over h2")));
  ASSERT_TRUE(h.WaitFrames(1, 1));
  EXPECT_EQ(h.Frames(1)[0].payload, "over h2");
}

} // namespace

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
