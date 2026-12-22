/**
 * @file
 *
 * The public WebSocket interface (websocket.h) on a server: registration, what
 * the handshake agreed, the compression choices and the server's counts.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include "../counts.h"
#include "../ws_sock.h"

#include <ghoti.io/http-server/websocket.h>

#include <atomic>
#include <cstring>
#include <mutex>
#include <string>
#include <vector>

namespace {

using namespace wssock;

const char * const kProtocols[] = {"superchat", "chat"};

// A server whose upgrade hook accepts with @p options and records what the
// accept, the agreement and the calls around them said.
struct Public {
  loopback::Server srv;
  GHSRV_WsOptions options;
  std::mutex lock;
  GHSRV_Result accept_call = GHSRV_ERR_INTERNAL;
  GHSRV_Result agreed_before = GHSRV_OK;
  GHSRV_Result agreed_after = GHSRV_ERR_INTERNAL;
  std::string subprotocol;
  GHSRV_WsDeflate deflate{};
  bool registered = true;
  bool hold = false; // accept, and never read
  bool echo = false; // send each message back
  std::vector<GHSRV_Request *> held;
  std::function<void(GHSRV_Request *)> on_open;

  Public() {
    ghsrv_ws_options_default(&options);
    srv.on_request = [](GHSRV_Request * r) {
      GHSRV_ResponseHead head{};
      head.status = 200;
      head.declares_length = 1;
      (void)ghsrv_request_respond(r, &head, 1, nullptr);
      ghsrv_request_release(r);
    };
  }

  static void Accepted(GHSRV_Request * r, GHSRV_Result result, unsigned,
      void * u) {
    Public * t = static_cast<Public *>(u);
    if (result == GHSRV_OK) {
      GHSRV_WsAgreed agreed{};
      std::lock_guard<std::mutex> g(t->lock);
      t->agreed_after = ghsrv_ws_agreed(r, &agreed);
      if (t->agreed_after == GHSRV_OK) {
        t->subprotocol = agreed.subprotocol;
        t->deflate = agreed.deflate;
      }
    }
    if (result == GHSRV_OK) {
      if (t->on_open) {
        t->on_open(r);
      }
      const GHSRV_RequestHead * h = ghsrv_request_head(r);
      if (t->hold || std::string(h->target, h->target_len) == "/hold") {
        std::lock_guard<std::mutex> g(t->lock);
        t->held.push_back(r);
        return;
      }
    }
    if (result != GHSRV_OK ||
        ghsrv_ws_read(r, Read, t, nullptr) != GHSRV_OK) {
      ghsrv_request_release(r);
    }
  }

  static void Read(GHSRV_Request * r, GHSRV_Result result,
      const GHSRV_WsEvent * ev, void * u) {
    if (result == GHSRV_OK && ev->type == GHSRV_WS_EV_MESSAGE &&
        static_cast<Public *>(u)->echo) {
      (void)ghsrv_ws_send(
          r, ev->binary, ev->data, ev->len, !ev->more, nullptr);
    }
    if (result != GHSRV_OK || ev->type == GHSRV_WS_EV_CLOSE ||
        ghsrv_ws_read(r, Read, u, nullptr) != GHSRV_OK) {
      ghsrv_request_release(r);
    }
  }

  void Start() {
    if (registered) {
      srv.websocket.upgrade = [](GHSRV_Request * r, void * u) {
        Public * t = static_cast<Public *>(u);
        GHSRV_WsAgreed agreed{};
        std::lock_guard<std::mutex> g(t->lock);
        t->agreed_before = ghsrv_ws_agreed(r, &agreed);
        t->accept_call =
            ghsrv_ws_accept(r, &t->options, Accepted, t, nullptr);
        if (t->accept_call != GHSRV_OK) {
          GHSRV_ResponseHead head{};
          head.status = 500;
          head.declares_length = 1;
          (void)ghsrv_request_respond(r, &head, 1, nullptr);
          ghsrv_request_release(r);
        }
      };
      srv.websocket.user = this;
    }
    srv.Start();
  }

  ~Public() {
    {
      std::lock_guard<std::mutex> g(lock);
      for (GHSRV_Request * r : held) {
        ghsrv_request_release(r);
      }
      held.clear();
    }
    srv.StopAndJoin();
  }

  GHSRV_ServerStats Stats() {
    GHSRV_ServerStats st{};
    (void)ghsrv_server_stats(srv.server, &st);
    return st;
  }

  std::string Ask(Client & c, const std::string & extra = "") {
    if (!c.Connect(srv.port) || !c.Send(Handshake(extra)) ||
        !c.ReadUntil(HeadIn)) {
      return "";
    }
    return c.got.substr(0, c.got.find("\r\n\r\n") + 2);
  }
};

const char * const kOffer =
    "Sec-WebSocket-Extensions: permessage-deflate; client_max_window_bits\r\n";

TEST(WsPublic, AHandshakeReachesTheRegisteredHandler) {
  Public t;
  t.Start();
  Client c;
  const std::string head = t.Ask(c);
  EXPECT_EQ(StatusLine(head), "HTTP/1.1 101 Switching Protocols")
      << "[check: ws-registered]";
}

TEST(WsPublic, TheSettingIsSentWhereAHandlerIsRegistered) {
  Public t;
  t.Start();
  H2Plain h;
  ASSERT_TRUE(h.Start(t.srv.port));
  EXPECT_TRUE(h.enable_connect) << "[check: ws-setting-withheld]";
}

TEST(WsPublic, AHandlerWithNoUpgradeIsRefused) {
  GHSRV_ServerConfig config;
  ghsrv_server_config_default(&config);
  config.handler = [](GHSRV_Request *, void *) {};
  GHSRV_WsConfig ws{};
  config.websocket = &ws;
  GHSRV_Server * server = nullptr;
  EXPECT_EQ(ghsrv_server_create(&config, &server), GHSRV_ERR_INVALID)
      << "[check: ws-empty-registration]";
  if (server != nullptr) {
    (void)counts::Destroy(server, nullptr);
  }
}

TEST(WsPublic, TheAgreementNamesTheSubprotocolAndTheCompression) {
  Public t;
  t.options.subprotocols = kProtocols;
  t.options.subprotocol_count = 2;
  t.Start();
  Client c;
  const std::string head =
      t.Ask(c, std::string("Sec-WebSocket-Protocol: chat\r\n") + kOffer);
  EXPECT_NE(head.find("Sec-WebSocket-Protocol: chat\r\n"), std::string::npos);
  ASSERT_TRUE(WaitFor([&] {
    std::lock_guard<std::mutex> g(t.lock);
    return t.agreed_after != GHSRV_ERR_INTERNAL;
  }));
  std::lock_guard<std::mutex> g(t.lock);
  EXPECT_EQ(t.agreed_before, GHSRV_ERR_INVALID) << "[check: ws-agreed-early]";
  ASSERT_EQ(t.agreed_after, GHSRV_OK);
  EXPECT_EQ(t.subprotocol, "chat") << "[check: ws-agreed-subprotocol]";
  EXPECT_TRUE(t.deflate.enabled) << "[check: ws-agreed-deflate]";
  EXPECT_FALSE(t.deflate.server_takeover) << "[check: ws-agreed-takeover]";
  EXPECT_FALSE(t.deflate.client_takeover);
  EXPECT_EQ(t.deflate.server_max_window_bits, 15u) << "[check: ws-agreed-bits]";
  EXPECT_EQ(t.deflate.client_max_window_bits, 15u);
  EXPECT_NE(head.find("server_no_context_takeover"), std::string::npos);
}

TEST(WsPublic, KeptWindowsAndSmallerOnesAreAskedOfTheHandshake) {
  Public t;
  t.options.deflate.server_takeover = true;
  t.options.deflate.client_takeover = true;
  t.options.deflate.server_max_window_bits = 10;
  t.options.deflate.client_max_window_bits = 11;
  t.Start();
  Client c;
  const std::string head = t.Ask(c, kOffer);
  EXPECT_EQ(head.find("no_context_takeover"), std::string::npos)
      << "[check: ws-takeover-asked] " << head;
  EXPECT_NE(head.find("server_max_window_bits=10"), std::string::npos)
      << "[check: ws-server-bits-asked] " << head;
  EXPECT_NE(head.find("client_max_window_bits=11"), std::string::npos)
      << "[check: ws-client-bits-asked] " << head;
  ASSERT_TRUE(WaitFor([&] {
    std::lock_guard<std::mutex> g(t.lock);
    return t.agreed_after != GHSRV_ERR_INTERNAL;
  }));
  std::lock_guard<std::mutex> g(t.lock);
  EXPECT_TRUE(t.deflate.server_takeover);
  EXPECT_TRUE(t.deflate.client_takeover);
  EXPECT_EQ(t.deflate.server_max_window_bits, 10u);
  EXPECT_EQ(t.deflate.client_max_window_bits, 11u);
}

TEST(WsPublic, AWindowOutOfRangeIsRefusedByTheCall) {
  for (const unsigned bits : {7u, 16u, 264u}) {
    for (const bool server : {true, false}) {
      Public t;
      (server ? t.options.deflate.server_max_window_bits
              : t.options.deflate.client_max_window_bits) = bits;
      t.Start();
      Client c;
      EXPECT_EQ(StatusLine(t.Ask(c, kOffer)),
          "HTTP/1.1 500 Internal Server Error")
          << bits;
      std::lock_guard<std::mutex> g(t.lock);
      EXPECT_EQ(t.accept_call, GHSRV_ERR_INVALID)
          << "[check: ws-window-range] " << bits;
    }
  }
}

TEST(WsPublic, TheServerCountsItsOpenWebSocketsAndThoseItEverHad) {
  Public t;
  t.Start();
  EXPECT_EQ(t.Stats().websockets_accepted, 0u);
  Client a;
  ASSERT_FALSE(t.Ask(a).empty());
  H2Plain h;
  ASSERT_TRUE(h.Start(t.srv.port));
  ASSERT_EQ(h.OpenTunnel(1), "200");
  ASSERT_EQ(h.OpenTunnel(3), "200");
  EXPECT_EQ(t.Stats().websockets, 3u) << "[check: ws-stats-open]";
  EXPECT_EQ(t.Stats().websockets_accepted, 3u) << "[check: ws-stats-accepted]";
  // A closing handshake over HTTP/2, and a connection that just goes.
  ASSERT_TRUE(h.SendWs(1, wsrig::close_frame(1000, "")));
  EXPECT_TRUE(h.Pump([&] { return h.EndedByServer(1); }));
  EXPECT_TRUE(WaitFor([&] { return t.Stats().websockets == 2u; }))
      << "[check: ws-stats-close-h2] " << t.Stats().websockets;
  a.Close();
  EXPECT_TRUE(WaitFor([&] { return t.Stats().websockets == 1u; }))
      << "[check: ws-stats-h1-gone] " << t.Stats().websockets;
  h.link.Close();
  EXPECT_TRUE(WaitFor([&] { return t.Stats().websockets == 0u; }))
      << "[check: ws-stats-tunnel-gone] " << t.Stats().websockets;
  EXPECT_EQ(t.Stats().websockets_accepted, 3u);
}

TEST(WsPublic, AClosedWebSocketIsNotCountedThoughItIsStillHeld) {
  Public t;
  t.hold = true;
  // Longer than the test waits, so that only the end of the WebSocket, not of
  // its connection, can take it out of the count.
  t.srv.config.timeouts.linger_ms = 60000;
  t.srv.config.timeouts.ws_close_ms = 60000;
  t.Start();
  Client c;
  ASSERT_FALSE(t.Ask(c).empty());
  H2Plain h;
  ASSERT_TRUE(h.Start(t.srv.port));
  ASSERT_EQ(h.OpenTunnel(1), "200");
  EXPECT_EQ(t.Stats().websockets, 2u);
  ASSERT_TRUE(c.Send(wsrig::close_frame(1000, "")));
  EXPECT_TRUE(WaitFor([&] { return t.Stats().websockets == 1u; }, 5000))
      << "[check: ws-stats-h1-closed] " << t.Stats().websockets;
  ASSERT_TRUE(h.SendWs(1, wsrig::close_frame(1000, "")));
  EXPECT_TRUE(h.Pump([&] { return h.EndedByServer(1); }));
  EXPECT_TRUE(WaitFor([&] { return t.Stats().websockets == 0u; }, 5000))
      << "[check: ws-stats-h2-closed] " << t.Stats().websockets;
}

TEST(WsPublic, AStoppedServerCountsNoWebSocket) {
  Public t;
  t.Start();
  Client c;
  ASSERT_FALSE(t.Ask(c).empty());
  H2Plain h;
  ASSERT_TRUE(h.Start(t.srv.port));
  ASSERT_EQ(h.OpenTunnel(1), "200");
  EXPECT_EQ(t.Stats().websockets, 2u);
  t.srv.StopAndJoin(0);
  EXPECT_EQ(t.Stats().websockets, 0u) << "[check: ws-stats-stopped]";
  EXPECT_EQ(t.Stats().websockets_accepted, 2u);
}

// A hundred tunnels on one connection, the first one's application never
// reading: the others carry their traffic, that one is held by its own window,
// and there is no room for a hundred and first.
TEST(WsPublic, AHundredTunnelsOneOfThemHeldAndNoRoomForAnother) {
  Public t;
  t.echo = true;
  t.Start();
  H2Plain h;
  ASSERT_TRUE(h.Start(t.srv.port));
  ASSERT_EQ(h.OpenTunnel(1, "/hold"), "200");
  for (uint32_t i = 1; i < 100; i++) {
    ASSERT_EQ(h.OpenTunnel(1 + 2 * i), "200") << i;
  }
  // Far more than one delivery, past the half window at which credit is sent
  // back, and less than the window.
  const size_t many = h.server_window * 3 / 4 / 1006;
  ASSERT_GT(many, 40u);
  for (size_t i = 0; i < many; i++) {
    ASSERT_TRUE(h.SendWs(1, wsrig::text(std::string(1000, 'h'))));
  }
  for (uint32_t i = 1; i < 100; i++) {
    ASSERT_TRUE(h.SendWs(1 + 2 * i, wsrig::text("m" + std::to_string(i))));
  }
  for (uint32_t i = 1; i < 100; i++) {
    ASSERT_TRUE(h.WaitFrames(1 + 2 * i, 1)) << i;
    EXPECT_EQ(h.Frames(1 + 2 * i)[0].payload, "m" + std::to_string(i));
  }
  size_t credit = 0;
  for (const h2rig::Frame & f : h.wire.Of(GHTTP_H2_WINDOW_UPDATE, 1)) {
    credit += h2rig::Read32(f.payload, 0);
  }
  EXPECT_LT(credit, 5000u) << "[check: ws-100-held-window]";
  ASSERT_TRUE(h.Send(h2rig::Headers(201, h.ConnectFields(), false)));
  ASSERT_TRUE(h.Pump([&] {
    return h.wire.reset(201) >= 0 || !h.wire.Sections(201).empty();
  }));
  EXPECT_EQ(h.wire.reset(201), GHTTP_H2_REFUSED_STREAM)
      << "[check: ws-101st-refused]";
}

struct Handed {
  std::atomic<int> released{0};
  std::atomic<int> refused_released{0};
  std::atomic<GHSRV_Result> refused{GHSRV_OK};
  char text[6] = "hands";
  char late[5] = "late";
};

TEST(WsPublic, ContentHandedOverIsReleasedOnceAndARefusedCallKeepsIt) {
  static Handed h;
  h.released = 0;
  h.refused_released = 0;
  Public t;
  t.on_open = [](GHSRV_Request * r) {
    EXPECT_EQ(ghsrv_ws_send_handover(r, false, h.text, 5, true,
                  [](void *, void *) { h.released++; }, nullptr, nullptr),
        GHSRV_OK);
    EXPECT_EQ(ghsrv_ws_close(r, 1000, nullptr, 0, nullptr), GHSRV_OK);
    h.refused = ghsrv_ws_send_handover(r, false, h.late, 4, true,
        [](void *, void *) { h.refused_released++; }, nullptr, nullptr);
  };
  t.Start();
  Client c;
  ASSERT_FALSE(t.Ask(c).empty());
  auto frames = FramesAfterHead(c, 2);
  ASSERT_GE(frames.size(), 1u);
  EXPECT_EQ(frames[0].payload, "hands");
  EXPECT_TRUE(WaitFor([&] { return h.released.load() == 1; }))
      << "[check: ws-handover-released]";
  EXPECT_EQ(h.refused.load(), GHSRV_ERR_INVALID);
  EXPECT_EQ(h.refused_released.load(), 0);
}

TEST(WsPublic, APingAndACloseWithAReasonReachTheClient) {
  static std::atomic<GHSRV_Result> long_ping{GHSRV_OK};
  static std::atomic<int> closed_queued{0};
  closed_queued = 0;
  Public t;
  t.on_open = [](GHSRV_Request * r) {
    char big[126] = {0};
    long_ping = ghsrv_ws_ping(r, big, sizeof big, nullptr);
    EXPECT_EQ(ghsrv_ws_ping(r, "are you there", 13, nullptr), GHSRV_OK);
    GHSRV_Completion done{};
    done.fn = [](GHSRV_Request *, GHSRV_Result res, void *) {
      if (res == GHSRV_OK) {
        closed_queued++;
      }
    };
    EXPECT_EQ(ghsrv_ws_close(r, 4001, "enough", 6, &done), GHSRV_OK);
  };
  t.Start();
  Client c;
  ASSERT_FALSE(t.Ask(c).empty());
  auto frames = FramesAfterHead(c, 2);
  ASSERT_GE(frames.size(), 1u);
  EXPECT_EQ(frames[0].opcode, 9) << "[check: ws-public-ping]";
  EXPECT_EQ(frames[0].payload, "are you there");
  ASSERT_GE(frames.size(), 2u);
  EXPECT_EQ(frames[1].code(), 4001);
  EXPECT_EQ(frames[1].payload.substr(2), "enough")
      << "[check: ws-public-reason]";
  EXPECT_EQ(long_ping.load(), GHSRV_ERR_INVALID);
  EXPECT_TRUE(WaitFor([&] { return closed_queued.load() == 1; }));
}

} // namespace

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
