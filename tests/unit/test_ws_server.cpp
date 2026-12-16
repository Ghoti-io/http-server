/**
 * @file
 *
 * The WebSocket carriers over real sockets: HTTP/1.1 in clear text, with the
 * application a callback echo that runs on the connection's own thread. The
 * client is the test's thread, with frames written by hand.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include "../../src/request/request_internal.h"
#include "../ws_sock.h"

#include <atomic>
#include <condition_variable>
#include <mutex>
#include <string>
#include <vector>

namespace {

using loopback::Client;
using loopback::End;
using namespace wssock;

TEST(WsServer, AnEchoOverHttp11EndsWithTheServersFinAfterBothCloses) {
  WsServer t;
  t.srv.Start();
  Client c;
  ASSERT_TRUE(c.Connect(t.srv.port));
  ASSERT_TRUE(c.Send(Handshake()));
  ASSERT_TRUE(c.ReadUntil(HeadIn));
  EXPECT_EQ(c.got.rfind("HTTP/1.1 101", 0), 0u) << c.got;
  EXPECT_NE(c.got.find("s3pPLMBiTxaQ9kYGzzhZRbK+xOo="), std::string::npos);
  ASSERT_TRUE(c.Send(wsrig::frame(1, "hello")));
  auto frames = FramesAfterHead(c, 1);
  ASSERT_EQ(frames.size(), 1u) << "[check: ws-socket-echo]";
  EXPECT_EQ(frames[0].payload, "hello");
  ASSERT_TRUE(c.Send(wsrig::close_frame(1000, "bye")));
  ASSERT_TRUE(t.seen.WaitCloses(1));
  EXPECT_EQ(t.seen.closes[0], 1000);
  EXPECT_TRUE(c.ReadToEnd());
  EXPECT_TRUE(c.closed);
  EXPECT_FALSE(c.reset) << "[check: ws-socket-fin] the server closes with a FIN, not a reset";
  auto all = FramesAfterHead(c, 2, 100);
  ASSERT_EQ(all.size(), 2u);
  EXPECT_EQ(all[1].opcode, 8);
  EXPECT_EQ(all[1].code(), 1000);
}

TEST(WsServer, AClientThatClosesTcpFirstIsA1006AndTheServerCloses) {
  WsServer t;
  t.srv.Start();
  Client c;
  ASSERT_TRUE(c.Connect(t.srv.port));
  ASSERT_TRUE(c.Send(Handshake()));
  ASSERT_TRUE(c.ReadUntil(HeadIn));
  // The application is reading before the client goes: a read made after the
  // connection has ended is told it was canceled, and has no Close to give.
  ASSERT_TRUE(t.seen.WaitReading(1));
  c.Close();
  ASSERT_TRUE(t.seen.WaitCloses(1)) << "[check: ws-socket-tcp-closed]";
  EXPECT_EQ(t.seen.closes[0], 1006);
}

TEST(WsServer, AStopTellsAnOpenWebSocket1001AndTheCloseEndsItBeforeTheDeadline) {
  WsServer t;
  t.srv.Start();
  Client c;
  ASSERT_TRUE(c.Connect(t.srv.port));
  ASSERT_TRUE(c.Send(Handshake()));
  ASSERT_TRUE(c.ReadUntil(HeadIn));
  ASSERT_TRUE(t.seen.WaitReading(1));
  ASSERT_EQ(ghsrv_server_stop(t.srv.server, 30000), GHSRV_OK);
  auto frames = FramesAfterHead(c, 1);
  ASSERT_EQ(frames.size(), 1u) << "[check: drain-socket-1001]";
  EXPECT_EQ(frames[0].opcode, 8);
  EXPECT_EQ(frames[0].code(), 1001);
  ASSERT_TRUE(c.Send(wsrig::close_frame(1001)));
  EXPECT_TRUE(c.ReadToEnd(5000));
  ASSERT_TRUE(t.seen.WaitCloses(1));
  EXPECT_EQ(t.seen.closes[0], 1001);
}

TEST(WsServer, AHandshakeThatIsNotOneIsTheHandlersAndNeverTheHook) {
  WsServer t;
  t.srv.on_request = [](GHSRV_Request * r) {
    GHSRV_ResponseHead h{};
    h.status = 204;
    (void)ghsrv_request_respond(r, &h, 1, nullptr);
    ghsrv_request_release(r);
  };
  t.srv.Start();
  Client c;
  ASSERT_TRUE(c.Connect(t.srv.port));
  ASSERT_TRUE(c.Send("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"));
  ASSERT_TRUE(c.ReadUntil(HeadIn));
  EXPECT_EQ(c.got.rfind("HTTP/1.1 204", 0), 0u) << c.got;
  EXPECT_EQ(t.seen.accepted, 0);
}

// The same over TLS: the Close ends the stream with a close_notify, and a
// reload that changes the names a new connection answers for changes what a
// new upgrade is answered, and not what an open one is.
struct WsTlsServer {
  tls_loopback::ServerTls tls;
  GHSRV_ListenerConfig config;
  WsServer ws;

  WsTlsServer() {
    ghsrv_listener_config_default(&config);
    config.tls = &tls.settings;
  }
};

TEST(WsServer, AnEchoOverTlsEndsWithACloseNotify) {
  WsTlsServer t;
  t.ws.srv.Start(&t.config);
  tls_loopback::Client c;
  tls_loopback::Offer o;
  o.alpn = {"http/1.1"};
  ASSERT_TRUE(c.Connect(t.ws.srv.port, o));
  ASSERT_TRUE(c.Send(Handshake("", "toy.test:" + std::to_string(t.ws.srv.port))));
  ASSERT_TRUE(TlsHeadIn(c));
  EXPECT_EQ(c.got.rfind("HTTP/1.1 101", 0), 0u) << c.got;
  ASSERT_TRUE(c.Send(wsrig::frame(1, "tls")));
  auto frames = TlsFrames(c, 1);
  ASSERT_EQ(frames.size(), 1u);
  EXPECT_EQ(frames[0].payload, "tls");
  ASSERT_TRUE(c.Send(wsrig::close_frame(1000)));
  ASSERT_TRUE(t.ws.seen.WaitCloses(1));
  ASSERT_TRUE(c.ReadToEnd());
  EXPECT_TRUE(c.ClosedCleanly()) << "[check: ws-tls-clean-close]";
}

TEST(WsServer, AReloadChangesWhatANewUpgradeIsAnsweredAndNotAnOpenOne) {
  WsTlsServer t;
  t.ws.srv.Start(&t.config);
  tls_loopback::Client open;
  tls_loopback::Offer o;
  o.alpn = {"http/1.1"};
  ASSERT_TRUE(open.Connect(t.ws.srv.port, o));
  static tls_loopback::ServerTls next;
  next.Only(2); // other.test alone, whatever the client asks for
  ASSERT_EQ(ghsrv_server_reload_tls(t.ws.srv.server, t.ws.srv.listener,
                &next.settings),
      GHSRV_OK);
  // A connection made after the reload holds the new certificate, whose names
  // do not cover toy.test.
  tls_loopback::Client fresh;
  tls_loopback::Offer o2;
  o2.name = "other.test";
  o2.alpn = {"http/1.1"};
  ASSERT_TRUE(fresh.Connect(t.ws.srv.port, o2));
  ASSERT_TRUE(fresh.Send(Handshake("", "toy.test:" + std::to_string(t.ws.srv.port))));
  ASSERT_TRUE(TlsHeadIn(fresh));
  EXPECT_EQ(fresh.got.rfind("HTTP/1.1 421", 0), 0u)
      << "[check: ws-421] " << fresh.got;
  EXPECT_EQ(t.ws.seen.accepted, 0);
  // The connection that was open before the reload keeps what it had.
  ASSERT_TRUE(open.Send(Handshake("", "toy.test:" + std::to_string(t.ws.srv.port))));
  ASSERT_TRUE(TlsHeadIn(open));
  EXPECT_EQ(open.got.rfind("HTTP/1.1 101", 0), 0u) << open.got;
}

} // namespace

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
