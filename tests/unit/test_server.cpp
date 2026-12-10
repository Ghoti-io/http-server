/**
 * @file
 *
 * The server object over real sockets on 127.0.0.1: making one and what it
 * refuses, serving requests through its listeners, a response written from
 * another thread, the request's addresses directly and through a PROXY
 * header, the budget every request is charged to, and the destroy refusal
 * that budget makes necessary.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "loopback.h"

#include <ghoti.io/net/budget.h>

#include <atomic>
#include <string>
#include <thread>

namespace {

using loopback::Client;
using loopback::HasResponses;

const std::string kGet = "GET /a HTTP/1.1\r\nHost: x\r\n\r\n";

GHSRV_ResponseHead Sized(uint16_t status, uint64_t length) {
  GHSRV_ResponseHead h{};
  h.status = status;
  h.declares_length = 1;
  h.content_length = length;
  return h;
}

void Answer(GHSRV_Request * r, const std::string & body) {
  GHSRV_ResponseHead h = Sized(200, body.size());
  EXPECT_EQ(ghsrv_request_respond(r, &h, body.empty() ? 1 : 0, nullptr),
      GHSRV_OK);
  if (!body.empty()) {
    EXPECT_EQ(ghsrv_request_write(r, body.data(), body.size(), 1, nullptr),
        GHSRV_OK);
  }
}

// ---- Making one ------------------------------------------------------------------

// Each layer's checks: this library's limits and timeouts, and `net`'s.
TEST(Server, ConfigIsValidatedByBothLayers) {
  GHSRV_ServerConfig c;
  ghsrv_server_config_default(&c);
  GHSRV_Server * s = nullptr;
  EXPECT_EQ(ghsrv_server_create(&c, &s), GHSRV_ERR_INVALID); // no handler
  c.handler = [](GHSRV_Request * r, void *) { ghsrv_request_release(r); };
  EXPECT_EQ(ghsrv_server_create(nullptr, &s), GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_server_create(&c, nullptr), GHSRV_ERR_INVALID);
  GHSRV_ServerConfig bad = c;
  bad.limits.body_max_bytes = 0;
  EXPECT_EQ(ghsrv_server_create(&bad, &s), GHSRV_ERR_INVALID);
  bad = c;
  bad.timeouts.h1_head_ms = 0;
  EXPECT_EQ(ghsrv_server_create(&bad, &s), GHSRV_ERR_INVALID);
  bad = c;
  bad.net_limits.max_output_bytes = 0;
  EXPECT_EQ(ghsrv_server_create(&bad, &s), GHSRV_ERR_INVALID);
  EXPECT_EQ(s, nullptr);
  ASSERT_EQ(ghsrv_server_create(&c, &s), GHSRV_OK);
  EXPECT_NE(ghsrv_server_net(s), nullptr);
  EXPECT_EQ(ghsrv_server_destroy(s, nullptr), GHSRV_OK);
  EXPECT_EQ(ghsrv_server_destroy(nullptr, nullptr), GHSRV_OK);
  EXPECT_EQ(ghsrv_server_net(nullptr), nullptr);
}

TEST(Server, ListenRefusesAProtocolOfTheCallersOwn) {
  loopback::Server srv;
  srv.Start();
  GNIO_ListenerConfig lc{};
  lc.on_accept = [](void *, const GNIO_ConnInfo *, GNIO_ConnHandler *,
                     void **) { return GNIO_OK; };
  GCU_Socket_Address a;
  ASSERT_EQ(gcu_socket_address_loopback(&a, GCU_SOCKET_IPV4, 0),
      GCU_SOCKET_OK);
  EXPECT_EQ(ghsrv_server_listen(srv.server, &a, &lc, nullptr),
      GHSRV_ERR_INVALID);
  lc.on_accept = nullptr;
  int ctx = 0;
  lc.ctx = &ctx;
  EXPECT_EQ(ghsrv_server_listen(srv.server, &a, &lc, nullptr),
      GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_server_listen(srv.server, nullptr, nullptr, nullptr),
      GHSRV_ERR_INVALID);
}

// Once stopping, nothing new: no listener (declined as `net` declines work
// while draining), no thread; and a second stop changes nothing.
TEST(Server, ListenAfterStopIsRefused) {
  loopback::Server srv;
  srv.Start();
  srv.StopAndJoin();
  GCU_Socket_Address a;
  ASSERT_EQ(gcu_socket_address_loopback(&a, GCU_SOCKET_IPV4, 0),
      GCU_SOCKET_OK);
  EXPECT_EQ(ghsrv_server_listen(srv.server, &a, nullptr, nullptr),
      GHSRV_ERR_REFUSED);
  EXPECT_EQ(ghsrv_server_run_threads(srv.server, 1), GHSRV_ERR_REFUSED);
  EXPECT_EQ(ghsrv_server_stop(srv.server, 100000), GHSRV_OK);
}

// An open connection is held: destroying is refused, and the count names
// it with the rest of what is held.
TEST(Server, DestroyIsRefusedWhileConnectionsRun) {
  loopback::Server srv;
  srv.on_request = [](GHSRV_Request * r) {
    Answer(r, "x");
    ghsrv_request_release(r);
  };
  srv.Start();
  Client c;
  ASSERT_TRUE(c.Connect(srv.port));
  ASSERT_TRUE(c.Send(kGet));
  ASSERT_TRUE(c.ReadUntil([](const std::string & s) {
    return HasResponses(s, 1);
  }));
  GHSRV_ServerStats st = srv.Stats();
  ASSERT_EQ(st.connections, 1u);
  ASSERT_EQ(st.requests, 0u);
  const size_t net_held = gnio_server_outstanding(ghsrv_server_net(srv.server));
  size_t outstanding = 0;
  ASSERT_EQ(ghsrv_server_destroy(srv.server, &outstanding), GHSRV_ERR_REFUSED);
  EXPECT_EQ(outstanding, net_held + 1);
}

// ---- Serving ------------------------------------------------------------------------

TEST(Server, ServesRequestsOverLoopback) {
  loopback::Server srv;
  srv.on_request = [](GHSRV_Request * r) {
    Answer(r, "hello");
    ghsrv_request_release(r);
  };
  srv.Start();
  Client c;
  ASSERT_TRUE(c.Connect(srv.port));
  ASSERT_TRUE(c.Send(kGet + kGet));
  ASSERT_TRUE(c.ReadUntil([](const std::string & s) {
    return HasResponses(s, 2);
  }));
  EXPECT_EQ(c.got.substr(0, 15), "HTTP/1.1 200 OK");
  EXPECT_EQ(loopback::CompleteResponses(c.got), 2u);
  EXPECT_NE(c.got.find("\r\nDate: "), std::string::npos);
  EXPECT_EQ(c.got.find("\r\nServer:"), std::string::npos);
  GHSRV_ServerStats st = srv.Stats();
  EXPECT_EQ(st.net.accepted, 1u);
  EXPECT_EQ(st.connections, 1u);
  EXPECT_EQ(st.internal_errors, 0u);
}

// The handler hands the request to another thread, which answers it: the
// call is carried to the connection's thread, and the driver is woken to
// write what it produced.
TEST(Server, ResponseFromAnotherThreadIsWritten) {
  loopback::Server srv;
  srv.Start();
  Client c;
  ASSERT_TRUE(c.Connect(srv.port));
  ASSERT_TRUE(c.Send(kGet));
  GHSRV_Request * r = srv.inbox.Take();
  ASSERT_NE(r, nullptr);
  std::thread other([r] {
    Answer(r, "from elsewhere");
    ghsrv_request_release(r);
  });
  other.join();
  ASSERT_TRUE(c.ReadUntil([](const std::string & s) {
    return HasResponses(s, 1);
  }));
  EXPECT_NE(c.got.find("\r\n\r\nfrom elsewhere"), std::string::npos);
}

TEST(Server, RequestCarriesTheConnectionsAddressesAndScheme) {
  loopback::Server srv;
  srv.Start();
  Client c;
  ASSERT_TRUE(c.Connect(srv.port));
  ASSERT_TRUE(c.Send("GET / HTTP/1.0\r\n\r\n"));
  GHSRV_Request * r = srv.inbox.Take();
  ASSERT_NE(r, nullptr);
  GCU_Socket_Address mine;
  ASSERT_TRUE(c.LocalAddress(&mine));
  GCU_Socket_Address peer{};
  GCU_Socket_Address local{};
  EXPECT_EQ(ghsrv_request_peer_address(r, &peer), GHSRV_OK);
  EXPECT_EQ(ghsrv_request_local_address(r, &local), GHSRV_OK);
  EXPECT_EQ(peer.family, GCU_SOCKET_IPV4);
  EXPECT_EQ(peer.port, mine.port);
  EXPECT_EQ(std::memcmp(peer.bytes, mine.bytes, 4), 0);
  EXPECT_EQ(local.port, srv.port);
  EXPECT_STREQ(ghsrv_request_scheme(r), "http");
  EXPECT_STREQ(ghsrv_request_protocol(r), "HTTP/1.0");
  EXPECT_EQ(ghsrv_request_peer_address(r, nullptr), GHSRV_ERR_INVALID);
  ghsrv_request_release(r);
}

// On a listener that takes the PROXY protocol, the request's peer is the
// client the header names, not the proxy that connected.
TEST(Server, RequestPeerIsTheProxyClientOnAProxyListener) {
  loopback::Server srv;
  GNIO_AddressPrefix loop{};
  ASSERT_EQ(gcu_socket_address_parse(&loop.address, "127.0.0.0", 0),
      GCU_SOCKET_OK);
  loop.bits = 8;
  GNIO_ListenerConfig lc{};
  lc.proxy_protocol = true;
  lc.proxy_sources = &loop;
  lc.proxy_source_count = 1;
  srv.Start(&lc);
  Client c;
  ASSERT_TRUE(c.Connect(srv.port));
  ASSERT_TRUE(
      c.Send("PROXY TCP4 192.0.2.7 198.51.100.9 5555 8080\r\n" + kGet));
  GHSRV_Request * r = srv.inbox.Take();
  ASSERT_NE(r, nullptr);
  GCU_Socket_Address peer{};
  GCU_Socket_Address local{};
  EXPECT_EQ(ghsrv_request_peer_address(r, &peer), GHSRV_OK);
  EXPECT_EQ(ghsrv_request_local_address(r, &local), GHSRV_OK);
  const uint8_t client[4] = {192, 0, 2, 7};
  const uint8_t dest[4] = {198, 51, 100, 9};
  EXPECT_EQ(peer.port, 5555);
  EXPECT_EQ(std::memcmp(peer.bytes, client, 4), 0);
  EXPECT_EQ(local.port, 8080);
  EXPECT_EQ(std::memcmp(local.bytes, dest, 4), 0);
  ghsrv_request_release(r);
}

// ---- Memory ---------------------------------------------------------------------------

// The connection's driver and session, and the request, are allocated from
// the server's budget: holding a request holds budget, and releasing it
// gives the budget back.
TEST(Budget, SessionsAndRequestsAreChargedToTheServerBudget) {
  loopback::Server srv;
  srv.Start();
  GNIO_Budget * b = gnio_server_budget(ghsrv_server_net(srv.server));
  ASSERT_NE(b, nullptr);
  Client c;
  ASSERT_TRUE(c.Connect(srv.port));
  ASSERT_TRUE(c.Send(kGet));
  GHSRV_Request * r = srv.inbox.Take();
  ASSERT_NE(r, nullptr);
  const size_t with_request = gnio_budget_in_use(b);
  // The connection ends: what remains charged is the request alone.
  c.Close();
  srv.StopAndJoin();
  const size_t request_only = gnio_budget_in_use(b);
  EXPECT_EQ(srv.Stats().connections, 0u);
  EXPECT_GT(request_only, 0u);
  EXPECT_LT(request_only, with_request);
  ghsrv_request_release(r);
  // What the `net` server itself keeps until it is destroyed may remain.
  EXPECT_LT(gnio_budget_in_use(b), request_only);
  EXPECT_EQ(srv.Stats().requests, 0u);
}

// A request the application holds after its connection is gone is memory of
// the server's budget: destroying the server is refused, naming it, until
// the request is released.
TEST(Server, DestroyIsRefusedWhileTheApplicationHoldsARequest) {
  GHSRV_ServerConfig c;
  ghsrv_server_config_default(&c);
  loopback::Inbox inbox;
  c.handler = [](GHSRV_Request * r, void * u) {
    static_cast<loopback::Inbox *>(u)->Put(r);
  };
  c.handler_user = &inbox;
  GHSRV_Server * s = nullptr;
  ASSERT_EQ(ghsrv_server_create(&c, &s), GHSRV_OK);
  ASSERT_EQ(ghsrv_server_run_threads(s, 1), GHSRV_OK);
  GCU_Socket_Address a;
  ASSERT_EQ(gcu_socket_address_loopback(&a, GCU_SOCKET_IPV4, 0),
      GCU_SOCKET_OK);
  GNIO_Listener * l = nullptr;
  ASSERT_EQ(ghsrv_server_listen(s, &a, nullptr, &l), GHSRV_OK);
  GCU_Socket_Address bound;
  ASSERT_EQ(gnio_listener_address(l, &bound), GNIO_OK);
  Client client;
  ASSERT_TRUE(client.Connect(bound.port));
  ASSERT_TRUE(client.Send(kGet));
  GHSRV_Request * r = inbox.Take();
  ASSERT_NE(r, nullptr);
  client.Close();
  ASSERT_EQ(ghsrv_server_stop(s, 0), GHSRV_OK);
  ASSERT_EQ(ghsrv_server_join(s), GHSRV_OK);
  size_t outstanding = 0;
  // ASSERT: a server that answered anything else may have half freed
  // itself, and must not be called again.
  ASSERT_EQ(ghsrv_server_destroy(s, &outstanding), GHSRV_ERR_REFUSED);
  EXPECT_EQ(outstanding, 1u);
  ghsrv_request_release(r);
  EXPECT_EQ(ghsrv_server_destroy(s, &outstanding), GHSRV_OK);
}

TEST(Server, StatsCountWhatIsHeld) {
  loopback::Server srv;
  srv.Start();
  EXPECT_EQ(ghsrv_server_stats(nullptr, nullptr), GHSRV_ERR_INVALID);
  GHSRV_ServerStats st{};
  EXPECT_EQ(ghsrv_server_stats(srv.server, nullptr), GHSRV_ERR_INVALID);
  Client c;
  ASSERT_TRUE(c.Connect(srv.port));
  ASSERT_TRUE(c.Send(kGet));
  GHSRV_Request * r = srv.inbox.Take();
  ASSERT_NE(r, nullptr);
  st = srv.Stats();
  EXPECT_EQ(st.connections, 1u);
  EXPECT_EQ(st.requests, 1u);
  EXPECT_EQ(st.net.connections, 1u);
  ghsrv_request_release(r);
  ASSERT_TRUE(c.ReadUntil([](const std::string & s) {
    return HasResponses(s, 1);
  }));
  EXPECT_EQ(c.got.substr(0, 12), "HTTP/1.1 500");
}

} // namespace

int main(int argc, char ** argv) {
#ifdef _WIN32
  WSADATA wsa;
  WSAStartup(MAKEWORD(2, 2), &wsa);
#endif
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
