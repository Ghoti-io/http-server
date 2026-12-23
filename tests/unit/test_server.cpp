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

#include "counting_allocator.h"
#include "loopback.h"
#include "ws_sock.h"

#include "../counts.h"
#include "../h2_rig.h"
#include "../../src/driver/driver_internal.h"
#include "../../src/request/request_internal.h"
#include "../../src/session/session_internal.h"

#include <ghoti.io/net/budget.h>

#include <atomic>
#include <cstring>
#include <mutex>
#include <condition_variable>
#include <chrono>
#include <string>
#include <thread>
#include <vector>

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
  EXPECT_EQ(counts::Destroy(s, nullptr), GHSRV_OK);
  EXPECT_EQ(counts::Destroy(nullptr, nullptr), GHSRV_OK);
  EXPECT_EQ(ghsrv_server_net(nullptr), nullptr);
}

TEST(Server, ListenRefusesAProtocolOfTheCallersOwn) {
  loopback::Server srv;
  srv.Start();
  GHSRV_ListenerConfig lc;
  ghsrv_listener_config_default(&lc);
  lc.net.on_accept = [](void *, const GNIO_ConnInfo *, GNIO_ConnHandler *,
                         void **) { return GNIO_OK; };
  GCU_Socket_Address a;
  ASSERT_EQ(gcu_socket_address_loopback(&a, GCU_SOCKET_IPV4, 0),
      GCU_SOCKET_OK);
  EXPECT_EQ(ghsrv_server_listen(srv.server, &a, &lc, nullptr),
      GHSRV_ERR_INVALID);
  lc.net.on_accept = nullptr;
  int ctx = 0;
  lc.net.ctx = &ctx;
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
  ASSERT_EQ(counts::Destroy(srv.server, &outstanding), GHSRV_ERR_REFUSED);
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
  GHSRV_ListenerConfig lc;
  ghsrv_listener_config_default(&lc);
  lc.net.proxy_protocol = true;
  lc.net.proxy_sources = &loop;
  lc.net.proxy_source_count = 1;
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

// What is in use once it has stopped changing. A connection leaves the counts
// a moment before the loop's thread gives its last blocks back.
size_t SettledUse(GNIO_Budget * b) {
  size_t last = gnio_budget_in_use(b);
  for (int same = 0, i = 0; same < 25 * loopback::Slower() && i < 5000; i++) {
    std::this_thread::sleep_for(std::chrono::milliseconds(2));
    const size_t now = gnio_budget_in_use(b);
    same = now == last ? same + 1 : 0;
    last = now;
  }
  return last;
}

// One connection and the request it carries, run to its end: in use, read
// with the request held and again once all of it is gone.
struct ConnectionCost {
  size_t held = 0;
  size_t after = 0;
  size_t least = 0; // the driver, session, request and head
};
ConnectionCost RunOneConnection(loopback::Server & srv, GNIO_Budget * b) {
  ConnectionCost cost;
  Client c;
  EXPECT_TRUE(c.Connect(srv.port));
  EXPECT_TRUE(c.Send(kGet));
  GHSRV_Request * r = srv.inbox.Take();
  EXPECT_NE(r, nullptr);
  if (r == nullptr) {
    return cost;
  }
  const GHSRV_RequestHead * h = ghsrv_request_head(r);
  size_t head = h->field_count * sizeof(GHSRV_Field) + h->method_len +
      h->target_len;
  for (size_t i = 0; i < h->field_count; i++) {
    head += h->fields[i].name_len + h->fields[i].value_len;
  }
  cost.least = sizeof(GHSRV_Driver) + sizeof(GHSRV_Session) +
      sizeof(GHSRV_Request) + head;
  cost.held = gnio_budget_in_use(b);
  c.Close();
  ghsrv_request_release(r);
  for (int i = 0; i < 1000 && (srv.Stats().connections != 0 ||
                                  srv.Stats().requests != 0);
       i++) {
    std::this_thread::sleep_for(std::chrono::milliseconds(2));
  }
  EXPECT_EQ(srv.Stats().connections, 0u);
  EXPECT_EQ(srv.Stats().requests, 0u);
  cost.after = SettledUse(b);
  return cost;
}

// What one connection and its request cost is charged to the server's
// budget. The budget allocates each block it counts from the allocator it
// forwards to (here a counting one), as the size asked for plus
// gnio_budget_overhead(); so while a request is held, that allocator holds
// a block of the driver's size, one of the session's and one of the
// request's, each charged, and what is in use has risen by at least those
// and the head (net's buffers come on top). Once the connection has ended
// and the request is released, in use returns exactly to what it was
// before the connection. The baseline is taken after one connection has
// come and gone, because net re-arms its accept after the first one with an
// operation it holds while it listens (120 bytes here), which is the
// listener's and not the connection's.
TEST(Budget, AConnectionsDriverSessionAndHeadAreChargedThenGivenBack) {
  counting_allocator::Counting base;
  loopback::Server srv;
  srv.config.allocator = &base.allocator;
  srv.Start();
  GNIO_Budget * b = gnio_server_budget(ghsrv_server_net(srv.server));
  ASSERT_NE(b, nullptr);
  const size_t ov = gnio_budget_overhead();
  struct Part {
    const char * check;
    size_t size;
    size_t idle;
  };
  Part parts[] = {
      {"[check: driver-charged-to-budget]", sizeof(GHSRV_Driver) + ov, 0},
      {"[check: session-charged-to-budget]", sizeof(GHSRV_Session) + ov, 0},
      {"[check: request-charged-to-budget]", sizeof(GHSRV_Request) + ov, 0},
  };
  {
    // The blocks of each size held with no connection: only the
    // connection's own are counted below.
    for (Part & p : parts) {
      p.idle = base.LiveOfSize(p.size);
    }
    const size_t before_first = gnio_budget_in_use(b);
    Client c;
    ASSERT_TRUE(c.Connect(srv.port));
    ASSERT_TRUE(c.Send(kGet));
    GHSRV_Request * r = srv.inbox.Take();
    ASSERT_NE(r, nullptr);
    for (const Part & p : parts) {
      // Two of the parts may be of one size: each size holds one block more
      // for every part of it.
      size_t alike = 0;
      for (const Part & q : parts) {
        alike += q.size == p.size ? 1 : 0;
      }
      EXPECT_EQ(base.LiveOfSize(p.size), p.idle + alike)
          << p.check << " no block of this size (" << p.size
          << " bytes, the budget's overhead included) is held through the "
             "budget";
    }
    const GHSRV_RequestHead * h = ghsrv_request_head(r);
    size_t head = h->field_count * sizeof(GHSRV_Field) + h->method_len +
        h->target_len;
    for (size_t i = 0; i < h->field_count; i++) {
      head += h->fields[i].name_len + h->fields[i].value_len;
    }
    const size_t least = sizeof(GHSRV_Driver) + sizeof(GHSRV_Session) +
        sizeof(GHSRV_Request) + head;
    EXPECT_GE(gnio_budget_in_use(b), before_first + least);
    c.Close();
    ghsrv_request_release(r);
    for (int i = 0; i < 1000 && (srv.Stats().connections != 0 ||
                                    srv.Stats().requests != 0);
         i++) {
      std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
    ASSERT_EQ(srv.Stats().connections, 0u);
    ASSERT_EQ(srv.Stats().requests, 0u);
  }
  const size_t baseline = SettledUse(b);
  ConnectionCost second = RunOneConnection(srv, b);
  EXPECT_GE(second.held, baseline + second.least);
  EXPECT_EQ(second.after, baseline)
      << "[check: connection-cost-given-back] what one connection cost was "
         "not all given back";
}

// The pressure share as the server meets it, at net's default of 875
// thousandths of a 4 MiB budget: 3,670,016 bytes. The budget is padded, by
// an allocation of the test's own through it, to exactly the bytes wanted,
// and is pressed from the share on: one byte short of it is not pressed,
// the share and one byte past it are. The server reads the pressure once a
// head has been parsed, and the parse's own memory (592 bytes for these
// heads here) is in use by then, so a head that completes one byte short
// is refused too, 503 and close, as are heads at and past the share; one
// that completes 4 KiB short, clear of the parse, is served. Four
// connections are opened and their heads begun (one CRLF short) first,
// since a pressed budget also refuses accepts.
TEST(Budget, PressureAtTheDefaultShareIsExactToTheByte) {
  loopback::Server srv;
  srv.config.net_limits.budget_bytes = 4u << 20;
  srv.Start();
  GNIO_Budget * b = gnio_server_budget(ghsrv_server_net(srv.server));
  ASSERT_EQ(gnio_budget_pressure(b), 875u);
  const size_t threshold = 3670016; // 4 MiB * 875 / 1000, exactly
  Client c[4];
  for (Client & one : c) {
    ASSERT_TRUE(one.Connect(srv.port));
    ASSERT_TRUE(one.Send("GET / HTTP/1.1\r\nHost: x\r\n"));
  }
  for (int i = 0; i < 1000 && srv.Stats().connections < 4; i++) {
    std::this_thread::sleep_for(std::chrono::milliseconds(2));
  }
  ASSERT_EQ(srv.Stats().connections, 4u);
  // The heads begun have been read.
  std::this_thread::sleep_for(std::chrono::milliseconds(100));
  const GNIO_Allocator * a = gnio_budget_allocator(b);
  const size_t ov = gnio_budget_overhead();
  const struct {
    long off; // from the threshold
    bool pressed;
    bool served;
    const char * check;
  } arms[] = {
      {-1 - 4096, false, true, "[check: pressure-clear-of-share-served]"},
      {-1, false, false, "[check: pressure-below-share-not-pressed]"},
      {0, true, false, "[check: pressure-at-share-refused]"},
      {1, true, false, "[check: pressure-past-share-refused]"},
  };
  size_t open = 4;
  for (size_t k = 0; k < 4; k++) {
    SCOPED_TRACE(arms[k].off);
    // The last arm's memory is given back on the loop's thread, after its
    // client has read the answer: padding before then would leave the usage
    // short of the bytes wanted when the head is read.
    size_t settled = 0;
    for (int i = 0, same = 0; i < 2500 && same < 25; i++) {
      const size_t in_use = gnio_budget_in_use(b);
      const bool idle =
          srv.Stats().connections == open && srv.Stats().requests == 0;
      same = idle && in_use == settled ? same + 1 : 0;
      settled = in_use;
      std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
    ASSERT_EQ(srv.Stats().connections, open);
    ASSERT_EQ(srv.Stats().requests, 0u);
    const size_t want = threshold + static_cast<size_t>(arms[k].off);
    const size_t now = gnio_budget_in_use(b);
    ASSERT_LT(now + ov, want);
    void * pad = gcu_allocator_malloc(a, want - now - ov);
    ASSERT_NE(pad, nullptr);
    ASSERT_EQ(gnio_budget_in_use(b), want);
    EXPECT_EQ(gnio_budget_pressed(b), arms[k].pressed) << arms[k].check;
    ASSERT_TRUE(c[k].Send("\r\n"));
    if (arms[k].served) {
      GHSRV_Request * r = srv.inbox.Take(5000);
      EXPECT_NE(r, nullptr) << arms[k].check << " the head was not served";
      if (r != nullptr) {
        Answer(r, "ok");
        ghsrv_request_release(r);
        ASSERT_TRUE(c[k].ReadUntil([](const std::string & s) {
          return loopback::HasResponses(s, 1);
        }));
        EXPECT_EQ(c[k].got.substr(0, 13), "HTTP/1.1 200 ");
      }
    } else {
      // Whether the head reached the handler is asked first: a head served
      // here would wait for an answer, and the read below would only time
      // out.
      GHSRV_Request * served = srv.inbox.Take(500);
      EXPECT_EQ(served, nullptr) << arms[k].check << " the head was served";
      if (served != nullptr) {
        ghsrv_request_release(served);
      }
      EXPECT_TRUE(c[k].ReadToEnd(5000));
      EXPECT_EQ(c[k].got.substr(0, 13), "HTTP/1.1 503 ")
          << arms[k].check << " the head was not refused:\n" << c[k].got;
      c[k].Close(); // so that the server's side ends now
      open--;
    }
    gcu_allocator_free(a, pad);
  }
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
  ASSERT_EQ(counts::Destroy(s, &outstanding), GHSRV_ERR_REFUSED);
  EXPECT_EQ(outstanding, 1u);
  ghsrv_request_release(r);
  EXPECT_EQ(counts::Destroy(s, &outstanding), GHSRV_OK);
}

using loopback::AppLoop;

GHSRV_Server * MakeInboxServer(loopback::Inbox * inbox) {
  GHSRV_ServerConfig c;
  ghsrv_server_config_default(&c);
  c.handler = [](GHSRV_Request * r, void * u) {
    static_cast<loopback::Inbox *>(u)->Put(r);
  };
  c.handler_user = inbox;
  GHSRV_Server * s = nullptr;
  EXPECT_EQ(ghsrv_server_create(&c, &s), GHSRV_OK);
  return s;
}

// Sends a GET to @p port and answers the request it brings, from @p inbox.
bool Exchange(uint16_t port, loopback::Inbox & inbox) {
  Client c;
  if (!c.Connect(port) || !c.Send(kGet)) {
    return false;
  }
  GHSRV_Request * r = inbox.Take();
  if (r == nullptr) {
    return false;
  }
  Answer(r, "hello");
  ghsrv_request_release(r);
  return c.ReadUntil([](const std::string & s) {
    return loopback::HasResponses(s, 1);
  }, 5000) && c.got.find("\r\n\r\nhello") != std::string::npos;
}

// A loop the application runs: attaching it is refused for NULL, from a
// thread other than the loop's, and once the server is stopping; attached
// from its own thread, it accepts and serves (the first loop attached
// accepts, and a listen before any loop is attached is refused). Destroying
// the server is refused while the loop is attached, and succeeds once the
// loop is destroyed and detached.
TEST(Server, AnAttachedLoopServesAndIsWaitedForByDestroy) {
  loopback::Inbox inbox;
  GHSRV_Server * s = MakeInboxServer(&inbox);
  ASSERT_NE(s, nullptr);
  GCU_Socket_Address a;
  ASSERT_EQ(gcu_socket_address_loopback(&a, GCU_SOCKET_IPV4, 0),
      GCU_SOCKET_OK);
  GNIO_Listener * l = nullptr;
  EXPECT_EQ(ghsrv_server_listen(s, &a, nullptr, &l), GHSRV_ERR_INVALID);
  AppLoop app;
  app.Start(s);
  ASSERT_NE(app.loop, nullptr);
  ASSERT_EQ(app.attach_result, GHSRV_OK);
  EXPECT_NE(app.handle, nullptr);
  EXPECT_EQ(ghsrv_server_attach_loop(nullptr, app.loop, nullptr),
      GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_server_attach_loop(s, nullptr, nullptr), GHSRV_ERR_INVALID);
  // This thread is not the loop's.
  EXPECT_EQ(ghsrv_server_attach_loop(s, app.loop, nullptr), GHSRV_ERR_INVALID);
  ASSERT_EQ(ghsrv_server_listen(s, &a, nullptr, &l), GHSRV_OK)
      << "[check: attached-loop-listens] a listen after a loop was attached "
         "was refused";
  GCU_Socket_Address bound;
  ASSERT_EQ(gnio_listener_address(l, &bound), GNIO_OK);
  EXPECT_TRUE(Exchange(bound.port, inbox));
  ASSERT_EQ(ghsrv_server_stop(s, 0), GHSRV_OK);
  {
    GCU_Loop * late = nullptr;
    ASSERT_EQ(gcu_loop_create(&late, nullptr), GCU_LOOP_OK);
    EXPECT_EQ(ghsrv_server_attach_loop(s, late, nullptr), GHSRV_ERR_REFUSED);
    EXPECT_EQ(gcu_loop_destroy(late), GCU_LOOP_OK);
  }
  // The stop has drained (the loop keeps running), but the loop is still
  // attached: the server must not be freed under it.
  size_t outstanding = 0;
  for (int i = 0; i < 1000; i++) {
    GHSRV_ServerStats st;
    ASSERT_EQ(ghsrv_server_stats(s, &st), GHSRV_OK);
    if (st.connections == 0) {
      break;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(2));
  }
  ASSERT_EQ(counts::Destroy(s, &outstanding), GHSRV_ERR_REFUSED)
      << "[check: destroy-waits-for-attached-loop]";
  EXPECT_GE(outstanding, 1u);
  app.StopAndJoin();
  EXPECT_EQ(app.detach_result, GNIO_OK);
  EXPECT_EQ(counts::Destroy(s, &outstanding), GHSRV_OK);
}

// An application's loop destroyed under an upload nothing reads: the
// connection, paused with nothing in flight and no deadline, is ended and its
// request canceled, and the server can then be destroyed.
TEST(Server, ADestroyedLoopEndsAConnectionItHadPaused) {
  // More content than the sockets' buffers hold, so that the server's pause
  // reaches the client.
  const size_t length = 256u << 20;
  loopback::Inbox inbox;
  GHSRV_ServerConfig c;
  ghsrv_server_config_default(&c);
  c.limits.body_max_bytes = length;
  c.handler = [](GHSRV_Request * r, void * u) {
    static_cast<loopback::Inbox *>(u)->Put(r);
  };
  c.handler_user = &inbox;
  GHSRV_Server * s = nullptr;
  ASSERT_EQ(ghsrv_server_create(&c, &s), GHSRV_OK);
  AppLoop app;
  app.Start(s);
  ASSERT_EQ(app.attach_result, GHSRV_OK);
  GCU_Socket_Address a;
  ASSERT_EQ(gcu_socket_address_loopback(&a, GCU_SOCKET_IPV4, 0),
      GCU_SOCKET_OK);
  GNIO_Listener * l = nullptr;
  ASSERT_EQ(ghsrv_server_listen(s, &a, nullptr, &l), GHSRV_OK);
  GCU_Socket_Address bound;
  ASSERT_EQ(gnio_listener_address(l, &bound), GNIO_OK);
  Client client;
  ASSERT_TRUE(client.Connect(bound.port));
  ASSERT_TRUE(client.Send("POST / HTTP/1.1\r\nHost: toy.test\r\n"
                          "Content-Length: " +
      std::to_string(length) + "\r\n\r\n"));
  GHSRV_Request * r = inbox.Take();
  ASSERT_NE(r, nullptr);
  // Content until no more is taken: the server has stopped reading.
  const std::string chunk(65536, 'x');
  size_t sent = 0;
  ASSERT_TRUE(loopback::SetNonBlocking(client.fd));
  for (int quiet = 0; quiet < 100 && sent < length;) {
    const auto n = send(client.fd, chunk.data(),
        static_cast<int>(chunk.size()), loopback::kSendFlags);
    if (n > 0) {
      sent += static_cast<size_t>(n);
      quiet = 0;
    } else {
      quiet++;
      std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
  }
  ASSERT_LT(sent, length);
  app.StopAndJoin(); // destroys the loop with the server running
  GHSRV_ServerStats st;
  ASSERT_EQ(ghsrv_server_stats(s, &st), GHSRV_OK);
  EXPECT_EQ(st.connections, 0u) << "[check: loop-destroy-ends-paused]";
  EXPECT_EQ(app.detach_result, GNIO_OK);
  GHSRV_ResponseHead h{};
  h.status = 200;
  EXPECT_EQ(ghsrv_request_respond(r, &h, 1, nullptr), GHSRV_ERR_CANCELLED)
      << "[check: loop-destroy-cancels]";
  ghsrv_request_release(r);
  ASSERT_EQ(ghsrv_server_stop(s, 0), GHSRV_OK);
  size_t outstanding = 0;
  EXPECT_EQ(counts::Destroy(s, &outstanding), GHSRV_OK) << outstanding;
}

// A listening socket made outside the server: adopting it is refused for a
// socket that is not listening and for the wrong family, and once the
// server is stopping, each time leaving the socket the caller's and open;
// adopted, the server accepts on it and serves.
TEST(Server, AnAdoptedListenerServes) {
  auto listening = [](bool listen_on_it, uint16_t * port) {
    loopback::Fd fd = socket(AF_INET, SOCK_STREAM, 0);
    EXPECT_NE(fd, loopback::kNoFd);
    struct sockaddr_in sin;
    std::memset(&sin, 0, sizeof sin);
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    EXPECT_EQ(bind(fd, reinterpret_cast<struct sockaddr *>(&sin), sizeof sin), 0);
    if (listen_on_it) {
      EXPECT_EQ(listen(fd, 16), 0);
    }
    socklen_t len = sizeof sin;
    EXPECT_EQ(getsockname(fd, reinterpret_cast<struct sockaddr *>(&sin), &len), 0);
    *port = ntohs(sin.sin_port);
    return fd;
  };
  auto still_open = [](loopback::Fd fd) {
    int type = 0;
    socklen_t len = sizeof type;
    return getsockopt(fd, SOL_SOCKET, SO_TYPE,
               reinterpret_cast<char *>(&type), &len) == 0;
  };
  loopback::Inbox inbox;
  GHSRV_Server * s = MakeInboxServer(&inbox);
  ASSERT_NE(s, nullptr);
  ASSERT_EQ(ghsrv_server_run_threads(s, 1), GHSRV_OK);
  uint16_t port = 0;
  EXPECT_EQ(ghsrv_server_adopt_listener(nullptr, 0, GCU_SOCKET_IPV4, nullptr,
                nullptr), GHSRV_ERR_INVALID);
  loopback::Fd bound_only = listening(false, &port);
  EXPECT_EQ(ghsrv_server_adopt_listener(s,
                static_cast<GCU_Socket_Native>(bound_only), GCU_SOCKET_IPV4,
                nullptr, nullptr), GHSRV_ERR_INVALID);
  EXPECT_TRUE(still_open(bound_only));
  loopback::CloseFd(bound_only);
  loopback::Fd fd = listening(true, &port);
  EXPECT_EQ(ghsrv_server_adopt_listener(s, static_cast<GCU_Socket_Native>(fd),
                GCU_SOCKET_IPV6, nullptr, nullptr), GHSRV_ERR_INVALID);
  EXPECT_TRUE(still_open(fd));
  GNIO_Listener * l = nullptr;
  ASSERT_EQ(ghsrv_server_adopt_listener(s, static_cast<GCU_Socket_Native>(fd),
                GCU_SOCKET_IPV4, nullptr, &l), GHSRV_OK);
  EXPECT_NE(l, nullptr);
  EXPECT_TRUE(Exchange(port, inbox))
      << "[check: adopted-listener-serves] no answer on the adopted socket";
  ASSERT_EQ(ghsrv_server_stop(s, 0), GHSRV_OK);
  loopback::Fd late = listening(true, &port);
  EXPECT_EQ(ghsrv_server_adopt_listener(s, static_cast<GCU_Socket_Native>(late),
                GCU_SOCKET_IPV4, nullptr, nullptr), GHSRV_ERR_REFUSED);
  EXPECT_TRUE(still_open(late));
  loopback::CloseFd(late);
  ASSERT_EQ(ghsrv_server_join(s), GHSRV_OK);
  EXPECT_EQ(counts::Destroy(s, nullptr), GHSRV_OK);
}

// A listener another process described: here this process describes one for
// itself, which Windows treats as any other. `net` tests it between two.
TEST(Server, ASharedListenerServesWhereThereIsOne) {
  loopback::Inbox inbox;
  GHSRV_Server * s = MakeInboxServer(&inbox);
  ASSERT_NE(s, nullptr);
  ASSERT_EQ(ghsrv_server_run_threads(s, 1), GHSRV_OK);
  GCU_Socket_Shared shared;
  std::memset(&shared, 0, sizeof shared);
  EXPECT_EQ(ghsrv_server_adopt_shared_listener(
                nullptr, &shared, GCU_SOCKET_IPV4, nullptr, nullptr),
      GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_server_adopt_shared_listener(
                s, nullptr, GCU_SOCKET_IPV4, nullptr, nullptr),
      GHSRV_ERR_INVALID);
#ifndef _WIN32
  EXPECT_EQ(ghsrv_server_adopt_shared_listener(
                s, &shared, GCU_SOCKET_IPV4, nullptr, nullptr),
      GHSRV_ERR_UNSUPPORTED);
#else
  GCU_Socket * socket = nullptr;
  GCU_Socket_Address a;
  ASSERT_EQ(gcu_socket_create(
                &socket, GCU_SOCKET_IPV4, GCU_SOCKET_STREAM, nullptr),
      GCU_SOCKET_OK);
  ASSERT_EQ(
      gcu_socket_address_loopback(&a, GCU_SOCKET_IPV4, 0), GCU_SOCKET_OK);
  ASSERT_EQ(gcu_socket_bind(socket, &a), GCU_SOCKET_OK);
  ASSERT_EQ(gcu_socket_listen(socket, 16), GCU_SOCKET_OK);
  ASSERT_EQ(gcu_socket_local_address(socket, &a), GCU_SOCKET_OK);
  ASSERT_EQ(gcu_socket_share(socket, GetCurrentProcessId(), &shared),
      GCU_SOCKET_OK);
  GNIO_Listener * l = nullptr;
  EXPECT_EQ(ghsrv_server_adopt_shared_listener(
                s, &shared, GCU_SOCKET_IPV4, nullptr, &l),
      GHSRV_OK);
  EXPECT_NE(l, nullptr);
  EXPECT_TRUE(Exchange(a.port, inbox));
  (void)gcu_socket_close(socket);
#endif
  ASSERT_EQ(ghsrv_server_stop(s, 0), GHSRV_OK);
  ASSERT_EQ(ghsrv_server_join(s), GHSRV_OK);
  EXPECT_EQ(counts::Destroy(s, nullptr), GHSRV_OK);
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

// ---- Changing a running server -------------------------------------------------

struct All {
  GHSRV_Limits limits;
  GHSRV_Timeouts timeouts;
  GNIO_Limits net_limits;
  GNIO_Timeouts net_timeouts;
};

All InForce(GHSRV_Server * s) {
  All a;
  std::memset(&a, 0, sizeof a);
  EXPECT_EQ(ghsrv_server_settings(
                s, &a.limits, &a.timeouts, &a.net_limits, &a.net_timeouts),
      GHSRV_OK);
  return a;
}

bool Same(const All & a, const All & b) {
  return std::memcmp(&a, &b, sizeof a) == 0;
}

void AnswerAndRelease(GHSRV_Request * r) {
  Answer(r, "ok");
  ghsrv_request_release(r);
}

std::string Post(size_t n) {
  return "POST /p HTTP/1.1\r\nHost: x\r\nContent-Length: " +
      std::to_string(n) + "\r\n\r\n" + std::string(n, 'b');
}

uint64_t ElapsedMs(std::chrono::steady_clock::time_point from) {
  return static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::milliseconds>(
          std::chrono::steady_clock::now() - from)
          .count());
}

// Every struct given is checked, each alone and against what stays, before
// any is applied; NULL leaves one as it is; the getter says what is in force.
TEST(Reload, IsAllOrNothing) {
  loopback::Server srv;
  srv.Start();
  const All was = InForce(srv.server);
  All next = was;
  next.limits.body_max_bytes = 1234;
  next.timeouts.h1_head_ms = 2345;
  next.net_limits.max_connections = 17;
  next.net_timeouts.proxy_header_ms = 3456;

  for (int bad = 0; bad < 5; bad++) {
    SCOPED_TRACE(bad);
    All broken = next;
    if (bad == 0) {
      broken.limits.body_max_bytes = 0;
    } else if (bad == 1) {
      broken.timeouts.h1_head_ms = 0;
    } else if (bad == 2) {
      broken.net_limits.hold_bytes = 0;
    } else if (bad == 3) {
      broken.net_timeouts.proxy_header_ms = 0;
    } else {
      broken.net_timeouts.handshake_ms =
          broken.timeouts.revocation_fetch_ms - 1;
    }
    EXPECT_EQ(ghsrv_server_reload_settings(srv.server, &broken.limits,
                  &broken.timeouts, &broken.net_limits, &broken.net_timeouts),
        GHSRV_ERR_INVALID);
    EXPECT_TRUE(Same(InForce(srv.server), was))
        << "[check: reload-partial]";
  }
  EXPECT_EQ(ghsrv_server_reload_settings(
                nullptr, &next.limits, nullptr, nullptr, nullptr),
      GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_server_settings(nullptr, &next.limits, nullptr, nullptr,
                nullptr),
      GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_server_settings(
                srv.server, nullptr, nullptr, nullptr, nullptr),
      GHSRV_OK);
  EXPECT_EQ(ghsrv_server_reload_settings(
                srv.server, nullptr, nullptr, nullptr, nullptr),
      GHSRV_OK);
  EXPECT_TRUE(Same(InForce(srv.server), was));

  All one = was;
  one.timeouts = next.timeouts;
  ASSERT_EQ(ghsrv_server_reload_settings(
                srv.server, nullptr, &next.timeouts, nullptr, nullptr),
      GHSRV_OK);
  EXPECT_TRUE(Same(InForce(srv.server), one));
  ASSERT_EQ(ghsrv_server_reload_settings(srv.server, &next.limits,
                &next.timeouts, &next.net_limits, &next.net_timeouts),
      GHSRV_OK);
  EXPECT_TRUE(Same(InForce(srv.server), next));

  // The cross-check is made against what stays in force as well: the fetch
  // clock alone, against the handshake time already there.
  GHSRV_Timeouts t = next.timeouts;
  t.revocation_fetch_ms =
      static_cast<uint32_t>(next.net_timeouts.handshake_ms) + 1;
  EXPECT_EQ(ghsrv_server_reload_settings(
                srv.server, nullptr, &t, nullptr, nullptr),
      GHSRV_ERR_INVALID) << "[check: reload-fetch-fit]";
  t.revocation_fetch_ms =
      static_cast<uint32_t>(next.net_timeouts.handshake_ms);
  EXPECT_EQ(ghsrv_server_reload_settings(
                srv.server, nullptr, &t, nullptr, nullptr),
      GHSRV_OK);
  // A handshake time of 0 is the connection layer's default, 10 s.
  GNIO_Timeouts waits = next.net_timeouts;
  waits.handshake_ms = 0;
  t.revocation_fetch_ms = 10000;
  EXPECT_EQ(ghsrv_server_reload_settings(
                srv.server, nullptr, &t, nullptr, &waits),
      GHSRV_OK);
  t.revocation_fetch_ms = 10001;
  EXPECT_EQ(ghsrv_server_reload_settings(
                srv.server, nullptr, &t, nullptr, nullptr),
      GHSRV_ERR_INVALID);
}

TEST(Reload, AFetchClockPastTheHandshakeTimeIsRefusedAtCreation) {
  GHSRV_ServerConfig c;
  ghsrv_server_config_default(&c);
  c.handler = [](GHSRV_Request * r, void *) { ghsrv_request_release(r); };
  c.net_timeouts.handshake_ms = c.timeouts.revocation_fetch_ms - 1;
  GHSRV_Server * s = nullptr;
  EXPECT_EQ(ghsrv_server_create(&c, &s), GHSRV_ERR_INVALID)
      << "[check: create-fetch-fit]";
  c.net_timeouts.handshake_ms = c.timeouts.revocation_fetch_ms;
  ASSERT_EQ(ghsrv_server_create(&c, &s), GHSRV_OK);
  EXPECT_EQ(counts::Destroy(s, nullptr), GHSRV_OK);
}

// A connection accepted after a reload takes the new limits; one already
// open keeps those it began with, for its later requests too.
TEST(Reload, NewConnectionsTakeNewLimitsAndOpenOnesKeepTheirs) {
  loopback::Server srv;
  srv.on_request = AnswerAndRelease;
  srv.Start();
  Client old_one;
  ASSERT_TRUE(old_one.Connect(srv.port));
  ASSERT_TRUE(old_one.Send(Post(10)));
  ASSERT_TRUE(old_one.ReadUntil(
      [](const std::string & g) { return HasResponses(g, 1); }));
  GHSRV_Limits l = InForce(srv.server).limits;
  l.body_max_bytes = 4;
  ASSERT_EQ(
      ghsrv_server_reload_settings(srv.server, &l, nullptr, nullptr, nullptr),
      GHSRV_OK);
  Client new_one;
  ASSERT_TRUE(new_one.Connect(srv.port));
  ASSERT_TRUE(new_one.Send(Post(10)));
  ASSERT_TRUE(new_one.ReadUntil(
      [](const std::string & g) { return HasResponses(g, 1); }));
  EXPECT_EQ(new_one.got.rfind("HTTP/1.1 413 ", 0), 0u)
      << new_one.got << " [check: reload-new-limits]";
  ASSERT_TRUE(old_one.Send(Post(10)));
  ASSERT_TRUE(old_one.ReadUntil(
      [](const std::string & g) { return HasResponses(g, 2); }));
  EXPECT_EQ(old_one.got.find(" 413 "), std::string::npos)
      << "[check: reload-open-kept]";
}

// A request whose content is on its way when the settings change is held to
// the ones it began with, on either protocol.
TEST(Reload, ARequestUnderWayKeepsItsSettings) {
  for (bool h2 : {false, true}) {
    SCOPED_TRACE(h2);
    loopback::Server srv;
    std::atomic<int> read{-1};
    srv.on_request = [&](GHSRV_Request * r) {
      struct Next {
        static void Read(GHSRV_Request * q, std::atomic<int> * sum) {
          if (ghsrv_request_read(q, On, sum, nullptr) != GHSRV_OK) {
            ghsrv_request_release(q);
          }
        }
        static void On(GHSRV_Request * q, GHSRV_Result result,
            const uint8_t *, size_t n, int end, void * u) {
          auto * sum = static_cast<std::atomic<int> *>(u);
          if (result != GHSRV_OK) {
            ghsrv_request_release(q);
            return;
          }
          *sum += static_cast<int>(n) + end;
          if (end) {
            AnswerAndRelease(q);
          } else {
            Read(q, sum);
          }
        }
      };
      Next::Read(r, &read);
    };
    GHSRV_ListenerConfig config;
    ghsrv_listener_config_default(&config);
    config.protocols = GHSRV_PROTOCOL_HTTP1 | GHSRV_PROTOCOL_HTTP2;
    srv.Start(&config);
    Client c;
    ASSERT_TRUE(c.Connect(srv.port));
    ASSERT_TRUE(c.Send(h2 ? h2rig::Preface() + h2rig::SettingsAck() +
                h2rig::Headers(1, h2rig::Post(), false) +
                h2rig::Data(1, "12345", false)
                          : "POST / HTTP/1.1\r\nHost: x\r\n"
                            "Transfer-Encoding: chunked\r\n\r\n"
                            "5\r\n12345\r\n"));
    ASSERT_TRUE(wssock::WaitFor([&] { return read.load() == 4; }));
    GHSRV_Limits l = InForce(srv.server).limits;
    l.body_max_bytes = 6;
    ASSERT_EQ(ghsrv_server_reload_settings(
                  srv.server, &l, nullptr, nullptr, nullptr),
        GHSRV_OK);
    ASSERT_TRUE(c.Send(
        h2 ? h2rig::Data(1, "67890", true) : "5\r\n67890\r\n0\r\n\r\n"));
    EXPECT_TRUE(wssock::WaitFor([&] { return read.load() == 10; }, 3000))
        << read.load() << " [check: reload-under-way]";
    c.Close();
    srv.StopAndJoin();
    EXPECT_EQ(srv.reports.Reports().at(0).outcome, GHSRV_REQUEST_COMPLETE);
  }
}

// The same for the waits.
TEST(Reload, NewConnectionsTakeNewTimeoutsAndOpenOnesKeepTheirs) {
  loopback::Server srv;
  srv.on_request = AnswerAndRelease;
  srv.config.timeouts.h1_idle_ms = 60000;
  srv.Start();
  Client old_one;
  ASSERT_TRUE(old_one.Connect(srv.port));
  ASSERT_TRUE(old_one.Send(kGet));
  ASSERT_TRUE(old_one.ReadUntil(
      [](const std::string & g) { return HasResponses(g, 1); }));
  GHSRV_Timeouts t = InForce(srv.server).timeouts;
  t.h1_idle_ms = 200;
  ASSERT_EQ(
      ghsrv_server_reload_settings(srv.server, nullptr, &t, nullptr, nullptr),
      GHSRV_OK);
  Client new_one;
  ASSERT_TRUE(new_one.Connect(srv.port));
  ASSERT_TRUE(new_one.Send(kGet));
  ASSERT_TRUE(new_one.ReadUntil(
      [](const std::string & g) { return HasResponses(g, 1); }));
  EXPECT_TRUE(new_one.ReadToEnd(5000)) << "[check: reload-new-timeouts]";
  // Well past the new idle time, the older connection still answers.
  std::this_thread::sleep_for(std::chrono::milliseconds(300));
  ASSERT_TRUE(old_one.Send(kGet));
  EXPECT_TRUE(old_one.ReadUntil(
      [](const std::string & g) { return HasResponses(g, 2); }));
}

// A cap lowered below what is open closes nothing; it refuses what comes.
TEST(Reload, ALoweredCapClosesNoConnection) {
  loopback::Server srv;
  srv.on_request = AnswerAndRelease;
  srv.Start();
  Client a;
  Client b;
  for (Client * c : {&a, &b}) {
    ASSERT_TRUE(c->Connect(srv.port));
    ASSERT_TRUE(c->Send(kGet));
    ASSERT_TRUE(c->ReadUntil(
        [](const std::string & g) { return HasResponses(g, 1); }));
  }
  All all = InForce(srv.server);
  all.net_limits.max_connections = 1;
  ASSERT_EQ(ghsrv_server_reload_settings(srv.server, nullptr, nullptr,
                &all.net_limits, nullptr),
      GHSRV_OK);
  Client c;
  // The server resets what it refuses, and the client may hear of that before
  // its connect is seen to have succeeded: the server's count says that it
  // came and was refused.
  if (c.Connect(srv.port) && c.Send(kGet)) {
    EXPECT_TRUE(c.ReadToEnd(5000));
  }
  EXPECT_FALSE(HasResponses(c.got, 1)) << "[check: reload-cap-new]";
  EXPECT_TRUE(wssock::WaitFor(
      [&] { return srv.Stats().net.refused_total == 1; }, 3000));
  for (Client * open : {&a, &b}) {
    EXPECT_TRUE(open->Send(kGet));
    EXPECT_TRUE(open->ReadUntil(
        [](const std::string & g) { return HasResponses(g, 2); }))
        << "[check: reload-cap-open]";
  }
}

// A connection accepted before a reload and started after it, since its PROXY
// header came late, has the settings of its accept: the client does not
// choose which reload's it is held to.
TEST(Reload, AConnectionStillToBeStartedKeepsTheSettingsOfItsAccept) {
  loopback::Server srv;
  srv.on_request = AnswerAndRelease;
  GCU_Socket_Address lo;
  ASSERT_EQ(gcu_socket_address_loopback(&lo, GCU_SOCKET_IPV4, 0),
      GCU_SOCKET_OK);
  GNIO_AddressPrefix sources{};
  sources.address = lo;
  sources.bits = 8;
  GHSRV_ListenerConfig lc;
  ghsrv_listener_config_default(&lc);
  lc.net.proxy_protocol = true;
  lc.net.proxy_sources = &sources;
  lc.net.proxy_source_count = 1;
  srv.config.timeouts.h1_head_ms = 30000;
  srv.Start(&lc);
  Client c;
  ASSERT_TRUE(c.Connect(srv.port));
  ASSERT_TRUE(wssock::WaitFor([&] { return srv.Stats().net.accepted == 1; }));
  All all = InForce(srv.server);
  all.timeouts.h1_head_ms = 200;
  all.limits.body_max_bytes = 4;
  ASSERT_EQ(ghsrv_server_reload_settings(
                srv.server, &all.limits, &all.timeouts, nullptr, nullptr),
      GHSRV_OK);
  const std::string proxy = "PROXY TCP4 10.0.0.1 10.0.0.2 1000 80\r\n";
  const std::string post = Post(10);
  ASSERT_TRUE(c.Send(proxy + post.substr(0, 10)));
  std::this_thread::sleep_for(std::chrono::milliseconds(600));
  EXPECT_TRUE(c.Send(post.substr(10)));
  (void)c.ReadUntil([](const std::string & g) { return HasResponses(g, 1); });
  EXPECT_EQ(c.got.rfind("HTTP/1.1 200 ", 0), 0u)
      << c.got << " [check: reload-accept-settings]";
  Client later;
  ASSERT_TRUE(later.Connect(srv.port));
  ASSERT_TRUE(later.Send(proxy + post));
  (void)later.ReadUntil(
      [](const std::string & g) { return HasResponses(g, 1); });
  EXPECT_EQ(later.got.rfind("HTTP/1.1 413 ", 0), 0u) << later.got;
}

// A handshake time below the fetch clock in force is refused when it is the
// only thing given, too.
TEST(Reload, AHandshakeTimeAloneIsHeldToTheFetchClockInForce) {
  loopback::Server srv;
  srv.Start();
  const All was = InForce(srv.server);
  GNIO_Timeouts waits = was.net_timeouts;
  waits.handshake_ms = was.timeouts.revocation_fetch_ms - 1;
  EXPECT_EQ(ghsrv_server_reload_settings(
                srv.server, nullptr, nullptr, nullptr, &waits),
      GHSRV_ERR_INVALID) << "[check: reload-fetch-fit-net]";
  EXPECT_TRUE(Same(InForce(srv.server), was));
  waits.handshake_ms = was.timeouts.revocation_fetch_ms;
  EXPECT_EQ(ghsrv_server_reload_settings(
                srv.server, nullptr, nullptr, nullptr, &waits),
      GHSRV_OK);
}

// A fetch clock given alone is held to the handshake time in force, not to
// the default.
TEST(Reload, AFetchClockAloneIsHeldToTheHandshakeTimeInForce) {
  loopback::Server srv;
  srv.config.net_timeouts.handshake_ms = 20000;
  srv.Start();
  GHSRV_Timeouts t = InForce(srv.server).timeouts;
  t.revocation_fetch_ms = 20000;
  EXPECT_EQ(ghsrv_server_reload_settings(
                srv.server, nullptr, &t, nullptr, nullptr),
      GHSRV_OK) << "[check: reload-fetch-fit-in-force]";
  t.revocation_fetch_ms = 20001;
  EXPECT_EQ(ghsrv_server_reload_settings(
                srv.server, nullptr, &t, nullptr, nullptr),
      GHSRV_ERR_INVALID);
}

// The four structs the getter gives are one reload's.
TEST(Reload, WhatIsInForceIsOneReloads) {
  loopback::Server srv;
  srv.Start();
  All all[2];
  for (unsigned i = 0; i < 2; i++) {
    all[i] = InForce(srv.server);
    all[i].limits.body_max_bytes = 5000u + i;
    all[i].timeouts.h1_idle_ms = 6000u + i;
    all[i].net_limits.max_connections = 700u + i;
    all[i].net_timeouts.proxy_header_ms = 8000u + i;
  }
  const auto give = [&](const All & a) {
    return ghsrv_server_reload_settings(
        srv.server, &a.limits, &a.timeouts, &a.net_limits, &a.net_timeouts);
  };
  ASSERT_EQ(give(all[0]), GHSRV_OK);
  std::atomic<bool> stop{false};
  std::thread changer([&] {
    for (unsigned n = 1; !stop.load(); n++) {
      EXPECT_EQ(give(all[n % 2]), GHSRV_OK);
    }
  });
  size_t mixed = 0;
  size_t changes = 0;
  uint64_t last = 0;
  const auto begin = std::chrono::steady_clock::now();
  for (size_t n = 0; (n < 200000 || changes < 1000) &&
       ElapsedMs(begin) < 10000u * static_cast<unsigned>(loopback::Slower());
       n++) {
    const All a = InForce(srv.server);
    const uint64_t i = a.limits.body_max_bytes - 5000u;
    mixed += a.timeouts.h1_idle_ms - 6000u != i ||
        a.net_limits.max_connections - 700u != i ||
        a.net_timeouts.proxy_header_ms - 8000u != i;
    changes += i != last;
    last = i;
  }
  stop = true;
  changer.join();
  EXPECT_EQ(mixed, 0u) << "[check: reload-read-whole]";
  EXPECT_GT(changes, 100u) << "too few changes were seen to say anything";
}

// What a reload changes, the connection layer changes at one time: whoever
// accepts a connection has all of it or none. Its own settings are looked at
// from inside each allocation and each release the reload makes: nothing is
// new while the new settings are being made, and all is when the old are let
// go.
struct Watched {
  counting_allocator::Counting counting;
  GHSRV_Allocator allocator{};
  GNIO_Server * net = nullptr;
  std::thread::id by;
  std::atomic<bool> armed{false};
  size_t new_at_allocation = 0;
  size_t old_at_release = 0;
  size_t allocations = 0;
  size_t releases = 0;

  void Look(bool release) {
    if (!armed.load() || std::this_thread::get_id() != by) {
      return;
    }
    GNIO_Limits l;
    GNIO_Timeouts t;
    EXPECT_EQ(gnio_server_limits(net, &l), GNIO_OK);
    EXPECT_EQ(gnio_server_timeouts(net, &t), GNIO_OK);
    const int is_new =
        (l.max_connections == 17 ? 1 : 0) + (t.proxy_header_ms == 3456 ? 1 : 0);
    if (release) {
      releases++;
      old_at_release += is_new != 2 ? 1 : 0;
    } else if (releases == 0) {
      allocations++;
      new_at_allocation += is_new != 0 ? 1 : 0;
    }
  }

  Watched() {
    allocator.ctx = this;
    allocator.malloc_fn = [](void * u, size_t n) {
      Watched * w = static_cast<Watched *>(u);
      w->Look(false);
      return w->counting.allocator.malloc_fn(&w->counting, n);
    };
    allocator.calloc_fn = [](void * u, size_t n, size_t size) {
      Watched * w = static_cast<Watched *>(u);
      w->Look(false);
      return w->counting.allocator.calloc_fn(&w->counting, n, size);
    };
    allocator.realloc_fn = [](void * u, void * p, size_t n) {
      Watched * w = static_cast<Watched *>(u);
      return w->counting.allocator.realloc_fn(&w->counting, p, n);
    };
    allocator.free_fn = [](void * u, void * p) {
      Watched * w = static_cast<Watched *>(u);
      w->Look(true);
      w->counting.allocator.free_fn(&w->counting, p);
    };
  }
};

TEST(Reload, ReachesTheConnectionLayerAsOneChange) {
  Watched w;
  {
    loopback::Server srv;
    srv.config.allocator = &w.allocator;
    srv.Start();
    All next = InForce(srv.server);
    next.limits.body_max_bytes = 1234;
    next.net_limits.max_connections = 17;
    next.net_timeouts.proxy_header_ms = 3456;
    w.net = ghsrv_server_net(srv.server);
    w.by = std::this_thread::get_id();
    w.armed = true;
    EXPECT_EQ(ghsrv_server_reload_settings(srv.server, &next.limits,
                  &next.timeouts, &next.net_limits, &next.net_timeouts),
        GHSRV_OK);
    w.armed = false;
  }
  EXPECT_GT(w.allocations, 0u);
  EXPECT_GT(w.releases, 0u);
  EXPECT_EQ(w.new_at_allocation, 0u) << "[check: reload-net-first]";
  EXPECT_EQ(w.old_at_release, 0u) << "[check: reload-net-last]";
}

// Reloads made all through a stop, which reads the lingering time: a thread
// sanitizer's to judge. A stop reads it once, and what it races is a moment,
// so there are many stops.
TEST(Reload, GoesOnDuringAStop) {
  for (int round = 0; round < 50; round++) {
    loopback::Server srv;
    srv.on_request = AnswerAndRelease;
    srv.Start();
    const GHSRV_Timeouts was = InForce(srv.server).timeouts;
    std::atomic<size_t> made{0};
    std::atomic<bool> stop{false};
    std::vector<std::thread> changers;
    for (unsigned i = 0; i < 3; i++) {
      changers.emplace_back([&, i] {
        GHSRV_Timeouts t = was;
        t.linger_ms = 100 + i;
        while (!stop.load()) {
          EXPECT_EQ(ghsrv_server_reload_settings(
                        srv.server, nullptr, &t, nullptr, nullptr),
              GHSRV_OK);
          made++;
        }
      });
    }
    EXPECT_TRUE(wssock::WaitFor([&] { return made.load() >= 10; }));
    EXPECT_EQ(ghsrv_server_stop(srv.server, 0), GHSRV_OK);
    const size_t before = made.load();
    EXPECT_TRUE(wssock::WaitFor([&] { return made.load() >= before + 10; }));
    stop = true;
    for (std::thread & th : changers) {
      th.join();
    }
    srv.StopAndJoin(0);
  }
}

// A reload refused for want of memory changes nothing, in either library.
TEST(Reload, WithNoMemoryChangesNothing) {
  counting_allocator::Counting counting;
  {
    // Without a thread of its own, whose allocations would be counted too.
    GHSRV_ServerConfig config;
    ghsrv_server_config_default(&config);
    config.handler = [](GHSRV_Request * r, void *) { ghsrv_request_release(r); };
    config.allocator = &counting.allocator;
    GHSRV_Server * server = nullptr;
    ASSERT_EQ(ghsrv_server_create(&config, &server), GHSRV_OK);
    const All was = InForce(server);
    All next = was;
    next.limits.body_max_bytes = 1234;
    next.timeouts.h1_head_ms = 2345;
    next.net_limits.max_connections = 17;
    next.net_timeouts.proxy_header_ms = 3456;
    // This library's block, then what the connection layer holds it in.
    for (long n = 0; n < 2; n++) {
      counting.fail_at = static_cast<long>(counting.allocations.load()) + n;
      EXPECT_EQ(ghsrv_server_reload_settings(server, &next.limits,
                    &next.timeouts, &next.net_limits, &next.net_timeouts),
          GHSRV_ERR_OOM) << n;
      counting.fail_at = -1;
      EXPECT_TRUE(Same(InForce(server), was))
          << n << " [check: reload-oom-partial]";
    }
    EXPECT_EQ(ghsrv_server_reload_settings(server, &next.limits,
                  &next.timeouts, &next.net_limits, &next.net_timeouts),
        GHSRV_OK);
    EXPECT_TRUE(Same(InForce(server), next));
    EXPECT_EQ(counts::Destroy(server, nullptr), GHSRV_OK);
  }
  EXPECT_EQ(counting.allocations.load(), counting.frees.load())
      << "[check: reload-refused-block]";
}

// A stop takes the lingering time in force when it is asked for, to bound
// how long the connection layer waits past the drain.
TEST(Reload, AStopTakesTheLingeringTimeInForce) {
  loopback::Server srv;
  srv.on_request = AnswerAndRelease;
  srv.config.timeouts.linger_ms = 30000;
  srv.Start();
  // Open, and never closing its side: the staged close waits for it.
  Client c;
  ASSERT_TRUE(c.Connect(srv.port));
  ASSERT_TRUE(c.Send(kGet));
  ASSERT_TRUE(c.ReadUntil(
      [](const std::string & g) { return HasResponses(g, 1); }));
  GHSRV_Timeouts t = InForce(srv.server).timeouts;
  t.linger_ms = 50;
  ASSERT_EQ(
      ghsrv_server_reload_settings(srv.server, nullptr, &t, nullptr, nullptr),
      GHSRV_OK);
  // A drain long enough for the idle connection to be closed in stages; past
  // it the connection layer waits for the lingering time the server is told.
  const auto begin = std::chrono::steady_clock::now();
  srv.StopAndJoin(200);
  EXPECT_LT(ElapsedMs(begin), 2000u) << "[check: reload-stop-linger]";
}

// Reloading holds no memory, however often it is done, while connections are
// being accepted.
TEST(Reload, AFloodOfReloadsHoldsNoMemory) {
  counting_allocator::Counting counting;
  {
    loopback::Server srv;
    srv.on_request = AnswerAndRelease;
    srv.config.allocator = &counting.allocator;
    srv.Start();
    All all = InForce(srv.server);
    std::atomic<bool> stop{false};
    std::thread clients([&] {
      while (!stop.load()) {
        Client c;
        if (!c.Connect(srv.port) || !c.Send(kGet) ||
            !c.ReadUntil([](const std::string & g) {
              return HasResponses(g, 1);
            })) {
          ADD_FAILURE() << "a request failed during reloads";
          return;
        }
      }
    });
    All other = all;
    other.limits.body_max_bytes = 1u << 20;
    other.timeouts.h1_idle_ms = 16000;
    for (int i = 0; i < 100000; i++) {
      All & next = i % 2 == 0 ? other : all;
      ASSERT_EQ(ghsrv_server_reload_settings(srv.server, &next.limits,
                    &next.timeouts, &next.net_limits, &next.net_timeouts),
          GHSRV_OK);
    }
    stop = true;
    clients.join();
    // With no connection being made, what is held is the reloads' alone.
    for (int i = 0; i < 2000 && srv.Stats().connections != 0; i++) {
      std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
    const size_t before = counting.in_use.load();
    for (int i = 0; i < 1000; i++) {
      ASSERT_EQ(ghsrv_server_reload_settings(srv.server, &all.limits,
                    &all.timeouts, &all.net_limits, &all.net_timeouts),
          GHSRV_OK);
    }
    // Each reload's event holds a little until a loop has told of it.
    for (int i = 0; i < 2000 && counting.in_use.load() > before; i++) {
      std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
    // At most: what the last connection held may still be on its way back.
    EXPECT_LE(counting.in_use.load(), before) << "[check: reload-memory]";
  }
  EXPECT_EQ(counting.allocations.load(), counting.frees.load());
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
