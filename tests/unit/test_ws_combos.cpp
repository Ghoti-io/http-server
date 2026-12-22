/**
 * @file
 *
 * The WebSocket carriers in combination with the rest of the server, over
 * real sockets: the Origin check against the effective scheme and authority
 * (behind a trusted proxy, and from one that is not trusted), a PROXY
 * listener, TLS, the memory budget under pressure, the request clocks that
 * stop at the switch and the write clocks that go on, reload, and a stop
 * with every kind of connection open at once.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include "../counts.h"
#include "../ws_sock.h"

#include <cctype>
#include <ctime>
#include <memory>
#include <string>
#include <vector>

namespace {

using namespace wssock;

// Sends @p handshake and reads the head of the answer; its status line.
std::string Ask(WsServer & t, const std::string & handshake) {
  Client c;
  if (!c.Connect(t.srv.port) || !c.Send(handshake) || !c.ReadUntil(HeadIn)) {
    return "";
  }
  return StatusLine(c.got);
}

// ---- The Origin check ----------------------------------------------------------------

TEST(WsOrigin, AnAbsentOriginIsAccepted) {
  WsServer t;
  t.Start();
  EXPECT_EQ(Ask(t, Handshake()), "HTTP/1.1 101 Switching Protocols")
      << "[check: ws-sock-origin-absent]";
}

TEST(WsOrigin, ASameOriginIsAcceptedAndTheHookIsNotAsked) {
  WsServer t;
  t.seen.origin_decides = [](const std::string &) { return false; };
  t.Start();
  EXPECT_EQ(Ask(t, Handshake("Origin: http://example.com\r\n")),
      "HTTP/1.1 101 Switching Protocols");
  EXPECT_EQ(t.seen.origin_asked, 0) << "[check: ws-sock-origin-hook-for-same]";
  // The default port and the case of the host are the same origin.
  EXPECT_EQ(Ask(t, Handshake("Origin: HTTP://Example.COM:80\r\n")),
      "HTTP/1.1 101 Switching Protocols");
  EXPECT_EQ(t.seen.origin_asked, 0);
}

TEST(WsOrigin, ACrossOriginIsRefused403WithNoHookAndTheHandlerNeverSeesIt) {
  WsServer t;
  t.Start();
  Client c;
  ASSERT_TRUE(c.Connect(t.srv.port));
  ASSERT_TRUE(c.Send(Handshake("Origin: http://evil.example\r\n")));
  ASSERT_TRUE(c.ReadToEnd()) << "[check: ws-sock-origin-cross-403] the connection stayed open";
  EXPECT_EQ(StatusLine(c.got), "HTTP/1.1 403 Forbidden");
  EXPECT_NE(c.got.find("Connection: close"), std::string::npos);
  EXPECT_EQ(c.got.find("Sec-WebSocket-Accept"), std::string::npos);
  EXPECT_EQ(t.seen.accepted, 0);
  EXPECT_TRUE(t.seen.WaitRefused(1));
  // Neither the scheme, nor the port, nor "null" makes it the same.
  EXPECT_EQ(Ask(t, Handshake("Origin: https://example.com\r\n")),
      "HTTP/1.1 403 Forbidden");
  EXPECT_EQ(Ask(t, Handshake("Origin: http://example.com:81\r\n")),
      "HTTP/1.1 403 Forbidden");
  EXPECT_EQ(Ask(t, Handshake("Origin: null\r\n")), "HTTP/1.1 403 Forbidden");
}

TEST(WsOrigin, TheHooksAnswerDecidesACrossOrigin) {
  WsServer t;
  t.seen.origin_decides = [](const std::string & o) {
    return o == "http://friend.example";
  };
  t.Start();
  EXPECT_EQ(Ask(t, Handshake("Origin: http://friend.example\r\n")),
      "HTTP/1.1 101 Switching Protocols")
      << "[check: ws-sock-origin-hook-yes]";
  EXPECT_EQ(Ask(t, Handshake("Origin: http://evil.example\r\n")),
      "HTTP/1.1 403 Forbidden")
      << "[check: ws-sock-origin-hook-no]";
  ASSERT_EQ(t.seen.origins.size(), 2u);
  EXPECT_EQ(t.seen.origins[0], "http://friend.example");
  EXPECT_EQ(t.seen.origins[1], "http://evil.example");
}

// A listener behind a TLS-terminating proxy: its own scheme is http, and the
// scheme of the request is the proxy's `proto`.
struct ProxyTrust {
  GNIO_AddressPrefix proxy;
  GHSRV_ListenerConfig config;

  explicit ProxyTrust(
      const char * address = "127.0.0.0", unsigned bits = 8) {
    std::memset(&proxy, 0, sizeof proxy);
    EXPECT_EQ(gcu_socket_address_parse(&proxy.address, address, 0),
        GCU_SOCKET_OK);
    proxy.bits = bits;
    ghsrv_listener_config_default(&config);
    config.trust.proxies = &proxy;
    config.trust.proxy_count = 1;
    config.trust.syntax = GHSRV_FORWARDED_FORWARDED;
    // The proxy ends the TLS: the scheme and the host it forwards are the
    // request's, whatever the listener itself speaks.
    config.trust.gateway = 1;
  }
};

struct Proxied : ProxyTrust {
  WsServer ws;
  using ProxyTrust::ProxyTrust;
  void Start() { ws.Start(&config); }
};

const char kForwardedHttps[] = "Forwarded: proto=https;host=app.example\r\n";

TEST(WsOrigin, BehindATrustedTlsProxyTheOriginIsComparedWithTheForwardedScheme) {
  Proxied p;
  p.Start();
  Client c;
  ASSERT_TRUE(c.Connect(p.ws.srv.port));
  ASSERT_TRUE(c.Send(Handshake(std::string(kForwardedHttps) +
      "Origin: https://app.example\r\n")));
  ASSERT_TRUE(c.ReadUntil(HeadIn));
  EXPECT_EQ(StatusLine(c.got), "HTTP/1.1 101 Switching Protocols")
      << "[check: ws-sock-origin-forwarded-scheme]";
  ASSERT_TRUE(p.ws.seen.WaitAccepted(1));
  EXPECT_EQ(p.ws.seen.accepts[0], "h1 https app.example /chat");
  // The listener's scheme is not the request's: the same origin over http is
  // another origin, whatever the listener serves.
  EXPECT_EQ(Ask(p.ws, Handshake(std::string(kForwardedHttps) +
      "Origin: http://app.example\r\n")),
      "HTTP/1.1 403 Forbidden");
}

TEST(WsOrigin, AnUnlistedPeersForwardedFieldsAreNotBelieved) {
  Proxied p("10.0.0.0", 8); // the test's own client is 127.0.0.1
  p.Start();
  EXPECT_EQ(Ask(p.ws, Handshake(std::string(kForwardedHttps) +
      "Origin: https://app.example\r\n")),
      "HTTP/1.1 403 Forbidden")
      << "[check: ws-sock-origin-forwarded-unlisted]";
  EXPECT_EQ(p.ws.seen.accepted, 0);
}

// ---- The matrix, over each way a handshake can arrive --------------------------

// The effective scheme and authority a request arrives with, and how it is
// sent.
enum class Way { H1Clear, H2Clear, H1Tls, H2Tls, H1Proxy, H2Proxy };

struct Row {
  const char * name;
  std::vector<std::string> origins; ///< The Origin fields sent.
  bool hook;                        ///< The hook's answer, when asked.
  int status;                       ///< 101 for accepted (200 over h2).
  int asked;                        ///< Times the hook is asked.
};

std::vector<Row> Rows(const std::string & scheme, const std::string & name,
    const std::string & port) {
  const std::string host = name + port;
  const std::string mine = scheme + "://" + host;
  const std::string other = scheme == "https" ? "http" : "https";
  const std::string usual = scheme == "https" ? "443" : "80";
  std::string upper = host;
  for (char & c : upper) {
    c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
  }
  return {
      {"none", {}, false, 101, 0},
      {"same", {mine}, false, 101, 0},
      {"the port written", {port.empty() ? mine + ":" + usual : mine}, false,
          101, 0},
      {"the port elided", {scheme + "://" + name}, false,
          port.empty() ? 101 : 403, port.empty() ? 0 : 1},
      {"host in capitals", {scheme + "://" + upper}, false, 101, 0},
      {"trailing dot", {scheme + "://" + name + "." + port}, false,
          name.front() == '[' ? 403 : 101, name.front() == '[' ? 1 : 0},
      {"another IPv6 literal", {scheme + "://[::2]" + port}, false, 403, 1},
      {"another port", {scheme + "://" + name + ":81"}, false, 403, 1},
      {"another scheme", {other + "://" + host}, false, 403, 1},
      {"null", {"null"}, false, 403, 1},
      {"empty", {""}, false, 403, 1},
      {"with a path", {mine + "/x"}, false, 403, 1},
      {"not ASCII", {scheme + "://ex\xc3\xa4mple.com"}, false, 403, 1},
      {"two fields", {mine, mine}, false, 400, 0},
      {"the hook allows", {"http://friend.example"}, true, 101, 1},
      {"the hook refuses", {"http://evil.example"}, false, 403, 1},
  };
}

// Sends one row's handshake and says what status answered it.
int Answered(Way way, uint16_t port, const std::string & host,
    const Row & row) {
  const bool proxy = way == Way::H1Proxy || way == Way::H2Proxy;
  h2rig::Fields origins;
  const std::string forwarded = "proto=https;host=\"" + host + "\"";
  std::string lines =
      proxy ? "Forwarded: " + forwarded + "\r\n" : std::string();
  for (const std::string & o : row.origins) {
    origins.push_back({"origin", o});
    lines += "Origin: " + o + "\r\n";
  }
  if (proxy) {
    origins.push_back({"forwarded", forwarded});
  }
  if (way == Way::H1Clear || way == Way::H1Proxy) {
    Client c;
    if (!c.Connect(port) ||
        !c.Send(Handshake(lines, proxy ? "example.com" : host)) ||
        !c.ReadUntil(HeadIn)) {
      return 0;
    }
    return std::atoi(c.got.c_str() + 9);
  }
  if (way == Way::H1Tls) {
    tls_loopback::Client c;
    tls_loopback::Offer o;
    o.alpn = {"http/1.1"};
    if (!c.Connect(port, o) || !c.Send(Handshake(lines, host)) ||
        !TlsHeadIn(c)) {
      return 0;
    }
    return std::atoi(c.got.c_str() + 9);
  }
  auto over_h2 = [&](auto & h) {
    if (!h.Start(port)) {
      return 0;
    }
    if (!proxy) {
      h.authority_override = host;
    }
    const int status = std::atoi(h.OpenTunnel(1, "/chat", origins).c_str());
    return status == 200 ? 101 : status;
  };
  if (way == Way::H2Tls) {
    H2Tls h;
    return over_h2(h);
  }
  H2Plain h;
  return over_h2(h);
}

// @p with_port: the request's authority carries the port it was sent to.
void Matrix(Way way, const std::string & scheme, const std::string & name,
    bool with_port, const GHSRV_ListenerConfig * config) {
  WsServer t;
  std::atomic<bool> allow{false};
  t.seen.origin_decides = [&](const std::string &) { return allow.load(); };
  t.Start(config);
  const std::string port =
      with_port ? ":" + std::to_string(t.srv.port) : std::string();
  int asked = 0;
  for (const Row & row : Rows(scheme, name, port)) {
    allow = row.hook;
    EXPECT_EQ(Answered(way, t.srv.port, name + port, row), row.status)
        << "way " << static_cast<int>(way) << ": " << row.name
        << " [check: origin-matrix]";
    int now = 0;
    {
      std::lock_guard<std::mutex> g(t.seen.lock);
      now = t.seen.origin_asked;
    }
    EXPECT_EQ(now - asked, row.asked)
        << "way " << static_cast<int>(way) << ": " << row.name;
    asked = now;
  }
}

TEST(WsOrigin, TheMatrixInClearText) {
  for (const char * name : {"example.com", "[::1]"}) {
    Matrix(Way::H1Clear, "http", name, false, nullptr);
    Matrix(Way::H2Clear, "http", name, false, nullptr);
  }
}

TEST(WsOrigin, TheMatrixOverTls) {
  tls_loopback::ServerTls tls;
  GHSRV_ListenerConfig config;
  ghsrv_listener_config_default(&config);
  config.tls = &tls.settings;
  Matrix(Way::H1Tls, "https", "toy.test", true, &config);
  Matrix(Way::H2Tls, "https", "toy.test", true, &config);
}

// Behind a proxy that ends the TLS, the request's own scheme and host are what
// is compared, although the listener is in clear text.
TEST(WsOrigin, TheMatrixBehindATlsTerminatingProxy) {
  ProxyTrust p;
  Matrix(Way::H1Proxy, "https", "app.example", false, &p.config);
  Matrix(Way::H2Proxy, "https", "app.example", false, &p.config);
}

// ---- A PROXY listener and TLS ------------------------------------------------------------

struct ProxyListener {
  GNIO_AddressPrefix source;
  GHSRV_ListenerConfig config;
  WsServer ws;
  ProxyListener() {
    std::memset(&source, 0, sizeof source);
    EXPECT_EQ(gcu_socket_address_parse(&source.address, "127.0.0.0", 0),
        GCU_SOCKET_OK);
    source.bits = 8;
    ghsrv_listener_config_default(&config);
    config.net.proxy_protocol = true;
    config.net.proxy_sources = &source;
    config.net.proxy_source_count = 1;
  }
};

TEST(WsCombos, BehindAProxyHeaderTheClientIsWhoTheHeaderSaysAndAMissingHeaderIsNoConnection) {
  ProxyListener p;
  p.ws.Start(&p.config);
  Client c;
  ASSERT_TRUE(c.Connect(p.ws.srv.port));
  ASSERT_TRUE(c.Send("PROXY TCP4 198.51.100.7 198.51.100.9 5555 80\r\n" +
      Handshake()));
  ASSERT_TRUE(c.ReadUntil(HeadIn));
  EXPECT_EQ(StatusLine(c.got), "HTTP/1.1 101 Switching Protocols");
  ASSERT_TRUE(c.Send(wsrig::text("via proxy")));
  auto frames = FramesAfterHead(c, 1);
  ASSERT_EQ(frames.size(), 1u);
  EXPECT_EQ(frames[0].payload, "via proxy");
  ASSERT_TRUE(p.ws.seen.WaitAccepted(1));
  EXPECT_EQ(p.ws.seen.clients[0].substr(0, 12), "198.51.100.7")
      << "[check: ws-sock-proxy-client]";
  // No header, no WebSocket: the connection is not served.
  Client bare;
  ASSERT_TRUE(bare.Connect(p.ws.srv.port));
  (void)bare.Send(Handshake());
  (void)bare.ReadToEnd(5000);
  EXPECT_EQ(bare.got.find("101"), std::string::npos);
  EXPECT_EQ(p.ws.seen.accepted, 1);
}

TEST(WsCombos, ProxyTlsAndAWebSocketAgreeOnTheSchemeTheClientAndTheOrigin) {
  tls_loopback::ServerTls tls;
  ProxyListener p;
  p.config.tls = &tls.settings;
  p.ws.Start(&p.config);
  tls_loopback::Client c;
  c.preamble = "PROXY TCP4 198.51.100.7 198.51.100.9 5555 443\r\n";
  tls_loopback::Offer o;
  o.alpn = {"http/1.1"};
  ASSERT_TRUE(c.Connect(p.ws.srv.port, o));
  ASSERT_TRUE(c.Send(Handshake("Origin: https://toy.test\r\n", "toy.test")));
  ASSERT_TRUE(TlsHeadIn(c));
  EXPECT_EQ(StatusLine(c.got), "HTTP/1.1 101 Switching Protocols")
      << "[check: ws-sock-wss-origin-https]";
  ASSERT_TRUE(p.ws.seen.WaitAccepted(1));
  EXPECT_EQ(p.ws.seen.accepts[0], "h1 https toy.test /chat");
  EXPECT_EQ(p.ws.seen.clients[0].substr(0, 12), "198.51.100.7");
  ASSERT_TRUE(c.Send(wsrig::text("wss")));
  auto frames = TlsFrames(c, 1);
  ASSERT_EQ(frames.size(), 1u);
  EXPECT_EQ(frames[0].payload, "wss");
}

// ---- The budget ----------------------------------------------------------------------------

TEST(WsCombos, AnUpgradePressedBeforeTheAnswerIsRefused503AndAnOpenWebSocketGoesOn) {
  WsServer t;
  t.srv.config.net_limits.budget_bytes = 8u << 20;
  GNIO_Budget * budget = nullptr;
  t.seen.before_accept = [&] {
    // The second upgrade presses the budget between the hook and its answer.
    if (t.seen.upgrades >= 2) {
      (void)gnio_budget_set_pressure(budget, 1);
    }
  };
  t.Start();
  budget = gnio_server_budget(ghsrv_server_net(t.srv.server));
  Client open;
  ASSERT_TRUE(open.Connect(t.srv.port));
  ASSERT_TRUE(open.Send(Handshake()));
  ASSERT_TRUE(open.ReadUntil(HeadIn));
  ASSERT_TRUE(t.seen.WaitReading(1));
  Client late;
  ASSERT_TRUE(late.Connect(t.srv.port));
  ASSERT_TRUE(late.Send(Handshake()));
  ASSERT_TRUE(late.ReadToEnd()) << "[check: ws-sock-upgrade-pressed-h1] the connection stayed open";
  EXPECT_EQ(StatusLine(late.got), "HTTP/1.1 503 Service Unavailable");
  EXPECT_NE(late.got.find("Connection: close"), std::string::npos);
  EXPECT_TRUE(t.seen.WaitRefused(1));
  // The WebSocket that was open is not torn down to fit.
  ASSERT_TRUE(open.Send(wsrig::text("still open")));
  auto frames = FramesAfterHead(open, 1);
  ASSERT_EQ(frames.size(), 1u);
  EXPECT_EQ(frames[0].payload, "still open");
  ASSERT_EQ(gnio_budget_set_pressure(budget, GNIO_BUDGET_PRESSURE_DEFAULT), GNIO_OK);
}

// ---- Clocks ---------------------------------------------------------------------------------

TEST(WsCombos, NoRequestClockRunsOnAnUpgradedConnection) {
  WsServer t;
  t.srv.config.timeouts.h1_head_ms = 200;
  t.srv.config.timeouts.h1_idle_ms = 200;
  t.srv.config.timeouts.body_stall_ms = 200;
  t.Start();
  Client c;
  ASSERT_TRUE(c.Connect(t.srv.port));
  ASSERT_TRUE(c.Send(Handshake()));
  ASSERT_TRUE(c.ReadUntil(HeadIn));
  // Silence for several times every request clock.
  (void)c.ReadSome(1200);
  ASSERT_FALSE(c.closed || c.reset) << "[check: ws-sock-h1-no-request-clocks]";
  ASSERT_TRUE(c.Send(wsrig::text("still here")));
  auto frames = FramesAfterHead(c, 1);
  ASSERT_EQ(frames.size(), 1u);
  EXPECT_EQ(frames[0].payload, "still here");
}

TEST(WsCombos, AClientThatDoesNotReadIsEndedByTheWriteStallClock) {
  WsServer t;
  t.seen.push_messages = 64;
  t.seen.push_size = 131072;
  t.srv.config.timeouts.write_stall_ms = 300;
  t.srv.config.timeouts.write_rate_grace_ms = 100;
  t.srv.config.timeouts.write_rate_window_ms = 300;
  t.Start();
  Client c;
  c.rcvbuf = 4096;
  ASSERT_TRUE(c.Connect(t.srv.port));
  ASSERT_TRUE(c.Send(Handshake()));
  // Reads the head and then nothing: the server's output stops being taken.
  ASSERT_TRUE(c.ReadUntil(HeadIn));
  ASSERT_TRUE(t.seen.WaitCloses(1, 15000)) << "[check: ws-sock-h1-write-stall]";
  EXPECT_EQ(t.seen.closes[0], 1006);
}

TEST(WsCombos, AClientThatReadsBelowTheRateFloorIsEndedByIt) {
  WsServer t;
  t.seen.push_messages = 64;
  t.seen.push_size = 131072;
  t.srv.config.timeouts.write_stall_ms = 60000;
  t.srv.config.timeouts.write_rate_grace_ms = 100;
  t.srv.config.timeouts.write_rate_window_ms = 300;
  t.srv.config.timeouts.write_min_bytes_per_second = 1000000;
  t.Start();
  Client c;
  c.rcvbuf = 4096;
  ASSERT_TRUE(c.Connect(t.srv.port));
  ASSERT_TRUE(c.Send(Handshake()));
  // A byte stream that never stops, at a rate far under the floor: some
  // bytes always move, so only the floor can end it.
  bool ended = false;
  for (int i = 0; i < 400 && !ended; i++) {
    loopback::End e = c.ReadSome(50);
    if (e == loopback::End::kClosed || e == loopback::End::kReset) {
      ended = true;
    }
    c.got.clear();
    std::this_thread::sleep_for(std::chrono::milliseconds(60));
  }
  ASSERT_TRUE(t.seen.WaitCloses(1, 15000)) << "[check: ws-sock-h1-rate-floor]";
  EXPECT_EQ(t.seen.closes[0], 1006);
}

// ---- Reload and stop --------------------------------------------------------------------------

struct TlsFix {
  tls_loopback::ServerTls tls;
  GHSRV_ListenerConfig config;
  WsServer ws;
  TlsFix() {
    ghsrv_listener_config_default(&config);
    config.tls = &tls.settings;
  }
  void Start() { ws.Start(&config); }
};

TEST(WsCombos, AReloadThatDropsANameIs421OnANewTunnelAndTheOpenTunnelIsUntouched) {
  TlsFix f;
  f.Start();
  H2Tls h;
  ASSERT_TRUE(h.Start(f.ws.srv.port));
  ASSERT_EQ(h.OpenTunnel(1), "200");
  static tls_loopback::ServerTls next;
  next.Only(2); // other.test alone
  ASSERT_EQ(ghsrv_server_reload_tls(f.ws.srv.server, f.ws.srv.listener,
                &next.settings),
      GHSRV_OK);
  // The open connection keeps the certificate it was made with, which does
  // not cover the name the new listener serves.
  h.authority_override = "other.test:" + std::to_string(f.ws.srv.port);
  EXPECT_EQ(h.OpenTunnel(3), "421") << "[check: ws-sock-h2-reload-421]";
  // The application may hear of the first after its client has.
  ASSERT_TRUE(f.ws.seen.WaitAccepted(1));
  EXPECT_EQ(f.ws.seen.accepted, 1);
  h.authority_override.clear();
  ASSERT_TRUE(h.SendWs(1, wsrig::text("untouched")));
  ASSERT_TRUE(h.WaitFrames(1, 1));
  EXPECT_EQ(h.Frames(1)[0].payload, "untouched");
  // A new connection is served by the new settings: the new name answers.
  H2Tls g;
  g.link.name = "other.test";
  ASSERT_TRUE(g.Start(f.ws.srv.port));
  EXPECT_EQ(g.OpenTunnel(1), "200");
}

TEST(WsCombos, AStopWithARequestAnH1WebSocketAndAnH2TunnelOpenAtOnce) {
  TlsFix f;
  f.Start();
  H2Tls h;
  ASSERT_TRUE(h.Start(f.ws.srv.port));
  ASSERT_EQ(h.OpenTunnel(1), "200");
  tls_loopback::Client w;
  tls_loopback::Offer o;
  o.alpn = {"http/1.1"};
  ASSERT_TRUE(w.Connect(f.ws.srv.port, o));
  ASSERT_TRUE(w.Send(Handshake("", "toy.test:" + std::to_string(f.ws.srv.port))));
  ASSERT_TRUE(TlsHeadIn(w));
  ASSERT_TRUE(f.ws.seen.WaitReading(2));
  // An ordinary request the application has not answered.
  tls_loopback::Client r;
  ASSERT_TRUE(r.Connect(f.ws.srv.port, o));
  ASSERT_TRUE(r.Send("GET /plain HTTP/1.1\r\nHost: toy.test:" +
      std::to_string(f.ws.srv.port) + "\r\n\r\n"));
  GHSRV_Request * pending = f.ws.srv.inbox.Take();
  ASSERT_NE(pending, nullptr);
  ASSERT_EQ(ghsrv_server_stop(f.ws.srv.server, 30000), GHSRV_OK);
  ASSERT_TRUE(h.WaitFrames(1, 1)) << "[check: ws-sock-stop-mixed-h2]";
  EXPECT_EQ(h.Frames(1)[0].code(), 1001);
  auto wframes = TlsFrames(w, 1);
  ASSERT_EQ(wframes.size(), 1u) << "[check: ws-sock-stop-mixed-h1]";
  EXPECT_EQ(wframes[0].code(), 1001);
  // Both end as a Close is answered, and the request is still owed an answer.
  ASSERT_TRUE(h.SendWs(1, wsrig::close_frame(1001)));
  ASSERT_TRUE(h.Send(h2rig::Data(1, "", true)));
  ASSERT_TRUE(w.Send(wsrig::close_frame(1001)));
  EXPECT_TRUE(w.ReadToEnd(8000));
  GHSRV_ResponseHead head{};
  head.status = 200;
  head.declares_length = 1;
  head.content_length = 4;
  ASSERT_EQ(ghsrv_request_respond(pending, &head, 0, nullptr), GHSRV_OK);
  ASSERT_EQ(ghsrv_request_write(pending, "done", 4, 1, nullptr), GHSRV_OK);
  ghsrv_request_release(pending);
  ASSERT_TRUE(r.ReadResponses(1));
  EXPECT_EQ(r.got.rfind("HTTP/1.1 200", 0), 0u);
  ASSERT_TRUE(f.ws.seen.WaitCloses(2));
}

// ---- Many at once, and what is still held -------------------------------------

// Ten thousand idle WebSockets, a hundred to a connection: a stop tells every
// one 1001, and is over within its drain.
TEST(WsCombos, AStopEndsTenThousandIdleWebSocketsWithinTheDrain) {
  WsServer t;
  // Idle for as long as the test lasts.
  t.srv.config.timeouts.ws_ping_interval_ms = 600000;
  t.srv.config.timeouts.ws_idle_ms = 1200000;
  t.Start();
  std::vector<std::unique_ptr<H2Plain>> clients;
  for (int c = 0; c < 100; c++) {
    clients.push_back(std::make_unique<H2Plain>());
    H2Plain & h = *clients.back();
    ASSERT_TRUE(h.Start(t.srv.port)) << c;
    std::string heads;
    for (uint32_t i = 0; i < 100; i++) {
      heads += h2rig::Headers(2 * i + 1, h.ConnectFields(), false);
    }
    ASSERT_TRUE(h.Send(heads));
    ASSERT_TRUE(h.Pump([&] { return !h.wire.Sections(199).empty(); })) << c;
  }
  ASSERT_TRUE(t.seen.WaitAccepted(10000, 60000));
  const uint64_t drain = 20000;
  const auto t0 = std::chrono::steady_clock::now();
  ASSERT_EQ(ghsrv_server_stop(t.srv.server, drain), GHSRV_OK);
  size_t told = 0;
  for (auto & h : clients) {
    (void)h->Pump([&] {
      size_t n = 0;
      for (uint32_t i = 0; i < 100; i++) {
        n += h->Frames(2 * i + 1).empty() ? 0 : 1;
      }
      return n == 100;
    });
    for (uint32_t i = 0; i < 100; i++) {
      auto frames = h->Frames(2 * i + 1);
      told += !frames.empty() && frames[0].code() == 1001 ? 1 : 0;
    }
  }
  EXPECT_EQ(told, 10000u) << "[check: stop-tells-them-all]";
  ASSERT_EQ(ghsrv_server_join(t.srv.server), GHSRV_OK);
  t.srv.stopped = true;
  EXPECT_LT(std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - t0)
                .count(),
      static_cast<long long>(drain + 10000));
  EXPECT_TRUE(t.seen.WaitCloses(10000));
}

TEST(WsCombos, AServerIsNotDestroyedUnderAHeldWebSocket) {
  WsServer t;
  t.seen.hold = true;
  t.Start();
  Client c;
  ASSERT_TRUE(c.Connect(t.srv.port));
  ASSERT_TRUE(c.Send(Handshake()));
  ASSERT_TRUE(c.ReadUntil(HeadIn));
  ASSERT_TRUE(WaitFor([&] { return t.seen.Held() == 1; }));
  t.srv.StopAndJoin(100);
  size_t outstanding = 0;
  EXPECT_EQ(counts::Destroy(t.srv.server, &outstanding),
      GHSRV_ERR_REFUSED)
      << "[check: destroy-under-a-websocket]";
  EXPECT_EQ(outstanding, 1u);
  t.seen.ReleaseHeld();
}

TEST(WsCombos, AClientCertificateIsOnAWebSocketsRecord) {
  TlsFix f;
  GNIO_TlsRef * trust = nullptr;
  ASSERT_EQ(gnio_tls_ref_create(nullptr, tls_files::pki().trust,
                [](void *, void *) {}, nullptr, &trust),
      GNIO_OK);
  f.tls.config.client_auth = GTLS_CLIENT_AUTH_REQUEST;
  f.tls.settings.trust = trust;
  f.ws.seen.hold = true;
  f.Start();
  H2Tls h;
  h.link.certificate = true;
  ASSERT_TRUE(h.Start(f.ws.srv.port));
  ASSERT_EQ(h.OpenTunnel(1), "200");
  tls_loopback::Client w;
  tls_loopback::Offer o;
  o.alpn = {"http/1.1"};
  o.certificate = true;
  ASSERT_TRUE(w.Connect(f.ws.srv.port, o));
  ASSERT_TRUE(w.Send(Handshake("", "toy.test:" + std::to_string(f.ws.srv.port))));
  ASSERT_TRUE(TlsHeadIn(w));
  ASSERT_TRUE(WaitFor([&] { return f.ws.seen.Held() == 2; }));
  std::lock_guard<std::mutex> g(f.ws.seen.lock);
  for (GHSRV_Request * r : f.ws.seen.held) {
    const GHSRV_TlsInfo * info = ghsrv_request_tls(r);
    ASSERT_NE(info, nullptr);
    EXPECT_EQ(info->client_auth, GTLS_CLIENT_AUTH_AUTHENTICATED)
        << "[check: websocket-client-record]";
    EXPECT_GE(info->client_chain.count, 1u);
  }
  gnio_tls_ref_release(trust);
}

TEST(WsCombos, ATunnelOnAResumedSessionIsHeldToItsCertificate) {
  TlsFix f;
  f.Start();
  GTLS_TicketKey key{};
  std::memset(key.name, 1, sizeof key.name);
  std::memset(key.key, 2, sizeof key.key);
  const int64_t now = static_cast<int64_t>(std::time(nullptr));
  key.not_before = now - 10;
  key.not_after = now + 3600;
  ASSERT_EQ(ghsrv_server_rotate_ticket_key(
                f.ws.srv.server, f.ws.srv.listener, &key, now),
      GHSRV_OK);
  GTLS_Session * session = nullptr;
  {
    H2Tls first;
    ASSERT_TRUE(first.Start(f.ws.srv.port));
    ASSERT_EQ(first.OpenTunnel(1), "200");
    ASSERT_GE(gtls_conn_session_count(first.link.c.conn), 1u);
    ASSERT_EQ(gtls_conn_session(first.link.c.conn, 0, &session), GTLS_OK);
  }
  H2Tls h;
  h.link.session = session;
  ASSERT_TRUE(h.Start(f.ws.srv.port));
  ASSERT_TRUE(gtls_conn_resumed(h.link.c.conn));
  h.authority_override = "other.test:" + std::to_string(f.ws.srv.port);
  EXPECT_EQ(h.OpenTunnel(1), "421") << "[check: resumed-tunnel-421]";
  h.authority_override.clear();
  EXPECT_EQ(h.OpenTunnel(3), "200");
  gtls_session_free(session);
}

} // namespace

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
