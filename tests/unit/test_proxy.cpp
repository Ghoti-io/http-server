/**
 * @file
 *
 * Listed proxies on real sockets: what a request says of its client, scheme
 * and authority, who is believed, a trusted gateway, and how a proxy's
 * connections are capped.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "h2_rig.h"
#include "tls_loopback.h"
#include "ws_sock.h"

#include <atomic>
#include <thread>

namespace {

// A server on 127.0.0.1 that lists a proxy, and what its requests carried.
struct Proxied {
  GNIO_AddressPrefix proxy;
  GHSRV_ListenerConfig config;
  tls_loopback::ServerTls tls;
  loopback::Server srv;

  // @p address/@p bits is the prefix listed; the test's own clients come
  // from 127.0.0.1.
  explicit Proxied(GHSRV_ForwardedSyntax syntax = GHSRV_FORWARDED_FORWARDED,
      const char * address = "127.0.0.0", unsigned bits = 8) {
    std::memset(&proxy, 0, sizeof proxy);
    EXPECT_EQ(gcu_socket_address_parse(&proxy.address, address, 0),
        GCU_SOCKET_OK);
    proxy.bits = bits;
    ghsrv_listener_config_default(&config);
    config.trust.proxies = &proxy;
    config.trust.proxy_count = 1;
    config.trust.syntax = syntax;
  }
  void Start() {
    srv.Start(&config);
  }
};

// What a request said, as "source|node|address|scheme|authority".
std::string Said(GHSRV_Request * r) {
  GHSRV_ClientInfo info;
  EXPECT_EQ(ghsrv_request_client(r, &info), GHSRV_OK);
  std::string s = info.source == GHSRV_CLIENT_DIRECT ? "direct"
      : info.source == GHSRV_CLIENT_FORWARDED        ? "forwarded"
                                                     : "x";
  s += "|" + std::string(info.node ? info.node : "-") + "|";
  if (info.has_address) {
    char text[GCU_SOCKET_ADDRESS_STRING_MAX];
    EXPECT_EQ(gcu_socket_address_format(&info.address, text, sizeof text),
        GCU_SOCKET_OK);
    std::string a = text;
    // The port a direct client used is the system's choice.
    if (info.source == GHSRV_CLIENT_DIRECT) {
      a = a.substr(0, a.rfind(':'));
    }
    s += a;
  } else {
    s += "-";
  }
  const GHSRV_RequestHead * h = ghsrv_request_head(r);
  s += "|" + std::string(ghsrv_request_scheme(r)) + "|" +
      std::string(h->authority ? h->authority : "", h->authority_len);
  return s;
}

std::string Status(const std::string & s) {
  return s.substr(0, s.find("\r\n"));
}

// Sends @p request and gives what the handler was told of it, or the status
// line of the refusal.
std::string Ask(Proxied & p, const std::string & request) {
  loopback::Client c;
  EXPECT_TRUE(c.Connect(p.srv.port));
  EXPECT_TRUE(c.Send(request));
  GHSRV_Request * r = nullptr;
  for (int i = 0; i < 2000 && r == nullptr && !c.closed; i++) {
    r = p.srv.inbox.Take(5);
    if (r == nullptr) {
      (void)c.ReadSome(0);
    }
  }
  if (r == nullptr) {
    (void)c.ReadToEnd();
    return Status(c.got);
  }
  std::string said = Said(r);
  GHSRV_ResponseHead h{};
  h.status = 200;
  h.declares_length = 1;
  EXPECT_EQ(ghsrv_request_respond(r, &h, 1, nullptr), GHSRV_OK);
  ghsrv_request_release(r);
  return said;
}

std::string Get(const std::string & fields) {
  return "GET / HTTP/1.1\r\nHost: a.example\r\n" + fields + "\r\n";
}

const char * const kForwarded =
    "Forwarded: for=1.1.1.1, for=192.0.2.9;host=b.example\r\n";

TEST(Proxy, AListedProxyIsBelievedAboutTheClientAndHost) {
  Proxied p;
  p.Start();
  EXPECT_EQ(Ask(p, Get(kForwarded)),
      "forwarded|192.0.2.9|192.0.2.9:0|http|b.example")
      << "[check: listed-proxy-believed]";
  // With no field the client is the proxy itself.
  EXPECT_EQ(Ask(p, Get("")), "direct|-|127.0.0.1|http|a.example");
  // An absolute-form target's authority is the request's, not the proxy's.
  EXPECT_EQ(Ask(p, "GET http://c.example/ HTTP/1.1\r\nHost: a.example\r\n" +
                std::string(kForwarded) + "\r\n"),
      "forwarded|192.0.2.9|192.0.2.9:0|http|c.example")
      << "[check: absolute-form-over-forwarded-host]";
}

TEST(Proxy, AnUnlistedPeerIsBelievedAboutNothing) {
  Proxied p(GHSRV_FORWARDED_FORWARDED, "10.0.0.0", 8);
  p.config.trust.gateway = true;
  p.Start();
  EXPECT_EQ(Ask(p, Get(kForwarded)), "direct|-|127.0.0.1|http|a.example")
      << "[check: unlisted-not-believed]";
  // Nor is it a gateway: its absolute https target is refused.
  EXPECT_EQ(Ask(p, "GET https://a.example/ HTTP/1.1\r\nHost: a\r\n\r\n"),
      "HTTP/1.1 421 Misdirected Request")
      << "[check: gateway-only-for-listed]";
}

TEST(Proxy, HttpsInTheClearNeedsAGateway) {
  Proxied p;
  p.Start();
  const std::string request = Get("Forwarded: for=192.0.2.9;proto=https\r\n");
  EXPECT_EQ(Ask(p, request), "HTTP/1.1 421 Misdirected Request")
      << "[check: scheme-must-be-transports]";
  Proxied g;
  g.config.trust.gateway = true;
  g.Start();
  EXPECT_EQ(Ask(g, request),
      "forwarded|192.0.2.9|192.0.2.9:0|https|a.example")
      << "[check: gateway-scheme]";
}

TEST(Proxy, XForwardedReadsWhatIsDeclared) {
  Proxied p(GHSRV_FORWARDED_X_FORWARDED);
  p.config.trust.x_fields = GHSRV_X_FORWARDED_FOR;
  p.Start();
  EXPECT_EQ(Ask(p, Get("X-Forwarded-For: 192.0.2.7\r\n"
                       "X-Forwarded-Host: b.example\r\n" +
                std::string(kForwarded))),
      "x|192.0.2.7|192.0.2.7:0|http|a.example")
      << "[check: one-syntax-read]";
}

TEST(Proxy, AMalformedValueIsRefused) {
  Proxied p;
  p.Start();
  EXPECT_EQ(Ask(p, Get("Forwarded: for=nonsense\r\n")),
      "HTTP/1.1 400 Bad Request");
  EXPECT_EQ(Ask(p, Get("Forwarded: for=192.0.2.1;host=\"a b\"\r\n")),
      "HTTP/1.1 400 Bad Request");
}

TEST(Proxy, AConnectTakesTheClientAlone) {
  Proxied p;
  p.Start();
  loopback::Client c;
  ASSERT_TRUE(c.Connect(p.srv.port));
  ASSERT_TRUE(c.Send("CONNECT c.example:443 HTTP/1.1\r\nHost: c.example:443"
                     "\r\nForwarded: for=192.0.2.9;proto=https;host=b\r\n"
                     "\r\n"));
  GHSRV_Request * r = p.srv.inbox.Take();
  ASSERT_NE(r, nullptr) << "[check: connect-not-checked]";
  GHSRV_ClientInfo info;
  ASSERT_EQ(ghsrv_request_client(r, &info), GHSRV_OK);
  EXPECT_STREQ(info.node, "192.0.2.9");
  const GHSRV_RequestHead * h = ghsrv_request_head(r);
  EXPECT_EQ(std::string(h->authority, h->authority_len), "c.example:443")
      << "[check: connect-authority-kept]";
  EXPECT_EQ(ghsrv_request_client(nullptr, &info), GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_request_client(r, nullptr), GHSRV_ERR_INVALID);
  ghsrv_request_release(r);
}

TEST(Proxy, APortNamedAndAnUnknownClient) {
  Proxied p;
  p.Start();
  loopback::Client c;
  ASSERT_TRUE(c.Connect(p.srv.port));
  ASSERT_TRUE(c.Send(Get("Forwarded: for=\"192.0.2.9:4711\"\r\n")));
  GHSRV_Request * r = p.srv.inbox.Take();
  ASSERT_NE(r, nullptr);
  GHSRV_ClientInfo info;
  ASSERT_EQ(ghsrv_request_client(r, &info), GHSRV_OK);
  EXPECT_TRUE(info.has_port);
  EXPECT_EQ(info.address.port, 4711);
  ghsrv_request_release(r);
  EXPECT_EQ(Ask(p, Get("Forwarded: for=unknown\r\n")),
      "forwarded|unknown|-|http|a.example");
}

// The report of a request carries the client a listed proxy named, and not
// the proxy; and of one refused before that was read, nobody.
TEST(Proxy, AReportCarriesTheClientTheProxyNamed) {
  Proxied p;
  p.config.trust.gateway = true;
  p.Start();
  GCU_Socket_Address named;
  ASSERT_EQ(gcu_socket_address_parse(&named, "192.0.2.9", 0), GCU_SOCKET_OK);
  const struct {
    const char * request;
    bool known, https;
    unsigned port;
    GHSRV_ClientSource source;
  } rows[] = {
      {"Forwarded: for=192.0.2.9;proto=https\r\n", true, true, 0,
          GHSRV_CLIENT_FORWARDED},
      {"Forwarded: for=\"192.0.2.9:4711\"\r\n", true, false, 4711,
          GHSRV_CLIENT_FORWARDED},
      {"Forwarded: for=unknown\r\n", false, false, 0,
          GHSRV_CLIENT_FORWARDED},
  };
  size_t n = 0;
  for (const auto & row : rows) {
    SCOPED_TRACE(row.request);
    (void)Ask(p, Get(row.request));
    n++;
    ASSERT_TRUE(wssock::WaitFor([&] { return p.srv.reports.Count() == n; }));
    const GHSRV_RequestReport r = p.srv.reports.Reports()[n - 1];
    EXPECT_EQ(r.has_client, row.known) << "[check: report-client-unknown]";
    EXPECT_EQ(r.client_source, row.source);
    EXPECT_EQ(r.https, row.https) << "[check: report-https]";
    EXPECT_FALSE(r.tls);
    if (row.known) {
      EXPECT_EQ(std::memcmp(r.client.bytes, named.bytes, 4), 0)
          << "[check: report-named-client]";
      EXPECT_EQ(r.client.port, row.port);
    }
  }
  EXPECT_NE(Ask(p, "GET / HTTP/1.1\r\n\r\n").find("400"), std::string::npos);
  ASSERT_TRUE(wssock::WaitFor([&] { return p.srv.reports.Count() == n + 1; }));
  EXPECT_FALSE(p.srv.reports.Reports()[n].has_client)
      << "[check: report-refused-client]";
}

// HSTS behind a TLS-terminating gateway: on what was https there, and never
// on what was not, whatever the application sends.
TEST(Proxy, HstsBehindAGatewayFollowsTheEffectiveScheme) {
  Proxied p;
  p.config.trust.gateway = true;
  p.config.hsts.enabled = true;
  p.config.hsts.max_age_s = 5;
  p.srv.on_request = [](GHSRV_Request * r) {
    GHSRV_Field f{};
    f.name = "Strict-Transport-Security";
    f.name_len = std::strlen(f.name);
    f.value = "max-age=9";
    f.value_len = 9;
    const bool own = ghsrv_request_head(r)->target_len == 4;
    GHSRV_ResponseHead h{};
    h.status = 200;
    h.declares_length = 1;
    h.fields = own ? &f : nullptr;
    h.field_count = own ? 1 : 0;
    EXPECT_EQ(ghsrv_request_respond(r, &h, 1, nullptr), GHSRV_OK);
    ghsrv_request_release(r);
  };
  p.Start();
  loopback::Client c;
  ASSERT_TRUE(c.Connect(p.srv.port));
  ASSERT_TRUE(c.Send(Get("Forwarded: proto=https\r\n")));
  ASSERT_TRUE(c.ReadUntil([](const std::string & s) {
    return loopback::HasResponses(s, 1);
  }));
  EXPECT_NE(c.got.find("Strict-Transport-Security: max-age=5\r\n"),
      std::string::npos)
      << "[check: hsts-behind-gateway]";
  for (const char * target : {"/", "/own"}) {
    c.got.clear();
    ASSERT_TRUE(c.Send(std::string("GET ") + target +
        " HTTP/1.1\r\nHost: a\r\n\r\n"));
    ASSERT_TRUE(c.ReadUntil([](const std::string & s) {
      return loopback::HasResponses(s, 1);
    }));
    EXPECT_EQ(c.got.find("Strict-Transport-Security"), std::string::npos)
        << "[check: no-hsts-in-the-clear] " << target;
  }
  // What the client wrote in its target is not what the gateway says.
  c.got.clear();
  ASSERT_TRUE(c.Send("GET https://a/own HTTP/1.1\r\nHost: a\r\n\r\n"));
  ASSERT_TRUE(c.ReadUntil([](const std::string & s) {
    return loopback::HasResponses(s, 1);
  }));
  EXPECT_EQ(c.got.find("Strict-Transport-Security"), std::string::npos)
      << "[check: gateway-no-hsts-on-a-written-https] " << c.got;
  c.got.clear();
  ASSERT_TRUE(c.Send("GET https://a:99999/ HTTP/1.1\r\nHost: a\r\n\r\n"));
  ASSERT_TRUE(c.ReadToEnd(5000));
  EXPECT_EQ(c.got.find("Strict-Transport-Security"), std::string::npos)
      << "[check: gateway-no-hsts-on-a-bad-target] " << c.got;
}

// The `Host` the handler reads is the authority that was checked: a
// forwarded host in place of the one the client sent.
TEST(Proxy, TheHostReadIsTheForwardedOne) {
  Proxied p;
  std::atomic<int> seen{0};
  p.srv.on_request = [&](GHSRV_Request * r) {
    const GHSRV_RequestHead * h = ghsrv_request_head(r);
    std::string host;
    for (size_t i = 0; i < h->field_count; i++) {
      if (std::string(h->fields[i].name, h->fields[i].name_len) == "Host") {
        host += std::string(h->fields[i].value, h->fields[i].value_len);
      }
    }
    EXPECT_EQ(host, "b.example") << "[check: host-is-forwarded]";
    seen++;
    GHSRV_ResponseHead a{};
    a.status = 200;
    a.declares_length = 1;
    EXPECT_EQ(ghsrv_request_respond(r, &a, 1, nullptr), GHSRV_OK);
    ghsrv_request_release(r);
  };
  p.Start();
  loopback::Client c;
  ASSERT_TRUE(c.Connect(p.srv.port));
  ASSERT_TRUE(c.Send(Get(kForwarded)));
  ASSERT_TRUE(c.ReadUntil([](const std::string & s) {
    return loopback::HasResponses(s, 1);
  }));
  EXPECT_EQ(seen.load(), 1);
}

// ---- TLS and what a proxy forwarded ------------------------------------------

// A host a proxy forwarded is held to the connection's certificate as the
// client's own would be, and the forwarded scheme is the request's.
TEST(Proxy, WhatIsForwardedOverTlsIsCheckedToo) {
  Proxied p;
  p.config.tls = &p.tls.settings;
  p.Start();
  const std::string at = std::to_string(p.srv.port);
  auto ask = [&](const std::string & fields) {
    tls_loopback::Client c;
    EXPECT_TRUE(c.Connect(p.srv.port));
    EXPECT_TRUE(c.Send("GET / HTTP/1.1\r\nHost: toy.test:" + at + "\r\n" +
        fields + "\r\n"));
    GHSRV_Request * r = nullptr;
    for (int i = 0; i < 2000 && r == nullptr && !c.eof; i++) {
      r = p.srv.inbox.Take(1);
      if (r == nullptr) {
        (void)c.Until([] { return false; }, 1);
      }
    }
    if (r == nullptr) {
      (void)c.ReadToEnd();
      return Status(c.got);
    }
    std::string said = Said(r);
    GHSRV_ResponseHead h{};
    h.status = 200;
    h.declares_length = 1;
    EXPECT_EQ(ghsrv_request_respond(r, &h, 1, nullptr), GHSRV_OK);
    ghsrv_request_release(r);
    return said;
  };
  EXPECT_EQ(ask("Forwarded: for=192.0.2.9;host=\"evil.test:" + at + "\"\r\n"),
      "HTTP/1.1 421 Misdirected Request")
      << "[check: forwarded-host-checked]";
  EXPECT_EQ(ask("Forwarded: for=192.0.2.9;proto=http\r\n"),
      "HTTP/1.1 421 Misdirected Request");
  EXPECT_EQ(ask("Forwarded: for=192.0.2.9\r\n"),
      "forwarded|192.0.2.9|192.0.2.9:0|https|toy.test:" + at);
}

// ---- What the listener keeps of its configuration -----------------------------

// The prefixes are the record's own copy.
TEST(Proxy, TheListenerCopiesItsPrefixes) {
  Proxied p;
  p.Start();
  p.proxy.address.bytes[0] = 10;
  EXPECT_EQ(Ask(p, Get(kForwarded)),
      "forwarded|192.0.2.9|192.0.2.9:0|http|b.example")
      << "[check: prefixes-copied]";
}

TEST(Proxy, AnIpv6PrefixOverItsBitsIsRefused) {
  Proxied p(GHSRV_FORWARDED_FORWARDED, "::1", 129);
  const char * why = ghsrv_listener_config_problem(&p.config);
  ASSERT_NE(why, nullptr) << "[check: ipv6-bits]";
  p.proxy.bits = 128;
  EXPECT_EQ(ghsrv_listener_config_problem(&p.config), nullptr);
}

namespace {

// What a listener of both families that trusts one prefix makes of an IPv4
// client's forwarding field: the client reaches it IPv4-mapped.
void AskMapped(const char * prefix, unsigned bits, std::string * out) {
  Proxied p(GHSRV_FORWARDED_FORWARDED, prefix, bits);
  p.srv.observe = false; // The server is made here, not by its rig.
  p.config.net.dual_stack = true;
  GHSRV_Server * server = nullptr;
  ASSERT_EQ(ghsrv_server_create(&p.srv.config, &server), GHSRV_OK);
  p.srv.server = server;
  ASSERT_EQ(ghsrv_server_run_threads(server, 1), GHSRV_OK);
  GCU_Socket_Address any;
  ASSERT_EQ(gcu_socket_address_parse(&any, "::", 0), GCU_SOCKET_OK);
  GNIO_Listener * l = nullptr;
  ASSERT_EQ(ghsrv_server_listen(server, &any, &p.config, &l), GHSRV_OK);
  GCU_Socket_Address bound;
  ASSERT_EQ(gnio_listener_address(l, &bound), GNIO_OK);
  p.srv.port = bound.port;
  *out = Ask(p, Get(kForwarded));
}

} // namespace

// An IPv4 prefix lists it all the same, and an IPv6 one does not.
TEST(Proxy, AnIpv4MappedPeerIsListed) {
  std::string said;
  ASSERT_NO_FATAL_FAILURE(AskMapped("127.0.0.1", 32, &said));
  EXPECT_EQ(said, "forwarded|192.0.2.9|192.0.2.9:0|http|b.example")
      << "[check: mapped-peer-listed]";
  ASSERT_NO_FATAL_FAILURE(AskMapped("::", 0, &said));
  EXPECT_EQ(said.rfind("direct|", 0), 0u) << said;
}

// A proxy's `proto` says how the client reached it, not what an absolute-form
// target names.
TEST(Proxy, AProxysProtoLeavesATargetsSchemeAlone) {
  Proxied p;
  p.config.trust.gateway = true;
  p.Start();
  EXPECT_EQ(Ask(p, "GET https://a.example/ HTTP/1.1\r\nHost: a\r\n"
                   "Forwarded: proto=http\r\n\r\n"),
      "forwarded|-|-|https|a.example")
      << "[check: target-scheme-kept]";
}

// The server's own answers behind a gateway carry the policy when the
// gateway says the request was https.
TEST(Proxy, ARefusalBehindAGatewayCarriesThePolicy) {
  Proxied p;
  p.config.trust.gateway = true;
  p.config.hsts.enabled = true;
  p.config.hsts.max_age_s = 5;
  p.Start();
  loopback::Client c;
  ASSERT_TRUE(c.Connect(p.srv.port));
  ASSERT_TRUE(c.Send(Get("Forwarded: proto=https\r\nExpect: 200-ok\r\n")));
  ASSERT_TRUE(c.ReadToEnd(5000));
  EXPECT_EQ(Status(c.got), "HTTP/1.1 417 Expectation Failed");
  EXPECT_NE(c.got.find("Strict-Transport-Security: max-age=5\r\n"),
      std::string::npos)
      << "[check: hsts-on-a-refusal]";
}

// ---- A PROXY listener ----------------------------------------------------------

TEST(Proxy, BehindAProxyHeaderTheSocketPeerIsWhoIsListed) {
  Proxied p;
  GNIO_AddressPrefix source = p.proxy;
  p.config.net.proxy_protocol = true;
  p.config.net.proxy_sources = &source;
  p.config.net.proxy_source_count = 1;
  p.Start();
  EXPECT_EQ(Ask(p, "PROXY TCP4 198.51.100.7 198.51.100.9 5555 80\r\n" +
                Get(kForwarded)),
      "forwarded|192.0.2.9|192.0.2.9:0|http|b.example");
  EXPECT_EQ(Ask(p, "PROXY TCP4 198.51.100.7 198.51.100.9 5555 80\r\n" +
                Get("")),
      "direct|-|198.51.100.7|http|a.example");
}

// Over TLS the port is the one the PROXY header says the client reached.
TEST(Proxy, APortIsTheOneTheProxyHeaderNames) {
  tls_loopback::ServerTls tls;
  GNIO_AddressPrefix source{};
  ASSERT_EQ(gcu_socket_address_parse(&source.address, "127.0.0.0", 0),
      GCU_SOCKET_OK);
  source.bits = 8;
  GHSRV_ListenerConfig config;
  ghsrv_listener_config_default(&config);
  config.tls = &tls.settings;
  config.net.proxy_protocol = true;
  config.net.proxy_sources = &source;
  config.net.proxy_source_count = 1;
  loopback::Server srv;
  srv.Start(&config);
  // The header comes before the handshake.
  tls_loopback::Client c;
  c.preamble = "PROXY TCP4 198.51.100.7 198.51.100.9 5555 443\r\n";
  ASSERT_TRUE(c.Connect(srv.port));
  ASSERT_TRUE(c.Send("GET / HTTP/1.1\r\nHost: toy.test\r\n\r\n"));
  GHSRV_Request * r = srv.inbox.Take();
  ASSERT_NE(r, nullptr) << "[check: port-from-proxy-header]";
  ghsrv_request_release(r);
  c.sock.Close();
}

// ---- Caps -----------------------------------------------------------------------

// A listed proxy's connections are capped as a proxy's, not as one
// client's.
TEST(Proxy, AProxysConnectionsAreCappedAsAProxys) {
  Proxied p;
  p.srv.config.net_limits.max_connections_per_address = 1;
  p.srv.config.net_limits.max_connections_per_proxy = 2;
  p.Start();
  loopback::Client a;
  loopback::Client b;
  loopback::Client c;
  const std::string get = "GET / HTTP/1.1\r\nHost: a\r\n\r\n";
  ASSERT_TRUE(a.Connect(p.srv.port));
  ASSERT_TRUE(a.Send(get));
  GHSRV_Request * ra = p.srv.inbox.Take();
  ASSERT_NE(ra, nullptr);
  ASSERT_TRUE(b.Connect(p.srv.port));
  // Under the client's cap the server closes it, at times before the send.
  (void)b.Send(get);
  GHSRV_Request * rb = p.srv.inbox.Take(5000);
  EXPECT_NE(rb, nullptr) << "[check: proxy-cap-not-client-cap]";
  ASSERT_TRUE(c.Connect(p.srv.port));
  (void)c.Send(get);
  EXPECT_TRUE(c.ReadToEnd(5000));
  EXPECT_EQ(c.got, "");
  ghsrv_request_release(ra);
  ghsrv_request_release(rb);
}

// Behind a trusted gateway a request's scheme is the gateway's word, so
// cleartext prior knowledge carries `https`; without one it is refused.
TEST(Proxy, AGatewaysPriorKnowledgeCarriesHttps) {
  for (bool gateway : {true, false}) {
    SCOPED_TRACE(gateway);
    GNIO_AddressPrefix source{};
    ASSERT_EQ(gcu_socket_address_parse(&source.address, "127.0.0.0", 0),
        GCU_SOCKET_OK);
    source.bits = 8;
    GHSRV_ListenerConfig config;
    ghsrv_listener_config_default(&config);
    config.trust.syntax = GHSRV_FORWARDED_FORWARDED;
    config.trust.proxies = &source;
    config.trust.proxy_count = 1;
    config.trust.gateway = gateway;
    std::atomic<bool> https{false};
    loopback::Server srv;
    srv.on_request = [&](GHSRV_Request * r) {
      https = std::string(ghsrv_request_scheme(r)) == "https";
      GHSRV_ResponseHead h{};
      h.status = 200;
      h.declares_length = 1;
      (void)ghsrv_request_respond(r, &h, 1, nullptr);
      ghsrv_request_release(r);
    };
    srv.Start(&config);
    loopback::Client c;
    ASSERT_TRUE(c.Connect(srv.port));
    h2rig::Fields f = h2rig::Get();
    f[1].second = "https";
    ASSERT_TRUE(c.Send(h2rig::Preface() + h2rig::SettingsAck() +
        h2rig::Headers(1, f)));
    h2rig::Reader wire;
    size_t taken = 0;
    ASSERT_TRUE(c.ReadUntil([&](const std::string & s) {
      wire.Add(s.substr(taken));
      taken = s.size();
      return !wire.Sections(1).empty();
    }));
    EXPECT_EQ(wire.Sections(1)[0][0].second, gateway ? "200" : "421")
        << "[check: h2-gateway-prior-knowledge]";
    EXPECT_EQ(https.load(), gateway);
  }
}

} // namespace

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
