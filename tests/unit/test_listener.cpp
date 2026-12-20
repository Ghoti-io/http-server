/**
 * @file
 *
 * What a listener configuration is refused for, and how: the sentence
 * ghsrv_listener_config_problem() gives and the result listening returns.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "tls_loopback.h"

#include "../../src/server/listener.h"

#include <cstring>
#include <functional>

namespace {

using tls_loopback::ServerTls;

// A configuration every test starts from: a TLS listener that is accepted.
struct Config {
  ServerTls tls;
  GHSRV_ListenerConfig c;
  Config() {
    ghsrv_listener_config_default(&c);
    c.tls = &tls.settings;
  }
  bool Accepted() const {
    return ghsrv_listener_config_problem(&c) == nullptr;
  }
  std::string Problem() const {
    const char * p = ghsrv_listener_config_problem(&c);
    return p == nullptr ? "" : p;
  }
  GHSRV_Result Checked(std::string * why) const {
    const char * p = nullptr;
    GHSRV_Result r = ghsrv_listener_check(&c, &p);
    *why = p == nullptr ? "" : p;
    return r;
  }
};

GNIO_Result Accept(void *, const GNIO_ConnInfo *, GNIO_ConnHandler *,
    void **) {
  return GNIO_OK;
}

GNIO_AddressPrefix Loopback() {
  GNIO_AddressPrefix p;
  std::memset(&p, 0, sizeof p);
  EXPECT_EQ(gcu_socket_address_parse(&p.address, "127.0.0.0", 0),
      GCU_SOCKET_OK);
  p.bits = 8;
  return p;
}

// What listening answers, for a configuration the server is given.
GHSRV_Result Listen(const GHSRV_ListenerConfig & c) {
  loopback::Server srv;
  srv.Start();
  GCU_Socket_Address a;
  EXPECT_EQ(gcu_socket_address_loopback(&a, GCU_SOCKET_IPV4, 0),
      GCU_SOCKET_OK);
  GHSRV_Result r = ghsrv_server_listen(srv.server, &a, &c, nullptr);
  srv.StopAndJoin();
  return r;
}

TEST(ListenerConfig, TheDefaultsAreCleartextHttp1AndHttp2) {
  GHSRV_ListenerConfig c;
  std::memset(&c, 0xff, sizeof c);
  ghsrv_listener_config_default(&c);
  EXPECT_EQ(c.protocols, GHSRV_PROTOCOL_HTTP1 | GHSRV_PROTOCOL_HTTP2);
  EXPECT_EQ(c.tls, nullptr);
  EXPECT_EQ(c.hook_count, 0u);
  EXPECT_EQ(c.trust.proxy_count, 0u);
  EXPECT_EQ(c.authority_port_count, 0u);
  EXPECT_FALSE(c.hsts.enabled);
  EXPECT_EQ(c.hsts.max_age_s, 31536000u);
  EXPECT_FALSE(c.hsts.include_subdomains);
  EXPECT_EQ(c.net.on_accept, nullptr);
  EXPECT_EQ(c.net.proxy_protocol, false);
  EXPECT_EQ(ghsrv_listener_config_problem(&c), nullptr);
  ghsrv_listener_config_default(nullptr);
  EXPECT_NE(ghsrv_listener_config_problem(nullptr), nullptr);
}

TEST(ListenerConfig, TheProtocolsAreKnownAndSome) {
  Config c;
  EXPECT_TRUE(c.Accepted()) << c.Problem();
  c.c.protocols = 0;
  EXPECT_FALSE(c.Accepted()) << "[check: empty-set-refused]";
  c.c.protocols = 4;
  EXPECT_FALSE(c.Accepted());
}

TEST(ListenerConfig, ADefaultListenerServesBothProtocols) {
  GHSRV_ListenerConfig d;
  ghsrv_listener_config_default(&d);
  EXPECT_EQ(d.protocols, GHSRV_PROTOCOL_HTTP1 | GHSRV_PROTOCOL_HTTP2)
      << "[check: h2-on-by-default]";
  Config c;
  c.c.protocols = GHSRV_PROTOCOL_HTTP1 | GHSRV_PROTOCOL_HTTP2;
  EXPECT_TRUE(c.Accepted()) << c.Problem();
  EXPECT_EQ(Listen(c.c), GHSRV_OK) << "[check: h2-listens]";
}

TEST(ListenerConfig, TheAlpnListIsTheServers) {
  Config c;
  const char * alpn[1] = {"http/1.1"};
  c.tls.settings.alpn = alpn;
  c.tls.settings.alpn_count = 1;
  EXPECT_FALSE(c.Accepted()) << "[check: alpn-in-settings-refused]";
  EXPECT_EQ(Listen(c.c), GHSRV_ERR_INVALID);
  Config d;
  d.tls.config.alpn = alpn;
  d.tls.config.alpn_count = 1;
  EXPECT_FALSE(d.Accepted()) << "[check: alpn-in-config-refused]";
  Config e;
  e.tls.config.alpn_tls13_only = alpn;
  e.tls.config.alpn_tls13_only_count = 1;
  EXPECT_FALSE(e.Accepted());
}

TEST(ListenerConfig, NetsFieldsTheServerSetsMustBeUnset) {
  const GNIO_AddressPrefix loop = Loopback();
  int x = 0;
  Config c;
  c.c.net.on_accept = Accept;
  EXPECT_FALSE(c.Accepted());
  Config d;
  d.c.net.ctx = &x;
  EXPECT_FALSE(d.Accepted());
  Config closed;
  closed.c.net.on_closed = [](void *, GNIO_Listener *) {};
  EXPECT_FALSE(closed.Accepted()) << "[check: net-on-closed-refused]";
  Config e;
  e.c.net.tls = reinterpret_cast<GNIO_TlsEndpoint *>(&x);
  EXPECT_FALSE(e.Accepted()) << "[check: net-tls-refused]";
  Config f;
  f.c.net.forwarding_proxies = &loop;
  f.c.net.forwarding_proxy_count = 1;
  EXPECT_FALSE(f.Accepted());
}

TEST(ListenerConfig, WhatTlsOrNetRefuseIsRefused) {
  Config c;
  c.tls.config.identity_count = 0;
  EXPECT_FALSE(c.Accepted()) << "[check: tls-problem-reported]";
  EXPECT_EQ(Listen(c.c), GHSRV_ERR_INVALID);
  Config d;
  d.tls.settings.config = nullptr;
  EXPECT_FALSE(d.Accepted());
}

TEST(ListenerConfig, EarlyDataIsSetWithItsOwnField) {
  Config c;
  c.tls.config.max_early_data = 1000;
  EXPECT_EQ(Listen(c.c), GHSRV_ERR_INVALID);
  // The server's own refusal, not the one `tls` would make of half a pair.
  EXPECT_EQ(c.Problem(), "early data is set with `early_data`")
      << "[check: early-data-refused]";
}

// Post-handshake authentication is the listener's to offer, with a trust
// store to check the answer against.
TEST(ListenerConfig, PostHandshakeAuthIsAccepted) {
  Config c;
  GNIO_TlsRef * ref = nullptr;
  ASSERT_EQ(gnio_tls_ref_create(nullptr, tls_files::pki().trust,
                [](void *, void *) {}, nullptr, &ref),
      GNIO_OK);
  c.tls.settings.trust = ref;
  c.tls.config.post_handshake_auth = 1;
  std::string why;
  EXPECT_EQ(c.Checked(&why), GHSRV_OK) << why << " [check: pha-refused]";
  EXPECT_TRUE(c.Accepted());
  (void)gnio_tls_ref_release(ref);
}

// HTTP/2 over TLS 1.2 needs its suite and its group (RFC 9113 section 9.2.2).
// Where they are missing it is refused only for a listener that serves
// nothing else and could be reached by nothing but TLS 1.2; beside HTTP/1.1,
// or with TLS 1.3 allowed, the listener is served as it can be.
TEST(ListenerConfig, Http2OverTls12NeedsItsSuiteAndGroup) {
  const GTLS_Tls12Suite other[1] = {
      static_cast<GTLS_Tls12Suite>(0xC02B)};
  const GTLS_Group x25519[1] = {GTLS_GROUP_X25519};
  std::string why;
  Config c;
  c.c.protocols = GHSRV_PROTOCOL_HTTP2;
  c.tls.config.versions = GTLS_VERSION_TLS12;
  EXPECT_EQ(c.Checked(&why), GHSRV_OK) << why;
  c.tls.config.tls12_suites = other;
  c.tls.config.tls12_suite_count = 1;
  EXPECT_EQ(c.Checked(&why), GHSRV_ERR_INVALID)
      << "[check: h2-suite-required]";
  EXPECT_NE(why.find("AES128"), std::string::npos) << why;
  // With HTTP/1.1 beside it, which is what a default listener has, h2 is left
  // out and the listener serves; so it is with HTTP/1.1 alone.
  c.c.protocols = GHSRV_PROTOCOL_HTTP1 | GHSRV_PROTOCOL_HTTP2;
  EXPECT_EQ(c.Checked(&why), GHSRV_OK)
      << "[check: h2-unservable-refused-beside-h1] " << why;
  c.c.protocols = GHSRV_PROTOCOL_HTTP1;
  EXPECT_EQ(c.Checked(&why), GHSRV_OK) << why;
  // With TLS 1.3 allowed, h2 is served on it.
  c.c.protocols = GHSRV_PROTOCOL_HTTP2;
  c.tls.config.versions = GTLS_VERSION_TLS12 | GTLS_VERSION_TLS13;
  EXPECT_EQ(c.Checked(&why), GHSRV_OK) << why;

  Config g;
  g.c.protocols = GHSRV_PROTOCOL_HTTP2;
  g.tls.config.versions = GTLS_VERSION_TLS12;
  g.tls.config.groups = x25519;
  g.tls.config.group_count = 1;
  EXPECT_EQ(g.Checked(&why), GHSRV_ERR_INVALID)
      << "[check: h2-group-required]";
  EXPECT_NE(why.find("secp256r1"), std::string::npos) << why;
  g.c.protocols = GHSRV_PROTOCOL_HTTP1 | GHSRV_PROTOCOL_HTTP2;
  EXPECT_EQ(g.Checked(&why), GHSRV_OK) << why;
  // Under TLS 1.3 alone neither is asked.
  g.c.protocols = GHSRV_PROTOCOL_HTTP2;
  g.tls.config.versions = GTLS_VERSION_TLS13;
  EXPECT_EQ(g.Checked(&why), GHSRV_OK) << why;
}

// A listener of HTTP/2 alone, over TLS 1.2 alone, with no RSA key, could
// serve nothing at all.
TEST(ListenerConfig, AnH2ListenerThatCouldServeNothingIsRefused) {
  std::string why;
  Config c;
  c.tls.Only(0);
  c.c.protocols = GHSRV_PROTOCOL_HTTP2;
  c.tls.config.versions = GTLS_VERSION_TLS12;
  EXPECT_EQ(c.Checked(&why), GHSRV_ERR_INVALID)
      << "[check: h2-rsa-required] " << why;
  EXPECT_NE(why.find("RSA"), std::string::npos) << why;
  // With HTTP/1.1 too it serves that; under TLS 1.3 too it serves h2.
  c.c.protocols = GHSRV_PROTOCOL_HTTP1 | GHSRV_PROTOCOL_HTTP2;
  EXPECT_EQ(c.Checked(&why), GHSRV_OK) << why;
  c.c.protocols = GHSRV_PROTOCOL_HTTP2;
  c.tls.config.versions = GTLS_VERSION_TLS12 | GTLS_VERSION_TLS13;
  EXPECT_EQ(c.Checked(&why), GHSRV_OK) << why;
}

TEST(ListenerConfig, HooksNeedTlsAndNamesOfTheirOwn) {
  Config c;
  GHSRV_ProtocolHook hooks[2] = {{"a", Accept, nullptr},
      {"b", Accept, nullptr}};
  c.c.hooks = hooks;
  c.c.hook_count = 2;
  EXPECT_TRUE(c.Accepted()) << c.Problem();
  const std::string longest(255, 'x');
  hooks[1].alpn = longest.c_str();
  EXPECT_TRUE(c.Accepted()) << c.Problem();
  const std::string over(256, 'x');
  for (const char * bad : {static_cast<const char *>(nullptr), "", "h2",
           "h2c", "http/1.1", "http/1.0", "a", over.c_str()}) {
    hooks[1].alpn = bad;
    EXPECT_FALSE(c.Accepted())
        << "[check: hook-name-refused] " << (bad ? bad : "NULL");
  }
  hooks[1].alpn = "b";
  hooks[1].accept = nullptr;
  EXPECT_FALSE(c.Accepted()) << "[check: hook-accept-required]";
  hooks[1].accept = Accept;
  c.c.tls = nullptr;
  EXPECT_FALSE(c.Accepted()) << "[check: hook-needs-tls]";
  c.c.tls = &c.tls.settings;
  c.c.hooks = nullptr;
  EXPECT_FALSE(c.Accepted());
}

TEST(ListenerConfig, ProxyTrustSaysWhoAndWhat) {
  GNIO_AddressPrefix loop = Loopback();
  Config c;
  c.c.trust.proxies = &loop;
  c.c.trust.proxy_count = 1;
  EXPECT_FALSE(c.Accepted()) << "[check: proxies-believed-about-nothing]";
  c.c.trust.gateway = true;
  EXPECT_TRUE(c.Accepted()) << c.Problem();
  c.c.trust.gateway = false;
  c.c.trust.syntax = GHSRV_FORWARDED_FORWARDED;
  EXPECT_TRUE(c.Accepted()) << c.Problem();
  c.c.trust.x_fields = GHSRV_X_FORWARDED_FOR;
  EXPECT_FALSE(c.Accepted()) << "[check: x-fields-for-another-syntax]";
  c.c.trust.syntax = GHSRV_FORWARDED_X_FORWARDED;
  EXPECT_TRUE(c.Accepted()) << c.Problem();
  c.c.trust.x_fields = 0;
  EXPECT_FALSE(c.Accepted()) << "[check: x-fields-named]";
  c.c.trust.x_fields = 8;
  EXPECT_FALSE(c.Accepted());
  c.c.trust.x_fields = 0;
  c.c.trust.syntax = static_cast<GHSRV_ForwardedSyntax>(3);
  EXPECT_FALSE(c.Accepted());
  c.c.trust.syntax = GHSRV_FORWARDED_FORWARDED;
  loop.bits = 33;
  EXPECT_FALSE(c.Accepted()) << "[check: prefix-checked]";
  loop.bits = 8;
  c.c.trust.proxies = nullptr;
  EXPECT_FALSE(c.Accepted());
  c.c.trust.proxy_count = 0;
  EXPECT_FALSE(c.Accepted()) << "[check: forwarding-with-no-proxy]";
  c.c.trust.syntax = GHSRV_FORWARDED_NONE;
  c.c.trust.gateway = true;
  EXPECT_FALSE(c.Accepted());
}

TEST(ListenerConfig, AuthorityPortsAreForTls) {
  const uint16_t ports[2] = {443, 0};
  Config c;
  c.c.authority_ports = ports;
  c.c.authority_port_count = 1;
  EXPECT_TRUE(c.Accepted()) << c.Problem();
  c.c.authority_port_count = 2;
  EXPECT_FALSE(c.Accepted()) << "[check: port-0-refused]";
  c.c.authority_port_count = 1;
  c.c.authority_ports = nullptr;
  EXPECT_FALSE(c.Accepted());
  c.c.authority_ports = ports;
  c.c.tls = nullptr;
  EXPECT_FALSE(c.Accepted()) << "[check: ports-need-tls]";
}

TEST(ListenerConfig, HstsInTheClearNeedsAGateway) {
  GNIO_AddressPrefix loop = Loopback();
  Config c;
  c.c.hsts.enabled = true;
  EXPECT_TRUE(c.Accepted()) << c.Problem();
  c.c.tls = nullptr;
  EXPECT_FALSE(c.Accepted()) << "[check: hsts-needs-tls-or-gateway]";
  c.c.trust.proxies = &loop;
  c.c.trust.proxy_count = 1;
  c.c.trust.gateway = true;
  EXPECT_TRUE(c.Accepted()) << c.Problem();
}

TEST(ListenerConfig, AStoreNeedsTls) {
  Config c;
  int x = 0;
  c.c.tls = nullptr;
  c.c.status_store = reinterpret_cast<GNIO_TlsRef *>(&x);
  EXPECT_FALSE(c.Accepted());
  c.c.status_store = nullptr;
  c.c.revocation_store = reinterpret_cast<GNIO_TlsRef *>(&x);
  EXPECT_FALSE(c.Accepted());
}

} // namespace

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
