/**
 * @file
 *
 * The server's revocation fetching, end to end: a client whose certificate
 * names a list is asked for, over a real socket, from a responder of the
 * test's, by the server's own dialer, resolver, timer and budget. The
 * certificate names `crl.test` and `ocsp.test`, which the test's resolver
 * answers with the responder's loopback address.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "tls_loopback.h"
#include "responder.h"

#include "../../src/server/revocation.h"

#include <ghoti.io/cutil/socket.h>
#include <ghoti.io/net/budget.h>

#include <atomic>
#include <chrono>
#include <cstring>
#include <string>
#include <vector>

namespace {

using tls_loopback::Offer;
using tls_loopback::ServerTls;

// The names the certificates carry, answered with loopback.
GCU_Resolver_Result Query(void * data, const char * name,
    GCU_Socket_Family family, GCU_Socket_Type, GCU_Socket_Address * addresses,
    size_t capacity, size_t * count, int *, int *) {
  auto * seen = static_cast<std::atomic<int> *>(data);
  (*seen)++;
  *count = 0;
  const std::string n = name;
  if (family != GCU_SOCKET_IPV4 || capacity < 1) {
    return GCU_RESOLVER_NOT_FOUND;
  }
  if (n == "crl.test" || n == "ocsp.test") {
    const uint8_t lo[4] = {127, 0, 0, 1};
    if (gcu_socket_address_ipv4(&addresses[0], lo, 0) != GCU_SOCKET_OK) {
      return GCU_RESOLVER_ERR_OS;
    }
    *count = 1;
    return GCU_RESOLVER_OK;
  }
  return GCU_RESOLVER_NOT_FOUND;
}

struct Fixtures {
  tls_files::Identity good{"../revocation/good"};
  tls_files::Identity revoked{"../revocation/revoked"};
  // Distribution points of an ldap: URL, an https: URL and the list's http:
  // URL, in that order; and of an ldap: URL alone.
  tls_files::Identity mixed{"../revocation/mixed"};
  tls_files::Identity ldaponly{"../revocation/ldaponly"};
  std::vector<uint8_t> ca = tls_files::Load("../revocation/ca.der");
  std::vector<uint8_t> crl = tls_files::Load("../revocation/ca.crl");
  GCERT_TrustStore * trust = nullptr;
  Fixtures() {
    EXPECT_EQ(gcert_trust_new(nullptr, nullptr, &trust), GCERT_OK);
    EXPECT_EQ(gcert_trust_add_der(trust, ca.data(), ca.size()), GCERT_OK);
  }
  ~Fixtures() {
    gcert_trust_free(trust);
  }
};

Fixtures & fx() {
  static Fixtures f;
  return f;
}

// A TLS server asking for client certificates and checking them, with the
// revocation fetch on, and a responder the dialer is pointed at.
struct TrustRef {
  GNIO_TlsRef * ref = nullptr;
  ~TrustRef() {
    if (ref != nullptr) {
      (void)gnio_tls_ref_release(ref);
    }
  }
};

struct RevServer {
  // Declared before the server, which borrows them until it is destroyed.
  ServerTls tls;
  GHSRV_ListenerConfig config;
  TrustRef trust;
  responder::Responder resp;
  GCU_Resolver_Config resolver;
  std::atomic<int> lookups{0};
  std::atomic<int> allowed_calls{0};
  std::string allowed_host;
  unsigned allowed_port = 0;
  bool allow_refuses = false;
  std::atomic<int> requests{0};
  std::vector<GHSRV_TlsInfo> infos;
  bool allow_observes = false;
  loopback::Server srv;

  RevServer() {
    ghsrv_listener_config_default(&config);
    config.tls = &tls.settings;
    resp.answer = [this](const std::string & line) {
      if (line.find("/rev-ca.crl") != std::string::npos) {
        return responder::Responder::Ok(
            std::string(fx().crl.begin(), fx().crl.end()));
      }
      return std::string("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n"
                         "Connection: close\r\n\r\n");
    };
    srv.on_request = [this](GHSRV_Request * r) {
      requests++;
      GHSRV_ResponseHead h{};
      h.status = 200;
      h.declares_length = 1;
      h.content_length = 2;
      EXPECT_EQ(ghsrv_request_respond(r, &h, 0, nullptr), GHSRV_OK);
      EXPECT_EQ(ghsrv_request_write(r, "ok", 2, 1, nullptr), GHSRV_OK);
      infos.push_back(*ghsrv_request_tls(r));
      ghsrv_request_release(r);
    };
  }

  // `loopback_ok`: the policy lets a fetch go to loopback.
  void Start(bool loopback_ok, GTLS_RevocationMode mode = GTLS_REVOCATION_HARD) {
    ASSERT_TRUE(resp.Start());
    tls.config.client_auth = GTLS_CLIENT_AUTH_REQUIRE;
    tls.config.revocation_mode = mode;
    tls.config.revocation_fetch = GTLS_REVOCATION_FETCH_ON;
    ASSERT_EQ(gnio_tls_ref_create(nullptr, fx().trust,
                  [](void *, void *) {}, nullptr, &trust.ref),
        GNIO_OK);
    tls.settings.trust = trust.ref;
    std::memset(&resolver, 0, sizeof resolver);
    gcu_resolver_config_default(&resolver);
    resolver.query = Query;
    resolver.query_data = &lookups;
    if (loopback_ok) {
      srv.config.revocation_fetch.address_policy.allow = GHSRV_ADDR_LOOPBACK;
    }
    if (allow_refuses || allow_observes) {
      srv.config.revocation_fetch.allow = [](void * u, const char * host,
                                              size_t len, unsigned port) {
        auto * self = static_cast<RevServer *>(u);
        self->allowed_calls++;
        self->allowed_host.assign(host, len);
        self->allowed_port = port;
        return self->allow_refuses ? 0 : 1;
      };
      srv.config.revocation_fetch.allow_user = this;
    }
    srv.after_create = [this](GHSRV_Server * s) {
      ASSERT_EQ(ghsrv_server_revocation_resolver(s, &resolver, resp.port),
          GHSRV_OK);
    };
    srv.Start(&config);
  }
  bool Connect(tls_loopback::Client & c, const tls_files::Identity & id) {
    Offer offer;
    offer.identity = &id;
    return c.Connect(srv.port, offer);
  }
  // A request answered: TLS 1.3 tells a client its handshake is done before
  // the server has judged the client's certificate, so only an answer shows
  // that it was let in, and the server's work is over once there is one or
  // the connection has been closed on the client.
  bool Serve(tls_loopback::Client & c, const tls_files::Identity & id) {
    return Connect(c, id) && c.Send(Get()) && c.ReadResponses(1);
  }
  std::string Get() const {
    return "GET / HTTP/1.1\r\nHost: toy.test:" + std::to_string(srv.port) +
        "\r\n\r\n";
  }
};

TEST(RevocationServer, AGoodClientIsFetchedForOverTheServersOwnDialer) {
  RevServer s;
  s.Start(true);
  {
    tls_loopback::Client c;
    ASSERT_TRUE(s.Serve(c, fx().good));
  }
  ASSERT_EQ(s.infos.size(), 1u);
  EXPECT_EQ(s.infos[0].client_auth, GTLS_CLIENT_AUTH_AUTHENTICATED);
  EXPECT_EQ(s.infos[0].revocation.summary, GTLS_REVOCATION_CHECKED);
  // The first URL a leaf names is its OCSP responder's, which answers 404;
  // the list is the second.
  EXPECT_GE(s.resp.Count("/rev-ca.crl"), 1);
  EXPECT_GE(s.resp.accepted.load(), 2);
  const std::vector<std::string> heads = s.resp.Heads();
  for (const std::string & h : heads) {
    EXPECT_NE(h.find("Connection: close\r\n"), std::string::npos);
    EXPECT_EQ(h.find("Proxy-"), std::string::npos);
  }
}

TEST(RevocationServer, ARevokedClientIsRefusedAndTheDialerIsReleased) {
  RevServer s;
  s.Start(true);
  {
    tls_loopback::Client c;
    EXPECT_FALSE(s.Serve(c, fx().revoked));
  }
  EXPECT_GE(s.resp.Count("/rev-ca.crl"), 1);
  EXPECT_EQ(s.requests.load(), 0);
}

// A certificate often lists ldap: and https: beside the http: URL. They are
// skipped, never dialed and never an error by themselves; the check goes on
// with the http: URL.
TEST(RevocationServer, NonHttpUrlsAreSkippedAndTheHttpUrlIsUsed) {
  RevServer s;
  s.Start(true);
  {
    tls_loopback::Client c;
    ASSERT_TRUE(s.Serve(c, fx().mixed)) << "[check: fetch-skip-ldap]";
  }
  ASSERT_EQ(s.infos.size(), 1u);
  EXPECT_EQ(s.infos[0].client_auth, GTLS_CLIENT_AUTH_AUTHENTICATED);
  EXPECT_EQ(s.infos[0].revocation.summary, GTLS_REVOCATION_CHECKED);
  EXPECT_GE(s.resp.Count("/rev-ca.crl"), 1);
  // Only the http: URL's name was looked up and dialed.
  EXPECT_EQ(s.resp.Count("cn=rev-ca"), 0);
  EXPECT_EQ(s.resp.Count("8443"), 0);
}

// With no usable URL the context's policy decides: hard refuses, soft serves
// and says the check could not be made.
TEST(RevocationServer, AnLdapOnlyCertificateFollowsThePolicyAndDialsNothing) {
  {
    RevServer s;
    s.Start(true, GTLS_REVOCATION_HARD);
    tls_loopback::Client c;
    EXPECT_FALSE(s.Serve(c, fx().ldaponly)) << "[check: fetch-ldap-only-hard]";
    EXPECT_EQ(s.resp.accepted.load(), 0);
    EXPECT_EQ(s.lookups.load(), 0);
    EXPECT_EQ(s.requests.load(), 0);
  }
  {
    RevServer s;
    s.Start(true, GTLS_REVOCATION_SOFT);
    {
      tls_loopback::Client c;
      ASSERT_TRUE(s.Serve(c, fx().ldaponly));
    }
    ASSERT_EQ(s.infos.size(), 1u);
    EXPECT_EQ(s.infos[0].client_auth, GTLS_CLIENT_AUTH_AUTHENTICATED);
    EXPECT_NE(s.infos[0].revocation.summary, GTLS_REVOCATION_CHECKED);
    EXPECT_EQ(s.resp.accepted.load(), 0);
    EXPECT_EQ(s.lookups.load(), 0);
  }
}

TEST(RevocationServer, AFetchNeverGoesToAnAddressThePolicyRefuses) {
  // The name leads to loopback, which the zero policy does not allow: the
  // resolver refuses the name whole, so nothing is connected to, and the
  // hard-fail context refuses the client.
  RevServer s;
  s.Start(false);
  {
    tls_loopback::Client c;
    EXPECT_FALSE(s.Serve(c, fx().good));
  }
  EXPECT_EQ(s.resp.accepted.load(), 0);
  EXPECT_GE(s.lookups.load(), 1);
}

TEST(RevocationServer, TheAllowCallbackSeesTheHostAndPortAndCanRefuse) {
  RevServer s;
  s.allow_refuses = true;
  s.Start(true);
  {
    tls_loopback::Client c;
    EXPECT_FALSE(s.Serve(c, fx().good));
  }
  EXPECT_GE(s.allowed_calls.load(), 1);
  EXPECT_TRUE(s.allowed_host == "crl.test" || s.allowed_host == "ocsp.test")
      << s.allowed_host;
  EXPECT_EQ(s.allowed_port, 8080u);
  EXPECT_EQ(s.resp.accepted.load(), 0) << "[check: fetch-allow-wired]";
  EXPECT_EQ(s.lookups.load(), 0);
}

TEST(RevocationServer, AnAllowedHostIsGoneToWithTheCallbackAsked) {
  RevServer s;
  s.allow_observes = true;
  s.Start(true);
  {
    tls_loopback::Client c;
    ASSERT_TRUE(s.Serve(c, fx().good));
  }
  EXPECT_GE(s.allowed_calls.load(), 1);
  EXPECT_GE(s.resp.accepted.load(), 1);
}

TEST(RevocationServer, AnAnswererThatNeverAnswersEndsAtTheClocks) {
  RevServer s;
  s.resp.answer = [](const std::string &) { return std::string("\x01hold"); };
  s.srv.config.timeouts.revocation_url_ms = 150;
  s.srv.config.timeouts.revocation_fetch_ms = 400;
  s.Start(true, GTLS_REVOCATION_SOFT);
  const auto begin = std::chrono::steady_clock::now();
  {
    tls_loopback::Client c;
    ASSERT_TRUE(s.Serve(c, fx().good));
  }
  const auto took = std::chrono::steady_clock::now() - begin;
  // Soft fail: the handshake resumed after the fetch gave up, within the
  // suspension's clock and well inside the handshake's.
  EXPECT_LT(took, std::chrono::milliseconds(3000))
      << "[check: fetch-bounds-wired]";
  ASSERT_EQ(s.infos.size(), 1u);
  EXPECT_EQ(s.infos[0].revocation.summary, GTLS_REVOCATION_PARTLY);
}

TEST(RevocationServer, TwoClientsAtOnceShareOneFetch) {
  RevServer s;
  s.resp.answer = [&s](const std::string & line) {
    std::this_thread::sleep_for(std::chrono::milliseconds(150));
    if (line.find("/rev-ca.crl") != std::string::npos) {
      return responder::Responder::Ok(
          std::string(fx().crl.begin(), fx().crl.end()));
    }
    return std::string("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n"
                       "Connection: close\r\n\r\n");
  };
  s.Start(true);
  tls_loopback::Client a;
  tls_loopback::Client b;
  std::thread t1([&] { EXPECT_TRUE(s.Serve(a, fx().good)); });
  std::thread t2([&] { EXPECT_TRUE(s.Serve(b, fx().good)); });
  t1.join();
  t2.join();
  EXPECT_EQ(s.resp.Count("/rev-ca.crl"), 1) << "[check: fetch-sharing-wired]";
}

TEST(RevocationServer, TheSameClientTwiceIsFetchedForOnce) {
  // What the first handshake learned is in the listener's store, and the
  // second finds it there.
  GCERT_RevocationStore * store = nullptr;
  ASSERT_EQ(gcert_revstore_new(nullptr, nullptr, &store), GCERT_OK);
  GNIO_TlsRef * ref = nullptr;
  ASSERT_EQ(gnio_tls_ref_create(nullptr, store, [](void *, void *) {}, nullptr,
                &ref),
      GNIO_OK);
  {
    RevServer s;
    s.config.revocation_store = ref;
    s.Start(true);
    for (int i = 0; i < 2; i++) {
      tls_loopback::Client c;
      ASSERT_TRUE(s.Serve(c, fx().good));
    }
    EXPECT_EQ(s.resp.Count("/rev-ca.crl"), 1) << "[check: fetch-store-unused]";
  }
  (void)gnio_tls_ref_release(ref);
  gcert_revstore_free(store);
}

TEST(RevocationServer, AChainThatDoesNotValidateCostsNoFetch) {
  // A self-signed certificate that names a list: the chain is not the
  // server's to trust, so nothing it names is asked for.
  tls_files::Identity self("../revocation/selfsigned");
  RevServer s;
  s.Start(true, GTLS_REVOCATION_SOFT);
  {
    tls_loopback::Client c;
    EXPECT_FALSE(s.Serve(c, self));
  }
  EXPECT_EQ(s.resp.accepted.load(), 0);
  EXPECT_EQ(s.lookups.load(), 0);
}

TEST(RevocationServer, AServerDestroyedAfterFetchesHoldsNothing) {
  RevServer s;
  s.Start(true);
  {
    tls_loopback::Client c;
    ASSERT_TRUE(s.Serve(c, fx().good));
  }
  s.srv.StopAndJoin();
  GHSRV_RevocationStats st =
      ghsrv_revocation_stats(ghsrv_server_revocation(s.srv.server));
  EXPECT_EQ(st.bytes, 0u);
  EXPECT_EQ(ghsrv_revocation_outstanding(ghsrv_server_revocation(s.srv.server)), 0u);
}

TEST(RevocationServer, ACallerSuppliedFetcherIsRefused) {
  ServerTls tls;
  GNIO_TlsFetcher mine{nullptr, [](void *, GNIO_Conn *, GTLS_Conn *) {},
      [](void *, GNIO_Conn *, GTLS_Conn *) {}};
  tls.settings.fetcher = &mine;
  GHSRV_ListenerConfig config;
  ghsrv_listener_config_default(&config);
  config.tls = &tls.settings;
  const char * why = ghsrv_listener_config_problem(&config);
  ASSERT_NE(why, nullptr) << "[check: fetch-fetcher-supplied]";
  EXPECT_NE(std::string(why).find("fetcher"), std::string::npos);
}

} // namespace

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
