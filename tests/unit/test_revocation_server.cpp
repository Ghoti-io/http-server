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
#include "counting_allocator.h"
#include "ws_sock.h"

#include "../counts.h"
#include "../../src/server/revocation.h"

#include <ghoti.io/cutil/socket.h>
#include <ghoti.io/net/budget.h>

#include <atomic>
#include <chrono>
#include <cstring>
#include <functional>
#include <string>
#include <thread>
#include <vector>

namespace {

using tls_loopback::Offer;
using tls_loopback::ServerTls;

// What the resolver counts, and how long it takes over each answer.
struct Lookups : std::atomic<int> {
  using std::atomic<int>::atomic;
  std::atomic<int> delay_ms{0};
};

// The names the certificates carry, answered with loopback.
GCU_Resolver_Result Query(void * data, const char * name,
    GCU_Socket_Family family, GCU_Socket_Type, GCU_Socket_Address * addresses,
    size_t capacity, size_t * count, int *, int *) {
  auto * seen = static_cast<Lookups *>(data);
  (*seen)++;
  std::this_thread::sleep_for(
      std::chrono::milliseconds(seen->delay_ms.load()));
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
  Lookups lookups{0};
  std::atomic<int> allowed_calls{0};
  std::string allowed_host;
  unsigned allowed_port = 0;
  bool allow_refuses = false;
  std::atomic<int> requests{0};
  std::vector<GHSRV_TlsInfo> infos;
  bool allow_observes = false;
  // Called with the count, from the allow callback.
  std::function<void(int)> on_allow;
  // A test that refuses memory: a response the server could not make is its
  // outcome, not a failure.
  bool memory_may_fail = false;
  // 0: the responder's. Otherwise the port every fetch is dialed at.
  uint16_t dial_port = 0;
  loopback::Server srv;
  // Loops the test runs itself, on its own thread (UseOwnLoops).
  std::vector<GCU_Loop *> loops;
  std::vector<GNIO_Loop *> handles;

  RevServer() {
    ghsrv_listener_config_default(&config);
    // Room for the longest fetch clock a test gives.
    srv.config.net_timeouts.handshake_ms = 30000;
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
      const GHSRV_Result sent = ghsrv_request_respond(r, &h, 0, nullptr);
      const GHSRV_Result wrote = ghsrv_request_write(r, "ok", 2, 1, nullptr);
      if (!memory_may_fail) {
        EXPECT_EQ(sent, GHSRV_OK);
        EXPECT_EQ(wrote, GHSRV_OK);
      }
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
        if (self->on_allow) {
          self->on_allow(self->allowed_calls.load());
        }
        return self->allow_refuses ? 0 : 1;
      };
      srv.config.revocation_fetch.allow_user = this;
    }
    srv.after_create = [this](GHSRV_Server * s) {
      ASSERT_EQ(ghsrv_server_revocation_resolver(
                    s, &resolver, dial_port != 0 ? dial_port : resp.port),
          GHSRV_OK);
    };
    srv.Start(&config);
  }
  // The server runs on @p n loops that this thread runs, so that what a loop
  // is holding can be read, and which connection is on which loop is not left
  // to chance of a thread each. Before Start.
  void UseOwnLoops(size_t n) {
    srv.threads = 0;
    srv.before_listen = [this, n](GHSRV_Server * sv) {
      for (size_t i = 0; i < n; i++) {
        GCU_Loop * l = nullptr;
        GNIO_Loop * h = nullptr;
        ASSERT_EQ(gcu_loop_create(&l, nullptr), GCU_LOOP_OK);
        ASSERT_EQ(ghsrv_server_attach_loop(sv, l, &h), GHSRV_OK);
        loops.push_back(l);
        handles.push_back(h);
      }
    };
  }
  // Runs the loops until @p done or @p ms have passed.
  bool Pump(const std::function<bool()> & done, int ms) {
    const auto end =
        std::chrono::steady_clock::now() + std::chrono::milliseconds(ms);
    while (!done()) {
      if (std::chrono::steady_clock::now() > end) {
        return false;
      }
      for (GCU_Loop * l : loops) {
        (void)gcu_loop_run_once(l, 1);
      }
    }
    return true;
  }
  GHSRV_Revocation * Rev() {
    return ghsrv_server_revocation(srv.server);
  }
  // Stops a server that runs on the test's own loops, and everything it
  // holds, as ghsrv_server_destroy asks for it.
  // @p what names the test's own tag for the case where the fetch's work does
  // not end.
  void Finish(const char * what = "") {
    ASSERT_EQ(ghsrv_server_stop(srv.server, 0), GHSRV_OK);
    const bool ended = Pump(
        [this] { return ghsrv_revocation_outstanding(Rev()) == 0; }, 10000);
    EXPECT_TRUE(ended) << "the fetch's work did not end " << what;
    if (!ended) {
      // The server cannot be taken down with work still on it (a defect the
      // test has just reported): it is left standing, so that the report is
      // the failure and not a crash in the teardown.
      srv.server = nullptr;
      return;
    }
    for (size_t i = 0; i < loops.size(); i++) {
      (void)gcu_loop_destroy(loops[i]);
      EXPECT_EQ(gnio_server_detach_loop(handles[i]), GNIO_OK);
    }
    size_t outstanding = 0;
    EXPECT_EQ(counts::Destroy(srv.server, &outstanding), GHSRV_OK)
        << outstanding;
    srv.server = nullptr;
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
    // Nothing to fetch is told to the handshake at once ("unavailable"), so
    // it ends with the policy's answer and does not wait for a clock.
    const auto begin = std::chrono::steady_clock::now();
    EXPECT_FALSE(s.Serve(c, fx().ldaponly));
    EXPECT_LT(std::chrono::steady_clock::now() - begin,
        std::chrono::seconds(3))
        << "the handshake waited on a fetch that was never made "
           "[check: fetch-ldap-only-hard]";
    EXPECT_EQ(s.resp.accepted.load(), 0);
    EXPECT_EQ(s.lookups.load(), 0);
    EXPECT_EQ(s.requests.load(), 0);
  }
  {
    RevServer s;
    s.Start(true, GTLS_REVOCATION_SOFT);
    {
      tls_loopback::Client c;
      const auto begin = std::chrono::steady_clock::now();
      ASSERT_TRUE(s.Serve(c, fx().ldaponly));
      EXPECT_LT(std::chrono::steady_clock::now() - begin,
          std::chrono::seconds(3));
      // A second request on the connection carries the same report.
      ASSERT_TRUE(c.Send(s.Get()));
      ASSERT_TRUE(c.ReadResponses(2));
    }
    ASSERT_EQ(s.infos.size(), 2u);
    for (const GHSRV_TlsInfo & i : s.infos) {
      EXPECT_EQ(i.client_auth, GTLS_CLIENT_AUTH_AUTHENTICATED);
      // A check was made and had nothing to go on: the report says the leaf
      // was left unchecked, which a report never filled in (all zero) cannot
      // say.
      EXPECT_EQ(i.revocation.summary, GTLS_REVOCATION_PARTLY);
      EXPECT_EQ(i.revocation.result, GTLS_OK);
      ASSERT_GE(i.revocation.count, 1u);
      EXPECT_EQ(i.revocation.outcome[0].status, GCERT_OUTCOME_UNCHECKED);
    }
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

// A reload reaches the next suspended handshake, on a loop whose fetcher is
// busy with an older one too, and leaves that one its clocks.
TEST(RevocationServer, ReloadedClocksApplyToTheNextHandshake) {
  RevServer s;
  s.resp.answer = [](const std::string &) { return std::string("\x01hold"); };
  s.srv.config.timeouts.revocation_url_ms = 6000;
  s.srv.config.timeouts.revocation_fetch_ms = 6000;
  s.Start(true, GTLS_REVOCATION_SOFT);
  tls_loopback::Client first;
  std::chrono::steady_clock::duration first_took{};
  const auto begin = std::chrono::steady_clock::now();
  std::thread t([&] {
    EXPECT_TRUE(s.Serve(first, fx().good));
    first_took = std::chrono::steady_clock::now() - begin;
  });
  for (int i = 0; i < 2000 && s.resp.accepted.load() == 0; i++) {
    std::this_thread::sleep_for(std::chrono::milliseconds(2));
  }
  ASSERT_GE(s.resp.accepted.load(), 1);
  GHSRV_Timeouts timeouts;
  ASSERT_EQ(ghsrv_server_settings(
                s.srv.server, nullptr, &timeouts, nullptr, nullptr),
      GHSRV_OK);
  timeouts.revocation_url_ms = 200;
  timeouts.revocation_fetch_ms = 400;
  ASSERT_EQ(ghsrv_server_reload_settings(
                s.srv.server, nullptr, &timeouts, nullptr, nullptr),
      GHSRV_OK);
  const auto second_begin = std::chrono::steady_clock::now();
  {
    tls_loopback::Client second;
    ASSERT_TRUE(s.Serve(second, fx().good));
  }
  EXPECT_LT(std::chrono::steady_clock::now() - second_begin,
      std::chrono::milliseconds(3000))
      << "[check: reload-revocation-next]";
  t.join();
  EXPECT_GE(first_took, std::chrono::milliseconds(5000))
     ;
}

// The limits alone, reloaded, reach the fetcher: the bytes it may hold, which
// every loop of the server shares.
TEST(RevocationServer, AReloadedByteCapAppliesToTheNextHandshake) {
  RevServer s;
  // Less than the list; the cap on one list may not pass the cap on them all.
  s.srv.config.limits.revocation_max_crl_bytes = 64;
  s.srv.config.limits.revocation_max_bytes_in_flight = 64;
  s.Start(true, GTLS_REVOCATION_SOFT);
  {
    tls_loopback::Client c;
    ASSERT_TRUE(s.Serve(c, fx().good));
  }
  GHSRV_Limits limits;
  ASSERT_EQ(ghsrv_server_settings(
                s.srv.server, &limits, nullptr, nullptr, nullptr),
      GHSRV_OK);
  GHSRV_Limits usual;
  ghsrv_limits_default(&usual);
  limits.revocation_max_crl_bytes = usual.revocation_max_crl_bytes;
  limits.revocation_max_bytes_in_flight = usual.revocation_max_bytes_in_flight;
  ASSERT_EQ(ghsrv_server_reload_settings(
                s.srv.server, &limits, nullptr, nullptr, nullptr),
      GHSRV_OK);
  {
    tls_loopback::Client c;
    ASSERT_TRUE(s.Serve(c, fx().good));
  }
  ASSERT_EQ(s.infos.size(), 2u);
  EXPECT_EQ(s.infos[0].revocation.summary, GTLS_REVOCATION_PARTLY);
  EXPECT_EQ(s.infos[1].revocation.summary, GTLS_REVOCATION_CHECKED)
      << "[check: reload-revocation-bytes]";
}

// A longer URL clock given by a reload is the dial's too, on a loop whose
// fetcher was made under the shorter one and is still busy.
TEST(RevocationServer, AReloadedUrlClockIsTheDialsToo) {
  RevServer s;
  std::atomic<bool> hold{true};
  s.resp.answer = [&hold](const std::string & line) {
    if (hold.exchange(false)) {
      return std::string("\x01hold");
    }
    if (line.find("/rev-ca.crl") != std::string::npos) {
      return responder::Responder::Ok(
          std::string(fx().crl.begin(), fx().crl.end()));
    }
    return std::string("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n"
                       "Connection: close\r\n\r\n");
  };
  s.srv.config.timeouts.revocation_url_ms = 1000;
  s.srv.config.timeouts.revocation_fetch_ms = 8000;
  s.Start(true, GTLS_REVOCATION_SOFT);
  // Its one http: URL, the list's, is held until the clock it was given ends.
  tls_loopback::Client first;
  std::thread t([&] { EXPECT_TRUE(s.Serve(first, fx().mixed)); });
  ASSERT_TRUE(wssock::WaitFor([&] { return s.resp.accepted.load() >= 1; }));
  GHSRV_Timeouts timeouts;
  ASSERT_EQ(ghsrv_server_settings(
                s.srv.server, nullptr, &timeouts, nullptr, nullptr),
      GHSRV_OK);
  timeouts.revocation_url_ms = 6000;
  ASSERT_EQ(ghsrv_server_reload_settings(
                s.srv.server, nullptr, &timeouts, nullptr, nullptr),
      GHSRV_OK);
  // Longer than the dial had, and within what it has now.
  s.lookups.delay_ms = 1500;
  {
    tls_loopback::Client second;
    EXPECT_TRUE(s.Serve(second, fx().good));
  }
  t.join();
  ASSERT_EQ(s.infos.size(), 2u);
  EXPECT_EQ(s.infos[0].revocation.summary, GTLS_REVOCATION_PARTLY);
  EXPECT_EQ(s.infos[1].revocation.summary, GTLS_REVOCATION_CHECKED)
      << "[check: reload-revocation-dial]";
}

// Once a destroy has gone ahead, a reload is refused: it would give settings
// to what is being taken apart.
TEST(RevocationServer, AReloadDuringTheDestroyIsRefused) {
  static struct Hook {
    std::atomic<GHSRV_Server *> server{nullptr};
    std::atomic<int> result{-1};
  } hook;
  hook.server = nullptr;
  hook.result = -1;
  GHSRV_Allocator a = *ghsrv_allocator_default();
  a.free_fn = [](void * ctx, void * p) {
    // The first thing given back once the destroy has begun.
    GHSRV_Server * server = hook.server.exchange(nullptr);
    if (server != nullptr) {
      hook.result = ghsrv_server_reload_settings(
          server, nullptr, nullptr, nullptr, nullptr);
    }
    ghsrv_allocator_default()->free_fn(ctx, p);
  };
  RevServer s;
  s.srv.config.allocator = &a;
  s.Start(true);
  s.srv.StopAndJoin(0);
  ASSERT_TRUE(wssock::WaitFor(
      [&] { return ghsrv_revocation_outstanding(s.Rev()) == 0; }));
  hook.server = s.srv.server;
  size_t open = 0;
  EXPECT_EQ(counts::Destroy(s.srv.server, &open), GHSRV_OK) << open;
  s.srv.server = nullptr;
  hook.server = nullptr;
  EXPECT_EQ(hook.result.load(), GHSRV_ERR_REFUSED)
      << "[check: reload-destroying]";
}

// A destroy goes ahead once no loop has a fetcher, so one is counted until its
// memory has been given back: seen from the free itself.
TEST(RevocationServer, ALoopsFetcherIsCountedUntilItIsFreed) {
  static struct Hook {
    std::atomic<GHSRV_Revocation *> rev{nullptr};
    std::atomic<uintptr_t> fetcher{0};
    std::atomic<bool> none_left{false};
    std::atomic<bool> freed{false};
    bool early = false;
    std::thread other;
  } hook;
  GHSRV_Allocator a = *ghsrv_allocator_default();
  a.free_fn = [](void * ctx, void * p) {
    // The server's budget keeps a few octets ahead of what it hands out.
    const uintptr_t fetcher = hook.fetcher;
    if (fetcher != 0 && p != nullptr &&
        fetcher - reinterpret_cast<uintptr_t>(p) < 64) {
      hook.fetcher = 0;
      hook.other = std::thread([] {
        hook.none_left = ghsrv_revocation_outstanding(hook.rev) == 0;
      });
      std::this_thread::sleep_for(std::chrono::milliseconds(300));
      hook.early = hook.none_left;
      hook.freed = true;
    }
    ghsrv_allocator_default()->free_fn(ctx, p);
  };
  RevServer s;
  s.srv.config.allocator = &a;
  const auto answer = s.resp.answer;
  s.resp.answer = [&](const std::string & line) {
    hook.fetcher =
        reinterpret_cast<uintptr_t>(ghsrv_revocation_test_loop(s.Rev()));
    EXPECT_NE(hook.fetcher, 0u);
    return answer(line);
  };
  s.Start(true);
  hook.rev = s.Rev();
  {
    tls_loopback::Client c;
    EXPECT_TRUE(s.Serve(c, fx().good));
  }
  ASSERT_TRUE(wssock::WaitFor([&] { return hook.freed.load(); }));
  hook.other.join();
  EXPECT_FALSE(hook.early) << "[check: revocation-freed-counted]";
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


// ---- The wiring: what the core is told, and when --------------------------------

// A thread that connects with an identity, keeps the connection until told
// to leave, and says whether its handshake went through.
struct Holder {
  std::atomic<bool> leave{false};
  std::atomic<int> connected{0};
  std::vector<std::thread> threads;
  void Add(RevServer & s, const tls_files::Identity & id) {
    threads.emplace_back([this, &s, &id] {
      tls_loopback::Client c;
      if (s.Connect(c, id)) {
        connected++;
        while (!leave.load()) {
          std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
      }
    });
  }
  void Join() {
    leave = true;
    for (std::thread & th : threads) {
      th.join();
    }
    threads.clear();
  }
  ~Holder() {
    Join();
  }
};

const std::function<std::string(const std::string &)> kHold =
    [](const std::string &) { return std::string("\x01hold"); };

// Two loops run by one thread: a thread-local "the loop of the last accept"
// is the wrong loop for every connection that is not the last one accepted.
// Several clients are held in a fetch the responder never answers, then leave:
// each one's suspension must be found, on its own loop, and canceled, so that
// the fetchers are gone long before the clocks (20 s) would end them.
TEST(RevocationServer, ACancelFindsTheLoopTheConnectionRunsOnNotTheThreads) {
  RevServer s;
  s.resp.answer = kHold;
  s.srv.config.timeouts.revocation_url_ms = 20000;
  s.srv.config.timeouts.revocation_fetch_ms = 20000;
  s.UseOwnLoops(2);
  s.Start(true, GTLS_REVOCATION_SOFT);
  ASSERT_EQ(s.loops.size(), 2u);
  constexpr size_t kClients = 8;
  Holder h;
  for (size_t i = 0; i < kClients; i++) {
    h.Add(s, fx().good);
  }
  const bool held = s.Pump(
      [&] { return ghsrv_revocation_stats(s.Rev()).suspended == kClients; },
      15000);
  const GHSRV_RevocationStats mid = ghsrv_revocation_stats(s.Rev());
  EXPECT_TRUE(held) << mid.suspended << " of " << kClients << " suspended";
  // The test means nothing unless both loops hold some of them.
  EXPECT_GE(mid.loops, 2u) << "every connection ran on one loop";
  h.leave = true;
  const bool gone = s.Pump(
      [&] { return ghsrv_revocation_stats(s.Rev()).suspended == 0; }, 5000);
  EXPECT_TRUE(gone) << ghsrv_revocation_stats(s.Rev()).suspended
                    << " suspensions outlived their connections "
                       "[check: fetch-cancel-own-loop]";
  h.Join();
  s.Finish();
}

// A client that leaves while its fetch is still dialing takes the fetch with
// it: the dial is canceled, nothing is left holding the loop's fetcher, and no
// clock has to end it. The responder is a listener whose queue is full, so
// that the connect hangs.
TEST(RevocationServer, AClientThatLeavesMidDialTakesItsFetchWithIt) {
  responder::Blackhole hole;
  ASSERT_TRUE(hole.Start());
  RevServer s;
  s.dial_port = hole.port;
  s.srv.config.timeouts.revocation_url_ms = 20000;
  s.srv.config.timeouts.revocation_fetch_ms = 20000;
  s.UseOwnLoops(1);
  s.Start(true, GTLS_REVOCATION_SOFT);
  Holder h;
  h.Add(s, fx().good);
  ASSERT_TRUE(s.Pump([&] {
    const GHSRV_RevocationStats st = ghsrv_revocation_stats(s.Rev());
    return st.suspended == 1 && st.dials >= 1;
  }, 15000));
  EXPECT_EQ(s.resp.accepted.load(), 0);
  h.leave = true;
  EXPECT_TRUE(s.Pump(
      [&] { return ghsrv_revocation_stats(s.Rev()).loops == 0; }, 5000))
      << "the fetch outlived its last waiter "
         "[check: fetch-close-cancels-dial]";
  h.Join();
  s.Finish("after the client left [check: fetch-cancel-reaches-core]");
}

// A client that leaves while its fetch is answering: the connection to the
// responder is closed by the server, which has no use for the answer.
TEST(RevocationServer, AClientThatLeavesMidAnswerClosesTheFetchsConnection) {
  RevServer s;
  s.resp.answer = [](const std::string &) {
    // The head of an answer that never ends.
    return std::string("HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n"
                       "partial\x01hold");
  };
  s.srv.config.timeouts.revocation_url_ms = 20000;
  s.srv.config.timeouts.revocation_fetch_ms = 20000;
  s.UseOwnLoops(1);
  s.Start(true, GTLS_REVOCATION_SOFT);
  Holder h;
  h.Add(s, fx().good);
  ASSERT_TRUE(s.Pump([&] { return s.resp.accepted.load() >= 1; }, 15000));
  ASSERT_TRUE(s.Pump(
      [&] { return ghsrv_revocation_stats(s.Rev()).bytes > 0; }, 5000));
  h.leave = true;
  EXPECT_TRUE(s.Pump([&] { return s.resp.peer_closed.load() >= 1; }, 5000))
      << "[check: fetch-cancel-closes-connection]";
  EXPECT_TRUE(s.Pump(
      [&] { return ghsrv_revocation_stats(s.Rev()).loops == 0; }, 5000));
  EXPECT_EQ(ghsrv_revocation_stats(s.Rev()).bytes, 0u);
  h.Join();
  s.Finish();
}

// The budget is pressed while a want is admitted: the want waits and is tried
// again within the retry interval, whatever else the loop's timer is waiting
// for (here, another handshake's clock 20 s away).
TEST(RevocationServer, APressedBudgetHoldsAFetchAndTheRetryMovesTheTimer) {
  RevServer s;
  std::atomic<int> ocsp_holds{0};
  s.resp.answer = [&](const std::string & line) {
    if (line.find("/rev-ca.crl") != std::string::npos) {
      return responder::Responder::Ok(
          std::string(fx().crl.begin(), fx().crl.end()));
    }
    // The first OCSP request is never answered; the others are.
    if (ocsp_holds++ == 0) {
      return std::string("\x01hold");
    }
    return std::string("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n"
                       "Connection: close\r\n\r\n");
  };
  s.srv.config.timeouts.revocation_url_ms = 20000;
  s.srv.config.timeouts.revocation_fetch_ms = 20000;
  // A budget of 4 MiB pressed at a thousandth is pressed by the connections'
  // own buffers.
  s.srv.config.net_limits.budget_bytes = 4u << 20;
  s.UseOwnLoops(1);
  std::atomic<bool> pressed{false};
  s.allow_observes = true;
  s.on_allow = [&](int n) {
    if (n == 2) {
      GNIO_Budget * b = gnio_server_budget(ghsrv_server_net(s.srv.server));
      gnio_budget_set_pressure(b, 1);
      pressed = true;
    }
  };
  s.Start(true, GTLS_REVOCATION_SOFT);
  GNIO_Budget * budget = gnio_server_budget(ghsrv_server_net(s.srv.server));
  Holder h;
  h.Add(s, fx().revoked);
  ASSERT_TRUE(s.Pump([&] { return s.resp.accepted.load() >= 1; }, 15000));
  std::atomic<int> second{-1};
  std::thread second_client([&] {
    tls_loopback::Client c;
    second = s.Serve(c, fx().good) ? 1 : 0;
  });
  ASSERT_TRUE(s.Pump([&] { return pressed.load(); }, 15000));
  // Pressed: the second client's fetch is held, whatever the clocks say.
  s.Pump([] { return false; }, 300);
  EXPECT_EQ(s.resp.accepted.load(), 1);
  gnio_budget_set_pressure(budget, GNIO_BUDGET_PRESSURE_DEFAULT);
  EXPECT_TRUE(s.Pump([&] { return second.load() >= 0; }, 8000))
      << "[check: fetch-timer-rearmed]";
  second_client.join();
  EXPECT_EQ(second.load(), 1);
  EXPECT_GE(s.resp.accepted.load(), 2) << "[check: fetch-pressed-held]";
  h.Join();
  s.Finish();
}

// More than the server-wide bound on answer bytes is never held, across the
// loops: two fetches that each fit alone do not both fit.
TEST(RevocationServer, TheServerWideBoundOnAnswerBytesHoldsAcrossLoops) {
  RevServer s;
  s.resp.answer = [](const std::string &) {
    return std::string("HTTP/1.1 200 OK\r\nContent-Length: 1400\r\n\r\n"
                       "partial\x01hold");
  };
  s.srv.config.timeouts.revocation_url_ms = 20000;
  s.srv.config.timeouts.revocation_fetch_ms = 20000;
  // One answer buffer (1 KiB to start) fits; two do not.
  s.srv.config.limits.revocation_max_bytes_in_flight = 1500;
  s.srv.config.limits.revocation_max_crl_bytes = 1500;
  s.UseOwnLoops(2);
  s.Start(true, GTLS_REVOCATION_SOFT);
  // Rounds of two clients with different keys, until a round puts them on two
  // loops: a fetch of each, held, so that they are in flight together.
  bool two_loops = false;
  size_t peak = 0;
  for (int round = 0; round < 20 && !two_loops; round++) {
    Holder h;
    h.Add(s, fx().good);
    h.Add(s, fx().revoked);
    ASSERT_TRUE(s.Pump([&] { return h.connected.load() == 2; }, 15000));
    ASSERT_TRUE(s.Pump([&] {
      return ghsrv_revocation_stats(s.Rev()).suspended == 2;
    }, 15000));
    // Watched for a while: the bytes held, and whether the two are on two loops.
    s.Pump([&] {
      const GHSRV_RevocationStats st = ghsrv_revocation_stats(s.Rev());
      peak = std::max(peak, st.bytes);
      two_loops = two_loops || st.loops == 2;
      return false;
    }, 400);
    h.leave = true;
    ASSERT_TRUE(s.Pump(
        [&] { return ghsrv_revocation_stats(s.Rev()).suspended == 0; }, 5000));
    h.Join();
  }
  EXPECT_TRUE(two_loops) << "no round put the two on two loops";
  EXPECT_GT(peak, 0u);
  EXPECT_LE(peak, 1500u) << "[check: fetch-bytes-bound]";
  s.Finish();
}

// A reload of a listener that fetches keeps it fetching: the listener's new
// settings are given the server's fetcher as the first were.
TEST(RevocationServer, AReloadedListenerStillFetches) {
  RevServer s;
  s.Start(true);
  ServerTls again;
  again.config.client_auth = GTLS_CLIENT_AUTH_REQUIRE;
  again.config.revocation_mode = GTLS_REVOCATION_HARD;
  again.config.revocation_fetch = GTLS_REVOCATION_FETCH_ON;
  again.settings.trust = s.trust.ref;
  ASSERT_EQ(ghsrv_server_reload_tls(s.srv.server, s.srv.listener,
                &again.settings),
      GHSRV_OK)
      << "[check: fetch-reload-keeps-fetcher]";
  {
    tls_loopback::Client c;
    ASSERT_TRUE(s.Serve(c, fx().good));
  }
  ASSERT_EQ(s.infos.size(), 1u);
  EXPECT_EQ(s.infos[0].revocation.summary, GTLS_REVOCATION_CHECKED);
  EXPECT_GE(s.resp.Count("/rev-ca.crl"), 1);
  // And a revoked client is still refused by it.
  {
    tls_loopback::Client c;
    EXPECT_FALSE(s.Serve(c, fx().revoked));
  }
}

// A server stopped with a handshake suspended on a fetch that never answers
// holds nothing afterwards: no suspension, no dial, no bytes.
TEST(RevocationServer, AServerStoppedMidFetchHoldsNothing) {
  RevServer s;
  s.resp.answer = [](const std::string &) {
    return std::string("HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n"
                       "partial\x01hold");
  };
  s.srv.config.timeouts.revocation_url_ms = 20000;
  s.srv.config.timeouts.revocation_fetch_ms = 20000;
  s.UseOwnLoops(1);
  s.Start(true, GTLS_REVOCATION_SOFT);
  Holder h;
  h.Add(s, fx().good);
  ASSERT_TRUE(s.Pump([&] {
    return ghsrv_revocation_stats(s.Rev()).bytes > 0;
  }, 15000));
  // Stopped with the suspension open and the client still there.
  ASSERT_EQ(ghsrv_server_stop(s.srv.server, 0), GHSRV_OK);
  EXPECT_TRUE(s.Pump(
      [&] { return ghsrv_revocation_outstanding(s.Rev()) == 0; }, 10000));
  EXPECT_EQ(ghsrv_revocation_stats(s.Rev()).bytes, 0u);
  h.Join();
  for (size_t i = 0; i < s.loops.size(); i++) {
    (void)gcu_loop_destroy(s.loops[i]);
    EXPECT_EQ(gnio_server_detach_loop(s.handles[i]), GNIO_OK);
  }
  size_t outstanding = 0;
  EXPECT_EQ(counts::Destroy(s.srv.server, &outstanding), GHSRV_OK)
      << outstanding;
  s.srv.server = nullptr;
}

// What a fetcher counted is kept when its loop's fetcher is freed.
TEST(RevocationServer, TheTotalsOutliveTheLoopsFetcher) {
  RevServer s;
  s.Start(true);
  {
    tls_loopback::Client c;
    ASSERT_TRUE(s.Serve(c, fx().good));
  }
  s.srv.StopAndJoin();
  const GHSRV_RevocationStats st =
      ghsrv_revocation_stats(ghsrv_server_revocation(s.srv.server));
  EXPECT_GE(st.dials, 2u);
  EXPECT_GE(st.answered, 1u) << "[check: fetch-totals-kept]";
  EXPECT_EQ(st.loops, 0u);
}

// A responder that goes on sending after the answer is whole, and closes late:
// the answer is used once, and the extra octets and the late end change
// nothing (the connection was the core's to close, and it did).
TEST(RevocationServer, OctetsAfterTheAnswerAreIgnored) {
  RevServer s;
  s.resp.answer = [](const std::string & line) {
    if (line.find("/rev-ca.crl") != std::string::npos) {
      return responder::Responder::Ok(
                 std::string(fx().crl.begin(), fx().crl.end())) +
          std::string("trailing octets that nobody asked for\x01hold");
    }
    return std::string("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n"
                       "Connection: close\r\n\r\n");
  };
  s.Start(true);
  {
    tls_loopback::Client c;
    ASSERT_TRUE(s.Serve(c, fx().good));
  }
  ASSERT_EQ(s.infos.size(), 1u);
  EXPECT_EQ(s.infos[0].revocation.summary, GTLS_REVOCATION_CHECKED);
  EXPECT_EQ(s.resp.Count("/rev-ca.crl"), 1);
}

// A blackholed address does not hold a soft handshake until the handshake's
// own clock: the URL clock ends it, and the next URL is tried; and what the
// canceled dials held is freed, so that the loop's fetcher goes and the server
// can be destroyed.
TEST(RevocationServer, ABlackholedAddressEndsAtTheUrlClock) {
  responder::Blackhole hole;
  ASSERT_TRUE(hole.Start());
  RevServer s;
  s.dial_port = hole.port;
  s.srv.config.timeouts.revocation_url_ms = 300;
  s.srv.config.timeouts.revocation_fetch_ms = 3000;
  s.UseOwnLoops(1);
  s.Start(true, GTLS_REVOCATION_SOFT);
  std::atomic<int> served{-1};
  const auto begin = std::chrono::steady_clock::now();
  std::thread client([&] {
    tls_loopback::Client c;
    served = s.Serve(c, fx().good) ? 1 : 0;
  });
  EXPECT_TRUE(s.Pump([&] { return served.load() >= 0; }, 10000));
  const auto took = std::chrono::steady_clock::now() - begin;
  client.join();
  EXPECT_EQ(served.load(), 1);
  // Two URLs, each cut at its own clock.
  EXPECT_LT(took, std::chrono::milliseconds(2500));
  ASSERT_EQ(s.infos.size(), 1u);
  EXPECT_EQ(s.infos[0].revocation.summary, GTLS_REVOCATION_PARTLY);
  EXPECT_TRUE(s.Pump(
      [&] { return ghsrv_revocation_stats(s.Rev()).loops == 0; }, 5000))
      << "[check: fetch-canceled-dial-freed]";
  s.Finish();
}

// The dialer's own clock: a dial is ended at the URL clock of the fetch that
// began it, whoever has joined it since. A second client joins the first one's
// dial to a blackholed address halfway through the URL's time. The dial ends
// at the first client's URL clock, so the second client's URL fails with it
// and both go on to the next URL together; a dial left to the joiner's clock
// alone would hold the second client a joiner's offset longer on each URL.
TEST(RevocationServer, ADialIsEndedByTheClockOfTheFetchThatMadeIt) {
  responder::Blackhole hole;
  ASSERT_TRUE(hole.Start());
  RevServer s;
  s.dial_port = hole.port;
  const int kUrlMs = 800 * loopback::Slower();
  const int kJoinMs = 400 * loopback::Slower();
  s.srv.config.timeouts.revocation_url_ms = static_cast<uint32_t>(kUrlMs);
  s.srv.config.timeouts.revocation_fetch_ms = 10000u * loopback::Slower();
  s.srv.config.net_timeouts.handshake_ms = 30000u * loopback::Slower();
  s.UseOwnLoops(1);
  s.Start(true, GTLS_REVOCATION_SOFT);
  std::atomic<int> first{-1};
  std::atomic<int> second{-1};
  std::thread a([&] {
    tls_loopback::Client c;
    first = s.Serve(c, fx().good) ? 1 : 0;
  });
  ASSERT_TRUE(s.Pump(
      [&] { return ghsrv_revocation_stats(s.Rev()).dials >= 1; }, 15000));
  const auto begin = std::chrono::steady_clock::now();
  s.Pump([] { return false; }, kJoinMs);
  std::thread b([&] {
    tls_loopback::Client c;
    second = s.Serve(c, fx().good) ? 1 : 0;
  });
  EXPECT_TRUE(s.Pump(
      [&] { return first.load() >= 0 && second.load() >= 0; }, 15000 * loopback::Slower()));
  const auto took = std::chrono::steady_clock::now() - begin;
  a.join();
  b.join();
  EXPECT_EQ(first.load(), 1);
  EXPECT_EQ(second.load(), 1);
  // Two URLs, each cut at the clock of the dial that began it: both clients
  // are served 2 * kUrlMs after that dial began. The joiner's own clock on
  // each URL would end them kJoinMs later (2 * kUrlMs + kJoinMs); the bound
  // is halfway between.
  EXPECT_LT(took, std::chrono::milliseconds(2 * kUrlMs + kJoinMs / 2))
      << "[check: fetch-dial-unbounded]";
  EXPECT_TRUE(s.Pump(
      [&] { return ghsrv_revocation_stats(s.Rev()).loops == 0; }, 5000));
  s.Finish();
}

// Memory that runs out while a fetch is made. The allocation after the server
// is listening are refused in turn, once each and then from one on, and the
// client is let in or not; what must hold in every case is that nothing hangs,
// nothing is left held when the server is destroyed, and every block that was
// given out came back.
TEST(RevocationServer, MemoryRefusedAtEveryPointOfAFetchLeavesNothingHeld) {
  size_t window = 0;
  int served = 0, refused = 0;
  int unmade = 0; // fetches there was no memory to make a record of
  for (long n = -1; n < 4000; n++) {
    for (int sticky = 0; sticky < (n < 0 ? 1 : 2); sticky++) {
      if (sticky && n % 5 != 0) {
        continue;
      }
      counting_allocator::Counting mem;
      size_t base = 0;
      {
        RevServer s;
        s.srv.config.allocator = &mem.allocator;
        s.memory_may_fail = true;
        s.Start(true);
        base = mem.allocations.load();
        if (n >= 0) {
          mem.sticky = sticky != 0;
          mem.fail_at = static_cast<long>(base) + n;
        }
        {
          tls_loopback::Client c;
          if (s.Serve(c, fx().good)) {
            served++;
          } else {
            refused++;
          }
        }
        if (n < 0) {
          EXPECT_EQ(served, 1) << "the control fetch is let in";
          // The fetch's work is the allocations made since the listener was up.
          window = mem.allocations.load() - base;
          EXPECT_GT(window, 10u);
        }
        mem.fail_at = -1;
        mem.sticky = false;
        s.srv.StopAndJoin();
        const GHSRV_ServerCounts c = s.srv.Stats().counts;
        const GHSRV_RevocationStats st = ghsrv_revocation_stats(s.Rev());
        unmade += c.revocation_ended[GHSRV_REVOCATION_UNAVAILABLE] >
            st.unavailable;
      }
      EXPECT_EQ(mem.allocations.load(), mem.frees.load())
          << "allocation " << n << " sticky " << sticky
          << " [check: fetch-oom-nothing-held]";
      if (n >= 0 && static_cast<size_t>(n) > window + 20) {
        n = 4000;
      }
    }
  }
  EXPECT_GT(refused, 0) << "no refusal reached the fetch";
  // Asked for and not to be had, though no fetcher could be made to ask.
  EXPECT_GT(unmade, 0) << "[check: revocation-unmade-counted]";
}

// ---- What the server counts --------------------------------------------------------

TEST(RevocationServer, AnAnsweredQuestionIsCountedByName) {
  RevServer s;
  s.Start(true);
  {
    const counts::Readings none = counts::Read(s.srv.server);
    COUNTER_CONTROL("revocation_asked", none);
    COUNTER_CONTROL("revocation_dials", none);
  }
  {
    tls_loopback::Client c;
    ASSERT_TRUE(s.Serve(c, fx().good));
  }
  s.srv.StopAndJoin();
  const counts::Readings all = counts::Read(s.srv.server);
  COUNTER_READS("revocation_asked", all, 1);
  COUNTER_READS("revocation_ended.answered", all, 1);
  // The responder that answers 404, and then the list.
  COUNTER_READS("revocation_dials", all, 2);
  COUNTER_CONTROL("revocation_ended.unavailable", all);
  COUNTER_CONTROL("revocation_ended.abandoned", all);
  COUNTER_CONTROL("revocation_shared", all);
  counts::ExpectNamed(all, "timeouts.revocation_fetch", 0, "in time");
  counts::ExpectNamed(all, "timeouts.revocation_url", 0, "in time");
}

TEST(RevocationServer, AnAbandonedAndASharedQuestionAreCountedByName) {
  RevServer s;
  s.resp.answer = kHold;
  s.srv.config.timeouts.revocation_url_ms = 20000;
  s.srv.config.timeouts.revocation_fetch_ms = 20000;
  s.UseOwnLoops(1);
  s.Start(true, GTLS_REVOCATION_SOFT);
  Holder h;
  h.Add(s, fx().good);
  h.Add(s, fx().good);
  ASSERT_TRUE(s.Pump(
      [&] { return ghsrv_revocation_stats(s.Rev()).suspended == 2; }, 15000));
  {
    const counts::Readings waiting = counts::Read(s.srv.server);
    COUNTER_READS("revocation_asked", waiting, 2);
    COUNTER_READS("revocation_shared", waiting, 1);
    COUNTER_READS("revocation_dials", waiting, 1);
    COUNTER_CONTROL("revocation_ended.answered", waiting);
    COUNTER_CONTROL("revocation_ended.abandoned", waiting);
  }
  h.leave = true;
  EXPECT_TRUE(s.Pump(
      [&] { return ghsrv_revocation_stats(s.Rev()).loops == 0; }, 5000));
  h.Join();
  const counts::Readings all = counts::Read(s.srv.server);
  COUNTER_READS("revocation_ended.abandoned", all, 2);
  COUNTER_CONTROL("revocation_ended.unavailable", all);
  s.Finish();
}

// Each address's own time, and the whole wait's: what ends one handshake's
// question is counted as that and not as the other.
TEST(RevocationServer, AQuestionOutOfTimeIsCountedByWhichClock) {
  for (bool whole : {false, true}) {
    RevServer s;
    s.resp.answer = kHold;
    s.srv.config.timeouts.revocation_url_ms = 200;
    s.srv.config.timeouts.revocation_fetch_ms = whole ? 200 : 20000;
    s.Start(true, GTLS_REVOCATION_SOFT);
    {
      tls_loopback::Client c;
      ASSERT_TRUE(s.Serve(c, fx().good));
    }
    s.srv.StopAndJoin();
    const counts::Readings all = counts::Read(s.srv.server);
    COUNTER_READS("revocation_ended.unavailable", all, 1);
    counts::ExpectNamed(all, "revocation_asked", 1, "one certificate");
    counts::ExpectNamed(
        all, "timeouts.revocation_fetch", whole ? 1 : 0, "the whole wait");
    // The two addresses a certificate names, each cut at its own clock.
    counts::ExpectNamed(
        all, "timeouts.revocation_url", whole ? 0 : 2, "each address");
  }
}

} // namespace

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
