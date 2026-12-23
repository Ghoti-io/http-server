/**
 * @file
 *
 * What the server adds to certificate-fetch, end to end: its settings and its
 * policy reach the fetcher, every listener is given it, a stop and a destroy
 * wait for it, and what it counts is the server's to report. A client's
 * certificate names a list at `crl.test` and a responder at `ocsp.test`, which
 * the test's resolver answers with a loopback address of the test's own. How a
 * fetch is made is that library's to test.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "tls_loopback.h"
#include "responder.h"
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

// The names the certificates carry, answered with loopback, at the port of the
// test's responder. Started on the server's threads.
struct Names {
  uint16_t port = 0;
  std::atomic<int> lookups{0};

  GNIO_Resolver Resolver() {
    GNIO_Resolver r;
    std::memset(&r, 0, sizeof r);
    r.ctx = this;
    r.start = [](void * ctx, GNIO_Lookup * lookup, GCU_Loop *,
                  const char * name, size_t len, uint16_t) {
      Names * self = static_cast<Names *>(ctx);
      self->lookups++;
      const std::string n(name, len);
      const bool known = n == "crl.test" || n == "ocsp.test";
      GCU_Socket_Address a;
      EXPECT_EQ(gcu_socket_address_loopback(&a, GCU_SOCKET_IPV4, self->port),
          GCU_SOCKET_OK);
      GNIO_ResolveAnswer six;
      std::memset(&six, 0, sizeof six);
      six.family = GCU_SOCKET_IPV6;
      six.status = GNIO_RESOLVE_NOT_FOUND;
      gnio_lookup_deliver(lookup, &six);
      GNIO_ResolveAnswer four;
      std::memset(&four, 0, sizeof four);
      four.family = GCU_SOCKET_IPV4;
      four.status = known ? GNIO_RESOLVE_OK : GNIO_RESOLVE_NOT_FOUND;
      four.addresses = known ? &a : nullptr;
      four.count = known ? 1 : 0;
      four.final = true;
      gnio_lookup_deliver(lookup, &four);
      return GNIO_OK;
    };
    // Every lookup is answered as it is started.
    r.cancel = [](void *, GNIO_Lookup *) {};
    return r;
  }
};

struct Fixtures {
  tls_files::Identity good{"../revocation/good"};
  tls_files::Identity revoked{"../revocation/revoked"};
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
  Names names;
  GNIO_Resolver resolver;
  std::atomic<int> allowed_calls{0};
  std::string allowed_host;
  unsigned allowed_port = 0;
  bool allow_refuses = false;
  std::atomic<int> requests{0};
  std::vector<GHSRV_TlsInfo> infos;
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
    names.port = resp.port;
    resolver = names.Resolver();
    if (loopback_ok) {
      srv.config.revocation_fetch.address_policy.allow = GHSRV_ADDR_LOOPBACK;
    }
    if (allow_refuses) {
      srv.config.revocation_fetch.allow = [](void * u, const char * host,
                                              size_t len, unsigned port) {
        auto * self = static_cast<RevServer *>(u);
        self->allowed_calls++;
        self->allowed_host.assign(host, len);
        self->allowed_port = port;
        return 0;
      };
      srv.config.revocation_fetch.allow_user = this;
    }
    srv.after_create = [this](GHSRV_Server * s) {
      ASSERT_EQ(ghsrv_server_revocation_resolver(s, &resolver), GHSRV_OK);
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
  GCFETCH_Fetcher * Rev() {
    return ghsrv_server_revocation(srv.server);
  }
  // Stops a server that runs on the test's own loops, and everything it
  // holds, as ghsrv_server_destroy asks for it.
  // @p what names the test's own tag for the case where the fetch's work does
  // not end.
  void Finish(const char * what = "") {
    ASSERT_EQ(ghsrv_server_stop(srv.server, 0), GHSRV_OK);
    const bool ended = Pump(
        [this] { return gcfetch_quiesce(Rev()) == 0; }, 10000);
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
    EXPECT_NE(h.find("User-Agent: ghoti.io-http-server\r\n"),
        std::string::npos)
        << h << " [check: fetch-names-the-server]";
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
  EXPECT_EQ(s.resp.accepted.load(), 0) << "[check: fetch-policy-wired]";
  EXPECT_GE(s.names.lookups.load(), 1);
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
  EXPECT_EQ(s.names.lookups.load(), 0);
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
  EXPECT_GE(first_took, std::chrono::milliseconds(5000));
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
  EXPECT_EQ(s.infos[0].revocation.summary, GTLS_REVOCATION_PARTLY)
      << "[check: reload-revocation-starts]";
  EXPECT_EQ(s.infos[1].revocation.summary, GTLS_REVOCATION_CHECKED)
      << "[check: reload-revocation-bytes]";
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
      [&] { return gcfetch_quiesce(s.Rev()) == 0; }));
  hook.server = s.srv.server;
  size_t open = 0;
  EXPECT_EQ(counts::Destroy(s.srv.server, &open), GHSRV_OK) << open;
  s.srv.server = nullptr;
  hook.server = nullptr;
  EXPECT_EQ(hook.result.load(), GHSRV_ERR_REFUSED)
      << "[check: reload-destroying]";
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
  EXPECT_EQ(s.names.lookups.load(), 0);
}

TEST(RevocationServer, AServerDestroyedAfterFetchesHoldsNothing) {
  RevServer s;
  s.Start(true);
  {
    tls_loopback::Client c;
    ASSERT_TRUE(s.Serve(c, fx().good));
  }
  s.srv.StopAndJoin();
  EXPECT_EQ(gcfetch_quiesce(s.Rev()), 0u);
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


// ---- A stop, and what is held -----------------------------------------------------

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
  ASSERT_TRUE(s.Pump([&] { return s.resp.accepted.load() > 0; }, 15000));
  EXPECT_GT(gcfetch_quiesce(s.Rev()), 0u);
  // Stopped with the suspension open and the client still there.
  ASSERT_EQ(ghsrv_server_stop(s.srv.server, 0), GHSRV_OK);
  EXPECT_TRUE(s.Pump(
      [&] { return gcfetch_quiesce(s.Rev()) == 0; }, 10000));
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
      [&] {
        const GHSRV_ServerCounts c = s.srv.Stats().counts;
        return c.revocation_asked == 2 && c.revocation_dials > 0;
      },
      15000));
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
      [&] { return gcfetch_quiesce(s.Rev()) == 0; }, 5000));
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

// ---- The settings ------------------------------------------------------------------

// The bound on a response's head: an answer whose head is over it is not taken.
TEST(RevocationServer, AHeadOverItsBoundIsNotAnAnswer) {
  for (size_t bound : {size_t{1} << 10, size_t{16} << 10}) {
    RevServer s;
    s.srv.config.limits.revocation_max_response_head_bytes = bound;
    s.resp.answer = [](const std::string & line) {
      std::string head = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n";
      std::string body;
      if (line.find("/rev-ca.crl") != std::string::npos) {
        body.assign(fx().crl.begin(), fx().crl.end());
        head = "HTTP/1.1 200 OK\r\nContent-Length: " +
            std::to_string(body.size()) + "\r\n";
        head += "X-Long: " + std::string(4000, 'a') + "\r\n";
      }
      return head + "Connection: close\r\n\r\n" + body;
    };
    s.Start(true, GTLS_REVOCATION_SOFT);
    {
      tls_loopback::Client c;
      ASSERT_TRUE(s.Serve(c, fx().good));
    }
    ASSERT_EQ(s.infos.size(), 1u);
    EXPECT_EQ(s.infos[0].revocation.summary,
        bound > 4000 ? GTLS_REVOCATION_CHECKED : GTLS_REVOCATION_PARTLY)
        << bound << " [check: fetch-head-bound-wired]";
  }
}

// The bound on the fetches of a loop: with room for one, a second handshake,
// asking for another certificate's status, does not dial.
TEST(RevocationServer, AFetchOverTheLoopsNumberWaits) {
  for (size_t most : {size_t{1}, size_t{2}}) {
    RevServer s;
    s.resp.answer = kHold;
    s.srv.config.limits.revocation_max_fetches_per_loop = most;
    s.srv.config.timeouts.revocation_url_ms = 20000;
    s.srv.config.timeouts.revocation_fetch_ms = 20000;
    s.UseOwnLoops(1);
    s.Start(true, GTLS_REVOCATION_SOFT);
    Holder h;
    h.Add(s, fx().good);
    h.Add(s, fx().revoked);
    ASSERT_TRUE(s.Pump(
        [&] { return s.srv.Stats().counts.revocation_asked == 2; }, 15000));
    (void)s.Pump([&] { return s.srv.Stats().counts.revocation_dials > most; },
        300);
    EXPECT_EQ(s.srv.Stats().counts.revocation_dials, most)
        << "[check: fetch-number-wired]";
    h.leave = true;
    s.Finish();
    h.Join();
  }
}

} // namespace

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
