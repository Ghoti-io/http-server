/**
 * @file
 *
 * HTTP/1.1 over TLS on real sockets: what a request carries, ALPN and the
 * protocol hooks, the 421 check, HSTS, how a connection closes, and a
 * reload of the settings under running connections.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "tls_loopback.h"
#include "h2_rig.h"
#include "counting_allocator.h"

#include "../counts.h"
#include "../../src/server/listener.h"

#include <ghoti.io/net/budget.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdlib>
#include <functional>
#include <mutex>
#include <thread>
#include <vector>

#ifndef _WIN32
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace {

using tls_loopback::Offer;
using tls_loopback::ServerTls;

GHSRV_ReadFn read_again = nullptr;

// A server with one TLS listener on 127.0.0.1. Its handler answers "ok" to
// every request unless the test sets one, and counts them.
struct TlsServer {
  // Before the server, which borrows them until it is destroyed.
  ServerTls tls;
  GHSRV_ListenerConfig config;
  loopback::Server srv;
  std::atomic<int> requests{0};
  std::function<void(GHSRV_Request *)> handle;

  TlsServer() {
    ghsrv_listener_config_default(&config);
    config.tls = &tls.settings;
    srv.on_request = [this](GHSRV_Request * r) {
      requests++;
      if (handle) {
        handle(r);
      } else {
        Ok(r);
        ghsrv_request_release(r);
      }
    };
  }
  ~TlsServer() {
    srv.StopAndJoin();
  }

  static void Ok(GHSRV_Request * r, const std::string & body = "ok",
      const std::vector<GHSRV_Field> & fields = {}) {
    GHSRV_ResponseHead h{};
    h.status = 200;
    h.declares_length = 1;
    h.content_length = body.size();
    h.fields = fields.empty() ? nullptr : fields.data();
    h.field_count = fields.size();
    EXPECT_EQ(ghsrv_request_respond(r, &h, 0, nullptr), GHSRV_OK);
    EXPECT_EQ(
        ghsrv_request_write(r, body.data(), body.size(), 1, nullptr),
        GHSRV_OK);
  }

  void Start() {
    srv.Start(&config);
    // The certificate's names are asked with the port: the tests name it.
  }

  std::string Host(const std::string & name = "toy.test") const {
    return "Host: " + name + ":" + std::to_string(srv.port) + "\r\n";
  }
  std::string Get(const std::string & name = "toy.test",
      const std::string & extra = "") const {
    return "GET / HTTP/1.1\r\n" + Host(name) + extra + "\r\n";
  }

  // Waits for the server to hold no connection.
  bool Idle() {
    for (int i = 0; i < 5000; i++) {
      if (srv.Stats().connections == 0) {
        return true;
      }
      std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
    return false;
  }
};

std::string Head(const std::string & s) {
  return s.substr(0, s.find("\r\n\r\n") + 4);
}
std::string Status(const std::string & s) {
  return s.substr(0, s.find("\r\n"));
}
size_t Count(const std::string & s, const std::string & part) {
  size_t n = 0;
  for (size_t at = s.find(part); at != std::string::npos;
       at = s.find(part, at + 1)) {
    n++;
  }
  return n;
}

// ---- What a request carries -------------------------------------------------

TEST(Tls, ARequestCarriesItsSchemeAndItsConnectionsTls) {
  TlsServer s;
  GHSRV_Request * held = nullptr;
  std::atomic<bool> have{false};
  s.handle = [&](GHSRV_Request * r) {
    TlsServer::Ok(r);
    held = r;
    have = true;
  };
  s.Start();
  {
    tls_loopback::Client c;
    Offer offer;
    offer.alpn = {"http/1.1"};
    ASSERT_TRUE(c.Connect(s.srv.port, offer));
    EXPECT_EQ(c.Alpn(), "http/1.1");
    ASSERT_TRUE(c.Send(s.Get()));
    ASSERT_TRUE(c.ReadResponses(1));
    EXPECT_EQ(Status(c.got), "HTTP/1.1 200 OK");
  }
  ASSERT_TRUE(s.Idle());
  ASSERT_TRUE(have.load());
  // The record outlives the connection.
  EXPECT_STREQ(ghsrv_request_scheme(held), "https")
      << "[check: scheme-is-https]";
  const GHSRV_TlsInfo * info = ghsrv_request_tls(held);
  ASSERT_NE(info, nullptr) << "[check: tls-record-given]";
  EXPECT_EQ(info->version, 0x0304);
  EXPECT_EQ(info->suite, 0x1301);
  EXPECT_EQ(std::string(reinterpret_cast<const char *>(info->alpn),
                info->alpn_len),
      "http/1.1");
  EXPECT_EQ(std::string(reinterpret_cast<const char *>(info->server_name),
                info->server_name_len),
      "toy.test");
  EXPECT_EQ(info->identity, 0u);
  EXPECT_EQ(info->client_auth, GTLS_CLIENT_AUTH_NOT_REQUESTED);
  EXPECT_EQ(info->client_chain.count, 0u);
  ghsrv_request_release(held);
}

TEST(Tls, AClientCertificateIsReportedAfterTheConnectionIsGone) {
  // Freed memory is poisoned, so a record that pointed into the
  // connection's would be seen. It outlives the server.
  counting_allocator::Counting counting;
  TlsServer s;
  s.srv.config.allocator = &counting.allocator;
  GNIO_TlsRef * trust = nullptr;
  ASSERT_EQ(gnio_tls_ref_create(nullptr, tls_files::pki().trust,
                [](void *, void *) {}, nullptr, &trust),
      GNIO_OK);
  s.tls.config.client_auth = GTLS_CLIENT_AUTH_REQUEST;
  s.tls.settings.trust = trust;
  GHSRV_Request * held = nullptr;
  std::atomic<bool> have{false};
  s.handle = [&](GHSRV_Request * r) {
    TlsServer::Ok(r);
    held = r;
    have = true;
  };
  s.Start();
  {
    tls_loopback::Client c;
    Offer offer;
    offer.certificate = true;
    ASSERT_TRUE(c.Connect(s.srv.port, offer));
    ASSERT_TRUE(c.Send(s.Get()));
    ASSERT_TRUE(c.ReadResponses(1));
  }
  ASSERT_TRUE(s.Idle());
  ASSERT_TRUE(have.load());
  const GHSRV_TlsInfo * info = ghsrv_request_tls(held);
  ASSERT_NE(info, nullptr);
  EXPECT_EQ(info->client_auth, GTLS_CLIENT_AUTH_AUTHENTICATED);
  ASSERT_GE(info->client_chain.count, 1u);
  const std::vector<uint8_t> & der = tls_files::pki().client.der;
  ASSERT_EQ(info->client_chain.der_len[0], der.size());
  EXPECT_EQ(std::memcmp(info->client_chain.der[0], der.data(), der.size()), 0)
      << "[check: client-leaf-copied]";
  ghsrv_request_release(held);
  s.srv.StopAndJoin();
  (void)gnio_tls_ref_release(trust);
}

TEST(Tls, ARequestInTheClearHasNoTls) {
  loopback::Server srv;
  srv.Start();
  loopback::Client c;
  ASSERT_TRUE(c.Connect(srv.port));
  ASSERT_TRUE(c.Send("GET / HTTP/1.1\r\nHost: a\r\n\r\n"));
  GHSRV_Request * r = srv.inbox.Take();
  ASSERT_NE(r, nullptr);
  EXPECT_EQ(ghsrv_request_tls(r), nullptr);
  EXPECT_EQ(ghsrv_request_tls(nullptr), nullptr);
  EXPECT_STREQ(ghsrv_request_scheme(r), "http");
  ghsrv_request_release(r);
  c.Close();
  srv.StopAndJoin();
}

// ---- ALPN and the protocols -------------------------------------------------

TEST(TlsAlpn, NoProtocolAndHttp10AreServedInHttp1) {
  TlsServer s;
  s.Start();
  {
    tls_loopback::Client c;
    ASSERT_TRUE(c.Connect(s.srv.port));
    EXPECT_EQ(c.Alpn(), "");
    ASSERT_TRUE(c.Send(s.Get()));
    ASSERT_TRUE(c.ReadResponses(1));
  }
  tls_loopback::Client c;
  Offer offer;
  offer.alpn = {"http/1.0"};
  ASSERT_TRUE(c.Connect(s.srv.port, offer))
      << "[check: http10-advertised]";
  EXPECT_EQ(c.Alpn(), "http/1.0");
}

TEST(TlsAlpn, AnH1ListenerDoesNotOfferH2) {
  TlsServer s;
  s.config.protocols = GHSRV_PROTOCOL_HTTP1;
  s.Start();
  tls_loopback::Client c;
  Offer offer;
  offer.alpn = {"h2"};
  EXPECT_FALSE(c.Connect(s.srv.port, offer))
      << "[check: h2-not-offered-by-h1]";
  EXPECT_EQ(gtls_conn_peer_alert(c.conn), 120);
  EXPECT_EQ(s.requests.load(), 0);
}

TEST(TlsAlpn, AnUnknownNameIsRefused) {
  TlsServer s;
  s.Start();
  tls_loopback::Client c;
  Offer offer;
  offer.name = "nowhere.invalid";
  EXPECT_FALSE(c.Connect(s.srv.port, offer));
  EXPECT_EQ(gtls_conn_peer_alert(c.conn), 112);
}

TEST(TlsAlpn, TheH2PrefaceOnAnH1SessionIsClosedWithNoResponse) {
  TlsServer s;
  s.Start();
  tls_loopback::Client c;
  ASSERT_TRUE(c.Connect(s.srv.port));
  ASSERT_TRUE(c.Send("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"));
  EXPECT_TRUE(c.ReadToEnd());
  EXPECT_EQ(c.got, "") << "[check: preface-unanswered-over-tls]";
  EXPECT_TRUE(c.ClosedCleanly());
  EXPECT_EQ(s.requests.load(), 0);
}

TEST(TlsAlpn, AnH2OnlyListenerNeverServesHttp1) {
  TlsServer s;
  s.config.protocols = GHSRV_PROTOCOL_HTTP2;
  s.Start();
  tls_loopback::Client c;
  ASSERT_TRUE(c.Connect(s.srv.port));
  (void)c.Send(s.Get());
  EXPECT_TRUE(c.ReadToEnd());
  EXPECT_EQ(c.got, "") << "[check: h2only-serves-nothing-in-h1]";
  EXPECT_TRUE(c.ClosedCleanly()) << "[check: h2only-close-notify]";
  EXPECT_EQ(s.requests.load(), 0);
}

// With no RSA key, TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 cannot be
// negotiated, so h2 is not selected under TLS 1.2 (RFC 9113 section 9.2.2)
// and is under TLS 1.3.
TEST(TlsAlpn, WithoutAnRsaKeyH2IsSelectedUnderTls13Only) {
  TlsServer s;
  s.tls.Only(0);
  s.tls.config.versions = GTLS_VERSION_TLS13 | GTLS_VERSION_TLS12;
  s.config.protocols = GHSRV_PROTOCOL_HTTP1 | GHSRV_PROTOCOL_HTTP2;
  s.Start();
  Offer offer;
  offer.alpn = {"h2", "http/1.1"};
  {
    tls_loopback::Client c;
    offer.versions = GTLS_VERSION_TLS12;
    ASSERT_TRUE(c.Connect(s.srv.port, offer));
    EXPECT_EQ(c.Alpn(), "http/1.1") << "[check: no-rsa-no-h2-on-tls12]";
  }
  tls_loopback::Client c;
  offer.versions = GTLS_VERSION_TLS13;
  ASSERT_TRUE(c.Connect(s.srv.port, offer));
  EXPECT_EQ(c.Alpn(), "h2") << "[check: no-rsa-h2-on-tls13]";
}

TEST(TlsAlpn, WithAnRsaKeyH2IsSelectedUnderTls12) {
  TlsServer s;
  s.tls.config.versions = GTLS_VERSION_TLS13 | GTLS_VERSION_TLS12;
  s.config.protocols = GHSRV_PROTOCOL_HTTP1 | GHSRV_PROTOCOL_HTTP2;
  s.Start();
  tls_loopback::Client c;
  Offer offer;
  offer.name = "rsa.test";
  offer.alpn = {"h2", "http/1.1"};
  offer.versions = GTLS_VERSION_TLS12;
  ASSERT_TRUE(c.Connect(s.srv.port, offer));
  EXPECT_EQ(c.Alpn(), "h2");
}

// ---- Protocol hooks ----------------------------------------------------------

// A protocol of the application's own: echoes, and with a deadline set ends
// only as `net` ends a connection whose handler has no on_timeout.
struct Echo {
  std::atomic<int> accepted{0};
  std::atomic<int> opened{0};
  std::atomic<int> ended{0};
  std::atomic<int> reason{0};
  std::string tag;
  uint64_t deadline_ms = 0;
  bool refuse = false;
  bool no_data = false;

  static GNIO_Result Accept(void * ctx, const GNIO_ConnInfo * info,
      GNIO_ConnHandler * h, void ** conn_ctx) {
    Echo * e = static_cast<Echo *>(ctx);
    e->accepted++;
    EXPECT_NE(info, nullptr);
    if (e->refuse) {
      return GNIO_ERR_REFUSED;
    }
    *conn_ctx = e;
    h->on_open = [](GNIO_Conn * c, void * u) {
      Echo * self = static_cast<Echo *>(u);
      self->opened++;
      if (self->deadline_ms != 0) {
        (void)gnio_conn_set_deadline(c,
            gnio_clock_monotonic_ms(gnio_clock_system()) + self->deadline_ms);
      }
    };
    if (!e->no_data) {
      h->on_data = [](GNIO_Conn * c, void * u, const uint8_t * data,
                       size_t len) {
        Echo * self = static_cast<Echo *>(u);
        std::string out = self->tag;
        out.append(reinterpret_cast<const char *>(data), len);
        (void)gnio_conn_write(c,
            reinterpret_cast<const uint8_t *>(out.data()), out.size());
      };
    }
    h->on_end = [](GNIO_Conn *, void * u, GNIO_EndReason why) {
      Echo * self = static_cast<Echo *>(u);
      self->reason = static_cast<int>(why);
      self->ended++;
    };
    return GNIO_OK;
  }
};

TEST(TlsHook, AHookHasTheConnectionItsProtocolSelects) {
  Echo first;
  first.tag = "first:";
  Echo second;
  second.tag = "second:";
  TlsServer s;
  const GHSRV_ProtocolHook hooks[2] = {
      {"first", Echo::Accept, &first}, {"second", Echo::Accept, &second}};
  s.config.hooks = hooks;
  s.config.hook_count = 2;
  s.Start();
  {
    tls_loopback::Client c;
    Offer offer;
    offer.alpn = {"second"};
    ASSERT_TRUE(c.Connect(s.srv.port, offer));
    ASSERT_TRUE(c.Send("hello"));
    ASSERT_TRUE(c.ReadUntil("hello"));
    EXPECT_EQ(c.got, "second:hello") << "[check: hook-own-handler]";
  }
  ASSERT_TRUE(s.Idle());
  EXPECT_EQ(second.opened.load(), 1);
  EXPECT_EQ(second.ended.load(), 1) << "[check: hook-on-end]";
  EXPECT_EQ(first.accepted.load(), 0);
  EXPECT_EQ(s.requests.load(), 0);
  // HTTP still goes to HTTP.
  tls_loopback::Client c;
  ASSERT_TRUE(c.Connect(s.srv.port));
  ASSERT_TRUE(c.Send(s.Get()));
  ASSERT_TRUE(c.ReadResponses(1));
}

TEST(TlsHook, ANullOnTimeoutEndsTheConnectionAsNetWould) {
  Echo echo;
  echo.deadline_ms = 100;
  TlsServer s;
  const GHSRV_ProtocolHook hook = {"first", Echo::Accept, &echo};
  s.config.hooks = &hook;
  s.config.hook_count = 1;
  s.Start();
  tls_loopback::Client c;
  Offer offer;
  offer.alpn = {"first"};
  ASSERT_TRUE(c.Connect(s.srv.port, offer));
  EXPECT_TRUE(c.ReadToEnd(5000)) << "[check: hook-timeout-ends]";
  ASSERT_TRUE(s.Idle());
  EXPECT_EQ(echo.reason.load(), static_cast<int>(GNIO_END_DEADLINE));
}

TEST(TlsHook, AHookThatRefusesOrTakesNoDataIsAborted) {
  for (int arm = 0; arm < 2; arm++) {
    Echo echo;
    echo.refuse = arm == 0;
    echo.no_data = arm == 1;
    TlsServer s;
    const GHSRV_ProtocolHook hook = {"first", Echo::Accept, &echo};
    s.config.hooks = &hook;
    s.config.hook_count = 1;
    s.Start();
    tls_loopback::Client c;
    Offer offer;
    offer.alpn = {"first"};
    (void)c.Connect(s.srv.port, offer);
    EXPECT_TRUE(c.ReadToEnd(5000)) << "[check: hook-refused-aborted]";
    EXPECT_FALSE(c.ClosedCleanly());
    ASSERT_TRUE(s.Idle());
    EXPECT_EQ(echo.opened.load(), 0);
  }
}

// The server's order of preference, not the client's.
TEST(TlsHook, TheServersPreferenceDecides) {
  Echo echo;
  TlsServer s;
  const GHSRV_ProtocolHook hook = {"first", Echo::Accept, &echo};
  s.config.hooks = &hook;
  s.config.hook_count = 1;
  s.Start();
  {
    tls_loopback::Client c;
    Offer o;
    o.alpn = {"http/1.0", "http/1.1"};
    ASSERT_TRUE(c.Connect(s.srv.port, o));
    EXPECT_EQ(c.Alpn(), "http/1.1") << "[check: prefers-1.1]";
  }
  tls_loopback::Client c;
  Offer o;
  o.alpn = {"first", "http/1.1"};
  ASSERT_TRUE(c.Connect(s.srv.port, o));
  EXPECT_EQ(c.Alpn(), "http/1.1") << "[check: prefers-http-to-hooks]";
}

// A reload builds the ALPN list again, hooks and all.
TEST(TlsHook, AReloadKeepsTheProtocols) {
  Echo echo;
  echo.tag = "e:";
  static ServerTls next;
  TlsServer s;
  const GHSRV_ProtocolHook hook = {"first", Echo::Accept, &echo};
  s.config.hooks = &hook;
  s.config.hook_count = 1;
  s.Start();
  ASSERT_EQ(ghsrv_server_reload_tls(
                s.srv.server, s.srv.listener, &next.settings),
      GHSRV_OK);
  {
    tls_loopback::Client c;
    Offer o;
    o.alpn = {"first"};
    ASSERT_TRUE(c.Connect(s.srv.port, o)) << "[check: reload-keeps-hooks]";
    EXPECT_EQ(c.Alpn(), "first");
  }
  tls_loopback::Client c;
  Offer o;
  o.alpn = {"http/1.1"};
  ASSERT_TRUE(c.Connect(s.srv.port, o));
  EXPECT_EQ(c.Alpn(), "http/1.1");
}

// A rotation after a reload reads the settings the reload left. Run apart:
// reading ones already freed ends the process.
TEST(TlsReload, ARotationAfterAReload) {
  EXPECT_EXIT(
      {
        static counting_allocator::Counting counting;
        static ServerTls next;
        bool ok = false;
        // The server is gone before the exit: Valgrind counts what an exit
        // leaves behind, and would fail this process for it.
        {
          TlsServer s;
          s.srv.config.allocator = &counting.allocator;
          s.Start();
          GTLS_TicketKey key{};
          std::memset(key.name, 1, sizeof key.name);
          std::memset(key.key, 2, sizeof key.key);
          const int64_t now = static_cast<int64_t>(std::time(nullptr));
          key.not_before = now - 10;
          key.not_after = now + 3600;
          ok = ghsrv_server_reload_tls(
                   s.srv.server, s.srv.listener, &next.settings)
                  == GHSRV_OK &&
              ghsrv_server_rotate_ticket_key(
                  s.srv.server, s.srv.listener, &key, now) == GHSRV_OK;
          {
            tls_loopback::Client c;
            ok = ok && c.Connect(s.srv.port) && c.Send(s.Get()) &&
                c.ReadResponses(1);
          }
          if (!ok) {
            _exit(1); // what is wrong may keep the server from stopping
          }
        }
        _exit(0);
      },
      ::testing::ExitedWithCode(0), "")
      << "[check: rotation-after-reload]";
}

// What a hook's handler is told: every callback of its connection.
struct Told {
  std::atomic<int> eof{0};
  std::atomic<int> hangup{0};
  std::atomic<int> drain{0};
  std::atomic<int> stop{0};
  std::atomic<int> timeout{0};

  static GNIO_Result Accept(void * ctx, const GNIO_ConnInfo *,
      GNIO_ConnHandler * h, void ** conn_ctx) {
    *conn_ctx = ctx;
    h->on_open = [](GNIO_Conn * c, void *) {
      (void)gnio_conn_set_deadline(
          c, gnio_clock_monotonic_ms(gnio_clock_system()) + 50);
    };
    h->on_data = [](GNIO_Conn * c, void *, const uint8_t * d, size_t n) {
      if (n == 1 && d[0] == 'p') {
        (void)gnio_conn_pause_read(c);
      }
      (void)gnio_conn_write(c, d, n);
    };
    h->on_timeout = [](GNIO_Conn *, void * u, GNIO_Timeout) {
      static_cast<Told *>(u)->timeout++;
    };
    h->on_drain = [](GNIO_Conn *, void * u) {
      static_cast<Told *>(u)->drain++;
    };
    h->on_read_eof = [](GNIO_Conn * c, void * u) {
      static_cast<Told *>(u)->eof++;
      (void)gnio_conn_close(c, GNIO_END_LOCAL);
    };
    h->on_hangup = [](GNIO_Conn * c, void * u, size_t) {
      static_cast<Told *>(u)->hangup++;
      (void)gnio_conn_close(c, GNIO_END_LOCAL);
    };
    h->on_stop = [](GNIO_Conn * c, void * u) {
      static_cast<Told *>(u)->stop++;
      (void)gnio_conn_close(c, GNIO_END_LOCAL);
    };
    return GNIO_OK;
  }
};

bool Reaches(const std::atomic<int> & count) {
  for (int i = 0; i < 3000 && count == 0; i++) {
    std::this_thread::sleep_for(std::chrono::milliseconds(1));
  }
  return count > 0;
}

TEST(TlsHook, AHookIsToldEverythingOfItsConnection) {
  Told told;
  TlsServer s;
  const GHSRV_ProtocolHook hook = {"first", Told::Accept, &told};
  s.config.hooks = &hook;
  s.config.hook_count = 1;
  s.Start();
  Offer o;
  o.alpn = {"first"};
  tls_loopback::Client first;
  ASSERT_TRUE(first.Connect(s.srv.port, o));
  ASSERT_TRUE(first.Send("x"));
  ASSERT_TRUE(first.Until([&] { return first.got == "x"; }));
  EXPECT_TRUE(Reaches(told.timeout)) << "[check: hook-timeout]";
  EXPECT_TRUE(Reaches(told.drain)) << "[check: hook-drain]";
  {
    tls_loopback::Client c;
    ASSERT_TRUE(c.Connect(s.srv.port, o));
    ASSERT_TRUE(c.Send("y"));
    ASSERT_TRUE(c.Until([&] { return c.got == "y"; }));
    (void)gtls_conn_close(c.conn);
    c.Flush();
    c.sock.ShutWrite();
    EXPECT_TRUE(Reaches(told.eof)) << "[check: hook-read-eof]";
  }
  {
    tls_loopback::Client c;
    ASSERT_TRUE(c.Connect(s.srv.port, o));
    ASSERT_TRUE(c.Send("p"));
    ASSERT_TRUE(c.Until([&] { return c.got == "p"; }));
    (void)gtls_conn_close(c.conn);
    c.Flush();
    c.sock.ShutWrite();
    EXPECT_TRUE(Reaches(told.hangup)) << "[check: hook-hangup]";
  }
  ASSERT_EQ(ghsrv_server_stop(s.srv.server, 1000), GHSRV_OK);
  EXPECT_TRUE(Reaches(told.stop)) << "[check: hook-stop]";
  ASSERT_EQ(ghsrv_server_join(s.srv.server), GHSRV_OK);
  s.srv.stopped = true;
}

// ---- 421 ----------------------------------------------------------------------

TEST(Tls421, ARequestForAnotherOriginIsRefusedAndTheConnectionClosed) {
  TlsServer s;
  s.config.hsts.enabled = true;
  s.Start();
  const std::string port = std::to_string(s.srv.port);
  const std::string requests[] = {
      "GET / HTTP/1.1\r\nHost: other.test:" + port + "\r\n\r\n",
      "GET / HTTP/1.1\r\nHost: toy.test\r\n\r\n",
      "GET http://toy.test:" + port + "/ HTTP/1.1\r\nHost: a\r\n\r\n",
      "GET / HTTP/1.0\r\n\r\n",
      "POST / HTTP/1.1\r\nHost: other.test:" + port +
          "\r\nExpect: 100-continue\r\nContent-Length: 5\r\n\r\n"};
  for (const std::string & request : requests) {
    tls_loopback::Client c;
    ASSERT_TRUE(c.Connect(s.srv.port));
    ASSERT_TRUE(c.Send(request));
    EXPECT_TRUE(c.ReadToEnd()) << request;
    EXPECT_EQ(Status(c.got), "HTTP/1.1 421 Misdirected Request")
        << "[check: misdirected-421] " << request;
    EXPECT_EQ(Count(c.got, "Strict-Transport-Security"), 0u)
        << "[check: no-hsts-on-421]";
    EXPECT_TRUE(c.ClosedCleanly()) << "[check: refusal-close-notify]";
  }
  EXPECT_EQ(s.requests.load(), 0);
}

TEST(Tls421, TheCertificatesNamesAreServedOnTheListenersPorts) {
  TlsServer s;
  const uint16_t ports[1] = {443};
  s.config.authority_ports = ports;
  s.config.authority_port_count = 1;
  s.Start();
  tls_loopback::Client c;
  ASSERT_TRUE(c.Connect(s.srv.port));
  ASSERT_TRUE(c.Send("GET / HTTP/1.1\r\nHost: A.Toy.Test.\r\n\r\n"));
  ASSERT_TRUE(c.ReadResponses(1));
  EXPECT_EQ(Status(c.got), "HTTP/1.1 200 OK")
      << "[check: authority-ports-given]";
}

// ---- HSTS -----------------------------------------------------------------------

TEST(TlsHsts, ItIsOnEveryHttpsResponseOnce) {
  TlsServer s;
  s.config.hsts.enabled = true;
  s.config.hsts.max_age_s = 123;
  s.config.hsts.include_subdomains = true;
  s.handle = [](GHSRV_Request * r) {
    const GHSRV_RequestHead * h = ghsrv_request_head(r);
    std::vector<GHSRV_Field> fields;
    if (std::string(h->target, h->target_len) == "/own") {
      for (const char * value : {"max-age=1", "max-age=2"}) {
        GHSRV_Field f{};
        f.name = "Strict-Transport-Security";
        f.name_len = std::strlen(f.name);
        f.value = value;
        f.value_len = std::strlen(value);
        fields.push_back(f);
      }
    }
    TlsServer::Ok(r, "ok", fields);
    ghsrv_request_release(r);
  };
  s.Start();
  tls_loopback::Client c;
  ASSERT_TRUE(c.Connect(s.srv.port));
  ASSERT_TRUE(c.Send(s.Get()));
  ASSERT_TRUE(c.ReadResponses(1));
  EXPECT_NE(c.got.find("\r\nStrict-Transport-Security: "
                       "max-age=123; includeSubDomains\r\n"),
      std::string::npos)
      << "[check: hsts-sent]";
  c.got.clear();
  ASSERT_TRUE(c.Send("GET /own HTTP/1.1\r\n" + s.Host() + "\r\n"));
  ASSERT_TRUE(c.ReadResponses(1));
  EXPECT_EQ(Count(c.got, "Strict-Transport-Security"), 1u)
      << "[check: hsts-once]";
  EXPECT_NE(c.got.find("max-age=1\r\n"), std::string::npos);
  c.got.clear();
  // A refusal of the library's own carries it too.
  ASSERT_TRUE(c.Send("GET / HTTP/1.1\r\n\r\n"));
  EXPECT_TRUE(c.ReadToEnd());
  EXPECT_EQ(Status(c.got), "HTTP/1.1 400 Bad Request");
  EXPECT_EQ(Count(c.got, "Strict-Transport-Security"), 1u)
      << "[check: hsts-on-refusal]";
}

TEST(TlsHsts, ItIsOffByDefault) {
  TlsServer s;
  s.Start();
  tls_loopback::Client c;
  ASSERT_TRUE(c.Connect(s.srv.port));
  ASSERT_TRUE(c.Send(s.Get()));
  ASSERT_TRUE(c.ReadResponses(1));
  EXPECT_EQ(Count(c.got, "Strict-Transport-Security"), 0u);
}

// ---- Closure -----------------------------------------------------------------

TEST(TlsClose, AnIdleTimeoutSendsCloseNotify) {
  TlsServer s;
  s.srv.config.timeouts.h1_idle_ms = 200;
  s.Start();
  tls_loopback::Client c;
  ASSERT_TRUE(c.Connect(s.srv.port));
  ASSERT_TRUE(c.Send(s.Get()));
  ASSERT_TRUE(c.ReadResponses(1));
  EXPECT_TRUE(c.ReadToEnd(5000));
  EXPECT_TRUE(c.ClosedCleanly()) << "[check: idle-close-notify]";
}

// A client that ends its side without close_notify, part way through its
// content: the content is never reported complete.
TEST(TlsClose, ATruncatedUploadIsNeverReportedComplete) {
  struct Read {
    std::atomic<int> calls{0};
    std::atomic<int> ends{0};
    std::atomic<int> failures{0};
    GHSRV_Request * request = nullptr;
  } read;
  TlsServer s;
  s.handle = [&](GHSRV_Request * r) {
    read.request = r;
    static const GHSRV_ReadFn fn = [](GHSRV_Request * r, GHSRV_Result result,
                                       const uint8_t *, size_t, int end,
                                       void * user) {
      Read * read = static_cast<Read *>(user);
      read->ends += end;
      if (result != GHSRV_OK) {
        read->failures++;
        ghsrv_request_release(r);
      } else if (!end) {
        read->calls++;
        EXPECT_EQ(ghsrv_request_read(r, read_again, user, nullptr), GHSRV_OK);
      }
    };
    read_again = fn;
    EXPECT_EQ(ghsrv_request_read(r, fn, &read, nullptr), GHSRV_OK);
  };
  s.Start();
  tls_loopback::Client c;
  ASSERT_TRUE(c.Connect(s.srv.port));
  ASSERT_TRUE(c.Send("POST / HTTP/1.1\r\n" + s.Host() +
      "Content-Length: 10\r\n\r\nfour"));
  for (int i = 0; i < 5000 && read.calls == 0; i++) {
    std::this_thread::sleep_for(std::chrono::milliseconds(1));
  }
  ASSERT_GE(read.calls.load(), 1);
  c.sock.Close(); // The TCP connection alone.
  ASSERT_TRUE(s.Idle());
  for (int i = 0; i < 5000 && read.failures + read.ends == 0; i++) {
    std::this_thread::sleep_for(std::chrono::milliseconds(1));
  }
  EXPECT_EQ(read.ends.load(), 0) << "[check: truncated-not-complete]";
  EXPECT_EQ(read.failures.load(), 1);
}

// A response the application abandons, once its content has begun. Chunked
// content shows its own truncation, so the connection closes in order, with
// close_notify; content delimited by the close would look whole, so that
// connection ends without one. What was written arrives either way.
TEST(TlsClose, ACutOffResponseEndsWithoutCloseNotify) {
  TlsServer s;
  s.handle = [](GHSRV_Request * r) {
    GHSRV_ResponseHead h{};
    h.status = 200;
    EXPECT_EQ(ghsrv_request_respond(r, &h, 0, nullptr), GHSRV_OK);
    EXPECT_EQ(ghsrv_request_write(r, "part", 4, 0, nullptr), GHSRV_OK);
    EXPECT_EQ(ghsrv_request_abort(r, nullptr), GHSRV_OK);
    ghsrv_request_release(r);
  };
  s.Start();
  for (const char * version : {"1.1", "1.0"}) {
    const bool chunked = std::string(version) == "1.1";
    tls_loopback::Client c;
    ASSERT_TRUE(c.Connect(s.srv.port));
    ASSERT_TRUE(c.Send(std::string("GET / HTTP/") + version + "\r\n" +
        s.Host() + "\r\n"));
    EXPECT_TRUE(c.ReadToEnd(5000)) << version;
    EXPECT_NE(c.got.find("part"), std::string::npos)
        << "[check: cut-part-arrives] " << version << " " << c.got;
    EXPECT_EQ(c.got.find("0\r\n\r\n"), std::string::npos) << version;
    if (chunked) {
      EXPECT_TRUE(c.ClosedCleanly()) << "[check: cut-framed-close-notify]";
    } else {
      EXPECT_FALSE(c.ClosedCleanly()) << "[check: abort-no-close-notify]";
    }
    ASSERT_TRUE(s.Idle());
  }
}

// Abandoned before any head: there is nothing to mistake for a whole
// response, and the close is orderly.
TEST(TlsClose, ARequestAbandonedUnansweredClosesInOrder) {
  TlsServer s;
  s.handle = [](GHSRV_Request * r) {
    EXPECT_EQ(ghsrv_request_abort(r, nullptr), GHSRV_OK);
    ghsrv_request_release(r);
  };
  s.Start();
  tls_loopback::Client c;
  ASSERT_TRUE(c.Connect(s.srv.port));
  ASSERT_TRUE(c.Send(s.Get()));
  EXPECT_TRUE(c.ReadToEnd(5000));
  EXPECT_EQ(c.got, "");
  EXPECT_TRUE(c.ClosedCleanly()) << "[check: cut-unanswered-close-notify]";
}

// A response cut off behind a large one still on its way: the close is
// staged, so the first arrives whole though the client's later bytes are
// never read.
TEST(TlsClose, ACutOffResponseDiscardsNothingAlreadyQueued) {
  static const size_t big = 4u << 20;
  TlsServer s;
  std::atomic<int> n{0};
  s.handle = [&](GHSRV_Request * r) {
    if (n++ == 0) {
      TlsServer::Ok(r, std::string(big, 'a'));
    } else {
      EXPECT_EQ(ghsrv_request_abort(r, nullptr), GHSRV_OK);
    }
    ghsrv_request_release(r);
  };
  s.Start();
  tls_loopback::Client c;
  ASSERT_TRUE(c.Connect(s.srv.port));
  ASSERT_TRUE(c.Send(s.Get() + s.Get() + std::string(16384, 'x')));
  std::this_thread::sleep_for(std::chrono::milliseconds(300));
  EXPECT_TRUE(c.ReadToEnd(20000));
  EXPECT_GE(c.got.size(), big) << "[check: cut-keeps-queued]";
  EXPECT_TRUE(c.ClosedCleanly()) << "[check: cut-keeps-queued]";
}

// A response the close delimits, abandoned with most of it still on its way
// to a client that has not been reading: every byte written arrives, and then
// an end with no close_notify.
TEST(TlsClose, ACutOffCloseDelimitedResponseSendsAllThatWasWritten) {
  static const size_t big = 4u << 20;
  struct Abandon {
    static void Now(GHSRV_Request * r, GHSRV_Result result, void *) {
      EXPECT_EQ(result, GHSRV_OK);
      EXPECT_EQ(ghsrv_request_abort(r, nullptr), GHSRV_OK);
      ghsrv_request_release(r);
    }
  };
  TlsServer s;
  const std::string body(big, 'a');
  s.handle = [&](GHSRV_Request * r) {
    GHSRV_ResponseHead h{};
    h.status = 200;
    EXPECT_EQ(ghsrv_request_respond(r, &h, 0, nullptr), GHSRV_OK);
    GHSRV_Completion done{};
    done.fn = &Abandon::Now;
    EXPECT_EQ(
        ghsrv_request_write(r, body.data(), body.size(), 0, &done), GHSRV_OK);
  };
  s.Start();
  tls_loopback::Client c;
  ASSERT_TRUE(c.Connect(s.srv.port));
  ASSERT_TRUE(c.Send("GET / HTTP/1.0\r\n" + s.Host() + "\r\n"));
  std::this_thread::sleep_for(std::chrono::milliseconds(300));
  EXPECT_TRUE(c.ReadToEnd(20000));
  const size_t head = c.got.find("\r\n\r\n");
  ASSERT_NE(head, std::string::npos);
  EXPECT_EQ(c.got.size() - head - 4, big) << "[check: cut-sends-all]";
  EXPECT_FALSE(c.ClosedCleanly()) << "[check: cut-no-close-notify-large]";
}

// A client that goes without close_notify while its content is due: the
// request is canceled, and the content is never reported complete.
TEST(TlsClose, ATruncatedUploadIsNotTakenForComplete) {
  TlsServer s;
  loopback::Inbox inbox;
  s.handle = [&](GHSRV_Request * r) { inbox.Put(r); };
  s.Start();
  GHSRV_Request * r = nullptr;
  {
    tls_loopback::Client c;
    ASSERT_TRUE(c.Connect(s.srv.port));
    ASSERT_TRUE(c.Send("POST / HTTP/1.1\r\n" + s.Host() +
        "Content-Length: 10\r\n\r\nabc"));
    r = inbox.Take();
    ASSERT_NE(r, nullptr);
  }
  ASSERT_TRUE(s.Idle());
  GHSRV_ResponseHead h{};
  h.status = 200;
  EXPECT_EQ(ghsrv_request_respond(r, &h, 1, nullptr), GHSRV_ERR_CANCELLED);
  ghsrv_request_release(r);
}

// ---- What a configuration is copied from, and what a failure leaves ---------

// The record keeps the ports it was given, not the caller's array.
TEST(TlsListen, TheListenerCopiesItsPorts) {
  TlsServer s;
  uint16_t ports[1] = {443};
  s.config.authority_ports = ports;
  s.config.authority_port_count = 1;
  s.Start();
  ports[0] = 1;
  tls_loopback::Client c;
  ASSERT_TRUE(c.Connect(s.srv.port));
  ASSERT_TRUE(c.Send("GET / HTTP/1.1\r\nHost: toy.test\r\n\r\n"));
  ASSERT_TRUE(c.ReadResponses(1));
  EXPECT_EQ(Status(c.got), "HTTP/1.1 200 OK") << "[check: ports-copied]";
}

TEST(TlsListen, AFailedListenLeavesNothingHeld) {
  counting_allocator::Counting counting;
  TlsServer s;
  s.srv.config.allocator = &counting.allocator;
  s.Start();
  GCU_Socket_Address a;
  ASSERT_EQ(
      gcu_socket_address_loopback(&a, GCU_SOCKET_IPV4, s.srv.port),
      GCU_SOCKET_OK);
  EXPECT_NE(ghsrv_server_listen(s.srv.server, &a, &s.config, nullptr),
      GHSRV_OK);
  s.srv.StopAndJoin();
  size_t held = 0;
  EXPECT_EQ(counts::Destroy(s.srv.server, &held), GHSRV_OK)
      << "[check: failed-listen-freed] " << held;
  EXPECT_EQ(counting.in_use.load(), 0u);
  s.srv.server = nullptr;
}

// A listener's TLS endpoint, and each connection's record of its TLS, are
// memory of the server's budget.
TEST(TlsListen, TlsMemoryIsTheBudgets) {
  TlsServer s;
  s.Start();
  GNIO_Budget * budget = gnio_server_budget(ghsrv_server_net(s.srv.server));
  GCU_Socket_Address a;
  ASSERT_EQ(gcu_socket_address_loopback(&a, GCU_SOCKET_IPV4, 0),
      GCU_SOCKET_OK);
  // What a listener charges without TLS, and with it.
  const size_t idle = gnio_budget_in_use(budget);
  ASSERT_EQ(ghsrv_server_listen(s.srv.server, &a, nullptr, nullptr), GHSRV_OK);
  const size_t clear_listener = gnio_budget_in_use(budget) - idle;
  const size_t between = gnio_budget_in_use(budget);
  ASSERT_EQ(ghsrv_server_listen(s.srv.server, &a, &s.config, nullptr),
      GHSRV_OK);
  const size_t tls_listener = gnio_budget_in_use(budget) - between;
  EXPECT_GT(tls_listener, clear_listener + 2048)
      << "[check: endpoint-in-budget] " << tls_listener << " "
      << clear_listener;

  // What releasing a request held after its connection gives back, with TLS
  // and without: the difference is the connection's TLS record.
  loopback::Server clear;
  clear.Start();
  auto given_back = [](loopback::Server & srv, GHSRV_Request * r) {
    for (int i = 0; i < 5000 && srv.Stats().connections != 0; i++) {
      std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    GNIO_Budget * b = gnio_server_budget(ghsrv_server_net(srv.server));
    const size_t held = gnio_budget_in_use(b);
    ghsrv_request_release(r);
    for (int i = 0; i < 5000 && srv.Stats().requests != 0; i++) {
      std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
    return held - gnio_budget_in_use(b);
  };
  GHSRV_Request * plain = nullptr;
  {
    loopback::Client c;
    ASSERT_TRUE(c.Connect(clear.port));
    ASSERT_TRUE(c.Send("GET / HTTP/1.1\r\nHost: toy.test\r\n\r\n"));
    plain = clear.inbox.Take();
    ASSERT_NE(plain, nullptr);
    ASSERT_EQ(ghsrv_request_retain(plain), GHSRV_OK);
    TlsServer::Ok(plain);
    ghsrv_request_release(plain);
    ASSERT_TRUE(c.ReadUntil([](const std::string & got) {
      return loopback::HasResponses(got, 1);
    }));
  }
  std::atomic<GHSRV_Request *> held{nullptr};
  s.handle = [&](GHSRV_Request * r) {
    EXPECT_EQ(ghsrv_request_retain(r), GHSRV_OK);
    held = r;
    TlsServer::Ok(r);
    ghsrv_request_release(r);
  };
  {
    tls_loopback::Client c;
    ASSERT_TRUE(c.Connect(s.srv.port));
    ASSERT_TRUE(c.Send(s.Get()));
    ASSERT_TRUE(c.ReadResponses(1));
  }
  const size_t without = given_back(clear, plain);
  const size_t with = given_back(s.srv, held);
  EXPECT_GE(with, without + sizeof(GHSRV_TlsInfo))
      << "[check: tls-record-in-budget] " << with << " " << without;
}

// What a request says of its connection's TLS is its own copy: it stays
// whole after the connection's memory is gone and poisoned.
TEST(Tls, TheRecordIsItsOwnCopy) {
  counting_allocator::Counting counting;
  TlsServer s;
  s.srv.config.allocator = &counting.allocator;
  GNIO_TlsRef * trust = nullptr;
  ASSERT_EQ(gnio_tls_ref_create(nullptr, tls_files::pki().trust,
                [](void *, void *) {}, nullptr, &trust),
      GNIO_OK);
  s.tls.config.client_auth = GTLS_CLIENT_AUTH_REQUEST;
  s.tls.settings.trust = trust;
  std::atomic<GHSRV_Request *> held{nullptr};
  s.handle = [&](GHSRV_Request * r) {
    TlsServer::Ok(r);
    held = r;
  };
  s.Start();
  {
    tls_loopback::Client c;
    Offer offer;
    offer.name = "rsa.test";
    offer.alpn = {"http/1.1"};
    ASSERT_TRUE(c.Connect(s.srv.port, offer));
    ASSERT_TRUE(c.Send(s.Get("rsa.test")));
    ASSERT_TRUE(c.ReadResponses(1));
  }
  ASSERT_TRUE(s.Idle());
  ASSERT_NE(held.load(), nullptr);
  const GHSRV_TlsInfo * i = ghsrv_request_tls(held);
  ASSERT_NE(i, nullptr);
  EXPECT_EQ(i->identity, 1u) << "[check: record-identity]";
  EXPECT_EQ(std::string(reinterpret_cast<const char *>(i->alpn), i->alpn_len),
      "http/1.1")
      << "[check: record-alpn-copied]";
  EXPECT_EQ(std::string(reinterpret_cast<const char *>(i->server_name),
                i->server_name_len),
      "rsa.test")
      << "[check: record-name-copied]";
  EXPECT_EQ(i->client_auth, GTLS_CLIENT_AUTH_DECLINED)
      << "[check: record-declined]";
  EXPECT_EQ(i->client_chain.count, 0u);
  ghsrv_request_release(held);
  s.srv.StopAndJoin();
  (void)gnio_tls_ref_release(trust);
}

TEST(Tls, ARequiredClientCertificateIsRequired) {
  TlsServer s;
  GNIO_TlsRef * trust = nullptr;
  ASSERT_EQ(gnio_tls_ref_create(nullptr, tls_files::pki().trust,
                [](void *, void *) {}, nullptr, &trust),
      GNIO_OK);
  s.tls.config.client_auth = GTLS_CLIENT_AUTH_REQUIRE;
  s.tls.settings.trust = trust;
  s.Start();
  {
    tls_loopback::Client c;
    // TLS 1.3 reports the refusal after the client's handshake is done.
    (void)c.Connect(s.srv.port);
    (void)c.Send(s.Get());
    (void)c.ReadToEnd(5000);
    EXPECT_EQ(c.got, "");
    EXPECT_NE(c.failure, GTLS_OK);
  }
  EXPECT_EQ(s.requests.load(), 0) << "[check: certificate-required]";
  tls_loopback::Client c;
  Offer offer;
  offer.certificate = true;
  ASSERT_TRUE(c.Connect(s.srv.port, offer));
  ASSERT_TRUE(c.Send(s.Get()));
  ASSERT_TRUE(c.ReadResponses(1));
  EXPECT_EQ(Status(c.got), "HTTP/1.1 200 OK");
  s.srv.StopAndJoin();
  (void)gnio_tls_ref_release(trust);
}

// CONNECT has no scheme of its own: the request's is its transport's.
TEST(Tls, AConnectOverTlsIsHttps) {
  TlsServer s;
  std::atomic<int> seen{0};
  s.handle = [&](GHSRV_Request * r) {
    EXPECT_STREQ(ghsrv_request_scheme(r), "https")
        << "[check: connect-scheme]";
    seen++;
    GHSRV_ResponseHead h{};
    h.status = 405;
    h.declares_length = 1;
    EXPECT_EQ(ghsrv_request_respond(r, &h, 1, nullptr), GHSRV_OK);
    ghsrv_request_release(r);
  };
  s.Start();
  tls_loopback::Client c;
  ASSERT_TRUE(c.Connect(s.srv.port));
  ASSERT_TRUE(c.Send(
      "CONNECT toy.test:443 HTTP/1.1\r\nHost: toy.test:443\r\n\r\n"));
  ASSERT_TRUE(c.ReadResponses(1));
  EXPECT_EQ(seen.load(), 1);
}

// A server with one key that is not RSA cannot serve HTTP/2 over TLS 1.2,
// whether the key is listed as an identity or given alone.
TEST(TlsAlpn, ASingleKeyThatIsNotRsaNarrowsH2) {
  TlsServer s;
  tls_files::Pki & p = tls_files::pki();
  s.tls.config.identities = nullptr;
  s.tls.config.identity_count = 0;
  s.tls.config.chain = p.toy.chain;
  s.tls.config.chain_lens = p.toy.lens;
  s.tls.config.chain_count = 1;
  s.tls.config.key = p.toy.key;
  s.tls.config.versions = GTLS_VERSION_TLS13 | GTLS_VERSION_TLS12;
  s.config.protocols = GHSRV_PROTOCOL_HTTP1 | GHSRV_PROTOCOL_HTTP2;
  s.Start();
  tls_loopback::Client c;
  Offer offer;
  offer.alpn = {"h2", "http/1.1"};
  offer.versions = GTLS_VERSION_TLS12;
  ASSERT_TRUE(c.Connect(s.srv.port, offer));
  EXPECT_EQ(c.Alpn(), "http/1.1") << "[check: single-key-no-h2-on-tls12]";
}

TEST(TlsListen, AntiReplayAloneIsRefused) {
  ServerTls tls;
  tls.config.anti_replay = [](void *, const GTLS_EarlyOffer *) -> int { return 0; };
  GHSRV_ListenerConfig config;
  ghsrv_listener_config_default(&config);
  config.tls = &tls.settings;
  const char * why = ghsrv_listener_config_problem(&config);
  ASSERT_NE(why, nullptr);
  EXPECT_NE(std::string(why).find("early data"), std::string::npos)
      << "[check: anti-replay-refused] " << why;
}

// ---- Closure and swaps ------------------------------------------------------

// Closed because the response said so, by a drain and by a stop: each with
// close_notify.
TEST(TlsClose, AnOrderlyCloseSendsCloseNotify) {
  TlsServer s;
  s.Start();
  {
    tls_loopback::Client c;
    ASSERT_TRUE(c.Connect(s.srv.port));
    ASSERT_TRUE(c.Send(s.Get("toy.test", "Connection: close\r\n")));
    EXPECT_TRUE(c.ReadToEnd(5000));
    EXPECT_TRUE(c.ClosedCleanly()) << "[check: close-token-close-notify]";
  }
  tls_loopback::Client idle;
  ASSERT_TRUE(idle.Connect(s.srv.port));
  ASSERT_TRUE(idle.Send(s.Get()));
  ASSERT_TRUE(idle.ReadResponses(1));
  GHSRV_Request * pending = nullptr;
  std::atomic<bool> have{false};
  s.handle = [&](GHSRV_Request * r) {
    pending = r;
    have = true;
  };
  tls_loopback::Client busy;
  ASSERT_TRUE(busy.Connect(s.srv.port));
  ASSERT_TRUE(busy.Send(s.Get()));
  for (int i = 0; i < 5000 && !have; i++) {
    std::this_thread::sleep_for(std::chrono::milliseconds(1));
  }
  ASSERT_TRUE(have.load());
  // A drain: the idle connection ends at once, the busy one after its
  // response.
  ASSERT_EQ(ghsrv_server_stop(s.srv.server, 30000), GHSRV_OK);
  EXPECT_TRUE(idle.ReadToEnd(5000));
  EXPECT_TRUE(idle.ClosedCleanly()) << "[check: drain-idle-close-notify]";
  TlsServer::Ok(pending);
  ghsrv_request_release(pending);
  EXPECT_TRUE(busy.ReadToEnd(5000));
  EXPECT_NE(busy.got.find("Connection: close\r\n"), std::string::npos);
  EXPECT_TRUE(busy.ClosedCleanly()) << "[check: drain-busy-close-notify]";
  EXPECT_EQ(ghsrv_server_join(s.srv.server), GHSRV_OK);
  s.srv.stopped = true;
}

TEST(TlsClose, AStopDuringAHandshakeEndsTheConnection) {
  TlsServer s;
  s.Start();
  loopback::Client c;
  ASSERT_TRUE(c.Connect(s.srv.port));
  // A record header, and no more of the ClientHello.
  ASSERT_TRUE(c.Send(std::string("\x16\x03\x01\x02\x00", 5)));
  for (int i = 0; i < 5000 && s.srv.Stats().net.handshakes == 0; i++) {
    std::this_thread::sleep_for(std::chrono::milliseconds(1));
  }
  ASSERT_EQ(s.srv.Stats().net.handshakes, 1u);
  ASSERT_EQ(ghsrv_server_stop(s.srv.server, 0), GHSRV_OK);
  EXPECT_TRUE(c.ReadToEnd(5000));
  EXPECT_EQ(ghsrv_server_join(s.srv.server), GHSRV_OK);
  s.srv.stopped = true;
  EXPECT_EQ(s.srv.Stats().connections, 0u);
  EXPECT_EQ(s.requests.load(), 0);
}

// A large response to a client slow to take it: written a piece at a time,
// each when the last was taken, the server holds a bounded part of it.
TEST(TlsClose, ALargeResponseToASlowReaderStaysBounded) {
  static const size_t piece = 64u << 10;
  static const size_t pieces = 256;
  struct Sending {
    std::string data = std::string(piece, 'x');
    size_t left = pieces;
    static void Next(GHSRV_Request * r, GHSRV_Result result, void * user) {
      Sending * self = static_cast<Sending *>(user);
      if (result != GHSRV_OK || self->left == 0) {
        ghsrv_request_release(r);
        return;
      }
      self->left--;
      GHSRV_Completion done{};
      done.fn = &Sending::Next;
      done.user_data = self;
      EXPECT_EQ(ghsrv_request_write(r, self->data.data(), self->data.size(),
                    self->left == 0, &done),
          GHSRV_OK);
    }
  } sending;
  TlsServer s;
  s.handle = [&](GHSRV_Request * r) {
    GHSRV_ResponseHead h{};
    h.status = 200;
    h.declares_length = 1;
    h.content_length = piece * pieces;
    EXPECT_EQ(ghsrv_request_respond(r, &h, 0, nullptr), GHSRV_OK);
    Sending::Next(r, GHSRV_OK, &sending);
  };
  s.Start();
  GNIO_Budget * budget = gnio_server_budget(ghsrv_server_net(s.srv.server));
  const size_t before = gnio_budget_in_use(budget);
  tls_loopback::Client c;
  ASSERT_TRUE(c.Connect(s.srv.port));
  ASSERT_TRUE(c.Send(s.Get("toy.test", "Connection: close\r\n")));
  std::this_thread::sleep_for(std::chrono::milliseconds(300));
  // What waits for the client is bounded, though 16 MiB are to be sent.
  EXPECT_LT(gnio_budget_in_use(budget) - before, 4u << 20)
      << "[check: slow-reader-bounded]";
  EXPECT_TRUE(c.ReadToEnd(60000));
  EXPECT_LT(gnio_budget_peak(budget) - before, 4u << 20)
      << "[check: slow-reader-peak]";
  EXPECT_GT(c.got.size(), piece * pieces) << "[check: slow-reader-whole]";
  EXPECT_TRUE(c.ClosedCleanly());
  EXPECT_EQ(s.srv.Stats().internal_errors, 0u);
}

// A resumed connection is answered for the names of the certificate it was
// resumed under, a swap made while it is open included, and a session is
// resumed after swaps that keep its identity.
TEST(TlsReload, AResumedSessionKeepsItsCertificate) {
  static ServerTls same;
  static ServerTls other;
  other.Only(2);
  TlsServer s;
  s.Start();
  GTLS_TicketKey key{};
  std::memset(key.name, 1, sizeof key.name);
  std::memset(key.key, 2, sizeof key.key);
  const int64_t now = static_cast<int64_t>(std::time(nullptr));
  key.not_before = now - 10;
  key.not_after = now + 3600;
  ASSERT_EQ(ghsrv_server_rotate_ticket_key(
                s.srv.server, s.srv.listener, &key, now),
      GHSRV_OK);
  GTLS_Session * session = nullptr;
  {
    tls_loopback::Client c;
    ASSERT_TRUE(c.Connect(s.srv.port));
    ASSERT_TRUE(c.Send(s.Get()));
    ASSERT_TRUE(c.ReadResponses(1));
    ASSERT_GE(gtls_conn_session_count(c.conn), 1u);
    ASSERT_EQ(gtls_conn_session(c.conn, 0, &session), GTLS_OK);
  }
  Offer offer;
  offer.session = session;
  tls_loopback::Client open;
  ASSERT_TRUE(open.Connect(s.srv.port, offer));
  ASSERT_TRUE(gtls_conn_resumed(open.conn));
  ASSERT_EQ(ghsrv_server_reload_tls(
                s.srv.server, s.srv.listener, &other.settings),
      GHSRV_OK);
  ASSERT_TRUE(open.Send(s.Get()));
  ASSERT_TRUE(open.ReadResponses(1));
  EXPECT_EQ(Status(open.got), "HTTP/1.1 200 OK")
      << "[check: resumed-own-certificate]";
  ASSERT_EQ(ghsrv_server_reload_tls(
                s.srv.server, s.srv.listener, &same.settings),
      GHSRV_OK);
  tls_loopback::Client later;
  ASSERT_TRUE(later.Connect(s.srv.port, offer));
  EXPECT_TRUE(gtls_conn_resumed(later.conn));
  ASSERT_TRUE(later.Send(s.Get()));
  ASSERT_TRUE(later.ReadResponses(1));
  EXPECT_EQ(Status(later.got), "HTTP/1.1 200 OK");
  gtls_session_free(session);
}

// A session offered after a swap to another identity. What becomes of it is
// `tls`'s answer to the name, before it opens the ticket, and to the ticket.
TEST(TlsReload, ASessionOfferedAfterAnIdentitySwap) {
  static ServerTls first;
  static ServerTls elsewhere; // other.test alone, by name
  static ServerTls refusing;  // toy.test's identity, resuming nothing
  static ServerTls nameless;  // other.test's certificate, under no name
  elsewhere.Only(2);
  refusing.Only(0);
  refusing.config.ticket_count = 0;
  tls_files::Pki & p = tls_files::pki();
  nameless.config.identities = nullptr;
  nameless.config.identity_count = 0;
  nameless.config.chain = p.other.chain;
  nameless.config.chain_lens = p.other.lens;
  nameless.config.chain_count = 1;
  nameless.config.key = p.other.key;
  const unsigned both = GTLS_VERSION_TLS13 | GTLS_VERSION_TLS12;
  for (ServerTls * tls : {&first, &elsewhere, &refusing, &nameless}) {
    tls->config.versions = both;
  }
  for (unsigned version : {GTLS_VERSION_TLS13, GTLS_VERSION_TLS12}) {
    SCOPED_TRACE(version);
    TlsServer s;
    s.config.tls = &first.settings;
    s.Start();
    auto reload = [&](ServerTls & tls) {
      ASSERT_EQ(ghsrv_server_reload_tls(
                    s.srv.server, s.srv.listener, &tls.settings),
          GHSRV_OK);
    };
    GTLS_TicketKey key{};
    std::memset(key.name, 1, sizeof key.name);
    std::memset(key.key, 2, sizeof key.key);
    const int64_t now = static_cast<int64_t>(std::time(nullptr));
    key.not_before = now - 10;
    key.not_after = now + 3600;
    ASSERT_EQ(ghsrv_server_rotate_ticket_key(
                  s.srv.server, s.srv.listener, &key, now),
        GHSRV_OK);
    Offer offer;
    offer.versions = version;
    GTLS_Session * session = nullptr;
    {
      tls_loopback::Client c;
      ASSERT_TRUE(c.Connect(s.srv.port, offer));
      ASSERT_TRUE(c.Send(s.Get()));
      ASSERT_TRUE(c.ReadResponses(1));
      ASSERT_GE(gtls_conn_session_count(c.conn), 1u);
      ASSERT_EQ(gtls_conn_session(c.conn, 0, &session), GTLS_OK);
    }
    Offer resuming = offer;
    resuming.session = session;

    // The name is no longer one the listener has: refused as unrecognized
    // (RFC 6066 section 3), with a session or without one.
    reload(elsewhere);
    for (const Offer * o : {&offer, &resuming}) {
      tls_loopback::Client c;
      EXPECT_FALSE(c.Connect(s.srv.port, *o))
          << (o == &resuming ? "[check: swapped-away-name-refused]" : "");
      EXPECT_EQ(gtls_conn_peer_alert(c.conn), 112u);
    }

    // The name stays and the ticket is not taken: a full handshake.
    reload(refusing);
    {
      tls_loopback::Client c;
      ASSERT_TRUE(c.Connect(s.srv.port, resuming));
      EXPECT_FALSE(gtls_conn_resumed(c.conn))
          << "[check: refused-ticket-full-handshake]";
      ASSERT_TRUE(c.Send(s.Get()));
      ASSERT_TRUE(c.ReadResponses(1));
      EXPECT_EQ(Status(c.got), "HTTP/1.1 200 OK");
    }

    // No names to be strict about: the ticket resumes, and the request is
    // judged by the certificate the listener now has.
    reload(nameless);
    {
      tls_loopback::Client c;
      EXPECT_FALSE(c.Connect(s.srv.port, offer)); // its name is not toy.test
    }
    {
      tls_loopback::Client c;
      ASSERT_TRUE(c.Connect(s.srv.port, resuming));
      EXPECT_TRUE(gtls_conn_resumed(c.conn));
      ASSERT_TRUE(c.Send(s.Get()));
      EXPECT_TRUE(c.ReadToEnd(5000));
      EXPECT_EQ(Status(c.got), "HTTP/1.1 421 Misdirected Request")
          << "[check: resumed-judged-by-the-new-certificate]";
    }
    gtls_session_free(session);
  }
}

// A destroy refused and asked again, and one with a loop of the
// application's attached and then detached.
TEST(TlsDestroy, RefusedTwiceAndAfterALoopIsDetached) {
  static ServerTls tls;
  GHSRV_ServerConfig sc;
  ghsrv_server_config_default(&sc);
  sc.handler = [](GHSRV_Request * r, void *) { ghsrv_request_release(r); };
  GHSRV_Server * server = nullptr;
  ASSERT_EQ(ghsrv_server_create(&sc, &server), GHSRV_OK);
  loopback::AppLoop app;
  app.Start(server);
  ASSERT_EQ(app.attach_result, GHSRV_OK);
  GHSRV_ListenerConfig config;
  ghsrv_listener_config_default(&config);
  config.tls = &tls.settings;
  GCU_Socket_Address a;
  ASSERT_EQ(gcu_socket_address_loopback(&a, GCU_SOCKET_IPV4, 0),
      GCU_SOCKET_OK);
  ASSERT_EQ(ghsrv_server_listen(server, &a, &config, nullptr), GHSRV_OK);
  ASSERT_EQ(ghsrv_server_stop(server, 0), GHSRV_OK);
  std::this_thread::sleep_for(std::chrono::milliseconds(50));
  size_t outstanding = 0;
  ASSERT_EQ(
      counts::Destroy(server, &outstanding), GHSRV_ERR_REFUSED);
  ASSERT_EQ(
      counts::Destroy(server, &outstanding), GHSRV_ERR_REFUSED);
  app.StopAndJoin();
  EXPECT_EQ(app.detach_result, GNIO_OK);
  EXPECT_EQ(counts::Destroy(server, &outstanding), GHSRV_OK)
      << "[check: destroy-after-refusals] " << outstanding;
}

// ---- Reload, rotation and destroy -------------------------------------------

TEST(TlsReload, NewConnectionsUseTheNewSettingsAndOldOnesKeepTheirs) {
  ServerTls next;
  next.Only(2);
  TlsServer s;
  s.Start();
  tls_loopback::Client old;
  ASSERT_TRUE(old.Connect(s.srv.port));
  ASSERT_EQ(ghsrv_server_reload_tls(
                s.srv.server, s.srv.listener, &next.settings),
      GHSRV_OK);
  // The old connection is still the certificate it was shown.
  ASSERT_TRUE(old.Send(s.Get("toy.test")));
  ASSERT_TRUE(old.ReadResponses(1));
  EXPECT_EQ(Status(old.got), "HTTP/1.1 200 OK")
      << "[check: old-connection-own-certificate]";
  tls_loopback::Client fresh;
  Offer offer;
  offer.name = "other.test";
  ASSERT_TRUE(fresh.Connect(s.srv.port, offer))
      << "[check: reload-takes-effect]";
  ASSERT_TRUE(fresh.Send(s.Get("toy.test")));
  EXPECT_TRUE(fresh.ReadToEnd());
  EXPECT_EQ(Status(fresh.got), "HTTP/1.1 421 Misdirected Request")
      << "[check: origin-of-own-certificate]";
}

TEST(TlsReload, ARefusedReloadChangesNothing) {
  ServerTls next;
  next.Only(2);
  next.config.max_early_data = 100;
  ServerTls listed;
  TlsServer s;
  s.Start();
  EXPECT_EQ(ghsrv_server_reload_tls(
                s.srv.server, s.srv.listener, &next.settings),
      GHSRV_ERR_INVALID);
  const char * alpn[1] = {"http/1.1"};
  listed.settings.alpn = alpn;
  listed.settings.alpn_count = 1;
  EXPECT_EQ(ghsrv_server_reload_tls(
                s.srv.server, s.srv.listener, &listed.settings),
      GHSRV_ERR_INVALID)
      << "[check: reload-checked]";
  tls_loopback::Client c;
  EXPECT_TRUE(c.Connect(s.srv.port));
}

TEST(TlsReload, ReloadAndRotationNameATlsListenerOfThisServer) {
  ServerTls next;
  TlsServer s;
  s.Start();
  TlsServer other;
  other.Start();
  loopback::Server clear;
  clear.Start();
  GTLS_TicketKey key{};
  std::memset(key.name, 1, sizeof key.name);
  std::memset(key.key, 2, sizeof key.key);
  const int64_t now = static_cast<int64_t>(std::time(nullptr));
  key.not_before = now - 10;
  key.not_after = now + 3600;
  EXPECT_EQ(ghsrv_server_rotate_ticket_key(
                s.srv.server, s.srv.listener, &key, now),
      GHSRV_OK);
  // The same key again is refused.
  EXPECT_EQ(ghsrv_server_rotate_ticket_key(
                s.srv.server, s.srv.listener, &key, now),
      GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_server_reload_tls(
                s.srv.server, other.srv.listener, &next.settings),
      GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_server_rotate_ticket_key(
                s.srv.server, other.srv.listener, &key, now),
      GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_server_reload_tls(
                clear.server, clear.listener, &next.settings),
      GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_server_rotate_ticket_key(
                clear.server, clear.listener, &key, now),
      GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_server_reload_tls(nullptr, nullptr, nullptr),
      GHSRV_ERR_INVALID);
  s.srv.StopAndJoin();
  EXPECT_EQ(ghsrv_server_reload_tls(
                s.srv.server, s.srv.listener, &next.settings),
      GHSRV_ERR_REFUSED);
  EXPECT_EQ(ghsrv_server_rotate_ticket_key(
                s.srv.server, s.srv.listener, &key, now),
      GHSRV_ERR_REFUSED);
  clear.StopAndJoin();
}

// Reloads, rotations and listens from several threads at once, while a
// client is served: each call stands alone. A sanitizer of threads sees
// what this cannot.
TEST(TlsReload, ReloadsAndRotationsRunAtOnce) {
  TlsServer s;
  s.Start();
  ServerTls a;
  ServerTls b;
  b.Only(2);
  std::atomic<int> failed{0};
  auto reload = [&](const GNIO_TlsSettings * settings) {
    for (int i = 0; i < 100; i++) {
      if (ghsrv_server_reload_tls(s.srv.server, s.srv.listener, settings) !=
          GHSRV_OK) {
        failed++;
      }
    }
  };
  std::thread one(reload, &a.settings);
  std::thread two(reload, &b.settings);
  std::thread three([&] {
    const int64_t now = static_cast<int64_t>(std::time(nullptr));
    for (int i = 0; i < 100; i++) {
      GTLS_TicketKey key{};
      key.name[0] = static_cast<unsigned char>(i + 1);
      key.key[0] = 1;
      key.not_before = now - 10;
      key.not_after = now + 3600;
      const GHSRV_Result r = ghsrv_server_rotate_ticket_key(
          s.srv.server, s.srv.listener, &key, now);
      // The keyring holds a few: it is full until a reload empties it.
      if (r != GHSRV_OK && r != GHSRV_ERR_LIMIT) {
        failed++;
      }
    }
  });
  // Whoever is let in is served, and its report is folded into the counts,
  // whichever settings are being taken up meanwhile.
  int served = 0;
  for (int i = 0; i < 20; i++) {
    tls_loopback::Client c;
    Offer offer;
    offer.name = i % 2 == 0 ? "toy.test" : "other.test";
    if (c.Connect(s.srv.port, offer)) {
      EXPECT_TRUE(c.Send("GET / HTTP/1.1\r\nHost: " + offer.name + ":" +
          std::to_string(s.srv.port) + "\r\n\r\n"));
      EXPECT_TRUE(c.ReadResponses(1)) << c.got;
      served++;
    }
  }
  EXPECT_GT(served, 0);
  one.join();
  two.join();
  three.join();
  EXPECT_EQ(failed.load(), 0);
}

// An allocator that holds one thread inside its next allocation, or inside
// the free of the block of a watched size.
struct Holding {
  GHSRV_Allocator allocator{};
  std::mutex lock;
  std::condition_variable changed;
  std::thread::id target;
  bool armed = false;
  bool at_free = false;
  int holds = 0;
  int releases = 0;
  size_t watch = 0;             // The size to watch for.
  void * watched = nullptr;     // The block of that size.

  Holding() {
    allocator.malloc_fn = [](void * u, size_t n) -> void * {
      Holding * h = static_cast<Holding *>(u);
      h->Hold(false);
      void * p = std::malloc(n);
      std::lock_guard<std::mutex> g(h->lock);
      if (n == h->watch) {
        h->watched = p;
      }
      return p;
    };
    allocator.calloc_fn = [](void * u, size_t n, size_t size) -> void * {
      static_cast<Holding *>(u)->Hold(false);
      return std::calloc(n, size);
    };
    allocator.realloc_fn = [](void *, void * p, size_t n) -> void * {
      return std::realloc(p, n);
    };
    allocator.free_fn = [](void * u, void * p) {
      Holding * h = static_cast<Holding *>(u);
      bool mine;
      {
        std::lock_guard<std::mutex> g(h->lock);
        mine = p != nullptr && p == h->watched;
      }
      if (mine) {
        h->Hold(true);
      }
      std::free(p);
    };
    allocator.ctx = this;
  }
  void Hold(bool freeing) {
    std::unique_lock<std::mutex> g(lock);
    if (!armed || freeing != at_free || std::this_thread::get_id() != target) {
      return;
    }
    armed = false;
    const int mine = ++holds;
    changed.notify_all();
    changed.wait(g, [this, mine] { return releases >= mine; });
  }
  void Aim() {
    std::lock_guard<std::mutex> g(lock);
    target = std::this_thread::get_id();
    armed = true;
  }
  // Holds the held thread again, at the watched block's free.
  void ThenAtFree() {
    std::lock_guard<std::mutex> g(lock);
    armed = true;
    at_free = true;
  }
  bool WaitUntilHeld(int count = 1) {
    std::unique_lock<std::mutex> g(lock);
    return changed.wait_for(
        g, std::chrono::seconds(10), [this, count] { return holds >= count; });
  }
  void Release() {
    std::lock_guard<std::mutex> g(lock);
    releases++;
    changed.notify_all();
  }
};

TEST(TlsDestroy, NotWhileAReloadRuns) {
  // Never freed: a thread a failing run leaves inside it stays there.
  static Holding * gate = new Holding;
  static ServerTls next;
  TlsServer s;
  s.srv.config.allocator = &gate->allocator;
  s.Start();
  static GHSRV_Result reloaded;
  reloaded = GHSRV_ERR_INVALID;
  GHSRV_Server * server = s.srv.server;
  GNIO_Listener * listener = s.srv.listener;
  std::thread t([server, listener] {
    gate->Aim();
    reloaded = ghsrv_server_reload_tls(server, listener, &next.settings);
  });
  ASSERT_TRUE(gate->WaitUntilHeld());
  s.srv.StopAndJoin();
  size_t outstanding = 0;
  const GHSRV_Result destroyed = counts::Destroy(server, &outstanding);
  EXPECT_EQ(destroyed, GHSRV_ERR_REFUSED)
      << "[check: destroy-waits-for-a-reload]";
  if (destroyed == GHSRV_OK) {
    t.detach(); // The server it is using is gone.
    s.srv.server = nullptr;
    return;
  }
  EXPECT_EQ(outstanding, 1u);
  gate->Release();
  t.join();
  EXPECT_EQ(reloaded, GHSRV_OK);
}

// Waits for @p done, which a loop thread of the server's makes true.
bool Soon(const std::function<bool()> & done) {
  for (int i = 0; i < 2500 * loopback::Slower(); i++) {
    if (done()) {
      return true;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(2));
  }
  return false;
}

#ifdef _WIN32
TEST(TlsDestroy, AClosedListenersTlsIsReleased) {
  GTEST_SKIP() << "a listening socket's shutdown fails its accepts on Linux; Windows "
                  "refuses the shutdown (WSAENOTCONN)";
}

TEST(TlsDestroy, AClosedCleartextListenerReleasesItsCopies) {
  GTEST_SKIP() << "a listening socket's shutdown fails its accepts on Linux; Windows "
                  "refuses the shutdown (WSAENOTCONN)";
}

TEST(TlsDestroy, ClosedDuringAReloadIsReleasedAfterIt) {
  GTEST_SKIP() << "a listening socket's shutdown fails its accepts on Linux; Windows "
                  "refuses the shutdown (WSAENOTCONN)";
}
#else
// A listening socket the test holds a second descriptor of, to break it
// under the server: an accept on a socket shut down fails for good, and `net`
// closes the listener.
struct Breakable {
  int fd = -1;
  int keep = -1;
  uint16_t port = 0;

  bool Make() {
    fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in at{};
    at.sin_family = AF_INET;
    at.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t len = sizeof at;
    if (fd < 0 ||
        bind(fd, reinterpret_cast<struct sockaddr *>(&at), sizeof at) != 0 ||
        listen(fd, 8) != 0 ||
        getsockname(fd, reinterpret_cast<struct sockaddr *>(&at), &len) != 0) {
      return false;
    }
    port = ntohs(at.sin_port);
    keep = dup(fd);
    return keep >= 0;
  }
  GHSRV_Result Adopt(GHSRV_Server * server,
      const GHSRV_ListenerConfig & config, GNIO_Listener ** out) {
    return ghsrv_server_adopt_listener(server,
        static_cast<GCU_Socket_Native>(fd), GCU_SOCKET_IPV4, &config, out);
  }
  bool Break() {
    const bool ok = shutdown(keep, SHUT_RDWR) == 0;
    close(keep);
    return ok;
  }
};

// What a listener leaves in the budget until the server is destroyed is
// `net`'s own, a couple of KiB; a TLS endpoint is well over this, so the
// bound tells a released listener from one that is not.
constexpr size_t kListenerLeft = 4096;

// A listener `net` has closed gives back what it holds once its connections
// have ended, with nothing else listened or destroyed.
TEST(TlsDestroy, AClosedListenersTlsIsReleased) {
  counting_allocator::Counting counting;
  static ServerTls next;
  TlsServer s;
  s.srv.config.allocator = &counting.allocator;
  s.Start();
  GNIO_Budget * budget = gnio_server_budget(ghsrv_server_net(s.srv.server));
  Breakable b;
  ASSERT_TRUE(b.Make());
  // A list of a size nothing else allocates, so that it can be watched.
  std::vector<uint16_t> ports(1237, b.port);
  const size_t list = ports.size() * sizeof ports[0];
  GHSRV_ListenerConfig config = s.config;
  config.authority_ports = ports.data();
  config.authority_port_count = ports.size();
  const size_t before = gnio_budget_in_use(budget);
  GNIO_Listener * doomed = nullptr;
  ASSERT_EQ(b.Adopt(s.srv.server, config, &doomed), GHSRV_OK);
  EXPECT_GT(gnio_budget_in_use(budget), before + 2 * kListenerLeft);
  ASSERT_EQ(counting.LiveOfSize(list), 1u);
  tls_loopback::Client held;
  ASSERT_TRUE(held.Connect(b.port));
  ASSERT_TRUE(b.Break());
  std::this_thread::sleep_for(std::chrono::milliseconds(100));
  // Its connection is open, so nothing of it is released.
  EXPECT_EQ(
      ghsrv_server_reload_tls(s.srv.server, doomed, &next.settings), GHSRV_OK)
      << "[check: kept-while-held]";
  EXPECT_EQ(counting.LiveOfSize(list), 1u) << "[check: copies-kept-while-held]";
  ASSERT_TRUE(held.Send("GET / HTTP/1.1\r\nHost: toy.test:" +
      std::to_string(b.port) + "\r\n\r\n"));
  ASSERT_TRUE(held.ReadResponses(1));
  EXPECT_EQ(Status(held.got), "HTTP/1.1 200 OK");
  held.sock.Close();
  ASSERT_TRUE(s.Idle());
  EXPECT_TRUE(Soon([&] { return counting.LiveOfSize(list) == 0; }))
      << "[check: closed-tls-released]";
  EXPECT_TRUE(Soon(
      [&] { return gnio_budget_in_use(budget) <= before + kListenerLeft; }))
      << "[check: closed-tls-memory] " << gnio_budget_in_use(budget) << " of "
      << before;
  EXPECT_EQ(ghsrv_server_reload_tls(s.srv.server, doomed, &next.settings),
      GHSRV_ERR_REFUSED)
      << "[check: closed-reload-refused]";
  const GTLS_TicketKey key{};
  EXPECT_EQ(ghsrv_server_rotate_ticket_key(s.srv.server, doomed, &key, 1),
      GHSRV_ERR_REFUSED);
}

// A cleartext listener gives back its copies the same way.
TEST(TlsDestroy, AClosedCleartextListenerReleasesItsCopies) {
  counting_allocator::Counting counting;
  TlsServer s;
  s.srv.config.allocator = &counting.allocator;
  s.Start();
  Breakable b;
  ASSERT_TRUE(b.Make());
  GNIO_AddressPrefix proxy{};
  proxy.address.family = GCU_SOCKET_IPV4;
  proxy.bits = 32;
  std::vector<GNIO_AddressPrefix> proxies(97, proxy);
  const size_t list = proxies.size() * sizeof proxies[0];
  GHSRV_ListenerConfig config;
  ghsrv_listener_config_default(&config);
  config.trust.syntax = GHSRV_FORWARDED_FORWARDED;
  config.trust.proxies = proxies.data();
  config.trust.proxy_count = proxies.size();
  GNIO_Listener * doomed = nullptr;
  ASSERT_EQ(b.Adopt(s.srv.server, config, &doomed), GHSRV_OK);
  // The server's own copy, and `net`'s, which it keeps until destroyed.
  const size_t held = counting.LiveOfSize(list);
  ASSERT_GE(held, 1u);
  ASSERT_TRUE(b.Break());
  EXPECT_TRUE(Soon([&] { return counting.LiveOfSize(list) == held - 1; }))
      << "[check: closed-cleartext-released]";
}

// A listener that closes while a reload is using it is released by the
// reload, once it is done.
TEST(TlsDestroy, ClosedDuringAReloadIsReleasedAfterIt) {
  // Never freed: a thread a failing run leaves inside it stays there.
  static Holding * gate = new Holding;
  static ServerTls next;
  TlsServer s;
  s.srv.config.allocator = &gate->allocator;
  s.Start();
  GNIO_Budget * budget = gnio_server_budget(ghsrv_server_net(s.srv.server));
  Breakable b;
  ASSERT_TRUE(b.Make());
  const size_t before = gnio_budget_in_use(budget);
  static GNIO_Listener * doomed;
  ASSERT_EQ(b.Adopt(s.srv.server, s.config, &doomed), GHSRV_OK);
  static GHSRV_Result reloaded;
  reloaded = GHSRV_ERR_INVALID;
  GHSRV_Server * server = s.srv.server;
  std::thread t([server] {
    gate->Aim();
    reloaded = ghsrv_server_reload_tls(server, doomed, &next.settings);
  });
  ASSERT_TRUE(gate->WaitUntilHeld());
  EXPECT_TRUE(b.Break());
  std::this_thread::sleep_for(std::chrono::milliseconds(100));
  EXPECT_GT(gnio_budget_in_use(budget), before + 2 * kListenerLeft)
      << "[check: closed-waits-for-a-reload]";
  gate->Release();
  t.join();
  EXPECT_EQ(reloaded, GHSRV_OK);
  EXPECT_TRUE(Soon(
      [&] { return gnio_budget_in_use(budget) <= before + kListenerLeft; }))
      << "[check: reload-releases-the-closed]";
  EXPECT_EQ(ghsrv_server_reload_tls(server, doomed, &next.settings),
      GHSRV_ERR_REFUSED);
}
#endif

// A listen holds the server until it returns, whatever else is left of it.
TEST(TlsDestroy, NotWhileAListenRuns) {
  // Never freed: a thread a failing run leaves inside it stays there.
  static Holding * gate = new Holding;
  TlsServer s;
  s.srv.config.allocator = &gate->allocator;
  s.Start();
  static GCU_Socket_Address any;
  ASSERT_EQ(
      gcu_socket_address_loopback(&any, GCU_SOCKET_IPV4, 0), GCU_SOCKET_OK);
  static GHSRV_Result listened;
  listened = GHSRV_OK;
  GHSRV_Server * server = s.srv.server;
  std::thread t([server] {
    gate->Aim();
    listened = ghsrv_server_listen(server, &any, nullptr, nullptr);
  });
  ASSERT_TRUE(gate->WaitUntilHeld());
  s.srv.StopAndJoin();
  size_t outstanding = 0;
  const GHSRV_Result destroyed = counts::Destroy(server, &outstanding);
  EXPECT_EQ(destroyed, GHSRV_ERR_REFUSED)
      << "[check: destroy-waits-for-a-listen]";
  if (destroyed == GHSRV_OK) {
    t.detach(); // The server it is using is gone.
    s.srv.server = nullptr;
    return;
  }
  gate->Release();
  t.join();
  EXPECT_EQ(listened, GHSRV_ERR_REFUSED);
}

#ifdef _WIN32
TEST(TlsDestroy, NotWhileAReloadReleasesAClosedListener) {
  GTEST_SKIP() << "a listening socket's shutdown fails its accepts on Linux; Windows "
                  "refuses the shutdown (WSAENOTCONN)";
}
#else
// A reload that releases a closed listener holds the server until the release
// is done, though nothing of the listener is left for `net` to count.
TEST(TlsDestroy, NotWhileAReloadReleasesAClosedListener) {
  // Never freed: a thread a failing run leaves inside it stays there.
  static Holding * gate = new Holding;
  static ServerTls next;
  static GNIO_Listener * doomed;
  TlsServer s;
  s.srv.config.allocator = &gate->allocator;
  s.Start();
  Breakable b;
  ASSERT_TRUE(b.Make());
  // The port list is freed last of what the record holds.
  static std::vector<uint16_t> ports;
  ports.assign(1237, b.port);
  gate->watch = ports.size() * sizeof ports[0];
  GHSRV_ListenerConfig config = s.config;
  config.authority_ports = ports.data();
  config.authority_port_count = ports.size();
  ASSERT_EQ(b.Adopt(s.srv.server, config, &doomed), GHSRV_OK);
  GHSRV_Server * server = s.srv.server;
  std::thread t([server] {
    gate->Aim();
    (void)ghsrv_server_reload_tls(server, doomed, &next.settings);
  });
  ASSERT_TRUE(gate->WaitUntilHeld());
  EXPECT_TRUE(b.Break());
  std::this_thread::sleep_for(std::chrono::milliseconds(100));
  gate->ThenAtFree();
  gate->Release();
  if (!gate->WaitUntilHeld(2)) {
    ADD_FAILURE() << "the reload did not release the listener";
    t.join();
    return;
  }
  s.srv.StopAndJoin();
  size_t outstanding = 0;
  const GHSRV_Result destroyed = counts::Destroy(server, &outstanding);
  EXPECT_EQ(destroyed, GHSRV_ERR_REFUSED)
      << "[check: destroy-waits-for-a-release]";
  if (destroyed == GHSRV_OK) {
    t.detach(); // The server it is using is gone.
    s.srv.server = nullptr;
    return;
  }
  EXPECT_EQ(outstanding, 1u);
  gate->Release();
  t.join();
}
#endif

// ---- One listener closed while the server runs ------------------------------

// How many listeners the application has been told are closed.
size_t ToldClosed(loopback::Server & s, const char * name) {
  size_t n = 0;
  for (const GHSRV_Event & e : s.reports.Events()) {
    if (e.kind == GHSRV_EVENT_LISTENER_CLOSED) {
      EXPECT_STREQ(e.listener, name);
      n++;
    }
  }
  return n;
}

TEST(TlsClose, ItsConnectionsAreServedOnAndItsAddressIsFree) {
  counting_allocator::Counting counting;
  TlsServer s;
  s.srv.config.allocator = &counting.allocator;
  s.config.net.name = "first";
  std::vector<uint16_t> ports(1237, 443);
  const size_t list = ports.size() * sizeof ports[0];
  s.config.authority_ports = ports.data();
  s.config.authority_port_count = ports.size();
  s.Start();
  ASSERT_EQ(counting.LiveOfSize(list), 1u);
  const std::string get = "GET / HTTP/1.1\r\nHost: toy.test\r\n\r\n";
  tls_loopback::Client held;
  ASSERT_TRUE(held.Connect(s.srv.port));
  ASSERT_TRUE(held.Send(get));
  ASSERT_TRUE(held.ReadResponses(1));

  ASSERT_EQ(ghsrv_server_close_listener(s.srv.server, s.srv.listener), GHSRV_OK);
  EXPECT_TRUE(Soon([&] { return ToldClosed(s.srv, "first") == 1; }))
      << "[check: close-told]";
  loopback::Client late;
  EXPECT_FALSE(late.Connect(s.srv.port)) << "[check: close-closes]";
  // Known no longer.
  static ServerTls next;
  EXPECT_EQ(ghsrv_server_close_listener(s.srv.server, s.srv.listener),
      GHSRV_ERR_INVALID)
      << "[check: close-once]";
  EXPECT_EQ(ghsrv_server_reload_tls(
                s.srv.server, s.srv.listener, &next.settings),
      GHSRV_ERR_INVALID);

  // The address at once again, with the old connection open.
  GHSRV_ListenerConfig config;
  ghsrv_listener_config_default(&config);
  config.tls = &s.tls.settings;
  config.net.name = "second";
  GCU_Socket_Address a;
  ASSERT_EQ(gcu_socket_address_loopback(&a, GCU_SOCKET_IPV4, s.srv.port),
      GCU_SOCKET_OK);
  GNIO_Listener * second = nullptr;
  ASSERT_EQ(ghsrv_server_listen(s.srv.server, &a, &config, &second), GHSRV_OK);
  tls_loopback::Client fresh;
  ASSERT_TRUE(fresh.Connect(s.srv.port));
  ASSERT_TRUE(fresh.Send(s.Get()));
  ASSERT_TRUE(fresh.ReadResponses(1));
  EXPECT_EQ(Status(fresh.got), "HTTP/1.1 200 OK");

  // The first listener's connection still has its own settings: port 443.
  ASSERT_TRUE(held.Send(get));
  ASSERT_TRUE(held.ReadResponses(2)) << "[check: close-keeps-connections]";
  EXPECT_EQ(Count(held.got, "HTTP/1.1 200 OK"), 2u);
  EXPECT_EQ(Count(held.got, "Connection: close"), 0u);
  EXPECT_EQ(counting.LiveOfSize(list), 1u);
  held.sock.Close();
  EXPECT_TRUE(Soon([&] { return counting.LiveOfSize(list) == 0; }))
      << "[check: close-releases]";
  EXPECT_FALSE(s.srv.stopped);
}

// A server that opens and closes listeners as it runs holds no more for it.
TEST(TlsClose, NothingOfAClosedListenerIsKept) {
  counting_allocator::Counting counting;
  TlsServer s;
  s.srv.config.allocator = &counting.allocator;
  s.srv.observe = false; // reports are kept by the test, not the server
  s.Start();
  GCU_Socket_Address any;
  ASSERT_EQ(
      gcu_socket_address_loopback(&any, GCU_SOCKET_IPV4, 0), GCU_SOCKET_OK);
  const auto once = [&] {
    GNIO_Listener * l = nullptr;
    ASSERT_EQ(ghsrv_server_listen(s.srv.server, &any, &s.config, &l), GHSRV_OK);
    ASSERT_EQ(ghsrv_server_close_listener(s.srv.server, l), GHSRV_OK);
  };
  once();
  ASSERT_TRUE(Soon([&] {
    return gnio_server_outstanding(ghsrv_server_net(s.srv.server)) == 3;
  })) << "the loop, its thread and the first listener";
  const size_t before = counting.in_use;
  for (int i = 0; i < 20; i++) {
    ASSERT_NO_FATAL_FAILURE(once());
  }
  EXPECT_TRUE(Soon([&] { return counting.in_use <= before; }))
      << "[check: close-frees] " << counting.in_use << " of " << before;
}

TEST(TlsClose, WhatIsNotAListenerOfTheServer) {
  TlsServer s;
  s.Start();
  loopback::Server other;
  other.Start();
  EXPECT_EQ(ghsrv_server_close_listener(s.srv.server, other.listener),
      GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_server_close_listener(s.srv.server, nullptr),
      GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_server_close_listener(nullptr, s.srv.listener),
      GHSRV_ERR_INVALID);
  tls_loopback::Client c;
  EXPECT_TRUE(c.Connect(s.srv.port));
  // Its own, after a stop that closed it.
  s.srv.StopAndJoin();
  EXPECT_EQ(ghsrv_server_close_listener(s.srv.server, s.srv.listener), GHSRV_OK);
}

// Given back after it failed.
TEST(TlsClose, OneThatHadFailed) {
#ifdef _WIN32
  GTEST_SKIP() << "a listening socket's shutdown fails its accepts on Linux; Windows "
                  "refuses the shutdown (WSAENOTCONN)";
#else
  static ServerTls next;
  TlsServer s;
  s.Start();
  Breakable b;
  ASSERT_TRUE(b.Make());
  GNIO_Listener * doomed = nullptr;
  ASSERT_EQ(b.Adopt(s.srv.server, s.config, &doomed), GHSRV_OK);
  ASSERT_TRUE(b.Break());
  ASSERT_TRUE(Soon([&] {
    return ghsrv_server_reload_tls(s.srv.server, doomed, &next.settings) ==
        GHSRV_ERR_REFUSED;
  }));
  EXPECT_EQ(ghsrv_server_close_listener(s.srv.server, doomed), GHSRV_OK);
  EXPECT_TRUE(Soon([&] { return ToldClosed(s.srv, "") == 1; }));
  EXPECT_EQ(ghsrv_server_reload_tls(s.srv.server, doomed, &next.settings),
      GHSRV_ERR_INVALID);
#endif
}

// Given back while a reload is using it: the reload finishes, and what is left
// of the listener goes with it.
TEST(TlsClose, OneAReloadIsUsing) {
  static ServerTls next;
  static Holding * gate = new Holding;
  TlsServer s;
  s.srv.config.allocator = &gate->allocator;
  s.Start();
  static GHSRV_Result reloaded;
  reloaded = GHSRV_ERR_INVALID;
  GHSRV_Server * server = s.srv.server;
  GNIO_Listener * listener = s.srv.listener;
  std::thread t([server, listener] {
    gate->Aim();
    reloaded = ghsrv_server_reload_tls(server, listener, &next.settings);
  });
  ASSERT_TRUE(gate->WaitUntilHeld());
  EXPECT_EQ(ghsrv_server_close_listener(server, listener), GHSRV_OK);
  EXPECT_TRUE(Soon([&] {
    return gnio_server_outstanding(ghsrv_server_net(server)) == 2;
  })) << "the loop and its thread";
  gate->Release();
  t.join();
  EXPECT_EQ(reloaded, GHSRV_OK);
}

// The endpoints are the library's: a stopped server with nothing held
// destroys them with itself, and one holding a request is refused until it
// is released.
TEST(TlsDestroy, TheServerDestroysItsEndpoints) {
  GHSRV_Server * server = nullptr;
  {
    TlsServer s;
    loopback::Inbox inbox;
    s.handle = [&](GHSRV_Request * r) { inbox.Put(r); };
    s.Start();
    GHSRV_Request * r = nullptr;
    {
      tls_loopback::Client c;
      ASSERT_TRUE(c.Connect(s.srv.port));
      ASSERT_TRUE(c.Send(s.Get()));
      r = inbox.Take();
      ASSERT_NE(r, nullptr);
    }
    s.srv.StopAndJoin();
    size_t outstanding = 0;
    EXPECT_EQ(counts::Destroy(s.srv.server, &outstanding),
        GHSRV_ERR_REFUSED);
    EXPECT_EQ(outstanding, 1u) << "[check: destroy-counts-the-request]";
    ghsrv_request_release(r);
    server = s.srv.server;
    outstanding = 99;
    EXPECT_EQ(counts::Destroy(server, &outstanding), GHSRV_OK)
        << "[check: destroy-with-tls] " << outstanding;
    s.srv.server = nullptr;
  }
}

// ---- HTTP/2 that a TLS configuration cannot carry ---------------------------

// A deployment that served HTTP/1.1 over TLS 1.2 with its own suite does not
// stop serving because HTTP/2 is now offered too: h2 is left out where TLS 1.2
// cannot carry it (RFC 9113 section 9.2.2), and offered on TLS 1.3 where that
// is allowed.
namespace h2less {

const GTLS_Tls12Suite kOther[1] = {static_cast<GTLS_Tls12Suite>(0xC02B)};

// The ALPN a client that offers h2 and http/1.1 is given, "" for none; and
// whether it was then served a request.
std::string Negotiated(uint16_t port, unsigned versions, bool * served,
    const std::string & name = "toy.test") {
  tls_loopback::Client c;
  Offer offer;
  offer.name = name;
  offer.alpn = {"h2", "http/1.1"};
  offer.versions = versions;
  if (!c.Connect(port, offer)) {
    return "(no connection)";
  }
  const std::string alpn = c.Alpn();
  if (served != nullptr && alpn == "http/1.1") {
    const std::string get = "GET / HTTP/1.1\r\nHost: " + name + ":" +
        std::to_string(port) + "\r\n\r\n";
    *served = c.Send(get) && c.ReadResponses(1) &&
        c.got.compare(0, 15, "HTTP/1.1 200 OK") == 0;
  }
  return alpn;
}

}  // namespace h2less

TEST(TlsAlpn, ADefaultListenerWithoutTheH2SuiteServesHttp1) {
  TlsServer s;
  s.tls.config.tls12_suites = h2less::kOther;
  s.tls.config.tls12_suite_count = 1;
  s.tls.config.versions = GTLS_VERSION_TLS12;
  s.Start();
  bool served = false;
  EXPECT_EQ(h2less::Negotiated(s.srv.port, GTLS_VERSION_TLS12, &served),
      "http/1.1") << "[check: h2-offered-where-unservable]";
  EXPECT_TRUE(served);
}

TEST(TlsAlpn, WithTls13AllowedAnH2SuiteLessListenerServesH2OnIt) {
  TlsServer s;
  s.tls.config.tls12_suites = h2less::kOther;
  s.tls.config.tls12_suite_count = 1;
  s.tls.config.versions = GTLS_VERSION_TLS12 | GTLS_VERSION_TLS13;
  s.Start();
  EXPECT_EQ(h2less::Negotiated(s.srv.port, GTLS_VERSION_TLS12, nullptr),
      "http/1.1") << "[check: h2-on-tls12-without-suite]";
  EXPECT_EQ(h2less::Negotiated(s.srv.port, GTLS_VERSION_TLS13, nullptr), "h2");
}

TEST(TlsAlpn, AReloadOntoSettingsH2CannotUseKeepsServing) {
  TlsServer s;
  s.tls.config.versions = GTLS_VERSION_TLS12;
  s.tls.Only(1);
  s.Start();
  EXPECT_EQ(h2less::Negotiated(s.srv.port, GTLS_VERSION_TLS12, nullptr,
                "rsa.test"), "h2");
  ServerTls trimmed;
  trimmed.config.tls12_suites = h2less::kOther;
  trimmed.config.tls12_suite_count = 1;
  trimmed.config.versions = GTLS_VERSION_TLS12;
  ASSERT_EQ(ghsrv_server_reload_tls(
                s.srv.server, s.srv.listener, &trimmed.settings),
      GHSRV_OK) << "[check: h2-reload-refused-beside-h1]";
  // The new settings serve the ECDSA names, with the suite they allow.
  bool served = false;
  EXPECT_EQ(h2less::Negotiated(s.srv.port, GTLS_VERSION_TLS12, &served),
      "http/1.1");
  EXPECT_TRUE(served);
}

TEST(TlsAlpn, AnH2OnlyListenerIsNotReloadedOntoSettingsItCannotServe) {
  TlsServer s;
  s.config.protocols = GHSRV_PROTOCOL_HTTP2;
  s.tls.config.versions = GTLS_VERSION_TLS12;
  s.tls.Only(1);
  s.Start();
  ASSERT_EQ(h2less::Negotiated(s.srv.port, GTLS_VERSION_TLS12, nullptr,
                "rsa.test"), "h2");
  ServerTls trimmed;
  trimmed.config.tls12_suites = h2less::kOther;
  trimmed.config.tls12_suite_count = 1;
  trimmed.config.versions = GTLS_VERSION_TLS12;
  EXPECT_EQ(ghsrv_server_reload_tls(
                s.srv.server, s.srv.listener, &trimmed.settings),
      GHSRV_ERR_INVALID) << "[check: h2-reload-unchecked]";
  // What was served is served still.
  EXPECT_EQ(h2less::Negotiated(s.srv.port, GTLS_VERSION_TLS12, nullptr,
                "rsa.test"), "h2");
  // And an ECDSA key alone, which signs none of what HTTP/2 over TLS 1.2
  // needs.
  ServerTls ecdsa;
  ecdsa.config.versions = GTLS_VERSION_TLS12;
  ecdsa.Only(0);
  EXPECT_EQ(ghsrv_server_reload_tls(
                s.srv.server, s.srv.listener, &ecdsa.settings),
      GHSRV_ERR_INVALID) << "[check: h2-reload-key-unchecked]";
}

// A socket adopted with the default protocols is served as a listened one is.
TEST(TlsAlpn, AnAdoptedListenerLeavesH2OutWhereItCannotBeCarried) {
  loopback::Server srv;
  srv.observe = false; // The server is made here, not by its rig.
  ASSERT_EQ(ghsrv_server_create(&srv.config, &srv.server), GHSRV_OK);
  ASSERT_EQ(ghsrv_server_run_threads(srv.server, 1), GHSRV_OK);
  loopback::Fd fd = socket(AF_INET, SOCK_STREAM, 0);
  ASSERT_NE(fd, loopback::kNoFd);
  struct sockaddr_in sin;
  std::memset(&sin, 0, sizeof sin);
  sin.sin_family = AF_INET;
  sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  ASSERT_EQ(bind(fd, reinterpret_cast<struct sockaddr *>(&sin), sizeof sin), 0);
  ASSERT_EQ(listen(fd, 16), 0);
  socklen_t len = sizeof sin;
  ASSERT_EQ(getsockname(fd, reinterpret_cast<struct sockaddr *>(&sin), &len), 0);
  const uint16_t port = ntohs(sin.sin_port);
  ServerTls tls;
  tls.config.tls12_suites = h2less::kOther;
  tls.config.tls12_suite_count = 1;
  tls.config.versions = GTLS_VERSION_TLS12;
  GHSRV_ListenerConfig config;
  ghsrv_listener_config_default(&config);
  config.tls = &tls.settings;
  srv.on_request = [](GHSRV_Request * r) {
    TlsServer::Ok(r);
    ghsrv_request_release(r);
  };
  ASSERT_EQ(ghsrv_server_adopt_listener(srv.server,
                static_cast<GCU_Socket_Native>(fd), GCU_SOCKET_IPV4, &config,
                &srv.listener),
      GHSRV_OK) << "[check: h2-adopt-refused-beside-h1]";
  bool served = false;
  EXPECT_EQ(h2less::Negotiated(port, GTLS_VERSION_TLS12, &served), "http/1.1");
  EXPECT_TRUE(served);
  srv.StopAndJoin();
}

} // namespace

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}

// ---- HTTP/2 -----------------------------------------------------------------

namespace {

// A TLS connection that chose h2, and the frames the server writes on it.
struct H2Tls {
  tls_loopback::Client c;
  h2rig::Reader wire;
  size_t taken = 0;

  bool Connect(uint16_t port, unsigned versions) {
    Offer offer;
    offer.versions = versions;
    offer.name = "rsa.test";
    return Connect(port, offer);
  }

  bool Connect(uint16_t port, Offer offer) {
    offer.alpn = {"h2"};
    return c.Connect(port, offer) && c.Alpn() == "h2" &&
        c.Send(h2rig::Preface() + h2rig::SettingsAck());
  }

  bool Until(const std::function<bool()> & done) {
    return c.Until([&] {
      wire.Add(c.got.substr(taken));
      taken = c.got.size();
      return done();
    });
  }
};

}  // namespace

// A connection that negotiated h2 is served HTTP/2, over TLS 1.3 and over
// TLS 1.2, its requests carrying the connection's TLS.
TEST(TlsH2, ARequestIsServedOnItsStream) {
  for (unsigned version : {GTLS_VERSION_TLS13, GTLS_VERSION_TLS12}) {
    SCOPED_TRACE(version);
    TlsServer s;
    s.tls.config.versions = GTLS_VERSION_TLS13 | GTLS_VERSION_TLS12;
    s.config.protocols = GHSRV_PROTOCOL_HTTP1 | GHSRV_PROTOCOL_HTTP2;
    std::atomic<bool> h2{false};
    s.handle = [&](GHSRV_Request * r) {
      h2 = std::string(ghsrv_request_protocol(r)) == "HTTP/2" &&
          std::string(ghsrv_request_scheme(r)) == "https" &&
          ghsrv_request_tls(r) != nullptr;
      TlsServer::Ok(r);
      ghsrv_request_release(r);
    };
    s.Start();
    H2Tls t;
    ASSERT_TRUE(t.Connect(s.srv.port, version));
    const std::string authority = "rsa.test:" + std::to_string(s.srv.port);
    ASSERT_TRUE(t.c.Send(h2rig::Headers(1,
        {{":method", "GET"}, {":scheme", "https"}, {":authority", authority},
            {":path", "/"}})));
    ASSERT_TRUE(t.Until([&] { return !t.wire.Of(GHTTP_H2_DATA, 1).empty(); }))
        << "[check: h2-alpn-not-served]";
    EXPECT_EQ(t.wire.Sections(1)[0][0].second, "200");
    EXPECT_EQ(t.wire.Of(GHTTP_H2_DATA, 1)[0].payload, "ok");
    EXPECT_TRUE(h2);
  }
}

// RFC 9113 section 9.2.2 lets an HTTP/2 connection over TLS 1.2 use none of
// the suites of its appendix A: those without an ephemeral key exchange or
// without an AEAD. A suite of that list would have to end the connection, so
// the suites for which `tls` has a TLS 1.2 key schedule at all are checked
// against the list's complement, every value of the two octets, rather than at
// each connection. This is about the key schedule; what a handshake does with
// the lists of suites is the next two tests.
TEST(TlsH2, NoSuiteWithAKeyScheduleIsOneHttp2Forbids) {
  // The IANA code points with an ephemeral exchange and an AEAD (GCM,
  // ChaCha20-Poly1305, and the CCM suites of RFC 6655 and RFC 7251).
  const uint32_t allowed[] = {0x009E, 0x009F, 0x00A2, 0x00A3, 0xC02B, 0xC02C,
      0xC02F, 0xC030, 0xCCA8, 0xCCA9, 0xCCAA, 0xC09E, 0xC09F, 0xC0A2, 0xC0A3,
      0xC0AC, 0xC0AD, 0xC0AE, 0xC0AF};
  const uint8_t zeros[64] = {0};
  unsigned negotiable = 0;
  for (uint32_t suite = 0; suite <= 0xFFFF; suite++) {
    GTLS_Tls12Keys keys;
    if (gtls_tls12_traffic_keys(suite, zeros, zeros, zeros, &keys) !=
        GTLS_OK) {
      continue;
    }
    negotiable++;
    EXPECT_NE(std::find(std::begin(allowed), std::end(allowed), suite),
        std::end(allowed))
        << std::hex << suite;
  }
  EXPECT_GT(negotiable, 0u);
}

// Appendix A's suites cannot be named by a context at all, as a server's or as
// a client's: no handshake can select one.
TEST(TlsH2, AppendixASuitesCannotBeConfigured) {
  const uint16_t denied[] = {0x0001, 0x0002, 0x0004, 0x0005, 0x000A, 0x002F,
      0x0035, 0x003C, 0x003D, 0x009C, 0x009D, 0xC008, 0xC009, 0xC00A,
      0xC012, 0xC013, 0xC014, 0xC027, 0xC028};
  for (uint16_t suite : denied) {
    SCOPED_TRACE(suite);
    const GTLS_Tls12Suite one[1] = {static_cast<GTLS_Tls12Suite>(suite)};
    ServerTls server;
    server.config.tls12_suites = one;
    server.config.tls12_suite_count = 1;
    GTLS_Context * context = nullptr;
    EXPECT_NE(gtls_context_new(nullptr, &server.config, &context), GTLS_OK);
    gtls_context_free(context);
  }
}

// What a handshake of HTTP/2 over TLS 1.2 settles is a suite of the RFC's own
// choosing: offered alone, the one that RFC 9113 section 9.2.2 requires is
// the one selected, and h2 is served on it.
TEST(TlsH2, TheRequiredSuiteIsTheOneNegotiated) {
  TlsServer s;
  s.tls.config.versions = GTLS_VERSION_TLS12;
  s.config.protocols = GHSRV_PROTOCOL_HTTP1 | GHSRV_PROTOCOL_HTTP2;
  s.Start();
  tls_loopback::Client c;
  Offer offer;
  offer.name = "rsa.test";
  offer.alpn = {"h2"};
  offer.versions = GTLS_VERSION_TLS12;
  offer.suites = {static_cast<GTLS_Tls12Suite>(0xC02F)};
  ASSERT_TRUE(c.Connect(s.srv.port, offer))
      << "[check: h2-required-suite-negotiated]";
  EXPECT_EQ(gtls_conn_suite(c.conn), 0xC02Fu);
  EXPECT_EQ(c.Alpn(), "h2");
}

namespace {

// The HEADERS of a GET for @p name on @p port.
std::string H2Get(uint32_t stream, const std::string & name, uint16_t port,
    bool end = true) {
  return h2rig::Headers(stream,
      {{":method", "GET"}, {":scheme", "https"},
          {":authority", name + ":" + std::to_string(port)}, {":path", "/"}},
      end);
}

// The status on @p stream once one has arrived; empty if none does.
std::string H2Status(H2Tls & t, uint32_t stream) {
  if (!t.Until([&] { return !t.wire.Sections(stream).empty(); })) {
    return std::string();
  }
  return t.wire.Sections(stream)[0][0].second;
}

}  // namespace

// An open connection goes on answering for the names of the certificate it
// was shown, after a reload that takes the name away; a new one does not.
TEST(TlsH2, AReloadThatDropsANameLeavesOpenConnectionsTheirs) {
  ServerTls next;
  next.Only(2);
  TlsServer s;
  s.Start();
  H2Tls old;
  ASSERT_TRUE(old.Connect(s.srv.port, Offer{}));
  ASSERT_TRUE(old.c.Send(H2Get(1, "toy.test", s.srv.port)));
  EXPECT_EQ(H2Status(old, 1), "200");
  ASSERT_EQ(ghsrv_server_reload_tls(
                s.srv.server, s.srv.listener, &next.settings),
      GHSRV_OK);
  ASSERT_TRUE(old.c.Send(H2Get(3, "toy.test", s.srv.port)));
  EXPECT_EQ(H2Status(old, 3), "200");
  H2Tls fresh;
  Offer offer;
  offer.name = "other.test";
  ASSERT_TRUE(fresh.Connect(s.srv.port, offer));
  ASSERT_TRUE(fresh.c.Send(H2Get(1, "toy.test", s.srv.port)));
  EXPECT_EQ(H2Status(fresh, 1), "421") << "[check: h2-reload-name-dropped]";
}

// A resumed connection is held to the names of the certificate it was
// resumed under, one stream at a time.
TEST(TlsH2, AResumedSessionIsAnswered421ForANameItsCertificateLacks) {
  TlsServer s;
  s.Start();
  GTLS_TicketKey key{};
  std::memset(key.name, 1, sizeof key.name);
  std::memset(key.key, 2, sizeof key.key);
  const int64_t now = static_cast<int64_t>(std::time(nullptr));
  key.not_before = now - 10;
  key.not_after = now + 3600;
  ASSERT_EQ(ghsrv_server_rotate_ticket_key(
                s.srv.server, s.srv.listener, &key, now),
      GHSRV_OK);
  GTLS_Session * session = nullptr;
  {
    H2Tls t;
    ASSERT_TRUE(t.Connect(s.srv.port, Offer{}));
    ASSERT_TRUE(t.c.Send(H2Get(1, "toy.test", s.srv.port)));
    ASSERT_EQ(H2Status(t, 1), "200");
    ASSERT_GE(gtls_conn_session_count(t.c.conn), 1u);
    ASSERT_EQ(gtls_conn_session(t.c.conn, 0, &session), GTLS_OK);
  }
  Offer offer;
  offer.session = session;
  H2Tls t;
  ASSERT_TRUE(t.Connect(s.srv.port, offer));
  ASSERT_TRUE(gtls_conn_resumed(t.c.conn));
  ASSERT_TRUE(t.c.Send(H2Get(1, "other.test", s.srv.port) +
      H2Get(3, "toy.test", s.srv.port)));
  EXPECT_EQ(H2Status(t, 1), "421") << "[check: h2-resumed-name-checked]";
  EXPECT_EQ(H2Status(t, 3), "200");
  gtls_session_free(session);
}

// A PROXY header, then TLS, then HTTP/2: each request has the client the
// header names, and the connection's TLS.
TEST(TlsH2, BehindAProxyHeaderARequestHasItsClient) {
  TlsServer s;
  GNIO_AddressPrefix source{};
  ASSERT_EQ(gcu_socket_address_parse(&source.address, "127.0.0.0", 0),
      GCU_SOCKET_OK);
  source.bits = 8;
  s.config.net.proxy_protocol = true;
  s.config.net.proxy_sources = &source;
  s.config.net.proxy_source_count = 1;
  std::mutex lock;
  std::string address, version;
  bool tls = false;
  s.handle = [&](GHSRV_Request * r) {
    {
      std::lock_guard<std::mutex> g(lock);
      GHSRV_ClientInfo client{};
      char text[GCU_SOCKET_ADDRESS_STRING_MAX];
      if (ghsrv_request_client(r, &client) == GHSRV_OK && client.has_address &&
          gcu_socket_address_format(&client.address, text, sizeof text) ==
              GCU_SOCKET_OK) {
        address = text;
      }
      version = ghsrv_request_protocol(r);
      tls = ghsrv_request_tls(r) != nullptr;
    }
    TlsServer::Ok(r);
    ghsrv_request_release(r);
  };
  s.Start();
  H2Tls t;
  t.c.preamble = "PROXY TCP4 198.51.100.7 198.51.100.9 5555 443\r\n";
  Offer offer;
  offer.alpn = {"h2"};
  ASSERT_TRUE(t.c.Connect(s.srv.port, offer));
  ASSERT_EQ(t.c.Alpn(), "h2");
  ASSERT_TRUE(t.c.Send(h2rig::Preface() + h2rig::SettingsAck() +
      H2Get(1, "toy.test", 443)));
  EXPECT_EQ(H2Status(t, 1), "200");
  std::lock_guard<std::mutex> g(lock);
  EXPECT_EQ(address, "198.51.100.7:5555") << "[check: h2-proxy-peer]";
  EXPECT_EQ(version, "HTTP/2");
  EXPECT_TRUE(tls);
}

// The client's certificate is each request's, over HTTP/2 as over HTTP/1.1.
TEST(TlsH2, ARequestCarriesTheClientsCertificate) {
  TlsServer s;
  GNIO_TlsRef * trust = nullptr;
  ASSERT_EQ(gnio_tls_ref_create(nullptr, tls_files::pki().trust,
                [](void *, void *) {}, nullptr, &trust),
      GNIO_OK);
  s.tls.config.client_auth = GTLS_CLIENT_AUTH_REQUEST;
  s.tls.settings.trust = trust;
  std::atomic<int> auth{-1};
  s.handle = [&](GHSRV_Request * r) {
    const GHSRV_TlsInfo * info = ghsrv_request_tls(r);
    auth = info == nullptr ? -2 : static_cast<int>(info->client_auth);
    TlsServer::Ok(r);
    ghsrv_request_release(r);
  };
  s.Start();
  H2Tls t;
  Offer offer;
  offer.certificate = true;
  ASSERT_TRUE(t.Connect(s.srv.port, offer));
  ASSERT_TRUE(t.c.Send(H2Get(1, "toy.test", s.srv.port)));
  EXPECT_EQ(H2Status(t, 1), "200");
  EXPECT_EQ(auth.load(), static_cast<int>(GTLS_CLIENT_AUTH_AUTHENTICATED))
      << "[check: h2-client-cert]";
  (void)gnio_tls_ref_release(trust);
}

// The client resets a stream whose handler is answering from another thread:
// the answer is refused as canceled. Trailers sent on the reset stream then
// end the connection (RFC 9113 section 5.1).
TEST(TlsH2, AResponseAfterTheStreamWasResetIsCanceled) {
  TlsServer s;
  loopback::Inbox inbox;
  s.handle = [&](GHSRV_Request * r) {
    if (std::string(ghsrv_request_head(r)->method,
            ghsrv_request_head(r)->method_len) == "POST") {
      inbox.Put(r);
      return;
    }
    TlsServer::Ok(r);
    ghsrv_request_release(r);
  };
  s.Start();
  H2Tls t;
  ASSERT_TRUE(t.Connect(s.srv.port, Offer{}));
  const std::string authority = "toy.test:" + std::to_string(s.srv.port);
  ASSERT_TRUE(t.c.Send(h2rig::Headers(1,
      {{":method", "POST"}, {":scheme", "https"}, {":authority", authority},
          {":path", "/"}},
      false)));
  GHSRV_Request * r = inbox.Take();
  ASSERT_NE(r, nullptr);
  // The answer to a later stream says the reset before it has been read.
  ASSERT_TRUE(t.c.Send(h2rig::Rst(1, GHTTP_H2_CANCEL) +
      H2Get(3, "toy.test", s.srv.port)));
  ASSERT_EQ(H2Status(t, 3), "200");
  // From another thread the answer is carried to the connection's, and its
  // completion says what became of it.
  GHSRV_ResponseHead h{};
  h.status = 200;
  h.declares_length = 1;
  std::atomic<int> became{-1};
  GHSRV_Completion done{};
  done.fn = [](GHSRV_Request *, GHSRV_Result result, void * user) {
    static_cast<std::atomic<int> *>(user)->store(static_cast<int>(result));
  };
  done.user_data = &became;
  GHSRV_Result final = ghsrv_request_respond(r, &h, 1, &done);
  if (final == GHSRV_OK) {
    for (int i = 0; i < 5000 && became.load() < 0; i++) {
      std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
    final = static_cast<GHSRV_Result>(became.load());
  }
  EXPECT_EQ(final, GHSRV_ERR_CANCELLED) << "[check: h2-late-response-canceled]";
  ghsrv_request_release(r);
  EXPECT_TRUE(t.wire.Sections(1).empty());
  ASSERT_TRUE(t.c.Send(h2rig::Headers(1, {{"x-sum", "1"}})));
  ASSERT_TRUE(t.Until([&] { return t.wire.goaway() >= 0; }));
  EXPECT_EQ(t.wire.goaway(), GHTTP_H2_STREAM_CLOSED);
}

// A stop with a request in flight over HTTP/2: the request is answered, and
// the server is not destroyed while the application holds one.
TEST(TlsH2, AStopAnswersWhatIsInFlightAndDestroyCountsIt) {
  TlsServer s;
  loopback::Inbox inbox;
  s.handle = [&](GHSRV_Request * r) { inbox.Put(r); };
  s.Start();
  H2Tls t;
  ASSERT_TRUE(t.Connect(s.srv.port, Offer{}));
  ASSERT_TRUE(t.c.Send(H2Get(1, "toy.test", s.srv.port)));
  GHSRV_Request * r = inbox.Take();
  ASSERT_NE(r, nullptr);
  ASSERT_EQ(ghsrv_server_stop(s.srv.server, 10000), GHSRV_OK);
  ASSERT_TRUE(t.Until(
      [&] { return !t.wire.Of(GHTTP_H2_PING).empty(); }))
      << "[check: h2-tls-stop-told]";
  EXPECT_EQ(t.wire.goaway_last(), 0x7FFFFFFF);
  ASSERT_TRUE(t.c.Send(
      h2rig::Ping(t.wire.Of(GHTTP_H2_PING)[0].payload, true)));
  ASSERT_TRUE(t.Until([&] { return t.wire.goaway_last() == 1; }));
  TlsServer::Ok(r, "whole");
  ASSERT_TRUE(t.Until([&] { return !t.wire.Of(GHTTP_H2_DATA, 1).empty(); }));
  EXPECT_EQ(t.wire.Of(GHTTP_H2_DATA, 1)[0].payload, "whole");
  EXPECT_TRUE(t.c.ReadToEnd());
  s.srv.StopAndJoin();
  size_t outstanding = 0;
  EXPECT_EQ(counts::Destroy(s.srv.server, &outstanding),
      GHSRV_ERR_REFUSED);
  EXPECT_EQ(outstanding, 1u);
  ghsrv_request_release(r);
  EXPECT_EQ(counts::Destroy(s.srv.server, &outstanding), GHSRV_OK);
  s.srv.server = nullptr;
}
