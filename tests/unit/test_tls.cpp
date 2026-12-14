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
#include "counting_allocator.h"

#include "../../src/server/listener.h"

#include <ghoti.io/net/budget.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdlib>
#include <mutex>
#include <thread>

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
  // Listens through the entry that takes HTTP/2 too.
  void StartUnbuilt() {
    ASSERT_EQ(ghsrv_server_create(&srv.config, &srv.server), GHSRV_OK);
    ASSERT_EQ(ghsrv_server_run_threads(srv.server, 1), GHSRV_OK);
    GCU_Socket_Address a;
    ASSERT_EQ(gcu_socket_address_loopback(&a, GCU_SOCKET_IPV4, 0),
        GCU_SOCKET_OK);
    ASSERT_EQ(ghsrv_server_listen_unbuilt(
                  srv.server, &a, &config, &srv.listener),
        GHSRV_OK);
    GCU_Socket_Address bound;
    ASSERT_EQ(gnio_listener_address(srv.listener, &bound), GNIO_OK);
    srv.port = bound.port;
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
  s.StartUnbuilt();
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
  s.StartUnbuilt();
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
  s.StartUnbuilt();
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
      GHSRV_ERR_UNSUPPORTED)
      << "[check: reload-checked]";
  const char * alpn[1] = {"http/1.1"};
  listed.settings.alpn = alpn;
  listed.settings.alpn_count = 1;
  EXPECT_EQ(ghsrv_server_reload_tls(
                s.srv.server, s.srv.listener, &listed.settings),
      GHSRV_ERR_INVALID);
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
  for (int i = 0; i < 20; i++) {
    tls_loopback::Client c;
    Offer offer;
    offer.name = i % 2 == 0 ? "toy.test" : "other.test";
    (void)c.Connect(s.srv.port, offer);
  }
  one.join();
  two.join();
  three.join();
  EXPECT_EQ(failed.load(), 0);
}

// An allocator that holds one thread inside its next allocation.
struct Holding {
  GHSRV_Allocator allocator{};
  std::mutex lock;
  std::condition_variable changed;
  std::thread::id target;
  bool holding = false;
  bool released = false;

  Holding() {
    allocator.malloc_fn = [](void * u, size_t n) -> void * {
      static_cast<Holding *>(u)->Hold();
      return std::malloc(n);
    };
    allocator.calloc_fn = [](void * u, size_t n, size_t size) -> void * {
      static_cast<Holding *>(u)->Hold();
      return std::calloc(n, size);
    };
    allocator.realloc_fn = [](void *, void * p, size_t n) -> void * {
      return std::realloc(p, n);
    };
    allocator.free_fn = [](void *, void * p) { std::free(p); };
    allocator.ctx = this;
  }
  void Hold() {
    std::unique_lock<std::mutex> g(lock);
    if (std::this_thread::get_id() != target) {
      return;
    }
    holding = true;
    changed.notify_all();
    changed.wait(g, [this] { return released; });
  }
  void Aim() {
    std::lock_guard<std::mutex> g(lock);
    target = std::this_thread::get_id();
  }
  bool WaitUntilHeld() {
    std::unique_lock<std::mutex> g(lock);
    return changed.wait_for(
        g, std::chrono::seconds(10), [this] { return holding; });
  }
  void Release() {
    std::lock_guard<std::mutex> g(lock);
    released = true;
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
  const GHSRV_Result destroyed = ghsrv_server_destroy(server, &outstanding);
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

#ifndef _WIN32
// A listener `net` has closed gives its TLS memory back at the next listen,
// once its connections have ended.
TEST(TlsDestroy, AClosedListenersTlsIsReleased) {
  TlsServer s;
  s.Start();
  GNIO_Budget * budget = gnio_server_budget(ghsrv_server_net(s.srv.server));
  const int fd = socket(AF_INET, SOCK_STREAM, 0);
  ASSERT_GE(fd, 0);
  struct sockaddr_in at{};
  at.sin_family = AF_INET;
  at.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  ASSERT_EQ(bind(fd, reinterpret_cast<struct sockaddr *>(&at), sizeof at), 0);
  ASSERT_EQ(listen(fd, 8), 0);
  socklen_t len = sizeof at;
  ASSERT_EQ(
      getsockname(fd, reinterpret_cast<struct sockaddr *>(&at), &len), 0);
  const int keep = dup(fd);
  ASSERT_GE(keep, 0);
  const size_t before = gnio_budget_in_use(budget);
  GNIO_Listener * doomed = nullptr;
  ASSERT_EQ(ghsrv_server_adopt_listener(s.srv.server,
                static_cast<GCU_Socket_Native>(fd), GCU_SOCKET_IPV4, &s.config,
                &doomed),
      GHSRV_OK);
  const size_t with = gnio_budget_in_use(budget);
  EXPECT_GT(with, before);
  tls_loopback::Client held;
  ASSERT_TRUE(held.Connect(ntohs(at.sin_port)));
  // An accept on a socket shut down fails, and `net` closes the listener.
  ASSERT_EQ(shutdown(keep, SHUT_RDWR), 0);
  close(keep);
  std::this_thread::sleep_for(std::chrono::milliseconds(100));

  GCU_Socket_Address any;
  ASSERT_EQ(
      gcu_socket_address_loopback(&any, GCU_SOCKET_IPV4, 0), GCU_SOCKET_OK);
  static ServerTls next;
  // Its connection is open, so the next listen keeps it.
  ASSERT_EQ(ghsrv_server_listen(s.srv.server, &any, nullptr, nullptr),
      GHSRV_OK);
  EXPECT_EQ(
      ghsrv_server_reload_tls(s.srv.server, doomed, &next.settings), GHSRV_OK)
      << "[check: kept-while-held]";
  ASSERT_TRUE(held.Send("GET / HTTP/1.1\r\nHost: toy.test:" +
      std::to_string(ntohs(at.sin_port)) + "\r\n\r\n"));
  ASSERT_TRUE(held.ReadResponses(1));
  EXPECT_EQ(Status(held.got), "HTTP/1.1 200 OK");
  held.sock.Close();
  ASSERT_TRUE(s.Idle());
  GHSRV_Result known = GHSRV_OK;
  for (int i = 0; i < 500 && known == GHSRV_OK; i++) {
    ASSERT_EQ(ghsrv_server_listen(s.srv.server, &any, nullptr, nullptr),
        GHSRV_OK);
    known =
        ghsrv_server_reload_tls(s.srv.server, doomed, &next.settings);
    std::this_thread::sleep_for(std::chrono::milliseconds(2));
  }
  EXPECT_EQ(known, GHSRV_ERR_INVALID) << "[check: closed-tls-released]";
}
#endif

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
    EXPECT_EQ(ghsrv_server_destroy(s.srv.server, &outstanding),
        GHSRV_ERR_REFUSED);
    EXPECT_EQ(outstanding, 1u) << "[check: destroy-counts-the-request]";
    ghsrv_request_release(r);
    server = s.srv.server;
    outstanding = 99;
    EXPECT_EQ(ghsrv_server_destroy(server, &outstanding), GHSRV_OK)
        << "[check: destroy-with-tls] " << outstanding;
    s.srv.server = nullptr;
  }
}

} // namespace

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
