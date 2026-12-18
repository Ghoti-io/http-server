/**
 * @file
 *
 * Post-handshake authentication over TLS, end to end: a route asks the
 * client for a certificate, the client answers, and what the asking request
 * and the requests behind it read is the identity the answer made. The
 * session's side is in test_pha_session.cpp and HTTP/2's in test_pha_h2.cpp.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "tls_loopback.h"

#include <atomic>
#include <chrono>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace {

using tls_loopback::Offer;
using tls_loopback::ServerTls;

// What a request read of its connection.
struct Seen {
  std::string target;
  GTLS_ClientAuthStatus auth = GTLS_CLIENT_AUTH_NOT_REQUESTED;
  size_t chain = 0;
  int post_handshake = 0;
  bool after_answer = false; // read once the question had been answered
};

struct TrustRef {
  GNIO_TlsRef * ref = nullptr;
  ~TrustRef() {
    if (ref != nullptr) {
      (void)gnio_tls_ref_release(ref);
    }
  }
};

struct PhaServer {
  // Declared before the server, which borrows them until it is destroyed.
  ServerTls tls;
  GHSRV_ListenerConfig config;
  TrustRef trust;
  std::mutex mu;
  std::vector<Seen> seen;
  GTLS_ClientAuthMode mode = GTLS_CLIENT_AUTH_REQUIRE;
  std::atomic<int> asked{-1};  // what the call returned
  std::atomic<int> done{-99};  // what its completion reported
  std::atomic<int> done_calls{0};
  loopback::Server srv;

  PhaServer() {
    ghsrv_listener_config_default(&config);
    config.tls = &tls.settings;
    tls.config.post_handshake_auth = 1;
    tls_files::Pki & p = tls_files::pki();
    EXPECT_EQ(gnio_tls_ref_create(nullptr, p.trust, [](void *, void *) {},
                  nullptr, &trust.ref),
        GNIO_OK);
    tls.settings.trust = trust.ref;
    srv.on_request = [this](GHSRV_Request * r) {
      const GHSRV_RequestHead * h = ghsrv_request_head(r);
      const std::string target(h->target, h->target_len);
      Record(r, target, false);
      if (target == "/pha") {
        GHSRV_Completion c{};
        c.fn = &PhaServer::Answered;
        c.user_data = this;
        asked = ghsrv_request_request_client_auth(r, mode, &c);
        if (asked == GHSRV_OK) {
          return; // the completion answers
        }
      }
      Answer(r);
    };
  }

  static void Answered(GHSRV_Request * r, GHSRV_Result result, void * user) {
    PhaServer * self = static_cast<PhaServer *>(user);
    self->done = result;
    self->done_calls++;
    self->Record(r, "/pha", true);
    self->Answer(r);
  }

  void Record(GHSRV_Request * r, const std::string & target, bool after) {
    const GHSRV_TlsInfo * t = ghsrv_request_tls(r);
    Seen s;
    s.target = target;
    s.after_answer = after;
    if (t != nullptr) {
      s.auth = t->client_auth;
      s.chain = t->client_chain.count;
      s.post_handshake = t->client_chain.post_handshake;
    }
    std::lock_guard<std::mutex> g(mu);
    seen.push_back(s);
  }

  static void Answer(GHSRV_Request * r) {
    GHSRV_ResponseHead h{};
    h.status = 200;
    h.declares_length = 1;
    h.content_length = 2;
    if (ghsrv_request_respond(r, &h, 0, nullptr) == GHSRV_OK) {
      (void)ghsrv_request_write(r, "ok", 2, 1, nullptr);
    }
    ghsrv_request_release(r);
  }

  // The completion runs on the connection's thread, which may be a moment
  // behind the client's view.
  void WaitDone() {
    for (int i = 0; i < 500 && done_calls.load() == 0; i++) {
      std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
  }

  Seen Find(const std::string & target, bool after) {
    std::lock_guard<std::mutex> g(mu);
    for (const Seen & s : seen) {
      if (s.target == target && s.after_answer == after) {
        return s;
      }
    }
    ADD_FAILURE() << "no " << target << (after ? " (after)" : "");
    return Seen();
  }

  std::string Get(const std::string & path) const {
    return "GET " + path + " HTTP/1.1\r\nHost: toy.test:" +
        std::to_string(srv.port) + "\r\n\r\n";
  }
};

Offer WithCertificate() {
  Offer o;
  o.certificate = true;
  o.post_handshake_auth = true;
  o.versions = GTLS_VERSION_TLS13;
  return o;
}

TEST(Pha, AnAnswerAuthenticatesTheClientAndTheAskingRequestReadsIt) {
  PhaServer s;
  s.srv.Start(&s.config);
  tls_loopback::Client c;
  ASSERT_TRUE(c.Connect(s.srv.port, WithCertificate()));
  ASSERT_TRUE(c.Send(s.Get("/pha")));
  ASSERT_TRUE(c.ReadResponses(1));
  EXPECT_EQ(s.asked.load(), GHSRV_OK);
  EXPECT_EQ(s.done.load(), GHSRV_OK);
  // Before the question the request saw no client; from the answer on it
  // reads the identity the answer made.
  const Seen before = s.Find("/pha", false);
  EXPECT_EQ(before.auth, GTLS_CLIENT_AUTH_NOT_REQUESTED);
  const Seen after = s.Find("/pha", true);
  EXPECT_EQ(after.auth, GTLS_CLIENT_AUTH_AUTHENTICATED)
      << "[check: pha-record-stale]";
  EXPECT_EQ(after.chain, 1u);
  EXPECT_EQ(after.post_handshake, 1);
}

TEST(Pha, ARequestPipelinedBehindIsJudgedUnderTheNewIdentity) {
  PhaServer s;
  s.srv.Start(&s.config);
  tls_loopback::Client c;
  ASSERT_TRUE(c.Connect(s.srv.port, WithCertificate()));
  // Both in one write: the second is in the server's hands before the
  // answer to the first's question has been read.
  ASSERT_TRUE(c.Send(s.Get("/pha") + s.Get("/behind")));
  ASSERT_TRUE(c.ReadResponses(2));
  const Seen behind = s.Find("/behind", false);
  EXPECT_EQ(behind.auth, GTLS_CLIENT_AUTH_AUTHENTICATED)
      << "[check: pha-pipelined-old-identity]";
  EXPECT_EQ(behind.post_handshake, 1);
}

TEST(Pha, ARequiredAnswerWithNoCertificateRefusesTheConnection) {
  PhaServer s;
  s.mode = GTLS_CLIENT_AUTH_REQUIRE;
  s.srv.Start(&s.config);
  Offer o;
  o.post_handshake_auth = true; // offered, and no certificate to answer with
  o.versions = GTLS_VERSION_TLS13;
  tls_loopback::Client c;
  ASSERT_TRUE(c.Connect(s.srv.port, o));
  ASSERT_TRUE(c.Send(s.Get("/pha")));
  EXPECT_FALSE(c.ReadResponses(1));
  s.WaitDone();
  EXPECT_EQ(s.done.load(), GHSRV_ERR_CANCELLED)
      << "[check: pha-require-accepts-empty]";
}

TEST(Pha, ARequestedAnswerWithNoCertificateIsDeclinedAndServed) {
  PhaServer s;
  s.mode = GTLS_CLIENT_AUTH_REQUEST;
  s.srv.Start(&s.config);
  Offer o;
  o.post_handshake_auth = true;
  o.versions = GTLS_VERSION_TLS13;
  tls_loopback::Client c;
  ASSERT_TRUE(c.Connect(s.srv.port, o));
  ASSERT_TRUE(c.Send(s.Get("/pha")));
  ASSERT_TRUE(c.ReadResponses(1));
  EXPECT_EQ(s.done.load(), GHSRV_OK);
  EXPECT_EQ(s.Find("/pha", true).auth, GTLS_CLIENT_AUTH_DECLINED);
}

TEST(Pha, AClientThatDidNotOfferItCannotBeAsked) {
  PhaServer s;
  s.srv.Start(&s.config);
  Offer o = WithCertificate();
  o.post_handshake_auth = false;
  tls_loopback::Client c;
  ASSERT_TRUE(c.Connect(s.srv.port, o));
  ASSERT_TRUE(c.Send(s.Get("/pha")));
  ASSERT_TRUE(c.ReadResponses(1));
  EXPECT_EQ(s.asked.load(), GHSRV_ERR_UNSUPPORTED)
      << "[check: pha-unsupported-mapped]";
}

// The test server's default is TLS 1.3 only (a TLS 1.2 client got the
// protocol_version alert, 70), so the listener is given both here.
TEST(Pha, ATls12ConnectionCannotBeAsked) {
  PhaServer s;
  s.tls.config.versions = GTLS_VERSION_TLS13 | GTLS_VERSION_TLS12;
  s.srv.Start(&s.config);
  Offer o;
  o.versions = GTLS_VERSION_TLS12;
  tls_loopback::Client c;
  const bool ok = c.Connect(s.srv.port, o);
  ASSERT_TRUE(ok) << "failure=" << c.failure << " eof=" << c.eof;
  ASSERT_TRUE(c.Send(s.Get("/pha")));
  ASSERT_TRUE(c.ReadResponses(1));
  EXPECT_EQ(s.asked.load(), GHSRV_ERR_UNSUPPORTED);
}

TEST(Pha, AnAuthenticatedClientIsNotAskedAgain) {
  PhaServer s;
  s.srv.Start(&s.config);
  tls_loopback::Client c;
  ASSERT_TRUE(c.Connect(s.srv.port, WithCertificate()));
  ASSERT_TRUE(c.Send(s.Get("/pha")));
  ASSERT_TRUE(c.ReadResponses(1));
  ASSERT_EQ(s.asked.load(), GHSRV_OK);
  ASSERT_TRUE(c.Send(s.Get("/pha")));
  ASSERT_TRUE(c.ReadResponses(2));
  EXPECT_EQ(s.asked.load(), GHSRV_ERR_INVALID) << "[check: pha-asks-the-authenticated]";
}

TEST(Pha, AnAnswerThatNeverComesClosesTheConnectionWithACloseNotify) {
  PhaServer s;
  s.srv.config.timeouts.pha_answer_ms = 300;
  s.srv.Start(&s.config);
  tls_loopback::Client c;
  ASSERT_TRUE(c.Connect(s.srv.port, WithCertificate()));
  ASSERT_TRUE(c.Send(s.Get("/pha")));
  // The client reads the server's close without answering the question: its
  // TLS is not run until the socket has ended, so the question stands.
  const auto end = std::chrono::steady_clock::now() + std::chrono::seconds(10);
  while (!c.eof && std::chrono::steady_clock::now() < end) {
    const loopback::End e = c.sock.ReadSome(200);
    if (e == loopback::End::kClosed || e == loopback::End::kReset) {
      c.eof = true;
    }
  }
  ASSERT_TRUE(c.eof);
  c.Take();
  EXPECT_TRUE(c.ClosedCleanly()) << "[check: pha-closed-no-close-notify]";
  s.WaitDone();
  EXPECT_EQ(s.done.load(), GHSRV_ERR_CANCELLED);
}

// A reload changes what connections that start afterwards use; one open, with
// a question on it, keeps the settings it started under and its answer is
// taken as if nothing had happened.
TEST(Pha, AReloadWithAnAnswerPendingLeavesTheOpenConnectionAlone) {
  PhaServer s;
  s.srv.Start(&s.config);
  tls_loopback::Client c;
  ASSERT_TRUE(c.Connect(s.srv.port, WithCertificate()));
  ASSERT_TRUE(c.Send(s.Get("/pha")));
  for (int i = 0; i < 500 && s.asked.load() < 0; i++) {
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }
  ASSERT_EQ(s.asked.load(), GHSRV_OK);
  // Settings that do not offer it, and the same names.
  ServerTls plain;
  ASSERT_EQ(ghsrv_server_reload_tls(
                s.srv.server, s.srv.listener, &plain.settings),
      GHSRV_OK);
  // The open connection's client answers now, and the request is served
  // under the identity the answer made.
  ASSERT_TRUE(c.ReadResponses(1));
  s.WaitDone();
  EXPECT_EQ(s.done.load(), GHSRV_OK);
  EXPECT_EQ(s.Find("/pha", true).auth, GTLS_CLIENT_AUTH_AUTHENTICATED);
  // A connection that starts now is under the new settings, which do not
  // offer it.
  s.asked = -1;
  tls_loopback::Client d;
  ASSERT_TRUE(d.Connect(s.srv.port, WithCertificate()));
  ASSERT_TRUE(d.Send(s.Get("/pha")));
  ASSERT_TRUE(d.ReadResponses(1));
  EXPECT_NE(s.asked.load(), GHSRV_OK) << "[check: pha-reload-not-swapped]";
}

TEST(Pha, AStopWithAnAnswerPendingEndsTheConnectionAndCancelsTheCall) {
  PhaServer s;
  s.srv.Start(&s.config);
  tls_loopback::Client c;
  ASSERT_TRUE(c.Connect(s.srv.port, WithCertificate()));
  ASSERT_TRUE(c.Send(s.Get("/pha")));
  // The question is asked and not answered: the client does not read.
  for (int i = 0; i < 200 && s.asked.load() < 0; i++) {
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }
  ASSERT_EQ(s.asked.load(), GHSRV_OK);
  s.srv.StopAndJoin(500);
  s.WaitDone();
  EXPECT_EQ(s.done_calls.load(), 1);
  EXPECT_EQ(s.done.load(), GHSRV_ERR_CANCELLED);
}

} // namespace

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
