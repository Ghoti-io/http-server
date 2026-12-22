/**
 * @file
 *
 * TLS for the loopback tests: a server's settings over the fixtures'
 * identities, and a client that is `tls` itself over a real socket, so that
 * what the server sends is read as a peer reads it, the close_notify and
 * its absence included.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#ifndef GHOTI_IO_GHSRV_TESTS_TLS_LOOPBACK_H
#define GHOTI_IO_GHSRV_TESTS_TLS_LOOPBACK_H

#include "loopback.h"
#include "tls_files.h"

#include <ghoti.io/tls/tls.h>

#include <chrono>
#include <cstring>
#include <ctime>
#include <functional>
#include <string>
#include <vector>

namespace tls_loopback {

// A server's settings: toy.test (and *.toy.test, the default), rsa.test and
// other.test. Change `config` before the listener is made.
struct ServerTls {
  GTLS_ContextConfig config;
  GNIO_TlsSettings settings;
  GTLS_Identity ids[3];
  const char * toy_names[2] = {"toy.test", "*.toy.test"};
  const char * rsa_names[1] = {"rsa.test"};
  const char * other_names[1] = {"other.test"};

  ServerTls() {
    tls_files::Pki & p = tls_files::pki();
    gtls_context_config_default(&config);
    std::memset(ids, 0, sizeof ids);
    ids[0] = {p.toy.chain, p.toy.lens, 1, p.toy.key, toy_names, 2};
    ids[1] = {p.rsa.chain, p.rsa.lens, 1, p.rsa.key, rsa_names, 1};
    ids[2] = {p.other.chain, p.other.lens, 1, p.other.key, other_names, 1};
    config.identities = ids;
    config.identity_count = 3;
    gnio_tls_settings_default(&settings);
    settings.config = &config;
  }
  // The identity at @p index alone, served to any name.
  void Only(size_t index) {
    ids[0] = ids[index];
    config.identity_count = 1;
  }
};

// How a client connects.
struct Offer {
  std::string name = "toy.test"; ///< Verified, and sent as server_name.
  std::vector<std::string> alpn;
  unsigned versions = GTLS_VERSION_TLS13 | GTLS_VERSION_TLS12;
  bool certificate = false;      ///< Present client.der when asked.
  const tls_files::Identity * identity = nullptr; ///< Present this one instead.
  bool post_handshake_auth = false; ///< Offer to answer a later request.
  const GTLS_Session * session = nullptr; ///< Offered to resume.
  std::vector<GTLS_Tls12Suite> suites; ///< TLS 1.2 suites offered; none: the default list.
};

// A TLS client over a loopback socket.
struct Client {
  loopback::Client sock;
  GTLS_ContextConfig config;
  GTLS_Context * context = nullptr;
  GTLS_Conn * conn = nullptr;
  std::vector<const char *> alpn;
  std::vector<GTLS_Tls12Suite> suites;
  std::string got;          ///< The plaintext received.
  size_t fed = 0;           ///< Of the socket's bytes.
  bool eof = false;         ///< The socket ended.
  GTLS_Result failure = GTLS_OK;
  std::string preamble;     ///< Sent in the clear before the handshake.

  Client() = default;
  Client(const Client &) = delete;
  Client & operator=(const Client &) = delete;
  ~Client() {
    gtls_conn_free(conn);
    gtls_context_free(context);
  }

  // Connects and runs the handshake; false when it did not complete.
  bool Connect(uint16_t port, const Offer & offer = Offer()) {
    tls_files::Pki & p = tls_files::pki();
    gtls_context_config_default(&config);
    config.role = GTLS_ROLE_CLIENT;
    config.versions = offer.versions;
    config.trust = p.trust;
    config.post_handshake_auth = offer.post_handshake_auth ? 1 : 0;
    suites = offer.suites;
    if (!suites.empty()) {
      config.tls12_suites = suites.data();
      config.tls12_suite_count = suites.size();
    }
    for (const std::string & a : offer.alpn) {
      alpn.push_back(a.c_str());
    }
    if (!alpn.empty()) {
      config.alpn = alpn.data();
      config.alpn_count = alpn.size();
    }
    if (offer.identity != nullptr) {
      config.chain = offer.identity->chain;
      config.chain_lens = offer.identity->lens;
      config.chain_count = 1;
      config.key = offer.identity->key;
    } else if (offer.certificate) {
      config.chain = p.client.chain;
      config.chain_lens = p.client.lens;
      config.chain_count = 1;
      config.key = p.client.key;
    }
    if (gtls_context_new(nullptr, &config, &context) != GTLS_OK ||
        gtls_conn_new(context, offer.name.data(), offer.name.size(), &conn)
            != GTLS_OK ||
        (offer.session != nullptr &&
            gtls_conn_set_session(conn, offer.session,
                static_cast<int64_t>(std::time(nullptr))) != GTLS_OK) ||
        gtls_conn_start(conn) != GTLS_OK) {
      ADD_FAILURE() << "the TLS client could not start";
      return false;
    }
    // A connection the server resets before this returns is a failed
    // connect too.
    if (!sock.Connect(port) || !sock.Send(preamble)) {
      eof = true;
      return false;
    }
    return Until([this] { return gtls_conn_is_connected(conn) != 0; }) &&
        gtls_conn_is_connected(conn) != 0;
  }

  std::string Alpn() const {
    const unsigned char * a = nullptr;
    size_t n = 0;
    if (gtls_conn_alpn(conn, &a, &n) != GTLS_OK || a == nullptr) {
      return "";
    }
    return std::string(reinterpret_cast<const char *>(a), n);
  }

  // Sends what TLS has queued.
  void Flush() {
    const unsigned char * out = nullptr;
    size_t len = 0;
    if (gtls_conn_stream_output(conn, &out, &len) == GTLS_OK && len > 0) {
      (void)sock.Send(
          std::string(reinterpret_cast<const char *>(out), len));
      (void)gtls_conn_stream_consume(conn, len);
    }
  }

  // Takes what the socket has delivered into TLS, and the plaintext out.
  void Take() {
    while (failure == GTLS_OK && fed < sock.got.size()) {
      size_t used = 0;
      GTLS_Result r = gtls_conn_stream_feed(conn, sock.got.data() + fed,
          sock.got.size() - fed, static_cast<int64_t>(std::time(nullptr)),
          &used);
      fed += used;
      Drain();
      if (r != GTLS_OK && r != GTLS_ERR_CLOSED) {
        failure = r;
      }
      if (used == 0) {
        break;
      }
    }
    Drain();
  }
  void Drain() {
    for (;;) {
      char buf[16384];
      size_t n = 0;
      if (gtls_conn_read(conn, buf, sizeof buf, &n) != GTLS_OK || n == 0) {
        return;
      }
      got.append(buf, n);
    }
  }

  // Exchanges bytes until @p done, the socket ends, TLS fails or @p ms
  // passes; whether @p done held.
  bool Until(const std::function<bool()> & done, int ms = 10000 * loopback::Slower()) {
    auto end = std::chrono::steady_clock::now() + std::chrono::milliseconds(ms);
    for (;;) {
      Take();
      Flush();
      if (done()) {
        return true;
      }
      auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
          end - std::chrono::steady_clock::now())
                      .count();
      if (eof || failure != GTLS_OK || left <= 0) {
        return false;
      }
      loopback::End e = sock.ReadSome(static_cast<int>(left));
      if (e == loopback::End::kClosed || e == loopback::End::kReset) {
        eof = true;
        Take();
        return done();
      }
    }
  }

  bool Send(const std::string & text) {
    size_t at = 0;
    while (at < text.size()) {
      size_t n = 0;
      if (gtls_conn_write(conn, text.data() + at, text.size() - at, &n)
          != GTLS_OK) {
        return false;
      }
      at += n;
      Flush();
    }
    return true;
  }

  bool ReadUntil(const std::string & part) {
    return Until([&] { return got.find(part) != std::string::npos; });
  }
  bool ReadResponses(size_t n) {
    return Until([&] { return loopback::HasResponses(got, n); });
  }
  // Reads until the server ends the stream.
  bool ReadToEnd(int ms = 10000) {
    (void)Until([this] { return eof; }, ms);
    return eof;
  }
  // Whether the stream that has ended was closed with a close_notify.
  bool ClosedCleanly() {
    return eof && gtls_conn_stream_eof(conn) != GTLS_ERR_TRUNCATED;
  }
};

} // namespace tls_loopback

#endif // GHOTI_IO_GHSRV_TESTS_TLS_LOOPBACK_H
