/**
 * @file
 *
 * For the WebSocket tests over real sockets: a server whose WebSocket
 * application is a callback echo on the connection's own thread, a client
 * for HTTP/1.1 that writes frames by hand, and a client for HTTP/2 (clear
 * text with prior knowledge, or TLS with ALPN) that opens Extended CONNECT
 * tunnels and reads what the server writes as frames.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#ifndef GHSRV_TESTS_WS_SOCK_H
#define GHSRV_TESTS_WS_SOCK_H

#include <gtest/gtest.h>

#include "../src/request/request_internal.h"
#include "h2_rig.h"
#include "loopback.h"
#include "tls_loopback.h"
#include "ws_rig.h"

#include <atomic>
#include <cstdlib>
#include <cstring>
#include <condition_variable>
#include <functional>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace wssock {

using loopback::Client;

inline const char kKey[] = "dGhlIHNhbXBsZSBub25jZQ==";

/** An HTTP/1.1 WebSocket handshake. */
inline std::string Handshake(const std::string & extra = "",
    const std::string & host = "example.com", const std::string & path = "/chat") {
  return "GET " + path + " HTTP/1.1\r\nHost: " + host +
      "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
      "Sec-WebSocket-Key: " + kKey +
      "\r\nSec-WebSocket-Version: 13\r\n" + extra + "\r\n";
}

inline bool HeadIn(const std::string & s) {
  return s.find("\r\n\r\n") != std::string::npos;
}

inline std::string StatusLine(const std::string & s) {
  return s.substr(0, s.find("\r\n"));
}

/** Waits (10 s at most) until @p done holds. */
inline bool WaitFor(const std::function<bool()> & done, int ms = 10000) {
  auto end = std::chrono::steady_clock::now() +
      std::chrono::milliseconds(ms * loopback::Slower());
  while (!done()) {
    if (std::chrono::steady_clock::now() >= end) {
      return false;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(2));
  }
  return true;
}

/** What the application saw happen, from the connection's thread. */
/** The complete frames in @p bytes (a server writes none masked); a frame cut
 *  short at the end is left out, where wsrig::frames_of() reports it. */
inline std::vector<wsrig::Frame> Complete(const std::string & bytes) {
  std::vector<wsrig::Frame> out;
  size_t i = 0;
  while (i + 2 <= bytes.size()) {
    const uint8_t b0 = static_cast<uint8_t>(bytes[i]);
    uint64_t n = static_cast<uint8_t>(bytes[i + 1]) & 0x7f;
    size_t at = i + 2;
    if (n == 126) {
      if (at + 2 > bytes.size()) {
        break;
      }
      n = (static_cast<uint8_t>(bytes[at]) << 8) | static_cast<uint8_t>(bytes[at + 1]);
      at += 2;
    } else if (n == 127) {
      if (at + 8 > bytes.size()) {
        break;
      }
      n = 0;
      for (int k = 0; k < 8; k++) {
        n = (n << 8) | static_cast<uint8_t>(bytes[at + k]);
      }
      at += 8;
    }
    if (at + n > bytes.size()) {
      break;
    }
    out.push_back({b0 & 15, (b0 & 0x80) != 0, (b0 >> 4) & 7, bytes.substr(at, n)});
    i = at + n;
  }
  return out;
}

/** The window a client holds to send into a stream and the connection. */
struct Credit {
  size_t stream;
  size_t conn = 65535;
  explicit Credit(size_t initial_stream = 65535) : stream(initial_stream) {}
  size_t seen_stream = 0;
  size_t seen_conn = 0;
  size_t Avail() const { return stream < conn ? stream : conn; }
  void Spent(size_t n) {
    stream -= n;
    conn -= n;
  }
  // Adds what the server has granted since the last call.
  template <typename H>
  void Take(const H & h, uint32_t id) {
    auto s = h.wire.Of(GHTTP_H2_WINDOW_UPDATE, id);
    while (seen_stream < s.size()) {
      stream += h2rig::Read32(s[seen_stream++].payload, 0);
    }
    auto c = h.wire.Of(GHTTP_H2_WINDOW_UPDATE, 0);
    while (seen_conn < c.size()) {
      conn += h2rig::Read32(c[seen_conn++].payload, 0);
    }
  }
};

struct Seen {
  std::mutex lock;
  std::condition_variable cv;
  std::vector<int> closes;         // the code of each CLOSE delivered
  std::vector<std::string> messages;
  std::vector<std::string> accepts; // "h<major> <scheme> <authority> <target>"
  std::vector<std::string> clients; // the client's address as the request says
  int accepted = 0;
  int refused = 0;                  // accepts that were refused
  int reading = 0;                  // reads the application has made
  int upgrades = 0;                 // times the hook was run
  int origin_asked = 0;             // times the Origin hook was run
  std::vector<std::string> origins; // what it was asked about

  // Behaviors, set before the server starts.
  bool hold = false;                // accept, then never read (the request is kept)
  bool echo = true;                 // send each message back
  bool deflate = true;              // offer permessage-deflate
  bool streaming = false;
  std::string greeting;             // a text message sent as the WebSocket opens
  size_t push_messages = 0;         // binary messages queued as it opens,
  size_t push_size = 65536;         // each this large
  int close_at_accept = 0;          // a code to close with as it opens
  std::function<void()> before_accept; // run in the hook, before accept
  std::function<bool(const std::string &)> origin_decides; // the Origin hook's answer

  std::vector<GHSRV_Request *> held;

  bool WaitReading(int n, int ms = 10000) {
    std::unique_lock<std::mutex> g(lock);
    return cv.wait_for(g, std::chrono::milliseconds(ms),
        [&] { return reading >= n; });
  }
  bool WaitCloses(size_t n, int ms = 10000) {
    std::unique_lock<std::mutex> g(lock);
    return cv.wait_for(g, std::chrono::milliseconds(ms),
        [&] { return closes.size() >= n; });
  }
  bool WaitAccepted(int n, int ms = 10000) {
    std::unique_lock<std::mutex> g(lock);
    return cv.wait_for(g, std::chrono::milliseconds(ms),
        [&] { return accepted >= n; });
  }
  bool WaitMessages(size_t n, int ms = 10000) {
    std::unique_lock<std::mutex> g(lock);
    return cv.wait_for(g, std::chrono::milliseconds(ms),
        [&] { return messages.size() >= n; });
  }
  // The refusal is counted after the answer is written, so a test that has
  // read the answer waits for the count.
  bool WaitRefused(int n, int ms = 10000) {
    std::unique_lock<std::mutex> g(lock);
    return cv.wait_for(g, std::chrono::milliseconds(ms),
        [&] { return refused >= n; });
  }
  size_t Held() {
    std::lock_guard<std::mutex> g(lock);
    return held.size();
  }
  void ReleaseHeld();
  // Starts the read loop on every WebSocket that was held.
  void Resume();
};

struct Echo {
  Seen * seen;
};

inline void ReadNext(GHSRV_Request * r, Echo * e);

inline void OnRead(GHSRV_Request * r, GHSRV_Result res, const GHSRV_WsEvent * ev,
    void * u) {
  Echo * e = static_cast<Echo *>(u);
  if (res != GHSRV_OK || ev == nullptr) {
    ghsrv_request_release(r);
    delete e;
    return;
  }
  if (ev->type == GHSRV_WS_EV_MESSAGE) {
    std::string m(reinterpret_cast<const char *>(ev->data), ev->len);
    {
      std::lock_guard<std::mutex> g(e->seen->lock);
      if (!ev->more || e->seen->streaming) {
        e->seen->messages.push_back(m);
      }
    }
    e->seen->cv.notify_all();
    if (e->seen->echo) {
      (void)ghsrv_ws_send(r, ev->binary, ev->data, ev->len, !ev->more,
          nullptr);
    }
    ReadNext(r, e);
    return;
  }
  if (ev->type == GHSRV_WS_EV_CLOSE) {
    {
      std::lock_guard<std::mutex> g(e->seen->lock);
      e->seen->closes.push_back(ev->code);
    }
    e->seen->cv.notify_all();
    ghsrv_request_release(r);
    delete e;
    return;
  }
  ReadNext(r, e);
}

inline void ReadNext(GHSRV_Request * r, Echo * e) {
  Seen * seen = e->seen;
  if (ghsrv_ws_read(r, OnRead, e, nullptr) != GHSRV_OK) {
    ghsrv_request_release(r);
    delete e;
    return;
  }
  {
    std::lock_guard<std::mutex> g(seen->lock);
    seen->reading++;
  }
  seen->cv.notify_all();
}

inline void Seen::ReleaseHeld() {
  std::vector<GHSRV_Request *> take;
  {
    std::lock_guard<std::mutex> g(lock);
    take.swap(held);
  }
  for (GHSRV_Request * r : take) {
    ghsrv_request_release(r);
  }
}

inline void Seen::Resume() {
  std::vector<GHSRV_Request *> take;
  {
    std::lock_guard<std::mutex> g(lock);
    take.swap(held);
  }
  for (GHSRV_Request * r : take) {
    ReadNext(r, new Echo{this});
  }
}

inline std::string Printable(const GCU_Socket_Address & a) {
  char text[GCU_SOCKET_ADDRESS_STRING_MAX];
  if (gcu_socket_address_format(&a, text, sizeof text) != GCU_SOCKET_OK) {
    return "?";
  }
  return text;
}

inline void OnAccepted(GHSRV_Request * rq, GHSRV_Result result, unsigned,
    void * eu) {
  Echo * echo = static_cast<Echo *>(eu);
  Seen * seen = echo->seen;
  if (result != GHSRV_OK) {
    {
      std::lock_guard<std::mutex> g(seen->lock);
      seen->refused++;
    }
    seen->cv.notify_all();
    ghsrv_request_release(rq);
    delete echo;
    return;
  }
  const GHSRV_RequestHead * head = ghsrv_request_head(rq);
  const std::string target(head->target, head->target_len);
  int close_code = seen->close_at_accept;
  bool hold = seen->hold;
  if (target.rfind("/close/", 0) == 0) {
    close_code = std::atoi(target.c_str() + 7);
  }
  if (target == "/hold") {
    hold = true;
  }
  unsigned major = 0;
  (void)ghsrv_request_version(rq, &major, nullptr);
  GHSRV_ClientInfo info;
  std::memset(&info, 0, sizeof info);
  std::string client;
  if (ghsrv_request_client(rq, &info) == GHSRV_OK && info.has_address) {
    client = Printable(info.address);
  }
  {
    std::lock_guard<std::mutex> g(seen->lock);
    seen->accepts.push_back("h" + std::to_string(major) + " " +
        std::string(head->scheme, head->scheme_len) + " " +
        std::string(head->authority, head->authority_len) + " " +
        std::string(head->target, head->target_len));
    seen->clients.push_back(client);
    seen->accepted++;
  }
  seen->cv.notify_all();
  if (!seen->greeting.empty()) {
    (void)ghsrv_ws_send(rq, 0, seen->greeting.data(),
        seen->greeting.size(), 1, nullptr);
  }
  if (seen->push_messages > 0) {
    const std::string chunk(seen->push_size, 'p');
    for (size_t i = 0; i < seen->push_messages; i++) {
      (void)ghsrv_ws_send(rq, 1, chunk.data(), chunk.size(), 1, nullptr);
    }
  }
  if (close_code != 0) {
    (void)ghsrv_ws_close(rq, static_cast<uint16_t>(close_code),
        nullptr, 0, nullptr);
  }
  if (hold) {
    std::lock_guard<std::mutex> g(seen->lock);
    seen->held.push_back(rq);
    delete echo;
    return;
  }
  ReadNext(rq, echo);
}

struct WsServer {
  loopback::Server srv;
  Seen seen;

  WsServer() {
    srv.websocket.upgrade = [](GHSRV_Request * r, void * u) {
      Seen * seen = static_cast<Seen *>(u);
      {
        std::lock_guard<std::mutex> g(seen->lock);
        seen->upgrades++;
      }
      if (seen->before_accept) {
        seen->before_accept();
      }
      Echo * e = new Echo{seen};
      GHSRV_WsOptions o;
      ghsrv_ws_options_default(&o);
      o.deflate.enabled = seen->deflate;
      o.streaming = seen->streaming ? 1 : 0;
      GHSRV_Result res = ghsrv_ws_accept(r, &o, OnAccepted, e, nullptr);
      if (res != GHSRV_OK) {
        ghsrv_request_release(r);
        delete e;
      }
    };
    srv.websocket.user = &seen;
  }

  // Makes the Origin hook decide through @p decides, then starts.
  void Start(const GHSRV_ListenerConfig * listener_config = nullptr) {
    if (seen.origin_decides) {
      srv.websocket.origin_allowed = [](GHSRV_Request *,
          const char * origin, size_t len, void * u) -> bool {
        Seen * seen = static_cast<Seen *>(u);
        std::string o(origin, len);
        {
          std::lock_guard<std::mutex> g(seen->lock);
          seen->origin_asked++;
          seen->origins.push_back(o);
        }
        return seen->origin_decides(o);
      };
    }
    srv.Start(listener_config);
  }

  ~WsServer() {
    seen.ReleaseHeld();
    srv.StopAndJoin();
  }
};

// Reads frames after the head until @p n have arrived.
inline std::vector<wsrig::Frame> FramesAfterHead(Client & c, size_t n,
    int ms = 10000) {
  c.ReadUntil([&](const std::string & got) {
    size_t at = got.find("\r\n\r\n");
    return at != std::string::npos &&
        wsrig::frames_of(got.substr(at + 4)).size() >= n;
  }, ms);
  size_t at = c.got.find("\r\n\r\n");
  return at == std::string::npos ? std::vector<wsrig::Frame>()
                                 : wsrig::frames_of(c.got.substr(at + 4));
}

inline bool TlsHeadIn(tls_loopback::Client & c) {
  return c.Until([&] { return c.got.find("\r\n\r\n") != std::string::npos; });
}

inline std::vector<wsrig::Frame> TlsFrames(tls_loopback::Client & c, size_t n) {
  c.Until([&] {
    size_t at = c.got.find("\r\n\r\n");
    return at != std::string::npos &&
        wsrig::frames_of(c.got.substr(at + 4)).size() >= n;
  });
  size_t at = c.got.find("\r\n\r\n");
  return at == std::string::npos ? std::vector<wsrig::Frame>()
                                 : wsrig::frames_of(c.got.substr(at + 4));
}

// ---- HTTP/2 ---------------------------------------------------------------------

/** The socket under an HTTP/2 client: clear text with prior knowledge. */
struct PlainLink {
  Client c;
  static constexpr const char * kScheme = "http";
  bool Connect(uint16_t port) { return c.Connect(port); }
  bool Send(const std::string & s) { return c.Send(s); }
  // Calls @p fn with every byte read so far until it says enough.
  bool Until(const std::function<bool(const std::string &)> & fn, int ms) {
    return c.ReadUntil(fn, ms);
  }
  void Close() { c.Close(); }
  bool Closed() const { return c.closed || c.reset; }
  std::string Authority(uint16_t) const { return "example.com"; }
};

/** The same over TLS, with ALPN h2. */
struct TlsLink {
  tls_loopback::Client c;
  static constexpr const char * kScheme = "https";
  std::string name = "toy.test";
  std::string alpn_got;
  bool certificate = false;                ///< Present a client certificate.
  const GTLS_Session * session = nullptr;  ///< Offered to resume.
  bool Connect(uint16_t port) {
    tls_loopback::Offer o;
    o.name = name;
    o.alpn = {"h2"};
    o.certificate = certificate;
    o.session = session;
    bool ok = c.Connect(port, o);
    alpn_got = ok ? c.Alpn() : "";
    return ok;
  }
  bool Send(const std::string & s) { return c.Send(s); }
  bool Until(const std::function<bool(const std::string &)> & fn, int ms) {
    return c.Until([&] { return fn(c.got); }, ms);
  }
  void Close() { c.sock.Close(); }
  bool Closed() const { return c.eof; }
  std::string Authority(uint16_t port) const {
    return name + ":" + std::to_string(port);
  }
};

/** An HTTP/2 client. */
template <typename Link>
struct H2 {
  Link link;
  h2rig::Reader wire;
  size_t taken = 0;
  uint16_t port = 0;
  bool enable_connect = false;     // the server advertised the setting
  size_t server_window = 65535;    // the stream window the server's SETTINGS gave
  size_t pings_answered = 0;
  bool settings_seen = false;
  uint32_t max_streams = 0; ///< SETTINGS_MAX_CONCURRENT_STREAMS.
  std::string authority_override;  // names a tunnel's :authority when not empty

  // Connects, sends the preface (with @p settings) and the acknowledgment of
  // the server's SETTINGS, and reads the server's SETTINGS.
  bool Start(uint16_t p, const h2rig::Settings & settings = {}) {
    port = p;
    if (!link.Connect(p)) {
      return false;
    }
    if (!link.Send(h2rig::Preface(settings) + h2rig::SettingsAck())) {
      return false;
    }
    if (!Pump([&] { return !SettingsFrames().empty(); })) {
      return false;
    }
    for (const h2rig::Frame & f : SettingsFrames()) {
      for (size_t i = 0; i + 6 <= f.payload.size(); i += 6) {
        const unsigned id = (static_cast<uint8_t>(f.payload[i]) << 8) |
            static_cast<uint8_t>(f.payload[i + 1]);
        if (id == 8) {
          enable_connect = h2rig::Read32(f.payload, i + 2) == 1;
        }
        if (id == 3) {
          max_streams = h2rig::Read32(f.payload, i + 2);
        }
        if (id == 4) {
          server_window = h2rig::Read32(f.payload, i + 2);
        }
      }
    }
    settings_seen = true;
    return true;
  }

  std::vector<h2rig::Frame> SettingsFrames() const {
    std::vector<h2rig::Frame> out;
    for (const h2rig::Frame & f : wire.Of(GHTTP_H2_SETTINGS)) {
      if (!(f.flags & GHTTP_H2_FLAG_ACK)) {
        out.push_back(f);
      }
    }
    return out;
  }

  bool Pump(const std::function<bool()> & done, int ms = 10000) {
    return link.Until([&](const std::string & s) {
      if (s.size() > taken) {
        wire.Add(s.substr(taken));
        taken = s.size();
      }
      // The server's PINGs are answered, as a client must (RFC 9113 section 6.7).
      auto pings = wire.Of(GHTTP_H2_PING);
      while (pings_answered < pings.size()) {
        const h2rig::Frame & p = pings[pings_answered++];
        if (!(p.flags & GHTTP_H2_FLAG_ACK)) {
          (void)link.Send(h2rig::Ping(p.payload, true));
        }
      }
      return done();
    }, ms);
  }

  bool Send(const std::string & s) { return link.Send(s); }

  h2rig::Fields ConnectFields(const std::string & path = "/chat",
      const h2rig::Fields & extra = {}) const {
    h2rig::Fields f = {{":method", "CONNECT"}, {":scheme", Link::kScheme},
        {":protocol", "websocket"}, {":authority", authority_override.empty() ? link.Authority(port) : authority_override},
        {":path", path}, {"sec-websocket-version", "13"}};
    f.insert(f.end(), extra.begin(), extra.end());
    return f;
  }

  // Opens a tunnel and waits for the answer's head; its status, or "" when
  // none came.
  std::string OpenTunnel(uint32_t stream, const std::string & path = "/chat",
      const h2rig::Fields & extra = {}) {
    if (!Send(h2rig::Headers(stream, ConnectFields(path, extra), false))) {
      return "";
    }
    if (!Pump([&] { return !wire.Sections(stream).empty() ||
                   wire.reset(stream) >= 0; })) {
      return "";
    }
    return Status(stream);
  }

  std::string Status(uint32_t stream) const {
    auto s = wire.Sections(stream);
    if (s.empty()) {
      return "";
    }
    for (const auto & f : s[0]) {
      if (f.first == ":status") {
        return f.second;
      }
    }
    return "";
  }

  // The DATA octets the server wrote on @p stream, in order.
  std::string Bytes(uint32_t stream) const {
    std::string out;
    for (const h2rig::Frame & f : wire.Of(GHTTP_H2_DATA, stream)) {
      out += f.payload;
    }
    return out;
  }

  std::vector<wsrig::Frame> Frames(uint32_t stream) const {
    return Complete(Bytes(stream));
  }

  bool WaitFrames(uint32_t stream, size_t n, int ms = 10000) {
    return Pump([&] { return Frames(stream).size() >= n; }, ms);
  }

  // The server's END_STREAM on @p stream was written (a DATA frame with it).
  bool EndedByServer(uint32_t stream) const {
    for (const h2rig::Frame & f : wire.Of(GHTTP_H2_DATA, stream)) {
      if (f.flags & GHTTP_H2_FLAG_END_STREAM) {
        return true;
      }
    }
    return false;
  }

  bool SendWs(uint32_t stream, const std::string & frame, bool end = false) {
    return Send(h2rig::DataFrames(stream, frame, end));
  }

  // A PING the server answers: the connection is open and being served.
  bool Alive(int ms = 5000) {
    auto acks = [&] {
      size_t n = 0;
      for (const h2rig::Frame & f : wire.Of(GHTTP_H2_PING)) {
        n += (f.flags & GHTTP_H2_FLAG_ACK) ? 1 : 0;
      }
      return n;
    };
    const size_t before = acks();
    if (!Send(h2rig::Ping("alive???"))) {
      return false;
    }
    return Pump([&] { return acks() > before; }, ms);
  }
};

using H2Plain = H2<PlainLink>;
using H2Tls = H2<TlsLink>;

} // namespace wssock

#endif // GHSRV_TESTS_WS_SOCK_H
