/*
 * SPDX-License-Identifier: LGPL-3.0-only
 *
 * Copyright (C) 2026 Corey Pennycuff
 *
 * This file is part of Ghoti.io HTTP Server.
 *
 * Ghoti.io HTTP Server is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Lesser General Public License version 3 as
 * published by the Free Software Foundation.
 *
 * Ghoti.io HTTP Server is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
 * FITNESS FOR A PARTICULAR PURPOSE.  See the GNU Lesser General Public License
 * for more details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

/**
 * @file
 *
 * An application's allocator sees every block that held received or decrypted
 * octets. A client in a process of its own sends a secret in every part of a
 * request, over each protocol, and once its connections have ended this
 * process's memory is searched for the secret: with an allocator that
 * overwrites what it frees (examples/wiping.h) it must be nowhere, whichever
 * library held it. The secret is never whole in this process otherwise: it is
 * kept, and compared, with a mask over it.
 */

#include <gtest/gtest.h>

#include "../tls_loopback.h"

#include "../../examples/wiping.h"

#include <ghoti.io/http-server/http-server.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <functional>
#include <random>
#include <string>
#include <thread>
#include <vector>

#ifdef __linux__
#include <fcntl.h>
#include <pthread.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

namespace {

#ifdef __linux__

constexpr size_t kSecret = 16;
constexpr uint8_t kMask = 0xA5;

// Letters and digits under the mask.
void MakeMasked(uint8_t * out) {
  static const char kLetters[] =
      "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
  std::random_device random;
  for (size_t i = 0; i < kSecret; i++) {
    out[i] = static_cast<uint8_t>(kLetters[random() % (sizeof kLetters - 1)]) ^
        kMask;
  }
}

// Where in this process's writable memory the secret stands, one line each.
// What is read is copied into one buffer, which is passed over.
std::string Search(const uint8_t * masked) {
  static uint8_t buffer[1 << 20];
  const uintptr_t self = reinterpret_cast<uintptr_t>(buffer);
  std::string found;
  FILE * maps = std::fopen("/proc/self/maps", "r");
  const int mem = open("/proc/self/mem", O_RDONLY);
  if (maps == nullptr || mem < 0) {
    return "the memory could not be read";
  }
  char line[512];
  while (std::fgets(line, sizeof line, maps) != nullptr) {
    unsigned long long from = 0;
    unsigned long long to = 0;
    char mode[8] = "";
    // A sanitizer's shadow is terabytes of address space and holds no octets
    // of ours.
    if (std::sscanf(line, "%llx-%llx %7s", &from, &to, mode) != 3 ||
        mode[0] != 'r' || mode[1] != 'w' || to - from > (1ull << 32)) {
      continue;
    }
    for (unsigned long long at = from; at < to;) {
      const size_t want = to - at < sizeof buffer ? to - at : sizeof buffer;
      const ssize_t n = pread(mem, buffer, want, static_cast<off_t>(at));
      if (n <= 0) {
        break; // the mapping went, or cannot be read
      }
      const size_t len = static_cast<size_t>(n);
      for (size_t i = 0; i + kSecret <= len; i++) {
        const uintptr_t here = at + i;
        if ((buffer[i] ^ kMask) != masked[0] ||
            (here + kSecret > self && here < self + sizeof buffer)) {
          continue;
        }
        size_t same = 1;
        while (same < kSecret && (buffer[i + same] ^ kMask) == masked[same]) {
          same++;
        }
        if (same == kSecret && found.size() < 2000) {
          char where[64];
          std::snprintf(where, sizeof where, "%llx in ",
              static_cast<unsigned long long>(here));
          found += where + std::string(line);
        }
      }
      if (len < kSecret || at + len >= to) {
        break;
      }
      at += len - (kSecret - 1);
    }
  }
  close(mem);
  std::fclose(maps);
  return found;
}

// ---- What the client sends ---------------------------------------------------

std::string Repeated(const std::string & secret, size_t times) {
  std::string s;
  for (size_t i = 0; i < times; i++) {
    s += secret;
  }
  return s;
}

constexpr size_t kBody = 48000;

// The secret in the target, a field, the content (in two chunks) and a
// trailer; then, on the same connection, content of a declared length.
std::string Http1(const std::string & secret, const std::string & host) {
  const std::string body = Repeated(secret, kBody / kSecret);
  char size[32];
  std::snprintf(size, sizeof size, "%zx", body.size() / 2);
  const std::string half = body.substr(0, body.size() / 2);
  const std::string head = "POST /" + secret + "?q=" + secret +
      " HTTP/1.1\r\nHost: " + host + "\r\nCookie: a=" + secret +
      "\r\nX-Long: " + Repeated(secret, 100) + "\r\n";
  return head + "Transfer-Encoding: chunked\r\nTrailer: X-Last\r\n\r\n" + size +
      "\r\n" + half + "\r\n" + size + "\r\n" + half + "\r\n0\r\nX-Last: " +
      secret + "\r\n\r\n" + head + "Connection: close\r\nContent-Length: " +
      std::to_string(body.size()) + "\r\n\r\n" + body;
}

std::string H2Frame(int type, int flags, uint32_t stream,
    const std::string & payload) {
  std::string f;
  f += static_cast<char>(payload.size() >> 16);
  f += static_cast<char>(payload.size() >> 8);
  f += static_cast<char>(payload.size());
  f += static_cast<char>(type);
  f += static_cast<char>(flags);
  for (int shift = 24; shift >= 0; shift -= 8) {
    f += static_cast<char>(stream >> shift);
  }
  return f + payload;
}

// A string literal of HPACK, not Huffman coded.
std::string H2String(const std::string & s) {
  std::string out;
  size_t n = s.size();
  if (n < 127) {
    out += static_cast<char>(n);
  } else {
    out += static_cast<char>(127);
    for (n -= 127; n >= 128; n /= 128) {
      out += static_cast<char>(n % 128 + 128);
    }
    out += static_cast<char>(n);
  }
  return out + s;
}

// One POST. The fields go into the decoder's dynamic table (RFC 7541 section
// 6.2.1), which keeps them past the request.
std::string Http2(const std::string & secret, const std::string & host) {
  const std::string added(1, '\x40');
  std::string fields = "\x83\x87"; // :method POST, :scheme https
  fields += "\x44" + H2String("/" + secret);
  fields += "\x41" + H2String(host);
  fields += added + H2String("x-long") + H2String(Repeated(secret, 100));
  fields += added + H2String("cookie") + H2String("a=" + secret);
  std::string out = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + H2Frame(4, 0, 0, "") +
      H2Frame(1, 4, 1, fields);
  const std::string part = Repeated(secret, kBody / 3 / kSecret);
  for (int i = 0; i < 3; i++) {
    out += H2Frame(0, 0, 1, part);
  }
  return out + H2Frame(1, 5, 1, added + H2String("x-last") + H2String(secret));
}

// A client's frame, masked as RFC 6455 section 5.3 has it.
std::string WsFrame(int first, const std::string & payload) {
  std::string f(1, static_cast<char>(first));
  f += static_cast<char>(0x80 | 126);
  f += static_cast<char>(payload.size() >> 8);
  f += static_cast<char>(payload.size());
  const std::string key = "\x11\x22\x33\x44";
  f += key;
  for (size_t i = 0; i < payload.size(); i++) {
    f += static_cast<char>(payload[i] ^ key[i % 4]);
  }
  return f;
}

// A message in two frames, a compressed one (a stored block of RFC 1951
// section 3.2.4, then what is left of the empty one that RFC 7692 section
// 7.2.1 cuts), and a Close whose reason is the secret.
std::string WsMessages(const std::string & secret) {
  const std::string half = Repeated(secret, kBody / 2 / kSecret);
  const size_t n = half.size();
  std::string stored(1, '\0');
  stored += static_cast<char>(n);
  stored += static_cast<char>(n >> 8);
  stored += static_cast<char>(~n);
  stored += static_cast<char>(~n >> 8);
  stored += half + std::string(1, '\0');
  return WsFrame(0x01, half) + WsFrame(0x80, half) + WsFrame(0xC2, stored) +
      WsFrame(0x88, "\x03\xe8" + secret);
}

std::string WsHead(const std::string & secret, const std::string & host) {
  return "GET /" + secret + " HTTP/1.1\r\nHost: " + host +
      "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nCookie: a=" + secret +
      "\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
      "Sec-WebSocket-Version: 13\r\n"
      "Sec-WebSocket-Extensions: permessage-deflate\r\n\r\n";
}

// Says what a TLS client had when it gave up.
int Failed(int exchange, const tls_loopback::Client & c) {
  std::fprintf(stderr, "client: exchange %d, ended %d, TLS result %d, got %s\n",
      exchange, c.eof, static_cast<int>(c.failure), c.got.c_str());
  return exchange;
}

// A WebSocket in clear: the upgrade, the messages, and the server's Close.
bool WebSocketInClear(const std::string & secret, uint16_t port) {
  loopback::Client c;
  return c.Connect(port) &&
      c.Send(WsHead(secret, "toy.test:" + std::to_string(port))) &&
      c.ReadUntil([](const std::string & s) {
        return s.find("\r\n\r\n") != std::string::npos;
      }) &&
      c.Send(WsMessages(secret)) && c.ReadToEnd();
}

// Everything, over each transport; which exchange failed, 0 for none.
int RunClient(const std::string & secret, uint16_t clear, uint16_t tls) {
  const std::string plain_host = "toy.test:" + std::to_string(clear);
  const std::string tls_host = "toy.test:" + std::to_string(tls);
  const auto answered = [](const std::string & got, size_t n) {
    return loopback::HasResponses(got, n);
  };
  {
    loopback::Client c;
    if (!c.Connect(clear) || !c.Send(Http1(secret, plain_host)) ||
        !c.ReadToEnd() || !answered(c.got, 2)) {
      return 1;
    }
  }
  if (!WebSocketInClear(secret, clear)) {
    return 2;
  }
  for (unsigned version : {unsigned{GTLS_VERSION_TLS13}, unsigned{GTLS_VERSION_TLS12}}) {
    tls_loopback::Offer offer;
    offer.versions = version;
    {
      tls_loopback::Client c;
      if (!c.Connect(tls, offer) || !c.Send(Http1(secret, tls_host)) ||
          !c.ReadResponses(2)) {
        return Failed(3, c);
      }
    }
    {
      tls_loopback::Client c;
      if (!c.Connect(tls, offer) || !c.Send(WsHead(secret, tls_host)) ||
          !c.ReadUntil("\r\n\r\n") || !c.Send(WsMessages(secret)) ||
          !c.ReadToEnd()) {
        return Failed(4, c);
      }
    }
    {
      offer.alpn = {"h2"};
      tls_loopback::Client c;
      if (!c.Connect(tls, offer) || c.Alpn() != "h2" ||
          !c.Send(Http2(secret, tls_host)) || !c.ReadUntil("answered")) {
        return Failed(5, c);
      }
    }
  }
  // What follows a record that TLS refuses is read and thrown away, for as long
  // as the server takes to tell why.
  for (int i = 0; i < 2; i++) {
    tls_loopback::Client c;
    if (!c.Connect(tls)) {
      return Failed(7, c);
    }
    const std::string bad("\x17\x03\x03\x00\x40", 5);
    if (!c.sock.Send(bad + Repeated(secret, 4 + kBody / kSecret))) {
      return Failed(8, c);
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    (void)c.sock.Send(Repeated(secret, kBody / kSecret));
    if (!c.sock.ReadToEnd()) {
      return Failed(9, c);
    }
  }
  // Again and last, so that nothing later overwrites what it left on the
  // stack of the server's loop.
  return WebSocketInClear(secret, clear) ? 0 : 6;
}

// ---- The server ----------------------------------------------------------------

std::atomic<size_t> g_content{0};
std::atomic<size_t> g_messages{0};
std::atomic<size_t> g_paths{0};

void ReadOn(GHSRV_Request * r);
void OnContent(GHSRV_Request * r, GHSRV_Result result, const uint8_t *,
    size_t len, int end, void *) {
  if (result != GHSRV_OK) {
    ghsrv_request_release(r);
    return;
  }
  g_content += len;
  if (!end) {
    ReadOn(r);
    return;
  }
  GHSRV_ResponseHead h{};
  h.status = 200;
  h.declares_length = 1;
  h.content_length = 8;
  (void)ghsrv_request_respond(r, &h, 0, nullptr);
  (void)ghsrv_request_write(r, "answered", 8, 1, nullptr);
  ghsrv_request_release(r);
}
void ReadOn(GHSRV_Request * r) {
  if (ghsrv_request_read(r, OnContent, nullptr, nullptr) != GHSRV_OK) {
    ghsrv_request_release(r);
  }
}

void WsReadOn(GHSRV_Request * r);
void OnWsEvent(GHSRV_Request * r, GHSRV_Result result, const GHSRV_WsEvent * e,
    void *) {
  if (result != GHSRV_OK || e == nullptr || e->type == GHSRV_WS_EV_CLOSE) {
    ghsrv_request_release(r);
    return;
  }
  g_messages += e->len;
  WsReadOn(r);
}
void WsReadOn(GHSRV_Request * r) {
  if (ghsrv_ws_read(r, OnWsEvent, nullptr, nullptr) != GHSRV_OK) {
    ghsrv_request_release(r);
  }
}

// Runs the client against a server that allocates with @p allocator, and
// searches: at once, or until nothing is found or some time has passed.
void Exchange(const GHSRV_Allocator * allocator, bool wait, std::string * found) {
  uint8_t masked[kSecret];
  MakeMasked(masked);
  int pipes[2];
  ASSERT_EQ(pipe(pipes), 0);
  // Before this process has a thread, and before it knows a port.
  const pid_t child = fork();
  ASSERT_GE(child, 0);
  if (child == 0) {
    uint16_t ports[2];
    if (read(pipes[0], ports, sizeof ports) !=
        static_cast<ssize_t>(sizeof ports)) {
      _exit(99);
    }
    std::string secret;
    for (uint8_t b : masked) {
      secret += static_cast<char>(b ^ kMask);
    }
    _exit(RunClient(secret, ports[0], ports[1]));
  }
  close(pipes[0]);
  g_content = 0;
  g_messages = 0;
  g_paths = 0;
  tls_loopback::ServerTls tls;
  tls.config.versions = GTLS_VERSION_TLS13 | GTLS_VERSION_TLS12;
  loopback::Server s;
  s.config.allocator = allocator;
  // Reports with a path in them, to a hook that keeps nothing.
  s.observe = false;
  s.config.observe.include_path = true;
  s.config.observe.on_request = [](void *, const GHSRV_RequestReport * r) {
    g_paths += r->has_path;
  };
  std::atomic<size_t> failures{0};
  s.config.observe.user_data = &failures;
  s.config.observe.on_connection =
      [](void * user, const GHSRV_ConnectionReport * r) {
        if (r->reason == GNIO_END_TLS_FAILED) {
          ++*static_cast<std::atomic<size_t> *>(user);
        }
      };
  s.on_request = ReadOn;
  s.websocket.upgrade = [](GHSRV_Request * r, void *) {
    GHSRV_WsOptions o;
    ghsrv_ws_options_default(&o);
    o.deflate.enabled = 1;
    if (ghsrv_ws_accept(r, &o,
            [](GHSRV_Request * rq, GHSRV_Result result, unsigned, void *) {
              if (result == GHSRV_OK) {
                WsReadOn(rq);
              } else {
                ghsrv_request_release(rq);
              }
            },
            nullptr, nullptr) != GHSRV_OK) {
      ghsrv_request_release(r);
    }
  };
  s.Start();
  GHSRV_ListenerConfig config;
  ghsrv_listener_config_default(&config);
  config.tls = &tls.settings;
  GCU_Socket_Address a;
  ASSERT_EQ(
      gcu_socket_address_loopback(&a, GCU_SOCKET_IPV4, 0), GCU_SOCKET_OK);
  GNIO_Listener * second = nullptr;
  ASSERT_EQ(ghsrv_server_listen(s.server, &a, &config, &second), GHSRV_OK);
  ASSERT_EQ(gnio_listener_address(second, &a), GNIO_OK);
  const uint16_t ports[2] = {s.port, a.port};
  ASSERT_EQ(write(pipes[1], ports, sizeof ports),
      static_cast<ssize_t>(sizeof ports));
  close(pipes[1]);
  int status = -1;
  ASSERT_EQ(waitpid(child, &status, 0), child);
  ASSERT_TRUE(WIFEXITED(status));
  ASSERT_EQ(WEXITSTATUS(status), 0) << "that exchange failed in the client";
  EXPECT_EQ(g_content, 8u * kBody);
  EXPECT_EQ(g_messages, 4u * (kBody + kBody / 2));
  EXPECT_GT(g_paths, 0u);
  for (int i = 0; i < 500 * loopback::Slower(); i++) {
    if (s.Stats().connections == 0) {
      break;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }
  ASSERT_EQ(s.Stats().connections, 0u);
  EXPECT_EQ(failures, 2u);
  *found = Search(masked);
  for (int i = 0; wait && !found->empty() && i < 20; i++) {
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    *found = Search(masked);
  }
}

TEST(Wiping, NothingReceivedIsLeftWhenTheAllocatorOverwrites) {
  const GHSRV_Allocator wiping = wiping_allocator();
  std::string found;
  ASSERT_NO_FATAL_FAILURE(Exchange(&wiping, true, &found));
  EXPECT_EQ(found, "") << "[check: wiping-covers]";
}

// The search can see: with an allocator that overwrites nothing, it finds.
TEST(Wiping, TheSearchFindsWhatIsLeftOtherwise) {
  std::string found;
  ASSERT_NO_FATAL_FAILURE(Exchange(nullptr, false, &found));
  EXPECT_NE(found, "");
}

// ---- What a loop's stack keeps -------------------------------------------------

struct OnStack {
  uint8_t masked[kSecret];
  std::atomic<uintptr_t> from{0}; // the stack of the server's loop
  std::atomic<uintptr_t> to{0};
  std::atomic<size_t> reports{0};
  std::atomic<size_t> seen{0}; // reports on that stack with the path in them
};
OnStack g_stack;

// How often the secret stands in @p size octets at @p at.
size_t CountIn(const uint8_t * at, size_t size) {
  size_t n = 0;
  for (size_t i = 0; i + kSecret <= size; i++) {
    size_t same = 0;
    while (same < kSecret && (at[i + same] ^ kMask) == g_stack.masked[same]) {
      same++;
    }
    n += same == kSecret;
  }
  return n;
}

// How often it stands on the loop's stack, all of it, used now or not.
size_t CountOnStack() {
  const int mem = open("/proc/self/mem", O_RDONLY);
  EXPECT_GE(mem, 0);
  static uint8_t page[4096 + kSecret];
  size_t n = 0;
  for (uintptr_t at = g_stack.from; at < g_stack.to; at += 4096) {
    const size_t want =
        g_stack.to - at < sizeof page ? g_stack.to - at : sizeof page - 1;
    const ssize_t got = pread(mem, page, want, static_cast<off_t>(at));
    if (got > 0) {
      n += CountIn(page, static_cast<size_t>(got));
    }
  }
  close(mem);
  return n;
}

// A path this long is most of what a report has room for. What the loop does
// after a report overwrites the start of a report's place, and with it a short
// path whether or not the server has.
constexpr size_t kPathSecrets = 15;

std::string LongGet(const std::string & secret, const std::string & host, bool last) {
  return "GET /" + Repeated(secret, kPathSecrets) + " HTTP/1.1\r\nHost: " + host +
      (last ? "\r\nConnection: close\r\n\r\n" : "\r\n\r\n");
}

std::string LongGetH2(const std::string & secret, const std::string & host) {
  return "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + H2Frame(4, 0, 0, "") +
      H2Frame(1, 5, 1, "\x82\x87\x44" +
          H2String("/" + Repeated(secret, kPathSecrets)) + "\x41" +
          H2String(host));
}

// AddressSanitizer gives a function's locals a place outside the stack, to see
// a use of them after it returned, so the report these look for is not there.
#ifdef __SANITIZE_ADDRESS__
constexpr bool kLocalsMoved = true;
#else
constexpr bool kLocalsMoved = false;
#endif

// One connection to a server of its own, whose last work is the report of
// @p shape's last request: 0 a GET, 1 a GET that ends the connection, 2 two
// requests with content, 3 and 4 a GET and a POST over HTTP/2. @p version is
// TLS's, or 0 for none.
void LeavesNothing(unsigned version, int shape) {
  SCOPED_TRACE("TLS " + std::to_string(version) + ", shape " +
      std::to_string(shape));
  MakeMasked(g_stack.masked);
  g_stack.reports = 0;
  g_stack.seen = 0;
  const GHSRV_Allocator wiping = wiping_allocator();
  tls_loopback::ServerTls tls;
  tls.config.versions = GTLS_VERSION_TLS13 | GTLS_VERSION_TLS12;
  GHSRV_ListenerConfig config;
  ghsrv_listener_config_default(&config);
  config.tls = version != 0 ? &tls.settings : nullptr;
  loopback::Server s;
  s.config.allocator = &wiping;
  s.observe = false;
  s.config.observe.include_path = true;
  s.config.observe.on_request = [](void *, const GHSRV_RequestReport * r) {
    pthread_attr_t attr;
    void * low = nullptr;
    size_t size = 0;
    if (pthread_getattr_np(pthread_self(), &attr) == 0) {
      (void)pthread_attr_getstack(&attr, &low, &size);
      (void)pthread_attr_destroy(&attr);
    }
    g_stack.from = reinterpret_cast<uintptr_t>(low);
    g_stack.to = g_stack.from + size;
    const uintptr_t at = reinterpret_cast<uintptr_t>(r->path);
    g_stack.seen += at >= g_stack.from && at < g_stack.to &&
        CountIn(reinterpret_cast<const uint8_t *>(r->path), sizeof r->path) > 0;
    g_stack.reports++;
  };
  s.on_request = ReadOn;
  s.Start(&config);
  std::string secret;
  for (uint8_t b : g_stack.masked) {
    secret += static_cast<char>(b ^ kMask);
  }
  // The port too: a request for another authority is refused before it is one,
  // and its report is made in the budget's memory and not on the stack.
  const std::string host = "toy.test:" + std::to_string(s.port);
  const std::string text = shape == 2 ? Http1(secret, host)
      : shape == 3                    ? LongGetH2(secret, host)
      : shape == 4                    ? Http2(secret, host)
                                      : LongGet(secret, host, shape == 1);
  const size_t requests = shape == 2 ? 2 : 1;
  loopback::Client clear;
  tls_loopback::Client sealed;
  if (version == 0) {
    ASSERT_TRUE(clear.Connect(s.port));
    ASSERT_TRUE(clear.Send(text));
  } else {
    tls_loopback::Offer offer;
    offer.versions = version;
    if (shape >= 3) {
      offer.alpn = {"h2"};
    }
    ASSERT_TRUE(sealed.Connect(s.port, offer));
    ASSERT_TRUE(sealed.Send(text));
  }
  for (int i = 0; i < 1000 && g_stack.reports < requests; i++) {
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }
  ASSERT_EQ(g_stack.reports, requests);
  ASSERT_EQ(g_stack.seen, requests) << "the report was not on the loop's stack";
  // The client is silent, so the loop has nothing more to do and sleeps.
  std::this_thread::sleep_for(std::chrono::milliseconds(60));
  EXPECT_EQ(CountOnStack(), 0u);
}

TEST(Wiping, AReportsPathIsNotLeftOnTheStack) {
  if (kLocalsMoved) {
    GTEST_SKIP() << "this build keeps its locals off the loop's stack";
  }
  LeavesNothing(0, 0);
  LeavesNothing(0, 1);
}

TEST(Wiping, NothingReceivedIsLeftOnTheStack) {
  if (kLocalsMoved) {
    GTEST_SKIP() << "this build keeps its locals off the loop's stack";
  }
  LeavesNothing(0, 2);
  for (unsigned version :
      {unsigned{GTLS_VERSION_TLS13}, unsigned{GTLS_VERSION_TLS12}}) {
    for (int shape = 0; shape < 5; shape++) {
      LeavesNothing(version, shape);
    }
  }
}

#else

TEST(Wiping, TheSearchFindsWhatIsLeftOtherwise) {
  GTEST_SKIP() << "the process's memory is searched through /proc";
}
TEST(Wiping, NothingReceivedIsLeftWhenTheAllocatorOverwrites) {
  GTEST_SKIP() << "the process's memory is searched through /proc";
}
TEST(Wiping, AReportsPathIsNotLeftOnTheStack) {
  GTEST_SKIP() << "the process's memory is searched through /proc";
}
TEST(Wiping, NothingReceivedIsLeftOnTheStack) {
  GTEST_SKIP() << "the process's memory is searched through /proc";
}

#endif

// What the server asks of an allocator, of the example's.
TEST(Wiping, TheExamplesAllocatorKeepsTheContract) {
  const GHSRV_Allocator a = wiping_allocator();
  char * p = static_cast<char *>(a.realloc_fn(a.ctx, nullptr, 5));
  ASSERT_NE(p, nullptr);
  std::memcpy(p, "abcd", 5);
  p = static_cast<char *>(a.realloc_fn(a.ctx, p, 5000));
  ASSERT_NE(p, nullptr);
  EXPECT_STREQ(p, "abcd");
  EXPECT_EQ(a.realloc_fn(a.ctx, p, SIZE_MAX), nullptr);
  EXPECT_STREQ(p, "abcd");
  p = static_cast<char *>(a.realloc_fn(a.ctx, p, 2));
  ASSERT_NE(p, nullptr);
  EXPECT_EQ(std::memcmp(p, "ab", 2), 0);
  a.free_fn(a.ctx, p);
  a.free_fn(a.ctx, nullptr);
  EXPECT_EQ(a.calloc_fn(a.ctx, SIZE_MAX / 2, 3), nullptr);
  p = static_cast<char *>(a.calloc_fn(a.ctx, 10, 3));
  ASSERT_NE(p, nullptr);
  EXPECT_EQ(std::string(p, 30), std::string(30, '\0'));
  a.free_fn(a.ctx, p);
}

} // namespace

int main(int argc, char ** argv) {
#ifdef _WIN32
  WSADATA wsa;
  WSAStartup(MAKEWORD(2, 2), &wsa);
#endif
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
