/**
 * @file
 *
 * For the loopback tests: a blocking TCP client on 127.0.0.1 with a
 * deadline on every read, a server running on threads of its own, and an
 * inbox that carries the requests the handler is given to the test's
 * thread.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#ifndef GHSRV_TESTS_LOOPBACK_H
#define GHSRV_TESTS_LOOPBACK_H

#ifdef _WIN32
// TODO(windows): the Winsock branches of these tests (WSAPoll, the reset
// errors, SD_SEND) have been run under Wine, and never on a Windows machine.
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <cerrno>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#include <gtest/gtest.h>


#include <ghoti.io/http-server/http-server.h>

#include "counts.h"
#include "reports.h"

#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <functional>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace loopback {

#ifdef _WIN32
using Fd = SOCKET;
constexpr Fd kNoFd = INVALID_SOCKET;
inline void CloseFd(Fd fd) {
  closesocket(fd);
}
inline int PollFd(WSAPOLLFD * p, int ms) {
  return WSAPoll(p, 1, ms);
}
using PollStruct = WSAPOLLFD;
inline bool ResetError() {
  int e = WSAGetLastError();
  return e == WSAECONNRESET || e == WSAECONNABORTED;
}
inline bool SetNonBlocking(Fd fd) {
  u_long on = 1;
  return ioctlsocket(fd, FIONBIO, &on) == 0;
}
// Winsock refuses every call until WSAStartup has run, and the library runs it
// only when it first makes a socket or an address, which a test that starts
// with a socket of its own has not asked it to.
inline const bool kSocketsReady = [] {
  WSADATA data;
  return WSAStartup(MAKEWORD(2, 2), &data) == 0;
}();
#else
using Fd = int;
constexpr Fd kNoFd = -1;
inline void CloseFd(Fd fd) {
  close(fd);
}
inline int PollFd(struct pollfd * p, int ms) {
  return poll(p, 1, ms);
}
using PollStruct = struct pollfd;
inline bool ResetError() {
  return errno == ECONNRESET || errno == EPIPE;
}
inline bool SetNonBlocking(Fd fd) {
  const int flags = fcntl(fd, F_GETFL, 0);
  return flags >= 0 && fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0;
}
#endif

// A send to a connection the peer has closed fails rather than raising
// SIGPIPE, which would end the test program before it could say why.
#ifdef MSG_NOSIGNAL
constexpr int kSendFlags = MSG_NOSIGNAL;
#else
constexpr int kSendFlags = 0;
#endif

// What a test that measures the clock multiplies its times by: 1, or
// GHSRV_TEST_SLOW where the tests run many times slower than the clock, as
// they do on an emulated processor and under Valgrind.
inline int Slower() {
  const char * by = std::getenv("GHSRV_TEST_SLOW");
  const int n = by != nullptr ? std::atoi(by) : 1;
  return n > 0 ? n : 1;
}

// Valgrind keeps the limit on descriptors itself, and calls what is on a stack
// and was not written there uninitialized: a test that needs either skips.
inline bool UnderValgrind() {
  const char * preload = std::getenv("LD_PRELOAD");
  return preload != nullptr && std::strstr(preload, "vgpreload") != nullptr;
}

// How a read ended.
enum class End { kData, kClosed, kReset, kTimeout };

// A blocking client. Every read has a deadline, so a server that never
// answers fails the test instead of hanging it.
struct Client {
  Fd fd = kNoFd;
  std::string got; // every byte read so far
  bool closed = false;
  bool reset = false;

  Client() = default;
  Client(const Client &) = delete;
  Client & operator=(const Client &) = delete;
  ~Client() {
    Close();
  }

  // When set before Connect, the receive buffer asked for: a small one makes
  // a server's writes meet a full socket sooner.
  int rcvbuf = 0;

  bool Connect(uint16_t port) {
    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd == kNoFd) {
      return false;
    }
    if (rcvbuf > 0) {
      (void)setsockopt(fd, SOL_SOCKET, SO_RCVBUF,
          reinterpret_cast<const char *>(&rcvbuf), sizeof rcvbuf);
    }
    struct sockaddr_in sin;
    std::memset(&sin, 0, sizeof sin);
    sin.sin_family = AF_INET;
    sin.sin_port = htons(port);
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    return connect(fd, reinterpret_cast<struct sockaddr *>(&sin), sizeof sin)
        == 0;
  }

  // The client's own address, as the server sees it.
  bool LocalAddress(GCU_Socket_Address * out) const {
    struct sockaddr_in sin;
    socklen_t len = sizeof sin;
    if (getsockname(fd, reinterpret_cast<struct sockaddr *>(&sin), &len)
        != 0) {
      return false;
    }
    std::memset(out, 0, sizeof *out);
    out->family = GCU_SOCKET_IPV4;
    out->port = ntohs(sin.sin_port);
    std::memcpy(out->bytes, &sin.sin_addr, 4);
    return true;
  }

  bool Send(const std::string & text) {
    size_t at = 0;
    while (at < text.size()) {
      int n = static_cast<int>(send(fd, text.data() + at,
          static_cast<int>(text.size() - at), kSendFlags));
      if (n <= 0) {
        return false;
      }
      at += static_cast<size_t>(n);
    }
    return true;
  }

  void ShutWrite() {
#ifdef _WIN32
    shutdown(fd, SD_SEND);
#else
    shutdown(fd, SHUT_WR);
#endif
  }

  // Closes with a reset instead of a FIN.
  void Reset() {
    struct linger hard;
    hard.l_onoff = 1;
    hard.l_linger = 0;
    (void)setsockopt(fd, SOL_SOCKET, SO_LINGER,
        reinterpret_cast<const char *>(&hard), sizeof hard);
    Close();
  }

  void Close() {
    if (fd != kNoFd) {
      CloseFd(fd);
      fd = kNoFd;
    }
  }

  // Reads what is there, waiting up to @p ms for the first byte.
  End ReadSome(int ms) {
    PollStruct p;
    p.fd = fd;
    p.events = POLLIN;
    p.revents = 0;
    if (PollFd(&p, ms) <= 0) {
      return End::kTimeout;
    }
    char buf[65536];
    int n = static_cast<int>(recv(fd, buf, sizeof buf, 0));
    if (n > 0) {
      got.append(buf, static_cast<size_t>(n));
      return End::kData;
    }
    if (n == 0) {
      closed = true;
      return End::kClosed;
    }
    if (ResetError()) {
      reset = true;
      return End::kReset;
    }
    closed = true;
    return End::kClosed;
  }

  // Reads until @p done says the bytes so far are enough, the server
  // closes, or @p ms passes in all, times Slower().
  bool ReadUntil(const std::function<bool(const std::string &)> & done,
      int ms = 10000) {
    auto end = std::chrono::steady_clock::now() +
        std::chrono::milliseconds(ms * Slower());
    while (!done(got)) {
      auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
          end - std::chrono::steady_clock::now())
                      .count();
      if (left <= 0) {
        return false;
      }
      End e = ReadSome(static_cast<int>(left));
      if (e != End::kData) {
        return done(got);
      }
    }
    return true;
  }

  // Reads until the server closes (or resets) the connection.
  bool ReadToEnd(int ms = 10000) {
    auto end = std::chrono::steady_clock::now() +
        std::chrono::milliseconds(ms * Slower());
    for (;;) {
      auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
          end - std::chrono::steady_clock::now())
                      .count();
      if (left <= 0) {
        return false;
      }
      End e = ReadSome(static_cast<int>(left));
      if (e == End::kClosed || e == End::kReset) {
        return true;
      }
      if (e == End::kTimeout) {
        return false;
      }
    }
  }
};

// The number of complete responses in @p s that declare their length.
inline size_t CompleteResponses(const std::string & s) {
  size_t count = 0;
  size_t at = 0;
  for (;;) {
    size_t head_end = s.find("\r\n\r\n", at);
    if (head_end == std::string::npos) {
      return count;
    }
    size_t length = 0;
    size_t cl = s.find("Content-Length: ", at);
    if (cl != std::string::npos && cl < head_end) {
      length = std::stoul(s.substr(cl + 16));
    }
    size_t end = head_end + 4 + length;
    if (end > s.size()) {
      return count;
    }
    count++;
    at = end;
  }
}

inline bool HasResponses(const std::string & s, size_t n) {
  return CompleteResponses(s) >= n;
}

// The complete responses in @p s that declare their length, as head and
// body; an incomplete one at the end is left out.
struct Response {
  std::string head;
  std::string body;
};
inline std::vector<Response> SplitResponses(const std::string & s) {
  std::vector<Response> out;
  size_t at = 0;
  for (;;) {
    size_t head_end = s.find("\r\n\r\n", at);
    if (head_end == std::string::npos) {
      return out;
    }
    size_t length = 0;
    size_t cl = s.find("Content-Length: ", at);
    if (cl != std::string::npos && cl < head_end) {
      length = std::stoul(s.substr(cl + 16));
    }
    size_t end = head_end + 4 + length;
    if (end > s.size()) {
      return out;
    }
    out.push_back({s.substr(at, head_end - at), s.substr(head_end + 4, length)});
    at = end;
  }
}

// The requests the handler is given, carried to the test's thread.
struct Inbox {
  std::mutex lock;
  std::condition_variable cv;
  std::deque<GHSRV_Request *> requests;

  void Put(GHSRV_Request * r) {
    std::lock_guard<std::mutex> g(lock);
    requests.push_back(r);
    cv.notify_all();
  }

  GHSRV_Request * Take(int ms = 10000) {
    std::unique_lock<std::mutex> g(lock);
    if (!cv.wait_for(g, std::chrono::milliseconds(ms),
            [&] { return !requests.empty(); })) {
      return nullptr;
    }
    GHSRV_Request * r = requests.front();
    requests.pop_front();
    return r;
  }
};

// A server on one thread of its own, listening on 127.0.0.1. The handler
// is @p on_request when set, and otherwise puts each request in the inbox.
struct Server {
  GHSRV_ServerConfig config;
  GHSRV_Server * server = nullptr;
  GNIO_Listener * listener = nullptr;
  uint16_t port = 0;
  Inbox inbox;
  std::function<void(GHSRV_Request *)> on_request;
  bool stopped = false;
  int threads = 1; // the server's own threads, each with a loop
  bool observe = true;       // reports to `reports`; else config.observe's
  bool include_path = false; // and with the path
  reports::Collector reports;
  // Runs between the server's creation and its threads, for a test that
  // sets up what only a made server can be given.
  std::function<void(GHSRV_Server *)> after_create;
  // With `threads` 0 the test runs the loops itself: this runs after the
  // server is made and before it listens, and is where a test attaches them.
  std::function<void(GHSRV_Server *)> before_listen;
  // A WebSocket handler, used when it names a hook.
  GHSRV_WsConfig websocket = {nullptr, nullptr, nullptr};

  Server() {
    ghsrv_server_config_default(&config);
    config.handler = [](GHSRV_Request * r, void * u) {
      Server * self = static_cast<Server *>(u);
      if (self->on_request) {
        self->on_request(r);
      } else {
        self->inbox.Put(r);
      }
    };
    config.handler_user = this;
  }

  // Makes it, runs it and listens; @p listener_config may be NULL.
  void Start(const GHSRV_ListenerConfig * listener_config = nullptr) {
    config.websocket = websocket.upgrade != nullptr ? &websocket : nullptr;
    if (observe) {
      config.observe = reports.Config(include_path);
    }
    ASSERT_EQ(ghsrv_server_create(&config, &server), GHSRV_OK);
    if (after_create) {
      after_create(server);
    }
    if (threads > 0) {
      ASSERT_EQ(ghsrv_server_run_threads(server, threads), GHSRV_OK);
    }
    if (before_listen) {
      before_listen(server);
    }
    GCU_Socket_Address a;
    ASSERT_EQ(gcu_socket_address_loopback(&a, GCU_SOCKET_IPV4, 0),
        GCU_SOCKET_OK);
    ASSERT_EQ(ghsrv_server_listen(server, &a, listener_config, &listener),
        GHSRV_OK);
    GCU_Socket_Address bound;
    ASSERT_EQ(gnio_listener_address(listener, &bound), GNIO_OK);
    port = bound.port;
  }

  GHSRV_ServerStats Stats() {
    GHSRV_ServerStats st;
    std::memset(&st, 0, sizeof st);
    EXPECT_EQ(ghsrv_server_stats(server, &st), GHSRV_OK);
    return st;
  }

  // Stops (once) and waits for the server's thread.
  void StopAndJoin(uint64_t drain_ms = 0) {
    if (!stopped) {
      EXPECT_EQ(ghsrv_server_stop(server, drain_ms), GHSRV_OK);
      EXPECT_EQ(ghsrv_server_join(server), GHSRV_OK);
      stopped = true;
    }
  }

  // Of a server with no connection left: its reports and its counts agree.
  void ExpectReported() {
    const GHSRV_ServerStats st = Stats();
    if (observe && st.connections == 0) {
      reports.ExpectMatches(st.counts);
    }
  }

  ~Server() {
    if (server == nullptr) {
      return;
    }
    StopAndJoin();
    std::deque<GHSRV_Request *> left;
    {
      std::lock_guard<std::mutex> g(inbox.lock);
      left.swap(inbox.requests);
    }
    for (GHSRV_Request * r : left) {
      ghsrv_request_release(r);
    }
    ExpectReported();
    size_t outstanding = 0;
    EXPECT_EQ(counts::Destroy(server, &outstanding), GHSRV_OK)
        << outstanding << " still held";
  }
};

// A loop of the application's own, run on a thread of the test's: made and
// attached there (an attach must come from the loop's thread), run until a
// posted record stops it, then destroyed and detached there.
struct AppLoop {
  GCU_Loop * loop = nullptr;
  GNIO_Loop * handle = nullptr;
  std::thread thread;
  std::mutex lock;
  std::condition_variable cv;
  bool attached = false;
  GHSRV_Result attach_result = GHSRV_ERR_INTERNAL;
  GCU_Loop_Op stop_op;
  GNIO_Result detach_result = GNIO_ERR_INTERNAL;

  void Start(GHSRV_Server * s) {
    thread = std::thread([this, s] {
      GCU_Loop * l = nullptr;
      GHSRV_Result r = GHSRV_ERR_INTERNAL;
      if (gcu_loop_create(&l, nullptr) == GCU_LOOP_OK) {
        r = ghsrv_server_attach_loop(s, l, &handle);
      }
      {
        std::lock_guard<std::mutex> g(lock);
        loop = l;
        attach_result = r;
        attached = true;
      }
      cv.notify_all();
      if (l == nullptr) {
        return;
      }
      (void)gcu_loop_run(l);
      (void)gcu_loop_destroy(l);
      detach_result = gnio_server_detach_loop(handle);
    });
    std::unique_lock<std::mutex> g(lock);
    cv.wait(g, [this] { return attached; });
  }

  // Stops the loop from this thread, and waits for its thread.
  void StopAndJoin() {
    if (!thread.joinable()) {
      return;
    }
    if (loop != nullptr) {
      gcu_loop_op_init(&stop_op, [](GCU_Loop_Op *, void * u) {
        (void)gcu_loop_stop(static_cast<GCU_Loop *>(u));
      }, loop);
      EXPECT_EQ(gcu_loop_post(loop, &stop_op), GCU_LOOP_OK);
    }
    thread.join();
  }

  ~AppLoop() {
    StopAndJoin();
  }
};

} // namespace loopback

#endif // GHSRV_TESTS_LOOPBACK_H
