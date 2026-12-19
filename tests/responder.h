/**
 * @file
 *
 * A plain-HTTP responder on 127.0.0.1 for the revocation tests: it reads a
 * request head, hands the request line to the test's function, and writes
 * what that returns, then closes. It counts the connections it accepted and
 * keeps every request line, so a test can say what was asked and how often,
 * and that something was never asked.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#ifndef GHOTI_IO_GHSRV_TESTS_RESPONDER_H
#define GHOTI_IO_GHSRV_TESTS_RESPONDER_H

#include "loopback.h"

#include <fcntl.h>

#include <atomic>
#include <functional>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace responder {

struct Responder {
  // What to send for a request line; "\x01hold" holds the connection open
  // and sends nothing until the responder is stopped. An answer that ends in
  // "\x01hold" is sent up to there and then held: the head of a response
  // that never ends.
  std::function<std::string(const std::string &)> answer;
  loopback::Fd listener = loopback::kNoFd;
  uint16_t port = 0;
  std::atomic<int> accepted{0};
  // Held connections the peer (the server's fetcher) closed on its own.
  std::atomic<int> peer_closed{0};
  std::atomic<bool> stop{false};
  std::mutex lock;
  std::vector<std::string> lines;
  std::vector<std::string> heads; // whole request heads
  std::thread thread;
  std::vector<std::thread> workers;

  static std::string Ok(const std::string & body) {
    return "HTTP/1.1 200 OK\r\nContent-Length: " + std::to_string(body.size()) +
        "\r\nConnection: close\r\n\r\n" + body;
  }

  bool Start() {
    listener = socket(AF_INET, SOCK_STREAM, 0);
    if (listener == loopback::kNoFd) {
      return false;
    }
    struct sockaddr_in sin;
    std::memset(&sin, 0, sizeof sin);
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t len = sizeof sin;
    if (bind(listener, reinterpret_cast<struct sockaddr *>(&sin), sizeof sin) !=
            0 ||
        listen(listener, 64) != 0 ||
        getsockname(listener, reinterpret_cast<struct sockaddr *>(&sin),
            &len) != 0) {
      return false;
    }
    port = ntohs(sin.sin_port);
    thread = std::thread([this] { Accept(); });
    return true;
  }

  std::vector<std::string> Lines() {
    std::lock_guard<std::mutex> g(lock);
    return lines;
  }
  std::vector<std::string> Heads() {
    std::lock_guard<std::mutex> g(lock);
    return heads;
  }
  int Count(const std::string & part) {
    int n = 0;
    for (const std::string & l : Lines()) {
      if (l.find(part) != std::string::npos) {
        n++;
      }
    }
    return n;
  }

  void Accept() {
    while (!stop.load()) {
      loopback::PollStruct p;
      p.fd = listener;
      p.events = POLLIN;
      p.revents = 0;
      if (loopback::PollFd(&p, 20) <= 0) {
        continue;
      }
      loopback::Fd fd = accept(listener, nullptr, nullptr);
      if (fd == loopback::kNoFd) {
        continue;
      }
      accepted++;
      workers.emplace_back([this, fd] { Serve(fd); });
    }
  }

  void Serve(loopback::Fd fd) {
    std::string in;
    char buf[4096];
    while (in.find("\r\n\r\n") == std::string::npos && !stop.load()) {
      loopback::PollStruct p;
      p.fd = fd;
      p.events = POLLIN;
      p.revents = 0;
      if (loopback::PollFd(&p, 20) <= 0) {
        continue;
      }
      int n = static_cast<int>(recv(fd, buf, sizeof buf, 0));
      if (n <= 0) {
        loopback::CloseFd(fd);
        return;
      }
      in.append(buf, static_cast<size_t>(n));
    }
    if (in.find("\r\n\r\n") != std::string::npos) {
      std::string line = in.substr(0, in.find("\r\n"));
      {
        std::lock_guard<std::mutex> g(lock);
        lines.push_back(line);
        heads.push_back(in.substr(0, in.find("\r\n\r\n") + 4));
      }
      std::string out = answer ? answer(line) : std::string();
      static const std::string kHold = "\x01hold";
      const bool hold = out.size() >= kHold.size() &&
          out.compare(out.size() - kHold.size(), kHold.size(), kHold) == 0;
      if (hold) {
        out.resize(out.size() - kHold.size());
      }
      size_t at = 0;
      while (at < out.size()) {
        int n = static_cast<int>(send(
            fd, out.data() + at, static_cast<int>(out.size() - at),
            MSG_NOSIGNAL));
        if (n <= 0) {
          break;
        }
        at += static_cast<size_t>(n);
      }
      if (hold) {
        while (!stop.load()) {
          loopback::PollStruct p;
          p.fd = fd;
          p.events = POLLIN;
          p.revents = 0;
          if (loopback::PollFd(&p, 20) > 0) {
            char b[256];
            int n = static_cast<int>(recv(fd, b, sizeof b, 0));
            if (n <= 0) {
              peer_closed++;
              break;
            }
          }
        }
      }
    }
    loopback::CloseFd(fd);
  }

  ~Responder() {
    stop = true;
    if (thread.joinable()) {
      thread.join();
    }
    for (std::thread & t : workers) {
      t.join();
    }
    if (listener != loopback::kNoFd) {
      loopback::CloseFd(listener);
    }
  }
};

// A listener whose queue is full, so that a connect to it hangs: the SYN is
// dropped, and nothing answers until the connect's own clock. For a test of a
// dial that is stuck in connecting.
struct Blackhole {
  loopback::Fd listener = loopback::kNoFd;
  uint16_t port = 0;
  std::vector<loopback::Fd> fillers;

  bool Start() {
    listener = socket(AF_INET, SOCK_STREAM, 0);
    if (listener == loopback::kNoFd) {
      return false;
    }
    struct sockaddr_in sin;
    std::memset(&sin, 0, sizeof sin);
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t len = sizeof sin;
    if (bind(listener, reinterpret_cast<struct sockaddr *>(&sin), sizeof sin) !=
            0 ||
        listen(listener, 0) != 0 ||
        getsockname(listener, reinterpret_cast<struct sockaddr *>(&sin),
            &len) != 0) {
      return false;
    }
    port = ntohs(sin.sin_port);
    // Connect until one does not complete: the queue is then full.
    for (int i = 0; i < 16; i++) {
      loopback::Fd fd = socket(AF_INET, SOCK_STREAM, 0);
      if (fd == loopback::kNoFd) {
        return false;
      }
      int flags = fcntl(fd, F_GETFL, 0);
      (void)fcntl(fd, F_SETFL, flags | O_NONBLOCK);
      struct sockaddr_in to = sin;
      (void)connect(fd, reinterpret_cast<struct sockaddr *>(&to), sizeof to);
      fillers.push_back(fd);
      loopback::PollStruct p;
      p.fd = fd;
      p.events = POLLOUT;
      p.revents = 0;
      if (loopback::PollFd(&p, 150) == 0) {
        return true;
      }
    }
    return false;
  }

  ~Blackhole() {
    for (loopback::Fd fd : fillers) {
      loopback::CloseFd(fd);
    }
    if (listener != loopback::kNoFd) {
      loopback::CloseFd(listener);
    }
  }
};

} // namespace responder

#endif // GHOTI_IO_GHSRV_TESTS_RESPONDER_H
