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

#include <atomic>
#include <functional>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace responder {

struct Responder {
  // What to send for a request line; "\x01hold" holds the connection open
  // and sends nothing until the responder is stopped.
  std::function<std::string(const std::string &)> answer;
  loopback::Fd listener = loopback::kNoFd;
  uint16_t port = 0;
  std::atomic<int> accepted{0};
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
      if (out == "\x01hold") {
        while (!stop.load()) {
          loopback::PollStruct p;
          p.fd = fd;
          p.events = POLLIN;
          p.revents = 0;
          (void)loopback::PollFd(&p, 20);
        }
      } else if (!out.empty()) {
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

} // namespace responder

#endif // GHOTI_IO_GHSRV_TESTS_RESPONDER_H
