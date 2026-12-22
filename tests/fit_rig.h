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
 * @file fit_rig.h
 *
 * The fit example over real sockets: its application, a server it serves, and
 * the log, which goes to a file the tests read.
 */

#ifndef GHOTI_IO_GHSRV_TESTS_FIT_RIG_H
#define GHOTI_IO_GHSRV_TESTS_FIT_RIG_H

#include <gtest/gtest.h>

#include <ghoti.io/cutil/fiber.h>

#include <atomic>

namespace fitrig {

/** The fibers the example made that it has not destroyed, and how many of the
 *  next it asks for it is refused. */
inline std::atomic<long> fibers_live{0};
inline std::atomic<int> fibers_refused{0};

inline GCU_Fiber_Result FiberCreate(GCU_Fiber ** out, GCU_Fiber_Entry fn,
    void * user_data, size_t stack, const GCU_Allocator * allocator) {
  if (fibers_refused.load() > 0) {
    fibers_refused--;
    return GCU_FIBER_ERR_OOM;
  }
  const GCU_Fiber_Result r =
      gcu_fiber_create(out, fn, user_data, stack, allocator);
  fibers_live += r == GCU_FIBER_OK;
  return r;
}

inline GCU_Fiber_Result FiberDestroy(GCU_Fiber * fiber) {
  const GCU_Fiber_Result r = gcu_fiber_destroy(fiber);
  fibers_live -= r == GCU_FIBER_OK;
  return r;
}

} // namespace fitrig

// cutil's own names are macros, which are had again after the example.
#pragma push_macro("gcu_fiber_create")
#pragma push_macro("gcu_fiber_destroy")
#undef gcu_fiber_create
#undef gcu_fiber_destroy
#define gcu_fiber_create fitrig::FiberCreate
#define gcu_fiber_destroy fitrig::FiberDestroy
#include "../examples/fit.h"
#pragma pop_macro("gcu_fiber_create")
#pragma pop_macro("gcu_fiber_destroy")

#include "loopback.h"
#include "ws_sock.h"

#include <cstdio>
#include <memory>
#include <string>
#include <vector>

namespace fitrig {

using loopback::Client;
using loopback::Response;
using wssock::WaitFor;

/** Not random, and never the same twice. */
inline int Random(void * out, size_t len) {
  static std::atomic<unsigned> given{0};
  const unsigned n = ++given;
  for (size_t i = 0; i < len; i++) {
    static_cast<uint8_t *>(out)[i] =
        static_cast<uint8_t>(i < 4 ? n >> (8 * i) : 0xa0 + i);
  }
  return 1;
}

inline const FitTenant kTenants[] = {
    {"one.test", "first"}, {"Two.Test", "second"}, {"[::1]", "third"}};

struct Site {
  FitConfig config{};
  FitApp app{};
  std::unique_ptr<loopback::Server> srv = std::make_unique<loopback::Server>();
  std::FILE * log = std::tmpfile();
  Log * writer = nullptr; // of the log; made when it is wanted
  size_t loops = 1;
  bool made = false;
  bool stopped = false;
  GCU_Socket_Address stats_at{};

  Site() {
    config.fibers_max = 64;
    config.fibers_per_client = 64;
    config.tenants = kTenants;
    config.tenant_count = 3;
    config.random = Random;
  }

  // Has what is logged from here on written to the file.
  void OpenLog() {
    if (writer == nullptr) {
      writer = log_open(log);
      ASSERT_NE(writer, nullptr);
      config.log = app.config.log = writer;
    }
  }

  // And all of it there.
  void CloseLog() {
    if (writer != nullptr) {
      EXPECT_EQ(log_close(writer, 20000), 1);
      writer = nullptr;
      config.log = app.config.log = nullptr;
    }
  }

  void Start(const GHSRV_ListenerConfig * listener = nullptr) {
    ASSERT_NE(log, nullptr);
    OpenLog();
    ASSERT_EQ(fit_init(&app, &config, &srv->config), 1);
    made = true;
    srv->websocket = *srv->config.websocket;
    srv->observe = false; // the application's own hooks
    srv->threads = 0;
    srv->before_listen = [this](GHSRV_Server * server) {
      ASSERT_EQ(fit_start(&app, server, loops), 1);
    };
    srv->Start(listener);
  }

  size_t Fibers() const {
    return gcu_atomic_size_load(&app.fibers);
  }

  // Stops the server and its loops; what the tests ask of the counts after
  // it is final.
  void Stop(uint64_t drain_ms = 0) {
    if (made && !stopped) {
      stopped = true;
      fit_stop(&app, drain_ms);
      fit_stats_stop(&app); // which fit_stop() has done
      srv->stopped = true;
    }
  }

  // Where the counts are served from now on.
  uint16_t StatsPort() {
    if (app.stats == nullptr) {
      EXPECT_EQ(fit_stats_start(&app, 0, &stats_at), GHSRV_OK);
    }
    return stats_at.port;
  }

  // What has been logged, once nothing is still to write.
  std::string Logged() {
    EXPECT_TRUE(stopped || !made) << "the server is still writing";
    CloseLog();
    std::string all;
    std::fseek(log, 0, SEEK_END);
    all.resize(static_cast<size_t>(std::ftell(log)));
    std::rewind(log);
    const size_t n = std::fread(all.data(), 1, all.size(), log);
    EXPECT_EQ(n, all.size());
    return all;
  }

  // The log's lines of one kind. The server is stopped first, so that no
  // other thread is writing it and every line is there.
  std::vector<std::string> Lines(const std::string & kind) {
    Stop();
    std::vector<std::string> found;
    const std::string all = Logged();
    for (size_t at = 0; at < all.size();) {
      const size_t end = all.find('\n', at);
      if (end == std::string::npos) {
        ADD_FAILURE() << "a line is not finished: " << all.substr(at);
        break;
      }
      const std::string line = all.substr(at, end - at);
      if (line.rfind(kind + " ", 0) == 0) {
        found.push_back(line);
      }
      at = end + 1;
    }
    return found;
  }

  ~Site() {
    Stop();
    if (made) {
      EXPECT_EQ(Fibers(), 0u) << "[check: fit-fibers-end]";
      if (srv->server != nullptr) {
        EXPECT_EQ(srv->Stats().requests, 0u);
      }
    }
    srv.reset();
    CloseLog();
    if (made) {
      fit_free(&app);
    }
    if (log != nullptr) {
      std::fclose(log);
    }
  }
};

/** A request on a connection of its own, and its whole response. */
inline std::string Request(const std::string & line, const std::string & host,
    const std::string & fields = "", const std::string & content = "") {
  return line + " HTTP/1.1\r\nHost: " + host + "\r\n" + fields +
      (content.empty()
              ? ""
              : "Content-Length: " + std::to_string(content.size()) + "\r\n") +
      "\r\n" + content;
}

/** Sends @p text and takes one response; "" for a head when there is none. */
inline Response Ask(uint16_t port, const std::string & text) {
  Client c;
  Response none;
  if (!c.Connect(port) || !c.Send(text) ||
      !c.ReadUntil([&](const std::string & g) {
        const size_t head = g.find("\r\n\r\n");
        // A response to HEAD says a length and has nothing.
        return head != std::string::npos &&
            (text.rfind("HEAD ", 0) == 0 || loopback::HasResponses(g, 1));
      })) {
    ADD_FAILURE() << "no response to " << text.substr(0, text.find('\r'))
                  << ": " << c.got;
    return none;
  }
  const size_t head = c.got.find("\r\n\r\n");
  return {c.got.substr(0, head), c.got.substr(head + 4)};
}

inline int Status(const Response & r) {
  return r.head.size() > 12 ? std::stoi(r.head.substr(9, 3)) : 0;
}

/** The value of a field; "" for none. */
inline std::string Field(const Response & r, const std::string & name) {
  const std::string find = "\r\n" + name + ": ";
  const size_t at = r.head.find(find);
  if (at == std::string::npos) {
    return "";
  }
  const size_t from = at + find.size();
  return r.head.substr(from, r.head.find("\r\n", from) - from);
}

} // namespace fitrig

#endif // GHOTI_IO_GHSRV_TESTS_FIT_RIG_H
