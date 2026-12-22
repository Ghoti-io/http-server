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
 * A server whose loop a thread of the test runs, and fibers on it: what every
 * fiber test is made of.
 */

#ifndef GHOTI_IO_GHSRV_TESTS_FIBER_RIG_H
#define GHOTI_IO_GHSRV_TESTS_FIBER_RIG_H

#include <gtest/gtest.h>

#include "counts.h"
#include "counting_allocator.h"
#include "tls_loopback.h"
#include "ws_sock.h"

#include <ghoti.io/http-server/fiber.h>

#include <ghoti.io/cutil/fiber.h>
#include <ghoti.io/net/budget.h>

#include <atomic>
#include <chrono>
#include <cstring>
#include <functional>
#include <memory>
#include <set>
#include <string>
#include <thread>
#include <vector>

namespace fiberrig {

// The loop scheduler, watched: every wake must be of a fiber that is parked,
// and a park may be made to return early, as a scheduler's may.
struct Scheduler {
  GNIO_FiberScheduler inner{};
  GNIO_FiberScheduler mine{};
  std::set<GNIO_FiberPark *> parked; // the loop's thread only
  std::atomic<int> parks{0};
  std::atomic<int> wakes{0};
  std::atomic<int> stray_wakes{0};
  std::thread::id owner;           // the loop's, which alone may wake
  std::atomic<int> foreign_wakes{0};
  std::atomic<int> early{0};   // parks still to cut short
  std::atomic<int> fail{0};    // a result to answer the next park with

  // On the thread that runs @p loop.
  void Make(GCU_Loop * loop) {
    owner = std::this_thread::get_id();
    ASSERT_EQ(gnio_fiber_scheduler_loop(loop, &inner), GNIO_OK);
    mine.ctx = this;
    mine.park = [](void * c, GNIO_FiberPark * p, uint64_t delay) {
      Scheduler * s = static_cast<Scheduler *>(c);
      s->parks++;
      const int refuse = s->fail.exchange(0);
      if (refuse != 0) {
        return static_cast<GNIO_Result>(refuse);
      }
      if (s->early.load() > 0) {
        s->early--;
        return GNIO_OK; // back at once, woken by nobody
      }
      s->parked.insert(p);
      const GNIO_Result r = s->inner.park(s->inner.ctx, p, delay);
      s->parked.erase(p);
      return r;
    };
    mine.wake = [](void * c, GNIO_FiberPark * p) {
      Scheduler * s = static_cast<Scheduler *>(c);
      s->wakes++;
      if (std::this_thread::get_id() != s->owner) {
        s->foreign_wakes++;
        return;
      }
      if (s->parked.count(p) == 0) {
        s->stray_wakes++;
        return;
      }
      s->inner.wake(s->inner.ctx, p);
    };
  }
};

// A server on one loop, which a thread of the rig's runs. Fibers are made and
// freed on that thread.
struct FiberServer {
  loopback::Server srv;
  GCU_Loop * loop = nullptr;
  std::thread thread;
  Scheduler sched;
  GHSRV_FiberEnv env{};
  size_t stack = 256 * 1024;
  std::atomic<int> running{0}; // fibers not finished
  std::atomic<int> handlers_on_fiber{0};
  std::function<void(GHSRV_Request *)> serve; // run on a fiber of its own
  std::vector<GCU_Fiber *> fibers;             // the loop's thread
  GCU_Loop_Op stop_op{};
  std::atomic<bool> ready{false};
  GNIO_Loop * handle = nullptr;  // the server's, for the loop

  struct Body {
    FiberServer * self;
    std::function<void()> fn;
    std::unique_ptr<Body> hold;
  };
  std::vector<std::unique_ptr<Body>> bodies;
  bool stopped = false;

  // Makes a fiber for @p fn and runs it until it first parks. On the loop's
  // thread.
  void Go(std::function<void()> fn) {
    bodies.push_back(std::make_unique<Body>());
    Body * b = bodies.back().get();
    b->self = this;
    b->fn = std::move(fn);
    GCU_Fiber * f = nullptr;
    ASSERT_EQ(gcu_fiber_create(&f,
                  [](void * u) {
                    Body * body = static_cast<Body *>(u);
                    body->fn();
                    body->self->running--;
                  },
                  b, stack, nullptr),
        GCU_FIBER_OK);
    fibers.push_back(f);
    running++;
    ASSERT_EQ(gcu_fiber_switch_to(f), GCU_FIBER_OK);
  }

  // A fiber for each request, unless the test hands them out itself. The
  // loop is made, attached, run and destroyed on the one thread, which is
  // what `cutil` requires of a loop.
  void Start(const GHSRV_ListenerConfig * listener = nullptr) {
    srv.threads = 0;
    srv.before_listen = [this](GHSRV_Server * s) {
      ASSERT_EQ(ghsrv_server_attach_loop(s, loop, &handle), GHSRV_OK);
    };
    if (!srv.on_request) {
      srv.on_request = [this](GHSRV_Request * r) {
        if (gcu_fiber_current() != nullptr) {
          handlers_on_fiber++;
        }
        Go([this, r] {
          if (serve) {
            serve(r);
          }
          ghsrv_request_release(r);
        });
      };
    }
    thread = std::thread([this, listener] {
      EXPECT_EQ(gcu_loop_create(&loop, nullptr), GCU_LOOP_OK);
      sched.Make(loop);
      env.scheduler = &sched.mine;
      env.loop = loop;
      srv.Start(listener);
      ready = true;
      (void)gcu_loop_run(loop);
      for (GCU_Fiber * f : fibers) {
        EXPECT_TRUE(gcu_fiber_is_finished(f)) << "a fiber was left parked";
        (void)gcu_fiber_destroy(f);
      }
      fibers.clear();
      EXPECT_EQ(gcu_loop_destroy(loop), GCU_LOOP_OK);
      if (handle != nullptr) {
        EXPECT_EQ(gnio_server_detach_loop(handle), GNIO_OK);
      }
    });
    ASSERT_TRUE(wssock::WaitFor([this] { return ready.load(); }));
  }

  // Runs @p fn on the loop's thread, off any fiber, and waits for it.
  void OnLoop(std::function<void()> fn) {
    struct Run {
      GCU_Loop_Op op{};
      std::function<void()> fn;
      std::atomic<bool> done{false};
    } run;
    run.fn = std::move(fn);
    gcu_loop_op_init(&run.op, [](GCU_Loop_Op *, void * u) {
      Run * self = static_cast<Run *>(u);
      self->fn();
      self->done = true;
    }, &run);
    ASSERT_EQ(gcu_loop_post(loop, &run.op), GCU_LOOP_OK);
    ASSERT_TRUE(wssock::WaitFor([&] { return run.done.load(); }));
  }

  bool Idle(int ms = 10000) {
    return wssock::WaitFor([this] { return running.load() == 0; }, ms);
  }

  // Stops the server and waits for every fiber; the loop goes on running.
  void Stop() {
    if (!thread.joinable() || stopped) {
      return;
    }
    stopped = true;
    srv.StopAndJoin(0);
    EXPECT_TRUE(Idle()) << running.load() << " fibers still running";
    EXPECT_TRUE(wssock::WaitFor(
        [this] { return srv.Stats().connections == 0; }));
  }

  // Takes the loop back from a stopped server, on the loop's thread, so
  // that the server no longer waits for it.
  void Detach() {
    OnLoop([this] {
      EXPECT_TRUE(handle != nullptr);
      EXPECT_EQ(gnio_server_detach_loop(handle), GNIO_OK);
      handle = nullptr;
    });
  }

  // Stops, releases what the test left in the inbox, destroys the server and
  // ends the loop's thread.
  void Destroy() {
    if (!thread.joinable()) {
      return;
    }
    Stop();
    std::deque<GHSRV_Request *> left;
    {
      std::lock_guard<std::mutex> g(srv.inbox.lock);
      left.swap(srv.inbox.requests);
    }
    for (GHSRV_Request * r : left) {
      ghsrv_request_release(r);
    }
    gcu_loop_op_init(&stop_op, [](GCU_Loop_Op *, void * u) {
      (void)gcu_loop_stop(static_cast<GCU_Loop *>(u));
    }, loop);
    EXPECT_EQ(gcu_loop_post(loop, &stop_op), GCU_LOOP_OK);
    thread.join();
    srv.ExpectReported();
    size_t open = 0;
    EXPECT_EQ(counts::Destroy(srv.server, &open), GHSRV_OK)
        << open << " still held";
    srv.server = nullptr;
    EXPECT_EQ(sched.stray_wakes.load(), 0) << "[check: fiber-stray-wake]";
    EXPECT_EQ(handlers_on_fiber.load(), 0) << "[check: fiber-handler-stack]";
  }

  ~FiberServer() {
    Destroy();
  }
};

// A loop of the test's own on a thread of its own, and fibers on it: for a
// fiber that is not on its connection's loop.
struct OtherLoop {
  GCU_Loop * loop = nullptr;
  std::thread thread;
  Scheduler sched;
  GHSRV_FiberEnv env{};
  std::atomic<int> running{0};
  std::atomic<bool> ready{false};
  std::vector<GCU_Fiber *> fibers; // the loop's thread
  GCU_Loop_Op stop_op{};

  struct Start {
    OtherLoop * self;
    std::function<void()> fn;
    GCU_Loop_Op op{};
  };

  OtherLoop() {
    thread = std::thread([this] {
      EXPECT_EQ(gcu_loop_create(&loop, nullptr), GCU_LOOP_OK);
      sched.Make(loop);
      env.scheduler = &sched.mine;
      env.loop = loop;
      ready = true;
      (void)gcu_loop_run(loop);
      for (GCU_Fiber * f : fibers) {
        EXPECT_TRUE(gcu_fiber_is_finished(f)) << "a fiber was left parked";
        (void)gcu_fiber_destroy(f);
      }
      EXPECT_EQ(gcu_loop_destroy(loop), GCU_LOOP_OK);
    });
    EXPECT_TRUE(wssock::WaitFor([this] { return ready.load(); }));
  }

  // Runs @p fn on a fiber of this loop's thread. Any thread.
  void Go(std::function<void()> fn) {
    running++;
    Start * start = new Start{this, std::move(fn), {}};
    gcu_loop_op_init(&start->op, [](GCU_Loop_Op *, void * u) {
      Start * s = static_cast<Start *>(u);
      GCU_Fiber * f = nullptr;
      EXPECT_EQ(gcu_fiber_create(&f, [](void * v) {
        Start * mine = static_cast<Start *>(v);
        mine->fn();
        OtherLoop * self = mine->self;
        delete mine;
        self->running--;
      }, s, 256 * 1024, nullptr), GCU_FIBER_OK);
      s->self->fibers.push_back(f);
      EXPECT_EQ(gcu_fiber_switch_to(f), GCU_FIBER_OK);
    }, start);
    EXPECT_EQ(gcu_loop_post(loop, &start->op), GCU_LOOP_OK);
  }

  bool Idle(int ms = 10000) {
    return wssock::WaitFor([this] { return running.load() == 0; }, ms);
  }

  ~OtherLoop() {
    EXPECT_TRUE(Idle());
    gcu_loop_op_init(&stop_op, [](GCU_Loop_Op *, void * u) {
      (void)gcu_loop_stop(static_cast<GCU_Loop *>(u));
    }, loop);
    EXPECT_EQ(gcu_loop_post(loop, &stop_op), GCU_LOOP_OK);
    thread.join();
    EXPECT_EQ(sched.stray_wakes.load(), 0);
  }
};

// The four ways a request arrives.
enum class Way { kH1, kH1Tls, kH2, kH2Tls };
inline const Way kWays[] = {Way::kH1, Way::kH1Tls, Way::kH2, Way::kH2Tls};

inline bool IsTls(Way w) { return w == Way::kH1Tls || w == Way::kH2Tls; }
inline bool IsH2(Way w) { return w == Way::kH2 || w == Way::kH2Tls; }

// A client of one request, whichever way.
struct Peer {
  Way way;
  loopback::Client h1;
  tls_loopback::Client h1tls;
  wssock::H2<wssock::PlainLink> h2;
  wssock::H2<wssock::TlsLink> h2tls;

  explicit Peer(Way w) : way(w) {}
  std::string authority = "toy.test";

  bool Connect(uint16_t port) {
    if (IsTls(way)) {
      authority = "toy.test:" + std::to_string(port);
    }
    switch (way) {
    case Way::kH1:
      return h1.Connect(port);
    case Way::kH1Tls: {
      tls_loopback::Offer o;
      o.name = "toy.test";
      return h1tls.Connect(port, o);
    }
    case Way::kH2:
      return h2.Start(port);
    default:
      return h2tls.Start(port);
    }
  }

  // The head of a POST whose content follows.
  bool Head(size_t length, const std::string & path = "/a") {
    if (!IsH2(way)) {
      const std::string s = "POST " + path +
          " HTTP/1.1\r\nHost: " + authority + "\r\nContent-Length: " +
          std::to_string(length) + "\r\n\r\n";
      return way == Way::kH1 ? h1.Send(s) : h1tls.Send(s);
    }
    h2rig::Fields f = {{":method", "POST"},
        {":scheme", IsTls(way) ? "https" : "http"},
        {":authority", authority}, {":path", path}};
    const std::string s = h2rig::Headers(1, f, false);
    return way == Way::kH2 ? h2.Send(s) : h2tls.Send(s);
  }

  bool Content(const std::string & piece, bool end) {
    if (!IsH2(way)) {
      return way == Way::kH1 ? h1.Send(piece) : h1tls.Send(piece);
    }
    const std::string s = h2rig::DataFrames(1, piece, end);
    return way == Way::kH2 ? h2.Send(s) : h2tls.Send(s);
  }

  // Gives the request up.
  void Reset() {
    if (way == Way::kH2) {
      (void)h2.Send(h2rig::Rst(1, 8));
    } else if (way == Way::kH2Tls) {
      (void)h2tls.Send(h2rig::Rst(1, 8));
    } else if (way == Way::kH1) {
      h1.Close();
    } else {
      h1tls.sock.Close();
    }
  }

  template <typename Link>
  static std::string H2Response(wssock::H2<Link> & h, bool * ok) {
    *ok = h.Pump([&] {
      for (const h2rig::Frame & f : h.wire.frames) {
        if (f.stream == 1 && (f.flags & GHTTP_H2_FLAG_END_STREAM) &&
            (f.type == GHTTP_H2_DATA || f.type == GHTTP_H2_HEADERS)) {
          return true;
        }
      }
      return h.wire.reset(1) >= 0;
    });
    std::string out = h.Status(1) + "|" + h.Bytes(1) + "|";
    auto sections = h.wire.Sections(1);
    for (size_t i = 1; i < sections.size(); i++) {
      for (const auto & field : sections[i]) {
        out += field.first + ": " + field.second;
      }
    }
    return out;
  }

  // The whole response: status, content and trailers, as text to search. The
  // response is chunked over HTTP/1.1, as none declares its length.
  std::string Response(bool * ok) {
    if (IsH2(way)) {
      return way == Way::kH2 ? H2Response(h2, ok) : H2Response(h2tls, ok);
    }
    auto ended = [](const std::string & s) {
      const size_t last = s.find("\r\n0\r\n");
      return last != std::string::npos &&
          s.find("\r\n\r\n", last + 3) != std::string::npos;
    };
    *ok = way == Way::kH1
        ? h1.ReadUntil(ended)
        : h1tls.Until([&] { return ended(h1tls.got); });
    return way == Way::kH1 ? h1.got : h1tls.got;
  }
};

}  // namespace fiberrig

#endif // GHOTI_IO_GHSRV_TESTS_FIBER_RIG_H
