/**
 * @file
 *
 * For the scripted tests: one HTTP/1.1 connection driver over `net`'s
 * scripted peer, under a virtual clock, with a real cutil loop for the calls
 * the application posts.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#ifndef GHSRV_TESTS_SCRIPT_RIG_H
#define GHSRV_TESTS_SCRIPT_RIG_H

#include <gtest/gtest.h>

#include <ghoti.io/http-server/http-server.h>

#include "../src/driver/driver_internal.h"
#include "counts.h"
#include "reports.h"

#include <ghoti.io/net/script.h>

#include <cstdint>
#include <cstring>
#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace script_rig {

// Above every timer's period, so no timer is measured from zero.
constexpr uint64_t kStart = 1000000;
constexpr int64_t kWall = 784111777;

inline std::string Get(const std::string & extra = "") {
  return "GET / HTTP/1.1\r\nHost: a\r\n" + extra + "\r\n";
}

inline bool Has(const std::string & s, const std::string & part) {
  return s.find(part) != std::string::npos;
}

inline size_t Count(const std::string & s, const std::string & part) {
  size_t n = 0;
  for (size_t at = s.find(part); at != std::string::npos;
       at = s.find(part, at + 1)) {
    n++;
  }
  return n;
}

inline GHSRV_ResponseHead Sized(uint16_t status, uint64_t length) {
  GHSRV_ResponseHead h{};
  h.status = status;
  h.declares_length = 1;
  h.content_length = length;
  return h;
}

// One connection: a driver over a scripted peer, on a virtual clock, with a
// loop on this thread for what the application posts. The handler keeps
// every request it is given unless the test sets its own.
struct Rig {
  GNIO_VirtualClock * vc = nullptr;
  GCU_Loop * loop = nullptr;
  GNIO_Script * script = nullptr;
  GNIO_Conn * conn = nullptr;
  GHSRV_Driver * d = nullptr;
  GHSRV_Limits limits;
  GHSRV_Timeouts timeouts;
  GNIO_Limits net_limits;
  std::vector<GHSRV_Request *> got;
  std::function<void(GHSRV_Request *)> on_request;
  GCU_Atomic_Size live;
  GCU_Atomic_Size internal;
  GCU_Atomic_Size ws_open;
  GCU_Atomic_Size ws_accepted;
  GHSRV_ServerCounts counted{};
  bool observe = true;       // whether the reports are asked for
  bool include_path = false; // and with the path
  reports::Collector reports;
  GHSRV_Observer observer;
  int ended = 0;
  uint64_t drain_at = 0;
  bool pressed = false; // what the hook reports for the memory budget
  // The driver's allocator (its session and requests too); NULL for the
  // default.
  const GHSRV_Allocator * allocator = nullptr;
  // The settings of the listener that took the connection; NULL for none.
  const GHSRV_ListenerRecord * listener = nullptr;
  // The connection's allocator (its buffers); NULL for the default.
  const GNIO_Allocator * conn_allocator = nullptr;
  // A WebSocket handler; none unless its hook is set.
  GHSRV_WsConfig websocket = {nullptr, nullptr, nullptr};
  GNIO_EndReason end_reason = GNIO_END_OPEN;
  uint64_t deadline_timeouts = 0; // on_timeout(DEADLINE) calls
  uint64_t ticks_at_end = 0;      // the driver's ticks when it ended

  explicit Rig(size_t window = GNIO_SCRIPT_UNLIMITED) {
    ghsrv_limits_default(&limits);
    ghsrv_timeouts_default(&timeouts);
    gnio_limits_default(&net_limits);
    gcu_atomic_size_init(&live, 0);
    gcu_atomic_size_init(&internal, 0);
    gcu_atomic_size_init(&ws_open, 0);
    gcu_atomic_size_init(&ws_accepted, 0);
    EXPECT_EQ(gnio_virtual_clock_create(nullptr, kStart, kWall, &vc),
        GNIO_OK);
    EXPECT_EQ(gcu_loop_create(&loop, nullptr), GCU_LOOP_OK);
    EXPECT_EQ(gnio_script_create(nullptr, vc, window, &script), GNIO_OK);
  }

  // Makes the driver and its connection and starts it; separate from the
  // constructor so a test can change the settings first.
  // With @p may_refuse, a driver the allocator refuses is no failure: the
  // rig is left with no driver and no connection.
  void Start(bool may_refuse = false) {
    GHSRV_DriverConfig c{};
    c.allocator = allocator;
    c.limits = &limits;
    c.timeouts = &timeouts;
    c.loop = loop;
    c.clock = gnio_virtual_clock_clock(vc);
    c.handler = [](GHSRV_Request * r, void * u) {
      Rig * self = static_cast<Rig *>(u);
      if (self->on_request) {
        self->on_request(r);
      } else {
        self->got.push_back(r);
      }
    };
    c.handler_user = this;
    c.scheme = "http";
    c.listener = listener;
    c.hooks.drain_deadline = [](void * u) {
      return static_cast<Rig *>(u)->drain_at;
    };
    c.hooks.ended = [](void * u) { static_cast<Rig *>(u)->ended++; };
    c.hooks.user = this;
    c.hooks.requests_live = &live;
    c.hooks.internal_errors = &internal;
    c.hooks.counts = &counted;
    if (observe) {
      const GHSRV_ObserveConfig asked = reports.Config(include_path);
      ghsrv_observer_init(&observer, &asked, &counted);
      c.hooks.observer = &observer;
    }
    c.hooks.ws_open = &ws_open;
    c.hooks.ws_accepted = &ws_accepted;
    c.ws_upgrade = websocket.upgrade;
    c.ws_user = websocket.user;
    c.hooks.pressed = [](void * u) {
      return static_cast<Rig *>(u)->pressed ? 1 : 0;
    };
    GNIO_ConnHandler h;
    GHSRV_Result made = ghsrv_driver_create(&c, &h, &d);
    if (may_refuse && made == GHSRV_ERR_OOM) {
      d = nullptr;
      return;
    }
    ASSERT_EQ(made, GHSRV_OK);
    // The connection calls the rig, which passes each callback on to the
    // driver and records the end reason first.
    wrapped = h;
    ASSERT_EQ(gnio_conn_create(conn_allocator, &net_limits,
                  gnio_script_transport(script), gnio_virtual_clock_clock(vc),
                  &Trampoline(), this, &conn),
        GNIO_OK);
    ASSERT_EQ(gnio_conn_start(conn), GNIO_OK);
  }

  GNIO_ConnHandler wrapped{};

  // The connection is given this rig as its context; each callback passes
  // the driver on, except on_end, which records the reason first.
  static const GNIO_ConnHandler & Trampoline() {
    static const GNIO_ConnHandler t = [] {
      GNIO_ConnHandler h{};
      h.on_open = [](GNIO_Conn * c, void * x) {
        Rig * r = static_cast<Rig *>(x);
        r->wrapped.on_open(c, r->d);
      };
      h.on_data = [](GNIO_Conn * c, void * x, const uint8_t * p, size_t n) {
        Rig * r = static_cast<Rig *>(x);
        r->wrapped.on_data(c, r->d, p, n);
      };
      h.on_read_eof = [](GNIO_Conn * c, void * x) {
        Rig * r = static_cast<Rig *>(x);
        r->wrapped.on_read_eof(c, r->d);
      };
      h.on_hangup = [](GNIO_Conn * c, void * x, size_t held) {
        Rig * r = static_cast<Rig *>(x);
        r->wrapped.on_hangup(c, r->d, held);
      };
      h.on_drain = [](GNIO_Conn * c, void * x) {
        Rig * r = static_cast<Rig *>(x);
        r->wrapped.on_drain(c, r->d);
      };
      h.on_end = [](GNIO_Conn * c, void * x, GNIO_EndReason why) {
        Rig * r = static_cast<Rig *>(x);
        r->end_reason = why;
        r->ticks_at_end = r->d == nullptr ? 0 : r->d->ticks;
        r->wrapped.on_end(c, r->d, why);
        r->d = nullptr;
      };
      h.on_timeout = [](GNIO_Conn * c, void * x, GNIO_Timeout which) {
        Rig * r = static_cast<Rig *>(x);
        if (which == GNIO_TIMEOUT_DEADLINE) {
          r->deadline_timeouts++;
        }
        r->wrapped.on_timeout(c, r->d, which);
      };
      h.on_tls_renegotiation = [](GNIO_Conn * c, void * x) {
        Rig * r = static_cast<Rig *>(x);
        r->wrapped.on_tls_renegotiation(c, r->d);
      };
      h.on_stop = [](GNIO_Conn * c, void * x) {
        Rig * r = static_cast<Rig *>(x);
        r->wrapped.on_stop(c, r->d);
      };
      return h;
    }();
    return t;
  }

  // Ends the connection and destroys the loop at once, with whatever was
  // posted to it still waiting: cutil cancels each, on this thread.
  void DestroyLoopNow() {
    if (conn != nullptr) {
      gnio_conn_destroy(conn);
      conn = nullptr;
    }
    gcu_loop_destroy(loop);
    loop = nullptr;
  }

  ~Rig() {
    if (conn != nullptr) {
      gnio_conn_destroy(conn);
    }
    Spin();
    for (GHSRV_Request * r : got) {
      ghsrv_request_release(r);
    }
    Spin();
    EXPECT_EQ(gcu_atomic_size_load(&live), 0u);
    counts::ExpectBalanced(counted, gcu_atomic_size_load(&ws_accepted));
    if (observe) {
      reports.ExpectMatches(counted);
    }
    gnio_script_destroy(script);
    if (loop != nullptr) {
      gcu_loop_destroy(loop);
    }
    gnio_virtual_clock_destroy(vc);
  }

  uint64_t Now() {
    return gnio_clock_monotonic_ms(gnio_virtual_clock_clock(vc));
  }

  void Send(const std::string & bytes) {
    ASSERT_EQ(gnio_script_send(script,
                  reinterpret_cast<const uint8_t *>(bytes.data()),
                  bytes.size()),
        GNIO_OK);
  }
  void Advance(uint64_t ms) {
    ASSERT_EQ(gnio_script_advance(script, ms), GNIO_OK);
  }
  void Call(std::function<void()> fn) {
    calls.push_back(std::make_unique<std::function<void()>>(std::move(fn)));
    ASSERT_EQ(gnio_script_call(script,
                  [](void * u) { (*static_cast<std::function<void()> *>(u))(); },
                  calls.back().get()),
        GNIO_OK);
  }
  void Run() {
    ASSERT_EQ(gnio_script_run(script, conn), GNIO_OK);
    Spin();
  }

  // What the peer has received, all of it.
  std::string Received() {
    size_t n = 0;
    const uint8_t * p = gnio_script_received(script, &n);
    return p == nullptr ? std::string()
                        : std::string(reinterpret_cast<const char *>(p), n);
  }

  // Runs what was posted to the loop until nothing is.
  void Spin() {
    for (int i = 0; loop != nullptr && i < 1000 && gcu_loop_pending(loop) > 0;
         i++) {
      gcu_loop_run_once(loop, 0);
    }
  }

  bool Ended() {
    return end_reason != GNIO_END_OPEN;
  }

  // The session, or a test failure (never a crash) once the driver is gone.
  GHSRV_Session * S() {
    EXPECT_NE(d, nullptr) << "the connection has already ended";
    return d == nullptr ? nullptr : d->session;
  }
  GHSRV_EngineCloseState CloseState() {
    GHSRV_Session * s = S();
    return s == nullptr ? GHSRV_ENGINE_ABORTED : ghsrv_session_close_state(s);
  }
  size_t SessionPending() {
    GHSRV_Session * s = S();
    size_t n = 0;
    if (s != nullptr) {
      (void)ghsrv_session_output(s, &n);
    }
    return n;
  }
  size_t SessionUnread() {
    GHSRV_Session * s = S();
    return s == nullptr ? SIZE_MAX : s->in_len;
  }
  uint64_t Ticks() {
    return d == nullptr ? ticks_at_end : d->ticks;
  }

  // Answers the request whole, on this (the loop's) thread.
  void Answer(GHSRV_Request * r, const std::string & body,
      uint16_t status = 200) {
    GHSRV_ResponseHead h = Sized(status, body.size());
    ASSERT_EQ(ghsrv_request_respond(r, &h, body.empty() ? 1 : 0, nullptr),
        GHSRV_OK);
    if (!body.empty()) {
      ASSERT_EQ(ghsrv_request_write(r, body.data(), body.size(), 1, nullptr),
          GHSRV_OK);
    }
  }

  std::vector<std::unique_ptr<std::function<void()>>> calls;
};

inline std::string Pattern(size_t n) {
  std::string s(n, '\0');
  uint32_t x = 2463534242u;
  for (size_t i = 0; i < n; i++) {
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    s[i] = static_cast<char>('a' + x % 26);
  }
  return s;
}

} // namespace script_rig

#endif // GHSRV_TESTS_SCRIPT_RIG_H
