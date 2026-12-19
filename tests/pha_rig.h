/**
 * @file
 *
 * A connection's session over a loop, with a clock the test moves and a
 * stub for the connection's question to `tls`, for the tests of
 * post-handshake authentication (test_pha_session.cpp, test_pha_h2.cpp).
 *
 * Copyright 2026 by Corey Pennycuff
 */

#ifndef GHSRV_TESTS_PHA_RIG_H
#define GHSRV_TESTS_PHA_RIG_H

#include <gtest/gtest.h>

#include <ghoti.io/http-server/http-server.h>

#include "../src/session/session_internal.h"
#include "../src/session/session_private.h"

#include <atomic>
#include <cstdint>
#include <cstring>
#include <functional>
#include <string>
#include <vector>

namespace pharig {

struct Done {
  std::atomic<int> calls{0};
  std::atomic<int> result{-1};
};

GHSRV_Completion Report(Done * d) {
  GHSRV_Completion c{};
  c.fn = [](GHSRV_Request *, GHSRV_Result r, void * u) {
    Done * done = static_cast<Done *>(u);
    done->result = r;
    done->calls++;
  };
  c.user_data = d;
  return c;
}

// Ends the request's response, with nothing in it.
void Finish(GHSRV_Request * q) {
  GHSRV_ResponseHead h{};
  h.status = 200;
  h.declares_length = 1;
  h.content_length = 0;
  EXPECT_EQ(ghsrv_request_respond(q, &h, 1, nullptr), GHSRV_OK);
}

struct Rig {
  GCU_Loop * loop = nullptr;
  GHSRV_Session * s = nullptr;
  uint64_t now = 1000000;
  std::vector<GHSRV_Request *> got;
  GHSRV_Result start_result = GHSRV_OK;
  int starts = 0;
  GTLS_ClientAuthMode asked = GTLS_CLIENT_AUTH_NONE;
  // How often the session told its driver that something changed.
  std::atomic<int> wakes{0};
  std::function<void(GHSRV_Request *)> on_request;

  explicit Rig(GHSRV_Limits * limits = nullptr,
      GHSRV_Timeouts * timeouts = nullptr,
      GHSRV_EngineKind kind = GHSRV_ENGINE_HTTP1) {
    EXPECT_EQ(gcu_loop_create(&loop, nullptr), GCU_LOOP_OK);
    GHSRV_SessionConfig c{};
    c.kind = kind;
    c.limits = limits;
    c.timeouts = timeouts;
    c.loop = loop;
    // The scripted HTTP/2 client says `http`, which a secure engine refuses.
    c.secure = kind == GHSRV_ENGINE_HTTP1;
    c.handler = [](GHSRV_Request * r, void * u) {
      Rig * self = static_cast<Rig *>(u);
      self->got.push_back(r);
      if (self->on_request) {
        self->on_request(r);
      }
    };
    c.handler_user = this;
    c.now_ms = [](void * u) { return static_cast<Rig *>(u)->now; };
    c.clock_user = this;
    c.pha_start = [](void * u, GTLS_ClientAuthMode mode) {
      Rig * self = static_cast<Rig *>(u);
      self->starts++;
      self->asked = mode;
      return self->start_result;
    };
    c.pha_user = this;
    c.wake = [](void * u) { static_cast<Rig *>(u)->wakes++; };
    c.wake_user = this;
    EXPECT_EQ(ghsrv_session_create(&c, &s), GHSRV_OK);
  }
  ~Rig() {
    ghsrv_session_destroy(s);
    Spin();
    for (GHSRV_Request * r : got) {
      ghsrv_request_release(r);
    }
    Spin();
    gcu_loop_destroy(loop);
  }
  // Everything waiting for the peer, taken and returned.
  std::string Take() {
    size_t n = 0;
    const uint8_t * p = ghsrv_session_output(s, &n);
    std::string out(reinterpret_cast<const char *>(p), n);
    if (n > 0) {
      EXPECT_EQ(ghsrv_session_output_consume(s, n), GHSRV_OK);
    }
    return out;
  }
  void In(const std::string & bytes) {
    ASSERT_EQ(ghsrv_session_input(s,
                  reinterpret_cast<const uint8_t *>(bytes.data()),
                  bytes.size()),
        GHSRV_OK);
  }
  // Everything waiting for the peer, taken.
  void Out() {
    size_t n = 0;
    (void)ghsrv_session_output(s, &n);
    if (n > 0) {
      EXPECT_EQ(ghsrv_session_output_consume(s, n), GHSRV_OK);
    }
  }
  void Spin() {
    for (int i = 0; i < 100 && gcu_loop_pending(loop) > 0; i++) {
      gcu_loop_run_once(loop, 0);
    }
  }
  void Tick(uint64_t to) {
    now = to;
    ASSERT_EQ(ghsrv_session_tick(s), GHSRV_OK);
  }
  // The first request, as the client sends it.
  static std::string Get(const std::string & path) {
    return "GET " + path + " HTTP/1.1\r\nHost: a.test\r\n\r\n";
  }
};

} // namespace pharig

#endif // GHSRV_TESTS_PHA_RIG_H
