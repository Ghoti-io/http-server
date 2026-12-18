/**
 * @file
 *
 * Post-handshake authentication, the session's half: what is held while the
 * client's answer is awaited, what the clock and the bound do, and what the
 * asking request and the ones behind it read afterwards. The connection's
 * question to `tls` is a stub here; the real one is exercised over TLS in
 * test_pha.cpp.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include <ghoti.io/http-server/http-server.h>

#include "../../src/session/session_internal.h"
#include "../../src/session/session_private.h"

#include <atomic>
#include <cstdint>
#include <cstring>
#include <functional>
#include <string>
#include <vector>

namespace {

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
  std::function<void(GHSRV_Request *)> on_request;

  explicit Rig(GHSRV_Limits * limits = nullptr,
      GHSRV_Timeouts * timeouts = nullptr) {
    EXPECT_EQ(gcu_loop_create(&loop, nullptr), GCU_LOOP_OK);
    GHSRV_SessionConfig c{};
    c.kind = GHSRV_ENGINE_HTTP1;
    c.limits = limits;
    c.timeouts = timeouts;
    c.loop = loop;
    c.secure = 1;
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

TEST(PhaSession, NothingIsParsedAheadOfTheAnswer) {
  Rig r;
  Done done;
  const GHSRV_Completion c = Report(&done);
  r.on_request = [&](GHSRV_Request * q) {
    if (r.got.size() == 1) {
      EXPECT_EQ(ghsrv_request_request_client_auth(
                    q, GTLS_CLIENT_AUTH_REQUIRE, &c),
          GHSRV_OK);
      // Its response ends, so the next request is the next to be read.
      Finish(q);
    }
  };
  r.In(Rig::Get("/pha") + Rig::Get("/behind"));
  r.Spin();
  // The response is out, so the protocol is ready for the next request.
  r.Out();
  r.Spin();
  EXPECT_EQ(r.starts, 1);
  EXPECT_EQ(r.asked, GTLS_CLIENT_AUTH_REQUIRE);
  // The second request is in the held octets and is not read.
  EXPECT_EQ(r.got.size(), 1u) << "[check: pha-no-wait]";
  // Its response ended first, which cancels the question's call; the
  // question itself still stands.
  EXPECT_EQ(done.result.load(), GHSRV_ERR_CANCELLED);
  r.Out();
  ghsrv_session_pha_done(r.s, GTLS_CLIENT_AUTH_AUTHENTICATED, nullptr);
  r.Out();
  r.Spin();
  EXPECT_EQ(r.got.size(), 2u);
}

TEST(PhaSession, ReadingContinuesToTheBoundAndStopsAtIt) {
  GHSRV_Limits l;
  ghsrv_limits_default(&l);
  l.pha_max_buffered_bytes = 1024;
  Rig r(&l);
  r.on_request = [&](GHSRV_Request * q) {
    if (r.got.size() == 1) {
      EXPECT_EQ(ghsrv_request_request_client_auth(
                    q, GTLS_CLIENT_AUTH_REQUEST, nullptr),
          GHSRV_OK);
    }
  };
  r.In(Rig::Get("/pha"));
  r.Spin();
  ASSERT_EQ(r.starts, 1);
  EXPECT_TRUE(ghsrv_session_wants_read(r.s));
  r.In(std::string(512, 'x'));
  EXPECT_TRUE(ghsrv_session_wants_read(r.s));
  r.In(std::string(512, 'x'));
  EXPECT_FALSE(ghsrv_session_wants_read(r.s)) << "[check: pha-read-stopped-early]";
  EXPECT_FALSE(ghsrv_session_pha_expired(r.s));
}

TEST(PhaSession, OctetsPastTheBoundEndTheConnection) {
  GHSRV_Limits l;
  ghsrv_limits_default(&l);
  l.pha_max_buffered_bytes = 1024;
  Rig r(&l);
  Done done;
  const GHSRV_Completion c = Report(&done);
  r.on_request = [&](GHSRV_Request * q) {
    EXPECT_EQ(ghsrv_request_request_client_auth(
                  q, GTLS_CLIENT_AUTH_REQUEST, &c),
        GHSRV_OK);
  };
  r.In(Rig::Get("/pha"));
  r.In(std::string(1025, 'x'));
  r.Spin();
  EXPECT_TRUE(ghsrv_session_pha_expired(r.s)) << "[check: pha-buffer-unbounded]";
  EXPECT_EQ(done.calls.load(), 1);
  EXPECT_EQ(done.result.load(), GHSRV_ERR_CANCELLED);
}

TEST(PhaSession, TheClockCancelsTheCallAndEndsTheConnection) {
  GHSRV_Timeouts t;
  ghsrv_timeouts_default(&t);
  t.pha_answer_ms = 200;
  Rig r(nullptr, &t);
  Done done;
  const GHSRV_Completion c = Report(&done);
  r.on_request = [&](GHSRV_Request * q) {
    EXPECT_EQ(ghsrv_request_request_client_auth(
                  q, GTLS_CLIENT_AUTH_REQUEST, &c),
        GHSRV_OK);
  };
  r.In(Rig::Get("/pha"));
  r.Spin();
  ASSERT_EQ(r.starts, 1);
  const uint64_t due = ghsrv_session_next_deadline(r.s);
  EXPECT_EQ(due, r.now + 200) << "[check: pha-timer-missing]";
  r.Tick(r.now + 199);
  EXPECT_FALSE(ghsrv_session_pha_expired(r.s));
  r.Tick(r.now + 2);
  r.Spin();
  EXPECT_TRUE(ghsrv_session_pha_expired(r.s)) << "[check: pha-clock-ignored]";
  EXPECT_EQ(done.calls.load(), 1);
  EXPECT_EQ(done.result.load(), GHSRV_ERR_CANCELLED);
}

TEST(PhaSession, OneQuestionAtATime) {
  Rig r;
  GHSRV_Result second = GHSRV_OK;
  r.on_request = [&](GHSRV_Request * q) {
    EXPECT_EQ(ghsrv_request_request_client_auth(
                  q, GTLS_CLIENT_AUTH_REQUEST, nullptr),
        GHSRV_OK);
    second = ghsrv_request_request_client_auth(
        q, GTLS_CLIENT_AUTH_REQUEST, nullptr);
  };
  r.In(Rig::Get("/pha"));
  r.Spin();
  EXPECT_EQ(second, GHSRV_ERR_INVALID) << "[check: pha-one-at-a-time]";
  EXPECT_EQ(r.starts, 1);
}

TEST(PhaSession, NotAfterTheFinalHeadHasBeenSent) {
  Rig r;
  GHSRV_Result late = GHSRV_OK;
  r.on_request = [&](GHSRV_Request * q) {
    // The head is out and the content is not: the response has not ended.
    GHSRV_ResponseHead h{};
    h.status = 200;
    h.declares_length = 1;
    h.content_length = 5;
    EXPECT_EQ(ghsrv_request_respond(q, &h, 0, nullptr), GHSRV_OK);
    late = ghsrv_request_request_client_auth(
        q, GTLS_CLIENT_AUTH_REQUEST, nullptr);
  };
  r.In(Rig::Get("/x"));
  r.Spin();
  EXPECT_NE(late, GHSRV_OK) << "[check: pha-after-head]";
  EXPECT_EQ(r.starts, 0);
}

TEST(PhaSession, WhatTheStartRefusesIsReturnedAndNothingWaits) {
  Rig r;
  r.start_result = GHSRV_ERR_UNSUPPORTED;
  GHSRV_Result got = GHSRV_OK;
  r.on_request = [&](GHSRV_Request * q) {
    got = ghsrv_request_request_client_auth(
        q, GTLS_CLIENT_AUTH_REQUEST, nullptr);
    Finish(q);
  };
  r.In(Rig::Get("/a") + Rig::Get("/b"));
  r.Spin();
  EXPECT_EQ(got, GHSRV_ERR_UNSUPPORTED);
  // Nothing was asked, so nothing is held: the second request is read.
  EXPECT_EQ(r.got.size(), 2u);
}

TEST(PhaSession, TheAskingRequestReadsTheNewRecordAndNoOtherDoes) {
  // A record is only a handle here; the session never looks inside it.
  Rig r;
  Done done;
  const GHSRV_Completion c = Report(&done);
  r.on_request = [&](GHSRV_Request * q) {
    if (r.got.size() == 1) {
      EXPECT_EQ(ghsrv_request_request_client_auth(
                    q, GTLS_CLIENT_AUTH_REQUEST, &c),
          GHSRV_OK);
    }
  };
  r.In(Rig::Get("/pha"));
  r.Spin();
  ASSERT_EQ(r.got.size(), 1u);
  ghsrv_session_pha_done(r.s, GTLS_CLIENT_AUTH_DECLINED, nullptr);
  r.Spin();
  EXPECT_EQ(done.result.load(), GHSRV_OK);
}

TEST(PhaSession, ARefusalCancelsTheCallAndReadsNothingMore) {
  Rig r;
  Done done;
  const GHSRV_Completion c = Report(&done);
  r.on_request = [&](GHSRV_Request * q) {
    if (r.got.size() == 1) {
      EXPECT_EQ(ghsrv_request_request_client_auth(
                    q, GTLS_CLIENT_AUTH_REQUIRE, &c),
          GHSRV_OK);
      Finish(q);
    }
  };
  r.In(Rig::Get("/pha") + Rig::Get("/behind"));
  r.Spin();
  ghsrv_session_pha_done(r.s, GTLS_CLIENT_AUTH_REFUSED, nullptr);
  r.Spin();
  EXPECT_EQ(done.result.load(), GHSRV_ERR_CANCELLED);
  // Whatever arrives before the connection ends is not read either.
  r.Out();
  r.In(Rig::Get("/more"));
  r.Out();
  r.Spin();
  EXPECT_EQ(r.got.size(), 1u) << "[check: pha-refused-reads-on]";
}

TEST(PhaSession, ARequestThatEndsBeforeTheAnswerLeavesTheWaitStanding) {
  Rig r;
  Done done;
  const GHSRV_Completion c = Report(&done);
  r.on_request = [&](GHSRV_Request * q) {
    if (r.got.size() == 1) {
      EXPECT_EQ(ghsrv_request_request_client_auth(
                    q, GTLS_CLIENT_AUTH_REQUEST, &c),
          GHSRV_OK);
    }
  };
  r.In(Rig::Get("/pha") + Rig::Get("/behind"));
  r.Spin();
  ASSERT_EQ(r.got.size(), 1u);
  ghsrv_sess_cancel(r.s, r.got[0]);
  r.Spin();
  EXPECT_EQ(done.result.load(), GHSRV_ERR_CANCELLED);
  // The question is still open on the wire: its answer is still awaited.
  EXPECT_EQ(r.s->pha_pending, 1) << "[check: pha-gone-ends-wait]";
  ghsrv_session_pha_done(r.s, GTLS_CLIENT_AUTH_AUTHENTICATED, nullptr);
  r.Spin();
  EXPECT_EQ(r.s->pha_pending, 0);
}

} // namespace

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
