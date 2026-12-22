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
 * How each request a session handed over ended, and what the session and its
 * WebSockets counted: one row for each way out, each reading every count.
 */

#include "../../src/session/session_internal.h"
#include "../counting_allocator.h"
#include "../counts.h"
#include "../h2_rig.h"
#include "../reports.h"
#include "../ws_rig.h"

#include <ghoti.io/cutil/loop.h>

#include <functional>
#include <map>
#include <string>
#include <vector>

namespace {

using h2rig::Data;
using h2rig::Fields;
using h2rig::Headers;
using h2rig::Rst;

struct Ended {
  GHSRV_RequestOutcome outcome;
  GHSRV_CancelCause cancel;
  GHSRV_TimeoutKind timeout;
  GHSRV_RefusalCause refusal;
  unsigned status;
};

struct Rig {
  counting_allocator::Counting counting;
  GCU_Loop * loop = nullptr;
  GHSRV_Session * s = nullptr;
  uint64_t now = 1000000;
  GHSRV_Limits limits;
  GHSRV_Timeouts timeouts;
  GHSRV_EngineKind kind;
  std::vector<GHSRV_Request *> got;
  std::function<void(GHSRV_Request *)> on_request;
  h2rig::Reader frames;
  std::string out;
  // What the session gives its server, which must be what it counted.
  GHSRV_ServerCounts counted{};
  GCU_Atomic_Size internal;
  GCU_Atomic_Size ws_open;
  GCU_Atomic_Size ws_accepted;
  reports::Observed observed;
  bool pressed = false; // the server is short of memory for new requests

  explicit Rig(GHSRV_EngineKind k = GHSRV_ENGINE_HTTP1) : kind(k) {
    ghsrv_limits_default(&limits);
    ghsrv_timeouts_default(&timeouts);
    gcu_atomic_size_init(&internal, 0);
    gcu_atomic_size_init(&ws_open, 0);
    gcu_atomic_size_init(&ws_accepted, 0);
  }
  void Make() {
    ASSERT_EQ(gcu_loop_create(&loop, nullptr), GCU_LOOP_OK);
    GHSRV_SessionConfig c{};
    c.kind = kind;
    c.allocator = &counting.allocator;
    c.limits = &limits;
    c.timeouts = &timeouts;
    c.loop = loop;
    c.handler = [](GHSRV_Request * r, void * u) {
      Rig * self = static_cast<Rig *>(u);
      self->got.push_back(r);
      if (self->on_request) {
        self->on_request(r);
      }
    };
    c.handler_user = this;
    c.ws_upgrade = c.handler;
    c.ws_user = this;
    c.pha_start = [](void *, GTLS_ClientAuthMode) { return GHSRV_OK; };
    c.pha_user = this;
    c.now_ms = [](void * u) { return static_cast<Rig *>(u)->now; };
    c.clock_user = this;
    c.counts = &counted;
    c.internal_errors = &internal;
    c.ws_open = &ws_open;
    c.ws_accepted = &ws_accepted;
    c.pressed = [](void * u) { return static_cast<Rig *>(u)->pressed ? 1 : 0; };
    c.pressed_user = this;
    observed.Open(loop, &counted);
    c.observed = observed.conn;
    ASSERT_EQ(ghsrv_session_create(&c, &s), GHSRV_OK);
    if (kind == GHSRV_ENGINE_HTTP2) {
      In(h2rig::Preface() + h2rig::SettingsAck());
      Out();
    }
  }
  ~Rig() {
    ghsrv_session_destroy(s);
    observed.Close();
    Spin();
    for (GHSRV_Request * r : got) {
      if (r != nullptr) {
        ghsrv_request_release(r);
      }
    }
    Spin();
    gcu_loop_destroy(loop);
    counts::ExpectBalanced(counted, gcu_atomic_size_load(&ws_accepted));
    observed.seen.ExpectMatches(counted);
  }
  void Spin() {
    observed.Deliver();
    for (int i = 0; i < 100 && gcu_loop_pending(loop) > 0; i++) {
      gcu_loop_run_once(loop, 0);
    }
  }
  void In(const std::string & b) {
    ASSERT_EQ(ghsrv_session_input(
                  s, reinterpret_cast<const uint8_t *>(b.data()), b.size()),
        GHSRV_OK);
    Spin();
  }
  void Out() {
    for (;;) {
      size_t n = 0;
      const uint8_t * p = ghsrv_session_output(s, &n);
      if (n == 0) {
        break;
      }
      const std::string some(reinterpret_cast<const char *>(p), n);
      out += some;
      if (kind == GHSRV_ENGINE_HTTP2) {
        frames.Add(some);
      }
      ASSERT_EQ(ghsrv_session_output_consume(s, n), GHSRV_OK);
    }
    Spin();
  }
  void Tick(uint64_t to) {
    now = to;
    ASSERT_EQ(ghsrv_session_tick(s), GHSRV_OK);
    Spin();
  }
  // A request on its own exchange, ended for GET, open for POST.
  void Ask(bool post = false) {
    if (kind == GHSRV_ENGINE_HTTP2) {
      In(Headers(static_cast<uint32_t>(got.size() * 2 + 1),
          post ? h2rig::Post() : h2rig::Get(), !post));
    } else if (post) {
      In("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n\r\n");
    } else {
      In("GET / HTTP/1.1\r\nHost: a\r\n\r\n");
    }
  }
  void Release(size_t i) {
    ghsrv_request_release(got.at(i));
    got[i] = nullptr;
    Spin();
  }
  GHSRV_SessionStats Stats() const {
    GHSRV_SessionStats st;
    std::memset(&st, 0xA5, sizeof st);
    ghsrv_session_stats(s, &st);
    const auto same = [](const auto & mine, const auto & theirs,
                          const char * what) {
      static_assert(sizeof mine == sizeof theirs);
      EXPECT_EQ(std::memcmp(mine, theirs, sizeof mine), 0)
          << what << " are not what the server was given [check: count-fold]";
    };
    same(st.requests_ended, counted.requests_ended, "requests ended");
    same(st.ws_ended, counted.websockets_ended, "WebSockets ended");
    same(st.engine.refusals, counted.refusals, "refusals");
    same(st.engine.responses, counted.responses, "responses");
    same(st.engine.timeouts, counted.timeouts, "timeouts");
    same(st.engine.h2_resets_sent, counted.h2_resets_sent, "resets sent");
    same(st.engine.h2_resets_received, counted.h2_resets_received,
        "resets received");
    same(st.engine.h2_goaways_sent, counted.h2_goaways_sent, "GOAWAYs sent");
    same(st.engine.h2_goaways_received, counted.h2_goaways_received,
        "GOAWAYs received");
    EXPECT_EQ(st.requests_dispatched, counted.requests_dispatched);
    EXPECT_EQ(st.engine.internal_errors, gcu_atomic_size_load(&internal));
    return st;
  }
  GHSRV_EngineEnd End() const {
    GHSRV_EngineEnd e;
    ghsrv_session_end(s, &e);
    return e;
  }
};

GHSRV_Result Respond(GHSRV_Request * r, unsigned status, int end) {
  GHSRV_ResponseHead h{};
  h.status = static_cast<uint16_t>(status);
  return ghsrv_request_respond(r, &h, end, nullptr);
}

Ended HowEnded(const GHSRV_Request * r) {
  return {r->end.outcome, r->end.cancel, r->end.timeout, r->end.refusal,
      r->status};
}

// Exactly one request was handed over, and it ended so, and is reported so.
void ExpectOne(Rig & rig, const Ended & want, const std::string & what) {
  rig.observed.Deliver();
  int reported = 0;
  for (const GHSRV_RequestReport & r : rig.observed.seen.Reports()) {
    if (r.outcome == GHSRV_REQUEST_ENGINE_ANSWERED) {
      continue;
    }
    reported++;
    EXPECT_EQ(r.outcome, want.outcome) << what;
    EXPECT_EQ(r.cancel, want.cancel) << what << " [check: report-cancel]";
    EXPECT_EQ(r.timeout, want.timeout) << what << " [check: report-timeout]";
    EXPECT_EQ(r.refusal, want.refusal) << what << " [check: report-refusal]";
    EXPECT_EQ(r.status, want.status) << what << " [check: report-status]";
    if (want.outcome == GHSRV_REQUEST_WEBSOCKET) {
      EXPECT_EQ(r.request_bytes, 0u) << what << " [check: report-ws-bytes]";
      EXPECT_EQ(r.response_bytes, 0u) << what;
    }
  }
  EXPECT_EQ(reported, 1) << what;
  const GHSRV_SessionStats st = rig.Stats();
  EXPECT_EQ(st.requests_dispatched, 1u) << what;
  for (int i = 0; i < GHSRV_REQUEST_OUTCOME_COUNT; i++) {
    EXPECT_EQ(st.requests_ended[i], i == want.outcome ? 1u : 0u)
        << what << " outcome " << i << " [check: request-outcome]";
  }
  EXPECT_EQ(st.engine.internal_errors, 0u) << what;
}

void ExpectEnded(const GHSRV_Request * r, const Ended & want,
    const std::string & what) {
  const Ended e = HowEnded(r);
  EXPECT_EQ(e.outcome, want.outcome) << what;
  EXPECT_EQ(e.cancel, want.cancel) << what << " [check: request-cancel-cause]";
  EXPECT_EQ(e.timeout, want.timeout) << what;
  EXPECT_EQ(e.refusal, want.refusal) << what;
  EXPECT_EQ(e.status, want.status) << what << " [check: request-status]";
}

constexpr auto kNoT = static_cast<GHSRV_TimeoutKind>(0);
constexpr auto kNoR = static_cast<GHSRV_RefusalCause>(0);

} // namespace

TEST(CountsSession, NothingIsCountedBeforeAnything) {
  for (auto kind : {GHSRV_ENGINE_HTTP1, GHSRV_ENGINE_HTTP2}) {
    Rig r(kind);
    r.Make();
    const GHSRV_SessionStats st = r.Stats();
    EXPECT_EQ(st.requests_dispatched, 0u);
    for (uint64_t n : st.requests_ended) {
      EXPECT_EQ(n, 0u);
    }
    EXPECT_EQ(st.ws_opened, 0u);
    for (uint64_t n : st.ws_ended) {
      EXPECT_EQ(n, 0u);
    }
    EXPECT_EQ(st.engine.size, sizeof st.engine);
  }
}

// What the application does with a request, one row each, on both protocols.
TEST(CountsSession, EachThingTheApplicationDoesIsItsOwnOutcome) {
  struct Row {
    std::string name;
    std::function<void(Rig &)> act;
    GHSRV_RequestOutcome outcome;
    unsigned status;
  };
  const Row rows[] = {
      {"responds",
          [](Rig & r) { EXPECT_EQ(Respond(r.got[0], 204, 1), GHSRV_OK); },
          GHSRV_REQUEST_COMPLETE, 204},
      {"responds and writes",
          [](Rig & r) {
            EXPECT_EQ(Respond(r.got[0], 200, 0), GHSRV_OK);
            EXPECT_EQ(ghsrv_request_write(r.got[0], "ab", 2, 0, nullptr),
                GHSRV_OK);
            EXPECT_EQ(r.Stats().requests_ended[GHSRV_REQUEST_COMPLETE], 0u);
            EXPECT_EQ(ghsrv_request_write(r.got[0], "c", 1, 1, nullptr),
                GHSRV_OK);
          },
          GHSRV_REQUEST_COMPLETE, 200},
      {"finishes",
          [](Rig & r) {
            EXPECT_EQ(Respond(r.got[0], 201, 0), GHSRV_OK);
            EXPECT_EQ(ghsrv_request_finish(r.got[0], nullptr, 0, nullptr),
                GHSRV_OK);
          },
          GHSRV_REQUEST_COMPLETE, 201},
      {"aborts",
          [](Rig & r) {
            EXPECT_EQ(ghsrv_request_abort(r.got[0], nullptr), GHSRV_OK);
          },
          GHSRV_REQUEST_ABORTED, 0},
  };
  for (auto kind : {GHSRV_ENGINE_HTTP1, GHSRV_ENGINE_HTTP2}) {
    for (const Row & row : rows) {
      const std::string what = row.name + " on " + std::to_string(kind);
      Rig r(kind);
      r.Make();
      r.Ask();
      ASSERT_EQ(r.got.size(), 1u) << what;
      EXPECT_EQ(r.Stats().requests_dispatched, 1u) << what;
      row.act(r);
      r.Out();
      const Ended want{row.outcome, GHSRV_CANCEL_NONE, kNoT, kNoR, row.status};
      ExpectOne(r, want, what);
      ExpectEnded(r.got[0], want, what);
      // Its release, later, ends nothing again.
      r.Release(0);
      ExpectOne(r, want, what);
    }
  }
}

// An application that lets go: with nothing sent it is answered 500, and with
// a response begun that is cut off. A request that ran out of memory is not
// an application that failed.
TEST(CountsSession, LettingGoIsTheApplicationsFailure) {
  for (auto kind : {GHSRV_ENGINE_HTTP1, GHSRV_ENGINE_HTTP2}) {
    const std::string what = std::to_string(kind);
    for (int began : {0, 1}) {
      Rig r(kind);
      r.Make();
      r.Ask();
      if (began) {
        ASSERT_EQ(Respond(r.got[0], 200, 0), GHSRV_OK);
      }
      const Ended want{began ? GHSRV_REQUEST_FAILED_CUT
                             : GHSRV_REQUEST_FAILED_ANSWERED,
          GHSRV_CANCEL_NONE, kNoT, kNoR, began ? 200u : 500u};
      // The request goes with its last reference: the counts are what is left.
      r.Release(0);
      ExpectOne(r, want, what);
      r.Out();
      EXPECT_EQ(r.Stats().engine.responses[began ? 2 : 5], 1u) << what;
    }
    Rig r(kind);
    r.Make();
    r.Ask();
    GHSRV_Request * q = r.got[0];
    r.counting.fail_at = static_cast<long>(r.counting.allocations.load());
    ASSERT_EQ(Respond(q, 200, 1), GHSRV_ERR_OOM);
    r.counting.fail_at = -1;
    r.Release(0);
    ExpectOne(r,
        {GHSRV_REQUEST_OUT_OF_MEMORY, GHSRV_CANCEL_NONE, kNoT, kNoR, 503},
        what);
  }
}

// What cancels a request, one row each; HTTP/2 keeps its place until the
// application lets go, and it is counted then.
TEST(CountsSession, EachCancellationSaysWhatItWas) {
  {
    Rig r(GHSRV_ENGINE_HTTP2);
    r.Make();
    r.Ask(true);
    r.In(Rst(1, GHTTP_H2_CANCEL));
    const Ended want{GHSRV_REQUEST_CANCELED, GHSRV_CANCEL_PEER_RESET, kNoT,
        kNoR, 0};
    ExpectEnded(r.got[0], want, "reset");
    // Ended when it was reset, whenever the application lets go of it.
    EXPECT_EQ(r.Stats().requests_ended[GHSRV_REQUEST_CANCELED], 1u);
    r.Release(0);
    ExpectOne(r, want, "reset");
  }
  {
    Rig r;
    r.limits.body_max_bytes = 4;
    r.Make();
    r.In("POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n");
    ASSERT_EQ(r.got.size(), 1u);
    r.In("5\r\nabcde\r\n");
    const Ended want{GHSRV_REQUEST_CANCELED, GHSRV_CANCEL_REFUSED, kNoT,
        GHSRV_REFUSE_BODY, 413};
    ExpectOne(r, want, "too large");
    ExpectEnded(r.got[0], want, "too large");
  }
  {
    // A status the client has is not replaced by what ended its response.
    Rig r;
    r.Make();
    r.Ask(true);
    ASSERT_EQ(Respond(r.got[0], 200, 0), GHSRV_OK);
    ASSERT_EQ(ghsrv_session_input_end(r.s), GHSRV_OK);
    const Ended want{GHSRV_REQUEST_CANCELED, GHSRV_CANCEL_CONNECTION_LOST,
        kNoT, GHSRV_REFUSE_MALFORMED, 200}; // Its content was cut short.
    const Ended e = HowEnded(r.got[0]);
    EXPECT_EQ(e.outcome, want.outcome);
    EXPECT_EQ(e.cancel, want.cancel);
    EXPECT_EQ(e.status, 200u);
    ExpectOne(r, want, "lost");
  }
  for (auto kind : {GHSRV_ENGINE_HTTP1, GHSRV_ENGINE_HTTP2}) {
    const std::string what = std::to_string(kind);
    Rig r(kind);
    r.Make();
    r.Ask();
    ASSERT_EQ(ghsrv_session_shutdown(r.s, r.now + 10), GHSRV_OK);
    r.Tick(r.now + 10);
    const Ended want{GHSRV_REQUEST_CANCELED, GHSRV_CANCEL_DRAIN_DEADLINE,
        GHSRV_TIMEOUT_DRAIN, kNoR, 0};
    ExpectEnded(r.got[0], want, what);
    r.Release(0);
    ExpectOne(r, want, what);
  }
  // The connection going away under it with nothing said of why.
  for (auto kind : {GHSRV_ENGINE_HTTP1, GHSRV_ENGINE_HTTP2}) {
    Rig r(kind);
    r.Make();
    r.Ask();
    ghsrv_session_destroy(r.s);
    r.s = nullptr;
    ExpectEnded(r.got[0],
        {GHSRV_REQUEST_CANCELED, GHSRV_CANCEL_CONNECTION_LOST, kNoT, kNoR, 0},
        "destroyed");
    // What the destroy itself ended is the server's to know too.
    EXPECT_EQ(r.counted.requests_ended[GHSRV_REQUEST_CANCELED], 1u)
        << "[check: count-fold-at-destroy]";
  }
}

// ---- Want of memory ------------------------------------------------------------------

namespace {

// Refuses each allocation of @p act in turn, on a session that has been given
// one request. @p look reads what became of it, and says whether this was a
// refusal the test is about: one must have been.
template <class R>
void EachRefused(GHSRV_EngineKind kind, const std::function<void(R &)> & begin,
    const std::function<void(R &)> & act,
    const std::function<bool(R &, long)> & look) {
  int seen = 0;
  long k = 0;
  for (; k < 300; k++) {
    R r(kind);
    begin(r);
    r.counting.fail_at = static_cast<long>(r.counting.allocations.load()) + k;
    act(r);
    const bool refused = r.counting.fail_at.load() < 0;
    r.counting.fail_at = -1;
    if (!refused) {
      break;
    }
    seen += look(r, k);
  }
  EXPECT_LT(k, 300) << "it never got through";
  EXPECT_GT(seen, 0) << "none was one this is about";
}

} // namespace

// Content and trailers that find no memory before the application has
// answered: 503, and the request's outcome says why. The trailers are kept by
// the engine first, whose own refusal comes to the same.
TEST(CountsSession, ARequestThatRanOutOfMemorySaysSo) {
  for (auto kind : {GHSRV_ENGINE_HTTP1, GHSRV_ENGINE_HTTP2}) {
    int by_engine = 0;
    EachRefused<Rig>(kind,
        [&](Rig & r) {
          r.Make();
          if (kind == GHSRV_ENGINE_HTTP2) {
            r.In(Headers(1, h2rig::Post(), false));
          } else {
            r.In("POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: "
                 "chunked\r\n\r\n");
          }
          ASSERT_EQ(r.got.size(), 1u);
        },
        [&](Rig & r) {
          r.In(kind == GHSRV_ENGINE_HTTP2
                  ? Data(1, "hello") + Headers(1, {{"x-t", "v"}})
                  : "5\r\nhello\r\n0\r\nx-t: v\r\n\r\n");
        },
        [&](Rig & r, long k) {
          const Ended e = HowEnded(r.got[0]);
          const std::string what =
              std::to_string(kind) + " allocation " + std::to_string(k);
          if (e.outcome == 0) {
            return false; // it did without
          }
          if (e.refusal == GHSRV_REFUSE_OUT_OF_MEMORY) {
            by_engine++;
            EXPECT_EQ(e.outcome, GHSRV_REQUEST_OUT_OF_MEMORY)
                << what << " [check: memory-by-the-engine]";
          }
          if (e.outcome != GHSRV_REQUEST_OUT_OF_MEMORY) {
            // The codec's: the connection went, and the request with it.
            EXPECT_EQ(r.End().cause, GHSRV_CONNECTION_OUT_OF_MEMORY) << what;
            return false;
          }
          r.observed.Deliver();
          EXPECT_EQ(e.status, 503u) << what << " [check: memory-status]";
          EXPECT_EQ(r.observed.seen.Reports().size(), 1u) << what;
          return true;
        });
    if (kind == GHSRV_ENGINE_HTTP1) {
      EXPECT_GT(by_engine, 0) << "no trailers were refused by the engine";
    }
  }
}

// ---- What a request's report is told of the others -----------------------------------------

// A refusal that sends no status has none, whatever the one before it sent.
TEST(CountsSession, ARefusalWithoutAStatusHasNone) {
  Rig r(GHSRV_ENGINE_HTTP2);
  r.Make();
  r.In(Headers(1, h2rig::Get({{"expect", "a-pony"}})));
  r.pressed = true;
  r.In(Headers(3, h2rig::Get()));
  r.Out();
  r.observed.Deliver();
  const std::vector<GHSRV_RequestReport> all = r.observed.seen.Reports();
  ASSERT_EQ(all.size(), 2u);
  EXPECT_EQ(all[0].refusal, GHSRV_REFUSE_EXPECTATION);
  EXPECT_EQ(all[0].status, 417);
  EXPECT_EQ(all[1].refusal, GHSRV_REFUSE_OVER_BUDGET);
  EXPECT_EQ(all[1].status, 0) << "[check: report-refusal-status]";
  EXPECT_EQ(r.Stats().engine.h2_resets_sent[GHTTP_H2_REFUSED_STREAM], 1u);
}

// What a stop cut off is what was still under way: a request its client had
// reset before is not among it, though the application holds it yet.
TEST(CountsSession, AStopCountsWhatItCutOff) {
  Rig r(GHSRV_ENGINE_HTTP2);
  r.Make();
  r.Ask(true);
  r.Ask(true);
  r.In(Rst(1, GHTTP_H2_CANCEL));
  ASSERT_EQ(ghsrv_session_shutdown(r.s, r.now + 10), GHSRV_OK);
  r.Tick(r.now + 10);
  EXPECT_EQ(HowEnded(r.got[0]).cancel, GHSRV_CANCEL_PEER_RESET);
  EXPECT_EQ(HowEnded(r.got[1]).cancel, GHSRV_CANCEL_DRAIN_DEADLINE);
  EXPECT_EQ(r.observed.observer.cut_requests, 1u)
      << "[check: cut-requests]";
}

// ---- Post-handshake authentication -------------------------------------------------

TEST(CountsSession, ThePostHandshakeWaitSaysWhatEndedIt) {
  {
    Rig r;
    r.timeouts.pha_answer_ms = 200;
    r.Make();
    r.Ask();
    ASSERT_EQ(ghsrv_request_request_client_auth(
                  r.got[0], GTLS_CLIENT_AUTH_REQUEST, nullptr),
        GHSRV_OK);
    r.Tick(r.now + 199);
    EXPECT_EQ(r.Stats().engine.timeouts[GHSRV_TIMEOUT_PHA_ANSWER], 0u);
    r.Tick(r.now + 1);
    r.Tick(r.now + 1);
    EXPECT_EQ(r.Stats().engine.timeouts[GHSRV_TIMEOUT_PHA_ANSWER], 1u)
        << "[check: pha-timeout-counted]";
    const Ended want{GHSRV_REQUEST_CANCELED, GHSRV_CANCEL_TIMEOUT,
        GHSRV_TIMEOUT_PHA_ANSWER, kNoR, 0};
    ExpectOne(r, want, "clock");
    ExpectEnded(r.got[0], want, "clock");
    EXPECT_EQ(r.End().cause, GHSRV_CONNECTION_TIMEOUT);
    EXPECT_EQ(r.End().timeout, GHSRV_TIMEOUT_PHA_ANSWER);
  }
  {
    Rig r;
    r.limits.pha_max_buffered_bytes = 1024;
    r.Make();
    r.Ask();
    ASSERT_EQ(ghsrv_request_request_client_auth(
                  r.got[0], GTLS_CLIENT_AUTH_REQUEST, nullptr),
        GHSRV_OK);
    r.In(std::string(1025, 'x'));
    ExpectOne(r, {GHSRV_REQUEST_CANCELED, GHSRV_CANCEL_CONNECTION_LOST, kNoT,
                     kNoR, 0},
        "bound");
    EXPECT_EQ(r.End().cause, GHSRV_CONNECTION_LIMIT);
    EXPECT_EQ(r.End().limit, GHSRV_LIMIT_PHA_MAX_BUFFERED_BYTES);
    EXPECT_EQ(r.Stats().engine.timeouts[GHSRV_TIMEOUT_PHA_ANSWER], 0u);
  }
  {
    Rig r(GHSRV_ENGINE_HTTP2);
    r.Make();
    r.Ask();
    ASSERT_EQ(ghsrv_request_request_client_auth(
                  r.got[0], GTLS_CLIENT_AUTH_REQUEST, nullptr),
        GHSRV_ERR_UNSUPPORTED);
    const Ended want{GHSRV_REQUEST_CANCELED, GHSRV_CANCEL_HTTP11_REQUIRED,
        kNoT, kNoR, 0};
    ExpectOne(r, want, "http2");
    ExpectEnded(r.got[0], want, "http2");
    r.Out();
    EXPECT_EQ(r.Stats().engine.h2_resets_sent[GHTTP_H2_HTTP_1_1_REQUIRED], 1u);
  }
}

// ---- WebSockets ----------------------------------------------------------------------

namespace {

std::string Handshake(const std::string & version = "13") {
  return "GET /chat HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\n"
         "Connection: Upgrade\r\nSec-WebSocket-Key: "
         "dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: " +
      version + "\r\n\r\n";
}

// A session of either protocol with one WebSocket open, and a client's frames
// carried as that protocol does.
struct WsRig : Rig {
  explicit WsRig(GHSRV_EngineKind k) : Rig(k) {}
  GHSRV_Result accepted = GHSRV_ERR_INTERNAL;
  bool two() const { return kind == GHSRV_ENGINE_HTTP2; }
  void Ask(const std::string & version = "13") {
    if (two()) {
      In(Headers(1,
          {{":method", "CONNECT"}, {":scheme", "http"},
              {":protocol", "websocket"}, {":authority", "example.com"},
              {":path", "/chat"}, {"sec-websocket-version", version}},
          false));
    } else {
      In(Handshake(version));
    }
    ASSERT_EQ(got.size(), 1u);
  }
  void Answer() {
    ASSERT_EQ(ghsrv_ws_accept(
                  got[0], nullptr,
                  [](GHSRV_Request *, GHSRV_Result result, unsigned, void * u) {
                    *static_cast<GHSRV_Result *>(u) = result;
                  },
                  &accepted, nullptr),
        GHSRV_OK);
    Spin();
    Out();
  }
  void Accept() {
    Answer();
    ASSERT_EQ(accepted, GHSRV_OK);
  }
  void Open() {
    Make();
    Ask();
    Accept();
    ASSERT_EQ(Stats().ws_opened, 1u);
  }
  void Frame(const std::string & f) {
    In(two() ? Data(1, f) : f);
    Out();
  }
  void Read() {
    (void)ghsrv_ws_read(got[0],
        [](GHSRV_Request *, GHSRV_Result, const GHSRV_WsEvent *, void *) {},
        nullptr, nullptr);
    Spin();
    Out();
  }
};

void ExpectWs(const Rig & r, GHSRV_WsEndClass cls, const std::string & what) {
  const GHSRV_SessionStats st = r.Stats();
  EXPECT_EQ(st.ws_opened, 1u) << what;
  for (int i = 0; i < GHSRV_WS_END_COUNT; i++) {
    EXPECT_EQ(st.ws_ended[i], i == cls ? 1u : 0u)
        << what << " class " << i << " [check: ws-end-class]";
  }
}

} // namespace

// The Close a peer sends, by its code: one class each, on both carriers, and
// the request that opened it is a WebSocket's and nothing else's.
TEST(CountsSession, AWebSocketIsCountedByItsClose) {
  const struct {
    int code; // 0: a Close with none
    GHSRV_WsEndClass cls;
  } rows[] = {
      {1000, GHSRV_WS_END_NORMAL}, {1001, GHSRV_WS_END_GOING_AWAY},
      {1002, GHSRV_WS_END_PROTOCOL}, {1003, GHSRV_WS_END_PROTOCOL},
      {1007, GHSRV_WS_END_PROTOCOL}, {1010, GHSRV_WS_END_PROTOCOL},
      {0, GHSRV_WS_END_NO_STATUS}, {1008, GHSRV_WS_END_POLICY},
      {1009, GHSRV_WS_END_TOO_BIG}, {1011, GHSRV_WS_END_INTERNAL},
      {3000, GHSRV_WS_END_OTHER}, {4999, GHSRV_WS_END_OTHER},
  };
  for (auto kind : {GHSRV_ENGINE_HTTP1, GHSRV_ENGINE_HTTP2}) {
    for (const auto & row : rows) {
      const std::string what =
          std::to_string(kind) + " code " + std::to_string(row.code);
      WsRig r(kind);
      r.Open();
      r.Read();
      r.Frame(wsrig::close_frame(static_cast<uint16_t>(row.code)));
      ExpectWs(r, row.cls, what);
      const Ended want{GHSRV_REQUEST_WEBSOCKET, GHSRV_CANCEL_NONE, kNoT, kNoR,
          r.two() ? 200u : 101u};
      ExpectOne(r, want, what);
      ExpectEnded(r.got[0], want, what);
      EXPECT_EQ(r.End().cause, GHSRV_CONNECTION_NONE) << what;
      // The switch is not a final response; the tunnel's 200 is.
      EXPECT_EQ(r.Stats().engine.responses[2], r.two() ? 1u : 0u) << what;
    }
  }
}

// What this end's engine decides, with why the connection it held ended.
TEST(CountsSession, AWebSocketsOwnEndsSayWhyTheConnectionEnded) {
  struct Row {
    std::string name;
    std::function<void(WsRig &)> act;
    GHSRV_WsEndClass cls;
    GHSRV_ConnectionCause cause;
    GHSRV_TimeoutKind timeout;
    GHSRV_LimitKind limit;
    GHSRV_TimeoutKind counted;
  };
  const Row rows[] = {
      {"an unmasked frame",
          [](WsRig & r) { r.Frame(std::string("\x81\x01x", 3)); },
          GHSRV_WS_END_PROTOCOL, GHSRV_CONNECTION_CODEC_ERROR, kNoT,
          GHSRV_LIMIT_NONE, kNoT},
      {"a frame too large",
          [](WsRig & r) { r.Frame(wsrig::header_only(2, 1u << 30)); },
          GHSRV_WS_END_TOO_BIG, GHSRV_CONNECTION_LIMIT, kNoT,
          GHSRV_LIMIT_WS_SIZE, kNoT},
      {"a flood of Pings",
          [](WsRig & r) {
            std::string all;
            for (int i = 0; i < 2000; i++) {
              all += wsrig::ping();
            }
            r.Frame(all);
          },
          GHSRV_WS_END_POLICY, GHSRV_CONNECTION_LIMIT, kNoT,
          GHSRV_LIMIT_WS_CALM, kNoT},
      {"a frame too slow",
          [](WsRig & r) {
            r.Frame(wsrig::header_only(2, 1000));
            for (int i = 0; i < 100 &&
                 r.Stats().engine.timeouts[GHSRV_TIMEOUT_BODY_PROGRESS] == 0;
                 i++) {
              r.Tick(ghsrv_session_next_deadline(r.s));
            }
            r.Out();
            r.Tick(r.now + r.timeouts.ws_close_ms);
          },
          GHSRV_WS_END_ABNORMAL, GHSRV_CONNECTION_TIMEOUT,
          GHSRV_TIMEOUT_BODY_PROGRESS, GHSRV_LIMIT_NONE,
          GHSRV_TIMEOUT_BODY_PROGRESS},
      {"silence",
          [](WsRig & r) {
            r.Tick(r.now + r.timeouts.ws_idle_ms);
            r.Out();
            r.Tick(r.now + r.timeouts.ws_close_ms);
          },
          GHSRV_WS_END_ABNORMAL, GHSRV_CONNECTION_TIMEOUT,
          GHSRV_TIMEOUT_WS_IDLE, GHSRV_LIMIT_NONE, GHSRV_TIMEOUT_WS_IDLE},
      {"no answer to a Close",
          [](WsRig & r) {
            ASSERT_EQ(ghsrv_ws_close(r.got[0], 1000, nullptr, 0, nullptr),
                GHSRV_OK);
            r.Out();
            r.Tick(r.now + r.timeouts.ws_close_ms);
          },
          GHSRV_WS_END_ABNORMAL, GHSRV_CONNECTION_TIMEOUT,
          GHSRV_TIMEOUT_WS_CLOSE, GHSRV_LIMIT_NONE, GHSRV_TIMEOUT_WS_CLOSE},
      {"an abort",
          [](WsRig & r) {
            ASSERT_EQ(ghsrv_request_abort(r.got[0], nullptr), GHSRV_OK);
          },
          GHSRV_WS_END_ABNORMAL, GHSRV_CONNECTION_APPLICATION, kNoT,
          GHSRV_LIMIT_NONE, kNoT},
      {"a stop's deadline",
          [](WsRig & r) {
            ASSERT_EQ(ghsrv_session_shutdown(r.s, r.now + 10), GHSRV_OK);
            r.Out();
            r.Tick(r.now + 10);
          },
          GHSRV_WS_END_ABNORMAL, GHSRV_CONNECTION_STOPPED_AT_DEADLINE, kNoT,
          GHSRV_LIMIT_NONE, GHSRV_TIMEOUT_DRAIN},
      {"the peer's close",
          [](WsRig & r) {
            ASSERT_EQ(ghsrv_session_input_end(r.s), GHSRV_OK);
          },
          GHSRV_WS_END_ABNORMAL, GHSRV_CONNECTION_PEER_CLOSED, kNoT,
          GHSRV_LIMIT_NONE, kNoT},
  };
  for (const Row & row : rows) {
    WsRig r(GHSRV_ENGINE_HTTP1);
    // As seldom as is allowed: a Ping due is counted, and ends nothing.
    r.timeouts.ws_ping_interval_ms = r.timeouts.ws_idle_ms / 2;
    r.Open();
    row.act(r);
    r.Out();
    ExpectWs(r, row.cls, row.name);
    const GHSRV_EngineEnd e = r.End();
    EXPECT_EQ(e.cause, row.cause) << row.name;
    EXPECT_EQ(e.timeout, row.timeout) << row.name;
    EXPECT_EQ(e.limit, row.limit) << row.name;
    if (row.counted != 0) {
      EXPECT_EQ(r.Stats().engine.timeouts[row.counted], 1u)
          << row.name << " [check: ws-timeout-counted]";
    }
  }
}

// The same on a tunnel ends the stream alone: its timeouts are counted, and
// the connection has not ended for them.
TEST(CountsSession, ATunnelsEndIsNotItsConnections) {
  WsRig r(GHSRV_ENGINE_HTTP2);
  r.timeouts.ws_ping_interval_ms = 1000;
  r.timeouts.ws_idle_ms = 2500;
  r.Open();
  r.Tick(r.now + 1000);
  r.Out();
  r.Tick(r.now + 1000);
  r.Out();
  EXPECT_EQ(r.Stats().engine.timeouts[GHSRV_TIMEOUT_WS_PING], 2u);
  r.Tick(r.now + 500);
  r.Out();
  EXPECT_EQ(r.Stats().engine.timeouts[GHSRV_TIMEOUT_WS_IDLE], 1u);
  r.Tick(r.now + r.timeouts.ws_close_ms);
  r.Out();
  EXPECT_EQ(r.Stats().engine.timeouts[GHSRV_TIMEOUT_WS_CLOSE], 1u);
  EXPECT_EQ(r.End().cause, GHSRV_CONNECTION_NONE);
  ExpectWs(r, GHSRV_WS_END_ABNORMAL, "tunnel");
}

// A Ping that was due is counted on a connection that is one WebSocket's too,
// and is not why it ended.
TEST(CountsSession, APingThatWasDueEndsNothing) {
  WsRig r(GHSRV_ENGINE_HTTP1);
  r.timeouts.ws_ping_interval_ms = 1000;
  r.Open();
  r.Tick(r.now + 1000);
  r.Out();
  EXPECT_EQ(r.Stats().engine.timeouts[GHSRV_TIMEOUT_WS_PING], 1u);
  EXPECT_EQ(r.End().cause, GHSRV_CONNECTION_NONE)
      << "[check: ws-ping-is-no-cause]";
}

// A connection that carries tunnels is not one WebSocket's: it is not said to
// have been upgraded, an abort of one tunnel does not end it, and a tunnel
// whose stream the client leaves open after both Closes is counted for that.
TEST(CountsSession, ATunnelIsOneStreamOfItsConnection) {
  {
    WsRig r(GHSRV_ENGINE_HTTP2);
    r.Open();
    EXPECT_EQ(ghsrv_session_is_upgraded(r.s), 0) << "[check: h2-not-upgraded]";
    ASSERT_EQ(ghsrv_request_abort(r.got[0], nullptr), GHSRV_OK);
    r.Out();
    EXPECT_EQ(r.End().cause, GHSRV_CONNECTION_NONE)
        << "[check: tunnel-abort-alone]";
  }
  {
    WsRig r(GHSRV_ENGINE_HTTP1);
    r.Open();
    EXPECT_NE(ghsrv_session_is_upgraded(r.s), 0);
  }
  {
    WsRig r(GHSRV_ENGINE_HTTP2);
    r.Open();
    ASSERT_EQ(ghsrv_ws_close(r.got[0], 1000, nullptr, 0, nullptr), GHSRV_OK);
    r.Out();
    r.Frame(wsrig::close_frame(1000));
    r.Tick(r.now + r.timeouts.ws_close_ms - 1);
    EXPECT_EQ(r.Stats().engine.timeouts[GHSRV_TIMEOUT_WS_CLOSE], 0u);
    r.Tick(r.now + 1);
    r.Out();
    EXPECT_EQ(r.Stats().engine.timeouts[GHSRV_TIMEOUT_WS_CLOSE], 1u)
        << "[check: ws-end-timeout]";
    ExpectWs(r, GHSRV_WS_END_NORMAL, "tunnel left open");
  }
}

// A client that takes nothing: the write clock ends the connection, and what
// the WebSocket had already ended with stays what it is counted under.
TEST(CountsSession, AWebSocketNobodyReadsRunsOutOfTime) {
  {
    WsRig r(GHSRV_ENGINE_HTTP1);
    r.Open();
    ASSERT_EQ(ghsrv_ws_send(r.got[0], false, "hello", 5, true, nullptr),
        GHSRV_OK);
    r.Spin();
    for (int i = 0; i < 100 && r.End().cause == GHSRV_CONNECTION_NONE; i++) {
      r.Tick(ghsrv_session_next_deadline(r.s));
    }
    EXPECT_EQ(r.Stats().engine.timeouts[GHSRV_TIMEOUT_WRITE_PROGRESS], 1u)
        << "[check: ws-write-timeout]";
    EXPECT_EQ(r.End().cause, GHSRV_CONNECTION_TIMEOUT);
    EXPECT_EQ(r.End().timeout, GHSRV_TIMEOUT_WRITE_PROGRESS);
    ExpectWs(r, GHSRV_WS_END_ABNORMAL, "nothing taken");
  }
  {
    // The client's Close has been answered, and the answer is not taken.
    WsRig r(GHSRV_ENGINE_HTTP1);
    r.Open();
    r.Read();
    r.In(wsrig::close_frame(1000));
    for (int i = 0; i < 100 && r.End().cause == GHSRV_CONNECTION_NONE; i++) {
      r.Tick(ghsrv_session_next_deadline(r.s));
    }
    EXPECT_EQ(r.End().timeout, GHSRV_TIMEOUT_WRITE_PROGRESS);
    const GHSRV_SessionStats st = r.Stats();
    EXPECT_EQ(st.ws_ended[GHSRV_WS_END_NORMAL], 1u)
        << "[check: ws-first-end]";
    EXPECT_EQ(st.ws_ended[GHSRV_WS_END_ABNORMAL], 0u);
  }
}

// Each allocation refused in turn as a message arrives. What it ends, it ends
// for want of memory: no mistake of the client's, and none of this library's.
TEST(CountsSession, AWebSocketThatRanOutOfMemorySaysSo) {
  int ended = 0;
  int unread = 0;
  long k = 0;
  for (; k < 200; k++) {
    WsRig r(GHSRV_ENGINE_HTTP1);
    r.Open();
    r.counting.fail_at = static_cast<long>(r.counting.allocations.load()) + k;
    const std::string b = wsrig::ping("are you there") +
        wsrig::text(std::string(100000, 'x'));
    const GHSRV_Result took = ghsrv_session_input(
        r.s, reinterpret_cast<const uint8_t *>(b.data()), b.size());
    EXPECT_TRUE(took == GHSRV_OK || took == GHSRV_ERR_OOM) << took;
    r.Spin();
    GHSRV_Result read = GHSRV_OK;
    (void)ghsrv_ws_read(r.got[0],
        [](GHSRV_Request *, GHSRV_Result result, const GHSRV_WsEvent *,
            void * u) { *static_cast<GHSRV_Result *>(u) = result; },
        &read, nullptr);
    r.Spin();
    r.Out();
    const bool refused = r.counting.fail_at.load() < 0;
    r.counting.fail_at = -1;
    r.Out();
    if (!refused) {
      break;
    }
    const GHSRV_EngineEnd e = r.End();
    if (e.cause != GHSRV_CONNECTION_NONE) {
      ended++;
      EXPECT_EQ(e.cause, GHSRV_CONNECTION_OUT_OF_MEMORY)
          << "allocation " << k << " [check: ws-memory-cause]";
    }
    if (read == GHSRV_ERR_OOM) {
      unread++;
      EXPECT_EQ(e.cause, GHSRV_CONNECTION_OUT_OF_MEMORY)
          << "allocation " << k << " [check: ws-memory-read]";
    }
  }
  EXPECT_LT(k, 200);
  EXPECT_GT(ended, 0);
  EXPECT_GT(unread, 0);
}

// The client leaving is answered with a Close and a wait, which is the
// WebSocket's own and not a stop's.
TEST(CountsSession, AClientsGoawayTimesTheClosingHandshake) {
  WsRig r(GHSRV_ENGINE_HTTP2);
  r.Open();
  r.In(h2rig::Goaway(0, 0));
  r.Out();
  r.Tick(r.now + r.timeouts.ws_close_ms);
  EXPECT_EQ(r.Stats().engine.timeouts[GHSRV_TIMEOUT_WS_CLOSE], 1u)
      << "[check: ws-goaway-kind]";
  EXPECT_EQ(r.Stats().engine.timeouts[GHSRV_TIMEOUT_DRAIN], 0u);
}

// A stop that would wait longer does not make that wait its own.
TEST(CountsSession, AStopAfterTheClientsGoawayLeavesItsWait) {
  WsRig r(GHSRV_ENGINE_HTTP2);
  r.Open();
  r.In(h2rig::Goaway(0, 0));
  r.Out();
  ASSERT_EQ(ghsrv_session_shutdown(r.s, r.now + 10 * r.timeouts.ws_close_ms),
      GHSRV_OK);
  r.Out();
  r.Tick(r.now + r.timeouts.ws_close_ms);
  EXPECT_EQ(r.Stats().engine.timeouts[GHSRV_TIMEOUT_WS_CLOSE], 1u)
      << "[check: ws-goaway-then-stop]";
  EXPECT_EQ(r.Stats().engine.timeouts[GHSRV_TIMEOUT_DRAIN], 0u);
}

// Want of memory before there is a WebSocket: a refusal of the handshake that cannot
// be written, and octets of a tunnel that arrive before it is accepted.
TEST(CountsSession, AHandshakeThatRanOutOfMemorySaysSo) {
  for (auto kind : {GHSRV_ENGINE_HTTP1, GHSRV_ENGINE_HTTP2}) {
    EachRefused<WsRig>(kind,
        [](WsRig & r) {
          r.Make();
          r.Ask("12");
        },
        [](WsRig & r) {
          (void)ghsrv_ws_accept(r.got[0], nullptr,
              [](GHSRV_Request *, GHSRV_Result, unsigned, void *) {}, nullptr,
              nullptr);
          r.Spin();
        },
        [&](WsRig & r, long k) {
          const Ended e = HowEnded(r.got[0]);
          const std::string what =
              std::to_string(kind) + " allocation " + std::to_string(k);
          const uint64_t refused = r.Stats().engine.responses[4];
          EXPECT_EQ(e.outcome == GHSRV_REQUEST_COMPLETE, refused == 1)
              << what << " [check: ws-refusal-memory]";
          return e.outcome == GHSRV_REQUEST_OUT_OF_MEMORY;
        });
  }
  EachRefused<WsRig>(GHSRV_ENGINE_HTTP2,
      [](WsRig & r) {
        r.Make();
        r.Ask();
      },
      [](WsRig & r) { r.In(Data(1, wsrig::text("early"))); },
      [](WsRig & r, long k) {
        const Ended e = HowEnded(r.got[0]);
        if (e.outcome != GHSRV_REQUEST_OUT_OF_MEMORY) {
          return false;
        }
        EXPECT_EQ(e.status, 500u)
            << "allocation " << k << " [check: tunnel-memory-status]";
        return true;
      });
}

// As many tunnels as there may be, one of them ended on both sides and its
// Close not read by the application: the next is refused, and reported once.
TEST(CountsSession, ATunnelPastTheirNumberIsReported) {
  WsRig r(GHSRV_ENGINE_HTTP2);
  r.limits.h2_max_dispatched_streams = 1;
  r.Open();
  r.Frame(wsrig::close_frame(1000));
  r.In(Data(1, "", true));
  r.Out();
  r.In(Headers(3,
      {{":method", "CONNECT"}, {":scheme", "http"}, {":protocol", "websocket"},
          {":authority", "example.com"}, {":path", "/chat"},
          {"sec-websocket-version", "13"}},
      false));
  r.Out();
  r.observed.Deliver();
  EXPECT_EQ(r.got.size(), 1u);
  int refused = 0;
  for (const GHSRV_RequestReport & p : r.observed.seen.Reports()) {
    if (p.outcome == GHSRV_REQUEST_ENGINE_ANSWERED) {
      refused++;
      EXPECT_EQ(p.refusal, GHSRV_REFUSE_OVER_BUDGET);
    }
  }
  EXPECT_EQ(refused, 1) << "[check: tunnels-full-reported]";
  EXPECT_EQ(r.Stats().engine.refusals[GHSRV_REFUSE_OVER_BUDGET], 1u);
}

// An application that lets go of an open one, and a handshake refused.
TEST(CountsSession, AWebSocketsRequestHasOneOutcome) {
  for (auto kind : {GHSRV_ENGINE_HTTP1, GHSRV_ENGINE_HTTP2}) {
    const std::string what = std::to_string(kind);
    {
      WsRig r(kind);
      r.Open();
      r.Release(0);
      r.Out();
      ExpectOne(r, {GHSRV_REQUEST_WEBSOCKET, GHSRV_CANCEL_NONE, kNoT, kNoR,
                       r.two() ? 200u : 101u},
          what);
      r.Frame(wsrig::close_frame(1011));
      ExpectWs(r, GHSRV_WS_END_INTERNAL, what);
      EXPECT_EQ(r.End().cause,
          r.two() ? GHSRV_CONNECTION_NONE : GHSRV_CONNECTION_APPLICATION)
          << what;
    }
    {
      WsRig r(kind);
      r.Make();
      r.Ask("12");
      r.Answer();
      ASSERT_NE(r.accepted, GHSRV_OK) << what;
      const Ended want{
          GHSRV_REQUEST_COMPLETE, GHSRV_CANCEL_NONE, kNoT, kNoR,
          r.two() ? 400u : 426u};
      // On HTTP/1.1 it is the connection's last word too.
      EXPECT_EQ(r.End().status, r.two() ? 0u : 426u)
          << what << " [check: ws-refused-status]";
      ExpectOne(r, want, what);
      ExpectEnded(r.got[0], want, what);
      EXPECT_EQ(r.Stats().ws_opened, 0u) << what;
      EXPECT_EQ(r.Stats().engine.responses[4], 1u) << what;
    }
    {
      // Destroyed while open: one end, and an abnormal one.
      WsRig r(kind);
      r.Open();
      ghsrv_session_destroy(r.s);
      r.s = nullptr;
      EXPECT_EQ(HowEnded(r.got[0]).outcome, GHSRV_REQUEST_WEBSOCKET) << what;
      EXPECT_EQ(r.counted.websockets_ended[GHSRV_WS_END_ABNORMAL], 1u) << what;
      EXPECT_EQ(counts::Sum(r.counted.websockets_ended), 1u) << what;
    }
  }
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
