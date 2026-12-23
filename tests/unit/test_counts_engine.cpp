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
 * What an engine counts, why it says an exchange or its connection ended, and
 * which requests it tells its caller it answered itself.
 *
 * Each row drives one thing and reads one count, and then reads that every
 * other count is what the row says: a count raised twice, or in the wrong
 * slot, fails as one not raised does.
 */

#include "../../src/engine/engine_internal.h"
#include "../counting_allocator.h"
#include "../h2_rig.h"

#include <ghoti.io/http/h2conn.h>

#include <algorithm>
#include <functional>
#include <map>

namespace {

using counting_allocator::Counting;
using namespace h2rig;

struct Told {
  GHSRV_RefusalCause cause;
  GHSRV_TimeoutKind timeout;
  unsigned status;
  std::string method;
  std::string target;
  bool head;
  unsigned major;
  unsigned minor;
};

void Tell(void * user, const GHSRV_RefusedRequest * r) {
  Told t{r->cause, r->timeout, r->status, "", "", r->head != nullptr, r->major,
      r->minor};
  if (r->head != nullptr) {
    t.method = Str(r->head->method, r->head->method_len);
    t.target = Str(r->head->target, r->head->target_len);
  }
  static_cast<std::vector<Told> *>(user)->push_back(t);
}

// The nonzero counts, by name and slot.
using Counts = std::map<std::string, uint64_t>;

Counts Of(const GHSRV_Engine * e) {
  GHSRV_EngineStats s;
  std::memset(&s, 0xA5, sizeof s);
  ghsrv_engine_stats(e, &s);
  EXPECT_EQ(s.size, sizeof s);
  Counts out;
  auto add = [&](const char * name, const uint64_t * v, size_t n) {
    for (size_t i = 0; i < n; i++) {
      if (v[i] != 0) {
        out[std::string(name) + "." + std::to_string(i)] = v[i];
      }
    }
  };
  add("refusal", s.refusals, GHSRV_REFUSAL_COUNT);
  add("response", s.responses, GHSRV_STATUS_CLASS_COUNT);
  add("timeout", s.timeouts, GHSRV_TIMEOUT_COUNT);
  add("reset_out", s.h2_resets_sent, GHSRV_H2_CODE_COUNT);
  add("reset_in", s.h2_resets_received, GHSRV_H2_CODE_COUNT);
  add("goaway_out", s.h2_goaways_sent, GHSRV_H2_CODE_COUNT);
  add("goaway_in", s.h2_goaways_received, GHSRV_H2_CODE_COUNT);
  add("internal", &s.internal_errors, 1);
  return out;
}

std::string N(const char * name, int slot) {
  return std::string(name) + "." + std::to_string(slot);
}

GHSRV_EngineEnd End(const GHSRV_Engine * e) {
  GHSRV_EngineEnd end;
  std::memset(&end, 0xA5, sizeof end);
  ghsrv_engine_end(e, &end);
  return end;
}

void ExpectEnd(const GHSRV_Engine * e, GHSRV_ConnectionCause cause,
    GHSRV_TimeoutKind timeout, GHSRV_LimitKind limit,
    GHSRV_RefusalCause refusal, uint32_t code, unsigned status,
    const std::string & what) {
  const GHSRV_EngineEnd end = End(e);
  EXPECT_EQ(end.cause, cause) << what;
  EXPECT_EQ(end.timeout, timeout) << what;
  EXPECT_EQ(end.limit, limit) << what;
  EXPECT_EQ(end.refusal, refusal) << what;
  EXPECT_EQ(end.h2_code, code) << what;
  EXPECT_EQ(end.status, status) << what;
}

constexpr auto kNoTimeout = static_cast<GHSRV_TimeoutKind>(0);
constexpr auto kNoRefusal = static_cast<GHSRV_RefusalCause>(0);

struct Cancel {
  uint64_t exchange;
  GHSRV_CancelCause cause;
  GHSRV_TimeoutKind timeout;
  GHSRV_RefusalCause refusal;
  unsigned status;
  bool operator==(const Cancel & o) const {
    return exchange == o.exchange && cause == o.cause && timeout == o.timeout &&
        refusal == o.refusal && status == o.status;
  }
};

std::ostream & operator<<(std::ostream & out, const Cancel & c) {
  return out << "{exchange " << c.exchange << " cause " << c.cause
             << " timeout " << c.timeout << " refusal " << c.refusal
             << " status " << c.status << "}";
}

// An engine of either protocol fed octets, its cancellations kept whole.
struct Peer {
  GHSRV_Engine * e = nullptr;
  GHSRV_EngineKind kind;
  uint64_t now = kStart;
  GHSRV_Limits limits;
  GHSRV_Timeouts timeouts;
  const GHSRV_Allocator * allocator = nullptr;
  std::vector<Told> told;
  std::vector<Cancel> cancels;
  std::vector<uint64_t> heads;
  int closes = 0;
  bool hold_output = false;
  std::string held;
  std::string out;
  bool settings_ack = true;

  explicit Peer(GHSRV_EngineKind k) : kind(k) {
    ghsrv_limits_default(&limits);
    ghsrv_timeouts_default(&timeouts);
  }
  ~Peer() { ghsrv_engine_destroy(e); }
  Peer(const Peer &) = delete;
  Peer & operator=(const Peer &) = delete;

  void Start() {
    ASSERT_EQ(ghsrv_engine_create(GHSRV_ROLE_SERVER, kind, &limits, &timeouts,
                  now, allocator, &e),
        GHSRV_OK);
    ghsrv_engine_set_refused(e, Tell, &told);
    Drain();
  }
  void Open() {
    Start();
    Feed(Preface() + (settings_ack ? SettingsAck() : ""));
  }
  void Keep(const GHSRV_EngineEvent & ev) {
    if (ev.type == GHSRV_ENGINE_EVENT_CANCELLED) {
      cancels.push_back(
          {ev.exchange, ev.cause, ev.timeout, ev.refusal, ev.status});
      return;
    }
    // Only a cancellation says why.
    EXPECT_EQ(ev.cause, GHSRV_CANCEL_NONE);
    EXPECT_EQ(ev.timeout, 0);
    EXPECT_EQ(ev.refusal, 0);
    EXPECT_EQ(ev.status, 0);
    if (ev.type == GHSRV_ENGINE_EVENT_HEAD) {
      heads.push_back(ev.exchange);
    }
    closes += ev.type == GHSRV_ENGINE_EVENT_CLOSE;
  }
  void Drain() {
    size_t n = 0;
    const uint8_t * p = ghsrv_engine_output(e, &n);
    if (hold_output || n == 0) {
      return;
    }
    out.append(reinterpret_cast<const char *>(p), n);
    ASSERT_EQ(ghsrv_engine_output_consume(e, now, n), GHSRV_OK);
  }
  void Feed(const std::string & bytes = "") {
    held += bytes;
    for (int i = 0; i < 1000000; i++) {
      size_t used = 0;
      GHSRV_EngineEvent ev;
      ASSERT_EQ(ghsrv_engine_feed(
                    e, now, held.data(), held.size(), &used, &ev),
          GHSRV_OK);
      held.erase(0, used);
      Keep(ev);
      Drain();
      if (ev.type == GHSRV_ENGINE_EVENT_NONE && (used == 0 || held.empty())) {
        return;
      }
    }
  }
  void Finish() {
    for (int i = 0; i < 100; i++) {
      GHSRV_EngineEvent ev;
      ASSERT_EQ(ghsrv_engine_finish(e, now, &ev), GHSRV_OK);
      Keep(ev);
      Drain();
      if (ev.type == GHSRV_ENGINE_EVENT_NONE) {
        return;
      }
    }
  }
  void Tick(uint64_t at) {
    now = at;
    for (int i = 0; i < 1000; i++) {
      GHSRV_EngineEvent ev;
      ASSERT_EQ(ghsrv_engine_tick(e, now, &ev), GHSRV_OK);
      Keep(ev);
      Drain();
      if (ev.type == GHSRV_ENGINE_EVENT_NONE &&
          ghsrv_engine_next_deadline(e) > now) {
        return;
      }
    }
    FAIL() << "the timers never settle";
  }
  // To the next deadline, and what it does.
  void TickDue() { Tick(ghsrv_engine_next_deadline(e)); }
  GHSRV_Result Respond(uint64_t x, unsigned status, int end) {
    GHSRV_ResponseHead h{};
    h.status = static_cast<uint16_t>(status);
    const GHSRV_Result r = ghsrv_engine_respond(e, now, x, &h, end);
    Drain();
    return r;
  }
  GHSRV_Result Send(uint64_t x, const std::string & data, int end) {
    size_t took = 0;
    const GHSRV_Result r = ghsrv_engine_send_body(
        e, now, x, data.data(), data.size(), end, &took);
    Drain();
    return r;
  }
};

struct H1 : Peer {
  H1() : Peer(GHSRV_ENGINE_HTTP1) {}
};
struct H2 : Peer {
  H2() : Peer(GHSRV_ENGINE_HTTP2) {}
};

std::string Get1(const std::string & extra = "") {
  return "GET /p HTTP/1.1\r\nHost: a\r\n" + extra + "\r\n";
}
std::string Post1(const std::string & extra) {
  return "POST /p HTTP/1.1\r\nHost: a\r\n" + extra + "\r\n";
}

// One count; 0 for one that is not there.
uint64_t At(const Counts & c, const std::string & name) {
  const auto it = c.find(name);
  return it == c.end() ? 0 : it->second;
}

GHSRV_ConnectionCause ConnectionCauseOf(GHSRV_LimitKind limit) {
  return limit != GHSRV_LIMIT_NONE ? GHSRV_CONNECTION_LIMIT
                                   : GHSRV_CONNECTION_CODEC_ERROR;
}

} // namespace

// ---- Nothing, and the arguments ---------------------------------------------

TEST(CountsEngine, ANewEngineHasCountedNothing) {
  for (auto kind : {GHSRV_ENGINE_HTTP1, GHSRV_ENGINE_HTTP2}) {
    Peer p(kind);
    p.Start();
    EXPECT_EQ(Of(p.e), Counts());
    ExpectEnd(p.e, GHSRV_CONNECTION_NONE, kNoTimeout, GHSRV_LIMIT_NONE,
        kNoRefusal, 0, 0, "new");
  }
  EXPECT_EQ(Of(nullptr), Counts());
  ExpectEnd(nullptr, GHSRV_CONNECTION_NONE, kNoTimeout, GHSRV_LIMIT_NONE,
      kNoRefusal, 0, 0, "none");
  ghsrv_engine_stats(nullptr, nullptr);
  ghsrv_engine_end(nullptr, nullptr);
}

// ---- HTTP/1.1 ----------------------------------------------------------------

// Each final head once, by the hundreds of its status; an interim one never.
TEST(CountsEngine, Http1CountsEachFinalResponse) {
  H1 p;
  p.Start();
  const unsigned statuses[] = {200, 204, 304, 404, 404, 404, 503};
  uint64_t x = 0;
  for (unsigned status : statuses) {
    p.Feed(Get1());
    x++;
    ASSERT_EQ(p.Respond(x, 103, 0), GHSRV_OK);
    ASSERT_EQ(p.Respond(x, status, 1), GHSRV_OK);
    // One refused is not one sent.
    ASSERT_NE(p.Respond(x, 200, 1), GHSRV_OK);
  }
  EXPECT_EQ(Of(p.e),
      (Counts{{"response.2", 2}, {"response.3", 1}, {"response.4", 3},
          {"response.5", 1}}));
  EXPECT_TRUE(p.told.empty());
  ExpectEnd(p.e, GHSRV_CONNECTION_NONE, kNoTimeout, GHSRV_LIMIT_NONE,
      kNoRefusal, 0, 0, "open");
}

TEST(CountsEngine, Http1RefusesEachHeadUnderItsOwnCause) {
  struct Row {
    std::string sent;
    GHSRV_RefusalCause cause;
    unsigned status;
    GHSRV_LimitKind limit;
    std::string method; // as told; "" for a head not read whole
  };
  const Row rows[] = {
      {"GET /p HTTP/1.1\r\nHost: a\r\nno colon\r\n\r\n",
          GHSRV_REFUSE_MALFORMED, 400, GHSRV_LIMIT_NONE, ""},
      {"GET /p HTTP/3.0\r\nHost: a\r\n\r\n", GHSRV_REFUSE_VERSION, 505,
          GHSRV_LIMIT_NONE, ""},
      {Post1("Transfer-Encoding: gzip, chunked\r\n"),
          GHSRV_REFUSE_TRANSFER_CODING, 501, GHSRV_LIMIT_NONE, "POST"},
      {"GET /" + std::string(100000, 'a') + " HTTP/1.1\r\n",
          GHSRV_REFUSE_TARGET, 414, GHSRV_LIMIT_TARGET, ""},
      {std::string(100000, 'M') + " / HTTP/1.1\r\n", GHSRV_REFUSE_METHOD, 501,
          GHSRV_LIMIT_METHOD, ""},
      {Get1("X: " + std::string(200000, 'x') + "\r\n"), GHSRV_REFUSE_FIELDS,
          431, GHSRV_LIMIT_FIELD_SECTION, ""},
  };
  for (const Row & row : rows) {
    const std::string what = "cause " + std::to_string(row.cause);
    H1 p;
    p.Start();
    p.Feed(row.sent);
    EXPECT_EQ(Of(p.e), (Counts{{N("refusal", row.cause), 1},
                           {N("response", row.status / 100), 1}}))
        << what;
    ExpectEnd(p.e, ConnectionCauseOf(row.limit), kNoTimeout, row.limit,
        row.cause, 0, row.status, what);
    ASSERT_EQ(p.told.size(), 1u) << what << " [check: h1-refusal-told]";
    EXPECT_EQ(p.told[0].cause, row.cause) << what;
    EXPECT_EQ(p.told[0].timeout, 0) << what;
    EXPECT_EQ(p.told[0].status, row.status) << what;
    EXPECT_EQ(p.told[0].major, 1u) << what;
    EXPECT_EQ(p.told[0].method, row.method) << what;
    EXPECT_TRUE(p.cancels.empty()) << what;
    EXPECT_TRUE(p.heads.empty()) << what;
  }
}

// An expectation that cannot be met ends the connection for itself, and the
// head it came with is told whole.
TEST(CountsEngine, Http1CountsAnExpectationAsARefusal) {
  H1 p;
  p.Start();
  p.Feed(Get1());
  ASSERT_EQ(p.Respond(1, 200, 1), GHSRV_OK);
  p.Feed(Post1("Expect: a-pony\r\nContent-Length: 1\r\n"));
  EXPECT_EQ(Of(p.e), (Counts{{N("refusal", GHSRV_REFUSE_EXPECTATION), 1},
                         {"response.2", 1}, {"response.4", 1}}));
  ExpectEnd(p.e, GHSRV_CONNECTION_REFUSED, kNoTimeout, GHSRV_LIMIT_NONE,
      GHSRV_REFUSE_EXPECTATION, 0, 417, "expectation");
  ASSERT_EQ(p.told.size(), 1u);
  EXPECT_EQ(p.told[0].cause, GHSRV_REFUSE_EXPECTATION);
  EXPECT_EQ(p.told[0].status, 417u);
  EXPECT_EQ(p.told[0].method, "POST");
  EXPECT_EQ(p.told[0].target, "/p");
  EXPECT_EQ(p.told[0].minor, 1u);
}

// Content refused after its request was reported cancels it, with the status
// the client was given; it is not told as one the caller never heard of.
TEST(CountsEngine, Http1RefusesContentUnderItsOwnCause) {
  struct Row {
    std::string content;
    GHSRV_RefusalCause cause;
    unsigned status;
    GHSRV_LimitKind limit;
    GHSRV_CancelCause cancel;
  };
  const Row rows[] = {
      {"80\r\n" + std::string(128, 'x') + "\r\n", GHSRV_REFUSE_BODY, 413,
          GHSRV_LIMIT_BODY_MAX_BYTES, GHSRV_CANCEL_REFUSED},
      {"zz\r\n", GHSRV_REFUSE_MALFORMED, 400, GHSRV_LIMIT_NONE,
          GHSRV_CANCEL_CODEC_ERROR},
      {"1;" + std::string(100000, 'e') + "\r\n", GHSRV_REFUSE_CHUNK_LINE, 400,
          GHSRV_LIMIT_CHUNK_LINE, GHSRV_CANCEL_REFUSED},
      {"0\r\nT: " + std::string(200000, 't') + "\r\n\r\n",
          GHSRV_REFUSE_TRAILERS, 431, GHSRV_LIMIT_TRAILER_SECTION,
          GHSRV_CANCEL_REFUSED},
  };
  for (const Row & row : rows) {
    const std::string what = "cause " + std::to_string(row.cause);
    H1 p;
    p.limits.body_max_bytes = 100;
    p.Start();
    p.Feed(Post1("Transfer-Encoding: chunked\r\n"));
    ASSERT_EQ(p.heads.size(), 1u);
    p.Feed(row.content);
    EXPECT_EQ(Of(p.e), (Counts{{N("refusal", row.cause), 1}, {"response.4", 1}}))
        << what;
    ExpectEnd(p.e, ConnectionCauseOf(row.limit), kNoTimeout, row.limit,
        row.cause, 0, row.status, what);
    ASSERT_EQ(p.cancels.size(), 1u) << what;
    EXPECT_EQ(p.cancels[0],
        (Cancel{1, row.cancel, kNoTimeout, row.cause, row.status}))
        << what << " [check: h1-cancel-cause]";
    EXPECT_TRUE(p.told.empty()) << what << " [check: h1-refusal-told-twice]";
  }
}

// The peer closing in the middle of a message is the connection lost, however
// the message is judged; closing between messages is its close.
TEST(CountsEngine, Http1TellsACloseFromAMistake) {
  {
    H1 p;
    p.Start();
    p.Feed(Post1("Content-Length: 5\r\n") + "ab");
    p.Finish();
    ASSERT_EQ(p.cancels.size(), 1u);
    EXPECT_EQ(p.cancels[0].cause, GHSRV_CANCEL_CONNECTION_LOST);
    EXPECT_EQ(End(p.e).cause, GHSRV_CONNECTION_PEER_CLOSED);
    EXPECT_TRUE(p.told.empty());
  }
  {
    H1 p;
    p.Start();
    p.Feed("GET / HT");
    p.Finish();
    EXPECT_EQ(End(p.e).cause, GHSRV_CONNECTION_PEER_CLOSED);
    ASSERT_EQ(p.told.size(), 1u);
    EXPECT_EQ(p.told[0].cause, GHSRV_REFUSE_MALFORMED);
  }
  {
    H1 p;
    p.Start();
    p.Feed(Get1());
    ASSERT_EQ(p.Respond(1, 200, 1), GHSRV_OK);
    p.Finish();
    EXPECT_EQ(End(p.e).cause, GHSRV_CONNECTION_PEER_CLOSED);
    EXPECT_EQ(Of(p.e), (Counts{{"response.2", 1}}));
    EXPECT_TRUE(p.told.empty());
  }
}

// Every timer of the protocol, fired alone: its own count once, and what it
// ended says which it was.
TEST(CountsEngine, Http1CountsEachTimeoutUnderItsKind) {
  const Counts none;
  {
    H1 p;
    p.Start();
    p.Feed(Get1());
    ASSERT_EQ(p.Respond(1, 200, 1), GHSRV_OK);
    p.TickDue();
    EXPECT_EQ(Of(p.e),
        (Counts{{"response.2", 1}, {N("timeout", GHSRV_TIMEOUT_H1_IDLE), 1}}))
        << "[check: h1-timeout-counted]";
    ExpectEnd(p.e, GHSRV_CONNECTION_TIMEOUT, GHSRV_TIMEOUT_H1_IDLE,
        GHSRV_LIMIT_NONE, kNoRefusal, 0, 0, "idle");
    EXPECT_TRUE(p.told.empty());
  }
  {
    // A head begun: answered 408, and told as a request nobody was given.
    H1 p;
    p.Start();
    p.Feed("GET /p HTTP/1.1\r\nHost: a\r\n");
    p.TickDue();
    EXPECT_EQ(Of(p.e),
        (Counts{{"response.4", 1}, {N("timeout", GHSRV_TIMEOUT_H1_HEAD), 1}}));
    ExpectEnd(p.e, GHSRV_CONNECTION_TIMEOUT, GHSRV_TIMEOUT_H1_HEAD,
        GHSRV_LIMIT_NONE, kNoRefusal, 0, 408, "head");
    ASSERT_EQ(p.told.size(), 1u);
    EXPECT_EQ(p.told[0].cause, 0);
    EXPECT_EQ(p.told[0].timeout, GHSRV_TIMEOUT_H1_HEAD);
    EXPECT_EQ(p.told[0].status, 408u);
    // The wait after it is a timeout too, and not why it ended.
    p.TickDue();
    EXPECT_EQ(Of(p.e),
        (Counts{{"response.4", 1}, {N("timeout", GHSRV_TIMEOUT_H1_HEAD), 1},
            {N("timeout", GHSRV_TIMEOUT_LINGER), 1}}));
    EXPECT_EQ(End(p.e).timeout, GHSRV_TIMEOUT_H1_HEAD);
    EXPECT_EQ(p.closes, 1);
  }
  {
    H1 p;
    p.Start();
    p.Feed(Post1("Content-Length: 5\r\n") + "ab");
    ASSERT_EQ(ghsrv_engine_consume(p.e, p.now, 1, 2), GHSRV_OK);
    p.TickDue();
    if (p.cancels.empty()) {
      p.TickDue(); // the rate's first window
    }
    EXPECT_EQ(Of(p.e),
        (Counts{{"response.4", 1},
            {N("timeout", GHSRV_TIMEOUT_BODY_PROGRESS), 1}}));
    ASSERT_EQ(p.cancels.size(), 1u);
    EXPECT_EQ(p.cancels[0], (Cancel{1, GHSRV_CANCEL_TIMEOUT,
                                GHSRV_TIMEOUT_BODY_PROGRESS, kNoRefusal, 408}))
        << "[check: h1-timeout-cause]";
    ExpectEnd(p.e, GHSRV_CONNECTION_TIMEOUT, GHSRV_TIMEOUT_BODY_PROGRESS,
        GHSRV_LIMIT_NONE, kNoRefusal, 0, 408, "body");
    EXPECT_TRUE(p.told.empty());
  }
  {
    H1 p;
    p.Start();
    p.Feed(Get1());
    p.hold_output = true;
    ASSERT_EQ(p.Respond(1, 200, 0), GHSRV_OK);
    ASSERT_EQ(p.Send(1, "abc", 0), GHSRV_OK);
    for (int i = 0; i < 100 && p.closes == 0; i++) {
      p.TickDue();
    }
    EXPECT_EQ(Of(p.e),
        (Counts{{"response.2", 1},
            {N("timeout", GHSRV_TIMEOUT_WRITE_PROGRESS), 1}}));
    ASSERT_EQ(p.cancels.size(), 1u);
    EXPECT_EQ(p.cancels[0], (Cancel{1, GHSRV_CANCEL_TIMEOUT,
                                GHSRV_TIMEOUT_WRITE_PROGRESS, kNoRefusal, 0}));
    ExpectEnd(p.e, GHSRV_CONNECTION_TIMEOUT, GHSRV_TIMEOUT_WRITE_PROGRESS,
        GHSRV_LIMIT_NONE, kNoRefusal, 0, 0, "write");
  }
  {
    H1 p;
    p.Start();
    p.Feed(Get1());
    ASSERT_EQ(ghsrv_engine_shutdown(p.e, p.now, p.now + 50), GHSRV_OK);
    p.Tick(p.now + 49);
    EXPECT_EQ(Of(p.e), none);
    p.Tick(p.now + 1);
    EXPECT_EQ(Of(p.e), (Counts{{N("timeout", GHSRV_TIMEOUT_DRAIN), 1}}));
    ASSERT_EQ(p.cancels.size(), 1u);
    EXPECT_EQ(p.cancels[0], (Cancel{1, GHSRV_CANCEL_DRAIN_DEADLINE,
                                GHSRV_TIMEOUT_DRAIN, kNoRefusal, 0}))
        << "[check: h1-drain-cause]";
    ExpectEnd(p.e, GHSRV_CONNECTION_STOPPED_AT_DEADLINE, kNoTimeout,
        GHSRV_LIMIT_NONE, kNoRefusal, 0, 0, "drain");
  }
}

// A stop that is kept, a response that closes, and an application that fails.
TEST(CountsEngine, Http1SaysWhyAnOrderlyConnectionEnded) {
  {
    H1 p;
    p.Start();
    ASSERT_EQ(ghsrv_engine_shutdown(p.e, p.now, p.now + 50), GHSRV_OK);
    EXPECT_EQ(End(p.e).cause, GHSRV_CONNECTION_DRAIN);
  }
  {
    H1 p;
    p.Start();
    p.Feed(Get1());
    ASSERT_EQ(ghsrv_engine_shutdown(p.e, p.now, p.now + 50), GHSRV_OK);
    EXPECT_EQ(End(p.e).cause, GHSRV_CONNECTION_NONE);
    ASSERT_EQ(p.Respond(1, 200, 1), GHSRV_OK);
    ExpectEnd(p.e, GHSRV_CONNECTION_DRAIN, kNoTimeout, GHSRV_LIMIT_NONE,
        kNoRefusal, 0, 200, "drained");
  }
  {
    H1 p;
    p.Start();
    p.Feed(Get1("Connection: close\r\n"));
    ASSERT_EQ(p.Respond(1, 201, 1), GHSRV_OK);
    ExpectEnd(p.e, GHSRV_CONNECTION_NONE, kNoTimeout, GHSRV_LIMIT_NONE,
        kNoRefusal, 0, 201, "asked to close");
  }
  {
    H1 p;
    p.Start();
    p.Feed(Get1());
    ASSERT_EQ(ghsrv_engine_fail(p.e, p.now, 1), GHSRV_OK);
    ExpectEnd(p.e, GHSRV_CONNECTION_APPLICATION, kNoTimeout, GHSRV_LIMIT_NONE,
        kNoRefusal, 0, 500, "failed");
    EXPECT_EQ(Of(p.e), (Counts{{"response.5", 1}}));
  }
  {
    H1 p;
    p.Start();
    p.Feed(Get1());
    ASSERT_EQ(p.Respond(1, 200, 0), GHSRV_OK);
    ASSERT_EQ(ghsrv_engine_abort(p.e, p.now, 1), GHSRV_OK);
    EXPECT_EQ(End(p.e).cause, GHSRV_CONNECTION_APPLICATION);
  }
  {
    // The preface of the other protocol is nobody's request.
    H1 p;
    p.Start();
    p.Feed(Preface());
    EXPECT_EQ(Of(p.e), Counts());
    EXPECT_EQ(End(p.e).cause, GHSRV_CONNECTION_CODEC_ERROR);
    EXPECT_TRUE(p.told.empty());
  }
}

// An error of the codec's that it has not made the connection's own is this
// library's fault: the peer is told so, and so is the report.
TEST(CountsEngine, AnErrorTheCodecKeptNothingOf) {
  for (int memory : {0, 1}) {
    Peer p(GHSRV_ENGINE_HTTP2);
    p.Open();
    ghsrv_h2_test_feed_fault(p.e, memory);
    p.Feed(Headers(1, Get()));
    EXPECT_EQ(At(Of(p.e), N("goaway_out", GHTTP_H2_INTERNAL_ERROR)), 1u)
        << "[check: unkept-error-code] " << memory;
    EXPECT_EQ(End(p.e).cause,
        memory ? GHSRV_CONNECTION_OUT_OF_MEMORY : GHSRV_CONNECTION_INTERNAL)
        << "[check: unkept-error-cause] " << memory;
  }
}

// What the caller refuses of a request it was told of.
TEST(CountsEngine, ARefusalTheCallerAsksForIsCounted) {
  for (auto kind : {GHSRV_ENGINE_HTTP1, GHSRV_ENGINE_HTTP2}) {
    const bool two = kind == GHSRV_ENGINE_HTTP2;
    struct Row {
      GHSRV_RefusalCause cause;
      GHSRV_Result (*op)(GHSRV_Engine *, uint64_t, uint64_t);
      unsigned status;
    };
    const GHSRV_EngineOps * ops = ghsrv_engine_ops_for(GHSRV_ROLE_SERVER, kind);
    const Row rows[] = {
        {GHSRV_REFUSE_OUT_OF_MEMORY, ops->out_of_memory, 503},
        {GHSRV_REFUSE_OVER_BUDGET, ops->over_budget, 503},
        {GHSRV_REFUSE_TOO_EARLY, ops->too_early, 425},
    };
    for (const Row & row : rows) {
      const std::string what =
          std::to_string(kind) + " cause " + std::to_string(row.cause);
      Peer p(kind);
      if (two) {
        p.Open();
        p.Feed(Headers(1, Get()));
      } else {
        p.Start();
        p.Feed(Get1());
      }
      p.e->answered = 0;
      ASSERT_EQ(row.op(p.e, p.now, 1), GHSRV_OK) << what;
      p.Feed();
      const Counts c = Of(p.e);
      EXPECT_EQ(c.count(N("refusal", row.cause)), 1u) << what;
      EXPECT_EQ(At(c, N("refusal", row.cause)), 1u) << what;
      if (c.count("response.5") || c.count("response.4")) {
        EXPECT_EQ(At(c, N("response", row.status / 100)), 1u) << what;
        EXPECT_EQ(p.e->answered, row.status) << what;
      } else {
        EXPECT_EQ(At(c, N("reset_out", GHTTP_H2_REFUSED_STREAM)), 1u) << what;
        EXPECT_EQ(p.e->answered, 0u) << what;
      }
      EXPECT_TRUE(p.told.empty()) << what;
    }
  }
}

// ---- HTTP/2 -------------------------------------------------------------------

TEST(CountsEngine, Http2CountsEachFinalResponse) {
  H2 p;
  p.Open();
  p.Feed(Headers(1, Get()) + Headers(3, Get()) + Headers(5, Get()));
  ASSERT_EQ(p.Respond(1, 103, 0), GHSRV_OK);
  ASSERT_EQ(p.Respond(1, 200, 1), GHSRV_OK);
  ASSERT_EQ(p.Respond(3, 302, 0), GHSRV_OK);
  ASSERT_EQ(p.Send(3, "x", 1), GHSRV_OK);
  // Held behind output the client does not take, it is counted all the same,
  // and once.
  p.hold_output = true;
  ASSERT_EQ(p.Respond(5, 500, 1), GHSRV_OK);
  p.hold_output = false;
  p.Feed();
  EXPECT_EQ(Of(p.e), (Counts{{"response.2", 1}, {"response.3", 1},
                         {"response.5", 1}}));
}

TEST(CountsEngine, Http2RefusesEachHeadUnderItsOwnCause) {
  struct Row {
    std::string name;
    std::string sent;
    GHSRV_RefusalCause cause;
    unsigned status;  // 0: the stream was reset with `code`
    uint32_t code;
    std::string method;
  };
  Fields no_path = Get();
  no_path.pop_back();
  Fields two_hosts = Get({{"host", "example.org"}, {"host", "example.org"}});
  Fields connect = {{":method", "CONNECT"}, {":protocol", "other"},
      {":scheme", "http"}, {":authority", "example.org"}, {":path", "/"}};
  Fields misdirected = Get();
  misdirected[1].second = "https";
  Fields many;
  for (int i = 0; i < 200; i++) {
    many.push_back({"x-n", "v"});
  }
  const Row rows[] = {
      {"no path", Headers(1, no_path), GHSRV_REFUSE_MALFORMED, 0,
          GHTTP_H2_PROTOCOL_ERROR, ""},
      {"two hosts", Headers(1, two_hosts), GHSRV_REFUSE_MALFORMED, 400, 0,
          "GET"},
      {"expect", Headers(1, Get({{"expect", "a-pony"}})),
          GHSRV_REFUSE_EXPECTATION, 417, 0, "GET"},
      {"misdirected", Headers(1, misdirected), GHSRV_REFUSE_MISDIRECTED, 421,
          0, "GET"},
      {"fields", Headers(1, Get(many)), GHSRV_REFUSE_FIELDS, 431, 0, ""},
  };
  for (const Row & row : rows) {
    H2 p;
    p.Open();
    p.Feed(row.sent);
    Counts want{{N("refusal", row.cause), 1}};
    if (row.status != 0) {
      want[N("response", row.status / 100)] = 1;
    } else {
      want[N("reset_out", row.code)] = 1;
    }
    EXPECT_EQ(Of(p.e), want) << row.name << " [check: h2-refusal-counted]";
    ASSERT_EQ(p.told.size(), 1u) << row.name << " [check: h2-refusal-told]";
    EXPECT_EQ(p.told[0].cause, row.cause) << row.name;
    EXPECT_EQ(p.told[0].status, row.status) << row.name;
    EXPECT_EQ(p.told[0].method, row.method) << row.name;
    EXPECT_EQ(p.told[0].major, 2u) << row.name;
    // It was one stream's: the connection has not ended.
    EXPECT_EQ(End(p.e).cause, GHSRV_CONNECTION_NONE) << row.name;
    p.Feed(Headers(3, Get()));
    EXPECT_EQ(p.heads, (std::vector<uint64_t>{3})) << row.name;
    EXPECT_EQ(p.told.size(), 1u) << row.name;
  }
}

// An Extended CONNECT for what this server does not carry.
TEST(CountsEngine, Http2CountsAProtocolNotCarried) {
  H2 p;
  ASSERT_EQ(ghsrv_engine_create_ws(GHSRV_ROLE_SERVER, GHSRV_ENGINE_HTTP2,
                ghsrv_engine_ops_for(GHSRV_ROLE_SERVER, GHSRV_ENGINE_HTTP2),
                &p.limits, &p.timeouts, p.now, nullptr, 1, &p.e),
      GHSRV_OK);
  ghsrv_engine_set_refused(p.e, Tell, &p.told);
  p.Feed(Preface() + SettingsAck());
  p.Feed(Headers(1,
      {{":method", "CONNECT"}, {":protocol", "other"}, {":scheme", "http"},
          {":authority", "example.org"}, {":path", "/"}},
      false));
  const Counts c = Of(p.e);
  EXPECT_EQ(At(c, N("refusal", GHSRV_REFUSE_CONNECT_PROTOCOL)), 1u);
  EXPECT_EQ(c.at("response.5"), 1u);
  ASSERT_EQ(p.told.size(), 1u);
  EXPECT_EQ(p.told[0].status, 501u);
  EXPECT_EQ(p.told[0].method, "CONNECT");
}

// One stream's end, and why, with the others left alone.
TEST(CountsEngine, Http2SaysWhyAStreamWasCanceled) {
  {
    H2 p;
    p.Open();
    p.Feed(Headers(1, Post(), false) + Headers(3, Post(), false));
    p.Feed(Rst(1, GHTTP_H2_CANCEL));
    ASSERT_EQ(p.cancels.size(), 1u);
    EXPECT_EQ(p.cancels[0], (Cancel{1, GHSRV_CANCEL_PEER_RESET, kNoTimeout,
                                kNoRefusal, 0}))
        << "[check: h2-cancel-cause]";
    EXPECT_EQ(Of(p.e), (Counts{{N("reset_in", GHTTP_H2_CANCEL), 1}}))
        << "[check: h2-resets-each-way]";
  }
  {
    // Content past its declared length breaks the protocol.
    H2 p;
    p.Open();
    p.Feed(Headers(1, Post({{"content-length", "1"}}), false) + Data(1, "ab"));
    ASSERT_EQ(p.cancels.size(), 1u);
    EXPECT_EQ(p.cancels[0], (Cancel{1, GHSRV_CANCEL_CODEC_ERROR, kNoTimeout,
                                GHSRV_REFUSE_MALFORMED, 0}));
    EXPECT_EQ(Of(p.e), (Counts{{N("refusal", GHSRV_REFUSE_MALFORMED), 1},
                           {N("reset_out", GHTTP_H2_PROTOCOL_ERROR), 1}}));
    EXPECT_TRUE(p.told.empty());
  }
  {
    H2 p;
    p.limits.body_max_bytes = 10;
    p.Open();
    p.Feed(Headers(1, Post(), false) + Data(1, std::string(11, 'x')));
    ASSERT_EQ(p.cancels.size(), 1u);
    EXPECT_EQ(p.cancels[0], (Cancel{1, GHSRV_CANCEL_REFUSED, kNoTimeout,
                                GHSRV_REFUSE_BODY, 413}));
    const Counts c = Of(p.e);
    EXPECT_EQ(At(c, N("refusal", GHSRV_REFUSE_BODY)), 1u);
    EXPECT_EQ(c.at("response.4"), 1u);
  }
  {
    H2 p;
    p.Open();
    p.Feed(Headers(1, Post(), false) + Headers(3, Get()));
    for (int i = 0; i < 100 && p.cancels.empty(); i++) {
      p.TickDue();
    }
    ASSERT_EQ(p.cancels.size(), 1u);
    EXPECT_EQ(p.cancels[0].exchange, 1u);
    EXPECT_EQ(p.cancels[0].cause, GHSRV_CANCEL_TIMEOUT);
    EXPECT_EQ(p.cancels[0].timeout, GHSRV_TIMEOUT_BODY_PROGRESS)
        << "[check: h2-timeout-cause]";
    EXPECT_EQ(At(Of(p.e), N("timeout", GHSRV_TIMEOUT_BODY_PROGRESS)), 1u);
    EXPECT_EQ(End(p.e).cause, GHSRV_CONNECTION_NONE);
  }
}

// The connection's ends, each with every stream it takes with it.
TEST(CountsEngine, Http2SaysWhyTheConnectionEnded) {
  struct Row {
    std::string name;
    std::function<void(Peer &)> act;
    GHSRV_ConnectionCause cause;
    GHSRV_TimeoutKind timeout;
    GHSRV_LimitKind limit;
    uint32_t code;
    GHSRV_CancelCause cancel;
    GHSRV_TimeoutKind cancel_timeout;
  };
  const Row rows[] = {
      {"DATA on stream 0", [](Peer & p) { p.Feed(Data(0, "x")); },
          GHSRV_CONNECTION_CODEC_ERROR, kNoTimeout, GHSRV_LIMIT_NONE,
          GHTTP_H2_PROTOCOL_ERROR, GHSRV_CANCEL_CODEC_ERROR, kNoTimeout},
      {"a flood of PINGs",
          [](Peer & p) {
            std::string pings;
            for (int i = 0; i < 1000; i++) {
              pings += Ping();
            }
            p.Feed(pings);
          },
          GHSRV_CONNECTION_LIMIT, kNoTimeout, GHSRV_LIMIT_H2_CALM,
          GHTTP_H2_ENHANCE_YOUR_CALM, GHSRV_CANCEL_CODEC_ERROR, kNoTimeout},
      {"a stop's deadline",
          [](Peer & p) {
            ASSERT_EQ(ghsrv_engine_shutdown(p.e, p.now, p.now + 5), GHSRV_OK);
            p.Tick(p.now + 5);
          },
          GHSRV_CONNECTION_STOPPED_AT_DEADLINE, kNoTimeout, GHSRV_LIMIT_NONE, 0,
          GHSRV_CANCEL_DRAIN_DEADLINE, GHSRV_TIMEOUT_DRAIN},
      {"the peer's close", [](Peer & p) { p.Finish(); },
          GHSRV_CONNECTION_PEER_CLOSED, kNoTimeout, GHSRV_LIMIT_NONE, 0,
          GHSRV_CANCEL_CONNECTION_LOST, kNoTimeout},
      {"the peer's GOAWAY with an error",
          [](Peer & p) { p.Feed(Goaway(0, GHTTP_H2_INTERNAL_ERROR)); },
          GHSRV_CONNECTION_GOAWAY_RECEIVED, kNoTimeout, GHSRV_LIMIT_NONE,
          GHTTP_H2_INTERNAL_ERROR, GHSRV_CANCEL_CONNECTION_LOST, kNoTimeout},
      {"a renegotiation",
          [](Peer & p) {
            ASSERT_EQ(ghsrv_h2_renegotiation(p.e, p.now), GHSRV_OK);
            p.Drain();
            p.Tick(p.now);
          },
          GHSRV_CONNECTION_RENEGOTIATION, kNoTimeout, GHSRV_LIMIT_NONE,
          GHTTP_H2_PROTOCOL_ERROR, GHSRV_CANCEL_CODEC_ERROR, kNoTimeout},
  };
  for (const Row & row : rows) {
    H2 p;
    p.Open();
    p.Feed(Headers(1, Post(), false) + Headers(3, Post(), false));
    row.act(p);
    ExpectEnd(p.e, row.cause, row.timeout, row.limit, kNoRefusal, row.code, 0,
        row.name);
    ASSERT_EQ(p.cancels.size(), 2u) << row.name;
    for (const Cancel & c : p.cancels) {
      EXPECT_EQ(c, (Cancel{c.exchange, row.cancel, row.cancel_timeout,
                       kNoRefusal, 0}))
          << row.name << " [check: h2-connection-cancels]";
    }
  }
}

// An error the codec returns ends the connection with a GOAWAY, and the code
// kept is the one sent. This one comes of a header block whose stream the
// response ends before the block does: it is for a closed stream (RFC 9113
// section 5.1).
TEST(CountsEngine, Http2EndsAnyCodecErrorWithAGoawayOfItsCode) {
  H2 p;
  p.Open();
  p.Feed(Headers(1, Post(), false) + h2rig::Data(1, "x", true) +
      Headers(1, {{"x-a", "1"}}, true, false));
  ASSERT_EQ(End(p.e).cause, GHSRV_CONNECTION_NONE);
  ASSERT_EQ(p.Respond(1, 200, 1), GHSRV_OK);
  p.Feed(MakeFrame(GHTTP_H2_CONTINUATION, GHTTP_H2_FLAG_END_HEADERS, 1, ""));
  h2rig::Reader wire;
  wire.Add(p.out);
  EXPECT_EQ(wire.goaway(), GHTTP_H2_STREAM_CLOSED);
  EXPECT_EQ(End(p.e).h2_code, GHTTP_H2_STREAM_CLOSED);
  EXPECT_EQ(End(p.e).cause, GHSRV_CONNECTION_CODEC_ERROR);
}

TEST(CountsEngine, Http2CountsEachConnectionTimeout) {
  struct Row {
    GHSRV_TimeoutKind kind;
    std::function<void(Peer &)> begin;
    uint32_t code;
  };
  const Row rows[] = {
      {GHSRV_TIMEOUT_H2_PREFACE, [](Peer & p) { p.Start(); },
          GHTTP_H2_PROTOCOL_ERROR},
      {GHSRV_TIMEOUT_H2_SETTINGS_ACK,
          [](Peer & p) {
            p.Start();
            p.Feed(Preface() + Headers(1, Get()));
          },
          GHTTP_H2_SETTINGS_TIMEOUT},
      {GHSRV_TIMEOUT_H2_IDLE, [](Peer & p) { p.Open(); }, GHTTP_H2_NO_ERROR},
      {GHSRV_TIMEOUT_H2_HEADER_BLOCK,
          [](Peer & p) {
            p.Open();
            p.Feed(Headers(1, Get(), true, false));
          },
          UINT32_MAX},
  };
  for (const Row & row : rows) {
    const std::string what = "kind " + std::to_string(row.kind);
    H2 p;
    row.begin(p);
    for (int i = 0; i < 100 && End(p.e).cause == GHSRV_CONNECTION_NONE; i++) {
      p.TickDue();
    }
    const GHSRV_EngineEnd end = End(p.e);
    EXPECT_EQ(end.cause, GHSRV_CONNECTION_TIMEOUT) << what;
    EXPECT_EQ(end.timeout, row.kind) << what << " [check: h2-timeout-kind]";
    if (row.code != UINT32_MAX) {
      EXPECT_EQ(end.h2_code, row.code) << what;
    }
    const Counts c = Of(p.e);
    EXPECT_EQ(At(c, N("timeout", row.kind)), 1u)
        << what << " [check: h2-timeout-counted]";
    EXPECT_EQ(At(c, N("goaway_out", static_cast<int>(end.h2_code))), 1u) << what;
    for (const auto & kv : c) {
      if (kv.first.rfind("timeout.", 0) == 0) {
        EXPECT_EQ(kv.first, N("timeout", row.kind)) << what;
      }
    }
  }
}

// The connection's writing, and one stream's that waits on its own window.
TEST(CountsEngine, Http2TellsTheStreamsWritingFromTheConnections) {
  {
    H2 p;
    p.Open();
    p.Feed(Headers(1, Get()));
    p.hold_output = true;
    ASSERT_EQ(p.Respond(1, 200, 1), GHSRV_OK);
    for (int i = 0; i < 100 && p.closes == 0; i++) {
      p.TickDue();
    }
    EXPECT_EQ(End(p.e).timeout, GHSRV_TIMEOUT_H2_CONNECTION_WRITE);
    // Twice: the response was not taken, and then the GOAWAY was not.
    EXPECT_EQ(
        At(Of(p.e), N("timeout", GHSRV_TIMEOUT_H2_CONNECTION_WRITE)), 2u);
  }
  {
    H2 p;
    p.Start();
    p.Feed(Preface({{GHTTP_H2_SETTINGS_INITIAL_WINDOW_SIZE, 1}}) +
        SettingsAck() + Headers(1, Get()));
    ASSERT_EQ(p.Respond(1, 200, 0), GHSRV_OK);
    ASSERT_EQ(p.Send(1, "abc", 0), GHSRV_OK);
    p.e->ops->want_write(p.e, 1, 2);
    for (int i = 0; i < 100 && p.cancels.empty(); i++) {
      ASSERT_NE(ghsrv_engine_next_deadline(p.e), GHSRV_DEADLINE_NONE);
      p.TickDue();
    }
    ASSERT_EQ(p.cancels.size(), 1u);
    EXPECT_EQ(p.cancels[0], (Cancel{1, GHSRV_CANCEL_TIMEOUT,
                                GHSRV_TIMEOUT_WRITE_PROGRESS, kNoRefusal, 0}));
    EXPECT_EQ(At(Of(p.e), N("timeout", GHSRV_TIMEOUT_WRITE_PROGRESS)), 1u);
    EXPECT_EQ(End(p.e).cause, GHSRV_CONNECTION_NONE);
  }
}

// ---- The first cause ------------------------------------------------------------

// What is kept: the first cause that is not an orderly one; an idle
// connection's time gives way to it, and an orderly end never replaces one.
TEST(CountsEngine, TheFirstCauseThatIsNotOrderlyIsKept) {
  H1 p;
  p.Start();
  ghsrv_engine_note_end(p.e, GHSRV_CONNECTION_DRAIN);
  ghsrv_engine_note_end(p.e, GHSRV_CONNECTION_PEER_CLOSED);
  EXPECT_EQ(End(p.e).cause, GHSRV_CONNECTION_DRAIN);
  ghsrv_engine_note_timeout(p.e, GHSRV_TIMEOUT_H1_IDLE);
  EXPECT_EQ(End(p.e).timeout, GHSRV_TIMEOUT_H1_IDLE);
  ghsrv_engine_note_refusal(p.e, GHSRV_REFUSE_FIELDS);
  ExpectEnd(p.e, GHSRV_CONNECTION_LIMIT, kNoTimeout,
      GHSRV_LIMIT_FIELD_SECTION, GHSRV_REFUSE_FIELDS, 0, 0, "refused");
  ghsrv_engine_note_timeout(p.e, GHSRV_TIMEOUT_WRITE_PROGRESS);
  ghsrv_engine_note_limit(p.e, GHSRV_LIMIT_H2_CALM);
  ghsrv_engine_note_end(p.e, GHSRV_CONNECTION_INTERNAL);
  ExpectEnd(p.e, GHSRV_CONNECTION_LIMIT, kNoTimeout,
      GHSRV_LIMIT_FIELD_SECTION, GHSRV_REFUSE_FIELDS, 0, 0,
      "[check: first-cause-kept]");
}

// Every refusal that ends a connection comes to its own cause.
TEST(CountsEngine, EachRefusalComesToItsCause) {
  const struct {
    GHSRV_RefusalCause refusal;
    GHSRV_ConnectionCause cause;
    GHSRV_LimitKind limit;
  } rows[] = {
      {GHSRV_REFUSE_MALFORMED, GHSRV_CONNECTION_CODEC_ERROR, GHSRV_LIMIT_NONE},
      {GHSRV_REFUSE_VERSION, GHSRV_CONNECTION_CODEC_ERROR, GHSRV_LIMIT_NONE},
      {GHSRV_REFUSE_TRANSFER_CODING, GHSRV_CONNECTION_CODEC_ERROR,
          GHSRV_LIMIT_NONE},
      {GHSRV_REFUSE_TARGET, GHSRV_CONNECTION_LIMIT, GHSRV_LIMIT_TARGET},
      {GHSRV_REFUSE_METHOD, GHSRV_CONNECTION_LIMIT, GHSRV_LIMIT_METHOD},
      {GHSRV_REFUSE_FIELDS, GHSRV_CONNECTION_LIMIT, GHSRV_LIMIT_FIELD_SECTION},
      {GHSRV_REFUSE_BODY, GHSRV_CONNECTION_LIMIT, GHSRV_LIMIT_BODY_MAX_BYTES},
      {GHSRV_REFUSE_CHUNK_LINE, GHSRV_CONNECTION_LIMIT, GHSRV_LIMIT_CHUNK_LINE},
      {GHSRV_REFUSE_TRAILERS, GHSRV_CONNECTION_LIMIT,
          GHSRV_LIMIT_TRAILER_SECTION},
      {GHSRV_REFUSE_OUT_OF_MEMORY, GHSRV_CONNECTION_OUT_OF_MEMORY,
          GHSRV_LIMIT_NONE},
      {GHSRV_REFUSE_INTERNAL, GHSRV_CONNECTION_INTERNAL, GHSRV_LIMIT_NONE},
      {GHSRV_REFUSE_OVER_BUDGET, GHSRV_CONNECTION_REFUSED, GHSRV_LIMIT_NONE},
      {GHSRV_REFUSE_DRAINING, GHSRV_CONNECTION_DRAIN, GHSRV_LIMIT_NONE},
      {GHSRV_REFUSE_MISDIRECTED, GHSRV_CONNECTION_REFUSED, GHSRV_LIMIT_NONE},
      {GHSRV_REFUSE_EXPECTATION, GHSRV_CONNECTION_REFUSED, GHSRV_LIMIT_NONE},
      {GHSRV_REFUSE_CONNECT_PROTOCOL, GHSRV_CONNECTION_REFUSED,
          GHSRV_LIMIT_NONE},
      {GHSRV_REFUSE_TOO_EARLY, GHSRV_CONNECTION_REFUSED, GHSRV_LIMIT_NONE},
  };
  static_assert(
      sizeof rows / sizeof rows[0] == GHSRV_REFUSAL_COUNT - 1, "every one");
  for (const auto & row : rows) {
    H1 p;
    p.Start();
    ghsrv_engine_note_refusal(p.e, row.refusal);
    ExpectEnd(p.e, row.cause, kNoTimeout, row.limit, row.refusal, 0, 0,
        std::to_string(row.refusal));
  }
}

// A limit's value is the index of its setting, plus one.
TEST(CountsEngine, ALimitNamesItsSetting) {
  EXPECT_STREQ(
      ghsrv_limits_name(GHSRV_LIMIT_BODY_MAX_BYTES - 1), "body_max_bytes");
  EXPECT_STREQ(ghsrv_limits_name(GHSRV_LIMIT_PHA_MAX_BUFFERED_BYTES - 1),
      "pha_max_buffered_bytes");
}

// Want of memory is the server's, on the exchange and on the connection.
TEST(CountsEngine, WantOfMemoryIsItsOwnCause) {
  Counting counting;
  H1 p;
  p.allocator = &counting.allocator;
  p.Start();
  p.Feed(Get1());
  ASSERT_EQ(p.e->ops->out_of_memory(p.e, p.now, 1), GHSRV_OK);
  p.Feed();
  ExpectEnd(p.e, GHSRV_CONNECTION_OUT_OF_MEMORY, kNoTimeout, GHSRV_LIMIT_NONE,
      GHSRV_REFUSE_OUT_OF_MEMORY, 0, 503, "memory");
}

// ---- What is discarded, and the engine's own failures ---------------------------

// What follows a request already answered is read only to keep the connection:
// what is wrong with it is no refusal of a request, broken or cut short.
TEST(CountsEngine, Http1RefusesNothingOfWhatItDiscards) {
  {
    H1 p;
    p.Start();
    p.Feed(Post1("Transfer-Encoding: chunked\r\n"));
    ASSERT_EQ(p.Respond(1, 200, 1), GHSRV_OK);
    p.Feed("zz\r\n");
    EXPECT_EQ(Of(p.e), (Counts{{"response.2", 1}}));
    EXPECT_TRUE(p.told.empty());
  }
  {
    H1 p;
    p.Start();
    p.Feed(Post1("Content-Length: 5\r\n"));
    ASSERT_EQ(p.Respond(1, 200, 1), GHSRV_OK);
    p.Feed("he");
    p.Finish();
    EXPECT_EQ(Of(p.e), (Counts{{"response.2", 1}}))
        << "[check: h1-discard-refusal]";
    EXPECT_EQ(End(p.e).cause, GHSRV_CONNECTION_PEER_CLOSED);
  }
}

// A mistake of the library's own, made for the test: the codec called wrong,
// and the shared rules answering with an error.
TEST(CountsEngine, Http1SaysWhenItFailedItself) {
  {
    H1 p;
    p.Start();
    p.Feed(Post1("Content-Length: 5\r\n"));
    ghsrv_h1_test_fault(p.e, GHSRV_H1_FAULT_CODEC);
    p.Feed("hello");
    ASSERT_EQ(p.cancels.size(), 1u);
    EXPECT_EQ(p.cancels[0], (Cancel{1, GHSRV_CANCEL_ENGINE_FAILURE, kNoTimeout,
                                GHSRV_REFUSE_INTERNAL, 500}))
        << "[check: h1-internal-cancel]";
    EXPECT_EQ(Of(p.e), (Counts{{N("refusal", GHSRV_REFUSE_INTERNAL), 1},
                           {"response.5", 1}, {"internal.0", 1}}));
    ExpectEnd(p.e, GHSRV_CONNECTION_INTERNAL, kNoTimeout, GHSRV_LIMIT_NONE,
        GHSRV_REFUSE_INTERNAL, 0, 500, "codec");
  }
  {
    H1 p;
    p.Start();
    p.Feed(Get1());
    ghsrv_h1_test_fault(p.e, GHSRV_H1_FAULT_RULES);
    // Whatever the call says, the connection says why it ended.
    (void)p.Respond(1, 200, 1);
    EXPECT_EQ(End(p.e).cause, GHSRV_CONNECTION_INTERNAL)
        << "[check: h1-internal-end]";
    EXPECT_GT(At(Of(p.e), "internal.0"), 0u);
  }
}

// The same of HTTP/2: a request that cannot be judged is refused alone, and a
// connection whose timeout cannot be is over.
TEST(CountsEngine, Http2SaysWhenItFailedItself) {
  H2 p;
  p.Open();
  ghsrv_h2_test_fault(p.e);
  p.Feed(Headers(1, Get()));
  EXPECT_EQ(p.heads.size(), 0u);
  Counts c = Of(p.e);
  EXPECT_EQ(At(c, N("refusal", GHSRV_REFUSE_INTERNAL)), 1u)
      << "[check: h2-internal-refusal]";
  EXPECT_EQ(At(c, "internal.0"), 1u);
  EXPECT_EQ(At(c, "response.5"), 1u);
  EXPECT_EQ(End(p.e).cause, GHSRV_CONNECTION_NONE);
  p.Tick(p.now + p.timeouts.h2_idle_ms);
  EXPECT_EQ(End(p.e).cause, GHSRV_CONNECTION_INTERNAL)
      << "[check: h2-internal-end]";
  EXPECT_EQ(At(Of(p.e), "internal.0"), 2u);
}

// ---- Each orderly way out of HTTP/1.1 ---------------------------------------------

TEST(CountsEngine, Http1SaysWhoClosedAtEachPoint) {
  {
    // Answered before its end was read; the end then comes with the close.
    H1 p;
    p.Start();
    const std::string get = Get1();
    size_t used = 0;
    GHSRV_EngineEvent ev;
    ASSERT_EQ(ghsrv_engine_feed(p.e, p.now, get.data(), get.size(), &used, &ev),
        GHSRV_OK);
    ASSERT_EQ(ev.type, GHSRV_ENGINE_EVENT_HEAD);
    ASSERT_EQ(used, get.size());
    ASSERT_EQ(p.Respond(1, 200, 1), GHSRV_OK);
    p.Finish();
    EXPECT_EQ(End(p.e).cause, GHSRV_CONNECTION_PEER_CLOSED)
        << "[check: h1-close-at-the-end]";
    EXPECT_EQ(p.closes, 1);
  }
  {
    H1 p;
    p.Start();
    p.Feed(Post1("Content-Length: 5\r\n"));
    ASSERT_EQ(p.Respond(1, 200, 1), GHSRV_OK);
    ASSERT_EQ(ghsrv_engine_shutdown(p.e, p.now, p.now + 5000), GHSRV_OK);
    p.Feed("hello");
    EXPECT_EQ(End(p.e).cause, GHSRV_CONNECTION_DRAIN)
        << "[check: h1-drain-at-the-end]";
  }
  {
    // Empty lines are allowed before a request, and are none.
    H1 p;
    p.Start();
    p.Feed("\r\n");
    p.Finish();
    EXPECT_EQ(End(p.e).cause, GHSRV_CONNECTION_PEER_CLOSED)
        << "[check: h1-close-after-lines]";
    EXPECT_EQ(Of(p.e), Counts());
    EXPECT_TRUE(p.told.empty());
  }
  {
    // A client that has said all it will, and is answered.
    H1 p;
    p.Start();
    p.Feed(Get1());
    p.Finish();
    EXPECT_EQ(End(p.e).cause, GHSRV_CONNECTION_NONE);
    ASSERT_EQ(p.Respond(1, 200, 1), GHSRV_OK);
    EXPECT_EQ(End(p.e).cause, GHSRV_CONNECTION_PEER_CLOSED)
        << "[check: h1-close-after-response]";
  }
  {
    H1 p;
    p.Start();
    p.Feed(Get1("Connection: close\r\n"));
    ASSERT_EQ(p.e->ops->too_early(p.e, p.now, 1), GHSRV_OK);
    EXPECT_EQ(End(p.e).status, 425) << "[check: h1-too-early-status]";
  }
}

// ---- HTTP/2's own refusals ----------------------------------------------------------

namespace {

// A stop that has said its last GOAWAY, with a stream still open.
void Final(H2 & p) {
  p.Open();
  p.Feed(Headers(1, Post(), false));
  ASSERT_EQ(ghsrv_engine_shutdown(p.e, p.now, p.now + 100000), GHSRV_OK);
  p.Drain();
  p.Feed(Ping("ghsrvdrn", true));
}

// An engine that carries WebSockets.
void OpenWs(H2 & p) {
  ASSERT_EQ(ghsrv_engine_create_ws(GHSRV_ROLE_SERVER, GHSRV_ENGINE_HTTP2,
                ghsrv_engine_ops_for(GHSRV_ROLE_SERVER, GHSRV_ENGINE_HTTP2),
                &p.limits, &p.timeouts, p.now, nullptr, 1, &p.e),
      GHSRV_OK);
  ghsrv_engine_set_refused(p.e, Tell, &p.told);
  p.Drain();
  p.Feed(Preface() + SettingsAck());
}

Fields Connect(const std::string & protocol) {
  return {{":method", "CONNECT"}, {":protocol", protocol}, {":scheme", "http"},
      {":authority", "example.org"}, {":path", "/"},
      {"sec-websocket-version", "13"}};
}

} // namespace

TEST(CountsEngine, Http2TellsItsOwnRefusalsApart) {
  {
    H2 p;
    Final(p);
    p.Feed(Headers(3, Get()));
    EXPECT_EQ(At(Of(p.e), N("refusal", GHSRV_REFUSE_DRAINING)), 1u)
        << "[check: h2-refused-draining]";
    EXPECT_EQ(At(Of(p.e), N("refusal", GHSRV_REFUSE_OVER_BUDGET)), 0u);
    EXPECT_EQ(At(Of(p.e), N("reset_out", GHTTP_H2_REFUSED_STREAM)), 1u);
    ASSERT_EQ(p.told.size(), 1u);
    EXPECT_EQ(p.told[0].cause, GHSRV_REFUSE_DRAINING);
  }
  {
    // One stream past as many as may be open at once.
    H2 p;
    p.limits.h2_max_dispatched_streams = 2;
    p.Open();
    p.Feed(Headers(1, Post(), false) + Headers(3, Post(), false));
    EXPECT_EQ(Of(p.e), Counts());
    p.Feed(Headers(5, Get()));
    EXPECT_EQ(Of(p.e), (Counts{{N("refusal", GHSRV_REFUSE_OVER_BUDGET), 1},
                           {N("reset_out", GHTTP_H2_REFUSED_STREAM), 1}}))
        << "[check: h2-refused-over-streams]";
    ASSERT_EQ(p.told.size(), 1u);
    EXPECT_EQ(p.told[0].cause, GHSRV_REFUSE_OVER_BUDGET);
  }
  {
    // A protocol's name longer than the codec reads.
    H2 p;
    OpenWs(p);
    p.Feed(Headers(
        1, Connect(std::string(GHTTP_H2_DEFAULT_MAX_PROTOCOL_BYTES + 1, 'p')),
        false));
    EXPECT_EQ(Of(p.e), (Counts{{N("refusal", GHSRV_REFUSE_CONNECT_PROTOCOL), 1},
                           {N("reset_out", GHTTP_H2_ENHANCE_YOUR_CALM), 1}}))
        << "[check: h2-refused-protocol]";
    ASSERT_EQ(p.told.size(), 1u);
    EXPECT_EQ(p.told[0].cause, GHSRV_REFUSE_CONNECT_PROTOCOL);
  }
  {
    Fields many;
    for (int i = 0; i < 200; i++) {
      many.push_back({"x-n", "v"});
    }
    H2 p;
    p.Open();
    p.Feed(Headers(1, Post(), false) + Headers(1, many));
    EXPECT_EQ(Of(p.e), (Counts{{N("refusal", GHSRV_REFUSE_TRAILERS), 1},
                           {N("reset_out", GHTTP_H2_ENHANCE_YOUR_CALM), 1}}))
        << "[check: h2-refused-trailers]";
    ASSERT_EQ(p.cancels.size(), 1u);
    EXPECT_EQ(p.cancels[0], (Cancel{1, GHSRV_CANCEL_REFUSED, kNoTimeout,
                                GHSRV_REFUSE_TRAILERS, 0}));
    EXPECT_TRUE(p.told.empty());
  }
  {
    // Want of memory, which the caller says: the stream's end carries it.
    H2 p;
    p.Open();
    p.Feed(Headers(1, Post(), false));
    ASSERT_EQ(p.e->ops->out_of_memory(p.e, p.now, 1), GHSRV_OK);
    p.Feed();
    ASSERT_EQ(p.cancels.size(), 1u);
    EXPECT_EQ(p.cancels[0].cause, GHSRV_CANCEL_REFUSED);
    EXPECT_EQ(p.cancels[0].refusal, GHSRV_REFUSE_OUT_OF_MEMORY)
        << "[check: h2-refusal-in-cancel]";
  }
}

// A peer refused again and again for want of room is ended for the limit.
TEST(CountsEngine, Http2EndsAFloodOfPressedRefusalsForTheLimit) {
  H2 p;
  p.Open();
  uint32_t id = 1;
  for (; id < 200000 && End(p.e).cause == GHSRV_CONNECTION_NONE; id += 2) {
    p.Feed(Headers(id, Get()));
    (void)p.e->ops->over_budget(p.e, p.now, id);
    p.Feed();
  }
  ExpectEnd(p.e, GHSRV_CONNECTION_LIMIT, kNoTimeout, GHSRV_LIMIT_H2_CALM,
      kNoRefusal, GHTTP_H2_ENHANCE_YOUR_CALM, 0,
      "[check: h2-pressure-end]");
  EXPECT_EQ(At(Of(p.e), N("goaway_out", GHTTP_H2_ENHANCE_YOUR_CALM)), 1u);
}

// A response held behind output that is not taken is one response, when it is
// held and after it has gone: an answer to a CONNECT is one too.
TEST(CountsEngine, Http2CountsAHeldResponseOnce) {
  for (int ws : {0, 1}) {
    H2 p;
    p.limits.output_max_bytes = 16384;
    OpenWs(p);
    p.Feed(Headers(1, Get()) + Headers(3, ws ? Connect("websocket") : Get(), !ws));
    ASSERT_EQ(p.heads.size(), 2u);
    p.hold_output = true;
    ASSERT_EQ(p.Respond(1, 200, 0), GHSRV_OK);
    ASSERT_EQ(p.Send(1, std::string(60000, 'x'), 0), GHSRV_OK);
    size_t before = 0;
    (void)ghsrv_engine_output(p.e, &before);
    if (ws) {
      ASSERT_EQ(ghsrv_h2_ws_answer(p.e, p.now, 3, 403, nullptr, 0, 0), GHSRV_OK);
    } else {
      ASSERT_EQ(p.Respond(3, 404, 1), GHSRV_OK);
    }
    size_t after = 0;
    (void)ghsrv_engine_output(p.e, &after);
    EXPECT_EQ(before, after) << "it was not held";
    EXPECT_EQ(At(Of(p.e), "response.4"), 1u)
        << (ws ? "[check: h2-held-connect-counted]"
               : "[check: h2-held-response-counted]");
    p.hold_output = false;
    p.Feed();
    EXPECT_EQ(At(Of(p.e), "response.4"), 1u);
  }
}

// ---- HTTP/2's connection: whose cause is kept ------------------------------------------

TEST(CountsEngine, Http2KeepsWhatEndedItFirst) {
  {
    // The peer's code is not this end's, whose GOAWAY went first.
    H2 p;
    p.Open();
    p.TickDue();
    ASSERT_EQ(End(p.e).timeout, GHSRV_TIMEOUT_H2_IDLE);
    const uint32_t code = End(p.e).h2_code;
    p.Feed(Goaway(0, GHTTP_H2_INTERNAL_ERROR));
    EXPECT_EQ(End(p.e).timeout, GHSRV_TIMEOUT_H2_IDLE);
    EXPECT_EQ(End(p.e).h2_code, code) << "[check: h2-code-is-ours]";
  }
  {
    // Idle time is orderly here too, and gives way.
    H2 p;
    p.Open();
    p.TickDue();
    ASSERT_EQ(End(p.e).timeout, GHSRV_TIMEOUT_H2_IDLE);
    ghsrv_engine_note_end(p.e, GHSRV_CONNECTION_CODEC_ERROR);
    EXPECT_EQ(End(p.e).cause, GHSRV_CONNECTION_CODEC_ERROR)
        << "[check: h2-idle-is-orderly]";
  }
}

// Streams out of time are resets, and more of them than are allowed end the
// connection: the one whose reset did it still ran out of time.
TEST(CountsEngine, Http2KeepsTheTimeoutThatEndedIt) {
  H2 p;
  p.limits.h2_max_dispatched_streams = 1000;
  p.Open();
  for (uint32_t i = 0; i < 1000; i++) {
    p.Feed(Headers(1 + 2 * i, Post(), false));
  }
  ASSERT_EQ(p.heads.size(), 1000u);
  for (int i = 0; i < 100000 && End(p.e).cause == GHSRV_CONNECTION_NONE; i++) {
    GHSRV_EngineEvent ev;
    p.now = std::max(p.now, ghsrv_engine_next_deadline(p.e));
    ASSERT_EQ(ghsrv_engine_tick(p.e, p.now, &ev), GHSRV_OK);
    p.Keep(ev);
    p.Drain();
  }
  ExpectEnd(p.e, GHSRV_CONNECTION_LIMIT, kNoTimeout, GHSRV_LIMIT_H2_CALM,
      kNoRefusal, GHTTP_H2_ENHANCE_YOUR_CALM, 0, "resets");
  p.Feed();
  ASSERT_EQ(p.cancels.size(), 1000u);
  uint64_t timed = 0;
  for (const Cancel & c : p.cancels) {
    timed += c.cause == GHSRV_CANCEL_TIMEOUT;
    EXPECT_EQ(c.timeout == GHSRV_TIMEOUT_BODY_PROGRESS,
        c.cause == GHSRV_CANCEL_TIMEOUT)
        << c << " [check: h2-timeout-kept]";
  }
  EXPECT_EQ(timed, At(Of(p.e), N("timeout", GHSRV_TIMEOUT_BODY_PROGRESS)));
}

// The wait after an orderly end is timed, and is not why it ended.
TEST(CountsEngine, ALingerThatRunsOutIsNoCause) {
  {
    H1 p;
    p.Start();
    ASSERT_EQ(ghsrv_engine_shutdown(p.e, p.now, p.now + 100000), GHSRV_OK);
    p.Drain();
    p.TickDue();
    EXPECT_EQ(At(Of(p.e), N("timeout", GHSRV_TIMEOUT_LINGER)), 1u);
    ExpectEnd(p.e, GHSRV_CONNECTION_DRAIN, kNoTimeout, GHSRV_LIMIT_NONE,
        kNoRefusal, 0, 0, "h1");
  }
  {
    H2 p;
    p.Open();
    ASSERT_EQ(ghsrv_engine_shutdown(p.e, p.now, p.now + 100000), GHSRV_OK);
    p.Drain();
    p.Feed(Ping("ghsrvdrn", true));
    for (int i = 0; i < 20 &&
         At(Of(p.e), N("timeout", GHSRV_TIMEOUT_LINGER)) == 0; i++) {
      p.TickDue();
    }
    EXPECT_EQ(At(Of(p.e), N("timeout", GHSRV_TIMEOUT_LINGER)), 1u);
    EXPECT_EQ(End(p.e).cause, GHSRV_CONNECTION_DRAIN)
        << "[check: linger-is-no-cause]";
  }
}

// ---- HTTP/2's clocks at their edge --------------------------------------------------------

// Each fires at the time it is set to and not a millisecond before.
TEST(CountsEngine, Http2FiresNoTimeoutEarly) {
  struct Row {
    GHSRV_TimeoutKind kind;
    std::function<void(Peer &)> begin;
    std::function<uint64_t(const GHSRV_Timeouts &)> ms;
  };
  const Row rows[] = {
      {GHSRV_TIMEOUT_H2_PREFACE, [](Peer & p) { p.Start(); },
          [](const GHSRV_Timeouts & t) { return t.h2_header_block_ms; }},
      {GHSRV_TIMEOUT_H2_SETTINGS_ACK,
          [](Peer & p) {
            p.settings_ack = false;
            p.Open();
            p.Feed(Headers(1, Get()));
          },
          [](const GHSRV_Timeouts & t) { return t.h2_settings_ack_ms; }},
      {GHSRV_TIMEOUT_H2_IDLE, [](Peer & p) { p.Open(); },
          [](const GHSRV_Timeouts & t) { return t.h2_idle_ms; }},
      {GHSRV_TIMEOUT_H2_HEADER_BLOCK,
          [](Peer & p) {
            p.Open();
            p.Feed(Headers(1, Get(), true, false));
          },
          [](const GHSRV_Timeouts & t) { return t.h2_header_block_ms; }},
  };
  for (const Row & row : rows) {
    const std::string what = "kind " + std::to_string(row.kind);
    H2 p;
    row.begin(p);
    const uint64_t due = p.now + row.ms(p.timeouts);
    p.Tick(due - 1);
    EXPECT_EQ(Of(p.e), Counts()) << what << " [check: h2-timeout-early]";
    p.Tick(due);
    EXPECT_EQ(At(Of(p.e), N("timeout", row.kind)), 1u) << what;
  }
}

// ---- Every code, each way it can come ------------------------------------------------------

// A code read from a frame is counted in its own slot, and one no registry has
// in the last.
TEST(CountsEngine, Http2CountsEachCodeReceived) {
  for (uint32_t code = 0; code <= GHSRV_H2_CODE_OTHER + 2; code++) {
    const int slot = static_cast<int>(
        std::min(code, static_cast<uint32_t>(GHSRV_H2_CODE_OTHER)));
    {
      H2 p;
      p.Open();
      p.Feed(Headers(1, Post(), false) + Rst(1, code));
      EXPECT_EQ(Of(p.e), (Counts{{N("reset_in", slot), 1}}))
          << "code " << code << " [check: h2-code-of-reset]";
    }
    {
      H2 p;
      p.Open();
      p.Feed(Goaway(0, code));
      const Counts c = Of(p.e);
      EXPECT_EQ(At(c, N("goaway_in", slot)), 1u)
          << "code " << code << " [check: h2-code-of-goaway]";
      for (const auto & kv : c) {
        EXPECT_TRUE(kv.first == N("goaway_in", slot) ||
            kv.first.rfind("goaway_out.", 0) == 0)
            << kv.first << " by code " << code;
      }
    }
  }
}

// The codes this end sends, each from the frame that earns it.
TEST(CountsEngine, Http2CountsEachCodeItSends) {
  const struct {
    std::string name;
    std::string sent;
    const char * way;
    uint32_t code;
  } rows[] = {
      {"a frame larger than allowed",
          MakeFrame(0, 0, 1, std::string(16385, 'x')), "goaway_out",
          GHTTP_H2_FRAME_SIZE_ERROR},
      {"a window past its bound", WindowUpdate(0, 0x7fffffff), "goaway_out",
          GHTTP_H2_FLOW_CONTROL_ERROR},
      {"a header block that is none",
          MakeFrame(1, 0x5, 1, std::string("\xff\xff\xff\xff\xff\xff", 6)),
          "goaway_out", GHTTP_H2_COMPRESSION_ERROR},
      {"DATA after the end", Headers(1, Get()) + Data(1, "x"), nullptr,
          GHTTP_H2_STREAM_CLOSED},
      {"a stream's window past its bound",
          Headers(1, Post(), false) + WindowUpdate(1, 0x7fffffff), "reset_out",
          GHTTP_H2_FLOW_CONTROL_ERROR},
  };
  for (const auto & row : rows) {
    H2 p;
    p.Open();
    p.Feed(row.sent);
    const Counts c = Of(p.e);
    const uint64_t n = row.way != nullptr
        ? At(c, N(row.way, static_cast<int>(row.code)))
        : At(c, N("goaway_out", static_cast<int>(row.code))) +
            At(c, N("reset_out", static_cast<int>(row.code)));
    EXPECT_EQ(n, 1u) << row.name << " [check: h2-code-sent]";
  }
}

// ---- Memory refused inside the codec --------------------------------------------------------

// Each allocation refused in turn while a second request arrives. When it is
// the codec's, the connection ends for want of memory, and so does the stream
// that was open; a refusal the engine can answer is counted by what went out.
TEST(CountsEngine, Http2SaysWhenMemoryEndedIt) {
  int ended = 0;
  for (long k = 0; k < 400; k++) {
    Counting counting;
    H2 p;
    p.allocator = &counting.allocator;
    p.Open();
    p.Feed(Headers(1, Post(), false));
    ASSERT_EQ(p.heads.size(), 1u);
    const long before = static_cast<long>(counting.allocations.load());
    counting.fail_at = before + k;
    p.Feed(Headers(3, Get({{"x-long", std::string(500, 'v')}})));
    const bool refused = counting.fail_at.load() < 0;
    counting.fail_at = -1;
    if (!refused) {
      EXPECT_EQ(p.heads.size(), 2u);
      break;
    }
    const GHSRV_EngineEnd end = End(p.e);
    if (end.cause == GHSRV_CONNECTION_NONE) {
      continue;
    }
    ended++;
    EXPECT_EQ(end.cause, GHSRV_CONNECTION_OUT_OF_MEMORY)
        << "allocation " << k << " [check: h2-codec-memory]";
    ASSERT_GE(p.cancels.size(), 1u) << "allocation " << k;
    EXPECT_EQ(p.cancels[0], (Cancel{1, GHSRV_CANCEL_ENGINE_FAILURE, kNoTimeout,
                                kNoRefusal, 0}))
        << "allocation " << k << " [check: h2-codec-memory-cancels]";
  }
  EXPECT_GT(ended, 0) << "no allocation refused was the codec's";
}

// A refusal's own answer refused memory: no status went, so none is counted
// and none is told.
TEST(CountsEngine, Http2TellsNoStatusThatWasNotSent) {
  int unsent = 0;
  for (long k = 0; k < 400; k++) {
    Counting counting;
    H2 p;
    p.allocator = &counting.allocator;
    p.Open();
    counting.fail_at = static_cast<long>(counting.allocations.load()) + k;
    p.Feed(Headers(1, Get({{"expect", "a-pony"}})));
    const bool refused = counting.fail_at.load() < 0;
    counting.fail_at = -1;
    const Counts c = Of(p.e);
    if (!refused) {
      EXPECT_EQ(At(c, "response.4"), 1u);
      break;
    }
    if (End(p.e).cause != GHSRV_CONNECTION_NONE || p.told.empty()) {
      continue;
    }
    const uint64_t resets = At(c, N("reset_out", GHTTP_H2_INTERNAL_ERROR));
    EXPECT_EQ(At(c, "response.4") + At(c, "response.5") + resets, 1u)
        << "allocation " << k << " [check: h2-unsent-status]";
    EXPECT_EQ(p.told[0].status != 0, resets == 0) << "allocation " << k;
    unsent += resets != 0;
  }
  EXPECT_GT(unsent, 0) << "no answer was refused its memory";
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
