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

#include "../counting_allocator.h"
#include "../h2_rig.h"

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

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
