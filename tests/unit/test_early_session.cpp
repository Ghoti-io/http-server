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
 * Requests that arrive as early data, over the session and both engines:
 * which are marked, which run before the handshake, which wait for it and
 * which are answered 425.
 */

#include <gtest/gtest.h>

#include <ghoti.io/http-server/http-server.h>
#include <ghoti.io/http-server/websocket.h>

#include "../../src/request/request_internal.h"
#include "../../src/session/session_internal.h"
#include "../counting_allocator.h"
#include "../h2_rig.h"
#include "../reports.h"

#include <functional>
#include <string>
#include <utility>
#include <vector>

namespace {

using h2rig::Data;
using h2rig::Fields;
using h2rig::Get;
using h2rig::Headers;
using h2rig::MakeFrame;
using h2rig::Post;
using h2rig::Preface;
using h2rig::Rst;

// A session in its early window, with a clock the test moves. The classifier
// goes by the path: /safe, /refuse, and everything else left to the default.
struct Rig {
  counting_allocator::Counting memory;
  GCU_Loop * loop = nullptr;
  GHSRV_Session * s = nullptr;
  GHSRV_Limits limits;
  GHSRV_Timeouts timeouts;
  uint64_t now = 1000000;
  bool pressed = false;
  std::vector<GHSRV_Request *> got;
  std::vector<std::string> paths;
  std::vector<std::string> asked;
  std::vector<GHSRV_Request *> hooked;
  std::function<void(GHSRV_Request *)> on_request;
  int starts = 0;
  GHSRV_Result start_result = GHSRV_OK;
  GCU_Atomic_Size live;
  GCU_Atomic_Size deferred;
  GCU_Atomic_Size run;
  GCU_Atomic_Size refused;
  // What the session has written.
  std::string out;
  h2rig::Reader reader;
  GHSRV_EngineKind kind;
  GHSRV_ServerCounts counted{};
  reports::Observed observed;

  explicit Rig(GHSRV_EngineKind k = GHSRV_ENGINE_HTTP1) : kind(k) {
    ghsrv_limits_default(&limits);
    ghsrv_timeouts_default(&timeouts);
    gcu_atomic_size_init(&live, 0);
    gcu_atomic_size_init(&deferred, 0);
    gcu_atomic_size_init(&run, 0);
    gcu_atomic_size_init(&refused, 0);
  }

  // `window` is what a driver whose handshake has not completed does.
  void Make(bool window = true) {
    ASSERT_EQ(gcu_loop_create(&loop, nullptr), GCU_LOOP_OK);
    GHSRV_SessionConfig c{};
    c.kind = kind;
    c.limits = &limits;
    c.timeouts = &timeouts;
    c.allocator = &memory.allocator;
    c.loop = loop;
    c.secure = kind == GHSRV_ENGINE_HTTP1;
    c.pressed = [](void * u) { return static_cast<Rig *>(u)->pressed ? 1 : 0; };
    c.pressed_user = this;
    c.requests_live = &live;
    c.handler = [](GHSRV_Request * r, void * u) {
      Rig * self = static_cast<Rig *>(u);
      self->got.push_back(r);
      self->paths.push_back(Path(r));
      if (self->on_request) {
        self->on_request(r);
      }
    };
    c.handler_user = this;
    c.ws_upgrade = [](GHSRV_Request * r, void * u) {
      static_cast<Rig *>(u)->hooked.push_back(r);
    };
    c.ws_origin_allowed = [](GHSRV_Request *, const char *, size_t, void *) {
      return true;
    };
    c.ws_user = this;
    c.early_classify = [](void * u, const GHSRV_RequestHead * head) {
      Rig * self = static_cast<Rig *>(u);
      const std::string path(head->target, head->target_len);
      self->asked.push_back(path);
      if (path.rfind("/safe", 0) == 0) {
        return GHSRV_EARLY_SAFE;
      }
      if (path.rfind("/refuse", 0) == 0) {
        return GHSRV_EARLY_REFUSE;
      }
      return GHSRV_EARLY_DEFER;
    };
    c.early_user = this;
    c.early_deferred = &deferred;
    c.early_run = &run;
    c.early_refused = &refused;
    c.pha_start = [](void * u, GTLS_ClientAuthMode) {
      Rig * self = static_cast<Rig *>(u);
      self->starts++;
      return self->start_result;
    };
    c.pha_user = this;
    c.now_ms = [](void * u) { return static_cast<Rig *>(u)->now; };
    c.clock_user = this;
    observed.Open(loop, &counted, nullptr, true);
    c.observed = observed.conn;
    c.counts = &counted;
    ASSERT_EQ(ghsrv_session_create(&c, &s), GHSRV_OK);
    if (window) {
      ghsrv_session_early_window(s);
    }
  }

  ~Rig() {
    Destroy();
    gcu_loop_destroy(loop);
  }

  void Destroy() {
    ghsrv_session_destroy(s);
    s = nullptr;
    observed.Close();
    observed.seen.ExpectMatches(counted);
    Spin();
    for (GHSRV_Request * r : got) {
      ghsrv_request_release(r);
    }
    for (GHSRV_Request * r : hooked) {
      ghsrv_request_release(r);
    }
    got.clear();
    hooked.clear();
    Spin();
  }

  static std::string Path(const GHSRV_Request * r) {
    const GHSRV_RequestHead * h = ghsrv_request_head(r);
    return std::string(h->target, h->target_len);
  }

  // What the reports say of the request for @p path, which has one.
  GHSRV_RequestReport Report(const std::string & path) {
    observed.Deliver();
    GHSRV_RequestReport found{};
    int n = 0;
    for (const GHSRV_RequestReport & r : observed.seen.Reports()) {
      if (path == r.path) {
        found = r;
        n++;
      }
    }
    EXPECT_EQ(n, 1) << "reports of " << path;
    return found;
  }

  void Spin() {
    observed.Deliver();
    for (int i = 0; i < 100 && gcu_loop_pending(loop) > 0; i++) {
      gcu_loop_run_once(loop, 0);
    }
  }

  static const uint8_t * Bytes(const std::string & s) {
    return reinterpret_cast<const uint8_t *>(s.data());
  }

  void Early(const std::string & bytes) {
    ASSERT_EQ(ghsrv_session_early_input(s, Bytes(bytes), bytes.size()),
        GHSRV_OK);
    Take();
  }

  void In(const std::string & bytes) {
    ASSERT_EQ(ghsrv_session_input(s, Bytes(bytes), bytes.size()), GHSRV_OK);
    Take();
  }

  void Done() {
    ghsrv_session_handshake_done(s, nullptr);
    Spin();
    Take();
  }

  void Take() {
    size_t n = 0;
    const uint8_t * p = ghsrv_session_output(s, &n);
    if (n == 0) {
      return;
    }
    const std::string bytes(reinterpret_cast<const char *>(p), n);
    EXPECT_EQ(ghsrv_session_output_consume(s, n), GHSRV_OK);
    out += bytes;
    if (kind == GHSRV_ENGINE_HTTP2) {
      reader.Add(bytes);
    }
    Take();
  }

  // An empty 200.
  void Finish(GHSRV_Request * r) {
    GHSRV_ResponseHead head{};
    head.status = 200;
    ASSERT_EQ(ghsrv_request_respond(r, &head, 1, nullptr), GHSRV_OK);
    Spin();
    Take();
  }

  std::string Status(uint32_t stream) {
    const std::vector<Fields> sections = reader.Sections(stream);
    if (sections.empty()) {
      return "";
    }
    for (const auto & f : sections.back()) {
      if (f.first == ":status") {
        return f.second;
      }
    }
    return "";
  }
};

size_t Count(const GCU_Atomic_Size & a) {
  return gcu_atomic_size_load(const_cast<GCU_Atomic_Size *>(&a));
}

std::string Request(const std::string & path, const std::string & extra = "") {
  return "GET " + path + " HTTP/1.1\r\nHost: example.com\r\n" + extra + "\r\n";
}

std::string Upload(const std::string & path, const std::string & content,
    bool expect = false) {
  return "POST " + path + " HTTP/1.1\r\nHost: example.com\r\n" +
      (expect ? "Expect: 100-continue\r\n" : "") +
      "Content-Length: " + std::to_string(content.size()) + "\r\n\r\n" +
      (expect ? "" : content);
}

std::string Upgrade(const std::string & path) {
  return "GET " + path +
      " HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\n"
      "Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
      "Sec-WebSocket-Version: 13\r\n\r\n";
}

std::string H2Get(uint32_t stream, const std::string & path,
    const Fields & extra = {}) {
  return Headers(stream, Get(extra, path));
}

Fields Connect(const std::string & path) {
  return {{":method", "CONNECT"}, {":protocol", "websocket"},
      {":scheme", "http"}, {":authority", "example.org"}, {":path", path},
      {"sec-websocket-version", "13"}};
}

// A masked ping and a masked close, with a mask of zeros.
const std::string kPing("\x89\x80\x00\x00\x00\x00", 6);

void Accepted(GHSRV_Request *, GHSRV_Result, unsigned, void *) {}

// ---- What runs, what waits -----------------------------------------------

// A safe resource runs before the handshake and knows it did.
TEST(EarlySession, ASafeRequestRunsBeforeTheHandshake) {
  Rig r;
  r.Make();
  r.Early(Request("/safe"));
  ASSERT_EQ(r.got.size(), 1u);
  EXPECT_EQ(r.got[0]->early, GHSRV_EARLY_BEFORE_HANDSHAKE);
  EXPECT_EQ(Count(r.run), 1u);
  EXPECT_EQ(Count(r.deferred), 0u);
}

// Anything else waits for the handshake, whatever its method.
TEST(EarlySession, AnUnsafeRequestWaitsForTheHandshake) {
  Rig r;
  r.Make();
  r.Early(Request("/pay"));
  EXPECT_TRUE(r.got.empty()) << "[check: early-held-before]";
  EXPECT_EQ(Count(r.deferred), 1u);
  EXPECT_EQ(Count(r.live), 1u) << "[check: early-held-counted]";
  r.Done();
  ASSERT_EQ(r.got.size(), 1u) << "[check: early-held-released]";
  EXPECT_EQ(r.got[0]->early, GHSRV_EARLY_DEFERRED);
  EXPECT_EQ(r.asked.size(), 1u);
  // Completing twice hands nothing over twice.
  r.Done();
  EXPECT_EQ(r.got.size(), 1u) << "[check: early-held-twice]";
  r.Finish(r.got[0]);
  EXPECT_NE(r.out.find("200 OK"), std::string::npos);
}

// A handshake that fails hands nothing over, and leaves nothing behind.
TEST(EarlySession, AHandshakeThatFailsDispatchesNothingHeld) {
  Rig r;
  r.Make();
  r.Early(Request("/pay"));
  r.Destroy();
  EXPECT_TRUE(r.paths.empty()) << "[check: early-held-failed]";
  // It is reported as one the application never had.
  const GHSRV_RequestReport p = r.Report("/pay");
  EXPECT_EQ(p.outcome, GHSRV_REQUEST_ENGINE_ANSWERED)
      << "[check: report-held-outcome]";
  EXPECT_NE(p.cancel, 0);
  EXPECT_EQ(p.early, GHSRV_EARLY_DEFERRED);
  EXPECT_EQ(Count(r.live), 0u);
  EXPECT_EQ(r.memory.in_use.load(), 0u) << "[check: early-held-leak]";
}

// Held requests are handed over in the order they arrived, and one the client
// reset meanwhile is not handed over at all.
TEST(EarlySession, HeldStreamsAreReleasedInArrivalOrder) {
  Rig r(GHSRV_ENGINE_HTTP2);
  r.Make();
  r.Early(Preface() + H2Get(1, "/a") + H2Get(3, "/gone") + H2Get(5, "/safe") +
      H2Get(7, "/b"));
  EXPECT_EQ(r.paths, (std::vector<std::string>{"/safe"}));
  r.In(Rst(3, 8));
  const GHSRV_RequestReport gone = r.Report("/gone");
  EXPECT_EQ(gone.outcome, GHSRV_REQUEST_ENGINE_ANSWERED);
  EXPECT_EQ(gone.cancel, GHSRV_CANCEL_PEER_RESET);
  EXPECT_EQ(gone.request_id, 2u);
  r.Done();
  EXPECT_EQ(r.paths, (std::vector<std::string>{"/safe", "/a", "/b"}))
      << "[check: early-held-order]";
  r.Destroy();
  EXPECT_EQ(r.memory.in_use.load(), 0u);
}

// A held request's content is kept and delivered once a handler reads it, and
// nothing is said of it before then.
TEST(EarlySession, AHeldRequestIsNotToldToContinue) {
  Rig r;
  r.Make();
  r.Early(Upload("/pay", "abc", true));
  r.In("");
  EXPECT_EQ(r.out, "") << "[check: early-held-no-100]";
  r.Done();
  ASSERT_EQ(r.got.size(), 1u);
  EXPECT_NE(r.out.find("100 Continue"), std::string::npos);
}

TEST(EarlySession, AHeldRequestsContentIsReadAfterRelease) {
  Rig r;
  r.Make();
  std::string content;
  r.on_request = [&](GHSRV_Request * q) {
    EXPECT_EQ(ghsrv_request_read(
                  q,
                  [](GHSRV_Request *, GHSRV_Result, const uint8_t * data,
                      size_t len, int, void * u) {
                    static_cast<std::string *>(u)->append(
                        reinterpret_cast<const char *>(data), len);
                  },
                  &content, nullptr),
        GHSRV_OK);
  };
  r.Early(Upload("/pay", "abc"));
  r.Done();
  r.Spin();
  EXPECT_EQ(content, "abc");
}

// ---- 425 ------------------------------------------------------------------

TEST(EarlySession, ARefusedResourceIsAnswered425) {
  Rig r;
  r.Make();
  r.Early(Request("/refuse") + Request("/safe"));
  EXPECT_NE(r.out.find("HTTP/1.1 425 Too Early\r\n"), std::string::npos)
      << "[check: early-held-425]";
  EXPECT_EQ(Count(r.refused), 1u) << "[check: early-held-425-count]";
  // The connection goes on to the next.
  EXPECT_EQ(r.paths, (std::vector<std::string>{"/safe"}));
  EXPECT_EQ(Count(r.live), 1u);
  const GHSRV_RequestReport p = r.Report("/refuse");
  EXPECT_EQ(p.refusal, GHSRV_REFUSE_TOO_EARLY)
      << "[check: report-too-early]";
  EXPECT_EQ(p.status, 425);
  EXPECT_EQ(p.early, GHSRV_EARLY_NONE) << "it was never handed over";
  r.Finish(r.got[0]);
  EXPECT_EQ(r.Report("/safe").early, GHSRV_EARLY_BEFORE_HANDSHAKE)
      << "[check: report-early]";
  r.Destroy();
  EXPECT_EQ(r.memory.in_use.load(), 0u);
}

// A request some gateway took early cannot be held until anything here.
TEST(EarlySession, AForwardedEarlyRequestIsNeverHeld) {
  Rig r;
  r.Make(false);
  r.In(Request("/pay", "Early-Data: 1\r\n"));
  EXPECT_TRUE(r.got.empty()) << "[check: early-held-forwarded]";
  EXPECT_NE(r.out.find("425 Too Early"), std::string::npos);
}

// The budget's refusal is made first, and the application is not asked.
TEST(EarlySession, TheBudgetRefusesBeforeTheClassifierIsAsked) {
  Rig r;
  r.Make();
  r.pressed = true;
  r.Early(Request("/refuse"));
  EXPECT_NE(r.out.find(" 503 "), std::string::npos);
  EXPECT_TRUE(r.asked.empty()) << "[check: early-held-pressed-unasked]";
}

// ---- Which requests are early ---------------------------------------------

// One octet of the head arriving early is enough, wherever the split falls.
TEST(EarlySession, AHeadWithAnyOctetEarlyIsEarly) {
  const std::string bytes = Request("/pay");
  for (size_t cut = 1; cut <= bytes.size(); cut++) {
    Rig r;
    r.Make();
    r.Early(bytes.substr(0, cut));
    r.In(bytes.substr(cut));
    EXPECT_TRUE(r.got.empty()) << cut << " [check: early-mark-partial]";
    r.Done();
    ASSERT_EQ(r.got.size(), 1u) << cut;
    EXPECT_EQ(r.got[0]->early, GHSRV_EARLY_DEFERRED) << cut;
  }
}

TEST(EarlySession, AnH2FieldBlockWithAnyOctetEarlyIsEarly) {
  const std::string head = Headers(1, Get({}, "/pay"), true, false) +
      MakeFrame(GHTTP_H2_CONTINUATION, GHTTP_H2_FLAG_END_HEADERS, 1,
          h2rig::Block({{"x-more", "1"}}));
  const std::string bytes = Preface() + head;
  for (size_t cut = bytes.size() - head.size() + 1; cut <= bytes.size();
      cut++) {
    Rig r(GHSRV_ENGINE_HTTP2);
    r.Make();
    r.Early(bytes.substr(0, cut));
    r.In(bytes.substr(cut));
    EXPECT_TRUE(r.got.empty()) << cut << " [check: early-mark-h2-partial]";
    r.Done();
    ASSERT_EQ(r.got.size(), 1u) << cut;
  }
}

// What follows the early octets is not early.
TEST(EarlySession, ARequestAfterTheEarlyOnesIsNotMarked) {
  Rig r(GHSRV_ENGINE_HTTP2);
  r.Make();
  r.Early(Preface() + H2Get(1, "/safe"));
  r.In(H2Get(3, "/late"));
  ASSERT_EQ(r.got.size(), 2u) << "[check: early-mark-after]";
  EXPECT_EQ(r.got[1]->early, GHSRV_EARLY_NONE);
}

// Early and later octets that are both waiting are still told apart, and the
// later ones are not left behind.
TEST(EarlySession, InputWaitingAcrossTheBoundaryIsRead) {
  Rig r;
  r.Make();
  const std::string second = Request("/second");
  r.Early(Request("/first") + second.substr(0, 10));
  r.In(second.substr(10) + Request("/third"));
  r.Done();
  ASSERT_EQ(r.got.size(), 1u);
  r.Finish(r.got[0]);
  ASSERT_EQ(r.got.size(), 2u);
  EXPECT_EQ(r.got[1]->early, GHSRV_EARLY_DEFERRED);
  r.Finish(r.got[1]);
  ASSERT_EQ(r.got.size(), 3u);
  EXPECT_EQ(r.got[2]->early, GHSRV_EARLY_NONE);
}

// Content discarded after an early request's refusal ends where the early
// octets do: the request behind it, waiting in the same buffer, is not early.
TEST(EarlySession, WhatFollowsDiscardedEarlyContentIsNotEarly) {
  Rig r;
  r.Make();
  // Refused for its field, which it is whenever it is read.
  r.Early(Request("/first") +
      "POST /pay HTTP/1.1\r\nHost: example.com\r\nEarly-Data: 1\r\n"
      "Content-Length: 3\r\n\r\nabc");
  r.In(Request("/third"));
  r.Done();
  ASSERT_EQ(r.got.size(), 1u);
  r.Finish(r.got[0]);
  ASSERT_EQ(r.got.size(), 2u);
  EXPECT_EQ(r.got[1]->early, GHSRV_EARLY_NONE)
      << "[check: early-mark-mixed]";
}

// Held requests are dispatched exchanges: the connection's bound counts them,
// so early data cannot queue more than it allows.
TEST(EarlySession, HeldRequestsAreWithinTheDispatchBound) {
  Rig r(GHSRV_ENGINE_HTTP2);
  r.Make();
  std::string early = Preface();
  for (uint32_t i = 0; i < 101; i++) {
    early += H2Get(1 + 2 * i, "/pay");
  }
  r.Early(early);
  EXPECT_EQ(Count(r.live), 100u);
  EXPECT_EQ(r.reader.reset(201), 7) << "[check: early-held-bound]";
  r.Done();
  EXPECT_EQ(r.got.size(), 100u);
}

// Traffic a gateway took early may all be refused: each costs its 425, and the
// connection lives.
TEST(EarlySession, ManyTooEarlyAnswersDoNotEndTheConnection) {
  Rig r(GHSRV_ENGINE_HTTP2);
  r.Make(false);
  r.In(Preface());
  for (uint32_t i = 0; i < 10000; i++) {
    r.In(H2Get(1 + 2 * i, "/pay", {{"early-data", "1"}}));
  }
  EXPECT_EQ(Count(r.refused), 10000u);
  EXPECT_EQ(r.Status(19999), "425") << "[check: early-425-many]";
  EXPECT_TRUE(r.reader.Of(GHTTP_H2_GOAWAY, 0).empty());
}

// Content of a request that waits, refused its memory: the request is never
// handed over, and its report says which refusal ended it.
TEST(EarlySession, AWaitingRequestThatRanOutOfMemorySaysSo) {
  int waited = 0;
  bool failed = true;
  long at = 0;
  for (; failed && at < 200; at++) {
    Rig r;
    r.Make();
    const std::string bytes = Upload("/pay", "abc");
    r.memory.fail_at = static_cast<long>(r.memory.allocations.load()) + at;
    (void)ghsrv_session_early_input(r.s, Rig::Bytes(bytes), bytes.size());
    r.Take();
    failed = r.memory.fail_at.load() < 0;
    r.memory.fail_at = -1;
    r.observed.Deliver();
    for (const GHSRV_RequestReport & p : r.observed.seen.Reports()) {
      if (p.early != GHSRV_EARLY_DEFERRED) {
        continue;
      }
      waited++;
      EXPECT_EQ(p.outcome, GHSRV_REQUEST_ENGINE_ANSWERED);
      EXPECT_EQ(p.refusal, GHSRV_REFUSE_OUT_OF_MEMORY)
          << at << " [check: report-waiting-memory]";
      EXPECT_EQ(p.status, 503) << at;
    }
    r.Destroy();
  }
  EXPECT_LT(at, 200);
  EXPECT_GT(waited, 0) << "none was refused while it waited";
}

// Every allocation of an early request's whole life, failed in turn: an unsafe
// handler never runs before the handshake and never twice, a client that was
// not served is told something, and nothing is left held.
TEST(EarlySession, EveryAllocationFailingEndsInAKnownWay) {
  for (GHSRV_EngineKind kind :
      {GHSRV_ENGINE_HTTP1, GHSRV_ENGINE_HTTP2}) {
    for (const char * path : {"/pay", "/safe", "/refuse"}) {
      bool failed = true;
      for (long at = 0; failed && at < 200; at++) {
        Rig r(kind);
        r.Make();
        const std::string bytes = kind == GHSRV_ENGINE_HTTP1
            ? Request(path)
            : Preface() + H2Get(1, path);
        r.memory.fail_at = static_cast<long>(r.memory.allocations.load()) + at;
        // Octets the session could not take end the connection.
        const GHSRV_Result took =
            ghsrv_session_early_input(r.s, Rig::Bytes(bytes), bytes.size());
        r.Take();
        if (std::string(path) == "/pay") {
          ASSERT_TRUE(r.paths.empty()) << at;
        }
        r.Done();
        // An application whose answer cannot be queued is told so.
        bool app_told = false;
        for (GHSRV_Request * q : r.got) {
          GHSRV_ResponseHead head{};
          head.status = 200;
          app_told =
              ghsrv_request_respond(q, &head, 1, nullptr) != GHSRV_OK;
          r.Spin();
          r.Take();
        }
        failed = r.memory.fail_at.load() < 0;
        ASSERT_LE(r.paths.size(), 1u) << at;
        if (std::string(path) == "/refuse") {
          ASSERT_TRUE(r.paths.empty()) << at;
        }
        const bool answered = kind == GHSRV_ENGINE_HTTP1
            ? r.out.find("HTTP/1.1 ") != std::string::npos
            : !r.reader.Of(GHTTP_H2_HEADERS, 1).empty() ||
                r.reader.reset(1) >= 0 ||
                !r.reader.Of(GHTTP_H2_GOAWAY, 0).empty();
        const bool closing = took != GHSRV_OK || r.s->closed != 0;
        ASSERT_TRUE(answered || closing || app_told)
            << "[check: early-oom-outcome] " << kind << " " << path << " " << at << " took=" << took << " paths=" << r.paths.size()
            << " out=" << r.out.size() << " deadline=" << ghsrv_session_next_deadline(r.s)
            << " reading=" << ghsrv_session_wants_read(r.s) << " live=" << Count(r.live)
            << " frames=" << [&] { std::string f; for (int t = 0; t < 10; t++) f += " t" + std::to_string(t) + ":" + std::to_string(r.reader.Of(t).size()); return f; }();
        r.Destroy();
        ASSERT_EQ(Count(r.live), 0u) << at;
        ASSERT_EQ(r.memory.in_use.load(), 0u)
            << "[check: early-oom-leak] " << at;
      }
      EXPECT_FALSE(failed) << "the sweep did not reach the end";
    }
  }
}

TEST(EarlySession, EarlyOctetsCannotFollowOthers) {
  Rig r;
  r.Make();
  r.In("GET /");
  const std::string more = " HTTP/1.1\r\n";
  EXPECT_EQ(ghsrv_session_early_input(r.s, Rig::Bytes(more), more.size()),
      GHSRV_ERR_INVALID)
      << "[check: early-mark-order]";
}

// Early data delivered once the handshake is done is marked, and nothing
// needs to wait.
TEST(EarlySession, WithoutAWindowAnEarlyRequestRunsMarkedDeferred) {
  Rig r;
  r.Make(false);
  r.Early(Request("/pay"));
  ASSERT_EQ(r.got.size(), 1u);
  EXPECT_EQ(r.got[0]->early, GHSRV_EARLY_DEFERRED);
}

// ---- Post-handshake authentication ----------------------------------------

TEST(EarlySession, AskingTheClientWaitsForTheHandshake) {
  Rig r;
  r.Make();
  r.on_request = [](GHSRV_Request * q) {
    EXPECT_EQ(ghsrv_request_request_client_auth(
                  q, GTLS_CLIENT_AUTH_REQUIRE, nullptr),
        GHSRV_OK);
  };
  r.Early(Request("/safe"));
  r.Spin();
  EXPECT_EQ(r.starts, 0) << "[check: early-pha-early]";
  // Its time has not started.
  r.now += r.timeouts.pha_answer_ms * 2;
  EXPECT_EQ(ghsrv_session_tick(r.s), GHSRV_OK);
  EXPECT_TRUE(ghsrv_session_wants_read(r.s));
  r.Done();
  EXPECT_EQ(r.starts, 1) << "[check: early-pha-asked]";
  EXPECT_EQ(ghsrv_session_next_deadline(r.s), r.now + r.timeouts.pha_answer_ms)
      << "[check: early-pha-deadline]";
}

struct Heard {
  int calls = 0;
  GHSRV_Result result = GHSRV_OK;
};

GHSRV_Completion Report(Heard * h) {
  GHSRV_Completion c{};
  c.fn = [](GHSRV_Request *, GHSRV_Result result, void * u) {
    Heard * h = static_cast<Heard *>(u);
    h->calls++;
    h->result = result;
  };
  c.user_data = h;
  return c;
}

TEST(EarlySession, AQuestionThatCannotBeAskedIsReported) {
  Rig r;
  r.Make();
  r.start_result = GHSRV_ERR_IO;
  Heard heard;
  const GHSRV_Completion c = Report(&heard);
  r.on_request = [&](GHSRV_Request * q) {
    EXPECT_EQ(ghsrv_request_request_client_auth(
                  q, GTLS_CLIENT_AUTH_REQUIRE, &c),
        GHSRV_OK);
  };
  r.Early(Request("/safe"));
  r.Done();
  EXPECT_EQ(heard.calls, 1) << "[check: early-pha-refused]";
  EXPECT_EQ(heard.result, GHSRV_ERR_IO);
}

TEST(EarlySession, AQuestionNeverPutIsNotWaitedFor) {
  Rig r;
  r.Make();
  r.on_request = [](GHSRV_Request * q) {
    EXPECT_EQ(ghsrv_request_request_client_auth(
                  q, GTLS_CLIENT_AUTH_REQUIRE, nullptr),
        GHSRV_OK);
    GHSRV_ResponseHead head{};
    head.status = 200;
    EXPECT_EQ(ghsrv_request_respond(q, &head, 0, nullptr), GHSRV_OK);
    // The application drops the request with the question not yet asked.
    EXPECT_EQ(ghsrv_request_abort(q, nullptr), GHSRV_OK);
  };
  r.Early(Request("/safe"));
  r.Spin();
  r.Done();
  EXPECT_EQ(r.starts, 0) << "[check: early-pha-gone]";
}

// ---- WebSocket ------------------------------------------------------------

TEST(EarlySession, AHeldWebSocketIsNotAttachedUntilReleased) {
  Rig r;
  r.Make();
  r.Early(Upgrade("/chat"));
  EXPECT_TRUE(r.hooked.empty());
  r.Done();
  ASSERT_EQ(r.hooked.size(), 1u);
  EXPECT_TRUE(r.got.empty());
  ASSERT_EQ(ghsrv_ws_accept(
                r.hooked[0], nullptr, Accepted, nullptr, nullptr),
      GHSRV_OK);
  r.Spin();
  r.Take();
  EXPECT_NE(r.out.find("101 Switching Protocols"), std::string::npos);
  r.In(kPing);
  EXPECT_NE(r.out.find(std::string("\x8a\x00", 2)), std::string::npos);
}

// What the client sent on the stream before the release reaches the tunnel,
// and attaching it does not read the CONNECT as ended.
TEST(EarlySession, AHeldTunnelKeepsWhatItsStreamCarried) {
  Rig r(GHSRV_ENGINE_HTTP2);
  r.Make();
  r.Early(Preface() + Headers(1, Connect("/chat"), false) + Data(1, kPing));
  EXPECT_TRUE(r.hooked.empty());
  r.Done();
  ASSERT_EQ(r.hooked.size(), 1u);
  ASSERT_EQ(ghsrv_ws_accept(
                r.hooked[0], nullptr, Accepted, nullptr, nullptr),
      GHSRV_OK);
  r.Spin();
  r.Take();
  EXPECT_EQ(r.Status(1), "200");
  std::string sent;
  for (const h2rig::Frame & f : r.reader.Of(GHTTP_H2_DATA, 1)) {
    sent += f.payload;
  }
  EXPECT_EQ(sent, std::string("\x8a\x00", 2))
      << "[check: early-held-tunnel-octets]";
  EXPECT_EQ(r.reader.reset(1), -1);
  // And the tunnel is still open both ways.
  r.In(Data(1, kPing));
  sent.clear();
  for (const h2rig::Frame & f : r.reader.Of(GHTTP_H2_DATA, 1)) {
    sent += f.payload;
  }
  EXPECT_EQ(sent, std::string("\x8a\x00\x8a\x00", 4))
      << "[check: early-held-tunnel-open]";
  // None of which was the request's content.
  r.Destroy();
  ASSERT_EQ(r.observed.seen.Count(), 1u);
  EXPECT_EQ(r.observed.seen.Reports()[0].outcome, GHSRV_REQUEST_WEBSOCKET);
  EXPECT_EQ(r.observed.seen.Reports()[0].request_bytes, 0u)
      << "[check: report-held-tunnel]";
}

// The bound on tunnels is asked again when a held one is released: others may
// have opened and closed meanwhile, and one the application has not let go of
// still counts.
TEST(EarlySession, AHeldTunnelIsRefusedWhenTheyAreFullAtRelease) {
  Rig r(GHSRV_ENGINE_HTTP2);
  r.limits.h2_max_dispatched_streams = 2;
  r.Make();
  r.Early(Preface() + Headers(1, Connect("/later"), false));
  ASSERT_TRUE(r.hooked.empty());
  for (uint32_t stream : {3u, 5u}) {
    r.Early(Headers(stream, Connect("/safe"), false));
    ASSERT_EQ(r.hooked.size(), (stream - 1) / 2) << stream;
    ASSERT_EQ(ghsrv_ws_accept(
                  r.hooked.back(), nullptr, Accepted, nullptr, nullptr),
        GHSRV_OK);
    r.Spin();
    r.Take();
    // The stream goes; the application has not let go of the tunnel.
    ASSERT_EQ(ghsrv_request_abort(r.hooked.back(), nullptr), GHSRV_OK);
    r.Spin();
    r.Take();
  }
  r.Done();
  EXPECT_EQ(r.hooked.size(), 2u) << "[check: early-held-ws-full]";
  // Refused as a request over budget is (REFUSED_STREAM).
  EXPECT_EQ(r.reader.reset(1), 7);
}

// ---- What a held upgrade keeps ---------------------------------------------

struct Content {
  std::string data;
  int end = 0;
};

void OnContent(GHSRV_Request *, GHSRV_Result, const uint8_t * p, size_t n,
    int end, void * u) {
  Content * c = static_cast<Content *>(u);
  c->end = end;
  c->data.append(reinterpret_cast<const char *>(p), n);
}

// The content of an upgrade not yet accepted is the application's, whether
// its head waited for the handshake or not.
TEST(EarlySession, AHeldUpgradeKeepsItsContent) {
  const std::string upgrade =
      "GET /chat HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\n"
      "Connection: Upgrade\r\n"
      "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
      "Sec-WebSocket-Version: 13\r\nContent-Length: 5\r\n\r\nhello";
  for (bool early : {false, true}) {
    Rig r;
    r.Make(early);
    if (early) {
      r.Early(upgrade);
      r.Done();
    } else {
      r.In(upgrade);
    }
    ASSERT_EQ(r.hooked.size(), 1u);
    Content c;
    ASSERT_EQ(ghsrv_request_read(r.hooked[0], OnContent, &c, nullptr),
        GHSRV_OK);
    r.Spin();
    EXPECT_EQ(c.data, "hello")
        << early << " [check: early-held-upgrade-content]";
    EXPECT_EQ(c.end, 1) << early;
  }
}

// ---- What a request's mark does not take from its neighbors ----------------

// The early octets end inside a frame that is no request; what follows the
// handshake, the rest of that frame and a request, is not early.
TEST(EarlySession, AnH2RequestAfterAFrameTheBoundaryCutIsNotEarly) {
  // A frame of no known type: the codec reports nothing for it, and would
  // read straight on into the request.
  const std::string other = h2rig::MakeFrame(0xbb, 0, 0, "abcdefgh");
  for (size_t cut = 1; cut < other.size(); cut++) {
    Rig r(GHSRV_ENGINE_HTTP2);
    r.Make();
    r.Early(Preface() + other.substr(0, cut));
    r.Done();
    r.In(other.substr(cut) + H2Get(1, "/late") + H2Get(3, "/later"));
    ASSERT_EQ(r.got.size(), 2u) << cut;
    EXPECT_EQ(r.got[0]->early, GHSRV_EARLY_NONE)
        << cut << " [check: early-mark-h2-stale]";
    EXPECT_EQ(r.got[1]->early, GHSRV_EARLY_NONE) << cut;
  }
}

// A request's frame cut by the boundary anywhere is early, and the one behind
// it is not.
TEST(EarlySession, AnH2RequestTheBoundaryCutsIsEarlyAndTheNextIsNot) {
  const std::string first = H2Get(1, "/pay");
  for (size_t cut = 1; cut < first.size(); cut++) {
    Rig r(GHSRV_ENGINE_HTTP2);
    r.Make();
    r.Early(Preface() + first.substr(0, cut));
    r.Done();
    r.In(first.substr(cut) + H2Get(3, "/late"));
    ASSERT_EQ(r.got.size(), 2u) << cut;
    EXPECT_EQ(r.got[0]->early, GHSRV_EARLY_DEFERRED)
        << cut << " [check: early-mark-h2-split]";
    EXPECT_EQ(r.got[1]->early, GHSRV_EARLY_NONE)
        << cut << "";
  }
}

// An empty line a client sends before its request is no part of it.
TEST(EarlySession, AnEmptyLineInEarlyDataDoesNotMarkTheRequestAfterIt) {
  const std::string lines = "\r\n\r\n";
  for (size_t cut = 1; cut <= lines.size(); cut++) {
    Rig r;
    r.Make();
    r.Early(lines.substr(0, cut));
    r.Done();
    r.In(lines.substr(cut) + Request("/pay"));
    ASSERT_EQ(r.got.size(), 1u) << cut;
    EXPECT_EQ(r.got[0]->early, GHSRV_EARLY_NONE)
        << cut << " [check: early-mark-h1-empty-line]";
  }
  // With the request's first octet early, the line before it changes nothing.
  Rig r;
  r.Make();
  r.Early("\r\nG");
  r.Done();
  r.In(Request("/pay").substr(1));
  ASSERT_EQ(r.got.size(), 1u);
  EXPECT_EQ(r.got[0]->early, GHSRV_EARLY_DEFERRED)
      << "[check: early-mark-h1-after-line]";
}

// ---- Tunnels in the window --------------------------------------------------

struct Ws {
  std::vector<std::string> messages;
  int closes = 0;
  int pending = 0;
};

void OnWs(GHSRV_Request * q, GHSRV_Result result, const GHSRV_WsEvent * ev,
    void * u) {
  Ws * w = static_cast<Ws *>(u);
  if (result != GHSRV_OK || ev == nullptr) {
    return;
  }
  if (ev->type == GHSRV_WS_EV_CLOSE) {
    w->closes++;
    return;
  }
  w->messages.emplace_back(reinterpret_cast<const char *>(ev->data), ev->len);
  (void)ghsrv_ws_read(q, OnWs, u, nullptr);
}

void OnAccept(GHSRV_Request * q, GHSRV_Result result, unsigned, void * u) {
  if (result == GHSRV_OK) {
    (void)ghsrv_ws_read(q, OnWs, u, nullptr);
  }
}

const std::string kText("\x81\x83\x00\x00\x00\x00pay", 9);

// A tunnel accepted in the window opens; what came on it as early data is read
// once the handshake has completed, since until then it may be a replay.
TEST(EarlySession, TunnelOctetsAreReadOnlyOnceTheHandshakeHasCompleted) {
  for (bool h2 : {false, true}) {
    Rig r(h2 ? GHSRV_ENGINE_HTTP2 : GHSRV_ENGINE_HTTP1);
    r.Make();
    Ws w;
    if (h2) {
      r.Early(Preface() + Headers(1, Connect("/safe/chat"), false) +
          Data(1, kText + kPing));
    } else {
      r.Early(Upgrade("/safe/chat") + kText + kPing);
    }
    ASSERT_EQ(r.hooked.size(), 1u) << h2;
    ASSERT_EQ(ghsrv_ws_accept(r.hooked[0], nullptr, OnAccept, &w, nullptr),
        GHSRV_OK);
    r.Spin();
    r.Take();
    r.Spin();
    if (h2) {
      EXPECT_TRUE(w.messages.empty()) << "[check: early-ws-held-h2]";
    } else {
      EXPECT_TRUE(w.messages.empty()) << "[check: early-ws-held-h1]";
    }
    const size_t before = r.out.size();
    r.Done();
    r.Spin();
    r.Take();
    ASSERT_EQ(w.messages.size(), 1u)
        << h2 << " [check: early-ws-released]";
    EXPECT_EQ(w.messages[0], "pay");
    // The Ping behind it was not answered before either.
    EXPECT_GT(r.out.size(), before) << h2;
  }
}

// Nor is the end of the client's half.
TEST(EarlySession, ATunnelsEndIsReadOnlyOnceTheHandshakeHasCompleted) {
  for (bool h2 : {false, true}) {
    Rig r(h2 ? GHSRV_ENGINE_HTTP2 : GHSRV_ENGINE_HTTP1);
    r.Make();
    Ws w;
    if (h2) {
      r.Early(Preface() + Headers(1, Connect("/safe/chat"), false));
    } else {
      r.Early(Upgrade("/safe/chat"));
    }
    ASSERT_EQ(r.hooked.size(), 1u) << h2;
    ASSERT_EQ(ghsrv_ws_accept(r.hooked[0], nullptr, OnAccept, &w, nullptr),
        GHSRV_OK);
    r.Spin();
    r.Take();
    if (h2) {
      r.Early(Data(1, "", true));
    } else {
      ASSERT_EQ(ghsrv_session_input_end(r.s), GHSRV_OK);
    }
    r.Spin();
    r.Take();
    r.Spin();
    if (h2) {
      EXPECT_EQ(w.closes, 0) << "[check: early-ws-end-h2]";
    } else {
      EXPECT_EQ(w.closes, 0) << "[check: early-ws-end-h1]";
    }
    r.Done();
    r.Spin();
    r.Take();
    r.Spin();
    EXPECT_EQ(w.closes, 1) << h2;
  }
}

// ---- Release ----------------------------------------------------------------

// A handler that answers as it is released is not re-entered by the request
// behind it.
TEST(EarlySession, AReleasedRequestsAnswerDoesNotReenterTheHandler) {
  Rig r;
  r.Make();
  int depth = 0;
  int deepest = 0;
  r.on_request = [&](GHSRV_Request * q) {
    depth++;
    deepest = depth > deepest ? depth : deepest;
    GHSRV_ResponseHead head{};
    head.status = 200;
    EXPECT_EQ(ghsrv_request_respond(q, &head, 1, nullptr), GHSRV_OK);
    depth--;
  };
  r.Early(Request("/pay") + Request("/safe") + Request("/safe2"));
  r.Done();
  EXPECT_EQ(r.got.size(), 3u);
  EXPECT_EQ(deepest, 1) << "[check: early-release-reentry]";
}

// A question whose request ended before it could be put is never put.
TEST(EarlySession, AQuestionWhoseRequestEndedInTheWindowIsNeverPut) {
  Rig r;
  r.Make();
  r.on_request = [](GHSRV_Request * q) {
    EXPECT_EQ(ghsrv_request_request_client_auth(
                  q, GTLS_CLIENT_AUTH_REQUIRE, nullptr),
        GHSRV_OK);
    GHSRV_ResponseHead head{};
    head.status = 200;
    EXPECT_EQ(ghsrv_request_respond(q, &head, 1, nullptr), GHSRV_OK);
  };
  r.Early(Request("/safe"));
  r.Spin();
  r.Take();
  r.Done();
  EXPECT_EQ(r.starts, 0) << "[check: early-pha-ended]";
}

// `Early-Data` in a trailer section is not read: the request was classified on
// its head, and is not early for it (RFC 8470 section 5.1).
TEST(EarlySession, EarlyDataInATrailerSectionIsNotRead) {
  {
    Rig r;
    r.Make(false);
    r.In("POST /pay HTTP/1.1\r\nHost: example.com\r\n"
         "Transfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n"
         "Early-Data: 1\r\n\r\n");
    ASSERT_EQ(r.got.size(), 1u);
    EXPECT_EQ(r.got[0]->early, GHSRV_EARLY_NONE);
    EXPECT_TRUE(r.asked.empty());
  }
  Rig r(GHSRV_ENGINE_HTTP2);
  r.Make(false);
  r.In(Preface() + Headers(1, Post({}, "/pay"), false) + Data(1, "abc") +
      Headers(1, {{"early-data", "1"}}, true));
  ASSERT_EQ(r.got.size(), 1u);
  EXPECT_EQ(r.got[0]->early, GHSRV_EARLY_NONE);
  EXPECT_TRUE(r.asked.empty());
}

// ---- What a client that reads nothing can make the session hold -------------

void Answer200(GHSRV_Request * q) {
  GHSRV_ResponseHead head{};
  head.status = 200;
  (void)ghsrv_request_respond(q, &head, 1, nullptr);
}

size_t Occurrences(const std::string & s, const std::string & part) {
  size_t n = 0;
  for (size_t at = s.find(part); at != std::string::npos;
       at = s.find(part, at + 1)) {
    n++;
  }
  return n;
}

// Pipelined requests over HTTP/1.1, each answered at once, and nothing takes
// the answers: the next request is not read until they are taken, and then
// every one is answered.
TEST(EarlySession, PipelinedRequestsWaitForTheirAnswersToBeTaken) {
  constexpr size_t kRequests = 2000;
  for (bool refused : {false, true}) {
    Rig r;
    r.limits.output_max_bytes = 4096;
    r.Make(false);
    r.on_request = [&](GHSRV_Request * q) {
      Answer200(q);
      ghsrv_request_release(q);
      r.got.pop_back();
    };
    std::string many;
    for (size_t i = 0; i < kRequests; i++) {
      many += Request("/pay", refused ? "Early-Data: 1\r\n" : "");
    }
    ASSERT_EQ(ghsrv_session_input(r.s, Rig::Bytes(many), many.size()),
        GHSRV_OK);
    r.Spin();
    size_t n = 0;
    (void)ghsrv_session_output(r.s, &n);
    EXPECT_LT(n, 4096u + 512) << refused << " [check: early-h1-backpressure]";
    EXPECT_FALSE(ghsrv_session_wants_read(r.s))
        << refused << "";
    // What it holds is its input and that much output: no request each.
    EXPECT_LT(r.memory.in_use.load(), 2 * many.size() + 32768) << refused;
    r.Take();
    EXPECT_EQ(Occurrences(r.out, "HTTP/1.1 "), kRequests)
        << refused << "";
    EXPECT_TRUE(ghsrv_session_wants_read(r.s)) << refused;
  }
}

// HTTP/2 reads on, since the frames that would let it write come behind what
// the peer sends; it holds a response head back while the output is full. The
// bound on exchanges is raised out of the way, so that this one is met.
TEST(EarlySession, AnH2PeerThatReadsNothingHasTheHeadsHeld) {
  Rig r(GHSRV_ENGINE_HTTP2);
  r.limits.output_max_bytes = 4096;
  r.limits.h2_max_dispatched_streams = 4000;
  r.Make(false);
  // Each answer carries 2,000 octets of its own, which no compression folds.
  int answered = 0;
  r.on_request = [&](GHSRV_Request * q) {
    std::string value = std::to_string(answered++) + std::string(2000, 'f');
    const GHSRV_Field fill = {"x-fill", 6, value.data(), value.size()};
    GHSRV_ResponseHead head{};
    head.status = 200;
    head.fields = &fill;
    head.field_count = 1;
    (void)ghsrv_request_respond(q, &head, 1, nullptr);
    ghsrv_request_release(q);
    r.got.pop_back();
  };
  std::string many = Preface();
  for (uint32_t i = 0; i < 2000; i++) {
    many += H2Get(1 + 2 * i, "/pay");
  }
  ASSERT_EQ(
      ghsrv_session_input(r.s, Rig::Bytes(many), many.size()), GHSRV_OK);
  r.Spin();
  size_t n = 0;
  (void)ghsrv_session_output(r.s, &n);
  EXPECT_EQ(answered, 2000);
  // The output limit, and at most the one head that filled it.
  EXPECT_LT(n, size_t{8192}) << "[check: early-h2-output-bound]";
  EXPECT_EQ(ghsrv_session_close_state(r.s), GHSRV_ENGINE_OPEN);
}

// A WebSocket whose application sends each message back to a peer that takes
// nothing: it stops reading, and holds no more than its bound.
void OnEcho(GHSRV_Request * q, GHSRV_Result result, const GHSRV_WsEvent * ev,
    void * u) {
  if (result != GHSRV_OK || ev == nullptr ||
      ev->type != GHSRV_WS_EV_MESSAGE) {
    return;
  }
  (void)ghsrv_ws_send(q, false, ev->data, ev->len, true, nullptr);
  (void)ghsrv_ws_read(q, OnEcho, u, nullptr);
}

void OnEchoAccept(GHSRV_Request * q, GHSRV_Result result, unsigned, void * u) {
  if (result == GHSRV_OK) {
    (void)ghsrv_ws_read(q, OnEcho, u, nullptr);
  }
}

TEST(EarlySession, AWebSocketPeerThatReadsNothingIsNotReadOn) {
  Rig r;
  r.limits.output_max_bytes = 4096;
  r.Make(false);
  r.In(Upgrade("/chat"));
  ASSERT_EQ(r.hooked.size(), 1u);
  ASSERT_EQ(
      ghsrv_ws_accept(r.hooked[0], nullptr, OnEchoAccept, nullptr, nullptr),
      GHSRV_OK);
  r.Spin();
  r.Take();
  // 2,000 messages of 100 octets, masked with zeros.
  std::string one("\x81\xe4\x00\x00\x00\x00", 6);
  one += std::string(100, 'm');
  std::string many;
  for (int i = 0; i < 2000; i++) {
    many += one;
  }
  ASSERT_EQ(
      ghsrv_session_input(r.s, Rig::Bytes(many), many.size()), GHSRV_OK);
  for (int i = 0; i < 4; i++) {
    r.Spin();
  }
  size_t n = 0;
  (void)ghsrv_session_output(r.s, &n);
  EXPECT_LT(n, 4096u + 512) << "[check: early-ws-output-bound]";
  EXPECT_FALSE(ghsrv_session_wants_read(r.s));
}

}  // namespace

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
