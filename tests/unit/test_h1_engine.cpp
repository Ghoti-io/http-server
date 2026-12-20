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
 * The HTTP/1.1 engine in the server role, driven byte by byte: each test
 * feeds a request's bytes, plays the application's calls and reads what the
 * engine writes. Each rule's test names the RFC 9110 or RFC 9112 clause it
 * holds the engine to.
 */

#include <gtest/gtest.h>

#include <ghoti.io/http-server/http-server.h>

#include "../../src/engine/engine_internal.h"
#include "../../src/message/message_internal.h"

#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <map>
#include <string>
#include <utility>
#include <vector>

namespace {

// Above every timer's period (the longest default is 30 s), so a test that
// subtracts or restarts a period from a time it was given cannot reach zero
// and pass by accident.
constexpr uint64_t kStart = 1000000;
// Sun, 06 Nov 1994 08:49:37 GMT, the example of RFC 9110 section 5.6.7.
constexpr int64_t kWall = 784111777;
const char kDate[] = "Date: Sun, 06 Nov 1994 08:49:37 GMT\r\n";

struct Event {
  GHSRV_EngineEventType type = GHSRV_ENGINE_EVENT_NONE;
  uint64_t exchange = 0;
  std::string method;
  std::string scheme;
  std::string authority;
  std::string target;
  std::vector<std::pair<std::string, std::string>> fields;
  std::string data;
};

std::string Str(const char * p, size_t n) {
  return n == 0 ? std::string() : std::string(p, n);
}

Event Copy(const GHSRV_EngineEvent & ev) {
  Event e;
  e.type = ev.type;
  e.exchange = ev.exchange;
  if (ev.request != nullptr) {
    const GHSRV_RequestHead & h = *ev.request;
    e.method = Str(h.method, h.method_len);
    e.scheme = Str(h.scheme, h.scheme_len);
    e.authority = Str(h.authority, h.authority_len);
    e.target = Str(h.target, h.target_len);
    for (size_t i = 0; i < h.field_count; i++) {
      e.fields.emplace_back(Str(h.fields[i].name, h.fields[i].name_len),
          Str(h.fields[i].value, h.fields[i].value_len));
    }
  }
  if (ev.type == GHSRV_ENGINE_EVENT_BODY) {
    e.data = Str(reinterpret_cast<const char *>(ev.data), ev.len);
  }
  for (size_t i = 0; i < ev.field_count; i++) {
    e.fields.emplace_back(Str(ev.fields[i].name, ev.fields[i].name_len),
        Str(ev.fields[i].value, ev.fields[i].value_len));
  }
  return e;
}

// Counts allocations, and fails every one once told to.
struct Failing {
  GHSRV_Allocator allocator;
  bool fail = false;
  size_t live = 0;
  // When not negative, the request that number (counting from 0) is refused,
  // and only that one.
  long refuse_at = -1;
  long requests = 0;
  bool refused = false;

  bool Refuse() {
    if (fail) {
      return true;
    }
    if (requests++ == refuse_at) {
      refused = true;
      return true;
    }
    return false;
  }
};

void * FMalloc(void * ctx, size_t size) {
  auto * f = static_cast<Failing *>(ctx);
  if (f->Refuse()) {
    return nullptr;
  }
  f->live++;
  return std::malloc(size == 0 ? 1 : size);
}
void * FCalloc(void * ctx, size_t n, size_t size) {
  auto * f = static_cast<Failing *>(ctx);
  if (f->Refuse()) {
    return nullptr;
  }
  f->live++;
  return std::calloc(n == 0 ? 1 : n, size == 0 ? 1 : size);
}
void * FRealloc(void * ctx, void * p, size_t size) {
  auto * f = static_cast<Failing *>(ctx);
  if (f->Refuse()) {
    return nullptr;
  }
  if (p == nullptr) {
    f->live++;
  }
  return std::realloc(p, size == 0 ? 1 : size);
}
void FFree(void * ctx, void * p) {
  auto * f = static_cast<Failing *>(ctx);
  if (p != nullptr) {
    f->live--;
  }
  std::free(p);
}

// One connection: what the peer sent and the engine has not taken yet, and
// what the engine wrote that the test has not read yet.
class Conn {
 public:
  explicit Conn(const GHSRV_Limits * limits = nullptr,
      const GHSRV_Timeouts * timeouts = nullptr,
      const GHSRV_Allocator * allocator = nullptr, bool clock = true) {
    EXPECT_EQ(ghsrv_engine_create(GHSRV_ROLE_SERVER, GHSRV_ENGINE_HTTP1,
                  limits, timeouts, kStart, allocator, &e),
        GHSRV_OK);
    if (clock) {
      EXPECT_EQ(ghsrv_engine_set_wall_clock(e, kWall), GHSRV_OK);
    }
  }
  ~Conn() {
    ghsrv_engine_destroy(e);
  }
  Conn(const Conn &) = delete;
  Conn & operator=(const Conn &) = delete;

  // Offers the held bytes and these, reporting every event until none.
  std::vector<Event> Feed(const std::string & bytes = std::string()) {
    held += bytes;
    std::vector<Event> out;
    size_t off = 0;
    for (int guard = 0; guard < 100000; guard++) {
      size_t used = 0;
      GHSRV_EngineEvent ev;
      EXPECT_EQ(ghsrv_engine_feed(e, now, held.data() + off, held.size() - off,
                    &used, &ev),
          GHSRV_OK);
      EXPECT_LE(used, held.size() - off);
      off += used;
      if (ev.type == GHSRV_ENGINE_EVENT_NONE) {
        break;
      }
      out.push_back(Copy(ev));
    }
    held.erase(0, off);
    return out;
  }

  std::vector<Event> Finish() {
    std::vector<Event> out;
    for (int guard = 0; guard < 100; guard++) {
      GHSRV_EngineEvent ev;
      EXPECT_EQ(ghsrv_engine_finish(e, now, &ev), GHSRV_OK);
      if (ev.type == GHSRV_ENGINE_EVENT_NONE) {
        break;
      }
      out.push_back(Copy(ev));
    }
    return out;
  }

  std::vector<Event> Tick(uint64_t t) {
    now = t;
    std::vector<Event> out;
    for (int guard = 0; guard < 100; guard++) {
      GHSRV_EngineEvent ev;
      EXPECT_EQ(ghsrv_engine_tick(e, now, &ev), GHSRV_OK);
      if (ev.type == GHSRV_ENGINE_EVENT_NONE) {
        break;
      }
      out.push_back(Copy(ev));
    }
    return out;
  }

  // Everything waiting, read and taken.
  std::string Out() {
    size_t n = 0;
    const uint8_t * p = ghsrv_engine_output(e, &n);
    std::string s = n == 0 ? std::string()
                           : std::string(reinterpret_cast<const char *>(p), n);
    EXPECT_EQ(ghsrv_engine_output_consume(e, now, n), GHSRV_OK);
    return s;
  }

  GHSRV_Result Respond(uint64_t x, uint16_t status, int end,
      std::vector<std::pair<std::string, std::string>> fields = {},
      int declares = 0, uint64_t length = 0) {
    std::vector<GHSRV_Field> f;
    for (const auto & kv : fields) {
      f.push_back({kv.first.data(), kv.first.size(), kv.second.data(),
          kv.second.size()});
    }
    GHSRV_ResponseHead head;
    std::memset(&head, 0, sizeof head);
    head.status = status;
    head.fields = f.empty() ? nullptr : f.data();
    head.field_count = f.size();
    head.declares_length = declares;
    head.content_length = length;
    return ghsrv_engine_respond(e, now, x, &head, end);
  }

  GHSRV_Result Send(uint64_t x, const std::string & data, int end,
      size_t * accepted = nullptr) {
    size_t a = 0;
    GHSRV_Result r = ghsrv_engine_send_body(
        e, now, x, data.data(), data.size(), end, &a);
    if (accepted != nullptr) {
      *accepted = a;
    }
    return r;
  }

  GHSRV_EngineCloseState State() const {
    return ghsrv_engine_close_state(e);
  }

  GHSRV_Engine * e = nullptr;
  uint64_t now = kStart;
  std::string held;
};

bool Has(const std::string & hay, const std::string & needle) {
  return hay.find(needle) != std::string::npos;
}

int Count(const std::vector<Event> & evs, GHSRV_EngineEventType type) {
  int n = 0;
  for (const Event & e : evs) {
    n += e.type == type ? 1 : 0;
  }
  return n;
}

const Event * First(
    const std::vector<Event> & evs, GHSRV_EngineEventType type) {
  for (const Event & e : evs) {
    if (e.type == type) {
      return &e;
    }
  }
  return nullptr;
}

const char kGet[] = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";

// The defaults with both rate floors' grace past every test's end, so that
// a stall is seen alone: the floors (20 s by default) come before the stalls
// (30 s).
GHSRV_Timeouts StallsOnly() {
  GHSRV_Timeouts t;
  ghsrv_timeouts_default(&t);
  t.body_rate_grace_ms = 1000000;
  t.write_rate_grace_ms = 1000000;
  return t;
}

// A refusal's response says it closes, and the engine closes after it:
// the staged close (a peer that has closed its side is closed at once).
void ExpectClosing(Conn & c, const std::string & out) {
  EXPECT_TRUE(out.find("Connection: close\r\n") != std::string::npos);
  EXPECT_NE(c.State(), GHSRV_ENGINE_OPEN);
  EXPECT_NE(c.State(), GHSRV_ENGINE_ABORTED);
}

// The status line of the first response in a stream of output.
std::string StatusLine(const std::string & out) {
  size_t end = out.find("\r\n");
  return end == std::string::npos ? out : out.substr(0, end);
}

// ---- Reading requests -------------------------------------------------------

TEST(H1Read, ReportsTheHeadThenTheEnd) {
  Conn c;
  auto evs = c.Feed(kGet);
  ASSERT_EQ(evs.size(), 2u);
  EXPECT_EQ(evs[0].type, GHSRV_ENGINE_EVENT_HEAD);
  EXPECT_EQ(evs[0].exchange, 1u);
  EXPECT_EQ(evs[0].method, "GET");
  EXPECT_EQ(evs[0].target, "/");
  EXPECT_EQ(evs[1].type, GHSRV_ENGINE_EVENT_END);
  EXPECT_EQ(evs[1].exchange, 1u);
}

TEST(H1Read, ReportsContentAndTrailers) {
  Conn c;
  auto evs = c.Feed(
      "POST /u HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n"
      "3\r\nabc\r\n2\r\nde\r\n0\r\nX-Sum: 5\r\n\r\n");
  std::string body;
  for (const Event & e : evs) {
    if (e.type == GHSRV_ENGINE_EVENT_BODY) {
      body += e.data;
    }
  }
  EXPECT_EQ(body, "abcde");
  const Event * t = First(evs, GHSRV_ENGINE_EVENT_TRAILERS);
  ASSERT_NE(t, nullptr);
  ASSERT_EQ(t->fields.size(), 1u);
  EXPECT_EQ(t->fields[0].first, "X-Sum");
  EXPECT_EQ(evs.back().type, GHSRV_ENGINE_EVENT_END);
}

// RFC 9112 section 3.3: an origin-form target's scheme is the connection's.
TEST(H1Target, OriginFormTakesHostAndTheConnectionsScheme) {
  Conn c;
  auto evs = c.Feed("GET /p?q=1 HTTP/1.1\r\nHost: example.com:8080\r\n\r\n");
  ASSERT_FALSE(evs.empty());
  EXPECT_EQ(evs[0].scheme, "http");
  EXPECT_EQ(evs[0].authority, "example.com:8080");
  EXPECT_EQ(evs[0].target, "/p?q=1");
}

// RFC 9112 section 3.2.2: the authority of an absolute-form target, never
// Host's.
TEST(H1Target, AbsoluteFormTakesTheAuthorityFromTheTarget) {
  Conn c;
  auto evs = c.Feed(
      "GET http://origin.example:81/a/b?c HTTP/1.1\r\nHost: other.example\r\n"
      "\r\n");
  ASSERT_FALSE(evs.empty());
  EXPECT_EQ(evs[0].authority, "origin.example:81");
  EXPECT_EQ(evs[0].target, "/a/b?c");
  EXPECT_EQ(evs[0].scheme, "http");
}

// RFC 9112 section 3.2.4: an empty path is "/", or "*" for OPTIONS.
TEST(H1Target, AbsoluteFormWithAnEmptyPath) {
  {
    Conn c;
    auto evs = c.Feed("GET http://h HTTP/1.1\r\nHost: h\r\n\r\n");
    ASSERT_FALSE(evs.empty());
    EXPECT_EQ(evs[0].target, "/");
  }
  {
    Conn c;
    auto evs = c.Feed("GET http://h?x=1 HTTP/1.1\r\nHost: h\r\n\r\n");
    ASSERT_FALSE(evs.empty());
    EXPECT_EQ(evs[0].target, "/?x=1");
  }
  {
    Conn c;
    auto evs = c.Feed("OPTIONS http://h HTTP/1.1\r\nHost: h\r\n\r\n");
    ASSERT_FALSE(evs.empty());
    EXPECT_EQ(evs[0].target, "*");
  }
}

// RFC 9110 section 4.2.4: user information in an "http" URI is an error.
// RFC 9110 section 4.2: only "http" and "https" name an origin; the
// scheme reported is the target's, any case taken.
TEST(H1Target, AbsoluteFormTakesOnlyHttpSchemes) {
  {
    Conn c;
    auto evs = c.Feed("GET HTTPS://example.com/x HTTP/1.1\r\nHost: example.com\r\n\r\n");
    ASSERT_FALSE(evs.empty());
    EXPECT_EQ(evs[0].scheme, "https");
    EXPECT_EQ(evs[0].target, "/x");
  }
  for (const char * t : {"ftp://example.com/x", "httpx://example.com/x",
           "urn://example.com/x"}) {
    Conn c;
    auto evs = c.Feed(std::string("GET ") + t +
        " HTTP/1.1\r\nHost: example.com\r\n\r\n");
    EXPECT_EQ(First(evs, GHSRV_ENGINE_EVENT_HEAD), nullptr) << t;
    std::string out = c.Out();
    EXPECT_EQ(StatusLine(out), "HTTP/1.1 400 Bad Request") << t;
    EXPECT_TRUE(Has(out, "Connection: close\r\n")) << t;
  }
}

TEST(H1Target, UserInformationIsRefused) {
  Conn c;
  auto evs = c.Feed("GET http://u@h/ HTTP/1.1\r\nHost: h\r\n\r\n");
  EXPECT_EQ(First(evs, GHSRV_ENGINE_EVENT_HEAD), nullptr);
  std::string out = c.Out();
  EXPECT_EQ(StatusLine(out), "HTTP/1.1 400 Bad Request");
  ExpectClosing(c, out);
}

TEST(H1Target, ConnectReportsTheAuthorityOnly) {
  Conn c;
  auto evs = c.Feed("CONNECT h.example:443 HTTP/1.1\r\nHost: h.example\r\n\r\n");
  ASSERT_FALSE(evs.empty());
  EXPECT_EQ(evs[0].method, "CONNECT");
  EXPECT_EQ(evs[0].authority, "h.example:443");
  EXPECT_EQ(evs[0].target, "");
  EXPECT_EQ(evs[0].scheme, "");
}

// RFC 9112 section 3.2: more than one Host is 400, in HTTP/1.0 too.
TEST(H1Target, TwoHostFieldsAreRefused) {
  Conn c;
  c.Feed("GET / HTTP/1.0\r\nHost: a\r\nHost: b\r\n\r\n");
  std::string out = c.Out();
  EXPECT_EQ(StatusLine(out), "HTTP/1.1 400 Bad Request");
  ExpectClosing(c, out);
}

// ---- Persistence (RFC 9112 section 9.3) -------------------------------------

TEST(H1Persistence, KeepsAnHttp11ConnectionOpen) {
  Conn c;
  c.Feed(kGet);
  ASSERT_EQ(c.Respond(1, 200, 1), GHSRV_OK);
  std::string out = c.Out();
  EXPECT_FALSE(Has(out, "Connection: close"));
  EXPECT_EQ(c.State(), GHSRV_ENGINE_OPEN);
  auto evs = c.Feed(kGet);
  ASSERT_FALSE(evs.empty());
  EXPECT_EQ(evs[0].exchange, 2u);
}

// RFC 9112 appendix C.2.2: HTTP/1.0 keep-alive is not honored.
TEST(H1Persistence, ClosesAfterAnHttp10Request) {
  Conn c;
  c.Feed("GET / HTTP/1.0\r\nConnection: keep-alive\r\n\r\n");
  ASSERT_EQ(c.Respond(1, 200, 1), GHSRV_OK);
  std::string out = c.Out();
  EXPECT_TRUE(Has(out, "Connection: close\r\n"));
  EXPECT_EQ(c.State(), GHSRV_ENGINE_WRITE_DONE);
}

// RFC 9112 section 6.1: a request with both Content-Length and
// Transfer-Encoding may be an attempt at smuggling. The server may reject it,
// and must close after it either way; it is rejected, 400, and closed, and
// no handler sees it.
TEST(H1Persistence, ClosesAfterLengthAndCodingTogether) {
  Conn c;
  auto evs = c.Feed(
      "POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 3\r\n"
      "Transfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n");
  for (const Event & ev : evs) {
    EXPECT_NE(ev.type, GHSRV_ENGINE_EVENT_HEAD);
  }
  std::string out = c.Out();
  EXPECT_EQ(StatusLine(out), "HTTP/1.1 400 Bad Request");
  EXPECT_TRUE(Has(out, "Connection: close\r\n"));
  EXPECT_EQ(c.State(), GHSRV_ENGINE_WRITE_DONE);
}

// RFC 9112 section 9.6: after `close`, no further request is processed.
TEST(H1Persistence, NoRequestIsReadAfterConnectionClose) {
  Conn c;
  auto evs = c.Feed(std::string(
                        "GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n") +
      kGet);
  EXPECT_EQ(Count(evs, GHSRV_ENGINE_EVENT_HEAD), 1);
  ASSERT_EQ(c.Respond(1, 200, 1), GHSRV_OK);
  EXPECT_TRUE(Has(c.Out(), "Connection: close\r\n"));
  EXPECT_EQ(c.State(), GHSRV_ENGINE_WRITE_DONE);
  evs = c.Feed();
  EXPECT_EQ(Count(evs, GHSRV_ENGINE_EVENT_HEAD), 0);
  EXPECT_TRUE(c.held.empty());
}

// ---- Pipelining (RFC 9112 section 9.3.2) ------------------------------------

TEST(H1Pipelining, AnswersPipelinedRequestsInOrder) {
  Conn c;
  auto evs = c.Feed(std::string(kGet) +
      "GET /two HTTP/1.1\r\nHost: example.com\r\n\r\n");
  EXPECT_EQ(Count(evs, GHSRV_ENGINE_EVENT_HEAD), 1);
  EXPECT_EQ(ghsrv_engine_wants_read(c.e), 0);
  EXPECT_FALSE(c.held.empty());
  // The second request is not known before the first is answered.
  EXPECT_EQ(c.Respond(2, 200, 1), GHSRV_ERR_INVALID);
  ASSERT_EQ(c.Respond(1, 200, 1, {{"X-N", "1"}}), GHSRV_OK);
  EXPECT_EQ(ghsrv_engine_wants_read(c.e), 1);
  evs = c.Feed();
  ASSERT_FALSE(evs.empty());
  EXPECT_EQ(evs[0].exchange, 2u);
  EXPECT_EQ(evs[0].target, "/two");
  ASSERT_EQ(c.Respond(2, 200, 1, {{"X-N", "2"}}), GHSRV_OK);
  std::string out = c.Out();
  ASSERT_TRUE(Has(out, "X-N: 1"));
  ASSERT_TRUE(Has(out, "X-N: 2"));
  EXPECT_LT(out.find("X-N: 1"), out.find("X-N: 2"));
}

// ---- Backpressure -----------------------------------------------------------

TEST(H1Backpressure, StopsReadingAtTheUnreadBound) {
  GHSRV_Limits l;
  ghsrv_limits_default(&l);
  l.h1_max_unread_body_bytes = 4;
  Conn c(&l);
  auto evs = c.Feed(
      "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 10\r\n\r\n0123456789");
  std::string body;
  for (const Event & e : evs) {
    body += e.data;
  }
  EXPECT_EQ(body, "0123");
  EXPECT_EQ(ghsrv_engine_wants_read(c.e), 0);
  EXPECT_EQ(ghsrv_engine_consume(c.e, c.now, 1, 5), GHSRV_ERR_INVALID);
  ASSERT_EQ(ghsrv_engine_consume(c.e, c.now, 1, 4), GHSRV_OK);
  evs = c.Feed();
  body.clear();
  for (const Event & e : evs) {
    body += e.data;
  }
  EXPECT_EQ(body, "4567");
}

// ---- Expect (RFC 9110 section 10.1.1) ---------------------------------------

const char kExpect[] =
    "PUT /x HTTP/1.1\r\nHost: a\r\nExpect: 100-continue\r\nContent-Length: 3\r\n"
    "\r\n";

TEST(H1Continue, SendsHundredWhenTheContentIsWanted) {
  Conn c;
  c.Feed(kExpect);
  EXPECT_EQ(c.Out(), "");
  ASSERT_EQ(ghsrv_engine_consume(c.e, c.now, 1, 0), GHSRV_OK);
  EXPECT_EQ(c.Out(), "HTTP/1.1 100 Continue\r\n\r\n");
  // Once only.
  ASSERT_EQ(ghsrv_engine_consume(c.e, c.now, 1, 0), GHSRV_OK);
  EXPECT_EQ(c.Out(), "");
}

TEST(H1Continue, NoHundredOnceTheContentHasArrived) {
  Conn c;
  c.Feed(std::string(kExpect) + "abc");
  ASSERT_EQ(ghsrv_engine_consume(c.e, c.now, 1, 3), GHSRV_OK);
  EXPECT_EQ(c.Out(), "");
}

TEST(H1Continue, NoHundredToHttp10) {
  Conn c;
  c.Feed("PUT /x HTTP/1.0\r\nExpect: 100-continue\r\nContent-Length: 3\r\n\r\n");
  ASSERT_EQ(ghsrv_engine_consume(c.e, c.now, 1, 0), GHSRV_OK);
  EXPECT_EQ(c.Out(), "");
}

// A final response without a 100 leaves the connection's next bytes
// unknowable, so it closes.
TEST(H1Continue, ClosesAfterAFinalResponseWithoutHundred) {
  Conn c;
  c.Feed(kExpect);
  ASSERT_EQ(c.Respond(1, 413, 1), GHSRV_OK);
  EXPECT_TRUE(Has(c.Out(), "Connection: close\r\n"));
  EXPECT_EQ(c.State(), GHSRV_ENGINE_WRITE_DONE);
}

TEST(H1Continue, AnswersAnUnknownExpectationWith417) {
  Conn c;
  auto evs =
      c.Feed("GET / HTTP/1.1\r\nHost: a\r\nExpect: something-else\r\n\r\n");
  EXPECT_EQ(First(evs, GHSRV_ENGINE_EVENT_HEAD), nullptr);
  std::string out = c.Out();
  EXPECT_EQ(StatusLine(out), "HTTP/1.1 417 Expectation Failed");
  ExpectClosing(c, out);
}

// An expectation on a request with no content asks for nothing: no 100,
// and its response does not close, so a pipelined request after it is kept
// (RFC 9110 section 10.1.1). The application acts at the head, before the
// end of the request is read.
TEST(H1Continue, NoContentNeedsNoHundredAndNoClose) {
  for (const char * first :
      {"GET /a HTTP/1.1\r\nHost: a\r\nExpect: 100-continue\r\n\r\n",
          "POST /a HTTP/1.1\r\nHost: a\r\nExpect: 100-continue\r\n"
          "Content-Length: 0\r\n\r\n"}) {
    Conn c;
    const std::string in = std::string(first) + kGet;
    size_t used = 0;
    GHSRV_EngineEvent ev;
    ASSERT_EQ(ghsrv_engine_feed(c.e, c.now, in.data(), in.size(), &used, &ev),
        GHSRV_OK);
    ASSERT_EQ(ev.type, GHSRV_ENGINE_EVENT_HEAD) << first;
    c.held = in.substr(used);
    ASSERT_EQ(ghsrv_engine_consume(c.e, c.now, 1, 0), GHSRV_OK);
    EXPECT_EQ(c.Out(), "") << first;
    ASSERT_EQ(c.Respond(1, 200, 1), GHSRV_OK);
    std::string out = c.Out();
    EXPECT_FALSE(Has(out, "100 Continue")) << first;
    EXPECT_FALSE(Has(out, "Connection: close")) << first;
    EXPECT_EQ(c.State(), GHSRV_ENGINE_OPEN) << first;
    auto evs = c.Feed();
    ASSERT_EQ(Count(evs, GHSRV_ENGINE_EVENT_HEAD), 1) << first;
    EXPECT_EQ(First(evs, GHSRV_ENGINE_EVENT_HEAD)->exchange, 2u) << first;
  }
}

// A client that expects 100 may wait for it before sending: the body timers
// wait for the 100, then run from it.
TEST(H1Continue, TheBodyTimersWaitForTheHundred) {
  Conn c;
  c.Feed("PUT /x HTTP/1.1\r\nHost: a\r\nExpect: 100-continue\r\n"
         "Content-Length: 100000\r\n\r\n");
  EXPECT_TRUE(c.Tick(kStart + 60000).empty());
  EXPECT_EQ(c.State(), GHSRV_ENGINE_OPEN);
  ASSERT_EQ(ghsrv_engine_consume(c.e, c.now, 1, 0), GHSRV_OK);
  EXPECT_EQ(c.Out(), "HTTP/1.1 100 Continue\r\n\r\n");
  // The grace (10 s) and the first rate window (10 s) run from the 100.
  EXPECT_EQ(ghsrv_engine_next_deadline(c.e), kStart + 60000 + 20000);
  EXPECT_TRUE(c.Tick(kStart + 60000 + 19999).empty());
  auto evs = c.Tick(kStart + 60000 + 20000);
  EXPECT_EQ(Count(evs, GHSRV_ENGINE_EVENT_CANCELLED), 1);
  std::string out = c.Out();
  EXPECT_EQ(StatusLine(out), "HTTP/1.1 408 Request Timeout");
  EXPECT_TRUE(Has(out, "Connection: close\r\n"));
}

// A client that sends without waiting starts the body timers itself.
TEST(H1Continue, ContentWithoutWaitingStartsTheBodyTimers) {
  const GHSRV_Timeouts t = StallsOnly();
  Conn c(nullptr, &t);
  c.Feed("PUT /x HTTP/1.1\r\nHost: a\r\nExpect: 100-continue\r\n"
         "Content-Length: 100000\r\n\r\n");
  c.now = kStart + 5000;
  c.Feed("abc");
  EXPECT_EQ(ghsrv_engine_next_deadline(c.e), kStart + 5000 + 30000);
}

// ---- A response before the content is read (RFC 9112 section 9.3) -----------

TEST(H1Drain, DiscardsAnUnreadBodyWithinTheBoundAndKeepsTheConnection) {
  Conn c;
  auto evs =
      c.Feed("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 10\r\n\r\nabc");
  ASSERT_EQ(c.Respond(1, 200, 1), GHSRV_OK);
  EXPECT_FALSE(Has(c.Out(), "Connection: close"));
  EXPECT_EQ(c.State(), GHSRV_ENGINE_OPEN);
  // The rest of the content is read and discarded, and the next request
  // read after it.
  evs = c.Feed(std::string("defghij") + kGet);
  ASSERT_EQ(Count(evs, GHSRV_ENGINE_EVENT_HEAD), 1);
  EXPECT_EQ(Count(evs, GHSRV_ENGINE_EVENT_BODY), 0);
  EXPECT_EQ(First(evs, GHSRV_ENGINE_EVENT_HEAD)->exchange, 2u);
  EXPECT_EQ(First(evs, GHSRV_ENGINE_EVENT_HEAD)->method, "GET");
}

// The content cap bounds a chunk, both ways: within a content cap larger
// than the codec's own 16 MiB default a larger chunk is read, and a chunk
// past the cap is the content's limit, 413 (RFC 9110 section 15.5.14).
TEST(H1Limits, AChunkIsBoundedByTheContentCapOnly) {
  GHSRV_Limits l;
  ghsrv_limits_default(&l);
  l.body_max_bytes = size_t{64} << 20;
  {
    Conn c(&l);
    // 0x1100000 is 17 MiB.
    auto evs = c.Feed("POST / HTTP/1.1\r\nHost: a\r\n"
                      "Transfer-Encoding: chunked\r\n\r\n1100000\r\nabc");
    EXPECT_EQ(Count(evs, GHSRV_ENGINE_EVENT_HEAD), 1);
    ASSERT_EQ(Count(evs, GHSRV_ENGINE_EVENT_BODY), 1);
    EXPECT_EQ(First(evs, GHSRV_ENGINE_EVENT_BODY)->data, "abc");
    EXPECT_EQ(c.Out(), "");
    EXPECT_EQ(c.State(), GHSRV_ENGINE_OPEN);
  }
  {
    Conn c(&l);
    // 0x4000001 is one byte past 64 MiB.
    c.Feed("POST / HTTP/1.1\r\nHost: a\r\n"
           "Transfer-Encoding: chunked\r\n\r\n4000001\r\nabc");
    std::string out = c.Out();
    EXPECT_EQ(StatusLine(out), "HTTP/1.1 413 Content Too Large");
    EXPECT_TRUE(Has(out, "Connection: close\r\n"));
  }
}

// The bound is inclusive: exactly 64 KiB left unread is drained and the
// connection kept; one byte more closes.
TEST(H1Drain, ExactlyTheBoundIsDrained) {
  for (uint64_t rest : {uint64_t{65536}, uint64_t{65537}}) {
    Conn c;
    c.Feed("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: " +
        std::to_string(rest + 3) + "\r\n\r\nabc");
    ASSERT_EQ(c.Respond(1, 200, 1), GHSRV_OK);
    bool closes = Has(c.Out(), "Connection: close\r\n");
    EXPECT_EQ(closes, rest > 65536) << rest;
    EXPECT_EQ(c.State(),
        rest > 65536 ? GHSRV_ENGINE_WRITE_DONE : GHSRV_ENGINE_OPEN)
        << rest;
  }
}

TEST(H1Drain, ClosesWhenTheUnreadBodyIsOverTheBound) {
  Conn c;
  c.Feed("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 70000\r\n\r\nabc");
  ASSERT_EQ(c.Respond(1, 200, 1), GHSRV_OK);
  EXPECT_TRUE(Has(c.Out(), "Connection: close\r\n"));
  EXPECT_EQ(c.State(), GHSRV_ENGINE_WRITE_DONE);
}

TEST(H1Drain, ClosesWhenAChunkedBodyIsUnread) {
  Conn c;
  c.Feed("POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n");
  ASSERT_EQ(c.Respond(1, 200, 1), GHSRV_OK);
  EXPECT_TRUE(Has(c.Out(), "Connection: close\r\n"));
}

// ---- Refusals: a status, then close -----------------------------------------

struct Refusal {
  const char * name;
  std::string bytes;
  const char * status_line;
};

std::string Repeat(char ch, size_t n) {
  return std::string(n, ch);
}

std::string ManyFields(size_t n) {
  std::string s = "GET / HTTP/1.1\r\nHost: a\r\n";
  for (size_t i = 0; i < n; i++) {
    s += "X-F" + std::to_string(i) + ": v\r\n";
  }
  return s + "\r\n";
}

// RFC 9112 sections 2.3, 3, 3.2, 6.1, 6.3 and 7.1.1; RFC 9110 sections 5.4
// and 15.5.14.
TEST(H1Refusal, EachRefusalHasItsStatusDateAndClose) {
  const std::vector<Refusal> cases = {
      {"malformed", "GET / HTTP/1.1\r\nHost a\r\n\r\n", "HTTP/1.1 400 Bad Request"},
      {"no host", "GET / HTTP/1.1\r\n\r\n", "HTTP/1.1 400 Bad Request"},
      {"version", "GET / HTTP/1.2\r\nHost: a\r\n\r\n",
          "HTTP/1.1 505 HTTP Version Not Supported"},
      {"transfer coding",
          "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip, chunked\r\n\r\n",
          "HTTP/1.1 501 Not Implemented"},
      {"target", "GET /" + Repeat('a', 9000) + " HTTP/1.1\r\nHost: a\r\n\r\n",
          "HTTP/1.1 414 URI Too Long"},
      {"method", Repeat('M', 9000) + " / HTTP/1.1\r\nHost: a\r\n\r\n",
          "HTTP/1.1 501 Not Implemented"},
      {"fields", ManyFields(120), "HTTP/1.1 431 Request Header Fields Too Large"},
      {"body",
          "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 999999999\r\n\r\n",
          "HTTP/1.1 413 Content Too Large"},
      {"chunk line",
          "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n"
          "1;" + Repeat('e', 9000) + "\r\n",
          "HTTP/1.1 400 Bad Request"},
      // A chunk size of 9,000 digits whose value is small (leading zeros)
      // is a chunk line too long, not content too large.
      {"chunk size digits",
          "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n" +
              Repeat('0', 8999) + "1\r\n",
          "HTTP/1.1 400 Bad Request"},
      // 9,000 digits whose value passes the content cap: the size is known
      // to be too large as soon as it does, before the line is too long.
      {"chunk size value",
          "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n" +
              Repeat('1', 9000) + "\r\n",
          "HTTP/1.1 413 Content Too Large"},
      // A chunk whose size, read whole, is over the content cap.
      {"chunk too large",
          "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n"
          "FFFFFFFFFF\r\n",
          "HTTP/1.1 413 Content Too Large"},
      {"trailers",
          "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n"
          "0\r\nX-T: " + Repeat('t', 9000) + "\r\n\r\n",
          "HTTP/1.1 431 Request Header Fields Too Large"},
  };
  for (const Refusal & r : cases) {
    Conn c;
    auto evs = c.Feed(r.bytes);
    std::string out = c.Out();
    EXPECT_EQ(StatusLine(out), r.status_line) << r.name;
    EXPECT_TRUE(Has(out, kDate)) << r.name;
    EXPECT_TRUE(Has(out, "Connection: close\r\n")) << r.name;
    EXPECT_TRUE(Has(out, "Content-Length: 0\r\n")) << r.name;
    EXPECT_EQ(c.State(), GHSRV_ENGINE_WRITE_DONE) << r.name;
  }
}

// RFC 9112 section 3: a line too long is the target's when the target
// alone leaves no room for the shortest line around it ("GET", two spaces,
// "HTTP/1.1": 13 bytes of the 8192); then 414, otherwise 400.
TEST(H1Refusal, ALineTooLongForItsTargetIs414) {
  // Exactly the limit: accepted.
  {
    Conn c;
    auto evs = c.Feed("GET /" + Repeat('a', 8178) + " HTTP/1.1\r\nHost: a\r\n\r\n");
    EXPECT_EQ(Count(evs, GHSRV_ENGINE_EVENT_HEAD), 1);
  }
  // A target one byte too long for any line: 414, at each length up to the
  // one where the codec itself stops in the target.
  for (size_t t = 8180; t <= 8190; t++) {
    Conn c;
    c.Feed("GET /" + Repeat('a', t - 1) + " HTTP/1.1\r\nHost: a\r\n\r\n");
    EXPECT_EQ(StatusLine(c.Out()), "HTTP/1.1 414 URI Too Long") << t;
  }
  // A target that would fit after "GET" but not after this method: the line
  // is malformed, 400.
  {
    Conn c;
    c.Feed("OPTIONS /" + Repeat('a', 8175) + " HTTP/1.1\r\nHost: a\r\n\r\n");
    EXPECT_EQ(StatusLine(c.Out()), "HTTP/1.1 400 Bad Request");
  }
}

// The handler sees nothing of a request refused at its head.
TEST(H1Refusal, NoHandlerRunsForARefusedHead) {
  Conn c;
  auto evs = c.Feed("GET / HTTP/1.2\r\nHost: a\r\n\r\n");
  EXPECT_EQ(First(evs, GHSRV_ENGINE_EVENT_HEAD), nullptr);
}

// RFC 9112 section 11.2: a refused stream is never resynchronized.
TEST(H1Refusal, RefusedBytesAreNeverParsedAgain) {
  Conn c;
  c.Feed("GET / HTTP/1.1\r\nHost a\r\n\r\n");
  c.Out();
  auto evs = c.Feed(kGet);
  EXPECT_EQ(Count(evs, GHSRV_ENGINE_EVENT_HEAD), 0);
  EXPECT_EQ(c.Out(), "");
}

// When memory runs out the request is answered 503, from room the engine
// kept for it.
TEST(H1Refusal, OutOfMemoryIs503) {
  Failing f;
  f.allocator = {&f, FMalloc, FCalloc, FRealloc, FFree};
  {
    Conn c(nullptr, nullptr, &f.allocator);
    f.fail = true;
    c.Feed(ManyFields(20));
    std::string out = c.Out();
    EXPECT_EQ(StatusLine(out), "HTTP/1.1 503 Service Unavailable");
    ExpectClosing(c, out);
    f.fail = false;
  }
  EXPECT_EQ(f.live, 0u);
}

// Each allocation an engine asks for over a connection's life (creation,
// pipelined requests, chunked content with trailers, responses of both
// framings), refused in turn: whatever the engine does about it, it never
// reports an internal error, and destroying it frees everything it held.
TEST(H1Refusal, EachAllocationRefusedLeaksNothing) {
  const std::string input =
      "POST /a HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n"
      "X-Many: 1\r\nX-Many: 2\r\nX-Many: 3\r\n\r\n"
      "5\r\nhello\r\n0\r\nX-Sum: 5\r\n\r\n"
      "GET http://example.com/b?c HTTP/1.1\r\nHost: example.com\r\n\r\n";
  const GHSRV_Field trailer = {"X-Done", 6, "1", 1};
  bool completed = false;
  for (long n = 0; n < 200 && !completed; n++) {
    Failing f;
    f.allocator = {&f, FMalloc, FCalloc, FRealloc, FFree};
    f.refuse_at = n;
    GHSRV_Engine * e = nullptr;
    if (ghsrv_engine_create(GHSRV_ROLE_SERVER, GHSRV_ENGINE_HTTP1, nullptr,
            nullptr, kStart, &f.allocator, &e) == GHSRV_OK) {
      (void)ghsrv_engine_set_wall_clock(e, kWall);
      size_t at = 0;
      for (int round = 0; round < 40; round++) {
        size_t used = 0;
        GHSRV_EngineEvent ev{};
        if (ghsrv_engine_feed(e, kStart, input.data() + at, input.size() - at,
                &used, &ev) != GHSRV_OK) {
          break;
        }
        at += used;
        if (ev.type == GHSRV_ENGINE_EVENT_BODY) {
          (void)ghsrv_engine_consume(e, kStart, ev.exchange, ev.len);
        } else if (ev.type == GHSRV_ENGINE_EVENT_END) {
          GHSRV_ResponseHead head{};
          head.status = 200;
          size_t took = 0;
          if (ev.exchange == 1) {
            (void)ghsrv_engine_respond(e, kStart, 1, &head, 0);
            (void)ghsrv_engine_send_body(e, kStart, 1, "abc", 3, 0, &took);
            (void)ghsrv_engine_send_trailers(e, kStart, 1, &trailer, 1);
          } else {
            head.declares_length = 1;
            head.content_length = 2;
            (void)ghsrv_engine_respond(e, kStart, ev.exchange, &head, 0);
            (void)ghsrv_engine_send_body(
                e, kStart, ev.exchange, "ok", 2, 1, &took);
          }
        } else if (ev.type == GHSRV_ENGINE_EVENT_CANCELLED) {
          (void)ghsrv_engine_abort(e, kStart, ev.exchange);
        } else if (ev.type == GHSRV_ENGINE_EVENT_NONE ||
            ev.type == GHSRV_ENGINE_EVENT_CLOSE) {
          size_t out = 0;
          (void)ghsrv_engine_output(e, &out);
          (void)ghsrv_engine_output_consume(e, kStart, out);
          if (ev.type == GHSRV_ENGINE_EVENT_CLOSE || used == 0) {
            if (at == input.size() || ev.type == GHSRV_ENGINE_EVENT_CLOSE) {
              break;
            }
          }
        }
      }
      EXPECT_EQ(ghsrv_engine_internal_errors(e), 0u) << "refusing " << n;
      ghsrv_engine_destroy(e);
    }
    EXPECT_EQ(f.live, 0u) << "refusing allocation " << n;
    completed = !f.refused;
  }
  // The sweep reached a run in which nothing was refused, so every
  // allocation the scenario makes was refused once.
  EXPECT_TRUE(completed);
}

// The HTTP/2 preface is not a request: closed without a response.
TEST(H1Refusal, TheHttp2PrefaceIsClosedSilently) {
  Conn c;
  auto evs = c.Feed("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
  EXPECT_EQ(c.Out(), "");
  EXPECT_EQ(c.State(), GHSRV_ENGINE_CLOSED);
  EXPECT_EQ(Count(evs, GHSRV_ENGINE_EVENT_CLOSE), 1);
}

// Ordinary use counts no internal error; the same exchange with an error of
// the library's own planted counts one, so the zero is a count that could
// have been otherwise.
TEST(H1Refusal, NoInternalErrorInOrdinaryUse) {
  for (bool planted : {false, true}) {
    Conn c;
    c.Feed(kGet);
    if (planted) {
      ghsrv_h1_test_fault(c.e, GHSRV_H1_FAULT_RULES);
    }
    EXPECT_EQ(c.Respond(1, 200, 1), planted ? GHSRV_ERR_INVALID : GHSRV_OK);
    EXPECT_EQ(ghsrv_engine_internal_errors(c.e), planted ? 1u : 0u);
  }
}

// An error of the library's own while reading (the codec called wrong) is
// counted, answered 500 and closed.
TEST(H1Internal, AnErrorWhileReadingIs500AndClose) {
  Conn c;
  ghsrv_h1_test_fault(c.e, GHSRV_H1_FAULT_CODEC);
  c.Feed(kGet);
  std::string out = c.Out();
  EXPECT_EQ(StatusLine(out), "HTTP/1.1 500 Internal Server Error");
  EXPECT_TRUE(Has(out, "Connection: close\r\n"));
  EXPECT_EQ(c.State(), GHSRV_ENGINE_WRITE_DONE);
  EXPECT_EQ(ghsrv_engine_internal_errors(c.e), 1u);
}

// One in an application's call before the response head: counted, the
// exchange cancelled, 500 and close; the call is refused.
TEST(H1Internal, AnErrorInACallBeforeTheHeadIs500AndClose) {
  Conn c;
  c.Feed(kGet);
  ghsrv_h1_test_fault(c.e, GHSRV_H1_FAULT_RULES);
  EXPECT_EQ(c.Respond(1, 200, 1), GHSRV_ERR_INVALID);
  auto evs = c.Tick(c.now);
  EXPECT_EQ(Count(evs, GHSRV_ENGINE_EVENT_CANCELLED), 1);
  std::string out = c.Out();
  EXPECT_EQ(StatusLine(out), "HTTP/1.1 500 Internal Server Error");
  EXPECT_TRUE(Has(out, "Connection: close\r\n"));
  EXPECT_EQ(c.State(), GHSRV_ENGINE_WRITE_DONE);
  EXPECT_EQ(ghsrv_engine_internal_errors(c.e), 1u);
}

// After the head, the response is cut off: no last chunk, closed.
TEST(H1Internal, AnErrorAfterTheHeadCutsTheResponseOff) {
  Conn c;
  c.Feed(kGet);
  ASSERT_EQ(c.Respond(1, 200, 0), GHSRV_OK);
  c.Out();
  ghsrv_h1_test_fault(c.e, GHSRV_H1_FAULT_RULES);
  EXPECT_EQ(c.Send(1, "abc", 1), GHSRV_ERR_INVALID);
  auto evs = c.Tick(c.now);
  EXPECT_EQ(Count(evs, GHSRV_ENGINE_EVENT_CANCELLED), 1);
  EXPECT_EQ(Count(evs, GHSRV_ENGINE_EVENT_CLOSE), 1);
  std::string out = c.Out();
  EXPECT_FALSE(Has(out, "0\r\n\r\n"));
  EXPECT_FALSE(Has(out, "HTTP/1.1"));
  EXPECT_EQ(c.State(), GHSRV_ENGINE_CLOSED);
  EXPECT_EQ(ghsrv_engine_internal_errors(c.e), 1u);
}

// A refusal whose rule cannot be had is the library's error: 500, close.
TEST(H1Internal, ARefusalWithoutItsRuleIs500AndClose) {
  Conn c;
  ghsrv_h1_test_fault(c.e, GHSRV_H1_FAULT_RULES);
  c.Feed("GET / HTTP/1.1\r\nHost a\r\n\r\n");
  std::string out = c.Out();
  EXPECT_EQ(StatusLine(out), "HTTP/1.1 500 Internal Server Error");
  EXPECT_TRUE(Has(out, "Connection: close\r\n"));
  EXPECT_EQ(c.State(), GHSRV_ENGINE_WRITE_DONE);
  EXPECT_GE(ghsrv_engine_internal_errors(c.e), 1u);
}

// The room kept for the engine's own responses is kept above a full output:
// with the output one octet short of its bound (65,536 bytes; a whole
// response the peer has not read, and at the bound itself no request is
// begun) and no memory at all, the next request's want of memory is still
// answered 503, and the connection closed.
TEST(H1Refusal, The503IsWrittenWhenTheOutputIsFull) {
  const size_t bound = 65536;
  // The head's own length, with a five-digit Content-Length.
  size_t head_len = 0;
  {
    Conn probe;
    probe.Feed(kGet);
    ASSERT_EQ(probe.Respond(1, 200, 0, {}, 1, 65000), GHSRV_OK);
    head_len = probe.Out().size();
  }
  const size_t n = bound - head_len - 1;
  Failing f;
  f.allocator = {&f, FMalloc, FCalloc, FRealloc, FFree};
  {
    Conn c(nullptr, nullptr, &f.allocator);
    c.Feed(kGet);
    ASSERT_EQ(c.Respond(1, 200, 0, {}, 1, n), GHSRV_OK);
    size_t took = 0;
    ASSERT_EQ(c.Send(1, std::string(n, 'x'), 1, &took), GHSRV_OK);
    ASSERT_EQ(took, n);
    size_t waiting = 0;
    ghsrv_engine_output(c.e, &waiting);
    ASSERT_EQ(waiting, bound - 1);
    f.fail = true;
    c.Feed(ManyFields(60));
    std::string out = c.Out();
    f.fail = false;
    EXPECT_EQ(out.size() > bound ? StatusLine(out.substr(bound - 1)) : "",
        "HTTP/1.1 503 Service Unavailable");
    EXPECT_TRUE(Has(out, "Connection: close\r\n"));
    EXPECT_EQ(c.State(), GHSRV_ENGINE_WRITE_DONE);
  }
  EXPECT_EQ(f.live, 0u);
}

// RFC 9112 section 8: a request cut short is an error, then close.
TEST(H1Refusal, AnIncompleteRequestAtTheEndIs400) {
  Conn c;
  c.Feed("GET / HTTP/1.1\r\nHo");
  c.Finish();
  EXPECT_EQ(StatusLine(c.Out()), "HTTP/1.1 400 Bad Request");
  EXPECT_EQ(c.State(), GHSRV_ENGINE_CLOSED);
}

TEST(H1Refusal, TheEndBetweenRequestsCloses) {
  Conn c;
  auto evs = c.Finish();
  EXPECT_EQ(Count(evs, GHSRV_ENGINE_EVENT_CLOSE), 1);
  EXPECT_EQ(c.State(), GHSRV_ENGINE_CLOSED);
}

TEST(H1Refusal, AResponseStillGoesToAPeerThatClosedItsSide) {
  Conn c;
  c.Feed(kGet);
  EXPECT_TRUE(c.Finish().empty());
  ASSERT_EQ(c.Respond(1, 200, 1), GHSRV_OK);
  EXPECT_EQ(StatusLine(c.Out()), "HTTP/1.1 200 OK");
  EXPECT_EQ(c.State(), GHSRV_ENGINE_CLOSED);
}

// ---- Mid-body failures ------------------------------------------------------

TEST(H1MidBody, ACutChunkedResponseHasNoLastChunk) {
  Conn c;
  c.Feed(kGet);
  ASSERT_EQ(c.Respond(1, 200, 0), GHSRV_OK);
  ASSERT_EQ(c.Send(1, "abc", 0), GHSRV_OK);
  ASSERT_EQ(ghsrv_engine_abort(c.e, c.now, 1), GHSRV_OK);
  std::string out = c.Out();
  EXPECT_TRUE(Has(out, "Transfer-Encoding: chunked\r\n"));
  EXPECT_TRUE(Has(out, "3\r\nabc\r\n"));
  EXPECT_FALSE(Has(out, "0\r\n\r\n"));
  EXPECT_EQ(c.State(), GHSRV_ENGINE_CLOSED);
}

TEST(H1MidBody, AShortDeclaredBodyIsCutOff) {
  Conn c;
  c.Feed(kGet);
  ASSERT_EQ(c.Respond(1, 200, 0, {}, 1, 10), GHSRV_OK);
  EXPECT_EQ(c.Send(1, "abc", 1), GHSRV_ERR_INVALID);
  std::string out = c.Out();
  EXPECT_TRUE(Has(out, "Content-Length: 10\r\n"));
  EXPECT_EQ(c.State(), GHSRV_ENGINE_CLOSED);
  // The exchange is over.
  EXPECT_EQ(c.Send(1, "defghij", 1), GHSRV_ERR_INVALID);
}

TEST(H1MidBody, ADeclaredLengthCannotEndAtTheHead) {
  Conn c;
  c.Feed(kGet);
  EXPECT_EQ(c.Respond(1, 200, 1, {}, 1, 10), GHSRV_ERR_INVALID);
  EXPECT_EQ(c.Out(), "");
}

// A failure after the head cuts the response off as an abort does: no last
// chunk, so the peer cannot take the content as complete.
TEST(H1MidBody, AFailedChunkedResponseHasNoLastChunk) {
  Conn c;
  c.Feed(kGet);
  ASSERT_EQ(c.Respond(1, 200, 0), GHSRV_OK);
  ASSERT_EQ(c.Send(1, "abc", 0), GHSRV_OK);
  ASSERT_EQ(ghsrv_engine_fail(c.e, c.now, 1), GHSRV_OK);
  std::string out = c.Out();
  EXPECT_TRUE(Has(out, "3\r\nabc\r\n"));
  EXPECT_FALSE(Has(out, "0\r\n\r\n"));
  EXPECT_EQ(c.State(), GHSRV_ENGINE_CLOSED);
}

// A timeout after a close-delimited response began resets the connection:
// an orderly close would end that content as if it were complete.
TEST(H1MidBody, ATimeoutInACloseDelimitedResponseResets) {
  const GHSRV_Timeouts t = StallsOnly();
  Conn c(nullptr, &t);
  c.Feed("POST / HTTP/1.0\r\nContent-Length: 10\r\n\r\nab");
  ASSERT_EQ(c.Respond(1, 200, 0), GHSRV_OK);
  ASSERT_EQ(c.Send(1, "x", 0), GHSRV_OK);
  c.Out();
  auto evs = c.Tick(c.now + 30000);
  EXPECT_EQ(Count(evs, GHSRV_ENGINE_EVENT_CANCELLED), 1);
  EXPECT_EQ(c.State(), GHSRV_ENGINE_ABORTED);
  EXPECT_EQ(c.Out(), "");
}

TEST(H1MidBody, ACloseDelimitedResponseIsReset) {
  Conn c;
  c.Feed("GET / HTTP/1.0\r\n\r\n");
  ASSERT_EQ(c.Respond(1, 200, 0), GHSRV_OK);
  ASSERT_EQ(c.Send(1, "abc", 0), GHSRV_OK);
  ASSERT_EQ(ghsrv_engine_abort(c.e, c.now, 1), GHSRV_OK);
  EXPECT_EQ(c.State(), GHSRV_ENGINE_ABORTED);
  EXPECT_EQ(c.Out(), "");
}

TEST(H1MidBody, ARefusalMidBodyCancelsAndClosesWithoutAStatus) {
  Conn c;
  c.Feed("POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n");
  ASSERT_EQ(c.Respond(1, 200, 0), GHSRV_OK);
  std::string head = c.Out();
  auto evs = c.Feed("zz\r\n");
  EXPECT_EQ(Count(evs, GHSRV_ENGINE_EVENT_CANCELLED), 1);
  EXPECT_EQ(Count(evs, GHSRV_ENGINE_EVENT_CLOSE), 1);
  EXPECT_EQ(c.Out(), "");
  EXPECT_EQ(c.State(), GHSRV_ENGINE_CLOSED);
  EXPECT_EQ(c.Send(1, "x", 1), GHSRV_ERR_CANCELLED);
  EXPECT_EQ(ghsrv_engine_abort(c.e, c.now, 1), GHSRV_ERR_CANCELLED);
  EXPECT_EQ(c.Send(1, "x", 1), GHSRV_ERR_INVALID);
}

TEST(H1MidBody, ARefusalBeforeTheResponseCancelsAndAnswers) {
  Conn c;
  c.Feed("POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n");
  auto evs = c.Feed("zz\r\n");
  EXPECT_EQ(Count(evs, GHSRV_ENGINE_EVENT_CANCELLED), 1);
  std::string out = c.Out();
  EXPECT_EQ(StatusLine(out), "HTTP/1.1 400 Bad Request");
  ExpectClosing(c, out);
  EXPECT_EQ(c.Respond(1, 200, 1), GHSRV_ERR_CANCELLED);
}

// ---- Framing (RFC 9110 sections 6.6.1, 8.6 and 9.3.2; RFC 9112 section 6.1) -

TEST(H1Framing, NoContentToHead) {
  Conn c;
  c.Feed("HEAD / HTTP/1.1\r\nHost: a\r\n\r\n");
  ASSERT_EQ(c.Respond(1, 200, 0, {}, 1, 5), GHSRV_OK);
  size_t accepted = 0;
  ASSERT_EQ(c.Send(1, "hello", 1, &accepted), GHSRV_OK);
  EXPECT_EQ(accepted, 5u);
  std::string out = c.Out();
  EXPECT_TRUE(Has(out, "Content-Length: 5\r\n"));
  EXPECT_FALSE(Has(out, "hello"));
  EXPECT_EQ(c.State(), GHSRV_ENGINE_OPEN);
}

TEST(H1Framing, NoLengthOrCodingOn204) {
  Conn c;
  c.Feed(kGet);
  EXPECT_EQ(c.Respond(1, 204, 1, {}, 1, 0), GHSRV_ERR_INVALID);
  ASSERT_EQ(c.Respond(1, 204, 1), GHSRV_OK);
  std::string out = c.Out();
  EXPECT_FALSE(Has(out, "Content-Length"));
  EXPECT_FALSE(Has(out, "Transfer-Encoding"));
}

// RFC 9110 section 15.3.6: no content in a 205, framed as empty.
TEST(H1Framing, NoContentIn205) {
  {
    Conn c;
    c.Feed(kGet);
    EXPECT_EQ(c.Respond(1, 205, 0, {}, 1, 3), GHSRV_ERR_INVALID);
    ASSERT_EQ(c.Respond(1, 205, 0), GHSRV_OK);
    EXPECT_EQ(c.Send(1, "abc", 0), GHSRV_ERR_INVALID);
    ASSERT_EQ(c.Send(1, "", 1), GHSRV_OK);
    std::string out = c.Out();
    EXPECT_EQ(StatusLine(out), "HTTP/1.1 205 Reset Content");
    EXPECT_TRUE(Has(out, "\r\n\r\n0\r\n\r\n"));
  }
  {
    Conn c;
    c.Feed(kGet);
    ASSERT_EQ(c.Respond(1, 205, 1), GHSRV_OK);
    EXPECT_TRUE(Has(c.Out(), "Content-Length: 0\r\n"));
    EXPECT_EQ(c.State(), GHSRV_ENGINE_OPEN);
  }
}

TEST(H1Framing, NoContentOn304OrInA1xx) {
  Conn c;
  c.Feed(kGet);
  ASSERT_EQ(c.Respond(1, 103, 0, {{"Link", "</s>; rel=preload"}}), GHSRV_OK);
  ASSERT_EQ(c.Respond(1, 304, 0), GHSRV_OK);
  EXPECT_EQ(c.Send(1, "x", 1), GHSRV_ERR_INVALID);
  std::string out = c.Out();
  EXPECT_EQ(StatusLine(out), "HTTP/1.1 103 Early Hints");
  EXPECT_FALSE(Has(out, "Transfer-Encoding"));
}

TEST(H1Framing, ChunkedToHttp11WithoutALength) {
  Conn c;
  c.Feed(kGet);
  ASSERT_EQ(c.Respond(1, 200, 0), GHSRV_OK);
  ASSERT_EQ(c.Send(1, "hello", 1), GHSRV_OK);
  std::string out = c.Out();
  EXPECT_TRUE(Has(out, "Transfer-Encoding: chunked\r\n"));
  EXPECT_TRUE(Has(out, "\r\n\r\n5\r\nhello\r\n0\r\n\r\n"));
}

TEST(H1Framing, NoTransferEncodingToHttp10) {
  Conn c;
  c.Feed("GET / HTTP/1.0\r\n\r\n");
  ASSERT_EQ(c.Respond(1, 200, 0), GHSRV_OK);
  ASSERT_EQ(c.Send(1, "hello", 1), GHSRV_OK);
  std::string out = c.Out();
  EXPECT_FALSE(Has(out, "Transfer-Encoding"));
  EXPECT_TRUE(Has(out, "Connection: close\r\n"));
  EXPECT_TRUE(Has(out, "\r\n\r\nhello"));
  EXPECT_EQ(c.State(), GHSRV_ENGINE_WRITE_DONE);
}

TEST(H1Framing, AnEmptyResponseDeclaresZero) {
  Conn c;
  c.Feed(kGet);
  ASSERT_EQ(c.Respond(1, 404, 1), GHSRV_OK);
  EXPECT_TRUE(Has(c.Out(), "Content-Length: 0\r\n"));
}

TEST(H1Framing, TheFramingFieldsAreTheEngines) {
  Conn c;
  c.Feed(kGet);
  EXPECT_EQ(c.Respond(1, 200, 1, {{"Content-Length", "1"}}), GHSRV_ERR_INVALID);
  EXPECT_EQ(c.Respond(1, 200, 1, {{"Transfer-Encoding", "chunked"}}),
      GHSRV_ERR_INVALID);
  EXPECT_EQ(c.Respond(1, 200, 1, {{"Date", "x"}}), GHSRV_ERR_INVALID);
  EXPECT_EQ(c.Out(), "");
}

TEST(H1Framing, ContentPastTheDeclaredLengthIsRefusedAndChangesNothing) {
  Conn c;
  c.Feed(kGet);
  ASSERT_EQ(c.Respond(1, 200, 0, {}, 1, 3), GHSRV_OK);
  c.Out();
  EXPECT_EQ(c.Send(1, "abcd", 1), GHSRV_ERR_INVALID);
  EXPECT_EQ(c.Out(), "");
  ASSERT_EQ(c.Send(1, "abc", 1), GHSRV_OK);
  EXPECT_EQ(c.Out(), "abc");
}

TEST(H1Framing, NeverAddsServer) {
  Conn c;
  c.Feed(kGet);
  ASSERT_EQ(c.Respond(1, 200, 1), GHSRV_OK);
  EXPECT_FALSE(Has(c.Out(), "Server:"));
}

// RFC 9110 section 6.6.1: Date with a clock, and none without.
TEST(H1Framing, DateOnFinalResponsesOnceThereIsAClock) {
  {
    Conn c;
    c.Feed(kGet);
    ASSERT_EQ(c.Respond(1, 500, 1), GHSRV_OK);
    EXPECT_TRUE(Has(c.Out(), kDate));
  }
  {
    Conn c(nullptr, nullptr, nullptr, false);
    c.Feed(kGet);
    ASSERT_EQ(c.Respond(1, 200, 1), GHSRV_OK);
    EXPECT_FALSE(Has(c.Out(), "Date:"));
  }
  Conn c;
  EXPECT_EQ(ghsrv_engine_set_wall_clock(c.e, INT64_MIN), GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_engine_set_wall_clock(nullptr, kWall), GHSRV_ERR_INVALID);
}

// RFC 9110 section 15.2: no 1xx to HTTP/1.0; 100 and 101 are not the
// application's.
TEST(H1Framing, InterimResponses) {
  {
    Conn c;
    c.Feed("GET / HTTP/1.0\r\n\r\n");
    ASSERT_EQ(c.Respond(1, 103, 0), GHSRV_OK);
    EXPECT_EQ(c.Out(), "");
  }
  Conn c;
  c.Feed(kGet);
  EXPECT_EQ(c.Respond(1, 100, 0), GHSRV_ERR_INVALID);
  EXPECT_EQ(c.Respond(1, 101, 0), GHSRV_ERR_INVALID);
  EXPECT_EQ(c.Out(), "");
}

TEST(H1Framing, APlainConnectIsNeverGivenATunnel) {
  Conn c;
  c.Feed("CONNECT h:443 HTTP/1.1\r\nHost: h\r\n\r\n");
  EXPECT_EQ(c.Respond(1, 200, 0), GHSRV_ERR_UNSUPPORTED);
  ASSERT_EQ(c.Respond(1, 405, 1), GHSRV_OK);
}

TEST(H1Framing, ContentTakesWhatTheOutputBoundAllows) {
  GHSRV_Limits l;
  ghsrv_limits_default(&l);
  l.output_max_bytes = 200;
  Conn c(&l);
  c.Feed(kGet);
  ASSERT_EQ(c.Respond(1, 200, 0, {}, 1, 1000), GHSRV_OK);
  size_t head = 0;
  ghsrv_engine_output(c.e, &head);
  size_t accepted = 0;
  ASSERT_EQ(c.Send(1, std::string(1000, 'x'), 1, &accepted), GHSRV_OK);
  EXPECT_EQ(accepted, 200u - head);
  c.Out();
  ASSERT_EQ(c.Send(1, std::string(1000 - accepted, 'x'), 1, &accepted),
      GHSRV_OK);
  EXPECT_EQ(accepted, 200u);
}

// RFC 9110 sections 6.5.1 and 6.5.2: a field that must be acted on before
// the content cannot be sent after it.
TEST(H1Framing, TrailersRefuseFieldsTheHeadMustCarry) {
  for (const char * name :
      {"Content-Type", "Content-Encoding", "Content-Range", "Trailer",
          "Set-Cookie", "Host", "Authorization", "WWW-Authenticate",
          "Cache-Control", "Expect", "Range", "If-Match", "TE",
          "Transfer-Encoding", "Content-Length", "Location"}) {
    Conn c;
    c.Feed(kGet);
    ASSERT_EQ(c.Respond(1, 200, 0), GHSRV_OK);
    const GHSRV_Field t = {name, std::strlen(name), "x", 1};
    EXPECT_EQ(ghsrv_engine_send_trailers(c.e, c.now, 1, &t, 1),
        GHSRV_ERR_INVALID)
        << name;
    // Refused, and nothing changed: the response can still end.
    const GHSRV_Field ok = {"X-Sum", 5, "1", 1};
    EXPECT_EQ(ghsrv_engine_send_trailers(c.e, c.now, 1, &ok, 1), GHSRV_OK)
        << name;
  }
}

TEST(H1Framing, TrailersEndAChunkedResponse) {
  Conn c;
  c.Feed(kGet);
  ASSERT_EQ(c.Respond(1, 200, 0), GHSRV_OK);
  ASSERT_EQ(c.Send(1, "ab", 0), GHSRV_OK);
  GHSRV_Field t = {"X-Sum", 5, "2", 1};
  ASSERT_EQ(ghsrv_engine_send_trailers(c.e, c.now, 1, &t, 1), GHSRV_OK);
  EXPECT_TRUE(Has(c.Out(), "2\r\nab\r\n0\r\nX-Sum: 2\r\n\r\n"));
  EXPECT_EQ(c.State(), GHSRV_ENGINE_OPEN);
}

// ---- Timeouts ---------------------------------------------------------------

// From the first byte, never reset by a later one (slowloris).
TEST(H1Timeout, TheHeadTimeoutRunsFromTheFirstByte) {
  Conn c;
  c.now = kStart + 100;
  c.Feed("G");
  c.now = kStart + 9000;
  c.Feed("ET / HTTP/1.1\r\n");
  EXPECT_EQ(ghsrv_engine_next_deadline(c.e), kStart + 100 + 10000);
  c.Tick(kStart + 100 + 9999);
  EXPECT_EQ(c.Out(), "");
  c.Tick(kStart + 100 + 10000);
  std::string out = c.Out();
  EXPECT_EQ(StatusLine(out), "HTTP/1.1 408 Request Timeout");
  EXPECT_TRUE(Has(out, "Connection: close\r\n"));
  EXPECT_EQ(c.State(), GHSRV_ENGINE_WRITE_DONE);
}

TEST(H1Timeout, IdleStagesACloseWithoutAResponse) {
  Conn c;
  EXPECT_EQ(ghsrv_engine_next_deadline(c.e), kStart + 15000);
  c.Tick(kStart + 14999);
  EXPECT_EQ(c.State(), GHSRV_ENGINE_OPEN);
  c.Tick(kStart + 15000);
  EXPECT_EQ(c.State(), GHSRV_ENGINE_WRITE_DONE);
  EXPECT_EQ(c.Out(), "");
}

TEST(H1Timeout, IdleRunsFromTheEndOfAResponse) {
  Conn c;
  c.now = kStart + 5000;
  c.Feed(kGet);
  ASSERT_EQ(c.Respond(1, 200, 1), GHSRV_OK);
  c.now = kStart + 6000;
  c.Out();
  EXPECT_EQ(ghsrv_engine_next_deadline(c.e), kStart + 6000 + 15000);
}

const char kSlowPost[] =
    "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 100000\r\n\r\n";

TEST(H1Timeout, ABodyStallTimesOutAt30Seconds) {
  const GHSRV_Timeouts t = StallsOnly();
  Conn c(nullptr, &t);
  c.Feed(kSlowPost);
  c.now = kStart + 5000;
  c.Feed("abc");
  auto evs = c.Tick(kStart + 5000 + 29999);
  EXPECT_TRUE(evs.empty());
  evs = c.Tick(kStart + 5000 + 30000);
  EXPECT_EQ(Count(evs, GHSRV_ENGINE_EVENT_CANCELLED), 1);
  std::string out = c.Out();
  EXPECT_EQ(StatusLine(out), "HTTP/1.1 408 Request Timeout");
  ExpectClosing(c, out);
}

TEST(H1Timeout, TheBodyRateFloorApplies) {
  Conn c;
  c.Feed(kSlowPost);
  // 100 bytes every 5 seconds: never a stall, far below 1 KiB/s.
  std::vector<Event> evs;
  for (uint64_t t = 5000; t <= 25000; t += 5000) {
    evs = c.Tick(kStart + t);
    if (!evs.empty()) {
      break;
    }
    c.Feed(std::string(100, 'x'));
    ASSERT_EQ(ghsrv_engine_consume(c.e, c.now, 1, 100), GHSRV_OK);
  }
  // The grace is 10 s and the window 10 s: the first window ends at 20 s.
  EXPECT_EQ(Count(evs, GHSRV_ENGINE_EVENT_CANCELLED), 1);
  EXPECT_EQ(c.now, kStart + 20000);
}

TEST(H1Timeout, AFastBodyPassesTheFloor) {
  Conn c;
  c.Feed(kSlowPost);
  for (uint64_t t = 1000; t <= 40000; t += 1000) {
    EXPECT_TRUE(c.Tick(kStart + t).empty()) << t;
    c.Feed(std::string(2000, 'x'));
    ASSERT_EQ(ghsrv_engine_consume(c.e, c.now, 1, 2000), GHSRV_OK);
  }
}

TEST(H1Timeout, TheBodyTimersWaitForTheApplication) {
  GHSRV_Limits l;
  ghsrv_limits_default(&l);
  l.h1_max_unread_body_bytes = 3;
  Conn c(&l);
  c.Feed(kSlowPost);
  c.Feed("abc");
  EXPECT_EQ(ghsrv_engine_wants_read(c.e), 0);
  EXPECT_TRUE(c.Tick(kStart + 100000).empty());
  ASSERT_EQ(ghsrv_engine_consume(c.e, c.now, 1, 3), GHSRV_OK);
  // Both timers start again from the resumption: the rate window (10 s)
  // ends before the stall (30 s).
  EXPECT_EQ(ghsrv_engine_next_deadline(c.e), kStart + 100000 + 10000);
}

TEST(H1Timeout, AWriteStallCancelsAndResets) {
  const GHSRV_Timeouts t = StallsOnly();
  Conn c(nullptr, &t);
  c.Feed(kGet);
  ASSERT_EQ(c.Respond(1, 200, 0), GHSRV_OK);
  EXPECT_TRUE(c.Tick(kStart + 29999).empty());
  auto evs = c.Tick(kStart + 30000);
  EXPECT_EQ(Count(evs, GHSRV_ENGINE_EVENT_CANCELLED), 1);
  EXPECT_EQ(Count(evs, GHSRV_ENGINE_EVENT_CLOSE), 1);
  EXPECT_EQ(c.State(), GHSRV_ENGINE_ABORTED);
}

// The window is measured from its own start, never from the last write.
TEST(H1Timeout, WriteProgressIsMeasuredOverAWindow) {
  Conn c;
  c.Feed(kGet);
  ASSERT_EQ(c.Respond(1, 200, 0, {}, 1, 100000), GHSRV_OK);
  size_t accepted = 0;
  ASSERT_EQ(c.Send(1, std::string(60000, 'x'), 0, &accepted), GHSRV_OK);
  std::vector<Event> evs;
  // One byte every 2 seconds: never a stall, far below the floor.
  for (uint64_t t = 2000; t <= 30000 && evs.empty(); t += 2000) {
    evs = c.Tick(kStart + t);
    if (evs.empty()) {
      ASSERT_EQ(ghsrv_engine_output_consume(c.e, c.now, 1), GHSRV_OK);
    }
  }
  EXPECT_EQ(Count(evs, GHSRV_ENGINE_EVENT_CANCELLED), 1);
  EXPECT_EQ(c.now, kStart + 20000);
}

TEST(H1Timeout, TheLingeringCloseEndsAfterTwoSeconds) {
  Conn c;
  c.Feed("GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n");
  ASSERT_EQ(c.Respond(1, 200, 1), GHSRV_OK);
  c.now = kStart + 500;
  c.Out();
  EXPECT_EQ(c.State(), GHSRV_ENGINE_WRITE_DONE);
  EXPECT_EQ(ghsrv_engine_next_deadline(c.e), kStart + 500 + 2000);
  EXPECT_TRUE(c.Tick(kStart + 500 + 1999).empty());
  auto evs = c.Tick(kStart + 500 + 2000);
  EXPECT_EQ(Count(evs, GHSRV_ENGINE_EVENT_CLOSE), 1);
  EXPECT_EQ(c.State(), GHSRV_ENGINE_CLOSED);
}

TEST(H1Timeout, TheLingeringCloseEndsAfter64KiB) {
  Conn c;
  c.Feed("GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n");
  ASSERT_EQ(c.Respond(1, 200, 1), GHSRV_OK);
  c.Out();
  auto evs = c.Feed(std::string(65535, 'x'));
  EXPECT_TRUE(evs.empty());
  EXPECT_EQ(c.State(), GHSRV_ENGINE_WRITE_DONE);
  evs = c.Feed(std::string(10, 'x'));
  EXPECT_EQ(Count(evs, GHSRV_ENGINE_EVENT_CLOSE), 1);
  EXPECT_EQ(c.State(), GHSRV_ENGINE_CLOSED);
  EXPECT_EQ(c.held.size(), 9u);
}

TEST(H1Timeout, TheDrainDeadlineCancelsAndResets) {
  Conn c;
  c.Feed(kGet);
  ASSERT_EQ(ghsrv_engine_shutdown(c.e, c.now, kStart + 5000), GHSRV_OK);
  EXPECT_EQ(c.State(), GHSRV_ENGINE_OPEN);
  auto evs = c.Tick(kStart + 5000);
  EXPECT_EQ(Count(evs, GHSRV_ENGINE_EVENT_CANCELLED), 1);
  EXPECT_EQ(c.State(), GHSRV_ENGINE_ABORTED);
}

TEST(H1Timeout, ADrainFinishesTheExchangeThenCloses) {
  Conn c;
  c.Feed(kGet);
  ASSERT_EQ(ghsrv_engine_shutdown(c.e, c.now, kStart + 5000), GHSRV_OK);
  ASSERT_EQ(c.Respond(1, 200, 1), GHSRV_OK);
  EXPECT_TRUE(Has(c.Out(), "Connection: close\r\n"));
  EXPECT_EQ(c.State(), GHSRV_ENGINE_WRITE_DONE);
}

TEST(H1Timeout, AShutdownBetweenRequestsClosesNow) {
  Conn c;
  ASSERT_EQ(ghsrv_engine_shutdown(c.e, c.now, kStart + 5000), GHSRV_OK);
  EXPECT_EQ(c.State(), GHSRV_ENGINE_WRITE_DONE);
}

// Ticks at each deadline until there is none or `until` is reached; every
// tick that reports nothing must leave the next deadline later than now.
void TickThrough(Conn & c, uint64_t until, std::vector<Event> * evs) {
  for (int i = 0; i < 1000; i++) {
    uint64_t d = ghsrv_engine_next_deadline(c.e);
    if (d == GHSRV_DEADLINE_NONE || d > until) {
      return;
    }
    ASSERT_GE(d, c.now);
    auto got = c.Tick(d);
    evs->insert(evs->end(), got.begin(), got.end());
    uint64_t next = ghsrv_engine_next_deadline(c.e);
    ASSERT_TRUE(next == GHSRV_DEADLINE_NONE || next > c.now)
        << "a deadline the tick at " << c.now << " did not move";
  }
  FAIL() << "the deadlines never ended";
}

// A response that ends while the application held the content back starts
// the discarding's timers afresh: the rate window begun before is not the
// peer's (RFC 9112 section 9.3), whenever the response comes.
TEST(H1Timeout, DiscardingRestartsTheRateWindow) {
  for (uint64_t at : {uint64_t{15000}, uint64_t{100000}, uint64_t{250000}}) {
    GHSRV_Limits l;
    ghsrv_limits_default(&l);
    l.h1_max_unread_body_bytes = 3;
    Conn c(&l);
    c.Feed("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1000\r\n\r\nabc");
    EXPECT_EQ(ghsrv_engine_wants_read(c.e), 0);
    c.now = kStart + at;
    ASSERT_EQ(c.Respond(1, 200, 1), GHSRV_OK);
    c.Out();
    ASSERT_EQ(c.State(), GHSRV_ENGINE_OPEN) << at;
    // The grace ran out 10 s after the head; the window starts now.
    EXPECT_EQ(ghsrv_engine_next_deadline(c.e), kStart + at + 10000) << at;
    EXPECT_TRUE(c.Tick(kStart + at + 9999).empty()) << at;
    // A peer at the floor keeps the connection, and the next request is read.
    c.Feed(std::string(997, 'x'));
    auto evs = c.Feed(kGet);
    EXPECT_EQ(Count(evs, GHSRV_ENGINE_EVENT_HEAD), 1) << at;
    EXPECT_EQ(c.State(), GHSRV_ENGINE_OPEN) << at;
  }
}

// A peer that closed its side and never reads: the response it is owed
// still ends at the write stall, aborted, and the deadline never stands
// still while it waits.
TEST(H1Timeout, AHalfClosedPeerThatNeverReadsIsAbortedAtTheStall) {
  const GHSRV_Timeouts t = StallsOnly();
  Conn c(nullptr, &t);
  c.Feed(kGet);
  EXPECT_TRUE(c.Finish().empty());
  ASSERT_EQ(c.Respond(1, 200, 0, {}, 1, 5120), GHSRV_OK);
  size_t took = 0;
  ASSERT_EQ(c.Send(1, std::string(5120, 'x'), 1, &took), GHSRV_OK);
  ASSERT_EQ(took, 5120u);
  EXPECT_EQ(c.State(), GHSRV_ENGINE_CLOSED);
  // The close is reported first, then the output waits on the stall.
  EXPECT_EQ(Count(c.Tick(c.now), GHSRV_ENGINE_EVENT_CLOSE), 1);
  EXPECT_EQ(ghsrv_engine_next_deadline(c.e), kStart + 30000);
  std::vector<Event> evs;
  TickThrough(c, kStart + 1000000, &evs);
  EXPECT_EQ(c.now, kStart + 30000);
  EXPECT_EQ(c.State(), GHSRV_ENGINE_ABORTED);
  size_t n = 1;
  ghsrv_engine_output(c.e, &n);
  EXPECT_EQ(n, 0u);
  EXPECT_EQ(ghsrv_engine_next_deadline(c.e), GHSRV_DEADLINE_NONE);
}

// The same with the default rate floor, which fails first: a failed write
// window acts at once, in a closed connection too, and is not left to hold
// the deadline at now.
TEST(H1Timeout, AFailedWriteWindowActsWhenClosed) {
  Conn c;
  c.Feed(kGet);
  EXPECT_TRUE(c.Finish().empty());
  ASSERT_EQ(c.Respond(1, 200, 0, {}, 1, 5120), GHSRV_OK);
  ASSERT_EQ(c.Send(1, std::string(5120, 'x'), 1), GHSRV_OK);
  ASSERT_EQ(c.State(), GHSRV_ENGINE_CLOSED);
  std::vector<Event> evs;
  TickThrough(c, kStart + 1000000, &evs);
  EXPECT_EQ(c.now, kStart + 20000);
  EXPECT_EQ(c.State(), GHSRV_ENGINE_ABORTED);
}

// A body window that failed, seen first by output progress, is not left to
// hold the deadline at now once the connection is closing and the body no
// longer timed.
TEST(H1Timeout, AFailedBodyWindowDoesNotSpinAfterTheResponse) {
  Conn c;
  c.Feed("POST / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n"
         "Content-Length: 1000\r\n\r\n");
  c.now = kStart + 1000;
  c.Feed("ab");
  ASSERT_EQ(c.Respond(1, 200, 0), GHSRV_OK);
  // The first body window, [10 s, 20 s), ends empty: seen here, by output.
  c.now = kStart + 20000;
  c.Out();
  ASSERT_EQ(c.Send(1, "", 1), GHSRV_OK);
  c.Out();
  ASSERT_EQ(c.State(), GHSRV_ENGINE_WRITE_DONE);
  std::vector<Event> evs;
  TickThrough(c, kStart + 1000000, &evs);
  EXPECT_EQ(Count(evs, GHSRV_ENGINE_EVENT_CLOSE), 1);
}

// A body stall after the response head has begun: nothing can be written
// into the middle of a response, so the exchange is cancelled and the
// connection closed with no status line.
TEST(H1Timeout, ABodyStallAfterTheHeadClosesWithoutAStatus) {
  const GHSRV_Timeouts t = StallsOnly();
  Conn c(nullptr, &t);
  c.Feed(kSlowPost);
  c.Feed("abc");
  ASSERT_EQ(c.Respond(1, 200, 0), GHSRV_OK);
  EXPECT_EQ(StatusLine(c.Out()), "HTTP/1.1 200 OK");
  auto evs = c.Tick(kStart + 30000);
  EXPECT_EQ(Count(evs, GHSRV_ENGINE_EVENT_CANCELLED), 1);
  EXPECT_EQ(Count(evs, GHSRV_ENGINE_EVENT_CLOSE), 1);
  EXPECT_FALSE(Has(c.Out(), "HTTP/1.1"));
  EXPECT_NE(c.State(), GHSRV_ENGINE_OPEN);
  EXPECT_NE(c.State(), GHSRV_ENGINE_WRITE_DONE);
}

// Output taken pushes the write stall back to 30 s after the taking.
TEST(H1Timeout, OutputTakenPushesTheWriteStallBack) {
  const GHSRV_Timeouts t = StallsOnly();
  Conn c(nullptr, &t);
  c.Feed(kGet);
  ASSERT_EQ(c.Respond(1, 200, 0), GHSRV_OK);
  c.now = kStart + 20000;
  ASSERT_EQ(ghsrv_engine_output_consume(c.e, c.now, 1), GHSRV_OK);
  EXPECT_EQ(ghsrv_engine_next_deadline(c.e), kStart + 20000 + 30000);
  EXPECT_TRUE(c.Tick(kStart + 30000).empty());
  EXPECT_EQ(c.State(), GHSRV_ENGINE_OPEN);
  auto evs = c.Tick(kStart + 50000);
  EXPECT_EQ(Count(evs, GHSRV_ENGINE_EVENT_CANCELLED), 1);
}

// The floor is 1024 bytes a second over a 10-second window: 10,240 bytes in
// the window pass, and 10,239 do not.
TEST(H1Timeout, TheBodyFloorIsExactly10240BytesAWindow) {
  for (size_t n : {size_t{10240}, size_t{10239}}) {
    Conn c;
    c.Feed(kSlowPost);
    // The grace is 10 s: the first window is [10 s, 20 s).
    c.now = kStart + 10000;
    c.Feed(std::string(n, 'x'));
    ASSERT_EQ(ghsrv_engine_consume(c.e, c.now, 1, n), GHSRV_OK);
    auto evs = c.Tick(kStart + 20000);
    EXPECT_EQ(Count(evs, GHSRV_ENGINE_EVENT_CANCELLED), n == 10240 ? 0 : 1)
        << n;
  }
}

// A new wall clock is the next response's Date.
TEST(H1Framing, DateFollowsANewWallClock) {
  Conn c;
  c.Feed(kGet);
  ASSERT_EQ(c.Respond(1, 200, 1), GHSRV_OK);
  EXPECT_TRUE(Has(c.Out(), kDate));
  ASSERT_EQ(ghsrv_engine_set_wall_clock(c.e, kWall + 61), GHSRV_OK);
  c.Feed(kGet);
  ASSERT_EQ(c.Respond(2, 200, 1), GHSRV_OK);
  EXPECT_TRUE(Has(c.Out(), "Date: Sun, 06 Nov 1994 08:50:38 GMT\r\n"));
}

// ---- Exchanges --------------------------------------------------------------

TEST(H1Exchange, AnExchangeEndsWithBothMessages) {
  Conn c;
  c.Feed(kGet);
  EXPECT_EQ(ghsrv_engine_consume(c.e, c.now, 2, 0), GHSRV_ERR_INVALID);
  ASSERT_EQ(c.Respond(1, 200, 1), GHSRV_OK);
  EXPECT_EQ(c.Respond(1, 200, 1), GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_engine_abort(c.e, c.now, 1), GHSRV_ERR_INVALID);
}

TEST(H1Exchange, OutputConsumeRefusesMoreThanIsWaitingAndKeepsNoTime) {
  Conn c;
  c.Feed(kGet);
  ASSERT_EQ(c.Respond(1, 200, 1), GHSRV_OK);
  size_t n = 0;
  ghsrv_engine_output(c.e, &n);
  EXPECT_EQ(ghsrv_engine_output_consume(c.e, kStart + 7, n + 1),
      GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_engine_output_consume(c.e, kStart + 3, n), GHSRV_OK);
}

// A call the protocol refuses keeps no time: an earlier time is still in
// order after it, from a peer's bytes as from the application.
TEST(H1Exchange, ARefusedCallKeepsNoTime) {
  Conn c;
  c.now = kStart + 2000;
  c.Feed(kGet);
  GHSRV_ResponseHead head;
  std::memset(&head, 0, sizeof head);
  head.status = 200;
  EXPECT_EQ(ghsrv_engine_respond(c.e, kStart + 5000, 7, &head, 1),
      GHSRV_ERR_INVALID);
  size_t used = 0;
  GHSRV_EngineEvent ev;
  EXPECT_EQ(ghsrv_engine_feed(c.e, kStart + 2000, "", 0, &used, &ev),
      GHSRV_OK);
  EXPECT_EQ(ghsrv_engine_consume(c.e, kStart + 6000, 9, 0), GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_engine_tick(c.e, kStart + 2001, &ev), GHSRV_OK);
}

// A failed handler with no head sent: 500, then close.
TEST(H1Exchange, AFailureBeforeTheHeadIs500AndClose) {
  Conn c;
  c.Feed(kGet);
  ASSERT_EQ(ghsrv_engine_fail(c.e, c.now, 1), GHSRV_OK);
  std::string out = c.Out();
  EXPECT_EQ(StatusLine(out), "HTTP/1.1 500 Internal Server Error");
  EXPECT_TRUE(Has(out, "Connection: close\r\n"));
  EXPECT_TRUE(Has(out, kDate));
  EXPECT_EQ(c.State(), GHSRV_ENGINE_WRITE_DONE);
  EXPECT_EQ(c.Respond(1, 200, 1), GHSRV_ERR_INVALID);
}

// After the head, a failure cuts the response off as abort does.
TEST(H1Exchange, AFailureAfterTheHeadCutsTheResponseOff) {
  Conn c;
  c.Feed(kGet);
  ASSERT_EQ(c.Respond(1, 200, 0), GHSRV_OK);
  ASSERT_EQ(c.Send(1, "ab", 0), GHSRV_OK);
  ASSERT_EQ(ghsrv_engine_fail(c.e, c.now, 1), GHSRV_OK);
  EXPECT_FALSE(Has(c.Out(), "0\r\n\r\n"));
  EXPECT_EQ(c.State(), GHSRV_ENGINE_CLOSED);
}

TEST(H1Exchange, AbortWithoutAResponseCloses) {
  Conn c;
  c.Feed(kGet);
  ASSERT_EQ(ghsrv_engine_abort(c.e, c.now, 1), GHSRV_OK);
  EXPECT_EQ(c.State(), GHSRV_ENGINE_CLOSED);
  EXPECT_EQ(c.Out(), "");
}

// ---- What a connection's security changes -----------------------------------

// RFC 9112 section 3.3: over TLS an origin-form target's scheme is https.
TEST(H1Secure, TheSchemeIsTheTransports) {
  Conn c;
  ASSERT_EQ(ghsrv_engine_set_secure(c.e, 1), GHSRV_OK);
  EXPECT_EQ(ghsrv_engine_set_secure(nullptr, 1), GHSRV_ERR_INVALID);
  auto evs = c.Feed("GET / HTTP/1.1\r\nHost: h\r\n\r\n");
  ASSERT_FALSE(evs.empty());
  EXPECT_EQ(evs[0].scheme, "https") << "[check: secure-scheme]";
}

// RFC 9112 section 3.2.2: an absolute-form target's authority is held to
// Host's grammar (RFC 3986 section 3.2).
TEST(H1Secure, AnInvalidAuthorityInTheTargetIsRefused) {
  for (const char * authority : {"a:99999", "[::1", "a]b", "[zz]", "h:8o"}) {
    Conn c;
    auto evs = c.Feed(std::string("GET http://") + authority +
        "/ HTTP/1.1\r\nHost: h\r\n\r\n");
    EXPECT_EQ(First(evs, GHSRV_ENGINE_EVENT_HEAD), nullptr) << authority;
    EXPECT_EQ(StatusLine(c.Out()), "HTTP/1.1 400 Bad Request")
        << "[check: target-authority-parsed] " << authority;
  }
}

// RFC 6797 sections 7.1 and 7.2: one Strict-Transport-Security on an https
// response, none over a non-secure transport or on a 1xx.
TEST(H1Secure, StrictTransportSecurityFollowsTheScheme) {
  for (int secure = 0; secure < 2; secure++) {
    Conn c;
    ASSERT_EQ(ghsrv_engine_set_secure(c.e, secure), GHSRV_OK);
    ghsrv_engine_set_hsts(c.e, "max-age=7");
    auto evs = c.Feed("GET / HTTP/1.1\r\nHost: h\r\n\r\n");
    ASSERT_FALSE(evs.empty());
    const uint64_t x = evs[0].exchange;
    ASSERT_EQ(c.Respond(x, 103, 0, {{"Strict-Transport-Security", "x=1"}}),
        GHSRV_OK);
    EXPECT_FALSE(Has(c.Out(), "Strict-Transport-Security"))
        << "[check: no-hsts-on-1xx]";
    ASSERT_EQ(c.Respond(x, 200, 1,
                  {{"strict-transport-security", "max-age=1"},
                      {"Strict-Transport-Security", "max-age=2"}}),
        GHSRV_OK);
    const std::string out = c.Out();
    if (secure) {
      EXPECT_TRUE(Has(out, "strict-transport-security: max-age=1\r\n"))
          << "[check: hsts-application-first-kept]";
      EXPECT_FALSE(Has(out, "max-age=2")) << "[check: hsts-second-dropped]";
      EXPECT_FALSE(Has(out, "max-age=7")) << "[check: hsts-not-added-twice]";
    } else {
      EXPECT_FALSE(Has(out, "max-age"))
          << "[check: hsts-stripped-in-the-clear]";
    }
  }
}

// RFC 9112 section 3.2.2: with an absolute-form target the received Host is
// ignored, so the one reported is the target's authority.
TEST(H1Secure, TheHostReportedIsTheTargetsAuthority) {
  {
    Conn c;
    auto evs = c.Feed(
        "GET http://a.example:8/x HTTP/1.1\r\nHost: other\r\n\r\n");
    ASSERT_FALSE(evs.empty());
    EXPECT_EQ(evs[0].fields.size(), 1u);
    EXPECT_EQ(evs[0].fields[0].second, "a.example:8")
        << "[check: host-is-the-targets]";
  }
  {
    Conn c;
    auto evs = c.Feed("GET http://a.example/ HTTP/1.0\r\nA: b\r\n\r\n");
    ASSERT_FALSE(evs.empty());
    ASSERT_EQ(evs[0].fields.size(), 2u) << "[check: host-added]";
    EXPECT_EQ(evs[0].fields[1].first, "Host");
    EXPECT_EQ(evs[0].fields[1].second, "a.example");
  }
  // An origin-form request is as sent, and one with no Host gains none.
  Conn c;
  auto evs = c.Feed("GET / HTTP/1.0\r\nA: b\r\n\r\n");
  ASSERT_FALSE(evs.empty());
  EXPECT_EQ(evs[0].fields.size(), 1u);
}

// RFC 6797 section 7.2: it is the transport that must be secure, and the
// "https" a client writes in an absolute-form target does not make it so.
TEST(H1Secure, ATargetsSchemeAloneNeverSendsAPolicyInTheClear) {
  {
    Conn c;
    ghsrv_engine_set_hsts(c.e, "max-age=7");
    auto evs = c.Feed("GET https://h/ HTTP/1.1\r\nHost: h\r\n\r\n");
    ASSERT_FALSE(evs.empty());
    EXPECT_EQ(evs[0].scheme, "https");
    ASSERT_EQ(c.Respond(evs[0].exchange, 200, 1,
                  {{"Strict-Transport-Security", "max-age=1"}}),
        GHSRV_OK);
    EXPECT_FALSE(Has(c.Out(), "max-age"))
        << "[check: no-hsts-on-a-written-https]";
  }
  Conn c;
  ghsrv_engine_set_hsts(c.e, "max-age=7");
  c.Feed("GET https://h:99999/ HTTP/1.1\r\nHost: h\r\n\r\n");
  const std::string out = c.Out();
  EXPECT_EQ(StatusLine(out), "HTTP/1.1 400 Bad Request");
  EXPECT_FALSE(Has(out, "max-age")) << "[check: no-hsts-on-a-bad-target]";
}

// A policy belongs to the head of a response: a trailer may not carry it.
TEST(H1Secure, StrictTransportSecurityIsNoTrailer) {
  Conn c;
  auto evs = c.Feed("GET / HTTP/1.1\r\nHost: h\r\n\r\n");
  ASSERT_FALSE(evs.empty());
  const uint64_t x = evs[0].exchange;
  ASSERT_EQ(c.Respond(x, 200, 0), GHSRV_OK);
  const std::string name = "Strict-Transport-Security";
  const GHSRV_Field f = {name.data(), name.size(), "max-age=1", 9};
  EXPECT_EQ(ghsrv_engine_send_trailers(c.e, c.now, x, &f, 1),
      GHSRV_ERR_INVALID)
      << "[check: hsts-not-in-trailers]";
}

// The connection's check of a head: what it makes of the scheme and
// authority is what is reported, and what it refuses is never reported.
struct Checked {
  int calls = 0;
  int absolute = -1;
  int refuse = 0;
};
void Check(void * user, const GHSRV_RequestHead * head, int absolute,
    GHSRV_HeadVerdict * v) {
  Checked * s = static_cast<Checked *>(user);
  s->calls++;
  s->absolute = absolute;
  EXPECT_EQ(std::string(v->authority, v->authority_len),
      std::string(head->authority, head->authority_len));
  v->authority = "other";
  v->authority_len = 5;
  v->scheme = "https";
  v->scheme_len = 5;
  v->refuse = s->refuse;
}

// What a gateway's forwarded scheme does to a check of a head.
void SaysSecure(void * user, const GHSRV_RequestHead *, int,
    GHSRV_HeadVerdict * v) {
  const int https = *static_cast<int *>(user);
  v->secure = https;
  v->scheme = https ? "https" : "http";
  v->scheme_len = https ? 5 : 4;
}

// RFC 6797 section 7.2: the 500 for a request the application failed is held
// to the request's scheme, as a listed gateway gave it, not the transport's.
TEST(H1Secure, TheAnswerToAFailedRequestFollowsItsScheme) {
  for (int https = 0; https < 2; https++) {
    Conn c;
    ASSERT_EQ(ghsrv_engine_set_secure(c.e, !https), GHSRV_OK);
    ghsrv_engine_set_hsts(c.e, "max-age=7");
    ghsrv_engine_set_head_check(c.e, SaysSecure, &https);
    auto evs = c.Feed("GET / HTTP/1.1\r\nHost: h\r\n\r\n");
    ASSERT_FALSE(evs.empty());
    ASSERT_EQ(ghsrv_engine_fail(c.e, c.now, evs[0].exchange), GHSRV_OK);
    const std::string out = c.Out();
    EXPECT_EQ(StatusLine(out), "HTTP/1.1 500 Internal Server Error");
    if (https) {
      EXPECT_TRUE(Has(out, "Strict-Transport-Security: max-age=7\r\n"))
          << "[check: fail-hsts-on-a-forwarded-https]";
    } else {
      EXPECT_FALSE(Has(out, "max-age"))
          << "[check: fail-no-hsts-on-a-forwarded-http]";
    }
  }
}

TEST(H1Secure, TheHeadCheckDecidesBeforeTheRequestIsReported) {
  Checked seen;
  {
    Conn c;
    ghsrv_engine_set_head_check(c.e, Check, &seen);
    auto evs = c.Feed("GET / HTTP/1.1\r\nHost: h\r\n\r\n");
    ASSERT_FALSE(evs.empty());
    EXPECT_EQ(evs[0].authority, "other");
    EXPECT_EQ(evs[0].scheme, "https");
    EXPECT_EQ(seen.absolute, 0);
  }
  Conn c;
  ghsrv_engine_set_head_check(c.e, Check, &seen);
  seen.refuse = GHSRV_REFUSE_MISDIRECTED;
  auto evs = c.Feed("POST http://h/ HTTP/1.1\r\nHost: h\r\n"
                    "Expect: 100-continue\r\nContent-Length: 3\r\n\r\n");
  EXPECT_EQ(seen.absolute, 1);
  EXPECT_EQ(seen.calls, 2);
  EXPECT_EQ(First(evs, GHSRV_ENGINE_EVENT_HEAD), nullptr);
  const std::string out = c.Out();
  EXPECT_EQ(StatusLine(out), "HTTP/1.1 421 Misdirected Request")
      << "[check: refused-before-100]";
  ExpectClosing(c, out);
}

}  // namespace

// ---- 425 (Too Early) ---------------------------------------------------------

const char k425[] = "HTTP/1.1 425 Too Early\r\n";

// RFC 8470 section 5.2: the status, no content and nothing a cache could keep
// it by; the connection is kept, since the client sends the request again, and
// nothing more is reported of the exchange.
TEST(H1TooEarly, ARequestIsAnswered425AndTheConnectionKept) {
  Conn c;
  auto evs = c.Feed(std::string(kGet) + kGet);
  ASSERT_EQ(Count(evs, GHSRV_ENGINE_EVENT_HEAD), 1);
  ASSERT_EQ(ghsrv_h1_too_early(c.e, c.now, 1), GHSRV_OK);
  EXPECT_EQ(c.Out(),
      std::string(k425) + kDate + "Content-Length: 0\r\n\r\n")
      << "[check: early-425-response]";
  EXPECT_EQ(c.State(), GHSRV_ENGINE_OPEN) << "[check: early-425-keeps]";
  EXPECT_EQ(ghsrv_h1_too_early(c.e, c.now, 1), GHSRV_ERR_INVALID);
  EXPECT_EQ(c.Respond(1, 200, 1), GHSRV_ERR_INVALID);
  evs = c.Feed();
  EXPECT_EQ(Count(evs, GHSRV_ENGINE_EVENT_END), 1)
      << "the next request's, and none of the first's";
  const Event * head = First(evs, GHSRV_ENGINE_EVENT_HEAD);
  ASSERT_NE(head, nullptr);
  EXPECT_EQ(head->exchange, 2u);
}

// As any response over TLS from a listener that promises it (RFC 6797).
TEST(H1TooEarly, ItCarriesThePolicyAsOtherResponsesDo) {
  Conn c;
  ASSERT_EQ(ghsrv_engine_set_secure(c.e, 1), GHSRV_OK);
  ghsrv_engine_set_hsts(c.e, "max-age=7");
  c.Feed(kGet);
  ASSERT_EQ(ghsrv_h1_too_early(c.e, c.now, 1), GHSRV_OK);
  EXPECT_TRUE(Has(c.Out(), "Strict-Transport-Security: max-age=7\r\n"))
      << "[check: early-425-hsts]";
}

// Content still to come is read and discarded, as after any response that did
// not want it, and the next request is read.
TEST(H1TooEarly, ContentStillToComeIsDiscarded) {
  Conn c;
  auto evs = c.Feed("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 10\r\n\r\n1234");
  ASSERT_NE(First(evs, GHSRV_ENGINE_EVENT_HEAD), nullptr);
  ASSERT_EQ(ghsrv_h1_too_early(c.e, c.now, 1), GHSRV_OK);
  EXPECT_FALSE(Has(c.Out(), "Connection: close"));
  evs = c.Feed(std::string("567890") + kGet);
  EXPECT_EQ(Count(evs, GHSRV_ENGINE_EVENT_BODY), 0);
  const Event * head = First(evs, GHSRV_ENGINE_EVENT_HEAD);
  ASSERT_NE(head, nullptr) << "[check: early-425-drains]";
  EXPECT_EQ(head->method, "GET");
}

// What cannot be drained, what still waits for its 100 and what was not to be
// kept close after the response.
TEST(H1TooEarly, ARequestThatCannotBeKeptClosesAfterIt) {
  GHSRV_Limits limits;
  ghsrv_limits_default(&limits);
  const std::string over = std::to_string(limits.h1_max_drain_bytes + 1);
  const std::string requests[] = {
      "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: " + over + "\r\n\r\n",
      "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\n"
      "Expect: 100-continue\r\n\r\n",
      "GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n",
      "GET / HTTP/1.0\r\nHost: a\r\n\r\n",
  };
  for (const std::string & request : requests) {
    Conn c;
    c.Feed(request);
    ASSERT_EQ(ghsrv_h1_too_early(c.e, c.now, 1), GHSRV_OK);
    const std::string out = c.Out();
    EXPECT_EQ(StatusLine(out), "HTTP/1.1 425 Too Early") << request;
    EXPECT_FALSE(Has(out, "100 Continue"));
    EXPECT_TRUE(Has(out, "Connection: close\r\n"))
        << "[check: early-425-closes] " << request;
    EXPECT_NE(c.State(), GHSRV_ENGINE_OPEN) << request;
  }
}

// The 425 is written from the room the engine keeps for its own heads, so no
// memory and no room are needed for it.
TEST(H1TooEarly, The425IsWrittenWithNoMemory) {
  Failing f;
  f.allocator = {&f, FMalloc, FCalloc, FRealloc, FFree};
  {
    Conn c(nullptr, nullptr, &f.allocator);
    c.Feed(kGet);
    f.fail = true;
    ASSERT_EQ(ghsrv_h1_too_early(c.e, c.now, 1), GHSRV_OK);
    const std::string out = c.Out();
    f.fail = false;
    EXPECT_EQ(StatusLine(out), "HTTP/1.1 425 Too Early")
        << "[check: early-425-no-memory]";
  }
  EXPECT_EQ(f.live, 0u);
}

TEST(H1TooEarly, RefusesWhatIsNotAnUnansweredExchange) {
  Conn c;
  EXPECT_EQ(ghsrv_h1_too_early(c.e, c.now, 1), GHSRV_ERR_INVALID);
  c.Feed(kGet);
  EXPECT_EQ(ghsrv_h1_too_early(c.e, c.now, 2), GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_h1_too_early(c.e, c.now - 1, 1), GHSRV_ERR_INVALID);
  ASSERT_EQ(c.Respond(1, 200, 0), GHSRV_OK);
  EXPECT_EQ(ghsrv_h1_too_early(c.e, c.now, 1), GHSRV_ERR_INVALID)
      << "[check: early-425-after-head]";
}

// During a stop the connection goes, and the 425 says so.
TEST(H1TooEarly, ADrainingConnectionsAnswerSaysClose) {
  Conn c;
  c.Feed(kGet);
  ASSERT_EQ(ghsrv_engine_shutdown(c.e, c.now, kStart + 5000), GHSRV_OK);
  ASSERT_EQ(ghsrv_h1_too_early(c.e, c.now, 1), GHSRV_OK);
  EXPECT_TRUE(Has(c.Out(), "Connection: close\r\n"))
      << "[check: early-425-draining]";
}

// Content the 425 leaves unread is discarded on a clock, and no second answer
// follows.
TEST(H1TooEarly, ContentThatStallsAfterTheAnswerIsTimed) {
  Conn c;
  c.Feed("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 10\r\n\r\n1234");
  ASSERT_EQ(ghsrv_h1_too_early(c.e, c.now, 1), GHSRV_OK);
  EXPECT_NE(ghsrv_engine_next_deadline(c.e), GHSRV_DEADLINE_NONE)
      << "the discarding has no clock";
  std::vector<Event> evs;
  TickThrough(c, kStart + 10000000, &evs);
  EXPECT_FALSE(Has(c.Out(), "408"));
  EXPECT_NE(c.State(), GHSRV_ENGINE_OPEN) << "[check: early-425-stall-ends]";
}

// While as much output waits as the engine holds, the next request of a
// pipeline is neither asked for nor taken.
TEST(H1Backpressure, NoRequestIsBegunWhileTheOutputIsFull) {
  GHSRV_Limits limits;
  ghsrv_limits_default(&limits);
  limits.output_max_bytes = 64;
  Conn c(&limits);
  c.Feed(kGet);
  ASSERT_EQ(ghsrv_h1_too_early(c.e, c.now, 1), GHSRV_OK);
  size_t n = 0;
  (void)ghsrv_engine_output(c.e, &n);
  ASSERT_GE(n, 64u);
  EXPECT_FALSE(ghsrv_engine_wants_read(c.e))
      << "[check: h1-output-full-read]";
  const std::string next(kGet);
  size_t used = 99;
  GHSRV_EngineEvent ev;
  ASSERT_EQ(ghsrv_engine_feed(
                c.e, c.now, next.data(), next.size(), &used, &ev),
      GHSRV_OK);
  EXPECT_EQ(used, 0u) << "[check: h1-output-full-feed]";
  EXPECT_EQ(ev.type, GHSRV_ENGINE_EVENT_NONE);
  ASSERT_EQ(ghsrv_engine_output_consume(c.e, c.now, n), GHSRV_OK);
  EXPECT_TRUE(ghsrv_engine_wants_read(c.e));
  ASSERT_EQ(ghsrv_engine_feed(
                c.e, c.now, next.data(), next.size(), &used, &ev),
      GHSRV_OK);
  EXPECT_EQ(ev.type, GHSRV_ENGINE_EVENT_HEAD);
}

// The 425 is written under the same clock as any response.
TEST(H1TooEarly, ItsWriteIsTimedAsAnyResponses) {
  Conn refused;
  refused.Feed(kGet);
  ASSERT_EQ(ghsrv_h1_too_early(refused.e, refused.now, 1), GHSRV_OK);
  Conn answered;
  auto evs = answered.Feed(kGet);
  ASSERT_FALSE(evs.empty());
  ASSERT_EQ(answered.Respond(evs[0].exchange, 200, 1), GHSRV_OK);
  EXPECT_EQ(ghsrv_engine_next_deadline(refused.e),
      ghsrv_engine_next_deadline(answered.e))
      << "[check: early-425-write-clock]";
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}

// ---- Splits: where the bytes are cut never changes what happens ------------

namespace {

// What a connection did with a stream of bytes, in a form that does not
// depend on how the bytes were cut: each event but content, with its
// exchange, head and trailers; the content of each exchange, joined; every
// byte written; and the close state at the end.
struct Trace {
  std::vector<std::string> events;
  std::map<uint64_t, std::string> content;
  std::string out;
  GHSRV_EngineCloseState state = GHSRV_ENGINE_OPEN;

  bool operator==(const Trace & o) const {
    return events == o.events && content == o.content && out == o.out &&
        state == o.state;
  }
};

std::string Describe(const Event & ev) {
  std::string d = std::to_string(static_cast<int>(ev.type)) + "@" +
      std::to_string(ev.exchange) + " " + ev.method + " " + ev.scheme + " " +
      ev.authority + " " + ev.target;
  for (const auto & kv : ev.fields) {
    d += " " + kv.first + "=" + kv.second;
  }
  return d;
}

// The application: it reads each request's content when @p reads, and
// answers each request with an empty 200 at its end; when it does not read,
// it answers at the head, leaving the content to be drained.
void Drive(Conn & c, const std::vector<Event> & evs, bool reads, Trace * t) {
  for (const Event & ev : evs) {
    if (ev.type == GHSRV_ENGINE_EVENT_BODY) {
      t->content[ev.exchange] += ev.data;
      if (reads) {
        EXPECT_EQ(ghsrv_engine_consume(c.e, c.now, ev.exchange, ev.data.size()),
            GHSRV_OK);
      }
      continue;
    }
    t->events.push_back(Describe(ev));
    if (ev.type == GHSRV_ENGINE_EVENT_HEAD && !reads) {
      EXPECT_EQ(c.Respond(ev.exchange, 200, 1), GHSRV_OK);
    }
    if (ev.type == GHSRV_ENGINE_EVENT_END && reads) {
      EXPECT_EQ(c.Respond(ev.exchange, 200, 1), GHSRV_OK);
    }
  }
  t->out += c.Out();
}

// Feeds @p bytes cut once at @p cut (none when it is past the end), then
// the end of the stream.
Trace RunCut(const std::string & bytes, size_t cut, bool reads) {
  Conn c;
  Trace t;
  // The application acts on each event as it is reported, before the
  // engine reads on, as a driver calling it from its feed loop would.
  std::string held;
  auto step = [&](const std::string & more) {
    held += more;
    for (int guard = 0; guard < 10000; guard++) {
      size_t used = 0;
      GHSRV_EngineEvent ev;
      ASSERT_EQ(ghsrv_engine_feed(c.e, c.now, held.data(), held.size(), &used,
                    &ev),
          GHSRV_OK);
      // The event's content points into the bytes given: copied first.
      const Event copy = Copy(ev);
      held.erase(0, used);
      if (ev.type == GHSRV_ENGINE_EVENT_NONE) {
        return;
      }
      Drive(c, {copy}, reads, &t);
    }
  };
  if (cut < bytes.size()) {
    step(bytes.substr(0, cut));
    step(bytes.substr(cut));
  } else {
    step(bytes);
  }
  Drive(c, c.Finish(), reads, &t);
  t.state = c.State();
  return t;
}

std::string Show(const Trace & t) {
  std::string s;
  for (const std::string & e : t.events) {
    s += e + "\n";
  }
  for (const auto & kv : t.content) {
    s += "content " + std::to_string(kv.first) + ": " + kv.second + "\n";
  }
  return s + "state " + std::to_string(static_cast<int>(t.state)) + "\n" +
      t.out;
}

struct SplitFixture {
  const char * name;
  std::string bytes;
  bool reads;
};

}  // namespace

// Each fixture, cut at every byte position, does what it does uncut: the
// same events, the same content, the same bytes written, the same end.
TEST(H1Split, EveryCutGivesTheUncutResult) {
  const std::vector<SplitFixture> fixtures = {
      {"http2 preface", "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", true},
      {"crlf before a request", "\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n", true},
      {"drain then a request",
          "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n\r\nhello"
          "GET /b HTTP/1.1\r\nHost: a\r\n\r\n",
          false},
      {"chunked drain then a request",
          "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n"
          "3\r\nabc\r\n0\r\nX-T: 1\r\n\r\n"
          "GET /b HTTP/1.1\r\nHost: a\r\n\r\n",
          false},
      {"pipelined",
          "GET /a HTTP/1.1\r\nHost: a\r\n\r\nGET /b HTTP/1.1\r\nHost: a\r\n\r\n",
          true},
      {"chunked with trailers",
          "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n"
          "3;e=1\r\nabc\r\n2\r\nde\r\n0\r\nX-T: 1\r\n\r\n",
          true},
      {"length",
          "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\n\r\nwxyz",
          true},
      {"malformed after a request",
          "GET / HTTP/1.1\r\nHost: a\r\n\r\nGET / HTTP/1.1\r\nHost a\r\n\r\n",
          true},
  };
  for (const SplitFixture & f : fixtures) {
    const Trace whole = RunCut(f.bytes, f.bytes.size(), f.reads);
    EXPECT_FALSE(whole.out.empty() && whole.events.empty()) << f.name;
    for (size_t cut = 0; cut < f.bytes.size(); cut++) {
      const Trace part = RunCut(f.bytes, cut, f.reads);
      EXPECT_TRUE(part == whole) << f.name << " cut at " << cut << "\n"
                                 << Show(part) << "\n---\n" << Show(whole);
    }
  }
}
