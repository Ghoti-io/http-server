/**
 * @file
 *
 * The connection layer: the request object over the HTTP/1.1 engine, the
 * application's calls on the connection's thread and from others, and where
 * their outcomes are reported. Driven byte by byte, with a real event loop
 * carrying the posts.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include <ghoti.io/http-server/http-server.h>

#include "../../src/session/session_internal.h"
#include "../h2_rig.h"

#include <ghoti.io/cutil/thread.h>

#include <atomic>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <string>
#include <thread>
#include <vector>

namespace {

constexpr int64_t kWall = 784111777;

// Counts allocations and frees, and can be told to refuse the Nth.
struct Counting {
  GHSRV_Allocator allocator;
  std::atomic<size_t> allocations{0};
  std::atomic<size_t> frees{0};
  std::atomic<long> fail_at{-1};

  bool Refuse() {
    long at = fail_at.load();
    if (at < 0) {
      return false;
    }
    return static_cast<long>(allocations.load()) == at;
  }
};
void * CountingMalloc(void * ctx, size_t size) {
  Counting * c = static_cast<Counting *>(ctx);
  if (c->Refuse()) {
    c->fail_at = -1;
    return nullptr;
  }
  c->allocations++;
  return std::malloc(size == 0 ? 1 : size);
}
void * CountingCalloc(void * ctx, size_t n, size_t size) {
  Counting * c = static_cast<Counting *>(ctx);
  if (c->Refuse()) {
    c->fail_at = -1;
    return nullptr;
  }
  c->allocations++;
  return std::calloc(n == 0 ? 1 : n, size == 0 ? 1 : size);
}
void * CountingRealloc(void * ctx, void * p, size_t size) {
  Counting * c = static_cast<Counting *>(ctx);
  if (c->Refuse()) {
    c->fail_at = -1;
    return nullptr;
  }
  if (p == nullptr) {
    c->allocations++;
  }
  return std::realloc(p, size == 0 ? 1 : size);
}
void CountingFree(void * ctx, void * p) {
  if (p != nullptr) {
    static_cast<Counting *>(ctx)->frees++;
  }
  std::free(p);
}

// A connection's session over a loop, with a clock the test moves. The
// handler keeps every request it is given, holding the reference it came
// with, unless the test sets its own.
struct Server {
  Counting counting;
  GCU_Loop * loop = nullptr;
  GHSRV_Session * s = nullptr;
  // Above every timer's period, as in the engine's tests.
  uint64_t now = 1000000;
  int64_t wall = kWall;
  std::vector<GHSRV_Request *> got;
  std::function<void(GHSRV_Request *)> on_request;
  int wakes = 0;

  // Whether the memory budget reads as pressed.
  bool pressed = false;

  explicit Server(GHSRV_Limits * limits = nullptr,
      GHSRV_Timeouts * timeouts = nullptr,
      GHSRV_EngineKind kind = GHSRV_ENGINE_HTTP1) {
    counting.allocator.ctx = &counting;
    counting.allocator.malloc_fn = CountingMalloc;
    counting.allocator.calloc_fn = CountingCalloc;
    counting.allocator.realloc_fn = CountingRealloc;
    counting.allocator.free_fn = CountingFree;
    EXPECT_EQ(gcu_loop_create(&loop, nullptr), GCU_LOOP_OK);
    GHSRV_SessionConfig c{};
    c.kind = kind;
    c.pressed = [](void * u) {
      return static_cast<Server *>(u)->pressed ? 1 : 0;
    };
    c.pressed_user = this;
    c.limits = limits;
    c.timeouts = timeouts;
    c.allocator = &counting.allocator;
    c.loop = loop;
    c.handler = [](GHSRV_Request * r, void * u) {
      Server * self = static_cast<Server *>(u);
      if (self->on_request) {
        self->on_request(r);
      } else {
        self->got.push_back(r);
      }
    };
    c.handler_user = this;
    c.now_ms = [](void * u) { return static_cast<Server *>(u)->now; };
    c.unix_s = [](void * u) { return static_cast<Server *>(u)->wall; };
    c.clock_user = this;
    c.wake = [](void * u) { static_cast<Server *>(u)->wakes++; };
    c.wake_user = this;
    EXPECT_EQ(ghsrv_session_create(&c, &s), GHSRV_OK);
  }

  ~Server() {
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
  std::string Out() {
    size_t n = 0;
    const uint8_t * p = ghsrv_session_output(s, &n);
    std::string out(reinterpret_cast<const char *>(p), n);
    if (n > 0) {
      EXPECT_EQ(ghsrv_session_output_consume(s, n), GHSRV_OK);
    }
    return out;
  }

  // Runs what was posted to the loop until nothing is.
  void Spin() {
    for (int i = 0; i < 100 && gcu_loop_pending(loop) > 0; i++) {
      gcu_loop_run_once(loop, 0);
    }
  }

  void Tick(uint64_t to) {
    now = to;
    ASSERT_EQ(ghsrv_session_tick(s), GHSRV_OK);
  }
};

void SpinLoop(GCU_Loop * loop) {
  for (int i = 0; i < 100 && gcu_loop_pending(loop) > 0; i++) {
    gcu_loop_run_once(loop, 0);
  }
}

bool Has(const std::string & s, const std::string & part) {
  return s.find(part) != std::string::npos;
}

std::string StatusLine(const std::string & out) {
  return out.substr(0, out.find("\r\n"));
}

GHSRV_ResponseHead Head(uint16_t status) {
  GHSRV_ResponseHead h{};
  h.status = status;
  return h;
}

GHSRV_ResponseHead Sized(uint16_t status, uint64_t length) {
  GHSRV_ResponseHead h = Head(status);
  h.declares_length = 1;
  h.content_length = length;
  return h;
}

// What a completion reported, and on which thread.
struct Outcome {
  std::atomic<int> calls{0};
  std::atomic<int> result{-1};
  GCU_Thread thread = 0;
};

GHSRV_Completion Report(Outcome * o, GCU_Loop * loop = nullptr) {
  GHSRV_Completion c{};
  c.fn = [](GHSRV_Request *, GHSRV_Result r, void * u) {
    Outcome * o = static_cast<Outcome *>(u);
    o->thread = gcu_thread_get_current_id();
    o->result = r;
    o->calls++;
  };
  c.user_data = o;
  c.loop = loop;
  return c;
}

// What reads delivered.
struct Reads {
  std::string content;
  int calls = 0;
  int ended = 0;
  GHSRV_Result last = GHSRV_OK;
};

GHSRV_Result Read(GHSRV_Request * r, Reads * into) {
  return ghsrv_request_read(
      r,
      [](GHSRV_Request *, GHSRV_Result result, const uint8_t * data,
          size_t len, int end, void * u) {
        Reads * reads = static_cast<Reads *>(u);
        reads->calls++;
        reads->last = result;
        reads->content.append(reinterpret_cast<const char *>(data), len);
        reads->ended += end != 0;
      },
      into, nullptr);
}

const char kGet[] = "GET /a?b HTTP/1.1\r\nHost: example.com\r\n\r\n";

}  // namespace

// A request canceled under the handler stays valid until the handler lets
// it go, and every call on it then reports CANCELLED.
//
// First in this program: a defect that frees a held request makes every test
// that lets one go free it twice, and the program can abort in one of those
// before it reaches this one.
TEST(Session, ARequestHeldByTheHandlerIsNotFreedUnderIt) {
  Server srv;
  srv.In(kGet);
  ASSERT_EQ(srv.got.size(), 1u);
  GHSRV_Request * r = srv.got[0];
  const size_t frees_before = srv.counting.frees.load();
  ghsrv_session_destroy(srv.s);
  srv.s = nullptr;
  srv.Spin();
  // The session's memory and the engine's went; the request's two blocks
  // (the object and its head) did not. Asserted before the request is
  // touched again, so that a request freed under its holder fails here.
  EXPECT_GT(srv.counting.frees.load(), frees_before);
  const size_t held =
      srv.counting.allocations.load() - srv.counting.frees.load();
  if (held != 2u) {
    // A request that was freed under its holder is not released again when
    // the test gives up: the second free would abort the program before the
    // failure is read.
    srv.got.clear();
  }
  ASSERT_EQ(held, 2u);
  const GHSRV_ResponseHead head = Head(200);
  EXPECT_EQ(ghsrv_request_respond(r, &head, 1, nullptr), GHSRV_ERR_CANCELLED);
  EXPECT_EQ(ghsrv_request_write(r, "x", 1, 1, nullptr), GHSRV_ERR_CANCELLED);
  Reads reads;
  EXPECT_EQ(Read(r, &reads), GHSRV_ERR_CANCELLED);
  EXPECT_NE(ghsrv_request_head(r), nullptr);
  srv.got.clear();
  ghsrv_request_release(r);
  srv.Spin();
  EXPECT_EQ(srv.counting.allocations.load(), srv.counting.frees.load());
}

// ---- Requests --------------------------------------------------------------

// The handler gets the request with its head, its version, and one
// reference; the response it writes reaches the peer.
TEST(Session, HandsEachRequestToTheHandler) {
  Server srv;
  srv.In(kGet);
  ASSERT_EQ(srv.got.size(), 1u);
  GHSRV_Request * r = srv.got[0];
  const GHSRV_RequestHead * h = ghsrv_request_head(r);
  ASSERT_NE(h, nullptr);
  EXPECT_EQ(std::string(h->method, h->method_len), "GET");
  EXPECT_EQ(std::string(h->target, h->target_len), "/a?b");
  EXPECT_EQ(std::string(h->authority, h->authority_len), "example.com");
  ASSERT_EQ(h->field_count, 1u);
  EXPECT_EQ(std::string(h->fields[0].name, h->fields[0].name_len), "Host");
  unsigned major = 0;
  unsigned minor = 9;
  EXPECT_EQ(ghsrv_request_version(r, &major, &minor), GHSRV_OK);
  EXPECT_EQ(major, 1u);
  EXPECT_EQ(minor, 1u);

  const GHSRV_ResponseHead head = Sized(200, 2);
  EXPECT_EQ(ghsrv_request_respond(r, &head, 0, nullptr), GHSRV_OK);
  EXPECT_EQ(ghsrv_request_write(r, "hi", 2, 1, nullptr), GHSRV_OK);
  std::string out = srv.Out();
  EXPECT_EQ(StatusLine(out), "HTTP/1.1 200 OK");
  EXPECT_TRUE(Has(out, "Content-Length: 2\r\n"));
  EXPECT_EQ(out.substr(out.size() - 2), "hi");
  EXPECT_EQ(ghsrv_session_close_state(srv.s), GHSRV_ENGINE_OPEN);
}

// The head stays readable however long the application holds the request,
// even after the connection is gone.
TEST(Session, TheHeadOutlivesTheConnection) {
  Server srv;
  srv.In(kGet);
  ASSERT_EQ(srv.got.size(), 1u);
  ghsrv_session_destroy(srv.s);
  srv.s = nullptr;
  const GHSRV_RequestHead * h = ghsrv_request_head(srv.got[0]);
  ASSERT_NE(h, nullptr);
  EXPECT_EQ(std::string(h->target, h->target_len), "/a?b");
}

// Pipelined requests reach the handler one at a time, each after the
// response before it ended.
TEST(Session, PipelinedRequestsAreHandedOverInTurn) {
  Server srv;
  srv.In(std::string(kGet) + "GET /second HTTP/1.1\r\nHost: h\r\n\r\n");
  ASSERT_EQ(srv.got.size(), 1u);
  EXPECT_FALSE(ghsrv_session_wants_read(srv.s));
  const GHSRV_ResponseHead head = Sized(200, 0);
  ASSERT_EQ(ghsrv_request_respond(srv.got[0], &head, 1, nullptr), GHSRV_OK);
  ASSERT_EQ(srv.got.size(), 2u);
  const GHSRV_RequestHead * h = ghsrv_request_head(srv.got[1]);
  EXPECT_EQ(std::string(h->target, h->target_len), "/second");
  ASSERT_EQ(ghsrv_request_respond(srv.got[1], &head, 1, nullptr), GHSRV_OK);
  std::string out = srv.Out();
  EXPECT_EQ(out.find("HTTP/1.1 200"), 0u);
  EXPECT_NE(out.find("HTTP/1.1 200", 1), std::string::npos);
  EXPECT_TRUE(ghsrv_session_wants_read(srv.s));
}

// ---- Content ---------------------------------------------------------------

TEST(Session, ContentIsDeliveredToARead) {
  Server srv;
  srv.In("POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\n\r\nhello");
  ASSERT_EQ(srv.got.size(), 1u);
  Reads reads;
  ASSERT_EQ(Read(srv.got[0], &reads), GHSRV_OK);
  // Reported on the loop, never from inside the call.
  EXPECT_EQ(reads.calls, 0);
  srv.Spin();
  EXPECT_EQ(reads.calls, 1);
  EXPECT_EQ(reads.content, "hello");
  EXPECT_EQ(reads.ended, 1);
}

// A read waiting when content arrives gets it then, and one read at a time
// may wait.
TEST(Session, AWaitingReadGetsContentAsItArrives) {
  Server srv;
  srv.In("POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 6\r\n\r\n");
  ASSERT_EQ(srv.got.size(), 1u);
  Reads reads;
  ASSERT_EQ(Read(srv.got[0], &reads), GHSRV_OK);
  EXPECT_EQ(Read(srv.got[0], &reads), GHSRV_ERR_INVALID);
  srv.In("abc");
  srv.Spin();
  EXPECT_EQ(reads.content, "abc");
  EXPECT_EQ(reads.ended, 0);
  ASSERT_EQ(Read(srv.got[0], &reads), GHSRV_OK);
  srv.In("def");
  srv.Spin();
  EXPECT_EQ(reads.content, "abcdef");
  EXPECT_EQ(reads.ended, 1);
}

// Chunked content with trailers: the trailers are there once the end is.
TEST(Session, TrailersArriveWithTheEnd) {
  Server srv;
  srv.In("POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n"
         "3\r\nabc\r\n0\r\nX-Sum: 7\r\n\r\n");
  ASSERT_EQ(srv.got.size(), 1u);
  Reads reads;
  ASSERT_EQ(Read(srv.got[0], &reads), GHSRV_OK);
  srv.Spin();
  EXPECT_EQ(reads.content, "abc");
  EXPECT_EQ(reads.ended, 1);
  size_t n = 0;
  const GHSRV_Field * t = ghsrv_request_trailers(srv.got[0], &n);
  ASSERT_EQ(n, 1u);
  EXPECT_EQ(std::string(t[0].name, t[0].name_len), "X-Sum");
  EXPECT_EQ(std::string(t[0].value, t[0].value_len), "7");
}

// The first read is what sends 100 (Continue) to a client waiting for it.
TEST(Session, TheFirstReadSendsHundred) {
  Server srv;
  Reads reads;
  srv.on_request = [&](GHSRV_Request * r) {
    srv.got.push_back(r);
    EXPECT_EQ(srv.Out(), "");
    ASSERT_EQ(Read(r, &reads), GHSRV_OK);
  };
  srv.In("POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 2\r\n"
         "Expect: 100-continue\r\n\r\n");
  ASSERT_EQ(srv.got.size(), 1u);
  EXPECT_EQ(srv.Out(), "HTTP/1.1 100 Continue\r\n\r\n");
  srv.In("ok");
  srv.Spin();
  EXPECT_EQ(reads.content, "ok");
}

// A handler that returns without a final response and without reading has
// not refused the content: the 100 goes out then, once, so a client waiting
// for it is not left to its own timeout (RFC 9110 section 10.1.1).
TEST(Session, AHandlerThatReturnsSendsHundred) {
  Server srv;
  srv.In("POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 2\r\n"
         "Expect: 100-continue\r\n\r\n");
  ASSERT_EQ(srv.got.size(), 1u);
  EXPECT_EQ(srv.Out(), "HTTP/1.1 100 Continue\r\n\r\n");
  Reads reads;
  ASSERT_EQ(Read(srv.got[0], &reads), GHSRV_OK);
  EXPECT_EQ(srv.Out(), "");
  srv.In("ok");
  srv.Spin();
  EXPECT_EQ(reads.content, "ok");
}

// A request with no content needs no 100, whatever it expects.
TEST(Session, NoHundredForARequestWithNoContent) {
  Server srv;
  srv.In("GET / HTTP/1.1\r\nHost: h\r\nExpect: 100-continue\r\n\r\n");
  ASSERT_EQ(srv.got.size(), 1u);
  EXPECT_EQ(srv.Out(), "");
}

// A handler that answers before returning sends no 100: the final response
// refuses the content instead.
TEST(Session, AHandlerThatAnswersSendsNoHundred) {
  Server srv;
  srv.on_request = [&](GHSRV_Request * r) {
    srv.got.push_back(r);
    const GHSRV_ResponseHead h = Head(413);
    ASSERT_EQ(ghsrv_request_respond(r, &h, 1, nullptr), GHSRV_OK);
  };
  srv.In("POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 2\r\n"
         "Expect: 100-continue\r\n\r\n");
  std::string out = srv.Out();
  EXPECT_EQ(StatusLine(out), "HTTP/1.1 413 Content Too Large");
  EXPECT_FALSE(Has(out, "100 Continue"));
  EXPECT_TRUE(Has(out, "Connection: close\r\n"));
}

// The calendar is read again for each response: a new one is the next
// response's Date.
TEST(Session, DateFollowsTheCalendar) {
  Server srv;
  srv.In("GET / HTTP/1.1\r\nHost: h\r\n\r\n");
  ASSERT_EQ(srv.got.size(), 1u);
  GHSRV_ResponseHead h = Head(204);
  ASSERT_EQ(ghsrv_request_respond(srv.got[0], &h, 1, nullptr), GHSRV_OK);
  EXPECT_TRUE(Has(srv.Out(), "Date: Sun, 06 Nov 1994 08:49:37 GMT\r\n"));
  srv.wall = kWall + 61;
  srv.In("GET / HTTP/1.1\r\nHost: h\r\n\r\n");
  ASSERT_EQ(srv.got.size(), 2u);
  ASSERT_EQ(ghsrv_request_respond(srv.got[1], &h, 1, nullptr), GHSRV_OK);
  EXPECT_TRUE(Has(srv.Out(), "Date: Sun, 06 Nov 1994 08:50:38 GMT\r\n"));
}

// Content not taken holds the peer back: the session stops reading at the
// engine's unread bound, and taking it lets the peer go on.
TEST(Session, ContentNotTakenStopsTheReading) {
  GHSRV_Limits limits;
  ghsrv_limits_default(&limits);
  limits.h1_max_unread_body_bytes = 4;
  Server srv(&limits);
  srv.In("POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 10\r\n\r\n"
         "0123456789");
  ASSERT_EQ(srv.got.size(), 1u);
  EXPECT_FALSE(ghsrv_session_wants_read(srv.s));
  Reads reads;
  for (int i = 0; i < 10 && reads.ended == 0; i++) {
    ASSERT_EQ(Read(srv.got[0], &reads), GHSRV_OK);
    srv.Spin();
    EXPECT_LE(reads.content.size(), static_cast<size_t>(4 * (i + 1)));
  }
  EXPECT_EQ(reads.content, "0123456789");
  EXPECT_EQ(reads.ended, 1);
}

// ---- Calls and their completions ---------------------------------------------

// On the connection's thread a call runs at once, and its completion is
// posted to the loop, not run inside the call.
TEST(Session, ACompletionIsPostedNotRunInline) {
  Server srv;
  srv.In(kGet);
  Outcome o;
  const GHSRV_Completion done = Report(&o);
  const GHSRV_ResponseHead head = Sized(200, 0);
  ASSERT_EQ(ghsrv_request_respond(srv.got[0], &head, 1, &done), GHSRV_OK);
  EXPECT_TRUE(Has(srv.Out(), "HTTP/1.1 200 OK"));
  EXPECT_EQ(o.calls.load(), 0);
  srv.Spin();
  EXPECT_EQ(o.calls.load(), 1);
  EXPECT_EQ(o.result.load(), GHSRV_OK);
}

// A completion goes to the loop the caller chose.
TEST(Session, ACompletionRunsOnTheChosenLoop) {
  Server srv;
  GCU_Loop * other = nullptr;
  ASSERT_EQ(gcu_loop_create(&other, nullptr), GCU_LOOP_OK);
  srv.In(kGet);
  Outcome o;
  const GHSRV_Completion done = Report(&o, other);
  const GHSRV_ResponseHead head = Sized(200, 0);
  ASSERT_EQ(ghsrv_request_respond(srv.got[0], &head, 1, &done), GHSRV_OK);
  srv.Spin();
  EXPECT_EQ(o.calls.load(), 0);
  SpinLoop(other);
  EXPECT_EQ(o.calls.load(), 1);
  gcu_loop_destroy(other);
}

// A call from another thread is carried to the connection's thread: the
// engine is not touched until the loop runs it, and the outcome comes back
// as a completion.
TEST(Session, ACallFromAnotherThreadRunsOnTheConnectionsThread) {
  Server srv;
  srv.In(kGet);
  ASSERT_EQ(srv.got.size(), 1u);
  GHSRV_Request * r = srv.got[0];
  Outcome responded;
  Outcome wrote;
  GHSRV_Result a = GHSRV_ERR_INTERNAL;
  GHSRV_Result b = GHSRV_ERR_INTERNAL;
  std::thread worker([&] {
    const GHSRV_Completion d1 = Report(&responded);
    const GHSRV_Completion d2 = Report(&wrote);
    const GHSRV_ResponseHead head = Sized(200, 3);
    a = ghsrv_request_respond(r, &head, 0, &d1);
    b = ghsrv_request_write(r, "abc", 3, 1, &d2);
  });
  worker.join();
  EXPECT_EQ(a, GHSRV_OK);
  EXPECT_EQ(b, GHSRV_OK);
  // Queued, not run: nothing has reached the engine.
  EXPECT_EQ(srv.Out(), "");
  EXPECT_EQ(responded.calls.load(), 0);
  srv.Spin();
  std::string out = srv.Out();
  EXPECT_EQ(StatusLine(out), "HTTP/1.1 200 OK");
  EXPECT_EQ(out.substr(out.size() - 3), "abc");
  EXPECT_EQ(responded.result.load(), GHSRV_OK);
  EXPECT_EQ(wrote.result.load(), GHSRV_OK);
  EXPECT_EQ(responded.thread, gcu_thread_get_current_id());
  EXPECT_GT(srv.wakes, 0);
}

// From another thread a call that fails still returns OK, having been
// queued; the failure is its completion's. (Content before a head.)
TEST(Session, AFailureFromAnotherThreadIsReportedByTheCompletion) {
  Server srv;
  srv.In(kGet);
  GHSRV_Request * r = srv.got[0];
  Outcome o;
  GHSRV_Result a = GHSRV_ERR_INTERNAL;
  std::thread worker([&] {
    const GHSRV_Completion done = Report(&o);
    a = ghsrv_request_write(r, "early", 5, 1, &done);
  });
  worker.join();
  EXPECT_EQ(a, GHSRV_OK);
  srv.Spin();
  EXPECT_EQ(o.calls.load(), 1);
  EXPECT_EQ(o.result.load(), GHSRV_ERR_INVALID);
}

// Once the library has let go of a request (its response ended, or it was
// canceled), the connection's loop may be destroyed at any moment, so a
// call from another thread is never posted to it: it fails at once, as it
// would on the connection's thread, and no completion follows. Before, it
// was posted to whatever the request's loop pointer named, which after the
// server's own threads had finished was freed memory.
TEST(Session, ACallAfterTheLibraryLetGoFailsAtOnceFromAnyThread) {
  Server srv;
  srv.In(kGet);
  srv.In(kGet);
  ASSERT_EQ(srv.got.size(), 1u);
  GHSRV_Request * ended = srv.got[0];
  const GHSRV_ResponseHead head = Sized(200, 0);
  ASSERT_EQ(ghsrv_request_respond(ended, &head, 1, nullptr), GHSRV_OK);
  srv.Out();
  srv.Spin();
  ASSERT_EQ(srv.got.size(), 2u);
  GHSRV_Request * canceled = srv.got[1];
  ghsrv_session_destroy(srv.s);
  srv.s = nullptr;
  Outcome o;
  GHSRV_Result a = GHSRV_ERR_INTERNAL;
  GHSRV_Result b = GHSRV_ERR_INTERNAL;
  GHSRV_Result c = GHSRV_ERR_INTERNAL;
  std::thread worker([&] {
    const GHSRV_Completion done = Report(&o);
    a = ghsrv_request_write(ended, "late", 4, 1, &done);
    b = ghsrv_request_respond(canceled, &head, 1, &done);
    c = ghsrv_request_read(canceled,
        [](GHSRV_Request *, GHSRV_Result, const uint8_t *, size_t, int,
            void *) { ADD_FAILURE() << "a read callback ran"; },
        nullptr, nullptr);
  });
  worker.join();
  EXPECT_EQ(a, GHSRV_ERR_INVALID);
  EXPECT_EQ(b, GHSRV_ERR_CANCELLED);
  EXPECT_EQ(c, GHSRV_ERR_CANCELLED);
  EXPECT_EQ(gcu_loop_pending(srv.loop), 0u);
  srv.Spin();
  EXPECT_EQ(o.calls.load(), 0);
}

// The content held for a request, delivered and arrived, is bounded by the
// unread limit, and so is each of its two buffers.
TEST(Session, ContentBuffersStayWithinTheUnreadBound) {
  GHSRV_Limits limits;
  ghsrv_limits_default(&limits);
  limits.h1_max_unread_body_bytes = 1000;
  Server srv(&limits);
  srv.In("POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 3000\r\n\r\n" +
      std::string(1000, 'a'));
  ASSERT_EQ(srv.got.size(), 1u);
  GHSRV_Request * r = srv.got[0];
  Reads reads;
  for (int i = 0; i < 3; i++) {
    ASSERT_EQ(Read(r, &reads), GHSRV_OK);
    srv.Spin();
    srv.In(std::string(1000, 'b'));
    EXPECT_LE(r->body_cap, size_t{1000}) << i;
    EXPECT_LE(r->slice_cap, size_t{1000}) << i;
    EXPECT_LE(r->body_len + r->slice_len, size_t{1000}) << i;
  }
}

// ---- Each call from another thread -----------------------------------------

// Runs @p fn on a thread of its own, to its end.
void OffThread(const std::function<void()> & fn) {
  std::thread worker(fn);
  worker.join();
}

TEST(Session, AReadFromAnotherThreadIsDeliveredOnTheConnectionsThread) {
  Server srv;
  srv.In("POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 2\r\n\r\nok");
  ASSERT_EQ(srv.got.size(), 1u);
  GHSRV_Request * r = srv.got[0];
  struct Seen {
    Reads reads;
    GCU_Thread thread = 0;
  } seen;
  GHSRV_Result a = GHSRV_ERR_INTERNAL;
  OffThread([&] {
    a = ghsrv_request_read(
        r,
        [](GHSRV_Request *, GHSRV_Result result, const uint8_t * data,
            size_t len, int end, void * u) {
          Seen * s = static_cast<Seen *>(u);
          s->thread = gcu_thread_get_current_id();
          s->reads.last = result;
          s->reads.content.append(reinterpret_cast<const char *>(data), len);
          s->reads.ended += end != 0;
          s->reads.calls++;
        },
        &seen, nullptr);
  });
  EXPECT_EQ(a, GHSRV_OK);
  EXPECT_EQ(seen.reads.calls, 0);
  srv.Spin();
  EXPECT_EQ(seen.reads.calls, 1);
  EXPECT_EQ(seen.reads.last, GHSRV_OK);
  EXPECT_EQ(seen.reads.content, "ok");
  EXPECT_EQ(seen.reads.ended, 1);
  EXPECT_EQ(seen.thread, gcu_thread_get_current_id());
}

TEST(Session, FinishFromAnotherThreadEndsTheResponse) {
  Server srv;
  srv.In(kGet);
  GHSRV_Request * r = srv.got[0];
  const GHSRV_ResponseHead head = Head(200);
  ASSERT_EQ(ghsrv_request_respond(r, &head, 0, nullptr), GHSRV_OK);
  srv.Out();
  Outcome o;
  OffThread([&] {
    const GHSRV_Field t = {"X-Sum", 5, "1", 1};
    const GHSRV_Completion done = Report(&o);
    EXPECT_EQ(ghsrv_request_finish(r, &t, 1, &done), GHSRV_OK);
  });
  EXPECT_EQ(srv.Out(), "");
  srv.Spin();
  EXPECT_EQ(srv.Out(), "0\r\nX-Sum: 1\r\n\r\n");
  EXPECT_EQ(o.result.load(), GHSRV_OK);
  EXPECT_EQ(o.thread, gcu_thread_get_current_id());
}

TEST(Session, AbortFromAnotherThreadClosesWithoutAResponse) {
  Server srv;
  srv.In(kGet);
  GHSRV_Request * r = srv.got[0];
  Outcome o;
  OffThread([&] {
    const GHSRV_Completion done = Report(&o);
    EXPECT_EQ(ghsrv_request_abort(r, &done), GHSRV_OK);
  });
  EXPECT_EQ(ghsrv_session_close_state(srv.s), GHSRV_ENGINE_OPEN);
  srv.Spin();
  EXPECT_EQ(srv.Out(), "");
  EXPECT_EQ(o.result.load(), GHSRV_OK);
  EXPECT_NE(ghsrv_session_close_state(srv.s), GHSRV_ENGINE_OPEN);
}

TEST(Session, AReleaseFromAnotherThreadWithoutAResponseIs500) {
  Server srv;
  srv.In(kGet);
  GHSRV_Request * r = srv.got[0];
  srv.got.clear();
  OffThread([&] { ghsrv_request_release(r); });
  EXPECT_EQ(srv.Out(), "");
  srv.Spin();
  std::string out = srv.Out();
  EXPECT_EQ(StatusLine(out), "HTTP/1.1 500 Internal Server Error");
  EXPECT_TRUE(Has(out, "Connection: close\r\n"));
}

// What a write copies is the caller's to change once the call returns.
TEST(Session, AWriteFromAnotherThreadIsCopiedAtTheCall) {
  Server srv;
  srv.In(kGet);
  GHSRV_Request * r = srv.got[0];
  const GHSRV_ResponseHead head = Sized(200, 4);
  ASSERT_EQ(ghsrv_request_respond(r, &head, 0, nullptr), GHSRV_OK);
  char buf[] = "abcd";
  OffThread([&] {
    EXPECT_EQ(ghsrv_request_write(r, buf, 4, 1, nullptr), GHSRV_OK);
    std::memcpy(buf, "WXYZ", 4);
  });
  srv.Spin();
  std::string out = srv.Out();
  EXPECT_EQ(out.substr(out.size() - 4), "abcd");
}

// Handed-over content from another thread is released once, on the
// connection's thread: after the engine took it, or, when the call fails
// there, at its failure, since the call was accepted and the content is the
// library's from then on.
TEST(Session, HandedOverFromAnotherThreadIsReleasedOnTheConnectionsThread) {
  for (bool refused : {false, true}) {
    Server srv;
    srv.In(kGet);
    GHSRV_Request * r = srv.got[0];
    if (!refused) {
      const GHSRV_ResponseHead head = Sized(200, 6);
      ASSERT_EQ(ghsrv_request_respond(r, &head, 0, nullptr), GHSRV_OK);
    }
    static char body[] = "handed";
    struct Released {
      int count = 0;
      GCU_Thread thread = 0;
    } released;
    Outcome o;
    OffThread([&] {
      const GHSRV_Completion done = Report(&o);
      EXPECT_EQ(ghsrv_request_write_handover(
                    r, body, 6, 1,
                    [](void *, void * u) {
                      Released * rel = static_cast<Released *>(u);
                      rel->count++;
                      rel->thread = gcu_thread_get_current_id();
                    },
                    &released, &done),
          GHSRV_OK);
    });
    EXPECT_EQ(released.count, 0) << refused;
    srv.Spin();
    EXPECT_EQ(released.count, 1) << refused;
    EXPECT_EQ(released.thread, gcu_thread_get_current_id()) << refused;
    EXPECT_EQ(o.result.load(), refused ? GHSRV_ERR_INVALID : GHSRV_OK)
        << refused;
    if (!refused) {
      std::string out = srv.Out();
      EXPECT_EQ(out.substr(out.size() - 6), "handed");
    }
  }
}

// A call from another thread, queued, on a request canceled before the
// call runs, reports the cancellation through its completion.
TEST(Session, ACancellationReachesAnotherThreadsCompletion) {
  GHSRV_Timeouts t;
  ghsrv_timeouts_default(&t);
  Server srv(nullptr, &t);
  srv.In("POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 10\r\n\r\nab");
  GHSRV_Request * r = srv.got[0];
  Outcome o;
  OffThread([&] {
    const GHSRV_Completion done = Report(&o);
    const GHSRV_ResponseHead head = Head(200);
    EXPECT_EQ(ghsrv_request_respond(r, &head, 1, &done), GHSRV_OK);
  });
  // The body stalls before the queued call runs: the exchange is canceled,
  // 408 and close.
  srv.Tick(srv.now + 30000);
  EXPECT_EQ(StatusLine(srv.Out()), "HTTP/1.1 408 Request Timeout");
  srv.Spin();
  EXPECT_EQ(o.calls.load(), 1);
  EXPECT_EQ(o.result.load(), GHSRV_ERR_CANCELLED);
  EXPECT_EQ(o.thread, gcu_thread_get_current_id());
}

// Content handed over is released once the engine has taken it, on the
// connection's thread; content of a refused call stays the caller's.
TEST(Session, HandedOverContentIsReleasedOnce) {
  Server srv;
  srv.In(kGet);
  GHSRV_Request * r = srv.got[0];
  static char body[] = "handed";
  int released = 0;
  const GHSRV_ReleaseFn release = [](void * data, void * u) {
    EXPECT_EQ(data, static_cast<void *>(body));
    (*static_cast<int *>(u))++;
  };
  EXPECT_EQ(ghsrv_request_write_handover(
                r, body, 6, 1, release, &released, nullptr),
      GHSRV_ERR_INVALID);
  EXPECT_EQ(released, 0);
  const GHSRV_ResponseHead head = Sized(200, 6);
  ASSERT_EQ(ghsrv_request_respond(r, &head, 0, nullptr), GHSRV_OK);
  ASSERT_EQ(ghsrv_request_write_handover(
                r, body, 6, 1, release, &released, nullptr),
      GHSRV_OK);
  EXPECT_EQ(released, 1);
  std::string out = srv.Out();
  EXPECT_EQ(out.substr(out.size() - 6), "handed");
  srv.Spin();
  EXPECT_EQ(released, 1);
}

// Content past the output bound waits in order and is written as the peer
// takes the output; its completion comes once all of it is taken.
TEST(Session, ContentWaitsForRoomInTheOutput) {
  GHSRV_Limits limits;
  ghsrv_limits_default(&limits);
  limits.output_max_bytes = 512;
  Server srv(&limits);
  srv.In(kGet);
  GHSRV_Request * r = srv.got[0];
  const std::string big(2000, 'x');
  Outcome first;
  Outcome second;
  const GHSRV_Completion d1 = Report(&first);
  const GHSRV_Completion d2 = Report(&second);
  const GHSRV_ResponseHead h1 = Sized(200, 2001);
  ASSERT_EQ(ghsrv_request_respond(r, &h1, 0, nullptr),
      GHSRV_OK);
  ASSERT_EQ(ghsrv_request_write(r, big.data(), big.size(), 0, &d1), GHSRV_OK);
  ASSERT_EQ(ghsrv_request_write(r, "y", 1, 1, &d2), GHSRV_OK);
  srv.Spin();
  EXPECT_EQ(first.calls.load(), 0);
  std::string out;
  for (int i = 0; i < 20; i++) {
    out += srv.Out();
    srv.Spin();
  }
  EXPECT_EQ(first.result.load(), GHSRV_OK);
  EXPECT_EQ(second.result.load(), GHSRV_OK);
  EXPECT_EQ(out.substr(out.size() - 2001), big + "y");
}

// The peer closed its side and then stopped reading: the engine has closed
// with the response still to write, and the write rule still ends it when
// time passes. Before, a session that had seen the close stopped ticking, so
// the timer never ran and the connection's deadline stayed in the past.
TEST(Session, AClosedConnectionsOutputIsStillBoundedByTheWriteRule) {
  Server srv;
  srv.In(kGet);
  ASSERT_EQ(srv.got.size(), 1u);
  ASSERT_EQ(ghsrv_session_input_end(srv.s), GHSRV_OK);
  const std::string big(5000, 'x');
  const GHSRV_ResponseHead h = Sized(200, big.size());
  ASSERT_EQ(ghsrv_request_respond(srv.got[0], &h, 0, nullptr), GHSRV_OK);
  ASSERT_EQ(ghsrv_request_write(srv.got[0], big.data(), big.size(), 1,
                nullptr),
      GHSRV_OK);
  srv.Spin();
  ASSERT_EQ(ghsrv_session_close_state(srv.s), GHSRV_ENGINE_CLOSED);
  size_t pending = 0;
  (void)ghsrv_session_output(srv.s, &pending);
  ASSERT_GT(pending, 0u);
  const uint64_t at = ghsrv_session_next_deadline(srv.s);
  ASSERT_NE(at, GHSRV_DEADLINE_NONE);
  srv.Tick(at);
  EXPECT_EQ(ghsrv_session_close_state(srv.s), GHSRV_ENGINE_ABORTED);
  EXPECT_EQ(ghsrv_session_next_deadline(srv.s), GHSRV_DEADLINE_NONE);
}

// The finish ends the response, after the content queued before it.
TEST(Session, FinishSendsTrailersAfterTheContent) {
  Server srv;
  srv.In(kGet);
  GHSRV_Request * r = srv.got[0];
  const GHSRV_ResponseHead h2 = Head(200);
  ASSERT_EQ(ghsrv_request_respond(r, &h2, 0, nullptr), GHSRV_OK);
  ASSERT_EQ(ghsrv_request_write(r, "ab", 2, 0, nullptr), GHSRV_OK);
  const GHSRV_Field sum = {"X-Sum", 5, "3", 1};
  ASSERT_EQ(ghsrv_request_finish(r, &sum, 1, nullptr), GHSRV_OK);
  std::string out = srv.Out();
  EXPECT_TRUE(Has(out, "Transfer-Encoding: chunked\r\n"));
  EXPECT_TRUE(Has(out, "2\r\nab\r\n0\r\nX-Sum: 3\r\n\r\n"));
}

// ---- The application letting go ---------------------------------------------

// Released with no response: the client is told the server failed, and the
// connection closes after it.
TEST(Session, ReleasedWithoutAResponseIs500AndClose) {
  Server srv;
  srv.on_request = [](GHSRV_Request * r) { ghsrv_request_release(r); };
  srv.In(kGet);
  EXPECT_EQ(srv.Out(), "");
  srv.Spin();
  std::string out = srv.Out();
  EXPECT_EQ(StatusLine(out), "HTTP/1.1 500 Internal Server Error");
  EXPECT_TRUE(Has(out, "Connection: close\r\n"));
  EXPECT_EQ(ghsrv_session_close_state(srv.s), GHSRV_ENGINE_WRITE_DONE);
}

// The notice that the application let go cannot be posted: the connection
// finds the request at its next activity and answers it as the notice
// would have, 500 and close; nothing is left unanswered or leaked.
TEST(Session, AReleaseWhoseNoticeCannotBePostedIsFoundLater) {
  size_t allocations = 0;
  size_t frees = 0;
  {
    Server srv;
    srv.In(kGet);
    ASSERT_EQ(srv.got.size(), 1u);
    ghsrv_request_test_refuse_posts(1);
    ghsrv_request_release(srv.got[0]);
    ghsrv_request_test_refuse_posts(0);
    srv.got.clear();
    srv.Spin();
    EXPECT_EQ(srv.Out(), "");
    srv.Tick(srv.now + 1);
    std::string out = srv.Out();
    EXPECT_EQ(StatusLine(out), "HTTP/1.1 500 Internal Server Error");
    EXPECT_TRUE(Has(out, "Connection: close\r\n"));
    EXPECT_EQ(ghsrv_session_close_state(srv.s), GHSRV_ENGINE_WRITE_DONE);
    ghsrv_session_destroy(srv.s);
    srv.s = nullptr;
    srv.Spin();
    allocations = srv.counting.allocations.load();
    frees = srv.counting.frees.load();
  }
  EXPECT_EQ(allocations, frees);
}

// Released after the head: the response is cut off, never ended as if
// whole.
TEST(Session, ReleasedMidResponseCutsItOff) {
  Server srv;
  srv.In(kGet);
  GHSRV_Request * r = srv.got[0];
  srv.got.clear();
  const GHSRV_ResponseHead h3 = Head(200);
  ASSERT_EQ(ghsrv_request_respond(r, &h3, 0, nullptr), GHSRV_OK);
  ASSERT_EQ(ghsrv_request_write(r, "ab", 2, 0, nullptr), GHSRV_OK);
  ghsrv_request_release(r);
  srv.Spin();
  std::string out = srv.Out();
  EXPECT_TRUE(Has(out, "2\r\nab\r\n"));
  EXPECT_FALSE(Has(out, "0\r\n\r\n"));
  EXPECT_EQ(ghsrv_session_close_state(srv.s), GHSRV_ENGINE_CLOSED);
}

// Released after the response ended: nothing more happens, and the
// connection stays open for the next request.
TEST(Session, ReleasedAfterTheResponseChangesNothing) {
  Server srv;
  srv.In(kGet);
  GHSRV_Request * r = srv.got[0];
  srv.got.clear();
  const GHSRV_ResponseHead h4 = Head(204);
  ASSERT_EQ(ghsrv_request_respond(r, &h4, 1, nullptr), GHSRV_OK);
  srv.Out();
  ghsrv_request_release(r);
  srv.Spin();
  EXPECT_EQ(srv.Out(), "");
  EXPECT_EQ(ghsrv_session_close_state(srv.s), GHSRV_ENGINE_OPEN);
}

// Abort ends the response with the peer seeing it incomplete.
TEST(Session, AbortBeforeTheHeadClosesWithoutAResponse) {
  Server srv;
  srv.In(kGet);
  Outcome o;
  const GHSRV_Completion done = Report(&o);
  ASSERT_EQ(ghsrv_request_abort(srv.got[0], &done), GHSRV_OK);
  srv.Spin();
  EXPECT_EQ(o.result.load(), GHSRV_OK);
  EXPECT_EQ(srv.Out(), "");
  EXPECT_NE(ghsrv_session_close_state(srv.s), GHSRV_ENGINE_OPEN);
}

// A request the engine cancels (here, the body stalled) fails the read
// waiting on it.
TEST(Session, ACanceledRequestFailsItsWaitingRead) {
  GHSRV_Timeouts t;
  ghsrv_timeouts_default(&t);
  Server srv(nullptr, &t);
  srv.In("POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 10\r\n\r\nab");
  Reads reads;
  ASSERT_EQ(Read(srv.got[0], &reads), GHSRV_OK);
  srv.Spin();
  ASSERT_EQ(Read(srv.got[0], &reads), GHSRV_OK);
  for (uint64_t at = srv.now; at < srv.now + 600000 && reads.calls < 2;
       at += 1000) {
    srv.Tick(at);
    srv.Spin();
  }
  EXPECT_EQ(reads.calls, 2);
  EXPECT_EQ(reads.last, GHSRV_ERR_CANCELLED);
  const GHSRV_ResponseHead head = Head(200);
  EXPECT_EQ(ghsrv_request_respond(srv.got[0], &head, 1, nullptr),
      GHSRV_ERR_CANCELLED);
}

// Each allocation a connection asks for, refused in turn, over every kind
// of call record: a read waiting for chunked content and its trailers, a
// response and handed-over content and a finish from another thread, and a
// release. Whatever the session does about each, it frees everything it
// took, releases handed-over content once, and answers any refusal 503,
// never leaving the client unanswered with a 500. The sweep is complete: it
// runs until the refused allocation is past the last one the exchange makes.
TEST(Session, EachAllocationRefusedLeaksNothing) {
  static const char kInput[] =
      "POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n"
      "2\r\nab\r\n0\r\nX-T: 1\r\n\r\n";
  int busy = 0;
  bool complete = false;
  long n = 0;
  for (; n < 400 && !complete; n++) {
    size_t allocations = 0;
    size_t frees = 0;
    int released = 0;
    bool handed = false;
    {
      Server srv;
      Reads reads;
      srv.on_request = [&](GHSRV_Request * r) {
        srv.got.push_back(r);
        (void)Read(r, &reads);
      };
      srv.counting.fail_at =
          static_cast<long>(srv.counting.allocations.load()) + n;
      (void)ghsrv_session_input(srv.s,
          reinterpret_cast<const uint8_t *>(kInput), sizeof kInput - 1);
      srv.Spin();
      if (!srv.got.empty()) {
        GHSRV_Request * r = srv.got[0];
        static char body[] = "ok";
        OffThread([&] {
          const GHSRV_ResponseHead head = Head(200);
          (void)ghsrv_request_respond(r, &head, 0, nullptr);
          handed = ghsrv_request_write_handover(r, body, 2, 0,
                       [](void *, void * u) { (*static_cast<int *>(u))++; },
                       &released, nullptr) == GHSRV_OK;
          const GHSRV_Field t = {"X-Sum", 5, "2", 1};
          (void)ghsrv_request_finish(r, &t, 1, nullptr);
        });
        srv.Spin();
        (void)Read(r, &reads);
        srv.Spin();
      }
      std::string out = srv.Out();
      if (StatusLine(out) == "HTTP/1.1 503 Service Unavailable") {
        busy++;
        EXPECT_TRUE(Has(out, "Connection: close\r\n")) << n;
        EXPECT_NE(ghsrv_engine_close_state(srv.s->engine), GHSRV_ENGINE_OPEN)
            << n;
      }
      EXPECT_FALSE(Has(out, " 500 ")) << "refusing allocation " << n;
      complete = srv.counting.fail_at.load() >= 0;
      srv.counting.fail_at = -1;
      for (GHSRV_Request * r : srv.got) {
        ghsrv_request_release(r);
      }
      srv.got.clear();
      srv.Spin();
      ghsrv_session_destroy(srv.s);
      srv.s = nullptr;
      srv.Spin();
      allocations = srv.counting.allocations.load();
      frees = srv.counting.frees.load();
    }
    EXPECT_EQ(allocations, frees) << "refusing allocation " << n;
    EXPECT_EQ(released, handed ? 1 : 0) << "refusing allocation " << n;
  }
  EXPECT_TRUE(complete) << "stopped at " << n;
  EXPECT_GE(busy, 1);
}

// Every allocation refused in turn while a request is handed over: no
// handler runs for a request the session could not make, and a refusal
// answers 503 with Connection: close and closes, never 500. The sweep runs
// past the last allocation the input makes, so it is complete.
// A handler whose call is refused for want of memory, and which then gives
// up and lets the request go, did not fail: the server ran out of memory,
// and the client is told so, 503 and close, as for the server's own want of
// memory. Never 500, which would blame the handler. On the connection's
// thread and from another, for respond and for read.
TEST(Session, AHandlerThatGivesUpAfterARefusalForMemoryIs503) {
  for (int off = 0; off < 2; off++) {
    for (int reading = 0; reading < 2; reading++) {
      Server srv;
      srv.In(reading ? "POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 4\r\n\r\n"
                     : std::string(kGet));
      ASSERT_EQ(srv.got.size(), 1u);
      GHSRV_Request * r = srv.got[0];
      srv.got.clear();
      // The call's own record is the next allocation.
      srv.counting.fail_at = static_cast<long>(srv.counting.allocations.load());
      GHSRV_Result result = GHSRV_OK;
      auto call = [&] {
        if (reading) {
          result = ghsrv_request_read(r,
              [](GHSRV_Request *, GHSRV_Result, const uint8_t *, size_t, int,
                  void *) {},
              nullptr, nullptr);
        } else {
          const GHSRV_ResponseHead head = Head(200);
          result = ghsrv_request_respond(r, &head, 1, nullptr);
        }
      };
      if (off) {
        OffThread(call);
      } else {
        call();
      }
      ASSERT_EQ(result, GHSRV_ERR_OOM) << "off " << off << " reading " << reading;
      ghsrv_request_release(r);
      srv.Spin();
      std::string out = srv.Out();
      EXPECT_EQ(StatusLine(out), "HTTP/1.1 503 Service Unavailable")
          << "off " << off << " reading " << reading;
      EXPECT_TRUE(Has(out, "Connection: close\r\n"));
    }
  }
}

TEST(Session, ARequestThatCannotBeMadeIs503AndClose) {
  int busy = 0;
  bool complete = false;
  for (long n = 0; n < 60 && !complete; n++) {
    Server srv;
    srv.counting.fail_at =
        static_cast<long>(srv.counting.allocations.load()) + n;
    // The input itself may be refused for want of memory.
    (void)ghsrv_session_input(srv.s,
        reinterpret_cast<const uint8_t *>(kGet), sizeof kGet - 1);
    srv.Spin();
    complete = srv.counting.fail_at.load() >= 0;
    std::string out = srv.Out();
    if (StatusLine(out) == "HTTP/1.1 503 Service Unavailable") {
      busy++;
      EXPECT_TRUE(Has(out, "Connection: close\r\n")) << n;
      EXPECT_NE(ghsrv_engine_close_state(srv.s->engine), GHSRV_ENGINE_OPEN)
          << n;
      EXPECT_TRUE(srv.got.empty()) << n;
    }
    EXPECT_FALSE(Has(out, " 500 ")) << n;
    srv.counting.fail_at = -1;
  }
  EXPECT_TRUE(complete);
  EXPECT_GE(busy, 1);
}

// The same while content and trailers arrive for a read that waits: the
// read is told GHSRV_ERR_OOM, and the client 503 with close.
TEST(Session, ContentThatCannotBeKeptIs503AndTheReadIsTold) {
  for (const char * rest : {"abcd", "2\r\nab\r\n0\r\nX-T: 1\r\n\r\n"}) {
    const bool chunked = rest[0] == '2';
    int told = 0;
    bool complete = false;
    for (long n = 0; n < 60 && !complete; n++) {
      Server srv;
      Reads reads;
      srv.on_request = [&](GHSRV_Request * r) {
        srv.got.push_back(r);
        ASSERT_EQ(Read(r, &reads), GHSRV_OK);
      };
      srv.In(chunked ? "POST / HTTP/1.1\r\nHost: h\r\n"
                       "Transfer-Encoding: chunked\r\n\r\n"
                     : "POST / HTTP/1.1\r\nHost: h\r\n"
                       "Content-Length: 4\r\n\r\n");
      ASSERT_EQ(srv.got.size(), 1u);
      srv.Spin();
      srv.counting.fail_at =
          static_cast<long>(srv.counting.allocations.load()) + n;
      (void)ghsrv_session_input(srv.s,
          reinterpret_cast<const uint8_t *>(rest), std::strlen(rest));
      srv.Spin();
      complete = srv.counting.fail_at.load() >= 0;
      srv.counting.fail_at = -1;
      std::string out = srv.Out();
      if (reads.last == GHSRV_ERR_OOM) {
        told++;
        EXPECT_EQ(StatusLine(out), "HTTP/1.1 503 Service Unavailable") << n;
        EXPECT_TRUE(Has(out, "Connection: close\r\n")) << n;
      }
      EXPECT_FALSE(Has(out, " 500 ")) << n;
    }
    EXPECT_TRUE(complete) << rest;
    EXPECT_GE(told, 1) << rest;
  }
}

namespace {

using h2rig::Data;
using h2rig::DataFrames;
using h2rig::Fields;
using h2rig::Get;
using h2rig::Headers;
using h2rig::Post;
using h2rig::Preface;
using h2rig::Rst;
using h2rig::SettingsAck;
using h2rig::WindowUpdate;

// The same connection layer over an HTTP/2 engine, and the client's view of
// what it writes.
struct H2Server : Server {
  h2rig::Reader wire;

  explicit H2Server(GHSRV_Limits * limits = nullptr)
      : Server(limits, nullptr, GHSRV_ENGINE_HTTP2) {}

  void Take() { wire.Add(Out()); }

  void Open() {
    Take();
    Send(h2rig::Preface() + h2rig::SettingsAck());
  }

  void Send(const std::string & bytes) {
    In(bytes);
    Take();
  }

  std::string Status(uint32_t stream) const {
    const std::vector<Fields> s = wire.Sections(stream);
    return s.empty() || s[0].empty() ? std::string() : s[0][0].second;
  }

  std::string Content(uint32_t stream) const {
    std::string out;
    for (const h2rig::Frame & f : wire.Of(GHTTP_H2_DATA, stream)) {
      out += f.payload;
    }
    return out;
  }
};

}  // namespace

// A request on a stream reaches the handler as one on HTTP/1.1 does, says it
// came by HTTP/2, and what the handler writes goes out on its stream.
TEST(H2Session, ARequestIsHandledAndAnswered) {
  H2Server srv;
  srv.Open();
  srv.Send(Headers(1, Get({}, "/a?b")));
  ASSERT_EQ(srv.got.size(), 1u);
  GHSRV_Request * r = srv.got[0];
  EXPECT_STREQ(ghsrv_request_protocol(r), "HTTP/2")
      << "[check: h2-session-protocol]";
  unsigned major = 0;
  unsigned minor = 9;
  EXPECT_EQ(ghsrv_request_version(r, &major, &minor), GHSRV_OK);
  EXPECT_EQ(major, 2u);
  EXPECT_EQ(minor, 0u);
  const GHSRV_RequestHead * h = ghsrv_request_head(r);
  EXPECT_EQ(std::string(h->target, h->target_len), "/a?b");
  EXPECT_EQ(std::string(h->authority, h->authority_len), "example.org");

  const GHSRV_ResponseHead head = Sized(200, 2);
  ASSERT_EQ(ghsrv_request_respond(r, &head, 0, nullptr), GHSRV_OK);
  ASSERT_EQ(ghsrv_request_write(r, "hi", 2, 1, nullptr), GHSRV_OK);
  srv.Take();
  EXPECT_EQ(srv.Status(1), "200");
  EXPECT_EQ(srv.Content(1), "hi");
  EXPECT_EQ(ghsrv_session_close_state(srv.s), GHSRV_ENGINE_OPEN);
}

// Content and trailers come to the handler's reads.
TEST(H2Session, ContentAndTrailersAreRead) {
  H2Server srv;
  srv.Open();
  srv.Send(Headers(1, Post(), false));
  ASSERT_EQ(srv.got.size(), 1u);
  GHSRV_Request * r = srv.got[0];
  Reads reads;
  ASSERT_EQ(Read(r, &reads), GHSRV_OK);
  srv.Send(Data(1, "abc"));
  srv.Spin();
  ASSERT_EQ(Read(r, &reads), GHSRV_OK);
  srv.Send(Data(1, "def") + Headers(1, {{"x-sum", "6"}}));
  srv.Spin();
  EXPECT_EQ(reads.content, "abcdef");
  EXPECT_EQ(reads.ended, 1);
  size_t n = 0;
  const GHSRV_Field * f = ghsrv_request_trailers(r, &n);
  ASSERT_EQ(n, 1u);
  EXPECT_EQ(std::string(f[0].value, f[0].value_len), "6");
}

// A stream reports content up to its window ahead of the reads, which is what
// the session's buffers are held to: not HTTP/1.1's bound.
TEST(H2Session, ContentBuffersFollowTheStreamsBound) {
  GHSRV_Limits limits;
  ghsrv_limits_default(&limits);
  limits.h1_max_unread_body_bytes = 1000;
  limits.h2_max_stream_buffered_bytes = 100000;
  H2Server srv(&limits);
  srv.Open();
  srv.Send(Headers(1, Post(), false));
  ASSERT_EQ(srv.got.size(), 1u);
  for (size_t sent = 0; sent < 100000; sent += 10000) {
    srv.Send(Data(1, std::string(10000, 'a')));
  }
  EXPECT_EQ(srv.got[0]->body_len, size_t{100000});
  EXPECT_EQ(srv.got[0]->body_cap, size_t{100000})
      << "[check: h2-session-unread-bound]";
}

// Under memory pressure a new request is refused on its stream, and the
// connection goes on.
TEST(H2Session, APressedServerRefusesTheStreamAlone) {
  H2Server srv;
  srv.Open();
  srv.pressed = true;
  srv.Send(Headers(1, Get()));
  EXPECT_EQ(srv.got.size(), 0u);
  // Refused as not processed, so the client may send it again (RFC 9113
  // section 8.7).
  EXPECT_EQ(srv.wire.reset(1), GHTTP_H2_REFUSED_STREAM)
      << "[check: h2-session-pressed]";
  srv.pressed = false;
  srv.Send(Headers(3, Get()));
  ASSERT_EQ(srv.got.size(), 1u);
  EXPECT_EQ(ghsrv_session_close_state(srv.s), GHSRV_ENGINE_OPEN);
}

namespace {

// A client whose windows do not stand in the way, and a server whose output
// holds about a frame, so that the responses take turns at it.
struct Turns : H2Server {
  // Copied by the session as it is made.
  static GHSRV_Limits * Narrow() {
    static GHSRV_Limits limits;
    ghsrv_limits_default(&limits);
    limits.output_max_bytes = 16384;
    return &limits;
  }

  Turns() : H2Server(Narrow()) {}

  void Request(uint32_t stream) {
    const size_t had = got.size();
    Send(Headers(stream, Get()));
    ASSERT_EQ(got.size(), had + 1);
    const GHSRV_ResponseHead head = Head(200);
    ASSERT_EQ(ghsrv_request_respond(got[had], &head, 0, nullptr), GHSRV_OK);
    Take();
  }

  void TakeAll() {
    for (int i = 0; i < 1000; i++) {
      size_t n = 0;
      (void)ghsrv_session_output(s, &n);
      if (n == 0) {
        return;
      }
      Take();
    }
  }

  std::vector<uint32_t> DataOrder() const {
    std::vector<uint32_t> out;
    for (const h2rig::Frame & f : wire.Of(GHTTP_H2_DATA)) {
      if (!f.payload.empty()) {
        out.push_back(f.stream);
      }
    }
    return out;
  }
};

}  // namespace

// ---- A write the engine refused ---------------------------------------------

namespace {

struct Starved {
  size_t content3 = 0;
  int b_result = -99;
};

// Stream 1 declares 100 octets and has a window of 10: call A (50) goes in
// part and call B (@p b_size) waits behind it. With 80, B cannot fit. Stream
// 3 then has 100000 octets to send on the same connection.
Starved WriteBehindARefusedWrite(size_t b_size) {
  Starved out;
  Turns srv;
  srv.Take();
  srv.Send(Preface({{GHTTP_H2_SETTINGS_INITIAL_WINDOW_SIZE, 10}}) +
      SettingsAck() + WindowUpdate(0, 1 << 24));
  srv.Send(Headers(1, Get()));
  srv.Send(Headers(3, Get()));
  EXPECT_EQ(srv.got.size(), 2u);
  const GHSRV_ResponseHead h1 = Sized(200, 100);
  const GHSRV_ResponseHead h3 = Head(200);
  EXPECT_EQ(ghsrv_request_respond(srv.got[0], &h1, 0, nullptr), GHSRV_OK);
  EXPECT_EQ(ghsrv_request_respond(srv.got[1], &h3, 0, nullptr), GHSRV_OK);
  srv.Take();
  srv.Send(WindowUpdate(3, 1 << 20));
  const std::string a(50, 'a');
  const std::string b(b_size, 'b');
  Outcome ao;
  Outcome bo;
  const GHSRV_Completion ac = Report(&ao);
  const GHSRV_Completion bc = Report(&bo);
  EXPECT_EQ(ghsrv_request_write(srv.got[0], a.data(), a.size(), 0, &ac),
      GHSRV_OK);
  EXPECT_EQ(ghsrv_request_write(srv.got[0], b.data(), b.size(), 0, &bc),
      GHSRV_OK);
  srv.TakeAll();
  srv.Send(WindowUpdate(1, 1000));
  srv.TakeAll();
  srv.Spin();
  const std::string c(100000, 'c');
  Outcome co;
  const GHSRV_Completion cc = Report(&co);
  EXPECT_EQ(ghsrv_request_write(srv.got[1], c.data(), c.size(), 1, &cc),
      GHSRV_OK);
  srv.TakeAll();
  srv.Spin();
  srv.TakeAll();
  out.content3 = srv.Content(3).size();
  out.b_result = bo.result;
  return out;
}

}  // namespace

TEST(H2Session, AWriteThatFitsLeavesTheOtherStreamItsTurns) {
  const Starved w = WriteBehindARefusedWrite(50);
  EXPECT_EQ(w.content3, 100000u);
}

// A write that went past the length it declared is refused, and the stream
// that made it does not keep the others from sending.
TEST(H2Session, ARefusedWriteDoesNotStarveTheOthers) {
  const Starved w = WriteBehindARefusedWrite(80);
  EXPECT_NE(w.b_result, GHSRV_OK);
  EXPECT_EQ(w.content3, 100000u) << "[check: h2-stale-writer-starves]";
}

// ---- What the server refuses is not the client's doing -----------------------

// A client that does nothing wrong, and is refused because the server's memory
// is pressed, is not ended for being refused however many times it asks: the
// refusal is the server's, and the streams it has that are being served go on.
TEST(H2Session, RefusalsForPressureDoNotEndAnHonestClient) {
  H2Server srv;
  srv.Open();
  srv.pressed = true;
  for (int i = 0; i < 260; i++) {
    srv.Send(Headers(1 + 2 * i, Get()));
  }
  EXPECT_TRUE(srv.got.empty());
  EXPECT_LT(srv.wire.goaway(), 0) << "[check: h2-pressure-counted]";
  // Refused each time with the code that says it may be sent again.
  EXPECT_EQ(srv.wire.reset(1), GHTTP_H2_REFUSED_STREAM);
  srv.pressed = false;
  srv.Send(Headers(1 + 2 * 260, Get()));
  EXPECT_EQ(srv.got.size(), 1u);
}

// What the client provokes is still counted: it cannot make the server reset
// streams without limit by sending requests it will not serve.
TEST(H2Session, RefusalsTheClientProvokesStillEndTheConnection) {
  H2Server srv;
  srv.Open();
  Fields bad = Get();
  bad.push_back({"content-length", "99999999999"});
  for (int i = 0; i < 260 && srv.wire.goaway() < 0; i++) {
    srv.Send(Headers(1 + 2 * i, bad, false));
  }
  EXPECT_GE(srv.wire.goaway(), 0) << "[check: h2-provoked-uncounted]";
}

// ---- An engine that names exchanges the session does not hold ---------------

namespace {

GHSRV_EngineOps g_stale_ops;
std::vector<uint64_t> g_stale_names; ///< What the engine names, in turn.
bool g_stale_cycle = false;          ///< Over and over, not once.
unsigned g_stale_named = 0;
unsigned g_stale_told = 0;

// The names given, with a bound of its own so that a session that never gives
// up still ends the test.
int NameStale(const GHSRV_Engine *, uint64_t * out) {
  if (g_stale_named >= 1000 ||
      (!g_stale_cycle && g_stale_named >= g_stale_names.size())) {
    return 0;
  }
  *out = g_stale_names[g_stale_named++ % g_stale_names.size()];
  return 1;
}

void NeverForgets(GHSRV_Engine *, uint64_t, size_t) {
  g_stale_told++;
}

// One pass with an engine that names @p names, held to the session.
void StalePass(const std::vector<uint64_t> & names, bool cycle) {
  H2Server srv;
  srv.Open();
  g_stale_ops = *srv.s->engine->ops;
  g_stale_ops.next_writer = NameStale;
  g_stale_ops.want_write = NeverForgets;
  g_stale_names = names;
  g_stale_cycle = cycle;
  g_stale_named = 0;
  g_stale_told = 0;
  const GHSRV_EngineOps * real = srv.s->engine->ops;
  srv.s->engine->ops = &g_stale_ops;
  // The bytes alone: reading the output would settle the session again.
  srv.In(h2rig::Ping());
  srv.s->engine->ops = real;
}

}  // namespace

// An engine may name an exchange that content waits for and that the session
// no longer holds. The session tells it there is none and goes on, but one
// that is named again is one the engine will not forget, and ends the pass,
// whatever others the engine names between the two.
TEST(H2Session, AnEngineThatKeepsNamingTwoStaleExchangesDoesNotHangThePass) {
  StalePass({1001, 1003}, true);
  // Each pass tells the engine of each once and ends at the repeat; the
  // session makes a few passes for the one input.
  EXPECT_GE(g_stale_told, 2u);
  EXPECT_LE(g_stale_told, 8u) << "[check: session-stale-names-alternate]";
}

// Each of the exchanges named once is told so in the one pass.
TEST(H2Session, EveryStaleExchangeTheEngineNamesOnceIsToldItHasNoContent) {
  StalePass({1001, 1003, 1005, 1007}, false);
  EXPECT_EQ(g_stale_told, 4u) << "[check: session-stale-names-all-told]";
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}

// ---- HTTP/2 -----------------------------------------------------------------

// Two responses written whole share the connection a frame at a time: neither
// waits for the other to end.
TEST(H2Session, ResponsesTakeTurns) {
  Turns srv;
  srv.Take();
  srv.Send(Preface({{GHTTP_H2_SETTINGS_INITIAL_WINDOW_SIZE, 1 << 20}}) +
      SettingsAck() + WindowUpdate(0, 1 << 24));
  srv.Request(1);
  srv.Request(3);
  const std::string a(100000, 'a');
  const std::string b(100000, 'b');
  Outcome first;
  Outcome second;
  const GHSRV_Completion fc = Report(&first);
  const GHSRV_Completion sc = Report(&second);
  ASSERT_EQ(ghsrv_request_write(srv.got[0], a.data(), a.size(), 1, &fc),
      GHSRV_OK);
  ASSERT_EQ(ghsrv_request_write(srv.got[1], b.data(), b.size(), 1, &sc),
      GHSRV_OK);
  srv.TakeAll();
  srv.Spin();
  EXPECT_EQ(srv.Content(1), a);
  EXPECT_EQ(srv.Content(3), b);
  EXPECT_EQ(first.calls, 1);
  EXPECT_EQ(second.calls, 1);
  const std::vector<uint32_t> order = srv.DataOrder();
  ASSERT_GE(order.size(), 12u);
  for (size_t i = 2; i < 10; i++) {
    EXPECT_NE(order[i], order[i - 1]) << i << " [check: h2-session-starved]";
  }
}

// Content queued behind content, and the trailer section behind that, go in
// the order written, each response in its turn.
TEST(H2Session, WhatIsQueuedGoesInOrder) {
  Turns srv;
  srv.Take();
  srv.Send(Preface({{GHTTP_H2_SETTINGS_INITIAL_WINDOW_SIZE, 1 << 20}}) +
      SettingsAck() + WindowUpdate(0, 1 << 24));
  srv.Request(1);
  srv.Request(3);
  const std::string a(50000, 'a');
  const std::string b(50000, 'b');
  const GHSRV_Field sum = {"x-sum", 5, "1", 1};
  for (GHSRV_Request * r : srv.got) {
    ASSERT_EQ(ghsrv_request_write(r, a.data(), a.size(), 0, nullptr), GHSRV_OK);
    ASSERT_EQ(ghsrv_request_write(r, b.data(), b.size(), 0, nullptr), GHSRV_OK);
    ASSERT_EQ(ghsrv_request_finish(r, &sum, 1, nullptr), GHSRV_OK);
  }
  srv.TakeAll();
  for (uint32_t stream : {1u, 3u}) {
    EXPECT_EQ(srv.Content(stream), a + b) << stream;
    const std::vector<Fields> sections = srv.wire.Sections(stream);
    ASSERT_EQ(sections.size(), 2u) << stream;
    EXPECT_EQ(sections[1], (Fields{{"x-sum", "1"}})) << stream;
  }
}

// Content written while the response's head waits for room goes out after it.
TEST(H2Session, ContentBehindAHeldHeadIsSent) {
  GHSRV_Limits limits;
  ghsrv_limits_default(&limits);
  limits.output_max_bytes = 1;
  H2Server small(&limits);
  small.Open();
  small.Send(Headers(1, Get()) + Headers(3, Get()));
  ASSERT_EQ(small.got.size(), 2u);
  const GHSRV_ResponseHead head = Head(200);
  ASSERT_EQ(ghsrv_request_respond(small.got[0], &head, 0, nullptr), GHSRV_OK);
  ASSERT_EQ(ghsrv_request_respond(small.got[1], &head, 0, nullptr), GHSRV_OK);
  ASSERT_EQ(ghsrv_request_write(small.got[1], "late", 4, 1, nullptr), GHSRV_OK);
  for (int i = 0; i < 20; i++) {
    small.Take();
  }
  EXPECT_EQ(small.Content(3), "late") << "[check: h2-session-behind-head]";
}

// Writers are looked at once for what one read brought, not once a frame: a
// window opened an octet at a time in one batch gets one DATA frame.
TEST(H2Session, ABatchOfTinyWindowUpdatesCostsOneWrite) {
  H2Server srv;
  srv.Take();
  srv.Send(Preface({{GHTTP_H2_SETTINGS_INITIAL_WINDOW_SIZE, 0}}) +
      SettingsAck());
  srv.Send(Headers(1, Get()));
  ASSERT_EQ(srv.got.size(), 1u);
  const GHSRV_ResponseHead head = Head(200);
  ASSERT_EQ(ghsrv_request_respond(srv.got[0], &head, 0, nullptr), GHSRV_OK);
  const std::string content(1000, 'a');
  ASSERT_EQ(ghsrv_request_write(srv.got[0], content.data(), content.size(), 1,
                nullptr),
      GHSRV_OK);
  srv.Take();
  ASSERT_EQ(srv.Content(1), "");
  std::string updates;
  for (int i = 0; i < 1000; i++) {
    updates += WindowUpdate(1, 1);
  }
  srv.Send(updates);
  EXPECT_EQ(srv.Content(1), content);
  EXPECT_EQ(srv.wire.Of(GHTTP_H2_DATA, 1).size(), 1u)
      << "[check: h2-session-write-per-frame]";
}

// With little left of the connection's window, what needs no more than that
// goes, whatever has waited longer.
TEST(H2Session, ASmallWriteFitsWhatIsLeftOfTheConnectionsWindow) {
  H2Server srv;
  srv.Take();
  srv.Send(Preface({{GHTTP_H2_SETTINGS_INITIAL_WINDOW_SIZE, 1 << 20}}) +
      SettingsAck());
  srv.Send(Headers(1, Get()) + Headers(3, Get()) + Headers(5, Get()));
  ASSERT_EQ(srv.got.size(), 3u);
  const GHSRV_ResponseHead head = Head(200);
  for (GHSRV_Request * r : srv.got) {
    ASSERT_EQ(ghsrv_request_respond(r, &head, 0, nullptr), GHSRV_OK);
  }
  // The connection's whole window, so that nothing is left of it for the
  // two that follow.
  const std::string all(65535, 'a');
  const std::string more(5000, 'b');
  ASSERT_EQ(ghsrv_request_write(srv.got[0], all.data(), all.size(), 1,
                nullptr),
      GHSRV_OK);
  for (int i = 0; i < 20; i++) {
    srv.Take();
  }
  ASSERT_EQ(srv.Content(1).size(), 65535u);
  ASSERT_EQ(ghsrv_request_write(srv.got[1], more.data(), more.size(), 1,
                nullptr),
      GHSRV_OK);
  ASSERT_EQ(ghsrv_request_write(srv.got[2], "tiny", 4, 1, nullptr), GHSRV_OK);
  srv.Send(WindowUpdate(0, 500));
  srv.Take();
  EXPECT_EQ(srv.Content(5), "tiny") << "[check: h2-session-least]";
  EXPECT_EQ(srv.Content(3), "");
}

// A client that resets its streams does not thereby have more handlers
// running than the bound allows: each keeps its place until its request is
// let go of (CVE-2023-44487). Every call on one reports it canceled, from
// any thread.
// A request canceled with content that nobody read does not hold that content
// for as long as the application keeps the request.
TEST(H2Session, ACanceledRequestFreesWhatWasNeverRead) {
  H2Server srv;
  srv.Open();
  srv.Send(Headers(1, Post(), false));
  ASSERT_EQ(srv.got.size(), 1u);
  GHSRV_Request * r = srv.got[0];
  srv.Send(DataFrames(1, std::string(60000, 'b')));
  EXPECT_EQ(r->body_len, size_t{60000});
  srv.Send(Rst(1, GHTTP_H2_CANCEL));
  srv.Spin();
  EXPECT_EQ(r->body_len, size_t{0});
  EXPECT_EQ(r->body_cap, size_t{0}) << "[check: h2-cancel-keeps-content]";
  EXPECT_EQ(r->body, nullptr);
}

// What the application was last given to read is its own until it lets the
// request go, canceled or not.
TEST(H2Session, ACanceledRequestKeepsTheViewItWasGiven) {
  H2Server srv;
  srv.Open();
  srv.Send(Headers(1, Post(), false));
  ASSERT_EQ(srv.got.size(), 1u);
  GHSRV_Request * r = srv.got[0];
  Reads reads;
  srv.Send(Data(1, std::string(1000, 'a')));
  ASSERT_EQ(Read(r, &reads), GHSRV_OK);
  srv.Spin();
  ASSERT_EQ(reads.calls, 1);
  srv.Send(Rst(1, GHTTP_H2_CANCEL));
  srv.Spin();
  ASSERT_EQ(r->slice_len, size_t{1000});
  EXPECT_EQ(std::string(reinterpret_cast<const char *>(r->slice), r->slice_len),
      std::string(1000, 'a')) << "[check: h2-cancel-frees-view]";
}

TEST(H2Session, ACanceledRequestKeepsItsPlaceUntilReleased) {
  GHSRV_Limits limits;
  ghsrv_limits_default(&limits);
  limits.h2_max_dispatched_streams = 2;
  H2Server srv(&limits);
  srv.Open();
  srv.Send(Headers(1, Post(), false) + Headers(3, Get()));
  ASSERT_EQ(srv.got.size(), 2u);
  Reads reads;
  ASSERT_EQ(Read(srv.got[0], &reads), GHSRV_OK);
  srv.Send(Rst(1, GHTTP_H2_CANCEL) + Rst(3, GHTTP_H2_CANCEL));
  srv.Spin();
  EXPECT_EQ(reads.last, GHSRV_ERR_CANCELLED);
  const GHSRV_ResponseHead head = Head(200);
  EXPECT_EQ(ghsrv_request_respond(srv.got[0], &head, 1, nullptr),
      GHSRV_ERR_CANCELLED);
  Outcome late;
  const GHSRV_Completion c = Report(&late);
  OffThread([&] {
    EXPECT_EQ(
        ghsrv_request_respond(srv.got[1], &head, 1, &c), GHSRV_OK);
  });
  srv.Spin();
  EXPECT_EQ(late.calls, 1);
  EXPECT_EQ(late.result, GHSRV_ERR_CANCELLED);

  srv.Send(Headers(5, Get()));
  EXPECT_EQ(srv.got.size(), 2u);
  EXPECT_EQ(srv.wire.reset(5), GHTTP_H2_REFUSED_STREAM);
  ghsrv_request_release(srv.got[0]);
  srv.got[0] = nullptr;
  srv.Spin();
  srv.Send(Headers(7, Get()));
  EXPECT_EQ(srv.got.size(), 3u) << "[check: h2-session-place-lost]";
}
