/**
 * @file
 *
 * The engine interface: the role and the protocol it is made with, the time
 * it is told, the checks every protocol shares, the calls only one role may
 * make, and every call reaching the protocol's table with its arguments.
 *
 * No protocol is built yet, so a recording table stands in for one: it is
 * handed to the shared layer the way a protocol's will be, and records what
 * reaches it, so every line that hands a call to a protocol runs now.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include <ghoti.io/http-server/http-server.h>

#include "../../src/engine/engine_internal.h"

#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

namespace {

const GHSRV_Role kRoles[] = {GHSRV_ROLE_SERVER, GHSRV_ROLE_CLIENT};
const GHSRV_EngineKind kKinds[] = {GHSRV_ENGINE_HTTP1, GHSRV_ENGINE_HTTP2};

// The role and protocol pairs that are not built: the HTTP/2 client. (The
// HTTP/1.1 client is, for the revocation fetcher; test_h1_client.cpp.)
struct Pair {
  GHSRV_Role role;
  GHSRV_EngineKind kind;
};
const Pair kUnbuilt[] = {
    {GHSRV_ROLE_CLIENT, GHSRV_ENGINE_HTTP2},
};

// Counts what passes through it, and can be told to fail.
struct Counting {
  GHSRV_Allocator allocator;
  size_t attempts = 0;
  size_t allocations = 0;
  size_t frees = 0;
  bool fail = false;
};

void * CountingMalloc(void * ctx, size_t size) {
  auto * c = static_cast<Counting *>(ctx);
  c->attempts++;
  if (c->fail) {
    return nullptr;
  }
  c->allocations++;
  return std::malloc(size == 0 ? 1 : size);
}

void * CountingCalloc(void * ctx, size_t n, size_t size) {
  auto * c = static_cast<Counting *>(ctx);
  c->attempts++;
  if (c->fail) {
    return nullptr;
  }
  c->allocations++;
  return std::calloc(n == 0 ? 1 : n, size == 0 ? 1 : size);
}

void * CountingRealloc(void * ctx, void * p, size_t size) {
  auto * c = static_cast<Counting *>(ctx);
  c->attempts++;
  if (c->fail) {
    return nullptr;
  }
  if (p == nullptr) {
    c->allocations++;
  }
  return std::realloc(p, size == 0 ? 1 : size);
}

void CountingFree(void * ctx, void * p) {
  auto * c = static_cast<Counting *>(ctx);
  if (p != nullptr) {
    c->frees++;
  }
  std::free(p);
}

void MakeCounting(Counting * c) {
  c->allocator.ctx = c;
  c->allocator.malloc_fn = CountingMalloc;
  c->allocator.calloc_fn = CountingCalloc;
  c->allocator.realloc_fn = CountingRealloc;
  c->allocator.free_fn = CountingFree;
}

const uint64_t kStart = 1000;

GHSRV_Engine * Make(GHSRV_Role role, GHSRV_EngineKind kind) {
  GHSRV_Engine * e = nullptr;
  EXPECT_EQ(
      ghsrv_engine_create(role, kind, nullptr, nullptr, kStart, nullptr, &e),
      GHSRV_OK);
  return e;
}

// A sentinel an untouched output keeps.
const size_t kUntouched = 0x5A5A5A5Au;

GHSRV_Engine * const kSentinelEngine =
    reinterpret_cast<GHSRV_Engine *>(static_cast<uintptr_t>(0x10));

const GHSRV_Field kOneField[] = {{"accept", 6, "*/*", 3}};

GHSRV_RequestHead ARequest() {
  GHSRV_RequestHead h;
  std::memset(&h, 0, sizeof h);
  h.method = "GET";
  h.method_len = 3;
  h.scheme = "http";
  h.scheme_len = 4;
  h.authority = "example.com";
  h.authority_len = 11;
  h.target = "/";
  h.target_len = 1;
  h.fields = kOneField;
  h.field_count = 1;
  return h;
}

GHSRV_RequestHead AConnect() {
  GHSRV_RequestHead h;
  std::memset(&h, 0, sizeof h);
  h.method = "CONNECT";
  h.method_len = 7;
  h.authority = "example.com:443";
  h.authority_len = 15;
  return h;
}

GHSRV_RequestHead AnExtendedConnect() {
  GHSRV_RequestHead h = ARequest();
  h.method = "CONNECT";
  h.method_len = 7;
  h.target = "/chat";
  h.target_len = 5;
  h.protocol = "websocket";
  h.protocol_len = 9;
  return h;
}

GHSRV_ResponseHead AResponse() {
  GHSRV_ResponseHead h;
  std::memset(&h, 0, sizeof h);
  h.status = 200;
  h.fields = kOneField;
  h.field_count = 1;
  return h;
}

// ---- A recording protocol table --------------------------------------------

// What the recording table saw. Each entry appends its name and the role the
// engine had when the entry ran, and answers with `answer`, a result no
// shared check produces, so a test can tell that the protocol's answer came
// back unchanged.
struct Recorder {
  std::vector<std::string> calls;
  std::vector<GHSRV_Role> roles;
  GHSRV_Result start_result = GHSRV_OK;
  GHSRV_Result answer = GHSRV_ERR_IO;
  uint64_t now_ms = 0;
  uint64_t exchange = 0;
  uint64_t deadline_ms = 0;
  size_t n = 0;
  int end = -1;
  const void * pointer = nullptr;
  int stops = 0;
};

Recorder * g_recorder = nullptr;

Recorder * Rec(const GHSRV_Engine * e) {
  return static_cast<Recorder *>(e->state);
}

void Note(const GHSRV_Engine * e, const char * name) {
  Rec(e)->calls.push_back(name);
  Rec(e)->roles.push_back(e->role);
}

const GHSRV_RequestHead kReportedRequest = ARequest();
const uint8_t kOutput[] = {'o', 'u', 't'};

GHSRV_Result RecStart(GHSRV_Engine * e) {
  e->state = g_recorder;
  Note(e, "start");
  return g_recorder->start_result;
}
void RecStop(GHSRV_Engine * e) {
  Rec(e)->stops++;
}
GHSRV_Result RecFeed(GHSRV_Engine * e, uint64_t now_ms, const uint8_t * data,
    size_t len, size_t * out_consumed, GHSRV_EngineEvent * out_event) {
  Note(e, "feed");
  Rec(e)->now_ms = now_ms;
  Rec(e)->pointer = data;
  Rec(e)->n = len;
  *out_consumed = len;
  std::memset(out_event, 0, sizeof *out_event);
  out_event->type = GHSRV_ENGINE_EVENT_HEAD;
  out_event->exchange = 1;
  out_event->request = &kReportedRequest;
  return Rec(e)->answer;
}
GHSRV_Result RecFinish(
    GHSRV_Engine * e, uint64_t now_ms, GHSRV_EngineEvent * out_event) {
  Note(e, "finish");
  Rec(e)->now_ms = now_ms;
  std::memset(out_event, 0, sizeof *out_event);
  out_event->type = GHSRV_ENGINE_EVENT_CLOSE;
  return Rec(e)->answer;
}
int RecWantsRead(const GHSRV_Engine * e) {
  Note(e, "wants_read");
  return 7;
}
const uint8_t * RecOutput(const GHSRV_Engine * e, size_t * out_len) {
  Note(e, "output");
  *out_len = sizeof kOutput;
  return kOutput;
}
GHSRV_Result RecOutputConsume(GHSRV_Engine * e, uint64_t now_ms, size_t n) {
  Note(e, "output_consume");
  Rec(e)->now_ms = now_ms;
  Rec(e)->n = n;
  return Rec(e)->answer;
}
GHSRV_Result RecTick(
    GHSRV_Engine * e, uint64_t now_ms, GHSRV_EngineEvent * out_event) {
  Note(e, "tick");
  Rec(e)->now_ms = now_ms;
  std::memset(out_event, 0, sizeof *out_event);
  out_event->type = GHSRV_ENGINE_EVENT_CANCELLED;
  out_event->exchange = 3;
  return Rec(e)->answer;
}
uint64_t RecNextDeadline(const GHSRV_Engine * e) {
  Note(e, "next_deadline");
  return 4242;
}
GHSRV_Result RecRespond(GHSRV_Engine * e, uint64_t now_ms, uint64_t exchange,
    const GHSRV_ResponseHead * head, int end) {
  Note(e, "respond");
  Rec(e)->now_ms = now_ms;
  Rec(e)->exchange = exchange;
  Rec(e)->pointer = head;
  Rec(e)->end = end;
  return Rec(e)->answer;
}
GHSRV_Result RecRequest(GHSRV_Engine * e, uint64_t now_ms,
    const GHSRV_RequestHead * head, int end, uint64_t * out_exchange) {
  Note(e, "request");
  Rec(e)->now_ms = now_ms;
  Rec(e)->pointer = head;
  Rec(e)->end = end;
  *out_exchange = 5;
  return Rec(e)->answer;
}
GHSRV_Result RecSendBody(GHSRV_Engine * e, uint64_t now_ms, uint64_t exchange,
    const uint8_t * data, size_t len, int end, size_t * out_accepted) {
  Note(e, "send_body");
  Rec(e)->now_ms = now_ms;
  Rec(e)->exchange = exchange;
  Rec(e)->pointer = data;
  Rec(e)->n = len;
  Rec(e)->end = end;
  *out_accepted = len;
  return Rec(e)->answer;
}
GHSRV_Result RecSendTrailers(GHSRV_Engine * e, uint64_t now_ms,
    uint64_t exchange, const GHSRV_Field * fields, size_t field_count) {
  Note(e, "send_trailers");
  Rec(e)->now_ms = now_ms;
  Rec(e)->exchange = exchange;
  Rec(e)->pointer = fields;
  Rec(e)->n = field_count;
  return Rec(e)->answer;
}
GHSRV_Result RecConsume(
    GHSRV_Engine * e, uint64_t now_ms, uint64_t exchange, size_t n) {
  Note(e, "consume");
  Rec(e)->now_ms = now_ms;
  Rec(e)->exchange = exchange;
  Rec(e)->n = n;
  return Rec(e)->answer;
}
GHSRV_Result RecAbort(GHSRV_Engine * e, uint64_t now_ms, uint64_t exchange) {
  Note(e, "abort");
  Rec(e)->now_ms = now_ms;
  Rec(e)->exchange = exchange;
  return Rec(e)->answer;
}
GHSRV_Result RecFail(GHSRV_Engine * e, uint64_t now_ms, uint64_t exchange) {
  Note(e, "fail");
  Rec(e)->now_ms = now_ms;
  Rec(e)->exchange = exchange;
  return Rec(e)->answer;
}
GHSRV_Result RecShutdown(
    GHSRV_Engine * e, uint64_t now_ms, uint64_t deadline_ms) {
  Note(e, "shutdown");
  Rec(e)->now_ms = now_ms;
  Rec(e)->deadline_ms = deadline_ms;
  return Rec(e)->answer;
}

const GHSRV_EngineOps kRecording = {
    RecStart,
    RecStop,
    RecFeed,
    RecFinish,
    RecWantsRead,
    RecOutput,
    RecOutputConsume,
    RecTick,
    RecNextDeadline,
    RecRespond,
    RecRequest,
    RecSendBody,
    RecSendTrailers,
    RecConsume,
    RecAbort,
    RecFail,
    RecShutdown,
    1,
    nullptr,
    nullptr,
    nullptr,
    nullptr,
    nullptr,
    nullptr,
    nullptr,
    nullptr,
    nullptr,
};

GHSRV_Engine * MakeRecorded(
    GHSRV_Role role, GHSRV_EngineKind kind, Recorder * rec) {
  g_recorder = rec;
  GHSRV_Engine * e = nullptr;
  EXPECT_EQ(ghsrv_engine_create_with(role, kind, &kRecording, nullptr,
                nullptr, kStart, nullptr, &e),
      GHSRV_OK);
  g_recorder = nullptr;
  return e;
}

bool Reached(const Recorder & rec, const std::string & name) {
  for (const std::string & call : rec.calls) {
    if (call == name) {
      return true;
    }
  }
  return false;
}

// Every call that takes the time, at a given time, with arguments that pass
// every other check for an engine of the given role and kind. Returns what
// each call returned, in order.
struct TimedCall {
  const char * name;
  GHSRV_Result (*call)(GHSRV_Engine * e, uint64_t now_ms);
};

const uint8_t kBytes[] = {'G', 'E', 'T'};

const TimedCall kTimedCalls[] = {
    {"feed",
        [](GHSRV_Engine * e, uint64_t t) {
          size_t consumed;
          GHSRV_EngineEvent event;
          return ghsrv_engine_feed(e, t, kBytes, 3, &consumed, &event);
        }},
    {"finish",
        [](GHSRV_Engine * e, uint64_t t) {
          GHSRV_EngineEvent event;
          return ghsrv_engine_finish(e, t, &event);
        }},
    {"output_consume",
        [](GHSRV_Engine * e, uint64_t t) {
          return ghsrv_engine_output_consume(e, t, 0);
        }},
    {"tick",
        [](GHSRV_Engine * e, uint64_t t) {
          GHSRV_EngineEvent event;
          return ghsrv_engine_tick(e, t, &event);
        }},
    {"respond",
        [](GHSRV_Engine * e, uint64_t t) {
          const GHSRV_ResponseHead head = AResponse();
          return ghsrv_engine_respond(e, t, 1, &head, 1);
        }},
    {"request",
        [](GHSRV_Engine * e, uint64_t t) {
          const GHSRV_RequestHead head = ARequest();
          uint64_t exchange;
          return ghsrv_engine_request(e, t, &head, 1, &exchange);
        }},
    {"send_body",
        [](GHSRV_Engine * e, uint64_t t) {
          size_t accepted;
          return ghsrv_engine_send_body(e, t, 1, kBytes, 3, 1, &accepted);
        }},
    {"send_trailers",
        [](GHSRV_Engine * e, uint64_t t) {
          return ghsrv_engine_send_trailers(e, t, 1, kOneField, 1);
        }},
    {"consume",
        [](GHSRV_Engine * e, uint64_t t) {
          return ghsrv_engine_consume(e, t, 1, 3);
        }},
    {"abort",
        [](GHSRV_Engine * e, uint64_t t) {
          return ghsrv_engine_abort(e, t, 1);
        }},
    {"fail",
        [](GHSRV_Engine * e, uint64_t t) {
          return ghsrv_engine_fail(e, t, 1);
        }},
    {"shutdown",
        [](GHSRV_Engine * e, uint64_t t) {
          return ghsrv_engine_shutdown(e, t, t + 5000);
        }},
};

// Whether a timed call is one the role may make at all.
bool RoleMayCall(GHSRV_Role role, const std::string & name) {
  if (name == "respond") {
    return role == GHSRV_ROLE_SERVER;
  }
  if (name == "request") {
    return role == GHSRV_ROLE_CLIENT;
  }
  return true;
}

}  // namespace

// ---- Creating an engine ----------------------------------------------------

// The role is what the engine was given, in every protocol: nothing assumes
// the connection was accepted.
TEST(EngineRole, CreateKeepsTheRoleAndKindItWasGiven) {
  for (GHSRV_Role role : kRoles) {
    for (GHSRV_EngineKind kind : kKinds) {
      GHSRV_Engine * e = Make(role, kind);
      ASSERT_NE(e, nullptr);
      EXPECT_EQ(ghsrv_engine_role(e), role) << role << " " << kind;
      EXPECT_EQ(ghsrv_engine_kind(e), kind) << role << " " << kind;
      ghsrv_engine_destroy(e);
    }
  }
}

// Zero is not a role, so a zeroed configuration cannot quietly be a server.
// 0 and 3 are inside the range the enumeration can hold, so the casts are
// defined; they are the values on either side of the two roles.
TEST(EngineRole, CreateRefusesARoleOutsideTheEnum) {
  for (int role : {0, 3}) {
    GHSRV_Engine * e = kSentinelEngine;
    EXPECT_EQ(ghsrv_engine_create(static_cast<GHSRV_Role>(role),
                  GHSRV_ENGINE_HTTP1, nullptr, nullptr, 0, nullptr, &e),
        GHSRV_ERR_INVALID)
        << role;
    EXPECT_EQ(e, kSentinelEngine);
  }
}

TEST(EngineCreate, RefusesAKindOutsideTheEnum) {
  for (int kind : {0, 3}) {
    GHSRV_Engine * e = kSentinelEngine;
    EXPECT_EQ(ghsrv_engine_create(GHSRV_ROLE_SERVER,
                  static_cast<GHSRV_EngineKind>(kind), nullptr, nullptr, 0,
                  nullptr, &e),
        GHSRV_ERR_INVALID)
        << kind;
    EXPECT_EQ(e, kSentinelEngine);
  }
}

TEST(EngineCreate, RefusesANullOutput) {
  EXPECT_EQ(ghsrv_engine_create(GHSRV_ROLE_SERVER, GHSRV_ENGINE_HTTP1, nullptr,
                nullptr, 0, nullptr, nullptr),
      GHSRV_ERR_INVALID);
}

TEST(EngineCreate, RefusesLimitsThatDoNotValidate) {
  GHSRV_Limits l;
  ghsrv_limits_default(&l);
  l.ws_max_message_bytes = 0;
  GHSRV_Engine * e = kSentinelEngine;
  EXPECT_EQ(ghsrv_engine_create(GHSRV_ROLE_SERVER, GHSRV_ENGINE_HTTP1, &l,
                nullptr, 0, nullptr, &e),
      GHSRV_ERR_INVALID);
  EXPECT_EQ(e, kSentinelEngine);
}

TEST(EngineCreate, RefusesTimeoutsThatDoNotValidate) {
  GHSRV_Timeouts t;
  ghsrv_timeouts_default(&t);
  t.h1_head_ms = 0;
  GHSRV_Engine * e = kSentinelEngine;
  EXPECT_EQ(ghsrv_engine_create(GHSRV_ROLE_CLIENT, GHSRV_ENGINE_HTTP2, nullptr,
                &t, 0, nullptr, &e),
      GHSRV_ERR_INVALID);
  EXPECT_EQ(e, kSentinelEngine);
}

TEST(EngineCreate, AcceptsSettingsThatValidate) {
  GHSRV_Limits l;
  GHSRV_Timeouts t;
  ghsrv_limits_default(&l);
  ghsrv_timeouts_default(&t);
  GHSRV_Engine * e = nullptr;
  ASSERT_EQ(ghsrv_engine_create(GHSRV_ROLE_SERVER, GHSRV_ENGINE_HTTP2, &l, &t,
                0, nullptr, &e),
      GHSRV_OK);
  ghsrv_engine_destroy(e);
}

TEST(EngineCreate, AllocatesThroughTheGivenAllocatorAndFreesEverything) {
  for (GHSRV_Role role : kRoles) {
    for (GHSRV_EngineKind kind : kKinds) {
      Counting c;
      MakeCounting(&c);
      GHSRV_Engine * e = nullptr;
      ASSERT_EQ(ghsrv_engine_create(
                    role, kind, nullptr, nullptr, 0, &c.allocator, &e),
          GHSRV_OK);
      EXPECT_GT(c.allocations, 0u);
      ghsrv_engine_destroy(e);
      EXPECT_EQ(c.frees, c.allocations);
    }
  }
}

// The allocator was asked and said no: the attempt count proves the failure
// came from the allocation and not from an earlier check.
TEST(EngineCreate, AFailedAllocationIsOomAndWritesNothing) {
  Counting c;
  MakeCounting(&c);
  c.fail = true;
  GHSRV_Engine * e = kSentinelEngine;
  EXPECT_EQ(ghsrv_engine_create(GHSRV_ROLE_SERVER, GHSRV_ENGINE_HTTP1, nullptr,
                nullptr, 0, &c.allocator, &e),
      GHSRV_ERR_OOM);
  EXPECT_GT(c.attempts, 0u);
  EXPECT_EQ(e, kSentinelEngine);
  EXPECT_EQ(c.frees, c.allocations);
}

// A protocol that cannot start leaves nothing allocated and its result is
// what create returns.
TEST(EngineCreate, AFailedStartFreesTheEngineAndReturnsItsResult) {
  Counting c;
  MakeCounting(&c);
  Recorder rec;
  rec.start_result = GHSRV_ERR_OOM;
  g_recorder = &rec;
  GHSRV_Engine * e = kSentinelEngine;
  EXPECT_EQ(ghsrv_engine_create_with(GHSRV_ROLE_SERVER, GHSRV_ENGINE_HTTP2,
                &kRecording, nullptr, nullptr, 0, &c.allocator, &e),
      GHSRV_ERR_OOM);
  g_recorder = nullptr;
  EXPECT_EQ(e, kSentinelEngine);
  EXPECT_GT(c.allocations, 0u);
  EXPECT_EQ(c.frees, c.allocations);
  EXPECT_TRUE(Reached(rec, "start"));
  EXPECT_EQ(rec.stops, 0);
}

TEST(EngineCreate, DestroyStopsTheProtocolOnce) {
  Recorder rec;
  GHSRV_Engine * e = MakeRecorded(GHSRV_ROLE_CLIENT, GHSRV_ENGINE_HTTP1, &rec);
  ghsrv_engine_destroy(e);
  EXPECT_EQ(rec.stops, 1);
}

TEST(EngineCreate, DestroyIgnoresNull) {
  ghsrv_engine_destroy(nullptr);
}

TEST(EngineCreate, RoleAndKindOfNullAreZero) {
  EXPECT_EQ(static_cast<int>(ghsrv_engine_role(nullptr)), 0);
  EXPECT_EQ(static_cast<int>(ghsrv_engine_kind(nullptr)), 0);
}

// ---- Time ------------------------------------------------------------------

// The latest time accepted, plus the longest timeout, is still a deadline and
// not "none"; one past it is refused.
TEST(EngineTime, CreateRefusesATimeWhereADeadlineCouldWrap) {
  static_assert(GHSRV_TIME_MAX + UINT32_MAX < GHSRV_DEADLINE_NONE,
      "a deadline can reach GHSRV_DEADLINE_NONE");
  static_assert(GHSRV_TIME_MAX + UINT32_MAX + 1 == GHSRV_DEADLINE_NONE,
      "GHSRV_TIME_MAX is not the latest safe time");
  GHSRV_Engine * e = nullptr;
  ASSERT_EQ(ghsrv_engine_create(GHSRV_ROLE_SERVER, GHSRV_ENGINE_HTTP1, nullptr,
                nullptr, GHSRV_TIME_MAX, nullptr, &e),
      GHSRV_OK);
  ghsrv_engine_destroy(e);
  for (uint64_t t : {GHSRV_TIME_MAX + 1, GHSRV_DEADLINE_NONE}) {
    e = kSentinelEngine;
    EXPECT_EQ(ghsrv_engine_create(GHSRV_ROLE_SERVER, GHSRV_ENGINE_HTTP1,
                  nullptr, nullptr, t, nullptr, &e),
        GHSRV_ERR_INVALID)
        << t;
    EXPECT_EQ(e, kSentinelEngine);
  }
}

// Every call that takes the time refuses one earlier than the last told, and
// one past GHSRV_TIME_MAX, before the protocol sees it and without keeping it.
// The same time again, or a later one, gets through; it is kept only when the
// protocol takes the call, so a refused call leaves an earlier time in order.
TEST(EngineTime, EveryTimedCallRefusesTimeGoingBackOrPastTheMax) {
  for (GHSRV_Role role : kRoles) {
    for (GHSRV_EngineKind kind : kKinds) {
      for (const TimedCall & c : kTimedCalls) {
        if (!RoleMayCall(role, c.name)) {
          continue;
        }
        Recorder rec;
        GHSRV_Engine * e = MakeRecorded(role, kind, &rec);
        EXPECT_EQ(e->now_ms, kStart);
        EXPECT_EQ(c.call(e, kStart - 1), GHSRV_ERR_INVALID) << c.name;
        EXPECT_EQ(c.call(e, GHSRV_TIME_MAX + 1), GHSRV_ERR_INVALID) << c.name;
        EXPECT_EQ(c.call(e, GHSRV_DEADLINE_NONE), GHSRV_ERR_INVALID) << c.name;
        EXPECT_FALSE(Reached(rec, c.name)) << c.name;
        EXPECT_EQ(e->now_ms, kStart) << c.name;
        // The protocol refuses: it saw the time, which is not kept.
        EXPECT_EQ(c.call(e, kStart + 5), rec.answer) << c.name;
        EXPECT_EQ(rec.now_ms, kStart + 5) << c.name;
        EXPECT_EQ(e->now_ms, kStart) << c.name;
        rec.answer = GHSRV_OK;
        EXPECT_EQ(c.call(e, kStart), GHSRV_OK) << c.name;
        EXPECT_EQ(rec.now_ms, kStart) << c.name;
        EXPECT_EQ(c.call(e, kStart + 7), GHSRV_OK) << c.name;
        EXPECT_EQ(rec.now_ms, kStart + 7) << c.name;
        EXPECT_EQ(e->now_ms, kStart + 7) << c.name;
        EXPECT_EQ(c.call(e, kStart + 6), GHSRV_ERR_INVALID) << c.name;
        EXPECT_EQ(e->now_ms, kStart + 7) << c.name;
        ghsrv_engine_destroy(e);
      }
    }
  }
}

// The time one call keeps binds every other call. Before a protocol is
// built, the only call taken is taking none of the output; every other call
// is unsupported, and keeps no time.
TEST(EngineTime, TheKeptTimeBindsEveryOtherCall) {
  for (const Pair & p : kUnbuilt) {
    GHSRV_Engine * e = Make(p.role, p.kind);
    GHSRV_EngineEvent event;
    EXPECT_EQ(ghsrv_engine_tick(e, 9000, &event), GHSRV_ERR_UNSUPPORTED);
    EXPECT_EQ(e->now_ms, kStart);
    EXPECT_EQ(ghsrv_engine_output_consume(e, 5000, 0), GHSRV_OK);
    EXPECT_EQ(e->now_ms, 5000u);
    for (const TimedCall & c : kTimedCalls) {
      if (!RoleMayCall(p.role, c.name)) {
        continue;
      }
      EXPECT_EQ(c.call(e, 4999), GHSRV_ERR_INVALID) << c.name;
    }
    ghsrv_engine_destroy(e);
  }
  // And with a protocol running.
  GHSRV_Engine * e = Make(GHSRV_ROLE_SERVER, GHSRV_ENGINE_HTTP1);
  GHSRV_EngineEvent event;
  EXPECT_EQ(ghsrv_engine_tick(e, 5000, &event), GHSRV_OK);
  for (const TimedCall & c : kTimedCalls) {
    if (!RoleMayCall(GHSRV_ROLE_SERVER, c.name)) {
      continue;
    }
    EXPECT_EQ(c.call(e, 4999), GHSRV_ERR_INVALID) << c.name;
  }
  ghsrv_engine_destroy(e);
}

TEST(EngineTime, AShutdownAlwaysHasADeadline) {
  Recorder rec;
  GHSRV_Engine * e = MakeRecorded(GHSRV_ROLE_SERVER, GHSRV_ENGINE_HTTP2, &rec);
  EXPECT_EQ(ghsrv_engine_shutdown(e, kStart, GHSRV_DEADLINE_NONE),
      GHSRV_ERR_INVALID);
  EXPECT_FALSE(Reached(rec, "shutdown"));
  // A deadline already passed is a drain that ends at once, not an error.
  EXPECT_EQ(ghsrv_engine_shutdown(e, kStart, kStart - 1), rec.answer);
  EXPECT_EQ(rec.deadline_ms, kStart - 1);
  ghsrv_engine_destroy(e);
}

// ---- Calls only one role may make --------------------------------------------

// A client has no response to send. The role is checked before anything
// else: with arguments that are otherwise right, at a time that would be
// kept, the call is refused, the protocol never sees it, and the time is not
// kept.
TEST(EngineRole, AClientEngineCannotRespond) {
  for (GHSRV_EngineKind kind : kKinds) {
    Recorder rec;
    GHSRV_Engine * e = MakeRecorded(GHSRV_ROLE_CLIENT, kind, &rec);
    const GHSRV_ResponseHead head = AResponse();
    EXPECT_EQ(ghsrv_engine_respond(e, kStart, 1, &head, 1), GHSRV_ERR_INVALID)
        << kind;
    EXPECT_EQ(ghsrv_engine_respond(e, kStart + 10, 1, &head, 0),
        GHSRV_ERR_INVALID)
        << kind;
    EXPECT_FALSE(Reached(rec, "respond")) << kind;
    EXPECT_EQ(e->now_ms, kStart) << kind;
    ghsrv_engine_destroy(e);
  }
}

// A server starts no exchange of its own.
TEST(EngineRole, AServerEngineCannotSendARequest) {
  for (GHSRV_EngineKind kind : kKinds) {
    Recorder rec;
    GHSRV_Engine * e = MakeRecorded(GHSRV_ROLE_SERVER, kind, &rec);
    const GHSRV_RequestHead head = ARequest();
    uint64_t exchange = kUntouched;
    EXPECT_EQ(ghsrv_engine_request(e, kStart + 10, &head, 1, &exchange),
        GHSRV_ERR_INVALID)
        << kind;
    EXPECT_EQ(exchange, kUntouched);
    EXPECT_FALSE(Reached(rec, "request")) << kind;
    EXPECT_EQ(e->now_ms, kStart) << kind;
    ghsrv_engine_destroy(e);
  }
}

// In its own role the call gets past the checks to the protocol.
TEST(EngineRole, EachRolesOwnCallReachesTheProtocol) {
  for (GHSRV_EngineKind kind : kKinds) {
    Recorder srec;
    Recorder crec;
    GHSRV_Engine * server = MakeRecorded(GHSRV_ROLE_SERVER, kind, &srec);
    GHSRV_Engine * client = MakeRecorded(GHSRV_ROLE_CLIENT, kind, &crec);
    const GHSRV_ResponseHead response = AResponse();
    const GHSRV_RequestHead request = ARequest();
    uint64_t exchange = kUntouched;
    EXPECT_EQ(ghsrv_engine_respond(server, kStart, 1, &response, 1),
        srec.answer);
    EXPECT_EQ(ghsrv_engine_request(client, kStart, &request, 1, &exchange),
        crec.answer);
    EXPECT_TRUE(Reached(srec, "respond"));
    EXPECT_TRUE(Reached(crec, "request"));
    EXPECT_EQ(exchange, 5u);
    ghsrv_engine_destroy(server);
    ghsrv_engine_destroy(client);
  }
}

// Every entry of the protocol's table, start included, sees the role the
// engine was made with: nothing in the shared layer substitutes one.
TEST(EngineRole, EveryProtocolEntrySeesTheRoleItWasCreatedWith) {
  for (GHSRV_Role role : kRoles) {
    for (GHSRV_EngineKind kind : kKinds) {
      Recorder rec;
      GHSRV_Engine * e = MakeRecorded(role, kind, &rec);
      for (const TimedCall & c : kTimedCalls) {
        c.call(e, kStart);
      }
      ghsrv_engine_wants_read(e);
      ghsrv_engine_output(e, nullptr);
      ghsrv_engine_next_deadline(e);
      // start, every timed call the role may make, the three queries, and
      // the output query output_consume makes to check its count before the
      // time is kept.
      size_t expected = 1 + 3 + 1;
      for (const TimedCall & c : kTimedCalls) {
        expected += RoleMayCall(role, c.name) ? 1 : 0;
      }
      EXPECT_EQ(rec.calls.size(), expected) << role << " " << kind;
      ASSERT_EQ(rec.roles.size(), rec.calls.size());
      for (size_t i = 0; i < rec.roles.size(); i++) {
        EXPECT_EQ(rec.roles[i], role) << rec.calls[i] << " " << kind;
      }
      EXPECT_EQ(Reached(rec, "respond"), role == GHSRV_ROLE_SERVER);
      EXPECT_EQ(Reached(rec, "request"), role == GHSRV_ROLE_CLIENT);
      ghsrv_engine_destroy(e);
    }
  }
}

TEST(EngineRole, NullEngineCannotRespondOrRequest) {
  const GHSRV_ResponseHead response = AResponse();
  const GHSRV_RequestHead request = ARequest();
  uint64_t exchange = kUntouched;
  EXPECT_EQ(ghsrv_engine_respond(nullptr, 0, 1, &response, 1),
      GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_engine_request(nullptr, 0, &request, 1, &exchange),
      GHSRV_ERR_INVALID);
  EXPECT_EQ(exchange, kUntouched);
}

// ---- The shared checks -------------------------------------------------------

TEST(EngineArguments, RespondRefusesABadHead) {
  for (GHSRV_EngineKind kind : kKinds) {
    Recorder rec;
    GHSRV_Engine * e = MakeRecorded(GHSRV_ROLE_SERVER, kind, &rec);
    GHSRV_ResponseHead head = AResponse();
    EXPECT_EQ(ghsrv_engine_respond(e, kStart, 0, &head, 1), GHSRV_ERR_INVALID);
    EXPECT_EQ(ghsrv_engine_respond(e, kStart, 1, nullptr, 1),
        GHSRV_ERR_INVALID);
    for (uint16_t status : {0, 99, 600, 999}) {
      head = AResponse();
      head.status = status;
      EXPECT_EQ(ghsrv_engine_respond(e, kStart, 1, &head, 0),
          GHSRV_ERR_INVALID)
          << status;
    }
    // An interim response never ends the response.
    for (uint16_t status : {100, 103, 199}) {
      head = AResponse();
      head.status = status;
      EXPECT_EQ(ghsrv_engine_respond(e, kStart, 1, &head, 1),
          GHSRV_ERR_INVALID)
          << status;
      EXPECT_EQ(ghsrv_engine_respond(e, kStart, 1, &head, 0), rec.answer)
          << status;
    }
    for (uint16_t status : {200, 204, 599}) {
      head = AResponse();
      head.status = status;
      EXPECT_EQ(ghsrv_engine_respond(e, kStart, 1, &head, 1), rec.answer)
          << status;
    }
    // HTTP/2 has no 101; HTTP/1.1 does.
    head = AResponse();
    head.status = 101;
    EXPECT_EQ(ghsrv_engine_respond(e, kStart, 1, &head, 0),
        kind == GHSRV_ENGINE_HTTP2 ? GHSRV_ERR_INVALID : rec.answer)
        << kind;
    head = AResponse();
    head.fields = nullptr;
    EXPECT_EQ(ghsrv_engine_respond(e, kStart, 1, &head, 1), GHSRV_ERR_INVALID);
    head.field_count = 0;
    EXPECT_EQ(ghsrv_engine_respond(e, kStart, 1, &head, 1), rec.answer);
    ghsrv_engine_destroy(e);
  }
}

// Inside a field array: a name is never NULL or empty, and a value is NULL
// only when it is empty. Checked in every call that takes fields.
TEST(EngineArguments, EveryFieldArrayIsCheckedInside) {
  const GHSRV_Field bad[][2] = {
      {{"a", 1, "b", 1}, {nullptr, 0, "v", 1}},
      {{"a", 1, "b", 1}, {nullptr, 4, "v", 1}},
      {{"a", 1, "b", 1}, {"name", 0, "v", 1}},
      {{"a", 1, "b", 1}, {"name", 4, nullptr, 1}},
  };
  const GHSRV_Field good[] = {{"a", 1, "b", 1}, {"empty", 5, nullptr, 0}};
  for (GHSRV_EngineKind kind : kKinds) {
    Recorder srec;
    Recorder crec;
    GHSRV_Engine * s = MakeRecorded(GHSRV_ROLE_SERVER, kind, &srec);
    GHSRV_Engine * c = MakeRecorded(GHSRV_ROLE_CLIENT, kind, &crec);
    uint64_t exchange;
    for (const auto & fields : bad) {
      GHSRV_ResponseHead response = AResponse();
      response.fields = fields;
      response.field_count = 2;
      EXPECT_EQ(ghsrv_engine_respond(s, kStart, 1, &response, 1),
          GHSRV_ERR_INVALID);
      GHSRV_RequestHead request = ARequest();
      request.fields = fields;
      request.field_count = 2;
      EXPECT_EQ(ghsrv_engine_request(c, kStart, &request, 1, &exchange),
          GHSRV_ERR_INVALID);
      EXPECT_EQ(ghsrv_engine_send_trailers(s, kStart, 1, fields, 2),
          GHSRV_ERR_INVALID);
      EXPECT_EQ(ghsrv_engine_send_trailers(c, kStart, 1, fields, 2),
          GHSRV_ERR_INVALID);
    }
    EXPECT_TRUE(srec.calls.size() == 1 && crec.calls.size() == 1)
        << "a bad field reached the protocol";
    GHSRV_ResponseHead response = AResponse();
    response.fields = good;
    response.field_count = 2;
    EXPECT_EQ(ghsrv_engine_respond(s, kStart, 1, &response, 1), srec.answer);
    GHSRV_RequestHead request = ARequest();
    request.fields = good;
    request.field_count = 2;
    EXPECT_EQ(ghsrv_engine_request(c, kStart, &request, 1, &exchange),
        crec.answer);
    EXPECT_EQ(ghsrv_engine_send_trailers(s, kStart, 1, good, 2), srec.answer);
    EXPECT_EQ(ghsrv_engine_send_trailers(s, kStart, 1, nullptr, 0),
        srec.answer);
    EXPECT_EQ(ghsrv_engine_send_trailers(s, kStart, 1, nullptr, 1),
        GHSRV_ERR_INVALID);
    ghsrv_engine_destroy(s);
    ghsrv_engine_destroy(c);
  }
}

TEST(EngineArguments, RequestRefusesABadHead) {
  Recorder rec;
  GHSRV_Engine * e = MakeRecorded(GHSRV_ROLE_CLIENT, GHSRV_ENGINE_HTTP1, &rec);
  uint64_t exchange = kUntouched;
  GHSRV_RequestHead head = ARequest();
  EXPECT_EQ(ghsrv_engine_request(e, kStart, nullptr, 1, &exchange),
      GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_engine_request(e, kStart, &head, 1, nullptr),
      GHSRV_ERR_INVALID);
  head.method_len = 0;
  EXPECT_EQ(ghsrv_engine_request(e, kStart, &head, 1, &exchange),
      GHSRV_ERR_INVALID);
  head = ARequest();
  head.scheme_len = 0;
  EXPECT_EQ(ghsrv_engine_request(e, kStart, &head, 1, &exchange),
      GHSRV_ERR_INVALID);
  head = ARequest();
  head.scheme = nullptr;
  EXPECT_EQ(ghsrv_engine_request(e, kStart, &head, 1, &exchange),
      GHSRV_ERR_INVALID);
  head = ARequest();
  head.authority_len = 0;
  EXPECT_EQ(ghsrv_engine_request(e, kStart, &head, 1, &exchange),
      GHSRV_ERR_INVALID);
  head = ARequest();
  head.target = nullptr;
  EXPECT_EQ(ghsrv_engine_request(e, kStart, &head, 1, &exchange),
      GHSRV_ERR_INVALID);
  head = ARequest();
  head.fields = nullptr;
  EXPECT_EQ(ghsrv_engine_request(e, kStart, &head, 1, &exchange),
      GHSRV_ERR_INVALID);
  // A protocol belongs only to extended CONNECT.
  head = ARequest();
  head.protocol = "websocket";
  head.protocol_len = 9;
  EXPECT_EQ(ghsrv_engine_request(e, kStart, &head, 1, &exchange),
      GHSRV_ERR_INVALID);
  head = ARequest();
  head.protocol_len = 3;
  EXPECT_EQ(ghsrv_engine_request(e, kStart, &head, 1, &exchange),
      GHSRV_ERR_INVALID);
  EXPECT_EQ(exchange, kUntouched);
  EXPECT_FALSE(Reached(rec, "request"));
  ghsrv_engine_destroy(e);
}

// The three forms of a request head, each with what it must and must not
// carry, in both versions.
TEST(EngineArguments, RequestFormsFollowTheMethod) {
  for (GHSRV_EngineKind kind : kKinds) {
    Recorder rec;
    GHSRV_Engine * e = MakeRecorded(GHSRV_ROLE_CLIENT, kind, &rec);
    uint64_t exchange;
    GHSRV_RequestHead head = AConnect();
    EXPECT_EQ(ghsrv_engine_request(e, kStart, &head, 0, &exchange),
        rec.answer);
    head.target = "/";
    head.target_len = 1;
    EXPECT_EQ(ghsrv_engine_request(e, kStart, &head, 0, &exchange),
        GHSRV_ERR_INVALID);
    head = AConnect();
    head.scheme = "https";
    head.scheme_len = 5;
    EXPECT_EQ(ghsrv_engine_request(e, kStart, &head, 0, &exchange),
        GHSRV_ERR_INVALID);
    head = AConnect();
    head.authority_len = 0;
    EXPECT_EQ(ghsrv_engine_request(e, kStart, &head, 0, &exchange),
        GHSRV_ERR_INVALID);
    // Methods are case-sensitive: "connect" is an ordinary method.
    head = ARequest();
    head.method = "connect";
    head.method_len = 7;
    EXPECT_EQ(ghsrv_engine_request(e, kStart, &head, 0, &exchange),
        rec.answer);
    // Extended CONNECT is HTTP/2's alone, and carries scheme and target.
    head = AnExtendedConnect();
    EXPECT_EQ(ghsrv_engine_request(e, kStart, &head, 0, &exchange),
        kind == GHSRV_ENGINE_HTTP2 ? rec.answer : GHSRV_ERR_INVALID)
        << kind;
    head = AnExtendedConnect();
    head.target_len = 0;
    EXPECT_EQ(ghsrv_engine_request(e, kStart, &head, 0, &exchange),
        GHSRV_ERR_INVALID);
    head = AnExtendedConnect();
    head.scheme_len = 0;
    EXPECT_EQ(ghsrv_engine_request(e, kStart, &head, 0, &exchange),
        GHSRV_ERR_INVALID);
    ghsrv_engine_destroy(e);
  }
}

// 0 is no exchange in either version; HTTP/2 exchanges are 31-bit stream
// identifiers, so a larger one is refused before the protocol is asked.
TEST(EngineArguments, ExchangeIdsAreCheckedBeforeTheProtocol) {
  const uint64_t h2_max = UINT64_C(0x7FFFFFFF);
  for (GHSRV_Role role : kRoles) {
    for (GHSRV_EngineKind kind : kKinds) {
      Recorder rec;
      GHSRV_Engine * e = MakeRecorded(role, kind, &rec);
      size_t accepted;
      for (uint64_t x : {UINT64_C(0), h2_max, h2_max + 1, UINT64_MAX}) {
        const bool ok =
            x != 0 && (kind == GHSRV_ENGINE_HTTP1 || x <= h2_max);
        const GHSRV_Result want = ok ? rec.answer : GHSRV_ERR_INVALID;
        EXPECT_EQ(ghsrv_engine_send_body(e, kStart, x, kBytes, 3, 0,
                      &accepted),
            want)
            << x;
        EXPECT_EQ(ghsrv_engine_send_trailers(e, kStart, x, kOneField, 1),
            want)
            << x;
        EXPECT_EQ(ghsrv_engine_consume(e, kStart, x, 1), want) << x;
        EXPECT_EQ(ghsrv_engine_abort(e, kStart, x), want) << x;
        EXPECT_EQ(ghsrv_engine_fail(e, kStart, x), want) << x;
        if (role == GHSRV_ROLE_SERVER) {
          const GHSRV_ResponseHead head = AResponse();
          EXPECT_EQ(ghsrv_engine_respond(e, kStart, x, &head, 1), want) << x;
        }
        if (ok) {
          EXPECT_EQ(rec.exchange, x);
        }
      }
      ghsrv_engine_destroy(e);
    }
  }
}

TEST(EngineArguments, ProtocolCallsRefuseNullArguments) {
  const uint8_t bytes[] = {'x'};
  GHSRV_EngineEvent event;
  size_t n = 0;
  EXPECT_EQ(ghsrv_engine_feed(nullptr, 0, bytes, 1, &n, &event),
      GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_engine_finish(nullptr, 0, &event), GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_engine_tick(nullptr, 0, &event), GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_engine_send_body(nullptr, 0, 1, bytes, 1, 1, &n),
      GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_engine_send_trailers(nullptr, 0, 1, nullptr, 0),
      GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_engine_consume(nullptr, 0, 1, 1), GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_engine_abort(nullptr, 0, 1), GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_engine_fail(nullptr, 0, 1), GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_engine_shutdown(nullptr, 0, 1), GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_engine_output_consume(nullptr, 0, 0), GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_engine_output(nullptr, &n), nullptr);
  EXPECT_EQ(n, 0u);
  EXPECT_EQ(ghsrv_engine_next_deadline(nullptr), GHSRV_DEADLINE_NONE);
  EXPECT_EQ(ghsrv_engine_wants_read(nullptr), 0);

  Recorder rec;
  GHSRV_Engine * e = MakeRecorded(GHSRV_ROLE_SERVER, GHSRV_ENGINE_HTTP1, &rec);
  EXPECT_EQ(ghsrv_engine_feed(e, kStart, nullptr, 1, &n, &event),
      GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_engine_feed(e, kStart, bytes, 1, nullptr, &event),
      GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_engine_feed(e, kStart, bytes, 1, &n, nullptr),
      GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_engine_finish(e, kStart, nullptr), GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_engine_tick(e, kStart, nullptr), GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_engine_send_body(e, kStart, 1, nullptr, 1, 1, &n),
      GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_engine_send_body(e, kStart, 1, bytes, 1, 1, nullptr),
      GHSRV_ERR_INVALID);
  EXPECT_EQ(rec.calls.size(), 1u) << "a refused call reached the protocol";
  // No bytes may come with a NULL pointer.
  EXPECT_EQ(ghsrv_engine_feed(e, kStart, nullptr, 0, &n, &event), rec.answer);
  EXPECT_EQ(ghsrv_engine_send_body(e, kStart, 1, nullptr, 0, 1, &n),
      rec.answer);
  ghsrv_engine_destroy(e);
}

// ---- Handing calls to the protocol ---------------------------------------------

// Each entry point hands its arguments to the protocol unchanged, and
// returns the protocol's answer and outputs unchanged.
TEST(EngineDispatch, EveryEntryHandsItsArgumentsOnAndReturnsTheAnswer) {
  for (GHSRV_EngineKind kind : kKinds) {
    Recorder srec;
    Recorder crec;
    GHSRV_Engine * s = MakeRecorded(GHSRV_ROLE_SERVER, kind, &srec);
    GHSRV_Engine * c = MakeRecorded(GHSRV_ROLE_CLIENT, kind, &crec);
    GHSRV_EngineEvent event;
    size_t n = kUntouched;

    EXPECT_EQ(ghsrv_engine_feed(s, 2001, kBytes, 3, &n, &event), srec.answer);
    EXPECT_EQ(srec.now_ms, 2001u);
    EXPECT_EQ(srec.pointer, kBytes);
    EXPECT_EQ(n, 3u);
    EXPECT_EQ(event.type, GHSRV_ENGINE_EVENT_HEAD);
    EXPECT_EQ(event.request, &kReportedRequest);

    EXPECT_EQ(ghsrv_engine_finish(s, 2002, &event), srec.answer);
    EXPECT_EQ(srec.now_ms, 2002u);
    EXPECT_EQ(event.type, GHSRV_ENGINE_EVENT_CLOSE);

    EXPECT_EQ(ghsrv_engine_tick(s, 2003, &event), srec.answer);
    EXPECT_EQ(srec.now_ms, 2003u);
    EXPECT_EQ(event.type, GHSRV_ENGINE_EVENT_CANCELLED);
    EXPECT_EQ(event.exchange, 3u);

    EXPECT_EQ(ghsrv_engine_output_consume(s, 2004, 2), srec.answer);
    EXPECT_EQ(srec.now_ms, 2004u);
    EXPECT_EQ(srec.n, 2u);

    size_t len = kUntouched;
    EXPECT_EQ(ghsrv_engine_output(s, &len), kOutput);
    EXPECT_EQ(len, sizeof kOutput);
    EXPECT_EQ(ghsrv_engine_output(s, nullptr), kOutput);
    EXPECT_EQ(ghsrv_engine_wants_read(s), 7);
    EXPECT_EQ(ghsrv_engine_next_deadline(s), 4242u);

    const GHSRV_ResponseHead response = AResponse();
    EXPECT_EQ(ghsrv_engine_respond(s, 2005, 9, &response, 1), srec.answer);
    EXPECT_EQ(srec.now_ms, 2005u);
    EXPECT_EQ(srec.exchange, 9u);
    EXPECT_EQ(srec.pointer, &response);
    EXPECT_EQ(srec.end, 1);

    const GHSRV_RequestHead request = ARequest();
    uint64_t exchange = kUntouched;
    EXPECT_EQ(ghsrv_engine_request(c, 2006, &request, 0, &exchange),
        crec.answer);
    EXPECT_EQ(crec.now_ms, 2006u);
    EXPECT_EQ(crec.pointer, &request);
    EXPECT_EQ(crec.end, 0);
    EXPECT_EQ(exchange, 5u);

    n = kUntouched;
    EXPECT_EQ(ghsrv_engine_send_body(c, 2007, 11, kBytes, 2, 1, &n),
        crec.answer);
    EXPECT_EQ(crec.now_ms, 2007u);
    EXPECT_EQ(crec.exchange, 11u);
    EXPECT_EQ(crec.pointer, kBytes);
    EXPECT_EQ(crec.n, 2u);
    EXPECT_EQ(crec.end, 1);
    EXPECT_EQ(n, 2u);

    EXPECT_EQ(ghsrv_engine_send_trailers(s, 2008, 13, kOneField, 1),
        srec.answer);
    EXPECT_EQ(srec.now_ms, 2008u);
    EXPECT_EQ(srec.exchange, 13u);
    EXPECT_EQ(srec.pointer, kOneField);
    EXPECT_EQ(srec.n, 1u);

    EXPECT_EQ(ghsrv_engine_consume(c, 2009, 15, 100), crec.answer);
    EXPECT_EQ(crec.now_ms, 2009u);
    EXPECT_EQ(crec.exchange, 15u);
    EXPECT_EQ(crec.n, 100u);

    EXPECT_EQ(ghsrv_engine_abort(s, 2010, 17), srec.answer);
    EXPECT_EQ(srec.now_ms, 2010u);
    EXPECT_EQ(srec.exchange, 17u);

    EXPECT_EQ(ghsrv_engine_fail(c, 2010, 19), crec.answer);
    EXPECT_EQ(crec.now_ms, 2010u);
    EXPECT_EQ(crec.exchange, 19u);

    EXPECT_EQ(ghsrv_engine_shutdown(c, 2011, 9000), crec.answer);
    EXPECT_EQ(crec.now_ms, 2011u);
    EXPECT_EQ(crec.deadline_ms, 9000u);

    ghsrv_engine_destroy(s);
    ghsrv_engine_destroy(c);
  }
}

// ---- With no protocol built ------------------------------------------------------

// Until a protocol is built for a role, every call that would run it says
// so, and writes none of its outputs.
TEST(EngineUnbuilt, EveryProtocolCallIsUnsupportedAndWritesNothing) {
  for (const Pair & p : kUnbuilt) {
    {
      const GHSRV_Role role = p.role;
      GHSRV_Engine * e = Make(p.role, p.kind);
      GHSRV_EngineEvent event;
      std::memset(&event, 0x5A, sizeof event);
      GHSRV_EngineEvent untouched = event;
      size_t consumed = kUntouched;
      size_t accepted = kUntouched;
      uint64_t exchange = kUntouched;
      EXPECT_EQ(ghsrv_engine_feed(e, 1001, kBytes, sizeof kBytes, &consumed,
                    &event),
          GHSRV_ERR_UNSUPPORTED);
      EXPECT_EQ(ghsrv_engine_finish(e, 1002, &event), GHSRV_ERR_UNSUPPORTED);
      EXPECT_EQ(ghsrv_engine_tick(e, 1003, &event), GHSRV_ERR_UNSUPPORTED);
      EXPECT_EQ(ghsrv_engine_send_body(e, 1003, 1, kBytes, sizeof kBytes, 1,
                    &accepted),
          GHSRV_ERR_UNSUPPORTED);
      EXPECT_EQ(ghsrv_engine_send_trailers(e, 1003, 1, kOneField, 1),
          GHSRV_ERR_UNSUPPORTED);
      EXPECT_EQ(ghsrv_engine_consume(e, 1003, 1, 3), GHSRV_ERR_UNSUPPORTED);
      EXPECT_EQ(ghsrv_engine_abort(e, 1003, 1), GHSRV_ERR_UNSUPPORTED);
      EXPECT_EQ(ghsrv_engine_fail(e, 1003, 1), GHSRV_ERR_UNSUPPORTED);
      EXPECT_EQ(ghsrv_engine_shutdown(e, 1003, 2000), GHSRV_ERR_UNSUPPORTED);
      if (role == GHSRV_ROLE_SERVER) {
        const GHSRV_ResponseHead head = AResponse();
        EXPECT_EQ(ghsrv_engine_respond(e, 1003, 1, &head, 1),
            GHSRV_ERR_UNSUPPORTED);
      } else {
        const GHSRV_RequestHead head = ARequest();
        EXPECT_EQ(ghsrv_engine_request(e, 1003, &head, 1, &exchange),
            GHSRV_ERR_UNSUPPORTED);
      }
      EXPECT_EQ(consumed, kUntouched);
      EXPECT_EQ(accepted, kUntouched);
      EXPECT_EQ(exchange, kUntouched);
      EXPECT_EQ(std::memcmp(&event, &untouched, sizeof event), 0);
      ghsrv_engine_destroy(e);
    }
  }
}

// What an engine with nothing running can truthfully say: no output, no
// deadline, no wish to read.
TEST(EngineUnbuilt, HasNoOutputNoDeadlineAndDoesNotRead) {
  for (const Pair & p : kUnbuilt) {
    {
      GHSRV_Engine * e = Make(p.role, p.kind);
      size_t len = kUntouched;
      EXPECT_EQ(ghsrv_engine_output(e, &len), nullptr);
      EXPECT_EQ(len, 0u);
      EXPECT_EQ(ghsrv_engine_output(e, nullptr), nullptr);
      EXPECT_EQ(ghsrv_engine_output_consume(e, kStart, 0), GHSRV_OK);
      EXPECT_EQ(ghsrv_engine_output_consume(e, kStart, 1), GHSRV_ERR_INVALID);
      EXPECT_EQ(ghsrv_engine_next_deadline(e), GHSRV_DEADLINE_NONE);
      EXPECT_EQ(ghsrv_engine_wants_read(e), 0);
      ghsrv_engine_destroy(e);
    }
  }
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
