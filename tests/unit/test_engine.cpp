/**
 * @file
 *
 * The engine interface: the role and the protocol it is made with, the calls
 * only one role may make, and every call that runs a protocol saying it is
 * not built yet.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include <ghoti.io/http-server/http-server.h>

#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <vector>

namespace {

const GHSRV_Role kRoles[] = {GHSRV_ROLE_SERVER, GHSRV_ROLE_CLIENT};
const GHSRV_EngineKind kKinds[] = {GHSRV_ENGINE_HTTP1, GHSRV_ENGINE_HTTP2};

// Counts what passes through it, and can be told to fail.
struct Counting {
  GHSRV_Allocator allocator;
  size_t allocations = 0;
  size_t frees = 0;
  bool fail = false;
};

void * CountingMalloc(void * ctx, size_t size) {
  auto * c = static_cast<Counting *>(ctx);
  if (c->fail) {
    return nullptr;
  }
  c->allocations++;
  return std::malloc(size == 0 ? 1 : size);
}

void * CountingCalloc(void * ctx, size_t n, size_t size) {
  auto * c = static_cast<Counting *>(ctx);
  if (c->fail) {
    return nullptr;
  }
  c->allocations++;
  return std::calloc(n == 0 ? 1 : n, size == 0 ? 1 : size);
}

void * CountingRealloc(void * ctx, void * p, size_t size) {
  auto * c = static_cast<Counting *>(ctx);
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

GHSRV_Engine * Make(GHSRV_Role role, GHSRV_EngineKind kind) {
  GHSRV_Engine * e = nullptr;
  EXPECT_EQ(ghsrv_engine_create(role, kind, nullptr, nullptr, 1000, nullptr, &e),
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

GHSRV_ResponseHead AResponse() {
  GHSRV_ResponseHead h;
  std::memset(&h, 0, sizeof h);
  h.status = 200;
  h.fields = kOneField;
  h.field_count = 1;
  return h;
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
TEST(EngineRole, CreateRefusesARoleOutsideTheEnum) {
  for (int role : {0, 3, -1}) {
    GHSRV_Engine * e = kSentinelEngine;
    EXPECT_EQ(ghsrv_engine_create(static_cast<GHSRV_Role>(role),
                  GHSRV_ENGINE_HTTP1, nullptr, nullptr, 0, nullptr, &e),
        GHSRV_ERR_INVALID)
        << role;
    EXPECT_EQ(e, kSentinelEngine);
  }
}

TEST(EngineCreate, RefusesAKindOutsideTheEnum) {
  for (int kind : {0, 3, -1}) {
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
  Counting c;
  MakeCounting(&c);
  GHSRV_Engine * e = nullptr;
  ASSERT_EQ(ghsrv_engine_create(GHSRV_ROLE_CLIENT, GHSRV_ENGINE_HTTP1, nullptr,
                nullptr, 0, &c.allocator, &e),
      GHSRV_OK);
  EXPECT_GT(c.allocations, 0u);
  ghsrv_engine_destroy(e);
  EXPECT_EQ(c.frees, c.allocations);
}

TEST(EngineCreate, AFailedAllocationIsOomAndWritesNothing) {
  Counting c;
  MakeCounting(&c);
  c.fail = true;
  GHSRV_Engine * e = kSentinelEngine;
  EXPECT_EQ(ghsrv_engine_create(GHSRV_ROLE_SERVER, GHSRV_ENGINE_HTTP1, nullptr,
                nullptr, 0, &c.allocator, &e),
      GHSRV_ERR_OOM);
  EXPECT_EQ(e, kSentinelEngine);
  EXPECT_EQ(c.frees, c.allocations);
}

TEST(EngineCreate, DestroyIgnoresNull) {
  ghsrv_engine_destroy(nullptr);
}

TEST(EngineCreate, RoleAndKindOfNullAreZero) {
  EXPECT_EQ(static_cast<int>(ghsrv_engine_role(nullptr)), 0);
  EXPECT_EQ(static_cast<int>(ghsrv_engine_kind(nullptr)), 0);
}

// ---- Calls only one role may make --------------------------------------------

// A client has no response to send. The role is checked before anything
// else, so the answer is the same whatever else is wrong with the call.
TEST(EngineRole, AClientEngineCannotRespond) {
  for (GHSRV_EngineKind kind : kKinds) {
    GHSRV_Engine * e = Make(GHSRV_ROLE_CLIENT, kind);
    const GHSRV_ResponseHead head = AResponse();
    EXPECT_EQ(ghsrv_engine_respond(e, 1, &head, 1), GHSRV_ERR_INVALID) << kind;
    GHSRV_ResponseHead bad = AResponse();
    bad.status = 42;
    EXPECT_EQ(ghsrv_engine_respond(e, 0, &bad, 0), GHSRV_ERR_INVALID) << kind;
    ghsrv_engine_destroy(e);
  }
}

// A server starts no exchange of its own.
TEST(EngineRole, AServerEngineCannotSendARequest) {
  for (GHSRV_EngineKind kind : kKinds) {
    GHSRV_Engine * e = Make(GHSRV_ROLE_SERVER, kind);
    const GHSRV_RequestHead head = ARequest();
    uint64_t exchange = kUntouched;
    EXPECT_EQ(ghsrv_engine_request(e, &head, 1, &exchange), GHSRV_ERR_INVALID)
        << kind;
    EXPECT_EQ(exchange, kUntouched);
    ghsrv_engine_destroy(e);
  }
}

// In its own role the call gets past the checks to the protocol, which is
// not built yet.
TEST(EngineRole, EachRolesOwnCallReachesTheProtocol) {
  for (GHSRV_EngineKind kind : kKinds) {
    GHSRV_Engine * server = Make(GHSRV_ROLE_SERVER, kind);
    GHSRV_Engine * client = Make(GHSRV_ROLE_CLIENT, kind);
    const GHSRV_ResponseHead response = AResponse();
    const GHSRV_RequestHead request = ARequest();
    uint64_t exchange = kUntouched;
    EXPECT_EQ(ghsrv_engine_respond(server, 1, &response, 1),
        GHSRV_ERR_UNSUPPORTED)
        << kind;
    EXPECT_EQ(ghsrv_engine_request(client, &request, 1, &exchange),
        GHSRV_ERR_UNSUPPORTED)
        << kind;
    EXPECT_EQ(exchange, kUntouched);
    ghsrv_engine_destroy(server);
    ghsrv_engine_destroy(client);
  }
}

TEST(EngineRole, NullEngineCannotRespondOrRequest) {
  const GHSRV_ResponseHead response = AResponse();
  const GHSRV_RequestHead request = ARequest();
  uint64_t exchange = kUntouched;
  EXPECT_EQ(ghsrv_engine_respond(nullptr, 1, &response, 1), GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_engine_request(nullptr, &request, 1, &exchange),
      GHSRV_ERR_INVALID);
  EXPECT_EQ(exchange, kUntouched);
}

TEST(EngineArguments, RespondRefusesABadHead) {
  GHSRV_Engine * e = Make(GHSRV_ROLE_SERVER, GHSRV_ENGINE_HTTP1);
  GHSRV_ResponseHead head = AResponse();
  EXPECT_EQ(ghsrv_engine_respond(e, 0, &head, 1), GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_engine_respond(e, 1, nullptr, 1), GHSRV_ERR_INVALID);
  for (uint16_t status : {0, 99, 600, 999}) {
    head = AResponse();
    head.status = status;
    EXPECT_EQ(ghsrv_engine_respond(e, 1, &head, 1), GHSRV_ERR_INVALID)
        << status;
  }
  for (uint16_t status : {100, 103, 599}) {
    head = AResponse();
    head.status = status;
    EXPECT_EQ(ghsrv_engine_respond(e, 1, &head, 0), GHSRV_ERR_UNSUPPORTED)
        << status;
  }
  head = AResponse();
  head.fields = nullptr;
  EXPECT_EQ(ghsrv_engine_respond(e, 1, &head, 1), GHSRV_ERR_INVALID);
  head.field_count = 0;
  EXPECT_EQ(ghsrv_engine_respond(e, 1, &head, 1), GHSRV_ERR_UNSUPPORTED);
  ghsrv_engine_destroy(e);
}

TEST(EngineArguments, RequestRefusesABadHead) {
  GHSRV_Engine * e = Make(GHSRV_ROLE_CLIENT, GHSRV_ENGINE_HTTP1);
  uint64_t exchange = kUntouched;
  GHSRV_RequestHead head = ARequest();
  EXPECT_EQ(ghsrv_engine_request(e, nullptr, 1, &exchange), GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_engine_request(e, &head, 1, nullptr), GHSRV_ERR_INVALID);
  head.method_len = 0;
  EXPECT_EQ(ghsrv_engine_request(e, &head, 1, &exchange), GHSRV_ERR_INVALID);
  head = ARequest();
  head.scheme = nullptr;
  EXPECT_EQ(ghsrv_engine_request(e, &head, 1, &exchange), GHSRV_ERR_INVALID);
  head = ARequest();
  head.authority_len = 0;
  EXPECT_EQ(ghsrv_engine_request(e, &head, 1, &exchange), GHSRV_ERR_INVALID);
  head = ARequest();
  head.target = nullptr;
  EXPECT_EQ(ghsrv_engine_request(e, &head, 1, &exchange), GHSRV_ERR_INVALID);
  head = ARequest();
  head.fields = nullptr;
  EXPECT_EQ(ghsrv_engine_request(e, &head, 1, &exchange), GHSRV_ERR_INVALID);
  EXPECT_EQ(exchange, kUntouched);
  ghsrv_engine_destroy(e);
}

// ---- Calls that run the protocol ---------------------------------------------

// Until a protocol is built, every call that would run it says so, in both
// roles, and writes none of its outputs.
TEST(EngineUnbuilt, EveryProtocolCallIsUnsupportedAndWritesNothing) {
  const uint8_t bytes[] = {'G', 'E', 'T'};
  for (GHSRV_Role role : kRoles) {
    for (GHSRV_EngineKind kind : kKinds) {
      GHSRV_Engine * e = Make(role, kind);
      GHSRV_EngineEvent event;
      std::memset(&event, 0x5A, sizeof event);
      GHSRV_EngineEvent untouched = event;
      size_t consumed = kUntouched;
      size_t accepted = kUntouched;
      EXPECT_EQ(ghsrv_engine_feed(e, 1001, bytes, sizeof bytes, &consumed,
                    &event),
          GHSRV_ERR_UNSUPPORTED);
      EXPECT_EQ(ghsrv_engine_finish(e, 1002, &event), GHSRV_ERR_UNSUPPORTED);
      EXPECT_EQ(ghsrv_engine_tick(e, 1003, &event), GHSRV_ERR_UNSUPPORTED);
      EXPECT_EQ(ghsrv_engine_send_body(e, 1, bytes, sizeof bytes, 1,
                    &accepted),
          GHSRV_ERR_UNSUPPORTED);
      EXPECT_EQ(ghsrv_engine_send_trailers(e, 1, kOneField, 1),
          GHSRV_ERR_UNSUPPORTED);
      EXPECT_EQ(ghsrv_engine_consume(e, 1, 3), GHSRV_ERR_UNSUPPORTED);
      EXPECT_EQ(ghsrv_engine_abort(e, 1), GHSRV_ERR_UNSUPPORTED);
      EXPECT_EQ(ghsrv_engine_shutdown(e), GHSRV_ERR_UNSUPPORTED);
      EXPECT_EQ(consumed, kUntouched);
      EXPECT_EQ(accepted, kUntouched);
      EXPECT_EQ(std::memcmp(&event, &untouched, sizeof event), 0);
      ghsrv_engine_destroy(e);
    }
  }
}

// What an engine with nothing running can truthfully say: no output, no
// deadline, no wish to read.
TEST(EngineUnbuilt, HasNoOutputNoDeadlineAndDoesNotRead) {
  for (GHSRV_Role role : kRoles) {
    for (GHSRV_EngineKind kind : kKinds) {
      GHSRV_Engine * e = Make(role, kind);
      size_t len = kUntouched;
      EXPECT_EQ(ghsrv_engine_output(e, &len), nullptr);
      EXPECT_EQ(len, 0u);
      EXPECT_EQ(ghsrv_engine_output(e, nullptr), nullptr);
      EXPECT_EQ(ghsrv_engine_output_consume(e, 0), GHSRV_OK);
      EXPECT_EQ(ghsrv_engine_output_consume(e, 1), GHSRV_ERR_INVALID);
      EXPECT_EQ(ghsrv_engine_next_deadline(e), GHSRV_DEADLINE_NONE);
      EXPECT_EQ(ghsrv_engine_wants_read(e), 0);
      ghsrv_engine_destroy(e);
    }
  }
}

TEST(EngineArguments, ProtocolCallsRefuseNullAndExchangeZero) {
  const uint8_t bytes[] = {'x'};
  GHSRV_EngineEvent event;
  size_t n = 0;
  EXPECT_EQ(ghsrv_engine_feed(nullptr, 0, bytes, 1, &n, &event),
      GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_engine_finish(nullptr, 0, &event), GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_engine_tick(nullptr, 0, &event), GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_engine_send_body(nullptr, 1, bytes, 1, 1, &n),
      GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_engine_send_trailers(nullptr, 1, nullptr, 0),
      GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_engine_consume(nullptr, 1, 1), GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_engine_abort(nullptr, 1), GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_engine_shutdown(nullptr), GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_engine_output_consume(nullptr, 0), GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_engine_output(nullptr, &n), nullptr);
  EXPECT_EQ(n, 0u);
  EXPECT_EQ(ghsrv_engine_next_deadline(nullptr), GHSRV_DEADLINE_NONE);
  EXPECT_EQ(ghsrv_engine_wants_read(nullptr), 0);

  GHSRV_Engine * e = Make(GHSRV_ROLE_SERVER, GHSRV_ENGINE_HTTP1);
  EXPECT_EQ(ghsrv_engine_feed(e, 0, nullptr, 1, &n, &event), GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_engine_feed(e, 0, bytes, 1, nullptr, &event),
      GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_engine_feed(e, 0, bytes, 1, &n, nullptr), GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_engine_feed(e, 0, nullptr, 0, &n, &event),
      GHSRV_ERR_UNSUPPORTED);
  EXPECT_EQ(ghsrv_engine_finish(e, 0, nullptr), GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_engine_tick(e, 0, nullptr), GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_engine_send_body(e, 0, bytes, 1, 1, &n), GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_engine_send_body(e, 1, nullptr, 1, 1, &n), GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_engine_send_body(e, 1, bytes, 1, 1, nullptr),
      GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_engine_send_trailers(e, 0, nullptr, 0), GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_engine_send_trailers(e, 1, nullptr, 1), GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_engine_consume(e, 0, 1), GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_engine_abort(e, 0), GHSRV_ERR_INVALID);
  ghsrv_engine_destroy(e);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
