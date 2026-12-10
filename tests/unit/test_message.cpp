/**
 * @file
 *
 * The shared message layer: every entry point is declared, and until each
 * rule is built it says so, in both roles and both versions, writing none of
 * its outputs.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include <ghoti.io/http-server/http-server.h>

#include "../../src/message/message_internal.h"

#include <cstring>

namespace {

const GHSRV_Role kRoles[] = {GHSRV_ROLE_SERVER, GHSRV_ROLE_CLIENT};
const GHSRV_EngineKind kKinds[] = {GHSRV_ENGINE_HTTP1, GHSRV_ENGINE_HTTP2};
const GHSRV_Field kFields[] = {{"expect", 6, "100-continue", 12}};

GHSRV_MessageInfo ARequest(GHSRV_EngineKind kind) {
  GHSRV_MessageInfo m;
  std::memset(&m, 0, sizeof m);
  m.kind = kind;
  m.version_minor = kind == GHSRV_ENGINE_HTTP1 ? 1 : 0;
  m.method = "POST";
  m.method_len = 4;
  m.fields = kFields;
  m.field_count = 1;
  return m;
}

GHSRV_MessageInfo AResponse(GHSRV_EngineKind kind) {
  GHSRV_MessageInfo m = ARequest(kind);
  m.method = "HEAD";
  m.status = 200;
  m.fields = nullptr;
  m.field_count = 0;
  return m;
}

GHSRV_Outcome Untouched() {
  GHSRV_Outcome o;
  std::memset(&o, 0x5A, sizeof o);
  return o;
}

}  // namespace

TEST(MessageUnbuilt, ExpectSaysItIsNotBuilt) {
  for (GHSRV_Role role : kRoles) {
    for (GHSRV_EngineKind kind : kKinds) {
      const GHSRV_MessageInfo request = ARequest(kind);
      auto action = static_cast<GHSRV_ExpectAction>(0x5A);
      EXPECT_EQ(ghsrv_message_expect(role, &request, &action),
          GHSRV_ERR_UNSUPPORTED);
      EXPECT_EQ(static_cast<int>(action), 0x5A);
    }
  }
}

TEST(MessageUnbuilt, ContentRuleSaysItIsNotBuilt) {
  for (GHSRV_Role role : kRoles) {
    for (GHSRV_EngineKind kind : kKinds) {
      const GHSRV_MessageInfo response = AResponse(kind);
      auto rule = static_cast<GHSRV_ContentRule>(0x5A);
      EXPECT_EQ(ghsrv_message_content_rule(role, &response, &rule),
          GHSRV_ERR_UNSUPPORTED);
      EXPECT_EQ(static_cast<int>(rule), 0x5A);
    }
  }
}

TEST(MessageUnbuilt, CheckFieldsSaysItIsNotBuilt) {
  for (GHSRV_Role role : kRoles) {
    for (GHSRV_EngineKind kind : kKinds) {
      const GHSRV_MessageInfo message = ARequest(kind);
      EXPECT_EQ(ghsrv_message_check_fields(role, &message),
          GHSRV_ERR_UNSUPPORTED);
    }
  }
}

TEST(MessageUnbuilt, DateSaysItIsNotBuilt) {
  char out[GHSRV_DATE_LENGTH + 1];
  std::memset(out, 'x', sizeof out);
  // 784111777 is the example date of RFC 9110, section 5.6.7.
  EXPECT_EQ(ghsrv_message_date(784111777, out), GHSRV_ERR_UNSUPPORTED);
  for (char c : out) {
    EXPECT_EQ(c, 'x');
  }
}

TEST(MessageUnbuilt, SentLengthSaysItIsNotBuilt) {
  GHSRV_SentLength check;
  std::memset(&check, 0x5A, sizeof check);
  const GHSRV_SentLength untouched = check;
  EXPECT_EQ(ghsrv_message_length_start(&check, 1, 10), GHSRV_ERR_UNSUPPORTED);
  EXPECT_EQ(ghsrv_message_length_add(&check, 4), GHSRV_ERR_UNSUPPORTED);
  EXPECT_EQ(ghsrv_message_length_end(&check), GHSRV_ERR_UNSUPPORTED);
  EXPECT_EQ(std::memcmp(&check, &untouched, sizeof check), 0);
}

TEST(MessageUnbuilt, RefusalOutcomeSaysItIsNotBuiltForEveryCause) {
  GHSRV_ExchangeState state;
  std::memset(&state, 0, sizeof state);
  for (GHSRV_Role role : kRoles) {
    for (GHSRV_EngineKind kind : kKinds) {
      for (int cause = GHSRV_REFUSE_MALFORMED; cause <= GHSRV_REFUSE_INTERNAL;
           cause++) {
        GHSRV_Outcome outcome = Untouched();
        const GHSRV_Outcome untouched = outcome;
        EXPECT_EQ(ghsrv_message_refusal_outcome(role, kind,
                      static_cast<GHSRV_RefusalCause>(cause), &state,
                      &outcome),
            GHSRV_ERR_UNSUPPORTED)
            << cause;
        EXPECT_EQ(std::memcmp(&outcome, &untouched, sizeof outcome), 0);
      }
    }
  }
}

TEST(MessageUnbuilt, TimeoutOutcomeSaysItIsNotBuiltForEveryTimeout) {
  GHSRV_ExchangeState state;
  std::memset(&state, 0, sizeof state);
  for (GHSRV_Role role : kRoles) {
    for (GHSRV_EngineKind kind : kKinds) {
      for (int which = GHSRV_TIMEOUT_H1_HEAD; which <= GHSRV_TIMEOUT_DRAIN;
           which++) {
        GHSRV_Outcome outcome = Untouched();
        const GHSRV_Outcome untouched = outcome;
        EXPECT_EQ(ghsrv_message_timeout_outcome(role, kind,
                      static_cast<GHSRV_TimeoutKind>(which), &state, &outcome),
            GHSRV_ERR_UNSUPPORTED)
            << which;
        EXPECT_EQ(std::memcmp(&outcome, &untouched, sizeof outcome), 0);
      }
    }
  }
}

// Every timeout of GHSRV_Timeouts has an outcome to decide, and only those
// and the drain: the timeout kinds are the struct's rows, with the two
// progress rules counted once each (stall and floor together) and the drain
// deadline, which is given to stop, added.
TEST(MessageDeclared, EveryTimeoutHasAKind) {
  EXPECT_EQ(GHSRV_TIMEOUT_DRAIN - GHSRV_TIMEOUT_H1_HEAD + 1, 16);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
