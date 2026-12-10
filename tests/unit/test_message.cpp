/**
 * @file
 *
 * The shared message layer: the content-length count, which is built; the
 * date's range; and every other entry point declared and, until each rule is
 * built, saying so in both roles and both versions, writing none of its
 * outputs.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include <ghoti.io/http-server/http-server.h>

#include "../../src/message/message_internal.h"

#include <array>
#include <cstdint>
#include <cstring>
#include <set>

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

GHSRV_SentLength Start(GHSRV_ContentRule rule, int declared, uint64_t len) {
  GHSRV_SentLength c;
  std::memset(&c, 0x5A, sizeof c);
  EXPECT_EQ(ghsrv_message_length_start(&c, rule, declared, len), GHSRV_OK);
  return c;
}

}  // namespace

// ---- The content-length count ------------------------------------------------

TEST(MessageLength, FramedContentMustMeetItsDeclaredLengthExactly) {
  GHSRV_SentLength c = Start(GHSRV_CONTENT_FRAMED, 1, 10);
  EXPECT_EQ(ghsrv_message_length_end(&c), GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_message_length_add(&c, 4), GHSRV_OK);
  EXPECT_EQ(ghsrv_message_length_add(&c, 0), GHSRV_OK);
  EXPECT_EQ(ghsrv_message_length_end(&c), GHSRV_ERR_INVALID);
  // One byte past the declared length is refused, and leaves the count.
  EXPECT_EQ(ghsrv_message_length_add(&c, 7), GHSRV_ERR_INVALID);
  EXPECT_EQ(c.sent, 4u);
  EXPECT_EQ(ghsrv_message_length_add(&c, 6), GHSRV_OK);
  EXPECT_EQ(ghsrv_message_length_end(&c), GHSRV_OK);
  EXPECT_EQ(ghsrv_message_length_add(&c, 1), GHSRV_ERR_INVALID);
}

TEST(MessageLength, UndeclaredFramedContentHasNoBound) {
  GHSRV_SentLength c = Start(GHSRV_CONTENT_FRAMED, 0, 12345);
  EXPECT_EQ(c.length, 0u);
  EXPECT_EQ(ghsrv_message_length_end(&c), GHSRV_OK);
  EXPECT_EQ(ghsrv_message_length_add(&c, SIZE_MAX), GHSRV_OK);
  EXPECT_EQ(ghsrv_message_length_end(&c), GHSRV_OK);
}

// A response to HEAD or a 304 may declare the length of the content it does
// not carry: the end is not a shortfall, and any content is refused.
TEST(MessageLength, ADeclaredLengthWithNoContentIsNotAShortfall) {
  for (int declared : {0, 1}) {
    GHSRV_SentLength c = Start(GHSRV_CONTENT_NONE, declared, 5000);
    EXPECT_EQ(ghsrv_message_length_end(&c), GHSRV_OK) << declared;
    EXPECT_EQ(ghsrv_message_length_add(&c, 0), GHSRV_OK) << declared;
    EXPECT_EQ(ghsrv_message_length_add(&c, 1), GHSRV_ERR_INVALID) << declared;
    EXPECT_EQ(c.sent, 0u);
    EXPECT_EQ(ghsrv_message_length_end(&c), GHSRV_OK) << declared;
  }
}

// A 2xx to CONNECT declares no length, and its tunnel has none.
TEST(MessageLength, ATunnelDeclaresNoLength) {
  GHSRV_SentLength c;
  EXPECT_EQ(ghsrv_message_length_start(&c, GHSRV_CONTENT_TUNNEL, 1, 10),
      GHSRV_ERR_INVALID);
  c = Start(GHSRV_CONTENT_TUNNEL, 0, 0);
  EXPECT_EQ(ghsrv_message_length_add(&c, 1 << 20), GHSRV_OK);
  EXPECT_EQ(ghsrv_message_length_end(&c), GHSRV_OK);
}

TEST(MessageLength, RefusesNullAndARuleOutsideTheEnum) {
  GHSRV_SentLength c;
  std::memset(&c, 0x5A, sizeof c);
  const GHSRV_SentLength untouched = c;
  EXPECT_EQ(ghsrv_message_length_start(nullptr, GHSRV_CONTENT_FRAMED, 0, 0),
      GHSRV_ERR_INVALID);
  // 0 and 4 lie within the range the enumeration can hold.
  for (int rule : {0, 4}) {
    EXPECT_EQ(ghsrv_message_length_start(
                  &c, static_cast<GHSRV_ContentRule>(rule), 0, 0),
        GHSRV_ERR_INVALID)
        << rule;
  }
  EXPECT_EQ(std::memcmp(&c, &untouched, sizeof c), 0);
  EXPECT_EQ(ghsrv_message_length_add(nullptr, 1), GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_message_length_end(nullptr), GHSRV_ERR_INVALID);
}

// ---- The date's range ----------------------------------------------------------

// An IMF-fixdate has a four-digit year: years 1 to 9999, and nothing outside.
TEST(MessageDate, RefusesATimeOutsideYearsOneTo9999) {
  char out[GHSRV_DATE_LENGTH + 1];
  for (int64_t t : {GHSRV_DATE_MIN - 1, GHSRV_DATE_MAX + 1, INT64_MIN,
           INT64_MAX}) {
    std::memset(out, 'x', sizeof out);
    EXPECT_EQ(ghsrv_message_date(t, out), GHSRV_ERR_INVALID) << t;
    for (char c : out) {
      EXPECT_EQ(c, 'x');
    }
  }
  EXPECT_EQ(ghsrv_message_date(0, nullptr), GHSRV_ERR_INVALID);
  // Inside the range the date is not built yet. 784111777 is the example
  // date of RFC 9110, section 5.6.7.
  for (int64_t t : {GHSRV_DATE_MIN, int64_t{784111777}, GHSRV_DATE_MAX}) {
    std::memset(out, 'x', sizeof out);
    EXPECT_EQ(ghsrv_message_date(t, out), GHSRV_ERR_UNSUPPORTED) << t;
    for (char c : out) {
      EXPECT_EQ(c, 'x');
    }
  }
}

// ---- Not built yet ---------------------------------------------------------------

TEST(MessageUnbuilt, ExpectSaysItIsNotBuiltAtEveryPoint) {
  GHSRV_ExchangeState state;
  std::memset(&state, 0, sizeof state);
  for (GHSRV_Role role : kRoles) {
    for (GHSRV_EngineKind kind : kKinds) {
      const GHSRV_MessageInfo request = ARequest(kind);
      for (int at = GHSRV_EXPECT_AT_HEAD;
           at <= GHSRV_EXPECT_AT_FINAL_RESPONSE; at++) {
        auto action = static_cast<GHSRV_ExpectAction>(0x5A);
        EXPECT_EQ(ghsrv_message_expect(role, &request,
                      static_cast<GHSRV_ExpectPoint>(at), &state, &action),
            GHSRV_ERR_UNSUPPORTED);
        EXPECT_EQ(static_cast<int>(action), 0x5A);
      }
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

TEST(MessageUnbuilt, RefusalOutcomeSaysItIsNotBuiltForEveryCause) {
  GHSRV_ExchangeState state;
  std::memset(&state, 0, sizeof state);
  for (GHSRV_Role role : kRoles) {
    for (GHSRV_EngineKind kind : kKinds) {
      for (int cause = GHSRV_REFUSE_MALFORMED; cause <= GHSRV_REFUSE_DRAINING;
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

// ---- The timeout kinds are the timeouts ------------------------------------------

namespace {

struct TimeoutRow {
  uint32_t GHSRV_Timeouts::*member;
  GHSRV_TimeoutKind kind;
};

// Each field of GHSRV_Timeouts and the kind that names it firing. A progress
// rule's four fields (stall, rate, window, grace) are one kind, because they
// are one rule. The array's size is tied to the struct's, so a timeout added
// to the struct fails to compile until it is given a kind here.
constexpr std::array<TimeoutRow, 21> kRows = {{
    {&GHSRV_Timeouts::h1_head_ms, GHSRV_TIMEOUT_H1_HEAD},
    {&GHSRV_Timeouts::h1_idle_ms, GHSRV_TIMEOUT_H1_IDLE},
    {&GHSRV_Timeouts::h2_header_block_ms, GHSRV_TIMEOUT_H2_HEADER_BLOCK},
    {&GHSRV_Timeouts::h2_stream_head_ms, GHSRV_TIMEOUT_H2_STREAM_HEAD},
    {&GHSRV_Timeouts::h2_idle_ms, GHSRV_TIMEOUT_H2_IDLE},
    {&GHSRV_Timeouts::h2_settings_ack_ms, GHSRV_TIMEOUT_H2_SETTINGS_ACK},
    {&GHSRV_Timeouts::body_stall_ms, GHSRV_TIMEOUT_BODY_PROGRESS},
    {&GHSRV_Timeouts::body_min_bytes_per_second, GHSRV_TIMEOUT_BODY_PROGRESS},
    {&GHSRV_Timeouts::body_rate_window_ms, GHSRV_TIMEOUT_BODY_PROGRESS},
    {&GHSRV_Timeouts::body_rate_grace_ms, GHSRV_TIMEOUT_BODY_PROGRESS},
    {&GHSRV_Timeouts::write_stall_ms, GHSRV_TIMEOUT_WRITE_PROGRESS},
    {&GHSRV_Timeouts::write_min_bytes_per_second,
        GHSRV_TIMEOUT_WRITE_PROGRESS},
    {&GHSRV_Timeouts::write_rate_window_ms, GHSRV_TIMEOUT_WRITE_PROGRESS},
    {&GHSRV_Timeouts::write_rate_grace_ms, GHSRV_TIMEOUT_WRITE_PROGRESS},
    {&GHSRV_Timeouts::pha_answer_ms, GHSRV_TIMEOUT_PHA_ANSWER},
    {&GHSRV_Timeouts::revocation_fetch_ms, GHSRV_TIMEOUT_REVOCATION_FETCH},
    {&GHSRV_Timeouts::revocation_url_ms, GHSRV_TIMEOUT_REVOCATION_URL},
    {&GHSRV_Timeouts::ws_close_ms, GHSRV_TIMEOUT_WS_CLOSE},
    {&GHSRV_Timeouts::ws_ping_interval_ms, GHSRV_TIMEOUT_WS_PING},
    {&GHSRV_Timeouts::ws_idle_ms, GHSRV_TIMEOUT_WS_IDLE},
    {&GHSRV_Timeouts::linger_ms, GHSRV_TIMEOUT_LINGER},
}};
static_assert(kRows.size() * sizeof(uint32_t) == sizeof(GHSRV_Timeouts),
    "GHSRV_Timeouts changed: give every field its GHSRV_TimeoutKind here");

constexpr bool RowsDistinct() {
  for (size_t i = 0; i < kRows.size(); i++) {
    for (size_t j = i + 1; j < kRows.size(); j++) {
      if (kRows[i].member == kRows[j].member) {
        return false;
      }
    }
  }
  return true;
}
static_assert(RowsDistinct(), "a field of GHSRV_Timeouts is listed twice");

}  // namespace

// The kinds are exactly the struct's timeouts and the drain: every kind but
// the drain names some field, and every field names a kind in the enum.
TEST(MessageDeclared, EveryTimeoutHasAKindAndEveryKindATimeout) {
  std::set<int> named;
  for (const TimeoutRow & row : kRows) {
    EXPECT_GE(row.kind, GHSRV_TIMEOUT_H1_HEAD);
    EXPECT_LE(row.kind, GHSRV_TIMEOUT_DRAIN);
    named.insert(row.kind);
  }
  for (int kind = GHSRV_TIMEOUT_H1_HEAD; kind <= GHSRV_TIMEOUT_DRAIN;
       kind++) {
    // The drain's deadline is given to each stop, not set in the struct.
    EXPECT_EQ(named.count(kind), kind == GHSRV_TIMEOUT_DRAIN ? 0u : 1u)
        << kind;
  }
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
