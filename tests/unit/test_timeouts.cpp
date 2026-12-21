/**
 * @file
 *
 * GHSRV_Timeouts: the accepted defaults, every field set, and the rules a set
 * of timeouts must meet.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include <ghoti.io/http-server/http-server.h>

#include <array>
#include <cstdint>
#include <cstring>

namespace {

struct Field {
  uint32_t GHSRV_Timeouts::*member;
  const char * name;
  // The value the design proposed and accepted, written out here rather than
  // read back from the header's macros, so that a changed macro is caught.
  uint32_t accepted;
};

// Every field, once, with its accepted default. The struct has one type
// throughout, so it has no padding and its size counts its fields: a field
// added to it fails the size assertion until it is listed here with its
// default, and the distinctness assertion catches a field listed twice in
// place of one left out.
constexpr std::array<Field, 20> kFields = {{
    {&GHSRV_Timeouts::h1_head_ms, "h1_head_ms", 10000},
    {&GHSRV_Timeouts::h1_idle_ms, "h1_idle_ms", 15000},
    {&GHSRV_Timeouts::h2_header_block_ms, "h2_header_block_ms", 10000},
    {&GHSRV_Timeouts::h2_idle_ms, "h2_idle_ms", 120000},
    {&GHSRV_Timeouts::h2_settings_ack_ms, "h2_settings_ack_ms", 10000},
    {&GHSRV_Timeouts::body_stall_ms, "body_stall_ms", 30000},
    {&GHSRV_Timeouts::body_min_bytes_per_second, "body_min_bytes_per_second",
        1024},
    {&GHSRV_Timeouts::body_rate_window_ms, "body_rate_window_ms", 10000},
    {&GHSRV_Timeouts::body_rate_grace_ms, "body_rate_grace_ms", 10000},
    {&GHSRV_Timeouts::write_stall_ms, "write_stall_ms", 30000},
    {&GHSRV_Timeouts::write_min_bytes_per_second,
        "write_min_bytes_per_second", 1024},
    {&GHSRV_Timeouts::write_rate_window_ms, "write_rate_window_ms", 10000},
    {&GHSRV_Timeouts::write_rate_grace_ms, "write_rate_grace_ms", 10000},
    {&GHSRV_Timeouts::pha_answer_ms, "pha_answer_ms", 10000},
    {&GHSRV_Timeouts::revocation_fetch_ms, "revocation_fetch_ms", 4000},
    {&GHSRV_Timeouts::revocation_url_ms, "revocation_url_ms", 2000},
    {&GHSRV_Timeouts::ws_close_ms, "ws_close_ms", 5000},
    {&GHSRV_Timeouts::ws_ping_interval_ms, "ws_ping_interval_ms", 30000},
    {&GHSRV_Timeouts::ws_idle_ms, "ws_idle_ms", 120000},
    {&GHSRV_Timeouts::linger_ms, "linger_ms", 2000},
}};
static_assert(kFields.size() * sizeof(uint32_t) == sizeof(GHSRV_Timeouts),
    "GHSRV_Timeouts changed: list every field in kFields with its default");

constexpr bool AllDistinct() {
  for (size_t i = 0; i < kFields.size(); i++) {
    for (size_t j = i + 1; j < kFields.size(); j++) {
      if (kFields[i].member == kFields[j].member) {
        return false;
      }
    }
  }
  return true;
}
static_assert(AllDistinct(), "a field of GHSRV_Timeouts is listed twice");

GHSRV_Timeouts Defaults() {
  GHSRV_Timeouts t;
  ghsrv_timeouts_default(&t);
  return t;
}

}  // namespace

// The gate for a field _default() leaves unset: whatever the struct held
// before, every byte of it is the same afterwards. A field it skips keeps the
// fill byte, and the two fills then differ.
TEST(Timeouts, DefaultSetsEveryFieldWhateverTheStructHeldBefore) {
  GHSRV_Timeouts a;
  GHSRV_Timeouts b;
  std::memset(&a, 0x00, sizeof a);
  std::memset(&b, 0xA5, sizeof b);
  ghsrv_timeouts_default(&a);
  ghsrv_timeouts_default(&b);
  EXPECT_EQ(std::memcmp(&a, &b, sizeof a), 0);
  for (const Field & f : kFields) {
    EXPECT_EQ(a.*f.member, b.*f.member) << f.name;
  }
}

// Every field, from the one table, so a field cannot be added without its
// accepted value.
TEST(Timeouts, DefaultsAreTheAcceptedValues) {
  const GHSRV_Timeouts t = Defaults();
  for (const Field & f : kFields) {
    EXPECT_EQ(t.*f.member, f.accepted) << f.name;
  }
}

TEST(Timeouts, DefaultIgnoresNull) {
  ghsrv_timeouts_default(nullptr);
}

TEST(Timeouts, DefaultsAreValid) {
  const GHSRV_Timeouts t = Defaults();
  EXPECT_EQ(ghsrv_timeouts_validate(&t), GHSRV_OK);
}

TEST(Timeouts, ValidateRefusesNull) {
  EXPECT_EQ(ghsrv_timeouts_validate(nullptr), GHSRV_ERR_INVALID);
}

// There is no "never": a zero would be a wait that is either instant or
// endless, and neither is a timeout.
TEST(Timeouts, ValidateRefusesEachFieldAtZero) {
  for (const Field & f : kFields) {
    GHSRV_Timeouts t = Defaults();
    t.*f.member = 0;
    EXPECT_EQ(ghsrv_timeouts_validate(&t), GHSRV_ERR_INVALID) << f.name;
  }
}

// Every field at its largest is a valid set: no rule computes in 32 bits
// where it could wrap.
TEST(Timeouts, ValidateAcceptsEveryFieldAtTheMaximum) {
  GHSRV_Timeouts t = Defaults();
  for (const Field & f : kFields) {
    t.*f.member = UINT32_MAX;
  }
  // Twice the ping interval is then above any idle timeout.
  t.ws_ping_interval_ms = UINT32_MAX / 2;
  EXPECT_EQ(ghsrv_timeouts_validate(&t), GHSRV_OK);
  t.ws_ping_interval_ms = UINT32_MAX / 2 + 1;
  EXPECT_EQ(ghsrv_timeouts_validate(&t), GHSRV_ERR_INVALID);
}

TEST(Timeouts, ValidateRefusesAUrlTimeoutAboveTheSuspensionTimeout) {
  GHSRV_Timeouts t = Defaults();
  t.revocation_url_ms = t.revocation_fetch_ms + 1;
  EXPECT_EQ(ghsrv_timeouts_validate(&t), GHSRV_ERR_INVALID);
  t.revocation_url_ms = t.revocation_fetch_ms;
  EXPECT_EQ(ghsrv_timeouts_validate(&t), GHSRV_OK);
}

// At least two pings in every idle period, so a live peer has a whole
// interval to answer one.
TEST(Timeouts, ValidateRefusesAnIdleTimeoutBelowTwoPingIntervals) {
  GHSRV_Timeouts t = Defaults();
  t.ws_idle_ms = 2 * t.ws_ping_interval_ms - 1;
  EXPECT_EQ(ghsrv_timeouts_validate(&t), GHSRV_ERR_INVALID);
  t.ws_idle_ms = 2 * t.ws_ping_interval_ms;
  EXPECT_EQ(ghsrv_timeouts_validate(&t), GHSRV_OK);
  // The rule is computed in 64 bits: an interval whose double wraps 32 bits
  // to a small number is still refused.
  t.ws_ping_interval_ms = 0x80000001u;
  t.ws_idle_ms = 120000;
  EXPECT_EQ(ghsrv_timeouts_validate(&t), GHSRV_ERR_INVALID);
}

// A rate floor asks for rate * window / 1000 bytes in each window; under one
// byte it could never fire. The product is taken in 64 bits.
TEST(Timeouts, ValidateRefusesARateFloorOfLessThanAByteAWindow) {
  struct Floor {
    uint32_t GHSRV_Timeouts::*rate;
    uint32_t GHSRV_Timeouts::*window;
  };
  const Floor floors[] = {
      {&GHSRV_Timeouts::body_min_bytes_per_second,
          &GHSRV_Timeouts::body_rate_window_ms},
      {&GHSRV_Timeouts::write_min_bytes_per_second,
          &GHSRV_Timeouts::write_rate_window_ms},
  };
  for (const Floor & f : floors) {
    GHSRV_Timeouts t = Defaults();
    t.*f.rate = 1;
    t.*f.window = 999;
    EXPECT_EQ(ghsrv_timeouts_validate(&t), GHSRV_ERR_INVALID);
    t.*f.window = 1000;
    EXPECT_EQ(ghsrv_timeouts_validate(&t), GHSRV_OK);
    t.*f.rate = 2;
    t.*f.window = 499;
    EXPECT_EQ(ghsrv_timeouts_validate(&t), GHSRV_ERR_INVALID);
    t.*f.window = 500;
    EXPECT_EQ(ghsrv_timeouts_validate(&t), GHSRV_OK);
    // 65536 * 65536 is 0 in 32 bits.
    t.*f.rate = 65536;
    t.*f.window = 65536;
    EXPECT_EQ(ghsrv_timeouts_validate(&t), GHSRV_OK);
  }
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}

// Every field can be walked, read and set by its own name, in the struct's
// order.
TEST(Timeouts, EveryFieldIsReachedByName) {
  ASSERT_EQ(ghsrv_timeouts_count(), kFields.size())
      << "[check: by-name-count-timeouts]";
  EXPECT_EQ(ghsrv_timeouts_name(kFields.size()), nullptr);
  EXPECT_EQ(ghsrv_timeouts_name(SIZE_MAX), nullptr);
  GHSRV_Timeouts t = Defaults();
  for (size_t i = 0; i < kFields.size(); i++) {
    const Field & f = kFields[i];
    const char * name = ghsrv_timeouts_name(i);
    ASSERT_NE(name, nullptr) << i;
    EXPECT_STREQ(name, f.name) << i;
    uint64_t v = 0;
    ASSERT_EQ(ghsrv_timeouts_get(&t, name, &v), GHSRV_OK) << name;
    EXPECT_EQ(v, f.accepted) << name << " [check: by-name-get-timeouts]";
    ASSERT_EQ(ghsrv_timeouts_set(&t, name, 100000 + i), GHSRV_OK) << name;
  }
  for (size_t i = 0; i < kFields.size(); i++) {
    EXPECT_EQ(t.*kFields[i].member, 100000u + i) << kFields[i].name;
  }
}

TEST(Timeouts, AnUnknownNameOrNullIsRefusedAndNothingWritten) {
  GHSRV_Timeouts t = Defaults();
  const GHSRV_Timeouts before = t;
  uint64_t v = 7;
  for (const char * name : {"", "h1_head_m", "h1_head_ms ", "H1_HEAD_MS",
           "body_max_bytes"}) {
    EXPECT_EQ(ghsrv_timeouts_get(&t, name, &v), GHSRV_ERR_INVALID)
        << name << " [check: by-name-unknown-timeouts]";
    EXPECT_EQ(ghsrv_timeouts_set(&t, name, 1), GHSRV_ERR_INVALID) << name;
  }
  EXPECT_EQ(ghsrv_timeouts_get(nullptr, "h1_head_ms", &v), GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_timeouts_get(&t, nullptr, &v), GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_timeouts_get(&t, "h1_head_ms", nullptr), GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_timeouts_set(nullptr, "h1_head_ms", 1), GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_timeouts_set(&t, nullptr, 1), GHSRV_ERR_INVALID);
  EXPECT_EQ(v, 7u);
  EXPECT_EQ(std::memcmp(&t, &before, sizeof t), 0);
}

// A value a field cannot hold is refused, not cut to what is left of it.
TEST(Timeouts, ByNameSetRefusesWhatTheFieldCannotHold) {
  GHSRV_Timeouts t = Defaults();
  EXPECT_EQ(ghsrv_timeouts_set(&t, "h1_head_ms", UINT32_MAX), GHSRV_OK);
  EXPECT_EQ(t.h1_head_ms, UINT32_MAX);
  EXPECT_EQ(ghsrv_timeouts_set(
                &t, "h1_head_ms", static_cast<uint64_t>(UINT32_MAX) + 2),
      GHSRV_ERR_LIMIT)
      << "[check: by-name-wrap]";
  EXPECT_EQ(t.h1_head_ms, UINT32_MAX);
  EXPECT_EQ(ghsrv_timeouts_set(&t, "h1_head_ms", UINT64_MAX),
      GHSRV_ERR_LIMIT);
  EXPECT_EQ(ghsrv_timeouts_set(&t, "h1_head_ms", 0), GHSRV_OK);
  EXPECT_EQ(t.h1_head_ms, 0u);
}
