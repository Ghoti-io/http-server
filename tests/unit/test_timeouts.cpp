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

#include <cstdint>
#include <cstring>
#include <vector>

namespace {

// Every field, once. The struct has one type throughout, so it has no
// padding, and a field added to it changes its size: this assertion then
// fails until the field is listed here (and its default and reason are
// written down).
const std::vector<uint32_t GHSRV_Timeouts::*> kFields = {
    &GHSRV_Timeouts::h1_head_ms,
    &GHSRV_Timeouts::h1_idle_ms,
    &GHSRV_Timeouts::h2_header_block_ms,
    &GHSRV_Timeouts::h2_stream_head_ms,
    &GHSRV_Timeouts::h2_idle_ms,
    &GHSRV_Timeouts::h2_settings_ack_ms,
    &GHSRV_Timeouts::body_stall_ms,
    &GHSRV_Timeouts::body_min_bytes_per_second,
    &GHSRV_Timeouts::body_rate_window_ms,
    &GHSRV_Timeouts::body_rate_grace_ms,
    &GHSRV_Timeouts::write_stall_ms,
    &GHSRV_Timeouts::write_min_bytes_per_second,
    &GHSRV_Timeouts::write_rate_window_ms,
    &GHSRV_Timeouts::write_rate_grace_ms,
    &GHSRV_Timeouts::pha_answer_ms,
    &GHSRV_Timeouts::revocation_fetch_ms,
    &GHSRV_Timeouts::revocation_url_ms,
    &GHSRV_Timeouts::ws_close_ms,
    &GHSRV_Timeouts::ws_ping_interval_ms,
    &GHSRV_Timeouts::ws_idle_ms,
    &GHSRV_Timeouts::linger_ms,
};
static_assert(sizeof(GHSRV_Timeouts) == 21 * sizeof(uint32_t),
    "a field was added to GHSRV_Timeouts: list it in kFields and test its default");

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
  for (auto field : kFields) {
    EXPECT_EQ(a.*field, b.*field);
  }
}

// The values the design proposed and accepted, written out here rather than
// read back from the header's macros, so that a changed macro is caught too.
TEST(Timeouts, DefaultsAreTheAcceptedValues) {
  const GHSRV_Timeouts t = Defaults();
  EXPECT_EQ(t.h1_head_ms, 10000u);
  EXPECT_EQ(t.h1_idle_ms, 15000u);
  EXPECT_EQ(t.h2_header_block_ms, 10000u);
  EXPECT_EQ(t.h2_stream_head_ms, 10000u);
  EXPECT_EQ(t.h2_idle_ms, 120000u);
  EXPECT_EQ(t.h2_settings_ack_ms, 10000u);
  EXPECT_EQ(t.body_stall_ms, 30000u);
  EXPECT_EQ(t.body_min_bytes_per_second, 1024u);
  EXPECT_EQ(t.body_rate_window_ms, 10000u);
  EXPECT_EQ(t.body_rate_grace_ms, 10000u);
  EXPECT_EQ(t.write_stall_ms, 30000u);
  EXPECT_EQ(t.write_min_bytes_per_second, 1024u);
  EXPECT_EQ(t.write_rate_window_ms, 10000u);
  EXPECT_EQ(t.write_rate_grace_ms, 10000u);
  EXPECT_EQ(t.pha_answer_ms, 10000u);
  EXPECT_EQ(t.revocation_fetch_ms, 4000u);
  EXPECT_EQ(t.revocation_url_ms, 2000u);
  EXPECT_EQ(t.ws_close_ms, 5000u);
  EXPECT_EQ(t.ws_ping_interval_ms, 30000u);
  EXPECT_EQ(t.ws_idle_ms, 120000u);
  EXPECT_EQ(t.linger_ms, 2000u);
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
  for (size_t i = 0; i < kFields.size(); i++) {
    GHSRV_Timeouts t = Defaults();
    t.*kFields[i] = 0;
    EXPECT_EQ(ghsrv_timeouts_validate(&t), GHSRV_ERR_INVALID) << "field " << i;
  }
}

TEST(Timeouts, ValidateRefusesAUrlTimeoutAboveTheSuspensionTimeout) {
  GHSRV_Timeouts t = Defaults();
  t.revocation_url_ms = t.revocation_fetch_ms + 1;
  EXPECT_EQ(ghsrv_timeouts_validate(&t), GHSRV_ERR_INVALID);
  t.revocation_url_ms = t.revocation_fetch_ms;
  EXPECT_EQ(ghsrv_timeouts_validate(&t), GHSRV_OK);
}

// A ping at or after the idle timeout cannot keep a live connection open.
TEST(Timeouts, ValidateRefusesAPingIntervalNotBelowTheIdleTimeout) {
  GHSRV_Timeouts t = Defaults();
  t.ws_ping_interval_ms = t.ws_idle_ms;
  EXPECT_EQ(ghsrv_timeouts_validate(&t), GHSRV_ERR_INVALID);
  t.ws_ping_interval_ms = t.ws_idle_ms - 1;
  EXPECT_EQ(ghsrv_timeouts_validate(&t), GHSRV_OK);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
