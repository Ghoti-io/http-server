/**
 * @file
 *
 * GHSRV_Limits: the accepted defaults, every field set, and the rules a set
 * of caps must meet.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include <ghoti.io/http-server/http-server.h>

#include <cstring>
#include <vector>

namespace {

// Every field, once. The struct has one type throughout, so it has no
// padding, and a field added to it changes its size: this assertion then
// fails until the field is listed here (and its default and reason are
// written down).
const std::vector<size_t GHSRV_Limits::*> kFields = {
    &GHSRV_Limits::ws_max_message_bytes,
    &GHSRV_Limits::ws_max_frame_payload,
    &GHSRV_Limits::h2_max_stream_buffered_bytes,
    &GHSRV_Limits::pha_max_buffered_bytes,
    &GHSRV_Limits::linger_max_discard_bytes,
    &GHSRV_Limits::revocation_max_bytes_in_flight,
    &GHSRV_Limits::revocation_max_crl_bytes,
    &GHSRV_Limits::revocation_max_fetches_per_loop,
};
static_assert(sizeof(GHSRV_Limits) == 8 * sizeof(size_t),
    "a field was added to GHSRV_Limits: list it in kFields and test its default");

GHSRV_Limits Defaults() {
  GHSRV_Limits l;
  ghsrv_limits_default(&l);
  return l;
}

}  // namespace

// The gate for a field _default() leaves unset: whatever the struct held
// before, every byte of it is the same afterwards. A field it skips keeps the
// fill byte, and the two fills then differ.
TEST(Limits, DefaultSetsEveryFieldWhateverTheStructHeldBefore) {
  GHSRV_Limits a;
  GHSRV_Limits b;
  std::memset(&a, 0x00, sizeof a);
  std::memset(&b, 0xA5, sizeof b);
  ghsrv_limits_default(&a);
  ghsrv_limits_default(&b);
  EXPECT_EQ(std::memcmp(&a, &b, sizeof a), 0);
  for (auto field : kFields) {
    EXPECT_EQ(a.*field, b.*field);
  }
}

// The values the design proposed and accepted, written out here rather than
// read back from the header's macros, so that a changed macro is caught too.
TEST(Limits, DefaultsAreTheAcceptedValues) {
  const GHSRV_Limits l = Defaults();
  EXPECT_EQ(l.ws_max_message_bytes, size_t{1} << 20);
  EXPECT_EQ(l.ws_max_frame_payload, size_t{1} << 20);
  EXPECT_EQ(l.h2_max_stream_buffered_bytes, size_t{256} << 10);
  EXPECT_EQ(l.pha_max_buffered_bytes, size_t{64} << 10);
  EXPECT_EQ(l.linger_max_discard_bytes, size_t{64} << 10);
  EXPECT_EQ(l.revocation_max_bytes_in_flight, size_t{32} << 20);
  EXPECT_EQ(l.revocation_max_crl_bytes, size_t{8} << 20);
  EXPECT_EQ(l.revocation_max_fetches_per_loop, size_t{64});
}

TEST(Limits, DefaultIgnoresNull) {
  ghsrv_limits_default(nullptr);
}

TEST(Limits, DefaultsAreValid) {
  const GHSRV_Limits l = Defaults();
  EXPECT_EQ(ghsrv_limits_validate(&l), GHSRV_OK);
}

TEST(Limits, ValidateRefusesNull) {
  EXPECT_EQ(ghsrv_limits_validate(nullptr), GHSRV_ERR_INVALID);
}

// A zero cap would allow none of its quantity; there is no "unlimited", so
// it is refused rather than read as one.
TEST(Limits, ValidateRefusesEachFieldAtZero) {
  for (size_t i = 0; i < kFields.size(); i++) {
    GHSRV_Limits l = Defaults();
    l.*kFields[i] = 0;
    EXPECT_EQ(ghsrv_limits_validate(&l), GHSRV_ERR_INVALID) << "field " << i;
  }
}

// Every field at 1 is a usable, if useless, set: the rules are about zero and
// about the two orderings, nothing else.
TEST(Limits, ValidateAcceptsEveryFieldAtOne) {
  GHSRV_Limits l = Defaults();
  for (auto field : kFields) {
    l.*field = 1;
  }
  EXPECT_EQ(ghsrv_limits_validate(&l), GHSRV_OK);
}

// The WebSocket codec refuses a frame cap above the message cap.
TEST(Limits, ValidateRefusesAFrameCapAboveTheMessageCap) {
  GHSRV_Limits l = Defaults();
  l.ws_max_frame_payload = l.ws_max_message_bytes + 1;
  EXPECT_EQ(ghsrv_limits_validate(&l), GHSRV_ERR_INVALID);
  l.ws_max_frame_payload = l.ws_max_message_bytes;
  EXPECT_EQ(ghsrv_limits_validate(&l), GHSRV_OK);
}

TEST(Limits, ValidateRefusesACrlCapAboveTheBytesInFlight) {
  GHSRV_Limits l = Defaults();
  l.revocation_max_crl_bytes = l.revocation_max_bytes_in_flight + 1;
  EXPECT_EQ(ghsrv_limits_validate(&l), GHSRV_ERR_INVALID);
  l.revocation_max_crl_bytes = l.revocation_max_bytes_in_flight;
  EXPECT_EQ(ghsrv_limits_validate(&l), GHSRV_OK);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
