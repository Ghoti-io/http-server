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

#include <array>
#include <cstring>

namespace {

struct Field {
  size_t GHSRV_Limits::*member;
  const char * name;
  // The value the design proposed and accepted, written out here rather than
  // read back from the header's macros, so that a changed macro is caught.
  size_t accepted;
};

// Every field, once, with its accepted default. The struct has one type
// throughout, so it has no padding and its size counts its fields: a field
// added to it fails the size assertion until it is listed here with its
// default, and the distinctness assertion catches a field listed twice in
// place of one left out.
constexpr std::array<Field, 21> kFields = {{
    {&GHSRV_Limits::body_max_bytes, "body_max_bytes", size_t{8} << 20},
    {&GHSRV_Limits::h2_max_dispatched_streams, "h2_max_dispatched_streams",
        100},
    {&GHSRV_Limits::ws_max_message_bytes, "ws_max_message_bytes",
        size_t{1} << 20},
    {&GHSRV_Limits::ws_max_frame_payload, "ws_max_frame_payload",
        size_t{1} << 20},
    {&GHSRV_Limits::ws_max_upgrade_body_bytes, "ws_max_upgrade_body_bytes",
        size_t{4} << 10},
    {&GHSRV_Limits::h2_max_stream_buffered_bytes,
        "h2_max_stream_buffered_bytes", size_t{256} << 10},
    {&GHSRV_Limits::h2_max_connection_buffered_bytes,
        "h2_max_connection_buffered_bytes", size_t{4} << 20},
    {&GHSRV_Limits::pha_max_buffered_bytes, "pha_max_buffered_bytes",
        size_t{64} << 10},
    {&GHSRV_Limits::linger_max_discard_bytes, "linger_max_discard_bytes",
        size_t{64} << 10},
    {&GHSRV_Limits::revocation_max_bytes_in_flight,
        "revocation_max_bytes_in_flight", size_t{32} << 20},
    {&GHSRV_Limits::revocation_max_crl_bytes, "revocation_max_crl_bytes",
        size_t{8} << 20},
    {&GHSRV_Limits::revocation_max_fetches_per_loop,
        "revocation_max_fetches_per_loop", 64},
    {&GHSRV_Limits::h1_max_unread_body_bytes, "h1_max_unread_body_bytes",
        size_t{64} << 10},
    {&GHSRV_Limits::h1_max_drain_bytes, "h1_max_drain_bytes",
        size_t{64} << 10},
    {&GHSRV_Limits::output_max_bytes, "output_max_bytes", size_t{64} << 10},
    {&GHSRV_Limits::ws_stream_chunk_bytes, "ws_stream_chunk_bytes",
        size_t{64} << 10},
    {&GHSRV_Limits::ws_max_fragments, "ws_max_fragments", 1024},
    {&GHSRV_Limits::ws_max_control_per_interval,
        "ws_max_control_per_interval", 128},
    {&GHSRV_Limits::ws_max_expansion_ratio, "ws_max_expansion_ratio", 1032},
    {&GHSRV_Limits::revocation_max_response_head_bytes,
        "revocation_max_response_head_bytes", size_t{8} << 10},
    {&GHSRV_Limits::early_store_max_entries, "early_store_max_entries",
        65536},
}};
static_assert(kFields.size() * sizeof(size_t) == sizeof(GHSRV_Limits),
    "GHSRV_Limits changed: list every field in kFields with its default");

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
static_assert(AllDistinct(), "a field of GHSRV_Limits is listed twice");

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
  for (const Field & f : kFields) {
    EXPECT_EQ(a.*f.member, b.*f.member) << f.name;
  }
}

// Every field, from the one table, so a field cannot be added without its
// accepted value.
TEST(Limits, DefaultsAreTheAcceptedValues) {
  const GHSRV_Limits l = Defaults();
  for (const Field & f : kFields) {
    EXPECT_EQ(l.*f.member, f.accepted) << f.name << " [check: limit-default]";
  }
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
  for (const Field & f : kFields) {
    GHSRV_Limits l = Defaults();
    l.*f.member = 0;
    EXPECT_EQ(ghsrv_limits_validate(&l), GHSRV_ERR_INVALID) << f.name;
  }
}

// Every field at its smallest is a usable, if useless, set: 1, except the
// HTTP/2 connection buffer, whose floor is the initial connection window. In
// particular any HTTP/2 stream buffer is valid, since any size is a valid
// flow-control window.
TEST(Limits, ValidateAcceptsEveryFieldAtItsSmallest) {
  GHSRV_Limits l = Defaults();
  for (const Field & f : kFields) {
    l.*f.member = 1;
  }
  l.h2_max_connection_buffered_bytes = 65535;
  l.revocation_max_response_head_bytes = GHSRV_REVOCATION_HEAD_MIN;
  // A streamed part is at least four octets, so the frame and message caps
  // that bound it are at least four as well.
  l.ws_stream_chunk_bytes = 4;
  l.ws_max_frame_payload = 4;
  l.ws_max_message_bytes = 4;
  EXPECT_EQ(ghsrv_limits_validate(&l), GHSRV_OK);
}

// And every field at its largest.
TEST(Limits, ValidateAcceptsEveryFieldAtTheMaximum) {
  GHSRV_Limits l = Defaults();
  for (const Field & f : kFields) {
    l.*f.member = SIZE_MAX;
  }
  l.h2_max_dispatched_streams = INT32_MAX;
  l.output_max_bytes = SIZE_MAX / 4;  // the engine's sums must not wrap
  l.ws_max_fragments = UINT32_MAX;
  l.ws_max_control_per_interval = UINT32_MAX;
  l.revocation_max_response_head_bytes = GHSRV_REVOCATION_HEAD_MAX;
  l.early_store_max_entries = size_t{1} << 24;
  EXPECT_EQ(ghsrv_limits_validate(&l), GHSRV_OK);
}

// The early-data store holds from one entry to 2^24.
TEST(Limits, ValidateBoundsTheEarlyStore) {
  GHSRV_Limits l = Defaults();
  l.early_store_max_entries = 1;
  EXPECT_EQ(ghsrv_limits_validate(&l), GHSRV_OK);
  l.early_store_max_entries = size_t{1} << 24;
  EXPECT_EQ(ghsrv_limits_validate(&l), GHSRV_OK);
  l.early_store_max_entries = (size_t{1} << 24) + 1;
  EXPECT_EQ(ghsrv_limits_validate(&l), GHSRV_ERR_INVALID)
      << "[check: early-store-cap]";
}

// The WebSocket codec refuses a frame cap above the message cap.
TEST(Limits, ValidateRefusesAFrameCapAboveTheMessageCap) {
  GHSRV_Limits l = Defaults();
  l.ws_max_frame_payload = l.ws_max_message_bytes + 1;
  EXPECT_EQ(ghsrv_limits_validate(&l), GHSRV_ERR_INVALID);
  l.ws_max_frame_payload = l.ws_max_message_bytes;
  EXPECT_EQ(ghsrv_limits_validate(&l), GHSRV_OK);
}

// A part of text has to hold a code point, and no part is larger than a frame.
TEST(Limits, ValidateRefusesAStreamingChunkBelowACodePointAndNotOneAboveTheFrameCap) {
  GHSRV_Limits l = Defaults();
  // A deployment that lowers the frame cap and never streams is not made to
  // lower a setting it does not use.
  l.ws_stream_chunk_bytes = l.ws_max_frame_payload + 1;
  EXPECT_EQ(ghsrv_limits_validate(&l), GHSRV_OK) << "[check: ws-chunk-above-frame-cap]";
  l.ws_stream_chunk_bytes = 3;
  EXPECT_EQ(ghsrv_limits_validate(&l), GHSRV_ERR_INVALID)
      << "[check: ws-chunk-below-a-code-point]";
  l.ws_stream_chunk_bytes = 4;
  EXPECT_EQ(ghsrv_limits_validate(&l), GHSRV_OK);
}

TEST(Limits, ValidateRefusesAnOutputBoundThatTheEnginesSumWouldWrap) {
  GHSRV_Limits l = Defaults();
  l.output_max_bytes = SIZE_MAX - 100;
  EXPECT_EQ(ghsrv_limits_validate(&l), GHSRV_ERR_INVALID) << "[check: ws-output-max-wraps]";
  l.output_max_bytes = SIZE_MAX / 4;
  EXPECT_EQ(ghsrv_limits_validate(&l), GHSRV_OK);
}

// The codec counts frames and control frames in 32 bits.
TEST(Limits, ValidateRefusesFragmentAndControlCapsPast32Bits) {
  GHSRV_Limits l = Defaults();
  l.ws_max_fragments = static_cast<size_t>(UINT32_MAX) + 1;
  EXPECT_EQ(ghsrv_limits_validate(&l), GHSRV_ERR_INVALID)
      << "[check: ws-fragments-past-32-bits]";
  l = Defaults();
  l.ws_max_control_per_interval = static_cast<size_t>(UINT32_MAX) + 1;
  EXPECT_EQ(ghsrv_limits_validate(&l), GHSRV_ERR_INVALID)
      << "[check: ws-control-past-32-bits]";
}

TEST(Limits, ValidateRefusesACrlCapAboveTheBytesInFlight) {
  GHSRV_Limits l = Defaults();
  l.revocation_max_crl_bytes = l.revocation_max_bytes_in_flight + 1;
  EXPECT_EQ(ghsrv_limits_validate(&l), GHSRV_ERR_INVALID);
  l.revocation_max_crl_bytes = l.revocation_max_bytes_in_flight;
  EXPECT_EQ(ghsrv_limits_validate(&l), GHSRV_OK);
}

// The head of a responder's response is held under a bound of its own, and
// the bound is neither too small to read a status line nor large enough to
// make a certificate-chosen host hold much.
TEST(Limits, ValidateBoundsTheRevocationResponseHead) {
  GHSRV_Limits l = Defaults();
  EXPECT_EQ(l.revocation_max_response_head_bytes, size_t{8} << 10);
  l.revocation_max_response_head_bytes = GHSRV_REVOCATION_HEAD_MIN - 1;
  EXPECT_EQ(ghsrv_limits_validate(&l), GHSRV_ERR_INVALID);
  l.revocation_max_response_head_bytes = GHSRV_REVOCATION_HEAD_MIN;
  EXPECT_EQ(ghsrv_limits_validate(&l), GHSRV_OK);
  l.revocation_max_response_head_bytes = GHSRV_REVOCATION_HEAD_MAX;
  EXPECT_EQ(ghsrv_limits_validate(&l), GHSRV_OK);
  l.revocation_max_response_head_bytes = GHSRV_REVOCATION_HEAD_MAX + 1;
  EXPECT_EQ(ghsrv_limits_validate(&l), GHSRV_ERR_INVALID);
}

// More streams than a connection can name (RFC 9113 section 5.1.1).
TEST(Limits, ValidateRefusesMoreStreamsThanAConnectionHas) {
  GHSRV_Limits l = Defaults();
  l.h2_max_dispatched_streams = static_cast<size_t>(INT32_MAX) + 1;
  EXPECT_EQ(ghsrv_limits_validate(&l), GHSRV_ERR_INVALID);
  l.h2_max_dispatched_streams = INT32_MAX;
  EXPECT_EQ(ghsrv_limits_validate(&l), GHSRV_OK);
}

// The connection's buffer holds at least one stream's, and at least the
// window a peer starts with (RFC 9113 section 6.9.2).
TEST(Limits, ValidateRefusesAConnectionBufferBelowItsFloors) {
  GHSRV_Limits l = Defaults();
  l.h2_max_connection_buffered_bytes = l.h2_max_stream_buffered_bytes - 1;
  EXPECT_EQ(ghsrv_limits_validate(&l), GHSRV_ERR_INVALID)
      << "[check: h2-connection-cap-below-stream-cap]";
  l.h2_max_connection_buffered_bytes = l.h2_max_stream_buffered_bytes;
  EXPECT_EQ(ghsrv_limits_validate(&l), GHSRV_OK);
  l.h2_max_stream_buffered_bytes = 1;
  l.h2_max_connection_buffered_bytes = 65534;
  EXPECT_EQ(ghsrv_limits_validate(&l), GHSRV_ERR_INVALID)
      << "[check: h2-connection-cap-below-initial-window]";
  l.h2_max_connection_buffered_bytes = 65535;
  EXPECT_EQ(ghsrv_limits_validate(&l), GHSRV_OK);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}

// Every field can be walked, read and set by its own name, in the struct's
// order, and a name is the whole key: nothing is settable that is not a field.
TEST(Limits, EveryFieldIsReachedByName) {
  ASSERT_EQ(ghsrv_limits_count(), kFields.size())
      << "[check: by-name-count]";
  EXPECT_EQ(ghsrv_limits_name(kFields.size()), nullptr);
  EXPECT_EQ(ghsrv_limits_name(SIZE_MAX), nullptr);
  GHSRV_Limits l = Defaults();
  for (size_t i = 0; i < kFields.size(); i++) {
    const Field & f = kFields[i];
    const char * name = ghsrv_limits_name(i);
    ASSERT_NE(name, nullptr) << i;
    EXPECT_STREQ(name, f.name) << i;
    uint64_t v = 0;
    ASSERT_EQ(ghsrv_limits_get(&l, name, &v), GHSRV_OK) << name;
    EXPECT_EQ(v, f.accepted) << name << " [check: by-name-get]";
    // A value of its own, so that a set that lands on another field shows.
    ASSERT_EQ(ghsrv_limits_set(&l, name, 100000 + i), GHSRV_OK) << name;
  }
  for (size_t i = 0; i < kFields.size(); i++) {
    EXPECT_EQ(l.*kFields[i].member, 100000 + i) << kFields[i].name;
  }
}

TEST(Limits, AnUnknownNameOrNullIsRefusedAndNothingWritten) {
  GHSRV_Limits l = Defaults();
  const GHSRV_Limits before = l;
  uint64_t v = 7;
  for (const char * name : {"", "body_max_byte", "body_max_bytes ",
           "BODY_MAX_BYTES", "h1_head_ms"}) {
    EXPECT_EQ(ghsrv_limits_get(&l, name, &v), GHSRV_ERR_INVALID)
        << name << " [check: by-name-unknown]";
    EXPECT_EQ(ghsrv_limits_set(&l, name, 1), GHSRV_ERR_INVALID) << name;
  }
  EXPECT_EQ(ghsrv_limits_get(nullptr, "body_max_bytes", &v),
      GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_limits_get(&l, nullptr, &v), GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_limits_get(&l, "body_max_bytes", nullptr),
      GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_limits_set(nullptr, "body_max_bytes", 1), GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_limits_set(&l, nullptr, 1), GHSRV_ERR_INVALID);
  EXPECT_EQ(v, 7u);
  EXPECT_EQ(std::memcmp(&l, &before, sizeof l), 0);
}

// A field takes what it can hold and no less: set judges nothing else, and a
// value too large for a size_t is refused whole rather than cut.
TEST(Limits, ByNameSetRefusesWhatTheFieldCannotHold) {
  GHSRV_Limits l = Defaults();
  EXPECT_EQ(ghsrv_limits_set(&l, "body_max_bytes", 0), GHSRV_OK);
  EXPECT_EQ(l.body_max_bytes, 0u);
  EXPECT_EQ(ghsrv_limits_set(&l, "body_max_bytes", SIZE_MAX), GHSRV_OK);
  EXPECT_EQ(l.body_max_bytes, SIZE_MAX);
#if SIZE_MAX < UINT64_MAX
  EXPECT_EQ(ghsrv_limits_set(
                &l, "body_max_bytes", static_cast<uint64_t>(SIZE_MAX) + 1),
      GHSRV_ERR_LIMIT);
  EXPECT_EQ(l.body_max_bytes, SIZE_MAX);
#endif
}
