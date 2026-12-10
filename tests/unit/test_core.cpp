/**
 * @file
 *
 * Result strings.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include <ghoti.io/http-server/http-server.h>

#include <set>
#include <string>

TEST(ResultString, EveryResultHasItsOwnDescription) {
  std::set<std::string> seen;
  const std::string unknown = ghsrv_result_string(GHSRV_RESULT_COUNT);
  for (int i = GHSRV_OK; i < GHSRV_RESULT_COUNT; i++) {
    const char * text = ghsrv_result_string((GHSRV_Result)i);
    ASSERT_NE(text, nullptr) << i;
    EXPECT_STRNE(text, "") << i;
    EXPECT_NE(text, unknown) << i;
    EXPECT_TRUE(seen.insert(text).second) << i << " repeats " << text;
  }
}

TEST(ResultString, ValuesOutsideTheEnumAreDescribedAsUnknown) {
  EXPECT_STREQ(
      ghsrv_result_string(GHSRV_RESULT_COUNT), "Unknown error");
  EXPECT_STREQ(
      ghsrv_result_string((GHSRV_Result)(GHSRV_RESULT_COUNT + 1)),
      "Unknown error");
}

TEST(ResultString, SuccessIsZero) {
  EXPECT_EQ(GHSRV_OK, 0);
}

// The vocabulary is the one every Ghoti.io library shares, in the same order,
// so that a value means the same thing whichever library returned it.
TEST(Result, VocabularyIsTheSuitesInItsOrder) {
  EXPECT_EQ(GHSRV_ERR_IO, 1);
  EXPECT_EQ(GHSRV_ERR_FORMAT, 2);
  EXPECT_EQ(GHSRV_ERR_UNSUPPORTED, 3);
  EXPECT_EQ(GHSRV_ERR_LIMIT, 4);
  EXPECT_EQ(GHSRV_ERR_CORRUPT, 5);
  EXPECT_EQ(GHSRV_ERR_OOM, 6);
  EXPECT_EQ(GHSRV_ERR_INVALID, 7);
  EXPECT_EQ(GHSRV_ERR_INTERNAL, 8);
}

// The optional pair keeps the order and the numbers the shared vocabulary
// gives it, REFUSED before CANCELLED, so that 9 and 10 mean the same here as
// in every other Ghoti.io library that uses them; nothing follows them.
TEST(Result, RefusedAndCancelledFollowTheSharedNineInTheSharedOrder) {
  EXPECT_EQ(GHSRV_ERR_REFUSED, 9);
  EXPECT_EQ(GHSRV_ERR_CANCELLED, 10);
  EXPECT_EQ(GHSRV_RESULT_COUNT, 11);
}

TEST(ResultString, RefusedAndCancelledAreDescribedAsSuch) {
  EXPECT_STREQ(ghsrv_result_string(GHSRV_ERR_REFUSED), "Refused");
  EXPECT_STREQ(ghsrv_result_string(GHSRV_ERR_CANCELLED), "Canceled");
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
