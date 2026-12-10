/**
 * @file
 *
 * The request object's references, as far as they exist before requests do.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include <ghoti.io/http-server/http-server.h>

TEST(Request, RetainRefusesNull) {
  EXPECT_EQ(ghsrv_request_retain(nullptr), GHSRV_ERR_INVALID);
}

TEST(Request, ReleaseIgnoresNull) {
  ghsrv_request_release(nullptr);
}

// Every call on a canceled request says so with its own code, distinct from a
// refusal and from a fault, so a handler can tell "the client went away" from
// "something is wrong".
TEST(Request, CancellationHasItsOwnResult) {
  EXPECT_NE(GHSRV_ERR_CANCELLED, GHSRV_ERR_REFUSED);
  EXPECT_NE(GHSRV_ERR_CANCELLED, GHSRV_ERR_INVALID);
  EXPECT_NE(GHSRV_ERR_CANCELLED, GHSRV_ERR_IO);
  EXPECT_STRNE(ghsrv_result_string(GHSRV_ERR_CANCELLED),
      ghsrv_result_string(GHSRV_ERR_IO));
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
