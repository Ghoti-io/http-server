/**
 * @file
 *
 * The version the library reports.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include <ghoti.io/http-server/http-server.h>

#include <string>

TEST(Version, LinkedLibraryMatchesTheHeaders) {
  EXPECT_STREQ(ghsrv_version_string(), GHSRV_VERSION_STRING);
  EXPECT_EQ(ghsrv_version_number(), GHSRV_VERSION_NUMBER);
}

TEST(Version, NumberPacksOneBytePerComponent) {
  EXPECT_EQ(GHSRV_MAKE_VERSION(1, 2, 3), 0x010203u);
  EXPECT_EQ(ghsrv_version_number(),
      GHSRV_MAKE_VERSION(GHSRV_VERSION_MAJOR, GHSRV_VERSION_MINOR,
          GHSRV_VERSION_PATCH));
}

TEST(Version, StringBeginsWithTheNumericComponents) {
  const std::string numbers = std::to_string(GHSRV_VERSION_MAJOR) + "." +
      std::to_string(GHSRV_VERSION_MINOR) + "." +
      std::to_string(GHSRV_VERSION_PATCH);
  EXPECT_EQ(std::string(ghsrv_version_string()).rfind(numbers, 0), 0u);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
