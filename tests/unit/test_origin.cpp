/**
 * @file
 *
 * Whether an `Origin` is the request's own (src/authority/authority.c; RFC
 * 6454 sections 4 and 6.2, RFC 6455 section 10.2): the matrix of what is the
 * same and what is not, each cell a case the comparison could get wrong.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include "../../src/authority/authority_internal.h"

#include <string>

namespace {

bool Same(const std::string & origin, bool https, const std::string & authority) {
  return ghsrv_origin_same(origin.data(), origin.size(), https ? 1 : 0,
             authority.data(), authority.size()) != 0;
}

}  // namespace

TEST(Origin, ThePlainCaseIsTheSameOrigin) {
  EXPECT_TRUE(Same("https://example.test", true, "example.test"));
  EXPECT_TRUE(Same("http://example.test", false, "example.test"));
  EXPECT_TRUE(Same("https://example.test:8443", true, "example.test:8443"));
}

TEST(Origin, ADifferentSchemeIsAnotherOrigin) {
  EXPECT_FALSE(Same("http://example.test", true, "example.test")) << "[check: scheme-ignored]";
  EXPECT_FALSE(Same("https://example.test", false, "example.test"));
  EXPECT_FALSE(Same("ftp://example.test", false, "example.test"));
  EXPECT_FALSE(Same("wss://example.test", true, "example.test"));
}

TEST(Origin, TheSchemeIsComparedWithoutRegardToCase) {
  EXPECT_TRUE(Same("HTTPS://example.test", true, "example.test"));
  EXPECT_TRUE(Same("Http://example.test", false, "example.test"));
}

TEST(Origin, ADifferentHostIsAnotherOrigin) {
  EXPECT_FALSE(Same("https://other.test", true, "example.test"));
  EXPECT_FALSE(Same("https://example.test", true, "example.test.evil"));
  EXPECT_FALSE(Same("https://sub.example.test", true, "example.test"));
  EXPECT_FALSE(Same("https://example.test", true, "sub.example.test"));
  EXPECT_FALSE(Same("https://example.tes", true, "example.test"));
}

TEST(Origin, TheHostIsComparedWithoutRegardToCase) {
  EXPECT_TRUE(Same("https://EXAMPLE.Test", true, "example.test")) << "[check: host-case]";
  EXPECT_TRUE(Same("https://example.test", true, "Example.TEST"));
}

TEST(Origin, OneTrailingDotIsTheSameName) {
  EXPECT_TRUE(Same("https://example.test.", true, "example.test")) << "[check: origin-trailing-dot]";
  EXPECT_TRUE(Same("https://example.test", true, "example.test."));
  EXPECT_FALSE(Same("https://example.test..", true, "example.test"));
}

TEST(Origin, ADifferentPortIsAnotherOrigin) {
  EXPECT_FALSE(Same("https://example.test:8443", true, "example.test:9443"));
  EXPECT_FALSE(Same("https://example.test:8443", true, "example.test"));
  EXPECT_FALSE(Same("https://example.test", true, "example.test:8443"));
  EXPECT_FALSE(Same("http://example.test:443", false, "example.test"));
}

TEST(Origin, ADefaultPortMayBeLeftOutOrWrittenOnEitherSide) {
  EXPECT_TRUE(Same("https://example.test:443", true, "example.test")) << "[check: default-port]";
  EXPECT_TRUE(Same("https://example.test", true, "example.test:443"));
  EXPECT_TRUE(Same("http://example.test:80", false, "example.test"));
  EXPECT_TRUE(Same("http://example.test", false, "example.test:80"));
  // The default is the scheme's: 443 is not http's.
  EXPECT_FALSE(Same("http://example.test", false, "example.test:443"));
  EXPECT_FALSE(Same("https://example.test", true, "example.test:80"));
}

TEST(Origin, PortsAreComparedAsNumbers) {
  EXPECT_TRUE(Same("https://example.test:08443", true, "example.test:8443"));
  EXPECT_TRUE(Same("https://example.test:8443", true, "example.test:08443"));
  EXPECT_FALSE(Same("https://example.test:65536", true, "example.test:0"));
}

TEST(Origin, AnIpv6LiteralIsComparedWithoutItsBracketsAndWithoutRegardToCase) {
  EXPECT_TRUE(Same("https://[::1]", true, "[::1]"));
  EXPECT_TRUE(Same("https://[::1]:8443", true, "[::1]:8443"));
  EXPECT_TRUE(Same("https://[2001:DB8::1]", true, "[2001:db8::1]"));
  EXPECT_FALSE(Same("https://[::1]", true, "[::2]"));
  EXPECT_FALSE(Same("https://[::1]", true, "::1"));
}

TEST(Origin, AnAddressIsNotItsName) {
  EXPECT_TRUE(Same("https://127.0.0.1:8443", true, "127.0.0.1:8443"));
  EXPECT_FALSE(Same("https://127.0.0.1", true, "localhost"));
}

TEST(Origin, WhatIsNotASerializedOriginIsNotTheSameAsAnything) {
  EXPECT_FALSE(Same("null", true, "example.test"));
  EXPECT_FALSE(Same("", true, "example.test"));
  EXPECT_FALSE(Same("https://example.test/", true, "example.test")) << "[check: path]";
  EXPECT_FALSE(Same("https://example.test/path", true, "example.test"));
  EXPECT_FALSE(Same("https://user@example.test", true, "example.test"));
  EXPECT_FALSE(Same("https://user:pw@example.test", true, "example.test"));
  EXPECT_FALSE(Same("https://example.test:", true, "example.test")) << "[check: empty-port]";
  EXPECT_FALSE(Same("https://", true, "example.test"));
  EXPECT_FALSE(Same("https:///", true, ""));
  EXPECT_FALSE(Same("example.test", true, "example.test"));
  EXPECT_FALSE(Same("//example.test", true, "example.test"));
  EXPECT_FALSE(Same("https:example.test", true, "example.test"));
  EXPECT_FALSE(Same(" https://example.test", true, "example.test"));
  EXPECT_FALSE(Same("https://example.test ", true, "example.test"));
  EXPECT_FALSE(Same("https://exa mple.test", true, "example.test"));
  EXPECT_FALSE(Same("https://example.test, https://example.test", true, "example.test"));
  EXPECT_FALSE(Same("https://example.test?x", true, "example.test"));
  EXPECT_FALSE(Same("https://example.test#x", true, "example.test"));
  EXPECT_FALSE(Same("1ttps://example.test", false, "example.test"));
  EXPECT_FALSE(Same("ht tps://example.test", false, "example.test"));
}

TEST(Origin, NonAsciiIsNotAnOrigin) {
  EXPECT_FALSE(Same("https://exämple.test", true, "exämple.test"));
  EXPECT_FALSE(Same("https://example.test", true, "exämple.test"));
  EXPECT_FALSE(Same("https://\xc3\xa9.test", true, "\xc3\xa9.test"));
}

TEST(Origin, TheRequestsAuthorityMustBeOneToo) {
  EXPECT_FALSE(Same("https://example.test", true, ""));
  EXPECT_FALSE(Same("https://example.test", true, "example.test/"));
  EXPECT_FALSE(Same("https://example.test", true, "user@example.test"));
  EXPECT_FALSE(Same("https://", true, ""));
}

TEST(Origin, ANullArgumentIsNotTheSame) {
  EXPECT_EQ(ghsrv_origin_same(nullptr, 0, 1, "a", 1), 0);
  EXPECT_EQ(ghsrv_origin_same("https://a", 9, 1, nullptr, 0), 0);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
