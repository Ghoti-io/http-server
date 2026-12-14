/**
 * @file
 *
 * The choice of what serves a new connection, by the protocol ALPN selected
 * (src/server/dispatch.c).
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include "../../src/server/dispatch.h"

#include <cstring>
#include <string>

namespace {

const unsigned kH1 = GHSRV_PROTOCOL_HTTP1;
const unsigned kH2 = GHSRV_PROTOCOL_HTTP2;

GNIO_Result Accept(void *, const GNIO_ConnInfo *, GNIO_ConnHandler *,
    void **) {
  return GNIO_OK;
}

GHSRV_Dispatch Choose(const std::string & alpn, unsigned protocols,
    size_t * hook = nullptr) {
  const GHSRV_ProtocolHook hooks[2] = {{"imap", Accept, nullptr},
      {"acme-tls/1", Accept, nullptr}};
  return ghsrv_dispatch_choose(
      reinterpret_cast<const unsigned char *>(alpn.data()), alpn.size(),
      protocols, hooks, 2, hook);
}

TEST(Dispatch, NoProtocolNegotiatedIsHttp1WhereServed) {
  EXPECT_EQ(Choose("", kH1), GHSRV_DISPATCH_H1);
  EXPECT_EQ(Choose("", kH1 | kH2), GHSRV_DISPATCH_H1);
  EXPECT_EQ(ghsrv_dispatch_choose(nullptr, 0, kH1, nullptr, 0, nullptr),
      GHSRV_DISPATCH_H1);
}

// A listener of HTTP/2 alone never answers in HTTP/1.1.
TEST(Dispatch, NoProtocolOnAnH2OnlyListenerIsClosed) {
  EXPECT_EQ(Choose("", kH2), GHSRV_DISPATCH_CLOSE)
      << "[check: h2only-no-alpn-closed]";
}

TEST(Dispatch, EachProtocolGoesWhereItBelongs) {
  EXPECT_EQ(Choose("http/1.1", kH1), GHSRV_DISPATCH_H1);
  EXPECT_EQ(Choose("http/1.0", kH1), GHSRV_DISPATCH_H1);
  EXPECT_EQ(Choose("h2", kH1 | kH2), GHSRV_DISPATCH_H2);
  EXPECT_EQ(Choose("h2", kH2), GHSRV_DISPATCH_H2);
}

TEST(Dispatch, AHookIsChosenByItsName) {
  size_t hook = 9;
  EXPECT_EQ(Choose("imap", kH1, &hook), GHSRV_DISPATCH_HOOK);
  EXPECT_EQ(hook, 0u);
  EXPECT_EQ(Choose("acme-tls/1", kH2, &hook), GHSRV_DISPATCH_HOOK);
  EXPECT_EQ(hook, 1u) << "[check: hook-chosen-by-name]";
}

TEST(Dispatch, WhatWasNotOfferedIsUnreachable) {
  EXPECT_EQ(Choose("h2", kH1), GHSRV_DISPATCH_UNREACHABLE);
  EXPECT_EQ(Choose("http/1.1", kH2), GHSRV_DISPATCH_UNREACHABLE);
  EXPECT_EQ(Choose("h2c", kH1 | kH2), GHSRV_DISPATCH_UNREACHABLE);
  EXPECT_EQ(Choose("imap4", kH1), GHSRV_DISPATCH_UNREACHABLE);
  EXPECT_EQ(Choose("http/1", kH1), GHSRV_DISPATCH_UNREACHABLE);
  EXPECT_EQ(Choose(std::string("http/1.1\0", 9), kH1),
      GHSRV_DISPATCH_UNREACHABLE);
}

} // namespace
int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
