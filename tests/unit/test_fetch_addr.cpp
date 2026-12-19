/**
 * @file
 *
 * The revocation fetcher's address policy (src/fetch/addr.c): what an
 * address is, and which a fetch may connect to. The decision belongs to the
 * resolved address, so every spelling of an address has to land in the class
 * of the address it spells.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include "../../src/fetch/fetch_internal.h"

#include <cstring>
#include <string>
#include <vector>

namespace {

unsigned Class4(const char * dotted) {
  uint8_t a[4];
  EXPECT_EQ(ghsrv_fetch_parse_ipv4(dotted, std::strlen(dotted), a), 1) << dotted;
  return ghsrv_fetch_addr_classify(4, a);
}

unsigned Class6(const char * text) {
  uint8_t a[16];
  EXPECT_EQ(ghsrv_fetch_parse_ipv6(text, std::strlen(text), a), 1) << text;
  return ghsrv_fetch_addr_classify(6, a);
}

const unsigned U = GHSRV_ADDR_UNSPECIFIED, L = GHSRV_ADDR_LOOPBACK,
    LL = GHSRV_ADDR_LINK_LOCAL, P = GHSRV_ADDR_PRIVATE, M = GHSRV_ADDR_METADATA,
    MC = GHSRV_ADDR_MULTICAST, R = GHSRV_ADDR_RESERVED;

TEST(FetchAddr, EveryClassOfIpv4) {
  struct Case { const char * text; unsigned cls; };
  const Case cases[] = {
      {"0.0.0.0", U}, {"0.1.2.3", U}, {"1.0.0.0", 0},
      {"127.0.0.1", L}, {"127.255.255.255", L}, {"126.255.255.255", 0},
      {"128.0.0.1", 0},
      {"169.254.0.1", LL}, {"169.254.255.255", LL}, {"169.253.0.1", 0},
      {"169.255.0.1", 0},
      {"10.0.0.0", P}, {"10.255.255.255", P}, {"9.255.255.255", 0},
      {"11.0.0.0", 0},
      {"172.16.0.0", P}, {"172.31.255.255", P}, {"172.15.255.255", 0},
      {"172.32.0.0", 0},
      {"192.168.0.1", P}, {"192.167.255.255", 0}, {"192.169.0.0", 0},
      {"100.64.0.1", P}, {"100.127.255.255", P}, {"100.63.255.255", 0},
      {"100.128.0.0", 0},
      {"224.0.0.1", MC}, {"239.255.255.255", MC}, {"223.255.255.255", 0},
      {"255.255.255.255", MC},
      {"240.0.0.1", R}, {"255.255.255.254", R},
      {"192.0.0.1", R}, {"192.0.2.55", R}, {"198.18.0.1", R},
      {"198.19.255.255", R}, {"198.20.0.0", 0}, {"198.51.100.9", R},
      {"203.0.113.9", R}, {"203.0.114.1", 0},
      {"192.88.99.1", R}, {"192.88.98.1", 0}, {"192.88.100.1", 0},
      {"8.8.8.8", 0}, {"93.184.216.34", 0}, {"1.1.1.1", 0},
      {"172.217.0.1", 0}, {"192.0.1.1", 0},
  };
  for (const Case & c : cases) {
    EXPECT_EQ(Class4(c.text), c.cls) << c.text << " [check: addr-v4-ranges]";
  }
}

// What a cloud puts the machine's own credentials behind is a class of its
// own, so allowing link-local or private addresses does not allow it.
TEST(FetchAddr, ACloudMetadataAddressIsNeitherLinkLocalNorPrivate) {
  for (const char * text : {"169.254.169.254", "169.254.170.2",
           "100.100.100.200", "168.63.129.16", "192.0.0.192"}) {
    EXPECT_EQ(Class4(text), M) << text << " [check: addr-metadata]";
  }
  EXPECT_EQ(Class6("fd00:ec2::254"), M);
  EXPECT_EQ(Class6("::ffff:169.254.169.254"), M);
  EXPECT_EQ(Class4("169.254.169.253"), LL);
  EXPECT_EQ(Class4("100.100.100.201"), P);
  EXPECT_EQ(Class6("fd00:ec2::255"), P);
  GHSRV_FetchAddrPolicy lenient;
  lenient.allow = GHSRV_ADDR_LINK_LOCAL | GHSRV_ADDR_PRIVATE |
      GHSRV_ADDR_LOOPBACK;
  uint8_t a[4] = {169, 254, 169, 254};
  EXPECT_EQ(ghsrv_fetch_addr_allowed(&lenient, 4, a), 0)
      << "[check: addr-metadata-distinct]";
  lenient.allow |= GHSRV_ADDR_METADATA;
  EXPECT_EQ(ghsrv_fetch_addr_allowed(&lenient, 4, a), 1);
}

TEST(FetchAddr, EveryClassOfIpv6) {
  struct Case { const char * text; unsigned cls; };
  const Case cases[] = {
      {"::", U}, {"::1", L}, {"::2", U},
      {"fe80::1", LL}, {"febf:ffff::1", LL}, {"fec0::1", P}, {"fe7f::1", 0},
      {"fc00::1", P}, {"fd12:3456::1", P}, {"fdff::1", P}, {"fbff::1", 0},
      {"fe00::1", 0},
      {"ff02::1", MC}, {"ff00::", MC},
      {"2001:db8::1", R}, {"2001:db8:ffff::1", R}, {"2001:db9::1", 0},
      {"2001::1", R}, {"2001:1::1", 0},
      {"100::1", R}, {"100:0:0:1::1", 0},
      {"2001:4860:4860::8888", 0}, {"2606:4700::1111", 0},
      {"64:ff9b:1::1", P},
      {"2001:2::1", R}, {"2001:2:0:1::1", R}, {"2001:2:1::1", 0},
      {"2001:3::1", 0}, {"3fff::1", R}, {"3fff:fff::1", R}, {"3fff:1000::1", 0},
      {"3ffe::1", 0},
  };
  for (const Case & c : cases) {
    EXPECT_EQ(Class6(c.text), c.cls) << c.text << " [check: addr-v6-ranges]";
  }
}

// An address that carries another is the address it carries.
TEST(FetchAddr, AnAddressInsideAnotherIsJudgedAsTheOneItCarries) {
  struct Case { const char * text; unsigned cls; };
  const Case cases[] = {
      {"::ffff:127.0.0.1", L}, {"::ffff:7f00:1", L},
      {"::ffff:10.0.0.1", P}, {"::ffff:192.168.1.1", P},
      {"::ffff:169.254.1.1", LL}, {"::ffff:0.0.0.0", U},
      {"::ffff:224.0.0.1", MC}, {"::ffff:8.8.8.8", 0},
      {"::ffff:0808:0808", 0},
      {"::ffff:0:127.0.0.1", L}, {"::ffff:0:10.0.0.1", P},
      {"::ffff:0:169.254.169.254", M}, {"::ffff:0:8.8.8.8", 0},
      {"::127.0.0.1", L}, {"::10.1.2.3", P}, {"::8.8.8.8", R},
      {"64:ff9b::127.0.0.1", L}, {"64:ff9b::a00:1", P},
      {"64:ff9b::8.8.8.8", 0}, {"64:ff9b::169.254.169.254", M},
      {"2002:7f00:1::", L}, {"2002:a00:1::1", P}, {"2002:808:808::1", 0},
      {"2002:a9fe:a9fe::1", M},
  };
  for (const Case & c : cases) {
    EXPECT_EQ(Class6(c.text), c.cls) << c.text << " [check: addr-embedded]";
  }
}

TEST(FetchAddr, AZeroPolicyAllowsOnlyAPublicAddress) {
  const GHSRV_FetchAddrPolicy none = {0};
  for (const char * text : {"8.8.8.8", "93.184.216.34"}) {
    uint8_t a[4];
    ASSERT_EQ(ghsrv_fetch_parse_ipv4(text, std::strlen(text), a), 1);
    EXPECT_EQ(ghsrv_fetch_addr_allowed(&none, 4, a), 1) << text;
    EXPECT_EQ(ghsrv_fetch_addr_allowed(nullptr, 4, a), 1) << text;
  }
  for (const char * text : {"127.0.0.1", "10.0.0.1", "169.254.169.254",
           "192.168.0.1", "0.0.0.0", "224.0.0.1", "240.0.0.1"}) {
    uint8_t a[4];
    ASSERT_EQ(ghsrv_fetch_parse_ipv4(text, std::strlen(text), a), 1);
    EXPECT_EQ(ghsrv_fetch_addr_allowed(&none, 4, a), 0) << text;
    EXPECT_EQ(ghsrv_fetch_addr_allowed(nullptr, 4, a), 0)
        << text << " [check: addr-policy-default-denies]";
  }
  for (const char * text : {"::1", "::", "fe80::1", "fc00::1", "ff02::1",
           "::ffff:127.0.0.1", "2001:db8::1"}) {
    uint8_t a[16];
    ASSERT_EQ(ghsrv_fetch_parse_ipv6(text, std::strlen(text), a), 1);
    EXPECT_EQ(ghsrv_fetch_addr_allowed(&none, 6, a), 0) << text;
  }
  uint8_t pub6[16];
  ASSERT_EQ(ghsrv_fetch_parse_ipv6("2606:4700::1111", 15, pub6), 1);
  EXPECT_EQ(ghsrv_fetch_addr_allowed(&none, 6, pub6), 1);
}

TEST(FetchAddr, EachBitAllowsItsOwnClassOnly) {
  const struct { unsigned bit; const char * text; } members[] = {
      {GHSRV_ADDR_UNSPECIFIED, "0.0.0.0"}, {GHSRV_ADDR_LOOPBACK, "127.0.0.1"},
      {GHSRV_ADDR_LINK_LOCAL, "169.254.1.1"}, {GHSRV_ADDR_PRIVATE, "10.0.0.1"},
      {GHSRV_ADDR_METADATA, "169.254.169.254"},
      {GHSRV_ADDR_MULTICAST, "224.0.0.1"}, {GHSRV_ADDR_RESERVED, "240.0.0.1"}};
  for (const auto & allowed : members) {
    GHSRV_FetchAddrPolicy p;
    p.allow = allowed.bit;
    for (const auto & m : members) {
      uint8_t a[4];
      ASSERT_EQ(ghsrv_fetch_parse_ipv4(m.text, std::strlen(m.text), a), 1);
      EXPECT_EQ(ghsrv_fetch_addr_allowed(&p, 4, a), m.bit == allowed.bit ? 1 : 0)
          << m.text << " under " << allowed.text << " [check: addr-policy-bits]";
    }
  }
  GHSRV_FetchAddrPolicy all;
  all.allow = GHSRV_ADDR_ALL;
  uint8_t a[4] = {127, 0, 0, 1};
  EXPECT_EQ(ghsrv_fetch_addr_allowed(&all, 4, a), 1);
  EXPECT_EQ(GHSRV_ADDR_ALL, 0x7fu) << "a class was added without ALL";
}

TEST(FetchAddr, WhatIsNotAnAddressIsNotAllowed) {
  const GHSRV_FetchAddrPolicy all = {GHSRV_ADDR_ALL};
  uint8_t a[16] = {8, 8, 8, 8};
  EXPECT_EQ(ghsrv_fetch_addr_allowed(&all, 5, a), 0)
      << "an unknown family is refused, whatever the policy";
  EXPECT_EQ(ghsrv_fetch_addr_allowed(&all, 4, nullptr), 0);
  EXPECT_EQ(ghsrv_fetch_addr_allowed(&all, 0, a), 0);
}

TEST(FetchAddr, AUrlHostThatIsAnAddressIsOneAndAnyOtherIsNot) {
  uint8_t a[16];
  GHSRV_FetchUrl u;
  const char * v4 = "http://127.0.0.1:81/x";
  ASSERT_EQ(ghsrv_fetch_url_parse(v4, std::strlen(v4), &u), GHSRV_OK);
  ASSERT_EQ(ghsrv_fetch_url_address(&u, a), 4);
  EXPECT_EQ(a[0], 127);
  EXPECT_EQ(a[3], 1);
  const char * v6 = "http://[::ffff:10.0.0.1]/x";
  ASSERT_EQ(ghsrv_fetch_url_parse(v6, std::strlen(v6), &u), GHSRV_OK);
  ASSERT_EQ(ghsrv_fetch_url_address(&u, a), 6);
  EXPECT_EQ(ghsrv_fetch_addr_classify(6, a), P);
  for (const char * name : {"http://a.test/", "http://localhost/",
           "http://localhost./", "http://1e3.test/", "http://0x.test/"}) {
    ASSERT_EQ(ghsrv_fetch_url_parse(name, std::strlen(name), &u), GHSRV_OK)
        << name;
    EXPECT_EQ(ghsrv_fetch_url_address(&u, a), 0) << name;
  }
  EXPECT_EQ(ghsrv_fetch_url_address(nullptr, a), 0);
}

} // namespace

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
