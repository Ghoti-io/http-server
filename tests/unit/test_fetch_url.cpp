/**
 * @file
 *
 * The revocation fetcher's URL reader (src/fetch/url.c): which `http:` URLs
 * it reads and every shape of one it refuses.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include "../../src/fetch/fetch_internal.h"

#include <cstring>
#include <string>

namespace {

GHSRV_Result Read(const std::string & url, GHSRV_FetchUrl * out = nullptr) {
  GHSRV_FetchUrl scratch;
  return ghsrv_fetch_url_parse(url.data(), url.size(), out ? out : &scratch);
}

// For a result that is read afterwards, the text must outlive the call: a
// literal does, a temporary string does not.
GHSRV_Result Read(const char * url, GHSRV_FetchUrl * out) {
  return ghsrv_fetch_url_parse(url, std::strlen(url), out);
}

std::string View(const char * p, size_t n) {
  return std::string(p, n);
}

TEST(FetchUrl, ReadsAnOrdinaryUrl) {
  GHSRV_FetchUrl u;
  ASSERT_EQ(Read("http://ocsp.example.test/ca/1?x=y", &u), GHSRV_OK);
  EXPECT_EQ(View(u.host, u.host_len), "ocsp.example.test");
  EXPECT_EQ(u.port, 80);
  EXPECT_FALSE(u.explicit_port);
  EXPECT_FALSE(u.ipv6);
  EXPECT_EQ(View(u.path, u.path_len), "/ca/1?x=y");
}

TEST(FetchUrl, TheSchemeIsHttpInAnyCase) {
  EXPECT_EQ(Read("HTTP://a.test/"), GHSRV_OK);
  EXPECT_EQ(Read("hTtP://a.test/"), GHSRV_OK);
  for (const char * bad : {"https://a.test/", "ldap://a.test/", "ftp://a.test/",
           "file:///etc/passwd", "httpx://a.test/", "http:/a.test/",
           "http:a.test/", "//a.test/", "a.test/", "http//a.test/",
           "https://", "ldap://a.test/cn=x", "data:text/plain,x", ""}) {
    EXPECT_EQ(Read(bad), GHSRV_ERR_INVALID)
        << bad << " [check: url-scheme-open]";
  }
}

TEST(FetchUrl, ThePortIsOneToSixtyFiveThousandFiveHundredThirtyFive) {
  GHSRV_FetchUrl u;
  ASSERT_EQ(Read("http://a.test:8080/x", &u), GHSRV_OK);
  EXPECT_EQ(u.port, 8080);
  EXPECT_TRUE(u.explicit_port);
  ASSERT_EQ(Read("http://a.test:80/x", &u), GHSRV_OK);
  EXPECT_EQ(u.port, 80);
  ASSERT_EQ(Read("http://a.test:1", &u), GHSRV_OK);
  EXPECT_EQ(u.port, 1);
  ASSERT_EQ(Read("http://a.test:65535/", &u), GHSRV_OK);
  EXPECT_EQ(u.port, 65535);
  for (const char * bad : {"http://a.test:0/", "http://a.test:00/",
           "http://a.test:65536/", "http://a.test:99999/",
           "http://a.test:100000/", "http://a.test:-1/", "http://a.test:+1/",
           "http://a.test:/", "http://a.test:", "http://a.test:80a/",
           "http://a.test:0x50/", "http://a.test:8 0/", "http://a.test:1:2/",
           "http://a.test:000000/", "http://a.test:4294967376/"}) {
    EXPECT_EQ(Read(bad), GHSRV_ERR_INVALID) << bad;
  }
}

TEST(FetchUrl, UserinfoIsRefused) {
  for (const char * bad : {"http://user@a.test/", "http://user:pw@a.test/",
           "http://@a.test/", "http://a.test@b.test/", "http://a.test:80@b.test/",
           "http://a.test%40b.test@c.test/", "http://x@/"}) {
    EXPECT_EQ(Read(bad), GHSRV_ERR_INVALID) << bad;
  }
  // An at sign past the authority is part of the path.
  EXPECT_EQ(Read("http://a.test/x@y"), GHSRV_OK);
}

TEST(FetchUrl, AnEmptyOrOverlongHostIsRefused) {
  EXPECT_EQ(Read("http:///path"), GHSRV_ERR_INVALID);
  EXPECT_EQ(Read("http://"), GHSRV_ERR_INVALID);
  EXPECT_EQ(Read("http://:80/"), GHSRV_ERR_INVALID);
  EXPECT_EQ(Read("http://?q"), GHSRV_ERR_INVALID);
  const std::string longest(GHSRV_FETCH_HOST_MAX, 'a');
  EXPECT_EQ(Read("http://" + longest + "/"), GHSRV_OK);
  EXPECT_EQ(Read("http://" + longest + "a/"), GHSRV_ERR_INVALID);
}

TEST(FetchUrl, TheWholeUrlIsBounded) {
  const std::string head = "http://a.test/";
  EXPECT_EQ(Read(head + std::string(GHSRV_FETCH_URL_MAX - head.size(), 'p')),
      GHSRV_OK);
  EXPECT_EQ(Read(head + std::string(GHSRV_FETCH_URL_MAX - head.size() + 1, 'p')),
      GHSRV_ERR_INVALID);
}

TEST(FetchUrl, EveryOctetIsPrintableAscii) {
  // Every octet, in the host, the path, the query, the scheme and the port.
  const char * shapes[] = {"http://a.teXst/", "http://a.test/pXq",
      "http://a.test/?X", "Xttp://a.test/", "http://a.test:8X/"};
  for (int c = 0; c < 256; c++) {
    const bool refused = c < 0x21 || c > 0x7E || c == '\\' || c == '#';
    for (const char * shape : shapes) {
      std::string s(shape);
      s[s.find('X')] = static_cast<char>(c);
      GHSRV_FetchUrl u;
      GHSRV_Result r = ghsrv_fetch_url_parse(s.data(), s.size(), &u);
      if (refused) {
        EXPECT_EQ(r, GHSRV_ERR_INVALID) << "octet " << c << " in " << shape;
      }
    }
  }
}

TEST(FetchUrl, ControlCharactersNeverReachTheRequest) {
  // CVE-2026-118766 and its kin: a line break in a URL makes a second
  // request or a second field.
  for (const char * bad : {"http://a.test/\r\nHost: evil", "http://a.test/ x",
           "http://a.test/\tx", "http://a.test/\nx", "http://a.test/\x7f",
           "http://a.test/\x80", "http://a.test/\xff", "http://a\r.test/",
           "http://a.test/x\r"}) {
    EXPECT_EQ(Read(bad), GHSRV_ERR_INVALID)
        << bad << " [check: url-control-accepted]";
  }
  EXPECT_EQ(Read(std::string("http://a.test/\0x", 16)), GHSRV_ERR_INVALID);
  EXPECT_EQ(Read(std::string("http://a.te\0st/", 15)), GHSRV_ERR_INVALID);
  // Percent-encoded line breaks are text to the reader, and stay text.
  EXPECT_EQ(Read("http://a.test/%0d%0a"), GHSRV_OK);
}

TEST(FetchUrl, NoFragmentAndNoBackslash) {
  for (const char * bad : {"http://a.test/#frag", "http://a.test#x",
           "http://a.test/x#", "http://a.test\\x", "http://a.test/\\x",
           "http:\\\\a.test/", "http://a.test\\@b.test/", "http://a.test:80\\"}) {
    EXPECT_EQ(Read(bad), GHSRV_ERR_INVALID) << bad;
  }
}

TEST(FetchUrl, HostsAreNamesOrLiterals) {
  GHSRV_FetchUrl u;
  ASSERT_EQ(Read("http://192.0.2.7:81/x", &u), GHSRV_OK);
  EXPECT_EQ(View(u.host, u.host_len), "192.0.2.7");
  EXPECT_EQ(u.port, 81);
  ASSERT_EQ(Read("http://[2001:db8::1]/x", &u), GHSRV_OK);
  EXPECT_TRUE(u.ipv6);
  EXPECT_EQ(View(u.host, u.host_len), "2001:db8::1");
  EXPECT_EQ(u.port, 80);
  ASSERT_EQ(Read("http://[::1]:8080/x", &u), GHSRV_OK);
  EXPECT_EQ(View(u.host, u.host_len), "::1");
  EXPECT_EQ(u.port, 8080);
  for (const char * bad : {"http://[::1/x", "http://[]/x", "http://[::1]x/",
           "http://[::1]:/x", "http://[not-an-address]/", "http://[::g]/",
           "http://[1]/", "http://a.test]/", "http://a[b]c/", "http://a b/",
           "http://a.test\"/", "http://a<b>/", "http://a.test|x/",
           "http://a^b/", "http://a`b/", "http://a{b}/", "http://a%zz/",
           "http://a%2/", "http://a%/", "http://%/"}) {
    EXPECT_EQ(Read(bad), GHSRV_ERR_INVALID) << bad;
  }
}

TEST(FetchUrl, AQueryNeedsNoPath) {
  GHSRV_FetchUrl u;
  ASSERT_EQ(Read("http://a.test?x=1", &u), GHSRV_OK);
  EXPECT_EQ(View(u.host, u.host_len), "a.test");
  EXPECT_EQ(View(u.path, u.path_len), "?x=1");
  ASSERT_EQ(Read("http://a.test", &u), GHSRV_OK);
  EXPECT_EQ(u.path_len, 0u);
}

TEST(FetchUrl, ArgumentsAreChecked) {
  GHSRV_FetchUrl u;
  EXPECT_EQ(ghsrv_fetch_url_parse(nullptr, 5, &u), GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_fetch_url_parse("http://a.test/", 14, nullptr),
      GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_fetch_url_parse("http://a.test/", 0, &u), GHSRV_ERR_INVALID);
  // A refused URL leaves the result as it was.
  u.port = 1234;
  EXPECT_EQ(Read("ftp://a.test/", &u), GHSRV_ERR_INVALID);
  EXPECT_EQ(u.port, 1234);
}

} // namespace

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
