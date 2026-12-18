/**
 * @file
 *
 * The URL reader over the URLs real certificates carry: every OCSP (AIA) and
 * CRL distribution point URL of the test certificates and of a public root
 * store, and the forms public and enterprise authorities publish, are in
 * tests/data/urls/cert-urls.txt (tools/extract-cert-urls.sh makes the first
 * part). The strict reader must accept every `http:` URL there, build a
 * request line for each, and refuse every other scheme (`ldap:`, `https:`,
 * `ftp:`) without that being an error of the check: such a URL is skipped.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include "../../src/fetch/fetch_internal.h"

#include <cctype>
#include <fstream>
#include <string>
#include <vector>

namespace {

std::vector<std::string> Corpus() {
  std::ifstream f("tests/data/urls/cert-urls.txt");
  EXPECT_TRUE(f.good()) << "missing tests/data/urls/cert-urls.txt";
  std::vector<std::string> out;
  for (std::string line; std::getline(f, line);) {
    if (!line.empty() && line[0] != '#') {
      out.push_back(line);
    }
  }
  return out;
}

bool IsHttp(const std::string & u) {
  static const std::string s = "http://";
  if (u.size() < s.size()) {
    return false;
  }
  for (size_t i = 0; i < s.size(); i++) {
    if (std::tolower(static_cast<unsigned char>(u[i])) != s[i]) {
      return false;
    }
  }
  return true;
}

TEST(FetchUrlCorpus, TheCorpusHasWhatTheTestNeeds) {
  size_t http = 0, other = 0;
  for (const std::string & u : Corpus()) {
    (IsHttp(u) ? http : other)++;
  }
  // A list that lost its non-http URLs, or most of its http ones, would pass
  // the tests below having shown nothing.
  EXPECT_GE(http, 40u);
  EXPECT_GE(other, 3u);
}

TEST(FetchUrlCorpus, EveryHttpUrlACertificateCarriesIsRead) {
  for (const std::string & u : Corpus()) {
    if (!IsHttp(u)) {
      continue;
    }
    GHSRV_FetchUrl parsed;
    EXPECT_EQ(ghsrv_fetch_url_parse(u.data(), u.size(), &parsed), GHSRV_OK)
        << u << " [check: url-corpus-refused]";
    for (GHSRV_FetchKind kind : {GHSRV_FETCH_CRL, GHSRV_FETCH_OCSP}) {
      GHSRV_FetchRequest q;
      char * storage = nullptr;
      const uint8_t req[3] = {1, 2, 3};
      ASSERT_EQ(ghsrv_fetch_request_build(u.data(), u.size(), kind,
                    kind == GHSRV_FETCH_OCSP ? req : nullptr,
                    kind == GHSRV_FETCH_OCSP ? sizeof req : 0,
                    ghsrv_allocator_default(), &q, &storage),
          GHSRV_OK)
          << u;
      // A request line always has a target that starts with a slash, the
      // empty path of `http://host` included.
      ASSERT_GE(q.target_len, 1u) << u;
      EXPECT_EQ(q.target[0], '/') << u;
      ghsrv_fetch_request_free(ghsrv_allocator_default(), storage);
    }
  }
}

TEST(FetchUrlCorpus, EveryOtherSchemeIsRefusedAndNeverBuilt) {
  for (const std::string & u : Corpus()) {
    if (IsHttp(u)) {
      continue;
    }
    GHSRV_FetchUrl parsed;
    EXPECT_NE(ghsrv_fetch_url_parse(u.data(), u.size(), &parsed), GHSRV_OK)
        << u;
    GHSRV_FetchRequest q;
    char * storage = nullptr;
    EXPECT_NE(ghsrv_fetch_request_build(u.data(), u.size(), GHSRV_FETCH_CRL,
                  nullptr, 0, ghsrv_allocator_default(), &q, &storage),
        GHSRV_OK)
        << u;
  }
}

} // namespace

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
