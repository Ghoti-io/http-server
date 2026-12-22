/*
 * SPDX-License-Identifier: LGPL-3.0-only
 *
 * Copyright (C) 2026 Corey Pennycuff
 *
 * This file is part of Ghoti.io HTTP Server.
 *
 * Ghoti.io HTTP Server is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Lesser General Public License version 3 as
 * published by the Free Software Foundation.
 *
 * Ghoti.io HTTP Server is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
 * FITNESS FOR A PARTICULAR PURPOSE.  See the GNU Lesser General Public License
 * for more details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

/**
 * @file
 *
 * Sentinels: a distinct 24-octet token for each place a peer can put an octet,
 * and a search for any 8 octets in a row of any of them.
 */

#ifndef GHOTI_IO_GHSRV_TESTS_SENTINELS_H
#define GHOTI_IO_GHSRV_TESTS_SENTINELS_H

#include <gtest/gtest.h>

#include <cstdint>
#include <map>
#include <set>
#include <string>

namespace sentinels {

constexpr size_t kWindow = 8;

/** The tokens made so far, by the place each was put. Letters and digits,
 *  lower case and a letter first, so that one can stand in any of them. */
struct Set {
  std::map<std::string, std::string> tokens;
  std::map<std::string, std::string> windows; // each window's place

  std::string operator()(const std::string & place) {
    auto it = tokens.find(place);
    if (it != tokens.end()) {
      return it->second;
    }
    uint64_t x = 14695981039346656037ull; // FNV-1a over the place
    for (unsigned char c : place) {
      x = (x ^ c) * 1099511628211ull;
    }
    std::string t;
    for (int i = 0; i < 24; i++) { // xorshift64, seeded by it
      x ^= x << 13;
      x ^= x >> 7;
      x ^= x << 17;
      t += i == 0 ? static_cast<char>('a' + x % 26)
                  : "abcdefghijklmnopqrstuvwxyz0123456789"[x % 36];
    }
    Add(place, t);
    return t;
  }
  // One the test did not choose: a name in a certificate it was given.
  void Add(const std::string & place, const std::string & token) {
    tokens[place] = token;
    for (size_t i = 0; i + kWindow <= token.size(); i++) {
      auto made = windows.emplace(token.substr(i, kWindow), place);
      EXPECT_TRUE(made.second || made.first->second == place)
          << place << " and " << made.first->second << " share octets";
    }
  }
  /** The places any part of which is in @p bytes. */
  std::set<std::string> In(const std::string & bytes) const {
    std::set<std::string> found;
    for (size_t i = 0; i + kWindow <= bytes.size(); i++) {
      auto it = windows.find(bytes.substr(i, kWindow));
      if (it != windows.end()) {
        found.insert(it->second);
      }
    }
    return found;
  }
};

} // namespace sentinels

#endif // GHOTI_IO_GHSRV_TESTS_SENTINELS_H
