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
 * Fuzz harness for the forwarding fields: `Forwarded` and `X-Forwarded-*`
 * walked from a listed proxy (src/forwarded/forwarded_internal.h).
 *
 * The input: one byte of settings, then field lines separated by "\n". The
 * settings byte picks the syntax (bit 0) and the X-Forwarded fields read
 * (bits 1-3). A line's first byte names its field ('f' Forwarded, 'F'
 * X-Forwarded-For, 'p' X-Forwarded-Proto, 'h' X-Forwarded-Host, anything
 * else another field) and the rest is its value, held in a block of exactly
 * its size so that a read past it is one a sanitizer sees.
 *
 * After each walk these hold, or the harness prints `invariant: <what>` and
 * aborts:
 *
 * - the result is success, a refusal or out of memory;
 * - a refusal leaves nothing: the socket peer, no address, scheme or host;
 * - what is found is consistent: a port only with an address, and only
 *   fields of the chosen syntax read;
 * - nothing from left of where the walk stopped is read: once it has
 *   reached a hop that is not a listed proxy, putting more in front of the
 *   field (a further line, or a further element) changes nothing.
 *
 * `make fuzz-replay` feeds the committed corpus through this harness in the
 * ordinary build as part of `make test`.
 */

#include <ghoti.io/http-server/http-server.h>

#include "../../src/forwarded/forwarded_internal.h"

#include <ghoti.io/net/server.h>

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <string>
#include <vector>

namespace {

[[noreturn]] void Broken(const char * what) {
  std::fprintf(stderr, "invariant: %s\n", what);
  std::abort();
}

// What a walk found, copied out of its scratch.
struct Found {
  GHSRV_Result result;
  GHSRV_ClientSource source;
  bool has_address;
  bool has_port;
  std::string address;
  bool listed;  // The address is a listed proxy's.
  bool named;
  std::string node;
  bool has_scheme;
  bool https;
  bool has_host;
  std::string host;

  bool operator==(const Found & o) const {
    return result == o.result && source == o.source &&
        has_address == o.has_address && has_port == o.has_port &&
        address == o.address && named == o.named && node == o.node &&
        has_scheme == o.has_scheme && https == o.https &&
        has_host == o.has_host && host == o.host;
  }
};

struct Line {
  const char * name;
  std::string value;
};

GHSRV_ProxyTrust Trust(uint8_t settings) {
  static GNIO_AddressPrefix prefixes[3];
  static bool made = false;
  if (!made) {
    static const struct {
      const char * text;
      unsigned bits;
    } kPrefixes[] = {{"127.0.0.0", 8}, {"10.0.0.0", 8}, {"::1", 128}};
    for (int i = 0; i < 3; i++) {
      std::memset(&prefixes[i], 0, sizeof prefixes[i]);
      if (gcu_socket_address_parse(&prefixes[i].address, kPrefixes[i].text, 0)
          != GCU_SOCKET_OK) {
        Broken("a prefix that does not parse");
      }
      prefixes[i].bits = kPrefixes[i].bits;
    }
    made = true;
  }
  GHSRV_ProxyTrust trust;
  std::memset(&trust, 0, sizeof trust);
  trust.proxies = prefixes;
  trust.proxy_count = 3;
  trust.syntax = settings & 1 ? GHSRV_FORWARDED_X_FORWARDED
                              : GHSRV_FORWARDED_FORWARDED;
  if (settings & 1) {
    trust.x_fields = (settings >> 1) & 7;
  }
  return trust;
}

Found Walk(const GHSRV_ProxyTrust & trust, const std::vector<Line> & lines) {
  std::vector<std::unique_ptr<char[]>> blocks;
  std::vector<GHSRV_Field> fields;
  for (const Line & l : lines) {
    blocks.emplace_back(new char[l.value.size()]);
    if (!l.value.empty()) {
      std::memcpy(blocks.back().get(), l.value.data(), l.value.size());
    }
    fields.push_back({l.name, std::strlen(l.name), blocks.back().get(),
        l.value.size()});
  }
  GCU_Socket_Address peer;
  if (gcu_socket_address_parse(&peer, "127.0.0.1", 4000) != GCU_SOCKET_OK) {
    Broken("a peer that does not parse");
  }
  // Kept from one input to the next, as a connection keeps it from one
  // request to the next, so that it is reused and grown; freed at the end.
  static struct Kept {
    GHSRV_ForwardedScratch scratch{};
    ~Kept() {
      ghsrv_forwarded_scratch_free(nullptr, &scratch);
    }
  } kept;
  GHSRV_ForwardedScratch & scratch = kept.scratch;
  GHSRV_Forwarded out;
  GHSRV_Result r = ghsrv_forwarded_read(&trust, fields.data(), fields.size(),
      &peer, nullptr, &scratch, &out);
  Found f{};
  f.result = r;
  f.source = out.source;
  f.has_address = out.has_address != 0;
  f.has_port = out.has_port != 0;
  if (f.has_address) {
    char text[GCU_SOCKET_ADDRESS_STRING_MAX];
    if (gcu_socket_address_format(&out.address, text, sizeof text)
        != GCU_SOCKET_OK) {
      Broken("an address that does not format");
    }
    f.address = text;
    f.listed = gnio_prefix_match(trust.proxies, trust.proxy_count,
        &out.address);
  }
  f.named = out.node != nullptr;
  if (f.named) {
    f.node.assign(out.node, out.node_len);
  }
  f.has_scheme = out.has_scheme != 0;
  f.https = out.https != 0;
  f.has_host = out.host != nullptr;
  if (f.has_host) {
    f.host.assign(out.host, out.host_len);
  }
  return f;
}

void Check(const GHSRV_ProxyTrust & trust, const Found & f) {
  if (f.result != GHSRV_OK && f.result != GHSRV_ERR_INVALID &&
      f.result != GHSRV_ERR_OOM) {
    Broken("an unknown result");
  }
  if (f.result != GHSRV_OK &&
      (f.source != GHSRV_CLIENT_DIRECT || f.has_address || f.named ||
          f.has_scheme || f.has_host)) {
    Broken("a refusal that leaves something");
  }
  if (f.has_port && !f.has_address) {
    Broken("a port with no address");
  }
  if (f.source == GHSRV_CLIENT_DIRECT && (f.named || f.has_address)) {
    Broken("a client that no field named");
  }
  if (trust.syntax == GHSRV_FORWARDED_FORWARDED &&
      f.source == GHSRV_CLIENT_X_FORWARDED_FOR) {
    Broken("a field of the other syntax read");
  }
  if (trust.syntax == GHSRV_FORWARDED_X_FORWARDED) {
    if (f.source == GHSRV_CLIENT_FORWARDED ||
        (!(trust.x_fields & GHSRV_X_FORWARDED_FOR) && f.named) ||
        (!(trust.x_fields & GHSRV_X_FORWARDED_PROTO) && f.has_scheme) ||
        (!(trust.x_fields & GHSRV_X_FORWARDED_HOST) && f.has_host)) {
      Broken("an undeclared field read");
    }
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size) {
  const uint8_t settings = size > 0 ? data[0] : 0;
  const GHSRV_ProxyTrust trust = Trust(settings);
  std::vector<Line> lines;
  size_t at = size > 0 ? 1 : 0;
  while (at < size && lines.size() < 32) {
    size_t end = at;
    while (end < size && data[end] != '\n') {
      end++;
    }
    const char * name = "x-other";
    if (end > at) {
      name = data[at] == 'f' ? "Forwarded"
          : data[at] == 'F'  ? "X-Forwarded-For"
          : data[at] == 'p'  ? "X-Forwarded-Proto"
          : data[at] == 'h'  ? "X-Forwarded-Host"
                             : "x-other";
      lines.push_back({name, std::string(
          reinterpret_cast<const char *>(data) + at + 1, end - at - 1)});
    }
    at = end + 1;
  }
  const Found found = Walk(trust, lines);
  Check(trust, found);

  // Nothing where the nearest proxy appends is refused.
  if (trust.syntax == GHSRV_FORWARDED_X_FORWARDED &&
      (trust.x_fields & GHSRV_X_FORWARDED_FOR)) {
    for (size_t i = lines.size(); i > 0; i--) {
      if (std::strcmp(lines[i - 1].name, "X-Forwarded-For") != 0) {
        continue;
      }
      const std::string & value = lines[i - 1].value;
      const size_t end = value.find_last_not_of(" \t");
      if ((end == std::string::npos || value[end] == ',') &&
          found.result == GHSRV_OK) {
        Broken("an empty last X-Forwarded-For value taken");
      }
      break;
    }
  }

  // No empty X-Forwarded-For member is passed over: walking from the right,
  // each member up to the first that is no listed proxy was reached, and
  // whether one is listed is asked of the reader with that member alone.
  if (trust.syntax == GHSRV_FORWARDED_X_FORWARDED &&
      (trust.x_fields & GHSRV_X_FORWARDED_FOR) && found.result == GHSRV_OK) {
    bool going = true;
    for (size_t i = lines.size(); going && i > 0; i--) {
      if (std::strcmp(lines[i - 1].name, "X-Forwarded-For") != 0) {
        continue;
      }
      std::string rest = lines[i - 1].value;
      for (bool more = true; going && more;) {
        const size_t comma = rest.rfind(',');
        more = comma != std::string::npos;
        const std::string member =
            more ? rest.substr(comma + 1) : rest;
        rest.resize(more ? comma : 0);
        if (member.find_first_not_of(" \t") == std::string::npos) {
          Broken("an empty X-Forwarded-For member passed over");
        }
        const Found one = Walk(trust, {{"X-Forwarded-For", member}});
        going = one.result == GHSRV_OK && one.has_address && one.listed;
      }
    }
  }

  // The walk stopped at a hop it does not follow.
  const bool stopped = found.result == GHSRV_OK &&
      found.source != GHSRV_CLIENT_DIRECT &&
      !(found.has_address && found.listed);
  if (stopped) {
    const char * chain = trust.syntax == GHSRV_FORWARDED_FORWARDED
        ? "Forwarded"
        : "X-Forwarded-For";
    std::vector<Line> more = lines;
    more.insert(more.begin(), {chain, "not an element \"="});
    if (!(Walk(trust, more) == found)) {
      Broken("a line left of the stop was read");
    }
    more = lines;
    for (Line & l : more) {
      if (std::strcmp(l.name, chain) == 0) {
        // An element that reads as one and says nothing valid.
        l.value.insert(0,
            trust.syntax == GHSRV_FORWARDED_FORWARDED
                ? "for=nonsense;proto=ftp;host=\"a b\", "
                : "nonsense, ");
        break;
      }
    }
    if (!(Walk(trust, more) == found)) {
      Broken("an element left of the stop was read");
    }
  }
  return 0;
}
