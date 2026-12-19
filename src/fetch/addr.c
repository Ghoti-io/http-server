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
 * The address policy of the revocation fetcher (documentation/design.md,
 * "The address policy"): which addresses a fetch may connect to.
 *
 * A URL comes from a certificate, so whoever can have one issued chooses
 * where the server connects. The URL reader cannot decide that: a name
 * resolves to whatever the resolver says when it is dialed, and an address
 * has more than one spelling. So the decision is made on the address, after
 * the name is resolved and before the connection is made, and this file is
 * that decision: ::ghsrv_fetch_addr_classify says what an address is, and
 * ::ghsrv_fetch_addr_allowed whether a policy lets a fetch go there. An
 * address that carries another (an IPv4-mapped IPv6 address, NAT64, 6to4) is
 * judged as the address it carries.
 */

#include <ghoti.io/http-server/macros.h>

#include "fetch_internal.h"

#include <string.h>

static int is_v4(const uint8_t * a, unsigned b0, unsigned b1, unsigned b2,
    unsigned b3) {
  return a[0] == b0 && a[1] == b1 && a[2] == b2 && a[3] == b3;
}

// The class of a dotted-quad address, as four octets.
static unsigned classify_v4(const uint8_t * a) {
  // The places a cloud puts the credentials of the machine it runs: the
  // class of its own, so that allowing link-local or private addresses does
  // not allow these.
  if (is_v4(a, 169, 254, 169, 254) || is_v4(a, 169, 254, 170, 2) ||
      is_v4(a, 100, 100, 100, 200) || is_v4(a, 168, 63, 129, 16) ||
      is_v4(a, 192, 0, 0, 192)) {
    return GHSRV_ADDR_METADATA;
  }
  if (a[0] == 0) {
    return GHSRV_ADDR_UNSPECIFIED;
  }
  if (a[0] == 127) {
    return GHSRV_ADDR_LOOPBACK;
  }
  if (a[0] == 169 && a[1] == 254) {
    return GHSRV_ADDR_LINK_LOCAL;
  }
  if (a[0] == 10 || (a[0] == 172 && (a[1] & 0xf0) == 16) ||
      (a[0] == 192 && a[1] == 168) || (a[0] == 100 && (a[1] & 0xc0) == 64)) {
    return GHSRV_ADDR_PRIVATE;
  }
  if (a[0] >= 224 && a[0] <= 239) {
    return GHSRV_ADDR_MULTICAST;
  }
  if (is_v4(a, 255, 255, 255, 255)) {
    return GHSRV_ADDR_MULTICAST;
  }
  if (a[0] >= 240 || (a[0] == 192 && a[1] == 0 && a[2] == 0) ||
      (a[0] == 192 && a[1] == 0 && a[2] == 2) ||
      (a[0] == 198 && (a[1] & 0xfe) == 18) ||
      (a[0] == 192 && a[1] == 88 && a[2] == 99) ||
      (a[0] == 198 && a[1] == 51 && a[2] == 100) ||
      (a[0] == 203 && a[1] == 0 && a[2] == 113)) {
    return GHSRV_ADDR_RESERVED;
  }
  return 0;
}

static int all_zero(const uint8_t * a, size_t n) {
  for (size_t i = 0; i < n; i++) {
    if (a[i] != 0) {
      return 0;
    }
  }
  return 1;
}

static unsigned classify_v6(const uint8_t * a) {
  if (all_zero(a, 16)) {
    return GHSRV_ADDR_UNSPECIFIED;
  }
  if (all_zero(a, 15) && a[15] == 1) {
    return GHSRV_ADDR_LOOPBACK;
  }
  // ::ffff:a.b.c.d, the IPv4-mapped form: the address it carries.
  if (all_zero(a, 10) && a[10] == 0xff && a[11] == 0xff) {
    return classify_v4(a + 12);
  }
  // ::ffff:0:a.b.c.d, the IPv4-translated form (RFC 2765, RFC 6145): the
  // address it carries.
  if (all_zero(a, 8) && a[8] == 0xff && a[9] == 0xff && a[10] == 0 &&
      a[11] == 0) {
    return classify_v4(a + 12);
  }
  // ::a.b.c.d, the deprecated IPv4-compatible form, is not routable as
  // anything: what it carries if that is special, reserved if it is not.
  if (all_zero(a, 12)) {
    const unsigned c = classify_v4(a + 12);
    return c ? c : GHSRV_ADDR_RESERVED;
  }
  // 64:ff9b::/96, NAT64 (RFC 6052): the address it carries. The local-use
  // prefix 64:ff9b:1::/48 (RFC 8215) is the operator's own network.
  if (a[0] == 0x00 && a[1] == 0x64 && a[2] == 0xff && a[3] == 0x9b) {
    if (all_zero(a + 4, 8)) {
      return classify_v4(a + 12);
    }
    if (a[4] == 0x00 && a[5] == 0x01) {
      return GHSRV_ADDR_PRIVATE;
    }
  }
  // 2002::/16, 6to4: the address in bits 16 to 47.
  if (a[0] == 0x20 && a[1] == 0x02) {
    return classify_v4(a + 2);
  }
  if (a[0] == 0x20 && a[1] == 0x01 && a[2] == 0x00 && a[3] == 0x00) {
    return GHSRV_ADDR_RESERVED;    // 2001::/32, Teredo
  }
  if (a[0] == 0x20 && a[1] == 0x01 && a[2] == 0x00 && a[3] == 0x02 &&
      a[4] == 0x00 && a[5] == 0x00) {
    return GHSRV_ADDR_RESERVED;    // 2001:2::/48, benchmarking (RFC 5180)
  }
  if (a[0] == 0x3f && a[1] == 0xff && (a[2] & 0xf0) == 0x00) {
    return GHSRV_ADDR_RESERVED;    // 3fff::/20, documentation (RFC 9637)
  }
  if (a[0] == 0x20 && a[1] == 0x01 && a[2] == 0x0d && a[3] == 0xb8) {
    return GHSRV_ADDR_RESERVED;    // 2001:db8::/32, documentation
  }
  if (a[0] == 0x01 && all_zero(a + 1, 7)) {
    return GHSRV_ADDR_RESERVED;    // 100::/64, discard only
  }
  if (a[0] == 0xfd && a[1] == 0x00 && a[2] == 0x0e && a[3] == 0xc2 &&
      all_zero(a + 4, 10) && a[14] == 0x02 && a[15] == 0x54) {
    return GHSRV_ADDR_METADATA;
  }
  if (a[0] == 0xfe && (a[1] & 0xc0) == 0x80) {
    return GHSRV_ADDR_LINK_LOCAL;
  }
  if ((a[0] & 0xfe) == 0xfc || (a[0] == 0xfe && (a[1] & 0xc0) == 0xc0)) {
    return GHSRV_ADDR_PRIVATE;     // fc00::/7, and the deprecated site-local
  }
  if (a[0] == 0xff) {
    return GHSRV_ADDR_MULTICAST;
  }
  return 0;
}

unsigned ghsrv_fetch_addr_classify(int family, const uint8_t * addr) {
  if (addr == NULL) {
    return GHSRV_ADDR_RESERVED;
  }
  if (family == 4) {
    return classify_v4(addr);
  }
  if (family == 6) {
    return classify_v6(addr);
  }
  return GHSRV_ADDR_RESERVED;
}

int ghsrv_fetch_addr_allowed(
    const GHSRV_FetchAddrPolicy * policy, int family, const uint8_t * addr) {
  // What is not an address is not one a fetch may go to, whatever the policy.
  if (addr == NULL || (family != 4 && family != 6)) {
    return 0;
  }
  const unsigned allow = policy != NULL ? policy->allow : 0;
  return (ghsrv_fetch_addr_classify(family, addr) & ~allow) == 0;
}

int ghsrv_fetch_url_address(const GHSRV_FetchUrl * url, uint8_t out[16]) {
  if (url == NULL || url->host == NULL) {
    return 0;
  }
  if (url->ipv6) {
    return ghsrv_fetch_parse_ipv6(url->host, url->host_len, out) ? 6 : 0;
  }
  return ghsrv_fetch_parse_ipv4(url->host, url->host_len, out) ? 4 : 0;
}
