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
 * @file revocation.h
 *
 * Where a server may fetch revocation evidence from. A listener whose TLS
 * configuration sets `revocation_fetch` makes the server ask the host a
 * client's certificate names (an OCSP responder, a CRL distribution point,
 * RFC 5280 sections 4.2.2.1 and 4.2.1.13) for its answer, over plain
 * `http:` with no redirect and no proxy. The certificate is the peer's, so
 * the URL is the peer's choice, and this is how an operator limits where the
 * server goes: by the classes of address it may connect to (the default is
 * public addresses only), and by a callback that sees each host and port
 * before it is looked up.
 */

#ifndef GHOTI_IO_GHSRV_REVOCATION_H
#define GHOTI_IO_GHSRV_REVOCATION_H

#include <ghoti.io/http-server/macros.h>

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief What an address is, for the policy of where a fetch may connect.
 *
 * One class per address; a public address is none of these. An address that
 * carries another (an IPv4-mapped or IPv4-translated IPv6 address, NAT64,
 * 6to4) is in the class
 * of the one it carries.
 */
typedef enum GHSRV_FetchAddrClass {
  GHSRV_ADDR_UNSPECIFIED = 1u << 0, ///< 0.0.0.0/8 and `::`.
  GHSRV_ADDR_LOOPBACK = 1u << 1,    ///< 127.0.0.0/8 and `::1`.
  GHSRV_ADDR_LINK_LOCAL = 1u << 2,  ///< 169.254.0.0/16 and fe80::/10.
  GHSRV_ADDR_PRIVATE = 1u << 3,     ///< RFC 1918, 100.64.0.0/10, fc00::/7 and the deprecated site-local.
  GHSRV_ADDR_METADATA = 1u << 4,    ///< A cloud's metadata service (169.254.169.254 and its kin).
  GHSRV_ADDR_MULTICAST = 1u << 5,   ///< 224.0.0.0/4, the limited broadcast and ff00::/8.
  GHSRV_ADDR_RESERVED = 1u << 6,    ///< 240.0.0.0/4, 192.0.0.0/24, 192.88.99.0/24, documentation and benchmarking ranges (including 2001:2::/48 and 3fff::/20), Teredo.
  GHSRV_ADDR_ALL = 0x7fu            ///< Every class above.
} GHSRV_FetchAddrClass;

/**
 * @brief Where a fetch may connect.
 *
 * A zero policy lets a fetch go to a public address only. Each bit of
 * ::GHSRV_FetchAddrPolicy::allow lets it go to the addresses of that class
 * too; ::GHSRV_ADDR_METADATA is a class of its own, never allowed by
 * allowing link-local or private addresses.
 */
typedef struct GHSRV_FetchAddrPolicy {
  unsigned allow;       ///< ::GHSRV_FetchAddrClass bits that may be connected to.
} GHSRV_FetchAddrPolicy;

/**
 * @brief Whether the host @p host of @p len octets (an IPv6 literal without
 *        its brackets, a name as written) may be fetched from at @p port.
 *
 * Runs on the loop of the connection whose certificate named the host, from
 * several loops at once, before the host is looked up. It sees the text of
 * the host and cannot judge where a name leads: that is the address policy's,
 * applied to each address the name resolves to. The host is as the
 * certificate wrote it, not normalized: a name keeps its case and an IPv6
 * address its spelling (an IPv4 address is a dotted quad; the other
 * spellings of one never reach here), so a list of allowed hosts compares as
 * it means to, case-insensitively for names (a list of exact names is the
 * safe shape, and the address policy stays the check on where the name
 * leads). It is called for
 * each URL of each check, before the check is joined to one already in
 * flight and before any per-loop cap is applied, so it may see a host the
 * check then does not fetch from. Return 0 to refuse the URL (the next is
 * tried); non-zero to go on.
 */
typedef int (*GHSRV_FetchAllowFn)(
    void * user, const char * host, size_t len, unsigned port);

/**
 * @brief Where revocation fetches may go; ::GHSRV_ServerConfig::revocation_fetch.
 *
 * The zero value allows public addresses only and every host. An operator
 * whose private CA's responders live at private or loopback addresses allows
 * those classes.
 */
typedef struct GHSRV_RevocationFetch {
  /** The addresses a fetch may connect to besides public ones. */
  GHSRV_FetchAddrPolicy address_policy;
  /** Called before a host is looked up; NULL allows every host. */
  GHSRV_FetchAllowFn allow;
  /** Passed to `allow`. */
  void * allow_user;
} GHSRV_RevocationFetch;

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHSRV_REVOCATION_H
