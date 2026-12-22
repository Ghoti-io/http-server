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
 * The server's revocation fetching: the `GNIO_TlsFetcher` its TLS listeners
 * are given, which runs one fetch core (src/fetch/fetch.h) per event loop
 * over `net`'s dialer, a timer of the loop, and the budget.
 *
 * Everything runs on the loop of the connection that is suspended. Shared
 * between loops: the dialer, the memory budget, the count of bytes being
 * fetched, and the policy; each is safe for that by its own contract. A
 * loop's fetcher exists while it has work (a suspended handshake, a fetch, a
 * dial, a timer in flight) and is freed on its loop when it has none, so a
 * server that is idle holds no fetcher, and the order of teardown is the
 * order the connections end in.
 *
 * The dialer resolves a name with a resolver of this library's (src/server/
 * revocation_resolve.c): it judges every address the name resolves to, in
 * both families, with the address policy, and a name with an address the
 * policy refuses is refused whole, so the connection is made only to an
 * address that was checked.
 */

#ifndef GHOTI_IO_GHSRV_SRC_SERVER_REVOCATION_H
#define GHOTI_IO_GHSRV_SRC_SERVER_REVOCATION_H

#include <ghoti.io/http-server/macros.h>

#include <ghoti.io/http-server/allocator.h>
#include <ghoti.io/http-server/limits.h>
#include <ghoti.io/http-server/revocation.h>
#include <ghoti.io/http-server/server.h>
#include <ghoti.io/http-server/timeouts.h>

#include <ghoti.io/cutil/loop.h>
#include <ghoti.io/cutil/resolver.h>
#include <ghoti.io/net/budget.h>
#include <ghoti.io/net/resolve.h>
#include <ghoti.io/net/tls.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** @brief The server's revocation fetching. */
typedef struct GHSRV_Revocation GHSRV_Revocation;

/** @brief What a revocation fetcher is made from. */
typedef struct GHSRV_RevocationParams {
  const GHSRV_Allocator * base;   ///< The server's own, for the fetcher's records.
  GNIO_Budget * budget;           ///< The server's: fetch memory and dials count against it.
  GHSRV_Limits limits;
  GHSRV_Timeouts timeouts;
  GHSRV_RevocationFetch policy;
  /** What the fetches come to is added to these; or NULL. */
  GHSRV_ServerCounts * counts;
  /**
   * For tests: cutil's settings for the resolver the dialer makes (a query
   * hook that answers names), or NULL for the system's; and a port that
   * replaces the port of every address a name resolves to, or 0.
   */
  const GCU_Resolver_Config * resolver_config;
  uint16_t resolve_port;
} GHSRV_RevocationParams;

/** @brief Make the fetcher. The dialer is made at the first fetch.
 *  @return ::GHSRV_OK; ::GHSRV_ERR_OOM. */
GHSRV_Result ghsrv_revocation_create(
    const GHSRV_RevocationParams * params, GHSRV_Revocation ** out);

/**
 * @brief Take new settings, from any thread. The bytes-in-flight cap applies
 *        at once; each loop takes the rest before its next suspension, and no
 *        fetch is aborted. Both structs have been validated.
 */
void ghsrv_revocation_configure(GHSRV_Revocation * rev,
    const GHSRV_Limits * limits, const GHSRV_Timeouts * timeouts);

/** @brief Free it. Nothing may be outstanding (::ghsrv_revocation_quiesce
 *         said 0). NULL does nothing. */
void ghsrv_revocation_destroy(GHSRV_Revocation * rev);

/** @brief The server's fetcher; for tests. */
GHSRV_Revocation * ghsrv_server_revocation(GHSRV_Server * server);

/**
 * @brief For tests: make the server's dialer resolve names with @p config's
 *        hook and connect every address to @p port. Before the first
 *        listener; replaces the fetcher.
 */
GHSRV_Result ghsrv_server_revocation_resolver(GHSRV_Server * server,
    const GCU_Resolver_Config * config, uint16_t port);

/** @brief The fetcher TLS settings are given: valid until it is destroyed. */
const GNIO_TlsFetcher * ghsrv_revocation_fetcher(const GHSRV_Revocation * rev);

/**
 * @brief Release what the budget would count (the dialer) when nothing is
 *        outstanding, and say how much is.
 *
 * @return Loop fetchers and dials not yet freed; 0 when the dialer was
 *         released or never made. A dialer released here is made again at the
 *         next fetch.
 */
size_t ghsrv_revocation_quiesce(GHSRV_Revocation * rev);

/** @brief The dials the dialer has not yet released, and the loop fetchers
 *         living; for tests. */
size_t ghsrv_revocation_outstanding(GHSRV_Revocation * rev);

/** @brief For tests: a loop's fetcher, to know its memory by; NULL when there
 *         is none. */
const void * ghsrv_revocation_test_loop(GHSRV_Revocation * rev);

/** @brief Counts across the loops, for tests: dials made and bytes held. */
typedef struct GHSRV_RevocationStats {
  size_t loops;       ///< Loops that hold a fetcher now.
  size_t suspended;   ///< Handshakes suspended for a fetch, over those loops.
  uint64_t dials;
  uint64_t shared;
  uint64_t answered;
  uint64_t unavailable;
  size_t bytes;
} GHSRV_RevocationStats;
GHSRV_RevocationStats ghsrv_revocation_stats(GHSRV_Revocation * rev);

/**
 * @brief The resolver the dialer is given: cutil's, with every address
 *        judged by @p policy before the dialer sees it.
 *
 * @param allocator The resolver's.
 * @param config cutil's settings, or NULL for the defaults.
 * @param policy Read at every lookup; must outlive the resolver.
 * @param port When not 0, the port of every address answered; for tests.
 * @param out The resolver; the dialer owns and destroys it.
 */
GHSRV_Result ghsrv_revocation_resolver(const GHSRV_Allocator * allocator,
    const GCU_Resolver_Config * config, const GHSRV_FetchAddrPolicy * policy,
    uint16_t port, GNIO_Resolver * out);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHSRV_SRC_SERVER_REVOCATION_H
