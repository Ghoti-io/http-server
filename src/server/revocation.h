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
 * The server's revocation fetching, which is certificate-fetch's: the server's
 * settings, policy and counts put as that library has them.
 *
 * A server has one fetcher, given to every TLS listener's settings. What it
 * fetches is allocated from the server's budget, so it is asked to give that
 * back before the budget is counted.
 */

#ifndef GHOTI_IO_GHSRV_SRC_SERVER_REVOCATION_H
#define GHOTI_IO_GHSRV_SRC_SERVER_REVOCATION_H

#include <ghoti.io/http-server/macros.h>

#include <ghoti.io/http-server/allocator.h>
#include <ghoti.io/http-server/core.h>
#include <ghoti.io/http-server/limits.h>
#include <ghoti.io/http-server/observe.h>
#include <ghoti.io/http-server/revocation.h>
#include <ghoti.io/http-server/server.h>
#include <ghoti.io/http-server/timeouts.h>

#include <ghoti.io/certificate-fetch/fetcher.h>
#include <ghoti.io/net/budget.h>
#include <ghoti.io/net/resolve.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Make the server's fetcher.
 *
 * @param allocator The server's own, for the fetcher's record.
 * @param budget The server's: the fetches are allocated from it.
 * @param limits Validated.
 * @param timeouts Validated.
 * @param policy Where fetches may go.
 * @param resolver What looks names up, borrowed; NULL for the system's.
 * @param out The fetcher.
 * @return ::GHSRV_OK; ::GHSRV_ERR_OOM.
 */
GHSRV_Result ghsrv_revocation_create(const GHSRV_Allocator * allocator,
    GNIO_Budget * budget, const GHSRV_Limits * limits,
    const GHSRV_Timeouts * timeouts, const GHSRV_RevocationFetch * policy,
    const GNIO_Resolver * resolver, GCFETCH_Fetcher ** out);

/** @brief Give the fetcher the server's new settings, which are validated. */
GHSRV_Result ghsrv_revocation_configure(GCFETCH_Fetcher * fetcher,
    const GHSRV_Limits * limits, const GHSRV_Timeouts * timeouts);

/** @brief Put what the fetcher has counted in the server's counts, which
 *         nothing else writes these of. */
void ghsrv_revocation_counts(
    const GCFETCH_Fetcher * fetcher, GHSRV_ServerCounts * out);

/** @brief The server's fetcher; for tests. */
GCFETCH_Fetcher * ghsrv_server_revocation(GHSRV_Server * server);

/**
 * @brief For tests: have the server's fetcher look names up with @p resolver,
 *        which must outlive the server. Before the first listener; replaces
 *        the fetcher.
 */
GHSRV_Result ghsrv_server_revocation_resolver(
    GHSRV_Server * server, const GNIO_Resolver * resolver);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHSRV_SRC_SERVER_REVOCATION_H
