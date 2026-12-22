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
 * The server's counts: shared by every loop, added to in one atomic step each
 * and never written otherwise.
 *
 * A session counts in plain memory, on its own thread. When an outermost call
 * into it returns, and once more when it is destroyed, what its counts have
 * risen by since the last time is added here (ghsrv_counts_fold()), so each
 * event reaches the server once however often that is done.
 */

#ifndef GHOTI_IO_GHSRV_SRC_OBSERVE_COUNTS_INTERNAL_H
#define GHOTI_IO_GHSRV_SRC_OBSERVE_COUNTS_INTERNAL_H

#include <ghoti.io/http-server/macros.h>

#include <ghoti.io/http-server/observe.h>
#include <ghoti.io/http-server/server.h>

#include <ghoti.io/cutil/atomic.h>

#include "../session/session_internal.h"

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Adds to one count of a server; NULL @p slot does nothing. */
void ghsrv_counts_add(uint64_t * slot, uint64_t n);

/**
 * @brief Add what a session's counts have risen by.
 *
 * @param counts The server's.
 * @param internal_errors The server's count of this library's own errors;
 *        NULL for none.
 * @param now What the session has counted.
 * @param folded What of it was added before; becomes @p now.
 */
void ghsrv_counts_fold(GHSRV_ServerCounts * counts,
    GCU_Atomic_Size * internal_errors, const GHSRV_SessionStats * now,
    GHSRV_SessionStats * folded);

/** A copy, each count read by itself. */
void ghsrv_counts_read(
    const GHSRV_ServerCounts * counts, GHSRV_ServerCounts * out);

/** Calls @p fn for each number of @p stats, in a fixed order. */
void ghsrv_counts_visit(
    const GHSRV_ServerStats * stats, GHSRV_StatFn fn, void * user);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHSRV_SRC_OBSERVE_COUNTS_INTERNAL_H
