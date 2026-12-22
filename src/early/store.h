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
 * The anti-replay store of TLS early data (RFC 9846 sections 8 and 8.2): the
 * tickets whose early data a server has accepted, so that each is accepted
 * once. One store serves every listener of a server, and may be asked from
 * any thread. Internal to the library.
 *
 * A ticket's early data is taken by `tls` only while the age the client
 * reports agrees with the server's own to within the listener's window, W.
 * The same ClientHello reports the same age, so it can be taken again only
 * within 2W seconds of the first time: that is how long an entry has to be
 * kept. The store keeps it R = 2W + 2 seconds, with W the largest window
 * ever registered.
 *
 * The clock is the wall clock, which may be set back, and a ClientHello the
 * store has forgotten would then be fresh again. So the store remembers F,
 * the latest first use among the entries it has forgotten, and takes no early
 * data while the time offered is before F + R. A clock that never goes back
 * forgets an entry only at F + R or later, and is never refused for this.
 *
 * A new store has forgotten everything: F starts at the time it was made, so
 * it takes no early data for its first R seconds (RFC 9846 section 8.2,
 * appendix F.5 on a restarted server).
 */

#ifndef GHOTI_IO_GHSRV_SRC_EARLY_STORE_H
#define GHOTI_IO_GHSRV_SRC_EARLY_STORE_H

#include <ghoti.io/http-server/macros.h>

#include <ghoti.io/http-server/allocator.h>
#include <ghoti.io/http-server/core.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** The octets of a ticket's identifier. */
#define GHSRV_EARLY_ID_BYTES 32

typedef struct GHSRV_EarlyStore GHSRV_EarlyStore;

/** What the store says of one offer of early data. */
typedef enum {
  GHSRV_EARLY_STORE_ACCEPTED, /**< Take it; the ticket is now recorded. */
  GHSRV_EARLY_STORE_SEEN,     /**< Already taken: a replay, or a second use. */
  GHSRV_EARLY_STORE_FULL,     /**< No room, or no memory for it. */
  GHSRV_EARLY_STORE_STARTUP,  /**< The store is too new to know. */
  GHSRV_EARLY_STORE_CLOCK     /**< The clock is behind what was forgotten. */
} GHSRV_EarlyVerdict;

/**
 * A store of at most @p max_entries (1 to ::GHSRV_EARLY_STORE_MAX), for a
 * first window of @p window_s seconds (0: the default `tls` takes for 0), made
 * at the Unix second @p now. Memory is taken from @p allocator as entries
 * arrive; the store itself is taken from @p base, so that a store with nothing
 * in it holds nothing of @p allocator. ::GHSRV_ERR_OOM, with nothing made,
 * when @p base gives none.
 */
GHSRV_Result ghsrv_early_store_create(const GHSRV_Allocator * base,
    const GHSRV_Allocator * allocator,
    size_t max_entries, uint32_t window_s, int64_t now,
    GHSRV_EarlyStore ** out_store);

/** Gives back everything the store holds. NULL does nothing. */
void ghsrv_early_store_destroy(GHSRV_EarlyStore * store);

/** Another listener's, or a reload's, window: the store keeps the largest. */
void ghsrv_early_store_window(GHSRV_EarlyStore * store, uint32_t window_s);

/**
 * Whether the early data of the ticket @p id may be taken at the Unix second
 * @p now, recording it when so, in one step for every thread. Only
 * ::GHSRV_EARLY_STORE_ACCEPTED records anything.
 */
GHSRV_EarlyVerdict ghsrv_early_store_accept(GHSRV_EarlyStore * store,
    const uint8_t id[GHSRV_EARLY_ID_BYTES], int64_t now);

/**
 * Forgets every entry and gives back the memory they took, leaving a store as
 * new: it takes no early data until R has passed from the latest first use it
 * forgot.
 */
void ghsrv_early_store_quiesce(GHSRV_EarlyStore * store);

/** The entries held now. */
size_t ghsrv_early_store_entries(GHSRV_EarlyStore * store);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHSRV_SRC_EARLY_STORE_H
