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
 * What a listed proxy says about the request it forwarded: `Forwarded` (RFC
 * 7239) or the `X-Forwarded-*` fields, walked from the nearest proxy
 * outwards. Pure: no sockets and no connection.
 *
 * The caller has already established that the socket peer is a listed proxy;
 * for any other peer these fields are ordinary ones and nothing here is
 * called. documentation/design.md, "Forwarded and X-Forwarded-*", gives the
 * walk and why each rule is what it is.
 */

#ifndef GHOTI_IO_GHSRV_SRC_FORWARDED_FORWARDED_INTERNAL_H
#define GHOTI_IO_GHSRV_SRC_FORWARDED_FORWARDED_INTERNAL_H

#include <ghoti.io/http-server/macros.h>

#include <ghoti.io/http-server/allocator.h>
#include <ghoti.io/http-server/engine.h>
#include <ghoti.io/http-server/request.h>
#include <ghoti.io/http-server/server.h>

#include <ghoti.io/cutil/socket.h>

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/** @brief What the walk found. */
typedef struct GHSRV_Forwarded {
  /** Where the client's address came from; ::GHSRV_CLIENT_DIRECT when no
   *  field named one. */
  GHSRV_ClientSource source;
  int has_address;          ///< `address` holds the client's.
  GCU_Socket_Address address;
  int has_port;             ///< The identifier gave a port, in `address`.
  /** The identifier as written; NULL when there is none. Not
   *  NUL-terminated. */
  const char * node;
  size_t node_len;
  int has_scheme;           ///< A proxy said which scheme it received.
  int https;                ///< That scheme was https.
  /** The host a proxy received; NULL for none. Not NUL-terminated. */
  const char * host;
  size_t host_len;
} GHSRV_Forwarded;

/** @brief One character of a parameter name already seen in an element: a
 *         node of the tree that finds a name given twice. */
typedef struct GHSRV_ForwardedName {
  size_t child;   ///< The first node one character longer; 0 for none.
  size_t sibling; ///< The next with the same prefix; 0 for none.
  char c;         ///< Lower case.
  char ends;      ///< A name ends here.
} GHSRV_ForwardedName;

/**
 * @brief Memory the walk writes into and points @p out at, kept by the caller
 *        and reused from one request to the next. Zeroed to begin with;
 *        given back with ::ghsrv_forwarded_scratch_free.
 */
typedef struct GHSRV_ForwardedScratch {
  char * text;
  size_t text_cap;
  size_t * spans;           ///< Where each element of one line starts and ends.
  size_t spans_cap;
  GHSRV_ForwardedName * names; ///< The names of one element.
  size_t names_cap;
} GHSRV_ForwardedScratch;

/**
 * @brief Read the fields @p trust names.
 *
 * @param trust The listener's settings; its syntax says which fields are
 *        read, and its prefixes which hops are followed.
 * @param fields The request's fields, in order.
 * @param field_count How many.
 * @param peer The socket peer, a listed proxy: the walk's first hop.
 * @param allocator For @p scratch.
 * @param scratch See ::GHSRV_ForwardedScratch.
 * @param out Receives what was found; its pointers are into @p scratch.
 * @return ::GHSRV_OK; ::GHSRV_ERR_INVALID when a value the walk reached is
 *         malformed, which the request is refused for; ::GHSRV_ERR_OOM.
 */
GHSRV_Result ghsrv_forwarded_read(const GHSRV_ProxyTrust * trust,
    const GHSRV_Field * fields, size_t field_count,
    const GCU_Socket_Address * peer, const GHSRV_Allocator * allocator,
    GHSRV_ForwardedScratch * scratch, GHSRV_Forwarded * out);

/** @brief Free what @p scratch holds, and zero it. NULL does nothing. */
void ghsrv_forwarded_scratch_free(
    const GHSRV_Allocator * allocator, GHSRV_ForwardedScratch * scratch);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHSRV_SRC_FORWARDED_FORWARDED_INTERNAL_H
