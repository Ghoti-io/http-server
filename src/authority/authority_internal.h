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
 * Which scheme and authority a request is for, and whether this connection
 * may answer for them (RFC 9110 section 7.4). Pure: no sockets and no
 * connection, so that an HTTP/2 stream is judged by the same function as an
 * HTTP/1.1 request. documentation/design.md, "The request's authority",
 * gives the rules.
 */

#ifndef GHOTI_IO_GHSRV_SRC_AUTHORITY_AUTHORITY_INTERNAL_H
#define GHOTI_IO_GHSRV_SRC_AUTHORITY_AUTHORITY_INTERNAL_H

#include <ghoti.io/http-server/macros.h>

#include <ghoti.io/certificate/x509.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** @brief What the connection is, for judging a request on it. */
typedef struct GHSRV_Origin {
  int tls;                    ///< The transport is TLS.
  /** The connection is from a trusted gateway, which has already checked
   *  what it forwards. */
  int gateway;
  uint16_t local_port;        ///< The port the client connected to.
  const uint16_t * ports;     ///< The ports accepted instead; may be NULL.
  size_t port_count;          ///< How many; 0 means `local_port`.
  /** The certificate this connection presented; NULL in the clear. */
  const GCERT_X509 * cert;
} GHSRV_Origin;

/**
 * @brief Whether a request for `scheme` and `authority` may be answered on
 *        @p origin's connection.
 *
 * @param origin The connection.
 * @param https The request's effective scheme is https.
 * @param authority The effective authority, `uri-host [ ":" port ]`.
 * @param len Its length in bytes.
 * @return Non-zero when it may; 0 when the request is misdirected (421).
 */
int ghsrv_authority_served(const GHSRV_Origin * origin, int https,
    const char * authority, size_t len);

/**
 * @brief Whether an `Origin` field's value is the origin of a request
 *        (RFC 6454 sections 4 and 6.2; RFC 6455 section 10.2).
 *
 * The value is a serialized origin, `scheme "://" host [ ":" port ]`, and
 * nothing else: no path, no userinfo, no non-ASCII, no whitespace, and not
 * `null` (an opaque origin is the origin of nothing and is the same as no
 * other). A value that is not one is not the same origin; it is not an error,
 * because the answer to both is the application's policy.
 *
 * The comparison is the scheme, the host and the port, as RFC 6454 section 5
 * makes them: the scheme without regard to case; the host's ASCII letters
 * without regard to case, with one trailing dot taken off, an IPv6 literal
 * without its brackets (as ghttp_authority_parse() gives it); the port as a
 * number, the scheme's default (80, 443) where there is none. The request's
 * is its effective scheme and authority, the ones the proxy rules of
 * `forwarded` reconstruct, not the listener's.
 *
 * @param origin The `Origin` field's value, not NUL-terminated.
 * @param origin_len Its length in bytes.
 * @param https The request's effective scheme is https; otherwise http.
 * @param authority The request's effective authority.
 * @param authority_len Its length in bytes.
 * @return Non-zero when they are the same origin.
 */
int ghsrv_origin_same(const char * origin, size_t origin_len, int https,
    const char * authority, size_t authority_len);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHSRV_SRC_AUTHORITY_AUTHORITY_INTERNAL_H
