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
 * The check of a request's authority (authority_internal.h).
 */

#include <ghoti.io/http-server/macros.h>

#include "authority_internal.h"

#include <ghoti.io/certificate/names.h>
#include <ghoti.io/http/request.h>

#include <string.h>

/** The longest name a certificate can be matched against, and its dot. */
#define HOST_MAX 254

/** The default port of https (RFC 9110 section 4.2.2). */
#define HTTPS_PORT 443

static int port_accepted(const GHSRV_Origin * o, uint16_t port) {
  if (o->port_count == 0) {
    return port == o->local_port;
  }
  for (size_t i = 0; i < o->port_count; i++) {
    if (o->ports[i] == port) {
      return 1;
    }
  }
  return 0;
}

int ghsrv_authority_served(const GHSRV_Origin * origin, int https,
    const char * authority, size_t len) {
  if (origin->gateway) {
    return 1;
  }
  // "https" only over TLS, and only over TLS (RFC 9110 section 7.4).
  if (!https != !origin->tls) {
    return 0;
  }
  if (!origin->tls) {
    return 1;
  }
  GHTTP_Authority a;
  if (ghttp_authority_parse(authority, len, &a) != GHTTP_OK ||
      a.host_kind == GHTTP_HOST_IPVFUTURE) {
    return 0;
  }
  if (!port_accepted(origin, a.has_port ? a.port : HTTPS_PORT)) {
    return 0;
  }
  // One trailing dot is the same name (the brackets of an IPv6 literal are
  // already off); a second one is not. Case is the matcher's to fold.
  size_t n = a.host_len;
  if (n > 0 && a.host[n - 1] == '.') {
    n--;
  }
  if (n == 0 || n > HOST_MAX || a.host[n - 1] == '.') {
    return 0;
  }
  return origin->cert != NULL &&
      gcert_x509_verify_host(origin->cert, a.host, n, NULL) == GCERT_OK;
}
