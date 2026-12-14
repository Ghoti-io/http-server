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
 * The dispatch by ALPN (dispatch.h; RFC 7301, RFC 9113 sections 3.2 and 3.3).
 */

#include <ghoti.io/http-server/macros.h>

#include "dispatch.h"

#include <string.h>

static int is(const unsigned char * alpn, size_t len, const char * name) {
  return strlen(name) == len && memcmp(alpn, name, len) == 0;
}

GHSRV_Dispatch ghsrv_dispatch_choose(const unsigned char * alpn,
    size_t alpn_len, unsigned protocols, const GHSRV_ProtocolHook * hooks,
    size_t hook_count, size_t * out_hook) {
  const int h1 = (protocols & GHSRV_PROTOCOL_HTTP1) != 0;
  if (alpn == NULL || alpn_len == 0) {
    return h1 ? GHSRV_DISPATCH_H1 : GHSRV_DISPATCH_CLOSE;
  }
  if (is(alpn, alpn_len, "http/1.1") || is(alpn, alpn_len, "http/1.0")) {
    return h1 ? GHSRV_DISPATCH_H1 : GHSRV_DISPATCH_UNREACHABLE;
  }
  if (is(alpn, alpn_len, "h2")) {
    return (protocols & GHSRV_PROTOCOL_HTTP2) != 0 ? GHSRV_DISPATCH_H2
                                                   : GHSRV_DISPATCH_UNREACHABLE;
  }
  for (size_t i = 0; i < hook_count; i++) {
    if (is(alpn, alpn_len, hooks[i].alpn)) {
      if (out_hook != NULL) {
        *out_hook = i;
      }
      return GHSRV_DISPATCH_HOOK;
    }
  }
  return GHSRV_DISPATCH_UNREACHABLE;
}
