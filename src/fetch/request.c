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
 * The request a want's URL becomes (documentation/design.md, "The
 * request"): which method, which target and which fields, and no other.
 */

#include <ghoti.io/http-server/macros.h>

#include "fetch_internal.h"

#include <ghoti.io/certificate/ocsp.h>
#include <ghoti.io/cutil/allocator.h>

#include <string.h>

#define FETCH_USER_AGENT "ghoti.io-http-server"

// The standard base64 of the request is four octets for three, and each of
// +, / and = becomes three when it is percent-encoded.
static size_t get_url_cap(size_t url_len, size_t request_len) {
  return url_len + 1 + 12 * ((request_len + 2) / 3) + 8;
}

static void set_field(GHSRV_Field * f, const char * name, const char * value) {
  f->name = name;
  f->name_len = strlen(name);
  f->value = value;
  f->value_len = strlen(value);
}

// The request target of a URL's path and query, in storage of its own: "/"
// for none, and a leading "/" for a query with no path (RFC 9110 section
// 4.2.1 and RFC 9112 section 3.2.1).
static GHSRV_Result make_target(const GHSRV_Allocator * allocator,
    const GHSRV_FetchUrl * u, char ** storage, const char ** target,
    size_t * target_len) {
  const int slash = u->path_len == 0 || u->path[0] == '?';
  const size_t n = u->path_len + (slash ? 1u : 0u);
  char * t = gcu_allocator_malloc(allocator, n + 1);
  if (t == NULL) {
    return GHSRV_ERR_OOM;
  }
  size_t at = 0;
  if (slash) {
    t[at++] = '/';
  }
  if (u->path_len != 0) {
    memcpy(t + at, u->path, u->path_len);
  }
  t[n] = '\0';
  *storage = t;
  *target = t;
  *target_len = n;
  return GHSRV_OK;
}

// The `Host` value is the URL's authority as it was written, which is what
// RFC 9112 section 3.2 and RFC 9110 section 7.2 ask for: the port is there
// when the URL gave one, whatever it is, and not when it did not. The dialed
// name and this are the same bytes.
static void make_authority(const GHSRV_FetchUrl * u, GHSRV_FetchRequest * out) {
  memcpy(out->authority, u->authority, u->authority_len);
  out->authority[u->authority_len] = '\0';
  out->authority_len = u->authority_len;
}

GHSRV_Result ghsrv_fetch_request_build(const char * url, size_t url_len,
    GHSRV_FetchKind kind, const uint8_t * request, size_t request_len,
    const GHSRV_Allocator * allocator, GHSRV_FetchRequest * out,
    char ** storage) {
  if (out == NULL || storage == NULL) {
    return GHSRV_ERR_INVALID;
  }
  *storage = NULL;
  GHSRV_FetchUrl u;
  GHSRV_Result r = ghsrv_fetch_url_parse(url, url_len, &u);
  if (r != GHSRV_OK) {
    return r;
  }
  memset(out, 0, sizeof *out);
  const int ocsp = kind == GHSRV_FETCH_OCSP && request != NULL && request_len > 0;
  if (kind != GHSRV_FETCH_OCSP && kind != GHSRV_FETCH_CRL) {
    return GHSRV_ERR_INVALID;
  }
  if (ocsp) {
    // The GET form, which RFC 5019 section 5 prefers: the URL, a slash and
    // the request, in the certificate library's own encoding.
    const size_t cap = get_url_cap(url_len, request_len);
    char * get = gcu_allocator_malloc(allocator, cap);
    if (get == NULL) {
      return GHSRV_ERR_OOM;
    }
    size_t n = 0;
    GCERT_Result cr = gcert_ocsp_request_url(
        url, url_len, request, request_len, get, cap, &n);
    GHSRV_FetchUrl g;
    if (cr == GCERT_OK && n <= GHSRV_FETCH_GET_URL_MAX &&
        ghsrv_fetch_url_parse(get, n, &g) == GHSRV_OK) {
      r = make_target(allocator, &g, storage, &out->target, &out->target_len);
      if (r == GHSRV_OK) {
        make_authority(&g, out);
      }
      gcu_allocator_free(allocator, get);
      if (r != GHSRV_OK) {
        return r;
      }
      out->method = "GET";
      out->method_len = 3;
      set_field(&out->fields[out->field_count++], "User-Agent",
          FETCH_USER_AGENT);
      set_field(&out->fields[out->field_count++], "Connection", "close");
      return GHSRV_OK;
    }
    gcu_allocator_free(allocator, get);
    if (cr != GCERT_OK && cr != GCERT_ERR_LIMIT) {
      return GHSRV_ERR_INVALID;
    }
    // Too long for a GET: a POST of the request to the URL as written.
  }
  r = make_target(allocator, &u, storage, &out->target, &out->target_len);
  if (r != GHSRV_OK) {
    return r;
  }
  make_authority(&u, out);
  set_field(&out->fields[out->field_count++], "User-Agent", FETCH_USER_AGENT);
  if (ocsp) {
    out->method = "POST";
    out->method_len = 4;
    set_field(&out->fields[out->field_count++], "Content-Type",
        "application/ocsp-request");
    out->body = request;
    out->body_len = request_len;
  } else {
    out->method = "GET";
    out->method_len = 3;
    set_field(&out->fields[out->field_count++], "Accept",
        "application/pkix-crl");
  }
  set_field(&out->fields[out->field_count++], "Connection", "close");
  return GHSRV_OK;
}

void ghsrv_fetch_request_free(const GHSRV_Allocator * allocator, char * storage) {
  if (storage != NULL) {
    gcu_allocator_free(allocator, storage);
  }
}
