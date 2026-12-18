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
 * The TLS record (tls_info.h). Everything it points at is in one block with
 * it: the certificates and policy identifiers, the names and the protocol.
 */

#include <ghoti.io/http-server/macros.h>

#include "tls_info.h"

#include <ghoti.io/cutil/allocator.h>
#include <ghoti.io/cutil/atomic.h>

#include <stdint.h>
#include <string.h>

struct GHSRV_TlsRecord {
  GCU_Atomic_Size refs;
  const GHSRV_Allocator * allocator;
  GHSRV_TlsInfo info;
  /** The record this one replaced, held so that what a request read from it
   *  stays readable while the request holds this one. */
  GHSRV_TlsRecord * prior;
  // The bytes info points at follow.
};

// Adds @p n to *total; 0 when the sum does not fit.
static int grow(size_t * total, size_t n) {
  if (n > SIZE_MAX - *total) {
    return 0;
  }
  *total += n;
  return 1;
}

// Copies @p n bytes to *at and moves it past them; NULL for no bytes.
static const unsigned char * keep(
    unsigned char ** at, const unsigned char * data, size_t n) {
  if (data == NULL || n == 0) {
    return NULL;
  }
  const unsigned char * kept = *at;
  memcpy(*at, data, n);
  *at += n;
  return kept;
}

GHSRV_Result ghsrv_tls_record_create(const GNIO_Conn * conn,
    const GHSRV_Allocator * allocator, GHSRV_TlsRecord ** out_record) {
  const unsigned char * alpn = NULL;
  size_t alpn_len = 0;
  const unsigned char * name = NULL;
  size_t name_len = 0;
  size_t identity = 0;
  GTLS_ClientAuthStatus auth = GTLS_CLIENT_AUTH_NOT_REQUESTED;
  GTLS_PeerChain chain;
  memset(&chain, 0, sizeof chain);
  if (gnio_conn_tls_alpn(conn, &alpn, &alpn_len) != GTLS_OK ||
      gnio_conn_tls_server_name(conn, &name, &name_len) != GTLS_OK ||
      gnio_conn_tls_identity(conn, &identity) != GTLS_OK ||
      gnio_conn_tls_client_auth(conn, &auth, NULL) != GTLS_OK ||
      gnio_conn_tls_peer_chain(conn, &chain) != GTLS_OK) {
    return GHSRV_ERR_INVALID;
  }
  size_t total = sizeof(GHSRV_TlsRecord);
  int fits = grow(&total, alpn_len) && grow(&total, name_len);
  for (size_t i = 0; fits && i < chain.count; i++) {
    fits = grow(&total, chain.der_len[i]);
  }
  for (size_t i = 0; fits && i < chain.policies.count; i++) {
    fits = grow(&total, chain.policies.oid_len[i]);
  }
  GHSRV_TlsRecord * r =
      fits ? gcu_allocator_calloc(allocator, 1, total) : NULL;
  if (r == NULL) {
    return GHSRV_ERR_OOM;
  }
  r->allocator = allocator;
  GHSRV_TlsInfo * info = &r->info;
  if (gnio_conn_tls_revocation(conn, &info->revocation) != GTLS_OK) {
    gcu_allocator_free(allocator, r);
    return GHSRV_ERR_INVALID;
  }
  unsigned char * at = (unsigned char *)(r + 1);
  info->version = gnio_conn_tls_version(conn);
  info->suite = gnio_conn_tls_suite(conn);
  info->alpn = keep(&at, alpn, alpn_len);
  info->alpn_len = alpn_len;
  info->server_name = keep(&at, name, name_len);
  info->server_name_len = name_len;
  info->identity = identity;
  info->client_auth = auth;
  info->client_chain = chain;
  for (size_t i = 0; i < chain.count; i++) {
    info->client_chain.der[i] = keep(&at, chain.der[i], chain.der_len[i]);
  }
  for (size_t i = 0; i < chain.policies.count; i++) {
    info->client_chain.policies.oid[i] =
        keep(&at, chain.policies.oid[i], chain.policies.oid_len[i]);
  }
  info->client_chain.revocation =
      chain.revocation != NULL ? &info->revocation : NULL;
  gcu_atomic_size_init(&r->refs, 1);
  *out_record = r;
  return GHSRV_OK;
}

void ghsrv_tls_record_chain(
    GHSRV_TlsRecord * record, GHSRV_TlsRecord * prior) {
  if (record != NULL && record != prior) {
    record->prior = prior;
  } else {
    ghsrv_tls_record_release(prior);
  }
}

GHSRV_TlsRecord * ghsrv_tls_record_retain(GHSRV_TlsRecord * record) {
  if (record != NULL) {
    (void)gcu_atomic_size_fetch_add(&record->refs, 1);
  }
  return record;
}

void ghsrv_tls_record_release(GHSRV_TlsRecord * record) {
  if (record != NULL &&
      gcu_atomic_size_fetch_sub(&record->refs, 1) == 1) {
    GHSRV_TlsRecord * prior = record->prior;
    gcu_allocator_free(record->allocator, record);
    ghsrv_tls_record_release(prior);
  }
}

const GHSRV_TlsInfo * ghsrv_tls_record_info(const GHSRV_TlsRecord * record) {
  return record == NULL ? NULL : &record->info;
}
