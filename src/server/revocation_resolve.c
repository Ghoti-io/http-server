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
 * The resolver of the revocation dialer. A fetch goes where a certificate's
 * URL says, so the address a name leads to is the attacker's to choose. This
 * resolver asks cutil's for both families, judges every address that comes
 * back with the address policy, and answers the dialer only when all of them
 * pass: a name with one address the policy refuses is refused whole, in both
 * families, so a name that answers a public address and a private one is not
 * connected to by whichever the dialer's race picks. The dialer connects to
 * the addresses it is given and never looks the name up again, so what was
 * judged is what is connected to.
 */

#include "revocation.h"

#include "../fetch/fetch_internal.h"

#include <ghoti.io/net/core.h>

#include <string.h>

enum { V6, V4 };

typedef struct Resolve {
  const GHSRV_Allocator * alloc;
  GCU_Resolver * resolver;
  const GHSRV_FetchAddrPolicy * policy;
  uint16_t port;
} Resolve;

typedef struct Lookup {
  Resolve * resolve;
  GNIO_Lookup * lookup;
  GCU_Resolver_Lookup family[2];
  int answered[2];
  GNIO_ResolveStatus status[2];
  int os_error[2];
  GCU_Socket_Address * addrs[2];
  size_t count[2];
  int refused;
  int delivering;
  int canceled;
  char name[GCU_RESOLVER_NAME_MAX + 1];
} Lookup;

static void free_lookup(Lookup * l) {
  const GHSRV_Allocator * a = l->resolve->alloc;
  gcu_allocator_free(a, l->addrs[V6]);
  gcu_allocator_free(a, l->addrs[V4]);
  gcu_allocator_free(a, l);
}

static GNIO_ResolveStatus status_of(GCU_Resolver_Result r) {
  switch (r) {
  case GCU_RESOLVER_OK:
    return GNIO_RESOLVE_OK;
  case GCU_RESOLVER_NOT_FOUND:
    return GNIO_RESOLVE_NOT_FOUND;
  case GCU_RESOLVER_TRY_AGAIN:
    return GNIO_RESOLVE_TRY_AGAIN;
  case GCU_RESOLVER_ERR_OOM:
    return GNIO_RESOLVE_OOM;
  default:
    return GNIO_RESOLVE_FAILED;
  }
}

static int address_ok(const Resolve * r, const GCU_Socket_Address * a) {
  const int family = a->family == GCU_SOCKET_IPV6 ? 6
      : a->family == GCU_SOCKET_IPV4 ? 4
                                      : 0;
  return family != 0 && ghsrv_fetch_addr_allowed(r->policy, family, a->bytes);
}

// Both families have answered: tell the dialer, whole or not at all.
static void deliver(Lookup * l) {
  GNIO_Lookup * lookup = l->lookup;
  l->delivering = 1;
  for (int f = V6; f <= V4; f++) {
    GNIO_ResolveAnswer out;
    memset(&out, 0, sizeof out);
    out.family = f == V6 ? GCU_SOCKET_IPV6 : GCU_SOCKET_IPV4;
    out.os_error = l->os_error[f];
    out.final = f == V4;
    if (l->refused) {
      out.status = GNIO_RESOLVE_FAILED;
    } else {
      out.status = l->status[f];
      out.addresses = l->addrs[f];
      out.count = l->count[f];
    }
    gnio_lookup_deliver(lookup, &out);
    if (l->canceled) {
      // The dialer withdrew the lookup from inside the delivery; its
      // record is ours to free now.
      free_lookup(l);
      return;
    }
  }
  free_lookup(l);
}

static void answered(GCU_Resolver_Lookup * record,
    const GCU_Resolver_Answer * answer, void * ud) {
  Lookup * l = ud;
  const int f = record == &l->family[V6] ? V6 : V4;
  l->answered[f] = 1;
  l->status[f] = status_of(answer->status);
  l->os_error[f] = answer->error ? answer->error : answer->os_error;
  if (answer->status == GCU_RESOLVER_OK && answer->count > 0) {
    GCU_Socket_Address * copy = gcu_allocator_calloc(
        l->resolve->alloc, answer->count, sizeof *copy);
    if (copy == NULL) {
      l->status[f] = GNIO_RESOLVE_OOM;
    } else {
      for (size_t i = 0; i < answer->count; i++) {
        copy[i] = answer->addresses[i];
        if (!address_ok(l->resolve, &copy[i])) {
          l->refused = 1;
        }
        if (l->resolve->port != 0) {
          copy[i].port = l->resolve->port;
        }
      }
      l->addrs[f] = copy;
      l->count[f] = answer->count;
    }
  }
  if (l->answered[V6] && l->answered[V4]) {
    deliver(l);
  }
}

static GNIO_Result result_of(GCU_Resolver_Result r) {
  switch (r) {
  case GCU_RESOLVER_ERR_OOM:
    return GNIO_ERR_OOM;
  case GCU_RESOLVER_ERR_LIMIT:
    return GNIO_ERR_LIMIT;
  case GCU_RESOLVER_ERR_UNSUPPORTED:
    return GNIO_ERR_UNSUPPORTED;
  case GCU_RESOLVER_ERR_OS:
    return GNIO_ERR_IO;
  default:
    return GNIO_ERR_INVALID;
  }
}

static GNIO_Result start(void * ctx, GNIO_Lookup * lookup, GCU_Loop * loop,
    const char * name, size_t name_len, uint16_t port) {
  Resolve * s = ctx;
  if (name_len > GCU_RESOLVER_NAME_MAX || loop == NULL) {
    return GNIO_ERR_INVALID;
  }
  Lookup * l = gcu_allocator_calloc(s->alloc, 1, sizeof *l);
  if (l == NULL) {
    return GNIO_ERR_OOM;
  }
  l->resolve = s;
  l->lookup = lookup;
  memcpy(l->name, name, name_len);
  const GCU_Socket_Family families[2] = {GCU_SOCKET_IPV6, GCU_SOCKET_IPV4};
  for (int f = V6; f <= V4; f++) {
    gcu_resolver_lookup_init(&l->family[f], answered, l);
    GCU_Resolver_Result r = gcu_resolver_lookup_start(s->resolver, loop,
        &l->family[f], l->name, port, families[f], GCU_SOCKET_STREAM);
    if (r != GCU_RESOLVER_OK) {
      if (f == V4) {
        (void)gcu_resolver_lookup_cancel(&l->family[V6]);
      }
      free_lookup(l);
      return result_of(r);
    }
  }
  gnio_lookup_set_data(lookup, l);
  return GNIO_OK;
}

static void cancel(void * ctx, GNIO_Lookup * lookup) {
  (void)ctx;
  Lookup * l = gnio_lookup_data(lookup);
  if (l->delivering) {
    l->canceled = 1;
    return;
  }
  for (int f = V6; f <= V4; f++) {
    if (!l->answered[f]) {
      (void)gcu_resolver_lookup_cancel(&l->family[f]);
    }
  }
  free_lookup(l);
}

static void destroy(void * ctx) {
  Resolve * s = ctx;
  gcu_resolver_destroy(s->resolver);
  gcu_allocator_free(s->alloc, s);
}

GHSRV_Result ghsrv_revocation_resolver(const GHSRV_Allocator * allocator,
    const GCU_Resolver_Config * config, const GHSRV_FetchAddrPolicy * policy,
    uint16_t port, GNIO_Resolver * out) {
  if (allocator == NULL || policy == NULL || out == NULL) {
    return GHSRV_ERR_INVALID;
  }
  Resolve * s = gcu_allocator_calloc(allocator, 1, sizeof *s);
  if (s == NULL) {
    return GHSRV_ERR_OOM;
  }
  s->alloc = allocator;
  s->policy = policy;
  s->port = port;
  GCU_Resolver_Config defaults;
  if (config == NULL) {
    gcu_resolver_config_default(&defaults);
    GNIO_Limits limits;
    gnio_limits_default(&limits);
    defaults.max_queued = (size_t)limits.max_dial_lookups * 2;
    config = &defaults;
  }
  GCU_Resolver_Result r = gcu_resolver_create(&s->resolver, config);
  if (r != GCU_RESOLVER_OK) {
    gcu_allocator_free(allocator, s);
    return r == GCU_RESOLVER_ERR_OOM ? GHSRV_ERR_OOM : GHSRV_ERR_INTERNAL;
  }
  out->ctx = s;
  out->start = start;
  out->cancel = cancel;
  out->destroy = destroy;
  return GHSRV_OK;
}
