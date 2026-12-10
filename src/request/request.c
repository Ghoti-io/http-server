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
 * The request object's references.
 */

#include <ghoti.io/http-server/macros.h>

#include "request_internal.h"

#include <ghoti.io/cutil/allocator.h>

#include <stddef.h>
#include <stdint.h>

GHSRV_Result ghsrv_request_new(
    const GHSRV_Allocator * allocator, GHSRV_Request ** out_request) {
  if (out_request == NULL) {
    return GHSRV_ERR_INVALID;
  }
  if (allocator == NULL) {
    allocator = ghsrv_allocator_default();
  }
  GHSRV_Request * r = gcu_allocator_calloc(allocator, 1, sizeof *r);
  if (r == NULL) {
    return GHSRV_ERR_OOM;
  }
  r->allocator = allocator;
  // Before the request is shared, so the plain initialisation is enough.
  gcu_atomic_size_init(&r->refs, 1);
  *out_request = r;
  return GHSRV_OK;
}

GHSRV_Result ghsrv_request_retain(GHSRV_Request * request) {
  if (request == NULL) {
    return GHSRV_ERR_INVALID;
  }
  // A compare-and-swap rather than an add, so that a count at its maximum is
  // refused and left as it was instead of wrapping to zero, which would free
  // the request under every holder.
  size_t refs = gcu_atomic_size_load(&request->refs);
  for (;;) {
    if (refs == SIZE_MAX) {
      return GHSRV_ERR_LIMIT;
    }
    if (gcu_atomic_size_compare_exchange(&request->refs, &refs, refs + 1)) {
      return GHSRV_OK;
    }
  }
}

void ghsrv_request_release(GHSRV_Request * request) {
  if (request == NULL) {
    return;
  }
  // The holder of the last reference is the only one left to see the object,
  // so it frees it. Releasing a reference not held is the caller's misuse,
  // as request.h says, and is not detected.
  if (gcu_atomic_size_fetch_sub(&request->refs, 1) == 1) {
    gcu_allocator_free(request->allocator, request);
  }
}
