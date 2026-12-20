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
 * The table of policy.h, and the `Early-Data` field's rule.
 */

#include <ghoti.io/http-server/macros.h>

#include "policy.h"

#include <stddef.h>

/* RFC 8470 section 5.1: any number of instances, with any value, is one
 * instance saying 1. So the name alone is asked about; a `Connection` token is
 * a value, and trailers are not in a head. */
static int has_early_data_field(const GHSRV_RequestHead * head) {
  static const char name[] = "early-data";
  for (size_t i = 0; i < head->field_count; i++) {
    const GHSRV_Field * f = &head->fields[i];
    if (f->name_len != sizeof name - 1) {
      continue;
    }
    size_t at = 0;
    while (at < f->name_len) {
      const char c = f->name[at];
      if ((c >= 'A' && c <= 'Z' ? (char)(c - 'A' + 'a') : c) != name[at]) {
        break;
      }
      at++;
    }
    if (at == f->name_len) {
      return 1;
    }
  }
  return 0;
}

GHSRV_EarlyDecision ghsrv_early_policy(const GHSRV_RequestHead * head,
    int by_transport, int handshake_complete, GHSRV_EarlyClassifier classify,
    void * user) {
  GHSRV_EarlyDecision d = {GHSRV_EARLY_DISPATCH, GHSRV_EARLY_NONE};
  const int forwarded = has_early_data_field(head);
  if (!forwarded && !by_transport) {
    return d;
  }
  if (!forwarded && handshake_complete) {
    // It has waited already, so there is nothing to ask.
    d.mark = GHSRV_EARLY_DEFERRED;
    return d;
  }
  const GHSRV_EarlyClass cls =
      classify != NULL ? classify(user, head) : GHSRV_EARLY_DEFER;
  if (cls == GHSRV_EARLY_SAFE) {
    d.mark = forwarded ? GHSRV_EARLY_FORWARDED : GHSRV_EARLY_BEFORE_HANDSHAKE;
  } else if (forwarded || cls == GHSRV_EARLY_REFUSE) {
    // Waiting cannot make a request safe that an earlier hop took early (RFC
    // 8470 section 5.1).
    d.action = GHSRV_EARLY_TOO_EARLY;
  } else {
    d.action = GHSRV_EARLY_HOLD;
    d.mark = GHSRV_EARLY_DEFERRED;
  }
  return d;
}
