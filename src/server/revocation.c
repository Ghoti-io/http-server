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
 * The server's settings, policy and counts, as certificate-fetch has them.
 */

#include <ghoti.io/http-server/macros.h>

#include "revocation.h"

#include <ghoti.io/net/address.h>

// The classes of address are net's, under this library's names: one mask means
// the same in both.
#define SAME_CLASS(name)                                                       \
  _Static_assert((unsigned)GHSRV_ADDR_##name == (unsigned)GNIO_ADDRESS_##name, \
      "a class of address that is not net's")
SAME_CLASS(UNSPECIFIED);
SAME_CLASS(LOOPBACK);
SAME_CLASS(LINK_LOCAL);
SAME_CLASS(PRIVATE);
SAME_CLASS(METADATA);
SAME_CLASS(MULTICAST);
SAME_CLASS(RESERVED);
SAME_CLASS(ALL);

static GCFETCH_Settings settings_of(
    const GHSRV_Limits * limits, const GHSRV_Timeouts * timeouts) {
  GCFETCH_Settings s;
  gcfetch_settings_default(&s);
  s.max_bytes_in_flight = limits->revocation_max_bytes_in_flight;
  s.max_crl_bytes = limits->revocation_max_crl_bytes;
  s.max_fetches_per_loop = limits->revocation_max_fetches_per_loop;
  s.max_response_head_bytes = limits->revocation_max_response_head_bytes;
  s.fetch_ms = timeouts->revocation_fetch_ms;
  s.url_ms = timeouts->revocation_url_ms;
  return s;
}

// The settings were validated by this library's rules, which hold every one of
// certificate-fetch's: a refusal is a rule that this library has not.
static GHSRV_Result from_fetch(GCFETCH_Result r) {
  switch (r) {
  case GCFETCH_OK:
    return GHSRV_OK;
  case GCFETCH_ERR_OOM:
    return GHSRV_ERR_OOM;
  default:
    return GHSRV_ERR_INTERNAL;
  }
}

GHSRV_Result ghsrv_revocation_create(const GHSRV_Allocator * allocator,
    GNIO_Budget * budget, const GHSRV_Limits * limits,
    const GHSRV_Timeouts * timeouts, const GHSRV_RevocationFetch * policy,
    const GNIO_Resolver * resolver, GCFETCH_Fetcher ** out) {
  GCFETCH_Config config;
  gcfetch_config_default(&config);
  config.allocator = allocator;
  config.budget = budget;
  config.settings = settings_of(limits, timeouts);
  config.address_rule.allow = policy->address_policy.allow;
  config.allow = policy->allow;
  config.allow_user = policy->allow_user;
  config.resolver = resolver;
  config.user_agent = "ghoti.io-http-server";
  return from_fetch(gcfetch_create(&config, out));
}

GHSRV_Result ghsrv_revocation_configure(GCFETCH_Fetcher * fetcher,
    const GHSRV_Limits * limits, const GHSRV_Timeouts * timeouts) {
  const GCFETCH_Settings s = settings_of(limits, timeouts);
  return from_fetch(gcfetch_configure(fetcher, &s));
}

void ghsrv_revocation_counts(
    const GCFETCH_Fetcher * fetcher, GHSRV_ServerCounts * out) {
  GCFETCH_Counts c;
  gcfetch_counts(fetcher, &c);
  out->revocation_asked = c.asked;
  out->revocation_ended[GHSRV_REVOCATION_ANSWERED] = c.answered;
  out->revocation_ended[GHSRV_REVOCATION_UNAVAILABLE] = c.unavailable;
  out->revocation_ended[GHSRV_REVOCATION_ABANDONED] = c.abandoned;
  out->revocation_dials = c.dials;
  out->revocation_shared = c.shared;
  out->timeouts[GHSRV_TIMEOUT_REVOCATION_FETCH] = c.fetch_timeouts;
  out->timeouts[GHSRV_TIMEOUT_REVOCATION_URL] = c.url_timeouts;
}
