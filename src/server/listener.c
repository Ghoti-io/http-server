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
 * A listener's configuration: what is refused, what is copied, and its TLS
 * endpoint (listener.h). documentation/design.md, "Listeners", gives each
 * refusal and the reason for it.
 */

#include <ghoti.io/http-server/macros.h>

#include "listener.h"

#include <ghoti.io/certificate/key.h>
#include <ghoti.io/certificate/x509.h>
#include <ghoti.io/cutil/allocator.h>
#include <ghoti.io/tls/context.h>
#include <ghoti.io/tls/core.h>

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

/** TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, which RFC 9113 section 9.2.2 makes
 *  a TLS 1.2 deployment of HTTP/2 support, with P-256. */
#define H2_TLS12_SUITE 0xC02Fu

/** The longest ALPN protocol name (RFC 7301 section 3.1). */
#define ALPN_NAME_MAX 255

struct GHSRV_TlsBlock {
  GTLS_ContextConfig config;
  GNIO_TlsSettings settings;
  const char * tls13_only[1];
  const char * alpn[]; ///< The list `settings` points at.
};

// ---- What is refused -----------------------------------------------------------

static int h2_needs_narrowing(const GTLS_ContextConfig * config) {
  if ((config->versions & GTLS_VERSION_TLS12) == 0) {
    return 0;
  }
  // The suite RFC 9113 requires signs with RSA: with no RSA key, a TLS 1.2
  // connection cannot negotiate it whatever the lists say.
  if (config->identity_count == 0) {
    return gcert_key_kind(config->key) != GCERT_X509_RSA;
  }
  if (config->identities == NULL) {
    return 0; // Refused for itself.
  }
  for (size_t i = 0; i < config->identity_count; i++) {
    if (gcert_key_kind(config->identities[i].key) == GCERT_X509_RSA) {
      return 0;
    }
  }
  return 1;
}

static int has_h2_suite(const GTLS_ContextConfig * c) {
  if (c->tls12_suites == NULL) {
    return 1; // The default list holds it.
  }
  for (size_t i = 0; i < c->tls12_suite_count; i++) {
    if ((unsigned)c->tls12_suites[i] == H2_TLS12_SUITE) {
      return 1;
    }
  }
  return 0;
}

static int has_h2_group(const GTLS_ContextConfig * c) {
  if (c->groups == NULL) {
    return 1; // The default list holds it.
  }
  for (size_t i = 0; i < c->group_count; i++) {
    if (c->groups[i] == GTLS_GROUP_SECP256R1) {
      return 1;
    }
  }
  return 0;
}

// What a context can carry of HTTP/2 (RFC 9113 section 9.2). Over TLS 1.3 all
// of it. Over TLS 1.2 only where the suite and the group it requires are in
// the lists and a key can sign it; where TLS 1.2 is allowed and cannot, h2 is
// offered to TLS 1.3 connections alone, and where TLS 1.3 is not allowed
// either, it is not served.
typedef enum {
  H2_EVERYWHERE,
  H2_TLS13_ONLY,
  H2_NOT_SERVED
} H2Over;

static H2Over h2_over_tls(const GTLS_ContextConfig * c) {
  if ((c->versions & GTLS_VERSION_TLS12) == 0 ||
      (has_h2_suite(c) && has_h2_group(c) && !h2_needs_narrowing(c))) {
    return H2_EVERYWHERE;
  }
  return (c->versions & GTLS_VERSION_TLS13) != 0 ? H2_TLS13_ONLY
                                                 : H2_NOT_SERVED;
}

static const char * h2_why_not(const GTLS_ContextConfig * c) {
  if (!has_h2_suite(c)) {
    return "HTTP/2 over TLS 1.2 needs ECDHE-RSA-AES128-GCM-SHA256";
  }
  if (!has_h2_group(c)) {
    return "HTTP/2 over TLS 1.2 needs the group secp256r1";
  }
  return "HTTP/2 over TLS 1.2 needs an RSA key, and nothing else is served";
}

// The settings' own problems, before `net` and `tls` are asked.
static GHSRV_Result check_tls(const GNIO_TlsSettings * s, unsigned protocols,
    size_t hook_count, const char ** why) {
  const GTLS_ContextConfig * c = s->config;
  if (s->alpn != NULL || s->alpn_count != 0 ||
      (c != NULL &&
          (c->alpn != NULL || c->alpn_count != 0 ||
              c->alpn_tls13_only != NULL || c->alpn_tls13_only_count != 0))) {
    *why = "the ALPN list is the server's to build";
    return GHSRV_ERR_INVALID;
  }
  if (s->fetcher != NULL) {
    *why = "the revocation fetcher is the server's to supply";
    return GHSRV_ERR_INVALID;
  }
  if (c == NULL) {
    return GHSRV_OK; // `net` refuses it, with its own sentence.
  }
  if (c->max_early_data != 0 || c->anti_replay != NULL) {
    *why = "early data is set with `early_data`";
    return GHSRV_ERR_INVALID;
  }
  // HTTP/2 that cannot be served is refused only where it is all that is
  // served; beside HTTP/1.1, or a hook, it is left out of what is offered.
  if (protocols == GHSRV_PROTOCOL_HTTP2 && hook_count == 0 &&
      h2_over_tls(c) == H2_NOT_SERVED) {
    *why = h2_why_not(c);
    return GHSRV_ERR_INVALID;
  }
  return GHSRV_OK;
}

static void check_start(void * ctx, GNIO_Conn * conn, GTLS_Conn * tls) {
  (void)ctx;
  (void)conn;
  (void)tls;
}
static const GNIO_TlsFetcher check_fetcher = {NULL, check_start, check_start};

// Why no ticket of these settings could carry early data; NULL when one
// could. @p keys is non-zero where the ticket keys must be named: a reload may
// leave them to the endpoint, which keeps the ones it has.
static const char * early_problem(
    const GNIO_TlsSettings * s, uint32_t max_bytes, int keys) {
  if (s == NULL) {
    return "early data needs TLS";
  }
  const GTLS_ContextConfig * c = s->config;
  if (keys && (c == NULL || c->ticket_key_count == 0)) {
    return "early data needs ticket keys";
  }
  if (c == NULL) {
    return NULL;
  }
  if (c->ticket_count == 0) {
    return "early data needs session tickets, and ticket_count is 0";
  }
  if (c->versions != 0 && (c->versions & GTLS_VERSION_TLS13) == 0) {
    return "early data is TLS 1.3 only";
  }
  GTLS_Limits defaults;
  gtls_limits_default(&defaults);
  const uint32_t most = c->limits != NULL && c->limits->max_early_data_bytes != 0
      ? c->limits->max_early_data_bytes
      : defaults.max_early_data_bytes;
  if (max_bytes == 0 || max_bytes > most) {
    return "early_data.max_bytes is from 1 to the TLS limit on early data";
  }
  return NULL;
}

// The settings as `net` is given them: the caller's, with the ALPN list of
// the protocols and hooks, in the server's order of preference.
static GHSRV_TlsBlock * block_create(const GNIO_TlsSettings * s,
    unsigned protocols, const GHSRV_ProtocolHook * hooks, size_t hook_count,
    const GNIO_TlsFetcher * fetcher, const GHSRV_EarlyGate * early,
    uint32_t max_early, const GHSRV_Allocator * a) {
  if (hook_count > (SIZE_MAX - sizeof(GHSRV_TlsBlock)) / sizeof(char *) - 3) {
    return NULL;
  }
  GHSRV_TlsBlock * b = gcu_allocator_calloc(
      a, 1, sizeof *b + (hook_count + 3) * sizeof b->alpn[0]);
  if (b == NULL) {
    return NULL;
  }
  b->settings = *s;
  size_t n = 0;
  const H2Over over = s->config != NULL ? h2_over_tls(s->config) : H2_EVERYWHERE;
  if ((protocols & GHSRV_PROTOCOL_HTTP2) != 0 && over != H2_NOT_SERVED) {
    b->alpn[n++] = "h2";
  }
  if ((protocols & GHSRV_PROTOCOL_HTTP1) != 0) {
    b->alpn[n++] = "http/1.1";
    b->alpn[n++] = "http/1.0";
  }
  for (size_t i = 0; i < hook_count; i++) {
    b->alpn[n++] = hooks[i].alpn;
  }
  b->settings.alpn = b->alpn;
  b->settings.alpn_count = n;
  // The fetcher is the server's: given to the settings that ask for evidence
  // to be fetched, and to no others.
  b->settings.fetcher = s->config != NULL &&
          s->config->revocation_fetch != GTLS_REVOCATION_FETCH_OFF
      ? fetcher
      : NULL;
  if (s->config != NULL) {
    b->config = *s->config;
    if ((protocols & GHSRV_PROTOCOL_HTTP2) != 0 && over == H2_TLS13_ONLY) {
      b->tls13_only[0] = "h2";
      b->config.alpn_tls13_only = b->tls13_only;
      b->config.alpn_tls13_only_count = 1;
    }
    if (max_early != 0) {
      b->config.max_early_data = max_early;
      b->config.anti_replay = ghsrv_early_gate;
      // Only read: the gate is not written through this.
      b->config.anti_replay_user = (void *)early;
    }
    b->settings.config = &b->config;
  }
  return b;
}

static GHSRV_Result check_hooks(
    const GHSRV_ListenerConfig * c, const char ** why) {
  static const char * const taken[] = {"h2", "h2c", "http/1.1", "http/1.0"};
  if (c->hook_count == 0) {
    return GHSRV_OK;
  }
  if (c->hooks == NULL) {
    *why = "hooks are counted and not given";
    return GHSRV_ERR_INVALID;
  }
  if (c->tls == NULL) {
    *why = "a protocol hook is chosen by ALPN, and needs TLS";
    return GHSRV_ERR_INVALID;
  }
  for (size_t i = 0; i < c->hook_count; i++) {
    const char * name = c->hooks[i].alpn;
    if (c->hooks[i].accept == NULL) {
      *why = "a protocol hook has no accept callback";
      return GHSRV_ERR_INVALID;
    }
    if (name == NULL || name[0] == '\0' || strlen(name) > ALPN_NAME_MAX) {
      *why = "a protocol hook's name is 1 to 255 bytes";
      return GHSRV_ERR_INVALID;
    }
    for (size_t j = 0; j < sizeof taken / sizeof taken[0]; j++) {
      if (strcmp(name, taken[j]) == 0) {
        *why = "a protocol hook takes a name that is HTTP's";
        return GHSRV_ERR_INVALID;
      }
    }
    for (size_t j = 0; j < i; j++) {
      if (strcmp(name, c->hooks[j].alpn) == 0) {
        *why = "two protocol hooks have one name";
        return GHSRV_ERR_INVALID;
      }
    }
  }
  return GHSRV_OK;
}

static int prefix_valid(const GNIO_AddressPrefix * p) {
  if (p->address.family == GCU_SOCKET_IPV4) {
    return p->bits <= 32;
  }
  return p->address.family == GCU_SOCKET_IPV6 && p->bits <= 128;
}

static const char * trust_problem(const GHSRV_ProxyTrust * t) {
  const unsigned known = GHSRV_X_FORWARDED_FOR | GHSRV_X_FORWARDED_PROTO |
      GHSRV_X_FORWARDED_HOST;
  if (t->proxy_count > 0 && t->proxies == NULL) {
    return "proxies are counted and not given";
  }
  if ((unsigned)t->syntax > GHSRV_FORWARDED_X_FORWARDED ||
      (t->x_fields & ~known) != 0) {
    return "unknown forwarding syntax or fields";
  }
  if (t->syntax == GHSRV_FORWARDED_X_FORWARDED && t->x_fields == 0) {
    return "no X-Forwarded field is named";
  }
  if (t->syntax != GHSRV_FORWARDED_X_FORWARDED && t->x_fields != 0) {
    return "X-Forwarded fields are named for another syntax";
  }
  const int used = t->syntax != GHSRV_FORWARDED_NONE || t->gateway;
  if (t->proxy_count == 0 && used) {
    return "forwarding is configured and no proxy is listed";
  }
  if (t->proxy_count > 0 && !used) {
    return "proxies are listed and believed about nothing";
  }
  for (size_t i = 0; i < t->proxy_count; i++) {
    if (!prefix_valid(&t->proxies[i])) {
      return "a proxy prefix is not an IPv4 or IPv6 prefix";
    }
  }
  return NULL;
}

static const char * config_problem(const GHSRV_ListenerConfig * c) {
  const unsigned known = GHSRV_PROTOCOL_HTTP1 | GHSRV_PROTOCOL_HTTP2;
  if (c->protocols == 0 || (c->protocols & ~known) != 0) {
    return "the protocols are none, or unknown";
  }
  if (c->net.on_accept != NULL || c->net.on_closed != NULL ||
      c->net.ctx != NULL) {
    return "net.on_accept, net.on_closed and net.ctx are the server's";
  }
  if (c->net.tls != NULL) {
    return "net.tls is the server's: give the TLS settings";
  }
  if (c->net.forwarding_proxies != NULL || c->net.forwarding_proxy_count != 0) {
    return "net.forwarding_proxies is the server's: give trust.proxies";
  }
  if (c->tls == NULL &&
      (c->status_store != NULL || c->revocation_store != NULL)) {
    return "a status or revocation store needs TLS";
  }
  const char * p = trust_problem(&c->trust);
  if (p != NULL) {
    return p;
  }
  if (c->authority_port_count > 0) {
    if (c->authority_ports == NULL) {
      return "authority ports are counted and not given";
    }
    if (c->tls == NULL) {
      return "authority ports are checked over TLS only";
    }
    for (size_t i = 0; i < c->authority_port_count; i++) {
      if (c->authority_ports[i] == 0) {
        return "0 is not a port";
      }
    }
  }
  if (c->hsts.enabled && c->tls == NULL && !c->trust.gateway) {
    return "HSTS in the clear needs a trusted gateway that serves https";
  }
  return NULL;
}

GHSRV_Result ghsrv_listener_check(const GHSRV_ListenerConfig * config,
    const char ** out_why) {
  GHSRV_Result r = ghsrv_listener_check_config(config, out_why);
  if (r == GHSRV_OK && config->early_data.enabled) {
    *out_why = "early data is not built yet";
    return GHSRV_ERR_UNSUPPORTED;
  }
  return r;
}

GHSRV_Result ghsrv_listener_check_config(const GHSRV_ListenerConfig * config,
    const char ** out_why) {
  *out_why = NULL;
  if (config == NULL) {
    *out_why = "no configuration";
    return GHSRV_ERR_INVALID;
  }
  *out_why = config_problem(config);
  if (*out_why != NULL) {
    return GHSRV_ERR_INVALID;
  }
  GHSRV_Result r = check_hooks(config, out_why);
  if (r == GHSRV_OK && config->early_data.enabled) {
    *out_why = early_problem(config->tls, config->early_data.max_bytes, 1);
    if (*out_why != NULL) {
      return GHSRV_ERR_INVALID;
    }
  }
  if (r != GHSRV_OK || config->tls == NULL) {
    return r;
  }
  r = check_tls(config->tls, config->protocols, config->hook_count, out_why);
  if (r != GHSRV_OK) {
    return r;
  }
  const GHSRV_Allocator * a = ghsrv_allocator_default();
  // Only to be asked about: the settings are judged as they will be given,
  // with the server's fetcher in them.
  const GHSRV_EarlyGate none = {0};
  GHSRV_TlsBlock * b = block_create(config->tls, config->protocols,
      config->hooks, config->hook_count, &check_fetcher, &none,
      config->early_data.enabled ? config->early_data.max_bytes : 0, a);
  if (b == NULL) {
    *out_why = "out of memory while checking the TLS settings";
    return GHSRV_ERR_OOM;
  }
  *out_why = gnio_tls_settings_problem(&b->settings, GTLS_ROLE_SERVER);
  gcu_allocator_free(a, b);
  return *out_why != NULL ? GHSRV_ERR_INVALID : GHSRV_OK;
}

// ---- The record ------------------------------------------------------------------

// A copy of @p n elements of @p size bytes; NULL for none. Sets *failed.
static void * copy(const GHSRV_Allocator * a, const void * from, size_t n,
    size_t size, int * failed) {
  if (n == 0) {
    return NULL;
  }
  void * to = n <= SIZE_MAX / size ? gcu_allocator_malloc(a, n * size) : NULL;
  if (to == NULL) {
    *failed = 1;
    return NULL;
  }
  memcpy(to, from, n * size);
  return to;
}

static int copy_hooks(GHSRV_ListenerRecord * r, const GHSRV_ListenerConfig * c) {
  int failed = 0;
  r->hooks = copy(r->allocator, c->hooks, c->hook_count, sizeof *r->hooks,
      &failed);
  if (failed) {
    return 0;
  }
  for (size_t i = 0; i < c->hook_count; i++) {
    char * name = copy(r->allocator, c->hooks[i].alpn,
        strlen(c->hooks[i].alpn) + 1, 1, &failed);
    if (failed) {
      return 0;
    }
    r->hooks[i].alpn = name;
    r->hook_count = i + 1;
  }
  return 1;
}

// The store keeps what it takes for the largest window of any settings that
// have served: before they serve, so that nothing is taken under a window it
// does not yet know of.
static void keep_window(
    const GHSRV_ListenerRecord * r, const GNIO_TlsSettings * s) {
  if (r->early.store != NULL) {
    ghsrv_early_store_window(r->early.store,
        s->config != NULL ? s->config->ticket_age_window : 0);
  }
}

static GHSRV_Result from_net(GNIO_Result r) {
  switch (r) {
  case GNIO_OK:
    return GHSRV_OK;
  case GNIO_ERR_OOM:
    return GHSRV_ERR_OOM;
  case GNIO_ERR_LIMIT:
    return GHSRV_ERR_LIMIT;
  case GNIO_ERR_INTERNAL:
    return GHSRV_ERR_INTERNAL;
  default:
    return GHSRV_ERR_INVALID;
  }
}

GHSRV_Result ghsrv_listener_create(const GHSRV_ListenerConfig * config,
    const GHSRV_Allocator * allocator, const GNIO_Allocator * budget,
    const GNIO_TlsFetcher * fetcher, const GHSRV_EarlyGate * early,
    GHSRV_ListenerRecord ** out_record) {
  GHSRV_ListenerRecord * r =
      gcu_allocator_calloc(allocator, 1, sizeof *r);
  if (r == NULL) {
    return GHSRV_ERR_OOM;
  }
  r->allocator = allocator;
  r->protocols = config->protocols;
  r->tls = config->tls != NULL;
  if (GCU_MUTEX_CREATE(r->lock) != 0) {
    gcu_allocator_free(allocator, r);
    return GHSRV_ERR_OOM;
  }
  int failed = !copy_hooks(r, config);
  r->trust = config->trust;
  r->trust.proxies = copy(allocator, config->trust.proxies,
      config->trust.proxy_count, sizeof *r->trust.proxies, &failed);
  r->ports = copy(allocator, config->authority_ports,
      config->authority_port_count, sizeof *r->ports, &failed);
  r->port_count = r->ports != NULL ? config->authority_port_count : 0;
  if (config->hsts.enabled) {
    (void)snprintf(r->hsts, sizeof r->hsts, "max-age=%" PRIu64 "%s",
        config->hsts.max_age_s,
        config->hsts.include_subdomains ? "; includeSubDomains" : "");
  }
  GHSRV_Result result = failed ? GHSRV_ERR_OOM : GHSRV_OK;
  if (result == GHSRV_OK && config->early_data.enabled) {
    if (early == NULL || config->tls == NULL) {
      result = GHSRV_ERR_INVALID;
    } else {
      r->early = *early;
      r->early_max_bytes = config->early_data.max_bytes;
      keep_window(r, config->tls);
    }
  }
  if (result == GHSRV_OK && config->tls != NULL) {
    r->block = block_create(config->tls, r->protocols, r->hooks,
        r->hook_count, fetcher, &r->early, r->early_max_bytes, allocator);
    if (r->block == NULL) {
      result = GHSRV_ERR_OOM;
    } else {
      GNIO_TlsEndpointConfig ec;
      memset(&ec, 0, sizeof ec);
      ec.role = GTLS_ROLE_SERVER;
      ec.settings = &r->block->settings;
      ec.status_store = config->status_store;
      ec.revocation_store = config->revocation_store;
      ec.allocator = budget;
      result = from_net(gnio_tls_endpoint_create(&ec, &r->endpoint));
    }
  }
  if (result != GHSRV_OK) {
    ghsrv_listener_free(r);
    return result;
  }
  *out_record = r;
  return GHSRV_OK;
}

GHSRV_Result ghsrv_listener_reload(GHSRV_ListenerRecord * record,
    const GNIO_TlsSettings * settings, const GNIO_TlsFetcher * fetcher) {
  const char * why = NULL;
  GHSRV_Result result =
      check_tls(settings, record->protocols, record->hook_count, &why);
  if (result != GHSRV_OK) {
    return result;
  }
  if (record->early_max_bytes != 0) {
    why = early_problem(settings, record->early_max_bytes, 0);
    if (why != NULL) {
      return GHSRV_ERR_INVALID;
    }
    keep_window(record, settings);
  }
  GHSRV_TlsBlock * b = block_create(settings, record->protocols,
      record->hooks, record->hook_count, fetcher, &record->early,
      record->early_max_bytes, record->allocator);
  if (b == NULL) {
    return GHSRV_ERR_OOM;
  }
  (void)GCU_MUTEX_LOCK(record->lock);
  result = from_net(gnio_tls_endpoint_swap(record->endpoint, &b->settings));
  // The endpoint reads the current block again at a rotation, so the one
  // swapped out is the one no longer needed.
  if (result == GHSRV_OK) {
    GHSRV_TlsBlock * old = record->block;
    record->block = b;
    b = old;
  }
  (void)GCU_MUTEX_UNLOCK(record->lock);
  gcu_allocator_free(record->allocator, b);
  return result;
}

GHSRV_Result ghsrv_listener_rotate(GHSRV_ListenerRecord * record,
    const GTLS_TicketKey * key, int64_t now_unix) {
  (void)GCU_MUTEX_LOCK(record->lock);
  GHSRV_Result result = from_net(gnio_tls_endpoint_rotate_ticket_key(
      record->endpoint, key, now_unix));
  (void)GCU_MUTEX_UNLOCK(record->lock);
  return result;
}

// Non-zero when the endpoint is gone (or there was none); zero while
// something still holds it.
static int close_tls(GHSRV_ListenerRecord * record) {
  if (record->endpoint == NULL) {
    return 1;
  }
  if (gnio_tls_endpoint_destroy(record->endpoint, NULL) != GNIO_OK) {
    return 0;
  }
  record->endpoint = NULL;
  return 1;
}

void ghsrv_listener_release(GHSRV_ListenerRecord * record) {
  if (!close_tls(record)) {
    return; // the endpoint still reads the block
  }
  const GHSRV_Allocator * a = record->allocator;
  gcu_allocator_free(a, record->block);
  record->block = NULL;
  for (size_t i = 0; i < record->hook_count; i++) {
    gcu_allocator_free(a, (void *)record->hooks[i].alpn);
  }
  gcu_allocator_free(a, record->hooks);
  record->hooks = NULL;
  record->hook_count = 0;
  gcu_allocator_free(a, (void *)record->trust.proxies);
  record->trust.proxies = NULL;
  record->trust.proxy_count = 0;
  gcu_allocator_free(a, record->ports);
  record->ports = NULL;
  record->port_count = 0;
}

void ghsrv_listener_free(GHSRV_ListenerRecord * record) {
  if (record == NULL) {
    return;
  }
  const GHSRV_Allocator * a = record->allocator;
  ghsrv_listener_release(record);
  (void)GCU_MUTEX_DESTROY(record->lock);
  gcu_allocator_free(a, record);
}
