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
 * The server: a `net` server whose listeners make an HTTP/1.1 connection
 * driver for each connection they accept, and the counts that decide when it
 * may be destroyed.
 */

#include <ghoti.io/http-server/server.h>

#include "../driver/driver_internal.h"

#include <ghoti.io/cutil/atomic.h>
#include <ghoti.io/cutil/mutex.h>
#include <ghoti.io/net/budget.h>
#include <ghoti.io/net/clock.h>

#include <string.h>

struct GHSRV_Server {
  GNIO_Server * net;
  const GHSRV_Allocator * base;
  GHSRV_Limits limits;
  GHSRV_Timeouts timeouts;
  GHSRV_Handler handler;
  void * handler_user;
  GCU_Atomic_Size connections;     ///< Drivers made and not yet ended.
  GCU_Atomic_Size requests;        ///< Requests made and not yet freed.
  GCU_Atomic_Size internal_errors; ///< This library's own errors.
  GCU_MUTEX_T lock;                ///< Guards the two fields below.
  int stopping;                    ///< A stop has been asked for.
  uint64_t drain_deadline;         ///< The first stop's, on the system clock.
};

static GHSRV_Result from_net(GNIO_Result r) {
  switch (r) {
  case GNIO_OK:
    return GHSRV_OK;
  case GNIO_ERR_OOM:
    return GHSRV_ERR_OOM;
  case GNIO_ERR_IO:
    return GHSRV_ERR_IO;
  case GNIO_ERR_UNSUPPORTED:
    return GHSRV_ERR_UNSUPPORTED;
  case GNIO_ERR_REFUSED:
    return GHSRV_ERR_REFUSED;
  case GNIO_ERR_INTERNAL:
    return GHSRV_ERR_INTERNAL;
  case GNIO_ERR_INVALID:
  default:
    return GHSRV_ERR_INVALID;
  }
}

static int stopping(GHSRV_Server * s) {
  (void)GCU_MUTEX_LOCK(s->lock);
  int stop = s->stopping;
  (void)GCU_MUTEX_UNLOCK(s->lock);
  return stop;
}

// ---- The driver's hooks ----------------------------------------------------------

static uint64_t drain_deadline(void * user) {
  GHSRV_Server * s = (GHSRV_Server *)user;
  (void)GCU_MUTEX_LOCK(s->lock);
  uint64_t at = s->drain_deadline;
  (void)GCU_MUTEX_UNLOCK(s->lock);
  return at;
}

static void ended(void * user) {
  GHSRV_Server * s = (GHSRV_Server *)user;
  (void)gcu_atomic_size_fetch_sub(&s->connections, 1);
}

// The budget's pressure, as `net` reads it for its own accepts: one
// predicate, so the two refusals start and stop together.
static int pressed(void * user) {
  GHSRV_Server * s = (GHSRV_Server *)user;
  return gnio_budget_pressed(gnio_server_budget(s->net)) ? 1 : 0;
}

// ---- Accepting -------------------------------------------------------------------

// A listener's connection, taken as HTTP/1.1. A driver that cannot be made
// (the budget is spent) is a refusal, which `net` closes and counts.
static GNIO_Result on_accept(void * ctx, const GNIO_ConnInfo * info,
    GNIO_ConnHandler * out_handler, void ** out_conn_ctx) {
  GHSRV_Server * s = (GHSRV_Server *)ctx;
  GCU_Loop * loop = gnio_loop_cutil(info->loop);
  if (loop == NULL) {
    (void)gcu_atomic_size_fetch_add(&s->internal_errors, 1);
    return GNIO_ERR_INTERNAL;
  }
  GHSRV_DriverConfig c;
  memset(&c, 0, sizeof c);
  c.limits = &s->limits;
  c.timeouts = &s->timeouts;
  c.allocator = gnio_budget_allocator(gnio_server_budget(s->net));
  c.loop = loop;
  c.clock = gnio_clock_system();
  c.handler = s->handler;
  c.handler_user = s->handler_user;
  c.scheme = "http";
  c.info = info;
  c.hooks.drain_deadline = drain_deadline;
  c.hooks.ended = ended;
  c.hooks.user = s;
  c.hooks.requests_live = &s->requests;
  c.hooks.internal_errors = &s->internal_errors;
  c.hooks.pressed = pressed;
  GHSRV_Driver * d = NULL;
  // Counted first, so that the count is never below the drivers alive.
  (void)gcu_atomic_size_fetch_add(&s->connections, 1);
  GHSRV_Result r = ghsrv_driver_create(&c, out_handler, &d);
  if (r != GHSRV_OK) {
    (void)gcu_atomic_size_fetch_sub(&s->connections, 1);
    if (r != GHSRV_ERR_OOM) {
      (void)gcu_atomic_size_fetch_add(&s->internal_errors, 1);
    }
    return r == GHSRV_ERR_OOM ? GNIO_ERR_OOM : GNIO_ERR_INTERNAL;
  }
  *out_conn_ctx = d;
  return GNIO_OK;
}

// ---- The interface ------------------------------------------------------------------

void ghsrv_server_config_default(GHSRV_ServerConfig * config) {
  if (config == NULL) {
    return;
  }
  memset(config, 0, sizeof *config);
  ghsrv_limits_default(&config->limits);
  ghsrv_timeouts_default(&config->timeouts);
  gnio_limits_default(&config->net_limits);
  gnio_timeouts_default(&config->net_timeouts);
}

GHSRV_Result ghsrv_server_create(
    const GHSRV_ServerConfig * config, GHSRV_Server ** out_server) {
  if (config == NULL || out_server == NULL || config->handler == NULL ||
      ghsrv_limits_validate(&config->limits) != GHSRV_OK ||
      ghsrv_timeouts_validate(&config->timeouts) != GHSRV_OK) {
    return GHSRV_ERR_INVALID;
  }
  const GHSRV_Allocator * base = config->allocator != NULL
      ? config->allocator
      : ghsrv_allocator_default();
  GHSRV_Server * s = gcu_allocator_calloc(base, 1, sizeof *s);
  if (s == NULL) {
    return GHSRV_ERR_OOM;
  }
  s->base = base;
  s->limits = config->limits;
  s->timeouts = config->timeouts;
  s->handler = config->handler;
  s->handler_user = config->handler_user;
  gcu_atomic_size_init(&s->connections, 0);
  gcu_atomic_size_init(&s->requests, 0);
  gcu_atomic_size_init(&s->internal_errors, 0);
  if (GCU_MUTEX_CREATE(s->lock) != 0) {
    gcu_allocator_free(base, s);
    return GHSRV_ERR_OOM;
  }
  GNIO_ServerConfig nc;
  gnio_server_config_default(&nc);
  nc.limits = config->net_limits;
  nc.timeouts = config->net_timeouts;
  nc.allocator = base;
  GNIO_Result r = gnio_server_create(&nc, &s->net);
  if (r != GNIO_OK) {
    (void)GCU_MUTEX_DESTROY(s->lock);
    gcu_allocator_free(base, s);
    return from_net(r);
  }
  *out_server = s;
  return GHSRV_OK;
}

GHSRV_Result ghsrv_server_attach_loop(
    GHSRV_Server * server, GCU_Loop * loop, GNIO_Loop ** out_loop) {
  if (server == NULL || loop == NULL) {
    return GHSRV_ERR_INVALID;
  }
  if (stopping(server)) {
    return GHSRV_ERR_REFUSED;
  }
  GNIO_Loop * l = NULL;
  GNIO_Result r = gnio_server_attach_loop(server->net, loop, &l);
  if (r != GNIO_OK) {
    return stopping(server) ? GHSRV_ERR_REFUSED : from_net(r);
  }
  if (out_loop != NULL) {
    *out_loop = l;
  }
  return GHSRV_OK;
}

GHSRV_Result ghsrv_server_run_threads(GHSRV_Server * server, size_t count) {
  if (server == NULL || count == 0) {
    return GHSRV_ERR_INVALID;
  }
  if (stopping(server)) {
    return GHSRV_ERR_REFUSED;
  }
  GNIO_Result r = gnio_server_run_threads(server->net, count);
  if (r != GNIO_OK && stopping(server)) {
    return GHSRV_ERR_REFUSED;
  }
  return from_net(r);
}

GHSRV_Result ghsrv_server_join(GHSRV_Server * server) {
  if (server == NULL) {
    return GHSRV_ERR_INVALID;
  }
  return from_net(gnio_server_join(server->net));
}

// The listener configuration as the server will use it: the caller's, with
// the server's choice of protocol.
static int listener_config(GHSRV_Server * server,
    const GNIO_ListenerConfig * config, GNIO_ListenerConfig * out) {
  if (config != NULL) {
    if (config->on_accept != NULL || config->ctx != NULL) {
      return 0;
    }
    *out = *config;
  } else {
    // Every field's zero is `net`'s default.
    memset(out, 0, sizeof *out);
  }
  out->on_accept = on_accept;
  out->ctx = server;
  return 1;
}

GHSRV_Result ghsrv_server_listen(GHSRV_Server * server,
    const GCU_Socket_Address * address, const GNIO_ListenerConfig * config,
    GNIO_Listener ** out_listener) {
  GNIO_ListenerConfig lc;
  if (server == NULL || address == NULL ||
      !listener_config(server, config, &lc)) {
    return GHSRV_ERR_INVALID;
  }
  if (stopping(server)) {
    return GHSRV_ERR_REFUSED;
  }
  GNIO_Result r = gnio_server_listen(server->net, address, &lc, out_listener);
  if (r != GNIO_OK && stopping(server)) {
    return GHSRV_ERR_REFUSED;
  }
  return from_net(r);
}

GHSRV_Result ghsrv_server_adopt_listener(GHSRV_Server * server,
    GCU_Socket_Native native, GCU_Socket_Family family,
    const GNIO_ListenerConfig * config, GNIO_Listener ** out_listener) {
  GNIO_ListenerConfig lc;
  if (server == NULL || !listener_config(server, config, &lc)) {
    return GHSRV_ERR_INVALID;
  }
  if (stopping(server)) {
    return GHSRV_ERR_REFUSED;
  }
  GNIO_Result r = gnio_server_adopt_listener(
      server->net, native, family, &lc, out_listener);
  if (r != GNIO_OK && stopping(server)) {
    return GHSRV_ERR_REFUSED;
  }
  return from_net(r);
}

GHSRV_Result ghsrv_server_stop(GHSRV_Server * server, uint64_t drain_ms) {
  if (server == NULL) {
    return GHSRV_ERR_INVALID;
  }
  (void)GCU_MUTEX_LOCK(server->lock);
  int first = !server->stopping;
  uint64_t now = gnio_clock_monotonic_ms(gnio_clock_system());
  // Every time a deadline is formed from stays within GHSRV_TIME_MAX, the
  // engine's bound on a time: a drain long enough to pass it (UINT64_MAX
  // included) is a drain that ends at GHSRV_TIME_MAX, which in practice
  // never comes, and never GHSRV_DEADLINE_NONE, which the engine refuses
  // as "no deadline", so that the drain would not start at all.
  uint64_t room = now < GHSRV_TIME_MAX ? GHSRV_TIME_MAX - now : 0;
  if (first) {
    server->stopping = 1;
    server->drain_deadline = now + (drain_ms < room ? drain_ms : room);
  }
  (void)GCU_MUTEX_UNLOCK(server->lock);
  if (!first) {
    // `net` ignores a second stop too; the first one's deadline stands.
    return GHSRV_OK;
  }
  // The sessions cancel at the drain deadline and close; `net` ends what is
  // still open (a lingering close, say) only after the linger has run. Kept
  // within the same bound, so that `net` adding it to its clock cannot
  // overflow either.
  uint64_t linger = server->timeouts.linger_ms;
  uint64_t net_ms = drain_ms > UINT64_MAX - linger ? UINT64_MAX
                                                   : drain_ms + linger;
  if (net_ms > room) {
    net_ms = room;
  }
  return from_net(gnio_server_stop(server->net, net_ms));
}

static size_t held(GHSRV_Server * server) {
  size_t requests = gcu_atomic_size_load(&server->requests);
  size_t net_held = gnio_server_outstanding(server->net);
  // A request's memory is the budget's, and `net` reports budget memory it
  // does not own as one thing held elsewhere when it holds nothing else. A
  // live request is that memory, already counted as the request, so that one
  // unit is not counted twice. (With exactly one other thing held at the
  // same time the count reads one low; the destroy is refused either way.)
  if (requests > 0 && net_held == 1) {
    net_held = 0;
  }
  return gcu_atomic_size_load(&server->connections) + requests + net_held;
}

GHSRV_Result ghsrv_server_destroy(
    GHSRV_Server * server, size_t * out_outstanding) {
  if (server == NULL) {
    return GHSRV_OK;
  }
  // Counted here first: a request's memory is the budget's, and `net`
  // destroys the budget with the server, so `net` must never be asked
  // while a request lives.
  size_t n = held(server);
  if (n > 0) {
    if (out_outstanding != NULL) {
      *out_outstanding = n;
    }
    return GHSRV_ERR_REFUSED;
  }
  GNIO_Result r = gnio_server_destroy(server->net, &n);
  if (r == GNIO_ERR_REFUSED) {
    // Something took a connection or a loop between the count and here.
    if (out_outstanding != NULL) {
      *out_outstanding = n;
    }
    return GHSRV_ERR_REFUSED;
  }
  if (r != GNIO_OK) {
    // `net` found a block of its budget still live after this library
    // counted none: a defect here. `net` has already freed part of itself,
    // so the server must not be destroyed again; it is left, leaked, and
    // the defect reported.
    (void)gcu_atomic_size_fetch_add(&server->internal_errors, 1);
    return GHSRV_ERR_INTERNAL;
  }
  (void)GCU_MUTEX_DESTROY(server->lock);
  gcu_allocator_free(server->base, server);
  return GHSRV_OK;
}

GHSRV_Result ghsrv_server_stats(
    GHSRV_Server * server, GHSRV_ServerStats * out) {
  if (server == NULL || out == NULL) {
    return GHSRV_ERR_INVALID;
  }
  GHSRV_ServerStats st;
  memset(&st, 0, sizeof st);
  if (gnio_server_stats(server->net, &st.net) != GNIO_OK) {
    return GHSRV_ERR_INVALID;
  }
  st.connections = gcu_atomic_size_load(&server->connections);
  st.requests = gcu_atomic_size_load(&server->requests);
  st.internal_errors = gcu_atomic_size_load(&server->internal_errors);
  *out = st;
  return GHSRV_OK;
}

GNIO_Server * ghsrv_server_net(GHSRV_Server * server) {
  return server == NULL ? NULL : server->net;
}
