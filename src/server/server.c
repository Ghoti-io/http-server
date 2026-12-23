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
#include "../observe/counts_internal.h"
#include "../observe/observe_internal.h"
#include "events.h"
#include "listener.h"
#include "revocation.h"

#include <ghoti.io/cutil/atomic.h>
#include <ghoti.io/cutil/cond.h>
#include <ghoti.io/cutil/mutex.h>

#include <ghoti.io/net/budget.h>
#include <ghoti.io/net/clock.h>

#include <string.h>
#include <time.h>

struct GHSRV_Server {
  GNIO_Server * net;
  const GHSRV_Allocator * base;
  GHSRV_Limits limits;
  GHSRV_Timeouts timeouts;
  GHSRV_Handler handler;
  void * handler_user;
  /** The WebSocket handler, fixed at creation; all NULL for none. */
  GHSRV_WsConfig ws;
  /** The revocation fetcher; made with the server, its dialer at the first fetch. */
  GHSRV_Revocation * revocation;
  GHSRV_RevocationParams revocation_params;
  GCU_Atomic_Size ws_open;
  GCU_Atomic_Size ws_accepted;
  GCU_Atomic_Size connections;     ///< Drivers made and not yet ended.
  GCU_Atomic_Size requests;        ///< Requests made and not yet freed.
  GCU_Atomic_Size internal_errors; ///< This library's own errors.
  /** The rest of what is counted; each number is added to atomically. */
  GHSRV_ServerCounts counts;
  GHSRV_Observer observer;         ///< What is reported, fixed at creation.
  GHSRV_EventQueue events;         ///< What calls into the server led to.
  /** What the application says of early requests; fixed at creation. */
  GHSRV_EarlyClassifier early_classify;
  void * early_user;
  /** ::GHSRV_EarlyStats, less the store's gauge. */
  /** The tickets whose early data has been taken; NULL until a listener
   *  takes any. The server's lock guards the pointer. */
  GHSRV_EarlyStore * early_store;
  GCU_Atomic_Size early_accepted;
  GCU_Atomic_Size early_rejected;
  GCU_Atomic_Size early_replays;
  GCU_Atomic_Size early_full;
  GCU_Atomic_Size early_startup;
  GCU_Atomic_Size early_clock;
  GCU_Atomic_Size early_pressure;
  GCU_Atomic_Size early_deferred;
  GCU_Atomic_Size early_run;
  GCU_Atomic_Size early_too_early;
  GCU_MUTEX_T lock;                ///< Guards the fields below.
  GHSRV_ListenerRecord * listeners; ///< Freed with the server.
  int stopping;                    ///< A stop has been asked for.
  uint64_t drain_deadline;         ///< The first stop's, on the system clock.
  size_t calls;                    ///< Listens, reloads and rotations running.
  int destroying;                  ///< A destroy is going ahead.
  int in_stop;                     ///< The first stop has not yet returned.
  GCU_Cond stop_done;              ///< It has.
};

/** What a connection keeps from its accept to its end. A block of them is held
 *  by `net`, which gives each accept the one in force with its own settings,
 *  and never changes once it is given: a reload makes another. */
typedef struct Settings {
  const GHSRV_Allocator * base;
  GHSRV_Limits limits;
  GHSRV_Timeouts timeouts;
} Settings;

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
  case GNIO_ERR_LIMIT:
    return GHSRV_ERR_LIMIT;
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

// This library's own error, met outside any connection, on a loop.
static void internal_error(GHSRV_Server * s, GHSRV_InternalErrorPlace place) {
  (void)gcu_atomic_size_fetch_add(&s->internal_errors, 1);
  GHSRV_EventFacts f;
  memset(&f, 0, sizeof f);
  f.kind = GHSRV_EVENT_INTERNAL_ERROR;
  f.place = place;
  f.count = 1;
  ghsrv_observer_event(&s->observer, &f);
}

// What `net` says of its listeners, passed on.
static void on_net_event(void * ctx, const GNIO_ServerEvent * event) {
  GHSRV_EventFacts f;
  memset(&f, 0, sizeof f);
  f.kind = event->kind == GNIO_SERVER_EVENT_LISTENER_FAILED
      ? GHSRV_EVENT_LISTENER_FAILED
      : GHSRV_EVENT_ACCEPT_BACKOFF;
  f.listener = event->listener;
  f.os_error = event->os_error;
  f.delay_ms = event->delay_ms;
  if (event->kind == GNIO_SERVER_EVENT_LISTENER_CLOSED) {
    // It may come on the thread that asked for the close, where no hook runs.
    f.kind = GHSRV_EVENT_LISTENER_CLOSED;
    ghsrv_events_tell_reserved(&((GHSRV_Server *)ctx)->events, &f);
    return;
  }
  ghsrv_observer_event(&((GHSRV_Server *)ctx)->observer, &f);
}

// A stop has finished: every connection has ended, and what its deadline
// ended of them is known.
static void on_net_stopped(void * ctx) {
  GHSRV_Server * s = (GHSRV_Server *)ctx;
  GHSRV_Observer * o = &s->observer;
  GHSRV_EventFacts f;
  memset(&f, 0, sizeof f);
  f.kind = GHSRV_EVENT_DRAIN_DEADLINE;
  f.connections = gcu_atomic_load_relaxed_u64(&o->cut_connections);
  f.requests = gcu_atomic_load_relaxed_u64(&o->cut_requests);
  if (f.connections > 0) {
    ghsrv_events_tell(&s->events, &f);
  }
}

// Counts what a change asked of the running server came to, and tells the
// application. Called with no lock held.
static GHSRV_Result reloaded(GHSRV_Server * s, GHSRV_ReloadKind kind,
    const char * listener, GHSRV_Result result) {
  ghsrv_counts_add(result == GHSRV_OK ? &s->counts.reloads[kind]
                                      : &s->counts.reloads_refused[kind],
      1);
  GHSRV_EventFacts f;
  memset(&f, 0, sizeof f);
  f.kind = GHSRV_EVENT_RELOADED;
  f.reload = kind;
  f.result = result;
  f.listener = listener;
  ghsrv_events_tell(&s->events, &f);
  return result;
}

// A reload or a rotation is about to use the server, which it holds until
// call_done(). One that comes while a destroy goes ahead is refused and
// counted, and tells the application nothing: there is no server to ask of.
static int call_begun(GHSRV_Server * server, GHSRV_ReloadKind kind) {
  (void)GCU_MUTEX_LOCK(server->lock);
  const int ok = !server->destroying;
  if (ok) {
    server->calls++;
  } else {
    ghsrv_counts_add(&server->counts.reloads_refused[kind], 1);
  }
  (void)GCU_MUTEX_UNLOCK(server->lock);
  return ok;
}

// The call has finished with the server.
static void call_done(GHSRV_Server * server) {
  (void)GCU_MUTEX_LOCK(server->lock);
  server->calls--;
  (void)GCU_MUTEX_UNLOCK(server->lock);
}

// ---- Settings ----------------------------------------------------------------------

// Whether a suspension's fetches fit inside the connection layer's handshake
// time, which they run within (0 is that layer's default).
static int fetch_fits(
    const GHSRV_Timeouts * timeouts, const GNIO_Timeouts * net) {
  uint64_t handshake_ms = net->handshake_ms;
  if (handshake_ms == 0) {
    GNIO_Timeouts defaults;
    gnio_timeouts_default(&defaults);
    handshake_ms = defaults.handshake_ms;
  }
  return timeouts->revocation_fetch_ms <= handshake_ms;
}

static void settings_free(void * data) {
  Settings * settings = data;
  gcu_allocator_free(settings->base, settings);
}

// Gives `net` its own settings and, when either of this library's structs is
// given, a block of both, as one change: an accept takes all of it or none.
static GHSRV_Result give_net(GHSRV_Server * server,
    const GHSRV_Limits * limits, const GHSRV_Timeouts * timeouts,
    const GNIO_Limits * net_limits, const GNIO_Timeouts * net_timeouts) {
  GNIO_SettingsData data = {NULL, settings_free};
  if (limits != NULL || timeouts != NULL) {
    // From the server's own memory, not the budget's: a reload is how an
    // operator raises a budget that is spent.
    Settings * block = gcu_allocator_calloc(server->base, 1, sizeof *block);
    if (block == NULL) {
      return GHSRV_ERR_OOM;
    }
    block->base = server->base;
    block->limits = limits != NULL ? *limits : server->limits;
    block->timeouts = timeouts != NULL ? *timeouts : server->timeouts;
    data.data = block;
  }
  const GHSRV_Result result = from_net(gnio_server_reconfigure(server->net,
      net_limits, net_timeouts, data.data != NULL ? &data : NULL));
  if (result != GHSRV_OK && data.data != NULL) {
    settings_free(data.data);
  }
  return result;
}

GHSRV_Result ghsrv_server_settings(GHSRV_Server * server,
    GHSRV_Limits * limits, GHSRV_Timeouts * timeouts,
    GNIO_Limits * net_limits, GNIO_Timeouts * net_timeouts) {
  if (server == NULL) {
    return GHSRV_ERR_INVALID;
  }
  GHSRV_Result result = GHSRV_OK;
  (void)GCU_MUTEX_LOCK(server->lock);
  if (limits != NULL) {
    *limits = server->limits;
  }
  if (timeouts != NULL) {
    *timeouts = server->timeouts;
  }
  // `net` holds its own; the lock is held so that all four are one reload's.
  if (net_limits != NULL) {
    result = from_net(gnio_server_limits(server->net, net_limits));
  }
  if (result == GHSRV_OK && net_timeouts != NULL) {
    result = from_net(gnio_server_timeouts(server->net, net_timeouts));
  }
  (void)GCU_MUTEX_UNLOCK(server->lock);
  return result;
}

// A reload, under the server's lock: everything is checked before anything
// changes, and `net`, which checks its own pair, is changed first, since it
// is the one step that can still refuse.
static GHSRV_Result reload_locked(GHSRV_Server * server,
    const GHSRV_Limits * limits, const GHSRV_Timeouts * timeouts,
    const GNIO_Limits * net_limits, const GNIO_Timeouts * net_timeouts) {
  // The replay store is sized when it is made and never again: dropping
  // entries would let a replay through.
  if (limits != NULL && server->early_store != NULL &&
      limits->early_store_max_entries !=
          server->limits.early_store_max_entries) {
    return GHSRV_ERR_UNSUPPORTED;
  }
  GNIO_Timeouts waits;
  if (net_timeouts != NULL) {
    waits = *net_timeouts;
  } else if (gnio_server_timeouts(server->net, &waits) != GNIO_OK) {
    return GHSRV_ERR_INVALID;
  }
  if (!fetch_fits(
          timeouts != NULL ? timeouts : &server->timeouts, &waits)) {
    return GHSRV_ERR_INVALID;
  }
  GHSRV_Result result =
      give_net(server, limits, timeouts, net_limits, net_timeouts);
  if (result != GHSRV_OK) {
    return result;
  }
  if (limits != NULL) {
    server->limits = *limits;
  }
  if (timeouts != NULL) {
    server->timeouts = *timeouts;
  }
  if (limits != NULL || timeouts != NULL) {
    server->revocation_params.limits = server->limits;
    server->revocation_params.timeouts = server->timeouts;
    ghsrv_revocation_configure(
        server->revocation, &server->limits, &server->timeouts);
  }
  return GHSRV_OK;
}

GHSRV_Result ghsrv_server_reload_settings(GHSRV_Server * server,
    const GHSRV_Limits * limits, const GHSRV_Timeouts * timeouts,
    const GNIO_Limits * net_limits, const GNIO_Timeouts * net_timeouts) {
  if (server == NULL) {
    return GHSRV_ERR_INVALID;
  }
  if (!call_begun(server, GHSRV_RELOAD_SETTINGS)) {
    return GHSRV_ERR_REFUSED;
  }
  GHSRV_Result result = GHSRV_ERR_INVALID;
  if ((limits == NULL || ghsrv_limits_validate(limits) == GHSRV_OK) &&
      (timeouts == NULL || ghsrv_timeouts_validate(timeouts) == GHSRV_OK)) {
    (void)GCU_MUTEX_LOCK(server->lock);
    result = reload_locked(server, limits, timeouts, net_limits, net_timeouts);
    (void)GCU_MUTEX_UNLOCK(server->lock);
  }
  (void)reloaded(server, GHSRV_RELOAD_SETTINGS, NULL, result);
  call_done(server);
  return result;
}

// ---- Accepting -------------------------------------------------------------------

// A listener's connection. A driver that cannot be made
// (the budget is spent) is a refusal, which `net` closes and counts.
static GNIO_Result on_accept(void * ctx, const GNIO_ConnInfo * info,
    GNIO_ConnHandler * out_handler, void ** out_conn_ctx) {
  const GHSRV_ListenerRecord * listener = (const GHSRV_ListenerRecord *)ctx;
  GHSRV_Server * s = (GHSRV_Server *)listener->server;
  GCU_Loop * loop = gnio_loop_cutil(info->loop);
  if (loop == NULL) {
    internal_error(s, GHSRV_PLACE_ACCEPT);
    return GNIO_ERR_INTERNAL;
  }
  // The settings that were in force when the connection was accepted, with
  // the ones `net` holds it to, however long ago that was: a reload since is
  // not this connection's. The driver copies them.
  const Settings * settings = info->settings;
  GHSRV_DriverConfig c;
  memset(&c, 0, sizeof c);
  c.limits = &settings->limits;
  c.timeouts = &settings->timeouts;
  c.allocator = gnio_budget_allocator(gnio_server_budget(s->net));
  c.loop = loop;
  c.clock = gnio_clock_system();
  c.handler = s->handler;
  c.handler_user = s->handler_user;
  c.ws_upgrade = s->ws.upgrade;
  c.ws_origin_allowed = s->ws.origin_allowed;
  c.ws_user = s->ws.user;
  c.early_classify = s->early_classify;
  c.early_user = s->early_user;
  c.scheme = "http";
  c.listener = listener;
  c.info = info;
  c.hooks.drain_deadline = drain_deadline;
  c.hooks.ended = ended;
  c.hooks.user = s;
  c.hooks.requests_live = &s->requests;
  c.hooks.internal_errors = &s->internal_errors;
  c.hooks.counts = &s->counts;
  c.hooks.observer = &s->observer;
  c.hooks.ws_open = &s->ws_open;
  c.hooks.ws_accepted = &s->ws_accepted;
  c.hooks.pressed = pressed;
  c.hooks.early_deferred = &s->early_deferred;
  c.hooks.early_run = &s->early_run;
  c.hooks.early_refused = &s->early_too_early;
  c.hooks.early_accepted = &s->early_accepted;
  c.hooks.early_rejected = &s->early_rejected;
  GHSRV_Driver * d = NULL;
  // Counted first, so that the count is never below the drivers alive.
  (void)gcu_atomic_size_fetch_add(&s->connections, 1);
  GHSRV_Result r = ghsrv_driver_create(&c, out_handler, &d);
  if (r != GHSRV_OK) {
    (void)gcu_atomic_size_fetch_sub(&s->connections, 1);
    if (r != GHSRV_ERR_OOM) {
      internal_error(s, GHSRV_PLACE_ACCEPT);
    }
    return r == GHSRV_ERR_OOM ? GNIO_ERR_OOM : GNIO_ERR_INTERNAL;
  }
  *out_conn_ctx = d;
  return GNIO_OK;
}

// ---- A listener's end ------------------------------------------------------------

// Takes a record out of the server's list. (lock)
static void unlist(GHSRV_Server * server, const GHSRV_ListenerRecord * r) {
  GHSRV_ListenerRecord ** at = &server->listeners;
  while (*at != r) {
    at = &(*at)->next;
  }
  *at = r->next;
}

// One use of a record is over. The last one after the listener has closed
// releases what the record holds, still counted as a use so that nobody frees
// the record under it, and frees the record too when the application has given
// the listener back.
static void give_back(GHSRV_Server * server, GHSRV_ListenerRecord * r) {
  (void)GCU_MUTEX_LOCK(server->lock);
  const int last = r->users == 1 && r->closed;
  if (last) { // and no use begins after a close
    (void)GCU_MUTEX_UNLOCK(server->lock);
    ghsrv_listener_release(r);
    (void)GCU_MUTEX_LOCK(server->lock);
  }
  r->users--;
  const int gone = r->users == 0 && r->closed && r->given_back;
  if (gone) {
    unlist(server, r);
  }
  (void)GCU_MUTEX_UNLOCK(server->lock);
  if (gone) {
    ghsrv_listener_free(r);
  }
}

// `net` is finished with a listener: its socket is closed and its connections
// have ended. Releases what its record holds, here unless a reload or a
// rotation is using it, which releases it when done. `net` does not count the
// listener gone until this returns, so no destroy goes ahead under it.
static void on_closed(void * ctx, GNIO_Listener * listener) {
  (void)listener;
  GHSRV_ListenerRecord * record = (GHSRV_ListenerRecord *)ctx;
  GHSRV_Server * s = (GHSRV_Server *)record->server;
  (void)GCU_MUTEX_LOCK(s->lock);
  record->closed = 1;
  record->users++;
  (void)GCU_MUTEX_UNLOCK(s->lock);
  give_back(s, record);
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
      ghsrv_timeouts_validate(&config->timeouts) != GHSRV_OK ||
      (config->websocket != NULL && config->websocket->upgrade == NULL)) {
    return GHSRV_ERR_INVALID;
  }
  if (!fetch_fits(&config->timeouts, &config->net_timeouts)) {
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
  if (config->websocket != NULL) {
    s->ws = *config->websocket;
  }
  gcu_atomic_size_init(&s->connections, 0);
  gcu_atomic_size_init(&s->requests, 0);
  gcu_atomic_size_init(&s->internal_errors, 0);
  gcu_atomic_size_init(&s->ws_open, 0);
  gcu_atomic_size_init(&s->ws_accepted, 0);
  ghsrv_observer_init(&s->observer, &config->observe, &s->counts);
  s->early_classify = config->early_classify;
  s->early_user = config->early_user;
  GCU_Atomic_Size * const early[] = {&s->early_accepted, &s->early_rejected,
      &s->early_replays, &s->early_full, &s->early_startup, &s->early_clock,
      &s->early_pressure, &s->early_deferred, &s->early_run,
      &s->early_too_early};
  for (size_t i = 0; i < sizeof early / sizeof early[0]; i++) {
    gcu_atomic_size_init(early[i], 0);
  }
  if (GCU_MUTEX_CREATE(s->lock) != 0) {
    gcu_allocator_free(base, s);
    return GHSRV_ERR_OOM;
  }
  if (gcu_cond_create(&s->stop_done) != 0) {
    (void)GCU_MUTEX_DESTROY(s->lock);
    gcu_allocator_free(base, s);
    return GHSRV_ERR_OOM;
  }
  GNIO_ServerConfig nc;
  gnio_server_config_default(&nc);
  nc.limits = config->net_limits;
  nc.timeouts = config->net_timeouts;
  nc.allocator = base;
  nc.on_event = on_net_event;
  nc.on_stopped = on_net_stopped;
  nc.ctx = s;
  GNIO_Result r = gnio_server_create(&nc, &s->net);
  if (r != GNIO_OK) {
    (void)gcu_cond_destroy(&s->stop_done);
    (void)GCU_MUTEX_DESTROY(s->lock);
    gcu_allocator_free(base, s);
    return from_net(r);
  }
  GHSRV_Result made = ghsrv_events_init(&s->events, &s->observer, s->net, base);
  if (made != GHSRV_OK) {
    (void)gnio_server_destroy(s->net, NULL);
    (void)gcu_cond_destroy(&s->stop_done);
    (void)GCU_MUTEX_DESTROY(s->lock);
    gcu_allocator_free(base, s);
    return made;
  }
  made = give_net(s, &s->limits, &s->timeouts, NULL, NULL);
  if (made != GHSRV_OK) {
    ghsrv_events_destroy(&s->events);
    (void)gnio_server_destroy(s->net, NULL);
    (void)gcu_cond_destroy(&s->stop_done);
    (void)GCU_MUTEX_DESTROY(s->lock);
    gcu_allocator_free(base, s);
    return made;
  }
  GHSRV_RevocationParams rp;
  memset(&rp, 0, sizeof rp);
  rp.base = base;
  rp.budget = gnio_server_budget(s->net);
  rp.limits = config->limits;
  rp.timeouts = config->timeouts;
  rp.policy = config->revocation_fetch;
  rp.counts = &s->counts;
  s->revocation_params = rp;
  made = ghsrv_revocation_create(&rp, &s->revocation);
  if (made != GHSRV_OK) {
    ghsrv_events_destroy(&s->events);
    (void)gnio_server_destroy(s->net, NULL);
    (void)gcu_cond_destroy(&s->stop_done);
    (void)GCU_MUTEX_DESTROY(s->lock);
    gcu_allocator_free(base, s);
    return made;
  }
  *out_server = s;
  return GHSRV_OK;
}

// For tests: the dialer's resolver answers from a hook, and every address it
// answers has @p port. Only before the first listener is made.
GHSRV_Result ghsrv_server_revocation_resolver(GHSRV_Server * server,
    const GCU_Resolver_Config * config, uint16_t port) {
  if (server == NULL) {
    return GHSRV_ERR_INVALID;
  }
  GHSRV_RevocationParams p = server->revocation_params;
  p.resolver_config = config;
  p.resolve_port = port;
  GHSRV_Revocation * made = NULL;
  GHSRV_Result r = ghsrv_revocation_create(&p, &made);
  if (r != GHSRV_OK) {
    return r;
  }
  ghsrv_revocation_destroy(server->revocation);
  server->revocation = made;
  // The params keep no pointer past this call: the config is copied.
  return GHSRV_OK;
}

GHSRV_Observer * ghsrv_server_observer(GHSRV_Server * server) {
  return &server->observer;
}

GHSRV_Revocation * ghsrv_server_revocation(GHSRV_Server * server) {
  return server == NULL ? NULL : server->revocation;
}

// Loops are about to be given to the server, which this holds until
// loops_done(): a server that is stopping takes none.
static int loops_begun(GHSRV_Server * server) {
  (void)GCU_MUTEX_LOCK(server->lock);
  const int ok = !server->stopping && !server->destroying;
  if (ok) {
    server->calls++;
  }
  (void)GCU_MUTEX_UNLOCK(server->lock);
  return ok;
}

// And what `net` said of them. Events that waited for a loop go to one.
static GHSRV_Result loops_done(GHSRV_Server * server, GNIO_Result r) {
  const GHSRV_Result result = r == GNIO_OK ? GHSRV_OK
      : stopping(server)                   ? GHSRV_ERR_REFUSED
                                           : from_net(r);
  ghsrv_events_resume(&server->events);
  call_done(server);
  return result;
}

GHSRV_Result ghsrv_server_attach_loop(
    GHSRV_Server * server, GCU_Loop * loop, GNIO_Loop ** out_loop) {
  if (server == NULL || loop == NULL) {
    return GHSRV_ERR_INVALID;
  }
  if (!loops_begun(server)) {
    return GHSRV_ERR_REFUSED;
  }
  GNIO_Loop * l = NULL;
  const GHSRV_Result result =
      loops_done(server, gnio_server_attach_loop(server->net, loop, &l));
  if (result == GHSRV_OK && out_loop != NULL) {
    *out_loop = l;
  }
  return result;
}

GHSRV_Result ghsrv_server_run_threads(GHSRV_Server * server, size_t count) {
  if (server == NULL || count == 0) {
    return GHSRV_ERR_INVALID;
  }
  if (!loops_begun(server)) {
    return GHSRV_ERR_REFUSED;
  }
  return loops_done(server, gnio_server_run_threads(server->net, count));
}

GHSRV_Result ghsrv_server_join(GHSRV_Server * server) {
  if (server == NULL) {
    return GHSRV_ERR_INVALID;
  }
  return from_net(gnio_server_join(server->net));
}

void ghsrv_listener_config_default(GHSRV_ListenerConfig * config) {
  if (config == NULL) {
    return;
  }
  // Every `net` field's zero is `net`'s default.
  memset(config, 0, sizeof *config);
  config->protocols = GHSRV_PROTOCOL_HTTP1 | GHSRV_PROTOCOL_HTTP2;
  config->hsts.max_age_s = 31536000;
  config->early_data.max_bytes = 16384;
}

const char * ghsrv_listener_config_problem(
    const GHSRV_ListenerConfig * config) {
  const char * why = NULL;
  (void)ghsrv_listener_check(config, &why);
  return why;
}

// Listening on an address, or on a socket already made.
typedef struct ListenOn {
  const GCU_Socket_Address * address; ///< NULL for a socket.
  const GCU_Socket_Shared * shared;   ///< One another process described, or NULL.
  GCU_Socket_Native native;
  GCU_Socket_Family family;
} ListenOn;

// What a listener with early data decides with. The store is the server's,
// made for the first listener that needs one and kept until the server goes:
// no listener's closing or reload forgets what it has taken.
static GHSRV_Result early_gate(GHSRV_Server * server,
    const GHSRV_ListenerConfig * config, GHSRV_EarlyGate * gate) {
  gate->replay_check = config->early_data.replay_check;
  gate->replay_user = config->early_data.replay_user;
  gate->pressed = pressed;
  gate->user = server;
  gate->replays = &server->early_replays;
  gate->full = &server->early_full;
  gate->startup = &server->early_startup;
  gate->clock = &server->early_clock;
  gate->pressure = &server->early_pressure;
  GHSRV_Result result = GHSRV_OK;
  (void)GCU_MUTEX_LOCK(server->lock);
  if (server->early_store == NULL) {
    // The clock `net` gives `tls`, which stamps each offer.
    result = ghsrv_early_store_create(server->base,
        gnio_budget_allocator(gnio_server_budget(server->net)),
        server->limits.early_store_max_entries,
        config->tls->config != NULL ? config->tls->config->ticket_age_window : 0,
        (int64_t)time(NULL), &server->early_store);
  }
  gate->store = server->early_store;
  (void)GCU_MUTEX_UNLOCK(server->lock);
  return result;
}

GHSRV_EarlyStore * ghsrv_server_early_store(GHSRV_Server * server) {
  (void)GCU_MUTEX_LOCK(server->lock);
  GHSRV_EarlyStore * store = server->early_store;
  (void)GCU_MUTEX_UNLOCK(server->lock);
  return store;
}

// Makes the record and listens; the configuration has been checked.
static GHSRV_Result listen_made(GHSRV_Server * server, const ListenOn * on,
    const GHSRV_ListenerConfig * config, GNIO_Listener ** out_listener) {
  GHSRV_ListenerRecord * record = NULL;
  GHSRV_EarlyGate gate;
  memset(&gate, 0, sizeof gate);
  if (config->early_data.enabled) {
    GHSRV_Result made = early_gate(server, config, &gate);
    if (made != GHSRV_OK) {
      return made;
    }
  }
  GHSRV_Result result = ghsrv_listener_create(config, server->base,
      gnio_budget_allocator(gnio_server_budget(server->net)),
      ghsrv_revocation_fetcher(server->revocation),
      config->early_data.enabled ? &gate : NULL, &record);
  if (result != GHSRV_OK) {
    return result;
  }
  // The event of its close is promised, so its memory is had now.
  result = ghsrv_events_reserve(&server->events);
  if (result != GHSRV_OK) {
    ghsrv_listener_free(record);
    return result;
  }
  record->server = server;
  GNIO_ListenerConfig lc = config->net;
  lc.on_accept = on_accept;
  lc.on_closed = on_closed;
  lc.ctx = record;
  lc.tls = record->endpoint;
  // A listed proxy's connections carry many clients, so they are capped as a
  // proxy's rather than as one client's.
  lc.forwarding_proxies = record->trust.proxies;
  lc.forwarding_proxy_count = record->trust.proxy_count;
  GNIO_Listener * listener = NULL;
  GNIO_Result r = on->address != NULL
      ? gnio_server_listen(server->net, on->address, &lc, &listener)
      : on->shared != NULL
      ? gnio_server_adopt_shared_listener(
            server->net, on->shared, on->family, &lc, &listener)
      : gnio_server_adopt_listener(
            server->net, on->native, on->family, &lc, &listener);
  if (r != GNIO_OK) {
    ghsrv_events_unreserve(&server->events);
    ghsrv_listener_free(record);
    return stopping(server) ? GHSRV_ERR_REFUSED : from_net(r);
  }
  (void)GCU_MUTEX_LOCK(server->lock);
  record->net = listener;
  record->next = server->listeners;
  server->listeners = record;
  (void)GCU_MUTEX_UNLOCK(server->lock);
  if (out_listener != NULL) {
    *out_listener = listener;
  }
  return GHSRV_OK;
}

static GHSRV_Result listen_on(GHSRV_Server * server, const ListenOn * on,
    const GHSRV_ListenerConfig * config, GNIO_Listener ** out_listener) {
  GHSRV_ListenerConfig defaults;
  if (config == NULL) {
    ghsrv_listener_config_default(&defaults);
    config = &defaults;
  }
  const char * why = NULL;
  GHSRV_Result result = ghsrv_listener_check(config, &why);
  if (result != GHSRV_OK) {
    return result;
  }
  (void)GCU_MUTEX_LOCK(server->lock);
  if (server->stopping || server->destroying) {
    (void)GCU_MUTEX_UNLOCK(server->lock);
    return GHSRV_ERR_REFUSED;
  }
  server->calls++;
  (void)GCU_MUTEX_UNLOCK(server->lock);
  result = listen_made(server, on, config, out_listener);
  call_done(server);
  return result;
}
GHSRV_Result ghsrv_server_listen(GHSRV_Server * server,
    const GCU_Socket_Address * address, const GHSRV_ListenerConfig * config,
    GNIO_Listener ** out_listener) {
  if (server == NULL || address == NULL) {
    return GHSRV_ERR_INVALID;
  }
  const ListenOn on = {address, NULL, (GCU_Socket_Native)0, address->family};
  return listen_on(server, &on, config, out_listener);
}

GHSRV_Result ghsrv_server_adopt_listener(GHSRV_Server * server,
    GCU_Socket_Native native, GCU_Socket_Family family,
    const GHSRV_ListenerConfig * config, GNIO_Listener ** out_listener) {
  if (server == NULL) {
    return GHSRV_ERR_INVALID;
  }
  const ListenOn on = {NULL, NULL, native, family};
  return listen_on(server, &on, config, out_listener);
}

GHSRV_Result ghsrv_server_adopt_shared_listener(GHSRV_Server * server,
    const GCU_Socket_Shared * shared, GCU_Socket_Family family,
    const GHSRV_ListenerConfig * config, GNIO_Listener ** out_listener) {
  if (server == NULL || shared == NULL) {
    return GHSRV_ERR_INVALID;
  }
  const ListenOn on = {NULL, shared, (GCU_Socket_Native)0, family};
  return listen_on(server, &on, config, out_listener);
}

// Takes this server's record of a TLS listener for a reload or a rotation:
// until it is given back, what it holds is not released. The caller holds the
// server (call_begun()), until after it has given the record back, so that no
// destroy frees under a release.
static GHSRV_Result claim(GHSRV_Server * server,
    const GNIO_Listener * listener, GHSRV_ListenerRecord ** out) {
  (void)GCU_MUTEX_LOCK(server->lock);
  GHSRV_ListenerRecord * r = server->listeners;
  while (r != NULL && r->net != listener) {
    r = r->next;
  }
  GHSRV_Result result = r == NULL || !r->tls ? GHSRV_ERR_INVALID
      : server->stopping || server->destroying || r->closed
      ? GHSRV_ERR_REFUSED
      : GHSRV_OK;
  if (result == GHSRV_OK) {
    r->users++;
    *out = r;
  }
  (void)GCU_MUTEX_UNLOCK(server->lock);
  return result;
}

GHSRV_Result ghsrv_server_reload_tls(GHSRV_Server * server,
    GNIO_Listener * listener, const GNIO_TlsSettings * settings) {
  if (server == NULL) {
    return GHSRV_ERR_INVALID;
  }
  if (!call_begun(server, GHSRV_RELOAD_TLS)) {
    return GHSRV_ERR_REFUSED;
  }
  GHSRV_ListenerRecord * r = NULL;
  GHSRV_Result result = listener == NULL || settings == NULL
      ? GHSRV_ERR_INVALID
      : claim(server, listener, &r);
  if (result == GHSRV_OK) {
    result = ghsrv_listener_reload(
        r, settings, ghsrv_revocation_fetcher(server->revocation));
  }
  // Told while the record is held, for its name.
  (void)reloaded(server, GHSRV_RELOAD_TLS, r != NULL ? r->name : NULL, result);
  if (r != NULL) {
    give_back(server, r);
  }
  call_done(server);
  return result;
}

GHSRV_Result ghsrv_server_rotate_ticket_key(GHSRV_Server * server,
    GNIO_Listener * listener, const GTLS_TicketKey * key, int64_t now_unix) {
  if (server == NULL) {
    return GHSRV_ERR_INVALID;
  }
  if (!call_begun(server, GHSRV_RELOAD_TICKET_KEY)) {
    return GHSRV_ERR_REFUSED;
  }
  GHSRV_ListenerRecord * r = NULL;
  GHSRV_Result result = listener == NULL || key == NULL
      ? GHSRV_ERR_INVALID
      : claim(server, listener, &r);
  if (result == GHSRV_OK) {
    result = ghsrv_listener_rotate(r, key, now_unix);
  }
  (void)reloaded(
      server, GHSRV_RELOAD_TICKET_KEY, r != NULL ? r->name : NULL, result);
  if (r != NULL) {
    give_back(server, r);
  }
  call_done(server);
  return result;
}

GHSRV_Result ghsrv_server_close_listener(
    GHSRV_Server * server, GNIO_Listener * listener) {
  if (server == NULL || listener == NULL) {
    return GHSRV_ERR_INVALID;
  }
  (void)GCU_MUTEX_LOCK(server->lock);
  if (server->destroying) {
    (void)GCU_MUTEX_UNLOCK(server->lock);
    return GHSRV_ERR_REFUSED;
  }
  GHSRV_ListenerRecord * r = server->listeners;
  while (r != NULL && r->net != listener) {
    r = r->next;
  }
  if (r == NULL) {
    (void)GCU_MUTEX_UNLOCK(server->lock);
    return GHSRV_ERR_INVALID;
  }
  // Known by its pointer no longer: `net` frees the listener, and another may
  // come to have the same address.
  r->net = NULL;
  r->given_back = 1;
  r->users++; // and the server, held until `net` has been asked
  server->calls++;
  (void)GCU_MUTEX_UNLOCK(server->lock);
  const GHSRV_Result result = from_net(gnio_listener_close(listener));
  if (result != GHSRV_OK) { // it is open still
    (void)GCU_MUTEX_LOCK(server->lock);
    r->net = listener;
    r->given_back = 0;
    (void)GCU_MUTEX_UNLOCK(server->lock);
  }
  give_back(server, r);
  call_done(server);
  return result;
}

// For tests: run by a stop that has asked everything of the server, before its
// last use of it.
static void (*stop_returning)(void * user);
static void * stop_returning_user;

void ghsrv_server_test_stop_returning(void (*fn)(void * user), void * user) {
  stop_returning = fn;
  stop_returning_user = user;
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
    server->in_stop = 1;
  }
  // Read with the stop, so that a reload after it moves nothing of it.
  const uint64_t linger = server->timeouts.linger_ms;
  (void)GCU_MUTEX_UNLOCK(server->lock);
  if (!first) {
    // `net` ignores a second stop too; the first one's deadline stands.
    return GHSRV_OK;
  }
  // Told before `net` is asked to stop, while its loops still run: it is the
  // first thing the stop asks of the loop that tells it.
  GHSRV_EventFacts f;
  memset(&f, 0, sizeof f);
  f.kind = GHSRV_EVENT_STOP_BEGUN;
  f.drain_ms = drain_ms;
  ghsrv_events_tell_stop(&server->events, &f);
  // The sessions cancel at the drain deadline and close; `net` ends what is
  // still open (a lingering close, say) only after the linger has run. Kept
  // within the same bound, so that `net` adding it to its clock cannot
  // overflow either.
  uint64_t net_ms = drain_ms > UINT64_MAX - linger ? UINT64_MAX
                                                   : drain_ms + linger;
  if (net_ms > room) {
    net_ms = room;
  }
  const GHSRV_Result result =
      from_net(gnio_server_stop(server->net, net_ms));
  if (stop_returning != NULL) {
    stop_returning(stop_returning_user);
  }
  // The loops may have drained by now, and the thread that waited for them be
  // destroying the server: it waits for this, the last use.
  (void)GCU_MUTEX_LOCK(server->lock);
  server->in_stop = 0;
  (void)gcu_cond_broadcast(&server->stop_done);
  (void)GCU_MUTEX_UNLOCK(server->lock);
  return result;
}

static size_t held(GHSRV_Server * server) {
  size_t requests = gcu_atomic_size_load(&server->requests);
  size_t net_held = gnio_server_outstanding(server->net);
  // Reports still to give are, too, and count as themselves.
  requests += gcu_atomic_size_load(&server->observer.posted);
  // A TLS endpoint is the budget's memory too; a closed listener's is released
  // by on_closed, before `net` stops counting the listener.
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

// A destroy that is refused leaves the server as it was.
static void keep(GHSRV_Server * server) {
  (void)GCU_MUTEX_LOCK(server->lock);
  server->destroying = 0;
  (void)GCU_MUTEX_UNLOCK(server->lock);
}

GHSRV_Result ghsrv_server_destroy(
    GHSRV_Server * server, size_t * out_outstanding) {
  if (server == NULL) {
    return GHSRV_OK;
  }
  // A listen, a reload or a rotation running on another thread holds the
  // server: none begins once this goes ahead. So does a stop, until it has
  // returned; but the server can have drained under it, and whoever waited for
  // that is right to destroy it, so the rest of the stop, which waits for
  // nothing, is waited for here.
  (void)GCU_MUTEX_LOCK(server->lock);
  while (server->in_stop) {
    if (gcu_cond_wait(&server->stop_done, &server->lock) != 0) {
      break;
    }
  }
  size_t n = server->calls;
  server->destroying = n == 0;
  (void)GCU_MUTEX_UNLOCK(server->lock);
  // Counted here first: a request's memory is the budget's, and `net`
  // destroys the budget with the server, so `net` must never be asked
  // while a request lives.
  if (n == 0) {
    // The dialer's memory is the budget's, so it goes before the count; a
    // dial still being released is something held.
    n = ghsrv_revocation_quiesce(server->revocation);
  }
  if (n == 0 && server->early_store != NULL) {
    // Its entries are the budget's memory too. Should the destroy be
    // refused, the store is as new and refuses for as long as they would
    // have mattered.
    ghsrv_early_store_quiesce(server->early_store);
  }
  if (n == 0) {
    n = held(server);
  }
  if (n > 0) {
    keep(server);
    if (out_outstanding != NULL) {
      *out_outstanding = n;
    }
    return GHSRV_ERR_REFUSED;
  }
  GNIO_Result r = gnio_server_destroy(server->net, &n);
  if (r == GNIO_ERR_REFUSED) {
    // Something took a connection or a loop between the count and here.
    keep(server);
    if (out_outstanding != NULL) {
      *out_outstanding = n;
    }
    return GHSRV_ERR_REFUSED;
  }
  if (r != GNIO_OK) {
    // `net` found a block of its budget still live after this library
    // counted none: a defect here. `net` has already freed part of itself,
    // so the server must not be destroyed again; it is left, leaked, and
    // the result says so: no loop is left to tell of it.
    return GHSRV_ERR_INTERNAL;
  }
  GHSRV_ListenerRecord * l = server->listeners;
  while (l != NULL) {
    GHSRV_ListenerRecord * next = l->next;
    ghsrv_listener_free(l);
    l = next;
  }
  ghsrv_early_store_destroy(server->early_store);
  ghsrv_revocation_destroy(server->revocation);
  ghsrv_events_destroy(&server->events);
  (void)gcu_cond_destroy(&server->stop_done);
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
  st.websockets = gcu_atomic_size_load(&server->ws_open);
  st.websockets_accepted = gcu_atomic_size_load(&server->ws_accepted);
  st.early.accepted = gcu_atomic_size_load(&server->early_accepted);
  st.early.rejected = gcu_atomic_size_load(&server->early_rejected);
  st.early.replays_refused = gcu_atomic_size_load(&server->early_replays);
  st.early.store_full_refusals = gcu_atomic_size_load(&server->early_full);
  st.early.startup_refusals = gcu_atomic_size_load(&server->early_startup);
  st.early.clock_refusals = gcu_atomic_size_load(&server->early_clock);
  st.early.pressure_refusals = gcu_atomic_size_load(&server->early_pressure);
  (void)GCU_MUTEX_LOCK(server->lock);
  GHSRV_EarlyStore * const store = server->early_store;
  (void)GCU_MUTEX_UNLOCK(server->lock);
  st.early.store_entries =
      store != NULL ? ghsrv_early_store_entries(store) : 0;
  st.early.requests_deferred = gcu_atomic_size_load(&server->early_deferred);
  st.early.requests_run_early = gcu_atomic_size_load(&server->early_run);
  st.early.requests_too_early = gcu_atomic_size_load(&server->early_too_early);
  ghsrv_counts_read(&server->counts, &st.counts);
  *out = st;
  return GHSRV_OK;
}

GHSRV_Result ghsrv_stats_visit(
    GHSRV_Server * server, GHSRV_StatFn fn, void * user_data) {
  GHSRV_ServerStats st;
  if (fn == NULL || ghsrv_server_stats(server, &st) != GHSRV_OK) {
    return GHSRV_ERR_INVALID;
  }
  ghsrv_counts_visit(&st, fn, user_data);
  return GHSRV_OK;
}

GNIO_Server * ghsrv_server_net(GHSRV_Server * server) {
  return server == NULL ? NULL : server->net;
}
