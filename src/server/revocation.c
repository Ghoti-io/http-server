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
 * The server's revocation fetching (see revocation.h): the fetcher a TLS
 * listener's settings carry, a fetch core per loop, and the ports that join
 * the core to the dialer, the loop's timer and the budget.
 */

#include "revocation.h"

#include "../fetch/fetch.h"
#include "../observe/counts_internal.h"

#include <ghoti.io/cutil/atomic.h>
#include <ghoti.io/cutil/mutex.h>

#include <ghoti.io/net/clock.h>
#include <ghoti.io/net/conn.h>
#include <ghoti.io/net/dial.h>
#include <ghoti.io/net/server.h>

#include <ghoti.io/tls/conn.h>

#include <string.h>

#define SUSP_BUCKETS 256u

typedef struct LoopFetch LoopFetch;
typedef struct Dial Dial;
typedef struct Susp Susp;

struct GHSRV_Revocation {
  const GHSRV_Allocator * base;
  GNIO_Budget * budget;
  const GNIO_Allocator * budget_alloc;
  GHSRV_Limits limits;
  GHSRV_Timeouts timeouts;
  GHSRV_RevocationFetch policy;
  GHSRV_FetchAddrPolicy address_policy; ///< Read by the resolver; fixed.
  GCU_Resolver_Config resolver_config;
  int have_resolver_config;
  uint16_t resolve_port;
  GNIO_TlsFetcher fetcher;
  GCU_Atomic_Size bytes;   ///< Answer bytes being fetched, over every loop.
  GCU_Atomic_Size max_bytes; ///< Their cap, read by every loop.
  /** Over the dialer, the list of loops, and `limits`, `timeouts` and
   *  `generation`, which a reload changes. */
  GCU_MUTEX_T lock;
  uint64_t generation; ///< Counts the reloads.
  GNIO_Dialer * dialer;
  LoopFetch * loops;
  GHSRV_RevocationStats totals;
  GHSRV_ServerCounts * counts; ///< The server's; or NULL.
};

struct Dial {
  Dial * next;
  Dial * prev;
  LoopFetch * lf;
  GHSRV_FetchConn id;
  GNIO_Dial * dial;     ///< Live until on_dialed returns or a cancel succeeds.
  GNIO_Conn * conn;     ///< Live from on_open until on_end.
  int closed;           ///< The core closed it: nothing is reported again.
  int in_open;
  int guard;            ///< A call into the dialer is open: not freed under it.
};

struct Susp {
  Susp * next;
  LoopFetch * lf;
  GNIO_Conn * conn;
  GTLS_Conn * tls;
  GHSRV_FetchSusp * slot;
};

struct LoopFetch {
  LoopFetch * next;
  LoopFetch * prev;
  GHSRV_Revocation * rev;
  GCU_Loop * loop;
  GHSRV_Fetch * core;
  GCU_Loop_Op timer;
  int timer_in_flight;
  int timer_cancel_asked;
  uint64_t timer_at;
  /** The settings the core has: the generation they came with, and the one
   *  URL clock a dial is given. */
  uint64_t generation;
  uint64_t url_ms;
  Dial * dials;
  size_t ndials;
  size_t nsusp;
  Susp * susp[SUSP_BUCKETS];
  unsigned depth;
  GHSRV_FetchStats folded; ///< What of the core's counts the server has.
};

// ---- Time ---------------------------------------------------------------------

static uint64_t now_ms(void) {
  return gnio_clock_monotonic_ms(gnio_clock_system());
}

// ---- A loop's fetcher: lifetime --------------------------------------------------

static void lf_free(LoopFetch * lf) {
  GHSRV_Revocation * rev = lf->rev;
  (void)GCU_MUTEX_LOCK(rev->lock);
  GHSRV_FetchStats st = ghsrv_fetch_stats(lf->core);
  rev->totals.dials += st.dials;
  rev->totals.shared += st.shared;
  rev->totals.answered += st.answered;
  rev->totals.unavailable += st.unavailable;
  if (lf->prev != NULL) {
    lf->prev->next = lf->next;
  } else {
    rev->loops = lf->next;
  }
  if (lf->next != NULL) {
    lf->next->prev = lf->prev;
  }
  // Its memory goes back under the lock: with this loop off the list another
  // thread may find nothing left and destroy @p rev, and the server's budget
  // with it, as soon as the lock is let go.
  ghsrv_fetch_destroy(lf->core);
  gcu_allocator_free(rev->budget_alloc, lf);
  (void)GCU_MUTEX_UNLOCK(rev->lock);
}

static int lf_idle(const LoopFetch * lf) {
  if (lf->timer_in_flight || lf->ndials != 0 || lf->nsusp != 0) {
    return 0;
  }
  GHSRV_FetchStats st = ghsrv_fetch_stats(lf->core);
  return st.in_flight == 0 && st.queued == 0 && st.suspensions == 0;
}

static void timer_fired(GCU_Loop_Op * op, void * user);

// Keep the loop's timer at the core's next deadline.
static void lf_arm(LoopFetch * lf) {
  const uint64_t next = ghsrv_fetch_next_deadline(lf->core);
  if (next == GHSRV_DEADLINE_NONE) {
    if (lf->timer_in_flight && !lf->timer_cancel_asked) {
      lf->timer_cancel_asked =
          gcu_loop_timer_cancel(lf->loop, &lf->timer) == GCU_LOOP_OK;
    }
    return;
  }
  if (!lf->timer_in_flight) {
    const uint64_t now = now_ms();
    const uint64_t delay = next > now ? next - now : 0;
    if (gcu_loop_timer_start(lf->loop, &lf->timer, delay) == GCU_LOOP_OK) {
      lf->timer_in_flight = 1;
      lf->timer_cancel_asked = 0;
      lf->timer_at = next;
    }
    return;
  }
  if (lf->timer_at > next && !lf->timer_cancel_asked) {
    // Due sooner than the timer fires: cancel it and start it again from the
    // callback, which the cancel makes certain.
    lf->timer_cancel_asked =
        gcu_loop_timer_cancel(lf->loop, &lf->timer) == GCU_LOOP_OK;
  }
}

// Gives the server what the core has counted since it was last given any.
static void lf_fold(LoopFetch * lf) {
  GHSRV_ServerCounts * to = lf->rev->counts;
  if (to == NULL) {
    return;
  }
  const GHSRV_FetchStats now = ghsrv_fetch_stats(lf->core);
  const GHSRV_FetchStats * was = &lf->folded;
  ghsrv_counts_add(&to->revocation_asked, now.asked - was->asked);
  ghsrv_counts_add(&to->revocation_ended[GHSRV_REVOCATION_ANSWERED],
      now.answered - was->answered);
  ghsrv_counts_add(&to->revocation_ended[GHSRV_REVOCATION_UNAVAILABLE],
      now.unavailable - was->unavailable);
  ghsrv_counts_add(&to->revocation_ended[GHSRV_REVOCATION_ABANDONED],
      now.abandoned - was->abandoned);
  ghsrv_counts_add(&to->revocation_dials, now.dials - was->dials);
  ghsrv_counts_add(&to->revocation_shared, now.shared - was->shared);
  ghsrv_counts_add(&to->timeouts[GHSRV_TIMEOUT_REVOCATION_FETCH],
      now.late - was->late);
  ghsrv_counts_add(&to->timeouts[GHSRV_TIMEOUT_REVOCATION_URL],
      now.urls_late - was->urls_late);
  lf->folded = now;
}

static void lf_enter(LoopFetch * lf) {
  lf->depth++;
}

// The outermost call out of the fetcher re-arms the timer and frees a loop's
// fetcher that has nothing left to do; @p lf is not used after it.
static void lf_leave(LoopFetch * lf) {
  if (--lf->depth != 0) {
    return;
  }
  lf_fold(lf);
  lf_arm(lf);
  if (lf_idle(lf)) {
    lf_free(lf);
  }
}

static void timer_fired(GCU_Loop_Op * op, void * user) {
  LoopFetch * lf = user;
  const int ran = op->result.status == GCU_LOOP_OK;
  lf->timer_in_flight = 0;
  lf->timer_cancel_asked = 0;
  lf_enter(lf);
  if (ran) {
    ghsrv_fetch_tick(lf->core, now_ms());
  }
  lf_leave(lf);
}

// ---- Ports: the budget, the calendar --------------------------------------------

static int port_charge(void * ctx, size_t bytes) {
  LoopFetch * lf = ctx;
  GHSRV_Revocation * rev = lf->rev;
  const size_t before = gcu_atomic_size_fetch_add(&rev->bytes, bytes);
  const size_t cap = gcu_atomic_size_load(&rev->max_bytes);
  if (before > cap || bytes > cap - before) {
    (void)gcu_atomic_size_fetch_sub(&rev->bytes, bytes);
    return 1;
  }
  return 0;
}

static void port_release(void * ctx, size_t bytes) {
  LoopFetch * lf = ctx;
  (void)gcu_atomic_size_fetch_sub(&lf->rev->bytes, bytes);
}

static int port_pressed(void * ctx) {
  LoopFetch * lf = ctx;
  return gnio_budget_pressed(lf->rev->budget) ? 1 : 0;
}

static int64_t port_wall(void * ctx) {
  (void)ctx;
  return gnio_clock_unix_s(gnio_clock_system());
}

// ---- Ports: the dialer ----------------------------------------------------------

static void dial_unlink(Dial * d) {
  LoopFetch * lf = d->lf;
  if (d->prev != NULL) {
    d->prev->next = d->next;
  } else {
    lf->dials = d->next;
  }
  if (d->next != NULL) {
    d->next->prev = d->prev;
  }
  lf->ndials--;
}

// A dial that has nothing live is freed. The loop's fetcher may be freed with
// it, so this is called only as the last thing a callback does.
static void dial_settle(Dial * d) {
  if (d->dial != NULL || d->conn != NULL || d->in_open || d->guard != 0) {
    return;
  }
  LoopFetch * lf = d->lf;
  dial_unlink(d);
  gcu_allocator_free(lf->rev->budget_alloc, d);
}

static void on_open(GNIO_Conn * conn, void * ctx) {
  Dial * d = ctx;
  LoopFetch * lf = d->lf;
  d->conn = conn;
  if (d->closed) {
    return;
  }
  lf_enter(lf);
  d->in_open = 1;
  ghsrv_fetch_connected(lf->core, now_ms(), d->id);
  d->in_open = 0;
  lf_leave(lf);
}

static void on_data(GNIO_Conn * conn, void * ctx, const uint8_t * data,
    size_t len) {
  (void)conn;
  Dial * d = ctx;
  if (d->closed) {
    return;
  }
  LoopFetch * lf = d->lf;
  lf_enter(lf);
  d->guard++;
  ghsrv_fetch_data(lf->core, now_ms(), d->id, data, len);
  d->guard--;
  lf_leave(lf);
}

static void on_read_eof(GNIO_Conn * conn, void * ctx) {
  (void)conn;
  Dial * d = ctx;
  if (d->closed) {
    return;
  }
  LoopFetch * lf = d->lf;
  lf_enter(lf);
  d->guard++;
  ghsrv_fetch_eof(lf->core, now_ms(), d->id);
  d->guard--;
  lf_leave(lf);
}

static void on_end(GNIO_Conn * conn, void * ctx, GNIO_EndReason reason) {
  (void)reason;
  Dial * d = ctx;
  LoopFetch * lf = d->lf;
  d->conn = NULL;
  lf_enter(lf);
  if (!d->closed) {
    // An end the core did not ask for: a reset, a failed transport. A clean
    // end after the peer's close was reported is a connection the core has
    // finished with, and finds nothing.
    d->closed = 1;
    d->guard++;
    ghsrv_fetch_failed(lf->core, now_ms(), d->id);
    d->guard--;
  }
  dial_settle(d);
  lf_leave(lf);
  // The connection is the dialer's caller's: destroyed here, freed when the
  // call into it returns.
  gnio_conn_destroy(conn);
}

static void on_dialed(void * user, GNIO_Dial * dial, GNIO_Result result,
    GNIO_Conn * conn, const GNIO_DialReport * report) {
  (void)dial;
  (void)conn;
  (void)report;
  Dial * d = user;
  LoopFetch * lf = d->lf;
  d->dial = NULL;
  lf_enter(lf);
  if (result != GNIO_OK && !d->closed) {
    d->closed = 1;
    d->guard++;
    ghsrv_fetch_failed(lf->core, now_ms(), d->id);
    d->guard--;
  }
  dial_settle(d);
  lf_leave(lf);
}

static GHSRV_Result dialer_ensure(GHSRV_Revocation * rev, GNIO_Dialer ** out) {
  (void)GCU_MUTEX_LOCK(rev->lock);
  GHSRV_Result result = GHSRV_OK;
  if (rev->dialer == NULL) {
    GNIO_Resolver resolver;
    result = ghsrv_revocation_resolver(rev->budget_alloc,
        rev->have_resolver_config ? &rev->resolver_config : NULL,
        &rev->address_policy, rev->resolve_port, &resolver);
    if (result == GHSRV_OK) {
      GNIO_DialerConfig dc;
      gnio_dialer_config_default(&dc);
      dc.resolver = &resolver;
      dc.own_resolver = true;
      dc.budget = rev->budget;
      dc.clock = gnio_clock_system();
      GNIO_Result r = gnio_dialer_create(&dc, &rev->dialer);
      if (r != GNIO_OK) {
        resolver.destroy(resolver.ctx);
        result = r == GNIO_ERR_OOM ? GHSRV_ERR_OOM : GHSRV_ERR_INTERNAL;
      }
    }
  }
  *out = rev->dialer;
  (void)GCU_MUTEX_UNLOCK(rev->lock);
  return result;
}

static GHSRV_Result port_open(void * ctx, const char * host, size_t host_len,
    int ipv6, uint16_t port, GHSRV_FetchConn conn, void ** out_handle) {
  LoopFetch * lf = ctx;
  GNIO_Dialer * dialer = NULL;
  GHSRV_Result result = dialer_ensure(lf->rev, &dialer);
  if (result != GHSRV_OK) {
    return result;
  }
  char name[GHSRV_FETCH_HOST_MAX + 3];
  size_t n = 0;
  if (host_len > GHSRV_FETCH_HOST_MAX) {
    return GHSRV_ERR_INVALID;
  }
  if (ipv6) {
    name[n++] = '[';
  }
  memcpy(name + n, host, host_len);
  n += host_len;
  if (ipv6) {
    name[n++] = ']';
  }
  Dial * d = gcu_allocator_calloc(lf->rev->budget_alloc, 1, sizeof *d);
  if (d == NULL) {
    return GHSRV_ERR_OOM;
  }
  d->lf = lf;
  d->id = conn;
  GNIO_DialOptions o;
  memset(&o, 0, sizeof o);
  o.handler.on_open = on_open;
  o.handler.on_data = on_data;
  o.handler.on_read_eof = on_read_eof;
  o.handler.on_end = on_end;
  o.ctx = d;
  o.on_dialed = on_dialed;
  o.user = d;
  o.dial_ms = lf->url_ms;
  // Linked first: a dial that completes at once is told from the loop, and
  // never from inside this call, but the record is the loop's from here on.
  d->next = lf->dials;
  if (lf->dials != NULL) {
    lf->dials->prev = d;
  }
  lf->dials = d;
  lf->ndials++;
  GNIO_Result r = gnio_dial_name(dialer, lf->loop, name, n, port, &o, &d->dial);
  if (r != GNIO_OK) {
    d->dial = NULL;
    dial_unlink(d);
    gcu_allocator_free(lf->rev->budget_alloc, d);
    return r == GNIO_ERR_OOM ? GHSRV_ERR_OOM
        : r == GNIO_ERR_LIMIT ? GHSRV_ERR_LIMIT
        : r == GNIO_ERR_REFUSED ? GHSRV_ERR_REFUSED
                                : GHSRV_ERR_IO;
  }
  *out_handle = d;
  return GHSRV_OK;
}

static GHSRV_Result port_write(
    void * ctx, void * handle, const uint8_t * data, size_t len) {
  (void)ctx;
  Dial * d = handle;
  if (d->conn == NULL || d->closed) {
    return GHSRV_ERR_IO;
  }
  return gnio_conn_write(d->conn, data, len) == GNIO_OK ? GHSRV_OK
                                                        : GHSRV_ERR_IO;
}

static void port_close(void * ctx, void * handle) {
  (void)ctx;
  Dial * d = handle;
  if (d->closed) {
    return;
  }
  d->closed = 1;
  // Nothing is reported after this, so what is still live is ended: a dial
  // not yet told is canceled (its connection, if the connect completed, is
  // ended with it), and a connection is closed. The record is freed when its
  // last live part has ended, which may be inside these calls, after the
  // callback that made this one returns, or, for a dial canceled before any
  // connection, here: `net` reports nothing of a canceled dial, so there is
  // no callback to free the record, and it would stay (and with it the loop's
  // fetcher) for ever.
  d->guard++;
  if (d->dial != NULL) {
    GNIO_Dial * dial = d->dial;
    d->dial = NULL;
    (void)gnio_dial_cancel(dial);
  }
  if (d->conn != NULL) {
    (void)gnio_conn_close(d->conn, GNIO_END_LOCAL);
  }
  d->guard--;
  dial_settle(d);
}

// ---- The fetcher's face on a suspended handshake -----------------------------------

static size_t hash_conn(const GNIO_Conn * conn) {
  uintptr_t p = (uintptr_t)conn;
  p ^= p >> 17;
  p *= 0x9e3779b97f4a7c15ull >> (sizeof(uintptr_t) == 4 ? 32 : 0);
  return (size_t)(p >> 5) % SUSP_BUCKETS;
}

static void susp_add(LoopFetch * lf, Susp * s) {
  const size_t b = hash_conn(s->conn);
  s->next = lf->susp[b];
  lf->susp[b] = s;
  lf->nsusp++;
}

static int susp_remove(LoopFetch * lf, Susp * s) {
  Susp ** at = &lf->susp[hash_conn(s->conn)];
  while (*at != NULL) {
    if (*at == s) {
      *at = s->next;
      lf->nsusp--;
      return 1;
    }
    at = &(*at)->next;
  }
  return 0;
}

static Susp * susp_find(LoopFetch * lf, const GNIO_Conn * conn) {
  Susp * s = lf->susp[hash_conn(conn)];
  while (s != NULL && s->conn != conn) {
    s = s->next;
  }
  return s;
}

static void host_wanted(
    void * ctx, const GTLS_RevocationWant ** wants, size_t * count) {
  Susp * s = ctx;
  *wants = NULL;
  *count = 0;
  if (gtls_conn_revocation_wanted(s->tls, wants, count) != GTLS_OK) {
    *wants = NULL;
    *count = 0;
  }
}

static GHSRV_Result host_answer(void * ctx, size_t index, unsigned kind,
    const void * der, size_t len) {
  Susp * s = ctx;
  switch (gtls_conn_revocation_answer(s->tls, index, kind, der, len)) {
  case GTLS_OK:
    return GHSRV_OK;
  case GTLS_ERR_OOM:
    return GHSRV_ERR_OOM;
  default:
    return GHSRV_ERR_LIMIT;
  }
}

static void host_unavailable(void * ctx, size_t index) {
  Susp * s = ctx;
  (void)gtls_conn_revocation_unavailable(s->tls, index);
}

static void host_resume(void * ctx, int64_t now) {
  (void)now; // net resumes at its own clock's second
  Susp * s = ctx;
  LoopFetch * lf = s->lf;
  GNIO_Conn * conn = s->conn;
  // Out of the table before the handshake goes on: the suspension is over,
  // and a connection that fails in the resume is never asked for its
  // cancel.
  (void)susp_remove(lf, s);
  gcu_allocator_free(lf->rev->budget_alloc, s);
  (void)gnio_conn_tls_resume(conn);
}

static int host_allow(void * ctx, const char * host, size_t len, unsigned port) {
  Susp * s = ctx;
  const GHSRV_RevocationFetch * p = &s->lf->rev->policy;
  return p->allow == NULL || p->allow(p->allow_user, host, len, port) != 0;
}

// A handshake that cannot be fetched for: every want is unavailable, and it
// goes on.
static void give_up(
    GHSRV_Revocation * rev, GNIO_Conn * conn, GTLS_Conn * tls) {
  const GTLS_RevocationWant * wants = NULL;
  size_t count = 0;
  if (gtls_conn_revocation_wanted(tls, &wants, &count) == GTLS_OK) {
    for (size_t i = 0; i < count; i++) {
      if (wants[i].state == GTLS_FETCH_NONE) {
        if (rev->counts != NULL) {
          ghsrv_counts_add(&rev->counts->revocation_asked, 1);
          ghsrv_counts_add(
              &rev->counts->revocation_ended[GHSRV_REVOCATION_UNAVAILABLE], 1);
        }
        (void)gtls_conn_revocation_unavailable(tls, i);
      }
    }
  }
  (void)gnio_conn_tls_resume(conn);
}

static LoopFetch * lf_find(GHSRV_Revocation * rev, GCU_Loop * loop) {
  (void)GCU_MUTEX_LOCK(rev->lock);
  LoopFetch * lf = rev->loops;
  while (lf != NULL && lf->loop != loop) {
    lf = lf->next;
  }
  (void)GCU_MUTEX_UNLOCK(rev->lock);
  return lf;
}

static LoopFetch * lf_make(GHSRV_Revocation * rev, GCU_Loop * loop) {
  LoopFetch * lf = gcu_allocator_calloc(rev->budget_alloc, 1, sizeof *lf);
  if (lf == NULL) {
    return NULL;
  }
  lf->rev = rev;
  lf->loop = loop;
  gcu_loop_op_init(&lf->timer, timer_fired, lf);
  GHSRV_FetchConfig fc;
  memset(&fc, 0, sizeof fc);
  (void)GCU_MUTEX_LOCK(rev->lock);
  fc.limits = rev->limits;
  fc.timeouts = rev->timeouts;
  lf->generation = rev->generation;
  (void)GCU_MUTEX_UNLOCK(rev->lock);
  lf->url_ms = fc.timeouts.revocation_url_ms;
  fc.allocator = rev->budget_alloc;
  fc.address_policy = rev->policy.address_policy;
  fc.ports.ctx = lf;
  fc.ports.open = port_open;
  fc.ports.write = port_write;
  fc.ports.close = port_close;
  fc.ports.charge = port_charge;
  fc.ports.release = port_release;
  fc.ports.pressed = port_pressed;
  fc.ports.wall = port_wall;
  if (ghsrv_fetch_create(&fc, &lf->core) != GHSRV_OK) {
    gcu_allocator_free(rev->budget_alloc, lf);
    return NULL;
  }
  (void)GCU_MUTEX_LOCK(rev->lock);
  lf->next = rev->loops;
  if (rev->loops != NULL) {
    rev->loops->prev = lf;
  }
  rev->loops = lf;
  (void)GCU_MUTEX_UNLOCK(rev->lock);
  return lf;
}

// Gives a loop's core the settings a reload has made since it last looked,
// on its own loop, before the suspension that is to be the first under them.
static void lf_refresh(LoopFetch * lf) {
  GHSRV_Revocation * rev = lf->rev;
  (void)GCU_MUTEX_LOCK(rev->lock);
  if (lf->generation != rev->generation &&
      ghsrv_fetch_configure(lf->core, &rev->limits, &rev->timeouts) ==
          GHSRV_OK) {
    lf->generation = rev->generation;
    lf->url_ms = rev->timeouts.revocation_url_ms;
  }
  (void)GCU_MUTEX_UNLOCK(rev->lock);
}

// The loop a connection runs on, read off the connection itself: never from
// the thread, which may run more than one loop.
static GCU_Loop * conn_loop(const GNIO_Conn * conn) {
  const GNIO_ConnInfo * info = gnio_conn_info(conn);
  return info == NULL ? NULL : gnio_loop_cutil(info->loop);
}

static void fetcher_start(void * ctx, GNIO_Conn * conn, GTLS_Conn * tls) {
  GHSRV_Revocation * rev = ctx;
  GCU_Loop * loop = conn_loop(conn);
  if (loop == NULL) {
    give_up(rev, conn, tls);
    return;
  }
  LoopFetch * lf = lf_find(rev, loop);
  if (lf == NULL) {
    lf = lf_make(rev, loop);
  } else {
    lf_refresh(lf);
  }
  Susp * s = lf == NULL
      ? NULL
      : gcu_allocator_calloc(rev->budget_alloc, 1, sizeof *s);
  if (s == NULL) {
    if (lf != NULL && lf_idle(lf)) {
      lf_free(lf);
    }
    give_up(rev, conn, tls);
    return;
  }
  s->lf = lf;
  s->conn = conn;
  s->tls = tls;
  susp_add(lf, s);
  GHSRV_FetchHost host;
  memset(&host, 0, sizeof host);
  host.ctx = s;
  host.wanted = host_wanted;
  host.answer = host_answer;
  host.unavailable = host_unavailable;
  host.resume = host_resume;
  host.allow = rev->policy.allow != NULL ? host_allow : NULL;
  lf_enter(lf);
  // The core resumes the handshake from inside this call when there is
  // nothing to fetch, and frees `s` then.
  (void)ghsrv_fetch_begin(lf->core, now_ms(), &host, &s->slot);
  lf_leave(lf);
}

static void fetcher_cancel(void * ctx, GNIO_Conn * conn, GTLS_Conn * tls) {
  (void)tls;
  GHSRV_Revocation * rev = ctx;
  GCU_Loop * loop = conn_loop(conn);
  LoopFetch * lf = loop == NULL ? NULL : lf_find(rev, loop);
  if (lf == NULL) {
    return;
  }
  Susp * s = susp_find(lf, conn);
  if (s == NULL) {
    return;
  }
  (void)susp_remove(lf, s);
  lf_enter(lf);
  ghsrv_fetch_cancel(lf->core, now_ms(), &s->slot);
  gcu_allocator_free(rev->budget_alloc, s);
  lf_leave(lf);
}

// ---- The interface --------------------------------------------------------------

GHSRV_Result ghsrv_revocation_create(
    const GHSRV_RevocationParams * params, GHSRV_Revocation ** out) {
  if (params == NULL || out == NULL || params->base == NULL ||
      params->budget == NULL) {
    return GHSRV_ERR_INVALID;
  }
  GHSRV_Revocation * rev = gcu_allocator_calloc(params->base, 1, sizeof *rev);
  if (rev == NULL) {
    return GHSRV_ERR_OOM;
  }
  rev->base = params->base;
  rev->budget = params->budget;
  rev->counts = params->counts;
  rev->budget_alloc = gnio_budget_allocator(params->budget);
  rev->limits = params->limits;
  rev->timeouts = params->timeouts;
  rev->policy = params->policy;
  rev->address_policy = params->policy.address_policy;
  rev->resolve_port = params->resolve_port;
  if (params->resolver_config != NULL) {
    rev->resolver_config = *params->resolver_config;
    rev->have_resolver_config = 1;
  }
  rev->fetcher.ctx = rev;
  rev->fetcher.start = fetcher_start;
  rev->fetcher.cancel = fetcher_cancel;
  gcu_atomic_size_init(&rev->bytes, 0);
  gcu_atomic_size_init(
      &rev->max_bytes, params->limits.revocation_max_bytes_in_flight);
  if (GCU_MUTEX_CREATE(rev->lock) != 0) {
    gcu_allocator_free(rev->base, rev);
    return GHSRV_ERR_OOM;
  }
  *out = rev;
  return GHSRV_OK;
}

void ghsrv_revocation_configure(GHSRV_Revocation * rev,
    const GHSRV_Limits * limits, const GHSRV_Timeouts * timeouts) {
  (void)GCU_MUTEX_LOCK(rev->lock);
  rev->limits = *limits;
  rev->timeouts = *timeouts;
  rev->generation++;
  gcu_atomic_size_store(
      &rev->max_bytes, limits->revocation_max_bytes_in_flight);
  (void)GCU_MUTEX_UNLOCK(rev->lock);
}

void ghsrv_revocation_destroy(GHSRV_Revocation * rev) {
  if (rev == NULL) {
    return;
  }
  if (rev->dialer != NULL) {
    (void)gnio_dialer_destroy(rev->dialer, NULL);
  }
  (void)GCU_MUTEX_DESTROY(rev->lock);
  gcu_allocator_free(rev->base, rev);
}

const GNIO_TlsFetcher * ghsrv_revocation_fetcher(const GHSRV_Revocation * rev) {
  return rev == NULL ? NULL : &rev->fetcher;
}

size_t ghsrv_revocation_outstanding(GHSRV_Revocation * rev) {
  size_t n = 0;
  (void)GCU_MUTEX_LOCK(rev->lock);
  for (const LoopFetch * lf = rev->loops; lf != NULL; lf = lf->next) {
    n++;
  }
  if (rev->dialer != NULL) {
    n += gnio_dialer_outstanding(rev->dialer);
  }
  (void)GCU_MUTEX_UNLOCK(rev->lock);
  return n;
}

const void * ghsrv_revocation_test_loop(GHSRV_Revocation * rev) {
  (void)GCU_MUTEX_LOCK(rev->lock);
  const void * lf = rev->loops;
  (void)GCU_MUTEX_UNLOCK(rev->lock);
  return lf;
}

size_t ghsrv_revocation_quiesce(GHSRV_Revocation * rev) {
  if (rev == NULL) {
    return 0;
  }
  size_t left = 0;
  (void)GCU_MUTEX_LOCK(rev->lock);
  for (const LoopFetch * lf = rev->loops; lf != NULL; lf = lf->next) {
    left++;
  }
  if (left == 0 && rev->dialer != NULL) {
    size_t out = 0;
    if (gnio_dialer_destroy(rev->dialer, &out) == GNIO_OK) {
      rev->dialer = NULL;
    } else {
      left = out > 0 ? out : 1;
    }
  }
  (void)GCU_MUTEX_UNLOCK(rev->lock);
  return left;
}

GHSRV_RevocationStats ghsrv_revocation_stats(GHSRV_Revocation * rev) {
  (void)GCU_MUTEX_LOCK(rev->lock);
  GHSRV_RevocationStats st = rev->totals;
  for (const LoopFetch * lf = rev->loops; lf != NULL; lf = lf->next) {
    GHSRV_FetchStats f = ghsrv_fetch_stats(lf->core);
    st.loops++;
    st.suspended += lf->nsusp;
    st.dials += f.dials;
    st.shared += f.shared;
    st.answered += f.answered;
    st.unavailable += f.unavailable;
  }
  (void)GCU_MUTEX_UNLOCK(rev->lock);
  st.bytes = gcu_atomic_size_load(&rev->bytes);
  return st;
}
