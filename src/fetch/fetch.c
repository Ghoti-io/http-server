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
 * The revocation fetcher's core (fetch.h). One writer: everything here runs
 * on its loop's thread, from a call by the caller, and a host callback may
 * call back in (to cancel its suspension, for one), which every walk below
 * allows for by taking what it needs off the lists before it calls out.
 */


#include <ghoti.io/http-server/macros.h>

#include "fetch.h"

#include "../engine/engine_internal.h"

#include <ghoti.io/certificate/revocation.h>
#include <ghoti.io/cutil/allocator.h>

#include <string.h>

typedef struct Want Want;
typedef struct Fetch Fetch;

typedef enum { W_IDLE = 0, W_QUEUED, W_FETCHING, W_CLOSED } WantState;

// How the table of live fetches by connection id is hashed.
#define FETCH_BUCKETS 64u

struct Want {
  GHSRV_FetchSusp * s;
  size_t index;
  const GTLS_RevocationWant * w;
  size_t url_i;          // the next URL of the want to consider
  size_t tried;          // URLs attempted
  WantState state;
  // The URL being attempted, or waited for.
  size_t cand;
  GHSRV_FetchKind cand_kind;
  Fetch * f;
  Want * wnext, * wprev; // the fetch's waiters
  Want * qnext, * qprev; // the queue
  int inq;               // on the queue
  // This want's own clock for the URL it is attempting, from the moment it
  // was attached to a fetch (its own dial, or a fetch it joined).
  uint64_t uclock;
  Want * cnext, * cprev; // the clock list, oldest first
  int inclock;
};

struct Fetch {
  uint64_t id;           // what the ports call this connection; never reused
  GHSRV_Fetch * core;
  Fetch * next, * prev;  // the fetches in flight
  Fetch * hnext;         // the table by id
  char * url;
  size_t url_len;
  GHSRV_FetchKind kind;
  uint8_t * req;
  size_t req_len;
  size_t bound;
  int nonce;
  GHSRV_Engine * engine;
  void * handle;
  int connected;
  // The port is inside open(): what it reports there is held and acted on
  // when open() has returned and the handle is known.
  int dialing;
  int pend_connected;
  int pend_failed;
  int pend_bad;          // bytes or an end before open() returned
  Want * waiters;
  size_t waiter_count;
  uint8_t * buf;
  size_t len, cap;
  int seen_100;
  unsigned interim;      // interim heads skipped
  int status_ok;
  int delivering;
  int done;
};

struct GHSRV_FetchSusp {
  GHSRV_Fetch * core;
  GHSRV_FetchHost host;
  GHSRV_FetchSusp ** slot;
  Want * wants;
  size_t count;
  size_t active;         // wants attached to a fetch now
  uint64_t deadline;
  int resumed;
  int busy;
  int dead;
  GHSRV_FetchSusp * next, * prev;   // the suspensions, oldest (soonest due) first
};

struct GHSRV_Fetch {
  GHSRV_FetchConfig cfg;
  const GHSRV_Allocator * a;
  Fetch * fetches;
  Fetch * table[FETCH_BUCKETS];
  uint64_t next_id;
  size_t nfetch;
  Want * qhead, * qtail;
  size_t nqueue;
  GHSRV_FetchSusp * shead, * stail;
  size_t nsusp;
  Want * chead, * ctail;
  size_t bytes;
  GHSRV_FetchStats st;
  uint64_t clock;        // the latest time any call was given
  int draining;
  int retry;             // the queue is waiting on the budget
  uint64_t retry_at;
};

static void advance(Want * w, uint64_t now);
static void fetch_fail(Fetch * f, uint64_t now);
static void drain_queue(GHSRV_Fetch * c, uint64_t now);

// The time a call is given never runs backward, so that the lists of
// deadlines, which are appended to, stay in order.
static uint64_t mono(GHSRV_Fetch * c, uint64_t now) {
  if (now < c->clock) {
    return c->clock;
  }
  c->clock = now;
  return now;
}

// ---------------------------------------------------------------- lifetime

static void susp_free(GHSRV_FetchSusp * s) {
  gcu_allocator_free(s->core->a, s->wants);
  gcu_allocator_free(s->core->a, s);
}

static void susp_unref(GHSRV_FetchSusp * s) {
  s->busy--;
  if (s->busy == 0 && s->dead) {
    susp_free(s);
  }
}

static void susp_unlink(GHSRV_FetchSusp * s) {
  GHSRV_Fetch * c = s->core;
  if (s->prev) {
    s->prev->next = s->next;
  } else {
    c->shead = s->next;
  }
  if (s->next) {
    s->next->prev = s->prev;
  } else {
    c->stail = s->prev;
  }
  s->next = s->prev = NULL;
  c->nsusp--;
  if (s->slot) {
    *s->slot = NULL;
    s->slot = NULL;
  }
}

// A suspension is over: out of the list, its slot cleared, freed when no
// callback of ours is still on the stack for it.
static void susp_end(GHSRV_FetchSusp * s) {
  if (s->dead) {
    return;
  }
  susp_unlink(s);
  s->dead = 1;
  if (s->busy == 0) {
    susp_free(s);
  }
}

static void clock_unlink(Want * w) {
  GHSRV_Fetch * c = w->s->core;
  if (!w->inclock) {
    return;
  }
  w->inclock = 0;
  if (w->cprev) {
    w->cprev->cnext = w->cnext;
  } else {
    c->chead = w->cnext;
  }
  if (w->cnext) {
    w->cnext->cprev = w->cprev;
  } else {
    c->ctail = w->cprev;
  }
  w->cnext = w->cprev = NULL;
}

// Every URL a want attempts gets the whole of `revocation_url_ms` from the
// moment the want is attached to it, so a want that joins a fetch that is
// already running has its own time and not what is left of the first one's.
static void clock_link(Want * w, uint64_t now) {
  GHSRV_Fetch * c = w->s->core;
  w->uclock = now + c->cfg.timeouts.revocation_url_ms;
  w->inclock = 1;
  // In order of the deadlines. A new want's is the latest unless the span
  // has been shortened since (ghsrv_fetch_configure()).
  Want * before = c->ctail;
  while (before != NULL && before->uclock > w->uclock) {
    before = before->cprev;
  }
  w->cprev = before;
  w->cnext = before != NULL ? before->cnext : c->chead;
  if (w->cnext != NULL) {
    w->cnext->cprev = w;
  } else {
    c->ctail = w;
  }
  if (before != NULL) {
    before->cnext = w;
  } else {
    c->chead = w;
  }
}

static void waiter_unlink(Want * w) {
  Fetch * f = w->f;
  if (f == NULL) {
    return;
  }
  clock_unlink(w);
  if (w->wprev) {
    w->wprev->wnext = w->wnext;
  } else {
    f->waiters = w->wnext;
  }
  if (w->wnext) {
    w->wnext->wprev = w->wprev;
  }
  w->wnext = w->wprev = NULL;
  f->waiter_count--;
  w->s->active--;
  w->f = NULL;
}

static void queue_unlink(Want * w) {
  GHSRV_Fetch * c = w->s->core;
  if (!w->inq) {
    return;
  }
  w->inq = 0;
  if (w->qprev) {
    w->qprev->qnext = w->qnext;
  } else {
    c->qhead = w->qnext;
  }
  if (w->qnext) {
    w->qnext->qprev = w->qprev;
  } else {
    c->qtail = w->qprev;
  }
  w->qnext = w->qprev = NULL;
  c->nqueue--;
}

static Fetch * fetch_lookup(GHSRV_Fetch * c, uint64_t id) {
  for (Fetch * f = c->table[id % FETCH_BUCKETS]; f != NULL; f = f->hnext) {
    if (f->id == id) {
      return f;
    }
  }
  return NULL;
}

static void fetch_unlink(Fetch * f) {
  GHSRV_Fetch * c = f->core;
  if (f->prev) {
    f->prev->next = f->next;
  } else {
    c->fetches = f->next;
  }
  if (f->next) {
    f->next->prev = f->prev;
  }
  f->next = f->prev = NULL;
  c->nfetch--;
}

// Everything a fetch holds, given back. The fetch is already off the list.
// Its id leaves the table here, so that an event the port reports for it
// from now on finds nothing.
static void fetch_free(Fetch * f) {
  GHSRV_Fetch * c = f->core;
  for (Fetch ** p = &c->table[f->id % FETCH_BUCKETS]; *p != NULL;
       p = &(*p)->hnext) {
    if (*p == f) {
      *p = f->hnext;
      break;
    }
  }
  if (f->handle) {
    c->cfg.ports.close(c->cfg.ports.ctx, f->handle);
    f->handle = NULL;
  }
  ghsrv_engine_destroy(f->engine);
  if (f->cap) {
    c->bytes -= f->cap;
    c->cfg.ports.release(c->cfg.ports.ctx, f->cap);
  }
  gcu_allocator_free(c->a, f->buf);
  gcu_allocator_free(c->a, f->url);
  gcu_allocator_free(c->a, f->req);
  gcu_allocator_free(c->a, f);
}

// A fetch no waiter wants is closed at once: 1 when it was. Not while it is
// delivering: its waiters are being walked, and the walk frees it.
static int fetch_drop_if_unwanted(Fetch * f) {
  if (f->waiter_count == 0 && !f->delivering) {
    fetch_unlink(f);
    fetch_free(f);
    return 1;
  }
  return 0;
}

// The same, and what waited for the slot is admitted.
static void fetch_release_if_unwanted(Fetch * f, uint64_t now) {
  GHSRV_Fetch * c = f->core;
  if (fetch_drop_if_unwanted(f)) {
    drain_queue(c, now);
  }
}

// ------------------------------------------------------------ closing wants

static void maybe_resume(GHSRV_FetchSusp * s) {
  if (s->dead || s->resumed) {
    return;
  }
  for (size_t i = 0; i < s->count; i++) {
    if (s->wants[i].state != W_CLOSED) {
      return;
    }
  }
  s->resumed = 1;
  GHSRV_Fetch * c = s->core;
  const GHSRV_FetchHost host = s->host;
  s->busy++;
  susp_unlink(s);
  host.resume(host.ctx, c->cfg.ports.wall(c->cfg.ports.ctx));
  s->dead = 1;
  susp_unref(s);
}

static void want_detach(Want * w, uint64_t now) {
  Fetch * f = w->f;
  queue_unlink(w);
  waiter_unlink(w);
  if (f) {
    fetch_release_if_unwanted(f, now);
  }
}

static void want_unavailable(Want * w, uint64_t now) {
  GHSRV_FetchSusp * s = w->s;
  if (w->state == W_CLOSED || s->dead) {
    return;
  }
  want_detach(w, now);
  w->state = W_CLOSED;
  s->core->st.unavailable++;
  s->busy++;
  s->host.unavailable(s->host.ctx, w->index);
  maybe_resume(s);
  susp_unref(s);
}

// ------------------------------------------------------------------ fetches

static int same_bytes(const void * a, size_t an, const void * b, size_t bn) {
  return an == bn && (an == 0 || memcmp(a, b, an) == 0);
}

// The key is the exact URL, the kind, the exact request, and the bound on
// the answer: a want whose bound is smaller than the answer a fetch may
// bring does not join it, so no want is handed more than it asked for.
static Fetch * find_join(GHSRV_Fetch * c, const char * url, size_t url_len,
    GHSRV_FetchKind kind, const uint8_t * req, size_t req_len, size_t bound) {
  for (Fetch * f = c->fetches; f != NULL; f = f->next) {
    if (!f->nonce && !f->done && f->kind == kind && f->bound == bound &&
        same_bytes(f->url, f->url_len, url, url_len) &&
        same_bytes(f->req, f->req_len, req, req_len)) {
      return f;
    }
  }
  return NULL;
}

static void attach(Want * w, Fetch * f, uint64_t now) {
  w->f = f;
  w->wprev = NULL;
  w->wnext = f->waiters;
  if (f->waiters) {
    f->waiters->wprev = w;
  }
  f->waiters = w;
  f->waiter_count++;
  w->s->active++;
  w->state = W_FETCHING;
  clock_link(w, now);
}

// What a want's candidate URL asks, and the bound on the answer.
static size_t want_bound(const Want * w) {
  const GTLS_RevocationWant * t = w->w;
  if (w->cand_kind == GHSRV_FETCH_OCSP) {
    return t->max_ocsp_bytes;
  }
  size_t b = t->max_crl_bytes;
  if (b > w->s->core->cfg.limits.revocation_max_crl_bytes) {
    b = w->s->core->cfg.limits.revocation_max_crl_bytes;
  }
  return b;
}

// What the port reported from inside open(), now that it has returned: the
// request goes out on a connection that is up. Returns 0, or 1 when the URL
// failed.
static int fetch_connect(Fetch * f, uint64_t now_ms) {
  GHSRV_Fetch * c = f->core;
  f->connected = 1;
  size_t n = 0;
  const uint8_t * out = ghsrv_engine_output(f->engine, &n);
  if (n > 0 && c->cfg.ports.write(c->cfg.ports.ctx, f->handle, out, n) != GHSRV_OK) {
    return 1;
  }
  (void)ghsrv_engine_output_consume(f->engine, now_ms, n);
  return 0;
}

// The fetch in flight this want's candidate URL may join, if any. A want
// with a nonce joins nothing: the answer is for its request alone.
static Fetch * join_target(const Want * w) {
  GHSRV_Fetch * c = w->s->core;
  const GTLS_RevocationWant * t = w->w;
  if (t->nonce_len != 0) {
    return NULL;
  }
  const GTLS_RevocationUrl * u = &t->urls[w->cand];
  const uint8_t * req = w->cand_kind == GHSRV_FETCH_OCSP ? t->request : NULL;
  const size_t req_len = w->cand_kind == GHSRV_FETCH_OCSP ? t->request_len : 0;
  return find_join(c, u->url, u->len, w->cand_kind, req, req_len, want_bound(w));
}

typedef enum { ADMIT_ATTACHED, ADMIT_QUEUED, ADMIT_HELD, ADMIT_FAILED } Admit;

// A fetch that never got to be: not on the lists, never dialed.
static void fetch_abandon(Fetch * f) {
  GHSRV_Fetch * c = f->core;
  gcu_allocator_free(c->a, f->url);
  gcu_allocator_free(c->a, f->req);
  gcu_allocator_free(c->a, f);
}

static Admit create_fetch(Want * w, uint64_t now) {
  GHSRV_Fetch * c = w->s->core;
  const GTLS_RevocationWant * t = w->w;
  const GTLS_RevocationUrl * u = &t->urls[w->cand];
  const int ocsp = w->cand_kind == GHSRV_FETCH_OCSP;
  const GHSRV_Allocator * a = c->a;
  Fetch * f = gcu_allocator_calloc(a, 1, sizeof *f);
  if (f == NULL) {
    return ADMIT_FAILED;
  }
  f->core = c;
  f->kind = w->cand_kind;
  f->bound = want_bound(w);
  f->nonce = t->nonce_len > 0;
  f->url = gcu_allocator_malloc(a, u->len);
  if (f->url == NULL) {
    gcu_allocator_free(a, f);
    return ADMIT_FAILED;
  }
  memcpy(f->url, u->url, u->len);
  f->url_len = u->len;
  if (ocsp) {
    f->req = gcu_allocator_malloc(a, t->request_len);
    if (f->req == NULL) {
      goto fail;
    }
    memcpy(f->req, t->request, t->request_len);
    f->req_len = t->request_len;
  }
  GHSRV_FetchRequest rq;
  char * storage = NULL;
  if (ghsrv_fetch_request_build(f->url, f->url_len, f->kind, f->req, f->req_len,
          a, &rq, &storage) != GHSRV_OK) {
    goto fail;
  }
  GHSRV_FetchUrl parsed;
  if (ghsrv_fetch_url_parse(f->url, f->url_len, &parsed) != GHSRV_OK) {
    ghsrv_fetch_request_free(a, storage);
    goto fail;
  }
  GHSRV_Limits lim = c->cfg.limits;
  lim.body_max_bytes = f->bound;
  GHSRV_Result r = ghsrv_engine_create(GHSRV_ROLE_CLIENT, GHSRV_ENGINE_HTTP1,
      &lim, &c->cfg.timeouts, now, a, &f->engine);
  if (r == GHSRV_OK) {
    GHSRV_RequestHead head;
    memset(&head, 0, sizeof head);
    head.method = rq.method;
    head.method_len = rq.method_len;
    head.scheme = "http";
    head.scheme_len = 4;
    head.authority = rq.authority;
    head.authority_len = rq.authority_len;
    head.target = rq.target;
    head.target_len = rq.target_len;
    head.fields = rq.fields;
    head.field_count = rq.field_count;
    uint64_t ex = 0;
    if (rq.body != NULL) {
      head.declares_length = 1;
      head.content_length = rq.body_len;
      r = ghsrv_engine_request(f->engine, now, &head, 0, &ex);
      size_t took = 0;
      if (r == GHSRV_OK) {
        r = ghsrv_engine_send_body(f->engine, now, ex, rq.body, rq.body_len, 1,
            &took);
        if (r == GHSRV_OK && took != rq.body_len) {
          r = GHSRV_ERR_LIMIT;
        }
      }
    } else {
      r = ghsrv_engine_request(f->engine, now, &head, 1, &ex);
    }
  }
  ghsrv_fetch_request_free(a, storage);
  if (r != GHSRV_OK) {
    goto fail;
  }
  // On the lists before the dial, so that a port that answers at once finds
  // it there. The id is the token: a port that reports after the fetch is
  // gone is told nothing, because nothing has this id.
  f->id = ++c->next_id;
  f->next = c->fetches;
  if (c->fetches) {
    c->fetches->prev = f;
  }
  c->fetches = f;
  c->nfetch++;
  f->hnext = c->table[f->id % FETCH_BUCKETS];
  c->table[f->id % FETCH_BUCKETS] = f;
  attach(w, f, now);
  c->st.dials++;
  GHSRV_FetchConn token;
  token.id = f->id;
  f->dialing = 1;
  void * handle = NULL;
  r = c->cfg.ports.open(c->cfg.ports.ctx, parsed.host, parsed.host_len,
      parsed.ipv6, parsed.port, token, &handle);
  f->dialing = 0;
  if (r == GHSRV_OK) {
    f->handle = handle;
  }
  // The dial failed, here or from inside open(): this URL did, and the
  // caller tries the next. A report of bytes before open() returned is a
  // port that breaks its contract, and fails the URL the same way.
  if (r != GHSRV_OK || f->pend_failed || f->pend_bad ||
      (f->pend_connected && fetch_connect(f, now) != 0)) {
    w->state = W_IDLE;
    waiter_unlink(w);
    fetch_unlink(f);
    fetch_free(f);
    return ADMIT_FAILED;
  }
  return ADMIT_ATTACHED;
fail:
  ghsrv_engine_destroy(f->engine);
  fetch_abandon(f);
  return ADMIT_FAILED;
}

static void enqueue(Want * w) {
  GHSRV_Fetch * c = w->s->core;
  w->state = W_QUEUED;
  w->inq = 1;
  w->qnext = NULL;
  w->qprev = c->qtail;
  if (c->qtail) {
    c->qtail->qnext = w;
  } else {
    c->qhead = w;
  }
  c->qtail = w;
  c->nqueue++;
}

// Join a fetch in flight, or take a slot for a fetch of the want's own.
// `ADMIT_QUEUED`: the loop is full, or the budget is pressed, so nothing
// behind it can go either. `ADMIT_HELD`: this want's suspension already has
// as many fetches as one handshake may, and wants of others can still go.
static Admit admit(Want * w, uint64_t now) {
  GHSRV_Fetch * c = w->s->core;
  Fetch * join = join_target(w);
  if (join != NULL) {
    attach(w, join, now);
    c->st.shared++;
    return ADMIT_ATTACHED;
  }
  const int pressed = c->cfg.ports.pressed != NULL &&
      c->cfg.ports.pressed(c->cfg.ports.ctx);
  if (pressed) {
    c->retry = 1;
  }
  if (c->nfetch >= c->cfg.limits.revocation_max_fetches_per_loop || pressed ||
      c->bytes >= c->cfg.limits.revocation_max_bytes_in_flight) {
    return ADMIT_QUEUED;
  }
  if (w->s->active >= GHSRV_FETCH_PER_SUSPENSION_MAX) {
    return ADMIT_HELD;
  }
  return create_fetch(w, now);
}

// Admit the wants that wait, oldest first, until one cannot go. A want held
// back by its own suspension's share is passed over, and keeps its place.
static void drain_queue(GHSRV_Fetch * c, uint64_t now) {
  if (c->draining) {
    return;
  }
  c->draining = 1;
  c->retry = 0;
  int again = 1;
  while (again) {
    again = 0;
    for (Want * w = c->qhead; w != NULL; w = w->qnext) {
      const Admit r = admit(w, now);
      if (r == ADMIT_HELD) {
        continue;
      }
      if (r == ADMIT_QUEUED) {
        break;
      }
      // Something happened, and a callback may have changed the queue: look
      // again from the front.
      queue_unlink(w);
      if (r == ADMIT_FAILED) {
        w->state = W_IDLE;
        c->st.urls_failed++;
        GHSRV_FetchSusp * s = w->s;
        s->busy++;
        advance(w, now);
        susp_unref(s);
      }
      again = 1;
      break;
    }
  }
  if (c->nqueue == 0) {
    c->retry = 0;
  }
  c->retry_at = now + GHSRV_FETCH_RETRY_MS;
  c->draining = 0;
}

// Choose the want's next URL that can be fetched, and ask for it.
static void advance(Want * w, uint64_t now) {
  GHSRV_FetchSusp * s = w->s;
  GHSRV_Fetch * c = s->core;
  const GTLS_RevocationWant * t = w->w;
  while (!s->dead && w->url_i < t->url_count &&
         w->tried < GHSRV_FETCH_URLS_MAX) {
    const size_t i = w->url_i++;
    const GTLS_RevocationUrl * u = &t->urls[i];
    GHSRV_FetchUrl parsed;
    if (!u->fetchable || ghsrv_fetch_url_parse(u->url, u->len, &parsed) != GHSRV_OK) {
      continue;
    }
    GHSRV_FetchKind kind;
    if (u->kind == GCERT_URL_OCSP) {
      if (t->request == NULL || t->request_len == 0 || t->depth != 0) {
        continue;
      }
      kind = GHSRV_FETCH_OCSP;
    } else if (u->kind == GCERT_URL_CRL || u->kind == GCERT_URL_DELTA_CRL) {
      kind = GHSRV_FETCH_CRL;
    } else {
      continue;
    }
    // A literal address is judged here, by what it is, whatever it is
    // spelled like; a name is the dialer's (it sees what the name resolves
    // to).
    uint8_t literal[16];
    const int family = ghsrv_fetch_url_address(&parsed, literal);
    if (family != 0 &&
        !ghsrv_fetch_addr_allowed(&c->cfg.address_policy, family, literal)) {
      continue;
    }
    if (s->host.allow != NULL &&
        !s->host.allow(s->host.ctx, parsed.host, parsed.host_len, parsed.port)) {
      continue;
    }
    // The callback was the host's: it may have ended its own suspension.
    if (s->dead) {
      return;
    }
    w->tried++;
    w->cand = i;
    w->cand_kind = kind;
    // Joined at once, or waiting in the queue in the order it came; the
    // queue is walked now, so a want that can go goes. A fetch that fails
    // comes back here, from the walk, for the next URL.
    Fetch * join = join_target(w);
    if (join != NULL) {
      attach(w, join, now);
      c->st.shared++;
      return;
    }
    enqueue(w);
    drain_queue(c, now);
    return;
  }
  want_unavailable(w, now);
}

// -------------------------------------------------------------- the outcome

static void fetch_fail(Fetch * f, uint64_t now) {
  GHSRV_Fetch * c = f->core;
  if (f->done) {
    return;
  }
  f->done = 1;
  fetch_unlink(f);
  f->delivering = 1;
  c->st.urls_failed++;
  // The connection first, so that nothing arrives while the wants move on.
  if (f->handle) {
    c->cfg.ports.close(c->cfg.ports.ctx, f->handle);
    f->handle = NULL;
  }
  while (f->waiters != NULL) {
    Want * w = f->waiters;
    GHSRV_FetchSusp * s = w->s;
    waiter_unlink(w);
    w->state = W_IDLE;
    s->busy++;
    advance(w, now);
    susp_unref(s);
  }
  fetch_free(f);
  drain_queue(c, now);
}

static void fetch_succeed(Fetch * f, uint64_t now) {
  GHSRV_Fetch * c = f->core;
  f->done = 1;
  fetch_unlink(f);
  f->delivering = 1;
  if (f->handle) {
    c->cfg.ports.close(c->cfg.ports.ctx, f->handle);
    f->handle = NULL;
  }
  const unsigned kind =
      f->kind == GHSRV_FETCH_OCSP ? GCERT_EVIDENCE_OCSP : GCERT_EVIDENCE_CRL;
  while (f->waiters != NULL) {
    Want * w = f->waiters;
    GHSRV_FetchSusp * s = w->s;
    waiter_unlink(w);
    if (s->dead || w->state == W_CLOSED) {
      continue;
    }
    s->busy++;
    GHSRV_Result r = s->host.answer(s->host.ctx, w->index, kind, f->buf, f->len);
    if (!s->dead && w->state != W_CLOSED) {
      if (r == GHSRV_OK) {
        w->state = W_CLOSED;
        c->st.answered++;
        maybe_resume(s);
      } else if (r == GHSRV_ERR_OOM) {
        // Not taken, and the want stays open: the next URL, or none.
        w->state = W_IDLE;
        advance(w, now);
      } else {
        // Refused for its size or its kind: the want is unavailable.
        w->state = W_IDLE;
        want_unavailable(w, now);
      }
    }
    susp_unref(s);
  }
  fetch_free(f);
  drain_queue(c, now);
}

static int grow(Fetch * f, size_t need) {
  GHSRV_Fetch * c = f->core;
  if (need <= f->cap) {
    return 1;
  }
  size_t cap = f->cap ? f->cap : 1024;
  while (cap < need) {
    cap *= 2;
  }
  if (cap > f->bound) {
    cap = f->bound;
  }
  if (cap < need) {
    return 0;
  }
  const size_t add = cap - f->cap;
  if (c->bytes + add > c->cfg.limits.revocation_max_bytes_in_flight ||
      c->cfg.ports.charge(c->cfg.ports.ctx, add) != 0) {
    return 0;
  }
  uint8_t * b = gcu_allocator_realloc(c->a, f->buf, cap);
  if (b == NULL) {
    c->cfg.ports.release(c->cfg.ports.ctx, add);
    return 0;
  }
  f->buf = b;
  f->cap = cap;
  c->bytes += add;
  return 1;
}

static int name_is(const GHSRV_Field * f, const char * lower) {
  const size_t n = strlen(lower);
  if (f->name_len != n) {
    return 0;
  }
  for (size_t i = 0; i < n; i++) {
    char c = f->name[i];
    if (c >= 'A' && c <= 'Z') {
      c = (char)(c - 'A' + 'a');
    }
    if (c != lower[i]) {
      return 0;
    }
  }
  return 1;
}

// A field value that is exactly one token, case-insensitively, within
// optional whitespace.
static int value_is(const GHSRV_Field * f, const char * lower) {
  size_t a = 0;
  size_t b = f->value_len;
  while (a < b && (f->value[a] == ' ' || f->value[a] == '\t')) {
    a++;
  }
  while (b > a && (f->value[b - 1] == ' ' || f->value[b - 1] == '\t')) {
    b--;
  }
  const size_t n = strlen(lower);
  if (b - a != n) {
    return 0;
  }
  for (size_t i = 0; i < n; i++) {
    char c = f->value[a + i];
    if (c >= 'A' && c <= 'Z') {
      c = (char)(c - 'A' + 'a');
    }
    if (c != lower[i]) {
      return 0;
    }
  }
  return 1;
}

// The bytes handed on are the content as the responder framed it, and the
// fetcher decodes nothing: a response in a transfer coding but `chunked`
// (RFC 9112 section 6.1) or a content coding but `identity` (RFC 9110
// section 8.4) is one it cannot hand on as the answer.
static int head_codings_are_plain(const GHSRV_ResponseHead * r) {
  for (size_t i = 0; i < r->field_count; i++) {
    const GHSRV_Field * f = &r->fields[i];
    if (name_is(f, "transfer-encoding") && !value_is(f, "chunked")) {
      return 0;
    }
    if (name_is(f, "content-encoding") && !value_is(f, "identity")) {
      return 0;
    }
  }
  return 1;
}

// One engine event. Returns 1 when the fetch is over (and freed).
static int on_event(Fetch * f, uint64_t now, const GHSRV_EngineEvent * ev) {
  switch (ev->type) {
  case GHSRV_ENGINE_EVENT_HEAD: {
    const unsigned st = ev->response->status;
    if (st < 200) {
      // RFC 9110 section 15.2: a client may ignore an interim response,
      // and one that expects none has to be able to read past them. Any
      // number up to a bound is skipped. A 101 is not read past: the engine
      // ends the exchange for a switch of protocol, which this client does
      // not speak.
      if (f->interim < GHSRV_FETCH_INTERIM_MAX) {
        f->interim++;
        return 0;
      }
      fetch_fail(f, now);
      return 1;
    }
    if (st != 200 || !head_codings_are_plain(ev->response)) {
      fetch_fail(f, now);
      return 1;
    }
    f->status_ok = 1;
    if (ev->response->declares_length && ev->response->content_length > f->bound) {
      fetch_fail(f, now);
      return 1;
    }
    return 0;
  }
  case GHSRV_ENGINE_EVENT_BODY:
    if (!f->status_ok || ev->len > f->bound - f->len ||
        !grow(f, f->len + ev->len)) {
      fetch_fail(f, now);
      return 1;
    }
    memcpy(f->buf + f->len, ev->data, ev->len);
    f->len += ev->len;
    return 0;
  case GHSRV_ENGINE_EVENT_END:
    if (f->status_ok && f->len > 0) {
      fetch_succeed(f, now);
    } else {
      fetch_fail(f, now);
    }
    return 1;
  case GHSRV_ENGINE_EVENT_CANCELLED:
    fetch_fail(f, now);
    return 1;
  default:
    return 0;
  }
}

void ghsrv_fetch_connected(
    GHSRV_Fetch * c, uint64_t now_ms, GHSRV_FetchConn conn) {
  now_ms = mono(c, now_ms);
  Fetch * f = fetch_lookup(c, conn.id);
  if (f == NULL || f->done || f->connected) {
    return;
  }
  if (f->dialing) {
    f->pend_connected = 1;
    return;
  }
  if (fetch_connect(f, now_ms) != 0) {
    fetch_fail(f, now_ms);
  }
}

void ghsrv_fetch_failed(GHSRV_Fetch * c, uint64_t now_ms, GHSRV_FetchConn conn) {
  now_ms = mono(c, now_ms);
  Fetch * f = fetch_lookup(c, conn.id);
  if (f == NULL || f->done) {
    return;
  }
  if (f->dialing) {
    f->pend_failed = 1;
    return;
  }
  fetch_fail(f, now_ms);
}

void ghsrv_fetch_data(GHSRV_Fetch * c, uint64_t now_ms, GHSRV_FetchConn conn,
    const void * data, size_t len) {
  now_ms = mono(c, now_ms);
  Fetch * f = fetch_lookup(c, conn.id);
  const uint8_t * p = data;
  size_t off = 0;
  if (f == NULL || f->done) {
    return;
  }
  if (f->dialing) {
    f->pend_bad = 1;
    return;
  }
  // The engine is offered what is left, and then nothing, until it reports
  // no event: the end of a response follows its last byte without another.
  for (;;) {
    size_t used = 0;
    GHSRV_EngineEvent ev;
    memset(&ev, 0, sizeof ev);
    if (ghsrv_engine_feed(f->engine, now_ms, p + off, len - off, &used, &ev) !=
        GHSRV_OK) {
      fetch_fail(f, now_ms);
      return;
    }
    off += used;
    if (ev.type != GHSRV_ENGINE_EVENT_NONE) {
      if (on_event(f, now_ms, &ev)) {
        return;
      }
    } else if (used == 0 || off >= len) {
      break;
    }
  }
}

void ghsrv_fetch_eof(GHSRV_Fetch * c, uint64_t now_ms, GHSRV_FetchConn conn) {
  now_ms = mono(c, now_ms);
  Fetch * f = fetch_lookup(c, conn.id);
  if (f == NULL || f->done) {
    return;
  }
  if (f->dialing) {
    f->pend_bad = 1;
    return;
  }
  GHSRV_EngineEvent ev;
  memset(&ev, 0, sizeof ev);
  if (ghsrv_engine_finish(f->engine, now_ms, &ev) != GHSRV_OK ||
      ev.type == GHSRV_ENGINE_EVENT_NONE) {
    fetch_fail(f, now_ms);
    return;
  }
  (void)on_event(f, now_ms, &ev);
}

// ------------------------------------------------------------------- public

GHSRV_Result ghsrv_fetch_create(
    const GHSRV_FetchConfig * config, GHSRV_Fetch ** out) {
  if (config == NULL || out == NULL || config->ports.open == NULL ||
      config->ports.write == NULL || config->ports.close == NULL ||
      config->ports.charge == NULL || config->ports.release == NULL ||
      config->ports.wall == NULL ||
      ghsrv_limits_validate(&config->limits) != GHSRV_OK ||
      ghsrv_timeouts_validate(&config->timeouts) != GHSRV_OK) {
    return GHSRV_ERR_INVALID;
  }
  const GHSRV_Allocator * a =
      config->allocator ? config->allocator : ghsrv_allocator_default();
  GHSRV_Fetch * c = gcu_allocator_calloc(a, 1, sizeof *c);
  if (c == NULL) {
    return GHSRV_ERR_OOM;
  }
  c->cfg = *config;
  c->a = a;
  *out = c;
  return GHSRV_OK;
}

GHSRV_Result ghsrv_fetch_configure(GHSRV_Fetch * c,
    const GHSRV_Limits * limits, const GHSRV_Timeouts * timeouts) {
  if (c == NULL || limits == NULL || timeouts == NULL ||
      ghsrv_limits_validate(limits) != GHSRV_OK ||
      ghsrv_timeouts_validate(timeouts) != GHSRV_OK) {
    return GHSRV_ERR_INVALID;
  }
  c->cfg.limits = *limits;
  c->cfg.timeouts = *timeouts;
  return GHSRV_OK;
}

int ghsrv_fetch_address_allowed(
    const GHSRV_Fetch * c, int family, const uint8_t * addr) {
  return c != NULL && ghsrv_fetch_addr_allowed(&c->cfg.address_policy, family, addr);
}

void ghsrv_fetch_destroy(GHSRV_Fetch * c) {
  if (c == NULL) {
    return;
  }
  while (c->shead != NULL) {
    GHSRV_FetchSusp * s = c->shead;
    for (size_t i = 0; i < s->count; i++) {
      Want * w = &s->wants[i];
      queue_unlink(w);
      waiter_unlink(w);
    }
    susp_end(s);
  }
  while (c->fetches != NULL) {
    Fetch * f = c->fetches;
    fetch_unlink(f);
    fetch_free(f);
  }
  gcu_allocator_free(c->a, c);
}

GHSRV_Result ghsrv_fetch_begin(GHSRV_Fetch * c, uint64_t now_ms,
    const GHSRV_FetchHost * host, GHSRV_FetchSusp ** slot) {
  if (c == NULL || host == NULL || slot == NULL || host->wanted == NULL ||
      host->answer == NULL || host->unavailable == NULL ||
      host->resume == NULL) {
    return GHSRV_ERR_INVALID;
  }
  now_ms = mono(c, now_ms);
  *slot = NULL;
  const GTLS_RevocationWant * wants = NULL;
  size_t count = 0;
  host->wanted(host->ctx, &wants, &count);
  GHSRV_FetchSusp * s = gcu_allocator_calloc(c->a, 1, sizeof *s);
  Want * ws = count ? gcu_allocator_calloc(c->a, count, sizeof *ws) : NULL;
  if (s == NULL || (count && ws == NULL)) {
    // No memory to track them: every open want is unavailable, and the
    // handshake goes on.
    gcu_allocator_free(c->a, s);
    gcu_allocator_free(c->a, ws);
    for (size_t i = 0; i < count; i++) {
      if (wants[i].state == GTLS_FETCH_NONE) {
        c->st.asked++;
        host->unavailable(host->ctx, i);
        c->st.unavailable++;
      }
    }
    host->resume(host->ctx, c->cfg.ports.wall(c->cfg.ports.ctx));
    return GHSRV_ERR_OOM;
  }
  s->core = c;
  s->host = *host;
  s->wants = ws;
  s->count = count;
  s->deadline = now_ms + c->cfg.timeouts.revocation_fetch_ms;
  s->slot = slot;
  // In order of the deadlines, so that the soonest is always the first. The
  // new one goes last unless the span has been shortened since another began
  // (ghsrv_fetch_configure()).
  GHSRV_FetchSusp * before = c->stail;
  while (before != NULL && before->deadline > s->deadline) {
    before = before->prev;
  }
  s->prev = before;
  s->next = before != NULL ? before->next : c->shead;
  if (s->next != NULL) {
    s->next->prev = s;
  } else {
    c->stail = s;
  }
  if (before != NULL) {
    before->next = s;
  } else {
    c->shead = s;
  }
  c->nsusp++;
  *slot = s;
  s->busy++;
  for (size_t i = 0; i < count; i++) {
    ws[i].s = s;
    ws[i].index = i;
    ws[i].w = &wants[i];
    ws[i].state = wants[i].state == GTLS_FETCH_NONE ? W_IDLE : W_CLOSED;
    c->st.asked += ws[i].state == W_IDLE;
  }
  for (size_t i = 0; i < count && !s->dead; i++) {
    if (ws[i].state == W_IDLE) {
      advance(&ws[i], now_ms);
    }
  }
  // Nothing open at all (or every one closed above): resume now.
  maybe_resume(s);
  susp_unref(s);
  return GHSRV_OK;
}

void ghsrv_fetch_cancel(
    GHSRV_Fetch * c, uint64_t now_ms, GHSRV_FetchSusp ** slot) {
  if (c == NULL || slot == NULL || *slot == NULL) {
    return;
  }
  now_ms = mono(c, now_ms);
  GHSRV_FetchSusp * s = *slot;
  *slot = NULL;
  if (s->dead) {
    return;
  }
  s->busy++;
  // The suspension is over before anything is released, so that whatever
  // the release admits or fails finds it dead and tells its host nothing.
  s->slot = NULL;
  susp_end(s);
  // Every want comes off the queue and off its fetch, and a fetch left with
  // no waiter closes, all before anything waiting is admitted, so that the
  // slots this frees cannot go to a want of this same suspension. A fetch
  // that is delivering is the delivery's to free, and the delivery admits
  // what waits when it ends.
  int freed = 0;
  for (size_t i = 0; i < s->count; i++) {
    Want * w = &s->wants[i];
    Fetch * f = w->f;
    queue_unlink(w);
    waiter_unlink(w);
    c->st.abandoned += w->state != W_CLOSED;
    w->state = W_CLOSED;
    if (f != NULL && fetch_drop_if_unwanted(f)) {
      freed = 1;
    }
  }
  if (freed) {
    drain_queue(c, now_ms);
  }
  susp_unref(s);
}

uint64_t ghsrv_fetch_next_deadline(const GHSRV_Fetch * c) {
  uint64_t d = GHSRV_DEADLINE_NONE;
  if (c->shead != NULL && c->shead->deadline < d) {
    d = c->shead->deadline;
  }
  if (c->chead != NULL && c->chead->uclock < d) {
    d = c->chead->uclock;
  }
  if (c->retry && c->nqueue > 0 && c->retry_at < d) {
    d = c->retry_at;
  }
  return d;
}

void ghsrv_fetch_tick(GHSRV_Fetch * c, uint64_t now_ms) {
  now_ms = mono(c, now_ms);
  // A suspension out of time first: its wants are over, so what its URLs
  // would have gone on to try is never dialed. The list is in order, and
  // what a callback does to it is seen at the next look at its head.
  for (;;) {
    GHSRV_FetchSusp * late = c->shead;
    if (late == NULL || late->deadline > now_ms) {
      break;
    }
    late->busy++;
    c->st.late++;
    for (size_t i = 0; i < late->count && !late->dead; i++) {
      want_unavailable(&late->wants[i], now_ms);
    }
    // A suspension with nothing left open has been resumed by the last of
    // them; one with no wants at all is resumed here.
    maybe_resume(late);
    if (!late->dead && !late->resumed) {
      // Cannot happen: every want is closed. Leave nothing to loop on.
      susp_unlink(late);
    }
    susp_unref(late);
  }
  // A want whose own clock for its URL is out: it leaves the fetch, which
  // goes on for the others if there are any, and tries its next URL.
  for (;;) {
    Want * w = c->chead;
    if (w == NULL || w->uclock > now_ms) {
      break;
    }
    Fetch * f = w->f;
    GHSRV_FetchSusp * s = w->s;
    s->busy++;
    waiter_unlink(w);
    w->state = W_IDLE;
    c->st.urls_failed++;
    c->st.urls_late++;
    if (f != NULL) {
      fetch_release_if_unwanted(f, now_ms);
    }
    advance(w, now_ms);
    susp_unref(s);
  }
  // A want waiting for the budget to ease is tried again at every tick.
  drain_queue(c, now_ms);
}

GHSRV_FetchStats ghsrv_fetch_stats(const GHSRV_Fetch * c) {
  GHSRV_FetchStats s = c->st;
  s.in_flight = c->nfetch;
  s.queued = c->nqueue;
  s.bytes = c->bytes;
  s.suspensions = c->nsusp;
  return s;
}
