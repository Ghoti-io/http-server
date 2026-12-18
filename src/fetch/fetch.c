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
};

// What the ports are given to name a fetch's connection by.
struct GHSRV_FetchConn {
  Fetch * fetch;
};

struct Fetch {
  GHSRV_FetchConn tok;
  GHSRV_Fetch * core;
  Fetch * next, * prev;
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
  uint64_t url_deadline;
  Want * waiters;
  size_t waiter_count;
  uint8_t * buf;
  size_t len, cap;
  int seen_100;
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
  uint64_t deadline;
  int resumed;
  int busy;
  int dead;
  GHSRV_FetchSusp * next, * prev;
};

struct GHSRV_Fetch {
  GHSRV_FetchConfig cfg;
  const GHSRV_Allocator * a;
  Fetch * fetches;
  size_t nfetch;
  Want * qhead, * qtail;
  size_t nqueue;
  GHSRV_FetchSusp * susps;
  size_t nsusp;
  size_t bytes;
  GHSRV_FetchStats st;
  int draining;
};

static void advance(Want * w, uint64_t now);
static void fetch_fail(Fetch * f, uint64_t now);
static void drain_queue(GHSRV_Fetch * c, uint64_t now);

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
    c->susps = s->next;
  }
  if (s->next) {
    s->next->prev = s->prev;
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

static void waiter_unlink(Want * w) {
  Fetch * f = w->f;
  if (f == NULL) {
    return;
  }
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
static void fetch_free(Fetch * f) {
  GHSRV_Fetch * c = f->core;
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

// A fetch no waiter wants is closed at once.
static void fetch_release_if_unwanted(Fetch * f, uint64_t now) {
  if (f->waiter_count == 0 && !f->delivering) {
    GHSRV_Fetch * c = f->core;
    fetch_unlink(f);
    fetch_free(f);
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

static void attach(Want * w, Fetch * f) {
  w->f = f;
  w->wprev = NULL;
  w->wnext = f->waiters;
  if (f->waiters) {
    f->waiters->wprev = w;
  }
  f->waiters = w;
  f->waiter_count++;
  w->state = W_FETCHING;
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

typedef enum { ADMIT_ATTACHED, ADMIT_QUEUED, ADMIT_FAILED } Admit;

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
  f->tok.fetch = f;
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
  f->url_deadline = now + c->cfg.timeouts.revocation_url_ms;
  // On the list before the dial, so that a port that answers at once finds
  // it there.
  f->next = c->fetches;
  if (c->fetches) {
    c->fetches->prev = f;
  }
  c->fetches = f;
  c->nfetch++;
  attach(w, f);
  c->st.dials++;
  if (c->cfg.ports.open(c->cfg.ports.ctx, parsed.host, parsed.host_len,
          parsed.ipv6, parsed.port, &f->tok, &f->handle) != GHSRV_OK) {
    // The dial itself failed: this URL did, and the caller tries the next.
    f->handle = NULL;
    w->state = W_IDLE;
    waiter_unlink(w);
    fetch_unlink(f);
    fetch_free(f);
    return ADMIT_FAILED;
  }
  return ADMIT_ATTACHED;
fail:
  ghsrv_engine_destroy(f->engine);
  gcu_allocator_free(a, f->url);
  gcu_allocator_free(a, f->req);
  gcu_allocator_free(a, f);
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

static Admit admit(Want * w, uint64_t now, int from_queue) {
  GHSRV_Fetch * c = w->s->core;
  const GTLS_RevocationWant * t = w->w;
  const GTLS_RevocationUrl * u = &t->urls[w->cand];
  if (t->nonce_len == 0) {
    const uint8_t * req = w->cand_kind == GHSRV_FETCH_OCSP ? t->request : NULL;
    const size_t req_len = w->cand_kind == GHSRV_FETCH_OCSP ? t->request_len : 0;
    Fetch * f = find_join(c, u->url, u->len, w->cand_kind, req, req_len,
        want_bound(w));
    if (f != NULL) {
      attach(w, f);
      c->st.shared++;
      return ADMIT_ATTACHED;
    }
  }
  const int pressed = c->cfg.ports.pressed != NULL &&
      c->cfg.ports.pressed(c->cfg.ports.ctx);
  if (c->nfetch >= c->cfg.limits.revocation_max_fetches_per_loop || pressed ||
      c->bytes >= c->cfg.limits.revocation_max_bytes_in_flight ||
      (!from_queue && c->nqueue > 0)) {
    if (!from_queue) {
      enqueue(w);
    }
    return ADMIT_QUEUED;
  }
  return create_fetch(w, now);
}

static void drain_queue(GHSRV_Fetch * c, uint64_t now) {
  if (c->draining) {
    return;
  }
  c->draining = 1;
  while (c->qhead != NULL) {
    Want * w = c->qhead;
    // Tried in place, so that a want that stays keeps its turn.
    Admit r = admit(w, now, 1);
    if (r == ADMIT_QUEUED) {
      break;
    }
    queue_unlink(w);
    if (r == ADMIT_FAILED) {
      w->state = W_IDLE;
      c->st.urls_failed++;
      GHSRV_FetchSusp * s = w->s;
      s->busy++;
      advance(w, now);
      susp_unref(s);
    } else {
      w->state = W_FETCHING;
    }
  }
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
    w->tried++;
    w->cand = i;
    w->cand_kind = kind;
    Admit r = admit(w, now, 0);
    if (r != ADMIT_FAILED) {
      return;
    }
    c->st.urls_failed++;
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

// One engine event. Returns 1 when the fetch is over (and freed).
static int on_event(Fetch * f, uint64_t now, const GHSRV_EngineEvent * ev) {
  switch (ev->type) {
  case GHSRV_ENGINE_EVENT_HEAD: {
    const unsigned st = ev->response->status;
    if (st < 200) {
      if (st == 100 && !f->seen_100) {
        f->seen_100 = 1;
        return 0;
      }
      fetch_fail(f, now);
      return 1;
    }
    if (st != 200) {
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
    GHSRV_Fetch * c, uint64_t now_ms, GHSRV_FetchConn * conn) {
  Fetch * f = conn->fetch;
  if (f->done || f->connected) {
    return;
  }
  f->connected = 1;
  size_t n = 0;
  const uint8_t * out = ghsrv_engine_output(f->engine, &n);
  if (n > 0 && c->cfg.ports.write(c->cfg.ports.ctx, f->handle, out, n) != GHSRV_OK) {
    fetch_fail(f, now_ms);
    return;
  }
  (void)ghsrv_engine_output_consume(f->engine, now_ms, n);
}

void ghsrv_fetch_failed(
    GHSRV_Fetch * c, uint64_t now_ms, GHSRV_FetchConn * conn) {
  (void)c;
  Fetch * f = conn->fetch;
  if (!f->done) {
    fetch_fail(f, now_ms);
  }
}

void ghsrv_fetch_data(GHSRV_Fetch * c, uint64_t now_ms, GHSRV_FetchConn * conn,
    const void * data, size_t len) {
  (void)c;
  Fetch * f = conn->fetch;
  const uint8_t * p = data;
  size_t off = 0;
  if (f->done) {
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

void ghsrv_fetch_eof(GHSRV_Fetch * c, uint64_t now_ms, GHSRV_FetchConn * conn) {
  (void)c;
  Fetch * f = conn->fetch;
  if (f->done) {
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

int ghsrv_fetch_address_allowed(
    const GHSRV_Fetch * c, int family, const uint8_t * addr) {
  return c != NULL && ghsrv_fetch_addr_allowed(&c->cfg.address_policy, family, addr);
}

void ghsrv_fetch_destroy(GHSRV_Fetch * c) {
  if (c == NULL) {
    return;
  }
  while (c->susps != NULL) {
    GHSRV_FetchSusp * s = c->susps;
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
  s->next = c->susps;
  if (c->susps) {
    c->susps->prev = s;
  }
  c->susps = s;
  c->nsusp++;
  *slot = s;
  s->busy++;
  for (size_t i = 0; i < count; i++) {
    ws[i].s = s;
    ws[i].index = i;
    ws[i].w = &wants[i];
    ws[i].state = wants[i].state == GTLS_FETCH_NONE ? W_IDLE : W_CLOSED;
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

void ghsrv_fetch_cancel(GHSRV_Fetch * c, GHSRV_FetchSusp ** slot) {
  if (c == NULL || slot == NULL || *slot == NULL) {
    return;
  }
  GHSRV_FetchSusp * s = *slot;
  *slot = NULL;
  if (s->dead) {
    return;
  }
  s->busy++;
  for (size_t i = 0; i < s->count; i++) {
    Want * w = &s->wants[i];
    if (w->state == W_FETCHING || w->state == W_QUEUED) {
      Fetch * f = w->f;
      queue_unlink(w);
      waiter_unlink(w);
      w->state = W_CLOSED;
      if (f != NULL) {
        fetch_release_if_unwanted(f, 0);
      }
    }
  }
  s->slot = NULL;
  susp_end(s);
  s->busy--;
  if (s->busy == 0 && s->dead) {
    susp_free(s);
  }
}

uint64_t ghsrv_fetch_next_deadline(const GHSRV_Fetch * c) {
  uint64_t d = GHSRV_DEADLINE_NONE;
  for (const GHSRV_FetchSusp * s = c->susps; s != NULL; s = s->next) {
    if (s->deadline < d) {
      d = s->deadline;
    }
  }
  for (const Fetch * f = c->fetches; f != NULL; f = f->next) {
    if (f->url_deadline < d) {
      d = f->url_deadline;
    }
  }
  return d;
}

void ghsrv_fetch_tick(GHSRV_Fetch * c, uint64_t now_ms) {
  // A suspension out of time first: its wants are over, so what its URLs
  // would have gone on to try is never dialed.
  for (;;) {
    GHSRV_FetchSusp * late = NULL;
    for (GHSRV_FetchSusp * s = c->susps; s != NULL; s = s->next) {
      if (s->deadline <= now_ms) {
        late = s;
        break;
      }
    }
    if (late == NULL) {
      break;
    }
    late->busy++;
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
  for (;;) {
    Fetch * late = NULL;
    for (Fetch * f = c->fetches; f != NULL; f = f->next) {
      if (f->url_deadline <= now_ms) {
        late = f;
        break;
      }
    }
    if (late == NULL) {
      break;
    }
    fetch_fail(late, now_ms);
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
