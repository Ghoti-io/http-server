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
 * The request object: its reference word, its head, and the calls that act
 * on it, which run on the connection's thread (see request_internal.h and
 * session_internal.h).
 */

#include <ghoti.io/http-server/macros.h>

#include "request_internal.h"
#include "../driver/tls_info.h"
#include "../observe/counts_internal.h"
#include "../session/session_internal.h"

#include <ghoti.io/cutil/allocator.h>
#include <ghoti.io/cutil/fiber.h>
#include <ghoti.io/http/ws_session.h>

#include <stddef.h>
#include <stdint.h>
#include <string.h>

// ---- Memory ---------------------------------------------------------------

static void request_free(GHSRV_Request * r) {
  const GHSRV_Allocator * a = r->allocator;
  GCU_Atomic_Size * live = r->live_count;
  if (r->has_lock) {
    (void)GCU_MUTEX_DESTROY(r->lock);
  }
  gcu_allocator_free(a, (void *)r->head.fields);
  gcu_allocator_free(a, r->body);
  gcu_allocator_free(a, r->slice);
  gcu_allocator_free(a, r->trailers);
  gcu_allocator_free(a, r->ws_subprotocol);
  gcu_allocator_free(a, r->client_node);
  // A call in flight holds a reference, so these are finished and untaken.
  gcu_allocator_free(a, r->fiber_read);
  gcu_allocator_free(a, r->fiber_ws_read);
  gcu_allocator_free(a, r->ws_unreturned);
  // A posted watch holds a reference, so only armed ones can be left.
  while (r->watches != NULL) {
    GHSRV_WatchRecord * w = r->watches;
    r->watches = w->next;
    gcu_allocator_free(a, w);
  }
  ghsrv_tls_record_release(gcu_atomic_ptr_load(&r->tls));
  gcu_allocator_free(a, r);
  // Last, once nothing of the request is left: the count is what lets a
  // server be destroyed, and the allocator with it.
  if (live != NULL) {
    (void)gcu_atomic_size_fetch_sub(live, 1);
  }
}

// Clears bits of the word; frees the request when that brings it to zero.
static void clear_bits(GHSRV_Request * r, size_t bits) {
  size_t w = gcu_atomic_size_load(&r->refs);
  size_t n;
  do {
    n = w & ~bits;
  } while (!gcu_atomic_size_compare_exchange(&r->refs, &w, n));
  if (n == 0) {
    request_free(r);
  }
}

// ---- References --------------------------------------------------------------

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
  // Before the request is shared, so the plain initialization is enough.
  gcu_atomic_size_init(&r->refs, GHSRV_REF_ONE);
  gcu_atomic_size_init(&r->memory_refused, 0);
  gcu_atomic_size_init(&r->ws_owed, 0);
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
  size_t w = gcu_atomic_size_load(&request->refs);
  for (;;) {
    if (w / GHSRV_REF_ONE == GHSRV_REF_MAX) {
      return GHSRV_ERR_LIMIT;
    }
    if (gcu_atomic_size_compare_exchange(
            &request->refs, &w, w + GHSRV_REF_ONE)) {
      return GHSRV_OK;
    }
  }
}

static void on_released(GCU_Loop_Op * op, void * user_data);

// Posts the tests have asked to see refused, still to come.
static GCU_Atomic_Size posts_to_refuse;

// A post, or the refusal the tests asked for.
static GCU_Loop_Result post(GCU_Loop * loop, GCU_Loop_Op * op) {
  size_t n = gcu_atomic_size_load(&posts_to_refuse);
  while (n > 0) {
    if (gcu_atomic_size_compare_exchange(&posts_to_refuse, &n, n - 1)) {
      return GCU_LOOP_ERR_OOM;
    }
  }
  return gcu_loop_post(loop, op);
}

void ghsrv_request_test_refuse_posts(size_t n) {
  gcu_atomic_size_store(&posts_to_refuse, n);
}

// Whether word @p w says that the library holds the request, that the
// application does not (what is left are fibers' reads), and that the
// connection is not already being told.
static int let_go_of(size_t w) {
  const size_t reads = (size_t)((w & GHSRV_REF_FIBER_READ) != 0) +
      (size_t)((w & GHSRV_REF_FIBER_WS_READ) != 0);
  return w / GHSRV_REF_ONE == reads && (w & GHSRV_REF_LIBRARY) != 0 &&
      (w & GHSRV_REF_PENDING) == 0;
}

int ghsrv_request_released_unseen(const GHSRV_Request * request) {
  return let_go_of(gcu_atomic_size_load(&request->refs)) &&
      request->session != NULL;
}

// Gives up one reference and clears @p bits with it.
static void drop_ref(GHSRV_Request * request, size_t bits) {
  // One compare-and-swap decides both whether this frees the request and
  // whether the connection must be told that the application has let go of
  // a request the library still holds. Releasing a reference not held is
  // the caller's misuse, as request.h says, and is not detected.
  size_t w = gcu_atomic_size_load(&request->refs);
  size_t n;
  int tell;
  do {
    n = (w - GHSRV_REF_ONE) & ~bits;
    tell = let_go_of(n);
    if (tell) {
      n |= GHSRV_REF_PENDING;
    }
  } while (!gcu_atomic_size_compare_exchange(&request->refs, &w, n));
  if (n == 0) {
    request_free(request);
    return;
  }
  if (tell) {
    gcu_loop_op_init(&request->released_op, on_released, request);
    (void)GCU_MUTEX_LOCK(request->lock);
    GCU_Loop_Result posted = request->attached
        ? post(request->loop, &request->released_op)
        : GCU_LOOP_ERR_INVALID;
    if (posted != GCU_LOOP_OK && request->attached) {
      // The connection finds it at its next activity instead: a request
      // only the library holds, its response not ended
      // (ghsrv_request_released_unseen). The library's bit keeps it here.
      clear_bits(request, GHSRV_REF_PENDING);
      if (request->unseen != NULL) {
        (void)gcu_atomic_size_fetch_add(request->unseen, 1);
      }
      posted = GCU_LOOP_OK;
    }
    (void)GCU_MUTEX_UNLOCK(request->lock);
    if (posted != GCU_LOOP_OK) {
      clear_bits(request, GHSRV_REF_PENDING);
    }
  }
}

void ghsrv_request_release(GHSRV_Request * request) {
  if (request != NULL) {
    drop_ref(request, 0);
  }
}

// On the connection's thread: the application has let go.
static void on_released(GCU_Loop_Op * op, void * user_data) {
  GHSRV_Request * r = (GHSRV_Request *)user_data;
  if (op->result.status == GCU_LOOP_OK && r->session != NULL) {
    ghsrv_session_released(r->session, r);
  }
  clear_bits(r, GHSRV_REF_PENDING);
}

static void watches_post(GHSRV_Request * request);

void ghsrv_request_library_release(GHSRV_Request * request) {
  (void)GCU_MUTEX_LOCK(request->lock);
  request->attached = 0;
  if (request->watch_state == GHSRV_WATCH_ARMED) {
    // The response ended: what is still armed is never called, except what
    // asked to be told of this.
    request->watch_state = GHSRV_WATCH_OVER;
    GHSRV_WatchRecord ** link = &request->watches;
    while (*link != NULL) {
      GHSRV_WatchRecord * w = *link;
      if (w->posted || w->at_end) {
        link = &w->next;
        continue;
      }
      *link = w->next;
      gcu_allocator_free(request->allocator, w);
    }
    watches_post(request);
  }
  (void)GCU_MUTEX_UNLOCK(request->lock);
  request->session = NULL;
  clear_bits(request, GHSRV_REF_LIBRARY);
}

// ---- Cancel watches ------------------------------------------------------------

// Under the request's lock.
static void watch_unlink(GHSRV_Request * r, const GHSRV_WatchRecord * w) {
  GHSRV_WatchRecord ** link = &r->watches;
  while (*link != w) {
    link = &(*link)->next;
  }
  *link = w->next;
}

static void on_watch(GCU_Loop_Op * op, void * user_data) {
  (void)op;
  GHSRV_WatchRecord * w = (GHSRV_WatchRecord *)user_data;
  GHSRV_Request * r = w->request;
  (void)GCU_MUTEX_LOCK(r->lock);
  watch_unlink(r, w);
  const int removed = w->removed;
  (void)GCU_MUTEX_UNLOCK(r->lock);
  const GHSRV_CancelFn fn = w->fn;
  const int counted = !w->own && r->counts != NULL;
  void * const user = w->user_data;
  gcu_allocator_free(r->allocator, w);
  if (!removed) {
    if (counted) {
      ghsrv_counts_add(&r->counts->cancel_watches_fired, 1);
    }
    fn(r, user);
  }
  ghsrv_request_release(r);
}

// Under the request's lock, with a reference the caller took for it.
static GCU_Loop_Result watch_post(GHSRV_Request * r, GHSRV_WatchRecord * w) {
  w->posted = 1;
  gcu_loop_op_init(&w->op, on_watch, w);
  return post(w->loop != NULL ? w->loop : r->loop, &w->op);
}

// Posts every watch not yet posted, on the connection's thread. Under the
// request's lock, which it lets go of to call one in place.
static void watches_post(GHSRV_Request * request) {
  // A watch whose post fails is told at once where the connection's loop is
  // being destroyed, and is lost otherwise, as a completion is.
  for (;;) {
    GHSRV_WatchRecord * w = request->watches;
    while (w != NULL && w->posted) {
      w = w->next;
    }
    if (w == NULL) {
      break;
    }
    // The library holds the request here, so a reference can be taken.
    if (ghsrv_request_retain(request) != GHSRV_OK) {
      watch_unlink(request, w);
      gcu_allocator_free(request->allocator, w);
      continue;
    }
    const GCU_Loop_Result posted = watch_post(request, w);
    if (posted != GCU_LOOP_OK) {
      if (posted != GCU_LOOP_ERR_STATE || w->loop != NULL) {
        w->removed = 1;
      }
      (void)GCU_MUTEX_UNLOCK(request->lock);
      on_watch(&w->op, w);
      (void)GCU_MUTEX_LOCK(request->lock);
    }
  }
}

void ghsrv_request_watch_fire(GHSRV_Request * request) {
  (void)GCU_MUTEX_LOCK(request->lock);
  if (request->watch_state == GHSRV_WATCH_ARMED) {
    request->watch_state = GHSRV_WATCH_CANCELED;
    watches_post(request);
  }
  (void)GCU_MUTEX_UNLOCK(request->lock);
}

GHSRV_WatchState ghsrv_request_watch_state(GHSRV_Request * request) {
  (void)GCU_MUTEX_LOCK(request->lock);
  const GHSRV_WatchState state = request->watch_state;
  (void)GCU_MUTEX_UNLOCK(request->lock);
  return state;
}

void ghsrv_request_cancelled(GHSRV_Request * request) {
  // Under the lock for a fiber of another loop's thread, which asks.
  if (request->has_lock) {
    (void)GCU_MUTEX_LOCK(request->lock);
    request->cancelled = 1;
    (void)GCU_MUTEX_UNLOCK(request->lock);
  } else {
    request->cancelled = 1;
  }
  ghsrv_request_watch_fire(request);
}

static GHSRV_Result watch_add(GHSRV_Request * request, GHSRV_CancelFn fn,
    void * user_data, GCU_Loop * loop, int own, int at_end,
    GHSRV_Watch * out_watch) {
  if (request == NULL || fn == NULL || !request->has_lock) {
    return GHSRV_ERR_INVALID;
  }
  GHSRV_WatchRecord * w =
      gcu_allocator_calloc(request->allocator, 1, sizeof *w);
  if (w == NULL) {
    gcu_atomic_size_store(&request->memory_refused, 1);
    return GHSRV_ERR_OOM;
  }
  w->request = request;
  w->fn = fn;
  w->user_data = user_data;
  if (loop == request->loop) {
    loop = NULL;
  }
  w->loop = loop;
  w->own = own;
  w->at_end = at_end;
  GHSRV_Result result = GHSRV_OK;
  (void)GCU_MUTEX_LOCK(request->lock);
  size_t held = 0;
  for (const GHSRV_WatchRecord * o = request->watches; o != NULL;
      o = o->next) {
    held += o->removed ? 0 : 1;
  }
  if (request->watch_state == GHSRV_WATCH_OVER) {
    result = GHSRV_ERR_INVALID;
  } else if (request->watch_state == GHSRV_WATCH_CANCELED && loop == NULL &&
      !request->attached) {
    result = GHSRV_ERR_CANCELLED;
  } else if (held >= GHSRV_WATCH_MAX) {
    result = GHSRV_ERR_LIMIT;
  } else {
    w->id = ++request->watch_ids;
    w->next = request->watches;
    request->watches = w;
    if (request->watch_state == GHSRV_WATCH_CANCELED) {
      result = ghsrv_request_retain(request);
      if (result == GHSRV_OK && watch_post(request, w) != GCU_LOOP_OK) {
        result = GHSRV_ERR_IO;
        watch_unlink(request, w);
        (void)GCU_MUTEX_UNLOCK(request->lock);
        gcu_allocator_free(request->allocator, w);
        ghsrv_request_release(request);
        return result;
      }
      if (result != GHSRV_OK) {
        watch_unlink(request, w);
      }
    }
  }
  if (result == GHSRV_OK && out_watch != NULL) {
    *out_watch = w->id;
  }
  (void)GCU_MUTEX_UNLOCK(request->lock);
  if (result != GHSRV_OK) {
    gcu_allocator_free(request->allocator, w);
  }
  return result;
}

GHSRV_Result ghsrv_request_watch_cancel(GHSRV_Request * request,
    GHSRV_CancelFn fn, void * user_data, GCU_Loop * loop,
    GHSRV_Watch * out_watch) {
  return watch_add(request, fn, user_data, loop, 0, 0, out_watch);
}

GHSRV_Result ghsrv_request_watch_own(GHSRV_Request * request, int at_end,
    GHSRV_CancelFn fn, void * user_data, GCU_Loop * loop,
    GHSRV_Watch * out_watch) {
  return watch_add(request, fn, user_data, loop, 1, at_end, out_watch);
}

GHSRV_Result ghsrv_request_unwatch(
    GHSRV_Request * request, GHSRV_Watch watch) {
  if (request == NULL || !request->has_lock) {
    return GHSRV_ERR_INVALID;
  }
  GHSRV_WatchRecord * found = NULL;
  GHSRV_Result result = GHSRV_ERR_INVALID;
  (void)GCU_MUTEX_LOCK(request->lock);
  for (GHSRV_WatchRecord * w = request->watches; w != NULL; w = w->next) {
    if (w->id == watch && !w->removed) {
      result = GHSRV_OK;
      if (w->posted) {
        // Its post is on the way, and frees it.
        w->removed = 1;
      } else {
        watch_unlink(request, w);
        found = w;
      }
      break;
    }
  }
  (void)GCU_MUTEX_UNLOCK(request->lock);
  gcu_allocator_free(request->allocator, found);
  return result;
}

// ---- The label -----------------------------------------------------------------

GHSRV_Result ghsrv_request_set_label(
    GHSRV_Request * request, const char * label) {
  if (request == NULL || !request->has_lock) {
    return GHSRV_ERR_INVALID;
  }
  size_t n = 0;
  if (label != NULL) {
    for (; label[n] != '\0'; n++) {
      if (n == GHSRV_LABEL_MAX) {
        return GHSRV_ERR_LIMIT;
      }
      if (label[n] < 0x20 || label[n] > 0x7e) {
        return GHSRV_ERR_INVALID;
      }
    }
  }
  (void)GCU_MUTEX_LOCK(request->lock);
  const int fixed = request->label_fixed;
  if (!fixed) {
    if (n > 0) {
      memcpy(request->label, label, n);
    }
    request->label[n] = '\0';
  }
  (void)GCU_MUTEX_UNLOCK(request->lock);
  return fixed ? GHSRV_ERR_INVALID : GHSRV_OK;
}

void ghsrv_request_fix_label(GHSRV_Request * request) {
  if (request->has_lock) {
    (void)GCU_MUTEX_LOCK(request->lock);
    request->label_fixed = 1;
    (void)GCU_MUTEX_UNLOCK(request->lock);
  }
}

void ghsrv_request_label(
    GHSRV_Request * request, char out[GHSRV_LABEL_MAX + 1]) {
  (void)GCU_MUTEX_LOCK(request->lock);
  memcpy(out, request->label, sizeof request->label);
  (void)GCU_MUTEX_UNLOCK(request->lock);
}

// ---- The head ------------------------------------------------------------------

static int fields_are_valid(const GHSRV_Field * fields, size_t count) {
  if (count > 0 && fields == NULL) {
    return 0;
  }
  for (size_t i = 0; i < count; i++) {
    if (fields[i].name == NULL || fields[i].name_len == 0 ||
        (fields[i].value == NULL && fields[i].value_len > 0)) {
      return 0;
    }
  }
  return 1;
}

static int add_size(size_t * total, size_t n) {
  if (n > SIZE_MAX - *total) {
    return 0;
  }
  *total += n;
  return 1;
}

// The bytes copy_fields needs after the array.
static int fields_size(const GHSRV_Field * f, size_t n, size_t * out) {
  size_t total = 0;
  if (n > SIZE_MAX / sizeof *f || !add_size(&total, n * sizeof *f)) {
    return 0;
  }
  for (size_t i = 0; i < n; i++) {
    if (!add_size(&total, f[i].name_len) || !add_size(&total, f[i].value_len)) {
      return 0;
    }
  }
  *out = total;
  return 1;
}

// Copies the fields into dst (an array, then their bytes); returns the first
// byte after them.
static char * copy_fields(void * dst, const GHSRV_Field * f, size_t n) {
  GHSRV_Field * out = (GHSRV_Field *)dst;
  char * p = (char *)(out + n);
  for (size_t i = 0; i < n; i++) {
    out[i].name = p;
    out[i].name_len = f[i].name_len;
    memcpy(p, f[i].name, f[i].name_len);
    p += f[i].name_len;
    out[i].value = f[i].value_len > 0 ? p : NULL;
    out[i].value_len = f[i].value_len;
    if (f[i].value_len > 0) {
      memcpy(p, f[i].value, f[i].value_len);
    }
    p += f[i].value_len;
  }
  return p;
}

static const char * copy_text(char ** p, const char * s, size_t n) {
  if (n == 0) {
    return NULL;
  }
  const char * at = *p;
  memcpy(*p, s, n);
  *p += n;
  return at;
}

GHSRV_Result ghsrv_request_dispatched(GHSRV_Session * session,
    const GHSRV_Allocator * allocator, GCU_Loop * loop, uint64_t exchange,
    const GHSRV_RequestHead * head, unsigned major, unsigned minor,
    GHSRV_Request ** out_request) {
  size_t total = 0;
  if (!fields_size(head->fields, head->field_count, &total) ||
      !add_size(&total, head->method_len) ||
      !add_size(&total, head->scheme_len) ||
      !add_size(&total, head->authority_len) ||
      !add_size(&total, head->target_len) ||
      !add_size(&total, head->protocol_len)) {
    return GHSRV_ERR_OOM;
  }
  GHSRV_Request * r = gcu_allocator_calloc(allocator, 1, sizeof *r);
  if (r == NULL) {
    return GHSRV_ERR_OOM;
  }
  // One allocation for the head: the field array, then every byte.
  void * block = gcu_allocator_malloc(allocator, total == 0 ? 1 : total);
  if (block == NULL) {
    gcu_allocator_free(allocator, r);
    return GHSRV_ERR_OOM;
  }
  if (GCU_MUTEX_CREATE(r->lock) != 0) {
    gcu_allocator_free(allocator, block);
    gcu_allocator_free(allocator, r);
    return GHSRV_ERR_OOM;
  }
  r->has_lock = 1;
  r->attached = 1;
  r->allocator = allocator;
  r->loop = loop;
  r->loop_thread = gcu_thread_get_current_id();
  char * p = copy_fields(block, head->fields, head->field_count);
  r->head.fields = (const GHSRV_Field *)block;
  r->head.field_count = head->field_count;
  r->head.method = copy_text(&p, head->method, head->method_len);
  r->head.method_len = head->method_len;
  r->head.scheme = copy_text(&p, head->scheme, head->scheme_len);
  r->head.scheme_len = head->scheme_len;
  r->head.authority = copy_text(&p, head->authority, head->authority_len);
  r->head.authority_len = head->authority_len;
  r->head.target = copy_text(&p, head->target, head->target_len);
  r->head.target_len = head->target_len;
  r->head.protocol = copy_text(&p, head->protocol, head->protocol_len);
  r->head.protocol_len = head->protocol_len;
  r->version_major = major;
  r->version_minor = minor;
  r->session = session;
  r->exchange = exchange;
  r->writes_tail = &r->writes;
  gcu_atomic_size_init(&r->refs, GHSRV_REF_ONE | GHSRV_REF_LIBRARY);
  gcu_atomic_size_init(&r->memory_refused, 0);
  gcu_atomic_size_init(&r->ws_owed, 0);
  *out_request = r;
  return GHSRV_OK;
}

int ghsrv_request_is_canceled(GHSRV_Request * request) {
  (void)GCU_MUTEX_LOCK(request->lock);
  const int gone = request->cancelled;
  (void)GCU_MUTEX_UNLOCK(request->lock);
  return gone;
}

int ghsrv_request_calls_posted(GHSRV_Request * request) {
  (void)GCU_MUTEX_LOCK(request->lock);
  const int any = request->calls_posted > 0;
  (void)GCU_MUTEX_UNLOCK(request->lock);
  return any;
}

GCU_Loop * ghsrv_request_loop(const GHSRV_Request * request) {
  return request == NULL ? NULL : request->loop;
}

const GHSRV_RequestHead * ghsrv_request_head(const GHSRV_Request * request) {
  return request == NULL || request->loop == NULL ? NULL : &request->head;
}

GHSRV_Result ghsrv_request_version(const GHSRV_Request * request,
    unsigned * out_major, unsigned * out_minor) {
  if (request == NULL || request->loop == NULL) {
    return GHSRV_ERR_INVALID;
  }
  if (out_major != NULL) {
    *out_major = request->version_major;
  }
  if (out_minor != NULL) {
    *out_minor = request->version_minor;
  }
  return GHSRV_OK;
}

const char * ghsrv_request_protocol(const GHSRV_Request * request) {
  if (request == NULL || request->loop == NULL) {
    return NULL;
  }
  if (request->version_major == 2) {
    return "HTTP/2";
  }
  return request->version_minor == 0 ? "HTTP/1.0" : "HTTP/1.1";
}

GHSRV_Result ghsrv_request_client(
    const GHSRV_Request * request, GHSRV_ClientInfo * out) {
  if (request == NULL || out == NULL || request->loop == NULL) {
    return GHSRV_ERR_INVALID;
  }
  memset(out, 0, sizeof *out);
  out->source = request->client_source;
  if (request->client_source == GHSRV_CLIENT_DIRECT) {
    out->has_address = request->has_addresses != 0;
    out->has_port = out->has_address;
    if (out->has_address) {
      out->address = request->peer;
    }
    return GHSRV_OK;
  }
  out->has_address = request->client_has_address != 0;
  out->has_port = request->client_has_port != 0;
  if (out->has_address) {
    out->address = request->client;
  }
  out->node = request->client_node;
  return GHSRV_OK;
}

GHSRV_EarlyMark ghsrv_request_early(const GHSRV_Request * request) {
  return request == NULL ? GHSRV_EARLY_NONE : request->early;
}

const GHSRV_TlsInfo * ghsrv_request_tls(const GHSRV_Request * request) {
  return request == NULL
      ? NULL
      : ghsrv_tls_record_info(gcu_atomic_ptr_load(&request->tls));
}

uint64_t ghsrv_request_id(const GHSRV_Request * request) {
  return request == NULL ? 0 : request->id;
}

const char * ghsrv_request_scheme(const GHSRV_Request * request) {
  return request == NULL ? NULL : request->scheme;
}

GHSRV_Result ghsrv_request_peer_address(
    const GHSRV_Request * request, GCU_Socket_Address * out) {
  if (request == NULL || out == NULL || !request->has_addresses) {
    return GHSRV_ERR_INVALID;
  }
  *out = request->peer;
  return GHSRV_OK;
}

GHSRV_Result ghsrv_request_local_address(
    const GHSRV_Request * request, GCU_Socket_Address * out) {
  if (request == NULL || out == NULL || !request->has_addresses) {
    return GHSRV_ERR_INVALID;
  }
  *out = request->local;
  return GHSRV_OK;
}

const GHSRV_Field * ghsrv_request_trailers(
    const GHSRV_Request * request, size_t * out_count) {
  size_t n = request == NULL ? 0 : request->trailer_count;
  if (out_count != NULL) {
    *out_count = n;
  }
  return n > 0 ? request->trailers : NULL;
}

// ---- Calls ------------------------------------------------------------------------

static void call_free(GHSRV_Call * call) {
  GHSRV_Request * r = call->request;
  const GHSRV_Allocator * a = r->allocator;
  const size_t fiber_read = call->fiber_read;
  gcu_allocator_free(a, call);
  drop_ref(r, fiber_read);
}

// A call holding a reference, with @p extra bytes after it for what it
// carries.
static GHSRV_Result call_new(GHSRV_Request * r, GHSRV_CallKind kind,
    const GHSRV_Completion * done, size_t extra, GHSRV_Call ** out) {
  if (extra > SIZE_MAX - sizeof(GHSRV_Call)) {
    return GHSRV_ERR_OOM;
  }
  GHSRV_Call * c =
      gcu_allocator_calloc(r->allocator, 1, sizeof(GHSRV_Call) + extra);
  if (c == NULL) {
    return GHSRV_ERR_OOM;
  }
  GHSRV_Result held = ghsrv_request_retain(r);
  if (held != GHSRV_OK) {
    gcu_allocator_free(r->allocator, c);
    return held;
  }
  c->request = r;
  c->kind = kind;
  if (done != NULL) {
    c->done = *done;
  }
  *out = c;
  return GHSRV_OK;
}

static void * call_extra(GHSRV_Call * c) {
  return c + 1;
}

// A completion whose post was refused. The loop it is for refuses posts
// once it has begun to be destroyed, and a call queued to the connection's
// loop just before the library let go is cancelled by that destroy, on the
// loop's own thread, with its completion due on the same loop: that
// completion is run here and now, on the thread it was due on, rather than
// lost. A completion due on a loop that is not the one this thread runs
// cannot be delivered at all (its loop is gone, which the caller was to
// prevent: GHSRV_Completion.loop must outlive the call's completion), and
// a post refused for want of memory is the same loss; both are freed
// unreported. Only a loop being destroyed is answered here: a post refused
// for memory on the loop's thread may come from inside an application call,
// and a completion never runs inside the call that started it.
static GHSRV_Result submit(GHSRV_Call * call);
static GHSRV_Result submit_posted(GHSRV_Call * call);

// The connection could not be told by a post: it looks for this when next it
// settles, which a WebSocket waiting on the reader has a deadline for.
static void owe_ws(GHSRV_Request * request, size_t what) {
  (void)GCU_MUTEX_LOCK(request->lock);
  if (request->attached && request->unseen != NULL) {
    gcu_atomic_size_store(&request->ws_owed, what);
    (void)gcu_atomic_size_fetch_add(request->unseen, 1);
  }
  (void)GCU_MUTEX_UNLOCK(request->lock);
}

size_t ghsrv_request_take_ws_owed(GHSRV_Request * request) {
  size_t what = gcu_atomic_size_load(&request->ws_owed);
  if (what != 0) {
    gcu_atomic_size_store(&request->ws_owed, 0);
  }
  return what;
}

static void report_unposted(GHSRV_Call * call, GCU_Loop * loop,
    GCU_Loop_Op * op, GCU_Loop_Result refused) {
  if (refused == GCU_LOOP_ERR_STATE && loop == call->request->loop &&
      gcu_thread_get_current_id() == call->request->loop_thread) {
    op->result.status = GCU_LOOP_CANCELLED;
    op->callback(op, op->user_data);
    return;
  }
  if (call->kind == GHSRV_CALL_WS_READ &&
      call->ws_event.type == GHSRV_WS_EV_MESSAGE) {
    // The reader will never see it, and no message is lost in silence.
    owe_ws(call->request, GHSRV_WS_OWED_FAILURE);
  }
  call_free(call);
}

static void on_complete(GCU_Loop_Op * op, void * user_data) {
  (void)op;
  GHSRV_Call * c = (GHSRV_Call *)user_data;
  c->done.fn(c->request, c->result, c->done.user_data);
  call_free(c);
}

void ghsrv_call_complete(GHSRV_Call * call, GHSRV_Result result) {
  // Content handed over is given back on the connection's thread, once the
  // engine has taken it or never will.
  if (call->release != NULL) {
    GHSRV_ReleaseFn release = call->release;
    call->release = NULL;
    release((void *)call->data, call->release_user);
  }
  call->result = result;
  if (call->done.fn == NULL) {
    call_free(call);
    return;
  }
  GCU_Loop * loop =
      call->done.loop != NULL ? call->done.loop : call->request->loop;
  gcu_loop_op_init(&call->op, on_complete, call);
  GCU_Loop_Result posted = post(loop, &call->op);
  if (posted != GCU_LOOP_OK) {
    report_unposted(call, loop, &call->op, posted);
  }
}

static void on_read_complete(GCU_Loop_Op * op, void * user_data) {
  (void)op;
  GHSRV_Call * c = (GHSRV_Call *)user_data;
  c->read_fn(c->request, c->result, c->slice, c->slice_len, c->slice_end,
      c->read_user);
  call_free(c);
}

static void on_accept_complete(GCU_Loop_Op * op, void * user_data) {
  (void)op;
  GHSRV_Call * c = (GHSRV_Call *)user_data;
  c->ws_accept_fn(c->request, c->result, c->ws_status, c->read_user);
  call_free(c);
}

// On the thread of the fiber that took a message, which has suspended or
// ended since: its reader has returned. Posted whatever the thread, so that
// it follows what the fiber sent.
static void on_reader_suspended(GCU_Loop_Op * op, void * user_data) {
  (void)op;
  GHSRV_Call * c = (GHSRV_Call *)user_data;
  GHSRV_Request * r = c->request;
  // One more, to say so another way if the post fails and the call is freed.
  const int held = ghsrv_request_retain(r) == GHSRV_OK;
  if (submit_posted(c) == GHSRV_ERR_IO && held) {
    owe_ws(r, GHSRV_WS_OWED_RESUME);
  }
  if (held) {
    ghsrv_request_release(r);
  }
}

void ghsrv_request_ws_message_taken(GHSRV_Request * request, GCU_Loop * loop) {
  (void)GCU_MUTEX_LOCK(request->lock);
  GHSRV_Call * c = request->ws_unreturned;
  request->ws_unreturned = NULL;
  (void)GCU_MUTEX_UNLOCK(request->lock);
  if (c == NULL) {
    return;
  }
  if (ghsrv_request_retain(request) != GHSRV_OK) {
    gcu_allocator_free(request->allocator, c);
    owe_ws(request, GHSRV_WS_OWED_RESUME);
    return;
  }
  c->kind = GHSRV_CALL_WS_RESUME;
  gcu_loop_op_init(&c->op, on_reader_suspended, c);
  if (post(loop, &c->op) != GCU_LOOP_OK) {
    call_free(c); // the fiber holds the request
    owe_ws(request, GHSRV_WS_OWED_RESUME);
  }
}

static void on_ws_read_complete(GCU_Loop_Op * op, void * user_data) {
  (void)op;
  GHSRV_Call * c = (GHSRV_Call *)user_data;
  if (c->fiber_read != 0 && c->result == GHSRV_OK &&
      c->ws_event.type == GHSRV_WS_EV_MESSAGE) {
    // The fiber has yet to run, and may not have asked: the call waits on the
    // request until it takes the message.
    GHSRV_Request * request = c->request;
    const GHSRV_WsReadFn fn = c->ws_read_fn;
    const GHSRV_WsEvent event = c->ws_event;
    void * const user = c->read_user;
    c->fiber_read = 0;
    (void)GCU_MUTEX_LOCK(request->lock);
    request->ws_unreturned = c;
    (void)GCU_MUTEX_UNLOCK(request->lock);
    fn(request, GHSRV_OK, &event, user);
    drop_ref(request, GHSRV_REF_FIBER_WS_READ);
    return;
  }
  // Read before the reader runs: the view is its own only until it asks for
  // the next.
  const int message =
      c->result == GHSRV_OK && c->ws_event.type == GHSRV_WS_EV_MESSAGE;
  c->ws_read_fn(c->request, c->result, &c->ws_event, c->read_user);
  if (!message) {
    call_free(c);
    return;
  }
  // The engine decodes no further until the reader has returned, so that what
  // it answers goes ahead of whatever the peer sent next. Tell it, the call
  // itself carrying the news.
  GHSRV_Request * r = c->request;
  if (ghsrv_request_retain(r) != GHSRV_OK) {
    call_free(c);
    owe_ws(r, GHSRV_WS_OWED_FAILURE);
    return;
  }
  c->kind = GHSRV_CALL_WS_RESUME;
  if (submit(c) == GHSRV_ERR_IO) {
    owe_ws(r, GHSRV_WS_OWED_RESUME);
  }
  ghsrv_request_release(r);
}

// Posts a read's delivery to its loop. That one for a fiber is coming is on
// the request before it can arrive: a fiber that finds the request canceled
// waits for it, and for nothing else.
static void post_delivery(GHSRV_Call * call) {
  GHSRV_Request * r = call->request;
  GCU_Loop * loop = call->read_loop != NULL ? call->read_loop : r->loop;
  const int coming = call->fiber_read != 0 && call->result == GHSRV_OK;
  if (coming) {
    (void)GCU_MUTEX_LOCK(r->lock);
    r->fiber_coming |= call->fiber_read;
    (void)GCU_MUTEX_UNLOCK(r->lock);
  }
  const GCU_Loop_Result posted = post(loop, &call->op);
  if (posted != GCU_LOOP_OK) {
    if (coming) {
      (void)GCU_MUTEX_LOCK(r->lock);
      r->fiber_coming &= ~call->fiber_read;
      (void)GCU_MUTEX_UNLOCK(r->lock);
    }
    report_unposted(call, loop, &call->op, posted);
  }
}

void ghsrv_call_deliver_read(GHSRV_Call * call, GHSRV_Result result,
    const uint8_t * data, size_t len, int end) {
  call->result = result;
  call->slice = len > 0 ? data : NULL;
  call->slice_len = len;
  call->slice_end = end;
  gcu_loop_op_init(&call->op, on_read_complete, call);
  post_delivery(call);
}

// On the connection's thread: carry the call out now.
static GHSRV_Result perform(GHSRV_Call * call) {
  GHSRV_Request * r = call->request;
  if (r->session == NULL) {
    // The library has let go: the request was canceled, or its response
    // ended.
    return r->cancelled ? GHSRV_ERR_CANCELLED : GHSRV_ERR_INVALID;
  }
  return ghsrv_session_perform(r->session, call);
}

static void on_call(GCU_Loop_Op * op, void * user_data) {
  GHSRV_Call * c = (GHSRV_Call *)user_data;
  GHSRV_Request * request = c->request;
  (void)GCU_MUTEX_LOCK(request->lock);
  const int last = --request->calls_posted == 0;
  (void)GCU_MUTEX_UNLOCK(request->lock);
  // The content the handler left undecided is asked for behind the last call
  // that could have refused it. The reference is for that: the call may be
  // freed, and the request with it. One that cannot be had leaves the client
  // to its own wait, which RFC 9110 section 10.1.1 has it bound.
  const int due = last && request->content_deferred &&
      ghsrv_request_retain(request) == GHSRV_OK;
  GHSRV_Result r = op->result.status == GCU_LOOP_OK ? perform(c)
                                                    : GHSRV_ERR_CANCELLED;
  if (r != GHSRV_OK) {
    if (c->kind == GHSRV_CALL_READ) {
      ghsrv_call_deliver_read(c, r, NULL, 0, 0);
    } else if (c->kind == GHSRV_CALL_WS_READ) {
      ghsrv_call_deliver_ws_read(c, r, NULL);
    } else if (c->kind == GHSRV_CALL_WS_ACCEPT) {
      ghsrv_call_report_accept(c, r, 0);
    } else {
      ghsrv_call_complete(c, r);
    }
  }
  if (due) {
    request->content_deferred = 0;
    if (request->session != NULL) {
      ghsrv_session_want_content(request->session, request);
    }
    ghsrv_request_release(request);
  }
}

// On the connection's thread the call runs now and a failure is returned;
// from any other it is posted, and its outcome reported.
static GHSRV_Result submit(GHSRV_Call * call) {
  GHSRV_Request * r = call->request;
  // A call made on a fiber is posted even on the connection's thread: run in
  // place, the engine could enter the application's handler on that fiber's
  // stack, for the next request of the connection.
  if (gcu_thread_get_current_id() == r->loop_thread &&
      gcu_fiber_current() == NULL) {
    GHSRV_Result result = perform(call);
    if (result != GHSRV_OK) {
      if (call->release != NULL) {
        // Not taken: the content stays the caller's.
        call->release = NULL;
      }
      call_free(call);
    }
    return result;
  }
  return submit_posted(call);
}

static GHSRV_Result submit_posted(GHSRV_Call * call) {
  GHSRV_Request * r = call->request;
  gcu_loop_op_init(&call->op, on_call, call);
  (void)GCU_MUTEX_LOCK(r->lock);
  if (!r->attached) {
    // The library has let go, on the connection's thread, and nothing
    // there writes the request again; the lock orders this read after it.
    // The connection's loop may already be gone, so the failure is
    // returned here, as on that thread, and no completion follows.
    (void)GCU_MUTEX_UNLOCK(r->lock);
    GHSRV_Result result = r->cancelled ? GHSRV_ERR_CANCELLED
                                       : GHSRV_ERR_INVALID;
    call->release = NULL;
    call_free(call);
    return result;
  }
  // Counted under the lock the post is made under, so never seen short.
  GCU_Loop_Result posted = post(r->loop, &call->op);
  r->calls_posted += posted == GCU_LOOP_OK;
  (void)GCU_MUTEX_UNLOCK(r->lock);
  if (posted != GCU_LOOP_OK) {
    call->release = NULL;
    call_free(call);
    return GHSRV_ERR_IO;
  }
  return GHSRV_OK;
}

// A result for the application: a refusal for want of memory is remembered,
// so that a request let go of after it is answered as the server's want of
// memory (503 and close), not as a handler that failed (500).
static GHSRV_Result noted(GHSRV_Request * request, GHSRV_Result result) {
  if (result == GHSRV_ERR_OOM) {
    gcu_atomic_size_store(&request->memory_refused, 1);
  }
  return result;
}

int ghsrv_request_memory_refused(const GHSRV_Request * request) {
  return gcu_atomic_size_load(&request->memory_refused) != 0;
}

GHSRV_Result ghsrv_request_respond(GHSRV_Request * request,
    const GHSRV_ResponseHead * head, int end, const GHSRV_Completion * done) {
  size_t extra = 0;
  if (request == NULL || request->loop == NULL || head == NULL ||
      !fields_are_valid(head->fields, head->field_count)) {
    return GHSRV_ERR_INVALID;
  }
  if (!fields_size(head->fields, head->field_count, &extra)) {
    return noted(request, GHSRV_ERR_OOM);
  }
  GHSRV_Call * c = NULL;
  GHSRV_Result r = call_new(request, GHSRV_CALL_RESPOND, done, extra, &c);
  if (r != GHSRV_OK) {
    return noted(request, r);
  }
  c->head = *head;
  c->fields = (GHSRV_Field *)call_extra(c);
  copy_fields(c->fields, head->fields, head->field_count);
  c->head.fields = head->field_count > 0 ? c->fields : NULL;
  c->field_count = head->field_count;
  c->end = end != 0;
  return noted(request, submit(c));
}

static GHSRV_Result write_call(GHSRV_Request * request, const void * data,
    size_t len, int end, int copy, GHSRV_ReleaseFn release,
    void * release_user, const GHSRV_Completion * done) {
  if (request == NULL || request->loop == NULL ||
      (data == NULL && len > 0)) {
    return GHSRV_ERR_INVALID;
  }
  GHSRV_Call * c = NULL;
  GHSRV_Result r =
      call_new(request, GHSRV_CALL_WRITE, done, copy ? len : 0, &c);
  if (r != GHSRV_OK) {
    return noted(request, r);
  }
  if (copy) {
    if (len > 0) {
      memcpy(call_extra(c), data, len);
    }
    c->data = (const uint8_t *)call_extra(c);
  } else {
    c->data = (const uint8_t *)data;
    c->release = release;
    c->release_user = release_user;
  }
  c->len = len;
  c->end = end != 0;
  return noted(request, submit(c));
}

GHSRV_Result ghsrv_request_write(GHSRV_Request * request, const void * data,
    size_t len, int end, const GHSRV_Completion * done) {
  return write_call(request, data, len, end, 1, NULL, NULL, done);
}

GHSRV_Result ghsrv_request_write_handover(GHSRV_Request * request,
    void * data, size_t len, int end, GHSRV_ReleaseFn release,
    void * release_user, const GHSRV_Completion * done) {
  return write_call(
      request, data, len, end, 0, release, release_user, done);
}

GHSRV_Result ghsrv_request_finish(GHSRV_Request * request,
    const GHSRV_Field * trailers, size_t count, const GHSRV_Completion * done) {
  size_t extra = 0;
  if (request == NULL || request->loop == NULL ||
      !fields_are_valid(trailers, count)) {
    return GHSRV_ERR_INVALID;
  }
  if (!fields_size(trailers, count, &extra)) {
    return noted(request, GHSRV_ERR_OOM);
  }
  GHSRV_Call * c = NULL;
  GHSRV_Result r = call_new(request, GHSRV_CALL_FINISH, done, extra, &c);
  if (r != GHSRV_OK) {
    return noted(request, r);
  }
  c->fields = (GHSRV_Field *)call_extra(c);
  copy_fields(c->fields, trailers, count);
  c->field_count = count;
  return noted(request, submit(c));
}

GHSRV_Result ghsrv_request_request_client_auth(GHSRV_Request * request,
    GTLS_ClientAuthMode mode, const GHSRV_Completion * done) {
  if (request == NULL || request->loop == NULL ||
      (mode != GTLS_CLIENT_AUTH_REQUEST && mode != GTLS_CLIENT_AUTH_REQUIRE)) {
    return GHSRV_ERR_INVALID;
  }
  GHSRV_Call * c = NULL;
  GHSRV_Result r = call_new(request, GHSRV_CALL_PHA, done, 0, &c);
  if (r != GHSRV_OK) {
    return noted(request, r);
  }
  c->pha_mode = mode;
  return noted(request, submit(c));
}

GHSRV_Result ghsrv_request_abort(
    GHSRV_Request * request, const GHSRV_Completion * done) {
  if (request == NULL || request->loop == NULL) {
    return GHSRV_ERR_INVALID;
  }
  GHSRV_Call * c = NULL;
  GHSRV_Result r = call_new(request, GHSRV_CALL_ABORT, done, 0, &c);
  if (r != GHSRV_OK) {
    return noted(request, r);
  }
  return noted(request, submit(c));
}

// A read's call, made. @p fiber is a fiber's read's bit, 0 for the
// application's own; the bit and the call's reference go together.
static GHSRV_Result submit_read(GHSRV_Call * c, size_t fiber) {
  GHSRV_Request * request = c->request;
  if (fiber != 0) {
    c->fiber_read = fiber;
    size_t w = gcu_atomic_size_load(&request->refs);
    while (!gcu_atomic_size_compare_exchange(&request->refs, &w, w | fiber)) {
    }
    (void)GCU_MUTEX_LOCK(request->lock);
    request->fiber_coming &= ~fiber;
    (void)GCU_MUTEX_UNLOCK(request->lock);
  }
  return noted(request, submit(c));
}

static GHSRV_Result read_call(GHSRV_Request * request, GHSRV_ReadFn fn,
    void * user_data, GCU_Loop * loop, size_t fiber) {
  if (request == NULL || request->loop == NULL || fn == NULL) {
    return GHSRV_ERR_INVALID;
  }
  GHSRV_Call * c = NULL;
  GHSRV_Result r = call_new(request, GHSRV_CALL_READ, NULL, 0, &c);
  if (r != GHSRV_OK) {
    return noted(request, r);
  }
  c->read_fn = fn;
  c->read_user = user_data;
  c->read_loop = loop;
  return submit_read(c, fiber);
}

GHSRV_Result ghsrv_request_read_submit(GHSRV_Request * request, GHSRV_ReadFn fn,
    void * user_data, GCU_Loop * loop) {
  return read_call(request, fn, user_data, loop, GHSRV_REF_FIBER_READ);
}

GHSRV_Result ghsrv_request_read(GHSRV_Request * request, GHSRV_ReadFn fn,
    void * user_data, GCU_Loop * loop) {
  if (request != NULL && request->has_lock) {
    (void)GCU_MUTEX_LOCK(request->lock);
    const int held = request->fiber_read != NULL;
    (void)GCU_MUTEX_UNLOCK(request->lock);
    if (held) {
      return GHSRV_ERR_INVALID; // a fiber's read waits
    }
  }
  return read_call(request, fn, user_data, loop, 0);
}

// ---- The WebSocket calls ---------------------------------------------------------

void ghsrv_call_report_accept(
    GHSRV_Call * call, GHSRV_Result result, unsigned status) {
  call->ws_status = status;
  // The accept's outcome travels as a completion whose function is the
  // accept's own report.
  call->result = result;
  gcu_loop_op_init(&call->op, on_accept_complete, call);
  GCU_Loop * loop = call->read_loop != NULL ? call->read_loop : call->request->loop;
  GCU_Loop_Result posted = post(loop, &call->op);
  if (posted != GCU_LOOP_OK) {
    report_unposted(call, loop, &call->op, posted);
  }
}

void ghsrv_call_deliver_ws_read(
    GHSRV_Call * call, GHSRV_Result result, const GHSRV_WsEvent * event) {
  call->result = result;
  memset(&call->ws_event, 0, sizeof call->ws_event);
  if (event != NULL) {
    call->ws_event = *event;
  }
  gcu_loop_op_init(&call->op, on_ws_read_complete, call);
  post_delivery(call);
}

void ghsrv_ws_options_default(GHSRV_WsOptions * options) {
  if (options == NULL) {
    return;
  }
  memset(options, 0, sizeof *options);
  options->deflate.enabled = true;
  options->compress_min_bytes = GHTTP_WS_SESSION_DEFAULT_COMPRESS_MIN;
}

GHSRV_Result ghsrv_ws_accept(GHSRV_Request * request,
    const GHSRV_WsOptions * options, GHSRV_WsAcceptFn done, void * user_data,
    GCU_Loop * loop) {
  if (request == NULL || request->loop == NULL || done == NULL) {
    return GHSRV_ERR_INVALID;
  }
  GHSRV_WsOptions o;
  if (options != NULL) {
    o = *options;
  } else {
    ghsrv_ws_options_default(&o);
  }
  if (!fields_are_valid(o.fields, o.field_count) ||
      (o.subprotocol_count > 0 && o.subprotocols == NULL)) {
    return GHSRV_ERR_INVALID;
  }
  size_t fbytes = 0;
  size_t extra = 0;
  if (!fields_size(o.fields, o.field_count, &fbytes) ||
      o.subprotocol_count > SIZE_MAX / sizeof(char *) ||
      !add_size(&extra, o.subprotocol_count * sizeof(char *)) ||
      !add_size(&extra, fbytes)) {
    return noted(request, GHSRV_ERR_OOM);
  }
  for (size_t i = 0; i < o.subprotocol_count; i++) {
    if (o.subprotocols[i] == NULL || !add_size(&extra, strlen(o.subprotocols[i]) + 1)) {
      return GHSRV_ERR_INVALID;
    }
  }
  GHSRV_Call * c = NULL;
  GHSRV_Result r = call_new(request, GHSRV_CALL_WS_ACCEPT, NULL, extra, &c);
  if (r != GHSRV_OK) {
    return noted(request, r);
  }
  char * p = (char *)call_extra(c);
  const char ** ptrs = (const char **)p;
  p += o.subprotocol_count * sizeof(char *);
  GHSRV_Field * fields = (GHSRV_Field *)p;
  p = copy_fields(fields, o.fields, o.field_count);
  for (size_t i = 0; i < o.subprotocol_count; i++) {
    size_t n = strlen(o.subprotocols[i]) + 1;
    memcpy(p, o.subprotocols[i], n);
    ptrs[i] = p;
    p += n;
  }
  c->ws_options = o;
  c->ws_options.subprotocols = o.subprotocol_count > 0 ? ptrs : NULL;
  c->ws_options.fields = o.field_count > 0 ? fields : NULL;
  c->ws_accept_fn = done;
  c->read_user = user_data;
  c->read_loop = loop;
  return noted(request, submit(c));
}

GHSRV_Result ghsrv_ws_agreed(
    const GHSRV_Request * request, GHSRV_WsAgreed * out) {
  if (request == NULL || out == NULL || request->ws_subprotocol == NULL) {
    return GHSRV_ERR_INVALID;
  }
  out->subprotocol = request->ws_subprotocol;
  out->deflate = request->ws_deflate;
  return GHSRV_OK;
}

static GHSRV_Result ws_read_call(GHSRV_Request * request, GHSRV_WsReadFn fn,
    void * user_data, GCU_Loop * loop, size_t fiber) {
  if (request == NULL || request->loop == NULL || fn == NULL) {
    return GHSRV_ERR_INVALID;
  }
  GHSRV_Call * c = NULL;
  GHSRV_Result r = call_new(request, GHSRV_CALL_WS_READ, NULL, 0, &c);
  if (r != GHSRV_OK) {
    return noted(request, r);
  }
  c->ws_read_fn = fn;
  c->read_user = user_data;
  c->read_loop = loop;
  return submit_read(c, fiber);
}

GHSRV_Result ghsrv_request_ws_read_submit(GHSRV_Request * request,
    GHSRV_WsReadFn fn, void * user_data, GCU_Loop * loop) {
  return ws_read_call(request, fn, user_data, loop, GHSRV_REF_FIBER_WS_READ);
}

GHSRV_Result ghsrv_ws_read(GHSRV_Request * request, GHSRV_WsReadFn fn,
    void * user_data, GCU_Loop * loop) {
  if (request != NULL && request->has_lock) {
    (void)GCU_MUTEX_LOCK(request->lock);
    const int held = request->fiber_ws_read != NULL;
    (void)GCU_MUTEX_UNLOCK(request->lock);
    if (held) {
      return GHSRV_ERR_INVALID; // a fiber's read waits
    }
  }
  return ws_read_call(request, fn, user_data, loop, 0);
}

static GHSRV_Result ws_send_call(GHSRV_Request * request, bool binary,
    const void * data, size_t len, bool end, int copy, GHSRV_ReleaseFn release,
    void * release_user, const GHSRV_Completion * done) {
  if (request == NULL || request->loop == NULL || (data == NULL && len > 0)) {
    return GHSRV_ERR_INVALID;
  }
  GHSRV_Call * c = NULL;
  GHSRV_Result r =
      call_new(request, GHSRV_CALL_WS_SEND, done, copy ? len : 0, &c);
  if (r != GHSRV_OK) {
    return noted(request, r);
  }
  if (copy) {
    if (len > 0) {
      memcpy(call_extra(c), data, len);
    }
    c->data = (const uint8_t *)call_extra(c);
  } else {
    c->data = (const uint8_t *)data;
    c->release = release;
    c->release_user = release_user;
  }
  c->len = len;
  c->end = end;
  c->ws_binary = binary;
  return noted(request, submit(c));
}

GHSRV_Result ghsrv_ws_send(GHSRV_Request * request, bool binary,
    const void * data, size_t len, bool end, const GHSRV_Completion * done) {
  return ws_send_call(request, binary, data, len, end, 1, NULL, NULL, done);
}

GHSRV_Result ghsrv_ws_send_handover(GHSRV_Request * request,
    bool binary, void * data, size_t len, bool end, GHSRV_ReleaseFn release,
    void * release_user, const GHSRV_Completion * done) {
  return ws_send_call(
      request, binary, data, len, end, 0, release, release_user, done);
}

GHSRV_Result ghsrv_ws_ping(GHSRV_Request * request, const void * data,
    size_t len, const GHSRV_Completion * done) {
  if (request == NULL || request->loop == NULL || (data == NULL && len > 0) ||
      len > 125) {
    return GHSRV_ERR_INVALID;
  }
  GHSRV_Call * c = NULL;
  GHSRV_Result r = call_new(request, GHSRV_CALL_WS_PING, done, len, &c);
  if (r != GHSRV_OK) {
    return noted(request, r);
  }
  if (len > 0) {
    memcpy(call_extra(c), data, len);
  }
  c->data = (const uint8_t *)call_extra(c);
  c->len = len;
  return noted(request, submit(c));
}

GHSRV_Result ghsrv_ws_close(GHSRV_Request * request, uint16_t code,
    const void * reason, size_t reason_len, const GHSRV_Completion * done) {
  if (request == NULL || request->loop == NULL ||
      (reason == NULL && reason_len > 0) || reason_len > 123) {
    return GHSRV_ERR_INVALID;
  }
  GHSRV_Call * c = NULL;
  GHSRV_Result r = call_new(request, GHSRV_CALL_WS_CLOSE, done, reason_len, &c);
  if (r != GHSRV_OK) {
    return noted(request, r);
  }
  if (reason_len > 0) {
    memcpy(call_extra(c), reason, reason_len);
  }
  c->data = (const uint8_t *)call_extra(c);
  c->len = reason_len;
  c->ws_code = code;
  return noted(request, submit(c));
}
