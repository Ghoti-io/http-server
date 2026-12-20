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
 * The anti-replay store: a hash table of ticket identifiers, chained through
 * one growing array, and a min-heap of the same entries by first use, so that
 * what has expired is found whatever order the clock gave the uses in.
 */

#include <ghoti.io/http-server/macros.h>

#include "store.h"

#include <ghoti.io/http-server/limits.h>
#include <ghoti.io/cutil/allocator.h>
#include <ghoti.io/cutil/mutex.h>
#include <ghoti.io/tls/session.h>

#include <string.h>

/** No entry. */
#define NONE UINT32_MAX
/** The entries the arrays start with. */
#define FIRST_ROOM 16u

typedef struct {
  uint8_t id[GHSRV_EARLY_ID_BYTES];
  int64_t first; /**< The Unix second it was taken. */
  uint32_t next; /**< In its bucket's chain, or in the free list. */
} Entry;

struct GHSRV_EarlyStore {
  const GHSRV_Allocator * base;      ///< The store itself.
  const GHSRV_Allocator * allocator; ///< Its entries.
  GCU_MUTEX_T lock;
  size_t max;       /**< The most entries. */
  size_t count;     /**< Held now. */
  size_t room;      /**< What the arrays hold; 0 before the first. */
  size_t buckets;   /**< A power of two, at least `room`. */
  Entry * entries;  /**< `room` of them; those below `used` were written. */
  uint32_t * heads; /**< `buckets` chain heads. */
  uint32_t * heap;  /**< `count` entry indices, the earliest first use first. */
  uint32_t used;
  uint32_t free_head;
  int64_t forgotten; /**< F: the latest first use no longer known. */
  int64_t created;
  uint32_t window_s;
};

static uint32_t window_of(uint32_t window_s) {
  return window_s != 0 ? window_s : GTLS_TICKET_AGE_WINDOW_DEFAULT;
}

/** R, in seconds. */
static uint64_t retention(const GHSRV_EarlyStore * s) {
  return 2 * (uint64_t)s->window_s + 2;
}

/** Non-zero while @p now is before @p since + R. */
static int within(const GHSRV_EarlyStore * s, int64_t since, int64_t now) {
  return now < since || (uint64_t)now - (uint64_t)since < retention(s);
}

/* The identifier is a SHA-256 of a ticket the server sealed, which no peer
 * chooses, so its first octets spread the chains as they are. */
static size_t bucket_of(const GHSRV_EarlyStore * s, const uint8_t * id) {
  uint32_t h;
  memcpy(&h, id, sizeof h);
  return h & (s->buckets - 1);
}

static int earlier(const GHSRV_EarlyStore * s, size_t a, size_t b) {
  return s->entries[s->heap[a]].first < s->entries[s->heap[b]].first;
}

static void swap(GHSRV_EarlyStore * s, size_t a, size_t b) {
  uint32_t t = s->heap[a];
  s->heap[a] = s->heap[b];
  s->heap[b] = t;
}

/** Puts entry @p index, the `count`-th, into the heap. */
static void heap_push(GHSRV_EarlyStore * s, uint32_t index) {
  size_t at = s->count;
  s->heap[at] = index;
  while (at > 0 && earlier(s, at, (at - 1) / 2)) {
    swap(s, at, (at - 1) / 2);
    at = (at - 1) / 2;
  }
}

/** Takes the earliest out of a heap of `count`. */
static uint32_t heap_pop(GHSRV_EarlyStore * s) {
  const uint32_t top = s->heap[0];
  const size_t left = s->count - 1;
  s->heap[0] = s->heap[left];
  size_t at = 0;
  for (;;) {
    size_t least = at;
    const size_t a = 2 * at + 1;
    const size_t b = a + 1;
    if (a < left && earlier(s, a, least)) {
      least = a;
    }
    if (b < left && earlier(s, b, least)) {
      least = b;
    }
    if (least == at) {
      return top;
    }
    swap(s, at, least);
    at = least;
  }
}

/** Forgets every entry whose R has passed at @p now, keeping F. (lock) */
static void expire(GHSRV_EarlyStore * s, int64_t now) {
  while (s->count > 0 && !within(s, s->entries[s->heap[0]].first, now)) {
    const uint32_t index = heap_pop(s);
    Entry * e = &s->entries[index];
    uint32_t * link = &s->heads[bucket_of(s, e->id)];
    while (*link != index) {
      link = &s->entries[*link].next;
    }
    *link = e->next;
    if (e->first > s->forgotten) {
      s->forgotten = e->first;
    }
    e->next = s->free_head;
    s->free_head = index;
    s->count--;
  }
}

/** Room for one more, or zero with the store as it was. (lock) */
static int grow(GHSRV_EarlyStore * s) {
  if (s->count < s->room) {
    return 1;
  }
  size_t room = s->room == 0 ? FIRST_ROOM : s->room * 2;
  if (room > s->max) {
    room = s->max;
  }
  size_t buckets = FIRST_ROOM;
  while (buckets < room) {
    buckets *= 2;
  }
  Entry * entries = gcu_allocator_calloc(s->allocator, room, sizeof *entries);
  uint32_t * heads =
      gcu_allocator_calloc(s->allocator, buckets, sizeof *heads);
  uint32_t * heap = gcu_allocator_calloc(s->allocator, room, sizeof *heap);
  if (entries == NULL || heads == NULL || heap == NULL) {
    gcu_allocator_free(s->allocator, entries);
    gcu_allocator_free(s->allocator, heads);
    gcu_allocator_free(s->allocator, heap);
    return 0;
  }
  // Full, so every one of the old entries is held and none is free.
  if (s->count > 0) {
    memcpy(entries, s->entries, s->count * sizeof *entries);
    memcpy(heap, s->heap, s->count * sizeof *heap);
  }
  gcu_allocator_free(s->allocator, s->entries);
  gcu_allocator_free(s->allocator, s->heads);
  gcu_allocator_free(s->allocator, s->heap);
  s->entries = entries;
  s->heads = heads;
  s->heap = heap;
  s->room = room;
  s->buckets = buckets;
  for (size_t i = 0; i < buckets; i++) {
    heads[i] = NONE;
  }
  for (uint32_t i = 0; i < s->count; i++) {
    const size_t b = bucket_of(s, entries[i].id);
    entries[i].next = heads[b];
    heads[b] = i;
  }
  return 1;
}

static int holds(const GHSRV_EarlyStore * s, const uint8_t * id) {
  if (s->count == 0) {
    return 0;
  }
  for (uint32_t i = s->heads[bucket_of(s, id)]; i != NONE;
      i = s->entries[i].next) {
    if (memcmp(s->entries[i].id, id, GHSRV_EARLY_ID_BYTES) == 0) {
      return 1;
    }
  }
  return 0;
}

static void record(GHSRV_EarlyStore * s, const uint8_t * id, int64_t now) {
  uint32_t index = s->free_head;
  if (index != NONE) {
    s->free_head = s->entries[index].next;
  } else {
    index = s->used++;
  }
  Entry * e = &s->entries[index];
  memcpy(e->id, id, GHSRV_EARLY_ID_BYTES);
  e->first = now;
  const size_t b = bucket_of(s, id);
  e->next = s->heads[b];
  s->heads[b] = index;
  heap_push(s, index);
  s->count++;
}

GHSRV_Result ghsrv_early_store_create(const GHSRV_Allocator * base,
    const GHSRV_Allocator * allocator,
    size_t max_entries, uint32_t window_s, int64_t now,
    GHSRV_EarlyStore ** out_store) {
  if (out_store == NULL || max_entries == 0 ||
      max_entries > GHSRV_EARLY_STORE_MAX) {
    return GHSRV_ERR_INVALID;
  }
  GHSRV_EarlyStore * s = gcu_allocator_calloc(base, 1, sizeof *s);
  if (s == NULL) {
    return GHSRV_ERR_OOM;
  }
  if (GCU_MUTEX_CREATE(s->lock) != 0) {
    gcu_allocator_free(base, s);
    return GHSRV_ERR_OOM;
  }
  s->base = base;
  s->allocator = allocator;
  s->max = max_entries;
  s->free_head = NONE;
  s->forgotten = now;
  s->created = now;
  s->window_s = window_of(window_s);
  *out_store = s;
  return GHSRV_OK;
}

void ghsrv_early_store_destroy(GHSRV_EarlyStore * store) {
  if (store == NULL) {
    return;
  }
  GCU_MUTEX_DESTROY(store->lock);
  gcu_allocator_free(store->allocator, store->entries);
  gcu_allocator_free(store->allocator, store->heads);
  gcu_allocator_free(store->allocator, store->heap);
  gcu_allocator_free(store->base, store);
}

void ghsrv_early_store_quiesce(GHSRV_EarlyStore * store) {
  GCU_MUTEX_LOCK(store->lock);
  for (size_t i = 0; i < store->count; i++) {
    const int64_t first = store->entries[store->heap[i]].first;
    if (first > store->forgotten) {
      store->forgotten = first;
    }
  }
  store->created = store->forgotten;
  gcu_allocator_free(store->allocator, store->entries);
  gcu_allocator_free(store->allocator, store->heads);
  gcu_allocator_free(store->allocator, store->heap);
  store->entries = NULL;
  store->heads = NULL;
  store->heap = NULL;
  store->count = 0;
  store->room = 0;
  store->buckets = 0;
  store->used = 0;
  store->free_head = NONE;
  GCU_MUTEX_UNLOCK(store->lock);
}

void ghsrv_early_store_window(GHSRV_EarlyStore * store, uint32_t window_s) {
  GCU_MUTEX_LOCK(store->lock);
  if (window_of(window_s) > store->window_s) {
    store->window_s = window_of(window_s);
  }
  GCU_MUTEX_UNLOCK(store->lock);
}

GHSRV_EarlyVerdict ghsrv_early_store_accept(GHSRV_EarlyStore * store,
    const uint8_t id[GHSRV_EARLY_ID_BYTES], int64_t now) {
  GHSRV_EarlyVerdict verdict = GHSRV_EARLY_STORE_ACCEPTED;
  GCU_MUTEX_LOCK(store->lock);
  expire(store, now);
  if (within(store, store->forgotten, now)) {
    verdict = store->forgotten == store->created ? GHSRV_EARLY_STORE_STARTUP
                                                 : GHSRV_EARLY_STORE_CLOCK;
  } else if (holds(store, id)) {
    verdict = GHSRV_EARLY_STORE_SEEN;
  } else if (store->count >= store->max || !grow(store)) {
    verdict = GHSRV_EARLY_STORE_FULL;
  } else {
    record(store, id, now);
  }
  GCU_MUTEX_UNLOCK(store->lock);
  return verdict;
}

size_t ghsrv_early_store_entries(GHSRV_EarlyStore * store) {
  GCU_MUTEX_LOCK(store->lock);
  const size_t n = store->count;
  GCU_MUTEX_UNLOCK(store->lock);
  return n;
}
