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
 * An allocator that overwrites every block before it gives it back.
 *
 * Given as ::GHSRV_ServerConfig.allocator, it covers whatever the server
 * received or decrypted: the server's budget takes its memory from here, and
 * the connections, the TLS connections, the HTTP parsers and the requests take
 * theirs from the budget. Three things an allocator like it has to get right:
 *
 *  - `free` is not told a block's size, so each block keeps it;
 *  - `realloc` must not be the C library's, which may move a block and leave
 *    the old one as it was;
 *  - the overwriting must not be one the compiler may drop as a store nobody
 *    reads.
 *
 * The libraries overwrite what a call of theirs worked on outside the
 * allocator's blocks, on the stack, before it returns, and bind their calls into
 * each other when they are loaded. A program's own calls are bound at their
 * first use unless it is linked with `-Wl,-z,now` too, as the examples are:
 * bound late, the first call of a function has the dynamic linker save the
 * vector registers on the stack, and with them octets that a copy just moved.
 * It is the program's flag that counts for a library linked into it statically.
 * On Windows a program's imports are bound when it is loaded.
 *
 * This does not cover what the application copies out of a request, what the
 * operating system holds, or a page the system has written to its swap space.
 */

#ifndef GHSRV_EXAMPLES_WIPING_H
#define GHSRV_EXAMPLES_WIPING_H

#include <ghoti.io/http-server/http-server.h>

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/** What stands before a block: its size, and the padding that keeps the block
 *  aligned for any type. */
typedef union WipingHeader {
  size_t size;
  long long ll;
  long double ld;
  void * p;
} WipingHeader;

/** memset through a pointer the compiler must read, so that it cannot know the
 *  call and drop it. */
static inline void wiping_clear(void * p, size_t n) {
  static void * (*volatile const set)(void *, int, size_t) = memset;
  (void)set(p, 0, n);
}

static inline void * wiping_malloc(void * ctx, size_t n) {
  (void)ctx;
  if (n > SIZE_MAX - sizeof(WipingHeader)) {
    return NULL;
  }
  WipingHeader * h = (WipingHeader *)malloc(sizeof *h + n);
  if (h == NULL) {
    return NULL;
  }
  h->size = n;
  return h + 1;
}

static inline void * wiping_calloc(void * ctx, size_t count, size_t size) {
  if (size != 0 && count > SIZE_MAX / size) {
    return NULL;
  }
  void * p = wiping_malloc(ctx, count * size);
  if (p != NULL) {
    memset(p, 0, count * size);
  }
  return p;
}

static inline void wiping_free(void * ctx, void * p) {
  (void)ctx;
  if (p == NULL) {
    return;
  }
  WipingHeader * h = (WipingHeader *)p - 1;
  wiping_clear(h, sizeof *h + h->size);
  free(h);
}

static inline void * wiping_realloc(void * ctx, void * p, size_t n) {
  if (p == NULL) {
    return wiping_malloc(ctx, n);
  }
  void * q = wiping_malloc(ctx, n);
  if (q == NULL) {
    return NULL; // the old block is as it was
  }
  const size_t old = ((const WipingHeader *)p - 1)->size;
  memcpy(q, p, old < n ? old : n);
  wiping_free(ctx, p);
  return q;
}

/** The allocator. It keeps nothing and may be used from any thread. */
static inline GHSRV_Allocator wiping_allocator(void) {
  GHSRV_Allocator a;
  memset(&a, 0, sizeof a);
  a.malloc_fn = wiping_malloc;
  a.calloc_fn = wiping_calloc;
  a.realloc_fn = wiping_realloc;
  a.free_fn = wiping_free;
  return a;
}

#endif // GHSRV_EXAMPLES_WIPING_H
