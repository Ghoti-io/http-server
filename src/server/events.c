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
 * The queue of a server's own events, emptied by one of its loops.
 */

#include <ghoti.io/http-server/macros.h>

#include "events.h"

#include "../observe/counts_internal.h"

#include <ghoti.io/cutil/allocator.h>
#include <ghoti.io/cutil/atomic.h>

#include <string.h>

GHSRV_Result ghsrv_events_init(GHSRV_EventQueue * q, GHSRV_Observer * observer,
    GNIO_Server * net, const GHSRV_Allocator * allocator) {
  memset(q, 0, sizeof *q);
  q->to = observer;
  q->net = net;
  q->allocator = allocator;
  q->last = &q->first;
  return GCU_MUTEX_CREATE(q->lock) == 0 ? GHSRV_OK : GHSRV_ERR_OOM;
}

static void dropped(GHSRV_EventQueue * q) {
  ghsrv_counts_add(
      q->to->counts != NULL ? &q->to->counts->reports_dropped : NULL, 1);
}

static void node_free(GHSRV_EventQueue * q, GHSRV_EventNode * node) {
  if (node != &q->stop) {
    gcu_allocator_free(q->allocator, node);
  }
}

// Takes all that waits, which counts until it has been told. Under the lock.
static GHSRV_EventNode * take(GHSRV_EventQueue * q) {
  GHSRV_EventNode * all = q->first;
  q->first = NULL;
  q->last = &q->first;
  return all;
}

// No loop will come for what waits, and none is telling. Under the lock.
static void drop_waiting(GHSRV_EventQueue * q) {
  for (GHSRV_EventNode *node = take(q), *next; node != NULL; node = next) {
    next = node->next;
    dropped(q);
    node_free(q, node);
  }
  q->waiting = 0;
}

static void on_posted(GCU_Loop_Op * op, void * user_data);

// Has a loop run on_posted(). Under the lock.
static int post(GHSRV_EventQueue * q) {
  gcu_loop_op_init(&q->op, on_posted, q);
  return gnio_server_post(q->net, &q->op) == GNIO_OK;
}

// Has a loop give what waits, unless one is about to. Under the lock.
static void send_all(GHSRV_EventQueue * q) {
  if (q->posted || q->first == NULL) {
    return;
  }
  // Counted first: the loop may be done with it before this goes on.
  (void)gcu_atomic_size_fetch_add(&q->to->posted, 1);
  q->posted = 1;
  if (post(q)) {
    return;
  }
  q->posted = 0;
  (void)gcu_atomic_size_fetch_sub(&q->to->posted, 1);
  if (q->stopping) {
    drop_waiting(q);
  }
}

// On a loop's thread, run by it or, when it is being destroyed, cancelled:
// neither is inside a call of the application's into this library.
//
// One round: what waits as it begins. What its hooks lead to is for the next,
// a turn of the loop later, so that a hook that always leads to another event
// leaves the loop its other work; and with no loop to take a next one it is
// not told, or the destroy of the last loop would never end.
static void on_posted(GCU_Loop_Op * op, void * user_data) {
  (void)op;
  GHSRV_EventQueue * q = (GHSRV_EventQueue *)user_data;
  (void)GCU_MUTEX_LOCK(q->lock);
  GHSRV_EventNode * node = take(q);
  (void)GCU_MUTEX_UNLOCK(q->lock);
  while (node != NULL) {
    GHSRV_EventNode * next = node->next;
    const int counted = node->counted;
    ghsrv_observer_give(q->to, &node->event);
    node_free(q, node);
    if (counted) {
      (void)GCU_MUTEX_LOCK(q->lock);
      q->waiting--;
      (void)GCU_MUTEX_UNLOCK(q->lock);
    }
    node = next;
  }
  (void)GCU_MUTEX_LOCK(q->lock);
  if (q->first != NULL) {
    if (post(q)) {
      (void)GCU_MUTEX_UNLOCK(q->lock);
      return;
    }
    // A server that is not stopping may be given another loop.
    if (q->stopping) {
      drop_waiting(q);
    }
  }
  q->posted = 0;
  (void)GCU_MUTEX_UNLOCK(q->lock);
  // Last: the server may be destroyed from here on.
  (void)gcu_atomic_size_fetch_sub(&q->to->posted, 1);
}

// Under the lock.
static void append(GHSRV_EventQueue * q, GHSRV_EventNode * node) {
  node->next = NULL;
  *q->last = node;
  q->last = &node->next;
}

void ghsrv_events_tell(GHSRV_EventQueue * q, const GHSRV_EventFacts * facts) {
  if (q->to->config.on_event == NULL) {
    return;
  }
  GHSRV_EventNode * node = gcu_allocator_calloc(q->allocator, 1, sizeof *node);
  if (node == NULL) {
    dropped(q);
    return;
  }
  ghsrv_report_event(facts, &node->event);
  (void)GCU_MUTEX_LOCK(q->lock);
  if (q->waiting == GHSRV_EVENTS_WAITING_MAX) {
    dropped(q);
    node_free(q, node);
  } else {
    q->waiting++;
    node->counted = 1;
    append(q, node);
    send_all(q);
  }
  (void)GCU_MUTEX_UNLOCK(q->lock);
}

// One of those set aside, or NULL.
static GHSRV_EventNode * unreserve(GHSRV_EventQueue * q) {
  (void)GCU_MUTEX_LOCK(q->lock);
  GHSRV_EventNode * node = q->reserve;
  if (node != NULL) {
    q->reserve = node->next;
  }
  (void)GCU_MUTEX_UNLOCK(q->lock);
  return node;
}

GHSRV_Result ghsrv_events_reserve(GHSRV_EventQueue * q) {
  if (q->to->config.on_event == NULL) {
    return GHSRV_OK;
  }
  GHSRV_EventNode * node = gcu_allocator_calloc(q->allocator, 1, sizeof *node);
  if (node == NULL) {
    return GHSRV_ERR_OOM;
  }
  (void)GCU_MUTEX_LOCK(q->lock);
  node->next = q->reserve;
  q->reserve = node;
  (void)GCU_MUTEX_UNLOCK(q->lock);
  return GHSRV_OK;
}

void ghsrv_events_unreserve(GHSRV_EventQueue * q) {
  gcu_allocator_free(q->allocator, unreserve(q));
}

void ghsrv_events_tell_reserved(
    GHSRV_EventQueue * q, const GHSRV_EventFacts * facts) {
  GHSRV_EventNode * node = unreserve(q);
  if (node == NULL) { // nobody asked to be told
    return;
  }
  ghsrv_report_event(facts, &node->event);
  (void)GCU_MUTEX_LOCK(q->lock);
  append(q, node);
  send_all(q);
  (void)GCU_MUTEX_UNLOCK(q->lock);
}

void ghsrv_events_tell_stop(
    GHSRV_EventQueue * q, const GHSRV_EventFacts * facts) {
  (void)GCU_MUTEX_LOCK(q->lock);
  q->stopping = 1;
  if (q->to->config.on_event != NULL) {
    ghsrv_report_event(facts, &q->stop.event);
    append(q, &q->stop);
    send_all(q);
  }
  (void)GCU_MUTEX_UNLOCK(q->lock);
}

void ghsrv_events_resume(GHSRV_EventQueue * q) {
  (void)GCU_MUTEX_LOCK(q->lock);
  send_all(q);
  (void)GCU_MUTEX_UNLOCK(q->lock);
}

void ghsrv_events_destroy(GHSRV_EventQueue * q) {
  while (q->reserve != NULL) {
    ghsrv_events_unreserve(q);
  }
  for (GHSRV_EventNode *node = take(q), *next; node != NULL; node = next) {
    next = node->next;
    node_free(q, node);
  }
  (void)GCU_MUTEX_DESTROY(q->lock);
}
