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
 * The events that calls into the server lead to: a stop, its end, a reload.
 *
 * None is told inside the call: the application may hold a lock of its own
 * over it that its hook takes too. Each is filled where it happens and joins
 * one queue, which one of the server's loops empties in order. With no loop
 * attached the queue waits for one; once the server is stopping none will
 * come, and what no loop took is counted as dropped, as is an event past the
 * most that may be untold. A listener's close is promised, so it has its memory
 * from when the listener is made, and needs no room among the others.
 */

#ifndef GHOTI_IO_GHSRV_SRC_SERVER_EVENTS_H
#define GHOTI_IO_GHSRV_SRC_SERVER_EVENTS_H

#include <ghoti.io/http-server/macros.h>

#include <ghoti.io/http-server/allocator.h>
#include <ghoti.io/http-server/report.h>

#include "../observe/observe_internal.h"

#include <ghoti.io/cutil/loop.h>
#include <ghoti.io/cutil/mutex.h>
#include <ghoti.io/net/server.h>

#ifdef __cplusplus
extern "C" {
#endif

/** @brief The most there are at a time whose hook has not returned: a loop that
 *         is slow to tell of them must not have a program that reloads in a
 *         circle fill the memory. The stop's own comes on top. */
#define GHSRV_EVENTS_WAITING_MAX 256

/** @brief An event waiting for a loop. */
typedef struct GHSRV_EventNode {
  struct GHSRV_EventNode * next;
  int counted; ///< One of GHSRV_EventQueue::waiting.
  GHSRV_Event event;
} GHSRV_EventNode;

/** @brief A server's queue. While its operation is on its way or being run it
 *         is counted in GHSRV_Observer::posted, so that the server is there. */
typedef struct GHSRV_EventQueue {
  GHSRV_Observer * to;
  GNIO_Server * net;
  const GHSRV_Allocator * allocator;
  GCU_MUTEX_T lock; ///< Guards what follows; taken before any of `net`'s.
  GHSRV_EventNode * first;
  GHSRV_EventNode ** last;
  GHSRV_EventNode * reserve; ///< One for each listener not yet closed.
  size_t waiting;       ///< Those made as they happened, until told: in
                        ///< the queue, or taken from it by a loop.
  GHSRV_EventNode stop; ///< The stop's own, which needs no memory.
  int posted;           ///< `op` is on its way, or running.
  int stopping;         ///< No loop will be attached any more.
  GCU_Loop_Op op;
} GHSRV_EventQueue;

/** @brief Make the queue of @p observer, which outlives it.
 * @return ::GHSRV_OK; ::GHSRV_ERR_OOM when its lock cannot be made. */
GHSRV_Result ghsrv_events_init(GHSRV_EventQueue * queue,
    GHSRV_Observer * observer, GNIO_Server * net,
    const GHSRV_Allocator * allocator);

/** @brief An event has happened. One with no memory for it is counted as
 *         dropped. Any thread, with no lock held that a hook may take. */
void ghsrv_events_tell(
    GHSRV_EventQueue * queue, const GHSRV_EventFacts * facts);

/** @brief Set memory aside for one event of ghsrv_events_tell_reserved().
 * @return ::GHSRV_OK; ::GHSRV_ERR_OOM. */
GHSRV_Result ghsrv_events_reserve(GHSRV_EventQueue * queue);

/** @brief One that was set aside will not be needed. */
void ghsrv_events_unreserve(GHSRV_EventQueue * queue);

/** @brief ghsrv_events_tell() for an event that memory was set aside for: it is
 *         dropped only when no loop is left to tell it. */
void ghsrv_events_tell_reserved(
    GHSRV_EventQueue * queue, const GHSRV_EventFacts * facts);

/** @brief The stop has begun: tell of it, before `net` is asked to stop, so
 *         that a loop still takes it. Once. */
void ghsrv_events_tell_stop(
    GHSRV_EventQueue * queue, const GHSRV_EventFacts * facts);

/** @brief A loop has been attached: what waited for one goes to it. */
void ghsrv_events_resume(GHSRV_EventQueue * queue);

/** @brief Free the queue of a server that holds nothing. What waits in it for
 *         a loop is not told, and is not counted: the counts go too. */
void ghsrv_events_destroy(GHSRV_EventQueue * queue);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHSRV_SRC_SERVER_EVENTS_H
