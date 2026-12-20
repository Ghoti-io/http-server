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
 * What a server does with a request that arrived early (RFC 8470 sections 3,
 * 5.1 and 5.2). Internal to the library.
 *
 * A request is early when any octet of it arrived as TLS early data, or when
 * it carries an `Early-Data` field, whoever sent it: the field can only make
 * the handling more cautious.
 *
 * | Early data | Field | Handshake complete | Class | What happens |
 * | --- | --- | --- | --- | --- |
 * | no | no | | not asked | dispatched, not early |
 * | yes | no | no | SAFE | dispatched now, `BEFORE_HANDSHAKE` |
 * | yes | no | no | DEFER | held, `DEFERRED` |
 * | yes | no | no | REFUSE | 425 |
 * | yes | no | yes | not asked | dispatched, `DEFERRED` |
 * | | yes | | SAFE | dispatched, `FORWARDED` |
 * | | yes | | DEFER or REFUSE | 425 |
 */

#ifndef GHOTI_IO_GHSRV_EARLY_POLICY_H
#define GHOTI_IO_GHSRV_EARLY_POLICY_H

#include <ghoti.io/http-server/macros.h>

#include <ghoti.io/http-server/request.h>

#ifdef __cplusplus
extern "C" {
#endif

/** What happens to a request. */
typedef enum {
  GHSRV_EARLY_DISPATCH,  /**< To its handler now. */
  GHSRV_EARLY_HOLD,      /**< To its handler when the handshake completes. */
  GHSRV_EARLY_TOO_EARLY  /**< 425; no handler. */
} GHSRV_EarlyAction;

typedef struct {
  GHSRV_EarlyAction action;
  GHSRV_EarlyMark mark; /**< What the handler is told; of a 425, unused. */
} GHSRV_EarlyDecision;

/** The application's classification of an early request's head. */
typedef GHSRV_EarlyClass (*GHSRV_EarlyClassifier)(
    void * user, const GHSRV_RequestHead * head);

/**
 * Decides for one request, once its head is complete. @p by_transport is
 * non-zero when an octet of it arrived as early data, @p handshake_complete
 * when the handshake had completed by the time the head had. @p classify (NULL:
 * nothing is safe) is called at most once, and only where the table asks. An
 * answer that is none of the three is taken as ::GHSRV_EARLY_DEFER.
 */
GHSRV_EarlyDecision ghsrv_early_policy(const GHSRV_RequestHead * head,
    int by_transport, int handshake_complete, GHSRV_EarlyClassifier classify,
    void * user);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHSRV_EARLY_POLICY_H
