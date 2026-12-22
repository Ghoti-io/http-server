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
 * What a server engine of either version does to a request's head and a
 * response's fields: the `Date`, the `Strict-Transport-Security` of an https
 * response, the connection's check of a head, and the `Host` that agrees with
 * the authority. Written once, so that the two versions cannot differ.
 */

#ifndef GHOTI_IO_GHSRV_SRC_ENGINE_POLICY_INTERNAL_H
#define GHOTI_IO_GHSRV_SRC_ENGINE_POLICY_INTERNAL_H

#include <ghoti.io/http-server/macros.h>

#include "../message/message_internal.h"
#include "engine_internal.h"

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Writes one field of a response head; 0 when it cannot. */
typedef int (*GHSRV_PutFieldFn)(void * user, const GHSRV_Field * field);

/**
 * @brief The `Date` of a final response (RFC 9110 section 6.6.1).
 *
 * @param engine The engine.
 * @param[out] out_date ::GHSRV_DATE_LENGTH characters and a NUL.
 * @return 1 when written; 0 when the engine has no clock, so sends none; -1
 *         for a time that has no date.
 */
int ghsrv_policy_date(
    const GHSRV_Engine * engine, char out_date[GHSRV_DATE_LENGTH + 1]);

/**
 * @brief The listener's policy for a response the engine writes itself.
 *
 * @param engine The engine.
 * @param https Whether the response answers an https request over a secure
 *        transport (RFC 6797 sections 7.1 and 7.2).
 * @param status The response's status.
 * @param[out] out_field The field, written only when there is one; its
 *        strings live as long as the engine's policy.
 * @return Whether the response carries the field.
 */
int ghsrv_policy_hsts(const GHSRV_Engine * engine, int https, unsigned status,
    GHSRV_Field * out_field);

/**
 * @brief Write an application's response fields, with at most one
 *        `Strict-Transport-Security` (RFC 6797 section 7.1): its first on an
 *        https response but a 1xx or a 421, none otherwise (section 7.2); and
 *        the listener's where it gave none.
 *
 * @param engine The engine.
 * @param https As for ::ghsrv_policy_hsts.
 * @param status The response's status.
 * @param fields The application's fields; NULL when `count` is 0.
 * @param count How many.
 * @param put Writes one.
 * @param user Its argument.
 * @return 0 as soon as `put` does, else 1.
 */
int ghsrv_policy_response_fields(const GHSRV_Engine * engine, int https,
    unsigned status, const GHSRV_Field * fields, size_t count,
    GHSRV_PutFieldFn put, void * user);

/**
 * @brief Put a request head to the connection's check
 *        (::ghsrv_engine_set_head_check): what it makes of the scheme and the
 *        authority replaces the head's.
 *
 * @param engine The engine.
 * @param head The head as read.
 * @param absolute Whether the target named its own authority, which nothing
 *        the connection knows replaces (RFC 9112 section 3.2.2).
 * @param[out] out_https Whether the request is https over a secure transport.
 *        An "https" the client wrote is no evidence of its transport: both
 *        are asked.
 * @return The ::GHSRV_RefusalCause to refuse the request for, or 0.
 */
int ghsrv_policy_check_head(GHSRV_Engine * engine, GHSRV_RequestHead * head,
    int absolute, int * out_https);

/**
 * @brief Give every `Host` field the request's authority (RFC 9112 section
 *        3.2.2; RFC 9113 section 8.3.1).
 *
 * @param fields The request's fields.
 * @param count How many.
 * @param authority The authority.
 * @param len Its length.
 * @return Whether a `Host` field was there; a caller that found none adds it.
 */
int ghsrv_policy_agree_host(GHSRV_Field * fields, size_t count,
    const char * authority, size_t len);

/**
 * @brief Whether an authority names a place a request may be for.
 *
 * A port with no host before it is not one (RFC 9110 section 4.2.1), and a
 * CONNECT names a host and a port above zero (section 9.3.6). Nothing at all
 * passes for any other method: whether it may be absent is the caller's.
 *
 * @param text The authority.
 * @param len Its length.
 * @param connect Whether the method is CONNECT.
 * @return Non-zero if it does.
 */
int ghsrv_policy_authority(const char * text, size_t len, int connect);

/**
 * @brief Whether a head's declared length is one number: no `Content-Length`
 *        that is a list, and no second one (RFC 9110 section 8.6).
 *
 * @param fields The request's fields, names lowercase or not.
 * @param count How many.
 * @return Non-zero if it is, or there is none.
 */
int ghsrv_policy_one_length(const GHSRV_Field * fields, size_t count);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHSRV_SRC_ENGINE_POLICY_INTERNAL_H
