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
 * @file request.h
 *
 * A request as the application holds it, and who owns it when.
 *
 * **Reference counted.** A request is handed to its handler holding one
 * reference, which is the handler's. The request is valid from then until the
 * last reference is released: the handler releases its own with
 * ::ghsrv_request_release when it is done with the request, and may take more
 * with ::ghsrv_request_retain to hand the request to other code. The library
 * holds a reference of its own until the response has ended or the request
 * is canceled. So the request stays valid for as long as either the
 * application or the library still needs it, and neither has to know when
 * the other is done. The count is atomic.
 *
 * **Released without a response.** When the application's last reference is
 * released and the response has not ended, the handler has failed, and the
 * peer is told so. With no response head sent: HTTP/1.1 answers 500 with
 * `Connection: close`, and HTTP/2 resets the stream with `INTERNAL_ERROR`.
 * With a head sent: the message is left incomplete, as for any failure in the
 * middle of the content (HTTP/1.1 closes the connection without the final
 * chunk or short of the declared length; HTTP/2 resets the stream with
 * `INTERNAL_ERROR`), so the peer never takes a cut-short response for a whole
 * one.
 *
 * **Canceled once.** A request is canceled at most once: when the peer resets
 * it, the connection is lost, a timeout fires on it, or a drain reaches its
 * deadline. From then on every call that acts on the request (responding,
 * writing or reading content, finishing, aborting) does nothing, and reports
 * ::GHSRV_ERR_CANCELLED: as its result on the thread of the request's
 * connection, and through its completion from any other thread (below). The
 * object stays valid, so code still holding it never touches freed memory; it
 * is freed when the last reference is released. ::ghsrv_request_retain and
 * ::ghsrv_request_release act on the object, not on the exchange, and are
 * exempt: they work the same after cancellation, so a reference can always be
 * handed on and always be given back.
 *
 * **Content as views.** Content read from a request is a view into the
 * library's buffer, valid until the next read on that request; code that keeps
 * it copies it.
 *
 * **Any thread.** ::ghsrv_request_retain and ::ghsrv_request_release may be
 * called from any thread. So may the calls that act on a request: called away
 * from the thread of the request's connection, the call is queued to that
 * thread and returns ::GHSRV_OK once queued, whatever its outcome will be; the
 * outcome, ::GHSRV_ERR_CANCELLED included, arrives as a completion on the
 * thread the caller chooses. Data passed in is copied, or handed over with a
 * function that releases it.
 *
 * **Outstanding references hold the server.** A request's memory stays
 * charged to the server's memory budget until it is freed, and destroying the
 * server is refused, reporting how many references are outstanding, while
 * any is.
 *
 * **What is built.** The object and its reference count. No call creates a
 * request yet; the calls that act on a request, and the server that refuses
 * its destruction, are declared when they are built.
 */

#ifndef GHOTI_IO_GHSRV_REQUEST_H
#define GHOTI_IO_GHSRV_REQUEST_H

#include <ghoti.io/http-server/macros.h>

#include <ghoti.io/http-server/core.h>

#ifdef __cplusplus
extern "C" {
#endif

/** @brief A request; opaque, reference counted. */
typedef struct GHSRV_Request GHSRV_Request;

/**
 * @brief Take another reference to a request.
 *
 * Works the same before and after the request is canceled. Callable from any
 * thread.
 *
 * @param request The request; the caller must already hold a reference.
 * @return ::GHSRV_OK; ::GHSRV_ERR_INVALID for NULL; ::GHSRV_ERR_LIMIT when
 *         the count already holds `SIZE_MAX` references, leaving it as it
 *         was.
 */
GHSRV_API GHSRV_Result ghsrv_request_retain(GHSRV_Request * request);

/**
 * @brief Give back a reference to a request; the last one frees it.
 *
 * Works the same before and after the request is canceled. Callable from any
 * thread. Giving back a reference the caller does not hold (more releases
 * than the reference it was handed plus the ones it retained) is undefined
 * behavior, and is not detected. A handler that releases its last reference
 * without having ended the response has failed (see *Released without a
 * response* above).
 *
 * @param request The request; NULL is ignored.
 */
GHSRV_API void ghsrv_request_release(GHSRV_Request * request);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHSRV_REQUEST_H
