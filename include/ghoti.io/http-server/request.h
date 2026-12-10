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
 * is canceled, so a request outlives neither its handler's interest nor the
 * library's.
 *
 * **Canceled once.** A request is canceled at most once: when the peer resets
 * it, the connection is lost, a timeout fires on it, or a drain reaches its
 * deadline. From then on every call that acts on the request (responding,
 * writing or reading content, finishing, aborting) returns
 * ::GHSRV_ERR_CANCELLED and does nothing, and the object stays valid, so code
 * still holding it never touches freed memory; it is freed when the last
 * reference is released. ::ghsrv_request_retain and ::ghsrv_request_release
 * act on the object, not on the exchange, and work the same after
 * cancellation, so a reference can always be handed on and always be given
 * back.
 *
 * **Content as views.** Content read from a request is a view into the
 * library's buffer, valid until the next read on that request; code that keeps
 * it copies it.
 *
 * **Any thread.** ::ghsrv_request_retain and ::ghsrv_request_release may be
 * called from any thread. So may the calls that act on a request: called away
 * from the thread of the request's connection, the call is queued to that
 * thread, returns ::GHSRV_OK once queued, and its outcome arrives as a
 * completion on the thread the caller chooses. Data passed in is copied, or
 * handed over with a function that releases it.
 *
 * **What is built.** The model above is the interface; requests themselves
 * are not built yet, so no call creates one, and the calls that act on a
 * request are declared with it when it is built.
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
 * @return ::GHSRV_OK; ::GHSRV_ERR_INVALID for NULL; ::GHSRV_ERR_UNSUPPORTED
 *         while requests are not built.
 */
GHSRV_API GHSRV_Result ghsrv_request_retain(GHSRV_Request * request);

/**
 * @brief Give back a reference to a request; the last one frees it.
 *
 * Works the same before and after the request is canceled. Callable from any
 * thread. A handler that releases its reference without having responded has
 * not finished the response: the request stays in the library's hands until
 * the response ends or the request is canceled.
 *
 * @param request The request; NULL is ignored.
 */
GHSRV_API void ghsrv_request_release(GHSRV_Request * request);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHSRV_REQUEST_H
