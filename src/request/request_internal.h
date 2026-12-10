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
 * The request object as the library holds it: what lies behind the opaque
 * ::GHSRV_Request of request.h.
 */

#ifndef GHOTI_IO_GHSRV_REQUEST_INTERNAL_H
#define GHOTI_IO_GHSRV_REQUEST_INTERNAL_H

#include <ghoti.io/http-server/macros.h>

#include <ghoti.io/http-server/allocator.h>
#include <ghoti.io/http-server/request.h>

#include <ghoti.io/cutil/atomic.h>

#ifdef __cplusplus
extern "C" {
#endif

/** @brief A request. */
struct GHSRV_Request {
  /**
   * The references held, the library's own among them. Atomic, because
   * ::ghsrv_request_retain and ::ghsrv_request_release are callable from any
   * thread.
   */
  GCU_Atomic_Size refs;
  const GHSRV_Allocator * allocator; ///< Where it came from; never NULL.
};

/**
 * @brief Make a request holding one reference, the caller's.
 *
 * The connection code calls this when a request arrives; nothing does yet,
 * so only the tests call it.
 *
 * @param allocator Where its memory comes from; NULL means
 *        ::ghsrv_allocator_default. Borrowed: it must outlive the request.
 * @param[out] out_request The request.
 * @return ::GHSRV_OK; ::GHSRV_ERR_INVALID for a NULL @p out_request;
 *         ::GHSRV_ERR_OOM.
 */
GHSRV_Result ghsrv_request_new(
    const GHSRV_Allocator * allocator, GHSRV_Request ** out_request);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHSRV_REQUEST_INTERNAL_H
