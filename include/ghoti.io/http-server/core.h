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
 * @file core.h
 *
 * Result codes and the version this build reports.
 */

#ifndef GHOTI_IO_GHSRV_CORE_H
#define GHOTI_IO_GHSRV_CORE_H

#include <ghoti.io/http-server/macros.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Result of an operation.
 *
 * Zero is success. ::GHSRV_RESULT_COUNT closes the enum so that a test can
 * check the string table is complete. The first nine are the vocabulary the
 * Ghoti.io libraries share, in their order, so a value means the same thing in
 * each of them. The last two are the shared vocabulary's optional pair, in the
 * order and with the numbers they have wherever a Ghoti.io library uses them:
 * ::GHSRV_ERR_REFUSED for work the server declines while draining or over its
 * memory budget, and ::GHSRV_ERR_CANCELLED for every call on a request after
 * the request was canceled. A code added later goes before
 * ::GHSRV_RESULT_COUNT, so the values here keep their numbers.
 */
typedef enum {
  GHSRV_OK = 0,          ///< Operation succeeded.
  GHSRV_ERR_IO,          ///< A read, a write or an operating-system call failed.
  GHSRV_ERR_FORMAT,      ///< The input is not in a format this library handles.
  GHSRV_ERR_UNSUPPORTED, ///< A feature this library does not implement.
  GHSRV_ERR_LIMIT,       ///< A limit was exceeded; nothing is truncated instead.
  GHSRV_ERR_CORRUPT,     ///< The format is right and the bytes are wrong.
  GHSRV_ERR_OOM,         ///< The allocator returned NULL.
  GHSRV_ERR_INVALID,     ///< A caller-supplied argument is wrong.
  GHSRV_ERR_INTERNAL,    ///< The library's own invariant failed; a bug.
  /**
   * A well-formed request the server declines to carry out: it is draining,
   * or the memory budget is nearly spent. Nothing was done, and the same
   * request may succeed later or elsewhere.
   */
  GHSRV_ERR_REFUSED,
  /**
   * The request this call acts on was canceled (the peer reset it, the
   * connection was lost, a timeout fired, or a drain reached its deadline).
   * Nothing was done; the request object stays valid until it is released.
   */
  GHSRV_ERR_CANCELLED,
  GHSRV_RESULT_COUNT     ///< Number of result codes; not itself one.
} GHSRV_Result;

/**
 * @brief Convert a result code to a human-readable string.
 *
 * @param result The result code, including a value outside the enum.
 * @return A static description, never NULL; it must not be freed. Every code
 *         has its own, and a value outside the enum is "Unknown error".
 */
GHSRV_API const char * ghsrv_result_string(GHSRV_Result result);

/**
 * @brief The version of the library that is linked.
 *
 * ::GHSRV_VERSION_STRING is the version of the headers a program was
 * compiled against; this is the version of the library it runs with.
 *
 * @return A static string such as "1.2.3", never NULL.
 */
GHSRV_API const char * ghsrv_version_string(void);

/**
 * @brief The linked library's version, packed as ::GHSRV_MAKE_VERSION.
 *
 * @return The packed version, which compares with `<` and `==`.
 */
GHSRV_API unsigned ghsrv_version_number(void);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHSRV_CORE_H
