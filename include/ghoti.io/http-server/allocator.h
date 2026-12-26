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
 * @file allocator.h
 *
 * Allocator abstraction for the Ghoti.io HTTP Server library.
 *
 * This is cutil's @ref GCU_Allocator under a local name, the same arrangement
 * the compress and image libraries use. One definition across the suite means
 * an allocator written for any of them works with all of them, rather than
 * needing a near-identical copy per library.
 */

#ifndef GHOTI_IO_GHSRV_ALLOCATOR_H
#define GHOTI_IO_GHSRV_ALLOCATOR_H

#include <ghoti.io/cutil/allocator.h>
#include <ghoti.io/http-server/macros.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Allocator interface used by the library.
 *
 * All function pointers must be non-NULL. Each receives the `ctx` pointer from
 * the struct as its first argument.
 *
 * Two requirements beyond the C library equivalents: `calloc_fn` must treat
 * overflow of `nitems * size` as an allocation failure and return NULL rather
 * than allocating a truncated block, and a zero-size request should return a
 * usable non-NULL pointer, so that NULL always means failure.
 */
typedef GCU_Allocator GHSRV_Allocator;

/**
 * @brief Get the default allocator: the C library's, overwriting what it frees.
 *
 * This is cutil's gcu_allocator_wiping(), so that passwords, cookies and tokens
 * do not stay in freed memory. A program that would rather not pay for that
 * passes gcu_allocator_default(). A block from this allocator is released by
 * it, not by `free()`.
 *
 * @return Pointer to a process-global allocator instance.
 */
GHSRV_API const GHSRV_Allocator * ghsrv_allocator_default(void);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHSRV_ALLOCATOR_H
