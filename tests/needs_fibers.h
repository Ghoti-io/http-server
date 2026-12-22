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
 * For a test that runs a handler on a fiber, or the fit_server example, which
 * gives every request one: skips where cutil has no fibers.
 */

#ifndef GHSRV_TESTS_NEEDS_FIBERS_H
#define GHSRV_TESTS_NEEDS_FIBERS_H

#include <ghoti.io/cutil/fiber.h>

#include <gtest/gtest.h>

#define NEEDS_FIBERS()                                                        \
  if (!GCU_FIBER_SUPPORTED) {                                                 \
    GTEST_SKIP() << "this build has no fibers";                               \
  }                                                                           \
  static_assert(true, "a semicolon follows")

#endif // GHSRV_TESTS_NEEDS_FIBERS_H
