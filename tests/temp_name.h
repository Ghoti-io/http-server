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
 * @file temp_name.h
 *
 * A path for a file a test writes, which no other test, and no other copy of
 * the same one running at the same time, is given.
 */

#ifndef GHOTI_IO_GHSRV_TESTS_TEMP_NAME_H
#define GHOTI_IO_GHSRV_TESTS_TEMP_NAME_H

#include <gtest/gtest.h>

#include <random>
#include <string>

inline std::string TempName(const std::string & what) {
  std::random_device any;
  std::string name = testing::TempDir() + what;
  for (int i = 0; i < 4; i++) {
    name += "-" + std::to_string(any());
  }
  return name;
}

#endif // GHOTI_IO_GHSRV_TESTS_TEMP_NAME_H
