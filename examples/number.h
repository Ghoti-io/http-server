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
 * A number as a person writes one, for the example programs.
 */

#ifndef GHSRV_EXAMPLES_NUMBER_H
#define GHSRV_EXAMPLES_NUMBER_H

#include <stdint.h>

/** The whole of @p text as a number: decimal digits, and no sign, space or
 *  other octet; 0 for anything else and for one past 64 bits. */
static inline int opt_number(const char * text, uint64_t * out) {
  uint64_t value = 0;
  if (*text == '\0') {
    return 0;
  }
  for (; *text != '\0'; text++) {
    const unsigned digit = (unsigned)(unsigned char)*text - '0';
    if (digit > 9 || value > (UINT64_MAX - digit) / 10) {
      return 0;
    }
    value = value * 10 + digit;
  }
  *out = value;
  return 1;
}

#endif // GHSRV_EXAMPLES_NUMBER_H
