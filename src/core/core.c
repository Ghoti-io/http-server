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
 * Result strings.
 */

#include <ghoti.io/http-server/macros.h>

#include <ghoti.io/http-server/core.h>

const char * ghsrv_result_string(GHSRV_Result result) {
  switch (result) {
  case GHSRV_OK:
    return "No error";
  case GHSRV_ERR_IO:
    return "I/O error";
  case GHSRV_ERR_FORMAT:
    return "Invalid format";
  case GHSRV_ERR_UNSUPPORTED:
    return "Unsupported feature";
  case GHSRV_ERR_LIMIT:
    return "Limit exceeded";
  case GHSRV_ERR_CORRUPT:
    return "Corrupt data";
  case GHSRV_ERR_OOM:
    return "Out of memory";
  case GHSRV_ERR_INVALID:
    return "Invalid argument";
  case GHSRV_ERR_INTERNAL:
    return "Internal error";
  case GHSRV_ERR_REFUSED:
    return "Refused";
  case GHSRV_ERR_CANCELLED:
    return "Canceled";
  case GHSRV_RESULT_COUNT:
    break;
  }
  return "Unknown error";
}
