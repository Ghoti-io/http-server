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
 * The request object's references. Requests are not built yet, so nothing
 * creates one: these say so.
 */

#include <ghoti.io/http-server/macros.h>

#include <ghoti.io/http-server/request.h>

#include <stddef.h>

GHSRV_Result ghsrv_request_retain(GHSRV_Request * request) {
  if (request == NULL) {
    return GHSRV_ERR_INVALID;
  }
  return GHSRV_ERR_UNSUPPORTED;
}

void ghsrv_request_release(GHSRV_Request * request) {
  // No call creates a request yet, so there is no reference to give back.
  (void)request;
}
