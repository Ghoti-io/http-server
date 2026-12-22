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
 * @file http-server.h
 *
 * Everything the Ghoti.io HTTP Server library declares, in one include.
 */

#ifndef GHOTI_IO_GHSRV_HTTP_SERVER_H
#define GHOTI_IO_GHSRV_HTTP_SERVER_H

#include <ghoti.io/http-server/macros.h>

#include <ghoti.io/http-server/allocator.h>
#include <ghoti.io/http-server/core.h>
#include <ghoti.io/http-server/engine.h>
#include <ghoti.io/http-server/fiber.h>
#include <ghoti.io/http-server/libver.h>
#include <ghoti.io/http-server/limits.h>
#include <ghoti.io/http-server/observe.h>
#include <ghoti.io/http-server/report.h>
#include <ghoti.io/http-server/request.h>
#include <ghoti.io/http-server/revocation.h>
#include <ghoti.io/http-server/server.h>
#include <ghoti.io/http-server/timeouts.h>
#include <ghoti.io/http-server/websocket.h>

#endif // GHOTI_IO_GHSRV_HTTP_SERVER_H
