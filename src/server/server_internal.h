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
 * What the server layer gives the rest of the library and the tests that is
 * not yet part of the public interface: the WebSocket registration.
 */

#ifndef GHOTI_IO_GHSRV_SERVER_INTERNAL_H
#define GHOTI_IO_GHSRV_SERVER_INTERNAL_H

#include <ghoti.io/http-server/macros.h>

#include <ghoti.io/http-server/server.h>

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief A server's WebSocket registration (D-S6-2): fixed at its creation,
 *        like the handler.
 */
typedef struct GHSRV_WsRegistration {
  /** Runs, on the connection's loop thread and holding one reference, for a
   *  request that is a WebSocket handshake, in place of the handler. */
  void (*upgrade)(GHSRV_Request * request, void * user);
  /** Decides a request whose Origin is not its own; NULL refuses it. */
  int (*origin_allowed)(GHSRV_Request * request, const char * origin,
      size_t origin_len, void * user);
  void * user;
} GHSRV_WsRegistration;

/**
 * @brief ::ghsrv_server_create with a WebSocket registration. @p registration
 *        is copied; NULL is ::ghsrv_server_create.
 */
GHSRV_Result ghsrv_server_create_ws(const GHSRV_ServerConfig * config,
    const GHSRV_WsRegistration * registration, GHSRV_Server ** out_server);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHSRV_SERVER_INTERNAL_H
