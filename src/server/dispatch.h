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
 * Which protocol a new connection is served with, by what ALPN selected.
 * Pure: no sockets and no TLS.
 */

#ifndef GHOTI_IO_GHSRV_SRC_SERVER_DISPATCH_H
#define GHOTI_IO_GHSRV_SRC_SERVER_DISPATCH_H

#include <ghoti.io/http-server/macros.h>

#include <ghoti.io/http-server/server.h>

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/** @brief What a new connection is given to. */
typedef enum GHSRV_Dispatch {
  GHSRV_DISPATCH_H1,          ///< An HTTP/1.1 session.
  GHSRV_DISPATCH_H2,          ///< An HTTP/2 session.
  GHSRV_DISPATCH_HOOK,        ///< The hook at the index given.
  GHSRV_DISPATCH_CLOSE,       ///< Nothing: closed with no response.
  /** A protocol the listener did not offer, which TLS cannot select. */
  GHSRV_DISPATCH_UNREACHABLE
} GHSRV_Dispatch;

/**
 * @brief Choose.
 *
 * With no protocol negotiated the connection is HTTP/1.1 where the listener
 * serves it, and closed where it does not: a listener of HTTP/2 alone never
 * answers in HTTP/1.1.
 *
 * @param alpn The protocol ALPN selected; NULL or empty for none.
 * @param alpn_len Its length.
 * @param protocols The listener's `GHSRV_PROTOCOL_*` bits.
 * @param hooks The listener's hooks.
 * @param hook_count How many.
 * @param out_hook Receives the hook's index for ::GHSRV_DISPATCH_HOOK.
 */
GHSRV_Dispatch ghsrv_dispatch_choose(const unsigned char * alpn,
    size_t alpn_len, unsigned protocols, const GHSRV_ProtocolHook * hooks,
    size_t hook_count, size_t * out_hook);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHSRV_SRC_SERVER_DISPATCH_H
