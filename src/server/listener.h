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
 * One listener's record: how it was configured, copied, and the TLS endpoint
 * the library made for it. It is the `ctx` of the listener's `on_accept`,
 * written whole before `net` is told to listen, since an accept may run
 * before the call that listens returns. Only the TLS settings change after
 * that, by a reload. A TLS listener's record is released, with its endpoint,
 * at the first listen after the listener has closed and its connections have
 * ended; a cleartext one lives until the server is destroyed.
 */

#ifndef GHOTI_IO_GHSRV_LISTENER_H
#define GHOTI_IO_GHSRV_LISTENER_H

#include <ghoti.io/http-server/macros.h>

#include <ghoti.io/http-server/allocator.h>
#include <ghoti.io/http-server/server.h>

#include <ghoti.io/cutil/mutex.h>
#include <ghoti.io/net/allocator.h>
#include <ghoti.io/net/server.h>
#include <ghoti.io/net/tls.h>

#include "../engine/engine_internal.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** @brief A copy of TLS settings with the server's ALPN list in them. */
typedef struct GHSRV_TlsBlock GHSRV_TlsBlock;

/** @brief A listener. */
typedef struct GHSRV_ListenerRecord {
  struct GHSRV_ListenerRecord * next;
  void * server;                      ///< The GHSRV_Server.
  const GHSRV_Allocator * allocator;  ///< The server's own.
  GNIO_Listener * net;                ///< Set once `net` listens.
  unsigned protocols;
  GHSRV_ProtocolHook * hooks;         ///< With their names.
  size_t hook_count;
  /** The proxies, syntax and fields; `proxies` is the record's own. */
  GHSRV_ProxyTrust trust;
  uint16_t * ports;                   ///< `authority_ports`.
  size_t port_count;
  char hsts[GHSRV_HSTS_MAX];          ///< The field value; "" for none.
  GCU_MUTEX_T lock;                   ///< Over a reload and a rotation.
  int tls;                            ///< Set at creation, never changed.
  /** Reloads and rotations running on the record; the server's lock guards
   *  it. A record in use is not released. */
  size_t users;
  GHSRV_TlsBlock * block;             ///< The settings current; NULL: clear.
  GNIO_TlsEndpoint * endpoint;        ///< NULL in the clear.
} GHSRV_ListenerRecord;

/**
 * @brief Why a configuration would be refused.
 *
 * @param config The configuration.
 * @param unbuilt Take ::GHSRV_PROTOCOL_HTTP2, whose engine is not built: for
 *        the parts of HTTP/2 over TLS that are.
 * @param out_why Receives a static sentence, or NULL.
 * @return ::GHSRV_OK; ::GHSRV_ERR_INVALID; ::GHSRV_ERR_UNSUPPORTED;
 *         ::GHSRV_ERR_OOM.
 */
GHSRV_Result ghsrv_listener_check(const GHSRV_ListenerConfig * config,
    int unbuilt, const char ** out_why);

/**
 * @brief Make a record from a configuration ::ghsrv_listener_check accepted.
 *
 * @param config The configuration.
 * @param allocator The record's; must outlive it.
 * @param budget The TLS endpoint's: the server's budget allocator.
 * @param out_record Receives the record.
 * @return ::GHSRV_OK; ::GHSRV_ERR_INVALID; ::GHSRV_ERR_OOM.
 */
GHSRV_Result ghsrv_listener_create(const GHSRV_ListenerConfig * config,
    const GHSRV_Allocator * allocator, const GNIO_Allocator * budget,
    GHSRV_ListenerRecord ** out_record);

/** @brief Serve new connections with new settings; see
 *         ::ghsrv_server_reload_tls. */
GHSRV_Result ghsrv_listener_reload(
    GHSRV_ListenerRecord * record, const GNIO_TlsSettings * settings);

/** @brief See ::ghsrv_server_rotate_ticket_key. */
GHSRV_Result ghsrv_listener_rotate(GHSRV_ListenerRecord * record,
    const GTLS_TicketKey * key, int64_t now_unix);

/**
 * @brief Destroy the TLS endpoint.
 *
 * @return Non-zero when it is gone (or there was none); zero while something
 *         still holds it.
 */
int ghsrv_listener_close_tls(GHSRV_ListenerRecord * record);

/** @brief Free a record whose endpoint is gone. NULL does nothing. */
void ghsrv_listener_free(GHSRV_ListenerRecord * record);

/**
 * @brief ::ghsrv_server_listen taking ::GHSRV_PROTOCOL_HTTP2 too (server.c):
 *        what of HTTP/2 over TLS is built can be exercised with it.
 */
GHSRV_Result ghsrv_server_listen_unbuilt(GHSRV_Server * server,
    const GCU_Socket_Address * address, const GHSRV_ListenerConfig * config,
    GNIO_Listener ** out_listener);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHSRV_LISTENER_H
