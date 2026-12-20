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
 * before the call that listens returns. Only the TLS settings change
 * after that, by a reload. When `net` says the listener is finished with
 * (`on_closed`: closed, and its connections ended), what the record holds is
 * released, its endpoint with it; the record itself stays until the server is
 * destroyed, so that the closed listener is still known by its pointer.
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

#include "../early/gate.h"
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
  /** `net` has said the listener is finished with, and the reloads and
   *  rotations running on the record; the server's lock guards both. What a
   *  closed record holds is released once nothing uses it, by whoever saw
   *  that first, and no use begins after. */
  int closed;
  size_t users;
  GHSRV_TlsBlock * block;             ///< The settings current; NULL: clear.
  GNIO_TlsEndpoint * endpoint;        ///< NULL in the clear.
  /** The allowance tickets carry; 0 for a listener without early data. Set
   *  at creation, never changed. */
  uint32_t early_max_bytes;
  GHSRV_EarlyGate early;              ///< What decides an offer of it.
} GHSRV_ListenerRecord;

/**
 * @brief Why a configuration would be refused.
 *
 * @param config The configuration.
 * @param out_why Receives a static sentence, or NULL.
 * @return ::GHSRV_OK; ::GHSRV_ERR_INVALID; ::GHSRV_ERR_UNSUPPORTED;
 *         ::GHSRV_ERR_OOM.
 */
GHSRV_Result ghsrv_listener_check(const GHSRV_ListenerConfig * config,
    const char ** out_why);

/**
 * @brief ::ghsrv_listener_check without the refusal of what is not yet
 *        offered to a caller: early data.
 */
GHSRV_Result ghsrv_listener_check_config(const GHSRV_ListenerConfig * config,
    const char ** out_why);

/**
 * @brief ::ghsrv_server_listen for a listener with early data, which the
 *        public call does not yet take.
 */
GHSRV_Result ghsrv_server_listen_unbuilt(GHSRV_Server * server,
    const GCU_Socket_Address * address, const GHSRV_ListenerConfig * config,
    GNIO_Listener ** out_listener);

/**
 * @brief The server's store of the tickets whose early data it has taken;
 *        NULL until a listener needs one.
 */
struct GHSRV_EarlyStore * ghsrv_server_early_store(GHSRV_Server * server);

/**
 * @brief Make a record from a configuration ::ghsrv_listener_check accepted.
 *
 * @param config The configuration.
 * @param allocator The record's; must outlive it.
 * @param budget The TLS endpoint's: the server's budget allocator.
 * @param fetcher The server's revocation fetcher, given to the settings that
 *        ask for evidence to be fetched; NULL when there is none.
 * @param early What decides an offer of early data; NULL when the listener
 *        has none.
 * @param out_record Receives the record.
 * @return ::GHSRV_OK; ::GHSRV_ERR_INVALID; ::GHSRV_ERR_OOM.
 */
GHSRV_Result ghsrv_listener_create(const GHSRV_ListenerConfig * config,
    const GHSRV_Allocator * allocator, const GNIO_Allocator * budget,
    const GNIO_TlsFetcher * fetcher, const GHSRV_EarlyGate * early,
    GHSRV_ListenerRecord ** out_record);

/** @brief Serve new connections with new settings; see
 *         ::ghsrv_server_reload_tls. */
GHSRV_Result ghsrv_listener_reload(GHSRV_ListenerRecord * record,
    const GNIO_TlsSettings * settings, const GNIO_TlsFetcher * fetcher);

/** @brief See ::ghsrv_server_rotate_ticket_key. */
GHSRV_Result ghsrv_listener_rotate(GHSRV_ListenerRecord * record,
    const GTLS_TicketKey * key, int64_t now_unix);

/**
 * @brief Release what the record holds: the TLS endpoint and its settings,
 *        and the copies of the hooks, proxies and ports.
 *
 * The record stays. An endpoint that something still holds is kept, with
 * everything else. Called again, it does nothing.
 */
void ghsrv_listener_release(GHSRV_ListenerRecord * record);

/** @brief Release a record and free it. NULL does nothing. */
void ghsrv_listener_free(GHSRV_ListenerRecord * record);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHSRV_LISTENER_H
