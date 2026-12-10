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
 * What the engines share, and the table each protocol fills in.
 *
 * The public entry points of engine.h live in engine.c and do everything that
 * is the same for every protocol: the argument checks, the role checks (so no
 * protocol can forget one), and the settings. A protocol supplies the rest
 * through a ::GHSRV_EngineOps table; an engine whose protocol has no table yet
 * reports ::GHSRV_ERR_UNSUPPORTED from every call that would run it.
 */

#ifndef GHOTI_IO_GHSRV_ENGINE_INTERNAL_H
#define GHOTI_IO_GHSRV_ENGINE_INTERNAL_H

#include <ghoti.io/http-server/macros.h>

#include <ghoti.io/http-server/engine.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief One protocol's half of an engine.
 *
 * Each entry is called only after engine.c has checked its arguments and the
 * engine's role, so a protocol sees only calls its role may make. Each
 * protocol reads the role from the engine and assumes none.
 */
typedef struct GHSRV_EngineOps {
  /** Make the protocol's state (GHSRV_Engine::state). */
  GHSRV_Result (*start)(GHSRV_Engine * engine);
  /** Free it. */
  void (*stop)(GHSRV_Engine * engine);
  GHSRV_Result (*feed)(GHSRV_Engine * engine, uint64_t now_ms,
      const uint8_t * data, size_t len, size_t * consumed,
      GHSRV_EngineEvent * event);
  GHSRV_Result (*finish)(
      GHSRV_Engine * engine, uint64_t now_ms, GHSRV_EngineEvent * event);
  int (*wants_read)(const GHSRV_Engine * engine);
  const uint8_t * (*output)(const GHSRV_Engine * engine, size_t * len);
  GHSRV_Result (*output_consume)(GHSRV_Engine * engine, size_t n);
  GHSRV_Result (*tick)(
      GHSRV_Engine * engine, uint64_t now_ms, GHSRV_EngineEvent * event);
  uint64_t (*next_deadline)(const GHSRV_Engine * engine);
  /** Server role only. */
  GHSRV_Result (*respond)(GHSRV_Engine * engine, uint64_t exchange,
      const GHSRV_ResponseHead * head, int end);
  /** Client role only. */
  GHSRV_Result (*request)(GHSRV_Engine * engine,
      const GHSRV_RequestHead * head, int end, uint64_t * exchange);
  GHSRV_Result (*send_body)(GHSRV_Engine * engine, uint64_t exchange,
      const uint8_t * data, size_t len, int end, size_t * accepted);
  GHSRV_Result (*send_trailers)(GHSRV_Engine * engine, uint64_t exchange,
      const GHSRV_Field * fields, size_t field_count);
  GHSRV_Result (*consume)(
      GHSRV_Engine * engine, uint64_t exchange, size_t n);
  GHSRV_Result (*abort)(GHSRV_Engine * engine, uint64_t exchange);
  GHSRV_Result (*shutdown)(GHSRV_Engine * engine);
} GHSRV_EngineOps;

/** @brief An engine: what every protocol shares, then the protocol's own. */
struct GHSRV_Engine {
  GHSRV_Role role;                   ///< As given to create; never assumed.
  GHSRV_EngineKind kind;             ///< As given to create.
  GHSRV_Limits limits;               ///< Copied at create, validated.
  GHSRV_Timeouts timeouts;           ///< Copied at create, validated.
  uint64_t start_ms;                 ///< The clock at create.
  const GHSRV_Allocator * allocator; ///< Borrowed; never NULL.
  const GHSRV_EngineOps * ops;       ///< NULL while the protocol is not built.
  void * state;                      ///< The protocol's own.
};

/**
 * @brief The table for a protocol.
 *
 * @param kind A valid ::GHSRV_EngineKind.
 * @return The table, or NULL while that protocol is not built.
 */
const GHSRV_EngineOps * ghsrv_engine_ops_for(GHSRV_EngineKind kind);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHSRV_ENGINE_INTERNAL_H
