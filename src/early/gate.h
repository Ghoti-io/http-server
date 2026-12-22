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
 * The decision `tls` asks for when a ClientHello offers early data with a
 * ticket (RFC 9846 section 8): the application protocol, the server's memory,
 * the record of tickets already taken, and then the application's own check.
 * Internal to the library.
 */

#ifndef GHOTI_IO_GHSRV_SRC_EARLY_GATE_H
#define GHOTI_IO_GHSRV_SRC_EARLY_GATE_H

#include <ghoti.io/http-server/macros.h>

#include <ghoti.io/cutil/atomic.h>
#include <ghoti.io/tls/context.h>

#include "store.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * What one listener decides with. It lives as long as the listener's record:
 * every context built from the listener's settings points at it.
 */
typedef struct GHSRV_EarlyGate {
  /** The server's store, asked about every offer. */
  GHSRV_EarlyStore * store;
  /** A further veto after the store's yes; NULL for none. */
  GTLS_AntiReplayFn replay_check;
  void * replay_user;
  /** Non-zero while the server's memory budget is pressed. */
  int (*pressed)(void * user);
  void * user;
  /** Refusals by reason; the server's. */
  GCU_Atomic_Size * replays;
  GCU_Atomic_Size * full;
  GCU_Atomic_Size * startup;
  GCU_Atomic_Size * clock;
  GCU_Atomic_Size * pressure;
} GHSRV_EarlyGate;

/**
 * A ::GTLS_AntiReplayFn whose user is a ::GHSRV_EarlyGate: 1 to take the
 * offer. A refusal before the store records nothing; the store records a
 * ticket before `replay_check` is asked.
 */
int ghsrv_early_gate(void * gate, const GTLS_EarlyOffer * offer);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHSRV_SRC_EARLY_GATE_H
