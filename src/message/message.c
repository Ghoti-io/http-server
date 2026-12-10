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
 * The shared message layer. Declared whole; each rule is built with the
 * engine that first needs it, and until then says so.
 */

#include <ghoti.io/http-server/macros.h>

#include "message_internal.h"

GHSRV_Result ghsrv_message_expect(GHSRV_Role role,
    const GHSRV_MessageInfo * request, GHSRV_ExpectAction * action) {
  (void)role;
  (void)request;
  (void)action;
  return GHSRV_ERR_UNSUPPORTED;
}

GHSRV_Result ghsrv_message_content_rule(GHSRV_Role role,
    const GHSRV_MessageInfo * response, GHSRV_ContentRule * rule) {
  (void)role;
  (void)response;
  (void)rule;
  return GHSRV_ERR_UNSUPPORTED;
}

GHSRV_Result ghsrv_message_check_fields(
    GHSRV_Role role, const GHSRV_MessageInfo * message) {
  (void)role;
  (void)message;
  return GHSRV_ERR_UNSUPPORTED;
}

GHSRV_Result ghsrv_message_date(
    int64_t unix_seconds, char out[GHSRV_DATE_LENGTH + 1]) {
  (void)unix_seconds;
  (void)out;
  return GHSRV_ERR_UNSUPPORTED;
}

GHSRV_Result ghsrv_message_length_start(
    GHSRV_SentLength * check, int declared, uint64_t length) {
  (void)check;
  (void)declared;
  (void)length;
  return GHSRV_ERR_UNSUPPORTED;
}

GHSRV_Result ghsrv_message_length_add(GHSRV_SentLength * check, size_t n) {
  (void)check;
  (void)n;
  return GHSRV_ERR_UNSUPPORTED;
}

GHSRV_Result ghsrv_message_length_end(const GHSRV_SentLength * check) {
  (void)check;
  return GHSRV_ERR_UNSUPPORTED;
}

GHSRV_Result ghsrv_message_refusal_outcome(GHSRV_Role role,
    GHSRV_EngineKind kind, GHSRV_RefusalCause cause,
    const GHSRV_ExchangeState * state, GHSRV_Outcome * outcome) {
  (void)role;
  (void)kind;
  (void)cause;
  (void)state;
  (void)outcome;
  return GHSRV_ERR_UNSUPPORTED;
}

GHSRV_Result ghsrv_message_timeout_outcome(GHSRV_Role role,
    GHSRV_EngineKind kind, GHSRV_TimeoutKind which,
    const GHSRV_ExchangeState * state, GHSRV_Outcome * outcome) {
  (void)role;
  (void)kind;
  (void)which;
  (void)state;
  (void)outcome;
  return GHSRV_ERR_UNSUPPORTED;
}
