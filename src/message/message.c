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
    const GHSRV_MessageInfo * request, GHSRV_ExpectPoint at,
    const GHSRV_ExchangeState * state, GHSRV_ExpectAction * out_action) {
  (void)role;
  (void)request;
  (void)at;
  (void)state;
  (void)out_action;
  return GHSRV_ERR_UNSUPPORTED;
}

GHSRV_Result ghsrv_message_content_rule(GHSRV_Role role,
    const GHSRV_MessageInfo * response, GHSRV_ContentRule * out_rule) {
  (void)role;
  (void)response;
  (void)out_rule;
  return GHSRV_ERR_UNSUPPORTED;
}

GHSRV_Result ghsrv_message_check_fields(
    GHSRV_Role role, const GHSRV_MessageInfo * message) {
  (void)role;
  (void)message;
  return GHSRV_ERR_UNSUPPORTED;
}

GHSRV_Result ghsrv_message_date(
    int64_t unix_seconds, char out_date[GHSRV_DATE_LENGTH + 1]) {
  // The year is four digits, so years 1 to 9999 are all it can write.
  if (out_date == NULL || unix_seconds < GHSRV_DATE_MIN ||
      unix_seconds > GHSRV_DATE_MAX) {
    return GHSRV_ERR_INVALID;
  }
  return GHSRV_ERR_UNSUPPORTED;
}

GHSRV_Result ghsrv_message_length_start(GHSRV_SentLength * out_check,
    GHSRV_ContentRule rule, int declared, uint64_t length) {
  if (out_check == NULL) {
    return GHSRV_ERR_INVALID;
  }
  switch (rule) {
  case GHSRV_CONTENT_NONE:
  case GHSRV_CONTENT_FRAMED:
    break;
  case GHSRV_CONTENT_TUNNEL:
    // A 2xx to CONNECT carries no Content-Length (RFC 9110 section 9.3.6).
    if (declared) {
      return GHSRV_ERR_INVALID;
    }
    break;
  default:
    return GHSRV_ERR_INVALID;
  }
  out_check->rule = rule;
  out_check->declared = declared != 0;
  out_check->length = declared ? length : 0;
  out_check->sent = 0;
  return GHSRV_OK;
}

GHSRV_Result ghsrv_message_length_add(GHSRV_SentLength * check, size_t n) {
  if (check == NULL) {
    return GHSRV_ERR_INVALID;
  }
  if (n == 0) {
    return GHSRV_OK;
  }
  // A response to HEAD, or a 304, declares the length of content it does
  // not carry (RFC 9110 sections 8.6, 9.3.2 and 15.4.5), so none may follow.
  if (check->rule == GHSRV_CONTENT_NONE) {
    return GHSRV_ERR_INVALID;
  }
  if (check->declared) {
    if ((uint64_t)n > check->length - check->sent) {
      return GHSRV_ERR_INVALID;
    }
  } else if ((uint64_t)n > UINT64_MAX - check->sent) {
    return GHSRV_ERR_INVALID;
  }
  check->sent += (uint64_t)n;
  return GHSRV_OK;
}

GHSRV_Result ghsrv_message_length_end(const GHSRV_SentLength * check) {
  if (check == NULL) {
    return GHSRV_ERR_INVALID;
  }
  if (check->rule == GHSRV_CONTENT_FRAMED && check->declared &&
      check->sent != check->length) {
    return GHSRV_ERR_INVALID;
  }
  return GHSRV_OK;
}

GHSRV_Result ghsrv_message_refusal_outcome(GHSRV_Role role,
    GHSRV_EngineKind kind, GHSRV_RefusalCause cause,
    const GHSRV_ExchangeState * state, GHSRV_Outcome * out_outcome) {
  (void)role;
  (void)kind;
  (void)cause;
  (void)state;
  (void)out_outcome;
  return GHSRV_ERR_UNSUPPORTED;
}

GHSRV_Result ghsrv_message_timeout_outcome(GHSRV_Role role,
    GHSRV_EngineKind kind, GHSRV_TimeoutKind which,
    const GHSRV_ExchangeState * state, GHSRV_Outcome * out_outcome) {
  (void)role;
  (void)kind;
  (void)which;
  (void)state;
  (void)out_outcome;
  return GHSRV_ERR_UNSUPPORTED;
}
