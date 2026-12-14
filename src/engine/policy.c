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
 * The policy both server engines apply (policy_internal.h).
 */

#include <ghoti.io/http-server/macros.h>

#include "policy_internal.h"

#include <ghoti.io/http/request.h>

#include <string.h>

static int name_is(const char * name, size_t len, const char * lower) {
  if (len != strlen(lower)) {
    return 0;
  }
  for (size_t i = 0; i < len; i++) {
    char c = name[i];
    if (c >= 'A' && c <= 'Z') {
      c = (char)(c + ('a' - 'A'));
    }
    if (c != lower[i]) {
      return 0;
    }
  }
  return 1;
}

int ghsrv_policy_date(
    const GHSRV_Engine * engine, char out_date[GHSRV_DATE_LENGTH + 1]) {
  if (!engine->has_wall_clock) {
    return 0;
  }
  return ghsrv_message_date(engine->wall_clock_s, out_date) == GHSRV_OK ? 1
                                                                       : -1;
}

// Whether a policy may go on this response at all.
static int sts_allowed(int https, unsigned status) {
  return status >= 200 && status != 421 && https;
}

int ghsrv_policy_hsts(const GHSRV_Engine * engine, int https, unsigned status,
    GHSRV_Field * out_field) {
  if (!sts_allowed(https, status) || engine->hsts == NULL) {
    return 0;
  }
  static const char name[] = "Strict-Transport-Security";
  out_field->name = name;
  out_field->name_len = sizeof name - 1;
  out_field->value = engine->hsts;
  out_field->value_len = strlen(engine->hsts);
  return 1;
}

int ghsrv_policy_response_fields(const GHSRV_Engine * engine, int https,
    unsigned status, const GHSRV_Field * fields, size_t count,
    GHSRV_PutFieldFn put, void * user) {
  int sts = sts_allowed(https, status);
  int sent = 0;
  for (size_t i = 0; i < count; i++) {
    if (name_is(
            fields[i].name, fields[i].name_len, "strict-transport-security")) {
      if (!sts || sent) {
        continue;
      }
      sent = 1;
    }
    if (!put(user, &fields[i])) {
      return 0;
    }
  }
  GHSRV_Field own;
  if (!sent && ghsrv_policy_hsts(engine, https, status, &own)) {
    return put(user, &own);
  }
  return 1;
}

int ghsrv_policy_check_head(GHSRV_Engine * engine, GHSRV_RequestHead * head,
    int absolute, int * out_https) {
  int secure = engine->secure;
  int refuse = 0;
  if (engine->head_check != NULL) {
    GHSRV_HeadVerdict v;
    v.refuse = 0;
    v.scheme = head->scheme;
    v.scheme_len = head->scheme_len;
    v.authority = head->authority;
    v.authority_len = head->authority_len;
    v.secure = secure;
    engine->head_check(engine->head_check_user, head, absolute, &v);
    head->scheme = v.scheme;
    head->scheme_len = v.scheme_len;
    head->authority = v.authority;
    head->authority_len = v.authority_len;
    secure = v.secure;
    refuse = v.refuse;
  }
  *out_https = secure && (head->scheme == NULL || head->scheme_len == 5);
  return refuse;
}

int ghsrv_policy_agree_host(GHSRV_Field * fields, size_t count,
    const char * authority, size_t len) {
  int found = 0;
  for (size_t i = 0; i < count; i++) {
    if (name_is(fields[i].name, fields[i].name_len, "host")) {
      fields[i].value = authority;
      fields[i].value_len = len;
      found = 1;
    }
  }
  return found;
}

int ghsrv_policy_authority(const char * text, size_t len, int connect) {
  GHTTP_Authority a;
  if (ghttp_authority_parse(text, len, &a) != GHTTP_OK) {
    return 0;
  }
  if (len > 0 && a.host_len == 0) {
    return 0;
  }
  return !connect || (a.host_len > 0 && a.has_port && a.port > 0);
}

int ghsrv_policy_one_length(const GHSRV_Field * fields, size_t count) {
  size_t seen = 0;
  for (size_t i = 0; i < count; i++) {
    if (!name_is(fields[i].name, fields[i].name_len, "content-length")) {
      continue;
    }
    if (seen++ > 0 ||
        (fields[i].value_len > 0 &&
            memchr(fields[i].value, ',', fields[i].value_len) != NULL)) {
      return 0;
    }
  }
  return 1;
}
