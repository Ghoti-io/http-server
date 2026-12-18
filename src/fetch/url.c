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
 * The `http:` URL reader (documentation/design.md, "The URL reader").
 *
 * It is stricter than RFC 3986: it reads the URL of a certificate's
 * authority information access or CRL distribution point, which is
 * attacker-chosen text, and everything it accepts goes into a request line.
 * No octet it accepts can end a line, change the host the request names
 * from the host that is dialed, or reach a scheme but `http`.
 */

#include <ghoti.io/http-server/macros.h>

#include "fetch_internal.h"

#include <string.h>

static int is_digit(char c) {
  return c >= '0' && c <= '9';
}

static int is_alpha(char c) {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

static int is_hex(char c) {
  return is_digit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

// reg-name, RFC 3986 section 3.2.2: unreserved, percent-encoded, sub-delims.
static int is_reg_name_octet(char c) {
  return is_alpha(c) || is_digit(c) || strchr("-._~%!$&'()*+,;=", c) != NULL;
}

// A name that is not an IP literal is a string of labels, and a percent-
// encoded octet in it is two hex digits.
static int reg_name_is_valid(const char * s, size_t n) {
  for (size_t i = 0; i < n; i++) {
    if (!is_reg_name_octet(s[i])) {
      return 0;
    }
    if (s[i] == '%') {
      if (n - i < 3) {
        return 0;
      }
      if (!is_hex(s[i + 1]) || !is_hex(s[i + 2])) {
        return 0;
      }
      i += 2;
    }
  }
  return 1;
}

static int ipv6_is_valid(const char * s, size_t n) {
  int colons = 0;
  if (n < 2) {
    return 0;
  }
  for (size_t i = 0; i < n; i++) {
    if (s[i] == ':') {
      colons++;
    } else if (!is_hex(s[i]) && s[i] != '.') {
      return 0;
    }
  }
  return colons >= 2;
}

GHSRV_Result ghsrv_fetch_url_parse(
    const char * url, size_t len, GHSRV_FetchUrl * out) {
  if (url == NULL || out == NULL || len == 0 || len > GHSRV_FETCH_URL_MAX) {
    return GHSRV_ERR_INVALID;
  }
  // Every octet: printable ASCII, no backslash, no fragment. Checked first,
  // over the whole text, so that nothing below sees a control character.
  for (size_t i = 0; i < len; i++) {
    const unsigned char c = (unsigned char)url[i];
    if (c < 0x21 || c > 0x7E || c == '\\' || c == '#') {
      return GHSRV_ERR_INVALID;
    }
  }
  static const char scheme[] = "http://";
  if (len < sizeof scheme - 1) {
    return GHSRV_ERR_INVALID;
  }
  for (size_t i = 0; i < sizeof scheme - 1; i++) {
    char c = url[i];
    if (c >= 'A' && c <= 'Z') {
      c = (char)(c - 'A' + 'a');
    }
    if (c != scheme[i]) {
      return GHSRV_ERR_INVALID;
    }
  }
  size_t pos = sizeof scheme - 1;
  size_t auth_end = pos;
  while (auth_end < len && url[auth_end] != '/' && url[auth_end] != '?') {
    auth_end++;
  }
  const char * auth = url + pos;
  const size_t auth_len = auth_end - pos;
  if (auth_len == 0 || memchr(auth, '@', auth_len) != NULL) {
    return GHSRV_ERR_INVALID;
  }
  GHSRV_FetchUrl r;
  memset(&r, 0, sizeof r);
  r.port = 80;
  size_t host_len;
  size_t after_host;
  if (auth[0] == '[') {
    const char * close = memchr(auth, ']', auth_len);
    if (close == NULL) {
      return GHSRV_ERR_INVALID;
    }
    r.host = auth + 1;
    host_len = (size_t)(close - auth) - 1;
    after_host = (size_t)(close - auth) + 1;
    r.ipv6 = 1;
    if (!ipv6_is_valid(r.host, host_len)) {
      return GHSRV_ERR_INVALID;
    }
  } else {
    const char * colon = memchr(auth, ':', auth_len);
    host_len = colon ? (size_t)(colon - auth) : auth_len;
    after_host = host_len;
    r.host = auth;
    if (host_len == 0 || !reg_name_is_valid(auth, host_len)) {
      return GHSRV_ERR_INVALID;
    }
  }
  if (host_len == 0 || host_len > GHSRV_FETCH_HOST_MAX) {
    return GHSRV_ERR_INVALID;
  }
  r.host_len = host_len;
  if (after_host < auth_len) {
    if (auth[after_host] != ':' || after_host + 1 >= auth_len ||
        auth_len - after_host - 1 > 5) {
      return GHSRV_ERR_INVALID;
    }
    unsigned v = 0;
    for (size_t i = after_host + 1; i < auth_len; i++) {
      if (!is_digit(auth[i])) {
        return GHSRV_ERR_INVALID;
      }
      v = v * 10u + (unsigned)(auth[i] - '0');
    }
    if (v == 0 || v > 65535u) {
      return GHSRV_ERR_INVALID;
    }
    r.port = (uint16_t)v;
    r.explicit_port = 1;
  }
  r.path = url + auth_end;
  r.path_len = len - auth_end;
  *out = r;
  return GHSRV_OK;
}
