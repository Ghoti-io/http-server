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
 * from the host that is dialed, or reach a scheme but `http`. A host is a
 * name, a dotted-quad address or a bracketed IPv6 address, and nothing a
 * resolver would read as an address in some other spelling (`127.1`,
 * `2130706433`, `0x7f.1`) is let through as a name, so that the address
 * policy (addr.c) can judge a literal by what it says.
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

static unsigned hex_value(char c) {
  if (is_digit(c)) {
    return (unsigned)(c - '0');
  }
  return (unsigned)((c | 0x20) - 'a') + 10u;
}

static int is_unreserved(char c) {
  return is_alpha(c) || is_digit(c) || c == '-' || c == '.' || c == '_' ||
      c == '~';
}

static int is_sub_delim(char c) {
  return c != '\0' && strchr("!$&'()*+,;=", c) != NULL;
}

// RFC 3986 section 3.2.2, reg-name, but with no percent-encoding: the host
// is dialed as written and never decoded, so an encoded octet in it could
// only ever name a different host from the one it spells.
static int is_reg_name_octet(char c) {
  return is_unreserved(c) || is_sub_delim(c);
}

int ghsrv_fetch_parse_ipv4(const char * s, size_t n, uint8_t out[4]) {
  size_t at = 0;
  for (int part = 0; part < 4; part++) {
    if (part > 0) {
      if (at >= n || s[at] != '.') {
        return 0;
      }
      at++;
    }
    size_t start = at;
    unsigned v = 0;
    while (at < n && is_digit(s[at]) && at - start < 4) {
      v = v * 10u + (unsigned)(s[at] - '0');
      at++;
    }
    const size_t digits = at - start;
    // dec-octet: no leading zero (it would be octal to some resolvers).
    if (digits == 0 || digits > 3 || v > 255u || (digits > 1 && s[start] == '0')) {
      return 0;
    }
    out[part] = (uint8_t)v;
  }
  return at == n;
}

int ghsrv_fetch_parse_ipv6(const char * s, size_t n, uint8_t out[16]) {
  uint16_t groups[8];
  size_t ng = 0;
  size_t gap = 8;     // the index the "::" stands before
  size_t at = 0;
  int have_gap = 0;
  memset(out, 0, 16);
  if (n >= 2 && s[0] == ':' && s[1] == ':') {
    have_gap = 1;
    gap = 0;
    at = 2;
  } else if (n >= 1 && s[0] == ':') {
    return 0;
  }
  while (at < n) {
    // An IPv4 tail takes the place of the last two groups.
    size_t end = at;
    while (end < n && s[end] != ':') {
      end++;
    }
    if (memchr(s + at, '.', end - at) != NULL) {
      uint8_t v4[4];
      if (end != n || ng > 6 || !ghsrv_fetch_parse_ipv4(s + at, end - at, v4)) {
        return 0;
      }
      groups[ng++] = (uint16_t)((v4[0] << 8) | v4[1]);
      groups[ng++] = (uint16_t)((v4[2] << 8) | v4[3]);
      at = n;
      break;
    }
    if (end == at || end - at > 4 || ng >= 8) {
      return 0;
    }
    unsigned v = 0;
    for (size_t i = at; i < end; i++) {
      if (!is_hex(s[i])) {
        return 0;
      }
      v = (v << 4) | hex_value(s[i]);
    }
    groups[ng++] = (uint16_t)v;
    at = end;
    if (at == n) {
      break;
    }
    // At a colon: a lone one separates, a second one is the gap.
    at++;
    if (at < n && s[at] == ':') {
      if (have_gap) {
        return 0;
      }
      have_gap = 1;
      gap = ng;
      at++;
    } else if (at == n) {
      return 0;     // a trailing single colon
    }
  }
  if (have_gap ? ng > 7 : ng != 8) {
    return 0;
  }
  const size_t pad = 8 - ng;
  size_t o = 0;
  for (size_t i = 0; i < 8; i++) {
    uint16_t g = 0;
    if (have_gap && i >= gap && i < gap + pad) {
      g = 0;
    } else {
      const size_t from = (have_gap && i >= gap + pad) ? i - pad : i;
      g = groups[from];
    }
    out[o++] = (uint8_t)(g >> 8);
    out[o++] = (uint8_t)g;
  }
  return 1;
}

// The last label of a name (a trailing root dot does not make an empty one).
static int last_label_is_number(const char * s, size_t n) {
  if (n > 0 && s[n - 1] == '.') {
    n--;
  }
  size_t start = n;
  while (start > 0 && s[start - 1] != '.') {
    start--;
  }
  const char * l = s + start;
  const size_t ln = n - start;
  if (ln == 0) {
    return 0;
  }
  int digits = 1;
  for (size_t i = 0; i < ln; i++) {
    digits = digits && is_digit(l[i]);
  }
  if (digits) {
    return 1;
  }
  if (ln >= 2 && l[0] == '0' && (l[1] == 'x' || l[1] == 'X')) {
    for (size_t i = 2; i < ln; i++) {
      if (!is_hex(l[i])) {
        return 0;
      }
    }
    return 1;
  }
  return 0;
}

// A name that is not an address: registered-name octets only, and not a
// name a resolver would read as an address in another spelling.
static int host_is_valid(const char * s, size_t n) {
  for (size_t i = 0; i < n; i++) {
    if (!is_reg_name_octet(s[i])) {
      return 0;
    }
  }
  if (last_label_is_number(s, n)) {
    uint8_t v4[4];
    return ghsrv_fetch_parse_ipv4(s, n, v4);
  }
  return 1;
}

// RFC 3986 `path-abempty` and `query` together: pchar, "/" and "?", with
// every "%" followed by two hex digits. (A "#" was refused before this.)
static int path_and_query_are_valid(const char * s, size_t n) {
  for (size_t i = 0; i < n; i++) {
    const char c = s[i];
    if (c == '%') {
      if (n - i < 3 || !is_hex(s[i + 1]) || !is_hex(s[i + 2])) {
        return 0;
      }
      i += 2;
    } else if (!(is_unreserved(c) || is_sub_delim(c) || c == ':' || c == '@' ||
                   c == '/' || c == '?')) {
      return 0;
    }
  }
  return 1;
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
    uint8_t v6[16];
    if (!ghsrv_fetch_parse_ipv6(r.host, host_len, v6)) {
      return GHSRV_ERR_INVALID;
    }
  } else {
    const char * colon = memchr(auth, ':', auth_len);
    host_len = colon ? (size_t)(colon - auth) : auth_len;
    after_host = host_len;
    r.host = auth;
    if (host_len == 0 || !host_is_valid(auth, host_len)) {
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
  if (!path_and_query_are_valid(url + auth_end, len - auth_end)) {
    return GHSRV_ERR_INVALID;
  }
  r.authority = auth;
  r.authority_len = auth_len;
  r.path = url + auth_end;
  r.path_len = len - auth_end;
  *out = r;
  return GHSRV_OK;
}
