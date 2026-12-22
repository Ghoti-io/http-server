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
 * The fit example's settings from a file: one to a line, a name and a number,
 * `#` before a remark. A name is one ::ghsrv_limits_name or
 * ::ghsrv_timeouts_name gives, so every limit and every timeout of the library
 * can be set with no list of them here, and those of the connections below as
 * `net.max_connections`, `net.max_connections_per_address` and
 * `net.budget_bytes`. Of a name given twice the later counts.
 *
 *     # A quiet connection is closed after half a minute.
 *     h1_idle_ms 30000
 *     net.max_connections 2000
 */

#ifndef GHSRV_EXAMPLES_FIT_SETTINGS_H
#define GHSRV_EXAMPLES_FIT_SETTINGS_H

#include <ghoti.io/http-server/http-server.h>

#include <stdint.h>
#include <stdio.h>
#include <string.h>

/** What a file can set. */
typedef struct FitSettings {
  GHSRV_Limits limits;
  GHSRV_Timeouts timeouts;
  GNIO_Limits net;
} FitSettings;

static inline void fit_settings_default(FitSettings * s) {
  ghsrv_limits_default(&s->limits);
  ghsrv_timeouts_default(&s->timeouts);
  gnio_limits_default(&s->net);
}

static inline GHSRV_Result fit_settings_set(
    FitSettings * s, const char * name, uint64_t value) {
  uint64_t * net = strcmp(name, "net.max_connections") == 0
      ? &s->net.max_connections
      : strcmp(name, "net.max_connections_per_address") == 0
      ? &s->net.max_connections_per_address
      : strcmp(name, "net.budget_bytes") == 0 ? &s->net.budget_bytes
                                              : NULL;
  uint64_t old = 0;
  if (net != NULL) {
    *net = value;
    return GHSRV_OK;
  }
  return ghsrv_limits_get(&s->limits, name, &old) == GHSRV_OK
      ? ghsrv_limits_set(&s->limits, name, value)
      : ghsrv_timeouts_set(&s->timeouts, name, value);
}

/**
 * Reads the whole file into @p out over the defaults, so that a line taken out
 * of it is undone by reading it again. 0 when every line was good; else the
 * number of the first that was not, with @p out as it was. Whether the
 * settings go together is the library's to say, when they are used.
 */
static inline unsigned long fit_settings_read(FILE * f, FitSettings * out) {
  FitSettings s;
  char line[256];
  fit_settings_default(&s);
  for (unsigned long number = 1; fgets(line, sizeof line, f) != NULL;
       number++) {
    static const char blank[] = " \t\r\n";
    size_t len = strlen(line);
    if (len == sizeof line - 1 && line[len - 1] != '\n') {
      return number; // Longer than any line needs to be.
    }
    char * name = line + strspn(line, blank);
    name[strcspn(name, "#")] = '\0';
    if (*name == '\0') {
      continue;
    }
    char * text = name + strcspn(name, blank);
    if (*text != '\0') {
      *text++ = '\0';
      text += strspn(text, blank);
    }
    uint64_t value = 0;
    size_t digits = 0;
    for (; text[digits] >= '0' && text[digits] <= '9'; digits++) {
      const uint64_t digit = (uint64_t)(text[digits] - '0');
      if (value > (UINT64_MAX - digit) / 10) {
        return number;
      }
      value = value * 10 + digit;
    }
    if (digits == 0 || text[digits + strspn(text + digits, blank)] != '\0' ||
        fit_settings_set(&s, name, value) != GHSRV_OK) {
      return number;
    }
  }
  if (ferror(f)) {
    return 1;
  }
  *out = s;
  return 0;
}

#endif // GHSRV_EXAMPLES_FIT_SETTINGS_H
