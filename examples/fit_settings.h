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
 * `net.max_connections`, `net.max_connections_per_address`,
 * `net.max_unsent_bytes`, `net.max_unread_bytes` and `net.budget_bytes`. Of a
 * name given twice the later counts. `net.max_unread_bytes` below 65536 is
 * taken and can make uploads crawl, since the window is then less than a
 * client's largest segment: on loopback at once, and with an Ethernet's
 * segments from about 16384 down.
 *
 *     # A quiet connection is closed after half a minute.
 *     h1_idle_ms 30000
 *     net.max_connections 2000
 */

#ifndef GHSRV_EXAMPLES_FIT_SETTINGS_H
#define GHSRV_EXAMPLES_FIT_SETTINGS_H

#include "number.h"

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
      : strcmp(name, "net.max_unsent_bytes") == 0 ? &s->net.max_unsent_bytes
      : strcmp(name, "net.max_unread_bytes") == 0 ? &s->net.max_unread_bytes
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
 * of it is undone by reading it again. NULL when every line was good; else what
 * was wrong, with @p out as it was and @p out_line the line it was in. A file
 * that sets nothing is refused: it is one that is being written, or was
 * emptied by mistake, and would undo every limit. A file cut between two lines
 * cannot be told from a whole one, so a new one is written beside the old and
 * renamed over it. Whether the settings go together is the library's to say,
 * when they are used.
 */
static inline const char * fit_settings_read(
    FILE * f, FitSettings * out, unsigned long * out_line) {
  static const char blank[] = " \t\r";
  FitSettings s;
  size_t given = 0;
  int end = 0;
  fit_settings_default(&s);
  *out_line = 0;
  while (!end) {
    char line[256];
    size_t len = 0;
    int c = 0;
    ++*out_line;
    while ((c = fgetc(f)) != EOF && c != '\n') {
      if (c == '\0') {
        return "a NUL octet";
      }
      if (len == sizeof line - 1) {
        return "longer than any setting";
      }
      line[len++] = (char)c;
    }
    line[len] = '\0';
    end = c == EOF;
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
    char * after = text + strcspn(text, blank);
    const int more = after[strspn(after, blank)] != '\0';
    *after = '\0';
    uint64_t value = 0;
    if (more || !opt_number(text, &value) ||
        fit_settings_set(&s, name, value) != GHSRV_OK) {
      return "not a setting";
    }
    given++;
  }
  if (ferror(f)) {
    return "it cannot be read";
  }
  if (given == 0) {
    return "it sets nothing";
  }
  *out = s;
  return NULL;
}

#endif // GHSRV_EXAMPLES_FIT_SETTINGS_H
