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
 * The echo server's early data options: `--early-bytes`, `--early-store-max`,
 * `--early-window` and `--ticket-key` (echo_server.c says what each does),
 * read, and applied to the settings they belong to.
 *
 * Written so that it compiles as C17 and as C++, for the program in
 * echo_server.c and for the library's tests.
 */

#ifndef GHSRV_EXAMPLES_ECHO_EARLY_H
#define GHSRV_EXAMPLES_ECHO_EARLY_H

#include <ghoti.io/http-server/http-server.h>

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/** The options as given; all zero when none was. */
typedef struct EchoEarlyOptions {
  uint64_t bytes;       ///< `--early-bytes`.
  uint64_t store_max;   ///< `--early-store-max`.
  uint64_t window;      ///< `--early-window`.
  const char * key_file; ///< `--ticket-key`.
} EchoEarlyOptions;

static inline int echo_early_number(
    const char * text, uint64_t most, uint64_t * out) {
  char * end = NULL;
  unsigned long long v = strtoull(text, &end, 10);
  if (end == text || *end != '\0' || v == 0 || v > most) {
    return 0;
  }
  *out = (uint64_t)v;
  return 1;
}

/**
 * One command line argument and the one after it: 1 when they are an option
 * of these and were taken, -1 when the value will not do, and 0 when the
 * argument is another's.
 */
static inline int echo_early_option(
    EchoEarlyOptions * o, const char * flag, const char * value) {
  uint64_t most = 0;
  uint64_t * into = NULL;
  if (strcmp(flag, "--early-bytes") == 0) {
    most = UINT32_MAX;
    into = &o->bytes;
  } else if (strcmp(flag, "--early-store-max") == 0) {
    most = SIZE_MAX;
    into = &o->store_max;
  } else if (strcmp(flag, "--early-window") == 0) {
    most = UINT32_MAX;
    into = &o->window;
  } else if (strcmp(flag, "--ticket-key") == 0) {
    o->key_file = value;
    return value != NULL ? 1 : -1;
  } else {
    return 0;
  }
  return value != NULL && echo_early_number(value, most, into) ? 1 : -1;
}

/** Puts the options where they go. */
static inline void echo_early_apply(const EchoEarlyOptions * o,
    GHSRV_ServerConfig * server, GHSRV_ListenerConfig * listener,
    GTLS_ContextConfig * tls) {
  if (o->store_max > 0) {
    server->limits.early_store_max_entries = (size_t)o->store_max;
  }
  if (o->bytes > 0) {
    listener->early_data.enabled = true;
    listener->early_data.max_bytes = (uint32_t)o->bytes;
  }
  tls->ticket_age_window = (uint32_t)o->window;
}

/**
 * Reads a ticket key: 48 octets, the 16 of its name and then the 32 of its
 * secret, good at any time. 0 when the file does not hold exactly that.
 */
static inline int echo_ticket_key(const char * path, GTLS_TicketKey * key) {
  unsigned char octets[sizeof key->name + sizeof key->key + 1];
  FILE * f = fopen(path, "rb");
  if (f == NULL) {
    return 0;
  }
  const size_t n = fread(octets, 1, sizeof octets, f);
  const int bad = ferror(f) != 0;
  (void)fclose(f);
  if (bad || n != sizeof octets - 1) {
    return 0;
  }
  memset(key, 0, sizeof *key);
  memcpy(key->name, octets, sizeof key->name);
  memcpy(key->key, octets + sizeof key->name, sizeof key->key);
  key->not_before = 0;
  key->not_after = INT64_MAX;
  return 1;
}

#endif // GHSRV_EXAMPLES_ECHO_EARLY_H
