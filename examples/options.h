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
 * What the example servers have in common: the command line options of a
 * listener, certificates and keys from files, and waiting to be told to stop
 * or to reload. fit_server.c says what each option means.
 */

#ifndef GHSRV_EXAMPLES_OPTIONS_H
#define GHSRV_EXAMPLES_OPTIONS_H

// sigwait and the signal sets are POSIX, outside ISO C.
#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include <ghoti.io/http-server/http-server.h>

#include <ghoti.io/certificate/key.h>
#include <ghoti.io/certificate/pem.h>

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
// TODO(windows): this branch (the console handler that sets the stop event,
// and the wait on it in opt_wait) has never been compiled or run.
#include <windows.h>
#else
#include <pthread.h>
#include <signal.h>
#endif

#define OPT_IDENTITIES_MAX 4
#define OPT_CHAIN_MAX 8
#define OPT_NAMES_MAX 8
#define OPT_PROXIES_MAX 8
#define OPT_PORTS_MAX 4
/** The most a file read whole may hold. */
#define OPT_FILE_MAX ((size_t)1 << 20)

/** One certificate chain, its key and the names it answers to. */
typedef struct OptIdentity {
  const char * cert_file;
  const char * key_file;
  const char * names[OPT_NAMES_MAX];
  size_t name_count;
  const void * chain[OPT_CHAIN_MAX];
  size_t lens[OPT_CHAIN_MAX];
  size_t chain_count;
  GCERT_Key * key;
} OptIdentity;

/** Where and how to listen. */
typedef struct OptListen {
  const char * program; ///< For messages.
  const char * address;
  uint64_t port;
  uint64_t threads;
  bool hsts;
  bool proxy_protocol;
  bool gateway;
  GNIO_AddressPrefix proxies[OPT_PROXIES_MAX];
  size_t proxy_count;
  GHSRV_ForwardedSyntax forwarded;
  uint16_t ports[OPT_PORTS_MAX];
  size_t port_count;
  OptIdentity id[OPT_IDENTITIES_MAX];
  size_t id_count;
  GCU_Socket_Address where; ///< Filled by opt_check().
  // Filled from the files by opt_load_tls().
  GTLS_Identity identities[OPT_IDENTITIES_MAX];
  GTLS_ContextConfig config;
  GNIO_TlsSettings settings;
} OptListen;

/** The usage text of these options. */
#define OPT_USAGE                                                             \
  "[--address A] [--port P] [--threads N] "                                   \
  "[--cert FILE --key FILE [--name NAME]...]... [--hsts] [--proxy] "          \
  "[--trusted-proxy ADDRESS/BITS]... [--forwarded forwarded|x-forwarded] "    \
  "[--gateway] [--authority-port N]... "

static inline void opt_default(OptListen * o, const char * program) {
  memset(o, 0, sizeof *o);
  o->program = program;
  o->address = "127.0.0.1";
  o->threads = 1;
}

/** The whole of @p text as a number. */
static inline int opt_number(const char * text, uint64_t * out) {
  char * end = NULL;
  const unsigned long long v = strtoull(text, &end, 10);
  if (end == text || *end != '\0') {
    return 0;
  }
  *out = (uint64_t)v;
  return 1;
}

/** `ADDRESS/BITS`. */
static inline int opt_prefix(const char * text, GNIO_AddressPrefix * out) {
  char address[64];
  const char * slash = strchr(text, '/');
  uint64_t bits = 0;
  if (slash == NULL || (size_t)(slash - text) >= sizeof address ||
      !opt_number(slash + 1, &bits) || bits > 128) {
    return 0;
  }
  memcpy(address, text, (size_t)(slash - text));
  address[slash - text] = '\0';
  memset(out, 0, sizeof *out);
  out->bits = (unsigned)bits;
  return gcu_socket_address_parse(&out->address, address, 0) == GCU_SOCKET_OK;
}

/**
 * One argument and the one after it: how many of them were an option of these,
 * 0 when the argument is another's, and -1 when its value will not do.
 */
static inline int opt_take(
    OptListen * o, const char * flag, const char * value) {
  bool * set = strcmp(flag, "--hsts") == 0 ? &o->hsts
      : strcmp(flag, "--proxy") == 0       ? &o->proxy_protocol
      : strcmp(flag, "--gateway") == 0     ? &o->gateway
                                           : NULL;
  OptIdentity * last = o->id_count > 0 ? &o->id[o->id_count - 1] : NULL;
  uint64_t n = 0;
  int ok = value != NULL;
  if (set != NULL) {
    *set = true;
    return 1;
  }
  if (strcmp(flag, "--cert") == 0) {
    ok = ok && o->id_count < OPT_IDENTITIES_MAX;
    if (ok) {
      o->id[o->id_count++].cert_file = value;
    }
  } else if (strcmp(flag, "--key") == 0) {
    ok = ok && last != NULL && last->key_file == NULL;
    if (ok) {
      last->key_file = value;
    }
  } else if (strcmp(flag, "--name") == 0) {
    ok = ok && last != NULL && last->name_count < OPT_NAMES_MAX;
    if (ok) {
      last->names[last->name_count++] = value;
    }
  } else if (strcmp(flag, "--trusted-proxy") == 0) {
    ok = ok && o->proxy_count < OPT_PROXIES_MAX &&
        opt_prefix(value, &o->proxies[o->proxy_count]);
    o->proxy_count += ok ? 1 : 0;
  } else if (strcmp(flag, "--authority-port") == 0) {
    ok = ok && o->port_count < OPT_PORTS_MAX && opt_number(value, &n) &&
        n > 0 && n <= 65535;
    if (ok) {
      o->ports[o->port_count++] = (uint16_t)n;
    }
  } else if (strcmp(flag, "--forwarded") == 0) {
    o->forwarded = ok && strcmp(value, "forwarded") == 0
        ? GHSRV_FORWARDED_FORWARDED
        : GHSRV_FORWARDED_X_FORWARDED;
    ok = ok && (strcmp(value, "forwarded") == 0 ||
        strcmp(value, "x-forwarded") == 0);
  } else if (strcmp(flag, "--address") == 0) {
    o->address = value;
  } else if (strcmp(flag, "--port") == 0) {
    ok = ok && opt_number(value, &o->port) && o->port <= 65535;
  } else if (strcmp(flag, "--threads") == 0) {
    ok = ok && opt_number(value, &o->threads) && o->threads > 0;
  } else {
    return 0;
  }
  return ok ? 2 : -1;
}

/** The whole of a file, to be freed; NULL when it cannot be read or is too
 *  large. */
static inline char * opt_read_file(const char * path, size_t * out_len) {
  FILE * f = fopen(path, "rb");
  if (f == NULL) {
    return NULL;
  }
  char * data = (char *)malloc(OPT_FILE_MAX);
  const size_t n = data == NULL ? 0 : fread(data, 1, OPT_FILE_MAX, f);
  const int bad = data == NULL || ferror(f) != 0 || !feof(f);
  (void)fclose(f);
  if (bad) {
    free(data);
    return NULL;
  }
  *out_len = n;
  return data;
}

static inline void opt_free_chain(OptIdentity * id) {
  for (size_t i = 0; i < id->chain_count; i++) {
    free((void *)id->chain[i]);
  }
  id->chain_count = 0;
}

static inline int opt_load_chain(OptIdentity * id) {
  size_t len = 0;
  char * pem = opt_read_file(id->cert_file, &len);
  if (pem == NULL) {
    return 0;
  }
  size_t pos = 0;
  int ok = 1;
  id->chain_count = 0;
  while (ok) {
    char label[GCERT_PEM_LABEL_MAX + 1];
    size_t got = 0;
    unsigned char * der = (unsigned char *)malloc(len + 1);
    const GCERT_Result r = der == NULL
        ? GCERT_ERR_OOM
        : gcert_pem_next(
              pem, len, &pos, der, len, &got, label, sizeof label);
    if (r != GCERT_OK || strcmp(label, "CERTIFICATE") != 0) {
      free(der);
      ok = r == GCERT_OK;
      if (r == GCERT_ERR_FORMAT) {
        break;
      }
      continue;
    }
    if (id->chain_count == OPT_CHAIN_MAX) {
      free(der);
      break;
    }
    id->chain[id->chain_count] = der;
    id->lens[id->chain_count] = got;
    id->chain_count++;
  }
  free(pem);
  return id->chain_count > 0;
}

static inline int opt_load_identity(OptIdentity * id) {
  if (id->cert_file == NULL || id->key_file == NULL || !opt_load_chain(id)) {
    return 0;
  }
  size_t len = 0;
  char * pem = opt_read_file(id->key_file, &len);
  if (pem == NULL) {
    return 0;
  }
  const GCERT_Result r =
      gcert_key_from_pem(NULL, pem, len, NULL, 0, NULL, &id->key);
  free(pem);
  return r == GCERT_OK;
}

/** Reads the identities and fills the TLS settings with them, to be changed
 *  further before opt_listener(); 0, having said why, when one cannot be
 *  used. */
static inline int opt_load_tls(OptListen * o) {
  gtls_context_config_default(&o->config);
  gnio_tls_settings_default(&o->settings);
  for (size_t i = 0; i < o->id_count; i++) {
    OptIdentity * id = &o->id[i];
    if (!opt_load_identity(id)) {
      fprintf(stderr, "%s: cannot load identity %zu\n", o->program, i + 1);
      return 0;
    }
    GTLS_Identity * out = &o->identities[i];
    out->chain = id->chain;
    out->chain_lens = id->lens;
    out->chain_count = id->chain_count;
    out->key = id->key;
    out->names = id->name_count > 0 ? id->names : NULL;
    out->name_count = id->name_count;
  }
  o->config.identities = o->identities;
  o->config.identity_count = o->id_count;
  o->config.versions = GTLS_VERSION_TLS12 | GTLS_VERSION_TLS13;
  // A name no identity has is refused once any identity has names.
  o->settings.strict_server_name = GNIO_SNI_STRICT_AUTO;
  o->settings.config = &o->config;
  return 1;
}

/** Frees what was loaded. After the server's destroy. */
static inline void opt_free(OptListen * o) {
  for (size_t i = 0; i < o->id_count; i++) {
    opt_free_chain(&o->id[i]);
    gcert_key_free(o->id[i].key);
    o->id[i].key = NULL;
  }
}

/**
 * Reads each identity's certificate file again, for a reload; 0, with that
 * identity unchanged, when one cannot be read. The library copies a chain, so
 * the old one can go; a key it borrows, so the keys stay.
 */
static inline int opt_reread_chains(OptListen * o) {
  for (size_t i = 0; i < o->id_count; i++) {
    OptIdentity next = o->id[i];
    if (!opt_load_chain(&next)) {
      return 0;
    }
    opt_free_chain(&o->id[i]);
    o->id[i] = next;
    o->identities[i].chain_count = next.chain_count;
  }
  return 1;
}

/** Fills a listener's configuration, which borrows from @p o. */
static inline void opt_listener(
    OptListen * o, GHSRV_ListenerConfig * listener) {
  listener->hsts.enabled = o->hsts;
  listener->authority_ports = o->port_count > 0 ? o->ports : NULL;
  listener->authority_port_count = o->port_count;
  listener->trust.proxies = o->proxy_count > 0 ? o->proxies : NULL;
  listener->trust.proxy_count = o->proxy_count;
  listener->trust.gateway = o->gateway;
  listener->trust.syntax = o->forwarded;
  if (o->forwarded == GHSRV_FORWARDED_X_FORWARDED) {
    listener->trust.x_fields = GHSRV_X_FORWARDED_FOR |
        GHSRV_X_FORWARDED_PROTO | GHSRV_X_FORWARDED_HOST;
  }
  listener->net.proxy_protocol = o->proxy_protocol;
  if (o->proxy_protocol) {
    if (o->proxy_count == 0) {
      // None is listed: the loopback address may, and is not thereby believed
      // about forwarding fields, whose count of proxies stays 0.
      (void)opt_prefix("127.0.0.0/8", &o->proxies[0]);
    }
    listener->net.proxy_sources = o->proxies;
    listener->net.proxy_source_count = o->proxy_count > 0 ? o->proxy_count : 1;
  }
  if (o->id_count > 0) {
    listener->tls = &o->settings;
  }
}

/** Whether a listener can be made of it all: 1, or 0 having said why not. */
static inline int opt_check(
    OptListen * o, const GHSRV_ListenerConfig * config) {
  if (gcu_socket_address_parse(&o->where, o->address, (uint16_t)o->port) !=
      GCU_SOCKET_OK) {
    fprintf(stderr, "%s: not an address: %s\n", o->program, o->address);
    return 0;
  }
  const char * problem = ghsrv_listener_config_problem(config);
  if (problem != NULL) {
    fprintf(stderr, "%s: %s\n", o->program, problem);
    return 0;
  }
  return 1;
}

/** Listens where opt_check() found the address to be, and says on standard
 *  output which port it came to. */
static inline GHSRV_Result opt_listen(const OptListen * o,
    GHSRV_Server * server, const GHSRV_ListenerConfig * config,
    GNIO_Listener ** out_listener) {
  GCU_Socket_Address bound;
  char text[GCU_SOCKET_ADDRESS_STRING_MAX];
  const GHSRV_Result r =
      ghsrv_server_listen(server, &o->where, config, out_listener);
  if (r != GHSRV_OK) {
    return r;
  }
  if (gnio_listener_address(*out_listener, &bound) != GNIO_OK ||
      gcu_socket_address_format(&bound, text, sizeof text) != GCU_SOCKET_OK) {
    return GHSRV_ERR_INTERNAL;
  }
  printf("listening on %s\n", text);
  fflush(stdout);
  return GHSRV_OK;
}

// ---- Being told what to do ------------------------------------------------------

#ifdef _WIN32
static HANDLE opt_stop_event;
static BOOL WINAPI opt_on_console(DWORD kind) {
  (void)kind;
  SetEvent(opt_stop_event);
  return TRUE;
}
#endif

/** Before any thread starts, so that every one of them leaves the signals to
 *  opt_wait(). */
static inline void opt_watch(void) {
#ifndef _WIN32
  sigset_t set;
  sigemptyset(&set);
  sigaddset(&set, SIGINT);
  sigaddset(&set, SIGTERM);
  sigaddset(&set, SIGHUP);
  pthread_sigmask(SIG_BLOCK, &set, NULL);
#else
  opt_stop_event = CreateEventA(NULL, TRUE, FALSE, NULL);
  SetConsoleCtrlHandler(opt_on_console, TRUE);
#endif
}

/** Waits to be told something: 1 to reload (SIGHUP), 0 to stop (SIGINT,
 *  SIGTERM, or the console closing). */
static inline int opt_wait(void) {
#ifndef _WIN32
  sigset_t set;
  int got = 0;
  sigemptyset(&set);
  sigaddset(&set, SIGINT);
  sigaddset(&set, SIGTERM);
  sigaddset(&set, SIGHUP);
  (void)sigwait(&set, &got);
  return got == SIGHUP;
#else
  WaitForSingleObject(opt_stop_event, INFINITE);
  return 0;
#endif
}

#endif // GHSRV_EXAMPLES_OPTIONS_H
