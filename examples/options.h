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
#include <ghoti.io/certificate/x509.h>

#include "log.h"
#include "number.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
// TODO(windows): this branch (the console handler that sets the stop event and
// waits for the stop, and the wait in opt_wait) has been run under Wine with
// Ctrl+C. Ctrl+Break, a closed console, a logoff and a shutdown have not been
// tried, and nothing here has run on a Windows machine.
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
  Log * log;            ///< Where they go; NULL for standard error, at once.
  const char * address;
  uint64_t port;
  uint64_t threads;
  bool hsts;
  bool nist;            ///< The NIST SP 800-52 Rev. 2 suites and groups.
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
  "[--cert FILE --key FILE [--name NAME]...]... [--hsts] [--nist] "           \
  "[--proxy] "                                                                \
  "[--trusted-proxy ADDRESS/BITS]... [--forwarded forwarded|x-forwarded] "    \
  "[--gateway] [--authority-port N]... "

static inline void opt_default(OptListen * o, const char * program) {
  memset(o, 0, sizeof *o);
  o->program = program;
  o->address = "127.0.0.1";
  o->threads = 1;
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
      : strcmp(flag, "--nist") == 0        ? &o->nist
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

/** Why a file of certificates will not do; NULL when the chain has all of it.
 *  Blocks that are no certificate, such as a key, are passed over. */
static inline const char * opt_read_chain(
    OptIdentity * id, const char * pem, size_t len) {
  size_t pos = 0;
  id->chain_count = 0;
  for (;;) {
    char label[GCERT_PEM_LABEL_MAX + 1];
    size_t got = 0;
    GCERT_X509 parsed;
    unsigned char * der = (unsigned char *)malloc(len + 1);
    if (der == NULL) {
      return "no memory";
    }
    const GCERT_Result r = gcert_pem_next(
        pem, len, &pos, der, len, &got, label, sizeof label);
    const char * problem = NULL;
    int keep = 0;
    if (r == GCERT_ERR_FORMAT) {
      // No block is left. The beginning of one that was cut is no block.
      free(der);
      for (; pos + 5 <= len; pos++) {
        if (memcmp(pem + pos, "-----", 5) == 0) {
          return "it is cut short";
        }
      }
      return id->chain_count == 0 ? "it holds no certificate" : NULL;
    }
    if (r != GCERT_OK) {
      problem = "a block of it is damaged or cut short";
    } else if (strcmp(label, "CERTIFICATE") == 0) {
      if (id->chain_count == OPT_CHAIN_MAX) {
        problem = "it holds too many certificates";
      } else if (gcert_x509_parse(der, got, &parsed) != GCERT_OK) {
        problem = "a certificate in it cannot be read";
      } else {
        keep = 1;
      }
    }
    if (keep) {
      id->chain[id->chain_count] = der;
      id->lens[id->chain_count] = got;
      id->chain_count++;
    } else {
      free(der);
    }
    if (problem != NULL) {
      return problem;
    }
  }
}

/** Loads the identity's certificates, all of the file's or, having said why,
 *  none: a server that sent part of a chain would be refused by the clients
 *  that lack the rest. */
static inline int opt_load_chain(const OptListen * o, OptIdentity * id) {
  size_t len = 0;
  char * pem = opt_read_file(id->cert_file, &len);
  id->chain_count = 0;
  const char * problem = pem == NULL ? "it cannot be read, or is too large"
                                     : opt_read_chain(id, pem, len);
  free(pem);
  if (problem != NULL) {
    opt_free_chain(id);
    log_say(o->log, "%s: %s: %s\n", o->program, id->cert_file, problem);
    return 0;
  }
  return 1;
}

static inline int opt_load_identity(const OptListen * o, OptIdentity * id) {
  if (id->key_file == NULL) {
    log_say(o->log, "%s: %s: no --key goes with it\n", o->program,
        id->cert_file);
    return 0;
  }
  if (!opt_load_chain(o, id)) {
    return 0;
  }
  size_t len = 0;
  char * pem = opt_read_file(id->key_file, &len);
  const GCERT_Result r = pem == NULL
      ? GCERT_ERR_IO
      : gcert_key_from_pem(NULL, pem, len, NULL, 0, NULL, &id->key);
  free(pem);
  if (r != GCERT_OK) {
    log_say(o->log, "%s: %s: no key can be read from it: %s\n", o->program,
        id->key_file, gcert_result_string(r));
  }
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
    if (!opt_load_identity(o, id)) {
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
  if (o->nist) {
    gnio_tls_nist_preset(&o->config);
  }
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
 * Reads each identity's certificate file again and has @p listener use them.
 * When one of the files will not do, or the library refuses what they hold,
 * the reason is said and everything in force stays. The library copies a
 * chain, so the old ones can go; a key it borrows, so the keys stay.
 */
static inline GHSRV_Result opt_reload_tls(
    OptListen * o, GHSRV_Server * server, GNIO_Listener * listener) {
  OptIdentity other[OPT_IDENTITIES_MAX];
  size_t loaded = 0;
  GHSRV_Result r = GHSRV_OK;
  for (; loaded < o->id_count; loaded++) {
    other[loaded] = o->id[loaded];
    if (!opt_load_chain(o, &other[loaded])) {
      r = GHSRV_ERR_INVALID;
      break;
    }
  }
  for (int back = 0; back < 2 && loaded == o->id_count; back++) {
    for (size_t i = 0; i < o->id_count; i++) {
      const OptIdentity was = o->id[i];
      o->id[i] = other[i];
      other[i] = was;
      o->identities[i].chain_count = o->id[i].chain_count;
    }
    if (back == 0) {
      r = ghsrv_server_reload_tls(server, listener, &o->settings);
      if (r == GHSRV_OK) {
        break;
      }
    }
  }
  for (size_t i = 0; i < loaded; i++) {
    opt_free_chain(&other[i]); // The old ones, or those refused.
  }
  return r;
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
    log_say(o->log, "%s: not an address: %s\n", o->program, o->address);
    return 0;
  }
  const char * problem = ghsrv_listener_config_problem(config);
  if (problem != NULL) {
    log_say(o->log, "%s: %s\n", o->program, problem);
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
/** The most a server may take to stop when Windows is ending the process
 *  itself: it waits some 5 seconds, less what the rest of the end takes. */
#define OPT_CLOSING_MS 3000

static HANDLE opt_stop_event;
static HANDLE opt_done_event;
static volatile LONG opt_closing;

static BOOL WINAPI opt_on_console(DWORD kind) {
  const BOOL closing = kind == CTRL_CLOSE_EVENT ||
      kind == CTRL_LOGOFF_EVENT || kind == CTRL_SHUTDOWN_EVENT;
  if (closing) {
    (void)InterlockedExchange(&opt_closing, 1);
  }
  SetEvent(opt_stop_event);
  if (closing) {
    // The process is ended as soon as this returns, so not before the program
    // is done. Windows ends it after its own time in any case.
    (void)WaitForSingleObject(opt_done_event, INFINITE);
  }
  return TRUE;
}
#endif

/** A write to a pipe or socket nobody reads any more fails, and no signal
 *  ends the process for it. */
static inline void opt_ignore_pipe(void) {
#ifndef _WIN32
  struct sigaction ignore;
  memset(&ignore, 0, sizeof ignore);
  ignore.sa_handler = SIG_IGN;
  sigemptyset(&ignore.sa_mask);
  (void)sigaction(SIGPIPE, &ignore, NULL);
#endif
}

/** Before any thread starts, so that every one of them leaves the signals to
 *  opt_wait(). */
static inline void opt_watch(void) {
  opt_ignore_pipe();
#ifndef _WIN32
  sigset_t set;
  sigemptyset(&set);
  sigaddset(&set, SIGINT);
  sigaddset(&set, SIGTERM);
  sigaddset(&set, SIGHUP);
  pthread_sigmask(SIG_BLOCK, &set, NULL);
#else
  opt_stop_event = CreateEventA(NULL, TRUE, FALSE, NULL);
  opt_done_event = CreateEventA(NULL, TRUE, FALSE, NULL);
  SetConsoleCtrlHandler(opt_on_console, TRUE);
#endif
}

/** How long something of a stop may take that was to take @p ms: less when the
 *  console was closed, the user logs off or Windows shuts down, which leave
 *  the process a few seconds. */
static inline uint64_t opt_stop_ms(uint64_t ms) {
#ifdef _WIN32
  if (InterlockedCompareExchange(&opt_closing, 0, 0) != 0 &&
      ms > OPT_CLOSING_MS) {
    return OPT_CLOSING_MS;
  }
#endif
  return ms;
}

/** Whether Windows is ending the process, with no time for more than the
 *  stop. */
static inline int opt_hurried(void) {
#ifdef _WIN32
  return InterlockedCompareExchange(&opt_closing, 0, 0) != 0;
#else
  return 0;
#endif
}

/**
 * The program's end, with its exit @p status. The last lines of @p log, which
 * may be NULL, are written if anyone takes them within a moment; if not, its
 * thread still holds its file, which `exit` would wait for, so the process is
 * ended without it.
 */
static inline int opt_end(Log * log, int status) {
  const int written = log_close(log, LOG_CLOSE_MS);
#ifdef _WIN32
  if (opt_done_event != NULL) {
    SetEvent(opt_done_event);
  }
#endif
  if (!written) {
    (void)fflush(stdout);
    _Exit(status);
  }
  return status;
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
