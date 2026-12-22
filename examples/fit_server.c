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
 * A server for the small framework of fit.h, which says what it serves:
 *
 *     fit_server --port 8443 --cert chain.pem --key key.pem \
 *         --tenant example.test=first --tenant other.test=second
 *
 * It prints `listening on ADDRESS` once it takes connections, and stops in
 * order on SIGINT or SIGTERM, exiting 0 when nothing was left behind.
 *
 *  - `--address A`, `--port P`: where to listen; 127.0.0.1 and a port the
 *    system picks unless given.
 *  - `--threads N`: how many loops, each on a thread.
 *  - `--cert FILE --key FILE`, repeatable: TLS with this PEM chain and key;
 *    `--name NAME`, repeatable after them, the server names it answers to.
 *  - `--hsts`: send `Strict-Transport-Security`. `--nist`: offer the suites
 *    and groups of NIST SP 800-52 Rev. 2 alone.
 *  - `--trusted-proxy ADDRESS/BITS`, repeatable: a proxy that is believed
 *    about the client, through the fields `--forwarded` names; `--gateway`
 *    when it ends TLS for this server. `--proxy` requires the PROXY protocol
 *    header, from a listed proxy or, with none, from the loopback address.
 *  - `--authority-port N`, repeatable: the ports a request over TLS may name,
 *    instead of the one it connected to.
 *  - `--tenant HOST=ID`, repeatable: a site and the name it is reached by.
 *  - `--fibers-max N`: requests that may wait at once (1024); the next is
 *    answered 503. `--fibers-per-client N`: and how many of them one client may
 *    have (64). A proxy that is not a listed `--trusted-proxy` is one client,
 *    with everyone behind it.
 *  - `--request-deadline-ms N`: the time a request has in its fiber, where the
 *    route's own (fit.h) is longer.
 *  - `--stats-port P`: serve `/_stats` at http://127.0.0.1:P, and nowhere else;
 *    0 for a port the system picks. It says `stats on ADDRESS`. Without this
 *    the counts are not served.
 *  - `--log FILE`: append the log there instead of writing it to standard
 *    error. `--log-path`: log each request's path, less its query. A reader
 *    that falls behind loses lines, which are counted, and holds nothing up.
 *  - `--config FILE`: limits and timeouts by name (fit_settings.h). On SIGHUP
 *    it is read again, as the certificate files are, and new connections take
 *    what it then says; one that cannot be used changes nothing, and it is
 *    said why. Replace any of these files by renaming a new one over it: one
 *    that is written in place may be read half written.
 *  - `--unready-ms N`: on being told to stop, answer `/ready` with 503 and go
 *    on serving for this long first, so that a balancer has seen it.
 *  - `--drain-ms N`: the time what is under way then has to finish (5000).
 *
 * On Windows, Ctrl+C and Ctrl+Break stop it as SIGINT does. When the console
 * window is closed, the user logs off or the system shuts down, Windows ends
 * the process a few seconds later whatever it is doing, so `/ready` is not
 * waited for and the drain is cut to 3 seconds. That has not been run on
 * Windows yet.
 */

#ifdef _WIN32
#define _CRT_RAND_S // rand_s(), from the system's generator
#endif

#include "options.h"

#include "fit.h"
#include "fit_settings.h"

static int fit_random(void * out, size_t len) {
#ifdef _WIN32
  // TODO(windows): run under Wine, never on a Windows machine.
  for (size_t i = 0; i < len; i++) {
    unsigned int n = 0;
    if (rand_s(&n) != 0) {
      return 0;
    }
    ((uint8_t *)out)[i] = (uint8_t)n;
  }
  return 1;
#else
  FILE * f = fopen("/dev/urandom", "rb");
  if (f == NULL) {
    return 0;
  }
  // No buffer, so that nothing read of it stays behind in memory.
  (void)setvbuf(f, NULL, _IONBF, 0);
  const size_t n = fread(out, 1, len, f);
  (void)fclose(f);
  return n == len;
#endif
}

// 0, having said why, when the file cannot be used.
static int read_settings(Log * log, const char * path, FitSettings * out) {
  FILE * f = fopen(path, "rb");
  if (f == NULL) {
    log_say(log, "fit_server: cannot read %s\n", path);
    return 0;
  }
  unsigned long line = 0;
  const char * problem = fit_settings_read(f, out, &line);
  (void)fclose(f);
  if (problem != NULL) {
    log_say(log, "fit_server: %s:%lu: %s\n", path, line, problem);
  }
  return problem == NULL;
}

// The program's end: the last of both logs.
static int end(const FitConfig * fit, Log * say, int status) {
  const int written = fit->log == say || log_close(fit->log, LOG_CLOSE_MS);
  status = opt_end(say, status);
  if (!written) {
    _Exit(status);
  }
  return status;
}

static int usage(const char * program) {
  fprintf(stderr,
      "usage: %s " OPT_USAGE
      "[--tenant HOST=ID]... [--fibers-max N] [--fibers-per-client N] "
      "[--request-deadline-ms N] [--stats-port P] [--log FILE] [--log-path] "
      "[--config FILE] [--unready-ms N] [--drain-ms N]\n",
      program);
  return 2;
}

int main(int argc, char ** argv) {
  static OptListen listen;
  static FitApp app;
  static FitTenant tenants[FIT_TENANTS_MAX];
  FitConfig fit;
  const char * log_file = NULL;
  const char * settings_file = NULL;
  FitSettings settings;
  uint64_t fibers_max = 1024;
  uint64_t fibers_per_client = 64;
  uint64_t stats_port = 0;
  bool stats = false;
  uint64_t unready_ms = 0;
  uint64_t drain_ms = 5000;
  memset(&fit, 0, sizeof fit);
  fit.tenants = tenants;
  fit.random = fit_random;
  opt_default(&listen, "fit_server");
  for (int i = 1; i < argc;) {
    const char * a = argv[i];
    char * v = i + 1 < argc ? argv[i + 1] : NULL;
    const int taken = opt_take(&listen, a, v);
    int ok = v != NULL;
    if (taken != 0) {
      if (taken < 0) {
        return usage(argv[0]);
      }
      i += taken;
      continue;
    }
    if (strcmp(a, "--log-path") == 0) {
      fit.log_path = true;
      i++;
      continue;
    }
    if (strcmp(a, "--tenant") == 0) {
      char * equals = ok ? strchr(v, '=') : NULL;
      ok = equals != NULL && equals != v && equals[1] != '\0' &&
          fit.tenant_count < FIT_TENANTS_MAX;
      if (ok) {
        *equals = '\0';
        tenants[fit.tenant_count].host = v;
        tenants[fit.tenant_count].id = equals + 1;
        fit.tenant_count++;
      }
    } else if (strcmp(a, "--fibers-max") == 0) {
      ok = ok && opt_number(v, &fibers_max) && fibers_max > 0 &&
          fibers_max <= SIZE_MAX;
    } else if (strcmp(a, "--fibers-per-client") == 0) {
      ok = ok && opt_number(v, &fibers_per_client) && fibers_per_client > 0 &&
          fibers_per_client <= SIZE_MAX;
    } else if (strcmp(a, "--stats-port") == 0) {
      ok = ok && opt_number(v, &stats_port) && stats_port <= 65535;
      stats = ok;
    } else if (strcmp(a, "--request-deadline-ms") == 0) {
      ok = ok && opt_number(v, &fit.request_deadline_ms);
    } else if (strcmp(a, "--log") == 0) {
      log_file = v;
    } else if (strcmp(a, "--config") == 0) {
      settings_file = v;
    } else if (strcmp(a, "--unready-ms") == 0) {
      ok = ok && opt_number(v, &unready_ms) && unready_ms <= UINT32_MAX;
    } else if (strcmp(a, "--drain-ms") == 0) {
      ok = ok && opt_number(v, &drain_ms);
    } else {
      ok = 0;
    }
    if (!ok) {
      return usage(argv[0]);
    }
    i += 2;
  }
  fit.fibers_max = (size_t)fibers_max;
  fit.fibers_per_client = (size_t)fibers_per_client;
  fit_settings_default(&settings);
  if (settings_file != NULL && !read_settings(NULL, settings_file, &settings)) {
    return 2;
  }
  opt_watch();

  FILE * file = log_file != NULL ? fopen(log_file, "a") : stderr;
  if (file == NULL) {
    fprintf(stderr, "fit_server: cannot write %s\n", log_file);
    return 2;
  }
  // From here on what this program itself has to say is queued too: standard
  // error may be a pipe that nobody reads, and a stop would wait for it.
  Log * say = log_open(stderr);
  fit.log = log_file != NULL ? log_open(file) : say;
  if (say == NULL || fit.log == NULL) {
    fprintf(stderr, "fit_server: no memory\n");
    return 1;
  }
  listen.log = say;
  if (listen.id_count > 0 && !opt_load_tls(&listen)) {
    opt_free(&listen);
    return end(&fit, say, 2);
  }
  GHSRV_ServerConfig config;
  ghsrv_server_config_default(&config);
  config.limits = settings.limits;
  config.timeouts = settings.timeouts;
  config.net_limits = settings.net;
  GHSRV_ListenerConfig listener_config;
  ghsrv_listener_config_default(&listener_config);
  opt_listener(&listen, &listener_config);
  if (!opt_check(&listen, &listener_config)) {
    opt_free(&listen);
    return end(&fit, say, 2);
  }
  if (!fit_init(&app, &fit, &config)) {
    log_say(say, "fit_server: no fibers on this platform, or no memory\n");
    opt_free(&listen);
    return end(&fit, say, 1);
  }
  GHSRV_Server * server = NULL;
  GNIO_Listener * listener = NULL;
  GCU_Socket_Address stats_at;
  GHSRV_Result r = ghsrv_server_create(&config, &server);
  if (r == GHSRV_OK) {
    r = fit_start(&app, server, (size_t)listen.threads)
        ? GHSRV_OK
        : GHSRV_ERR_OOM;
  }
  if (r == GHSRV_OK && stats) {
    r = fit_stats_start(&app, (uint16_t)stats_port, &stats_at);
  }
  if (r == GHSRV_OK) {
    r = opt_listen(&listen, server, &listener_config, &listener);
  }
  if (r == GHSRV_OK && stats) {
    char text[GCU_SOCKET_ADDRESS_STRING_MAX];
    if (gcu_socket_address_format(&stats_at, text, sizeof text) ==
        GCU_SOCKET_OK) {
      printf("stats on %s\n", text);
      fflush(stdout);
    }
  }
  int status = 0;
  if (r != GHSRV_OK) {
    log_say(say, "fit_server: %s\n", ghsrv_result_string(r));
    status = 1;
    drain_ms = 0;
  } else {
    while (opt_wait()) {
      GHSRV_Result again = GHSRV_OK;
      if (settings_file != NULL) {
        again = !read_settings(say, settings_file, &settings)
            ? GHSRV_ERR_INVALID
            : ghsrv_server_reload_settings(server, &settings.limits,
                  &settings.timeouts, &settings.net, NULL);
        log_say(say, "fit_server: settings: %s\n",
            ghsrv_result_string(again));
      }
      if (listen.id_count > 0) {
        again = opt_reload_tls(&listen, server, listener);
        log_say(say, "fit_server: certificates: %s\n",
            ghsrv_result_string(again));
      }
    }
    fit_unready(&app);
    if (!opt_hurried()) {
      gcu_thread_sleep((unsigned long)unready_ms);
    }
  }
  if (server != NULL) {
    size_t held = 0;
    fit_stop(&app, opt_stop_ms(drain_ms));
    r = ghsrv_server_destroy(server, &held);
    if (r != GHSRV_OK) {
      log_say(say, "fit_server: %s (%llu held)\n", ghsrv_result_string(r),
          (unsigned long long)held);
      return end(&fit, say, 1); // What is held is not freed.
    }
  }
  fit_free(&app);
  opt_free(&listen);
  return end(&fit, say, status);
}
