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
 * The server that tools/bench measures: it does as little as a server can, so
 * that what is measured is the library.
 *
 *     bench_server [the options of examples/options.h] [--config FILE]
 *
 * It listens in the clear at `--address` and `--port`, and with `--cert` and
 * `--key` over TLS too, at a port the system picks. It prints `listening on
 * ADDRESS` for the first and then for the second. FILE holds limits and
 * timeouts by name (examples/fit_settings.h), `net.budget_bytes` among them.
 *
 *  - `GET /bytes/N`: N octets, each piece written when the one before it has
 *    been taken into the connection's output.
 *  - `POST /hold`: asks for the content once and never again, and holds the
 *    request until it is canceled: an upload that nobody consumes.
 *  - `POST /sink`: reads the content to its end, and answers the 13 octets
 *    below.
 *  - `GET /fiber`: the 13 octets below, from a fiber made for the request,
 *    which parks until each part of the response is taken. 500 where there is
 *    no fiber to be had.
 *  - anything else: the same 13 octets, from the handler.
 *
 * Told by SIGHUP it writes a line of JSON to standard output and goes on:
 * the budget's limit, peak, bytes in use and refusals, and every count of the
 * server by its name (::ghsrv_stats_visit) and how many fibers it made. On
 * SIGINT or SIGTERM it writes the line once more, stops without a drain, and
 * exits 0 when nothing was left behind.
 *
 * What it holds for a request comes from the server's budget, as what the
 * library holds does. So nothing here is outside it but the certificate, the
 * key, the server's own object and the fibers, whose stacks are the system's.
 */

#include "../../examples/options.h"

#include "../../examples/fit_settings.h"

#include <ghoti.io/cutil/atomic.h>
#include <ghoti.io/cutil/fiber.h>
#include <ghoti.io/http-server/fiber.h>

#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/** The stack of a request's fiber, as the example framework's (fit.h). */
#define STACK ((size_t)256 * 1024)
/** The most loops that make fibers. */
#define LOOPS_MAX 64
#define BLOCK 16384u

static const char small[] = "Hello, bench\n";
static uint8_t block[BLOCK]; // Filled before the first thread starts.

/** A `/bytes/N` under way. */
typedef struct Body {
  GHSRV_Request * request;
  uint64_t left;
} Body;

/** The server, which exists before anything can reach the handler. */
static GHSRV_Server * the_server;

static const GNIO_Allocator * budget(void) {
  return gnio_budget_allocator(
      gnio_server_budget(ghsrv_server_net(the_server)));
}

static void body_done(Body * b) {
  const GNIO_Allocator * a = budget();
  GHSRV_Request * request = b->request;
  a->free_fn(a->ctx, b);
  ghsrv_request_release(request);
}

// The next piece, once the last is in the connection's output.
static void body_next(
    GHSRV_Request * request, GHSRV_Result result, void * user) {
  Body * b = (Body *)user;
  if (result != GHSRV_OK || b->left == 0) {
    body_done(b);
    return;
  }
  const size_t n = b->left < BLOCK ? (size_t)b->left : BLOCK;
  b->left -= n;
  GHSRV_Completion done;
  memset(&done, 0, sizeof done);
  done.fn = body_next;
  done.user_data = b;
  if (ghsrv_request_write(request, block, n, b->left == 0, &done) !=
      GHSRV_OK) {
    body_done(b);
  }
}

static void answer(GHSRV_Request * request, const void * data, size_t len) {
  GHSRV_ResponseHead head;
  memset(&head, 0, sizeof head);
  head.status = 200;
  head.declares_length = 1;
  head.content_length = len;
  if (ghsrv_request_respond(request, &head, len == 0, NULL) == GHSRV_OK &&
      len > 0) {
    (void)ghsrv_request_write(request, data, len, 1, NULL);
  }
  ghsrv_request_release(request);
}

static void send_bytes(GHSRV_Request * request, uint64_t n) {
  const GNIO_Allocator * a = budget();
  Body * b = n == 0 ? NULL : (Body *)a->malloc_fn(a->ctx, sizeof *b);
  if (b == NULL) {
    if (n == 0) {
      answer(request, NULL, 0);
    } else {
      ghsrv_request_release(request); // Answered 500 for it.
    }
    return;
  }
  b->request = request;
  b->left = n;
  GHSRV_ResponseHead head;
  memset(&head, 0, sizeof head);
  head.status = 200;
  head.declares_length = 1;
  head.content_length = n;
  if (ghsrv_request_respond(request, &head, 0, NULL) != GHSRV_OK) {
    body_done(b);
    return;
  }
  body_next(request, GHSRV_OK, b);
}

// The one read of `/hold`. What it brought stays where the library keeps it,
// and the watch below lets go of the request.
static void hold_read(GHSRV_Request * request, GHSRV_Result result,
    const uint8_t * data, size_t len, int end, void * user) {
  (void)request;
  (void)result;
  (void)data;
  (void)len;
  (void)end;
  (void)user;
}

// The content of `/sink`: each piece given back by asking for the next.
static void sink_read(GHSRV_Request * request, GHSRV_Result result,
    const uint8_t * data, size_t len, int end, void * user) {
  (void)data;
  (void)len;
  (void)user;
  if (result != GHSRV_OK) {
    ghsrv_request_release(request);
  } else if (end) {
    answer(request, small, sizeof small - 1);
  } else if (ghsrv_request_read(request, sink_read, NULL, NULL) != GHSRV_OK) {
    ghsrv_request_release(request);
  }
}

static void hold_canceled(GHSRV_Request * request, void * user) {
  (void)user;
  ghsrv_request_release(request);
}

/** A request on a fiber of its own. */
typedef struct Call {
  GHSRV_Request * request;
  GCU_Fiber * fiber;
  struct Home * home;
  struct Call * next; ///< Of those that are over.
} Call;

/** A loop's fibers. Apart from the next loop's, so that they share no line. */
typedef struct Home {
  _Alignas(128) GNIO_FiberScheduler scheduler;
  GHSRV_FiberEnv env;
  Call * over;   ///< Finished, or about to; the next request frees them.
  uint64_t made; ///< Read by report(); atomic.
} Home;

static Home homes[LOOPS_MAX];
static GCU_Atomic_Size homes_taken;
static _Thread_local Home * home_here;

// The home of the loop whose thread this is; NULL when there is none.
static Home * home_of(GHSRV_Request * request) {
  if (home_here == NULL) {
    const size_t at = gcu_atomic_size_fetch_add(&homes_taken, 1);
    if (at >= LOOPS_MAX ||
        gnio_fiber_scheduler_loop(ghsrv_request_loop(request),
            &homes[at].scheduler) != GNIO_OK) {
      return NULL;
    }
    homes[at].env.scheduler = &homes[at].scheduler;
    home_here = &homes[at];
  }
  return home_here;
}

static void fiber_answer(void * user) {
  Call * c = (Call *)user;
  GHSRV_FiberWake why;
  GHSRV_ResponseHead head;
  memset(&head, 0, sizeof head);
  head.status = 200;
  head.declares_length = 1;
  head.content_length = sizeof small - 1;
  if (ghsrv_fiber_respond(&c->home->env, c->request, &head, 0,
          GHSRV_FIBER_NO_DEADLINE, &why) == GHSRV_OK) {
    (void)ghsrv_fiber_write(&c->home->env, c->request, small, sizeof small - 1,
        1, GHSRV_FIBER_NO_DEADLINE, &why);
  }
  ghsrv_request_release(c->request);
  c->next = c->home->over;
  c->home->over = c;
}

// A fiber cannot free itself, so those that are over are freed by the next
// request of their loop. The last few are left to the program's end.
static void fiber_serve(GHSRV_Request * request) {
  Home * h = home_of(request);
  while (h != NULL && h->over != NULL &&
      gcu_fiber_is_finished(h->over->fiber)) {
    Call * c = h->over;
    h->over = c->next;
    (void)gcu_fiber_destroy(c->fiber);
    free(c);
  }
  Call * c = h == NULL ? NULL : (Call *)malloc(sizeof *c);
  if (c == NULL) {
    ghsrv_request_release(request); // Answered 500 for it.
    return;
  }
  c->request = request;
  c->home = h;
  if (gcu_fiber_create(&c->fiber, fiber_answer, c, STACK, NULL) !=
      GCU_FIBER_OK) {
    free(c);
    ghsrv_request_release(request);
    return;
  }
  (void)gcu_atomic_fetch_add_u64(&h->made, 1);
  (void)gcu_fiber_switch_to(c->fiber);
}

static uint64_t fibers_made(void) {
  uint64_t n = 0;
  for (size_t i = 0; i < LOOPS_MAX; i++) {
    n += gcu_atomic_load_relaxed_u64(&homes[i].made);
  }
  return n;
}

static void handler(GHSRV_Request * request, void * user) {
  (void)user;
  static const char bytes[] = "/bytes/";
  static const char hold[] = "/hold";
  static const char sink[] = "/sink";
  static const char fiber[] = "/fiber";
  const GHSRV_RequestHead * head = ghsrv_request_head(request);
  if (head->target_len == sizeof hold - 1 &&
      memcmp(head->target, hold, sizeof hold - 1) == 0) {
    if (ghsrv_request_watch_cancel(
            request, hold_canceled, NULL, NULL, NULL) != GHSRV_OK) {
      ghsrv_request_release(request);
      return;
    }
    (void)ghsrv_request_read(request, hold_read, NULL, NULL);
    return;
  }
  if (head->target_len == sizeof sink - 1 &&
      memcmp(head->target, sink, sizeof sink - 1) == 0) {
    sink_read(request, GHSRV_OK, NULL, 0, 0, NULL);
    return;
  }
  if (head->target_len == sizeof fiber - 1 &&
      memcmp(head->target, fiber, sizeof fiber - 1) == 0) {
    fiber_serve(request);
    return;
  }
  char number[24];
  const size_t at = sizeof bytes - 1;
  uint64_t n = 0;
  if (head->target_len > at && head->target_len - at < sizeof number &&
      memcmp(head->target, bytes, at) == 0) {
    memcpy(number, head->target + at, head->target_len - at);
    number[head->target_len - at] = '\0';
    if (opt_number(number, &n)) {
      send_bytes(request, n);
      return;
    }
  }
  answer(request, small, sizeof small - 1);
}

static void write_count(
    void * user, const char * name, uint64_t value, GHSRV_StatKind kind) {
  int * first = (int *)user;
  (void)kind;
  printf("%s\"%s\":%" PRIu64, *first ? "" : ",", name, value);
  *first = 0;
}

static void report(void) {
  const GNIO_Budget * b = gnio_server_budget(ghsrv_server_net(the_server));
  int first = 1;
  printf("{\"budget\":{\"limit\":%" PRIu64 ",\"peak\":%" PRIu64
         ",\"in_use\":%" PRIu64 ",\"refused\":%" PRIu64
         ",\"pressure_permille\":%" PRIu64 "},\"fibers\":%" PRIu64
         ",\"stats\":{",
      (uint64_t)gnio_budget_limit(b), (uint64_t)gnio_budget_peak(b),
      (uint64_t)gnio_budget_in_use(b), (uint64_t)gnio_budget_refused(b),
      gnio_budget_pressure(b), fibers_made());
  (void)ghsrv_stats_visit(the_server, write_count, &first);
  printf("}}\n");
  fflush(stdout);
}

// 0, having said why, when the file cannot be used.
static int read_settings(const char * path, FitSettings * out) {
  unsigned long line = 0;
  FILE * f = fopen(path, "rb");
  const char * problem = "it cannot be opened";
  if (f != NULL) {
    problem = fit_settings_read(f, out, &line);
    (void)fclose(f);
  }
  if (problem != NULL) {
    fprintf(stderr, "bench_server: %s:%lu: %s\n", path, line, problem);
  }
  return problem == NULL;
}

int main(int argc, char ** argv) {
  static OptListen listen;
  static OptListen clear;
  const char * settings_file = NULL;
  FitSettings settings;
  opt_default(&listen, "bench_server");
  for (int i = 1; i < argc;) {
    char * v = i + 1 < argc ? argv[i + 1] : NULL;
    int taken = opt_take(&listen, argv[i], v);
    if (taken == 0 && v != NULL && strcmp(argv[i], "--config") == 0) {
      settings_file = v;
      taken = 2;
    }
    if (taken <= 0) {
      fprintf(stderr, "usage: %s " OPT_USAGE "[--config FILE]\n", argv[0]);
      return 2;
    }
    i += taken;
  }
  fit_settings_default(&settings);
  if (settings_file != NULL && !read_settings(settings_file, &settings)) {
    return 2;
  }
  memset(block, 'x', sizeof block);
  opt_watch();

  // The listener in the clear is the same one without the certificates.
  clear = listen;
  clear.id_count = 0;
  clear.hsts = false;
  listen.port = 0;
  GHSRV_ListenerConfig config_clear;
  GHSRV_ListenerConfig config_tls;
  ghsrv_listener_config_default(&config_clear);
  ghsrv_listener_config_default(&config_tls);
  opt_listener(&clear, &config_clear);
  if (listen.id_count > 0) {
    if (!opt_load_tls(&listen)) {
      opt_free(&listen);
      return 2;
    }
    opt_listener(&listen, &config_tls);
  }
  if (!opt_check(&clear, &config_clear) ||
      (listen.id_count > 0 && !opt_check(&listen, &config_tls))) {
    opt_free(&listen);
    return 2;
  }

  GHSRV_ServerConfig config;
  ghsrv_server_config_default(&config);
  config.handler = handler;
  config.limits = settings.limits;
  config.timeouts = settings.timeouts;
  config.net_limits = settings.net;
  GNIO_Listener * listener = NULL;
  GHSRV_Result r = ghsrv_server_create(&config, &the_server);
  if (r == GHSRV_OK) {
    r = ghsrv_server_run_threads(the_server, (size_t)listen.threads);
  }
  if (r == GHSRV_OK) {
    r = opt_listen(&clear, the_server, &config_clear, &listener);
  }
  if (r == GHSRV_OK && listen.id_count > 0) {
    r = opt_listen(&listen, the_server, &config_tls, &listener);
  }
  int status = 0;
  if (r != GHSRV_OK) {
    fprintf(stderr, "bench_server: %s\n", ghsrv_result_string(r));
    status = 1;
  } else {
    while (opt_wait()) {
      report();
    }
    report();
  }
  if (the_server != NULL) {
    size_t held = 0;
    (void)ghsrv_server_stop(the_server, 0);
    (void)ghsrv_server_join(the_server);
    r = ghsrv_server_destroy(the_server, &held);
    if (r != GHSRV_OK) {
      fprintf(stderr, "bench_server: %s (%llu held)\n",
          ghsrv_result_string(r), (unsigned long long)held);
      return 1; // What is held is not freed.
    }
  }
  opt_free(&listen);
  return status;
}
