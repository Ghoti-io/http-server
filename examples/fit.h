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
 * A small web framework over the server, and the site it serves: the shape an
 * application framework has, so that what one needs of this library can be
 * seen used. fit_server.c is the program around it, and the unit tests use it
 * as it is.
 *
 * **Fibers.** The application runs the server's loops on threads of its own
 * (::fit_start) and schedules its own fibers on them: a run queue for each
 * loop, which a posted callback works through (::fit_park, ::fit_wake). A
 * request to a route that may wait has a fiber to itself, so its code reads
 * from top to bottom. No more than ::FitConfig.fibers_max are alive at once,
 * and no more than ::FitConfig.fibers_per_client for one client; past either a
 * request is answered 503 with no stack made for it. Every route has a time by
 * which its fiber is done.
 *
 * **What it serves.**
 *
 *  - `/alive`, `/ready`: for whoever watches the server; no tenant needed.
 *    `/ready` is 503 from the moment a stop is asked for.
 *  - `/_stats`: every count of the server's and the framework's own, one to a
 *    line. It is not among these routes: a second server has it, on a loopback
 *    address and a port of its own (::fit_stats_start), so that no proxy
 *    forgotten in the configuration can publish it.
 *  - `/t/...`: for a tenant, which the request's authority names
 *    (::FitConfig.tenants); a name no tenant has is 404.
 *    - `GET /t/page`: a page with the forms below on it.
 *    - `GET /t/whoami`: the tenant, the scheme, and the client, with who says
 *      so.
 *    - `POST /t/form`: `name=...` begins a session, which a `__Host-session`
 *      cookie names. A request from another origin is 403.
 *    - `GET /t/session`: the name the session was begun with.
 *    - `POST /t/upload`: a form of files, read as it arrives and never held;
 *      a line for each part, with its size and a hash of it.
 *    - `GET /t/export?rows=N`: that many rows, written as the client takes
 *      them.
 *    - `GET /t/slow?ms=N`: an answer that takes that long.
 *  - `/ws`, a WebSocket of the same origin: each message comes back as it is,
 *    but for the text `bye`, on which this end closes.
 *
 * **The log** is written from the server's report of each request (::fit_log),
 * one line to a request, and never from the request itself. Everything in a
 * line that is not a number or a fixed word is quoted, with quotes, control
 * characters and anything outside ASCII escaped (::fit_quoted). A thread of its
 * own writes it (log.h).
 */

#ifndef GHSRV_EXAMPLES_FIT_H
#define GHSRV_EXAMPLES_FIT_H

#include "fit_upload.h"
#include "log.h"

#include <ghoti.io/http-server/http-server.h>

#include <ghoti.io/cutil/atomic.h>
#include <ghoti.io/cutil/fiber.h>
#include <ghoti.io/cutil/loop.h>
#include <ghoti.io/cutil/mutex.h>
#include <ghoti.io/cutil/semaphore.h>
#include <ghoti.io/cutil/socket.h>
#include <ghoti.io/cutil/thread.h>

#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/** The stack of a request's fiber. */
#define FIT_STACK_BYTES ((size_t)256 * 1024)
/** The most loops ::fit_start runs. */
#define FIT_LOOPS_MAX 64
/** The most tenants. */
#define FIT_TENANTS_MAX 16
/** The sessions remembered; the oldest gives way to a new one. */
#define FIT_SESSIONS_MAX 256
/** The octets of randomness in a session's token. */
#define FIT_TOKEN_BYTES 16
/** The longest name a session has. */
#define FIT_NAME_MAX 64
/** The most content a form post may have. */
#define FIT_FORM_MAX 4096
/** The most rows of an export, and those of one when it is not said. */
#define FIT_ROWS_MAX ((uint64_t)100 * 1000 * 1000)
#define FIT_ROWS 1000
/** An export goes out in pieces of this many octets. */
#define FIT_PIECE_BYTES 16384
/** The longest a slow answer takes. */
#define FIT_SLOW_MS_MAX ((uint64_t)10 * 1000)
/** The time a request has in its fiber; one whose content or answer is a large
 *  file, whose client may be slow to take it; and a WebSocket that has nothing
 *  to say. */
#define FIT_SHORT_MS ((uint64_t)30 * 1000)
#define FIT_LONG_MS ((uint64_t)10 * 60 * 1000)
#define FIT_QUIET_MS ((uint64_t)5 * 60 * 1000)
/** Chains of the table of clients. */
#define FIT_CLIENT_CHAINS 256
/** The cookie that names a session. Its prefix has a browser take it only over
 *  TLS, for this host alone and the whole of it. */
#define FIT_COOKIE "__Host-session"

/** A site and the name it is reached by. */
typedef struct FitTenant {
  const char * host; ///< The authority's host, without its port.
  const char * id;
} FitTenant;

/** How the application behaves. */
typedef struct FitConfig {
  size_t fibers_max;            ///< The most fibers alive; not 0.
  size_t fibers_per_client;     ///< The most of them for one client; not 0.
  uint64_t request_deadline_ms; ///< A request's time in its fiber, where that
                                ///< is less than its route's; 0 for the route's.
  const FitTenant * tenants;    ///< Borrowed.
  size_t tenant_count;
  Log * log;                    ///< Where the log goes; NULL for none.
  bool log_path;                ///< Log each request's path, less its query.
  /** Fills @p out from the system's random generator; 0 when it cannot. */
  int (*random)(void * out, size_t len);
} FitConfig;

/** A session: who, at which tenant. */
typedef struct FitSession {
  uint8_t token[FIT_TOKEN_BYTES];
  const FitTenant * tenant; ///< NULL for a place not used.
  char name[FIT_NAME_MAX + 1];
} FitSession;

/** A client that has fibers: an IPv4 address, or an IPv6 one's first 64 bits,
 *  since a client has all of those that begin so. */
typedef struct FitClient {
  struct FitClient * next; ///< In its chain.
  uint8_t key[9];          ///< The family, and the address or its beginning.
  size_t fibers;
} FitClient;

struct FitApp;
struct FitCall;

/** One of the application's loops, and the fibers that run on it. */
typedef struct FitLoop {
  struct FitApp * app;
  GCU_Loop * loop;
  GNIO_Loop * handle; ///< The server's, for the loop.
  GCU_Thread thread;
  int result;         ///< 0 once it runs; -1 when it could not be made.
  GNIO_FiberScheduler scheduler;
  GHSRV_FiberEnv env;
  // The rest is the loop's thread's alone.
  size_t fibers;
  struct FitCall * running; ///< The fiber that is.
  struct FitCall * first; ///< The run queue.
  struct FitCall ** last;
  int posted;             ///< `turn` is on its way.
  GCU_Loop_Op turn;
  GCU_Loop_Op end;        ///< Posted once, by the stop.
  GCU_Loop_Op again;      ///< And tried again by this.
} FitLoop;

/** The application. */
typedef struct FitApp {
  FitConfig config;
  GHSRV_WsConfig websocket;
  GHSRV_Server * server;
  FitLoop loops[FIT_LOOPS_MAX];
  size_t loop_count;
  GCU_Semaphore started;
  GCU_Atomic_Size stopping;
  GCU_Atomic_Size fibers;      ///< Alive.
  GCU_Atomic_Size fibers_most; ///< The most there have been.
  GCU_Atomic_Size refused;     ///< Requests past a cap.
  GHSRV_Server * stats;        ///< Has `/_stats`; NULL when nobody asked.
  GCU_MUTEX_T lock;            ///< Holds what follows.
  FitClient * clients[FIT_CLIENT_CHAINS]; ///< Those with a fiber.
  FitSession sessions[FIT_SESSIONS_MAX];
  size_t session_next;
} FitApp;

/** One request being served. */
typedef struct FitCall {
  FitApp * app;
  FitLoop * home;                 ///< The loop whose thread it is on.
  GHSRV_Request * request;
  const GHSRV_RequestHead * head;
  const FitTenant * tenant;       ///< NULL outside `/t/`.
  const char * query;             ///< What follows the `?`; "" for none.
  size_t query_len;
  // With a fiber.
  void (*run)(struct FitCall * call);
  GCU_Fiber * fiber;
  struct FitCall * next;          ///< In the run queue.
  int queued;
  FitClient * client;             ///< Whose fiber it is.
  uint64_t deadline;              ///< For the whole of it.
  int responded;                  ///< A final head was given.
} FitCall;

// ---- Text ---------------------------------------------------------------------

/** Text that grows; `failed` once memory ran out, and it is then not whole. */
typedef struct FitText {
  char * data;
  size_t len;
  size_t size;
  int failed;
} FitText;

static inline void fit_put(FitText * t, const char * data, size_t len) {
  if (t->failed) {
    return;
  }
  if (t->size - t->len < len) {
    size_t size = t->size == 0 ? 1024 : t->size;
    while (size - t->len < len) {
      size *= 2;
    }
    char * more = (char *)realloc(t->data, size);
    if (more == NULL) {
      t->failed = 1;
      return;
    }
    t->data = more;
    t->size = size;
  }
  memcpy(t->data + t->len, data, len);
  t->len += len;
}

/** Formatted, for what fits 512 octets. */
#if defined(__GNUC__)
__attribute__((format(printf, 2, 3)))
#endif
static inline void fit_printf(FitText * t, const char * format, ...) {
  char text[512];
  va_list args;
  va_start(args, format);
  const int n = vsnprintf(text, sizeof text, format, args);
  va_end(args);
  if (n < 0 || (size_t)n >= sizeof text) {
    t->failed = 1;
    return;
  }
  fit_put(t, text, (size_t)n);
}

/**
 * ` name="value"`, the value made safe to be one word of one line whatever it
 * holds: a quote and a backslash are escaped with a backslash, and every octet
 * that is not printable ASCII is written `\xHH`. So a line break in it ends no
 * line, a terminal's control sequence does nothing, and what was logged can be
 * read back octet for octet.
 */
static inline void fit_quoted(FitText * t, const char * name,
    const char * value) {
  fit_printf(t, " %s=\"", name);
  for (const char * p = value; *p != '\0'; p++) {
    const unsigned char c = (unsigned char)*p;
    if (c == '"' || c == '\\') {
      const char escaped[2] = {'\\', (char)c};
      fit_put(t, escaped, 2);
    } else if (c < 0x20 || c > 0x7e) {
      fit_printf(t, "\\x%02X", c);
    } else {
      fit_put(t, p, 1);
    }
  }
  fit_put(t, "\"", 1);
}

/** The address, or `-` for none. */
static inline void fit_address(FitText * t, const char * name, bool known,
    const GCU_Socket_Address * address) {
  char text[GCU_SOCKET_ADDRESS_STRING_MAX];
  if (!known ||
      gcu_socket_address_format(address, text, sizeof text) != GCU_SOCKET_OK) {
    (void)snprintf(text, sizeof text, "-");
  }
  fit_printf(t, " %s=%s", name, text);
}

static inline int fit_same(
    const char * text, size_t len, const char * constant) {
  return strlen(constant) == len && memcmp(text, constant, len) == 0;
}

/** Without regard to the case of ASCII letters. */
static inline int fit_same_letters(
    const char * text, size_t len, const char * constant) {
  if (strlen(constant) != len) {
    return 0;
  }
  for (size_t i = 0; i < len; i++) {
    const char a = text[i], b = constant[i];
    const char la = a >= 'A' && a <= 'Z' ? (char)(a - 'A' + 'a') : a;
    const char lb = b >= 'A' && b <= 'Z' ? (char)(b - 'A' + 'a') : b;
    if (la != lb) {
      return 0;
    }
  }
  return 1;
}

/**
 * The one field of this name; NULL for none, and with @p out_count for how
 * many there are, since a request may carry two of what should be one.
 */
static inline const GHSRV_Field * fit_field(
    const GHSRV_RequestHead * head, const char * name, size_t * out_count) {
  const GHSRV_Field * found = NULL;
  size_t count = 0;
  for (size_t i = 0; i < head->field_count; i++) {
    const GHSRV_Field * f = &head->fields[i];
    if (fit_same_letters(f->name, f->name_len, name)) {
      found = found == NULL ? f : found;
      count++;
    }
  }
  if (out_count != NULL) {
    *out_count = count;
  }
  return found;
}

// ---- The log ------------------------------------------------------------------

// Hands the line to the log's thread: a hook runs on a loop, which waits for no
// file.
static inline void fit_log_line(const FitApp * app, FitText * line) {
  fit_put(line, "\n", 1);
  if (line->failed) {
    free(line->data);
    line->data = NULL;
  }
  log_put(app->config.log, line->data, line->len);
}

/** The server's `on_request`: one line. */
static inline void fit_log(
    void * user_data, const GHSRV_RequestReport * report) {
  const FitApp * app = (const FitApp *)user_data;
  FitText line = {NULL, 0, 0, 0};
  fit_printf(&line, "request id=%llu connection=%llu",
      (unsigned long long)report->request_id,
      (unsigned long long)report->connection_id);
  fit_quoted(&line, "listener", report->listener);
  fit_address(&line, "client", report->has_client, &report->client);
  fit_printf(&line, " source=%s protocol=%s tls=%d method=%s",
      report->client_source == GHSRV_CLIENT_DIRECT ? "direct" : "proxy",
      ghsrv_http_version_name(report->version), report->tls ? 1 : 0,
      ghsrv_method_kind_name(report->method));
  fit_quoted(&line, "route", report->label);
  fit_printf(&line,
      " status=%u outcome=%s cancel=%s timeout=%s refusal=%s in=%llu "
      "out=%llu ms=%llu first_byte_ms=%llu",
      (unsigned)report->status, ghsrv_request_outcome_name(report->outcome),
      ghsrv_cancel_cause_name(report->cancel),
      ghsrv_timeout_kind_name(report->timeout),
      ghsrv_refusal_cause_name(report->refusal),
      (unsigned long long)report->request_bytes,
      (unsigned long long)report->response_bytes,
      (unsigned long long)report->duration_ms,
      (unsigned long long)report->first_byte_ms);
  if (report->has_path) {
    fit_quoted(&line, "path", report->path);
    fit_printf(&line, " path_whole=%d", report->path_truncated ? 0 : 1);
  }
  fit_log_line(app, &line);
}

/** The server's `on_connection`: one line. */
static inline void fit_log_connection(
    void * user_data, const GHSRV_ConnectionReport * report) {
  const FitApp * app = (const FitApp *)user_data;
  FitText line = {NULL, 0, 0, 0};
  fit_printf(&line, "connection id=%llu",
      (unsigned long long)report->connection_id);
  fit_quoted(&line, "listener", report->listener);
  fit_address(&line, "peer", report->has_addresses, &report->peer);
  fit_printf(&line,
      " protocol=%s tls=%d requests=%llu cause=%s timeout=%s limit=%s "
      "refusal=%s in=%llu out=%llu ms=%llu",
      ghsrv_served_protocol_name(report->protocol), report->tls ? 1 : 0,
      (unsigned long long)report->requests,
      ghsrv_connection_cause_name(report->cause),
      ghsrv_timeout_kind_name(report->timeout),
      ghsrv_limit_kind_name(report->limit),
      ghsrv_refusal_cause_name(report->refusal),
      (unsigned long long)report->bytes_in,
      (unsigned long long)report->bytes_out,
      (unsigned long long)report->duration_ms);
  fit_log_line(app, &line);
}

/** The server's `on_event`: one line. */
static inline void fit_log_event(void * user_data, const GHSRV_Event * event) {
  const FitApp * app = (const FitApp *)user_data;
  FitText line = {NULL, 0, 0, 0};
  fit_printf(&line, "event kind=%s", ghsrv_event_kind_name(event->kind));
  switch (event->kind) {
  case GHSRV_EVENT_LISTENER_FAILED:
  case GHSRV_EVENT_ACCEPT_BACKOFF:
    fit_quoted(&line, "listener", event->listener);
    fit_printf(&line, " os_error=%d delay_ms=%llu", event->os_error,
        (unsigned long long)event->delay_ms);
    break;
  case GHSRV_EVENT_LISTENER_CLOSED:
    fit_quoted(&line, "listener", event->listener);
    break;
  case GHSRV_EVENT_STOP_BEGUN:
    fit_printf(
        &line, " drain_ms=%llu", (unsigned long long)event->drain_ms);
    break;
  case GHSRV_EVENT_DRAIN_DEADLINE:
    fit_printf(&line, " connections=%llu requests=%llu",
        (unsigned long long)event->connections,
        (unsigned long long)event->requests);
    break;
  case GHSRV_EVENT_RELOADED:
    fit_printf(&line, " of=%s applied=%d",
        ghsrv_reload_kind_name(event->reload), event->applied ? 1 : 0);
    fit_quoted(&line, "result", ghsrv_result_string(event->result));
    break;
  case GHSRV_EVENT_INTERNAL_ERROR:
    fit_printf(&line, " place=%s count=%llu",
        ghsrv_internal_error_place_name(event->place),
        (unsigned long long)event->count);
    break;
  }
  fit_log_line(app, &line);
}

// ---- The scheduler ------------------------------------------------------------
//
// A fiber that may go on is put in its loop's run queue, and one posted
// callback runs the whole queue: so a fiber is never woken from inside a
// callback of the library's, and what becomes runnable during a turn waits for
// the next one, behind whatever else the loop has to do. Only its beginning is
// run where it is made, inside the server's handler (fit_go).

static inline void fit_wake_call(FitCall * call) {
  FitLoop * l = call->home;
  if (!call->queued) {
    call->queued = 1;
    call->next = NULL;
    *l->last = call;
    l->last = &call->next;
  }
  if (!l->posted) {
    l->posted = gcu_loop_post(l->loop, &l->turn) == GCU_LOOP_OK;
  }
}

/** Whose request it is. Clients that a proxy does not tell apart are one, as
 *  are all of a proxy that is not listed. */
static inline void fit_client_key(
    const GHSRV_Request * request, uint8_t key[9]) {
  static const uint8_t mapped[12] = {
      0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
  GHSRV_ClientInfo client;
  memset(key, 0, 9);
  if (ghsrv_request_client(request, &client) != GHSRV_OK ||
      !client.has_address) {
    return;
  }
  const uint8_t * b = client.address.bytes;
  if (client.address.family == GCU_SOCKET_IPV4) {
    key[0] = 4;
    memcpy(key + 1, b, 4);
  } else if (memcmp(b, mapped, sizeof mapped) == 0) {
    key[0] = 4;
    memcpy(key + 1, b + 12, 4);
  } else {
    key[0] = 6;
    memcpy(key + 1, b, 8);
  }
}

static inline FitClient ** fit_chain(FitApp * app, const uint8_t key[9]) {
  size_t n = 0;
  for (size_t i = 0; i < 9; i++) {
    n = n * 31 + key[i];
  }
  return &app->clients[n % FIT_CLIENT_CHAINS];
}

/** Takes a place among the fibers, and among those of the request's client;
 *  NULL when either is full, or without memory. */
static inline FitClient * fit_enter(
    FitApp * app, const GHSRV_Request * request) {
  uint8_t key[9];
  fit_client_key(request, key);
  (void)GCU_MUTEX_LOCK(app->lock);
  FitClient ** chain = fit_chain(app, key);
  FitClient * c = *chain;
  while (c != NULL && memcmp(c->key, key, sizeof key) != 0) {
    c = c->next;
  }
  const size_t now = gcu_atomic_size_load(&app->fibers) + 1;
  if (now > app->config.fibers_max ||
      (c != NULL && c->fibers >= app->config.fibers_per_client)) {
    c = NULL;
  } else if (c == NULL) {
    c = (FitClient *)calloc(1, sizeof *c);
    if (c != NULL) {
      memcpy(c->key, key, sizeof key);
      c->next = *chain;
      *chain = c;
    }
  }
  if (c != NULL) {
    c->fibers++;
    // Changed under the lock alone, and read without it.
    gcu_atomic_size_store(&app->fibers, now);
    if (now > gcu_atomic_size_load(&app->fibers_most)) {
      gcu_atomic_size_store(&app->fibers_most, now);
    }
  } else {
    (void)gcu_atomic_size_fetch_add(&app->refused, 1);
  }
  (void)GCU_MUTEX_UNLOCK(app->lock);
  return c;
}

/** Gives the place back. */
static inline void fit_leave(FitApp * app, FitClient * client) {
  (void)GCU_MUTEX_LOCK(app->lock);
  if (--client->fibers == 0) {
    FitClient ** at = fit_chain(app, client->key);
    while (*at != client) {
      at = &(*at)->next;
    }
    *at = client->next;
    free(client);
  }
  (void)gcu_atomic_size_fetch_sub(&app->fibers, 1);
  (void)GCU_MUTEX_UNLOCK(app->lock);
}

static inline void fit_call_free(FitCall * call) {
  ghsrv_request_release(call->request);
  free(call);
}

// Runs a fiber until it waits or ends.
static inline void fit_resume(FitCall * call) {
  FitLoop * l = call->home;
  l->running = call;
  (void)gcu_fiber_switch_to(call->fiber);
  l->running = NULL;
  if (gcu_fiber_is_finished(call->fiber)) {
    (void)gcu_fiber_destroy(call->fiber);
    l->fibers--;
    fit_leave(l->app, call->client);
    fit_call_free(call);
  }
}

static inline void fit_turn(GCU_Loop_Op * op, void * user_data) {
  FitLoop * l = (FitLoop *)user_data;
  (void)op;
  FitCall * call = l->first;
  l->posted = 0;
  l->first = NULL;
  l->last = &l->first;
  while (call != NULL) {
    FitCall * next = call->next;
    call->queued = 0;
    fit_resume(call);
    call = next;
  }
}

static inline void fit_timer(GCU_Loop_Op * op, void * user_data) {
  (void)op;
  fit_wake_call((FitCall *)user_data);
}

/** The scheduler's `park`: @p park is the library's record of the wait, and
 *  holds the timer until this returns. */
static inline GNIO_Result fit_park(
    void * ctx, GNIO_FiberPark * park, uint64_t delay_ms) {
  FitLoop * l = (FitLoop *)ctx;
  FitCall * call = l->running;
  if (call == NULL) {
    return GNIO_ERR_INVALID; // Not on one of this scheduler's fibers.
  }
  const int timed = delay_ms != GNIO_FIBER_NO_DEADLINE;
  park->data = call;
  if (timed) {
    gcu_loop_op_init(&park->timer, fit_timer, call);
    if (gcu_loop_timer_start(l->loop, &park->timer, delay_ms) != GCU_LOOP_OK) {
      return GNIO_ERR_OOM;
    }
  }
  (void)gcu_fiber_yield();
  // Woken first: the timer's record must be the loop's no longer.
  while (timed && gcu_loop_op_is_pending(&park->timer)) {
    (void)gcu_loop_timer_cancel(l->loop, &park->timer);
    (void)gcu_fiber_yield();
  }
  return GNIO_OK;
}

/** The scheduler's `wake`. */
static inline void fit_wake(void * ctx, GNIO_FiberPark * park) {
  (void)ctx;
  fit_wake_call((FitCall *)park->data);
}

static inline void fit_fiber(void * user_data) {
  FitCall * call = (FitCall *)user_data;
  call->run(call);
}

// ---- Answers ------------------------------------------------------------------

/**
 * Gives a whole response, without waiting for it to be sent: the library has a
 * copy. @p extra is one more field, or NULL.
 */
static inline void fit_answer(FitCall * call, uint16_t status,
    const char * type, const char * text, size_t len,
    const GHSRV_Field * extra) {
  GHSRV_Field fields[4] = {
      {"content-type", 12, type, strlen(type)},
      {"cache-control", 13, "no-store", 8},
      {"x-content-type-options", 22, "nosniff", 7},
      {NULL, 0, NULL, 0},
  };
  GHSRV_ResponseHead head;
  memset(&head, 0, sizeof head);
  head.status = status;
  head.fields = fields;
  head.field_count = 3;
  if (extra != NULL) {
    fields[head.field_count++] = *extra;
  }
  head.declares_length = 1;
  head.content_length = len;
  const int bodiless =
      len == 0 || fit_same(call->head->method, call->head->method_len, "HEAD");
  call->responded = 1;
  if (ghsrv_request_respond(call->request, &head, bodiless, NULL) ==
          GHSRV_OK &&
      !bodiless) {
    (void)ghsrv_request_write(call->request, text, len, 1, NULL);
  }
}

/** One line of text. */
static inline void fit_say(
    FitCall * call, uint16_t status, const char * line) {
  fit_answer(call, status, "text/plain; charset=utf-8", line, strlen(line),
      NULL);
}

/**
 * What a call made on the fiber came to: 1 to go on. A request whose time ran
 * out is answered 504, or, with its response begun, cut off, so that the
 * client cannot take what it has for the whole.
 */
static inline int fit_went(
    FitCall * call, GHSRV_Result result, GHSRV_FiberWake why) {
  if (result != GHSRV_OK) {
    return 0;
  }
  if (why == GHSRV_FIBER_DEADLINE) {
    if (call->responded) {
      (void)ghsrv_request_abort(call->request, NULL);
    } else {
      fit_say(call, 504, "out of time\n");
    }
    return 0;
  }
  return 1;
}

/** When what may take @p most_ms is out of time, as the configuration has
 *  it. */
static inline uint64_t fit_deadline(const FitApp * app, uint64_t most_ms) {
  const uint64_t ms = app->config.request_deadline_ms;
  return ghsrv_fiber_deadline_in(ms > 0 && ms < most_ms ? ms : most_ms);
}

/** The next of the request's content; 0 when there will be no more to do. */
static inline int fit_read(
    FitCall * call, const uint8_t ** data, size_t * len, int * end) {
  GHSRV_FiberWake why = GHSRV_FIBER_READY;
  const GHSRV_Result r = ghsrv_fiber_read(
      &call->home->env, call->request, call->deadline, data, len, end, &why);
  return fit_went(call, r, why);
}

// ---- Who asks -----------------------------------------------------------------

/** The host of an authority: up to the port, brackets and all. */
static inline size_t fit_host_len(const char * authority, size_t len) {
  if (len == 0) {
    return 0; // No authority was given, and there is no text to look at.
  }
  if (authority[0] == '[') {
    const char * end = (const char *)memchr(authority, ']', len);
    return end == NULL ? len : (size_t)(end - authority) + 1;
  }
  const char * colon = (const char *)memchr(authority, ':', len);
  return colon == NULL ? len : (size_t)(colon - authority);
}

static inline const FitTenant * fit_tenant(
    const FitApp * app, const GHSRV_RequestHead * head) {
  const size_t len = fit_host_len(head->authority, head->authority_len);
  for (size_t i = 0; i < app->config.tenant_count; i++) {
    if (fit_same_letters(head->authority, len, app->config.tenants[i].host)) {
      return &app->config.tenants[i];
    }
  }
  return NULL;
}

/** Whether an authority names this machine by its loopback address or as
 *  `localhost`. Any other name that leads here is another's: a page of a site
 *  whose name was pointed at this machine asks by it. */
static inline int fit_is_loopback(const char * authority, size_t len) {
  const size_t host = fit_host_len(authority, len);
  char text[64];
  GCU_Socket_Address address;
  if (fit_same_letters(authority, host, "localhost") ||
      fit_same(authority, host, "[::1]")) {
    return 1;
  }
  if (host == 0 || host >= sizeof text) {
    return 0;
  }
  memcpy(text, authority, host);
  text[host] = '\0';
  return gcu_socket_address_parse(&address, text, 0) == GCU_SOCKET_OK &&
      address.family == GCU_SOCKET_IPV4 && address.bytes[0] == 127;
}

/**
 * Whether a request that changes something may: not when a browser says that
 * another site's page made it. The cookie comes with such a request all the
 * same, so the origin is what tells them apart. `Origin` has to be this
 * request's own scheme and authority; `null` is not, nor are two of them.
 * Without one, `Sec-Fetch-Site` decides if it is there, and a client that sends
 * neither is no browser, and carries no one else's cookie.
 */
static inline int fit_same_origin(const GHSRV_RequestHead * head) {
  size_t count = 0;
  const GHSRV_Field * origin = fit_field(head, "origin", &count);
  if (count > 1) {
    return 0;
  }
  if (origin != NULL) {
    return origin->value_len == head->scheme_len + 3 + head->authority_len &&
        memcmp(origin->value, head->scheme, head->scheme_len) == 0 &&
        memcmp(origin->value + head->scheme_len, "://", 3) == 0 &&
        memcmp(origin->value + head->scheme_len + 3, head->authority,
            head->authority_len) == 0;
  }
  const GHSRV_Field * site = fit_field(head, "sec-fetch-site", &count);
  return count == 0 ||
      (count == 1 && (fit_same(site->value, site->value_len, "same-origin") ||
          fit_same(site->value, site->value_len, "none")));
}

// ---- Sessions -----------------------------------------------------------------

static inline int fit_hex(char c) {
  return c >= '0' && c <= '9' ? c - '0'
      : c >= 'a' && c <= 'f' ? c - 'a' + 10
      : c >= 'A' && c <= 'F' ? c - 'A' + 10
                             : -1;
}

/**
 * The token of the request's session cookie: 1 when it carries exactly one, of
 * the right form. Two of the name are none, since which of them is this
 * server's cannot be told.
 */
static inline int fit_cookie(
    const GHSRV_RequestHead * head, uint8_t token[FIT_TOKEN_BYTES]) {
  const size_t name_len = strlen(FIT_COOKIE);
  const char * found = NULL;
  size_t found_len = 0;
  size_t count = 0;
  for (size_t i = 0; i < head->field_count; i++) {
    const GHSRV_Field * f = &head->fields[i];
    if (!fit_same_letters(f->name, f->name_len, "cookie")) {
      continue;
    }
    const char * p = f->value;
    const char * end = p + f->value_len;
    while (p < end) {
      const char * stop = (const char *)memchr(p, ';', (size_t)(end - p));
      if (stop == NULL) {
        stop = end;
      }
      while (p < stop && (*p == ' ' || *p == '\t')) {
        p++;
      }
      if ((size_t)(stop - p) > name_len && p[name_len] == '=' &&
          memcmp(p, FIT_COOKIE, name_len) == 0) {
        found = p + name_len + 1;
        found_len = (size_t)(stop - found);
        count++;
      }
      p = stop + 1;
    }
  }
  if (count != 1 || found_len != 2 * FIT_TOKEN_BYTES) {
    return 0;
  }
  for (size_t i = 0; i < FIT_TOKEN_BYTES; i++) {
    const int high = fit_hex(found[2 * i]);
    const int low = fit_hex(found[2 * i + 1]);
    if (high < 0 || low < 0) {
      return 0;
    }
    token[i] = (uint8_t)(high * 16 + low);
  }
  return 1;
}

/** Copies the name of the request's session; 0 when it has none here. */
static inline int fit_session_name(
    FitCall * call, char name[FIT_NAME_MAX + 1]) {
  uint8_t token[FIT_TOKEN_BYTES];
  int found = 0;
  if (!fit_cookie(call->head, token)) {
    return 0;
  }
  (void)GCU_MUTEX_LOCK(call->app->lock);
  for (size_t i = 0; i < FIT_SESSIONS_MAX; i++) {
    const FitSession * s = &call->app->sessions[i];
    // Every place and every octet is compared, so that the time says nothing
    // of how much of a guess was right.
    uint8_t differs = 0;
    for (size_t k = 0; k < FIT_TOKEN_BYTES; k++) {
      differs |= (uint8_t)(s->token[k] ^ token[k]);
    }
    if (differs == 0 && s->tenant == call->tenant) {
      memcpy(name, s->name, FIT_NAME_MAX + 1);
      found = 1;
    }
  }
  (void)GCU_MUTEX_UNLOCK(call->app->lock);
  return found;
}

/** Begins a session and writes its cookie's value; 0 with no randomness. */
static inline int fit_session_begin(FitCall * call, const char * name,
    char cookie[2 * FIT_TOKEN_BYTES + 1]) {
  FitApp * app = call->app;
  uint8_t token[FIT_TOKEN_BYTES];
  if (app->config.random == NULL || !app->config.random(token, sizeof token)) {
    return 0;
  }
  for (size_t i = 0; i < sizeof token; i++) {
    (void)snprintf(cookie + 2 * i, 3, "%02x", token[i]);
  }
  (void)GCU_MUTEX_LOCK(app->lock);
  FitSession * s = &app->sessions[app->session_next];
  app->session_next = (app->session_next + 1) % FIT_SESSIONS_MAX;
  memcpy(s->token, token, sizeof token);
  s->tenant = call->tenant;
  (void)snprintf(s->name, sizeof s->name, "%s", name);
  (void)GCU_MUTEX_UNLOCK(app->lock);
  return 1;
}

/**
 * The value of @p field in a form's content (application/x-www-form-urlencoded)
 * or a query, decoded; 0 when it is not there once, does not fit, is empty, or
 * is anything but printable.
 */
static inline int fit_form_value(const char * text, size_t len,
    const char * field, char * out, size_t size) {
  const size_t name_len = strlen(field);
  const char * end = text + len;
  size_t count = 0;
  size_t n = 0;
  int bad = 0;
  for (const char * p = text; p < end;) {
    const char * stop = (const char *)memchr(p, '&', (size_t)(end - p));
    if (stop == NULL) {
      stop = end;
    }
    if ((size_t)(stop - p) > name_len && p[name_len] == '=' &&
        memcmp(p, field, name_len) == 0) {
      count++;
      n = 0;
      for (p += name_len + 1; p < stop && !bad; p++) {
        int c = (unsigned char)*p;
        if (c == '+') {
          c = ' ';
        } else if (c == '%') {
          const int high = stop - p > 2 ? fit_hex(p[1]) : -1;
          const int low = stop - p > 2 ? fit_hex(p[2]) : -1;
          c = high < 0 || low < 0 ? -1 : high * 16 + low;
          p += 2;
        }
        bad = c < 0x20 || c == 0x7f || n + 1 >= size;
        if (!bad) {
          out[n++] = (char)c;
        }
      }
    }
    p = stop + 1;
  }
  out[n] = '\0';
  return count == 1 && !bad && n > 0;
}

/** A number in a query, or @p otherwise; 0 when there is one and it is not a
 *  number of at most @p most. */
static inline int fit_query_number(const FitCall * call, const char * name,
    uint64_t most, uint64_t otherwise, uint64_t * out) {
  const size_t name_len = strlen(name);
  const char * p = call->query;
  const char * end = p + call->query_len;
  *out = otherwise;
  while (p < end) {
    const char * stop = (const char *)memchr(p, '&', (size_t)(end - p));
    if (stop == NULL) {
      stop = end;
    }
    if ((size_t)(stop - p) > name_len && p[name_len] == '=' &&
        memcmp(p, name, name_len) == 0) {
      uint64_t value = 0;
      p += name_len + 1;
      if (p == stop) {
        return 0;
      }
      for (; p < stop; p++) {
        if (*p < '0' || *p > '9' ||
            value > (most - (uint64_t)(*p - '0')) / 10) {
          return 0;
        }
        value = value * 10 + (uint64_t)(*p - '0');
      }
      *out = value;
      return 1;
    }
    p = stop + 1;
  }
  return 1;
}

// ---- The routes ---------------------------------------------------------------

static inline void fit_alive(FitCall * call) {
  fit_say(call, 200, "alive\n");
}

static inline void fit_ready(FitCall * call) {
  if (gcu_atomic_size_load(&call->app->stopping) != 0) {
    fit_say(call, 503, "stopping\n");
  } else {
    fit_say(call, 200, "ready\n");
  }
}

static inline void fit_stat(void * user_data, const char * name,
    uint64_t value, GHSRV_StatKind kind) {
  (void)kind;
  fit_printf((FitText *)user_data, "%s %llu\n", name,
      (unsigned long long)value);
}

static inline void fit_stats(FitCall * call) {
  FitApp * app = call->app;
  FitText text = {NULL, 0, 0, 0};
  const GHSRV_Result r = ghsrv_stats_visit(app->server, fit_stat, &text);
  fit_stat(&text, "fit.fibers", gcu_atomic_size_load(&app->fibers),
      GHSRV_STAT_GAUGE);
  fit_stat(&text, "fit.fibers_most", gcu_atomic_size_load(&app->fibers_most),
      GHSRV_STAT_GAUGE);
  fit_stat(&text, "fit.refused", gcu_atomic_size_load(&app->refused),
      GHSRV_STAT_COUNTER);
  fit_stat(&text, "fit.log_dropped",
      app->config.log == NULL ? 0 : log_dropped(app->config.log),
      GHSRV_STAT_COUNTER);
  if (r == GHSRV_OK && !text.failed) {
    fit_answer(call, 200, "text/plain; charset=utf-8", text.data, text.len,
        NULL);
  } else {
    fit_say(call, 503, "no memory\n");
  }
  free(text.data);
}

static inline void fit_page(FitCall * call) {
  static const char page[] =
      "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">"
      "<title>Fit</title></head><body>\n"
      "<form id=\"form\" method=\"post\" action=\"/t/form\">"
      "<input name=\"name\"><button>Begin</button></form>\n"
      "<form id=\"upload\" method=\"post\" action=\"/t/upload\""
      " enctype=\"multipart/form-data\">"
      "<input name=\"note\"><input name=\"file\" type=\"file\">"
      "<button>Send</button></form>\n</body></html>\n";
  fit_answer(
      call, 200, "text/html; charset=utf-8", page, sizeof page - 1, NULL);
}

static inline void fit_whoami(FitCall * call) {
  FitText text = {NULL, 0, 0, 0};
  GHSRV_ClientInfo client;
  fit_printf(&text, "tenant=%s scheme=%s", call->tenant->id,
      ghsrv_request_scheme(call->request));
  if (ghsrv_request_client(call->request, &client) == GHSRV_OK) {
    GCU_Socket_Address address = client.address;
    address.port = 0; // The port is no part of who it is.
    fit_address(&text, "client", client.has_address, &address);
    fit_printf(&text, " source=%s\n",
        client.source == GHSRV_CLIENT_DIRECT ? "direct"
            : client.source == GHSRV_CLIENT_FORWARDED
            ? "forwarded"
            : "x-forwarded-for");
  }
  if (text.failed) {
    fit_say(call, 503, "no memory\n");
  } else {
    fit_answer(call, 200, "text/plain; charset=utf-8", text.data, text.len,
        NULL);
  }
  free(text.data);
}

static inline void fit_form(FitCall * call) {
  char content[FIT_FORM_MAX];
  size_t len = 0;
  size_t count = 0;
  const GHSRV_Field * type = fit_field(call->head, "content-type", &count);
  static const char kind[] = "application/x-www-form-urlencoded";
  if (!fit_same_origin(call->head)) {
    fit_say(call, 403, "not from another site\n");
    return;
  }
  if (count != 1 || type->value_len < sizeof kind - 1 ||
      !fit_same_letters(type->value, sizeof kind - 1, kind) ||
      (type->value_len > sizeof kind - 1 &&
          type->value[sizeof kind - 1] != ';')) {
    fit_say(call, 415, "not a form\n");
    return;
  }
  for (int end = 0; !end;) {
    const uint8_t * data = NULL;
    size_t n = 0;
    if (!fit_read(call, &data, &n, &end)) {
      return;
    }
    if (n > sizeof content - len) {
      fit_say(call, 413, "too much\n");
      return;
    }
    if (n > 0) {
      memcpy(content + len, data, n);
      len += n;
    }
  }
  char name[FIT_NAME_MAX + 1];
  char token[2 * FIT_TOKEN_BYTES + 1];
  if (!fit_form_value(content, len, "name", name, sizeof name)) {
    fit_say(call, 400, "a name is wanted\n");
    return;
  }
  if (!fit_session_begin(call, name, token)) {
    fit_say(call, 503, "no session\n");
    return;
  }
  char cookie[sizeof FIT_COOKIE + sizeof token + 64];
  (void)snprintf(cookie, sizeof cookie,
      FIT_COOKIE "=%s; Path=/; Secure; HttpOnly; SameSite=Lax", token);
  const GHSRV_Field set = {"set-cookie", 10, cookie, strlen(cookie)};
  fit_answer(call, 200, "text/plain; charset=utf-8", "begun\n", 6, &set);
}

static inline void fit_session(FitCall * call) {
  char name[FIT_NAME_MAX + 1];
  char line[FIT_NAME_MAX + 16];
  if (!fit_session_name(call, name)) {
    fit_say(call, 200, "no session\n");
    return;
  }
  (void)snprintf(line, sizeof line, "name=%s\n", name);
  fit_say(call, 200, line);
}

static inline void fit_upload(FitCall * call) {
  FitUpload form;
  size_t count = 0;
  const GHSRV_Field * type = fit_field(call->head, "content-type", &count);
  if (!fit_same_origin(call->head)) {
    fit_say(call, 403, "not from another site\n");
    return;
  }
  if (count != 1 || !fit_upload_begin(&form, type->value, type->value_len)) {
    fit_say(call, 415, "not a form of files\n");
    return;
  }
  FitUploadResult r = FIT_UPLOAD_OK;
  for (int end = 0; !end && r == FIT_UPLOAD_OK;) {
    const uint8_t * data = NULL;
    size_t n = 0;
    if (!fit_read(call, &data, &n, &end)) {
      return;
    }
    r = fit_upload_feed(&form, data, n);
  }
  if (r == FIT_UPLOAD_OK) {
    r = fit_upload_end(&form);
  }
  if (r != FIT_UPLOAD_OK) {
    fit_say(call, r == FIT_UPLOAD_TOO_LARGE ? 413 : 400,
        r == FIT_UPLOAD_TOO_LARGE ? "too much\n" : "not a whole form\n");
    return;
  }
  FitText text = {NULL, 0, 0, 0};
  for (size_t i = 0; i < form.part_count; i++) {
    const FitPart * part = &form.parts[i];
    fit_printf(&text, "part=%llu", (unsigned long long)(i + 1));
    fit_quoted(&text, "name", part->name);
    if (part->has_filename) {
      fit_quoted(&text, "filename", part->filename);
    }
    fit_printf(&text, " bytes=%llu fnv1a=%016llx\n",
        (unsigned long long)part->bytes, (unsigned long long)part->hash);
  }
  if (text.failed) {
    fit_say(call, 503, "no memory\n");
  } else {
    fit_answer(call, 200, "text/plain; charset=utf-8", text.data, text.len,
        NULL);
  }
  free(text.data);
}

static inline void fit_export(FitCall * call) {
  char piece[FIT_PIECE_BYTES];
  uint64_t rows = 0;
  GHSRV_FiberWake why = GHSRV_FIBER_READY;
  if (!fit_query_number(call, "rows", FIT_ROWS_MAX, FIT_ROWS, &rows)) {
    fit_say(call, 400, "how many rows?\n");
    return;
  }
  const GHSRV_Field fields[2] = {
      {"content-type", 12, "text/csv; charset=utf-8", 23},
      {"cache-control", 13, "no-store", 8},
  };
  GHSRV_ResponseHead head;
  memset(&head, 0, sizeof head);
  head.status = 200;
  head.fields = fields;
  head.field_count = 2;
  const int bodiless =
      fit_same(call->head->method, call->head->method_len, "HEAD");
  call->responded = 1;
  GHSRV_Result r = ghsrv_fiber_respond(&call->home->env, call->request, &head,
      bodiless, call->deadline, &why);
  int going = fit_went(call, r, why) && !bodiless;
  size_t len = 0;
  // Each piece waits until the library has taken it, so a client that reads
  // nothing holds one piece here, not an export.
  for (uint64_t i = 0; going; i++) {
    const int end = i >= rows;
    if (!end) {
      len += (size_t)snprintf(piece + len, sizeof piece - len,
          "%llu,row %llu\n", (unsigned long long)i, (unsigned long long)i);
    }
    if (end || sizeof piece - len < 64) {
      r = ghsrv_fiber_write(&call->home->env, call->request, piece, len, end,
          call->deadline, &why);
      going = fit_went(call, r, why) && !end;
      len = 0;
    }
  }
}

static inline void fit_slow(FitCall * call) {
  uint64_t ms = 0;
  GHSRV_FiberWake why = GHSRV_FIBER_READY;
  if (!fit_query_number(call, "ms", FIT_SLOW_MS_MAX, 0, &ms)) {
    fit_say(call, 400, "how long?\n");
    return;
  }
  const uint64_t until = ghsrv_fiber_deadline_in(ms);
  const int whole = until <= call->deadline;
  const GHSRV_Result r = ghsrv_fiber_sleep(&call->home->env, call->request,
      whole ? until : call->deadline, &why);
  // That its own time came is what it waited for.
  if (r == GHSRV_OK && whole) {
    fit_say(call, 200, "slept\n");
  } else {
    (void)fit_went(call, r, why);
  }
}

/**
 * A WebSocket, for as long as it lasts: what has it end is a message, a close
 * from the other side, a client that says nothing for ::FIT_QUIET_MS, the
 * library's clocks, or the server's stop. A read that is no message is the end,
 * and nothing is sent after it.
 */
static inline void fit_socket(FitCall * call) {
  const GHSRV_FiberEnv * env = &call->home->env;
  GHSRV_FiberWake why = GHSRV_FIBER_READY;
  if (!fit_went(call,
          ghsrv_fiber_ws_accept(
              env, call->request, NULL, call->deadline, NULL, &why),
          why)) {
    return;
  }
  for (;;) {
    GHSRV_WsEvent event;
    const uint64_t quiet = fit_deadline(call->app, FIT_QUIET_MS);
    if (ghsrv_fiber_ws_read(env, call->request, quiet, &event, &why) !=
        GHSRV_OK) {
      return;
    }
    if (why == GHSRV_FIBER_DEADLINE) {
      (void)ghsrv_ws_close(call->request, 1000, "quiet", 5, NULL);
      return;
    }
    if (event.type != GHSRV_WS_EV_MESSAGE) {
      return;
    }
    if (!event.binary && fit_same((const char *)event.data, event.len, "bye")) {
      // What the other side sends before it knows is read and, since the
      // library sends nothing after a close, not answered.
      (void)ghsrv_ws_close(call->request, 1000, "bye", 3, NULL);
    } else {
      // The data is the read's, and is good until the next one.
      (void)ghsrv_fiber_ws_send(env, call->request, event.binary, event.data,
          event.len, !event.more, fit_deadline(call->app, FIT_SHORT_MS), &why);
      if (why == GHSRV_FIBER_DEADLINE) {
        (void)ghsrv_request_abort(call->request, NULL); // It reads nothing.
        return;
      }
    }
  }
}

/** A route: the path is whole, and is what the log calls it. */
typedef struct FitRoute {
  const char * method; ///< `GET` serves HEAD too.
  const char * path;
  void (*run)(FitCall * call);
  uint64_t most_ms;    ///< It may wait, in a fiber, for so long; 0 if not.
} FitRoute;

static inline const FitRoute * fit_routes(size_t * out_count) {
  static const FitRoute routes[] = {
      {"GET", "/alive", fit_alive, 0},
      {"GET", "/ready", fit_ready, 0},
      {"GET", "/t/page", fit_page, FIT_SHORT_MS},
      {"GET", "/t/whoami", fit_whoami, FIT_SHORT_MS},
      {"POST", "/t/form", fit_form, FIT_SHORT_MS},
      {"GET", "/t/session", fit_session, FIT_SHORT_MS},
      {"POST", "/t/upload", fit_upload, FIT_LONG_MS},
      {"GET", "/t/export", fit_export, FIT_LONG_MS},
      {"GET", "/t/slow", fit_slow, FIT_SHORT_MS},
  };
  *out_count = sizeof routes / sizeof routes[0];
  return routes;
}

// ---- A request ----------------------------------------------------------------

static inline FitLoop * fit_loop_of(FitApp * app, const GCU_Loop * loop) {
  for (size_t i = 0; i < app->loop_count; i++) {
    if (app->loops[i].loop == loop) {
      return &app->loops[i];
    }
  }
  return NULL;
}

/** Gives @p call, which is copied, a fiber to run on for @p most_ms; 0 when
 *  there is none to be had. The fiber has the request from then on. */
static inline int fit_go(const FitCall * call, uint64_t most_ms) {
  FitApp * app = call->app;
  FitClient * client = fit_enter(app, call->request);
  if (client == NULL) {
    return 0;
  }
  FitCall * own = (FitCall *)malloc(sizeof *own);
  if (own != NULL) {
    *own = *call;
    own->client = client;
    own->deadline = fit_deadline(app, most_ms);
    if (gcu_fiber_create(&own->fiber, fit_fiber, own, FIT_STACK_BYTES, NULL) ==
        GCU_FIBER_OK) {
      own->home->fibers++;
      // As far as its first wait, here: a client that waits to be told to go
      // on (`Expect: 100-continue`) is told as the handler returns, unless the
      // content has been refused by then.
      fit_resume(own);
      return 1;
    }
    free(own);
  }
  fit_leave(app, client);
  return 0;
}

/** What a request asks for, put together. */
static inline void fit_call_init(
    FitCall * call, FitApp * app, GHSRV_Request * request) {
  memset(call, 0, sizeof *call);
  call->app = app;
  call->request = request;
  call->head = ghsrv_request_head(request);
  call->home = fit_loop_of(app, ghsrv_request_loop(request));
  call->query = "";
}

static inline void fit_busy(FitCall * call) {
  const GHSRV_Field later = {"retry-after", 11, "1", 1};
  fit_answer(call, 503, "text/plain; charset=utf-8", "busy\n", 5, &later);
}

/** The server's handler. */
static inline void fit_handler(GHSRV_Request * request, void * user_data) {
  FitCall call;
  fit_call_init(&call, (FitApp *)user_data, request);
  const GHSRV_RequestHead * head = call.head;
  size_t path_len = head->target_len;
  const char * mark = (const char *)memchr(head->target, '?', path_len);
  if (mark != NULL) {
    path_len = (size_t)(mark - head->target);
    call.query = mark + 1;
    call.query_len = head->target_len - path_len - 1;
  }
  size_t count = 0;
  const FitRoute * routes = fit_routes(&count);
  const FitRoute * route = NULL;
  const FitRoute * other = NULL; // The path, by another method.
  for (size_t i = 0; i < count && route == NULL; i++) {
    if (fit_same(head->target, path_len, routes[i].path)) {
      other = &routes[i];
      if (fit_same(head->method, head->method_len, routes[i].method) ||
          (fit_same(head->method, head->method_len, "HEAD") &&
              strcmp(routes[i].method, "GET") == 0)) {
        route = &routes[i];
      }
    }
  }
  if (other != NULL) {
    (void)ghsrv_request_set_label(request, other->path);
  }
  // The tenant first, so that a name nobody has learns nothing of the routes.
  if (path_len >= 3 && memcmp(head->target, "/t/", 3) == 0) {
    call.tenant = fit_tenant(call.app, head);
    if (call.tenant == NULL) {
      fit_say(&call, 404, "no such site\n");
      ghsrv_request_release(request);
      return;
    }
  }
  if (other == NULL) {
    fit_say(&call, 404, "no such page\n");
  } else if (route == NULL) {
    const GHSRV_Field allow = {"allow", 5,
        strcmp(other->method, "GET") == 0 ? "GET, HEAD" : other->method,
        strcmp(other->method, "GET") == 0 ? 9 : strlen(other->method)};
    fit_answer(&call, 405, "text/plain; charset=utf-8", "not that\n", 9,
        &allow);
  } else if (route->most_ms == 0) {
    route->run(&call);
  } else {
    call.run = route->run;
    if (fit_go(&call, route->most_ms)) {
      return;
    }
    fit_busy(&call);
  }
  ghsrv_request_release(request);
}

/** The server's WebSocket handler: a request that asks for one comes here in
 *  place of fit_handler(). */
static inline void fit_upgrade(GHSRV_Request * request, void * user_data) {
  FitCall call;
  fit_call_init(&call, (FitApp *)user_data, request);
  const GHSRV_RequestHead * head = call.head;
  const char * mark =
      (const char *)memchr(head->target, '?', head->target_len);
  if (fit_same(head->target,
          mark == NULL ? head->target_len : (size_t)(mark - head->target),
          "/ws")) {
    (void)ghsrv_request_set_label(request, "/ws");
    call.run = fit_socket;
    if (fit_go(&call, FIT_SHORT_MS)) {
      return;
    }
    fit_busy(&call);
  } else {
    fit_say(&call, 404, "no such page\n");
  }
  ghsrv_request_release(request);
}

// ---- The application's life ---------------------------------------------------

/** Sets @p app up and @p server to be served by it; 0 when it cannot be. Both
 *  must outlive the server. */
static inline int fit_init(
    FitApp * app, const FitConfig * config, GHSRV_ServerConfig * server) {
  memset(app, 0, sizeof *app);
  app->config = *config;
  gcu_atomic_size_init(&app->stopping, 0);
  gcu_atomic_size_init(&app->fibers, 0);
  gcu_atomic_size_init(&app->fibers_most, 0);
  gcu_atomic_size_init(&app->refused, 0);
  if (!GHSRV_FIBER_SUPPORTED || GCU_MUTEX_CREATE(app->lock) != 0) {
    return 0;
  }
  if (gcu_semaphore_create(&app->started, 0) != 0) {
    (void)GCU_MUTEX_DESTROY(app->lock);
    return 0;
  }
  server->handler = fit_handler;
  server->handler_user = app;
  app->websocket.upgrade = fit_upgrade;
  app->websocket.user = app;
  server->websocket = &app->websocket;
  if (config->log != NULL) {
    server->observe.on_request = fit_log;
    server->observe.on_connection = fit_log_connection;
    server->observe.on_event = fit_log_event;
    server->observe.user_data = app;
    server->observe.include_path = config->log_path;
  }
  return 1;
}

/** Frees what fit_init() made. After the server's destroy. */
static inline void fit_free(FitApp * app) {
  (void)gcu_semaphore_destroy(&app->started);
  (void)GCU_MUTEX_DESTROY(app->lock);
}

/** The handler of the server that has `/_stats`, and that alone. A request
 *  comes from this machine, since that is where it listens; the authority has
 *  to say so too. */
static inline void fit_stats_handler(
    GHSRV_Request * request, void * user_data) {
  FitCall call;
  fit_call_init(&call, (FitApp *)user_data, request);
  const GHSRV_RequestHead * head = call.head;
  if (!fit_is_loopback(head->authority, head->authority_len)) {
    fit_say(&call, 403, "not by that name\n");
  } else if (!fit_same(head->target, head->target_len, "/_stats")) {
    fit_say(&call, 404, "no such page\n");
  } else if (!fit_same(head->method, head->method_len, "GET") &&
      !fit_same(head->method, head->method_len, "HEAD")) {
    const GHSRV_Field allow = {"allow", 5, "GET, HEAD", 9};
    fit_answer(&call, 405, "text/plain; charset=utf-8", "not that\n", 9,
        &allow);
  } else {
    fit_stats(&call);
  }
  ghsrv_request_release(request);
}

/**
 * Serves `/_stats` on 127.0.0.1, at @p port or one the system picks for 0, by
 * a server that has nothing else and shares nothing with the application's:
 * no proxy is believed there, and what the public asks for cannot reach it.
 * @p out_address receives where. Not ::GHSRV_OK leaves nothing behind.
 */
static inline GHSRV_Result fit_stats_start(
    FitApp * app, uint16_t port, GCU_Socket_Address * out_address) {
  GHSRV_ServerConfig config;
  GHSRV_ListenerConfig listener;
  GNIO_Listener * made = NULL;
  GCU_Socket_Address at;
  GHSRV_Server * server = NULL;
  ghsrv_server_config_default(&config);
  ghsrv_listener_config_default(&listener);
  config.handler = fit_stats_handler;
  config.handler_user = app;
  config.net_limits.max_connections = 16;
  if (gcu_socket_address_parse(&at, "127.0.0.1", port) != GCU_SOCKET_OK) {
    return GHSRV_ERR_INTERNAL;
  }
  GHSRV_Result r = ghsrv_server_create(&config, &server);
  if (r == GHSRV_OK) {
    r = ghsrv_server_run_threads(server, 1);
  }
  if (r == GHSRV_OK) {
    r = ghsrv_server_listen(server, &at, &listener, &made);
  }
  if (r == GHSRV_OK && gnio_listener_address(made, out_address) != GNIO_OK) {
    r = GHSRV_ERR_INTERNAL;
  }
  if (r != GHSRV_OK && server != NULL) {
    (void)ghsrv_server_stop(server, 0);
    (void)ghsrv_server_join(server);
    (void)ghsrv_server_destroy(server, NULL);
    server = NULL;
  }
  app->stats = server;
  return r;
}

/** Ends what fit_stats_start() began, if it did; it reads the application's
 *  server and its loops. fit_stop() does it, once they have ended. */
static inline void fit_stats_stop(FitApp * app) {
  if (app->stats != NULL) {
    (void)ghsrv_server_stop(app->stats, 0);
    (void)ghsrv_server_join(app->stats);
    (void)ghsrv_server_destroy(app->stats, NULL);
    app->stats = NULL;
  }
}

// Ends the loop once nothing is left for it to run: its fibers are done, and
// the server has let go of it, which it refuses while a connection is on it.
static inline void fit_loop_end(GCU_Loop_Op * op, void * user_data) {
  FitLoop * l = (FitLoop *)user_data;
  (void)op;
  if (l->fibers == 0 && gnio_server_detach_loop(l->handle) == GNIO_OK) {
    l->handle = NULL;
    (void)gcu_loop_stop(l->loop);
    return;
  }
  (void)gcu_loop_timer_start(l->loop, &l->again, 5);
}

static inline GCU_THREAD_FUNC_RETURN_T GCU_THREAD_FUNC_CALLING_CONVENTION
fit_loop_main(GCU_THREAD_FUNC_ARG_T arg) {
  FitLoop * l = (FitLoop *)arg;
  int made = gcu_loop_create(&l->loop, NULL) == GCU_LOOP_OK;
  if (made &&
      ghsrv_server_attach_loop(l->app->server, l->loop, &l->handle) !=
          GHSRV_OK) {
    (void)gcu_loop_destroy(l->loop);
    l->loop = NULL;
    made = 0;
  }
  l->result = made ? 0 : -1;
  (void)gcu_semaphore_signal(&l->app->started);
  if (made) {
    (void)gcu_loop_run(l->loop);
    (void)gcu_loop_destroy(l->loop);
  }
  return 0;
}

/** Has `/ready` say no, with everything still served: whoever sends requests
 *  here can stop doing so before the listeners close. */
static inline void fit_unready(FitApp * app) {
  gcu_atomic_size_store(&app->stopping, 1);
}

/** Stops the server, which has @p drain_ms to finish what it is doing, and
 *  waits for the loops to end; then the counts' server, if there is one.
 *  `/ready` says no from the start. */
static inline void fit_stop(FitApp * app, uint64_t drain_ms) {
  fit_unready(app);
  (void)ghsrv_server_stop(app->server, drain_ms);
  for (size_t i = 0; i < app->loop_count; i++) {
    if (app->loops[i].result == 0) {
      (void)gcu_loop_post(app->loops[i].loop, &app->loops[i].end);
    }
  }
  for (size_t i = 0; i < app->loop_count; i++) {
    (void)gcu_thread_join(app->loops[i].thread);
  }
  // The counts are served until here, and their server's thread reads what
  // is written next.
  fit_stats_stop(app);
  app->loop_count = 0;
}

/** Runs @p server's loops, @p count of them, each on a thread; 0, with none
 *  left running and the server stopped, when they cannot be. */
static inline int fit_start(
    FitApp * app, GHSRV_Server * server, size_t count) {
  int ok = count > 0 && count <= FIT_LOOPS_MAX;
  app->server = server;
  for (size_t i = 0; i < count && ok; i++) {
    FitLoop * l = &app->loops[i];
    memset(l, 0, sizeof *l);
    l->app = app;
    l->last = &l->first;
    l->scheduler.ctx = l;
    l->scheduler.park = fit_park;
    l->scheduler.wake = fit_wake;
    l->env.scheduler = &l->scheduler;
    gcu_loop_op_init(&l->turn, fit_turn, l);
    gcu_loop_op_init(&l->end, fit_loop_end, l);
    gcu_loop_op_init(&l->again, fit_loop_end, l);
    ok = gcu_thread_create(&l->thread, fit_loop_main, l) == 0;
    if (ok) {
      app->loop_count++;
      (void)gcu_semaphore_wait(&app->started);
      ok = l->result == 0;
    }
  }
  if (!ok) {
    fit_stop(app, 0);
  }
  return ok;
}

#endif // GHSRV_EXAMPLES_FIT_H
