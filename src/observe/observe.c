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
 * The reports a server gives (observe_internal.h).
 */

#include <ghoti.io/http-server/macros.h>

#include "observe_internal.h"

#include "../driver/tls_info.h"
#include "../request/request_internal.h"
#include "counts_internal.h"

#include <ghoti.io/cutil/allocator.h>
#include <ghoti.io/cutil/fiber.h>

#include <string.h>

/** A report filled when it fell due, for a request that was never made. */
typedef struct FilledReport {
  GHSRV_ReportNode node;
  GHSRV_RequestReport report;
} FilledReport;

// ---- The server's side -------------------------------------------------------

void ghsrv_observer_init(GHSRV_Observer * observer,
    const GHSRV_ObserveConfig * config, GHSRV_ServerCounts * counts) {
  memset(observer, 0, sizeof *observer);
  if (config != NULL) {
    observer->config = *config;
  }
  observer->counts = counts;
  gcu_atomic_size_init(&observer->posted, 0);
}

int ghsrv_observer_wants(const GHSRV_Observer * observer) {
  return observer != NULL &&
      (observer->config.on_request != NULL ||
          observer->config.on_connection != NULL ||
          observer->config.on_event != NULL);
}

static uint64_t next(uint64_t * last) {
  return gcu_atomic_fetch_add_u64(last, 1) + 1;
}

// ---- Filling a report ----------------------------------------------------------

static GHSRV_MethodKind method_kind(const GHSRV_RequestHead * head) {
  static const struct {
    const char * name;
    GHSRV_MethodKind kind;
  } known[] = {
      {"GET", GHSRV_METHOD_GET},
      {"HEAD", GHSRV_METHOD_HEAD},
      {"POST", GHSRV_METHOD_POST},
      {"PUT", GHSRV_METHOD_PUT},
      {"DELETE", GHSRV_METHOD_DELETE},
      {"CONNECT", GHSRV_METHOD_CONNECT},
      {"OPTIONS", GHSRV_METHOD_OPTIONS},
      {"TRACE", GHSRV_METHOD_TRACE},
      {"PATCH", GHSRV_METHOD_PATCH},
  };
  if (head == NULL || head->method_len == 0) {
    return GHSRV_METHOD_UNKNOWN;
  }
  for (size_t i = 0; i < sizeof known / sizeof *known; i++) {
    // Methods are case-sensitive (RFC 9110 section 9.1).
    if (strlen(known[i].name) == head->method_len &&
        memcmp(known[i].name, head->method, head->method_len) == 0) {
      return known[i].kind;
    }
  }
  return GHSRV_METHOD_OTHER;
}

static GHSRV_HttpVersion version_of(unsigned major, unsigned minor) {
  if (major == 2) {
    return GHSRV_VERSION_HTTP2;
  }
  if (major != 1) {
    return GHSRV_VERSION_UNKNOWN;
  }
  return minor == 0 ? GHSRV_VERSION_HTTP10 : GHSRV_VERSION_HTTP11;
}

// Member by member, so that what lies between the source's is not carried.
static void put_address(
    GCU_Socket_Address * out, const GCU_Socket_Address * from) {
  out->size = sizeof *out;
  out->family = from->family;
  out->port = from->port;
  memcpy(out->bytes, from->bytes, sizeof out->bytes);
  out->scope_id = from->scope_id;
}

// A listener's name, cut to what a report has room for; @p out is zeroed.
static void put_listener(char * out, const char * name) {
  const size_t n = strlen(name);
  memcpy(out, name,
      n > GHSRV_REPORT_LISTENER_MAX ? GHSRV_REPORT_LISTENER_MAX : n);
}

// The target up to its query, when it is a path.
static void put_path(GHSRV_RequestReport * out, const GHSRV_RequestHead * head) {
  if (head == NULL || head->target_len == 0 || head->target[0] != '/' ||
      out->method == GHSRV_METHOD_CONNECT) {
    return;
  }
  size_t n = 0;
  while (n < head->target_len && head->target[n] != '?' &&
      head->target[n] != '#') {
    n++;
  }
  out->has_path = true;
  out->path_truncated = n > GHSRV_REPORT_PATH_MAX;
  memcpy(out->path, head->target,
      out->path_truncated ? GHSRV_REPORT_PATH_MAX : n);
}

void ghsrv_report_request(const GHSRV_ObservedConn * conn,
    const GHSRV_RequestFacts * f, GHSRV_RequestReport * out) {
  const GHSRV_TlsInfo * tls = ghsrv_tls_record_info(f->tls);
  memset(out, 0, sizeof *out);
  out->size = sizeof *out;
  out->request_id = f->id;
  out->connection_id = conn->id;
  out->request_bytes = f->request_bytes;
  out->response_bytes = f->response_bytes;
  out->duration_ms = f->duration_ms;
  out->first_byte_ms = f->first_byte_ms;
  out->version = version_of(f->major, f->minor);
  out->method = method_kind(f->head);
  out->outcome = f->outcome;
  out->cancel = f->cancel;
  out->timeout = f->timeout;
  out->refusal = f->refusal;
  out->status = (uint16_t)f->status;
  out->early = f->early;
  out->https = f->https != 0;
  if (tls != NULL) {
    out->tls = true;
    out->resumed = conn->resumed != 0;
    out->tls_version = tls->version;
    out->tls_suite = tls->suite;
    out->client_auth = tls->client_auth;
  }
  out->client_source = f->client_source;
  if (f->client != NULL) {
    out->has_client = true;
    put_address(&out->client, f->client);
    if (!f->client_has_port) {
      out->client.port = 0;
    }
  }
  memcpy(out->listener, conn->listener, strlen(conn->listener));
  if (f->label != NULL) {
    memcpy(out->label, f->label, strlen(f->label));
  }
  if (conn->to->config.include_path) {
    put_path(out, f->head);
  }
}

// What a request that was made came to.
static void report_made(const GHSRV_ObservedConn * conn, GHSRV_Request * r,
    GHSRV_RequestReport * out) {
  char label[GHSRV_LABEL_MAX + 1];
  ghsrv_request_label(r, label);
  GHSRV_RequestFacts f;
  memset(&f, 0, sizeof f);
  f.id = r->id;
  f.head = &r->head;
  f.major = r->version_major;
  f.minor = r->version_minor;
  f.request_bytes = r->request_bytes;
  f.response_bytes = r->response_bytes;
  f.duration_ms = r->ended_ms - r->began_ms;
  f.first_byte_ms = r->status != 0 ? r->headed_ms - r->began_ms : 0;
  f.outcome = r->end.outcome;
  f.cancel = r->end.cancel;
  f.timeout = r->end.timeout;
  f.refusal = r->end.refusal;
  if (!r->dispatched) {
    // Refused, or gone, while it waited: the application never had it.
    f.outcome = GHSRV_REQUEST_ENGINE_ANSWERED;
    if (r->end.outcome == GHSRV_REQUEST_OUT_OF_MEMORY) {
      f.refusal = GHSRV_REFUSE_OUT_OF_MEMORY;
    }
  }
  f.status = r->status;
  f.early = r->early;
  f.tls = gcu_atomic_ptr_load(&r->tls);
  f.https = r->scheme != NULL && strcmp(r->scheme, "https") == 0;
  f.client_source = r->client_source;
  if (r->client_source == GHSRV_CLIENT_DIRECT) {
    f.client = r->has_addresses ? &r->peer : NULL;
    f.client_has_port = 1;
  } else {
    f.client = r->client_has_address ? &r->client : NULL;
    f.client_has_port = r->client_has_port;
  }
  f.label = label;
  ghsrv_report_request(conn, &f, out);
}

void ghsrv_report_connection(
    const GHSRV_ObservedConn * conn, GHSRV_ConnectionReport * out) {
  const GHSRV_ConnectionFacts * f = &conn->facts;
  memset(out, 0, sizeof *out);
  out->size = sizeof *out;
  out->connection_id = conn->id;
  out->requests = conn->requests;
  out->bytes_in = f->bytes_in;
  out->bytes_out = f->bytes_out;
  out->duration_ms = f->duration_ms;
  out->protocol = f->protocol;
  out->reason = f->reason;
  out->timed_out = f->timed_out != 0;
  if (f->timed_out) {
    out->timer = f->timer;
  }
  out->cause = f->end.cause;
  out->timeout = f->end.timeout;
  out->limit = f->end.limit;
  out->refusal = f->end.refusal;
  // The client's own number may be anything; which one is not said.
  out->h2_code = f->end.h2_code < GHSRV_H2_CODE_OTHER ? f->end.h2_code
                                                      : GHSRV_H2_CODE_OTHER;
  out->status = f->end.status;
  out->upgraded = f->upgraded != 0;
  out->tls = f->tls != 0;
  out->resumed = conn->resumed != 0;
  out->tls_failure = f->tls_failure;
  out->tls_alert = f->tls_alert;
  out->client_auth = f->client_auth;
  out->tls_version = f->tls_version;
  out->tls_suite = f->tls_suite;
  if (f->has_addresses) {
    out->has_addresses = true;
    put_address(&out->peer, &f->peer);
    put_address(&out->local, &f->local);
  }
  memcpy(out->listener, conn->listener, strlen(conn->listener));
}

void ghsrv_report_event(const GHSRV_EventFacts * f, GHSRV_Event * out) {
  memset(out, 0, sizeof *out);
  out->size = sizeof *out;
  out->kind = f->kind;
  out->os_error = f->os_error;
  out->delay_ms = f->delay_ms;
  out->drain_ms = f->drain_ms;
  out->connections = f->connections;
  out->requests = f->requests;
  out->count = f->count;
  out->reload = f->reload;
  out->result = f->result;
  out->place = f->place;
  out->applied = f->kind == GHSRV_EVENT_RELOADED && f->result == GHSRV_OK;
  if (f->listener != NULL) {
    put_listener(out->listener, f->listener);
  }
}

// ---- Events ----------------------------------------------------------------------

typedef struct EventCall {
  const GHSRV_Observer * observer;
  GHSRV_Event event;
} EventCall;

static void call_event(void * arg) {
  const EventCall * call = (const EventCall *)arg;
  call->observer->config.on_event(
      call->observer->config.user_data, &call->event);
}

// Whether a test has asked for one more refusal.
static int refuse_one(GCU_Atomic_Size * left) {
  size_t n = gcu_atomic_size_load(left);
  while (n > 0) {
    if (gcu_atomic_size_compare_exchange(left, &n, n - 1)) {
      return 1;
    }
  }
  return 0;
}

static GCU_Atomic_Size stacks_to_refuse;

void ghsrv_observed_test_refuse_stacks(size_t n) {
  gcu_atomic_size_store(&stacks_to_refuse, n);
}

void ghsrv_observer_event(
    GHSRV_Observer * observer, const GHSRV_EventFacts * facts) {
  if (observer == NULL || observer->config.on_event == NULL) {
    return;
  }
  EventCall call;
  memset(&call, 0, sizeof call);
  call.observer = observer;
  ghsrv_report_event(facts, &call.event);
  GCU_Fiber * stack = NULL;
  if (gcu_fiber_current() != NULL &&
      (refuse_one(&stacks_to_refuse) ||
          gcu_fiber_create(&stack, call_event, &call, GHSRV_EVENT_STACK_BYTES,
              NULL) != GCU_FIBER_OK)) {
    ghsrv_counts_add(observer->counts != NULL
            ? &observer->counts->reports_dropped
            : NULL,
        1);
    return;
  }
  if (observer->counts != NULL) {
    ghsrv_counts_add(&observer->counts->hook_calls[GHSRV_HOOK_EVENT], 1);
  }
  if (stack == NULL) {
    call_event(&call);
    return;
  }
  (void)gcu_fiber_switch_to(stack);
  (void)gcu_fiber_destroy(stack);
}

// ---- A connection's queue --------------------------------------------------------

GHSRV_Result ghsrv_observed_open(GHSRV_Observer * observer,
    const GHSRV_Allocator * allocator, GCU_Loop * loop, const char * listener,
    GHSRV_ObservedConn ** out_conn) {
  *out_conn = NULL;
  if (!ghsrv_observer_wants(observer)) {
    return GHSRV_OK;
  }
  GHSRV_ObservedConn * c = gcu_allocator_calloc(allocator, 1, sizeof *c);
  if (c == NULL) {
    return GHSRV_ERR_OOM;
  }
  c->to = observer;
  c->allocator = allocator;
  c->loop = loop;
  c->id = next(&observer->connections);
  c->open = 1;
  c->last = &c->first;
  if (listener != NULL) {
    put_listener(c->listener, listener);
  }
  *out_conn = c;
  return GHSRV_OK;
}

uint64_t ghsrv_observed_request_id(GHSRV_ObservedConn * c) {
  if (c == NULL) {
    return 0;
  }
  c->requests++;
  return next(&c->to->requests);
}

static void append(GHSRV_ObservedConn * c, GHSRV_ReportNode * node) {
  node->next = NULL;
  *c->last = node;
  c->last = &node->next;
}

static void dropped(GHSRV_ObservedConn * c) {
  ghsrv_counts_add(
      c->to->counts != NULL ? &c->to->counts->reports_dropped : NULL, 1);
}

void ghsrv_observed_ended(GHSRV_ObservedConn * c, GHSRV_Request * request) {
  if (c == NULL || c->to->config.on_request == NULL) {
    return;
  }
  if (ghsrv_request_retain(request) != GHSRV_OK) {
    dropped(c);
    return;
  }
  request->report.request = request;
  append(c, &request->report);
}

GHSRV_RequestReport * ghsrv_observed_refused(
    GHSRV_ObservedConn * c, GHSRV_RequestFacts * facts) {
  if (c == NULL) {
    return NULL;
  }
  facts->id = ghsrv_observed_request_id(c);
  if (c->to->config.on_request == NULL) {
    return NULL;
  }
  FilledReport * filled = gcu_allocator_calloc(c->allocator, 1, sizeof *filled);
  if (filled == NULL) {
    dropped(c);
    return NULL;
  }
  ghsrv_report_request(c, facts, &filled->report);
  append(c, &filled->node);
  return &filled->report;
}

static GHSRV_ReportNode * pop(GHSRV_ObservedConn * c) {
  GHSRV_ReportNode * node = c->first;
  if (node != NULL) {
    c->first = node->next;
    if (c->first == NULL) {
      c->last = &c->first;
    }
  }
  return node;
}

// Gives back what a report was made from.
static void done_with(GHSRV_ObservedConn * c, GHSRV_ReportNode * node) {
  if (node->request != NULL) {
    ghsrv_request_release(node->request);
  } else if (node != &c->ending) {
    gcu_allocator_free(c->allocator, node);
  }
}

static void give(GHSRV_ObservedConn * c, const GHSRV_ReportNode * node) {
  const GHSRV_ObserveConfig * config = &c->to->config;
  if (c->to->counts != NULL) {
    ghsrv_counts_add(&c->to->counts->hook_calls[node == &c->ending
                             ? GHSRV_HOOK_CONNECTION
                             : GHSRV_HOOK_REQUEST],
        1);
  }
  if (node == &c->ending) {
    GHSRV_ConnectionReport report;
    ghsrv_report_connection(c, &report);
    config->on_connection(config->user_data, &report);
  } else if (node->request != NULL) {
    GHSRV_RequestReport report;
    report_made(c, node->request, &report);
    config->on_request(config->user_data, &report);
  } else {
    config->on_request(
        config->user_data, &((const FilledReport *)node)->report);
  }
}

// Frees the record once the connection, the post and the hooks are done with
// it. Nothing may touch @p c after this.
static void maybe_free(GHSRV_ObservedConn * c) {
  if (c->open || c->posted || c->delivering) {
    return;
  }
  GHSRV_Observer * to = c->to;
  const int waited = c->waited;
  gcu_allocator_free(c->allocator, c);
  if (waited) {
    // Last: the server may be destroyed from here on.
    (void)gcu_atomic_size_fetch_sub(&to->posted, 1);
  }
}

void ghsrv_observed_errors(GHSRV_ObservedConn * c,
    GHSRV_InternalErrorPlace place, uint64_t count) {
  if (c != NULL && c->to->config.on_event != NULL) {
    c->errors[place] += count;
  }
}

// The next place with errors to tell of; 0 for none.
static int next_error(const GHSRV_ObservedConn * c) {
  for (int i = 1; i < GHSRV_PLACE_COUNT; i++) {
    if (c->errors[i] != 0) {
      return i;
    }
  }
  return 0;
}

static void drain(GHSRV_ObservedConn * c) {
  // A hook may make request calls, and what those end is given by the loop
  // here, after it, rather than inside it.
  c->delivering = 1;
  for (;;) {
    const int place = next_error(c);
    GHSRV_ReportNode * node = place == 0 ? pop(c) : NULL;
    if (place != 0) {
      GHSRV_EventFacts f;
      memset(&f, 0, sizeof f);
      f.kind = GHSRV_EVENT_INTERNAL_ERROR;
      f.place = (GHSRV_InternalErrorPlace)place;
      f.count = c->errors[place];
      f.listener = c->listener;
      c->errors[place] = 0;
      ghsrv_observer_event(c->to, &f);
    } else if (node != NULL) {
      give(c, node);
      done_with(c, node);
    } else {
      break;
    }
  }
  c->delivering = 0;
}

static GCU_Atomic_Size posts_to_refuse;

void ghsrv_observed_test_refuse_posts(size_t n) {
  gcu_atomic_size_store(&posts_to_refuse, n);
}

static GCU_Loop_Result post(GCU_Loop * loop, GCU_Loop_Op * op) {
  return refuse_one(&posts_to_refuse) ? GCU_LOOP_ERR_OOM
                                      : gcu_loop_post(loop, op);
}

// Whether the loop ran it or is being destroyed, this is not a stack of the
// application's.
static void on_posted(GCU_Loop_Op * op, void * user_data) {
  (void)op;
  GHSRV_ObservedConn * c = (GHSRV_ObservedConn *)user_data;
  c->posted = 0;
  drain(c);
  maybe_free(c);
}

// Gives what is queued now, or has the loop give it. With @p closing, nothing
// will ask again.
static void deliver(GHSRV_ObservedConn * c, int in_call, int closing) {
  if ((c->first == NULL && next_error(c) == 0) || c->delivering) {
    return;
  }
  const int on_fiber = gcu_fiber_current() != NULL;
  if (!in_call && !on_fiber) {
    drain(c);
    return;
  }
  if (c->posted) {
    return;
  }
  gcu_loop_op_init(&c->op, on_posted, c);
  const GCU_Loop_Result posted = post(c->loop, &c->op);
  if (posted == GCU_LOOP_OK) {
    c->posted = 1;
    return;
  }
  if (!closing) {
    return;
  }
  if (posted == GCU_LOOP_ERR_STATE && !on_fiber) {
    // The loop is being destroyed, and this runs inside that: there is no
    // later on it, and what it has left is given now.
    drain(c);
    return;
  }
  GHSRV_ReportNode * node;
  while ((node = pop(c)) != NULL) {
    dropped(c);
    done_with(c, node);
  }
  for (int place; (place = next_error(c)) != 0;) {
    dropped(c);
    c->errors[place] = 0;
  }
}

void ghsrv_observed_deliver(GHSRV_ObservedConn * c, int in_call) {
  if (c != NULL) {
    deliver(c, in_call, 0);
    // A hook's call may have ended the connection.
    maybe_free(c);
  }
}

void ghsrv_observed_close(GHSRV_ObservedConn * c, int in_call) {
  if (c == NULL) {
    return;
  }
  if (c->has_ended && c->to->config.on_connection != NULL) {
    append(c, &c->ending);
  }
  deliver(c, in_call, 1);
  c->open = 0;
  c->tls = NULL;
  if ((c->posted || c->delivering) && !c->waited) {
    c->waited = 1;
    (void)gcu_atomic_size_fetch_add(&c->to->posted, 1);
  }
  maybe_free(c);
}
