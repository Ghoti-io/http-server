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
 * The WebSocket routes of the echo example, written against the installed
 * headers only, for the tests and for the peers that exercise a WebSocket
 * server. A request that is a WebSocket handshake
 * (RFC 6455 over HTTP/1.1, RFC 8441 over HTTP/2) is given to ::echo_ws_upgrade
 * in place of the handler; the routes are:
 *
 *  - `/ws/echo`: every message comes back as the same type. `?stream=1`
 *    delivers and sends it in parts; `?deflate=off` does not offer
 *    permessage-deflate and `?deflate=takeover` lets both ends keep their
 *    compression windows; `?protocol=NAME` serves that subprotocol.
 *  - `/ws/info`: one text message, `carrier=<h1|h2> protocol=<..> scheme=<..>
 *    authority=<..> subprotocol=<..> origin=<none|same> deflate=<off|on>`,
 *    with deflate on followed by `server_takeover=<0|1> client_takeover=<0|1>
 *    server_bits=<n> client_bits=<n>`, then a Close with 1000. A request
 *    from another origin is refused before this.
 *  - `/ws/push?n=N&ms=M`: N server-initiated text messages, M milliseconds
 *    apart, then a Close with 1000.
 *  - `/ws/hold?ms=M`: accepts, never reads, and lets go after M
 *    milliseconds, to show backpressure and the close of a connection whose
 *    application has left.
 *  - `/ws/close/CODE`: accepts and closes with CODE.
 *  - `/ws/slow?n=N&ms=M`: one binary message of N octets, sent one octet per
 *    frame, M milliseconds apart.
 *  - `/ws/origin`: an `origin_allowed` hook that allows the one origin
 *    named in ::EchoWsConfig; other paths refuse a cross-origin request.
 *  - `/ws/count`: one text message, `open=<n> opened=<n> closed=<n>`, from
 *    the server's statistics, then a Close with 1000.
 */

#ifndef GHSRV_EXAMPLES_ECHO_WS_H
#define GHSRV_EXAMPLES_ECHO_WS_H

#include "log.h"

#include <ghoti.io/http-server/http-server.h>

#include <ghoti.io/cutil/atomic.h>
#include <ghoti.io/cutil/thread.h>

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/** How the WebSocket routes behave. */
typedef struct EchoWsConfig {
  /** The one origin `/ws/origin` allows when a request is not same-origin;
   *  NULL allows none. */
  const char * allowed_origin;
  /** The server, for `/ws/count`; set once it is made. */
  GHSRV_Server * server;
  /** Each WebSocket's end is written to `log` as `ws-close CODE`. */
  int log_closes;
  Log * log;
} EchoWsConfig;

typedef enum EchoWsKind {
  ECHO_WS_ECHO,
  ECHO_WS_INFO,
  ECHO_WS_PUSH,
  ECHO_WS_HOLD,
  ECHO_WS_CLOSE,
  ECHO_WS_SLOW,
  ECHO_WS_COUNT
} EchoWsKind;

/** One WebSocket's state. */
typedef struct EchoWsConn {
  GHSRV_Request * request;
  EchoWsKind kind;
  int stream;
  const EchoWsConfig * config;
  unsigned code;   ///< `/ws/close/CODE`.
  unsigned count;  ///< `n`.
  unsigned ms;     ///< `ms`.
} EchoWsConn;

/** Helper threads still running; a program waits for them before it destroys
 *  its server, which refuses while one holds a request. */
static inline GCU_Atomic_Size * echo_ws_running(void) {
  static GCU_Atomic_Size n;
  return &n;
}

// The value of query field @p name in @p target (as the target carries it, no
// decoding), copied into @p out; 0 when the field is absent.
static inline int echo_ws_query(const char * target, size_t len,
    const char * name, char * out, size_t cap) {
  size_t i = 0;
  while (i < len && target[i] != '?') {
    i++;
  }
  const size_t n = strlen(name);
  while (i < len) {
    i++; // past the '?' or the '&'
    size_t end = i;
    while (end < len && target[end] != '&') {
      end++;
    }
    if (end - i > n && memcmp(target + i, name, n) == 0 && target[i + n] == '=') {
      size_t v = end - i - n - 1;
      if (v >= cap) {
        v = cap - 1;
      }
      memcpy(out, target + i + n + 1, v);
      out[v] = '\0';
      return 1;
    }
    i = end;
  }
  return 0;
}

static inline unsigned echo_ws_number(const char * target, size_t len,
    const char * name, unsigned fallback) {
  char v[16];
  if (!echo_ws_query(target, len, name, v, sizeof v) || v[0] == '\0') {
    return fallback;
  }
  return (unsigned)strtoul(v, NULL, 10);
}

// The path of a target: up to the query.
static inline size_t echo_ws_path_len(const char * target, size_t len) {
  size_t i = 0;
  while (i < len && target[i] != '?') {
    i++;
  }
  return i;
}

static inline int echo_ws_path_is(const GHSRV_RequestHead * h, const char * path) {
  const size_t n = strlen(path);
  return echo_ws_path_len(h->target, h->target_len) == n &&
      memcmp(h->target, path, n) == 0;
}

static inline int echo_ws_has_origin(const GHSRV_RequestHead * head) {
  for (size_t i = 0; i < head->field_count; i++) {
    const GHSRV_Field * f = &head->fields[i];
    if (f->name_len != 6) {
      continue;
    }
    size_t k = 0;
    while (k < 6 && (f->name[k] | 0x20) == "origin"[k]) {
      k++;
    }
    if (k == 6) {
      return 1;
    }
  }
  return 0;
}

static void echo_ws_read(GHSRV_Request * request, GHSRV_Result result,
    const GHSRV_WsEvent * event, void * user);

static inline void echo_ws_next(EchoWsConn * c) {
  if (ghsrv_ws_read(c->request, echo_ws_read, c, NULL) != GHSRV_OK) {
    ghsrv_request_release(c->request);
    free(c);
  }
}

static void echo_ws_read(GHSRV_Request * request, GHSRV_Result result,
    const GHSRV_WsEvent * event, void * user) {
  EchoWsConn * c = (EchoWsConn *)user;
  if (result == GHSRV_OK && event != NULL &&
      event->type == GHSRV_WS_EV_CLOSE && c->config->log_closes) {
    log_say(c->config->log, "ws-close %u\n", event->code);
  }
  if (result != GHSRV_OK || event == NULL ||
      event->type == GHSRV_WS_EV_CLOSE) {
    ghsrv_request_release(request);
    free(c);
    return;
  }
  if (event->type == GHSRV_WS_EV_MESSAGE && c->kind == ECHO_WS_ECHO) {
    (void)ghsrv_ws_send(request, event->binary, event->data,
        event->len, !event->more, NULL);
  }
  echo_ws_next(c);
}

// A helper thread's end: lets go of the request it was lent.
static inline void echo_ws_thread_done(GHSRV_Request * request) {
  ghsrv_request_release(request);
  (void)gcu_atomic_size_fetch_sub(echo_ws_running(), 1);
}

static GCU_THREAD_FUNC_RETURN_T GCU_THREAD_FUNC_CALLING_CONVENTION
echo_ws_helper(GCU_THREAD_FUNC_ARG_T arg) {
  EchoWsConn * c = (EchoWsConn *)arg;
  GHSRV_Request * request = c->request;
  const EchoWsKind kind = c->kind;
  const unsigned count = c->count;
  const unsigned ms = c->ms;
  free(c);
  if (kind == ECHO_WS_PUSH) {
    for (unsigned i = 0; i < count; i++) {
      char text[32];
      int n = snprintf(text, sizeof text, "push %u", i);
      gcu_thread_sleep(ms);
      if (ghsrv_ws_send(request, 0, text, (size_t)n, 1, NULL) !=
          GHSRV_OK) {
        break;
      }
    }
    (void)ghsrv_ws_close(request, 1000, NULL, 0, NULL);
  } else if (kind == ECHO_WS_SLOW) {
    for (unsigned i = 0; i < count; i++) {
      const unsigned char octet = (unsigned char)('a' + i % 26);
      gcu_thread_sleep(ms);
      if (ghsrv_ws_send(request, 1, &octet, 1, i + 1 == count, NULL) !=
          GHSRV_OK) {
        break;
      }
    }
    (void)ghsrv_ws_close(request, 1000, NULL, 0, NULL);
  } else {
    gcu_thread_sleep(ms); // hold: never read, then let go
  }
  echo_ws_thread_done(request);
  return (GCU_THREAD_FUNC_RETURN_T)0;
}

// Starts a helper on a copy of @p c's fields, lending it a reference; 0 when
// it could not start.
static inline int echo_ws_start_helper(const EchoWsConn * c) {
  EchoWsConn * h = (EchoWsConn *)malloc(sizeof *h);
  GCU_Thread thread;
  if (h == NULL) {
    return 0;
  }
  *h = *c;
  if (ghsrv_request_retain(c->request) != GHSRV_OK) {
    free(h);
    return 0;
  }
  (void)gcu_atomic_size_fetch_add(echo_ws_running(), 1);
  if (gcu_thread_create(&thread, echo_ws_helper, h) != 0) {
    (void)gcu_atomic_size_fetch_sub(echo_ws_running(), 1);
    ghsrv_request_release(c->request);
    free(h);
    return 0;
  }
  (void)gcu_thread_detach(thread);
  return 1;
}

static void echo_ws_accepted(
    GHSRV_Request * request, GHSRV_Result result, unsigned status, void * user) {
  EchoWsConn * c = (EchoWsConn *)user;
  (void)status;
  if (result != GHSRV_OK) {
    // A refusal is already answered.
    ghsrv_request_release(request);
    free(c);
    return;
  }
  const GHSRV_RequestHead * head = ghsrv_request_head(request);
  char text[384];
  switch (c->kind) {
  case ECHO_WS_INFO: {
    unsigned major = 0;
    (void)ghsrv_request_version(request, &major, NULL);
    GHSRV_WsAgreed agreed;
    (void)ghsrv_ws_agreed(request, &agreed);
    int n = snprintf(text, sizeof text,
        "carrier=%s protocol=%s scheme=%.*s authority=%.*s subprotocol=%s "
        "origin=%s deflate=%s",
        major >= 2 ? "h2" : "h1", ghsrv_request_protocol(request),
        (int)head->scheme_len, head->scheme,
        (int)head->authority_len, head->authority, agreed.subprotocol,
        echo_ws_has_origin(head) ? "same" : "none",
        agreed.deflate.enabled ? "on" : "off");
    if (agreed.deflate.enabled && n > 0 && (size_t)n < sizeof text) {
      n += snprintf(text + n, sizeof text - (size_t)n,
          " server_takeover=%d client_takeover=%d server_bits=%u client_bits=%u",
          agreed.deflate.server_takeover, agreed.deflate.client_takeover,
          agreed.deflate.server_max_window_bits,
          agreed.deflate.client_max_window_bits);
    }
    if (n >= (int)sizeof text) {
      n = (int)sizeof text - 1;
    }
    (void)ghsrv_ws_send(request, 0, text, (size_t)n, 1, NULL);
    (void)ghsrv_ws_close(request, 1000, NULL, 0, NULL);
    break;
  }
  case ECHO_WS_COUNT: {
    GHSRV_ServerStats st;
    memset(&st, 0, sizeof st);
    if (c->config != NULL) {
      (void)ghsrv_server_stats(c->config->server, &st);
    }
    int n = snprintf(text, sizeof text, "open=%llu opened=%llu closed=%llu",
        (unsigned long long)st.websockets,
        (unsigned long long)st.websockets_accepted,
        (unsigned long long)(st.websockets_accepted - st.websockets));
    (void)ghsrv_ws_send(request, 0, text, (size_t)n, 1, NULL);
    (void)ghsrv_ws_close(request, 1000, NULL, 0, NULL);
    break;
  }
  case ECHO_WS_CLOSE:
    (void)ghsrv_ws_close(request, (uint16_t)c->code, NULL, 0, NULL);
    break;
  case ECHO_WS_PUSH:
  case ECHO_WS_SLOW:
    if (!echo_ws_start_helper(c)) {
      (void)ghsrv_ws_close(request, 1011, NULL, 0, NULL);
    }
    break;
  case ECHO_WS_HOLD:
    if (echo_ws_start_helper(c)) {
      // Never reads: the helper's release is what ends it, and this
      // reference goes with the conn.
      ghsrv_request_release(request);
      free(c);
      return;
    }
    break;
  default:
    break;
  }
  echo_ws_next(c);
}

/** The upgrade hook: pass it, with an ::EchoWsConfig as its user data. */
static inline void echo_ws_upgrade(GHSRV_Request * request, void * user) {
  const GHSRV_RequestHead * head = ghsrv_request_head(request);
  EchoWsConn * c = (EchoWsConn *)calloc(1, sizeof *c);
  if (head == NULL || c == NULL) {
    free(c);
    ghsrv_request_release(request);
    return;
  }
  c->request = request;
  c->config = (const EchoWsConfig *)user;
  c->kind = ECHO_WS_ECHO;
  GHSRV_WsOptions options;
  ghsrv_ws_options_default(&options);
  char value[64];
  const char * protocols[1];
  if (echo_ws_path_is(head, "/ws/info")) {
    c->kind = ECHO_WS_INFO;
    // What it says is read by eye and by simple clients: never compressed.
    options.compress_min_bytes = 1024;
  } else if (echo_ws_path_is(head, "/ws/count")) {
    c->kind = ECHO_WS_COUNT;
  } else if (echo_ws_path_is(head, "/ws/push")) {
    c->kind = ECHO_WS_PUSH;
    c->count = echo_ws_number(head->target, head->target_len, "n", 1);
    c->ms = echo_ws_number(head->target, head->target_len, "ms", 0);
  } else if (echo_ws_path_is(head, "/ws/hold")) {
    c->kind = ECHO_WS_HOLD;
    c->ms = echo_ws_number(head->target, head->target_len, "ms", 30000);
  } else if (echo_ws_path_is(head, "/ws/slow")) {
    c->kind = ECHO_WS_SLOW;
    c->count = echo_ws_number(head->target, head->target_len, "n", 16);
    c->ms = echo_ws_number(head->target, head->target_len, "ms", 1);
  } else if (head->target_len > 10 && memcmp(head->target, "/ws/close/", 10) == 0) {
    c->kind = ECHO_WS_CLOSE;
    // The target ends at its length, not with a zero.
    const size_t n = head->target_len - 10;
    if (n < sizeof value) {
      memcpy(value, head->target + 10, n);
      value[n] = '\0';
      c->code = (unsigned)strtoul(value, NULL, 10);
    }
  } else if (!echo_ws_path_is(head, "/ws/echo") &&
      !echo_ws_path_is(head, "/ws/origin")) {
    // Not a WebSocket route: the application's own refusal.
    GHSRV_ResponseHead h;
    memset(&h, 0, sizeof h);
    h.status = 404;
    h.declares_length = 1;
    (void)ghsrv_request_respond(request, &h, 1, NULL);
    ghsrv_request_release(request);
    free(c);
    return;
  }
  if (echo_ws_query(head->target, head->target_len, "stream", value, sizeof value) &&
      value[0] == '1') {
    options.streaming = true;
    c->stream = 1;
  }
  if (echo_ws_query(head->target, head->target_len, "deflate", value, sizeof value)) {
    if (strcmp(value, "off") == 0) {
      options.deflate.enabled = false;
    } else if (strcmp(value, "takeover") == 0) {
      options.deflate.server_takeover = true;
      options.deflate.client_takeover = true;
    }
  }
  char protocol[64];
  if (echo_ws_query(head->target, head->target_len, "protocol", protocol,
          sizeof protocol)) {
    protocols[0] = protocol;
    options.subprotocols = protocols;
    options.subprotocol_count = 1;
  }
  if (ghsrv_ws_accept(request, &options, echo_ws_accepted, c, NULL) !=
      GHSRV_OK) {
    ghsrv_request_release(request);
    free(c);
  }
}

/**
 * The Origin hook: a cross-origin request to `/ws/origin` is allowed when its
 * origin is the configured one; any other is refused.
 */
static inline bool echo_ws_origin(GHSRV_Request * request, const char * origin,
    size_t origin_len, void * user) {
  const EchoWsConfig * config = (const EchoWsConfig *)user;
  const GHSRV_RequestHead * head = ghsrv_request_head(request);
  if (config == NULL || config->allowed_origin == NULL || head == NULL ||
      !echo_ws_path_is(head, "/ws/origin")) {
    return false;
  }
  return strlen(config->allowed_origin) == origin_len &&
      memcmp(config->allowed_origin, origin, origin_len) == 0;
}

#endif // GHSRV_EXAMPLES_ECHO_WS_H
