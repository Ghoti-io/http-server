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
 * The WebSocket opening handshake over an engine's head (ws_message_internal.h).
 */

#include <ghoti.io/http-server/macros.h>

#include "ws_message_internal.h"

#include "../authority/authority_internal.h"

#include <ghoti.io/cutil/allocator.h>

#include <string.h>

// ---- The predicate -----------------------------------------------------------

static unsigned char lower(unsigned char c) {
  return (c >= 'A' && c <= 'Z') ? (unsigned char)(c - 'A' + 'a') : c;
}

static int equals_ci(const char * s, size_t n, const char * lit) {
  size_t m = strlen(lit);
  if (n != m) {
    return 0;
  }
  for (size_t i = 0; i < n; i++) {
    if (lower((unsigned char)s[i]) != (unsigned char)lit[i]) {
      return 0;
    }
  }
  return 1;
}

/** Whether any line of the field @p name lists @p token (RFC 9110 section 5.6.1). */
static int list_has(const GHSRV_Field * fields, size_t count, const char * name,
    const char * token) {
  for (size_t i = 0; i < count; i++) {
    if (!equals_ci(fields[i].name, fields[i].name_len, name)) {
      continue;
    }
    const char * p = fields[i].value;
    size_t left = fields[i].value_len;
    for (;;) {
      const char * comma = left ? memchr(p, ',', left) : NULL;
      size_t n = comma ? (size_t)(comma - p) : left;
      const char * s = p;
      while (n > 0 && (*s == ' ' || *s == '\t')) {
        s++;
        n--;
      }
      while (n > 0 && (s[n - 1] == ' ' || s[n - 1] == '\t')) {
        n--;
      }
      if (equals_ci(s, n, token)) {
        return 1;
      }
      if (!comma) {
        break;
      }
      left -= (size_t)(comma - p) + 1;
      p = comma + 1;
    }
  }
  return 0;
}

int ghsrv_message_is_websocket_request(const GHSRV_RequestHead * head,
    GHSRV_EngineKind kind, unsigned version_minor) {
  if (!head || !head->method) {
    return 0;
  }
  if (kind == GHSRV_ENGINE_HTTP2) {
    return head->protocol != NULL
        && head->method_len == 7 && memcmp(head->method, "CONNECT", 7) == 0
        && equals_ci(head->protocol, head->protocol_len, "websocket");
  }
  if (kind != GHSRV_ENGINE_HTTP1 || version_minor < 1) {
    return 0;  // RFC 9110 section 7.8: an Upgrade below HTTP/1.1 is ignored
  }
  return head->method_len == 3 && memcmp(head->method, "GET", 3) == 0
      && list_has(head->fields, head->field_count, "upgrade", "websocket")
      && list_has(head->fields, head->field_count, "connection", "upgrade");
}

// ---- The handshake -----------------------------------------------------------

static char * copy_z(const GHSRV_Allocator * a, const char * s, size_t n) {
  char * p = gcu_allocator_malloc(a, n + 1);
  if (p) {
    if (n) {
      memcpy(p, s, n);
    }
    p[n] = 0;
  }
  return p;
}

/** Build the codec's request from the head. */
static GHSRV_Result build_request(const GHSRV_RequestHead * head,
    GHSRV_EngineKind kind, unsigned version_minor, const GHSRV_Allocator * a,
    GHTTP_Request ** out) {
  GHTTP_Request * r = NULL;
  if (ghttp_request_create(a, &r) != GHTTP_OK) {
    return GHSRV_ERR_OOM;
  }
  GHSRV_Result result = GHSRV_ERR_INVALID;
  char * method = copy_z(a, head->method, head->method_len);
  char * target = copy_z(a, head->target, head->target_len);
  char * protocol = head->protocol ? copy_z(a, head->protocol, head->protocol_len) : NULL;
  if (!method || !target || (head->protocol && !protocol)) {
    result = GHSRV_ERR_OOM;
    goto done;
  }
  GHTTP_Result sr = ghttp_request_set_method(r, method);
  if (sr == GHTTP_OK) {
    sr = ghttp_request_set_target(r, target);
  }
  if (sr == GHTTP_OK) {
    sr = ghttp_request_set_version(r, kind == GHSRV_ENGINE_HTTP2 ? 1 : (int)version_minor);
  }
  if (sr == GHTTP_OK && protocol) {
    sr = ghttp_request_set_protocol(r, protocol);
  }
  if (sr != GHTTP_OK) {
    // An allocation that failed is an allocation, not a head the codec cannot hold.
    result = sr == GHTTP_ERR_OOM ? GHSRV_ERR_OOM : GHSRV_ERR_INVALID;
    goto done;
  }
  GHTTP_Headers * h = ghttp_request_headers(r);
  int have_host = 0;
  for (size_t i = 0; i < head->field_count; i++) {
    const GHSRV_Field * f = &head->fields[i];
    char * name = copy_z(a, f->name, f->name_len);
    char * value = copy_z(a, f->value, f->value_len);
    GHTTP_Result hr = name && value ? ghttp_headers_add(h, name, value) : GHTTP_ERR_OOM;
    gcu_allocator_free(a, name);
    gcu_allocator_free(a, value);
    if (hr != GHTTP_OK) {
      result = hr == GHTTP_ERR_OOM ? GHSRV_ERR_OOM : GHSRV_ERR_INVALID;
      goto done;
    }
    if (equals_ci(f->name, f->name_len, "host")) {
      have_host = 1;
    }
  }
  if (kind == GHSRV_ENGINE_HTTP2 && !have_host && head->authority
      && head->authority_len > 0) {
    // RFC 8441 section 5: the codec reads the host from `Host`, and over HTTP/2 it is `:authority`.
    char * value = copy_z(a, head->authority, head->authority_len);
    GHTTP_Result hr = value ? ghttp_headers_add(h, "Host", value) : GHTTP_ERR_OOM;
    gcu_allocator_free(a, value);
    if (hr != GHTTP_OK) {
      result = hr == GHTTP_ERR_OOM ? GHSRV_ERR_OOM : GHSRV_ERR_INVALID;
      goto done;
    }
  }
  result = GHSRV_OK;
done:
  gcu_allocator_free(a, method);
  gcu_allocator_free(a, target);
  gcu_allocator_free(a, protocol);
  if (result != GHSRV_OK) {
    ghttp_request_destroy(r);
    return result;
  }
  *out = r;
  return GHSRV_OK;
}

/** Whether @p a and @p b are the same text ignoring ASCII case. */
static int same_ci(const char * a, size_t an, const char * b, size_t bn) {
  if (an != bn) {
    return 0;
  }
  for (size_t i = 0; i < an; i++) {
    if (lower((unsigned char)a[i]) != lower((unsigned char)b[i])) {
      return 0;
    }
  }
  return 1;
}

/** Whether the head carries a Host field that is not its `:authority`. */
static int host_differs(const GHSRV_RequestHead * head) {
  if (!head->authority || head->authority_len == 0) {
    return 0;
  }
  for (size_t i = 0; i < head->field_count; i++) {
    const GHSRV_Field * f = &head->fields[i];
    if (equals_ci(f->name, f->name_len, "host")
        && !same_ci(f->value, f->value_len, head->authority, head->authority_len)) {
      return 1;
    }
  }
  return 0;
}

/** Answer a request that is malformed before the codec sees it: a 400 with no body. */
static GHSRV_Result refuse_malformed(const GHSRV_Allocator * allocator, GHSRV_WsHandshake * out) {
  GHTTP_Response * response = NULL;
  if (ghttp_response_create(allocator, &response) != GHTTP_OK) {
    return GHSRV_ERR_OOM;
  }
  if (ghttp_response_set_status(response, 400, "Bad Request") != GHTTP_OK
      || ghttp_headers_add(ghttp_response_headers(response), "Content-Length", "0") != GHTTP_OK) {
    ghttp_response_destroy(response);
    return GHSRV_ERR_OOM;
  }
  out->accepted = 0;
  out->status = 400;
  out->reason = "the Host is not the :authority";
  out->response = response;
  return GHSRV_OK;
}

/** Make the response the 403 an `Origin` that is not allowed gets: no body, and over HTTP/1.1 the connection closes. */
static GHSRV_Result refuse_origin(GHSRV_EngineKind kind, GHTTP_Response * response) {
  GHTTP_Headers * h = ghttp_response_headers(response);
  if (ghttp_response_set_status(response, 403, "Forbidden") != GHTTP_OK) {
    return GHSRV_ERR_OOM;
  }
  ghttp_headers_clear(h);
  if (kind != GHSRV_ENGINE_HTTP2 && ghttp_headers_add(h, "Connection", "close") != GHTTP_OK) {
    return GHSRV_ERR_OOM;
  }
  if (ghttp_headers_add(h, "Content-Length", "0") != GHTTP_OK) {
    return GHSRV_ERR_OOM;
  }
  return GHSRV_OK;
}

GHSRV_Result ghsrv_message_ws_handshake(const GHSRV_RequestHead * head,
    GHSRV_EngineKind kind, unsigned version_minor,
    const GHSRV_WsHandshakeOptions * options, const GHSRV_Allocator * allocator,
    GHSRV_WsHandshake * out) {
  if (!head || !out || !head->method || !head->target
      || (kind != GHSRV_ENGINE_HTTP1 && kind != GHSRV_ENGINE_HTTP2)) {
    return GHSRV_ERR_INVALID;
  }
  static const GHSRV_WsHandshakeOptions none;
  if (!options) {
    options = &none;
  }
  if (!allocator) {
    allocator = ghsrv_allocator_default();
  }
  memset(out, 0, sizeof(*out));
  if (kind == GHSRV_ENGINE_HTTP2 && host_differs(head)) {
    // RFC 9113 section 8.3.1: a Host that names another entity than
    // `:authority` is malformed. The engine refuses it before a handshake is
    // reached; this is the same rule held where the handshake is judged.
    return refuse_malformed(allocator, out);
  }
  GHTTP_Request * request = NULL;
  GHSRV_Result r = build_request(head, kind, version_minor, allocator, &request);
  if (r != GHSRV_OK) {
    return r;
  }
  GHTTP_Response * response = NULL;
  if (ghttp_response_create(allocator, &response) != GHTTP_OK) {
    ghttp_request_destroy(request);
    return GHSRV_ERR_OOM;
  }
  GHTTP_WsServerOptions so;
  ghttp_ws_server_options_default(&so);
  so.subprotocols = options->subprotocols;
  so.subprotocol_count = options->subprotocol_count;
  so.enable_deflate = options->deflate && !options->pressed;
  if (options->deflate) {
    so.deflate = options->deflate_params;
  }
  so.limits = options->limits;
  GHTTP_WsServerResult sr;
  memset(&sr, 0, sizeof(sr));
  GHTTP_Result hr = kind == GHSRV_ENGINE_HTTP2
      ? ghttp_ws_server_handshake_h2(request, &so, response, &sr)
      : ghttp_ws_server_handshake(request, &so, response, &sr);
  if (hr != GHTTP_OK) {
    ghttp_request_destroy(request);
    ghttp_response_destroy(response);
    return hr == GHTTP_ERR_OOM ? GHSRV_ERR_OOM : GHSRV_ERR_INVALID;
  }
  out->accepted = sr.accepted;
  out->status = (uint16_t)sr.status;
  out->reason = sr.reason ? sr.reason : "";
  out->negotiated = sr.negotiated;
  out->response = response;
  // The Origin is judged last: after the request has been found a handshake.
  if (sr.accepted && sr.has_origin
      && !ghsrv_origin_same(sr.origin, sr.origin_len, options->https,
          options->authority ? options->authority : "",
          options->authority ? options->authority_len : 0)
      && !(options->origin_allowed
           && options->origin_allowed(options->origin_ctx, sr.origin, sr.origin_len))) {
    GHSRV_Result rr = refuse_origin(kind, response);
    if (rr != GHSRV_OK) {
      ghttp_request_destroy(request);
      ghsrv_message_ws_handshake_release(out);
      return rr;
    }
    out->accepted = 0;
    out->status = 403;
    out->reason = "the Origin is not allowed";
    memset(&out->negotiated, 0, sizeof(out->negotiated));
  }
  ghttp_request_destroy(request);
  return GHSRV_OK;
}

void ghsrv_message_ws_deflate_default(GHTTP_WsDeflateParams * params) {
  if (!params) {
    return;
  }
  ghttp_ws_deflate_params_default(params);
  params->server_no_context_takeover = 1;
  params->client_no_context_takeover = 1;
}

void ghsrv_message_ws_handshake_release(GHSRV_WsHandshake * handshake) {
  if (handshake) {
    ghttp_response_destroy(handshake->response);
    handshake->response = NULL;
  }
}
