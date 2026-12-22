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
 * The HTTP/1.1 client role, for one user: the revocation fetcher, which asks
 * a host a certificate named for an OCSP response or a CRL (RFC 6960
 * appendix A, RFC 5280 section 5).
 *
 * It is sans-I/O like the server's: the caller feeds it bytes and takes its
 * output. It carries one exchange on one connection (the fetcher's request
 * has `Connection: close`); a second request is refused, so that the connection
 * is never reused and nothing from one responder can be read as an answer to
 * another request. It follows no redirect (a response is only reported), and
 * it holds no time of its own: the caller, which knows the whole fetch, sets
 * the deadlines (documentation/design.md, "The revocation fetcher").
 *
 * What it reads is bounded before it is parsed: the head by
 * ::GHSRV_Limits::revocation_max_response_head_bytes, the content by
 * ::GHSRV_Limits::body_max_bytes, which the fetcher sets for the want. A
 * response that breaks the codec's rules, a limit, an upgrade, or a
 * connection that ends before the response is whole is reported as
 * ::GHSRV_ENGINE_EVENT_CANCELLED, never as a short response that looks
 * complete.
 */

#include <ghoti.io/http-server/macros.h>

#include "engine_internal.h"

#include <ghoti.io/cutil/allocator.h>
#include <ghoti.io/http/buffer.h>
#include <ghoti.io/http/headers.h>
#include <ghoti.io/http/parser.h>
#include <ghoti.io/http/request.h>
#include <ghoti.io/http/response.h>
#include <ghoti.io/http/writer.h>

#include <stdlib.h>
#include <string.h>

typedef enum {
  C_IDLE = 0,    // no request yet
  C_SENDING,     // the request head is written; its content is still due
  C_AWAITING,    // the request is whole; the response head is due
  C_RECEIVING,   // the final head was reported; the content is due
  C_DONE         // the response ended, or the exchange was cut
} CPhase;

typedef struct {
  GHSRV_Engine * e;
  GHTTP_Parser * parser;
  GHTTP_Buffer * out;
  size_t out_off;           // output taken so far
  CPhase phase;
  int shutting;             // no new request
  int interim;              // the head being read is an interim one
  int close_due;            // a CLOSE event is to be reported
  int close_told;
  int declared;             // the request content has a declared length
  uint64_t want_len;        // ... which is this
  uint64_t sent_len;
  int chunked_request;
  GHSRV_ResponseHead rhead;
  GHSRV_Field * rfields;    // the response head's fields, as the engine reports
  size_t rfields_cap;
} HC;

static HC * st(const GHSRV_Engine * e) {
  return (HC *)e->state;
}

static GHSRV_Result c_start(GHSRV_Engine * e) {
  HC * h = gcu_allocator_calloc(e->allocator, 1, sizeof *h);
  if (h == NULL) {
    return GHSRV_ERR_OOM;
  }
  h->e = e;
  GHTTP_Limits cl;
  ghttp_limits_default(&cl);
  cl.max_head_bytes = e->limits.revocation_max_response_head_bytes;
  if (cl.max_line_length > cl.max_head_bytes) {
    cl.max_line_length = cl.max_head_bytes;
  }
  cl.max_body_bytes = e->limits.body_max_bytes;
  cl.max_chunk_size = e->limits.body_max_bytes;
  if (ghttp_parser_create(GHTTP_PARSE_RESPONSE, &cl, e->allocator,
          &h->parser) != GHTTP_OK) {
    gcu_allocator_free(e->allocator, h);
    return GHSRV_ERR_OOM;
  }
  if (ghttp_buffer_create(e->allocator, &h->out) != GHTTP_OK) {
    ghttp_parser_destroy(h->parser);
    gcu_allocator_free(e->allocator, h);
    return GHSRV_ERR_OOM;
  }
  e->state = h;
  e->close_state = GHSRV_ENGINE_OPEN;
  return GHSRV_OK;
}

static void c_stop(GHSRV_Engine * e) {
  HC * h = st(e);
  if (h == NULL) {
    return;
  }
  ghttp_parser_destroy(h->parser);
  ghttp_buffer_destroy(h->out);
  gcu_allocator_free(e->allocator, h->rfields);
  gcu_allocator_free(e->allocator, h);
  e->state = NULL;
}

// The exchange is over: the connection is not to be used again.
static void end_exchange(HC * h, GHSRV_EngineCloseState close_state) {
  h->phase = C_DONE;
  h->e->close_state = close_state;
  h->close_due = 1;
}

// Report a CLOSE once, when nothing else is pending.
static int take_close(HC * h, GHSRV_EngineEvent * ev) {
  if (h->close_due && !h->close_told) {
    h->close_told = 1;
    ev->type = GHSRV_ENGINE_EVENT_CLOSE;
    ev->exchange = 1;
    return 1;
  }
  return 0;
}

// The exchange was cut: reported once, and the connection ends aborted.
static void cut(HC * h, GHSRV_EngineEvent * ev) {
  ev->type = GHSRV_ENGINE_EVENT_CANCELLED;
  ev->exchange = 1;
  end_exchange(h, GHSRV_ENGINE_ABORTED);
}

static GHSRV_Result report_head(HC * h, GHSRV_EngineEvent * ev) {
  const GHTTP_Response * r = ghttp_parser_response(h->parser);
  const GHTTP_Headers * hs = ghttp_response_headers_const(r);
  const size_t n = ghttp_headers_count(hs);
  if (n > h->rfields_cap) {
    GHSRV_Field * f = gcu_allocator_realloc(h->e->allocator, h->rfields,
        n * sizeof *f);
    if (f == NULL) {
      return GHSRV_ERR_OOM;
    }
    h->rfields = f;
    h->rfields_cap = n;
  }
  for (size_t i = 0; i < n; i++) {
    GHTTP_Field f;
    (void)ghttp_headers_at(hs, i, &f);
    h->rfields[i].name = f.name;
    h->rfields[i].name_len = f.name_len;
    h->rfields[i].value = f.value;
    h->rfields[i].value_len = f.value_len;
  }
  memset(&h->rhead, 0, sizeof h->rhead);
  h->rhead.status = (uint16_t)ghttp_response_status(r);
  h->rhead.fields = n ? h->rfields : NULL;
  h->rhead.field_count = n;
  if (ghttp_parser_framing(h->parser) == GHTTP_FRAMING_LENGTH) {
    const size_t at = ghttp_headers_find(hs, "Content-Length", 0);
    GHTTP_Field f;
    if (at != GHTTP_HEADERS_NPOS && ghttp_headers_at(hs, at, &f) == GHTTP_OK &&
        f.value_len > 0 && f.value_len <= 19) {
      uint64_t v = 0;
      int ok = 1;
      for (size_t i = 0; i < f.value_len; i++) {
        if (f.value[i] < '0' || f.value[i] > '9') {
          ok = 0;
          break;
        }
        v = v * 10 + (uint64_t)(f.value[i] - '0');
      }
      if (ok) {
        h->rhead.declares_length = 1;
        h->rhead.content_length = v;
      }
    }
  }
  ev->type = GHSRV_ENGINE_EVENT_HEAD;
  ev->exchange = 1;
  ev->response = &h->rhead;
  return GHSRV_OK;
}

// One parser event into one engine event; the input is used up to what the
// parser took. Returns 1 when @p ev was written.
static int run_parser(HC * h, const uint8_t * data, size_t len, size_t * used,
    GHSRV_EngineEvent * ev, GHSRV_Result * result) {
  *used = 0;
  *result = GHSRV_OK;
  while (1) {
    size_t k = 0;
    GHTTP_Event pe = GHTTP_EVENT_NEED_MORE;
    GHTTP_Result r = ghttp_parser_feed(h->parser, data + *used, len - *used, &k,
        &pe);
    if (r != GHTTP_OK) {
      // A response the codec refuses, or one past a limit: the exchange is
      // cut, and the connection is not read again.
      if (r == GHTTP_ERR_OOM) {
        *result = GHSRV_ERR_OOM;
      }
      cut(h, ev);
      *used = len;
      return 1;
    }
    *used += k;
    switch (pe) {
    case GHTTP_EVENT_NEED_MORE:
      return 0;
    case GHTTP_EVENT_HEAD: {
      if (ghttp_parser_upgrade(h->parser) != GHTTP_UPGRADE_NONE) {
        // 101 and the rest: a protocol this engine does not speak.
        cut(h, ev);
        *used = len;
        return 1;
      }
      const int status = ghttp_response_status(ghttp_parser_response(h->parser));
      h->interim = status >= 100 && status < 200;
      if (!h->interim) {
        h->phase = C_RECEIVING;
      }
      GHSRV_Result hr = report_head(h, ev);
      if (hr != GHSRV_OK) {
        *result = hr;
        cut(h, ev);
        *used = len;
      }
      return 1;
    }
    case GHTTP_EVENT_BODY: {
      const void * d = NULL;
      size_t dl = 0;
      ghttp_parser_body(h->parser, &d, &dl);
      if (h->interim) {
        // An interim response has no content.
        continue;
      }
      ev->type = GHSRV_ENGINE_EVENT_BODY;
      ev->exchange = 1;
      ev->data = (const uint8_t *)d;
      ev->len = dl;
      return 1;
    }
    case GHTTP_EVENT_END:
      if (h->interim) {
        h->interim = 0;
        continue;
      }
      ev->type = GHSRV_ENGINE_EVENT_END;
      ev->exchange = 1;
      end_exchange(h, GHSRV_ENGINE_CLOSED);
      // Whatever follows a complete response on a connection that was asked
      // to close is not read.
      *used = len;
      return 1;
    }
  }
}

static GHSRV_Result c_feed(GHSRV_Engine * e, uint64_t now_ms,
    const uint8_t * data, size_t len, size_t * out_consumed,
    GHSRV_EngineEvent * out_event) {
  (void)now_ms;
  HC * h = st(e);
  *out_consumed = 0;
  memset(out_event, 0, sizeof *out_event);
  if (h->phase == C_DONE) {
    // Nothing after the end is read; the close is reported once.
    *out_consumed = len;
    take_close(h, out_event);
    return GHSRV_OK;
  }
  if (h->phase == C_IDLE || h->phase == C_SENDING) {
    // A response before the request is whole: not an answer to anything.
    if (len == 0) {
      return GHSRV_OK;
    }
    cut(h, out_event);
    *out_consumed = len;
    return GHSRV_OK;
  }
  GHSRV_Result r;
  size_t used;
  if (run_parser(h, data, len, &used, out_event, &r)) {
    *out_consumed = used;
    return r;
  }
  *out_consumed = used;
  return GHSRV_OK;
}

static GHSRV_Result c_finish(GHSRV_Engine * e, uint64_t now_ms,
    GHSRV_EngineEvent * out_event) {
  (void)now_ms;
  HC * h = st(e);
  memset(out_event, 0, sizeof *out_event);
  if (h->phase == C_DONE) {
    take_close(h, out_event);
    return GHSRV_OK;
  }
  if (h->phase == C_IDLE) {
    end_exchange(h, GHSRV_ENGINE_CLOSED);
    take_close(h, out_event);
    return GHSRV_OK;
  }
  GHTTP_Event pe = GHTTP_EVENT_NEED_MORE;
  GHTTP_Result r = ghttp_parser_finish(h->parser, &pe);
  if (r == GHTTP_OK && pe == GHTTP_EVENT_END && !h->interim &&
      h->phase == C_RECEIVING) {
    // A response whose content ends with the connection.
    out_event->type = GHSRV_ENGINE_EVENT_END;
    out_event->exchange = 1;
    end_exchange(h, GHSRV_ENGINE_CLOSED);
    return GHSRV_OK;
  }
  // Closed before a whole response: never a complete one.
  cut(h, out_event);
  return GHSRV_OK;
}

static int c_wants_read(const GHSRV_Engine * e) {
  const HC * h = st(e);
  return h->phase == C_AWAITING || h->phase == C_RECEIVING;
}

static const uint8_t * c_output(const GHSRV_Engine * e, size_t * out_len) {
  const HC * h = st(e);
  const size_t total = ghttp_buffer_size(h->out);
  *out_len = total - h->out_off;
  return (const uint8_t *)ghttp_buffer_data(h->out) + h->out_off;
}

static GHSRV_Result c_output_consume(
    GHSRV_Engine * e, uint64_t now_ms, size_t n) {
  (void)now_ms;
  HC * h = st(e);
  const size_t total = ghttp_buffer_size(h->out);
  if (n > total - h->out_off) {
    return GHSRV_ERR_INVALID;
  }
  h->out_off += n;
  if (h->out_off == total) {
    ghttp_buffer_clear(h->out);
    h->out_off = 0;
  }
  return GHSRV_OK;
}

static GHSRV_Result c_tick(GHSRV_Engine * e, uint64_t now_ms,
    GHSRV_EngineEvent * out_event) {
  (void)now_ms;
  HC * h = st(e);
  memset(out_event, 0, sizeof *out_event);
  take_close(h, out_event);
  return GHSRV_OK;
}

static uint64_t c_next_deadline(const GHSRV_Engine * e) {
  const HC * h = st(e);
  // A close not yet reported is due now; nothing else has a time.
  return h->close_due && !h->close_told ? e->now_ms : GHSRV_DEADLINE_NONE;
}

static int is_token(const char * s, size_t n) {
  if (n == 0) {
    return 0;
  }
  for (size_t i = 0; i < n; i++) {
    const unsigned char c = (unsigned char)s[i];
    const int ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') ||
        (c >= 'A' && c <= 'Z') || strchr("!#$%&'*+-.^_`|~", c) != NULL;
    if (!ok) {
      return 0;
    }
  }
  return 1;
}

static int name_is(const GHSRV_Field * f, const char * name) {
  const size_t n = strlen(name);
  if (f->name_len != n) {
    return 0;
  }
  for (size_t i = 0; i < n; i++) {
    char a = f->name[i];
    char b = name[i];
    if (a >= 'A' && a <= 'Z') {
      a = (char)(a - 'A' + 'a');
    }
    if (b >= 'A' && b <= 'Z') {
      b = (char)(b - 'A' + 'a');
    }
    if (a != b) {
      return 0;
    }
  }
  return 1;
}

static char * dup_z(const GHSRV_Allocator * a, const char * s, size_t n) {
  char * p = gcu_allocator_malloc(a, n + 1);
  if (p != NULL) {
    memcpy(p, s, n);
    p[n] = '\0';
  }
  return p;
}

static GHSRV_Result c_request(GHSRV_Engine * e, uint64_t now_ms,
    const GHSRV_RequestHead * head, int end, uint64_t * out_exchange) {
  (void)now_ms;
  HC * h = st(e);
  if (h->shutting || h->phase != C_IDLE) {
    // One exchange, then the connection is done.
    return GHSRV_ERR_REFUSED;
  }
  if (head->protocol_len != 0 || !is_token(head->method, head->method_len)) {
    return GHSRV_ERR_INVALID;
  }
  for (size_t i = 0; i < head->field_count; i++) {
    // The framing and the host are the engine's to write.
    const GHSRV_Field * f = &head->fields[i];
    if (name_is(f, "Host") || name_is(f, "Content-Length") ||
        name_is(f, "Transfer-Encoding") || name_is(f, "Upgrade") ||
        name_is(f, "Expect")) {
      return GHSRV_ERR_INVALID;
    }
  }
  const GHSRV_Allocator * a = e->allocator;
  GHTTP_Request * rq = NULL;
  GHSRV_Result res = GHSRV_ERR_OOM;
  char * method = dup_z(a, head->method, head->method_len);
  char * target = dup_z(a, head->target, head->target_len);
  char * authority = dup_z(a, head->authority, head->authority_len);
  if (method == NULL || target == NULL || authority == NULL ||
      ghttp_request_create(a, &rq) != GHTTP_OK) {
    goto done;
  }
  GHTTP_Result r = ghttp_request_set_method(rq, method);
  if (r == GHTTP_OK) {
    r = ghttp_request_set_target(rq, target);
  }
  GHTTP_Headers * hs = ghttp_request_headers(rq);
  if (r == GHTTP_OK) {
    r = ghttp_headers_add(hs, "Host", authority);
  }
  for (size_t i = 0; r == GHTTP_OK && i < head->field_count; i++) {
    char * n = dup_z(a, head->fields[i].name, head->fields[i].name_len);
    char * v = dup_z(a, head->fields[i].value, head->fields[i].value_len);
    if (n == NULL || v == NULL) {
      r = GHTTP_ERR_OOM;
    } else {
      r = ghttp_headers_add(hs, n, v);
    }
    gcu_allocator_free(a, n);
    gcu_allocator_free(a, v);
  }
  int declared = 0;
  int chunked = 0;
  uint64_t want = 0;
  if (r == GHTTP_OK) {
    if (!end) {
      if (head->declares_length) {
        char num[24];
        char * p = num + sizeof num - 1;
        *p = '\0';
        uint64_t v = head->content_length;
        do {
          *--p = (char)('0' + v % 10);
          v /= 10;
        } while (v != 0);
        r = ghttp_headers_add(hs, "Content-Length", p);
        declared = 1;
        want = head->content_length;
      } else {
        r = ghttp_headers_add(hs, "Transfer-Encoding", "chunked");
        chunked = 1;
      }
    } else if ((head->method_len == 4 && memcmp(head->method, "POST", 4) == 0) ||
               (head->method_len == 3 && memcmp(head->method, "PUT", 3) == 0)) {
      r = ghttp_headers_add(hs, "Content-Length", "0");
    }
  }
  if (r == GHTTP_OK) {
    r = ghttp_write_request_head(h->out, rq);
  }
  if (r == GHTTP_ERR_OOM) {
    res = GHSRV_ERR_OOM;
  } else if (r != GHTTP_OK) {
    res = GHSRV_ERR_INVALID;
  } else {
    (void)ghttp_parser_expect_response_to(h->parser, method);
    h->declared = declared;
    h->want_len = want;
    h->chunked_request = chunked;
    h->sent_len = 0;
    h->phase = end || (declared && want == 0) ? C_AWAITING : C_SENDING;
    if (!end && declared && want == 0) {
      // Nothing is to follow.
      h->declared = 1;
    }
    *out_exchange = 1;
    res = GHSRV_OK;
  }
done:
  ghttp_request_destroy(rq);
  gcu_allocator_free(a, method);
  gcu_allocator_free(a, target);
  gcu_allocator_free(a, authority);
  return res;
}

static GHSRV_Result c_send_body(GHSRV_Engine * e, uint64_t now_ms,
    uint64_t exchange, const uint8_t * data, size_t len, int end,
    size_t * out_accepted) {
  (void)now_ms;
  HC * h = st(e);
  *out_accepted = 0;
  if (exchange != 1 || h->phase != C_SENDING) {
    return GHSRV_ERR_INVALID;
  }
  size_t room = e->limits.output_max_bytes;
  const size_t pending = ghttp_buffer_size(h->out) - h->out_off;
  room = pending >= room ? 0 : room - pending;
  size_t take = len < room ? len : room;
  if (take < len) {
    end = 0;
  }
  if (h->declared) {
    if (take > h->want_len - h->sent_len) {
      return GHSRV_ERR_INVALID;
    }
    if (end && h->sent_len + take != h->want_len) {
      return GHSRV_ERR_INVALID;
    }
  }
  GHTTP_Result r = GHTTP_OK;
  if (take > 0) {
    r = h->chunked_request ? ghttp_write_chunk(h->out, data, take)
                           : ghttp_buffer_append(h->out, data, take);
  }
  if (r == GHTTP_OK && end && h->chunked_request) {
    r = ghttp_write_chunked_end(h->out, NULL);
  }
  if (r != GHTTP_OK) {
    return r == GHTTP_ERR_OOM ? GHSRV_ERR_OOM : GHSRV_ERR_INVALID;
  }
  h->sent_len += take;
  *out_accepted = take;
  if (end || (h->declared && h->sent_len == h->want_len)) {
    h->phase = C_AWAITING;
  }
  return GHSRV_OK;
}

static GHSRV_Result c_send_trailers(GHSRV_Engine * e, uint64_t now_ms,
    uint64_t exchange, const GHSRV_Field * fields, size_t field_count) {
  (void)e;
  (void)now_ms;
  (void)exchange;
  (void)fields;
  (void)field_count;
  return GHSRV_ERR_UNSUPPORTED;
}

// Everything the parser reported is taken at once, so nothing is held back.
static GHSRV_Result c_consume(
    GHSRV_Engine * e, uint64_t now_ms, uint64_t exchange, size_t n) {
  (void)e;
  (void)now_ms;
  (void)n;
  return exchange == 1 ? GHSRV_OK : GHSRV_ERR_INVALID;
}

static GHSRV_Result c_abort(
    GHSRV_Engine * e, uint64_t now_ms, uint64_t exchange) {
  (void)now_ms;
  HC * h = st(e);
  if (exchange != 1) {
    return GHSRV_ERR_INVALID;
  }
  if (h->phase != C_DONE) {
    end_exchange(h, GHSRV_ENGINE_ABORTED);
  }
  return GHSRV_OK;
}

static GHSRV_Result c_shutdown(
    GHSRV_Engine * e, uint64_t now_ms, uint64_t deadline_ms) {
  (void)now_ms;
  (void)deadline_ms;
  HC * h = st(e);
  h->shutting = 1;
  if (h->phase == C_IDLE) {
    end_exchange(h, GHSRV_ENGINE_CLOSED);
  }
  return GHSRV_OK;
}

// What the connection layer asks of a server's engine: nothing of a client's.
static GHSRV_Result c_respond(GHSRV_Engine * e, uint64_t now_ms,
    uint64_t exchange, const GHSRV_ResponseHead * head, int end) {
  (void)e;
  (void)now_ms;
  (void)exchange;
  (void)head;
  (void)end;
  return GHSRV_ERR_INVALID;
}

static unsigned c_request_minor(const GHSRV_Engine * e) {
  (void)e;
  return 1;
}

static size_t c_unread_bound(const GHSRV_Engine * e) {
  (void)e;
  return 0;
}

static GHSRV_Result c_exchange_refused(
    GHSRV_Engine * e, uint64_t now_ms, uint64_t exchange) {
  (void)e;
  (void)now_ms;
  (void)exchange;
  return GHSRV_ERR_INVALID;
}

const GHSRV_EngineOps ghsrv_h1_client_ops = {
    c_start,
    c_stop,
    c_feed,
    c_finish,
    c_wants_read,
    c_output,
    c_output_consume,
    c_tick,
    c_next_deadline,
    c_respond,
    c_request,
    c_send_body,
    c_send_trailers,
    c_consume,
    c_abort,
    c_abort,
    c_shutdown,
    1,
    c_request_minor,
    c_unread_bound,
    c_exchange_refused,
    c_exchange_refused,
    c_exchange_refused,
    NULL,
    NULL,
    NULL,
    NULL,
};
