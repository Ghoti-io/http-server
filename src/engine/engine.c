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
 * The engine entry points: everything every protocol shares, then the
 * protocol's table.
 *
 * Each entry point checks, in this order: the engine and, for a call only one
 * role may make, the role; then its other arguments and the time. Only a call
 * that passes every check keeps its time and reaches the protocol.
 */

#include <ghoti.io/http-server/macros.h>

#include "engine_internal.h"
#include "../message/message_internal.h"

#include <ghoti.io/cutil/allocator.h>

#include <string.h>

const GHSRV_EngineOps * ghsrv_engine_ops_for(
    GHSRV_Role role, GHSRV_EngineKind kind) {
  switch (kind) {
  case GHSRV_ENGINE_HTTP1:
    // The HTTP/1.1 client is built for its one user, the revocation
    // fetcher.
    return role == GHSRV_ROLE_SERVER ? &ghsrv_h1_server_ops
                                     : &ghsrv_h1_client_ops;
  case GHSRV_ENGINE_HTTP2:
    return role == GHSRV_ROLE_SERVER ? &ghsrv_h2_server_ops : NULL;
  }
  return NULL;
}

static int role_is_valid(GHSRV_Role role) {
  return role == GHSRV_ROLE_SERVER || role == GHSRV_ROLE_CLIENT;
}

static int kind_is_valid(GHSRV_EngineKind kind) {
  return kind == GHSRV_ENGINE_HTTP1 || kind == GHSRV_ENGINE_HTTP2;
}

// The clock never goes back, and stays where a deadline cannot wrap.
static int time_is_valid(const GHSRV_Engine * engine, uint64_t now_ms) {
  return now_ms >= engine->now_ms && now_ms <= GHSRV_TIME_MAX;
}

// Bytes with a length: NULL only when there are none.
static int bytes_are_valid(const void * bytes, size_t len) {
  return bytes != NULL || len == 0;
}

static int text_is_set(const char * text, size_t len) {
  return text != NULL && len != 0;
}

static int fields_are_valid(const GHSRV_Field * fields, size_t count) {
  if (fields == NULL) {
    return count == 0;
  }
  for (size_t i = 0; i < count; i++) {
    if (!text_is_set(fields[i].name, fields[i].name_len) ||
        !bytes_are_valid(fields[i].value, fields[i].value_len)) {
      return 0;
    }
  }
  return 1;
}

// 0 is no exchange, and an HTTP/2 exchange is a stream identifier, which has
// 31 bits. Whether the engine knows the exchange is the protocol's to say.
static int exchange_is_valid(const GHSRV_Engine * engine, uint64_t exchange) {
  if (exchange == 0) {
    return 0;
  }
  return engine->kind != GHSRV_ENGINE_HTTP2 || exchange <= GHSRV_H2_STREAM_MAX;
}

// What a request head carries depends on its form (RFC 9110 section 7.1,
// RFC 9113 sections 8.3.1 and 8.5, RFC 8441 section 4).
static int request_head_is_valid(
    const GHSRV_Engine * engine, const GHSRV_RequestHead * head) {
  if (!text_is_set(head->method, head->method_len) ||
      !text_is_set(head->authority, head->authority_len) ||
      !bytes_are_valid(head->scheme, head->scheme_len) ||
      !bytes_are_valid(head->target, head->target_len) ||
      !bytes_are_valid(head->protocol, head->protocol_len) ||
      !fields_are_valid(head->fields, head->field_count)) {
    return 0;
  }
  // Methods are case-sensitive (RFC 9110 section 9.1).
  const int connect = head->method_len == 7 &&
      memcmp(head->method, "CONNECT", 7) == 0;
  const int scheme_and_target = head->scheme_len != 0 && head->target_len != 0;
  if (head->protocol_len != 0) {
    // Extended CONNECT exists only in HTTP/2, and carries both.
    return connect && engine->kind == GHSRV_ENGINE_HTTP2 && scheme_and_target;
  }
  if (connect) {
    // CONNECT names only the authority it connects to.
    return head->scheme_len == 0 && head->target_len == 0;
  }
  return scheme_and_target;
}

static int response_head_is_valid(
    const GHSRV_Engine * engine, const GHSRV_ResponseHead * head, int end) {
  if (head->status < 100 || head->status > 599) {
    return 0;
  }
  const int interim = head->status < 200;
  // An interim response is always followed by the final one.
  if (interim && end) {
    return 0;
  }
  // HTTP/2 has no 101 (RFC 9113 section 8.6).
  if (head->status == 101 && engine->kind == GHSRV_ENGINE_HTTP2) {
    return 0;
  }
  return fields_are_valid(head->fields, head->field_count);
}

GHSRV_Result ghsrv_engine_create_with(GHSRV_Role role, GHSRV_EngineKind kind,
    const GHSRV_EngineOps * ops, const GHSRV_Limits * limits,
    const GHSRV_Timeouts * timeouts, uint64_t now_ms,
    const GHSRV_Allocator * allocator, GHSRV_Engine ** out_engine) {
  return ghsrv_engine_create_ws(role, kind, ops, limits, timeouts, now_ms,
      allocator, 0, out_engine);
}

GHSRV_Result ghsrv_engine_create_ws(GHSRV_Role role, GHSRV_EngineKind kind,
    const GHSRV_EngineOps * ops, const GHSRV_Limits * limits,
    const GHSRV_Timeouts * timeouts, uint64_t now_ms,
    const GHSRV_Allocator * allocator, int ws_enabled,
    GHSRV_Engine ** out_engine) {
  if (out_engine == NULL || !role_is_valid(role) || !kind_is_valid(kind) ||
      now_ms > GHSRV_TIME_MAX) {
    return GHSRV_ERR_INVALID;
  }
  GHSRV_Limits l;
  GHSRV_Timeouts t;
  if (limits == NULL) {
    ghsrv_limits_default(&l);
  } else if (ghsrv_limits_validate(limits) != GHSRV_OK) {
    return GHSRV_ERR_INVALID;
  } else {
    l = *limits;
  }
  if (timeouts == NULL) {
    ghsrv_timeouts_default(&t);
  } else if (ghsrv_timeouts_validate(timeouts) != GHSRV_OK) {
    return GHSRV_ERR_INVALID;
  } else {
    t = *timeouts;
  }
  if (allocator == NULL) {
    allocator = ghsrv_allocator_default();
  }
  GHSRV_Engine * e = gcu_allocator_calloc(allocator, 1, sizeof *e);
  if (e == NULL) {
    return GHSRV_ERR_OOM;
  }
  e->role = role;
  e->kind = kind;
  e->limits = l;
  e->timeouts = t;
  e->start_ms = now_ms;
  e->now_ms = now_ms;
  e->allocator = allocator;
  e->ops = ops;
  e->ws_enabled = ws_enabled != 0;
  e->state = NULL;
  e->close_state = GHSRV_ENGINE_OPEN;
  e->stats.size = sizeof e->stats;
  e->has_wall_clock = 0;
  e->wall_clock_s = 0;
  e->internal_errors = 0;
  if (e->ops != NULL) {
    GHSRV_Result r = e->ops->start(e);
    if (r != GHSRV_OK) {
      gcu_allocator_free(allocator, e);
      return r;
    }
  }
  *out_engine = e;
  return GHSRV_OK;
}

GHSRV_Result ghsrv_engine_create(GHSRV_Role role, GHSRV_EngineKind kind,
    const GHSRV_Limits * limits, const GHSRV_Timeouts * timeouts,
    uint64_t now_ms, const GHSRV_Allocator * allocator,
    GHSRV_Engine ** out_engine) {
  // An invalid kind finds no table; create_with refuses it anyway.
  const GHSRV_EngineOps * ops = kind_is_valid(kind) && role_is_valid(role)
      ? ghsrv_engine_ops_for(role, kind)
      : NULL;
  return ghsrv_engine_create_with(role, kind, ops, limits, timeouts, now_ms,
      allocator, out_engine);
}

void ghsrv_engine_destroy(GHSRV_Engine * engine) {
  if (engine == NULL) {
    return;
  }
  if (engine->ops != NULL) {
    engine->ops->stop(engine);
  }
  gcu_allocator_free(engine->allocator, engine);
}

GHSRV_EngineCloseState ghsrv_engine_close_state(
    const GHSRV_Engine * engine) {
  return engine == NULL ? GHSRV_ENGINE_ABORTED : engine->close_state;
}

void ghsrv_engine_hold_input(GHSRV_Engine * engine, uint64_t now_ms, int hold) {
  if (engine == NULL || engine->ops == NULL || (engine->input_held != 0) == (hold != 0)) {
    return;
  }
  engine->input_held = hold != 0;
  if (now_ms < engine->now_ms) {
    now_ms = engine->now_ms;
  }
  if (engine->ops->hold_input != NULL) {
    engine->ops->hold_input(engine, now_ms, hold);
  }
}

GHSRV_Result ghsrv_engine_set_secure(GHSRV_Engine * engine, int secure) {
  if (engine == NULL) {
    return GHSRV_ERR_INVALID;
  }
  engine->secure = secure != 0;
  return GHSRV_OK;
}

void ghsrv_engine_set_hsts(GHSRV_Engine * engine, const char * value) {
  engine->hsts = value != NULL && value[0] != '\0' ? value : NULL;
}

void ghsrv_engine_set_head_check(
    GHSRV_Engine * engine, GHSRV_HeadCheckFn check, void * user) {
  engine->head_check = check;
  engine->head_check_user = user;
}

GHSRV_Result ghsrv_engine_set_wall_clock(
    GHSRV_Engine * engine, int64_t unix_seconds) {
  if (engine == NULL || unix_seconds < GHSRV_DATE_MIN ||
      unix_seconds > GHSRV_DATE_MAX) {
    return GHSRV_ERR_INVALID;
  }
  engine->has_wall_clock = 1;
  engine->wall_clock_s = unix_seconds;
  return GHSRV_OK;
}

uint64_t ghsrv_engine_internal_errors(const GHSRV_Engine * engine) {
  return engine == NULL ? 0 : engine->internal_errors;
}

void ghsrv_engine_stats(
    const GHSRV_Engine * engine, GHSRV_EngineStats * out_stats) {
  if (out_stats == NULL) {
    return;
  }
  if (engine == NULL) {
    memset(out_stats, 0, sizeof *out_stats);
  } else {
    *out_stats = engine->stats;
    out_stats->internal_errors = engine->internal_errors;
    if (engine->ops != NULL && engine->ops->add_stats != NULL) {
      engine->ops->add_stats(engine, out_stats);
    }
  }
  out_stats->size = sizeof *out_stats;
}

void ghsrv_engine_end(const GHSRV_Engine * engine, GHSRV_EngineEnd * out_end) {
  if (out_end == NULL) {
    return;
  }
  if (engine == NULL) {
    memset(out_end, 0, sizeof *out_end);
  } else {
    *out_end = engine->end;
  }
}

// ---- What an engine counts --------------------------------------------------

void ghsrv_engine_count_refusal(
    GHSRV_Engine * engine, GHSRV_RefusalCause cause) {
  engine->stats.refusals[cause]++;
}

void ghsrv_engine_count_response(GHSRV_Engine * engine, unsigned status) {
  if (status >= 200 && status < 600) {
    engine->stats.responses[status / 100]++;
  }
}

void ghsrv_engine_count_timeout(
    GHSRV_Engine * engine, GHSRV_TimeoutKind which) {
  engine->stats.timeouts[which]++;
}

// Whether nothing has gone wrong yet: what ended the connection in order may
// still give way to what stopped it from ending so.
static int end_is_orderly(GHSRV_ConnectionCause cause) {
  return cause == GHSRV_CONNECTION_NONE || cause == GHSRV_CONNECTION_DRAIN ||
      cause == GHSRV_CONNECTION_PEER_CLOSED ||
      cause == GHSRV_CONNECTION_GOAWAY_RECEIVED;
}

// An idle connection's time is an orderly end too.
static int was_orderly(const GHSRV_EngineEnd * end) {
  return end_is_orderly(end->cause) ||
      (end->cause == GHSRV_CONNECTION_TIMEOUT &&
          (end->timeout == GHSRV_TIMEOUT_H1_IDLE ||
              end->timeout == GHSRV_TIMEOUT_H2_IDLE));
}

static int note_end(GHSRV_Engine * e, GHSRV_ConnectionCause cause) {
  if (!was_orderly(&e->end) ||
      (e->end.cause != GHSRV_CONNECTION_NONE && end_is_orderly(cause))) {
    return 0;
  }
  const uint16_t status = e->end.status;
  memset(&e->end, 0, sizeof e->end);
  e->end.cause = cause;
  e->end.status = status;
  return 1;
}

void ghsrv_engine_note_end(
    GHSRV_Engine * engine, GHSRV_ConnectionCause cause) {
  (void)note_end(engine, cause);
}

void ghsrv_engine_note_timeout(
    GHSRV_Engine * engine, GHSRV_TimeoutKind which) {
  if (which == GHSRV_TIMEOUT_LINGER) {
    // The end of an end that had its cause.
    return;
  }
  if (which == GHSRV_TIMEOUT_DRAIN) {
    (void)note_end(engine, GHSRV_CONNECTION_STOPPED_AT_DEADLINE);
  } else if (note_end(engine, GHSRV_CONNECTION_TIMEOUT)) {
    engine->end.timeout = which;
  }
}

void ghsrv_engine_note_limit(GHSRV_Engine * engine, GHSRV_LimitKind which) {
  if (note_end(engine, GHSRV_CONNECTION_LIMIT)) {
    engine->end.limit = which;
  }
}

void ghsrv_engine_note_refusal(
    GHSRV_Engine * engine, GHSRV_RefusalCause cause) {
  GHSRV_ConnectionCause end = GHSRV_CONNECTION_REFUSED;
  GHSRV_LimitKind limit = GHSRV_LIMIT_NONE;
  switch (cause) {
  case GHSRV_REFUSE_MALFORMED:
  case GHSRV_REFUSE_VERSION:
  case GHSRV_REFUSE_TRANSFER_CODING:
    end = GHSRV_CONNECTION_CODEC_ERROR;
    break;
  case GHSRV_REFUSE_TARGET:
    limit = GHSRV_LIMIT_TARGET;
    break;
  case GHSRV_REFUSE_METHOD:
    limit = GHSRV_LIMIT_METHOD;
    break;
  case GHSRV_REFUSE_FIELDS:
    limit = GHSRV_LIMIT_FIELD_SECTION;
    break;
  case GHSRV_REFUSE_BODY:
    limit = GHSRV_LIMIT_BODY_MAX_BYTES;
    break;
  case GHSRV_REFUSE_CHUNK_LINE:
    limit = GHSRV_LIMIT_CHUNK_LINE;
    break;
  case GHSRV_REFUSE_TRAILERS:
    limit = GHSRV_LIMIT_TRAILER_SECTION;
    break;
  case GHSRV_REFUSE_OUT_OF_MEMORY:
    end = GHSRV_CONNECTION_OUT_OF_MEMORY;
    break;
  case GHSRV_REFUSE_INTERNAL:
    end = GHSRV_CONNECTION_INTERNAL;
    break;
  case GHSRV_REFUSE_DRAINING:
    end = GHSRV_CONNECTION_DRAIN;
    break;
  case GHSRV_REFUSE_OVER_BUDGET:
  case GHSRV_REFUSE_MISDIRECTED:
  case GHSRV_REFUSE_EXPECTATION:
  case GHSRV_REFUSE_CONNECT_PROTOCOL:
  case GHSRV_REFUSE_TOO_EARLY:
    break;
  }
  if (limit != GHSRV_LIMIT_NONE) {
    end = GHSRV_CONNECTION_LIMIT;
  }
  if (note_end(engine, end)) {
    engine->end.limit = limit;
    engine->end.refusal = cause;
  }
}

void ghsrv_engine_end_cancels(const GHSRV_EngineEnd * end,
    GHSRV_CancelCause * cause, GHSRV_TimeoutKind * timeout) {
  *cause = GHSRV_CANCEL_CONNECTION_LOST;
  *timeout = 0;
  switch (end->cause) {
  case GHSRV_CONNECTION_STOPPED_AT_DEADLINE:
    *cause = GHSRV_CANCEL_DRAIN_DEADLINE;
    *timeout = GHSRV_TIMEOUT_DRAIN;
    break;
  case GHSRV_CONNECTION_TIMEOUT:
    // An idle connection had no exchange: one it has now is lost with what
    // ended the connection since.
    if (end->timeout != GHSRV_TIMEOUT_H1_IDLE &&
        end->timeout != GHSRV_TIMEOUT_H2_IDLE) {
      *cause = GHSRV_CANCEL_TIMEOUT;
      *timeout = end->timeout;
    }
    break;
  case GHSRV_CONNECTION_CODEC_ERROR:
  case GHSRV_CONNECTION_LIMIT:
  case GHSRV_CONNECTION_RENEGOTIATION:
    *cause = GHSRV_CANCEL_CODEC_ERROR;
    break;
  case GHSRV_CONNECTION_INTERNAL:
  case GHSRV_CONNECTION_OUT_OF_MEMORY:
    *cause = GHSRV_CANCEL_ENGINE_FAILURE;
    break;
  default:
    break;
  }
}

void ghsrv_engine_set_refused(
    GHSRV_Engine * engine, GHSRV_RefusedFn fn, void * user) {
  engine->refused = fn;
  engine->refused_user = user;
}

GHSRV_Role ghsrv_engine_role(const GHSRV_Engine * engine) {
  return engine == NULL ? (GHSRV_Role)0 : engine->role;
}

GHSRV_EngineKind ghsrv_engine_kind(const GHSRV_Engine * engine) {
  return engine == NULL ? (GHSRV_EngineKind)0 : engine->kind;
}

// The time a protocol is told is kept only if the protocol takes the call:
// one it refuses for any reason (an unknown exchange, a head it will not
// send, no memory) leaves the kept time as it was, so a later call at an
// earlier time than the refused one is still in order. The protocol sees the
// new time while it runs, as its timers read it from the engine.
static GHSRV_Result keep_time_if_taken(
    GHSRV_Engine * engine, uint64_t before, GHSRV_Result r) {
  if (r != GHSRV_OK) {
    engine->now_ms = before;
  }
  return r;
}

GHSRV_Result ghsrv_engine_feed(GHSRV_Engine * engine, uint64_t now_ms,
    const void * data, size_t len, size_t * out_consumed,
    GHSRV_EngineEvent * out_event) {
  if (engine == NULL || !bytes_are_valid(data, len) || out_consumed == NULL ||
      out_event == NULL || !time_is_valid(engine, now_ms)) {
    return GHSRV_ERR_INVALID;
  }
  if (engine->ops == NULL) {
    return GHSRV_ERR_UNSUPPORTED;
  }
  const uint64_t before = engine->now_ms;
  engine->now_ms = now_ms;
  GHSRV_Result r = engine->ops->feed(
      engine, now_ms, (const uint8_t *)data, len, out_consumed, out_event);
  return keep_time_if_taken(engine, before, r);
}

GHSRV_Result ghsrv_engine_finish(
    GHSRV_Engine * engine, uint64_t now_ms, GHSRV_EngineEvent * out_event) {
  if (engine == NULL || out_event == NULL || !time_is_valid(engine, now_ms)) {
    return GHSRV_ERR_INVALID;
  }
  if (engine->ops == NULL) {
    return GHSRV_ERR_UNSUPPORTED;
  }
  const uint64_t before = engine->now_ms;
  engine->now_ms = now_ms;
  GHSRV_Result r = engine->ops->finish(engine, now_ms, out_event);
  return keep_time_if_taken(engine, before, r);
}

int ghsrv_engine_wants_read(const GHSRV_Engine * engine) {
  if (engine == NULL || engine->ops == NULL) {
    return 0;
  }
  return engine->ops->wants_read(engine);
}

const uint8_t * ghsrv_engine_output(
    const GHSRV_Engine * engine, size_t * out_len) {
  size_t ignored;
  if (out_len == NULL) {
    out_len = &ignored;
  }
  if (engine == NULL || engine->ops == NULL) {
    *out_len = 0;
    return NULL;
  }
  return engine->ops->output(engine, out_len);
}

GHSRV_Result ghsrv_engine_output_consume(
    GHSRV_Engine * engine, uint64_t now_ms, size_t n) {
  if (engine == NULL || !time_is_valid(engine, now_ms)) {
    return GHSRV_ERR_INVALID;
  }
  if (engine->ops == NULL) {
    // Nothing is ever waiting, so only "none of it" can be true.
    if (n != 0) {
      return GHSRV_ERR_INVALID;
    }
    engine->now_ms = now_ms;
    return GHSRV_OK;
  }
  // More than is waiting is refused here, before the time is kept.
  size_t waiting = 0;
  (void)engine->ops->output(engine, &waiting);
  if (n > waiting) {
    return GHSRV_ERR_INVALID;
  }
  const uint64_t before = engine->now_ms;
  engine->now_ms = now_ms;
  GHSRV_Result r = engine->ops->output_consume(engine, now_ms, n);
  return keep_time_if_taken(engine, before, r);
}

GHSRV_Result ghsrv_engine_tick(
    GHSRV_Engine * engine, uint64_t now_ms, GHSRV_EngineEvent * out_event) {
  if (engine == NULL || out_event == NULL || !time_is_valid(engine, now_ms)) {
    return GHSRV_ERR_INVALID;
  }
  if (engine->ops == NULL) {
    return GHSRV_ERR_UNSUPPORTED;
  }
  const uint64_t before = engine->now_ms;
  engine->now_ms = now_ms;
  GHSRV_Result r = engine->ops->tick(engine, now_ms, out_event);
  return keep_time_if_taken(engine, before, r);
}

uint64_t ghsrv_engine_next_deadline(const GHSRV_Engine * engine) {
  if (engine == NULL || engine->ops == NULL) {
    return GHSRV_DEADLINE_NONE;
  }
  return engine->ops->next_deadline(engine);
}

GHSRV_Result ghsrv_engine_respond(GHSRV_Engine * engine, uint64_t now_ms,
    uint64_t exchange, const GHSRV_ResponseHead * head, int end) {
  // The role first: a client has no response to send, whatever else is
  // wrong with the call.
  if (engine == NULL || engine->role != GHSRV_ROLE_SERVER) {
    return GHSRV_ERR_INVALID;
  }
  if (!exchange_is_valid(engine, exchange) || head == NULL ||
      !response_head_is_valid(engine, head, end) ||
      !time_is_valid(engine, now_ms)) {
    return GHSRV_ERR_INVALID;
  }
  if (engine->ops == NULL) {
    return GHSRV_ERR_UNSUPPORTED;
  }
  const uint64_t before = engine->now_ms;
  engine->now_ms = now_ms;
  GHSRV_Result r =
      engine->ops->respond(engine, now_ms, exchange, head, end);
  return keep_time_if_taken(engine, before, r);
}

GHSRV_Result ghsrv_engine_request(GHSRV_Engine * engine, uint64_t now_ms,
    const GHSRV_RequestHead * head, int end, uint64_t * out_exchange) {
  // The role first: a server starts no exchange, whatever else is wrong with
  // the call.
  if (engine == NULL || engine->role != GHSRV_ROLE_CLIENT) {
    return GHSRV_ERR_INVALID;
  }
  if (head == NULL || out_exchange == NULL ||
      !request_head_is_valid(engine, head) ||
      !time_is_valid(engine, now_ms)) {
    return GHSRV_ERR_INVALID;
  }
  if (engine->ops == NULL) {
    return GHSRV_ERR_UNSUPPORTED;
  }
  const uint64_t before = engine->now_ms;
  engine->now_ms = now_ms;
  GHSRV_Result r =
      engine->ops->request(engine, now_ms, head, end, out_exchange);
  return keep_time_if_taken(engine, before, r);
}

GHSRV_Result ghsrv_engine_send_body(GHSRV_Engine * engine, uint64_t now_ms,
    uint64_t exchange, const void * data, size_t len, int end,
    size_t * out_accepted) {
  if (engine == NULL || !exchange_is_valid(engine, exchange) ||
      !bytes_are_valid(data, len) || out_accepted == NULL ||
      !time_is_valid(engine, now_ms)) {
    return GHSRV_ERR_INVALID;
  }
  if (engine->ops == NULL) {
    return GHSRV_ERR_UNSUPPORTED;
  }
  const uint64_t before = engine->now_ms;
  engine->now_ms = now_ms;
  GHSRV_Result r = engine->ops->send_body(engine, now_ms, exchange,
      (const uint8_t *)data, len, end, out_accepted);
  return keep_time_if_taken(engine, before, r);
}

GHSRV_Result ghsrv_engine_send_trailers(GHSRV_Engine * engine,
    uint64_t now_ms, uint64_t exchange, const GHSRV_Field * fields,
    size_t field_count) {
  if (engine == NULL || !exchange_is_valid(engine, exchange) ||
      !fields_are_valid(fields, field_count) ||
      !time_is_valid(engine, now_ms)) {
    return GHSRV_ERR_INVALID;
  }
  if (engine->ops == NULL) {
    return GHSRV_ERR_UNSUPPORTED;
  }
  const uint64_t before = engine->now_ms;
  engine->now_ms = now_ms;
  GHSRV_Result r = engine->ops->send_trailers(
      engine, now_ms, exchange, fields, field_count);
  return keep_time_if_taken(engine, before, r);
}

GHSRV_Result ghsrv_engine_consume(GHSRV_Engine * engine, uint64_t now_ms,
    uint64_t exchange, size_t n) {
  if (engine == NULL || !exchange_is_valid(engine, exchange) ||
      !time_is_valid(engine, now_ms)) {
    return GHSRV_ERR_INVALID;
  }
  if (engine->ops == NULL) {
    return GHSRV_ERR_UNSUPPORTED;
  }
  const uint64_t before = engine->now_ms;
  engine->now_ms = now_ms;
  GHSRV_Result r = engine->ops->consume(engine, now_ms, exchange, n);
  return keep_time_if_taken(engine, before, r);
}

GHSRV_Result ghsrv_engine_abort(
    GHSRV_Engine * engine, uint64_t now_ms, uint64_t exchange) {
  if (engine == NULL || !exchange_is_valid(engine, exchange) ||
      !time_is_valid(engine, now_ms)) {
    return GHSRV_ERR_INVALID;
  }
  if (engine->ops == NULL) {
    return GHSRV_ERR_UNSUPPORTED;
  }
  const uint64_t before = engine->now_ms;
  engine->now_ms = now_ms;
  GHSRV_Result r = engine->ops->abort(engine, now_ms, exchange);
  return keep_time_if_taken(engine, before, r);
}

GHSRV_Result ghsrv_engine_fail(
    GHSRV_Engine * engine, uint64_t now_ms, uint64_t exchange) {
  if (engine == NULL || !exchange_is_valid(engine, exchange) ||
      !time_is_valid(engine, now_ms)) {
    return GHSRV_ERR_INVALID;
  }
  if (engine->ops == NULL) {
    return GHSRV_ERR_UNSUPPORTED;
  }
  const uint64_t before = engine->now_ms;
  engine->now_ms = now_ms;
  GHSRV_Result r = engine->ops->fail(engine, now_ms, exchange);
  return keep_time_if_taken(engine, before, r);
}

GHSRV_Result ghsrv_engine_shutdown(
    GHSRV_Engine * engine, uint64_t now_ms, uint64_t deadline_ms) {
  // A drain always ends.
  if (engine == NULL || deadline_ms == GHSRV_DEADLINE_NONE ||
      !time_is_valid(engine, now_ms)) {
    return GHSRV_ERR_INVALID;
  }
  if (engine->ops == NULL) {
    return GHSRV_ERR_UNSUPPORTED;
  }
  const uint64_t before = engine->now_ms;
  engine->now_ms = now_ms;
  GHSRV_Result r = engine->ops->shutdown(engine, now_ms, deadline_ms);
  return keep_time_if_taken(engine, before, r);
}
