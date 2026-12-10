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
 */

#include <ghoti.io/http-server/macros.h>

#include "engine_internal.h"

#include <ghoti.io/cutil/allocator.h>

const GHSRV_EngineOps * ghsrv_engine_ops_for(GHSRV_EngineKind kind) {
  switch (kind) {
  case GHSRV_ENGINE_HTTP1:
  case GHSRV_ENGINE_HTTP2:
    // Neither protocol is built yet.
    return NULL;
  }
  return NULL;
}

static int role_is_valid(GHSRV_Role role) {
  return role == GHSRV_ROLE_SERVER || role == GHSRV_ROLE_CLIENT;
}

static int kind_is_valid(GHSRV_EngineKind kind) {
  return kind == GHSRV_ENGINE_HTTP1 || kind == GHSRV_ENGINE_HTTP2;
}

static int fields_are_valid(const GHSRV_Field * fields, size_t count) {
  return fields != NULL || count == 0;
}

GHSRV_Result ghsrv_engine_create(GHSRV_Role role, GHSRV_EngineKind kind,
    const GHSRV_Limits * limits, const GHSRV_Timeouts * timeouts,
    uint64_t now_ms, const GHSRV_Allocator * allocator, GHSRV_Engine ** out) {
  if (out == NULL || !role_is_valid(role) || !kind_is_valid(kind)) {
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
  e->allocator = allocator;
  e->ops = ghsrv_engine_ops_for(kind);
  e->state = NULL;
  if (e->ops != NULL) {
    GHSRV_Result r = e->ops->start(e);
    if (r != GHSRV_OK) {
      gcu_allocator_free(allocator, e);
      return r;
    }
  }
  *out = e;
  return GHSRV_OK;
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

GHSRV_Role ghsrv_engine_role(const GHSRV_Engine * engine) {
  return engine == NULL ? (GHSRV_Role)0 : engine->role;
}

GHSRV_EngineKind ghsrv_engine_kind(const GHSRV_Engine * engine) {
  return engine == NULL ? (GHSRV_EngineKind)0 : engine->kind;
}

GHSRV_Result ghsrv_engine_feed(GHSRV_Engine * engine, uint64_t now_ms,
    const void * data, size_t len, size_t * consumed,
    GHSRV_EngineEvent * event) {
  if (engine == NULL || (data == NULL && len != 0) || consumed == NULL ||
      event == NULL) {
    return GHSRV_ERR_INVALID;
  }
  if (engine->ops == NULL) {
    return GHSRV_ERR_UNSUPPORTED;
  }
  return engine->ops->feed(
      engine, now_ms, (const uint8_t *)data, len, consumed, event);
}

GHSRV_Result ghsrv_engine_finish(
    GHSRV_Engine * engine, uint64_t now_ms, GHSRV_EngineEvent * event) {
  if (engine == NULL || event == NULL) {
    return GHSRV_ERR_INVALID;
  }
  if (engine->ops == NULL) {
    return GHSRV_ERR_UNSUPPORTED;
  }
  return engine->ops->finish(engine, now_ms, event);
}

int ghsrv_engine_wants_read(const GHSRV_Engine * engine) {
  if (engine == NULL || engine->ops == NULL) {
    return 0;
  }
  return engine->ops->wants_read(engine);
}

const uint8_t * ghsrv_engine_output(const GHSRV_Engine * engine, size_t * len) {
  if (engine == NULL || engine->ops == NULL) {
    if (len != NULL) {
      *len = 0;
    }
    return NULL;
  }
  return engine->ops->output(engine, len);
}

GHSRV_Result ghsrv_engine_output_consume(GHSRV_Engine * engine, size_t n) {
  if (engine == NULL) {
    return GHSRV_ERR_INVALID;
  }
  if (engine->ops == NULL) {
    // Nothing is ever waiting, so only "none of it" can be true.
    return n == 0 ? GHSRV_OK : GHSRV_ERR_INVALID;
  }
  return engine->ops->output_consume(engine, n);
}

GHSRV_Result ghsrv_engine_tick(
    GHSRV_Engine * engine, uint64_t now_ms, GHSRV_EngineEvent * event) {
  if (engine == NULL || event == NULL) {
    return GHSRV_ERR_INVALID;
  }
  if (engine->ops == NULL) {
    return GHSRV_ERR_UNSUPPORTED;
  }
  return engine->ops->tick(engine, now_ms, event);
}

uint64_t ghsrv_engine_next_deadline(const GHSRV_Engine * engine) {
  if (engine == NULL || engine->ops == NULL) {
    return GHSRV_DEADLINE_NONE;
  }
  return engine->ops->next_deadline(engine);
}

GHSRV_Result ghsrv_engine_respond(GHSRV_Engine * engine, uint64_t exchange,
    const GHSRV_ResponseHead * head, int end) {
  // The role first: a client has no response to send, whatever else is
  // wrong with the call.
  if (engine == NULL || engine->role != GHSRV_ROLE_SERVER) {
    return GHSRV_ERR_INVALID;
  }
  if (exchange == 0 || head == NULL || head->status < 100 ||
      head->status > 599 ||
      !fields_are_valid(head->fields, head->field_count)) {
    return GHSRV_ERR_INVALID;
  }
  if (engine->ops == NULL) {
    return GHSRV_ERR_UNSUPPORTED;
  }
  return engine->ops->respond(engine, exchange, head, end);
}

static int text_is_set(const char * text, size_t len) {
  return text != NULL && len != 0;
}

GHSRV_Result ghsrv_engine_request(GHSRV_Engine * engine,
    const GHSRV_RequestHead * head, int end, uint64_t * exchange) {
  // The role first: a server starts no exchange, whatever else is wrong with
  // the call.
  if (engine == NULL || engine->role != GHSRV_ROLE_CLIENT) {
    return GHSRV_ERR_INVALID;
  }
  if (head == NULL || exchange == NULL ||
      !text_is_set(head->method, head->method_len) ||
      !text_is_set(head->scheme, head->scheme_len) ||
      !text_is_set(head->authority, head->authority_len) ||
      !text_is_set(head->target, head->target_len) ||
      !fields_are_valid(head->fields, head->field_count)) {
    return GHSRV_ERR_INVALID;
  }
  if (engine->ops == NULL) {
    return GHSRV_ERR_UNSUPPORTED;
  }
  return engine->ops->request(engine, head, end, exchange);
}

GHSRV_Result ghsrv_engine_send_body(GHSRV_Engine * engine, uint64_t exchange,
    const void * data, size_t len, int end, size_t * accepted) {
  if (engine == NULL || exchange == 0 || (data == NULL && len != 0) ||
      accepted == NULL) {
    return GHSRV_ERR_INVALID;
  }
  if (engine->ops == NULL) {
    return GHSRV_ERR_UNSUPPORTED;
  }
  return engine->ops->send_body(
      engine, exchange, (const uint8_t *)data, len, end, accepted);
}

GHSRV_Result ghsrv_engine_send_trailers(GHSRV_Engine * engine,
    uint64_t exchange, const GHSRV_Field * fields, size_t field_count) {
  if (engine == NULL || exchange == 0 ||
      !fields_are_valid(fields, field_count)) {
    return GHSRV_ERR_INVALID;
  }
  if (engine->ops == NULL) {
    return GHSRV_ERR_UNSUPPORTED;
  }
  return engine->ops->send_trailers(engine, exchange, fields, field_count);
}

GHSRV_Result ghsrv_engine_consume(
    GHSRV_Engine * engine, uint64_t exchange, size_t n) {
  if (engine == NULL || exchange == 0) {
    return GHSRV_ERR_INVALID;
  }
  if (engine->ops == NULL) {
    return GHSRV_ERR_UNSUPPORTED;
  }
  return engine->ops->consume(engine, exchange, n);
}

GHSRV_Result ghsrv_engine_abort(GHSRV_Engine * engine, uint64_t exchange) {
  if (engine == NULL || exchange == 0) {
    return GHSRV_ERR_INVALID;
  }
  if (engine->ops == NULL) {
    return GHSRV_ERR_UNSUPPORTED;
  }
  return engine->ops->abort(engine, exchange);
}

GHSRV_Result ghsrv_engine_shutdown(GHSRV_Engine * engine) {
  if (engine == NULL) {
    return GHSRV_ERR_INVALID;
  }
  if (engine->ops == NULL) {
    return GHSRV_ERR_UNSUPPORTED;
  }
  return engine->ops->shutdown(engine);
}
