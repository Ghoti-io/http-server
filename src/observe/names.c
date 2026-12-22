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
 * The names of what a report says, for whoever writes one out.
 *
 * Each is a switch with no default, so that the compiler names a value added
 * to an enumeration and not given a name here.
 */

#include <ghoti.io/http-server/report.h>

#include <ghoti.io/http-server/limits.h>

// What a value that is none of its enumeration's is called.
#define UNNAMED "unknown"

const char * ghsrv_request_outcome_name(GHSRV_RequestOutcome value) {
  switch (value) {
  case GHSRV_REQUEST_COMPLETE:
    return "complete";
  case GHSRV_REQUEST_FAILED_ANSWERED:
    return "failed_answered";
  case GHSRV_REQUEST_FAILED_CUT:
    return "failed_cut";
  case GHSRV_REQUEST_OUT_OF_MEMORY:
    return "out_of_memory";
  case GHSRV_REQUEST_CANCELED:
    return "canceled";
  case GHSRV_REQUEST_ABORTED:
    return "aborted";
  case GHSRV_REQUEST_ENGINE_ANSWERED:
    return "engine_answered";
  case GHSRV_REQUEST_WEBSOCKET:
    return "websocket";
  }
  return UNNAMED;
}

const char * ghsrv_cancel_cause_name(GHSRV_CancelCause value) {
  switch (value) {
  case GHSRV_CANCEL_NONE:
    return "none";
  case GHSRV_CANCEL_PEER_RESET:
    return "peer_reset";
  case GHSRV_CANCEL_CONNECTION_LOST:
    return "connection_lost";
  case GHSRV_CANCEL_TIMEOUT:
    return "timeout";
  case GHSRV_CANCEL_DRAIN_DEADLINE:
    return "drain_deadline";
  case GHSRV_CANCEL_CODEC_ERROR:
    return "codec_error";
  case GHSRV_CANCEL_ENGINE_FAILURE:
    return "engine_failure";
  case GHSRV_CANCEL_REFUSED:
    return "refused";
  case GHSRV_CANCEL_HTTP11_REQUIRED:
    return "http_1_1_required";
  }
  return UNNAMED;
}

const char * ghsrv_refusal_cause_name(GHSRV_RefusalCause value) {
  switch (value) {
  case GHSRV_REFUSE_MALFORMED:
    return "malformed";
  case GHSRV_REFUSE_VERSION:
    return "version";
  case GHSRV_REFUSE_TRANSFER_CODING:
    return "transfer_coding";
  case GHSRV_REFUSE_TARGET:
    return "target";
  case GHSRV_REFUSE_METHOD:
    return "method";
  case GHSRV_REFUSE_FIELDS:
    return "fields";
  case GHSRV_REFUSE_BODY:
    return "body";
  case GHSRV_REFUSE_CHUNK_LINE:
    return "chunk_line";
  case GHSRV_REFUSE_TRAILERS:
    return "trailers";
  case GHSRV_REFUSE_OUT_OF_MEMORY:
    return "out_of_memory";
  case GHSRV_REFUSE_INTERNAL:
    return "internal";
  case GHSRV_REFUSE_OVER_BUDGET:
    return "over_budget";
  case GHSRV_REFUSE_DRAINING:
    return "draining";
  case GHSRV_REFUSE_MISDIRECTED:
    return "misdirected";
  case GHSRV_REFUSE_EXPECTATION:
    return "expectation";
  case GHSRV_REFUSE_CONNECT_PROTOCOL:
    return "connect_protocol";
  case GHSRV_REFUSE_TOO_EARLY:
    return "too_early";
  }
  return value == 0 ? "none" : UNNAMED;
}

const char * ghsrv_timeout_kind_name(GHSRV_TimeoutKind value) {
  switch (value) {
  case GHSRV_TIMEOUT_H1_HEAD:
    return "h1_head";
  case GHSRV_TIMEOUT_H1_IDLE:
    return "h1_idle";
  case GHSRV_TIMEOUT_H2_HEADER_BLOCK:
    return "h2_header_block";
  case GHSRV_TIMEOUT_H2_PREFACE:
    return "h2_preface";
  case GHSRV_TIMEOUT_H2_IDLE:
    return "h2_idle";
  case GHSRV_TIMEOUT_H2_SETTINGS_ACK:
    return "h2_settings_ack";
  case GHSRV_TIMEOUT_BODY_PROGRESS:
    return "body_progress";
  case GHSRV_TIMEOUT_WRITE_PROGRESS:
    return "write_progress";
  case GHSRV_TIMEOUT_H2_CONNECTION_WRITE:
    return "h2_connection_write";
  case GHSRV_TIMEOUT_PHA_ANSWER:
    return "pha_answer";
  case GHSRV_TIMEOUT_REVOCATION_FETCH:
    return "revocation_fetch";
  case GHSRV_TIMEOUT_REVOCATION_URL:
    return "revocation_url";
  case GHSRV_TIMEOUT_WS_CLOSE:
    return "ws_close";
  case GHSRV_TIMEOUT_WS_PING:
    return "ws_ping";
  case GHSRV_TIMEOUT_WS_IDLE:
    return "ws_idle";
  case GHSRV_TIMEOUT_LINGER:
    return "linger";
  case GHSRV_TIMEOUT_DRAIN:
    return "drain";
  }
  return value == 0 ? "none" : UNNAMED;
}

const char * ghsrv_connection_cause_name(GHSRV_ConnectionCause value) {
  switch (value) {
  case GHSRV_CONNECTION_NONE:
    return "none";
  case GHSRV_CONNECTION_TIMEOUT:
    return "timeout";
  case GHSRV_CONNECTION_LIMIT:
    return "limit";
  case GHSRV_CONNECTION_CODEC_ERROR:
    return "codec_error";
  case GHSRV_CONNECTION_PEER_RESET:
    return "peer_reset";
  case GHSRV_CONNECTION_PEER_CLOSED:
    return "peer_closed";
  case GHSRV_CONNECTION_GOAWAY_RECEIVED:
    return "goaway_received";
  case GHSRV_CONNECTION_DRAIN:
    return "drain";
  case GHSRV_CONNECTION_STOPPED_AT_DEADLINE:
    return "stopped_at_deadline";
  case GHSRV_CONNECTION_RENEGOTIATION:
    return "renegotiation";
  case GHSRV_CONNECTION_INTERNAL:
    return "internal";
  case GHSRV_CONNECTION_REFUSED:
    return "refused";
  case GHSRV_CONNECTION_OUT_OF_MEMORY:
    return "out_of_memory";
  case GHSRV_CONNECTION_APPLICATION:
    return "application";
  }
  return UNNAMED;
}

const char * ghsrv_served_protocol_name(GHSRV_ServedProtocol value) {
  switch (value) {
  case GHSRV_SERVED_NONE:
    return "none";
  case GHSRV_SERVED_HTTP1:
    return "http1";
  case GHSRV_SERVED_HTTP2:
    return "http2";
  case GHSRV_SERVED_HOOK:
    return "hook";
  }
  return UNNAMED;
}

const char * ghsrv_reload_kind_name(GHSRV_ReloadKind value) {
  switch (value) {
  case GHSRV_RELOAD_SETTINGS:
    return "settings";
  case GHSRV_RELOAD_TLS:
    return "tls";
  case GHSRV_RELOAD_TICKET_KEY:
    return "ticket_key";
  }
  return value == 0 ? "none" : UNNAMED;
}

const char * ghsrv_event_kind_name(GHSRV_EventKind value) {
  switch (value) {
  case GHSRV_EVENT_LISTENER_FAILED:
    return "listener_failed";
  case GHSRV_EVENT_ACCEPT_BACKOFF:
    return "accept_backoff";
  case GHSRV_EVENT_LISTENER_CLOSED:
    return "listener_closed";
  case GHSRV_EVENT_STOP_BEGUN:
    return "stop_begun";
  case GHSRV_EVENT_DRAIN_DEADLINE:
    return "drain_deadline";
  case GHSRV_EVENT_RELOADED:
    return "reloaded";
  case GHSRV_EVENT_INTERNAL_ERROR:
    return "internal_error";
  }
  return UNNAMED;
}

const char * ghsrv_internal_error_place_name(GHSRV_InternalErrorPlace value) {
  switch (value) {
  case GHSRV_PLACE_HTTP1:
    return "http1";
  case GHSRV_PLACE_HTTP2:
    return "http2";
  case GHSRV_PLACE_CONNECTION:
    return "connection";
  case GHSRV_PLACE_ACCEPT:
    return "accept";
  }
  return value == 0 ? "none" : UNNAMED;
}

const char * ghsrv_http_version_name(GHSRV_HttpVersion value) {
  switch (value) {
  case GHSRV_VERSION_UNKNOWN:
    return "unknown";
  case GHSRV_VERSION_HTTP10:
    return "HTTP/1.0";
  case GHSRV_VERSION_HTTP11:
    return "HTTP/1.1";
  case GHSRV_VERSION_HTTP2:
    return "HTTP/2";
  }
  return UNNAMED;
}

const char * ghsrv_method_kind_name(GHSRV_MethodKind value) {
  switch (value) {
  case GHSRV_METHOD_UNKNOWN:
    return "unknown";
  case GHSRV_METHOD_GET:
    return "GET";
  case GHSRV_METHOD_HEAD:
    return "HEAD";
  case GHSRV_METHOD_POST:
    return "POST";
  case GHSRV_METHOD_PUT:
    return "PUT";
  case GHSRV_METHOD_DELETE:
    return "DELETE";
  case GHSRV_METHOD_CONNECT:
    return "CONNECT";
  case GHSRV_METHOD_OPTIONS:
    return "OPTIONS";
  case GHSRV_METHOD_TRACE:
    return "TRACE";
  case GHSRV_METHOD_PATCH:
    return "PATCH";
  case GHSRV_METHOD_OTHER:
    return "OTHER";
  }
  return UNNAMED;
}

const char * ghsrv_limit_kind_name(GHSRV_LimitKind value) {
  // A setting's cap goes by the setting's name, which has one list of its own.
  const int n = (int)value;
  if (n > 0 && (size_t)n <= ghsrv_limits_count()) {
    return ghsrv_limits_name((size_t)n - 1);
  }
  switch (value) {
  case GHSRV_LIMIT_BODY_MAX_BYTES:
  case GHSRV_LIMIT_PHA_MAX_BUFFERED_BYTES:
    break;
  case GHSRV_LIMIT_NONE:
    return "none";
  case GHSRV_LIMIT_METHOD:
    return "method";
  case GHSRV_LIMIT_TARGET:
    return "target";
  case GHSRV_LIMIT_FIELD_SECTION:
    return "field_section";
  case GHSRV_LIMIT_CHUNK_LINE:
    return "chunk_line";
  case GHSRV_LIMIT_TRAILER_SECTION:
    return "trailer_section";
  case GHSRV_LIMIT_H2_CALM:
    return "h2_calm";
  case GHSRV_LIMIT_WS_SIZE:
    return "ws_size";
  case GHSRV_LIMIT_WS_CALM:
    return "ws_calm";
  }
  return UNNAMED;
}
