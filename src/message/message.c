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
 * The shared message layer: RFC 9110's rules for every version, written once.
 */

#include <ghoti.io/http-server/macros.h>

#include "message_internal.h"

#include <ghoti.io/http/h2frame.h>

#include <stddef.h>
#include <string.h>

// ---- Small helpers ----------------------------------------------------------

static int role_is_valid(GHSRV_Role role) {
  return role == GHSRV_ROLE_SERVER || role == GHSRV_ROLE_CLIENT;
}

static int kind_is_valid(GHSRV_EngineKind kind) {
  return kind == GHSRV_ENGINE_HTTP1 || kind == GHSRV_ENGINE_HTTP2;
}

static unsigned char lower(unsigned char c) {
  return (c >= 'A' && c <= 'Z') ? (unsigned char)(c - 'A' + 'a') : c;
}

// Equal ignoring ASCII case, as field names are (RFC 9110 section 5.1).
static int name_is(const char * name, size_t len, const char * lit) {
  size_t n = strlen(lit);
  if (len != n) {
    return 0;
  }
  for (size_t i = 0; i < n; i++) {
    if (lower((unsigned char)name[i]) != (unsigned char)lit[i]) {
      return 0;
    }
  }
  return 1;
}

static int method_is(const GHSRV_MessageInfo * m, const char * lit) {
  // Methods are case-sensitive (RFC 9110 section 9.1).
  size_t n = strlen(lit);
  return m->method != NULL && m->method_len == n &&
      memcmp(m->method, lit, n) == 0;
}

// tchar (RFC 9110 section 5.6.2).
static int is_tchar(unsigned char c) {
  if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') ||
      (c >= 'A' && c <= 'Z')) {
    return 1;
  }
  return strchr("!#$%&'*+-.^_`|~", c) != NULL && c != '\0';
}

static int is_ows(unsigned char c) {
  return c == ' ' || c == '\t';
}

// ---- Expect (RFC 9110 section 10.1.1) ----------------------------------------

// What the request's Expect fields hold: nothing, only 100-continue, or some
// other expectation (which wins: it cannot be met).
typedef enum { EXPECTS_NOTHING, EXPECTS_CONTINUE, EXPECTS_OTHER } Expects;

static Expects expects_of(const GHSRV_MessageInfo * m) {
  Expects e = EXPECTS_NOTHING;
  for (size_t i = 0; i < m->field_count; i++) {
    const GHSRV_Field * f = &m->fields[i];
    if (!name_is(f->name, f->name_len, "expect")) {
      continue;
    }
    // A list: members separated by commas, with optional whitespace, and
    // empty members allowed and skipped (RFC 9110 section 5.6.1.2).
    size_t p = 0;
    while (p <= f->value_len) {
      size_t start = p;
      while (p < f->value_len && f->value[p] != ',') {
        p++;
      }
      size_t a = start;
      size_t b = p;
      while (a < b && is_ows((unsigned char)f->value[a])) {
        a++;
      }
      while (b > a && is_ows((unsigned char)f->value[b - 1])) {
        b--;
      }
      if (b > a) {
        if (name_is(f->value + a, b - a, "100-continue")) {
          if (e == EXPECTS_NOTHING) {
            e = EXPECTS_CONTINUE;
          }
        } else {
          return EXPECTS_OTHER;
        }
      }
      p++;
    }
  }
  return e;
}

int ghsrv_message_expects_continue(const GHSRV_MessageInfo * request) {
  return expects_of(request) == EXPECTS_CONTINUE;
}

GHSRV_Result ghsrv_message_expect(GHSRV_Role role,
    const GHSRV_MessageInfo * request, GHSRV_ExpectPoint at,
    const GHSRV_ExchangeState * state, GHSRV_ExpectAction * out_action) {
  if (!role_is_valid(role) || request == NULL || state == NULL ||
      out_action == NULL || at < GHSRV_EXPECT_AT_HEAD ||
      at > GHSRV_EXPECT_AT_FINAL_RESPONSE ||
      (request->fields == NULL && request->field_count != 0)) {
    return GHSRV_ERR_INVALID;
  }
  // HTTP/1.0 has no Expect: a server MUST ignore 100-continue in an HTTP/1.0
  // request (RFC 9110 section 10.1.1), and any other expectation in one is
  // ignored with it, as the HTTP/1.1 rules for it are not HTTP/1.0's.
  if (request->kind == GHSRV_ENGINE_HTTP1 && request->version_minor == 0) {
    *out_action = GHSRV_EXPECT_NONE;
    return GHSRV_OK;
  }
  const Expects e = expects_of(request);
  if (e == EXPECTS_NOTHING) {
    *out_action = GHSRV_EXPECT_NONE;
    return GHSRV_OK;
  }
  if (e == EXPECTS_OTHER) {
    // "A server that receives an Expect field value containing a member
    // other than 100-continue MAY respond with a 417": the request cannot be
    // served as asked, at whatever point it is asked about.
    *out_action = GHSRV_EXPECT_FAILED;
    return GHSRV_OK;
  }
  GHSRV_ExpectAction a = GHSRV_EXPECT_NONE;
  switch (at) {
  case GHSRV_EXPECT_AT_HEAD:
    // Nothing yet: the 100 waits until the content is wanted.
    break;
  case GHSRV_EXPECT_AT_CONTENT_WANTED:
    // Server: send the 100 unless one was sent, the response has started, or
    // content has arrived (the server MAY omit it then, and the client is
    // already sending). Client: wait for the 100 unless it came.
    if (role == GHSRV_ROLE_SERVER) {
      if (!state->continue_sent && !state->response_started &&
          !state->content_received && !state->content_complete &&
          !state->no_content) {
        a = GHSRV_EXPECT_CONTINUE;
      }
    } else if (!state->continue_sent) {
      a = GHSRV_EXPECT_CONTINUE;
    }
    break;
  case GHSRV_EXPECT_AT_FINAL_RESPONSE:
    // HTTP/1.1, server: a final response with no 100 to a request still
    // incomplete leaves the connection's next bytes unknowable, so it is
    // closed after the response. HTTP/2 resets the stream instead when the
    // content is incomplete (RFC 9113 section 8.1).
    // A request with no content leaves no bytes in doubt.
    if (role == GHSRV_ROLE_SERVER && request->kind == GHSRV_ENGINE_HTTP1 &&
        !state->continue_sent && !state->content_complete &&
        !state->no_content) {
      a = GHSRV_EXPECT_CLOSE_AFTER;
    }
    break;
  }
  *out_action = a;
  return GHSRV_OK;
}

// ---- Content (RFC 9110 sections 6.4.1, 9.3.6, 15) ----------------------------

GHSRV_Result ghsrv_message_content_rule(GHSRV_Role role,
    const GHSRV_MessageInfo * response, GHSRV_ContentRule * out_rule) {
  if (!role_is_valid(role) || response == NULL || out_rule == NULL ||
      response->status < 100 || response->status > 599 ||
      (response->method == NULL && response->method_len != 0)) {
    return GHSRV_ERR_INVALID;
  }
  const uint16_t s = response->status;
  // 1xx, 204 and 304 never carry content (RFC 9110 sections 15.2, 15.3.5,
  // 15.4.5), and a response to HEAD carries none whatever it says (9.3.2).
  if (s < 200 || s == 204 || s == 304 || method_is(response, "HEAD")) {
    *out_rule = GHSRV_CONTENT_NONE;
  } else if (s < 300 && method_is(response, "CONNECT")) {
    *out_rule = GHSRV_CONTENT_TUNNEL;
  } else {
    *out_rule = GHSRV_CONTENT_FRAMED;
  }
  return GHSRV_OK;
}

// ---- The fields the library owns ---------------------------------------------

static int field_is_owned(
    GHSRV_Role role, GHSRV_EngineKind kind, const GHSRV_Field * f) {
  static const char * const always[] = {"content-length",
      "transfer-encoding", "connection", "keep-alive", "proxy-connection",
      "upgrade"};
  for (size_t i = 0; i < sizeof always / sizeof always[0]; i++) {
    if (name_is(f->name, f->name_len, always[i])) {
      return 1;
    }
  }
  if (kind == GHSRV_ENGINE_HTTP2 && name_is(f->name, f->name_len, "te")) {
    return 1;
  }
  if (role == GHSRV_ROLE_SERVER && name_is(f->name, f->name_len, "date")) {
    return 1;
  }
  if (role == GHSRV_ROLE_CLIENT && name_is(f->name, f->name_len, "host")) {
    return 1;
  }
  return 0;
}

static int field_is_well_formed(const GHSRV_Field * f) {
  if (f->name == NULL || f->name_len == 0 ||
      (f->value == NULL && f->value_len != 0)) {
    return 0;
  }
  for (size_t i = 0; i < f->name_len; i++) {
    if (!is_tchar((unsigned char)f->name[i])) {
      return 0;
    }
  }
  // field-value: VCHAR, obs-text, SP and HTAB (RFC 9110 section 5.5); no
  // other control character, so no CR or LF can end the line early.
  for (size_t i = 0; i < f->value_len; i++) {
    const unsigned char c = (unsigned char)f->value[i];
    if ((c < 0x20 && c != '\t') || c == 0x7F) {
      return 0;
    }
  }
  return 1;
}

GHSRV_Result ghsrv_message_check_fields(
    GHSRV_Role role, const GHSRV_MessageInfo * message) {
  if (!role_is_valid(role) || message == NULL ||
      !kind_is_valid(message->kind) ||
      (message->fields == NULL && message->field_count != 0)) {
    return GHSRV_ERR_INVALID;
  }
  for (size_t i = 0; i < message->field_count; i++) {
    const GHSRV_Field * f = &message->fields[i];
    if (!field_is_well_formed(f) || field_is_owned(role, message->kind, f)) {
      return GHSRV_ERR_INVALID;
    }
  }
  return GHSRV_OK;
}

// ---- Trailer fields (RFC 9110 sections 6.5.1 and 6.5.2) ---------------------

GHSRV_Result ghsrv_message_check_trailers(
    GHSRV_Role role, const GHSRV_MessageInfo * message) {
  GHSRV_Result r = ghsrv_message_check_fields(role, message);
  if (r != GHSRV_OK) {
    return r;
  }
  // "Many fields cannot be processed outside the header section because
  // their evaluation is necessary prior to receiving the content" (section
  // 6.5.1): framing, routing, request modifiers, authentication, response
  // controls and the content's format, and the fields whose own definitions
  // keep them to the header section (Trailer, section 6.6.2; Set-Cookie, RFC
  // 6265 section 4.1).
  static const char * const forbidden[] = {
      // Framing and the connection (RFC 9112 sections 6 and 9.6).
      "te", "trailer",
      // Routing (RFC 9110 section 7.2).
      "host",
      // Request modifiers: controls and preconditions (sections 10.1, 13).
      "expect", "max-forwards", "range", "if-match", "if-none-match",
      "if-modified-since", "if-unmodified-since", "if-range",
      // Authentication (section 11).
      "authorization", "proxy-authorization", "www-authenticate",
      "proxy-authenticate", "authentication-info",
      "proxy-authentication-info",
      // Response controls (sections 10.2, and RFC 9111 sections 5.1-5.3).
      "age", "cache-control", "expires", "pragma", "date", "location",
      "retry-after", "vary",
      // The content's format (sections 8.3, 8.4, 8.5, 8.7, 14.4).
      "content-type", "content-encoding", "content-language",
      "content-location", "content-range",
      // State (RFC 6265 section 4.1).
      "set-cookie",
      // A policy for the whole response, sent once in its header section
      // (RFC 6797 section 7.1).
      "strict-transport-security"};
  for (size_t i = 0; i < message->field_count; i++) {
    const GHSRV_Field * f = &message->fields[i];
    for (size_t j = 0; j < sizeof forbidden / sizeof forbidden[0]; j++) {
      if (name_is(f->name, f->name_len, forbidden[j])) {
        return GHSRV_ERR_INVALID;
      }
    }
  }
  return GHSRV_OK;
}

// ---- Date (RFC 9110 sections 5.6.7 and 6.6.1) --------------------------------

// The civil date of a day count from 1970-01-01, in the proleptic Gregorian
// calendar (the algorithm is the standard era-based one: 400-year eras of
// 146097 days).
static void civil_from_days(int64_t z, int64_t * y, unsigned * m, unsigned * d) {
  z += 719468;
  const int64_t era = (z >= 0 ? z : z - 146096) / 146097;
  const unsigned doe = (unsigned)(z - era * 146097);
  const unsigned yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
  const unsigned doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
  const unsigned mp = (5 * doy + 2) / 153;
  *d = doy - (153 * mp + 2) / 5 + 1;
  *m = mp < 10 ? mp + 3 : mp - 9;
  *y = (int64_t)yoe + era * 400 + (*m <= 2 ? 1 : 0);
}

static void put2(char * p, unsigned v) {
  p[0] = (char)('0' + v / 10 % 10);
  p[1] = (char)('0' + v % 10);
}

GHSRV_Result ghsrv_message_date(
    int64_t unix_seconds, char out_date[GHSRV_DATE_LENGTH + 1]) {
  // The year is four digits, so years 1 to 9999 are all it can write.
  if (out_date == NULL || unix_seconds < GHSRV_DATE_MIN ||
      unix_seconds > GHSRV_DATE_MAX) {
    return GHSRV_ERR_INVALID;
  }
  static const char days[7][4] = {"Thu", "Fri", "Sat", "Sun", "Mon", "Tue",
      "Wed"};
  static const char months[12][4] = {"Jan", "Feb", "Mar", "Apr", "May", "Jun",
      "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
  int64_t day = unix_seconds / 86400;
  int64_t sec = unix_seconds % 86400;
  if (sec < 0) {
    sec += 86400;
    day -= 1;
  }
  int64_t year;
  unsigned month;
  unsigned mday;
  civil_from_days(day, &year, &month, &mday);
  // 1970-01-01 was a Thursday.
  int64_t wd = day % 7;
  if (wd < 0) {
    wd += 7;
  }
  // "Sun, 06 Nov 1994 08:49:37 GMT"
  char * p = out_date;
  memcpy(p, days[wd], 3);
  p[3] = ',';
  p[4] = ' ';
  put2(p + 5, mday);
  p[7] = ' ';
  memcpy(p + 8, months[month - 1], 3);
  p[11] = ' ';
  put2(p + 12, (unsigned)(year / 100));
  put2(p + 14, (unsigned)(year % 100));
  p[16] = ' ';
  put2(p + 17, (unsigned)(sec / 3600));
  p[19] = ':';
  put2(p + 20, (unsigned)(sec / 60 % 60));
  p[22] = ':';
  put2(p + 23, (unsigned)(sec % 60));
  memcpy(p + 25, " GMT", 4);
  p[GHSRV_DATE_LENGTH] = '\0';
  return GHSRV_OK;
}

// ---- The content-length count -------------------------------------------------

GHSRV_Result ghsrv_message_length_start(GHSRV_SentLength * out_check,
    GHSRV_ContentRule rule, int declared, uint64_t length) {
  if (out_check == NULL) {
    return GHSRV_ERR_INVALID;
  }
  switch (rule) {
  case GHSRV_CONTENT_NONE:
  case GHSRV_CONTENT_FRAMED:
    break;
  case GHSRV_CONTENT_TUNNEL:
    // A 2xx to CONNECT carries no Content-Length (RFC 9110 section 9.3.6).
    if (declared) {
      return GHSRV_ERR_INVALID;
    }
    break;
  default:
    return GHSRV_ERR_INVALID;
  }
  out_check->rule = rule;
  out_check->declared = declared != 0;
  out_check->length = declared ? length : 0;
  out_check->sent = 0;
  return GHSRV_OK;
}

GHSRV_Result ghsrv_message_length_add(GHSRV_SentLength * check, size_t n) {
  if (check == NULL) {
    return GHSRV_ERR_INVALID;
  }
  if (n == 0) {
    return GHSRV_OK;
  }
  // A response to HEAD, or a 304, declares the length of content it does
  // not carry (RFC 9110 sections 8.6, 9.3.2 and 15.4.5), so none may follow.
  if (check->rule == GHSRV_CONTENT_NONE) {
    return GHSRV_ERR_INVALID;
  }
  if (check->declared) {
    if ((uint64_t)n > check->length - check->sent) {
      return GHSRV_ERR_INVALID;
    }
  } else if ((uint64_t)n > UINT64_MAX - check->sent) {
    return GHSRV_ERR_INVALID;
  }
  check->sent += (uint64_t)n;
  return GHSRV_OK;
}

GHSRV_Result ghsrv_message_length_end(const GHSRV_SentLength * check) {
  if (check == NULL) {
    return GHSRV_ERR_INVALID;
  }
  if (check->rule == GHSRV_CONTENT_FRAMED && check->declared &&
      check->sent != check->length) {
    return GHSRV_ERR_INVALID;
  }
  return GHSRV_OK;
}

// ---- Outcomes -----------------------------------------------------------------

static void outcome(GHSRV_Outcome * o, GHSRV_OutcomeAction action,
    uint16_t status, uint32_t code, int cancel_handler) {
  o->action = action;
  o->status = status;
  o->code = code;
  o->cancel_handler = cancel_handler;
}

// The status each refusal earns (RFC 9112 sections 2.3, 3, 6.3 and 7.1.1;
// RFC 9110 sections 5.4, 15.5.14 and 15.6; RFC 6585 section 5).
static uint16_t refusal_status(GHSRV_RefusalCause cause) {
  switch (cause) {
  case GHSRV_REFUSE_MALFORMED:
    return 400;
  case GHSRV_REFUSE_VERSION:
    return 505;
  case GHSRV_REFUSE_TRANSFER_CODING:
    return 501;
  case GHSRV_REFUSE_TARGET:
    return 414;
  case GHSRV_REFUSE_METHOD:
    return 501;
  case GHSRV_REFUSE_FIELDS:
    return 431;
  case GHSRV_REFUSE_BODY:
    return 413;
  case GHSRV_REFUSE_CHUNK_LINE:
    return 400;
  case GHSRV_REFUSE_TRAILERS:
    return 431;
  case GHSRV_REFUSE_OUT_OF_MEMORY:
    return 503;
  case GHSRV_REFUSE_INTERNAL:
    return 500;
  case GHSRV_REFUSE_OVER_BUDGET:
    return 503;
  case GHSRV_REFUSE_DRAINING:
    return 503;
  case GHSRV_REFUSE_MISDIRECTED:
    return 421;
  case GHSRV_REFUSE_EXPECTATION:
    return 417;
  case GHSRV_REFUSE_CONNECT_PROTOCOL:
    return 501;
  case GHSRV_REFUSE_TOO_EARLY:
    // Not this table's: the engines answer it and keep the connection.
    return 0;
  }
  return 0;
}

// The code a stream is reset with when its response has begun, so that no
// status can follow (RFC 9113 section 7).
static uint32_t h2_cut_code(GHSRV_RefusalCause cause) {
  switch (cause) {
  case GHSRV_REFUSE_MALFORMED:
    return GHTTP_H2_PROTOCOL_ERROR;
  case GHSRV_REFUSE_OUT_OF_MEMORY:
  case GHSRV_REFUSE_INTERNAL:
    return GHTTP_H2_INTERNAL_ERROR;
  default:
    return GHTTP_H2_CANCEL;
  }
}

// HTTP/2: a refusal is one stream's. REFUSED_STREAM says nothing was
// processed (RFC 9113 section 8.7), so it is only for a request no handler
// has seen; any other refusal is answered with its status where one can still
// be sent. NO_ERROR after it asks the peer to stop sending a request whose
// answer is complete (section 8.1).
static void h2_refusal(GHSRV_RefusalCause cause,
    const GHSRV_ExchangeState * state, GHSRV_Outcome * o) {
  const int cancel = state->dispatched;
  const int unprocessed = !state->dispatched && !state->response_started;
  if (unprocessed &&
      (cause == GHSRV_REFUSE_OVER_BUDGET || cause == GHSRV_REFUSE_DRAINING)) {
    outcome(o, GHSRV_OUTCOME_RESET_STREAM, 0, GHTTP_H2_REFUSED_STREAM, 0);
  } else if (state->response_started) {
    outcome(o, GHSRV_OUTCOME_RESET_STREAM, 0, h2_cut_code(cause), cancel);
  } else {
    outcome(o, GHSRV_OUTCOME_RESPOND_AND_RESET, refusal_status(cause),
        GHTTP_H2_NO_ERROR, cancel);
  }
}

// HTTP/2's timeouts: a stream's end that stream, and what the whole
// connection waits for ends the connection (RFC 9113 sections 5.4 and 6.5.3).
static GHSRV_Result h2_timeout(GHSRV_TimeoutKind which,
    const GHSRV_ExchangeState * state, GHSRV_Outcome * o) {
  const int cancel = state->dispatched;
  switch (which) {
  case GHSRV_TIMEOUT_H2_PREFACE:
    outcome(o, GHSRV_OUTCOME_GOAWAY, 0, GHTTP_H2_PROTOCOL_ERROR, cancel);
    return GHSRV_OK;
  case GHSRV_TIMEOUT_H2_SETTINGS_ACK:
    outcome(o, GHSRV_OUTCOME_GOAWAY, 0, GHTTP_H2_SETTINGS_TIMEOUT, cancel);
    return GHSRV_OK;
  case GHSRV_TIMEOUT_H2_HEADER_BLOCK:
  case GHSRV_TIMEOUT_H2_CONNECTION_WRITE:
    // Nothing else may be sent or received until the block ends (section
    // 4.3), and a transport that takes nothing carries no stream.
    outcome(o, GHSRV_OUTCOME_GOAWAY, 0, GHTTP_H2_ENHANCE_YOUR_CALM, cancel);
    return GHSRV_OK;
  case GHSRV_TIMEOUT_H2_IDLE:
    outcome(o, GHSRV_OUTCOME_GOAWAY, 0, GHTTP_H2_NO_ERROR, cancel);
    return GHSRV_OK;
  case GHSRV_TIMEOUT_BODY_PROGRESS:
  case GHSRV_TIMEOUT_WRITE_PROGRESS:
  case GHSRV_TIMEOUT_WS_CLOSE:
    outcome(o, GHSRV_OUTCOME_RESET_STREAM, 0, GHTTP_H2_CANCEL,
        which == GHSRV_TIMEOUT_WS_CLOSE ? 0 : cancel);
    return GHSRV_OK;
  case GHSRV_TIMEOUT_DRAIN:
  case GHSRV_TIMEOUT_LINGER:
    outcome(o, GHSRV_OUTCOME_CLOSE, 0, 0,
        which == GHSRV_TIMEOUT_DRAIN ? cancel : 0);
    return GHSRV_OK;
  case GHSRV_TIMEOUT_WS_PING:
    outcome(o, GHSRV_OUTCOME_WS_PING, 0, 0, 0);
    return GHSRV_OK;
  case GHSRV_TIMEOUT_WS_IDLE:
    outcome(o, GHSRV_OUTCOME_WS_CLOSE, 0, 1000, 0);
    return GHSRV_OK;
  case GHSRV_TIMEOUT_REVOCATION_FETCH:
    outcome(o, GHSRV_OUTCOME_UNAVAILABLE, 0, 0, 0);
    return GHSRV_OK;
  case GHSRV_TIMEOUT_REVOCATION_URL:
    outcome(o,
        state->urls_left > 0 ? GHSRV_OUTCOME_NEXT_URL
                             : GHSRV_OUTCOME_UNAVAILABLE,
        0, 0, 0);
    return GHSRV_OK;
  case GHSRV_TIMEOUT_H1_HEAD:
  case GHSRV_TIMEOUT_H1_IDLE:
  case GHSRV_TIMEOUT_PHA_ANSWER:
    // Not HTTP/2's: it has no post-handshake authentication (section
    // 9.2.3).
    return GHSRV_ERR_INVALID;
  }
  return GHSRV_ERR_INVALID;
}

GHSRV_Result ghsrv_message_refusal_outcome(GHSRV_Role role,
    GHSRV_EngineKind kind, GHSRV_RefusalCause cause,
    const GHSRV_ExchangeState * state, GHSRV_Outcome * out_outcome) {
  if (!role_is_valid(role) || !kind_is_valid(kind) || state == NULL ||
      out_outcome == NULL || cause < GHSRV_REFUSE_MALFORMED ||
      cause > GHSRV_REFUSE_CONNECT_PROTOCOL) {
    return GHSRV_ERR_INVALID;
  }
  if (role != GHSRV_ROLE_SERVER) {
    return GHSRV_ERR_UNSUPPORTED;
  }
  if (kind == GHSRV_ENGINE_HTTP2) {
    h2_refusal(cause, state, out_outcome);
    return GHSRV_OK;
  }
  // HTTP/1.1 never resynchronizes after a refusal (RFC 9112 section 11.2):
  // every refusal ends the connection. With the response head already sent
  // no status can follow, so the connection is closed and the peer sees the
  // response incomplete.
  if (state->response_started) {
    outcome(out_outcome, GHSRV_OUTCOME_CLOSE, 0, 0, state->dispatched);
  } else {
    outcome(out_outcome, GHSRV_OUTCOME_RESPOND_AND_CLOSE,
        refusal_status(cause), 0, state->dispatched);
  }
  return GHSRV_OK;
}

GHSRV_Result ghsrv_message_timeout_outcome(GHSRV_Role role,
    GHSRV_EngineKind kind, GHSRV_TimeoutKind which,
    const GHSRV_ExchangeState * state, GHSRV_Outcome * out_outcome) {
  if (!role_is_valid(role) || !kind_is_valid(kind) || state == NULL ||
      out_outcome == NULL || which < GHSRV_TIMEOUT_H1_HEAD ||
      which > GHSRV_TIMEOUT_DRAIN) {
    return GHSRV_ERR_INVALID;
  }
  if (role != GHSRV_ROLE_SERVER) {
    return GHSRV_ERR_UNSUPPORTED;
  }
  if (kind == GHSRV_ENGINE_HTTP2) {
    return h2_timeout(which, state, out_outcome);
  }
  const int cancel = state->dispatched;
  switch (which) {
  case GHSRV_TIMEOUT_H1_HEAD:
    // 408 when a head had begun (RFC 9112 section 9.5 lets a server close
    // after a timeout, and RFC 9110 section 15.5.9 names 408 for it); with
    // nothing begun there is no request to answer.
    if (state->head_byte_seen) {
      outcome(out_outcome, GHSRV_OUTCOME_RESPOND_AND_CLOSE, 408, 0, 0);
    } else {
      outcome(out_outcome, GHSRV_OUTCOME_CLOSE, 0, 0, 0);
    }
    return GHSRV_OK;
  case GHSRV_TIMEOUT_H1_IDLE:
    // No request has begun: the graceful close of RFC 9112 section 9.5.
    outcome(out_outcome, GHSRV_OUTCOME_STAGED_CLOSE, 0, 0, 0);
    return GHSRV_OK;
  case GHSRV_TIMEOUT_BODY_PROGRESS:
    if (state->response_started) {
      outcome(out_outcome, GHSRV_OUTCOME_CLOSE, 0, 0, cancel);
    } else {
      outcome(out_outcome, GHSRV_OUTCOME_RESPOND_AND_CLOSE, 408, 0, cancel);
    }
    return GHSRV_OK;
  case GHSRV_TIMEOUT_WRITE_PROGRESS:
  case GHSRV_TIMEOUT_PHA_ANSWER:
  case GHSRV_TIMEOUT_DRAIN:
    // The peer is not reading, or will not answer, or time is up: nothing
    // sent now would be read.
    outcome(out_outcome, GHSRV_OUTCOME_CLOSE, 0, 0, cancel);
    return GHSRV_OK;
  case GHSRV_TIMEOUT_LINGER:
  case GHSRV_TIMEOUT_WS_CLOSE:
    outcome(out_outcome, GHSRV_OUTCOME_CLOSE, 0, 0, 0);
    return GHSRV_OK;
  case GHSRV_TIMEOUT_WS_PING:
    outcome(out_outcome, GHSRV_OUTCOME_WS_PING, 0, 0, 0);
    return GHSRV_OK;
  case GHSRV_TIMEOUT_WS_IDLE:
    // Close 1000, then the close timeout (RFC 6455 section 7.4.1).
    outcome(out_outcome, GHSRV_OUTCOME_WS_CLOSE, 0, 1000, 0);
    return GHSRV_OK;
  case GHSRV_TIMEOUT_REVOCATION_FETCH:
    outcome(out_outcome, GHSRV_OUTCOME_UNAVAILABLE, 0, 0, 0);
    return GHSRV_OK;
  case GHSRV_TIMEOUT_REVOCATION_URL:
    outcome(out_outcome,
        state->urls_left > 0 ? GHSRV_OUTCOME_NEXT_URL
                             : GHSRV_OUTCOME_UNAVAILABLE,
        0, 0, 0);
    return GHSRV_OK;
  case GHSRV_TIMEOUT_H2_HEADER_BLOCK:
  case GHSRV_TIMEOUT_H2_PREFACE:
  case GHSRV_TIMEOUT_H2_IDLE:
  case GHSRV_TIMEOUT_H2_SETTINGS_ACK:
  case GHSRV_TIMEOUT_H2_CONNECTION_WRITE:
    // Not an HTTP/1.1 timeout.
    return GHSRV_ERR_INVALID;
  }
  return GHSRV_ERR_INVALID;
}
