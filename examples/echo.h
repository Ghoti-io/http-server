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
 * The echo handler: answers every request with its own content, byte for
 * byte, as it arrives.
 *
 * - The content is read with ::ghsrv_request_read and written back with
 *   ::ghsrv_request_write, one piece at a time: the next piece is read only
 *   once the last has been taken into the connection's output, so a client
 *   that sends faster than it reads is slowed by its own connection, and the
 *   memory held for it stays bounded.
 * - The response is begun with the first piece, never before the first read:
 *   reading is what asks a client that sent `Expect: 100-continue` for its
 *   content (100 Continue), and a response begun first would answer it
 *   instead (RFC 9110 section 10.1.1).
 * - The response declares `Content-Length` when the request did, and is
 *   otherwise framed by the server (chunked to HTTP/1.1).
 * - `HEAD`, and a request with no content, get an empty 200; a `GET` gets
 *   `generate` bytes of a fixed pattern instead when `generate` is set
 *   (::echo_pattern says which byte is where).
 *
 * The handler checks nothing: a client that wants to know it got its bytes
 * back compares them, or a digest of them, itself.
 *
 * Written so that it compiles as C17 and as C++, for the program in
 * echo_server.c and for the library's tests.
 */

#ifndef GHSRV_EXAMPLES_ECHO_H
#define GHSRV_EXAMPLES_ECHO_H

#include <ghoti.io/http-server/http-server.h>

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/** The pattern's byte at offset @p at: printable, and never periodic in a
 *  way a short cut could hide. */
static inline uint8_t echo_pattern(uint64_t at) {
  uint64_t x = at * 0x9E3779B97F4A7C15u;
  x ^= x >> 29;
  return (uint8_t)('a' + (x % 26u));
}

/** How the handler answers. */
typedef struct EchoConfig {
  /** Bytes of the pattern a `GET` gets; 0 for an empty 200. */
  uint64_t generate;
} EchoConfig;

/** One request's state. */
typedef struct EchoExchange {
  GHSRV_Request * request;
  uint64_t left;  ///< Pattern bytes still to send.
  uint64_t at;    ///< The next pattern offset.
  GHSRV_ResponseHead head; ///< The response, begun with the first piece.
  int responded;
  uint8_t chunk[16384];
} EchoExchange;

static inline int echo_name_is(
    const GHSRV_Field * f, const char * name, size_t len) {
  if (f->name_len != len) {
    return 0;
  }
  for (size_t i = 0; i < len; i++) {
    char c = f->name[i];
    if (c >= 'A' && c <= 'Z') {
      c = (char)(c - 'A' + 'a');
    }
    if (c != name[i]) {
      return 0;
    }
  }
  return 1;
}

static inline void echo_done(EchoExchange * x) {
  ghsrv_request_release(x->request);
  free(x);
}

static void echo_read(GHSRV_Request * request, GHSRV_Result result,
    const uint8_t * data, size_t len, int end, void * user_data);

// A piece has been taken into the output: read the next.
static void echo_written(
    GHSRV_Request * request, GHSRV_Result result, void * user_data) {
  EchoExchange * x = (EchoExchange *)user_data;
  if (result != GHSRV_OK ||
      ghsrv_request_read(request, echo_read, x, NULL) != GHSRV_OK) {
    echo_done(x);
  }
}

// The response has ended, or failed.
static void echo_finished(
    GHSRV_Request * request, GHSRV_Result result, void * user_data) {
  (void)request;
  (void)result;
  echo_done((EchoExchange *)user_data);
}

static void echo_read(GHSRV_Request * request, GHSRV_Result result,
    const uint8_t * data, size_t len, int end, void * user_data) {
  EchoExchange * x = (EchoExchange *)user_data;
  if (result != GHSRV_OK) {
    echo_done(x);
    return;
  }
  if (!x->responded) {
    x->responded = 1;
    if (ghsrv_request_respond(request, &x->head, 0, NULL) != GHSRV_OK) {
      echo_done(x);
      return;
    }
  }
  GHSRV_Completion done;
  memset(&done, 0, sizeof done);
  done.fn = end ? echo_finished : echo_written;
  done.user_data = x;
  // The view is valid until the next read, and the write copies it.
  if (ghsrv_request_write(request, data, len, end, &done) != GHSRV_OK) {
    echo_done(x);
  }
}

// The next piece of the pattern.
static void echo_generate(
    GHSRV_Request * request, GHSRV_Result result, void * user_data) {
  EchoExchange * x = (EchoExchange *)user_data;
  if (result != GHSRV_OK || x->left == 0) {
    echo_done(x);
    return;
  }
  size_t n = x->left < sizeof x->chunk ? (size_t)x->left : sizeof x->chunk;
  for (size_t i = 0; i < n; i++) {
    x->chunk[i] = echo_pattern(x->at + i);
  }
  x->at += n;
  x->left -= n;
  GHSRV_Completion done;
  memset(&done, 0, sizeof done);
  done.fn = echo_generate;
  done.user_data = x;
  if (ghsrv_request_write(request, x->chunk, n, x->left == 0, &done) !=
      GHSRV_OK) {
    echo_done(x);
  }
}

/**
 * @brief The handler: pass it to the server with an ::EchoConfig as its
 *        user data.
 */
static inline void echo_handler(GHSRV_Request * request, void * user_data) {
  const EchoConfig * config = (const EchoConfig *)user_data;
  const GHSRV_RequestHead * head = ghsrv_request_head(request);
  EchoExchange * x = (EchoExchange *)malloc(sizeof *x);
  if (head == NULL || x == NULL) {
    free(x);
    ghsrv_request_release(request); // answered 500 by the server
    return;
  }
  x->request = request;
  x->left = 0;
  x->at = 0;
  x->responded = 0;
  int is_head = head->method_len == 4 && memcmp(head->method, "HEAD", 4) == 0;
  int is_get = head->method_len == 3 && memcmp(head->method, "GET", 3) == 0;
  int has_content = 0;
  int has_length = 0;
  uint64_t length = 0;
  for (size_t i = 0; i < head->field_count; i++) {
    const GHSRV_Field * f = &head->fields[i];
    if (echo_name_is(f, "content-length", 14)) {
      // The engine has validated the field before any handler sees it: one
      // value of digits within the configured bound, or a list of identical
      // such values (RFC 9110 section 8.6 lets a recipient take "2, 2" as
      // 2), never a value it would not frame the content by. The field is
      // as the client sent it, so the length is the first list member.
      has_length = 1;
      length = 0;
      size_t k = 0;
      while (k < f->value_len && (f->value[k] == ' ' || f->value[k] == '\t')) {
        k++;
      }
      for (; k < f->value_len && f->value[k] >= '0' && f->value[k] <= '9'; k++) {
        length = length * 10 + (uint64_t)(f->value[k] - '0');
      }
      has_content = length > 0;
    } else if (echo_name_is(f, "transfer-encoding", 17)) {
      has_content = 1;
    }
  }
  GHSRV_ResponseHead h;
  memset(&h, 0, sizeof h);
  h.status = 200;
  if (is_get && config != NULL && config->generate > 0) {
    h.declares_length = 1;
    h.content_length = config->generate;
    x->left = config->generate;
    if (ghsrv_request_respond(request, &h, 0, NULL) != GHSRV_OK) {
      echo_done(x);
      return;
    }
    echo_generate(request, GHSRV_OK, x);
    return;
  }
  if (is_head || !has_content) {
    h.declares_length = 1;
    h.content_length = 0;
    (void)ghsrv_request_respond(request, &h, 1, NULL);
    echo_done(x);
    return;
  }
  if (has_length) {
    h.declares_length = 1;
    h.content_length = length;
  }
  x->head = h;
  if (ghsrv_request_read(request, echo_read, x, NULL) != GHSRV_OK) {
    echo_done(x);
  }
}

#endif // GHSRV_EXAMPLES_ECHO_H
