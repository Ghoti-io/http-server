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
 * - HTTP/2 content of no declared length shows only when it is read, so any
 *   HTTP/2 request but a `GET` without a `Content-Length` is read.
 * - `HEAD`, and a request with no content, get an empty 200; a `GET` gets
 *   `generate` bytes of a fixed pattern instead when `generate` is set
 *   (::echo_pattern says which byte is where).
 * - A `GET` of `/whoami` is answered with what the server knows of the
 *   request instead, one `name=value` line each: protocol, scheme, authority,
 *   where the client is named from and, over TLS, what the handshake settled
 *   (::echo_whoami).
 *
 * More targets give a client something particular to test:
 *
 * - `/large/N`: N bytes of the pattern (at most ::ECHO_LARGE_MAX).
 * - `/digest`: the content's length and FNV-1a digest, one `name=value` line
 *   each, once all of it has been read. The digest tells a changed byte from
 *   the one sent; it is not a cryptographic one.
 * - `/trailers`: the content echoed with no declared length, then a trailer
 *   section: `x-echo-length`, `x-echo-digest`, and every field of the
 *   request's own trailer section whose name begins `x-`, unchanged.
 * - `/slow/N`: `slow` after N milliseconds (at most ::ECHO_SLOW_MAX_MS),
 *   from a thread of its own, so that a later request can be answered first
 *   where the connection allows it.
 * - `/pha`: asks the client for a certificate on the connection (TLS 1.3
 *   post-handshake authentication, in the mode of ::EchoConfig::pha_mode),
 *   waits for the answer, and then answers as `/whoami` does with a `pha`
 *   line saying how it went (`ok`, `refused`, or what the server said of a
 *   request it could not make: `unsupported`, `invalid`, `limit`). A request
 *   pipelined behind it is answered after it, under the identity the answer
 *   made.
 * - `/count`: how many requests the handler has been given, itself included,
 *   as `count=N`.
 * - `/early/safe`, `/early/unsafe`, `/early/refuse`: what the request's
 *   mark is (`early=none`, `before-handshake`, `deferred` or `forwarded`;
 *   ::ghsrv_request_early) and the protocol it came by. ::echo_early_classify,
 *   the server's `early_classify`, says which may run before a handshake
 *   completes (`safe`), and which are answered 425 rather than waited for
 *   (`refuse`); `unsafe`, like every other target, waits.
 * - `/early/state`: the same, and the TLS version (`tls=none` in the clear).
 * - `/early/count`: how many times each of the three has run.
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

#include <ghoti.io/cutil/atomic.h>
#include <ghoti.io/cutil/socket.h>
#include <ghoti.io/cutil/thread.h>

#include <ctype.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/** The pattern's byte at offset @p at: printable, and never periodic in a
 *  way a short cut could hide. */
static inline uint8_t echo_pattern(uint64_t at) {
  uint64_t x = at * 0x9E3779B97F4A7C15u;
  x ^= x >> 29;
  return (uint8_t)('a' + (x % 26u));
}

/** The most `/large/N` sends. */
#define ECHO_LARGE_MAX ((uint64_t)1 << 30)
/** The longest `/slow/N` waits. */
#define ECHO_SLOW_MAX_MS 4000u
/** The most request trailer fields `/trailers` sends back. */
#define ECHO_TRAILERS_MAX 8

/** The digest of no bytes (FNV-1a, 64 bits). */
#define ECHO_DIGEST_EMPTY UINT64_C(0xcbf29ce484222325)

/** The digest of what @p digest covers followed by these bytes. */
static inline uint64_t echo_digest(
    uint64_t digest, const uint8_t * data, size_t len) {
  for (size_t i = 0; i < len; i++) {
    digest = (digest ^ data[i]) * UINT64_C(0x100000001b3);
  }
  return digest;
}

/** What is done with a request's content. */
typedef enum EchoRoute {
  ECHO_BACK,     ///< Sent back as it arrives.
  ECHO_DIGEST,   ///< Counted and digested; the response says both.
  ECHO_TRAILERS  ///< Sent back, then a trailer section about it.
} EchoRoute;

/** How the handler answers. */
typedef struct EchoConfig {
  /** Bytes of the pattern a `GET` gets; 0 for an empty 200. */
  uint64_t generate;
  /** What `/pha` asks of the client: ::GTLS_CLIENT_AUTH_REQUIRE, or
   *  ::GTLS_CLIENT_AUTH_REQUEST (also what 0 means). */
  GTLS_ClientAuthMode pha_mode;
} EchoConfig;

/** How many requests the handler has been given. */
static inline GCU_Atomic_Size * echo_requests(void) {
  static GCU_Atomic_Size count;
  return &count;
}

/** The routes under `/early/` whose runs are counted. */
typedef enum EchoEarlyRoute {
  ECHO_EARLY_SAFE,
  ECHO_EARLY_UNSAFE,
  ECHO_EARLY_REFUSE,
  ECHO_EARLY_ROUTES
} EchoEarlyRoute;

/** How many times each route under `/early/` has run. */
static inline GCU_Atomic_Size * echo_early_runs(void) {
  static GCU_Atomic_Size runs[ECHO_EARLY_ROUTES];
  return runs;
}

static inline int echo_target_is(
    const GHSRV_RequestHead * head, const char * target) {
  return head != NULL && head->target_len == strlen(target) &&
      memcmp(head->target, target, head->target_len) == 0;
}

/** The server's `early_classify`: which requests may be run although a
 *  replay of them is possible. */
static inline GHSRV_EarlyClass echo_early_classify(
    void * user, const GHSRV_RequestHead * head) {
  (void)user;
  if (echo_target_is(head, "/early/safe") ||
      echo_target_is(head, "/early/state") ||
      echo_target_is(head, "/early/count")) {
    return GHSRV_EARLY_SAFE;
  }
  if (echo_target_is(head, "/early/refuse")) {
    return GHSRV_EARLY_REFUSE;
  }
  return GHSRV_EARLY_DEFER;
}

/** One request's state. */
typedef struct EchoExchange {
  GHSRV_Request * request;
  uint64_t left;  ///< Pattern bytes still to send.
  uint64_t at;    ///< The next pattern offset.
  GHSRV_ResponseHead head; ///< The response, begun with the first piece.
  int responded;
  EchoRoute route;
  uint64_t length; ///< Content read so far.
  uint64_t digest; ///< Of it.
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

static inline void echo_field(GHSRV_Field * f, const char * name,
    const char * value) {
  memset(f, 0, sizeof *f);
  f->name = name;
  f->name_len = strlen(name);
  f->value = value;
  f->value_len = strlen(value);
}

// Ends a `/trailers` response.
static void echo_trail(EchoExchange * x) {
  char length[24];
  char digest[24];
  (void)snprintf(length, sizeof length, "%llu", (unsigned long long)x->length);
  (void)snprintf(digest, sizeof digest, "%016llx",
      (unsigned long long)x->digest);
  GHSRV_Field fields[2 + ECHO_TRAILERS_MAX];
  echo_field(&fields[0], "x-echo-length", length);
  echo_field(&fields[1], "x-echo-digest", digest);
  size_t n = 2;
  size_t count = 0;
  const GHSRV_Field * got = ghsrv_request_trailers(x->request, &count);
  for (size_t i = 0; i < count && n < 2 + ECHO_TRAILERS_MAX; i++) {
    if (got[i].name_len > 2 && (got[i].name[0] == 'x' || got[i].name[0] == 'X') &&
        got[i].name[1] == '-') {
      fields[n++] = got[i];
    }
  }
  GHSRV_Completion done;
  memset(&done, 0, sizeof done);
  done.fn = echo_finished;
  done.user_data = x;
  if (ghsrv_request_finish(x->request, fields, n, &done) != GHSRV_OK) {
    echo_done(x);
  }
}

// Answers `/digest`.
static void echo_report(EchoExchange * x) {
  int n = snprintf((char *)x->chunk, sizeof x->chunk,
      "length=%llu\nfnv1a64=%016llx\n", (unsigned long long)x->length,
      (unsigned long long)x->digest);
  x->head.declares_length = 1;
  x->head.content_length = (uint64_t)n;
  if (ghsrv_request_respond(x->request, &x->head, 0, NULL) == GHSRV_OK) {
    (void)ghsrv_request_write(x->request, x->chunk, (size_t)n, 1, NULL);
  }
  echo_done(x);
}

static void echo_read(GHSRV_Request * request, GHSRV_Result result,
    const uint8_t * data, size_t len, int end, void * user_data) {
  EchoExchange * x = (EchoExchange *)user_data;
  if (result != GHSRV_OK) {
    echo_done(x);
    return;
  }
  x->length += len;
  x->digest = echo_digest(x->digest, data, len);
  if (x->route == ECHO_DIGEST) {
    if (end) {
      echo_report(x);
    } else if (ghsrv_request_read(request, echo_read, x, NULL) != GHSRV_OK) {
      echo_done(x);
    }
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
  if (end && x->route == ECHO_TRAILERS) {
    if (len > 0 &&
        ghsrv_request_write(request, data, len, 0, NULL) != GHSRV_OK) {
      echo_done(x);
      return;
    }
    echo_trail(x);
    return;
  }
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

// Appends one line to @p out, of @p cap bytes, with @p at of them used; a
// line that does not fit is left out whole.
static inline void echo_line(char * out, size_t cap, size_t * at,
    const char * name, const char * value, size_t len) {
  size_t n = strlen(name);
  if (len > cap || n + len + 2 > cap - *at) {
    return;
  }
  memcpy(out + *at, name, n);
  out[*at + n] = '=';
  memcpy(out + *at + n + 1, value, len);
  out[*at + n + 1 + len] = '\n';
  *at += n + len + 2;
}

static inline void echo_text(char * out, size_t cap, size_t * at,
    const char * name, const char * value) {
  echo_line(out, cap, at, name, value, strlen(value));
}

/**
 * @brief Answer @p request with what the server knows of it, and let go of
 *        it.
 */
static inline void echo_whoami(GHSRV_Request * request) {
  char body[1024];
  char text[GCU_SOCKET_ADDRESS_STRING_MAX + 32];
  size_t n = 0;
  const GHSRV_RequestHead * head = ghsrv_request_head(request);
  echo_text(body, sizeof body, &n, "protocol", ghsrv_request_protocol(request));
  echo_text(body, sizeof body, &n, "scheme", ghsrv_request_scheme(request));
  if (head != NULL && head->authority != NULL) {
    echo_line(body, sizeof body, &n, "authority", head->authority,
        head->authority_len);
  }
  // How many cookies came: HTTP/2 may send each in a field of its own, and
  // the request has them joined in one.
  for (size_t i = 0; head != NULL && i < head->field_count; i++) {
    const GHSRV_Field * f = &head->fields[i];
    if (echo_name_is(f, "cookie", 6) && f->value_len > 0) {
      size_t cookies = 1;
      for (size_t k = 0; k < f->value_len; k++) {
        cookies += f->value[k] == ';';
      }
      (void)snprintf(text, sizeof text, "%zu", cookies);
      echo_text(body, sizeof body, &n, "cookies", text);
    }
  }
  GHSRV_ClientInfo client;
  if (ghsrv_request_client(request, &client) == GHSRV_OK) {
    echo_text(body, sizeof body, &n, "client",
        client.source == GHSRV_CLIENT_DIRECT      ? "direct"
            : client.source == GHSRV_CLIENT_FORWARDED ? "forwarded"
                                                      : "x-forwarded-for");
    if (client.node != NULL) {
      echo_text(body, sizeof body, &n, "node", client.node);
    }
    if (client.has_address &&
        gcu_socket_address_format(&client.address, text, sizeof text) ==
            GCU_SOCKET_OK) {
      echo_text(body, sizeof body, &n, "address", text);
    }
  }
  GCU_Socket_Address peer;
  if (ghsrv_request_peer_address(request, &peer) == GHSRV_OK &&
      gcu_socket_address_format(&peer, text, sizeof text) == GCU_SOCKET_OK) {
    echo_text(body, sizeof body, &n, "peer", text);
  }
  const GHSRV_TlsInfo * tls = ghsrv_request_tls(request);
  if (tls == NULL) {
    echo_text(body, sizeof body, &n, "tls", "none");
  } else {
    (void)snprintf(text, sizeof text, "%04x", (unsigned)tls->version);
    echo_text(body, sizeof body, &n, "tls", text);
    (void)snprintf(text, sizeof text, "%04x", (unsigned)tls->suite);
    echo_text(body, sizeof body, &n, "suite", text);
    echo_line(body, sizeof body, &n, "alpn",
        tls->alpn == NULL ? "" : (const char *)tls->alpn, tls->alpn_len);
    echo_line(body, sizeof body, &n, "sni",
        tls->server_name == NULL ? "" : (const char *)tls->server_name,
        tls->server_name_len);
    echo_text(body, sizeof body, &n, "client-certificate",
        tls->client_auth == GTLS_CLIENT_AUTH_AUTHENTICATED ? "authenticated"
                                                           : "none");
    echo_text(body, sizeof body, &n, "client-auth",
        tls->client_auth == GTLS_CLIENT_AUTH_AUTHENTICATED ? "authenticated"
            : tls->client_auth == GTLS_CLIENT_AUTH_DECLINED  ? "declined"
            : tls->client_auth == GTLS_CLIENT_AUTH_REFUSED   ? "refused"
            : tls->client_auth == GTLS_CLIENT_AUTH_PENDING   ? "pending"
                                                             : "not-requested");
    (void)snprintf(text, sizeof text, "%zu", tls->client_chain.count);
    echo_text(body, sizeof body, &n, "chain", text);
    echo_text(body, sizeof body, &n, "post-handshake",
        tls->client_chain.post_handshake ? "1" : "0");
    echo_text(body, sizeof body, &n, "revocation",
        tls->revocation.summary == GTLS_REVOCATION_CHECKED     ? "checked"
            : tls->revocation.summary == GTLS_REVOCATION_PARTLY ? "partly"
            : tls->revocation.summary == GTLS_REVOCATION_RESUMED ? "resumed"
            : tls->revocation.summary == GTLS_REVOCATION_BAD_STAPLE
            ? "bad-staple"
            : "not-run");
  }
  GHSRV_ResponseHead h;
  memset(&h, 0, sizeof h);
  h.status = 200;
  h.declares_length = 1;
  h.content_length = n;
  if (ghsrv_request_respond(request, &h, 0, NULL) == GHSRV_OK) {
    (void)ghsrv_request_write(request, body, n, 1, NULL);
  }
  ghsrv_request_release(request);
}

/** How many requests `/own-name` has answered 421. */
static inline GCU_Atomic_Size * echo_misdirected(void) {
  static GCU_Atomic_Size count;
  return &count;
}

/**
 * @brief Answer `/misdirected` with how many `/own-name` requests were
 *        answered 421, which shows that a client did share a connection
 *        between names before it was told not to.
 */
static inline void echo_misdirected_count(GHSRV_Request * request) {
  char body[64];
  const int n = snprintf(body, sizeof body, "misdirected=%zu\n",
      gcu_atomic_size_load(echo_misdirected()));
  GHSRV_ResponseHead h;
  memset(&h, 0, sizeof h);
  h.status = 200;
  h.declares_length = 1;
  h.content_length = (uint64_t)n;
  if (ghsrv_request_respond(request, &h, 0, NULL) == GHSRV_OK) {
    (void)ghsrv_request_write(request, body, (size_t)n, 1, NULL);
  }
  ghsrv_request_release(request);
}

/**
 * @brief Answer `/own-name`: as `/whoami` when the request is for the name
 *        the connection was opened with (SNI), and 421 when it is for
 *        another, which a client that shares one connection between names
 *        then sends again on a connection of that name's own (RFC 9110
 *        section 15.5.20).
 */
static inline void echo_own_name(GHSRV_Request * request) {
  const GHSRV_RequestHead * head = ghsrv_request_head(request);
  const GHSRV_TlsInfo * tls = ghsrv_request_tls(request);
  if (tls != NULL && tls->server_name_len > 0 && head != NULL &&
      head->authority != NULL) {
    const size_t n = tls->server_name_len;
    int own = head->authority_len >= n &&
        (head->authority_len == n || head->authority[n] == ':');
    for (size_t i = 0; own && i < n; i++) {
      own = tolower((unsigned char)head->authority[i]) ==
          tolower((unsigned char)tls->server_name[i]);
    }
    if (!own) {
      (void)gcu_atomic_size_fetch_add(echo_misdirected(), 1);
      GHSRV_ResponseHead h;
      memset(&h, 0, sizeof h);
      h.status = 421;
      h.declares_length = 1;
      (void)ghsrv_request_respond(request, &h, 1, NULL);
      ghsrv_request_release(request);
      return;
    }
  }
  echo_whoami(request);
}

// The number that follows @p prefix and ends the target; -1 when the target
// is not that.
static inline int64_t echo_number_after(
    const char * target, size_t len, const char * prefix, uint64_t most) {
  const size_t n = strlen(prefix);
  if (len <= n || memcmp(target, prefix, n) != 0) {
    return -1;
  }
  uint64_t value = 0;
  for (size_t i = n; i < len; i++) {
    if (target[i] < '0' || target[i] > '9') {
      return -1;
    }
    value = value * 10 + (uint64_t)(target[i] - '0');
    if (value > most) {
      return -1;
    }
  }
  return (int64_t)value;
}

/** How many `/slow/N` threads still hold their request. A program waits for
 *  none before it destroys its server, which refuses while one does. */
static inline GCU_Atomic_Size * echo_slow_running(void) {
  static GCU_Atomic_Size running;
  return &running;
}

/** One `/slow/N` request. */
typedef struct EchoSlow {
  GHSRV_Request * request;
  unsigned ms;
} EchoSlow;

// Waits, then answers. Calls on a request may come from any thread; one on a
// request that has been canceled meanwhile is refused.
static GCU_THREAD_FUNC_RETURN_T GCU_THREAD_FUNC_CALLING_CONVENTION echo_wait(
    GCU_THREAD_FUNC_ARG_T arg) {
  EchoSlow * slow = (EchoSlow *)arg;
  gcu_thread_sleep(slow->ms);
  static const char body[] = "slow\n";
  GHSRV_ResponseHead h;
  memset(&h, 0, sizeof h);
  h.status = 200;
  h.declares_length = 1;
  h.content_length = sizeof body - 1;
  if (ghsrv_request_respond(slow->request, &h, 0, NULL) == GHSRV_OK) {
    (void)ghsrv_request_write(slow->request, body, sizeof body - 1, 1, NULL);
  }
  ghsrv_request_release(slow->request);
  free(slow);
  (void)gcu_atomic_size_fetch_sub(echo_slow_running(), 1);
  return (GCU_THREAD_FUNC_RETURN_T)0;
}

static inline void echo_slow(GHSRV_Request * request, unsigned ms) {
  EchoSlow * slow = (EchoSlow *)malloc(sizeof *slow);
  GCU_Thread thread;
  if (slow != NULL) {
    slow->request = request;
    slow->ms = ms;
    (void)gcu_atomic_size_fetch_add(echo_slow_running(), 1);
    if (gcu_thread_create(&thread, echo_wait, slow) == 0) {
      (void)gcu_thread_detach(thread);
      return;
    }
    (void)gcu_atomic_size_fetch_sub(echo_slow_running(), 1);
    free(slow);
  }
  ghsrv_request_release(request); // answered 500 by the server
}

// `/pha`'s answer: what `/whoami` says, led by how the question went.
static void echo_pha_answered(
    GHSRV_Request * request, GHSRV_Result result, void * user_data) {
  (void)user_data;
  char body[1280];
  size_t n = 0;
  echo_text(body, sizeof body, &n, "pha",
      result == GHSRV_OK              ? "ok"
          : result == GHSRV_ERR_CANCELLED ? "refused"
                                          : "failed");
  const GHSRV_TlsInfo * tls = ghsrv_request_tls(request);
  if (tls != NULL) {
    echo_text(body, sizeof body, &n, "client-auth",
        tls->client_auth == GTLS_CLIENT_AUTH_AUTHENTICATED ? "authenticated"
            : tls->client_auth == GTLS_CLIENT_AUTH_DECLINED ? "declined"
                                                            : "none");
    char text[32];
    (void)snprintf(text, sizeof text, "%zu", tls->client_chain.count);
    echo_text(body, sizeof body, &n, "chain", text);
    echo_text(body, sizeof body, &n, "post-handshake",
        tls->client_chain.post_handshake ? "1" : "0");
  }
  GHSRV_ResponseHead h;
  memset(&h, 0, sizeof h);
  h.status = 200;
  h.declares_length = 1;
  h.content_length = n;
  if (ghsrv_request_respond(request, &h, 0, NULL) == GHSRV_OK) {
    (void)ghsrv_request_write(request, body, n, 1, NULL);
  }
  ghsrv_request_release(request);
}

/**
 * @brief Answer `/pha`: ask the client for a certificate and answer when it
 *        has replied.
 */
static inline void echo_pha(GHSRV_Request * request, GTLS_ClientAuthMode mode) {
  GHSRV_Completion done;
  memset(&done, 0, sizeof done);
  done.fn = echo_pha_answered;
  GHSRV_Result r = ghsrv_request_request_client_auth(
      request, mode == GTLS_CLIENT_AUTH_REQUIRE ? mode
                                                : GTLS_CLIENT_AUTH_REQUEST,
      &done);
  if (r == GHSRV_OK) {
    return; // the completion answers, and lets go
  }
  char body[64];
  const int n = snprintf(body, sizeof body, "pha=%s\n",
      r == GHSRV_ERR_UNSUPPORTED ? "unsupported"
          : r == GHSRV_ERR_INVALID ? "invalid"
          : r == GHSRV_ERR_LIMIT   ? "limit"
                                   : "failed");
  GHSRV_ResponseHead h;
  memset(&h, 0, sizeof h);
  h.status = 200;
  h.declares_length = 1;
  h.content_length = (uint64_t)n;
  if (ghsrv_request_respond(request, &h, 0, NULL) == GHSRV_OK) {
    (void)ghsrv_request_write(request, body, (size_t)n, 1, NULL);
  }
  ghsrv_request_release(request);
}

// Answers with a short text, and lets the request go.
static inline void echo_reply(
    GHSRV_Request * request, const char * body, size_t n) {
  GHSRV_ResponseHead h;
  memset(&h, 0, sizeof h);
  h.status = 200;
  h.declares_length = 1;
  h.content_length = (uint64_t)n;
  if (ghsrv_request_respond(request, &h, 0, NULL) == GHSRV_OK) {
    (void)ghsrv_request_write(request, body, n, 1, NULL);
  }
  ghsrv_request_release(request);
}

/** Answers a target under `/early/`; 0 when it is none of them. */
static inline int echo_early(GHSRV_Request * request) {
  const GHSRV_RequestHead * head = ghsrv_request_head(request);
  GCU_Atomic_Size * runs = echo_early_runs();
  char body[160];
  size_t n = 0;
  if (echo_target_is(head, "/early/count")) {
    n = (size_t)snprintf(body, sizeof body, "safe=%zu\nunsafe=%zu\nrefuse=%zu\n",
        gcu_atomic_size_load(&runs[ECHO_EARLY_SAFE]),
        gcu_atomic_size_load(&runs[ECHO_EARLY_UNSAFE]),
        gcu_atomic_size_load(&runs[ECHO_EARLY_REFUSE]));
    echo_reply(request, body, n);
    return 1;
  }
  const int state = echo_target_is(head, "/early/state");
  if (echo_target_is(head, "/early/safe")) {
    (void)gcu_atomic_size_fetch_add(&runs[ECHO_EARLY_SAFE], 1);
  } else if (echo_target_is(head, "/early/unsafe")) {
    (void)gcu_atomic_size_fetch_add(&runs[ECHO_EARLY_UNSAFE], 1);
  } else if (echo_target_is(head, "/early/refuse")) {
    (void)gcu_atomic_size_fetch_add(&runs[ECHO_EARLY_REFUSE], 1);
  } else if (!state) {
    return 0;
  }
  const GHSRV_EarlyMark mark = ghsrv_request_early(request);
  echo_text(body, sizeof body, &n, "early",
      mark == GHSRV_EARLY_BEFORE_HANDSHAKE ? "before-handshake"
          : mark == GHSRV_EARLY_DEFERRED   ? "deferred"
          : mark == GHSRV_EARLY_FORWARDED  ? "forwarded"
                                           : "none");
  echo_text(body, sizeof body, &n, "protocol", ghsrv_request_protocol(request));
  if (state) {
    const GHSRV_TlsInfo * tls = ghsrv_request_tls(request);
    char version[8];
    if (tls != NULL) {
      (void)snprintf(version, sizeof version, "%04x", (unsigned)tls->version);
    }
    echo_text(body, sizeof body, &n, "tls", tls == NULL ? "none" : version);
  }
  echo_reply(request, body, n);
  return 1;
}

/**
 * @brief The handler: pass it to the server with an ::EchoConfig as its
 *        user data.
 */
static inline void echo_handler(GHSRV_Request * request, void * user_data) {
  const EchoConfig * config = (const EchoConfig *)user_data;
  const GHSRV_RequestHead * head = ghsrv_request_head(request);
  (void)gcu_atomic_size_fetch_add(echo_requests(), 1);
  if (head != NULL && head->method_len == 3 &&
      memcmp(head->method, "GET", 3) == 0 && head->target_len == 4 &&
      memcmp(head->target, "/pha", 4) == 0) {
    echo_pha(request, config->pha_mode);
    return;
  }
  if (head != NULL && head->method_len == 3 &&
      memcmp(head->method, "GET", 3) == 0 && head->target_len == 6 &&
      memcmp(head->target, "/count", 6) == 0) {
    char body[48];
    const int n = snprintf(body, sizeof body, "count=%zu\n",
        gcu_atomic_size_load(echo_requests()));
    GHSRV_ResponseHead h;
    memset(&h, 0, sizeof h);
    h.status = 200;
    h.declares_length = 1;
    h.content_length = (uint64_t)n;
    if (ghsrv_request_respond(request, &h, 0, NULL) == GHSRV_OK) {
      (void)ghsrv_request_write(request, body, (size_t)n, 1, NULL);
    }
    ghsrv_request_release(request);
    return;
  }
  if (head != NULL && head->method_len == 3 &&
      memcmp(head->method, "GET", 3) == 0 && head->target_len == 7 &&
      memcmp(head->target, "/whoami", 7) == 0) {
    echo_whoami(request);
    return;
  }
  if (head != NULL && head->target_len > 7 &&
      memcmp(head->target, "/early/", 7) == 0 && echo_early(request)) {
    return;
  }
  if (head != NULL && head->target_len == 9 &&
      memcmp(head->target, "/own-name", 9) == 0) {
    echo_own_name(request);
    return;
  }
  if (head != NULL && head->target_len == 12 &&
      memcmp(head->target, "/misdirected", 12) == 0) {
    echo_misdirected_count(request);
    return;
  }
  int64_t large = -1;
  EchoRoute route = ECHO_BACK;
  if (head != NULL) {
    const int64_t ms = echo_number_after(
        head->target, head->target_len, "/slow/", ECHO_SLOW_MAX_MS);
    if (ms >= 0) {
      echo_slow(request, (unsigned)ms);
      return;
    }
    large = echo_number_after(
        head->target, head->target_len, "/large/", ECHO_LARGE_MAX);
    if (head->target_len == 7 && memcmp(head->target, "/digest", 7) == 0) {
      route = ECHO_DIGEST;
    } else if (head->target_len == 9 &&
        memcmp(head->target, "/trailers", 9) == 0) {
      route = ECHO_TRAILERS;
    }
  }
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
  x->route = route;
  x->length = 0;
  x->digest = ECHO_DIGEST_EMPTY;
  int is_head = head->method_len == 4 && memcmp(head->method, "HEAD", 4) == 0;
  int is_get = head->method_len == 3 && memcmp(head->method, "GET", 3) == 0;
  int has_content = 0;
  int has_length = 0;
  uint64_t length = 0;
  for (size_t i = 0; i < head->field_count; i++) {
    const GHSRV_Field * f = &head->fields[i];
    if (echo_name_is(f, "content-length", 14)) {
      // The engine has validated the field before any handler sees it: one
      // field, one value of digits within the configured bound, the length it
      // frames the content by.
      has_length = 1;
      length = 0;
      for (size_t k = 0; k < f->value_len; k++) {
        length = length * 10 + (uint64_t)(f->value[k] - '0');
      }
      has_content = length > 0;
    } else if (echo_name_is(f, "transfer-encoding", 17)) {
      has_content = 1;
    }
  }
  unsigned major = 0;
  unsigned minor = 0;
  (void)ghsrv_request_version(request, &major, &minor);
  if (!has_length && !is_get && major == 2) {
    has_content = 1;
  }
  GHSRV_ResponseHead h;
  memset(&h, 0, sizeof h);
  h.status = 200;
  uint64_t generate = config != NULL ? config->generate : 0;
  if (large >= 0) {
    generate = (uint64_t)large;
  }
  if (is_get && generate > 0) {
    h.declares_length = 1;
    h.content_length = generate;
    x->left = generate;
    if (ghsrv_request_respond(request, &h, 0, NULL) != GHSRV_OK) {
      echo_done(x);
      return;
    }
    echo_generate(request, GHSRV_OK, x);
    return;
  }
  if (route != ECHO_BACK && !is_head) {
    // Read even when there is none: what is answered is about the content.
  } else if (is_head || !has_content) {
    h.declares_length = 1;
    h.content_length = 0;
    (void)ghsrv_request_respond(request, &h, 1, NULL);
    echo_done(x);
    return;
  }
  if (has_length && route == ECHO_BACK) {
    h.declares_length = 1;
    h.content_length = length;
  }
  x->head = h;
  if (ghsrv_request_read(request, echo_read, x, NULL) != GHSRV_OK) {
    echo_done(x);
  }
}

#endif // GHSRV_EXAMPLES_ECHO_H
