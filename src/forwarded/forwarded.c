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
 * The forwarding fields (forwarded_internal.h).
 *
 * **Reached values only.** The walk goes from the nearest proxy outwards and
 * stops at the first hop that is not a listed proxy. What lies beyond that
 * came from a peer nobody vouches for, so it is never interpreted: a line the
 * walk does not reach is not parsed, and in a line it does reach, an element
 * it does not reach is only checked to be an element, which the line's
 * quoting requires to find the next one.
 */

#include <ghoti.io/http-server/macros.h>

#include "forwarded_internal.h"

#include <ghoti.io/cutil/allocator.h>
#include <ghoti.io/http/request.h>
#include <ghoti.io/net/server.h>

#include <stdint.h>
#include <string.h>

/** A piece of the input. */
typedef struct Slice {
  const char * p;
  size_t n;
} Slice;

static int lower_ascii(int c) {
  return c >= 'A' && c <= 'Z' ? c + ('a' - 'A') : c;
}

// Whether the slice is @p lit, which is lower case, ASCII case aside.
static int is(Slice s, const char * lit) {
  size_t m = strlen(lit);
  if (s.n != m) {
    return 0;
  }
  for (size_t i = 0; i < m; i++) {
    if (lower_ascii((unsigned char)s.p[i]) != lit[i]) {
      return 0;
    }
  }
  return 1;
}

static int is_ows(char c) {
  return c == ' ' || c == '\t';
}

static int is_digit(char c) {
  return c >= '0' && c <= '9';
}

static int is_alpha(char c) {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

// tchar (RFC 9110 section 5.6.2).
static int is_tchar(char c) {
  return is_digit(c) || is_alpha(c) ||
      (c != '\0' && strchr("!#$%&'*+-.^_`|~", c) != NULL);
}

static Slice trim(const char * p, size_t n) {
  while (n > 0 && is_ows(p[0])) {
    p++;
    n--;
  }
  while (n > 0 && is_ows(p[n - 1])) {
    n--;
  }
  Slice s = {p, n};
  return s;
}

// ---- Scratch ----------------------------------------------------------------

void ghsrv_forwarded_scratch_free(
    const GHSRV_Allocator * allocator, GHSRV_ForwardedScratch * scratch) {
  if (scratch == NULL) {
    return;
  }
  gcu_allocator_free(allocator, scratch->text);
  gcu_allocator_free(allocator, scratch->spans);
  gcu_allocator_free(allocator, scratch->names);
  memset(scratch, 0, sizeof *scratch);
}

static int text_reserve(const GHSRV_Allocator * a, GHSRV_ForwardedScratch * s,
    size_t need) {
  if (need <= s->text_cap) {
    return 1;
  }
  char * p = gcu_allocator_realloc(a, s->text, need);
  if (p == NULL) {
    return 0;
  }
  s->text = p;
  s->text_cap = need;
  return 1;
}

// Room for one more element's two offsets past the first @p used.
static int spans_reserve(const GHSRV_Allocator * a, GHSRV_ForwardedScratch * s,
    size_t used) {
  if (used + 2 <= s->spans_cap) {
    return 1;
  }
  size_t cap = s->spans_cap == 0 ? 16 : s->spans_cap * 2;
  if (cap > SIZE_MAX / sizeof *s->spans) {
    return 0;
  }
  size_t * p = gcu_allocator_realloc(a, s->spans, cap * sizeof *p);
  if (p == NULL) {
    return 0;
  }
  s->spans = p;
  s->spans_cap = cap;
  return 1;
}

// ---- RFC 7239 section 4's grammar ---------------------------------------------

/** One forwarded-pair: its name, and its value as written. */
typedef struct Pair {
  Slice name;
  Slice value; ///< Without the quotes of a quoted-string.
  int quoted;  ///< So quoted-pairs are still to be undone.
} Pair;

// A token or a quoted-string (RFC 9110 sections 5.6.2 and 5.6.4) from *at;
// 0 when there is neither.
static int read_value(const char * s, size_t n, size_t * at, Pair * p) {
  size_t i = *at;
  if (i < n && s[i] == '"') {
    size_t start = ++i;
    while (i < n && s[i] != '"') {
      unsigned char c = (unsigned char)s[i];
      if (c == '\\') {
        // quoted-pair: HTAB, SP, VCHAR or obs-text.
        if (++i >= n) {
          return 0;
        }
        c = (unsigned char)s[i];
      }
      if (c != '\t' && (c < 0x20 || c == 0x7F)) {
        return 0;
      }
      i++;
    }
    if (i >= n) {
      return 0;
    }
    p->value.p = s + start;
    p->value.n = i - start;
    p->quoted = 1;
    *at = i + 1;
    return 1;
  }
  size_t start = i;
  while (i < n && is_tchar(s[i])) {
    i++;
  }
  if (i == start) {
    return 0;
  }
  p->value.p = s + start;
  p->value.n = i - start;
  p->quoted = 0;
  *at = i;
  return 1;
}

// The next forwarded-pair of the element at *at: 1 with a pair, 0 at the
// element's end, -1 when what is there is no element. No whitespace is
// allowed around ";" or "=" (RFC 7239 section 4).
static int next_pair(const char * s, size_t n, size_t * at, Pair * p) {
  size_t i = *at;
  while (i < n && s[i] == ';') {
    i++;
  }
  if (i >= n || !is_tchar(s[i])) {
    *at = i;
    return 0;
  }
  size_t start = i;
  while (i < n && is_tchar(s[i])) {
    i++;
  }
  if (i >= n || s[i] != '=') {
    return -1;
  }
  p->name.p = s + start;
  p->name.n = i - start;
  i++;
  if (!read_value(s, n, &i, p)) {
    return -1;
  }
  // What follows a pair is ";", or the element's end.
  if (i < n && s[i] != ';' && s[i] != ',' && !is_ows(s[i])) {
    return -1;
  }
  *at = i;
  return 1;
}

// Splits one field line into its elements, recording where each starts and
// ends. A list element may be empty (RFC 9110 section 5.6.1) and is skipped.
static GHSRV_Result split_line(const GHSRV_Allocator * a,
    GHSRV_ForwardedScratch * scratch, const char * s, size_t n,
    size_t * out_count) {
  size_t used = 0;
  size_t i = 0;
  while (i < n) {
    if (is_ows(s[i]) || s[i] == ',') {
      i++;
      continue;
    }
    size_t start = i;
    for (;;) {
      Pair p;
      int k = next_pair(s, n, &i, &p);
      if (k < 0) {
        return GHSRV_ERR_INVALID;
      }
      if (k == 0) {
        break;
      }
    }
    size_t end = i;
    while (i < n && is_ows(s[i])) {
      i++;
    }
    if (end == start || (i < n && s[i] != ',')) {
      return GHSRV_ERR_INVALID;
    }
    if (!spans_reserve(a, scratch, used)) {
      return GHSRV_ERR_OOM;
    }
    scratch->spans[used++] = start;
    scratch->spans[used++] = end;
  }
  *out_count = used / 2;
  return GHSRV_OK;
}

/** The parameters of one element the walk reads. */
typedef struct Element {
  Pair for_;
  Pair proto;
  Pair host;
  int has_for;
  int has_proto;
  int has_host;
} Element;

// Adds @p name to the tree of @p *used nodes, whose node 0 is its root; 0
// when it is there already. Siblings differ in one token character, so a
// name costs time in its length, however many the element gives: a client
// chooses both.
static int add_name(GHSRV_ForwardedName * names, size_t * used, Slice name) {
  size_t at = 0;
  for (size_t i = 0; i < name.n; i++) {
    const char c = (char)lower_ascii((unsigned char)name.p[i]);
    size_t next = names[at].child;
    while (next != 0 && names[next].c != c) {
      next = names[next].sibling;
    }
    if (next == 0) {
      next = (*used)++;
      memset(&names[next], 0, sizeof names[next]);
      names[next].c = c;
      names[next].sibling = names[at].child;
      names[at].child = next;
    }
    at = next;
  }
  if (names[at].ends) {
    return 0;
  }
  names[at].ends = 1;
  return 1;
}

// Room for the tree of an element of @p n bytes: its names are no longer.
static int names_reserve(
    const GHSRV_Allocator * a, GHSRV_ForwardedScratch * s, size_t n) {
  if (n < s->names_cap) {
    return 1;
  }
  if (n >= SIZE_MAX / sizeof *s->names) {
    return 0;
  }
  GHSRV_ForwardedName * p =
      gcu_allocator_realloc(a, s->names, (n + 1) * sizeof *p);
  if (p == NULL) {
    return 0;
  }
  s->names = p;
  s->names_cap = n + 1;
  return 1;
}

// Reads an element split_line() found. A parameter given twice makes it
// malformed, whatever the parameter (RFC 7239 section 4).
static GHSRV_Result read_element(const GHSRV_Allocator * a,
    GHSRV_ForwardedScratch * scratch, const char * s, size_t n, Element * e) {
  memset(e, 0, sizeof *e);
  if (!names_reserve(a, scratch, n)) {
    return GHSRV_ERR_OOM;
  }
  memset(scratch->names, 0, sizeof *scratch->names);
  size_t used = 1;
  size_t i = 0;
  Pair p;
  while (next_pair(s, n, &i, &p) == 1) {
    if (!add_name(scratch->names, &used, p.name)) {
      return GHSRV_ERR_INVALID;
    }
    if (is(p.name, "for")) {
      e->for_ = p;
      e->has_for = 1;
    } else if (is(p.name, "proto")) {
      e->proto = p;
      e->has_proto = 1;
    } else if (is(p.name, "host")) {
      e->host = p;
      e->has_host = 1;
    }
  }
  return GHSRV_OK;
}

// The value with its quoted-pairs undone, written at *at.
static Slice unquote(const Pair * p, char ** at) {
  char * out = *at;
  size_t k = 0;
  for (size_t i = 0; i < p->value.n; i++) {
    if (p->quoted && p->value.p[i] == '\\' && i + 1 < p->value.n) {
      i++;
    }
    out[k++] = p->value.p[i];
  }
  *at = out + k;
  Slice s = {out, k};
  return s;
}

// ---- Node identifiers ---------------------------------------------------------

/** A node: an address, or an identifier that is not one. */
typedef struct Node {
  int has_address;
  int has_port;
  GCU_Socket_Address address;
} Node;

static int read_port(Slice s, uint16_t * out) {
  unsigned long v = 0;
  if (s.n == 0 || s.n > 5) {
    return 0;
  }
  for (size_t i = 0; i < s.n; i++) {
    if (!is_digit(s.p[i])) {
      return 0;
    }
    v = v * 10 + (unsigned long)(s.p[i] - '0');
  }
  if (v > 65535) {
    return 0;
  }
  *out = (uint16_t)v;
  return 1;
}

// obfnode and obfport: "_" and then ALPHA, DIGIT, ".", "_" or "-".
static int is_obfuscated(Slice s) {
  if (s.n < 2 || s.p[0] != '_') {
    return 0;
  }
  for (size_t i = 1; i < s.n; i++) {
    char c = s.p[i];
    if (!is_alpha(c) && !is_digit(c) && c != '.' && c != '_' && c != '-') {
      return 0;
    }
  }
  return 1;
}

// An IPv4 or IPv6 address written on its own.
static int read_address(Slice s, GCU_Socket_Family family, Node * out) {
  // The longest IPv6 text is 45 characters.
  char text[46];
  if (s.n == 0 || s.n >= sizeof text || memchr(s.p, '\0', s.n) != NULL) {
    return 0;
  }
  memcpy(text, s.p, s.n);
  text[s.n] = '\0';
  if (gcu_socket_address_parse(&out->address, text, 0) != GCU_SOCKET_OK ||
      out->address.family != family) {
    return 0;
  }
  out->has_address = 1;
  return 1;
}

// IPv4 as RFC 3986 writes it: four decimal numbers with no leading zeros.
static int read_ipv4(Slice s, Node * out) {
  GHTTP_Authority a;
  if (ghttp_authority_parse(s.p, s.n, &a) != GHTTP_OK ||
      a.host_kind != GHTTP_HOST_IPV4 || a.host_len != s.n) {
    return 0;
  }
  return read_address(s, GCU_SOCKET_IPV4, out);
}

// The port after a node name, which may be an obfuscated one in `Forwarded`.
static int read_node_port(Slice s, int obfuscated_allowed, Node * out) {
  uint16_t port = 0;
  if (read_port(s, &port)) {
    if (out->has_address) {
      out->has_port = 1;
      out->address.port = port;
    }
    return 1;
  }
  return obfuscated_allowed && is_obfuscated(s);
}

// `Forwarded`'s node (RFC 7239 section 6): IPv4, "[IPv6]", "unknown" or an
// obfuscated identifier, each with an optional port.
static int read_node(Slice s, Node * out) {
  memset(out, 0, sizeof *out);
  Slice name = s;
  Slice port = {NULL, 0};
  int has_port = 0;
  if (s.n > 0 && s.p[0] == '[') {
    const char * close = memchr(s.p, ']', s.n);
    if (close == NULL) {
      return 0;
    }
    name.n = (size_t)(close - s.p) + 1;
  } else {
    const char * colon = memchr(s.p, ':', s.n);
    if (colon != NULL) {
      name.n = (size_t)(colon - s.p);
    }
  }
  if (name.n < s.n) {
    if (s.p[name.n] != ':') {
      return 0;
    }
    has_port = 1;
    port.p = s.p + name.n + 1;
    port.n = s.n - name.n - 1;
  }
  if (name.n > 2 && name.p[0] == '[') {
    Slice inner = {name.p + 1, name.n - 2};
    if (!read_address(inner, GCU_SOCKET_IPV6, out)) {
      return 0;
    }
  } else if (!read_ipv4(name, out) && !is(name, "unknown") &&
      !is_obfuscated(name)) {
    return 0;
  }
  return !has_port || read_node_port(port, 1, out);
}

// `X-Forwarded-For`'s member: IPv4, IPv4:port, IPv6 bare or in brackets,
// [IPv6]:port, or "unknown".
static int read_x_node(Slice s, Node * out) {
  memset(out, 0, sizeof *out);
  if (is(s, "unknown")) {
    return 1;
  }
  const char * colon = memchr(s.p, ':', s.n);
  if (s.n > 0 && s.p[0] == '[') {
    const char * close = memchr(s.p, ']', s.n);
    if (close == NULL) {
      return 0;
    }
    Slice inner = {s.p + 1, (size_t)(close - s.p) - 1};
    if (!read_address(inner, GCU_SOCKET_IPV6, out)) {
      return 0;
    }
    size_t used = (size_t)(close - s.p) + 1;
    if (used == s.n) {
      return 1;
    }
    Slice port = {s.p + used + 1, s.n - used - 1};
    return s.p[used] == ':' && read_node_port(port, 0, out);
  }
  if (colon == NULL) {
    return read_ipv4(s, out);
  }
  // One colon: a port follows an IPv4 address. More: an IPv6 address.
  size_t after = (size_t)(colon - s.p) + 1;
  if (memchr(s.p + after, ':', s.n - after) != NULL) {
    return read_address(s, GCU_SOCKET_IPV6, out);
  }
  Slice name = {s.p, after - 1};
  Slice port = {s.p + after, s.n - after};
  return read_ipv4(name, out) && read_node_port(port, 0, out);
}

// ---- The walk -----------------------------------------------------------------

// Takes @p node, written as @p text, as the client; whether it is a listed
// proxy, so that the walk goes on.
static int take_node(const GHSRV_ProxyTrust * trust, const Node * node,
    Slice text, GHSRV_Forwarded * out) {
  out->has_address = node->has_address;
  out->has_port = node->has_port;
  if (node->has_address) {
    out->address = node->address;
  }
  out->node = text.p;
  out->node_len = text.n;
  return node->has_address && gnio_prefix_match(trust->proxies,
                                  trust->proxy_count, &node->address);
}

// The client is unknown: the element says nothing about who reached the
// proxy that wrote it. The proxy's own address is not given in its place,
// which an address rule might accept where it would refuse the client.
static void take_nobody(GHSRV_Forwarded * out) {
  out->has_address = 0;
  out->has_port = 0;
  out->node = NULL;
  out->node_len = 0;
}

static int field_is(const GHSRV_Field * f, const char * name) {
  Slice s = {f->name, f->name_len};
  return is(s, name);
}

static int parse_scheme(Slice s, GHSRV_Forwarded * out) {
  if (is(s, "https")) {
    out->https = 1;
  } else if (!is(s, "http")) {
    return 0;
  }
  out->has_scheme = 1;
  return 1;
}

static int parse_host(Slice s, GHSRV_Forwarded * out) {
  GHTTP_Authority a;
  if (ghttp_authority_parse(s.p, s.n, &a) != GHTTP_OK) {
    return 0;
  }
  out->host = s.p;
  out->host_len = s.n;
  return 1;
}

static GHSRV_Result walk_forwarded(const GHSRV_ProxyTrust * trust,
    const GHSRV_Field * fields, size_t field_count,
    const GHSRV_Allocator * a, GHSRV_ForwardedScratch * scratch, char * at,
    GHSRV_Forwarded * out) {
  // The element the walk ends on: the last one it reads.
  Element end;
  memset(&end, 0, sizeof end);
  int going = 1;
  for (size_t line = field_count; line > 0 && going; line--) {
    const GHSRV_Field * f = &fields[line - 1];
    if (!field_is(f, "forwarded")) {
      continue;
    }
    size_t count = 0;
    GHSRV_Result r =
        split_line(a, scratch, f->value, f->value_len, &count);
    if (r != GHSRV_OK) {
      return r;
    }
    for (size_t k = count; k > 0 && going; k--) {
      size_t start = scratch->spans[2 * (k - 1)];
      size_t stop = scratch->spans[2 * (k - 1) + 1];
      r = read_element(a, scratch, f->value + start, stop - start, &end);
      if (r != GHSRV_OK) {
        return r;
      }
      out->source = GHSRV_CLIENT_FORWARDED;
      if (!end.has_for) {
        take_nobody(out);
        going = 0;
        break;
      }
      // Each hop's text overwrites the last: only the client's is kept.
      char * text_at = at;
      Slice text = unquote(&end.for_, &text_at);
      Node node;
      if (!read_node(text, &node)) {
        return GHSRV_ERR_INVALID;
      }
      going = take_node(trust, &node, text, out);
    }
  }
  if (out->source != GHSRV_CLIENT_FORWARDED) {
    return GHSRV_OK;
  }
  // What the outermost listed proxy received, from its element alone. It is
  // written past the longest node identifier, which may stand at `at`.
  char * text_at = scratch->text + scratch->text_cap / 2;
  if (end.has_proto && !parse_scheme(unquote(&end.proto, &text_at), out)) {
    return GHSRV_ERR_INVALID;
  }
  if (end.has_host && !parse_host(unquote(&end.host, &text_at), out)) {
    return GHSRV_ERR_INVALID;
  }
  return GHSRV_OK;
}

// The members of the comma-separated list in @p value from the last to the
// first, the empty ones included: with *end the value's length at first, 1
// with the next one, 0 when the first has been given. SIZE_MAX in *end says
// so, so that an empty first member is still one.
static int previous_member(const char * value, size_t * end, Slice * out) {
  if (*end == SIZE_MAX) {
    return 0;
  }
  size_t start = *end;
  while (start > 0 && value[start - 1] != ',') {
    start--;
  }
  *out = trim(value + start, *end - start);
  *end = start > 0 ? start - 1 : SIZE_MAX;
  return 1;
}

// The last member of the last line of @p name: 1 when there is one, 0 when
// no line has the name, -1 when the last is present and ends in nothing. An
// earlier member is never taken in its place: the client may have written it,
// and the proxy that added the last would then be believed about it.
static int last_value(const GHSRV_Field * fields, size_t field_count,
    const char * name, Slice * out) {
  for (size_t line = field_count; line > 0; line--) {
    const GHSRV_Field * f = &fields[line - 1];
    if (field_is(f, name)) {
      size_t start = f->value_len;
      while (start > 0 && f->value[start - 1] != ',') {
        start--;
      }
      *out = trim(f->value + start, f->value_len - start);
      return out->n > 0 ? 1 : -1;
    }
  }
  return 0;
}

static GHSRV_Result walk_x(const GHSRV_ProxyTrust * trust,
    const GHSRV_Field * fields, size_t field_count,
    GHSRV_ForwardedScratch * scratch, GHSRV_Forwarded * out) {
  char * at = scratch->text;
  if (trust->x_fields & GHSRV_X_FORWARDED_FOR) {
    // Every member the walk reaches is what a listed hop wrote, the first one
    // by the socket peer. An empty one is a hop that wrote nothing where its
    // value belongs: passing over it would take for that hop's peer what an
    // earlier one, perhaps the client itself, wrote.
    int going = 1;
    for (size_t line = field_count; line > 0 && going; line--) {
      const GHSRV_Field * f = &fields[line - 1];
      if (!field_is(f, "x-forwarded-for")) {
        continue;
      }
      size_t end = f->value_len;
      Slice member;
      while (going && previous_member(f->value, &end, &member)) {
        if (member.n == 0) {
          return GHSRV_ERR_INVALID;
        }
        Node node;
        if (!read_x_node(member, &node)) {
          return GHSRV_ERR_INVALID;
        }
        memcpy(at, member.p, member.n);
        Slice text = {at, member.n};
        out->source = GHSRV_CLIENT_X_FORWARDED_FOR;
        going = take_node(trust, &node, text, out);
      }
    }
  }
  char * text_at = scratch->text + scratch->text_cap / 2;
  Slice value;
  if (trust->x_fields & GHSRV_X_FORWARDED_PROTO) {
    const int found =
        last_value(fields, field_count, "x-forwarded-proto", &value);
    if (found < 0 || (found > 0 && !parse_scheme(value, out))) {
      return GHSRV_ERR_INVALID;
    }
  }
  if (trust->x_fields & GHSRV_X_FORWARDED_HOST) {
    const int found =
        last_value(fields, field_count, "x-forwarded-host", &value);
    if (found == 0) {
      return GHSRV_OK;
    }
    if (found < 0) {
      return GHSRV_ERR_INVALID;
    }
    memcpy(text_at, value.p, value.n);
    Slice copy = {text_at, value.n};
    if (!parse_host(copy, out)) {
      return GHSRV_ERR_INVALID;
    }
  }
  return GHSRV_OK;
}

GHSRV_Result ghsrv_forwarded_read(const GHSRV_ProxyTrust * trust,
    const GHSRV_Field * fields, size_t field_count,
    const GCU_Socket_Address * peer, const GHSRV_Allocator * allocator,
    GHSRV_ForwardedScratch * scratch, GHSRV_Forwarded * out) {
  memset(out, 0, sizeof *out);
  out->source = GHSRV_CLIENT_DIRECT;
  if (trust->syntax == GHSRV_FORWARDED_NONE || peer == NULL) {
    return GHSRV_OK;
  }
  // The node identifier and the host are each a copy of part of a value, so
  // each half of the text holds any of them.
  size_t total = 1;
  for (size_t i = 0; i < field_count; i++) {
    if (field_is(&fields[i], "forwarded") ||
        field_is(&fields[i], "x-forwarded-for") ||
        field_is(&fields[i], "x-forwarded-host") ||
        field_is(&fields[i], "x-forwarded-proto")) {
      if (fields[i].value_len > SIZE_MAX / 4 - total) {
        return GHSRV_ERR_OOM;
      }
      total += fields[i].value_len;
    }
  }
  if (!text_reserve(allocator, scratch, 2 * total)) {
    return GHSRV_ERR_OOM;
  }
  GHSRV_Result r = trust->syntax == GHSRV_FORWARDED_FORWARDED
      ? walk_forwarded(trust, fields, field_count, allocator, scratch,
            scratch->text, out)
      : walk_x(trust, fields, field_count, scratch, out);
  if (r != GHSRV_OK) {
    memset(out, 0, sizeof *out);
    out->source = GHSRV_CLIENT_DIRECT;
  }
  return r;
}
