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
 * The revocation fetcher's parts: the `http:` URL reader, the request a want
 * becomes, and (fetch.h) the per-loop fetch core. Nothing here is public: no
 * URL, header or method is a caller's to choose, and a response is bytes that
 * `tls` and `certificate` judge.
 */

#ifndef GHOTI_IO_GHSRV_FETCH_INTERNAL_H
#define GHOTI_IO_GHSRV_FETCH_INTERNAL_H

#include <ghoti.io/http-server/macros.h>

#include <ghoti.io/http-server/allocator.h>
#include <ghoti.io/http-server/core.h>
#include <ghoti.io/http-server/engine.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** The longest URL the fetcher reads, and so the longest it writes. */
#define GHSRV_FETCH_URL_MAX 2048u
/** The longest host name (RFC 1035 section 2.3.4, without the root dot). */
#define GHSRV_FETCH_HOST_MAX 253u
/** RFC 5019 section 5: a GET URL is at most this many octets. */
#define GHSRV_FETCH_GET_URL_MAX 255u
/** URLs tried for one want; the 9th and later are never fetched. */
#define GHSRV_FETCH_URLS_MAX 8u
/** Fetches one suspended handshake has running at once; the rest of its wants wait their turn. */
#define GHSRV_FETCH_PER_SUSPENSION_MAX 4u
/** Interim (1xx) responses skipped before the final one; a ninth fails the URL. */
#define GHSRV_FETCH_INTERIM_MAX 8u
/** How soon a pressed budget is looked at again, in milliseconds. */
#define GHSRV_FETCH_RETRY_MS 50u

/**
 * @brief An `http:` URL as the reader found it: pointers into the text it
 *        was given, which must outlive this.
 */
typedef struct GHSRV_FetchUrl {
  const char * host;    ///< The host as written; an IPv6 literal without its brackets.
  size_t host_len;
  int ipv6;             ///< `host` is an IPv6 literal.
  uint16_t port;        ///< 1 to 65535; 80 when the URL gave none.
  int explicit_port;    ///< The URL gave a port.
  const char * authority; ///< The authority as written (what `Host` carries, RFC 9112 section 3.2).
  size_t authority_len;
  const char * path;    ///< The path and query as written; empty when the URL has none.
  size_t path_len;
} GHSRV_FetchUrl;

/**
 * @brief Read an `http:` URL, strictly (documentation/design.md, "The URL
 *        reader").
 *
 * Only the scheme `http` (any case) with an authority; at most
 * ::GHSRV_FETCH_URL_MAX octets, every one printable ASCII 0x21 to 0x7E, no
 * backslash and no `#`; no userinfo; a host of 1 to ::GHSRV_FETCH_HOST_MAX
 * octets that is a registered name without percent-encoding, a dotted-quad
 * IPv4 address (four decimal octets, no leading zeros; a host whose last
 * label is a number but is not one is refused, so no spelling the resolver
 * would read as an address, `127.1` or `0x7f.1`, gets through as a name) or
 * a bracketed IPv6 address without a zone; a port of decimal 1 to 65535. The
 * path and query are not changed, and are RFC 3986 `path-abempty` and
 * `query`: pchar, `/` and `?`, with well-formed percent-encoding.
 *
 * @param url The URL, not NUL-terminated.
 * @param len Its length.
 * @param[out] out What was read, on success only.
 * @return ::GHSRV_OK; ::GHSRV_ERR_INVALID for a URL the fetcher does not
 *         fetch, whatever the reason.
 */
GHSRV_Result ghsrv_fetch_url_parse(
    const char * url, size_t len, GHSRV_FetchUrl * out);

/**
 * @brief Read a dotted-quad IPv4 address (RFC 3986 `IPv4address`).
 * @return 1 and the four octets in @p out, 0 when @p s is not one.
 */
int ghsrv_fetch_parse_ipv4(const char * s, size_t n, uint8_t out[4]);

/**
 * @brief Read an IPv6 address (RFC 3986 `IPv6address`, an embedded IPv4
 *        tail allowed, no zone).
 * @return 1 and the sixteen octets in @p out, 0 when @p s is not one.
 */
int ghsrv_fetch_parse_ipv6(const char * s, size_t n, uint8_t out[16]);

/**
 * @brief What an address is, for the policy of where a fetch may connect.
 *
 * One class per address; a public address is none of these. An address that
 * carries another (an IPv4-mapped IPv6 address, NAT64, 6to4) is in the class
 * of the one it carries.
 */
typedef enum GHSRV_FetchAddrClass {
  GHSRV_ADDR_UNSPECIFIED = 1u << 0, ///< 0.0.0.0/8 and `::`.
  GHSRV_ADDR_LOOPBACK = 1u << 1,    ///< 127.0.0.0/8 and `::1`.
  GHSRV_ADDR_LINK_LOCAL = 1u << 2,  ///< 169.254.0.0/16 and fe80::/10.
  GHSRV_ADDR_PRIVATE = 1u << 3,     ///< RFC 1918, 100.64.0.0/10, fc00::/7 and the deprecated site-local.
  GHSRV_ADDR_METADATA = 1u << 4,    ///< A cloud's metadata service (169.254.169.254 and its kin).
  GHSRV_ADDR_MULTICAST = 1u << 5,   ///< 224.0.0.0/4, the limited broadcast and ff00::/8.
  GHSRV_ADDR_RESERVED = 1u << 6,    ///< 240.0.0.0/4, documentation and benchmarking ranges, Teredo.
  GHSRV_ADDR_ALL = 0x7fu            ///< Every class above.
} GHSRV_FetchAddrClass;

/**
 * @brief Where a fetch may connect.
 *
 * A zero policy lets a fetch go to a public address only. Each bit of
 * ::GHSRV_FetchAddrPolicy::allow lets it go to the addresses of that class
 * too; ::GHSRV_ADDR_METADATA is a class of its own, never allowed by
 * allowing link-local or private addresses.
 */
typedef struct GHSRV_FetchAddrPolicy {
  unsigned allow;       ///< ::GHSRV_FetchAddrClass bits that may be connected to.
} GHSRV_FetchAddrPolicy;

/**
 * @brief The class of an address.
 * @param family 4 or 6.
 * @param addr Four or sixteen octets, in network order.
 * @return A ::GHSRV_FetchAddrClass bit, or 0 for a public address. An unknown
 *         family or a NULL address is ::GHSRV_ADDR_RESERVED.
 */
unsigned ghsrv_fetch_addr_classify(int family, const uint8_t * addr);

/**
 * @brief Whether a fetch may connect to an address.
 * @param policy The policy; NULL is a zero one.
 * @return 1 when @p addr is public or of a class the policy allows, else 0.
 */
int ghsrv_fetch_addr_allowed(
    const GHSRV_FetchAddrPolicy * policy, int family, const uint8_t * addr);

/**
 * @brief The address a URL's host is, when it is one and not a name.
 * @param url A URL the reader read.
 * @param[out] out Sixteen octets, of which the first four are used for IPv4.
 * @return 4 or 6 for a literal, 0 for a name.
 */
int ghsrv_fetch_url_address(const GHSRV_FetchUrl * url, uint8_t out[16]);

/** @brief What one fetch asks of a responder. */
typedef enum GHSRV_FetchKind {
  GHSRV_FETCH_OCSP = 1, ///< An OCSP request (RFC 6960 appendix A.1).
  GHSRV_FETCH_CRL       ///< A CRL (RFC 5280 section 5).
} GHSRV_FetchKind;

/** @brief The most fields a fetch request carries. */
#define GHSRV_FETCH_FIELDS_MAX 5u

/**
 * @brief The request a URL and a want become: what is given to
 *        ::ghsrv_engine_request, and the content of a POST.
 *
 * Pointers are into the caller's storage or this struct; valid as long as
 * both are.
 */
typedef struct GHSRV_FetchRequest {
  const char * method;     ///< "GET" or "POST".
  size_t method_len;
  char authority[GHSRV_FETCH_HOST_MAX + 2 + 6 + 1]; ///< The `Host` value, NUL-terminated.
  size_t authority_len;
  const char * target;     ///< The request target: path and query, never empty.
  size_t target_len;
  GHSRV_Field fields[GHSRV_FETCH_FIELDS_MAX]; ///< Every field but `Host` and the framing.
  size_t field_count;
  const uint8_t * body;    ///< A POST's content; NULL for a GET.
  size_t body_len;
} GHSRV_FetchRequest;

/**
 * @brief Make the request for one URL of a want.
 *
 * An OCSP request (@p kind ::GHSRV_FETCH_OCSP with a non-empty @p request) is
 * a GET of the URL, a slash and the standard base64 of the request when the
 * whole of that is at most ::GHSRV_FETCH_GET_URL_MAX octets, and a POST of
 * the request to the URL as written otherwise (RFC 5019 section 5, RFC 6960
 * appendix A.1). Everything else is a GET of the URL as written. The fields
 * are `Connection: close`, `User-Agent`, and `Accept` or `Content-Type`:
 * nothing else, no proxy field and no credential.
 *
 * @param url The URL text, as given to ::ghsrv_fetch_url_parse; read again
 *        here, so it must be one that passed.
 * @param kind What is fetched.
 * @param request The OCSP request DER; NULL or empty for a CRL.
 * @param request_len Its length.
 * @param allocator Where the GET's target is built.
 * @param[out] out The request; its target is owned by @p storage.
 * @param[out] storage The memory the target lives in; free with
 *        ::ghsrv_fetch_request_free.
 * @return ::GHSRV_OK; ::GHSRV_ERR_INVALID (the URL is refused);
 *         ::GHSRV_ERR_OOM.
 */
GHSRV_Result ghsrv_fetch_request_build(const char * url, size_t url_len,
    GHSRV_FetchKind kind, const uint8_t * request, size_t request_len,
    const GHSRV_Allocator * allocator, GHSRV_FetchRequest * out,
    char ** storage);

/** @brief Free what ::ghsrv_fetch_request_build kept. NULL is ignored. */
void ghsrv_fetch_request_free(const GHSRV_Allocator * allocator, char * storage);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHSRV_FETCH_INTERNAL_H
