# HTTP Server: design

**Status:** design. The library is a scaffold: apart from *What exists*, this
document describes what is planned, and none of it is implemented yet.

## Purpose

An HTTP server runtime (`GHSRV`). Its aim is that a program can listen on a
port and serve HTTP/1.1, HTTP/2 and WebSocket, in the clear or over TLS 1.2 and
1.3, directly or behind proxies and load balancers, without blocking a thread
and without writing the rules in between. It joins the
[http](https://github.com/Ghoti-io/http) codec, which does no I/O, to
[net](https://github.com/Ghoti-io/net)'s connections, and owns what neither
has: which protocol a connection speaks, when to read and when to stop, what to
send when the codec refuses input, how long anything may take, how much memory
a peer can make it hold, and how to drain and stop.

## Layering

The Ghoti.io network libraries are built in four layers:

1. **Operating-system primitives** in
   [cutil](https://github.com/Ghoti-io/cutil): sockets, the event loop, and the
   system resolver.
2. **Codecs**, one library per protocol family, with no I/O: bytes in and bytes
   out, testable and fuzzable without a network. `http`,
   [tls](https://github.com/Ghoti-io/tls) and
   [dns](https://github.com/Ghoti-io/dns) are codecs.
3. **The connection layer**, `net`: dialing, listening, byte streams,
   deadlines, memory accounting and TLS wrapping. It holds nothing specific to
   one protocol.
4. **Runtimes**, one per protocol and role, each a codec joined to `net`:
   `http-server`, [http-client](https://github.com/Ghoti-io/http-client) and
   [dns-client](https://github.com/Ghoti-io/dns-client).

A codec takes the bare protocol name, its runtimes take `<protocol>-server` and
`<protocol>-client`, and the connection layer has the one neutral name.

This library is layer 4, a runtime: the `http` codec joined to `net`. It
carries its own revocation fetcher (one plain-HTTP GET or POST, no proxy, no
pool, no TLS) until `http-client` exists; it then takes the fetcher from there.

The layering fixes what may depend on what. A codec never depends on `net` or
on a runtime, so it stays testable without a network. `net` never depends on a
runtime, so a resolver such as `dns-client`, which needs `net`'s sockets, plugs
into `net`'s resolver interface instead of being called by it. A runtime
depends on its codec and on `net`, and never on another protocol's runtime
except where its design says why.

## Scope

- **Protocols.** HTTP/1.1 as a server (RFC 9112); HTTP/2 selected by ALPN or by
  prior knowledge (RFC 9113); WebSocket over both (RFC 6455, RFC 8441); and the
  message rules the versions share (RFC 9110).
- **Engines with a role.** The protocol engines do no I/O of their own, and
  nothing in them assumes the connection was accepted, so a client can use them
  too.
- **Authority and proxies.** A request for an authority the connection does not
  serve is answered 421. `Forwarded` and `X-Forwarded-*` are believed only from
  configured proxies; the PROXY protocol comes through `net`.
- **TLS decisions.** Client certificates and post-handshake authentication,
  early data under RFC 8470, and revocation checking of client certificates,
  with a fetcher for OCSP responses and CRLs.
- **Timeouts and limits** on every quantity a peer controls, inside one memory
  budget, including the HTTP/2-specific resource-exhaustion patterns.
- **Operations.** Draining, stopping and reloading without dropping listening
  sockets; request objects usable from other threads; counters and logs that
  carry no secrets.

## Outside this library

Refused, each for a reason: `Upgrade: h2c` (deprecated by RFC 9113, section
3.1; the field is ignored and the request served as HTTP/1.1), server push, and
acting as a proxy (a plain CONNECT goes to a tunnel hook the application
registers, or is answered 501). Routing, cookies, content codings and static
files are the application's. HTTP/3 is planned once a QUIC library exists.

## Standards

The texts this design cites, each pinned by SHA-256 in
`tools/specs/SHA256SUMS` with its URL in `tools/specs/SOURCES`.
`tools/specs/fetch.sh` puts them in `.specs/` (untracked) and fails on any byte
that differs from the pin, so a clause cited here is read in the text it was
cited from.

| Text | What it decides here |
| --- | --- |
| RFC 9110 | HTTP semantics: the rules every version shares (`100-continue`, content after HEAD, 1xx, 204 and 304, the framing fields, `Date`, `Upgrade`, 421) |
| RFC 9111 | HTTP caching, which RFC 9110's rules for 304 refer to; the server itself caches nothing |
| RFC 9112 | HTTP/1.1 message syntax and connection management (persistence, pipelining, the staged close) |
| RFC 9113 | HTTP/2, including the cleartext start by prior knowledge, the TLS requirements and the abuse limits |
| RFC 7540 | the earlier HTTP/2 text, whose section numbers HTTP/2 conformance suites still use |
| RFC 7541 | HPACK, whose table and header-list sizes the server advertises |
| RFC 9218 | extensible priorities, read for the scheduler's per-stream weight |
| RFC 6455 | WebSocket, including the `Origin` check and the close order |
| RFC 8441 | WebSocket over HTTP/2 (extended CONNECT) |
| RFC 7301 | ALPN, which selects HTTP/2 or HTTP/1.1 over TLS |
| RFC 8470 | early data in HTTP, `Early-Data` and 425 |
| RFC 8740 | HTTP/2 with TLS 1.3: post-handshake authentication is not used under HTTP/2 |
| RFC 8737 | the TLS-ALPN-01 challenge, the use the raw-connection hook leaves room for |
| RFC 9325 | recommendations for TLS, among them HSTS support and ticket-key handling |
| RFC 6585 | 429 and 431 |
| RFC 7239 | `Forwarded`, believed only from configured proxies |
| RFC 6797 | HSTS, sent only over TLS |
| RFC 3986 | URI syntax: the authority a request names, normalized before it is checked |
| RFC 9525 | service identity: matching an authority to the names a certificate carries |
| RFC 9651 | structured fields, the syntax of the `priority` field |
| RFC 6960, RFC 5019 | OCSP and its lightweight HTTP profile, for the revocation fetcher |
| NIST SP 800-52r2 | TLS configuration guidance: client-certificate revocation checking, early data |
| CVE-2019-9511 to CVE-2019-9518, CVE-2023-44487, CVE-2025-8671 | the HTTP/2 resource-exhaustion patterns, each answered by a limit and a test |

## Dependencies

It depends on `cutil` today, for the allocator. A library is declared as a
dependency only once code here calls into it, so each of these is added by the
commit that first does:

- [certificate](https://github.com/Ghoti-io/certificate), for matching a client
  certificate's names and finding its OCSP responder.
- `tls`, for TLS configuration, client certificates and early data.
- `net`, for listening, connections, deadlines and the memory budget.
- `http`, for the HTTP/1.1, HTTP/2 and WebSocket codecs.

`make check-edges` enforces the declared list: an `#include` of another
Ghoti.io library, or a `NEEDED` entry for one, that is not declared fails the
build.

## What exists

- The result vocabulary, `GHSRV_Result`, with `ghsrv_result_string`: the nine
  codes every Ghoti.io library shares, in the same order, then the shared
  vocabulary's optional pair, `GHSRV_ERR_REFUSED` (9) and `GHSRV_ERR_CANCELLED`
  (10), in the order and with the numbers they have in every Ghoti.io library
  that uses them. *Results* below says when each is returned.
- The version: `GHSRV_VERSION_MAJOR`, `_MINOR`, `_PATCH`, `_STRING` and
  `_NUMBER` for the headers, and `ghsrv_version_string` and
  `ghsrv_version_number` for the linked library. The version and the symbol
  namespace token are generated from the Makefile, so the token in every
  exported symbol is the one that names the shared library, the pkg-config file
  and the install directory.
- `GHSRV_Allocator`, cutil's `GCU_Allocator` under this library's name, and
  `ghsrv_allocator_default`.
- Unit tests of all of the above; a fuzz harness, `tests/fuzz/fuzz_core.cpp`,
  that drives the same entry points until the first function that reads input
  brings a harness for its format; and the gates `make test` runs.

## Results

A function that can fail returns `GHSRV_Result`; zero is success. Output
parameters come last and are written only on success, and on failure nothing
is left allocated for the caller to free.

Two codes are added to the shared nine, because a server has two outcomes the
nine cannot say, and an application must tell each from a fault:

- **`GHSRV_ERR_REFUSED`**: a well-formed request the server declines to carry
  out because it is draining or because its memory budget is nearly spent.
  Nothing was done, and the same request may succeed later or on another
  instance. It is not `GHSRV_ERR_LIMIT`, which says a configured cap on one
  message or connection was passed, nor `GHSRV_ERR_OOM`, which says an
  allocation failed: a refusal happens before anything is attempted, on
  purpose.
- **`GHSRV_ERR_CANCELLED`**: the request a call acts on was canceled, once,
  because the peer reset it, the connection was lost, a timeout fired, or a
  drain reached its deadline. From then on every call on that request returns
  it, and the request object stays valid until the application releases it.

Both are appended before `GHSRV_RESULT_COUNT`, in the order the shared
vocabulary gives them, so the nine keep their numbers and 9 and 10 mean the
same here as in every other Ghoti.io library that uses them.

## Conventions the code will follow

- **Allocation.** Everything allocated for a caller goes through the allocator
  the caller gave, NULL meaning `ghsrv_allocator_default()`, and is freed by
  the matching `_free` or `_destroy`. Nothing calls `malloc` directly.
- **Limits.** Every quantity a peer or an input can make unbounded gets a cap
  in a `GHSRV_Limits` structure with a `ghsrv_limits_default()` initializer,
  added with the first code that meets such a quantity. Exceeding a cap is
  `GHSRV_ERR_LIMIT`, never a silent truncation.
- **Threads.** An object is used from one thread at a time unless its header
  says otherwise.
- **Names.** Every public type, function and macro starts with `GHSRV_` or
  `ghsrv_`, and every exported symbol is renamed into the version namespace in
  `namespace.h`.
