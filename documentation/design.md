# HTTP Server: design

**Status:** in progress. The interfaces are in place and no protocol is
built: *What exists* says what is implemented and what is declared, and the
rest of this document describes what is planned.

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
cited from. The CVE records are the CVE Program's JSON files from its
`cvelistV5` repository at one fixed commit (named in `SOURCES`), not from an
API whose answer changes whenever a record is amended. `make check-specs`
checks a local copy named by `GHSRV_SPECS_FROM` against the pins, then checks
the same copy with one byte changed and fails unless that is refused; without
`GHSRV_SPECS_FROM` it reports itself skipped.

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
| RFC 8446 | TLS 1.3, whose post-handshake authentication (section 4.6.2) is what `pha_answer_ms` and `pha_max_buffered_bytes` bound, and whose early data (section 4.2.10) can be replayed (section 8), which RFC 8470 answers in HTTP |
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
- `GHSRV_Limits` and `GHSRV_Timeouts`, with `ghsrv_limits_default`,
  `ghsrv_limits_validate`, `ghsrv_timeouts_default` and
  `ghsrv_timeouts_validate` (*Limits and timeouts* below).
- The engine interface, `engine.h`: `GHSRV_Engine` with its role
  (`GHSRV_Role`) and protocol (`GHSRV_EngineKind`), bytes in and out, the time
  and one deadline, the application's calls, the events and what they carry,
  and every check the protocols share (*The engines* below). No protocol is
  built yet.
- The shared message layer, internal to the library: `Expect`, the content
  rule, the fields the library owns, `Date`, the content-length count, and the
  HTTP/1.1 server's refusal and timeout outcomes (*The shared message layer*
  below).
- `GHSRV_Request` with `ghsrv_request_retain` and `ghsrv_request_release`, and
  the ownership model they belong to (*The request object* below). No request
  is created yet.
- The pinned texts of *Standards*, fetched by `tools/specs/fetch.sh`.
- Unit tests of all of the above; a fuzz harness, `tests/fuzz/fuzz_core.cpp`,
  that drives the result strings, both settings at every value, NULL settings,
  and engine creation in every role and protocol and at every creation time,
  the edges of the time range included, until the first function that reads a
  peer's bytes brings a harness for its format; and the gates `make test`
  runs. The harness decodes every multi-byte field from fixed-width
  little-endian bytes, so a seed means the same input on a 32-bit or
  big-endian host as on the one that wrote it. `make fuzz-replay`, one of
  those gates, builds each harness with the ordinary compiler and feeds it
  every file of its committed corpus, so the corpus is a regression test
  without clang; it fails on an empty corpus, which would measure nothing.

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
  it, and the request object stays valid until the application releases it
  (*The request object*).

Both are appended before `GHSRV_RESULT_COUNT`, in the order the shared
vocabulary gives them, so the nine keep their numbers and 9 and 10 mean the
same here as in every other Ghoti.io library that uses them.

## Limits and timeouts

`GHSRV_Limits` (`limits.h`) and `GHSRV_Timeouts` (`timeouts.h`) hold every cap
and every wait of the HTTP protocols that the server owns. Each has a
`_default()` that sets every field and a `_validate()` that says whether a set
can be used. The defaults are tight enough that holding a connection open
slowly costs an attacker a connection for a bounded time, and loose enough for
real clients on slow links; each remains a setting. New connections take new
values; a connection keeps the values it started with.

**No field is zero.** There is no "unlimited", no "never" and no value that
means "the default": a zero would make one number say two things, and a wait
that never ends is the shape every slow-client attack has. `_validate()`
refuses a zero in any field, and two orderings that could never work (below).

**Every field is set, and every field is checked.** `_default()` and
`_validate()`'s zero check are generated from one list of each struct's
fields, with each field's position and default; compile-time assertions
require each field to sit at its listed position (so a field listed twice is
caught) and the list to be as long as the struct (so one left out is caught,
even when another is listed twice in its place). Each struct has one field
type throughout, so it has no padding and its size counts its fields. The
unit tests keep a list of their own, each field with its accepted default
written out, under the same two assertions; they fill a struct with two
different bytes, call `_default()` on each, and require the results to be
identical, which a field `_default()` skips cannot be, and they compare every
field with its accepted value from that list, so a new field cannot be added
without one.

**Not here.** The connection layer's settings are its own: connections in
total (10,000) and per client address (256, and 10,000 for a proxy that
forwards with `Forwarded`), TLS handshakes in progress per event loop (256),
the TLS handshake timeout (10 s), the read kept posted while reading is paused
(16 KiB), and the memory budget (512 MiB). So are the HTTP codec's caps on a
message's head (the request line, the fields, chunk lines, header lists,
frames). The cap on a message's content is here, not the codec's:
`body_max_bytes` has a status (413) and the codec's cap has none, so the engine
sets the codec's own content cap above it and this one is reached first. A
drain's deadline is given to each stop.

**The staged close's values are here.** `linger_ms` and
`linger_max_discard_bytes` bound the staged close of RFC 9112 section 9.6,
which is an HTTP rule, and the connection layer keeps the values of any one
protocol out of its settings. The connection layer owns the mechanism
(half-close, read and discard, close) and takes these two bounds from its
caller.

**Per connection, and server-wide.** An engine enforces the fields of both
structs for its own connection, except two that only mean something across
connections: `revocation_max_bytes_in_flight` and
`revocation_max_fetches_per_loop`. The server object enforces those across
its connections when it is built. `revocation_fetch_ms` runs inside the
connection layer's TLS handshake timeout, which is the connection layer's
setting, so creating a server will refuse a `revocation_fetch_ms` that does not
fit inside it; neither struct alone can check that.

**A client's waits are not here.** These are a server's timeouts. The waits a
client makes (for a response's first byte, for the rest of its head, for a
response to an `Expect: 100-continue`) are planned as the HTTP client
runtime's settings, made when that runtime is; the engines' client role takes
them from there and gets no fields for them here.

### Timeouts

When one fires, the outcome is the one in the last column; every row is a test
and a planted defect in the stage that builds its protocol.

| Field | Default | Bounds | When it fires | Why this number |
| --- | --- | --- | --- | --- |
| `h1_head_ms` | 10 s | an HTTP/1.1 request head, from its first byte to its end, however slowly it arrives | 408 and close | a real client sends its head in one round trip, so 10 s covers the slowest links many times over, while a client that drips a head a byte at a time is closed after 10 s however it paces the bytes |
| `h1_idle_ms` | 15 s | waiting for a request's first byte: from the connection's opening, and from the end of each response | the connection is closed with no response (over TLS, `close_notify` first), since no request has begun | a page's follow-up requests come within seconds, and reopening an HTTP/1.1 connection is cheap; an idle connection holds memory and a connection slot for nothing |
| `h2_header_block_ms` | 10 s | a HEADERS frame to the end of its CONTINUATION frames | GOAWAY `ENHANCE_YOUR_CALM`, because no other frame may be sent on the connection until the block ends (RFC 9113, section 6.10) | the same as a request head |
| `h2_stream_head_ms` | 10 s | a stream's opening to the end of its request head | `RST_STREAM CANCEL` | the same as a request head, per stream |
| `h2_idle_ms` | 120 s | an HTTP/2 connection with no open stream | two-step GOAWAY `NO_ERROR`, then close | one HTTP/2 connection carries all of a client's requests and reopening it costs a TLS handshake, so it is kept through the pauses of a browsing session |
| `h2_settings_ack_ms` | 10 s | the server's SETTINGS to their acknowledgment | GOAWAY `SETTINGS_TIMEOUT` (RFC 9113, section 6.5.3) | an acknowledgment is one round trip |
| `body_stall_ms` | 30 s | request content: no byte at all | the handler is canceled; HTTP/1.1: 408 and close if no response has started, else close; HTTP/2: `RST_STREAM CANCEL` | longer than a head's bound, because an upload may pause for a reason of the client's (reading a file, a network handover) |
| `body_min_bytes_per_second`, `body_rate_window_ms`, `body_rate_grace_ms` | 1 KiB/s over 10 s, after 10 s | request content arriving too slowly to finish | as for the stall | 1 KiB/s (8 kbit/s) is below the throughput of the slowest data links in ordinary use, so a client falls under it by sending slowly on purpose or over a link too poor to finish anyway; the grace period lets a transfer start (TCP slow start, the client opening its source) before the floor applies |
| `write_stall_ms` | 30 s | response writing: no byte taken by the client (a client that does not read, an HTTP/2 window held shut) | the handler is canceled; HTTP/1.1: close; HTTP/2: `RST_STREAM CANCEL`, and when no stream of the connection makes progress, GOAWAY `ENHANCE_YOUR_CALM` and close | the same as request content, in the other direction: a client that will not read holds the server's output buffers |
| `write_min_bytes_per_second`, `write_rate_window_ms`, `write_rate_grace_ms` | 1 KiB/s over 10 s, after 10 s | a client reading too slowly to finish | as for the write stall | the same as request content |
| `pha_answer_ms` | 10 s | HTTP/1.1 over TLS 1.3: a CertificateRequest after the handshake to the client's answer | the waiting request is canceled and the connection closed with `close_notify` | the request waits and plaintext behind it is buffered, so the wait is bounded like a head; a deployment that expects a person to choose a certificate in a prompt raises it |
| `revocation_fetch_ms` | 4 s | all of one suspended handshake's revocation fetches | the want is answered "unavailable" | the fetches run inside the connection layer's 10 s handshake bound, and 4 s leaves the rest of the handshake its round trips |
| `revocation_url_ms` | 2 s | one URL's fetch | the next URL is tried; after the last, "unavailable" | two URLs fit in one suspension; a responder slower than that is treated as unavailable, which is an outcome the TLS policy already decides |
| `ws_close_ms` | 5 s | the server's WebSocket Close to the client's | HTTP/1.1: the TCP connection is closed; HTTP/2: `RST_STREAM CANCEL`, never the connection | the Close exchange is one round trip |
| `ws_ping_interval_ms` | 30 s | the time between the server's pings on an open WebSocket | a ping is sent | it keeps middleboxes that drop idle mappings from closing a quiet connection, and gives a dead peer a frame to fail to answer; at most half the idle timeout (below) |
| `ws_idle_ms` | 120 s | no frame from the client, pongs included | Close 1000, then the close timeout | four pings unanswered: a peer that is alive has answered one of them |
| `linger_ms` | 2 s | the staged close: reading and discarding after the response (RFC 9112, section 9.6) | the connection is closed | long enough for the client to read the response and stop sending, so that the response is not lost to a reset |

`_validate()` also requires `revocation_url_ms` not above
`revocation_fetch_ms` (otherwise the per-URL bound never fires); `ws_idle_ms`
at least twice `ws_ping_interval_ms`, so a ping goes out at least twice in
every idle period and a live peer has a whole interval to answer one before
the idle timeout can fire (one ping below the idle timeout is not enough: a
ping sent just before it leaves the pong no time); and each rate floor's rate
times its window to be at least one byte (`rate * window_ms >= 1000`), since a
floor of less than a byte per window could never fire. The products are taken
in 64 bits, where 32-bit fields cannot overflow.

### Limits

| Field | Default | Bounds | Why this number |
| --- | --- | --- | --- |
| `body_max_bytes` | 8 MiB | the content of one message from the peer, in either protocol, read whole or as it arrives (over it: 413 as soon as known, from `Content-Length` or by count; then close in HTTP/1.1, `RST_STREAM NO_ERROR` in HTTP/2, RFC 9113 section 8.1) | no RFC gives a number. It must sit below the codec's own cap (16 MiB) so that the server's 413 is what a client sees rather than the codec's bare stream error; half of it leaves that margin and still takes form posts and ordinary uploads. An application that takes large uploads raises it |
| `h2_max_dispatched_streams` | 100 | HTTP/2 streams whose handler has not finished, a stream the peer reset included (past it: `REFUSED_STREAM`, counted with the resets) | RFC 9113 section 6.5.2 recommends advertising at least 100 concurrent streams, and the engine advertises 100, so a well-behaved client never meets this bound; one that resets streams to open new ones while their handlers still run (CVE-2023-44487) meets it at the same number |
| `ws_max_message_bytes` | 1 MiB | one WebSocket message, held whole before delivery (over it: Close 1009) | the codec delivers a message whole, so this is memory per connection; 1 MiB holds any ordinary text or JSON message |
| `ws_max_frame_payload` | 1 MiB | one WebSocket frame's payload | equal to the message cap: the codec refuses a frame cap above the message cap, and an unfragmented message is one frame |
| `ws_max_upgrade_body_bytes` | 4 KiB | the content of an HTTP/1.1 request asking to upgrade to WebSocket, read in full before the 101 (over it: 413 and close) | the opening handshake is a GET (RFC 6455 section 4.1), content in a GET has no defined meaning (RFC 9110 section 9.3.1), and the handshake puts nothing in it; the bound exists only so that a client that sends a few bytes anyway is still answered, and 4 KiB is ample for that while holding almost nothing per connection |
| `h2_max_stream_buffered_bytes` | 256 KiB | an HTTP/2 stream's request content buffered and not yet read by its handler; a hard cap, because the engine advertises a `SETTINGS_INITIAL_WINDOW_SIZE` no larger than it, so a peer within flow control cannot pass it | connection-level flow-control credit is returned as bytes are buffered, so one unread body cannot stall the other streams; 256 KiB is about four times the protocol's initial window of 65,535 bytes. Any size is a valid window (RFC 9113 section 6.9.2), so the only floor is that no cap is zero |
| `pha_max_buffered_bytes` | 64 KiB | plaintext buffered behind an HTTP/1.1 request waiting for post-handshake authentication; past it reading stops until the answer | four TLS records of the largest size (16 KiB of plaintext each) |
| `linger_max_discard_bytes` | 64 KiB | what the staged close reads and discards (RFC 9112 section 9.6) | enough to take in a client's request still in flight; an unread body larger than that is cheaper to cut off than to read |
| `revocation_max_bytes_in_flight` | 32 MiB | revocation answers being fetched at once, server-wide, counted against the memory budget | four CRLs at the per-CRL cap at once, one sixteenth of the default budget |
| `revocation_max_crl_bytes` | 8 MiB | one CRL | room for about two hundred thousand revoked certificates at some forty bytes an entry |
| `revocation_max_fetches_per_loop` | 64 | revocation fetches in progress on one event loop; a further one waits for a slot within its own deadline | bounds the sockets and memory the fetcher holds per loop |

`_validate()` also requires `ws_max_frame_payload` not above
`ws_max_message_bytes` and `revocation_max_crl_bytes` not above
`revocation_max_bytes_in_flight` (a CRL larger than everything allowed in
flight could never be held).

## The engines

Each protocol is an engine: a state machine with no socket, clock or thread
of its own (`engine.h`). Bytes from the peer go in (`ghsrv_engine_feed`,
`ghsrv_engine_finish`), bytes for the peer come out (`ghsrv_engine_output`,
`ghsrv_engine_output_consume`), the time is told (below), and the application's
calls come in by exchange (`respond`, `request`, `send_body`, `send_trailers`,
`consume`, `abort`, `shutdown`). Each call reports at most one event. The
connection layer drives an engine in the server; a test drives it with a
scripted peer and a virtual clock. The engines take this shape because the
rules have to be tested byte for byte, at every cut of the input and every
tick of the clock, and repeatably, which real sockets and a real clock cannot
give.

**Events carry what they report.** A head event carries the head
(`GHSRV_RequestHead` at a server, `GHSRV_ResponseHead` with its status at a
client, interim when the status is 1xx), a body event its bytes, and a trailers
event its fields. Every pointer in an event is the engine's and is valid until
the next call into the engine, which is the codecs' own rule and lets an engine
report a head without copying it; code that keeps any of it copies it.

**Time is told, and kept.** Every call that can start, advance or end a wait
takes `now_ms`: creation, `feed`, `finish`, `output_consume` (writing is what
the write-progress floor measures), `tick`, and every application call
(responding starts the write timers, consuming restarts the body timers,
aborting can start the staged close, and `shutdown` starts the drain). The
engine keeps the last time it was told, and every call refuses an earlier one
with `GHSRV_ERR_INVALID`: a clock that goes back would move deadlines already
reported to the driver, and an engine that accepted it could not keep its one
deadline consistent. A refused call keeps nothing. `now_ms` is also refused
above `GHSRV_TIME_MAX`, `UINT64_MAX - UINT32_MAX - 1`: every timeout is a
`uint32_t`, so a time no later than that plus one timeout is always a deadline
below `GHSRV_DEADLINE_NONE` and never wraps. Refusing the time was chosen over
saturating each deadline because a saturated deadline is silently a different
one; the bound is about 584 million years of milliseconds, so no real
monotonic clock reaches it. `ghsrv_engine_shutdown` takes the drain's deadline
as well as the time, because HTTP/2's two-step GOAWAY waits for its PING at
most for the time left in the drain; a drain always ends, so
`GHSRV_DEADLINE_NONE` is refused there, and a deadline already passed ends it
at once.

**One deadline per connection.** `ghsrv_engine_next_deadline` is the earliest
of everything the engine is waiting for, whatever the protocol and however many
streams, so a driver keeps one timer per connection.

**Exchanges.** An exchange is a request and its response: numbered from 1 in
HTTP/1.1, the stream identifier in HTTP/2, which has 31 bits (RFC 9113 section
5.1.1), so the shared layer refuses a larger HTTP/2 exchange before a protocol
sees it. A call naming an exchange the engine does not know (0, one never
started, one complete in both directions) is `GHSRV_ERR_INVALID`. An exchange
the engine cancels stays known, and keeps counting against the limits on
exchanges in progress, until the application lets it go with
`ghsrv_engine_abort`, which returns `GHSRV_ERR_CANCELLED`; every other call
naming it returns `GHSRV_ERR_CANCELLED` until then. Keeping it counted is the
answer to CVE-2023-44487: a peer that resets its own streams frees a slot in
the protocol's concurrency, but not the work it started, so the work is what is
counted. Requiring the application to let a canceled exchange go is what keeps
the engine's memory of canceled exchanges bounded without guessing when the
application has stopped naming one.

**The checks every protocol shares** are in the shared layer, before any
protocol is asked, so none can leave one out:

- a field array is NULL only with a count of zero, and inside it every name is
  non-NULL and non-empty and every value is NULL only when it is empty;
- a response's status is 100 to 599; an interim (1xx) response never ends the
  response, because the final one follows it (RFC 9110 section 15.2); HTTP/2
  has no 101 (RFC 9113 section 8.6);
- a request head is in one of three forms: method, scheme, authority and target
  for most requests; method and authority only for CONNECT (RFC 9110 section
  9.3.6, RFC 9113 section 8.5); and, in HTTP/2 only, CONNECT with a protocol
  plus scheme, authority and target for extended CONNECT (RFC 8441 section 4).
  Methods are case-sensitive (RFC 9110 section 9.1), so "connect" is an
  ordinary method.

**The role is part of the interface.** An engine is made as a server or as a
client and nothing in it assumes the connection was accepted. The server comes
first, but a client needs the same engines: this library's own revocation
fetcher sends a request on the HTTP/1.1 engine, and the HTTP client runtime
will need both protocols. Where the RFCs' rules are the same in both
directions they are written once and shared, so a client role does not get a
second, less tested copy; and because the role is chosen, never defaulted, a
piece of code that quietly assumes it is serving is a test failure now rather
than a bug found when the client role arrives. To make that hold:

- the role is an argument of `ghsrv_engine_create`, with no default; zero is
  not a role, so a zeroed variable cannot select one;
- the calls only one role can make (`ghsrv_engine_respond` for a server,
  `ghsrv_engine_request` for a client) check the role before anything else and
  return `GHSRV_ERR_INVALID` in the other role, in code every protocol shares,
  so no protocol can leave the check out, and keep no time when they do;
- each protocol reads the role from the engine.

**Tested before any protocol exists.** The shared layer hands each call to a
protocol's table of entry points. The tests make engines with a recording
table of their own (an internal entry point, not exported), so every line that
hands a call on runs now: each entry receives its arguments unchanged and its
answer comes back unchanged; every entry, the protocol's start included, sees
the role the engine was made with; the role-restricted entries are never
reached in the other role; and a start that fails leaves nothing allocated.
Planted and seen to fail: a start that sees a server whatever the role was; a
respond, and a request, without its role check; a clock allowed to go back; a
create that takes a time past `GHSRV_TIME_MAX`; field arrays not looked inside;
101 allowed over HTTP/2; HTTP/2 exchanges not capped at 31 bits; a dispatch
that changes an argument; a failed start that leaks the engine. A protocol's
own role assumptions are inside its engine, where this table cannot see them,
so each engine owes role plants of its own when it is built: HTTP/1.1,
HTTP/2, and the WebSocket and client paths that use them.

**What is built.** Every call is declared, with its arguments, its checks and
its results. The protocols behind them are not built yet: `ghsrv_engine_create`
succeeds for either protocol and role and reports them, an engine has no
output, no deadline and no wish to read, and every call that would run a
protocol checks its arguments, role and time, keeps the time, and returns
`GHSRV_ERR_UNSUPPORTED`, writing none of its outputs. Each protocol, when it is
built, fills in one table of entry points behind the shared checks.

**Output parameters** follow the suite's convention: they come last, are named
`out_*`, and are written only on success.

## The shared message layer

RFC 9110 gives every HTTP version the same rules about messages, and the two
engines differ only in how they put them on the wire. Those rules are written
once, in one internal layer both engines call, so a rule cannot hold in one
version and drift in the other:

| Rule | Entry point | HTTP/1.1 | HTTP/2 |
| --- | --- | --- | --- |
| `Expect: 100-continue` (RFC 9110, 10.1.1), asked at three points of the exchange: at the head, another expectation is answered 417, and any is ignored in HTTP/1.0; when the handler first asks for the content or returns without a final response, 100 is sent if it was not; before a final response sent without a 100, HTTP/1.1 closes after it (the client may be withholding the content or sending it, so the connection's next bytes are unknowable) | `ghsrv_message_expect` | a status line; close after a final response with no 100 | an interim HEADERS; the stream is reset after a response if its content is incomplete (RFC 9113, 8.1) |
| No content after HEAD, 1xx, 204 and 304, and none of the framing fields in 1xx or 204; a 2xx to CONNECT is a tunnel, with neither `Transfer-Encoding` nor `Content-Length` (RFC 9110, 6.4.1 and 9.3.6) | `ghsrv_message_content_rule` | no body; for a tunnel, no framing fields | END_STREAM on the HEADERS |
| The framing fields are the library's: `Content-Length`, `Transfer-Encoding` and their HTTP/2 equivalents, and `Date`; `Server` is never added | `ghsrv_message_check_fields` | | |
| `Date` as an IMF-fixdate (RFC 9110, 5.6.7 and 6.6.1), whose year has four digits, so a time outside years 1 to 9999 is refused | `ghsrv_message_date` | | |
| Content sent is checked against the length the head declared, under the content rule: framed content must meet the length exactly; a head with no content (HEAD, 304) may declare the length of content it does not carry, so its end is never a shortfall and any content after it is refused; a tunnel declares none. A mismatch aborts the exchange so the peer sees an incomplete message, never a complete wrong one | `ghsrv_message_length_start`, `_add`, `_end` | no terminating chunk, or the length unmet | RST_STREAM |
| A refused request gets the status for its cause (400 malformed, 505 version, 501 transfer coding or method, 414 target, 431 fields or trailers, 413 content, 400 chunk line, 503 out of memory, 500 internal), unless its response has started; and two causes that arise only before dispatch, over the memory budget and draining, are 503 and close in HTTP/1.1 and `REFUSED_STREAM` in HTTP/2, which RFC 9113 section 8.7 allows only for a stream no handler has seen (so the exchange state says whether it was dispatched). A client engine asked to start an exchange in either state returns `GHSRV_ERR_REFUSED` | `ghsrv_message_refusal_outcome` | status and close | status where RFC 9113 allows one, then a reset; `REFUSED_STREAM` before dispatch |
| What each timeout does when it fires (*Limits and timeouts*); the timeout kinds are tied to the fields of `GHSRV_Timeouts` by a test whose table must grow with the struct | `ghsrv_message_timeout_outcome` | | |

Each rule takes the role, because the same rule binds the server sending a
response and the client reading one.

The layer is internal: it is the engines' shared code, not a promise to an
application, which sees its effects through the engines. Every rule that does
not depend on the version is built for both versions and both roles: `Expect`,
the content rule, the fields the library owns, the date and the content-length
count. The two outcome tables, a refusal's and a timeout's, are built for the
HTTP/1.1 server, whose engine exists; for HTTP/2 and for the client role they
return `GHSRV_ERR_UNSUPPORTED` and write nothing until the engine that first
needs them is built, which a unit test requires for every cause and timeout.

How each rule reads its RFC, where the text leaves a choice:

- **`Expect`** is a list (RFC 9110 section 5.6.1): every member of every
  `Expect` line counts, empty members are skipped, case is ignored. A member
  other than `100-continue` is answered 417, the MAY of section 10.1.1 taken.
  An HTTP/1.0 request's expectations are all ignored: the MUST covers
  `100-continue`, and the HTTP/1.1 rules for any other do not bind an HTTP/1.0
  client. No 100 is sent once any of the content has arrived (the server MAY
  omit it, and a client that is sending is not waiting) or after the response
  has started. A final response sent with no 100 to an HTTP/1.1 request that is
  not yet complete closes the connection after it; a complete request needs no
  close, since its next bytes are the next request.
- **The fields the library owns** are refused, not rewritten: `Content-Length`
  and `Transfer-Encoding` (the library frames every message, so a handler's
  value could only disagree with the real length), `Connection`, `Keep-Alive`,
  `Proxy-Connection` and `Upgrade` (persistence and upgrades are the
  library's), `TE` in HTTP/2 (RFC 9113 section 8.2.2), `Date` from a server and
  `Host` from a client. Every
  name must be a token and every value free of control characters other than a
  tab, so nothing an application passes can end a line and split the head.
- **The date** is written for any second in years 1 to 9999 by the civil-date
  computation of the proleptic Gregorian calendar.
- **A refusal in HTTP/1.1** always ends the connection, because the parser never
  resynchronizes (RFC 9112 section 11.2): before the response head, the cause's
  status with `Connection: close`; after it, a close that leaves the response
  incomplete.

## The request object

A request reaches the application as a `GHSRV_Request` (`request.h`), and its
lifetime is fixed before the code that creates one exists, because every
stage after this one depends on it:

- **Reference counted.** The handler is given the request holding one
  reference and is done with it when it calls `ghsrv_request_release`;
  `ghsrv_request_retain` takes another, to hand the request on. The library
  keeps its own reference until the response has ended or the request is
  canceled. The request is freed at the last release, so it stays valid for as
  long as either the application or the library still needs it, and neither
  has to know when the other is done.
- **Atomic, and refused at the top.** The count is a cutil atomic, because
  retain and release are callable from any thread. Retain is a
  compare-and-swap that refuses with `GHSRV_ERR_LIMIT` when the count already
  holds `SIZE_MAX`, leaving it unchanged: an add that wrapped to zero would
  free the request under every holder. Release returns nothing, as a free
  does; giving back a reference not held is undefined, as a double free is,
  and not detected, because detecting it would need the freed object.
- **Released without a response.** When the application's last reference is
  released and the response has not ended, the handler has failed and the
  peer is told so: with no response head sent, HTTP/1.1 answers 500 with
  `Connection: close` and HTTP/2 resets the stream with `INTERNAL_ERROR`; with
  a head sent, the mid-body failure rule applies (HTTP/1.1 closes without the
  final chunk or short of the declared length, HTTP/2 resets the stream with
  `INTERNAL_ERROR`), so the peer never takes a cut-short response for a whole
  one. A handler that wants to answer later retains before it releases.
  Defined now; built with the first engine that creates requests.
- **Canceled once, and still valid.** A request is canceled at most once: the
  peer reset it, the connection was lost, a timeout fired, or a drain reached
  its deadline. Every call that acts on the exchange then does nothing and
  reports `GHSRV_ERR_CANCELLED`: as its result on the connection's thread, and
  through its completion from any other thread (the next item). The object
  stays valid until released, so a handler running on another thread or parked
  in a fiber never touches freed memory. Retain and release act on the object,
  not the exchange, and are exempt: they work the same after cancellation, so
  a reference can always be handed on and always given back, which a count
  that refused either could not promise.
- **Content as views.** What a read returns is a view valid until the next
  read on that request; a handler that keeps it copies it.
- **From any thread.** Retain and release are callable from any thread, and
  so are the calls that act on a request (respond, write content, finish,
  abort, read). Called away from the connection's event loop, such a call is
  posted to it and returns `GHSRV_OK` once queued, whatever its outcome will
  be; the outcome, `GHSRV_ERR_CANCELLED` included, arrives as a completion on
  the caller's choice of loop or through the fiber scheduler. Data passed in is
  copied or handed over with a release function. A server whose handlers run on
  their own scheduler, as an application framework's do, needs that as core
  interface rather than a layer above it.
- **Memory, and the server's destruction.** A request's memory is charged to
  the server's budget until it is freed, so a parked handler holding requests
  keeps them counted. Destroying the server is refused while any request
  reference or hand-off is outstanding, and the refusal reports how many;
  stopping the server is never refused.

What exists now is the object and its reference count (tested from many
threads at once, and at the top of the count). No call creates a request yet:
the connection code will, and the tests do through an internal constructor.
The calls that act on a request, and the server whose destruction the
references hold, are declared when they are built.

## Plants

The tests are a gate only once they have been seen to fail. `make
check-defects` (one of `make test`'s gates, `tools/check-defects.sh`) copies
the tree, builds the unpatched copy (which must pass), then plants each listed
defect by an exact textual edit, one at a time, and requires that the test
written for it fails, naming that test. An edit whose anchor no longer matches
exactly once is an error of its own, never a pass. The list, by the rule each
plant breaks:

- **`Expect`**: a 100 after content has arrived; a 100 to HTTP/1.0; no close
  after a final response sent without a 100.
- **Content and framing**: a 204 given content (and so a `Content-Length`); a
  2xx to CONNECT given content (and so `Transfer-Encoding`); a handler's
  `Content-Length` let through.
- **Refusal statuses**: 414, 501 (method), 431, 413, 505, the chunk-line 400,
  the trailer section's 431, and out-of-memory's 503, each mapped wrong.

## Conventions the code will follow

- **Allocation.** Everything allocated for a caller goes through the allocator
  the caller gave, NULL meaning `ghsrv_allocator_default()`, and is freed by
  the matching `_free` or `_destroy`. Nothing calls `malloc` directly.
- **Limits.** Every quantity a peer or an input can make unbounded has a cap
  in `GHSRV_Limits`, or in the codec's or the connection layer's settings, and
  every wait has a bound in `GHSRV_Timeouts`. Exceeding a cap is
  `GHSRV_ERR_LIMIT` or the protocol's response for it, never a silent
  truncation.
- **Threads.** An object is used from one thread at a time unless its header
  says otherwise.
- **Names.** Every public type, function and macro starts with `GHSRV_` or
  `ghsrv_`, and every exported symbol is renamed into the version namespace in
  `namespace.h`.
