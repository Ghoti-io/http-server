# HTTP Server: design

**Status:** in progress. HTTP/1.1, HTTP/2 and WebSocket over both are built,
in the clear and over TLS. *What exists* lists what is implemented; the text says so where something
is only declared.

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
pool, no TLS), because `http-client` does not have one to take it from.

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
acting as a proxy (there are no CONNECT tunnels: a plain CONNECT reaches the
handler, and a 2xx to it is refused). Routing, cookies, content codings and static
files are the application's. HTTP/3 is planned once a QUIC library exists.

## Standards

The texts this design cites, each pinned by SHA-256 in
`tools/specs/SHA256SUMS` with its URL in `tools/specs/SOURCES`.
`tools/specs/fetch.sh` puts them in `.specs/` (untracked) and fails on any byte
that differs from the pin, so a clause cited here is read in the text it was
cited from. The CVE records are the CVE Program's JSON files from its
`cvelistV5` repository at one fixed commit (named in `SOURCES`), not from an
API whose answer changes whenever a record is amended. The texts come from
their publishers and from nowhere else: what is trusted is the pin, so a copy
made by an earlier run, named by `GHSRV_SPECS_FROM`, is as good as a download,
and no mirror has to be kept. `make check-specs` checks `.specs/`, or that copy,
against the pins, then checks the same texts with one byte changed and fails
unless that is refused. Without the texts it fails and names the script;
`GHSRV_SPECS_SKIP=1` leaves it out, and it says it did not run.

| Text | What it decides here |
| --- | --- |
| RFC 9110 | HTTP semantics: the rules every version shares (`100-continue`, content after HEAD, 1xx, 204 and 304, the framing fields, `Date`, `Upgrade`, 421) |
| RFC 9111 | HTTP caching, which RFC 9110's rules for 304 refer to; the server itself caches nothing |
| RFC 9112 | HTTP/1.1 message syntax and connection management (persistence, pipelining, the staged close) |
| RFC 9293 | TCP: closing one direction at a time (section 3.6), and the reset a close with unread data causes, which is why a connection that ends after a response closes in stages |
| RFC 9113 | HTTP/2, including the cleartext start by prior knowledge, the TLS requirements and the abuse limits |
| RFC 7540 | the earlier HTTP/2 text, whose section numbers HTTP/2 conformance suites still use |
| RFC 7541 | HPACK, whose table and header-list sizes the server advertises |
| RFC 9218 | extensible priorities: the `priority` field reaches the application and a `PRIORITY_UPDATE` is checked (section 7.1); neither orders anything |
| RFC 6455 | WebSocket, including the `Origin` check and the close order |
| RFC 8441 | WebSocket over HTTP/2 (extended CONNECT) |
| RFC 6066 | `server_name`, by which the identity served is chosen, and the stapled certificate status a status store gives |
| RFC 7301 | ALPN, which selects HTTP/2 or HTTP/1.1 over TLS |
| RFC 7627 | the extended master secret, which a TLS 1.2 client must offer |
| RFC 8470 | early data in HTTP: per-resource handling (section 3), the `Early-Data` field (5.1), 425 (5.2), gateways and consistency across instances (6) |
| RFC 8446 | TLS 1.3, whose post-handshake authentication (section 4.6.2) is what `pha_answer_ms` and `pha_max_buffered_bytes` bound, and whose early data (section 4.2.10) can be replayed (section 8), which RFC 8470 answers in HTTP |
| RFC 9846 | TLS 1.3 as revised, which obsoletes RFC 8446 and renumbers it: early data (sections 2.3 and 4.3.10), `EndOfEarlyData` (4.6), the allowance a ticket carries (4.7.1), and replay (8, 8.1 to 8.3, appendix F.5) |
| RFC 8740 | HTTP/2 with TLS 1.3: post-handshake authentication is not used under HTTP/2 |
| RFC 8737 | the TLS-ALPN-01 challenge: its answer is a certificate chosen by ALPN, which `tls` cannot yet do, so a protocol hook alone cannot give it |
| RFC 9325 | recommendations for TLS, among them HSTS support and ticket-key handling |
| RFC 6585 | 429 and 431 |
| RFC 7239 | `Forwarded`, believed only from configured proxies |
| RFC 6797 | HSTS, sent only in answer to an `https` request received securely, over this server's TLS or a trusted gateway's |
| RFC 3986 | URI syntax: the authority a request names, normalized before it is checked |
| RFC 9525 | service identity: matching an authority to the names a certificate carries |
| RFC 9651 | structured fields, the syntax of the `priority` field |
| RFC 6960, RFC 5019 | OCSP and its lightweight HTTP profile, for the revocation fetcher |
| NIST SP 800-52r2 | TLS configuration guidance: client-certificate revocation checking, early data |
| CVE-2019-9511 to CVE-2019-9518, CVE-2023-44487, CVE-2025-8671 | the HTTP/2 resource-exhaustion patterns, each answered by a limit and a test |

## Dependencies

It depends on `cutil` (the allocator, atomics, the event loop that carries
calls between threads), on
[certificate](https://github.com/Ghoti-io/certificate) (reading the served
certificate and matching a request's authority against it), on `tls` (the
context's configuration and what a handshake settled), on `http`, whose
HTTP/1.1 parser reads requests and whose authority parser reads `Host`, and on
`net`, for connections, their deadlines, TLS wrapping, listening and the memory
budget. A library is declared as a dependency only once code here calls into
it.

The tests of the connection driver use `net`'s scripted transport, a peer
that sends, reads and closes on command under a virtual clock, which is part
of `net`'s own interface; no test-only dependency is declared, because each
would be an edge that the declared list (`DEPS`, the pkg-config file, the
suite's manifest) does not show and `check-edges`, which reads the library's
own sources and binary, does not see.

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
  `ghsrv_timeouts_validate`, and the calls that walk, read and set their
  fields by name (*Limits and timeouts* below).
- The engine interface, `engine.h`: `GHSRV_Engine` with its role
  (`GHSRV_Role`) and protocol (`GHSRV_EngineKind`), bytes in and out, the time
  and one deadline, the close state, the application's calls, the events and
  what they carry, and every check the protocols share (*The engines* below).
  The HTTP/1.1 and HTTP/2 servers are built behind it (*The HTTP/1.1 server
  engine*, *The HTTP/2 server engine*), and an HTTP/1.1 client that carries one
  exchange (*The revocation fetcher*). An HTTP/2 client is declared and not
  built.
- The shared message layer, internal to the library: `Expect`, the content
  rule, the fields the library owns, `Date`, the content-length count, and the
  refusal and timeout outcomes (*The shared message layer*
  below).
- `GHSRV_Request` with its reference count, its head, and the calls that read
  its content and answer it from any thread (*The request object* below); and,
  internal to the library, the connection layer that makes requests from an
  engine's events and carries the calls into it.
- WebSocket, `websocket.h`: the server's handler (`GHSRV_WsConfig`),
  `ghsrv_ws_accept`, `_agreed`, `_read`, `_send`, `_send_handover`, `_ping`
  and `_close`, with permessage-deflate (*WebSocket* below).
- The request's connection facts: `ghsrv_request_protocol`,
  `ghsrv_request_scheme`, `ghsrv_request_peer_address`,
  `ghsrv_request_local_address`, `ghsrv_request_client` and
  `ghsrv_request_tls`.
- Asking a client for a certificate after the handshake,
  `ghsrv_request_request_client_auth` (*Post-handshake authentication* below).
- Revocation checking of client certificates with a fetcher for OCSP responses
  and CRLs: `GHSRV_RevocationFetch` in the server's configuration turns it on,
  and `revocation.h` holds the policy of where it may connect (*The revocation
  fetcher* below). The fetcher itself is internal.
- TLS listeners, ALPN dispatch and protocol hooks, the authority check, the
  forwarding fields and HSTS (*Serving on sockets*).
- Early data: the replay store, the classification of early requests, 425, the
  deferral of what is not safe and the early window, with `GHSRV_EarlyDataConfig`,
  `GHSRV_EarlyClassifier`, `ghsrv_request_early` and the counts in
  `GHSRV_ServerStats` (*Early data* below).
- The server, `server.h`: `GHSRV_Server` with `ghsrv_server_config_default`,
  `_create`, `_attach_loop`, `_run_threads`, `_join`, `_listen`,
  `_adopt_listener`, `_adopt_shared_listener`, `_close_listener`,
  `_reload_tls`, `_rotate_ticket_key`, `_reload_settings`, `_settings`, `_stop`, `_destroy`, `_stats` and `_net`; `GHSRV_ListenerConfig`
  with `ghsrv_listener_config_default` and `ghsrv_listener_config_problem`;
  `ghsrv_stats_visit`; and, internal
  to the library, the connection driver that serves the connection layer
  over each `net` connection (*Serving on sockets* below).
- Request fibers (`fiber.h`), the cancel watch and the label (*The request
  object*).
- What a server tells of itself: the counters and their names (*Counters*),
  and the hooks that report each request, each connection and each event, with
  a name for every value they give (`report.h`, *Reports and events*).
- The application example, `examples/fit.h` and `examples/fit_server.c` (*The
  fit example*).
- The echo example, `examples/echo.h` and `examples/echo_server.c` (*The
  echo example* below), which the loopback tests serve.
- `make check-interop`, `make interop-plants` and `make interop-peers`:
  independent clients, servers in front and conformance suites against the two
  examples
  (*Interoperability* below).
- The pinned texts of *Standards*, fetched by `tools/specs/fetch.sh`.
- Unit tests of all of the above; seven fuzz harnesses: `fuzz_forwarded.cpp`,
  which drives the forwarding fields' walk; `fuzz_core.cpp`, which
  drives the result strings, both settings at every value, by member, by name
  and through a reload, NULL settings, and engine creation in every role and protocol and at every creation time, the
  edges of the time range included; `fuzz_h1_engine.cpp`, which drives the
  HTTP/1.1 engine (*The HTTP/1.1 server engine*); `fuzz_h2_engine.cpp`,
  which drives the HTTP/2 engine; `fuzz_ws_engine.cpp`, which drives the
  WebSocket engine; `fuzz_fetch.cpp`, which drives the revocation fetcher's URL
  reader, its requests, the client engine and the fetcher's core; and
  `fuzz_early.cpp`, which drives a session in its early window and the
  anti-replay store; and the gates `make test`
  runs. Each harness decodes every multi-byte field from fixed-width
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
refuses a zero in any field, and the values and orderings that could never
work (below).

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
its connections. `revocation_fetch_ms` runs inside the
connection layer's TLS handshake timeout, which is the connection layer's
setting, so creating a server, and reloading one, refuses a
`revocation_fetch_ms` longer than the handshake time in force (a handshake
time of 0 being the connection layer's default); neither struct alone can
check that.

**By name.** `ghsrv_limits_count`, `ghsrv_limits_name`, `ghsrv_limits_get`
and `ghsrv_limits_set`, and the same four for the timeouts, walk, read and set
a struct's fields by the members' own names, from the same lists, so that a
configuration file or an environment reaches every setting without keeping a
list of its own. A name no field has is refused, and so is a value the field
cannot hold: nothing is cut to fit. `set` judges no other value, since some
rules hold between two fields; the struct is validated once it is whole.

**Reloading.** `ghsrv_server_reload_settings` changes the limits and the
timeouts of a running server, its own and the connection layer's, each given
or left as it is, and `ghsrv_server_settings` reads those in force. All that
is given is checked, alone and against what stays, before any is applied.

- A connection takes the settings in force when it is accepted and keeps them
  to its end. The connection layer's work the same way, but for its limits on
  the whole server, which are in force at once: a lowered cap on connections
  or a lowered budget closes nothing that is open and refuses what comes.
- No connection has some of one reload and some of another. The driver is made
  after the accept: on the connection's own loop, and on a PROXY listener only
  once the header has come, whose delay the client chooses. Settings read then
  could be newer than the times the connection layer took at the accept, so
  that layer holds a block of this library's settings beside its own, changes
  all in one step, and gives each connection the block of its accept.
- A stop takes the `linger_ms` in force when it is asked for.
- The revocation fetcher's bytes in flight are capped by the new value at
  once. Each loop takes the new clocks and limits before its next suspended
  handshake; a fetch already timed keeps its deadline, and one begun under
  shorter clocks ends ahead of it. The check that a fetch fits inside the
  handshake time is made between the settings in force; a connection accepted
  before a reload that lengthened both keeps the shorter handshake time, and
  its handshake can end, as any can that suspends late, with a fetch still
  under way.
- `early_store_max_entries` sizes a store made with the first listener that
  takes early data and never resized, so a reload that would change it after
  that is refused with `GHSRV_ERR_UNSUPPORTED`, nothing applied.
- A reload that changes this library's limits or timeouts makes one block of
  them, from the application's allocator and not the budget, which it may be
  there to raise. The block it replaces is freed when the last connection
  accepted under it has been started, so reloading, however often, holds no
  more memory than the connections still to be started need.

The connection layer's own server is reachable (`ghsrv_server_net`), and a
change made through it directly is not checked against this library's.

**A client's waits are not here.** These are a server's timeouts. The waits a
client makes (for a response's first byte, for the rest of its head, for a
response to an `Expect: 100-continue`) are planned as the HTTP client
runtime's settings, made when that runtime is; the engines' client role takes
them from there and gets no fields for them here.

### Timeouts

When one fires, the outcome is the one in the last column; every row is a test
and a planted defect.

| Field | Default | Bounds | When it fires | Why this number |
| --- | --- | --- | --- | --- |
| `h1_head_ms` | 10 s | an HTTP/1.1 request head, from its first byte to its end, however slowly it arrives | 408 and close | a real client sends its head in one round trip, so 10 s covers the slowest links many times over, while a client that drips a head a byte at a time is closed after 10 s however it paces the bytes |
| `h1_idle_ms` | 15 s | waiting for a request's first byte: from the connection's opening, and from the end of each response | the connection is closed with no response (over TLS, `close_notify` first), since no request has begun | a page's follow-up requests come within seconds, and reopening an HTTP/1.1 connection is cheap; an idle connection holds memory and a connection slot for nothing |
| `h2_header_block_ms` | 10 s | the first byte of a HEADERS frame to the end of its field block | GOAWAY `ENHANCE_YOUR_CALM`, because no other frame may be sent on the connection until the block ends (RFC 9113, section 6.10) | the same as a request head |
| `h2_header_block_ms` | 10 s | also the engine's start to the peer's preface and first SETTINGS | GOAWAY `PROTOCOL_ERROR`, a missing or invalid preface being a connection error of that type (RFC 9113, section 3.4) | the same as a request head |
| `h2_idle_ms` | 120 s | an HTTP/2 connection with no open stream | two-step GOAWAY `NO_ERROR`, then close | one HTTP/2 connection carries all of a client's requests and reopening it costs a TLS handshake, so it is kept through the pauses of a browsing session |
| `h2_settings_ack_ms` | 10 s | the server's SETTINGS to their acknowledgment | GOAWAY `SETTINGS_TIMEOUT` (RFC 9113, section 6.5.3) | an acknowledgment is one round trip |
| `body_stall_ms` | 30 s | request content: no byte at all | the handler is canceled; HTTP/1.1: 408 and close if no response has started, else close; HTTP/2: `RST_STREAM CANCEL` | longer than a head's bound, because an upload may pause for a reason of the client's (reading a file, a network handover) |
| `body_min_bytes_per_second`, `body_rate_window_ms`, `body_rate_grace_ms` | 1 KiB/s over 10 s, after 10 s | request content arriving too slowly to finish | as for the stall | 1 KiB/s (8 kbit/s) is below the throughput of the slowest data links in ordinary use, so a client falls under it by sending slowly on purpose or over a link too poor to finish anyway; the grace period lets a transfer start (TCP slow start, the client opening its source) before the floor applies |
| `write_stall_ms` | 30 s | response writing: no byte taken by the client (a client that does not read; an HTTP/2 window held shut, which has `write_rate_grace_ms` over this) | the handler is canceled; HTTP/1.1: close; HTTP/2: `RST_STREAM CANCEL` for a stream its own window holds, and GOAWAY `ENHANCE_YOUR_CALM` and close when the connection takes nothing | the same as request content, in the other direction: a client that will not read holds the server's output buffers |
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
| `h2_max_dispatched_streams` | 100 | HTTP/2 streams whose handler has not finished, a stream the peer reset included (past it: `REFUSED_STREAM`, which the client's own resets of such streams have already spent budget on; the server's refusals are bounded apart) | RFC 9113 section 6.5.2 recommends advertising at least 100 concurrent streams, and the engine advertises 100, so a well-behaved client never meets this bound; one that resets streams to open new ones while their handlers still run (CVE-2023-44487) meets it at the same number |
| `ws_max_message_bytes` | 1 MiB | one WebSocket message after reassembly and decompression, exact (over it: Close 1009); held whole before delivery unless the application asks for parts, in which case it bounds the work one message may cost and not the memory | 1 MiB holds any ordinary text or JSON message. An uncapped message would be an uncapped bill of CPU and bandwidth for one connection, so streaming keeps the cap: a deployment that takes large uploads raises it and reads in parts |
| `ws_max_frame_payload` | 1 MiB | one WebSocket frame's payload, refused at its header before any of it is read (over it: Close 1009) | equal to the message cap by default; the codec refuses a frame cap above the message cap, since a frame is never larger than its message. A compressed frame is allowed the extension's own overhead, one sixty-fourth and 16 octets, before it is refused |
| `ws_max_upgrade_body_bytes` | 4 KiB | the content of an HTTP/1.1 request asking to upgrade to WebSocket, read in full before the 101 (over it: 413 and close) | the opening handshake is a GET (RFC 6455 section 4.1), content in a GET has no defined meaning (RFC 9110 section 9.3.1), and the handshake puts nothing in it; the bound exists only so that a client that sends a few bytes anyway is still answered, and 4 KiB is ample for that while holding almost nothing per connection |
| `ws_stream_chunk_bytes` | 64 KiB | the most octets one read delivers when a message is read in parts; text parts end on a code point | at least 4, a code point's longest form. A part is cut from one frame, so a value above `ws_max_frame_payload` is allowed and has no more effect than one equal to it. Memory held for receiving is then one part plus at most three octets, not one message |
| `ws_max_fragments` | 1,024 | frames in one WebSocket message (the 1,025th: Close 1009) | the cheapest way to make a server do work is a long stream of tiny frames (RFC 6455 section 10.4); 1,024 frames is far more than a sender that splits a message into frames of useful size ever makes |
| `ws_max_control_per_interval` | 128 | Ping, Pong and Close frames from the peer in ten seconds (the 129th: Close 1008) | an honest peer pings every half minute and a flood is the usual attack; the count is renewed only by the engine's clock |
| `ws_max_expansion_ratio` | 1,032 | output octets per input octet of one permessage-deflate message, with a slack of 256 octets (over it: Close 1009) | 1,032 is the compressed format's own ceiling (a 258-octet match in two bits), so no valid stream is refused; a lower value refuses a decompression bomb sooner |
| `h2_max_stream_buffered_bytes` | 256 KiB | an HTTP/2 stream's request content buffered and not yet read by its handler; a hard cap from the client's acknowledgment of the SETTINGS, because the engine advertises a `SETTINGS_INITIAL_WINDOW_SIZE` no larger than it, so a peer within flow control cannot pass it; until then the protocol's 65,535 applies (RFC 9113 sections 6.5.3, 6.9.2), so a cap under it is overrun at most to that, once | connection-level flow-control credit is returned as bytes are buffered, so one unread body cannot stall the other streams; 256 KiB is about four times the protocol's initial window of 65,535 bytes. Any size is a valid window (RFC 9113 section 6.9.2), so the only floor is that no cap is zero |
| `h2_max_connection_buffered_bytes` | 4 MiB | HTTP/2 request content buffered for all of a connection's streams and not yet read; at it, connection-level credit is held back until the total falls, so the connection window bounds what arrives past it | sixteen streams filled to their own cap; not below `h2_max_stream_buffered_bytes`, nor 65,535, the window a connection starts with (RFC 9113 section 6.9.2) |
| `pha_max_buffered_bytes` | 64 KiB | plaintext buffered behind an HTTP/1.1 request waiting for post-handshake authentication; past it reading stops until the answer, and more than this arriving closes the connection | four TLS records of the largest size (16 KiB of plaintext each). It narrows RFC 8446 section 4.6.2, under which a client may send any amount of data before it answers: an answer behind more than the bound is never read, and the client is closed at `pha_answer_ms`. A route that takes uploads asks on a request of its own, before the upload, and not on the request that carries it |
| `linger_max_discard_bytes` | 64 KiB | what the staged close reads and discards (RFC 9112 section 9.6) | enough to take in a client's request still in flight; an unread body larger than that is cheaper to cut off than to read. So a client still uploading more than this after a refusal is closed while it sends, and may see a reset before it reads the refusal; that is the price of the bound |
| `h1_max_unread_body_bytes` | 64 KiB | HTTP/1.1 request content reported to the application and not yet taken; past it the engine stops reading until some is taken, and its body timers wait | the HTTP/1.1 counterpart of `h2_max_stream_buffered_bytes`, which flow control can lower and HTTP/1.1 cannot, so it is a quarter of that: four 16 KiB reads, enough to keep a reader that keeps up from waiting on the socket. The connection layer holds that content in two buffers, the view a read delivered and what arrived after it; the content in both together is within the bound, and each buffer is grown to at most the bound, so their memory is at most twice it. Bounding the memory itself by the bound would mean freeing and allocating a buffer at every read |
| `h1_max_drain_bytes` | 64 KiB | request content left unread when its response ends, which the engine reads and discards to keep the connection (RFC 9112 section 9.3); more than this, or chunked content of unknown length, and the connection closes after the response instead | equal to the staged close's discard bound, the other place the server reads to throw away; past it a new connection costs less than reading |
| `output_max_bytes` | 64 KiB | response bytes waiting for the peer; content past it is taken only as the peer reads | four 16 KiB writes in flight keep a fast peer's link busy, and a slow peer holds no more than this per connection. Heads the engine writes itself go in 256 bytes it keeps for them, so a refusal is always answered |
| `revocation_max_bytes_in_flight` | 32 MiB | revocation answers being fetched at once, server-wide, counted against the memory budget | four CRLs at the per-CRL cap at once, one sixteenth of the default budget |
| `revocation_max_crl_bytes` | 8 MiB | one CRL | room for about two hundred thousand revoked certificates at some forty bytes an entry |
| `revocation_max_fetches_per_loop` | 64 | revocation fetches in progress on one event loop; a further one waits for a slot within its own deadline | bounds the sockets and memory the fetcher holds per loop |
| `revocation_max_response_head_bytes` | 8 KiB | the head (status line and fields) of an answerer's response; a longer head fails that URL and the next is tried | a responder's head is a few hundred octets; the answerer is a host a certificate named, so the head is read under a bound of its own. At least 1 KiB and at most 64 KiB |
| `early_store_max_entries` | 65,536 | tickets whose early data the server's anti-replay store remembers at once (at it: early data is refused and the handshake goes on) | each entry is a ticket identifier and a time, so the default is a few mebibytes of the budget at its fullest and takes some thousands of new resumptions a second for the retention time; a full store never forgets to make room, because a forgotten ticket is a replay accepted (RFC 9846 section 8). At most 2^24 |

`_validate()` also requires `h2_max_dispatched_streams` at most 2^31-1 (the
streams a connection can name, RFC 9113 section 5.1.1);
`h2_max_connection_buffered_bytes` not below `h2_max_stream_buffered_bytes`
nor 65,535; `ws_max_frame_payload` not above
`ws_max_message_bytes`; `ws_stream_chunk_bytes` at least 4; `output_max_bytes` at
most a quarter of the largest `size_t`; `ws_max_fragments` and `ws_max_control_per_interval`
at most 2^32-1 (the codec counts them in 32 bits); and
`revocation_max_crl_bytes` not above `revocation_max_bytes_in_flight` (a CRL
larger than everything allowed in flight could never be held);
`revocation_max_response_head_bytes` from 1 KiB to 64 KiB; and
`early_store_max_entries` at most 2^24.

**What one HTTP/2 connection can hold**, with the defaults, when its peer does
its worst:

| What | Bound | Set by |
| --- | --- | --- |
| request content not yet read | 5 MiB: the 4 MiB past which connection credit is held back, and the connection window of 1 MiB behind it | `h2_max_connection_buffered_bytes` |
| output not yet taken | about 1.25 MiB: DATA is committed only under `output_max_bytes`, and what else a peer provokes, heads and control frames, ends the connection 256 KiB past the codec's own 1 MiB | `output_max_bytes`, the codec |
| request heads | 100 exchanges held at once, each head at most 64 KiB decoded, 100 fields and 256 cookie fields | `h2_max_dispatched_streams`, the codec's limits |
| header decoding | one block of at most 64 KiB at a time, and a 4 KiB dynamic table each way | the codec |

That is under 13 MiB for the worst case, all of it charged to the server's
budget, which refuses new requests before it is spent (*Memory pressure*).
Response content the client has not taken is held by each request's queue of
writes, by reference or copied as the call asked, so it is as much as the
application queues before waiting for its completions.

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

**One policy for both versions.** What a server engine does to a request's
head and a response's fields is written once (`src/engine/policy.c`) and called
by both: the `Date` field, `Strict-Transport-Security` on https responses, the
connection's check of a head, and the `Host` that agrees with the request's
authority.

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
client and nothing in it assumes the connection was accepted, because a client needs the
same interface: this library's own revocation fetcher sends its requests
through an HTTP/1.1 client engine, and an HTTP client runtime needs both
protocols. Where the RFCs' rules are the same in both
directions they are written once and shared, so a client role does not get a
second, less tested copy; and because the role is chosen, never defaulted, a
piece of code that quietly assumes it is serving is a test failure. To make that hold:

- the role is an argument of `ghsrv_engine_create`, with no default; zero is
  not a role, so a zeroed variable cannot select one;
- the calls only one role can make (`ghsrv_engine_respond` for a server,
  `ghsrv_engine_request` for a client) check the role before anything else and
  return `GHSRV_ERR_INVALID` in the other role, in code every protocol shares,
  so no protocol can leave the check out, and keep no time when they do;
- each protocol reads the role from the engine.

**The shared layer is tested apart from the protocols.** The shared layer hands each call to a
protocol's table of entry points. The tests make engines with a recording
table of their own (an internal entry point, not exported), so every line that
hands a call on is run by itself: each entry receives its arguments unchanged and its
answer comes back unchanged; every entry, the protocol's start included, sees
the role the engine was made with; the role-restricted entries are never
reached in the other role; and a start that fails leaves nothing allocated.
Planted and seen to fail: a start that sees a server whatever the role was; a
respond, and a request, without its role check; a clock allowed to go back; a
create that takes a time past `GHSRV_TIME_MAX`; field arrays not looked inside;
101 allowed over HTTP/2; HTTP/2 exchanges not capped at 31 bits; a dispatch
that changes an argument; a failed start that leaks the engine. A protocol's
own role assumptions are inside its engine, where this table cannot see them,
so each engine has role plants of its own.

**What is built.** Every call is declared, with its arguments, its checks and
its results. Three tables of entry points are filled in: the HTTP/1.1 server,
the HTTP/2 server and the HTTP/1.1 client. The client is written for its one
user here, the revocation fetcher, and does what that needs and no more: one
exchange on a connection, no trailer section sent (`GHSRV_ERR_UNSUPPORTED`) and
no deadlines of its own (*The revocation fetcher* describes it).
`ghsrv_engine_create` makes one for any caller. The HTTP/2 client is not
built: creating one succeeds and reports the protocol and role, such an engine
has no output, no deadline and no wish to read, and every call that would run
the protocol checks its arguments, role and time, keeps the time, and returns
`GHSRV_ERR_UNSUPPORTED`, writing none of its outputs. A role plant checks that
the HTTP/1.1 client is not quietly given the server's table.

**The close state.** `ghsrv_engine_close_state` says how far the connection is
through ending, which is what a driver acts on: `OPEN`; `WRITE_DONE` (once
the output is written, half-close and keep reading and discarding, the staged
close of RFC 9112 section 9.6); `CLOSED` (close once the output is written);
`ABORTED` (close now, abortively, discarding output: a response whose end
would be read as complete if the connection ended in order, or a peer that
does not read). `ghsrv_engine_set_wall_clock` gives the engine the calendar
time, which is what `Date` is written from; an engine never told it writes no
`Date`, as RFC 9110 section 6.6.1 allows a server without a clock.
`ghsrv_engine_internal_errors` counts the times the engine's own invariant
failed, which the tests and the fuzz harness require to stay zero.
`ghsrv_engine_fail` is the call for a handler that failed: before the head it
is answered 500, after which HTTP/1.1 closes the connection and HTTP/2 ends that
stream alone; after the head the response is cut off.

### The HTTP/1.1 server engine

The engine (`src/engine/h1.c`) parses with the `http` codec's request parser,
configured with this library's content cap, and writes responses itself. It
reads one request at a time: the next request in a pipeline is read only once
the response before it has ended, so responses go out in order without the
engine holding more than one exchange (RFC 9112 section 9.3.2; the parallel
processing that section allows is not done).

**Backpressure.** One exchange at a time does not bound the output: a client
that pipelines requests answered at once, and reads nothing, would have an
answer to each of them held. So the engine begins no request while
`output_max_bytes` waits to be written, says so through
`ghsrv_engine_wants_read`, and takes the next one once the output has been
consumed. What one connection can make it hold is that much, one response head
and trailer section, and the request in hand. A head already begun is finished
and timed as before; the write clocks bound a peer that never reads. HTTP/2
cannot stop reading, since the peer's WINDOW_UPDATE and RST_STREAM frames
arrive behind anything it sends. There no response head or content is queued
while `output_max_bytes` waits to be written, so what is held is a head for each
exchange, and `h2_max_dispatched_streams` bounds those; the codec's own bound on
its queue ends a connection past it. A WebSocket's replies are
bounded by its engine: it decodes no more while a message is with the
application, queues data only below `output_max_bytes`, and answers Pings
within its control-frame budget.

Choices the RFCs leave open, and
the reasons:

- **Response heads are written here, not by the codec's writer.** The
  codec's writer takes NUL-terminated strings and trims values, and a value
  the shared layer has already checked must go out byte for byte.
- **The target.** An origin-form target is taken as sent, with `Host` as the
  authority. An absolute-form target supplies the authority and the
  path-and-query, and `Host` is ignored (RFC 9112 section 3.2.2); an
  absolute-form target with user information or no host is 400, as is one
  whose scheme is neither `http` nor `https` (RFC 9110 section 4.2: no other
  scheme names an origin this server can be). The scheme reported is the
  target's for an absolute-form target, and the connection's (`http`)
  otherwise. An `https` request on a connection not secured for its origin
  is refused (RFC 9110 section 7.4) by the connection layer, which knows the
  transport: 421 (*The request's authority*). CONNECT reports its authority only. More than one `Host` is 400 in every version
  (section 3.2).
- **Persistence.** HTTP/1.0 connections close after the response; HTTP/1.0
  keep-alive is not honored (a MAY). `Connection: close` from the peer closes
  after its response, and nothing after it is read (section 9.6). A request
  with both `Content-Length` and `Transfer-Encoding` is refused, 400 and
  close, by the parser, which takes it as ambiguous (section 6.1 allows the
  refusal and requires the close). Whether a response closes is decided when its head
  is written, since the head says so: an unread chunked body, or an unread
  remainder above `h1_max_drain_bytes`, closes; a smaller remainder is read
  and discarded after the response, and the connection kept.
- **Content to the application.** Content is reported as it arrives, up to
  `h1_max_unread_body_bytes` not yet taken (`ghsrv_engine_consume`); past it
  the engine stops reading and its body timers wait, since the application,
  not the peer, is then the slow one. A consume of zero bytes says the
  content is wanted, which is when `100 (Continue)` is sent. A request with
  no content (no framing, or `Content-Length: 0`) is owed no 100 whatever it
  expects, and its response does not close for want of one: there are no
  bytes in doubt (RFC 9110 section 10.1.1).
- **The content cap bounds a chunk.** The codec is given this library's
  content cap as its chunk cap too, in both directions: a chunk larger than
  the codec's own default is read within a larger content cap, and a chunk
  past the cap is 413, the content's limit, rather than the chunk line's 400
  (RFC 9112 section 7.1 sets no chunk size of its own).
- **Transfer codings.** Only `chunked` alone is accepted; any other coding is
  501 (section 6.1 leaves the choice). Trailers are reported after the
  content.
- **Refusals.** The engine answers every refusal itself, with the status
  from the shared layer, `Date`, `Connection: close` and `Content-Length: 0`,
  and closes after it; the parser is never restarted on the bytes after a
  refusal (section 11.2). An HTTP/2 connection preface sent to an HTTP/1.1
  engine is closed without a response, since the peer cannot read one. Out of
  memory while reading a head is 503, written from room the engine keeps for
  its own responses: 256 bytes, allocated at the start and kept free above
  everything else the output holds, however full, so the refusal never waits
  on an allocation. The end of the stream between requests closes; in the
  middle of one, 400. A request line too long is 414 when its target alone
  leaves no room for the shortest line around it (`GET`, two spaces and
  `HTTP/1.1`, 13 bytes of the 8,192), since no request could carry that
  target, and 400 otherwise (RFC 9112 section 3 asks 414 of a target longer
  than the server will parse).
- **The library's own errors.** An error that can only be this library's
  (a rule of the shared layer that cannot be had, the codec called wrong, an
  event with no room to be reported) is counted
  (`ghsrv_engine_internal_errors`) and never left unanswered: before the
  response head, the exchange is cancelled, 500 is written and the connection
  closed; after it, the response is cut off. An event with no room has no
  room for the close either, so that one aborts the connection at once.
- **Responses.** `Content-Length` when the application declares it, chunked
  to HTTP/1.1 otherwise, and close-delimited to HTTP/1.0; 0 for a response
  ended at its head. A response to HEAD may declare the length of content it
  does not carry, and content sent for it is accepted and dropped, so a
  handler that serves GET and HEAD alike works; content for a 204 or 304 is
  refused, and a 205 takes none (RFC 9110 section 15.3.6) but still frames
  its emptiness, `Content-Length: 0` or the last chunk alone, since a 205 is
  not among the responses RFC 9112 section 6.3 reads as empty. A trailer
  section refuses the fields that must be acted on before the content (RFC
  9110 sections 6.5.1 and 6.5.2): `TE` and `Trailer`; `Host`; `Expect`,
  `Max-Forwards`, `Range` and the `If-*` preconditions; the six
  authentication fields; `Age`, `Cache-Control`, `Expires`, `Pragma`,
  `Date`, `Location`, `Retry-After` and `Vary`; `Content-Type`,
  `Content-Encoding`, `Content-Language`, `Content-Location` and
  `Content-Range`; `Set-Cookie` (RFC 6265 section 4.1); and `Strict-Transport-Security`,
  besides the
  framing fields refused everywhere. A 1xx to an HTTP/1.0 request is
  dropped, since that client cannot read one (RFC 9110 section 15.2), and the call succeeds. The application
  cannot send 100 or 101: the engine sends 100, and 101 is sent only for an
  accepted WebSocket (`websocket.h`). A 2xx to a plain CONNECT is refused with
  `GHSRV_ERR_UNSUPPORTED`: CONNECT tunnels are not supported. Content past a declared length is refused and changes
  nothing; a response ended short of it is cut off. Trailers go out only with
  chunked content, and are dropped otherwise.
- **A response cut off** mid-content is never completed: no last chunk, no
  remaining bytes. Chunked content and a declared length show the truncation
  themselves, so the connection closes in order after what was written. A
  close-delimited response would be ended as if whole by an orderly close: in
  the clear it is cut off with an abortive one, and over TLS everything
  written is sent and then the FIN, without a `close_notify`
  (`gnio_conn_close_truncated()`), so that a reset does not lose what the
  client has not yet taken.
- **Timers.** The head timeout runs from the request's first byte, so a head
  dripped a byte at a time is bounded however it is paced. The idle timeout
  runs from the connection's start and from the end of each response, and
  closes without a response. The body stall and the body rate floor run while
  content is awaited; the floor is measured over a window after a grace
  period and restarts, with its window, when the engine resumes reading after
  the application catches up and when the rest of a request is discarded
  after its response (a window begun before either is not the peer's). While
  a 100 is owed, the body timers wait for it: they start when the 100 is
  sent, when the first content arrives without it, or when a final response
  goes out instead. A body timeout before the response head is 408 and
  close; after it, nothing can be written into the response, so the exchange
  is cancelled and the connection closed with no status line. The write stall
  and the write floor run while output waits, in every state that still
  writes it (a connection whose peer has closed its side included), so a
  peer that never reads is always let go. A write-progress timeout, or a
  drain's deadline, closes abortively and cancels the exchange. A failed rate
  window is acted on at once, and is cleared or ignored once its timer no
  longer runs, so the deadline after a tick is always later than the tick or
  none. The staged close ends after `linger_ms` or
  `linger_max_discard_bytes`, whichever comes first.
- **Time.** A call keeps the time it was given only when it returns
  `GHSRV_OK`; a refused call, for whatever reason, leaves the kept time as it
  was, so the time a refused call named does not bind the calls after it.
- **Drain.** `ghsrv_engine_shutdown` closes at once between requests;
  otherwise the exchange in progress finishes and the connection closes after
  it, or at the deadline.

**The fuzz harness** (`tests/fuzz/fuzz_h1_engine.cpp`) runs the engine from its
input: a peer's bytes, time passing, and every application call, in any order,
under small bounds so that each is reached. After every step it checks the
engine's promises: exchanges are numbered and answered in request order, a
response is accepted only for the latest request, no exchange is canceled
twice, nothing is written once the engine has said it will write nothing more,
no request is reported after the engine refused one, unread content stays
within its bound, every result is a known one, and no internal error is
counted. The promises about what is written are read from outside, as a
client would: the output goes through the `http` codec's response parser,
which must find it well formed, with the application's final responses in
the order it made them, each whole once the output is read (unless the
connection was reset), and after them at most one response the engine wrote
itself, saying `Connection: close`. "Closing" is what the outside sees, the
close event or a whole response saying `Connection: close`, not the
engine's own state; the internal-error count stays as a second check, not
the only one. A broken promise prints `invariant: <what>` and aborts. Each
of those has a plant, caught by the replay of the committed corpus. An
allocation sweep in the unit tests refuses each allocation of a whole
connection's life in turn and requires no internal error and no leak.

**Splits.** Where a peer's bytes are cut never changes what happens.
`H1Split.EveryCutGivesTheUncutResult` feeds each of a set of fixtures (the
HTTP/2 preface, an empty line before a request, content drained then a
request in the same bytes, pipelined requests, chunked content with
extensions and trailers, a refusal after a request) cut at every byte, with
the application acting at each event as it is reported, and requires the
same events, content, output and end as the uncut run.

| Clause | Requirement | Test |
| --- | --- | --- |
| RFC 9110 5.4 | oversized fields: 431 | `H1Refusal.EachRefusalHasItsStatusDateAndClose` |
| RFC 9110 6.4.1, 8.6 | no content and no framing fields in 1xx, 204, 304 | `H1Framing.NoLengthOrCodingOn204`, `H1Framing.NoContentOn304OrInA1xx` |
| RFC 9110 6.6.1 | `Date` once there is a clock | `H1Framing.DateOnFinalResponsesOnceThereIsAClock` |
| RFC 9110 7.6.1 | connection options are the library's | `MessageFields.TheFramingAndConnectionFieldsAreTheLibrarys`, `H1Framing.TheFramingFieldsAreTheEngines` |
| RFC 9110 7.6.1 | over a connection: `Connection: close` on the response to an exchange under way at a stop and on every 503 that closes, and none on a kept connection | `ServerStop.ExchangeUnderWayFinishesWithConnectionClose`, `ServerStop.HeadDuringDrainGets503AndClose`, `Budget.PressedServerAnswers503WithConnectionClose`, interop `curl-get`, `curl-head`, `curl-expect-100`, `curl-one-connection` (none), `curl-http10` (close) |
| RFC 9110 9.3.2 | HEAD: no content | `H1Framing.NoContentToHead` |
| RFC 9110 9.3.6 | CONNECT names an authority; a 2xx is a tunnel | `H1Target.ConnectReportsTheAuthorityOnly`, `H1Framing.APlainConnectIsNeverGivenATunnel` |
| RFC 9110 10.1.1 | `100-continue`; 417 for another expectation | `H1Continue.*`, `Session.TheFirstReadSendsHundred`, `Session.AHandlerThatReturnsSendsHundred` |
| RFC 9110 15.2 | no 1xx to HTTP/1.0 | `H1Continue.NoHundredToHttp10`, `H1Framing.InterimResponses` |
| RFC 9110 15.5.9 | 408 and close when the head or the content is too slow, over a connection | `H1Socket.HeadTimeoutClosesAtTenSeconds`, `H1Socket.StalledBodyIs408AndCloseAtThirtySeconds`, `H1Socket.SlowBodyClosedByTheRateFloor`, interop `slow-head`, `slow-body` |
| RFC 9110 15.6.4 | 503 and close for a head that arrives while the budget is pressed, during a drain, or when memory runs out, never 500 | `Budget.PressedServerAnswers503WithConnectionClose`, `Budget.PressureAtTheDefaultShareIsExactToTheByte`, `ServerStop.HeadDuringDrainGets503AndClose`, `H1Socket.EveryAllocationRefusedInTurnLeaksNothing`, `Budget.EveryAllocationOfAConnectionRefusedInTurn` |
| RFC 9112 2.3 | 505 | `H1Refusal.EachRefusalHasItsStatusDateAndClose` |
| RFC 9112 3 | 414 for the target; 501 for a long method | `H1Refusal.EachRefusalHasItsStatusDateAndClose` |
| RFC 9112 3.2 | 400 for a missing or repeated `Host` | `H1Refusal.EachRefusalHasItsStatusDateAndClose`, `H1Target.TwoHostFieldsAreRefused` |
| RFC 9112 3.2.2 | absolute form: the target's authority, `Host` ignored | `H1Target.AbsoluteFormTakesTheAuthorityFromTheTarget`, `H1Target.AbsoluteFormWithAnEmptyPath`, `H1Target.UserInformationIsRefused` |
| RFC 9112 3.3 | the scheme is the connection's | `H1Target.OriginFormTakesHostAndTheConnectionsScheme` |
| RFC 9112 6.1 | no `Transfer-Encoding` to HTTP/1.0 or in 1xx and 204; 501 for an unknown coding; `Content-Length` with `Transfer-Encoding` refused and closed | `H1Framing.NoTransferEncodingToHttp10`, `H1Framing.NoLengthOrCodingOn204`, `H1Refusal.EachRefusalHasItsStatusDateAndClose`, `H1Persistence.ClosesAfterLengthAndCodingTogether` |
| RFC 9112 6.3 | a framing error is 400 and close | `H1Refusal.EachRefusalHasItsStatusDateAndClose` |
| RFC 9112 7.1.1 | the chunk line is bounded | `H1Refusal.EachRefusalHasItsStatusDateAndClose` |
| RFC 9112 8 | an incomplete request: 400 at the end of the stream, 408 at the head timeout | `H1Refusal.AnIncompleteRequestAtTheEndIs400`, `H1Timeout.TheHeadTimeoutRunsFromTheFirstByte` |
| RFC 9112 9.3 | persistence; the unread body read or the connection closed | `H1Persistence.KeepsAnHttp11ConnectionOpen`, `H1Persistence.ClosesAfterAnHttp10Request`, `H1Drain.*` |
| RFC 9112 9.3 | over a connection: many requests in turn on one kept connection; a pipelined request not read while a response is outstanding, held within the hold buffer | `Loopback.OneConnectionServesManyRequestsInTurn`, `H1Socket.PipelinedRequestIsNotReadWhileAResponseIsOutstanding`, `H1Socket.PausedReadIsBoundedByTheHoldBuffer`, `H1Socket.PipelinedRequestsThenHalfCloseGetEveryResponse` |
| RFC 9112 9.3.2 | pipelined responses in order | `H1Pipelining.AnswersPipelinedRequestsInOrder`, `Session.PipelinedRequestsAreHandedOverInTurn`, the fuzz invariant |
| RFC 9112 9.5 | an idle connection closed without a response | `H1Timeout.IdleStagesACloseWithoutAResponse` |
| RFC 9112 9.5 | over a connection, each timer as the peer meets it: the head, idle, the stalled and slow body, the write stall and the slow reader | `H1Socket.HeadTimeoutClosesAtTenSeconds`, `H1Socket.IdleConnectionClosesInStagesAtFifteenSeconds`, `H1Socket.StalledBodyIs408AndCloseAtThirtySeconds`, `H1Socket.SlowBodyClosedByTheRateFloor`, `H1Socket.WriteStallResetsAtThirtySeconds`, `H1Socket.SlowReaderClosedByTheWriteRule`, interop `slow-head`, `slow-body`, `slow-read` |
| RFC 9112 9.6 | `close`: nothing more read; the staged close | `H1Persistence.NoRequestIsReadAfterConnectionClose`, `H1Timeout.TheLingeringCloseEndsAfterTwoSeconds`, `H1Timeout.TheLingeringCloseEndsAfter64KiB` |
| RFC 9112 9.6 | the peer's end of input: between requests, closed; with a response owed, the response still written | `H1Refusal.TheEndBetweenRequestsCloses`, `H1Refusal.AResponseStillGoesToAPeerThatClosedItsSide` |
| RFC 9112 11.1, 11.2 | the framing is the library's; never resynchronized after an error | `H1Framing.TheFramingFieldsAreTheEngines`, `H1Refusal.RefusedBytesAreNeverParsedAgain` |
| RFC 9293 3.6 | a connection that ends after a response half-closes once the response is written, then reads and discards within the lingering close's bounds; one ended with output or input unread is reset | `H1Socket.WriteDoneHalfClosesThenLingers`, `H1Socket.ClosedWritesTheResponseFirst`, `H1Socket.LingeringCloseIsBoundedAtTwoSecondsAndSixtyFourKiB`, `H1Socket.StagedCloseTailIsBoundedByTheWriteRule`, `H1Socket.AbortedResetsAtOnce` |

RFC 9112 section 9.8 is TLS's connection closure (`close_notify`, and an
incomplete close); it is a row of the TLS connection, with the others below.

TLS's `close_notify`, the certificate's authority and 421 and the upgrade to
WebSocket belong to a connection, and are described with it. CONNECT tunnels
are not supported.

**Output parameters** follow the suite's convention: they come last, are named
`out_*`, and are written only on success.

### The HTTP/2 server engine

The frames, HPACK, the stream states, the flow-control accounting and the
counts of what a peer may send in an interval are the codec's connection
object (`ghttp_h2_conn`). The engine holds what a server decides around it,
and tells the codec the time on every call that takes it, without which those
counts would never renew.

**What is offered** (RFC 9113 section 6.5): `MAX_CONCURRENT_STREAMS` is
`h2_max_dispatched_streams`; `INITIAL_WINDOW_SIZE` is
`h2_max_stream_buffered_bytes`, no more than 2^31-1, and a value under 65,535
can be overrun to 65,535 until the client acknowledges it; the connection
window is `h2_max_connection_buffered_bytes`, at least 65,535 and at most
1 MiB; frames are 16,384 octets, a header list 65,536; and the priorities of
RFC 7540 are refused (RFC 9218 section 2.1). A request's content is credited
by hand, and the codec's own cap on it is left unused, so that
`body_max_bytes` is the one reached. The codec may queue 256 KiB beyond
`output_max_bytes`; a peer that provokes more without reading ends the
connection.

**Starting** (RFC 9113 section 3.4). The server's SETTINGS are queued at
creation. The client's preface and first SETTINGS are due within
`h2_header_block_ms` of it (`GOAWAY PROTOCOL_ERROR`), and its acknowledgement
of the server's within `h2_settings_ack_ms` (`GOAWAY SETTINGS_TIMEOUT`,
section 6.5.3).

**Request heads.** The codec holds a header section to HTTP/2's rules (field
syntax, the pseudo-fields, `TE` and the connection-specific fields, `Host`
against `:authority`, the content length) and resets the stream with
`PROTOCOL_ERROR` for a breach: among them a control character in a field value
(RFC 9110 section 5.5, which HTTP/1.1's parser refuses with 400) and a `Host`
that is not the `:authority` after scheme-based normalization (RFC 9113 section
8.3.1). A request's header section past the codec's limit on its decoded size, its
field count or its cookie fields is answered 431 on its stream and the stream
reset `NO_ERROR` when the request is not complete: RFC 9110 section 5.4 asks
for an answer to a section larger than the server will process, and RFC 9113
section 10.5.1 names 431 for it. The codec decodes the block to its end, so
that the compression state is kept, and keeps none of it; the answer is counted
with the resets. One field over 16 KiB, a block over 64 KiB or one in too
many `CONTINUATION` frames ends the connection, as the same section allows,
since the block cannot then be kept in step. A trailer section over the
limit is reset `ENHANCE_YOUR_CALM`, since the request may be under way and no
status can follow it. Then, per stream, in HTTP/1.1's order and by the same
code:

1. the authority (`:authority`, else the one `Host`) and `Host` must be
   authorities, none with an empty host and a CONNECT's with a host and a port
   (RFC 9110 section 9.3.6), and a `content-length` must be one number, given
   once and not as a list: else 400;
2. `:scheme` must be `http` or `https`, compared without regard to case (RFC
   3986 section 3.1): else 421;
3. the connection's check of the head, which may apply a listed proxy's
   forwarded scheme and host, and answers 421 for one this connection is not
   for; with no check installed, `:scheme` must agree with the transport;
4. the bound on exchanges, then a declared length over the cap (413), then
   `Expect` other than `100-continue`: 417.

An answer of the engine's own goes on that stream alone, with `Date` and
`Strict-Transport-Security` as any response has them, followed by
`RST_STREAM NO_ERROR` when the request is not complete (RFC 9113 section 8.1),
and counted against the peer with the resets. The head the application is
given has no pseudo-fields, `Host` agreeing with the authority, and the cookie
crumbs joined (section 8.2.3); a CONNECT reports its authority only. A
CONNECT is complete with its head (section 8.5): its end is reported at once,
no content clock or cap applies, what arrives after it is discarded, and its
response resets the stream `NO_ERROR`. No tunnel is carried, so a 2xx to it is
refused.

**Sending content.** DATA is committed only while the output is under
`output_max_bytes`, so a control frame waits behind about that much at most,
and `send_body` takes at most 16 KiB of one stream in one call. Nothing is
sent while a window leaves room for less than
`max(1, min(1024, initial_window/4, what is left))` octets, the initial window
being the client's: a client opening a window an octet at a time gets no
frames of one (CVE-2019-9511), and one that grants in batches is always served.
An initial window under 8 lowers that floor to an octet or two, so the frames
such a window cuts are counted: each stream's first is free, and further ones
of under 64 octets that are not the last spend the interval's budget of
provoked frames, past which the connection ends `ENHANCE_YOUR_CALM`.

**Request content** (RFC 9113 sections 5.2 and 6.9). A stream's credit goes
back as the application consumes, so an unread body holds its own stream and
no other. The connection's goes back as content is buffered, while what waits
to be read over every stream is under `h2_max_connection_buffered_bytes`; at
it or above, it is held until the total falls. The most a connection holds is
that cap and the connection window. A request whose `content-length` is over
`body_max_bytes` is answered 413 without reaching the application; one that
passes it by count is answered 413 and reset `NO_ERROR`, or reset `CANCEL`
when a response is under way, and its exchange canceled. A 100 (Continue) goes
when the application first wants the content.

A response given in full before the end of its request was reported ends the
exchange, and no end is reported for it.

**Responses.** The field, content, length, `Date`, HSTS and trailer rules are
HTTP/1.1's, by the same code. A head is never refused for want of room in the
output: one that cannot go yet is copied and held, with the trailer section
and the end that may follow it, as a trailer section is when there is no room
for it, and written when the output is under
`output_max_bytes`, in the order given, since HPACK's state is the order of
encoding. Content waits for its head: `send_body` accepts none of it until
then. A response to HEAD, a 204, a 205 and a 304 end with their head. Content
short of a declared length resets the stream `INTERNAL_ERROR` and is never
ended as complete; content past it is refused to the caller. A head over the
client's `SETTINGS_MAX_HEADER_LIST_SIZE` resets that stream `INTERNAL_ERROR`
and cancels the exchange. A response that ends before its request has is
followed by `RST_STREAM NO_ERROR` (RFC 9113 section 8.1). `abort` resets with
`CANCEL`. `fail` answers 500 on the stream when no response head was given, and
resets with `INTERNAL_ERROR` when one was. Neither is counted against the
client.

**What a frame costs.** A call looks at the exchanges it names and at those
whose clock or wait has come due, whatever number is open. What the engine has
to find among the rest, the clock due first, the next event, the oldest held
section, is kept in order as each exchange changes, so no frame and no call
walks them all. Only what changes every stream does: the client's `SETTINGS`
and its acknowledgement of this end's, which the codec bounds in number, and
the connection's window shutting or opening again, which takes half a window of
content.

**Time on what has begun.** A header block, head or trailers, has
`h2_header_block_ms` from the first octet of its `HEADERS` frame to the frame
that ends it, else `GOAWAY ENHANCE_YOUR_CALM`: nothing else may arrive until it
does (RFC 9113 section 4.3). Each stream's content has the stall gap and the
rate floor HTTP/1.1's has, the octets of a `DATA` frame counted as they arrive,
and past either the stream is reset `CANCEL` and counted against the client.
They run only while the client can send: not before a 100 it waits for, and
not while its stream's window or the connection's is shut, and in each case
they start when the frame that lets the client go on has left the engine's
output, not when it was queued.

**Time on writing, and on doing nothing.** A stream is timed only while
content offered for it waits on its own window, and only once the stream's last
committed `DATA` has left the output, so that a slow link with much queued is
not taken for a shut window. The stall gap counts the time so held back since
content was last taken, with `write_rate_grace_ms` over it for what is still in
flight, and the rate floor is applied over
the time so held back, so a window opened a little at a time renews neither.
Past either the stream is reset `CANCEL` and counted against the client. The
connection is timed while the transport has output to take or content waits on
the connection window, with the same two bounds, a window reopened and shut
again not renewing the rate floor's count; while content so waits, only
octets up to the last content committed count, so that the answers to `PING`
keep nothing alive. Past them it is `GOAWAY ENHANCE_YOUR_CALM`, and past them
again with that untaken, an abortive close. A connection with no exchange and
nothing left to send has `h2_idle_ms`, which no frame restarts; a request the
engine answers or refuses itself does, as one handed on does.

**Refusals.** No more than `h2_max_dispatched_streams` exchanges are held at
once. A place is given up when the response ends or, for an exchange that is
canceled, when the application lets it go: a client that resets a stream does
not get another handler for it (CVE-2023-44487). A request past the bound, or
past the server's memory budget, is reset `REFUSED_STREAM` before any handler
sees it, which tells the client it may send it again (RFC 9113 section 8.7).
Whatever the client provokes, a stream timed out, and the engine's own answer to
a request it does not hand on because it was malformed, too large or for another
name, is counted with the client's resets against the codec's limit, past which
the connection ends `ENHANCE_YOUR_CALM` (CVE-2025-8671). What the server does
to itself is not: a `REFUSED_STREAM` for the bound on handlers, the memory
budget or a drain, an answer for want of memory, or an error of the library's
own. The bound on handlers is not counted because the streams a client resets
while their handlers run were counted when it reset them, and the others are
the application's own. A client that did nothing wrong, and retries as RFC 9113
section 8.7 invites while the server is pressed, is not ended for it, and nor
are the streams it has that are being served.

Those refusals have a limit of their own, or a client that only sends requests
would be refused without end: past ten times the codec's budget of resets in an
interval (2000 in the default 10 seconds) the connection ends
`ENHANCE_YOUR_CALM`, and the count renews with the interval. HTTP/1.1 answers
such a refusal with a close, so a connection gets one; HTTP/2 carries many
requests on a connection, which is what the constant is for, and an honest
client's retries stay well below it. A request's header section over the
codec's limits has no scheme or authority kept, so its 431 follows the
connection's transport, as HTTP/1.1's does for a head it could not read; a
failed exchange's 500 follows the request's own scheme in both versions.

**A connection's orderly end** is two `GOAWAY`s (RFC 9113 section 6.8): one
naming stream 2^31-1, a `PING` after it, and once that is answered, or
`h2_settings_ack_ms` or the drain's deadline has passed, one naming the last
stream taken. Requests at or below it are served and the connection closes when
the last exchange ends. A shutdown and the idle timeout both end a connection
so; at a shutdown's deadline what is left is canceled. A client's `GOAWAY
NO_ERROR` lets what is open finish; one with an error cancels it. A client
that closes its side between frames is answered for the requests it sent
whole, and what is incomplete, or waits on a window that can no longer open, is
canceled. A renegotiation is `GOAWAY PROTOCOL_ERROR` (section 9.2.1).

The engine answers a head as the HTTP/1.1 engine does: the same statuses for
an authority that is not one, a refusal by the connection's check, an
expectation it cannot meet and content over the cap, the same `Date` and
`Strict-Transport-Security`, and the same results for the application's calls
on a response. `fuzz_h2_engine` checks what the engine promises whatever
arrives.

**What the client is told**, cause by cause. "Counted" means it spends the
codec's budget of resets and refusals in an interval, past which the
connection ends `ENHANCE_YOUR_CALM`.

| Cause | What is sent | Counted |
| --- | --- | --- |
| more than `h2_max_dispatched_streams` exchanges before any handler has seen the request | `RST_STREAM REFUSED_STREAM` | no, but bounded (*Refusals*, above) |
| the memory budget pressed, or a drain, before any handler has seen the request | `RST_STREAM REFUSED_STREAM` | no, but bounded (*Refusals*, above) |
| a request the engine answers itself (400, 413, 417, 421, or 501 for an extended CONNECT to a protocol it does not serve) | the response, then `RST_STREAM NO_ERROR` if the request is not complete | yes |
| a malformed request | `RST_STREAM PROTOCOL_ERROR` | yes |
| a request's header section over the codec's limits | 431, then `RST_STREAM NO_ERROR` if the request is not complete | yes |
| a trailer section over the codec's limits | `RST_STREAM ENHANCE_YOUR_CALM` | yes |
| content passing `body_max_bytes` by count | 413 and `RST_STREAM NO_ERROR`, or `RST_STREAM CANCEL` when a response is under way | no |
| content stalled or too slow; a response a client's window holds too long | `RST_STREAM CANCEL` | yes |
| the application ends the response before the request is over | `RST_STREAM NO_ERROR` | no |
| the application aborts | `RST_STREAM CANCEL` | no |
| the application fails before it gives a response head | 500, then `RST_STREAM NO_ERROR` if the request is not complete | no |
| the application fails after its response head, or gives content short of its declared length, or a head over the client's limit | `RST_STREAM INTERNAL_ERROR` | no |
| a header block not finished in time; a connection that takes nothing for too long | `GOAWAY ENHANCE_YOUR_CALM` | |
| no preface or first `SETTINGS` in time; a renegotiation | `GOAWAY PROTOCOL_ERROR` | |
| no acknowledgement of this end's `SETTINGS` in time | `GOAWAY SETTINGS_TIMEOUT` | |
| no open stream for `h2_idle_ms`; a stop | two `GOAWAY NO_ERROR` (above) | |

**What HTTP/2 does not do here**, each for a reason:

- **No priorities.** RFC 7540's are deprecated and refused by setting; RFC
  9218's `priority` field reaches the application and a `PRIORITY_UPDATE` is
  checked, and neither orders anything: requests with content to send take
  turns.
- **No push.** RFC 9113 section 8.4 keeps it, and clients have dropped it.
- **No `Upgrade: h2c`**, which RFC 9113 removed; the request is served in
  HTTP/1.1.
- **Extended CONNECT** (RFC 8441) is offered only by a server with a
  WebSocket handler, and only for `websocket` (*WebSocket*, below). There is
  no tunnel for a plain CONNECT.

**Ending.** An error, the engine's or the codec's, queues a `GOAWAY` and ends
the connection in stages: the output is written, the sending side closed, and
what arrives is read and discarded, up to `linger_max_discard_bytes` and
`linger_ms`, so the client reads the `GOAWAY` and not a reset (section 5.4.1).
A client that closes its side between frames is sent `GOAWAY NO_ERROR`; one
that closes inside a frame or a header block is cut off.

### WebSocket

A server made with a `GHSRV_WsConfig` serves WebSocket (RFC 6455) over
HTTP/1.1 and over HTTP/2 (RFC 8441), with permessage-deflate (RFC 7692).
`websocket.h` states the calls, their errors, their threads and what a read
reports at the end. The parts are these: the `http` codec has the handshake
bytes, the frames, compression and the closing handshake; the message layer
decides, for both versions alike, whether a request is a handshake, how it is
answered and whether its `Origin` is allowed; a sans-I/O engine
(`src/engine/ws.c`), like the other two, holds everything about one WebSocket,
all its timers included; the two HTTP engines carry it; and the session holds
the handle. The server role only is built; a client is refused as unsupported.

**Registration.** The server's handler is fixed when the server is made, like
its ordinary handler. Without one every request is ordinary, `Upgrade` is a
field like any other, HTTP/2 does not send
`SETTINGS_ENABLE_CONNECT_PROTOCOL`, and a `:protocol` pseudo-field is
malformed. With one, a request that is a handshake goes to it instead of the
ordinary handler, after everything a head already faces (the authority check
and 421, `Expect` other than `100-continue`, the memory budget and dispatch
bounds, a drain). `GHSRV_ServerStats` counts the WebSockets open now and those
accepted since the server was made.

**Over HTTP/1.1** nothing of the new protocol starts until the request is
complete (RFC 9110 section 7.8): its content, if it has any, is read and
discarded, up to `ws_max_upgrade_body_bytes` counted from the first octet
(over it, or a `Content-Length` over it, 413); a request that expects
`100-continue` is sent `100` first; then the `101`; and every octet after the
request is the WebSocket's, never the HTTP parser's. A refused handshake
closes the connection, since the bytes after its head cannot be told from a
next request.

**Over HTTP/2** a tunnel is one stream. The `200` does not end it, DATA sent
before the `200` is held under the stream's window, and the request-content
clocks and `body_max_bytes` do not apply. A tunnel is an exchange: it takes a
dispatch slot until it ends (`h2_max_dispatched_streams` bounds tunnels and
requests together), the write stall and rate floor apply to it, the
connection's idle timer does not run while it is open, and the round robin of
response content covers it. Stream credit returns as the WebSocket engine
takes octets, so an application that does not read blocks its own tunnel and
no other. A `:protocol` other than `websocket` is answered 501 without reaching
a handler, and the connection goes on. A client's GOAWAY closes its tunnels
with 1001, and a handshake accepted after it is refused with 503: the server
keeps no connection for a tunnel once the client has said it is leaving. A tunnel whose stream is reset, by the client or by a clock of
this end's, is over at once, whatever its WebSocket still had queued for the
client; the handle stays until a read has taken the CLOSE or the application
releases it, and its place among the dispatched streams with it. The same
number bounds the tunnels the application holds, ended or not: an application
that leaves a CLOSE unread is refused new ones (`REFUSED_STREAM`), never
given more to hold. A tunnel never closes the connection: it ends with END_STREAM after
the Close exchange, or with `RST_STREAM CANCEL` when the client does not end
its half within `ws_close_ms`.

**Refusals.** Each is the whole answer, with no content.

| Status | When |
| --- | --- |
| 400 | a malformed handshake: no or a bad key, two `Origin` fields, malformed `Sec-WebSocket-Extensions`; over HTTP/2, a version other than 13 |
| 403 | an `Origin` that is not allowed |
| 405 | a method the version's handshake does not use |
| 413 | HTTP/1.1: request content over `ws_max_upgrade_body_bytes` |
| 426 | HTTP/1.1: a `Sec-WebSocket-Version` other than 13 |
| 431 | the handshake's fields over the codec's bounds |
| 501 | HTTP/2: a `:protocol` other than `websocket` |
| 503 | a drain or the budget's pressure that began before the `101` or `200` was written, or memory ran out |

**The handshake and its refusals.** Over HTTP/1.1 a 426 names what to upgrade
to, so it carries `Upgrade: websocket` and `Connection: close, Upgrade` beside
`Sec-WebSocket-Version: 13` (RFC 9110 section 15.5.22); HTTP/2 has no such
field, so a version mismatch there is a 400 that still names the version. A
`Sec-WebSocket-Key` on an extended CONNECT is ignored, as RFC 8441 section 5
says it is not used. A `Host` that names another entity than `:authority` is
malformed (RFC 9113 section 8.3.1). The subprotocol is the first of the
server's list, in the server's order, that the client offered; RFC 6455
section 4.2.2 leaves the choice to the server, and the reference
implementations the differential compares against choose the same way.

**The `Origin` comparison** follows RFC 6454 and RFC 6455 section 10.2. It is
made inside the accept, after the handshake has been judged, so a malformed
request is a 400 and not a 403, and no path around it exists. It compares with
the request's effective scheme and authority, which behind a trusted proxy are
the ones the proxy reports, not the listener's: a cleartext listener behind a
TLS proxy would otherwise call every honest browser cross-origin.

| `Origin` | Without `origin_allowed` | With it |
| --- | --- | --- |
| absent | accepted (only browsers send it) | accepted, not asked |
| the request's own scheme, host and port | accepted | accepted, not asked |
| another scheme, host or port | 403 | as it answers |
| `null`, or not an origin | 403 | as it answers |
| two fields | 400 | 400, not asked |

The scheme is compared case-insensitively, the host ASCII-folded with its IPv6 brackets
removed, the port as a number with the scheme's default when absent. An empty
value, `null`, a path, userinfo, non-ASCII octets and a trailing colon are
never the same origin, so they go to the application's hook or are refused
403. Three points are looser or stricter than a reading of "identical" and all
are safe: one trailing dot on the host is ignored; an IPv6 literal is compared
as text, so a non-canonical spelling is refused; a list of origins (RFC 6454
section 7.3) is refused or handed to the hook as it came. A request with no
`Origin` is accepted, since only browsers send one and the check protects
them; two are a 400.

**One codec, the server's limits.** The engine owns a `GHTTP_WsConn` and gives
it the server's caps: the frame and message caps (lowered, never raised, by a
WebSocket's own), the fragment count, control frames per interval, the
decompression ratio, and an output bound of `output_max_bytes` plus the
worst case of one send quantum's frame (the quantum, an eighth more for a
compressor that expands, and a header) and a slack for control frames. The
queue's test and the codec's refusal are the same sum, so a send the engine
admits is never refused by the codec for room. Every allocation, the compressor's
included, goes through the connection's allocator, so the budget counts it.
The codec is ticked on every timed call, which is what renews its
per-interval counts.

**Pacing.** The engine decodes up to one delivery (a whole message, or a
part when `ws_stream_chunk_bytes` asks for parts, or the Close) and stops.
While a delivery is held nothing is read and the peer's clocks stand still, so
an application that does not read is held by TCP and is not mistaken for a
silent peer. That is a cost, not only a protection: while the application
holds a delivery, a peer that has gone away is not noticed, since the idle
clock stands still, so a connection whose application never reads stays until
the application releases it or the server stops. A Close the application
sends while it holds a message drops that message (it was never told the
connection ended; the peer's Close that follows is still delivered), and
reading resumes at once, so the closing handshake runs on its own timer. A frame whose end no octet follows is finished by a feed of no
octets, which `ghsrv_ws_pending` says is due. The codec's event data is valid
only until its next feed, so the engine never decodes inside `take`.

**The reader goes first.** From the moment a message is handed to a read
until the reader has returned and everything sent while it ran has been framed
into the output, the engine decodes nothing further (`ghsrv_ws_hold`,
`ghsrv_ws_release`), whichever loop the reader runs on. What it sends is so
ahead of anything the client's next frames bring about, at any size; a
fiber's reader has returned when the fiber has taken the message and next
suspends: a message
that arrived together with a Close, or with a frame that fails the connection,
is still answered in full. Sends are framed in order, so the wait also covers
what was queued ahead of the reader's own. Releasing at the reader's return alone was not
enough, since a reply over `output_max_bytes` was framed only in part when the
Close was decoded, and the rest canceled. RFC 6455 leaves room for the wait:
section 5.5.1 lets an endpoint delay its Close until the message it is sending
is sent, and section 5.5.2 asks for a Pong as soon as is practical. What it
costs is everything the client sends meanwhile: Pings wait, a Close and (over
HTTP/1.1) the end of the client's side are not seen, and the ping, idle and
frame clocks stand still. The write floor and stall bound a client that does
not take the output, a reset stream or a lost connection ends the WebSocket,
and so does a server stop. Sending this end's Close lifts the hold.

The reader's return is posted to the connection's loop when the reader ran
elsewhere. A post fails when the loop is being destroyed or cannot be woken,
and nothing can then tell the connection, so what failed is left marked on the
request: the session looks for the marks each time it settles, again after it
has handed out deliveries, and, while an open WebSocket's peer clocks stand
still, at a deadline one second off. A return found so releases the hold; a
delivery that could not be posted closes the WebSocket with 1011.

**Sending.** A send takes what fits under the output bound and reports how
much; a call over the message cap, or over it with what earlier calls of the
same message sent, is refused before anything is queued; text is validated as
UTF-8 for the whole call before any of it is framed. Data is cut into frames
of at most 64 KiB. Room is kept for control frames: a Ping is refused with
`GHSRV_ERR_LIMIT` before the room for one Pong and one Close of the largest
size is used up, and a Close, an answering Pong and the idle or stop Close
are queued whatever the data queue holds, so a full queue never keeps a
connection from ending. Control frames the peer provokes are bounded by a
rate (the codec's control frames per interval), not by the queue: in one
interval up to that many may be queued, twice what one count suggests when
two intervals meet.

**Timers.** A ping every `ws_ping_interval_ms` and a Close 1000 after
`ws_idle_ms` of silence, both measured from the last frame the peer
completed (a Pong counts); a frame in progress is held to the body rate floor
and the stall time and ended with 1008; after our Close the peer owes its own
within `ws_close_ms`, counted from the moment our Close has left the output
(RFC 6455 section 7.1.7: a server may close the connection when the peer
does not answer; the clock does not run against a peer whose answer our own
held delivery is waiting on, because reading resumes when our Close is sent);
on HTTP/1.1 the write floor and stall apply to output the transport does not
take, and the write grace is given again each time output begins to wait, as
for a response. A stop sends Close 1001 and ends the WebSocket at the stop's deadline.
`next_deadline` is the earliest of these, and a tick that does nothing leaves
it in the future.

**Compression.** The default policy answers `permessage-deflate` with
`server_no_context_takeover` and `client_no_context_takeover`, so an idle
WebSocket holds no compression state; an application may let either side keep
its window, and ask for smaller windows (`GHSRV_WsDeflate`;
`ghsrv_ws_agreed` says what was agreed). The extension is not accepted while
the memory budget is pressed. Messages under `compress_min_bytes` (128) are
sent uncompressed. With a kept window a connection holds, from its first
compressed message to its end, what the codec allocates, measured by the
`http` library's tests:

| Window bits | Compressor (server takeover), bytes | Decompressor (client takeover), bytes |
| --- | --- | --- |
| 8 | 166,031 | 46,496 |
| 9 | 169,359 | 46,496 |
| 10 | 176,015 | 46,496 |
| 11 | 189,327 | 46,496 |
| 12 | 215,951 | 46,496 |
| 13 | 277,391 | 46,496 |
| 14 | 417,225 | 46,496 |
| 15 | 761,289 | 46,496 |

The decompressor always uses a 15-bit window, so its figure does not move.
Without takeover, neither is held after a message.

**Memory.** The engine holds, per WebSocket, the codec, its two buffers
and the queue; a message in assembly is held whole unless streaming is on.
Measured over real sockets at the defaults, one connection receiving a
message of exactly the 1 MiB cap and echoing it holds about 1.1 MiB, so the
stated bound is the message cap and a quarter of it, not the cap itself. A
message over the cap holds under 64 KiB while it is refused (the codec reads
the length from the header and refuses before reading the content), and a
connection that has carried one compressed message and is idle holds under
80 KiB, about 70 KiB measured, because the default policy keeps no
compression context between messages. The tests hold each of these.

**Ending.** A codec failure ends the WebSocket with one final delivery, a
Close carrying the code the codec chose; an abort delivers 1006. Every ended
WebSocket has exactly one final Close delivery, clean or not, and it is the
last thing the application is told. Octets after the peer's Close are not
read and are not an error (RFC 6455 section 5.5.1: a peer that has received a
Close discards further data), so an HTTP/1.1 connection ends in the staged
close like any other. The carrier calls `input_ended` only when reading is
wanted and no octet it holds is unfed, so a Close already in its buffer is
never dropped for the end of the input. An
allocation failure closes with 1011. A send, Ping or Close after the
connection or stream under the WebSocket has ended, or after the CLOSE was
delivered, is `GHSRV_ERR_CANCELLED`; one after a Close was sent or received
and before then is invalid. On HTTP/2 a client's END_STREAM before its Close
is a 1006 end, and the server writes what it had queued and ends its own half:
the stream is not reset (RFC 8441 section 5 maps an orderly end to
END_STREAM). A stream reset with no read waiting keeps the CLOSE for the next
one.

**Close order.** The engine sends 1000 for an idle WebSocket, 1001 for a stop
and for a client's GOAWAY, 1008 for a frame too slow to arrive and for what the
codec bounds (a flood of control frames, an unwritten queue), 1002, 1007 and
1009 as the codec decides, and 1011 for want of memory and for a handle the
application released while open. Over HTTP/1.1, after both Closes the server
writes its output, half-closes first (RFC 6455 section 7.1.1), and reads and
discards within the lingering close's bounds; it never resets a connection
whose closing handshake completed. A stop sends every open WebSocket its Close
before an HTTP/2 connection's GOAWAY, and at the drain deadline resets what is
left. Once the server's Close is sent first, messages from the client not yet
delivered, and any that follow, are discarded (RFC 6455 section 1.4 allows
it): the next delivery is the CLOSE. Over TLS the close sends `close_notify`; nothing else about `wss:`
differs.

**What is not provided:** the client role; WebSocket over HTTP/3; extensions
other than permessage-deflate; tunnels for a plain CONNECT; and application
heartbeats beyond Ping (the library's pings and idle timeout notice a peer
that has gone).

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
| A refused request gets the status for its cause (400 malformed, 505 version, 501 transfer coding or method, 414 target, 431 fields or trailers, 413 content, 400 chunk line, 417 expectation, 421 authority not served, 501 an extended CONNECT's protocol, 503 out of memory, 500 internal), unless its response has started; and two causes that arise only before dispatch, over the memory budget and draining, are 503 and close in HTTP/1.1 and `REFUSED_STREAM` in HTTP/2, which RFC 9113 section 8.7 allows only for a stream no handler has seen (so the exchange state says whether it was dispatched). The 425 for early data is not in this table (*Early data*) | `ghsrv_message_refusal_outcome` | status and close | status where RFC 9113 allows one, then a reset; `REFUSED_STREAM` before dispatch |
| An application that releases a request, or fails an exchange, with no response head given (RFC 9110, 15.6.1) | `ghsrv_engine_fail` | 500 and close | 500 on the stream, then `RST_STREAM NO_ERROR` if the request is not complete |
| What each timeout does when it fires (*Limits and timeouts*); the timeout kinds are tied to the fields of `GHSRV_Timeouts` by a test whose table must grow with the struct | `ghsrv_message_timeout_outcome` | | |

Each rule takes the role, because the same rule binds the server sending a
response and the client reading one.

The layer is internal: it is the engines' shared code, not a promise to an
application, which sees its effects through the engines. Every rule that does
not depend on the version is built for both versions and both roles: `Expect`,
the content rule, the fields the library owns, the date and the content-length
count. The two outcome tables, a refusal's and a timeout's, are for the
HTTP/1.1 server and the HTTP/2 server; for the client role they return
`GHSRV_ERR_UNSUPPORTED` and write nothing, which a unit test requires for every
cause and timeout. The HTTP/1.1 client engine does not use them: it refuses
nothing with a status and keeps no clock.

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
lifetime follows these rules:

- **Reference counted.** The handler is given the request holding one
  reference and is done with it when it calls `ghsrv_request_release`;
  `ghsrv_request_retain` takes another, to hand the request on. The library
  keeps its own reference until the response has ended or the request is
  canceled. The request is freed at the last release, so it stays valid for as
  long as either the application or the library still needs it, and neither
  has to know when the other is done.
- **Atomic, and refused at the top.** The count is a cutil atomic, because
  retain and release are callable from any thread. One word holds the
  application's references and two flags: the library's own reference, and a
  notice in flight that the application has let go. Release decides both
  whether the request is freed and whether the connection must be told, in
  one compare-and-swap, so no other thread can come between the two. Retain
  is a compare-and-swap that refuses with `GHSRV_ERR_LIMIT` when the count
  already holds `SIZE_MAX / 4` (the two flag bits are the library's), leaving
  it unchanged: an add that wrapped to zero would free the request under
  every holder. Release returns nothing, as a free
  does; giving back a reference not held is undefined, as a double free is,
  and not detected, because detecting it would need the freed object.
- **Released without a response.** When the application's last reference is
  released and the response has not ended, the handler has failed and the
  peer is told so: with no response head sent, both answer 500, HTTP/1.1 with
  `Connection: close` and HTTP/2 on that stream alone (RFC 9110 section
  15.6.1), reset `NO_ERROR` after it when the request was not complete (RFC
  9113 section 8.1); with
  a head sent, the mid-body failure rule applies (HTTP/1.1 closes without the
  final chunk or short of the declared length, HTTP/2 resets the stream with
  `INTERNAL_ERROR`), so the peer never takes a cut-short response for a whole
  one. A handler that wants to answer later retains before it releases. The
  last release posts a record kept in the request to the connection's loop,
  so telling the connection cannot fail for lack of memory. One exception:
  when a call on the request was refused with `GHSRV_ERR_OOM`, a release
  that follows without a response is not the handler's failure but the
  server's want of memory, and is answered as the server answers its own,
  503 with `Connection: close` (the response cut off once its head is sent).
- **Canceled once, and still valid.** A request is canceled at most once: the
  peer reset it, the connection was lost, a timeout fired, or a drain reached
  its deadline. Every call that acts on the exchange then does nothing and
  reports `GHSRV_ERR_CANCELLED` as its result, from any thread (the next two
  items). The object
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
  the caller's choice of loop (`GHSRV_Completion`). Data passed in is
  copied or handed over with a release function. A server whose handlers run on
  their own scheduler, as an application framework's do, needs that as core
  interface rather than a layer above it. A handler in a cutil fiber needs no
  separate path: fibers run on a loop, so it names its own loop for the
  completion and resumes itself from the callback. The record a call travels
  in is allocated on the caller's thread, so a call from another thread that
  cannot get memory says so at once (`GHSRV_ERR_OOM`) rather than through a
  completion that could not be sent.
- **Once the library has let go.** When the response has ended or the
  request was canceled, the library no longer holds the request, and its
  connection and the connection's loop may be gone: a server running loops on
  threads of its own destroys each once its last connection ends, while the
  application may hold requests for as long as it likes. So from then on a
  call is never posted to that loop. From any thread it returns its failure
  at once (`GHSRV_ERR_CANCELLED`, or `GHSRV_ERR_INVALID` after the response
  ended) and no completion follows. The decision and the post are made under
  a lock in the request that the connection's thread also takes to let go, so
  a post is made only while the loop is certainly alive; a call queued before
  the library let go is reported through its completion as before.
- **Order and bounds.** Calls from one thread take effect in the order made.
  Content waits in the request's queue until the engine takes it, within
  `output_max_bytes`; a write's completion reports when all of it has been
  taken, which is when the next write should be made, so content held for a
  slow peer stays bounded by the writer's own pacing. A read delivers what
  has arrived, as a view into the request's buffer valid until the next
  read; the next read gives that view back, which is when the engine is told
  the content was taken and may read more. `100 (Continue)` is sent at the
  first read, or when the handler returns without a final response and
  without reading, whichever comes first; calls the handler has posted by then
  are performed ahead of the second, since one of them may be the refusal. A
  handler that returns has not
  refused the content, and a client waiting for the 100 would otherwise wait
  for its own timeout. A request with no content (no framing, or a length of
  zero) gets no 100 and its response no close.
- **Out of memory in the connection layer.** A request object that cannot
  be made, or content or trailers that cannot be kept, is refused as the
  engine refuses its own want of memory: 503 and close before the response
  head, the response cut off after it, never the 500 of a failed handler. A
  read waiting then is told `GHSRV_ERR_OOM`, and the request is canceled.
- **A release whose notice is lost.** The application's last release posts
  a notice to the connection's thread; when that post fails, the connection
  finds the request at its next activity (a request only the library holds,
  its response not ended) and does what the notice would have: a request is
  answered 500 and close, an open WebSocket is closed with 1011, and over
  HTTP/2 its connection stays up. A WebSocket whose peer clocks stand still
  is looked at by a deadline too, a second off.
- **A call queued as its loop goes.** A call posted from another thread just
  before the library let go may still be waiting when the connection's loop
  is destroyed (`net` destroys a server thread's loop once its connections
  are gone). cutil cancels it then, on the loop's thread, and the call
  fails with `GHSRV_ERR_CANCELLED`; its completion, due on that same loop,
  which by then refuses posts, is run there and then, on that thread, rather
  than dropped. A completion due on a loop of the caller's that is already
  gone cannot be delivered; that loop must outlive the call's completion,
  as `GHSRV_Completion` says. `H1Socket.ACallQueuedAsTheLoopIsDestroyedIsStillReported`
  makes the race certain, with a write and a read queued and the loop
  destroyed before it runs them; `ServerStop.NoAcceptedCallLosesItsCompletionToAStop`
  runs a writer thread against a stop and a destroy a hundred times and
  requires every accepted write to be reported, though its window is too
  narrow to have been seen to fail without the fix.
- **Memory, and the server's destruction.** A request's memory is charged to
  the server's budget until it is freed, so a parked handler holding requests
  keeps them counted. Destroying the server is refused while any request
  reference or hand-off is outstanding, and the refusal reports how many;
  stopping the server is never refused.

The reference count is tested from many threads at once, and at the top of the
count. The connection layer that makes requests
(`src/session/`) is internal: it takes a connection's bytes and time, runs
the engine, hands each request to a handler, and carries the calls into the
engine. What an application uses is the server
(*Serving on sockets*), which makes one for each connection its listeners
accept, and whose destruction the references hold. Its tests drive it with
bytes and a real event loop,
calls made from another thread included, and refuse each allocation of a
request's life in turn to require that nothing leaks.

**Thread safety is reasoned, not yet checked by a race detector.** That the
calls above are safe from any thread rests on the design: the reference
count is one word changed by compare-and-swap, every call made away from
the connection's loop is posted to it and runs there, and the server's
counters are cutil atomics. Tests exercise it (the count from many threads
at once, responses written from worker threads under load in
`LoopbackWorkers.HandlersAnsweringFromOtherThreadsUnderLoad`, a writer
thread racing a stop in `ServerStop.NoAcceptedCallLosesItsCompletionToAStop`),
but a test that passes shows only that no race it happened to run went
wrong. `make test-tsan` runs the tests under ThreadSanitizer; the whole of
them has not been run so yet, and until it has these are claims of the design,
not results.

**What the application owns.** Three things follow from the rules above and
are the application's to manage:

- *A stop called from inside a handler* is seen by that connection only
  after the handler returns, so the response that handler writes carries no
  `Connection: close`; the connection still closes after it, as every
  connection does once a stop has reached it. That is legal HTTP (a client
  learns of the close when it comes, RFC 9112 section 9.6). A stop called
  from any other thread reaches the connection first, and the response to
  the exchange under way says close
  (`ServerStop.ExchangeUnderWayFinishesWithConnectionClose`).
- *A parked handler pins its connection and its memory.* A request the
  application holds keeps its connection's exchange open and its memory
  charged to the budget for as long as it is held, and nothing in the
  server times a handler out. The application bounds its own handlers; the
  server's bounds on them are the drain at a stop (every exchange still
  under way is canceled at the drain deadline,
  `ServerStop.FinishesAtTheDrainDeadlineWithAHandlerThatNeverResponds`) and
  destroy's refusal while any request is held
  (`Server.DestroyIsRefusedWhileTheApplicationHoldsARequest`).
- *The head it is handed has been validated, but not rewritten.* A
  `Content-Length` a handler reads from the head (as the echo example does,
  to declare the same length) is one the engine has already accepted and
  frames the content by: one field whose value is digits within the
  configured bound. A list, even of identical values (which RFC 9110 section
  8.6 lets a recipient refuse), a second field, a sign, or a value past the
  bound is refused before any handler runs, in both versions of HTTP
  (`Echo.ADeclaredLengthReachesTheHandlerAsOneNumber`,
  `H2Parity.AContentLengthThatIsAListIsRefusedByBothVersions`).

**Cancel watch.** `ghsrv_request_watch_cancel` posts a function, once, when the
library cancels the request, so that work waiting on something of the
application's own can be woken; the calls of this library wake by themselves.

- One place cancels a request (`ghsrv_request_cancelled`), and every path
  that does goes through it: the peer's reset, the connection's end, a
  deadline, the server's stop, want of memory, and a reset the server makes
  itself. A WebSocket's carrier reset fires the watches too, while the request
  is kept for its `CLOSE` to be read.
- A watch takes no reference until it is posted, so it neither keeps a request
  alive nor stops the library being told the application has let go. A posted
  one holds a reference until it has run, so a server is not destroyed under
  it.
- A response that ends without a cancel drops what is armed, and a watch asked
  for after that is refused.
- Registered after the cancel, it is posted at once, to the loop given. With
  no loop given and the request already let go, the connection's loop may be
  gone, and the call answers `GHSRV_ERR_CANCELLED` instead.
- The watch is named by a number, so removing one that has already run is an
  error answered and not a use of freed memory.

**Label.** `ghsrv_request_set_label` keeps up to 63 printable ASCII bytes of
the application's own on the request, for what is reported about it. The
library never fills it from the request.

**Request fibers** (`fiber.h`). Each call of `request.h` and `websocket.h`
that reports by completion has a form that parks the calling fiber until the
report, so that a handler can be straight-line code. The library creates no
fiber and runs no scheduler: the application supplies both.

- A wait is a record from the request's allocator, so it is charged to the
  server's memory. The completion writes it and wakes the fiber, and never
  touches the fiber's stack. A deadline leaves the call in flight, and
  whoever is last frees the record.
- The refusal of a request's content is posted like any call, so a handler that
  returned with calls posted has not yet been seen to accept it: the
  `100 (Continue)` due at its return is decided behind the last of them. Only
  what is posted by then counts. A fiber that first parks on something else is
  a handler that returned without refusing.
- A call made on a fiber is always posted, never performed in place, even on
  the connection's thread. Performed there, the engine could enter the
  handler of the connection's next request on the calling fiber's stack. It
  also keeps what a call needs of that stack small.
- A read that times out stays the request's one waiting read, for the next
  call from the same loop. Content taken from the engine and handed to nobody
  would be lost. The call holds a reference, as every call in flight does, and
  the reference word marks it as not the application's, since the fiber that
  waits has one of its own: a fiber that gives up and releases the request has
  let go of it, and is answered for (500, or a WebSocket's Close 1011) at once.
- A WebSocket message holds the engine's decoding back until its reader has
  returned (*WebSocket*). A fiber's completion returns before the fiber has
  even run, so there the hold lasts until the fiber has taken the message and
  suspended: taking it posts an operation to the fiber's loop, which runs once
  the fiber has given its thread back, and which posts to the connection behind
  whatever the fiber sent. A hold until the next read instead would leave a
  fiber that is done reading unable to hear that its client has gone.
- A sleep without a deadline is ended by the response's end as well as by a
  cancel. A watch is dropped in silence there, and nothing else would wake the
  fiber.
- On a canceled request a call answers without parking, except that a read takes
  a delivery made before the cancel, waiting for it if it is on its way: a
  WebSocket's request is canceled by the delivery of its `CLOSE`, which would
  otherwise be lost to a read that had timed out. A stop therefore
  never waits for a fiber to be scheduled twice, and it does not wait for one
  parked on the application's own wait: the request that fiber holds refuses
  the server's destroy until it is released.

## Serving on sockets

A connection is served by a driver (`src/driver/`, internal): one per `net`
connection, holding the connection layer's session for it. The session runs
one engine, HTTP/1.1's or HTTP/2's, makes a request object for each exchange
and carries the application's calls to it. The
driver is the connection's handler, and every one of the connection's
callbacks is mapped to the session in one place:

| Connection callback | What the driver does |
|---|---|
| open | makes the session; a session that cannot be made closes the connection (`GNIO_END_OOM` for want of memory) |
| data | gives the bytes to the session, then flushes; bytes that cannot be kept close the connection, since a stream with bytes missing is unusable |
| end of the peer's stream | tells the session, then flushes |
| hang-up while reading is paused | nothing: a client may send several requests and close its side while it still reads every response (RFC 9112 section 9.3.2); the held bytes and then the end of the stream arrive when reading resumes |
| room to write | flushes |
| the connection's deadline | ticks the session, then flushes |
| a TLS renegotiation asked for | tells the session, which ends an HTTP/2 connection (RFC 9113 section 9.2.1), then flushes |
| the write rule, on a staged close's tail | closes |
| open, on a connection given to a protocol hook | the hook's handler has every callback from then on |
| the server stopping | tells the session to shut down by the drain deadline, then flushes |
| end | ends the session (a read the application has waiting is told the request was canceled, and every later call on it is refused as canceled), and frees the driver once no driver call is on the stack |

**The flush.** After every callback, and whenever an application call made
outside a callback changes what the session has to say, the driver flushes,
in this order:

1. The session's output, as far as the connection has room for it: each
   write is sized by `gnio_conn_output_room` and the session gives up
   exactly what the connection took. When there is no room, the
   connection's room-to-write callback brings the next flush.
2. Reading, paused or resumed as the session wants it. The session wants no
   more input while a response is outstanding (RFC 9112 section 9.3.2), so a
   pipelined request waits in the connection's holding buffer, which bounds
   what a peer that sends without end can make this server keep.
3. The connection's deadline, set to the session's next deadline every
   time. The HTTP/1.1 timers are the engine's and only the engine decides
   when one has fired; the connection's single deadline is the alarm that
   calls the engine back while nothing else enters it. The engine runs every
   timer that has passed whenever it is entered, by the connection or by an
   application call, so a timer already passed when an application call
   enters acts in that call (`H1Socket.ATimerPassedWhenAnApplicationCallEntersActsInThatCall`:
   a drain deadline passed with the handler parked ends the exchange in the
   handler's next call). Set during a connection call to a time already
   passed, the alarm fires at the end of that call (`gnio_conn_set_deadline`).
4. The close state.

**Which HTTP, in the clear.** A cleartext listener that takes both protocols
compares a connection's first octets with HTTP/2's preface and decides at the
first that differs, which is HTTP/1.1, or at the twenty-fourth, which is
HTTP/2; either engine is then given every octet from the first. So a request
shorter than the preface is answered when it is whole, and one that stops
partway through what could be the preface is timed as the HTTP/1.1 head it
may be.

**Requests that share a connection.** Over HTTP/2 the session holds many
requests at once. Each has its own unread content, bounded by
`h2_max_stream_buffered_bytes`, its own queue of writes and its own
completions, and one that does not read or write holds no other. Requests with
content to send take turns, one call's worth (at most 16 KiB) each, resuming
after the last served; a write too small to be worth a turn under a nearly
shut window goes when it fits what is left, and what carries no content, a
finish or an empty end, takes no turn. A request the client reset is told it
was canceled, and keeps its place in `h2_max_dispatched_streams` until the
application lets it go.

**The close states.** The engine says how the connection ends, and the
driver carries it out:

| Engine close state | Connection |
|---|---|
| open | nothing |
| write-done (the response said close; the peer may still be sending) | once the session's output is all handed on, a staged close: the FIN once the connection's own buffer is written, then reading and discarding until the peer closes, within 2 s and 64 KiB (`linger_ms`, `linger_max_discard_bytes`; RFC 9112 section 9.6) |
| closed (the peer closed its side, or the engine is done reading) | the same: the output first, then the staged close. Closing with the peer's bytes unread resets the connection (RFC 9293 section 3.6), and the reset can destroy the response before the peer reads it |
| closed, a close-delimited response cut off over TLS | the output first, then `gnio_conn_close_truncated()`: the FIN with no `close_notify`. The write rule bounds the sending, as for the tail of a staged close, and the lingering close's bounds follow the FIN |
| aborted (a close-delimited response is cut off in the clear, or the peer is not taking output and its time is up) | closed at once and abortively, so the peer cannot take part of a response for all of it |

The lingering close's end is the connection's: `GNIO_END_LINGER_TIMEOUT` at
2 s and `GNIO_END_LINGER_LIMIT` past 64 KiB, the second a reset.

**The tail of a staged close.** Once the session's output is all handed on,
up to the connection's output bound may still be waiting in the connection
when the close is staged, and from then on the session has nothing to time.
The driver hands the session's write rule to the connection for that tail:
the same grace, window, floor and stall (`write_rate_grace_ms`,
`write_rate_window_ms`, `write_min_bytes_per_second`, `write_stall_ms`). A
peer that half-closes its side and then reads nothing is ended by that rule,
never kept for as long as it likes.

**A session whose connection has closed** goes on ticking while it has
output still to write: the write timers bound that output, and a timer runs
only when the session is ticked.

**Re-entry.** No connection callback is nested inside another, but an
application call that the session acts on at once can end the connection
inside a flush: the end is recorded, and the driver frees itself when the
outermost driver call returns. A flush that a connection call re-enters runs
again once, after the one in hand.

The session keeps the same rule for its own frames. Every entry into it,
the driver's calls and the application's (a call carried out at once, and
the notice that the application let a request go), is counted for its whole
length. The driver is told to flush (`wake`) only by an application call
that no other entry encloses, as the last thing that call does. So when a
call made outside every driver call reads the next pipelined request and its
handler answers it before returning, the flush that may end the connection
(a reset after an abort, a refused buffer, a staged close that finds the
peer's FIN or more unread bytes than it may discard) runs only after every
frame of the session has returned. Before this rule, such a handler's own
call flushed from inside the session and freed it under the handler's
caller. `H1Socket.SyncEndInsideAHandlerWaitsForTheOutermostCall` covers each
of those four ends, with the first request answered on the loop's thread
and from another; its allocator poisons and keeps every freed block, so a
read after free faults without a memory checker.

### The server

`GHSRV_Server` owns a `net` server. Its listeners are `net`'s, given the
server's own `on_accept`, which makes a driver for each connection, so a
listener configuration holds `net`'s `GNIO_ListenerConfig` with the fields the
server sets left unset (set, they are refused), with no copy of `net`'s to
drift from it. Each driver, its session and every request are allocated
from the `net` server's budget, so one limit bounds what the whole server
holds; a driver that cannot be allocated is a refusal, which `net` closes
and counts. A connection's handler runs on the loop the connection was
handed to (`gnio_loop_cutil` of its `GNIO_ConnInfo.loop`), with the clock
`net` gives every listener's connection.

The server's listeners speak TLS and name their proxies (*Listeners* below).
A request's addresses are the connection's: `ghsrv_request_peer_address` is
the client, which on a PROXY listener is the client the PROXY header names,
not the proxy that connected, and `ghsrv_request_local_address` is where the
client connected to, likewise. `ghsrv_request_scheme` is the request's
(*The request's authority*), and `ghsrv_request_protocol` is `HTTP/1.1` or
`HTTP/1.0` from the head. What a listed forwarding proxy says of the client is
a separate value (*Forwarded and X-Forwarded-**).

**Destroying.** `net` destroys its budget with its server, and refuses to if
a block of the budget is live. So this library counts what it holds itself
(drivers, and requests not yet freed, a request the application holds after
its connection has ended included) and refuses on those counts first, adding
what `net` reports it holds (`gnio_server_outstanding`). The count a refusal
reports is the sum. A request's count is lowered only after its last byte
is freed, and a driver's after it is, so a count of zero means nothing of
this library is left in the budget. If `net` still finds a live block, which
would be a defect here, the destroy reports `GHSRV_ERR_INTERNAL` and the
server must not be destroyed again, because `net` has already freed part of
itself.

### Stopping

`ghsrv_server_stop(drain_ms)` sets two deadlines:

- **The engine's**, now plus `drain_ms` on the clock the connections use,
  given to every session when the stop reaches its connection. A connection
  between requests closes at once; one with an exchange under way finishes
  it, the response saying `Connection: close`, and reads no further request;
  a head still arriving is read to its end and refused, 503 with close; at
  the deadline whatever is left is canceled and the connection reset.
- **`net`'s backstop**, `drain_ms` plus `linger_ms`, given to
  `gnio_server_stop`: anything `net` still holds then is ended. The linger is
  added because a connection the engine closed in stages just before its
  deadline is still lingering, and cutting that short could turn the close
  into a reset that destroys the response. A connection that reaches the
  backstop is counted in `stopped_at_deadline`, which the tests require to
  stay at zero.

Both are kept within `GHSRV_TIME_MAX`, the engine's bound on a time: a
`drain_ms` so long that now plus it would pass that bound (`UINT64_MAX`
among them) drains until `GHSRV_TIME_MAX`, which in practice never comes,
and `net` is given no more than the same distance, so that its own clock
arithmetic cannot overflow. Saturating instead to `UINT64_MAX` gave the
engine `GHSRV_DEADLINE_NONE`, which it refuses as no deadline at all, so
idle connections stayed open and new requests were served without
`Connection: close` (`ServerStop.AnEndlessDrainStillDrains`). With the bound,
no value of `drain_ms` makes a session's shutdown fail; a failure there would
be this library's own, and is counted in `internal_errors`, which counts
nothing a caller can cause.

The stop reaches each connection on the connection's loop, after the call
returns; a head completed before then is an exchange like any other.

A second stop changes nothing, and the first deadline stands: `net` ignores
a second stop, so a deadline moved here would reach only the connections
that had not yet been told, and two connections of one server would drain
to different deadlines. Listening, attaching a loop and starting threads are
refused with `GHSRV_ERR_REFUSED` once a stop has been asked for, as `net`
declines new work while draining.

### Listeners

`ghsrv_server_listen`, `_adopt_listener` and, on Windows,
`_adopt_shared_listener` take a `GHSRV_ListenerConfig`
(`ghsrv_listener_config_default`; NULL means its defaults, HTTP/1.1 and HTTP/2 in the clear).
It holds `net`'s `GNIO_ListenerConfig` for the address, the backlog and the
PROXY protocol, the set of protocols, the TLS settings, protocol hooks, the
proxies believed, the ports a request may name, and HSTS. The server copies
what it needs; the TLS settings' own pointers stay borrowed under `net`'s
rules.

A TLS 1.2 client must offer the extended master secret (RFC 7627 section 5.2):
`tls` refuses a handshake without it, so a client old enough to lack it cannot
connect over TLS 1.2.

`ghsrv_listener_config_problem` says in a sentence why a configuration would be
refused, and listening refuses the same ones:

| Refused | Why |
| --- | --- |
| no protocol, or an unknown one | there would be nothing to serve |
| `net`'s `on_accept`, `on_closed`, `ctx`, `tls` or `forwarding_proxies` set | the server sets them |
| an ALPN list, or a list of protocols for TLS 1.3 alone, in the TLS settings or the context config | the list is built from the protocols and hooks, so that it cannot offer what nothing serves |
| `early_data.enabled` on a cleartext listener, without ticket keys, with `ticket_count` 0, without TLS 1.3, or with `max_bytes` 0 or past the TLS limit; or `max_early_data` or `anti_replay` set in the TLS settings | no ticket of such a listener could carry early data, and the server sets those two itself from `early_data` |
| a revocation fetcher in the TLS settings | the server supplies its own, when `revocation_fetch` turns it on |
| `h2` alone, with TLS 1.2 and not TLS 1.3, and without `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`, without secp256r1, or with no RSA key | RFC 9113 section 9.2.2: the listener could serve nothing. With HTTP/1.1 or a hook beside it, or with TLS 1.3 allowed, it is not refused (below) |
| a hook without TLS, with no `accept` callback, or named `h2`, `h2c`, `http/1.1`, `http/1.0`, empty, over 255 bytes or twice | a hook is chosen by ALPN alone, and `accept` is what it is for |
| an unknown forwarding syntax or field, `X-Forwarded-*` believed with no field of it named, or its fields named for another syntax | the setting does not say what is believed |
| proxies listed and believed about nothing, forwarding or a gateway with no proxy listed, a prefix that is none | each says something the listener would not do |
| `authority_ports` without TLS, or naming 0 | ports are checked over TLS only |
| HSTS on a cleartext listener with no trusted gateway | a policy may only travel over a secure transport (RFC 6797 section 7.2) |
| a status or revocation store without TLS | there is no handshake to use it |
| whatever `net` and `tls` refuse of the TLS settings | their own sentence |

The application's TLS settings go to `net` as one endpoint per listener, made
from the server's budget. The server owns it. `ghsrv_server_reload_tls`
replaces a listener's settings for connections made from then on, checked as at
listen; connections open keep the settings they were made with, and a refused
reload changes nothing. `ghsrv_server_rotate_ticket_key` adds a session ticket
key.

A listener closes when the server stops, when the loop that accepts for it is
destroyed, when an accept fails for good, and when it is closed by itself
(below). `net` says so once, through the
listener's `on_closed`, after its socket is closed and the last connection it
accepted has ended, and the server releases there what the listener holds: the
TLS endpoint and its settings, and the copies of the hooks, proxies and ports.
Nothing has to be listened or destroyed for that memory to come back. A reload
or a rotation running at that moment finishes first and releases it on its way
out; one that begins afterwards is refused. `net` counts the listener until
`on_closed` has returned, so `ghsrv_server_destroy` is refused while the release
is still to run.

`ghsrv_server_close_listener` closes one listener while the server runs, from
any thread: for an address no longer served, or to listen on it again with what
a reload cannot change (the protocols, the authority ports, the hooks). It is
`net`'s `gnio_listener_close` with this server's part added. The call asks;
`GHSRV_EVENT_LISTENER_CLOSED` says the socket is closed and the address free,
and comes from the event queue, because it can arise inside the call and a hook
does not run there. Nobody is drained: the listener's connections keep their
settings and are served to their own end, so an application that wants them gone
has the timeouts and the stop for that. The call gives the listener back, so
that a server which opens and closes listeners as it runs does not grow. The
server forgets the pointer at once, before `net` is asked, because `net` frees
it and may give the next listener the same address; what was known by it, a
reload among them, is `GHSRV_ERR_INVALID` from then on. The record itself is
freed when the connections have ended, the listener has been given back, and no
reload or rotation is using it, whichever comes last. The last use releases what
the record holds while it still counts as a use, so nobody can free the record
under the release.

A connection that has nothing in flight and no deadline when its loop is
destroyed (one paused with its input buffer full, say) is ended by `net` with
`GNIO_END_IO`. It ends as any other does: its requests report
`GHSRV_ERR_CANCELLED`, and it is no longer counted.

A session ticket outlives a reload, since the ticket keys are carried over.
What a client that offers one then gets is `tls`'s answer:

- a name that no identity of the new settings has is refused as unrecognized,
  before the ticket is opened, as a full handshake with that name is
  (`unrecognized_name`, RFC 6066 section 3);
- a ticket the new settings will not take is passed over, and the handshake is
  a full one;
- a ticket taken resumes the session. That includes settings whose identities
  have no names, which refuse no name. The connection's requests are checked
  against the certificate of the identity chosen for it from the new settings,
  so a name that certificate does not cover is answered 421.

Listens, reloads and rotations may run on any thread. A destroy is refused
while one is running, and refuses any that would begin.

RFC 9113 section 9.2.2 binds TLS 1.2 deployments of HTTP/2 to
`TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256` and the group secp256r1, which asks a
key that signs with RSA. Where a TLS configuration allows TLS 1.2 and cannot
meet that (the suite or the group is left out of its lists, or every key is
ECDSA), the server leaves `h2` out of what it offers rather than refuse the
listener, so that turning HTTP/2 on, which is the default, does not stop a
deployment that served HTTP/1.1 over TLS 1.2 from listening or from reloading:

- with TLS 1.3 allowed too, `h2` is offered to TLS 1.3 connections alone, and
  a TLS 1.2 connection gets `http/1.1`;
- with TLS 1.2 alone and HTTP/1.1 or a hook beside HTTP/2, `h2` is not offered
  at all;
- with TLS 1.2 alone and HTTP/2 the only protocol, the listener could serve
  nothing, and listening, adopting and reloading refuse it.

The same rule applies when the settings are reloaded: they are checked as a
listen checks them, and a refused reload changes nothing.

### Choosing the protocol

The ALPN list is `h2`, `http/1.1`, `http/1.0`, then the hooks' names, those of
the protocols the listener has, in the server's order of preference. A
handshake that offers ALPN and shares nothing with the list fails with
`no_application_protocol` (RFC 7301 section 3.2), in `tls`.

| Selected | What serves the connection |
| --- | --- |
| `http/1.1`, `http/1.0` | the HTTP/1.1 session |
| none, over TLS (the client offered no ALPN) | the HTTP/1.1 session; a listener of HTTP/2 alone closes the connection, with `close_notify` and no response |
| none, cleartext | with both protocols, what begins with HTTP/2's connection preface is served as HTTP/2 and anything else as HTTP/1.1, decided at the first octet that differs; a listener of one protocol serves that one |
| `h2` | the HTTP/2 session |
| a hook's name | the hook: its `accept` gives a `net` connection handler, and every callback of the connection goes to it. A NULL `on_timeout` ends the connection as `net` would |

The HTTP/2 connection preface on an HTTP/1.1 session, over TLS or not, is
closed with no response, never answered 505: the peer could not read one.

### The request's authority

A request reports its scheme and authority. The scheme is the transport's
(`https` over TLS, `http` otherwise), or the one an absolute-form target names.
Over TLS the request must be for this server (RFC 9110 sections 7.4 and 15.5.20),
and otherwise it is answered 421 Misdirected Request, the connection closed and
the handler never called:

- the scheme is `https`;
- the port, 443 when the authority names none, is one of `authority_ports`, or,
  with none listed, the port the client connected to (on a PROXY listener, the
  one the header names);
- the host, with one trailing dot dropped, is a name or IP address of the
  certificate this connection was shown (RFC 9525; case folded, a wildcard for
  one label). The certificate is the connection's own, so after a reload an old
  connection goes on answering for the names it was shown and no other.

An `https` request on a connection without TLS is 421 too. A trusted gateway's
connections are exempt from all of this: the gateway terminated the TLS and did
the checking. CONNECT names where to connect to, not an origin asked, and is not
checked.

### Forwarded and X-Forwarded-*

These fields are ordinary fields unless the connection's socket peer (the
address that connected, not one a PROXY header names) is in the listener's
`trust.proxies`. Then the syntax the listener names, and only that one, is read:
a proxy that writes `Forwarded` leaves a client's own `X-Forwarded-For`
untouched, so believing both would believe the client. **Declare only the
fields your proxies set or remove.** A field a proxy passes through unchanged is
the client's to write.

The walk goes from the nearest proxy outwards: the last element of the last
field line is what the socket peer wrote about its own peer. While that address
is a listed proxy the walk goes on; the first one that is not is the client.
Nothing further left is read, not even to check it: it came from a peer nobody
vouches for, and refusing a request for it would let a client deny service
through a proxy. A line the walk does reach must read as a list of elements
(RFC 7239 section 4), which is what finding the last one takes; a value the walk
reaches that is malformed is 400.

- `Forwarded`'s `for` may be an address with or without a port, `unknown` or an
  obfuscated identifier; an element with no `for` leaves the client unknown,
  not the proxy.
- `proto` (`http` or `https`) and `host` come from the element the walk ends on:
  what the outermost listed proxy received.
- `X-Forwarded-For` is walked the same way; `X-Forwarded-Proto` and
  `X-Forwarded-Host`, which carry no chain that can be matched to it, give their
  last value, the one the nearest proxy wrote. In all three, a last field line
  that ends in no value (empty, or ending in a comma) is 400: taking an earlier
  one instead would believe the proxy about something the client may have
  written.
- In `X-Forwarded-For`, any empty member or line the walk reaches is 400 for the
  same reason: it is a hop that wrote nothing where its value belongs, and the
  value before it may be the client's own. Members the walk never reaches are
  not read, empty or not.
- `Forwarded` differs: its empty elements are ignored wherever they stand, the
  last included. RFC 7239 section 4 defines it as a list, and a recipient of a
  list ignores empty members (RFC 9110 section 5.6.1). The `X-Forwarded-*`
  fields have no specification to say so, only the convention that a proxy
  appends its value at the end, so an empty end is a proxy that wrote nothing
  where its value belongs.
- A request from a listed proxy with none of the fields named is reported as
  the proxy's own, with its address: a proxy's own requests carry none.

The `Host` field the handler reads is the authority the request is checked
against: the target's for an absolute-form target, whose received `Host` is
ignored (RFC 9112 section 3.2.2), and a proxy's forwarded host for any other.
A forwarded host replaces `Host`'s value as the request's authority, never an
absolute-form target's; a forwarded scheme replaces the transport's. The result
is checked as above, so an `https` `proto` on a cleartext listener needs
`trust.gateway`. The socket's addresses are unchanged: what the walk found is
`ghsrv_request_client`.

A listed proxy's connections carry many clients, so `net` caps them as a
proxy's (`max_connections_per_proxy`), not as one client's.

### What a request says of its connection

`ghsrv_request_client` gives where the client was named from, its identifier and
its address and port when it has them. `ghsrv_request_tls` gives, on a TLS
connection, the version, suite, ALPN protocol, server name, the identity
served, the client-certificate state, the verified client chain and its
revocation report. It is a copy, held with the request, and stays readable after
the connection is gone.

### Strict-Transport-Security

With `hsts.enabled`, every `https` response carries one
`Strict-Transport-Security` field (RFC 6797): the application's first if it set
one, else the listener's, including the responses the server writes itself
(400, 503 and the rest). None is sent over a non-secure transport (section 7.2),
on a 1xx or on a 421, an application's own included, and none in a trailer
section. A request whose absolute-form target says `https` but whose
connection is not TLS has no secure transport, so its response carries none.
Behind a trusted gateway the transport is the gateway's: the scheme it forwards
says whether it was secure, and without one the cleartext connection from the
gateway decides.

A cleartext request is not redirected to `https`. RFC 6797 section 7.2 says a
host should answer one with a permanent redirect; that is the application's,
which knows which of its hosts and paths have an `https` form.

### Closure over TLS

A connection the server ends in order sends `close_notify` before its FIN (RFC
9112 section 9.8). One response ends without it: a close-delimited one whose
content has begun and cannot be completed, so that it is not taken for
complete; what was written is sent first. A response cut off with chunked
content, a declared length or no head at all shows its own truncation, and its
connection closes in stages like any other, discarding nothing queued. A
connection ended because the peer is not taking output, or because a drain's
time is up, is closed abortively. A client's
connection ending without `close_notify` cancels what is unfinished: content is
never reported ended unless its framing said so.

### The echo example

`examples/echo.h` is a handler that answers every request with its own
content, and a `GET` of `/whoami` with what the server knows of the request
(scheme, authority, client, peer, TLS version, suite, ALPN protocol, server
name, client certificate, and how many cookies came). More targets give a client something
particular to test: `/large/N` (N bytes of the pattern), `/digest` (the
content's length and FNV-1a digest), `/trailers` (the content echoed, then a
trailer section with the same two and the request's own `x-` trailers),
`/slow/N` (answered after N milliseconds from another thread, at most four
seconds), `/own-name` (as `/whoami` when the request is for the server name
the TLS connection was opened with, and 421 when it is for another), `/misdirected` (how many requests `/own-name`
answered 421), `/count` (how many requests the handler has been given), `/pha` (asks for a
client certificate after the handshake, then answers as `/whoami` does) and
`/early/safe`, `/early/unsafe`, `/early/refuse`, `/early/state` and
`/early/count` (how a request that came as early data was treated). The
WebSocket routes, under `/ws/`, are in `examples/echo_ws.h`.
`examples/echo_server.c` is a program that serves
it (`--address`, `--port`, `--threads`, `--size`, `--max-per-address`,
`--write-stall-ms`, `--idle-ms`; it prints `listening on <address>:<port>`,
and stops, drains for five seconds and destroys its server on SIGINT or
SIGTERM, or a console event on Windows). With `--cert` and `--key` it serves
TLS 1.2 and 1.3 (further pairs are further identities, `--name` gives a
name to the last, and a name no identity has is then refused); `--client-ca`
asks for a client certificate; `--nist` offers the suites and groups of NIST
SP 800-52 Rev. 2 alone; `--hsts`, `--proxy` (the PROXY header),
`--trusted-proxy`, `--forwarded`, `--gateway` and `--authority-port` set the
matching fields of the listener. `--pha` and `--pha-mode` offer post-handshake
authentication; the `--revocation-` options turn on and limit the fetching of
OCSP responses and CRLs; `--early-bytes`, `--early-store-max`, `--early-window`
and `--ticket-key` set early data; `--ws-origin`, `--ws-raised` and `--no-ws`
set WebSocket; and `--log-closes` prints how each WebSocket ended. SIGHUP reads
the certificate files again. The tests link
the same handler. The example and the loopback tests have been built and
run on Linux only: the console handler and the stop event on the Windows
branch of `examples/options.h`, and the Winsock branch of the tests (`WSAPoll`,
its reset errors, `SD_SEND`), have never been run on Windows, and each carries a
`TODO(windows)` marker saying so.

- The content is read with `ghsrv_request_read` and written back with
  `ghsrv_request_write` one piece at a time, the next piece read only once
  the last has been taken: a client that sends faster than it reads is
  slowed by its own connection, and what the server holds for it stays
  bounded: `EchoBounded.ALargeBodyIsEchoedWithinASmallerBudget` echoes 32
  MiB through a server whose whole budget is 1 MiB, to a client that reads
  nothing for its first second, and requires the echo whole and no
  allocation refused. The body is far larger than the loopback socket
  buffers, which hold a few MiB each way: at 3 MiB they held the whole
  echo, and an echo that read ahead of its writes passed.
- The response is begun with the first piece, never before the first read.
  Reading is what asks a client that sent `Expect: 100-continue` for its
  content; a response begun first would answer it instead (RFC 9110 section
  10.1.1), and the client would wait out its own timeout before sending.
- It declares `Content-Length` when the request did, and is otherwise framed
  by the server (chunked). `HEAD` and a request with no content get an empty
  200; with `--size N`, a `GET` gets N bytes of a fixed pattern
  (`echo_pattern`), which is what the slow-read client reads.
- A response begun while more than `h1_max_drain_bytes` of a request's
  declared content is still to come says `Connection: close` (*The HTTP/1.1
  server engine*: the server cannot know the handler will read the rest), so
  a large echo is the last on its connection. That is the engine's rule, not
  the example's.
- It checks nothing. The tests compare what comes back by SHA-256, computed
  in the test (`tests/sha256.h`, FIPS 180-4, checked against the standard's
  own three examples), so the example has nothing a client must trust.

The loopback tests run the server with it: two hundred requests in turn on
one connection, a hundred pipelined in one write, thirty-two clients over
four of the server's threads with every response matched to its own
request, and a stop while sixteen clients are busy, after which every
response a client holds is whole and its own and none was cut off. The two
tests with four threads require that the handler ran on all four, so a
server that ran one loop whatever it was asked for fails them. A fifth
answers sixteen clients' requests from four worker threads of the test's
own, every response written from a thread that is not the server's.

For early data it adds `/early/safe` (classified safe), `/early/unsafe` (not
classified, so it waits) and `/early/refuse` (refused), which answer with the
mark the request had and the protocol it came by; `/early/state`, which adds the
TLS version; and `/early/count`, how many times each of the three has run. The
options `--early-bytes`, `--early-store-max`, `--early-window` and `--ticket-key
FILE` turn early data on and size it, and SIGHUP reloads the TLS settings as
they are.

### The fit example

`examples/fit.h` is a small web framework with a site on it, and
`examples/fit_server.c` the program around it (`make examples`). It exists to
show that an application framework fits on the public interface: it includes
only installed headers, and the unit tests and the interoperability cases use
it as it is. It is not a framework to build on.

| What a framework needs | Where the example does it | What it uses |
| --- | --- | --- |
| Handlers as straight-line code | a fiber for each request to a route that may wait, a run queue for each loop, a cap for all and one for each client past which a request is answered 503 with no stack made, and a time for each route | `ghsrv_fiber_*`, `ghsrv_server_attach_loop` |
| Stop work nobody waits for | `/t/slow` and `/t/export` end when the client leaves or the request's time is up | cancellation, `ghsrv_fiber_sleep` |
| Uploads that are not held | `POST /t/upload`, a strict reader of `multipart/form-data` that holds one part's head and a partial delimiter | `ghsrv_fiber_read`, flow control |
| Downloads that are not held | `GET /t/export`, written as the client takes it | `ghsrv_fiber_write` |
| Sites by name | a tenant for each authority; an unknown one is 404 | the authority, checked against the certificate |
| Sessions and forms | a `__Host-` cookie; a form from another origin is 403; two session cookies are none | `ghsrv_request_client`, the scheme |
| A WebSocket | `/ws`, of the same origin | `GHSRV_WsConfig`, `ghsrv_fiber_ws_*` |
| A log | one line for each request, connection and event, every string quoted and escaped, no query and by default no path; written by a thread of its own from a bounded queue | the hooks and the names |
| Health and metrics | `/alive`, `/ready`; `/_stats` only when asked for, by a second server on a loopback address, to a request whose authority is that machine | `ghsrv_stats_visit` |
| Settings | a file of names and numbers over the defaults, taken whole or not at all; an empty one is refused | `ghsrv_limits_set`, `ghsrv_timeouts_set` |
| Reloading and stopping | SIGHUP reads the certificates and the settings again; SIGTERM turns `/ready` to 503, waits `--unready-ms`, then drains | `ghsrv_server_reload_tls`, `_reload_settings`, `_stop` |

A multipart delimiter's CRLF belongs to the delimiter, so an empty part may
share it with the empty line that ends its head (RFC 2046 section 5.1.1). An
application that runs its own loops learns that a stop is over by detaching
them, which is refused until then.

**The log.** A hook must not block, and a file can: a pipe nobody reads, a disk
that hangs. `examples/log.h` has a hook put its line in a queue of 16,384 lines
and 8 MiB, which one thread writes. Past that a line is dropped, counted
(`fit.log_dropped`) and missed in the log itself (`log dropped=N`). What the
program says of its own goes the same way, so a reload or a stop does not wait
either; at the end the last lines have two seconds, and then the process ends
without them. `SIGPIPE` is ignored.

**The counts.** `/_stats` is not among the site's routes. Told by the address
that asks, it would be published by any proxy on the same machine that nobody
listed. It has a server object of its own, on 127.0.0.1 and a port of its own,
started by `--stats-port`; and since a page whose name is made to lead to
127.0.0.1 can ask from a browser there, the authority must be `localhost` or a
loopback address. A request does not say which listener it came by, and with a
PROXY header its local address is the proxy's word, so a second listener on the
same server would not do.

**One client's share.** A fiber is held for as long as a client likes to take, so
a cap for all alone would let one client use it up with nothing further to send.
Each client address, or the first 64 bits of an IPv6 one, has at most
`--fibers-per-client`; a route has at most 30 seconds, an upload or export 10
minutes, and a WebSocket that says nothing 5 minutes. Behind a proxy that is not
listed everyone is one client.

**Files read again.** A certificate file is taken only when every block in it
decodes, each certificate parses, and there are no more than are supported; all
the files of a reload are read before any is used, and what was in force stays
otherwise, with the file and the reason in the log. A settings file with a NUL or
with no setting is refused. Neither check sees a file cut exactly between two
certificates or two lines, so replace such files by renaming a new one over the
old, never by writing in place.

`examples/options.h` holds the listener's options, which both programs take. On
Windows a console that is closed, a logoff and a shutdown leave a process some
five seconds after its handler was told, whatever it is doing; the handler waits
for the stop, whose drain is then cut to three seconds. This has not been run on
Windows.

### Memory pressure

The budget is pressed once the bytes it holds reach its pressure share of
its limit (`GNIO_Limits.budget_pressure_permille`, by default 875
thousandths, which leaves 64 MiB of the 512 MiB default). A share scales
with any budget, where a fixed reserve would leave a small one always
pressed; what is left is meant for the exchanges already under way, whose
finishing is what frees memory. While pressed:

- `net`'s listeners refuse new connections, counted in `refused_pressure`;
- a new request head is refused, 503 with `Connection: close` (RFC 9110
  section 15.6.4), and never handed to the handler. The server asks the
  same predicate `net` asks (`gnio_budget_pressed`), so the two refusals
  start and stop together. The server asks once a head has been parsed, and
  the parse's own memory is in use by then, so a head that completes just
  short of the share can be refused by what parsing it took.
  `Budget.PressureAtTheDefaultShareIsExactToTheByte` pads a 4 MiB budget
  to exactly the bytes wanted: the share (3,670,016 bytes) and one byte past
  it are pressed and their heads refused, one byte short is not pressed but
  its head is refused all the same (592 bytes of parsing take it over), and
  4 KiB short is served;
- an exchange already handed to the handler goes on, its content read and
  its response written. That is what "stop reading where allowed" means for
  HTTP/1.1: no head past the current exchange is read, which pipelining's
  rule already holds, and nothing else stops.

**The default budget is reached before the default cap on connections.** `net`
admits 10,000 connections and gives them 512 MiB, pressed at 448 MiB. A
connection whose every buffer is full holds 112 KiB before TLS and its requests:
16 KiB each for the holding read and for the read and the write its socket has
posted (`hold_bytes`), and 64 KiB of queued output (`max_output_bytes`). That is
4,096 connections in 448 MiB, so new ones are refused from about there, or
sooner over TLS or with request content waiting. Connections that are idle or
keep up hold much less, which is why the cap is higher; when the budget refuses,
`refused_pressure` counts it and the connections open are served on. This is the
safe order for a default, since a server that is out of budget sheds load and one
that is out of the machine's memory is killed. A deployment that must hold
10,000 connections at their fullest sets both for itself:

- `net.budget_bytes`: connections × (3 × `hold_bytes` + `max_output_bytes` + what
  TLS and the requests hold) ÷ 0.875. For 10,000 at the defaults that is 1.25 GiB
  before TLS and requests; `gnio_budget_peak` of `gnio_server_budget` shows what
  a real load took;
- the machine's memory: the budget, and the kernel's socket buffers beside it,
  which no allocator sees. For a client that does not read they are about 190 KiB
  with `net.max_unsent_bytes` at its 128 KiB, so 1.8 GiB if all 10,000 do not;
  64 KiB there halves it. For a client whose upload is not read they are 128
  KiB, and at most `net.max_unread_bytes`, 2 MiB, for one that was read fast
  first: the system gives a fast reader a larger buffer, and it stays when the
  reading stops. A server whose clients do not upload over long paths can set
  it lower. On Windows neither setting does anything;
- or `net.max_connections` lowered to what the budget holds, where a refusal by
  count is preferred to one by memory.

**Wiping what was received.** No library here overwrites a request's octets when
it frees them (keys and TLS secrets are another matter, and `tls` wipes those).
An application that needs it gives the server an allocator that overwrites what
it frees, as `GHSRV_ServerConfig.allocator`: everything a connection, its TLS,
its parsers, its requests and its WebSocket messages hold comes from the budget,
and the budget's memory from that allocator. `examples/wiping.h` is such an
allocator, with the three things it has to get right.
`Wiping.NothingReceivedIsLeftWhenTheAllocatorOverwrites` holds the libraries to
it: a client in another process sends a secret in the target, the fields, the
content, a trailer and WebSocket messages (one compressed), in the clear and over
TLS 1.2 and 1.3, over HTTP/1.1 and HTTP/2, and behind a record that ends its TLS
connection, with request paths reported, and when its connections have ended
the test searches all of the server process's writable memory for the secret.
What a library works on outside its blocks, on the stack (the WebSocket codec's
pieces, a report's path), it overwrites before the call returns. The libraries are linked with
`-z now`, since a call bound at its first use has the dynamic linker save the
vector registers on the stack, with what a copy left in them; a program that
relies on this links itself so too, as the examples do (`examples/wiping.h`).
Nothing of this reaches what the application copied, the kernel's socket
buffers, or a page written to swap.

At the limit itself an allocation fails, and the rules for running out of
memory apply: 503 and close before a response head, the response cut off
after it. A call the application makes that is refused for want of memory
returns `GHSRV_ERR_OOM`; a handler that then lets the request go is answered
the same 503 (*The request object*). The tests refuse each allocation of a
connection's life in turn, twice: over a scripted connection, the driver's,
the session's and the requests', for an upload with a pipelined request
behind it; and over loopback, through the allocator the server's budget
forwards to, so that `net`'s own buffers and the accept are among them, with a
request a listed proxy forwarded among its shapes and a sweep of its own for a
TLS connection. Each
requires that nothing leaks, that no refusal is answered 500, and that every
503 says close; the second also that the server is then destroyed with
nothing held. Each runs over seven shapes of exchange (an upload, with a
pipelined request behind it over the scripted connection; chunked content
with trailers; content large enough to grow the buffers; a long target with
sixty fields; `Expect: 100-continue`; a HEAD; and a stop that drains in the
middle of an upload; over loopback an eighth, the forwarded one), and every arm must end in one of three outcomes: a
whole response, a close or reset, or (over loopback) a connect reset before
it returned, by a server that saw the connection (`net` refused it, or
accepted it and ended it at once) and holds it no longer. An arm left open
and silent fails. A third sweep refuses every allocation from the Nth on,
for each N, as when memory has run out and stays out. Its first arm leaves
nothing allocatable for the connection, not even its accept: `net` then
accepts it without allocating, resets it and counts it in `refused_memory`,
and the test requires that reset at the client within 3 s (`net`'s accept
back-off is at most 1 s) and the count.

### Interoperability

`make check-interop` runs independent peers against the echo example, and some
of them against the fit example (at the end of this section): curl,
which speaks HTTP/1.1 and HTTP/1.0 as most programs that talk to a server do;
slowhttptest, which holds connections open as long as a server allows;
`openssl s_client` and `gnutls-cli`, two other TLS implementations;
testssl.sh, which probes what a TLS server offers; and haproxy, a proxy in
front of one; and, over HTTP/2, curl, `nghttp` and `h2load` (nghttp2's
clients), a client built on Go's `golang.org/x/net/http2`, Python's `h2`,
h2spec, and two browsers, Chromium and Firefox ESR, driven headless; over WebSocket,
the Autobahn test suite, Python's `websockets`, Go's `gorilla/websocket` and the
browsers; and, for revocation, `openssl ocsp` and `openssl ca` as the responder
and the issuer.
Each is an oracle by its behavior only. curl, slowhttptest,
testssl.sh, haproxy and nghttp2's clients run in an image built from
`tools/oracle/containers/peers/Containerfile`, the Go client, `h2` and h2spec
in one built from `tools/oracle/containers/h2peers/Containerfile`, the browsers
in one built from `tools/oracle/containers/browsers/Containerfile` (`make
interop-build` builds all three); the two
command-line TLS clients run in the images the certificate and tls libraries
build for their own oracles (`make oracle-build` in the former, `make
oracle-build-gnutls` in the latter). The example is built and run in the suite's
build image (`ghoti-build:gcc16`, which its `install.sh` makes;
`GHSRV_BUILD_IMAGE` names another), against the libraries under `PREFIX`, all
of them on the host's network. `make interop-plants` and `make interop-all`
need the HTTP library's source tree too, as `HTTP_TREE`. README has the whole
sequence, from a clone. The target needs a container engine, so it is not part
of `make test`. The examples are of the kind of build make is asked for
(`BUILD`), and are always built before they are run, where they are run.

`tools/oracle/containers/IMAGES` pins every peer. They are several images and
not one: Autobahn is its publisher's, by digest; the TLS clients' are the ones
the TLS and certificate libraries test against; and the browsers need another
version of one Python package than the HTTP/2 peers do. The guarantee one image
would give is kept another way. The images built here share a base digest and an
archive snapshot, and each carries the files it was built from. Before each
run the harness asks each image for its peer's version, of the package and of
the program itself, and compares those files with the tree's. It holds each
image, the build image and the TLS clients' too, to
`tools/oracle/containers/HELD`: the layers of the base it stands on and, where
the build pins every package, the list of them; and every file of every package
has to be the package's. Any drift fails the run, never skips it, with every
one named at once. `make test` holds the manifest and the images' sources
together without an engine (`check-interop-pins`).

`tools/oracle/containers/PEERS` says of each peer what it can see and what it
cannot, and names a defect it catches. `make interop-peers` puts all of those
defects into one copy and requires each peer to say what its own makes it say,
in one run. Then, for each peer, a copy has every defect but its own, and that
peer must have nothing to say there: it is not another's defect that it notices.
Two peers whose defect is the same edit are left out together.

Each case, and each planted defect, is a process of its own, and
`tools/oracle/runner.py` runs them side by side: by default one for every four
CPUs and every 3 GiB available, at most 12 (`INTEROP_JOBS=N` says another
number), the longest first. Containers are bounded too, over all that runs, since
a container engine asked for many at once fails to start some: two for each task,
a server and its peer, unless `--containers N` says otherwise. Each task says how
many it has at once and can start no more than that, and one the engine did not
start is reported as `NO CONTAINER`, not as the case's failure, with no second
try; one a task may not start, because a client it took to have ended is still
there, is the case's failure. One container of the run starts at a time: beside
others docker has, about once in a thousand starts, found a file system busy as
it mounted it, and one at a time makes that rarer, though other users of the
engine can still cause it. It prints a line as each task starts and ends, and
each minute what is still running. The cases that judge seconds would be judging
their neighbors, so they run after all the others have ended, at most four
together. Every case has a limit; past it the case is stopped with its
containers and has failed by name.
The verdicts are counted against the names that were to run, not against what
came back: a worker that died, a name never started and a name that ran twice
each fail the run. `make test` runs the scheduler's own controls and plants a
list of defects in it (`check-interop-runner`), and `make interop-plants` does
the same through the harness itself. `make interop-all` is the cases, the plants
and the combined run in one, with nothing run twice.

curl's cases: `GET`, `HEAD` twice on one connection, a 300 kB upload with
`Content-Length` and a 200 kB chunked upload (each echoed byte for byte, by
SHA-256), `Expect: 100-continue` (a 100 before the final response, with
curl's own wait set to 20 s so a missing 100 cannot hide behind it), three
requests on one connection, and HTTP/1.0 (answered with `Connection:
close`, and the connection closed). Every response is checked for its
status, a `Date` field, its `Connection` field, and no `Server` field. A
response on a kept connection must carry no `Connection` field at all. An
upload of half the drain bound (32 KiB) must keep its connection; one of
300 KB, and chunked content of 200 KB, may keep it or say `close` and close
it, since a response begun with more than the drain bound still to come
says close (*The echo example*), and whichever happened is checked for
what it claims. Four cases stop the example with SIGINT or SIGTERM, idle,
after a request it has answered, and with a 2 MB download at 1 MB a second under
way: idle, it exits 0 within 5 s; busy, it exits 0 no sooner than a second after
the signal, and
the download arrives whole. `interop.py --repeat N` runs the chosen cases N
times, which is how their stability is measured.

slowhttptest's three cases each open 200 connections at once, with the
example's per-address cap raised to five times that so the cap refuses
none, and must end with "no open connections left" within a bound, with
every connection seen held at once and the probe finding the server
available throughout. No connection may close before 80% of the timeout
being tested, so a server that ended them early for some other reason
cannot pass:

| Case | Attack | Bound |
| --- | --- | --- |
| slow head (`-H`) | a header line every 2 s | the head timeout, 10 s, plus slack |
| slow body (`-B`) | a few bytes every 2 s | the body rate floor's grace and window, 20 s, plus slack |
| slow read (`-X`) | 400 bytes a second through a window of at most 512 bytes, of a 50 MB response | the write rate floor's grace and window, 20 s, plus 10 s, plus slack |

The slack is 3 s (`GHSRV_INTEROP_SLACK_S`): slowhttptest counts whole
seconds. The slow-read bound carries 10 s more because the server resets
each connection at 20 s, but the client learns of it only after reading
what its own receive buffer already held. At 5 bytes a second that would
take minutes, which is why the case reads 400 a second, still below the
floor of 1024. The slow-read server runs with the write stall raised from
30 s to 120 s (`echo_server --write-stall-ms`). Once the kernel's send
buffer is full, the server's writes stop, so the stall rule alone would end
each connection at 30 s, inside the bound; with it raised, the rate floor
is the only rule that can. Without that, a server missing the floor passed
the case, which `make interop-plants` showed.

The TLS and proxy cases, over the test hierarchy of `tests/data/tls`:

| Peer | What it requires |
| --- | --- |
| curl | a `GET` and a 200 kB upload over TLS 1.3 and 1.2; HTTP/1.0 and a client offering no protocol served; `Strict-Transport-Security` once; a `Host` the certificate does not cover answered 421, and one that differs only in case and a trailing dot served |
| curl, with a certificate and without | over HTTP/1.1 and HTTP/2, each request told whose connection it came on, and the chain as it was sent |
| `openssl s_client` | ALPN `http/1.1` and `h2`; `h2c` refused with `no_application_protocol`; a client certificate reported, and its absence; `close_notify` when an idle connection is closed; TLS 1.0 and 1.1 refused with `protocol_version`; each server name given its own certificate, an unknown one refused and none given the first; a renegotiation declined with `no_renegotiation`, and under HTTP/2 the connection ended for it |
| `gnutls-cli` | TLS 1.3 and 1.2 with the certificate verified; an unknown server name refused; `h2` chosen when offered and `h2c` refused; a renegotiation declined |
| testssl.sh | TLS 1.2 and 1.3 offered; no SSL 2 or 3 or TLS 1.0 or 1.1; ALPN `http/1.1` alone, since it asks over TLS 1.2, where this ECDSA identity is not offered `h2`; HSTS for a year; no HIGH or CRITICAL finding outside the list below |
| haproxy | PROXY versions 1 and 2 into a TLS listener, the client taken from the header; `Forwarded` and `X-Forwarded-*` from a proxy that terminates TLS in front of a cleartext listener (a gateway); TLS terminated and opened again with `Forwarded`; a `Forwarded` or `X-Forwarded-For` the client sent itself not believed |

Fetched revocation and post-handshake authentication are asked of peers too.
`openssl ocsp` is the responder, behind a relay that records how it was asked
(it does not say) and can hold an answer or repeat an earlier one; `openssl ca`
makes the lists, which a scripted server serves well and badly:

- A status is asked for by GET, and by POST where the URL would pass 255
  octets. A good client is served and a revoked one refused, and one whose
  status is `unknown` is refused where an answer is demanded. Two clients at
  once are one request. With a nonce asked for, each request carries its own,
  an answer to another nonce is refused, and one that carries none is taken
  (RFC 5019 section 4).
- A list served as another type is a list. One that is cut short, too long,
  never begins, never ends its head or comes an octet at a time ends in the
  fetch's own time, and the client is refused.
- `openssl s_client` and `gnutls-cli` answer the question a handler asks, and
  decline it: a request goes on without a certificate unless one is
  demanded, a revoked certificate is refused as in a handshake, an answer
  that never comes ends the connection in its time, and a request pipelined
  behind the question is judged by what was answered.

testssl.sh runs twice. Its own ClientHellos offer no extended master secret,
which the server requires, so with them it reaches TLS 1.3 only and reads no
TLS 1.2 signature algorithms (a finding accepted in that run alone); the
second run has OpenSSL make the handshakes (`--ssl-native`), which reaches
TLS 1.2 but cannot ask for SSL 2 or 3. A third asks the example under `--nist`,
and requires the suites and groups of that preset and no others. The findings
accepted are lines of `tools/oracle/testssl-known-differences.tsv`, each for
its reason: the test certificates are valid for thirty years, and are signed by
a private root with no CRL or OCSP service.

`make interop-plants` copies the tree once for each planted defect, builds the
example in the copy, and requires the case written for it to fail: the 100
never sent, the head timer never armed, the head timer at a quarter of its
time, the body rate floor removed, the write rate floor removed, the example
stopping with no drain, a certificate not checked against the request's
authority, TLS 1.2 not offered, a proxy's forwarded authority not checked, no
`close_notify` on an idle close, an unknown server name served,
`Strict-Transport-Security` never written, a forwarded element left of the
listed proxies believed, and, in the fit example or under it, one for each of
its cases. The early head timer is there for the lower bound:
every connection still closes inside the upper one.

Every case ends with the example told to stop, and requires it to exit 0. An
example that has ended by itself fails the case whatever the case itself had
found, with its exit status and the last it said, since the last step of a case
may be one that a dead server passes, a refusal most of all; so does a helper
(haproxy, a responder, the bridge) that ended before it was stopped. Three
plants kill the example as a connection is torn down, when the case has been
answered all it asked.

One that has not ended 30 s after its signal fails the case too, and before
anything is done to it `tools/oracle/stuck.py` writes down what the engine says
of the container and how long it took to say it, and for every process in it and
the engine's client the signals pending and blocked, and each thread's state and
where it waits in the kernel. The failure says which it was: the signal was
never delivered to the server (its main thread still waits for one), the server
received it and did not end, or the server ended and the engine's client did not
return; or that it cannot tell. Each of the three has a plant.

A plant is counted only when its failure is its own. Each case is first run
with nothing planted and must pass, and each plant names what its case says
when it fails for that defect. A server that died is no catch, except for the
plants that kill it; nor is a helper that did, but for the one a plant is said
to end (`openssl ocsp`, which exits when asked what it cannot read). Nor may
the text be one that a server which does nothing
produces: each of those cases is run against one too (`tools/oracle/stub.c`,
which closes every connection it accepts), and must fail there without saying
any of its plants' texts. `make interop-all` runs every other case against it as
well, but for the Autobahn suite's parts, and none may pass. The check of the
images is itself required to fail against pins that all name another version,
naming every one, against an image built from other files or on another base,
and against one with a program replaced.

What a peer reports and is not mended is a row of a list, one for each peer
that has any (`tools/oracle/*-known-differences.tsv` and
`ws-browser-carriers.tsv`), with its reason. A difference no row names fails,
and so does a row whose difference has gone and one that names no case or
finding the peer has; each list is spoiled in all of those ways by a plant.
`make check-interop-differences`, in `make test`, reads the lists without a peer.

The HTTP/2 cases run over TLS with ALPN `h2` and in the clear with prior
knowledge. The HTTP/1.1 cases over TLS have curl ask for HTTP/1.1, since a
listener serves both unless told otherwise.

| Peer | What it requires |
| --- | --- |
| curl | HTTP/2 over TLS 1.3, and over TLS 1.2 where the identity allows one of HTTP/2's suites (an ECDSA-only identity is served HTTP/1.1 there); uploads echoed byte for byte; 421 for a `Host` the certificate does not cover; prior knowledge in the clear; an `Upgrade: h2c` request answered as HTTP/1.1 |
| `nghttp` | many streams on one connection, each answered with its own bytes; the trailer section; windows far smaller than the content |
| `h2load` | many requests on few connections, over TLS and in the clear, all succeeding |
| Go `golang.org/x/net/http2` | one connection, 100 streams at a time of differing sizes, some canceled, at three stream windows: every response is its own request's bytes |
| `h2` (Python) | 421 on the one stream whose authority is not covered, the others served; a trailer section; a response held by a zero window and released; streams over the limit refused with REFUSED_STREAM; the two GOAWAY of a stop, with the request under way answered |

Every case has a plant of its own, which its peer alone must catch: HTTP/2
not served over TLS and in the clear, the trailer section never written or
never read, a stream's place kept after it ends, what arrives on one stream
handed to another's request, a trailer section that ends the connection, a
request allowed only one cookie field (in each browser), an `Upgrade: h2c`
accepted, no 100 for a request that expects one, an authority the certificate
does not cover served, more streams advertised than are served, a stop
announced once and a stop's second GOAWAY sent before the PING is answered,
a window the peer opens that wakes no writer, credit given back short, and one
stream at a time.

Each browser loads a page over HTTP/2 from a server whose test root it is made
to trust, and runs the page's own script: 100 subresources, a 1 MiB upload
checked by its digest, and a jar of 150 cookies sent back, all on one
connection; then a second name the certificate covers, on that same connection;
then a third whose `/own-name` answers 421 there, which the browser must send
again on a connection of that name's own, and the server reports
(`/misdirected`) that it did send at least one. A browser that cannot be made to
trust the root headless fails; nothing is skipped. Chromium closes every
connection it holds, with `ERR_NETWORK_CHANGED`, when an address on its host's
network comes or goes, as one does when a container starts, so it and the
example run in a network of their own: what a case says about connections is
then about the server and the browser, not about what else the host was doing.
That network has only the loopback, so no address comes to it, and Chromium,
which asks its maker's servers for updates whatever it is told, reaches none.
Its back/forward cache is off: it kept the sockets of a page it had left,
answering Pings, and its next navigation waited behind them for a stream. When
Chromium takes HTTP/1.1 for a WebSocket whose page came over HTTP/2, the case
fails with what its own network log gives as the reason each HTTP/2 connection
closed: `ERR_NETWORK_CHANGED` there is the browser's network and not the server.
Firefox ESR closes its connections on such a change too, and its profile turns
the watch for changes off.

h2spec 2.6.0 runs its `generic`, `http2` and `hpack` groups in strict mode,
147 cases, over TLS and in the clear (the count is pinned, so that a group
that stops running fails the gate; a case name that appears twice fails it
too). It follows RFC 7540, which RFC 9113
replaced, so a few cases fail against a server that is right:
`tools/oracle/h2spec-known-differences.tsv` names each with its reason. A
failing case the file does not name fails the gate, and so does a case it
names that passes, so that the file cannot outlive what it records.

| h2spec case | Modes | Why it fails here |
| --- | --- | --- |
| `http2/3.5`, invalid connection preface | cleartext | a listener in the clear takes HTTP/1.1 too, so what does not begin with the preface is an HTTP/1.1 request |
| `http2/5.3.1`, HEADERS that depends on itself | both | RFC 9113 section 5.3.2 deprecates RFC 7540 priority signaling |
| `http2/5.3.1`, PRIORITY that depends on itself | both | the same |

**WebSocket.** The pinned Autobahn|Testsuite `fuzzingclient` runs its 517
cases against the echo example in five modes: over `ws:` with the default caps
and with the message and frame caps at 32 MiB, over `wss:`, and over HTTP/2 in
the clear and over TLS through a small bridge that opens a tunnel for each of
the suite's connections. Every case that is not `OK` is a line of
`tools/oracle/autobahn-known-differences.tsv` with its mode and reason: a
message over a cap the server enforces by choice; one Pong for several Pings
read at once (RFC 6455 section 5.5.3); a protocol error read together with the
message ahead of it, which therefore is not echoed first (section 7.1.7); and
informational cases. A listed case that passes fails the run, and so does an
unlisted one that fails, and the number of `OK` cases is pinned per mode. Each
mode runs in seven parts, side by side, since group 12, compressed messages by
the thousand, takes most of a mode's time; the last part is every case the
others leave, and each part holds its own cases to the list.

Besides it: Python's `h2` with `websockets` and a Go `x/net/http2` client open
tunnels (RFC 8441); `websockets` and gorilla/websocket connect over HTTP/1.1;
Chromium and Firefox ESR connect from a page, both using HTTP/2; haproxy
forwards a handshake and its `Origin`; curl and `openssl s_client` speak the
handshake and the TLS close. What was observed of the peers:

- Chromium 153 and Firefox ESR 140, after a closing handshake and the server's
  END_STREAM, end neither their half of the stream nor reset it, and open
  further streams as if it were gone. A half-closed stream counts against the
  concurrency limit (RFC 9113 section 5.1.2), so the server holds it until
  `ws_close_ms` and refuses a stream over the limit with `REFUSED_STREAM`.
- Firefox ESR drops its WebSockets on reading a GOAWAY, which is why a stop
  writes the Closes first.

Against the fit example, the same peers at the same versions: curl uploads
forms, whole and slowly, is refused one, and abandons a download; h2load asks
for a page and for exports, and what it counted is what the server counted;
the Go client uploads on many streams at once, each part's hash that of its own
octets, and cancels some; Python's `h2` resets a stream while its fiber waits
in a read, in a write and in a sleep, plays with windows under an export, and
is told of a stop with fibers parked; slowhttptest sends and reads slowly;
haproxy stands in front; a certificate file is caught half written; and the two
browsers send the page's forms, are refused one from another origin, and use
the WebSocket. After each, the
example's own counts must settle with no fiber and no request left and with
every request dispatched counted ended, its log must have one line for each
request and none of what the client sent, and it must exit 0.

A container belongs to the engine, not to the harness that asked for it, so a
harness that is killed or crashes would leave its containers running. Each one
therefore runs with `--init`, its command under
`timeout --foreground --signal=KILL` (a bound far past any use of it), and
`tools/oracle/lifetime.py` removes by name the ones a harness registered when it
exits, fails or gets SIGTERM or SIGINT. A signal still reaches the example
through `--init` and `timeout`, which the stop cases require, and once: without
`--foreground` it is sent to the command and again to its process group, and a
SIGHUP was at times two reloads. `make test` checks, without an engine, that the
plants of both safeguards apply and that no harness starts a container another
way; `make check-container-lifetime` kills a harness holding a container each of
those ways, requires the container to go, and removes each safeguard in turn
to see that control fail.

## Counters

`GHSRV_ServerStats` (`ghsrv_server_stats`) holds every number a server keeps,
and `ghsrv_stats_visit` gives each by name, so an exporter needs no knowledge
of the struct: `timeouts.h1_head`, `h2_resets_sent.cancel`. The names are fixed,
lower case, and always in one order.

- **Each counter only rises**, from 0 when the server is made. An event is
  counted once, where it is decided, whatever comes of it afterward. A gauge is
  what is so now: `connections`, `requests`, `websockets`,
  `early.store_entries`, and the connection layer's three.
- **No peer chooses a counter.** Every array is indexed by an enumeration of
  this library's or by an HTTP/2 error code with one slot for all unknown
  ones, so ten thousand different methods, paths, hosts and field names move
  the same few numbers and make none.
- **What they cost.** An engine and a session count in plain memory on their
  own thread. When the outermost call into a session returns, and once more as
  it is destroyed, what its counts have risen by is added to the server's, one
  atomic addition for each number that moved.
- **They are not one instant's.** Each is read by itself, so two of them may be
  an event apart while the server works. At rest they add up:
  `requests_dispatched` is the sum of `requests_ended.*`,
  `websockets_accepted` that of `websockets_ended.*` and is
  `requests_ended.websocket`, and `revocation_asked` that of
  `revocation_ended.*`. The tests hold every server they take down to this.

<!-- counters -->

| Counter | Counts | Not moved by |
| --- | --- | --- |
| `connections_by_protocol.*` | A connection, by what it was first given to: ALPN's choice, the listener's one protocol, or in the clear the first octets that decide | A connection that ends before that, a failed handshake, a hook that refuses |
| `connections` | Gauge: connections with a driver | One that has ended |
| `requests` | Gauge: requests not yet freed, the application's references among them | An open connection with none |
| `requests_dispatched` | A request handed to the handler or to the WebSocket hook | One the library refused or answered itself |
| `requests_ended.*` | The same requests as each ends, by `GHSRV_RequestOutcome` | A later release of the reference |
| `refusals.*` | A request the library refused, once, by `GHSRV_RefusalCause` | A handler's own 4xx |
| `responses.*` | A final response head taken from the application or written by the library, by its hundreds | A 1xx, the 101 of a WebSocket, a stream reset before its head |
| `timeouts.*` | Each firing of a rule of `GHSRV_Timeouts`, by `GHSRV_TimeoutKind`; a kind whose first firing begins a farewell may fire again to end it | The same wait a millisecond before it is due |
| `h2_resets_sent.*` | An RST_STREAM written, by its code (RFC 9113 section 7) | One received; a stream that ends in order |
| `h2_resets_received.*` | An RST_STREAM read that ended a stream | One sent; one for a stream already over |
| `h2_goaways_sent.*` | A GOAWAY written | One received |
| `h2_goaways_received.*` | A GOAWAY read | One sent |
| `websockets` | Gauge: WebSockets open | A handshake refused |
| `websockets_accepted` | A WebSocket opened | A handshake refused, a WebSocket closed |
| `websockets_ended.*` | The same as each ends, by the class of its Close (`GHSRV_WsEndClass`) | A Close sent and not yet answered |
| `revocation_asked` | A certificate whose revocation had to be fetched | A handshake with nothing to fetch |
| `revocation_ended.*` | The same as each is answered, given up, or abandoned with its connection | An address that failed while another is left to try |
| `revocation_dials` | A connection opened to ask | A question that joined a fetch under way |
| `revocation_shared` | A question that joined a fetch under way | The question that began it |
| `early.accepted`, `early.rejected` | A connection's offer of early data, by what became of it | A connection that offered none |
| `early.replays_refused`, `early.store_full_refusals`, `early.startup_refusals`, `early.clock_refusals`, `early.pressure_refusals` | An offer refused, by why | An offer accepted, or refused for another reason |
| `early.store_entries` | Gauge: tickets the replay store holds | An offer it refused |
| `early.requests_deferred`, `early.requests_run_early`, `early.requests_too_early` | A request that came early, by what was done with it | One that came after the handshake |
| `cancel_watches_fired` | A cancel watch called | One made, taken back, or left when the response ended |
| `fiber_deadlines` | A fiber call that returned `GHSRV_FIBER_DEADLINE` | One whose outcome came in time |
| `reloads.*` | A change to the running server applied, by `GHSRV_ReloadKind` | One refused |
| `reloads_refused.*` | A change refused, whatever for | One applied |
| `hook_calls.*` | A call of an observation hook, by `GHSRV_HookKind` | A server that asked for none; what was dropped |
| `reports_dropped` | A report that could not be given: no memory for it, or a loop that took no more work | One given late, from the loop |
| `internal_errors` | An invariant of this library found broken | Anything a peer or an application does |
| `net.*` | The connection layer's own numbers (`GNIO_ServerStats`), which it defines | Anything decided above it |

<!-- /counters -->

`make check-counters` refuses a number that no test names as one it drives and
one it has a control for, or that has no row here. It reads the tests' text: a
name in a comment does not count, but what a test does with the number is the
test's own. An engine's and a session's numbers are driven by real octets in
the tests `CountsEngine` and `CountsSession`; one more test gives each of them a
made-up value and finds it under its name. Of the HTTP/2 error codes, every one
a peer can send is read from a real RST_STREAM and a real GOAWAY. Of those this
end sends, the ones its own errors, limits, timeouts and stops lead to are
driven; the slots of codes it never sends (`connect_error`,
`inadequate_security`, and most in the direction they are not used in) are
moved by the made-up values alone.

## Reports and events

`GHSRV_ServerConfig::observe` names up to three functions of the application's
(`report.h`): one is given a report of each request when it has ended, one of
each connection when it has ended, and one each event of the server's own. An
access log, a trace and an alarm are written from these; the library writes no
log.

**What a report says.** A request's: its number and its connection's, the
version, the method as one of a fixed set, the outcome, what canceled it and
the timeout or refusal behind that, the status, the octets each way, the times
to the first byte and to the end, the TLS version and suite, client
authentication's outcome, the early mark, the client and who says so, the
listener's name and the label the application gave it. A connection's: what it
was given to, why it ended as HTTP sees it and as the transport does, the
timeout, limit, refusal, error code or alert behind that, its octets, its age
and how many requests it carried. Of an event, `GHSRV_EventKind` says which
fields it sets.

**What never reaches one.** No field value, authority, server name, query or
content; no pointer. A report is what ends up in files that are kept, copied
and read by others, so the client's text stays out of it by construction and
not by care: numbers, enumerations, flags and binary addresses, and strings
that are the application's. A number can carry as much as a word, so one the
client chooses is not given either: the error code of a GOAWAY is a registered
one (RFC 9113 section 7) or `GHSRV_H2_CODE_OTHER`, as it is counted, and the
status code of a WebSocket's Close, a setting's value and a declared length are
in no report. The one exception is asked for: with
`include_path`, the path up to its query, since a path can carry a secret as
easily as a page's name. The tests send requests whose every part holds a
marked string and look for it in every report, every event, every counter name
and the fit example's log; and frames whose every number is a marked one, which
they look for in either byte order.

**Every request has one.** One the application was handed is reported as its
response ends or as it is canceled, whether or not the application has let go
of it, with the outcome that `requests_ended.*` counts. One the library refused
or answered itself is reported too, as `GHSRV_REQUEST_ENGINE_ANSWERED`: it has
no durations; a method and a version only when a well-formed head was read; and
no client when a listed proxy was to name it and was not read. A connection's
report follows the last of its requests'. A connection refused at the accept
was never one, and is only counted.

**The facts are the end's.** Everything a request's report says, its label
among it, is fixed at one point: where the request ends, its response given
whole or itself canceled. What the application does after that, before the
report is given or while it is, changes nothing in it, and
`ghsrv_request_set_label` refuses, whether or not anything is observed.

**When a hook runs.** The facts are fixed where the request ends, and the hook
is called on its loop's thread when the last of the loop's work on the
connection has returned. Nothing of the connection is then half done, so a hook
may make request calls, read the counts and stop the server.

A hook is never called inside a call the application has made into this
library, nor on a fiber. An application that holds a lock over
`ghsrv_request_respond` and takes the same lock in its access log would
otherwise wait for itself, and only for the requests that happen to end in that
call. So a report that falls due in one is posted to the loop, which gives it
once the call has returned, in the same order: a connection's requests as they
ended, then the connection. A connection given to a protocol of the
application's own is closed by its calls to `net`, which this library does not
see, so its report is always posted. The server is not destroyed before what is
posted has been given. A post that is refused leaves the report for the
connection's next; one refused as the connection closes is dropped and counted
(`reports_dropped`).

An event that a loop meets is told at once, on that loop. A stop, a stop's end
and a reload are calls, or can be, so their events join one queue of the
server's and one of its loops tells them, one at a time and in order. It is
the loop `gnio_server_post` gives, the first that is not being destroyed,
whether it is busy or not: a hook or a handler that holds it up delays these
events although other loops are free. Always the same loop is what keeps them in
order without another thread's work to wait for. A stop's is queued before the
loops are asked to stop.

They need a loop: before the first is attached they wait for it, and once the
server is stopping with none left they are dropped and counted. A server
destroyed without a stop, with no loop, takes what waits with it: it does not
hold the server, or one that was never given a loop could not be destroyed, and
it is not counted, since the counts are read through the server and end with
it. No more than 256 are untold at a time, those a loop has taken and the one
whose hook is running included, so a program that reloads in a circle ahead of
a slow hook holds no more memory than that; past it they are dropped and
counted too.

The close of a listener given back is outside that number. It is promised once
for each listener, because the application waits for it to listen on the address
again, and a program may close any number of them in one call. So a listener
sets the event's memory aside when it is made (a listen can fail for want of
it, a close cannot), and the event is bounded by the listeners there were. What
it still needs is a loop: after a stop has begun it is told while one is left,
and when the last has gone it is dropped and counted.

A loop tells in one round what waits as the round begins. What the hooks of
that round lead to is posted again, for a later turn, so a hook that always
leads to another event (one that retries a refused reload, say) does not keep
the loop from its connections. When no loop takes that post, the round was the
last: a stopping server drops and counts what is left, and another keeps it for
the next loop. Telling it there would not end, and with it the destroy of the
loop and `ghsrv_server_join`.

A loop the application destroys completes what was posted to it as cancelled,
inside the destroy, and the hooks run there: there is no later on that loop.
That is the one place a hook runs under a call of the application's, and it is
a call to the loop, not to this library.

**A hook must not block.** It runs on a loop, and that loop's connections wait
for it, the one it tells of among them: the last of a response can still be on
its way out behind the hook that reports it. The connections of other loops do
not wait; but a listener accepts on one loop, and while a hook runs there no
client is accepted from it. There is no watchdog.

**What a hook costs** is its own work. Without one, a request has no record
allocated and nothing copied; the counters are kept either way. With a hook
that does nothing, the CPU time of a small HTTP/1.1 request, client and server
together, could not be told from that without one: medians of 1.36 and 1.38
microseconds, among runs from 1.1 to 2.1 (GCC 16.2, optimized, a 32-thread
x86-64 host). A request's report is 536 bytes there.

**The events** are a listener that failed, an accept that waits for resources,
the first stop, a drain whose time ran out (told once, at the stop's end, with
what it cut off), a reload applied or refused, and an invariant of this library
found broken while it serves; one found by `ghsrv_server_destroy` is that
call's result, since no loop is left. A reload refused because the server is
being destroyed has none, and neither has a budget being crossed: what is
refused for it is counted.

**Threads.** A connection's counts, record and reports are its loop's alone;
the server's counts are atomic; the hooks are set before the server exists and
never change. The application's functions are called without any of this
library's locks held.

**Names.** Each enumeration of a report or an event has a function that gives a
fixed, lower-case name for each value, the same words `ghsrv_stats_visit` uses,
so a log and a metric can be joined: `ghsrv_request_outcome_name`,
`ghsrv_cancel_cause_name`, `ghsrv_refusal_cause_name`,
`ghsrv_timeout_kind_name`, `ghsrv_connection_cause_name`,
`ghsrv_served_protocol_name`, `ghsrv_reload_kind_name`,
`ghsrv_event_kind_name`, `ghsrv_internal_error_place_name`,
`ghsrv_http_version_name`, `ghsrv_method_kind_name` and
`ghsrv_limit_kind_name`.

**The request's number.** `ghsrv_request_id` gives the application the number a
request's report will carry, so that its own records of the request can be
joined to the report. It is 0 on a server asked for no report, which numbers
none.

## Early data

TLS 1.3 lets a client that is resuming a session send its first flight of
application data with its ClientHello, before the handshake completes (early
data, or 0-RTT; RFC 9846 section 2.3). It saves a round trip, and it costs a
guarantee: anyone who recorded that flight can send the same octets again, and
the server cannot tell the replay from the original until the handshake, which
the replayer cannot complete, has failed (RFC 9846 section 8). So early data
is **off by default**. With it on, the server does two things about replay. It
runs a handler before the handshake has completed only for a request the
application's classifier called safe to run twice, so a replayed flight, which
never completes a handshake, reaches no other handler. And one server takes a
ticket's early data once. The first holds only if every gateway in front of the
server marks what it forwarded early, as RFC 8470 section 5.1 requires: a
server cannot tell otherwise. Neither makes a request safe, and early data
does not shorten the first response: nothing can be sent before the handshake
completes, so a safe handler that runs early only overlaps its work with the
last round trip.

### Which connections and which requests

`GHSRV_ListenerConfig.early_data.enabled` is accepted on a TLS listener that
has ticket keys, issues at least one ticket, allows TLS 1.3 and has an
allowance (`max_bytes`, 16,384 by default, up to the TLS library's limit) that
its tickets carry; anything else is `GHSRV_ERR_INVALID`, as is setting
`max_early_data` or `anti_replay` in the TLS settings, which the server sets
from `early_data`. The allowance is fixed for the listener's life, and a
reload keeps the setting, the store and the counts.

The server accepts an offer only when every one of these holds, and the first
refusal ends the checks: the connection selected `h2`, `http/1.1` or
`http/1.0` (a protocol hook's `on_data` cannot tell early octets from the
rest, so a hook listener's tickets carry an allowance that the server then
never accepts); the memory budget is not pressed; the server's replay store
takes the ticket; and, where the listener has a `replay_check`, that agrees
too. A refused offer is not an error: the handshake completes, the client sees its
early data rejected and sends it again, and the server counts which check
refused it.

A request is **early** when any octet of it arrived as early data, or when it
carries an `Early-Data` field (RFC 8470 section 5.1), whoever sent it. The
field is believed from every peer, because it can only make processing more
conservative: a client that sends it harms itself, and a gateway that was not
listed fails closed, with a 425, not open. A gateway that forwards early data
before its own handshake with the client has completed must add the field
(section 5.1): the server behind it cannot tell otherwise, and runs what a
replay sends it as an ordinary request. Any number of instances with any
value is one instance saying 1; a field in a trailer, or named by `Connection`,
is not read. It is judged whether or not the listener takes early data, so a
cleartext listener behind a gateway that adds the field is covered, and a
server with no classifier answers 425 to a request that carries it.

For each early request the server asks the application's `early_classify`,
once, on the connection's loop thread, with the head only, and never for a
request that is not early. A method being safe (RFC 9110 section 9.2.1) is not
an answer: some resources do harm on a safe method, and only the application
knows. The answer is `GHSRV_EARLY_SAFE`, `GHSRV_EARLY_DEFER` (the default, and
what an absent classifier says) or `GHSRV_EARLY_REFUSE`, and the action is a
table:

| Early by transport | `Early-Data` field | Handshake complete at the head | Class | Action |
| --- | --- | --- | --- | --- |
| no | no | any | not asked | dispatched, not early |
| yes | no | no | SAFE | dispatched now; `GHSRV_EARLY_BEFORE_HANDSHAKE` |
| yes | no | no | DEFER | held, dispatched in arrival order when the handshake completes; `GHSRV_EARLY_DEFERRED` |
| yes | no | no | REFUSE | 425 |
| yes | no | yes (only partly early) | any | dispatched; `GHSRV_EARLY_DEFERRED`; the classifier is not asked, because the waiting is done |
| any | yes | any | SAFE | dispatched; `GHSRV_EARLY_FORWARDED` |
| any | yes | any | DEFER or REFUSE | 425: waiting cannot make safe a request that an earlier hop took early |

The mark is per request: a request after an early one on the same connection is
not early because of it. A request whose head was complete in early data and
whose content came after the handshake is early; so is one whose first octets
were early and whose head finished after the handshake (what matters is when
the server starts acting). A classification happens after every refusal the
engine or the budget makes (417, 421, 431, 503, `REFUSED_STREAM`) and before
the handler, so a request refused for those reasons is answered as it always
was and is not classified.

### 425 (Too Early)

RFC 8470 section 5.2: sent in exactly the two rows above and in no other case.
It has no content, is not cacheable, carries HSTS like any response, and the
request's unread content is drained within `h1_max_drain_bytes` (HTTP/1.1) or
ended with `RST_STREAM(NO_ERROR)` (HTTP/2). It does not count against the
HTTP/2 refusal budgets: the request was well formed, a gateway's traffic may all
be early, and each 425 costs one request's worth of work. Once early data is
accepted the server answers every early request, a 425 included; it cannot
reject one selectively at TLS. A client is to send a refused request again
after the handshake.

### Deferral and the early window

A held request is a real request object that counts toward the dispatch bound
and the request count and holds its slot; its handler is not called. It is
released in arrival order when the handshake completes, and dropped, never
dispatched, if the exchange is reset or the connection ends first. Its content
is buffered as for a slow handler. Everything the engine would say for it (a
400 for a malformed early request, a 421, the HTTP/2 SETTINGS) waits in the
output until the handshake completes, and a `100 (Continue)` is not sent. What
is held is bounded by the allowance plus one request object per request that
fits in it. A held WebSocket upgrade or CONNECT that finds the tunnels full at
its release is refused as over budget (503; `REFUSED_STREAM`), and octets
that arrived early on a tunnel are held until the handshake completes
whatever the request was classified, because SAFE speaks for the request and
not for what follows its upgrade.

From the first early octet to the handshake's completion the connection is in
the early window, bounded by the TLS handshake timeout and the allowance. In
it the engines' clock stands still, so that no head, body, write or idle timer
counts the handshake: an honest ten-second handshake over a bad link must not
fire a five-second head timer. The server's clock is the real one less the
time spent in windows, and a deadline handed to the transport has the frozen
time added back. A post-handshake authentication question that a safe handler
asks in the window is held and put when the handshake completes, its answer
time starting then, and the request's TLS record is made again at completion,
so a held request sees the whole handshake's.

### What a safe handler can and cannot do

It runs on the connection's loop thread like any handler, and
`ghsrv_request_early` says `GHSRV_EARLY_BEFORE_HANDSHAKE`. Its calls
(`ghsrv_request_respond`, `_write`, `_finish`) succeed and queue, and nothing
is sent until the handshake completes; if it fails, nothing was. The request's
TLS record is the resumption's: the client identity, if any, is the ticket's,
and the suite, ALPN and name are known. It must do nothing that is harmful if
done twice, because a replay to a second server with an empty store runs it
there too. The classifier must give the same answer in every instance that
shares ticket keys (RFC 8470 section 6.2).

### The replay store

The server owns one store, made when the first listener that needs it is
created, freed when the server is, and tied to no listener, context or
reload. It is keyed by the ticket identifier, the hash of the identity whose
binder was validated (RFC 9846 section 8.2), and its one call is atomic: it
looks the identifier up and either refuses (seen, full, new, or the clock has
been set back) or records it and accepts, so two threads offered the same
ticket at once get one yes.

- **Retention** is R = 2W + 2 seconds from the first use, W being the largest
  `ticket_age_window` of any listener that has been registered and never
  lowered by a reload. A replay of a ClientHello carries the same reported age
  a, and the server's own elapsed time must be within W of a at the first use
  and at the replay, so the two are at most 2W apart; entries are whole
  seconds, which is the 2 seconds. Past R a replay is stale and TLS refuses its
  early data, so the entry can go. The same ticket in a new ClientHello after R
  is a different connection and may carry early data again.
- **Startup**: the store refuses all early data for R after it is created, so a
  restart refuses it for 22 seconds at the default window. There is no
  persistent store.
- **Capacity** is `early_store_max_entries` (65,536 by default, 1 to 2^24).
  A full store refuses early data and never evicts: a ticket forgotten is a
  replay accepted. Expired entries are reclaimed first, on every call, and an
  allocation failure growing the table counts as full. The entries are the
  server's memory budget's.
- **The clock.** The store keeps F, the latest first use among the entries it
  has forgotten, starting at its creation, and refuses while the offer's time
  is before F + R. A forward-running clock is never refused by it; a clock
  stepped back, after an entry was forgotten, would otherwise make that
  ticket's ClientHello fresh to TLS again, and F refuses it. The refusal has
  its own count (`clock_refusals`) so that an operator can tell it from a
  start. Entries are kept in order of first use, so expiry is right whatever
  order the clock gave the uses in.
- **The application's check.** `early_data.replay_check`, when set, is a
  further veto on that listener's offers, asked after the store has taken the
  ticket and never instead of it. It is called with the offer's identifier,
  issue time, reported age and the time, on the connection's loop thread, from
  any number of threads at once, and must not block for long; its answer is
  exactly 1 for yes. So it can only refuse: one server takes a ticket once
  however its listeners are configured, and startup, capacity and a clock set
  back are refused as without it. A ticket the check refuses stays in the store.
  It exists for what one process cannot see, which is chiefly several servers
  that share ticket keys and are to take a ticket once between them (RFC 8470
  section 6.2); an application may also use it to take early data from fewer
  clients. For the first use it has to do across those servers what the store
  does within one (RFC 9846 section 8.2): look up and record in one atomic
  step; keep an identifier for at least R, with W the largest of any of them;
  and refuse for as long as it cannot know what was taken, after it loses its
  records or cannot reach them. A check that falls short of that lets a replay
  through at another server, never a second time at one. It was not made a
  replacement for the store because then each of those three rules would have
  been the application's to get right even for a single server, and two
  listeners of one server, one with a check and one without, would each have
  taken the same ticket once.
- **Not met, and why that is allowed.** One process only: two processes that
  share ticket keys each accept a ticket once, which RFC 9846 section 8 permits
  (once per server) and which the classification makes harmless for anything
  the application did not declare safe. An in-memory store cannot know what was
  accepted before a restart; a host whose clock reads more than about
  `ticket_age_window` + 2 seconds earlier at start than when the previous
  process accepted can take one again, and such a host should rotate its ticket
  keys at start.

### Counts and limits

`GHSRV_ServerStats.early` counts, since the server was made: connections whose
early data was accepted (at its first octet, so a handshake that never
completes is counted) and rejected (at the handshake's completion); offers the
store refused for a replay, for being full, for startup and for the clock;
offers refused under memory pressure; the tickets the store holds now; and
requests held, run early and answered 425. No count carries an octet of a
request. `early_store_max_entries` is a limit of the server
(*Limits and timeouts*).

### What is not met

- **Half-RTT data.** A server's reply could leave with its first flight, before
  the client's Finished (RFC 9846 section 2.3), but only to a client that has
  not yet been shown to be the one that sent the ClientHello, and TLS does not
  offer it. The response's first octet leaves after the handshake.
- **A store across restarts or processes**, as above.
- **QUIC**, whose 0-RTT is the transport's.
- **Post-handshake authentication in the window**: a question a safe handler
  asks is held, as above, not answered early.

### What the peers show

`make check-interop` runs early data against the echo example from `openssl
s_client`, curl, `gnutls-cli`, haproxy in front, and two browsers, and sends a
recorded first flight again. The echo example's `/early/safe` is classified
safe, `/early/unsafe` is not, `/early/refuse` is refused, `/early/state` and
`/early/count` say what a request was marked and how often each handler ran,
and its options `--early-bytes`, `--early-store-max`, `--early-window` and
`--ticket-key FILE` turn it on (the key is a file so that two servers resume
each other's tickets). A peer sees only what crosses the wire, and the
deferral changes no octet it receives, so the cases hold what the wire does
show: the mark the example reports, the 425, the resend of refused early data,
how often a handler ran, and what a replay did. That an unsafe handler did not
run before the handshake is held by the driver and session tests, with a
scripted client that keeps its Finished back.

- **`openssl s_client`** (3.5.7) saves a session from one connection and sends
  `-early_data` on the next, and prints whether the server accepted it. A safe
  route ran before the handshake, an unsafe one after it, the refuse route was
  answered 425, and a request carrying `Early-Data: 1` was 200 on the safe route
  and 425 on the others. Early data refused during the server's first R seconds
  and by a full store was rejected, sent again by the client after the
  handshake, and run once; the capacity came back when the entry expired; and
  a TLS reload kept accepting it. The reload is SIGHUP to the example, which
  reads its certificate file again; the case adds a certificate to that file
  and requires the server to send the longer chain afterwards.
- **A replay relay** (`tools/oracle/replay_relay.py`) sits between `s_client`
  and the example, records the first flight, and sends the same octets on a new
  connection to the same server, whose store holds the ticket, and to a second
  server with the same ticket keys and an empty store. The first never ran the
  handler again; the second ran only a safe one, once, and never completed a
  handshake; an unsafe request's replay ran nothing at either. The flight cut
  into pieces ran nothing again, and after a reload the same server still
  refused the replay. A flight with a record lost, doubled or reordered was
  sent to the second server, each under a ticket of its own, with a safe and
  an unsafe request complete ahead of the damage: the safe one ran, which shows
  the early data was taken, and the unsafe one, held for the handshake, never
  did.
- **curl** (8.14.1) with `--tls-earlydata` sent the second of two transfers of
  one invocation as early data when the first had left a ticket (the first
  asks for its connection to close). A safe route ran before the handshake, an
  unsafe one after it, and when the server refused it (a full store) curl said
  its early data was rejected, sent the request again and the handler ran
  once. An invocation joined with
  `--next` did not send early data. Over HTTP/2 there is nothing to ask for
  the first connection to close with; the two transfers are spaced 3 seconds
  apart (`--rate`), the server's GOAWAY after a second of idleness retires the
  first connection, and curl resumes and sends the second request early: a
  safe route ran before the handshake, an unsafe one after it, and the refuse
  route was answered 425, which curl did not send again.
- **`gnutls-cli`** (3.8.9) resumes a session of an early-data listener. That
  its tickets carry the allowance is read from one with `openssl sess_id`, in
  this case and, from a server started as theirs are, in the browsers'. Its `--earlydata` option with `--resume` ends in "error sending early
  data" before the second connection sends anything, against this example and
  against `openssl s_server -early_data` alike, so it sent no early data; a
  later version that does is held to the same marks.
- **haproxy** (3.0.11) with `allow-0rtt`, in HTTP mode in front of a cleartext
  listener that lists it as a gateway, takes the early data of `s_client` at
  TLS and holds the request until its handshake with the client has completed.
  While a client's Finished was held back for 4 seconds, nothing reached the
  example; a first flight haproxy had not seen, from a client that could not
  finish, reached it not at all, though haproxy accepted its pre-shared key.
  So a replay did not get past it, and the request it sent on carried no
  `Early-Data` field, which RFC 8470 section 5.1 does not ask for once the
  handshake has completed. The case fails a gateway that forwards earlier. What
  a gateway that does add the field gets was run with the field sent by the
  client, which haproxy passes on, and from an address the listener does not
  list: a safe route is 200, marked forwarded; an unsafe or refused route is
  a 425 to the client and its handler never ran; a request without the field is
  unaffected.
- **Chromium** (153) sent none of 16 page loads as early data. **Firefox ESR**
  (140) sends some of them so: 3 to 7 of the 16, over 40 runs. The safe route
  ran before the handshake, the unsafe one after it, every page of the refuse
  route was answered as not early, and no handler ran twice. Whether Firefox
  sent a refused request early, and so met the 425, is not visible from what
  it showed. Not every load is on a resumption, so these are counts of loads
  and not of resumptions: the first load of a new profile cannot be one, and in
  one run Chromium resumed 3 of its 4 loads of `/early/state` and Firefox at
  most 2. Each case fails if its browser does the other thing, so that a change
  is looked at.

A planted defect fails each of these cases (*Plants*): a replay run twice, an
unsafe request run early, no resend after a refusal, early data taken in
startup or by a full store, a reload that loses early data or forgets the store,
an ordinary request marked as one that waited, a field that no longer makes an
unsafe request 425, and a safe request that waits. Each peer is asked its
version, and the option its cases use, before a run, and a difference fails it.

## The revocation fetcher

A server context that asks for client certificates can check them against
what their issuers publish: an OCSP responder (RFC 6960) or a CRL
distribution point (RFC 5280 section 4.2.1.13). `tls` suspends the
handshake and names what it wants; the fetcher gets it over plain HTTP/1.1
and hands the bytes back, unjudged, for `tls` and `certificate` to judge.
The URLs are text a peer's certificate chose, which is why every rule below
is as strict as it is.

**The URL reader** (`src/fetch/url.c`) takes `http:` (any case) and nothing
else. The whole URL is at most 2,048 octets, every one of them printable
ASCII (0x21 to 0x7E), with no `#` and no backslash; there is no userinfo
(any `@` in the authority refuses it). The host is 1 to 253 octets and is
one of three things: a registered name (RFC 3986 `reg-name`, with no
percent-encoding, because the host is dialed as written and never decoded);
a dotted-quad IPv4 address (four decimal octets, no leading zeros); or a
bracketed IPv6 address read by the RFC 3986 grammar, an embedded IPv4 tail
allowed and a zone refused. A name whose last label is a number is refused
unless it is a dotted quad, so that the spellings a resolver reads as an
address (`127.1`, `2130706433`, `0x7f.1`, `010.0.0.1`) are not let through as
names. The port is decimal 1 to 65,535 (an empty port is refused where RFC
3986 would allow it), and 80 when absent. The path and query are RFC 3986
`path-abempty` and `query`, carried as written: `pchar`, `/` and `?`, every
`%` followed by two hex digits, which is what an origin-form request target
is (RFC 9112 section 3.2.1) and refuses `"<>^`{|}[]` and the escape `%zz`.
A URL the reader refuses is never dialed and never written into a request,
so no octet of it can end a line, change the host a request names from the
host that was dialed, or reach another scheme.

The dialer's own bound on lookups in flight (256 by default) is shared by every
loop, while the per-loop bound on fetches is 64: with more than four loops
all fully busy at once, a URL past the lookup bound is refused by the dialer
with a limit, and the core takes it as that URL failing and tries the next, so
the check ends as unavailable under the context's mode, never in a hang. A
fetch that waits for a free slot waits in the core, within its clock.

What the reader does not decide is where a name leads. A name resolves to
whatever the resolver says when it is dialed, so the decision about
loopback, private, link-local and metadata addresses is made on the resolved
address, by the address policy below, and not on the text.

**The request** (`src/fetch/request.c`) has `Host`, which is the URL's
authority as it was written (RFC 9112 section 3.2: a port is there when the
URL gave one, `:80` included, and not when it did not), `Connection: close` and
`User-Agent` (the library's name, no version) and, by kind, `Accept:
application/pkix-crl` for a CRL or `Content-Type: application/ocsp-request`
and `Content-Length` for a POST: no credential, cookie, proxy field or
`Accept-Encoding`. An OCSP request is a GET when the URL the certificate
library writes for it (the responder's URL, a slash and the standard base64
of the request, with `+`, `/` and `=` percent-encoded) is at most 255 octets
(RFC 5019 section 5), and otherwise a POST of the request to the responder's
URL as written. A CRL is a GET of the URL as written.

**The client engine** (`src/engine/h1_client.c`) is the HTTP/1.1 client role
of the engine interface, for this one user: one exchange per connection, a
second request refused, the response parsed by the `http` codec with the head
held to `revocation_max_response_head_bytes` and the content to the bound of
the want. It reports each head (an interim head, `100` and the other 1xx, as
one of its own) and the content as it arrives; a response that is malformed,
past a bound, a switch of protocol, or a body whose framing was cut short is
reported as cancelled, never as a short answer that looks whole. That holds
for a body with a `Content-Length` (the connection ended before the length)
and for a chunked body (it ended before the last chunk). It does not hold for
a body that has neither: its end is the end of the connection (RFC 9112
section 6.3), so a connection cut at any point looks like a whole body, and
nothing in the protocol can tell the two apart. What guards that case is the
bound on the answer, and the check the handshake makes of the bytes it is
handed (a CRL or OCSP response that was cut does not parse or verify). It has
no deadlines: the fetcher keeps them.

**The address policy** (`src/fetch/addr.c`) decides where a fetch may
connect, because the URL cannot: whoever can have a certificate issued that
chains to the configured anchors chooses the host and the port, and a name
resolves to whatever the resolver says when it is dialed. So the decision is
made on the address, after resolution and before the connection. An address
is in one class (unspecified, loopback, link-local, private, cloud metadata,
multicast and broadcast, reserved) or in none, which is a public address; an
address that carries another (an IPv4-mapped IPv6 address, an IPv4-compatible
one, NAT64, 6to4) is in the class of the one it carries, so `::ffff:127.0.0.1`
is loopback. The cloud metadata services (169.254.169.254 and its kin) are a
class of their own, which allowing link-local or private addresses does not
allow. The policy is a set of the classes a fetch may go to, and the zero
policy allows public addresses only; an operator with a private CA allows the
classes its responders live in, and nothing else. The core applies it to a URL
whose host is an address literal before the dial, and offers
`ghsrv_fetch_address_allowed` to the dialer, which has to call it for each
address a name resolves to and connect to the address it checked (a second
resolution of the name could answer differently), refusing a name if any one
of its addresses is refused. The optional allow callback is given the parsed
host and port, before resolution, for an operator who names hosts.

An operator whose responders are on an internal network sets the classes in
`GHSRV_ServerConfig.revocation_fetch.address_policy.allow` (for instance
`GHSRV_ADDR_PRIVATE`, or `GHSRV_ADDR_LOOPBACK` for a responder on the same
host; the example server's `--revocation-allow-class`), and the optional allow
callback narrows that to the hosts it names. Left at zero, which is the
default, a name that resolves to anything but a public address is refused,
and so is a literal. The cloud metadata class is never reached by allowing
another.

**URLs that are not fetched.** A certificate often lists an `ldap:` URL, and
sometimes `https:` or `file:`, beside the `http:` URL of the same list or
responder. Only an `http:` URL is read by the URL reader (`src/fetch/url.c`),
so the others are skipped without being dialed, resolved or counted as an
error, and the check goes on with the next URL, in the order the certificate
lists them. When no URL is left, the fetch ends as unavailable, and the
context's revocation mode decides: `hard` refuses the certificate, `soft`
accepts it and records that the check could not be made. An `ldap:`-only
certificate is therefore the same case as a certificate with no URL at all.
The reader's strictness is fixed, with no switches; a corpus of the URLs of
real certificates (`tests/data/urls/cert-urls.txt`, extracted by
`tools/extract-cert-urls.sh`) is read in full by the tests.

**The core** (`src/fetch/fetch.c`) is one per event loop and does no I/O of
its own: connections, the budget and the calendar are ports its caller
supplies, and it is told the time.

- A want's URLs are tried in order, at most eight for one want, each with
  its own clock (`revocation_url_ms`, from the moment the want is attached to
  that URL's fetch, so a want that joins a fetch already running has the
  whole of it and not what the first waiter has left, once the connection is
  made: the server's dialer ends a dial at `revocation_url_ms` from the
  moment it began, whoever has joined it since, and the URL then fails for
  every want on it); a suspension has
  `revocation_fetch_ms` in all. At that time every want still
  open is made unavailable and the handshake resumes. The handshake is
  never resumed with a want open.
- Only a `200` is an answer, with a body of at least one octet. A redirect
  is not followed: its status fails the URL and the next one is tried, and
  nothing in the response (a `Location`, a `Content-Type`) is read. Interim
  responses (RFC 9110 section 15.2: `100`, `102`, `103`) are read past, up to
  eight before the final one; a `101` ends the exchange. The bytes handed
  to the handshake are the content as the responder framed it, so a response
  with a `Transfer-Encoding` other than `chunked` alone, or a
  `Content-Encoding` other than `identity`, is refused: the request offers no
  coding (no `Accept-Encoding`, which is what an origin may take as leave to
  send any), and what comes back in one is not something to decode here.
- Fetches are shared: a want whose URL, kind, request and bound match one in
  flight on the loop joins it. A want that carries a nonce is never shared,
  because the answer is for that request alone. The waiters are counted, and
  a fetch with none left is closed at once.
- At most `revocation_max_fetches_per_loop` fetches run, and one suspended
  handshake has at most four of its own running (what it wants beyond that
  waits its turn and does not hold back the wants of others), so one
  handshake cannot take every dial. A want that is not a joiner waits in a
  first-in first-out queue under its suspension's clock, and is admitted when
  a fetch ends, a want is canceled, or the budget eases; a budget that is
  pressed is looked at again every fifty milliseconds, which
  `ghsrv_fetch_next_deadline` reports.
- A connection is named to the ports by a number the core never gives to a
  second fetch. A port may report that a dial succeeded or failed from
  inside `open` (the core finishes the open first and then acts on it); what
  it reports for a connection the core has finished with is ignored, which
  is what a late byte or a reset after a close is.
- Time never runs backward in the core: a call given an earlier time than one
  before it is run at the later, so the lists of deadlines, which are
  appended to, stay in order and the next deadline is the head of one.
- The answer buffer grows with arrival, never to a declared length, and what
  it holds is charged to the budget and to `revocation_max_bytes_in_flight`
  as it grows; growth the budget refuses fails the URL.
- A host that cancels (its connection ended) during any callback is safe:
  what the core walks it takes off its lists first. A cancel ends its
  suspension before it releases anything, so nothing it asked for is
  admitted in the slots it frees, its host is not called, and what waited for
  a slot is admitted on the clock the caller gave. A fetch that is being
  delivered is freed by the delivery, never by a cancel in a callback.
- A want whose URL is not `http:`, or that the caller marked not to be
  fetched, or that the optional allow callback refuses, is never dialed.

### Post-handshake authentication

Post-handshake authentication (RFC 8446 section 4.6.2) lets a route ask a
client for a certificate after the handshake, so that only the routes that
need one trouble the client for it. The listener offers it with
`post_handshake_auth` in its TLS context, and a handler asks with
`ghsrv_request_request_client_auth(request, mode, completion)`, in the mode
`GTLS_CLIENT_AUTH_REQUEST` (an answer with no certificate is declined and the
request goes on) or `GTLS_CLIENT_AUTH_REQUIRE` (it ends the connection). The
call is refused with `GHSRV_ERR_INVALID` for a mode that is neither, once the
request's final response head has been sent, while another question is open,
on a connection that is ending, or when the client is already
authenticated; with `GHSRV_ERR_UNSUPPORTED` when the listener does not allow
it, the client did not offer it, or the connection is in the clear, TLS 1.2, a
WebSocket or HTTP/2; and with `GHSRV_ERR_LIMIT` when `tls`
has no room for one more now (the caller may ask again). Over HTTP/2 the stream
is also reset, as below.

While the answer is awaited the session reads the client's octets, up to
`pha_max_buffered_bytes`, and gives the protocol none, so a request pipelined
behind the asking one is not parsed until the identity it will be judged under
is known; the held octets are read once the answer is taken. The clock
`pha_answer_ms` runs from the question being written. When it passes, or more
octets arrive than the bound, the connection is closed with a `close_notify`
and the asking call completes cancelled. The answer makes a new TLS record,
which replaces the connection's: the asking request and every request read
after it see the new `client_auth`, `client_chain` (with `post_handshake` set)
and `revocation`, and a request already in progress keeps the one it had,
which stays valid because the new record holds it. A request that ends before
the answer leaves the question open and its answer is still read. Under
HTTP/2 the question is never put to `tls` (RFC 8740 section 3, RFC 9113
section 9.2.3): the stream is reset `HTTP_1_1_REQUIRED`, and the reset is the
server's own and not counted against the peer. No text says what a server
answers a request that needs the question; `HTTP_1_1_REQUIRED` (RFC 9113
section 7) is chosen by analogy to section 9.2.1, which names it for a feature
only TLS 1.2 has, and no text says that a client then retries over HTTP/1.1
(curl, run against the example, was seen to repeat the request on a new
HTTP/1.1 connection, where the question was asked and answered).
A request is therefore to ask before it has any side effect: one that did and
is replayed does it twice.

The wait is the server's, not the peer's, so the clocks that count what the peer
sends do not run in it: a request body in progress has its stall and rate
clocks stopped while the question is open and started again from the answer
(the idle and head clocks do not run in a request that is in progress anyway).
The question's own clock, `pha_answer_ms`, is the bound on the wait. When it
ends the connection nothing is written to the client but the `close_notify`:
the asking request has had its response cancelled with it, and the question is
the reason. The octets held behind the question are parsed only after the
answer, and are judged under the identity it made: a client that sent a request
behind the asking one has not yet been told who it is, and a request that
needed to be judged under the old identity should have been answered first.
The record is replaced atomically (`ghsrv_request_tls` may be called from any
thread while the call is outstanding), and the one it replaces stays valid
for the request's life.

## The heavier gates

**One runner.** `tools/run-tests.py` runs the test programs under an
instrument, several at once, each with a time limit, and all of them whatever
the ones before did. A program that fails, crashes, hangs, runs no test or ends
without a summary is a failure, and skipped tests are named.

**ThreadSanitizer sees only what was built with it.** A race inside a library
that was not is invisible, and the run would pass. So `make test-tsan` refuses
to start while a Ghoti.io library the tests load has not been built with it. It
runs every test, not a list of the ones that start threads.

**The allocation sweep.** `make check-alloc-sweep` takes the fuzz corpora as
scripted conversations: a file is what a peer sends, the time that passes and
what the application calls. Each file runs once to count its allocations and
then once for each of them, refused alone and refused with every later one. The
refusals are made in `malloc` itself, so the libraries underneath are swept
with this one. In every run the harness's invariants hold, nothing is left
allocated, and no freed block is written to. It does not know what the peer
should be told; the unit tests that refuse allocations say that.

**A campaign can fail.** The fuzzers are built so that undefined behavior ends
the run (`check-fuzz-ub` plants some). What a campaign finds goes under
`build/`, never into the committed corpus.

**Coverage lists what did not run**, line by line with its function. A line is
to be classified by its file, function and text, so that an edit above it does
not move the reason; then a line with no reason fails, and so does a reason
that fits nothing. Until there is such a file the target reports and does not
judge.

**Each is shown to fail.** `tools/gate-plants.tsv` has a fault for each gate
and the words the gate must say; `make check-gate-plants` plants them one at a
time, after the unplanted tree has passed. They are apart from the plants of
`check-defects` because ordinary tests do not see them.

**The memory budget, by the kernel's account.** `make check-budget` does not
take the budget's word for itself. The measuring server runs alone in a
container with a budget of 128 MiB, and a crowd in another opens connections
until the budget refuses them: idle ones over HTTP/1.1, in the clear and over
TLS 1.3, and over HTTP/2, uploads the application does not consume, and clients
that ask for a large body and do not read it. The cgroup's `memory.peak`, less
the kernel's socket buffers and less the process before its first connection,
must be at most the budget and a slack. The slack is 5 KiB for each connection
held (the kernel's own objects for it), 5 percent of the budget (the C
library's headers, rounding and holes) and 2 MiB (page tables, and what each
processor is charged ahead of need). The socket buffers are judged by
themselves: at rest they must be at most twice what the connections that do not
read may have unsent (`net`'s `max_unsent_bytes` and one segment past it) and
what an upload nobody reads may have received (128 KiB, where Linux starts a
receive buffer). Twice, because the kernel charges a segment's pages and its
header and not only its octets. Another crowd is judged by its socket buffers
alone: its clients first upload content the application does consume, in bursts
that make the kernel give the connection a large receive buffer, then ask for a
body, read none of it and send on. Each may have `net`'s `max_unread_bytes`
beside what is unsent. A run in which the budget's own peak stays
under its pressure share, or that refuses nobody, is an error and no pass. The
gate shows each time that a light crowd is that error, that a copy whose
TLS contexts are allocated outside the budget is caught, and that so is a server
told not to bound what is unsent, and one told not to bound what is unread.

The C library is told to fill every block it gives, since memory that is asked
for and never written is not charged and would leave room for memory nobody
counts. What the gate cannot see: anything uncounted that is smaller than the
room left under the slack; a path the crowd does not take (WebSocket, early
data, revocation, client certificates).

**The benchmark.** `make bench` writes a baseline: requests per second and
processor time per request at full load, median and 99th percentile latency at
a fixed rate, new connections per second with the accepting thread's share of a
processor, and memory for each of 10,000 idle connections, over HTTP/1.1 and
HTTP/2, in the clear and over TLS 1.3 where each applies, with the host, the
compiler and the commit of every library. In the clear it also measures the
processor time of a request that is answered from a fiber made for it, and
records two ratios: that request to one answered from the handler, and a request
to this library to one to a copy of it in which each loop adds to counters of its
own, which is what it costs that the loops share the counters.

`make bench-check` does not compare with the baseline's numbers, which say as
much of the machine and the day as of the program. It runs a program built from
the baseline's commits beside the new one. Under full load the two take turns
of a tenth of a second; at the fixed rate they run at once. Server and load are
on different processors, and each thread is held to one. Each pair of
measurements gives a ratio, and the median of the ratios has a 99 percent
bootstrap interval. A figure is a regression when the whole interval is above
1.10, a pass when all of it is at or below, and undecided otherwise; pairs are
added until every figure is settled or time is up. Undecided is no pass and has
an exit status of its own.

What it cannot see: a slowdown under 10 percent, or several small ones, each
under it, unless the baseline is kept; the 99th percentile, the figures for new
connections and the two ratios, which are recorded and not judged; what of a
fiber's cost is making it and what is waiting on it; how the shared counters do
with more loops than were measured, and what else the loops share, such as the
memory budget; anything but a small fixed response, so not large bodies, uploads
or an application's own work; a network, since all of it is on loopback; and a
cost that shows only at a rate the load could not reach. A slower program also
shares processors with the reference at the fixed rate and slows it a little, so
a latency ratio is slightly understated.

## Plants

The tests are a gate only once they have been seen to fail. `make
check-defects` (one of `make test`'s gates, `tools/check-defects.sh`) copies
the tree, builds the unpatched copy (which must pass), then plants each listed
defect by an exact textual edit, each in a copy of its own, and requires that
the test written for it fails, naming that test. An edit whose anchor no longer
matches exactly once is an error of its own, never a pass.

Plants run side by side: `GHOTI_PLANT_WORKERS` sets how many, by default half
the CPUs, or fewer where memory does not hold `GHOTI_PLANT_WORKER_MIB` (1024)
for each; `tools/check-defects.sh` gives the rule in full. Two things follow
from running them together. A plant whose worker is lost, or whose result
never arrives, counts as not run and fails the gate. And a test that fails
under load on its own would "catch" whatever was planted, so each test program
named by a plant also runs once with nothing planted, among the plants, and
must pass. Results are printed in the order the plants are listed.

The list, by the rule each plant breaks:

- **`Expect`**: a 100 after content has arrived; a 100 to HTTP/1.0; no close
  after a final response sent without a 100; a 100, or a close, for a request
  with no content; the 100 left to a read the handler may never make.
- **Content and framing**: a 204 given content (and so a `Content-Length`); a
  2xx to CONNECT given content (and so `Transfer-Encoding`); a handler's
  `Content-Length` let through.
- **Refusal statuses**: 414, 501 (method), 431, 413, 505, the chunk-line 400,
  the trailer section's 431, and out-of-memory's 503, each mapped wrong in
  the shared table; and in the engine's mapping of the codec's caps, 413,
  431 and 501 each mapped to 400, and a chunk size too long to read mapped
  to 413.
- **WebSocket limits**: a part of streamed text allowed above the frame cap
  or below a code point; a fragment or control cap allowed past the 32 bits
  the codec counts in.
- **Settings by name**: a field the walk does not reach, a name that is no
  field taken for one, and a value cut to fit its field.
- **Cancel watch and label**: a cancel that posts nothing, or only the first
  watch; a late watch never posted; a removed one still called; one called for
  a response that ended; more than the bound; a WebSocket's reset that wakes
  nothing, and nor does its close, its release, or a stream reset for want of
  client authentication; one lost with the connection's loop; one called inside
  the call that canceled; one refused for memory answered as a failed handler;
  the cancel read outside the request's lock; a removed one that still takes
  room; a label cut to fit or holding any byte, and one written outside the
  request's lock.
- **Request fibers**: a completion that never wakes; a wake for a fiber that is
  not parked; an early return from a park taken for the outcome; a record never
  freed, or freed with its call in flight; a park after the cancel; a failed
  park ignored; a call on a canceled request that asks for memory first; a call
  performed on the fiber's stack; handed content not released, or released
  twice; a timed-out read's content lost, or taken by another loop or a second
  fiber; a record that is not the server's memory; a destroy that passes a held
  request; a stop that leaves a parked call; a stack smaller than the stated
  one, and a call that takes most of it; a WebSocket handshake or close the
  fiber never hears of; a 100 sent ahead of the posted refusal, or never; a
  Close decoded before the fiber has answered the message, and decoding that
  never goes on; a delivery lost to the cancel that followed it; a read nobody
  waits for that keeps its request; a sleep the end of the response does not
  end, and one no cancel could; a fiber woken on another thread than its own,
  by each kind of call; a scheduler that cannot wake; an argument of a
  WebSocket call, or a client authentication mode, lost; an abort that ends the
  response as if whole; a read that leaves its outputs as they were; content
  not released where there are no fibers.
- **Reloading settings**: new limits or timeouts that no new connection gets; a
  connection given settings later than its accept, all or half of them; a
  reload that reaches the connection layer as two changes, or is read as two; a
  refused reload that had already changed something, for want of memory too;
  settings never freed; a reload taken while the server is being destroyed; a
  lowered cap that closes what is open; a stop that uses the lingering time the
  server was made with; a fetch clock that no longer fits the handshake, taken
  at creation or at reload, or held to the default handshake time; a new size
  for the replay store taken and ignored; a revocation fetcher never told, of
  its limits, its byte cap or its dial's clock; and a shorter clock waiting
  behind a longer one.
- **Counters**: each number uncounted, counted twice, or counted under another's
  name; a fold that loses or repeats what moved; a gauge never lowered; a name
  missing from the walk.
- **Reports and events**: a report never made, made twice, or made after its
  connection's; each field taken from another fact; a query kept in a path; a
  hook run on a fiber's stack, or with the connection's work half done; a drop
  uncounted; one hook at a time over the whole server; each event untold, told
  twice, or about another listener; a stop that does not hold the server it
  tells of; a client's text in a report, a log or a counter.
- **The fit example**: a route, a tenant or an origin let through; a fiber never
  counted down, over the cap, or never woken; a boundary found wherever it is
  not or missed where it is cut; an upload or an export held; a cookie's
  attributes; a log line that is two; a settings file half taken; a stop that
  leaves something behind; the counts on the public listener or for any name; one
  client with every fiber; a log written by a loop, or short with no word of it.
- **What the example programs read**: a number with a sign or past its type, a
  chain that is cut, damaged or too long served in part, half of a reload.
- **WebSocket**: each rule of the handshake, the `Origin` comparison, the two
  carriers (the order of `100`, `101` and frames, who closes first, what a
  tunnel holds and for how long), the session's handle and its one final
  delivery, each timer and bound of the engine, compression's policy and
  memory, and the public interface (registration, the agreement, the counts);
  a tunnel reset and left in place, ended tunnels piling up unread, and a
  release whose notice was lost taken for a failed handler.
- **The engines' roles**: the HTTP/1.1 client given the server's table.
- **The HTTP/1.1 engine**: a pipelined request read before the one ahead is
  answered; content written to HEAD; chunked to HTTP/1.0; an HTTP/1.0
  connection kept; a request read after `Connection: close`; the parser
  resynchronized after an error; an unread body kept without being read; the
  drain bound ignored; a last chunk written after a mid-body failure; a short
  declared body completed; a close-delimited response ended in order; a
  length on a 204; the output bound and the unread bound ignored; `Date`
  missing from the engine's own 4xx; 414 and 501 (coding) mapped wrong; out of
  memory not answered 503; the HTTP/2 preface answered; a handler run for a
  request answered 417; no 100 when the content is wanted; the authority
  taken from `Host` for an absolute target; the head timeout run per byte;
  the body stall and the body floor missing; the write window measured from
  the last call; the write stall missing; the idle timeout never closing; the
  staged close past 2 s and past 64 KiB; the drain deadline missing; a
  failure path at creation that leaks the parser; a refused call keeping its
  time; the discarding timed on a stale window; output in a closed connection
  never bounded; a failed window holding the deadline at now; the body timers
  run while a 100 is owed; 408 written into a started response; output taken
  not pushing the write stall back; the first calendar kept for good (in the
  engine and in the session); the body floor taken as 1000 bytes a second;
  exactly the drain bound closing; the codec's 16 MiB chunk cap kept; an
  error of the library's own not counted, and one not answered 500; the room
  for the engine's own responses not kept above the output; content let into
  a 205; a line too long for its target answered 400; `Content-Type` let
  into a trailer section; any scheme taken in an absolute-form target;
  `Transfer-Encoding` in a 1xx; a last chunk written when a refusal or a
  timeout, or the application's failure, cuts off a response; a
  close-delimited response closed in order by a refusal or a timeout; and
  the bytes that recognize the HTTP/2 preface kept from the first piece of a
  head only (caught by feeding fixtures cut at every byte).
- **The revocation fetcher**: a URL reader that compares the scheme short of
  its first letter, takes a numeric host that is not a dotted quad, a
  percent-encoded host, an IPv6 address that is not one or a path outside RFC
  3986, or a URL past 2,048 octets; a `Host` that drops the port; an address
  policy with a range wrong, a metadata address not its own class, an
  embedded address judged as itself, or an empty policy that allows
  something; a literal address dialed, the allow callback given the URL
  text, or the policy the core was made with ignored; a request that is a GET
  one octet past 255 or a POST one octet short; a fetch shared across a
  nonce, a bound or a kind, a cap or a queue not kept, a queue served last in
  first out or jumped by a new want, a per-handshake share not kept; a
  length, a bound, the library's byte limit or its CRL cap off by one or
  unapplied; a cancel that admits on a clock of zero, admits its own wants,
  or frees a fetch under its own delivery; a dial reported from inside open
  acted on too early or never; a late event taken for a new connection's; a
  joiner given the first waiter's clock; a pressed budget never looked at
  again; a want closed twice or a handshake resumed with one open; one
  interim response allowed, or any number; a coded response taken for the
  answer; a redirect followed; a write failure waited out; an answer refused
  for memory taken as a verdict on the URL; and, in the harness, a port, the
  GET boundary either way, the engine's bound and a body ended short each
  caught by an invariant, and the core's holdings, cap, due times and
  resumes by a scripted run.
- **The fuzz harness's invariants**: a cancel reported twice; a write after
  the engine said it would write nothing more; a handler run for a refused
  request; unread content past its bound; responses out of order; and a
  failure with no head answered 500 without its close or its exchange's end,
  which only the wire shows.
- **The request object and the connection layer**: a call from another
  thread run on the caller's thread; the request freed while the handler
  holds it; a completion run inside the call; a request released without a
  response left unanswered; the first read not asking for the content; content
  taken from the engine on arrival rather than when read; handed-over content
  never released; a failure path that leaks the request; the connection
  layer's want of memory answered 500; a release whose notice could not
  be posted never made up for; content written from another thread not
  copied at the call; handed-over content whose call failed after it was
  accepted never released; a request released mid-response ended with its
  last chunk; the content buffer grown past the unread bound; and a session
  that stops ticking once its connection has closed, so the output it still
  has to write is never bounded; and a call from another thread posted to
  the connection's loop after the library has let go of the request; and a
  call refused for want of memory forgotten, so that a handler that gives up
  after it is answered 500.
- **The connection driver**: reading on while a response is outstanding,
  seen both as a pipelined request read early and as the holding read left
  unbounded; a response that says close followed by an abortive close; a
  closed connection's output dropped; an aborted response closed in order;
  the deadline set once and never again; a deadline already passed ticked
  inside the flush; the hang-up notice taken as the end of the connection;
  more handed to the connection than it has room for; the session told all
  its output was taken when the connection took part; the lingering close's
  two bounds passed in each other's places; the session kept past the
  connection's end; and a staged close's tail left without the write rule.
- **The server**: the session's wake ignored; the request's peer taken from
  the socket on a PROXY listener; connections and requests allocated outside
  the budget; the destroy refusal blind to held requests, or to open
  connections; a listener made once stopping; this library's settings not
  checked at creation.
- **The HTTP/2 session**: the exchange table and the engine's operations; turns
  not taken, or taken by one request forever; content queued behind a
  completed write forgotten, or behind a held head never offered; a canceled
  request's place given up while the application holds it; a write pass for
  each frame rather than for each read.
- **The HTTP/2 driver**: the preface awaited whole before a short request is
  answered; its octets lost, or untimed; an HTTP/2-only listener answering
  HTTP/1.1; `h2` chosen by ALPN and not served; a renegotiation ignored; a
  `GOAWAY` lost to a reset; a stop with no first `GOAWAY`; a request's array
  of fields leaked when memory runs out.
- **HTTP/2 offered**: the default left at HTTP/1.1; an `h2c` upgrade answered
  101.
- **The HTTP/2 engine's cost**: every open stream looked at again for each
  frame.
- **The HTTP/2 engine's ends**: a CONNECT answered after its head left half
  open; one whose client had ended it not counted; the client's close acted on
  again at each call that reports an event; content given up for trailers still
  timed against a shut window.
- **Stopping**: the sessions given no drain deadline, so a handler that never
  answers holds its connection until `net`'s backstop; the drain deadline
  replaced by the moment of the stop; the stop never reaching the sessions,
  so a head completed during the drain is served; and a second stop moving
  the deadline.
- **Listeners**: `h2` advertised by an HTTP/1.1 listener and `http/1.0` not at
  all; a caller's ALPN list or `net.tls` taken; no protocol accepted; each RFC 9113 section 9.2.2 check dropped; a
  caller's own early data settings accepted; post-handshake authentication
  refused; a reload that skips the
  checks; the endpoint never destroyed, or forgotten.
- **Choosing and closing**: a client with no ALPN served HTTP/1.1 by an
  HTTP/2-only listener; the preface answered 505, or closed quietly only in the
  clear; the wrong hook; a hook's timer swallowed; no `close_notify` on an
  orderly close, and one after a cut-off response; a truncated upload reported
  complete.
- **HSTS**: sent in the clear, on a 1xx or a 421, twice, beside the
  application's, in a trailer section, or not at all; the transport's scheme
  used behind a gateway.
- **Authority**: the certificate's names not asked, any port served, no port
  taken for the listener's, a trailing dot or an IPv6 literal's brackets making
  another name, `https` served without TLS, CONNECT checked, the 421 ignored, a
  certificate other than the connection's used, an invalid authority in the
  target served, a request over TLS called `http`.
- **Proxies**: the fields believed from any peer, the gateway's exemption given
  to it, a line or `X-Forwarded-For` walked past a hop that is no proxy or from
  the client's end, a malformed value falling back to the proxy, an undeclared
  field or the other syntax read, the first value of `X-Forwarded-Proto` taken,
  the scheme of the ending element dropped, a forwarded host put over an
  absolute target, a proxy's connections capped as a client's.
- **The revocation fetcher's wiring in the server**: a cancel that looks for
  the loop of the last connection and not of the one that is leaving, and a
  cancel that never reaches the core; a client that leaves mid-dial leaving its
  fetch and dial standing, or mid-answer leaving the connection open; a
  canceled dial never freed, and one freed with memory refused at its start; a
  pressed budget never retried and a retry that does not move the loop's
  timer; the server-wide bound on answer bytes taken per loop; the totals of a
  loop's fetcher dropped with it; a reloaded listener left without its
  fetcher; an `ldap:` URL ended the fetch and not skipped, and an `ldap:`-only
  certificate not left to the policy; and, in the allocation sweep, the loop's
  fetcher and the dial's record not given back when memory is refused.
- **Post-handshake authentication**: an HTTP/2 stream reset that never wakes
  the driver; the question's clock never armed, or ending after the deadline
  and not at it; the wait counted against a request body's clocks; a
  WebSocket asked a question; `tls`'s answers mapped wrong (a limit, a closed
  connection, memory, what `net` could not carry); the old record kept after
  the answer; a pipelined request read before the answer; a refusal that goes
  on reading; a request that ends before the answer taking the wait with it.
- **The address policy**: each range of the IPv4 and IPv6 classes, and each
  form that carries another address (mapped, translated, compatible, NAT64,
  6to4), taken as the address it carries.
- **The TLS record**: pointing into the connection's memory.
- **The echo example**: answering before reading, so a client that sent
  `Expect: 100-continue` is never asked for its content.
- **Memory pressure**: the pressure refusal answering 503 but keeping the
  connection; the server dropping the configured pressure share, so no
  accept is refused for it; and, in the allocation sweeps, a driver whose
  session could not be made never freed, and an accept that could not make
  its driver left counted as a connection, so the server is never
  destroyed.

- **Early data**: a held upgrade's content dropped at its release; a request
  marked early by what was read before it (the frame or empty line the early
  octets ended in) or a split one not marked; a tunnel's octets or its end read
  before the handshake, or never; a held request's answer reading the next one;
  a question kept after its request; a request begun, or asked for, with the
  output full, and either engine's output left unbounded; a replay recorded
  again; tickets told apart by part of their identifier; each thing the server
  gives the gate and each count it keeps, taken from another or lost; the
  store not sized by the server or not given back; an adopted socket, a
  cleartext HTTP/2 connection or a request behind a `PROXY` line treated
  otherwise; `Early-Data` believed only from a listed proxy; early bytes that
  could not be kept, or a record that could not be made, passed over; the
  handshake counted by a timer; a `425` under no clock, keeping a draining
  connection, or leaving a CONNECT's stream open; and each of the echo
  server's early data options dropped.

## Conventions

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
