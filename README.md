# Ghoti.io HTTP Server

An HTTP server runtime (`GHSRV`). A program can listen on a port and serve
HTTP/1.1, HTTP/2 and WebSocket, in the clear or over TLS 1.2 and 1.3, directly
or behind proxies and load balancers, without blocking a thread and without
writing the rules in between. The library joins the
[http](https://github.com/Ghoti-io/http) codec, which does no I/O, to
[net](https://github.com/Ghoti-io/net)'s connections, and owns what neither
has: which protocol a connection speaks, when to read and when to stop, what to
send when the codec refuses input, how long anything may take, how much memory
a peer can make it hold, and how to drain and stop. It is part of the [Ghoti.io
suite](https://github.com/Ghoti-io/suite).

## Status

**HTTP/1.1, HTTP/2 and WebSocket, in the clear or over TLS 1.2 and 1.3.** A server listens
through `net`, serves HTTP/1.1 by RFC 9112 and RFC 9110 and HTTP/2 by RFC 9113
on each connection it accepts
(its timeouts, its limits, pipelining in order, the staged close), hands each
request to the application's handler, and stops by draining to a deadline. TLS
listeners choose the protocol by ALPN, answer only for the names of their
certificate (421 otherwise), reload their settings without dropping a
connection, and can send HSTS. `Forwarded` or `X-Forwarded-*` is believed from
listed proxies only. The request object carries a request's head and content to
the application and its response back, from the connection's thread or any
other, and everything a connection or a request holds is charged to one memory
budget. A listener serves HTTP/2 (RFC 9113) as well as HTTP/1.1 unless told
otherwise. A server made with a WebSocket handler serves WebSocket
(RFC 6455) over HTTP/1.1 and over HTTP/2 (RFC 8441), with permessage-deflate
(RFC 7692) and a check of each request's `Origin`. The client role is not
built. No interface is stable until the suite's first release.

## Scope

What the library is for, as planned:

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
  and revocation checking of client certificates, with a fetcher for OCSP
  responses and CRLs.
- **Early data**, off by default, under RFC 9846 and RFC 8470. A listener that
  turns it on takes a ticket's early data once (the server's own store, which an
  application's check can further veto, for processes that share ticket keys), hands the application a request before the
  handshake completes only where the application's classifier calls it safe,
  holds the rest until the handshake completes, and answers 425 (Too Early)
  where waiting cannot make a request safe. It does not shorten the first
  response, and it does not make a request safe: a handler that is classified
  safe can still be run twice, by a replay to another instance.
- **Timeouts and limits** on every quantity a peer controls, inside one memory
  budget, including the HTTP/2-specific resource-exhaustion patterns.
- **Operations.** Draining, stopping and reloading without dropping listening
  sockets; request objects usable from other threads; counters and logs that
  carry no secrets.

Refused, each for a reason: `Upgrade: h2c` (deprecated by RFC 9113, section
3.1; the field is ignored and the request served as HTTP/1.1), server push, and
acting as a proxy (there are no CONNECT tunnels: a plain CONNECT reaches the
handler, and a 2xx to it is refused). Routing, cookies, content codings and static
files are the application's. HTTP/3 is planned once a QUIC library exists.

## Where it sits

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

## Dependencies

It depends on `cutil`, for the allocator, the atomics and the event loop, on
[certificate](https://github.com/Ghoti-io/certificate), for matching a
request's authority against the certificate served, on
[tls](https://github.com/Ghoti-io/tls), for TLS configuration, on `http`, whose
HTTP/1.1 parser reads requests, and on `net`, for listening, connections,
deadlines, the TLS wrapping and the memory budget.

pkg-config is the only way the library finds another; a dependency it cannot
find is a hard error naming the fix.

## Example

```c
#include <ghoti.io/http-server/http-server.h>

#include <stdio.h>

int main(void) {
  printf("Ghoti.io HTTP Server %s (0x%06x)\n", ghsrv_version_string(),
      ghsrv_version_number());
  return 0;
}
```

`examples/version.c` is this program; `make examples` builds it.

`examples/echo_server.c` is a server: it answers every request with the
request's own content, streamed back as it arrives, and with `--size N` a
`GET` with N generated bytes, and a `GET` of `/whoami` with what the server
knows of the request; `/large/N`, `/digest`, `/trailers` and `/slow/N` answer
with N bytes, with the content's length and digest, with a trailer section,
and after N milliseconds; `/own-name` answers 421 when the request is for
another name than the connection was opened with. It serves WebSocket routes
under `/ws/` (`examples/echo_ws.h`, written against the installed headers):
`/ws/echo` sends each message back. With `--cert` and `--key` it serves TLS; `--client-ca`,
`--hsts`, `--nist` (the suites and groups of NIST SP 800-52 Rev. 2 alone),
`--proxy`, `--trusted-proxy`, `--forwarded` and `--gateway` set the
rest of a listener. `--pha` makes the `/pha`
route ask the client for a certificate after the handshake, and
`--revocation-fetch` lets the server fetch OCSP responses and CRLs for client
certificates (`--revocation-allow-class` and `--revocation-allow-host` say
where it may go). It prints the address it listens on and stops, draining for
five seconds, on SIGINT or SIGTERM.

```bash
build/linux/release/apps/examples/echo_server --port 8080
curl --data-binary @file http://127.0.0.1:8080/
```

`examples/fit_server.c` is an application: a small framework
(`examples/fit.h`) that runs each request on a fiber, with sites by name,
sessions, streamed uploads and downloads, a WebSocket, a log written from the
server's reports, counts at `/_stats` on a loopback port of their own
(`--stats-port`), and settings and certificates read again on SIGHUP.

```bash
build/linux/release/apps/examples/fit_server --port 8080 --tenant localhost=first
curl http://localhost:8080/t/whoami
```

## The API so far

- `core.h`: `GHSRV_Result`, the result vocabulary every Ghoti.io library
  shares plus `GHSRV_ERR_REFUSED` (draining or over the memory budget) and
  `GHSRV_ERR_CANCELLED` (the request was canceled), and `ghsrv_result_string`; the version of the linked library
  (`ghsrv_version_string`, `ghsrv_version_number`) beside the `GHSRV_VERSION_*`
  macros of the headers.
- `allocator.h`: `GHSRV_Allocator`, which is cutil's `GCU_Allocator`, and
  `ghsrv_allocator_default`.
- `limits.h` and `timeouts.h`: `GHSRV_Limits` and `GHSRV_Timeouts`, the caps
  and waits this library sets on top of the codec's own (the codec in `http`
  bounds a head's size and field count; the server's content cap sits below
  the codec's, so a request over it gets 413), each with a `_default()` holding
  the values the design gives reasons for, a `_validate()`, and its fields by
  name (`ghsrv_limits_set`, `ghsrv_timeouts_set` and their siblings). A client's
  waits
  for a response belong to the client runtime built on this library.
- `engine.h`: the protocol engines' interface, sans-I/O (bytes in, bytes out,
  the time told with every call that can start a wait and never allowed to go
  back, one deadline per connection, a close state that says when to
  half-close, close or reset) and made with an explicit role, server or
  client. Events carry the head, the content or the trailer fields they
  report. The HTTP/1.1 and HTTP/2 servers are built behind it; the client role
  is not yet, and every call that would run one returns
  `GHSRV_ERR_UNSUPPORTED`.
- `request.h`: `GHSRV_Request`, reference counted from any thread
  (`ghsrv_request_retain`, `ghsrv_request_release`) and valid until its last
  reference is released, with its head (`ghsrv_request_head`,
  `ghsrv_request_version`, `ghsrv_request_trailers`) and the calls that answer
  it: `ghsrv_request_respond`, `ghsrv_request_write` (copied),
  `ghsrv_request_write_handover` (not copied), `ghsrv_request_finish`,
  `ghsrv_request_abort` and `ghsrv_request_read`. Each may be called from any
  thread: on the connection's it runs at once, and from any other it is
  carried to the connection's event loop, its outcome reported by a
  completion on the loop the caller names. Once a request is canceled, every
  call that acts on it reports `GHSRV_ERR_CANCELLED`; retain and release are
  exempt and work the same. A request released with no response is answered
  500, or cut off if its response had begun. Its connection's facts:
  `ghsrv_request_protocol`, `ghsrv_request_scheme`,
  `ghsrv_request_peer_address` (the PROXY header's client, on a listener
  that takes one), `ghsrv_request_local_address`, `ghsrv_request_client` (what
  a listed proxy says of the client) and `ghsrv_request_tls`.
  `ghsrv_request_watch_cancel` posts a function when the library cancels the
  request, `ghsrv_request_set_label` names it for the reports, and
  `ghsrv_request_id` is its number there.
- `fiber.h`: the calls of `request.h` and `websocket.h` that report by a
  completion, as calls that park the calling cutil fiber until it, each with a
  deadline, and `ghsrv_fiber_sleep`. The application makes the fibers and
  schedules them.
- `observe.h` and `report.h`: what a server counts (`GHSRV_ServerCounts`), each
  number by name with `ghsrv_stats_visit`, and `GHSRV_ObserveConfig`, the hooks
  given a report of each request, each connection and each event. A report
  holds nothing the client wrote unless its path is asked for.
- `websocket.h`: WebSocket on a server. `GHSRV_WsConfig`, given in the
  server's configuration, names the function that receives each handshake, and
  optionally one that decides a cross-origin request. It accepts with
  `ghsrv_ws_accept` (subprotocols, compression, message and frame caps,
  streaming), after which the request is the WebSocket: `ghsrv_ws_read`,
  `ghsrv_ws_send`, `ghsrv_ws_send_handover`, `ghsrv_ws_ping`,
  `ghsrv_ws_close` and `ghsrv_ws_agreed`, from any thread.
- `server.h`: `GHSRV_Server`, a `net` server whose listeners speak HTTP/1.1
  and HTTP/2, in the clear or over TLS, each configured by a `GHSRV_ListenerConfig`
  (`ghsrv_server_create`, `_listen`, `_adopt_listener`, `_reload_tls`,
  `_rotate_ticket_key`), its limits and timeouts changed while it runs
  (`_reload_settings`), run on loops the
  application attaches or on threads of its own (`_attach_loop`,
  `_run_threads`, `_join`); `ghsrv_server_stop`, which drains to a deadline
  and is never refused; `ghsrv_server_destroy`, refused, with a count, while
  anything is held, a request the application still holds included; and
  `ghsrv_server_stats`.
- `http-server.h` includes everything.

The design, and the conventions the code to come will follow, are in
[documentation/design.md](documentation/design.md).

## Building

```bash
export PKG_CONFIG_PATH="<prefix>/share/pkgconfig"
make test PREFIX=<prefix>
```

`<prefix>` holds the dependencies, installed by the suite's `install.sh` or by
each library's `make install PREFIX=<prefix>`. Pass `PREFIX` on every make: it
is also what gives the built programs their run path. Once installed, a program
links with `pkg-config --cflags --libs ghoti.io-http-server-0`.

After a clone, run `tools/specs/fetch.sh` once: it downloads the specifications
that one of the gates checks, and that gate fails without them. Then
`make test` runs the unit tests and the gates: every exported symbol carries
the version namespace (`check-symbols`), strict-aliasing warnings are armed
(`check-aliasing`), every compile rule records its flags (`check-stamps`), the
library includes and links nothing but its declared dependencies
(`check-edges`), every counter has a test of its exact count, a control and a
row in the design (`check-counters`), the examples build, and the ASan+UBSan
test programs build
(`check-sanitizer-build`). `make test-asan` and `make test-valgrind` run the
tests under the sanitizers and Valgrind, and `make fuzz` runs the fuzz harnesses
(it needs clang); `make test` replays each harness's committed corpus through
it, built with the ordinary compiler (`fuzz-replay`), and plants a list of
defects one to a copy of the tree, requiring that a test catches each
(`check-defects`; `GHOTI_PLANT_WORKERS` sets how many run at once). `make help` lists every target.

`make check-interop` runs curl, slowhttptest, `openssl s_client`,
`gnutls-cli`, testssl.sh and haproxy against the examples over HTTP/1.1,
and curl, nghttp, h2load, a client built on Go's `golang.org/x/net/http2`,
Python's `h2`, h2spec, Chromium and Firefox ESR over HTTP/2, each at the version
`tools/oracle/containers/IMAGES` pins, and fails if one is another;
`make interop-plants` requires that each planted defect fail the case written
for it, and `make interop-peers` that every peer notice a defect of its own in
one copy that has them all. `make interop-all` is the three in one run. They run
several cases at once (`INTEROP_JOBS=N` says how many). All need a container engine (podman, or docker through
`GHSRV_CONTAINER`), the peers' images (`make interop-build`) and the two TLS
client images that `libs/certificate` and `libs/tls` build; neither is part of
`make test`.

`tools/specs/fetch.sh` downloads the specifications the design cites into
`.specs/` and checks each against the SHA-256 pinned for it.
`tools/specs/fetch.sh --check DIR` checks a copy without changing anything, and
`make check-specs`, part of `make test`, runs that against `.specs/`, or against
the copy that `GHSRV_SPECS_FROM` names. Run the download once after a clone:
without the texts the check fails, unless `GHSRV_SPECS_SKIP=1` leaves it out.

## License

LGPL-3.0-only. `COPYING` holds the GPL-3.0 and `COPYING.LESSER` the LGPL-3.0
that is written as additional permissions on top of it. Contributions are not
being accepted at this time; `CONTRIBUTING.md` says why. `SECURITY.md` says how
to report a vulnerability.
