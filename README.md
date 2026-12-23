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
(RFC 7692) and a check of each request's `Origin`. A listener can check client
certificates for revocation, fetching OCSP responses and CRLs itself, can ask
for a certificate after the handshake, and can take TLS 1.3 early data; all
three are off unless asked for. A handler can run on a fiber. Limits, timeouts
and certificates can be replaced while the server runs, and it counts what it
does and reports each request, connection and event to hooks.

There is no HTTP client here. The one piece of a client that exists is an
HTTP/1.1 client engine, built for the revocation fetcher: it does no I/O and
carries one exchange. It can be created through `engine.h`; an HTTP/2 client
engine is declared there and not built. No interface is stable until the
suite's first release.

## Scope

What the library is for:

- **Protocols.** HTTP/1.1 as a server (RFC 9112); HTTP/2 selected by ALPN or by
  prior knowledge (RFC 9113); WebSocket over both (RFC 6455, RFC 8441); and the
  message rules the versions share (RFC 9110).
- **Engines with a role.** The protocol engines do no I/O of their own, and
  nothing in their interface assumes the connection was accepted: an engine is
  created as a server or as a client.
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
pool, no TLS), because `http-client` does not have one to take it from.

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
`GET` with N generated bytes. Some targets are answered otherwise:

- `/whoami`: what the server knows of the request;
- `/large/N`, `/slow/N`: N bytes; an answer after N milliseconds;
- `/digest`, `/trailers`: the content's length and digest; the content with a
  trailer section;
- `/own-name`: 421 when the request is for another name than the connection was
  opened with, and `/misdirected`, how many times it did that;
- `/count`: how many requests the handler has been given;
- `/pha`: asks the client for a certificate after the handshake;
- `/early/safe`, `/early/unsafe`, `/early/refuse`, `/early/state`,
  `/early/count`: how a request that came as early data was treated;
- `/ws/...`: the WebSocket routes (`examples/echo_ws.h`); `/ws/echo` sends each
  message back.

It prints the address it listens on and stops, draining for five seconds, on
SIGINT or SIGTERM. SIGHUP reads the certificate files again.

These options set the listener, in this program and in `fit_server` below:

| Option | What it sets |
| --- | --- |
| `--address`, `--port`, `--threads` | where to listen, and on how many loops |
| `--cert`, `--key`, `--name` | TLS with this chain and key, for these server names; repeatable |
| `--hsts`, `--nist` | send `Strict-Transport-Security`; offer the suites and groups of NIST SP 800-52 Rev. 2 alone |
| `--proxy` | require the PROXY protocol header |
| `--trusted-proxy`, `--forwarded`, `--gateway` | the proxies believed, through which fields, and whether they end TLS for this server |
| `--authority-port` | the ports a request over TLS may name |

These are the echo server's own:

| Option | What it sets |
| --- | --- |
| `--size`, `--max-per-address`, `--write-stall-ms`, `--idle-ms` | the generated content; connections for each client address; two of the timeouts |
| `--client-ca` | ask clients for a certificate that chains to one in this file |
| `--pha`, `--pha-mode` | ask for it at `/pha` and not at the handshake |
| `--revocation-fetch`, `--revocation-nonce`, `--revocation-hard`, `--revocation-store` | fetch OCSP responses and CRLs for client certificates, with a nonce, refusing what could not be checked, keeping what was fetched |
| `--revocation-allow-host`, `--revocation-allow-class` | where a fetch may go |
| `--early-bytes`, `--early-store-max`, `--early-window`, `--ticket-key` | early data, the replay store and the key that seals session tickets |
| `--ws-origin`, `--ws-raised`, `--no-ws`, `--log-closes` | the cross-origin WebSocket allowed at `/ws/origin`; larger WebSocket limits; no WebSocket; a line for each WebSocket's close |

```bash
build/linux/release/apps/examples/echo_server --port 8080
curl --data-binary @file http://127.0.0.1:8080/
```

`examples/fit_server.c` is an application: a small framework
(`examples/fit.h`) that runs each request on a fiber, with sites by name,
sessions, streamed uploads and downloads, a WebSocket, a log written from the
server's reports, counts at `/_stats` on a loopback port of their own
(`--stats-port`), and settings and certificates read again on SIGHUP. Besides
the listener's options it takes `--tenant HOST=ID` (repeatable), `--fibers-max`,
`--fibers-per-client`, `--request-deadline-ms`, `--stats-port`, `--log`,
`--log-path`, `--config`, `--unready-ms` and `--drain-ms`; the comment at the top
of the file says what each does.

```bash
build/linux/release/apps/examples/fit_server --port 8080 --tenant localhost=first
curl http://localhost:8080/t/whoami
```

## The API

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
  report. The HTTP/1.1 and HTTP/2 servers are built behind it, and an HTTP/1.1
  client for one exchange: a second request is refused, no trailer section can
  be sent, no redirect is followed and it keeps no deadlines, which are its
  caller's. An HTTP/2 client engine can be created, and every call that would
  run it returns `GHSRV_ERR_UNSUPPORTED`.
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
  a listed proxy says of the client), `ghsrv_request_tls` and
  `ghsrv_request_early` (whether it came as early data).
  `ghsrv_request_request_client_auth` asks the client for a certificate after
  the handshake, and `ghsrv_request_loop` is the event loop the request's
  connection is on.
  `ghsrv_request_watch_cancel` posts a function when the library cancels the
  request (`ghsrv_request_unwatch` takes it back), `ghsrv_request_set_label` names it for the reports, and
  `ghsrv_request_id` is its number there.
- `fiber.h`: the calls of `request.h` and `websocket.h` that report by a
  completion, as calls that park the calling cutil fiber until it, each with a
  deadline, and `ghsrv_fiber_sleep`. The application makes the fibers and
  schedules them.
- `observe.h` and `report.h`: what a server counts (`GHSRV_ServerCounts`), and `GHSRV_ObserveConfig`, the hooks
  given a report of each request, each connection and each event. A report
  holds nothing the client wrote unless its path is asked for.
- `websocket.h`: WebSocket on a server. `GHSRV_WsConfig`, given in the
  server's configuration, names the function that receives each handshake, and
  optionally one that decides a cross-origin request. It accepts with
  `ghsrv_ws_accept` (subprotocols, compression, message and frame caps,
  streaming), after which the request is the WebSocket: `ghsrv_ws_read`,
  `ghsrv_ws_send`, `ghsrv_ws_send_handover`, `ghsrv_ws_ping`,
  `ghsrv_ws_close` and `ghsrv_ws_agreed`, from any thread.
- `revocation.h`: where the revocation fetcher may go. `GHSRV_RevocationFetch`,
  given in the server's configuration, turns fetching on and holds a
  `GHSRV_FetchAddrPolicy`, the classes of address it may connect to (public
  addresses only unless told otherwise), and an optional callback that sees each
  host and port first. The fetcher itself is internal.
- `server.h`: `GHSRV_Server`, a `net` server whose listeners speak HTTP/1.1
  and HTTP/2, in the clear or over TLS, each configured by a `GHSRV_ListenerConfig`
  (`ghsrv_server_create`, `_listen`, `_adopt_listener`,
  `_adopt_shared_listener`, `_close_listener`, `_reload_tls`,
  `_rotate_ticket_key`), its limits and timeouts changed while it runs
  (`_reload_settings`) and read (`_settings`), run on loops the
  application attaches or on threads of its own (`_attach_loop`,
  `_run_threads`, `_join`); `ghsrv_server_stop`, which drains to a deadline
  and is never refused; `ghsrv_server_destroy`, refused, with a count, while
  anything is held, a request the application still holds included;
  `ghsrv_server_stats`, and `ghsrv_stats_visit`, which gives each number by
  name; and `ghsrv_server_net`, the `net` server beneath. The defaults are
  `ghsrv_server_config_default` and `ghsrv_listener_config_default` (HTTP/1.1
  and HTTP/2 in the clear), and `ghsrv_listener_config_problem` says why a
  listener's configuration would be refused. `GHSRV_EarlyDataConfig`, in a
  listener's configuration, turns early data on.
- `http-server.h` includes everything.

The design, and the conventions the code follows, are in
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
the design cites into `.specs/` and checks each against the SHA-256 pinned for
it. Without them the `check-specs` gate fails.

`make test` runs the unit tests and these gates:

| Gate | What it requires |
| --- | --- |
| `check-symbols` | every exported symbol carries the version namespace |
| `check-aliasing` | strict-aliasing warnings are armed |
| `check-stamps` | every compile rule records its flags |
| `check-harden` | no hardening flag was lost on the way to the objects, and the shared library binds its calls at load (Linux) |
| `check-counters` | every counter has a test of its exact count, a control and a row in the design |
| `check-edges` | the library includes and links nothing but its declared dependencies |
| `examples` | the examples build |
| `check-sanitizer-build` | the ASan+UBSan and ThreadSanitizer test programs build |
| `check-specs` | the texts in `.specs/`, or in the copy `GHSRV_SPECS_FROM` names, are the pinned ones; `GHSRV_SPECS_SKIP=1` leaves the check out |
| `fuzz-replay` | each fuzz harness, built with the ordinary compiler, passes its committed corpus |
| `check-gate-tools` | what the heavier gates below are made of tells a fault from none, and each fault planted for them has its place |
| `check-fuzz-ub` | undefined behavior ends a fuzzing campaign; skipped, with a message, where there is no clang |
| `check-bench` | the benchmark's judging tells a slowdown from none and from noise |
| `check-defects-selftest` | the next gate fails when a planted defect is not caught |
| `check-defects` | of a list of defects, planted one to a copy of the tree, a test catches each (`GHOTI_PLANT_WORKERS` sets how many run at once) |
| `check-lifetime-anchors` | the interoperability harnesses start no container without the safeguards that bound its life, and the defects planted in those still apply |
| `check-interop-runner` | the scheduler of the interoperability cases passes its own controls and catches defects planted in it |
| `check-interop-pins` | the list of pinned peers and the sources of their images agree |
| `check-interop-differences` | no row in the lists of a peer's known differences is one that could match nothing |
| `check-interop-peers` | every pinned peer has a case and a planted defect of its own |

The last five need no container engine. `make help` lists every target.

These run the same tests under an instrument, or look for what no test asks.
They take longer, so `make test` leaves them out:

| Target | What it does |
| --- | --- |
| `test-asan` | the tests under AddressSanitizer and UndefinedBehaviorSanitizer |
| `test-valgrind` | the tests under Valgrind |
| `test-tsan` | the tests under ThreadSanitizer; every Ghoti.io library in the prefix has to be built with it too, and the target names one that is not |
| `check-alloc-sweep` | each fuzz corpus file once for every allocation made during it, with that one refused, and again with every later one refused too (glibc only) |
| `fuzz` | each fuzz harness as a campaign of `FUZZ_TIME` seconds (it needs clang) |
| `coverage` | the lines the tests run, and a list of those they do not |
| `check-gate-plants` | for each gate above but `coverage`, planted faults it has to report (`GATE` names one gate) |
| `check-budget` | the memory budget bounds the process by the kernel's account (it needs a container engine and cgroup version 2) |
| `bench`, `bench-check` | measure a baseline, and compare with a program built from an earlier one's commits |

Each runs every program to its end and names what failed; `TEST_ONLY` (or
`SWEEP_ONLY`) then runs only that again, and `TEST_FILTER` is a googletest
filter.

`make check-interop` runs independent peers against the examples, each at the
version `tools/oracle/containers/IMAGES` pins, and fails if one is another:

- over HTTP/1.1, curl, slowhttptest, `openssl s_client`, `gnutls-cli`,
  testssl.sh and haproxy;
- over HTTP/2, curl, nghttp, h2load, a client built on Go's
  `golang.org/x/net/http2`, Python's `h2`, h2spec, Chromium and Firefox ESR;
- over WebSocket, the Autobahn test suite, Python's `websockets`, Go's
  `gorilla/websocket` and the two browsers;
- for revocation, `openssl ocsp` and `openssl ca`.

`make interop-plants` requires that each planted defect fail the case written
for it, and `make interop-peers` that every peer notice a defect of its own in
one copy that has them all. `make interop-all` is the three in one run. They run
several cases at once (`INTEROP_JOBS=N` says how many); none is part of
`make test`.

They run on a Linux host with make, pkg-config, Python 3, git and a container
engine, not in a container: podman is used where there is one and docker otherwise, and
`GHSRV_CONTAINER` names another. The examples are built and run in the suite's
build image, which `install.sh` makes under the name `ghoti-build:gcc16`
(`GHSRV_BUILD_IMAGE` names it if yours has another), and each peer in an image
of its own. From nothing:

```bash
mkdir ghoti.io && cd ghoti.io
git clone https://github.com/Ghoti-io/suite.git
suite/clone.sh                  # every library, into libs/
suite/install.sh                # the build image, and every library into .local/

engine=podman                   # or docker
export PREFIX="$PWD/.local"
export PKG_CONFIG_PATH="$PREFIX/share/pkgconfig"
make -C libs/certificate oracle-build PREFIX="$PREFIX" ORACLE_ENGINE=$engine
make -C libs/tls oracle-build-gnutls PREFIX="$PREFIX" ORACLE_ENGINE=$engine

cd libs/http-server
make interop-build PREFIX="$PREFIX"     # the peers' three images
make check-interop PREFIX="$PREFIX"
make interop-plants PREFIX="$PREFIX" HTTP_TREE="$PWD/../http"
make interop-all PREFIX="$PREFIX" HTTP_TREE="$PWD/../http"
```

`HTTP_TREE` is a clone of the HTTP library, which some of the planted defects
are put into (in a copy, as all of them are); `interop-plants` and `interop-all`
stop at once without it. Both trees have to be git repositories: what is copied
is what git lists. `BUILD=debug` runs the examples as a debug build, and then
`PREFIX` has to hold the libraries' debug builds (`suite/install.sh
BUILD=debug`).

`tools/specs/fetch.sh --check DIR` checks a copy of the specifications without
changing anything.

## License

LGPL-3.0-only. `COPYING` holds the GPL-3.0 and `COPYING.LESSER` the LGPL-3.0
that is written as additional permissions on top of it. Contributions are not
being accepted at this time; `CONTRIBUTING.md` says why. `SECURITY.md` says how
to report a vulnerability.
