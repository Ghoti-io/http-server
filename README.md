# Ghoti.io HTTP Server

Put a web server inside your C program. You write one function that answers a
request, and the library does the rest: HTTP/1.1, HTTP/2 and WebSocket, with or
without TLS, for many clients at once. It also protects you from clients that are
slow, broken or hostile, with a limit on everything they can make it do.

It is written in C17, works from C++, and is part of the
[Ghoti.io suite](https://github.com/Ghoti-io/suite).

> This library speaks HTTP and leaves the rest to you. It has no routes, cookies,
> templates or static files. If you only need to read and write HTTP messages, use
> [Ghoti.io HTTP](https://github.com/Ghoti-io/http), which this library is built
> on.

**Contents:** [A first look](#a-first-look) · [Get it](#get-it) · [What's in the box](#whats-in-the-box) · [More examples](#more-examples) · [Good to know](#good-to-know) · [Learn more](#learn-more) · [Platforms](#platforms-and-status) · [Working on HTTP Server](#working-on-http-server)

## A first look

This program, `hello.c`, is a complete server.

```c
#include <ghoti.io/http-server/http-server.h>
#include <stdio.h>
#include <string.h>

// Called with every request.
static void hello(GHSRV_Request * request, void * user_data) {
  (void)user_data;
  const GHSRV_RequestHead * asked = ghsrv_request_head(request);
  printf("%.*s %.*s\n", (int)asked->method_len, asked->method,
      (int)asked->target_len, asked->target);

  const char * text = "Hello!\n";
  GHSRV_Field type = {
      .name = "content-type", .name_len = strlen("content-type"),
      .value = "text/plain", .value_len = strlen("text/plain")};
  GHSRV_ResponseHead head = {
      .status = 200, .fields = &type, .field_count = 1,
      .declares_length = 1, .content_length = strlen(text)};

  // The third argument says whether the response ends with its head. The fourth
  // argument of the write says that this is the last of the content.
  if (ghsrv_request_respond(request, &head, 0, NULL) == GHSRV_OK) {
    ghsrv_request_write(request, text, strlen(text), 1, NULL);
  }
  ghsrv_request_release(request); // Every request must be released.
}

int main(void) {
  GHSRV_ServerConfig config;
  ghsrv_server_config_default(&config);
  config.handler = hello;

  GHSRV_ListenerConfig listener;
  ghsrv_listener_config_default(&listener);

  GCU_Socket_Address address;
  gcu_socket_address_loopback(&address, GCU_SOCKET_IPV4, 8080);

  GHSRV_Server * server = NULL;
  GHSRV_Result r = ghsrv_server_create(&config, &server);
  if (r == GHSRV_OK) {
    r = ghsrv_server_run_threads(server, 2);
  }
  if (r == GHSRV_OK) {
    r = ghsrv_server_listen(server, &address, &listener, NULL);
  }
  if (r == GHSRV_OK) {
    printf("Serving http://127.0.0.1:8080/ - press Enter to stop\n");
    getchar();
  }
  else {
    fprintf(stderr, "failed: %s\n", ghsrv_result_string(r));
  }

  if (server) {
    ghsrv_server_stop(server, 5000); // Let requests finish, for up to 5 seconds.
    ghsrv_server_join(server);
    ghsrv_server_destroy(server, NULL);
  }
  return r == GHSRV_OK ? 0 : 1;
}
```

Run it, then ask it for a page from another terminal:

```bash
curl -i http://127.0.0.1:8080/hi
```

```
HTTP/1.1 200 OK
Date: Wed, 23 Dec 2026 06:41:24 GMT
content-type: text/plain
Content-Length: 7

Hello!
```

The server prints `GET /hi`. It already speaks HTTP/2 as well: try
`curl --http2-prior-knowledge`.

## Get it

HTTP Server comes with the Ghoti.io suite. Follow the
[suite's instructions](https://github.com/Ghoti-io/suite) to build and install
the libraries, then compile your program with:

```bash
cc -o hello hello.c $(pkg-config --cflags --libs ghoti.io-http-server-0)
```

The suite's "Use a library in your program" section covers the setup this
command needs.

## What's in the box

`#include <ghoti.io/http-server/http-server.h>` brings in everything. You can also
include only the header you need.

**Answering requests**

| I want to... | Header | Start with |
| --- | --- | --- |
| See what was asked | [`request.h`](include/ghoti.io/http-server/request.h) | `ghsrv_request_head()` |
| Send an answer | [`request.h`](include/ghoti.io/http-server/request.h) | `ghsrv_request_respond()`, `ghsrv_request_write()` |
| Read a form or an upload | [`request.h`](include/ghoti.io/http-server/request.h) | `ghsrv_request_read()` |
| Learn who is asking | [`request.h`](include/ghoti.io/http-server/request.h) | `ghsrv_request_peer_address()`, `ghsrv_request_client()`, `ghsrv_request_tls()` |
| Know when a client has gone away | [`request.h`](include/ghoti.io/http-server/request.h) | `ghsrv_request_watch_cancel()` |
| Talk over a WebSocket | [`websocket.h`](include/ghoti.io/http-server/websocket.h) | `ghsrv_ws_accept()`, `ghsrv_ws_read()`, `ghsrv_ws_send()` |
| Write straight-line code instead of callbacks | [`fiber.h`](include/ghoti.io/http-server/fiber.h) | `ghsrv_fiber_read()`, `ghsrv_fiber_write()` |

**Running the server**

| I want to... | Header | Start with |
| --- | --- | --- |
| Start and stop it | [`server.h`](include/ghoti.io/http-server/server.h) | `ghsrv_server_create()`, `ghsrv_server_listen()`, `ghsrv_server_stop()` |
| Serve HTTPS | [`server.h`](include/ghoti.io/http-server/server.h) | `tls` in `GHSRV_ListenerConfig` |
| Replace a certificate without stopping | [`server.h`](include/ghoti.io/http-server/server.h) | `ghsrv_server_reload_tls()` |
| Run behind a proxy or a load balancer | [`server.h`](include/ghoti.io/http-server/server.h) | `trust` in `GHSRV_ListenerConfig` |
| Change limits and timeouts | [`limits.h`](include/ghoti.io/http-server/limits.h), [`timeouts.h`](include/ghoti.io/http-server/timeouts.h) | `limits` and `timeouts` in `GHSRV_ServerConfig` |
| Change them while it runs | [`server.h`](include/ghoti.io/http-server/server.h) | `ghsrv_server_reload_settings()` |
| Close one listener and keep serving on the others | [`server.h`](include/ghoti.io/http-server/server.h) | `ghsrv_server_close_listener()` |
| Write an access log | [`report.h`](include/ghoti.io/http-server/report.h) | `observe` in `GHSRV_ServerConfig` |
| Read its counters | [`observe.h`](include/ghoti.io/http-server/observe.h), [`server.h`](include/ghoti.io/http-server/server.h) | `ghsrv_server_stats()`, `ghsrv_stats_visit()` |
| Find out why a listener's settings are refused | [`server.h`](include/ghoti.io/http-server/server.h) | `ghsrv_listener_config_problem()` |
| Check whether client certificates were revoked | [`revocation.h`](include/ghoti.io/http-server/revocation.h) | `GHSRV_RevocationFetch` |

[`engine.h`](include/ghoti.io/http-server/engine.h) has the protocol code on its
own, without sockets. Most programs never need it.

## More examples

Each of these changes `hello.c` from [A first look](#a-first-look).

### Read an upload

The body of a request arrives in pieces, so you ask for one piece at a time. This
handler counts the bytes. Add it above `main()`, and set
`config.handler = count_upload`.

```c
#include <stdlib.h>

typedef struct Upload {
  unsigned long long bytes;
} Upload;

static void respond_text(GHSRV_Request * request, uint16_t status, const char * text) {
  GHSRV_ResponseHead head = {
      .status = status, .declares_length = 1, .content_length = strlen(text)};
  if (ghsrv_request_respond(request, &head, 0, NULL) == GHSRV_OK) {
    ghsrv_request_write(request, text, strlen(text), 1, NULL);
  }
}

// Called with each piece of the body. `data` is only valid until the next read.
static void piece(GHSRV_Request * request, GHSRV_Result result, const uint8_t * data,
    size_t length, int end, void * user_data) {
  Upload * upload = user_data;
  (void)data;
  upload->bytes += length;
  if (result == GHSRV_OK && !end
      && ghsrv_request_read(request, piece, upload, NULL) == GHSRV_OK) {
    return; // piece() is called again when more arrives.
  }
  if (result == GHSRV_OK && end) {
    char text[64];
    snprintf(text, sizeof text, "Got %llu bytes\n", upload->bytes);
    respond_text(request, 200, text);
  }
  free(upload);
  ghsrv_request_release(request);
}

static void count_upload(GHSRV_Request * request, void * user_data) {
  (void)user_data;
  Upload * upload = calloc(1, sizeof *upload);
  if (!upload || ghsrv_request_read(request, piece, upload, NULL) != GHSRV_OK) {
    free(upload);
    ghsrv_request_release(request); // With no response sent, the client gets a 500.
  }
}
```

```bash
curl --data-binary @photo.jpg http://127.0.0.1:8080/
```

```
Got 3000000 bytes
```

If the client disconnects halfway, `piece()` is called with an error, so the
memory is freed either way.

### A WebSocket

Give the server a function for WebSocket requests, and it stops sending them to
the ordinary handler. This one sends back each message.

```c
static void message(GHSRV_Request * socket, GHSRV_Result result,
    const GHSRV_WsEvent * event, void * user) {
  if (result != GHSRV_OK || event->type == GHSRV_WS_EV_CLOSE) {
    ghsrv_request_release(socket);
    return;
  }
  ghsrv_ws_send(socket, event->binary, event->data, event->len, 1, NULL);
  if (ghsrv_ws_read(socket, message, user, NULL) != GHSRV_OK) {
    ghsrv_request_release(socket);
  }
}

static void accepted(GHSRV_Request * socket, GHSRV_Result result, unsigned status,
    void * user) {
  (void)status;
  if (result != GHSRV_OK || ghsrv_ws_read(socket, message, user, NULL) != GHSRV_OK) {
    ghsrv_request_release(socket);
  }
}

// Called with each request to open a WebSocket.
static void upgrade(GHSRV_Request * request, void * user) {
  GHSRV_WsOptions options;
  ghsrv_ws_options_default(&options);
  if (ghsrv_ws_accept(request, &options, accepted, user, NULL) != GHSRV_OK) {
    ghsrv_request_release(request);
  }
}
```

Before `ghsrv_server_create()` in `main()`, add:

```c
  GHSRV_WsConfig websocket = {.upgrade = upgrade};
  config.websocket = &websocket;
```

Pages from other websites are refused with a 403, because a browser would send
your visitor's cookies along with them. To let some in, set `origin_allowed`.

### HTTPS

You need a certificate and its private key. For a test, make your own:

```bash
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout key.pem -out cert.pem -days 30 -subj /CN=localhost -addext subjectAltName=DNS:localhost
```

Include `<ghoti.io/certificate/certificate.h>`, and add this above `main()`:

```c
static size_t read_file(const char * path, char * out, size_t size) {
  FILE * file = fopen(path, "rb");
  size_t length = file ? fread(out, 1, size, file) : 0;
  if (file) {
    fclose(file);
  }
  return length;
}
```

Then, after `ghsrv_listener_config_default()` in `main()`, add:

```c
  // Read the certificate and its private key. These, and the settings that use
  // them, must last as long as the server.
  static char pem[65536];
  static unsigned char der[65536];
  size_t der_length = 0;
  GCERT_Key * key = NULL;
  size_t length = read_file("cert.pem", pem, sizeof pem);
  GCERT_Result c =
      gcert_pem_decode(pem, length, der, sizeof der, &der_length, NULL, 0);
  if (c == GCERT_OK) {
    length = read_file("key.pem", pem, sizeof pem);
    c = gcert_key_from_pem(NULL, pem, length, NULL, 0, NULL, &key);
  }
  if (c != GCERT_OK) {
    fprintf(stderr, "cannot use cert.pem and key.pem: %s\n", gcert_result_string(c));
    return 1;
  }

  const void * chain[] = {der};
  GTLS_Identity identity = {
      .chain = chain, .chain_lens = &der_length, .chain_count = 1, .key = key};
  GTLS_ContextConfig tls;
  gtls_context_config_default(&tls);
  tls.identities = &identity;
  tls.identity_count = 1;
  GNIO_TlsSettings settings;
  gnio_tls_settings_default(&settings);
  settings.config = &tls;
  listener.tls = &settings;
```

After the server is destroyed, free the key with `gcert_key_free(key)`. Now
`curl --cacert cert.pem https://localhost:8080/` gets its answer over HTTP/2.

A certificate from a public authority usually comes with others that must be sent
along with it, all in one file. This example reads only the first. The programs
below read them all.

### Larger programs

- [`echo_server.c`](examples/echo_server.c) sends back what it receives, and has
  an option for almost everything the library can do: TLS, client certificates,
  proxies, WebSockets, timeouts. The comment at the top lists them.
- [`fit_server.c`](examples/fit_server.c) is closer to a real application. It has
  several sites, sessions, uploads, an access log, and settings that reload while
  it runs.

`make examples` builds both.

## Good to know

- **Release every request, once.** The handler is given one reference. Release it
  when you are done, whether or not you answered. If you never answer, the client
  gets a 500.
- **Do not block in the handler.** Many connections share each thread. For slow
  work, keep the request, let the handler return, and answer later. Every call that
  answers a request works from any thread.
- **A client can leave at any time.** After that, calls on the request return
  `GHSRV_ERR_CANCELLED` and do nothing. The request itself stays valid until you
  release it.
- **For a large answer, wait between pieces.** `ghsrv_request_write()` copies what
  you give it. Pass a `GHSRV_Completion` and send the next piece when it is
  called, or a slow client makes your server hold all of it.
- **The text in a request has no terminating zero.** Always use the length beside
  it, as in `target` and `target_len`.
- **Do not write `Content-Length`, `Connection` or `Date` yourself.** The library
  does. A response that has one of them is refused, and the client gets a 500. Set
  `declares_length` and `content_length` when you know the size, and leave them
  out when you do not.
- **Everything a client sends has a limit.** By default a request body may be
  8 MiB (more gets a 413) and a WebSocket message 1 MiB. A client has 10 seconds
  to send its headers. One address may open 256 connections. The whole server may
  hold 512 MiB, and refuses new work before it reaches that.
- **The operating system holds data too.** On Linux, `max_unread_bytes` bounds
  what it stores of an upload you have paused, and `max_unsent_bytes` what it
  holds of an answer that has not been sent. Both are in `net_limits`.
- **Over TLS, a request must name a host that the certificate covers.** Anything
  else gets a 421. If clients reach you through another port, list it in
  `authority_ports`.
- **Headers from a proxy are ignored until you name the proxy.** Otherwise any
  client could claim to be any address. Fill in `trust`, and list only the headers
  your proxy really sets.
- **TLS early data is off, and should usually stay off.** An attacker can send it
  a second time. If you turn it on, you say which requests are safe to repeat.
- **A client whose TLS connection is refused is told why**, so its error message
  can be more useful than "connection closed".
- **Stop in three steps:** `ghsrv_server_stop()`, `ghsrv_server_join()`,
  `ghsrv_server_destroy()`. The last one is refused, and says how many things are
  left, while your program still holds a request.

## Learn more

- [Design](documentation/design.md): what happens to a request at every step, each
  limit and timeout with its reason, and the standards the library follows.

For the full reference, run `make docs` and open `docs/html/index.html`.

## Platforms and status

HTTP Server has not had its first release, so its API can still change. It is
tested with curl, Chromium, Firefox and other clients, and with the h2spec and
Autobahn test suites.

Not included:

- HTTP/3.
- Compressing responses. WebSocket messages can be compressed.
- HTTP/2 server push, and the `Upgrade: h2c` way of starting HTTP/2.
- Acting as a proxy.

| Platform | State |
| --- | --- |
| Linux | The main platform, tested with every change |
| Windows | Cross-built and tested under Wine; not tested on a real Windows machine |
| macOS | Does not work yet: CUtil's event loop does not support it |

## Working on HTTP Server

HTTP Server needs [CUtil](https://github.com/Ghoti-io/cutil) (threads and the event
loop), [Net](https://github.com/Ghoti-io/net) (connections),
[HTTP](https://github.com/Ghoti-io/http) (reading and writing messages),
[TLS](https://github.com/Ghoti-io/tls),
[Certificate](https://github.com/Ghoti-io/certificate) and
[Certificate Fetch](https://github.com/Ghoti-io/certificate-fetch) (asking whether a
client's certificate was revoked). The suite installs them for you. The tests also need [GoogleTest](https://github.com/google/googletest)
and Python 3.

From the directory that holds `suite/` and `libs/`, after a local install:

```bash
export PKG_CONFIG_PATH="$PWD/.local/share/pkgconfig"
libs/http-server/tools/specs/fetch.sh
make -C libs/http-server test PREFIX="$PWD/.local"
```

`fetch.sh` downloads the standards that the design page cites. You need them once,
and `make test` fails without them. To leave that check out instead, set
`GHSRV_SPECS_SKIP=1`.

| Command | What it does |
| --- | --- |
| `make test` | Runs the tests, builds the examples, and checks that the tests catch planted bugs |
| `make test-asan` | Runs the tests with memory and undefined-behavior checks |
| `make test-valgrind` | Runs the tests under Valgrind |
| `make test-tsan` | Looks for data races. Every Ghoti.io library in the prefix must be built the same way |
| `make check-alloc-sweep` | Checks what happens when each memory allocation fails |
| `make check-interop` | Runs other programs against the example servers; see below |
| `make coverage` | Reports how much of the code the tests reach |
| `make fuzz` | Builds and runs the fuzzers (needs Clang) |
| `make help` | Lists everything else |

The [design page](documentation/design.md) describes these checks.

### Testing with browsers and other programs

`make check-interop` runs curl, two browsers, proxies, test suites and other
clients against the example servers. Each runs in a container, so you need Linux
and Podman or Docker. The examples run in the build image that a plain
`suite/install.sh` makes.

From the directory that holds `suite/` and `libs/`:

```bash
engine=podman                   # or docker
export PREFIX="$PWD/.local"
export PKG_CONFIG_PATH="$PREFIX/share/pkgconfig"
make -C libs/certificate oracle-build PREFIX="$PREFIX" ORACLE_ENGINE=$engine
make -C libs/tls oracle-build-gnutls PREFIX="$PREFIX" ORACLE_ENGINE=$engine

cd libs/http-server
make interop-build PREFIX="$PREFIX"
make check-interop PREFIX="$PREFIX"
```

`make interop-all` also plants bugs and checks that these programs notice them.
Some of the bugs go into a copy of the HTTP library or of certificate-fetch, so it
needs their sources: add `HTTP_TREE="$PWD/../http"` and
`CERTIFICATE_FETCH_TREE="$PWD/../certificate-fetch"`.

| Setting | What it does |
| --- | --- |
| `INTEROP_JOBS=N` | How many cases run at once |
| `GHSRV_CONTAINER` | The container engine to use, if not Podman or Docker |
| `GHSRV_BUILD_IMAGE` | The build image, if yours is not named `ghoti-build:gcc16` |

## License

LGPL-3.0-only. See [COPYING.LESSER](COPYING.LESSER) for the license, and
[COPYING](COPYING) for the GPL text it is written as additional permissions
on top of.

Contributions are not being accepted at this time; see
[CONTRIBUTING.md](CONTRIBUTING.md) for what is useful instead.
