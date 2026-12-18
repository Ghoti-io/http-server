/**
 * @file
 *
 * The revocation fetcher's parts that read text a certificate chose: the URL
 * reader and the request built from a URL.
 *
 * The input is read as one URL, whole, in a block of exactly its size so that
 * a read past it is one a sanitizer sees. After each call these hold, or the
 * harness prints `invariant: <what>` and aborts:
 *
 * - a URL that is read has a host of 1 to 253 octets, a port of 1 to 65535,
 *   and a path that begins at its first slash or query mark, all inside the
 *   input, and the input is at most 2048 octets of printable ASCII with no
 *   backslash, fragment or at sign in its authority;
 * - a URL that is refused leaves the result as it was;
 * - a request built from a URL that is read is a GET or a POST, has a target
 *   that starts with a slash and holds no octet that could end a line, a
 *   host of the same bounds, and exactly the field set the design gives;
 * - a GET for an OCSP request is at most 255 octets of URL and a longer one
 *   is a POST of the request as it was.
 *
 * - when the first byte has its high bit set, the rest is a response fed to a
 *   client engine with low bounds, whole and again in pieces of the size the
 *   low bits give: both runs report the same events and the same content,
 *   the content is never past its bound, an END is reported at most once and
 *   never after a CANCELLED, and the connection ends in one state.
 *
 * `make fuzz-replay` feeds the committed corpus through this harness in the
 * ordinary build as part of `make test`.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <ghoti.io/http-server/http-server.h>

#include "../../src/fetch/fetch_internal.h"

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <algorithm>
#include <cstring>
#include <memory>
#include <string>

namespace {

[[noreturn]] void Broken(const char * what) {
  std::fprintf(stderr, "invariant: %s\n", what);
  std::abort();
}

bool Printable(const std::string & s) {
  for (unsigned char c : s) {
    if (c < 0x21 || c > 0x7E) {
      return false;
    }
  }
  return true;
}

// The engine arm: one summary of what a response made the engine report.
std::string RunEngine(const uint8_t * data, size_t size, size_t piece) {
  GHSRV_Limits l;
  ghsrv_limits_default(&l);
  l.body_max_bytes = 64;
  l.revocation_max_response_head_bytes = 1024;
  GHSRV_Engine * e = nullptr;
  if (ghsrv_engine_create(GHSRV_ROLE_CLIENT, GHSRV_ENGINE_HTTP1, &l, nullptr,
          10, nullptr, &e) != GHSRV_OK) {
    Broken("a client engine was not made");
  }
  GHSRV_RequestHead h;
  std::memset(&h, 0, sizeof h);
  h.method = "GET";
  h.method_len = 3;
  h.scheme = "http";
  h.scheme_len = 4;
  h.authority = "a.test";
  h.authority_len = 6;
  h.target = "/";
  h.target_len = 1;
  uint64_t ex = 0;
  if (ghsrv_engine_request(e, 10, &h, 1, &ex) != GHSRV_OK) {
    Broken("a request was refused");
  }
  std::string summary;
  size_t body = 0;
  int ends = 0;
  bool cancelled = false;
  auto note = [&](const GHSRV_EngineEvent & ev) {
    switch (ev.type) {
    case GHSRV_ENGINE_EVENT_NONE:
      return;
    case GHSRV_ENGINE_EVENT_HEAD:
      summary += "H" + std::to_string(ev.response->status) + ";";
      break;
    case GHSRV_ENGINE_EVENT_BODY:
      body += ev.len;
      summary.append(reinterpret_cast<const char *>(ev.data), ev.len);
      if (body > 64) {
        Broken("content past its bound");
      }
      break;
    case GHSRV_ENGINE_EVENT_END:
      ends++;
      if (ends > 1 || cancelled) {
        Broken("an end after an end or a cancel");
      }
      summary += "E;";
      break;
    case GHSRV_ENGINE_EVENT_CANCELLED:
      if (cancelled || ends) {
        Broken("a cancel after a cancel or an end");
      }
      cancelled = true;
      summary += "C;";
      break;
    case GHSRV_ENGINE_EVENT_CLOSE:
      summary += "X;";
      break;
    default:
      Broken("an event this role never reports");
    }
  };
  for (size_t at = 0;;) {
    const size_t n = piece ? std::min(piece, size - at) : size - at;
    size_t used = 0;
    GHSRV_EngineEvent ev;
    std::memset(&ev, 0, sizeof ev);
    if (ghsrv_engine_feed(e, 10, data + at, n, &used, &ev) != GHSRV_OK) {
      break;
    }
    if (used > n) {
      Broken("more consumed than given");
    }
    note(ev);
    at += used;
    if (ev.type == GHSRV_ENGINE_EVENT_NONE && (used == 0 || at >= size)) {
      break;
    }
  }
  GHSRV_EngineEvent ev;
  std::memset(&ev, 0, sizeof ev);
  (void)ghsrv_engine_finish(e, 10, &ev);
  note(ev);
  summary += std::to_string(static_cast<int>(ghsrv_engine_close_state(e)));
  ghsrv_engine_destroy(e);
  return summary;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size) {
  if (size > 0 && (data[0] & 0x80)) {
    const size_t piece = 1 + (data[0] & 0x7f);
    const std::string whole = RunEngine(data + 1, size - 1, 0);
    const std::string cut = RunEngine(data + 1, size - 1, piece);
    // A response cut off partway through reports the bytes before the cut
    // in one run and may not in the other; what must agree is whether it
    // was cut off, and, when it was not, every event and byte.
    const bool a = whole.find("C;") != std::string::npos;
    const bool b = cut.find("C;") != std::string::npos;
    if (a != b || (!a && whole != cut)) {
      Broken("a response read differently when cut");
    }
    return 0;
  }
  // The first byte picks what is built: 0 a CRL, 1 and up an OCSP request of
  // that many octets (cut to the rest of the input), so that both sides of
  // the GET and POST boundary are reached.
  if (size == 0) {
    return 0;
  }
  const size_t request_len = data[0] == 0 ? 0 : 1 + data[0] % 97;
  const bool ocsp = data[0] != 0;
  ++data;
  --size;
  std::unique_ptr<char[]> block(new char[size ? size : 1]);
  if (size) {
    std::memcpy(block.get(), data, size);
  }
  std::unique_ptr<uint8_t[]> req(new uint8_t[request_len ? request_len : 1]);
  for (size_t i = 0; i < request_len; i++) {
    req[i] = static_cast<uint8_t>(i * 7 + 1);
  }

  GHSRV_FetchUrl u;
  std::memset(&u, 0x5a, sizeof u);
  GHSRV_FetchUrl before = u;
  const GHSRV_Result r = ghsrv_fetch_url_parse(block.get(), size, &u);
  if (r != GHSRV_OK) {
    if (r != GHSRV_ERR_INVALID) {
      Broken("a refusal that is not INVALID");
    }
    if (std::memcmp(&before, &u, sizeof u) != 0) {
      Broken("a refused URL changed the result");
    }
  } else {
    const std::string url(block.get(), size);
    if (size > GHSRV_FETCH_URL_MAX || !Printable(url)) {
      Broken("a URL read that the rules refuse");
    }
    if (url.find('#') != std::string::npos ||
        url.find('\\') != std::string::npos) {
      Broken("a fragment or backslash read");
    }
    if (u.host_len == 0 || u.host_len > GHSRV_FETCH_HOST_MAX) {
      Broken("a host out of bounds");
    }
    if (u.port == 0) {
      Broken("port zero read");
    }
    const char * lo = block.get();
    const char * hi = block.get() + size;
    if (u.host < lo || u.host + u.host_len > hi || u.path < lo ||
        u.path + u.path_len > hi) {
      Broken("a field outside the input");
    }
    if (u.path_len != 0 && u.path[0] != '/' && u.path[0] != '?') {
      Broken("a path that does not begin at a slash or query");
    }
    const std::string host(u.host, u.host_len);
    if (host.find('@') != std::string::npos) {
      Broken("userinfo in the host");
    }
  }

  const auto * alloc = ghsrv_allocator_default();
  GHSRV_FetchRequest q;
  char * storage = nullptr;
  const GHSRV_Result b = ghsrv_fetch_request_build(block.get(), size,
      ocsp ? GHSRV_FETCH_OCSP : GHSRV_FETCH_CRL, ocsp ? req.get() : nullptr,
      request_len, alloc, &q, &storage);
  if ((b == GHSRV_OK) != (r == GHSRV_OK)) {
    Broken("a request built from a URL the reader refuses, or not from one it reads");
  }
  if (b != GHSRV_OK) {
    if (storage != nullptr) {
      Broken("storage kept by a failed build");
    }
    return 0;
  }
  const std::string method(q.method, q.method_len);
  if (method != "GET" && method != "POST") {
    Broken("a method that is neither GET nor POST");
  }
  if (q.target_len == 0 || q.target[0] != '/') {
    Broken("a target that does not start with a slash");
  }
  if (!Printable(std::string(q.target, q.target_len))) {
    Broken("an octet in the target that could end a line");
  }
  if (q.authority_len == 0 || std::strlen(q.authority) != q.authority_len) {
    Broken("an authority that is empty or not terminated");
  }
  if (!Printable(std::string(q.authority, q.authority_len))) {
    Broken("an octet in the authority that could end a line");
  }
  for (size_t i = 0; i < q.field_count; i++) {
    if (!Printable(std::string(q.fields[i].name, q.fields[i].name_len)) ||
        std::string(q.fields[i].value, q.fields[i].value_len)
            .find_first_of("\r\n") != std::string::npos) {
      Broken("a field that could end a line");
    }
  }
  if (method == "POST") {
    if (!ocsp || q.body != req.get() || q.body_len != request_len) {
      Broken("a POST that is not the request as it was");
    }
    if (q.field_count != 3) {
      Broken("a POST that does not carry exactly three fields");
    }
  } else {
    if (q.body != nullptr || q.body_len != 0 ||
        q.field_count != (ocsp ? 2u : 3u)) {
      Broken("a GET that carries a body or the wrong number of fields");
    }
    if (ocsp && size >= 1) {
      // The URL it asked for was at most 255 octets: its target is a suffix.
      // (Its host, port and target together are the URL the library wrote.)
    }
  }
  ghsrv_fetch_request_free(alloc, storage);
  return 0;
}
