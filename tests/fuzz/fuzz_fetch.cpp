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
 *   is a POST of the request as it was: the harness measures the GET form
 *   itself and the method has to agree with it, so a boundary one octet off
 *   in either direction is found by an input of that length;
 * - the Host a request carries is the URL's authority as written.
 *
 * - when the first byte is 0x80 to 0xbf, the rest is a response fed to a
 *   client engine with low bounds, whole and again in pieces of the size the
 *   low bits give: both runs report the same events and the same content,
 *   the content is never past its bound, an END is reported at most once and
 *   never after a CANCELLED, never ahead of the length a 200 declared, and
 *   the connection ends in one state.
 *
 * - when it is 0xc0 to 0xff, the rest is a script of operations on the
 *   fetch core, behind ports that are this harness's: hosts begin and
 *   cancel, connections come up, answer, are cut or fail, the budget
 *   presses and eases, time passes. Whatever the script, no host is called
 *   after its suspension was canceled or resumed, a want is closed once, a
 *   resumed handshake has no want open, no more than the cap run at once,
 *   what the core holds is what the budget was charged, nothing is left due
 *   at the time of a tick, and when the script has ended and time has gone
 *   far enough every handshake that was not canceled has resumed and the
 *   core holds nothing.
 *
 * `make fuzz-replay` feeds the committed corpus through this harness in the
 * ordinary build as part of `make test`.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <ghoti.io/http-server/http-server.h>

#include "../../src/fetch/fetch.h"
#include "../../src/fetch/fetch_internal.h"
#include "sweep.h"

#include <ghoti.io/certificate/ocsp.h>
#include <ghoti.io/certificate/revocation.h>

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <algorithm>
#include <cstring>
#include <functional>
#include <memory>
#include <string>
#include <vector>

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
  const GHSRV_Result made = ghsrv_engine_create(GHSRV_ROLE_CLIENT,
      GHSRV_ENGINE_HTTP1, &l, nullptr, 10, nullptr, &e);
  if (made == GHSRV_ERR_OOM && MemoryRefused()) {
    return "";
  }
  if (made != GHSRV_OK) {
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
  const GHSRV_Result asked = ghsrv_engine_request(e, 10, &h, 1, &ex);
  if (asked != GHSRV_OK && MemoryRefused()) {
    ghsrv_engine_destroy(e);
    return "";
  }
  if (asked != GHSRV_OK) {
    Broken("a request was refused");
  }
  std::string summary;
  size_t body = 0;
  int ends = 0;
  bool cancelled = false;
  int status = 0;
  bool declared = false;
  uint64_t declared_length = 0;
  auto note = [&](const GHSRV_EngineEvent & ev) {
    switch (ev.type) {
    case GHSRV_ENGINE_EVENT_NONE:
      return;
    case GHSRV_ENGINE_EVENT_HEAD:
      summary += "H" + std::to_string(ev.response->status) + ";";
      status = ev.response->status;
      declared = ev.response->declares_length != 0;
      declared_length = ev.response->content_length;
      body = 0;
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
      if (status == 200 && declared && body != declared_length) {
        Broken("an end before the declared length");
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

// ------------------------------------------------------------ the core arm

struct CConn {
  bool closed = false;
  bool wrote = false;
  GHSRV_FetchConn token{};
};

struct CNet {
  std::vector<std::unique_ptr<CConn>> conns;
  size_t charged = 0;
  bool pressed = false;
  bool refuse_open = false;
  bool refuse_write = false;
  size_t open_now() const {
    size_t n = 0;
    for (auto & c : conns) {
      n += c->closed ? 0 : 1;
    }
    return n;
  }
};

struct CUrl {
  unsigned kind;
  const char * text;
  int fetchable;
};

const CUrl kUrls[8] = {
    {GCERT_URL_CRL, "http://a.test/x.crl", 1},
    {GCERT_URL_CRL, "http://b.test/x.crl", 1},
    {GCERT_URL_CRL, "http://c.test:8080/y", 1},
    {GCERT_URL_OCSP, "http://o.test/", 1},
    {GCERT_URL_OCSP, "http://p.test/ocsp", 1},
    {GCERT_URL_CRL, "http://10.0.0.1/x", 1},
    {GCERT_URL_CRL, "http://[::1]/x", 1},
    {GCERT_URL_CRL, "http://z.test/", 0},
};

const char * const kResponses[11] = {
    "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello",
    "HTTP/1.1 200 OK\r\nContent-Length: 3000\r\n\r\n",
    "HTTP/1.1 302 Found\r\nLocation: http://t.test/\r\nContent-Length: 3\r\n\r\nabc",
    "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\n\r\n"
    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n",
    "HTTP/1.1 200 OK\r\nContent-Length: 2000\r\n\r\n",
    "HTTP/1.0 200 OK\r\n\r\nabc",
    "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n",
    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\n\r\n",
    "\x01garbage\r\n\r\n",
    // 1024 octets of content, to follow a head that declared some.
    "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
    "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
    "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
    "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
    "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
    "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
    "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
    "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
    "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
    "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
    "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
    "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
    "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
    "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
    "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
    "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
};

struct CHost {
  GHSRV_Fetch * core = nullptr;
  GHSRV_FetchSusp * slot = nullptr;
  std::vector<GTLS_RevocationWant> wants;
  std::vector<std::vector<GTLS_RevocationUrl>> urls;
  std::vector<std::string> request;
  std::vector<std::string> nonce;
  std::vector<int> closed;  // per want: 0 open, 1 answered, 2 unavailable
  int resumes = 0;
  bool canceled = false;
};

CNet * g_net = nullptr;

GHSRV_Result COpen(void *, const char *, size_t, int, uint16_t,
    GHSRV_FetchConn token, void ** handle) {
  if (g_net->refuse_open) {
    return GHSRV_ERR_IO;
  }
  g_net->conns.push_back(std::make_unique<CConn>());
  g_net->conns.back()->token = token;
  *handle = g_net->conns.back().get();
  return GHSRV_OK;
}
GHSRV_Result CWrite(void *, void * h, const uint8_t *, size_t) {
  if (g_net->refuse_write) {
    return GHSRV_ERR_IO;
  }
  static_cast<CConn *>(h)->wrote = true;
  return GHSRV_OK;
}
void CClose(void *, void * h) {
  CConn * c = static_cast<CConn *>(h);
  if (c->closed) {
    Broken("a connection closed twice");
  }
  c->closed = true;
}
int CCharge(void *, size_t n) {
  g_net->charged += n;
  return 0;
}
void CRelease(void *, size_t n) {
  if (n > g_net->charged) {
    Broken("more given back than was charged");
  }
  g_net->charged -= n;
}
int CPressed(void *) { return g_net->pressed; }
int64_t CWall(void *) { return 1700000000; }

GHSRV_FetchHost Iface(CHost * h) {
  GHSRV_FetchHost i;
  std::memset(&i, 0, sizeof i);
  i.ctx = h;
  i.wanted = [](void * c, const GTLS_RevocationWant ** w, size_t * n) {
    CHost * s = static_cast<CHost *>(c);
    *w = s->wants.data();
    *n = s->wants.size();
  };
  i.answer = [](void * c, size_t k, unsigned, const void *, size_t) -> GHSRV_Result {
    CHost * s = static_cast<CHost *>(c);
    if (s->canceled || s->resumes) {
      Broken("an answer for a handshake that was canceled or resumed");
    }
    if (s->closed.at(k) != 0) {
      Broken("a want closed twice");
    }
    s->closed[k] = 1;
    s->wants[k].state = GTLS_FETCH_ANSWERED;
    return GHSRV_OK;
  };
  i.unavailable = [](void * c, size_t k) {
    CHost * s = static_cast<CHost *>(c);
    if (s->canceled || s->resumes) {
      Broken("an unavailable for a handshake that was canceled or resumed");
    }
    if (s->closed.at(k) != 0) {
      Broken("a want closed twice");
    }
    s->closed[k] = 2;
    s->wants[k].state = GTLS_FETCH_UNAVAILABLE;
  };
  i.resume = [](void * c, int64_t) {
    CHost * s = static_cast<CHost *>(c);
    if (s->canceled || s->resumes) {
      Broken("a resume for a handshake that was canceled or resumed");
    }
    for (int k : s->closed) {
      if (k == 0) {
        Broken("a handshake resumed with a want open");
      }
    }
    s->resumes++;
  };
  return i;
}

void RunCore(const uint8_t * data, size_t size) {
  CNet net;
  g_net = &net;
  GHSRV_FetchConfig cfg;
  std::memset(&cfg, 0, sizeof cfg);
  ghsrv_limits_default(&cfg.limits);
  ghsrv_timeouts_default(&cfg.timeouts);
  cfg.limits.revocation_max_fetches_per_loop = 4;
  cfg.limits.revocation_max_bytes_in_flight = 8192;
  cfg.limits.revocation_max_crl_bytes = 8192;
  cfg.ports.open = COpen;
  cfg.ports.write = CWrite;
  cfg.ports.close = CClose;
  cfg.ports.charge = CCharge;
  cfg.ports.release = CRelease;
  cfg.ports.pressed = CPressed;
  cfg.ports.wall = CWall;
  GHSRV_Fetch * core = nullptr;
  const GHSRV_Result made = ghsrv_fetch_create(&cfg, &core);
  if (made == GHSRV_ERR_OOM && MemoryRefused()) {
    g_net = nullptr;
    return;
  }
  if (made != GHSRV_OK) {
    Broken("a core was not made");
  }
  std::vector<std::unique_ptr<CHost>> hosts;
  uint64_t now = 1000;

  auto check = [&]() {
    const GHSRV_FetchStats st = ghsrv_fetch_stats(core);
    if (st.in_flight > 4) {
      Broken("more fetches running than the cap");
    }
    if (st.bytes != net.charged) {
      Broken("what the core holds is not what the budget was charged");
    }
    if (st.in_flight != net.open_now()) {
      Broken("a connection open that no fetch owns, or the reverse");
    }
  };

  for (size_t at = 0; at + 1 < size; at += 2) {
    const uint8_t b = data[at];
    const uint8_t a = data[at + 1];
    const unsigned op = b & 7;
    const unsigned p = b >> 3;
    switch (op) {
    case 0: {
      if (hosts.size() >= 8) {
        break;
      }
      auto h = std::make_unique<CHost>();
      h->core = core;
      const unsigned nw = 1 + (a & 3) % 3;
      h->urls.resize(nw);
      h->request.resize(nw);
      h->nonce.resize(nw);
      h->wants.resize(nw);
      h->closed.assign(nw, 0);
      for (unsigned i = 0; i < nw; i++) {
        for (unsigned j = 0; j < 2; j++) {
          const CUrl & u = kUrls[((a >> 2) + i * 3 + j) % 8];
          GTLS_RevocationUrl x;
          std::memset(&x, 0, sizeof x);
          x.kind = u.kind;
          x.url = u.text;
          x.len = std::strlen(u.text);
          x.fetchable = u.fetchable;
          h->urls[i].push_back(x);
        }
        h->request[i] = std::string(40, static_cast<char>('A' + i));
        h->nonce[i] = (a >> 6) & 1 ? std::string("n") + std::to_string(hosts.size()) : "";
        GTLS_RevocationWant w;
        std::memset(&w, 0, sizeof w);
        w.urls = h->urls[i].data();
        w.url_count = h->urls[i].size();
        w.request = reinterpret_cast<const unsigned char *>(h->request[i].data());
        w.request_len = h->request[i].size();
        w.nonce = h->nonce[i].empty() ? nullptr
            : reinterpret_cast<const unsigned char *>(h->nonce[i].data());
        w.nonce_len = h->nonce[i].size();
        w.max_ocsp_bytes = 4096;
        w.max_crl_bytes = 1 << 20;
        h->wants[i] = w;
      }
      CHost * raw = h.get();
      hosts.push_back(std::move(h));
      GHSRV_FetchHost i = Iface(raw);
      (void)ghsrv_fetch_begin(core, now, &i, &raw->slot);
      break;
    }
    case 1:
      if (!net.conns.empty()) {
        ghsrv_fetch_connected(core, now, net.conns[p % net.conns.size()]->token);
      }
      break;
    case 2:
      if (!net.conns.empty()) {
        const char * r = kResponses[a % 11];
        ghsrv_fetch_data(core, now, net.conns[p % net.conns.size()]->token, r,
            std::strlen(r));
      }
      break;
    case 3:
      if (!net.conns.empty()) {
        if (a & 1) {
          ghsrv_fetch_eof(core, now, net.conns[p % net.conns.size()]->token);
        } else {
          ghsrv_fetch_failed(core, now, net.conns[p % net.conns.size()]->token);
        }
      }
      break;
    case 4:
      if (!hosts.empty()) {
        CHost * h = hosts[p % hosts.size()].get();
        if (h->slot != nullptr) {
          h->canceled = true;
        }
        ghsrv_fetch_cancel(core, now, &h->slot);
      }
      break;
    case 5:
      now += (static_cast<uint64_t>(a) + 1) * 50;
      ghsrv_fetch_tick(core, now);
      if (ghsrv_fetch_next_deadline(core) <= now) {
        Broken("something left due at the time of a tick");
      }
      break;
    case 6:
      net.pressed = a & 1;
      net.refuse_open = (a >> 1) & 1;
      net.refuse_write = (a >> 2) & 1;
      break;
    default:
      break;
    }
    check();
  }

  // The script is over: time goes far enough, and what was not canceled has
  // resumed and the core holds nothing.
  net.pressed = false;
  now += 1000000;
  ghsrv_fetch_tick(core, now);
  check();
  for (auto & h : hosts) {
    if (!h->canceled && h->resumes != 1) {
      Broken("a handshake that was not canceled and never resumed");
    }
    if (h->slot != nullptr) {
      Broken("a suspension slot left set after its end");
    }
  }
  const GHSRV_FetchStats st = ghsrv_fetch_stats(core);
  if (st.in_flight != 0 || st.queued != 0 || st.bytes != 0 ||
      st.suspensions != 0 || net.charged != 0 || net.open_now() != 0) {
    Broken("the core holds something after every handshake has ended");
  }
  ghsrv_fetch_destroy(core);
  g_net = nullptr;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size) {
  if (size > 0 && (data[0] & 0xc0) == 0xc0) {
    RunCore(data + 1, size - 1);
    return 0;
  }
  if (size > 0 && (data[0] & 0x80)) {
    const size_t piece = 1 + (data[0] & 0x3f);
    const std::string whole = RunEngine(data + 1, size - 1, 0);
    const std::string cut = RunEngine(data + 1, size - 1, piece);
    // A response cut off partway through reports the bytes before the cut
    // in one run and may not in the other; what must agree is whether it
    // was cut off, and, when it was not, every event and byte.
    const bool a = whole.find("C;") != std::string::npos;
    const bool b = cut.find("C;") != std::string::npos;
    if (!MemoryRefused() && (a != b || (!a && whole != cut))) {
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
  if (b == GHSRV_ERR_OOM && MemoryRefused()) {
    if (storage != nullptr) {
      Broken("storage kept by a failed build");
    }
    return 0;
  }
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
  }
  if (ocsp) {
    // The boundary, measured here and not taken from the library's own
    // constant: the GET form of the URL is made, and it is a GET if and only
    // if it is at most 255 octets and is itself a URL the reader takes.
    std::vector<char> get(size + 1 + 12 * ((request_len + 2) / 3) + 16);
    size_t n = 0;
    const GCERT_Result cr = gcert_ocsp_request_url(block.get(), size,
        req.get(), request_len, get.data(), get.size(), &n);
    GHSRV_FetchUrl g;
    const bool fits = cr == GCERT_OK && n <= 255 &&
        ghsrv_fetch_url_parse(get.data(), n, &g) == GHSRV_OK;
    if (fits != (method == "GET")) {
      Broken("a request that is a GET past 255 octets or a POST within them");
    }
    if (method == "GET" && 7 + q.authority_len + q.target_len > 255) {
      Broken("a GET longer than 255 octets");
    }
  }
  // The Host is the authority as it was written.
  if (u.authority_len != q.authority_len ||
      std::memcmp(u.authority, q.authority, q.authority_len) != 0) {
    if (method == "POST" || !ocsp) {
      Broken("a Host that is not the URL's authority as written");
    }
  }
  ghsrv_fetch_request_free(alloc, storage);
  return 0;
}
