/**
 * @file
 *
 * The revocation fetcher's core (src/fetch/fetch.c), on fake connections and
 * a virtual clock: sharing, the cap and the queue, the clocks, cancel, the
 * bounds, and the allocation sweep.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "counting_allocator.h"

#include <gtest/gtest.h>

#include "../../src/fetch/fetch.h"

#include <ghoti.io/certificate/revocation.h>

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace {

struct Conn {
  std::string host;
  bool ipv6 = false;
  uint16_t port = 0;
  GHSRV_FetchConn token{};
  bool closed = false;
  std::string written;
};

struct Net {
  std::vector<std::unique_ptr<Conn>> conns;
  size_t charged = 0, peak = 0;
  size_t charge_limit = SIZE_MAX;
  bool pressed = false;
  bool refuse_open = false;
  bool refuse_write = false;
  // What the port does from inside open(), for a dial that completes at once.
  std::function<void(Conn *)> in_open;
  int64_t wall = 1700000000;
  size_t open_now() const {
    size_t n = 0;
    for (auto & c : conns) {
      n += c->closed ? 0 : 1;
    }
    return n;
  }
};

GHSRV_Result PortOpen(void * ctx, const char * host, size_t n, int ipv6,
    uint16_t port, GHSRV_FetchConn token, void ** handle) {
  Net * net = static_cast<Net *>(ctx);
  if (net->refuse_open) {
    return GHSRV_ERR_IO;
  }
  auto c = std::make_unique<Conn>();
  c->host.assign(host, n);
  c->ipv6 = ipv6 != 0;
  c->port = port;
  c->token = token;
  Conn * raw = c.get();
  *handle = raw;
  net->conns.push_back(std::move(c));
  if (net->in_open) {
    net->in_open(raw);
  }
  return GHSRV_OK;
}
GHSRV_Result PortWrite(void * ctx, void * h, const uint8_t * d, size_t n) {
  if (static_cast<Net *>(ctx)->refuse_write) {
    return GHSRV_ERR_IO;
  }
  static_cast<Conn *>(h)->written.append(reinterpret_cast<const char *>(d), n);
  return GHSRV_OK;
}
void PortClose(void *, void * h) {
  static_cast<Conn *>(h)->closed = true;
}
int PortCharge(void * ctx, size_t n) {
  Net * net = static_cast<Net *>(ctx);
  if (net->charged + n > net->charge_limit) {
    return 1;
  }
  net->charged += n;
  net->peak = std::max(net->peak, net->charged);
  return 0;
}
void PortRelease(void * ctx, size_t n) {
  static_cast<Net *>(ctx)->charged -= n;
}
int PortPressed(void * ctx) {
  return static_cast<Net *>(ctx)->pressed;
}
int64_t PortWall(void * ctx) {
  return static_cast<Net *>(ctx)->wall;
}

struct Url {
  unsigned kind;
  std::string text;
  int fetchable = 1;
};

struct Host {
  GHSRV_Fetch * core = nullptr;
  GHSRV_FetchSusp * slot = nullptr;
  ~Host() { ghsrv_fetch_cancel(core, 0, &slot); }
  std::vector<GTLS_RevocationWant> wants;
  std::vector<std::vector<GTLS_RevocationUrl>> urls;
  std::vector<std::vector<Url>> texts;
  std::vector<std::string> requests;
  std::vector<std::string> nonces;
  std::vector<std::pair<size_t, std::string>> answers;
  std::vector<unsigned> kinds;
  std::vector<size_t> unavailable;
  int resumes = 0;
  int64_t resumed_wall = 0;
  size_t open_at_resume = 0;
  std::function<void(Host &, size_t)> on_answer;
  std::function<void(Host &)> on_resume;
  std::function<int(const std::string &, unsigned)> allow;
  bool refuse_answers = false;
  int oom_answers = 0;  // the next this many answers are refused for memory

  // Call before Build(): describe one want.
  void Add(std::vector<Url> u, const std::string & request = "",
      const std::string & nonce = "", int depth = 0) {
    texts.push_back(std::move(u));
    requests.push_back(request);
    nonces.push_back(nonce);
    GTLS_RevocationWant w;
    std::memset(&w, 0, sizeof w);
    w.depth = depth;
    w.max_ocsp_bytes = 4096;
    w.max_crl_bytes = 1 << 20;
    wants.push_back(w);
  }
  void Build() {
    urls.clear();
    for (size_t i = 0; i < wants.size(); i++) {
      std::vector<GTLS_RevocationUrl> v;
      for (auto & u : texts[i]) {
        GTLS_RevocationUrl x;
        x.kind = u.kind;
        x.url = u.text.data();
        x.len = u.text.size();
        x.fetchable = u.fetchable;
        v.push_back(x);
      }
      urls.push_back(std::move(v));
    }
    for (size_t i = 0; i < wants.size(); i++) {
      wants[i].urls = urls[i].empty() ? nullptr : urls[i].data();
      wants[i].url_count = urls[i].size();
      wants[i].request = requests[i].empty()
          ? nullptr : reinterpret_cast<const unsigned char *>(requests[i].data());
      wants[i].request_len = requests[i].size();
      wants[i].nonce = nonces[i].empty()
          ? nullptr : reinterpret_cast<const unsigned char *>(nonces[i].data());
      wants[i].nonce_len = nonces[i].size();
    }
  }
  size_t OpenCount() const {
    size_t n = 0;
    for (auto & w : wants) {
      n += w.state == GTLS_FETCH_NONE ? 1 : 0;
    }
    return n;
  }
  GHSRV_FetchHost Iface() {
    GHSRV_FetchHost h;
    h.ctx = this;
    h.wanted = [](void * c, const GTLS_RevocationWant ** w, size_t * n) {
      Host * s = static_cast<Host *>(c);
      *w = s->wants.data();
      *n = s->wants.size();
    };
    h.answer = [](void * c, size_t i, unsigned kind, const void * d,
                   size_t n) -> GHSRV_Result {
      Host * s = static_cast<Host *>(c);
      if (s->refuse_answers) {
        return GHSRV_ERR_LIMIT;
      }
      if (s->oom_answers > 0) {
        s->oom_answers--;
        return GHSRV_ERR_OOM;
      }
      s->answers.emplace_back(i, std::string(static_cast<const char *>(d), n));
      s->kinds.push_back(kind);
      s->wants[i].state = GTLS_FETCH_ANSWERED;
      if (s->on_answer) {
        s->on_answer(*s, i);
      }
      return GHSRV_OK;
    };
    h.unavailable = [](void * c, size_t i) {
      Host * s = static_cast<Host *>(c);
      s->unavailable.push_back(i);
      s->wants[i].state = GTLS_FETCH_UNAVAILABLE;
    };
    h.resume = [](void * c, int64_t now) {
      Host * s = static_cast<Host *>(c);
      s->resumes++;
      s->resumed_wall = now;
      s->open_at_resume = s->OpenCount();
      if (s->on_resume) {
        s->on_resume(*s);
      }
    };
    h.allow = allow ? +[](void * c, const char * host, size_t n,
                           unsigned port) -> int {
      Host * s = static_cast<Host *>(c);
      return s->allow(std::string(host, n), port);
    } : nullptr;
    return h;
  }
  GHSRV_Result Begin(uint64_t now) {
    Build();
    GHSRV_FetchHost h = Iface();
    return ghsrv_fetch_begin(core, now, &h, &slot);
  }
};

struct Rig {
  counting_allocator::Counting a;
  Net net;
  GHSRV_Fetch * core = nullptr;
  uint64_t now = 1000;
  GHSRV_FetchConfig cfg;
  explicit Rig(std::function<void(GHSRV_FetchConfig &)> tweak = nullptr) {
    std::memset(&cfg, 0, sizeof cfg);
    ghsrv_limits_default(&cfg.limits);
    ghsrv_timeouts_default(&cfg.timeouts);
    cfg.allocator = &a.allocator;
    cfg.ports.ctx = &net;
    cfg.ports.open = PortOpen;
    cfg.ports.write = PortWrite;
    cfg.ports.close = PortClose;
    cfg.ports.charge = PortCharge;
    cfg.ports.release = PortRelease;
    cfg.ports.pressed = PortPressed;
    cfg.ports.wall = PortWall;
    if (tweak) {
      tweak(cfg);
    }
    EXPECT_EQ(ghsrv_fetch_create(&cfg, &core), GHSRV_OK);
  }
  ~Rig() {
    const GHSRV_FetchStats st = ghsrv_fetch_stats(core);
    if (st.suspensions == 0) {
      EXPECT_EQ(st.asked, st.answered + st.unavailable + st.abandoned)
          << "every want has one end [check: fetch-wants-balance]";
    }
    ghsrv_fetch_destroy(core);
    EXPECT_EQ(net.charged, 0u);
    EXPECT_EQ(a.allocations.load(), a.frees.load());
  }
  void Connect(size_t i) {
    ghsrv_fetch_connected(core, now, net.conns[i]->token);
  }
  void Send(size_t i, const std::string & bytes, size_t piece = 0) {
    for (size_t at = 0; at < bytes.size();) {
      size_t n = piece ? std::min(piece, bytes.size() - at) : bytes.size() - at;
      if (net.conns[i]->closed) {
        return;
      }
      ghsrv_fetch_data(core, now, net.conns[i]->token, bytes.data() + at, n);
      at += n;
    }
  }
  void Respond(size_t i, const std::string & body, int status = 200) {
    if (net.conns[i]->written.empty()) {
      Connect(i);
    }
    Send(i, "HTTP/1.1 " + std::to_string(status) + " X\r\nContent-Length: " +
        std::to_string(body.size()) + "\r\n\r\n" + body);
  }
  void Advance(uint64_t ms) {
    now += ms;
    ghsrv_fetch_tick(core, now);
  }
};

const unsigned kCrl = GCERT_URL_CRL;
const unsigned kOcsp = GCERT_URL_OCSP;

TEST(FetchCore, AFetchIsDialedWrittenReadAndHandedBack) {
  Rig r;
  Host h;
  h.core = r.core;
  h.Add({{kCrl, "http://crl.test:8080/ca.crl"}});
  ASSERT_EQ(h.Begin(r.now), GHSRV_OK);
  ASSERT_EQ(r.net.conns.size(), 1u);
  EXPECT_EQ(r.net.conns[0]->host, "crl.test");
  EXPECT_EQ(r.net.conns[0]->port, 8080);
  EXPECT_EQ(h.resumes, 0);
  r.Connect(0);
  EXPECT_EQ(r.net.conns[0]->written,
      "GET /ca.crl HTTP/1.1\r\nHost: crl.test:8080\r\n"
      "User-Agent: ghoti.io-http-server\r\n"
      "Accept: application/pkix-crl\r\nConnection: close\r\n\r\n");
  r.Send(0, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
            "Content-Length: 5\r\n\r\nhello");
  ASSERT_EQ(h.answers.size(), 1u) << "[check: fetch-answer-judged]";
  EXPECT_EQ(h.answers[0].second, "hello");
  EXPECT_EQ(h.kinds[0], GCERT_EVIDENCE_CRL);
  EXPECT_EQ(h.resumes, 1);
  EXPECT_EQ(h.resumed_wall, r.net.wall);
  EXPECT_EQ(h.open_at_resume, 0u);
  EXPECT_EQ(h.slot, nullptr);
  EXPECT_TRUE(r.net.conns[0]->closed);
  EXPECT_EQ(ghsrv_fetch_stats(r.core).in_flight, 0u);
}

TEST(FetchCore, AnOcspWantSendsItsRequest) {
  Rig r;
  Host h;
  h.core = r.core;
  h.Add({{kOcsp, "http://ocsp.test/"}}, std::string("\x01\x02\x03", 3));
  ASSERT_EQ(h.Begin(r.now), GHSRV_OK);
  r.Connect(0);
  EXPECT_EQ(r.net.conns[0]->written.rfind("GET /AQID", 0), 0u);
  r.Respond(0, "answer");
  EXPECT_EQ(h.kinds.at(0), GCERT_EVIDENCE_OCSP);
}

TEST(FetchCore, OneFetchServesEveryWaiter) {
  Rig r;
  std::vector<std::unique_ptr<Host>> hs;
  for (int i = 0; i < 50; i++) {
    hs.push_back(std::make_unique<Host>());
    hs.back()->core = r.core;
    hs.back()->Add({{kCrl, "http://crl.test/x.crl"}});
    ASSERT_EQ(hs.back()->Begin(r.now), GHSRV_OK);
  }
  EXPECT_EQ(r.net.conns.size(), 1u) << "[check: fetch-sharing-never]";
  EXPECT_EQ(ghsrv_fetch_stats(r.core).shared, 49u);
  r.Respond(0, "crl");
  for (auto & h : hs) {
    ASSERT_EQ(h->answers.size(), 1u);
    EXPECT_EQ(h->resumes, 1);
  }
  const GHSRV_FetchStats st = ghsrv_fetch_stats(r.core);
  EXPECT_EQ(st.asked, 50u) << "[check: fetch-asked]";
  EXPECT_EQ(st.answered, 50u);
  EXPECT_EQ(st.unavailable + st.abandoned + st.late + st.urls_late, 0u);
}

TEST(FetchCore, DifferentKeysAreDifferentFetches) {
  Rig r;
  Host a, b, c, d;
  for (Host * h : {&a, &b, &c, &d}) {
    h->core = r.core;
  }
  a.Add({{kOcsp, "http://o.test/"}}, "req1");
  b.Add({{kOcsp, "http://o.test/"}}, "req2");
  c.Add({{kCrl, "http://o.test/"}});
  d.Add({{kOcsp, "http://o.test/"}}, "req1");
  for (Host * h : {&a, &b, &c, &d}) {
    ASSERT_EQ(h->Begin(r.now), GHSRV_OK);
  }
  EXPECT_EQ(r.net.conns.size(), 3u) << "the same request shares; others do not";
}

TEST(FetchCore, AWantWithANonceIsNeverShared) {
  Rig r;
  Host a, b;
  a.core = b.core = r.core;
  a.Add({{kOcsp, "http://o.test/"}}, "req", "nonce-a");
  b.Add({{kOcsp, "http://o.test/"}}, "req", "nonce-b");
  ASSERT_EQ(a.Begin(r.now), GHSRV_OK);
  ASSERT_EQ(b.Begin(r.now), GHSRV_OK);
  EXPECT_EQ(r.net.conns.size(), 2u) << "[check: fetch-nonce-shared]";
}

TEST(FetchCore, TheLastWaiterGoingTakesTheFetchWithIt) {
  Rig r;
  Host a, b;
  a.core = b.core = r.core;
  a.Add({{kCrl, "http://c.test/x"}});
  b.Add({{kCrl, "http://c.test/x"}});
  ASSERT_EQ(a.Begin(r.now), GHSRV_OK);
  ASSERT_EQ(b.Begin(r.now), GHSRV_OK);
  ghsrv_fetch_cancel(r.core, r.now, &a.slot);
  EXPECT_FALSE(r.net.conns[0]->closed) << "one waiter is left";
  EXPECT_EQ(ghsrv_fetch_stats(r.core).in_flight, 1u);
  ghsrv_fetch_cancel(r.core, r.now, &b.slot);
  EXPECT_TRUE(r.net.conns[0]->closed) << "[check: fetch-no-cancel-at-zero]";
  EXPECT_EQ(ghsrv_fetch_stats(r.core).in_flight, 0u);
  EXPECT_EQ(a.resumes + b.resumes, 0) << "a canceled suspension is not resumed";
  EXPECT_EQ(ghsrv_fetch_stats(r.core).asked, 2u);
  EXPECT_EQ(ghsrv_fetch_stats(r.core).abandoned, 2u)
      << "[check: fetch-abandoned]";
  EXPECT_EQ(a.answers.size() + b.answers.size(), 0u);
}

TEST(FetchCore, ACancelWhileTheBodyIsArriving) {
  Rig r;
  Host a;
  a.core = r.core;
  a.Add({{kCrl, "http://c.test/x"}});
  ASSERT_EQ(a.Begin(r.now), GHSRV_OK);
  r.Connect(0);
  r.Send(0, "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\npartial");
  EXPECT_GT(r.net.charged, 0u);
  ghsrv_fetch_cancel(r.core, r.now, &a.slot);
  EXPECT_EQ(r.net.charged, 0u);
  EXPECT_TRUE(r.net.conns[0]->closed);
}

TEST(FetchCore, ADeliveryThatCancelsAnotherWaiterOrItself) {
  Rig r;
  Host a, b, c;
  a.core = b.core = c.core = r.core;
  for (Host * h : {&a, &b, &c}) {
    h->Add({{kCrl, "http://c.test/x"}});
  }
  // Waiters are served newest first: c, b, a. c cancels a while delivering,
  // b cancels itself from its own resume.
  c.on_answer = [&](Host &, size_t) { ghsrv_fetch_cancel(r.core, r.now, &a.slot); };
  b.on_resume = [&](Host & self) { ghsrv_fetch_cancel(r.core, r.now, &self.slot); };
  for (Host * h : {&a, &b, &c}) {
    ASSERT_EQ(h->Begin(r.now), GHSRV_OK);
  }
  r.Respond(0, "x");
  EXPECT_EQ(c.answers.size(), 1u);
  EXPECT_EQ(b.answers.size(), 1u);
  EXPECT_EQ(a.answers.size(), 0u);
  EXPECT_EQ(a.resumes, 0);
  EXPECT_EQ(ghsrv_fetch_stats(r.core).suspensions, 0u);
}

TEST(FetchCore, TheCapAndTheQueue) {
  Rig r([](GHSRV_FetchConfig & c) {
    c.limits.revocation_max_fetches_per_loop = 4;
  });
  std::vector<std::unique_ptr<Host>> hs;
  for (int i = 0; i < 10; i++) {
    hs.push_back(std::make_unique<Host>());
    hs.back()->core = r.core;
    hs.back()->Add({{kCrl, "http://c.test/" + std::to_string(i)}});
    ASSERT_EQ(hs.back()->Begin(r.now), GHSRV_OK);
  }
  EXPECT_EQ(r.net.conns.size(), 4u) << "[check: fetch-cap-unenforced]";
  EXPECT_EQ(ghsrv_fetch_stats(r.core).queued, 6u);
  // A want for a fetch in flight joins it at the cap, ahead of the queue.
  Host j;
  j.core = r.core;
  j.Add({{kCrl, "http://c.test/0"}});
  ASSERT_EQ(j.Begin(r.now), GHSRV_OK);
  EXPECT_EQ(r.net.conns.size(), 4u);
  EXPECT_EQ(ghsrv_fetch_stats(r.core).queued, 6u);
  // One ends: the head of the queue is dialed, in order.
  r.Respond(0, "a");
  ASSERT_EQ(r.net.conns.size(), 5u);
  EXPECT_EQ(r.net.conns[4]->written.size(), 0u);
  EXPECT_EQ(ghsrv_fetch_stats(r.core).in_flight, 4u);
  EXPECT_EQ(ghsrv_fetch_stats(r.core).queued, 5u);
  EXPECT_EQ(j.answers.size(), 1u);
}

TEST(FetchCore, AQueuedWantExpiresWithItsSuspension) {
  Rig r;
  r.net.pressed = true;
  Host a, b;
  a.core = b.core = r.core;
  a.Add({{kCrl, "http://c.test/a"}});
  b.Add({{kCrl, "http://c.test/b"}});
  ASSERT_EQ(a.Begin(r.now), GHSRV_OK);
  r.Advance(1000);
  ASSERT_EQ(b.Begin(r.now), GHSRV_OK);
  EXPECT_EQ(ghsrv_fetch_stats(r.core).queued, 2u);
  // Nothing is dialed while the budget is pressed; a's suspension ends at
  // 4 s, b's at 5 s, and each takes its want out of the queue with it.
  r.Advance(2999);
  EXPECT_EQ(a.unavailable.size(), 0u);
  r.Advance(1);
  EXPECT_EQ(a.unavailable.size(), 1u) << "[check: fetch-queue-outlives]";
  EXPECT_EQ(a.resumes, 1);
  EXPECT_EQ(ghsrv_fetch_stats(r.core).queued, 1u);
  EXPECT_EQ(b.unavailable.size(), 0u);
  r.Advance(1000);
  EXPECT_EQ(b.unavailable.size(), 1u);
  EXPECT_EQ(b.resumes, 1);
  EXPECT_EQ(ghsrv_fetch_stats(r.core).queued, 0u);
  EXPECT_EQ(r.net.conns.size(), 0u) << "nothing was dialed";
}

TEST(FetchCore, TheUrlClockAndTheSuspensionClock) {
  Rig r;
  Host h;
  h.core = r.core;
  h.Add({{kCrl, "http://c.test/1"}, {kCrl, "http://c.test/2"},
      {kCrl, "http://c.test/3"}});
  ASSERT_EQ(h.Begin(r.now), GHSRV_OK);
  EXPECT_EQ(ghsrv_fetch_next_deadline(r.core), r.now + 2000);
  r.Connect(0);
  r.Advance(1999);
  EXPECT_EQ(r.net.conns.size(), 1u);
  r.Advance(1);
  ASSERT_EQ(r.net.conns.size(), 2u) << "[check: fetch-bounds-unapplied]";
  EXPECT_TRUE(r.net.conns[0]->closed);
  EXPECT_EQ(h.resumes, 0);
  // The second URL has its own 2 s, but the suspension has 4 in all.
  r.Advance(2000);
  EXPECT_EQ(h.resumes, 1);
  EXPECT_EQ(h.unavailable, std::vector<size_t>{0});
  EXPECT_EQ(r.net.conns.size(), 2u) << "the third was not reached in time";
  EXPECT_TRUE(r.net.conns[1]->closed);
  EXPECT_EQ(ghsrv_fetch_next_deadline(r.core), GHSRV_DEADLINE_NONE);
  // The second URL's clock was due with the suspension's, which is what ended
  // it.
  const GHSRV_FetchStats st = ghsrv_fetch_stats(r.core);
  EXPECT_EQ(st.urls_late, 1u) << "[check: fetch-urls-late]";
  EXPECT_EQ(st.late, 1u) << "[check: fetch-late]";
  EXPECT_EQ(st.unavailable, 1u);
}

// New settings are for what begins after them: a suspension and a URL already
// timed keep their deadlines, and one begun under shorter clocks ends first,
// ahead of them.
TEST(FetchCore, ShorterClocksGivenLaterFireFirst) {
  Rig r;
  Host older;
  older.core = r.core;
  older.Add({{kCrl, "http://c.test/old"}});
  ASSERT_EQ(older.Begin(r.now), GHSRV_OK);
  r.Connect(0);

  GHSRV_Limits limits = r.cfg.limits;
  GHSRV_Timeouts timeouts = r.cfg.timeouts;
  GHSRV_Timeouts bad = timeouts;
  bad.revocation_url_ms = bad.revocation_fetch_ms + 1;
  EXPECT_EQ(ghsrv_fetch_configure(r.core, &limits, &bad), GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_fetch_configure(nullptr, &limits, &timeouts),
      GHSRV_ERR_INVALID);
  timeouts.revocation_url_ms = 300;
  timeouts.revocation_fetch_ms = 500;
  ASSERT_EQ(ghsrv_fetch_configure(r.core, &limits, &timeouts), GHSRV_OK);

  Host newer;
  newer.core = r.core;
  newer.Add({{kCrl, "http://c.test/new"}, {kCrl, "http://c.test/new2"}});
  ASSERT_EQ(newer.Begin(r.now), GHSRV_OK);
  r.Connect(1);
  EXPECT_EQ(ghsrv_fetch_next_deadline(r.core), r.now + 300)
      << "[check: reload-fetch-order]";
  r.Advance(300);
  ASSERT_EQ(r.net.conns.size(), 3u);
  r.Advance(200);
  EXPECT_EQ(newer.resumes, 1) << "[check: reload-fetch-suspension-order]";
  EXPECT_EQ(older.resumes, 0);
  r.Advance(1500);
  EXPECT_EQ(older.resumes, 1);
}

// Lowered limits hold what is begun next.
TEST(FetchCore, ALowerFetchCapGivenLaterHoldsWhatIsBegunNext) {
  Rig r;
  GHSRV_Limits limits = r.cfg.limits;
  limits.revocation_max_fetches_per_loop = 1;
  ASSERT_EQ(
      ghsrv_fetch_configure(r.core, &limits, &r.cfg.timeouts), GHSRV_OK);
  Host hosts[3];
  for (int i = 0; i < 3; i++) {
    hosts[i].core = r.core;
    hosts[i].Add({{kCrl, "http://c.test/" + std::to_string(i)}});
    ASSERT_EQ(hosts[i].Begin(r.now), GHSRV_OK);
  }
  EXPECT_EQ(r.net.conns.size(), 1u) << "[check: reload-fetch-cap]";
}

TEST(FetchCore, TheHandshakeResumesOnlyWhenEveryWantIsClosed) {
  Rig r;
  Host h;
  h.core = r.core;
  h.Add({{kCrl, "http://c.test/1"}});
  h.Add({{kCrl, "http://c.test/2"}});
  ASSERT_EQ(h.Begin(r.now), GHSRV_OK);
  r.Respond(0, "one");
  ASSERT_EQ(h.resumes, 0) << "[check: fetch-resume-want-open]";
  r.Respond(1, "two");
  EXPECT_EQ(h.resumes, 1);
  EXPECT_EQ(h.open_at_resume, 0u);
}

TEST(FetchCore, EveryUrlButTheEighthIsNeverTried) {
  Rig r;
  Host h;
  h.core = r.core;
  std::vector<Url> many;
  for (int i = 0; i < 100; i++) {
    many.push_back({kCrl, "http://c.test/" + std::to_string(i)});
  }
  h.Add(many);
  ASSERT_EQ(h.Begin(r.now), GHSRV_OK);
  for (size_t i = 0; i < 8; i++) {
    ASSERT_EQ(r.net.conns.size(), i + 1);
    r.Respond(i, "", 404);
  }
  EXPECT_EQ(r.net.conns.size(), 8u) << "[check: fetch-urls-uncapped]";
  EXPECT_EQ(h.unavailable, std::vector<size_t>{0});
  EXPECT_EQ(h.resumes, 1);
}

TEST(FetchCore, OnlyA200IsAnAnswer) {
  for (int status : {204, 301, 302, 304, 307, 400, 404, 500, 503}) {
    Rig r;
    Host h;
    h.core = r.core;
    h.Add({{kCrl, "http://c.test/1"}, {kCrl, "http://other.test/2"}});
    ASSERT_EQ(h.Begin(r.now), GHSRV_OK);
    r.Connect(0);
    r.Send(0, "HTTP/1.1 " + std::to_string(status) + " X\r\n"
              "Location: http://third.test/\r\nContent-Length: 3\r\n\r\nabc");
    EXPECT_TRUE(h.answers.empty()) << status << " [check: fetch-status-unjudged]";
    ASSERT_EQ(r.net.conns.size(), 2u) << status;
    EXPECT_EQ(r.net.conns[1]->host, "other.test") << "the next URL, not Location";
    for (auto & c : r.net.conns) {
      EXPECT_NE(c->host, "third.test");
    }
  }
}

TEST(FetchCore, AnEmptyBodyIsNotAnAnswer) {
  Rig r;
  Host h;
  h.core = r.core;
  h.Add({{kCrl, "http://c.test/1"}});
  ASSERT_EQ(h.Begin(r.now), GHSRV_OK);
  r.Respond(0, "");
  EXPECT_TRUE(h.answers.empty());
  EXPECT_EQ(h.unavailable.size(), 1u);
}

TEST(FetchCore, ABodyPastTheWantsBoundFailsTheUrl) {
  Rig r;
  Host h;
  h.core = r.core;
  h.Add({{kOcsp, "http://o.test/"}}, "req");
  h.wants[0].max_ocsp_bytes = 10;
  ASSERT_EQ(h.Begin(r.now), GHSRV_OK);
  r.Connect(0);
  r.Send(0, "HTTP/1.1 200 OK\r\nContent-Length: 4611686018427387904\r\n\r\n");
  EXPECT_TRUE(h.answers.empty());
  EXPECT_EQ(h.unavailable.size(), 1u);
  EXPECT_EQ(r.net.peak, 0u) << "nothing was held for a length it refused";
}

TEST(FetchCore, AnEndlessBodyIsCutAtTheBound) {
  for (bool chunked : {false, true}) {
    Rig r;
    Host h;
    h.core = r.core;
    h.Add({{kOcsp, "http://o.test/"}}, "req");
    h.wants[0].max_ocsp_bytes = 1000;
    ASSERT_EQ(h.Begin(r.now), GHSRV_OK);
    r.Connect(0);
    r.Send(0, chunked ? "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                      : "HTTP/1.0 200 OK\r\n\r\n");
    for (int i = 0; i < 100 && !r.net.conns[0]->closed; i++) {
      if (chunked) {
        r.Send(0, "64\r\n" + std::string(100, 'x') + "\r\n");
      } else {
        r.Send(0, std::string(100, 'x'));
      }
    }
    EXPECT_TRUE(r.net.conns[0]->closed) << chunked;
    EXPECT_TRUE(h.answers.empty());
    EXPECT_LE(r.net.peak, 1000u);
  }
}

TEST(FetchCore, AHeaderThatNeverEndsIsCut) {
  Rig r;
  Host h;
  h.core = r.core;
  h.Add({{kCrl, "http://c.test/1"}});
  ASSERT_EQ(h.Begin(r.now), GHSRV_OK);
  r.Connect(0);
  r.Send(0, "HTTP/1.1 200 OK\r\n");
  for (int i = 0; i < 1000 && !r.net.conns[0]->closed; i++) {
    r.Send(0, "X-Filler: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n");
  }
  EXPECT_TRUE(r.net.conns[0]->closed);
  EXPECT_EQ(r.net.peak, 0u);
}

TEST(FetchCore, TheBytesInFlightAreChargedAndBounded) {
  Rig r([](GHSRV_FetchConfig & c) {
    c.limits.revocation_max_bytes_in_flight = 4096;
    c.limits.revocation_max_crl_bytes = 4096;
  });
  Host h;
  h.core = r.core;
  h.Add({{kCrl, "http://c.test/1"}});
  ASSERT_EQ(h.Begin(r.now), GHSRV_OK);
  r.Connect(0);
  r.Send(0, "HTTP/1.1 200 OK\r\nContent-Length: 3000\r\n\r\n" +
      std::string(3000, 'x'));
  EXPECT_GE(r.net.peak, 3000u) << "[check: fetch-bytes-uncounted]";
  ASSERT_EQ(h.answers.size(), 1u);
  EXPECT_EQ(r.net.charged, 0u);
  // A budget that refuses growth fails the URL.
  Rig r2;
  r2.net.charge_limit = 100;
  Host g;
  g.core = r2.core;
  g.Add({{kCrl, "http://c.test/1"}});
  ASSERT_EQ(g.Begin(r2.now), GHSRV_OK);
  r2.Respond(0, std::string(500, 'x'));
  EXPECT_TRUE(g.answers.empty());
  EXPECT_EQ(g.unavailable.size(), 1u);
}

TEST(FetchCore, APressedBudgetQueuesUntilItEases) {
  Rig r;
  r.net.pressed = true;
  Host h;
  h.core = r.core;
  h.Add({{kCrl, "http://c.test/1"}});
  ASSERT_EQ(h.Begin(r.now), GHSRV_OK);
  EXPECT_EQ(r.net.conns.size(), 0u);
  EXPECT_EQ(ghsrv_fetch_stats(r.core).queued, 1u);
  r.net.pressed = false;
  r.Advance(10);
  EXPECT_EQ(r.net.conns.size(), 1u);
}

TEST(FetchCore, ANotFetchableUrlIsNeverDialed) {
  Rig r;
  Host h;
  h.core = r.core;
  h.Add({{kCrl, "ldap://c.test/x"}, {kCrl, "https://c.test/x"},
      {kCrl, "http://c.test/x", 0}});
  ASSERT_EQ(h.Begin(r.now), GHSRV_OK);
  EXPECT_EQ(r.net.conns.size(), 0u) << "[check: fetch-nonfetchable]";
  EXPECT_EQ(h.unavailable.size(), 1u);
  EXPECT_EQ(h.resumes, 1);
}

TEST(FetchCore, AControlCharacterInAUrlIsNeverSent) {
  Rig r;
  Host h;
  h.core = r.core;
  h.Add({{kCrl, "http://c.test/x\r\nHost: evil"}, {kCrl, "http://c.test/\x80"}});
  ASSERT_EQ(h.Begin(r.now), GHSRV_OK);
  EXPECT_EQ(r.net.conns.size(), 0u);
  EXPECT_EQ(h.resumes, 1);
}

TEST(FetchCore, TheCallbackRefusesAUrl) {
  Rig r;
  Host h;
  h.core = r.core;
  h.allow = [](const std::string & host, unsigned) {
    return host.find("private") == std::string::npos;
  };
  h.Add({{kCrl, "http://private.test/x"}, {kCrl, "http://public.test/x"}});
  ASSERT_EQ(h.Begin(r.now), GHSRV_OK);
  ASSERT_EQ(r.net.conns.size(), 1u);
  EXPECT_EQ(r.net.conns[0]->host, "public.test");
}

TEST(FetchCore, ADialThatFailsMovesOn) {
  Rig r;
  r.net.refuse_open = true;
  Host h;
  h.core = r.core;
  h.Add({{kCrl, "http://c.test/1"}, {kCrl, "http://c.test/2"}});
  ASSERT_EQ(h.Begin(r.now), GHSRV_OK);
  EXPECT_EQ(h.unavailable.size(), 1u);
  EXPECT_EQ(h.resumes, 1);
  // And one that fails after it began.
  Rig r2;
  Host g;
  g.core = r2.core;
  g.Add({{kCrl, "http://c.test/1"}, {kCrl, "http://c.test/2"}});
  ASSERT_EQ(g.Begin(r2.now), GHSRV_OK);
  ghsrv_fetch_failed(r2.core, r2.now, r2.net.conns[0]->token);
  EXPECT_EQ(r2.net.conns.size(), 2u);
}

TEST(FetchCore, TheAnswerIsTheSameInAnyPiecing) {
  const std::string body = "0123456789";
  for (size_t piece : {1u, 2u, 3u, 5u, 1000u}) {
    Rig r;
    Host h;
    h.core = r.core;
    h.Add({{kCrl, "http://c.test/1"}});
    ASSERT_EQ(h.Begin(r.now), GHSRV_OK);
    r.Connect(0);
    r.Send(0, "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n" + body, piece);
    ASSERT_EQ(h.answers.size(), 1u) << piece;
    EXPECT_EQ(h.answers[0].second, body);
  }
}

TEST(FetchCore, ACloseDelimitedBodyEndsWithTheConnection) {
  Rig r;
  Host h;
  h.core = r.core;
  h.Add({{kCrl, "http://c.test/1"}});
  ASSERT_EQ(h.Begin(r.now), GHSRV_OK);
  r.Connect(0);
  r.Send(0, "HTTP/1.0 200 OK\r\n\r\nabc");
  EXPECT_TRUE(h.answers.empty());
  ghsrv_fetch_eof(r.core, r.now, r.net.conns[0]->token);
  ASSERT_EQ(h.answers.size(), 1u);
  EXPECT_EQ(h.answers[0].second, "abc");
}

TEST(FetchCore, AShortBodyFailsTheUrl) {
  Rig r;
  Host h;
  h.core = r.core;
  h.Add({{kCrl, "http://c.test/1"}});
  ASSERT_EQ(h.Begin(r.now), GHSRV_OK);
  r.Connect(0);
  r.Send(0, "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc");
  ghsrv_fetch_eof(r.core, r.now, r.net.conns[0]->token);
  EXPECT_TRUE(h.answers.empty());
  EXPECT_EQ(h.unavailable.size(), 1u);
}

TEST(FetchCore, ASharedAnswerRefusedForItsSizeMakesThatWantUnavailable) {
  Rig r;
  Host h;
  h.core = r.core;
  h.refuse_answers = true;
  h.Add({{kCrl, "http://c.test/1"}});
  ASSERT_EQ(h.Begin(r.now), GHSRV_OK);
  r.Respond(0, "abc");
  EXPECT_EQ(h.unavailable.size(), 1u);
  EXPECT_EQ(h.resumes, 1);
}

TEST(FetchCore, ASuspensionWithNothingOpenResumesAtOnce) {
  Rig r;
  Host h;
  h.core = r.core;
  h.Add({{kCrl, "http://c.test/1"}});
  h.wants[0].state = GTLS_FETCH_ANSWERED;
  ASSERT_EQ(h.Begin(r.now), GHSRV_OK);
  EXPECT_EQ(h.resumes, 1);
  EXPECT_EQ(r.net.conns.size(), 0u);
}

TEST(FetchCore, DestroyWithWorkInFlightLeavesNothing) {
  auto r = std::make_unique<Rig>();
  Host h, g;
  h.core = g.core = r->core;
  h.Add({{kCrl, "http://c.test/1"}});
  g.Add({{kCrl, "http://c.test/2"}});
  ASSERT_EQ(h.Begin(r->now), GHSRV_OK);
  ASSERT_EQ(g.Begin(r->now), GHSRV_OK);
  r->Connect(0);
  r->Send(0, "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nabc");
  r.reset();
  EXPECT_EQ(h.slot, nullptr);
}

// Every allocation in turn refused: a defined outcome, nothing left open,
// nothing leaked.
TEST(FetchCore, AnAllocationThatFailsLeavesNoWantOpen) {
  bool whole = false;
  for (long fail = 0; fail < 200 && !whole; fail++) {
    Rig r;
    r.a.fail_at = static_cast<long>(r.a.allocations.load()) + fail;
    r.a.sticky = false;
    Host h;
    h.core = r.core;
    h.Add({{kOcsp, "http://o.test/"}, {kCrl, "http://c.test/x"}}, "req");
    h.Add({{kCrl, "http://c.test/x"}});
    GHSRV_Result b = h.Begin(r.now);
    if (b == GHSRV_OK) {
      for (size_t i = 0; i < r.net.conns.size(); i++) {
        if (!r.net.conns[i]->closed) {
          r.Respond(i, "answer");
        }
      }
    }
    r.a.fail_at = -1;
    r.Advance(10000);
    EXPECT_EQ(h.resumes, 1) << "fail=" << fail;
    EXPECT_EQ(h.open_at_resume, 0u) << "fail=" << fail
        << " [check: fetch-oom-left-open]";
    EXPECT_EQ(ghsrv_fetch_stats(r.core).in_flight, 0u);
    whole = b == GHSRV_OK && h.answers.size() == 2u;
  }
  EXPECT_TRUE(whole) << "a run with no refusal is the control";
}

// Random responders, random cuts, random cancels and time: whatever happens,
// nothing is delivered to a canceled suspension, and when all is over the
// bytes, the connections and the allocations are back to zero.
TEST(FetchCore, AnyScriptAnyCancelLeavesNothingBehind) {
  for (uint32_t seed = 1; seed <= 300; seed++) {
    uint32_t x = seed * 2654435761u + 12345u;
    auto rnd = [&](uint32_t n) {
      x = x * 1664525u + 1013904223u;
      return (x >> 8) % n;
    };
    Rig r([&](GHSRV_FetchConfig & c) {
      c.limits.revocation_max_fetches_per_loop = 1 + rnd(4);
    });
    const size_t nhost = 2 + rnd(6);
    std::vector<std::unique_ptr<Host>> hs;
    std::vector<bool> canceled(nhost, false);
    for (size_t i = 0; i < nhost; i++) {
      hs.push_back(std::make_unique<Host>());
      Host & h = *hs.back();
      h.core = r.core;
      const size_t nw = 1 + rnd(2);
      for (size_t k = 0; k < nw; k++) {
        std::vector<Url> u;
        for (uint32_t j = 0, n = 1 + rnd(3); j < n; j++) {
          u.push_back({kCrl, "http://c.test/" + std::to_string(rnd(4))});
        }
        h.Add(u);
      }
      h.on_answer = [&canceled, i](Host &, size_t) {
        EXPECT_FALSE(canceled[i]) << "an answer after a cancel";
      };
      h.on_resume = [&canceled, i](Host &) {
        EXPECT_FALSE(canceled[i]) << "a resume after a cancel";
      };
      ASSERT_EQ(h.Begin(r.now), GHSRV_OK);
    }
    for (int step = 0; step < 40; step++) {
      switch (rnd(6)) {
      case 0:
      case 1:
        if (!r.net.conns.empty()) {
          const size_t c = rnd(static_cast<uint32_t>(r.net.conns.size()));
          if (!r.net.conns[c]->closed) {
            r.Connect(c);
            r.Send(c, "HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nabcdef",
                1 + rnd(9));
          }
        }
        break;
      case 2:
        if (!r.net.conns.empty()) {
          const size_t c = rnd(static_cast<uint32_t>(r.net.conns.size()));
          if (!r.net.conns[c]->closed) {
            r.Connect(c);
            r.Send(c, "HTTP/1.1 200 OK\r\nContent-Length: 600\r\n\r\npart");
          }
        }
        break;
      case 3: {
        const size_t i = rnd(static_cast<uint32_t>(nhost));
        canceled[i] = true;
        ghsrv_fetch_cancel(r.core, r.now, &hs[i]->slot);
        break;
      }
      case 4:
        r.Advance(rnd(3000));
        break;
      case 5:
        if (!r.net.conns.empty()) {
          const size_t c = rnd(static_cast<uint32_t>(r.net.conns.size()));
          if (!r.net.conns[c]->closed) {
            ghsrv_fetch_eof(r.core, r.now, r.net.conns[c]->token);
          }
        }
        break;
      }
    }
    for (size_t i = 0; i < nhost; i++) {
      canceled[i] = true;
      ghsrv_fetch_cancel(r.core, r.now, &hs[i]->slot);
    }
    EXPECT_EQ(ghsrv_fetch_stats(r.core).in_flight, 0u) << seed;
    EXPECT_EQ(ghsrv_fetch_stats(r.core).queued, 0u) << seed;
    EXPECT_EQ(ghsrv_fetch_stats(r.core).suspensions, 0u) << seed;
    EXPECT_EQ(r.net.open_now(), 0u) << seed;
    EXPECT_EQ(r.net.charged, 0u) << seed;
  }
}

// ------------------------------------------------------------ published flaws
// Each test below is the sequence one published flaw in another
// implementation's revocation fetcher needed, run against this one.

// CVE-2026-118374: a responder that never stops sending.
TEST(FetchCore, Cve2026_118374_AnEndlessResponseIsBounded) {
  Rig r;
  Host h;
  h.core = r.core;
  h.Add({{kOcsp, "http://o.test/"}}, "req");
  h.wants[0].max_ocsp_bytes = 4096;
  ASSERT_EQ(h.Begin(r.now), GHSRV_OK);
  r.Connect(0);
  r.Send(0, "HTTP/1.1 200 OK\r\nContent-Length: 9223372036854775807\r\n\r\n");
  for (int i = 0; i < 4000 && !r.net.conns[0]->closed; i++) {
    r.Send(0, std::string(1024, 'z'));
  }
  EXPECT_TRUE(r.net.conns[0]->closed);
  EXPECT_TRUE(h.answers.empty());
  EXPECT_LE(r.net.peak, 4096u);
}

// CVE-2026-118766 and CVE-2026-70667: a redirect to a host the attacker
// picks, and the name that resolves differently the second time.
TEST(FetchCore, Cve2026_118766_AndCve2026_70667_ARedirectIsNeverFollowed) {
  for (const char * loc : {"http://169.254.169.254/latest/meta-data/",
           "http://127.0.0.1:9/", "http://rebind.test/", "//internal/x",
           "/relative"}) {
    Rig r;
    Host h;
    h.core = r.core;
    h.Add({{kCrl, "http://c.test/1"}});
    ASSERT_EQ(h.Begin(r.now), GHSRV_OK);
    r.Connect(0);
    r.Send(0, std::string("HTTP/1.1 302 Found\r\nLocation: ") + loc +
              "\r\nContent-Length: 3\r\n\r\nabc");
    EXPECT_EQ(r.net.conns.size(), 1u) << loc << " [check: fetch-redirect-followed]";
    EXPECT_EQ(h.unavailable.size(), 1u) << loc;
    EXPECT_EQ(ghsrv_fetch_stats(r.core).dials, 1u) << loc;
  }
}

// CVE-2026-118371, CVE-2026-118372 and CVE-2026-42327: octets in a URL that
// end a line, start a field, or are not ASCII.
TEST(FetchCore, Cve2026_118371_118372_42327_NoOctetOfAUrlReachesTheWire) {
  const std::vector<std::string> urls = {
      "http://c.test/a\r\nX-Injected: 1", "http://c.test/a\nX: 1",
      "http://c.test/a\rX: 1", std::string("http://c.test/a\0b", 17),
      "http://c.test/a b", "http://c.test/\x80", "http://c.test/\xc3\xa9",
      "http://c.test/a\tb", "http://c.test/a\x7f", "http://c.test/#frag",
      "http://c.test\r\nHost: evil/", "http://u@evil.test@c.test/",
      "http://c.test\\@evil.test/"};
  for (const std::string & u : urls) {
    Rig r;
    Host h;
    h.core = r.core;
    h.Add({{kCrl, u}});
    ASSERT_EQ(h.Begin(r.now), GHSRV_OK);
    EXPECT_EQ(r.net.conns.size(), 0u) << u;
    EXPECT_EQ(h.resumes, 1) << u;
  }
}

// CVE-2026-118373 and CVE-2026-103884: an https: URL sent in the clear, and
// a scheme that reads a file or another service.
TEST(FetchCore, Cve2026_118373_And_103884_OnlyHttpIsEverDialed) {
  Rig r;
  Host h;
  h.core = r.core;
  h.Add({{kCrl, "https://c.test/x"}, {kCrl, "HTTPS://c.test/x"},
      {kCrl, "file:///etc/passwd"}, {kCrl, "/etc/passwd"},
      {kCrl, "//c.test/x"}, {kCrl, "ldap://c.test/cn=x"},
      {kCrl, "ftp://c.test/x"}, {kCrl, "gopher://c.test/"},
      {kCrl, "c.test/x"}});
  ASSERT_EQ(h.Begin(r.now), GHSRV_OK);
  EXPECT_EQ(r.net.conns.size(), 0u);
  EXPECT_EQ(h.unavailable.size(), 1u);
}

// CVE-2026-55162 and CVE-2026-123552: a URL the callback refuses (an
// internal address) is not dialed, and a refused URL does not stop the next.
TEST(FetchCore, Cve2026_55162_And_123552_TheAllowCallbackIsAsked) {
  Rig r;
  Host h;
  h.core = r.core;
  h.allow = [](const std::string & host, unsigned) {
    return host.find("internal") == std::string::npos ? 1 : 0;
  };
  h.Add({{kCrl, "http://internal.test/ca.crl"},
      {kCrl, "http://public.test/ca.crl"}});
  ASSERT_EQ(h.Begin(r.now), GHSRV_OK);
  ASSERT_EQ(r.net.conns.size(), 1u);
  EXPECT_EQ(r.net.conns[0]->host, "public.test");
}

// CVE-2026-147428: a responder that holds the connection open without a
// byte must not hold the handshake.
TEST(FetchCore, Cve2026_147428_ASilentResponderCannotHoldTheHandshake) {
  Rig r;
  Host h;
  h.core = r.core;
  h.Add({{kCrl, "http://c.test/1"}});
  ASSERT_EQ(h.Begin(r.now), GHSRV_OK);
  r.Connect(0);
  r.Advance(2000);
  EXPECT_EQ(h.resumes, 1);
  EXPECT_TRUE(r.net.conns[0]->closed);
  // And one that is never even connected to.
  Rig r2;
  Host h2;
  h2.core = r2.core;
  h2.Add({{kCrl, "http://c.test/1"}});
  ASSERT_EQ(h2.Begin(r2.now), GHSRV_OK);
  r2.Advance(2000);
  EXPECT_EQ(h2.resumes, 1);
}

void PutEnvironment(const char * name, const char * value) {
#ifdef _WIN32
  ASSERT_EQ(_putenv_s(name, value ? value : ""), 0); // "" takes it out
#else
  ASSERT_EQ(value ? setenv(name, value, 1) : unsetenv(name), 0);
#endif
}

// The fetcher has no proxy, no pool and no TLS: a proxy named in the
// environment is not dialed, the name in the URL is, and what is sent is
// plain HTTP/1.1 with the connection closed after one exchange.
TEST(FetchCore, TheEnvironmentIsNeverConsulted) {
  PutEnvironment("http_proxy", "http://proxy.test:3128");
  PutEnvironment("HTTP_PROXY", "http://proxy.test:3128");
  PutEnvironment("all_proxy", "http://proxy.test:3128");
  Rig r;
  Host h;
  h.core = r.core;
  h.Add({{kCrl, "http://c.test:8081/ca.crl"}});
  ASSERT_EQ(h.Begin(r.now), GHSRV_OK);
  ASSERT_EQ(r.net.conns.size(), 1u);
  EXPECT_EQ(r.net.conns[0]->host, "c.test") << "[check: fetch-proxy-env]";
  EXPECT_EQ(r.net.conns[0]->port, 8081);
  r.Connect(0);
  const std::string & w = r.net.conns[0]->written;
  EXPECT_EQ(w.compare(0, 18, "GET /ca.crl HTTP/1"), 0) << w;
  EXPECT_NE(w.find("Connection: close\r\n"), std::string::npos);
  EXPECT_EQ(w.find("Proxy"), std::string::npos);
  PutEnvironment("http_proxy", nullptr);
  PutEnvironment("HTTP_PROXY", nullptr);
  PutEnvironment("all_proxy", nullptr);
}

// No TLS is offered: an https: URL is refused by the reader, and what is
// written on a dialed connection starts as plain text, never a TLS record.
TEST(FetchCore, NoTlsIsOffered) {
  Rig r;
  Host h;
  h.core = r.core;
  h.Add({{kCrl, "https://c.test/x"}, {kCrl, "http://c.test:443/x"}});
  ASSERT_EQ(h.Begin(r.now), GHSRV_OK);
  ASSERT_EQ(r.net.conns.size(), 1u);
  EXPECT_EQ(r.net.conns[0]->port, 443)
      << "the https: URL was skipped and port 443 is still text "
         "[check: fetch-tls-offered]";
  r.Connect(0);
  ASSERT_FALSE(r.net.conns[0]->written.empty());
  EXPECT_EQ(r.net.conns[0]->written[0], 'G');
}

// ------------------------------------------------------------ where a fetch goes

TEST(FetchCore, TheAllowCallbackIsGivenTheParsedHostAndPort) {
  Rig r;
  Host h;
  h.core = r.core;
  std::vector<std::pair<std::string, unsigned>> asked;
  h.allow = [&](const std::string & host, unsigned port) {
    asked.emplace_back(host, port);
    return 1;
  };
  h.Add({{kCrl, "http://crl.test:8081/some/path?q=1"},
      {kCrl, "HTTP://Other.Test/x"}, {kCrl, "http://[2606:4700::1111]:81/y"},
      {kCrl, "http://93.184.216.34/z"}});
  ASSERT_EQ(h.Begin(r.now), GHSRV_OK);
  // The first URL is asked about and dialed; fail each in turn to reach the
  // others.
  for (size_t i = 0; i < 3; i++) {
    ASSERT_EQ(r.net.conns.size(), i + 1);
    r.Respond(i, "", 404);
  }
  ASSERT_EQ(asked.size(), 4u) << "[check: fetch-allow-ignored]";
  EXPECT_EQ(asked[0].first, "crl.test") << "[check: fetch-allow-url-text]";
  EXPECT_EQ(asked[0].second, 8081u);
  EXPECT_EQ(asked[1].first, "Other.Test");
  EXPECT_EQ(asked[1].second, 80u);
  EXPECT_EQ(asked[2].first, "2606:4700::1111") << "no brackets";
  EXPECT_EQ(asked[2].second, 81u);
  EXPECT_EQ(asked[3].first, "93.184.216.34");
  EXPECT_TRUE(r.net.conns[2]->ipv6);
  EXPECT_FALSE(r.net.conns[0]->ipv6);
  EXPECT_EQ(r.net.conns[2]->host, "2606:4700::1111");
}

// A literal address is judged by the address it is, whatever it is spelled
// like; a name is the dialer's.
TEST(FetchCore, AnAddressLiteralTheDefaultPolicyRefusesIsNeverDialed) {
  for (const char * url : {"http://127.0.0.1/", "http://127.255.1.2:6379/x",
           "http://[::1]/", "http://[::ffff:127.0.0.1]/",
           "http://[::ffff:7f00:1]:80/", "http://169.254.169.254/latest/meta-data/",
           "http://[::ffff:169.254.169.254]/", "http://[fd00:ec2::254]/",
           "http://10.0.0.1/", "http://192.168.1.1:8080/",
           "http://172.16.0.1/", "http://172.31.255.255/", "http://100.64.0.1/",
           "http://0.0.0.0/", "http://[::]/", "http://[fe80::1]/",
           "http://[fd12:3456::1]/", "http://224.0.0.1/",
           "http://255.255.255.255/", "http://240.0.0.1/",
           "http://[64:ff9b::7f00:1]/", "http://[2002:7f00:1::]/",
           "http://[::127.0.0.1]/", "http://192.0.2.7/"}) {
    Rig r;
    Host h;
    h.core = r.core;
    h.Add({{kCrl, url}});
    ASSERT_EQ(h.Begin(r.now), GHSRV_OK);
    EXPECT_EQ(r.net.conns.size(), 0u) << url << " [check: fetch-literal-unchecked]";
    EXPECT_EQ(ghsrv_fetch_stats(r.core).dials, 0u) << url;
    EXPECT_EQ(h.unavailable.size(), 1u) << url;
    EXPECT_EQ(h.resumes, 1) << url;
  }
}

TEST(FetchCore, AnAddressLiteralThatIsPublicIsDialedAsItIs) {
  Rig r;
  Host h;
  h.core = r.core;
  h.Add({{kCrl, "http://93.184.216.34:8080/x"}});
  ASSERT_EQ(h.Begin(r.now), GHSRV_OK);
  ASSERT_EQ(r.net.conns.size(), 1u);
  EXPECT_EQ(r.net.conns[0]->host, "93.184.216.34");
  EXPECT_FALSE(r.net.conns[0]->ipv6);
  EXPECT_EQ(r.net.conns[0]->port, 8080);
  Rig r6;
  Host g;
  g.core = r6.core;
  g.Add({{kCrl, "http://[2606:4700::1111]/x"}});
  ASSERT_EQ(g.Begin(r6.now), GHSRV_OK);
  ASSERT_EQ(r6.net.conns.size(), 1u);
  EXPECT_TRUE(r6.net.conns[0]->ipv6);
  EXPECT_EQ(r6.net.conns[0]->host, "2606:4700::1111");
}

TEST(FetchCore, ARefusedLiteralMovesOnToTheNextUrl) {
  Rig r;
  Host h;
  h.core = r.core;
  h.Add({{kCrl, "http://127.0.0.1/x"}, {kCrl, "http://[::1]/x"},
      {kCrl, "http://public.test/x"}});
  ASSERT_EQ(h.Begin(r.now), GHSRV_OK);
  ASSERT_EQ(r.net.conns.size(), 1u);
  EXPECT_EQ(r.net.conns[0]->host, "public.test");
}

TEST(FetchCore, ThePolicyTheCoreWasMadeWithIsTheOneApplied) {
  Rig r([](GHSRV_FetchConfig & c) {
    c.address_policy.allow = GHSRV_ADDR_PRIVATE | GHSRV_ADDR_LOOPBACK;
  });
  Host h;
  h.core = r.core;
  h.Add({{kCrl, "http://10.1.2.3/x"}, {kCrl, "http://127.0.0.1:81/x"}});
  ASSERT_EQ(h.Begin(r.now), GHSRV_OK);
  ASSERT_EQ(r.net.conns.size(), 1u) << "[check: fetch-policy-ignored]";
  EXPECT_EQ(r.net.conns[0]->host, "10.1.2.3");
  r.Respond(0, "", 404);
  ASSERT_EQ(r.net.conns.size(), 2u);
  EXPECT_EQ(r.net.conns[1]->host, "127.0.0.1");
  // Metadata is a class of its own: private and loopback do not allow it.
  Host g;
  g.core = r.core;
  g.Add({{kCrl, "http://169.254.169.254/x"}, {kCrl, "http://100.100.100.200/"}});
  ASSERT_EQ(g.Begin(r.now), GHSRV_OK);
  EXPECT_EQ(r.net.conns.size(), 2u);
  EXPECT_EQ(g.unavailable.size(), 1u);
  Rig everything([](GHSRV_FetchConfig & c) {
    c.address_policy.allow = GHSRV_ADDR_ALL;
  });
  Host a;
  a.core = everything.core;
  a.Add({{kCrl, "http://169.254.169.254/x"}});
  ASSERT_EQ(a.Begin(everything.now), GHSRV_OK);
  EXPECT_EQ(everything.net.conns.size(), 1u);
}

// The dialer is where a name meets an address. The core offers the policy it
// was made with for each address the dialer resolves to; this port is a
// stand-in resolver that uses it as the contract says.
struct Resolving {
  std::vector<std::pair<std::string, std::vector<std::string>>> table;
  std::vector<std::string> refused, connected;
  GHSRV_Fetch ** core = nullptr;
};
Resolving * g_resolving = nullptr;
GHSRV_Result ResolvingOpen(void * ctx, const char * host, size_t n, int ipv6,
    uint16_t port, GHSRV_FetchConn token, void ** handle) {
  Resolving * rs = g_resolving;
  const std::string name(host, n);
  std::vector<std::string> addrs;
  if (ipv6 || name.find_first_not_of("0123456789.") == std::string::npos) {
    addrs.push_back(name);
  } else {
    for (auto & e : rs->table) {
      if (e.first == name) {
        addrs = e.second;
      }
    }
  }
  for (const std::string & a : addrs) {
    uint8_t b[16];
    int fam = a.find(':') != std::string::npos ? 6 : 4;
    const int ok = fam == 6 ? ghsrv_fetch_parse_ipv6(a.data(), a.size(), b)
                            : ghsrv_fetch_parse_ipv4(a.data(), a.size(), b);
    if (!ok || !ghsrv_fetch_address_allowed(*rs->core, fam, b)) {
      rs->refused.push_back(name + "=" + a);
      return GHSRV_ERR_IO;     // one refused address refuses the name
    }
  }
  rs->connected.push_back(name);
  return PortOpen(ctx, host, n, ipv6, port, token, handle);
}

TEST(FetchCore, ANameThatResolvesToAForbiddenAddressIsRefusedByTheDialersCheck) {
  Resolving rs;
  rs.table = {{"rebind.test", {"127.0.0.1"}},
      {"mapped.test", {"::ffff:10.0.0.1"}},
      {"meta.test", {"169.254.169.254"}},
      {"mixed.test", {"93.184.216.34", "192.168.0.9"}},
      {"public.test", {"93.184.216.34", "2606:4700::1111"}}};
  Rig r([&](GHSRV_FetchConfig & c) { c.ports.open = ResolvingOpen; });
  rs.core = &r.core;
  g_resolving = &rs;
  Host h;
  h.core = r.core;
  h.Add({{kCrl, "http://rebind.test/x"}, {kCrl, "http://mapped.test/x"},
      {kCrl, "http://meta.test/x"}, {kCrl, "http://mixed.test/x"},
      {kCrl, "http://public.test/x"}});
  // Each refused dial fails its URL and the next is tried, at once.
  ASSERT_EQ(h.Begin(r.now), GHSRV_OK);
  EXPECT_EQ(rs.refused.size(), 4u);
  ASSERT_EQ(rs.connected.size(), 1u);
  EXPECT_EQ(rs.connected[0], "public.test");
  ASSERT_EQ(r.net.conns.size(), 1u);
  EXPECT_EQ(r.net.conns[0]->host, "public.test");
}

TEST(FetchCore, TheAddressCheckAnswersFromTheCoresPolicy) {
  Rig deny;
  uint8_t loop[4] = {127, 0, 0, 1};
  uint8_t pub[4] = {93, 184, 216, 34};
  EXPECT_EQ(ghsrv_fetch_address_allowed(deny.core, 4, loop), 0)
      << "[check: fetch-address-check-open]";
  EXPECT_EQ(ghsrv_fetch_address_allowed(deny.core, 4, pub), 1);
  EXPECT_EQ(ghsrv_fetch_address_allowed(nullptr, 4, pub), 0);
  Rig allow([](GHSRV_FetchConfig & c) {
    c.address_policy.allow = GHSRV_ADDR_LOOPBACK;
  });
  EXPECT_EQ(ghsrv_fetch_address_allowed(allow.core, 4, loop), 1);
}

// ------------------------------------------------------------- review round 1

// The clock a cancel admits what was waiting on is the caller's, not zero:
// a want that took a freed slot with a clock of zero was failed at the next
// tick, having been given a deadline in 1970.
TEST(FetchCore, ACancelAdmitsWhatWaitedOnTheCallersClock) {
  Rig r([](GHSRV_FetchConfig & c) {
    c.limits.revocation_max_fetches_per_loop = 1;
    c.timeouts.revocation_fetch_ms = 600000;
  });
  Host a, b;
  a.core = b.core = r.core;
  a.Add({{kCrl, "http://a.test/x"}});
  b.Add({{kCrl, "http://b.test/x"}});
  ASSERT_EQ(a.Begin(r.now), GHSRV_OK);
  ASSERT_EQ(b.Begin(r.now), GHSRV_OK);
  ASSERT_EQ(r.net.conns.size(), 1u);
  r.now += 100500;
  ghsrv_fetch_cancel(r.core, r.now, &a.slot);
  ASSERT_EQ(r.net.conns.size(), 2u);
  EXPECT_EQ(ghsrv_fetch_next_deadline(r.core), r.now + 2000)
      << "[check: fetch-cancel-clock-zero]";
  r.Advance(1);
  EXPECT_EQ(b.unavailable.size(), 0u);
  EXPECT_FALSE(r.net.conns[1]->closed);
  r.Advance(2000);
  EXPECT_EQ(b.unavailable.size(), 1u);
}

// A call given an earlier time than one before it is run at the later: the
// lists of deadlines are appended to and stay in order.
TEST(FetchCore, TimeNeverRunsBackward) {
  Rig r([](GHSRV_FetchConfig & c) {
    c.timeouts.revocation_fetch_ms = 600000;
  });
  Host a, b;
  a.core = b.core = r.core;
  a.Add({{kCrl, "http://a.test/x"}});
  b.Add({{kCrl, "http://b.test/x"}});
  ASSERT_EQ(a.Begin(5000), GHSRV_OK);
  ASSERT_EQ(b.Begin(1000), GHSRV_OK);
  ghsrv_fetch_cancel(r.core, 0, &a.slot);
  EXPECT_EQ(ghsrv_fetch_next_deadline(r.core), 5000u + 2000u)
      << "[check: fetch-clock-backward]";
}

// A cancel is the end of its suspension before it is anything else: what a
// freed slot admits is never one of its own wants, and its host hears
// nothing.
TEST(FetchCore, ACancelNeverAdmitsOrAnswersTheSuspensionItEnds) {
  Rig r([](GHSRV_FetchConfig & c) {
    c.limits.revocation_max_fetches_per_loop = 1;
  });
  Host a;
  a.core = r.core;
  a.Add({{kCrl, "http://a.test/0"}});
  a.Add({{kCrl, "http://a.test/1"}});
  ASSERT_EQ(a.Begin(r.now), GHSRV_OK);
  ASSERT_EQ(r.net.conns.size(), 1u);
  ASSERT_EQ(ghsrv_fetch_stats(r.core).queued, 1u);
  ghsrv_fetch_cancel(r.core, r.now, &a.slot);
  EXPECT_EQ(r.net.conns.size(), 1u) << "[check: fetch-cancel-admits-own]";
  EXPECT_EQ(r.net.open_now(), 0u);
  EXPECT_EQ(a.unavailable.size(), 0u);
  EXPECT_EQ(a.answers.size(), 0u);
  EXPECT_EQ(a.resumes, 0);
  EXPECT_EQ(ghsrv_fetch_stats(r.core).queued, 0u);
  EXPECT_EQ(ghsrv_fetch_stats(r.core).in_flight, 0u);
}

// A callback that takes every waiter of the fetch being delivered away must
// not free it under the delivery, and nothing is admitted until the
// delivery has ended.
TEST(FetchCore, ADeliveryWhoseWaitersAreAllCanceledIsNotFreedUnderIt) {
  Rig r([](GHSRV_FetchConfig & c) {
    c.limits.revocation_max_fetches_per_loop = 1;
  });
  Host a, b, q;
  a.core = b.core = q.core = r.core;
  a.Add({{kCrl, "http://c.test/x"}});
  b.Add({{kCrl, "http://c.test/x"}});
  q.Add({{kCrl, "http://q.test/x"}});
  ASSERT_EQ(a.Begin(r.now), GHSRV_OK);
  ASSERT_EQ(b.Begin(r.now), GHSRV_OK);
  ASSERT_EQ(q.Begin(r.now), GHSRV_OK);
  ASSERT_EQ(r.net.conns.size(), 1u);
  size_t seen = 0;
  // b is served first (newest first); it cancels both.
  b.on_answer = [&](Host &, size_t) {
    ghsrv_fetch_cancel(r.core, r.now, &a.slot);
    ghsrv_fetch_cancel(r.core, r.now, &b.slot);
    seen = r.net.conns.size();
    EXPECT_EQ(ghsrv_fetch_stats(r.core).in_flight, 0u)
        << "[check: fetch-waiter-freed]";
    EXPECT_EQ(seen, 1u) << "nothing is admitted until the delivery has ended";
  };
  r.Respond(0, "x");
  EXPECT_EQ(r.net.conns.size(), 2u) << "q is admitted once the delivery ends";
  EXPECT_EQ(a.answers.size(), 0u);
}

// The port may say a connection is up, or has failed, from inside open():
// a dial that completes at once. The core finishes the open first.
TEST(FetchCore, AFailureReportedInsideOpenIsNotAUseAfterFree) {
  Rig r;
  bool once = true;
  r.net.in_open = [&](Conn * c) {
    if (once) {
      once = false;
      ghsrv_fetch_failed(r.core, r.now, c->token);
    }
  };
  Host h;
  h.core = r.core;
  h.Add({{kCrl, "http://c.test/1"}, {kCrl, "http://c.test/2"}});
  ASSERT_EQ(h.Begin(r.now), GHSRV_OK);
  ASSERT_EQ(r.net.conns.size(), 2u) << "the next URL is tried [check: fetch-open-failed]";
  EXPECT_TRUE(r.net.conns[0]->closed);
  EXPECT_FALSE(r.net.conns[1]->closed);
  EXPECT_EQ(ghsrv_fetch_stats(r.core).in_flight, 1u);
}

TEST(FetchCore, AConnectReportedInsideOpenSendsTheRequestWhenOpenReturns) {
  Rig r;
  r.net.in_open = [&](Conn * c) { ghsrv_fetch_connected(r.core, r.now, c->token); };
  Host h;
  h.core = r.core;
  h.Add({{kCrl, "http://c.test/1"}});
  ASSERT_EQ(h.Begin(r.now), GHSRV_OK);
  EXPECT_NE(r.net.conns[0]->written.find("GET /1 HTTP/1.1"), std::string::npos)
      << "[check: fetch-open-connected]";
  r.Send(0, "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nx");
  EXPECT_EQ(h.answers.size(), 1u);
}

TEST(FetchCore, BytesReportedInsideOpenFailTheUrl) {
  for (int which = 0; which < 2; which++) {
    Rig r;
    bool once = true;
    r.net.in_open = [&](Conn * c) {
      if (once) {
        once = false;
        if (which == 0) {
          ghsrv_fetch_data(r.core, r.now, c->token, "HTTP/1.1 200 OK\r\n", 17);
        } else {
          ghsrv_fetch_eof(r.core, r.now, c->token);
        }
      }
    };
    Host h;
    h.core = r.core;
    h.Add({{kCrl, "http://c.test/1"}, {kCrl, "http://c.test/2"}});
    ASSERT_EQ(h.Begin(r.now), GHSRV_OK) << which;
    ASSERT_EQ(r.net.conns.size(), 2u) << which << " [check: fetch-open-bytes]";
    EXPECT_TRUE(r.net.conns[0]->closed) << which;
  }
}

// What a port reports for a connection the core has finished with finds
// nothing: the token is a number that is never given to a second fetch.
TEST(FetchCore, AnEventForAConnectionThatIsGoneIsIgnored) {
  Rig r;
  Host h;
  h.core = r.core;
  h.Add({{kCrl, "http://c.test/1"}, {kCrl, "http://c.test/2"}});
  ASSERT_EQ(h.Begin(r.now), GHSRV_OK);
  const GHSRV_FetchConn first = r.net.conns[0]->token;
  r.Connect(0);
  ghsrv_fetch_eof(r.core, r.now, first);
  ASSERT_EQ(r.net.conns.size(), 2u);
  const GHSRV_FetchConn second = r.net.conns[1]->token;
  EXPECT_NE(first.id, second.id) << "[check: fetch-conn-id-reused]";
  const std::string full = "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nx";
  ghsrv_fetch_connected(r.core, r.now, first);
  ghsrv_fetch_data(r.core, r.now, first, full.data(), full.size());
  ghsrv_fetch_eof(r.core, r.now, first);
  ghsrv_fetch_failed(r.core, r.now, first);
  EXPECT_EQ(h.answers.size(), 0u);
  EXPECT_FALSE(r.net.conns[1]->closed);
  EXPECT_EQ(r.net.conns[1]->written.size(), 0u);
  r.Respond(1, "y");
  EXPECT_EQ(h.answers.size(), 1u);
}

// Each want's URL has the whole of the URL clock from when it was attached
// to the fetch, not what the first waiter has left of it.
TEST(FetchCore, AWantThatJoinsHasItsOwnUrlClock) {
  Rig r;
  Host a, b;
  a.core = b.core = r.core;
  a.Add({{kCrl, "http://c.test/x"}});
  b.Add({{kCrl, "http://c.test/x"}});
  ASSERT_EQ(a.Begin(r.now), GHSRV_OK);
  r.Advance(1500);
  ASSERT_EQ(b.Begin(r.now), GHSRV_OK);
  EXPECT_EQ(r.net.conns.size(), 1u);
  r.Advance(500);
  EXPECT_EQ(a.unavailable.size(), 1u);
  EXPECT_EQ(b.unavailable.size(), 0u) << "[check: fetch-url-clock-shared]";
  EXPECT_FALSE(r.net.conns[0]->closed) << "b is still waiting on it";
  r.Advance(1500);
  EXPECT_EQ(b.unavailable.size(), 1u);
  EXPECT_TRUE(r.net.conns[0]->closed);
}

// A budget that is pressed is looked at again: nothing else is going to
// call back when it eases.
TEST(FetchCore, APressedBudgetIsRetriedOnTheClock) {
  Rig r;
  r.net.pressed = true;
  Host h;
  h.core = r.core;
  h.Add({{kCrl, "http://c.test/1"}});
  ASSERT_EQ(h.Begin(r.now), GHSRV_OK);
  EXPECT_EQ(r.net.conns.size(), 0u);
  const uint64_t d = ghsrv_fetch_next_deadline(r.core);
  EXPECT_LE(d, r.now + GHSRV_FETCH_RETRY_MS) << "[check: fetch-pressed-no-retry]";
  r.net.pressed = false;
  r.now = d;
  ghsrv_fetch_tick(r.core, r.now);
  EXPECT_EQ(r.net.conns.size(), 1u);
}

// One handshake does not take the whole loop: a suspension has at most
// ::GHSRV_FETCH_PER_SUSPENSION_MAX fetches of its own, and what it holds
// back does not hold back the wants of others.
TEST(FetchCore, OneSuspensionCannotTakeEveryDial) {
  Rig r;
  Host a, b;
  a.core = b.core = r.core;
  for (int i = 0; i < 10; i++) {
    a.Add({{kCrl, "http://a.test/" + std::to_string(i)}});
  }
  b.Add({{kCrl, "http://b.test/0"}});
  ASSERT_EQ(a.Begin(r.now), GHSRV_OK);
  EXPECT_EQ(r.net.conns.size(), GHSRV_FETCH_PER_SUSPENSION_MAX)
      << "[check: fetch-susp-share-unbounded]";
  ASSERT_EQ(b.Begin(r.now), GHSRV_OK);
  EXPECT_EQ(r.net.conns.size(), GHSRV_FETCH_PER_SUSPENSION_MAX + 1u)
      << "b is not behind a's held wants";
  EXPECT_EQ(r.net.conns.back()->host, "b.test");
  // One of a's ends: the next of a's, in order, is dialed.
  r.Respond(0, "x");
  ASSERT_EQ(r.net.conns.size(), GHSRV_FETCH_PER_SUSPENSION_MAX + 2u);
  EXPECT_EQ(r.net.conns.back()->host, "a.test");
  EXPECT_EQ(r.net.conns.back()->written.size(), 0u);
}

// RFC 9110 section 15.2: any number of interim responses may precede the
// final one; 101 is a switch to a protocol this client does not speak.
TEST(FetchCore, InterimResponsesAreSkippedUpToABound) {
  for (int count : {0, 1, 2, 8}) {
    Rig r;
    Host h;
    h.core = r.core;
    h.Add({{kCrl, "http://c.test/1"}});
    ASSERT_EQ(h.Begin(r.now), GHSRV_OK);
    r.Connect(0);
    std::string wire;
    const int codes[] = {100, 103, 102, 100, 103, 102, 100, 103};
    for (int i = 0; i < count; i++) {
      wire += "HTTP/1.1 " + std::to_string(codes[i]) + " X\r\n\r\n";
    }
    wire += "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nx";
    r.Send(0, wire);
    EXPECT_EQ(h.answers.size(), 1u) << count << " [check: fetch-interim-once]";
  }
  for (int count : {9, 50}) {
    Rig r;
    Host h;
    h.core = r.core;
    h.Add({{kCrl, "http://c.test/1"}});
    ASSERT_EQ(h.Begin(r.now), GHSRV_OK);
    r.Connect(0);
    std::string wire;
    for (int i = 0; i < count; i++) {
      wire += "HTTP/1.1 100 Continue\r\n\r\n";
    }
    wire += "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nx";
    r.Send(0, wire);
    EXPECT_EQ(h.answers.size(), 0u) << count << " [check: fetch-interim-unbounded]";
    EXPECT_EQ(h.unavailable.size(), 1u) << count;
  }
}

TEST(FetchCore, ASwitchToAnotherProtocolIsNotAnAnswer) {
  Rig r;
  Host h;
  h.core = r.core;
  h.Add({{kCrl, "http://c.test/1"}});
  ASSERT_EQ(h.Begin(r.now), GHSRV_OK);
  r.Connect(0);
  r.Send(0, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\n"
            "Connection: Upgrade\r\n\r\nHTTP/1.1 200 OK\r\n"
            "Content-Length: 1\r\n\r\nx");
  EXPECT_EQ(h.answers.size(), 0u);
  EXPECT_EQ(h.unavailable.size(), 1u);
}

// The bytes handed to the host are the content as the responder framed it;
// the fetcher decodes nothing, so a coding it cannot undo is a failure.
TEST(FetchCore, ACodedResponseIsNotAnAnswer) {
  struct Case { const char * field; bool ok; };
  const Case cases[] = {
    {"Content-Encoding: gzip", false},
    {"Content-Encoding: br", false},
    {"Content-Encoding: gzip, identity", false},
    {"Content-Encoding: identity", true},
    {"Content-Encoding: IDENTITY", true},
    {"Transfer-Encoding: gzip, chunked", false},
  };
  for (const Case & c : cases) {
    Rig r;
    Host h;
    h.core = r.core;
    h.Add({{kCrl, "http://c.test/1"}});
    ASSERT_EQ(h.Begin(r.now), GHSRV_OK);
    r.Connect(0);
    const bool te = std::strncmp(c.field, "Transfer", 8) == 0;
    std::string wire = "HTTP/1.1 200 OK\r\n" + std::string(c.field) + "\r\n";
    if (te) {
      wire += "\r\n1\r\nx\r\n0\r\n\r\n";
    } else {
      wire += "Content-Length: 1\r\n\r\nx";
    }
    r.Send(0, wire);
    EXPECT_EQ(h.answers.size(), c.ok ? 1u : 0u) << c.field
        << " [check: fetch-coding-ignored]";
  }
}

// What a response cut by the connection says about it. A length that was
// declared, and a chunked body, are both held to their end; a body that is
// to be ended by the connection cannot be told from one that was cut, and
// the bound and the DER parse in the handshake are what judge it.
TEST(FetchCore, WhatAConnectionEndedBodyTells) {
  {
    Rig r;  // chunked, ended between chunks
    Host h;
    h.core = r.core;
    h.Add({{kCrl, "http://c.test/1"}});
    ASSERT_EQ(h.Begin(r.now), GHSRV_OK);
    r.Connect(0);
    r.Send(0, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
              "3\r\nabc\r\n");
    ghsrv_fetch_eof(r.core, r.now, r.net.conns[0]->token);
    EXPECT_EQ(h.answers.size(), 0u);
    EXPECT_EQ(h.unavailable.size(), 1u) << "[check: fetch-chunked-cut]";
  }
  {
    Rig r;  // chunked, whole
    Host h;
    h.core = r.core;
    h.Add({{kCrl, "http://c.test/1"}});
    ASSERT_EQ(h.Begin(r.now), GHSRV_OK);
    r.Connect(0);
    r.Send(0, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
              "3\r\nabc\r\n0\r\n\r\n");
    ASSERT_EQ(h.answers.size(), 1u);
    EXPECT_EQ(h.answers[0].second, "abc");
  }
  {
    Rig r;  // close-delimited: the connection's end is the end
    Host h;
    h.core = r.core;
    h.Add({{kCrl, "http://c.test/1"}});
    ASSERT_EQ(h.Begin(r.now), GHSRV_OK);
    r.Connect(0);
    r.Send(0, "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nabc");
    ghsrv_fetch_eof(r.core, r.now, r.net.conns[0]->token);
    ASSERT_EQ(h.answers.size(), 1u);
    EXPECT_EQ(h.answers[0].second, "abc");
  }
}

// ------------------------------------------- what the library limits bound

// `revocation_max_bytes_in_flight` is the library's own bound, apart from
// the port's budget: a second fetch that would take it past the limit is
// refused its growth, and a want is not admitted while it is reached.
TEST(FetchCore, TheLibraryLimitOnBytesInFlightIsCrossed) {
  Rig r([](GHSRV_FetchConfig & c) {
    c.limits.revocation_max_bytes_in_flight = 4096;
    c.limits.revocation_max_crl_bytes = 4096;
  });
  Host a, b;
  a.core = b.core = r.core;
  a.Add({{kCrl, "http://a.test/1"}});
  b.Add({{kCrl, "http://b.test/1"}});
  a.wants[0].max_crl_bytes = 4096;
  b.wants[0].max_crl_bytes = 4096;
  ASSERT_EQ(a.Begin(r.now), GHSRV_OK);
  ASSERT_EQ(b.Begin(r.now), GHSRV_OK);
  r.Connect(0);
  r.Connect(1);
  r.Send(0, "HTTP/1.1 200 OK\r\nContent-Length: 3000\r\n\r\n" + std::string(2500, 'x'));
  ASSERT_EQ(ghsrv_fetch_stats(r.core).bytes, 4096u);
  r.Send(1, "HTTP/1.1 200 OK\r\nContent-Length: 3000\r\n\r\n" + std::string(3000, 'y'));
  EXPECT_LE(r.net.peak, 4096u) << "[check: fetch-bytes-limit-ignored]";
  EXPECT_EQ(b.answers.size(), 0u);
  EXPECT_EQ(b.unavailable.size(), 1u);
}

TEST(FetchCore, AWantIsNotAdmittedWhileTheLimitOnBytesIsReached) {
  Rig r([](GHSRV_FetchConfig & c) {
    c.limits.revocation_max_bytes_in_flight = 2048;
    c.limits.revocation_max_crl_bytes = 2048;
  });
  Host a, b;
  a.core = b.core = r.core;
  a.Add({{kCrl, "http://a.test/1"}});
  b.Add({{kCrl, "http://b.test/1"}});
  a.wants[0].max_crl_bytes = 2048;
  ASSERT_EQ(a.Begin(r.now), GHSRV_OK);
  r.Connect(0);
  r.Send(0, "HTTP/1.1 200 OK\r\nContent-Length: 2048\r\n\r\n" + std::string(1500, 'x'));
  ASSERT_EQ(ghsrv_fetch_stats(r.core).bytes, 2048u);
  ASSERT_EQ(b.Begin(r.now), GHSRV_OK);
  EXPECT_EQ(r.net.conns.size(), 1u) << "[check: fetch-bytes-admit-ignored]";
  EXPECT_EQ(ghsrv_fetch_stats(r.core).queued, 1u);
  r.Send(0, std::string(548, 'x'));
  EXPECT_EQ(a.answers.size(), 1u);
  EXPECT_EQ(r.net.conns.size(), 2u) << "b goes when the bytes are given back";
}

// A body exactly at the bound is an answer; one octet past it is not.
TEST(FetchCore, AContentLengthAtTheBoundIsAnAnswerAndOnePastIsNot) {
  for (size_t len : {9u, 10u, 11u}) {
    Rig r;
    Host h;
    h.core = r.core;
    h.Add({{kOcsp, "http://o.test/"}}, "req");
    h.wants[0].max_ocsp_bytes = 10;
    ASSERT_EQ(h.Begin(r.now), GHSRV_OK);
    r.Connect(0);
    r.Send(0, "HTTP/1.1 200 OK\r\nContent-Length: " + std::to_string(len) +
              "\r\n\r\n" + std::string(len, 'x'));
    EXPECT_EQ(h.answers.size(), len <= 10 ? 1u : 0u)
        << len << " [check: fetch-length-bound-off-by-one]";
  }
}

TEST(FetchCore, ALengthThatDoesNotFitANumberIsNotAnAnswer) {
  for (const char * v : {"18446744073709551616", "18446744073709551615",
           "9999999999999999999999999", "-1", "+5", "0x10", "5 5", ""}) {
    Rig r;
    Host h;
    h.core = r.core;
    h.Add({{kCrl, "http://c.test/1"}});
    ASSERT_EQ(h.Begin(r.now), GHSRV_OK);
    r.Connect(0);
    r.Send(0, std::string("HTTP/1.1 200 OK\r\nContent-Length: ") + v +
              "\r\n\r\nhello");
    EXPECT_EQ(h.answers.size(), 0u) << '"' << v << '"';
    EXPECT_EQ(h.unavailable.size(), 1u) << '"' << v << '"';
  }
}

// RFC 9110 section 8.6: a list of equal values is that value; unequal values
// are an error.
TEST(FetchCore, ARepeatedLengthIsOneLengthAndDifferentOnesAreNone) {
  for (const auto & c : std::vector<std::pair<std::string, bool>>{
           {"Content-Length: 5, 5\r\n", true},
           {"Content-Length: 5\r\nContent-Length: 5\r\n", true},
           {"Content-Length: 5, 6\r\n", false},
           {"Content-Length: 5\r\nContent-Length: 6\r\n", false}}) {
    Rig r;
    Host h;
    h.core = r.core;
    h.Add({{kCrl, "http://c.test/1"}});
    ASSERT_EQ(h.Begin(r.now), GHSRV_OK);
    r.Connect(0);
    r.Send(0, "HTTP/1.1 200 OK\r\n" + c.first + "\r\nhello");
    EXPECT_EQ(h.answers.size(), c.second ? 1u : 0u) << c.first;
  }
}

// ----------------------------------------------- the ports that can refuse

TEST(FetchCore, AWriteThatFailsFailsTheUrlAtOnce) {
  Rig r;
  Host h;
  h.core = r.core;
  h.Add({{kCrl, "http://c.test/1"}, {kCrl, "http://c.test/2"}});
  ASSERT_EQ(h.Begin(r.now), GHSRV_OK);
  r.net.refuse_write = true;
  r.Connect(0);
  EXPECT_TRUE(r.net.conns[0]->closed);
  ASSERT_EQ(r.net.conns.size(), 2u) << "[check: fetch-write-failure-ignored]";
  EXPECT_EQ(h.unavailable.size(), 0u);
  r.Connect(1);
  EXPECT_TRUE(r.net.conns[1]->closed);
  EXPECT_EQ(h.unavailable.size(), 1u);
  EXPECT_EQ(h.resumes, 1);
}

// An answer the host could not take for memory is not a verdict on the
// URL: the want is still open, and its next URL is tried.
TEST(FetchCore, AnAnswerRefusedForMemoryGoesOnToTheNextUrl) {
  Rig r;
  Host h;
  h.core = r.core;
  h.oom_answers = 1;
  h.Add({{kCrl, "http://c.test/1"}, {kCrl, "http://c.test/2"}});
  ASSERT_EQ(h.Begin(r.now), GHSRV_OK);
  r.Respond(0, "abc");
  ASSERT_EQ(r.net.conns.size(), 2u) << "[check: fetch-answer-oom-final]";
  EXPECT_EQ(h.unavailable.size(), 0u);
  r.Respond(1, "abc");
  EXPECT_EQ(h.answers.size(), 1u);
  EXPECT_EQ(h.resumes, 1);
}

// ---------------------------------------------------- what is and is not fetched

TEST(FetchCore, AnOcspUrlOfAWantAboveTheLeafIsNotFetched) {
  Rig r;
  Host h;
  h.core = r.core;
  h.Add({{kOcsp, "http://o.test/"}}, "req", "", 1);
  ASSERT_EQ(h.Begin(r.now), GHSRV_OK);
  EXPECT_EQ(r.net.conns.size(), 0u) << "[check: fetch-ocsp-depth-ignored]";
  EXPECT_EQ(h.unavailable.size(), 1u);
}

TEST(FetchCore, ADeltaCrlUrlIsFetchedAsACrl) {
  Rig r;
  Host h;
  h.core = r.core;
  h.Add({{GCERT_URL_DELTA_CRL, "http://d.test/delta.crl"}});
  ASSERT_EQ(h.Begin(r.now), GHSRV_OK);
  ASSERT_EQ(r.net.conns.size(), 1u) << "[check: fetch-delta-skipped]";
  r.Connect(0);
  EXPECT_NE(r.net.conns[0]->written.find("Accept: application/pkix-crl"),
      std::string::npos);
  r.Respond(0, "delta");
  EXPECT_EQ(h.kinds.at(0), GCERT_EVIDENCE_CRL);
}

TEST(FetchCore, TheLibraryCapOnACrlBoundsTheWantsOwn) {
  Rig r([](GHSRV_FetchConfig & c) { c.limits.revocation_max_crl_bytes = 2000; });
  for (size_t len : {2000u, 2001u}) {
    Host h;
    h.core = r.core;
    h.Add({{kCrl, "http://c.test/" + std::to_string(len)}});
    h.wants[0].max_crl_bytes = 1 << 20;
    ASSERT_EQ(h.Begin(r.now), GHSRV_OK);
    r.Connect(r.net.conns.size() - 1);
    r.Send(r.net.conns.size() - 1, "HTTP/1.1 200 OK\r\nContent-Length: " +
        std::to_string(len) + "\r\n\r\n" + std::string(len, 'x'));
    EXPECT_EQ(h.answers.size(), len == 2000 ? 1u : 0u)
        << len << " [check: fetch-crl-cap-ignored]";
  }
}

// What a fetch is shared on includes the bound a want will take: one that
// would take less than the answer may be is never handed it.
TEST(FetchCore, TheBoundIsPartOfWhatIsShared) {
  Rig r;
  Host a, b, c;
  a.core = b.core = c.core = r.core;
  for (Host * h : {&a, &b, &c}) {
    h->Add({{kCrl, "http://c.test/x"}});
  }
  a.wants[0].max_crl_bytes = 1000;
  b.wants[0].max_crl_bytes = 5000;
  c.wants[0].max_crl_bytes = 1000;
  for (Host * h : {&a, &b, &c}) {
    ASSERT_EQ(h->Begin(r.now), GHSRV_OK);
  }
  EXPECT_EQ(r.net.conns.size(), 2u) << "[check: fetch-bound-unkeyed]";
  EXPECT_EQ(ghsrv_fetch_stats(r.core).shared, 1u);
}

// The queue is first in, first out, and says which URL goes next.
TEST(FetchCore, TheQueueIsServedInTheOrderItWasJoined) {
  Rig r([](GHSRV_FetchConfig & c) {
    c.limits.revocation_max_fetches_per_loop = 1;
  });
  std::vector<std::unique_ptr<Host>> hs;
  for (const char * n : {"a", "b", "c", "d"}) {
    hs.push_back(std::make_unique<Host>());
    hs.back()->core = r.core;
    hs.back()->Add({{kCrl, std::string("http://") + n + ".test/x"}});
    ASSERT_EQ(hs.back()->Begin(r.now), GHSRV_OK);
  }
  r.Respond(0, "x");
  ASSERT_EQ(r.net.conns.size(), 2u);
  EXPECT_EQ(r.net.conns[1]->host, "b.test") << "[check: fetch-queue-lifo]";
  r.Respond(1, "x");
  ASSERT_EQ(r.net.conns.size(), 3u);
  EXPECT_EQ(r.net.conns[2]->host, "c.test");
  r.Respond(2, "x");
  ASSERT_EQ(r.net.conns.size(), 4u);
  EXPECT_EQ(r.net.conns[3]->host, "d.test");
}

TEST(FetchCore, ANewWantNeverJumpsAQueueThatWaits) {
  Rig r([](GHSRV_FetchConfig & c) {
    c.limits.revocation_max_fetches_per_loop = 1;
  });
  r.net.pressed = true;
  Host b, c;
  b.core = c.core = r.core;
  b.Add({{kCrl, "http://b.test/x"}});
  c.Add({{kCrl, "http://c.test/x"}});
  ASSERT_EQ(b.Begin(r.now), GHSRV_OK);
  r.net.pressed = false;
  ASSERT_EQ(c.Begin(r.now), GHSRV_OK);
  ASSERT_EQ(r.net.conns.size(), 1u);
  EXPECT_EQ(r.net.conns[0]->host, "b.test") << "[check: fetch-queue-jumped]";
}

// The acceptance counts, at the defaults.
TEST(FetchCore, AThousandHandshakesForOneUrlAreOneDial) {
  Rig r;
  std::vector<std::unique_ptr<Host>> hs;
  for (int i = 0; i < 1000; i++) {
    hs.push_back(std::make_unique<Host>());
    hs.back()->core = r.core;
    hs.back()->Add({{kCrl, "http://c.test/x.crl"}});
    ASSERT_EQ(hs.back()->Begin(r.now), GHSRV_OK);
  }
  EXPECT_EQ(r.net.conns.size(), 1u);
  EXPECT_EQ(ghsrv_fetch_stats(r.core).shared, 999u);
  r.Respond(0, "crl");
  for (auto & h : hs) {
    ASSERT_EQ(h->answers.size(), 1u);
  }
}

TEST(FetchCore, TheSixtyFifthDistinctFetchWaits) {
  Rig r;
  std::vector<std::unique_ptr<Host>> hs;
  for (int i = 0; i < 65; i++) {
    hs.push_back(std::make_unique<Host>());
    hs.back()->core = r.core;
    hs.back()->Add({{kCrl, "http://c.test/" + std::to_string(i)}});
    ASSERT_EQ(hs.back()->Begin(r.now), GHSRV_OK);
  }
  EXPECT_EQ(r.net.conns.size(), 64u);
  EXPECT_EQ(ghsrv_fetch_stats(r.core).queued, 1u);
}

// ----------------------------------------------- one more look at allocation

// Every allocation in turn refused, once and from then on, over a run that
// shares a fetch, cancels a waiter, queues a want and sends a POST.
TEST(FetchCore, AnAllocationThatFailsAnywhereInAWiderRunLeavesNothingOpen) {
  for (bool sticky : {false, true}) {
    bool whole = false;
    for (long fail = 0; fail < 600 && !whole; fail++) {
      Rig r([](GHSRV_FetchConfig & c) {
        c.limits.revocation_max_fetches_per_loop = 2;
      });
      r.a.fail_at = static_cast<long>(r.a.allocations.load()) + fail;
      r.a.sticky = sticky;
      Host a, b, c, d;
      a.core = b.core = c.core = d.core = r.core;
      a.Add({{kCrl, "http://c.test/x"}});
      b.Add({{kCrl, "http://c.test/x"}});
      c.Add({{kOcsp, "http://o.test/" + std::string(300, 'p')}},
          std::string(300, 'r'));
      d.Add({{kCrl, "http://d.test/x"}, {kCrl, "http://e.test/x"}});
      std::vector<Host *> hs = {&a, &b, &c, &d};
      std::vector<bool> began;
      for (Host * h : hs) {
        began.push_back(h->Begin(r.now) == GHSRV_OK);
      }
      ghsrv_fetch_cancel(r.core, r.now, &b.slot);
      for (int round = 0; round < 8; round++) {
        for (size_t i = 0; i < r.net.conns.size(); i++) {
          if (!r.net.conns[i]->closed) {
            r.Respond(i, "answer");
          }
        }
      }
      r.a.fail_at = -1;
      r.Advance(10000);
      for (Host * h : hs) {
        if (h == &b) {
          EXPECT_EQ(h->answers.size(), 0u);
          continue;
        }
        EXPECT_EQ(h->resumes, 1) << "fail=" << fail << " sticky=" << sticky;
        EXPECT_EQ(h->open_at_resume, 0u) << "fail=" << fail;
      }
      EXPECT_EQ(ghsrv_fetch_stats(r.core).in_flight, 0u);
      EXPECT_EQ(ghsrv_fetch_stats(r.core).queued, 0u);
      EXPECT_EQ(ghsrv_fetch_stats(r.core).suspensions, 0u);
      whole = began[0] && began[2] && began[3] && a.answers.size() == 1 &&
          c.answers.size() == 1 && d.answers.size() == 1;
    }
    EXPECT_TRUE(whole) << "a run with no refusal is the control";
  }
}

} // namespace

int main(int argc, char ** argv) {
  // A planted defect that frees what a later test touches ends the process;
  // what a test reported before that has to be out by then.
  std::setvbuf(stdout, nullptr, _IONBF, 0);
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
