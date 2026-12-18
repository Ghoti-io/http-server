/**
 * @file
 *
 * The HTTP/1.1 client engine (src/engine/h1_client.c): the request it
 * writes, the response it reports, and what it refuses to read.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include <ghoti.io/http-server/http-server.h>

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

namespace {

struct Seen {
  std::vector<GHSRV_EngineEventType> types;
  std::vector<int> statuses;     // each HEAD
  std::string body;
  bool declared = false;
  uint64_t declared_len = 0;
  int closes = 0;                // CLOSE, told apart: it follows the end
};

class Client {
 public:
  explicit Client(const GHSRV_Limits * limits = nullptr) {
    EXPECT_EQ(ghsrv_engine_create(GHSRV_ROLE_CLIENT, GHSRV_ENGINE_HTTP1, limits,
                  nullptr, 1000, nullptr, &e), GHSRV_OK);
  }
  ~Client() {
    ghsrv_engine_destroy(e);
  }
  GHSRV_Result Request(const std::string & method, const std::string & target,
      const std::string & host, std::vector<std::pair<std::string, std::string>>
          fields = {}, int end = 1, bool declares = false, uint64_t length = 0) {
    std::vector<GHSRV_Field> f;
    for (auto & kv : fields) {
      f.push_back({kv.first.data(), kv.first.size(), kv.second.data(),
          kv.second.size()});
    }
    GHSRV_RequestHead h;
    std::memset(&h, 0, sizeof h);
    h.method = method.data();
    h.method_len = method.size();
    h.scheme = "http";
    h.scheme_len = 4;
    h.authority = host.data();
    h.authority_len = host.size();
    h.target = target.data();
    h.target_len = target.size();
    h.fields = f.empty() ? nullptr : f.data();
    h.field_count = f.size();
    h.declares_length = declares;
    h.content_length = length;
    uint64_t x = 0;
    return ghsrv_engine_request(e, now, &h, end, &x);
  }
  std::string Output() {
    size_t n = 0;
    const uint8_t * p = ghsrv_engine_output(e, &n);
    std::string s(reinterpret_cast<const char *>(p), n);
    EXPECT_EQ(ghsrv_engine_output_consume(e, now, n), GHSRV_OK);
    return s;
  }
  // Feed all of `bytes`, one call per piece, collecting events.
  void Feed(const std::string & bytes, Seen * seen, size_t piece = 0) {
    size_t at = 0;
    for (;;) {
      size_t take = piece ? std::min(piece, bytes.size() - at) : bytes.size() - at;
      size_t used = 0;
      GHSRV_EngineEvent ev;
      std::memset(&ev, 0, sizeof ev);
      GHSRV_Result r = ghsrv_engine_feed(e, now, bytes.data() + at, take, &used,
          &ev);
      EXPECT_EQ(r, GHSRV_OK);
      Note(ev, seen);
      at += used;
      if (ev.type == GHSRV_ENGINE_EVENT_NONE && (used == 0 || at >= bytes.size())) {
        break;
      }
    }
  }
  void Finish(Seen * seen) {
    GHSRV_EngineEvent ev;
    std::memset(&ev, 0, sizeof ev);
    EXPECT_EQ(ghsrv_engine_finish(e, now, &ev), GHSRV_OK);
    Note(ev, seen);
  }
  void Tick(Seen * seen) {
    GHSRV_EngineEvent ev;
    std::memset(&ev, 0, sizeof ev);
    EXPECT_EQ(ghsrv_engine_tick(e, now, &ev), GHSRV_OK);
    Note(ev, seen);
  }
  void Note(const GHSRV_EngineEvent & ev, Seen * s) {
    if (ev.type == GHSRV_ENGINE_EVENT_NONE) {
      return;
    }
    if (ev.type == GHSRV_ENGINE_EVENT_CLOSE) {
      s->closes++;
      return;
    }
    s->types.push_back(ev.type);
    if (ev.type == GHSRV_ENGINE_EVENT_HEAD) {
      s->statuses.push_back(ev.response->status);
      s->declared = ev.response->declares_length;
      s->declared_len = ev.response->content_length;
    }
    if (ev.type == GHSRV_ENGINE_EVENT_BODY) {
      s->body.append(reinterpret_cast<const char *>(ev.data), ev.len);
    }
  }
  GHSRV_Engine * e = nullptr;
  uint64_t now = 1000;
};

using T = GHSRV_EngineEventType;

TEST(H1Client, IsBuiltAndWritesTheRequestExactly) {
  Client c;
  ASSERT_EQ(c.Request("GET", "/ca.crl", "crl.test:8080",
                {{"User-Agent", "ghoti.io-http-server"},
                    {"Connection", "close"}, {"Accept", "application/pkix-crl"}}),
      GHSRV_OK) << "[check: role-h1-client-runs-server]";
  EXPECT_EQ(c.Output(),
      "GET /ca.crl HTTP/1.1\r\nHost: crl.test:8080\r\n"
      "User-Agent: ghoti.io-http-server\r\nConnection: close\r\n"
      "Accept: application/pkix-crl\r\n\r\n");
  EXPECT_TRUE(ghsrv_engine_wants_read(c.e));
  EXPECT_EQ(ghsrv_engine_next_deadline(c.e), GHSRV_DEADLINE_NONE);
}

TEST(H1Client, APostCarriesItsLengthAndItsContent) {
  Client c;
  ASSERT_EQ(c.Request("POST", "/ocsp", "o.test",
                {{"Content-Type", "application/ocsp-request"},
                    {"Connection", "close"}},
                0, true, 5),
      GHSRV_OK);
  EXPECT_FALSE(ghsrv_engine_wants_read(c.e)) << "the request is not whole";
  size_t took = 0;
  EXPECT_EQ(ghsrv_engine_send_body(c.e, c.now, 1, "ab", 2, 0, &took),
      GHSRV_OK);
  EXPECT_EQ(took, 2u);
  // A length past the declared one is refused, and so is an early end.
  EXPECT_EQ(ghsrv_engine_send_body(c.e, c.now, 1, "cdefgh", 6, 0, &took),
      GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_engine_send_body(c.e, c.now, 1, "cd", 2, 1, &took),
      GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_engine_send_body(c.e, c.now, 1, "cde", 3, 1, &took),
      GHSRV_OK);
  EXPECT_EQ(c.Output(),
      "POST /ocsp HTTP/1.1\r\nHost: o.test\r\n"
      "Content-Type: application/ocsp-request\r\nConnection: close\r\n"
      "Content-Length: 5\r\n\r\nabcde");
  EXPECT_TRUE(ghsrv_engine_wants_read(c.e));
}

TEST(H1Client, TheFramingAndTheHostAreTheEnginesToWrite) {
  for (const char * name : {"Host", "host", "Content-Length",
           "Transfer-Encoding", "Upgrade", "Expect"}) {
    Client c;
    EXPECT_EQ(c.Request("GET", "/", "a.test", {{name, "x"}}),
        GHSRV_ERR_INVALID) << name;
    EXPECT_TRUE(c.Output().empty()) << name;
  }
}

TEST(H1Client, ADoublePostWithoutContentGetsAZeroLength) {
  Client c;
  ASSERT_EQ(c.Request("POST", "/x", "a.test"), GHSRV_OK);
  EXPECT_NE(c.Output().find("Content-Length: 0\r\n"), std::string::npos);
}

TEST(H1Client, OneExchangeAndNoSecond) {
  Client c;
  ASSERT_EQ(c.Request("GET", "/a", "a.test"), GHSRV_OK);
  EXPECT_EQ(c.Request("GET", "/b", "a.test"), GHSRV_ERR_REFUSED)
      << "[check: fetch-pooled]";
  Seen s;
  c.Feed("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", &s);
  EXPECT_EQ(c.Request("GET", "/c", "a.test"), GHSRV_ERR_REFUSED);
}

TEST(H1Client, ReportsAHeadItsContentAndItsEnd) {
  Client c;
  ASSERT_EQ(c.Request("GET", "/a", "a.test"), GHSRV_OK);
  Seen s;
  c.Feed("HTTP/1.1 200 OK\r\nContent-Length: 5\r\nX: y\r\n\r\nhello", &s);
  ASSERT_GE(s.types.size(), 3u);
  EXPECT_EQ(s.types[0], GHSRV_ENGINE_EVENT_HEAD);
  EXPECT_EQ(s.statuses, std::vector<int>{200});
  EXPECT_TRUE(s.declared);
  EXPECT_EQ(s.declared_len, 5u);
  EXPECT_EQ(s.body, "hello");
  EXPECT_EQ(s.types.back(), GHSRV_ENGINE_EVENT_END);
  EXPECT_EQ(ghsrv_engine_close_state(c.e), GHSRV_ENGINE_CLOSED);
  c.Tick(&s);
  EXPECT_EQ(s.closes, 1) << "the close is told once, after the end";
  c.Tick(&s);
  EXPECT_EQ(s.closes, 1);
  EXPECT_FALSE(ghsrv_engine_wants_read(c.e));
}

TEST(H1Client, AnyPiecing) {
  const std::string response =
      "HTTP/1.1 200 OK\r\nContent-Type: x\r\nContent-Length: 11\r\n\r\nhello world";
  for (size_t piece : {1u, 2u, 3u, 7u, 100u}) {
    Client c;
    ASSERT_EQ(c.Request("GET", "/a", "a.test"), GHSRV_OK);
    Seen s;
    c.Feed(response, &s, piece);
    EXPECT_EQ(s.body, "hello world") << piece;
    EXPECT_EQ(s.types.back(), GHSRV_ENGINE_EVENT_END) << piece;
  }
}

TEST(H1Client, AChunkedBodyIsDecoded) {
  Client c;
  ASSERT_EQ(c.Request("GET", "/a", "a.test"), GHSRV_OK);
  Seen s;
  c.Feed("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
         "3\r\nabc\r\n4\r\ndefg\r\n0\r\n\r\n", &s);
  EXPECT_EQ(s.body, "abcdefg");
  EXPECT_EQ(s.types.back(), GHSRV_ENGINE_EVENT_END);
}

TEST(H1Client, ACloseDelimitedBodyEndsWithTheConnection) {
  Client c;
  ASSERT_EQ(c.Request("GET", "/a", "a.test"), GHSRV_OK);
  Seen s;
  c.Feed("HTTP/1.0 200 OK\r\n\r\nabc", &s);
  EXPECT_EQ(s.body, "abc");
  EXPECT_NE(s.types.back(), GHSRV_ENGINE_EVENT_END);
  c.Finish(&s);
  EXPECT_EQ(s.types.back(), GHSRV_ENGINE_EVENT_END);
}

TEST(H1Client, ATruncatedBodyIsNeverAShortAnswer) {
  Client c;
  ASSERT_EQ(c.Request("GET", "/a", "a.test"), GHSRV_OK);
  Seen s;
  c.Feed("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc", &s);
  c.Finish(&s);
  EXPECT_EQ(s.types.back(), GHSRV_ENGINE_EVENT_CANCELLED)
      << "[check: fetch-short-body-complete]";
  for (T t : s.types) {
    EXPECT_NE(t, GHSRV_ENGINE_EVENT_END);
  }
  EXPECT_EQ(ghsrv_engine_close_state(c.e), GHSRV_ENGINE_ABORTED);
}

TEST(H1Client, ACloseBeforeAnyResponseCancels) {
  Client c;
  ASSERT_EQ(c.Request("GET", "/a", "a.test"), GHSRV_OK);
  Seen s;
  c.Finish(&s);
  EXPECT_EQ(s.types.back(), GHSRV_ENGINE_EVENT_CANCELLED);
}

TEST(H1Client, AnInterimHeadIsReportedAndTheFinalOneFollows) {
  Client c;
  ASSERT_EQ(c.Request("GET", "/a", "a.test"), GHSRV_OK);
  Seen s;
  c.Feed("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nx", &s);
  EXPECT_EQ(s.statuses, (std::vector<int>{100, 200}));
  EXPECT_EQ(s.body, "x");
  EXPECT_EQ(s.types.back(), GHSRV_ENGINE_EVENT_END);
}

TEST(H1Client, AnUpgradeIsRefused) {
  Client c;
  ASSERT_EQ(c.Request("GET", "/a", "a.test"), GHSRV_OK);
  Seen s;
  c.Feed("HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\nConnection: Upgrade\r\n\r\n", &s);
  EXPECT_EQ(s.types.back(), GHSRV_ENGINE_EVENT_CANCELLED);
}

TEST(H1Client, ARedirectIsOnlyReported) {
  Client c;
  ASSERT_EQ(c.Request("GET", "/a", "a.test"), GHSRV_OK);
  Seen s;
  c.Feed("HTTP/1.1 302 Found\r\nLocation: http://other.test/\r\nContent-Length: 0\r\n\r\n", &s);
  EXPECT_EQ(s.statuses, std::vector<int>{302});
  EXPECT_EQ(s.types.back(), GHSRV_ENGINE_EVENT_END);
  // Nothing was written to follow it.
  EXPECT_TRUE(c.Output().find("other.test") == std::string::npos);
  EXPECT_EQ(c.Request("GET", "/", "other.test"), GHSRV_ERR_REFUSED);
}

TEST(H1Client, TheContentIsBoundedByTheLimit) {
  GHSRV_Limits l;
  ghsrv_limits_default(&l);
  l.body_max_bytes = 100;
  {
    Client c(&l);
    ASSERT_EQ(c.Request("GET", "/a", "a.test"), GHSRV_OK);
    Seen s;
    c.Feed("HTTP/1.1 200 OK\r\nContent-Length: 101\r\n\r\n", &s);
    EXPECT_EQ(s.types.back(), GHSRV_ENGINE_EVENT_CANCELLED)
        << "[check: fetch-body-past-bound]";
    EXPECT_TRUE(s.body.empty());
  }
  {
    Client c(&l);
    ASSERT_EQ(c.Request("GET", "/a", "a.test"), GHSRV_OK);
    Seen s;
    c.Feed("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n" +
        std::string(100, 'x'), &s);
    EXPECT_EQ(s.types.back(), GHSRV_ENGINE_EVENT_END);
    EXPECT_EQ(s.body.size(), 100u);
  }
  {
    // Chunked and close-delimited bodies are bounded as they arrive.
    Client c(&l);
    ASSERT_EQ(c.Request("GET", "/a", "a.test"), GHSRV_OK);
    Seen s;
    c.Feed("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
        "40\r\n" + std::string(64, 'x') + "\r\n40\r\n" + std::string(64, 'y') +
        "\r\n0\r\n\r\n", &s);
    EXPECT_EQ(s.types.back(), GHSRV_ENGINE_EVENT_CANCELLED);
    EXPECT_LE(s.body.size(), 100u);
  }
  {
    Client c(&l);
    ASSERT_EQ(c.Request("GET", "/a", "a.test"), GHSRV_OK);
    Seen s;
    c.Feed("HTTP/1.0 200 OK\r\n\r\n" + std::string(150, 'x'), &s, 50);
    EXPECT_EQ(s.types.back(), GHSRV_ENGINE_EVENT_CANCELLED);
    EXPECT_LE(s.body.size(), 100u);
  }
}

TEST(H1Client, TheHeadIsBoundedByItsOwnLimit) {
  GHSRV_Limits l;
  ghsrv_limits_default(&l);
  l.revocation_max_response_head_bytes = 1024;
  for (size_t extra : {0u, 1u}) {
    Client c(&l);
    ASSERT_EQ(c.Request("GET", "/a", "a.test"), GHSRV_OK);
    Seen s;
    std::string head = "HTTP/1.1 200 OK\r\nX: ";
    std::string tail = "\r\nContent-Length: 0\r\n\r\n";
    const size_t fill = 1024 - head.size() - tail.size() + extra;
    c.Feed(head + std::string(fill, 'v') + tail, &s, 64);
    if (extra == 0) {
      EXPECT_EQ(s.types.back(), GHSRV_ENGINE_EVENT_END);
    } else {
      EXPECT_EQ(s.types.back(), GHSRV_ENGINE_EVENT_CANCELLED)
          << "[check: fetch-head-unbounded]";
    }
  }
  // Endless fields, fed in pieces: cut at the bound, not held.
  Client c(&l);
  ASSERT_EQ(c.Request("GET", "/a", "a.test"), GHSRV_OK);
  Seen s;
  c.Feed("HTTP/1.1 200 OK\r\n", &s);
  for (int i = 0; i < 200 && s.types.empty(); i++) {
    c.Feed("X-Filler: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n", &s);
  }
  EXPECT_EQ(s.types.back(), GHSRV_ENGINE_EVENT_CANCELLED);
}

TEST(H1Client, GarbageIsRefused) {
  for (const char * bad : {"garbage\r\n\r\n", "HTTP/2 200 OK\r\n\r\n",
           "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nx",
           "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n"
           "Transfer-Encoding: chunked\r\n\r\nx",
           "HTTP/1.1 99 X\r\n\r\n"}) {
    Client c;
    ASSERT_EQ(c.Request("GET", "/a", "a.test"), GHSRV_OK);
    Seen s;
    c.Feed(bad, &s);
    c.Finish(&s);
    for (T t : s.types) {
      EXPECT_NE(t, GHSRV_ENGINE_EVENT_END) << bad;
    }
    EXPECT_EQ(ghsrv_engine_close_state(c.e), GHSRV_ENGINE_ABORTED) << bad;
  }
}

TEST(H1Client, BytesBeforeTheRequestAreRefused) {
  Client c;
  Seen s;
  c.Feed("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", &s);
  ASSERT_FALSE(s.types.empty());
  EXPECT_EQ(s.types.back(), GHSRV_ENGINE_EVENT_CANCELLED);
}

TEST(H1Client, BytesAfterTheEndAreNotRead) {
  Client c;
  ASSERT_EQ(c.Request("GET", "/a", "a.test"), GHSRV_OK);
  Seen s;
  c.Feed("HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nxHTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\ny", &s);
  EXPECT_EQ(s.body, "x");
}

TEST(H1Client, AbortAndShutdownEndTheConnection) {
  {
    Client c;
    ASSERT_EQ(c.Request("GET", "/a", "a.test"), GHSRV_OK);
    EXPECT_EQ(ghsrv_engine_abort(c.e, c.now, 1), GHSRV_OK);
    EXPECT_EQ(ghsrv_engine_close_state(c.e), GHSRV_ENGINE_ABORTED);
  }
  {
    Client c;
    EXPECT_EQ(ghsrv_engine_shutdown(c.e, c.now, c.now + 10), GHSRV_OK);
    EXPECT_EQ(c.Request("GET", "/a", "a.test"), GHSRV_ERR_REFUSED);
    EXPECT_EQ(ghsrv_engine_close_state(c.e), GHSRV_ENGINE_CLOSED);
  }
}

TEST(H1Client, AFailedAllocationIsReported) {
  // Creation under an allocator that fails after n allocations.
  struct Fail {
    GHSRV_Allocator a;
    int left;
  };
  for (int n = 0; n < 6; n++) {
    Fail f;
    f.left = n;
    f.a.ctx = &f;
    f.a.malloc_fn = [](void * c, size_t s) -> void * {
      Fail * x = static_cast<Fail *>(c);
      return x->left-- > 0 ? std::malloc(s ? s : 1) : nullptr;
    };
    f.a.calloc_fn = [](void * c, size_t n, size_t s) -> void * {
      Fail * x = static_cast<Fail *>(c);
      return x->left-- > 0 ? std::calloc(n ? n : 1, s ? s : 1) : nullptr;
    };
    f.a.realloc_fn = [](void * c, void * p, size_t s) -> void * {
      Fail * x = static_cast<Fail *>(c);
      return x->left-- > 0 ? std::realloc(p, s ? s : 1) : nullptr;
    };
    f.a.free_fn = [](void *, void * p) { std::free(p); };
    GHSRV_Engine * e = nullptr;
    GHSRV_Result r = ghsrv_engine_create(GHSRV_ROLE_CLIENT, GHSRV_ENGINE_HTTP1,
        nullptr, nullptr, 0, &f.a, &e);
    if (r == GHSRV_OK) {
      ghsrv_engine_destroy(e);
    } else {
      EXPECT_EQ(r, GHSRV_ERR_OOM);
      EXPECT_EQ(e, nullptr);
    }
  }
}

} // namespace

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
