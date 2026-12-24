/**
 * @file
 *
 * The echo endpoint (examples/echo.h): every body comes back byte-exact,
 * compared by SHA-256 computed here. Scripted, with the request cut at every
 * byte; and over loopback, with Content-Length, chunked, large, pipelined,
 * and the generated `GET` the slow-read clients use.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "loopback.h"
#include "script_rig.h"
#include "h2_rig.h"
#include "sha256.h"

#include "../../examples/echo.h"

#include <ghoti.io/net/budget.h>

#include <chrono>
#include <string>
#include <thread>

namespace {

using loopback::Client;
using script_rig::Rig;

// The body of the one response in @p s, unchunked when it is chunked.
std::string BodyOf(const std::string & s) {
  size_t head_end = s.find("\r\n\r\n");
  if (head_end == std::string::npos) {
    return "";
  }
  std::string head = s.substr(0, head_end);
  std::string rest = s.substr(head_end + 4);
  if (head.find("Transfer-Encoding: chunked") == std::string::npos) {
    return rest;
  }
  std::string body;
  size_t at = 0;
  for (;;) {
    size_t eol = rest.find("\r\n", at);
    if (eol == std::string::npos) {
      return body;
    }
    size_t n = std::stoul(rest.substr(at, eol - at), nullptr, 16);
    if (n == 0) {
      return body;
    }
    body += rest.substr(eol + 2, n);
    at = eol + 2 + n + 2;
  }
}

bool ChunkedDone(const std::string & s) {
  return s.find("\r\n0\r\n\r\n") != std::string::npos;
}

// The digest is the one FIPS 180-4's examples give.
TEST(Echo, TheTestsDigestIsSha256) {
  EXPECT_EQ(sha256::Hex("abc"),
      "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  EXPECT_EQ(sha256::Hex(""),
      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
  EXPECT_EQ(
      sha256::Hex("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
      "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
}

// A request cut at every byte, scripted: the same body comes back each time.
TEST(Echo, ReturnsTheBodyAcrossEveryCut) {
  const std::string body = script_rig::Pattern(300);
  const std::string request = "POST /e HTTP/1.1\r\nHost: a\r\nContent-Length: " +
      std::to_string(body.size()) + "\r\n\r\n" + body;
  const std::string want = sha256::Hex(body);
  EchoConfig echo{};
  for (size_t cut = 1; cut < request.size(); cut++) {
    Rig rig;
    rig.on_request = [&](GHSRV_Request * r) { echo_handler(r, &echo); };
    rig.Start();
    rig.Send(request.substr(0, cut));
    rig.Run();
    rig.Send(request.substr(cut));
    rig.Run();
    std::string out = rig.Received();
    ASSERT_EQ(out.substr(0, 15), "HTTP/1.1 200 OK") << "cut at " << cut;
    EXPECT_NE(out.find("Content-Length: 300\r\n"), std::string::npos);
    EXPECT_EQ(sha256::Hex(BodyOf(out)), want) << "cut at " << cut;
  }
}

// Chunked in, chunked out, cut at every byte.
TEST(Echo, ReturnsAChunkedBodyAcrossEveryCut) {
  const std::string request =
      "POST /e HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n"
      "5\r\nhello\r\n7\r\n, world\r\n0\r\n\r\n";
  EchoConfig echo{};
  for (size_t cut = 1; cut < request.size(); cut++) {
    Rig rig;
    rig.on_request = [&](GHSRV_Request * r) { echo_handler(r, &echo); };
    rig.Start();
    rig.Send(request.substr(0, cut));
    rig.Run();
    rig.Send(request.substr(cut));
    rig.Run();
    std::string out = rig.Received();
    EXPECT_NE(out.find("Transfer-Encoding: chunked\r\n"), std::string::npos);
    EXPECT_EQ(BodyOf(out), "hello, world") << "cut at " << cut;
  }
}

// The length a handler is handed is one number (RFC 9110 section 8.6): the
// echo declares it and the content comes back whole. A list, of one value
// even, or a second field, never reaches a handler.
TEST(Echo, ADeclaredLengthReachesTheHandlerAsOneNumber) {
  for (const char * v : {" 2 ", "0002"}) {
    SCOPED_TRACE(v);
    Rig rig;
    EchoConfig e{};
    rig.on_request = [&](GHSRV_Request * r) { echo_handler(r, &e); };
    rig.Start();
    rig.Send(std::string("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: ") +
        v + "\r\n\r\nab");
    rig.Run();
    const std::string out = rig.Received();
    EXPECT_EQ(out.substr(0, 13), "HTTP/1.1 200 ") << out;
    EXPECT_NE(out.find("\r\nContent-Length: 2\r\n"), std::string::npos) << out;
    EXPECT_EQ(BodyOf(out), "ab");
  }
  for (const char * v : {"2, 2", "2,2", "2\r\nContent-Length: 2", "2, 3",
           "2\r\nContent-Length: 3", "+2"}) {
    SCOPED_TRACE(v);
    Rig rig;
    int handled = 0;
    rig.on_request = [&](GHSRV_Request * r) {
      handled++;
      ghsrv_request_release(r);
    };
    rig.Start();
    rig.Send(std::string("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: ") +
        v + "\r\n\r\nab");
    rig.Run();
    EXPECT_EQ(rig.Received().substr(0, 13), "HTTP/1.1 400 ") << rig.Received();
    EXPECT_EQ(handled, 0);
  }
}

class EchoLoopback : public ::testing::Test {
protected:
  loopback::Server srv;
  EchoConfig echo{};
  void SetUp() override {
    srv.config.handler = echo_handler;
    srv.config.handler_user = &echo;
    srv.Start();
  }
};

TEST_F(EchoLoopback, ReturnsALargeBodyByteExact) {
  const std::string body = script_rig::Pattern(3 << 20);
  Client c;
  ASSERT_TRUE(c.Connect(srv.port));
  std::string request = "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: " +
      std::to_string(body.size()) + "\r\n\r\n";
  // Sent from another thread: the echo comes back while it is sent, and a
  // client that wrote everything before reading would fill both directions.
  std::thread sender([&] { EXPECT_TRUE(c.Send(request + body)); });
  ASSERT_TRUE(c.ReadUntil([](const std::string & s) {
    return loopback::HasResponses(s, 1);
  }, 30000));
  sender.join();
  EXPECT_EQ(sha256::Hex(BodyOf(c.got)), sha256::Hex(body));
}

TEST_F(EchoLoopback, ReturnsAChunkedBody) {
  Client c;
  ASSERT_TRUE(c.Connect(srv.port));
  ASSERT_TRUE(c.Send("POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: "
                     "chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n"));
  ASSERT_TRUE(c.ReadUntil(ChunkedDone));
  EXPECT_EQ(BodyOf(c.got), "abc");
}

TEST_F(EchoLoopback, PipelinedRequestsComeBackInOrder) {
  Client c;
  ASSERT_TRUE(c.Connect(srv.port));
  std::string all;
  for (int i = 0; i < 5; i++) {
    std::string b = "body-" + std::to_string(i);
    all += "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: " +
        std::to_string(b.size()) + "\r\n\r\n" + b;
  }
  ASSERT_TRUE(c.Send(all));
  ASSERT_TRUE(c.ReadUntil([](const std::string & s) {
    return loopback::HasResponses(s, 5);
  }));
  size_t at = 0;
  for (int i = 0; i < 5; i++) {
    size_t next = c.got.find("body-" + std::to_string(i), at);
    ASSERT_NE(next, std::string::npos) << i;
    at = next;
  }
}

// A client that asks to be told before it sends its content gets 100
// Continue, and only then the echo: the echo reads before it answers
// (RFC 9110 section 10.1.1). One that answered first would send no 100, and
// the client would wait out its own timeout before sending.
TEST_F(EchoLoopback, ExpectContinueIsAskedForTheContent) {
  Client c;
  ASSERT_TRUE(c.Connect(srv.port));
  ASSERT_TRUE(c.Send("POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n"
                     "Expect: 100-continue\r\n\r\n"));
  ASSERT_TRUE(c.ReadUntil([](const std::string & s) {
    return s.find("\r\n\r\n") != std::string::npos;
  }, 3000)) << "nothing came before the content";
  EXPECT_EQ(c.got, "HTTP/1.1 100 Continue\r\n\r\n");
  ASSERT_TRUE(c.Send("hello"));
  ASSERT_TRUE(c.ReadUntil([](const std::string & s) {
    return s.find("hello") != std::string::npos;
  }));
  EXPECT_NE(c.got.find("HTTP/1.1 200 OK\r\n"), std::string::npos);
  EXPECT_EQ(c.got.find("Connection: close"), std::string::npos);
}

TEST_F(EchoLoopback, HeadAndGetWithoutContentAreEmpty) {
  Client c;
  ASSERT_TRUE(c.Connect(srv.port));
  ASSERT_TRUE(c.Send("HEAD / HTTP/1.1\r\nHost: x\r\n\r\nGET / HTTP/1.1\r\n"
                     "Host: x\r\n\r\n"));
  ASSERT_TRUE(c.ReadUntil([](const std::string & s) {
    return loopback::HasResponses(s, 2);
  }));
  EXPECT_EQ(loopback::CompleteResponses(c.got), 2u);
  EXPECT_EQ(c.got.find("HTTP/1.1 200 OK"), 0u);
  // Anything more that was coming has had time to come.
  (void)c.ReadUntil([](const std::string &) { return false; }, 200);
  // Two heads and nothing else: no body after the HEAD's head, none after
  // the GET's, each declaring a length of zero.
  const size_t first = c.got.find("\r\n\r\n");
  ASSERT_NE(first, std::string::npos);
  const std::string head = c.got.substr(0, first + 4);
  const std::string rest = c.got.substr(first + 4);
  EXPECT_EQ(rest.find("HTTP/1.1 200 OK"), 0u)
      << "[check: head-response-has-no-body] bytes after the HEAD's head:\n"
      << c.got;
  EXPECT_EQ(rest.size(), rest.find("\r\n\r\n") + 4)
      << "[check: get-without-content-is-empty] bytes after the GET's head:\n"
      << c.got;
  EXPECT_NE(head.find("\r\nContent-Length: 0\r\n"), std::string::npos);
  EXPECT_NE(rest.find("\r\nContent-Length: 0\r\n"), std::string::npos);
}

// What the server holds for an echo stays bounded whatever the body's size:
// a 32 MiB body echoed by a server whose whole budget is 1 MiB, to a client
// that reads nothing for its first second while it sends. The echo reads a
// piece only once the last is taken into the connection's output, so the
// server stops reading the body while the client is not reading, and once
// it reads, the echo comes back whole, the budget having refused nothing.
// The body is far larger than the loopback socket buffers (a few MiB each
// way): at 3 MiB those buffers held the whole echo, and an echo that read
// ahead of its writes passed.
TEST(EchoBounded, ALargeBodyIsEchoedWithinASmallerBudget) {
  loopback::Server srv;
  EchoConfig echo{};
  srv.config.net_limits.budget_bytes = 1u << 20;
  srv.config.limits.body_max_bytes = 64u << 20; // above the 8 MiB default
  srv.config.handler = echo_handler;
  srv.config.handler_user = &echo;
  srv.Start();
  GNIO_Budget * b = gnio_server_budget(ghsrv_server_net(srv.server));
  const std::string body = script_rig::Pattern(32 << 20);
  Client c;
  ASSERT_TRUE(c.Connect(srv.port));
  std::string request = "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: " +
      std::to_string(body.size()) + "\r\n\r\n";
  std::thread sender([&] { EXPECT_TRUE(c.Send(request + body)); });
  std::this_thread::sleep_for(std::chrono::seconds(1));
  const bool answered = c.ReadUntil([](const std::string & s) {
    return loopback::HasResponses(s, 1);
  }, 120000); // under Valgrind the whole of it takes most of 90 s
  if (!answered) {
    c.ShutWrite(); // so that a sender stuck on a full socket returns
  }
  sender.join();
  const bool whole = answered && sha256::Hex(BodyOf(c.got)) == sha256::Hex(body);
  EXPECT_TRUE(whole && gnio_budget_refused(b) == 0)
      << "[check: echo-within-budget] echoed whole: " << whole
      << "; the budget refused " << gnio_budget_refused(b)
      << " allocations; peak " << gnio_budget_peak(b) << " of "
      << gnio_budget_limit(b);
  EXPECT_LE(gnio_budget_peak(b), gnio_budget_limit(b));
}

TEST(EchoGenerate, GetReturnsTheGeneratedBytes) {
  loopback::Server srv;
  EchoConfig echo{};
  echo.generate = 1 << 20;
  srv.config.handler = echo_handler;
  srv.config.handler_user = &echo;
  srv.Start();
  Client c;
  ASSERT_TRUE(c.Connect(srv.port));
  ASSERT_TRUE(c.Send("GET / HTTP/1.1\r\nHost: x\r\n\r\n"));
  ASSERT_TRUE(c.ReadUntil([](const std::string & s) {
    return loopback::HasResponses(s, 1);
  }));
  std::string want(echo.generate, '\0');
  for (uint64_t i = 0; i < echo.generate; i++) {
    want[i] = static_cast<char>(echo_pattern(i));
  }
  EXPECT_EQ(sha256::Hex(BodyOf(c.got)), sha256::Hex(want));
}

// One exchange over the script, and what came back.
std::string Exchange(const std::string & request) {
  Rig rig;
  EchoConfig echo{};
  rig.on_request = [&](GHSRV_Request * r) { echo_handler(r, &echo); };
  rig.Start();
  rig.Send(request);
  rig.Run();
  return rig.Received();
}

std::string Pattern(uint64_t n) {
  std::string out(n, '\0');
  for (uint64_t i = 0; i < n; i++) {
    out[i] = static_cast<char>(echo_pattern(i));
  }
  return out;
}

TEST(EchoRoutes, LargeIsThatManyBytesOfThePattern) {
  const std::string out = Exchange("GET /large/40000 HTTP/1.1\r\nHost: a\r\n\r\n");
  EXPECT_NE(out.find("\r\nContent-Length: 40000\r\n"), std::string::npos);
  EXPECT_EQ(BodyOf(out), Pattern(40000)) << "[check: echo-large-short]";
  // Past the most it sends, and what is not a number, are no such target.
  for (const char * t : {"/large/1073741825", "/large/1x", "/large/"}) {
    EXPECT_EQ(BodyOf(Exchange(std::string("GET ") + t +
                  " HTTP/1.1\r\nHost: a\r\n\r\n")),
        "")
        << t;
  }
}

// The digest is FNV-1a's, of all the content however it was framed.
TEST(EchoRoutes, DigestSaysWhatTheContentWas) {
  // The published values of the empty string and of "foobar".
  EXPECT_EQ(echo_digest(ECHO_DIGEST_EMPTY, nullptr, 0),
      UINT64_C(0xcbf29ce484222325));
  // Sent in two pieces, so that it is read in two.
  Rig rig;
  EchoConfig echo{};
  rig.on_request = [&](GHSRV_Request * r) { echo_handler(r, &echo); };
  rig.Start();
  rig.Send("POST /digest HTTP/1.1\r\nHost: a\r\n"
           "Transfer-Encoding: chunked\r\n\r\n3\r\nfoo\r\n");
  rig.Run();
  rig.Send("3\r\nbar\r\n0\r\n\r\n");
  rig.Run();
  EXPECT_EQ(BodyOf(rig.Received()), "length=6\nfnv1a64=85944171f73967e8\n")
      << "[check: echo-digest-partial]";
  EXPECT_EQ(BodyOf(Exchange(
                "GET /digest HTTP/1.1\r\nHost: a\r\n\r\n")),
      "length=0\nfnv1a64=cbf29ce484222325\n");
}

TEST(EchoRoutes, TrailersFollowTheEchoedContent) {
  const std::string out = Exchange(
      "POST /trailers HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n"
      "\r\n6\r\nfoobar\r\n0\r\nx-check: 7\r\nother: 1\r\n\r\n");
  EXPECT_NE(out.find("Transfer-Encoding: chunked\r\n"), std::string::npos);
  EXPECT_EQ(BodyOf(out), "foobar");
  EXPECT_NE(out.find("\r\n0\r\nx-echo-length: 6\r\n"
                     "x-echo-digest: 85944171f73967e8\r\nx-check: 7\r\n\r\n"),
      std::string::npos)
      << "[check: echo-trailers-dropped]" << out;
}

TEST(EchoRoutes, SlowAnswersAfterItsTime) {
  loopback::Server srv;
  EchoConfig echo{};
  srv.config.handler = echo_handler;
  srv.config.handler_user = &echo;
  srv.Start();
  Client c;
  ASSERT_TRUE(c.Connect(srv.port));
  const auto began = std::chrono::steady_clock::now();
  ASSERT_TRUE(c.Send("GET /slow/200 HTTP/1.1\r\nHost: x\r\n\r\n"));
  ASSERT_TRUE(c.ReadUntil([](const std::string & s) {
    return loopback::HasResponses(s, 1);
  }));
  EXPECT_GE(std::chrono::steady_clock::now() - began,
      std::chrono::milliseconds(200))
      << "[check: echo-slow-at-once]";
  // The thread lets its request go after answering it, and the server
  // cannot be destroyed until then.
  while (gcu_atomic_size_load(echo_slow_running()) > 0) {
    std::this_thread::sleep_for(std::chrono::milliseconds(2));
  }
  EXPECT_EQ(BodyOf(c.got), "slow\n");
}

TEST(EchoRoutes, CookiesAreCountedAndOwnNameAnswersInTheClear) {
  loopback::Server srv;
  EchoConfig echo{};
  srv.config.handler = echo_handler;
  srv.config.handler_user = &echo;
  srv.Start();
  Client c;
  ASSERT_TRUE(c.Connect(srv.port));
  ASSERT_TRUE(c.Send("GET /own-name HTTP/1.1\r\nHost: x\r\n"
                     "Cookie: a=1; b=2; c=3\r\n\r\n"));
  ASSERT_TRUE(c.ReadUntil([](const std::string & s) {
    return loopback::HasResponses(s, 1);
  }));
  const std::string body = BodyOf(c.got);
  EXPECT_NE(body.find("\ncookies=3\n"), std::string::npos)
      << body << " [check: echo-cookies-miscounted]";
  EXPECT_NE(body.find("protocol=HTTP/1.1\n"), std::string::npos) << body;
}

// What a client that shares a connection between names was told is counted,
// and `/misdirected` says how many times.
TEST(EchoRoutes, MisdirectedSaysHowManyTimesAnOwnNameWasRefused) {
  loopback::Server srv;
  EchoConfig echo{};
  srv.config.handler = echo_handler;
  srv.config.handler_user = &echo;
  srv.Start();
  Client c;
  ASSERT_TRUE(c.Connect(srv.port));
  ASSERT_TRUE(c.Send("GET /misdirected HTTP/1.1\r\nHost: x\r\n\r\n"));
  ASSERT_TRUE(c.ReadUntil([](const std::string & s) {
    return loopback::HasResponses(s, 1);
  }));
  EXPECT_NE(c.got.find("HTTP/1.1 200"), std::string::npos) << c.got;
  EXPECT_NE(BodyOf(c.got).find("misdirected=0\n"), std::string::npos)
      << BodyOf(c.got) << " [check: echo-misdirected-unreachable]";
}

// An HTTP/2 client that opens its windows wide and then does not read is
// held by the connection's own output bound, not by the server's memory.
TEST(EchoBounded, AnHttp2ReaderThatStallsIsHeldWithinTheBudget) {
  loopback::Server srv;
  EchoConfig echo{};
  srv.config.net_limits.budget_bytes = 1u << 20;
  srv.config.handler = echo_handler;
  srv.config.handler_user = &echo;
  srv.Start();
  GNIO_Budget * b = gnio_server_budget(ghsrv_server_net(srv.server));
  const uint32_t size = 32u << 20;
  Client c;
  ASSERT_TRUE(c.Connect(srv.port));
  ASSERT_TRUE(c.Send(h2rig::Preface({{4, 0x7FFFFFFF}}) +
      h2rig::SettingsAck() + h2rig::WindowUpdate(0, 0x7FFF0000) +
      h2rig::Headers(1,
          h2rig::Get({}, "/large/" + std::to_string(size)))));
  std::this_thread::sleep_for(std::chrono::seconds(1));
  EXPECT_LT(gnio_budget_peak(b), 512u * 1024) << "[check: echo-h2-stall-budget]";
  h2rig::Reader wire;
  size_t taken = 0, at = 0, content = 0;
  bool ended = false;
  EXPECT_TRUE(c.ReadUntil([&](const std::string & s) {
    wire.Add(s.substr(taken));
    taken = s.size();
    for (; at < wire.frames.size(); at++) {
      if (wire.frames[at].type == GHTTP_H2_DATA) {
        content += wire.frames[at].payload.size();
        ended = (wire.frames[at].flags & GHTTP_H2_FLAG_END_STREAM) != 0;
      }
    }
    return ended;
  }, 60000));
  EXPECT_EQ(content, size);
  EXPECT_EQ(gnio_budget_refused(b), 0u);
  EXPECT_LT(gnio_budget_peak(b), 512u * 1024);
}

// HTTP/2 has no field that says there is content of a length not known.
TEST(EchoHttp2, ReturnsContentOfNoDeclaredLength) {
  loopback::Server srv;
  EchoConfig echo{};
  srv.config.handler = echo_handler;
  srv.config.handler_user = &echo;
  srv.Start();
  Client c;
  ASSERT_TRUE(c.Connect(srv.port));
  ASSERT_TRUE(c.Send(h2rig::Preface() + h2rig::SettingsAck() +
      h2rig::Headers(1, h2rig::Post(), false) + h2rig::Data(1, "one ") +
      h2rig::Data(1, "two", true) + h2rig::Headers(3, h2rig::Post())));
  h2rig::Reader wire;
  std::string content[4];
  size_t taken = 0, at = 0;
  int ended = 0;
  EXPECT_TRUE(c.ReadUntil([&](const std::string & s) {
    wire.Add(s.substr(taken));
    taken = s.size();
    for (; at < wire.frames.size(); at++) {
      const auto & f = wire.frames[at];
      if (f.type == GHTTP_H2_DATA && f.stream < 4) {
        content[f.stream] += f.payload;
      }
      if ((f.type == GHTTP_H2_DATA || f.type == GHTTP_H2_HEADERS) &&
          (f.flags & GHTTP_H2_FLAG_END_STREAM) != 0) {
        ended++;
      }
    }
    return ended == 2;
  }, 10000));
  EXPECT_EQ(content[1], "one two") << "[check: echo-h2-content-unsaid]";
  EXPECT_EQ(content[3], "");
}

} // namespace

int main(int argc, char ** argv) {
#ifdef _WIN32
  WSADATA wsa;
  WSAStartup(MAKEWORD(2, 2), &wsa);
#endif
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
