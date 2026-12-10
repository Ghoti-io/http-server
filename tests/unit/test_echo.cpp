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
#include "sha256.h"

#include "../../examples/echo.h"

#include <string>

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

} // namespace

int main(int argc, char ** argv) {
#ifdef _WIN32
  WSADATA wsa;
  WSAStartup(MAKEWORD(2, 2), &wsa);
#endif
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
