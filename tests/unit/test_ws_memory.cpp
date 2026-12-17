/**
 * @file
 *
 * What WebSocket connections hold, measured through the server's memory
 * budget over real sockets: the worst case of one connection at the defaults
 * (a message held whole, the output queue full, compression state), and the
 * idle cost of many connections that have each carried a compressed message.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include "../ws_sock.h"

#include <cstdio>
#include <memory>
#include <string>
#include <vector>

namespace {

using namespace wssock;

// The bound one connection may hold at the defaults, measured and stated in
// the design document: a message held whole, the output bound and what the
// application has queued beside it, and the compression state.
constexpr size_t kWorstCaseBytes = (1u << 20) + (1u << 18);
// What a connection that is sent a message over the cap may hold while it is
// refused.
constexpr size_t kOverCapBytes = 64u << 10;
// What an idle connection may hold after carrying one compressed message.
constexpr size_t kIdleBytes = 80u << 10;

size_t InUse(WsServer & t) {
  return gnio_budget_in_use(gnio_server_budget(ghsrv_server_net(t.srv.server)));
}

TEST(WsMemory, OneConnectionAtItsWorstCaseHoldsNoMoreThanTheStatedBound) {
  WsServer t;
  t.srv.config.net_limits.budget_bytes = 256u << 20;
  t.seen.hold = true;          // the application never reads: a message stays whole
  t.seen.push_messages = 16;    // and what it queued waits beside the output bound
  t.Start();
  const size_t before = InUse(t);
  Client c;
  c.rcvbuf = 4096;             // and the client takes next to nothing
  ASSERT_TRUE(c.Connect(t.srv.port));
  ASSERT_TRUE(c.Send(Handshake("Sec-WebSocket-Extensions: permessage-deflate\r\n")));
  ASSERT_TRUE(c.ReadUntil(HeadIn));
  std::string big(t.srv.config.limits.ws_max_message_bytes * 3 / 4, 'x');
  uint32_t x = 5;
  for (char & ch : big) {
    x = x * 1664525u + 1013904223u;
    ch = static_cast<char>(x >> 24);
  }
  ASSERT_TRUE(c.Send(wsrig::binary(big)));
  size_t peak = 0;
  // Until the message is in, however long the host takes, and then on.
  ASSERT_TRUE(WaitFor([&] {
    peak = std::max(peak, InUse(t));
    return peak > before + big.size() / 2;
  })) << "the message was not held";
  for (int i = 0; i < 100; i++) {
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
    peak = std::max(peak, InUse(t));
  }
  const size_t held = peak > before ? peak - before : 0;
  std::printf("worst case of one connection: %zu bytes\n", held);
  EXPECT_GT(held, big.size() / 2) << "the message was not held";
  EXPECT_LE(held, kWorstCaseBytes) << "[check: ws-sock-worst-case]";
}

TEST(WsMemory, AMessageOverTheCapIsRefusedAndHoldsNothingNearItsSize) {
  WsServer t;
  t.srv.config.net_limits.budget_bytes = 256u << 20;
  t.Start();
  const size_t before = InUse(t);
  Client c;
  ASSERT_TRUE(c.Connect(t.srv.port));
  ASSERT_TRUE(c.Send(Handshake()));
  ASSERT_TRUE(c.ReadUntil(HeadIn));
  const std::string big(3u << 20, 'x'); // the cap is 1 MiB
  (void)c.Send(wsrig::binary(big));     // may meet the server's close
  size_t peak = 0;
  // Sampled until the server has refused it, or delivered it, however long the
  // host takes.
  ASSERT_TRUE(WaitFor([&] {
    peak = std::max(peak, InUse(t));
    std::lock_guard<std::mutex> g(t.seen.lock);
    return !t.seen.closes.empty() || !t.seen.messages.empty();
  }));
  const size_t held = peak > before ? peak - before : 0;
  std::printf("a message over the cap held: %zu bytes\n", held);
  std::lock_guard<std::mutex> g(t.seen.lock);
  // A message that was delivered was held whole, whether or not a sample saw it.
  ASSERT_TRUE(t.seen.messages.empty() && held <= kOverCapBytes)
      << "[check: ws-sock-over-cap-memory]";
  EXPECT_EQ(t.seen.closes[0], 1009);
}

TEST(WsMemory, ManyIdleConnectionsThatCarriedACompressedMessageHoldNoCompressionState) {
  WsServer t;
  t.srv.config.net_limits.budget_bytes = 512u << 20;
  t.Start();
  const size_t before = InUse(t);
  const size_t n = 150;
  std::vector<std::unique_ptr<Client>> clients;
  GHTTP_WsNegotiated neg = wsrig::deflate_negotiated(true, true);
  for (size_t i = 0; i < n; i++) {
    auto c = std::make_unique<Client>();
    ASSERT_TRUE(c->Connect(t.srv.port));
    ASSERT_TRUE(c->Send(Handshake("Sec-WebSocket-Extensions: permessage-deflate\r\n")));
    ASSERT_TRUE(c->ReadUntil(HeadIn));
    wsrig::Client w(&neg);
    ASSERT_TRUE(c->Send(w.Text(std::string(2000, 'z'))));
    clients.push_back(std::move(c));
  }
  ASSERT_TRUE(t.seen.WaitMessages(n));
  // Every echo read, so that nothing waits to be written.
  for (auto & c : clients) {
    ASSERT_EQ(FramesAfterHead(*c, 1).size(), 1u);
  }
  (void)WaitFor([&] { return InUse(t) <= before + n * kIdleBytes; });
  const size_t after = InUse(t);
  const size_t per = (after > before ? after - before : 0) / n;
  std::printf("idle cost of one compressed connection: %zu bytes\n", per);
  EXPECT_LE(per, kIdleBytes) << "[check: ws-sock-idle-state]";
}

} // namespace

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
