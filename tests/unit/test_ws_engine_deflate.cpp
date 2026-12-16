/**
 * @file
 *
 * permessage-deflate through the WebSocket engine (src/engine/ws.c; RFC
 * 7692): what is compressed, what an idle connection holds, that the
 * compressor's memory is the connection's own and is counted, and what a
 * decompression bomb costs (CVE-2018-1000518).
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "../counting_allocator.h"
#include "../ws_rig.h"

using namespace wsrig;

namespace {

const uint8_t * U(const std::string & s) {
  return reinterpret_cast<const uint8_t *>(s.data());
}

std::string Lorem(size_t n) {
  std::string s;
  const char * w[] = {"alpha ", "bravo ", "charlie ", "delta ", "echo ", "foxtrot "};
  uint32_t x = 7;
  while (s.size() < n) {
    x = x * 1103515245u + 12345u;
    s += w[(x >> 16) % 6];
  }
  s.resize(n);
  return s;
}

/** Deliveries of a Client's frames through the engine: the message the client meant. */
void ClientSends(Rig & r, Client & c, const std::string & m, bool bin = false) {
  r.Feed(bin ? c.Binary(m) : c.Text(m));
}

}  // namespace

TEST(WsEngineDeflate, ACompressedMessageIsInflatedAndSaysSo) {
  Rig r;
  r.neg = deflate_negotiated(true, true);
  ASSERT_EQ(r.Make(), GHSRV_OK);
  Client c(&r.neg);
  std::string m = Lorem(5000);
  ClientSends(r, c, m);
  ASSERT_EQ(r.got.size(), 1u);
  EXPECT_EQ(r.got[0].data, m);
  EXPECT_TRUE(r.got[0].compressed);
}

TEST(WsEngineDeflate, ShortMessagesGoOutUncompressedAndLongOnesCompressed) {
  Rig r;
  r.neg = deflate_negotiated(true, true);
  r.params.compress_min_bytes = GHSRV_WS_COMPRESS_MIN_DEFAULT;
  ASSERT_EQ(r.Make(), GHSRV_OK);
  size_t accepted = 0;
  ASSERT_EQ(ghsrv_ws_engine_send(r.ws, r.now, 0, U(std::string(100, 'a')), 100, 1, &accepted), GHSRV_OK);
  ASSERT_EQ(ghsrv_ws_engine_send(r.ws, r.now, 0, U(std::string(300, 'a')), 300, 1, &accepted), GHSRV_OK);
  r.Flush();
  std::vector<Frame> f = r.Frames();
  ASSERT_EQ(f.size(), 2u);
  EXPECT_EQ(f[0].rsv & 4, 0) << "[check: deflate-min]";
  EXPECT_EQ(f[0].payload.size(), 100u);
  EXPECT_EQ(f[1].rsv & 4, 4);
  EXPECT_LT(f[1].payload.size(), 100u);
}

TEST(WsEngineDeflate, ACompressedMessageSentInPartsIsOneCompressedMessage) {
  Rig r;
  r.neg = deflate_negotiated(true, true);
  ASSERT_EQ(r.Make(), GHSRV_OK);
  std::string m = Lorem(150000);
  size_t off = 0;
  while (off < m.size()) {
    size_t accepted = 0;
    ASSERT_EQ(ghsrv_ws_engine_send(r.ws, r.now, 1, U(m) + off, m.size() - off, 1, &accepted), GHSRV_OK);
    off += accepted;
    r.Flush();
  }
  // What the engine wrote is a message a client codec reads back whole.
  Client c(&r.neg);
  GHTTP_WsEvent ev;
  size_t used = 0;
  std::string wire = r.out;
  ASSERT_EQ(ghttp_ws_conn_feed(c.c, wire.data(), wire.size(), &used, &ev), GHTTP_OK);
  EXPECT_EQ(ev.type, GHTTP_WS_EVENT_BINARY);
  EXPECT_EQ(std::string(reinterpret_cast<const char *>(ev.data), ev.data_len), m);
}

TEST(WsEngineDeflate, ACompressionAllocationGoesThroughTheWebSocketsAllocator) {
  counting_allocator::Counting alloc;
  Rig r;
  r.neg = deflate_negotiated(true, true);
  r.allocator = &alloc.allocator;
  ASSERT_EQ(r.Make(), GHSRV_OK);
  Client c(&r.neg);
  size_t before = alloc.allocations.load();
  ClientSends(r, c, Lorem(100000));
  size_t after_receive = alloc.allocations.load();
  EXPECT_GT(after_receive, before + 3) << "[check: deflate-uncounted]";
  size_t accepted = 0;
  std::string m = Lorem(20000);
  ASSERT_EQ(ghsrv_ws_engine_send(r.ws, r.now, 0, U(m), m.size(), 1, &accepted), GHSRV_OK);
  EXPECT_GT(alloc.peak.load(), 40000u) << "the compressor's state is counted";
}

TEST(WsEngineDeflate, AnIdleConnectionAtTheDefaultPolicyHoldsNoCompressionState) {
  counting_allocator::Counting alloc;
  Rig r;
  r.neg = deflate_negotiated(true, true);
  r.allocator = &alloc.allocator;
  ASSERT_EQ(r.Make(), GHSRV_OK);
  size_t baseline = alloc.in_use.load();
  Client c(&r.neg);
  ClientSends(r, c, Lorem(100000));
  size_t accepted = 0;
  std::string m = Lorem(30000);
  ASSERT_EQ(ghsrv_ws_engine_send(r.ws, r.now, 0, U(m), m.size(), 1, &accepted), GHSRV_OK);
  r.Flush();
  // Three buffers keep up to 64 KiB each when idle; no window is kept.
  EXPECT_LT(alloc.in_use.load(), baseline + 3u * 65536u + 40000u);
}

TEST(WsEngineDeflate, ContextTakeoverKeepsTheWindowsAndSaysWhatItCosts) {
  counting_allocator::Counting alloc;
  Rig r;
  r.neg = deflate_negotiated(false, false);
  r.allocator = &alloc.allocator;
  ASSERT_EQ(r.Make(), GHSRV_OK);
  size_t baseline = alloc.in_use.load();
  Client c(&r.neg);
  ClientSends(r, c, Lorem(100000));
  size_t accepted = 0;
  std::string m = Lorem(30000);
  ASSERT_EQ(ghsrv_ws_engine_send(r.ws, r.now, 0, U(m), m.size(), 1, &accepted), GHSRV_OK);
  r.Flush();
  // Fifteen bits of window in both directions: the table in design.md.
  EXPECT_GT(alloc.in_use.load(), baseline + 600000u);
}

TEST(WsEngineDeflate, AMessageThatInflatesPastTheCapIsRefusedAtTheOctetAndHeldNoLarger) {
  counting_allocator::Counting alloc;
  Rig r;
  r.neg = deflate_negotiated(true, true);
  r.allocator = &alloc.allocator;
  ASSERT_EQ(r.Make(), GHSRV_OK);
  // The client may send what the server will not take.
  GHTTP_WsLimits big;
  ghttp_ws_limits_default(&big);
  big.max_message_bytes = 64u << 20;
  big.max_frame_payload = 8u << 20;
  big.max_buffered_bytes = 64u << 20;
  big.max_expansion_ratio = 0;
  Client c(&r.neg, &big);
  std::string wire = c.Binary(std::string(8u << 20, '\0'));
  ASSERT_LT(wire.size(), 20000u) << "an eight megabyte message in a few kilobytes";
  r.Feed(wire);
  ASSERT_EQ(r.got.size(), 1u);
  EXPECT_EQ(r.got[0].type, GHSRV_WS_EV_CLOSE);
  EXPECT_EQ(r.got[0].code, 1009) << "[check: bomb-uncapped]";
  EXPECT_LT(alloc.peak.load(), (r.limits.ws_max_message_bytes + (1u << 20)) * 3u);
}

TEST(WsEngineDeflate, TheExpansionRatioLimitEndsABombEarlierThanTheMessageCap) {
  Rig r;
  r.neg = deflate_negotiated(true, true);
  r.limits.ws_max_expansion_ratio = 20;
  ASSERT_EQ(r.Make(), GHSRV_OK);
  GHTTP_WsLimits big;
  ghttp_ws_limits_default(&big);
  Client c(&r.neg, &big);
  std::string wire = c.Binary(std::string(400000, '\0'));  // under the 1 MiB cap, over twenty to one
  r.Feed(wire);
  ASSERT_EQ(r.got.size(), 1u);
  EXPECT_EQ(r.got[0].type, GHSRV_WS_EV_CLOSE);
  EXPECT_EQ(r.got[0].code, 1009) << "[check: ratio-unset]";
}

TEST(WsEngineDeflate, DataThatDoesNotInflateIs1007AndTextThatInflatesToGarbageIs1007) {
  Rig r;
  r.neg = deflate_negotiated(true, true);
  ASSERT_EQ(r.Make(), GHSRV_OK);
  r.Feed(frame(2, std::string("\xff\xff\xff\xff", 4), true, true, 4));
  ASSERT_EQ(r.got.size(), 1u);
  EXPECT_EQ(r.got[0].code, 1007);
  Rig q;
  q.neg = deflate_negotiated(true, true);
  ASSERT_EQ(q.Make(), GHSRV_OK);
  Client c(&q.neg);
  std::string wire = c.Binary("\xff\xfe\xfd");  // compressed as binary, sent as text below
  // Build the text frame from the binary one's payload: the same compressed octets, opcode 1.
  ASSERT_GE(wire.size(), 6u);
  wire[0] = static_cast<char>((static_cast<uint8_t>(wire[0]) & 0xf0) | 1);
  q.Feed(wire);
  ASSERT_EQ(q.got.size(), 1u);
  EXPECT_EQ(q.got[0].code, 1007);
}

TEST(WsEngineDeflate, AnRsv1BitWhereNothingWasNegotiatedIs1002) {
  Rig r;
  ASSERT_EQ(r.Make(), GHSRV_OK);
  r.Feed(frame(1, "x", true, true, 4));
  ASSERT_EQ(r.got.size(), 1u);
  EXPECT_EQ(r.got[0].code, 1002);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
