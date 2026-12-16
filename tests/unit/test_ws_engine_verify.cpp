/**
 * @file
 *
 * The WebSocket engine's clocks and ends, held at the points where a change
 * to them would otherwise go unseen (RFC 6455 sections 7.1.1 and 7.1.7): a
 * frame clock across a held delivery, a ping after a long gap, a second stop,
 * the write deadline, an allocation failure after our Close, a silent peer
 * after each kind of Close, and every timer fed a frame cut at every octet.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "../counting_allocator.h"
#include "../ws_rig.h"

using namespace wsrig;

namespace {

constexpr uint64_t kStart = 1000;

size_t CountOpcode(const std::vector<Frame> & f, int opcode) {
  size_t n = 0;
  for (const Frame & x : f) {
    n += x.opcode == opcode;
  }
  return n;
}

uint16_t LastCloseCode(const Rig & r, bool * clean = nullptr) {
  uint16_t code = 0;
  for (const Delivery & d : r.got) {
    if (d.type == GHSRV_WS_EV_CLOSE) {
      code = d.code;
      if (clean) {
        *clean = d.clean;
      }
    }
  }
  return code;
}

}  // namespace

TEST(WsEngineVerify, AFrameClockStartsAgainWhenTheApplicationReadsAfterAHeldPart) {
  Rig r;
  r.reading = false;
  r.params.streaming = 1;
  r.limits.ws_stream_chunk_bytes = 4;
  r.timeouts.body_min_bytes_per_second = 0;
  r.timeouts.ws_ping_interval_ms = 3600000;
  r.timeouts.ws_idle_ms = 7200000;
  ASSERT_EQ(r.Make(), GHSRV_OK);
  // A frame of 100 octets of which 20 have come: a part is held and the frame is open.
  std::string f = text(std::string(100, 'a'));
  r.Feed(f.substr(0, 20));
  ASSERT_TRUE(ghsrv_ws_has_delivery(r.ws));
  ASSERT_TRUE(ghsrv_ws_in_frame(r.ws));
  // The application is slow, but under the stall time; the peer is not blamed.
  r.At(kStart + 29000);
  EXPECT_EQ(ghsrv_ws_phase(r.ws), GHSRV_WS_OPEN);
  EXPECT_TRUE(r.TakeOne());
  // It reads again; the peer has the full stall time from now.
  r.At(kStart + 29000 + 29000);
  EXPECT_EQ(ghsrv_ws_phase(r.ws), GHSRV_WS_OPEN) << "[check: unfreeze-restarts-frame-clock]";
  r.At(kStart + 29000 + 30001);
  EXPECT_NE(ghsrv_ws_phase(r.ws), GHSRV_WS_OPEN);
}

TEST(WsEngineVerify, APingAfterALongGapIsOneAndTheNextIsAnIntervalFromNow) {
  Rig r;
  r.timeouts.ws_ping_interval_ms = 1000;
  r.timeouts.ws_idle_ms = 3600000;
  ASSERT_EQ(r.Make(), GHSRV_OK);
  r.At(kStart + 100000);
  EXPECT_EQ(CountOpcode(r.Frames(), 9), 1u);
  EXPECT_EQ(ghsrv_ws_next_deadline(r.ws), kStart + 100000 + 1000) << "[check: ping-catch-up]";
}

TEST(WsEngineVerify, ASecondStopWithAnEarlierDeadlineMovesTheDeadlineUp) {
  Rig r;
  r.timeouts.ws_close_ms = 3600000;
  r.timeouts.ws_ping_interval_ms = 3600000;
  r.timeouts.ws_idle_ms = 7200000;
  ASSERT_EQ(r.Make(), GHSRV_OK);
  ghsrv_ws_shutdown(r.ws, kStart, kStart + 50000);
  ghsrv_ws_shutdown(r.ws, kStart, kStart + 10000);
  r.Settle();
  EXPECT_EQ(ghsrv_ws_next_deadline(r.ws), kStart + 10000) << "[check: second-stop-earlier]";
  r.At(kStart + 10000);
  EXPECT_EQ(ghsrv_ws_phase(r.ws), GHSRV_WS_ABORTED);
  // A later deadline does not move it back.
  Rig q;
  q.timeouts.ws_close_ms = 3600000;
  ASSERT_EQ(q.Make(), GHSRV_OK);
  ghsrv_ws_shutdown(q.ws, kStart, kStart + 10000);
  ghsrv_ws_shutdown(q.ws, kStart, kStart + 50000);
  EXPECT_EQ(ghsrv_ws_next_deadline(q.ws), kStart + 10000);
}

TEST(WsEngineVerify, TheWriteDeadlineIsTheEarlierOfTheStallAndTheEndOfTheRateWindow) {
  Rig r;
  r.params.write_clocks = 1;
  r.write_out = false;
  r.timeouts.write_rate_grace_ms = 0;
  r.timeouts.write_rate_window_ms = 10000;
  r.timeouts.write_min_bytes_per_second = 1000;
  r.timeouts.write_stall_ms = 600000;
  r.timeouts.ws_ping_interval_ms = 3600000;
  r.timeouts.ws_idle_ms = 7200000;
  ASSERT_EQ(r.Make(), GHSRV_OK);
  size_t accepted = 0;
  std::string m(3000, 'w');
  ASSERT_EQ(ghsrv_ws_engine_send(r.ws, kStart, 0, reinterpret_cast<const uint8_t *>(m.data()), m.size(), 1, &accepted), GHSRV_OK);
  uint64_t d = ghsrv_ws_next_deadline(r.ws);
  EXPECT_GT(d, kStart);
  EXPECT_LE(d, kStart + 10000) << "[check: write-window-in-deadline]";
  // Nothing taken over a whole window: below the floor, ended.
  r.At(d);
  EXPECT_EQ(ghsrv_ws_phase(r.ws), GHSRV_WS_ABORTED);
}

TEST(WsEngineVerify, AnAllocationFailureAfterOurCloseEndsTheWebSocketAtOnce) {
  Rig r;
  ASSERT_EQ(r.Make(), GHSRV_OK);
  ASSERT_EQ(ghsrv_ws_engine_close(r.ws, kStart, 1000, nullptr, 0), GHSRV_OK);
  ghsrv_ws_out_of_memory(r.ws, kStart);
  r.Settle();
  EXPECT_EQ(ghsrv_ws_phase(r.ws), GHSRV_WS_ABORTED) << "[check: oom-after-close]";
  bool clean = true;
  EXPECT_EQ(LastCloseCode(r, &clean), 1006);
  EXPECT_FALSE(clean);
}

namespace {

enum class Cause { Idle, TooSlow, Stop, App };

/** A Close of every kind, then a peer that says nothing: the abort comes when the close time is up, and not before. */
void SilentAfter(Cause cause) {
  Rig r;
  r.timeouts.ws_ping_interval_ms = 1000;
  r.timeouts.ws_idle_ms = 4000;
  r.timeouts.ws_close_ms = 2000;
  r.timeouts.body_stall_ms = 3000;
  r.timeouts.body_min_bytes_per_second = 0;
  ASSERT_EQ(r.Make(), GHSRV_OK);
  uint64_t closed_at = kStart;
  switch (cause) {
    case Cause::Idle:
      closed_at = kStart + 4000;
      r.Feed(pong());
      r.At(closed_at);
      break;
    case Cause::TooSlow:
      r.Feed(text("abcd").substr(0, 3));
      closed_at = kStart + 3000;
      r.At(closed_at);
      break;
    case Cause::Stop:
      ghsrv_ws_shutdown(r.ws, kStart, kStart + 60000);
      r.Settle();
      break;
    case Cause::App:
      ASSERT_EQ(ghsrv_ws_engine_close(r.ws, kStart, 1000, nullptr, 0), GHSRV_OK);
      r.Settle();
      break;
  }
  ASSERT_EQ(ghsrv_ws_phase(r.ws), GHSRV_WS_CLOSING) << static_cast<int>(cause);
  ASSERT_EQ(CountOpcode(r.Frames(), 8), 1u);
  r.At(closed_at + 1999);
  EXPECT_EQ(ghsrv_ws_phase(r.ws), GHSRV_WS_CLOSING) << static_cast<int>(cause) << " [check: close-silent-peer]";
  r.At(closed_at + 2000);
  EXPECT_EQ(ghsrv_ws_phase(r.ws), GHSRV_WS_ABORTED) << static_cast<int>(cause);
  bool clean = true;
  EXPECT_EQ(LastCloseCode(r, &clean), 1006);
  EXPECT_FALSE(clean);
}

}  // namespace

TEST(WsEngineVerify, AnIdleCloseWithASilentPeerEndsAtTheCloseTime) { SilentAfter(Cause::Idle); }
TEST(WsEngineVerify, ASlowFramesCloseWithASilentPeerEndsAtTheCloseTime) { SilentAfter(Cause::TooSlow); }
TEST(WsEngineVerify, AStopsCloseWithASilentPeerEndsAtTheCloseTimeNotTheStopsDeadline) { SilentAfter(Cause::Stop); }
TEST(WsEngineVerify, AnApplicationsCloseWithASilentPeerEndsAtTheCloseTime) { SilentAfter(Cause::App); }

// ---- Every timer, with the frame cut at every octet ---------------------------------

TEST(WsEngineVerify, AFrameCutAtEveryOctetIsHeldToTheStallTimeAndNotBeyond) {
  std::string f = text(std::string(20, 'z'));
  for (size_t cut = 1; cut < f.size(); cut++) {
    {
      Rig r;
      r.timeouts.body_stall_ms = 3000;
      r.timeouts.body_min_bytes_per_second = 0;
      r.timeouts.ws_ping_interval_ms = 3600000;
      r.timeouts.ws_idle_ms = 7200000;
      ASSERT_EQ(r.Make(), GHSRV_OK);
      r.Feed(f.substr(0, cut));
      r.At(kStart + 2999);
      ASSERT_EQ(ghsrv_ws_phase(r.ws), GHSRV_WS_OPEN) << "cut " << cut << " [check: cut-frame-stall]";
      r.Feed(f.substr(cut));
      ASSERT_EQ(r.Joined().size(), 1u) << "cut " << cut;
      r.At(kStart + 100000);
      EXPECT_EQ(ghsrv_ws_phase(r.ws), GHSRV_WS_OPEN) << "cut " << cut;
    }
    {
      Rig r;
      r.timeouts.body_stall_ms = 3000;
      r.timeouts.body_min_bytes_per_second = 0;
      r.timeouts.ws_ping_interval_ms = 3600000;
      r.timeouts.ws_idle_ms = 7200000;
      ASSERT_EQ(r.Make(), GHSRV_OK);
      r.Feed(f.substr(0, cut));
      r.At(kStart + 3000);
      EXPECT_EQ(ghsrv_ws_phase(r.ws), GHSRV_WS_CLOSING) << "cut " << cut;
      EXPECT_EQ(CountOpcode(r.Frames(), 8), 1u) << "cut " << cut;
    }
  }
}

TEST(WsEngineVerify, TheIdleAndPingClocksAreTheSameWhateverTheOctetsComeBy) {
  std::string in = pong() + pong();
  for (int bytewise = 0; bytewise < 2; bytewise++) {
    Rig r;
    r.timeouts.ws_ping_interval_ms = 1000;
    r.timeouts.ws_idle_ms = 4000;
    ASSERT_EQ(r.Make(), GHSRV_OK);
    if (bytewise) {
      r.FeedBytewise(in);
    } else {
      r.Feed(in);
    }
    r.At(kStart + 999);
    EXPECT_EQ(CountOpcode(r.Frames(), 9), 0u) << bytewise;
    r.At(kStart + 1000);
    EXPECT_EQ(CountOpcode(r.Frames(), 9), 1u) << bytewise;
    r.At(kStart + 3999);
    EXPECT_EQ(ghsrv_ws_phase(r.ws), GHSRV_WS_OPEN) << bytewise;
    r.At(kStart + 4000);
    EXPECT_EQ(ghsrv_ws_phase(r.ws), GHSRV_WS_CLOSING) << bytewise;
  }
}

// ---- The memory a connection holds ---------------------------------------------------

TEST(WsEngineVerify, ThousandIdleCompressedConnectionsHoldNoCompressionState) {
  counting_allocator::Counting alloc;
  std::vector<std::unique_ptr<Rig>> rigs;
  size_t before = alloc.in_use.load();
  for (int i = 0; i < 1000; i++) {
    auto r = std::make_unique<Rig>();
    r->neg = deflate_negotiated(true, true);
    r->allocator = &alloc.allocator;
    ASSERT_EQ(r->Make(), GHSRV_OK);
    rigs.push_back(std::move(r));
  }
  size_t per = (alloc.in_use.load() - before) / 1000;
  // The engine, the codec and its queue: a few kilobytes, nothing like a compressor's 256 KiB.
  EXPECT_LT(per, 16384u) << "[check: idle-state-per-connection]";
}

TEST(WsEngineVerify, TheWorstCaseOfOneConnectionAtTheDefaultsIsWithinTheStatedFigure) {
  counting_allocator::Counting alloc;
  Rig r;
  r.neg = deflate_negotiated(true, true);
  r.allocator = &alloc.allocator;
  r.write_out = false;
  ASSERT_EQ(r.Make(), GHSRV_OK);
  GHTTP_WsLimits cl;
  ghttp_ws_limits_default(&cl);
  cl.max_buffered_bytes = 4u << 20;
  cl.max_message_bytes = cl.max_frame_payload = 4u << 20;
  Client c(&r.neg, &cl);
  // A message near the largest size in, held whole; the output queue full beside it.
  std::string big(r.limits.ws_max_message_bytes * 3 / 4, 'x');
  uint32_t x = 5;
  for (char & ch : big) {
    x = x * 1664525u + 1013904223u;
    ch = static_cast<char>(x >> 24);
  }
  r.Feed(c.Binary(big));
  std::string out(r.limits.output_max_bytes * 4, 'o');
  size_t accepted = 0;
  for (int i = 0; i < 8; i++) {
    (void)ghsrv_ws_engine_send(r.ws, r.now, 1, reinterpret_cast<const uint8_t *>(out.data()), out.size(), 1, &accepted);
  }
  size_t bound = r.limits.ws_max_message_bytes + r.limits.ws_max_message_bytes / 2
      + r.limits.output_max_bytes + GHSRV_WS_FRAME_WORST(GHSRV_WS_SEND_QUANTUM_MAX) + GHSRV_WS_CONTROL_SLACK
      + (1u << 20);
  EXPECT_LE(alloc.peak.load(), bound) << "peak " << alloc.peak.load() << " [check: worst-case-memory]";
}

TEST(WsEngineVerify, OctetsHandedToOutputConsumeBeyondWhatIsQueuedAreRefused) {
  Rig r;
  r.write_out = false;
  ASSERT_EQ(r.Make(), GHSRV_OK);
  ASSERT_EQ(ghsrv_ws_engine_ping(r.ws, kStart, nullptr, 0), GHSRV_OK);
  size_t n = ghsrv_ws_output_size(r.ws);
  EXPECT_EQ(ghsrv_ws_output_consume(r.ws, kStart, n + 1), GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_ws_output_consume(r.ws, kStart, 0), GHSRV_OK);
  EXPECT_EQ(ghsrv_ws_output_size(r.ws), n);
}

TEST(WsEngineVerify, NothingIsOutputAfterAnAbort) {
  Rig r;
  r.write_out = false;
  ASSERT_EQ(r.Make(), GHSRV_OK);
  ASSERT_EQ(ghsrv_ws_engine_ping(r.ws, kStart, nullptr, 0), GHSRV_OK);
  ghsrv_ws_abort(r.ws, kStart);
  size_t n = 99;
  EXPECT_EQ(ghsrv_ws_output(r.ws, &n), nullptr);
  EXPECT_EQ(n, 0u);
  EXPECT_EQ(ghsrv_ws_output_size(r.ws), 0u);
  EXPECT_EQ(ghsrv_ws_engine_ping(r.ws, kStart, nullptr, 0), GHSRV_ERR_CANCELLED);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
