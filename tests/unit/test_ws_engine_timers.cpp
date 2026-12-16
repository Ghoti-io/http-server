/**
 * @file
 *
 * The WebSocket engine's clocks (src/engine/ws.c; RFC 6455 sections 5.5.2,
 * 5.5.3 and 7.1.1): ping, idle, a frame in progress, the closing handshake,
 * output the peer does not take, and a stop. Each fires when it should, does
 * not fire a millisecond before, and does not touch the peer that keeps its
 * side of it. Time is virtual; the engine reads no clock.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "../ws_rig.h"

using namespace wsrig;

namespace {

constexpr uint64_t kStart = 1000;

const uint8_t * U(const std::string & s) {
  return reinterpret_cast<const uint8_t *>(s.data());
}

size_t CountOpcode(const std::vector<Frame> & f, int opcode) {
  size_t n = 0;
  for (const Frame & x : f) {
    n += x.opcode == opcode;
  }
  return n;
}

}  // namespace

// ---- Ping and idle ------------------------------------------------------------

TEST(WsEngineTimers, APingGoesOutAtTheIntervalAndNotAMillisecondBefore) {
  Rig r;
  r.now = kStart;
  ASSERT_EQ(r.Make(), GHSRV_OK);
  r.At(kStart + 30000 - 1);
  EXPECT_EQ(CountOpcode(r.Frames(), 9), 0u);
  r.At(kStart + 30000);
  ASSERT_EQ(CountOpcode(r.Frames(), 9), 1u) << "[check: no-ping]";
  EXPECT_TRUE(r.Frames().back().payload.empty());
  r.At(kStart + 60000 - 1);
  EXPECT_EQ(CountOpcode(r.Frames(), 9), 1u);
  r.At(kStart + 60000);
  EXPECT_EQ(CountOpcode(r.Frames(), 9), 2u);
}

TEST(WsEngineTimers, TheIntervalRunsFromTheLastFrameReceivedNotFromTheOpening) {
  Rig r;
  ASSERT_EQ(r.Make(), GHSRV_OK);
  r.At(kStart + 10000);
  r.Feed(pong(""));  // not a delivery: taking one would restart the clocks by itself
  r.At(kStart + 30000);  // thirty seconds from the opening, twenty from the frame
  EXPECT_EQ(CountOpcode(r.Frames(), 9), 0u) << "[check: ping-from-open]";
  r.At(kStart + 40000);
  EXPECT_EQ(CountOpcode(r.Frames(), 9), 1u);
}

TEST(WsEngineTimers, APeerThatIsSilentForTheIdleTimeIsClosedWith1000) {
  Rig r;
  ASSERT_EQ(r.Make(), GHSRV_OK);
  r.At(kStart + 120000 - 1);
  EXPECT_EQ(ghsrv_ws_phase(r.ws), GHSRV_WS_OPEN);
  r.At(kStart + 120000);
  EXPECT_EQ(ghsrv_ws_phase(r.ws), GHSRV_WS_CLOSING) << "[check: idle-never]";
  std::vector<Frame> f = r.Frames();
  ASSERT_FALSE(f.empty());
  EXPECT_EQ(f.back().opcode, 8);
  EXPECT_EQ(f.back().code(), 1000);
  EXPECT_EQ(f.back().payload.substr(2), "idle");
}

TEST(WsEngineTimers, AnyFrameRestartsTheIdleTimeAPongIncluded) {
  Rig r;
  ASSERT_EQ(r.Make(), GHSRV_OK);
  r.At(kStart + 100000);
  r.Feed(pong());
  r.At(kStart + 120000);
  EXPECT_EQ(ghsrv_ws_phase(r.ws), GHSRV_WS_OPEN) << "[check: pong-no-reset]";
  r.At(kStart + 100000 + 120000 - 1);
  EXPECT_EQ(ghsrv_ws_phase(r.ws), GHSRV_WS_OPEN);
  r.At(kStart + 100000 + 120000);
  EXPECT_EQ(ghsrv_ws_phase(r.ws), GHSRV_WS_CLOSING);
}

TEST(WsEngineTimers, AnHonestPeerThatAnswersEveryPingIsNeverIdle) {
  Rig r;
  ASSERT_EQ(r.Make(), GHSRV_OK);
  for (int i = 1; i <= 100; i++) {
    r.At(kStart + 30000 * i);
    r.Feed(pong());
  }
  EXPECT_EQ(ghsrv_ws_phase(r.ws), GHSRV_WS_OPEN);
  EXPECT_GE(CountOpcode(r.Frames(), 9), 100u);
}

TEST(WsEngineTimers, ThePeersClocksStandStillWhileTheApplicationIsNotReading) {
  Rig r;
  r.reading = false;
  ASSERT_EQ(r.Make(), GHSRV_OK);
  std::string in = text("held");
  size_t used = 0;
  ghsrv_ws_feed(r.ws, r.now, U(in), in.size(), &used);
  ASSERT_TRUE(ghsrv_ws_has_delivery(r.ws));
  r.now = kStart + 600000;
  ghsrv_ws_tick(r.ws, r.now);
  EXPECT_EQ(ghsrv_ws_phase(r.ws), GHSRV_WS_OPEN) << "[check: idle-while-paused]";
  EXPECT_EQ(ghsrv_ws_next_deadline(r.ws), GHSRV_DEADLINE_NONE);
  r.Flush();
  EXPECT_EQ(CountOpcode(r.Frames(), 9), 0u);
  // Reading again: the clocks begin from now.
  ASSERT_TRUE(r.TakeOne());
  EXPECT_EQ(ghsrv_ws_next_deadline(r.ws), r.now + 30000);
  r.At(r.now + 29999);
  EXPECT_EQ(CountOpcode(r.Frames(), 9), 0u);
  r.At(kStart + 600000 + 30000);
  EXPECT_EQ(CountOpcode(r.Frames(), 9), 1u);
}

TEST(WsEngineTimers, TheNextDeadlineIsTheLeastOfTheClocksThatRun) {
  Rig r;
  ASSERT_EQ(r.Make(), GHSRV_OK);
  EXPECT_EQ(ghsrv_ws_next_deadline(r.ws), kStart + 30000);
  r.At(kStart + 30000);
  EXPECT_EQ(ghsrv_ws_next_deadline(r.ws), kStart + 60000);
  // A frame in progress adds its own.
  std::string f = text(std::string(100, 'a'));
  r.Feed(f.substr(0, 10));
  EXPECT_EQ(ghsrv_ws_next_deadline(r.ws), r.now + 20000);  // the first rate window, after the grace period
}

// ---- A frame in progress ------------------------------------------------------

TEST(WsEngineTimers, AFrameThatStallsIsClosedWith1008) {
  Rig r;
  r.timeouts.body_min_bytes_per_second = 0;  // the stall alone
  ASSERT_EQ(r.Make(), GHSRV_OK);
  std::string f = text(std::string(100, 'a'));
  r.Feed(f.substr(0, 20));
  r.At(r.now + 30000 - 1);
  EXPECT_EQ(ghsrv_ws_phase(r.ws), GHSRV_WS_OPEN);
  r.At(r.now + 1);
  EXPECT_EQ(ghsrv_ws_phase(r.ws), GHSRV_WS_CLOSING);
  ASSERT_FALSE(r.Frames().empty());
  EXPECT_EQ(r.Frames().back().code(), 1008);
  EXPECT_EQ(r.Frames().back().payload.substr(2), "too slow");
}

TEST(WsEngineTimers, ThePartOfAHeaderIsAFrameInProgressToo) {
  Rig r;
  r.timeouts.body_min_bytes_per_second = 0;
  ASSERT_EQ(r.Make(), GHSRV_OK);
  std::string f = text("x");
  r.Feed(f.substr(0, 1));
  EXPECT_TRUE(ghsrv_ws_in_frame(r.ws));
  r.At(r.now + 30000);
  EXPECT_EQ(ghsrv_ws_phase(r.ws), GHSRV_WS_CLOSING) << "[check: frame-clock-header]";
}

TEST(WsEngineTimers, OneOctetASecondInsideABigFrameIsProgressAndStillBelowTheFloor) {
  // One octet a second is progress to the stall clock and a failure of the rate floor.
  Rig r;
  r.limits.ws_max_frame_payload = 1u << 20;
  ASSERT_EQ(r.Make(), GHSRV_OK);
  std::string f = frame(2, std::string(500000, 'z'));
  r.Feed(f.substr(0, 14));  // the header and some payload
  uint64_t t = r.now;
  size_t off = 14;
  for (int i = 0; i < 40 && ghsrv_ws_phase(r.ws) == GHSRV_WS_OPEN; i++) {
    t += 1000;
    r.now = t;
    ghsrv_ws_tick(r.ws, t);
    r.Feed(f.substr(off, 1));
    off++;
  }
  EXPECT_EQ(ghsrv_ws_phase(r.ws), GHSRV_WS_CLOSING) << "[check: frame-rate-floor]";
  ASSERT_FALSE(r.Frames().empty());
  EXPECT_EQ(r.Frames().back().code(), 1008);
  // Closed once the first full window after the grace period ended: 10 s grace, then 10 s.
  EXPECT_LE(t - kStart, 22000u);
}

TEST(WsEngineTimers, AnHonestSlowPeerAtTwiceTheFloorSendsALargeFrame) {
  Rig r;
  ASSERT_EQ(r.Make(), GHSRV_OK);
  std::string f = frame(2, std::string(61440, 'k'));
  size_t off = 0;
  uint64_t t = r.now;
  while (off < f.size()) {
    size_t n = std::min<size_t>(2048, f.size() - off);  // twice the floor
    r.Feed(f.substr(off, n));
    off += n;
    t += 1000;
    r.At(t);
  }
  ASSERT_EQ(r.got.size(), 1u);
  EXPECT_EQ(r.got[0].data.size(), 61440u);
  EXPECT_EQ(ghsrv_ws_phase(r.ws), GHSRV_WS_OPEN);
}

TEST(WsEngineTimers, EachFrameOfAMessageHasAClockOfItsOwn) {
  Rig r;
  ASSERT_EQ(r.Make(), GHSRV_OK);
  // A frame takes eight seconds in two halves, then twenty seconds pass: a
  // message of five such frames is slow, each frame is fine.
  for (int i = 0; i < 5; i++) {
    std::string f = frame(i == 0 ? 2 : 0, std::string(100, 'a'), i == 4);
    r.Feed(f.substr(0, 50));
    r.At(r.now + 8000);
    r.Feed(f.substr(50));
    r.At(r.now + 20000);
  }
  EXPECT_EQ(ghsrv_ws_phase(r.ws), GHSRV_WS_OPEN) << "[check: frame-clock-per-message]";
  ASSERT_EQ(r.got.size(), 1u);
}

TEST(WsEngineTimers, TheClocksOfAFrameAreNotRunWhileTheDeliveryIsHeld) {
  Rig r;
  r.reading = false;
  r.params.streaming = 1;
  r.limits.ws_stream_chunk_bytes = 8;
  ASSERT_EQ(r.Make(), GHSRV_OK);
  std::string f = binary(std::string(100, 'p'));
  size_t used = 0;
  ghsrv_ws_feed(r.ws, r.now, U(f), 30, &used);  // a part is held, the frame is not over
  ASSERT_TRUE(ghsrv_ws_has_delivery(r.ws));
  r.now += 100000;
  ghsrv_ws_tick(r.ws, r.now);
  EXPECT_EQ(ghsrv_ws_phase(r.ws), GHSRV_WS_OPEN);
}

// ---- The closing handshake ---------------------------------------------------

TEST(WsEngineTimers, ThePeerOwesAnAnswerFromTheMomentOurCloseHasLeft) {
  Rig r;
  r.write_out = false;
  ASSERT_EQ(r.Make(), GHSRV_OK);
  ASSERT_EQ(ghsrv_ws_engine_close(r.ws, r.now, 1000, nullptr, 0), GHSRV_OK);
  // The transport takes the Close eight seconds later.
  r.At(r.now + 8000);
  EXPECT_EQ(ghsrv_ws_phase(r.ws), GHSRV_WS_CLOSING) << "[check: close-timer-from-queue]";
  r.Flush();
  uint64_t left = r.now;
  r.At(left + 5000 - 1);
  EXPECT_EQ(ghsrv_ws_phase(r.ws), GHSRV_WS_CLOSING);
  r.At(left + 5000);
  EXPECT_EQ(ghsrv_ws_phase(r.ws), GHSRV_WS_ABORTED) << "[check: close-timer-off]";
  ASSERT_EQ(r.got.size(), 1u);
  EXPECT_EQ(r.got[0].type, GHSRV_WS_EV_CLOSE);
  EXPECT_EQ(r.got[0].code, 1006);
  EXPECT_FALSE(r.got[0].clean);
}

TEST(WsEngineTimers, APeerThatAnswersInTimeEndsItCleanly) {
  Rig r;
  ASSERT_EQ(r.Make(), GHSRV_OK);
  ASSERT_EQ(ghsrv_ws_engine_close(r.ws, r.now, 1000, nullptr, 0), GHSRV_OK);
  r.Settle();
  r.At(r.now + 4999);
  r.Feed(close_frame(1000));
  EXPECT_EQ(ghsrv_ws_phase(r.ws), GHSRV_WS_DONE);
  EXPECT_EQ(ghsrv_ws_next_deadline(r.ws), GHSRV_DEADLINE_NONE);
  ASSERT_EQ(r.got.size(), 1u);
  EXPECT_TRUE(r.got[0].clean);
}

// ---- Output the peer does not take (HTTP/1.1) ---------------------------------

TEST(WsEngineTimers, OutputThePeerDoesNotTakeEndsTheWebSocketAfterTheStall) {
  Rig r;
  r.timeouts.write_min_bytes_per_second = 0;  // the stall alone
  r.params.write_clocks = 1;
  r.write_out = false;
  ASSERT_EQ(r.Make(), GHSRV_OK);
  size_t accepted = 0;
  ASSERT_EQ(ghsrv_ws_engine_send(r.ws, r.now, 1, U("hello"), 5, 1, &accepted), GHSRV_OK);
  uint64_t t = r.now;
  r.At(t + 29999);
  EXPECT_NE(ghsrv_ws_phase(r.ws), GHSRV_WS_ABORTED);
  r.At(t + 30000);
  EXPECT_EQ(ghsrv_ws_phase(r.ws), GHSRV_WS_ABORTED) << "[check: write-clock-h1]";
  EXPECT_EQ(ghsrv_ws_output_size(r.ws), 0u);
}

TEST(WsEngineTimers, AFastReaderIsNotTouchedByTheWriteClocks) {
  Rig r;
  r.params.write_clocks = 1;
  r.timeouts.ws_ping_interval_ms = 3600000;
  r.timeouts.ws_idle_ms = 7200000;  // the peer says nothing in 200 s; only the write clocks are on trial
  ASSERT_EQ(r.Make(), GHSRV_OK);
  size_t accepted = 0;
  for (int i = 0; i < 200; i++) {
    r.At(r.now + 1000);
    ASSERT_EQ(ghsrv_ws_engine_send(r.ws, r.now, 1, U("hello"), 5, 1, &accepted), GHSRV_OK);
    r.Settle();
  }
  EXPECT_NE(ghsrv_ws_phase(r.ws), GHSRV_WS_ABORTED);
}

TEST(WsEngineTimers, AWriteRateBelowTheFloorEndsItBeforeTheStall) {
  Rig r;
  r.params.write_clocks = 1;
  r.write_out = false;
  r.limits.output_max_bytes = 1u << 20;
  ASSERT_EQ(r.Make(), GHSRV_OK);
  size_t accepted = 0;
  std::string big(500000, 'w');
  ASSERT_EQ(ghsrv_ws_engine_send(r.ws, r.now, 1, U(big), big.size(), 1, &accepted), GHSRV_OK);
  uint64_t t = r.now;
  // The transport takes a hundred octets a second: progress, below the floor.
  for (int i = 1; i <= 40 && ghsrv_ws_phase(r.ws) != GHSRV_WS_ABORTED; i++) {
    r.now = t + 1000u * i;
    size_t n = 0;
    ghsrv_ws_output(r.ws, &n);
    ghsrv_ws_output_consume(r.ws, r.now, 100);
    ghsrv_ws_tick(r.ws, r.now);
  }
  EXPECT_EQ(ghsrv_ws_phase(r.ws), GHSRV_WS_ABORTED);
  EXPECT_LE(r.now - t, 25000u);
}

TEST(WsEngineTimers, OverHttp2TheCarriersClocksApplyAndTheEnginesDoNot) {
  Rig r;
  r.params.write_clocks = 0;
  r.timeouts.ws_ping_interval_ms = 3600000;
  r.timeouts.ws_idle_ms = 7200000;
  r.write_out = false;
  ASSERT_EQ(r.Make(), GHSRV_OK);
  size_t accepted = 0;
  ASSERT_EQ(ghsrv_ws_engine_send(r.ws, r.now, 1, U("hello"), 5, 1, &accepted), GHSRV_OK);
  r.At(r.now + 600000);
  EXPECT_EQ(ghsrv_ws_phase(r.ws), GHSRV_WS_OPEN);
}

// ---- A stop -------------------------------------------------------------------

TEST(WsEngineTimers, AStopSendsCloseGoingAway) {
  Rig r;
  ASSERT_EQ(r.Make(), GHSRV_OK);
  ghsrv_ws_shutdown(r.ws, r.now, r.now + 20000);
  r.Settle();
  ASSERT_FALSE(r.Frames().empty()) << "[check: drain-no-1001]";
  EXPECT_EQ(r.Frames().back().code(), 1001);
  EXPECT_EQ(ghsrv_ws_phase(r.ws), GHSRV_WS_CLOSING);
  r.Feed(close_frame(1001));
  EXPECT_EQ(ghsrv_ws_phase(r.ws), GHSRV_WS_DONE);
}

TEST(WsEngineTimers, AStopEndsAWebSocketWhoseDeadlineComesBeforeTheCloseTimer) {
  Rig r;
  ASSERT_EQ(r.Make(), GHSRV_OK);
  uint64_t t = r.now;
  ghsrv_ws_shutdown(r.ws, t, t + 2000);
  r.Settle();
  EXPECT_EQ(ghsrv_ws_next_deadline(r.ws), t + 2000);
  r.At(t + 1999);
  EXPECT_EQ(ghsrv_ws_phase(r.ws), GHSRV_WS_CLOSING);
  r.At(t + 2000);
  EXPECT_EQ(ghsrv_ws_phase(r.ws), GHSRV_WS_ABORTED) << "[check: drain-past-deadline]";
}

TEST(WsEngineTimers, AStopAfterTheEndChangesNothing) {
  Rig r;
  ASSERT_EQ(r.Make(), GHSRV_OK);
  ghsrv_ws_abort(r.ws, r.now);
  ghsrv_ws_shutdown(r.ws, r.now, r.now + 1);
  EXPECT_EQ(ghsrv_ws_phase(r.ws), GHSRV_WS_ABORTED);
  EXPECT_EQ(ghsrv_ws_next_deadline(r.ws), GHSRV_DEADLINE_NONE);
}

TEST(WsEngineTimers, TimeNeverGoesBack) {
  Rig r;
  ASSERT_EQ(r.Make(), GHSRV_OK);
  r.At(kStart + 30000);
  size_t pings = CountOpcode(r.Frames(), 9);
  ghsrv_ws_tick(r.ws, kStart + 10);
  r.Settle();
  EXPECT_EQ(CountOpcode(r.Frames(), 9), pings);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
