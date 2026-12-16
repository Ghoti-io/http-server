/**
 * @file
 *
 * The WebSocket engine where a hostile peer or an application at the edge of
 * its bounds meets it (RFC 6455 sections 5.5 and 7): the queue's margin, the
 * closing handshake with a delivery held, grace for late output, text offered
 * again, the sums of the limits, and what follows the peer's Close.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "../ws_rig.h"

using namespace wsrig;

namespace {

const uint8_t * U(const std::string & s) {
  return reinterpret_cast<const uint8_t *>(s.data());
}

/** What a client codec reads of the engine's output: the messages, joined. */
struct Reader {
  GHTTP_WsConn * c = nullptr;
  std::vector<std::string> messages;
  std::string acc;
  Reader() { EXPECT_EQ(ghttp_ws_conn_create(nullptr, GHTTP_WS_CLIENT, nullptr, nullptr, &c), GHTTP_OK); }
  explicit Reader(const GHTTP_WsNegotiated * neg) {
    GHTTP_WsLimits l;
    ghttp_ws_limits_default(&l);
    l.max_message_bytes = l.max_frame_payload = 8u << 20;
    EXPECT_EQ(ghttp_ws_conn_create(nullptr, GHTTP_WS_CLIENT, &l, neg, &c), GHTTP_OK);
  }
  ~Reader() { ghttp_ws_conn_destroy(c); }
  void Read(const std::string & wire) {
    size_t off = 0;
    while (off < wire.size()) {
      GHTTP_WsEvent ev;
      size_t used = 0;
      ASSERT_EQ(ghttp_ws_conn_feed(c, wire.data() + off, wire.size() - off, &used, &ev), GHTTP_OK);
      off += used;
      if (ev.type == GHTTP_WS_EVENT_TEXT || ev.type == GHTTP_WS_EVENT_BINARY) {
        messages.emplace_back(reinterpret_cast<const char *>(ev.data), ev.data_len);
      }
      if (used == 0 && ev.type == GHTTP_WS_EVENT_NEED_MORE) {
        break;
      }
    }
    size_t n = 0;
    ghttp_ws_conn_output(c, &n);
    ghttp_ws_conn_output_consume(c, n);
  }
};

}  // namespace

// ---- A compressed frame is never refused for the queue's room ------------------

TEST(WsEngineReview, ACompressedSendNeverFailsForBackpressure) {
  Rig r;
  r.neg = deflate_negotiated(true, true);
  r.write_out = false;
  ASSERT_EQ(r.Make(), GHSRV_OK);
  // Data that compresses by a few percent: a frame lands near the bound.
  std::string m(900 * 1024, '\0');
  uint32_t x = 7;
  for (char & ch : m) {
    x = x * 1664525u + 1013904223u;
    ch = static_cast<char>(48 + (x >> 24) % 200 % 64);
  }
  Reader peer(&r.neg);
  size_t off = 0;
  for (int guard = 0; guard < 10000 && off < m.size(); guard++) {
    size_t accepted = 0;
    GHSRV_Result res = ghsrv_ws_engine_send(r.ws, r.now, 1, U(m) + off, m.size() - off, 1, &accepted);
    ASSERT_EQ(res, GHSRV_OK) << "off " << off;
    off += accepted;
    r.Flush();
  }
  ASSERT_EQ(off, m.size());
  peer.Read(r.out);
  ASSERT_EQ(peer.messages.size(), 1u);
  EXPECT_EQ(peer.messages[0], m);
}

TEST(WsEngineReview, ACompressedFrameIsAdmittedWhenTheQueueIsJustUnderItsBound) {
  Rig r;
  r.neg = deflate_negotiated(true, true);
  r.write_out = false;
  ASSERT_EQ(r.Make(), GHSRV_OK);
  std::string a(r.limits.output_max_bytes - 5000, '\0');
  uint32_t x = 11;
  for (char & ch : a) {
    x = x * 1664525u + 1013904223u;
    ch = static_cast<char>(x >> 24);
  }
  size_t accepted = 0;
  ASSERT_EQ(ghsrv_ws_engine_send(r.ws, r.now, 1, U(a), a.size(), 1, &accepted), GHSRV_OK);
  ASSERT_LT(ghsrv_ws_output_size(r.ws), r.limits.output_max_bytes);
  std::string b(GHSRV_WS_SEND_QUANTUM_MAX, '\0');
  for (char & ch : b) {
    x = x * 1664525u + 1013904223u;
    ch = static_cast<char>(x >> 24);
  }
  EXPECT_EQ(ghsrv_ws_engine_send(r.ws, r.now, 1, U(b), b.size(), 1, &accepted), GHSRV_OK)
      << "[check: send-compressed-admit]";
  EXPECT_EQ(accepted, b.size());
}

TEST(WsEngineReview, TheQueueStaysWithinItsStatedBoundWithTheConsumerStalled) {
  Rig r;
  r.neg = deflate_negotiated(true, true);
  r.write_out = false;
  ASSERT_EQ(r.Make(), GHSRV_OK);
  std::string m(400 * 1024, 'x');
  uint32_t x = 3;
  for (char & ch : m) {
    x = x * 1664525u + 1013904223u;
    ch = static_cast<char>(x >> 24);  // incompressible: the worst case of a frame
  }
  size_t bound = r.limits.output_max_bytes + GHSRV_WS_FRAME_WORST(GHSRV_WS_SEND_QUANTUM_MAX)
      + GHSRV_WS_CONTROL_SLACK;
  size_t accepted = 0;
  for (int i = 0; i < 4; i++) {
    ASSERT_EQ(ghsrv_ws_engine_send(r.ws, r.now, 1, U(m), m.size(), 1, &accepted), GHSRV_OK);
    r.Flush();
  }
  ASSERT_EQ(ghsrv_ws_engine_send(r.ws, r.now, 1, U(m), m.size(), 0, &accepted), GHSRV_OK);
  EXPECT_LE(ghsrv_ws_output_size(r.ws), bound);
}

// ---- Close and Ping have room of their own ------------------------------------

namespace {

/** Fill the queue with Pings the way an application that pings in a loop does. */
size_t FillWithPings(Rig & r, bool down_to_empty = false) {
  std::string body(125, 'p');
  size_t n = 0;
  for (bool empty = false;;) {
    GHSRV_Result res = empty ? ghsrv_ws_engine_ping(r.ws, r.now, nullptr, 0)
                             : ghsrv_ws_engine_ping(r.ws, r.now, U(body), body.size());
    if (res == GHSRV_ERR_LIMIT && !empty && down_to_empty) {
      empty = true;  // what is left may hold the smaller ones
      continue;
    }
    if (res != GHSRV_OK) {
      EXPECT_EQ(res, GHSRV_ERR_LIMIT);
      return n;
    }
    n++;
    if (n > 100000) {
      ADD_FAILURE() << "pings were never refused";
      return n;
    }
  }
}

}  // namespace

TEST(WsEngineReview, AnApplicationThatPingsInALoopIsRefusedBeforeTheRoomOfTheCloseAndThePongIsUsed) {
  Rig r;
  r.write_out = false;
  ASSERT_EQ(r.Make(), GHSRV_OK);
  size_t pings = FillWithPings(r);
  EXPECT_GE(pings, 2u);
  size_t have = ghsrv_ws_output_size(r.ws);
  size_t bound = r.limits.output_max_bytes + GHSRV_WS_FRAME_WORST(GHSRV_WS_SEND_QUANTUM_MAX)
      + GHSRV_WS_CONTROL_SLACK;
  // What is left holds a Pong and a Close.
  EXPECT_GE(bound - have, 2 * GHSRV_WS_CONTROL_MAX) << "[check: ping-unreserved]";
  // The peer's Ping is answered, not failed for want of room.
  r.reading = true;
  r.Feed(ping(std::string(125, 'q')));
  EXPECT_EQ(ghsrv_ws_phase(r.ws), GHSRV_WS_OPEN) << "[check: pong-room]";
  for (const Delivery & d : r.got) {
    EXPECT_NE(d.type, GHSRV_WS_EV_CLOSE);
  }
}

TEST(WsEngineReview, ACloseIsQueuedWithTheQueueFullOfPings) {
  Rig r;
  r.write_out = false;
  ASSERT_EQ(r.Make(), GHSRV_OK);
  FillWithPings(r);
  EXPECT_EQ(ghsrv_ws_engine_close(r.ws, r.now, 1000, nullptr, 0), GHSRV_OK);
  EXPECT_EQ(ghsrv_ws_phase(r.ws), GHSRV_WS_CLOSING);
}

TEST(WsEngineReview, AStopSendsItsCloseWithTheQueueFullOfPings) {
  Rig r;
  r.write_out = false;
  ASSERT_EQ(r.Make(), GHSRV_OK);
  FillWithPings(r);
  ghsrv_ws_shutdown(r.ws, r.now, r.now + 20000);
  EXPECT_EQ(ghsrv_ws_phase(r.ws), GHSRV_WS_CLOSING) << "[check: drain-full-queue]";
  r.write_out = true;
  r.Flush();
  std::vector<Frame> f = r.Frames();
  ASSERT_FALSE(f.empty());
  EXPECT_EQ(f.back().code(), 1001);
}

TEST(WsEngineReview, TheIdleCloseIsQueuedWithTheQueueFullAndNoDeadlineIsLeftInThePast) {
  Rig r;
  r.write_out = false;
  r.params.write_clocks = 0;  // the arrangement of HTTP/2: the carrier has the write clocks
  ASSERT_EQ(r.Make(), GHSRV_OK);
  FillWithPings(r, true);
  uint64_t t = r.now + 130000;
  r.At(t);
  EXPECT_EQ(ghsrv_ws_phase(r.ws), GHSRV_WS_CLOSING) << "[check: idle-full-queue]";
  uint64_t d = ghsrv_ws_next_deadline(r.ws);
  EXPECT_TRUE(d == GHSRV_DEADLINE_NONE || d > t) << d;
}

TEST(WsEngineReview, APingThatCannotBeQueuedStillMovesItsClock) {
  Rig r;
  r.write_out = false;
  r.params.write_clocks = 0;
  r.timeouts.ws_idle_ms = 3600000;
  ASSERT_EQ(r.Make(), GHSRV_OK);
  FillWithPings(r, true);
  for (int i = 1; i <= 12; i++) {
    uint64_t t = r.now + 30000u * i;
    r.At(t);
    uint64_t d = ghsrv_ws_next_deadline(r.ws);
    ASSERT_TRUE(d == GHSRV_DEADLINE_NONE || d > t) << "after tick " << i << " [check: ping-clock-stuck]";
  }
}

// ---- The write grace is given each time output begins to wait ------------------

TEST(WsEngineReview, TheWriteGraceAppliesToOutputThatBeginsLongAfterTheLast) {
  Rig r;
  r.params.write_clocks = 1;
  r.write_out = false;
  r.timeouts.write_rate_grace_ms = 10000;
  r.timeouts.write_rate_window_ms = 1000;
  r.timeouts.write_min_bytes_per_second = 1000;
  r.timeouts.write_stall_ms = 600000;
  r.timeouts.ws_ping_interval_ms = 3600000;
  r.timeouts.ws_idle_ms = 7200000;
  ASSERT_EQ(r.Make(), GHSRV_OK);
  r.At(r.now + 1000000);
  size_t accepted = 0;
  std::string m(4000, 'w');
  ASSERT_EQ(ghsrv_ws_engine_send(r.ws, r.now, 1, U(m), m.size(), 1, &accepted), GHSRV_OK);
  uint64_t t = r.now;
  // One octet every half second: far below the floor, but inside the grace.
  for (int i = 1; i <= 15; i++) {
    r.now = t + 500u * i;
    ghsrv_ws_output_consume(r.ws, r.now, 1);
    ghsrv_ws_tick(r.ws, r.now);
  }
  EXPECT_NE(ghsrv_ws_phase(r.ws), GHSRV_WS_ABORTED) << "[check: write-grace-per-output]";
  // Past the grace the floor applies.
  for (int i = 16; i <= 40 && ghsrv_ws_phase(r.ws) != GHSRV_WS_ABORTED; i++) {
    r.now = t + 500u * i;
    ghsrv_ws_output_consume(r.ws, r.now, 1);
    ghsrv_ws_tick(r.ws, r.now);
  }
  EXPECT_EQ(ghsrv_ws_phase(r.ws), GHSRV_WS_ABORTED);
}

// ---- A Close sent while a delivery is held -----------------------------------------

TEST(WsEngineReview, ACloseSentWhileAMessageIsHeldIsAnsweredAndTheCloseTimerDoesNotRunOut) {
  Rig r;
  r.reading = false;
  ASSERT_EQ(r.Make(), GHSRV_OK);
  size_t used = 0;
  std::string in = text("one") + text("two") + close_frame(1000, "bye");
  ASSERT_EQ(ghsrv_ws_feed(r.ws, r.now, U(in), in.size(), &used), GHSRV_OK);
  ASSERT_TRUE(ghsrv_ws_has_delivery(r.ws));
  EXPECT_EQ(ghsrv_ws_engine_close(r.ws, r.now, 1001, nullptr, 0), GHSRV_OK);
  r.Flush();
  // The held message is dropped with the application's word that it is done,
  // and reading goes on to the peer's Close.
  EXPECT_TRUE(ghsrv_ws_wants_read(r.ws)) << "[check: close-while-held]";
  r.reading = true;
  r.Feed(in.substr(used));
  r.At(r.now + 4999);
  r.Settle();
  EXPECT_EQ(ghsrv_ws_phase(r.ws), GHSRV_WS_DONE);
  std::vector<Delivery> d = r.Joined();
  ASSERT_EQ(d.size(), 1u) << "[check: closing-discards]";
  EXPECT_EQ(d[0].type, GHSRV_WS_EV_CLOSE);
  EXPECT_EQ(d[0].code, 1000);
  EXPECT_TRUE(d[0].clean);
}

TEST(WsEngineReview, AStopWhileAMessageIsHeldEndsWithThePeersCloseNotAnAbort) {
  Rig r;
  r.reading = false;
  ASSERT_EQ(r.Make(), GHSRV_OK);
  size_t used = 0;
  std::string in = text("held");
  ASSERT_EQ(ghsrv_ws_feed(r.ws, r.now, U(in), in.size(), &used), GHSRV_OK);
  ghsrv_ws_shutdown(r.ws, r.now, r.now + 60000);
  r.Flush();
  r.reading = true;
  r.Feed(close_frame(1001));
  r.At(r.now + 6000);
  EXPECT_EQ(ghsrv_ws_phase(r.ws), GHSRV_WS_DONE);
  std::vector<Delivery> d = r.Joined();
  ASSERT_EQ(d.size(), 1u);
  EXPECT_TRUE(d[0].clean);
}

// ---- Text offered again is checked again -------------------------------------------

TEST(WsEngineReview, TheRemainderOfATextMessageIsCheckedWhateverWasOfferedBefore) {
  Rig r;
  r.write_out = false;
  r.limits.output_max_bytes = 4096;
  ASSERT_EQ(r.Make(), GHSRV_OK);
  std::string big(200000, 'a');
  size_t accepted = 0;
  ASSERT_EQ(ghsrv_ws_engine_send(r.ws, r.now, 0, U(big), big.size(), 1, &accepted), GHSRV_OK);
  ASSERT_LT(accepted, big.size());
  r.Flush();
  // The same length again, with a byte in it that is not UTF-8: nothing of it is queued.
  std::string rest(big.size() - accepted, 'b');
  rest[rest.size() / 2] = static_cast<char>(0xff);
  size_t before = ghsrv_ws_output_size(r.ws);
  EXPECT_EQ(ghsrv_ws_engine_send(r.ws, r.now, 0, U(rest), rest.size(), 1, &accepted), GHSRV_ERR_INVALID)
      << "[check: reoffer-validated]";
  EXPECT_EQ(ghsrv_ws_output_size(r.ws), before);
}

// ---- Limits that make a part and a bound --------------------------------------------

TEST(WsEngineReview, APartIsNeverLargerThanTheFrameItIsCutFromWhateverTheChunkSays) {
  Rig r;
  r.params.streaming = 1;
  r.limits.ws_max_frame_payload = 100;
  r.limits.ws_max_message_bytes = 1000;
  r.limits.ws_stream_chunk_bytes = 65536;  // the default, above the frame cap
  ASSERT_EQ(r.Make(), GHSRV_OK);
  std::string m(300, 'a');
  r.Feed(frame(2, m.substr(0, 100), false) + frame(0, m.substr(100, 100), false) + frame(0, m.substr(200), true));
  size_t total = 0;
  for (const Delivery & d : r.got) {
    EXPECT_LE(d.data.size(), 100u) << "[check: chunk-lowered-to-frame]";
    total += d.data.size();
  }
  EXPECT_EQ(total, 300u);
}

TEST(WsEngineReview, AnOutputBoundThatTheMarginWouldWrapIsRefusedAtCreation) {
  Rig r;
  r.limits.output_max_bytes = SIZE_MAX - 100;
  EXPECT_EQ(r.Make(), GHSRV_ERR_INVALID) << "[check: output-wrap-create]";
}

// ---- After the peer's Close ---------------------------------------------------------

TEST(WsEngineReview, OctetsAfterThePeersCloseAreNotReadAndNotAnError) {
  Rig r;
  r.reading = false;
  ASSERT_EQ(r.Make(), GHSRV_OK);
  std::string in = close_frame(1000) + text("after");
  size_t used = 0;
  ASSERT_EQ(ghsrv_ws_feed(r.ws, r.now, U(in), in.size(), &used), GHSRV_OK);
  EXPECT_EQ(used, close_frame(1000).size());
  r.reading = true;
  r.Settle();
  size_t more = 0;
  ASSERT_EQ(ghsrv_ws_feed(r.ws, r.now, U(in) + used, in.size() - used, &more), GHSRV_OK);
  EXPECT_EQ(more, 0u);
  EXPECT_EQ(ghsrv_ws_wants_read(r.ws), 0) << "[check: after-close-unread]";
  // RFC 6455 section 5.5.1: after a Close "a peer discards any further data
  // received". The WebSocket ended cleanly, with the one Close.
  std::vector<Delivery> d = r.Joined();
  ASSERT_EQ(d.size(), 1u);
  EXPECT_TRUE(d[0].clean);
  EXPECT_EQ(ghsrv_ws_phase(r.ws), GHSRV_WS_DONE);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
