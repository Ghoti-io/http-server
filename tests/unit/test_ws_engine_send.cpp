/**
 * @file
 *
 * The WebSocket engine's send side (src/engine/ws.c; RFC 6455 sections 5.4,
 * 5.5 and 7): framing, the bound on the queue, what is refused and what is
 * queued first, and Ping.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "../ws_rig.h"

using namespace wsrig;

namespace {

const uint8_t * U(const std::string & s) {
  return reinterpret_cast<const uint8_t *>(s.data());
}

/** Send all of @p data, offering the rest again as the output is consumed; the frames come out as they would. */
GHSRV_Result SendAll(Rig & r, bool binary, const std::string & data, bool end = true,
    size_t * calls = nullptr) {
  size_t off = 0;
  for (int guard = 0; guard < 100000; guard++) {
    size_t accepted = 0;
    GHSRV_Result res = ghsrv_ws_engine_send(r.ws, r.now, binary, U(data) + off, data.size() - off, end, &accepted);
    if (calls) {
      (*calls)++;
    }
    if (res != GHSRV_OK) {
      return res;
    }
    off += accepted;
    if (off == data.size()) {
      return GHSRV_OK;
    }
    r.Flush();
  }
  return GHSRV_ERR_INTERNAL;
}

}  // namespace

TEST(WsEngineSend, AMessageThatFitsIsOneFrame) {
  Rig r;
  ASSERT_EQ(r.Make(), GHSRV_OK);
  size_t accepted = 99;
  ASSERT_EQ(ghsrv_ws_engine_send(r.ws, r.now, 1, U("hello"), 5, 1, &accepted), GHSRV_OK);
  EXPECT_EQ(accepted, 5u);
  r.Flush();
  std::vector<Frame> f = r.Frames();
  ASSERT_EQ(f.size(), 1u);
  EXPECT_EQ(f[0].opcode, 2);
  EXPECT_TRUE(f[0].fin);
  EXPECT_EQ(f[0].payload, "hello");
}

TEST(WsEngineSend, ALargeMessageIsFramedInTheQuantumAndOnlyTheLastFrameEndsIt) {
  Rig r;
  ASSERT_EQ(r.Make(), GHSRV_OK);
  std::string data(200000, 'x');
  ASSERT_EQ(SendAll(r, true, data), GHSRV_OK);
  r.Flush();
  std::vector<Frame> f = r.Frames();
  ASSERT_GE(f.size(), 4u);
  size_t total = 0;
  for (size_t i = 0; i < f.size(); i++) {
    EXPECT_LE(f[i].payload.size(), GHSRV_WS_SEND_QUANTUM_MAX);
    EXPECT_EQ(f[i].opcode, i == 0 ? 2 : 0);
    EXPECT_EQ(f[i].fin, i + 1 == f.size());
    total += f[i].payload.size();
  }
  EXPECT_EQ(total, data.size());
}

TEST(WsEngineSend, TheQueueIsBoundedAndASendTakesWhatFitsAndSucceeds) {
  Rig r;
  r.write_out = false;
  ASSERT_EQ(r.Make(), GHSRV_OK);
  std::string data(100000, 'x');
  size_t accepted = 0;
  GHSRV_Result res = ghsrv_ws_engine_send(r.ws, r.now, 1, U(data), data.size(), 1, &accepted);
  EXPECT_EQ(res, GHSRV_OK) << "[check: send-backpressure]";
  EXPECT_LT(accepted, data.size()) << "[check: send-unbounded]";
  EXPECT_EQ(accepted, 65536u) << "one frame fills the queue to its bound";
  EXPECT_LE(ghsrv_ws_output_size(r.ws), r.limits.output_max_bytes + GHSRV_WS_SEND_QUANTUM_MAX + 16);
  EXPECT_FALSE(ghsrv_ws_room(r.ws));
  // Once consumed, there is room, and the rest goes.
  r.Flush();
  EXPECT_TRUE(ghsrv_ws_room(r.ws));
}

TEST(WsEngineSend, TheBytesSentAreTheBytesGivenWhateverTheOutputPace) {
  Rig r;
  ASSERT_EQ(r.Make(), GHSRV_OK);
  std::string data;
  for (int i = 0; i < 300000; i++) {
    data.push_back(static_cast<char>('a' + (i * 7) % 26));
  }
  ASSERT_EQ(SendAll(r, true, data), GHSRV_OK);
  r.Flush();
  std::string joined;
  for (const Frame & f : r.Frames()) {
    joined += f.payload;
  }
  EXPECT_EQ(joined, data);
}

TEST(WsEngineSend, ACallOverTheMessageCapQueuesNothing) {
  Rig r;
  r.params.max_message_bytes = 100000;
  ASSERT_EQ(r.Make(), GHSRV_OK);
  size_t accepted = 0;
  std::string over(150000, 'a');
  EXPECT_EQ(ghsrv_ws_engine_send(r.ws, r.now, 1, U(over), over.size(), 1, &accepted), GHSRV_ERR_LIMIT);
  EXPECT_EQ(ghsrv_ws_output_size(r.ws), 0u) << "[check: send-call-cap]";
  // Over several calls the total is the message, and the call that passes it
  // is refused before any of its frames is queued.
  ASSERT_EQ(ghsrv_ws_engine_send(r.ws, r.now, 1, U("0123456789"), 10, 0, &accepted), GHSRV_OK);
  size_t queued = ghsrv_ws_output_size(r.ws);
  std::string most(100000, 'b');
  EXPECT_EQ(ghsrv_ws_engine_send(r.ws, r.now, 1, U(most), most.size(), 1, &accepted), GHSRV_ERR_LIMIT);
  EXPECT_EQ(ghsrv_ws_output_size(r.ws), queued) << "[check: send-total-cap]";
}

TEST(WsEngineSend, TextThatIsNotUtf8IsRefusedBeforeAnyOfItIsQueued) {
  Rig r;
  r.limits.output_max_bytes = 1u << 20;
  ASSERT_EQ(r.Make(), GHSRV_OK);
  std::string bad(150000, 'a');
  bad.push_back('\xff');  // the second frame has the defect
  size_t accepted = 0;
  EXPECT_EQ(ghsrv_ws_engine_send(r.ws, r.now, 0, U(bad), bad.size(), 1, &accepted), GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_ws_output_size(r.ws), 0u) << "[check: send-utf8-unchecked]";
  EXPECT_EQ(accepted, 0u);
}

TEST(WsEngineSend, ACharacterMayBeSplitAcrossCallsButNotLeftOpenAtTheEnd) {
  Rig r;
  ASSERT_EQ(r.Make(), GHSRV_OK);
  size_t accepted = 0;
  ASSERT_EQ(ghsrv_ws_engine_send(r.ws, r.now, 0, U("a\xc3"), 2, 0, &accepted), GHSRV_OK);
  ASSERT_EQ(ghsrv_ws_engine_send(r.ws, r.now, 0, U("\xa9z"), 2, 1, &accepted), GHSRV_OK);
  r.Flush();
  std::string joined;
  for (const Frame & f : r.Frames()) {
    joined += f.payload;
  }
  EXPECT_EQ(joined, "a\xc3\xa9z");
  Rig q;
  ASSERT_EQ(q.Make(), GHSRV_OK);
  EXPECT_EQ(ghsrv_ws_engine_send(q.ws, q.now, 0, U("a\xc3"), 2, 1, &accepted), GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_ws_output_size(q.ws), 0u);
}

TEST(WsEngineSend, TheKindIsTheSameForEveryCallOfAMessage) {
  Rig r;
  ASSERT_EQ(r.Make(), GHSRV_OK);
  size_t accepted = 0;
  ASSERT_EQ(ghsrv_ws_engine_send(r.ws, r.now, 1, U("ab"), 2, 0, &accepted), GHSRV_OK);
  EXPECT_EQ(ghsrv_ws_engine_send(r.ws, r.now, 0, U("cd"), 2, 1, &accepted), GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_ws_engine_send(r.ws, r.now, 1, U("cd"), 2, 1, &accepted), GHSRV_OK);
  // And the next message may be of the other kind.
  EXPECT_EQ(ghsrv_ws_engine_send(r.ws, r.now, 0, U("ef"), 2, 1, &accepted), GHSRV_OK);
}

TEST(WsEngineSend, AnEmptyMessageIsAnEmptyFrame) {
  Rig r;
  ASSERT_EQ(r.Make(), GHSRV_OK);
  size_t accepted = 0;
  ASSERT_EQ(ghsrv_ws_engine_send(r.ws, r.now, 1, nullptr, 0, 1, &accepted), GHSRV_OK);
  r.Flush();
  ASSERT_EQ(r.Frames().size(), 1u);
  EXPECT_TRUE(r.Frames()[0].payload.empty());
  EXPECT_TRUE(r.Frames()[0].fin);
}

TEST(WsEngineSend, AfterOurCloseASendIsInvalidAndAfterTheEndItIsCancelled) {
  Rig r;
  ASSERT_EQ(r.Make(), GHSRV_OK);
  ASSERT_EQ(ghsrv_ws_engine_close(r.ws, r.now, 1000, nullptr, 0), GHSRV_OK);
  r.Settle();
  size_t accepted = 0;
  EXPECT_EQ(ghsrv_ws_engine_send(r.ws, r.now, 1, U("x"), 1, 1, &accepted), GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_ws_engine_ping(r.ws, r.now, U("p"), 1), GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_ws_engine_close(r.ws, r.now, 1000, nullptr, 0), GHSRV_ERR_INVALID);
  r.Feed(close_frame(1000));
  // The peer's Close was answered and delivered: the end.
  EXPECT_EQ(ghsrv_ws_engine_send(r.ws, r.now, 1, U("x"), 1, 1, &accepted), GHSRV_ERR_CANCELLED) << "[check: send-after-end]";
  EXPECT_EQ(ghsrv_ws_engine_close(r.ws, r.now, 1000, nullptr, 0), GHSRV_ERR_CANCELLED);
}

TEST(WsEngineSend, AfterThePeersCloseIsAnsweredASendIsInvalid) {
  Rig r;
  r.reading = false;
  ASSERT_EQ(r.Make(), GHSRV_OK);
  size_t used = 0;
  std::string in = close_frame(1000);
  ghsrv_ws_feed(r.ws, r.now, U(in), in.size(), &used);
  size_t accepted = 0;
  EXPECT_EQ(ghsrv_ws_engine_send(r.ws, r.now, 1, U("x"), 1, 1, &accepted), GHSRV_ERR_INVALID);
}

TEST(WsEngineSend, AnApplicationPingIsAFrameAndItsPongIsNotDelivered) {
  Rig r;
  ASSERT_EQ(r.Make(), GHSRV_OK);
  ASSERT_EQ(ghsrv_ws_engine_ping(r.ws, r.now, U("are you there"), 13), GHSRV_OK);
  r.Settle();
  ASSERT_EQ(r.Frames().size(), 1u);
  EXPECT_EQ(r.Frames()[0].opcode, 9);
  EXPECT_EQ(r.Frames()[0].payload, "are you there");
  r.Feed(pong("are you there"));
  EXPECT_TRUE(r.got.empty());
  EXPECT_EQ(ghsrv_ws_engine_ping(r.ws, r.now, U(std::string(126, 'p')), 126), GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_ws_engine_ping(r.ws, r.now, U(std::string(125, 'p')), 125), GHSRV_OK);
}

TEST(WsEngineSend, TheClosingCodeAndReasonAreValidatedBeforeAnythingIsQueued) {
  Rig r;
  ASSERT_EQ(r.Make(), GHSRV_OK);
  EXPECT_EQ(ghsrv_ws_engine_close(r.ws, r.now, 1005, nullptr, 0), GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_ws_engine_close(r.ws, r.now, 999, nullptr, 0), GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_ws_engine_close(r.ws, r.now, 1000, U(std::string(124, 'r')), 124), GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_ws_engine_close(r.ws, r.now, 1000, U("\xff"), 1), GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_ws_output_size(r.ws), 0u);
  EXPECT_EQ(ghsrv_ws_phase(r.ws), GHSRV_WS_OPEN);
  EXPECT_EQ(ghsrv_ws_engine_close(r.ws, r.now, 4000, U(std::string(123, 'r')), 123), GHSRV_OK);
}

TEST(WsEngineSend, APeerThatPingsAndNeverReadsHoldsOnePong) {
  Rig r;
  r.write_out = false;
  r.limits.ws_max_control_per_interval = 1000000;
  ASSERT_EQ(r.Make(), GHSRV_OK);
  std::string in;
  for (int i = 0; i < 100000; i++) {
    in += ping("flood");
  }
  r.Feed(in);
  EXPECT_EQ(ghsrv_ws_phase(r.ws), GHSRV_WS_OPEN);
  EXPECT_LE(ghsrv_ws_output_size(r.ws), 2u + 5u) << "one Pong, whatever the number of Pings";
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
