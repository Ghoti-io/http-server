/**
 * @file
 *
 * The WebSocket engine's receive side (src/engine/ws.c; RFC 6455 sections
 * 5, 7 and 10.4): messages, the closing handshake, the limits the server
 * passes to the codec, delivery in parts, and delivery paced by the
 * application.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "../counting_allocator.h"
#include "../ws_rig.h"

using namespace wsrig;

namespace {

Delivery Msg(const std::string & d, bool bin = false, uint32_t frags = 1) {
  Delivery x;
  x.type = GHSRV_WS_EV_MESSAGE;
  x.binary = bin;
  x.data = d;
  x.fragments = frags;
  return x;
}

Delivery Close(uint16_t code, bool clean) {
  Delivery x;
  x.type = GHSRV_WS_EV_CLOSE;
  x.code = code;
  x.clean = clean;
  return x;
}

}  // namespace

// ---- Creation and the role -------------------------------------------------

TEST(WsEngine, OnlyTheServerRoleIsBuilt) {
  Rig r;
  r.params.role = GHSRV_ROLE_CLIENT;
  r.params.limits = &r.limits;
  r.params.timeouts = &r.timeouts;
  EXPECT_EQ(ghsrv_ws_create(&r.params, 0, &r.ws), GHSRV_ERR_UNSUPPORTED) << "[check: role-assumed]";
  EXPECT_EQ(r.ws, nullptr);
  r.params.role = static_cast<GHSRV_Role>(99);
  EXPECT_EQ(ghsrv_ws_create(&r.params, 0, &r.ws), GHSRV_ERR_INVALID);
  r.params.role = GHSRV_ROLE_SERVER;
  EXPECT_EQ(ghsrv_ws_create(nullptr, 0, &r.ws), GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_ws_create(&r.params, 0, nullptr), GHSRV_ERR_INVALID);
  r.params.limits = nullptr;
  EXPECT_EQ(ghsrv_ws_create(&r.params, 0, &r.ws), GHSRV_ERR_INVALID);
}

TEST(WsEngine, ASmallestValidSetOfLimitsMakesAWebSocket) {
  Rig r;
  r.limits.ws_max_message_bytes = 4;
  r.limits.ws_max_frame_payload = 4;
  r.limits.ws_stream_chunk_bytes = 4;
  r.params.streaming = 1;
  EXPECT_EQ(r.Make(), GHSRV_OK);
}

TEST(WsEngine, AStreamChunkBelowAFourOctetCharacterIsRefused) {
  Rig r;
  r.limits.ws_stream_chunk_bytes = 3;
  r.params.streaming = 1;
  EXPECT_EQ(r.Make(), GHSRV_ERR_INVALID);
}

// ---- Receiving whole messages ----------------------------------------------

TEST(WsEngine, MaskedTextAndBinaryMessagesAreDelivered) {
  Rig r;
  ASSERT_EQ(r.Make(), GHSRV_OK);
  r.Feed(text("hello") + binary(std::string("\x01\x02\x00", 3)));
  ASSERT_EQ(r.got.size(), 2u) << "[check: role-client]";
  EXPECT_EQ(r.got[0], Msg("hello"));
  EXPECT_EQ(r.got[1], Msg(std::string("\x01\x02\x00", 3), true));
  EXPECT_EQ(ghsrv_ws_phase(r.ws), GHSRV_WS_OPEN);
}

TEST(WsEngine, AFragmentedMessageIsOneDeliveryAndAPingInsideItIsAnswered) {
  Rig r;
  ASSERT_EQ(r.Make(), GHSRV_OK);
  r.Feed(frame(1, "he", false) + ping("p") + frame(0, "ll", false) + frame(0, "o", true));
  ASSERT_EQ(r.got.size(), 1u) << "[check: ping-delivered]";
  EXPECT_EQ(r.got[0], Msg("hello", false, 3));
  std::vector<Frame> f = r.Frames();
  ASSERT_EQ(f.size(), 1u);
  EXPECT_EQ(f[0].opcode, 10);
  EXPECT_EQ(f[0].payload, "p");
}

TEST(WsEngine, APongIsNobodysDelivery) {
  Rig r;
  ASSERT_EQ(r.Make(), GHSRV_OK);
  r.Feed(pong("x") + text("a"));
  ASSERT_EQ(r.got.size(), 1u);
  EXPECT_EQ(r.got[0], Msg("a"));
}

TEST(WsEngine, TheOctetsOfOneMessageDoNotDependOnHowTheyWereCut) {
  std::string in = text("alpha") + frame(2, "b1", false) + ping() + frame(0, "b2") + text("omega");
  Rig whole;
  ASSERT_EQ(whole.Make(), GHSRV_OK);
  whole.Feed(in);
  Rig bytes;
  ASSERT_EQ(bytes.Make(), GHSRV_OK);
  bytes.FeedBytewise(in);
  EXPECT_EQ(whole.got, bytes.got);
  EXPECT_EQ(whole.out, bytes.out);
  EXPECT_EQ(whole.got.size(), 3u);
}

// ---- Pacing -----------------------------------------------------------------

TEST(WsEngine, ItDecodesOneDeliveryAndStopsThere) {
  Rig r;
  r.reading = false;
  ASSERT_EQ(r.Make(), GHSRV_OK);
  std::string a = text("one");
  std::string in = a + text("two");
  size_t used = 0;
  ASSERT_EQ(ghsrv_ws_feed(r.ws, r.now, reinterpret_cast<const uint8_t *>(in.data()), in.size(), &used), GHSRV_OK);
  EXPECT_EQ(used, a.size());
  EXPECT_FALSE(ghsrv_ws_wants_read(r.ws));
  EXPECT_TRUE(ghsrv_ws_has_delivery(r.ws));
  // Offered more while one is held: nothing is taken.
  ASSERT_EQ(ghsrv_ws_feed(r.ws, r.now, reinterpret_cast<const uint8_t *>(in.data()) + used, in.size() - used, &used), GHSRV_OK);
  EXPECT_EQ(used, 0u) << "[check: read-ahead]";
  ASSERT_TRUE(r.TakeOne());
  EXPECT_EQ(r.got[0], Msg("one"));
  EXPECT_TRUE(ghsrv_ws_wants_read(r.ws));
  r.reading = true;
  r.Feed(in.substr(a.size()));
  ASSERT_EQ(r.got.size(), 2u);
  EXPECT_EQ(r.got[1], Msg("two"));
}

// ---- Closing ----------------------------------------------------------------

TEST(WsEngine, ThePeersCloseIsDeliveredOnceAndAnsweredWithItsCode) {
  Rig r;
  ASSERT_EQ(r.Make(), GHSRV_OK);
  r.Feed(close_frame(1000, "bye"));
  ASSERT_EQ(r.got.size(), 1u) << "[check: close-twice]";
  EXPECT_EQ(r.got[0].type, GHSRV_WS_EV_CLOSE);
  EXPECT_EQ(r.got[0].code, 1000);
  EXPECT_EQ(r.got[0].data, "bye");
  EXPECT_TRUE(r.got[0].clean);
  EXPECT_EQ(ghsrv_ws_phase(r.ws), GHSRV_WS_DONE);
  std::vector<Frame> f = r.Frames();
  ASSERT_EQ(f.size(), 1u);
  EXPECT_EQ(f[0].code(), 1000);
  EXPECT_FALSE(ghsrv_ws_wants_read(r.ws));
  GHSRV_WsEvent e;
  EXPECT_FALSE(ghsrv_ws_take(r.ws, r.now, &e)) << "a second CLOSE";
}

TEST(WsEngine, MessagesBeforeTheCloseComeFirst) {
  Rig r;
  r.reading = false;
  ASSERT_EQ(r.Make(), GHSRV_OK);
  std::string in = text("a") + close_frame(1001);
  size_t used = 0;
  ghsrv_ws_feed(r.ws, r.now, reinterpret_cast<const uint8_t *>(in.data()), in.size(), &used);
  r.TakeOne();
  size_t used2 = 0;
  ghsrv_ws_feed(r.ws, r.now, reinterpret_cast<const uint8_t *>(in.data()) + used, in.size() - used, &used2);
  r.TakeOne();
  ASSERT_EQ(r.got.size(), 2u);
  EXPECT_EQ(r.got[0], Msg("a"));
  EXPECT_EQ(r.got[1].type, GHSRV_WS_EV_CLOSE);
  EXPECT_EQ(r.got[1].code, 1001);
}

TEST(WsEngine, ACloseWeStartIsAnsweredByThePeersAndThenItIsOver) {
  Rig r;
  ASSERT_EQ(r.Make(), GHSRV_OK);
  ASSERT_EQ(ghsrv_ws_engine_close(r.ws, r.now, 1000, reinterpret_cast<const uint8_t *>("done"), 4), GHSRV_OK);
  r.Settle();
  EXPECT_EQ(ghsrv_ws_phase(r.ws), GHSRV_WS_CLOSING);
  ASSERT_EQ(r.Frames().size(), 1u);
  EXPECT_EQ(r.Frames()[0].code(), 1000);
  EXPECT_TRUE(ghsrv_ws_wants_read(r.ws));
  r.Feed(close_frame(1000));
  ASSERT_EQ(r.got.size(), 1u);
  EXPECT_EQ(r.got[0], Close(1000, true));
  EXPECT_EQ(ghsrv_ws_phase(r.ws), GHSRV_WS_DONE);
  EXPECT_EQ(r.Frames().size(), 1u) << "no second Close";
}

TEST(WsEngine, AProtocolErrorEndsItWithTheCodecsCodeAndItsClose) {
  Rig r;
  ASSERT_EQ(r.Make(), GHSRV_OK);
  r.Feed(frame(1, "x", true, false));  // unmasked from a client
  ASSERT_EQ(r.got.size(), 1u);
  EXPECT_EQ(r.got[0], Close(1002, false));
  EXPECT_EQ(ghsrv_ws_phase(r.ws), GHSRV_WS_DONE);
  ASSERT_EQ(r.Frames().size(), 1u);
  EXPECT_EQ(r.Frames()[0].code(), 1002);
}

TEST(WsEngine, ATransportThatEndedWithNoCloseIsA1006EndAndOneClose) {
  Rig r;
  ASSERT_EQ(r.Make(), GHSRV_OK);
  r.Feed(text("a"));
  ghsrv_ws_input_ended(r.ws, r.now);
  EXPECT_EQ(ghsrv_ws_phase(r.ws), GHSRV_WS_ABORTED);
  r.Settle();
  ASSERT_EQ(r.got.size(), 2u);
  EXPECT_EQ(r.got[1], Close(1006, false));
  EXPECT_EQ(ghsrv_ws_output_size(r.ws), 0u);
  GHSRV_WsEvent e;
  EXPECT_FALSE(ghsrv_ws_take(r.ws, r.now, &e));
}

TEST(WsEngine, ThePeersHalfCloseAfterTheHandshakeIsNothing) {
  Rig r;
  ASSERT_EQ(r.Make(), GHSRV_OK);
  r.Feed(close_frame(1000));
  ghsrv_ws_input_ended(r.ws, r.now);
  EXPECT_EQ(ghsrv_ws_phase(r.ws), GHSRV_WS_DONE);
  EXPECT_EQ(r.got.size(), 1u);
}

TEST(WsEngine, AnAllocationFailureOutsideItsSightClosesWith1011) {
  Rig r;
  ASSERT_EQ(r.Make(), GHSRV_OK);
  ghsrv_ws_out_of_memory(r.ws, r.now);
  r.Settle();
  ASSERT_EQ(r.got.size(), 1u);
  EXPECT_EQ(r.got[0].code, 1011);
  ASSERT_FALSE(r.Frames().empty());
  EXPECT_EQ(r.Frames()[0].code(), 1011);
}

// ---- The limits the server passes to the codec -------------------------------

TEST(WsEngine, AMessageOfTheCapIsDeliveredAndOneOctetMoreIsNot) {
  {
    Rig r;
    ASSERT_EQ(r.Make(), GHSRV_OK);
    size_t half = r.limits.ws_max_message_bytes / 2;
    r.Feed(frame(2, std::string(half, 'a'), false) + frame(0, std::string(half, 'b'), true));
    ASSERT_EQ(r.got.size(), 1u);
    EXPECT_EQ(r.got[0].data.size(), r.limits.ws_max_message_bytes);
  }
  Rig r;
  ASSERT_EQ(r.Make(), GHSRV_OK);
  size_t half = r.limits.ws_max_message_bytes / 2;
  r.Feed(frame(2, std::string(half, 'a'), false) + frame(0, std::string(half + 1, 'b'), true));
  ASSERT_EQ(r.got.size(), 1u);
  EXPECT_EQ(r.got[0], Close(1009, false)) << "[check: message-default]";
}

TEST(WsEngine, AFrameHeaderPastTheFrameCapIsRefusedBeforeItsPayload) {
  Rig r;
  r.limits.ws_max_frame_payload = 256u << 10;  // below the message cap
  ASSERT_EQ(r.Make(), GHSRV_OK);
  r.Feed(header_only(2, 300u << 10));
  ASSERT_EQ(r.got.size(), 1u) << "[check: frame-cap-16]";
  EXPECT_EQ(r.got[0], Close(1009, false));
}

TEST(WsEngine, AHugeDeclaredLengthIsRefusedAtTheHeaderAndAllocatesNothingForIt) {
  counting_allocator::Counting alloc;
  Rig r;
  r.allocator = &alloc.allocator;
  ASSERT_EQ(r.Make(), GHSRV_OK);
  size_t before = alloc.peak.load();
  r.Feed(header_only(2, UINT64_C(1) << 60));
  ASSERT_EQ(r.got.size(), 1u);
  EXPECT_EQ(r.got[0], Close(1009, false));
  EXPECT_LT(alloc.peak.load(), before + 4096u);
}

TEST(WsEngine, AWebSocketMayLowerTheMessageCapButNeverRaiseIt) {
  {
    Rig r;
    r.params.max_message_bytes = 100;
    ASSERT_EQ(r.Make(), GHSRV_OK);
    r.Feed(frame(2, std::string(100, 'a'), false) + frame(0, "b", true));
    ASSERT_EQ(r.got.size(), 1u);
    EXPECT_EQ(r.got[0], Close(1009, false)) << "[check: per-connection-cap]";
  }
  Rig r;
  r.limits.ws_max_message_bytes = 64;
  r.limits.ws_max_frame_payload = 64;
  r.params.max_message_bytes = 1u << 20;
  r.params.max_frame_payload = 1u << 20;
  ASSERT_EQ(r.Make(), GHSRV_OK);
  r.Feed(frame(2, std::string(65, 'a')));
  ASSERT_EQ(r.got.size(), 1u);
  EXPECT_EQ(r.got[0], Close(1009, false));
}

TEST(WsEngine, TheFragmentCapIsTheServers) {
  Rig r;
  r.limits.ws_max_fragments = 4;
  ASSERT_EQ(r.Make(), GHSRV_OK);
  std::string in;
  for (int i = 0; i < 4; i++) {
    in += frame(i == 0 ? 2 : 0, "x", false);
  }
  in += frame(0, "y", true);  // the fifth
  r.Feed(in);
  ASSERT_EQ(r.got.size(), 1u);
  EXPECT_EQ(r.got[0], Close(1009, false)) << "[check: fragments-unset]";
  Rig ok;
  ok.limits.ws_max_fragments = 4;
  ASSERT_EQ(ok.Make(), GHSRV_OK);
  ok.Feed(frame(2, "a", false) + frame(0, "b", false) + frame(0, "c", false) + frame(0, "d", true));
  ASSERT_EQ(ok.got.size(), 1u);
  EXPECT_EQ(ok.got[0].fragments, 4u);
}

TEST(WsEngine, TheControlFrameCapIsTheServersAndCountsPerInterval) {
  Rig r;
  r.limits.ws_max_control_per_interval = 4;
  ASSERT_EQ(r.Make(), GHSRV_OK);
  std::string in;
  for (int i = 0; i < 5; i++) {
    in += ping();
  }
  r.Feed(in);
  ASSERT_EQ(r.got.size(), 1u) << "[check: control-unset]";
  EXPECT_EQ(r.got[0], Close(1008, false));
}

TEST(WsEngine, APeerThatPingsEveryThirtySecondsLivesForHoursOfVirtualTime) {
  Rig r;
  ASSERT_EQ(r.Make(), GHSRV_OK);
  for (int i = 0; i < 400; i++) {
    r.At(r.now + 30000);
    r.Feed(ping("k"));
  }
  EXPECT_EQ(ghsrv_ws_phase(r.ws), GHSRV_WS_OPEN) << "[check: codec-unticked]";
  EXPECT_TRUE(r.got.empty());
}

// ---- Delivery in parts -------------------------------------------------------

namespace {

Rig * Streaming(Rig & r, size_t chunk) {
  r.limits.ws_stream_chunk_bytes = chunk;
  r.params.streaming = 1;
  return &r;
}

}  // namespace

TEST(WsEngineStream, APartIsAtMostTheChunkAndThePartsJoinToTheMessage) {
  Rig r;
  Streaming(r, 8);
  ASSERT_EQ(r.Make(), GHSRV_OK);
  std::string m(100, 'q');
  r.Feed(binary(m));
  size_t parts = 0;
  for (const Delivery & d : r.got) {
    EXPECT_LE(d.data.size(), 8u) << "[check: stream-chunk-unset]";
    parts++;
  }
  EXPECT_GE(parts, 100u / 8u);
  std::vector<Delivery> j = r.Joined();
  ASSERT_EQ(j.size(), 1u);
  EXPECT_EQ(j[0].data, m);
}

TEST(WsEngineStream, ATextPartEndsOnACharacter) {
  Rig r;
  Streaming(r, 5);
  ASSERT_EQ(r.Make(), GHSRV_OK);
  std::string m;
  for (int i = 0; i < 20; i++) {
    m += "\xc3\xa9\xe2\x82\xac";  // 2 and 3 octets
  }
  r.Feed(text(m));
  for (const Delivery & d : r.got) {
    // A part that is not whole characters fails here.
    GHTTP_WsUtf8 v;
    ghttp_ws_utf8_init(&v);
    EXPECT_EQ(ghttp_ws_utf8_feed(&v, d.data.data(), d.data.size()), GHTTP_OK);
    EXPECT_TRUE(ghttp_ws_utf8_complete(&v));
  }
  EXPECT_EQ(r.Joined()[0].data, m);
}

TEST(WsEngineStream, AFrameThatEndsWhereAPartDoesIsFinishedWithNoFurtherOctet) {
  Rig r;
  Streaming(r, 8);
  ASSERT_EQ(r.Make(), GHSRV_OK);
  r.Feed(binary("123456789"));  // the ninth octet makes the first part; the frame's end is still to do
  ASSERT_EQ(r.Joined().size(), 1u) << "[check: pending-end]";
  EXPECT_EQ(r.Joined()[0].data, "123456789");
}

TEST(WsEngineStream, TheMessageCapIsTheWholeMessagesNotAParts) {
  Rig r;
  Streaming(r, 8);
  r.limits.ws_max_message_bytes = 64;
  r.limits.ws_max_frame_payload = 64;
  ASSERT_EQ(r.Make(), GHSRV_OK);
  std::string in = frame(2, std::string(40, 'a'), false) + frame(0, std::string(25, 'b'), true);
  r.Feed(in);
  size_t total = 0;
  for (const Delivery & d : r.got) {
    if (d.type == GHSRV_WS_EV_MESSAGE) {
      total += d.data.size();
    }
  }
  EXPECT_LE(total, 64u) << "[check: stream-total-uncapped]";
  ASSERT_FALSE(r.got.empty());
  EXPECT_EQ(r.got.back(), Close(1009, false));
}

TEST(WsEngineStream, AStreamedMessageHoldsAPartAndNotTheMessage) {
  counting_allocator::Counting alloc;
  Rig r;
  Streaming(r, 4096);
  r.limits.ws_max_message_bytes = 4u << 20;
  r.limits.ws_max_frame_payload = 4u << 20;
  r.allocator = &alloc.allocator;
  ASSERT_EQ(r.Make(), GHSRV_OK);
  size_t before = alloc.in_use.load();
  r.Feed(binary(std::string(2u << 20, 'z')));
  EXPECT_LT(alloc.peak.load(), before + (256u << 10));
  EXPECT_EQ(r.Joined()[0].data.size(), 2u << 20);
}

TEST(WsEngineStream, ThePartsOfAMessageAreTheSameHoweverTheInputWasCut) {
  std::string in = text("héllo wörld, a longer text, to be cut") + binary("0123456789abcdef");
  Rig whole;
  Streaming(whole, 6);
  ASSERT_EQ(whole.Make(), GHSRV_OK);
  whole.Feed(in);
  Rig bytes;
  Streaming(bytes, 6);
  ASSERT_EQ(bytes.Make(), GHSRV_OK);
  bytes.FeedBytewise(in);
  EXPECT_EQ(whole.got, bytes.got);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
