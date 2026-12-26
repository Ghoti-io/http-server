/**
 * @file
 *
 * The WebSocket on a session over HTTP/2 (RFC 8441): the setting, the
 * Extended CONNECT, the tunnel's 200, its octets and their credit, the end of
 * the tunnel and the wait for the client's, and the cost of one tunnel's
 * frames to the others. Driven through the session with a clock the test
 * moves; no sockets.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include <ghoti.io/http-server/http-server.h>

#include "../../src/engine/engine_internal.h"
#include "../../src/request/request_internal.h"
#include "../../src/session/session_internal.h"
#include "../../src/session/session_private.h"
#include "../counting_allocator.h"
#include "../h2_rig.h"
#include "../ws_rig.h"

#include <chrono>
#include <deque>
#include <string>
#include <future>
#include <thread>
#include <vector>

namespace {

using h2rig::Fields;

constexpr int64_t kWall = 784111777;

Fields ConnectFields(const std::string & protocol = "websocket",
    const Fields & extra = {}) {
  Fields f = {{":method", "CONNECT"}, {":scheme", "http"},
      {":protocol", protocol}, {":authority", "example.com"},
      {":path", "/chat"}, {"sec-websocket-version", "13"}};
  f.insert(f.end(), extra.begin(), extra.end());
  return f;
}

struct Got {
  GHSRV_Result result = GHSRV_ERR_INTERNAL;
  bool has_event = false;
  int type = 0;
  std::string data;
  int code = 0;
  bool clean = false;
};

struct Accepted {
  bool done = false;
  GHSRV_Result result = GHSRV_ERR_INTERNAL;
  unsigned status = 0;
};

struct Rig {
  GCU_Loop * loop = nullptr;
  GHSRV_Session * s = nullptr;
  uint64_t now = 1000000;
  bool pressed = false;
  /** Pressed for this many of the session's questions, and no more. */
  int pressed_calls = 0;
  bool hook = true;
  GHSRV_Limits limits;
  GHSRV_Timeouts timeouts;
  std::vector<GHSRV_Request *> hooked;
  std::vector<GHSRV_Request *> ordinary;
  std::deque<Got> reads;
  std::deque<Accepted> accepts;
  h2rig::Reader out;
  /** Where the session's memory comes from; NULL for the default. */
  counting_allocator::Counting * memory = nullptr;
  GCU_Atomic_Size ws_open;
  GCU_Atomic_Size ws_accepted;

  Rig() {
    gcu_atomic_size_init(&ws_open, 0);
    gcu_atomic_size_init(&ws_accepted, 0);
    ghsrv_limits_default(&limits);
    ghsrv_timeouts_default(&timeouts);
  }

  void Make() {
    ASSERT_EQ(gcu_loop_create(&loop, nullptr), GCU_LOOP_OK);
    GHSRV_SessionConfig c{};
    c.kind = GHSRV_ENGINE_HTTP2;
    c.limits = &limits;
    c.timeouts = &timeouts;
    c.loop = loop;
    if (memory != nullptr) {
      c.allocator = &memory->allocator;
    }
    c.ws_open = &ws_open;
    c.ws_accepted = &ws_accepted;
    c.pressed = [](void * u) {
      Rig * rig = static_cast<Rig *>(u);
      if (rig->pressed_calls > 0) {
        rig->pressed_calls--;
        return 1;
      }
      return rig->pressed ? 1 : 0;
    };
    c.pressed_user = this;
    c.handler = [](GHSRV_Request * r, void * u) {
      static_cast<Rig *>(u)->ordinary.push_back(r);
    };
    c.handler_user = this;
    if (hook) {
      c.ws_upgrade = [](GHSRV_Request * r, void * u) {
        static_cast<Rig *>(u)->hooked.push_back(r);
      };
    }
    c.ws_user = this;
    c.now_ms = [](void * u) { return static_cast<Rig *>(u)->now; };
    c.unix_s = [](void *) { return kWall; };
    c.clock_user = this;
    ASSERT_EQ(ghsrv_session_create(&c, &s), GHSRV_OK);
  }

  ~Rig() {
    ghsrv_session_destroy(s);
    Spin();
    for (GHSRV_Request * r : hooked) {
      ghsrv_request_release(r);
      // NULL for one a test has let go of already.
    }
    for (GHSRV_Request * r : ordinary) {
      ghsrv_request_release(r);
    }
    Spin();
    gcu_loop_destroy(loop);
  }

  void Spin() {
    for (int i = 0; i < 100 && gcu_loop_pending(loop) > 0; i++) {
      gcu_loop_run_once(loop, 0);
    }
  }

  void In(const std::string & bytes) {
    ASSERT_EQ(ghsrv_session_input(s,
                  reinterpret_cast<const uint8_t *>(bytes.data()), bytes.size()),
        GHSRV_OK);
    Spin();
    Take();
  }

  // What the server has written, taken and cut into frames.
  void Take() {
    for (;;) {
      size_t n = 0;
      const uint8_t * p = ghsrv_session_output(s, &n);
      if (n == 0) {
        break;
      }
      out.Add(std::string(reinterpret_cast<const char *>(p), n));
      ASSERT_EQ(ghsrv_session_output_consume(s, n), GHSRV_OK);
    }
    Spin();
  }

  void Tick(uint64_t to) {
    now = to;
    ASSERT_EQ(ghsrv_session_tick(s), GHSRV_OK);
    Spin();
    Take();
  }

  // The client's preface, and the acknowledgement of the server's SETTINGS.
  void Connect(const h2rig::Settings & values = {}) {
    In(h2rig::Preface(values));
    Take();
    In(h2rig::SettingsAck());
    Take();
  }

  // A tunnel's request on @p stream, its head not ending the stream.
  void Open(uint32_t stream, const Fields & f = ConnectFields()) {
    In(h2rig::Headers(stream, f, false));
    Take();
  }

  // The application lets go of a request it was handed.
  void Release(size_t i) {
    ghsrv_request_release(hooked.at(i));
    hooked.at(i) = nullptr;
    Spin();
    Take();
  }

  size_t Tunnels() const { return s->wtun_n; }
  size_t Open_() { return gcu_atomic_size_load(&ws_open); }

  void Accept(size_t i, const GHSRV_WsOptions * o = nullptr) {
    accepts.emplace_back();
    ASSERT_EQ(ghsrv_ws_accept(hooked.at(i), o,
                  [](GHSRV_Request *, GHSRV_Result res, unsigned status,
                      void * u) {
                    Accepted * a = static_cast<Accepted *>(u);
                    a->done = true;
                    a->result = res;
                    a->status = status;
                  },
                  &accepts.back(), nullptr),
        GHSRV_OK);
    Spin();
    Take();
  }

  GHSRV_Result Read(size_t i) {
    reads.emplace_back();
    GHSRV_Result rc = ghsrv_ws_read(hooked.at(i),
        [](GHSRV_Request *, GHSRV_Result res, const GHSRV_WsEvent * e, void * u) {
          Got * g = static_cast<Got *>(u);
          g->result = res;
          if (e != nullptr && e->type != GHSRV_WS_EV_NONE) {
            g->has_event = true;
            g->type = e->type;
            g->data.assign(reinterpret_cast<const char *>(e->data), e->len);
            g->code = e->code;
            g->clean = e->clean;
          }
        },
        &reads.back(), nullptr);
    Spin();
    Take();
    return rc;
  }

  void Send(size_t i, const std::string & text) {
    ASSERT_EQ(ghsrv_ws_send(hooked.at(i), 0, text.data(), text.size(), 1,
                  nullptr),
        GHSRV_OK);
    Spin();
    Take();
  }

  // The octets the server has written as DATA on @p stream.
  std::string Data(uint32_t stream) const {
    std::string all;
    for (const auto & f : out.Of(GHTTP_H2_DATA, stream)) {
      all += f.payload;
    }
    return all;
  }

  bool Ended(uint32_t stream) const {
    for (const auto & f : out.Of(GHTTP_H2_DATA, stream)) {
      if (f.flags & GHTTP_H2_FLAG_END_STREAM) {
        return true;
      }
    }
    return false;
  }
};

bool HasSetting(const h2rig::Reader & r, uint16_t id) {
  for (const auto & f : r.Of(GHTTP_H2_SETTINGS)) {
    if (f.flags & GHTTP_H2_FLAG_ACK) {
      continue;
    }
    for (size_t i = 0; i + 6 <= f.payload.size(); i += 6) {
      const uint16_t got = static_cast<uint16_t>(
          (static_cast<uint8_t>(f.payload[i]) << 8) |
          static_cast<uint8_t>(f.payload[i + 1]));
      if (got == id) {
        return true;
      }
    }
  }
  return false;
}

std::string Status(const h2rig::Reader & r, uint32_t stream) {
  for (const auto & section : r.Sections(stream)) {
    for (const auto & f : section) {
      if (f.first == ":status") {
        return f.second;
      }
    }
  }
  return "";
}

constexpr uint16_t kEnableConnectProtocol = 8;

// ---- Memory for the lists a tunnel is in -------------------------------------

// Ahead of every other case: one that opens many tunnels would otherwise run
// past a short list before this one could say which list it was.
TEST(WsSessionH2Room, EveryTunnelHasItsPlaceFromTheStart) {
  Rig t;
  t.Make();
  t.Connect();
  for (uint32_t i = 0; i < 20; i++) {
    t.Open(2 * i + 1);
    ASSERT_GE(t.s->wdirty_cap, t.Tunnels()) << "[check: dirty-room]";
    ASSERT_GE(t.s->wheap_cap, t.Tunnels()) << "[check: heap-room]";
  }
}

TEST(WsSessionH2, TheSettingIsSentOnlyWhereAHandlerIsRegistered) {
  {
    Rig t;
    t.Make();
    t.Connect();
    EXPECT_TRUE(HasSetting(t.out, kEnableConnectProtocol));
  }
  {
    Rig t;
    t.hook = false;
    t.Make();
    t.Connect();
    EXPECT_FALSE(HasSetting(t.out, kEnableConnectProtocol))
        << "[check: setting-no-handler]";
  }
}

TEST(WsSessionH2, AProtocolOtherThanWebsocketIs501AndNeverReachesAHandler) {
  Rig t;
  t.Make();
  t.Connect();
  t.Open(1, ConnectFields("webtransport"));
  EXPECT_EQ(Status(t.out, 1), "501") << "[check: protocol-501]";
  EXPECT_TRUE(t.hooked.empty());
  EXPECT_TRUE(t.ordinary.empty());
}

TEST(WsSessionH2, AnAcceptedTunnelIsA200WithNoEndAndMessagesGoBothWays) {
  Rig t;
  t.Make();
  t.Connect();
  t.Open(1);
  ASSERT_EQ(t.hooked.size(), 1u);
  t.Accept(0);
  ASSERT_TRUE(t.accepts[0].done);
  EXPECT_EQ(t.accepts[0].result, GHSRV_OK);
  EXPECT_EQ(Status(t.out, 1), "200");
  for (const auto & f : t.out.Of(GHTTP_H2_HEADERS, 1)) {
    EXPECT_EQ(f.flags & GHTTP_H2_FLAG_END_STREAM, 0) << "[check: tunnel-200]";
  }
  t.Read(0);
  t.In(h2rig::Data(1, wsrig::frame(1, "hello"), false));
  ASSERT_TRUE(t.reads[0].has_event);
  EXPECT_EQ(t.reads[0].data, "hello");
  t.Send(0, "world");
  auto frames = wsrig::frames_of(t.Data(1));
  ASSERT_EQ(frames.size(), 1u);
  EXPECT_EQ(frames[0].payload, "world");
}

TEST(WsSessionH2, ARefusedHandshakeIsAnAnswerOnTheStreamAndTheConnectionStays) {
  Rig t;
  t.Make();
  t.Connect();
  t.Open(1, ConnectFields("websocket", {{"sec-websocket-version", "8"}}));
  // Two versions, one unsupported: the handshake says 400 or 426.
  ASSERT_EQ(t.hooked.size(), 1u);
  t.Accept(0);
  EXPECT_EQ(t.accepts[0].result, GHSRV_ERR_REFUSED);
  EXPECT_NE(Status(t.out, 1), "200");
  EXPECT_EQ(ghsrv_session_close_state(t.s), GHSRV_ENGINE_OPEN);
}

TEST(WsSessionH2, OctetsBeforeThe200AreHeldAndTheirCreditComesBackAsTheyAreUsed) {
  Rig t;
  t.limits.h2_max_stream_buffered_bytes = 16384;
  t.Make();
  t.Connect();
  t.Open(1);
  const std::string big(9000, 'x');
  t.In(h2rig::Data(1, wsrig::frame(2, big), false));
  EXPECT_TRUE(t.out.Of(GHTTP_H2_WINDOW_UPDATE, 1).empty())
      << "[check: credit-before-consume]";
  t.Accept(0);
  t.Read(0);
  ASSERT_TRUE(t.reads[0].has_event) << "[check: tunnel-early-data-lost]";
  EXPECT_EQ(t.reads[0].data.size(), big.size());
  EXPECT_FALSE(t.out.Of(GHTTP_H2_WINDOW_UPDATE, 1).empty())
      << "[check: credit-never-returned]";
}

TEST(WsSessionH2, TheTunnelEndsWithEndStreamAndTheConnectionIsNeverClosed) {
  Rig t;
  t.Make();
  t.Connect();
  t.Open(1);
  t.Accept(0);
  t.Read(0);
  t.In(h2rig::Data(1, wsrig::close_frame(1000, "bye"), false));
  ASSERT_TRUE(t.reads[0].has_event);
  EXPECT_EQ(t.reads[0].type, GHSRV_WS_EV_CLOSE);
  auto frames = wsrig::frames_of(t.Data(1));
  ASSERT_EQ(frames.size(), 1u);
  EXPECT_EQ(frames[0].opcode, 8);
  EXPECT_TRUE(t.Ended(1)) << "[check: tunnel-end-stream]";
  // The application's request is let go at the Close, whatever the peer's
  // half is still doing.
  EXPECT_EQ(t.s->live_count, 0u) << "[check: close-no-letgo]";
  EXPECT_EQ(ghsrv_session_close_state(t.s), GHSRV_ENGINE_OPEN);
  EXPECT_EQ(t.out.goaway(), -1) << "[check: tunnel-tcp-closed]";
}

TEST(WsSessionH2, ThePeersEndIsWaitedForAndThenTheStreamIsResetCancel) {
  Rig t;
  t.Make();
  t.Connect();
  t.Open(1);
  t.Accept(0);
  t.Read(0);
  t.In(h2rig::Data(1, wsrig::close_frame(1000), false));
  ASSERT_TRUE(t.Ended(1));
  EXPECT_EQ(t.out.reset(1), -1);
  t.Tick(t.now + t.timeouts.ws_close_ms - 1);
  EXPECT_EQ(t.out.reset(1), -1) << "[check: end-wait-short]";
  t.Tick(t.now + 2);
  EXPECT_EQ(t.out.reset(1), static_cast<int64_t>(GHTTP_H2_CANCEL))
      << "[check: end-wait-reset]";
}

TEST(WsSessionH2, ThePeersEndWithinTheTimeLeavesNothingToReset) {
  Rig t;
  t.limits.h2_max_dispatched_streams = 1;
  t.Make();
  t.Connect();
  t.Open(1);
  t.Accept(0);
  t.Read(0);
  t.In(h2rig::Data(1, wsrig::close_frame(1000), false));
  t.In(h2rig::Data(1, "", true));
  // Both halves are ended: the stream's slot is free at once, with no clock.
  t.In(h2rig::Headers(3, h2rig::Get(), true));
  EXPECT_EQ(t.ordinary.size(), 1u) << "[check: end-stream-slot-held]";
  EXPECT_EQ(t.out.reset(3), -1);
  t.Tick(t.now + t.timeouts.ws_close_ms + 10);
  EXPECT_EQ(t.out.reset(1), -1);
}

TEST(WsSessionH2, ATunnelHoldsItsSlotUntilItsEndIsWaitedFor) {
  Rig t;
  t.limits.h2_max_dispatched_streams = 1;
  t.Make();
  t.Connect();
  t.Open(1);
  t.Accept(0);
  t.Read(0);
  t.In(h2rig::Data(1, wsrig::close_frame(1000), false));
  ASSERT_TRUE(t.Ended(1));
  // The WebSocket is over and the client has not ended its half: the stream
  // still counts.
  t.In(h2rig::Headers(3, h2rig::Get(), true));
  t.Take();
  EXPECT_EQ(t.out.reset(3), static_cast<int64_t>(GHTTP_H2_REFUSED_STREAM))
      << "[check: tunnel-slot-freed]";
}

TEST(WsSessionH2, NoBodyClockRunsOnATunnelAndNoBodyCapApplies) {
  Rig t;
  t.limits.body_max_bytes = 1024;
  t.timeouts.ws_ping_interval_ms = 3600000;
  t.timeouts.ws_idle_ms = 7200000;
  t.Make();
  t.Connect();
  t.Open(1);
  t.Accept(0);
  t.Read(0);
  // Silent for longer than any body clock allows.
  t.Tick(t.now + 3 * t.timeouts.body_stall_ms);
  EXPECT_EQ(t.out.reset(1), -1) << "[check: tunnel-body-clock]";
  // More octets than the cap, over several messages.
  for (int i = 0; i < 4; i++) {
    t.In(h2rig::Data(1, wsrig::frame(2, std::string(500, 'a')), false));
    t.Read(0);
  }
  EXPECT_EQ(t.out.reset(1), -1) << "[check: tunnel-body-cap]";
  EXPECT_EQ(t.out.Of(GHTTP_H2_HEADERS, 1).size(), 1u);
}

TEST(WsSessionH2, AFinWithTheCloseInTheBufferIsNotAOneThousandSix) {
  Rig t;
  t.Make();
  t.Connect();
  t.Open(1);
  t.Accept(0);
  // The application is not reading: the text, the Close and the client's end
  // all wait.
  t.In(h2rig::Data(1, wsrig::frame(1, "a") + wsrig::close_frame(1000), true));
  t.Read(0);
  ASSERT_TRUE(t.reads[0].has_event);
  EXPECT_EQ(t.reads[0].data, "a");
  t.Read(0);
  ASSERT_TRUE(t.reads[1].has_event && t.reads[1].type == GHSRV_WS_EV_CLOSE &&
      t.reads[1].code == 1000)
      << "[check: a8-h2]";
}

TEST(WsSessionH2, AClientThatEndsItsHalfFirstIsA1006AndSoIsOursEnded) {
  Rig t;
  t.Make();
  t.Connect();
  t.Open(1);
  t.Accept(0);
  t.Read(0);
  t.In(h2rig::Data(1, "", true));
  ASSERT_TRUE(t.reads[0].has_event) << "[check: h2-peer-end-ignored]";
  EXPECT_EQ(t.reads[0].code, 1006);
  EXPECT_TRUE(t.Ended(1)) << "[check: h2-half-close-unanswered]";
  EXPECT_EQ(t.out.reset(1), -1) << "[check: h2-half-close-reset]";
}

TEST(WsSessionH2, WhatIsQueuedGoesBeforeTheEndThatAnswersAHalfClose) {
  Rig t;
  t.Make();
  t.Connect({{4, 0}});
  t.Open(1);
  t.Accept(0);
  ASSERT_EQ(ghsrv_ws_send(t.hooked[0], false, "last", 4, true, nullptr),
      GHSRV_OK);
  t.Spin();
  t.In(h2rig::Data(1, "", true));
  EXPECT_FALSE(t.Ended(1));
  t.In(h2rig::WindowUpdate(1, 1000));
  auto frames = wsrig::frames_of(t.Data(1));
  ASSERT_EQ(frames.size(), 1u) << "[check: h2-half-close-drops-output]";
  EXPECT_EQ(frames[0].payload, "last");
  EXPECT_TRUE(t.Ended(1));
}

TEST(WsSessionH2, AGoawayFromTheClientClosesTheTunnelsWith1001) {
  Rig t;
  t.Make();
  t.Connect();
  t.Open(1);
  t.Accept(0);
  t.Read(0);
  t.In(h2rig::Goaway(0, 0));
  t.Take();
  auto frames = wsrig::frames_of(t.Data(1));
  ASSERT_EQ(frames.size(), 1u) << "[check: goaway-1001]";
  EXPECT_EQ(frames[0].code(), 1001);
}

TEST(WsSessionH2, AStopTellsEveryOpenTunnel1001) {
  Rig t;
  t.Make();
  t.Connect();
  t.Open(1);
  t.Open(3);
  t.Accept(0);
  t.Accept(1);
  t.Read(0);
  t.Read(1);
  ASSERT_EQ(ghsrv_session_shutdown(t.s, t.now + 30000), GHSRV_OK);
  t.Take();
  for (uint32_t id : {1u, 3u}) {
    auto frames = wsrig::frames_of(t.Data(id));
    ASSERT_EQ(frames.size(), 1u) << "[check: drain-h2-1001]";
    EXPECT_EQ(frames[0].code(), 1001);
  }
  // Each Close is ahead of the GOAWAY: a peer that drops its tunnels on
  // reading a GOAWAY has read why first.
  size_t goaway = t.out.frames.size();
  size_t last_close = 0;
  for (size_t i = 0; i < t.out.frames.size(); i++) {
    if (t.out.frames[i].type == GHTTP_H2_GOAWAY && goaway == t.out.frames.size()) {
      goaway = i;
    } else if (t.out.frames[i].type == GHTTP_H2_DATA) {
      last_close = i;
    }
  }
  ASSERT_LT(goaway, t.out.frames.size());
  EXPECT_LT(last_close, goaway) << "[check: drain-close-first]";
}

TEST(WsSessionH2, AnUpgradeThatTheBudgetPressedBeforeThe200IsRefused503) {
  Rig t;
  t.Make();
  t.Connect();
  t.Open(1);
  t.pressed = true;
  t.Accept(0);
  EXPECT_EQ(t.accepts[0].result, GHSRV_ERR_REFUSED);
  EXPECT_EQ(Status(t.out, 1), "503") << "[check: h2-upgrade-pressed]";
}

TEST(WsSessionH2, OneTunnelsFramesAreNotAVisitToTheOthers) {
  Rig t;
  t.limits.h2_max_dispatched_streams = 64;
  t.Make();
  t.Connect();
  const int kTunnels = 40;
  for (int i = 0; i < kTunnels; i++) {
    t.Open(static_cast<uint32_t>(2 * i + 1));
  }
  for (int i = 0; i < kTunnels; i++) {
    t.Accept(static_cast<size_t>(i));
    t.Read(static_cast<size_t>(i));
  }
  const uint64_t before = ghsrv_sessws_test_visits(t.s);
  t.In(h2rig::Data(21, wsrig::frame(1, "x"), false));
  const uint64_t after = ghsrv_sessws_test_visits(t.s);
  EXPECT_LE(after - before, 3u) << "[check: visits-per-frame]";
  EXPECT_TRUE(t.reads[10].has_event);
}

TEST(WsSessionH2, AHostThatIsNotTheAuthorityIsRefusedBeforeTheHook) {
  Rig t;
  t.Make();
  t.Connect();
  t.Open(1, ConnectFields("websocket", {{"host", "other.example"}}));
  // The codec holds a Host to the :authority (RFC 9113 section 8.3.1), so the
  // handshake is never reached; its own plant is in the codec's tests.
  EXPECT_TRUE(t.hooked.empty());
  EXPECT_EQ(Status(t.out, 1) == "200", false);
}

// ---- A tunnel's end, by every path that can remove it ------------------------

// A client that takes nothing: its stream window is zero.
void ConnectShut(Rig & t) { t.Connect({{4, 0}}); }

// A tunnel on @p stream that has read the client's Close, whose echo cannot
// leave.
void StuckTunnel(Rig & t, uint32_t stream) {
  const size_t i = t.hooked.size();
  t.Open(stream);
  t.Accept(i);
  t.Read(i);
  t.In(h2rig::Data(stream, wsrig::close_frame(1000, "bye"), false));
  ASSERT_TRUE(t.reads.back().has_event);
  EXPECT_EQ(t.reads.back().type, GHSRV_WS_EV_CLOSE);
  EXPECT_EQ(t.Tunnels(), 1u) << "the echo is waiting for the window";
}

TEST(WsSessionH2Ends, AClientResetFreesATunnelWhoseCloseCouldNotLeave) {
  Rig t;
  t.Make();
  ConnectShut(t);
  StuckTunnel(t, 1);
  t.In(h2rig::Rst(1, GHTTP_H2_CANCEL));
  EXPECT_EQ(t.Tunnels(), 0u) << "[check: reset-leaks-tunnel]";
  EXPECT_EQ(t.Open_(), 0u) << "[check: reset-leaks-count]";
}

TEST(WsSessionH2Ends, FiftyResetsHoldNoMoreThanOne) {
  counting_allocator::Counting memory;
  {
    Rig t;
    t.memory = &memory;
    t.Make();
    ConnectShut(t);
    size_t after_ten = 0;
    for (int i = 0; i < 60; i++) {
      const uint32_t stream = static_cast<uint32_t>(2 * i + 1);
      StuckTunnel(t, stream);
      t.In(h2rig::Rst(stream, GHTTP_H2_CANCEL));
      t.Release(t.hooked.size() - 1);
      ASSERT_EQ(t.Tunnels(), 0u);
      if (i == 9) {
        after_ten = memory.allocations - memory.frees;
      }
    }
    EXPECT_LT(memory.allocations - memory.frees, after_ten + 25)
        << "[check: reset-leaks-memory]";
    EXPECT_EQ(t.Open_(), 0u);
  }
  EXPECT_EQ(memory.in_use.load(), 0u);
}

TEST(WsSessionH2Ends, TheWriteClocksResetFreesAStuckTunnel) {
  Rig t;
  t.Make();
  ConnectShut(t);
  StuckTunnel(t, 1);
  t.Tick(t.now + t.timeouts.write_stall_ms + 1000);
  EXPECT_EQ(t.out.reset(1) >= 0, true);
  EXPECT_EQ(t.Tunnels(), 0u) << "[check: write-clock-leaks-tunnel]";
  EXPECT_EQ(t.Open_(), 0u);
}

TEST(WsSessionH2Ends, AReleasedHandleWithAShutWindowIsFreedByTheReset) {
  for (bool clock : {false, true}) {
    Rig t;
    t.Make();
    ConnectShut(t);
    t.Open(1);
    t.Accept(0);
    // Released while open: the library owes the 1011 and cannot send it.
    t.Release(0);
    ASSERT_EQ(t.Tunnels(), 1u);
    if (clock) {
      t.Tick(t.now + t.timeouts.write_stall_ms + 1000);
    } else {
      t.In(h2rig::Rst(1, GHTTP_H2_CANCEL));
    }
    EXPECT_EQ(t.Tunnels(), 0u) << "[check: orphan-leaks-tunnel] " << clock;
    EXPECT_EQ(t.Open_(), 0u);
  }
}

TEST(WsSessionH2Ends, AResetWithNoReadWaitingKeepsTheCloseForTheNextRead) {
  Rig t;
  t.limits.h2_max_dispatched_streams = 1;
  t.Make();
  t.Connect();
  t.Open(1);
  t.Accept(0);
  t.In(h2rig::Rst(1, GHTTP_H2_CANCEL));
  EXPECT_EQ(t.Open_(), 0u);
  EXPECT_EQ(ghsrv_ws_send(t.hooked[0], false, "x", 1, true, nullptr),
      GHSRV_ERR_CANCELLED);
  ASSERT_EQ(t.Read(0), GHSRV_OK) << "[check: reset-loses-close]";
  ASSERT_TRUE(t.reads[0].has_event);
  EXPECT_EQ(t.reads[0].type, GHSRV_WS_EV_CLOSE);
  EXPECT_EQ(t.reads[0].code, 1006);
  EXPECT_EQ(t.Read(0), GHSRV_ERR_CANCELLED);
  // A handler that still holds the request holds its place.
  t.In(h2rig::Headers(3, h2rig::Get(), true));
  EXPECT_EQ(t.out.reset(3), static_cast<int64_t>(GHTTP_H2_REFUSED_STREAM));
  t.Release(0);
  EXPECT_EQ(t.Tunnels(), 0u) << "[check: reset-release-leaks]";
  t.In(h2rig::Headers(5, h2rig::Get(), true));
  EXPECT_EQ(t.ordinary.size(), 1u) << "[check: reset-release-keeps-slot]";
}

TEST(WsSessionH2Ends, AResetTunnelReleasedUnreadGivesItsPlaceBack) {
  Rig t;
  t.limits.h2_max_dispatched_streams = 1;
  t.Make();
  t.Connect();
  t.Open(1);
  t.Accept(0);
  t.In(h2rig::Rst(1, GHTTP_H2_CANCEL));
  t.Release(0);
  EXPECT_EQ(t.Tunnels(), 0u);
  t.In(h2rig::Headers(3, h2rig::Get(), true));
  EXPECT_EQ(t.ordinary.size(), 1u) << "[check: reset-unread-keeps-slot]";
}

TEST(WsSessionH2Ends, ACloseWhoseAnswerNeverLeftIsNotClean) {
  Rig t;
  t.Make();
  ConnectShut(t);
  t.Open(1);
  t.Accept(0);
  t.In(h2rig::Data(1, wsrig::close_frame(1000, "bye"), false));
  t.In(h2rig::Rst(1, GHTTP_H2_CANCEL));
  ASSERT_EQ(t.Read(0), GHSRV_OK);
  ASSERT_TRUE(t.reads[0].has_event);
  EXPECT_EQ(t.reads[0].code, 1000);
  EXPECT_FALSE(t.reads[0].clean);
}

TEST(WsSessionH2Ends, AfterACleanCloseNobodyReadTheCallsSayItIsOver) {
  Rig t;
  t.Make();
  t.Connect();
  t.Open(1);
  t.Accept(0);
  t.In(h2rig::Data(1, wsrig::close_frame(1000), true));
  ASSERT_TRUE(t.Ended(1));
  GHSRV_Request * r = t.hooked[0];
  EXPECT_EQ(ghsrv_ws_send(r, false, "x", 1, true, nullptr),
      GHSRV_ERR_CANCELLED) << "[check: ended-send-invalid]";
  EXPECT_EQ(ghsrv_ws_ping(r, "x", 1, nullptr), GHSRV_ERR_CANCELLED);
  EXPECT_EQ(ghsrv_ws_close(r, 1000, nullptr, 0, nullptr), GHSRV_ERR_CANCELLED);
  ASSERT_EQ(t.Read(0), GHSRV_OK);
  EXPECT_EQ(t.reads[0].code, 1000);
  EXPECT_TRUE(t.reads[0].clean);
}

TEST(WsSessionH2Ends, AResetBeforeTheAcceptFreesTheCandidate) {
  Rig t;
  t.Make();
  t.Connect();
  t.Open(1);
  ASSERT_EQ(t.Tunnels(), 1u);
  t.In(h2rig::Rst(1, GHTTP_H2_CANCEL));
  EXPECT_EQ(t.Tunnels(), 0u);
  t.Release(0);
}

TEST(WsSessionH2Ends, ACandidateReleasedIsAnsweredAndFreed) {
  Rig t;
  t.Make();
  t.Connect();
  t.Open(1);
  t.Release(0);
  EXPECT_EQ(Status(t.out, 1), "500");
  EXPECT_EQ(t.Tunnels(), 0u);
}

TEST(WsSessionH2Ends, AStopsDeadlineFreesAStuckTunnel) {
  Rig t;
  t.Make();
  ConnectShut(t);
  StuckTunnel(t, 1);
  ASSERT_EQ(ghsrv_session_shutdown(t.s, t.now + 1000), GHSRV_OK);
  t.Tick(t.now + 1001);
  EXPECT_EQ(t.Tunnels(), 0u) << "[check: stop-leaks-tunnel]";
  EXPECT_EQ(t.Open_(), 0u);
}

TEST(WsSessionH2Ends, AConnectionErrorFreesEveryTunnel) {
  Rig t;
  t.Make();
  ConnectShut(t);
  StuckTunnel(t, 1);
  t.Open(3);
  t.Accept(1);
  // DATA on stream 0 is a connection error.
  t.In(h2rig::Data(0, "x", false));
  ASSERT_GE(t.out.goaway(), 0);
  EXPECT_EQ(t.Open_(), 0u) << "[check: goaway-leaks-count]";
  // The stuck one is gone; the other is held for the CLOSE it has not read.
  EXPECT_EQ(t.Tunnels(), 1u) << "[check: goaway-leaks-tunnel]";
  EXPECT_EQ(t.Read(1), GHSRV_OK);
  ASSERT_TRUE(t.reads.back().has_event);
  EXPECT_EQ(t.reads.back().type, GHSRV_WS_EV_CLOSE);
  t.Release(1);
  EXPECT_EQ(t.Tunnels(), 0u);
}

TEST(WsSessionH2Ends, ALostConnectionLeavesNoMemory) {
  counting_allocator::Counting memory;
  {
    Rig t;
    t.memory = &memory;
    t.Make();
    ConnectShut(t);
    StuckTunnel(t, 1);
    t.Open(3);
    t.Accept(1);
    t.Open(5);
    t.Open(7);
    t.Accept(3);
    t.In(h2rig::Rst(7, GHTTP_H2_CANCEL));
  }
  EXPECT_EQ(memory.in_use.load(), 0u);
}

TEST(WsSessionH2Ends, AnApplicationThatNeverReadsCannotPileUpEndedTunnels) {
  Rig t;
  t.limits.h2_max_dispatched_streams = 4;
  t.Make();
  t.Connect();
  for (int i = 0; i < 20; i++) {
    const uint32_t stream = static_cast<uint32_t>(2 * i + 1);
    const size_t n = t.hooked.size();
    t.Open(stream);
    if (t.hooked.size() == n) {
      EXPECT_EQ(t.out.reset(stream),
          static_cast<int64_t>(GHTTP_H2_REFUSED_STREAM));
      continue;
    }
    t.Accept(n);
    t.In(h2rig::Data(stream, wsrig::close_frame(1000), true));
  }
  EXPECT_EQ(t.hooked.size(), 4u) << "[check: unread-ends-pile-up]";
  EXPECT_EQ(t.Tunnels(), 4u);
  for (size_t i = 0; i < 4; i++) {
    t.Release(i);
  }
  EXPECT_EQ(t.Tunnels(), 0u);
  t.Open(101);
  EXPECT_EQ(t.hooked.size(), 5u);
}

TEST(WsSessionH2Ends, AReleaseWhoseNoticeIsLostStillClosesTheWebSocket) {
  Rig t;
  t.Make();
  t.Connect();
  t.Open(1);
  t.Accept(0);
  ghsrv_request_test_refuse_posts(1);
  t.Release(0);
  // The next activity finds it.
  t.In(h2rig::Ping());
  auto frames = wsrig::frames_of(t.Data(1));
  ASSERT_EQ(frames.size(), 1u) << "[check: lost-release-fails-the-tunnel]";
  EXPECT_EQ(frames[0].code(), 1011);
}

// ---- A call nobody asks to hear of --------------------------------------------

// A release with the WebSocket open: the closing handshake is made for the
// application, so the peer's answer has to reach it.
TEST(WsSessionH2Ends, AReleasedTunnelStillHearsThePeersClose) {
  Rig t;
  t.Make();
  t.Connect();
  t.Open(1);
  t.Accept(0);
  t.Release(0);
  auto frames = wsrig::frames_of(t.Data(1));
  ASSERT_EQ(frames.size(), 1u);
  ASSERT_EQ(frames[0].code(), 1011) << "[check: released-says-1011]";
  t.In(h2rig::Data(1, wsrig::close_frame(1011), false));
  EXPECT_TRUE(t.Ended(1)) << "[check: released-tunnel-deaf]";
  t.In(h2rig::Data(1, "", true));
  EXPECT_EQ(t.Tunnels(), 0u);
  EXPECT_EQ(t.out.reset(1), -1);
}

// Every WebSocket call with no completion, on the loop's thread or posted
// from another: such a call is freed as soon as it is done. In a child, so
// that a read of it afterwards fails one assertion and not the program.
void CallsWithNoCompletion(bool from_another_thread) {
  counting_allocator::Counting memory;
  {
    Rig t;
    t.memory = &memory;
    t.Make();
    t.Connect();
    t.Open(1);
    t.Accept(0);
    auto call = [&](auto && f) {
      if (from_another_thread) {
        std::thread other([&] { EXPECT_EQ(f(), GHSRV_OK); });
        other.join();
      } else {
        EXPECT_EQ(f(), GHSRV_OK);
      }
      t.Spin();
    };
    GHSRV_Request * r = t.hooked.at(0);
    static char text[] = "x";
    call([&] { return ghsrv_ws_ping(r, text, 1, nullptr); });
    call([&] { return ghsrv_ws_send(r, false, text, 1, true, nullptr); });
    call([&] {
      return ghsrv_ws_send_handover(
          r, false, text, 1, true, [](void *, void *) {}, nullptr, nullptr);
    });
    call([&] { return ghsrv_ws_close(r, 1000, nullptr, 0, nullptr); });
  }
  EXPECT_EQ(memory.in_use.load(), 0u);
  std::_Exit(testing::Test::HasFailure() ? 1 : 0);
}

// Named for gtest to run it first: with the defect it looks for, an earlier test
// reads freed memory too, and ends the program before this one is reached.
TEST(WsSessionH2CallsDeathTest, ACallWithNoCompletionIsNotReadAfterItIsDone) {
  EXPECT_EXIT(CallsWithNoCompletion(false), testing::ExitedWithCode(0), "")
      << "[check: h2-null-done-loop]";
  EXPECT_EXIT(CallsWithNoCompletion(true), testing::ExitedWithCode(0), "")
      << "[check: h2-null-done-posted]";
}

// ---- The content, before the accept --------------------------------------------

struct Content {
  int calls = 0;
  bool end = false;
};

TEST(WsSessionH2Content, AReadOfAHandshakeEndsAtOnceAndTheAcceptFollows) {
  Rig t;
  t.Make();
  t.Connect();
  t.Open(1);
  Content c;
  ASSERT_EQ(ghsrv_request_read(t.hooked.at(0),
                [](GHSRV_Request *, GHSRV_Result, const uint8_t *, size_t,
                    int end, void * u) {
                  static_cast<Content *>(u)->calls++;
                  static_cast<Content *>(u)->end = end != 0;
                },
                &c, nullptr),
      GHSRV_OK);
  t.Spin();
  EXPECT_EQ(c.calls, 1) << "[check: h2-candidate-read-unfinished]";
  EXPECT_TRUE(c.end);
  t.Accept(0);
  EXPECT_EQ(Status(t.out, 1), "200");
}

// ---- A quiet connection ------------------------------------------------------

// Nothing arrives and nothing else moves the session: what each source asks
// of a tunnel is written in the call that asks it.
struct Quiet {
  Rig t;
  Quiet() {
    t.Make();
    t.Connect();
    t.Open(1);
    t.Accept(0);
    t.In(h2rig::SettingsAck());
  }
  // Runs the session's clocks, and nothing else, until the tunnel has been
  // sent a frame.
  int FirstFrame() {
    for (int i = 0; i < 20 && t.Data(1).empty(); i++) {
      const uint64_t due = ghsrv_session_next_deadline(t.s);
      if (due == UINT64_MAX) {
        break;
      }
      t.Tick(due);
    }
    auto frames = wsrig::frames_of(t.Data(1));
    return frames.empty() ? -1 : frames[0].opcode;
  }
};

TEST(WsSessionH2Quiet, TheTimersPingIsWrittenByTheTickThatAsksIt) {
  Quiet q;
  q.t.Tick(q.t.now + q.t.timeouts.ws_ping_interval_ms);
  auto frames = wsrig::frames_of(q.t.Data(1));
  ASSERT_EQ(frames.size(), 1u) << "[check: quiet-timer-ping]";
  EXPECT_EQ(frames[0].opcode, 9);
}

TEST(WsSessionH2Quiet, TheIdleCloseIsWrittenByTheTickThatAsksIt) {
  Quiet q;
  q.t.Tick(q.t.now + q.t.timeouts.ws_idle_ms);
  auto frames = wsrig::frames_of(q.t.Data(1));
  ASSERT_FALSE(frames.empty()) << "[check: quiet-idle-close]";
  EXPECT_EQ(frames.back().opcode, 8);
}

TEST(WsSessionH2Quiet, AnApplicationsPingAndCloseAreWrittenByTheCall) {
  Quiet q;
  ASSERT_EQ(ghsrv_ws_ping(q.t.hooked.at(0), "p", 1, nullptr), GHSRV_OK);
  q.t.Take();
  EXPECT_EQ(wsrig::frames_of(q.t.Data(1)).size(), 1u)
      << "[check: quiet-app-ping]";
  ASSERT_EQ(ghsrv_ws_close(q.t.hooked.at(0), 1000, nullptr, 0, nullptr),
      GHSRV_OK);
  q.t.Take();
  EXPECT_EQ(wsrig::frames_of(q.t.Data(1)).size(), 2u)
      << "[check: quiet-app-close]";
}

TEST(WsSessionH2Quiet, TheClientsGoawayIsAnsweredByTheCallThatReadsIt) {
  Quiet q;
  q.t.In(h2rig::Goaway(0, GHTTP_H2_NO_ERROR));
  auto frames = wsrig::frames_of(q.t.Data(1));
  ASSERT_EQ(frames.size(), 1u) << "[check: quiet-goaway-close]";
  EXPECT_EQ(frames[0].code(), 1001);
}

TEST(WsSessionH2Quiet, AStopsCloseIsWrittenByTheCallThatStops) {
  Quiet q;
  ASSERT_EQ(ghsrv_session_shutdown(q.t.s, q.t.now + 5000), GHSRV_OK);
  q.t.Spin();
  q.t.Take();
  EXPECT_EQ(wsrig::frames_of(q.t.Data(1)).size(), 1u)
      << "[check: quiet-stop-close]";
}

// ---- A handshake answered as any request is ----------------------------------

TEST(WsSessionH2Decline, AStreamedRefusalIsWrittenInFull) {
  Rig t;
  t.Make();
  t.Connect();
  t.Open(1);
  GHSRV_Request * r = t.hooked.at(0);
  GHSRV_ResponseHead head{};
  head.status = 403;
  ASSERT_EQ(ghsrv_request_respond(r, &head, 0, nullptr), GHSRV_OK);
  static const std::string body(200000, 'b');
  bool written = false;
  GHSRV_Completion done{};
  done.fn = [](GHSRV_Request *, GHSRV_Result res, void * u) {
    *static_cast<bool *>(u) = res == GHSRV_OK;
  };
  done.user_data = &written;
  ASSERT_EQ(ghsrv_request_write(r, body.data(), body.size(), 1, &done),
      GHSRV_OK);
  for (int i = 0; i < 40 && !written; i++) {
    t.In(h2rig::WindowUpdate(1, 65535) + h2rig::WindowUpdate(0, 65535));
  }
  EXPECT_TRUE(written) << "[check: declined-body-stuck]";
  EXPECT_EQ(t.Data(1).size(), body.size());
  EXPECT_EQ(Status(t.out, 1), "403");
}

TEST(WsSessionH2Decline, AnAcceptAfterTheClientsGoawayIsRefused) {
  Rig t;
  t.Make();
  t.Connect();
  t.Open(1);
  t.In(h2rig::Goaway(0, GHTTP_H2_NO_ERROR));
  t.Accept(0);
  EXPECT_EQ(Status(t.out, 1), "503") << "[check: goaway-then-accept]";
  EXPECT_EQ(t.Open_(), 0u);
}

TEST(WsSessionH2Memory, ARefusedAllocationAtTheHandshakeLosesNoTunnel) {
  int refused = 0;
  int served = 0;
  // Until an accept that nothing refused: every allocation on the way has
  // then had its turn.
  for (int k = 0, reached = 1; reached != 0; k++) {
    ASSERT_LT(k, 1000);
    counting_allocator::Counting memory;
    {
      Rig t;
      t.memory = &memory;
      t.Make();
      t.Connect();
      memory.fail_at = static_cast<long>(memory.allocations.load()) + k;
      t.Open(1);
      // Either may be refused for want of memory, and says so.
      if (!t.hooked.empty()) {
        (void)ghsrv_ws_accept(t.hooked.at(0), nullptr,
            [](GHSRV_Request *, GHSRV_Result, unsigned, void *) {}, nullptr,
            nullptr);
        t.Spin();
        t.Take();
      }
      // The refusal is taken back once it has been made.
      reached = memory.fail_at.load() < 0 ? 1 : 0;
      memory.fail_at = -1;
      if (t.hooked.empty() || Status(t.out, 1) != "200") {
        refused++;
        continue;
      }
      served++;
      // It has its clocks and its turn: the Ping comes.
      for (int i = 0; i < 5 && t.Data(1).empty() && t.out.reset(1) < 0; i++) {
        t.Tick(t.now + t.timeouts.ws_ping_interval_ms);
      }
      EXPECT_TRUE(!t.Data(1).empty() || t.out.reset(1) >= 0 ||
          t.out.goaway() >= 0)
          << "at allocation " << k;
    }
    EXPECT_EQ(memory.in_use.load(), 0u) << "at allocation " << k;
  }
  EXPECT_GT(refused, 0);
  EXPECT_GT(served, 0);
}

// ---- The cost of reading a backlog ------------------------------------------

TEST(WsSessionH2Cost, ManySmallMessagesAreNotMovedOncePerDelivery) {
  Rig t;
  t.Make();
  t.Connect();
  t.Open(1);
  t.Accept(0);
  std::string frames;
  for (int i = 0; i < 2000; i++) {
    frames += wsrig::text("a");
  }
  t.In(h2rig::Data(1, frames, false));
  for (int i = 0; i < 2000; i++) {
    ASSERT_EQ(t.Read(0), GHSRV_OK);
    ASSERT_EQ(t.reads.size(), static_cast<size_t>(i + 1));
    ASSERT_TRUE(t.reads.back().has_event) << i;
  }
  EXPECT_LE(t.s->input_moved, 2 * frames.size());
  // More arrives while a backlog waits: what is ahead of it is not moved for
  // each arrival.
  const std::string one = wsrig::text("a");
  t.In(h2rig::Data(1, frames, false));
  const size_t before = t.s->input_moved;
  for (int i = 0; i < 1000; i++) {
    t.In(h2rig::Data(1, one, false));
    ASSERT_EQ(t.Read(0), GHSRV_OK);
  }
  EXPECT_LE(t.s->input_moved - before, 2 * (frames.size() + 1000 * one.size()))
      << "[check: h2-backlog-moved]";
}

// ---- A reader answers ahead of what came with its message --------------------

// A reader that sends the message back, as the client's next octets wait.
struct Echoing {
  Rig * t = nullptr;
  int calls = 0;
  std::vector<int> types;
  std::vector<int> codes;
  GCU_Loop * loop = nullptr;
  bool silent = false; ///< Send nothing back.

  GHSRV_Result Read() {
    return ghsrv_ws_read(t->hooked.at(0),
        [](GHSRV_Request * r, GHSRV_Result res, const GHSRV_WsEvent * e,
            void * u) {
          Echoing * g = static_cast<Echoing *>(u);
          g->calls++;
          if (res != GHSRV_OK) {
            return;
          }
          g->types.push_back(e->type);
          g->codes.push_back(e->code);
          if (e->type == GHSRV_WS_EV_MESSAGE && !g->silent) {
            (void)ghsrv_ws_send(r, false, e->data, e->len, true, nullptr);
          }
        },
        this, loop);
  }
};

TEST(WsSessionH2Hold, AMessageAheadOfABadFrameIsEchoedBeforeTheClose) {
  Rig t;
  t.Make();
  t.Connect();
  t.Open(1);
  t.Accept(0);
  Echoing echo;
  echo.t = &t;
  ASSERT_EQ(echo.Read(), GHSRV_OK);
  // Opcode 3 is reserved: the connection is failed.
  t.In(h2rig::Data(1, wsrig::text("first") + wsrig::frame(3, "x"), false));
  auto frames = wsrig::frames_of(t.Data(1));
  ASSERT_EQ(frames.size(), 2u) << "[check: h2-echo-lost-to-next-frame]";
  EXPECT_EQ(frames[0].payload, "first");
  EXPECT_EQ(frames[1].code(), 1002);
}

TEST(WsSessionH2Hold, AMessageAheadOfACloseIsEchoedBeforeItsAnswer) {
  Rig t;
  t.Make();
  t.Connect();
  t.Open(1);
  t.Accept(0);
  Echoing echo;
  echo.t = &t;
  ASSERT_EQ(echo.Read(), GHSRV_OK);
  t.In(h2rig::Data(1, wsrig::text("first") + wsrig::close_frame(1000), false));
  auto frames = wsrig::frames_of(t.Data(1));
  ASSERT_EQ(frames.size(), 2u) << "[check: h2-echo-lost-to-close]";
  EXPECT_EQ(frames[0].payload, "first");
  EXPECT_EQ(frames[1].code(), 1000);
}

// A loop of another thread's, which a loop is bound to from its making: it
// runs what has been posted to it when asked to.
struct Elsewhere {
  GCU_Loop * loop = nullptr;
  std::promise<void> made;
  std::promise<void> go;
  std::promise<void> ran;
  std::promise<void> finish;
  std::thread thread;
  Elsewhere() {
    thread = std::thread([this] {
      EXPECT_EQ(gcu_loop_create(&loop, nullptr), GCU_LOOP_OK);
      made.set_value();
      go.get_future().wait();
      while (gcu_loop_pending(loop) > 0) {
        gcu_loop_run_once(loop, 0);
      }
      ran.set_value();
      finish.get_future().wait();
      gcu_loop_destroy(loop);
    });
    made.get_future().wait();
  }
  bool done = false;
  ~Elsewhere() {
    // A test that gave up early still lets the thread end.
    if (!done) {
      Run();
    }
    finish.set_value();
    thread.join();
  }
  void Run() {
    go.set_value();
    ran.get_future().wait();
    done = true;
  }
};

TEST(WsSessionH2Hold, AReaderOnAnotherLoopAnswersFirstToo) {
  Elsewhere there;
  Rig t;
  t.Make();
  t.Connect();
  t.Open(1);
  t.Accept(0);
  Echoing echo;
  echo.t = &t;
  echo.loop = there.loop;
  ASSERT_EQ(echo.Read(), GHSRV_OK);
  t.In(h2rig::Data(1, wsrig::text("first") + wsrig::close_frame(1000), false));
  EXPECT_TRUE(t.Data(1).empty()) << "nothing is decoded ahead of the reader";
  there.Run();
  t.Spin();
  t.Take();
  auto frames = wsrig::frames_of(t.Data(1));
  ASSERT_EQ(frames.size(), 2u) << "[check: h2-echo-lost-other-loop]";
  EXPECT_EQ(frames[0].payload, "first");
}

TEST(WsSessionH2Hold, AReadersReturnThatCannotBePostedIsFoundLater) {
  Elsewhere there;
  Rig t;
  t.Make();
  t.Connect();
  t.Open(1);
  t.Accept(0);
  Echoing echo;
  echo.t = &t;
  echo.loop = there.loop;
  echo.silent = true;
  ASSERT_EQ(echo.Read(), GHSRV_OK);
  t.In(h2rig::Data(1, wsrig::text("first") + wsrig::text("second"), false));
  // The only post the reader's thread makes now is its return.
  ghsrv_request_test_refuse_posts(1);
  there.Run();
  // Nothing more arrives: only the deadline brings the session to look.
  const uint64_t due = ghsrv_session_next_deadline(t.s);
  ASSERT_NE(due, GHSRV_DEADLINE_NONE);
  ASSERT_LE(due, t.now + 1000u);
  t.Tick(due);
  ASSERT_EQ(t.Read(0), GHSRV_OK);
  ASSERT_EQ(t.reads.size(), 1u);
  EXPECT_TRUE(t.reads[0].has_event) << "[check: h2-lost-return-holds]";
  EXPECT_EQ(t.reads[0].data, "second");
}

// The ordinary read loop: the reader, on another loop, asks for the next from
// inside its callback, and the connection has run that read before the return,
// so nothing but the deadline is left to find the return by.
TEST(WsSessionH2Hold, AReturnLostAfterTheNextReadWasAskedForIsFoundByATick) {
  struct Again {
    Rig * t = nullptr;
    std::vector<std::string> got;
    std::promise<void> asked;
    std::promise<void> go;
    // Nothing here waits without end: a reader run on the wrong thread must
    // fail the test, not hang it.
    std::thread::id test = std::this_thread::get_id();
    static void Cb(GHSRV_Request * r, GHSRV_Result res, const GHSRV_WsEvent * e,
        void * u) {
      Again * a = static_cast<Again *>(u);
      if (res != GHSRV_OK || e->type != GHSRV_WS_EV_MESSAGE) {
        return;
      }
      a->got.emplace_back(reinterpret_cast<const char *>(e->data), e->len);
      if (a->got.size() == 1) {
        ASSERT_NE(std::this_thread::get_id(), a->test);
        EXPECT_EQ(ghsrv_ws_read(r, Cb, a, nullptr), GHSRV_OK);
        a->asked.set_value();
        ASSERT_EQ(a->go.get_future().wait_for(std::chrono::seconds(10)),
            std::future_status::ready);
        // The next post is the return's.
        ghsrv_request_test_refuse_posts(1);
      }
    }
  } again;
  Elsewhere there;
  Rig t;
  again.t = &t;
  t.Make();
  t.Connect();
  t.Open(1);
  t.Accept(0);
  ASSERT_EQ(ghsrv_ws_read(t.hooked.at(0), Again::Cb, &again, there.loop),
      GHSRV_OK);
  t.In(h2rig::Data(1, wsrig::text("first") + wsrig::text("second"), false));
  // The reader is not this thread's to run.
  ASSERT_TRUE(again.got.empty());
  there.go.set_value();
  there.done = true; // told to run: not to be told again on the way out
  ASSERT_EQ(again.asked.get_future().wait_for(std::chrono::seconds(10)),
      std::future_status::ready);
  t.Spin(); // the connection runs the read while the reader has not returned
  again.go.set_value();
  there.ran.get_future().wait();
  t.Spin();
  ASSERT_EQ(again.got.size(), 1u);
  const uint64_t due = ghsrv_session_next_deadline(t.s);
  ASSERT_LE(due, t.now + 1000u) << "[check: h2-lost-return-loop]";
  t.Tick(due);
  ASSERT_EQ(again.got.size(), 2u);
  EXPECT_EQ(again.got[1], "second");
}

// The documented cost of the hold, and its end.
TEST(WsSessionH2Hold, WhileTheReaderRunsAPingWaitsAndNoPeerClockRuns) {
  Elsewhere there;
  Rig t;
  t.Make();
  t.Connect();
  t.Open(1);
  t.Accept(0);
  Echoing echo;
  echo.t = &t;
  echo.loop = there.loop;
  echo.silent = true;
  ASSERT_EQ(echo.Read(), GHSRV_OK);
  t.In(h2rig::Data(1, wsrig::text("first") + wsrig::ping("p"), false));
  t.Tick(t.now + t.timeouts.ws_idle_ms + 1);
  t.Take();
  EXPECT_TRUE(t.Data(1).empty()) << "[check: h2-hold-stops-clocks]";
  there.Run();
  t.Spin();
  t.Take();
  auto frames = wsrig::frames_of(t.Data(1));
  ASSERT_EQ(frames.size(), 1u);
  EXPECT_EQ(frames[0].opcode, 0xA);
}

// A reply over the output bound, sent from the reader of a message.
struct BigReply {
  std::string big = std::string(512 * 1024, 'a');
  GHSRV_Completion done{};
  GHSRV_Result sent = GHSRV_ERR_INTERNAL;
  int completions = 0;
  GHSRV_Result completed = GHSRV_ERR_INTERNAL;
  GCU_Loop * loop = nullptr;
  GHSRV_Result Read(GHSRV_Request * r) {
    done.fn = [](GHSRV_Request *, GHSRV_Result res, void * u) {
      BigReply * b = static_cast<BigReply *>(u);
      b->completions++;
      b->completed = res;
    };
    done.user_data = this;
    return ghsrv_ws_read(r,
        [](GHSRV_Request * rr, GHSRV_Result res, const GHSRV_WsEvent * e,
            void * u) {
          BigReply * b = static_cast<BigReply *>(u);
          if (res == GHSRV_OK && e->type == GHSRV_WS_EV_MESSAGE) {
            b->sent = ghsrv_ws_send(
                rr, false, b->big.data(), b->big.size(), true, &b->done);
          }
        },
        this, loop);
  }
};

// The reply's data octets, and the code of the Close that followed all of them.
void ExpectWhole(const std::string & wire, size_t size, uint16_t code) {
  size_t total = 0;
  const auto frames = wsrig::frames_of(wire);
  for (size_t i = 0; i + 1 < frames.size(); i++) {
    total += frames[i].payload.size();
  }
  EXPECT_EQ(total, size) << "[check: reply-cut]";
  ASSERT_FALSE(frames.empty());
  EXPECT_EQ(frames.back().opcode, 8);
  EXPECT_EQ(frames.back().code(), code);
}

TEST(WsSessionH2Hold, AReplyOverTheOutputBoundGoesWholeAheadOfACloseOrAFailure) {
  const struct {
    std::string next;
    uint16_t code;
  } cases[] = {{wsrig::close_frame(1000), 1000}, {wsrig::frame(3, "x"), 1002}};
  for (const bool elsewhere : {false, true}) {
    for (const auto & c : cases) {
      Elsewhere there;
      Rig t;
      t.Make();
      t.Connect({{4, 1u << 24}});
      t.In(h2rig::WindowUpdate(0, 1u << 24));
      t.Open(1);
      t.Accept(0);
      BigReply b;
      ASSERT_GT(b.big.size(), t.limits.output_max_bytes);
      b.loop = elsewhere ? there.loop : nullptr;
      ASSERT_EQ(b.Read(t.hooked.at(0)), GHSRV_OK);
      t.In(h2rig::Data(1, wsrig::text("first") + c.next, false));
      if (elsewhere) {
        there.Run();
      }
      for (int i = 0; i < 50; i++) {
        t.Spin();
        t.Take();
      }
      ExpectWhole(t.Data(1), b.big.size(), c.code);
      EXPECT_EQ(b.completions, 1);
      EXPECT_EQ(b.completed, GHSRV_OK);
    }
  }
}

TEST(WsSessionH2Hold, AClientThatTakesNoneOfAHeldReplyIsStillEnded) {
  Rig t;
  t.Make();
  t.Connect();
  t.Open(1);
  t.Accept(0);
  BigReply b;
  ASSERT_EQ(b.Read(t.hooked.at(0)), GHSRV_OK);
  t.In(h2rig::Data(1, wsrig::text("first") + wsrig::close_frame(1000), false));
  t.Take();
  ASSERT_EQ(b.completions, 0);
  t.Tick(t.now + 1000000);
  t.Take();
  EXPECT_EQ(b.completions, 1);
  EXPECT_EQ(b.completed, GHSRV_ERR_CANCELLED);
  EXPECT_EQ(t.Open_(), 0u);
}

TEST(WsSessionH2Hold, ADeliveryThatCannotBePostedFailsTheWebSocket) {
  Elsewhere there;
  Rig t;
  t.Make();
  t.Connect();
  t.Open(1);
  t.Accept(0);
  Echoing echo;
  echo.t = &t;
  echo.loop = there.loop;
  ASSERT_EQ(echo.Read(), GHSRV_OK);
  ghsrv_request_test_refuse_posts(1);
  // No input follows the one that brought the delivery.
  t.In(h2rig::Data(1, wsrig::text("lost"), false));
  EXPECT_EQ(echo.calls, 0);
  auto frames = wsrig::frames_of(t.Data(1));
  ASSERT_EQ(frames.size(), 1u) << "[check: h2-lost-delivery-silent]";
  EXPECT_EQ(frames[0].code(), 1011);
}

TEST(WsSessionH2Hold, ACloseSentWhileAReaderIsAwaySeesThePeersAnswer) {
  Elsewhere there;
  Rig t;
  t.Make();
  t.Connect();
  t.Open(1);
  t.Accept(0);
  Echoing echo;
  echo.t = &t;
  echo.loop = there.loop;
  ASSERT_EQ(echo.Read(), GHSRV_OK);
  t.In(h2rig::Data(1, wsrig::text("first"), false));
  ASSERT_EQ(ghsrv_ws_close(t.hooked[0], 1000, nullptr, 0, nullptr), GHSRV_OK);
  t.In(h2rig::Data(1, wsrig::close_frame(1000), false));
  EXPECT_TRUE(t.Ended(1));
  there.Run();
}

// ---- Want of memory, at every allocation -------------------------------------

// What a WebSocket was told, by a reader that asks again after each message.
struct Told {
  int closes = 0;
  int code = 0;
  int messages = 0;
  bool waiting = false;
  GHSRV_Request * r = nullptr;

  void Read() {
    if (waiting || r == nullptr) {
      return;
    }
    waiting = true;
    if (ghsrv_ws_read(r,
            [](GHSRV_Request *, GHSRV_Result res, const GHSRV_WsEvent * e,
                void * u) {
              Told * g = static_cast<Told *>(u);
              g->waiting = false;
              if (res != GHSRV_OK) {
                return;
              }
              if (e->type == GHSRV_WS_EV_CLOSE) {
                g->closes++;
                g->code = e->code;
                return;
              }
              g->messages++;
              (void)ghsrv_ws_send(
                  g->r, false, e->data, e->len, true, nullptr);
              g->Read();
            },
            this, nullptr) != GHSRV_OK) {
      waiting = false;
    }
  }
};

// The peer's octets, whatever the session makes of them: under a want of
// memory it may refuse them.
void Push(Rig & t, const std::string & bytes) {
  (void)ghsrv_session_input(
      t.s, reinterpret_cast<const uint8_t *>(bytes.data()), bytes.size());
  t.Spin();
  t.Take();
}

// Over HTTP/2: with one tunnel open, a second is accepted with compression,
// carries a compressed message each way, and closes; a third is refused its
// handshake; the server stops. The nth allocation after the first tunnel
// opened fails.
TEST(WsSessionH2Memory, EveryAllocationOfAWebSocketsLifeFailsInTurn) {
  const GHTTP_WsNegotiated neg = wsrig::deflate_negotiated(true, true);
  static const char * const kChat[] = {"chat"};
  static const GHSRV_Field kField[] = {{"x-served-by", 11, "here", 4}};
  int failed = 0;
  int clean = 0;
  for (int k = 0, reached = 1; reached != 0; k++) {
    ASSERT_LT(k, 2000);
    counting_allocator::Counting memory;
    {
      Rig t;
      t.memory = &memory;
      t.Make();
      t.Connect();
      t.Open(1);
      t.Accept(0);
      Told other;
      other.r = t.hooked.at(0);
      other.Read();

      memory.fail_at = static_cast<long>(memory.allocations.load()) + k;
      int reports = 0;
      bool accepting = false;
      Told armed;
      Push(t, h2rig::Headers(3,
                  ConnectFields("websocket",
                      {{"sec-websocket-protocol", "chat"},
                          {"sec-websocket-extensions", "permessage-deflate"}}),
                  false));
      if (t.hooked.size() == 2) {
        GHSRV_WsOptions o;
        ghsrv_ws_options_default(&o);
        o.subprotocols = kChat;
        o.subprotocol_count = 1;
        o.fields = kField;
        o.field_count = 1;
        accepting = ghsrv_ws_accept(t.hooked[1], &o,
                        [](GHSRV_Request *, GHSRV_Result, unsigned, void * u) {
                          (*static_cast<int *>(u))++;
                        },
                        &reports, nullptr) == GHSRV_OK;
        t.Spin();
        t.Take();
        if (accepting && Status(t.out, 3) == "200") {
          armed.r = t.hooked[1];
          armed.Read();
          wsrig::Client client(&neg);
          Push(t, h2rig::Data(3, client.Text(std::string(300, 'a')), false));
          armed.Read();
          (void)ghsrv_ws_ping(armed.r, "p", 1, nullptr);
          (void)ghsrv_ws_close(armed.r, 1000, "done", 4, nullptr);
          t.Spin();
          t.Take();
          Push(t, h2rig::Data(3, wsrig::close_frame(1000), false));
        }
      }
      Push(t, h2rig::Headers(5,
                  {{":method", "CONNECT"}, {":scheme", "http"},
                      {":protocol", "websocket"}, {":authority", "example.com"},
                      {":path", "/chat"}, {"sec-websocket-version", "8"}},
                  false));
      if (t.hooked.size() == 3) {
        (void)ghsrv_ws_accept(t.hooked[2], nullptr,
            [](GHSRV_Request *, GHSRV_Result, unsigned, void *) {}, nullptr,
            nullptr);
        t.Spin();
        t.Take();
      }
      reached = memory.fail_at.load() < 0 ? 1 : 0;
      memory.fail_at = -1;
      (reached ? failed : clean)++;

      // The tunnel that was open before is as it was, unless the connection
      // itself could not go on.
      if (t.out.goaway() < 0) {
        Push(t, h2rig::Data(1, wsrig::text("still"), false));
        EXPECT_EQ(other.messages, 1)
            << "at allocation " << k << " [check: oom-other-tunnel]";
        auto frames = wsrig::frames_of(t.Data(1));
        ASSERT_FALSE(frames.empty()) << "at allocation " << k;
        EXPECT_EQ(frames.back().payload, "still") << "at allocation " << k;
      }
      (void)ghsrv_session_shutdown(t.s, t.now + 1000);
      t.Spin();
      t.Take();
      for (int i = 0; i < 4; i++) {
        t.Tick(t.now + 10000);
      }
      armed.Read();
      t.Spin();
      EXPECT_EQ(reports, accepting ? 1 : 0)
          << "at allocation " << k << " [check: oom-accept-reports]";
      EXPECT_LE(armed.closes, 1) << "at allocation " << k;
      if (accepting && Status(t.out, 3) == "200" && t.out.goaway() < 0 &&
          t.out.reset(3) < 0) {
        EXPECT_EQ(armed.closes, 1)
            << "at allocation " << k << " [check: oom-one-close]";
      }
      EXPECT_EQ(t.Open_(), 0u) << "at allocation " << k;
    }
    EXPECT_EQ(memory.in_use.load(), 0u)
        << "at allocation " << k << " [check: oom-leak]";
  }
  EXPECT_GT(failed, 30);
  EXPECT_EQ(clean, 1);
}

// The first tunnel of a connection also makes the lists tunnels are kept in,
// and each of those allocations may be the one that fails.
TEST(WsSessionH2Memory, TheFirstTunnelsAllocationFailureLeavesNothing) {
  int failed = 0;
  for (int k = 0, reached = 1; reached != 0; k++) {
    ASSERT_LT(k, 500);
    counting_allocator::Counting memory;
    {
      Rig t;
      t.memory = &memory;
      t.Make();
      t.Connect();
      memory.fail_at = static_cast<long>(memory.allocations.load()) + k;
      Push(t, h2rig::Headers(1, ConnectFields("websocket"), false));
      reached = memory.fail_at.load() < 0 ? 1 : 0;
      memory.fail_at = -1;
      failed += reached;
    }
    EXPECT_EQ(memory.in_use.load(), 0u)
        << "at allocation " << k << " [check: oom-first-tunnel-leak]";
  }
  EXPECT_GT(failed, 3);
}

// A tunnel that cannot hold what its client sent ends by itself.
TEST(WsSessionH2Memory, ATunnelThatCannotHoldItsOctetsEndsAlone) {
  counting_allocator::Counting memory;
  {
    Rig t;
    t.memory = &memory;
    t.Make();
    t.Connect();
    t.Open(1);
    t.Accept(0);
    t.Open(3);
    t.Accept(1);
    Told first;
    first.r = t.hooked.at(0);
    Told second;
    second.r = t.hooked.at(1);
    second.Read();
    // Nobody reads the first tunnel, so what it is sent is held, in a buffer
    // that doubles from 4096 octets; the doubling past them is refused.
    const std::string message = wsrig::text(std::string(1500, 'a'));
    Push(t, h2rig::Data(1, message, false));
    Push(t, h2rig::Data(1, message, false));
    memory.fail_size = 8192;
    for (int i = 0; i < 3 && memory.fail_size.load() != 0; i++) {
      Push(t, h2rig::Data(1, message, false));
    }
    ASSERT_EQ(memory.fail_size.load(), 0u);
    first.Read();
    t.Spin();
    t.Take();
    for (int i = 0; i < 6 && first.closes == 0; i++) {
      first.Read();
      t.Spin();
      t.Take();
    }
    EXPECT_EQ(t.out.goaway(), -1) << "[check: oom-tunnel-ends-alone]";
    EXPECT_EQ(first.closes, 1);
    EXPECT_EQ(first.code, 1011);
    Push(t, h2rig::Data(3, wsrig::text("still"), false));
    EXPECT_EQ(second.messages, 1) << "[check: oom-tunnel-ends-alone-other]";
  }
  EXPECT_EQ(memory.in_use.load(), 0u);
}

// ---- A reset the application asks for ----------------------------------------

TEST(WsSessionH2Abort, AnAbortResetsItsStreamAndNoOther) {
  Rig t;
  t.Make();
  t.Connect();
  t.Open(1);
  t.Accept(0);
  t.Open(3);
  t.Accept(1);
  Told first;
  first.r = t.hooked.at(0);
  first.Read();
  Told second;
  second.r = t.hooked.at(1);
  second.Read();
  ASSERT_EQ(ghsrv_request_abort(t.hooked[0], nullptr), GHSRV_OK);
  t.Spin();
  t.Take();
  EXPECT_GE(t.out.reset(1), 0) << "[check: h2-abort-resets]";
  EXPECT_EQ(t.out.reset(3), -1);
  EXPECT_EQ(first.closes, 1) << "[check: h2-abort-close]";
  EXPECT_EQ(first.code, 1006);
  EXPECT_EQ(t.Open_(), 1u);
  Push(t, h2rig::Data(3, wsrig::text("still"), false));
  EXPECT_EQ(second.messages, 1);
}

// ---- What is refused, and how ------------------------------------------------

TEST(WsSessionH2Calls, ASecondReadIsRefusedAndTheFirstIsStillAnswered) {
  Rig t;
  t.Make();
  t.Connect();
  t.Open(1);
  t.Accept(0);
  ASSERT_EQ(t.Read(0), GHSRV_OK);
  EXPECT_EQ(t.Read(0), GHSRV_ERR_INVALID) << "[check: h2-second-read]";
  t.In(h2rig::Data(1, wsrig::text("m"), false));
  EXPECT_TRUE(t.reads.front().has_event) << "[check: h2-first-read-lost]";
}

TEST(WsSessionH2Calls, ARefusedVersionSaysWhichIsServed) {
  Rig t;
  t.Make();
  t.Connect();
  t.Open(1, {{":method", "CONNECT"}, {":scheme", "http"},
      {":protocol", "websocket"}, {":authority", "example.com"},
      {":path", "/chat"}, {"sec-websocket-version", "8"}});
  t.Accept(0);
  std::string version;
  for (const auto & section : t.out.Sections(1)) {
    for (const auto & f : section) {
      if (f.first == "sec-websocket-version") {
        version = f.second;
      }
    }
  }
  EXPECT_EQ(version, "13") << "[check: h2-refusal-fields]";
}

TEST(WsSessionH2Calls, ABudgetPressedAtTheAcceptOffersNoDeflate) {
  Rig t;
  t.Make();
  t.Connect();
  t.Open(1, ConnectFields("websocket",
      {{"sec-websocket-extensions", "permessage-deflate"}}));
  // Pressed while the handshake is judged, and no longer when the 200 is
  // about to be written.
  t.pressed_calls = 1;
  t.Accept(0);
  ASSERT_EQ(Status(t.out, 1), "200");
  GHSRV_WsAgreed agreed{};
  ASSERT_EQ(ghsrv_ws_agreed(t.hooked[0], &agreed), GHSRV_OK);
  EXPECT_FALSE(agreed.deflate.enabled) << "[check: h2-pressed-deflate]";
}

// Extended CONNECT for what is not served is answered, and counted as the
// client's: it cannot be had without end.
TEST(WsSessionH2Calls, A501ForAnotherProtocolIsCounted) {
  Rig t;
  t.Make();
  t.Connect();
  for (uint32_t id = 1; id < 4001 && t.out.goaway() < 0; id += 2) {
    Push(t, h2rig::Headers(id, ConnectFields("other"), false));
  }
  EXPECT_EQ(t.out.goaway(), GHTTP_H2_ENHANCE_YOUR_CALM)
      << "[check: ws-501-counted-not]";
  EXPECT_TRUE(t.hooked.empty());
}

// ---- The handle, from other threads -------------------------------------------

struct FromAfar {
  std::vector<GHSRV_Result> results;
  int closes = 0;
  GHSRV_Completion done{};
  FromAfar() {
    done.fn = [](GHSRV_Request *, GHSRV_Result res, void * u) {
      static_cast<FromAfar *>(u)->results.push_back(res);
    };
    done.user_data = this;
  }
  static void Delivery(GHSRV_Request *, GHSRV_Result res,
      const GHSRV_WsEvent * e, void * u) {
    FromAfar * f = static_cast<FromAfar *>(u);
    f->results.push_back(res);
    if (res == GHSRV_OK && e->type == GHSRV_WS_EV_CLOSE) {
      f->closes++;
    }
  }
};

enum class Afar { Read, Send, Ping, Close, Abort, Release };
enum class End { PeersClose, Reset };

// One call from another thread, run on the connection's before the end comes
// or after it has.
void RaceTheEnd(Afar what, End end, bool end_first) {
  SCOPED_TRACE(testing::Message() << "call " << static_cast<int>(what)
                                  << " end " << static_cast<int>(end)
                                  << (end_first ? " end first" : " call first"));
  Rig t;
  t.Make();
  t.Connect();
  t.Open(1);
  t.Accept(0);
  GHSRV_Request * r = t.hooked.at(0);
  FromAfar got;
  GHSRV_Result rc = GHSRV_ERR_INTERNAL;
  std::thread([&] {
    switch (what) {
    case Afar::Read:
      rc = ghsrv_ws_read(r, FromAfar::Delivery, &got, nullptr);
      break;
    case Afar::Send:
      rc = ghsrv_ws_send(r, false, "x", 1, true, &got.done);
      break;
    case Afar::Ping:
      rc = ghsrv_ws_ping(r, "x", 1, &got.done);
      break;
    case Afar::Close:
      rc = ghsrv_ws_close(r, 1000, nullptr, 0, &got.done);
      break;
    case Afar::Abort:
      rc = ghsrv_request_abort(r, &got.done);
      break;
    case Afar::Release:
      ghsrv_request_release(r);
      rc = GHSRV_OK;
      break;
    }
  }).join();
  ASSERT_EQ(rc, GHSRV_OK);
  if (what == Afar::Release) {
    t.hooked[0] = nullptr;
  }
  const std::string bytes = end == End::Reset
      ? h2rig::Rst(1, GHTTP_H2_CANCEL)
      : h2rig::Data(1, wsrig::close_frame(1000), false);
  if (end_first) {
    // Given to the session with the loop not yet run: the call is still
    // queued when the end is acted on.
    ASSERT_EQ(ghsrv_session_input(t.s,
                  reinterpret_cast<const uint8_t *>(bytes.data()),
                  bytes.size()),
        GHSRV_OK);
    t.Spin();
    t.Take();
  } else {
    t.Spin();
    t.Take();
    t.In(bytes);
  }
  if (what == Afar::Release) {
    EXPECT_EQ(t.Tunnels(), 0u) << "[check: offthread-release-frees]";
    EXPECT_EQ(t.Open_(), 0u);
    return;
  }
  if (what == Afar::Read) {
    // Either order: the read hears the one CLOSE.
    ASSERT_EQ(got.results.size(), 1u) << "[check: offthread-read-answered]";
    EXPECT_EQ(got.results[0], GHSRV_OK);
    EXPECT_EQ(got.closes, 1) << "[check: offthread-read-close]";
  } else if (end_first && what != Afar::Abort) {
    ASSERT_EQ(got.results.size(), 1u);
    EXPECT_EQ(got.results[0], GHSRV_ERR_CANCELLED)
        << "[check: offthread-call-after-end]";
  } else {
    ASSERT_EQ(got.results.size(), 1u);
    EXPECT_EQ(got.results[0], GHSRV_OK) << "[check: offthread-call-before-end]";
  }
  // However it went there is one CLOSE to read, or none left once read.
  FromAfar after;
  GHSRV_Result again =
      ghsrv_ws_read(r, FromAfar::Delivery, &after, nullptr);
  t.Spin();
  t.Take();
  if (again == GHSRV_OK) {
    got.closes += after.closes;
  } else {
    EXPECT_EQ(again, GHSRV_ERR_CANCELLED);
  }
  EXPECT_LE(got.closes, 1) << "[check: offthread-one-close]";
  EXPECT_EQ(ghsrv_ws_send(r, false, "x", 1, true, nullptr),
      GHSRV_ERR_CANCELLED)
      << "[check: offthread-send-after-end]";
}

TEST(WsSessionH2Threads, EveryCallRacesTheEndInEitherOrder) {
  for (Afar what : {Afar::Read, Afar::Send, Afar::Ping, Afar::Close,
           Afar::Abort, Afar::Release}) {
    for (End end : {End::PeersClose, End::Reset}) {
      for (bool end_first : {false, true}) {
        RaceTheEnd(what, end, end_first);
        if (testing::Test::HasFailure()) {
          return;
        }
      }
    }
  }
}

TEST(WsSessionH2Threads, AnAcceptAndAReadMayNameALoopOfTheirOwn) {
  Elsewhere there;
  Rig t;
  t.Make();
  t.Connect();
  t.Open(1);
  struct Where {
    std::thread::id accept;
    std::thread::id read;
  } where;
  GHSRV_Result accepted = GHSRV_ERR_INTERNAL;
  GHSRV_Result reading = GHSRV_ERR_INTERNAL;
  std::thread([&] {
    accepted = ghsrv_ws_accept(t.hooked[0], nullptr,
        [](GHSRV_Request *, GHSRV_Result, unsigned, void * u) {
          static_cast<Where *>(u)->accept = std::this_thread::get_id();
        },
        &where, there.loop);
    reading = ghsrv_ws_read(t.hooked[0],
        [](GHSRV_Request *, GHSRV_Result, const GHSRV_WsEvent *, void * u) {
          static_cast<Where *>(u)->read = std::this_thread::get_id();
        },
        &where, there.loop);
  }).join();
  ASSERT_EQ(accepted, GHSRV_OK);
  ASSERT_EQ(reading, GHSRV_OK);
  t.Spin();
  t.Take();
  t.In(h2rig::Data(1, wsrig::text("m"), false));
  EXPECT_EQ(where.read, std::thread::id())
      << "[check: ws-offthread-read-ignores-loop]";
  there.Run();
  EXPECT_EQ(where.accept, there.thread.get_id())
      << "[check: offthread-accept-loop]";
  EXPECT_EQ(where.read, there.thread.get_id())
      << "[check: offthread-read-loop]";
}

TEST(WsSessionH2Options, TheApplicationsFieldsAreInThe200) {
  static const GHSRV_Field kField[] = {{"set-cookie", 10, "a=1", 3}};
  Rig t;
  t.Make();
  t.Connect();
  t.Open(1);
  GHSRV_WsOptions o;
  ghsrv_ws_options_default(&o);
  o.fields = kField;
  o.field_count = 1;
  t.Accept(0, &o);
  std::string cookie;
  for (const auto & section : t.out.Sections(1)) {
    for (const auto & f : section) {
      if (f.first == "set-cookie") {
        cookie = f.second;
      }
    }
  }
  EXPECT_EQ(cookie, "a=1") << "[check: h2-accept-fields]";
}

// ---- A peer that does not answer, and one that does not read ------------------

TEST(WsSessionH2Ends, AClientThatNeverAnswersTheCloseIsReset) {
  Rig t;
  t.Make();
  t.Connect();
  t.Open(1);
  t.Accept(0);
  Told told;
  told.r = t.hooked.at(0);
  told.Read();
  ASSERT_EQ(ghsrv_ws_close(told.r, 1000, nullptr, 0, nullptr), GHSRV_OK);
  t.Spin();
  t.Take();
  ASSERT_EQ(wsrig::frames_of(t.Data(1)).size(), 1u);
  const uint64_t start = t.now;
  t.Tick(start + t.timeouts.ws_close_ms - 1);
  EXPECT_EQ(told.closes, 0);
  for (int i = 0; i < 3; i++) {
    t.Tick(start + (i + 1) * t.timeouts.ws_close_ms + i);
  }
  EXPECT_GE(t.out.reset(1), 0) << "[check: h2-close-unanswered]";
  EXPECT_EQ(told.closes, 1);
  EXPECT_EQ(t.Tunnels(), 0u);
}

// Pings from a client that takes nothing: at most one Pong waits, and the
// stream's write clock ends it.
TEST(WsSessionH2Ends, APingFloodFromAClientThatDoesNotReadIsEnded) {
  Rig t;
  t.limits.ws_max_control_per_interval = 1000000;
  t.Make();
  ConnectShut(t);
  t.Open(1);
  t.Accept(0);
  Told told;
  told.r = t.hooked.at(0);
  told.Read();
  std::string pings;
  for (int i = 0; i < 1000; i++) {
    pings += wsrig::ping("p");
  }
  for (int i = 0; i < 100; i++) {
    t.In(h2rig::Data(1, pings, false));
  }
  ASSERT_EQ(t.Tunnels(), 1u);
  for (int i = 0; i < 20 && t.out.reset(1) < 0; i++) {
    t.In(h2rig::Ping());
    t.Tick(t.now + t.timeouts.write_stall_ms);
  }
  EXPECT_GE(t.out.reset(1), 0) << "[check: h2-flood-write-clock]";
  EXPECT_EQ(told.closes, 1);
  EXPECT_EQ(t.Open_(), 0u);
  t.Release(0);
  EXPECT_EQ(t.Tunnels(), 0u);
}

// A TLS renegotiation ends the connection, and with it every tunnel
// (RFC 9113 section 9.2.1).
TEST(WsSessionH2Ends, ARenegotiationEndsEveryTunnel) {
  Rig t;
  t.Make();
  t.Connect();
  Told told[2];
  for (uint32_t i = 0; i < 2; i++) {
    t.Open(2 * i + 1);
    t.Accept(i);
    told[i].r = t.hooked.at(i);
    told[i].Read();
  }
  ASSERT_EQ(ghsrv_session_renegotiation(t.s), GHSRV_OK);
  t.Spin();
  t.Take();
  EXPECT_EQ(t.out.goaway(), GHTTP_H2_PROTOCOL_ERROR);
  for (const Told & one : told) {
    EXPECT_EQ(one.closes, 1) << "[check: renegotiation-tunnels]";
    EXPECT_EQ(one.code, 1006);
  }
  EXPECT_EQ(t.Open_(), 0u) << "[check: renegotiation-counted]";
  t.Release(0);
  t.Release(1);
  EXPECT_EQ(t.Tunnels(), 0u);
}

// An accept from another thread, queued when the client's reset is acted on.
TEST(WsSessionH2Threads, AnAcceptThatArrivesBehindAResetIsCanceled) {
  Rig t;
  t.Make();
  t.Connect();
  t.Open(1);
  Accepted a;
  GHSRV_Result rc = GHSRV_ERR_INTERNAL;
  std::thread([&] {
    rc = ghsrv_ws_accept(t.hooked[0], nullptr,
        [](GHSRV_Request *, GHSRV_Result res, unsigned status, void * u) {
          Accepted * got = static_cast<Accepted *>(u);
          got->done = true;
          got->result = res;
          got->status = status;
        },
        &a, nullptr);
  }).join();
  ASSERT_EQ(rc, GHSRV_OK);
  const std::string rst = h2rig::Rst(1, GHTTP_H2_CANCEL);
  ASSERT_EQ(ghsrv_session_input(t.s,
                reinterpret_cast<const uint8_t *>(rst.data()), rst.size()),
      GHSRV_OK);
  t.Spin();
  t.Take();
  ASSERT_TRUE(a.done) << "[check: accept-behind-reset-reported]";
  EXPECT_EQ(a.result, GHSRV_ERR_CANCELLED)
      << "[check: accept-behind-reset-canceled]";
  EXPECT_EQ(t.Open_(), 0u);
  EXPECT_EQ(t.Tunnels(), 0u);
  EXPECT_EQ(Status(t.out, 1), "");
}

} // namespace

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
