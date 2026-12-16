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

#include <deque>
#include <string>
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
    c.pressed = [](void * u) { return static_cast<Rig *>(u)->pressed ? 1 : 0; };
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
  ASSERT_TRUE(t.reads[0].has_event);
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
  t.Tick(t.now + t.timeouts.ws_close_ms + 10);
  EXPECT_EQ(t.out.reset(1), -1);
  // Both halves are ended: the stream's slot is free at once.
  t.In(h2rig::Headers(3, h2rig::Get(), true));
  EXPECT_EQ(t.ordinary.size(), 1u);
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

TEST(WsSessionH2, AClientThatEndsItsHalfFirstIsA1006AndTheStreamIsReset) {
  Rig t;
  t.Make();
  t.Connect();
  t.Open(1);
  t.Accept(0);
  t.Read(0);
  t.In(h2rig::Data(1, "", true));
  ASSERT_TRUE(t.reads[0].has_event) << "[check: h2-peer-end-ignored]";
  EXPECT_EQ(t.reads[0].code, 1006);
  EXPECT_EQ(t.out.reset(1), static_cast<int64_t>(GHTTP_H2_CANCEL));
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

TEST(WsSessionH2Calls, ACallWithNoCompletionIsNotReadAfterItIsDone) {
  EXPECT_EXIT(CallsWithNoCompletion(false), testing::ExitedWithCode(0), "")
      << "[check: h2-null-done-loop]";
  EXPECT_EXIT(CallsWithNoCompletion(true), testing::ExitedWithCode(0), "")
      << "[check: h2-null-done-posted]";
}

} // namespace

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
