/**
 * @file
 *
 * The WebSocket on a session over HTTP/1.1: the hook, the accept, the
 * request's content read before the switch, the 100 and the 101, the octets
 * after the request, the close order, and the end of the connection. Driven
 * through the session with a clock the test moves; no sockets.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include <ghoti.io/http-server/http-server.h>

#include "../../src/engine/engine_internal.h"
#include "../../src/request/request_internal.h"
#include "../../src/session/session_internal.h"
#include "../counting_allocator.h"
#include "../ws_rig.h"

#include <cstring>
#include <functional>
#include <string>
#include <deque>
#include <thread>
#include <vector>

namespace {

using wsrig::Frame;

constexpr int64_t kWall = 784111777;

std::string Handshake(const std::string & extra = "",
    const std::string & version = "HTTP/1.1") {
  return "GET /chat " + version +
      "\r\nHost: example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
      "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
      "Sec-WebSocket-Version: 13\r\n" + extra + "\r\n";
}

struct Got {
  GHSRV_Result result = GHSRV_ERR_INTERNAL;
  wsrig::Delivery d;
  bool has_event = false;
};

struct AcceptResult {
  bool done = false;
  GHSRV_Result result = GHSRV_ERR_INTERNAL;
  unsigned status = 0;
};

struct Rig {
  GCU_Loop * loop = nullptr;
  GHSRV_Session * s = nullptr;
  uint64_t now = 1000000;
  bool pressed = false;
  bool allow_origin = false;
  bool has_origin_hook = false;
  GHSRV_Limits limits;
  GHSRV_Timeouts timeouts;
  int pha_starts = 0;
  std::vector<GHSRV_Request *> hooked;
  std::vector<GHSRV_Request *> ordinary;
  std::deque<Got> reads;
  AcceptResult accepted;
  GCU_Atomic_Size ws_open;
  GCU_Atomic_Size ws_accepted;
  /** Where the session's memory comes from; NULL for the default. */
  counting_allocator::Counting * memory = nullptr;

  Rig() {
    gcu_atomic_size_init(&ws_open, 0);
    gcu_atomic_size_init(&ws_accepted, 0);
    ghsrv_limits_default(&limits);
    ghsrv_timeouts_default(&timeouts);
  }

  void Make() {
    ASSERT_EQ(gcu_loop_create(&loop, nullptr), GCU_LOOP_OK);
    GHSRV_SessionConfig c{};
    c.kind = GHSRV_ENGINE_HTTP1;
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
    c.ws_upgrade = [](GHSRV_Request * r, void * u) {
      static_cast<Rig *>(u)->hooked.push_back(r);
    };
    c.ws_origin_allowed = [](GHSRV_Request *, const char *, size_t, void * u) {
      return static_cast<bool>(static_cast<Rig *>(u)->allow_origin);
    };
    c.ws_user = this;
    c.pha_start = [](void * u, GTLS_ClientAuthMode) {
      static_cast<Rig *>(u)->pha_starts++;
      return GHSRV_OK;
    };
    c.pha_user = this;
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
  }

  std::string Out() {
    std::string all;
    for (;;) {
      size_t n = 0;
      const uint8_t * p = ghsrv_session_output(s, &n);
      if (n == 0) {
        break;
      }
      all.append(reinterpret_cast<const char *>(p), n);
      EXPECT_EQ(ghsrv_session_output_consume(s, n), GHSRV_OK);
    }
    Spin();
    return all;
  }

  void Tick(uint64_t to) {
    now = to;
    ASSERT_EQ(ghsrv_session_tick(s), GHSRV_OK);
    Spin();
  }

  // Accepts the first hooked request.
  GHSRV_Result Accept(const GHSRV_WsOptions * o = nullptr) {
    accepted = AcceptResult();
    GHSRV_Result r = ghsrv_ws_accept(hooked.at(0), o,
        [](GHSRV_Request *, GHSRV_Result res, unsigned status, void * u) {
          AcceptResult * a = static_cast<AcceptResult *>(u);
          a->done = true;
          a->result = res;
          a->status = status;
        },
        &accepted, nullptr);
    Spin();
    return r;
  }

  GHSRV_Result last_read_rc = GHSRV_OK;

  void Read() {
    reads.emplace_back();
    last_read_rc = ghsrv_ws_read(hooked.at(0),
                  [](GHSRV_Request *, GHSRV_Result res, const GHSRV_WsEvent * e,
                      void * u) {
                    Got * g = static_cast<Got *>(u);
                    g->result = res;
                    if (e != nullptr && e->type != GHSRV_WS_EV_NONE) {
                      g->has_event = true;
                      g->d.type = e->type;
                      g->d.binary = e->binary;
                      g->d.data.assign(
                          reinterpret_cast<const char *>(e->data), e->len);
                      g->d.more = e->more;
                      g->d.code = e->code;
                      g->d.clean = e->clean;
                    }
                  },
                  &reads.back(), nullptr);
    Spin();
  }

  // The session is open on a WebSocket: the handshake sent and accepted, the
  // 101 taken.
  std::string Open(const std::string & extra = "") {
    In(Handshake(extra));
    EXPECT_EQ(hooked.size(), 1u);
    EXPECT_EQ(Accept(), GHSRV_OK);
    return Out();
  }
};

bool Has(const std::string & s, const std::string & part) {
  return s.find(part) != std::string::npos;
}

TEST(WsSession, AHandshakeGoesToTheHookAndEverythingElseToTheHandler) {
  Rig t;
  t.Make();
  t.In(Handshake());
  EXPECT_EQ(t.hooked.size(), 1u);
  EXPECT_EQ(t.ordinary.size(), 0u);
  Rig u;
  u.Make();
  u.In("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n");
  EXPECT_EQ(u.hooked.size(), 0u);
  EXPECT_EQ(u.ordinary.size(), 1u);
}

TEST(WsSession, AnUpgradeInHttp10IsAnOrdinaryRequest_Rfc9110_7_8) {
  Rig t;
  t.Make();
  t.In(Handshake("", "HTTP/1.0"));
  EXPECT_EQ(t.hooked.size(), 0u) << "[check: http10-hooked]";
  EXPECT_EQ(t.ordinary.size(), 1u);
}

TEST(WsSession, TheSwitchIsWrittenWithTheAcceptKeyAndTheAcceptReportsIt) {
  Rig t;
  t.Make();
  std::string out = t.Open();
  EXPECT_EQ(out.rfind("HTTP/1.1 101 Switching Protocols\r\n", 0), 0u) << out;
  EXPECT_TRUE(Has(out, "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n"))
      << out;
  EXPECT_TRUE(t.accepted.done);
  EXPECT_EQ(t.accepted.result, GHSRV_OK);
  EXPECT_EQ(t.accepted.status, 101u);
  EXPECT_EQ(ghsrv_session_close_state(t.s), GHSRV_ENGINE_OPEN);
}

// A WebSocket is not a request that can be asked about a client certificate:
// the connection no longer carries HTTP, and the question would be answered
// in the middle of frames. The request-level refusal of an accepted
// WebSocket's calls answers first; the session's own check behind it is the
// second line.
TEST(WsSession, AnAcceptedWebSocketCannotAskForAClientCertificate) {
  Rig t;
  t.Make();
  t.Open();
  ASSERT_EQ(t.hooked.size(), 1u);
  EXPECT_NE(ghsrv_request_request_client_auth(
                t.hooked[0], GTLS_CLIENT_AUTH_REQUEST, nullptr),
      GHSRV_OK);
  EXPECT_EQ(t.pha_starts, 0);
}

TEST(WsSession, OctetsAfterTheRequestAreTheWebSocketsAndNeverTheParsers) {
  Rig t;
  t.Make();
  // The Ping rides in the same packet as the request.
  t.In(Handshake() + wsrig::ping("hi"));
  ASSERT_EQ(t.Accept(), GHSRV_OK);
  std::string out = t.Out();
  size_t end = out.find("\r\n\r\n");
  ASSERT_NE(end, std::string::npos) << out;
  EXPECT_EQ(out.rfind("HTTP/1.1 101", 0), 0u) << "[check: ws-before-101]";
  auto frames = wsrig::frames_of(out.substr(end + 4));
  ASSERT_EQ(frames.size(), 1u) << out << " [check: postframe-parsed]";
  EXPECT_EQ(frames[0].opcode, 10);
  EXPECT_EQ(frames[0].payload, "hi");
  EXPECT_FALSE(Has(out, "400"));
}

TEST(WsSession, The100IsWrittenBeforeThe101WithAndWithoutContent) {
  {
    Rig t;
    t.Make();
    // No content: the 100 is owed all the same (RFC 9110 section 7.8).
    t.In(Handshake("Expect: 100-continue\r\n"));
    ASSERT_EQ(t.Accept(), GHSRV_OK);
    std::string out = t.Out();
    size_t c = out.find("HTTP/1.1 100 Continue\r\n\r\n");
    size_t sw = out.find("HTTP/1.1 101");
    ASSERT_NE(sw, std::string::npos) << out;
    ASSERT_NE(c, std::string::npos) << out << " [check: 100-omitted]";
    EXPECT_LT(c, sw) << "[check: 101-before-100]";
    EXPECT_EQ(out.find("HTTP/1.1 100", c + 1), std::string::npos)
        << "the 100 goes once";
  }
  {
    Rig t;
    t.Make();
    t.In(Handshake("Expect: 100-continue\r\nContent-Length: 3\r\n"));
    ASSERT_EQ(t.Accept(), GHSRV_OK);
    std::string first = t.Out();
    EXPECT_TRUE(Has(first, "HTTP/1.1 100 Continue\r\n\r\n")) << first;
    EXPECT_FALSE(Has(first, "101")) << first;
    t.In("abc");
    std::string second = t.Out();
    EXPECT_TRUE(Has(second, "HTTP/1.1 101 Switching Protocols")) << second;
    EXPECT_FALSE(Has(second, "100 Continue")) << "once";
  }
}

TEST(WsSession, TheRequestContentIsReadAndDiscardedBeforeTheSwitch) {
  Rig t;
  t.Make();
  // Some content has arrived with the head, the rest has not.
  t.In(Handshake("Content-Length: 6\r\n") + "abc");
  ASSERT_EQ(t.Accept(), GHSRV_OK);
  std::string waiting = t.Out();
  EXPECT_FALSE(Has(waiting, "101")) << waiting;
  EXPECT_FALSE(t.accepted.done) << "[check: body-unread]";
  // The rest, and a frame behind it: the content is not a frame.
  t.In("def" + wsrig::ping("p"));
  std::string out = t.Out();
  EXPECT_TRUE(Has(out, "101 Switching Protocols")) << out;
  EXPECT_TRUE(t.accepted.done);
  size_t end = out.find("\r\n\r\n");
  auto frames = wsrig::frames_of(out.substr(end + 4));
  ASSERT_EQ(frames.size(), 1u);
  EXPECT_EQ(frames[0].opcode, 10);
  EXPECT_EQ(frames[0].payload, "p");
}

TEST(WsSession, ContentOverTheCapIs413AndTheConnectionCloses) {
  {
    // Declared: answered at the head, before any 100.
    Rig t;
    t.Make();
    t.In(Handshake("Expect: 100-continue\r\nContent-Length: 100000\r\n"));
    ASSERT_EQ(t.Accept(), GHSRV_OK);
    std::string out = t.Out();
    EXPECT_TRUE(t.accepted.done);
    EXPECT_EQ(t.accepted.result, GHSRV_ERR_REFUSED);
    EXPECT_EQ(t.accepted.status, 413u);
    EXPECT_EQ(out.rfind("HTTP/1.1 413", 0), 0u) << out;
    EXPECT_FALSE(Has(out, "100 Continue")) << out;
    EXPECT_TRUE(Has(out, "Connection: close\r\n")) << "[check: body-413-kept]";
    EXPECT_NE(ghsrv_session_close_state(t.s), GHSRV_ENGINE_OPEN);
  }
  {
    // Chunked: counted as it is read.
    Rig t;
    t.Make();
    t.In(Handshake("Transfer-Encoding: chunked\r\n"));
    ASSERT_EQ(t.Accept(), GHSRV_OK);
    EXPECT_FALSE(t.accepted.done);
    std::string chunk = std::string(1000, 'x');
    char head[16];
    std::snprintf(head, sizeof head, "%zx\r\n", chunk.size());
    for (int i = 0; i < 6 && !t.accepted.done; i++) {
      t.In(std::string(head) + chunk + "\r\n");
    }
    EXPECT_TRUE(t.accepted.done) << "[check: body-count-chunked]";
    EXPECT_EQ(t.accepted.result, GHSRV_ERR_REFUSED);
    EXPECT_EQ(t.accepted.status, 413u);
    std::string out = t.Out();
    EXPECT_EQ(out.rfind("HTTP/1.1 413", 0), 0u) << out;
  }
}

TEST(WsSession, ARefusedHandshakeIsAnsweredAndTheConnectionClosesAfterIt) {
  Rig t;
  t.Make();
  // No key: a 400 from the handshake.
  t.In("GET /chat HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\n"
       "Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\n\r\n");
  ASSERT_EQ(t.hooked.size(), 1u);
  ASSERT_EQ(t.Accept(), GHSRV_OK);
  EXPECT_EQ(t.accepted.result, GHSRV_ERR_REFUSED);
  EXPECT_EQ(t.accepted.status, 400u);
  std::string out = t.Out();
  EXPECT_EQ(out.rfind("HTTP/1.1 400", 0), 0u) << out;
  EXPECT_TRUE(Has(out, "Connection: close\r\n")) << out;
  EXPECT_EQ(ghsrv_session_close_state(t.s), GHSRV_ENGINE_WRITE_DONE);
}

TEST(WsSession, AnOriginThatIsNotItsOwnIs403UnlessTheHookAllowsIt) {
  {
    Rig t;
    t.Make();
    t.In(Handshake("Origin: http://evil.example\r\n"));
    ASSERT_EQ(t.Accept(), GHSRV_OK);
    EXPECT_EQ(t.accepted.result, GHSRV_ERR_REFUSED);
    EXPECT_EQ(t.accepted.status, 403u);
    EXPECT_EQ(t.Out().rfind("HTTP/1.1 403", 0), 0u);
  }
  {
    Rig t;
    t.Make();
    t.allow_origin = true;
    t.In(Handshake("Origin: http://evil.example\r\n"));
    ASSERT_EQ(t.Accept(), GHSRV_OK);
    EXPECT_EQ(t.accepted.result, GHSRV_OK);
    EXPECT_EQ(t.accepted.status, 101u);
  }
  {
    Rig t;
    t.Make();
    t.In(Handshake("Origin: http://example.com\r\n"));
    ASSERT_EQ(t.Accept(), GHSRV_OK);
    EXPECT_EQ(t.accepted.status, 101u) << "its own origin needs no hook";
  }
}

// A session torn down with its WebSocket still open, nothing pumped after.
TEST(WsSession, ADestroyedSessionLeavesNoWebSocketCounted) {
  Rig t;
  t.Make();
  t.Open();
  ASSERT_EQ(gcu_atomic_size_load(&t.ws_open), 1u);
  ghsrv_session_destroy(t.s);
  t.s = nullptr;
  t.Spin();
  EXPECT_EQ(gcu_atomic_size_load(&t.ws_open), 0u)
      << "[check: ws-stats-destroyed]";
  EXPECT_EQ(gcu_atomic_size_load(&t.ws_accepted), 1u);
}

TEST(WsSession, AnAcceptedHandleIsNotAResponse) {
  Rig t;
  t.Make();
  t.Open();
  GHSRV_ResponseHead h{};
  h.status = 200;
  EXPECT_EQ(ghsrv_request_respond(t.hooked[0], &h, 1, nullptr), GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_request_write(t.hooked[0], "x", 1, 0, nullptr), GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_request_read(t.hooked[0],
                [](GHSRV_Request *, GHSRV_Result, const uint8_t *, size_t, int,
                    void *) {},
                nullptr, nullptr),
      GHSRV_ERR_INVALID);
  EXPECT_EQ(t.Accept(), GHSRV_ERR_INVALID) << "once";
}

TEST(WsSession, MessagesGoBothWaysAndTheHttpTimersDoNotRunOnAnOpenWebSocket) {
  Rig t;
  t.Make();
  t.Open();
  t.Read();
  t.In(wsrig::text("hello"));
  ASSERT_TRUE(t.reads[0].has_event);
  EXPECT_EQ(t.reads[0].d.data, "hello");
  EXPECT_FALSE(t.reads[0].d.binary);
  ASSERT_EQ(ghsrv_ws_send(t.hooked[0], 0, "world", 5, 1, nullptr), GHSRV_OK);
  t.Spin();
  auto frames = wsrig::frames_of(t.Out());
  ASSERT_EQ(frames.size(), 1u);
  EXPECT_EQ(frames[0].opcode, 1);
  EXPECT_EQ(frames[0].payload, "world");
  // Past the HTTP idle time, short of the first Ping: nothing happens.
  t.Tick(t.now + 29000);
  EXPECT_EQ(ghsrv_session_close_state(t.s), GHSRV_ENGINE_OPEN)
      << "[check: http-timers-run]";
  EXPECT_EQ(t.Out(), "");
  t.Tick(t.now + 2000);
  auto ping = wsrig::frames_of(t.Out());
  ASSERT_EQ(ping.size(), 1u);
  EXPECT_EQ(ping[0].opcode, 9);
}

TEST(WsSession, TheCloseHandshakeEndsWithTheServersFinFirst) {
  Rig t;
  t.Make();
  t.Open();
  t.Read();
  t.In(wsrig::close_frame(1000, "bye"));
  ASSERT_TRUE(t.reads[0].has_event);
  EXPECT_EQ(t.reads[0].d.type, GHSRV_WS_EV_CLOSE);
  EXPECT_EQ(t.reads[0].d.code, 1000);
  EXPECT_TRUE(t.reads[0].d.clean);
  auto frames = wsrig::frames_of(t.Out());
  ASSERT_EQ(frames.size(), 1u);
  EXPECT_EQ(frames[0].code(), 1000);
  // Both Closes are out, and the client has not closed TCP: the server
  // half-closes first (RFC 6455 section 7.1.1), and does not reset.
  EXPECT_EQ(ghsrv_session_close_state(t.s), GHSRV_ENGINE_WRITE_DONE)
      << "[check: reset-not-fin] [check: waits-for-peer-close]";
  // The client's FIN completes the close.
  ASSERT_EQ(ghsrv_session_input_end(t.s), GHSRV_OK);
  EXPECT_EQ(ghsrv_session_close_state(t.s), GHSRV_ENGINE_CLOSED);
  // The one CLOSE was the last: the handle is done.
  t.Read();
  EXPECT_EQ(t.last_read_rc, GHSRV_ERR_CANCELLED);
  EXPECT_EQ(t.s->live_count, 0u);
}

TEST(WsSession, APeerThatClosesTcpFirstEndsTheWebSocketWith1006) {
  Rig t;
  t.Make();
  t.Open();
  t.Read();
  ASSERT_EQ(ghsrv_session_input_end(t.s), GHSRV_OK);
  t.Spin();
  ASSERT_TRUE(t.reads[0].has_event) << "[check: peer-eof-ignored]";
  EXPECT_EQ(t.reads[0].d.type, GHSRV_WS_EV_CLOSE);
  EXPECT_EQ(t.reads[0].d.code, 1006);
  EXPECT_FALSE(t.reads[0].d.clean);
  EXPECT_EQ(ghsrv_session_close_state(t.s), GHSRV_ENGINE_CLOSED);
}

TEST(WsSession, ACloseAndTheFinTogetherInTheBufferAreNotDropped) {
  Rig t;
  t.Make();
  t.Open();
  // The application is not reading: the engine holds the text, and the Close
  // behind it, and the peer's FIN, wait in the session's buffer.
  t.In(wsrig::text("a") + wsrig::close_frame(1000));
  ASSERT_EQ(ghsrv_session_input_end(t.s), GHSRV_OK);
  t.Read();
  t.Read();
  // Everything the reads heard, said at once, so that any of it going wrong
  // is this one failure.
  std::string heard;
  for (const auto & read : t.reads) {
    if (!read.has_event) {
      heard += "[nothing]";
    } else if (read.d.type != GHSRV_WS_EV_CLOSE) {
      heard += "[" + read.d.data + "]";
    } else {
      heard += "[close " + std::to_string(read.d.code) +
          (read.d.clean ? " clean]" : "]");
    }
  }
  EXPECT_EQ(heard, "[a][close 1000 clean]") << "[check: a8-fin-dropped]";
}

TEST(WsSession, ReleasingTheHandleWithoutClosingIs1011) {
  Rig t;
  t.Make();
  t.Open();
  ghsrv_request_release(t.hooked[0]);
  t.hooked.clear();
  t.Spin();
  auto frames = wsrig::frames_of(t.Out());
  ASSERT_EQ(frames.size(), 1u) << "[check: release-no-close]";
  EXPECT_EQ(frames[0].code(), 1011);
}

TEST(WsSession, AStopSendsClose1001ToAnOpenWebSocket) {
  Rig t;
  t.Make();
  t.Open();
  ASSERT_EQ(ghsrv_session_shutdown(t.s, t.now + 10000), GHSRV_OK);
  auto frames = wsrig::frames_of(t.Out());
  ASSERT_EQ(frames.size(), 1u) << "[check: drain-session-1001]";
  EXPECT_EQ(frames[0].code(), 1001);
}

TEST(WsSession, AnAcceptAfterAStopIs503) {
  Rig t;
  t.Make();
  // Content still to come: the refusal does not wait for it.
  t.In(Handshake("Content-Length: 5\r\n"));
  ASSERT_EQ(ghsrv_session_shutdown(t.s, t.now + 10000), GHSRV_OK);
  ASSERT_EQ(t.Accept(), GHSRV_OK);
  EXPECT_EQ(t.accepted.result, GHSRV_ERR_REFUSED) << "[check: accept-after-drain]";
  EXPECT_EQ(t.accepted.status, 503u);
  EXPECT_EQ(t.Out().rfind("HTTP/1.1 503", 0), 0u);
}

TEST(WsSession, AnUpgradeThatTheBudgetPressedBeforeThe101IsRefused503) {
  Rig t;
  t.Make();
  t.In(Handshake());
  t.pressed = true;
  ASSERT_EQ(t.Accept(), GHSRV_OK);
  EXPECT_EQ(t.accepted.result, GHSRV_ERR_REFUSED) << "[check: upgrade-pressed]";
  EXPECT_EQ(t.accepted.status, 503u);
}

TEST(WsSession, ABudgetPressedAtTheAcceptOffersNoDeflate) {
  Rig t;
  t.Make();
  // The content is still to come: the handshake is judged now, the switch
  // made when it has arrived, and the pressure is over by then.
  t.In(Handshake("Sec-WebSocket-Extensions: permessage-deflate\r\nContent-Length: 1\r\n"));
  t.pressed = true;
  ASSERT_EQ(t.Accept(), GHSRV_OK);
  t.pressed = false;
  t.In("x");
  std::string out = t.Out();
  EXPECT_TRUE(Has(out, "101 Switching Protocols")) << out;
  EXPECT_FALSE(Has(out, "permessage-deflate")) << "[check: deflate-pressed-accept]";
  Rig u;
  u.Make();
  u.In(Handshake("Sec-WebSocket-Extensions: permessage-deflate\r\n"));
  ASSERT_EQ(u.Accept(), GHSRV_OK);
  EXPECT_TRUE(Has(u.Out(), "Sec-WebSocket-Extensions: permessage-deflate"))
      << "an unpressed budget offers it";
}

TEST(WsSession, TheEngineWritesNoSwitchForARequestThatIsNotComplete) {
  GHSRV_Engine * e = nullptr;
  ASSERT_EQ(ghsrv_engine_create(GHSRV_ENGINE_HTTP1, nullptr,
                nullptr, 1000000, nullptr, &e),
      GHSRV_OK);
  std::string head = Handshake("Content-Length: 3\r\n");
  GHSRV_EngineEvent ev;
  size_t used = 0;
  ASSERT_EQ(ghsrv_engine_feed(e, 1000000,
                reinterpret_cast<const uint8_t *>(head.data()), head.size(),
                &used, &ev),
      GHSRV_OK);
  ASSERT_EQ(ev.type, GHSRV_ENGINE_EVENT_HEAD);
  const uint64_t x = ev.exchange;
  GHSRV_Field f = {"Upgrade", 7, "websocket", 9};
  EXPECT_EQ(ghsrv_h1_ws_answer(e, 1000000, x, 101, &f, 1, 1), GHSRV_ERR_INVALID)
      << "[check: answer-incomplete]";
  size_t n = 0;
  (void)ghsrv_engine_output(e, &n);
  EXPECT_EQ(n, 0u);
  ghsrv_engine_destroy(e);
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
    t.Open();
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

TEST(WsSessionCalls, ACallWithNoCompletionIsNotReadAfterItIsDone) {
  EXPECT_EXIT(CallsWithNoCompletion(false), testing::ExitedWithCode(0), "")
      << "[check: h1-null-done-loop]";
  EXPECT_EXIT(CallsWithNoCompletion(true), testing::ExitedWithCode(0), "")
      << "[check: h1-null-done-posted]";
}

// ---- The content, before the accept --------------------------------------------

struct Content {
  int calls = 0;
  GHSRV_Result result = GHSRV_ERR_INTERNAL;
  std::string data;
  bool end = false;
};

GHSRV_Result ReadContent(GHSRV_Request * r, Content * c) {
  return ghsrv_request_read(r,
      [](GHSRV_Request *, GHSRV_Result res, const uint8_t * data, size_t len,
          int end, void * u) {
        Content * got = static_cast<Content *>(u);
        got->calls++;
        got->result = res;
        got->data.assign(reinterpret_cast<const char *>(data), len);
        got->end = end != 0;
      },
      c, nullptr);
}

TEST(WsSessionContent, AnAcceptWithAReadWaitingIsRefusedAndTheReadStillAnswers) {
  Rig t;
  t.Make();
  t.In(Handshake("Content-Length: 4\r\n"));
  ASSERT_EQ(t.hooked.size(), 1u);
  Content c;
  ASSERT_EQ(ReadContent(t.hooked[0], &c), GHSRV_OK);
  EXPECT_EQ(t.Accept(), GHSRV_ERR_INVALID) << "[check: h1-accept-over-read]";
  t.In("abcd");
  EXPECT_EQ(c.calls, 1);
  EXPECT_EQ(c.data, "abcd");
  EXPECT_EQ(t.Accept(), GHSRV_OK);
  EXPECT_EQ(t.Out().rfind("HTTP/1.1 101", 0), 0u);
}

TEST(WsSessionContent, AReadBeforeTheAcceptHearsTheEndOfTheContent) {
  Rig t;
  t.Make();
  t.In(Handshake("Transfer-Encoding: chunked\r\n"));
  Content c;
  ASSERT_EQ(ReadContent(t.hooked.at(0), &c), GHSRV_OK);
  t.In("2\r\nab\r\n");
  ASSERT_EQ(c.calls, 1);
  EXPECT_FALSE(c.end);
  Content last;
  ASSERT_EQ(ReadContent(t.hooked.at(0), &last), GHSRV_OK);
  t.In("0\r\n\r\n");
  EXPECT_EQ(last.calls, 1) << "[check: h1-candidate-read-unfinished]";
  EXPECT_TRUE(last.end);
}

// ---- The cost of reading a backlog ------------------------------------------

TEST(WsSessionCost, ManySmallMessagesAreNotMovedOncePerDelivery) {
  Rig t;
  t.Make();
  t.Open();
  std::string frames;
  for (int i = 0; i < 2000; i++) {
    frames += wsrig::text("a");
  }
  t.In(frames);
  for (int i = 0; i < 2000; i++) {
    t.Read();
    ASSERT_EQ(t.reads.size(), static_cast<size_t>(i + 1));
    ASSERT_TRUE(t.reads.back().has_event) << i;
  }
  EXPECT_LE(t.s->input_moved, 2 * frames.size())
      << "[check: h1-backlog-moved]";
}

// ---- The wire of a refusal and of a switch -----------------------------------

TEST(WsSessionWire, ARefusalThatNamesAnUpgradeSaysSoInConnection) {
  Rig t;
  t.Make();
  t.In("GET /chat HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\n"
       "Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
       "Sec-WebSocket-Version: 8\r\n\r\n");
  ASSERT_EQ(t.Accept(), GHSRV_OK);
  std::string out = t.Out();
  EXPECT_EQ(out.rfind("HTTP/1.1 426", 0), 0u) << out;
  EXPECT_TRUE(Has(out, "Upgrade: websocket\r\n")) << out;
  EXPECT_TRUE(Has(out, "Sec-WebSocket-Version: 13\r\n"))
      << out << " [check: h1-refusal-fields]";
  EXPECT_TRUE(Has(out, "Connection: close, Upgrade\r\n"))
      << out << " [check: refusal-upgrade-unnamed]";
}

TEST(WsSessionWire, AListOfExpectationsStillGetsItsHundred) {
  for (const char * expect : {"100-continue, 100-continue", "100-continue,",
           ", 100-Continue"}) {
    Rig t;
    t.Make();
    t.In(Handshake(std::string("Expect: ") + expect + "\r\n"));
    ASSERT_EQ(t.hooked.size(), 1u) << expect;
    ASSERT_EQ(t.Accept(), GHSRV_OK);
    EXPECT_EQ(t.Out().rfind("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 101", 0), 0u)
        << expect << " [check: expect-list-101-alone]";
  }
}

// ---- A reader answers ahead of what came with its message --------------------

// Accepted, with a read waiting that sends each message back.
void EchoOnce(Rig & t) {
  ASSERT_EQ(ghsrv_ws_read(t.hooked.at(0),
                [](GHSRV_Request * r, GHSRV_Result res, const GHSRV_WsEvent * e,
                    void *) {
                  if (res == GHSRV_OK && e->type == GHSRV_WS_EV_MESSAGE) {
                    (void)ghsrv_ws_send(
                        r, false, e->data, e->len, true, nullptr);
                  }
                },
                nullptr, nullptr),
      GHSRV_OK);
  t.Spin();
}

TEST(WsSessionHold, AMessageAheadOfABadFrameOrACloseIsEchoedFirst) {
  const struct {
    std::string next;
    uint16_t code;
  } cases[] = {{wsrig::frame(3, "x"), 1002}, {wsrig::close_frame(1000), 1000}};
  for (const auto & c : cases) {
    Rig t;
    t.Make();
    t.Open();
    EchoOnce(t);
    t.In(wsrig::text("first") + c.next);
    auto frames = wsrig::frames_of(t.Out());
    ASSERT_EQ(frames.size(), 2u) << c.code << " [check: h1-echo-lost]";
    EXPECT_EQ(frames[0].payload, "first");
    EXPECT_EQ(frames[1].code(), c.code);
  }
}

TEST(WsSessionHold, ADeliveryThatCannotBePostedIsFoundAtOnce) {
  Rig t;
  t.Make();
  t.Open();
  t.Read();
  ghsrv_request_test_refuse_posts(1);
  t.In(wsrig::text("lost"));
  auto frames = wsrig::frames_of(t.Out());
  ASSERT_EQ(frames.size(), 1u) << "[check: h1-lost-delivery-waits]";
  EXPECT_EQ(frames[0].code(), 1011);
}

// Nothing is read and no peer clock runs while a message waits to be read, so
// a release whose notice is lost has only the session's own deadline.
TEST(WsSessionHold, AReleaseLostWhileADeliveryIsHeldIsFoundByATick) {
  Rig t;
  t.Make();
  t.Open();
  t.In(wsrig::text("unread"));
  GHSRV_Request * r = t.hooked.at(0);
  t.hooked.at(0) = nullptr;
  ghsrv_request_test_refuse_posts(1);
  std::thread([r] { ghsrv_request_release(r); }).join();
  const uint64_t due = ghsrv_session_next_deadline(t.s);
  ASSERT_LE(due, t.now + 1000u) << "[check: h1-recheck]";
  t.Tick(due);
  auto frames = wsrig::frames_of(t.Out());
  ASSERT_EQ(frames.size(), 1u);
  EXPECT_EQ(frames[0].code(), 1011);
}

TEST(WsSessionHold, AReplyOverTheOutputBoundGoesWholeAheadOfTheClose) {
  struct Big {
    std::string data = std::string(512 * 1024, 'a');
    GHSRV_Completion done{};
    int completions = 0;
    GHSRV_Result completed = GHSRV_ERR_INTERNAL;
  };
  for (const bool takes : {true, false}) {
    Big big;
    Rig t;
    t.Make();
    t.Open();
    ASSERT_GT(big.data.size(), t.limits.output_max_bytes);
    big.done.fn = [](GHSRV_Request *, GHSRV_Result res, void * u) {
      static_cast<Big *>(u)->completions++;
      static_cast<Big *>(u)->completed = res;
    };
    big.done.user_data = &big;
    ASSERT_EQ(ghsrv_ws_read(t.hooked.at(0),
                  [](GHSRV_Request * r, GHSRV_Result res,
                      const GHSRV_WsEvent * e, void * u) {
                    Big * b = static_cast<Big *>(u);
                    if (res == GHSRV_OK && e->type == GHSRV_WS_EV_MESSAGE) {
                      (void)ghsrv_ws_send(r, false, b->data.data(),
                          b->data.size(), true, &b->done);
                    }
                  },
                  &big, nullptr),
        GHSRV_OK);
    t.In(wsrig::text("first") + wsrig::close_frame(1000));
    ASSERT_EQ(big.completions, 0) << "[check: h1-reply-cut]";
    if (!takes) {
      // The write floor still ends a client that takes nothing.
      t.Tick(t.now + 1000000);
      EXPECT_EQ(big.completions, 1);
      EXPECT_EQ(big.completed, GHSRV_ERR_CANCELLED);
      continue;
    }
    auto frames = wsrig::frames_of(t.Out());
    size_t total = 0;
    for (size_t i = 0; i + 1 < frames.size(); i++) {
      total += frames[i].payload.size();
    }
    EXPECT_EQ(total, big.data.size());
    ASSERT_FALSE(frames.empty());
    EXPECT_EQ(frames.back().code(), 1000);
    EXPECT_EQ(big.completed, GHSRV_OK);
  }
}

// ---- Want of memory, at every allocation -------------------------------------

// Over HTTP/1.1: a WebSocket accepted with compression carries a message each
// way and closes, or a handshake is refused; then the server stops. The nth
// allocation after the session was made fails.
TEST(WsSessionMemory, EveryAllocationOfAWebSocketsLifeFailsInTurn) {
  const GHTTP_WsNegotiated neg = wsrig::deflate_negotiated(true, true);
  static const char * const kChat[] = {"chat"};
  static const GHSRV_Field kField[] = {{"x-served-by", 11, "here", 4}};
  struct Heard {
    int reports = 0;
    int closes = 0;
    bool waiting = false;
    GHSRV_Request * r = nullptr;
    static void Delivery(GHSRV_Request *, GHSRV_Result res,
        const GHSRV_WsEvent * e, void * u) {
      Heard * h = static_cast<Heard *>(u);
      h->waiting = false;
      if (res != GHSRV_OK) {
        return;
      }
      if (e->type == GHSRV_WS_EV_CLOSE) {
        h->closes++;
        return;
      }
      (void)ghsrv_ws_send(h->r, false, e->data, e->len, true, nullptr);
      h->Read();
    }
    void Read() {
      if (!waiting && r != nullptr) {
        waiting = true;
        if (ghsrv_ws_read(r, Delivery, this, nullptr) != GHSRV_OK) {
          waiting = false;
        }
      }
    }
  };
  for (const bool good : {true, false}) {
    int failed = 0;
    for (int k = 0, reached = 1; reached != 0; k++) {
      ASSERT_LT(k, 2000);
      counting_allocator::Counting memory;
      {
        Rig t;
        t.memory = &memory;
        t.Make();
        memory.fail_at = static_cast<long>(memory.allocations.load()) + k;
        Heard heard;
        bool accepting = false;
        auto push = [&](const std::string & bytes) {
          (void)ghsrv_session_input(t.s,
              reinterpret_cast<const uint8_t *>(bytes.data()), bytes.size());
          t.Spin();
          (void)t.Out();
        };
        push(good ? Handshake("Sec-WebSocket-Protocol: chat\r\n"
                              "Sec-WebSocket-Extensions: permessage-deflate\r\n"
                              "Content-Length: 4\r\n") + "body"
                  : "GET /chat HTTP/1.1\r\nHost: example.com\r\nUpgrade: "
                    "websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: "
                    "dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: "
                    "8\r\n\r\n");
        std::string head;
        if (!t.hooked.empty()) {
          GHSRV_WsOptions o;
          ghsrv_ws_options_default(&o);
          o.subprotocols = kChat;
          o.subprotocol_count = 1;
          o.fields = kField;
          o.field_count = 1;
          accepting = ghsrv_ws_accept(t.hooked[0], &o,
                          [](GHSRV_Request *, GHSRV_Result, unsigned, void * u) {
                            static_cast<Heard *>(u)->reports++;
                          },
                          &heard, nullptr) == GHSRV_OK;
          t.Spin();
          head = t.Out();
        }
        const bool open = head.find("HTTP/1.1 101") != std::string::npos;
        if (accepting && open) {
          heard.r = t.hooked[0];
          heard.Read();
          wsrig::Client client(&neg);
          push(client.Text(std::string(300, 'a')));
          heard.Read();
          (void)ghsrv_ws_ping(heard.r, "p", 1, nullptr);
          (void)ghsrv_ws_close(heard.r, 1000, "done", 4, nullptr);
          t.Spin();
          push(wsrig::close_frame(1000));
        }
        reached = memory.fail_at.load() < 0 ? 1 : 0;
        memory.fail_at = -1;
        failed += reached;
        (void)ghsrv_session_shutdown(t.s, t.now + 1000);
        t.Spin();
        (void)t.Out();
        for (int i = 0; i < 4; i++) {
          t.Tick(t.now + 10000);
        }
        heard.Read();
        t.Spin();
        EXPECT_EQ(heard.reports, accepting ? 1 : 0)
            << good << " at allocation " << k << " [check: h1-oom-reports]";
        EXPECT_LE(heard.closes, 1) << good << " at allocation " << k;
        EXPECT_EQ(gcu_atomic_size_load(&t.ws_open), 0u)
            << good << " at allocation " << k;
      }
      EXPECT_EQ(memory.in_use.load(), 0u)
          << good << " at allocation " << k << " [check: h1-oom-leak]";
    }
    EXPECT_GT(failed, good ? 20 : 5) << good;
  }
}

// ---- A reset the application asks for ----------------------------------------

TEST(WsSessionAbort, AnAbortResetsTheConnectionAndTellsTheReader) {
  Rig t;
  t.Make();
  t.Open();
  t.Read();
  ASSERT_EQ(ghsrv_request_abort(t.hooked[0], nullptr), GHSRV_OK);
  t.Spin();
  EXPECT_EQ(ghsrv_session_close_state(t.s), GHSRV_ENGINE_ABORTED)
      << "[check: h1-abort-resets]";
  EXPECT_EQ(t.Out(), "");
  ASSERT_TRUE(t.reads.back().has_event) << "[check: h1-abort-close]";
  EXPECT_EQ(t.reads.back().d.type, GHSRV_WS_EV_CLOSE);
  EXPECT_EQ(t.reads.back().d.code, 1006);
  EXPECT_EQ(gcu_atomic_size_load(&t.ws_open), 0u);
}

TEST(WsSessionCalls, ASecondReadIsRefusedAndTheFirstIsStillAnswered) {
  Rig t;
  t.Make();
  t.Open();
  t.Read();
  ASSERT_EQ(t.last_read_rc, GHSRV_OK);
  t.Read();
  EXPECT_EQ(t.last_read_rc, GHSRV_ERR_INVALID) << "[check: h1-second-read]";
  t.In(wsrig::text("m"));
  EXPECT_TRUE(t.reads.front().has_event) << "[check: h1-first-read-lost]";
}

// ---- What the accept's options do --------------------------------------------

TEST(WsSessionOptions, TheApplicationsFieldsAreInTheSwitch) {
  static const GHSRV_Field kField[] = {{"set-cookie", 10, "a=1", 3}};
  Rig t;
  t.Make();
  t.In(Handshake());
  GHSRV_WsOptions o;
  ghsrv_ws_options_default(&o);
  o.fields = kField;
  o.field_count = 1;
  ASSERT_EQ(t.Accept(&o), GHSRV_OK);
  const std::string out = t.Out();
  EXPECT_TRUE(Has(out, "set-cookie: a=1\r\n"))
      << out << " [check: h1-accept-fields]";
}

TEST(WsSessionOptions, AFieldTheLibraryOwnsIsRefused) {
  const GHSRV_Field refused[] = {{"Sec-WebSocket-Accept", 20, "x", 1},
      {"sec-websocket-protocol", 22, "x", 1}, {"Content-Length", 14, "4", 1},
      {"Transfer-Encoding", 17, "chunked", 7}, {"Connection", 10, "close", 5},
      {"Upgrade", 7, "h2c", 3}};
  for (const GHSRV_Field & f : refused) {
    Rig t;
    t.Make();
    t.In(Handshake());
    GHSRV_WsOptions o;
    ghsrv_ws_options_default(&o);
    o.fields = &f;
    o.field_count = 1;
    EXPECT_EQ(t.Accept(&o), GHSRV_ERR_INVALID)
        << f.name << (std::string(f.name).rfind("Sec-", 0) == 0 ||
                             std::string(f.name).rfind("sec-", 0) == 0
                         ? " [check: h1-accept-sec-field]"
                         : " [check: h1-accept-framing-field]");
    EXPECT_EQ(t.Out(), "") << f.name;
  }
}

// A cap of the WebSocket's own, under the server's.
void CapOf(size_t GHSRV_WsOptions::*cap, const char * tag) {
  Rig t;
  t.Make();
  t.In(Handshake());
  GHSRV_WsOptions o;
  ghsrv_ws_options_default(&o);
  o.*cap = 16;
  ASSERT_EQ(t.Accept(&o), GHSRV_OK);
  (void)t.Out();
  t.Read();
  t.In(wsrig::text(std::string(16, 'a')));
  ASSERT_TRUE(t.reads.back().has_event);
  EXPECT_EQ(t.reads.back().d.type, GHSRV_WS_EV_MESSAGE);
  t.Read();
  t.In(wsrig::text(std::string(17, 'a')));
  auto frames = wsrig::frames_of(t.Out());
  ASSERT_EQ(frames.size(), 1u) << tag;
  EXPECT_EQ(frames[0].code(), 1009) << tag;
}

TEST(WsSessionOptions, AMessageCapOfItsOwnIsKept) {
  CapOf(&GHSRV_WsOptions::max_message_bytes, "[check: accept-message-cap]");
}

// What came of sending a server with small limits these octets: the code of its Close,
// 0 for none.
int CodeAfter(void (*limit)(GHSRV_Limits &), const std::string & octets) {
  Rig t;
  limit(t.limits);
  t.Make();
  t.In(Handshake());
  GHSRV_WsOptions o;
  ghsrv_ws_options_default(&o);
  o.max_message_bytes = 1u << 20;  // more than the server allows, so it changes nothing
  o.max_frame_payload = 1u << 20;
  EXPECT_EQ(t.Accept(&o), GHSRV_OK);
  (void)t.Out();
  t.Read();
  t.In(octets);
  auto frames = wsrig::frames_of(t.Out());
  return frames.empty() || frames.back().opcode != 8 ? 0 : frames.back().code();
}

TEST(WsSession, AWebSocketThatFailedCannotBeClosedOrPinged) {
  Rig t;
  t.Make();
  t.Open();
  t.In(wsrig::frame(3, "x"));  // no such opcode; the Close that answers it is still queued
  EXPECT_EQ(ghsrv_ws_close(t.hooked[0], 1000, nullptr, 0, nullptr), GHSRV_ERR_CANCELLED)
      << "[check: failed-ws-close]";
  EXPECT_EQ(ghsrv_ws_ping(t.hooked[0], "p", 1, nullptr), GHSRV_ERR_CANCELLED)
      << "[check: failed-ws-ping]";
}

TEST(WsSessionOptions, TheServersLimitsHoldAndNoWebSocketRaisesThem) {
  const std::string long_text = wsrig::text(std::string(65, 'a'));
  EXPECT_EQ(CodeAfter([](GHSRV_Limits & l) { l.ws_max_message_bytes = 65;
                l.ws_max_frame_payload = 65; l.ws_stream_chunk_bytes = 65; }, long_text), 0);
  EXPECT_EQ(CodeAfter([](GHSRV_Limits & l) { l.ws_max_message_bytes = 64;
                l.ws_max_frame_payload = 64; l.ws_stream_chunk_bytes = 64; }, long_text), 1009)
      << "[check: server-cap-raised]";
  const std::string three = wsrig::frame(1, "a", false) + wsrig::frame(0, "b", false)
      + wsrig::frame(0, "c", true);
  EXPECT_EQ(CodeAfter([](GHSRV_Limits & l) { l.ws_max_fragments = 3; }, three), 0);
  EXPECT_NE(CodeAfter([](GHSRV_Limits & l) { l.ws_max_fragments = 2; }, three), 0)
      << "[check: server-fragments]";
  const std::string pongs = wsrig::pong() + wsrig::pong() + wsrig::pong();
  EXPECT_EQ(CodeAfter([](GHSRV_Limits & l) { l.ws_max_control_per_interval = 3; }, pongs), 0);
  EXPECT_NE(CodeAfter([](GHSRV_Limits & l) { l.ws_max_control_per_interval = 2; }, pongs), 0)
      << "[check: server-control-frames]";
}

TEST(WsSessionOptions, AStreamedMessageComesInPartsOfTheServersSize) {
  Rig t;
  t.limits.ws_stream_chunk_bytes = 8;
  t.Make();
  t.In(Handshake());
  GHSRV_WsOptions o;
  ghsrv_ws_options_default(&o);
  o.streaming = true;
  ASSERT_EQ(t.Accept(&o), GHSRV_OK);
  (void)t.Out();
  t.Read();
  t.In(wsrig::text(std::string(20, 'a')));
  ASSERT_TRUE(t.reads.back().has_event);
  EXPECT_EQ(t.reads.back().d.data.size(), 8u) << "[check: server-chunk]";
  EXPECT_TRUE(t.reads.back().d.more);
}

TEST(WsSessionOptions, AFrameCapOfItsOwnIsKept) {
  CapOf(&GHSRV_WsOptions::max_frame_payload, "[check: accept-frame-cap]");
}

// ---- What the calls refuse ---------------------------------------------------

TEST(WsSessionCalls, WhatCannotBeSentIsRefusedByTheCall) {
  Rig t;
  t.Make();
  t.Open();
  GHSRV_Request * r = t.hooked.at(0);
  const std::string long_reason(124, 'r');
  EXPECT_EQ(ghsrv_ws_send(r, false, nullptr, 1, true, nullptr),
      GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_ws_ping(r, nullptr, 1, nullptr), GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_ws_close(r, 1000, nullptr, 1, nullptr), GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_ws_close(r, 1000, long_reason.data(), 124, nullptr),
      GHSRV_ERR_INVALID);
  for (const unsigned code : {999u, 1004u, 1005u, 1006u, 1015u, 2999u, 5000u}) {
    EXPECT_EQ(ghsrv_ws_close(r, static_cast<uint16_t>(code), nullptr, 0,
                  nullptr),
        GHSRV_ERR_INVALID)
        << code;
  }
  GHSRV_WsAgreed agreed{};
  EXPECT_EQ(ghsrv_ws_agreed(nullptr, &agreed), GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_ws_agreed(r, nullptr), GHSRV_ERR_INVALID);
  // None of that ended anything.
  EXPECT_EQ(ghsrv_ws_send(r, false, "x", 1, true, nullptr), GHSRV_OK);
}

TEST(WsSessionCalls, AMessageOverTheCapIsReportedByTheCompletion) {
  Rig t;
  t.Make();
  t.Open();
  static const std::string big(t.limits.ws_max_message_bytes + 1, 'b');
  std::vector<GHSRV_Result> got;
  GHSRV_Completion done{};
  done.fn = [](GHSRV_Request *, GHSRV_Result res, void * u) {
    static_cast<std::vector<GHSRV_Result> *>(u)->push_back(res);
  };
  done.user_data = &got;
  ASSERT_EQ(ghsrv_ws_send(t.hooked[0], true, big.data(), big.size(), true,
                &done),
      GHSRV_OK);
  t.Spin();
  EXPECT_EQ(t.Out(), "") << "nothing of it is sent";
  ASSERT_EQ(got.size(), 1u);
  EXPECT_EQ(got[0], GHSRV_ERR_LIMIT) << "[check: h1-over-cap-completion]";
}

TEST(WsSessionCalls, ACallThatCannotBeQueuedSaysSo) {
  Rig t;
  t.Make();
  t.Open();
  GHSRV_Request * r = t.hooked.at(0);
  GHSRV_Result sent = GHSRV_OK;
  ghsrv_request_test_refuse_posts(1);
  std::thread([&] {
    sent = ghsrv_ws_send(r, false, "x", 1, true, nullptr);
  }).join();
  EXPECT_EQ(sent, GHSRV_ERR_IO) << "[check: h1-unqueued-call]";
}

TEST(WsSession, AClientThatNeverAnswersTheCloseIsNotWaitedFor) {
  Rig t;
  t.Make();
  t.Open();
  t.Read();
  ASSERT_EQ(ghsrv_ws_close(t.hooked[0], 1000, nullptr, 0, nullptr), GHSRV_OK);
  t.Spin();
  ASSERT_EQ(wsrig::frames_of(t.Out()).size(), 1u);
  const uint64_t start = t.now;
  t.Tick(start + t.timeouts.ws_close_ms - 1);
  EXPECT_FALSE(t.reads.back().has_event);
  t.Tick(start + t.timeouts.ws_close_ms);
  ASSERT_TRUE(t.reads.back().has_event) << "[check: h1-close-unanswered]";
  EXPECT_EQ(t.reads.back().d.code, 1006);
  EXPECT_NE(ghsrv_session_close_state(t.s), GHSRV_ENGINE_OPEN);
}

TEST(WsSession, APingFloodFromAClientThatDoesNotReadIsEnded) {
  Rig t;
  t.limits.ws_max_control_per_interval = 1000000;
  // Ahead of every other clock a WebSocket runs, so that only this one can
  // end it.
  t.timeouts.write_stall_ms = 5000;
  t.Make();
  t.Open();
  t.Read();
  std::string pings;
  for (int i = 0; i < 1000; i++) {
    pings += wsrig::ping("p");
  }
  // Nothing is taken from the session's output from here on.
  for (int i = 0; i < 100; i++) {
    t.In(pings);
  }
  size_t waiting = 0;
  (void)ghsrv_session_output(t.s, &waiting);
  EXPECT_LE(waiting, 3u) << "[check: h1-flood-one-pong]";
  t.Tick(t.now + t.timeouts.write_stall_ms);
  EXPECT_EQ(ghsrv_session_close_state(t.s), GHSRV_ENGINE_ABORTED)
      << "[check: h1-flood-write-clock]";
  ASSERT_TRUE(t.reads.back().has_event);
  EXPECT_EQ(t.reads.back().d.code, 1006);
}

} // namespace

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
