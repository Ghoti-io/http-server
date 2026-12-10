/**
 * @file
 *
 * The connection driver: an HTTP/1.1 session over a `net` connection, driven
 * by `net`'s scripted peer under a virtual clock, with a real cutil loop for
 * the calls the application posts. Every mapping from a connection callback
 * to the session, every step of the flush, every close state and every
 * HTTP/1.1 timer is checked here as it reaches the peer.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include <ghoti.io/http-server/http-server.h>

#include "../../src/driver/driver_internal.h"

#include <ghoti.io/net/script.h>

#include <cstdint>
#include <cstring>
#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace {

// Above every timer's period, so no timer is measured from zero.
constexpr uint64_t kStart = 1000000;
constexpr int64_t kWall = 784111777;

std::string Get(const std::string & extra = "") {
  return "GET / HTTP/1.1\r\nHost: a\r\n" + extra + "\r\n";
}

bool Has(const std::string & s, const std::string & part) {
  return s.find(part) != std::string::npos;
}

size_t Count(const std::string & s, const std::string & part) {
  size_t n = 0;
  for (size_t at = s.find(part); at != std::string::npos;
       at = s.find(part, at + 1)) {
    n++;
  }
  return n;
}

GHSRV_ResponseHead Sized(uint16_t status, uint64_t length) {
  GHSRV_ResponseHead h{};
  h.status = status;
  h.declares_length = 1;
  h.content_length = length;
  return h;
}

// One connection: a driver over a scripted peer, on a virtual clock, with a
// loop on this thread for what the application posts. The handler keeps
// every request it is given unless the test sets its own.
struct Rig {
  GNIO_VirtualClock * vc = nullptr;
  GCU_Loop * loop = nullptr;
  GNIO_Script * script = nullptr;
  GNIO_Conn * conn = nullptr;
  GHSRV_Driver * d = nullptr;
  GHSRV_Limits limits;
  GHSRV_Timeouts timeouts;
  GNIO_Limits net_limits;
  std::vector<GHSRV_Request *> got;
  std::function<void(GHSRV_Request *)> on_request;
  GCU_Atomic_Size live;
  GCU_Atomic_Size internal;
  int ended = 0;
  uint64_t drain_at = 0;
  GNIO_EndReason end_reason = GNIO_END_OPEN;
  uint64_t deadline_timeouts = 0; // on_timeout(DEADLINE) calls
  uint64_t ticks_at_end = 0;      // the driver's ticks when it ended

  explicit Rig(size_t window = GNIO_SCRIPT_UNLIMITED) {
    ghsrv_limits_default(&limits);
    ghsrv_timeouts_default(&timeouts);
    gnio_limits_default(&net_limits);
    gcu_atomic_size_init(&live, 0);
    gcu_atomic_size_init(&internal, 0);
    EXPECT_EQ(gnio_virtual_clock_create(nullptr, kStart, kWall, &vc),
        GNIO_OK);
    EXPECT_EQ(gcu_loop_create(&loop, nullptr), GCU_LOOP_OK);
    EXPECT_EQ(gnio_script_create(nullptr, vc, window, &script), GNIO_OK);
  }

  // Makes the driver and its connection and starts it; separate from the
  // constructor so a test can change the settings first.
  void Start() {
    GHSRV_DriverConfig c{};
    c.limits = &limits;
    c.timeouts = &timeouts;
    c.loop = loop;
    c.clock = gnio_virtual_clock_clock(vc);
    c.handler = [](GHSRV_Request * r, void * u) {
      Rig * self = static_cast<Rig *>(u);
      if (self->on_request) {
        self->on_request(r);
      } else {
        self->got.push_back(r);
      }
    };
    c.handler_user = this;
    c.scheme = "http";
    c.hooks.drain_deadline = [](void * u) {
      return static_cast<Rig *>(u)->drain_at;
    };
    c.hooks.ended = [](void * u) { static_cast<Rig *>(u)->ended++; };
    c.hooks.user = this;
    c.hooks.requests_live = &live;
    c.hooks.internal_errors = &internal;
    GNIO_ConnHandler h;
    ASSERT_EQ(ghsrv_driver_create(&c, &h, &d), GHSRV_OK);
    // The connection calls the rig, which passes each callback on to the
    // driver and records the end reason first.
    wrapped = h;
    ASSERT_EQ(gnio_conn_create(nullptr, &net_limits,
                  gnio_script_transport(script), gnio_virtual_clock_clock(vc),
                  &Trampoline(), this, &conn),
        GNIO_OK);
    ASSERT_EQ(gnio_conn_start(conn), GNIO_OK);
  }

  GNIO_ConnHandler wrapped{};

  // The connection is given this rig as its context; each callback passes
  // the driver on, except on_end, which records the reason first.
  static const GNIO_ConnHandler & Trampoline() {
    static const GNIO_ConnHandler t = [] {
      GNIO_ConnHandler h{};
      h.on_open = [](GNIO_Conn * c, void * x) {
        Rig * r = static_cast<Rig *>(x);
        r->wrapped.on_open(c, r->d);
      };
      h.on_data = [](GNIO_Conn * c, void * x, const uint8_t * p, size_t n) {
        Rig * r = static_cast<Rig *>(x);
        r->wrapped.on_data(c, r->d, p, n);
      };
      h.on_read_eof = [](GNIO_Conn * c, void * x) {
        Rig * r = static_cast<Rig *>(x);
        r->wrapped.on_read_eof(c, r->d);
      };
      h.on_hangup = [](GNIO_Conn * c, void * x, size_t held) {
        Rig * r = static_cast<Rig *>(x);
        r->wrapped.on_hangup(c, r->d, held);
      };
      h.on_drain = [](GNIO_Conn * c, void * x) {
        Rig * r = static_cast<Rig *>(x);
        r->wrapped.on_drain(c, r->d);
      };
      h.on_end = [](GNIO_Conn * c, void * x, GNIO_EndReason why) {
        Rig * r = static_cast<Rig *>(x);
        r->end_reason = why;
        r->ticks_at_end = r->d == nullptr ? 0 : r->d->ticks;
        r->wrapped.on_end(c, r->d, why);
        r->d = nullptr;
      };
      h.on_timeout = [](GNIO_Conn * c, void * x, GNIO_Timeout which) {
        Rig * r = static_cast<Rig *>(x);
        if (which == GNIO_TIMEOUT_DEADLINE) {
          r->deadline_timeouts++;
        }
        r->wrapped.on_timeout(c, r->d, which);
      };
      h.on_stop = [](GNIO_Conn * c, void * x) {
        Rig * r = static_cast<Rig *>(x);
        r->wrapped.on_stop(c, r->d);
      };
      return h;
    }();
    return t;
  }

  ~Rig() {
    if (conn != nullptr) {
      gnio_conn_destroy(conn);
    }
    Spin();
    for (GHSRV_Request * r : got) {
      ghsrv_request_release(r);
    }
    Spin();
    EXPECT_EQ(gcu_atomic_size_load(&live), 0u);
    gnio_script_destroy(script);
    gcu_loop_destroy(loop);
    gnio_virtual_clock_destroy(vc);
  }

  uint64_t Now() {
    return gnio_clock_monotonic_ms(gnio_virtual_clock_clock(vc));
  }

  void Send(const std::string & bytes) {
    ASSERT_EQ(gnio_script_send(script,
                  reinterpret_cast<const uint8_t *>(bytes.data()),
                  bytes.size()),
        GNIO_OK);
  }
  void Advance(uint64_t ms) {
    ASSERT_EQ(gnio_script_advance(script, ms), GNIO_OK);
  }
  void Call(std::function<void()> fn) {
    calls.push_back(std::make_unique<std::function<void()>>(std::move(fn)));
    ASSERT_EQ(gnio_script_call(script,
                  [](void * u) { (*static_cast<std::function<void()> *>(u))(); },
                  calls.back().get()),
        GNIO_OK);
  }
  void Run() {
    ASSERT_EQ(gnio_script_run(script, conn), GNIO_OK);
    Spin();
  }

  // What the peer has received, all of it.
  std::string Received() {
    size_t n = 0;
    const uint8_t * p = gnio_script_received(script, &n);
    return p == nullptr ? std::string()
                        : std::string(reinterpret_cast<const char *>(p), n);
  }

  // Runs what was posted to the loop until nothing is.
  void Spin() {
    for (int i = 0; i < 1000 && gcu_loop_pending(loop) > 0; i++) {
      gcu_loop_run_once(loop, 0);
    }
  }

  bool Ended() {
    return end_reason != GNIO_END_OPEN;
  }

  // The session, or a test failure (never a crash) once the driver is gone.
  GHSRV_Session * S() {
    EXPECT_NE(d, nullptr) << "the connection has already ended";
    return d == nullptr ? nullptr : d->session;
  }
  GHSRV_EngineCloseState CloseState() {
    GHSRV_Session * s = S();
    return s == nullptr ? GHSRV_ENGINE_ABORTED : ghsrv_session_close_state(s);
  }
  size_t SessionPending() {
    GHSRV_Session * s = S();
    size_t n = 0;
    if (s != nullptr) {
      (void)ghsrv_session_output(s, &n);
    }
    return n;
  }
  size_t SessionUnread() {
    GHSRV_Session * s = S();
    return s == nullptr ? SIZE_MAX : s->in_len;
  }
  uint64_t Ticks() {
    return d == nullptr ? ticks_at_end : d->ticks;
  }

  // Answers the request whole, on this (the loop's) thread.
  void Answer(GHSRV_Request * r, const std::string & body,
      uint16_t status = 200) {
    GHSRV_ResponseHead h = Sized(status, body.size());
    ASSERT_EQ(ghsrv_request_respond(r, &h, body.empty() ? 1 : 0, nullptr),
        GHSRV_OK);
    if (!body.empty()) {
      ASSERT_EQ(ghsrv_request_write(r, body.data(), body.size(), 1, nullptr),
          GHSRV_OK);
    }
  }

  std::vector<std::unique_ptr<std::function<void()>>> calls;
};

std::string Pattern(size_t n) {
  std::string s(n, '\0');
  uint32_t x = 2463534242u;
  for (size_t i = 0; i < n; i++) {
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    s[i] = static_cast<char>('a' + x % 26);
  }
  return s;
}

// ---- The basics ---------------------------------------------------------------

TEST(H1Socket, ServesARequestOverTheConnection) {
  Rig rig;
  rig.on_request = [&](GHSRV_Request * r) {
    rig.Answer(r, "hello");
    ghsrv_request_release(r);
  };
  rig.Start();
  rig.Send(Get());
  rig.Run();
  std::string out = rig.Received();
  EXPECT_EQ(out.substr(0, out.find("\r\n")), "HTTP/1.1 200 OK");
  EXPECT_TRUE(Has(out, "\r\nDate: "));
  EXPECT_TRUE(Has(out, "\r\n\r\nhello"));
  EXPECT_FALSE(rig.Ended());
  EXPECT_EQ(gcu_atomic_size_load(&rig.internal), 0u);
}

TEST(H1Socket, RequestCarriesTheConnectionsSchemeAndProtocol) {
  Rig rig;
  rig.Start();
  rig.Send("GET http://other/x HTTP/1.0\r\n\r\n");
  rig.Run();
  ASSERT_EQ(rig.got.size(), 1u);
  EXPECT_STREQ(ghsrv_request_scheme(rig.got[0]), "http");
  EXPECT_STREQ(ghsrv_request_protocol(rig.got[0]), "HTTP/1.0");
  // A connection no listener made has no addresses.
  GCU_Socket_Address a{};
  EXPECT_EQ(ghsrv_request_peer_address(rig.got[0], &a), GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_request_local_address(rig.got[0], &a), GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_request_protocol(nullptr), nullptr);
  EXPECT_EQ(ghsrv_request_scheme(nullptr), nullptr);
}

// ---- Reading: pipelining, backpressure, the half-close ---------------------------

// RFC 9112 section 9.3.2, as D8 settles it: one request at a time. While a
// response is outstanding the driver stops reading, and the next request
// waits in the connection's bounded holding read.
TEST(H1Socket, PipelinedRequestIsNotReadWhileAResponseIsOutstanding) {
  Rig rig;
  rig.Start();
  const std::string second = Get("X: second\r\n");
  rig.Send(Get());
  rig.Send(second);
  rig.Run();
  ASSERT_EQ(rig.got.size(), 1u);
  EXPECT_TRUE(gnio_conn_is_paused(rig.conn));
  EXPECT_EQ(gnio_conn_held(rig.conn), second.size());
  EXPECT_EQ(rig.SessionUnread(), 0u);
  rig.Answer(rig.got[0], "one");
  rig.Spin();
  ASSERT_EQ(rig.got.size(), 2u);
  EXPECT_EQ(gnio_conn_held(rig.conn), 0u);
  rig.Answer(rig.got[1], "two");
  std::string out = rig.Received();
  ASSERT_NE(out.find("one"), std::string::npos);
  EXPECT_LT(out.find("one"), out.find("two"));
}

// While paused, the connection reads on only into its holding buffer, so a
// peer that sends without end holds at most that much here.
TEST(H1Socket, PausedReadIsBoundedByTheHoldBuffer) {
  Rig rig;
  rig.net_limits.hold_bytes = 4096;
  rig.Start();
  rig.Send(Get());
  rig.Send(Pattern(3 * 4096));
  rig.Run();
  ASSERT_EQ(rig.got.size(), 1u);
  EXPECT_EQ(gnio_conn_held(rig.conn), 4096u);
  EXPECT_EQ(rig.SessionUnread(), 0u);
}

// A client may pipeline requests and close its side while it still reads
// every response (RFC 9112 section 9.3.2): the close it sends while reading
// is paused cancels nothing.
TEST(H1Socket, PipelinedRequestsThenHalfCloseGetEveryResponse) {
  Rig rig;
  rig.on_request = [&](GHSRV_Request * r) { rig.got.push_back(r); };
  rig.Start();
  rig.Send(Get());
  rig.Send(Get("X: second\r\n"));
  ASSERT_EQ(gnio_script_fin(rig.script), GNIO_OK);
  rig.Run();
  ASSERT_EQ(rig.got.size(), 1u);
  EXPECT_FALSE(rig.Ended());
  rig.Answer(rig.got[0], "first");
  rig.Spin();
  ASSERT_EQ(rig.got.size(), 2u);
  rig.Answer(rig.got[1], "second");
  rig.Spin();
  std::string out = rig.Received();
  EXPECT_EQ(Count(out, "HTTP/1.1 200 OK"), 2u);
  ASSERT_NE(out.find("first"), std::string::npos);
  EXPECT_LT(out.find("first"), out.find("second"));
  EXPECT_TRUE(gnio_script_peer_saw_fin(rig.script));
  EXPECT_EQ(rig.end_reason, GNIO_END_CLOSED);
  EXPECT_FALSE(gnio_script_closed_abortively(rig.script));
}

// ---- The flush ----------------------------------------------------------------------

// The connection's output bound is small here, so a response bigger than it
// has to cross in many writes, each sized by the room the connection has.
TEST(H1Socket, FlushNeverExceedsTheOutputRoom) {
  Rig rig(0);
  rig.net_limits.max_output_bytes = 1000;
  const std::string body = Pattern(100000);
  rig.on_request = [&](GHSRV_Request * r) {
    rig.Answer(r, body);
    ghsrv_request_release(r);
  };
  rig.Start();
  rig.Send(Get());
  for (int i = 0; i < 200; i++) {
    ASSERT_EQ(gnio_script_peer_read(rig.script, 777), GNIO_OK);
    rig.Call([&] {
      EXPECT_LE(gnio_conn_output_buffered(rig.conn), 1000u);
    });
  }
  rig.Run();
  EXPECT_EQ(gcu_atomic_size_load(&rig.internal), 0u);
  EXPECT_TRUE(Has(rig.Received(), body));
}

// What the session gives up is exactly what the connection took: every
// byte arrives once, in order.
TEST(H1Socket, ConsumeIsExactlyWhatNetTook) {
  Rig rig(0);
  rig.net_limits.max_output_bytes = 1000;
  const std::string body = Pattern(50000);
  rig.on_request = [&](GHSRV_Request * r) {
    rig.Answer(r, body);
    ghsrv_request_release(r);
  };
  rig.Start();
  rig.Send(Get());
  for (int i = 0; i < 100; i++) {
    ASSERT_EQ(gnio_script_peer_read(rig.script, 1001), GNIO_OK);
  }
  rig.Run();
  std::string out = rig.Received();
  size_t at = out.find("\r\n\r\n");
  ASSERT_NE(at, std::string::npos);
  EXPECT_EQ(out.substr(at + 4), body);
}

// The connection's deadline is the session's after every flush: the idle
// timer at the start, the head timer once a byte has arrived, the idle
// timer again after the response.
TEST(H1Socket, DeadlineFollowsTheSessionAfterEveryFlush) {
  Rig rig;
  rig.on_request = [&](GHSRV_Request * r) {
    rig.Answer(r, "x");
    ghsrv_request_release(r);
  };
  rig.Start();
  auto follows = [&](uint64_t expect) {
    EXPECT_EQ(gnio_conn_deadline(rig.conn), expect);
    GHSRV_Session * s = rig.S();
    ASSERT_NE(s, nullptr);
    EXPECT_EQ(gnio_conn_deadline(rig.conn), ghsrv_session_next_deadline(s));
  };
  follows(kStart + rig.timeouts.h1_idle_ms);
  rig.Advance(1000);
  rig.Send("GET / HT");
  rig.Call([&] { follows(kStart + 1000 + rig.timeouts.h1_head_ms); });
  rig.Advance(500);
  rig.Send("TP/1.1\r\nHost: a\r\n\r\n");
  rig.Call([&] { follows(kStart + 1500 + rig.timeouts.h1_idle_ms); });
  rig.Run();
}

// A deadline the session reports as already passed is left to the
// connection, which fires it at the end of the call in hand: a flush never
// ticks the session itself. Here the peer half-closed and then read too
// slowly, the clock moved on without the connection being called, and a
// read of a few bytes makes the session find its write window failed: its
// deadline is now, inside the flush that consumed the bytes.
TEST(H1Socket, PastDeadlineFiresAtTheNextCall) {
  Rig rig(0);
  rig.net_limits.max_output_bytes = 4096;
  rig.Start();
  rig.Send(Get());
  ASSERT_EQ(gnio_script_fin(rig.script), GNIO_OK);
  rig.Run();
  ASSERT_EQ(rig.got.size(), 1u);
  rig.Answer(rig.got[0], Pattern(30000));
  rig.Spin();
  ASSERT_EQ(rig.CloseState(), GHSRV_ENGINE_CLOSED);
  EXPECT_EQ(rig.Ticks(), rig.deadline_timeouts);
  ASSERT_EQ(gnio_virtual_clock_advance(rig.vc,
                rig.timeouts.write_rate_grace_ms +
                    rig.timeouts.write_rate_window_ms + 5000),
      GNIO_OK);
  ASSERT_EQ(gnio_script_peer_read(rig.script, 4096), GNIO_OK);
  rig.Run();
  EXPECT_TRUE(rig.Ended());
  EXPECT_TRUE(gnio_script_closed_abortively(rig.script));
  EXPECT_GT(rig.deadline_timeouts, 0u);
  EXPECT_EQ(rig.ticks_at_end, rig.deadline_timeouts);
}

// ---- The close states ------------------------------------------------------------------

// A response that says close: the response, then the FIN, and the
// connection reads on (discarding) until the peer closes too.
TEST(H1Socket, WriteDoneHalfClosesThenLingers) {
  Rig rig;
  rig.on_request = [&](GHSRV_Request * r) {
    rig.Answer(r, "bye");
    ghsrv_request_release(r);
  };
  rig.Start();
  rig.Send(Get("Connection: close\r\n"));
  rig.Call([&] {
    EXPECT_EQ(rig.CloseState(), GHSRV_ENGINE_WRITE_DONE);
    EXPECT_TRUE(gnio_script_peer_saw_fin(rig.script));
    EXPECT_FALSE(rig.Ended());
  });
  rig.Advance(500);
  rig.Send(Get("X: ignored\r\n"));
  rig.Call([&] { EXPECT_FALSE(rig.Ended()); });
  ASSERT_EQ(gnio_script_fin(rig.script), GNIO_OK);
  rig.Run();
  EXPECT_EQ(Count(rig.Received(), "HTTP/1.1"), 1u);
  EXPECT_EQ(rig.end_reason, GNIO_END_CLOSED);
  EXPECT_FALSE(gnio_script_closed_abortively(rig.script));
}

// The peer has closed its side and waits for the answer: the engine is
// CLOSED with output still to write, and all of it is written before the
// connection closes.
TEST(H1Socket, ClosedWritesTheResponseFirst) {
  Rig rig(0);
  rig.net_limits.max_output_bytes = 4096;
  rig.Start();
  rig.Send(Get());
  ASSERT_EQ(gnio_script_fin(rig.script), GNIO_OK);
  rig.Run();
  ASSERT_EQ(rig.got.size(), 1u);
  const std::string body = Pattern(30000);
  rig.Answer(rig.got[0], body);
  rig.Spin();
  EXPECT_EQ(rig.CloseState(), GHSRV_ENGINE_CLOSED);
  EXPECT_GT(rig.SessionPending(), 0u);
  EXPECT_FALSE(rig.Ended());
  for (int i = 0; i < 20; i++) {
    ASSERT_EQ(gnio_script_peer_read(rig.script, 2000), GNIO_OK);
  }
  rig.Run();
  EXPECT_TRUE(Has(rig.Received(), body));
  EXPECT_EQ(rig.end_reason, GNIO_END_CLOSED);
  EXPECT_FALSE(gnio_script_closed_abortively(rig.script));
}

// A peer that reads nothing: the write rule ends the exchange, the session
// aborts, and the connection is reset at once, no FIN, no lingering.
TEST(H1Socket, AbortedResetsAtOnce) {
  Rig rig(0);
  rig.Start();
  rig.Send(Get());
  rig.Run();
  ASSERT_EQ(rig.got.size(), 1u);
  rig.Answer(rig.got[0], Pattern(500000));
  rig.Spin();
  rig.Advance(60000);
  rig.Run();
  EXPECT_TRUE(rig.Ended());
  EXPECT_EQ(rig.end_reason, GNIO_END_LOCAL);
  EXPECT_TRUE(gnio_script_closed_abortively(rig.script));
  EXPECT_FALSE(gnio_script_peer_saw_fin(rig.script));
}

// A slow reader (RFC 9112 section 9.5): the write rule, grace 10 s and a
// floor of 1 KiB/s over a 10 s window, closes it at 20 s, not before.
TEST(H1Socket, SlowReaderClosedByTheWriteRule) {
  Rig rig(0);
  rig.Start();
  rig.Send(Get());
  rig.Run();
  ASSERT_EQ(rig.got.size(), 1u);
  const uint64_t t0 = rig.Now();
  rig.Answer(rig.got[0], Pattern(4 << 20));
  rig.Spin();
  const uint64_t floor_at = t0 + rig.timeouts.write_rate_grace_ms +
      rig.timeouts.write_rate_window_ms;
  rig.Advance(floor_at - 1 - rig.Now());
  rig.Call([&] { EXPECT_FALSE(rig.Ended()); });
  rig.Advance(1);
  rig.Run();
  EXPECT_TRUE(rig.Ended());
  EXPECT_TRUE(gnio_script_closed_abortively(rig.script));
}

// The lingering close: 2 s after the FIN with a silent peer, and at most
// 64 KiB discarded from one that goes on sending, each reported by the
// connection's end reason.
TEST(H1Socket, LingeringCloseIsBoundedAtTwoSecondsAndSixtyFourKiB) {
  {
    Rig rig;
    rig.on_request = [&](GHSRV_Request * r) {
      rig.Answer(r, "bye");
      ghsrv_request_release(r);
    };
    rig.Start();
    rig.Send(Get("Connection: close\r\n"));
    rig.Advance(rig.timeouts.linger_ms - 1);
    rig.Call([&] { EXPECT_FALSE(rig.Ended()); });
    rig.Advance(1);
    rig.Run();
    EXPECT_EQ(rig.end_reason, GNIO_END_LINGER_TIMEOUT);
    EXPECT_FALSE(gnio_script_closed_abortively(rig.script));
  }
  {
    Rig rig;
    rig.on_request = [&](GHSRV_Request * r) {
      rig.Answer(r, "bye");
      ghsrv_request_release(r);
    };
    rig.Start();
    rig.Send(Get("Connection: close\r\n"));
    rig.Send(Pattern(rig.limits.linger_max_discard_bytes));
    rig.Call([&] { EXPECT_FALSE(rig.Ended()); });
    rig.Send("z");
    rig.Run();
    EXPECT_EQ(rig.end_reason, GNIO_END_LINGER_LIMIT);
    EXPECT_TRUE(gnio_script_closed_abortively(rig.script));
  }
}

// After the session has handed all of its output on, what is left is the
// connection's own, and a peer that takes none of it is still bounded: by
// the write rule, now the connection's.
TEST(H1Socket, StagedCloseTailIsBoundedByTheWriteRule) {
  Rig rig(0);
  rig.on_request = [&](GHSRV_Request * r) {
    rig.Answer(r, Pattern(10000));
    ghsrv_request_release(r);
  };
  rig.Start();
  rig.Send(Get("Connection: close\r\n"));
  rig.Run();
  ASSERT_NE(rig.d, nullptr);
  EXPECT_TRUE(rig.d->staged);
  EXPECT_FALSE(rig.Ended());
  rig.Advance(rig.timeouts.write_rate_grace_ms +
      rig.timeouts.write_rate_window_ms);
  rig.Run();
  EXPECT_TRUE(rig.Ended());
  EXPECT_EQ(rig.end_reason, GNIO_END_WRITE_RATE);
  EXPECT_TRUE(gnio_script_closed_abortively(rig.script));
}

// ---- The timers of RFC 9112 section 9.5, each as the peer sees it ------------------

// The request head: 10 s from its first byte however slowly the rest comes;
// a head begun is answered 408 and closed.
TEST(H1Socket, HeadTimeoutClosesAtTenSeconds) {
  Rig rig;
  rig.Start();
  rig.Advance(3000);
  const uint64_t first = kStart + 3000;
  rig.Send("GET / HTTP/1.1\r\n");
  for (int i = 0; i < 9; i++) {
    rig.Advance(999);
    rig.Send("X: y\r\n");
  }
  rig.Advance(first + rig.timeouts.h1_head_ms - 1 - (kStart + 3000 + 9 * 999));
  rig.Call([&] {
    EXPECT_FALSE(gnio_script_peer_saw_fin(rig.script));
    EXPECT_EQ(rig.Received(), "");
  });
  rig.Advance(1);
  rig.Call([&] {
    EXPECT_TRUE(Has(rig.Received(), "HTTP/1.1 408 "));
    EXPECT_TRUE(Has(rig.Received(), "Connection: close\r\n"));
    EXPECT_TRUE(gnio_script_peer_saw_fin(rig.script));
  });
  ASSERT_EQ(gnio_script_fin(rig.script), GNIO_OK);
  rig.Run();
  EXPECT_EQ(rig.end_reason, GNIO_END_CLOSED);
  EXPECT_TRUE(rig.got.empty());
}

// Between requests: 15 s idle, then the staged close, with nothing sent.
TEST(H1Socket, IdleConnectionClosesInStagesAtFifteenSeconds) {
  Rig rig;
  rig.on_request = [&](GHSRV_Request * r) {
    rig.Answer(r, "x");
    ghsrv_request_release(r);
  };
  rig.Start();
  rig.Send(Get());
  rig.Call([&] { EXPECT_TRUE(Has(rig.Received(), "\r\n\r\nx")); });
  const size_t answered = 0; // the response's bytes are checked above
  (void)answered;
  rig.Advance(rig.timeouts.h1_idle_ms - 1);
  rig.Call([&] { EXPECT_FALSE(gnio_script_peer_saw_fin(rig.script)); });
  rig.Advance(1);
  rig.Call([&] {
    EXPECT_TRUE(gnio_script_peer_saw_fin(rig.script));
    EXPECT_EQ(Count(rig.Received(), "HTTP/1.1"), 1u);
  });
  ASSERT_EQ(gnio_script_fin(rig.script), GNIO_OK);
  rig.Run();
  EXPECT_EQ(rig.end_reason, GNIO_END_CLOSED);
  EXPECT_FALSE(gnio_script_closed_abortively(rig.script));
}

// A body that stops: 30 s without a byte (the rate window made long here so
// that the stall alone decides) cancels the handler and answers 408 with
// close, since no response has started.
TEST(H1Socket, StalledBodyIs408AndCloseAtThirtySeconds) {
  Rig rig;
  rig.timeouts.body_rate_window_ms = 120000;
  rig.Start();
  rig.Send("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 100\r\n\r\n0123456789");
  rig.Advance(rig.timeouts.body_stall_ms - 1);
  rig.Call([&] {
    EXPECT_EQ(rig.Received(), "");
    EXPECT_FALSE(gnio_script_peer_saw_fin(rig.script));
  });
  rig.Advance(1);
  rig.Call([&] {
    EXPECT_TRUE(Has(rig.Received(), "HTTP/1.1 408 "));
    EXPECT_TRUE(Has(rig.Received(), "Connection: close\r\n"));
    EXPECT_TRUE(gnio_script_peer_saw_fin(rig.script));
  });
  rig.Run();
  ASSERT_EQ(rig.got.size(), 1u);
  GHSRV_ResponseHead h = Sized(200, 0);
  EXPECT_EQ(ghsrv_request_respond(rig.got[0], &h, 1, nullptr),
      GHSRV_ERR_CANCELLED);
}

// A body that trickles: below 1 KiB/s over the 10 s window that follows the
// 10 s grace, 408 and close at 20 s.
TEST(H1Socket, SlowBodyClosedByTheRateFloor) {
  Rig rig;
  rig.Start();
  rig.Send("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1000000\r\n\r\n");
  const uint64_t floor_at = kStart + rig.timeouts.body_rate_grace_ms +
      rig.timeouts.body_rate_window_ms;
  for (uint64_t at = kStart + 1000; at < floor_at; at += 1000) {
    rig.Advance(1000);
    rig.Send(Pattern(100));
  }
  rig.Advance(floor_at - 1 - (floor_at - 1000));
  rig.Call([&] { EXPECT_EQ(rig.Received(), ""); });
  rig.Advance(1);
  rig.Call([&] {
    EXPECT_TRUE(Has(rig.Received(), "HTTP/1.1 408 "));
    EXPECT_TRUE(gnio_script_peer_saw_fin(rig.script));
  });
  rig.Run();
}

// A reader that takes nothing at all, with the write window made long so
// that the stall alone decides: cut off at 30 s.
TEST(H1Socket, WriteStallResetsAtThirtySeconds) {
  Rig rig(0);
  rig.timeouts.write_rate_window_ms = 120000;
  rig.Start();
  rig.Send(Get());
  rig.Run();
  ASSERT_EQ(rig.got.size(), 1u);
  const uint64_t t0 = rig.Now();
  rig.Answer(rig.got[0], Pattern(500000));
  rig.Spin();
  rig.Advance(t0 + rig.timeouts.write_stall_ms - 1 - rig.Now());
  rig.Call([&] { EXPECT_FALSE(rig.Ended()); });
  rig.Advance(1);
  rig.Run();
  EXPECT_EQ(rig.end_reason, GNIO_END_LOCAL);
  EXPECT_TRUE(gnio_script_closed_abortively(rig.script));
}

// ---- Closing from the application's callbacks ------------------------------------------

// Each callback the application runs in may end the connection: the handler
// (inside the driver's reading), a completion and a read callback (from
// the loop, outside any connection call, so that the end can arrive inside
// the driver's own flush). The response is cut off short of its declared
// length, which the peer cannot take for a whole one; the connection ends
// once, and nothing runs after it.
void ExpectCutOff(Rig & rig) {
  // Closed now (a reset) or closing (the FIN out, the peer to close too).
  if (!rig.Ended()) {
    EXPECT_TRUE(gnio_script_peer_saw_fin(rig.script));
    ASSERT_EQ(gnio_script_fin(rig.script), GNIO_OK);
    rig.Run();
  }
  EXPECT_EQ(rig.ended, 1);
  std::string out = rig.Received();
  EXPECT_TRUE(Has(out, "Content-Length: 100\r\n"));
  EXPECT_TRUE(Has(out, "\r\n\r\npart"));
  EXPECT_FALSE(Has(out, "\r\n\r\npartx"));
}

TEST(H1Socket, ClosedFromTheHandler) {
  Rig rig;
  rig.on_request = [&](GHSRV_Request * r) {
    GHSRV_ResponseHead h = Sized(200, 100);
    ASSERT_EQ(ghsrv_request_respond(r, &h, 0, nullptr), GHSRV_OK);
    ASSERT_EQ(ghsrv_request_write(r, "part", 4, 0, nullptr), GHSRV_OK);
    ASSERT_EQ(ghsrv_request_abort(r, nullptr), GHSRV_OK);
    ghsrv_request_release(r);
  };
  rig.Start();
  rig.Send(Get());
  rig.Send(Get());
  rig.Run();
  ExpectCutOff(rig);
}

TEST(H1Socket, ClosedFromACompletion) {
  Rig rig;
  rig.Start();
  rig.Send(Get());
  rig.Run();
  ASSERT_EQ(rig.got.size(), 1u);
  GHSRV_ResponseHead h = Sized(200, 100);
  ASSERT_EQ(ghsrv_request_respond(rig.got[0], &h, 0, nullptr), GHSRV_OK);
  GHSRV_Completion done{};
  done.fn = [](GHSRV_Request * r, GHSRV_Result result, void *) {
    EXPECT_EQ(result, GHSRV_OK);
    EXPECT_EQ(ghsrv_request_abort(r, nullptr), GHSRV_OK);
  };
  ASSERT_EQ(ghsrv_request_write(rig.got[0], "part", 4, 0, &done), GHSRV_OK);
  rig.Spin();
  ExpectCutOff(rig);
}

TEST(H1Socket, ClosedFromAReadCallback) {
  Rig rig;
  rig.Start();
  rig.Send("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\n\r\nabcd");
  rig.Run();
  ASSERT_EQ(rig.got.size(), 1u);
  auto fn = [](GHSRV_Request * r, GHSRV_Result result, const uint8_t *,
                size_t, int, void *) {
    EXPECT_EQ(result, GHSRV_OK);
    GHSRV_ResponseHead h = Sized(200, 100);
    EXPECT_EQ(ghsrv_request_respond(r, &h, 0, nullptr), GHSRV_OK);
    EXPECT_EQ(ghsrv_request_write(r, "part", 4, 0, nullptr), GHSRV_OK);
    EXPECT_EQ(ghsrv_request_abort(r, nullptr), GHSRV_OK);
  };
  ASSERT_EQ(ghsrv_request_read(rig.got[0], fn, nullptr, nullptr), GHSRV_OK);
  rig.Spin();
  ExpectCutOff(rig);
}

// ---- The end -----------------------------------------------------------------------------

// On the connection's end the session ends: a read the application has
// waiting is told the request was canceled, later calls are refused as
// canceled, the driver frees itself once, and nothing else runs.
TEST(H1Socket, NothingRunsAfterTheConnectionEnds) {
  Rig rig;
  rig.Start();
  rig.Send("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 10\r\n\r\nab");
  rig.Run();
  ASSERT_EQ(rig.got.size(), 1u);
  int reads = 0;
  GHSRV_Result read_result = GHSRV_OK;
  struct R {
    int * reads;
    GHSRV_Result * result;
  } rr{&reads, &read_result};
  // The first read takes what arrived; the second waits.
  auto fn = [](GHSRV_Request *, GHSRV_Result result, const uint8_t *, size_t,
                int, void * u) {
    R * x = static_cast<R *>(u);
    (*x->reads)++;
    *x->result = result;
  };
  ASSERT_EQ(ghsrv_request_read(rig.got[0], fn, &rr, nullptr), GHSRV_OK);
  rig.Spin();
  ASSERT_EQ(reads, 1);
  ASSERT_EQ(ghsrv_request_read(rig.got[0], fn, &rr, nullptr), GHSRV_OK);
  rig.Spin();
  ASSERT_EQ(reads, 1);
  ASSERT_EQ(gnio_script_reset(rig.script), GNIO_OK);
  rig.Run();
  EXPECT_EQ(rig.end_reason, GNIO_END_RESET);
  EXPECT_EQ(rig.ended, 1);
  EXPECT_EQ(reads, 2);
  EXPECT_EQ(read_result, GHSRV_ERR_CANCELLED);
  GHSRV_ResponseHead h = Sized(200, 0);
  EXPECT_EQ(ghsrv_request_respond(rig.got[0], &h, 1, nullptr),
      GHSRV_ERR_CANCELLED);
  EXPECT_EQ(gcu_atomic_size_load(&rig.live), 1u);
}

} // namespace

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
