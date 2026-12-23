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

#include "counting_allocator.h"
#include "script_rig.h"
#include "h2_rig.h"
#include "../../src/server/listener.h"

#include <atomic>
#include <cstdio>
#include <vector>
#include <functional>
#include <thread>

namespace {

using namespace script_rig;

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
  EXPECT_TRUE(rig.Ended())
      << "[check: slow-reader-ended-at-floor] the slow reader was not cut "
         "off when the write rule's floor fell due";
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
    EXPECT_TRUE(Has(rig.Received(), "HTTP/1.1 408 "))
        << "[check: head-408-at-ten-seconds] no 408 when the head's time ran "
           "out";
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
    EXPECT_TRUE(Has(rig.Received(), "HTTP/1.1 408 "))
        << "[check: slow-body-408-at-floor] no 408 when the body's rate "
           "floor fell due";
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

// ---- Stopping ------------------------------------------------------------------------

// A head under way when the server stops is read to its end and refused:
// 503 and close (RFC 9110 section 15.6.4), never handed to the handler.
TEST(H1Socket, HeadUnderWayAtTheStopIsRefused) {
  Rig rig;
  rig.Start();
  rig.drain_at = kStart + 60000;
  rig.Send("GET / HTTP/1.1\r\nHost: a\r\n");
  rig.Call([&] { rig.wrapped.on_stop(rig.conn, rig.d); });
  rig.Advance(100);
  rig.Send("\r\n");
  rig.Call([&] {
    EXPECT_EQ(rig.Received().substr(0, 13), "HTTP/1.1 503 ");
    EXPECT_TRUE(Has(rig.Received(), "Connection: close\r\n"));
    EXPECT_TRUE(gnio_script_peer_saw_fin(rig.script));
  });
  ASSERT_EQ(gnio_script_fin(rig.script), GNIO_OK);
  rig.Run();
  EXPECT_TRUE(rig.got.empty());
  EXPECT_EQ(rig.end_reason, GNIO_END_CLOSED);
}

// A timer already passed when an application call enters the session acts
// in that call: the engine checks its timers at every entry, so the alarm
// (the connection's deadline) matters only while nothing enters. The
// stop's drain deadline passes with the handler parked and nothing calling
// the connection; the response the handler then begins is taken, the
// passed deadline cancels the exchange, and the connection ends,
// abortively, within the call, the alarm never having fired.
TEST(H1Socket, ATimerPassedWhenAnApplicationCallEntersActsInThatCall) {
  Rig rig;
  rig.Start();
  rig.Send(Get());
  rig.Run();
  ASSERT_EQ(rig.got.size(), 1u);
  rig.drain_at = rig.Now() + 100;
  rig.Call([&] { rig.wrapped.on_stop(rig.conn, rig.d); });
  rig.Run();
  ASSERT_FALSE(rig.Ended());
  // The clock passes the drain deadline, with no call into the connection.
  ASSERT_EQ(gnio_virtual_clock_advance(rig.vc, 500), GNIO_OK);
  const uint64_t fired = rig.deadline_timeouts;
  GHSRV_ResponseHead h = Sized(200, 10);
  // The call itself is taken; the timer runs as it leaves the session.
  EXPECT_EQ(ghsrv_request_respond(rig.got[0], &h, 0, nullptr), GHSRV_OK);
  EXPECT_TRUE(rig.Ended())
      << "the drain deadline, passed when the call entered, did not end the "
         "exchange in it";
  EXPECT_EQ(rig.end_reason, GNIO_END_LOCAL);
  // The engine acted on its own timer as the call entered; the connection's
  // alarm, which would end the exchange as the call leaves, never fired.
  EXPECT_EQ(rig.deadline_timeouts, fired)
      << "[check: passed-timer-acts-in-the-call] the exchange was ended by "
         "the alarm as the call left, not by the engine as it entered";
}

// The library's own errors are counted: a stop whose drain deadline the
// session refuses (GHSRV_DEADLINE_NONE, which the server never passes now
// that it bounds every deadline, injected here through the hook) is
// counted once in the hook's count of internal errors, and the connection
// is still served.
TEST(H1Socket, AnInternalErrorIsCounted) {
  Rig rig;
  rig.Start();
  rig.drain_at = GHSRV_DEADLINE_NONE;
  rig.Call([&] { rig.wrapped.on_stop(rig.conn, rig.d); });
  rig.Run();
  EXPECT_EQ(gcu_atomic_size_load(&rig.internal), 1u)
      << "[check: internal-error-counted]";
  const std::vector<GHSRV_Event> told = rig.reports.Events();
  ASSERT_EQ(told.size(), 1u) << "[check: event-internal-driver]";
  EXPECT_EQ(told[0].kind, GHSRV_EVENT_INTERNAL_ERROR);
  EXPECT_EQ(told[0].place, GHSRV_PLACE_CONNECTION);
  EXPECT_EQ(told[0].count, 1u);
  rig.Send(Get());
  rig.Run();
  EXPECT_EQ(rig.got.size(), 1u);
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
  // The session ends with the connection, which answers the waiting read.
  ASSERT_EQ(reads, 2) << "[check: session-ended-with-connection]";
  EXPECT_EQ(read_result, GHSRV_ERR_CANCELLED);
  GHSRV_ResponseHead h = Sized(200, 0);
  EXPECT_EQ(ghsrv_request_respond(rig.got[0], &h, 1, nullptr),
      GHSRV_ERR_CANCELLED);
  EXPECT_EQ(gcu_atomic_size_load(&rig.live), 1u);
}

// ---- The staged close's write rule ------------------------------------------------

// The staged close hands the session's write rule to the connection, which
// refuses a rule with neither a window nor a stall time; a driver is never
// made with timeouts that would ask for one, since none of them may be zero.
TEST(H1Socket, NoDriverIsMadeWithAWriteRuleTheConnectionRefuses) {
  struct Case {
    const char * what;
    uint32_t window_ms;
    uint32_t stall_ms;
  } cases[] = {{"no window", 0, 30000}, {"no stall", 10000, 0},
      {"neither", 0, 0}};
  for (const Case & k : cases) {
    Rig rig;
    rig.timeouts.write_rate_window_ms = k.window_ms;
    rig.timeouts.write_stall_ms = k.stall_ms;
    GHSRV_DriverConfig c{};
    c.timeouts = &rig.timeouts;
    c.loop = rig.loop;
    c.clock = gnio_virtual_clock_clock(rig.vc);
    c.handler = [](GHSRV_Request *, void *) {};
    GNIO_ConnHandler h;
    GHSRV_Driver * d = nullptr;
    EXPECT_EQ(ghsrv_driver_create(&c, &h, &d), GHSRV_ERR_INVALID)
        << "[check: write-rule-zero-refused] " << k.what;
    if (d != nullptr) {
      ghsrv_driver_discard(d);
    }
  }
}

// ---- Re-entry ---------------------------------------------------------------------

// The routes by which a connection call ends the connection inside the call
// that makes it, and so frees the session and the driver there and then.
enum class SyncEnd {
  Discard, // the staged close finds more unread than it may discard
  Eof,     // the staged close finds the peer's FIN already in
  Abort,   // the handler aborts: the connection is closed at once
  WriteOom // the connection's buffer is refused: closed at once
};

const char * Name(SyncEnd e) {
  switch (e) {
  case SyncEnd::Discard:
    return "discard";
  case SyncEnd::Eof:
    return "eof";
  case SyncEnd::Abort:
    return "abort";
  default:
    return "write-oom";
  }
}

std::string Target(GHSRV_Request * r) {
  const GHSRV_RequestHead * h = ghsrv_request_head(r);
  return h == nullptr ? std::string()
                      : std::string(h->target, h->target_len);
}

// GET /a is held; GET /b, pipelined behind it and read only once /a is
// answered, is answered (or aborted) by the handler before it returns, and
// that ends the connection. /a is answered from outside every driver call:
// on the loop's thread, where the call runs at once, or from another thread,
// whence it is posted. Either way the session reads /b inside that call,
// and the handler's own call for /b must not end the connection (and free
// the session) under the session's frames: the connection may end only once
// the outermost call has returned. Blocks the driver frees are poisoned and
// kept by the counting allocator, so a read of one after it is freed
// faults rather than passes.
void SyncEndUnderTheHandler(SyncEnd route, bool other_thread,
    bool poisoned = true) {
  SCOPED_TRACE(std::string("route ") + Name(route) +
      (other_thread ? ", /a answered from another thread"
                    : ", /a answered on the loop's thread"));
  counting_allocator::Counting counting;
  counting_allocator::Counting conn_counting;
  Rig rig;
  if (poisoned) {
    rig.allocator = &counting.allocator;
  }
  rig.conn_allocator = &conn_counting.allocator;
  if (route == SyncEnd::Discard) {
    rig.limits.linger_max_discard_bytes = 1;
  }
  int b_seen = 0;
  int ended_inside = -1;
  rig.on_request = [&](GHSRV_Request * r) {
    if (Target(r) == "/a") {
      rig.got.push_back(r);
      return;
    }
    b_seen++;
    if (route == SyncEnd::Abort) {
      // Part of a close-delimited response out, then abandoned: the peer
      // cannot tell it from a whole one, so the engine aborts (a reset).
      GHSRV_ResponseHead h{};
      h.status = 200;
      EXPECT_EQ(ghsrv_request_respond(r, &h, 0, nullptr), GHSRV_OK);
      EXPECT_EQ(ghsrv_request_write(r, "b", 1, 0, nullptr), GHSRV_OK);
      EXPECT_EQ(ghsrv_request_abort(r, nullptr), GHSRV_OK);
    } else {
      GHSRV_ResponseHead h = Sized(200, 1);
      EXPECT_EQ(ghsrv_request_respond(r, &h, 0, nullptr), GHSRV_OK);
      EXPECT_EQ(ghsrv_request_write(r, "b", 1, 1, nullptr), GHSRV_OK);
    }
    ended_inside = rig.ended + (rig.Ended() ? 1 : 0);
    EXPECT_EQ(ended_inside, 0)
        << "[check: sync-end-under-handler] the handler's own call ended the "
           "connection, so the session was freed while it was on the stack";
    ghsrv_request_release(r);
  };
  rig.Start();
  // With Discard, bytes after /b that the session never reads keep reading
  // paused, so the junk that comes later is held by the connection.
  // With Abort, /b is HTTP/1.0, whose response without a length is
  // delimited by the close.
  rig.Send("GET /a HTTP/1.1\r\nHost: x\r\n\r\n" +
      std::string(route == SyncEnd::Abort
              ? "GET /b HTTP/1.0\r\nHost: x\r\n\r\n"
              : "GET /b HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n") +
      std::string(route == SyncEnd::Discard ? "jj" : ""));
  rig.Run();
  ASSERT_EQ(rig.got.size(), 1u);
  ASSERT_EQ(b_seen, 0) << "/b was read while /a was outstanding";
  // Reading is paused behind /a, so what comes now is held by the
  // connection, where the staged close finds it.
  if (route == SyncEnd::Discard) {
    rig.Send(std::string(2000, 'j'));
  }
  if (route == SyncEnd::Eof) {
    ASSERT_EQ(gnio_script_fin(rig.script), GNIO_OK);
  }
  rig.Run();
  ASSERT_EQ(b_seen, 0);
  if (route == SyncEnd::WriteOom) {
    // The next allocation the connection makes is its output buffer.
    conn_counting.fail_at = static_cast<long>(conn_counting.allocations.load());
  }
  GHSRV_Request * a = rig.got[0];
  // One call ends /a, so /b is read inside it.
  auto answer = [&] {
    GHSRV_ResponseHead h = Sized(200, 0);
    EXPECT_EQ(ghsrv_request_respond(a, &h, 1, nullptr), GHSRV_OK);
  };
  if (other_thread) {
    std::thread t(answer);
    t.join();
    rig.Spin();
  } else {
    answer();
    rig.Spin();
  }
  EXPECT_EQ(b_seen, 1);
  // The route ended the connection inside the call that answered /a (no
  // time passed and the peer did nothing since), so the test exercised it.
  EXPECT_TRUE(rig.Ended()) << "the connection did not end inside the call";
  EXPECT_EQ(rig.ended, 1);
  switch (route) {
  case SyncEnd::Discard:
    EXPECT_EQ(rig.end_reason, GNIO_END_LINGER_LIMIT);
    break;
  case SyncEnd::Eof:
    EXPECT_EQ(rig.end_reason, GNIO_END_CLOSED);
    break;
  case SyncEnd::Abort:
    EXPECT_EQ(rig.end_reason, GNIO_END_LOCAL);
    EXPECT_TRUE(gnio_script_closed_abortively(rig.script));
    break;
  case SyncEnd::WriteOom:
    EXPECT_EQ(rig.end_reason, GNIO_END_OOM);
    break;
  }
  if (route == SyncEnd::Discard || route == SyncEnd::Eof) {
    EXPECT_TRUE(Has(rig.Received(), "\r\n\r\nb")) << rig.Received();
  }
  EXPECT_EQ(gcu_atomic_size_load(&rig.live), 1u); // /a, still held
}

TEST(H1Socket, SyncEndInsideAHandlerWaitsForTheOutermostCall) {
  for (SyncEnd route :
      {SyncEnd::Discard, SyncEnd::Eof, SyncEnd::Abort, SyncEnd::WriteOom}) {
    for (bool other : {false, true}) {
      SyncEndUnderTheHandler(route, other);
    }
  }
}

// The same, with the driver on the default allocator, for a run under a
// memory checker (which the counting allocator's quarantine would blind).
TEST(H1Socket, SyncEndInsideAHandlerOnTheDefaultAllocator) {
  SyncEndUnderTheHandler(SyncEnd::Discard, true, false);
}

// ---- Calls queued as the connection's loop goes -----------------------------------

// A write and a read queued from another thread while the library still
// holds the request, then the connection ended and its loop destroyed before
// the loop ran either: each is reported, with GHSRV_ERR_CANCELLED, on the
// loop's thread as the loop is destroyed (its completion was due on that
// loop, which by then takes no posts), and nothing leaks.
TEST(H1Socket, ACallQueuedAsTheLoopIsDestroyedIsStillReported) {
  Rig rig;
  rig.Start();
  rig.Send("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\n\r\n");
  rig.Run();
  ASSERT_EQ(rig.got.size(), 1u);
  GHSRV_Request * r = rig.got[0];
  struct Seen {
    std::atomic<int> writes{0};
    std::atomic<int> reads{0};
    GHSRV_Result write_result = GHSRV_OK;
    GHSRV_Result read_result = GHSRV_OK;
    std::thread::id on;
  } seen;
  GHSRV_Completion done{};
  done.fn = [](GHSRV_Request *, GHSRV_Result result, void * u) {
    Seen * s = static_cast<Seen *>(u);
    s->write_result = result;
    s->on = std::this_thread::get_id();
    s->writes++;
  };
  done.user_data = &seen;
  auto read_fn = [](GHSRV_Request *, GHSRV_Result result, const uint8_t *,
                     size_t, int, void * u) {
    Seen * s = static_cast<Seen *>(u);
    s->read_result = result;
    s->reads++;
  };
  std::thread other([&] {
    GHSRV_ResponseHead h = Sized(200, 4);
    EXPECT_EQ(ghsrv_request_respond(r, &h, 0, nullptr), GHSRV_OK);
    EXPECT_EQ(ghsrv_request_write(r, "abcd", 4, 1, &done), GHSRV_OK);
    EXPECT_EQ(ghsrv_request_read(r, read_fn, &seen, nullptr), GHSRV_OK);
  });
  other.join();
  ASSERT_GT(gcu_loop_pending(rig.loop), 0u) << "nothing was queued";
  rig.DestroyLoopNow();
  EXPECT_EQ(seen.writes.load(), 1)
      << "[check: queued-call-reported-at-loop-destroy] the write's "
         "completion was lost";
  EXPECT_EQ(seen.write_result, GHSRV_ERR_CANCELLED);
  EXPECT_EQ(seen.on, std::this_thread::get_id());
  EXPECT_EQ(seen.reads.load(), 1) << "the read's completion was lost";
  EXPECT_EQ(seen.read_result, GHSRV_ERR_CANCELLED);
}

// ---- Allocation failure --------------------------------------------------------

// One shape of exchange for the allocation sweeps: what the peer does, and
// how many requests a run with nothing refused answers.
struct Shape {
  const char * name;
  std::function<void(Rig &)> drive;
  int answers;
};

std::string ManyFields() {
  std::string s = "GET /" + std::string(4000, 'p') + " HTTP/1.1\r\nHost: a\r\n";
  for (int i = 0; i < 60; i++) {
    s += "X-Field-" + std::to_string(i) + ": " + std::string(40, 'v') + "\r\n";
  }
  return s + "\r\n";
}

std::vector<Shape> Shapes() {
  return {
      {"upload then a pipelined request",
          [](Rig & rig) {
            rig.Send("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 2\r\n\r\nab"
                     "GET /2 HTTP/1.1\r\nHost: a\r\n\r\n");
            ASSERT_EQ(gnio_script_fin(rig.script), GNIO_OK);
            rig.Run();
          },
          2},
      {"chunked content with trailers",
          [](Rig & rig) {
            rig.Send("POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked"
                     "\r\n\r\n5\r\nhello\r\n3\r\nabc\r\n0\r\nX-Sum: 8\r\n\r\n");
            ASSERT_EQ(gnio_script_fin(rig.script), GNIO_OK);
            rig.Run();
          },
          1},
      {"content that grows the buffers",
          [](Rig & rig) {
            std::string body = Pattern(200000);
            rig.Send("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: " +
                std::to_string(body.size()) + "\r\n\r\n" + body);
            ASSERT_EQ(gnio_script_fin(rig.script), GNIO_OK);
            rig.Run();
          },
          1},
      {"a long target and many fields",
          [](Rig & rig) {
            rig.Send(ManyFields());
            ASSERT_EQ(gnio_script_fin(rig.script), GNIO_OK);
            rig.Run();
          },
          1},
      {"Expect: 100-continue",
          [](Rig & rig) {
            rig.Send("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 2\r\n"
                     "Expect: 100-continue\r\n\r\n");
            rig.Run();
            rig.Send("ab");
            ASSERT_EQ(gnio_script_fin(rig.script), GNIO_OK);
            rig.Run();
          },
          1},
      {"HEAD",
          [](Rig & rig) {
            rig.Send("HEAD / HTTP/1.1\r\nHost: a\r\n\r\n");
            ASSERT_EQ(gnio_script_fin(rig.script), GNIO_OK);
            rig.Run();
          },
          1},
      {"a stop with a drain in the middle of an upload",
          [](Rig & rig) {
            rig.drain_at = kStart + 5000;
            rig.Send("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\n\r\nab");
            rig.Call([&rig] {
              if (rig.d != nullptr) {
                rig.wrapped.on_stop(rig.conn, rig.d);
              }
            });
            rig.Send("cd");
            ASSERT_EQ(gnio_script_fin(rig.script), GNIO_OK);
            rig.Run();
          },
          1},
  };
}

// Every allocation the driver, its session and its requests make, refused in
// turn, for each shape of exchange: whatever was refused, nothing leaks once
// the connection has ended, the connection does end, a refusal is never
// answered 500, and a 503 says close. A realloc counts as an allocation, so
// growing a buffer is among those refused. Each shape's sweep runs until a
// refusal is never reached, so it covers every allocation of that exchange.
TEST(H1Socket, EveryAllocationRefusedInTurnLeaksNothing) {
  for (const Shape & shape : Shapes()) {
    SCOPED_TRACE(shape.name);
    bool complete = false;
    int busy = 0;
    int answered = 0;
    int refused_calls = 0;
    int ended_for_memory = 0;
    long n = 0;
    for (; n < 2000 && !complete; n++) {
      counting_allocator::Counting counting;
      {
        Rig rig;
        rig.allocator = &counting.allocator;
        counting.fail_at = n;
        int answers = 0;
        rig.on_request = [&](GHSRV_Request * r) {
          GHSRV_ResponseHead h = Sized(200, 2);
          GHSRV_Result rr = ghsrv_request_respond(r, &h, 0, nullptr);
          GHSRV_Result wr = GHSRV_OK;
          if (rr == GHSRV_OK) {
            wr = ghsrv_request_write(r, "ok", 2, 1, nullptr);
          }
          if (rr == GHSRV_ERR_OOM || wr == GHSRV_ERR_OOM) {
            refused_calls++;
          }
          answers++;
          ghsrv_request_release(r);
        };
        rig.Start(true);
        if (rig.d != nullptr) {
          shape.drive(rig);
          rig.Advance(10000);
          rig.Run();
          std::string out = rig.Received();
          EXPECT_FALSE(Has(out, " 500 "))
              << "refusing allocation " << n << ":\n" << out;
          if (Has(out, " 503 ")) {
            busy++;
            EXPECT_TRUE(Has(out, "Connection: close\r\n")) << n;
          }
          if (Count(out, "HTTP/1.1 200 ") == static_cast<size_t>(shape.answers)) {
            answered++;
          }
          EXPECT_TRUE(rig.Ended()) << "refusing allocation " << n;
          // Ended by the driver for want of memory, whatever the protocol
          // knew of it, is reported as that.
          for (const GHSRV_ConnectionReport & p : rig.reports.Connections()) {
            if (p.reason == GNIO_END_OOM) {
              ended_for_memory++;
              EXPECT_EQ(p.cause, GHSRV_CONNECTION_OUT_OF_MEMORY)
                  << "refusing allocation " << n
                  << " [check: report-transport-memory]";
            }
          }
        }
        complete = counting.fail_at.load() >= 0;
        counting.fail_at = -1;
      }
      EXPECT_EQ(counting.allocations.load(), counting.frees.load())
          << "refusing allocation " << n;
    }
    EXPECT_TRUE(complete) << "stopped at " << n;
    EXPECT_GE(busy + refused_calls, 1);
    EXPECT_GE(ended_for_memory, 1);
    EXPECT_GE(answered, 1) << "no run answered every request";
    fprintf(stderr, "sweep %s: %ld allocations refused in turn, %d answered "
                    "whole, %d with a 503, %d handler calls refused\n",
        shape.name, n - 1, answered, busy, refused_calls);
  }
}

} // namespace

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}

// ---- Which HTTP, in the clear ------------------------------------------------

namespace {

using h2rig::Get;
using h2rig::Headers;
using h2rig::Preface;
using h2rig::SettingsAck;

// A connection of a listener that takes both, unless told otherwise.
struct Clear : Rig {
  GHSRV_ListenerRecord record{};
  explicit Clear(
      unsigned protocols = GHSRV_PROTOCOL_HTTP1 | GHSRV_PROTOCOL_HTTP2,
      size_t window = GNIO_SCRIPT_UNLIMITED)
      : Rig(window) {
    record.protocols = protocols;
    listener = &record;
    on_request = [this](GHSRV_Request * r) {
      version = ghsrv_request_protocol(r);
      const GHSRV_RequestHead * h = ghsrv_request_head(r);
      method = std::string(h->method, h->method_len);
      Answer(r, "ok");
      ghsrv_request_release(r);
    };
  }
  std::string version;
  std::string method;

  // Sends in pieces of @p size, each delivered before the next.
  void Pieces(const std::string & bytes, size_t size) {
    for (size_t at = 0; at < bytes.size(); at += size) {
      Send(bytes.substr(at, size));
      Run();
    }
  }

  // The status of the response on stream 1.
  std::string H2Status() {
    h2rig::Reader wire;
    wire.Add(Received());
    const std::vector<h2rig::Fields> s = wire.Sections(1);
    return s.empty() || s[0].empty() ? std::string() : s[0][0].second;
  }
};

const std::string kPriorKnowledge =
    Preface() + SettingsAck() + Headers(1, Get());

}  // namespace

// RFC 9113 section 3.3: a client that knows the server takes HTTP/2 begins
// with the preface, however it is cut.
TEST(H2Socket, PriorKnowledgeIsHttp2HoweverItArrives) {
  for (size_t cut = 1; cut <= 25; cut++) {
    SCOPED_TRACE(cut);
    Clear rig;
    rig.Start();
    rig.Send(kPriorKnowledge.substr(0, cut));
    rig.Run();
    rig.Send(kPriorKnowledge.substr(cut));
    rig.Run();
    EXPECT_EQ(rig.version, "HTTP/2");
    EXPECT_EQ(rig.H2Status(), "200");
    EXPECT_FALSE(rig.Ended());
  }
  Clear octets;
  octets.Start();
  octets.Pieces(kPriorKnowledge, 1);
  EXPECT_EQ(octets.H2Status(), "200");
  EXPECT_EQ(gcu_atomic_size_load(&octets.internal), 0u);
}

// A request that begins as the preface does is HTTP/1.1's, every octet of it.
TEST(H2Socket, ARequestThatBeginsAsThePrefaceDoesKeepsEveryOctet) {
  const std::string request = "PRIORITY / HTTP/1.1\r\nHost: h\r\n\r\n";
  for (size_t cut : {size_t{1}, size_t{2}, size_t{3}, request.size()}) {
    SCOPED_TRACE(cut);
    Clear rig;
    rig.Start();
    rig.Pieces(request, cut);
    EXPECT_EQ(rig.method, "PRIORITY") << "[check: h2-sniff-replay]";
    EXPECT_EQ(rig.version, "HTTP/1.1");
  }
}

// The decision is at the first octet that differs, not after twenty-four: a
// request shorter than the preface is answered when it is whole.
TEST(H2Socket, AShortRequestIsAnsweredWithoutWaiting) {
  Clear rig;
  rig.Start();
  rig.Send("GET / HTTP/1.0\r\n\r\n");
  rig.Run();
  EXPECT_EQ(rig.method, "GET") << "[check: h2-sniff-waits]";
}

// RFC 9113 section 3.2 is obsolete: an upgrade to h2c is ignored.
TEST(H2Socket, AnUpgradeToH2cIsIgnored) {
  Clear rig;
  rig.Start();
  rig.Send(
      "GET / HTTP/1.1\r\nHost: h\r\nUpgrade: h2c\r\n"
      "Connection: Upgrade, HTTP2-Settings\r\n"
      "HTTP2-Settings: AAMAAABkAAQAoAAAAAIAAAAA\r\n\r\n");
  rig.Run();
  EXPECT_EQ(rig.version, "HTTP/1.1");
  EXPECT_EQ(rig.Received().substr(0, 15), "HTTP/1.1 200 OK")
      << "[check: h2c-upgrade-ignored]";
}

// Part of the preface is a request head begun, timed as one.
TEST(H2Socket, AHeadBegunAsThePrefaceIsTimedAsAnyHead) {
  Clear rig;
  rig.Start();
  rig.Send("PRI * ");
  rig.Run();
  EXPECT_EQ(gnio_conn_deadline(rig.conn), kStart + rig.timeouts.h1_head_ms)
      << "[check: h2-sniff-untimed]";
  rig.Advance(rig.timeouts.h1_head_ms);
  rig.Run();
  EXPECT_EQ(rig.Received().substr(0, 12), "HTTP/1.1 408");
}

// A listener that takes HTTP/2 alone answers a preface and nothing else, and
// waits no longer for one than an idle or a begun head is waited for.
TEST(H2Socket, AListenerForHttp2AloneAnswersNothingElse) {
  Clear h2(GHSRV_PROTOCOL_HTTP2);
  h2.Start();
  h2.Pieces(kPriorKnowledge, 7);
  EXPECT_EQ(h2.H2Status(), "200");

  Clear other(GHSRV_PROTOCOL_HTTP2);
  other.Start();
  other.Send("GET / HTTP/1.1\r\nHost: h\r\n\r\n");
  other.Run();
  EXPECT_EQ(other.Received(), "") << "[check: h2-only-answers-http1]";
  EXPECT_TRUE(gnio_script_peer_saw_fin(other.script));

  Clear silent(GHSRV_PROTOCOL_HTTP2);
  silent.Start();
  EXPECT_EQ(
      gnio_conn_deadline(silent.conn), kStart + silent.timeouts.h1_idle_ms);
  silent.Send("PRI");
  silent.Run();
  EXPECT_EQ(
      gnio_conn_deadline(silent.conn), kStart + silent.timeouts.h1_head_ms);
  silent.Advance(silent.timeouts.h1_head_ms);
  silent.Run();
  EXPECT_TRUE(silent.Ended());
  EXPECT_EQ(silent.Received(), "");
}

// The client's close before the decision is HTTP/1.1's to answer for.
TEST(H2Socket, ACloseBeforeTheDecisionIsAnHttp1RequestCutShort) {
  Clear rig;
  rig.Start();
  rig.Send("PRI * HTTP");
  ASSERT_EQ(gnio_script_fin(rig.script), GNIO_OK);
  rig.Run();
  EXPECT_EQ(rig.method, "");
  EXPECT_TRUE(rig.Ended());
  EXPECT_EQ(gcu_atomic_size_load(&rig.internal), 0u);
}

// RFC 9113 section 9.2.1: a peer of an HTTP/2 connection that asks its TLS
// layer to renegotiate has broken the protocol. HTTP/1.1 has no such rule.
TEST(H2Socket, ARenegotiationEndsAnHttp2Connection) {
  Clear rig;
  rig.on_request = [&](GHSRV_Request * r) { rig.got.push_back(r); };
  rig.Start();
  rig.Send(kPriorKnowledge);
  rig.Run();
  ASSERT_EQ(rig.got.size(), 1u);
  rig.Call([&] { rig.wrapped.on_tls_renegotiation(rig.conn, rig.d); });
  rig.Run();
  h2rig::Reader wire;
  wire.Add(rig.Received());
  EXPECT_EQ(wire.goaway(), GHTTP_H2_PROTOCOL_ERROR)
      << "[check: h2-driver-renegotiation]";
  EXPECT_TRUE(gnio_script_peer_saw_fin(rig.script));
  const GHSRV_ResponseHead head = Sized(200, 0);
  EXPECT_EQ(ghsrv_request_respond(rig.got[0], &head, 1, nullptr),
      GHSRV_ERR_CANCELLED);

  Clear h1;
  h1.Start();
  h1.Send("GET / HTTP/1.1\r\nHost: h\r\n\r\n");
  h1.Run();
  h1.Call([&] { h1.wrapped.on_tls_renegotiation(h1.conn, h1.d); });
  h1.Run();
  EXPECT_FALSE(h1.Ended());
  EXPECT_EQ(gcu_atomic_size_load(&h1.internal), 0u);
}

// The GOAWAY of a connection error reaches the peer whatever it goes on
// sending: the close is in stages, what arrives being read and discarded, not
// one that resets the connection with that unread.
TEST(H2Socket, AGoawayIsNotLostToAReset) {
  Clear rig;
  rig.Start();
  rig.Send(kPriorKnowledge);
  rig.Run();
  // More than one read of it, and less than a staged close will discard.
  rig.Send(h2rig::Data(0, "x") + Pattern(40000));
  rig.Run();
  h2rig::Reader wire;
  wire.Add(rig.Received());
  EXPECT_EQ(wire.goaway(), GHTTP_H2_PROTOCOL_ERROR);
  EXPECT_TRUE(gnio_script_peer_saw_fin(rig.script));
  EXPECT_FALSE(gnio_script_closed_abortively(rig.script))
      << "[check: h2-goaway-reset]";
}

// So does that of an error that comes once the stream it is on is answered and
// gone: here a header block goes on that began while the stream was open.
TEST(H2Socket, AnErrorOnAStreamAnsweredMeanwhileIsToldToo) {
  Clear rig;
  rig.on_request = [&](GHSRV_Request * r) { rig.got.push_back(r); };
  rig.Start();
  rig.Send(Preface() + SettingsAck() + Headers(1, h2rig::Post(), false) +
      h2rig::Data(1, "x", true) + Headers(1, {{"x-a", "1"}}, true, false));
  rig.Run();
  ASSERT_EQ(rig.got.size(), 1u);
  const GHSRV_ResponseHead head = Sized(200, 0);
  rig.Call([&] {
    EXPECT_EQ(ghsrv_request_respond(rig.got[0], &head, 1, nullptr), GHSRV_OK);
  });
  rig.Run();
  ASSERT_FALSE(rig.Ended());
  rig.Send(h2rig::MakeFrame(
      GHTTP_H2_CONTINUATION, GHTTP_H2_FLAG_END_HEADERS, 1, ""));
  rig.Run();
  h2rig::Reader wire;
  wire.Add(rig.Received());
  EXPECT_EQ(wire.Sections(1).size(), 1u);
  EXPECT_EQ(wire.goaway(), GHTTP_H2_STREAM_CLOSED);
  EXPECT_TRUE(gnio_script_peer_saw_fin(rig.script));
  EXPECT_FALSE(gnio_script_closed_abortively(rig.script));
}

// A stopping server tells an HTTP/2 client twice (RFC 9113 section 6.8):
// first that no more will be taken, then which were; what was taken is
// answered whole.
TEST(H2Socket, AStopIsTwoGoawaysAndTheAcceptedAnswered) {
  Clear rig;
  rig.on_request = [&](GHSRV_Request * r) { rig.got.push_back(r); };
  rig.drain_at = kStart + 5000;
  rig.Start();
  rig.Send(kPriorKnowledge);
  rig.Run();
  ASSERT_EQ(rig.got.size(), 1u);
  rig.Call([&] { rig.wrapped.on_stop(rig.conn, rig.d); });
  rig.Run();
  h2rig::Reader first;
  first.Add(rig.Received());
  EXPECT_EQ(first.goaway(), GHTTP_H2_NO_ERROR);
  EXPECT_EQ(first.goaway_last(), 0x7FFFFFFF) << "[check: h2-stop-untold]";
  ASSERT_EQ(first.Of(GHTTP_H2_PING).size(), 1u);
  rig.Send(h2rig::Ping(first.Of(GHTTP_H2_PING)[0].payload, true));
  rig.Run();
  rig.Answer(rig.got[0], "whole");
  rig.Spin();
  rig.Run();
  h2rig::Reader all;
  all.Add(rig.Received());
  EXPECT_EQ(all.goaway_last(), 1);
  std::string content;
  for (const h2rig::Frame & f : all.Of(GHTTP_H2_DATA, 1)) {
    content += f.payload;
  }
  EXPECT_EQ(content, "whole");
  EXPECT_TRUE(gnio_script_peer_saw_fin(rig.script));
  EXPECT_FALSE(gnio_script_closed_abortively(rig.script));
}

// The bounds together on one connection (RFC 9113 sections 5.2 and 6.9): a
// hundred streams, the first an upload nobody reads, the second a response
// held by a window of zero, and the other ninety-eight complete.
TEST(H2Socket, AHundredStreamsWithAnUnreadUploadAndAZeroWindowAreServed) {
  Clear rig;
  // Every one of the hundred is open at once before any is answered.
  std::vector<GHSRV_Request *> open;
  rig.on_request = [&](GHSRV_Request * r) { open.push_back(r); };
  rig.Start();
  std::string out = h2rig::Preface({{GHTTP_H2_SETTINGS_INITIAL_WINDOW_SIZE, 0}}) +
      SettingsAck() + h2rig::WindowUpdate(0, 1u << 24) +
      Headers(1, h2rig::Post(), false) +
      h2rig::DataFrames(1, std::string(30000, 'u'));
  for (uint32_t id = 3; id <= 199; id += 2) {
    out += h2rig::Headers(id, h2rig::Get());
    if (id != 3) {
      out += h2rig::WindowUpdate(id, 100);
    }
  }
  rig.Send(out);
  rig.Run();
  ASSERT_EQ(open.size(), size_t{100}) << "[check: h2-hundred-streams-composed]";
  // The first, the upload, is never read nor answered.
  for (size_t i = 1; i < open.size(); i++) {
    rig.Answer(open[i], "ok");
    ghsrv_request_release(open[i]);
  }
  rig.Run();
  h2rig::Reader wire;
  wire.Add(rig.Received());
  EXPECT_LT(wire.goaway(), 0);
  EXPECT_TRUE(wire.Sections(1).empty()) << "the upload is not answered";
  ASSERT_FALSE(wire.Sections(3).empty()) << "the held stream's head is sent";
  EXPECT_TRUE(wire.Of(GHTTP_H2_DATA, 3).empty()) << "its window is zero";
  for (uint32_t id = 5; id <= 199; id += 2) {
    ASSERT_FALSE(wire.Sections(id).empty()) << id;
    EXPECT_EQ(wire.Sections(id)[0][0].second, "200") << id;
    std::string content;
    bool ended = false;
    for (const h2rig::Frame & f : wire.Of(GHTTP_H2_DATA, id)) {
      content += f.payload;
      ended = (f.flags & GHTTP_H2_FLAG_END_STREAM) != 0;
    }
    EXPECT_EQ(content, "ok") << id;
    EXPECT_TRUE(ended) << id;
  }
  ghsrv_request_release(open[0]);
}

// Every position the octets can leave the preface at, and every way they can
// arrive: what the HTTP/1.1 session is handed is the request, every octet of
// it once, so its answer is the one the whole request gets. On a listener of
// HTTP/2 alone, none of them is answered at all.
TEST(H2Socket, EveryPlaceTheOctetsLeaveThePrefaceAtIsReplayedWhole) {
  const std::string tail = "Host: h\r\n\r\n";
  const std::vector<std::string> requests = {
      "GET / HTTP/1.1\r\n" + tail,          // differs at octet 0
      "POST / HTTP/1.1\r\nContent-Length: 0\r\n" + tail,  // 1
      "PUT / HTTP/1.1\r\nContent-Length: 0\r\n" + tail,   // 1
      "PRIORITY / HTTP/1.1\r\n" + tail,     // 3
      "PRI / HTTP/1.1\r\n" + tail,          // 4
      "PRI * HTTP/1.1\r\n" + tail,          // 11
      "PRI * HTTP/2.1\r\n" + tail,          // 13
      "PRI * HTTP/2.0\r\n" + tail,          // 16
      "PRI * HTTP/2.0\r\n\r\nSX\r\n\r\n",   // 18
      "PRI * HTTP/2.0\r\n\r\nSM\r\n\rX",     // 23
  };
  int answered = 0;
  for (const std::string & request : requests) {
    Clear whole;
    whole.Start();
    whole.Send(request);
    whole.Run();
    const std::string expected = whole.Received();
    answered += !expected.empty();
    for (size_t size : {size_t{1}, size_t{2}, size_t{7}, size_t{24},
             request.size()}) {
      SCOPED_TRACE(request.substr(0, 20) + " pieces of " +
          std::to_string(size));
      Clear rig;
      rig.Start();
      rig.Pieces(request, size);
      EXPECT_EQ(rig.Received(), expected) << "[check: h2-sniff-replay-table]";
      EXPECT_EQ(gcu_atomic_size_load(&rig.internal), 0u);
    }
    Clear h2only(GHSRV_PROTOCOL_HTTP2);
    h2only.Start();
    h2only.Pieces(request, 7);
    EXPECT_EQ(h2only.Received(), "") << request;
  }
  EXPECT_GE(answered, 5) << "the table compares answers, not silences";
}

// The peer's end of stream before the decision is made: what has come of the
// preface is HTTP/1.1's to answer for, at every cut, exactly as a listener
// that takes HTTP/1.1 alone answers the same octets.
TEST(H2Socket, AnEndBeforeTheDecisionIsHttp1sAtEveryCut) {
  int answered = 0;
  for (size_t cut : {size_t{1}, size_t{2}, size_t{12}, size_t{23}}) {
    SCOPED_TRACE(cut);
    Clear plain(GHSRV_PROTOCOL_HTTP1);
    plain.Start();
    plain.Send(kPriorKnowledge.substr(0, cut));
    plain.Run();
    ASSERT_EQ(gnio_script_fin(plain.script), GNIO_OK);
    plain.Run();
    Clear rig;
    rig.Start();
    rig.Send(kPriorKnowledge.substr(0, cut));
    rig.Run();
    ASSERT_EQ(gnio_script_fin(rig.script), GNIO_OK);
    rig.Run();
    EXPECT_EQ(rig.Received(), plain.Received())
        << "[check: h2-sniff-eof-uncaught]";
    answered += !plain.Received().empty();
    EXPECT_EQ(gcu_atomic_size_load(&rig.internal), 0u);
  }
  EXPECT_GE(answered, 1) << "the comparison is of answers, not silences";
}

// What arrives after the session standing by has answered 408 and ended the
// connection is discarded by net, not told to the driver, so no HTTP/2 session
// is made for it and nothing is answered to it.
TEST(H2Socket, OctetsAfterTheHeadTimedOutAreNotSniffed) {
  // The peer reads nothing yet, so the 408 is still waiting to be written when
  // the octets that would complete the preface arrive.
  Clear rig(GHSRV_PROTOCOL_HTTP1 | GHSRV_PROTOCOL_HTTP2, 0);
  rig.Start();
  rig.Send("PRI * ");
  rig.Run();
  rig.Advance(rig.timeouts.h1_head_ms);
  rig.Run();
  rig.Send(kPriorKnowledge.substr(6));
  rig.Run();
  ASSERT_EQ(gnio_script_peer_read(rig.script, GNIO_SCRIPT_UNLIMITED), GNIO_OK);
  rig.Run();
  const std::string got = rig.Received();
  EXPECT_EQ(got.find("HTTP/1.1 408 "), 0u);
  EXPECT_EQ(got.rfind("HTTP/1."), 0u) << "one answer only";
  EXPECT_EQ(got.find(std::string("\0\0", 2)), std::string::npos)
      << "an HTTP/2 session would have written its SETTINGS frame";
  EXPECT_EQ(gcu_atomic_size_load(&rig.internal), 0u);
}

// A stop that arrives while the protocol is still being decided is heard by
// whichever session ends up owning the connection, at every point the preface
// can be cut, on a listener of both protocols and on one of HTTP/2 alone: the
// connection is told, or closed, and does not outlive the drain.
TEST(H2Socket, AStopWhileTheDecisionIsPendingIsHeld) {
  for (unsigned protocols :
      {GHSRV_PROTOCOL_HTTP1 | GHSRV_PROTOCOL_HTTP2, GHSRV_PROTOCOL_HTTP2}) {
    for (size_t cut : {size_t{0}, size_t{1}, size_t{12}, size_t{23}}) {
      SCOPED_TRACE(std::to_string(protocols) + " cut " + std::to_string(cut));
      Clear rig(protocols);
      rig.drain_at = kStart + 5000;
      rig.Start();
      if (cut > 0) {
        rig.Send(kPriorKnowledge.substr(0, cut));
        rig.Run();
      }
      rig.Call([&] { rig.wrapped.on_stop(rig.conn, rig.d); });
      rig.Run();
      // Closed by this end: an idle connection, or one with no protocol yet
      // that nothing was said on, is closed at once; the close is staged, so
      // the peer sees the end and the connection ends after it answers.
      auto closed = [&] {
        return rig.Ended() || gnio_script_peer_saw_fin(rig.script);
      };
      if (!closed()) {
        rig.Send(kPriorKnowledge.substr(cut));
        rig.Run();
      }
      if (!closed()) {
        h2rig::Reader wire;
        wire.Add(rig.Received());
        EXPECT_EQ(wire.goaway(), GHTTP_H2_NO_ERROR)
            << "[check: h2-stop-lost-while-sniffing]";
        rig.Advance(6000);
        rig.Run();
      }
      EXPECT_TRUE(closed()) << "[check: h2-stop-outlived]";
      EXPECT_EQ(gcu_atomic_size_load(&rig.internal), 0u);
    }
  }
}

// Every allocation of an HTTP/2 connection with three streams at once,
// refused in turn: nothing leaks, the connection ends, nothing is answered
// 500, and a stream that is not answered whole was told, by a reset or a
// GOAWAY, unless the connection was given up for want of memory.
TEST(H2Socket, EveryAllocationRefusedInTurnLeaksNothing) {
  bool complete = false;
  int answered = 0;
  long n = 0;
  for (; n < 3000 && !complete; n++) {
    counting_allocator::Counting counting;
    {
      Clear rig;
      rig.allocator = &counting.allocator;
      counting.fail_at = n;
      rig.on_request = [&](GHSRV_Request * r) {
        GHSRV_ResponseHead h = Sized(200, 2);
        if (ghsrv_request_respond(r, &h, 0, nullptr) == GHSRV_OK) {
          (void)ghsrv_request_write(r, "ok", 2, 1, nullptr);
        }
        ghsrv_request_release(r);
      };
      rig.Start(true);
      if (rig.d != nullptr) {
        h2rig::Fields post = h2rig::Post();
        rig.Send(Preface() + SettingsAck() + Headers(1, post, false) +
            h2rig::Data(1, "ab", true) + Headers(3, h2rig::Get()) +
            Headers(5, h2rig::Get()));
        rig.Run();
        (void)gnio_script_fin(rig.script);
        rig.Run();
        rig.Advance(rig.timeouts.linger_ms + 10000);
        rig.Run();
        h2rig::Reader wire;
        wire.Add(rig.Received());
        int whole = 0;
        for (uint32_t stream : {1u, 3u, 5u}) {
          const std::vector<h2rig::Fields> s = wire.Sections(stream);
          if (!s.empty() && !s[0].empty()) {
            EXPECT_NE(s[0][0].second, "500")
                << "refusing allocation " << n << ", stream " << stream;
          }
          std::string body;
          bool ended = false;
          for (const h2rig::Frame & f : wire.Of(GHTTP_H2_DATA, stream)) {
            body += f.payload;
            ended = ended || (f.flags & GHTTP_H2_FLAG_END_STREAM) != 0;
          }
          if (!s.empty() && ended && body == "ok") {
            whole++;
            continue;
          }
          EXPECT_TRUE(wire.reset(stream) >= 0 || wire.goaway() >= 0 ||
              rig.end_reason == GNIO_END_OOM)
              << "refusing allocation " << n << ": stream " << stream
              << " was left unsaid, end " << rig.end_reason;
        }
        answered += whole == 3;
        EXPECT_TRUE(rig.Ended()) << "refusing allocation " << n;
      }
      complete = counting.fail_at.load() >= 0;
      counting.fail_at = -1;
    }
    EXPECT_EQ(counting.allocations.load(), counting.frees.load())
        << "refusing allocation " << n << " [check: h2-sweep-balance]";
  }
  EXPECT_TRUE(complete) << "stopped at " << n;
  EXPECT_GE(answered, 1) << "no run answered every request";
}
