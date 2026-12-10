/**
 * @file
 *
 * Stopping a server over real sockets: idle connections closed at once,
 * exchanges under way finished with `Connection: close`, a new head during
 * the drain refused, the drain deadline ending what is left before `net`'s
 * own backstop, and a second stop that changes nothing.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "loopback.h"

#include <atomic>
#include <chrono>
#include <future>
#include <string>
#include <thread>

namespace {

using loopback::Client;
using loopback::HasResponses;
using Clock = std::chrono::steady_clock;

const std::string kGet = "GET / HTTP/1.1\r\nHost: x\r\n\r\n";

long long MsSince(Clock::time_point t) {
  return std::chrono::duration_cast<std::chrono::milliseconds>(
      Clock::now() - t)
      .count();
}

void Answer(GHSRV_Request * r, const std::string & body) {
  GHSRV_ResponseHead h{};
  h.status = 200;
  h.declares_length = 1;
  h.content_length = body.size();
  EXPECT_EQ(ghsrv_request_respond(r, &h, 0, nullptr), GHSRV_OK);
  EXPECT_EQ(ghsrv_request_write(r, body.data(), body.size(), 1, nullptr),
      GHSRV_OK);
}

// Waits until the server has handed the connection on, so a stop that
// follows finds it running and not still in the accept queue.
void WaitForConnection(loopback::Server & srv) {
  for (int i = 0; i < 1000 && srv.Stats().connections == 0; i++) {
    std::this_thread::sleep_for(std::chrono::milliseconds(2));
  }
  ASSERT_EQ(srv.Stats().connections, 1u);
}

// Stops the server and returns once the stop has reached the connections
// of its loop (it runs one): a second, idle, connection on that loop is
// opened first, and the stop closes it with every other at once. A test
// that acts right after ghsrv_server_stop() would otherwise race the stop
// to the connection.
void StopSeen(loopback::Server & srv, uint64_t drain_ms) {
  Client idle;
  const uint64_t before = srv.Stats().connections;
  ASSERT_TRUE(idle.Connect(srv.port));
  for (int i = 0; i < 1000 && srv.Stats().connections <= before; i++) {
    std::this_thread::sleep_for(std::chrono::milliseconds(2));
  }
  ASSERT_EQ(srv.Stats().connections, before + 1);
  ASSERT_EQ(ghsrv_server_stop(srv.server, drain_ms), GHSRV_OK);
  ASSERT_TRUE(idle.ReadToEnd(5000));
}

// A connection between requests is closed at once, cleanly.
TEST(ServerStop, IdleConnectionIsClosedAtOnce) {
  loopback::Server srv;
  srv.Start();
  Client c;
  ASSERT_TRUE(c.Connect(srv.port));
  WaitForConnection(srv);
  const Clock::time_point t0 = Clock::now();
  ASSERT_EQ(ghsrv_server_stop(srv.server, 60000), GHSRV_OK);
  ASSERT_TRUE(c.ReadToEnd(5000));
  EXPECT_TRUE(c.closed);
  EXPECT_EQ(c.got, "");
  EXPECT_LT(MsSince(t0), 2000);
}

// An exchange under way when the stop comes finishes, answered with
// `Connection: close`, and the connection then closes.
TEST(ServerStop, ExchangeUnderWayFinishesWithConnectionClose) {
  loopback::Server srv;
  srv.Start();
  Client c;
  ASSERT_TRUE(c.Connect(srv.port));
  ASSERT_TRUE(c.Send(kGet));
  GHSRV_Request * r = srv.inbox.Take();
  ASSERT_NE(r, nullptr);
  StopSeen(srv, 60000);
  Answer(r, "done");
  ghsrv_request_release(r);
  ASSERT_TRUE(c.ReadToEnd(5000));
  EXPECT_EQ(loopback::CompleteResponses(c.got), 1u);
  EXPECT_NE(c.got.find("\r\nConnection: close\r\n"), std::string::npos);
  EXPECT_NE(c.got.find("\r\n\r\ndone"), std::string::npos);
  srv.StopAndJoin();
  EXPECT_EQ(srv.Stats().net.stopped_at_deadline, 0u);
}

// A head that is still arriving when the stop reaches its connection is
// refused once it is whole: 503 and close (RFC 9110 section 15.6.4), never
// handed to the handler.
//
// The stop reaches a connection on its loop, some time after the call
// returns: a head completed before then is an exchange like any other, so
// the rest is sent only once the stop is seen (StopSeen).
TEST(ServerStop, HeadDuringDrainGets503AndClose) {
  loopback::Server srv;
  srv.Start();
  Client c;
  ASSERT_TRUE(c.Connect(srv.port));
  ASSERT_TRUE(c.Send("GET / HTTP/1.1\r\nHost: x\r\n"));
  WaitForConnection(srv);
  // Let the server read the part sent, so the connection is not idle.
  std::this_thread::sleep_for(std::chrono::milliseconds(100));
  StopSeen(srv, 60000);
  ASSERT_TRUE(c.Send("\r\n"));
  ASSERT_TRUE(c.ReadToEnd(5000));
  EXPECT_EQ(c.got.substr(0, 13), "HTTP/1.1 503 ");
  EXPECT_NE(c.got.find("\r\nConnection: close\r\n"), std::string::npos);
  EXPECT_EQ(srv.inbox.Take(200), nullptr) << "a head during the drain was served";
}

// A request pipelined behind the exchange under way at the stop is never
// read: the response to the first closes the connection.
TEST(ServerStop, PipelinedHeadIsNotServedAfterTheStop) {
  loopback::Server srv;
  srv.Start();
  Client c;
  ASSERT_TRUE(c.Connect(srv.port));
  ASSERT_TRUE(c.Send(kGet));
  GHSRV_Request * r = srv.inbox.Take();
  ASSERT_NE(r, nullptr);
  StopSeen(srv, 60000);
  ASSERT_TRUE(c.Send("GET /second HTTP/1.1\r\nHost: x\r\n\r\n"));
  std::this_thread::sleep_for(std::chrono::milliseconds(100));
  Answer(r, "first");
  ghsrv_request_release(r);
  ASSERT_TRUE(c.ReadToEnd(5000));
  EXPECT_EQ(srv.inbox.Take(200), nullptr) << "a head after the stop was served";
  EXPECT_EQ(loopback::CompleteResponses(c.got), 1u);
  EXPECT_NE(c.got.find("\r\nConnection: close\r\n"), std::string::npos);
}

// A handler that never answers holds nothing past the drain deadline: the
// engine cancels the exchange and closes the connection there, well before
// `net`'s backstop (the deadline plus the linger).
TEST(ServerStop, FinishesAtTheDrainDeadlineWithAHandlerThatNeverResponds) {
  loopback::Server srv;
  srv.Start();
  Client c;
  ASSERT_TRUE(c.Connect(srv.port));
  ASSERT_TRUE(c.Send(kGet));
  GHSRV_Request * r = srv.inbox.Take();
  ASSERT_NE(r, nullptr);
  const uint64_t drain = 300;
  const Clock::time_point t0 = Clock::now();
  ASSERT_EQ(ghsrv_server_stop(srv.server, drain), GHSRV_OK);
  ASSERT_EQ(ghsrv_server_join(srv.server), GHSRV_OK);
  srv.stopped = true;
  const long long took = MsSince(t0);
  EXPECT_GE(took, static_cast<long long>(drain) - 50);
  EXPECT_LT(took, static_cast<long long>(drain + srv.config.timeouts.linger_ms) - 500);
  EXPECT_EQ(srv.Stats().net.stopped_at_deadline, 0u);
  GHSRV_ResponseHead h{};
  h.status = 200;
  EXPECT_EQ(ghsrv_request_respond(r, &h, 1, nullptr), GHSRV_ERR_CANCELLED);
  // Destroy waits for the application's reference, and only for that.
  size_t outstanding = 0;
  ASSERT_EQ(ghsrv_server_destroy(srv.server, &outstanding), GHSRV_ERR_REFUSED);
  EXPECT_EQ(outstanding, 1u);
  ghsrv_request_release(r);
}

// The drain deadline reaches the engine: an exchange that finishes within
// it is answered, not canceled at the stop.
TEST(ServerStop, EngineDrainDeadlineCancelsBeforeNetsBackstop) {
  loopback::Server srv;
  srv.Start();
  Client c;
  ASSERT_TRUE(c.Connect(srv.port));
  ASSERT_TRUE(c.Send(kGet));
  GHSRV_Request * r = srv.inbox.Take();
  ASSERT_NE(r, nullptr);
  ASSERT_EQ(ghsrv_server_stop(srv.server, 2000), GHSRV_OK);
  std::this_thread::sleep_for(std::chrono::milliseconds(200));
  Answer(r, "in time");
  ghsrv_request_release(r);
  ASSERT_TRUE(c.ReadToEnd(5000));
  EXPECT_NE(c.got.find("\r\n\r\nin time"), std::string::npos);
  EXPECT_FALSE(c.reset);
}

// A second stop changes nothing: the first deadline stands, even when the
// second would be later, and even when the second arrives before the
// connection has been told of the first.
TEST(ServerStop, SecondStopKeepsTheEarlierDeadline) {
  loopback::Server srv;
  std::promise<void> both;
  std::shared_future<void> both_done = both.get_future().share();
  GHSRV_Request * parked = nullptr;
  srv.on_request = [&](GHSRV_Request * r) {
    // Holds the connection's loop until both stops are made, so the
    // connection learns of the stop only after the second.
    both_done.wait();
    parked = r;
  };
  srv.Start();
  Client c;
  ASSERT_TRUE(c.Connect(srv.port));
  ASSERT_TRUE(c.Send(kGet));
  // The handler is running (and waiting) once the request is counted.
  for (int i = 0; i < 1000 && srv.Stats().requests == 0; i++) {
    std::this_thread::sleep_for(std::chrono::milliseconds(2));
  }
  ASSERT_EQ(srv.Stats().requests, 1u);
  const Clock::time_point t0 = Clock::now();
  ASSERT_EQ(ghsrv_server_stop(srv.server, 300), GHSRV_OK);
  ASSERT_EQ(ghsrv_server_stop(srv.server, 60000), GHSRV_OK);
  both.set_value();
  ASSERT_EQ(ghsrv_server_join(srv.server), GHSRV_OK);
  srv.stopped = true;
  EXPECT_LT(MsSince(t0), 300 + static_cast<long long>(srv.config.timeouts.linger_ms) - 500);
  EXPECT_EQ(srv.Stats().net.stopped_at_deadline, 0u);
  ASSERT_NE(parked, nullptr);
  ghsrv_request_release(parked);
}

// A drain whose end cannot be told apart from never (UINT64_MAX, a moment
// below it, GHSRV_TIME_MAX) still drains: the idle connection is closed at
// once, the exchange under way is answered with `Connection: close` and its
// connection then closes, and nothing is counted as this library's error.
// Before the deadline was kept within GHSRV_TIME_MAX, the first two became
// "no deadline", which the engine refuses, so no connection drained at all.
TEST(ServerStop, AnEndlessDrainStillDrains) {
  for (uint64_t drain :
      {UINT64_MAX, UINT64_MAX - 1, static_cast<uint64_t>(GHSRV_TIME_MAX)}) {
    SCOPED_TRACE("drain_ms " + std::to_string(drain));
    loopback::Server srv;
    srv.Start();
    Client busy;
    ASSERT_TRUE(busy.Connect(srv.port));
    ASSERT_TRUE(busy.Send(kGet));
    GHSRV_Request * r = srv.inbox.Take();
    ASSERT_NE(r, nullptr);
    Client idle;
    ASSERT_TRUE(idle.Connect(srv.port));
    for (int i = 0; i < 1000 && srv.Stats().connections < 2; i++) {
      std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
    ASSERT_EQ(srv.Stats().connections, 2u);
    ASSERT_EQ(ghsrv_server_stop(srv.server, drain), GHSRV_OK);
    const bool idle_ended = idle.ReadToEnd(5000);
    EXPECT_TRUE(idle_ended && idle.closed && idle.got.empty())
        << "[check: endless-drain-idle-closed] the idle connection was not "
           "closed by the stop: "
        << idle.got;
    Answer(r, "done");
    ghsrv_request_release(r);
    ASSERT_TRUE(busy.ReadToEnd(5000)) << "the busy connection stayed open";
    EXPECT_EQ(loopback::CompleteResponses(busy.got), 1u);
    EXPECT_NE(busy.got.find("\r\nConnection: close\r\n"), std::string::npos)
        << "[check: endless-drain-busy-close] the exchange under way was not "
           "told the connection closes: "
        << busy.got;
    EXPECT_EQ(srv.Stats().internal_errors, 0u)
        << "[check: endless-drain-no-internal-error]";
    srv.StopAndJoin();
  }
}

// A writer on another thread queues writes as fast as they are taken while
// the server stops with no drain time and is destroyed: the exchange is
// cancelled, the connection ends, its loop is destroyed, and calls queued
// to it just before are cancelled with it. Every write the library accepted
// (GHSRV_OK) is reported through its completion, exactly once, by the time
// the server is destroyed. A hundred rounds, since the order of the
// writer's posts and the loop's end differs from one to the next.
TEST(ServerStop, NoAcceptedCallLosesItsCompletionToAStop) {
  for (int round = 0; round < 100; round++) {
    SCOPED_TRACE("round " + std::to_string(round));
    std::atomic<uint64_t> accepted{0};
    std::atomic<uint64_t> completed{0};
    {
      loopback::Server srv;
      srv.Start();
      Client c;
      ASSERT_TRUE(c.Connect(srv.port));
      ASSERT_TRUE(c.Send(kGet));
      GHSRV_Request * r = srv.inbox.Take();
      ASSERT_NE(r, nullptr);
      GHSRV_ResponseHead h{};
      h.status = 200;
      h.declares_length = 1;
      h.content_length = 1u << 30;
      ASSERT_EQ(ghsrv_request_respond(r, &h, 0, nullptr), GHSRV_OK);
      GHSRV_Completion done{};
      done.fn = [](GHSRV_Request *, GHSRV_Result, void * u) {
        (*static_cast<std::atomic<uint64_t> *>(u))++;
      };
      done.user_data = &completed;
      std::atomic<bool> go{false};
      std::thread writer([&] {
        static const char piece[16] = {};
        go = true;
        for (int i = 0; i < 200000; i++) {
          if (ghsrv_request_write(r, piece, sizeof piece, 0, &done) !=
              GHSRV_OK) {
            break;
          }
          accepted++;
        }
      });
      while (!go) {
        std::this_thread::yield();
      }
      std::this_thread::sleep_for(std::chrono::microseconds(50 * (round % 20)));
      srv.StopAndJoin(0);
      writer.join();
      ghsrv_request_release(r);
      // The server is destroyed here, which requires nothing to be held.
    }
    EXPECT_EQ(completed.load(), accepted.load())
        << "[check: no-completion-lost-to-stop] of " << accepted.load()
        << " writes accepted, " << completed.load() << " were reported";
    if (completed.load() != accepted.load()) {
      break;
    }
  }
}

} // namespace

int main(int argc, char ** argv) {
#ifdef _WIN32
  WSADATA wsa;
  WSAStartup(MAKEWORD(2, 2), &wsa);
#endif
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
