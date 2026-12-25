/*
 * SPDX-License-Identifier: LGPL-3.0-only
 *
 * Copyright (C) 2026 Corey Pennycuff
 *
 * This file is part of Ghoti.io HTTP Server.
 *
 * Ghoti.io HTTP Server is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Lesser General Public License version 3 as
 * published by the Free Software Foundation.
 *
 * Ghoti.io HTTP Server is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
 * FITNESS FOR A PARTICULAR PURPOSE.  See the GNU Lesser General Public License
 * for more details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

/**
 * @file
 *
 * The WebSocket calls and the client-certificate call, from a fiber.
 */

#include "../fiber_rig.h"

namespace {

using namespace fiberrig;
using loopback::Client;

#if GHSRV_FIBER_SUPPORTED

struct Seen {
  std::atomic<int> closes{0};
  std::atomic<int> after{0};     // reads after the CLOSE that said canceled
  std::atomic<int> released{0};
  std::atomic<unsigned> status{0};
  std::atomic<bool> left{false};
};

void Release(void * data, void * user) {
  std::free(data);
  (*static_cast<std::atomic<int> *>(user))++;
}

// An echo written as straight-line code: accept, then read and send until the
// CLOSE.
void Echo(const GHSRV_FiberEnv & env, GHSRV_Request * r, Seen & seen) {
  GHSRV_FiberWake why;
  unsigned status = 0;
  const auto by = [] { return ghsrv_fiber_deadline_in(10000); };
  EXPECT_EQ(ghsrv_fiber_ws_accept(&env, r, nullptr, by(), &status, &why),
      GHSRV_OK);
  EXPECT_EQ(why, GHSRV_FIBER_READY) << "[check: fiber-ws-accepted]";
  seen.status = status;
  for (;;) {
    GHSRV_WsEvent ev;
    const GHSRV_Result got =
        ghsrv_fiber_ws_read(&env, r, by(), &ev, &why);
    if (got != GHSRV_OK || why != GHSRV_FIBER_READY) {
      ADD_FAILURE() << "read " << got << " " << why;
      return;
    }
    if (ev.type == GHSRV_WS_EV_CLOSE) {
      seen.closes++;
      break;
    }
    const std::string data(reinterpret_cast<const char *>(ev.data), ev.len);
    if (data == "close me") {
      EXPECT_EQ(ghsrv_fiber_ws_close(&env, r, 1000, "bye", 3, by(), &why),
          GHSRV_OK);
      continue;
    }
    EXPECT_EQ(ghsrv_fiber_ws_ping(&env, r, "p", 1, by(), &why), GHSRV_OK);
    EXPECT_EQ(ghsrv_fiber_ws_send(&env, r, ev.binary, data.data(),
                  data.size(), true, by(), &why),
        GHSRV_OK);
    char * copy = static_cast<char *>(std::malloc(4));
    std::memcpy(copy, "more", 4);
    EXPECT_EQ(ghsrv_fiber_ws_send_handover(&env, r, false, copy, 4, true,
                  Release, &seen.released, by(), &why),
        GHSRV_OK);
  }
  GHSRV_WsEvent ev;
  // The one CLOSE has been delivered: a read after it waits for nothing.
  if (ghsrv_fiber_ws_read(&env, r, ghsrv_fiber_deadline_in(500), &ev, &why) ==
          GHSRV_ERR_CANCELLED &&
      why == GHSRV_FIBER_READY) {
    seen.after++;
  }
}

std::vector<std::string> Messages(const std::vector<wsrig::Frame> & frames) {
  std::vector<std::string> out;
  for (const wsrig::Frame & f : frames) {
    if (f.opcode == 1 || f.opcode == 2) {
      out.push_back(f.payload);
    }
  }
  return out;
}

template <typename Link>
void H2Echo(const GHSRV_ListenerConfig * listener) {
  FiberServer s;
  Seen seen;
  s.srv.websocket.upgrade = [](GHSRV_Request * r, void * u) {
    auto * both = static_cast<std::pair<FiberServer *, Seen *> *>(u);
    FiberServer * server = both->first;
    Seen * out = both->second;
    server->Go([server, out, r] {
      Echo(server->env, r, *out);
      ghsrv_request_release(r);
    });
  };
  std::pair<FiberServer *, Seen *> both{&s, &seen};
  s.srv.websocket.user = &both;
  s.Start(listener);
  {
    wssock::H2<Link> h;
    ASSERT_TRUE(h.Start(s.srv.port));
    ASSERT_EQ(h.OpenTunnel(1), "200");
    ASSERT_TRUE(h.SendWs(1, wsrig::text("hello")));
    ASSERT_TRUE(h.Pump([&] { return Messages(h.Frames(1)).size() >= 2; }))
        << "[check: fiber-ws-echo]";
    EXPECT_EQ(Messages(h.Frames(1)),
        (std::vector<std::string>{"hello", "more"}));
    ASSERT_TRUE(h.SendWs(1, wsrig::text("close me")));
    ASSERT_TRUE(h.Pump([&] {
      auto f = h.Frames(1);
      return !f.empty() && f.back().opcode == 8;
    }));
    ASSERT_TRUE(h.SendWs(1, wsrig::close_frame(1000)));
    EXPECT_TRUE(s.Idle()) << "[check: fiber-ws-ended]";
  }
  EXPECT_EQ(seen.status.load(), 200u);
  EXPECT_EQ(seen.closes.load(), 1);
  EXPECT_EQ(seen.after.load(), 1) << "[check: fiber-ws-after-close]";
  EXPECT_EQ(seen.released.load(), 1);
  s.Destroy();
}

TEST(FiberWs, AnEchoIsStraightLineCodeOverHttp2) {
  H2Echo<wssock::PlainLink>(nullptr);
}

TEST(FiberWs, AnEchoIsStraightLineCodeOverHttp2AndTls) {
  tls_loopback::ServerTls tls;
  GHSRV_ListenerConfig listener;
  ghsrv_listener_config_default(&listener);
  listener.tls = &tls.settings;
  H2Echo<wssock::TlsLink>(&listener);
}

// Over HTTP/1.1, where a read is left at its deadline and taken up again, and
// a reset wakes the parked one.
TEST(FiberWs, AReadLeftAtItsDeadlineIsTakenUpAgainOverHttp1) {
  FiberServer s;
  Seen seen;
  std::string message;
  std::atomic<int> ended{0};
  s.srv.websocket.upgrade = [](GHSRV_Request * r, void * u) {
    auto * run = static_cast<std::function<void(GHSRV_Request *)> *>(u);
    (*run)(r);
  };
  std::function<void(GHSRV_Request *)> run = [&](GHSRV_Request * r) {
    s.Go([&, r] {
      GHSRV_FiberWake why;
      GHSRV_WsEvent ev;
      EXPECT_EQ(ghsrv_fiber_ws_accept(&s.env, r, nullptr,
                    ghsrv_fiber_deadline_in(10000), nullptr, &why),
          GHSRV_OK);
      EXPECT_EQ(ghsrv_fiber_ws_read(
                    &s.env, r, ghsrv_fiber_deadline_in(20), &ev, &why),
          GHSRV_OK);
      EXPECT_EQ(why, GHSRV_FIBER_DEADLINE);
      EXPECT_EQ(ev.type, GHSRV_WS_EV_NONE);
      EXPECT_EQ(ghsrv_ws_read(r,
                    [](GHSRV_Request *, GHSRV_Result, const GHSRV_WsEvent *,
                        void *) {},
                    nullptr, nullptr),
          GHSRV_ERR_INVALID) << "[check: fiber-ws-read-held]";
      seen.left = true;
      EXPECT_EQ(ghsrv_fiber_sleep(
                    &s.env, r, ghsrv_fiber_deadline_in(100), &why),
          GHSRV_OK);
      EXPECT_EQ(ghsrv_fiber_ws_read(
                    &s.env, r, ghsrv_fiber_deadline_in(5000), &ev, &why),
          GHSRV_OK);
      if (ev.type == GHSRV_WS_EV_MESSAGE) {
        message.assign(reinterpret_cast<const char *>(ev.data), ev.len);
      }
      seen.left = false;
      // Parked here when the client goes.
      const GHSRV_Result got = ghsrv_fiber_ws_read(
          &s.env, r, GHSRV_FIBER_NO_DEADLINE, &ev, &why);
      if (got == GHSRV_ERR_CANCELLED || ev.type == GHSRV_WS_EV_CLOSE) {
        ended++;
      }
      ghsrv_request_release(r);
    });
  };
  s.srv.websocket.user = &run;
  s.Start();
  Client c;
  ASSERT_TRUE(c.Connect(s.srv.port));
  ASSERT_TRUE(c.Send(wssock::Handshake()));
  ASSERT_TRUE(c.ReadUntil(wssock::HeadIn));
  ASSERT_TRUE(wssock::WaitFor([&] { return seen.left.load(); }));
  ASSERT_TRUE(c.Send(wsrig::text("late")));
  ASSERT_TRUE(wssock::WaitFor([&] { return !seen.left.load(); }));
  std::this_thread::sleep_for(std::chrono::milliseconds(20));
  c.Close();
  EXPECT_TRUE(s.Idle()) << "[check: fiber-ws-reset-wakes]";
  EXPECT_EQ(message, "late") << "[check: fiber-ws-read-kept]";
  EXPECT_EQ(ended.load(), 1);
  s.Destroy();
}

// Runs @p body on a fiber for each WebSocket request, on the connection's loop
// or on @p other.
struct WsServer {
  FiberServer s;
  OtherLoop * other = nullptr;
  std::function<void(const GHSRV_FiberEnv &, GHSRV_Request *)> body;

  void Start() {
    s.srv.websocket.upgrade = [](GHSRV_Request * r, void * u) {
      WsServer * self = static_cast<WsServer *>(u);
      if (self->other != nullptr) {
        self->other->Go([self, r] {
          self->body(self->other->env, r);
          ghsrv_request_release(r);
        });
        return;
      }
      self->s.Go([self, r] {
        self->body(self->s.env, r);
        ghsrv_request_release(r);
      });
    };
    s.srv.websocket.user = this;
    s.Start();
  }
};

void Accept(const GHSRV_FiberEnv & env, GHSRV_Request * r) {
  GHSRV_FiberWake why;
  EXPECT_EQ(ghsrv_fiber_ws_accept(
                &env, r, nullptr, ghsrv_fiber_deadline_in(5000), nullptr, &why),
      GHSRV_OK);
  EXPECT_EQ(why, GHSRV_FIBER_READY);
}

// A read that ends at its deadline and stays the request's.
void Leave(const GHSRV_FiberEnv & env, GHSRV_Request * r) {
  GHSRV_FiberWake why;
  GHSRV_WsEvent ev;
  EXPECT_EQ(ghsrv_fiber_ws_read(
                &env, r, ghsrv_fiber_deadline_in(20), &ev, &why),
      GHSRV_OK);
  EXPECT_EQ(why, GHSRV_FIBER_DEADLINE);
}

void Sleep(const GHSRV_FiberEnv & env, GHSRV_Request * r, uint64_t ms) {
  GHSRV_FiberWake why;
  EXPECT_EQ(ghsrv_fiber_sleep(&env, r, ghsrv_fiber_deadline_in(ms), &why),
      GHSRV_OK);
}

// What a fiber sends before it next parks goes ahead of a Close that came with
// the message, as what a callback sends before it returns does: on the
// connection's loop and on another, the message taken as it came and taken
// from a read that had been left.
TEST(FiberWs, AReplyGoesAheadOfTheCloseThatCameWithTheMessage) {
  for (int way = 0; way < 4; way++) {
    SCOPED_TRACE(way);
    const bool late = (way & 1) != 0;
    std::unique_ptr<OtherLoop> other;
    if ((way & 2) != 0) {
      other = std::make_unique<OtherLoop>();
    }
    WsServer w;
    w.other = other.get();
    std::atomic<bool> ready{false};
    std::atomic<bool> sent{false};
    std::atomic<int> replied{-1};
    w.body = [&](const GHSRV_FiberEnv & env, GHSRV_Request * r) {
      Accept(env, r);
      if (late) {
        Leave(env, r);
      }
      ready = true;
      while (late && !sent.load()) {
        Sleep(env, r, 5);
      }
      if (late) {
        Sleep(env, r, 50);
      }
      GHSRV_FiberWake why;
      GHSRV_WsEvent ev;
      EXPECT_EQ(ghsrv_fiber_ws_read(
                    &env, r, ghsrv_fiber_deadline_in(5000), &ev, &why),
          GHSRV_OK);
      EXPECT_EQ(ev.type, GHSRV_WS_EV_MESSAGE);
      EXPECT_EQ(ghsrv_ws_send(r, false, "one", 3, true, nullptr), GHSRV_OK);
      EXPECT_EQ(ghsrv_ws_send(r, false, "two", 3, true, nullptr), GHSRV_OK);
      replied = ghsrv_fiber_ws_send(&env, r, false, ev.data, ev.len, true,
          ghsrv_fiber_deadline_in(5000), &why);
    };
    w.Start();
    Client c;
    ASSERT_TRUE(c.Connect(w.s.srv.port));
    ASSERT_TRUE(c.Send(wssock::Handshake()));
    ASSERT_TRUE(c.ReadUntil(wssock::HeadIn));
    ASSERT_TRUE(wssock::WaitFor([&] { return ready.load(); }));
    ASSERT_TRUE(c.Send(wsrig::text("hi") + wsrig::close_frame(1000)));
    sent = true;
    std::string got;
    for (const wsrig::Frame & f : wssock::FramesAfterHead(c, 4, 3000)) {
      got += std::to_string(f.opcode) + (f.opcode == 1 ? f.payload : "") + " ";
    }
    EXPECT_EQ(got, "1one 1two 1hi 8 ") << "[check: fiber-ws-reply-first]";
    EXPECT_TRUE(w.s.Idle());
    if (other != nullptr) {
      EXPECT_TRUE(other->Idle());
    }
    EXPECT_EQ(replied.load(), GHSRV_OK);
    c.Close();
    w.s.Destroy();
  }
}

// The hold ends when the fiber parks: one that has no more to say and sleeps
// still hears that its client has gone.
TEST(FiberWs, AFiberThatParksAfterAMessageHearsTheClientGo) {
  WsServer w;
  std::atomic<bool> took{false};
  std::atomic<int> slept{-1};
  w.body = [&](const GHSRV_FiberEnv & env, GHSRV_Request * r) {
    Accept(env, r);
    GHSRV_FiberWake why;
    GHSRV_WsEvent ev;
    EXPECT_EQ(ghsrv_fiber_ws_read(
                  &env, r, ghsrv_fiber_deadline_in(5000), &ev, &why),
        GHSRV_OK);
    took = true;
    slept = ghsrv_fiber_sleep(&env, r, ghsrv_fiber_deadline_in(3000), &why);
  };
  w.Start();
  Client c;
  ASSERT_TRUE(c.Connect(w.s.srv.port));
  ASSERT_TRUE(c.Send(wssock::Handshake()));
  ASSERT_TRUE(c.ReadUntil(wssock::HeadIn));
  ASSERT_TRUE(c.Send(wsrig::text("hi")));
  ASSERT_TRUE(wssock::WaitFor([&] { return took.load(); }));
  // A Ping is answered once the engine decodes on.
  ASSERT_TRUE(c.Send(wsrig::ping("p")));
  const std::vector<wsrig::Frame> f = wssock::FramesAfterHead(c, 1, 1500);
  ASSERT_EQ(f.size(), 1u) << "[check: fiber-ws-hold-ends]";
  EXPECT_EQ(f[0].opcode, 10);
  c.Close();
  EXPECT_TRUE(w.s.Idle());
  w.s.Destroy();
}

// The one CLOSE, brought by a read left at its deadline, is there for the next
// read, and nothing after it.
TEST(FiberWs, ACloseInAReadLeftAtItsDeadlineIsKept) {
  WsServer w;
  std::atomic<bool> left{false};
  std::atomic<int> result{-1};
  std::atomic<int> type{-1};
  std::atomic<unsigned> code{0};
  std::atomic<int> after{-1};
  w.body = [&](const GHSRV_FiberEnv & env, GHSRV_Request * r) {
    Accept(env, r);
    Leave(env, r);
    left = true;
    GHSRV_FiberWake why;
    // Ended by the CLOSE, which cancels the request.
    EXPECT_EQ(ghsrv_fiber_sleep(&env, r, ghsrv_fiber_deadline_in(5000), &why),
        GHSRV_ERR_CANCELLED);
    GHSRV_WsEvent ev;
    result = ghsrv_fiber_ws_read(
        &env, r, ghsrv_fiber_deadline_in(1000), &ev, &why);
    type = ev.type;
    code = ev.code;
    after = ghsrv_fiber_ws_read(
        &env, r, ghsrv_fiber_deadline_in(1000), &ev, &why);
  };
  w.Start();
  Client c;
  ASSERT_TRUE(c.Connect(w.s.srv.port));
  ASSERT_TRUE(c.Send(wssock::Handshake()));
  ASSERT_TRUE(c.ReadUntil(wssock::HeadIn));
  ASSERT_TRUE(wssock::WaitFor([&] { return left.load(); }));
  ASSERT_TRUE(c.Send(wsrig::close_frame(4001)));
  EXPECT_TRUE(w.s.Idle());
  EXPECT_EQ(result.load(), GHSRV_OK) << "[check: fiber-ws-close-kept]";
  EXPECT_EQ(type.load(), GHSRV_WS_EV_CLOSE);
  EXPECT_EQ(code.load(), 4001u);
  EXPECT_EQ(after.load(), GHSRV_ERR_CANCELLED);
  c.Close();
  w.s.Destroy();
}

// The `CLOSE` of a client that vanishes is handed to a read that was waiting;
// a fiber with none is told only that the request is canceled.
TEST(FiberWs, AVanishedClientLeavesNoCloseForAFiberThatWasNotReading) {
  WsServer w;
  std::atomic<bool> parked{false};
  std::atomic<int> result{-1};
  w.body = [&](const GHSRV_FiberEnv & env, GHSRV_Request * r) {
    Accept(env, r);
    parked = true;
    GHSRV_FiberWake why;
    EXPECT_EQ(ghsrv_fiber_sleep(&env, r, ghsrv_fiber_deadline_in(5000), &why),
        GHSRV_ERR_CANCELLED);
    GHSRV_WsEvent ev;
    result = ghsrv_fiber_ws_read(
        &env, r, ghsrv_fiber_deadline_in(1000), &ev, &why);
  };
  w.Start();
  Client c;
  ASSERT_TRUE(c.Connect(w.s.srv.port));
  ASSERT_TRUE(c.Send(wssock::Handshake()));
  ASSERT_TRUE(c.ReadUntil(wssock::HeadIn));
  ASSERT_TRUE(wssock::WaitFor([&] { return parked.load(); }));
  c.Close();
  EXPECT_TRUE(w.s.Idle());
  EXPECT_EQ(result.load(), GHSRV_ERR_CANCELLED);
  w.s.Destroy();
}

// A fiber that leaves a read and lets the request go has let go of it: the
// client is told 1011, and its answer is read, whether the read brought a
// message nobody took or nothing.
TEST(FiberWs, LettingGoAfterAReadTimedOutClosesTheWebSocket) {
  for (bool message : {false, true}) {
    SCOPED_TRACE(message);
    counting_allocator::Counting counting;
    {
      WsServer w;
      w.s.srv.config.allocator = &counting.allocator;
      w.s.srv.config.timeouts.ws_close_ms = 60000;
      std::atomic<bool> left{false};
      std::atomic<bool> go{false};
      w.body = [&](const GHSRV_FiberEnv & env, GHSRV_Request * r) {
        Accept(env, r);
        Leave(env, r);
        left = true;
        while (!go.load()) {
          Sleep(env, r, 5);
        }
        Sleep(env, r, 50);
      };
      w.Start();
      Client c;
      ASSERT_TRUE(c.Connect(w.s.srv.port));
      ASSERT_TRUE(c.Send(wssock::Handshake()));
      ASSERT_TRUE(c.ReadUntil(wssock::HeadIn));
      ASSERT_TRUE(wssock::WaitFor([&] { return left.load(); }));
      if (message) {
        ASSERT_TRUE(c.Send(wsrig::text("unread")));
      }
      go = true;
      const std::vector<wsrig::Frame> f =
          wssock::FramesAfterHead(c, 1, 3000);
      EXPECT_EQ(f.size(), 1u) << "[check: fiber-ws-let-go]";
      if (f.size() == 1) {
        EXPECT_EQ(f[0].opcode, 8);
        EXPECT_EQ(f[0].payload.substr(0, 2), "\x03\xf3");
      }
      ASSERT_TRUE(c.Send(wsrig::close_frame(1011)));
      EXPECT_TRUE(c.ReadToEnd(3000));
      EXPECT_TRUE(w.s.Idle());
      c.Close();
      w.s.Destroy();
    }
    EXPECT_EQ(counting.allocations.load(), counting.frees.load())
        << "[check: fiber-ws-untaken-freed]";
  }
}

// An accept left at its deadline takes its course: the handshake is answered
// once the request's content has arrived, and its record goes with it.
TEST(FiberWs, AnAcceptLeftAtItsDeadlineTakesItsCourse) {
  counting_allocator::Counting counting;
  {
    WsServer w;
    w.s.srv.config.allocator = &counting.allocator;
    std::atomic<bool> left{false};
    std::atomic<bool> go{false};
    w.body = [&](const GHSRV_FiberEnv & env, GHSRV_Request * r) {
      GHSRV_FiberWake why;
      unsigned status = 9;
      EXPECT_EQ(ghsrv_fiber_ws_accept(&env, r, nullptr,
                    ghsrv_fiber_deadline_in(20), &status, &why),
          GHSRV_OK);
      EXPECT_EQ(why, GHSRV_FIBER_DEADLINE);
      EXPECT_EQ(status, 0u);
      left = true;
      while (!go.load()) {
        Sleep(env, r, 5);
      }
      EXPECT_EQ(ghsrv_fiber_ws_close(&env, r, 1000, nullptr, 0,
                    ghsrv_fiber_deadline_in(5000), &why),
          GHSRV_OK);
    };
    w.Start();
    Client c;
    ASSERT_TRUE(c.Connect(w.s.srv.port));
    ASSERT_TRUE(c.Send(wssock::Handshake("Content-Length: 4\r\n")));
    ASSERT_TRUE(wssock::WaitFor([&] { return left.load(); }));
    ASSERT_TRUE(c.Send("body"));
    EXPECT_TRUE(c.ReadUntil([](const std::string & g) {
      return g.find(" 101 ") != g.npos && wssock::HeadIn(g);
    }));
    go = true;
    EXPECT_EQ(wssock::FramesAfterHead(c, 1, 5000).size(), 1u);
    EXPECT_TRUE(w.s.Idle());
    c.Close();
    w.s.Destroy();
  }
  EXPECT_EQ(counting.allocations.load(), counting.frees.load())
      << "[check: fiber-ws-accept-left]";
}

// A stream reset under a WebSocket nobody reads: the sleep hears it, one
// begun after it does not park, and the CLOSE is still there to be read.
TEST(FiberWs, ASleepAfterTheStreamIsResetNeverParks) {
  WsServer w;
  std::atomic<int> first{-1};
  std::atomic<int> second{-1};
  std::atomic<int> parks{-1};
  std::atomic<int> read{-1};
  w.body = [&](const GHSRV_FiberEnv & env, GHSRV_Request * r) {
    Accept(env, r);
    GHSRV_FiberWake why;
    first = ghsrv_fiber_sleep(&env, r, ghsrv_fiber_deadline_in(5000), &why);
    const int before = w.s.sched.parks.load();
    second = ghsrv_fiber_sleep(&env, r, GHSRV_FIBER_NO_DEADLINE, &why);
    parks = w.s.sched.parks.load() - before;
    GHSRV_WsEvent ev;
    if (ghsrv_fiber_ws_read(
            &env, r, ghsrv_fiber_deadline_in(5000), &ev, &why) == GHSRV_OK) {
      read = ev.type;
    }
  };
  w.Start();
  wssock::H2<wssock::PlainLink> h;
  ASSERT_TRUE(h.Start(w.s.srv.port));
  ASSERT_EQ(h.OpenTunnel(1), "200");
  ASSERT_TRUE(h.Send(h2rig::Rst(1, 8)));
  EXPECT_TRUE(w.s.Idle());
  EXPECT_EQ(first.load(), GHSRV_ERR_CANCELLED);
  EXPECT_EQ(second.load(), GHSRV_ERR_CANCELLED);
  EXPECT_EQ(parks.load(), 0) << "[check: fiber-ws-sleep-after-reset]";
  EXPECT_EQ(read.load(), GHSRV_WS_EV_CLOSE);
  w.s.Destroy();
}

// The accept and the read of a fiber on a loop that is not the connection's.
TEST(FiberWs, AFiberOnAnotherLoopIsWokenThere) {
  OtherLoop other;
  WsServer w;
  w.other = &other;
  w.body = [&](const GHSRV_FiberEnv & env, GHSRV_Request * r) {
    GHSRV_FiberWake why;
    EXPECT_EQ(ghsrv_fiber_ws_accept(&env, r, nullptr,
                  ghsrv_fiber_deadline_in(3000), nullptr, &why),
        GHSRV_OK);
    EXPECT_EQ(other.sched.foreign_wakes.load(), 0)
        << "[check: fiber-loop-ws-accept]";
    GHSRV_WsEvent ev;
    EXPECT_EQ(ghsrv_fiber_ws_read(
                  &env, r, ghsrv_fiber_deadline_in(3000), &ev, &why),
        GHSRV_OK);
    EXPECT_EQ(other.sched.foreign_wakes.load(), 0)
        << "[check: fiber-loop-ws-read]";
    EXPECT_EQ(ev.type, GHSRV_WS_EV_MESSAGE);
  };
  w.Start();
  Client c;
  ASSERT_TRUE(c.Connect(w.s.srv.port));
  ASSERT_TRUE(c.Send(wssock::Handshake()));
  ASSERT_TRUE(c.ReadUntil(wssock::HeadIn));
  std::this_thread::sleep_for(std::chrono::milliseconds(20));
  ASSERT_TRUE(c.Send(wsrig::text("hi")));
  EXPECT_TRUE(other.Idle());
  c.Close();
  w.s.Destroy();
}

// Every argument of a WebSocket call reaches the wire.
TEST(FiberWs, TheCallsPassWhatTheyAreGiven) {
  WsServer w;
  std::atomic<int> released{0};
  w.body = [&](const GHSRV_FiberEnv & env, GHSRV_Request * r) {
    GHSRV_FiberWake why;
    const uint64_t by = ghsrv_fiber_deadline_in(10000);
    const char * const protocols[] = {"chat"};
    GHSRV_WsOptions options;
    ghsrv_ws_options_default(&options);
    options.subprotocols = protocols;
    options.subprotocol_count = 1;
    EXPECT_EQ(ghsrv_fiber_ws_accept(&env, r, &options, by, nullptr, &why),
        GHSRV_OK);
    EXPECT_EQ(ghsrv_fiber_ws_ping(&env, r, "pp", 2, by, &why), GHSRV_OK);
    EXPECT_EQ(ghsrv_fiber_ws_send(&env, r, true, "BIN", 3, true, by, &why),
        GHSRV_OK);
    char * handed = static_cast<char *>(std::malloc(3));
    std::memcpy(handed, "HAN", 3);
    EXPECT_EQ(ghsrv_fiber_ws_send_handover(&env, r, true, handed, 3, true,
                  Release, &released, by, &why),
        GHSRV_OK);
    EXPECT_EQ(ghsrv_fiber_ws_send(&env, r, false, "a", 1, false, by, &why),
        GHSRV_OK);
    EXPECT_EQ(ghsrv_fiber_ws_send(&env, r, false, "b", 1, true, by, &why),
        GHSRV_OK);
    EXPECT_EQ(ghsrv_fiber_ws_close(&env, r, 4005, "why", 3, by, &why),
        GHSRV_OK);
  };
  w.Start();
  Client c;
  ASSERT_TRUE(c.Connect(w.s.srv.port));
  ASSERT_TRUE(c.Send(wssock::Handshake("Sec-WebSocket-Protocol: chat\r\n")));
  std::vector<wsrig::Frame> frames;
  EXPECT_TRUE(c.ReadUntil([&](const std::string & g) {
    const size_t at = g.find("\r\n\r\n");
    if (at == g.npos) {
      return false;
    }
    frames = wssock::Complete(g.substr(at + 4));
    return !frames.empty() && frames.back().opcode == 8;
  }));
  EXPECT_NE(c.got.substr(0, c.got.find("\r\n\r\n")).find("chat"),
      std::string::npos) << "[check: fiber-ws-accept-options]";
  // Each message as its opcode and its parts put together.
  std::vector<std::pair<int, std::string>> messages;
  std::string ping;
  bool open = false;
  for (const wsrig::Frame & f : frames) {
    if (f.opcode == 9) {
      ping = f.payload;
    } else if (f.opcode <= 2) {
      if (!open) {
        messages.push_back({f.opcode, ""});
      }
      messages.back().second += f.payload;
      open = !f.fin;
    }
  }
  EXPECT_EQ(ping, "pp") << "[check: fiber-ws-ping-content]";
  messages.resize(3);
  EXPECT_EQ(messages[0].second, "BIN");
  EXPECT_EQ(messages[0].first, 2) << "[check: fiber-ws-send-binary]";
  EXPECT_EQ(messages[1].second, "HAN");
  EXPECT_EQ(messages[1].first, 2) << "[check: fiber-ws-handover-binary]";
  EXPECT_EQ(messages[2].first, 1);
  EXPECT_EQ(messages[2].second, "ab") << "[check: fiber-ws-send-parts]";
  if (!frames.empty() && frames.back().opcode == 8) {
    EXPECT_EQ(frames.back().code(), 4005) << "[check: fiber-ws-close-code]";
    EXPECT_EQ(frames.back().payload.substr(2), "why")
        << "[check: fiber-ws-close-reason]";
  }
  EXPECT_TRUE(w.s.Idle());
  c.Close();
  w.s.Destroy();
  EXPECT_EQ(released.load(), 1);
}

// A message handed over in a call left at its deadline is still the
// library's, which releases it once.
TEST(FiberWs, AHandoverLeftAtItsDeadlineIsReleasedOnce) {
  static char content[] = "left";
  WsServer w;
  std::atomic<int> released{0};
  w.body = [&](const GHSRV_FiberEnv & env, GHSRV_Request * r) {
    Accept(env, r);
    GHSRV_FiberWake why;
    EXPECT_EQ(ghsrv_fiber_ws_send_handover(&env, r, false, content, 4, true,
                  [](void *, void * u) {
                    (*static_cast<std::atomic<int> *>(u))++;
                  },
                  &released, 0, &why),
        GHSRV_OK);
    EXPECT_EQ(why, GHSRV_FIBER_DEADLINE);
    EXPECT_EQ(ghsrv_fiber_ws_close(&env, r, 1000, nullptr, 0,
                  ghsrv_fiber_deadline_in(10000), &why),
        GHSRV_OK);
  };
  w.Start();
  Client c;
  ASSERT_TRUE(c.Connect(w.s.srv.port));
  ASSERT_TRUE(c.Send(wssock::Handshake()));
  const std::vector<wsrig::Frame> frames = wssock::FramesAfterHead(c, 2, 5000);
  EXPECT_EQ(frames.size(), 2u);
  if (!frames.empty()) {
    EXPECT_EQ(frames[0].payload, "left");
  }
  EXPECT_TRUE(w.s.Idle());
  c.Close();
  w.s.Destroy();
  EXPECT_EQ(released.load(), 1) << "[check: fiber-ws-handover-left]";
}

// A handshake accepted once a stop has begun: refused, and the client told.
TEST(FiberWs, AnAcceptAfterAStopBeganIsRefused) {
  WsServer w;
  std::atomic<bool> parked{false};
  std::atomic<bool> go{false};
  std::atomic<int> result{-1};
  std::atomic<unsigned> status{0};
  w.body = [&](const GHSRV_FiberEnv & env, GHSRV_Request * r) {
    GHSRV_FiberWake why;
    parked = true;
    while (!go) {
      EXPECT_EQ(ghsrv_fiber_sleep(&env, r, ghsrv_fiber_deadline_in(5), &why),
          GHSRV_OK);
    }
    unsigned sent = 0;
    result = ghsrv_fiber_ws_accept(
        &env, r, nullptr, ghsrv_fiber_deadline_in(10000), &sent, &why);
    status = sent;
  };
  w.Start();
  Client c;
  ASSERT_TRUE(c.Connect(w.s.srv.port));
  ASSERT_TRUE(c.Send(wssock::Handshake()));
  ASSERT_TRUE(wssock::WaitFor([&] { return parked.load(); }));
  ASSERT_EQ(ghsrv_server_stop(w.s.srv.server, 10000), GHSRV_OK);
  // Told on the connection's loop, which a call from it is behind.
  w.s.OnLoop([] {});
  go = true;
  EXPECT_TRUE(c.ReadUntil(wssock::HeadIn));
  EXPECT_NE(c.got.find(" 503 "), std::string::npos)
      << c.got;
  EXPECT_TRUE(w.s.Idle());
  EXPECT_EQ(result.load(), GHSRV_ERR_REFUSED);
  EXPECT_EQ(status.load(), 503u);
  c.Close();
  w.s.Destroy();
}

// A refused handshake is the call's outcome, with the status sent; the call
// for a client certificate is answered through the same wait.
TEST(FiberWs, ARefusalAndAnUnsupportedRequestAreTheCallsOutcomes) {
  FiberServer s;
  Seen seen;
  std::atomic<int> refused{0};
  s.srv.websocket.upgrade = [](GHSRV_Request * r, void * u) {
    auto * run = static_cast<std::function<void(GHSRV_Request *)> *>(u);
    (*run)(r);
  };
  std::function<void(GHSRV_Request *)> run = [&](GHSRV_Request * r) {
    s.Go([&, r] {
      GHSRV_FiberWake why;
      unsigned status = 0;
      EXPECT_EQ(ghsrv_fiber_ws_accept(&s.env, r, nullptr,
                    ghsrv_fiber_deadline_in(10000), &status, &why),
          GHSRV_ERR_REFUSED);
      seen.status = status;
      ghsrv_request_release(r);
    });
  };
  s.srv.websocket.user = &run;
  s.serve = [&](GHSRV_Request * r) {
    GHSRV_FiberWake why;
    EXPECT_EQ(ghsrv_fiber_request_client_auth(&s.env, r,
                  GTLS_CLIENT_AUTH_REQUIRE, ghsrv_fiber_deadline_in(500),
                  &why),
        GHSRV_ERR_UNSUPPORTED) << "[check: fiber-client-auth]";
    EXPECT_EQ(why, GHSRV_FIBER_READY);
    GHSRV_ResponseHead head{};
    head.status = 204;
    EXPECT_EQ(ghsrv_fiber_respond(
                  &s.env, r, &head, 1, ghsrv_fiber_deadline_in(5000), &why),
        GHSRV_OK);
  };
  s.Start();
  Client c;
  ASSERT_TRUE(c.Connect(s.srv.port));
  ASSERT_TRUE(c.Send("GET /a HTTP/1.1\r\nHost: example.com\r\n\r\n"));
  EXPECT_TRUE(c.ReadUntil(
      [](const std::string & g) { return g.find(" 204 ") != g.npos; }));
  Client other;
  ASSERT_TRUE(other.Connect(s.srv.port));
  ASSERT_TRUE(other.Send(
      wssock::Handshake("Origin: http://elsewhere.test\r\n")));
  EXPECT_TRUE(other.ReadUntil(wssock::HeadIn));
  EXPECT_NE(other.got.find(" 403 "), std::string::npos) << other.got;
  EXPECT_TRUE(s.Idle());
  EXPECT_EQ(seen.status.load(), 403u);
  s.Destroy();
}

#else

TEST(FiberWs, NeedsFibers) {
  GTEST_SKIP() << "this platform has no fibers";
}

#endif

}  // namespace

int main(int argc, char ** argv) {
#ifdef _WIN32
  WSADATA wsa;
  WSAStartup(MAKEWORD(2, 2), &wsa);
#endif
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
