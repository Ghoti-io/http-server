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
 * The fit example's WebSocket, its settings from a file, and changing them
 * while it runs.
 */

#include "../../examples/fit_settings.h"
#include "../fit_rig.h"
#include "../needs_fibers.h"

#include <cstring>

namespace {

using namespace fitrig;
using wssock::FramesAfterHead;
using wssock::Handshake;

struct File {
  std::FILE * f = std::tmpfile();
  explicit File(const std::string & text) {
    EXPECT_NE(f, nullptr);
    EXPECT_EQ(std::fwrite(text.data(), 1, text.size(), f), text.size());
    std::rewind(f);
  }
  ~File() {
    std::fclose(f);
  }
};

// The line that was refused; 0 for none.
unsigned long ReadText(const std::string & text, FitSettings * out) {
  File file(text);
  unsigned long line = 0;
  return fit_settings_read(file.f, out, &line) == nullptr ? 0 : line;
}

} // namespace

// ---- The WebSocket -----------------------------------------------------------------

TEST(FitSocket, EachMessageComesBack) {
  NEEDS_FIBERS();
  Site s;
  s.Start();
  Client c;
  ASSERT_TRUE(c.Connect(s.srv->port));
  ASSERT_TRUE(c.Send(Handshake("", "one.test", "/ws?x=1") +
      wsrig::text("hello") + wsrig::binary(std::string("\0\xff", 2)) +
      wsrig::text("") + wsrig::binary("bye")));
  std::vector<wsrig::Frame> got = FramesAfterHead(c, 4);
  ASSERT_EQ(got.size(), 4u) << c.got;
  EXPECT_EQ(got[0].opcode, 1) << "[check: fit-ws-kind]";
  EXPECT_EQ(got[0].payload, "hello") << "[check: fit-ws-echo]";
  EXPECT_EQ(got[1].opcode, 2);
  EXPECT_EQ(got[1].payload, std::string("\0\xff", 2));
  EXPECT_EQ(got[2].payload, "");
  EXPECT_EQ(got[3].opcode, 2);
  EXPECT_EQ(got[3].payload, "bye") << "[check: fit-ws-bye-binary]";
  // The text closes it, and nothing comes back after that.
  ASSERT_TRUE(c.Send(wsrig::text("bye") + wsrig::text("late")));
  got = FramesAfterHead(c, 5);
  ASSERT_EQ(got.size(), 5u);
  EXPECT_EQ(got[4].opcode, 8) << "[check: fit-ws-close]";
  EXPECT_EQ(got[4].payload, "\x03\xe8" "bye");
  ASSERT_TRUE(c.Send(wsrig::close_frame(1000)));
  EXPECT_TRUE(c.ReadToEnd());
  EXPECT_EQ(FramesAfterHead(c, 5).size(), 5u);
  EXPECT_TRUE(WaitFor([&] { return s.Fibers() == 0; }));
  const std::vector<std::string> lines = s.Lines("request");
  ASSERT_EQ(lines.size(), 1u);
  EXPECT_NE(lines[0].find(" route=\"/ws\" "), std::string::npos)
      << "[check: fit-ws-label]" << lines[0];
}

TEST(FitSocket, HowItEnds) {
  NEEDS_FIBERS();
  Site s;
  s.Start();
  const auto open = [&](Client & c) {
    ASSERT_TRUE(c.Connect(s.srv->port));
    ASSERT_TRUE(
        c.Send(Handshake("", "one.test", "/ws") + wsrig::text("x")));
    ASSERT_EQ(FramesAfterHead(c, 1).size(), 1u);
    EXPECT_EQ(s.Fibers(), 1u);
  };
  {
    SCOPED_TRACE("the client closes it");
    Client c;
    open(c);
    ASSERT_TRUE(c.Send(wsrig::close_frame(1000)));
    EXPECT_TRUE(c.ReadToEnd());
    EXPECT_TRUE(WaitFor([&] { return s.Fibers() == 0; }))
        << "[check: fit-ws-closed]";
  }
  {
    SCOPED_TRACE("the client is gone");
    Client c;
    open(c);
    // A client gone before the fiber reads again ends it with no `CLOSE`.
    // This is the other way, so the fiber is given time to be reading.
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    c.Close();
    EXPECT_TRUE(WaitFor([&] { return s.Fibers() == 0; }))
        << "[check: fit-ws-gone]";
  }
  {
    SCOPED_TRACE("the server stops");
    Client c;
    open(c);
    std::thread stop([&] { s.Stop(10000); });
    const std::vector<wsrig::Frame> got = FramesAfterHead(c, 2);
    EXPECT_EQ(got.size(), 2u);
    if (got.size() == 2) {
      EXPECT_EQ(got[1].opcode, 8);
      EXPECT_EQ(got[1].payload.substr(0, 2), "\x03\xe9") << "1001";
    }
    EXPECT_TRUE(c.Send(wsrig::close_frame(1001)));
    EXPECT_TRUE(c.ReadToEnd());
    stop.join();
    EXPECT_EQ(s.Fibers(), 0u);
  }
}

TEST(FitSocket, WhoMayHaveOne) {
  NEEDS_FIBERS();
  Site s;
  s.config.fibers_max = 1;
  s.Start();
  const auto status = [&](const std::string & text) {
    Client c;
    EXPECT_TRUE(c.Connect(s.srv->port));
    EXPECT_TRUE(c.Send(text));
    EXPECT_TRUE(c.ReadUntil(wssock::HeadIn));
    return c.got.substr(9, 3);
  };
  EXPECT_EQ(status(Handshake("", "one.test", "/wss")), "404")
      << "[check: fit-ws-path]";
  EXPECT_EQ(status(Handshake("Origin: http://two.test\r\n", "one.test", "/ws")),
      "403")
      << "[check: fit-ws-origin]";
  ASSERT_TRUE(WaitFor([&] { return s.Fibers() == 0; }));
  Client held;
  ASSERT_TRUE(held.Connect(s.srv->port));
  ASSERT_TRUE(held.Send(
      Handshake("Origin: http://one.test\r\n", "one.test", "/ws")));
  ASSERT_TRUE(held.ReadUntil(wssock::HeadIn));
  EXPECT_EQ(held.got.substr(9, 3), "101");
  EXPECT_EQ(status(Handshake("", "one.test", "/ws")), "503")
      << "[check: fit-ws-cap]";
}

// A client that says nothing for as long as it may is closed, and its fiber is
// another's.
TEST(FitSocket, OneThatSaysNothing) {
  NEEDS_FIBERS();
  Site s;
  s.config.request_deadline_ms = 300; // in place of the example's minutes
  s.Start();
  Client c;
  ASSERT_TRUE(c.Connect(s.srv->port));
  ASSERT_TRUE(c.Send(Handshake("", "one.test", "/ws")));
  ASSERT_TRUE(c.ReadUntil(wssock::HeadIn));
  EXPECT_EQ(c.got.substr(9, 3), "101");
  const auto frames = FramesAfterHead(c, 1);
  ASSERT_EQ(frames.size(), 1u) << "[check: fit-ws-quiet]";
  EXPECT_EQ(frames[0].opcode, 8);
  EXPECT_EQ(frames[0].code(), 1000);
  EXPECT_TRUE(WaitFor([&] { return s.Fibers() == 0; }));
}

// ---- Settings ---------------------------------------------------------------------

TEST(FitSettings, AFile) {
  FitSettings s;
  ASSERT_EQ(ReadText("# all of it\n\n  h1_idle_ms   1234  # so\r\n"
                     "body_max_bytes\t99\nnet.max_connections 7\n"
                     "net.max_connections_per_address 6\n"
                     "net.max_unsent_bytes 70000\n"
                     "net.max_unread_bytes 700000\n"
                     "net.budget_bytes 5000000\n"
                     "body_max_bytes 100",
                &s),
      0u);
  FitSettings want;
  fit_settings_default(&want);
  want.timeouts.h1_idle_ms = 1234;
  want.limits.body_max_bytes = 100;
  want.net.max_connections = 7;
  want.net.max_connections_per_address = 6;
  want.net.max_unsent_bytes = 70000;
  want.net.max_unread_bytes = 700000;
  want.net.budget_bytes = 5000000;
  EXPECT_EQ(s.timeouts.h1_idle_ms, 1234u);
  EXPECT_EQ(std::memcmp(&s.timeouts, &want.timeouts, sizeof s.timeouts), 0)
      << "[check: settings-timeouts]";
  EXPECT_EQ(s.limits.body_max_bytes, 100u) << "[check: settings-later]";
  EXPECT_EQ(std::memcmp(&s.net, &want.net, sizeof s.net), 0)
      << "[check: settings-net]";
  // Read over what was: a line that is gone is the default again.
  ASSERT_EQ(ReadText("body_max_bytes 5", &s), 0u);
  fit_settings_default(&want);
  EXPECT_EQ(s.timeouts.h1_idle_ms, want.timeouts.h1_idle_ms)
      << "[check: settings-defaults]";
  EXPECT_EQ(s.net.max_connections, want.net.max_connections);
}

// Every name the library has, by that name.
TEST(FitSettings, EveryName) {
  FitSettings s;
  for (size_t i = 0; i < ghsrv_limits_count(); i++) {
    const char * name = ghsrv_limits_name(i);
    uint64_t value = 0;
    ASSERT_EQ(ReadText(std::string(name) + " 77\n", &s), 0u) << name;
    ASSERT_EQ(ghsrv_limits_get(&s.limits, name, &value), GHSRV_OK);
    EXPECT_EQ(value, 77u) << name << "[check: settings-limits]";
  }
  for (size_t i = 0; i < ghsrv_timeouts_count(); i++) {
    const char * name = ghsrv_timeouts_name(i);
    uint64_t value = 0;
    ASSERT_EQ(ReadText(std::string(name) + " 77\n", &s), 0u) << name;
    ASSERT_EQ(ghsrv_timeouts_get(&s.timeouts, name, &value), GHSRV_OK);
    EXPECT_EQ(value, 77u) << name;
  }
}

TEST(FitSettings, ALineThatIsNone) {
  for (const std::string & bad :
      {std::string("h1_idle 5"), std::string("h1_idle_ms"),
          std::string("h1_idle_ms x"), std::string("h1_idle_ms 5x"),
          std::string("h1_idle_ms 5 6"), std::string("h1_idle_ms -5"),
          std::string("h1_idle_ms 4294967296"),
          std::string("body_max_bytes 18446744073709551616"),
          std::string("net.nothing 5"), std::string("max_connections 5"),
          "h1_idle_ms " + std::string(300, '0') + "5"}) {
    SCOPED_TRACE(bad);
    FitSettings s;
    fit_settings_default(&s);
    s.limits.body_max_bytes = 31;
    EXPECT_EQ(ReadText("# one\nbody_max_bytes 9\n" + bad + "\n", &s), 3u)
        << "[check: settings-bad]";
    EXPECT_EQ(s.limits.body_max_bytes, 31u) << "[check: settings-whole]";
  }
}

// A file that is being written, or was emptied, is not one that asks for every
// default.
TEST(FitSettings, AFileThatSetsNothing) {
  for (const std::string & bad :
      {std::string(), std::string("\n"), std::string("# h1_idle_ms 5\n"),
          std::string(" \n\t\n#")}) {
    SCOPED_TRACE(bad);
    FitSettings s;
    fit_settings_default(&s);
    s.limits.body_max_bytes = 31;
    File file(bad);
    unsigned long line = 0;
    const char * problem = fit_settings_read(file.f, &s, &line);
    ASSERT_NE(problem, nullptr) << "[check: settings-empty]";
    EXPECT_STREQ(problem, "it sets nothing");
    EXPECT_EQ(s.limits.body_max_bytes, 31u);
  }
}

// What follows a NUL is not dropped without a word.
TEST(FitSettings, ANulIsNoPartOfOne) {
  using namespace std::string_literals;
  for (const std::string & bad :
      {"h1_idle_ms 5\0 6\n"s, "h1_idle_ms 5\0"s, "h1_idle_ms 5 #\0\n"s,
          "\0h1_idle_ms 5\n"s, "h1_idle_ms 5\0\nh1_idle_ms 6\n"s}) {
    SCOPED_TRACE(bad);
    FitSettings s;
    EXPECT_EQ(ReadText("body_max_bytes 9\n" + bad, &s), 2u)
        << "[check: settings-nul]";
  }
}

// A server's settings changed as it runs: what connects from then on has the
// new ones, and what was open keeps its own.
TEST(FitSettings, AreForNewConnections) {
  NEEDS_FIBERS();
  Site s;
  s.srv->config.timeouts.h1_idle_ms = 60000;
  s.Start();
  const std::string ask = Request("GET /alive", "x");
  Client before;
  ASSERT_TRUE(before.Connect(s.srv->port));
  ASSERT_TRUE(before.Send(ask));
  ASSERT_TRUE(before.ReadUntil(
      [](const std::string & g) { return loopback::HasResponses(g, 1); }));
  FitSettings now;
  ASSERT_EQ(ReadText("h1_idle_ms 200\n", &now), 0u);
  ASSERT_EQ(ghsrv_server_reload_settings(s.srv->server, &now.limits,
                &now.timeouts, &now.net, nullptr),
      GHSRV_OK);
  Client after;
  ASSERT_TRUE(after.Connect(s.srv->port));
  ASSERT_TRUE(after.Send(ask));
  EXPECT_TRUE(after.ReadToEnd()) << "[check: settings-new]";
  EXPECT_TRUE(loopback::HasResponses(after.got, 1));
  ASSERT_TRUE(before.Send(ask));
  EXPECT_TRUE(before.ReadUntil([](const std::string & g) {
    return loopback::HasResponses(g, 2);
  }));
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
