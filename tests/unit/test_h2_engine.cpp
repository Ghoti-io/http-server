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
 * The HTTP/2 engine in the server role: how a connection starts, what it
 * offers, how long the client may take over each part of the start, and how
 * the connection ends. Each test names the RFC 9113 clause it holds the
 * engine to.
 */

#include "../h2_rig.h"

#include <map>

namespace {

using namespace h2rig;

std::map<uint16_t, uint32_t> SettingsOf(const Frame & f) {
  std::map<uint16_t, uint32_t> out;
  for (size_t at = 0; at + 6 <= f.payload.size(); at += 6) {
    const uint16_t id = static_cast<uint16_t>(
        (static_cast<uint8_t>(f.payload[at]) << 8) |
        static_cast<uint8_t>(f.payload[at + 1]));
    out[id] = Read32(f.payload, at + 2);
  }
  return out;
}

// RFC 9113 sections 3.4 and 6.5.2; RFC 9218 section 2.1.
TEST(H2Start, TheServersSettingsOpenTheConnection) {
  Rig r;
  r.Start();
  ASSERT_GE(r.frames.size(), 2u);
  ASSERT_EQ(r.frames[0].type, GHTTP_H2_SETTINGS);
  EXPECT_EQ(r.frames[0].flags, 0);
  std::map<uint16_t, uint32_t> s = SettingsOf(r.frames[0]);
  EXPECT_EQ(s[GHTTP_H2_SETTINGS_MAX_CONCURRENT_STREAMS], 100u);
  EXPECT_EQ(s[GHTTP_H2_SETTINGS_INITIAL_WINDOW_SIZE], 256u << 10)
      << "[check: h2-settings-stream-window]";
  EXPECT_EQ(s[GHTTP_H2_SETTINGS_MAX_HEADER_LIST_SIZE], 65536u);
  EXPECT_EQ(s[GHTTP_H2_SETTINGS_NO_RFC7540_PRIORITIES], 1u);
  EXPECT_EQ(s.count(GHTTP_H2_SETTINGS_ENABLE_CONNECT_PROTOCOL), 0u);
  // The connection's window, raised from 65,535 to 1 MiB.
  ASSERT_EQ(r.frames[1].type, GHTTP_H2_WINDOW_UPDATE);
  EXPECT_EQ(r.frames[1].stream, 0u);
  EXPECT_EQ(Read32(r.frames[1].payload, 0), (1u << 20) - 65535u)
      << "[check: h2-connection-window]";
}

// The stream window follows the buffering cap, and the connection window
// never falls below what every connection starts with.
TEST(H2Start, TheWindowsFollowTheBufferCaps) {
  Rig r;
  r.limits.h2_max_dispatched_streams = 7;
  r.limits.h2_max_stream_buffered_bytes = 1000;
  r.limits.h2_max_connection_buffered_bytes = 65535;
  r.Start();
  std::map<uint16_t, uint32_t> s = SettingsOf(r.frames.at(0));
  EXPECT_EQ(s[GHTTP_H2_SETTINGS_MAX_CONCURRENT_STREAMS], 7u);
  EXPECT_EQ(s[GHTTP_H2_SETTINGS_INITIAL_WINDOW_SIZE], 1000u);
  EXPECT_TRUE(r.Of(GHTTP_H2_WINDOW_UPDATE).empty());
}

// RFC 9113 section 3.4: the preface is the magic and a SETTINGS frame, and
// both are waited for no longer than a header block is.
TEST(H2Start, ThePrefaceIsTimed) {
  const std::string whole = Preface();
  for (size_t sent :
      {size_t{0}, size_t{1}, size_t{23}, size_t{24}, whole.size() - 1}) {
    Rig r;
    r.timeouts.h2_header_block_ms = 1000;
    r.timeouts.h2_settings_ack_ms = 5000;
    r.Start();
    r.Feed(whole.substr(0, sent));
    r.Tick(kStart + 999);
    EXPECT_EQ(r.goaway(), -1) << sent;
    EXPECT_EQ(r.deadline(), kStart + 1000) << sent;
    r.Tick(kStart + 1000);
    EXPECT_EQ(r.goaway(), GHTTP_H2_PROTOCOL_ERROR)
        << sent << " [check: h2-preface-not-timed]";
    EXPECT_EQ(r.state(), GHSRV_ENGINE_WRITE_DONE) << sent;
  }
  // The honest client, on the same times.
  Rig r;
  r.timeouts.h2_header_block_ms = 1000;
  r.timeouts.h2_settings_ack_ms = 5000;
  r.Start();
  r.now = kStart + 999;
  r.Feed(whole + SettingsAck());
  r.Tick(kStart + 1000);
  EXPECT_EQ(r.goaway(), -1) << "[check: h2-preface-not-noted]";
  EXPECT_EQ(r.state(), GHSRV_ENGINE_OPEN);
}

// RFC 9113 section 6.5.3: a SETTINGS not acknowledged in time is
// SETTINGS_TIMEOUT.
TEST(H2Start, TheAcknowledgementOfTheServersSettingsIsTimed) {
  Rig r;
  r.timeouts.h2_header_block_ms = 1000;
  r.timeouts.h2_settings_ack_ms = 3000;
  r.Start();
  r.Feed(Preface());
  r.Tick(kStart + 2999);
  EXPECT_EQ(r.goaway(), -1);
  EXPECT_EQ(r.deadline(), kStart + 3000);
  r.Tick(kStart + 3000);
  EXPECT_EQ(r.goaway(), GHTTP_H2_SETTINGS_TIMEOUT)
      << "[check: h2-settings-ack-not-timed]";
  EXPECT_EQ(r.state(), GHSRV_ENGINE_WRITE_DONE);

  Rig honest;
  honest.timeouts.h2_header_block_ms = 1000;
  honest.timeouts.h2_settings_ack_ms = 3000;
  honest.Start();
  honest.Feed(Preface());
  honest.now = kStart + 2999;
  honest.Feed(SettingsAck());
  honest.Tick(kStart + 100000);
  EXPECT_EQ(honest.goaway(), -1) << "[check: h2-settings-ack-not-noted]";
}

// The client's SETTINGS are acknowledged and its PING answered, the same
// whatever way the octets arrive.
TEST(H2Start, TheSameAtOneOctetAtATime) {
  std::vector<std::string> written;
  for (size_t cut : {SIZE_MAX, size_t{1}}) {
    Rig r;
    r.cut = cut;
    r.Open();
    r.Feed(Ping("12345678"));
    EXPECT_EQ(r.unread(), 0u);
    ASSERT_EQ(r.Of(GHTTP_H2_PING).size(), 1u);
    EXPECT_EQ(r.Of(GHTTP_H2_PING)[0].payload, "12345678");
    ASSERT_EQ(r.Of(GHTTP_H2_SETTINGS).size(), 2u);
    EXPECT_EQ(r.Of(GHTTP_H2_SETTINGS)[1].flags, GHTTP_H2_FLAG_ACK);
    std::string all;
    for (const Frame & f : r.frames) {
      all += MakeFrame(f.type, f.flags, f.stream, f.payload);
    }
    written.push_back(all);
  }
  EXPECT_EQ(written[0], written[1]);
}

// RFC 9113 section 5.4.1: an error is answered with GOAWAY, and the
// connection ends in stages, so that the client reads it.
TEST(H2End, AnErrorIsAGoawayAndAStagedClose) {
  Rig r;
  r.timeouts.linger_ms = 500;
  r.hold_output = true;
  r.Start();
  r.Feed("GET / HTTP/1.1\r\n\r\n");
  EXPECT_EQ(r.state(), GHSRV_ENGINE_WRITE_DONE);
  EXPECT_GT(r.waiting(), 0u);
  EXPECT_TRUE(ghsrv_engine_wants_read(r.e));
  // The linger is timed from when the output has been written.
  r.now = kStart + 100;
  r.hold_output = false;
  r.Write();
  EXPECT_EQ(r.goaway(), GHTTP_H2_PROTOCOL_ERROR);
  EXPECT_EQ(r.deadline(), kStart + 600);
  r.Tick(kStart + 599);
  EXPECT_EQ(r.state(), GHSRV_ENGINE_WRITE_DONE);
  r.Tick(kStart + 600);
  EXPECT_EQ(r.state(), GHSRV_ENGINE_CLOSED) << "[check: h2-linger-not-timed]";
  EXPECT_EQ(r.Count(GHSRV_ENGINE_EVENT_CLOSE), 1u);
  EXPECT_EQ(r.deadline(), GHSRV_DEADLINE_NONE);
}

TEST(H2End, TheStagedCloseDiscardsUpToItsBound) {
  Rig r;
  r.limits.linger_max_discard_bytes = 100;
  r.Open();
  r.Feed(Data(0, "x")); // DATA on stream 0: PROTOCOL_ERROR (6.1).
  ASSERT_EQ(r.state(), GHSRV_ENGINE_WRITE_DONE);
  // The frame is refused at its header, so its one octet of payload is the
  // first discarded.
  r.Feed(std::string(98, 'x'));
  EXPECT_EQ(r.state(), GHSRV_ENGINE_WRITE_DONE);
  r.Feed("x");
  EXPECT_EQ(r.state(), GHSRV_ENGINE_CLOSED) << "[check: h2-linger-unbounded]";
  EXPECT_EQ(r.Count(GHSRV_ENGINE_EVENT_CLOSE), 1u);
}

// A client that closes between frames closed in order; one that closes inside
// a frame did not (RFC 9113 section 5.4).
TEST(H2End, TheClientsCloseBetweenFramesIsOrderly) {
  Rig r;
  r.Open();
  r.Finish();
  EXPECT_EQ(r.goaway(), GHTTP_H2_NO_ERROR);
  EXPECT_EQ(r.state(), GHSRV_ENGINE_CLOSED);
  EXPECT_EQ(r.Count(GHSRV_ENGINE_EVENT_CLOSE), 1u);
  EXPECT_FALSE(ghsrv_engine_wants_read(r.e));

  Rig cut;
  cut.Open();
  cut.Feed(Ping().substr(0, 12));
  cut.Finish();
  EXPECT_EQ(cut.state(), GHSRV_ENGINE_ABORTED)
      << "[check: h2-cut-off-taken-for-a-close]";
  EXPECT_EQ(cut.waiting(), 0u);
  EXPECT_EQ(cut.Count(GHSRV_ENGINE_EVENT_CLOSE), 1u);
}

TEST(H2End, AShutdownIsAGoaway) {
  Rig r;
  r.Open();
  ASSERT_EQ(ghsrv_engine_shutdown(r.e, r.now, r.now + 1000), GHSRV_OK);
  r.Drain();
  EXPECT_EQ(r.goaway(), GHTTP_H2_NO_ERROR);
  EXPECT_EQ(r.state(), GHSRV_ENGINE_WRITE_DONE);
}

// The codec counts what a peer sends per interval of the caller's clock: an
// engine that does not tell it the time ends a long, honest connection.
TEST(H2Clock, TheCodecIsToldTheTime) {
  Rig r;
  r.Open();
  std::string pings;
  for (int i = 0; i < 32; i++) {
    pings += Ping();
  }
  for (int i = 0; i < 4; i++) {
    r.now = kStart + static_cast<uint64_t>(i) * 10000;
    r.Feed(pings);
    ASSERT_EQ(r.goaway(), -1) << i << " [check: h2-clock-not-told]";
  }
  EXPECT_EQ(r.Of(GHTTP_H2_PING).size(), 4u * 32u);
  // Thirty-three within one interval is a flood.
  r.Feed(Ping());
  EXPECT_EQ(r.goaway(), GHTTP_H2_ENHANCE_YOUR_CALM);
  EXPECT_EQ(r.state(), GHSRV_ENGINE_WRITE_DONE);
}

} // namespace

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
