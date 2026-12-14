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

// ---- Request heads ----------------------------------------------------------

const Frame * HeadersOn(const Rig & r, uint32_t stream) {
  for (const Frame & f : r.frames) {
    if (f.type == GHTTP_H2_HEADERS && f.stream == stream) {
      return &f;
    }
  }
  return nullptr;
}

std::string Value(const Fields & fields, const std::string & name) {
  std::string out;
  for (const auto & f : fields) {
    if (f.first == name) {
      out += out.empty() ? f.second : "," + f.second;
    }
  }
  return out;
}

/** The status answered on @p stream; "" for none. */
std::string Status(const Rig & r, uint32_t stream) {
  const std::vector<Fields> s = r.Sections(stream);
  return s.empty() ? "" : Value(s.back(), ":status");
}

// RFC 9113 sections 8.2.3 and 8.3.1: the pseudo-fields become the head, `Host`
// agrees with the authority, and cookie crumbs are one field.
TEST(H2Head, ARequestIsReportedWithItsEndAfterIt) {
  for (size_t cut : {SIZE_MAX, size_t{1}}) {
    Rig r;
    r.cut = cut;
    r.Open();
    r.Feed(Headers(1,
        Get({{"cookie", "a=1"}, {"accept", "*/*"}, {"cookie", "b=2"}}, "/x?y")));
    ASSERT_EQ(r.events.size(), 2u) << cut;
    const Event & head = r.events[0];
    EXPECT_EQ(head.type, GHSRV_ENGINE_EVENT_HEAD);
    EXPECT_EQ(head.exchange, 1u);
    EXPECT_EQ(head.method, "GET");
    EXPECT_EQ(head.scheme, "http");
    EXPECT_EQ(head.authority, "example.org");
    EXPECT_EQ(head.target, "/x?y");
    EXPECT_EQ(Value(head.fields, "host"), "example.org");
    EXPECT_EQ(Value(head.fields, "cookie"), "a=1; b=2");
    EXPECT_EQ(Value(head.fields, "accept"), "*/*");
    for (const auto & f : head.fields) {
      EXPECT_NE(f.first[0], ':');
    }
    EXPECT_EQ(r.events[1].type, GHSRV_ENGINE_EVENT_END);
    EXPECT_EQ(r.events[1].exchange, 1u);
  }
}

// A request without `:authority` takes `Host`'s.
TEST(H2Head, HostStandsInForTheAuthority) {
  Rig r;
  r.Open();
  r.Feed(Headers(1,
      {{":method", "GET"}, {":scheme", "http"}, {":path", "/"},
          {"host", "Other.example:8080"}}));
  ASSERT_EQ(r.Count(GHSRV_ENGINE_EVENT_HEAD), 1u);
  EXPECT_EQ(r.events[0].authority, "Other.example:8080");
}

// RFC 9110 section 7.2: an authority that is not one, none at all, or more
// than one `Host`, is 400 on that stream; the connection goes on.
TEST(H2Head, AnAuthorityThatIsNotOneIs400) {
  const Fields no_authority = {
      {":method", "GET"}, {":scheme", "http"}, {":path", "/"}};
  std::vector<std::string> requests;
  Fields bad = Get();
  bad[2].second = "example.org:port";
  requests.push_back(Block(bad));
  requests.push_back(Block(no_authority));
  Fields host = no_authority;
  host.push_back({"host", "[::1"});
  requests.push_back(Block(host));
  requests.push_back(Block(Get({{"host", "example.org"}, {"host", "example.org"}})));
  for (const std::string & block : requests) {
    Rig r;
    r.Open();
    r.Feed(MakeFrame(GHTTP_H2_HEADERS,
        GHTTP_H2_FLAG_END_HEADERS | GHTTP_H2_FLAG_END_STREAM, 1, block));
    EXPECT_EQ(Status(r, 1), "400") << "[check: h2-authority-unparsed]";
    EXPECT_TRUE(r.events.empty());
    r.Feed(Headers(3, Get()));
    EXPECT_EQ(r.Count(GHSRV_ENGINE_EVENT_HEAD, 3), 1u);
    EXPECT_EQ(r.goaway(), -1);
  }
}

// RFC 9110 sections 7.4 and 15.5.20, RFC 9113 section 9.1.1: a scheme the
// connection does not answer for is 421 on that stream alone.
TEST(H2Head, ASchemeThatIsNotTheConnectionsIs421OnItsStream) {
  for (int secure : {0, 1}) {
    Rig r;
    r.Start();
    ASSERT_EQ(ghsrv_engine_set_secure(r.e, secure), GHSRV_OK);
    r.Feed(Preface() + SettingsAck());
    Fields wrong = Get();
    wrong[1].second = secure ? "http" : "https";
    Fields odd = Get();
    odd[1].second = secure ? "httpx" : "ftp";
    Fields right = Get();
    right[1].second = secure ? "https" : "http";
    r.Feed(Headers(1, wrong) + Headers(3, odd) + Headers(5, right));
    EXPECT_EQ(r.goaway(), -1) << "[check: h2-421-ends-connection]";
    EXPECT_EQ(Status(r, 1), "421") << secure;
    EXPECT_EQ(Status(r, 3), "421") << secure;
    ASSERT_EQ(r.Count(GHSRV_ENGINE_EVENT_HEAD), 1u) << secure;
    EXPECT_EQ(r.events[0].exchange, 5u);
    EXPECT_EQ(r.state(), GHSRV_ENGINE_OPEN);
  }
}

// A connection's own check, which every stream passes: it may refuse, and it
// may say the effective scheme and authority are not the client's.
void CheckNames(void * user, const GHSRV_RequestHead * head, int absolute,
    GHSRV_HeadVerdict * v) {
  int * asked = static_cast<int *>(user);
  ++*asked;
  EXPECT_EQ(absolute, 0);
  const std::string authority = Str(head->authority, head->authority_len);
  if (authority == "forwarded.example") {
    v->authority = "public.example";
    v->authority_len = 14;
    v->scheme = "https";
    v->scheme_len = 5;
    v->secure = 1;
  } else if (authority != "example.org") {
    v->refuse = GHSRV_REFUSE_MISDIRECTED;
  }
}

TEST(H2Head, EveryStreamsHeadIsChecked) {
  Rig r;
  int asked = 0;
  r.Start();
  ghsrv_engine_set_head_check(r.e, CheckNames, &asked);
  r.Feed(Preface() + SettingsAck());
  Fields other = Get();
  other[2].second = "other.example";
  r.Feed(Headers(1, Get()) + Headers(3, other));
  EXPECT_EQ(asked, 2);
  EXPECT_EQ(Status(r, 3), "421") << "[check: h2-later-stream-unchecked]";
  EXPECT_EQ(r.Count(GHSRV_ENGINE_EVENT_HEAD), 1u);

  r.events.clear();
  Fields forwarded = Get();
  forwarded[2].second = "forwarded.example";
  r.Feed(Headers(5, forwarded));
  ASSERT_GE(r.events.size(), 1u);
  EXPECT_EQ(r.events[0].scheme, "https");
  EXPECT_EQ(r.events[0].authority, "public.example");
  EXPECT_EQ(Value(r.events[0].fields, "host"), "public.example");
}

// RFC 9110 section 10.1.1: 417 for any expectation but 100-continue, and RFC
// 9113 section 8.1: the request it cuts short is reset with NO_ERROR.
TEST(H2Head, AnExpectationThatCannotBeMetIs417) {
  Rig r;
  r.Open();
  r.Feed(Headers(1, Post({{"expect", "a-pony"}}), false));
  EXPECT_EQ(Status(r, 1), "417");
  ASSERT_NE(HeadersOn(r, 1), nullptr);
  EXPECT_TRUE(HeadersOn(r, 1)->flags & GHTTP_H2_FLAG_END_STREAM);
  EXPECT_EQ(r.reset(1), GHTTP_H2_NO_ERROR);
  EXPECT_TRUE(r.events.empty());
  r.Feed(Headers(3, Post({{"expect", "100-continue"}}), false));
  EXPECT_EQ(r.Count(GHSRV_ENGINE_EVENT_HEAD, 3), 1u);
  EXPECT_EQ(Status(r, 3), "");
  // A request complete when refused needs no reset.
  r.Feed(Headers(5, Get({{"expect", "a-pony"}})));
  EXPECT_EQ(Status(r, 5), "417");
  EXPECT_EQ(r.reset(5), -1);
}

// An answer of the engine's own carries what any response does: `Date` once a
// clock is told, and `Strict-Transport-Security` on https but never on 421
// (RFC 6797 section 7.1).
TEST(H2Head, TheEnginesOwnAnswersFollowThePolicy) {
  Rig r;
  r.Start();
  ASSERT_EQ(ghsrv_engine_set_secure(r.e, 1), GHSRV_OK);
  ASSERT_EQ(ghsrv_engine_set_wall_clock(r.e, 784111777), GHSRV_OK);
  ghsrv_engine_set_hsts(r.e, "max-age=60");
  r.Feed(Preface() + SettingsAck());
  Fields expecting = Get({{"expect", "a-pony"}});
  expecting[1].second = "https";
  r.Feed(Headers(1, expecting) + Headers(3, Get()));
  ASSERT_EQ(r.Sections(1).size(), 1u);
  EXPECT_EQ(Value(r.Sections(1)[0], "date"), "Sun, 06 Nov 1994 08:49:37 GMT");
  EXPECT_EQ(Value(r.Sections(1)[0], "strict-transport-security"), "max-age=60");
  EXPECT_EQ(Status(r, 3), "421");
  EXPECT_EQ(Value(r.Sections(3)[0], "strict-transport-security"), "");
}

// RFC 9113 section 8.5: a CONNECT names where to connect to and no more.
TEST(H2Head, AConnectReportsItsAuthorityOnly) {
  Rig r;
  r.Open();
  r.Feed(Headers(
      1, {{":method", "CONNECT"}, {":authority", "example.org:443"}}, false));
  ASSERT_EQ(r.Count(GHSRV_ENGINE_EVENT_HEAD), 1u);
  EXPECT_EQ(r.events[0].method, "CONNECT");
  EXPECT_EQ(r.events[0].authority, "example.org:443");
  EXPECT_EQ(r.events[0].scheme, "");
  EXPECT_EQ(r.events[0].target, "");
}

// The client's reset cancels the exchange, which stays known until the
// application lets it go.
TEST(H2Head, APeersResetCancelsTheExchange) {
  Rig r;
  r.Open();
  r.Feed(Headers(1, Post(), false) + Rst(1, GHTTP_H2_CANCEL));
  ASSERT_EQ(r.Count(GHSRV_ENGINE_EVENT_CANCELLED, 1), 1u);
  EXPECT_EQ(ghsrv_engine_consume(r.e, r.now, 1, 0), GHSRV_ERR_CANCELLED);
  EXPECT_EQ(ghsrv_engine_abort(r.e, r.now, 1), GHSRV_ERR_CANCELLED);
  EXPECT_EQ(ghsrv_engine_abort(r.e, r.now, 1), GHSRV_ERR_INVALID);
  EXPECT_EQ(r.goaway(), -1);
}

// A connection that ends cancels what is under way, then says it closed.
TEST(H2End, AnErrorCancelsEveryExchangeBeforeTheClose) {
  Rig r;
  r.limits.linger_max_discard_bytes = 1;
  r.Open();
  r.Feed(Headers(1, Post(), false) + Headers(3, Post(), false));
  r.events.clear();
  r.Feed(Data(0, "x") + "y");
  ASSERT_EQ(r.events.size(), 3u);
  EXPECT_EQ(r.events[0].type, GHSRV_ENGINE_EVENT_CANCELLED);
  EXPECT_EQ(r.events[0].exchange, 1u);
  EXPECT_EQ(r.events[1].type, GHSRV_ENGINE_EVENT_CANCELLED);
  EXPECT_EQ(r.events[1].exchange, 3u);
  EXPECT_EQ(r.events[2].type, GHSRV_ENGINE_EVENT_CLOSE);
}

} // namespace

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
