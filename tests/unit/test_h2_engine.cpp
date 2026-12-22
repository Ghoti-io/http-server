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

#include "../counting_allocator.h"
#include "../h2_rig.h"

#include <functional>
#include <cctype>
#include <cstdio>
#include <map>
#include <set>

namespace {

using counting_allocator::Counting;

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

// RFC 9113 sections 6.5.3 and 6.9.2: a cap under the protocol's initial window
// holds from the client's acknowledgment of the SETTINGS that advertised it;
// until then the client may use the 65,535 octets of the default.
TEST(H2Start, AStreamCapUnderTheDefaultWindowHoldsFromTheAcknowledgment) {
  const std::string data(65535, 'x');
  {
    Rig r;
    r.limits.h2_max_stream_buffered_bytes = 1000;
    r.Start();
    r.Feed(Preface());
    r.Feed(Headers(1, Post(), false) + DataFrames(1, data, false));
    EXPECT_EQ(r.goaway(), -1);
    EXPECT_EQ(r.reset(1), -1) << "before the acknowledgment the window is 65,535";
  }
  {
    Rig r;
    r.limits.h2_max_stream_buffered_bytes = 1000;
    r.Open();
    r.Feed(Headers(1, Post(), false) + Data(1, std::string(1001, 'x'), false));
    EXPECT_TRUE(r.reset(1) != -1 || r.goaway() != -1)
        << "[check: h2-stream-cap-advertised]";
  }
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

// A caller asks for the end again while events wait: the GOAWAY is one all the
// same.
TEST(H2End, TheCloseIsActedOnOnceHoweverManyEventsWait) {
  Rig r;
  r.Open();
  r.Feed(Headers(1, Get()) + Headers(3, Post(), false) +
      Headers(5, Post(), false) + Headers(7, Post(), false));
  for (int i = 0; i < 8; i++) {
    r.Finish();
  }
  EXPECT_EQ(r.Count(GHSRV_ENGINE_EVENT_CANCELLED), 3u);
  EXPECT_EQ(r.Of(GHTTP_H2_GOAWAY).size(), 1u)
      << "[check: h2-finish-repeated]";
  EXPECT_EQ(r.state(), GHSRV_ENGINE_OPEN);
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
  EXPECT_NE(r.state(), GHSRV_ENGINE_OPEN);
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
  Fields elsewhere = Get();
  elsewhere[1].second = "ftp";
  r.Feed(Headers(1, expecting) + Headers(3, elsewhere));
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

// ---- Responses --------------------------------------------------------------

GHSRV_ResponseHead Response(unsigned status,
    const std::vector<GHSRV_Field> & fields = {}, long long length = -1) {
  GHSRV_ResponseHead head;
  std::memset(&head, 0, sizeof head);
  head.status = static_cast<uint16_t>(status);
  head.fields = fields.empty() ? nullptr : fields.data();
  head.field_count = fields.size();
  if (length >= 0) {
    head.declares_length = 1;
    head.content_length = static_cast<uint64_t>(length);
  }
  return head;
}

GHSRV_Field Field(const char * name, const char * value) {
  return GHSRV_Field{name, std::strlen(name), value, std::strlen(value)};
}

GHSRV_Result Respond(Rig & r, uint64_t id, const GHSRV_ResponseHead & head,
    int end) {
  GHSRV_Result out = ghsrv_engine_respond(r.e, r.now, id, &head, end);
  r.Drain();
  return out;
}

/** Offer @p data once; how much was taken, or -1 - the refusal's result. */
long long Send(Rig & r, uint64_t id, const std::string & data, int end) {
  size_t taken = 0;
  GHSRV_Result out = ghsrv_engine_send_body(
      r.e, r.now, id, data.data(), data.size(), end, &taken);
  r.Drain();
  return out == GHSRV_OK ? static_cast<long long>(taken)
                         : -1 - static_cast<long long>(out);
}

/** The content written on @p stream, and whether it was ended by a DATA. */
std::string Content(const Rig & r, uint32_t stream, bool * ended = nullptr) {
  std::string out;
  bool end = false;
  for (const Frame & f : r.Of(GHTTP_H2_DATA, stream)) {
    out += f.payload;
    end = end || (f.flags & GHTTP_H2_FLAG_END_STREAM);
  }
  if (ended != nullptr) {
    *ended = end;
  }
  return out;
}

bool HeadersEnd(const Frame * f) {
  return f != nullptr && (f->flags & GHTTP_H2_FLAG_END_STREAM);
}

TEST(H2Response, AHeadAndItsContent) {
  Rig r;
  r.Start();
  ASSERT_EQ(ghsrv_engine_set_wall_clock(r.e, 784111777), GHSRV_OK);
  r.Feed(Preface() + SettingsAck() + Headers(1, Get()));
  ASSERT_EQ(Respond(r, 1, Response(200, {Field("Content-Type", "text/a")}, 5),
                0),
      GHSRV_OK);
  EXPECT_EQ(Send(r, 1, "he", 0), 2);
  EXPECT_EQ(Send(r, 1, "llo", 1), 3);
  const Fields expected = {{":status", "200"},
      {"date", "Sun, 06 Nov 1994 08:49:37 GMT"}, {"content-type", "text/a"},
      {"content-length", "5"}};
  ASSERT_EQ(r.Sections(1).size(), 1u);
  EXPECT_EQ(r.Sections(1)[0], expected);
  bool ended = false;
  EXPECT_EQ(Content(r, 1, &ended), "hello");
  EXPECT_TRUE(ended);
  EXPECT_EQ(r.reset(1), -1);
  // The exchange is over: every call naming it is refused.
  EXPECT_EQ(Send(r, 1, "x", 0), -1 - static_cast<long long>(GHSRV_ERR_INVALID));
}

// RFC 9113 section 8.1: a response that is complete before its request is
// follows with RST_STREAM NO_ERROR.
TEST(H2Response, AResponseThatEndsFirstResetsTheRequest) {
  Rig r;
  r.Open();
  r.Feed(Headers(1, Post(), false));
  ASSERT_EQ(Respond(r, 1, Response(200), 1), GHSRV_OK);
  EXPECT_TRUE(HeadersEnd(HeadersOn(r, 1)));
  EXPECT_EQ(r.reset(1), GHTTP_H2_NO_ERROR)
      << "[check: h2-response-done-unreset]";
  EXPECT_EQ(ghsrv_engine_abort(r.e, r.now, 1), GHSRV_ERR_INVALID);
  EXPECT_EQ(r.goaway(), -1);
}

// RFC 9110 sections 9.3.2, 15.3.5 and 15.4.5: HEAD, 204 and 304 carry no
// content, and a HEAD's handler may give it.
TEST(H2Response, NoContentIsSentWhereNoneIsAllowed) {
  Rig r;
  r.Open();
  Fields head = Get();
  head[0].second = "HEAD";
  r.Feed(Headers(1, head) + Headers(3, Get()) + Headers(5, Get()));
  ASSERT_EQ(Respond(r, 1, Response(200, {}, 5), 0), GHSRV_OK);
  EXPECT_EQ(Send(r, 1, "hello", 1), 5);
  EXPECT_TRUE(Content(r, 1).empty()) << "[check: h2-data-after-head]";
  EXPECT_TRUE(HeadersEnd(HeadersOn(r, 1)));
  EXPECT_EQ(Value(r.Sections(1).at(0), "content-length"), "5");

  EXPECT_EQ(Respond(r, 3, Response(204, {}, 0), 0), GHSRV_ERR_INVALID);
  ASSERT_EQ(Respond(r, 3, Response(204), 0), GHSRV_OK);
  EXPECT_EQ(Send(r, 3, "x", 1), -1 - static_cast<long long>(GHSRV_ERR_INVALID));
  EXPECT_EQ(Send(r, 3, "", 1), 0);
  ASSERT_EQ(Respond(r, 5, Response(304), 1), GHSRV_OK);
  EXPECT_TRUE(r.Of(GHTTP_H2_DATA).empty());
}

TEST(H2Response, ContentOtherThanDeclaredIsNeverEndedAsComplete) {
  Rig r;
  r.Open();
  r.Feed(Headers(1, Get()) + Headers(3, Get()));
  EXPECT_EQ(Respond(r, 1, Response(200, {}, 4), 1), GHSRV_ERR_INVALID);
  ASSERT_EQ(Respond(r, 1, Response(200, {}, 4), 0), GHSRV_OK);
  EXPECT_EQ(Send(r, 1, "hello", 0),
      -1 - static_cast<long long>(GHSRV_ERR_INVALID));
  EXPECT_EQ(Send(r, 1, "hel", 1),
      -1 - static_cast<long long>(GHSRV_ERR_INVALID));
  bool ended = false;
  (void)Content(r, 1, &ended);
  EXPECT_FALSE(ended) << "[check: h2-short-body-complete]";
  EXPECT_EQ(r.reset(1), GHTTP_H2_INTERNAL_ERROR);
  r.Settle();
  EXPECT_EQ(r.Count(GHSRV_ENGINE_EVENT_CANCELLED, 1), 1u);

  // The same through a trailer section.
  ASSERT_EQ(Respond(r, 3, Response(200, {}, 4), 0), GHSRV_OK);
  const GHSRV_Field t = Field("x-sum", "1");
  EXPECT_EQ(ghsrv_engine_send_trailers(r.e, r.now, 3, &t, 1),
      GHSRV_ERR_INVALID);
  r.Drain();
  EXPECT_EQ(r.reset(3), GHTTP_H2_INTERNAL_ERROR);
}

// RFC 9110 section 15.2; RFC 9113 sections 8.1 and 8.6.
TEST(H2Response, InterimResponsesAndTheOnesNotSent) {
  Rig r;
  r.Open();
  r.Feed(Headers(1, Get()));
  EXPECT_EQ(Respond(r, 1, Response(100), 0), GHSRV_ERR_INVALID);
  EXPECT_EQ(Respond(r, 1, Response(101), 0), GHSRV_ERR_INVALID)
      << "[check: h2-101-sent]";
  EXPECT_EQ(Respond(r, 1, Response(200, {Field("TE", "trailers")}), 0),
      GHSRV_ERR_INVALID);
  EXPECT_EQ(Respond(r, 1, Response(200, {Field("connection", "close")}), 0),
      GHSRV_ERR_INVALID);
  ASSERT_EQ(Respond(r, 1, Response(103, {Field("link", "</a>")}), 0), GHSRV_OK);
  ASSERT_EQ(Respond(r, 1, Response(200), 1), GHSRV_OK);
  ASSERT_EQ(r.Sections(1).size(), 2u);
  EXPECT_EQ(Value(r.Sections(1)[0], ":status"), "103");
  EXPECT_EQ(Value(r.Sections(1)[0], "link"), "</a>");
  EXPECT_EQ(Value(r.Sections(1)[1], ":status"), "200");
  EXPECT_EQ(r.reset(1), -1);
}

TEST(H2Response, ATrailerSectionEndsIt) {
  Rig r;
  r.Open();
  r.Feed(Headers(1, Get()) + Headers(3, Get()));
  ASSERT_EQ(Respond(r, 1, Response(200), 0), GHSRV_OK);
  EXPECT_EQ(Send(r, 1, "body", 0), 4);
  const GHSRV_Field bad = Field("content-length", "4");
  EXPECT_EQ(ghsrv_engine_send_trailers(r.e, r.now, 1, &bad, 1),
      GHSRV_ERR_INVALID);
  const GHSRV_Field t = Field("X-Sum", "abc");
  ASSERT_EQ(ghsrv_engine_send_trailers(r.e, r.now, 1, &t, 1), GHSRV_OK);
  r.Drain();
  ASSERT_EQ(r.Sections(1).size(), 2u);
  EXPECT_EQ(r.Sections(1)[1], (Fields{{"x-sum", "abc"}}));
  EXPECT_TRUE(r.Of(GHTTP_H2_HEADERS, 1).back().flags &
      GHTTP_H2_FLAG_END_STREAM);
  // A section with no field ends the content and nothing else.
  ASSERT_EQ(Respond(r, 3, Response(200), 0), GHSRV_OK);
  ASSERT_EQ(ghsrv_engine_send_trailers(r.e, r.now, 3, nullptr, 0), GHSRV_OK);
  r.Drain();
  EXPECT_EQ(r.Sections(3).size(), 1u);
  bool ended = false;
  (void)Content(r, 3, &ended);
  EXPECT_TRUE(ended);
}

// A head never fails for want of room: it waits, and heads are written in the
// order given, which HPACK's state requires.
TEST(H2Response, HeadsWaitForRoomAndKeepTheirOrder) {
  Rig r;
  r.limits.output_max_bytes = 1;
  r.Open();
  r.Feed(Headers(1, Get()) + Headers(3, Get()) + Headers(5, Get()));
  r.hold_output = true;
  r.Feed(Ping()); // The acknowledgement fills the output.
  ASSERT_GT(r.waiting(), 0u);
  const size_t before = r.waiting();
  const GHSRV_Field t = Field("x-sum", "abc");
  ASSERT_EQ(Respond(r, 3, Response(103), 0), GHSRV_OK)
      << "[check: h2-respond-fails-backpressure]";
  ASSERT_EQ(Respond(r, 3, Response(200, {Field("x-n", "three")}), 0), GHSRV_OK);
  ASSERT_EQ(Respond(r, 1, Response(200, {Field("x-n", "one")}), 0), GHSRV_OK);
  ASSERT_EQ(Respond(r, 5, Response(200, {}, 0), 1), GHSRV_OK);
  EXPECT_EQ(r.waiting(), before);
  EXPECT_EQ(Send(r, 3, "abc", 0), 0);
  ASSERT_EQ(ghsrv_engine_send_trailers(r.e, r.now, 3, &t, 1), GHSRV_OK);
  EXPECT_EQ(Send(r, 1, "", 1), 0);
  EXPECT_EQ(Send(r, 1, "", 1), -1 - static_cast<long long>(GHSRV_ERR_INVALID));
  r.frames.clear();
  r.hold_output = false;
  for (int i = 0; i < 16 && r.waiting() > 0; i++) {
    r.Write();
  }
  std::vector<uint32_t> order;
  for (const Frame & f : r.Of(GHTTP_H2_HEADERS)) {
    order.push_back(f.stream);
  }
  EXPECT_EQ(order, (std::vector<uint32_t>{3, 3, 3, 1, 5}))
      << "[check: h2-held-out-of-order]";
  ASSERT_EQ(r.Sections(3).size(), 3u);
  EXPECT_EQ(Value(r.Sections(3)[1], "x-n"), "three");
  EXPECT_EQ(Value(r.Sections(3)[2], "x-sum"), "abc");
  EXPECT_EQ(Value(r.Sections(1).at(0), "x-n"), "one");
  EXPECT_EQ(Value(r.Sections(5).at(0), "content-length"), "0");
  EXPECT_EQ(ghsrv_engine_abort(r.e, r.now, 1), GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_engine_abort(r.e, r.now, 5), GHSRV_ERR_INVALID);
}

// RFC 9113 section 6.5.2: a head over the list the client takes is this
// exchange's failure and no other's.
TEST(H2Response, AHeadTooLargeForTheClientResetsItsStream) {
  Rig r;
  r.Open({{GHTTP_H2_SETTINGS_MAX_HEADER_LIST_SIZE, 100}});
  r.Feed(Headers(1, Get()) + Headers(3, Get()));
  const std::string big(100, 'x');
  EXPECT_EQ(Respond(r, 1, Response(200, {Field("x-big", big.c_str())}), 0),
      GHSRV_ERR_CANCELLED);
  EXPECT_EQ(r.reset(1), GHTTP_H2_INTERNAL_ERROR);
  r.Settle();
  EXPECT_EQ(r.Count(GHSRV_ENGINE_EVENT_CANCELLED, 1), 1u);
  EXPECT_EQ(Respond(r, 3, Response(200), 1), GHSRV_OK);
  EXPECT_EQ(r.goaway(), -1);
}

TEST(H2Response, AnExchangeEndedShortIsResetByWhatTheApplicationSaid) {
  Rig r;
  r.Open();
  r.Feed(Headers(1, Get()) + Headers(3, Get()) +
      Headers(5, {{":method", "CONNECT"}, {":authority", "example.org:443"}},
          false));
  EXPECT_EQ(ghsrv_engine_abort(r.e, r.now, 1), GHSRV_OK);
  EXPECT_EQ(ghsrv_engine_fail(r.e, r.now, 3), GHSRV_OK);
  r.Drain();
  EXPECT_EQ(r.reset(1), GHTTP_H2_CANCEL);
  // A failure before any head is answered 500, as HTTP/1.1's is, and a request
  // that was complete needs no reset.
  EXPECT_EQ(Status(r, 3), "500");
  EXPECT_EQ(r.reset(3), -1);
  EXPECT_EQ(Respond(r, 5, Response(200), 1), GHSRV_ERR_UNSUPPORTED);
  EXPECT_EQ(Respond(r, 5, Response(403), 1), GHSRV_OK);
  EXPECT_EQ(Value(r.Sections(5).at(0), ":status"), "403");
}

// An application that fails an exchange is answered as HTTP/1.1's is, 500,
// while no head has been given; with a head given the response is cut off by
// a reset, and neither counts against the peer.
TEST(H2Response, AFailureBeforeAnyHeadIsAnswered500AndAfterOneCutOff) {
  Rig r;
  r.Open();
  r.Feed(Headers(1, Post(), false) + Headers(3, Get()));
  ASSERT_EQ(ghsrv_engine_fail(r.e, r.now, 1), GHSRV_OK);
  r.Drain();
  EXPECT_EQ(Status(r, 1), "500") << "[check: h2-fail-answered]";
  EXPECT_EQ(r.reset(1), GHTTP_H2_NO_ERROR) << "its request was not complete";
  ASSERT_EQ(Respond(r, 3, Response(200, {}, 4), 0), GHSRV_OK);
  ASSERT_EQ(ghsrv_engine_fail(r.e, r.now, 3), GHSRV_OK);
  r.Drain();
  EXPECT_EQ(Status(r, 3), "200");
  EXPECT_EQ(r.reset(3), GHTTP_H2_INTERNAL_ERROR)
      << "[check: h2-fail-after-head-answered]";
  EXPECT_EQ(r.goaway(), -1);
}

// A response whose head is still held for room has been given: failing the
// exchange cuts it off, and the held head is never written after the reset.
TEST(H2Response, AFailureWhileTheHeadIsHeldCutsItOffAndWritesNoHead) {
  Rig r;
  r.limits.output_max_bytes = 1;
  r.Open();
  r.Feed(Headers(1, Get()));
  r.hold_output = true;
  r.Feed(Ping());
  ASSERT_EQ(Respond(r, 1, Response(200), 0), GHSRV_OK);
  ASSERT_EQ(ghsrv_engine_fail(r.e, r.now, 1), GHSRV_OK);
  r.hold_output = false;
  r.Write();
  r.Write();
  EXPECT_EQ(r.Sections(1).size(), 0u) << "[check: h2-fail-held-head-answered]";
  EXPECT_EQ(r.reset(1), GHTTP_H2_INTERNAL_ERROR);
  EXPECT_EQ(r.goaway(), -1);
}

// ---- Request content --------------------------------------------------------

/** The sum of the WINDOW_UPDATE increments written for @p stream. */
uint64_t Credit(const Rig & r, uint32_t stream) {
  uint64_t sum = 0;
  for (const Frame & f : r.Of(GHTTP_H2_WINDOW_UPDATE, stream)) {
    sum += Read32(f.payload, 0);
  }
  return sum;
}

TEST(H2Content, ContentAndTrailersAreReportedWithTheEndAfterThem) {
  for (size_t cut : {SIZE_MAX, size_t{1}}) {
    Rig r;
    r.cut = cut;
    r.Open();
    r.Feed(Headers(1, Post(), false) + Data(1, "abc") + Data(1, "de", true));
    r.Feed(Headers(3, Post(), false) + Data(3, "fg") +
        Headers(3, {{"x-sum", "1"}}, true) + Headers(5, Post(), false) +
        Data(5, "", true));
    std::string data[3];
    std::vector<GHSRV_EngineEventType> types[3];
    for (const Event & ev : r.events) {
      const size_t i = (ev.exchange - 1) / 2;
      data[i] += ev.data;
      // At one octet a call the codec reports a frame whole all the same.
      if (types[i].empty() || types[i].back() != ev.type) {
        types[i].push_back(ev.type);
      }
      if (ev.type == GHSRV_ENGINE_EVENT_TRAILERS) {
        EXPECT_EQ(Value(ev.fields, "x-sum"), "1");
      }
    }
    EXPECT_EQ(data[0], "abcde") << cut;
    EXPECT_EQ(data[1], "fg") << cut;
    EXPECT_EQ(types[0],
        (std::vector<GHSRV_EngineEventType>{GHSRV_ENGINE_EVENT_HEAD,
            GHSRV_ENGINE_EVENT_BODY, GHSRV_ENGINE_EVENT_END}));
    EXPECT_EQ(types[1],
        (std::vector<GHSRV_EngineEventType>{GHSRV_ENGINE_EVENT_HEAD,
            GHSRV_ENGINE_EVENT_BODY, GHSRV_ENGINE_EVENT_TRAILERS,
            GHSRV_ENGINE_EVENT_END}));
    EXPECT_EQ(types[2],
        (std::vector<GHSRV_EngineEventType>{
            GHSRV_ENGINE_EVENT_HEAD, GHSRV_ENGINE_EVENT_END}));
  }
}

// RFC 9113 sections 5.2 and 6.9: the connection's credit follows buffering up
// to the cap, and a stream's follows the application's reading.
TEST(H2Content, CreditFollowsTheBufferCapsAndTheReader) {
  Rig r;
  r.limits.h2_max_stream_buffered_bytes = 65535;
  r.limits.h2_max_connection_buffered_bytes = 65535;
  r.Open();
  const std::string chunk(16000, 'a');
  r.Feed(Headers(1, Post(), false) + Headers(3, Post(), false));
  r.Feed(Data(1, chunk) + Data(1, chunk) + Data(1, chunk));
  EXPECT_EQ(Credit(r, 0), 48000u) << "[check: h2-connection-credit-held]";
  r.Feed(Data(3, chunk) + Data(3, chunk) + Data(3, chunk));
  EXPECT_EQ(Credit(r, 0), 48000u) << "[check: h2-connection-cap-not-applied]";
  EXPECT_EQ(Credit(r, 1), 0u) << "[check: h2-stream-credit-before-reading]";
  EXPECT_EQ(Credit(r, 3), 0u);

  EXPECT_EQ(ghsrv_engine_consume(r.e, r.now, 1, 48001), GHSRV_ERR_INVALID);
  ASSERT_EQ(ghsrv_engine_consume(r.e, r.now, 1, 48000), GHSRV_OK);
  r.Drain();
  EXPECT_EQ(Credit(r, 1), 48000u);
  EXPECT_EQ(Credit(r, 0), 96000u) << "[check: h2-held-credit-not-returned]";
  EXPECT_EQ(r.goaway(), -1);
}

// A stream that goes away takes what it held with it, and the credit held
// back for the others is given.
TEST(H2Content, AResetStreamsContentIsNoLongerCounted) {
  Rig r;
  r.limits.h2_max_stream_buffered_bytes = 65535;
  r.limits.h2_max_connection_buffered_bytes = 65535;
  r.Open();
  const std::string chunk(16000, 'a');
  r.Feed(Headers(1, Post(), false) + Headers(3, Post(), false));
  r.Feed(Data(1, chunk) + Data(1, chunk) + Data(1, chunk));
  r.Feed(Data(3, chunk) + Data(3, chunk) + Data(3, chunk));
  ASSERT_EQ(Credit(r, 0), 48000u);
  r.Feed(Rst(1, GHTTP_H2_CANCEL));
  // Stream 1's credit comes back as the codec closes it, and stream 3's now
  // that the total is under the cap.
  EXPECT_EQ(Credit(r, 0), 96000u);
}

// RFC 9110 section 10.1.1: the 100 goes when the content is wanted, once, and
// not to a client already sending.
TEST(H2Content, AContinueWhenTheContentIsWanted) {
  Rig r;
  r.Open();
  const Fields expecting = Post({{"expect", "100-continue"}});
  r.Feed(Headers(1, expecting, false) + Headers(3, expecting, false) +
      Headers(5, Post(), false));
  EXPECT_TRUE(r.Of(GHTTP_H2_HEADERS).empty());
  ASSERT_EQ(ghsrv_engine_consume(r.e, r.now, 1, 0), GHSRV_OK);
  ASSERT_EQ(ghsrv_engine_consume(r.e, r.now, 1, 0), GHSRV_OK);
  ASSERT_EQ(ghsrv_engine_consume(r.e, r.now, 5, 0), GHSRV_OK);
  r.Drain();
  ASSERT_EQ(r.Sections(1).size(), 1u) << "[check: h2-100-not-sent]";
  EXPECT_EQ(Value(r.Sections(1)[0], ":status"), "100");
  EXPECT_TRUE(r.Sections(5).empty());
  r.Feed(Data(3, "early"));
  ASSERT_EQ(ghsrv_engine_consume(r.e, r.now, 3, 5), GHSRV_OK);
  r.Drain();
  EXPECT_TRUE(r.Sections(3).empty());
}

// The same with no room in the output: the 100 takes a held interim's place.
TEST(H2Content, AHeldContinueTakesAnotherInterimsPlace) {
  Rig r;
  r.limits.output_max_bytes = 1;
  r.Open();
  r.Feed(Headers(1, Post({{"expect", "100-continue"}}), false));
  r.hold_output = true;
  r.Feed(Ping());
  ASSERT_EQ(Respond(r, 1, Response(103), 0), GHSRV_OK);
  ASSERT_EQ(ghsrv_engine_consume(r.e, r.now, 1, 0), GHSRV_OK);
  r.hold_output = false;
  r.Write();
  r.Write();
  ASSERT_EQ(r.Sections(1).size(), 1u);
  EXPECT_EQ(Value(r.Sections(1)[0], ":status"), "100");
}

// RFC 9110 section 15.5.14: content over the cap is 413, from the length
// declared or by count, and RFC 9113 section 8.1 resets what was not wanted.
TEST(H2Content, ContentOverTheCapIs413) {
  Rig r;
  r.limits.body_max_bytes = 10;
  r.Open();
  r.Feed(Headers(1, Post({{"content-length", "11"}}), false));
  EXPECT_EQ(Status(r, 1), "413") << "[check: h2-413-not-sent]";
  EXPECT_EQ(r.reset(1), GHTTP_H2_NO_ERROR);
  EXPECT_TRUE(r.events.empty());
  r.Feed(Headers(3, Post({{"content-length", "99999999999999999999999"}}),
      false));
  EXPECT_EQ(r.Count(GHSRV_ENGINE_EVENT_HEAD), 0u);

  r.Feed(Headers(5, Post(), false) + Data(5, "0123456789"));
  EXPECT_EQ(r.Count(GHSRV_ENGINE_EVENT_BODY, 5), 1u);
  EXPECT_EQ(Status(r, 5), "");
  r.Feed(Data(5, "x"));
  EXPECT_EQ(Status(r, 5), "413");
  EXPECT_EQ(r.reset(5), GHTTP_H2_NO_ERROR);
  EXPECT_EQ(r.Count(GHSRV_ENGINE_EVENT_CANCELLED, 5), 1u);
  EXPECT_EQ(r.Count(GHSRV_ENGINE_EVENT_BODY, 5), 1u);

  // With a response under way there is no status left to send.
  r.Feed(Headers(7, Post(), false));
  ASSERT_EQ(Respond(r, 7, Response(200), 0), GHSRV_OK);
  r.Feed(Data(7, "0123456789x"));
  EXPECT_EQ(Status(r, 7), "200");
  EXPECT_EQ(r.reset(7), GHTTP_H2_CANCEL);
  EXPECT_EQ(r.Count(GHSRV_ENGINE_EVENT_CANCELLED, 7), 1u);
  EXPECT_EQ(r.goaway(), -1);
}

// ---- Sending bounds ---------------------------------------------------------

// Content is committed only up to the output's bound, and no more than a
// frame of one stream at a time.
TEST(H2Send, ContentIsBoundedByTheOutputAndByTheCall) {
  Rig r;
  r.limits.output_max_bytes = 2000;
  r.Open();
  r.Feed(Headers(1, Get()));
  ASSERT_EQ(Respond(r, 1, Response(200), 0), GHSRV_OK);
  r.hold_output = true;
  const std::string big(100000, 'z');
  EXPECT_EQ(Send(r, 1, big, 0), 2000);
  EXPECT_EQ(Send(r, 1, big, 0), 0) << "[check: h2-data-past-bound]";
  EXPECT_LE(r.waiting(), 2000u + 1024u);

  Rig wide;
  wide.limits.output_max_bytes = 1 << 20;
  wide.Open({{GHTTP_H2_SETTINGS_INITIAL_WINDOW_SIZE, 1 << 20}});
  wide.Feed(WindowUpdate(0, 1 << 20) + Headers(1, Get()));
  ASSERT_EQ(Respond(wide, 1, Response(200), 0), GHSRV_OK);
  EXPECT_EQ(Send(wide, 1, big, 0), 16384) << "[check: h2-quantum]";
}

// Trailers held for room are not flow controlled (RFC 9113 section 6.9): the
// content given up for them no longer runs the clock of a shut window.
TEST(H2Send, HeldTrailersAreNotTimedByAShutWindow) {
  Rig r;
  r.limits.output_max_bytes = 1;
  // The stall is what is timed here, not the floor on the rate.
  r.timeouts.write_rate_window_ms = 120000;
  r.Open({{GHTTP_H2_SETTINGS_INITIAL_WINDOW_SIZE, 1000}});
  r.Feed(Headers(1, Get()));
  ASSERT_EQ(Respond(r, 1, Response(200), 0), GHSRV_OK);
  r.Write();
  EXPECT_EQ(Send(r, 1, std::string(5000, 'z'), 0), 1000);
  const uint64_t stall = static_cast<uint64_t>(r.timeouts.write_stall_ms) +
      r.timeouts.write_rate_grace_ms;
  // Some of the stall passes, then the output fills and the section waits.
  r.Tick(kStart + stall - 1000);
  r.hold_output = true;
  r.Feed(Ping());
  const GHSRV_Field t = Field("x-sum", "abc");
  ASSERT_EQ(ghsrv_engine_send_trailers(r.e, r.now, 1, &t, 1), GHSRV_OK);
  ASSERT_EQ(r.Sections(1).size(), 1u);
  r.Tick(kStart + stall);
  EXPECT_EQ(r.Count(GHSRV_ENGINE_EVENT_CANCELLED, 1), 0u)
      << "[check: h2-held-trailers-timed]";
  r.hold_output = false;
  r.Write();
  r.Write();
  EXPECT_EQ(r.reset(1), -1);
  ASSERT_EQ(r.Sections(1).size(), 2u);
  EXPECT_EQ(r.Sections(1)[1], (Fields{{"x-sum", "abc"}}));
}

// CVE-2019-9511: a window opened an octet at a time draws no frames of one.
TEST(H2Send, ATinyWindowDrawsNoTinyFrames) {
  Rig r;
  r.Open({{GHTTP_H2_SETTINGS_INITIAL_WINDOW_SIZE, 0}});
  r.Feed(Headers(1, Get()));
  ASSERT_EQ(Respond(r, 1, Response(200), 0), GHSRV_OK);
  const std::string big(5000, 'z');
  // The measure is a quarter of an initial window of nothing: one octet, so
  // nothing is taken for nothing, and an octet is taken for an octet.
  EXPECT_EQ(Send(r, 1, big, 0), 0);

  Rig q;
  q.Open({{GHTTP_H2_SETTINGS_INITIAL_WINDOW_SIZE, 8192}});
  q.Feed(Headers(1, Get()));
  ASSERT_EQ(Respond(q, 1, Response(200), 0), GHSRV_OK);
  const std::string all(8192, 'a');
  ASSERT_EQ(Send(q, 1, all, 0), 8192);
  for (int i = 0; i < 1023; i++) {
    q.Feed(WindowUpdate(1, 1) + WindowUpdate(0, 1));
    ASSERT_EQ(Send(q, 1, big, 0), 0) << i << " [check: h2-tiny-data-frame]";
  }
  q.Feed(WindowUpdate(1, 1) + WindowUpdate(0, 1));
  EXPECT_EQ(Send(q, 1, big, 0), 1024);
  // The last of the content goes however small it is.
  q.Feed(WindowUpdate(1, 10) + WindowUpdate(0, 10));
  EXPECT_EQ(Send(q, 1, "0123456789", 1), 10);

  // A client whose window starts at one octet is served an octet (the rule of
  // RFC 9113 section 6.9 it may test by).
  Rig one;
  one.Open({{GHTTP_H2_SETTINGS_INITIAL_WINDOW_SIZE, 1}});
  one.Feed(Headers(1, Get()));
  ASSERT_EQ(Respond(one, 1, Response(200), 0), GHSRV_OK);
  EXPECT_EQ(Send(one, 1, big, 0), 1);
}

// ---- The clocks on what the client has begun --------------------------------

/** Short timers, each with its own period, so that one cannot pass for
 *  another. */
void Quick(Rig & r) {
  r.timeouts.h2_header_block_ms = 1000;
  r.timeouts.h2_settings_ack_ms = 90000;
  r.timeouts.body_stall_ms = 3000;
  r.timeouts.body_rate_window_ms = 2000;
  r.timeouts.body_rate_grace_ms = 500;
  r.timeouts.body_min_bytes_per_second = 100;
}

// RFC 9113 section 4.3: a header block is one thing until END_HEADERS, timed
// from the first octet of its HEADERS frame, head or trailers.
TEST(H2Clocks, AHeaderBlockIsTimedFromItsFirstOctet) {
  const std::string head = Headers(1, Get(), true, false);
  const std::string whole = Headers(1, Get());
  // Cut once the frame's type is in, inside its payload, and before the
  // CONTINUATION that ends it.
  for (const std::string & part :
      {whole.substr(0, 4), whole.substr(0, 20), head}) {
    Rig r;
    Quick(r);
    r.Open();
    r.now = kStart + 10;
    r.Feed(part.substr(0, 1));
    r.now = kStart + 900;
    r.Feed(part.substr(1));
    r.Tick(kStart + 1009);
    EXPECT_EQ(r.goaway(), -1) << part.size();
    r.Tick(kStart + 1010);
    EXPECT_EQ(r.goaway(), GHTTP_H2_ENHANCE_YOUR_CALM)
        << part.size() << " [check: h2-block-untimed]";
    EXPECT_EQ(r.state(), GHSRV_ENGINE_WRITE_DONE);
  }
  // Trailers are a block like any other.
  Rig t;
  Quick(t);
  t.Open();
  t.Feed(Headers(1, Post(), false) +
      Headers(1, {{"x-a", "1"}}).substr(0, 10));
  t.Tick(kStart + 1000);
  EXPECT_EQ(t.goaway(), GHTTP_H2_ENHANCE_YOUR_CALM);
  // A block is timed from its own first octet, not from that of the frame the
  // input was cut in before it.
  Rig after;
  Quick(after);
  after.Open();
  after.Feed(Ping().substr(0, 4));
  after.now = kStart + 999;
  after.Feed(Ping().substr(4) + whole.substr(0, 5));
  after.Tick(kStart + 1998);
  EXPECT_EQ(after.goaway(), -1) << "[check: h2-block-timed-from-the-last-one]";
  after.Tick(kStart + 1999);
  EXPECT_EQ(after.goaway(), GHTTP_H2_ENHANCE_YOUR_CALM);
  // One that ends in time is not held against the connection, nor is the
  // next one timed from the first.
  Rig r;
  Quick(r);
  r.Open();
  r.Feed(head.substr(0, 4));
  r.now = kStart + 999;
  r.Feed(head.substr(4) +
      MakeFrame(GHTTP_H2_CONTINUATION, GHTTP_H2_FLAG_END_HEADERS, 1, "") +
      Headers(3, Get()).substr(0, 5));
  r.Tick(kStart + 1998);
  EXPECT_EQ(r.goaway(), -1);
}

// Content that stops is the stream's failure and no other's.
TEST(H2Clocks, ContentThatStopsResetsItsStream) {
  Rig r;
  Quick(r);
  r.timeouts.body_rate_grace_ms = 60000;
  r.Open();
  r.Feed(Headers(1, Post(), false) + Headers(3, Post(), false));
  r.now = kStart + 2000;
  r.Feed(Data(3, "more"));
  r.Tick(kStart + 2999);
  EXPECT_EQ(r.reset(1), -1);
  r.Tick(kStart + 3000);
  EXPECT_EQ(r.reset(1), GHTTP_H2_CANCEL) << "[check: h2-body-not-timed]";
  EXPECT_EQ(r.Count(GHSRV_ENGINE_EVENT_CANCELLED, 1), 1u);
  EXPECT_EQ(r.reset(3), -1);
  EXPECT_EQ(r.goaway(), -1);
  EXPECT_EQ(r.deadline(), kStart + 5000);
}

// A rate floor beside the stall: an octet now and then keeps no stream.
TEST(H2Clocks, ContentUnderTheRateFloorResetsItsStream) {
  Rig r;
  Quick(r);
  r.Open();
  r.Feed(Headers(1, Post(), false));
  uint64_t at = kStart;
  while (at < kStart + 2400) {
    at += 400;
    r.now = at;
    r.Feed(Data(1, "x"));
    ASSERT_EQ(r.reset(1), -1) << at;
  }
  r.Tick(kStart + 2500);
  EXPECT_EQ(r.reset(1), GHTTP_H2_CANCEL);
}

// The octets of a DATA frame count as they arrive.
TEST(H2Clocks, ALargeFrameArrivingSlowlyIsProgress) {
  Rig r;
  Quick(r);
  r.Open();
  r.Feed(Headers(1, Post(), false));
  const std::string frame = Data(1, std::string(16384, 'd'), true);
  size_t at = 0;
  for (int i = 1; at < frame.size() && i < 100; i++) {
    r.now = kStart + static_cast<uint64_t>(i) * 1000;
    const size_t n = std::min<size_t>(400, frame.size() - at);
    r.Feed(frame.substr(at, n));
    at += n;
    ASSERT_EQ(r.reset(1), -1) << i << " [check: h2-partial-data-not-progress]";
  }
  EXPECT_EQ(r.Count(GHSRV_ENGINE_EVENT_END, 1), 1u);
}

// A client is not held to content it cannot send: not before the 100 it
// waits for, nor while its window is shut.
TEST(H2Clocks, AClientThatCannotSendIsNotBlamed) {
  Rig r;
  Quick(r);
  r.limits.h2_max_stream_buffered_bytes = 1000;
  r.Open();
  r.Feed(Headers(1, Post({{"expect", "100-continue"}}), false));
  r.Feed(Headers(3, Post(), false) + Data(3, std::string(1000, 'x')));
  r.Tick(kStart + 100000);
  EXPECT_EQ(r.reset(1), -1);
  EXPECT_EQ(r.reset(3), -1) << "[check: h2-blocked-stream-blamed]";
  // Once it can, it is timed from then.
  ASSERT_EQ(ghsrv_engine_consume(r.e, r.now, 1, 0), GHSRV_OK);
  ASSERT_EQ(ghsrv_engine_consume(r.e, r.now, 3, 1000), GHSRV_OK);
  r.Drain();
  // Stream 3 has had its grace, so its first window ends two seconds on;
  // stream 1, first timed now, has the grace before it.
  r.Tick(kStart + 101999);
  EXPECT_EQ(r.reset(1), -1);
  EXPECT_EQ(r.reset(3), -1);
  r.Tick(kStart + 102000);
  EXPECT_EQ(r.reset(3), GHTTP_H2_CANCEL);
  r.Tick(kStart + 102499);
  EXPECT_EQ(r.reset(1), -1);
  r.Tick(kStart + 102500);
  EXPECT_EQ(r.reset(1), GHTTP_H2_CANCEL);
}

// ---- The clocks on writing, and on doing nothing ----------------------------

void QuickWrites(Rig & r) {
  r.timeouts.h2_settings_ack_ms = 90000;
  r.timeouts.write_stall_ms = 3000;
  r.timeouts.write_rate_window_ms = 2000;
  r.timeouts.write_rate_grace_ms = 500;
  r.timeouts.write_min_bytes_per_second = 100;
  r.timeouts.h2_idle_ms = 7000;
}

// A stream whose own window the client leaves shut is reset, and it alone.
TEST(H2Clocks, AWindowLeftShutResetsItsStream) {
  Rig r;
  QuickWrites(r);
  r.timeouts.write_rate_window_ms = 90000;
  r.Open({{GHTTP_H2_SETTINGS_INITIAL_WINDOW_SIZE, 0}});
  r.Feed(Headers(1, Get()) + Headers(3, Get()));
  ASSERT_EQ(Respond(r, 1, Response(200), 0), GHSRV_OK);
  ASSERT_EQ(Send(r, 1, "hello", 1), 0);
  // The stall, and the grace that allows for the way there and back.
  r.Tick(kStart + 3499);
  EXPECT_EQ(r.reset(1), -1);
  r.Tick(kStart + 3500);
  EXPECT_EQ(r.reset(1), GHTTP_H2_CANCEL) << "[check: h2-write-not-timed]";
  EXPECT_EQ(r.Count(GHSRV_ENGINE_EVENT_CANCELLED, 1), 1u);
  EXPECT_EQ(r.reset(3), -1);
  EXPECT_EQ(r.goaway(), -1);
}

// An octet of window now and then is progress, and too little of it: the floor
// counts the time the window held the stream back, however it was cut.
TEST(H2Clocks, AWindowOpenedALittleDoesNotRenewTheFloor) {
  Rig r;
  QuickWrites(r);
  r.Open({{GHTTP_H2_SETTINGS_INITIAL_WINDOW_SIZE, 0}});
  r.Feed(Headers(1, Get()));
  ASSERT_EQ(Respond(r, 1, Response(200), 0), GHSRV_OK);
  const std::string big(5000, 'z');
  ASSERT_EQ(Send(r, 1, big, 0), 0);
  uint64_t at = kStart;
  while (at < kStart + 2000) {
    at += 500;
    r.now = at;
    r.Feed(WindowUpdate(1, 1));
    ASSERT_EQ(Send(r, 1, big, 0), 1) << at;
    ASSERT_EQ(r.reset(1), -1) << at;
  }
  r.Tick(kStart + 2500);
  EXPECT_EQ(r.reset(1), GHTTP_H2_CANCEL) << "[check: h2-write-floor]";
}

// What is slow because the transport is, or because the application is, is not
// the stream's doing.
TEST(H2Clocks, ASlowStreamIsOnlyOneItsOwnWindowHolds) {
  Rig r;
  QuickWrites(r);
  r.limits.output_max_bytes = 4000;
  r.Open();
  r.Feed(Headers(1, Get()));
  ASSERT_EQ(Respond(r, 1, Response(200), 0), GHSRV_OK);
  r.hold_output = true;
  const std::string big(20000, 'z');
  ASSERT_EQ(Send(r, 1, big, 0), 4000);
  // The transport takes it all, slowly, and no more is offered.
  for (int i = 1; i <= 20; i++) {
    r.Tick(kStart + static_cast<uint64_t>(i) * 1000);
    r.Write(500);
    ASSERT_EQ(r.Count(GHSRV_ENGINE_EVENT_CANCELLED), 0u)
        << i << " [check: h2-stream-blamed-for-socket]";
  }
  r.Tick(kStart + 60000);
  EXPECT_EQ(r.Count(GHSRV_ENGINE_EVENT_CANCELLED), 0u);
  EXPECT_EQ(r.goaway(), -1);
}

// Output the transport does not take ends the connection, and abortively when
// the GOAWAY is not taken either.
TEST(H2Clocks, OutputNotTakenEndsTheConnection) {
  Rig r;
  QuickWrites(r);
  r.timeouts.write_rate_grace_ms = 60000;
  r.Open();
  r.Feed(Headers(1, Get()));
  r.hold_output = true;
  ASSERT_EQ(Respond(r, 1, Response(200), 0), GHSRV_OK);
  EXPECT_EQ(r.deadline(), kStart + 3000) << "[check: h2-connection-write]";
  r.Tick(kStart + 2999);
  EXPECT_EQ(r.state(), GHSRV_ENGINE_OPEN);
  r.Tick(kStart + 3000);
  EXPECT_EQ(r.state(), GHSRV_ENGINE_WRITE_DONE);
  EXPECT_EQ(r.Count(GHSRV_ENGINE_EVENT_CANCELLED, 1), 1u);
  r.Tick(kStart + 6000);
  EXPECT_EQ(r.state(), GHSRV_ENGINE_ABORTED);
}

// A connection window left shut is the client's doing, whatever else it has
// the server write.
TEST(H2Clocks, AnswersToPingAreNotProgressPastAShutConnectionWindow) {
  Rig r;
  QuickWrites(r);
  r.timeouts.write_rate_grace_ms = 60000;
  r.limits.output_max_bytes = 1 << 20;
  r.Open({{GHTTP_H2_SETTINGS_INITIAL_WINDOW_SIZE, 1 << 20}});
  r.Feed(Headers(1, Get()));
  ASSERT_EQ(Respond(r, 1, Response(200), 0), GHSRV_OK);
  const std::string big(100000, 'z');
  size_t sent = 0;
  for (int i = 0; i < 10 && sent < 65535; i++) {
    sent += static_cast<size_t>(Send(r, 1, big.substr(sent), 0));
  }
  ASSERT_EQ(sent, 65535u);
  for (int i = 1; i < 3; i++) {
    r.now = kStart + static_cast<uint64_t>(i) * 1000;
    r.Feed(Ping());
    ASSERT_EQ(r.goaway(), -1) << i;
  }
  r.Tick(kStart + 3000);
  EXPECT_EQ(r.goaway(), GHTTP_H2_ENHANCE_YOUR_CALM)
      << "[check: h2-ping-counts-as-write]";
}

// RFC 9113 section 9.1: an idle connection is closed, and a PING or a
// SETTINGS does not make it less idle. A stream the client canceled does not
// keep it open while the handler has yet to notice.
TEST(H2Clocks, AnIdleConnectionIsClosed) {
  Rig r;
  QuickWrites(r);
  r.Open();
  r.now = kStart + 4000;
  r.Feed(Ping() + SettingsFrame({}));
  r.Tick(kStart + 6999);
  EXPECT_EQ(r.goaway(), -1);
  r.Tick(kStart + 7000);
  EXPECT_EQ(r.goaway(), GHTTP_H2_NO_ERROR)
      << "[check: h2-ping-restarts-idle]";

  // Idle is from the last exchange's end, and an open one is not idle.
  Rig busy;
  QuickWrites(busy);
  busy.Open();
  busy.Feed(Headers(1, Get()) + Headers(3, Get()));
  busy.Tick(kStart + 50000);
  EXPECT_EQ(busy.goaway(), -1) << "[check: h2-busy-is-idle]";
  ASSERT_EQ(Respond(busy, 1, Response(204), 1), GHSRV_OK);
  busy.Feed(Rst(3, GHTTP_H2_CANCEL));
  busy.Tick(kStart + 56999);
  EXPECT_EQ(busy.goaway(), -1);
  busy.Tick(kStart + 57000);
  EXPECT_EQ(busy.goaway(), GHTTP_H2_NO_ERROR);
}

// ---- Refusals, and what they cost the client --------------------------------

// RFC 9113 sections 5.1.2 and 8.7: no more handlers than the bound, whatever
// the client has reset since (CVE-2023-44487); one more is REFUSED_STREAM.
TEST(H2Refusals, AHandlerHoldsItsPlaceUntilTheApplicationLetsGo) {
  Rig r;
  r.limits.h2_max_dispatched_streams = 2;
  r.Open();
  r.Feed(Headers(1, Get()) + Headers(3, Get()) + Rst(1, GHTTP_H2_CANCEL) +
      Headers(5, Get()));
  EXPECT_EQ(r.Count(GHSRV_ENGINE_EVENT_HEAD, 5), 0u)
      << "[check: h2-rapid-reset]";
  EXPECT_EQ(r.reset(5), GHTTP_H2_REFUSED_STREAM);
  EXPECT_EQ(ghsrv_engine_abort(r.e, r.now, 1), GHSRV_ERR_CANCELLED);
  r.Feed(Headers(7, Get()));
  EXPECT_EQ(r.Count(GHSRV_ENGINE_EVENT_HEAD, 7), 1u);
  EXPECT_EQ(r.goaway(), -1);
}

// CVE-2025-8671: what the client can make the server reset or refuse is
// counted with its own resets, so it cannot be had without end.
TEST(H2Refusals, ARefusalTheClientProvokesIsCounted) {
  // Answered with a status, the request complete.
  Fields bad = Get();
  bad[2].second = "example.org:port";
  Rig answered;
  answered.Open();
  for (uint32_t id = 1; id < 2001 && answered.goaway() < 0; id += 2) {
    answered.Feed(Headers(id, bad));
  }
  EXPECT_EQ(answered.goaway(), GHTTP_H2_ENHANCE_YOUR_CALM)
      << "[check: h2-answers-uncounted]";
  // The same request, the client's stream left open: answered, and reset
  // NO_ERROR (RFC 9113 section 8.1), which is counted as the answer is.
  Rig unfinished;
  unfinished.Open();
  for (uint32_t id = 1; id < 2001 && unfinished.goaway() < 0; id += 2) {
    unfinished.Feed(Headers(id, bad, false));
  }
  EXPECT_EQ(unfinished.goaway(), GHTTP_H2_ENHANCE_YOUR_CALM)
      << "[check: h2-refusals-uncounted]";
  // Refused at the bound on handlers is the server's own refusal: it spends
  // none of the budget of resets, which the client's own resets of streams
  // whose handlers still run have each spent already.
  Rig refused;
  refused.limits.h2_max_dispatched_streams = 1;
  refused.Open();
  refused.Feed(Headers(1, Get()) + Rst(1, GHTTP_H2_CANCEL));
  uint32_t id = 3;
  for (; id < 1001; id += 2) {
    refused.Feed(Headers(id, Get()));
  }
  EXPECT_EQ(refused.goaway(), -1) << "[check: h2-bound-refusal-counted-twice]";
}

// What the server refuses of its own accord has no limit of its own in the
// codec, so a client that goes on sending into a server that is full is ended
// past ten times the budget of resets in an interval, as the budget renews.
TEST(H2Refusals, TheServersOwnRefusalsAreBoundedPerInterval) {
  Rig r;
  r.limits.h2_max_dispatched_streams = 1;
  r.Open();
  // The handler of stream 1 runs on after the client resets it, which is the
  // one reset the client is charged for.
  r.Feed(Headers(1, Get()) + Rst(1, GHTTP_H2_CANCEL));
  uint32_t id = 3;
  auto refuse_some = [&](int n) {
    for (int i = 0; i < n && r.goaway() < 0; i++, id += 2) {
      r.Feed(Headers(id, Get()));
    }
  };
  refuse_some(1500);
  EXPECT_EQ(r.goaway(), -1);
  // A new interval starts the count again: 1500 more are not 3000.
  r.Tick(r.now + 10001);
  refuse_some(1500);
  EXPECT_EQ(r.goaway(), -1) << "[check: h2-pressure-interval-not-renewed]";
  refuse_some(600);
  EXPECT_EQ(r.goaway(), GHTTP_H2_ENHANCE_YOUR_CALM)
      << "[check: h2-pressure-unbounded]";
  EXPECT_EQ(r.state(), GHSRV_ENGINE_WRITE_DONE);
}

// RFC 9113 sections 8.1 and 8.5: a CONNECT is reported whole with its head,
// so one answered afterwards is reset, or its stream would stay half open and
// hold the credit of whatever the client sent on it. One whose client had
// ended the stream is counted as any answer is.
TEST(H2Refusals, AConnectAnsweredAfterItsHeadIsNotLeftOpen) {
  const Fields connect = {
      {":method", "CONNECT"}, {":authority", "example.org:443"}};
  Rig r;
  r.Open();
  r.Feed(Headers(1, connect, false));
  ASSERT_EQ(ghsrv_h2_out_of_memory(r.e, r.now, 1), GHSRV_OK);
  r.Settle();
  EXPECT_EQ(Status(r, 1), "503");
  EXPECT_EQ(r.reset(1), GHTTP_H2_NO_ERROR)
      << "[check: h2-refused-connect-left-open]";

  // One the client had ended is answered at its head, and counted, when what
  // is wrong with it is the client's: a CONNECT names a port.
  const Fields portless = {
      {":method", "CONNECT"}, {":authority", "example.org"}};
  Rig ended;
  ended.Open();
  for (uint32_t id = 1; id < 1001 && ended.goaway() < 0; id += 2) {
    ended.Feed(Headers(id, portless, true));
  }
  EXPECT_EQ(ended.goaway(), GHTTP_H2_ENHANCE_YOUR_CALM)
      << "[check: h2-ended-connect-uncounted]";
  // And one the server could not carry is not counted against the client.
  Rig server_side;
  server_side.Open();
  for (uint32_t id = 1; id < 1001; id += 2) {
    server_side.Feed(Headers(id, connect, true));
    (void)ghsrv_h2_out_of_memory(server_side.e, server_side.now, id);
    server_side.Drain();
    (void)ghsrv_engine_abort(server_side.e, server_side.now, id);
    server_side.Settle();
  }
  EXPECT_EQ(server_side.goaway(), -1)
      << "[check: h2-server-refusals-counted]";
}

// The server's owner refuses a request it cannot carry, before any handler
// sees it.
TEST(H2Refusals, ARequestThatCannotBeCarriedIsRefused) {
  Rig r;
  r.Open();
  r.Feed(Headers(1, Get()) + Headers(3, Post(), false) + Headers(5, Get()));
  ASSERT_EQ(ghsrv_h2_over_budget(r.e, r.now, 1), GHSRV_OK);
  ASSERT_EQ(ghsrv_h2_out_of_memory(r.e, r.now, 3), GHSRV_OK);
  r.Settle();
  EXPECT_EQ(r.reset(1), GHTTP_H2_REFUSED_STREAM);
  EXPECT_EQ(Status(r, 3), "503");
  EXPECT_EQ(r.reset(3), GHTTP_H2_NO_ERROR);
  EXPECT_EQ(r.Count(GHSRV_ENGINE_EVENT_CANCELLED, 1), 1u);
  EXPECT_EQ(r.Count(GHSRV_ENGINE_EVENT_CANCELLED, 3), 1u);
  EXPECT_EQ(ghsrv_h2_over_budget(r.e, r.now, 1), GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_h2_over_budget(r.e, r.now, 7), GHSRV_ERR_INVALID);
  // Once answered, a request has been processed: REFUSED_STREAM would be a
  // lie that invites it to be sent again.
  ASSERT_EQ(Respond(r, 5, Response(200), 0), GHSRV_OK);
  EXPECT_EQ(ghsrv_h2_over_budget(r.e, r.now, 5), GHSRV_ERR_INVALID)
      << "[check: h2-refused-after-response]";
  EXPECT_EQ(r.reset(5), -1);
}

// RFC 8470 section 5.2: 425 on the stream alone, `RST_STREAM NO_ERROR` when
// the request is not complete (RFC 9113 section 8.1), nothing a cache could
// keep it by, and nothing more reported of the exchange.
TEST(H2TooEarly, ARequestIsAnswered425OnItsStreamAlone) {
  Rig r;
  r.Open();
  r.Feed(Headers(1, Get()) + Headers(3, Post(), false) + Headers(5, Get()));
  const size_t events = r.events.size();
  ASSERT_EQ(ghsrv_h2_too_early(r.e, r.now, 1), GHSRV_OK);
  ASSERT_EQ(ghsrv_h2_too_early(r.e, r.now, 3), GHSRV_OK);
  r.Drain();
  r.Settle();
  EXPECT_EQ(Status(r, 1), "425");
  EXPECT_EQ(Status(r, 3), "425");
  EXPECT_EQ(r.reset(1), -1);
  EXPECT_EQ(r.reset(3), GHTTP_H2_NO_ERROR)
      << "[check: early-425-h2-incomplete-open]";
  EXPECT_EQ(r.events.size(), events) << "[check: early-425-h2-event]";
  const std::vector<Fields> head = r.Sections(1);
  ASSERT_EQ(head.size(), 1u);
  EXPECT_EQ(Value(head[0], "cache-control"), "");
  EXPECT_EQ(Value(head[0], "etag"), "");
  EXPECT_EQ(Value(head[0], "expires"), "");
  EXPECT_EQ(ghsrv_h2_too_early(r.e, r.now, 1), GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_h2_too_early(r.e, r.now, 9), GHSRV_ERR_INVALID);
  ASSERT_EQ(Respond(r, 5, Response(200), 0), GHSRV_OK);
  EXPECT_EQ(ghsrv_h2_too_early(r.e, r.now, 5), GHSRV_ERR_INVALID)
      << "[check: early-425-h2-after-head]";
}

TEST(H2TooEarly, ItCarriesThePolicyAsOtherResponsesDo) {
  Rig r;
  r.Open();
  ASSERT_EQ(ghsrv_engine_set_secure(r.e, 1), GHSRV_OK);
  ghsrv_engine_set_hsts(r.e, "max-age=7");
  Fields get = Get();
  get[1].second = "https";
  r.Feed(Headers(1, get));
  ASSERT_EQ(ghsrv_h2_too_early(r.e, r.now, 1), GHSRV_OK);
  r.Drain();
  r.Settle();
  const std::vector<Fields> head = r.Sections(1);
  ASSERT_EQ(head.size(), 1u);
  EXPECT_EQ(Value(head[0], "strict-transport-security"), "max-age=7");
}

// The requests were well formed, and every one of a gateway's may be early: a
// 425 spends neither the peer's budget of resets nor this end's bound on its
// own refusals, however many there are and however they end.
TEST(H2TooEarly, ManyOfThemDoNotEndTheConnection) {
  for (const bool ended : {true, false}) {
    Rig r;
    r.Open();
    uint32_t id = 1;
    for (int i = 0; i < 4000 && r.goaway() < 0; i++, id += 2) {
      r.Feed(Headers(id, ended ? Get() : Post(), ended));
      ASSERT_EQ(ghsrv_h2_too_early(r.e, r.now, id), GHSRV_OK) << i;
      r.Drain();
      r.Settle();
    }
    EXPECT_EQ(r.goaway(), -1) << "[check: early-425-h2-counted] " << ended;
    EXPECT_EQ(r.state(), GHSRV_ENGINE_OPEN);
  }
}

// ---- The end of a connection ------------------------------------------------

/** The last stream id and the code of each GOAWAY written, in order. */
std::vector<std::pair<uint32_t, uint32_t>> Goaways(const Rig & r) {
  std::vector<std::pair<uint32_t, uint32_t>> out;
  for (const Frame & f : r.Of(GHTTP_H2_GOAWAY)) {
    out.emplace_back(Read32(f.payload, 0), Read32(f.payload, 4));
  }
  return out;
}

/** The client's answer to the PING the engine sent last. */
std::string Pong(const Rig & r) {
  const std::vector<Frame> pings = r.Of(GHTTP_H2_PING);
  return pings.empty() ? std::string() : Ping(pings.back().payload, true);
}

const uint32_t kNoStream = 0x7fffffff;

// RFC 9113 section 6.8: a GOAWAY that names no stream, then, once the client
// has answered a PING sent after it, one that names the last taken.
TEST(H2Drain, AShutdownIsTwoGoaways) {
  Rig r;
  r.Open();
  r.Feed(Headers(1, Get()));
  ASSERT_EQ(ghsrv_engine_shutdown(r.e, r.now, r.now + 60000), GHSRV_OK);
  r.Drain();
  ASSERT_EQ(Goaways(r).size(), 1u);
  EXPECT_EQ(Goaways(r)[0].first, kNoStream);
  EXPECT_EQ(Goaways(r)[0].second, GHTTP_H2_NO_ERROR);
  ASSERT_EQ(r.Of(GHTTP_H2_PING).size(), 1u);
  // What the client sent before it saw the GOAWAY is served, and an answer to
  // some other PING says nothing.
  r.Feed(Headers(3, Get()) + Ping("12345678", true));
  EXPECT_EQ(r.Count(GHSRV_ENGINE_EVENT_HEAD, 3), 1u);
  EXPECT_EQ(Goaways(r).size(), 1u) << "[check: h2-foreign-ping-ack]";
  r.Feed(Pong(r));
  ASSERT_EQ(Goaways(r).size(), 2u) << "[check: h2-drain-no-final]";
  EXPECT_EQ(Goaways(r)[1].first, 3u);
  r.Feed(Headers(5, Get()));
  EXPECT_EQ(r.Count(GHSRV_ENGINE_EVENT_HEAD, 5), 0u);
  ASSERT_EQ(Respond(r, 1, Response(204), 1), GHSRV_OK);
  EXPECT_EQ(r.state(), GHSRV_ENGINE_OPEN);
  ASSERT_EQ(Respond(r, 3, Response(204), 1), GHSRV_OK);
  EXPECT_EQ(r.state(), GHSRV_ENGINE_WRITE_DONE);
  r.Drain();
  EXPECT_EQ(Status(r, 3), "204");
}

// The answer is waited for no longer than the SETTINGS acknowledgement is, and
// never past the drain's own end, which cancels what is left.
TEST(H2Drain, TheDeadlineBoundsTheWaitAndTheExchanges) {
  Rig waits;
  waits.timeouts.h2_settings_ack_ms = 4000;
  waits.Open();
  waits.Feed(Headers(1, Get()));
  ASSERT_EQ(ghsrv_engine_shutdown(waits.e, waits.now, kStart + 60000),
      GHSRV_OK);
  waits.Drain();
  waits.Tick(kStart + 3999);
  EXPECT_EQ(Goaways(waits).size(), 1u);
  waits.Tick(kStart + 4000);
  EXPECT_EQ(Goaways(waits).size(), 2u);
  EXPECT_EQ(waits.state(), GHSRV_ENGINE_OPEN);

  Rig r;
  r.Open();
  r.Feed(Headers(1, Get()));
  ASSERT_EQ(ghsrv_engine_shutdown(r.e, r.now, kStart + 100), GHSRV_OK);
  // A later call brings the end no later.
  ASSERT_EQ(ghsrv_engine_shutdown(r.e, r.now, kStart + 9000), GHSRV_OK);
  r.Drain();
  r.Tick(kStart + 99);
  EXPECT_EQ(Goaways(r).size(), 1u);
  r.Tick(kStart + 100);
  ASSERT_EQ(Goaways(r).size(), 2u) << "[check: h2-ping-past-drain]";
  EXPECT_EQ(Goaways(r)[1].first, 1u);
  EXPECT_EQ(r.state(), GHSRV_ENGINE_CLOSED) << "[check: h2-drain-not-timed]";
  EXPECT_EQ(r.Count(GHSRV_ENGINE_EVENT_CANCELLED, 1), 1u);

  // A client that reads nothing does not hold the drain.
  Rig stuck;
  stuck.Open();
  stuck.Feed(Headers(1, Get()));
  stuck.hold_output = true;
  ASSERT_EQ(ghsrv_engine_shutdown(stuck.e, stuck.now, kStart + 100),
      GHSRV_OK);
  stuck.Tick(kStart + 100);
  EXPECT_EQ(stuck.state(), GHSRV_ENGINE_ABORTED);
}

// An idle connection ends by the same two steps.
TEST(H2Drain, AnIdleConnectionEndsInTwoSteps) {
  Rig r;
  r.timeouts.h2_idle_ms = 5000;
  r.timeouts.h2_settings_ack_ms = 2000;
  r.Open();
  r.Tick(kStart + 5000);
  ASSERT_EQ(Goaways(r).size(), 1u);
  EXPECT_EQ(Goaways(r)[0].first, kNoStream) << "[check: h2-idle-abrupt]";
  // A request already on its way is served.
  r.Feed(Headers(1, Get()) + Pong(r));
  EXPECT_EQ(r.Count(GHSRV_ENGINE_EVENT_HEAD, 1), 1u);
  ASSERT_EQ(Goaways(r).size(), 2u);
  EXPECT_EQ(Goaways(r)[1].first, 1u);
  ASSERT_EQ(Respond(r, 1, Response(204), 1), GHSRV_OK);
  EXPECT_EQ(r.state(), GHSRV_ENGINE_WRITE_DONE);
}

TEST(H2End, AClientsGoawayLetsWhatIsOpenFinish) {
  Rig r;
  r.Open();
  r.Feed(Headers(1, Get()) + Goaway(0, GHTTP_H2_NO_ERROR));
  EXPECT_EQ(r.state(), GHSRV_ENGINE_OPEN) << "[check: h2-peer-goaway-cuts]";
  EXPECT_EQ(r.Count(GHSRV_ENGINE_EVENT_CANCELLED), 0u);
  ASSERT_EQ(Respond(r, 1, Response(204), 1), GHSRV_OK);
  EXPECT_EQ(r.state(), GHSRV_ENGINE_WRITE_DONE);
  r.Drain();
  EXPECT_EQ(Status(r, 1), "204");
  EXPECT_EQ(r.goaway(), GHTTP_H2_NO_ERROR);

  Rig angry;
  angry.Open();
  angry.Feed(Headers(1, Get()) + Goaway(0, GHTTP_H2_INTERNAL_ERROR));
  EXPECT_EQ(angry.state(), GHSRV_ENGINE_WRITE_DONE);
  EXPECT_EQ(angry.Count(GHSRV_ENGINE_EVENT_CANCELLED, 1), 1u);
}

// A client that has closed its side is answered for what it sent whole, and
// nothing waits for what it can no longer send.
TEST(H2End, AClosedClientIsServedWhatItSentWhole) {
  Rig r;
  r.Open();
  r.Feed(Headers(1, Get()) + Headers(3, Post(), false) + Data(3, "half"));
  r.Finish();
  EXPECT_EQ(r.Count(GHSRV_ENGINE_EVENT_CANCELLED, 3), 1u)
      << "[check: h2-eof-incomplete-kept]";
  EXPECT_EQ(r.reset(3), GHTTP_H2_CANCEL);
  EXPECT_EQ(r.state(), GHSRV_ENGINE_OPEN);
  EXPECT_FALSE(ghsrv_engine_wants_read(r.e));
  EXPECT_EQ(r.deadline(), GHSRV_DEADLINE_NONE);
  ASSERT_EQ(Respond(r, 1, Response(204), 1), GHSRV_OK);
  EXPECT_EQ(r.state(), GHSRV_ENGINE_CLOSED);
  r.Drain();
  EXPECT_EQ(Status(r, 1), "204");

  // A response the window will never let out is given up.
  Rig shut;
  shut.Open({{GHTTP_H2_SETTINGS_INITIAL_WINDOW_SIZE, 0}});
  shut.Feed(Headers(1, Get()));
  shut.Finish();
  ASSERT_EQ(Respond(shut, 1, Response(200), 0), GHSRV_OK);
  EXPECT_EQ(Send(shut, 1, "never", 1), 0);
  shut.Settle();
  EXPECT_EQ(shut.Count(GHSRV_ENGINE_EVENT_CANCELLED, 1), 1u)
      << "[check: h2-eof-waits-for-window]";
  EXPECT_EQ(shut.state(), GHSRV_ENGINE_CLOSED);
}

// RFC 9113 section 9.2.1: a renegotiation on an HTTP/2 connection ends it.
TEST(H2End, ARenegotiationEndsTheConnection) {
  Rig r;
  r.Open();
  r.Feed(Headers(1, Get()));
  ASSERT_EQ(ghsrv_h2_renegotiation(r.e, r.now), GHSRV_OK);
  r.Drain();
  r.Settle();
  EXPECT_EQ(r.goaway(), GHTTP_H2_PROTOCOL_ERROR)
      << "[check: h2-renegotiation-ignored]";
  EXPECT_EQ(r.Count(GHSRV_ENGINE_EVENT_CANCELLED, 1), 1u);
  EXPECT_EQ(r.state(), GHSRV_ENGINE_WRITE_DONE);
  EXPECT_EQ(ghsrv_h2_renegotiation(NULL, r.now), GHSRV_ERR_INVALID);
}

// A connection already on its way out has said what ends it, and a
// renegotiation adds nothing to it.
TEST(H2End, ARenegotiationAfterTheEndWritesNothing) {
  Rig r;
  r.Open();
  ASSERT_EQ(ghsrv_engine_shutdown(r.e, r.now, r.now + 5000), GHSRV_OK);
  r.Drain();
  r.Write();
  r.Feed(Ping("ghsrvdrn", true));
  r.Settle();
  ASSERT_NE(r.state(), GHSRV_ENGINE_OPEN);
  r.Write();
  const size_t written = r.frames.size();
  ASSERT_EQ(ghsrv_h2_renegotiation(r.e, r.now), GHSRV_OK);
  r.Write();
  EXPECT_EQ(r.frames.size(), written) << "[check: h2-renegotiation-after-the-end]";
}

// A head held for room is written when room comes. If that fails the
// connection, the engine says so there and then.
TEST(H2End, AFailureWhileAHeldHeadIsWrittenEndsTheConnectionAtOnce) {
  int failed = 0;
  for (long at = 0; at < 24; at++) {
    SCOPED_TRACE(at);
    Counting memory;
    Rig r;
    r.allocator = &memory.allocator;
    r.limits.output_max_bytes = 1;
    r.Open();
    r.Feed(Headers(1, Get()));
    r.hold_output = true;
    r.Feed(Ping());
    const std::string large(9000, 'h');
    const std::vector<GHSRV_Field> own = {Field("x-long", large.c_str())};
    ASSERT_EQ(Respond(r, 1, Response(200, own), 1), GHSRV_OK);
    size_t n = 0;
    (void)ghsrv_engine_output(r.e, &n);
    ASSERT_GT(n, 0u);
    memory.sticky = true;
    memory.fail_at = static_cast<long>(memory.allocations.load()) + at;
    ASSERT_EQ(ghsrv_engine_output_consume(r.e, r.now, n), GHSRV_OK);
    const GHSRV_EngineCloseState state = r.state();
    memory.fail_at = -1;
    memory.sticky = false;
    const uint8_t * out = ghsrv_engine_output(r.e, &n);
    bool goaway = false;
    for (size_t i = 0; i + 9 <= n;) {
      const size_t length = (size_t{out[i]} << 16) | (size_t{out[i + 1]} << 8) |
          out[i + 2];
      goaway = goaway || out[i + 3] == GHTTP_H2_GOAWAY;
      i += 9 + length;
    }
    if (goaway) {
      failed++;
      EXPECT_NE(state, GHSRV_ENGINE_OPEN)
          << "[check: h2-held-write-failure-unnoticed]";
    }
  }
  EXPECT_GT(failed, 0);
}

// ---- Published attacks ------------------------------------------------------
//
// One test a class, each against the CVE record that names it (tools/specs),
// read whole and an octet at a time.

/** Each way the attacker's bytes may be cut. */
const size_t kCuts[] = {SIZE_MAX, 1};

/** The frames the client has to send before the connection is ended, out of
 *  at most @p most; 0 when it never is. */
int EndsAfter(Rig & r, const std::string & frame, int most) {
  for (int i = 1; i <= most; i++) {
    r.Feed(frame);
    if (r.goaway() >= 0) {
      EXPECT_EQ(r.goaway(), GHTTP_H2_ENHANCE_YOUR_CALM);
      return i;
    }
  }
  return 0;
}

// CVE-2019-9512.
TEST(H2Abuse, APingFloodEndsTheConnection) {
  for (size_t cut : kCuts) {
    Rig r;
    r.cut = cut;
    r.Open();
    EXPECT_EQ(EndsAfter(r, Ping(), 100), 33) << "[check: h2-ping-flood]";
  }
}

// CVE-2019-9513: the PRIORITY scheme is gone (RFC 9113 section 5.3), and the
// frames are only counted.
TEST(H2Abuse, APriorityFloodEndsTheConnection) {
  const std::string priority =
      MakeFrame(GHTTP_H2_PRIORITY, 0, 1, U32(0) + std::string(1, 16));
  for (size_t cut : kCuts) {
    Rig r;
    r.cut = cut;
    r.Open();
    EXPECT_EQ(EndsAfter(r, priority, 2000), 1001)
        << "[check: h2-priority-flood]";
  }
}

// CVE-2019-9514, CVE-2023-44487: the streams let go of at once, so that only
// the count of resets stands against it.
TEST(H2Abuse, AResetFloodEndsTheConnection) {
  for (size_t cut : kCuts) {
    Rig r;
    r.cut = cut;
    r.Open();
    int i = 0;
    for (uint32_t id = 1; i < 400 && r.goaway() < 0; id += 2, i++) {
      r.Feed(Headers(id, Get()) + Rst(id, GHTTP_H2_CANCEL));
      (void)ghsrv_engine_abort(r.e, r.now, id);
      r.Drain();
    }
    EXPECT_EQ(i, 201) << "[check: h2-reset-flood]";
    EXPECT_EQ(r.goaway(), GHTTP_H2_ENHANCE_YOUR_CALM);
  }
}

// CVE-2019-9515, and CVE-2026-78669, whose SETTINGS change the initial window
// under many open streams.
TEST(H2Abuse, ASettingsFloodEndsTheConnection) {
  for (size_t cut : kCuts) {
    Rig r;
    r.cut = cut;
    r.Open();
    const int after = EndsAfter(r, SettingsFrame(), 100);
    // The preface's own two count against the same interval.
    EXPECT_TRUE(after > 25 && after <= 32)
        << after << " [check: h2-settings-flood]";

    Rig busy;
    busy.cut = cut;
    busy.Open();
    for (uint32_t id = 1; id < 200; id += 2) {
      busy.Feed(Headers(id, Get()));
    }
    const std::string churn =
        SettingsFrame({{GHTTP_H2_SETTINGS_INITIAL_WINDOW_SIZE, 1}}) +
        SettingsFrame({{GHTTP_H2_SETTINGS_INITIAL_WINDOW_SIZE, 1 << 20}});
    EXPECT_GT(EndsAfter(busy, churn, 100), 0);
    EXPECT_EQ(busy.Count(GHSRV_ENGINE_EVENT_CANCELLED), 100u);
  }
}

// CVE-2019-9516: a field with no name is that request's error (RFC 9113
// section 8.2.1) and reaches no handler.
TEST(H2Abuse, AnEmptyFieldNameIsItsStreamsError) {
  for (size_t cut : kCuts) {
    Rig r;
    r.cut = cut;
    r.Open();
    r.Feed(Headers(1, Get({{"", "x"}})));
    EXPECT_EQ(r.reset(1), GHTTP_H2_PROTOCOL_ERROR);
    EXPECT_TRUE(r.events.empty());
    EXPECT_EQ(r.goaway(), -1) << "[check: h2-stream-error-ends-connection]";
    r.Feed(Headers(3, Get()));
    EXPECT_EQ(r.Count(GHSRV_ENGINE_EVENT_HEAD, 3), 1u);
  }
}

// CVE-2019-9517: every window wide open and the socket never read.
TEST(H2Abuse, AClientThatReadsNothingHoldsNoMoreThanTheBound) {
  Counting memory;
  Rig r;
  r.allocator = &memory.allocator;
  r.limits.output_max_bytes = 65536;
  r.Open({{GHTTP_H2_SETTINGS_INITIAL_WINDOW_SIZE, 0x7fffffff}});
  r.Feed(WindowUpdate(0, 0x7fffffff - 65535));
  for (uint32_t id = 1; id < 200; id += 2) {
    r.Feed(Headers(id, Get()));
  }
  r.hold_output = true;
  const std::string big(100000, 'z');
  for (uint32_t id = 1; id < 200; id += 2) {
    ASSERT_EQ(Respond(r, id, Response(200), 0), GHSRV_OK);
    for (int i = 0; i < 8; i++) {
      ASSERT_GE(Send(r, id, big, 0), 0);
    }
  }
  EXPECT_LE(r.waiting(), 65536u + 4096u) << "[check: h2-internal-buffering]";
  r.Tick(kStart + r.timeouts.write_stall_ms);
  EXPECT_EQ(r.state(), GHSRV_ENGINE_WRITE_DONE);
  EXPECT_LT(memory.peak.load(), size_t{4} << 20);
}

// CVE-2026-44909, CVE-2026-59173: every stream's window shut. Nothing of a
// response is held for a window it cannot pass, and each stream is timed out.
TEST(H2Abuse, ShutWindowsHoldNoContent) {
  Counting memory;
  Rig r;
  r.allocator = &memory.allocator;
  r.Open({{GHTTP_H2_SETTINGS_INITIAL_WINDOW_SIZE, 0}});
  const std::string big(100000, 'z');
  for (uint32_t id = 1; id < 200; id += 2) {
    r.Feed(Headers(id, Get()));
    ASSERT_EQ(Respond(r, id, Response(200), 0), GHSRV_OK);
    ASSERT_EQ(Send(r, id, big, 1), 0);
  }
  EXPECT_LT(memory.peak.load(), size_t{4} << 20);
  r.Tick(kStart + r.timeouts.write_stall_ms);
  EXPECT_EQ(r.Count(GHSRV_ENGINE_EVENT_CANCELLED), 100u)
      << "[check: h2-stalled-streams-kept]";
  EXPECT_EQ(r.Of(GHTTP_H2_RST_STREAM).size(), 100u);
}

// CVE-2019-9518: frames that carry nothing.
TEST(H2Abuse, FramesThatCarryNothingEndTheConnection) {
  for (size_t cut : kCuts) {
    Rig data;
    data.cut = cut;
    data.Open();
    data.Feed(Headers(1, Post(), false));
    EXPECT_EQ(EndsAfter(data, Data(1, ""), 100), 33)
        << "[check: h2-empty-data]";

    Rig block;
    block.cut = cut;
    block.Open();
    block.Feed(Headers(1, Get(), true, false));
    const std::string empty = MakeFrame(GHTTP_H2_CONTINUATION, 0, 1, "");
    EXPECT_EQ(EndsAfter(block, empty, 100), 17)
        << "[check: h2-empty-continuation]";
  }
}

/** A literal with incremental indexing and a new name (RFC 7541 section
 *  6.2.1), which puts the field in the dynamic table. */
std::string Indexed(const std::string & name, const std::string & value) {
  std::string s(1, '\x40');
  HpackInt(s, name.size());
  s += name;
  HpackInt(s, value.size());
  return s + value;
}

// CVE-2016-6581: one large field in the table, then an octet a copy.
TEST(H2Abuse, AnHpackBombIsNotExpanded) {
  std::string block = Block(Get());
  block += Indexed("x-bomb", std::string(4000, 'a'));
  block += std::string(4000, '\xbe'); // Indexed field 62, the newest.
  for (size_t cut : kCuts) {
    Counting memory;
    Rig r;
    r.allocator = &memory.allocator;
    r.cut = cut;
    r.Open();
    r.Feed(MakeFrame(GHTTP_H2_HEADERS,
        GHTTP_H2_FLAG_END_HEADERS | GHTTP_H2_FLAG_END_STREAM, 1, block));
    EXPECT_LT(memory.peak.load(), size_t{1} << 20) << "[check: h2-hpack-bomb]";
    EXPECT_EQ(r.Count(GHSRV_ENGINE_EVENT_HEAD), 0u);
  }
}

// CVE-2026-49975: a header list of very many small fields, cookie crumbs
// among them (RFC 9113 section 8.2.3), and the stream then held by its window.
TEST(H2Abuse, ManySmallFieldsAreRefused) {
  Fields crumbs;
  for (int i = 0; i < 500; i++) {
    crumbs.push_back({"cookie", "a=b"});
  }
  Fields many;
  for (int i = 0; i < 200; i++) {
    many.push_back({"x-n", "v"});
  }
  for (size_t cut : kCuts) {
    Rig r;
    r.cut = cut;
    r.Open();
    r.Feed(Headers(1, Get(crumbs)));
    EXPECT_EQ(r.Count(GHSRV_ENGINE_EVENT_HEAD), 0u)
        << "[check: h2-cookie-crumbs]";
    r.Feed(Headers(3, Get(many)));
    EXPECT_EQ(r.Count(GHSRV_ENGINE_EVENT_HEAD), 0u)
        << "[check: h2-field-count]";
    // Each is answered, 431, and the connection goes on (RFC 9110 section
    // 5.4; RFC 9113 section 10.5.1).
    EXPECT_EQ(Status(r, 1), "431") << "[check: h2-oversize-answered]";
    EXPECT_EQ(Status(r, 3), "431");
    EXPECT_EQ(r.goaway(), -1);
    r.Feed(Headers(5, Get()));
    EXPECT_EQ(r.Count(GHSRV_ENGINE_EVENT_HEAD), 1u);
  }
}

TEST(H2Abuse, WindowUpdatesDoNotRenewAHeldStreamsTime) {
  Rig r;
  QuickWrites(r);
  r.Open({{GHTTP_H2_SETTINGS_INITIAL_WINDOW_SIZE, 0}});
  r.Feed(Headers(1, Get()));
  ASSERT_EQ(Respond(r, 1, Response(200), 0), GHSRV_OK);
  const std::string big(5000, 'z');
  ASSERT_EQ(Send(r, 1, big, 0), 0);
  // An octet of window, taken at once: the stream is held again each time.
  uint64_t at = kStart;
  for (int i = 0; i < 20 && r.Count(GHSRV_ENGINE_EVENT_CANCELLED) == 0; i++) {
    at += 400;
    r.Tick(at);
    r.Feed(WindowUpdate(1, 1));
    (void)Send(r, 1, big, 0);
  }
  EXPECT_LE(at, kStart + 3200) << "[check: h2-window-update-restarts-rate]";
  EXPECT_EQ(r.reset(1), GHTTP_H2_CANCEL);
}

// CVE-2026-123863: an engine destroyed with its streams in every state frees
// everything.
TEST(H2Abuse, AConnectionTornDownInAnyStateLeaksNothing) {
  Counting memory;
  {
    Rig r;
    r.allocator = &memory.allocator;
    r.limits.output_max_bytes = 2000;
    r.Open();
    r.Feed(Headers(1, Post(), false) + Headers(3, Get()) +
        Headers(5, Get()) + Headers(7, Post(), false));
    // Answered before its body ended; canceled and not let go of; a head and
    // trailers held for room; and a frame cut in the middle.
    ASSERT_EQ(Respond(r, 1, Response(204), 1), GHSRV_OK);
    r.Feed(Rst(3, GHTTP_H2_CANCEL));
    r.hold_output = true;
    ASSERT_EQ(Respond(r, 5, Response(200), 0), GHSRV_OK);
    (void)Send(r, 5, std::string(4000, 'z'), 0);
    ASSERT_EQ(Respond(r, 7, Response(103), 0), GHSRV_OK);
    ASSERT_EQ(Respond(r, 7, Response(200), 0), GHSRV_OK);
    r.Feed(Data(7, "cut here").substr(0, 12));
  }
  EXPECT_EQ(memory.in_use.load(), 0u) << "[check: h2-teardown-leak]";
}

// The other side of every bound: a client that does nothing wrong, for a long
// time.
TEST(H2Abuse, AnHonestLongConnectionIsNotEnded) {
  Rig r;
  r.Open();
  uint32_t id = 1;
  for (int i = 0; i < 10000; i++, id += 2) {
    r.now += 500;
    r.Feed(Headers(id, Get()) + Ping());
    ASSERT_EQ(r.goaway(), -1) << i << " [check: h2-honest-client-ended]";
    ASSERT_EQ(Respond(r, id, Response(204), 1), GHSRV_OK);
  }
  EXPECT_EQ(r.Count(GHSRV_ENGINE_EVENT_HEAD), 10000u);
}

// Frames of a type nothing defines are ignored (RFC 9113 section 5.5), and
// counted.
TEST(H2Abuse, AFloodOfUnknownFramesEndsTheConnection) {
  for (size_t cut : kCuts) {
    Rig r;
    r.cut = cut;
    r.Open();
    r.Feed(Headers(1, Post(), false));
    EXPECT_EQ(EndsAfter(r, MakeFrame(0xbb, 0, 1, "x"), 2000), 1001)
        << "[check: h2-unknown-flood]";
  }
}

// Frames for a stream that is over: a WINDOW_UPDATE is ignored and counted
// (RFC 9113 section 6.9), content the client has no right to send is answered
// with a reset and counted with every other reset it provokes (CVE-2025-8671).
TEST(H2Abuse, AFloodOfFramesForClosedStreamsEndsTheConnection_CVE_2025_8671) {
  for (size_t cut : kCuts) {
    Rig done;
    done.cut = cut;
    done.Open();
    done.Feed(Headers(1, Get()));
    ASSERT_EQ(Respond(done, 1, Response(204), 1), GHSRV_OK);
    EXPECT_EQ(EndsAfter(done, WindowUpdate(1, 1), 2000), 1001)
        << "[check: h2-closed-window-update-flood]";

    // Content on a stream the client itself reset is not provoked but
    // forbidden (RFC 9113 section 5.1): the first is the last.
    Rig reset;
    reset.cut = cut;
    reset.Open();
    reset.Feed(Headers(1, Post(), false) + Rst(1, GHTTP_H2_CANCEL));
    reset.Feed(Data(1, "x"));
    EXPECT_EQ(reset.goaway(), GHTTP_H2_STREAM_CLOSED);
  }
}

// The other side of each count: a client that sends as much of a thing as an
// interval allows, interval after interval, is not ended (CVE-2019-9512,
// CVE-2019-9513, CVE-2019-9514, CVE-2019-9515, CVE-2019-9518).
TEST(H2Abuse, WhatEachIntervalAllowsIsAllowedAgain) {
  struct Kind {
    const char * name;
    int per_interval;
    std::function<void(Rig &, uint32_t)> one;
  };
  const std::vector<Kind> kinds = {
      {"ping", 32, [](Rig & r, uint32_t) { r.Feed(Ping()); }},
      {"settings", 30, [](Rig & r, uint32_t) { r.Feed(SettingsFrame()); }},
      {"priority", 1000,
          [](Rig & r, uint32_t) {
            r.Feed(MakeFrame(GHTTP_H2_PRIORITY, 0, 1,
                U32(0) + std::string(1, 16)));
          }},
      {"unknown", 1000,
          [](Rig & r, uint32_t) { r.Feed(MakeFrame(0xbb, 0, 0, "x")); }},
      // Counted from the last content, not by the interval.
      {"empty data", 32,
          [](Rig & r, uint32_t) { r.Feed(Data(1, "") + Data(1, "x")); }},
      {"reset", 200,
          [](Rig & r, uint32_t id) {
            r.Feed(Headers(id, Get()) + Rst(id, GHTTP_H2_CANCEL));
            (void)ghsrv_engine_abort(r.e, r.now, id);
          }},
      {"refused", 200,
          [](Rig & r, uint32_t id) {
            Fields bad = Get();
            bad[2].second = "example.org:port";
            r.Feed(Headers(id, bad));
          }},
  };
  for (const Kind & kind : kinds) {
    Rig r;
    r.timeouts.body_stall_ms = 1u << 30;
    r.timeouts.body_rate_window_ms = 1u << 30;
    r.timeouts.body_rate_grace_ms = 1u << 30;
    r.Open();
    r.Feed(Headers(1, Post(), false));
    uint32_t id = 3;
    for (int interval = 0; interval < 4 && r.goaway() < 0; interval++) {
      r.Tick(kStart + static_cast<uint64_t>(interval) * 11000);
      for (int i = 0; i < kind.per_interval - 2 && r.goaway() < 0;
           i++, id += 2) {
        kind.one(r, id);
        r.Drain();
      }
    }
    EXPECT_EQ(r.goaway(), -1) << kind.name << " [check: h2-honest-rate-ended]";
  }
}

// The two halves of the HTTP/2 bomb together (CVE-2026-49975): every stream
// there may be opens with as large a header list as is taken, takes no
// content, and offers an octet of window now and then.
TEST(H2Abuse, ManyFieldsAndAHeldWindowTogetherCostABoundedTime_CVE_2026_49975) {
  Fields much;
  for (int i = 0; i < 250; i++) {
    much.push_back({"cookie", "a=b"});
  }
  for (int i = 0; i < 90; i++) {
    much.push_back({"x-n", "v"});
  }
  Counting memory;
  Rig r;
  r.allocator = &memory.allocator;
  QuickWrites(r);
  r.timeouts.write_min_bytes_per_second = 1000;
  r.Open({{GHTTP_H2_SETTINGS_INITIAL_WINDOW_SIZE, 0}});
  // The connection's own window is wide, so that only the streams' are held.
  r.Feed(WindowUpdate(0, 1u << 24));
  const std::string big(100000, 'z');
  for (uint32_t id = 1; id < 200; id += 2) {
    r.Feed(Headers(id, Get(much)));
    ASSERT_EQ(Respond(r, id, Response(200), 0), GHSRV_OK) << id;
    ASSERT_EQ(Send(r, id, big, 0), 0);
  }
  ASSERT_EQ(r.Count(GHSRV_ENGINE_EVENT_HEAD), 100u);
  uint64_t at = kStart;
  for (int i = 0; i < 20 && r.Count(GHSRV_ENGINE_EVENT_CANCELLED) < 100; i++) {
    at += 400;
    r.Tick(at);
    std::string grants;
    for (uint32_t id = 1; id < 200; id += 2) {
      grants += WindowUpdate(id, 100);
    }
    r.Feed(grants);
    for (uint32_t id = 1; id < 200; id += 2) {
      (void)Send(r, id, big, 0);
    }
  }
  EXPECT_EQ(r.Count(GHSRV_ENGINE_EVENT_CANCELLED), 100u)
      << "[check: h2-bomb-streams-kept]";
  EXPECT_LE(at, kStart + 3200) << "[check: h2-bomb-time-renewed]";
  EXPECT_LT(memory.peak.load(), size_t{16} << 20) << "[check: h2-bomb-memory]";
}

// ---- The two protocols say the same -----------------------------------------

/** A request, put to a server engine of either protocol. */
struct Asked {
  std::string method = "GET";
  std::string authority = "example.org"; ///< Empty for none.
  Fields extra;
  bool secure = false;
  bool check = false; ///< With CheckNames as the connection's check.
};

/** What the client and the application see of the answer. */
struct Answered {
  std::string status;
  bool reached = false; ///< The application was given the request.
  std::string authority;
  bool date = false;
  bool hsts = false;
};

void Prepare(GHSRV_Engine * e, const Asked & ask, int * asked) {
  EXPECT_EQ(ghsrv_engine_set_secure(e, ask.secure), GHSRV_OK);
  ghsrv_engine_set_hsts(e, "max-age=7");
  if (ask.check) {
    ghsrv_engine_set_head_check(e, CheckNames, asked);
  }
}

Answered OverH2(const Asked & ask) {
  Rig r;
  int asked = 0;
  r.limits.body_max_bytes = 10;
  r.Start();
  Prepare(r.e, ask, &asked);
  r.Feed(Preface() + SettingsAck());
  Fields fields = {{":method", ask.method},
      {":scheme", ask.secure ? "https" : "http"}, {":path", "/"}};
  if (!ask.authority.empty()) {
    fields.push_back({":authority", ask.authority});
  }
  fields.insert(fields.end(), ask.extra.begin(), ask.extra.end());
  r.Feed(Headers(1, fields, ask.method != "POST"));
  Answered out;
  out.reached = r.Count(GHSRV_ENGINE_EVENT_HEAD) == 1;
  if (out.reached) {
    out.authority = r.events[0].authority;
    EXPECT_EQ(Respond(r, 1, Response(200), 1), GHSRV_OK);
  }
  r.Settle();
  const std::vector<Fields> sections = r.Sections(1);
  if (!sections.empty()) {
    out.status = Value(sections.back(), ":status");
    out.date = !Value(sections.back(), "date").empty();
    out.hsts = !Value(sections.back(), "strict-transport-security").empty();
  }
  return out;
}

/** The HTTP/1.1 engine's output, all of it, taken. */
std::string Taken(GHSRV_Engine * e, uint64_t now) {
  size_t n = 0;
  const uint8_t * p = ghsrv_engine_output(e, &n);
  std::string out(reinterpret_cast<const char *>(p), n);
  EXPECT_EQ(ghsrv_engine_output_consume(e, now, n), GHSRV_OK);
  return out;
}

GHSRV_Engine * H1Engine(const GHSRV_Limits & limits) {
  GHSRV_Engine * e = nullptr;
  EXPECT_EQ(ghsrv_engine_create(GHSRV_ROLE_SERVER, GHSRV_ENGINE_HTTP1,
                &limits, nullptr, kStart, nullptr, &e),
      GHSRV_OK);
  return e;
}

Answered OverH1(const Asked & ask) {
  GHSRV_Limits limits;
  ghsrv_limits_default(&limits);
  limits.body_max_bytes = 10;
  GHSRV_Engine * e = H1Engine(limits);
  int asked = 0;
  Prepare(e, ask, &asked);
  std::string text = ask.method + " / HTTP/1.1\r\n";
  if (!ask.authority.empty()) {
    text += "Host: " + ask.authority + "\r\n";
  }
  for (const auto & f : ask.extra) {
    text += f.first + ": " + f.second + "\r\n";
  }
  text += "\r\n";
  Answered out;
  size_t used = 0;
  GHSRV_EngineEvent ev;
  EXPECT_EQ(ghsrv_engine_feed(
                e, kStart, text.data(), text.size(), &used, &ev),
      GHSRV_OK);
  if (ev.type == GHSRV_ENGINE_EVENT_HEAD) {
    out.reached = true;
    out.authority = Str(ev.request->authority, ev.request->authority_len);
    const GHSRV_ResponseHead head = Response(200);
    EXPECT_EQ(ghsrv_engine_respond(e, kStart, ev.exchange, &head, 1),
        GHSRV_OK);
  }
  const std::string wire = Taken(e, kStart);
  ghsrv_engine_destroy(e);
  if (wire.size() > 12) {
    out.status = wire.substr(9, 3);
  }
  out.date = wire.find("\r\nDate: ") != std::string::npos;
  out.hsts = wire.find("\r\nStrict-Transport-Security: ") != std::string::npos;
  return out;
}

TEST(H2Parity, AHeadIsAnsweredAsHttp1AnswersIt) {
  struct Row {
    const char * name;
    Asked ask;
    const char * status;
  };
  std::vector<Row> rows;
  auto row = [&](const char * name, const char * status) -> Asked & {
    rows.push_back({name, Asked(), status});
    return rows.back().ask;
  };
  row("plain", "200");
  row("secure", "200").secure = true;
  row("an authority that is not one", "400").authority = "example.org:port";
  row("no authority", "400").authority = "";
  row("two hosts", "400").extra = {
      {"host", "example.org"}, {"host", "example.org"}};
  {
    Asked & a = row("refused by the check", "421");
    a.authority = "other.example";
    a.check = a.secure = true;
  }
  {
    Asked & a = row("an https forwarded over cleartext", "200");
    a.authority = "forwarded.example";
    a.check = true;
  }
  row("an expectation not met", "417").extra = {{"expect", "a-miracle"}};
  {
    Asked & a = row("content over the cap", "413");
    a.method = "POST";
    a.extra = {{"content-length", "11"}};
  }
  for (const Row & each : rows) {
    const Answered one = OverH1(each.ask);
    const Answered two = OverH2(each.ask);
    EXPECT_EQ(one.status, each.status) << each.name;
    EXPECT_EQ(two.status, one.status) << each.name;
    EXPECT_EQ(two.reached, one.reached) << each.name;
    EXPECT_EQ(two.authority, one.authority) << each.name;
    EXPECT_EQ(two.date, one.date) << each.name;
    EXPECT_EQ(two.hsts, one.hsts)
        << each.name << " [check: h2-hsts-from-transport]";
  }
}

/** A gateway's check: the authority says which scheme the client used. */
void GatewayScheme(void * user, const GHSRV_RequestHead * head, int,
    GHSRV_HeadVerdict * v) {
  (void)user;
  const bool https =
      Str(head->authority, head->authority_len) == "https.example";
  v->secure = https;
  v->scheme = https ? "https" : "http";
  v->scheme_len = https ? 5 : 4;
}

/** The 500 given to a failed request: whether it carries HSTS, in either protocol. */
bool FailedWithHsts(bool h2, bool transport_secure, const char * authority) {
  if (h2) {
    Rig r;
    r.Start();
    EXPECT_EQ(ghsrv_engine_set_secure(r.e, transport_secure), GHSRV_OK);
    ghsrv_engine_set_hsts(r.e, "max-age=7");
    ghsrv_engine_set_head_check(r.e, GatewayScheme, nullptr);
    r.Feed(Preface() + SettingsAck());
    Fields f = Get();
    f[1].second = transport_secure ? "https" : "http";
    f[2].second = authority;
    r.Feed(Headers(1, f));
    EXPECT_EQ(r.Count(GHSRV_ENGINE_EVENT_HEAD), 1u);
    EXPECT_EQ(ghsrv_engine_fail(r.e, r.now, 1), GHSRV_OK);
    r.Drain();
    EXPECT_EQ(Status(r, 1), "500");
    const std::vector<Fields> sections = r.Sections(1);
    return !sections.empty() &&
        !Value(sections.back(), "strict-transport-security").empty();
  }
  GHSRV_Limits limits;
  ghsrv_limits_default(&limits);
  GHSRV_Engine * e = H1Engine(limits);
  EXPECT_EQ(ghsrv_engine_set_secure(e, transport_secure), GHSRV_OK);
  ghsrv_engine_set_hsts(e, "max-age=7");
  ghsrv_engine_set_head_check(e, GatewayScheme, nullptr);
  const std::string text = std::string("GET / HTTP/1.1\r\nHost: ") + authority + "\r\n\r\n";
  size_t used = 0;
  GHSRV_EngineEvent ev;
  EXPECT_EQ(ghsrv_engine_feed(e, kStart, text.data(), text.size(), &used, &ev), GHSRV_OK);
  EXPECT_EQ(ev.type, GHSRV_ENGINE_EVENT_HEAD);
  EXPECT_EQ(ghsrv_engine_fail(e, kStart, ev.exchange), GHSRV_OK);
  const std::string wire = Taken(e, kStart);
  ghsrv_engine_destroy(e);
  EXPECT_EQ(wire.substr(9, 3), "500");
  return wire.find("\r\nStrict-Transport-Security: ") != std::string::npos;
}

// RFC 6797 section 7.2: a policy goes with an answer to an https request only,
// and behind a trusted gateway the request's scheme is the gateway's word, not
// the connection's. A failed exchange is held to it in both protocols.
TEST(H2Parity, AFailedRequestIsAnsweredForItsSchemeNotTheTransports) {
  for (bool h2 : {false, true}) {
    EXPECT_TRUE(FailedWithHsts(h2, false, "https.example"))
        << h2 << " [check: h2-fail-hsts-from-the-exchange]";
    EXPECT_FALSE(FailedWithHsts(h2, true, "http.example")) << h2;
    EXPECT_TRUE(FailedWithHsts(h2, true, "https.example")) << h2;
    EXPECT_FALSE(FailedWithHsts(h2, false, "http.example")) << h2;
  }
}

/** The 431 given to an oversize head: whether it carries HSTS, in either protocol. */
bool OversizeWithHsts(bool h2, bool transport_secure) {
  if (h2) {
    Rig r;
    r.Start();
    EXPECT_EQ(ghsrv_engine_set_secure(r.e, transport_secure), GHSRV_OK);
    ghsrv_engine_set_hsts(r.e, "max-age=7");
    ghsrv_engine_set_head_check(r.e, GatewayScheme, nullptr);
    r.Feed(Preface() + SettingsAck());
    Fields many;
    for (int i = 0; i < 200; i++) {
      many.push_back({"x-n", "v"});
    }
    Fields f = Get(many);
    f[1].second = transport_secure ? "https" : "http";
    f[2].second = "https.example";
    r.Feed(Headers(1, f));
    EXPECT_EQ(Status(r, 1), "431");
    const std::vector<Fields> sections = r.Sections(1);
    return !sections.empty() &&
        !Value(sections.back(), "strict-transport-security").empty();
  }
  GHSRV_Limits limits;
  ghsrv_limits_default(&limits);
  GHSRV_Engine * e = H1Engine(limits);
  EXPECT_EQ(ghsrv_engine_set_secure(e, transport_secure), GHSRV_OK);
  ghsrv_engine_set_hsts(e, "max-age=7");
  ghsrv_engine_set_head_check(e, GatewayScheme, nullptr);
  std::string text = "GET / HTTP/1.1\r\nHost: https.example\r\n";
  for (int i = 0; i < 200; i++) {
    text += "X-N" + std::to_string(i) + ": v\r\n";
  }
  text += "\r\n";
  size_t used = 0;
  GHSRV_EngineEvent ev;
  EXPECT_EQ(ghsrv_engine_feed(e, kStart, text.data(), text.size(), &used, &ev), GHSRV_OK);
  const std::string wire = Taken(e, kStart);
  ghsrv_engine_destroy(e);
  EXPECT_EQ(wire.substr(9, 3), "431");
  return wire.find("\r\nStrict-Transport-Security: ") != std::string::npos;
}

// A head too large to be read has no scheme of its own to be held to: both
// protocols answer it for the connection's, as one another.
TEST(H2Parity, AnOversizeHeadIsAnsweredForTheTransportInBothProtocols) {
  for (bool h2 : {false, true}) {
    EXPECT_TRUE(OversizeWithHsts(h2, true))
        << h2 << " [check: h2-oversize-hsts-from-transport]";
    EXPECT_FALSE(OversizeWithHsts(h2, false)) << h2;
  }
}

/** What an application does with one response, and each call's result. */
struct Plan {
  const char * name;
  const char * method;
  unsigned status;
  long long declared; ///< -1 for none.
  int end;            ///< With the head.
  std::vector<std::pair<std::string, int>> content;
  const char * trailer; ///< A field name to send after, or NULL.
};

template <typename RespondFn, typename SendFn, typename TrailFn>
std::string Play(const Plan & plan, RespondFn && respond, SendFn && send,
    TrailFn && trail) {
  std::string log;
  log += std::to_string(respond(Response(plan.status, {}, plan.declared),
      plan.end));
  for (const auto & c : plan.content) {
    log += "," + std::to_string(send(c.first, c.second));
  }
  if (plan.trailer != nullptr) {
    log += "," + std::to_string(trail(Field(plan.trailer, "1")));
  }
  return log;
}

TEST(H2Parity, AResponseIsHeldToWhatHttp1HoldsItTo) {
  const Plan plans[] = {
      {"as declared", "GET", 200, 5, 0, {{"he", 0}, {"llo", 1}}, nullptr},
      {"short of it", "GET", 200, 5, 0, {{"hey", 1}}, nullptr},
      {"past it", "GET", 200, 2, 0, {{"hello", 0}}, nullptr},
      {"to HEAD", "HEAD", 200, 5, 1, {{"hello", 1}}, nullptr},
      {"204", "GET", 204, -1, 0, {{"x", 1}}, nullptr},
      {"a trailer that may not be", "GET", 200, -1, 0, {{"a", 0}},
          "content-length"},
      {"101", "GET", 101, -1, 0, {}, nullptr},
  };
  for (const Plan & plan : plans) {
    Rig r;
    r.Open();
    Fields fields = Get();
    fields[0].second = plan.method;
    r.Feed(Headers(1, fields));
    const std::string two = Play(
        plan,
        [&](const GHSRV_ResponseHead & head, int end) {
          return Respond(r, 1, head, end);
        },
        [&](const std::string & data, int end) {
          size_t taken = 0;
          const GHSRV_Result out = ghsrv_engine_send_body(
              r.e, r.now, 1, data.data(), data.size(), end, &taken);
          r.Drain();
          return out;
        },
        [&](const GHSRV_Field & t) {
          return ghsrv_engine_send_trailers(r.e, r.now, 1, &t, 1);
        });

    GHSRV_Limits limits;
    ghsrv_limits_default(&limits);
    GHSRV_Engine * e = H1Engine(limits);
    const std::string text =
        std::string(plan.method) + " / HTTP/1.1\r\nHost: h\r\n\r\n";
    size_t used = 0;
    GHSRV_EngineEvent ev;
    ASSERT_EQ(ghsrv_engine_feed(
                  e, kStart, text.data(), text.size(), &used, &ev),
        GHSRV_OK);
    const uint64_t id = ev.exchange;
    const std::string one = Play(
        plan,
        [&](const GHSRV_ResponseHead & head, int end) {
          return ghsrv_engine_respond(e, kStart, id, &head, end);
        },
        [&](const std::string & data, int end) {
          size_t taken = 0;
          return ghsrv_engine_send_body(
              e, kStart, id, data.data(), data.size(), end, &taken);
        },
        [&](const GHSRV_Field & t) {
          return ghsrv_engine_send_trailers(e, kStart, id, &t, 1);
        });
    ghsrv_engine_destroy(e);
    EXPECT_EQ(two, one) << plan.name;
  }
}

/** What the application is told of one request, and the client of it. */
struct Told {
  std::string method;
  std::string scheme;
  std::string authority;
  std::string target;
  Fields fields; ///< Sorted, without what only one protocol's framing has.
  std::string content;
  Fields trailers;
  bool ended = false;
  bool canceled = false;
  std::vector<std::string> statuses; ///< Each status the client was sent.
};

/** A request with its content, to either protocol. */
struct Sent {
  const char * name;
  std::string method;
  std::string authority;
  std::string path; ///< Empty for CONNECT.
  Fields extra;
  std::string content; ///< Sent in two parts.
  Fields trailers;
  bool secure = false;
};

Fields Comparable(const Fields & fields) {
  Fields out;
  for (const auto & f : fields) {
    std::string name = f.first;
    for (char & c : name) {
      c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    if (name != "transfer-encoding") {
      out.emplace_back(name, f.second);
    }
  }
  std::sort(out.begin(), out.end());
  return out;
}

// Takes what an event tells; non-zero when the application asks for content.
void Note(Told & told, const GHSRV_EngineEvent & ev) {
  const Event e = Copy(ev);
  if (e.type == GHSRV_ENGINE_EVENT_HEAD) {
    told.method = e.method;
    told.scheme = e.scheme;
    told.authority = e.authority;
    told.target = e.target;
    told.fields = Comparable(e.fields);
  } else if (e.type == GHSRV_ENGINE_EVENT_BODY) {
    told.content += e.data;
  } else if (e.type == GHSRV_ENGINE_EVENT_TRAILERS) {
    told.trailers = Comparable(e.fields);
  } else if (e.type == GHSRV_ENGINE_EVENT_END) {
    told.ended = true;
  } else if (e.type == GHSRV_ENGINE_EVENT_CANCELLED) {
    told.canceled = true;
  }
}

Told TellH2(const Sent & ask) {
  Rig r;
  r.limits.body_max_bytes = 10;
  r.Start();
  EXPECT_EQ(ghsrv_engine_set_secure(r.e, ask.secure), GHSRV_OK);
  r.Feed(Preface() + SettingsAck());
  Fields fields = {{":method", ask.method}, {":authority", ask.authority}};
  if (!ask.path.empty()) {
    fields.push_back({":scheme", ask.secure ? "https" : "http"});
    fields.push_back({":path", ask.path});
  }
  fields.insert(fields.end(), ask.extra.begin(), ask.extra.end());
  const bool body = !ask.content.empty();
  Told told;
  size_t seen = 0;
  const auto note = [&] {
    for (; seen < r.events.size(); seen++) {
      const Event & e = r.events[seen];
      if (e.type == GHSRV_ENGINE_EVENT_HEAD) {
        told.method = e.method;
        told.scheme = e.scheme;
        told.authority = e.authority;
        told.target = e.target;
        told.fields = Comparable(e.fields);
      } else if (e.type == GHSRV_ENGINE_EVENT_BODY) {
        told.content += e.data;
      } else if (e.type == GHSRV_ENGINE_EVENT_TRAILERS) {
        told.trailers = Comparable(e.fields);
      } else if (e.type == GHSRV_ENGINE_EVENT_END) {
        told.ended = true;
      } else if (e.type == GHSRV_ENGINE_EVENT_CANCELLED) {
        told.canceled = true;
      }
    }
  };
  r.Feed(Headers(1, fields, !body));
  note();
  if (r.Count(GHSRV_ENGINE_EVENT_HEAD) == 1 && body) {
    // The application wants the content.
    EXPECT_EQ(ghsrv_engine_consume(r.e, r.now, 1, 0), GHSRV_OK);
    r.Drain();
    const size_t half = ask.content.size() / 2;
    r.Feed(Data(1, ask.content.substr(0, half)));
    r.Feed(Data(1, ask.content.substr(half), ask.trailers.empty()));
    if (!ask.trailers.empty()) {
      r.Feed(Headers(1, ask.trailers));
    }
    note();
  }
  if (told.ended) {
    EXPECT_EQ(Respond(r, 1, Response(403), 1), GHSRV_OK) << ask.name;
  }
  r.Settle();
  note();
  for (const Fields & section : r.Sections(1)) {
    const std::string status = Value(section, ":status");
    if (!status.empty()) {
      told.statuses.push_back(status);
    }
  }
  return told;
}

Told TellH1(const Sent & ask) {
  GHSRV_Limits limits;
  ghsrv_limits_default(&limits);
  limits.body_max_bytes = 10;
  GHSRV_Engine * e = H1Engine(limits);
  EXPECT_EQ(ghsrv_engine_set_secure(e, ask.secure), GHSRV_OK);
  const bool body = !ask.content.empty();
  const bool chunked = body && !ask.trailers.empty();
  bool declared = false;
  for (const auto & f : ask.extra) {
    declared = declared || f.first == "content-length";
  }
  std::string head = ask.method + " " +
      (ask.path.empty() ? ask.authority : ask.path) + " HTTP/1.1\r\nHost: " +
      ask.authority + "\r\n";
  for (const auto & f : ask.extra) {
    head += f.first + ": " + f.second + "\r\n";
  }
  if (body && !declared) {
    head += "Transfer-Encoding: chunked\r\n";
  }
  head += "\r\n";
  const auto part = [&](const std::string & data) {
    if (declared && !chunked) {
      return data;
    }
    char size[24];
    std::snprintf(size, sizeof size, "%zx", data.size());
    return std::string(size) + "\r\n" + data + "\r\n";
  };
  std::string rest;
  if (body) {
    const size_t half = ask.content.size() / 2;
    rest = part(ask.content.substr(0, half)) + part(ask.content.substr(half));
    if (!declared) {
      rest += "0\r\n";
      for (const auto & f : ask.trailers) {
        rest += f.first + ": " + f.second + "\r\n";
      }
      rest += "\r\n";
    }
  }
  Told told;
  std::string wire;
  const auto feed = [&](const std::string & bytes) {
    size_t at = 0;
    for (int i = 0; i < 100; i++) {
      size_t used = 0;
      GHSRV_EngineEvent ev;
      EXPECT_EQ(ghsrv_engine_feed(e, kStart, bytes.data() + at,
                    bytes.size() - at, &used, &ev),
          GHSRV_OK);
      at += used;
      Note(told, ev);
      wire += Taken(e, kStart);
      if (ev.type == GHSRV_ENGINE_EVENT_NONE &&
          (at == bytes.size() || used == 0)) {
        break;
      }
    }
  };
  feed(head);
  if (!told.method.empty() && body) {
    EXPECT_EQ(ghsrv_engine_consume(e, kStart, 1, 0), GHSRV_OK);
    wire += Taken(e, kStart);
    feed(rest);
  }
  if (told.ended) {
    const GHSRV_ResponseHead response = Response(403);
    EXPECT_EQ(ghsrv_engine_respond(e, kStart, 1, &response, 1), GHSRV_OK)
        << ask.name;
    wire += Taken(e, kStart);
  }
  ghsrv_engine_destroy(e);
  for (size_t at = wire.find("HTTP/1.1 "); at != std::string::npos;
       at = wire.find("HTTP/1.1 ", at + 9)) {
    told.statuses.push_back(wire.substr(at + 9, 3));
  }
  return told;
}

TEST(H2Parity, ARequestIsReportedAsHttp1ReportsIt) {
  const std::vector<Sent> rows = {
      {"a path and a query", "GET", "example.org", "/a/b?c=1&d",
          {{"x-one", "1"}, {"accept", "*/*"}}, "", {}},
      {"over TLS", "GET", "example.org", "/", {}, "", {}, true},
      {"content of a declared length", "POST", "example.org", "/up",
          {{"content-length", "8"}}, "12345678", {}},
      {"content and trailers", "POST", "example.org", "/up", {}, "abcdef",
          {{"x-sum", "21"}}},
      {"content past the cap by count", "POST", "example.org", "/up", {},
          "0123456789abcdef", {}},
      {"content wanted after a 100", "POST", "example.org", "/up",
          {{"expect", "100-continue"}, {"content-length", "4"}}, "abcd", {}},
      {"CONNECT", "CONNECT", "example.org:443", "", {}, "", {}},
  };
  for (const Sent & ask : rows) {
    const Told one = TellH1(ask);
    const Told two = TellH2(ask);
    EXPECT_EQ(two.method, one.method) << ask.name;
    EXPECT_EQ(two.scheme, one.scheme) << ask.name << " [check: h2-scheme-told]";
    EXPECT_EQ(two.authority, one.authority) << ask.name;
    EXPECT_EQ(two.target, one.target) << ask.name;
    EXPECT_EQ(two.fields, one.fields) << ask.name << " [check: h2-fields-told]";
    // Where content is refused by its count, how much was reported first is
    // the protocol's framing.
    if (ask.content.size() <= 10) {
      EXPECT_EQ(two.content, one.content) << ask.name;
    }
    EXPECT_EQ(two.trailers, one.trailers)
        << ask.name << " [check: h2-trailers-told]";
    EXPECT_EQ(two.ended, one.ended) << ask.name;
    EXPECT_EQ(two.canceled, one.canceled) << ask.name;
    EXPECT_EQ(two.statuses, one.statuses)
        << ask.name << " [check: h2-statuses-told]";
    EXPECT_FALSE(two.statuses.empty()) << ask.name;
  }
}

// ---- Memory that runs out ---------------------------------------------------

/** A connection with three streams open at once, every part of each. */
void Carry(Counting & memory) {
  GHSRV_Limits limits;
  ghsrv_limits_default(&limits);
  limits.output_max_bytes = 256;
  GHSRV_Engine * e = nullptr;
  const GHSRV_Result made = ghsrv_engine_create(GHSRV_ROLE_SERVER,
      GHSRV_ENGINE_HTTP2, &limits, nullptr, kStart, &memory.allocator, &e);
  if (made != GHSRV_OK) {
    EXPECT_EQ(made, GHSRV_ERR_OOM);
    return;
  }
  std::string in = Preface() + SettingsAck() +
      Headers(1, Post({{"x-a", std::string(200, 'a')}}), false) +
      Headers(3, Post({{"expect", "100-continue"}}), false) +
      Headers(5, Get()) + Data(1, "one") + Data(3, "three", true) +
      Headers(1, {{"x-sum", "1"}}) + Ping();
  std::map<uint64_t, int> heads;
  std::map<uint64_t, int> ends;
  std::map<uint64_t, int> cancels;
  std::set<uint64_t> answered_whole;
  std::string wire;
  // Whether a call of the application's was refused for memory, which leaves
  // it to the application what becomes of the exchange.
  bool told = false;
  const auto heard = [&](GHSRV_Result result) {
    told = told || result == GHSRV_ERR_OOM;
  };
  auto answer = [&](uint64_t id) {
    const GHSRV_ResponseHead early = Response(103);
    // Named, so that it outlives the head that points into it.
    const std::vector<GHSRV_Field> fields = {
        Field("x-b", "some field of a response")};
    const GHSRV_ResponseHead head = Response(200, fields);
    const GHSRV_Field t = {"x-t", 3, "1", 1};
    size_t taken = 0;
    heard(ghsrv_engine_consume(e, kStart, id, 0));
    heard(ghsrv_engine_respond(e, kStart, id, &early, 0));
    heard(ghsrv_engine_respond(e, kStart, id, &head, 0));
    heard(ghsrv_engine_send_body(e, kStart, id, "content", 7, 0, &taken));
    const GHSRV_Result last =
        ghsrv_engine_send_trailers(e, kStart, id, &t, 1);
    if (last == GHSRV_OK) {
      answered_whole.insert(id);
    }
    heard(last);
  };
  auto note = [&](const GHSRV_EngineEvent & ev) {
    if (ev.type == GHSRV_ENGINE_EVENT_HEAD) {
      heads[ev.exchange]++;
      answer(ev.exchange);
    } else if (ev.type == GHSRV_ENGINE_EVENT_END) {
      ends[ev.exchange]++;
    } else if (ev.type == GHSRV_ENGINE_EVENT_CANCELLED) {
      cancels[ev.exchange]++;
    }
  };
  for (int step = 0; step < 200; step++) {
    size_t used = 0;
    GHSRV_EngineEvent ev;
    ASSERT_EQ(
        ghsrv_engine_feed(e, kStart, in.data(), in.size(), &used, &ev),
        GHSRV_OK);
    in.erase(0, used);
    note(ev);
    // The client reads, a little at a time.
    size_t n = 0;
    const uint8_t * out = ghsrv_engine_output(e, &n);
    n = std::min<size_t>(n, 100);
    if (n > 0) {
      wire.append(reinterpret_cast<const char *>(out), n);
    }
    ASSERT_EQ(ghsrv_engine_output_consume(e, kStart, n), GHSRV_OK);
    // A connection the codec has ended does not go on as if open: its GOAWAY
    // and its end come together.
    size_t left = 0;
    const uint8_t * rest = ghsrv_engine_output(e, &left);
    const std::string waiting(
        left > 0 ? reinterpret_cast<const char *>(rest) : "", left);
    if (ghsrv_engine_close_state(e) == GHSRV_ENGINE_OPEN) {
      ASSERT_EQ(waiting.find(std::string("\0\0\x08\x07\0\0\0\0\0", 9)),
          std::string::npos)
          << "[check: h2-goaway-and-still-open]";
    }
  }
  EXPECT_EQ(ghsrv_engine_internal_errors(e), 0u);
  // The connection goes on only if every request has had its answer, whole
  // or reset, and every handler its end.
  if (ghsrv_engine_close_state(e) == GHSRV_ENGINE_OPEN && !told) {
    std::map<uint32_t, bool> answered;
    for (size_t at = 0; at + 9 <= wire.size();) {
      const size_t len = (static_cast<size_t>(static_cast<uint8_t>(wire[at]))
                             << 16) |
          (static_cast<size_t>(static_cast<uint8_t>(wire[at + 1])) << 8) |
          static_cast<uint8_t>(wire[at + 2]);
      const uint8_t type = static_cast<uint8_t>(wire[at + 3]);
      const uint8_t flags = static_cast<uint8_t>(wire[at + 4]);
      const uint32_t stream = Read32(wire, at + 5);
      if (type == GHTTP_H2_RST_STREAM ||
          ((type == GHTTP_H2_DATA || type == GHTTP_H2_HEADERS) &&
              (flags & GHTTP_H2_FLAG_END_STREAM) != 0)) {
        answered[stream] = true;
      }
      at += 9 + len;
    }
    for (uint32_t stream : {1u, 3u, 5u}) {
      EXPECT_TRUE(answered[stream])
          << "stream " << stream << ", allocation " << memory.fail_at
          << " [check: h2-oom-request-unanswered]";
    }
    // A response given whole before the end of its request was reported
    // ends the exchange itself.
    for (const auto & h : heads) {
      EXPECT_TRUE(ends[h.first] + cancels[h.first] > 0 ||
          answered_whole.count(h.first) > 0)
          << h.first << " [check: h2-oom-exchange-not-ended]";
    }
  }
  ghsrv_engine_destroy(e);
  for (const auto & h : heads) {
    EXPECT_EQ(h.second, 1);
    EXPECT_LE(ends[h.first], 1);
    EXPECT_LE(cancels[h.first], 1);
  }
}

// Every allocation a connection makes, refused alone and from there on: it
// goes on or ends, and leaves nothing behind.
TEST(H2Memory, EveryAllocationCanFail) {
  for (int sticky = 0; sticky < 2; sticky++) {
    for (long n = 0;; n++) {
      Counting memory;
      memory.fail_at = n;
      memory.sticky = sticky != 0;
      Carry(memory);
      ASSERT_EQ(memory.in_use.load(), 0u)
          << n << " " << sticky << " [check: h2-oom-leak]";
      if (HasFailure() || static_cast<long>(memory.allocations) < n) {
        break;
      }
    }
  }
}

TEST(H2Role, TheOwnersEntriesAreForThisEngineAlone) {
  GHSRV_Limits limits;
  ghsrv_limits_default(&limits);
  GHSRV_Engine * e = H1Engine(limits);
  EXPECT_EQ(ghsrv_h2_over_budget(e, kStart, 1), GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_h2_out_of_memory(e, kStart, 1), GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_h2_renegotiation(e, kStart), GHSRV_ERR_INVALID);
  ghsrv_engine_destroy(e);
}

// ---- What is not the client's time --------------------------------------------

// Offers @p total octets until the engine takes no more; how many it took.
size_t Fill(Rig & r, uint64_t id, size_t total) {
  const std::string blob(total, 'x');
  size_t at = 0;
  while (at < total) {
    const long long took = Send(r, id, blob.substr(at), 0);
    if (took <= 0) {
      break;
    }
    at += static_cast<size_t>(took);
  }
  return at;
}

// A response's last DATA may wait in the engine's output behind other
// streams'. The time a client has to open its window starts when that DATA has
// left, or an honest client on a slow link is reset for content it has not
// been sent.
TEST(H2Clocks, AnHonestSlowLinkIsNotResetForContentStillQueued) {
  constexpr int kStreams = 8;
  constexpr size_t kEach = 40000;
  Rig r;
  r.Open({{GHTTP_H2_SETTINGS_INITIAL_WINDOW_SIZE, 16384}});
  r.Feed(WindowUpdate(0, 1u << 30));
  r.hold_output = true;
  std::vector<size_t> left(kStreams, kEach);
  for (int i = 0; i < kStreams; i++) {
    r.Feed(Headers(1 + 2 * i, Get()));
    ASSERT_EQ(Respond(r, 1 + 2 * i, Response(200), 0), GHSRV_OK);
  }
  size_t seen = 0;
  size_t got = 0;
  for (int second = 0; second < 400 && got < kStreams * kEach; second++) {
    for (int i = 0; i < kStreams; i++) {
      if (left[i] > 0) {
        left[i] -= Fill(r, 1 + 2 * i, left[i]);
      }
    }
    r.Write(1500);
    for (; seen < r.frames.size(); seen++) {
      const Frame & f = r.frames[seen];
      if (f.type == GHTTP_H2_DATA && !f.payload.empty()) {
        got += f.payload.size();
        r.Feed(WindowUpdate(
            f.stream, static_cast<uint32_t>(f.payload.size())));
      }
    }
    r.Tick(r.now + 1000);
    ASSERT_EQ(r.Count(GHSRV_ENGINE_EVENT_CANCELLED), 0u)
        << second << " [check: h2-write-clock-before-data-left]";
  }
  EXPECT_EQ(got, kStreams * kEach);
  EXPECT_EQ(r.goaway(), -1);
}

// Once the DATA has left, the client has the stall time and the grace the rate
// floor gives it, to the millisecond.
TEST(H2Clocks, TheStallRunsFromWhenTheContentHasLeft) {
  Rig r;
  r.timeouts.write_stall_ms = 3000;
  r.timeouts.write_rate_window_ms = 90000;
  r.timeouts.write_rate_grace_ms = 500;
  r.timeouts.write_min_bytes_per_second = 1;
  r.Open({{GHTTP_H2_SETTINGS_INITIAL_WINDOW_SIZE, 5000}});
  r.Feed(Headers(1, Get()));
  ASSERT_EQ(Respond(r, 1, Response(200), 0), GHSRV_OK);
  r.hold_output = true;
  ASSERT_EQ(Fill(r, 1, 6000), 5000u);
  while (r.waiting() > 0) {
    r.Tick(r.now + 500);
    r.Write(1000);
    ASSERT_EQ(r.reset(1), -1);
  }
  r.hold_output = false;
  const uint64_t left_at = r.now;
  r.Tick(left_at + 3499);
  EXPECT_EQ(r.reset(1), -1) << "[check: h2-write-stall-without-slack]";
  r.Tick(left_at + 3500);
  EXPECT_EQ(r.reset(1), GHTTP_H2_CANCEL);
}

// CVE-2019-9511 with a window of nothing, opened an octet at a time: the one
// small frame a client with a tiny window is owed is followed by no flood of
// them.
TEST(H2Send, AWindowOpenedAnOctetAtATimeDrawsABoundedNumberOfFrames) {
  Rig r;
  r.Open({{GHTTP_H2_SETTINGS_INITIAL_WINDOW_SIZE, 0}});
  r.Feed(Headers(1, Get()));
  ASSERT_EQ(Respond(r, 1, Response(200), 0), GHSRV_OK);
  const std::string body(20000, 'y');
  size_t at = 0;
  for (int i = 0; i < 2000 && r.goaway() < 0; i++) {
    r.Feed(WindowUpdate(1, 1));
    const long long took = Send(r, 1, body.substr(at), 0);
    at += took > 0 ? static_cast<size_t>(took) : 0;
  }
  EXPECT_EQ(r.goaway(), GHTTP_H2_ENHANCE_YOUR_CALM)
      << "[check: h2-short-frames-not-counted]";
  // The first is free; the rest are the interval's budget and the one over it.
  EXPECT_EQ(r.Of(GHTTP_H2_DATA, 1).size(), 202u);
}

// Clients whose windows are small and who grant what they read are not
// counted, and the count starts again with each interval.
TEST(H2Send, SmallWindowsHonestlyUsedAreNotCounted) {
  Rig r;
  r.Open({{GHTTP_H2_SETTINGS_INITIAL_WINDOW_SIZE, 100}});
  r.Feed(Headers(1, Get()));
  ASSERT_EQ(Respond(r, 1, Response(200), 0), GHSRV_OK);
  ASSERT_EQ(Fill(r, 1, 5000), 100u);
  for (int i = 0; i < 1000; i++) {
    r.Feed(WindowUpdate(1, 100) + WindowUpdate(0, 100));
    ASSERT_EQ(Send(r, 1, std::string(5000, 'z'), 0), 100) << i;
  }
  EXPECT_EQ(r.goaway(), -1);

  Rig q;
  q.timeouts.write_min_bytes_per_second = 1;
  q.Open({{GHTTP_H2_SETTINGS_INITIAL_WINDOW_SIZE, 0}});
  q.Feed(Headers(1, Get()));
  ASSERT_EQ(Respond(q, 1, Response(200), 0), GHSRV_OK);
  for (int round = 0; round < 3; round++) {
    for (int i = 0; i < 150; i++) {
      q.Feed(WindowUpdate(1, 1));
      ASSERT_EQ(Send(q, 1, "abc", 0), 1) << round << " " << i;
    }
    q.Tick(q.now + 10000);
  }
  EXPECT_EQ(q.goaway(), -1);
  // Content that is short because that is all there is, is not the window's.
  Rig w;
  w.Open();
  w.Feed(Headers(1, Get()));
  ASSERT_EQ(Respond(w, 1, Response(200), 0), GHSRV_OK);
  for (int i = 0; i < 1000; i++) {
    ASSERT_EQ(Send(w, 1, "abc", 0), 3) << i;
  }
  EXPECT_EQ(w.goaway(), -1);
}

// A connection window reopened does not start the floor again: it is the
// client's time for all the content that waits.
TEST(H2Clocks, AConnectionWindowReopenedDoesNotRenewTheFloor) {
  Rig r;
  r.Open({{GHTTP_H2_SETTINGS_INITIAL_WINDOW_SIZE, 1u << 20}});
  r.Feed(Headers(1, Get()));
  ASSERT_EQ(Respond(r, 1, Response(200), 0), GHSRV_OK);
  Fill(r, 1, 200000);
  int periods = 0;
  for (; periods < 20 && r.goaway() < 0; periods++) {
    r.Tick(r.now + 19000);
    if (r.goaway() >= 0) {
      break;
    }
    r.Feed(WindowUpdate(0, 1024));
    (void)Send(r, 1, std::string(5000, 'z'), 0);
  }
  EXPECT_LE(periods, 3) << "[check: h2-connection-floor-renewed]";
  EXPECT_NE(r.goaway(), -1);

  // Opened as fast as it is used, it is never short.
  Rig q;
  q.Open({{GHTTP_H2_SETTINGS_INITIAL_WINDOW_SIZE, 1u << 20}});
  q.Feed(Headers(1, Get()));
  ASSERT_EQ(Respond(q, 1, Response(200), 0), GHSRV_OK);
  Fill(q, 1, 200000);
  for (int i = 0; i < 100; i++) {
    q.Tick(q.now + 9000);
    q.Feed(WindowUpdate(0, 16384) + WindowUpdate(1, 16384));
    (void)Fill(q, 1, 16384);
    ASSERT_EQ(q.goaway(), -1) << i;
  }
}

// RFC 9110 section 10.1.1: a client that waits for a 100 is not late while the
// 100 is still here, whether it waits for room or is queued behind other
// content.
TEST(H2Clocks, AContinueNotYetSentStartsNoContentClock) {
  for (size_t bound : {size_t{64} << 10, size_t{1}}) {
    Rig r;
    Quick(r);
    r.limits.output_max_bytes = bound;
    r.Open({{GHTTP_H2_SETTINGS_INITIAL_WINDOW_SIZE, 1u << 20}});
    r.Feed(Headers(1, Get()));
    ASSERT_EQ(Respond(r, 1, Response(200), 0), GHSRV_OK);
    r.hold_output = true;
    (void)Send(r, 1, std::string(16000, 'z'), 0);
    r.Feed(Ping());
    r.Feed(Headers(3, Post({{"expect", "100-continue"}}), false));
    ASSERT_EQ(ghsrv_engine_consume(r.e, r.now, 3, 0), GHSRV_OK);
    // The link is slow: the 100 is behind what is queued for longer than
    // the content's clock would allow.
    for (int i = 0; i < 100 && r.Sections(3).empty(); i++) {
      r.Tick(r.now + 1000);
      r.Write(bound == 1 ? 200 : 1000);
      ASSERT_EQ(r.Count(GHSRV_ENGINE_EVENT_CANCELLED, 3), 0u)
          << bound << " [check: h2-held-100-timed]";
    }
    ASSERT_FALSE(r.Sections(3).empty()) << bound;
    const uint64_t left_at = r.now;
    r.hold_output = false;
    r.Drain();
    r.Tick(left_at + 2499);
    EXPECT_EQ(r.reset(3), -1) << bound;
    r.Tick(left_at + 2500);
    EXPECT_EQ(r.reset(3), GHTTP_H2_CANCEL) << bound;
  }
}

// RFC 9113 section 5.2: nor is a client late while the WINDOW_UPDATE that
// lets it send is still here.
TEST(H2Clocks, AWindowUpdateNotYetSentStartsNoContentClock) {
  Rig r;
  Quick(r);
  r.limits.h2_max_stream_buffered_bytes = 65535;
  r.Open();
  r.Feed(Headers(1, Post(), false) + Data(1, std::string(16384, 'a')) +
      Data(1, std::string(16384, 'b')) + Data(1, std::string(16384, 'c')) +
      Data(1, std::string(16383, 'd')));
  r.hold_output = true;
  r.Feed(Ping());
  r.Tick(r.now + 5000);
  ASSERT_EQ(r.reset(1), -1);
  ASSERT_EQ(ghsrv_engine_consume(r.e, r.now, 1, 65535), GHSRV_OK);
  r.Tick(r.now + 5000);
  EXPECT_EQ(r.Count(GHSRV_ENGINE_EVENT_CANCELLED, 1), 0u)
      << "[check: h2-queued-window-update-timed]";
  r.hold_output = false;
  r.Write();
  const uint64_t left_at = r.now;
  r.Tick(left_at + 1999);
  EXPECT_EQ(r.reset(1), -1);
  r.Tick(left_at + 2000);
  EXPECT_EQ(r.reset(1), GHTTP_H2_CANCEL);
}

// A DATA frame of padding alone, arriving in two parts, leaves nothing
// behind: the next frame's octets are progress from the first.
TEST(H2Clocks, APaddingOnlyFrameLeavesNoFrameHalfCounted) {
  Rig r;
  r.timeouts.body_stall_ms = 3000;
  r.timeouts.body_rate_window_ms = 60000;
  r.timeouts.body_rate_grace_ms = 1;
  r.Open();
  r.Feed(Headers(1, Post(), false));
  std::string pad(256, '\0');
  pad[0] = static_cast<char>(255);
  const std::string padding = MakeFrame(GHTTP_H2_DATA, 0x8, 1, pad);
  r.Feed(padding.substr(0, padding.size() - 1));
  r.Feed(padding.substr(padding.size() - 1));
  const std::string frame = Data(1, std::string(200, 'x'), true);
  for (size_t at = 0; at < frame.size(); at += 50) {
    r.Tick(r.now + 1000);
    r.Feed(frame.substr(at, 50));
    ASSERT_EQ(r.reset(1), -1) << at << " [check: h2-padding-partial-kept]";
  }
  EXPECT_EQ(r.Count(GHSRV_ENGINE_EVENT_END, 1), 1u);
}

// ---- What a CONNECT and an authority may be ---------------------------------

// The status each version gives a request that names no place.
std::string H1Status(const std::string & request) {
  GHSRV_Limits limits;
  ghsrv_limits_default(&limits);
  GHSRV_Engine * e = H1Engine(limits);
  size_t used = 0;
  GHSRV_EngineEvent ev;
  EXPECT_EQ(ghsrv_engine_feed(
                e, kStart, request.data(), request.size(), &used, &ev),
      GHSRV_OK);
  std::string out = "head";
  if (ev.type != GHSRV_ENGINE_EVENT_HEAD) {
    size_t n = 0;
    const uint8_t * o = ghsrv_engine_output(e, &n);
    out = n >= 12 ? std::string(reinterpret_cast<const char *>(o) + 9, 3) : "";
  }
  ghsrv_engine_destroy(e);
  return out;
}

// RFC 9110 section 9.3.6 (CONNECT names a host and a port) and section 4.2.1
// (an http URI with an empty host is rejected).
TEST(H2Head, ARequestThatNamesNoPlaceIs400InBothVersions) {
  for (const char * target :
      {"example.org", "example.org:", "example.org:0", ":443"}) {
    Rig r;
    r.Open();
    r.Feed(Headers(1, {{":method", "CONNECT"}, {":authority", target}}, false));
    EXPECT_EQ(Status(r, 1), "400")
        << target << " [check: h2-connect-without-port]";
    EXPECT_EQ(r.Count(GHSRV_ENGINE_EVENT_HEAD), 0u) << target;
    EXPECT_EQ(H1Status(std::string("CONNECT ") + target +
                  " HTTP/1.1\r\nHost: " + target + "\r\n\r\n"),
        "400")
        << target << " [check: h1-connect-without-port]";
  }
  // An empty ":authority" may be refused by the codec, as malformed, before
  // the engine sees it; no handler gets it either way.
  {
    Rig r;
    r.Open();
    Fields f = Get();
    f[2].second = "";
    r.Feed(Headers(1, f));
    EXPECT_EQ(r.Count(GHSRV_ENGINE_EVENT_HEAD), 0u);
    // The same from a Host that stands in for it.
    r.Feed(Headers(
        3, {{":method", "GET"}, {":scheme", "http"}, {":path", "/"},
               {"host", ""}}));
    EXPECT_EQ(r.Count(GHSRV_ENGINE_EVENT_HEAD), 0u)
        << "[check: h2-empty-host]";
    EXPECT_EQ(Status(r, 3), "400");
  }
  for (const char * authority : {":80", ":"}) {
    Rig r;
    r.Open();
    Fields f = Get();
    f[2].second = authority;
    r.Feed(Headers(1, f));
    EXPECT_EQ(Status(r, 1), "400")
        << "'" << authority << "' [check: h2-port-without-host]";
    Fields host = {{":method", "GET"}, {":scheme", "http"}, {":path", "/"},
        {"host", authority}};
    r.Feed(Headers(3, host));
    EXPECT_EQ(Status(r, 3), "400") << "'" << authority << "'";
  }
  EXPECT_EQ(H1Status("GET / HTTP/1.1\r\nHost: :80\r\n\r\n"), "400")
      << "[check: h1-empty-host]";
  // RFC 9112 section 3.2: a request for a target with no authority sends Host
  // with an empty value.
  EXPECT_EQ(H1Status("GET / HTTP/1.1\r\nHost: \r\n\r\n"), "head");
  EXPECT_EQ(H1Status("CONNECT example.org:443 HTTP/1.1\r\n"
                     "Host: example.org:443\r\n\r\n"),
      "head");
}

// RFC 9113 section 8.5: what follows a CONNECT's head is a tunnel's, which
// this server does not carry: the request is complete with its head, nothing
// times content, and what arrives is let go.
TEST(H2Head, AConnectIsCompleteWithItsHead) {
  Rig r;
  Quick(r);
  r.limits.body_max_bytes = 10;
  r.Open();
  r.Feed(Headers(
      1, {{":method", "CONNECT"}, {":authority", "example.org:443"}}, false));
  r.Settle();
  EXPECT_EQ(r.Count(GHSRV_ENGINE_EVENT_END, 1), 1u)
      << "[check: h2-connect-waits-for-content]";
  r.Tick(r.now + 100000);
  EXPECT_EQ(r.reset(1), -1);
  // Far more than a connection's window: the credit comes back.
  const std::string chunk(16000, 'a');
  for (int i = 0; i < 4; i++) {
    r.Feed(Data(1, chunk));
  }
  EXPECT_EQ(r.Count(GHSRV_ENGINE_EVENT_BODY), 0u)
      << "[check: h2-connect-data-delivered]";
  EXPECT_EQ(Status(r, 1), "") << "[check: h2-connect-capped]";
  EXPECT_EQ(r.reset(1), -1);
  EXPECT_EQ(r.goaway(), -1);
  ASSERT_EQ(Respond(r, 1, Response(403), 1), GHSRV_OK);
  EXPECT_EQ(r.reset(1), GHTTP_H2_NO_ERROR)
      << "[check: h2-connect-left-open]";
}

// RFC 3986 section 3.1: a scheme is compared without regard to case.
TEST(H2Head, ASchemeIsComparedIgnoringCase) {
  for (int secure : {0, 1}) {
    Rig r;
    r.Start();
    ASSERT_EQ(ghsrv_engine_set_secure(r.e, secure), GHSRV_OK);
    r.Feed(Preface() + SettingsAck());
    Fields f = Get();
    f[1].second = secure ? "HttpS" : "HTTP";
    r.Feed(Headers(1, f));
    ASSERT_EQ(r.Count(GHSRV_ENGINE_EVENT_HEAD), 1u)
        << secure << " [check: h2-scheme-case]";
    EXPECT_EQ(r.events[0].scheme, secure ? "https" : "http");
  }
}

// RFC 9110 section 8.6: a Content-Length that is a list, or given twice, is
// refused, so that no handler reads one length where the framing used another.
TEST(H2Parity, AContentLengthThatIsAListIsRefusedByBothVersions) {
  const std::vector<std::vector<std::string>> lengths = {
      {"0, 0"}, {"0,0"}, {"0", "0"}};
  for (const auto & values : lengths) {
    Fields extra;
    std::string lines;
    for (const std::string & v : values) {
      extra.push_back({"content-length", v});
      lines += "Content-Length: " + v + "\r\n";
    }
    Rig r;
    r.Open();
    r.Feed(Headers(1, Post(extra)));
    EXPECT_EQ(Status(r, 1), "400") << "[check: h2-length-list]";
    EXPECT_EQ(r.Count(GHSRV_ENGINE_EVENT_HEAD), 0u);
    EXPECT_EQ(H1Status("POST / HTTP/1.1\r\nHost: a\r\n" + lines + "\r\n"),
        "400")
        << "[check: h1-length-list]";
  }
}

// A request the engine answers itself is a request: the connection is not
// idle for having had one.
TEST(H2Clocks, ARequestTheEngineAnswersRestartsTheIdleTime) {
  Rig r;
  r.timeouts.h2_idle_ms = 7000;
  r.Open();
  uint32_t id = 1;
  for (int i = 1; i <= 6; i++, id += 2) {
    r.Tick(kStart + i * 3000);
    ASSERT_EQ(r.goaway(), -1) << i << " [check: h2-idle-not-restarted]";
    r.Feed(Headers(id, Get({{"expect", "a-pony"}})));
    EXPECT_EQ(Status(r, id), "417");
  }
  r.Tick(kStart + 18000 + 6999);
  EXPECT_EQ(r.goaway(), -1);
  r.Tick(kStart + 18000 + 7000);
  EXPECT_EQ(r.goaway(), GHTTP_H2_NO_ERROR);
}

// Nor for having had one it only resets: the application has still to let go
// of a canceled one, which is the most it may have.
TEST(H2Clocks, ARequestTheEngineResetsRestartsTheIdleTime) {
  Rig r;
  r.timeouts.h2_idle_ms = 7000;
  r.limits.h2_max_dispatched_streams = 1;
  r.Open();
  r.Feed(Headers(1, Post(), false) + Rst(1, GHTTP_H2_CANCEL));
  uint32_t id = 3;
  for (int i = 1; i <= 6; i++, id += 2) {
    r.Tick(kStart + i * 3000);
    ASSERT_EQ(r.goaway(), -1) << i << " [check: h2-idle-after-a-reset]";
    r.Feed(Headers(id, Get()));
    EXPECT_EQ(r.reset(id), GHTTP_H2_REFUSED_STREAM);
  }
  r.Tick(kStart + 18000 + 6999);
  EXPECT_EQ(r.goaway(), -1);
  r.Tick(kStart + 18000 + 7000);
  EXPECT_EQ(r.goaway(), GHTTP_H2_NO_ERROR);
}

// a request over the dispatch bound is refused as one, whatever
// else is wrong with what it asks.
TEST(H2Refusals, TheDispatchBoundIsJudgedBeforeTheExpectationAndTheLength) {
  Rig r;
  r.limits.h2_max_dispatched_streams = 1;
  r.limits.body_max_bytes = 10;
  r.Open();
  r.Feed(Headers(1, Post(), false) + Rst(1, GHTTP_H2_CANCEL));
  r.Feed(Headers(3, Get({{"expect", "a-pony"}})));
  EXPECT_EQ(r.reset(3), GHTTP_H2_REFUSED_STREAM)
      << "[check: h2-expect-before-bound]";
  EXPECT_EQ(Status(r, 3), "");
  r.Feed(Headers(5, Post({{"content-length", "11"}}), false));
  EXPECT_EQ(r.reset(5), GHTTP_H2_REFUSED_STREAM)
      << "[check: h2-length-before-bound]";
}

// A trailer section is as large as a head, so it waits for room as one does.
TEST(H2Response, TrailersWaitForRoomAsHeadsDo) {
  Rig r;
  r.limits.output_max_bytes = 20000;
  r.Open({{GHTTP_H2_SETTINGS_INITIAL_WINDOW_SIZE, 1u << 20}});
  for (int i = 0; i < 10; i++) {
    r.Feed(Headers(1 + 2 * i, Get()));
    ASSERT_EQ(Respond(r, 1 + 2 * i, Response(200), 0), GHSRV_OK);
  }
  r.hold_output = true;
  const std::string value(14000, '~');
  const GHSRV_Field sum = {"x-sum", 5, value.data(), value.size()};
  for (int i = 0; i < 10; i++) {
    ASSERT_EQ(
        ghsrv_engine_send_trailers(r.e, r.now, 1 + 2 * i, &sum, 1), GHSRV_OK);
    // Ended once: nothing more may be said of the response.
    EXPECT_EQ(Send(r, 1 + 2 * i, "x", 0), -1 - GHSRV_ERR_INVALID) << i;
  }
  EXPECT_LT(r.waiting(), 20000u + 14100u) << "[check: h2-trailers-unbounded]";
  r.hold_output = false;
  for (int i = 0; i < 20 && r.waiting() > 0; i++) {
    r.Write();
  }
  for (int i = 0; i < 10; i++) {
    const std::vector<Fields> sections = r.Sections(1 + 2 * i);
    ASSERT_EQ(sections.size(), 2u) << i << " [check: h2-held-trailers-lost]";
    EXPECT_EQ(Value(sections[1], "x-sum"), value);
    EXPECT_EQ(ghsrv_engine_abort(r.e, r.now, 1 + 2 * i), GHSRV_ERR_INVALID)
        << "the exchange is over once its trailers are written";
  }
}

// What the peer's close leaves undone is done whether or not an event waited.
TEST(H2End, AClientsCloseWithAnEventWaitingIsStillAClose) {
  Rig r;
  r.Open();
  r.Feed(Headers(1, Post(), false));
  const std::string get = Headers(3, Get());
  size_t used = 0;
  GHSRV_EngineEvent ev;
  ASSERT_EQ(
      ghsrv_engine_feed(r.e, r.now, get.data(), get.size(), &used, &ev),
      GHSRV_OK);
  ASSERT_EQ(ev.type, GHSRV_ENGINE_EVENT_HEAD);
  r.Finish();
  EXPECT_EQ(r.Count(GHSRV_ENGINE_EVENT_END, 3), 1u);
  EXPECT_EQ(r.Count(GHSRV_ENGINE_EVENT_CANCELLED, 1), 1u)
      << "[check: h2-finish-swallowed]";
  EXPECT_NE(r.goaway(), -1);
}

// The same of HTTP/1.1: the response given after it closes the connection.
TEST(H2Parity, AClientsCloseWithAnEventWaitingIsStillAClose) {
  GHSRV_Limits limits;
  ghsrv_limits_default(&limits);
  GHSRV_Engine * e = H1Engine(limits);
  const std::string post =
      "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n"
      "0\r\nX-Sum: 1\r\n\r\n";
  size_t at = 0;
  GHSRV_EngineEvent ev;
  std::memset(&ev, 0, sizeof ev);
  for (int i = 0; i < 5 && ev.type != GHSRV_ENGINE_EVENT_TRAILERS; i++) {
    size_t used = 0;
    ASSERT_EQ(ghsrv_engine_feed(e, kStart, post.data() + at, post.size() - at,
                  &used, &ev),
        GHSRV_OK);
    at += used;
  }
  ASSERT_EQ(ev.type, GHSRV_ENGINE_EVENT_TRAILERS);
  // The END after the trailers waits.
  ASSERT_EQ(ghsrv_engine_finish(e, kStart, &ev), GHSRV_OK);
  ASSERT_EQ(ev.type, GHSRV_ENGINE_EVENT_END);
  const GHSRV_ResponseHead head = {204, nullptr, 0, 0, 0};
  ASSERT_EQ(ghsrv_engine_respond(e, kStart, 1, &head, 1), GHSRV_OK);
  size_t n = 0;
  (void)ghsrv_engine_output(e, &n);
  ASSERT_EQ(ghsrv_engine_output_consume(e, kStart, n), GHSRV_OK);
  EXPECT_EQ(ghsrv_engine_close_state(e), GHSRV_ENGINE_CLOSED)
      << "[check: h1-finish-swallowed]";
  ghsrv_engine_destroy(e);
}

// ---- What the clocks and counts must still do ---------------------------------

// Short write timers, with a stall long enough that only the rate floor acts
// when a test sets it so.
void TightFloor(Rig & r, uint64_t stall) {
  r.timeouts.h2_settings_ack_ms = 90000;
  r.timeouts.write_stall_ms = stall;
  r.timeouts.write_rate_window_ms = 2000;
  r.timeouts.write_rate_grace_ms = 500;
  r.timeouts.write_min_bytes_per_second = 100;
}

// How many octets of content were written on @p stream, and whether it ended.
size_t Written(const Rig & r, uint32_t stream, bool * ended) {
  size_t n = 0;
  *ended = false;
  for (const Frame & f : r.Of(GHTTP_H2_DATA, stream)) {
    n += f.payload.size();
    *ended = *ended || (f.flags & GHTTP_H2_FLAG_END_STREAM) != 0;
  }
  return n;
}

// Content taken in part is not ended, whatever the call said of its end.
TEST(H2Send, ContentTakenInPartIsNotEnded) {
  Rig r;
  r.Open();
  r.Feed(Headers(1, Get()));
  ASSERT_EQ(Respond(r, 1, Response(200), 0), GHSRV_OK);
  const std::string big(100000, 'z');
  const long long took = Send(r, 1, big, 1);
  ASSERT_GT(took, 0);
  ASSERT_LT(static_cast<size_t>(took), big.size());
  bool ended = true;
  EXPECT_EQ(Written(r, 1, &ended), static_cast<size_t>(took));
  EXPECT_FALSE(ended) << "[check: h2-part-ended]";
  EXPECT_GT(Send(r, 1, big.substr(static_cast<size_t>(took)), 1), 0)
      << "[check: h2-part-done]";
}

// An exchange canceled while its END waits is reported canceled, once, and
// the END never is.
TEST(H2Refusals, ACancelTakesTheWaitingEndWithIt) {
  Rig r;
  r.Open();
  const std::string get = Headers(1, Get());
  size_t used = 0;
  GHSRV_EngineEvent ev;
  ASSERT_EQ(
      ghsrv_engine_feed(r.e, r.now, get.data(), get.size(), &used, &ev),
      GHSRV_OK);
  ASSERT_EQ(ev.type, GHSRV_ENGINE_EVENT_HEAD);
  ASSERT_EQ(ghsrv_h2_over_budget(r.e, r.now, 1), GHSRV_OK);
  r.Drain();
  int ends = 0;
  int cancels = 0;
  for (int i = 0; i < 8; i++) {
    ASSERT_EQ(ghsrv_engine_tick(r.e, r.now, &ev), GHSRV_OK);
    ends += ev.type == GHSRV_ENGINE_EVENT_END;
    cancels += ev.type == GHSRV_ENGINE_EVENT_CANCELLED;
  }
  EXPECT_EQ(ends, 0) << "[check: h2-end-after-cancel]";
  EXPECT_EQ(cancels, 1);
  EXPECT_GT(r.deadline(), r.now) << "[check: h2-deadline-stuck]";
}

// A response given without reading an upload gives the upload's room back.
TEST(H2Content, AnUploadLeftUnreadReturnsTheRoomItHeld) {
  Rig r;
  r.limits.h2_max_stream_buffered_bytes = 65535;
  r.limits.h2_max_connection_buffered_bytes = 65535;
  r.Open();
  const std::string chunk(16000, 'a');
  r.Feed(Headers(1, Post(), false) + Data(1, chunk) + Data(1, chunk) +
      Data(1, chunk));
  ASSERT_EQ(Respond(r, 1, Response(200), 1), GHSRV_OK);
  r.frames.clear();
  r.Feed(Headers(3, Post(), false) + Data(3, chunk) + Data(3, chunk) +
      Data(3, chunk));
  uint64_t credit = 0;
  for (const Frame & f : r.Of(GHTTP_H2_WINDOW_UPDATE, 0)) {
    credit += Read32(f.payload, 0);
  }
  EXPECT_GE(credit, 48000u) << "[check: h2-dropped-content-still-counted]";
}

// A client with a small window that grants what it reads is served for as
// long as it goes on: each grant is progress and the floor's window renews.
TEST(H2Clocks, ADownloadThroughASmallWindowGoesOn) {
  Rig r;
  TightFloor(r, 3000);
  r.Open({{GHTTP_H2_SETTINGS_INITIAL_WINDOW_SIZE, 1000}});
  r.Feed(Headers(1, Get()));
  ASSERT_EQ(Respond(r, 1, Response(200), 0), GHSRV_OK);
  const std::string big(100000, 'z');
  ASSERT_EQ(Send(r, 1, big, 0), 1000);
  for (int i = 1; i <= 40; i++) {
    r.Tick(kStart + i * 500);
    ASSERT_EQ(r.reset(1), -1) << i << " [check: h2-honest-download-reset]";
    r.Feed(WindowUpdate(1, 1000) + WindowUpdate(0, 1000));
    ASSERT_EQ(Send(r, 1, big, 0), 1000) << i;
  }
}

// One window's worth taken fast does not pay for the trickle after it.
TEST(H2Clocks, AFastFirstWindowDoesNotPayForATrickle) {
  Rig r;
  TightFloor(r, 60000);
  r.Open({{GHTTP_H2_SETTINGS_INITIAL_WINDOW_SIZE, 10000}});
  r.Feed(Headers(1, Get()));
  ASSERT_EQ(Respond(r, 1, Response(200), 0), GHSRV_OK);
  const std::string big(100000, 'z');
  ASSERT_EQ(Send(r, 1, big, 0), 10000);
  for (int i = 1; i <= 40 && r.reset(1) < 0; i++) {
    r.Tick(kStart + i * 500);
    if (r.reset(1) >= 0) {
      break;
    }
    r.Feed(WindowUpdate(1, 1) + WindowUpdate(0, 1));
    (void)Send(r, 1, big, 0);
  }
  EXPECT_EQ(r.reset(1), GHTTP_H2_CANCEL) << "[check: h2-write-bytes-kept]";
}

// The same of content arriving: a fast start does not pay for a trickle.
TEST(H2Clocks, AFastUploadThenATrickleIsReset) {
  Rig r;
  r.timeouts.body_stall_ms = 60000;
  r.timeouts.body_rate_window_ms = 2000;
  r.timeouts.body_rate_grace_ms = 500;
  r.timeouts.body_min_bytes_per_second = 100;
  r.Open();
  r.Feed(Headers(1, Post(), false));
  r.now = kStart + 600;
  r.Feed(Data(1, std::string(16000, 'a')));
  for (int i = 2; i <= 30 && r.reset(1) < 0; i++) {
    r.Tick(kStart + i * 500);
    if (r.reset(1) < 0) {
      r.Feed(Data(1, "x"));
    }
  }
  EXPECT_EQ(r.reset(1), GHTTP_H2_CANCEL) << "[check: h2-body-bytes-kept]";
}

// A transport that takes an octet now and then is under the connection's
// floor, at its start and after a fast start.
TEST(H2Clocks, ATransportUnderTheFloorEndsTheConnection) {
  for (size_t first : {size_t{1}, size_t{8000}}) {
    Rig r;
    TightFloor(r, 60000);
    r.Open();
    r.Feed(Headers(1, Get()));
    r.hold_output = true;
    ASSERT_EQ(Respond(r, 1, Response(200), 0), GHSRV_OK);
    ASSERT_GT(Send(r, 1, std::string(16000, 'z'), 0), 0);
    r.now = kStart + 600;
    r.Write(first);
    for (int i = 2; i <= 30 && r.state() == GHSRV_ENGINE_OPEN; i++) {
      r.Tick(kStart + i * 500);
      r.Write(1);
    }
    EXPECT_NE(r.state(), GHSRV_ENGINE_OPEN)
        << first << " [check: h2-connection-bytes-kept]";
  }
}

// A request the engine refuses before the client has finished it, or whose
// refusal cannot be sent, is counted against the client as its own resets are
// (CVE-2025-8671).
TEST(H2Abuse, RefusalsOfEveryShapeAreCounted_CVE_2025_8671) {
  Fields bad = Post();
  bad[2].second = "example.org:port";
  Rig r;
  r.Open();
  for (uint32_t id = 1; id < 2001 && r.goaway() < 0; id += 2) {
    r.Feed(Headers(id, bad, false));
  }
  EXPECT_EQ(r.goaway(), GHTTP_H2_ENHANCE_YOUR_CALM)
      << "[check: h2-unfinished-refusal-uncounted]";

  Fields whole = Get();
  whole[2].second = "example.org:port";
  Rig q;
  // No head fits under this list size, so no status can be sent.
  q.Open({{GHTTP_H2_SETTINGS_MAX_HEADER_LIST_SIZE, 1}});
  for (uint32_t id = 1; id < 2001 && q.goaway() < 0; id += 2) {
    q.Feed(Headers(id, whole));
  }
  EXPECT_EQ(q.goaway(), GHTTP_H2_ENHANCE_YOUR_CALM)
      << "[check: h2-unsent-refusal-uncounted]";
}

// The codec's own reset of a dispatched stream cancels the exchange.
TEST(H2Content, AStreamErrorAfterDispatchCancelsTheExchange) {
  Rig r;
  r.Open();
  r.Feed(Headers(1, Post({{"content-length", "5"}}), false) +
      Data(1, "abc", true));
  EXPECT_EQ(r.reset(1), GHTTP_H2_PROTOCOL_ERROR);
  EXPECT_EQ(r.Count(GHSRV_ENGINE_EVENT_CANCELLED, 1), 1u)
      << "[check: h2-stream-error-ignored]";
}

// Octets of one large frame after another, arriving slowly, are progress.
TEST(H2Clocks, SlowLargeFramesOneAfterAnotherAreProgress) {
  Rig r;
  r.timeouts.body_stall_ms = 3000;
  r.timeouts.body_rate_window_ms = 2000;
  r.timeouts.body_rate_grace_ms = 500;
  r.timeouts.body_min_bytes_per_second = 100;
  r.Open();
  r.Feed(Headers(1, Post(), false));
  const std::string two = Data(1, std::string(16384, 'd')) +
      Data(1, std::string(16384, 'e'), true);
  size_t at = 0;
  for (int i = 1; at < two.size() && i < 200; i++) {
    r.now = kStart + i * 1000;
    const size_t n = std::min<size_t>(400, two.size() - at);
    r.Feed(two.substr(at, n));
    at += n;
    ASSERT_EQ(r.reset(1), -1) << i << " [check: h2-partial-not-reset]";
  }
}

// A client that grants half its window at a time gets content for it.
TEST(H2Send, AGrantOfHalfASmallWindowIsUsed) {
  Rig r;
  r.Open({{GHTTP_H2_SETTINGS_INITIAL_WINDOW_SIZE, 1000}});
  r.Feed(Headers(1, Get()));
  ASSERT_EQ(Respond(r, 1, Response(200), 0), GHSRV_OK);
  const std::string big(100000, 'z');
  ASSERT_EQ(Send(r, 1, big, 0), 1000);
  r.Feed(WindowUpdate(1, 500) + WindowUpdate(0, 500));
  EXPECT_EQ(Send(r, 1, big, 0), 500) << "[check: h2-half-window-refused]";
}

// Content held back by the application's own buffering is not the client's
// lateness.
TEST(H2Clocks, TheApplicationsBackpressureIsNotBlamedOnTheClient) {
  Rig r;
  r.timeouts.body_stall_ms = 3000;
  r.limits.h2_max_stream_buffered_bytes = 65535;
  r.limits.h2_max_connection_buffered_bytes = 65535;
  r.Open();
  r.Feed(Headers(1, Post(), false) + Headers(3, Post(), false));
  const std::string c(16000, 'a');
  r.Feed(Data(1, c) + Data(1, c) + Data(1, c) + Data(1, c) +
      Data(1, std::string(1535, 'a')));
  int64_t left = 0;
  for (const Frame & f : r.Of(GHTTP_H2_WINDOW_UPDATE, 0)) {
    left += Read32(f.payload, 0);
  }
  while (left > 0) {
    const size_t n = static_cast<size_t>(std::min<int64_t>(left, 16000));
    r.Feed(Data(3, std::string(n, 'b')));
    left -= static_cast<int64_t>(n);
  }
  ASSERT_EQ(r.goaway(), -1);
  r.Tick(kStart + 100000);
  EXPECT_EQ(r.reset(3), -1) << "[check: h2-shut-connection-window-blamed]";
}

// A client that sends without waiting for its 100 is timed like any other.
TEST(H2Clocks, ContentSentBeforeThe100IsStillTimed) {
  Rig r;
  r.timeouts.body_stall_ms = 3000;
  r.Open();
  r.Feed(Headers(1, Post({{"expect", "100-continue"}}), false) + Data(1, "x"));
  r.Tick(kStart + 100000);
  EXPECT_EQ(r.reset(1), GHTTP_H2_CANCEL) << "[check: h2-early-content-untimed]";
}

// Room freed at the output's bound is not filled with a sliver.
TEST(H2Send, NoSliverAtTheOutputBound) {
  Rig r;
  r.limits.output_max_bytes = 2000;
  r.Open();
  r.Feed(Headers(1, Get()));
  ASSERT_EQ(Respond(r, 1, Response(200), 0), GHSRV_OK);
  r.hold_output = true;
  const std::string big(100000, 'z');
  ASSERT_EQ(Send(r, 1, big, 0), 2000);
  r.Write(10);
  const long long took = Send(r, 1, big, 0);
  EXPECT_TRUE(took == 0 || took >= 1024) << took << " [check: h2-sliver]";
}

// A held head of a response without content ends its stream when written.
TEST(H2Response, AHeldHeadWithoutContentEndsItsStream) {
  for (int head_request : {0, 1}) {
    Rig r;
    r.limits.output_max_bytes = 1;
    r.Open();
    Fields f = Get();
    f[0].second = head_request ? "HEAD" : "GET";
    r.Feed(Headers(1, f));
    r.hold_output = true;
    r.Feed(Ping());
    ASSERT_EQ(Respond(r, 1, Response(head_request ? 200 : 204), 0), GHSRV_OK);
    if (head_request) {
      (void)Send(r, 1, "", 1);
    }
    r.hold_output = false;
    r.Write();
    r.Write();
    const std::vector<Frame> heads = r.Of(GHTTP_H2_HEADERS, 1);
    ASSERT_EQ(heads.size(), 1u) << head_request;
    EXPECT_NE(heads[0].flags & GHTTP_H2_FLAG_END_STREAM, 0)
        << head_request << " [check: h2-held-head-left-open]";
  }
}

// A transport that goes on taking output while the connection window is shut
// is progress.
TEST(H2Clocks, ASlowTransportPastAShutConnectionWindowGoesOn) {
  Rig r;
  TightFloor(r, 3000);
  r.timeouts.write_rate_grace_ms = 60000;
  r.limits.output_max_bytes = 1 << 20;
  r.Open({{GHTTP_H2_SETTINGS_INITIAL_WINDOW_SIZE, 1 << 20}});
  r.Feed(Headers(1, Get()));
  ASSERT_EQ(Respond(r, 1, Response(200), 0), GHSRV_OK);
  r.hold_output = true;
  const std::string big(100000, 'z');
  long long sent = 0;
  for (int i = 0; i < 10 && sent < 65535; i++) {
    sent += Send(r, 1, big.substr(static_cast<size_t>(sent)), 0);
  }
  ASSERT_EQ(sent, 65535);
  for (int i = 1; i <= 20; i++) {
    r.Tick(kStart + i * 1000);
    ASSERT_EQ(r.state(), GHSRV_ENGINE_OPEN)
        << i << " [check: h2-taken-output-not-progress]";
    r.Write(2000);
  }
}

// A trailer section after a response to HEAD is accepted and not sent.
TEST(H2Response, TrailersAfterAResponseToHeadAreAccepted) {
  Rig r;
  r.Open();
  Fields f = Get();
  f[0].second = "HEAD";
  r.Feed(Headers(1, f));
  ASSERT_EQ(Respond(r, 1, Response(200), 0), GHSRV_OK);
  const GHSRV_Field t = {"x-t", 3, "1", 1};
  EXPECT_EQ(ghsrv_engine_send_trailers(r.e, r.now, 1, &t, 1), GHSRV_OK)
      << "[check: h2-head-trailers-refused]";
  r.Drain();
  EXPECT_EQ(r.Sections(1).size(), 1u);
}

// Content of exactly the cap, declared, is taken.
TEST(H2Content, ContentAtTheDeclaredCapIsTaken) {
  Rig r;
  r.limits.body_max_bytes = 10;
  r.Open();
  r.Feed(Headers(1, Post({{"content-length", "10"}}), false));
  EXPECT_EQ(r.Count(GHSRV_ENGINE_EVENT_HEAD), 1u)
      << "[check: h2-cap-off-by-one]";
}

// An empty trailer section is the end and nothing else, as in HTTP/1.1.
TEST(H2Content, AnEmptyTrailerSectionIsNotReported) {
  Rig r;
  r.Open();
  r.Feed(Headers(1, Post(), false) + Headers(1, {}, true));
  EXPECT_EQ(r.Count(GHSRV_ENGINE_EVENT_TRAILERS), 0u)
      << "[check: h2-empty-trailers-reported]";
  EXPECT_EQ(r.Count(GHSRV_ENGINE_EVENT_END), 1u);
}

// The drain's deadline bounds the staged close too.
TEST(H2Drain, TheDeadlineBoundsTheStagedClose) {
  Rig r;
  r.timeouts.linger_ms = 30000;
  r.Open();
  ASSERT_EQ(ghsrv_engine_shutdown(r.e, r.now, kStart + 100), GHSRV_OK);
  r.Drain();
  const std::vector<Frame> pings = r.Of(GHTTP_H2_PING);
  ASSERT_FALSE(pings.empty());
  r.Feed(Ping(pings.back().payload, true));
  ASSERT_EQ(r.state(), GHSRV_ENGINE_WRITE_DONE);
  r.Tick(kStart + 100);
  EXPECT_EQ(r.state(), GHSRV_ENGINE_CLOSED)
      << "[check: h2-drain-only-while-open]";
}

// RFC 9110 section 15.5.20: a 421 invites the client elsewhere and says
// nothing of this server's transport for it to keep.
TEST(H2Head, A421CarriesNoStrictTransportSecurity) {
  Rig r;
  r.Start();
  ASSERT_EQ(ghsrv_engine_set_secure(r.e, 1), GHSRV_OK);
  ghsrv_engine_set_hsts(r.e, "max-age=60");
  r.Feed(Preface() + SettingsAck());
  Fields f = Get();
  f[1].second = "https";
  r.Feed(Headers(1, f) + Headers(3, f));
  ASSERT_EQ(Respond(r, 1, Response(200), 1), GHSRV_OK);
  ASSERT_EQ(Respond(r, 3, Response(421), 1), GHSRV_OK);
  ASSERT_EQ(r.Sections(1).size(), 1u);
  ASSERT_EQ(r.Sections(3).size(), 1u);
  EXPECT_EQ(Value(r.Sections(1)[0], "strict-transport-security"), "max-age=60");
  EXPECT_EQ(Value(r.Sections(3)[0], "strict-transport-security"), "")
      << "[check: h2-hsts-on-421]";
}

// A connection's worth of streams, one of whose uploads the application does
// not read and one whose response the client opens no window for: the other
// ninety-eight are served to their end.
TEST(H2Abuse, TwoStuckStreamsOfAHundredStallNoOther) {
  Rig r;
  r.limits.h2_max_stream_buffered_bytes = 65535;
  r.Open();
  r.Feed(WindowUpdate(0, 1u << 30));
  // Stream 1: an upload nobody reads, sent to the last octet of its window.
  // Stream 3: a response no window is opened for.
  r.Feed(Headers(1, Post(), false));
  for (int i = 0; i < 4; i++) {
    r.Feed(Data(1, std::string(16000, 'u')));
  }
  r.Feed(Data(1, std::string(1535, 'u')));
  r.Feed(Headers(3, Get()));
  ASSERT_EQ(Respond(r, 3, Response(200), 0), GHSRV_OK);
  (void)Fill(r, 3, 200000);
  for (uint32_t id = 5; id <= 199; id += 2) {
    const bool post = id % 4 == 1;
    if (post) {
      r.Feed(Headers(id, Post(), false) + Data(id, "content", true));
      ASSERT_EQ(ghsrv_engine_consume(r.e, r.now, id, 7), GHSRV_OK) << id;
    } else {
      r.Feed(Headers(id, Get()));
    }
    ASSERT_EQ(Respond(r, id, Response(200), 0), GHSRV_OK) << id;
    const std::string body(20000, 'd');
    for (size_t at = 0; at < body.size();) {
      const long long took = Send(r, id, body.substr(at), 1);
      ASSERT_GT(took, 0) << id << " [check: h2-stuck-stream-refused]";
      at += static_cast<size_t>(took);
    }
  }
  for (uint32_t id = 5; id <= 199; id += 2) {
    bool ended = false;
    ASSERT_EQ(Written(r, id, &ended), 20000u) << id;
    ASSERT_TRUE(ended) << id << " [check: h2-stuck-streams-stall-others]";
    EXPECT_EQ(r.reset(id), -1) << id;
  }
  EXPECT_EQ(r.reset(1), -1);
  EXPECT_EQ(r.reset(3), -1);
  EXPECT_EQ(r.goaway(), -1);
  // In time the shut window costs its own stream, and the unread upload,
  // which is not the client's lateness, nothing.
  r.Tick(kStart + 100000);
  EXPECT_EQ(r.reset(3), GHTTP_H2_CANCEL);
  EXPECT_EQ(r.reset(1), -1);
}

// Nothing more can come from a client that has closed, so nothing is waited
// for: not the acknowledgement it never sent.
TEST(H2End, AClosedClientIsNotWaitedOnForItsAcknowledgement) {
  Rig r;
  r.timeouts.h2_settings_ack_ms = 2000;
  r.Start();
  r.Feed(Preface() + Headers(1, Get()));
  r.Finish();
  ASSERT_EQ(r.state(), GHSRV_ENGINE_OPEN);
  r.Tick(kStart + 2000);
  EXPECT_EQ(r.state(), GHSRV_ENGINE_OPEN)
      << "[check: h2-ack-awaited-after-close]";
  ASSERT_EQ(Respond(r, 1, Response(200), 1), GHSRV_OK);
  EXPECT_EQ(Status(r, 1), "200");
  EXPECT_EQ(r.goaway(), GHTTP_H2_NO_ERROR);
  EXPECT_EQ(r.state(), GHSRV_ENGINE_CLOSED);
}

// ---- Each rule at its edge -----------------------------------------------------

// The connection's idle time runs from its start, whenever the first call is.
TEST(H2Clocks, TheIdleTimeRunsFromTheStart) {
  Rig r;
  r.timeouts.h2_idle_ms = 7000;
  r.Start();
  r.now = kStart + 500;
  r.Feed(Preface() + SettingsAck());
  r.Tick(kStart + 6999);
  EXPECT_EQ(r.goaway(), -1);
  r.Tick(kStart + 7000);
  EXPECT_EQ(r.goaway(), GHTTP_H2_NO_ERROR) << "[check: h2-idle-from-first-call]";
}

// Each clock on a held stream is announced at its own time: the rate window's
// end when the stall is long, the stall's when the window is.
TEST(H2Clocks, EachWriteClockIsAnnouncedAtItsOwnEnd) {
  for (const bool stall_first : {false, true}) {
    Rig r;
    QuickWrites(r);
    r.timeouts.h2_idle_ms = 90000;
    r.timeouts.write_stall_ms = stall_first ? 3000 : 60000;
    r.timeouts.write_rate_window_ms = stall_first ? 60000 : 2000;
    r.Open({{GHTTP_H2_SETTINGS_INITIAL_WINDOW_SIZE, 0}});
    r.Feed(Headers(1, Get()));
    ASSERT_EQ(Respond(r, 1, Response(200), 0), GHSRV_OK);
    ASSERT_EQ(Send(r, 1, "content", 0), 0);
    EXPECT_EQ(ghsrv_engine_next_deadline(r.e),
        kStart + (stall_first ? 3500u : 2500u))
        << stall_first << " [check: h2-write-deadline]";
  }
}

// The grace is the first window's: the next is the window alone, however often
// the stream is held again.
TEST(H2Clocks, TheWriteGraceIsGivenOnce) {
  Rig r;
  QuickWrites(r);
  r.timeouts.write_stall_ms = 60000;
  r.timeouts.h2_idle_ms = 90000;
  r.Open({{GHTTP_H2_SETTINGS_INITIAL_WINDOW_SIZE, 1000}});
  r.Feed(Headers(1, Get()));
  ASSERT_EQ(Respond(r, 1, Response(200), 0), GHSRV_OK);
  const std::string big(100000, 'z');
  ASSERT_EQ(Send(r, 1, big, 0), 1000);
  EXPECT_EQ(ghsrv_engine_next_deadline(r.e), kStart + 2500);
  r.Tick(kStart + 2500);
  EXPECT_EQ(r.reset(1), -1);
  EXPECT_EQ(ghsrv_engine_next_deadline(r.e), kStart + 4500)
      << "[check: h2-write-grace-renewed]";
  r.Feed(WindowUpdate(1, 1000));
  ASSERT_EQ(Send(r, 1, big, 0), 1000);
  EXPECT_EQ(ghsrv_engine_next_deadline(r.e), kStart + 4500)
      << "[check: h2-write-grace-on-reshut]";
}

// A window with just room enough for a frame is not shut: what has not been
// sent into it waits on the application.
TEST(H2Clocks, AWindowWithRoomForAFrameIsNotShut) {
  Rig r;
  QuickWrites(r);
  r.timeouts.h2_idle_ms = 90000;
  r.Open({{GHTTP_H2_SETTINGS_INITIAL_WINDOW_SIZE, 4000}});
  r.Feed(Headers(1, Get()));
  ASSERT_EQ(Respond(r, 1, Response(200), 0), GHSRV_OK);
  ASSERT_EQ(Send(r, 1, std::string(100000, 'z'), 0), 4000);
  r.Feed(WindowUpdate(1, 1000));
  r.Tick(kStart + 50000);
  EXPECT_EQ(r.reset(1), -1) << "[check: h2-open-window-timed]";
}

// A stream held by its own window is timed as that, not as the connection's.
TEST(H2Clocks, AStreamShutByItsOwnWindowDoesNotBlameTheConnection) {
  Rig r;
  QuickWrites(r);
  r.timeouts.h2_idle_ms = 90000;
  r.Open();
  r.Feed(Headers(1, Get()));
  ASSERT_EQ(Respond(r, 1, Response(200), 0), GHSRV_OK);
  ASSERT_EQ(Fill(r, 1, 100000), 65535u);
  r.Tick(kStart + 60000);
  EXPECT_EQ(r.reset(1), GHTTP_H2_CANCEL);
  EXPECT_EQ(r.goaway(), -1) << "[check: h2-own-window-blamed-on-connection]";
}

// Octets of a frame that arrives in parts count once, in the parts and when it
// is whole.
TEST(H2Clocks, AFrameInPartsCountsItsContentOnce) {
  Rig r;
  r.timeouts.body_stall_ms = 60000;
  r.timeouts.body_rate_window_ms = 2000;
  r.timeouts.body_rate_grace_ms = 1;
  r.timeouts.body_min_bytes_per_second = 100;
  r.Open();
  r.Feed(Headers(1, Post(), false));
  // 150 octets every two seconds, under the floor's 200.
  const std::string frame = Data(1, std::string(150, 'x'));
  for (int i = 0; i < 8 && r.reset(1) < 0; i++) {
    const size_t cuts[] = {0, 49, 89, 129, frame.size()};
    for (int part = 0; part < 4; part++) {
      r.Tick(r.now + 500);
      if (r.reset(1) >= 0) {
        break;
      }
      r.Feed(frame.substr(cuts[part], cuts[part + 1] - cuts[part]));
    }
  }
  EXPECT_EQ(r.reset(1), GHTTP_H2_CANCEL) << "[check: h2-part-counted-twice]";
}

// A client that sends no preface in time is not heard when it does, whether or
// not a tick came between.
TEST(H2Clocks, ATimerThatHasPassedActsBeforeTheBytes) {
  Rig r;
  r.Start();
  r.now = kStart + r.timeouts.h2_header_block_ms;
  r.Feed(Preface() + SettingsAck() + Headers(1, Get()));
  EXPECT_EQ(r.goaway(), GHTTP_H2_PROTOCOL_ERROR) << "[check: h2-late-preface]";
  EXPECT_EQ(r.Count(GHSRV_ENGINE_EVENT_HEAD), 0u);
}

// And before a close: a header block out of time is that, not a cut.
TEST(H2Clocks, ATimerThatHasPassedActsBeforeTheClose) {
  Rig r;
  r.Open();
  r.Feed(Headers(1, Get(), true, false));
  r.now = kStart + r.timeouts.h2_header_block_ms;
  r.Finish();
  EXPECT_EQ(r.goaway(), GHTTP_H2_ENHANCE_YOUR_CALM)
      << "[check: h2-late-close]";
  EXPECT_EQ(r.state(), GHSRV_ENGINE_CLOSED);
}

// Streams reset on a clock are counted with the client's own resets.
TEST(H2Abuse, TimedOutStreamsAreCounted_CVE_2025_8671) {
  Rig r;
  r.timeouts.body_stall_ms = 1000;
  r.timeouts.h2_idle_ms = 90000;
  r.Open();
  uint32_t id = 1;
  for (int batch = 0; batch < 3 && r.goaway() < 0; batch++) {
    const uint32_t first = id;
    for (int i = 0; i < 100 && r.goaway() < 0; i++, id += 2) {
      r.Feed(Headers(id, Post(), false));
    }
    r.Tick(r.now + 1000);
    for (uint32_t done = first; done < id; done += 2) {
      (void)ghsrv_engine_abort(r.e, r.now, done);
    }
  }
  EXPECT_EQ(r.goaway(), GHTTP_H2_ENHANCE_YOUR_CALM)
      << "[check: h2-timeouts-uncounted]";
}

// Output that waits keeps a connection from being idle.
TEST(H2Clocks, AConnectionWithOutputWaitingIsNotIdle) {
  Rig r;
  r.timeouts.h2_idle_ms = 7000;
  r.timeouts.write_stall_ms = 1u << 30;
  r.timeouts.write_rate_window_ms = 1u << 30;
  r.Open();
  r.Feed(Headers(1, Get()));
  r.hold_output = true;
  ASSERT_EQ(Respond(r, 1, Response(204), 1), GHSRV_OK);
  r.Tick(kStart + 20000);
  r.hold_output = false;
  r.Write();
  EXPECT_EQ(r.goaway(), -1) << "[check: h2-idle-with-output]";
}

// A drain names its stream once.
TEST(H2Drain, ADrainIsTwoGoawaysAndNoThird) {
  Rig r;
  r.Open();
  r.Feed(Headers(1, Get()));
  ASSERT_EQ(ghsrv_engine_shutdown(r.e, r.now, kStart + 60000), GHSRV_OK);
  r.Drain();
  const std::vector<Frame> pings = r.Of(GHTTP_H2_PING);
  ASSERT_FALSE(pings.empty());
  r.Feed(Ping(pings.back().payload, true));
  ASSERT_EQ(Respond(r, 1, Response(204), 1), GHSRV_OK);
  r.Settle();
  EXPECT_EQ(r.state(), GHSRV_ENGINE_WRITE_DONE);
  EXPECT_EQ(Goaways(r).size(), 2u) << "[check: h2-third-goaway]";
}

// A sooner deadline given while the drain's PING is out brings the second
// GOAWAY sooner too.
TEST(H2Drain, ASoonerDeadlineStopsTheWaitForThePing) {
  Rig r;
  r.Open();
  r.Feed(Headers(1, Get()));
  ASSERT_EQ(ghsrv_engine_shutdown(r.e, r.now, kStart + 60000), GHSRV_OK);
  ASSERT_EQ(ghsrv_engine_shutdown(r.e, r.now, kStart + 100), GHSRV_OK);
  r.Drain();
  r.Tick(kStart + 100);
  EXPECT_EQ(Goaways(r).size(), 2u) << "[check: h2-ping-past-deadline]";
}

// From a client that has closed, the connection's window is as shut as a
// stream's: what waits on it is given up.
TEST(H2End, AClosedClientsConnectionWindowIsNotWaitedFor) {
  Rig r;
  r.Open({{GHTTP_H2_SETTINGS_INITIAL_WINDOW_SIZE, 1 << 20}});
  r.Feed(Headers(1, Get()));
  ASSERT_EQ(Respond(r, 1, Response(200), 0), GHSRV_OK);
  ASSERT_EQ(Fill(r, 1, 100000), 65535u);
  r.Finish();
  EXPECT_EQ(r.reset(1), GHTTP_H2_CANCEL)
      << "[check: h2-closed-client-awaited]";
  EXPECT_EQ(r.state(), GHSRV_ENGINE_CLOSED);
}

// A close while the engine is lingering ends it.
TEST(H2End, AClientsCloseEndsTheLinger) {
  Rig r;
  r.Open();
  EXPECT_EQ(EndsAfter(r, Ping(), 100), 33);
  ASSERT_EQ(r.state(), GHSRV_ENGINE_WRITE_DONE);
  r.Finish();
  EXPECT_EQ(r.state(), GHSRV_ENGINE_CLOSED) << "[check: h2-linger-kept]";
}

// An ending connection says so once, whatever is then asked of it.
TEST(H2End, ARenegotiationWhileClosingAddsNothing) {
  Rig r;
  r.Open();
  EXPECT_EQ(EndsAfter(r, Ping(), 100), 33);
  const size_t said = Goaways(r).size();
  ASSERT_EQ(ghsrv_h2_renegotiation(r.e, r.now), GHSRV_OK);
  r.Drain();
  EXPECT_EQ(Goaways(r).size(), said) << "[check: h2-goaway-after-close]";
}

// A connection cut off keeps nothing to write.
TEST(H2End, ACutConnectionDropsItsOutput) {
  Rig r;
  r.Open();
  r.hold_output = true;
  r.Feed(Ping() + Ping().substr(0, 12));
  ASSERT_GT(r.waiting(), 0u);
  r.Finish();
  EXPECT_EQ(r.state(), GHSRV_ENGINE_ABORTED);
  EXPECT_EQ(r.waiting(), 0u) << "[check: h2-cut-output-kept]";
}

// The frames a client may make the engine owe it have room beyond the
// content's bound, or a PING at a full output would end the connection.
TEST(H2Send, ControlFramesHaveRoomPastTheOutputBound) {
  Rig r;
  r.limits.output_max_bytes = 1;
  r.Open();
  r.hold_output = true;
  std::string pings;
  for (int i = 0; i < 20; i++) {
    pings += Ping();
  }
  r.Feed(pings);
  EXPECT_EQ(r.state(), GHSRV_ENGINE_OPEN) << "[check: h2-no-control-room]";
}

// A head held for room takes its end from an empty trailer section.
TEST(H2Response, AHeldHeadTakesAnEmptyTrailerSection) {
  Rig r;
  r.limits.output_max_bytes = 1;
  r.Open();
  r.Feed(Headers(1, Get()));
  r.hold_output = true;
  r.Feed(Ping());
  ASSERT_EQ(Respond(r, 1, Response(200), 0), GHSRV_OK);
  ASSERT_EQ(ghsrv_engine_send_trailers(r.e, r.now, 1, nullptr, 0), GHSRV_OK)
      << "[check: h2-held-head-end-lost]";
  r.hold_output = false;
  r.Write();
  r.Write();
  bool ended = false;
  ASSERT_EQ(r.Sections(1).size(), 1u);
  for (const Frame & f : r.Of(GHTTP_H2_HEADERS, 1)) {
    ended = ended || (f.flags & GHTTP_H2_FLAG_END_STREAM) != 0;
  }
  ended = ended || !r.Of(GHTTP_H2_DATA, 1).empty();
  EXPECT_TRUE(ended);
  EXPECT_EQ(r.reset(1), -1);
}

// The same when the content's bound is past what the codec holds by itself.
TEST(H2Send, ControlFramesHaveRoomPastAWideOutputBound) {
  Rig r;
  r.limits.output_max_bytes = size_t{2} << 20;
  r.Open({{GHTTP_H2_SETTINGS_INITIAL_WINDOW_SIZE, 1u << 24}});
  r.Feed(WindowUpdate(0, 1u << 24));
  r.Feed(Headers(1, Get()));
  ASSERT_EQ(Respond(r, 1, Response(200), 0), GHSRV_OK);
  r.hold_output = true;
  ASSERT_GE(Fill(r, 1, size_t{3} << 20), size_t{2} << 20 >> 1);
  std::string pings;
  for (int i = 0; i < 20; i++) {
    pings += Ping();
  }
  r.Feed(pings);
  EXPECT_EQ(r.state(), GHSRV_ENGINE_OPEN) << "[check: h2-no-slack]";
}

// The bound on streams is the engine's, over the codec's own default.
TEST(H2Refusals, MoreStreamsThanTheCodecsDefaultAreTaken) {
  Rig r;
  r.limits.h2_max_dispatched_streams = 300;
  r.Open();
  for (uint32_t id = 1; id < 601; id += 2) {
    r.Feed(Headers(id, Get()));
  }
  EXPECT_EQ(r.Count(GHSRV_ENGINE_EVENT_HEAD), 300u)
      << "[check: h2-codec-stream-bound]";
}

// So is the cap on content.
TEST(H2Content, ContentPastTheCodecsDefaultCapIsTaken) {
  Rig r;
  r.limits.body_max_bytes = 32u << 20;
  r.Open();
  r.Feed(Headers(1, Post(), false));
  const std::string chunk(16000, 'a');
  for (int i = 0; i < 1100 && r.reset(1) < 0; i++) {
    r.Feed(Data(1, chunk));
    if (ghsrv_engine_consume(r.e, r.now, 1, chunk.size()) != GHSRV_OK) {
      break;
    }
    r.Drain();
    r.events.clear();
  }
  EXPECT_EQ(r.reset(1), -1) << "[check: h2-codec-body-cap]";
}

// Content reported and not taken keeps the connection's credit once it reaches
// the cap, and not before. The codec gives credit back half a window at a
// time, so the amounts are chosen for the one at the cap to make up a half.
TEST(H2Content, TheConnectionsCreditStopsAtTheCap) {
  Rig r;
  r.limits.h2_max_connection_buffered_bytes = 70000;
  r.limits.h2_max_stream_buffered_bytes = 65535;
  r.Open();
  const auto credit = [&r] {
    uint64_t n = 0;
    for (const Frame & f : r.Of(GHTTP_H2_WINDOW_UPDATE, 0)) {
      n += Read32(f.payload, 0);
    }
    return n;
  };
  r.Feed(Headers(1, Post(), false) + Headers(3, Post(), false) +
      Headers(5, Post(), false) + Headers(7, Get()));
  const uint64_t at_start = credit();
  const std::string chunk(16000, 'a');
  r.Feed(Data(1, chunk) + Data(1, chunk) + Data(1, chunk));
  EXPECT_EQ(credit() - at_start, 48000u);
  ASSERT_EQ(ghsrv_engine_consume(r.e, r.now, 1, 16000), GHSRV_OK);
  r.Feed(Data(3, chunk) + Data(3, chunk));
  // To the cap exactly.
  r.Feed(Data(5, std::string(6000, 'b')));
  EXPECT_EQ(credit() - at_start, 48000u) << "[check: h2-credit-at-the-cap]";
  // An exchange with nothing unread ends; the total has not moved.
  ASSERT_EQ(Respond(r, 7, Response(204), 1), GHSRV_OK);
  EXPECT_EQ(credit() - at_start, 48000u)
      << "[check: h2-credit-back-at-the-cap]";
  ASSERT_EQ(ghsrv_engine_consume(r.e, r.now, 1, 1), GHSRV_OK);
  r.Drain();
  EXPECT_EQ(credit() - at_start, 86000u);
}

// RFC 9110 section 10.1.1: once the response is given, no 100 is coming and
// the client's content is timed.
TEST(H2Clocks, ContentIsTimedOnceAResponseStandsInForThe100) {
  Rig r;
  r.timeouts.body_stall_ms = 3000;
  r.Open();
  r.Feed(Headers(1, Post({{"expect", "100-continue"}}), false));
  ASSERT_EQ(Respond(r, 1, Response(200), 0), GHSRV_OK);
  r.Tick(kStart + 100000);
  EXPECT_EQ(r.reset(1), GHTTP_H2_CANCEL)
      << "[check: h2-answered-expectation-untimed]";
}

// A scheme decides nothing of a CONNECT, which has none.
TEST(H2Head, AConnectOverTlsIsDispatched) {
  Rig r;
  r.Start();
  ASSERT_EQ(ghsrv_engine_set_secure(r.e, 1), GHSRV_OK);
  r.Feed(Preface() + SettingsAck());
  r.Feed(Headers(
      1, {{":method", "CONNECT"}, {":authority", "example.org:443"}}, false));
  EXPECT_EQ(r.Count(GHSRV_ENGINE_EVENT_HEAD), 1u)
      << "[check: h2-connect-scheme-checked]";
}

// A length too large to be one reaches no handler.
TEST(H2Head, ALengthPastAnyCountReachesNoHandler) {
  Rig r;
  r.limits.body_max_bytes = UINT64_MAX;
  r.Open();
  r.Feed(Headers(
      1, Post({{"content-length", "99999999999999999999"}}), false));
  EXPECT_EQ(r.Count(GHSRV_ENGINE_EVENT_HEAD), 0u)
      << "[check: h2-length-overflow]";
}

// The head of a response is held to the bound one at a time.
TEST(H2Response, HeldHeadsGoOneAtATimeUnderTheBound) {
  Rig r;
  r.limits.output_max_bytes = 1;
  r.Open();
  r.Feed(Headers(1, Get()) + Headers(3, Get()));
  r.hold_output = true;
  r.Feed(Ping());
  ASSERT_EQ(Respond(r, 1, Response(204), 1), GHSRV_OK);
  ASSERT_EQ(Respond(r, 3, Response(204), 1), GHSRV_OK);
  r.Write();
  r.Write();
  EXPECT_EQ(r.Sections(1).size(), 1u);
  EXPECT_EQ(r.Sections(3).size(), 0u) << "[check: h2-held-past-bound]";
}

// RFC 9110 section 15.2: of the interim responses that find no room, the first
// waits and later ones are dropped.
TEST(H2Response, ALaterInterimDoesNotReplaceTheWaitingOne) {
  Rig r;
  r.limits.output_max_bytes = 1;
  r.Open();
  r.Feed(Headers(1, Get()));
  r.hold_output = true;
  r.Feed(Ping());
  const std::vector<GHSRV_Field> first = {Field("x-n", "1")};
  const std::vector<GHSRV_Field> second = {Field("x-n", "2")};
  ASSERT_EQ(Respond(r, 1, Response(103, first), 0), GHSRV_OK);
  ASSERT_EQ(Respond(r, 1, Response(103, second), 0), GHSRV_OK);
  r.hold_output = false;
  r.Write();
  r.Write();
  ASSERT_EQ(r.Sections(1).size(), 1u);
  EXPECT_EQ(Value(r.Sections(1)[0], "x-n"), "1")
      << "[check: h2-interim-replaced]";
}

// The response rules at their edges: an interim carries no Date and declares no
// length (RFC 9110 sections 6.6.1 and 8.6), and a 205 has no content (section
// 15.3.6).
TEST(H2Response, AnInterimAndA205AreHeldToTheirRules) {
  Rig r;
  r.Start();
  ASSERT_EQ(ghsrv_engine_set_wall_clock(r.e, 784111777), GHSRV_OK);
  r.Feed(Preface() + SettingsAck() + Headers(1, Get()) + Headers(3, Get()));
  GHSRV_ResponseHead hint = Response(103);
  hint.declares_length = 1;
  hint.content_length = 1;
  EXPECT_EQ(Respond(r, 1, hint, 0), GHSRV_ERR_INVALID)
      << "[check: h2-interim-length]";
  ASSERT_EQ(Respond(r, 1, Response(103), 0), GHSRV_OK);
  ASSERT_EQ(r.Sections(1).size(), 1u);
  EXPECT_EQ(Value(r.Sections(1)[0], "date"), "") << "[check: h2-interim-date]";

  GHSRV_ResponseHead reset = Response(205);
  reset.declares_length = 1;
  reset.content_length = 3;
  EXPECT_EQ(Respond(r, 3, reset, 0), GHSRV_ERR_INVALID)
      << "[check: h2-205-length]";
  ASSERT_EQ(Respond(r, 3, Response(205), 0), GHSRV_OK);
  EXPECT_LT(Send(r, 3, "abc", 0), 0) << "[check: h2-205-content]";
}

// A response's own Strict-Transport-Security is not doubled by the policy
// (RFC 6797 section 7.1).
TEST(H2Response, TheApplicationsStrictTransportSecurityIsTheOnlyOne) {
  Rig r;
  r.Start();
  ASSERT_EQ(ghsrv_engine_set_secure(r.e, 1), GHSRV_OK);
  ghsrv_engine_set_hsts(r.e, "max-age=60");
  r.Feed(Preface() + SettingsAck());
  Fields f = Get();
  f[1].second = "https";
  r.Feed(Headers(1, f));
  const std::vector<GHSRV_Field> own = {
      Field("strict-transport-security", "max-age=5"),
      Field("Strict-Transport-Security", "max-age=7")};
  ASSERT_EQ(Respond(r, 1, Response(200, own), 1), GHSRV_OK);
  ASSERT_EQ(r.Sections(1).size(), 1u);
  size_t n = 0;
  const Fields sent = r.Sections(1)[0];
  for (const auto & field : sent) {
    n += field.first == "strict-transport-security";
  }
  EXPECT_EQ(n, 1u) << "[check: h2-hsts-twice]";
}

} // namespace

// ---- Writers ----------------------------------------------------------------

// A write the engine refused is not waited for: a stream that had asked for a
// window for it is not named again, which would hold up every other stream.
TEST(H2Writers, ARefusedWriteIsNotWaitedFor) {
  Rig r;
  r.Open();
  r.Feed(Headers(1, Get()));
  ASSERT_EQ(Respond(r, 1, Response(200, {}, 100), 0), GHSRV_OK);
  EXPECT_EQ(Send(r, 1, std::string(50, 'a'), 0), 50);
  r.e->ops->want_write(r.e, 1, 80);
  uint64_t named = 0;
  ASSERT_TRUE(r.e->ops->next_writer(r.e, &named));
  EXPECT_EQ(named, 1u);
  // 50 and 80 are more than the 100 declared.
  EXPECT_EQ(Send(r, 1, std::string(80, 'b'), 0),
      -1 - static_cast<long long>(GHSRV_ERR_INVALID));
  EXPECT_FALSE(r.e->ops->next_writer(r.e, &named))
      << "[check: h2-refused-write-pending]";
}

// The application can tell the engine that nothing waits after all.
TEST(H2Writers, NothingQueuedClearsTheWait) {
  Rig r;
  r.Open();
  r.Feed(Headers(1, Get()));
  ASSERT_EQ(Respond(r, 1, Response(200), 0), GHSRV_OK);
  r.e->ops->want_write(r.e, 1, 80);
  uint64_t named = 0;
  ASSERT_TRUE(r.e->ops->next_writer(r.e, &named));
  r.e->ops->want_write(r.e, 1, 0);
  EXPECT_FALSE(r.e->ops->next_writer(r.e, &named))
      << "[check: h2-want-zero-kept]";
}

// A CONNECT has a tunnel to follow its head, so its 425 resets the stream
// (RFC 9113 section 8.1).
TEST(H2TooEarly, AConnectIsReset) {
  Rig r;
  r.Open();
  r.Feed(Headers(1, {{":method", "CONNECT"}, {":authority", "a:443"}}, false));
  ASSERT_EQ(ghsrv_h2_too_early(r.e, r.now, 1), GHSRV_OK);
  r.Drain();
  r.Settle();
  EXPECT_EQ(Status(r, 1), "425");
  EXPECT_EQ(r.reset(1), GHTTP_H2_NO_ERROR)
      << "[check: early-425-h2-connect]";
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}

// ---- Cost -------------------------------------------------------------------

namespace {

// How often exchanges are looked at again over the same frames on stream 1,
// with @p others more streams open beside it.
uint64_t VisitsWith(unsigned others) {
  Rig rig;
  rig.Open();
  for (unsigned i = 0; i <= others; i++) {
    rig.Feed(Headers(1 + 2 * i, Post(), false));
  }
  const uint64_t before = ghsrv_h2_test_visits(rig.e);
  for (int i = 0; i < 20; i++) {
    rig.Feed(Data(1, "x") + WindowUpdate(1, 1) + WindowUpdate(0, 1));
    EXPECT_EQ(ghsrv_engine_consume(rig.e, rig.now, 1, 1), GHSRV_OK);
    rig.Drain();
    rig.Tick(rig.now + 1);
  }
  EXPECT_EQ(rig.state(), GHSRV_ENGINE_OPEN);
  return ghsrv_h2_test_visits(rig.e) - before;
}

} // namespace

TEST(H2Cost, AFrameCostsNothingForTheStreamsItDoesNotName) {
  const uint64_t alone = VisitsWith(0);
  EXPECT_GT(alone, 0u);
  EXPECT_EQ(VisitsWith(98), alone) << "[check: h2-every-stream-retimed]";
}
