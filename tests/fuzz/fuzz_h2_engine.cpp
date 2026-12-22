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
 * Fuzz harness for the HTTP/2 server engine: a client's frames and stray
 * bytes, the passing of time and an application's calls, in the order the
 * input says, with the engine's promises checked after every step.
 *
 * The input: two bytes of settings, then operations. The first byte picks the
 * connection's unread-content cap (bits 0-1), the output bound (bits 2-3) and
 * the handler bound (bits 4-5) from small tables; bit 6 leaves the engine
 * with no wall clock and bit 7 gives it a Strict-Transport-Security policy.
 * The second picks the client's initial window (bits 0-1); with bit 2 the
 * client sends no preface of its own, so that the input's bytes are the first
 * the engine reads. Each operation is one byte, its value modulo 20
 * selecting:
 *
 * | op | operands | does |
 * | --- | --- | --- |
 * | 0 | n, then n bytes | the client sends them |
 * | 1 | t | time passes (a table of steps from 1 ms to 301 s); tick |
 * | 2 | p | a request on the next stream: method, end, expect, length |
 * | 3 | s, p | the client's DATA on a stream |
 * | 4 | s, p | the client resets a stream |
 * | 5 | s, p | a WINDOW_UPDATE, for a stream or the connection |
 * | 6 | p | a SETTINGS with an initial window from a table |
 * | 7 | p | a PING, or an answer to the engine's |
 * | 8 | p | a GOAWAY |
 * | 9 | x, p | respond |
 * | 10 | x, p | send content |
 * | 11 | x | send trailers |
 * | 12 | x, p | take content |
 * | 13 | x | abort |
 * | 14 | x | fail |
 * | 15 | p | the client reads part of the output |
 * | 16 | | the client closes its side |
 * | 17 | t | shut down by a deadline t from now |
 * | 18 | x, p | refuse as the server's owner would, or renegotiate |
 * | 19 | s | the client's trailers on a stream |
 *
 * After an operation whose byte is 128 or over, the engine is asked for one
 * event and no more, so that the application acts while others wait.
 *
 * After every call into the engine, and every event it reports, these hold or
 * the harness prints `invariant: <what>` and aborts:
 *
 * - every result is a known one, the engine reports no internal error, and a
 *   tick that reports nothing leaves the next deadline after now, or none;
 * - the engine never holds more than a fixed number of bytes, and frees every
 *   one when destroyed;
 * - exchanges are reported once each, in the order of their streams; content,
 *   trailers and an end only for one reported, not ended and not canceled; at
 *   most one end and one cancel, and nothing after the application let go;
 * - no more exchanges are held by the application than the handler bound;
 * - content reported and not taken stays within the cap and the connection
 *   window;
 * - no request is reported on a stream above the last id of a GOAWAY written,
 *   and those ids never rise;
 * - no DATA is written past the stream's flow-control window or the
 *   connection's, as the client's own bytes grant them (RFC 9113 section 5.2);
 * - nothing that carries a message is written on a stream the engine has
 *   ended or reset (RFC 9113 section 5.1);
 * - at the end of the input, the client having closed, every exchange
 *   reported has had its end or its cancel, unless the application ended it
 *   itself, and the engine waits on nothing;
 * - once the engine is closing, its output never grows;
 * - what the engine counts agrees with what it reports (counts.h), and every
 *   RST_STREAM and GOAWAY written was counted under its code, and at the end
 *   no other.
 *
 * `make fuzz-replay` feeds the committed corpus through this harness in the
 * ordinary build as part of `make test`.
 */

#include <ghoti.io/http-server/http-server.h>

#include <ghoti.io/http/h2frame.h>

#include "../../src/engine/engine_internal.h"
#include "../counting_allocator.h"
#include "sweep.h"
#include "counts.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <deque>
#include <map>
#include <set>
#include <string>
#include <vector>

namespace {

[[noreturn]] void Broken(const char * what) {
  std::fprintf(stderr, "invariant: %s\n", what);
  std::abort();
}

// None may be under the window a connection starts with.
constexpr size_t kCap[] = {size_t{1} << 20, 65535, 65536, 100000};
constexpr size_t kOutput[] = {65536, 512, 2048, 8192};
constexpr size_t kHandlers[] = {100, 1, 2, 8};
constexpr uint32_t kInitial[] = {65535, 0, 1, 100000};
constexpr uint64_t kStep[] = {1, 100, 1000, 5000, 15000, 31000, 61000, 301000};
constexpr uint16_t kStatus[] = {100, 103, 200, 204, 304, 400, 404, 101};
constexpr size_t kMemory = size_t{8} << 20;
constexpr uint64_t kStart = 1000;

// ---- The client's frames ----------------------------------------------------

std::string U32(uint32_t v) {
  std::string s;
  for (int shift = 24; shift >= 0; shift -= 8) {
    s.push_back(static_cast<char>(v >> shift));
  }
  return s;
}

uint32_t Read32(const std::string & s, size_t at) {
  uint32_t v = 0;
  for (size_t i = 0; i < 4; i++) {
    v = (v << 8) | static_cast<uint8_t>(s[at + i]);
  }
  return v;
}

std::string Frame(
    uint8_t type, uint8_t flags, uint32_t stream, const std::string & payload) {
  std::string s;
  s.push_back(static_cast<char>(payload.size() >> 16));
  s.push_back(static_cast<char>(payload.size() >> 8));
  s.push_back(static_cast<char>(payload.size()));
  s.push_back(static_cast<char>(type));
  s.push_back(static_cast<char>(flags));
  return s + U32(stream) + payload;
}

// A literal header field without indexing (RFC 7541 section 6.2.2), of names
// and values under 127 octets.
void Field(std::string & block, const std::string & name,
    const std::string & value) {
  block.push_back(0);
  block.push_back(static_cast<char>(name.size()));
  block += name;
  block.push_back(static_cast<char>(value.size()));
  block += value;
}

std::string InitialWindow(uint32_t value) {
  std::string p;
  p.push_back(0);
  p.push_back(static_cast<char>(GHTTP_H2_SETTINGS_INITIAL_WINDOW_SIZE));
  return Frame(GHTTP_H2_SETTINGS, 0, 0, p + U32(value));
}

/** The frames in a stream of bytes, taken as they become whole. */
struct Frames {
  std::string bytes;
  size_t skip = 0; // Octets before the first frame.

  template <typename F> void Take(const std::string & more, F && each) {
    bytes += more;
    const size_t n = std::min(skip, bytes.size());
    bytes.erase(0, n);
    skip -= n;
    size_t at = 0;
    while (skip == 0 && bytes.size() - at >= 9) {
      const size_t len = (static_cast<size_t>(
                              static_cast<uint8_t>(bytes[at])) << 16) |
          (static_cast<size_t>(static_cast<uint8_t>(bytes[at + 1])) << 8) |
          static_cast<uint8_t>(bytes[at + 2]);
      if (bytes.size() - at - 9 < len) {
        break;
      }
      each(static_cast<uint8_t>(bytes[at + 3]),
          static_cast<uint8_t>(bytes[at + 4]),
          Read32(bytes, at + 5) & 0x7fffffffu, bytes.substr(at + 9, len));
      at += 9 + len;
    }
    bytes.erase(0, at);
  }
};

// ---- A run ------------------------------------------------------------------

struct Run {
  GHSRV_Engine * e = nullptr;
  uint64_t now = kStart;
  size_t handlers = 0;
  size_t unread_bound = 0;
  std::string pending; // The client's bytes the engine has not taken.
  bool eof = false;
  uint32_t next_stream = 1;
  std::string ping; // The engine's last PING, to answer.

  // What the client has granted, read from its bytes.
  Frames sent;
  uint32_t acked_window = 65535;
  std::deque<uint32_t> unacked_windows;
  std::map<uint32_t, int64_t> granted;
  int64_t granted_connection = 65535;
  std::map<uint32_t, int64_t> data_sent;
  int64_t data_sent_connection = 0;

  // What the engine has written.
  Frames written;
  size_t wire = 0;     // Octets the client has read.
  size_t examined = 0; // Octets of output given to `written`.
  uint32_t goaway_id = 0x7fffffffu;
  std::set<uint32_t> finished; // Streams written to their end, or reset.
  size_t closing_at = SIZE_MAX;

  uint64_t resets[GHSRV_H2_CODE_COUNT] = {};
  uint64_t goaways[GHSRV_H2_CODE_COUNT] = {};
  bool dropped = false; // Output was dropped: ended abortively.

  // What the engine has reported.
  fuzz_counts::Tally tally;
  uint64_t last = 0;
  std::vector<uint64_t> ids;
  std::set<uint64_t> head_method; // Exchanges whose method is HEAD.
  std::set<uint64_t> ended;
  std::set<uint64_t> cancelled;
  std::set<uint64_t> released; // Let go of, or answered whole.
  std::set<uint64_t> let_go;   // Let go of: nothing more may be said of it.
  std::map<uint64_t, size_t> unread;

  void Sent(const std::string & bytes) {
    if (eof) {
      return;
    }
    pending += bytes;
    sent.Take(bytes,
        [&](uint8_t type, uint8_t flags, uint32_t stream,
            const std::string & p) {
          if (type == GHTTP_H2_SETTINGS && !(flags & GHTTP_H2_FLAG_ACK)) {
            uint32_t value = unacked_windows.empty() ? acked_window
                                                     : unacked_windows.back();
            for (size_t at = 0; at + 6 <= p.size(); at += 6) {
              if (p[at] == 0 &&
                  p[at + 1] == GHTTP_H2_SETTINGS_INITIAL_WINDOW_SIZE) {
                value = Read32(p, at + 2);
              }
            }
            unacked_windows.push_back(value);
          } else if (type == GHTTP_H2_WINDOW_UPDATE && p.size() == 4) {
            const int64_t n = Read32(p, 0) & 0x7fffffffu;
            if (stream == 0) {
              granted_connection += n;
            } else {
              granted[stream] += n;
            }
          }
        });
  }

  void Wrote(uint8_t type, uint8_t flags, uint32_t stream,
      const std::string & p) {
    if (type == GHTTP_H2_DATA || type == GHTTP_H2_HEADERS) {
      if (finished.count(stream) != 0) {
        Broken("a message written on a stream already ended or reset");
      }
    }
    if (type == GHTTP_H2_RST_STREAM ||
        ((type == GHTTP_H2_DATA || type == GHTTP_H2_HEADERS) &&
            (flags & GHTTP_H2_FLAG_END_STREAM) != 0)) {
      // A reset may follow the end of a stream: the rest of a request is
      // refused with it.
      finished.insert(stream);
    }
    if (type == GHTTP_H2_RST_STREAM && p.size() == 4) {
      resets[std::min<uint32_t>(Read32(p, 0), GHSRV_H2_CODE_COUNT - 1)]++;
    }
    if (type == GHTTP_H2_SETTINGS && (flags & GHTTP_H2_FLAG_ACK)) {
      if (!unacked_windows.empty()) {
        acked_window = unacked_windows.front();
        unacked_windows.pop_front();
      }
    } else if (type == GHTTP_H2_PING && !(flags & GHTTP_H2_FLAG_ACK)) {
      ping = p;
    } else if (type == GHTTP_H2_GOAWAY && p.size() >= 8) {
      const uint32_t id = Read32(p, 0) & 0x7fffffffu;
      if (id > goaway_id) {
        Broken("a GOAWAY's last stream id rose");
      }
      goaway_id = id;
      goaways[std::min<uint32_t>(Read32(p, 4), GHSRV_H2_CODE_COUNT - 1)]++;
    } else if (type == GHTTP_H2_DATA) {
      // The larger of what is in force and what is on its way: the client
      // cannot tell which the engine has read.
      int64_t initial = acked_window;
      for (uint32_t w : unacked_windows) {
        initial = std::max<int64_t>(initial, w);
      }
      data_sent[stream] += static_cast<int64_t>(p.size());
      data_sent_connection += static_cast<int64_t>(p.size());
      if (!p.empty() && (data_sent[stream] > initial + granted[stream] ||
                            data_sent_connection > granted_connection)) {
        Broken("DATA past a flow-control window");
      }
    }
  }

  // Reads what is new in the output as the client would.
  void ReadOutput() {
    size_t len = 0;
    const uint8_t * out = ghsrv_engine_output(e, &len);
    const size_t total = wire + len;
    if (total < examined) {
      dropped = true;
      return;
    }
    if (total > closing_at) {
      Broken("a write after close");
    }
    if (total > examined) {
      const std::string more(
          reinterpret_cast<const char *>(out) + (examined - wire),
          total - examined);
      examined = total;
      written.Take(more,
          [&](uint8_t type, uint8_t flags, uint32_t stream,
              const std::string & p) { Wrote(type, flags, stream, p); });
    }
  }

  void Check(GHSRV_Result r) {
    if (static_cast<unsigned>(r) >= static_cast<unsigned>(GHSRV_RESULT_COUNT)) {
      Broken("a result that is not one");
    }
    if (ghsrv_engine_internal_errors(e) != 0) {
      Broken("internal error");
    }
    ReadOutput();
    if (closing_at == SIZE_MAX &&
        ghsrv_engine_close_state(e) != GHSRV_ENGINE_OPEN) {
      closing_at = examined;
    }
    tally.Check(e);
    FramesCounted(false);
  }

  // What is counted may still wait behind the output's bound; what is written
  // was counted.
  void FramesCounted(bool all) {
    GHSRV_EngineStats st;
    ghsrv_engine_stats(e, &st);
    for (size_t c = 0; c < GHSRV_H2_CODE_COUNT; c++) {
      if (st.h2_resets_sent[c] < resets[c] ||
          st.h2_goaways_sent[c] < goaways[c]) {
        Broken("a frame written and not counted under its code");
      }
      if (all && (st.h2_resets_sent[c] != resets[c] ||
                     st.h2_goaways_sent[c] != goaways[c])) {
        Broken("a frame counted and never written");
      }
    }
  }

  size_t Held() const {
    size_t n = 0;
    for (uint64_t id : ids) {
      n += released.count(id) == 0;
    }
    return n;
  }

  void Release(uint64_t id) {
    released.insert(id);
    unread.erase(id);
  }

  void Event(const GHSRV_EngineEvent & ev) {
    tally.Event(e, ev);
    if (ev.type == GHSRV_ENGINE_EVENT_NONE ||
        ev.type == GHSRV_ENGINE_EVENT_CLOSE) {
      return;
    }
    const uint64_t id = ev.exchange;
    if (let_go.count(id)) {
      Broken("an event for an exchange the application let go of");
    }
    if (ev.type == GHSRV_ENGINE_EVENT_HEAD) {
      if (id <= last) {
        Broken("an exchange reported twice, or out of order");
      }
      if (id > goaway_id) {
        Broken("a request above a GOAWAY's last stream id");
      }
      last = id;
      ids.push_back(id);
      if (ev.request != nullptr &&
          std::string(ev.request->method, ev.request->method_len) == "HEAD") {
        head_method.insert(id);
      }
      // Exchanges answered whole are no longer held, though the engine may
      // still be writing them.
      if (Held() > handlers) {
        Broken("more handlers than the bound");
      }
      return;
    }
    if (std::find(ids.begin(), ids.end(), id) == ids.end()) {
      Broken("an event for an exchange never reported");
    }
    if (ev.type == GHSRV_ENGINE_EVENT_CANCELLED) {
      if (!cancelled.insert(id).second) {
        Broken("a cancel delivered twice");
      }
      unread.erase(id);
      return;
    }
    if (cancelled.count(id) || ended.count(id)) {
      Broken("content or an end after the end or a cancel");
    }
    if (ev.type == GHSRV_ENGINE_EVENT_END) {
      ended.insert(id);
    } else if (ev.type == GHSRV_ENGINE_EVENT_BODY) {
      unread[id] += ev.len;
      size_t total = 0;
      for (const auto & u : unread) {
        total += u.second;
      }
      if (total > unread_bound) {
        Broken("limit exceeded: unread content past its bound");
      }
    }
  }

  // Asks for one event, offering the held bytes.
  bool One() {
    size_t used = 0;
    GHSRV_EngineEvent ev{};
    GHSRV_Result r = ghsrv_engine_feed(
        e, now, pending.data(), pending.size(), &used, &ev);
    Check(r);
    if (r != GHSRV_OK) {
      return false;
    }
    if (used > pending.size()) {
      Broken("more bytes used than given");
    }
    Event(ev);
    pending.erase(0, used);
    return ev.type != GHSRV_ENGINE_EVENT_NONE;
  }

  // Reports every event until there are none, offering the held bytes.
  void Pump() {
    for (int i = 0; i < 4096; i++) {
      if (!One()) {
        return;
      }
    }
  }

  void Tick() {
    for (int i = 0; i < 4096; i++) {
      GHSRV_EngineEvent ev{};
      GHSRV_Result r = ghsrv_engine_tick(e, now, &ev);
      Check(r);
      Event(ev);
      if (ev.type == GHSRV_ENGINE_EVENT_NONE &&
          ghsrv_engine_next_deadline(e) > now) {
        return;
      }
    }
    Broken("a deadline that ticks do not move");
  }

  // An exchange the application has been given, or one it has not.
  uint64_t Pick(uint8_t x) const {
    const size_t k = x % (ids.size() + 1);
    return k < ids.size() ? ids[ids.size() - 1 - k] : last + 2;
  }

  // A stream the client has opened, or the next.
  uint32_t Stream(uint8_t s) const {
    const uint32_t opened = next_stream / 2;
    const uint32_t k = s % (opened + 1);
    return k < opened ? next_stream - 2 - 2 * k : next_stream;
  }

  void Request(uint8_t p) {
    std::string block;
    const bool post = p & 1;
    const bool end = (p >> 1) & 1;
    Field(block, ":method", post ? "POST" : ((p >> 2) & 1) ? "HEAD" : "GET");
    Field(block, ":scheme", "http");
    Field(block, ":authority", "example.org");
    Field(block, ":path", "/");
    if ((p >> 3) & 1) {
      Field(block, "expect", "100-continue");
    }
    if ((p >> 4) & 1) {
      Field(block, "content-length", std::to_string((p >> 5) * 3));
    }
    Sent(Frame(GHTTP_H2_HEADERS,
        static_cast<uint8_t>(
            GHTTP_H2_FLAG_END_HEADERS | (end ? GHTTP_H2_FLAG_END_STREAM : 0)),
        next_stream, block));
    next_stream += 2;
  }

  void Respond(uint64_t x, uint8_t p) {
    GHSRV_ResponseHead head{};
    head.status = kStatus[p & 7];
    const int end = (p >> 3) & 1;
    if ((p >> 4) & 1) {
      head.declares_length = 1;
      head.content_length = 1 + ((p >> 5) & 3) * 700;
    }
    GHSRV_Result r = ghsrv_engine_respond(e, now, x, &head, end);
    Check(r);
    // A response that carries no content ends with its head.
    if (r == GHSRV_OK && head.status >= 200 &&
        (end || head.status == 204 || head.status == 304 ||
            head_method.count(x) != 0)) {
      Release(x);
    }
  }

  void Let(uint64_t x, GHSRV_Result r) {
    if (r == GHSRV_OK || r == GHSRV_ERR_CANCELLED) {
      Release(x);
      let_go.insert(x);
    }
  }

  // The client closes, and every event and timer is run out.
  void Close() {
    if (!eof) {
      Pump();
    }
    eof = true;
    pending.clear();
    for (int i = 0; i < 4096; i++) {
      GHSRV_EngineEvent ev{};
      Check(ghsrv_engine_finish(e, now, &ev));
      Event(ev);
      if (ev.type == GHSRV_ENGINE_EVENT_NONE ||
          ev.type == GHSRV_ENGINE_EVENT_CLOSE) {
        break;
      }
    }
  }

  // What must hold of a connection that is over.
  void Settled() {
    Close();
    for (int i = 0; i < 64; i++) {
      size_t len = 0;
      (void)ghsrv_engine_output(e, &len);
      wire += len;
      Check(ghsrv_engine_output_consume(e, now, len));
      Tick();
      const uint64_t deadline = ghsrv_engine_next_deadline(e);
      if (deadline == GHSRV_DEADLINE_NONE) {
        break;
      }
      now = std::max(now, deadline);
      Tick();
    }
    const GHSRV_EngineCloseState state = ghsrv_engine_close_state(e);
    if (!dropped && state == GHSRV_ENGINE_CLOSED) {
      FramesCounted(true);
    }
    if (state != GHSRV_ENGINE_CLOSED && state != GHSRV_ENGINE_ABORTED) {
      // A response the application never gave keeps it open.
      return;
    }
    for (uint64_t id : ids) {
      if (ended.count(id) == 0 && cancelled.count(id) == 0 &&
          released.count(id) == 0) {
        Broken("an exchange with neither an end nor a cancel");
      }
    }
  }

  void Op(uint8_t op, const uint8_t *& at, const uint8_t * stop) {
    auto next = [&]() -> uint8_t { return at < stop ? *at++ : 0; };
    static const std::string kContent(4096, 'x');
    switch (op % 20) {
    case 0: {
      size_t n = next();
      n = std::min(n, static_cast<size_t>(stop - at));
      Sent(std::string(reinterpret_cast<const char *>(at), n));
      at += n;
      break;
    }
    case 1:
      now += kStep[next() % 8];
      Tick();
      break;
    case 2:
      Request(next());
      break;
    case 3: {
      const uint32_t s = Stream(next());
      const uint8_t p = next();
      Sent(Frame(GHTTP_H2_DATA, (p >> 7) ? GHTTP_H2_FLAG_END_STREAM : 0, s,
          kContent.substr(0, (p & 127) * 32)));
      break;
    }
    case 4: {
      const uint32_t s = Stream(next());
      Sent(Frame(GHTTP_H2_RST_STREAM, 0, s, U32(next() % 14)));
      break;
    }
    case 5: {
      const uint8_t s = next();
      const uint8_t p = next();
      static constexpr uint32_t kGrant[] = {1, 100, 16384, 1000000};
      Sent(Frame(GHTTP_H2_WINDOW_UPDATE, 0, (s >> 7) ? 0 : Stream(s),
          U32(kGrant[p & 3])));
      break;
    }
    case 6:
      Sent(InitialWindow(kInitial[next() % 4]));
      break;
    case 7:
      if (next() & 1) {
        Sent(Frame(GHTTP_H2_PING, 0, 0, "abcdefgh"));
      } else if (ping.size() == 8) {
        Sent(Frame(GHTTP_H2_PING, GHTTP_H2_FLAG_ACK, 0, ping));
      }
      break;
    case 8: {
      const uint8_t p = next();
      Sent(Frame(GHTTP_H2_GOAWAY, 0, 0, U32(0) + U32(p % 3)));
      break;
    }
    case 9: {
      const uint64_t x = Pick(next());
      Respond(x, next());
      break;
    }
    case 10: {
      const uint64_t x = Pick(next());
      const uint8_t p = next();
      const size_t len = (p & 127) * 32;
      const int end = p >> 7;
      size_t took = 0;
      GHSRV_Result r = ghsrv_engine_send_body(
          e, now, x, kContent.data(), len, end, &took);
      Check(r);
      if (took > len) {
        Broken("more content accepted than given");
      }
      if (r == GHSRV_OK && end && took == len) {
        Release(x);
      }
      break;
    }
    case 11: {
      const uint64_t x = Pick(next());
      const GHSRV_Field t = {"x-t", 3, "1", 1};
      GHSRV_Result r = ghsrv_engine_send_trailers(e, now, x, &t, 1);
      Check(r);
      if (r == GHSRV_OK) {
        Release(x);
      }
      break;
    }
    case 12: {
      const uint64_t x = Pick(next());
      const size_t n = next() * size_t{64};
      GHSRV_Result r = ghsrv_engine_consume(e, now, x, n);
      Check(r);
      if (r == GHSRV_OK) {
        const auto u = unread.find(x);
        const size_t held = u == unread.end() ? 0 : u->second;
        // What was reported and let go of by the engine's own reset is no
        // longer counted here.
        if (n > held && cancelled.count(x) == 0 && released.count(x) == 0) {
          Broken("limit exceeded: more content taken than was reported");
        }
        if (held >= n && n > 0) {
          u->second -= n;
        }
      }
      break;
    }
    case 13: {
      const uint64_t x = Pick(next());
      GHSRV_Result r = ghsrv_engine_abort(e, now, x);
      Check(r);
      Let(x, r);
      break;
    }
    case 14: {
      const uint64_t x = Pick(next());
      GHSRV_Result r = ghsrv_engine_fail(e, now, x);
      Check(r);
      Let(x, r);
      break;
    }
    case 15: {
      size_t len = 0;
      (void)ghsrv_engine_output(e, &len);
      const size_t n = len * next() / 255;
      // Counted first: what the call writes is read after it.
      wire += n;
      Check(ghsrv_engine_output_consume(e, now, n));
      break;
    }
    case 16:
      Close();
      break;
    case 17:
      Check(ghsrv_engine_shutdown(e, now, now + kStep[next() % 8]));
      break;
    case 18: {
      const uint64_t x = Pick(next());
      const uint8_t p = next() % 3;
      if (p == 2) {
        Check(ghsrv_h2_renegotiation(e, now));
      } else {
        Check(p == 1 ? ghsrv_h2_over_budget(e, now, x)
                     : ghsrv_h2_out_of_memory(e, now, x));
      }
      break;
    }
    case 19: {
      std::string block;
      Field(block, "x-sum", "1");
      Sent(Frame(GHTTP_H2_HEADERS,
          GHTTP_H2_FLAG_END_HEADERS | GHTTP_H2_FLAG_END_STREAM,
          Stream(next()), block));
      break;
    }
    default:
      break;
    }
    if (op >= 128) {
      if (!eof) {
        One();
      }
      return;
    }
    if (!eof) {
      Pump();
    }
    Tick();
    // What the engine keeps about its exchanges is what they are.
    if (ghsrv_h2_test_disagreements(e) != 0) {
      Broken("the engine's account of its exchanges is wrong");
    }
  }
};

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size) {
  const uint8_t settings = size > 0 ? data[0] : 0;
  const uint8_t client = size > 1 ? data[1] : 0;
  GHSRV_Limits limits;
  ghsrv_limits_default(&limits);
  limits.h2_max_connection_buffered_bytes = kCap[settings & 3];
  limits.h2_max_stream_buffered_bytes = std::min(
      limits.h2_max_stream_buffered_bytes,
      limits.h2_max_connection_buffered_bytes);
  limits.output_max_bytes = kOutput[(settings >> 2) & 3];
  limits.h2_max_dispatched_streams = kHandlers[(settings >> 4) & 3];
  // Every entry of the tables is valid: a fallback to the defaults would
  // quietly test something other than the input named.
  if (ghsrv_limits_validate(&limits) != GHSRV_OK) {
    Broken("settings from the tables that do not validate");
  }
  counting_allocator::Counting memory;
  {
    Run run;
    run.handlers = limits.h2_max_dispatched_streams;
    // The cap, and what the connection window lets arrive past it.
    run.unread_bound = limits.h2_max_connection_buffered_bytes +
        std::max<size_t>(65535,
            std::min<size_t>(
                limits.h2_max_connection_buffered_bytes, size_t{1} << 20));
    const GHSRV_Result made = ghsrv_engine_create(GHSRV_ROLE_SERVER,
        GHSRV_ENGINE_HTTP2, &limits, nullptr, kStart, &memory.allocator,
        &run.e);
    if (made == GHSRV_ERR_OOM && MemoryRefused() && run.e == nullptr) {
      if (memory.in_use != 0) {
        Broken("memory not freed with the engine");
      }
      return 0;
    }
    if (made != GHSRV_OK) {
      Broken("an engine with valid settings not made");
    }
    run.tally.Watch(run.e);
    if (((settings >> 6) & 1) == 0) {
      (void)ghsrv_engine_set_wall_clock(run.e, 784111777);
    }
    if (settings >> 7) {
      ghsrv_engine_set_hsts(run.e, "max-age=7");
    }
    run.ReadOutput();
    run.sent.skip = GHTTP_H2_PREFACE_SIZE;
    if (((client >> 2) & 1) == 0) {
      run.Sent(GHTTP_H2_PREFACE);
      run.Sent(InitialWindow(kInitial[client & 3]));
      run.Sent(Frame(GHTTP_H2_SETTINGS, GHTTP_H2_FLAG_ACK, 0, ""));
      run.Pump();
    }
    const uint8_t * at = data + std::min<size_t>(size, 2);
    const uint8_t * stop = data + size;
    while (at < stop) {
      const uint8_t op = *at++;
      run.Op(op, at, stop);
      if (memory.in_use > kMemory) {
        Broken("limit exceeded: memory past its bound");
      }
    }
    run.Settled();
    ghsrv_engine_destroy(run.e);
  }
  if (memory.in_use != 0) {
    Broken("memory not freed with the engine");
  }
  return 0;
}
