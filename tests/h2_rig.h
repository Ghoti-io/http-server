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
 * A scripted HTTP/2 client for the server engine: frames written octet by
 * octet, what the engine writes cut into frames, the engine's events copied,
 * and a clock the test moves.
 */

#ifndef GHSRV_TESTS_H2_RIG_H
#define GHSRV_TESTS_H2_RIG_H

#include <gtest/gtest.h>

#include <ghoti.io/http-server/http-server.h>
#include <ghoti.io/http/h2frame.h>
#include <ghoti.io/http/headers.h>
#include <ghoti.io/http/hpack.h>

#include "../src/engine/engine_internal.h"
#include "../src/message/message_internal.h"

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <string>
#include <utility>
#include <vector>

namespace h2rig {

// Above every timer's period, so a test that subtracts one cannot reach zero.
constexpr uint64_t kStart = 1000000;

using Fields = std::vector<std::pair<std::string, std::string>>;

struct Frame {
  uint8_t type = 0;
  uint8_t flags = 0;
  uint32_t stream = 0;
  std::string payload;
};

struct Event {
  GHSRV_EngineEventType type = GHSRV_ENGINE_EVENT_NONE;
  uint64_t exchange = 0;
  std::string method;
  std::string scheme;
  std::string authority;
  std::string target;
  Fields fields;
  std::string data;
};

inline std::string Str(const char * p, size_t n) {
  return n == 0 ? std::string() : std::string(p, n);
}

inline Event Copy(const GHSRV_EngineEvent & ev) {
  Event e;
  e.type = ev.type;
  e.exchange = ev.exchange;
  if (ev.request != nullptr) {
    const GHSRV_RequestHead & h = *ev.request;
    e.method = Str(h.method, h.method_len);
    e.scheme = Str(h.scheme, h.scheme_len);
    e.authority = Str(h.authority, h.authority_len);
    e.target = Str(h.target, h.target_len);
    for (size_t i = 0; i < h.field_count; i++) {
      e.fields.emplace_back(Str(h.fields[i].name, h.fields[i].name_len),
          Str(h.fields[i].value, h.fields[i].value_len));
    }
  }
  if (ev.type == GHSRV_ENGINE_EVENT_BODY) {
    e.data = Str(reinterpret_cast<const char *>(ev.data), ev.len);
  }
  for (size_t i = 0; i < ev.field_count; i++) {
    e.fields.emplace_back(Str(ev.fields[i].name, ev.fields[i].name_len),
        Str(ev.fields[i].value, ev.fields[i].value_len));
  }
  return e;
}

// ---- Writing frames ---------------------------------------------------------

inline std::string U32(uint32_t v) {
  std::string s;
  s.push_back(static_cast<char>(v >> 24));
  s.push_back(static_cast<char>(v >> 16));
  s.push_back(static_cast<char>(v >> 8));
  s.push_back(static_cast<char>(v));
  return s;
}

inline uint32_t Read32(const std::string & s, size_t at) {
  uint32_t v = 0;
  for (size_t i = 0; i < 4; i++) {
    v = (v << 8) | static_cast<uint8_t>(s[at + i]);
  }
  return v;
}

inline std::string MakeFrame(
    uint8_t type, uint8_t flags, uint32_t stream, const std::string & payload) {
  std::string s;
  s.push_back(static_cast<char>(payload.size() >> 16));
  s.push_back(static_cast<char>(payload.size() >> 8));
  s.push_back(static_cast<char>(payload.size()));
  s.push_back(static_cast<char>(type));
  s.push_back(static_cast<char>(flags));
  s += U32(stream);
  return s + payload;
}

using Settings = std::vector<std::pair<uint16_t, uint32_t>>;

inline std::string SettingsFrame(const Settings & values = {}) {
  std::string p;
  for (const auto & v : values) {
    p.push_back(static_cast<char>(v.first >> 8));
    p.push_back(static_cast<char>(v.first));
    p += U32(v.second);
  }
  return MakeFrame(GHTTP_H2_SETTINGS, 0, 0, p);
}

inline std::string SettingsAck() {
  return MakeFrame(GHTTP_H2_SETTINGS, GHTTP_H2_FLAG_ACK, 0, "");
}

/** The client's preface: its magic and its first SETTINGS. */
inline std::string Preface(const Settings & values = {}) {
  return std::string(GHTTP_H2_PREFACE) + SettingsFrame(values);
}

inline std::string Ping(const std::string & eight = "abcdefgh", bool ack = false) {
  return MakeFrame(GHTTP_H2_PING, ack ? GHTTP_H2_FLAG_ACK : 0, 0, eight);
}

inline std::string Goaway(uint32_t last, uint32_t code) {
  return MakeFrame(GHTTP_H2_GOAWAY, 0, 0, U32(last) + U32(code));
}

inline std::string Rst(uint32_t stream, uint32_t code) {
  return MakeFrame(GHTTP_H2_RST_STREAM, 0, stream, U32(code));
}

inline std::string WindowUpdate(uint32_t stream, uint32_t increment) {
  return MakeFrame(GHTTP_H2_WINDOW_UPDATE, 0, stream, U32(increment));
}

inline std::string Data(
    uint32_t stream, const std::string & data, bool end = false) {
  return MakeFrame(
      GHTTP_H2_DATA, end ? GHTTP_H2_FLAG_END_STREAM : 0, stream, data);
}

/** @p data as DATA frames of at most 16,384 octets, the size every peer may
 *  send without asking (RFC 9113 section 4.2). */
inline std::string DataFrames(uint32_t stream, const std::string & data,
    bool end = false) {
  std::string out;
  size_t at = 0;
  do {
    const size_t n = std::min<size_t>(16384, data.size() - at);
    at += n;
    out += Data(stream, data.substr(at - n, n), end && at == data.size());
  } while (at < data.size());
  return out;
}

// HPACK, without Huffman or the dynamic table: every field a literal (RFC
// 7541 section 6.2.2), which any decoder reads.
inline void HpackInt(std::string & out, size_t value) {
  if (value < 127) {
    out.push_back(static_cast<char>(value));
    return;
  }
  out.push_back(127);
  value -= 127;
  while (value >= 128) {
    out.push_back(static_cast<char>(0x80 | (value & 0x7F)));
    value >>= 7;
  }
  out.push_back(static_cast<char>(value));
}

inline std::string Block(const Fields & fields) {
  std::string out;
  for (const auto & f : fields) {
    out.push_back(0);
    HpackInt(out, f.first.size());
    out += f.first;
    HpackInt(out, f.second.size());
    out += f.second;
  }
  return out;
}

inline std::string Headers(uint32_t stream, const Fields & fields,
    bool end_stream = true, bool end_headers = true) {
  uint8_t flags = 0;
  if (end_stream) {
    flags |= GHTTP_H2_FLAG_END_STREAM;
  }
  if (end_headers) {
    flags |= GHTTP_H2_FLAG_END_HEADERS;
  }
  return MakeFrame(GHTTP_H2_HEADERS, flags, stream, Block(fields));
}

/** The fields of an ordinary GET, with @p extra after the pseudo-fields. */
inline Fields Get(const Fields & extra = {}, const std::string & path = "/") {
  Fields f = {{":method", "GET"}, {":scheme", "http"},
      {":authority", "example.org"}, {":path", path}};
  f.insert(f.end(), extra.begin(), extra.end());
  return f;
}

/** The same for a POST. */
inline Fields Post(const Fields & extra = {}, const std::string & path = "/") {
  Fields f = Get(extra, path);
  f[0].second = "POST";
  return f;
}

// ---- The rig ----------------------------------------------------------------

/** The server's side of a connection, as frames and header sections. */
class Reader {
 public:
  std::vector<Frame> frames;

  Reader() = default;
  ~Reader() { ghttp_hpack_decoder_destroy(hpack_); }
  Reader(const Reader &) = delete;
  Reader & operator=(const Reader &) = delete;

  /** Take more of what the server wrote. */
  void Add(const std::string & bytes) {
    wire_ += bytes;
    Cut();
  }

  /** The frames of a type, in order; on @p stream only, unless it is -1. */
  std::vector<Frame> Of(uint8_t type, int64_t stream = -1) const {
    std::vector<Frame> out;
    for (const Frame & f : frames) {
      if (f.type == type && (stream < 0 || f.stream == stream)) {
        out.push_back(f);
      }
    }
    return out;
  }

  /** The error code of the last GOAWAY written; -1 for none. */
  int64_t goaway() const {
    const std::vector<Frame> g = Of(GHTTP_H2_GOAWAY);
    return g.empty() ? -1 : static_cast<int64_t>(Read32(g.back().payload, 4));
  }
  int64_t goaway_last() const {
    const std::vector<Frame> g = Of(GHTTP_H2_GOAWAY);
    return g.empty() ? -1 : static_cast<int64_t>(Read32(g.back().payload, 0));
  }
  /** The code of the RST_STREAM written for @p stream; -1 for none. */
  int64_t reset(uint32_t stream) const {
    const std::vector<Frame> r = Of(GHTTP_H2_RST_STREAM, stream);
    return r.empty() ? -1 : static_cast<int64_t>(Read32(r.back().payload, 0));
  }

  /** The header sections written on @p stream, decoded, in order. */
  std::vector<Fields> Sections(uint32_t stream) const {
    std::vector<Fields> out;
    for (const auto & s : sections_) {
      if (s.first == stream) {
        out.push_back(s.second);
      }
    }
    return out;
  }

 private:
  // Cuts what has been written into frames, and decodes each header block in
  // the order written, which HPACK's state requires.
  void Cut() {
    while (wire_.size() >= 9) {
      const size_t len = (static_cast<size_t>(static_cast<uint8_t>(wire_[0])) << 16) |
          (static_cast<size_t>(static_cast<uint8_t>(wire_[1])) << 8) |
          static_cast<uint8_t>(wire_[2]);
      if (wire_.size() < 9 + len) {
        return;
      }
      Frame f;
      f.type = static_cast<uint8_t>(wire_[3]);
      f.flags = static_cast<uint8_t>(wire_[4]);
      f.stream = Read32(wire_, 5);
      f.payload = wire_.substr(9, len);
      wire_.erase(0, 9 + len);
      frames.push_back(f);
      if (f.type == GHTTP_H2_HEADERS || f.type == GHTTP_H2_CONTINUATION) {
        block_ += f.payload;
        if (f.flags & GHTTP_H2_FLAG_END_HEADERS) {
          Decode(f.stream);
        }
      }
    }
  }

  void Decode(uint32_t stream) {
    if (hpack_ == nullptr) {
      GHTTP_HpackLimits hl;
      ghttp_hpack_limits_default(&hl);
      ASSERT_EQ(ghttp_hpack_decoder_create(nullptr, &hl, 4096, &hpack_),
          GHTTP_OK);
    }
    GHTTP_Headers * h = nullptr;
    ASSERT_EQ(ghttp_headers_create(nullptr, &h), GHTTP_OK);
    ASSERT_EQ(ghttp_hpack_decode(hpack_, block_.data(), block_.size(), h),
        GHTTP_OK);
    Fields fields;
    for (size_t i = 0; i < ghttp_headers_count(h); i++) {
      GHTTP_Field field;
      ASSERT_EQ(ghttp_headers_at(h, i, &field), GHTTP_OK);
      fields.emplace_back(Str(field.name, field.name_len),
          Str(field.value, field.value_len));
    }
    ghttp_headers_destroy(h);
    sections_.emplace_back(stream, fields);
    block_.clear();
  }

  std::string wire_;
  std::string block_;
  std::vector<std::pair<uint32_t, Fields>> sections_;
  GHTTP_HpackDecoder * hpack_ = nullptr;
};

class Rig : public Reader {
 public:
  GHSRV_Engine * e = nullptr;
  uint64_t now = kStart;
  GHSRV_Limits limits;
  GHSRV_Timeouts timeouts;
  const GHSRV_Allocator * allocator = nullptr;
  /** Feed at most this much in one call. */
  size_t cut = SIZE_MAX;
  /** Leave the engine's output unwritten, as a client that does not read. */
  bool hold_output = false;
  std::vector<Event> events;

  Rig() {
    ghsrv_limits_default(&limits);
    ghsrv_timeouts_default(&timeouts);
  }
  ~Rig() {
    Consistent();
    ghsrv_engine_destroy(e);
  }
  Rig(const Rig &) = delete;
  Rig & operator=(const Rig &) = delete;

  /** Make the engine and take its opening frames. */
  void Start() {
    ASSERT_EQ(ghsrv_engine_create(GHSRV_ROLE_SERVER, GHSRV_ENGINE_HTTP2,
                  &limits, &timeouts, now, allocator, &e),
        GHSRV_OK);
    Drain();
  }

  /** Start, then the client's preface and its acknowledgement. */
  void Open(const Settings & values = {}) {
    Start();
    Feed(Preface(values) + SettingsAck());
  }

  void Feed(const std::string & bytes) {
    size_t at = 0;
    for (;;) {
      const size_t offer = std::min(cut, bytes.size() - at);
      size_t used = 0;
      GHSRV_EngineEvent ev;
      ASSERT_EQ(ghsrv_engine_feed(
                    e, now, bytes.data() + at, offer, &used, &ev),
          GHSRV_OK);
      at += used;
      Keep(ev);
      Drain();
      if (ev.type == GHSRV_ENGINE_EVENT_NONE &&
          (at == bytes.size() || used == 0)) {
        break;
      }
    }
    unread_ += bytes.size() - at;
  }

  /** Octets the engine did not take. */
  size_t unread() const { return unread_; }

  /** Move the clock to @p at and let every timer due by then act. */
  void Tick(uint64_t at) {
    ASSERT_GE(at, now);
    now = at;
    for (int i = 0; i < 10000; i++) {
      GHSRV_EngineEvent ev;
      ASSERT_EQ(ghsrv_engine_tick(e, now, &ev), GHSRV_OK);
      Keep(ev);
      Drain();
      if (ev.type == GHSRV_ENGINE_EVENT_NONE &&
          ghsrv_engine_next_deadline(e) > now) {
        return;
      }
    }
    FAIL() << "the engine's timers never settle";
  }

  void Finish() {
    GHSRV_EngineEvent ev;
    ASSERT_EQ(ghsrv_engine_finish(e, now, &ev), GHSRV_OK);
    Keep(ev);
    Drain();
    Settle();
  }

  /** The events still waiting. */
  void Settle() {
    while (ghsrv_engine_next_deadline(e) <= now) {
      GHSRV_EngineEvent ev;
      ASSERT_EQ(ghsrv_engine_tick(e, now, &ev), GHSRV_OK);
      Keep(ev);
      Drain();
    }
  }

  /** Write the engine's output, @p most of it at most. */
  void Write(size_t most = SIZE_MAX) {
    Consistent();
    size_t n = 0;
    const uint8_t * out = ghsrv_engine_output(e, &n);
    n = std::min(n, most);
    if (n == 0) {
      return;
    }
    const std::string taken(reinterpret_cast<const char *>(out), n);
    ASSERT_EQ(ghsrv_engine_output_consume(e, now, n), GHSRV_OK);
    Add(taken);
  }

  void Drain() {
    if (!hold_output) {
      Write();
    }
  }

  size_t waiting() const {
    size_t n = 0;
    (void)ghsrv_engine_output(e, &n);
    return n;
  }

  uint64_t deadline() const { return ghsrv_engine_next_deadline(e); }
  GHSRV_EngineCloseState state() const { return ghsrv_engine_close_state(e); }

  size_t Count(GHSRV_EngineEventType type, int64_t exchange = -1) const {
    size_t n = 0;
    for (const Event & ev : events) {
      n += ev.type == type &&
          (exchange < 0 || ev.exchange == static_cast<uint64_t>(exchange));
    }
    return n;
  }

 private:
  // What the engine keeps about its exchanges is what they are.
  void Consistent() const {
    if (e != nullptr) {
      EXPECT_EQ(ghsrv_h2_test_disagreements(e), 0u);
    }
  }

  void Keep(const GHSRV_EngineEvent & ev) {
    Consistent();
    if (ev.type != GHSRV_ENGINE_EVENT_NONE) {
      events.push_back(Copy(ev));
    }
  }

  size_t unread_ = 0;
};

} // namespace h2rig

#endif // GHSRV_TESTS_H2_RIG_H
