/**
 * @file
 *
 * The engine against the codec it is built on, and every allocation failing
 * in turn. Over the same octets the engine delivers the messages the codec
 * does, writes the output the codec does, and ends with the codec's code: it
 * adds pacing, limits and clocks, and changes nothing about what a peer sees.
 * A difference would have to be named here.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "../counting_allocator.h"
#include "../ws_rig.h"

#include <set>

using namespace wsrig;

namespace {

uint32_t Next(uint32_t & x) {
  x = x * 1664525u + 1013904223u;
  return x >> 8;
}

/** A stream of frames from a seed: valid messages of every shape, controls between them, and sometimes a defect. */
std::string Stream(uint32_t seed, bool deflate, Client * c) {
  uint32_t x = seed;
  std::string in;
  int n = 1 + Next(x) % 8;
  for (int i = 0; i < n; i++) {
    uint32_t k = Next(x) % 10;
    std::string body;
    size_t len = Next(x) % 3 == 0 ? Next(x) % 3000 : Next(x) % 40;
    for (size_t j = 0; j < len; j++) {
      body.push_back(static_cast<char>('a' + Next(x) % 26));
    }
    if (deflate && c && k < 4) {
      in += k % 2 ? c->Text(body) : c->Binary(body);
      continue;
    }
    switch (k) {
      case 0: case 1: in += text(body); break;
      case 2: in += binary(body); break;
      case 3: in += frame(1, body.substr(0, body.size() / 2), false) + frame(0, body.substr(body.size() / 2), true); break;
      case 4: in += ping(body.substr(0, 20)); break;
      case 5: in += pong(body.substr(0, 20)); break;
      case 6: in += frame(2, body.substr(0, 1), false) + ping("mid") + frame(0, body, true); break;
      case 7: in += text("h\xc3\xa9llo"); break;
      case 8: in += close_frame(1000 + Next(x) % 4, "bye"); break;
      default: in += (Next(x) % 2) ? frame(1, "\xff\xfe") : frame(3, "x"); break;  // defects
    }
  }
  return in;
}

struct Seen {
  std::vector<std::pair<int, std::string>> events;  // type, data
  std::string output;
  uint16_t error_code = 0;
  std::string closed_with;
};

Seen ThroughTheCodec(const std::string & in, const GHTTP_WsNegotiated * neg, const GHTTP_WsLimits & lim, bool stream, size_t chunk) {
  Seen s;
  GHTTP_WsConn * c = nullptr;
  EXPECT_EQ(ghttp_ws_conn_create(nullptr, GHTTP_WS_SERVER, &lim, neg, &c), GHTTP_OK);
  if (stream) {
    EXPECT_EQ(ghttp_ws_conn_set_streaming(c, chunk), GHTTP_OK);
  }
  std::string acc;
  size_t off = 0;
  for (int guard = 0; guard < 100000; guard++) {
    GHTTP_WsEvent ev;
    size_t used = 0;
    GHTTP_Result r = ghttp_ws_conn_feed(c, in.data() + off, in.size() - off, &used, &ev);
    off += used;
    {  // the transport takes what is queued before the next event, as the engine's does
      size_t q = 0;
      const uint8_t * qp = ghttp_ws_conn_output(c, &q);
      s.output.append(reinterpret_cast<const char *>(qp), q);
      ghttp_ws_conn_output_consume(c, q);
    }
    if (r != GHTTP_OK) {
      uint16_t code = 0;
      const char * why = nullptr;
      ghttp_ws_conn_error(c, &code, &why);
      s.error_code = code;
      break;
    }
    if (ev.type == GHTTP_WS_EVENT_NEED_MORE) {
      if (off >= in.size()) {
        break;
      }
      continue;
    }
    if (ev.type == GHTTP_WS_EVENT_TEXT || ev.type == GHTTP_WS_EVENT_BINARY) {
      acc.append(reinterpret_cast<const char *>(ev.data), ev.data_len);
      if (ev.more) {
        continue;
      }
      s.events.push_back({ev.type == GHTTP_WS_EVENT_TEXT ? 1 : 2, acc});
      acc.clear();
    } else if (ev.type == GHTTP_WS_EVENT_CLOSE) {
      s.events.push_back({8, std::to_string(ev.code)});
      break;
    }
  }
  size_t n = 0;
  const uint8_t * p = ghttp_ws_conn_output(c, &n);
  s.output.append(reinterpret_cast<const char *>(p), n);
  ghttp_ws_conn_destroy(c);
  return s;
}

Seen ThroughTheEngine(const std::string & in, const GHTTP_WsNegotiated * neg, bool stream, size_t chunk,
    const GHSRV_Limits & limits) {
  Rig r;
  r.limits = limits;
  if (neg) {
    r.neg = *neg;
  }
  r.params.streaming = stream;
  r.limits.ws_stream_chunk_bytes = chunk;
  EXPECT_EQ(r.Make(), GHSRV_OK);
  r.Feed(in);
  Seen s;
  for (const Delivery & d : r.Joined()) {
    if (d.type == GHSRV_WS_EV_CLOSE) {
      if (d.clean) {
        s.events.push_back({8, std::to_string(d.code)});
      } else {
        s.error_code = d.code;
      }
    } else {
      s.events.push_back({d.binary ? 2 : 1, d.data});
    }
  }
  s.output = r.out;
  return s;
}

/**
 * What was written, without the Pongs. A Ping not yet answered when the next
 * arrives is answered once, and which Pongs were written depends on when the
 * transport took the output, which differs between the two drivers here.
 */
std::string NoPongs(const std::string & bytes) {
  std::string r;
  for (const Frame & f : frames_of(bytes)) {
    if (f.opcode != 10) {
      r += std::to_string(f.opcode) + ":" + f.payload + ";";
    }
  }
  return r;
}

GHTTP_WsLimits CodecLimitsOf(const GHSRV_Limits & l) {
  GHTTP_WsLimits c;
  ghttp_ws_limits_default(&c);
  c.max_frame_payload = l.ws_max_frame_payload;
  c.max_message_bytes = l.ws_max_message_bytes;
  c.max_fragments = static_cast<uint32_t>(l.ws_max_fragments);
  c.max_control_per_interval = static_cast<uint32_t>(l.ws_max_control_per_interval);
  c.interval_ms = 10000;
  c.max_buffered_bytes = l.output_max_bytes + GHSRV_WS_FRAME_WORST(65536) + GHSRV_WS_CONTROL_SLACK;
  c.max_expansion_ratio = l.ws_max_expansion_ratio;
  return c;
}

}  // namespace

TEST(WsEngineParity, TheEngineSaysWhatTheCodecSaysOverEveryStream) {
  size_t compared = 0;
  size_t closes = 0;
  std::set<uint16_t> codes;
  // Without compression, with it and no context kept, with it and the context kept;
  // the default limits, and small ones that the streams run into.
  for (int deflate = 0; deflate < 3; deflate++) {
    for (int small = 0; small < 2; small++) {
      GHSRV_Limits l = default_limits();
      if (small) {
        l.ws_max_message_bytes = 600;
        l.ws_max_frame_payload = 600;
        l.ws_max_fragments = 2;
        l.ws_max_control_per_interval = 2;
      }
      GHTTP_WsLimits lim = CodecLimitsOf(l);
      for (int stream = 0; stream < 2; stream++) {
        for (uint32_t seed = 1; seed <= 100; seed++) {
          GHTTP_WsNegotiated neg = deflate_negotiated(deflate == 1, deflate == 1);
          Client c(deflate ? &neg : nullptr);
          std::string in = Stream(seed * 2654435761u, deflate != 0, &c);
          const GHTTP_WsNegotiated * np = deflate ? &neg : nullptr;
          Seen a = ThroughTheCodec(in, np, lim, stream, 16);
          Seen b = ThroughTheEngine(in, np, stream, 16, l);
          EXPECT_EQ(a.events, b.events) << "seed " << seed << " deflate " << deflate << " small " << small << " stream " << stream;
          EXPECT_EQ(NoPongs(a.output), NoPongs(b.output)) << "seed " << seed;
          EXPECT_EQ(a.error_code, b.error_code) << "seed " << seed;
          compared++;
          closes += a.error_code != 0;
          if (a.error_code != 0) {
            codes.insert(a.error_code);
          }
        }
      }
    }
  }
  EXPECT_EQ(compared, 1200u);
  EXPECT_GT(closes, 20u) << "a population with no failure in it agrees with anything";
  // The kinds of failure that reach the comparison, not only that some do.
  for (uint16_t code : {1002, 1007, 1008, 1009}) {
    EXPECT_EQ(codes.count(code), 1u) << "no stream ended with " << code;
  }
}

// ---- Every allocation failing in turn ----------------------------------------

namespace {

/** The script an arm runs: an ordinary conversation, a stop, or an allocation failure the carrier reports. */
enum class Script { Conversation, Stop, CarrierOom };

/**
 * One run against an allocator that fails the nth allocation (and every one
 * after it, when sticky). Whatever failed, the WebSocket ended with exactly one
 * CLOSE whose code is the clean one, an abort's or an allocation failure's; no
 * data frame follows a Close in the output; a call that returned success did
 * what it said; and nothing is left allocated.
 */
void Arm(long fail_at, bool sticky, int deflate, Script script, size_t * total) {
  counting_allocator::Counting alloc;
  alloc.fail_at = fail_at;
  alloc.sticky = sticky;
  {
    Rig r;
    if (deflate) {
      r.neg = deflate_negotiated(deflate == 1, deflate == 1);
    }
    r.allocator = &alloc.allocator;
    r.params.streaming = 1;
    r.limits.ws_stream_chunk_bytes = 64;
    GHSRV_Result made = r.Make();
    if (made == GHSRV_OK) {
      Client c(deflate ? &r.neg : nullptr);
      std::string m(2000, 'm');
      r.Feed(deflate ? c.Text(m) : text(m));
      r.Feed(ping("p") + binary("bin") + frame(1, "he", false) + frame(0, "llo", true));
      size_t accepted = 0;
      std::string out(5000, 'o');
      GHSRV_Result sr = ghsrv_ws_engine_send(r.ws, r.now, 0, reinterpret_cast<const uint8_t *>(out.data()), out.size(), 1, &accepted);
      if (sr == GHSRV_OK) {
        EXPECT_EQ(accepted, out.size()) << "a send that said OK took less than it was given, fail_at " << fail_at
            << " [check: sweep-send-outcome]";
      } else {
        EXPECT_TRUE(sr == GHSRV_ERR_OOM || sr == GHSRV_ERR_CANCELLED || sr == GHSRV_ERR_INVALID)
            << "send returned " << sr << ", fail_at " << fail_at;
      }
      r.Flush();
      (void)ghsrv_ws_engine_ping(r.ws, r.now, reinterpret_cast<const uint8_t *>("x"), 1);
      if (script == Script::Stop) {
        ghsrv_ws_shutdown(r.ws, r.now, r.now + 20000);
      } else if (script == Script::CarrierOom) {
        ghsrv_ws_out_of_memory(r.ws, r.now);
      } else {
        (void)ghsrv_ws_engine_close(r.ws, r.now, 1000, nullptr, 0);
      }
      r.Settle();
      r.Feed(close_frame(1000));
      r.At(r.now + 200000);
      size_t closes = 0;
      uint16_t code = 0;
      for (const Delivery & d : r.got) {
        if (d.type == GHSRV_WS_EV_CLOSE) {
          closes++;
          code = d.code;
        }
      }
      GHSRV_WsPhase phase = ghsrv_ws_phase(r.ws);
      EXPECT_TRUE(phase == GHSRV_WS_DONE || phase == GHSRV_WS_ABORTED) << "fail_at " << fail_at;
      EXPECT_EQ(closes, 1u) << "fail_at " << fail_at << " [check: sweep-one-close]";
      if (fail_at < 0 && script != Script::CarrierOom) {
        EXPECT_EQ(code, 1000);
      } else {
        EXPECT_TRUE(code == 1000 || code == 1001 || code == 1006 || code == 1011)
            << "code " << code << ", fail_at " << fail_at;
      }
      if (script == Script::CarrierOom && phase == GHSRV_WS_DONE) {
        EXPECT_EQ(code, 1011);
      }
      bool closed = false;
      for (const Frame & f : frames_of(r.out)) {
        if (f.opcode == 8) {
          closed = true;
        } else if (closed) {
          EXPECT_GE(f.opcode, 8) << "a data frame after our Close, fail_at " << fail_at;
        }
      }
    } else {
      EXPECT_EQ(made, GHSRV_ERR_OOM);
    }
  }
  EXPECT_EQ(alloc.allocations.load(), alloc.frees.load()) << "a leak, fail_at " << fail_at
      << " [check: sweep-leak]";
  *total = alloc.allocations.load();
}

}  // namespace

TEST(WsEngineParity, EveryAllocationFailingInTurnEndsAWebSocketAndLeaksNothing) {
  for (int deflate = 0; deflate < 3; deflate++) {
    for (Script script : {Script::Conversation, Script::Stop, Script::CarrierOom}) {
      size_t total = 0;
      Arm(-1, false, deflate, script, &total);
      ASSERT_GT(total, deflate ? 10u : 4u);
      for (long n = 0; n < static_cast<long>(total); n++) {
        size_t ignored = 0;
        Arm(n, false, deflate, script, &ignored);
        Arm(n, true, deflate, script, &ignored);
      }
    }
  }
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
