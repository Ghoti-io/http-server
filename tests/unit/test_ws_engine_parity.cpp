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

Seen ThroughTheEngine(const std::string & in, const GHTTP_WsNegotiated * neg, bool stream, size_t chunk) {
  Rig r;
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
  c.max_buffered_bytes = l.output_max_bytes + 65536 + 1024;
  c.max_expansion_ratio = l.ws_max_expansion_ratio;
  return c;
}

}  // namespace

TEST(WsEngineParity, TheEngineSaysWhatTheCodecSaysOverEveryStream) {
  GHSRV_Limits l = default_limits();
  GHTTP_WsLimits lim = CodecLimitsOf(l);
  size_t compared = 0;
  size_t closes = 0;
  for (int deflate = 0; deflate < 2; deflate++) {
    for (int stream = 0; stream < 2; stream++) {
      for (uint32_t seed = 1; seed <= 150; seed++) {
        GHTTP_WsNegotiated neg = deflate_negotiated(true, true);
        Client c(deflate ? &neg : nullptr);
        std::string in = Stream(seed * 2654435761u, deflate, &c);
        const GHTTP_WsNegotiated * np = deflate ? &neg : nullptr;
        Seen a = ThroughTheCodec(in, np, lim, stream, 16);
        Seen b = ThroughTheEngine(in, np, stream, 16);
        EXPECT_EQ(a.events, b.events) << "seed " << seed << " deflate " << deflate << " stream " << stream;
        EXPECT_EQ(NoPongs(a.output), NoPongs(b.output)) << "seed " << seed;
        EXPECT_EQ(a.error_code, b.error_code) << "seed " << seed;
        compared++;
        closes += a.error_code != 0;
      }
    }
  }
  EXPECT_EQ(compared, 600u);
  EXPECT_GT(closes, 20u) << "a population with no failure in it agrees with anything";
}

// ---- Every allocation failing in turn ----------------------------------------

namespace {

/** One run of the arms against an allocator that fails the nth allocation; what must hold whatever failed. */
void Arm(long fail_at, bool sticky, bool deflate, size_t * total) {
  counting_allocator::Counting alloc;
  alloc.fail_at = fail_at;
  alloc.sticky = sticky;
  {
    Rig r;
    if (deflate) {
      r.neg = deflate_negotiated(true, true);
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
      ghsrv_ws_send(r.ws, r.now, 0, reinterpret_cast<const uint8_t *>(out.data()), out.size(), 1, &accepted);
      r.Flush();
      ghsrv_ws_ping(r.ws, r.now, reinterpret_cast<const uint8_t *>("x"), 1);
      ghsrv_ws_close(r.ws, r.now, 1000, nullptr, 0);
      r.Settle();
      r.Feed(close_frame(1000));
      r.At(r.now + 200000);
      // However it went, it ended, with one CLOSE at most, and only the codec's codes.
      size_t closes = 0;
      for (const Delivery & d : r.got) {
        closes += d.type == GHSRV_WS_EV_CLOSE;
      }
      EXPECT_LE(closes, 1u);
      EXPECT_NE(ghsrv_ws_phase(r.ws), GHSRV_WS_OPEN) << "fail_at " << fail_at;
    } else {
      EXPECT_EQ(made, GHSRV_ERR_OOM);
    }
  }
  EXPECT_EQ(alloc.allocations.load(), alloc.frees.load()) << "a leak, fail_at " << fail_at;
  *total = alloc.allocations.load();
}

}  // namespace

TEST(WsEngineParity, EveryAllocationFailingInTurnEndsAWebSocketAndLeaksNothing) {
  for (int deflate = 0; deflate < 2; deflate++) {
    size_t total = 0;
    Arm(-1, false, deflate, &total);
    ASSERT_GT(total, deflate ? 10u : 4u);
    for (long n = 0; n < static_cast<long>(total); n++) {
      size_t ignored = 0;
      Arm(n, false, deflate, &ignored);
      Arm(n, true, deflate, &ignored);
    }
  }
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
