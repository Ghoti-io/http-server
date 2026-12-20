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
 * Fuzz harness for early data: a session in its early window, given octets as
 * early data and afterwards as ordinary ones, a handshake that completes or
 * fails, an application that answers when the input says, and the anti-replay
 * store asked beside it, with the promises checked after every step.
 *
 * The first byte picks the protocol (bit 0: HTTP/2), whether there is an
 * early window at all (bit 1 clear: there is), and the store's capacity (bits
 * 4-7, plus one). Each operation after it is one byte, modulo 8:
 *
 * | op | operands | does |
 * | --- | --- | --- |
 * | 0 | n, then n bytes | the client sends them: early until the handshake completes |
 * | 1 | p | a request: its path by bits 0-1, an `Early-Data` field by bit 2, content by bit 3 |
 * | 2 | | the handshake completes |
 * | 3 | | the connection ends |
 * | 4 | x | answer a request the application holds |
 * | 5 | i, t | the store is asked for ticket i, t seconds later (signed) |
 * | 6 | s | (HTTP/2) the client resets a stream |
 * | 7 | p | the server's memory is pressed, or is not |
 *
 * These hold, or the harness prints `invariant: <name>` and aborts:
 *
 * - `early-unsafe`: before the handshake completes no handler runs for a
 *   request that is not declared safe;
 * - `early-unmarked`: a handler run before then is told its request is early;
 * - `early-twice`: no request is handed to the application twice;
 * - `early-store-cap`: the store never holds more than its capacity;
 * - `early-store-twice`: no ticket is taken twice within the time it is kept;
 * - `early-leak`: once the session is gone, no request is counted and no byte
 *   is held;
 * - `early-bound`: what the session holds stays under a fixed bound.
 */

#include <ghoti.io/http-server/http-server.h>

#include "../../src/early/store.h"
#include "../../src/request/request_internal.h"
#include "../../src/session/session_internal.h"
#include "../counting_allocator.h"
#include "../h2_rig.h"

#include <cstdio>
#include <cstdlib>
#include <map>
#include <set>
#include <string>
#include <vector>

namespace {

constexpr size_t kBound = 4u << 20;
constexpr size_t kOps = 256;
constexpr int64_t kMade = 1000;
constexpr uint32_t kWindow = 2;
constexpr int64_t kR = 2 * kWindow + 2;

[[noreturn]] void Broken(const char * what) {
  std::fprintf(stderr, "invariant: %s\n", what);
  std::abort();
}

struct Input {
  const uint8_t * p;
  size_t n;
  uint8_t Byte() {
    if (n == 0) {
      return 0;
    }
    n--;
    return *p++;
  }
  std::string Take(size_t len) {
    len = len < n ? len : n;
    std::string s(reinterpret_cast<const char *>(p), len);
    p += len;
    n -= len;
    return s;
  }
};

struct App {
  counting_allocator::Counting memory;
  GCU_Loop * loop = nullptr;
  GHSRV_Session * s = nullptr;
  GHSRV_Limits limits;
  GHSRV_Timeouts timeouts;
  GCU_Atomic_Size live;
  GCU_Atomic_Size deferred;
  GCU_Atomic_Size run;
  GCU_Atomic_Size refused;
  std::vector<GHSRV_Request *> held;
  std::set<const GHSRV_Request *> seen;
  bool h2 = false;
  bool window = false;
  bool done = false;
  bool pressed = false;
  uint32_t stream = 1;
  bool preface = false;

  void Drain() {
    for (int i = 0; i < 32 && s != nullptr; i++) {
      size_t n = 0;
      (void)ghsrv_session_output(s, &n);
      if (n == 0) {
        break;
      }
      (void)ghsrv_session_output_consume(s, n);
    }
    for (int i = 0; i < 64 && gcu_loop_pending(loop) > 0; i++) {
      gcu_loop_run_once(loop, 0);
    }
    if (memory.in_use.load() > kBound) {
      Broken("early-bound");
    }
  }

  void Send(const std::string & bytes) {
    if (s == nullptr) {
      return;
    }
    const uint8_t * p = reinterpret_cast<const uint8_t *>(bytes.data());
    if (window && !done) {
      (void)ghsrv_session_early_input(s, p, bytes.size());
    } else {
      (void)ghsrv_session_input(s, p, bytes.size());
    }
  }

  void Request(uint8_t pick) {
    static const char * const paths[] = {"/safe", "/pay", "/refuse", "/safe2"};
    const std::string path = paths[pick & 3];
    const bool field = (pick & 4) != 0;
    const bool content = (pick & 8) != 0;
    if (!h2) {
      Send(std::string(content ? "POST " : "GET ") + path +
          " HTTP/1.1\r\nHost: example.com\r\n" +
          (field ? "Early-Data: 1\r\n" : "") +
          (content ? "Content-Length: 3\r\n\r\nabc" : "\r\n"));
      return;
    }
    if (!preface) {
      preface = true;
      Send(h2rig::Preface());
    }
    h2rig::Fields extra;
    if (field) {
      extra.push_back({"early-data", "1"});
    }
    if (content) {
      Send(h2rig::Headers(stream, h2rig::Post(extra, path), false) +
          h2rig::Data(stream, "abc", true));
    } else {
      Send(h2rig::Headers(stream, h2rig::Get(extra, path)));
    }
    stream += 2;
  }

  void Handle(GHSRV_Request * r) {
    if (!seen.insert(r).second) {
      Broken("early-twice");
    }
    held.push_back(r);
    if (window && !done) {
      const GHSRV_RequestHead * h = ghsrv_request_head(r);
      if (std::string(h->target, h->target_len).rfind("/safe", 0) != 0) {
        Broken("early-unsafe");
      }
      if (ghsrv_request_early(r) == GHSRV_EARLY_NONE) {
        Broken("early-unmarked");
      }
    }
  }

  void Answer(uint8_t pick) {
    if (held.empty()) {
      return;
    }
    GHSRV_Request * r = held[pick % held.size()];
    GHSRV_ResponseHead head{};
    head.status = 200;
    (void)ghsrv_request_respond(r, &head, 1, nullptr);
  }

  void End() {
    ghsrv_session_destroy(s);
    s = nullptr;
    for (int i = 0; i < 64 && gcu_loop_pending(loop) > 0; i++) {
      gcu_loop_run_once(loop, 0);
    }
  }
};

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size) {
  Input in{data, size};
  const uint8_t options = in.Byte();
  App app;
  app.h2 = (options & 1) != 0;
  app.window = (options & 2) == 0;
  const size_t capacity = (options >> 4) + 1u;

  ghsrv_limits_default(&app.limits);
  ghsrv_timeouts_default(&app.timeouts);
  gcu_atomic_size_init(&app.live, 0);
  gcu_atomic_size_init(&app.deferred, 0);
  gcu_atomic_size_init(&app.run, 0);
  gcu_atomic_size_init(&app.refused, 0);
  if (gcu_loop_create(&app.loop, nullptr) != GCU_LOOP_OK) {
    Broken("harness");
  }
  GHSRV_SessionConfig c{};
  c.kind = app.h2 ? GHSRV_ENGINE_HTTP2 : GHSRV_ENGINE_HTTP1;
  c.limits = &app.limits;
  c.timeouts = &app.timeouts;
  c.allocator = &app.memory.allocator;
  c.loop = app.loop;
  c.secure = !app.h2;
  c.pressed = [](void * u) { return static_cast<App *>(u)->pressed ? 1 : 0; };
  c.pressed_user = &app;
  c.requests_live = &app.live;
  c.handler = [](GHSRV_Request * r, void * u) {
    static_cast<App *>(u)->Handle(r);
  };
  c.handler_user = &app;
  c.early_classify = [](void *, const GHSRV_RequestHead * head) {
    const std::string path(head->target, head->target_len);
    return path.rfind("/safe", 0) == 0     ? GHSRV_EARLY_SAFE
        : path.rfind("/refuse", 0) == 0 ? GHSRV_EARLY_REFUSE
                                        : GHSRV_EARLY_DEFER;
  };
  c.early_deferred = &app.deferred;
  c.early_run = &app.run;
  c.early_refused = &app.refused;
  c.now_ms = [](void *) { return uint64_t{1000000}; };
  if (ghsrv_session_create(&c, &app.s) != GHSRV_OK) {
    Broken("harness");
  }
  if (app.window) {
    ghsrv_session_early_window(app.s);
  }

  GHSRV_EarlyStore * store = nullptr;
  if (ghsrv_early_store_create(ghsrv_allocator_default(),
          ghsrv_allocator_default(), capacity, kWindow, kMade, &store) !=
      GHSRV_OK) {
    Broken("harness");
  }
  int64_t now = kMade + kR;
  std::map<uint8_t, int64_t> taken;

  for (size_t op = 0; op < kOps && in.n > 0; op++) {
    switch (in.Byte() % 8) {
    case 0: {
      const size_t n = in.Byte();
      app.Send(in.Take(n));
      break;
    }
    case 1:
      app.Request(in.Byte());
      break;
    case 2:
      if (app.s != nullptr && app.window) {
        app.done = true;
        ghsrv_session_handshake_done(app.s, nullptr);
      }
      break;
    case 3:
      app.End();
      break;
    case 4:
      app.Answer(in.Byte());
      break;
    case 5: {
      const uint8_t id_byte = in.Byte();
      now += static_cast<int8_t>(in.Byte());
      uint8_t id[GHSRV_EARLY_ID_BYTES] = {id_byte};
      if (ghsrv_early_store_accept(store, id, now) ==
          GHSRV_EARLY_STORE_ACCEPTED) {
        // Taken again only once its whole time has passed since.
        const auto last = taken.find(id_byte);
        if (last != taken.end() && now < last->second + kR) {
          Broken("early-store-twice");
        }
        taken[id_byte] = now;
      }
      if (ghsrv_early_store_entries(store) > capacity) {
        Broken("early-store-cap");
      }
      break;
    }
    case 6:
      app.Send(h2rig::Rst(1 + 2 * (in.Byte() % 16u), 8));
      break;
    default:
      app.pressed = (in.Byte() & 1) != 0;
      break;
    }
    app.Drain();
  }

  app.End();
  for (GHSRV_Request * r : app.held) {
    ghsrv_request_release(r);
  }
  app.End();
  if (gcu_atomic_size_load(&app.live) != 0 || app.memory.in_use.load() != 0) {
    Broken("early-leak");
  }
  ghsrv_early_store_destroy(store);
  gcu_loop_destroy(app.loop);
  return 0;
}
