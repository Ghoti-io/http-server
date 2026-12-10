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
 * Fuzz harness for the HTTP/1.1 server engine: a peer's bytes, the passing
 * of time and an application's calls, in the order the input says, with the
 * engine's promises checked after every step.
 *
 * The input: one byte of settings, then operations. The settings byte picks
 * the unread-content bound (bits 0-1), the output bound (bits 2-3) and the
 * drain bound (bits 4-5) from small tables, and bit 6 leaves the engine with
 * no wall clock. Each operation is one byte, its value modulo 12 selecting:
 *
 * | op | operands | does |
 * | --- | --- | --- |
 * | 0 | n, then n bytes | the peer sends them |
 * | 1 | t | time passes (a table of steps from 1 ms to 301 s); tick |
 * | 2 | p, q | respond: status, end, declared length from p; q picks the exchange |
 * | 3 | p | send content: length and end from p |
 * | 4 | | send trailers |
 * | 5 | p | take p bytes of content |
 * | 6 | | ask for the content (the 100 trigger) |
 * | 7 | | abort |
 * | 8 | | fail |
 * | 9 | p | the peer reads part of the output |
 * | 10 | | the peer closes its side |
 * | 11 | t | shut down by a deadline t from now |
 *
 * After every call into the engine, and every event it reports, these hold
 * or the harness prints `invariant: <what>` and aborts:
 *
 * - every result is a known one, and the engine reports no internal error;
 * - exchanges are numbered 1, 2, 3... in order;
 * - a request head is reported only once every earlier exchange's response
 *   has ended (responses go out in request order), and a response is
 *   accepted only for the latest request;
 * - no exchange is reported canceled twice;
 * - once the engine has said it will write nothing more (write-done,
 *   closed, aborted), its output never grows;
 * - no request head is reported after the engine answered a request itself
 *   (a refusal, which ends the connection): no handler runs for a refused
 *   request;
 * - content reported and not taken stays within the unread bound.
 *
 * `make fuzz-replay` feeds the committed corpus through this harness in the
 * ordinary build as part of `make test`.
 */

#include <ghoti.io/http-server/http-server.h>

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <set>
#include <string>

namespace {

[[noreturn]] void Broken(const char * what) {
  std::fprintf(stderr, "invariant: %s\n", what);
  std::abort();
}

constexpr size_t kUnread[] = {65536, 16, 64, 1024};
constexpr size_t kOutput[] = {65536, 512, 1024, 4096};
constexpr size_t kDrain[] = {65536, 0, 16, 1024};
constexpr uint64_t kStep[] = {1, 100, 1000, 5000, 15000, 31000, 61000, 301000};
constexpr uint16_t kStatus[] = {100, 103, 200, 204, 304, 400, 404, 500};
constexpr int64_t kWall = 784111777;
constexpr uint64_t kStart = 1000;

struct Run {
  GHSRV_Engine * e = nullptr;
  uint64_t now = kStart;
  size_t unread_bound = 0;
  std::string pending;     // Peer bytes the engine has not taken.
  std::string wire;        // Output the peer has read.
  uint64_t last = 0;       // The latest exchange reported.
  size_t unread = 0;       // Its content reported and not taken.
  std::set<uint64_t> done;      // Exchanges whose response ended.
  std::set<uint64_t> cancelled; // Exchanges reported canceled.
  std::set<uint64_t> head_sent; // Exchanges given a final head.
  size_t finals_made = 0;  // Final responses the application caused.
  bool closed = false;
  GHSRV_EngineCloseState state = GHSRV_ENGINE_OPEN;
  size_t out_len = 0;

  void Check(GHSRV_Result r) {
    if (static_cast<unsigned>(r) >= static_cast<unsigned>(GHSRV_RESULT_COUNT)) {
      Broken("a result that is not one");
    }
    if (ghsrv_engine_internal_errors(e) != 0) {
      Broken("internal error");
    }
    size_t len = 0;
    (void)ghsrv_engine_output(e, &len);
    if (state != GHSRV_ENGINE_OPEN && len > out_len) {
      Broken("a write after close");
    }
    state = ghsrv_engine_close_state(e);
    out_len = len;
  }

  // Final status lines the peer has been sent or will be.
  size_t FinalsSeen() const {
    size_t len = 0;
    const uint8_t * p = ghsrv_engine_output(e, &len);
    std::string all = wire;
    if (len > 0) {
      all.append(reinterpret_cast<const char *>(p), len);
    }
    size_t n = 0;
    for (size_t at = all.find("HTTP/1.1 "); at != std::string::npos;
         at = all.find("HTTP/1.1 ", at + 1)) {
      if (at + 9 < all.size() && all[at + 9] >= '2' && all[at + 9] <= '5') {
        n++;
      }
    }
    return n;
  }

  void Event(const GHSRV_EngineEvent & ev) {
    switch (ev.type) {
    case GHSRV_ENGINE_EVENT_HEAD:
      if (ev.exchange != last + 1) {
        Broken("exchanges numbered out of order");
      }
      for (uint64_t x = 1; x < ev.exchange; x++) {
        if (done.count(x) == 0) {
          Broken("responses out of order");
        }
      }
      if (FinalsSeen() > finals_made) {
        Broken("a handler run for a refused request");
      }
      last = ev.exchange;
      unread = 0;
      break;
    case GHSRV_ENGINE_EVENT_BODY:
      if (ev.exchange == last) {
        unread += ev.len;
        if (unread > unread_bound) {
          Broken("limit exceeded: unread content past its bound");
        }
      }
      break;
    case GHSRV_ENGINE_EVENT_CANCELLED:
      if (!cancelled.insert(ev.exchange).second) {
        Broken("a cancel delivered twice");
      }
      done.insert(ev.exchange);
      break;
    case GHSRV_ENGINE_EVENT_CLOSE:
      closed = true;
      for (uint64_t x = 1; x <= last; x++) {
        done.insert(x);
      }
      break;
    default:
      break;
    }
  }

  // Reports every event until there are none, offering the held bytes.
  void Pump() {
    for (int i = 0; i < 256; i++) {
      size_t used = 0;
      GHSRV_EngineEvent ev{};
      GHSRV_Result r = ghsrv_engine_feed(
          e, now, pending.data(), pending.size(), &used, &ev);
      Check(r);
      if (r != GHSRV_OK) {
        return;
      }
      if (used > pending.size()) {
        Broken("more bytes used than given");
      }
      Event(ev);
      pending.erase(0, used);
      if (ev.type == GHSRV_ENGINE_EVENT_NONE) {
        return;
      }
    }
  }

  void Tick() {
    for (int i = 0; i < 64; i++) {
      GHSRV_EngineEvent ev{};
      GHSRV_Result r = ghsrv_engine_tick(e, now, &ev);
      Check(r);
      Event(ev);
      if (ev.type == GHSRV_ENGINE_EVENT_NONE) {
        // A tick with nothing to report has acted on every timer due: the
        // next deadline is later, or there is none. One at or before now
        // would have a driver tick again at once, forever.
        if (ghsrv_engine_next_deadline(e) <= now) {
          Broken("a deadline that a tick does not move");
        }
        return;
      }
    }
  }

  void Finish() {
    for (int i = 0; i < 64; i++) {
      GHSRV_EngineEvent ev{};
      GHSRV_Result r = ghsrv_engine_finish(e, now, &ev);
      Check(r);
      Event(ev);
      if (ev.type == GHSRV_ENGINE_EVENT_NONE ||
          ev.type == GHSRV_ENGINE_EVENT_CLOSE) {
        return;
      }
    }
  }

  void Respond(uint8_t p, uint8_t q) {
    GHSRV_ResponseHead head{};
    head.status = kStatus[p & 7];
    const int end = (p >> 3) & 1;
    if ((p >> 4) & 1) {
      head.declares_length = 1;
      head.content_length = 1 + ((p >> 5) & 3);
    }
    uint64_t x = last;
    if (q % 4 == 0) {
      x = last + 1;
    } else if (q % 4 == 1 && last > 0) {
      x = last - 1;
    }
    GHSRV_Result r = ghsrv_engine_respond(e, now, x, &head, end);
    Check(r);
    if (r == GHSRV_OK) {
      if (x != last) {
        Broken("responses out of order: one accepted for an older exchange");
      }
      if (head.status >= 200) {
        finals_made++;
        head_sent.insert(x);
        if (end) {
          done.insert(x);
        }
      }
    }
  }

  void Op(uint8_t op, const uint8_t * & at, const uint8_t * stop) {
    auto next = [&]() -> uint8_t { return at < stop ? *at++ : 0; };
    GHSRV_Result r = GHSRV_OK;
    switch (op % 12) {
    case 0: {
      size_t n = next();
      n = n < static_cast<size_t>(stop - at) ? n : static_cast<size_t>(stop - at);
      pending.append(reinterpret_cast<const char *>(at), n);
      at += n;
      break;
    }
    case 1:
      now += kStep[next() % 8];
      Tick();
      break;
    case 2: {
      uint8_t p = next();
      Respond(p, next());
      break;
    }
    case 3: {
      uint8_t p = next();
      static const std::string kContent(64, 'x');
      size_t took = 0;
      size_t len = p & 63;
      int end = (p >> 6) & 1;
      r = ghsrv_engine_send_body(e, now, last, kContent.data(), len, end, &took);
      Check(r);
      if (took > len) {
        Broken("more content accepted than given");
      }
      if (r == GHSRV_OK && end && took == len) {
        done.insert(last);
      }
      break;
    }
    case 4: {
      const GHSRV_Field t = {"X-T", 3, "1", 1};
      r = ghsrv_engine_send_trailers(e, now, last, &t, 1);
      Check(r);
      if (r == GHSRV_OK) {
        done.insert(last);
      }
      break;
    }
    case 5: {
      size_t n = next();
      r = ghsrv_engine_consume(e, now, last, n);
      Check(r);
      if (r == GHSRV_OK) {
        if (n > unread) {
          Broken("limit exceeded: more content taken than was reported");
        }
        unread -= n;
      }
      break;
    }
    case 6:
      Check(ghsrv_engine_consume(e, now, last, 0));
      break;
    case 7:
      r = ghsrv_engine_abort(e, now, last);
      Check(r);
      if (r == GHSRV_OK) {
        done.insert(last);
      }
      break;
    case 8:
      r = ghsrv_engine_fail(e, now, last);
      Check(r);
      if (r == GHSRV_OK) {
        if (head_sent.count(last) == 0) {
          finals_made++;
        }
        done.insert(last);
      }
      break;
    case 9: {
      size_t len = 0;
      const uint8_t * p = ghsrv_engine_output(e, &len);
      size_t n = len * next() / 255;
      if (n > 0) {
        wire.append(reinterpret_cast<const char *>(p), n);
      }
      Check(ghsrv_engine_output_consume(e, now, n));
      break;
    }
    case 10:
      Finish();
      break;
    case 11:
      Check(ghsrv_engine_shutdown(e, now, now + kStep[next() % 8]));
      break;
    default:
      break;
    }
    Pump();
  }
};

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size) {
  const uint8_t settings = size > 0 ? data[0] : 0;
  GHSRV_Limits limits;
  ghsrv_limits_default(&limits);
  limits.h1_max_unread_body_bytes = kUnread[settings & 3];
  limits.output_max_bytes = kOutput[(settings >> 2) & 3];
  limits.h1_max_drain_bytes = kDrain[(settings >> 4) & 3];
  if (ghsrv_limits_validate(&limits) != GHSRV_OK) {
    ghsrv_limits_default(&limits);
  }
  Run run;
  run.unread_bound = limits.h1_max_unread_body_bytes;
  if (ghsrv_engine_create(GHSRV_ROLE_SERVER, GHSRV_ENGINE_HTTP1, &limits,
          nullptr, kStart, nullptr, &run.e) != GHSRV_OK) {
    Broken("an engine with valid settings not made");
  }
  if (((settings >> 6) & 1) == 0) {
    (void)ghsrv_engine_set_wall_clock(run.e, kWall);
  }
  const uint8_t * at = data + (size > 0 ? 1 : 0);
  const uint8_t * stop = data + size;
  while (at < stop) {
    uint8_t op = *at++;
    run.Op(op, at, stop);
  }
  ghsrv_engine_destroy(run.e);
  return 0;
}
