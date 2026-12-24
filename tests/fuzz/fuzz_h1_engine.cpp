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
 * no wall clock. Bit 7 gives the connection a Strict-Transport-Security
 * policy and a check of each head, which refuses one whose authority has an
 * odd length, calls one whose authority's length is twice an odd number
 * https, and leaves the rest. Each operation is one byte, its value modulo 12 selecting:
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
 * - every result is a known one, and the engine reports no internal error
 *   (a count kept as a second check: the checks below read only what the
 *   engine reports and writes);
 * - every tick that reports nothing leaves the next deadline after now, or
 *   none, so a driver ticking at each deadline never spins;
 * - what the engine writes, read by the `http` codec's response parser as
 *   a client would read it, is well formed: the final responses the
 *   application made come in the order it made them, each one whole once
 *   the output is all read (unless the connection was ended abortively),
 *   and at most one response the engine wrote itself (a refusal, a timeout,
 *   a failed handler's 500) follows them, saying `Connection: close`;
 * - exchanges are numbered 1, 2, 3... in order;
 * - a request head is reported only once every earlier exchange's response
 *   has ended (responses go out in request order), and a response is
 *   accepted only for the latest request;
 * - no exchange is reported canceled twice;
 * - once the engine has said it is closing, by reporting the close or by
 *   writing a whole response that says `Connection: close`, its output
 *   never grows (both read from outside, not from the engine's state);
 * - no request head is reported after the engine answered a request itself
 *   (a refusal, which ends the connection): no handler runs for a refused
 *   request;
 * - content reported and not taken stays within the unread bound;
 * - a request the head check refused is never reported, and
 *   Strict-Transport-Security is written only once a request was https;
 * - what the engine counts agrees with what it reports (counts.h), with at
 *   most one refusal, which ends the connection, and with one final response
 *   counted for each on the wire, under its own hundreds.
 *
 * `make fuzz-replay` feeds the committed corpus through this harness in the
 * ordinary build as part of `make test`.
 */

#include <ghoti.io/http-server/http-server.h>

#include <ghoti.io/http/headers.h>
#include <ghoti.io/http/parser.h>
#include <ghoti.io/http/response.h>

#include "../../src/engine/engine_internal.h"
#include "../../src/message/message_internal.h"
#include "counts.h"
#include "sweep.h"

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <set>
#include <string>
#include <vector>

namespace {

[[noreturn]] void Broken(const char * what) {
  std::fprintf(stderr, "invariant: %s\n", what);
  std::abort();
}

constexpr size_t kUnread[] = {65536, 16, 64, 1024};
constexpr size_t kOutput[] = {65536, 512, 1024, 4096};
constexpr size_t kDrain[] = {65536, 1, 16, 1024};
constexpr uint64_t kStep[] = {1, 100, 1000, 5000, 15000, 31000, 61000, 301000};
constexpr uint16_t kStatus[] = {100, 103, 200, 204, 304, 400, 404, 500};
constexpr int64_t kWall = 784111777;
constexpr uint64_t kStart = 1000;

// What the head check decided, of the latest head it saw.
struct Checked {
  bool refused = false;
  bool https = false;  // It has called some request https.
};

void CheckHead(void * user, const GHSRV_RequestHead * head, int absolute,
    GHSRV_HeadVerdict * verdict) {
  Checked * c = static_cast<Checked *>(user);
  (void)absolute;
  c->refused = (head->authority_len % 2) != 0;
  if (c->refused) {
    verdict->refuse = GHSRV_REFUSE_MISDIRECTED;
  } else if (head->authority_len % 4 == 2) {
    verdict->scheme = "https";
    verdict->scheme_len = 5;
    c->https = true;
  } else if (verdict->scheme_len == 5) {
    c->https = true;
  }
}

struct Run {
  Checked checked;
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
  size_t ended_by_app = 0; // Responses the application ended whole.
  bool closed = false;
  fuzz_counts::Tally tally;
  uint64_t by_class[GHSRV_STATUS_CLASS_COUNT] = {}; // Final heads read.

  // The output as a client reads it: what the peer has read, then what
  // waits. It only grows at its end, except when the engine drops what
  // waits, which is an abortive close.
  GHTTP_Parser * client = nullptr;
  size_t parsed = 0;         // Bytes of wire-then-waiting given to client.
  std::string unparsed;      // Bytes given to client and not yet taken.
  std::vector<std::string> methods;  // Each exchange's method, in order.
  std::vector<int> app_finals;       // Final statuses the application made.
  size_t wire_finals = 0;    // Final responses read whole.
  size_t heads_seen = 0;     // Final response heads read.
  bool engine_final = false; // A whole response the engine wrote itself.
  bool closing = false;      // Seen closing, from outside.
  size_t closing_at = 0;     // The output's length then.
  bool dropped = false;      // Output was dropped: an abortive close.
  bool final_closes = false; // The response being read says close.
  bool in_final = false;     // A final response is being read.
  int final_status = 0;

  void ExpectNextMethod() {
    SweepPause own;
    const char * m = heads_seen < methods.size()
        ? methods[heads_seen].c_str()
        : "GET";
    (void)ghttp_parser_expect_response_to(client, m);
  }

  // Everything written so far, wire then waiting.
  std::string Produced() const {
    size_t len = 0;
    const uint8_t * p = ghsrv_engine_output(e, &len);
    std::string all = wire;
    if (len > 0) {
      all.append(reinterpret_cast<const char *>(p), len);
    }
    return all;
  }

  void OnClientEvent(GHTTP_Event ev) {
    if (ev == GHTTP_EVENT_HEAD) {
      const GHTTP_Response * res = ghttp_parser_response(client);
      final_status = ghttp_response_status(res);
      if (final_status >= 200) {
        final_closes = false;
        const GHTTP_Headers * h = ghttp_response_headers_const(res);
        for (size_t at = ghttp_headers_find(h, "connection", 0);
             at != GHTTP_HEADERS_NPOS;
             at = ghttp_headers_find(h, "connection", at + 1)) {
          GHTTP_Field f;
          if (ghttp_headers_at(h, at, &f) == GHTTP_OK &&
              std::string(f.value, f.value_len) == "close") {
            final_closes = true;
          }
        }
        if (heads_seen < app_finals.size()) {
          if (final_status != app_finals[heads_seen]) {
            Broken("responses out of order: a status not the one made");
          }
        } else if (heads_seen > app_finals.size() || engine_final) {
          Broken("a response no exchange made");
        } else if (!final_closes) {
          Broken("a response of the engine's own that does not close");
        }
        heads_seen++;
        by_class[final_status / 100]++;
        in_final = true;
      }
    } else if (ev == GHTTP_EVENT_END && final_status >= 200) {
      wire_finals++;
      in_final = false;
      if (heads_seen > app_finals.size()) {
        engine_final = true;
      }
      if (final_closes && !closing) {
        closing = true;
        closing_at = Produced().size();
      }
      ExpectNextMethod();
    }
  }

  // Reads what is new in the output as a client would.
  void ReadAsClient() {
    std::string all = Produced();
    if (all.size() < parsed) {
      // What waited was dropped: the connection ended abortively.
      dropped = true;
      closing = true;
      closing_at = all.size();
      parsed = all.size();
      unparsed.clear();
      return;
    }
    if (closing && all.size() > closing_at) {
      Broken("a write after close");
    }
    if (dropped) {
      return;
    }
    unparsed.append(all, parsed, std::string::npos);
    parsed = all.size();
    for (int i = 0; i < 4096; i++) {
      size_t used = 0;
      GHTTP_Event ev = GHTTP_EVENT_NEED_MORE;
      GHTTP_Result r;
      {
        SweepPause own;
        r = ghttp_parser_feed(
            client, unparsed.data(), unparsed.size(), &used, &ev);
      }
      if (r != GHTTP_OK) {
        Broken("a malformed response on the wire");
      }
      unparsed.erase(0, used);
      if (ev == GHTTP_EVENT_NEED_MORE) {
        return;
      }
      OnClientEvent(ev);
    }
  }

  void Check(GHSRV_Result r) {
    if (static_cast<unsigned>(r) >= static_cast<unsigned>(GHSRV_RESULT_COUNT)) {
      Broken("a result that is not one");
    }
    if (ghsrv_engine_internal_errors(e) != 0) {
      Broken("internal error");
    }
    ReadAsClient();
    tally.Check(e);
    GHSRV_EngineStats st;
    ghsrv_engine_stats(e, &st);
    uint64_t refused = 0;
    for (uint64_t n : st.refusals) {
      refused += n;
    }
    if (refused > 1) {
      Broken("a connection that ended at a refusal counted another");
    }
    for (size_t c = 0; c < GHSRV_STATUS_CLASS_COUNT && !dropped; c++) {
      if (st.responses[c] != by_class[c]) {
        Broken("responses counted are not the responses written");
      }
    }
  }

  // At the end: the peer reads everything; every response the application
  // ended is whole on the wire, unless the connection was ended abortively.
  void Finally(size_t ended_by_app) {
    size_t len = 0;
    const uint8_t * p = ghsrv_engine_output(e, &len);
    if (len > 0) {
      wire.append(reinterpret_cast<const char *>(p), len);
      Check(ghsrv_engine_output_consume(e, now, len));
    }
    // A response that ends with the connection is ended by the sending side's
    // close, which comes before the connection's (RFC 9112 section 9.6).
    const bool sending_over =
        closed || ghsrv_engine_close_state(e) == GHSRV_ENGINE_WRITE_DONE;
    if (sending_over && !dropped && unparsed.empty()) {
      GHTTP_Event ev = GHTTP_EVENT_NEED_MORE;
      if (ghttp_parser_finish(client, &ev) == GHTTP_OK &&
          ev == GHTTP_EVENT_END) {
        OnClientEvent(ev);
      }
    }
    if (!dropped && !closed && wire_finals < ended_by_app) {
      Broken("a response ended but not whole on the wire");
    }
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
    tally.Event(e, ev);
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
      if (checked.refused) {
        Broken("a request the head check refused was reported");
      }
      last = ev.exchange;
      unread = 0;
      if (closing) {
        Broken("a handler run after the connection said it closes");
      }
      if (ev.request != nullptr) {
        methods.emplace_back(ev.request->method, ev.request->method_len);
        // The client's parser learns the method of the response it reads
        // next; one already being read learns it at its end.
        if (!in_final && heads_seen + 1 == methods.size()) {
          ExpectNextMethod();
        }
      }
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
    const GHSRV_Field sts = {"Strict-Transport-Security", 25, "max-age=1", 9};
    if (p >> 7) {
      head.fields = &sts;
      head.field_count = 1;
    }
    GHSRV_Result r = ghsrv_engine_respond(e, now, x, &head, end);
    // The status is recorded before the output is read, which may hold it.
    if (r == GHSRV_OK && head.status >= 200 && x == last) {
      app_finals.push_back(head.status);
    }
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
          ended_by_app++;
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
        ended_by_app++;
      }
      break;
    }
    case 4: {
      const GHSRV_Field t = {"X-T", 3, "1", 1};
      r = ghsrv_engine_send_trailers(e, now, last, &t, 1);
      Check(r);
      if (r == GHSRV_OK) {
        done.insert(last);
        ended_by_app++;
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
  // Every entry of the tables is valid: a fallback to the defaults would
  // quietly test something other than the input named.
  if (ghsrv_limits_validate(&limits) != GHSRV_OK) {
    Broken("settings from the tables that do not validate");
  }
  Run run;
  run.unread_bound = limits.h1_max_unread_body_bytes;
  {
    SweepPause own;
    if (ghttp_parser_create(GHTTP_PARSE_RESPONSE, nullptr, nullptr,
            &run.client) != GHTTP_OK) {
      Broken("no client parser");
    }
  }
  run.ExpectNextMethod();
  const GHSRV_Result made = ghsrv_engine_create(GHSRV_ENGINE_HTTP1, &limits, nullptr, kStart, nullptr, &run.e);
  if (made == GHSRV_ERR_OOM && MemoryRefused() && run.e == nullptr) {
    ghttp_parser_destroy(run.client);
    return 0;
  }
  if (made != GHSRV_OK) {
    Broken("an engine with valid settings not made");
  }
  run.tally.Watch(run.e);
  if (((settings >> 6) & 1) == 0) {
    (void)ghsrv_engine_set_wall_clock(run.e, kWall);
  }
  if (settings >> 7) {
    ghsrv_engine_set_hsts(run.e, "max-age=7");
    ghsrv_engine_set_head_check(run.e, CheckHead, &run.checked);
  }
  const uint8_t * at = data + (size > 0 ? 1 : 0);
  const uint8_t * stop = data + size;
  while (at < stop) {
    uint8_t op = *at++;
    run.Op(op, at, stop);
  }
  run.Finally(run.ended_by_app);
  {
    size_t len = 0;
    const uint8_t * p = ghsrv_engine_output(run.e, &len);
    std::string all = run.wire;
    if (len > 0) {
      all.append(reinterpret_cast<const char *>(p), len);
    }
    if (!run.checked.https &&
        all.find("Strict-Transport-Security") != std::string::npos) {
      Broken("Strict-Transport-Security sent in the clear");
    }
  }
  ghsrv_engine_destroy(run.e);
  ghttp_parser_destroy(run.client);
  return 0;
}
