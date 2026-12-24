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
 * The server's counts by name. Each name has a test that drives an exact
 * number of its events, reads that number, and reads 0 where what is near it
 * happens and it does not (tools/check-counters.py holds every name to that).
 *
 * What an engine and a session decide is counted exactly in
 * test_counts_engine.cpp and test_counts_session.cpp; the table here carries
 * each of those counts to its name. The rest are driven whole.
 */

#include <gtest/gtest.h>

#include "../../src/observe/counts_internal.h"
#include "../fiber_rig.h"
#include "../h2_rig.h"
#include "../script_rig.h"

#include "../../src/server/listener.h"
#include "../needs_fibers.h"

#include <cstddef>
#include <ctime>
#include <functional>
#include <set>
#include <string>
#include <thread>
#include <vector>

namespace {

using counts::Read;
using counts::Readings;

// By name, from a copy of a server's numbers.
Readings Named(const GHSRV_ServerStats & st) {
  Readings all;
  ghsrv_counts_visit(&st,
      [](void * u, const char * name, uint64_t value, GHSRV_StatKind) {
        EXPECT_TRUE(
            static_cast<Readings *>(u)->emplace(name, value).second)
            << name << " is given twice";
      },
      &all);
  return all;
}

uint64_t Total(const Readings & all) {
  uint64_t sum = 0;
  for (const auto & one : all) {
    sum += one.second;
  }
  return sum;
}

// ---- From a session to its name ----------------------------------------------------

struct Shared {
  alignas(8) GHSRV_ServerCounts counts{};
  GCU_Atomic_Size internal;
  Shared() { gcu_atomic_size_init(&internal, 0); }
  Readings Now() const {
    GHSRV_ServerStats st;
    std::memset(&st, 0, sizeof st);
    ghsrv_counts_read(&counts, &st.counts);
    st.internal_errors = gcu_atomic_size_load(&internal);
    return Named(st);
  }
};

struct SessionRow {
  const char * name;
  uint64_t & (*slot)(GHSRV_SessionStats &);
};

#define SLOT(member)                                                           \
  [](GHSRV_SessionStats & s) -> uint64_t & { return s.member; }

const SessionRow kSessionRows[] = {
    {COUNTER_CASE("requests_dispatched"), SLOT(requests_dispatched)},
    {COUNTER_CASE("requests_ended.complete"),
        SLOT(requests_ended[GHSRV_REQUEST_COMPLETE])},
    {COUNTER_CASE("requests_ended.failed_answered"),
        SLOT(requests_ended[GHSRV_REQUEST_FAILED_ANSWERED])},
    {COUNTER_CASE("requests_ended.failed_cut"),
        SLOT(requests_ended[GHSRV_REQUEST_FAILED_CUT])},
    {COUNTER_CASE("requests_ended.out_of_memory"),
        SLOT(requests_ended[GHSRV_REQUEST_OUT_OF_MEMORY])},
    {COUNTER_CASE("requests_ended.canceled"),
        SLOT(requests_ended[GHSRV_REQUEST_CANCELED])},
    {COUNTER_CASE("requests_ended.aborted"),
        SLOT(requests_ended[GHSRV_REQUEST_ABORTED])},
    {COUNTER_CASE("requests_ended.websocket"),
        SLOT(requests_ended[GHSRV_REQUEST_WEBSOCKET])},
    {COUNTER_CASE("refusals.malformed"),
        SLOT(engine.refusals[GHSRV_REFUSE_MALFORMED])},
    {COUNTER_CASE("refusals.version"),
        SLOT(engine.refusals[GHSRV_REFUSE_VERSION])},
    {COUNTER_CASE("refusals.transfer_coding"),
        SLOT(engine.refusals[GHSRV_REFUSE_TRANSFER_CODING])},
    {COUNTER_CASE("refusals.target"),
        SLOT(engine.refusals[GHSRV_REFUSE_TARGET])},
    {COUNTER_CASE("refusals.method"),
        SLOT(engine.refusals[GHSRV_REFUSE_METHOD])},
    {COUNTER_CASE("refusals.fields"),
        SLOT(engine.refusals[GHSRV_REFUSE_FIELDS])},
    {COUNTER_CASE("refusals.body"), SLOT(engine.refusals[GHSRV_REFUSE_BODY])},
    {COUNTER_CASE("refusals.chunk_line"),
        SLOT(engine.refusals[GHSRV_REFUSE_CHUNK_LINE])},
    {COUNTER_CASE("refusals.trailers"),
        SLOT(engine.refusals[GHSRV_REFUSE_TRAILERS])},
    {COUNTER_CASE("refusals.out_of_memory"),
        SLOT(engine.refusals[GHSRV_REFUSE_OUT_OF_MEMORY])},
    {COUNTER_CASE("refusals.internal"),
        SLOT(engine.refusals[GHSRV_REFUSE_INTERNAL])},
    {COUNTER_CASE("refusals.over_budget"),
        SLOT(engine.refusals[GHSRV_REFUSE_OVER_BUDGET])},
    {COUNTER_CASE("refusals.draining"),
        SLOT(engine.refusals[GHSRV_REFUSE_DRAINING])},
    {COUNTER_CASE("refusals.misdirected"),
        SLOT(engine.refusals[GHSRV_REFUSE_MISDIRECTED])},
    {COUNTER_CASE("refusals.expectation"),
        SLOT(engine.refusals[GHSRV_REFUSE_EXPECTATION])},
    {COUNTER_CASE("refusals.connect_protocol"),
        SLOT(engine.refusals[GHSRV_REFUSE_CONNECT_PROTOCOL])},
    {COUNTER_CASE("refusals.too_early"),
        SLOT(engine.refusals[GHSRV_REFUSE_TOO_EARLY])},
    {COUNTER_CASE("responses.2xx"), SLOT(engine.responses[2])},
    {COUNTER_CASE("responses.3xx"), SLOT(engine.responses[3])},
    {COUNTER_CASE("responses.4xx"), SLOT(engine.responses[4])},
    {COUNTER_CASE("responses.5xx"), SLOT(engine.responses[5])},
    {COUNTER_CASE("timeouts.h1_head"),
        SLOT(engine.timeouts[GHSRV_TIMEOUT_H1_HEAD])},
    {COUNTER_CASE("timeouts.h1_idle"),
        SLOT(engine.timeouts[GHSRV_TIMEOUT_H1_IDLE])},
    {COUNTER_CASE("timeouts.h2_header_block"),
        SLOT(engine.timeouts[GHSRV_TIMEOUT_H2_HEADER_BLOCK])},
    {COUNTER_CASE("timeouts.h2_preface"),
        SLOT(engine.timeouts[GHSRV_TIMEOUT_H2_PREFACE])},
    {COUNTER_CASE("timeouts.h2_idle"),
        SLOT(engine.timeouts[GHSRV_TIMEOUT_H2_IDLE])},
    {COUNTER_CASE("timeouts.h2_settings_ack"),
        SLOT(engine.timeouts[GHSRV_TIMEOUT_H2_SETTINGS_ACK])},
    {COUNTER_CASE("timeouts.body_progress"),
        SLOT(engine.timeouts[GHSRV_TIMEOUT_BODY_PROGRESS])},
    {COUNTER_CASE("timeouts.write_progress"),
        SLOT(engine.timeouts[GHSRV_TIMEOUT_WRITE_PROGRESS])},
    {COUNTER_CASE("timeouts.h2_connection_write"),
        SLOT(engine.timeouts[GHSRV_TIMEOUT_H2_CONNECTION_WRITE])},
    {COUNTER_CASE("timeouts.pha_answer"),
        SLOT(engine.timeouts[GHSRV_TIMEOUT_PHA_ANSWER])},
    {COUNTER_CASE("timeouts.revocation_fetch"),
        SLOT(engine.timeouts[GHSRV_TIMEOUT_REVOCATION_FETCH])},
    {COUNTER_CASE("timeouts.revocation_url"),
        SLOT(engine.timeouts[GHSRV_TIMEOUT_REVOCATION_URL])},
    {COUNTER_CASE("timeouts.ws_close"),
        SLOT(engine.timeouts[GHSRV_TIMEOUT_WS_CLOSE])},
    {COUNTER_CASE("timeouts.ws_ping"),
        SLOT(engine.timeouts[GHSRV_TIMEOUT_WS_PING])},
    {COUNTER_CASE("timeouts.ws_idle"),
        SLOT(engine.timeouts[GHSRV_TIMEOUT_WS_IDLE])},
    {COUNTER_CASE("timeouts.linger"),
        SLOT(engine.timeouts[GHSRV_TIMEOUT_LINGER])},
    {COUNTER_CASE("timeouts.drain"),
        SLOT(engine.timeouts[GHSRV_TIMEOUT_DRAIN])},
    {COUNTER_CASE("h2_resets_sent.no_error"),
        SLOT(engine.h2_resets_sent[GHTTP_H2_NO_ERROR])},
    {COUNTER_CASE("h2_resets_sent.protocol_error"),
        SLOT(engine.h2_resets_sent[GHTTP_H2_PROTOCOL_ERROR])},
    {COUNTER_CASE("h2_resets_sent.internal_error"),
        SLOT(engine.h2_resets_sent[GHTTP_H2_INTERNAL_ERROR])},
    {COUNTER_CASE("h2_resets_sent.flow_control_error"),
        SLOT(engine.h2_resets_sent[GHTTP_H2_FLOW_CONTROL_ERROR])},
    {COUNTER_CASE("h2_resets_sent.settings_timeout"),
        SLOT(engine.h2_resets_sent[GHTTP_H2_SETTINGS_TIMEOUT])},
    {COUNTER_CASE("h2_resets_sent.stream_closed"),
        SLOT(engine.h2_resets_sent[GHTTP_H2_STREAM_CLOSED])},
    {COUNTER_CASE("h2_resets_sent.frame_size_error"),
        SLOT(engine.h2_resets_sent[GHTTP_H2_FRAME_SIZE_ERROR])},
    {COUNTER_CASE("h2_resets_sent.refused_stream"),
        SLOT(engine.h2_resets_sent[GHTTP_H2_REFUSED_STREAM])},
    {COUNTER_CASE("h2_resets_sent.cancel"),
        SLOT(engine.h2_resets_sent[GHTTP_H2_CANCEL])},
    {COUNTER_CASE("h2_resets_sent.compression_error"),
        SLOT(engine.h2_resets_sent[GHTTP_H2_COMPRESSION_ERROR])},
    {COUNTER_CASE("h2_resets_sent.connect_error"),
        SLOT(engine.h2_resets_sent[GHTTP_H2_CONNECT_ERROR])},
    {COUNTER_CASE("h2_resets_sent.enhance_your_calm"),
        SLOT(engine.h2_resets_sent[GHTTP_H2_ENHANCE_YOUR_CALM])},
    {COUNTER_CASE("h2_resets_sent.inadequate_security"),
        SLOT(engine.h2_resets_sent[GHTTP_H2_INADEQUATE_SECURITY])},
    {COUNTER_CASE("h2_resets_sent.http_1_1_required"),
        SLOT(engine.h2_resets_sent[GHTTP_H2_HTTP_1_1_REQUIRED])},
    {COUNTER_CASE("h2_resets_sent.other"), SLOT(engine.h2_resets_sent[14])},
    {COUNTER_CASE("h2_resets_received.no_error"),
        SLOT(engine.h2_resets_received[GHTTP_H2_NO_ERROR])},
    {COUNTER_CASE("h2_resets_received.protocol_error"),
        SLOT(engine.h2_resets_received[GHTTP_H2_PROTOCOL_ERROR])},
    {COUNTER_CASE("h2_resets_received.internal_error"),
        SLOT(engine.h2_resets_received[GHTTP_H2_INTERNAL_ERROR])},
    {COUNTER_CASE("h2_resets_received.flow_control_error"),
        SLOT(engine.h2_resets_received[GHTTP_H2_FLOW_CONTROL_ERROR])},
    {COUNTER_CASE("h2_resets_received.settings_timeout"),
        SLOT(engine.h2_resets_received[GHTTP_H2_SETTINGS_TIMEOUT])},
    {COUNTER_CASE("h2_resets_received.stream_closed"),
        SLOT(engine.h2_resets_received[GHTTP_H2_STREAM_CLOSED])},
    {COUNTER_CASE("h2_resets_received.frame_size_error"),
        SLOT(engine.h2_resets_received[GHTTP_H2_FRAME_SIZE_ERROR])},
    {COUNTER_CASE("h2_resets_received.refused_stream"),
        SLOT(engine.h2_resets_received[GHTTP_H2_REFUSED_STREAM])},
    {COUNTER_CASE("h2_resets_received.cancel"),
        SLOT(engine.h2_resets_received[GHTTP_H2_CANCEL])},
    {COUNTER_CASE("h2_resets_received.compression_error"),
        SLOT(engine.h2_resets_received[GHTTP_H2_COMPRESSION_ERROR])},
    {COUNTER_CASE("h2_resets_received.connect_error"),
        SLOT(engine.h2_resets_received[GHTTP_H2_CONNECT_ERROR])},
    {COUNTER_CASE("h2_resets_received.enhance_your_calm"),
        SLOT(engine.h2_resets_received[GHTTP_H2_ENHANCE_YOUR_CALM])},
    {COUNTER_CASE("h2_resets_received.inadequate_security"),
        SLOT(engine.h2_resets_received[GHTTP_H2_INADEQUATE_SECURITY])},
    {COUNTER_CASE("h2_resets_received.http_1_1_required"),
        SLOT(engine.h2_resets_received[GHTTP_H2_HTTP_1_1_REQUIRED])},
    {COUNTER_CASE("h2_resets_received.other"),
        SLOT(engine.h2_resets_received[14])},
    {COUNTER_CASE("h2_goaways_sent.no_error"),
        SLOT(engine.h2_goaways_sent[GHTTP_H2_NO_ERROR])},
    {COUNTER_CASE("h2_goaways_sent.protocol_error"),
        SLOT(engine.h2_goaways_sent[GHTTP_H2_PROTOCOL_ERROR])},
    {COUNTER_CASE("h2_goaways_sent.internal_error"),
        SLOT(engine.h2_goaways_sent[GHTTP_H2_INTERNAL_ERROR])},
    {COUNTER_CASE("h2_goaways_sent.flow_control_error"),
        SLOT(engine.h2_goaways_sent[GHTTP_H2_FLOW_CONTROL_ERROR])},
    {COUNTER_CASE("h2_goaways_sent.settings_timeout"),
        SLOT(engine.h2_goaways_sent[GHTTP_H2_SETTINGS_TIMEOUT])},
    {COUNTER_CASE("h2_goaways_sent.stream_closed"),
        SLOT(engine.h2_goaways_sent[GHTTP_H2_STREAM_CLOSED])},
    {COUNTER_CASE("h2_goaways_sent.frame_size_error"),
        SLOT(engine.h2_goaways_sent[GHTTP_H2_FRAME_SIZE_ERROR])},
    {COUNTER_CASE("h2_goaways_sent.refused_stream"),
        SLOT(engine.h2_goaways_sent[GHTTP_H2_REFUSED_STREAM])},
    {COUNTER_CASE("h2_goaways_sent.cancel"),
        SLOT(engine.h2_goaways_sent[GHTTP_H2_CANCEL])},
    {COUNTER_CASE("h2_goaways_sent.compression_error"),
        SLOT(engine.h2_goaways_sent[GHTTP_H2_COMPRESSION_ERROR])},
    {COUNTER_CASE("h2_goaways_sent.connect_error"),
        SLOT(engine.h2_goaways_sent[GHTTP_H2_CONNECT_ERROR])},
    {COUNTER_CASE("h2_goaways_sent.enhance_your_calm"),
        SLOT(engine.h2_goaways_sent[GHTTP_H2_ENHANCE_YOUR_CALM])},
    {COUNTER_CASE("h2_goaways_sent.inadequate_security"),
        SLOT(engine.h2_goaways_sent[GHTTP_H2_INADEQUATE_SECURITY])},
    {COUNTER_CASE("h2_goaways_sent.http_1_1_required"),
        SLOT(engine.h2_goaways_sent[GHTTP_H2_HTTP_1_1_REQUIRED])},
    {COUNTER_CASE("h2_goaways_sent.other"), SLOT(engine.h2_goaways_sent[14])},
    {COUNTER_CASE("h2_goaways_received.no_error"),
        SLOT(engine.h2_goaways_received[GHTTP_H2_NO_ERROR])},
    {COUNTER_CASE("h2_goaways_received.protocol_error"),
        SLOT(engine.h2_goaways_received[GHTTP_H2_PROTOCOL_ERROR])},
    {COUNTER_CASE("h2_goaways_received.internal_error"),
        SLOT(engine.h2_goaways_received[GHTTP_H2_INTERNAL_ERROR])},
    {COUNTER_CASE("h2_goaways_received.flow_control_error"),
        SLOT(engine.h2_goaways_received[GHTTP_H2_FLOW_CONTROL_ERROR])},
    {COUNTER_CASE("h2_goaways_received.settings_timeout"),
        SLOT(engine.h2_goaways_received[GHTTP_H2_SETTINGS_TIMEOUT])},
    {COUNTER_CASE("h2_goaways_received.stream_closed"),
        SLOT(engine.h2_goaways_received[GHTTP_H2_STREAM_CLOSED])},
    {COUNTER_CASE("h2_goaways_received.frame_size_error"),
        SLOT(engine.h2_goaways_received[GHTTP_H2_FRAME_SIZE_ERROR])},
    {COUNTER_CASE("h2_goaways_received.refused_stream"),
        SLOT(engine.h2_goaways_received[GHTTP_H2_REFUSED_STREAM])},
    {COUNTER_CASE("h2_goaways_received.cancel"),
        SLOT(engine.h2_goaways_received[GHTTP_H2_CANCEL])},
    {COUNTER_CASE("h2_goaways_received.compression_error"),
        SLOT(engine.h2_goaways_received[GHTTP_H2_COMPRESSION_ERROR])},
    {COUNTER_CASE("h2_goaways_received.connect_error"),
        SLOT(engine.h2_goaways_received[GHTTP_H2_CONNECT_ERROR])},
    {COUNTER_CASE("h2_goaways_received.enhance_your_calm"),
        SLOT(engine.h2_goaways_received[GHTTP_H2_ENHANCE_YOUR_CALM])},
    {COUNTER_CASE("h2_goaways_received.inadequate_security"),
        SLOT(engine.h2_goaways_received[GHTTP_H2_INADEQUATE_SECURITY])},
    {COUNTER_CASE("h2_goaways_received.http_1_1_required"),
        SLOT(engine.h2_goaways_received[GHTTP_H2_HTTP_1_1_REQUIRED])},
    {COUNTER_CASE("h2_goaways_received.other"),
        SLOT(engine.h2_goaways_received[14])},
    {COUNTER_CASE("websockets_ended.normal"),
        SLOT(ws_ended[GHSRV_WS_END_NORMAL])},
    {COUNTER_CASE("websockets_ended.going_away"),
        SLOT(ws_ended[GHSRV_WS_END_GOING_AWAY])},
    {COUNTER_CASE("websockets_ended.protocol"),
        SLOT(ws_ended[GHSRV_WS_END_PROTOCOL])},
    {COUNTER_CASE("websockets_ended.no_status"),
        SLOT(ws_ended[GHSRV_WS_END_NO_STATUS])},
    {COUNTER_CASE("websockets_ended.abnormal"),
        SLOT(ws_ended[GHSRV_WS_END_ABNORMAL])},
    {COUNTER_CASE("websockets_ended.policy"),
        SLOT(ws_ended[GHSRV_WS_END_POLICY])},
    {COUNTER_CASE("websockets_ended.too_big"),
        SLOT(ws_ended[GHSRV_WS_END_TOO_BIG])},
    {COUNTER_CASE("websockets_ended.internal"),
        SLOT(ws_ended[GHSRV_WS_END_INTERNAL])},
    {COUNTER_CASE("websockets_ended.other"),
        SLOT(ws_ended[GHSRV_WS_END_OTHER])},
    {COUNTER_CASE("internal_errors"), SLOT(engine.internal_errors)},
};

} // namespace

// One session's count, and nothing else, moves the number of that name by
// what it rose, however the rise was divided and however often it is folded.
TEST(Counters, EachCountOfASessionReachesItsName) {
  for (const SessionRow & row : kSessionRows) {
    SCOPED_TRACE(row.name);
    Shared shared;
    GHSRV_SessionStats now{};
    GHSRV_SessionStats folded{};
    row.slot(now) = 2;
    ghsrv_counts_fold(&shared.counts, &shared.internal, &now, &folded);
    row.slot(now) = 3;
    ghsrv_counts_fold(&shared.counts, &shared.internal, &now, &folded);
    ghsrv_counts_fold(&shared.counts, &shared.internal, &now, &folded);
    const Readings all = shared.Now();
    counts::ExpectNamed(all, row.name, 3, "folded [check: count-by-name]");
    EXPECT_EQ(Total(all), 3u) << "[check: count-by-name-alone]";
  }
}

// And everything a session counts but that one leaves it at 0.
TEST(Counters, NoOtherCountOfASessionReachesTheName) {
  for (const SessionRow & row : kSessionRows) {
    SCOPED_TRACE(row.name);
    Shared shared;
    GHSRV_SessionStats now{};
    GHSRV_SessionStats folded{};
    for (const SessionRow & other : kSessionRows) {
      other.slot(now) = 5;
    }
    row.slot(now) = 0;
    ghsrv_counts_fold(&shared.counts, &shared.internal, &now, &folded);
    const Readings all = shared.Now();
    counts::ExpectNamed(all, row.name, 0, "the others alone");
    EXPECT_EQ(Total(all),
        5 * (sizeof kSessionRows / sizeof kSessionRows[0] - 1));
  }
}

TEST(Counters, AServerWithoutACountOfItsOwnErrorsTakesTheRest) {
  Shared shared;
  GHSRV_SessionStats now{};
  GHSRV_SessionStats folded{};
  now.engine.internal_errors = 1;
  now.requests_dispatched = 1;
  ghsrv_counts_fold(&shared.counts, nullptr, &now, &folded);
  EXPECT_EQ(Total(shared.Now()), 1u);
  EXPECT_EQ(folded.engine.internal_errors, 1u);
}

// ---- The names -----------------------------------------------------------------------

namespace {

struct Visited {
  std::vector<std::string> names;
  std::vector<uint64_t> values;
  std::vector<GHSRV_StatKind> kinds;
};

void Visit(void * u, const char * name, uint64_t value, GHSRV_StatKind kind) {
  Visited * v = static_cast<Visited *>(u);
  v->names.push_back(name);
  v->values.push_back(value);
  v->kinds.push_back(kind);
}

struct NetRow {
  const char * name;
  size_t offset;
};

const NetRow kNetRows[] = {
    {"net.connections", offsetof(GNIO_ServerStats, connections)},
    {"net.handoffs", offsetof(GNIO_ServerStats, handoffs)},
    {"net.accepted", offsetof(GNIO_ServerStats, accepted)},
    {"net.refused_total", offsetof(GNIO_ServerStats, refused_total)},
    {"net.refused_address", offsetof(GNIO_ServerStats, refused_address)},
    {"net.refused_proxy", offsetof(GNIO_ServerStats, refused_proxy)},
    {"net.refused_memory", offsetof(GNIO_ServerStats, refused_memory)},
    {"net.refused_pressure", offsetof(GNIO_ServerStats, refused_pressure)},
    {"net.refused_source", offsetof(GNIO_ServerStats, refused_source)},
    {"net.refused_header", offsetof(GNIO_ServerStats, refused_header)},
    {"net.refused_by_protocol",
        offsetof(GNIO_ServerStats, refused_by_protocol)},
    {"net.refused_stopping", offsetof(GNIO_ServerStats, refused_stopping)},
    {"net.accept_errors", offsetof(GNIO_ServerStats, accept_errors)},
    {"net.backoffs", offsetof(GNIO_ServerStats, backoffs)},
    {"net.stopped_at_deadline",
        offsetof(GNIO_ServerStats, stopped_at_deadline)},
    {"net.handshakes", offsetof(GNIO_ServerStats, handshakes)},
    {"net.refused_handshakes", offsetof(GNIO_ServerStats, refused_handshakes)},
    {"net.handshakes_started", offsetof(GNIO_ServerStats, handshakes_started)},
    {"net.handshakes_completed",
        offsetof(GNIO_ServerStats, handshakes_completed)},
    {"net.handshakes_failed", offsetof(GNIO_ServerStats, handshakes_failed)},
    {"net.handshakes_timed_out",
        offsetof(GNIO_ServerStats, handshakes_timed_out)},
    {"net.ends.closed", offsetof(GNIO_ServerStats, ends[GNIO_END_CLOSED])},
    {"net.ends.local", offsetof(GNIO_ServerStats, ends[GNIO_END_LOCAL])},
    {"net.ends.reset", offsetof(GNIO_ServerStats, ends[GNIO_END_RESET])},
    {"net.ends.io", offsetof(GNIO_ServerStats, ends[GNIO_END_IO])},
    {"net.ends.oom", offsetof(GNIO_ServerStats, ends[GNIO_END_OOM])},
    {"net.ends.limit", offsetof(GNIO_ServerStats, ends[GNIO_END_LIMIT])},
    {"net.ends.deadline", offsetof(GNIO_ServerStats, ends[GNIO_END_DEADLINE])},
    {"net.ends.read_stall",
        offsetof(GNIO_ServerStats, ends[GNIO_END_READ_STALL])},
    {"net.ends.read_rate",
        offsetof(GNIO_ServerStats, ends[GNIO_END_READ_RATE])},
    {"net.ends.write_stall",
        offsetof(GNIO_ServerStats, ends[GNIO_END_WRITE_STALL])},
    {"net.ends.write_rate",
        offsetof(GNIO_ServerStats, ends[GNIO_END_WRITE_RATE])},
    {"net.ends.linger_timeout",
        offsetof(GNIO_ServerStats, ends[GNIO_END_LINGER_TIMEOUT])},
    {"net.ends.linger_limit",
        offsetof(GNIO_ServerStats, ends[GNIO_END_LINGER_LIMIT])},
    {"net.ends.stopped", offsetof(GNIO_ServerStats, ends[GNIO_END_STOPPED])},
    {"net.ends.tls_failed",
        offsetof(GNIO_ServerStats, ends[GNIO_END_TLS_FAILED])},
    {"net.ends.tls_truncated",
        offsetof(GNIO_ServerStats, ends[GNIO_END_TLS_TRUNCATED])},
    {"net.ends.tls_injected",
        offsetof(GNIO_ServerStats, ends[GNIO_END_TLS_INJECTED])},
    {"net.ends.handshake_deadline",
        offsetof(GNIO_ServerStats, ends[GNIO_END_HANDSHAKE_DEADLINE])},
    {"net.bytes_in", offsetof(GNIO_ServerStats, bytes_in)},
    {"net.bytes_out", offsetof(GNIO_ServerStats, bytes_out)},
};

} // namespace

// Every number of the struct has one name, but for the slots no event has.
TEST(Counters, EveryNumberHasOneName) {
  GHSRV_ServerStats st;
  static_assert(sizeof st % sizeof(uint64_t) == 0);
  uint64_t words[sizeof st / sizeof(uint64_t)];
  for (size_t i = 0; i < sizeof st / sizeof words[0]; i++) {
    words[i] = i + 1;
  }
  std::memcpy(&st, words, sizeof st);
  Visited v;
  ghsrv_counts_visit(&st, Visit, &v);
  std::set<uint64_t> seen(v.values.begin(), v.values.end());
  EXPECT_EQ(seen.size(), v.values.size())
      << "two names for one number [check: count-names-distinct]";
  const std::set<std::string> names(v.names.begin(), v.names.end());
  EXPECT_EQ(names.size(), v.names.size());
  const auto & c = st.counts;
  const std::set<uint64_t> nameless = {c.connections_by_protocol[0],
      c.requests_ended[0], c.requests_ended[GHSRV_REQUEST_ENGINE_ANSWERED],
      c.refusals[0], c.responses[0], c.responses[1], c.timeouts[0],
      c.websockets_ended[0], c.revocation_ended[0], c.reloads[0],
      c.reloads_refused[0], c.hook_calls[0], st.net.ends[GNIO_END_OPEN]};
  for (uint64_t word : words) {
    EXPECT_EQ(seen.count(word), nameless.count(word) == 0 ? 1u : 0u)
        << "the number at byte " << (word - 1) * sizeof word
        << " [check: count-every-number]";
  }
  for (size_t i = 0; i < v.names.size(); i++) {
    EXPECT_EQ(v.names[i].find_first_not_of(
                  "abcdefghijklmnopqrstuvwxyz0123456789_."),
        std::string::npos)
        << v.names[i];
  }
}

TEST(Counters, OnlyWhatIsSoNowIsAGauge) {
  GHSRV_ServerStats st;
  std::memset(&st, 0, sizeof st);
  Visited v;
  ghsrv_counts_visit(&st, Visit, &v);
  std::set<std::string> gauges;
  for (size_t i = 0; i < v.names.size(); i++) {
    if (v.kinds[i] == GHSRV_STAT_GAUGE) {
      gauges.insert(v.names[i]);
    } else {
      EXPECT_EQ(v.kinds[i], GHSRV_STAT_COUNTER) << v.names[i];
    }
  }
  EXPECT_EQ(gauges,
      (std::set<std::string>{"connections", "requests", "websockets",
          "early.store_entries", "net.connections", "net.handoffs",
          "net.handshakes"}))
      << "[check: count-gauges]";
}

// The connection layer counts its own events; what is this library's is that
// each reaches the name it is documented under.
TEST(Counters, TheConnectionLayersNumbersKeepTheirNames) {
  for (const NetRow & row : kNetRows) {
    GHSRV_ServerStats st;
    std::memset(&st, 0, sizeof st);
    const uint64_t seven = 7;
    std::memcpy(
        reinterpret_cast<char *>(&st.net) + row.offset, &seven, sizeof seven);
    const Readings all = Named(st);
    counts::ExpectNamed(all, row.name, 7, "[check: count-net-names]");
    EXPECT_EQ(Total(all), 7u) << row.name;
  }
}

TEST(Counters, TheVisitorRefusesNothingToVisitWith) {
  loopback::Server s;
  s.Start();
  Visited v;
  EXPECT_EQ(ghsrv_stats_visit(nullptr, Visit, &v), GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_stats_visit(s.server, nullptr, &v), GHSRV_ERR_INVALID);
  EXPECT_TRUE(v.names.empty());
  EXPECT_EQ(ghsrv_stats_visit(s.server, Visit, &v), GHSRV_OK);
  Visited again;
  EXPECT_EQ(ghsrv_stats_visit(s.server, Visit, &again), GHSRV_OK);
  EXPECT_EQ(v.names, again.names) << "the order is fixed";
  EXPECT_FALSE(v.names.empty());
}

TEST(Counters, NoAdditionIsLostBetweenThreads) {
  Shared shared;
  std::vector<std::thread> threads;
  for (int t = 0; t < 4; t++) {
    threads.emplace_back([&shared] {
      GHSRV_SessionStats now{};
      GHSRV_SessionStats folded{};
      for (int i = 0; i < 20000; i++) {
        now.engine.refusals[GHSRV_REFUSE_FIELDS]++;
        now.requests_dispatched += 2;
        ghsrv_counts_fold(&shared.counts, &shared.internal, &now, &folded);
        ghsrv_counts_add(&shared.counts.cancel_watches_fired, 1);
      }
    });
  }
  // A reader meanwhile sees each only rise.
  uint64_t last = 0;
  for (int i = 0; i < 2000; i++) {
    GHSRV_ServerCounts c;
    ghsrv_counts_read(&shared.counts, &c);
    EXPECT_GE(c.requests_dispatched, last);
    last = c.requests_dispatched;
  }
  for (std::thread & t : threads) {
    t.join();
  }
  // All three under one check: which of them loses a race differs from run to run.
  EXPECT_TRUE(shared.counts.refusals[GHSRV_REFUSE_FIELDS] == 80000u &&
      shared.counts.requests_dispatched == 160000u &&
      shared.counts.cancel_watches_fired == 80000u)
      << "[check: count-atomic] " << shared.counts.refusals[GHSRV_REFUSE_FIELDS] << " "
      << shared.counts.requests_dispatched << " " << shared.counts.cancel_watches_fired;
  ghsrv_counts_add(nullptr, 1);
}

// ---- Which protocol a connection was given to -------------------------------------------

namespace {

constexpr unsigned kBoth = GHSRV_PROTOCOL_HTTP1 | GHSRV_PROTOCOL_HTTP2;

struct Clear : script_rig::Rig {
  GHSRV_ListenerRecord record{};
  explicit Clear(unsigned protocols) {
    record.protocols = protocols;
    listener = &record;
    on_request = [this](GHSRV_Request * r) {
      Answer(r, "ok");
      ghsrv_request_release(r);
    };
  }
  void Expect(uint64_t h1, uint64_t h2, const char * what) {
    EXPECT_EQ(counted.connections_by_protocol[GHSRV_SERVED_HTTP1], h1)
        << what << " [check: count-protocol-h1]";
    EXPECT_EQ(counted.connections_by_protocol[GHSRV_SERVED_HTTP2], h2)
        << what << " [check: count-protocol-h2]";
    EXPECT_EQ(counts::Sum(counted.connections_by_protocol), h1 + h2) << what;
  }
};

const std::string kH2Request = h2rig::Preface() + h2rig::SettingsAck() +
    h2rig::Headers(1, h2rig::Get());

} // namespace

// In the clear, by the first octets and once; and not at all for a client that
// left before they could say.
TEST(Counters, ACleartextConnectionIsCountedWhenItsOctetsDecide) {
  {
    Clear r(kBoth);
    r.Start();
    r.Run();
    r.Expect(0, 0, "nothing sent");
    r.Send(script_rig::Get());
    r.Send(script_rig::Get());
    r.Run();
    r.Expect(1, 0, "HTTP/1.1");
  }
  {
    Clear r(kBoth);
    r.Start();
    r.Send(kH2Request.substr(0, 10));
    r.Run();
    r.Expect(0, 0, "part of the preface");
    r.Send(kH2Request.substr(10));
    r.Run();
    r.Expect(0, 1, "prior knowledge");
    ASSERT_EQ(gnio_script_fin(r.script), GNIO_OK);
    r.Run();
    r.Expect(0, 1, "prior knowledge, ended");
  }
  {
    Clear r(GHSRV_PROTOCOL_HTTP2);
    r.Start();
    r.Send(kH2Request);
    r.Run();
    r.Expect(0, 1, "HTTP/2 alone");
  }
  {
    Clear r(GHSRV_PROTOCOL_HTTP2);
    r.Start();
    r.Send(script_rig::Get());
    r.Run();
    r.Expect(0, 0, "HTTP/1.1 where only HTTP/2 is served");
  }
  {
    Clear r(kBoth);
    r.Start();
    ASSERT_EQ(gnio_script_fin(r.script), GNIO_OK);
    r.Run();
    r.Expect(0, 0, "closed with nothing sent");
  }
  for (bool fin : {true, false}) {
    Clear r(kBoth);
    r.Start();
    r.Send("PRI");
    ASSERT_EQ(fin ? gnio_script_fin(r.script) : gnio_script_reset(r.script),
        GNIO_OK);
    r.Run();
    EXPECT_TRUE(r.Ended());
    r.Expect(1, 0, fin ? "closed within the preface"
                       : "reset within the preface");
  }
  {
    Clear r(GHSRV_PROTOCOL_HTTP2);
    r.Start();
    r.Send("PRI");
    ASSERT_EQ(gnio_script_fin(r.script), GNIO_OK);
    r.Run();
    r.Expect(0, 0, "closed within the preface, HTTP/2 alone");
  }
  {
    Clear r(GHSRV_PROTOCOL_HTTP1);
    r.Start();
    r.Run();
    r.Expect(1, 0, "HTTP/1.1 alone, where nothing is to be decided");
  }
}

namespace {

GNIO_Result AcceptHook(void * ctx, const GNIO_ConnInfo *, GNIO_ConnHandler * h,
    void ** conn_ctx) {
  *conn_ctx = ctx;
  if (static_cast<std::atomic<bool> *>(ctx)->load()) {
    return GNIO_ERR_REFUSED;
  }
  h->on_data = [](GNIO_Conn * c, void *, const uint8_t * d, size_t n) {
    (void)gnio_conn_write(c, d, n);
  };
  return GNIO_OK;
}

void AnswerWhole(GHSRV_Request * r, uint16_t status = 200) {
  GHSRV_ResponseHead h = script_rig::Sized(status, 0);
  EXPECT_EQ(ghsrv_request_respond(r, &h, 1, nullptr), GHSRV_OK);
  ghsrv_request_release(r);
}

bool Quiet(loopback::Server & s) {
  return wssock::WaitFor([&] { return s.Stats().connections == 0; });
}

} // namespace

// Over TLS by what ALPN chose, a hook's among them; a handshake that fails and
// a hook that refuses are given to nothing.
TEST(Counters, ConnectionsByProtocolOverSockets) {
  tls_loopback::ServerTls tls;
  GHSRV_ListenerConfig config;
  ghsrv_listener_config_default(&config);
  config.tls = &tls.settings;
  config.protocols = kBoth;
  std::atomic<bool> refuse{false};
  const GHSRV_ProtocolHook hooks[] = {{"x-hook", AcceptHook, &refuse}};
  config.hooks = hooks;
  config.hook_count = 1;
  loopback::Server s;
  s.on_request = [](GHSRV_Request * r) { AnswerWhole(r); };
  s.Start(&config);
  const auto connect = [&](const std::vector<std::string> & alpn) {
    tls_loopback::Client c;
    tls_loopback::Offer offer;
    offer.alpn = alpn;
    return c.Connect(s.port, offer);
  };
  {
    loopback::Client c; // not TLS
    ASSERT_TRUE(c.Connect(s.port));
    ASSERT_TRUE(c.Send(script_rig::Get()));
    ASSERT_TRUE(c.ReadToEnd());
  }
  refuse = true;
  (void)connect({"x-hook"});
  ASSERT_TRUE(wssock::WaitFor([&] {
    const GHSRV_ServerStats st = s.Stats();
    return st.net.accepted == 2 && st.connections == 0;
  }));
  // Only now: the client's handshake is done before the server's hook is asked.
  refuse = false;
  const Readings none = Read(s.server);
  COUNTER_CONTROL("connections_by_protocol.http1", none);
  COUNTER_CONTROL("connections_by_protocol.http2", none);
  COUNTER_CONTROL("connections_by_protocol.hook", none);
  EXPECT_TRUE(connect({"x-hook"}));
  for (int i = 0; i < 2; i++) {
    EXPECT_TRUE(connect({"h2"}));
  }
  for (int i = 0; i < 3; i++) {
    EXPECT_TRUE(connect({"http/1.1"}));
  }
  ASSERT_TRUE(wssock::WaitFor([&] {
    const GHSRV_ServerStats st = s.Stats();
    return st.net.accepted == 8 && st.connections == 0;
  }));
  const Readings all = Read(s.server);
  COUNTER_READS("connections_by_protocol.http1", all, 3);
  COUNTER_READS("connections_by_protocol.http2", all, 2);
  COUNTER_READS("connections_by_protocol.hook", all, 1);
}

// ---- What is so now ---------------------------------------------------------------------

TEST(Counters, ConnectionsRequestsAndWebSocketsAreWhatIsHeld) {
  wssock::WsServer w;
  w.seen.hold = true;
  loopback::Server & s = w.srv;
  w.Start();
  {
    const Readings before = Read(s.server);
    COUNTER_CONTROL("connections", before);
  }
  loopback::Client c[3];
  for (loopback::Client & one : c) {
    ASSERT_TRUE(one.Connect(s.port));
  }
  ASSERT_TRUE(
      wssock::WaitFor([&] { return s.Stats().connections == 3; }));
  {
    const Readings open = Read(s.server);
    COUNTER_READS("connections", open, 3);
    COUNTER_CONTROL("requests", open);
  }
  ASSERT_TRUE(c[0].Send(script_rig::Get()));
  ASSERT_TRUE(c[1].Send(script_rig::Get()));
  GHSRV_Request * held[2] = {s.inbox.Take(), s.inbox.Take()};
  ASSERT_NE(held[0], nullptr);
  ASSERT_NE(held[1], nullptr);
  {
    const Readings asked = Read(s.server);
    COUNTER_READS("requests", asked, 2);
    COUNTER_CONTROL("websockets", asked);
    COUNTER_CONTROL("websockets_accepted", asked);
  }
  for (GHSRV_Request * r : held) {
    GHSRV_ResponseHead h = script_rig::Sized(200, 0);
    EXPECT_EQ(ghsrv_request_respond(r, &h, 1, nullptr), GHSRV_OK);
    ghsrv_request_release(r);
  }
  ASSERT_TRUE(c[0].ReadUntil(wssock::HeadIn));
  ASSERT_TRUE(c[1].ReadUntil(wssock::HeadIn));
  ASSERT_TRUE(wssock::WaitFor([&] { return s.Stats().requests == 0; }));
  ASSERT_TRUE(c[1].Send(wssock::Handshake()));
  ASSERT_TRUE(c[2].Send(wssock::Handshake()));
  ASSERT_TRUE(w.seen.WaitAccepted(2));
  {
    const Readings sockets = Read(s.server);
    COUNTER_READS("websockets", sockets, 2);
    COUNTER_READS("websockets_accepted", sockets, 2);
  }
  for (loopback::Client & one : c) {
    one.Close();
  }
  ASSERT_TRUE(Quiet(s));
  w.seen.ReleaseHeld();
  ASSERT_TRUE(wssock::WaitFor([&] { return s.Stats().requests == 0; }));
  const Readings after = Read(s.server);
  COUNTER_CONTROL("connections", after);
  COUNTER_CONTROL("requests", after);
  COUNTER_CONTROL("websockets", after);
  COUNTER_READS("websockets_accepted", after, 2);
  counts::ExpectNamed(after, "requests_dispatched", 4, "whole");
  counts::ExpectNamed(after, "requests_ended.complete", 2, "whole");
  counts::ExpectNamed(after, "requests_ended.websocket", 2, "whole");
}

// ---- One connection's whole account --------------------------------------------------------

// What happens on real connections is what the server's counts say, every one
// of them: these and nothing else.
TEST(Counters, WhatHappenedOnTheConnectionsIsWhatIsCounted) {
  loopback::Server s;
  GHSRV_ListenerConfig config;
  ghsrv_listener_config_default(&config);
  config.protocols = kBoth;
  s.on_request = [](GHSRV_Request * r) {
    const GHSRV_RequestHead * h = ghsrv_request_head(r);
    const std::string path(h->target, h->target_len);
    if (path == "/cut") {
      ghsrv_request_release(r);
    } else {
      AnswerWhole(r, path == "/moved" ? 303 : 404);
    }
  };
  s.Start(&config);
  const auto get = [](const std::string & path) {
    return "GET " + path + " HTTP/1.1\r\nHost: a\r\n\r\n";
  };
  {
    loopback::Client c;
    ASSERT_TRUE(c.Connect(s.port));
    ASSERT_TRUE(c.Send(get("/moved") + get("/none") + get("/none") +
        "GET / HTTP/1.1\r\n\r\n")); // no Host: refused
    ASSERT_TRUE(c.ReadToEnd());
  }
  {
    loopback::Client c;
    ASSERT_TRUE(c.Connect(s.port));
    ASSERT_TRUE(c.Send(get("/cut")));
    ASSERT_TRUE(c.ReadToEnd());
  }
  {
    // The reset is of a stream already over, which is not one that ended it.
    loopback::Client c;
    ASSERT_TRUE(c.Connect(s.port));
    ASSERT_TRUE(c.Send(h2rig::Preface() + h2rig::SettingsAck() +
        h2rig::Headers(1, h2rig::Get({}, "/moved")) +
        h2rig::Rst(1, GHTTP_H2_CANCEL) +
        h2rig::Goaway(0, GHTTP_H2_ENHANCE_YOUR_CALM)));
    ASSERT_TRUE(c.ReadToEnd());
  }
  ASSERT_TRUE(wssock::WaitFor([&] {
    const GHSRV_ServerStats st = s.Stats();
    return st.net.accepted == 3 && st.connections == 0;
  }));
  Readings all = Read(s.server);
  for (auto it = all.begin(); it != all.end();) {
    // How the connections ended is the connection layer's to count.
    it = it->first.rfind("net.", 0) == 0 || it->second == 0 ? all.erase(it)
                                                            : std::next(it);
  }
  EXPECT_EQ(all,
      (Readings{{"connections_by_protocol.http1", 2},
          {"connections_by_protocol.http2", 1}, {"requests_dispatched", 5},
          {"requests_ended.complete", 4}, {"requests_ended.failed_answered", 1},
          {"refusals.malformed", 1}, {"responses.3xx", 2},
          {"responses.4xx", 3}, {"responses.5xx", 1},
          {"h2_goaways_received.enhance_your_calm", 1},
          {"h2_goaways_sent.no_error", 1}, {"hook_calls.request", 6},
          {"hook_calls.connection", 3}}))
      << "[check: count-whole-account]";
}

// ---- The application's calls ------------------------------------------------------------------

// A watch is counted when it is called: not when it is made, taken back,
// called at the response's end, or left unfired.
TEST(Counters, CancelWatchesFired) {
  script_rig::Rig r;
  int called = 0;
  const auto fn = [](GHSRV_Request *, void * u) { ++*static_cast<int *>(u); };
  r.Start();
  r.Send(script_rig::Get());
  r.Run();
  ASSERT_EQ(r.got.size(), 1u);
  ASSERT_EQ(ghsrv_request_watch_cancel(r.got[0], fn, &called, nullptr, nullptr),
      GHSRV_OK);
  r.Answer(r.got[0], "ok");
  r.Run();
  r.Send(script_rig::Get());
  r.Run();
  ASSERT_EQ(r.got.size(), 2u);
  GHSRV_Watch taken = 0;
  ASSERT_EQ(ghsrv_request_watch_cancel(r.got[1], fn, &called, nullptr, &taken),
      GHSRV_OK);
  ASSERT_EQ(ghsrv_request_unwatch(r.got[1], taken), GHSRV_OK);
  const auto named = [&r] {
    GHSRV_ServerStats st;
    std::memset(&st, 0, sizeof st);
    ghsrv_counts_read(&r.counted, &st.counts);
    return Named(st);
  };
  EXPECT_EQ(called, 0);
  COUNTER_CONTROL("cancel_watches_fired", named());
  for (int i = 0; i < 3; i++) {
    ASSERT_EQ(
        ghsrv_request_watch_cancel(r.got[1], fn, &called, nullptr, nullptr),
        GHSRV_OK);
  }
  ASSERT_EQ(gnio_script_reset(r.script), GNIO_OK);
  r.Run();
  EXPECT_EQ(called, 3);
  COUNTER_READS("cancel_watches_fired", named(), 3);
}

// A fiber's wait watches for the cancel too, by the library's own watch: what
// wakes it is not one of the application's.
TEST(Counters, AFibersOwnWatchIsNotCounted) {
  NEEDS_FIBERS();
  fiberrig::FiberServer s;
  std::atomic<bool> parked{false};
  std::atomic<int> result{GHSRV_OK};
  s.serve = [&](GHSRV_Request * r) {
    parked = true;
    GHSRV_FiberWake why = GHSRV_FIBER_READY;
    result = ghsrv_fiber_sleep(
        &s.env, r, ghsrv_fiber_deadline_in(60000), &why);
  };
  s.Start();
  {
    loopback::Client c;
    ASSERT_TRUE(c.Connect(s.srv.port));
    ASSERT_TRUE(c.Send(
        "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n\r\nab"));
    ASSERT_TRUE(wssock::WaitFor([&] { return parked.load(); }));
  } // Closed within the content, which cancels the request.
  ASSERT_TRUE(s.Idle());
  EXPECT_EQ(result.load(), GHSRV_ERR_CANCELLED);
  ASSERT_TRUE(Quiet(s.srv));
  const Readings all = Read(s.srv.server);
  EXPECT_EQ(all.at("requests_ended.canceled"), 1u);
  EXPECT_EQ(all.at("cancel_watches_fired"), 0u)
      << "[check: count-watch-own]";
  s.Destroy();
}

TEST(Counters, FiberDeadlines) {
  NEEDS_FIBERS();
  fiberrig::FiberServer s;
  std::atomic<int> late{0};
  s.serve = [&](GHSRV_Request * r) {
    GHSRV_FiberWake why = GHSRV_FIBER_READY;
    const std::string path(ghsrv_request_head(r)->target,
        ghsrv_request_head(r)->target_len);
    for (int i = 0; path == "/late" && i < 3; i++) {
      EXPECT_EQ(ghsrv_fiber_sleep(
                    &s.env, r, ghsrv_fiber_deadline_in(1), &why),
          GHSRV_OK);
      late += why == GHSRV_FIBER_DEADLINE;
    }
    GHSRV_ResponseHead head = script_rig::Sized(200, 0);
    EXPECT_EQ(ghsrv_fiber_respond(&s.env, r, &head, 1,
                  ghsrv_fiber_deadline_in(10000), &why),
        GHSRV_OK);
    EXPECT_EQ(why, GHSRV_FIBER_READY);
  };
  s.Start();
  loopback::Client c;
  ASSERT_TRUE(c.Connect(s.srv.port));
  ASSERT_TRUE(c.Send(script_rig::Get()));
  ASSERT_TRUE(c.ReadUntil(
      [](const std::string & g) { return loopback::HasResponses(g, 1); }));
  ASSERT_TRUE(s.Idle());
  {
    const Readings none = Read(s.srv.server);
    COUNTER_CONTROL("fiber_deadlines", none);
  }
  ASSERT_TRUE(c.Send("GET /late HTTP/1.1\r\nHost: a\r\n\r\n"));
  ASSERT_TRUE(c.ReadUntil(
      [](const std::string & g) { return loopback::HasResponses(g, 2); }));
  ASSERT_TRUE(s.Idle());
  EXPECT_EQ(late.load(), 3);
  const Readings all = Read(s.srv.server);
  COUNTER_READS("fiber_deadlines", all, 3);
  s.Destroy();
}

// ---- Changes to a running server ------------------------------------------------------------

TEST(Counters, Reloads) {
  tls_loopback::ServerTls tls;
  tls_loopback::ServerTls next;
  GHSRV_ListenerConfig config;
  ghsrv_listener_config_default(&config);
  config.tls = &tls.settings;
  loopback::Server s;
  s.Start(&config);
  GTLS_TicketKey key{};
  std::memset(key.name, 1, sizeof key.name);
  std::memset(key.key, 2, sizeof key.key);
  const int64_t now = static_cast<int64_t>(std::time(nullptr));
  key.not_before = now - 10;
  key.not_after = now + 3600;

  // Refused, each for a reason found at a different depth.
  GHSRV_Limits bad = s.config.limits;
  bad.output_max_bytes = SIZE_MAX;
  EXPECT_EQ(ghsrv_server_reload_settings(
                s.server, &bad, nullptr, nullptr, nullptr),
      GHSRV_ERR_INVALID);
  GHSRV_Timeouts slow = s.config.timeouts;
  slow.revocation_fetch_ms = 1000u * 3600;
  EXPECT_EQ(ghsrv_server_reload_settings(
                s.server, nullptr, &slow, nullptr, nullptr),
      GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_server_reload_tls(s.server, s.listener, nullptr),
      GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_server_reload_tls(s.server, nullptr, &next.settings),
      GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_server_rotate_ticket_key(s.server, s.listener, nullptr, now),
      GHSRV_ERR_INVALID);
  {
    const Readings refused = Read(s.server);
    COUNTER_READS("reloads_refused.settings", refused, 2);
    COUNTER_READS("reloads_refused.tls", refused, 2);
    COUNTER_READS("reloads_refused.ticket_key", refused, 1);
    COUNTER_CONTROL("reloads.settings", refused);
    COUNTER_CONTROL("reloads.tls", refused);
    COUNTER_CONTROL("reloads.ticket_key", refused);
  }
  // No server, no count: and nothing touched.
  EXPECT_EQ(ghsrv_server_reload_settings(
                nullptr, nullptr, nullptr, nullptr, nullptr),
      GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_server_reload_tls(nullptr, s.listener, &next.settings),
      GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_server_rotate_ticket_key(nullptr, s.listener, &key, now),
      GHSRV_ERR_INVALID);

  loopback::Server fresh;
  fresh.Start(&config);
  for (int i = 0; i < 3; i++) {
    EXPECT_EQ(ghsrv_server_reload_settings(fresh.server,
                  &fresh.config.limits, nullptr, nullptr, nullptr),
        GHSRV_OK);
  }
  for (int i = 0; i < 2; i++) {
    EXPECT_EQ(ghsrv_server_reload_tls(
                  fresh.server, fresh.listener, &next.settings),
        GHSRV_OK);
  }
  EXPECT_EQ(ghsrv_server_rotate_ticket_key(
                fresh.server, fresh.listener, &key, now),
      GHSRV_OK);
  {
    const Readings applied = Read(fresh.server);
    COUNTER_READS("reloads.settings", applied, 3);
    COUNTER_READS("reloads.tls", applied, 2);
    COUNTER_READS("reloads.ticket_key", applied, 1);
    COUNTER_CONTROL("reloads_refused.settings", applied);
    COUNTER_CONTROL("reloads_refused.tls", applied);
    COUNTER_CONTROL("reloads_refused.ticket_key", applied);
  }
  // Refused by the record of the listener itself, after the claim: the same
  // key again; and by a claim, of a listener that is another server's.
  EXPECT_NE(ghsrv_server_rotate_ticket_key(
                fresh.server, fresh.listener, &key, now),
      GHSRV_OK);
  EXPECT_NE(ghsrv_server_reload_tls(
                fresh.server, s.listener, &next.settings),
      GHSRV_OK);
  const Readings after = Read(fresh.server);
  COUNTER_READS("reloads_refused.ticket_key", after, 1);
  COUNTER_READS("reloads_refused.tls", after, 1);
  COUNTER_READS("reloads.ticket_key", after, 1);
}

// ---- What a peer cannot do ----------------------------------------------------------------------

// Ten thousand methods, paths, hosts and field names nobody has sent before
// make no new number, and move only the ones the same requests alike would.
TEST(Counters, NothingAPeerSendsNamesACount) {
  script_rig::Rig r;
  r.on_request = [&r](GHSRV_Request * q) {
    r.Answer(q, "");
    ghsrv_request_release(q);
  };
  r.Start();
  const auto named = [&r] {
    GHSRV_ServerStats st;
    std::memset(&st, 0, sizeof st);
    ghsrv_counts_read(&r.counted, &st.counts);
    return Named(st);
  };
  const Readings before = named();
  constexpr int kEach = 10000;
  for (int i = 0; i < kEach; i++) {
    const std::string n = std::to_string(i);
    r.Send("M" + n + " /p" + n + "?q" + n + " HTTP/1.1\r\nHost: h" + n +
        "\r\nX-" + n + ": v" + n + "\r\n\r\n");
    if (i % 100 == 99) {
      r.Run();
    }
  }
  r.Run();
  Readings after = named();
  ASSERT_EQ(after.size(), before.size());
  for (auto it = after.begin(); it != after.end();) {
    EXPECT_EQ(before.count(it->first), 1u) << it->first;
    it = it->second == 0 ? after.erase(it) : std::next(it);
  }
  EXPECT_EQ(after,
      (Readings{{"connections_by_protocol.http1", 1},
          {"requests_dispatched", kEach}, {"requests_ended.complete", kEach},
          {"responses.2xx", kEach}, {"hook_calls.request", kEach}}))
      << "[check: count-not-by-peer]";
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
