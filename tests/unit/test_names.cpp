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
 * The names of what a report says: one for each value, the counts' own word
 * where the server counts the same thing, and a word for what is none.
 */

#include <gtest/gtest.h>

#include <ghoti.io/http-server/http-server.h>

#include <functional>
#include <set>
#include <string>
#include <vector>

namespace {

// The names of the counts under @p group, in the counts' order, which is the
// enumeration's.
std::vector<std::string> CountsOf(const std::string & group) {
  struct Seen {
    std::string prefix;
    std::vector<std::string> names;
  } seen{group + ".", {}};
  GHSRV_ServerConfig config;
  ghsrv_server_config_default(&config);
  config.handler = [](GHSRV_Request *, void *) {};
  GHSRV_Server * server = nullptr;
  EXPECT_EQ(ghsrv_server_create(&config, &server), GHSRV_OK);
  EXPECT_EQ(ghsrv_stats_visit(server,
                [](void * u, const char * name, uint64_t, GHSRV_StatKind) {
                  Seen * s = static_cast<Seen *>(u);
                  const std::string n = name;
                  if (n.rfind(s->prefix, 0) == 0) {
                    s->names.push_back(n.substr(s->prefix.size()));
                  }
                },
                &seen),
      GHSRV_OK);
  EXPECT_EQ(ghsrv_server_destroy(server, nullptr), GHSRV_OK);
  return seen.names;
}

// The names of 1 and up, to the first value that has none.
template <class E>
std::vector<std::string> NamesOf(const char * (*name)(E), int from = 1) {
  std::vector<std::string> all;
  for (int i = from; std::string(name(static_cast<E>(i))) != "unknown"; i++) {
    all.push_back(name(static_cast<E>(i)));
  }
  return all;
}

using Names = std::vector<std::string>;

} // namespace

// What the server counts under a name, a report's reader finds under the same.
TEST(Names, AreTheCountsOwn) {
  EXPECT_EQ(NamesOf(ghsrv_refusal_cause_name), CountsOf("refusals"))
      << "[check: name-refusal]";
  EXPECT_EQ(NamesOf(ghsrv_timeout_kind_name), CountsOf("timeouts"))
      << "[check: name-timeout]";
  EXPECT_EQ(NamesOf(ghsrv_served_protocol_name),
      CountsOf("connections_by_protocol"))
      << "[check: name-protocol]";
  EXPECT_EQ(NamesOf(ghsrv_reload_kind_name), CountsOf("reloads"))
      << "[check: name-reload]";
  // The one outcome the server does not count here: it is under `refusals`.
  Names outcomes = NamesOf(ghsrv_request_outcome_name);
  ASSERT_EQ(outcomes.size(), 8u);
  EXPECT_EQ(outcomes[GHSRV_REQUEST_ENGINE_ANSWERED - 1], "engine_answered");
  outcomes.erase(outcomes.begin() + GHSRV_REQUEST_ENGINE_ANSWERED - 1);
  EXPECT_EQ(outcomes, CountsOf("requests_ended")) << "[check: name-outcome]";
}

TEST(Names, OfEveryOtherValue) {
  EXPECT_EQ(NamesOf(ghsrv_cancel_cause_name, 0),
      (Names{"none", "peer_reset", "connection_lost", "timeout",
          "drain_deadline", "codec_error", "engine_failure", "refused",
          "http_1_1_required"}))
      << "[check: name-cancel]";
  EXPECT_EQ(NamesOf(ghsrv_connection_cause_name, 0),
      (Names{"none", "timeout", "limit", "codec_error", "peer_reset",
          "peer_closed", "goaway_received", "drain", "stopped_at_deadline",
          "renegotiation", "internal", "refused", "out_of_memory",
          "application"}))
      << "[check: name-connection]";
  EXPECT_EQ(NamesOf(ghsrv_event_kind_name),
      (Names{"listener_failed", "accept_backoff", "listener_closed",
          "stop_begun", "drain_deadline", "reloaded", "internal_error"}))
      << "[check: name-event]";
  EXPECT_EQ(NamesOf(ghsrv_internal_error_place_name),
      (Names{"http1", "http2", "connection", "accept"}))
      << "[check: name-place]";
  EXPECT_EQ(NamesOf(ghsrv_http_version_name),
      (Names{"HTTP/1.0", "HTTP/1.1", "HTTP/2"}))
      << "[check: name-version]";
  EXPECT_EQ(NamesOf(ghsrv_method_kind_name),
      (Names{"GET", "HEAD", "POST", "PUT", "DELETE", "CONNECT", "OPTIONS",
          "TRACE", "PATCH", "OTHER"}))
      << "[check: name-method]";
}

// A cap that is a setting's goes by the setting's name.
TEST(Names, OfTheLimits) {
  EXPECT_STREQ(ghsrv_limit_kind_name(GHSRV_LIMIT_NONE), "none");
  EXPECT_STREQ(
      ghsrv_limit_kind_name(GHSRV_LIMIT_BODY_MAX_BYTES), "body_max_bytes")
      << "[check: name-limit]";
  EXPECT_STREQ(ghsrv_limit_kind_name(GHSRV_LIMIT_PHA_MAX_BUFFERED_BYTES),
      "pha_max_buffered_bytes");
  const size_t settings = ghsrv_limits_count();
  for (size_t i = 0; i < settings; i++) {
    EXPECT_STREQ(ghsrv_limit_kind_name(static_cast<GHSRV_LimitKind>(i + 1)),
        ghsrv_limits_name(i));
  }
  EXPECT_STREQ(
      ghsrv_limit_kind_name(static_cast<GHSRV_LimitKind>(settings + 1)),
      "unknown")
      << "[check: name-limit-past]";
  EXPECT_EQ(NamesOf(ghsrv_limit_kind_name, GHSRV_LIMIT_METHOD),
      (Names{"method", "target", "field_section", "chunk_line",
          "trailer_section", "h2_calm", "ws_size", "ws_calm"}))
      << "[check: name-limit-fixed]";
}

// The 0 of a field that does not apply, and a value from nowhere.
TEST(Names, OfNothingAndOfNonsense) {
  EXPECT_STREQ(
      ghsrv_refusal_cause_name(static_cast<GHSRV_RefusalCause>(0)), "none")
      << "[check: name-none]";
  EXPECT_STREQ(
      ghsrv_timeout_kind_name(static_cast<GHSRV_TimeoutKind>(0)), "none");
  EXPECT_STREQ(
      ghsrv_reload_kind_name(static_cast<GHSRV_ReloadKind>(0)), "none");
  EXPECT_STREQ(ghsrv_internal_error_place_name(
                   static_cast<GHSRV_InternalErrorPlace>(0)),
      "none");
  EXPECT_STREQ(ghsrv_served_protocol_name(GHSRV_SERVED_NONE), "none");
  EXPECT_STREQ(ghsrv_http_version_name(GHSRV_VERSION_UNKNOWN), "unknown");
  EXPECT_STREQ(ghsrv_method_kind_name(GHSRV_METHOD_UNKNOWN), "unknown");
  EXPECT_STREQ(ghsrv_request_outcome_name(
                   static_cast<GHSRV_RequestOutcome>(0)),
      "unknown");
  for (const int nonsense : {-1, 99, 999, 2000}) {
    SCOPED_TRACE(nonsense);
    EXPECT_STREQ(ghsrv_refusal_cause_name(
                     static_cast<GHSRV_RefusalCause>(nonsense)),
        "unknown");
    EXPECT_STREQ(
        ghsrv_limit_kind_name(static_cast<GHSRV_LimitKind>(nonsense)),
        "unknown")
        << "[check: name-limit-nonsense]";
  }
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
