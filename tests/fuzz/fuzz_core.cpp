/**
 * @file
 *
 * The library's first fuzz harness, for the entry points that exist.
 *
 * Nothing in the library reads a peer's bytes yet, so there is no format to
 * fuzz. This harness drives what does take input. Every multi-byte field is
 * decoded here from fixed-width little-endian bytes, so an input means the
 * same thing on every host whatever its byte order or the width of `size_t`:
 *
 * | Offset | Size | What |
 * | --- | --- | --- |
 * | 0 | 1 | options: bits 0-3 a result code to describe (every member, the count and the values past it); bits 4-5 an engine role and bits 6-7 a protocol, 0 to 3 each, so values outside both enums are reached |
 * | 1 | 1 | flags: bit 0 passes NULL limits, bit 1 NULL timeouts; bits 2-3 choose the creation time: 0 the field below, 1 `GHSRV_TIME_MAX`, 2 one past it, 3 `UINT64_MAX` |
 * | 2 | 8 | the creation time, `now_ms` |
 * | 10 | 8 each | the fields of `GHSRV_Limits` in order, each saturated to `SIZE_MAX` |
 * | then | 4 each | the fields of `GHSRV_Timeouts` in order |
 *
 * A part the input is too short for takes its default (a time of 0, the
 * default settings). Checked: each validation agrees with the rules its header
 * states, written out again here; an engine is created exactly when the role,
 * the protocol, the time and both settings are valid (NULL settings meaning
 * the defaults), reporting the role and protocol it was given, and otherwise
 * nothing is written; a created engine refuses a time earlier than its
 * creation and keeps it otherwise; and a running server given both by a
 * reload takes them, or refuses them and keeps what it had, by the same rules.
 * The version is read back on every input.
 * The first function that reads a peer's bytes brings a harness for its
 * format and a corpus of its own.
 *
 * `make fuzz-replay` feeds the committed corpus through this harness in the
 * ordinary build as part of `make test`. A failed check aborts, which
 * libFuzzer reports as a crash with the input.
 */

#include <ghoti.io/http-server/http-server.h>

#include "sweep.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>

namespace {

// The fields of each struct in declaration order, so that the decoding below
// and the rules check every field. The size assertions fail when a field is
// added to a struct and not here.
constexpr std::array<size_t GHSRV_Limits::*, 21> kLimitFields = {
    &GHSRV_Limits::body_max_bytes,
    &GHSRV_Limits::h2_max_dispatched_streams,
    &GHSRV_Limits::ws_max_message_bytes,
    &GHSRV_Limits::ws_max_frame_payload,
    &GHSRV_Limits::ws_max_upgrade_body_bytes,
    &GHSRV_Limits::h2_max_stream_buffered_bytes,
    &GHSRV_Limits::h2_max_connection_buffered_bytes,
    &GHSRV_Limits::pha_max_buffered_bytes,
    &GHSRV_Limits::linger_max_discard_bytes,
    &GHSRV_Limits::revocation_max_bytes_in_flight,
    &GHSRV_Limits::revocation_max_crl_bytes,
    &GHSRV_Limits::revocation_max_fetches_per_loop,
    &GHSRV_Limits::h1_max_unread_body_bytes,
    &GHSRV_Limits::h1_max_drain_bytes,
    &GHSRV_Limits::output_max_bytes,
    &GHSRV_Limits::ws_stream_chunk_bytes,
    &GHSRV_Limits::ws_max_fragments,
    &GHSRV_Limits::ws_max_control_per_interval,
    &GHSRV_Limits::ws_max_expansion_ratio,
    &GHSRV_Limits::revocation_max_response_head_bytes,
    &GHSRV_Limits::early_store_max_entries,
};
static_assert(kLimitFields.size() * sizeof(size_t) == sizeof(GHSRV_Limits),
    "a GHSRV_Limits field is missing");

constexpr std::array<uint32_t GHSRV_Timeouts::*, 20> kTimeoutFields = {
    &GHSRV_Timeouts::h1_head_ms,
    &GHSRV_Timeouts::h1_idle_ms,
    &GHSRV_Timeouts::h2_header_block_ms,
    &GHSRV_Timeouts::h2_idle_ms,
    &GHSRV_Timeouts::h2_settings_ack_ms,
    &GHSRV_Timeouts::body_stall_ms,
    &GHSRV_Timeouts::body_min_bytes_per_second,
    &GHSRV_Timeouts::body_rate_window_ms,
    &GHSRV_Timeouts::body_rate_grace_ms,
    &GHSRV_Timeouts::write_stall_ms,
    &GHSRV_Timeouts::write_min_bytes_per_second,
    &GHSRV_Timeouts::write_rate_window_ms,
    &GHSRV_Timeouts::write_rate_grace_ms,
    &GHSRV_Timeouts::pha_answer_ms,
    &GHSRV_Timeouts::revocation_fetch_ms,
    &GHSRV_Timeouts::revocation_url_ms,
    &GHSRV_Timeouts::ws_close_ms,
    &GHSRV_Timeouts::ws_ping_interval_ms,
    &GHSRV_Timeouts::ws_idle_ms,
    &GHSRV_Timeouts::linger_ms,
};
static_assert(kTimeoutFields.size() * sizeof(uint32_t) ==
        sizeof(GHSRV_Timeouts),
    "a GHSRV_Timeouts field is missing");

constexpr size_t kHeader = 2 + 8;
constexpr size_t kLimitsBytes = kLimitFields.size() * 8;
constexpr size_t kTimeoutsBytes = kTimeoutFields.size() * 4;

uint64_t Le64(const uint8_t * p) {
  uint64_t v = 0;
  for (int i = 7; i >= 0; i--) {
    v = (v << 8) | p[i];
  }
  return v;
}

uint32_t Le32(const uint8_t * p) {
  return static_cast<uint32_t>(p[0]) | static_cast<uint32_t>(p[1]) << 8 |
      static_cast<uint32_t>(p[2]) << 16 | static_cast<uint32_t>(p[3]) << 24;
}

// The rules limits.h states, written out again here so that the library's
// own validation is checked against the header rather than against itself.
bool LimitsAreValid(const GHSRV_Limits & l) {
  for (auto field : kLimitFields) {
    if (l.*field == 0) {
      return false;
    }
  }
  return l.h2_max_dispatched_streams <= INT32_MAX &&
      l.h2_max_connection_buffered_bytes >= l.h2_max_stream_buffered_bytes &&
      l.h2_max_connection_buffered_bytes >= 65535 &&
      l.ws_max_frame_payload <= l.ws_max_message_bytes &&
      l.ws_max_fragments <= UINT32_MAX &&
      l.ws_max_control_per_interval <= UINT32_MAX &&
      l.ws_stream_chunk_bytes >= 4 &&
      l.output_max_bytes <= SIZE_MAX / 4 &&
      l.revocation_max_crl_bytes <= l.revocation_max_bytes_in_flight &&
      l.revocation_max_response_head_bytes >= 1024 &&
      l.revocation_max_response_head_bytes <= 65536 &&
      l.early_store_max_entries <= (size_t{1} << 24);
}

// The rules timeouts.h states, in 64 bits as it says.
bool TimeoutsAreValid(const GHSRV_Timeouts & t) {
  for (auto field : kTimeoutFields) {
    if (t.*field == 0) {
      return false;
    }
  }
  return t.revocation_url_ms <= t.revocation_fetch_ms &&
      uint64_t{t.ws_idle_ms} >= 2 * uint64_t{t.ws_ping_interval_ms} &&
      uint64_t{t.body_min_bytes_per_second} * t.body_rate_window_ms >= 1000 &&
      uint64_t{t.write_min_bytes_per_second} * t.write_rate_window_ms >= 1000;
}

// A server takes the settings exactly when each is valid and a fetch fits
// inside the handshake, and then has them; refused, it has what it had.
void Reload(const GHSRV_Limits * limits, const GHSRV_Timeouts * timeouts) {
  GHSRV_ServerConfig config;
  ghsrv_server_config_default(&config);
  config.handler = [](GHSRV_Request *, void *) {};
  GHSRV_Server * server = nullptr;
  const GHSRV_Result made = ghsrv_server_create(&config, &server);
  if (made == GHSRV_ERR_OOM && MemoryRefused() && server == nullptr) {
    return;
  }
  if (made != GHSRV_OK) {
    std::abort();
  }
  GHSRV_Limits had_limits;
  GHSRV_Timeouts had_timeouts;
  GNIO_Timeouts net;
  if (ghsrv_server_settings(server, &had_limits, &had_timeouts, nullptr,
          &net) != GHSRV_OK) {
    std::abort();
  }
  bool usable = (limits == nullptr || LimitsAreValid(*limits)) &&
      (timeouts == nullptr ||
          (TimeoutsAreValid(*timeouts) &&
              timeouts->revocation_fetch_ms <= net.handshake_ms));
  const GHSRV_Result result =
      ghsrv_server_reload_settings(server, limits, timeouts, nullptr, nullptr);
  if (usable && result == GHSRV_ERR_OOM && MemoryRefused()) {
    usable = false;  // Refused for want of memory: it has what it had.
  } else if (result != (usable ? GHSRV_OK : GHSRV_ERR_INVALID)) {
    std::abort();
  }
  const GHSRV_Limits * want_limits =
      usable && limits != nullptr ? limits : &had_limits;
  const GHSRV_Timeouts * want_timeouts =
      usable && timeouts != nullptr ? timeouts : &had_timeouts;
  GHSRV_Limits now_limits;
  GHSRV_Timeouts now_timeouts;
  if (ghsrv_server_settings(server, &now_limits, &now_timeouts, nullptr,
          nullptr) != GHSRV_OK ||
      std::memcmp(&now_limits, want_limits, sizeof now_limits) != 0 ||
      std::memcmp(&now_timeouts, want_timeouts, sizeof now_timeouts) != 0) {
    std::abort();
  }
  size_t held = 0;
  if (ghsrv_server_destroy(server, &held) != GHSRV_OK) {
    std::abort();
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size) {
  const unsigned options = size > 0 ? data[0] : 0u;
  const unsigned flags = size > 1 ? data[1] : 0u;
  const auto result = static_cast<GHSRV_Result>(options & 0x0fu);
  const char * text = ghsrv_result_string(result);
  if (text == nullptr || text[0] == '\0') {
    std::abort();
  }
  const bool known = result < GHSRV_RESULT_COUNT;
  if (known == (std::strcmp(text, "Unknown error") == 0)) {
    std::abort();
  }
  if (std::strcmp(ghsrv_version_string(), GHSRV_VERSION_STRING) != 0 ||
      ghsrv_version_number() != GHSRV_VERSION_NUMBER) {
    std::abort();
  }

  uint64_t now = size >= kHeader ? Le64(data + 2) : 0;
  switch ((flags >> 2) & 0x3u) {
  case 1:
    now = GHSRV_TIME_MAX;
    break;
  case 2:
    now = GHSRV_TIME_MAX + 1;
    break;
  case 3:
    now = UINT64_MAX;
    break;
  default:
    break;
  }

  GHSRV_Limits limits;
  GHSRV_Timeouts timeouts;
  ghsrv_limits_default(&limits);
  ghsrv_timeouts_default(&timeouts);
  if (size >= kHeader + kLimitsBytes) {
    for (size_t i = 0; i < kLimitFields.size(); i++) {
      const uint64_t v = Le64(data + kHeader + 8 * i);
      limits.*kLimitFields[i] =
          static_cast<size_t>(std::min<uint64_t>(v, SIZE_MAX));
    }
  }
  if (size >= kHeader + kLimitsBytes + kTimeoutsBytes) {
    for (size_t i = 0; i < kTimeoutFields.size(); i++) {
      timeouts.*kTimeoutFields[i] =
          Le32(data + kHeader + kLimitsBytes + 4 * i);
    }
  }
  // The same values, set and read back by name, make the same structs.
  GHSRV_Limits named_limits{};
  for (size_t i = 0; i < kLimitFields.size(); i++) {
    const char * name = ghsrv_limits_name(i);
    uint64_t back = 0;
    if (name == nullptr ||
        ghsrv_limits_set(&named_limits, name, limits.*kLimitFields[i]) !=
            GHSRV_OK ||
        ghsrv_limits_get(&named_limits, name, &back) != GHSRV_OK ||
        back != limits.*kLimitFields[i]) {
      std::abort();
    }
  }
  GHSRV_Timeouts named_timeouts{};
  for (size_t i = 0; i < kTimeoutFields.size(); i++) {
    const char * name = ghsrv_timeouts_name(i);
    uint64_t back = 0;
    if (name == nullptr ||
        ghsrv_timeouts_set(&named_timeouts, name,
            timeouts.*kTimeoutFields[i]) != GHSRV_OK ||
        ghsrv_timeouts_get(&named_timeouts, name, &back) != GHSRV_OK ||
        back != timeouts.*kTimeoutFields[i]) {
      std::abort();
    }
  }
  if (std::memcmp(&named_limits, &limits, sizeof limits) != 0 ||
      std::memcmp(&named_timeouts, &timeouts, sizeof timeouts) != 0) {
    std::abort();
  }
  // A name taken from the input itself: refused unless it is a field's.
  char typed[40] = {0};
  if (size > 2) {
    std::memcpy(typed, data + 2, std::min(size - 2, sizeof typed - 1));
  }
  uint64_t ignored = 0;
  bool is_field = false;
  for (size_t i = 0; i < ghsrv_limits_count(); i++) {
    is_field = is_field || std::strcmp(typed, ghsrv_limits_name(i)) == 0;
  }
  if ((ghsrv_limits_get(&limits, typed, &ignored) == GHSRV_OK) != is_field) {
    std::abort();
  }
  if ((ghsrv_limits_validate(&limits) == GHSRV_OK) != LimitsAreValid(limits) ||
      (ghsrv_timeouts_validate(&timeouts) == GHSRV_OK) !=
          TimeoutsAreValid(timeouts)) {
    std::abort();
  }
  const bool null_limits = (flags & 0x1u) != 0;
  const bool null_timeouts = (flags & 0x2u) != 0;
  Reload(null_limits ? nullptr : &limits, null_timeouts ? nullptr : &timeouts);

  const int role = static_cast<int>((options >> 4) & 0x3u);
  const int kind = static_cast<int>((options >> 6) & 0x3u);
  const bool creatable =
      (role == GHSRV_ROLE_SERVER || role == GHSRV_ROLE_CLIENT) &&
      (kind == GHSRV_ENGINE_HTTP1 || kind == GHSRV_ENGINE_HTTP2) &&
      (null_limits || LimitsAreValid(limits)) &&
      (null_timeouts || TimeoutsAreValid(timeouts)) && now <= GHSRV_TIME_MAX;
  GHSRV_Engine * const sentinel =
      reinterpret_cast<GHSRV_Engine *>(static_cast<uintptr_t>(0x10));
  GHSRV_Engine * engine = sentinel;
  const GHSRV_Result made = ghsrv_engine_create(static_cast<GHSRV_Role>(role),
      static_cast<GHSRV_EngineKind>(kind), null_limits ? nullptr : &limits,
      null_timeouts ? nullptr : &timeouts, now, nullptr, &engine);
  if (creatable && made == GHSRV_ERR_OOM && MemoryRefused()) {
    if (engine != sentinel) {
      std::abort();
    }
    return 0;
  }
  if (!creatable) {
    if (made != GHSRV_ERR_INVALID || engine != sentinel) {
      std::abort();
    }
    return 0;
  }
  if (made != GHSRV_OK || engine == sentinel || engine == nullptr ||
      ghsrv_engine_role(engine) != role || ghsrv_engine_kind(engine) != kind) {
    std::abort();
  }
  // The creation time is kept: an earlier time is refused, and the same time
  // is not. Consuming nothing is true of any engine at any time.
  if (now > 0 && ghsrv_engine_output_consume(engine, now - 1, 0) !=
          GHSRV_ERR_INVALID) {
    std::abort();
  }
  if (ghsrv_engine_output_consume(engine, now, 0) != GHSRV_OK) {
    std::abort();
  }
  ghsrv_engine_destroy(engine);
  return 0;
}
