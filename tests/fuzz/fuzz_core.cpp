/**
 * @file
 *
 * The library's first fuzz harness, for the entry points that exist.
 *
 * Nothing in the library reads a peer's bytes yet, so there is no format to
 * fuzz. This harness drives what does take input: the first byte is the
 * options byte every harness in the suite starts with. Its low four bits pick
 * a result code to describe - every member, the count and the values past it,
 * all of them representable in the enum - and its high four bits pick an
 * engine role and protocol from 0 to 3 each, so values outside both enums are
 * reached. The bytes after it, when there are enough, are a GHSRV_Limits and a
 * GHSRV_Timeouts, so the caps and timeouts are tried at every value. Checked:
 * each validation agrees with the rules its header states, and an engine is
 * created exactly when the role, the protocol and both settings are valid,
 * reporting the role and protocol it was given, and otherwise nothing is
 * written. The version is read back on every input. The first function that
 * reads a peer's bytes brings a harness for its format and a corpus of its
 * own.
 *
 * A failed check aborts, which libFuzzer reports as a crash with the input.
 */

#include <ghoti.io/http-server/http-server.h>

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>

namespace {

// The rules limits.h states, written out again here so that the library's
// own validation is checked against the header rather than against itself.
bool LimitsAreValid(const GHSRV_Limits & l) {
  const size_t every[] = {l.ws_max_message_bytes, l.ws_max_frame_payload,
      l.h2_max_stream_buffered_bytes, l.pha_max_buffered_bytes,
      l.linger_max_discard_bytes, l.revocation_max_bytes_in_flight,
      l.revocation_max_crl_bytes, l.revocation_max_fetches_per_loop};
  static_assert(sizeof every == sizeof l, "a GHSRV_Limits field is missing");
  for (size_t v : every) {
    if (v == 0) {
      return false;
    }
  }
  return l.ws_max_frame_payload <= l.ws_max_message_bytes &&
      l.revocation_max_crl_bytes <= l.revocation_max_bytes_in_flight;
}

// The rules timeouts.h states.
bool TimeoutsAreValid(const GHSRV_Timeouts & t) {
  const uint32_t every[] = {t.h1_head_ms, t.h1_idle_ms, t.h2_header_block_ms,
      t.h2_stream_head_ms, t.h2_idle_ms, t.h2_settings_ack_ms, t.body_stall_ms,
      t.body_min_bytes_per_second, t.body_rate_window_ms, t.body_rate_grace_ms,
      t.write_stall_ms, t.write_min_bytes_per_second, t.write_rate_window_ms,
      t.write_rate_grace_ms, t.pha_answer_ms, t.revocation_fetch_ms,
      t.revocation_url_ms, t.ws_close_ms, t.ws_ping_interval_ms, t.ws_idle_ms,
      t.linger_ms};
  static_assert(sizeof every == sizeof t, "a GHSRV_Timeouts field is missing");
  for (uint32_t v : every) {
    if (v == 0) {
      return false;
    }
  }
  return t.revocation_url_ms <= t.revocation_fetch_ms &&
      t.ws_ping_interval_ms < t.ws_idle_ms;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size) {
  const unsigned options = size > 0 ? data[0] : 0u;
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

  GHSRV_Limits limits;
  GHSRV_Timeouts timeouts;
  ghsrv_limits_default(&limits);
  ghsrv_timeouts_default(&timeouts);
  if (size >= 1 + sizeof limits + sizeof timeouts) {
    std::memcpy(&limits, data + 1, sizeof limits);
    std::memcpy(&timeouts, data + 1 + sizeof limits, sizeof timeouts);
  }
  if ((ghsrv_limits_validate(&limits) == GHSRV_OK) != LimitsAreValid(limits) ||
      (ghsrv_timeouts_validate(&timeouts) == GHSRV_OK) !=
          TimeoutsAreValid(timeouts)) {
    std::abort();
  }

  const int role = static_cast<int>((options >> 4) & 0x3u);
  const int kind = static_cast<int>((options >> 6) & 0x3u);
  const bool creatable = (role == GHSRV_ROLE_SERVER ||
                             role == GHSRV_ROLE_CLIENT) &&
      (kind == GHSRV_ENGINE_HTTP1 || kind == GHSRV_ENGINE_HTTP2) &&
      LimitsAreValid(limits) && TimeoutsAreValid(timeouts);
  GHSRV_Engine * const sentinel =
      reinterpret_cast<GHSRV_Engine *>(static_cast<uintptr_t>(0x10));
  GHSRV_Engine * engine = sentinel;
  const GHSRV_Result made = ghsrv_engine_create(static_cast<GHSRV_Role>(role),
      static_cast<GHSRV_EngineKind>(kind), &limits, &timeouts, 0, nullptr,
      &engine);
  if (creatable) {
    if (made != GHSRV_OK || engine == sentinel || engine == nullptr ||
        ghsrv_engine_role(engine) != role ||
        ghsrv_engine_kind(engine) != kind) {
      std::abort();
    }
    ghsrv_engine_destroy(engine);
  } else if (made != GHSRV_ERR_INVALID || engine != sentinel) {
    std::abort();
  }
  return 0;
}
