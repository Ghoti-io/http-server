/**
 * @file
 *
 * The library's first fuzz harness, for the entry points that exist.
 *
 * Nothing in the library reads input yet, so there is no format to fuzz. This
 * harness keeps the fuzz build and its run wired up until there is: the first
 * byte is the options byte every harness in the suite starts with, and here
 * its low four bits pick a result code to describe - every member, the count
 * and the values past it, all of them representable in the enum - and the
 * version is read back on every input. The first function that reads input
 * brings a harness for its format and a corpus of its own; this one then goes.
 *
 * A failed check aborts, which libFuzzer reports as a crash with the input.
 */

#include <ghoti.io/http-server/http-server.h>

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>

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
  return 0;
}
