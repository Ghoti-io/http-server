/**
 * @file
 *
 * Feeds each file named on the command line once through
 * LLVMFuzzerTestOneInput(), the entry point a fuzz harness defines. This is
 * `make fuzz-replay`: the corpus and the seeds as a regression test, in an
 * ordinary build, with no libFuzzer and no sanitizer. A harness aborts when an
 * invariant fails, so a crash or an abort is the failure.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <cstdint>
#include <cstdio>
#include <fstream>
#include <iterator>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size);

int main(int argc, char ** argv) {
  if (argc < 2) {
    std::fprintf(stderr, "usage: replay FILE...\n");
    return 2;
  }
  for (int i = 1; i < argc; i++) {
    std::ifstream file(argv[i], std::ios::binary);
    if (!file) {
      std::fprintf(stderr, "replay: cannot open %s\n", argv[i]);
      return 2;
    }
    std::vector<uint8_t> bytes((std::istreambuf_iterator<char>(file)),
        std::istreambuf_iterator<char>());
    // An empty vector's data() may be null; libFuzzer never passes null.
    static const uint8_t none = 0;
    LLVMFuzzerTestOneInput(bytes.empty() ? &none : bytes.data(), bytes.size());
  }
  std::printf("replay: %d inputs, every invariant held\n", argc - 1);
  return 0;
}
