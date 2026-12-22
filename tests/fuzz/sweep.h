/**
 * @file
 *
 * What a fuzz harness and the allocation sweep (sweep_main.cpp) say to each
 * other. A harness asks whether an allocation was refused in this run: a call
 * that then reports so has done right, and an invariant that compares two runs
 * holds only when none was. It wraps what is its own, the peer it plays and
 * the clock and the wire it plays on, in a SweepPause, so that the refusals
 * fall on what is being tested. Anywhere else, in a campaign or a replay,
 * nothing is refused and a pause does nothing.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#ifndef GHSRV_TESTS_FUZZ_SWEEP_H
#define GHSRV_TESTS_FUZZ_SWEEP_H

extern "C" __attribute__((weak)) int sweep_memory_refused(void);
extern "C" __attribute__((weak)) void sweep_pause(int by);

inline bool MemoryRefused() {
  return sweep_memory_refused != nullptr && sweep_memory_refused() != 0;
}

struct SweepPause {
  SweepPause() {
    if (sweep_pause != nullptr) {
      sweep_pause(1);
    }
  }
  ~SweepPause() {
    if (sweep_pause != nullptr) {
      sweep_pause(-1);
    }
  }
  SweepPause(const SweepPause &) = delete;
  SweepPause & operator=(const SweepPause &) = delete;
};

#endif // GHSRV_TESTS_FUZZ_SWEEP_H
