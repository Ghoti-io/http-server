/**
 * @file
 *
 * The allocation sweep: runs a fuzz harness over each file named on the
 * command line once for every allocation the C code makes during it, with that
 * allocation refused, and once more with it and every later one refused, as
 * when memory has run out. This is `make check-alloc-sweep`.
 *
 * It is the process's malloc() that refuses, so everything under the harness
 * is swept: the library, the libraries it calls, and whatever allocator the
 * harness puts between. C++'s operator new is kept apart, so the harness's own
 * containers never fail, and sweep.h lets it set its own C work apart. The
 * target takes every harness there is, so one added later is swept too.
 *
 * In every run the harness's invariants hold (it aborts on one that does not),
 * nothing the C code allocated is left when the harness returns, and no freed
 * block is written to: a freed block is filled and kept, not reused, until the
 * run ends. Each run is a process of its own, so that one that crashes is
 * reported and the rest still run. The control is that each file first runs
 * with nothing refused, to the same rules.
 *
 *     sweep [--jobs N] [--limit K] [--at K [--sticky]] FILE...
 *
 * --at runs one refusal and prints where it was, for looking into a report.
 * --limit sweeps the first K allocations of each file only.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "sweep.h"

#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <execinfo.h>
#include <fstream>
#include <iterator>
#include <malloc.h>
#include <new>
#include <string>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size);

extern "C" {
void * __libc_malloc(size_t n);
void * __libc_calloc(size_t k, size_t n);
void * __libc_memalign(size_t align, size_t n);
void __libc_free(void * p);
}

namespace {

constexpr unsigned char kFresh = 0x5A;
constexpr unsigned char kFreed = 0xA5;

// The harnesses run on one thread, so none of this is locked.
bool g_on = false;      // Counting, refusing and keeping freed blocks.
long g_seen = 0;        // Allocations asked for in this run.
long g_at = -1;         // The one to refuse, from 0; -1 for none.
bool g_sticky = false;  // And every later one.
int g_paused = 0;       // The harness is at its own work: nothing is refused.
bool g_trace = false;   // Print where it was.
bool g_refused = false;
long g_live = 0;        // Blocks made and not freed in this run.

struct Kept {
  unsigned char * p;
  size_t n;
};
Kept * g_kept = nullptr;
size_t g_kept_count = 0;
size_t g_kept_room = 0;

bool Refuse() {
  if (g_paused != 0) {
    return false;
  }
  long n = g_seen++;
  if (g_at < 0 || n < g_at || (n > g_at && !g_sticky)) {
    return false;
  }
  if (g_trace && !g_refused) {
    g_on = false;
    void * frames[32];
    backtrace_symbols_fd(frames, backtrace(frames, 32), 2);
    g_on = true;
  }
  g_refused = true;
  errno = ENOMEM;
  return true;
}

void Keep(unsigned char * p) {
  size_t n = malloc_usable_size(p);
  std::memset(p, kFreed, n);
  if (g_kept_count == g_kept_room) {
    size_t room = g_kept_room == 0 ? 4096 : g_kept_room * 2;
    Kept * more = static_cast<Kept *>(__libc_malloc(room * sizeof(Kept)));
    if (more == nullptr) {
      std::abort();
    }
    if (g_kept_count != 0) {
      std::memcpy(more, g_kept, g_kept_count * sizeof(Kept));
    }
    g_kept = more;
    g_kept_room = room;
  }
  g_kept[g_kept_count++] = Kept{p, n};
}

size_t Damaged() {
  size_t damaged = 0;
  for (size_t i = 0; i < g_kept_count; i++) {
    for (size_t j = 0; j < g_kept[i].n; j++) {
      if (g_kept[i].p[j] != kFreed) {
        damaged++;
        break;
      }
    }
  }
  return damaged;
}

} // namespace

extern "C" {

void sweep_pause(int by) {
  g_paused += by;
}

int sweep_memory_refused(void) {
  return g_refused ? 1 : 0;
}

void * malloc(size_t n) noexcept {
  if (g_on && Refuse()) {
    return nullptr;
  }
  void * p = __libc_malloc(n);
  if (g_on && p != nullptr) {
    g_live++;
    std::memset(p, kFresh, malloc_usable_size(p));
  }
  return p;
}

void * calloc(size_t k, size_t n) noexcept {
  if (g_on && Refuse()) {
    return nullptr;
  }
  void * p = __libc_calloc(k, n);
  if (g_on && p != nullptr) {
    g_live++;
  }
  return p;
}

void free(void * p) noexcept {
  if (p == nullptr) {
    return;
  }
  if (!g_on) {
    __libc_free(p);
    return;
  }
  g_live--;
  Keep(static_cast<unsigned char *>(p));
}

// Always a new block, and the old one freed, so that a pointer kept into the
// old one is found out.
void * realloc(void * p, size_t n) noexcept {
  if (p == nullptr) {
    return malloc(n);
  }
  if (n == 0) {
    free(p);
    return nullptr;
  }
  void * q = malloc(n);
  if (q == nullptr) {
    return nullptr;
  }
  size_t old = malloc_usable_size(p);
  std::memcpy(q, p, old < n ? old : n);
  free(p);
  return q;
}

int posix_memalign(void ** out, size_t align, size_t n) noexcept {
  if (g_on && Refuse()) {
    return ENOMEM;
  }
  void * p = __libc_memalign(align, n);
  if (p == nullptr) {
    return ENOMEM;
  }
  if (g_on) {
    g_live++;
  }
  *out = p;
  return 0;
}

void * aligned_alloc(size_t align, size_t n) noexcept {
  void * p = nullptr;
  return posix_memalign(&p, align, n) == 0 ? p : nullptr;
}

} // extern "C"

void * operator new(size_t n) {
  void * p = __libc_malloc(n != 0 ? n : 1);
  if (p == nullptr) {
    std::abort();
  }
  return p;
}
void * operator new[](size_t n) {
  return operator new(n);
}
void * operator new(size_t n, const std::nothrow_t &) noexcept {
  return operator new(n);
}
void * operator new[](size_t n, const std::nothrow_t &) noexcept {
  return operator new(n);
}
void operator delete(void * p) noexcept {
  __libc_free(p);
}
void operator delete[](void * p) noexcept {
  __libc_free(p);
}
void operator delete(void * p, size_t) noexcept {
  __libc_free(p);
}
void operator delete[](void * p, size_t) noexcept {
  __libc_free(p);
}

namespace {

// How a run in a process of its own ended.
constexpr int kHeld = 0;       // The refusal came, and every rule held.
constexpr int kNotReached = 3; // The harness returned before that allocation.
constexpr int kLeft = 4;
constexpr int kDamaged = 5;

struct Tally {
  long files;
  long refusals;
  long failures;
};

int Run(const std::vector<uint8_t> & bytes, long at, bool sticky) {
  static const uint8_t none = 0;
  g_seen = 0;
  g_live = 0;
  g_refused = false;
  g_paused = 0;
  g_at = at;
  g_sticky = sticky;
  g_on = true;
  LLVMFuzzerTestOneInput(bytes.empty() ? &none : bytes.data(), bytes.size());
  g_on = false;
  if (g_live != 0) {
    std::fprintf(stderr, "sweep: %ld blocks left allocated\n", g_live);
    return kLeft;
  }
  if (Damaged() != 0) {
    std::fprintf(stderr, "sweep: a freed block was written to\n");
    return kDamaged;
  }
  return at < 0 || g_refused ? kHeld : kNotReached;
}

// Runs one refusal in a child and says how it ended: a value above, or minus
// the signal that ended it.
int Child(const std::vector<uint8_t> & bytes, long at, bool sticky) {
  std::fflush(nullptr);
  pid_t pid = fork();
  if (pid < 0) {
    std::perror("sweep: fork");
    std::exit(2);
  }
  if (pid == 0) {
    alarm(60);
    _exit(Run(bytes, at, sticky));
  }
  int status = 0;
  while (waitpid(pid, &status, 0) < 0) {
    if (errno != EINTR) {
      std::exit(2);
    }
  }
  return WIFSIGNALED(status) ? -WTERMSIG(status) : WEXITSTATUS(status);
}

std::string How(int end) {
  if (end < 0) {
    return std::string("ended by ") + strsignal(-end);
  }
  return end == kLeft ? "memory left allocated"
      : end == kDamaged
      ? "a write to freed memory"
      : "exit " + std::to_string(end);
}

void Sweep(const char * name, long limit, Tally * tally) {
  std::ifstream file(name, std::ios::binary);
  if (!file) {
    std::fprintf(stderr, "sweep: cannot open %s\n", name);
    tally->failures++;
    return;
  }
  std::vector<uint8_t> bytes((std::istreambuf_iterator<char>(file)),
      std::istreambuf_iterator<char>());
  static const uint8_t none = 0;
  // Whatever a harness makes once and keeps is made before anything counts.
  LLVMFuzzerTestOneInput(bytes.empty() ? &none : bytes.data(), bytes.size());
  tally->files++;
  int end = Child(bytes, -1, false);
  if (end != kHeld) {
    std::fprintf(stderr, "sweep: %s with nothing refused: %s\n", name, How(end).c_str());
    tally->failures++;
    return;
  }
  for (int sticky = 0; sticky < 2; sticky++) {
    for (long at = 0; at < limit; at++) {
      end = Child(bytes, at, sticky != 0);
      if (end == kNotReached) {
        break;
      }
      tally->refusals++;
      if (end != kHeld) {
        tally->failures++;
        if (tally->failures <= 5) {
          std::fprintf(stderr, "sweep: %s --at %ld%s: %s\n", name, at,
              sticky ? " --sticky" : "", How(end).c_str());
        }
      }
    }
  }
}

} // namespace

int main(int argc, char ** argv) {
  long jobs = 1;
  long limit = 1000000;
  long at = -1;
  bool sticky = false;
  std::vector<const char *> files;
  for (int i = 1; i < argc; i++) {
    std::string a = argv[i];
    if (a == "--sticky") {
      sticky = true;
    }
    else if ((a == "--jobs" || a == "--limit" || a == "--at") && i + 1 < argc) {
      long v = std::strtol(argv[++i], nullptr, 10);
      (a == "--jobs" ? jobs : a == "--limit" ? limit : at) = v;
    }
    else {
      files.push_back(argv[i]);
    }
  }
  if (files.empty() || jobs < 1) {
    std::fprintf(stderr, "usage: sweep [--jobs N] [--limit K] [--at K [--sticky]] FILE...\n");
    return 2;
  }
  if (at >= 0) {
    std::ifstream file(files[0], std::ios::binary);
    std::vector<uint8_t> bytes((std::istreambuf_iterator<char>(file)),
        std::istreambuf_iterator<char>());
    static const uint8_t none = 0;
    LLVMFuzzerTestOneInput(bytes.empty() ? &none : bytes.data(), bytes.size());
    g_trace = true;
    return Run(bytes, at, sticky);
  }
  int pipes[2];
  if (pipe(pipes) != 0) {
    std::perror("sweep: pipe");
    return 2;
  }
  std::fflush(nullptr);
  for (long j = 0; j < jobs; j++) {
    pid_t pid = fork();
    if (pid < 0) {
      std::perror("sweep: fork");
      return 2;
    }
    if (pid == 0) {
      Tally t{0, 0, 0};
      for (size_t i = static_cast<size_t>(j); i < files.size(); i += static_cast<size_t>(jobs)) {
        Sweep(files[i], limit, &t);
      }
      _exit(write(pipes[1], &t, sizeof t) == static_cast<ssize_t>(sizeof t) ? 0 : 2);
    }
  }
  close(pipes[1]);
  Tally all{0, 0, 0};
  Tally t;
  while (read(pipes[0], &t, sizeof t) == static_cast<ssize_t>(sizeof t)) {
    all.files += t.files;
    all.refusals += t.refusals;
    all.failures += t.failures;
  }
  while (wait(nullptr) > 0) {
  }
  if (all.files != static_cast<long>(files.size())) {
    std::fprintf(stderr, "sweep: %ld of %zu files were swept\n", all.files, files.size());
    return 1;
  }
  if (all.refusals == 0) {
    // Not every harness's code allocates, and the caller says which do not.
    std::printf("sweep: %ld files, no allocation\n", all.files);
    return 3;
  }
  std::printf("sweep: %ld files, %ld refusals, %ld failures\n", all.files, all.refusals,
      all.failures);
  return all.failures == 0 ? 0 : 1;
}
