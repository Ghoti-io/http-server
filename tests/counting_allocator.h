/**
 * @file
 *
 * An allocator for the tests that counts allocations and frees and refuses
 * the one numbered `fail_at` (counted from zero over every allocation made
 * through it), once, on whichever thread makes it.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#ifndef GHSRV_TESTS_COUNTING_ALLOCATOR_H
#define GHSRV_TESTS_COUNTING_ALLOCATOR_H

#include <ghoti.io/http-server/allocator.h>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <map>
#include <mutex>
#include <vector>

namespace counting_allocator {

// Every block carries its size in a header, so that a free can poison it.
// A freed block is filled with kPoison and kept (quarantined) until the
// allocator is destroyed, never handed out again: a read through a dangling
// pointer finds the poison, a pointer made of it faults at once, and the
// memory cannot be reused under the reader to hide the defect.
// A realloc of a block is one allocation and one free, so it is counted, and
// can be refused, like any other.
constexpr unsigned char kPoison = 0xA5;

struct Counting {
  GHSRV_Allocator allocator;
  std::atomic<size_t> allocations{0};
  std::atomic<size_t> frees{0};
  std::atomic<long> fail_at{-1};
  // The next allocation of exactly this many bytes is refused; 0 for none.
  std::atomic<size_t> fail_size{0};
  // With sticky set, the refusal at `fail_at` is not the only one: every
  // allocation after it is refused too, as when memory has run out.
  std::atomic<bool> sticky{false};
  // The bytes held now, freed blocks not counted.
  std::atomic<size_t> in_use{0};
  // The most in_use has been.
  std::atomic<size_t> peak{0};

  // How many blocks of exactly @p n bytes are held now.
  size_t LiveOfSize(size_t n) {
    std::lock_guard<std::mutex> hold(lock);
    auto it = live_sizes.find(n);
    return it == live_sizes.end() ? 0 : it->second;
  }

  static constexpr size_t kHeader = alignof(std::max_align_t) > 16
      ? alignof(std::max_align_t)
      : 16;

  Counting() {
    allocator.malloc_fn = [](void * u, size_t n) -> void * {
      return static_cast<Counting *>(u)->Allocate(n, false);
    };
    allocator.calloc_fn = [](void * u, size_t n, size_t size) -> void * {
      if (size != 0 && n > SIZE_MAX / size) {
        return nullptr;
      }
      return static_cast<Counting *>(u)->Allocate(n * size, true);
    };
    allocator.realloc_fn = [](void * u, void * p, size_t n) -> void * {
      Counting * c = static_cast<Counting *>(u);
      if (p == nullptr) {
        return c->Allocate(n, false);
      }
      void * q = c->Allocate(n, false);
      if (q == nullptr) {
        return nullptr; // the old block is untouched, as realloc leaves it
      }
      size_t old = SizeOf(p);
      std::memcpy(q, p, old < n ? old : n);
      c->Free(p);
      return q;
    };
    allocator.free_fn = [](void * u, void * p) {
      static_cast<Counting *>(u)->Free(p);
    };
    allocator.ctx = this;
  }

  ~Counting() {
    std::lock_guard<std::mutex> hold(lock);
    for (void * b : quarantine) {
      std::free(b);
    }
  }

  Counting(const Counting &) = delete;
  Counting & operator=(const Counting &) = delete;

  bool Refuse() {
    long at = fail_at.load();
    if (at >= 0 && static_cast<long>(allocations.load()) >= at) {
      if (!sticky.load()) {
        fail_at = -1;
      }
      return true;
    }
    return false;
  }

  // Freed blocks that were written to afterwards.
  size_t Damaged() {
    std::lock_guard<std::mutex> hold(lock);
    size_t damaged = 0;
    for (void * b : quarantine) {
      size_t n;
      std::memcpy(&n, b, sizeof n);
      const unsigned char * p = static_cast<unsigned char *>(b) + kHeader;
      for (size_t i = 0; i < n; i++) {
        if (p[i] != kPoison) {
          damaged++;
          break;
        }
      }
    }
    return damaged;
  }

  static size_t SizeOf(void * p) {
    size_t n;
    std::memcpy(&n, static_cast<unsigned char *>(p) - kHeader, sizeof n);
    return n;
  }

private:
  void * Allocate(size_t n, bool zero) {
    if (Refuse()) {
      return nullptr;
    }
    size_t wanted = n;
    if (n != 0 && fail_size.compare_exchange_strong(wanted, 0)) {
      return nullptr;
    }
    if (n > SIZE_MAX - kHeader) {
      return nullptr;
    }
    unsigned char * b = static_cast<unsigned char *>(std::malloc(kHeader + n));
    if (b == nullptr) {
      return nullptr;
    }
    allocations++;
    in_use += n;
    if (in_use > peak) {
      peak = in_use.load();
    }
    {
      std::lock_guard<std::mutex> hold(lock);
      live_sizes[n]++;
    }
    std::memcpy(b, &n, sizeof n);
    // Fresh memory is not zero unless asked for, so nothing relies on it.
    std::memset(b + kHeader, zero ? 0 : 0x5A, n);
    return b + kHeader;
  }

  void Free(void * p) {
    if (p == nullptr) {
      return;
    }
    size_t n = SizeOf(p);
    frees++;
    in_use -= n;
    std::memset(p, kPoison, n);
    unsigned char * b = static_cast<unsigned char *>(p) - kHeader;
    std::lock_guard<std::mutex> hold(lock);
    if (--live_sizes[n] == 0) {
      live_sizes.erase(n);
    }
    quarantine.push_back(b);
  }

  std::mutex lock;
  std::map<size_t, size_t> live_sizes;
  std::vector<void *> quarantine;
};

} // namespace counting_allocator

#endif // GHSRV_TESTS_COUNTING_ALLOCATOR_H
