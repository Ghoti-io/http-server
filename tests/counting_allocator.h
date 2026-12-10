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
#include <cstdlib>

namespace counting_allocator {

struct Counting {
  GHSRV_Allocator allocator;
  std::atomic<size_t> allocations{0};
  std::atomic<size_t> frees{0};
  std::atomic<long> fail_at{-1};

  Counting() {
    allocator.malloc_fn = [](void * u, size_t n) -> void * {
      Counting * c = static_cast<Counting *>(u);
      if (c->Refuse()) {
        return nullptr;
      }
      c->allocations++;
      return std::malloc(n == 0 ? 1 : n);
    };
    allocator.calloc_fn = [](void * u, size_t n, size_t size) -> void * {
      Counting * c = static_cast<Counting *>(u);
      if (c->Refuse()) {
        return nullptr;
      }
      c->allocations++;
      return std::calloc(n == 0 ? 1 : n, size == 0 ? 1 : size);
    };
    allocator.realloc_fn = [](void * u, void * p, size_t n) -> void * {
      Counting * c = static_cast<Counting *>(u);
      if (c->Refuse()) {
        return nullptr;
      }
      if (p == nullptr) {
        c->allocations++;
      }
      return std::realloc(p, n == 0 ? 1 : n);
    };
    allocator.free_fn = [](void * u, void * p) {
      if (p != nullptr) {
        static_cast<Counting *>(u)->frees++;
        std::free(p);
      }
    };
    allocator.ctx = this;
  }

  bool Refuse() {
    long at = fail_at.load();
    if (at >= 0 && static_cast<long>(allocations.load()) == at) {
      fail_at = -1;
      return true;
    }
    return false;
  }
};

} // namespace counting_allocator

#endif // GHSRV_TESTS_COUNTING_ALLOCATOR_H
