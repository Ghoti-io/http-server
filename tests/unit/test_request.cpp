/**
 * @file
 *
 * The request object's references: counted, atomic, refused rather than
 * wrapped at the top, and freed exactly once, by the last release.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include <ghoti.io/http-server/http-server.h>

#include "../../src/request/request_internal.h"

#include <atomic>
#include <cstdint>
#include <cstdlib>
#include <thread>
#include <vector>

namespace {

// Counts allocations and frees; atomic, because the last release can happen
// on any thread.
struct Counting {
  GHSRV_Allocator allocator;
  std::atomic<size_t> allocations{0};
  std::atomic<size_t> frees{0};
};

void * CountingMalloc(void * ctx, size_t size) {
  static_cast<Counting *>(ctx)->allocations++;
  return std::malloc(size == 0 ? 1 : size);
}

void * CountingCalloc(void * ctx, size_t n, size_t size) {
  static_cast<Counting *>(ctx)->allocations++;
  return std::calloc(n == 0 ? 1 : n, size == 0 ? 1 : size);
}

void * CountingRealloc(void * ctx, void * p, size_t size) {
  if (p == nullptr) {
    static_cast<Counting *>(ctx)->allocations++;
  }
  return std::realloc(p, size == 0 ? 1 : size);
}

void CountingFree(void * ctx, void * p) {
  if (p != nullptr) {
    static_cast<Counting *>(ctx)->frees++;
  }
  std::free(p);
}

void MakeCounting(Counting * c) {
  c->allocator.ctx = c;
  c->allocator.malloc_fn = CountingMalloc;
  c->allocator.calloc_fn = CountingCalloc;
  c->allocator.realloc_fn = CountingRealloc;
  c->allocator.free_fn = CountingFree;
}

// The application's references, without the library's two flag bits.
size_t Refs(GHSRV_Request * r) {
  return gcu_atomic_size_load(&r->refs) / GHSRV_REF_ONE;
}

}  // namespace

TEST(Request, RetainRefusesNull) {
  EXPECT_EQ(ghsrv_request_retain(nullptr), GHSRV_ERR_INVALID);
}

TEST(Request, ReleaseIgnoresNull) {
  ghsrv_request_release(nullptr);
}

TEST(Request, NewRefusesANullOutput) {
  EXPECT_EQ(ghsrv_request_new(nullptr, nullptr), GHSRV_ERR_INVALID);
}

// A new request holds one reference; each retain adds one, each release
// gives one back, and only the last release frees it.
TEST(Request, TheLastReleaseFreesItAndNoOtherDoes) {
  Counting c;
  MakeCounting(&c);
  GHSRV_Request * r = nullptr;
  ASSERT_EQ(ghsrv_request_new(&c.allocator, &r), GHSRV_OK);
  ASSERT_EQ(c.allocations.load(), 1u);
  EXPECT_EQ(Refs(r), 1u);
  EXPECT_EQ(ghsrv_request_retain(r), GHSRV_OK);
  EXPECT_EQ(ghsrv_request_retain(r), GHSRV_OK);
  EXPECT_EQ(Refs(r), 3u);
  ghsrv_request_release(r);
  ghsrv_request_release(r);
  EXPECT_EQ(Refs(r), 1u);
  EXPECT_EQ(c.frees.load(), 0u);
  ghsrv_request_release(r);
  EXPECT_EQ(c.frees.load(), 1u);
}

// At the top the count is refused, not wrapped: a wrap to zero would free the
// request under every holder.
TEST(Request, RetainAtTheTopIsALimitAndChangesNothing) {
  Counting c;
  MakeCounting(&c);
  GHSRV_Request * r = nullptr;
  ASSERT_EQ(ghsrv_request_new(&c.allocator, &r), GHSRV_OK);
  gcu_atomic_size_store(&r->refs, (GHSRV_REF_MAX - 1) * GHSRV_REF_ONE);
  EXPECT_EQ(ghsrv_request_retain(r), GHSRV_OK);
  EXPECT_EQ(Refs(r), GHSRV_REF_MAX);
  EXPECT_EQ(ghsrv_request_retain(r), GHSRV_ERR_LIMIT);
  EXPECT_EQ(Refs(r), GHSRV_REF_MAX);
  EXPECT_EQ(c.frees.load(), 0u);
  gcu_atomic_size_store(&r->refs, GHSRV_REF_ONE);
  ghsrv_request_release(r);
  EXPECT_EQ(c.frees.load(), 1u);
}

// Retains and releases racing on several threads lose no update: the count
// comes back to one and the final release frees the request once. A count
// kept with plain arithmetic loses updates here.
TEST(Request, ReferencesFromManyThreadsAreCountedExactly) {
  Counting c;
  MakeCounting(&c);
  GHSRV_Request * r = nullptr;
  ASSERT_EQ(ghsrv_request_new(&c.allocator, &r), GHSRV_OK);
  const int kThreads = 8;
  const int kRounds = 20000;
  std::atomic<int> refused{0};
  std::vector<std::thread> threads;
  for (int t = 0; t < kThreads; t++) {
    threads.emplace_back([&] {
      for (int i = 0; i < kRounds; i++) {
        if (ghsrv_request_retain(r) != GHSRV_OK) {
          refused++;
        }
        ghsrv_request_retain(r);
        ghsrv_request_release(r);
        ghsrv_request_release(r);
      }
    });
  }
  for (std::thread & t : threads) {
    t.join();
  }
  EXPECT_EQ(refused.load(), 0);
  EXPECT_EQ(Refs(r), 1u);
  EXPECT_EQ(c.frees.load(), 0u);
  ghsrv_request_release(r);
  EXPECT_EQ(c.frees.load(), 1u);
  EXPECT_EQ(c.allocations.load(), c.frees.load());
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
