/**
 * @file
 *
 * The anti-replay store of TLS early data: a ticket is taken once, for as
 * long as `tls` would take its ClientHello again, whatever the clock does,
 * and the store never forgets to make room.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include "../src/early/store.h"

#include <ghoti.io/http-server/http-server.h>

#include <ghoti.io/cutil/allocator.h>
#include <ghoti.io/tls/session.h>

#include <array>
#include <atomic>
#include <cstdlib>
#include <cstring>
#include <map>
#include <random>
#include <thread>
#include <vector>

namespace {

constexpr int64_t kMade = 1000;
// With a window of 10, an entry is kept 2 * 10 + 2 seconds.
constexpr int64_t kR = 22;
// The first second a store made at kMade takes anything.
constexpr int64_t kOpen = kMade + kR;

using Id = std::array<uint8_t, GHSRV_EARLY_ID_BYTES>;

Id Make(uint32_t n) {
  Id id{};
  std::memcpy(id.data(), &n, sizeof n);
  // Octets past the ones the table hashes by.
  id[31] = static_cast<uint8_t>(n >> 8);
  return id;
}

struct Store {
  GHSRV_EarlyStore * s = nullptr;
  explicit Store(size_t max = 1000, uint32_t window = 10,
      const GHSRV_Allocator * a = nullptr) {
    EXPECT_EQ(ghsrv_early_store_create(
                  a ? a : ghsrv_allocator_default(),
                  a ? a : ghsrv_allocator_default(), max, window, kMade, &s),
        GHSRV_OK);
  }
  ~Store() { ghsrv_early_store_destroy(s); }
  GHSRV_EarlyVerdict At(uint32_t n, int64_t now) {
    const Id id = Make(n);
    return ghsrv_early_store_accept(s, id.data(), now);
  }
  size_t size() { return ghsrv_early_store_entries(s); }
};

// An allocator that gives `left` blocks and then none, counting what is out.
struct Rationed {
  long left = -1; // -1: no end
  long out = 0;
  GHSRV_Allocator a{};
  static void * Malloc(void * c, size_t n) {
    Rationed * r = static_cast<Rationed *>(c);
    if (!r->Take()) {
      return nullptr;
    }
    r->out++;
    return std::malloc(n);
  }
  static void * Calloc(void * c, size_t n, size_t size) {
    Rationed * r = static_cast<Rationed *>(c);
    if (!r->Take()) {
      return nullptr;
    }
    r->out++;
    return std::calloc(n, size);
  }
  static void * Realloc(void *, void *, size_t) { return nullptr; }
  static void Free(void * c, void * p) {
    if (p != nullptr) {
      static_cast<Rationed *>(c)->out--;
      std::free(p);
    }
  }
  bool Take() {
    if (left == 0) {
      return false;
    }
    if (left > 0) {
      left--;
    }
    return true;
  }
  Rationed() {
    a.ctx = this;
    a.malloc_fn = Malloc;
    a.calloc_fn = Calloc;
    a.realloc_fn = Realloc;
    a.free_fn = Free;
  }
};

} // namespace

TEST(EarlyStore, ATicketIsTakenOnce) {
  Store s;
  EXPECT_EQ(s.At(1, kOpen), GHSRV_EARLY_STORE_ACCEPTED);
  EXPECT_EQ(s.At(1, kOpen), GHSRV_EARLY_STORE_SEEN)
      << "[check: early-ticket-once]";
  EXPECT_EQ(s.At(2, kOpen), GHSRV_EARLY_STORE_ACCEPTED);
  EXPECT_EQ(s.size(), 2u);
}

// A ClientHello recorded before a restart can be offered to the new store, so
// it takes nothing until the last of them has grown stale.
TEST(EarlyStore, ANewStoreTakesNothingForRSeconds) {
  Store s;
  EXPECT_EQ(s.At(1, kMade), GHSRV_EARLY_STORE_STARTUP)
      << "[check: early-startup-refused]";
  EXPECT_EQ(s.At(1, kOpen - 1), GHSRV_EARLY_STORE_STARTUP);
  EXPECT_EQ(s.size(), 0u);
  EXPECT_EQ(s.At(1, kOpen), GHSRV_EARLY_STORE_ACCEPTED);
}

// A clock set back before the store was made is behind everything it knows.
TEST(EarlyStore, AClockBeforeTheStoreWasMadeIsRefused) {
  Store s;
  EXPECT_EQ(s.At(1, kMade - 500), GHSRV_EARLY_STORE_STARTUP);
  EXPECT_EQ(s.At(1, INT64_MIN), GHSRV_EARLY_STORE_STARTUP);
}

// The same ClientHello is fresh for `tls` up to 2W seconds after its first
// use, so the entry outlives that, and no longer than R.
TEST(EarlyStore, AnEntryIsKeptTwiceTheWindowAndTwoSeconds) {
  Store s;
  EXPECT_EQ(s.At(1, kOpen), GHSRV_EARLY_STORE_ACCEPTED);
  EXPECT_EQ(s.At(1, kOpen + 2 * 10), GHSRV_EARLY_STORE_SEEN)
      << "[check: early-retention]";
  EXPECT_EQ(s.At(1, kOpen + kR - 1), GHSRV_EARLY_STORE_SEEN);
  EXPECT_EQ(s.At(1, kOpen + kR), GHSRV_EARLY_STORE_ACCEPTED)
      << "[check: early-retention-ends] `tls` refuses it as stale by now";
  EXPECT_EQ(s.size(), 1u);
}

// A window of 0 is `tls`'s default.
TEST(EarlyStore, AWindowOfZeroIsTheDefaultWindow) {
  Store s(1000, 0);
  const int64_t r = 2 * int64_t{GTLS_TICKET_AGE_WINDOW_DEFAULT} + 2;
  EXPECT_EQ(s.At(1, kMade + r - 1), GHSRV_EARLY_STORE_STARTUP);
  EXPECT_EQ(s.At(1, kMade + r), GHSRV_EARLY_STORE_ACCEPTED);
}

// The largest window ever registered is the one kept by: a ticket taken under
// a wide window can be offered again under it however narrow a later one is.
TEST(EarlyStore, TheWindowIsNeverLowered) {
  Store s(1000, 100);
  const int64_t open = kMade + 202;
  EXPECT_EQ(s.At(1, open), GHSRV_EARLY_STORE_ACCEPTED);
  ghsrv_early_store_window(s.s, 10);
  EXPECT_EQ(s.At(2, open + 100), GHSRV_EARLY_STORE_ACCEPTED);
  EXPECT_EQ(s.At(1, open + 201), GHSRV_EARLY_STORE_SEEN)
      << "[check: early-window-kept]";
}

// A wider window registered later makes a ClientHello the store has already
// forgotten fresh again.
TEST(EarlyStore, AWiderWindowDoesNotMakeAForgottenTicketNew) {
  Store s;
  EXPECT_EQ(s.At(1, kOpen), GHSRV_EARLY_STORE_ACCEPTED);
  const int64_t later = kOpen + 30;
  EXPECT_EQ(s.At(2, later), GHSRV_EARLY_STORE_ACCEPTED);
  EXPECT_EQ(s.size(), 1u) << "the first is forgotten";
  ghsrv_early_store_window(s.s, 100);
  EXPECT_EQ(s.At(1, later), GHSRV_EARLY_STORE_CLOCK);
  EXPECT_EQ(s.At(1, kOpen + 201), GHSRV_EARLY_STORE_CLOCK)
      << "[check: early-forgotten-refused]";
  EXPECT_EQ(s.At(3, kOpen + 202), GHSRV_EARLY_STORE_ACCEPTED);
}

// The clock is set back after the store has forgotten a ticket: the same
// ClientHello is fresh again for `tls`, and the store must not take it.
TEST(EarlyStore, AClockSetBackDoesNotReplayAForgottenTicket) {
  Store s;
  EXPECT_EQ(s.At(1, kOpen), GHSRV_EARLY_STORE_ACCEPTED);
  EXPECT_EQ(s.At(2, kOpen + 100), GHSRV_EARLY_STORE_ACCEPTED);
  EXPECT_EQ(s.size(), 1u);
  EXPECT_EQ(s.At(1, kOpen + 5), GHSRV_EARLY_STORE_CLOCK)
      << "[check: early-clock-back]";
  EXPECT_EQ(s.At(1, kOpen), GHSRV_EARLY_STORE_CLOCK);
  // A ticket it has never seen cannot be told from one it has forgotten.
  EXPECT_EQ(s.At(3, kOpen + kR - 1), GHSRV_EARLY_STORE_CLOCK);
  // What it still holds it still refuses, and past F + R it takes again.
  EXPECT_EQ(s.At(3, kOpen + kR), GHSRV_EARLY_STORE_ACCEPTED);
  EXPECT_EQ(s.At(2, kOpen + kR), GHSRV_EARLY_STORE_SEEN);
}

// A clock that jumped ahead and was put right again costs nothing past R
// seconds from the last ticket forgotten: not the length of the jump.
TEST(EarlyStore, AClockThatJumpedAheadAndBackIsNotRefusedForTheJump) {
  Store s;
  EXPECT_EQ(s.At(1, kOpen), GHSRV_EARLY_STORE_ACCEPTED);
  EXPECT_EQ(s.At(2, kOpen + 1000000), GHSRV_EARLY_STORE_ACCEPTED);
  EXPECT_EQ(s.At(3, kOpen + 200), GHSRV_EARLY_STORE_ACCEPTED)
      << "[check: early-jump-recovers]";
  EXPECT_EQ(s.At(1, kOpen + kR - 1), GHSRV_EARLY_STORE_CLOCK);
  // The one taken while the clock was ahead is kept until the clock is there.
  EXPECT_EQ(s.At(2, kOpen + 200), GHSRV_EARLY_STORE_SEEN);
}

// A full store refuses. It does not make room by forgetting a ticket that
// could still be offered again.
TEST(EarlyStore, AFullStoreRefusesAndForgetsNothing) {
  Store s(2);
  EXPECT_EQ(s.At(1, kOpen), GHSRV_EARLY_STORE_ACCEPTED);
  EXPECT_EQ(s.At(2, kOpen), GHSRV_EARLY_STORE_ACCEPTED);
  EXPECT_EQ(s.At(3, kOpen), GHSRV_EARLY_STORE_FULL) << "[check: early-full]";
  EXPECT_EQ(s.At(1, kOpen), GHSRV_EARLY_STORE_SEEN);
  EXPECT_EQ(s.At(2, kOpen), GHSRV_EARLY_STORE_SEEN);
  EXPECT_EQ(s.size(), 2u);
  // What has expired is room again.
  EXPECT_EQ(s.At(3, kOpen + kR), GHSRV_EARLY_STORE_ACCEPTED)
      << "[check: early-expired-is-room]";
  EXPECT_EQ(s.At(4, kOpen + kR), GHSRV_EARLY_STORE_ACCEPTED);
  EXPECT_EQ(s.size(), 2u);
}

// The entries are found in the order of their first use, not of their arrival:
// a clock that was set back and forward again leaves the two unlike.
TEST(EarlyStore, ExpiryTakesTheEarliestFirstUseWhateverTheOrder) {
  // A window of 1000: R is 2002.
  Store s(1000, 1000);
  const int64_t open = kMade + 2002;
  for (uint32_t i = 0; i < 200; i++) {
    ASSERT_EQ(s.At(i, open + (i * 73) % 200), GHSRV_EARLY_STORE_ACCEPTED);
  }
  for (uint32_t k = 0; k < 200; k++) {
    // Those first used at open to open + k have had their R.
    ASSERT_EQ(s.At(1000 + k, open + 2002 + k), GHSRV_EARLY_STORE_ACCEPTED);
    ASSERT_EQ(s.size(), (199 - k) + (k + 1)) << "[check: early-heap-order] " << k;
  }
}

// Every entry survives each doubling of the arrays.
TEST(EarlyStore, GrowingKeepsEveryEntry) {
  Store s(5000);
  for (uint32_t i = 0; i < 5000; i++) {
    ASSERT_EQ(s.At(i, kOpen), GHSRV_EARLY_STORE_ACCEPTED) << i;
  }
  for (uint32_t i = 0; i < 5000; i++) {
    ASSERT_EQ(s.At(i, kOpen), GHSRV_EARLY_STORE_SEEN) << i;
  }
  EXPECT_EQ(s.At(5000, kOpen), GHSRV_EARLY_STORE_FULL);
}

// No memory for an entry is no early data, never a ticket taken and not
// recorded; and nothing is left held, whichever allocation was refused.
TEST(EarlyStore, MemoryRefusedAtAnyPointRefusesTheOffer) {
  for (long budget = 0; budget < 16; budget++) {
    Rationed r;
    r.left = budget;
    GHSRV_EarlyStore * s = nullptr;
    const GHSRV_Result made =
        ghsrv_early_store_create(&r.a, &r.a, 1000, 10, kMade, &s);
    if (made != GHSRV_OK) {
      EXPECT_EQ(made, GHSRV_ERR_OOM);
      EXPECT_EQ(s, nullptr);
      EXPECT_EQ(r.out, 0);
      continue;
    }
    std::vector<uint32_t> taken;
    for (uint32_t i = 0; i < 100; i++) {
      const Id id = Make(i);
      const GHSRV_EarlyVerdict v =
          ghsrv_early_store_accept(s, id.data(), kOpen);
      if (v == GHSRV_EARLY_STORE_ACCEPTED) {
        taken.push_back(i);
      } else {
        ASSERT_EQ(v, GHSRV_EARLY_STORE_FULL);
      }
    }
    for (uint32_t i : taken) {
      const Id id = Make(i);
      ASSERT_EQ(ghsrv_early_store_accept(s, id.data(), kOpen),
          GHSRV_EARLY_STORE_SEEN)
          << "[check: early-oom-refused]";
    }
    EXPECT_EQ(ghsrv_early_store_entries(s), taken.size());
    ghsrv_early_store_destroy(s);
    EXPECT_EQ(r.out, 0);
  }
}

// Giving its memory back forgets the entries, so what they refused is refused
// still: the store is as new, counted from the latest of them.
TEST(EarlyStore, AQuiescedStoreHoldsNothingAndTakesNothingItForgot) {
  Rationed r;
  r.left = 1000;
  GHSRV_EarlyStore * s = nullptr;
  ASSERT_EQ(ghsrv_early_store_create(
                ghsrv_allocator_default(), &r.a, 10, 10, kMade, &s),
      GHSRV_OK);
  EXPECT_EQ(r.out, 0);
  const Id a = Make(1);
  const Id b = Make(2);
  ASSERT_EQ(ghsrv_early_store_accept(s, a.data(), kOpen),
      GHSRV_EARLY_STORE_ACCEPTED);
  ASSERT_EQ(ghsrv_early_store_accept(s, b.data(), kOpen + 5),
      GHSRV_EARLY_STORE_ACCEPTED);
  ghsrv_early_store_quiesce(s);
  EXPECT_EQ(r.out, 0) << "[check: early-quiesce-holds]";
  EXPECT_EQ(ghsrv_early_store_entries(s), 0u);
  EXPECT_EQ(ghsrv_early_store_accept(s, b.data(), kOpen + 5 + kR - 1),
      GHSRV_EARLY_STORE_STARTUP)
      << "[check: early-quiesce-forgot]";
  EXPECT_EQ(ghsrv_early_store_accept(s, b.data(), kOpen + 5 + kR),
      GHSRV_EARLY_STORE_ACCEPTED);
  ghsrv_early_store_destroy(s);
  EXPECT_EQ(r.out, 0);
}

TEST(EarlyStore, CreateRefusesWhatItCannotHold) {
  GHSRV_EarlyStore * s = nullptr;
  const GHSRV_Allocator * a = ghsrv_allocator_default();
  EXPECT_EQ(ghsrv_early_store_create(a, a, 0, 10, 0, &s), GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_early_store_create(
                a, a, (size_t{1} << 24) + 1, 10, 0, &s),
      GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_early_store_create(a, a, 1, 10, 0, nullptr), GHSRV_ERR_INVALID);
  EXPECT_EQ(s, nullptr);
  ghsrv_early_store_destroy(nullptr);
}

// Against a model that forgets nothing, under a clock that runs forward, is
// set back and jumps: no ClientHello is taken twice while `tls` would still
// find it fresh, whatever the order of the first uses the store holds.
TEST(EarlyStore, NeverTakesATicketAgainWhileItsClientHelloIsFresh) {
  for (unsigned seed = 1; seed <= 200; seed++) {
    std::mt19937 rng(seed);
    Store s(seed % 2 ? 8 : 64);
    std::map<uint32_t, std::vector<int64_t>> uses; // id: each taking
    int64_t now = kOpen;
    size_t accepted = 0;
    for (int step = 0; step < 2000; step++) {
      const unsigned what = rng() % 20;
      if (what == 0) {
        now -= static_cast<int64_t>(rng() % 200);
      } else if (what == 1) {
        now += static_cast<int64_t>(rng() % 500);
      } else {
        now += static_cast<int64_t>(rng() % 3);
      }
      const uint32_t n = rng() % 40;
      if (s.At(n, now) != GHSRV_EARLY_STORE_ACCEPTED) {
        continue;
      }
      accepted++;
      // `tls` takes the same ClientHello again only within 2W of its first
      // use, on either side of it by the clock.
      for (const int64_t at : uses[n]) {
        ASSERT_GT(std::llabs(now - at), 2 * 10)
            << "[check: early-model] seed " << seed << " step " << step;
      }
      uses[n].push_back(now);
    }
    // A store that refused everything would pass the assertion above.
    ASSERT_GT(accepted, 20u) << "seed " << seed;
  }
}

// However many threads offer one ticket at once, one of them takes it.
TEST(EarlyStore, ThreadsTakeEachTicketOnce) {
  Store s(100000);
  constexpr uint32_t kIds = 1000;
  std::vector<std::atomic<int>> taken(kIds);
  std::vector<std::thread> threads;
  for (int t = 0; t < 64; t++) {
    threads.emplace_back([&] {
      for (uint32_t i = 0; i < kIds; i++) {
        if (s.At(i, kOpen) == GHSRV_EARLY_STORE_ACCEPTED) {
          taken[i]++;
        }
      }
    });
  }
  for (std::thread & t : threads) {
    t.join();
  }
  for (uint32_t i = 0; i < kIds; i++) {
    ASSERT_EQ(taken[i].load(), 1) << i;
  }
}

// Ten thousand replays of one ticket: one entry, and not an octet more.
TEST(EarlyStore, AReplayStormTakesNoMemory) {
  Rationed ration;
  Store s(100000, 10, &ration.a);
  ASSERT_EQ(s.At(1, kOpen), GHSRV_EARLY_STORE_ACCEPTED);
  const long held = ration.out;
  ration.left = 0; // and nothing more is to be had
  for (int i = 0; i < 10000; i++) {
    ASSERT_EQ(s.At(1, kOpen), GHSRV_EARLY_STORE_SEEN)
        << i;
  }
  EXPECT_EQ(s.size(), 1u) << "[check: early-replay-storm]";
  EXPECT_EQ(ration.out, held);
}

// The whole identifier is compared.
TEST(EarlyStore, TicketsAlikeInTheirFirstOctetsAreTwoTickets) {
  Store s;
  Id a{};
  Id b{};
  b[31] = 1;
  EXPECT_EQ(ghsrv_early_store_accept(s.s, a.data(), kOpen),
      GHSRV_EARLY_STORE_ACCEPTED);
  EXPECT_EQ(ghsrv_early_store_accept(s.s, b.data(), kOpen),
      GHSRV_EARLY_STORE_ACCEPTED)
      << "[check: early-store-whole-id]";
}

int main(int argc, char ** argv) {
  testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
