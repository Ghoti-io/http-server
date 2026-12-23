/**
 * @file
 *
 * What a server does with a request that arrived early: every row of the
 * table (RFC 8470 sections 3 and 5.1), how often the application is asked,
 * and what counts as the `Early-Data` field.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include "../src/early/policy.h"

#include <cstring>
#include <string>
#include <utility>
#include <vector>

namespace {

struct Head {
  std::vector<std::pair<std::string, std::string>> text;
  std::vector<GHSRV_Field> fields;
  GHSRV_RequestHead head{};
  explicit Head(std::vector<std::pair<std::string, std::string>> f = {},
      const char * method = "POST")
      : text(std::move(f)) {
    for (const auto & p : text) {
      fields.push_back({p.first.data(), p.first.size(), p.second.data(),
          p.second.size()});
    }
    head.method = method;
    head.method_len = std::strlen(method);
    head.fields = fields.empty() ? nullptr : fields.data();
    head.field_count = fields.size();
  }
};

struct Asked {
  GHSRV_EarlyClass answer = GHSRV_EARLY_DEFER;
  int times = 0;
  const GHSRV_RequestHead * head = nullptr;
  static GHSRV_EarlyClass Classify(void * u, const GHSRV_RequestHead * h) {
    Asked * a = static_cast<Asked *>(u);
    a->times++;
    a->head = h;
    return a->answer;
  }
};

struct Row {
  const char * name;
  bool transport, field, complete;
  GHSRV_EarlyClass cls;
  int asked;
  GHSRV_EarlyAction action;
  GHSRV_EarlyMark mark; // of a dispatch or a hold
};

constexpr auto S = GHSRV_EARLY_SAFE;
constexpr auto D = GHSRV_EARLY_DEFER;
constexpr auto R = GHSRV_EARLY_REFUSE;
constexpr auto kGo = GHSRV_EARLY_DISPATCH;
constexpr auto kHold = GHSRV_EARLY_HOLD;
constexpr auto k425 = GHSRV_EARLY_TOO_EARLY;
constexpr auto kNo = GHSRV_EARLY_NONE;
constexpr auto kBefore = GHSRV_EARLY_BEFORE_HANDSHAKE;
constexpr auto kDeferred = GHSRV_EARLY_DEFERRED;
constexpr auto kForwarded = GHSRV_EARLY_FORWARDED;

// The whole table: two values each of transport, field and completion, and
// three of the class.
const Row kRows[] = {
    {"plain", false, false, false, S, 0, kGo, kNo},
    {"plain", false, false, false, D, 0, kGo, kNo},
    {"plain", false, false, false, R, 0, kGo, kNo},
    {"plain-complete", false, false, true, S, 0, kGo, kNo},
    {"plain-complete", false, false, true, D, 0, kGo, kNo},
    {"plain-complete", false, false, true, R, 0, kGo, kNo},
    {"early-safe", true, false, false, S, 1, kGo, kBefore},
    {"early-defer", true, false, false, D, 1, kHold, kDeferred},
    {"early-refuse", true, false, false, R, 1, k425, kNo},
    {"partly-early", true, false, true, S, 0, kGo, kDeferred},
    {"partly-early", true, false, true, D, 0, kGo, kDeferred},
    {"partly-early", true, false, true, R, 0, kGo, kDeferred},
    {"field-safe", false, true, false, S, 1, kGo, kForwarded},
    {"field-defer", false, true, false, D, 1, k425, kNo},
    {"field-refuse", false, true, false, R, 1, k425, kNo},
    {"field-complete-safe", false, true, true, S, 1, kGo, kForwarded},
    {"field-complete-defer", false, true, true, D, 1, k425, kNo},
    {"field-complete-refuse", false, true, true, R, 1, k425, kNo},
    {"both-safe", true, true, false, S, 1, kGo, kForwarded},
    {"both-defer", true, true, false, D, 1, k425, kNo},
    {"both-refuse", true, true, false, R, 1, k425, kNo},
    {"both-complete-safe", true, true, true, S, 1, kGo, kForwarded},
    {"both-complete-defer", true, true, true, D, 1, k425, kNo},
    {"both-complete-refuse", true, true, true, R, 1, k425, kNo},
};

} // namespace

TEST(EarlyPolicy, EveryRowOfTheTable) {
  static_assert(sizeof kRows / sizeof kRows[0] == 2 * 2 * 2 * 3, "rows");
  for (const Row & r : kRows) {
    const Head h(r.field
            ? std::vector<std::pair<std::string, std::string>>{{"Host", "a"},
                  {"Early-Data", "1"}}
            : std::vector<std::pair<std::string, std::string>>{{"Host", "a"}});
    Asked a;
    a.answer = r.cls;
    const GHSRV_EarlyDecision d = ghsrv_early_policy(
        &h.head, r.transport, r.complete, Asked::Classify, &a);
    SCOPED_TRACE(std::string(r.name) + " class " + std::to_string(r.cls));
    EXPECT_EQ(a.times, r.asked) << "[check: early-asked]";
    if (r.asked) {
      EXPECT_EQ(a.head, &h.head);
    }
    EXPECT_EQ(d.action, r.action) << "[check: early-table]";
    if (r.action != k425) {
      EXPECT_EQ(d.mark, r.mark) << "[check: early-mark]";
    }
  }
}

// RFC 8470 section 3: nothing is safe that nothing has said is safe, a safe
// method included.
TEST(EarlyPolicy, WithoutAClassifierNothingRunsEarly) {
  for (const char * method : {"GET", "HEAD", "OPTIONS", "POST"}) {
    const Head h({}, method);
    const GHSRV_EarlyDecision d =
        ghsrv_early_policy(&h.head, 1, 0, nullptr, nullptr);
    EXPECT_EQ(d.action, kHold) << method << " [check: early-default-defer]";
    const Head f({{"early-data", "1"}}, method);
    EXPECT_EQ(ghsrv_early_policy(&f.head, 0, 1, nullptr, nullptr).action, k425)
        << method;
  }
}

TEST(EarlyPolicy, AnAnswerThatIsNoneOfTheThreeDefers) {
  const Head h;
  Asked a;
  // The one value past the three that C++ lets this type hold.
  a.answer = static_cast<GHSRV_EarlyClass>(3);
  EXPECT_EQ(ghsrv_early_policy(&h.head, 1, 0, Asked::Classify, &a).action,
      kHold);
}

// RFC 8470 section 5.1: one or many instances, whatever they say, are one
// saying 1; a name in another case is the same name; a token that names it
// (`Connection`) is not it.
TEST(EarlyPolicy, AnyInstanceOfTheFieldCountsAndNothingElseDoes) {
  const std::vector<std::vector<std::pair<std::string, std::string>>> counted = {
      {{"early-data", "1"}},
      {{"Early-Data", "0"}},
      {{"EARLY-DATA", ""}},
      {{"early-data", "no"}},
      {{"early-data", "1"}, {"early-data", "1"}},
      {{"early-data", "1, 1"}},
      {{"a", "b"}, {"c", "d"}, {"Early-data", "yes"}},
  };
  for (const auto & fields : counted) {
    const Head h(fields);
    EXPECT_EQ(ghsrv_early_policy(&h.head, 0, 1, nullptr, nullptr).action, k425)
        << fields.back().first << ": " << fields.back().second
        << " [check: early-field-counts]";
  }
  const std::vector<std::vector<std::pair<std::string, std::string>>> ignored = {
      {},
      {{"connection", "early-data"}},
      {{"early-datum", "1"}},
      {{"early-dat", "1"}},
      {{"x-early-data", "1"}},
      {{"early_data", "1"}},
  };
  for (const auto & fields : ignored) {
    const Head h(fields);
    const GHSRV_EarlyDecision d =
        ghsrv_early_policy(&h.head, 0, 1, nullptr, nullptr);
    EXPECT_EQ(d.action, kGo) << (fields.empty() ? "" : fields[0].first)
                              << " [check: early-field-only]";
    EXPECT_EQ(d.mark, kNo);
  }
}

int main(int argc, char ** argv) {
  testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
