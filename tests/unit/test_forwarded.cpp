/**
 * @file
 *
 * What a listed proxy says of the request it forwarded (src/forwarded/;
 * RFC 7239 and the X-Forwarded fields): which hop is the client, which
 * element the scheme and host come from, and what is malformed.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "counting_allocator.h"

#include <gtest/gtest.h>
#include <cstdlib>

#include "../../src/forwarded/forwarded_internal.h"

#include <chrono>
#include <cstring>
#include <string>
#include <utility>
#include <vector>

namespace {

using Lines = std::vector<std::pair<std::string, std::string>>;

GNIO_AddressPrefix Prefix(const char * address, unsigned bits) {
  GNIO_AddressPrefix p;
  std::memset(&p, 0, sizeof p);
  EXPECT_EQ(gcu_socket_address_parse(&p.address, address, 0), GCU_SOCKET_OK);
  p.bits = bits;
  return p;
}

// What a walk found, as text: "source|node|address:port|scheme|host", with
// "-" for what is absent; "invalid" or "oom" for a refusal.
struct Walk {
  std::vector<GNIO_AddressPrefix> proxies = {
      Prefix("10.0.0.0", 8), Prefix("2001:db8:1::", 48)};
  GHSRV_ProxyTrust trust;
  const GHSRV_Allocator * allocator = ghsrv_allocator_default();
  GHSRV_ForwardedScratch scratch;

  explicit Walk(GHSRV_ForwardedSyntax syntax, unsigned x_fields = 0) {
    std::memset(&trust, 0, sizeof trust);
    trust.proxies = proxies.data();
    trust.proxy_count = proxies.size();
    trust.syntax = syntax;
    trust.x_fields = x_fields;
    std::memset(&scratch, 0, sizeof scratch);
  }
  ~Walk() {
    ghsrv_forwarded_scratch_free(allocator, &scratch);
  }

  std::string Read(const Lines & lines) {
    std::vector<GHSRV_Field> fields;
    for (const auto & l : lines) {
      GHSRV_Field f;
      std::memset(&f, 0, sizeof f);
      f.name = l.first.data();
      f.name_len = l.first.size();
      f.value = l.second.data();
      f.value_len = l.second.size();
      fields.push_back(f);
    }
    GCU_Socket_Address peer = Prefix("10.0.0.1", 32).address;
    GHSRV_Forwarded out;
    GHSRV_Result r = ghsrv_forwarded_read(&trust, fields.data(),
        fields.size(), &peer, allocator, &scratch, &out);
    if (r != GHSRV_OK) {
      return r == GHSRV_ERR_INVALID ? "invalid" : "oom";
    }
    std::string s = out.source == GHSRV_CLIENT_DIRECT ? "direct"
        : out.source == GHSRV_CLIENT_FORWARDED        ? "forwarded"
                                                      : "x";
    s += "|" + (out.node ? std::string(out.node, out.node_len) : "-") + "|";
    if (out.has_address) {
      char text[GCU_SOCKET_ADDRESS_STRING_MAX];
      EXPECT_EQ(gcu_socket_address_format(&out.address, text, sizeof text),
          GCU_SOCKET_OK);
      s += text;
      s += out.has_port ? " p" : "";
    } else {
      s += "-";
    }
    s += "|";
    s += !out.has_scheme ? "-" : out.https ? "https" : "http";
    s += "|" + (out.host ? std::string(out.host, out.host_len) : "-");
    return s;
  }
  std::string One(const std::string & value) {
    return Read({{"Forwarded", value}});
  }
};

// Walks a short value, then a long one, then many elements, with one
// scratch; 0 when each is read right and every block was freed once.
int GrowTheScratch() {
  counting_allocator::Counting a;
  {
    Walk w(GHSRV_FORWARDED_FORWARDED);
    w.allocator = &a.allocator;
    if (w.One("for=192.0.2.9") != "forwarded|192.0.2.9|192.0.2.9:0|-|-") {
      return 1;
    }
    const std::string node = "_" + std::string(5000, 'a');
    if (w.One("for=" + node) != "forwarded|" + node + "|-|-|-") {
      return 2;
    }
    std::string many = "for=192.0.2.9";
    for (int i = 0; i < 40; i++) {
      many += ", for=10.0.0.2";
    }
    if (w.One(many) != "forwarded|192.0.2.9|192.0.2.9:0|-|-") {
      return 3;
    }
  }
  return a.in_use == 0 && a.allocations == a.frees ? 0 : 4;
}

// The scratch is kept from one request to the next, and grows for a longer
// value and for more elements; what it held is freed once. Run apart: a
// block used after it was given up ends the process. It is first, so that no
// other test reuses a scratch before it.
TEST(Forwarded, TheScratchGrows) {
  EXPECT_EXIT(std::_Exit(GrowTheScratch()), ::testing::ExitedWithCode(0), "")
      << "[check: scratch-regrown]";
}

TEST(Forwarded, NoSyntaxReadsNothing) {
  Walk w(GHSRV_FORWARDED_NONE);
  EXPECT_EQ(w.Read({{"Forwarded", "for=192.0.2.1"},
                {"X-Forwarded-For", "192.0.2.2"}}),
      "direct|-|-|-|-");
}

TEST(Forwarded, NoFieldIsADirectClient) {
  Walk w(GHSRV_FORWARDED_FORWARDED);
  EXPECT_EQ(w.Read({{"Host", "a"}}), "direct|-|-|-|-");
  EXPECT_EQ(w.Read({{"Forwarded", " , ,"}}), "direct|-|-|-|-");
}

TEST(Forwarded, TheClientIsTheFirstHopThatIsNoListedProxy) {
  Walk w(GHSRV_FORWARDED_FORWARDED);
  // The leftmost is the client's own claim: it is not believed.
  EXPECT_EQ(w.One("for=1.2.3.4, for=192.0.2.9, for=10.0.0.2"),
      "forwarded|192.0.2.9|192.0.2.9:0|-|-")
      << "[check: walk-from-the-right]";
  EXPECT_EQ(w.One("for=10.0.0.3, for=10.0.0.2"),
      "forwarded|10.0.0.3|10.0.0.3:0|-|-");
  EXPECT_EQ(w.One("for=\"[2001:db8:2::7]:4711\", for=\"[2001:db8:1::2]\""),
      "forwarded|[2001:db8:2::7]:4711|[2001:db8:2::7]:4711 p|-|-");
  EXPECT_EQ(w.One("For=192.0.2.60;by=10.0.0.9"),
      "forwarded|192.0.2.60|192.0.2.60:0|-|-");
}

// A list of every IPv6 proxy has no IPv4 one on it, in whatever form it is
// written: the walk ends there, and what it says of others is not believed.
TEST(Forwarded, AnIPv6PrefixTrustsNoIPv4Hop) {
  Walk w(GHSRV_FORWARDED_FORWARDED);
  w.proxies[1] = Prefix("::", 0);
  const std::string mapped =
      w.One("for=192.0.2.9, for=\"[::ffff:192.0.2.5]\"");
  EXPECT_EQ(mapped.find("192.0.2.9"), std::string::npos) << mapped;
  EXPECT_NE(mapped.find("192.0.2.5"), std::string::npos) << mapped;
  EXPECT_EQ(w.One("for=192.0.2.9, for=\"[2001:db8::5]\""),
      "forwarded|192.0.2.9|192.0.2.9:0|-|-");
}

TEST(Forwarded, LinesAreWalkedFromTheLast) {
  Walk w(GHSRV_FORWARDED_FORWARDED);
  EXPECT_EQ(w.Read({{"forwarded", "for=192.0.2.1"},
                {"Other", "x"},
                {"FORWARDED", "for=10.0.0.2"}}),
      "forwarded|192.0.2.1|192.0.2.1:0|-|-");
  // A line the walk does not reach is not read, whatever it holds.
  EXPECT_EQ(w.Read({{"Forwarded", "not a forwarded line at all \""},
                {"Forwarded", "for=192.0.2.1"}}),
      "forwarded|192.0.2.1|192.0.2.1:0|-|-")
      << "[check: unreached-not-read]";
  // Nor is an element past the stop, beyond being one.
  EXPECT_EQ(w.One("for=bogus!, for=192.0.2.1"),
      "forwarded|192.0.2.1|192.0.2.1:0|-|-");
}

TEST(Forwarded, SchemeAndHostComeFromTheElementTheWalkEndsOn) {
  Walk w(GHSRV_FORWARDED_FORWARDED);
  EXPECT_EQ(w.One("for=1.1.1.1;proto=http;host=evil, "
                  "for=192.0.2.9;proto=https;host=toy.test, "
                  "for=10.0.0.2;proto=http;host=inner"),
      "forwarded|192.0.2.9|192.0.2.9:0|https|toy.test")
      << "[check: proto-of-the-ending-element]";
  EXPECT_EQ(w.One("for=192.0.2.9;host=\"toy.test:8443\""),
      "forwarded|192.0.2.9|192.0.2.9:0|-|toy.test:8443");
  EXPECT_EQ(w.One("for=192.0.2.9;proto=HTTP"),
      "forwarded|192.0.2.9|192.0.2.9:0|http|-");
}

TEST(Forwarded, AClientThatIsNotNamedIsUnknown) {
  Walk w(GHSRV_FORWARDED_FORWARDED);
  EXPECT_EQ(w.One("for=192.0.2.9, proto=https"), "forwarded|-|-|https|-")
      << "[check: no-for-is-unknown]";
  EXPECT_EQ(w.One("for=unknown"), "forwarded|unknown|-|-|-");
  EXPECT_EQ(w.One("for=_hidden"), "forwarded|_hidden|-|-|-");
  EXPECT_EQ(w.One("for=\"_h:_p\""), "forwarded|_h:_p|-|-|-");
  EXPECT_EQ(w.One("for=192.0.2.1, for=unknown"),
      "forwarded|unknown|-|-|-");
}

TEST(Forwarded, AReachedValueThatIsMalformedIsRefused) {
  Walk w(GHSRV_FORWARDED_FORWARDED);
  for (const char * bad : {"for", "for=", "for =192.0.2.1", "for= 192.0.2.1",
           "for=192.0.2.1 ;proto=http", "for=192.0.2.1; proto=http",
           "for=192.0.2.1;for=192.0.2.2", "by=a;by=b;for=192.0.2.1",
           "for=[2001:db8::1]", "for=\"2001:db8::1\"", "for=192.0.2.1:80",
           "for=\"192.0.2.256\"", "for=\"192.0.2.01\"", "for=example.com",
           "for=\"192.0.2.1:99999\"", "for=\"192.0.2.1:\"", "for=_",
           "for=192.0.2.1;proto=ftp", "for=192.0.2.1;host=\"a b\"",
           "for=\"192.0.2.1", "=1", "for=192.0.2.1 for=192.0.2.2"}) {
    EXPECT_EQ(w.One(bad), "invalid")
        << "[check: forwarded-malformed] " << bad;
  }
}

TEST(Forwarded, XForwardedForIsWalkedFromTheRight) {
  Walk w(GHSRV_FORWARDED_X_FORWARDED, GHSRV_X_FORWARDED_FOR);
  EXPECT_EQ(w.Read({{"X-Forwarded-For", "1.2.3.4, 192.0.2.9, 10.0.0.2"}}),
      "x|192.0.2.9|192.0.2.9:0|-|-")
      << "[check: xff-from-the-right]";
  EXPECT_EQ(w.Read({{"X-Forwarded-For", "192.0.2.9:81"}}),
      "x|192.0.2.9:81|192.0.2.9:81 p|-|-");
  EXPECT_EQ(w.Read({{"X-Forwarded-For", "2001:db8:2::1"}}),
      "x|2001:db8:2::1|[2001:db8:2::1]:0|-|-");
  EXPECT_EQ(w.Read({{"X-Forwarded-For", "[2001:db8:2::1]:82"}}),
      "x|[2001:db8:2::1]:82|[2001:db8:2::1]:82 p|-|-");
  EXPECT_EQ(w.Read({{"X-Forwarded-For", "192.0.2.1"},
                {"X-Forwarded-For", "unknown"}}),
      "x|unknown|-|-|-");
  EXPECT_EQ(w.Read({{"X-Forwarded-For", "garbage, 192.0.2.9"}}),
      "x|192.0.2.9|192.0.2.9:0|-|-");
  for (const char * bad : {"garbage", "192.0.2.9:x", "[::1", "[::1]x",
           "192.0.2.9, nonsense, 10.0.0.2", "_hidden"}) {
    EXPECT_EQ(w.Read({{"X-Forwarded-For", bad}}), "invalid") << bad;
  }
}

TEST(Forwarded, XForwardedProtoAndHostTakeTheLastValue) {
  Walk w(GHSRV_FORWARDED_X_FORWARDED,
      GHSRV_X_FORWARDED_PROTO | GHSRV_X_FORWARDED_HOST);
  EXPECT_EQ(w.Read({{"X-Forwarded-Proto", "http, https"},
                {"X-Forwarded-Host", "first"},
                {"X-Forwarded-Host", "second, third"}}),
      "direct|-|-|https|third")
      << "[check: x-last-value]";
  EXPECT_EQ(w.Read({{"X-Forwarded-Proto", "ftp"}}), "invalid");
  EXPECT_EQ(w.Read({{"X-Forwarded-Host", "a b"}}), "invalid");
}

// A last line that ends in nothing is malformed. An earlier line is never
// taken instead: the client may have written it.
TEST(Forwarded, AnEmptyLastXForwardedValueIsMalformed) {
  Walk w(GHSRV_FORWARDED_X_FORWARDED,
      GHSRV_X_FORWARDED_PROTO | GHSRV_X_FORWARDED_HOST);
  for (const char * name : {"X-Forwarded-Proto", "X-Forwarded-Host"}) {
    const std::string claim =
        std::string(name) == "X-Forwarded-Proto" ? "https" : "evil";
    for (const char * last : {"", "  ", "https,", " , "}) {
      EXPECT_EQ(w.Read({{name, claim}, {name, last}}), "invalid")
          << "[check: x-empty-last] " << name << " '" << last << "'";
    }
  }
}

// The same for `X-Forwarded-For`, whose last member is what the nearest
// proxy wrote.
TEST(Forwarded, AnEmptyLastXForwardedForValueIsMalformed) {
  Walk w(GHSRV_FORWARDED_X_FORWARDED, GHSRV_X_FORWARDED_FOR);
  for (const char * last : {"", "  ", "192.0.2.9,", "192.0.2.9, ", " , "}) {
    EXPECT_EQ(w.Read({{"X-Forwarded-For", "192.0.2.7"},
                  {"X-Forwarded-For", last}}),
        "invalid")
        << "[check: xff-empty-last] '" << last << "'";
  }
}

// An empty member or line the walk reaches, past a listed proxy, is
// malformed: passed over, it would let a value the client wrote stand for
// what that proxy saw.
TEST(Forwarded, AnEmptyXForwardedForMemberTheWalkReachesIsMalformed) {
  Walk w(GHSRV_FORWARDED_X_FORWARDED, GHSRV_X_FORWARDED_FOR);
  EXPECT_EQ(w.Read({{"X-Forwarded-For", "6.6.6.6"}, {"X-Forwarded-For", ""},
                {"X-Forwarded-For", "10.0.0.1"}}),
      "invalid")
      << "[check: xff-empty-reached]";
  for (const char * value : {"6.6.6.6, , 10.0.0.2", "6.6.6.6,,10.0.0.2",
           ", 10.0.0.2", ",10.0.0.2", "6.6.6.6,  , 10.0.0.1, 10.0.0.2"}) {
    EXPECT_EQ(w.Read({{"X-Forwarded-For", value}}), "invalid") << value;
  }
  // Past the hop the walk stops at, nothing is read.
  EXPECT_EQ(w.Read({{"X-Forwarded-For", ""},
                {"X-Forwarded-For", ", ,192.0.2.9"},
                {"X-Forwarded-For", "10.0.0.2"}}),
      "x|192.0.2.9|192.0.2.9:0|-|-")
      << "[check: xff-empty-unreached]";
}

// `Forwarded` is a list, whose empty members a recipient ignores (RFC 9110
// section 5.6.1), at the end as anywhere.
TEST(Forwarded, AnEmptyForwardedMemberIsIgnored) {
  Walk w(GHSRV_FORWARDED_FORWARDED);
  EXPECT_EQ(w.One("for=192.0.2.9, "), "forwarded|192.0.2.9|192.0.2.9:0|-|-");
  EXPECT_EQ(w.Read({{"Forwarded", "for=192.0.2.9"}, {"Forwarded", ""}}),
      "forwarded|192.0.2.9|192.0.2.9:0|-|-");
}

// A quoted-pair is undone before the value is read.
TEST(Forwarded, AQuotedPairIsUndone) {
  Walk w(GHSRV_FORWARDED_FORWARDED);
  EXPECT_EQ(w.One("for=\"192\\.0.2.9\""),
      "forwarded|192.0.2.9|192.0.2.9:0|-|-")
      << "[check: quoted-pair]";
}

// A parameter given twice is found however many the element has, in time
// that grows with its length.
TEST(Forwarded, ManyParametersAreCheckedInLinearTime) {
  Walk w(GHSRV_FORWARDED_FORWARDED);
  // Names that begin alike are different names.
  EXPECT_EQ(w.One("fo=1;for=192.0.2.9;forx=2;f=3"),
      "forwarded|192.0.2.9|192.0.2.9:0|-|-");
  EXPECT_EQ(w.One("aa=1;ab=2;b=3;AB=4"), "invalid");
  std::string element = "for=192.0.2.9";
  for (int i = 0; i < 100000; i++) {
    element += ";p" + std::to_string(i) + "=1";
  }
  const auto before = std::chrono::steady_clock::now();
  EXPECT_EQ(w.One(element), "forwarded|192.0.2.9|192.0.2.9:0|-|-");
  EXPECT_EQ(w.One(element + ";P0=2"), "invalid");
  EXPECT_LT(std::chrono::steady_clock::now() - before, std::chrono::seconds(5))
      << "[check: parameters-linear]";
}

// A field its proxy does not write is the client's to choose: it is not
// read, and nor is the other family.
TEST(Forwarded, OnlyWhatIsDeclaredIsRead) {
  Walk x(GHSRV_FORWARDED_X_FORWARDED, GHSRV_X_FORWARDED_FOR);
  EXPECT_EQ(x.Read({{"X-Forwarded-For", "192.0.2.9"},
                {"X-Forwarded-Proto", "https"},
                {"X-Forwarded-Host", "evil"},
                {"Forwarded", "for=1.1.1.1;proto=https"}}),
      "x|192.0.2.9|192.0.2.9:0|-|-")
      << "[check: undeclared-not-read]";
  Walk f(GHSRV_FORWARDED_FORWARDED);
  EXPECT_EQ(f.Read({{"X-Forwarded-For", "1.1.1.1"},
                {"X-Forwarded-Proto", "https"}}),
      "direct|-|-|-|-");
}

TEST(Forwarded, AFailedAllocationIsReported) {
  for (GHSRV_ForwardedSyntax syntax :
      {GHSRV_FORWARDED_FORWARDED, GHSRV_FORWARDED_X_FORWARDED}) {
    const bool x = syntax == GHSRV_FORWARDED_X_FORWARDED;
    bool answered = false;
    for (int fail = 0; fail < 16 && !answered; fail++) {
      counting_allocator::Counting a;
      Walk w(syntax, x ? GHSRV_X_FORWARDED_FOR : 0);
      w.allocator = &a.allocator;
      a.fail_at = fail;
      std::string got = w.Read({{x ? "X-Forwarded-For" : "Forwarded",
          x ? "192.0.2.9" : "for=192.0.2.9"}});
      answered = got != "oom";
      ghsrv_forwarded_scratch_free(w.allocator, &w.scratch);
      EXPECT_EQ(a.allocations.load(), a.frees.load());
      w.allocator = ghsrv_allocator_default();
    }
    EXPECT_TRUE(answered);
  }
}

} // namespace
int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
