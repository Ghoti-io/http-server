/**
 * @file
 *
 * The shared message layer: the content-length count, which is built; the
 * date's range; and every other entry point declared and, until each rule is
 * built, saying so in both roles and both versions, writing none of its
 * outputs.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include <ghoti.io/http-server/http-server.h>

#include "../../src/message/message_internal.h"

#include <array>
#include <cstdint>
#include <cstring>
#include <set>
#include <utility>

namespace {

const GHSRV_Role kRoles[] = {GHSRV_ROLE_SERVER, GHSRV_ROLE_CLIENT};
const GHSRV_EngineKind kKinds[] = {GHSRV_ENGINE_HTTP1, GHSRV_ENGINE_HTTP2};
const GHSRV_Field kFields[] = {{"expect", 6, "100-continue", 12}};

GHSRV_MessageInfo ARequest(GHSRV_EngineKind kind) {
  GHSRV_MessageInfo m;
  std::memset(&m, 0, sizeof m);
  m.kind = kind;
  m.version_minor = kind == GHSRV_ENGINE_HTTP1 ? 1 : 0;
  m.method = "POST";
  m.method_len = 4;
  m.fields = kFields;
  m.field_count = 1;
  return m;
}

GHSRV_MessageInfo AResponse(GHSRV_EngineKind kind) {
  GHSRV_MessageInfo m = ARequest(kind);
  m.method = "HEAD";
  m.status = 200;
  m.fields = nullptr;
  m.field_count = 0;
  return m;
}

GHSRV_Outcome Untouched() {
  GHSRV_Outcome o;
  std::memset(&o, 0x5A, sizeof o);
  return o;
}

GHSRV_SentLength Start(GHSRV_ContentRule rule, int declared, uint64_t len) {
  GHSRV_SentLength c;
  std::memset(&c, 0x5A, sizeof c);
  EXPECT_EQ(ghsrv_message_length_start(&c, rule, declared, len), GHSRV_OK);
  return c;
}

}  // namespace

// ---- The content-length count ------------------------------------------------

TEST(MessageLength, FramedContentMustMeetItsDeclaredLengthExactly) {
  GHSRV_SentLength c = Start(GHSRV_CONTENT_FRAMED, 1, 10);
  EXPECT_EQ(ghsrv_message_length_end(&c), GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_message_length_add(&c, 4), GHSRV_OK);
  EXPECT_EQ(ghsrv_message_length_add(&c, 0), GHSRV_OK);
  EXPECT_EQ(ghsrv_message_length_end(&c), GHSRV_ERR_INVALID);
  // One byte past the declared length is refused, and leaves the count.
  EXPECT_EQ(ghsrv_message_length_add(&c, 7), GHSRV_ERR_INVALID);
  EXPECT_EQ(c.sent, 4u);
  EXPECT_EQ(ghsrv_message_length_add(&c, 6), GHSRV_OK);
  EXPECT_EQ(ghsrv_message_length_end(&c), GHSRV_OK);
  EXPECT_EQ(ghsrv_message_length_add(&c, 1), GHSRV_ERR_INVALID);
}

TEST(MessageLength, UndeclaredFramedContentHasNoBound) {
  GHSRV_SentLength c = Start(GHSRV_CONTENT_FRAMED, 0, 12345);
  EXPECT_EQ(c.length, 0u);
  EXPECT_EQ(ghsrv_message_length_end(&c), GHSRV_OK);
  EXPECT_EQ(ghsrv_message_length_add(&c, SIZE_MAX), GHSRV_OK);
  EXPECT_EQ(ghsrv_message_length_end(&c), GHSRV_OK);
}

// A response to HEAD or a 304 may declare the length of the content it does
// not carry: the end is not a shortfall, and any content is refused.
TEST(MessageLength, ADeclaredLengthWithNoContentIsNotAShortfall) {
  for (int declared : {0, 1}) {
    GHSRV_SentLength c = Start(GHSRV_CONTENT_NONE, declared, 5000);
    EXPECT_EQ(ghsrv_message_length_end(&c), GHSRV_OK) << declared;
    EXPECT_EQ(ghsrv_message_length_add(&c, 0), GHSRV_OK) << declared;
    EXPECT_EQ(ghsrv_message_length_add(&c, 1), GHSRV_ERR_INVALID) << declared;
    EXPECT_EQ(c.sent, 0u);
    EXPECT_EQ(ghsrv_message_length_end(&c), GHSRV_OK) << declared;
  }
}

// A 2xx to CONNECT declares no length, and its tunnel has none.
TEST(MessageLength, ATunnelDeclaresNoLength) {
  GHSRV_SentLength c;
  EXPECT_EQ(ghsrv_message_length_start(&c, GHSRV_CONTENT_TUNNEL, 1, 10),
      GHSRV_ERR_INVALID);
  c = Start(GHSRV_CONTENT_TUNNEL, 0, 0);
  EXPECT_EQ(ghsrv_message_length_add(&c, 1 << 20), GHSRV_OK);
  EXPECT_EQ(ghsrv_message_length_end(&c), GHSRV_OK);
}

TEST(MessageLength, RefusesNullAndARuleOutsideTheEnum) {
  GHSRV_SentLength c;
  std::memset(&c, 0x5A, sizeof c);
  const GHSRV_SentLength untouched = c;
  EXPECT_EQ(ghsrv_message_length_start(nullptr, GHSRV_CONTENT_FRAMED, 0, 0),
      GHSRV_ERR_INVALID);
  // 0 and 4 lie within the range the enumeration can hold.
  for (int rule : {0, 4}) {
    EXPECT_EQ(ghsrv_message_length_start(
                  &c, static_cast<GHSRV_ContentRule>(rule), 0, 0),
        GHSRV_ERR_INVALID)
        << rule;
  }
  EXPECT_EQ(std::memcmp(&c, &untouched, sizeof c), 0);
  EXPECT_EQ(ghsrv_message_length_add(nullptr, 1), GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_message_length_end(nullptr), GHSRV_ERR_INVALID);
}

// ---- The date (RFC 9110 sections 5.6.7 and 6.6.1) --------------------------------

// An IMF-fixdate has a four-digit year: years 1 to 9999, and nothing outside.
TEST(MessageDate, RefusesATimeOutsideYearsOneTo9999) {
  char out[GHSRV_DATE_LENGTH + 1];
  for (int64_t t : {GHSRV_DATE_MIN - 1, GHSRV_DATE_MAX + 1, INT64_MIN,
           INT64_MAX}) {
    std::memset(out, 'x', sizeof out);
    EXPECT_EQ(ghsrv_message_date(t, out), GHSRV_ERR_INVALID) << t;
    for (char c : out) {
      EXPECT_EQ(c, 'x');
    }
  }
  EXPECT_EQ(ghsrv_message_date(0, nullptr), GHSRV_ERR_INVALID);
}

// RFC 9110 section 5.6.7's own example, the two ends of the range, the epoch,
// a second before it, and a leap day.
TEST(MessageDate, WritesAnImfFixdate) {
  const struct {
    int64_t t;
    const char * want;
  } cases[] = {
      {784111777, "Sun, 06 Nov 1994 08:49:37 GMT"},
      {0, "Thu, 01 Jan 1970 00:00:00 GMT"},
      {-1, "Wed, 31 Dec 1969 23:59:59 GMT"},
      {951782400, "Tue, 29 Feb 2000 00:00:00 GMT"},
      {GHSRV_DATE_MIN, "Mon, 01 Jan 0001 00:00:00 GMT"},
      {GHSRV_DATE_MAX, "Fri, 31 Dec 9999 23:59:59 GMT"},
  };
  for (const auto & c : cases) {
    char out[GHSRV_DATE_LENGTH + 1];
    ASSERT_EQ(ghsrv_message_date(c.t, out), GHSRV_OK) << c.t;
    EXPECT_STREQ(out, c.want) << c.t;
    EXPECT_EQ(std::strlen(out), size_t{GHSRV_DATE_LENGTH});
  }
}

// ---- Expect (RFC 9110 section 10.1.1) ---------------------------------------------

namespace {

GHSRV_ExchangeState NoState() {
  GHSRV_ExchangeState s;
  std::memset(&s, 0, sizeof s);
  return s;
}

GHSRV_ExpectAction ExpectAt(GHSRV_Role role, const GHSRV_MessageInfo & m,
    GHSRV_ExpectPoint at, const GHSRV_ExchangeState & state) {
  auto action = static_cast<GHSRV_ExpectAction>(0x5A);
  EXPECT_EQ(ghsrv_message_expect(role, &m, at, &state, &action), GHSRV_OK);
  return action;
}

}  // namespace

TEST(MessageExpect, HundredContinueIsSentWhenTheContentIsFirstWanted) {
  for (GHSRV_EngineKind kind : kKinds) {
    const GHSRV_MessageInfo m = ARequest(kind);
    GHSRV_ExchangeState s = NoState();
    EXPECT_EQ(ExpectAt(GHSRV_ROLE_SERVER, m, GHSRV_EXPECT_AT_HEAD, s),
        GHSRV_EXPECT_NONE);
    EXPECT_EQ(ExpectAt(GHSRV_ROLE_SERVER, m, GHSRV_EXPECT_AT_CONTENT_WANTED, s),
        GHSRV_EXPECT_CONTINUE);
    s.continue_sent = 1;
    EXPECT_EQ(ExpectAt(GHSRV_ROLE_SERVER, m, GHSRV_EXPECT_AT_CONTENT_WANTED, s),
        GHSRV_EXPECT_NONE);
    EXPECT_EQ(ExpectAt(GHSRV_ROLE_SERVER, m, GHSRV_EXPECT_AT_FINAL_RESPONSE, s),
        GHSRV_EXPECT_NONE);
  }
}

// A 100 is never sent once content has arrived (the client is sending; RFC
// 9110 lets the server omit it), nor after the response has started.
TEST(MessageExpect, NoHundredAfterContentHasArrivedOrTheResponseStarted) {
  const GHSRV_MessageInfo m = ARequest(GHSRV_ENGINE_HTTP1);
  GHSRV_ExchangeState s = NoState();
  s.content_received = 1;
  EXPECT_EQ(ExpectAt(GHSRV_ROLE_SERVER, m, GHSRV_EXPECT_AT_CONTENT_WANTED, s),
      GHSRV_EXPECT_NONE);
  s = NoState();
  s.content_complete = 1;
  EXPECT_EQ(ExpectAt(GHSRV_ROLE_SERVER, m, GHSRV_EXPECT_AT_CONTENT_WANTED, s),
      GHSRV_EXPECT_NONE);
  s = NoState();
  s.response_started = 1;
  EXPECT_EQ(ExpectAt(GHSRV_ROLE_SERVER, m, GHSRV_EXPECT_AT_CONTENT_WANTED, s),
      GHSRV_EXPECT_NONE);
}

// A request with no content asks for nothing by expecting 100: no 100 when
// the content is wanted, and no close after a final response (RFC 9110
// section 10.1.1).
TEST(MessageExpect, NoContentNeedsNoHundredAndNoClose) {
  const GHSRV_MessageInfo m = ARequest(GHSRV_ENGINE_HTTP1);
  GHSRV_ExchangeState s = NoState();
  s.no_content = 1;
  EXPECT_EQ(ExpectAt(GHSRV_ROLE_SERVER, m, GHSRV_EXPECT_AT_CONTENT_WANTED, s),
      GHSRV_EXPECT_NONE);
  EXPECT_EQ(ExpectAt(GHSRV_ROLE_SERVER, m, GHSRV_EXPECT_AT_FINAL_RESPONSE, s),
      GHSRV_EXPECT_NONE);
}

// A final response with no 100 to an incomplete HTTP/1.1 request closes the
// connection after it; HTTP/2 resets the stream instead, elsewhere.
TEST(MessageExpect, AFinalResponseWithoutAHundredClosesHttp1) {
  GHSRV_ExchangeState s = NoState();
  EXPECT_EQ(ExpectAt(GHSRV_ROLE_SERVER, ARequest(GHSRV_ENGINE_HTTP1),
                GHSRV_EXPECT_AT_FINAL_RESPONSE, s),
      GHSRV_EXPECT_CLOSE_AFTER);
  s.content_received = 1;
  EXPECT_EQ(ExpectAt(GHSRV_ROLE_SERVER, ARequest(GHSRV_ENGINE_HTTP1),
                GHSRV_EXPECT_AT_FINAL_RESPONSE, s),
      GHSRV_EXPECT_CLOSE_AFTER);
  s.content_complete = 1;
  EXPECT_EQ(ExpectAt(GHSRV_ROLE_SERVER, ARequest(GHSRV_ENGINE_HTTP1),
                GHSRV_EXPECT_AT_FINAL_RESPONSE, s),
      GHSRV_EXPECT_NONE);
  EXPECT_EQ(ExpectAt(GHSRV_ROLE_SERVER, ARequest(GHSRV_ENGINE_HTTP2),
                GHSRV_EXPECT_AT_FINAL_RESPONSE, NoState()),
      GHSRV_EXPECT_NONE);
}

TEST(MessageExpect, HttpOneZeroIgnoresEveryExpectation) {
  GHSRV_MessageInfo m = ARequest(GHSRV_ENGINE_HTTP1);
  m.version_minor = 0;
  const GHSRV_Field odd[] = {{"Expect", 6, "something-else", 14}};
  for (int which = 0; which < 2; which++) {
    if (which == 1) {
      m.fields = odd;
    }
    for (int at = GHSRV_EXPECT_AT_HEAD; at <= GHSRV_EXPECT_AT_FINAL_RESPONSE;
         at++) {
      EXPECT_EQ(ExpectAt(GHSRV_ROLE_SERVER, m,
                    static_cast<GHSRV_ExpectPoint>(at), NoState()),
          GHSRV_EXPECT_NONE)
          << at;
    }
  }
}

// Any member other than 100-continue, in any Expect line, is answered 417;
// the list's empty members and whitespace are skipped and case is ignored.
TEST(MessageExpect, AnotherExpectationFailsAndTheFieldIsAList) {
  GHSRV_MessageInfo m = ARequest(GHSRV_ENGINE_HTTP1);
  const GHSRV_Field mixed[] = {{"EXPECT", 6, " , 100-Continue ,", 17},
      {"x", 1, "y", 1}, {"expect", 6, "100-continue, foo", 17}};
  m.fields = mixed;
  m.field_count = 3;
  EXPECT_EQ(ExpectAt(GHSRV_ROLE_SERVER, m, GHSRV_EXPECT_AT_HEAD, NoState()),
      GHSRV_EXPECT_FAILED);
  m.field_count = 2;
  EXPECT_EQ(ExpectAt(GHSRV_ROLE_SERVER, m, GHSRV_EXPECT_AT_HEAD, NoState()),
      GHSRV_EXPECT_NONE);
  EXPECT_EQ(ExpectAt(GHSRV_ROLE_SERVER, m, GHSRV_EXPECT_AT_CONTENT_WANTED,
                NoState()),
      GHSRV_EXPECT_CONTINUE);
  const GHSRV_Field empty[] = {{"expect", 6, nullptr, 0}};
  m.fields = empty;
  m.field_count = 1;
  EXPECT_EQ(ExpectAt(GHSRV_ROLE_SERVER, m, GHSRV_EXPECT_AT_CONTENT_WANTED,
                NoState()),
      GHSRV_EXPECT_NONE);
}

TEST(MessageExpect, AClientWaitsForTheHundred) {
  const GHSRV_MessageInfo m = ARequest(GHSRV_ENGINE_HTTP1);
  GHSRV_ExchangeState s = NoState();
  EXPECT_EQ(ExpectAt(GHSRV_ROLE_CLIENT, m, GHSRV_EXPECT_AT_CONTENT_WANTED, s),
      GHSRV_EXPECT_CONTINUE);
  s.continue_sent = 1;
  EXPECT_EQ(ExpectAt(GHSRV_ROLE_CLIENT, m, GHSRV_EXPECT_AT_CONTENT_WANTED, s),
      GHSRV_EXPECT_NONE);
}

TEST(MessageExpect, RefusesBadArguments) {
  const GHSRV_MessageInfo m = ARequest(GHSRV_ENGINE_HTTP1);
  const GHSRV_ExchangeState s = NoState();
  GHSRV_ExpectAction a;
  EXPECT_EQ(ghsrv_message_expect(static_cast<GHSRV_Role>(0), &m,
                GHSRV_EXPECT_AT_HEAD, &s, &a),
      GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_message_expect(GHSRV_ROLE_SERVER, &m,
                static_cast<GHSRV_ExpectPoint>(0), &s, &a),
      GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_message_expect(GHSRV_ROLE_SERVER, nullptr,
                GHSRV_EXPECT_AT_HEAD, &s, &a),
      GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_message_expect(GHSRV_ROLE_SERVER, &m, GHSRV_EXPECT_AT_HEAD,
                nullptr, &a),
      GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_message_expect(GHSRV_ROLE_SERVER, &m, GHSRV_EXPECT_AT_HEAD,
                &s, nullptr),
      GHSRV_ERR_INVALID);
}

// ---- The content rule (RFC 9110 sections 6.4.1, 9.3.2, 9.3.6) --------------------

TEST(MessageContent, HeadOneXxTwoOhFourAndThreeOhFourCarryNone) {
  for (GHSRV_Role role : kRoles) {
    for (GHSRV_EngineKind kind : kKinds) {
      GHSRV_MessageInfo m = AResponse(kind);
      GHSRV_ContentRule rule;
      // A response to HEAD, whatever its status.
      for (uint16_t status : {200, 404, 500}) {
        m.status = status;
        ASSERT_EQ(ghsrv_message_content_rule(role, &m, &rule), GHSRV_OK);
        EXPECT_EQ(rule, GHSRV_CONTENT_NONE) << status;
      }
      m.method = "GET";
      m.method_len = 3;
      for (uint16_t status : {100, 103, 199, 204, 304}) {
        m.status = status;
        ASSERT_EQ(ghsrv_message_content_rule(role, &m, &rule), GHSRV_OK);
        EXPECT_EQ(rule, GHSRV_CONTENT_NONE) << status;
      }
      for (uint16_t status : {200, 205, 302, 404, 599}) {
        m.status = status;
        ASSERT_EQ(ghsrv_message_content_rule(role, &m, &rule), GHSRV_OK);
        EXPECT_EQ(rule, GHSRV_CONTENT_FRAMED) << status;
      }
    }
  }
}

TEST(MessageContent, ATwoXxToConnectIsATunnelAndOnlyThat) {
  GHSRV_MessageInfo m = AResponse(GHSRV_ENGINE_HTTP1);
  m.method = "CONNECT";
  m.method_len = 7;
  GHSRV_ContentRule rule;
  for (uint16_t status : {200, 299}) {
    m.status = status;
    ASSERT_EQ(ghsrv_message_content_rule(GHSRV_ROLE_SERVER, &m, &rule),
        GHSRV_OK);
    EXPECT_EQ(rule, GHSRV_CONTENT_TUNNEL);
  }
  m.status = 407;
  ASSERT_EQ(ghsrv_message_content_rule(GHSRV_ROLE_SERVER, &m, &rule), GHSRV_OK);
  EXPECT_EQ(rule, GHSRV_CONTENT_FRAMED);
  // Methods are case-sensitive: "connect" is not CONNECT.
  m.method = "connect";
  m.status = 200;
  ASSERT_EQ(ghsrv_message_content_rule(GHSRV_ROLE_SERVER, &m, &rule), GHSRV_OK);
  EXPECT_EQ(rule, GHSRV_CONTENT_FRAMED);
}

TEST(MessageContent, RefusesBadArguments) {
  GHSRV_MessageInfo m = AResponse(GHSRV_ENGINE_HTTP1);
  GHSRV_ContentRule rule;
  for (uint16_t status : {0, 99, 600}) {
    m.status = status;
    EXPECT_EQ(ghsrv_message_content_rule(GHSRV_ROLE_SERVER, &m, &rule),
        GHSRV_ERR_INVALID);
  }
  m.status = 200;
  EXPECT_EQ(ghsrv_message_content_rule(GHSRV_ROLE_SERVER, nullptr, &rule),
      GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_message_content_rule(GHSRV_ROLE_SERVER, &m, nullptr),
      GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_message_content_rule(static_cast<GHSRV_Role>(3), &m, &rule),
      GHSRV_ERR_INVALID);
}

// ---- The fields the library owns -------------------------------------------------

namespace {

GHSRV_Result CheckOne(GHSRV_Role role, GHSRV_EngineKind kind, const char * name,
    const char * value) {
  GHSRV_Field f = {name, std::strlen(name), value, std::strlen(value)};
  GHSRV_MessageInfo m = AResponse(kind);
  m.fields = &f;
  m.field_count = 1;
  return ghsrv_message_check_fields(role, &m);
}

}  // namespace

TEST(MessageFields, TheFramingAndConnectionFieldsAreTheLibrarys) {
  for (GHSRV_Role role : kRoles) {
    for (GHSRV_EngineKind kind : kKinds) {
      for (const char * name : {"Content-Length", "content-length",
               "TRANSFER-ENCODING", "Connection", "Keep-Alive",
               "Proxy-Connection", "Upgrade"}) {
        EXPECT_EQ(CheckOne(role, kind, name, "1"), GHSRV_ERR_INVALID) << name;
      }
      EXPECT_EQ(CheckOne(role, kind, "Content-Type", "text/plain"), GHSRV_OK);
      EXPECT_EQ(CheckOne(role, kind, "Server", "x"), GHSRV_OK);
    }
  }
  // A server writes Date; a client writes Host from the authority; HTTP/2
  // refuses TE as connection-specific (RFC 9113 section 8.2.2).
  EXPECT_EQ(CheckOne(GHSRV_ROLE_SERVER, GHSRV_ENGINE_HTTP1, "date", "x"),
      GHSRV_ERR_INVALID);
  EXPECT_EQ(CheckOne(GHSRV_ROLE_CLIENT, GHSRV_ENGINE_HTTP1, "date", "x"),
      GHSRV_OK);
  EXPECT_EQ(CheckOne(GHSRV_ROLE_CLIENT, GHSRV_ENGINE_HTTP1, "Host", "x"),
      GHSRV_ERR_INVALID);
  EXPECT_EQ(CheckOne(GHSRV_ROLE_SERVER, GHSRV_ENGINE_HTTP1, "Host", "x"),
      GHSRV_OK);
  EXPECT_EQ(CheckOne(GHSRV_ROLE_SERVER, GHSRV_ENGINE_HTTP2, "TE", "trailers"),
      GHSRV_ERR_INVALID);
  EXPECT_EQ(CheckOne(GHSRV_ROLE_SERVER, GHSRV_ENGINE_HTTP1, "TE", "trailers"),
      GHSRV_OK);
}

// No field may carry a line break or another control character, and every
// name is a token: nothing an application passes can split the head.
TEST(MessageFields, NoFieldCanSplitTheHead) {
  for (const char * value : {"a\r\nX-Injected: 1", "a\nb", "a\rb", "\x7f"}) {
    EXPECT_EQ(CheckOne(GHSRV_ROLE_SERVER, GHSRV_ENGINE_HTTP1, "X-A", value),
        GHSRV_ERR_INVALID)
        << value;
  }
  GHSRV_Field nul = {"X-A", 3, "a\0b", 3};
  GHSRV_MessageInfo m = AResponse(GHSRV_ENGINE_HTTP1);
  m.fields = &nul;
  m.field_count = 1;
  EXPECT_EQ(ghsrv_message_check_fields(GHSRV_ROLE_SERVER, &m),
      GHSRV_ERR_INVALID);
  for (const char * name : {"X A", "X:A", "X\r\nA", "(x)", "x@y"}) {
    EXPECT_EQ(CheckOne(GHSRV_ROLE_SERVER, GHSRV_ENGINE_HTTP1, name, "1"),
        GHSRV_ERR_INVALID)
        << name;
  }
  EXPECT_EQ(CheckOne(GHSRV_ROLE_SERVER, GHSRV_ENGINE_HTTP1, "X-A",
                "tab\tand obs-text \xC3\xA9"),
      GHSRV_OK);
  EXPECT_EQ(CheckOne(GHSRV_ROLE_SERVER, GHSRV_ENGINE_HTTP1,
                "!#$%&'*+-.^_`|~09azAZ", ""),
      GHSRV_OK);
}

// ---- Refusals (RFC 9112; RFC 9110 sections 5.4, 15) -------------------------------

TEST(MessageRefusal, EachCauseHasItsStatusAndClosesHttp1) {
  const struct {
    GHSRV_RefusalCause cause;
    uint16_t status;
  } rows[] = {
      {GHSRV_REFUSE_MALFORMED, 400},
      {GHSRV_REFUSE_VERSION, 505},
      {GHSRV_REFUSE_TRANSFER_CODING, 501},
      {GHSRV_REFUSE_TARGET, 414},
      {GHSRV_REFUSE_METHOD, 501},
      {GHSRV_REFUSE_FIELDS, 431},
      {GHSRV_REFUSE_BODY, 413},
      {GHSRV_REFUSE_CHUNK_LINE, 400},
      {GHSRV_REFUSE_TRAILERS, 431},
      {GHSRV_REFUSE_OUT_OF_MEMORY, 503},
      {GHSRV_REFUSE_INTERNAL, 500},
      {GHSRV_REFUSE_OVER_BUDGET, 503},
      {GHSRV_REFUSE_DRAINING, 503},
      {GHSRV_REFUSE_MISDIRECTED, 421},
      {GHSRV_REFUSE_EXPECTATION, 417},
      {GHSRV_REFUSE_CONNECT_PROTOCOL, 501},
  };
  static_assert(sizeof rows / sizeof rows[0] ==
          GHSRV_REFUSE_CONNECT_PROTOCOL - GHSRV_REFUSE_MALFORMED + 1,
      "every cause with an outcome has a row");
  for (const auto & r : rows) {
    GHSRV_ExchangeState s = NoState();
    GHSRV_Outcome o = Untouched();
    ASSERT_EQ(ghsrv_message_refusal_outcome(GHSRV_ROLE_SERVER,
                  GHSRV_ENGINE_HTTP1, r.cause, &s, &o),
        GHSRV_OK);
    EXPECT_EQ(o.action, GHSRV_OUTCOME_RESPOND_AND_CLOSE) << r.cause;
    EXPECT_EQ(o.status, r.status) << r.cause;
    EXPECT_EQ(o.cancel_handler, 0);
    // Once the head is sent no status can follow: the connection is closed
    // and the response is left incomplete; a dispatched handler is canceled.
    s.response_started = 1;
    s.dispatched = 1;
    o = Untouched();
    ASSERT_EQ(ghsrv_message_refusal_outcome(GHSRV_ROLE_SERVER,
                  GHSRV_ENGINE_HTTP1, r.cause, &s, &o),
        GHSRV_OK);
    EXPECT_EQ(o.action, GHSRV_OUTCOME_CLOSE) << r.cause;
    EXPECT_EQ(o.status, 0);
    EXPECT_EQ(o.cancel_handler, 1);
  }
}

namespace {

GHSRV_Outcome H2Refuse(GHSRV_RefusalCause cause,
    const GHSRV_ExchangeState & s) {
  GHSRV_Outcome o = Untouched();
  EXPECT_EQ(ghsrv_message_refusal_outcome(GHSRV_ROLE_SERVER,
                GHSRV_ENGINE_HTTP2, cause, &s, &o),
      GHSRV_OK)
      << cause;
  return o;
}

}  // namespace

// RFC 9113 sections 8.1 and 8.7: a refusal is one stream's, REFUSED_STREAM is
// only for a request nothing has seen, and any other refusal is answered with
// its status while one can still be sent.
TEST(MessageRefusal, Http2OutcomesAreTheTable) {
  for (int c = GHSRV_REFUSE_MALFORMED; c <= GHSRV_REFUSE_CONNECT_PROTOCOL; c++) {
    const auto cause = static_cast<GHSRV_RefusalCause>(c);
    const bool retry = cause == GHSRV_REFUSE_OVER_BUDGET ||
        cause == GHSRV_REFUSE_DRAINING;
    GHSRV_ExchangeState s = NoState();
    GHSRV_Outcome h1 = Untouched();
    ASSERT_EQ(ghsrv_message_refusal_outcome(GHSRV_ROLE_SERVER,
                  GHSRV_ENGINE_HTTP1, cause, &s, &h1),
        GHSRV_OK);
    GHSRV_Outcome o = H2Refuse(cause, s);
    if (retry) {
      EXPECT_EQ(o.action, GHSRV_OUTCOME_RESET_STREAM)
          << "[check: h2-unprocessed-is-refused-stream] " << c;
      EXPECT_EQ(o.status, 0);
      EXPECT_EQ(o.code, 0x7u) << c;  // REFUSED_STREAM
    } else {
      EXPECT_EQ(o.action, GHSRV_OUTCOME_RESPOND_AND_RESET) << c;
      EXPECT_EQ(o.status, h1.status) << c;
      EXPECT_EQ(o.code, 0x0u) << c;  // NO_ERROR
    }
    EXPECT_EQ(o.cancel_handler, 0) << c;

    s.dispatched = 1;
    o = H2Refuse(cause, s);
    EXPECT_EQ(o.action, GHSRV_OUTCOME_RESPOND_AND_RESET)
        << "[check: h2-dispatched-is-never-refused-stream] " << c;
    EXPECT_EQ(o.status, h1.status) << c;
    EXPECT_EQ(o.cancel_handler, 1) << c;

    s.response_started = 1;
    o = H2Refuse(cause, s);
    EXPECT_EQ(o.action, GHSRV_OUTCOME_RESET_STREAM) << c;
    EXPECT_EQ(o.status, 0) << c;
    const uint32_t code = cause == GHSRV_REFUSE_MALFORMED ? 0x1u
        : cause == GHSRV_REFUSE_OUT_OF_MEMORY ||
              cause == GHSRV_REFUSE_INTERNAL
        ? 0x2u
        : 0x8u;
    EXPECT_EQ(o.code, code) << c;
    EXPECT_EQ(o.cancel_handler, 1) << c;
  }
}

TEST(MessageRefusal, TheClientsTablesAreBuiltWithItsEngines) {
  GHSRV_ExchangeState s = NoState();
  for (int cause = GHSRV_REFUSE_MALFORMED; cause <= GHSRV_REFUSE_CONNECT_PROTOCOL;
       cause++) {
    for (auto [role, kind] : {std::pair{GHSRV_ROLE_CLIENT, GHSRV_ENGINE_HTTP1},
             std::pair{GHSRV_ROLE_CLIENT, GHSRV_ENGINE_HTTP2}}) {
      GHSRV_Outcome o = Untouched();
      const GHSRV_Outcome untouched = o;
      EXPECT_EQ(ghsrv_message_refusal_outcome(role, kind,
                    static_cast<GHSRV_RefusalCause>(cause), &s, &o),
          GHSRV_ERR_UNSUPPORTED);
      EXPECT_EQ(std::memcmp(&o, &untouched, sizeof o), 0);
    }
  }
  GHSRV_Outcome o;
  // A 425 is written by the engines themselves, only before a dispatch, and
  // has no row.
  for (int cause : {0, static_cast<int>(GHSRV_REFUSE_TOO_EARLY),
           GHSRV_REFUSE_TOO_EARLY + 1}) {
    EXPECT_EQ(ghsrv_message_refusal_outcome(GHSRV_ROLE_SERVER,
                  GHSRV_ENGINE_HTTP1, static_cast<GHSRV_RefusalCause>(cause),
                  &s, &o),
        GHSRV_ERR_INVALID);
  }
  EXPECT_EQ(ghsrv_message_refusal_outcome(GHSRV_ROLE_SERVER,
                GHSRV_ENGINE_HTTP1, GHSRV_REFUSE_MALFORMED, nullptr, &o),
      GHSRV_ERR_INVALID);
}

// ---- Timeouts (their outcomes, HTTP/1.1) ----------------------------------------

namespace {

GHSRV_Outcome Fire(GHSRV_TimeoutKind which, const GHSRV_ExchangeState & s) {
  GHSRV_Outcome o = Untouched();
  EXPECT_EQ(ghsrv_message_timeout_outcome(GHSRV_ROLE_SERVER, GHSRV_ENGINE_HTTP1,
                which, &s, &o),
      GHSRV_OK)
      << which;
  return o;
}

}  // namespace

TEST(MessageTimeout, Http1OutcomesAreTheTable) {
  GHSRV_ExchangeState s = NoState();
  GHSRV_Outcome o = Fire(GHSRV_TIMEOUT_H1_IDLE, s);
  EXPECT_EQ(o.action, GHSRV_OUTCOME_STAGED_CLOSE);
  o = Fire(GHSRV_TIMEOUT_H1_HEAD, s);
  EXPECT_EQ(o.action, GHSRV_OUTCOME_CLOSE);
  s.head_byte_seen = 1;
  o = Fire(GHSRV_TIMEOUT_H1_HEAD, s);
  EXPECT_EQ(o.action, GHSRV_OUTCOME_RESPOND_AND_CLOSE);
  EXPECT_EQ(o.status, 408);
  s.dispatched = 1;
  o = Fire(GHSRV_TIMEOUT_BODY_PROGRESS, s);
  EXPECT_EQ(o.action, GHSRV_OUTCOME_RESPOND_AND_CLOSE);
  EXPECT_EQ(o.status, 408);
  EXPECT_EQ(o.cancel_handler, 1);
  s.response_started = 1;
  o = Fire(GHSRV_TIMEOUT_BODY_PROGRESS, s);
  EXPECT_EQ(o.action, GHSRV_OUTCOME_CLOSE);
  EXPECT_EQ(o.cancel_handler, 1);
  o = Fire(GHSRV_TIMEOUT_WRITE_PROGRESS, s);
  EXPECT_EQ(o.action, GHSRV_OUTCOME_CLOSE);
  EXPECT_EQ(o.cancel_handler, 1);
  o = Fire(GHSRV_TIMEOUT_LINGER, s);
  EXPECT_EQ(o.action, GHSRV_OUTCOME_CLOSE);
  EXPECT_EQ(o.cancel_handler, 0);
  o = Fire(GHSRV_TIMEOUT_DRAIN, s);
  EXPECT_EQ(o.action, GHSRV_OUTCOME_CLOSE);
  EXPECT_EQ(o.cancel_handler, 1);
  s.urls_left = 1;
  EXPECT_EQ(Fire(GHSRV_TIMEOUT_REVOCATION_URL, s).action,
      GHSRV_OUTCOME_NEXT_URL);
  s.urls_left = 0;
  EXPECT_EQ(Fire(GHSRV_TIMEOUT_REVOCATION_URL, s).action,
      GHSRV_OUTCOME_UNAVAILABLE);
  EXPECT_EQ(Fire(GHSRV_TIMEOUT_WS_IDLE, s).code, 1000u);
  // HTTP/2's own timeouts are not HTTP/1.1's.
  for (GHSRV_TimeoutKind k : {GHSRV_TIMEOUT_H2_HEADER_BLOCK,
           GHSRV_TIMEOUT_H2_PREFACE, GHSRV_TIMEOUT_H2_IDLE,
           GHSRV_TIMEOUT_H2_SETTINGS_ACK,
           GHSRV_TIMEOUT_H2_CONNECTION_WRITE}) {
    EXPECT_EQ(ghsrv_message_timeout_outcome(GHSRV_ROLE_SERVER,
                  GHSRV_ENGINE_HTTP1, k, &s, &o),
        GHSRV_ERR_INVALID);
  }
}

// A stream's timeout ends that stream; what the whole connection waits for
// ends the connection, with the code of RFC 9113 section 7 that names why.
TEST(MessageTimeout, Http2OutcomesAreTheTable) {
  const struct {
    GHSRV_TimeoutKind kind;
    GHSRV_OutcomeAction action;
    uint32_t code;
    int cancel;
  } rows[] = {
      {GHSRV_TIMEOUT_H2_PREFACE, GHSRV_OUTCOME_GOAWAY, 0x1, 1},
      {GHSRV_TIMEOUT_H2_SETTINGS_ACK, GHSRV_OUTCOME_GOAWAY, 0x4, 1},
      {GHSRV_TIMEOUT_H2_HEADER_BLOCK, GHSRV_OUTCOME_GOAWAY, 0xb, 1},
      {GHSRV_TIMEOUT_H2_IDLE, GHSRV_OUTCOME_GOAWAY, 0x0, 1},
      {GHSRV_TIMEOUT_BODY_PROGRESS, GHSRV_OUTCOME_RESET_STREAM, 0x8, 1},
      {GHSRV_TIMEOUT_WRITE_PROGRESS, GHSRV_OUTCOME_RESET_STREAM, 0x8, 1},
      {GHSRV_TIMEOUT_H2_CONNECTION_WRITE, GHSRV_OUTCOME_GOAWAY, 0xb, 1},
      {GHSRV_TIMEOUT_WS_CLOSE, GHSRV_OUTCOME_RESET_STREAM, 0x8, 0},
      {GHSRV_TIMEOUT_WS_PING, GHSRV_OUTCOME_WS_PING, 0, 0},
      {GHSRV_TIMEOUT_WS_IDLE, GHSRV_OUTCOME_WS_CLOSE, 1000, 0},
      {GHSRV_TIMEOUT_DRAIN, GHSRV_OUTCOME_CLOSE, 0, 1},
      {GHSRV_TIMEOUT_LINGER, GHSRV_OUTCOME_CLOSE, 0, 0},
      {GHSRV_TIMEOUT_REVOCATION_FETCH, GHSRV_OUTCOME_UNAVAILABLE, 0, 0},
      {GHSRV_TIMEOUT_REVOCATION_URL, GHSRV_OUTCOME_UNAVAILABLE, 0, 0},
  };
  GHSRV_ExchangeState s = NoState();
  s.dispatched = 1;
  for (const auto & r : rows) {
    GHSRV_Outcome o = Untouched();
    ASSERT_EQ(ghsrv_message_timeout_outcome(GHSRV_ROLE_SERVER,
                  GHSRV_ENGINE_HTTP2, r.kind, &s, &o),
        GHSRV_OK)
        << r.kind;
    if (r.kind == GHSRV_TIMEOUT_WRITE_PROGRESS) {
      EXPECT_EQ(o.action, r.action) << "[check: h2-write-timeout-is-a-stream]";
    } else {
      EXPECT_EQ(o.action, r.action) << r.kind;
    }
    EXPECT_EQ(o.code, r.code) << r.kind;
    EXPECT_EQ(o.status, 0) << r.kind;
    EXPECT_EQ(o.cancel_handler, r.cancel) << r.kind;
  }
  for (GHSRV_TimeoutKind k : {GHSRV_TIMEOUT_H1_HEAD, GHSRV_TIMEOUT_H1_IDLE,
           GHSRV_TIMEOUT_PHA_ANSWER}) {
    GHSRV_Outcome o = Untouched();
    EXPECT_EQ(ghsrv_message_timeout_outcome(GHSRV_ROLE_SERVER,
                  GHSRV_ENGINE_HTTP2, k, &s, &o),
        GHSRV_ERR_INVALID)
        << k;
  }
}

TEST(MessageTimeout, TheClientsTablesAreBuiltWithItsEngines) {
  GHSRV_ExchangeState s = NoState();
  for (int which = GHSRV_TIMEOUT_H1_HEAD; which <= GHSRV_TIMEOUT_DRAIN;
       which++) {
    for (auto [role, kind] : {std::pair{GHSRV_ROLE_CLIENT, GHSRV_ENGINE_HTTP2},
             std::pair{GHSRV_ROLE_CLIENT, GHSRV_ENGINE_HTTP1}}) {
      GHSRV_Outcome o = Untouched();
      EXPECT_EQ(ghsrv_message_timeout_outcome(role, kind,
                    static_cast<GHSRV_TimeoutKind>(which), &s, &o),
          GHSRV_ERR_UNSUPPORTED);
    }
  }
}

// ---- The timeout kinds are the timeouts ------------------------------------------

namespace {

struct TimeoutRow {
  uint32_t GHSRV_Timeouts::*member;
  GHSRV_TimeoutKind kind;
};

// Each field of GHSRV_Timeouts and the kind that names it firing. A progress
// rule's four fields (stall, rate, window, grace) are one kind, because they
// are one rule. The array's size is tied to the struct's, so a timeout added
// to the struct fails to compile until it is given a kind here.
constexpr std::array<TimeoutRow, 20> kRows = {{
    {&GHSRV_Timeouts::h1_head_ms, GHSRV_TIMEOUT_H1_HEAD},
    {&GHSRV_Timeouts::h1_idle_ms, GHSRV_TIMEOUT_H1_IDLE},
    {&GHSRV_Timeouts::h2_header_block_ms, GHSRV_TIMEOUT_H2_HEADER_BLOCK},
    {&GHSRV_Timeouts::h2_idle_ms, GHSRV_TIMEOUT_H2_IDLE},
    {&GHSRV_Timeouts::h2_settings_ack_ms, GHSRV_TIMEOUT_H2_SETTINGS_ACK},
    {&GHSRV_Timeouts::body_stall_ms, GHSRV_TIMEOUT_BODY_PROGRESS},
    {&GHSRV_Timeouts::body_min_bytes_per_second, GHSRV_TIMEOUT_BODY_PROGRESS},
    {&GHSRV_Timeouts::body_rate_window_ms, GHSRV_TIMEOUT_BODY_PROGRESS},
    {&GHSRV_Timeouts::body_rate_grace_ms, GHSRV_TIMEOUT_BODY_PROGRESS},
    {&GHSRV_Timeouts::write_stall_ms, GHSRV_TIMEOUT_WRITE_PROGRESS},
    {&GHSRV_Timeouts::write_min_bytes_per_second,
        GHSRV_TIMEOUT_WRITE_PROGRESS},
    {&GHSRV_Timeouts::write_rate_window_ms, GHSRV_TIMEOUT_WRITE_PROGRESS},
    {&GHSRV_Timeouts::write_rate_grace_ms, GHSRV_TIMEOUT_WRITE_PROGRESS},
    {&GHSRV_Timeouts::pha_answer_ms, GHSRV_TIMEOUT_PHA_ANSWER},
    {&GHSRV_Timeouts::revocation_fetch_ms, GHSRV_TIMEOUT_REVOCATION_FETCH},
    {&GHSRV_Timeouts::revocation_url_ms, GHSRV_TIMEOUT_REVOCATION_URL},
    {&GHSRV_Timeouts::ws_close_ms, GHSRV_TIMEOUT_WS_CLOSE},
    {&GHSRV_Timeouts::ws_ping_interval_ms, GHSRV_TIMEOUT_WS_PING},
    {&GHSRV_Timeouts::ws_idle_ms, GHSRV_TIMEOUT_WS_IDLE},
    {&GHSRV_Timeouts::linger_ms, GHSRV_TIMEOUT_LINGER},
}};
static_assert(kRows.size() * sizeof(uint32_t) == sizeof(GHSRV_Timeouts),
    "GHSRV_Timeouts changed: give every field its GHSRV_TimeoutKind here");

constexpr bool RowsDistinct() {
  for (size_t i = 0; i < kRows.size(); i++) {
    for (size_t j = i + 1; j < kRows.size(); j++) {
      if (kRows[i].member == kRows[j].member) {
        return false;
      }
    }
  }
  return true;
}
static_assert(RowsDistinct(), "a field of GHSRV_Timeouts is listed twice");

}  // namespace

// The kinds are exactly the struct's timeouts, the drain, and the two that
// run on another kind's fields: every other kind names some field, and every
// field names a kind in the enum.
TEST(MessageDeclared, EveryTimeoutHasAKindAndEveryKindATimeout) {
  std::set<int> named;
  for (const TimeoutRow & row : kRows) {
    EXPECT_GE(row.kind, GHSRV_TIMEOUT_H1_HEAD);
    EXPECT_LE(row.kind, GHSRV_TIMEOUT_DRAIN);
    named.insert(row.kind);
  }
  for (int kind = GHSRV_TIMEOUT_H1_HEAD; kind <= GHSRV_TIMEOUT_DRAIN;
       kind++) {
    // The drain's deadline is given to each stop, not set in the struct. The
    // preface runs on h2_header_block_ms, and an HTTP/2 connection's writing
    // on the write fields.
    const bool borrows = kind == GHSRV_TIMEOUT_DRAIN ||
        kind == GHSRV_TIMEOUT_H2_PREFACE ||
        kind == GHSRV_TIMEOUT_H2_CONNECTION_WRITE;
    EXPECT_EQ(named.count(kind), borrows ? 0u : 1u) << kind;
  }
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
