/**
 * @file
 *
 * The message layer's WebSocket opening handshake (src/message/ws_message.c;
 * RFC 6455 sections 4 and 10.2, RFC 8441 sections 4 and 5, RFC 9110 section
 * 7.8): which requests are handshakes, what each version answers, and the
 * order in which a refusal is chosen.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include "../../src/message/ws_message_internal.h"

#include "../counting_allocator.h"

#include <ghoti.io/http/http.h>

#include <algorithm>
#include <cstring>
#include <string>
#include <utility>
#include <vector>

namespace {

using Fields = std::vector<std::pair<std::string, std::string>>;

struct Head {
  std::string method = "GET";
  std::string target = "/chat";
  std::string authority = "example.test";
  std::string protocol;
  bool has_protocol = false;
  Fields fields;
  std::vector<GHSRV_Field> views;
  GHSRV_RequestHead head;

  const GHSRV_RequestHead * view() {
    views.clear();
    for (auto & f : fields) {
      views.push_back({f.first.data(), f.first.size(), f.second.data(), f.second.size()});
    }
    std::memset(&head, 0, sizeof head);
    head.method = method.data();
    head.method_len = method.size();
    head.target = target.data();
    head.target_len = target.size();
    head.authority = authority.data();
    head.authority_len = authority.size();
    if (has_protocol) {
      head.protocol = protocol.data();
      head.protocol_len = protocol.size();
    }
    head.fields = views.empty() ? nullptr : views.data();
    head.field_count = views.size();
    return &head;
  }
};

const char * kKey = "dGhlIHNhbXBsZSBub25jZQ==";

Head Upgrade() {
  Head h;
  h.fields = {{"Host", "example.test"}, {"Upgrade", "websocket"}, {"Connection", "Upgrade"},
      {"Sec-WebSocket-Key", kKey}, {"Sec-WebSocket-Version", "13"}};
  return h;
}

Head ExtendedConnect() {
  Head h;
  h.method = "CONNECT";
  h.protocol = "websocket";
  h.has_protocol = true;
  h.fields = {{"Sec-WebSocket-Version", "13"}};
  return h;
}

bool Is(Head & h, GHSRV_EngineKind kind, unsigned minor) {
  return ghsrv_message_is_websocket_request(h.view(), kind, minor) != 0;
}

struct Answer {
  GHSRV_WsHandshake a;
  GHSRV_Result r;
  Answer(Head & h, GHSRV_EngineKind kind, unsigned minor,
      const GHSRV_WsHandshakeOptions * o = nullptr, const GHSRV_Allocator * alloc = nullptr) {
    std::memset(&a, 0, sizeof a);
    r = ghsrv_message_ws_handshake(h.view(), kind, minor, o, alloc, &a);
  }
  ~Answer() { ghsrv_message_ws_handshake_release(&a); }
  std::string Field(const char * name) {
    const GHTTP_Headers * hs = ghttp_response_headers_const(a.response);
    size_t i = ghttp_headers_find(hs, name, 0);
    if (i == GHTTP_HEADERS_NPOS) {
      return "(absent)";
    }
    GHTTP_Field f;
    ghttp_headers_at(hs, i, &f);
    return std::string(f.value, f.value_len);
  }
};

GHSRV_WsHandshakeOptions Opts(bool https = true) {
  GHSRV_WsHandshakeOptions o;
  std::memset(&o, 0, sizeof o);
  ghttp_ws_deflate_params_default(&o.deflate_params);
  o.https = https;
  o.authority = "example.test";
  o.authority_len = std::strlen(o.authority);
  return o;
}

int Refuse(void *, const char *, size_t) { return 0; }
int Allow(void * ctx, const char * origin, size_t n) {
  static_cast<std::string *>(ctx)->assign(origin, n);
  return 1;
}

}  // namespace

// ---- Which requests are handshakes ------------------------------------------------

TEST(WsMessage, AGetWithUpgradeAndConnectionIsAHandshakeInHttp11) {
  Head h = Upgrade();
  EXPECT_TRUE(Is(h, GHSRV_ENGINE_HTTP1, 1));
}

TEST(WsMessage, AnUpgradeInHttp10IsIgnored_Rfc9110_7_8) {
  Head h = Upgrade();
  EXPECT_FALSE(Is(h, GHSRV_ENGINE_HTTP1, 0)) << "[check: upgrade-http10]";
}

TEST(WsMessage, TheListsAreReadAsListsWithoutRegardToCase) {
  Head h = Upgrade();
  h.fields = {{"Host", "example.test"}, {"UPGRADE", "h2c, WebSocket"}, {"connection", "keep-alive,\tupgrade"}};
  EXPECT_TRUE(Is(h, GHSRV_ENGINE_HTTP1, 1));
  h.fields = {{"Upgrade", "h2c"}, {"Upgrade", "websocket"}, {"Connection", "keep-alive"}, {"Connection", "Upgrade"}};
  EXPECT_TRUE(Is(h, GHSRV_ENGINE_HTTP1, 1));
  h.fields = {{"Upgrade", "websockets"}, {"Connection", "Upgrade"}};
  EXPECT_FALSE(Is(h, GHSRV_ENGINE_HTTP1, 1));
  h.fields = {{"Upgrade", "websocket"}, {"Connection", "keep-alive"}};
  EXPECT_FALSE(Is(h, GHSRV_ENGINE_HTTP1, 1));
  h.fields = {{"Upgrade", "websocket"}};
  EXPECT_FALSE(Is(h, GHSRV_ENGINE_HTTP1, 1));
  h.fields = {{"Connection", "Upgrade"}};
  EXPECT_FALSE(Is(h, GHSRV_ENGINE_HTTP1, 1));
}

TEST(WsMessage, OnlyGetOpensAWebSocketInHttp11) {
  Head h = Upgrade();
  h.method = "POST";
  EXPECT_FALSE(Is(h, GHSRV_ENGINE_HTTP1, 1)) << "[check: method-unchecked]";
  h.method = "get";
  EXPECT_FALSE(Is(h, GHSRV_ENGINE_HTTP1, 1));
}

TEST(WsMessage, ExtendedConnectIsTheHandshakeInHttp2) {
  Head h = ExtendedConnect();
  EXPECT_TRUE(Is(h, GHSRV_ENGINE_HTTP2, 0));
  h.protocol = "WebSocket";
  EXPECT_TRUE(Is(h, GHSRV_ENGINE_HTTP2, 0));
  h.protocol = "websocket2";
  EXPECT_FALSE(Is(h, GHSRV_ENGINE_HTTP2, 0));
  h.protocol = "websocket";
  h.method = "GET";
  EXPECT_FALSE(Is(h, GHSRV_ENGINE_HTTP2, 0));
  Head plain;
  plain.method = "CONNECT";
  EXPECT_FALSE(Is(plain, GHSRV_ENGINE_HTTP2, 0));
}

TEST(WsMessage, TheUpgradeFieldsMeanNothingInHttp2AndExtendedConnectMeansNothingInHttp1) {
  Head h = Upgrade();
  EXPECT_FALSE(Is(h, GHSRV_ENGINE_HTTP2, 0));
  Head c = ExtendedConnect();
  EXPECT_FALSE(Is(c, GHSRV_ENGINE_HTTP1, 1));
}

TEST(WsMessage, ANullHeadIsNoHandshake) {
  EXPECT_EQ(ghsrv_message_is_websocket_request(nullptr, GHSRV_ENGINE_HTTP1, 1), 0);
}

// The codec has its own predicates for the same question. Over a population that
// varies each part of a request one way and another, the two agree for every
// request the codec's can see (HTTP/1.1 and later).
TEST(WsMessage, TheCodecsPredicatesAgreeOverAPopulation) {
  const char * methods[] = {"GET", "POST", "CONNECT", "get"};
  const char * upgrades[] = {"", "websocket", "WebSocket", "h2c, websocket", "websockets", "h2c"};
  const char * connections[] = {"", "Upgrade", "keep-alive, upgrade", "close", "upgrades"};
  const char * protocols[] = {"", "websocket", "WEBSOCKET", "other"};
  size_t checked = 0;
  size_t handshakes = 0;
  for (const char * m : methods) {
    for (const char * u : upgrades) {
      for (const char * c : connections) {
        for (const char * p : protocols) {
          Head h;
          h.method = m;
          h.has_protocol = *p != 0;
          h.protocol = p;
          if (*u) {
            h.fields.push_back({"Upgrade", u});
          }
          if (*c) {
            h.fields.push_back({"Connection", c});
          }
          GHTTP_Request * r = nullptr;
          ASSERT_EQ(ghttp_request_create(nullptr, &r), GHTTP_OK);
          ASSERT_EQ(ghttp_request_set_method(r, m), GHTTP_OK);
          if (*p) {
            ASSERT_EQ(ghttp_request_set_protocol(r, p), GHTTP_OK);
          }
          for (auto & f : h.fields) {
            ASSERT_EQ(ghttp_headers_add(ghttp_request_headers(r), f.first.c_str(), f.second.c_str()), GHTTP_OK);
          }
          bool theirs1 = ghttp_ws_is_upgrade_request(r) != 0;
          bool theirs2 = ghttp_ws_is_h2_request(r) != 0;
          EXPECT_EQ(Is(h, GHSRV_ENGINE_HTTP1, 1), theirs1) << m << "|" << u << "|" << c << "|" << p;
          EXPECT_EQ(Is(h, GHSRV_ENGINE_HTTP2, 0), theirs2) << m << "|" << u << "|" << c << "|" << p;
          handshakes += theirs1 + theirs2;
          checked++;
          ghttp_request_destroy(r);
        }
      }
    }
  }
  EXPECT_EQ(checked, 4u * 6 * 5 * 4);
  EXPECT_GT(handshakes, 0u) << "a population with no handshake in it agrees with anything";
}

// ---- What each version answers ----------------------------------------------------

TEST(WsMessage, AHandshakeOverHttp11IsAnswered101WithTheAccept) {
  Head h = Upgrade();
  GHSRV_WsHandshakeOptions o = Opts();
  Answer a(h, GHSRV_ENGINE_HTTP1, 1, &o);
  ASSERT_EQ(a.r, GHSRV_OK);
  EXPECT_TRUE(a.a.accepted);
  EXPECT_EQ(a.a.status, 101);
  EXPECT_EQ(a.Field("Sec-WebSocket-Accept"), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
}

TEST(WsMessage, AHandshakeOverHttp2IsAnswered200WithoutAKey) {
  Head h = ExtendedConnect();
  Answer a(h, GHSRV_ENGINE_HTTP2, 0, nullptr);
  ASSERT_EQ(a.r, GHSRV_OK);
  EXPECT_TRUE(a.a.accepted) << a.a.reason;
  EXPECT_EQ(a.a.status, 200);
  EXPECT_EQ(a.Field("Sec-WebSocket-Accept"), "(absent)");
}

TEST(WsMessage, AnUpgradeInHttp10IsRefusedNotAnswered101) {
  Head h = Upgrade();
  Answer a(h, GHSRV_ENGINE_HTTP1, 0, nullptr);
  ASSERT_EQ(a.r, GHSRV_OK);
  EXPECT_FALSE(a.a.accepted) << "[check: http10-accepted]";
  EXPECT_EQ(a.a.status, 400);
}

TEST(WsMessage, TheRefusalsAreTheCodecsAndCloseTheConnection) {
  struct Case { const char * what; Head h; GHSRV_EngineKind kind; int status; };
  std::vector<Case> cases;
  {
    Head h = Upgrade();
    h.method = "POST";
    cases.push_back({"method", h, GHSRV_ENGINE_HTTP1, 405});
  }
  {
    Head h = Upgrade();
    h.fields.back() = {"Sec-WebSocket-Version", "8"};
    cases.push_back({"version", h, GHSRV_ENGINE_HTTP1, 426});
  }
  {
    Head h = Upgrade();
    h.fields.erase(h.fields.begin() + 3);
    cases.push_back({"key", h, GHSRV_ENGINE_HTTP1, 400});
  }
  {
    Head h = Upgrade();
    h.fields.push_back({"Sec-WebSocket-Version", "13"});
    cases.push_back({"version twice", h, GHSRV_ENGINE_HTTP1, 400});
  }
  {
    Head h = ExtendedConnect();
    h.fields = {{"Sec-WebSocket-Version", "8"}};
    cases.push_back({"h2 version", h, GHSRV_ENGINE_HTTP2, 400});
  }
  for (auto & c : cases) {
    Answer a(c.h, c.kind, 1);
    ASSERT_EQ(a.r, GHSRV_OK) << c.what;
    EXPECT_FALSE(a.a.accepted) << c.what;
    EXPECT_EQ(a.a.status, c.status) << c.what;
    EXPECT_STRNE(a.a.reason, "") << c.what;
    EXPECT_EQ(a.Field("Content-Length"), "0") << c.what;
    // A 426 names what to upgrade to; HTTP/2 has no such field, so another
    // version is a 400 that names the version (RFC 9110 15.5.22, RFC 6455 4.4).
    bool mismatch = std::string(c.what) == "version" || std::string(c.what) == "h2 version";
    EXPECT_EQ(a.Field("Connection"),
        c.kind == GHSRV_ENGINE_HTTP2 ? "(absent)" : (c.status == 426 ? "close, Upgrade" : "close")) << c.what;
    EXPECT_EQ(a.Field("Upgrade"), c.status == 426 ? "websocket" : "(absent)") << c.what;
    EXPECT_EQ(a.Field("Sec-WebSocket-Version"), mismatch ? "13" : "(absent)") << c.what;
  }
}

TEST(WsMessage, TheAuthorityIsTheHostOverHttp2) {
  Head h = ExtendedConnect();
  h.authority.clear();
  Answer a(h, GHSRV_ENGINE_HTTP2, 0, nullptr);
  EXPECT_FALSE(a.a.accepted);
  EXPECT_EQ(a.a.status, 400);
}

TEST(WsMessage, TheAgreedParametersAndSubprotocolAreReported) {
  Head h = Upgrade();
  h.fields.push_back({"Sec-WebSocket-Protocol", "chat, v2"});
  h.fields.push_back({"Sec-WebSocket-Extensions", "permessage-deflate"});
  const char * subs[] = {"v2", "chat"};  // the server's order decides
  GHSRV_WsHandshakeOptions o = Opts();
  o.subprotocols = subs;
  o.subprotocol_count = 2;
  o.deflate = 1;
  Answer a(h, GHSRV_ENGINE_HTTP1, 1, &o);
  ASSERT_TRUE(a.a.accepted);
  EXPECT_EQ(a.Field("Sec-WebSocket-Protocol"), "v2");
  EXPECT_TRUE(a.a.negotiated.deflate);
}

TEST(WsMessage, ANullArgumentIsInvalid) {
  Head h = Upgrade();
  GHSRV_WsHandshake out;
  EXPECT_EQ(ghsrv_message_ws_handshake(nullptr, GHSRV_ENGINE_HTTP1, 1, nullptr, nullptr, &out), GHSRV_ERR_INVALID);
  EXPECT_EQ(ghsrv_message_ws_handshake(h.view(), GHSRV_ENGINE_HTTP1, 1, nullptr, nullptr, nullptr), GHSRV_ERR_INVALID);
  ghsrv_message_ws_handshake_release(nullptr);
}

// ---- The Origin -------------------------------------------------------------------

TEST(WsMessage, AnOriginThatIsTheRequestsOwnIsAllowed) {
  Head h = Upgrade();
  h.fields.push_back({"Origin", "https://example.test"});
  GHSRV_WsHandshakeOptions o = Opts();
  o.origin_allowed = Refuse;
  Answer a(h, GHSRV_ENGINE_HTTP1, 1, &o);
  EXPECT_TRUE(a.a.accepted);
}

TEST(WsMessage, AnOriginThatIsNotTheRequestsOwnIsRefusedWith403UnlessAllowed) {
  Head h = Upgrade();
  h.fields.push_back({"Origin", "https://evil.test"});
  GHSRV_WsHandshakeOptions o = Opts();
  {
    Answer a(h, GHSRV_ENGINE_HTTP1, 1, &o);
    ASSERT_EQ(a.r, GHSRV_OK);
    EXPECT_FALSE(a.a.accepted) << "[check: origin-unjudged]";
    EXPECT_EQ(a.a.status, 403);
    EXPECT_EQ(a.Field("Connection"), "close");
    EXPECT_EQ(a.Field("Sec-WebSocket-Accept"), "(absent)");
    EXPECT_EQ(a.Field("Upgrade"), "(absent)");
  }
  {
    std::string seen;
    o.origin_allowed = Allow;
    o.origin_ctx = &seen;
    Answer a(h, GHSRV_ENGINE_HTTP1, 1, &o);
    EXPECT_TRUE(a.a.accepted);
    EXPECT_EQ(seen, "https://evil.test");
  }
}

namespace {
struct Hook {
  int calls = 0;
  std::string seen;
  int answer = 0;
};
int Ask(void * ctx, const char * origin, size_t n) {
  Hook * h = static_cast<Hook *>(ctx);
  h->calls++;
  h->seen.assign(origin, n);
  return h->answer;
}
}  // namespace

TEST(WsMessage, AHookThatSaysNoLeavesTheOriginRefusedWith403) {
  Head h = Upgrade();
  h.fields.push_back({"Origin", "https://evil.test"});
  Hook hook;
  GHSRV_WsHandshakeOptions o = Opts();
  o.origin_allowed = Ask;
  o.origin_ctx = &hook;
  Answer a(h, GHSRV_ENGINE_HTTP1, 1, &o);
  EXPECT_EQ(hook.calls, 1);
  EXPECT_EQ(hook.seen, "https://evil.test");
  EXPECT_FALSE(a.a.accepted) << "[check: ws-origin-hook-ignored]";
  EXPECT_EQ(a.a.status, 403);
}

TEST(WsMessage, AnAbsentOriginIsAcceptedAndNeverAsked) {
  Head h = Upgrade();
  Hook hook;
  GHSRV_WsHandshakeOptions o = Opts();
  o.origin_allowed = Ask;
  o.origin_ctx = &hook;
  Answer a(h, GHSRV_ENGINE_HTTP1, 1, &o);
  EXPECT_TRUE(a.a.accepted) << "[check: ws-origin-absent-refused]";
  EXPECT_EQ(hook.calls, 0);
}

TEST(WsMessage, TheRequestsOwnOriginIsNotAskedAbout) {
  Head h = Upgrade();
  h.fields.push_back({"Origin", "https://example.test"});
  Hook hook;
  GHSRV_WsHandshakeOptions o = Opts();
  o.origin_allowed = Ask;
  o.origin_ctx = &hook;
  Answer a(h, GHSRV_ENGINE_HTTP1, 1, &o);
  EXPECT_TRUE(a.a.accepted);
  EXPECT_EQ(hook.calls, 0) << "[check: ws-origin-same-asked]";
}

TEST(WsMessage, AnOriginIsAMatchOnlyForTheSameSchemeHostAndPort) {
  struct Case { const char * origin; bool same; };
  const Case cases[] = {
    {"https://example.test", true},
    {"HTTPS://EXAMPLE.TEST", true},
    {"https://example.test:443", true},
    {"http://example.test", false},
    {"https://example.test:8443", false},
    {"https://user@example.test", false},
    {"https://example.test/path", false},
    {"null", false},
    {"", false},
    {"https://exämple.test", false},
    {"https://example.test:", false},
  };
  for (const Case & c : cases) {
    Head h = Upgrade();
    h.fields.push_back({"Origin", c.origin});
    Hook hook;
    GHSRV_WsHandshakeOptions o = Opts();
    o.origin_allowed = Ask;
    o.origin_ctx = &hook;
    Answer a(h, GHSRV_ENGINE_HTTP1, 1, &o);
    EXPECT_EQ(a.a.accepted != 0, c.same) << "origin [" << c.origin << "]";
    EXPECT_EQ(hook.calls, c.same ? 0 : 1) << c.origin;
  }
}

TEST(WsMessage, AHostThatIsNotTheAuthorityOverHttp2IsMalformed_Rfc9113_8_3_1) {
  Head h = ExtendedConnect();
  h.fields.push_back({"Host", "evil.test"});
  Answer a(h, GHSRV_ENGINE_HTTP2, 0, nullptr);
  ASSERT_EQ(a.r, GHSRV_OK);
  EXPECT_FALSE(a.a.accepted) << "[check: ws-h2-host-differs]";
  EXPECT_EQ(a.a.status, 400);
  Head same = ExtendedConnect();
  same.fields.push_back({"Host", "EXAMPLE.test"});
  Answer b(same, GHSRV_ENGINE_HTTP2, 0, nullptr);
  EXPECT_TRUE(b.a.accepted) << "the same host in other case is the same";
}

TEST(WsMessage, AnOriginIsJudgedOverHttp2Too) {
  Head h = ExtendedConnect();
  h.fields.push_back({"Origin", "https://evil.test"});
  GHSRV_WsHandshakeOptions o = Opts();
  Answer a(h, GHSRV_ENGINE_HTTP2, 0, &o);
  EXPECT_FALSE(a.a.accepted);
  EXPECT_EQ(a.a.status, 403);
  EXPECT_EQ(a.Field("Connection"), "(absent)");
}

TEST(WsMessage, ARequestWithNoOriginIsNotAskedAbout) {
  Head h = Upgrade();
  GHSRV_WsHandshakeOptions o = Opts();
  Answer a(h, GHSRV_ENGINE_HTTP1, 1, &o);
  EXPECT_TRUE(a.a.accepted);
}

TEST(WsMessage, AMalformedRequestIsA400WhateverItsOriginIs) {
  Head h = Upgrade();
  h.fields.push_back({"Origin", "https://evil.test"});
  h.fields.push_back({"Sec-WebSocket-Protocol", "a;b"});  // malformed, and read after the Origin
  GHSRV_WsHandshakeOptions o = Opts();
  Answer a(h, GHSRV_ENGINE_HTTP1, 1, &o);
  EXPECT_EQ(a.a.status, 400) << "[check: origin-before-validation]";
}

TEST(WsMessage, ARepeatedOriginIsA400) {
  Head h = Upgrade();
  h.fields.push_back({"Origin", "https://example.test"});
  h.fields.push_back({"Origin", "https://example.test"});
  GHSRV_WsHandshakeOptions o = Opts();
  Answer a(h, GHSRV_ENGINE_HTTP1, 1, &o);
  EXPECT_EQ(a.a.status, 400);
}

TEST(WsMessage, TheOriginIsComparedAgainstTheEffectiveSchemeAndAuthority) {
  Head h = Upgrade();
  h.fields.push_back({"Origin", "http://example.test"});
  GHSRV_WsHandshakeOptions o = Opts(true);
  Answer a(h, GHSRV_ENGINE_HTTP1, 1, &o);
  EXPECT_EQ(a.a.status, 403);
  GHSRV_WsHandshakeOptions p = Opts(false);
  Answer b(h, GHSRV_ENGINE_HTTP1, 1, &p);
  EXPECT_TRUE(b.a.accepted);
}

// ---- permessage-deflate -------------------------------------------------------

TEST(WsMessage, TheDefaultPolicyStatesNoContextTakeoverInBothDirections) {
  Head h = Upgrade();
  h.fields.push_back({"Sec-WebSocket-Extensions", "permessage-deflate"});
  GHSRV_WsHandshakeOptions o = Opts();
  ghsrv_message_ws_deflate_default(&o.deflate_params);
  o.deflate = 1;
  Answer a(h, GHSRV_ENGINE_HTTP1, 1, &o);
  ASSERT_TRUE(a.a.accepted);
  ASSERT_TRUE(a.a.negotiated.deflate);
  EXPECT_TRUE(a.a.negotiated.deflate_params.server_no_context_takeover) << "[check: deflate-takeover-default]";
  EXPECT_TRUE(a.a.negotiated.deflate_params.client_no_context_takeover);
  std::string ext = a.Field("Sec-WebSocket-Extensions");
  EXPECT_NE(ext.find("server_no_context_takeover"), std::string::npos) << ext;
  EXPECT_NE(ext.find("client_no_context_takeover"), std::string::npos) << ext;
}

TEST(WsMessage, AnApplicationMayAllowTakeover) {
  Head h = Upgrade();
  h.fields.push_back({"Sec-WebSocket-Extensions", "permessage-deflate"});
  GHSRV_WsHandshakeOptions o = Opts();
  o.deflate = 1;  // the codec's plainest agreement: takeover allowed
  Answer a(h, GHSRV_ENGINE_HTTP1, 1, &o);
  ASSERT_TRUE(a.a.negotiated.deflate);
  EXPECT_FALSE(a.a.negotiated.deflate_params.server_no_context_takeover);
}

TEST(WsMessage, TheExtensionIsNotOfferedWhileTheBudgetIsPressed) {
  Head h = Upgrade();
  h.fields.push_back({"Sec-WebSocket-Extensions", "permessage-deflate"});
  GHSRV_WsHandshakeOptions o = Opts();
  o.deflate = 1;
  o.pressed = 1;
  Answer a(h, GHSRV_ENGINE_HTTP1, 1, &o);
  ASSERT_TRUE(a.a.accepted);
  EXPECT_FALSE(a.a.negotiated.deflate) << "[check: deflate-pressed]";
  EXPECT_EQ(a.Field("Sec-WebSocket-Extensions"), "(absent)");
}

// ---- Handshakes that are meant to hurt ------------------------------------------

TEST(WsMessage, TenThousandFieldsAreRefusedWith431AndHoldNothingUnbounded_CVE_2024_37890) {
  counting_allocator::Counting alloc;
  Head h = Upgrade();
  for (int i = 0; i < 10000; i++) {
    h.fields.push_back({"X-Field-" + std::to_string(i), "value"});
  }
  GHSRV_WsHandshakeOptions o = Opts();
  Answer a(h, GHSRV_ENGINE_HTTP1, 1, &o, &alloc.allocator);
  ASSERT_EQ(a.r, GHSRV_OK);
  EXPECT_FALSE(a.a.accepted);
  EXPECT_EQ(a.a.status, 431) << "[check: ws-handshake-bytes-limit]";
  EXPECT_LT(alloc.peak.load(), 2u << 20);
  // The head is copied once, a field at a time: the work is linear in what the
  // engine's own head bound already admitted, and not more.
  EXPECT_LT(alloc.allocations.load(), 3u * 10000u + 100u);
}

TEST(WsMessage, ThirtyThreeExtensionOffersAre400) {
  Head h = Upgrade();
  std::string offers;
  for (int i = 0; i < 33; i++) {
    offers += (i ? ", x-ext-" : "x-ext-") + std::to_string(i);
  }
  h.fields.push_back({"Sec-WebSocket-Extensions", offers});
  GHSRV_WsHandshakeOptions o = Opts();
  Answer a(h, GHSRV_ENGINE_HTTP1, 1, &o);
  EXPECT_FALSE(a.a.accepted);
  EXPECT_EQ(a.a.status, 400);
}

TEST(WsMessage, ALongUnterminatedQuotedParameterIs400WithinABoundedAllocation_CVE_2020_7662) {
  counting_allocator::Counting alloc;
  Head h = Upgrade();
  h.fields.push_back({"Sec-WebSocket-Extensions",
      "permessage-deflate; client_max_window_bits=\"" + std::string(8000, 'a')});
  GHSRV_WsHandshakeOptions o = Opts();
  o.deflate = 1;
  Answer a(h, GHSRV_ENGINE_HTTP1, 1, &o, &alloc.allocator);
  EXPECT_FALSE(a.a.accepted);
  EXPECT_EQ(a.a.status, 400);
  EXPECT_LT(alloc.peak.load(), 256u << 10);
  // The work is the count of allocations, which does not grow with the octets of the quote.
  size_t small = 0;
  {
    counting_allocator::Counting alloc2;
    Head h2 = Upgrade();
    h2.fields.push_back({"Sec-WebSocket-Extensions",
        "permessage-deflate; client_max_window_bits=\"" + std::string(80, 'a')});
    Answer b(h2, GHSRV_ENGINE_HTTP1, 1, &o, &alloc2.allocator);
    small = alloc2.allocations.load();
  }
  EXPECT_LE(alloc.allocations.load(), small + 4);
}

TEST(WsMessage, TheNinthExtensionOfferIs400AndSoAreTooManyParameters) {
  {
    Head h = Upgrade();
    std::string offers;
    for (int i = 0; i < 9; i++) {
      offers += (i ? ", x-ext-" : "x-ext-") + std::to_string(i);
    }
    h.fields.push_back({"Sec-WebSocket-Extensions", offers});
    GHSRV_WsHandshakeOptions o = Opts();
    Answer a(h, GHSRV_ENGINE_HTTP1, 1, &o);
    EXPECT_EQ(a.a.status, 400) << "[check: ws-offers-limit]";
  }
  {
    Head h = Upgrade();
    std::string ext = "x-ext";
    for (int i = 0; i < 9; i++) {
      ext += "; p" + std::to_string(i) + "=1";
    }
    h.fields.push_back({"Sec-WebSocket-Extensions", ext});
    GHSRV_WsHandshakeOptions o = Opts();
    Answer a(h, GHSRV_ENGINE_HTTP1, 1, &o);
    EXPECT_EQ(a.a.status, 400) << "[check: ws-params-limit]";
  }
}

TEST(WsMessage, EveryAllocationOfAHandshakeFailingInTurnIsAnAnswerAndLeaksNothing) {
  Head base = Upgrade();
  base.fields.push_back({"Origin", "https://evil.test"});
  base.fields.push_back({"Sec-WebSocket-Extensions", "permessage-deflate"});
  size_t total = 0;
  for (int arm = 0; arm < 3; arm++) {
    for (long n = -1; n <= static_cast<long>(total); n++) {
      counting_allocator::Counting alloc;
      alloc.fail_at = n;
      alloc.sticky = (arm == 1);
      {
        Head h = base;
        GHSRV_WsHandshakeOptions o = Opts();
        o.deflate = 1;
        Hook hook;
        hook.answer = arm == 2;
        o.origin_allowed = Ask;
        o.origin_ctx = &hook;
        Answer a(h, GHSRV_ENGINE_HTTP1, 1, &o, &alloc.allocator);
        if (n < 0) {
          ASSERT_EQ(a.r, GHSRV_OK);
          total = std::max(total, alloc.allocations.load());
        } else if (a.r == GHSRV_OK) {
          // An allocation that was never needed: the answer is the ordinary one.
          EXPECT_EQ(a.a.status != 0, true);
        } else {
          EXPECT_EQ(a.r, GHSRV_ERR_OOM) << "n " << n << " [check: ws-handshake-oom-sweep]";
        }
      }
      EXPECT_EQ(alloc.allocations.load(), alloc.frees.load()) << "a leak at " << n;
    }
  }
  EXPECT_GT(total, 20u);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
