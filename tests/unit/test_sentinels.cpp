/*
 * SPDX-License-Identifier: LGPL-3.0-only
 *
 * Copyright (C) 2026 Corey Pennycuff
 *
 * This file is part of Ghoti.io HTTP Server.
 *
 * Ghoti.io HTTP Server is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Lesser General Public License version 3 as
 * published by the Free Software Foundation.
 *
 * Ghoti.io HTTP Server is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
 * FITNESS FOR A PARTICULAR PURPOSE.  See the GNU Lesser General Public License
 * for more details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

/**
 * @file
 *
 * What a peer sends reaches no hook and no counter's name. Each place a peer
 * can put an octet gets a token of its own, over every protocol, and every
 * report, event and name is searched, as the octets of the whole struct, for
 * any eight in a row of any of them.
 */

#include "../h2_rig.h"
#include "../reports.h"
#include "../sentinels.h"
#include "../tls_loopback.h"
#include "../ws_sock.h"

#include "../../src/request/request_internal.h"
#include "../../src/session/session_internal.h"
#include "../../src/session/session_private.h"

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <ctime>
#include <functional>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <utility>
#include <vector>

using wssock::WaitFor;

namespace {

using Fields = std::vector<std::pair<std::string, std::string>>;

// A server that takes all a request has, records that it arrived, and answers
// with octets of its own; and every report it gave.
struct Scan {
  sentinels::Set s;
  loopback::Server srv;
  GHSRV_ListenerConfig config;
  GNIO_AddressPrefix loopback_net{};
  std::string listener;
  std::mutex lock;
  std::string arrived; // what the handler was given
  bool set_label = true;
  std::vector<std::string> requests, connections, events; // raw
  // Places whose tokens the application is not given, once something else has
  // shown that the server took them; and the ones no peer fills.
  std::set<std::string> taken;
  std::set<std::string> ours = {"the operator's name of the listener",
      "the application's label", "a response field's name",
      "a response field's value", "a response's content"};

  explicit Scan(bool path = false) {
    srv.include_path = path;
    ghsrv_listener_config_default(&config);
    listener = s("the operator's name of the listener");
    config.net.name = listener.c_str();
    EXPECT_EQ(gcu_socket_address_parse(&loopback_net.address, "127.0.0.0", 0),
        GCU_SOCKET_OK);
    loopback_net.bits = 8;
    srv.reports.then = [this](const GHSRV_RequestReport & r) {
      Keep(requests, &r, sizeof r);
    };
    srv.reports.then_connection = [this](const GHSRV_ConnectionReport & r) {
      Keep(connections, &r, sizeof r);
    };
    srv.reports.then_event = [this](const GHSRV_Event & e) {
      Keep(events, &e, sizeof e);
    };
    srv.on_request = [this](GHSRV_Request * r) { Take(r); };
  }
  void Keep(std::vector<std::string> & to, const void * p, size_t n) {
    std::lock_guard<std::mutex> g(lock);
    to.emplace_back(static_cast<const char *>(p), n);
  }
  void Arrived(const void * p, size_t n) {
    std::lock_guard<std::mutex> g(lock);
    if (n > 0) {
      arrived.append(static_cast<const char *>(p), n);
    }
    arrived += '\n';
  }
  void ArrivedFields(const GHSRV_Field * f, size_t n) {
    for (size_t i = 0; i < n; i++) {
      Arrived(f[i].name, f[i].name_len);
      Arrived(f[i].value, f[i].value_len);
    }
  }
  std::string Seen() {
    std::lock_guard<std::mutex> g(lock);
    return arrived;
  }

  void Take(GHSRV_Request * r) {
    const GHSRV_RequestHead * h = ghsrv_request_head(r);
    Arrived(h->method, h->method_len);
    Arrived(h->authority, h->authority_len);
    Arrived(h->target, h->target_len);
    ArrivedFields(h->fields, h->field_count);
    GHSRV_ClientInfo who;
    EXPECT_EQ(ghsrv_request_client(r, &who), GHSRV_OK);
    if (who.node != nullptr) {
      Arrived(who.node, std::strlen(who.node));
    }
    if (const GHSRV_TlsInfo * tls = ghsrv_request_tls(r)) {
      Arrived(tls->server_name, tls->server_name_len);
      for (size_t i = 0; i < tls->client_chain.count; i++) {
        Arrived(tls->client_chain.der[i], tls->client_chain.der_len[i]);
      }
    }
    if (set_label) {
      EXPECT_EQ(ghsrv_request_set_label(
                    r, s("the application's label").c_str()),
          GHSRV_OK);
    }
    Read(r);
  }
  void Read(GHSRV_Request * r) {
    const GHSRV_Result asked = ghsrv_request_read(r,
        [](GHSRV_Request * q, GHSRV_Result result, const uint8_t * data,
            size_t len, int end, void * u) {
          Scan * self = static_cast<Scan *>(u);
          if (result != GHSRV_OK) {
            ghsrv_request_release(q);
            return;
          }
          self->Arrived(data, len);
          if (!end) {
            self->Read(q);
            return;
          }
          size_t n = 0;
          const GHSRV_Field * t = ghsrv_request_trailers(q, &n);
          self->ArrivedFields(t, n);
          self->Answer(q);
        },
        this, nullptr);
    if (asked != GHSRV_OK) {
      ghsrv_request_release(r);
    }
  }
  void Answer(GHSRV_Request * r) {
    const std::string name = "x-" + s("a response field's name");
    const std::string value = s("a response field's value");
    const std::string body = s("a response's content");
    const GHSRV_Field f = {
        name.data(), name.size(), value.data(), value.size()};
    GHSRV_ResponseHead h{};
    h.status = 200;
    h.fields = &f;
    h.field_count = 1;
    h.declares_length = 1;
    h.content_length = body.size();
    EXPECT_EQ(ghsrv_request_respond(r, &h, 0, nullptr), GHSRV_OK);
    EXPECT_EQ(ghsrv_request_write(
                  r, body.data(), body.size(), 1, nullptr),
        GHSRV_OK);
    ghsrv_request_release(r);
  }

  // A field for each a browser, a proxy or a program sends, and one of no
  // one's, each value a token.
  Fields Sent() {
    Fields f;
    for (const char * name : {"accept", "accept-language", "authorization",
             "cookie", "from", "if-none-match", "origin",
             "proxy-authorization", "referer", "user-agent", "via",
             "x-csrf-token", "traceparent"}) {
      f.push_back({name, s(name)});
    }
    f.push_back({"x-" + s("a field's name"), s("a field's value")});
    return f;
  }
  std::string Lines(const Fields & fields) {
    std::string out;
    for (const auto & f : fields) {
      out += f.first + ": " + f.second + "\r\n";
    }
    return out;
  }
  std::string Target(const std::string & what) {
    return "/" + s("path") + "/" + what + "?" + s("the query's name") + "=" +
        s("the query's value");
  }

  // Searches everything given. A request's three fields that are someone's
  // word are taken out first, and may hold that word alone.
  // That what was sent got as far as the application, or was otherwise seen to
  // be taken, comes first, or the search proves nothing.
  void Search(size_t want_requests, size_t want_connections) {
    EXPECT_TRUE(WaitFor([&] { return NotArrived().empty(); }));
    EXPECT_EQ(NotArrived(), std::set<std::string>{}) << "did not arrive";
    ASSERT_TRUE(WaitFor([&] {
      std::lock_guard<std::mutex> g(lock);
      return requests.size() >= want_requests &&
          connections.size() >= want_connections;
    }));
    const counts::Readings named = counts::Read(srv.server);
    srv.StopAndJoin();
    std::lock_guard<std::mutex> g(lock);
    EXPECT_EQ(requests.size(), want_requests);
    EXPECT_EQ(connections.size(), want_connections);
    EXPECT_GE(events.size(), 1u);
    const std::set<std::string> none;
    const std::set<std::string> operators = {
        "the operator's name of the listener"};
    for (const std::string & raw : requests) {
      const auto * r =
          reinterpret_cast<const GHSRV_RequestReport *>(raw.data());
      GHSRV_RequestReport rest;
      std::memcpy(&rest, raw.data(), sizeof rest);
      std::memset(rest.listener, 0, sizeof rest.listener);
      std::memset(rest.label, 0, sizeof rest.label);
      std::memset(rest.path, 0, sizeof rest.path);
      EXPECT_EQ(s.In(Bytes(r->listener)), operators);
      std::set<std::string> label = s.In(Bytes(r->label));
      label.erase("the application's label");
      EXPECT_EQ(label, none) << "[check: sentinel-label]";
      std::set<std::string> path = s.In(Bytes(r->path));
      if (srv.include_path) {
        path.erase("path");
      } else {
        EXPECT_FALSE(r->has_path);
        EXPECT_EQ(std::string(r->path), "");
      }
      EXPECT_EQ(path, none) << "[check: sentinel-path]";
      EXPECT_EQ(s.In(Bytes(rest)), none) << "[check: sentinel-request]";
    }
    for (const std::string & raw : connections) {
      EXPECT_EQ(s.In(raw), operators) << "[check: sentinel-connection]";
    }
    for (const std::string & raw : events) {
      const auto * e = reinterpret_cast<const GHSRV_Event *>(raw.data());
      GHSRV_Event rest;
      std::memcpy(&rest, raw.data(), sizeof rest);
      std::memset(rest.listener, 0, sizeof rest.listener);
      EXPECT_EQ(s.In(Bytes(rest)), none);
      EXPECT_EQ(s.In(Bytes(e->listener)),
          e->listener[0] != '\0' ? operators : none)
          << "[check: sentinel-event]";
    }
    for (const auto & name : named) {
      EXPECT_EQ(s.In(name.first), none);
    }
  }
  template <class T> static std::string Bytes(const T & v) {
    return std::string(reinterpret_cast<const char *>(&v), sizeof v);
  }
  // The places a peer filled whose tokens nothing has shown to have arrived.
  std::set<std::string> NotArrived() {
    std::set<std::string> left;
    const std::set<std::string> in = s.In(Seen());
    for (const auto & made : s.tokens) {
      const std::string & place = made.first;
      if (in.count(place) == 0 && taken.count(place) == 0 &&
          ours.count(place) == 0) {
        left.insert(place);
      }
    }
    return left;
  }
  // The server read past @p place: what followed it in the stream arrived.
  void ReadPast(const std::string & place, const std::string & next) {
    EXPECT_TRUE(WaitFor([&] { return s.In(Seen()).count(next) == 1; }));
    taken.insert(place);
  }
  // The server sent @p place back in @p got.
  void SentBack(const std::string & place, const std::string & got) {
    EXPECT_EQ(s.In(got).count(place), 1u) << place << " did not come back";
    taken.insert(place);
  }
};

std::string Chunked(Scan & t, const std::string & method,
    const std::string & target, const std::string & host,
    const std::string & more = "") {
  const std::string body = t.s("content");
  return method + " " + target + " HTTP/1.1\r\nHost: " + host + "\r\n" +
      t.Lines(t.Sent()) + more + "Transfer-Encoding: chunked\r\nTrailer: x-" +
      t.s("a trailer's name") + "\r\n\r\n18;" + t.s("a chunk's extension") +
      "\r\n" + body + "\r\n0\r\nx-" + t.s("a trailer's name") + ": " +
      t.s("a trailer's value") + "\r\n\r\n";
}

// The same over HTTP/2, on @p stream.
std::string H2Request(Scan & t, uint32_t stream, const std::string & method,
    const std::string & scheme, const std::string & host,
    const std::string & what, const Fields & more = {}) {
  h2rig::Fields f = {{":method", method}, {":scheme", scheme},
      {":authority", host}, {":path", t.Target(what)}};
  const Fields sent = t.Sent();
  f.insert(f.end(), sent.begin(), sent.end());
  f.insert(f.end(), more.begin(), more.end());
  return h2rig::Headers(stream, f, false) +
      h2rig::Data(stream, t.s("content"), false) +
      h2rig::Headers(stream,
          {{"x-" + t.s("a trailer's name"), t.s("a trailer's value")}});
}

// A PROXY header of version 2 with a TLV of @p kind.
std::string ProxyV2(uint8_t kind, const std::string & value) {
  std::string body("\xC6\x33\x64\x07\xC6\x33\x64\x09\x15\xB3\x00\x50", 12);
  body += static_cast<char>(kind);
  body += '\0';
  body += static_cast<char>(value.size());
  body += value;
  std::string h("\r\n\r\n\0\r\nQUIT\n\x21\x11\0", 15);
  h += static_cast<char>(body.size());
  return h + body;
}

} // namespace

// The search itself: a token anywhere, cut to eight octets, and no less.
TEST(Sentinels, TheSearchFindsAPart) {
  sentinels::Set s;
  const std::string t = s("one");
  ASSERT_EQ(t.size(), 24u);
  EXPECT_NE(t, s("two"));
  EXPECT_EQ(s.In("...." + t.substr(9, 8) + "...."),
      (std::set<std::string>{"one"}));
  EXPECT_EQ(s.In(t.substr(9, 7)), std::set<std::string>{});
  EXPECT_EQ(s.In(std::string("\0\0", 2) + t.substr(16) + s("two").substr(0, 8)),
      (std::set<std::string>{"one", "two"}));
}

// What was put somewhere and shown nowhere to have arrived is said to be so.
TEST(Sentinels, AnUnseenPlaceIsNamed) {
  Scan t;
  (void)t.s("one place");
  (void)t.s("another");
  (void)t.s("the application's label");
  EXPECT_EQ(t.NotArrived(), (std::set<std::string>{"one place", "another"}));
  t.Arrived(t.s("another").data(), 24);
  EXPECT_EQ(t.NotArrived(), std::set<std::string>{"one place"});
  t.ReadPast("one place", "another");
  EXPECT_EQ(t.NotArrived(), std::set<std::string>{});
}

TEST(Sentinels, InTheClearBehindAProxy) {
  for (int way = 0; way < 8; way++) {
    const bool path = (way & 1) != 0, x_forwarded = (way & 2) != 0,
               h2 = (way & 4) != 0;
    SCOPED_TRACE(testing::Message() << path << x_forwarded << h2);
    Scan t(path);
    t.config.protocols = GHSRV_PROTOCOL_HTTP1 | GHSRV_PROTOCOL_HTTP2;
    t.config.net.proxy_protocol = true;
    t.config.net.proxy_sources = &t.loopback_net;
    t.config.net.proxy_source_count = 1;
    t.config.trust.proxies = &t.loopback_net;
    t.config.trust.proxy_count = 1;
    t.config.trust.syntax = x_forwarded ? GHSRV_FORWARDED_X_FORWARDED
                                        : GHSRV_FORWARDED_FORWARDED;
    t.config.trust.x_fields =
        x_forwarded ? GHSRV_X_FORWARDED_FOR | GHSRV_X_FORWARDED_HOST : 0;
    t.srv.Start(&t.config);
    const Fields more = x_forwarded
        ? Fields{{"x-forwarded-for",
                     t.s("an unlisted client's word") + ", 192.0.2.9"},
              {"x-forwarded-host", t.s("forwarded host")}}
        : Fields{{"forwarded", "for=_" + t.s("forwarded for") + ";by=_" +
                      t.s("forwarded by") + ";host=" + t.s("forwarded host") +
                      ";proto=http;ext=" + t.s("forwarded extension")}};
    const std::string header =
        ProxyV2(2, t.s("a PROXY header's authority")); // the authority TLV
    loopback::Client c;
    ASSERT_TRUE(c.Connect(t.srv.port));
    if (h2) {
      std::string out = header + h2rig::Preface() + h2rig::SettingsAck();
      uint32_t id = 1;
      for (const std::string & method :
          {std::string("POST"), std::string("PUT"), t.s("the method")}) {
        // The last forwarded for nobody, so that its host is the one it names.
        out += H2Request(t, id, method, "http", t.s("Host"), "origin",
            id == 5 ? Fields() : more);
        id += 2;
      }
      // One refused, which the application never sees.
      out += h2rig::Headers(id,
          {{":method", "GET"}, {":scheme", "http"},
              {":path", t.Target("bad")}, {"x-bad", t.s("cookie")}});
      out += h2rig::Ping(t.s("a ping").substr(0, 8));
      ASSERT_TRUE(c.Send(out));
      ASSERT_TRUE(WaitFor([&] { return t.srv.reports.Count() == 4; }));
      ASSERT_TRUE(c.ReadUntil([&](const std::string & g) {
        return t.s.In(g).count("a ping") == 1;
      }));
      t.SentBack("a ping", c.got);
      c.Close();
    } else {
      ASSERT_TRUE(c.Send(header +
          Chunked(t, "POST", t.Target("origin"), t.s("Host"), t.Lines(more)) +
          Chunked(t, "PUT",
              "http://" + t.s("an absolute target's host") + t.Target("abs"),
              t.s("an absolute target's host"), t.Lines(more)) +
          // Forwarded for nobody, so that its Host is the one it names.
          Chunked(t, t.s("the method"), t.Target("m"), t.s("Host"))));
      ASSERT_TRUE(c.ReadUntil(
          [](const std::string & g) { return loopback::HasResponses(g, 3); }));
      // One refused, which the application never sees.
      ASSERT_TRUE(c.Send("GET " + t.Target("bad") + " HTTP/1.1\r\n" +
          t.Lines(t.Sent()) + "\r\n"));
      ASSERT_TRUE(c.ReadToEnd());
      t.ReadPast("a chunk's extension", "a trailer's value");
    }
    t.ReadPast("a PROXY header's authority", "the method");
    t.Search(4, 1);
  }
}

// TLS: the server name, the client's certificate, a name covered and one not.
TEST(Sentinels, OverTls) {
  for (bool h2 : {false, true}) {
    for (bool path : {false, true}) {
      SCOPED_TRACE(testing::Message() << h2 << path);
      Scan t(path);
      tls_loopback::ServerTls tls;
      tls.config.client_auth = GTLS_CLIENT_AUTH_REQUEST;
      GNIO_TlsRef * trust = nullptr;
      ASSERT_EQ(gnio_tls_ref_create(nullptr, tls_files::pki().trust,
                    [](void *, void *) {}, nullptr, &trust),
          GNIO_OK);
      tls.settings.trust = trust;
      t.config.tls = &tls.settings;
      t.srv.Start(&t.config);
      t.s.Add("the certificate's subject", "client test");
      t.s.Add("the certificate's issuer", "http-server test root");
      tls_loopback::Offer offer;
      offer.name = t.s("SNI") + ".toy.test";
      offer.certificate = true;
      offer.alpn = {h2 ? "h2" : "http/1.1"};
      const std::string port = ":" + std::to_string(t.srv.port);
      const std::string covered = t.s("Host") + ".toy.test" + port;
      const std::string other = t.s("a name not covered") + ".test" + port;
      {
        tls_loopback::Client c;
        ASSERT_TRUE(c.Connect(t.srv.port, offer));
        if (h2) {
          std::string out = h2rig::Preface();
          uint32_t id = 1;
          for (const std::string & host : {covered, other}) {
            out += H2Request(t, id, t.s("the method"), "https", host, "h2");
            id += 2;
          }
          out += h2rig::Ping(t.s("a ping").substr(0, 8));
          ASSERT_TRUE(c.Send(out));
          ASSERT_TRUE(c.Until([&] {
            return t.srv.reports.Count() == 2 &&
                t.s.In(c.got).count("a ping") == 1;
          }));
          t.SentBack("a ping", c.got);
        } else {
          ASSERT_TRUE(c.Send(
              Chunked(t, t.s("the method"), t.Target("tls"), covered)));
          ASSERT_TRUE(c.ReadResponses(1));
          ASSERT_TRUE(c.Send(Chunked(t, "POST", t.Target("tls"), other)));
          ASSERT_TRUE(c.Until([&] { return t.srv.reports.Count() == 2; }));
          t.ReadPast("a chunk's extension", "a trailer's value");
        }
        // The other's answer is this library's own: it is for no such host.
        for (const GHSRV_RequestReport & q : t.srv.reports.Reports()) {
          if (q.status == 421) {
            t.taken.insert("a name not covered");
          }
        }
      }
      {
        // A server name that is nobody's: refused in the handshake.
        tls_loopback::Offer wrong = offer;
        wrong.name = t.s("SNI of no identity") + ".test";
        tls_loopback::Client c;
        EXPECT_FALSE(c.Connect(t.srv.port, wrong));
        ASSERT_TRUE(
            WaitFor([&] { return t.srv.reports.ConnectionCount() == 2; }));
        for (const GHSRV_ConnectionReport & q : t.srv.reports.Connections()) {
          if (q.tls_alert == 112) { // unrecognized_name
            t.taken.insert("SNI of no identity");
          }
        }
      }
      t.Search(2, 2);
      EXPECT_EQ(gnio_tls_ref_release(trust), GNIO_OK);
    }
  }
}

namespace {

void AWebSocket(bool h2) {
  Scan t;
  t.config.protocols = GHSRV_PROTOCOL_HTTP1 | GHSRV_PROTOCOL_HTTP2;
  t.srv.websocket.upgrade = [](GHSRV_Request * r, void * u) {
    Scan * self = static_cast<Scan *>(u);
    const GHSRV_RequestHead * h = ghsrv_request_head(r);
    self->Arrived(h->authority, h->authority_len);
    self->Arrived(h->target, h->target_len);
    self->ArrivedFields(h->fields, h->field_count);
    EXPECT_EQ(ghsrv_request_set_label(
                  r, self->s("the application's label").c_str()),
        GHSRV_OK);
    GHSRV_WsOptions o;
    ghsrv_ws_options_default(&o);
    struct Next {
      static void On(GHSRV_Request * q, GHSRV_Result result,
          const GHSRV_WsEvent * e, void * v) {
        if (result != GHSRV_OK || e->type == GHSRV_WS_EV_CLOSE) {
          if (result == GHSRV_OK) {
            static_cast<Scan *>(v)->Arrived(e->data, e->len);
          }
          ghsrv_request_release(q);
          return;
        }
        static_cast<Scan *>(v)->Arrived(e->data, e->len);
        Read(q, v);
      }
      static void Read(GHSRV_Request * q, void * v) {
        if (ghsrv_ws_read(q, On, v, nullptr) != GHSRV_OK) {
          ghsrv_request_release(q);
        }
      }
    };
    EXPECT_EQ(ghsrv_ws_accept(r, &o,
                  [](GHSRV_Request * q, GHSRV_Result result, unsigned,
                      void * v) {
                    if (result == GHSRV_OK) {
                      Next::Read(q, v);
                    } else {
                      ghsrv_request_release(q);
                    }
                  },
                  self, nullptr),
        GHSRV_OK);
  };
  t.srv.websocket.user = &t;
  t.srv.Start(&t.config);
  Fields f = t.Sent();
  f.push_back({"sec-websocket-protocol", t.s("a subprotocol")});
  // The Origin is checked against the Host: the same, so that it is taken.
  const std::string host = t.s("Host");
  for (auto & x : f) {
    if (x.first == "origin") {
      x.second = "http://" + host;
      t.s.tokens.erase("origin"); // so that it is a place no longer
    }
  }
  const std::string messages = wsrig::frame(1, t.s("a message")) +
      wsrig::frame(9, t.s("a WebSocket ping")) +
      wsrig::frame(8, std::string("\x03\xE8", 2) + t.s("a close's reason"));
  if (h2) {
    wssock::H2Plain c;
    c.authority_override = host;
    ASSERT_TRUE(c.Start(t.srv.port));
    ASSERT_EQ(c.OpenTunnel(1, t.Target("ws"), f), "200");
    ASSERT_TRUE(c.SendWs(1, messages));
    ASSERT_TRUE(c.WaitFrames(1, 2)); // the Pong, and the Close
    t.SentBack("a WebSocket ping", c.Bytes(1));
    c.link.Close();
  } else {
    loopback::Client c;
    ASSERT_TRUE(c.Connect(t.srv.port));
    ASSERT_TRUE(
        c.Send(wssock::Handshake(t.Lines(f), host, t.Target("ws"))));
    ASSERT_TRUE(c.ReadUntil(wssock::HeadIn));
    ASSERT_NE(c.got.find(" 101 "), std::string::npos) << c.got;
    ASSERT_TRUE(c.Send(messages));
    ASSERT_TRUE(c.ReadToEnd());
    t.SentBack("a WebSocket ping", c.got);
  }
  t.Search(1, 1);
}

} // namespace

// A WebSocket's handshake, its messages, and the words of its close.
TEST(Sentinels, OverAWebSocket) {
  for (bool h2 : {false, true}) {
    SCOPED_TRACE(h2);
    AWebSocket(h2);
  }
}

namespace {

// Every number of a report, an event: the fields wider than an octet, and no
// address, which is the client's by design.
std::vector<uint64_t> Numbers(const GHSRV_RequestReport & r) {
  return {r.request_id, r.connection_id, r.request_bytes, r.response_bytes,
      r.duration_ms, r.first_byte_ms, static_cast<uint64_t>(r.version),
      static_cast<uint64_t>(r.method), static_cast<uint64_t>(r.outcome),
      static_cast<uint64_t>(r.cancel), static_cast<uint64_t>(r.timeout),
      static_cast<uint64_t>(r.refusal), r.status, r.tls_version, r.tls_suite,
      static_cast<uint64_t>(r.client_auth), static_cast<uint64_t>(r.early),
      static_cast<uint64_t>(r.client_source)};
}
std::vector<uint64_t> Numbers(const GHSRV_ConnectionReport & r) {
  return {r.connection_id, r.requests, r.bytes_in, r.bytes_out, r.duration_ms,
      static_cast<uint64_t>(r.protocol), static_cast<uint64_t>(r.reason),
      static_cast<uint64_t>(r.timer), static_cast<uint64_t>(r.cause),
      static_cast<uint64_t>(r.timeout), static_cast<uint64_t>(r.limit),
      static_cast<uint64_t>(r.refusal), r.h2_code,
      static_cast<uint64_t>(r.tls_failure), r.tls_alert,
      static_cast<uint64_t>(r.client_auth), r.status, r.tls_version,
      r.tls_suite};
}
std::vector<uint64_t> Numbers(const GHSRV_Event & e) {
  return {static_cast<uint64_t>(e.kind), static_cast<uint64_t>(e.os_error),
      e.delay_ms, e.drain_ms, e.connections, e.requests, e.count,
      static_cast<uint64_t>(e.reload), static_cast<uint64_t>(e.result),
      static_cast<uint64_t>(e.place)};
}

// The numbers of @p chosen that @p report says, as a field's value or as four
// octets in a row of it, in either order.
template <class T>
std::vector<uint32_t> Told(
    const T & report, const std::vector<uint32_t> & chosen) {
  std::vector<uint32_t> found;
  const std::string raw(reinterpret_cast<const char *>(&report), sizeof report);
  const std::vector<uint64_t> numbers = Numbers(report);
  for (const uint32_t n : chosen) {
    const std::string big = h2rig::U32(n);
    const std::string little(big.rbegin(), big.rend());
    const bool wide = n > 0xffff &&
        (raw.find(big) != std::string::npos ||
            raw.find(little) != std::string::npos);
    if (wide || std::count(numbers.begin(), numbers.end(), n) != 0) {
      found.push_back(n);
    }
  }
  return found;
}

} // namespace

// The numbers a peer chooses, each a marked one: none is in a report, an event
// or a counter.
TEST(Sentinels, NoNumberAPeerChose) {
  constexpr uint32_t kGoaway = 0xDEADBEEF, kReset = 0xBADDCAFE,
                     kWindow = 0x2BCDEF01, kFrameSize = 0x00ABCDEF,
                     kList = 0x3ABCDEF1, kTable = 0x1BADCAFE,
                     kStreams = 0x4D5E6F71, kOwnValue = 0xC001D00D,
                     kUpdate = 0x00C0FFEE, kLast = 0x0FACADE2,
                     kStream = 0x05EED001, kLength = 1122334455,
                     kOwnSetting = 0x5A5B, kClose = 4242;
  const std::vector<uint32_t> chosen = {kGoaway, kReset, kWindow, kFrameSize,
      kList, kTable, kStreams, kOwnValue, kUpdate, kLast, kStream, kLength,
      kOwnSetting, kClose};
  const std::vector<uint32_t> none;
  // The search finds one that is there, in a field and across two.
  GHSRV_ConnectionReport planted;
  std::memset(&planted, 0, sizeof planted);
  planted.h2_code = kGoaway;
  planted.status = kClose;
  EXPECT_EQ(Told(planted, chosen), (std::vector<uint32_t>{kGoaway, kClose}));
  std::memset(&planted, 0, sizeof planted);
  std::memcpy(&planted.listener[3], h2rig::U32(kUpdate).data(), 4);
  EXPECT_EQ(Told(planted, chosen), (std::vector<uint32_t>{kUpdate}));

  wssock::WsServer ws;
  loopback::Server & s = ws.srv;
  s.config.limits.body_max_bytes = uint64_t{1} << 32; // so that it is taken
  s.on_request = [&](GHSRV_Request * r) {
    if (ghsrv_request_head(r)->method_len == 4) {
      s.inbox.Put(r); // a POST is held until the peer has reset it
      return;
    }
    GHSRV_ResponseHead h{};
    h.status = 204;
    EXPECT_EQ(ghsrv_request_respond(r, &h, 1, nullptr), GHSRV_OK);
    ghsrv_request_release(r);
  };
  ws.Start();
  {
    loopback::Client c;
    ASSERT_TRUE(c.Connect(s.port));
    ASSERT_TRUE(c.Send(h2rig::Preface({{1, kTable}, {3, kStreams},
                           {4, kWindow}, {5, kFrameSize}, {6, kList},
                           {kOwnSetting, kOwnValue}}) +
        h2rig::SettingsAck() + h2rig::WindowUpdate(0, kUpdate) +
        h2rig::Headers(1, h2rig::Get()) +
        h2rig::Headers(kStream,
            h2rig::Post({{"content-length", std::to_string(kLength)}}), false) +
        h2rig::Rst(kStream, kReset) + h2rig::Goaway(kLast, kGoaway)));
    c.ShutWrite();
    ASSERT_TRUE(c.ReadToEnd());
  }
  ASSERT_TRUE(WaitFor([&] { return s.reports.ConnectionCount() == 1; }));
  ghsrv_request_release(s.inbox.Take());
  {
    loopback::Client c;
    ASSERT_TRUE(c.Connect(s.port));
    ASSERT_TRUE(c.Send(wssock::Handshake()));
    ASSERT_TRUE(c.ReadUntil(wssock::HeadIn));
    ASSERT_TRUE(c.Send(wsrig::close_frame(kClose)));
    ASSERT_TRUE(c.ReadToEnd());
  }
  ASSERT_TRUE(WaitFor([&] { return s.reports.ConnectionCount() == 2; }));
  const counts::Readings named = counts::Read(s.server);
  s.StopAndJoin();
  // They did arrive: each frame was taken for what it is.
  ASSERT_EQ(s.reports.Count(), 3u);
  EXPECT_EQ(s.reports.Connections()[0].cause, GHSRV_CONNECTION_GOAWAY_RECEIVED);
  EXPECT_EQ(named.at("h2_goaways_received.other"), 1u);
  EXPECT_EQ(named.at("h2_resets_received.other"), 1u);
  EXPECT_EQ(named.at("websockets_ended.other"), 1u);
  for (const GHSRV_RequestReport & r : s.reports.Reports()) {
    EXPECT_EQ(Told(r, chosen), none) << "[check: sentinel-request-number]";
  }
  for (const GHSRV_ConnectionReport & r : s.reports.Connections()) {
    EXPECT_EQ(Told(r, chosen), none) << "[check: sentinel-connection-number]";
  }
  for (const GHSRV_Event & e : s.reports.Events()) {
    EXPECT_EQ(Told(e, chosen), none);
  }
  for (const auto & reading : named) {
    EXPECT_EQ(std::count(chosen.begin(), chosen.end(), reading.second), 0)
        << reading.first;
  }
}

// A request in TLS early data, and one held for the handshake to end.
TEST(Sentinels, InEarlyData) {
  Scan t;
  tls_loopback::ServerTls tls;
  tls.Only(0);
  GTLS_TicketKey key{};
  std::memset(&key, 7, sizeof key);
  const int64_t now = static_cast<int64_t>(std::time(nullptr));
  key.not_before = now - 10;
  key.not_after = now + 3600;
  tls.config.ticket_keys = &key;
  tls.config.ticket_key_count = 1;
  tls.config.ticket_age_window = 1;
  const uint16_t ports[1] = {443};
  t.config.tls = &tls.settings;
  t.config.authority_ports = ports;
  t.config.authority_port_count = 1;
  t.config.early_data.enabled = true;
  t.config.protocols = GHSRV_PROTOCOL_HTTP1 | GHSRV_PROTOCOL_HTTP2;
  t.srv.config.early_classify = [](void *, const GHSRV_RequestHead * h) {
    return std::string(h->method, h->method_len) == "GET"
        ? GHSRV_EARLY_SAFE
        : GHSRV_EARLY_DEFER;
  };
  t.srv.Start(&t.config);
  // Past the time a new store takes nothing.
  std::this_thread::sleep_for(std::chrono::milliseconds(5100));
  for (const char * proto : {"http/1.1", "h2"}) {
    const bool h2 = std::string(proto) == "h2";
    SCOPED_TRACE(proto);
    GTLS_Session * session = nullptr;
    const size_t before = t.srv.reports.Count();
    const auto Answered = [&](tls_loopback::Client & c, size_t n) {
      return c.Until([&] {
        return t.srv.reports.Count() >= before + n &&
            (h2 || loopback::HasResponses(c.got, 1)) &&
            gtls_conn_session(c.conn, 0, &session) == GTLS_OK;
      });
    };
    {
      tls_loopback::Client c;
      tls_loopback::Offer offer;
      offer.alpn = {proto};
      ASSERT_TRUE(c.Connect(t.srv.port, offer));
      ASSERT_TRUE(c.Send(h2 ? h2rig::Preface() +
                  h2rig::Headers(1,
                      {{":method", "GET"}, {":scheme", "https"},
                          {":authority", "toy.test"}, {":path", "/"}})
                            : "GET / HTTP/1.1\r\nHost: toy.test\r\n\r\n"));
      ASSERT_TRUE(Answered(c, 1));
    }
    size_t asked = 1;
    for (const char * method : {"GET", "POST"}) {
      // A ticket is spent by one of them, and each answer brings another.
      GTLS_ContextConfig config;
      gtls_context_config_default(&config);
      config.role = GTLS_ROLE_CLIENT;
      config.trust = tls_files::pki().trust;
      config.max_early_data = 16384;
      const char * alpn[1] = {proto};
      config.alpn = alpn;
      config.alpn_count = 1;
      tls_loopback::Client c;
      ASSERT_EQ(gtls_context_new(nullptr, &config, &c.context), GTLS_OK);
      ASSERT_EQ(gtls_conn_new(c.context, "toy.test", 8, &c.conn), GTLS_OK);
      ASSERT_EQ(gtls_conn_set_session(c.conn, session,
                    static_cast<int64_t>(std::time(nullptr))),
          GTLS_OK);
      ASSERT_EQ(gtls_conn_start(c.conn), GTLS_OK);
      const std::string mark =
          t.s(std::string("early octets of ") + method + " by " + proto);
      const std::string early = h2
          ? h2rig::Preface() +
              h2rig::Headers(1,
                  {{":method", method}, {":scheme", "https"},
                      {":authority", "toy.test"}, {":path", t.Target("early")},
                      {"x-early", mark}})
          : std::string(method) + " " + t.Target("early") +
              " HTTP/1.1\r\nHost: toy.test\r\nx-early: " + mark + "\r\n\r\n";
      size_t n = 0;
      ASSERT_EQ(gtls_conn_write_early(
                    c.conn, early.data(), early.size(), &n),
          GTLS_OK);
      ASSERT_EQ(n, early.size());
      gtls_session_free(session);
      session = nullptr;
      ASSERT_TRUE(c.sock.Connect(t.srv.port));
      ASSERT_TRUE(Answered(c, ++asked));
    }
    gtls_session_free(session);
  }
  EXPECT_EQ(t.srv.Stats().early.accepted, 4u);
  t.Search(6, 6);
}

// Each kind of event but an accept's, with a peer's request about: what they
// say of a listener is the operator's name of it.
TEST(Sentinels, InTheEvents) {
  Scan t;
  tls_loopback::ServerTls tls, next;
  t.config.tls = &tls.settings;
  t.srv.on_request = [&](GHSRV_Request * r) {
    r->session->engine->internal_errors++;
    t.Take(r);
  };
  t.srv.Start(&t.config);
  tls_loopback::Client c;
  ASSERT_TRUE(c.Connect(t.srv.port));
  ASSERT_TRUE(c.Send(Chunked(t, t.s("the method"), t.Target("events"),
      "toy.test:" + std::to_string(t.srv.port))));
  ASSERT_TRUE(c.ReadResponses(1));
  t.ReadPast("a chunk's extension", "a trailer's value");
  ASSERT_EQ(ghsrv_server_reload_settings(t.srv.server, &t.srv.config.limits,
                nullptr, nullptr, nullptr),
      GHSRV_OK);
  ASSERT_EQ(ghsrv_server_reload_tls(
                t.srv.server, t.srv.listener, &next.settings),
      GHSRV_OK);
  ASSERT_NE(ghsrv_server_reload_tls(t.srv.server, t.srv.listener, nullptr),
      GHSRV_OK);
  size_t want = 4;
#ifndef _WIN32
  // A listener whose socket stops listening under it.
  GCU_Socket_Address any;
  ASSERT_EQ(gcu_socket_address_loopback(&any, GCU_SOCKET_IPV4, 0),
      GCU_SOCKET_OK);
  const int fd = socket(AF_INET, SOCK_STREAM, 0);
  ASSERT_GE(fd, 0);
  ASSERT_EQ(listen(fd, 4), 0);
  const int given = dup(fd);
  ASSERT_GE(given, 0);
  GHSRV_ListenerConfig lost;
  ghsrv_listener_config_default(&lost);
  lost.net.name = t.listener.c_str();
  ASSERT_EQ(ghsrv_server_adopt_listener(t.srv.server,
                static_cast<GCU_Socket_Native>(given), GCU_SOCKET_IPV4, &lost,
                nullptr),
      GHSRV_OK);
  ASSERT_EQ(shutdown(fd, SHUT_RDWR), 0);
  want = 5;
#endif
  EXPECT_TRUE(WaitFor([&] { return t.srv.reports.Events().size() == want; }));
#ifndef _WIN32
  close(fd);
#endif
  std::set<int> kinds;
  for (const GHSRV_Event & e : t.srv.reports.Events()) {
    kinds.insert(static_cast<int>(e.kind));
  }
  std::set<int> all = {GHSRV_EVENT_INTERNAL_ERROR, GHSRV_EVENT_RELOADED};
  if (want == 5) {
    all.insert(GHSRV_EVENT_LISTENER_FAILED);
  }
  EXPECT_EQ(kinds, all);
  c.sock.Close();
  t.Search(1, 1);
}

// Ten thousand requests no two of which name a thing alike: no name is added,
// nothing grows, and each is counted where one would be.
TEST(Sentinels, NothingAPeerNamesMakesACounter) {
  loopback::Server s;
  s.on_request = [](GHSRV_Request * r) {
    GHSRV_ResponseHead h{};
    h.status = 204;
    EXPECT_EQ(ghsrv_request_respond(r, &h, 1, nullptr), GHSRV_OK);
    ghsrv_request_release(r);
  };
  s.Start();
  loopback::Client c;
  ASSERT_TRUE(c.Connect(s.port));
  // What a connection and its first request move has moved.
  ASSERT_TRUE(c.Send("GET / HTTP/1.1\r\nHost: a\r\n\r\n"));
  ASSERT_TRUE(WaitFor([&] { return s.reports.Count() == 1; }));
  ASSERT_TRUE(c.ReadUntil([](const std::string & g) {
    return g.find("\r\n\r\n") != std::string::npos;
  }));
  const counts::Readings before = counts::Read(s.server);
  constexpr int kEach = 10000, kBatch = 100;
  for (int i = 0; i < kEach; i += kBatch) {
    std::string out;
    for (int k = i; k < i + kBatch; k++) {
      const std::string n = std::to_string(k);
      out += "M" + n + " /p" + n + " HTTP/1.1\r\nHost: h" + n + ".test\r\nx-f" +
          n + ": v" + n + "\r\n\r\n";
    }
    c.got.clear();
    ASSERT_TRUE(c.Send(out));
    ASSERT_TRUE(c.ReadUntil([&](const std::string & g) {
      size_t found = 0;
      for (size_t at = 0; (at = g.find("\r\n\r\n", at)) != std::string::npos;
           at += 4) {
        found++;
      }
      return found >= kBatch;
    }));
  }
  ASSERT_TRUE(WaitFor([&] { return s.reports.Count() == kEach + 1; }));
  const counts::Readings after = counts::Read(s.server);
  ASSERT_EQ(after.size(), before.size());
  std::set<std::string> moved;
  auto a = after.begin();
  for (auto b = before.begin(); b != before.end(); ++a, ++b) {
    ASSERT_EQ(a->first, b->first);
    if (a->second != b->second) {
      moved.insert(a->first);
    }
  }
  EXPECT_EQ(moved,
      (std::set<std::string>{"requests_dispatched", "requests_ended.complete",
          "responses.2xx", "hook_calls.request", "net.bytes_in",
          "net.bytes_out"}))
      << "[check: sentinel-series]";
  const std::vector<GHSRV_RequestReport> all = s.reports.Reports();
  for (size_t i = 1; i < all.size(); i++) {
    ASSERT_EQ(all[i].method, GHSRV_METHOD_OTHER);
  }
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
