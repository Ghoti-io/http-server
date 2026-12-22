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
 * The fit example (examples/fit.h) over real sockets: its scheduler, its
 * routes and who may ask for them, its sessions, and its log.
 */

#include "../fit_rig.h"
#include "../h2_rig.h"
#include "../needs_fibers.h"
#include "../tls_loopback.h"

#include <algorithm>
#include <cstring>

#ifndef _WIN32
#include <fcntl.h>
#include <unistd.h>
#endif

namespace {

using namespace fitrig;

const char kForm[] = "Content-Type: application/x-www-form-urlencoded\r\n";

Response Post(uint16_t port, const std::string & content,
    const std::string & fields = "", const std::string & host = "one.test") {
  return Ask(
      port, Request("POST /t/form", host, kForm + fields, content));
}

// The cookie a session's answer sets, without its attributes.
std::string Cookie(const Response & r) {
  const std::string set = Field(r, "set-cookie");
  return set.substr(0, set.find(';'));
}

std::string Quoted(const std::string & value) {
  FitText t = {nullptr, 0, 0, 0};
  fit_quoted(&t, "v", value.c_str());
  const std::string text(t.data, t.len);
  std::free(t.data);
  return text;
}

// The value of a word of a log line that is not quoted.
std::string Word(const std::string & line, const std::string & name) {
  const size_t at = line.find(" " + name + "=");
  if (at == std::string::npos) {
    return "(none)";
  }
  const size_t from = at + name.size() + 2;
  return line.substr(from, line.find(' ', from) - from);
}

  NEEDS_FIBERS();
} // namespace

TEST(Fit, TheRoutes) {
  Site s;
  s.Start();
  const uint16_t port = s.srv->port;
  struct Case {
    const char * line;
    const char * host;
    int status;
    const char * content;
  } cases[] = {
      {"GET /alive", "nobody.test", 200, "alive\n"},
      {"GET /ready", "nobody.test", 200, "ready\n"},
      {"GET /ready?x=1", "nobody.test", 200, "ready\n"},
      {"GET /nothing", "one.test", 404, "no such page\n"},
      {"GET /aliv", "one.test", 404, "no such page\n"},
      {"GET /alive/", "one.test", 404, "no such page\n"},
      {"DELETE /alive", "one.test", 405, "not that\n"},
      {"GET /t/form", "one.test", 405, "not that\n"},
      {"GET /t/session", "one.test", 200, "no session\n"},
      {"GET /t/whoami", "one.test", 200,
          "tenant=first scheme=http client=127.0.0.1:0 source=direct\n"},
      // The host in any case, and with a port.
      {"GET /t/whoami", "ONE.test:80", 200,
          "tenant=first scheme=http client=127.0.0.1:0 source=direct\n"},
      {"GET /t/whoami", "two.test", 200,
          "tenant=second scheme=http client=127.0.0.1:0 source=direct\n"},
      {"GET /t/whoami", "[::1]:80", 200,
          "tenant=third scheme=http client=127.0.0.1:0 source=direct\n"},
      // Of a name nobody has, not even whether there is such a page.
      {"GET /t/whoami", "nobody.test", 404, "no such site\n"},
      {"GET /t/nothing", "nobody.test", 404, "no such site\n"},
      {"DELETE /t/page", "nobody.test", 404, "no such site\n"},
      {"GET /t/whoami", "one.test.nobody.test", 404, "no such site\n"},
      {"GET /t/whoami", "one.tes", 404, "no such site\n"},
      {"GET /_stats", "127.0.0.1", 404, "no such page\n"},
      {"GET /t/nothing", "one.test", 404, "no such page\n"},
  };
  for (const Case & k : cases) {
    SCOPED_TRACE(std::string(k.line) + " of " + k.host);
    const Response r = Ask(port, Request(k.line, k.host));
    EXPECT_EQ(Status(r), k.status) << "[check: fit-route]";
    EXPECT_EQ(r.body, k.content) << "[check: fit-route-says]";
    EXPECT_EQ(Field(r, "x-content-type-options"), "nosniff");
  }
  EXPECT_EQ(Field(Ask(port, Request("PUT /alive", "x")), "allow"),
      "GET, HEAD");
  EXPECT_EQ(Field(Ask(port, Request("GET /t/form", "one.test")), "allow"),
      "POST");
  const Response page = Ask(port, Request("GET /t/page", "one.test"));
  EXPECT_EQ(Status(page), 200);
  EXPECT_NE(page.body.find("action=\"/t/upload\""), std::string::npos);
  // HEAD: the same head, and nothing after it.
  const Response head = Ask(port, Request("HEAD /t/page", "one.test"));
  EXPECT_EQ(Status(head), 200) << "[check: fit-head]";
  EXPECT_EQ(
      Field(head, "Content-Length"), std::to_string(page.body.size()));
  EXPECT_EQ(head.body, "");
}
  NEEDS_FIBERS();

// A listed proxy says who the client is; anyone else's word is not taken.
TEST(Fit, WhoAsksThroughAProxy) {
  for (const bool listed : {true, false}) {
    SCOPED_TRACE(listed);
    Site s;
    GHSRV_ListenerConfig listener;
    ghsrv_listener_config_default(&listener);
    GNIO_AddressPrefix proxy{};
    ASSERT_EQ(gcu_socket_address_parse(
                  &proxy.address, listed ? "127.0.0.0" : "192.0.2.0", 0),
        GCU_SOCKET_OK);
    proxy.bits = 8;
    listener.trust.proxies = &proxy;
    listener.trust.proxy_count = 1;
    listener.trust.syntax = GHSRV_FORWARDED_FORWARDED;
    s.Start(&listener);
    const char * by = "Forwarded: for=198.51.100.7\r\n";
    EXPECT_EQ(
        Ask(s.srv->port, Request("GET /t/whoami", "one.test", by)).body,
        listed
            ? "tenant=first scheme=http client=198.51.100.7:0 source=forwarded\n"
            : "tenant=first scheme=http client=127.0.0.1:0 source=direct\n")
        << "[check: fit-client]";
    // What is for this machine is not here, whoever asks and whoever is said
    // to: a proxy that somebody forgot to list has nothing to publish.
    for (const char * host : {"x", "one.test", "127.0.0.1", "localhost"}) {
      EXPECT_EQ(Status(Ask(s.srv->port, Request("GET /_stats", host))), 404)
          << host << "[check: fit-stats-public]";
      EXPECT_EQ(Status(Ask(s.srv->port, Request("GET /_stats", host, by))), 404)
          << host;
    }
  }
}

// HTTP/2 over TLS behind a PROXY header, with a fiber parked on a stream while
  NEEDS_FIBERS();
// a reload takes the site's certificate away: what is under way is answered,
// and the connection keeps the certificate it began with.
TEST(Fit, AReloadUnderAParkedFiber) {
  static const FitTenant toy[] = {{"toy.test", "toy"}};
  tls_loopback::ServerTls tls;
  tls_loopback::ServerTls other;
  other.Only(2);
  Site s;
  s.config.tenants = toy;
  s.config.tenant_count = 1;
  GHSRV_ListenerConfig listener;
  ghsrv_listener_config_default(&listener);
  GNIO_AddressPrefix source{};
  ASSERT_EQ(gcu_socket_address_parse(&source.address, "127.0.0.0", 0),
      GCU_SOCKET_OK);
  source.bits = 8;
  listener.tls = &tls.settings;
  listener.net.proxy_protocol = true;
  listener.net.proxy_sources = &source;
  listener.net.proxy_source_count = 1;
  s.Start(&listener);
  const std::string proxied =
      "PROXY TCP4 198.51.100.7 198.51.100.9 5555 443\r\n";
  tls_loopback::Offer offer;
  offer.alpn = {"h2"};
  tls_loopback::Client c;
  c.preamble = proxied;
  ASSERT_TRUE(c.Connect(s.srv->port, offer));
  ASSERT_EQ(c.Alpn(), "h2");
  h2rig::Reader wire;
  size_t taken = 0;
  const auto content = [&](uint32_t stream) {
    std::string all;
    for (const h2rig::Frame & f : wire.Of(GHTTP_H2_DATA, stream)) {
      all += f.payload;
    }
    return all;
  };
  const auto ended = [&](uint32_t stream) {
    return c.Until([&] {
      wire.Add(c.got.substr(taken));
      taken = c.got.size();
      for (const h2rig::Frame & f : wire.frames) {
        if (f.stream == stream && (f.flags & GHTTP_H2_FLAG_END_STREAM) != 0) {
          return true;
        }
      }
      return false;
    });
  };
  const auto get = [](uint32_t stream, const std::string & path) {
    return h2rig::Headers(stream,
        {{":method", "GET"}, {":scheme", "https"}, {":authority", "toy.test"},
            {":path", path}});
  };
  ASSERT_TRUE(c.Send(h2rig::Preface() + h2rig::SettingsAck() +
      get(1, "/t/slow?ms=1500")));
  ASSERT_TRUE(WaitFor([&] { return s.Fibers() == 1; }));
  ASSERT_EQ(ghsrv_server_reload_tls(
                s.srv->server, s.srv->listener, &other.settings),
      GHSRV_OK);
  ASSERT_TRUE(c.Send(get(3, "/t/whoami")));
  ASSERT_TRUE(ended(3));
  EXPECT_EQ(content(3),
      "tenant=toy scheme=https client=198.51.100.7:0 source=direct\n");
  EXPECT_EQ(s.Fibers(), 1u) << "the parked one was not under way throughout";
  ASSERT_TRUE(ended(1));
  EXPECT_EQ(wire.Sections(1).at(0).at(0).second, "200");
  tls_loopback::Client later;
  later.preamble = proxied;
  EXPECT_FALSE(later.Connect(s.srv->port, offer))
      << "a certificate for the site is still given";
}

  NEEDS_FIBERS();
// By a server of their own, to who asks for this machine by a name that is
// nobody else's.
TEST(Fit, WhoMayReadTheCounts) {
  Site s;
  s.Start();
  const uint16_t port = s.StatsPort();
  EXPECT_EQ(s.stats_at.family, GCU_SOCKET_IPV4);
  EXPECT_EQ(s.stats_at.bytes[0], 127) << "[check: fit-stats-listens]";
  struct Case {
    const char * line;
    const char * host;
    int status;
  } cases[] = {
      {"GET /_stats", "127.0.0.1", 200}, {"GET /_stats", "127.0.0.1:99", 200},
      {"GET /_stats", "127.9.9.9", 200}, {"GET /_stats", "[::1]:99", 200},
      {"GET /_stats", "localhost", 200}, {"GET /_stats", "LocalHost:1", 200},
      {"HEAD /_stats", "localhost", 200},
      // A name that was pointed at this machine, by whoever has it.
      {"GET /_stats", "rebind.example", 403},
      {"GET /_stats", "one.test", 403},
      {"GET /_stats", "localhost.example", 403},
      {"GET /_stats", "127.0.0.1.example", 403},
      {"GET /_stats", "10.0.0.127", 403}, {"GET /_stats", "[::2]", 403},
      {"GET /_stats", "[::ffff:127.0.0.1]", 403},
      {"POST /_stats", "localhost", 405}, {"GET /_stats?x", "localhost", 404},
      {"GET /", "localhost", 404}, {"GET /t/page", "one.test", 403},
  };
  for (const Case & k : cases) {
    SCOPED_TRACE(std::string(k.line) + " of " + k.host);
    EXPECT_EQ(Status(Ask(port, Request(k.line, k.host))), k.status)
        << "[check: fit-stats-name]";
  }
  // It names nobody, as HTTP/1.0 may: not this machine, and no tenant.
  EXPECT_EQ(Status(Ask(port, "GET /_stats HTTP/1.0\r\n\r\n")), 403);
  EXPECT_EQ(
      Status(Ask(s.srv->port, "GET /t/whoami HTTP/1.0\r\n\r\n")), 404);
}
  NEEDS_FIBERS();

// Every count of the server's by its name, and the application's own.
TEST(Fit, TheCounts) {
  Site s;
  s.Start();
  EXPECT_EQ(
      Status(Ask(s.srv->port, Request("GET /t/page", "one.test"))), 200);
  ASSERT_TRUE(WaitFor(
      [&] { return s.Fibers() == 0 && s.srv->Stats().connections == 0; }));
  const std::string all =
      "\n" + Ask(s.StatsPort(), Request("GET /_stats", "localhost")).body;
  struct Seen {
    const std::string & all;
    size_t count;
  } seen{all, 0};
  ASSERT_EQ(ghsrv_stats_visit(s.srv->server,
                [](void * u, const char * name, uint64_t, GHSRV_StatKind) {
                  Seen * w = static_cast<Seen *>(u);
                  w->count++;
                  EXPECT_NE(w->all.find(std::string("\n") + name + " "),
                      std::string::npos)
                      << name;
                },
                &seen),
      GHSRV_OK);
  EXPECT_EQ(static_cast<size_t>(std::count(all.begin(), all.end(), '\n')),
      seen.count + 1 + 4)
      << "[check: fit-stats-whole]";
  EXPECT_NE(all.find("\nrequests_ended.complete 1\n"), std::string::npos);
  EXPECT_NE(all.find("\nfit.fibers 0\n"), std::string::npos);
  EXPECT_NE(all.find("\nfit.fibers_most 1\n"), std::string::npos)
      << "[check: fit-fibers-most]";
  EXPECT_NE(all.find("\nfit.refused 0\n"), std::string::npos);
  EXPECT_NE(all.find("\nfit.log_dropped 0\n"), std::string::npos);
  NEEDS_FIBERS();
}

TEST(Fit, ASession) {
  Site s;
  s.Start();
  const uint16_t port = s.srv->port;
  const Response begun = Post(port, "x=1&name=A%6e+n%C3%a9&y=");
  ASSERT_EQ(Status(begun), 200) << begun.body;
  const std::string set = Field(begun, "set-cookie");
  EXPECT_EQ(set.substr(set.find(';')),
      "; Path=/; Secure; HttpOnly; SameSite=Lax")
      << "[check: fit-cookie-kept-in]";
  const std::string mine = Cookie(begun);
  ASSERT_EQ(mine.size(), std::strlen(FIT_COOKIE) + 1 + 32);
  const std::string other = Cookie(Post(port, "name=Bo"));
  EXPECT_NE(mine, other) << "[check: fit-token-fresh]";
  std::string wrong = mine;
  wrong.back() = wrong.back() == '0' ? '1' : '0';
  std::string first = mine;
  first[std::strlen(FIT_COOKIE) + 1] ^= 1;
  struct Case {
    const char * what;
    std::string fields;
    const char * host;
    const char * says;
  } cases[] = {
      {"the cookie", "Cookie: " + mine + "\r\n", "one.test", "name=An n\xc3\xa9\n"},
      {"the other's", "Cookie: " + other + "\r\n", "one.test", "name=Bo\n"},
      {"among others", "Cookie: a=b;  " + mine + "; c=" + other + "\r\n",
          "one.test", "name=An n\xc3\xa9\n"},
      {"in a second field", "Cookie: a=b\r\nCookie: " + mine + "\r\n",
          "one.test", "name=An n\xc3\xa9\n"},
      {"none", "", "one.test", "no session\n"},
      {"a longer name", "Cookie: x" + mine + "\r\n", "one.test",
          "no session\n"},
      {"another prefix",
          "Cookie: xx" + mine.substr(2) + "\r\n", "one.test", "no session\n"},
      {"at another tenant", "Cookie: " + mine + "\r\n", "two.test",
          "no session\n"},
      {"two of them", "Cookie: " + mine + "; " + other + "\r\n", "one.test",
          "no session\n"},
      {"the same twice", "Cookie: " + mine + "\r\nCookie: " + mine + "\r\n",
          "one.test", "no session\n"},
      {"its last digit wrong", "Cookie: " + wrong + "\r\n", "one.test",
          "no session\n"},
      {"its first digit wrong", "Cookie: " + first + "\r\n", "one.test",
          "no session\n"},
      {"cut short", "Cookie: " + mine.substr(0, mine.size() - 2) + "\r\n",
          "one.test", "no session\n"},
      {"too long", "Cookie: " + mine + "00\r\n", "one.test", "no session\n"},
      {"not a number",
          "Cookie: " + mine.substr(0, mine.size() - 1) + "g\r\n", "one.test",
          "no session\n"},
      {"all zeros", "Cookie: " FIT_COOKIE "=" + std::string(32, '0') + "\r\n",
          "one.test", "no session\n"},
  };
  for (const Case & k : cases) {
    SCOPED_TRACE(k.what);
    EXPECT_EQ(
        Ask(port, Request("GET /t/session", k.host, k.fields)).body, k.says)
        << "[check: fit-session]";
  }
}
  NEEDS_FIBERS();

// The table is as large as it is: the oldest session makes room.
TEST(Fit, TheOldestSessionGivesWay) {
  Site s;
  s.Start();
  const auto name = [&](const std::string & cookie) {
    return Ask(s.srv->port,
        Request("GET /t/session", "one.test", "Cookie: " + cookie + "\r\n"))
        .body;
  };
  const std::string first = Cookie(Post(s.srv->port, "name=first"));
  const std::string second = Cookie(Post(s.srv->port, "name=second"));
  for (size_t i = 2; i < FIT_SESSIONS_MAX; i++) {
    ASSERT_EQ(Status(Post(s.srv->port, "name=other")), 200);
  }
  EXPECT_EQ(name(first), "name=first\n");
  ASSERT_EQ(Status(Post(s.srv->port, "name=last")), 200);
  EXPECT_EQ(name(first), "no session\n") << "[check: fit-session-oldest]";
  EXPECT_EQ(name(second), "name=second\n");
  NEEDS_FIBERS();
}

TEST(Fit, WhichFormsAreTaken) {
  Site s;
  s.Start();
  const uint16_t port = s.srv->port;
  const std::string longest(FIT_NAME_MAX, 'n');
  struct Case {
    std::string content;
    int status;
  } cases[] = {
      {"name=a", 200}, {"name=" + longest, 200}, {"name=%41&other=%zz", 200},
      {"name=" + longest + "n", 400}, {"name=", 400}, {"names=a", 400},
      {"other=a", 400}, {"name=a&name=b", 400}, {"name=%0a", 400},
      {"name=a%", 400}, {"name=a%4", 400}, {"name=%4g", 400},
      {"name=%00", 400}, {"name=%7f", 400}, {"&&name=a&&", 200},
      {"name=a&x=" + std::string(FIT_FORM_MAX - 9, 'x'), 200},
      {"name=a&x=" + std::string(FIT_FORM_MAX - 8, 'x'), 413},
  };
  for (const Case & k : cases) {
    SCOPED_TRACE(k.content.substr(0, 40));
    EXPECT_EQ(Status(Post(port, k.content)), k.status)
        << "[check: fit-form]";
  }
  const auto typed = [&](const std::string & fields) {
    return Status(
        Ask(port, Request("POST /t/form", "one.test", fields, "name=a")));
  };
  EXPECT_EQ(typed(""), 415) << "[check: fit-form-type]";
  EXPECT_EQ(typed("Content-Type: text/plain\r\n"), 415);
  EXPECT_EQ(typed("Content-Type: application/x-www-form-urlencodedx\r\n"), 415);
  EXPECT_EQ(
      typed("Content-Type: Application/X-WWW-Form-Urlencoded;charset=a\r\n"),
      200);
}
  NEEDS_FIBERS();

// No randomness, no session: never one whose cookie can be guessed.
TEST(Fit, NoRandomnessNoSession) {
  Site s;
  s.config.random = [](void * out, size_t len) {
    std::memset(out, 0, len);
    return 0;
  };
  s.Start();
  const Response r = Post(s.srv->port, "name=a");
  EXPECT_EQ(Status(r), 503) << "[check: fit-no-random]";
  EXPECT_EQ(Field(r, "set-cookie"), "");
}

  NEEDS_FIBERS();
// What another site's page can have a browser send changes nothing here.
// A client that asks before it sends is refused without being asked for more.
TEST(Fit, AFormRefusedBeforeItIsSent) {
  Site s;
  s.Start();
  const auto begun = [&](const std::string & origin) {
    Client c;
    EXPECT_TRUE(c.Connect(s.srv->port));
    EXPECT_TRUE(c.Send(Request("POST /t/form", "one.test",
        kForm + std::string("Expect: 100-continue\r\nContent-Length: 6\r\n"
                            "Origin: ") + origin + "\r\n")));
    EXPECT_TRUE(c.ReadUntil([](const std::string & g) {
      return loopback::HasResponses(g, 1);
    }));
    return c.got.substr(0, c.got.find("\r\n"));
  };
  EXPECT_EQ(begun("http://two.test"), "HTTP/1.1 403 Forbidden")
      << "[check: fit-refused-unasked]";
  EXPECT_EQ(begun("http://one.test"), "HTTP/1.1 100 Continue");
  NEEDS_FIBERS();
}

TEST(Fit, WhoseFormItIs) {
  Site s;
  s.Start();
  struct Case {
    const char * fields;
    int status;
  } cases[] = {
      {"", 200},
      {"Origin: http://one.test\r\n", 200},
      {"Origin: http://one.test:80\r\n", 403},
      {"Origin: https://one.test\r\n", 403},
      {"Origin: http://two.test\r\n", 403},
      {"Origin: http://one.test.evil.test\r\n", 403},
      {"Origin: http://one.tesu\r\n", 403},
      {"Origin: null\r\n", 403},
      {"Origin:\r\n", 403},
      {"Origin: http://one.test\r\nOrigin: http://two.test\r\n", 403},
      {"Origin: http://one.test\r\nSec-Fetch-Site: cross-site\r\n", 200},
      {"Sec-Fetch-Site: same-origin\r\n", 200},
      {"Sec-Fetch-Site: none\r\n", 200},
      {"Sec-Fetch-Site: same-site\r\n", 403},
      {"Sec-Fetch-Site: cross-site\r\n", 403},
      {"Sec-Fetch-Site: none\r\nSec-Fetch-Site: none\r\n", 403},
  };
  for (const Case & k : cases) {
    SCOPED_TRACE(k.fields);
    const Response r = Post(s.srv->port, "name=a", k.fields);
    EXPECT_EQ(Status(r), k.status) << "[check: fit-origin]";
    EXPECT_EQ(Field(r, "set-cookie").empty(), k.status != 200);
  }
}

// ---- Fibers ---------------------------------------------------------------------

  NEEDS_FIBERS();
// At the cap a request is refused without a stack, and what needs none is
// still served; a place given back is taken again.
TEST(Fit, NoMoreFibersThanAsked) {
  Site s;
  s.config.fibers_max = 2;
  s.Start();
  const uint16_t port = s.srv->port;
  const std::string half =
      Request("POST /t/form", "one.test", kForm, "name=abc");
  Client held[2];
  for (Client & c : held) {
    ASSERT_TRUE(c.Connect(port));
    ASSERT_TRUE(c.Send(half.substr(0, half.size() - 1)));
  }
  ASSERT_TRUE(WaitFor([&] { return s.Fibers() == 2; }));
  for (int i = 0; i < 3; i++) {
    const Response r = Ask(port, Request("GET /t/page", "one.test"));
    EXPECT_EQ(Status(r), 503) << "[check: fit-fiber-cap]";
    EXPECT_EQ(r.body, "busy\n");
    EXPECT_EQ(Field(r, "retry-after"), "1");
  }
  EXPECT_EQ(Status(Ask(port, Request("GET /alive", "x"))), 200);
  EXPECT_EQ(s.Fibers(), 2u) << "[check: fit-fiber-given-back]";
  EXPECT_EQ(gcu_atomic_size_load(&s.app.refused), 3u)
      << "[check: fit-refused]";
  EXPECT_EQ(gcu_atomic_size_load(&s.app.fibers_most), 2u);
  ASSERT_TRUE(held[0].Send("c"));
  ASSERT_TRUE(held[0].ReadUntil([](const std::string & g) {
    return loopback::HasResponses(g, 1);
  }));
  EXPECT_NE(held[0].got.find("begun\n"), std::string::npos);
  ASSERT_TRUE(WaitFor([&] { return s.Fibers() == 1; }));
  EXPECT_EQ(Status(Ask(port, Request("GET /t/page", "one.test"))), 200);
  held[1].Close(); // The other's client goes: its fiber ends.
  EXPECT_TRUE(WaitFor([&] { return s.Fibers() == 0; }))
      << "[check: fit-fiber-canceled]";
}

  NEEDS_FIBERS();
// One client may have so many of them, however it comes, and the next client is
// served all the same.
TEST(Fit, OneClientsShareOfTheFibers) {
  Site s;
  s.config.fibers_per_client = 2;
  GHSRV_ListenerConfig listener;
  ghsrv_listener_config_default(&listener);
  GNIO_AddressPrefix proxy{};
  ASSERT_EQ(gcu_socket_address_parse(&proxy.address, "127.0.0.0", 0),
      GCU_SOCKET_OK);
  proxy.bits = 8;
  listener.trust.proxies = &proxy;
  listener.trust.proxy_count = 1;
  listener.trust.syntax = GHSRV_FORWARDED_FORWARDED;
  s.Start(&listener);
  const uint16_t port = s.srv->port;
  const auto by = [](const char * who) {
    return std::string("Forwarded: for=") + who + "\r\n";
  };
  struct Case {
    const char * who;
    const char * same;
    const char * other;
  } cases[] = {
      {"198.51.100.7", "\"198.51.100.7:99\"", "198.51.100.8"},
      {"198.51.100.7", "\"[::ffff:198.51.100.7]\"", "\"[::1]\""},
      // The last 64 bits are the client's to choose.
      {"\"[2001:db8:1:2::1]\"", "\"[2001:db8:1:2:ffff::9]\"",
          "\"[2001:db8:1:3::1]\""},
      // One whom the proxy does not name is not nobody.
      {"unknown", "_hidden", "198.51.100.7"},
  };
  for (const Case & k : cases) {
    SCOPED_TRACE(k.who);
    const size_t refused = gcu_atomic_size_load(&s.app.refused);
    Client held[2];
    for (Client & c : held) {
      const std::string all =
          Request("POST /t/form", "one.test", kForm + by(k.who), "name=abc");
      ASSERT_TRUE(c.Connect(port));
      ASSERT_TRUE(c.Send(all.substr(0, all.size() - 1)));
    }
    ASSERT_TRUE(WaitFor([&] { return s.Fibers() == 2; }));
    const Response r =
        Ask(port, Request("GET /t/page", "one.test", by(k.same)));
    EXPECT_EQ(Status(r), 503) << "[check: fit-client-share]";
    EXPECT_EQ(Field(r, "retry-after"), "1");
    EXPECT_EQ(gcu_atomic_size_load(&s.app.refused), refused + 1);
    EXPECT_EQ(
        Status(Ask(port, Request("GET /t/page", "one.test", by(k.other)))),
        200)
        << "[check: fit-client-other]";
    ASSERT_TRUE(held[0].Send("c"));
    ASSERT_TRUE(held[0].ReadUntil([](const std::string & g) {
      return loopback::HasResponses(g, 1);
    }));
    ASSERT_TRUE(WaitFor([&] { return s.Fibers() == 1; }));
    EXPECT_EQ(
        Status(Ask(port, Request("GET /t/page", "one.test", by(k.who)))), 200)
        << "[check: fit-client-place-back]";
    held[1].Close();
    ASSERT_TRUE(WaitFor([&] { return s.Fibers() == 0; }));
    for (const FitClient * c : s.app.clients) {
      EXPECT_EQ(c, nullptr) << "[check: fit-client-forgotten]";
    }
  }
}

// Every route that may wait has an end to its waiting, asked for or not.
TEST(Fit, EveryRouteHasATime) {
  size_t count = 0;
  const FitRoute * routes = fit_routes(&count);
  for (size_t i = 0; i < count; i++) {
    const bool waits = std::strncmp(routes[i].path, "/t/", 3) == 0;
    EXPECT_EQ(routes[i].most_ms != 0, waits) << routes[i].path;
    EXPECT_LE(routes[i].most_ms, FIT_LONG_MS) << routes[i].path;
  }
  EXPECT_LT(FIT_SLOW_MS_MAX, FIT_SHORT_MS) << "it has the time to answer";
  FitApp app{};
  const auto within = [&](uint64_t least, uint64_t most) {
    const uint64_t from = ghsrv_fiber_deadline_in(0);
    const uint64_t got = fit_deadline(&app, 5000) - from;
    return got >= least && got <= most;
  };
  EXPECT_TRUE(within(5000, 6000)) << "[check: fit-route-time]";
  app.config.request_deadline_ms = 9000;
  EXPECT_TRUE(within(5000, 6000)) << "[check: fit-route-time-longer]";
  app.config.request_deadline_ms = 300;
  EXPECT_TRUE(within(300, 1300));
}

// A request's time runs out while its fiber waits: it is answered, and the
  NEEDS_FIBERS();
// fiber is no more. One that is done in time never hears of it, and the timer
// it was given is not left behind.
TEST(Fit, ARequestThatIsOutOfTime) {
  Site s;
  s.config.request_deadline_ms = 300;
  s.Start();
  const std::string whole =
      Request("POST /t/form", "one.test", kForm, "name=abc");
  Client slow;
  ASSERT_TRUE(slow.Connect(s.srv->port));
  const auto from = std::chrono::steady_clock::now();
  ASSERT_TRUE(slow.Send(whole.substr(0, whole.size() - 1)));
  ASSERT_TRUE(WaitFor([&] { return s.Fibers() == 1; }));
  Client quick;
  ASSERT_TRUE(quick.Connect(s.srv->port));
  ASSERT_TRUE(quick.Send(whole.substr(0, whole.size() - 1)));
  ASSERT_TRUE(WaitFor(
      [&] { return gcu_atomic_size_load(&s.app.fibers_most) == 2; }));
  ASSERT_TRUE(quick.Send("c"));
  ASSERT_TRUE(quick.ReadUntil([](const std::string & g) {
    return loopback::HasResponses(g, 1);
  }));
  EXPECT_EQ(quick.got.substr(0, 12), "HTTP/1.1 200");
  ASSERT_TRUE(slow.ReadUntil([](const std::string & g) {
    return loopback::HasResponses(g, 1);
  }));
  EXPECT_GE(std::chrono::steady_clock::now() - from,
      std::chrono::milliseconds(300));
  EXPECT_EQ(slow.got.substr(0, 12), "HTTP/1.1 504")
      << "[check: fit-out-of-time]";
  EXPECT_TRUE(WaitFor([&] { return s.Fibers() == 0; }));
}
  NEEDS_FIBERS();

// Several loops, many connections: each fiber runs on its connection's.
TEST(Fit, FibersOnSeveralLoops) {
  Site s;
  s.loops = 4;
  s.config.fibers_max = 1024;
  s.Start();
  EXPECT_EQ(s.app.loop_count, 4u);
  const std::string whole =
      Request("POST /t/form", "one.test", kForm, "name=abc");
  Client many[16];
  for (Client & c : many) {
    ASSERT_TRUE(c.Connect(s.srv->port));
    ASSERT_TRUE(c.Send(whole.substr(0, whole.size() - 1)));
  }
  ASSERT_TRUE(WaitFor([&] { return s.Fibers() == 16; }))
      << "[check: fit-every-loop]";
  for (Client & c : many) {
    ASSERT_TRUE(c.Send("c"));
  }
  for (Client & c : many) {
    ASSERT_TRUE(c.ReadUntil([](const std::string & g) {
      return loopback::HasResponses(g, 1);
    }));
    EXPECT_NE(c.got.find("begun\n"), std::string::npos);
  }
  EXPECT_TRUE(WaitFor([&] { return s.Fibers() == 0; }));
}

  NEEDS_FIBERS();
// A hundred streams of one connection, each parked in its fiber, and all of
// them reset at once: each fiber ends once, and the connection goes on.
TEST(Fit, AStormOfResetsOverFibers) {
  Site s;
  s.config.fibers_max = s.config.fibers_per_client = 100;
  s.Start();
  Client c;
  ASSERT_TRUE(c.Connect(s.srv->port));
  constexpr int kStreams = 100;
  std::string open = h2rig::Preface();
  std::string reset;
  for (int i = 0; i < kStreams; i++) {
    const uint32_t id = static_cast<uint32_t>(2 * i + 1);
    auto fields = h2rig::Post(
        {{"content-type", "application/x-www-form-urlencoded"}}, "/t/form");
    fields[2].second = "one.test"; // :authority
    open += h2rig::Headers(id, fields, false);
    reset += h2rig::MakeFrame(
        GHTTP_H2_RST_STREAM, 0, id, std::string("\0\0\0\x08", 4));
  }
  ASSERT_TRUE(c.Send(open));
  ASSERT_TRUE(WaitFor([&] { return s.Fibers() == kStreams; })) << s.Fibers();
  ASSERT_TRUE(c.Send(reset));
  EXPECT_TRUE(WaitFor([&] { return s.Fibers() == 0; }))
      << "[check: fit-reset-ends-fibers]";
  EXPECT_EQ(gcu_atomic_size_load(&s.app.fibers_most),
      static_cast<size_t>(kStreams));
  EXPECT_EQ(gcu_atomic_size_load(&s.app.refused), 0u);
  EXPECT_EQ(s.srv->Stats().counts.requests_ended[GHSRV_REQUEST_CANCELED],
      static_cast<uint64_t>(kStreams));
}

  NEEDS_FIBERS();
// A fiber lasts as long as its request, and one that cannot be made is a
// request refused, whose place is another's.
TEST(Fit, AFiberIsGivenBack) {
  Site s;
  s.Start();
  const uint16_t port = s.srv->port;
  for (int i = 0; i < 50; i++) {
    ASSERT_EQ(Status(Ask(port, Request("GET /t/page", "one.test"))), 200);
  }
  EXPECT_TRUE(WaitFor([] { return fitrig::fibers_live.load() == 0; }, 2000))
      << fitrig::fibers_live.load() << " [check: fit-fiber-destroyed]";
  fitrig::fibers_refused = 1;
  EXPECT_EQ(Status(Ask(port, Request("GET /t/page", "one.test"))), 503);
  EXPECT_EQ(fitrig::fibers_refused.load(), 0);
  EXPECT_TRUE(WaitFor([&] { return s.Fibers() == 0; }, 2000))
      << "[check: fit-refused-place]";
  EXPECT_EQ(Status(Ask(port, Request("GET /t/page", "one.test"))), 200);
  NEEDS_FIBERS();
}

TEST(Fit, WhatCannotBeStarted) {
  FitApp app;
  FitConfig config{};
  config.fibers_max = 1;
  config.fibers_per_client = 1;
  GHSRV_ServerConfig sc;
  for (const size_t loops : {size_t{0}, size_t{FIT_LOOPS_MAX + 1}}) {
    SCOPED_TRACE(loops);
    ghsrv_server_config_default(&sc);
    ASSERT_EQ(fit_init(&app, &config, &sc), 1);
    // Asked for no log: the server is asked for no report.
    EXPECT_EQ(sc.observe.on_request, nullptr);
    GHSRV_Server * server = nullptr;
    ASSERT_EQ(ghsrv_server_create(&sc, &server), GHSRV_OK);
    EXPECT_EQ(fit_start(&app, server, loops), 0) << "[check: fit-loops]";
    EXPECT_EQ(ghsrv_server_destroy(server, nullptr), GHSRV_OK);
    fit_free(&app);
  }
}

// ---- Stopping -------------------------------------------------------------------

  NEEDS_FIBERS();
// `/ready` says no before anything else changes, and what is under way when the
// stop comes is finished.
TEST(Fit, AStop) {
  Site s;
  s.Start();
  const uint16_t port = s.srv->port;
  EXPECT_EQ(Status(Ask(port, Request("GET /ready", "x"))), 200);
  fit_unready(&s.app);
  const Response ready = Ask(port, Request("GET /ready", "x"));
  EXPECT_EQ(Status(ready), 503) << "[check: fit-ready-in-stop]";
  EXPECT_EQ(ready.body, "stopping\n");
  EXPECT_EQ(Status(Ask(port, Request("GET /alive", "x"))), 200);
  EXPECT_EQ(Status(Ask(port, Request("GET /t/page", "one.test"))), 200);
  const std::string whole =
      Request("POST /t/form", "one.test", kForm, "name=abc");
  Client c;
  ASSERT_TRUE(c.Connect(port));
  ASSERT_TRUE(c.Send(whole.substr(0, whole.size() - 1)));
  ASSERT_TRUE(WaitFor([&] { return s.Fibers() == 1; }));
  std::thread stop([&] { s.Stop(10000); });
  // The rest comes once the listener is gone, which is after the stop began.
  EXPECT_TRUE(WaitFor([&] {
    Client probe;
    return !probe.Connect(port);
  }));
  EXPECT_TRUE(c.Send("c"));
  EXPECT_TRUE(c.ReadToEnd());
  EXPECT_NE(c.got.find("begun\n"), std::string::npos)
      << "[check: fit-stop-finishes]";
  stop.join();
  EXPECT_EQ(s.srv->Stats().counts.timeouts[GHSRV_TIMEOUT_DRAIN], 0u);
}

// The counts are asked for all through a stop, and are served until the loops
  NEEDS_FIBERS();
// have ended: their own server has ended when the stop returns, and nothing it
// reads was written under it.
TEST(Fit, TheCountsEndWithTheStop) {
  Site s;
  s.Start();
  const uint16_t port = s.StatsPort();
  EXPECT_EQ(Status(Ask(port, Request("GET /_stats", "localhost"))), 200);
  std::atomic<bool> done{false};
  std::thread asks([&] {
    while (!done) {
      Client c;
      if (c.Connect(port) && c.Send(Request("GET /_stats", "localhost"))) {
        (void)c.ReadToEnd();
      }
    }
  });
  fit_stop(&s.app, 0);
  s.stopped = true;
  s.srv->stopped = true;
  EXPECT_EQ(s.app.stats, nullptr) << "[check: fit-stats-ended]";
  Client late;
  EXPECT_FALSE(late.Connect(port));
  done = true;
  asks.join();
  fit_stats_stop(&s.app); // nothing is left to end
}

  NEEDS_FIBERS();
// The drain's time is what it was given, and a fiber that is parked through it
// is woken by its end.
TEST(Fit, AStopThatRunsOut) {
  Site s;
  s.Start();
  const std::string whole =
      Request("POST /t/form", "one.test", kForm, "name=abc");
  Client c;
  ASSERT_TRUE(c.Connect(s.srv->port));
  ASSERT_TRUE(c.Send(whole.substr(0, whole.size() - 1)));
  ASSERT_TRUE(WaitFor([&] { return s.Fibers() == 1; }));
  const auto from = std::chrono::steady_clock::now();
  s.Stop(200);
  const auto took = std::chrono::steady_clock::now() - from;
  EXPECT_GE(took, std::chrono::milliseconds(200)) << "[check: fit-drain]";
  EXPECT_LT(took, std::chrono::seconds(8));
  EXPECT_EQ(s.Fibers(), 0u);
  const std::vector<std::string> events = s.Lines("event");
  ASSERT_EQ(events.size(), 2u);
  EXPECT_EQ(events[0], "event kind=stop_begun drain_ms=200");
  EXPECT_EQ(events[1], "event kind=drain_deadline connections=1 requests=1");
}

// ---- The log ----------------------------------------------------------------------

#ifndef _WIN32
// Whoever has the log stops reading it, for good: requests are answered as
// before on every loop, and the server stops.
TEST(Fit, ALogNobodyReadsHoldsNothingUp) {
  NEEDS_FIBERS();
  int ends[2];
  ASSERT_EQ(pipe(ends), 0);
  std::FILE * in = fdopen(ends[1], "w");
  ASSERT_NE(in, nullptr);
  // No room for so much as a line.
  ASSERT_EQ(fcntl(ends[1], F_SETFL, O_NONBLOCK), 0);
  const std::string some(4096, 'x');
  while (write(ends[1], some.data(), some.size()) > 0) {
  }
  while (write(ends[1], some.data(), 1) > 0) {
  }
  ASSERT_EQ(fcntl(ends[1], F_SETFL, 0), 0);
  std::atomic<bool> done{false};
  bool in_time = false;
  std::thread reads([&] {
    in_time = WaitFor([&] { return done.load(); });
    // Whatever waits for the pipe waits no more.
    char all[65536];
    while (read(ends[0], all, sizeof all) > 0) {
    }
  });
  Log * log = log_open(in);
  ASSERT_NE(log, nullptr);
  {
    Site s;
    s.loops = 2;
    s.config.log = s.app.config.log = log;
    s.writer = log;
    s.Start();
    for (int i = 0; i < 50; i++) {
      EXPECT_EQ(Status(Ask(s.srv->port, Request("GET /alive", "x"))), 200);
    }
    s.Stop();
    s.writer = nullptr;
    done = !log_close(log, 100);
  }
  const bool left = done.exchange(true);
  EXPECT_TRUE(left) << "nobody read it: it cannot have been written";
  if (left) {
    EXPECT_EQ(log_close(log, 20000), 1);
  }
  std::fclose(in);
  reads.join();
  close(ends[0]);
  EXPECT_TRUE(in_time) << "[check: fit-log-blocks]";
}
#endif

TEST(Fit, AQuotedValueIsOneWordOfOneLine) {
  EXPECT_EQ(Quoted("plain /a%20b"), " v=\"plain /a%20b\"");
  EXPECT_EQ(Quoted(""), " v=\"\"");
  EXPECT_EQ(Quoted("a\r\nrequest id=9"), " v=\"a\\x0D\\x0Arequest id=9\"")
      << "[check: log-injection]";
  EXPECT_EQ(Quoted("\" status=200 x=\""), " v=\"\\\" status=200 x=\\\"\"")
      << "[check: log-quote]";
  EXPECT_EQ(Quoted("\\\""), " v=\"\\\\\\\"\"");
  EXPECT_EQ(Quoted("\x1b[2J\x7f\x80\xff\x01~ "),
      " v=\"\\x1B[2J\\x7F\\x80\\xFF\\x01~ \"")
      << "[check: log-control]";
}

// A path made to look like the end of one line and the whole of another.
TEST(Fit, ALineIsOneRequest) {
  Site s;
  GHSRV_RequestReport r;
  std::memset(&r, 0, sizeof r);
  r.size = sizeof r;
  r.request_id = 7;
  r.connection_id = 3;
  r.outcome = GHSRV_REQUEST_COMPLETE;
  r.version = GHSRV_VERSION_HTTP2;
  r.method = GHSRV_METHOD_POST;
  r.status = 200;
  r.tls = true;
  r.request_bytes = 11;
  r.response_bytes = 12;
  r.duration_ms = 14;
  r.first_byte_ms = 13;
  std::strcpy(r.listener, "a \"b\"\n");
  std::strcpy(r.label, "/t/form");
  r.has_path = true;
  r.path_truncated = true;
  std::strcpy(r.path, "/x\r\nrequest id=8 connection=3 status=200");
  s.OpenLog();
  fit_log(&s.app, &r);
  EXPECT_EQ(s.Logged(),
  NEEDS_FIBERS();
      "request id=7 connection=3 listener=\"a \\\"b\\\"\\x0A\" client=- "
      "source=direct protocol=HTTP/2 tls=1 method=POST route=\"/t/form\" "
      "status=200 outcome=complete cancel=none timeout=none refusal=none "
      "in=11 out=12 ms=14 first_byte_ms=13 "
      "path=\"/x\\x0D\\x0Arequest id=8 connection=3 status=200\" "
      "path_whole=0\n")
      << "[check: log-unescaped]";
}

// One line for each request, whatever became of it, and nothing in it that the
// client wrote.
TEST(Fit, TheLogOfWhatIsAsked) {
  Site s;
  GHSRV_ListenerConfig listener;
  ghsrv_listener_config_default(&listener);
  listener.net.name = "front";
  s.Start(&listener);
  const uint16_t port = s.srv->port;
  const std::string secret = "SENTINEL";
  const std::string fields = "Cookie: a=" + secret + "\r\nReferer: http://" +
      secret + "\r\nX-" + secret + ": " + secret + "\r\n";
  EXPECT_EQ(Status(Ask(port,
                Request("GET /t/page?q=" + secret, "one.test", fields))),
      200);
  EXPECT_EQ(
      Status(Ask(port, Request("GET /" + secret, secret + ".test", fields))),
      404);
  EXPECT_EQ(Status(Post(port, "name=" + secret)), 200);
  EXPECT_EQ(Status(Ask(port, "GET / HTTP/1.1\r\n" + secret + "\r\n\r\n")),
      400);
  const std::vector<std::string> lines = s.Lines("request");
  const std::string all = s.Logged();
  ASSERT_EQ(lines.size(), 4u) << all << "[check: log-one-each]";
  EXPECT_EQ(all.find(secret), std::string::npos)
      << "[check: log-nothing-of-the-client]" << all;
  EXPECT_NE(lines[0].find(" route=\"/t/page\" "), std::string::npos)
      << "[check: fit-label]";
  EXPECT_NE(lines[0].find(" listener=\"front\" "), std::string::npos);
  EXPECT_NE(lines[1].find(" route=\"\" "), std::string::npos);
  const char * status[] = {"200", "404", "200", "400"};
  const char * outcome[] = {
      "complete", "complete", "complete", "engine_answered"};
  const char * refusal[] = {"none", "none", "none", "malformed"};
  for (int i = 0; i < 4; i++) {
    SCOPED_TRACE(lines[i]);
    EXPECT_EQ(Word(lines[i], "status"), status[i]);
    EXPECT_EQ(Word(lines[i], "outcome"), outcome[i]);
    EXPECT_EQ(Word(lines[i], "refusal"), refusal[i]);
    EXPECT_EQ(Word(lines[i], "client").substr(0, 10), "127.0.0.1:");
    EXPECT_EQ(lines[i].find("path="), std::string::npos)
        << "[check: log-path-unasked]";
  NEEDS_FIBERS();
  }
  EXPECT_EQ(Word(lines[2], "in"), std::to_string(5 + secret.size()));
  const std::vector<std::string> connections = s.Lines("connection");
  ASSERT_EQ(connections.size(), 4u) << "[check: log-connections]";
  for (const std::string & line : connections) {
    EXPECT_EQ(Word(line, "requests"), "1") << line;
    EXPECT_EQ(Word(line, "protocol"), "http1");
  }
}

// The path when it is asked for, never the query.
TEST(Fit, TheLogWithPaths) {
  Site s;
  s.config.log_path = true;
  s.Start();
  EXPECT_EQ(Status(Ask(s.srv->port,
                Request("GET /t/%0d%0a\"x\"?q=SENTINEL", "one.test"))) /
          100,
      4);
  EXPECT_EQ(Status(Ask(s.srv->port,
                Request("GET /t/page%0d%0a?q=SENTINEL", "one.test"))),
      404);
  const std::vector<std::string> lines = s.Lines("request");
  ASSERT_EQ(lines.size(), 2u);
  EXPECT_NE(lines[1].find(" path=\"/t/page%0d%0a\" path_whole=1"),
      std::string::npos)
      << "[check: log-path]" << lines[1];
  EXPECT_EQ(s.Logged().find("SENTINEL"), std::string::npos);
}

// The server's own events, each a line.
TEST(Fit, TheLogOfEvents) {
  Site s;
  const auto line = [&](void (*fill)(GHSRV_Event *)) {
    GHSRV_Event e;
    std::memset(&e, 0, sizeof e);
    e.size = sizeof e;
    std::strcpy(e.listener, "l\n");
    const size_t before = s.Logged().size();
    std::fseek(s.log, 0, SEEK_END);
    s.OpenLog();
    fill(&e);
    fit_log_event(&s.app, &e);
    return s.Logged().substr(before);
  };
  EXPECT_EQ(line([](GHSRV_Event * e) {
    e->kind = GHSRV_EVENT_LISTENER_FAILED;
    e->os_error = 22;
  }), "event kind=listener_failed listener=\"l\\x0A\" os_error=22 delay_ms=0\n");
  EXPECT_EQ(line([](GHSRV_Event * e) {
    e->kind = GHSRV_EVENT_ACCEPT_BACKOFF;
    e->os_error = 24;
    e->delay_ms = 100;
  }), "event kind=accept_backoff listener=\"l\\x0A\" os_error=24 delay_ms=100\n");
  EXPECT_EQ(line([](GHSRV_Event * e) {
    e->kind = GHSRV_EVENT_RELOADED;
    e->reload = GHSRV_RELOAD_TLS;
    e->applied = true;
  }), std::string("event kind=reloaded of=tls applied=1 result=\"") +
          ghsrv_result_string(GHSRV_OK) + "\"\n");
  EXPECT_EQ(line([](GHSRV_Event * e) {
    e->kind = GHSRV_EVENT_INTERNAL_ERROR;
    e->place = GHSRV_PLACE_ACCEPT;
    e->count = 3;
  }), "event kind=internal_error place=accept count=3\n");
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
