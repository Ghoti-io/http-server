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
 * The connection driver and early data: a TLS 1.3 connection over `net`'s
 * scripted peer and a virtual clock, with a `tls` client that resumes a
 * session and is stepped by hand, so that a test stands between the server's
 * flight and the client's Finished for as long as it likes.
 */

#include <gtest/gtest.h>

#include <ghoti.io/http-server/http-server.h>

#include "../../src/driver/driver_internal.h"
#include "../../src/early/gate.h"
#include "../../src/request/request_internal.h"
#include "../../src/server/listener.h"
#include "../counting_allocator.h"
#include "../h2_rig.h"
#include "../tls_loopback.h"

#include <ghoti.io/net/script.h>

#include <functional>
#include <string>
#include <vector>

namespace {

constexpr uint64_t kStart = 1000000;

struct Rig;

// What a protocol hook was given.
struct Hook {
  std::string data;
  std::string early;
  int opened = 0;
  bool takes_early = false;
};

// What the server's anti-replay decision answers.
int accept = 1;

int AcceptAll(void *, const GTLS_EarlyOffer *) {
  return accept;
}

// The server's TLS, which outlives its connections.
struct Endpoint {
  GTLS_AntiReplayFn decide = AcceptAll;
  void * decide_user = nullptr;
  tls_loopback::ServerTls tls;
  const char * alpn[3] = {"h2", "http/1.1", "x-hook"};
  GNIO_TlsEndpoint * ep = nullptr;

  // Client authentication asked for, the client's chain checked and carried
  // in the ticket.
  bool authenticate = false;
  GNIO_TlsRef * trust = nullptr;

  explicit Endpoint(bool client_auth = false) : authenticate(client_auth) {
    tls.Only(0);
    if (authenticate) {
      EXPECT_EQ(gnio_tls_ref_create(nullptr, tls_files::pki().trust,
                    [](void *, void *) {}, nullptr, &trust),
          GNIO_OK);
      tls.config.client_auth = GTLS_CLIENT_AUTH_REQUEST;
      tls.settings.trust = trust;
    }
    tls.config.max_early_data = 16384;
    tls.config.anti_replay = [](void * u, const GTLS_EarlyOffer * offer) {
      Endpoint * self = static_cast<Endpoint *>(u);
      return self->decide(self->decide_user, offer);
    };
    tls.config.anti_replay_user = this;
    tls.settings.alpn = alpn;
    tls.settings.alpn_count = 3;
    GNIO_TlsEndpointConfig ec{};
    ec.role = GTLS_ROLE_SERVER;
    ec.settings = &tls.settings;
    EXPECT_EQ(gnio_tls_endpoint_create(&ec, &ep), GNIO_OK);
    GTLS_TicketKey key{};
    memset(&key, 7, sizeof key);
    key.not_before = Unix() - 10;
    key.not_after = Unix() + 3600;
    EXPECT_EQ(gnio_tls_endpoint_rotate_ticket_key(ep, &key, Unix()), GNIO_OK);
  }
  ~Endpoint() {
    size_t out = 0;
    EXPECT_EQ(gnio_tls_endpoint_destroy(ep, &out), GNIO_OK) << out;
    if (trust != nullptr) {
      (void)gnio_tls_ref_release(trust);
    }
  }
  static int64_t Unix() {
    return static_cast<int64_t>(std::time(nullptr));
  }
};

// The client, in memory: what it sends goes to the script, what the server
// wrote is fed to it.
struct Client {
  GTLS_ContextConfig config;
  GTLS_Context * context = nullptr;
  GTLS_Conn * conn = nullptr;
  std::string alpn;
  const char * offer[1];
  std::string got;
  size_t taken = 0;

  Client(const std::string & protocol, const GTLS_Session * session,
      bool certificate = false)
      : alpn(protocol) {
    gtls_context_config_default(&config);
    config.role = GTLS_ROLE_CLIENT;
    config.trust = tls_files::pki().trust;
    config.max_early_data = 16384;
    if (certificate) {
      tls_files::Pki & p = tls_files::pki();
      config.chain = p.client.chain;
      config.chain_lens = p.client.lens;
      config.chain_count = 1;
      config.key = p.client.key;
    }
    offer[0] = alpn.c_str();
    config.alpn = offer;
    config.alpn_count = 1;
    EXPECT_EQ(gtls_context_new(nullptr, &config, &context), GTLS_OK);
    EXPECT_EQ(gtls_conn_new(context, "toy.test", 8, &conn), GTLS_OK);
    if (session != nullptr) {
      EXPECT_EQ(
          gtls_conn_set_session(conn, session, Endpoint::Unix()), GTLS_OK);
    }
    EXPECT_EQ(gtls_conn_start(conn), GTLS_OK);
  }
  ~Client() {
    gtls_conn_free(conn);
    gtls_context_free(context);
  }
  void Early(const std::string & bytes) {
    size_t n = 0;
    ASSERT_EQ(gtls_conn_write_early(conn, bytes.data(), bytes.size(), &n),
        GTLS_OK);
    ASSERT_EQ(n, bytes.size());
  }
  void Write(const std::string & bytes) {
    size_t n = 0;
    ASSERT_EQ(
        gtls_conn_write(conn, bytes.data(), bytes.size(), &n), GTLS_OK);
    ASSERT_EQ(n, bytes.size());
  }
};

// One connection: a driver over a scripted peer.
struct Rig {
  Endpoint & ep;
  GNIO_VirtualClock * vc = nullptr;
  GCU_Loop * loop = nullptr;
  GNIO_Script * script = nullptr;
  GNIO_Conn * conn = nullptr;
  GHSRV_Driver * d = nullptr;
  GHSRV_Limits limits;
  GHSRV_Timeouts timeouts;
  GNIO_Limits net_limits;
  GHSRV_ListenerRecord listener{};
  uint16_t ports[1] = {443};
  GHSRV_ProtocolHook hooks[1];
  Hook hook;
  std::vector<GHSRV_Request *> got;
  std::function<void(GHSRV_Request *)> on_request;
  std::vector<std::string> events; // open, early, data, in that order
  GCU_Atomic_Size live;
  GCU_Atomic_Size internal;
  GCU_Atomic_Size deferred;
  GCU_Atomic_Size run;
  GCU_Atomic_Size refused;
  GCU_Atomic_Size accepted;
  GCU_Atomic_Size rejected;
  uint64_t drain_at = 0;
  GNIO_EndReason end_reason = GNIO_END_OPEN;
  GNIO_ConnHandler wrapped{};
  const GHSRV_Allocator * allocator = nullptr; // the driver's; NULL default

  explicit Rig(Endpoint & e) : ep(e) {
    ghsrv_limits_default(&limits);
    ghsrv_timeouts_default(&timeouts);
    gnio_limits_default(&net_limits);
    gcu_atomic_size_init(&live, 0);
    gcu_atomic_size_init(&internal, 0);
    gcu_atomic_size_init(&deferred, 0);
    gcu_atomic_size_init(&run, 0);
    gcu_atomic_size_init(&refused, 0);
    gcu_atomic_size_init(&accepted, 0);
    gcu_atomic_size_init(&rejected, 0);
    hooks[0] = {"x-hook", AcceptHook, this};
    listener.protocols = GHSRV_PROTOCOL_HTTP1 | GHSRV_PROTOCOL_HTTP2;
    listener.hooks = hooks;
    listener.hook_count = 1;
    listener.ports = ports;
    listener.port_count = 1;
    listener.tls = 1;
    EXPECT_EQ(gnio_virtual_clock_create(
                  nullptr, kStart, Endpoint::Unix(), &vc),
        GNIO_OK);
    EXPECT_EQ(gcu_loop_create(&loop, nullptr), GCU_LOOP_OK);
    EXPECT_EQ(gnio_script_create(nullptr, vc, GNIO_SCRIPT_UNLIMITED, &script),
        GNIO_OK);
  }

  static GNIO_Result AcceptHook(void * ctx, const GNIO_ConnInfo *,
      GNIO_ConnHandler * out, void ** out_ctx) {
    Rig * self = static_cast<Rig *>(ctx);
    GNIO_ConnHandler h{};
    h.on_open = [](GNIO_Conn *, void * x) {
      static_cast<Hook *>(x)->opened++;
    };
    h.on_data = [](GNIO_Conn *, void * x, const uint8_t * p, size_t n) {
      static_cast<Hook *>(x)->data.append(reinterpret_cast<const char *>(p), n);
    };
    if (self->hook.takes_early) {
      h.on_early_data = [](GNIO_Conn *, void * x, const uint8_t * p,
                            size_t n) {
        static_cast<Hook *>(x)->early.append(
            reinterpret_cast<const char *>(p), n);
      };
    }
    *out = h;
    *out_ctx = &self->hook;
    return GNIO_OK;
  }

  void Start() {
    GHSRV_DriverConfig c{};
    c.limits = &limits;
    c.timeouts = &timeouts;
    c.loop = loop;
    c.clock = gnio_virtual_clock_clock(vc);
    c.handler = [](GHSRV_Request * r, void * u) {
      Rig * self = static_cast<Rig *>(u);
      self->got.push_back(r);
      if (self->on_request) {
        self->on_request(r);
      }
    };
    c.handler_user = this;
    c.listener = &listener;
    c.allocator = allocator;
    c.early_classify = [](void *, const GHSRV_RequestHead * head) {
      return std::string(head->target, head->target_len).rfind("/safe", 0) == 0
          ? GHSRV_EARLY_SAFE
          : GHSRV_EARLY_DEFER;
    };
    c.hooks.drain_deadline = [](void * u) {
      return static_cast<Rig *>(u)->drain_at;
    };
    c.hooks.user = this;
    c.hooks.requests_live = &live;
    c.hooks.internal_errors = &internal;
    c.hooks.early_deferred = &deferred;
    c.hooks.early_run = &run;
    c.hooks.early_refused = &refused;
    c.hooks.early_accepted = &accepted;
    c.hooks.early_rejected = &rejected;
    const GHSRV_Result made = ghsrv_driver_create(&c, &wrapped, &d);
    if (made == GHSRV_ERR_OOM && allocator != nullptr) {
      return;
    }
    ASSERT_EQ(made, GHSRV_OK);
    static const GNIO_ConnHandler t = Trampoline();
    ASSERT_EQ(gnio_conn_create(nullptr, &net_limits,
                  gnio_script_transport(script), gnio_virtual_clock_clock(vc),
                  &t, this, &conn),
        GNIO_OK);
    GNIO_TlsStart st{};
    ASSERT_EQ(gnio_conn_start_tls(conn, ep.ep, &st), GNIO_OK);
  }

  // Each callback passed on to the driver, and the order of three noted.
  static GNIO_ConnHandler Trampoline() {
    GNIO_ConnHandler h{};
    h.on_open = [](GNIO_Conn * c, void * x) {
      Rig * r = static_cast<Rig *>(x);
      r->events.push_back("open");
      r->wrapped.on_open(c, r->d);
    };
    h.on_data = [](GNIO_Conn * c, void * x, const uint8_t * p, size_t n) {
      Rig * r = static_cast<Rig *>(x);
      r->events.push_back("data");
      r->wrapped.on_data(c, r->d, p, n);
    };
    h.on_early_data = [](GNIO_Conn * c, void * x, const uint8_t * p,
                          size_t n) {
      Rig * r = static_cast<Rig *>(x);
      r->events.push_back("early");
      if (r->wrapped.on_early_data != nullptr) {
        r->wrapped.on_early_data(c, r->d, p, n);
      } else {
        // As `net` does without the member: with the ordinary bytes.
        r->wrapped.on_data(c, r->d, p, n);
      }
    };
    h.on_read_eof = [](GNIO_Conn * c, void * x) {
      Rig * r = static_cast<Rig *>(x);
      r->wrapped.on_read_eof(c, r->d);
    };
    h.on_hangup = [](GNIO_Conn * c, void * x, size_t held) {
      Rig * r = static_cast<Rig *>(x);
      r->wrapped.on_hangup(c, r->d, held);
    };
    h.on_drain = [](GNIO_Conn * c, void * x) {
      Rig * r = static_cast<Rig *>(x);
      r->wrapped.on_drain(c, r->d);
    };
    h.on_end = [](GNIO_Conn * c, void * x, GNIO_EndReason why) {
      Rig * r = static_cast<Rig *>(x);
      r->end_reason = why;
      r->wrapped.on_end(c, r->d, why);
      r->d = nullptr;
    };
    h.on_timeout = [](GNIO_Conn * c, void * x, GNIO_Timeout which) {
      Rig * r = static_cast<Rig *>(x);
      r->wrapped.on_timeout(c, r->d, which);
    };
    return h;
  }

  ~Rig() {
    if (conn != nullptr) {
      gnio_conn_destroy(conn);
    }
    Spin();
    for (GHSRV_Request * r : got) {
      ghsrv_request_release(r);
    }
    Spin();
    EXPECT_EQ(gcu_atomic_size_load(&live), 0u);
    gnio_script_destroy(script);
    gcu_loop_destroy(loop);
    gnio_virtual_clock_destroy(vc);
  }

  void Spin() {
    for (int i = 0; i < 1000 && gcu_loop_pending(loop) > 0; i++) {
      gcu_loop_run_once(loop, 0);
    }
  }
  void Run() {
    ASSERT_EQ(gnio_script_run(script, conn), GNIO_OK);
    Spin();
  }
  uint64_t Now() {
    return gnio_clock_monotonic_ms(gnio_virtual_clock_clock(vc));
  }
  // Time passes, and what it wakes runs.
  void Pass(uint64_t ms) {
    ASSERT_EQ(gnio_script_advance(script, ms), GNIO_OK);
    Run();
  }
  bool Ended() {
    return end_reason != GNIO_END_OPEN;
  }
  uint64_t Ticks() {
    return d == nullptr ? 0 : d->ticks;
  }

  // What the client has queued, to the server, which runs.
  void Send(Client & c) {
    const unsigned char * out = nullptr;
    size_t len = 0;
    ASSERT_EQ(gtls_conn_stream_output(c.conn, &out, &len), GTLS_OK);
    if (len > 0) {
      ASSERT_EQ(gnio_script_send(script, out, len), GNIO_OK);
      ASSERT_EQ(gtls_conn_stream_consume(c.conn, len), GTLS_OK);
    }
    Run();
  }
  // What the server has written, to the client.
  bool Take(Client & c) {
    size_t n = 0;
    const uint8_t * p = gnio_script_received(script, &n);
    bool moved = false;
    while (c.taken < n) {
      size_t used = 0;
      (void)gtls_conn_stream_feed(
          c.conn, p + c.taken, n - c.taken, Endpoint::Unix(), &used);
      for (;;) {
        char buf[16384];
        size_t got_n = 0;
        if (gtls_conn_read(c.conn, buf, sizeof buf, &got_n) != GTLS_OK ||
            got_n == 0) {
          break;
        }
        c.got.append(buf, got_n);
      }
      if (used == 0) {
        break;
      }
      c.taken += used;
      moved = true;
    }
    return moved;
  }
  // Until neither side has more for the other.
  void Exchange(Client & c) {
    for (int i = 0; i < 100; i++) {
      const bool took = Take(c);
      const unsigned char * out = nullptr;
      size_t len = 0;
      (void)gtls_conn_stream_output(c.conn, &out, &len);
      if (!took && len == 0) {
        return;
      }
      Send(c);
    }
    ADD_FAILURE() << "the exchange did not settle";
  }
};

bool Has(const std::string & s, const std::string & part) {
  return s.find(part) != std::string::npos;
}

std::string Request(const std::string & path, const std::string & extra = "") {
  return "GET " + path + " HTTP/1.1\r\nHost: toy.test\r\n" + extra + "\r\n";
}

// A session that carries an early data allowance, from a first connection.
GTLS_Session * SessionFor(Endpoint & e, const std::string & protocol) {
  Rig rig(e);
  rig.hook.takes_early = true;
  rig.Start();
  Client c(protocol, nullptr, e.authenticate);
  rig.Send(c);
  rig.Exchange(c);
  EXPECT_TRUE(gtls_conn_is_connected(c.conn));
  GTLS_Session * s = nullptr;
  EXPECT_GT(gtls_conn_session_count(c.conn), 0u);
  EXPECT_EQ(gtls_conn_session(c.conn, 0, &s), GTLS_OK);
  return s;
}

struct Fixture {
  Endpoint ep;
  GTLS_Session * session;
  explicit Fixture(const std::string & protocol = "http/1.1")
      : session(SessionFor(ep, protocol)) {}
  ~Fixture() {
    gtls_session_free(session);
  }
};

void Answer(GHSRV_Request * r) {
  GHSRV_ResponseHead head{};
  head.status = 200;
  EXPECT_EQ(ghsrv_request_respond(r, &head, 1, nullptr), GHSRV_OK);
}

size_t Count(GCU_Atomic_Size & a) {
  return gcu_atomic_size_load(&a);
}

// ---- The window ----------------------------------------------------------

// A safe handler runs while the client's Finished is still to come, and its
// response goes once it has.
TEST(EarlyDriver, ASafeRequestRunsInTheWindowAndItsResponseWaits) {
  Fixture f;
  Rig rig(f.ep);
  rig.on_request = Answer;
  rig.Start();
  Client c("http/1.1", f.session);
  c.Early(Request("/safe"));
  rig.Send(c);
  ASSERT_EQ(rig.events, (std::vector<std::string>{"early"}));
  ASSERT_EQ(rig.got.size(), 1u) << "[check: early-driver-runs]";
  EXPECT_EQ(rig.got[0]->early, GHSRV_EARLY_BEFORE_HANDSHAKE);
  EXPECT_EQ(Count(rig.internal), 0u);
  ASSERT_NE(rig.d, nullptr);
  size_t queued = 0;
  (void)ghsrv_session_output(rig.d->session, &queued);
  EXPECT_GT(queued, 0u);
  rig.Exchange(c);
  EXPECT_TRUE(Has(c.got, "200 OK"));
  EXPECT_EQ(Count(rig.run), 1u);
  EXPECT_EQ(Count(rig.accepted), 1u) << "[check: early-driver-accepted]";
  EXPECT_EQ(Count(rig.rejected), 0u);
}

// An offer accepted and used for nothing is counted when the handshake
// completes: there was no first octet to count it by.
TEST(EarlyDriver, AnAcceptedOfferThatSentNothingIsCountedAtCompletion) {
  Fixture f;
  Rig rig(f.ep);
  rig.on_request = Answer;
  rig.Start();
  Client c("http/1.1", f.session);
  c.Early("");
  rig.Send(c);
  rig.Exchange(c);
  c.Write(Request("/safe"));
  rig.Exchange(c);
  EXPECT_TRUE(Has(c.got, "200 OK"));
  EXPECT_EQ(Count(rig.accepted), 1u) << "[check: early-driver-accepted-empty]";
  EXPECT_EQ(Count(rig.rejected), 0u);
  ASSERT_EQ(rig.got.size(), 1u);
  EXPECT_EQ(rig.got[0]->early, GHSRV_EARLY_NONE);
}

// An offer refused is counted as such, nothing of it is delivered, and the
// request the client sends again is an ordinary one.
TEST(EarlyDriver, ARejectedOfferIsCountedAndNothingIsEarly) {
  Fixture f;
  accept = 0;
  Rig rig(f.ep);
  rig.on_request = Answer;
  rig.Start();
  Client c("http/1.1", f.session);
  c.Early(Request("/pay"));
  rig.Send(c);
  rig.Exchange(c);
  accept = 1;
  EXPECT_TRUE(rig.got.empty());
  EXPECT_EQ(Count(rig.rejected), 1u) << "[check: early-driver-rejected]";
  EXPECT_EQ(Count(rig.accepted), 0u);
  c.Write(Request("/pay"));
  rig.Exchange(c);
  ASSERT_EQ(rig.got.size(), 1u);
  EXPECT_EQ(rig.got[0]->early, GHSRV_EARLY_NONE);
}

TEST(EarlyDriver, AnUnsafeRequestIsHandedOverAtTheHandshakesEnd) {
  Fixture f;
  Rig rig(f.ep);
  rig.on_request = Answer;
  rig.Start();
  Client c("http/1.1", f.session);
  c.Early(Request("/pay"));
  rig.Send(c);
  EXPECT_TRUE(rig.got.empty()) << "[check: early-driver-held]";
  EXPECT_EQ(Count(rig.deferred), 1u);
  rig.Exchange(c);
  ASSERT_EQ(rig.got.size(), 1u) << "[check: early-driver-released]";
  EXPECT_EQ(rig.got[0]->early, GHSRV_EARLY_DEFERRED);
  EXPECT_TRUE(Has(c.got, "200 OK"));
  EXPECT_EQ(Count(rig.internal), 0u);
  // And what follows on the connection is not early.
  c.Write(Request("/pay"));
  rig.Exchange(c);
  ASSERT_EQ(rig.got.size(), 2u);
  EXPECT_EQ(rig.got[1]->early, GHSRV_EARLY_NONE);
}

// The request reads the record of the whole handshake.
TEST(EarlyDriver, TheTlsRecordIsMadeAgainAtTheHandshakesEnd) {
  Fixture f;
  Rig rig(f.ep);
  rig.on_request = Answer;
  rig.Start();
  Client c("http/1.1", f.session);
  c.Early(Request("/safe") + Request("/pay"));
  rig.Send(c);
  rig.Exchange(c);
  ASSERT_EQ(rig.got.size(), 2u);
  const GHSRV_TlsInfo * before = ghsrv_request_tls(rig.got[0]);
  const GHSRV_TlsInfo * after = ghsrv_request_tls(rig.got[1]);
  ASSERT_NE(before, nullptr);
  ASSERT_NE(after, nullptr);
  EXPECT_NE(before, after) << "[check: early-driver-record]";
  EXPECT_EQ(after->version, 0x0304);
  EXPECT_EQ(before->suite, after->suite);
}

// Neither a head timer nor the idle timer counts the handshake, and both run
// on from where they were once it is done.
TEST(EarlyDriver, TheSessionsClockStandsStillInTheWindow) {
  Fixture f;
  Rig rig(f.ep);
  rig.timeouts.h1_head_ms = 2000;
  rig.timeouts.h1_idle_ms = 3000;
  rig.on_request = Answer;
  rig.Start();
  Client c("http/1.1", f.session);
  const std::string request = Request("/safe");
  c.Early(request.substr(0, 10));
  rig.Send(c);
  rig.Pass(5000);
  EXPECT_EQ(rig.Ticks(), 0u) << "[check: early-output-ticks]";
  rig.Exchange(c);
  rig.Pass(1000);
  c.Write(request.substr(10));
  rig.Exchange(c);
  ASSERT_EQ(rig.got.size(), 1u) << "[check: early-clock-frozen]";
  EXPECT_TRUE(Has(c.got, "200 OK")) << c.got;
  EXPECT_FALSE(rig.Ended());
  // The idle timer is measured on the real clock from here.
  const uint64_t ticks = rig.Ticks();
  rig.Pass(2900);
  EXPECT_EQ(rig.Ticks(), ticks) << "[check: early-clock-deadline]";
  EXPECT_FALSE(rig.Ended());
  rig.Pass(200);
  rig.Exchange(c);
  EXPECT_GT(rig.Ticks(), ticks);
}

// A head begun before the handshake has what was left of its time after it.
TEST(EarlyDriver, ATimerRunsOnAfterTheWindow) {
  Fixture f;
  Rig rig(f.ep);
  rig.timeouts.h1_head_ms = 2000;
  rig.Start();
  Client c("http/1.1", f.session);
  c.Early("GET /safe HTTP/1.1\r\nHo");
  rig.Send(c);
  rig.Pass(5000);
  rig.Exchange(c);
  rig.Pass(1900);
  rig.Exchange(c);
  EXPECT_FALSE(Has(c.got, " 408 "));
  rig.Pass(200);
  rig.Exchange(c);
  EXPECT_TRUE(Has(c.got, " 408 ")) << "[check: early-clock-runs-on]";
}

// A handshake that fails hands nothing over.
TEST(EarlyDriver, AFailedHandshakeDispatchesNothingHeld) {
  Fixture f;
  Rig rig(f.ep);
  rig.Start();
  Client c("http/1.1", f.session);
  c.Early(Request("/pay"));
  rig.Send(c);
  ASSERT_EQ(Count(rig.deferred), 1u);
  const std::string garbage("\x17\x03\x03\x00\x20", 5);
  const std::string junk = garbage + std::string(32, 'z');
  ASSERT_EQ(gnio_script_send(rig.script,
                reinterpret_cast<const uint8_t *>(junk.data()), junk.size()),
      GNIO_OK);
  rig.Run();
  EXPECT_TRUE(rig.Ended());
  EXPECT_TRUE(rig.got.empty());
}

// ---- The server's stop ----------------------------------------------------

// A stop in the window, before or after the session is made, is not lost, and
// its deadline is the server's.
TEST(EarlyDriver, AStopInTheWindowClosesAfterTheAnswer) {
  Fixture f;
  for (bool before_data : {false, true}) {
    Rig rig(f.ep);
    rig.on_request = Answer;
    rig.Start();
    Client c("http/1.1", f.session);
    c.Early(Request("/pay"));
    rig.drain_at = rig.Now() + 30000;
    if (before_data) {
      rig.wrapped.on_stop(rig.conn, rig.d);
    }
    rig.Send(c);
    if (!before_data) {
      rig.wrapped.on_stop(rig.conn, rig.d);
    }
    rig.Exchange(c);
    EXPECT_TRUE(Has(c.got, "Connection: close"))
        << before_data << c.got << " [check: early-stop-in-window]";
  }
}

TEST(EarlyDriver, TheDrainDeadlineIsKeptAcrossTheWindow) {
  Fixture f;
  Rig rig(f.ep);
  rig.Start(); // the handler never answers
  Client c("http/1.1", f.session);
  c.Early(Request("/safe"));
  rig.Send(c);
  rig.drain_at = rig.Now() + 8000;
  rig.wrapped.on_stop(rig.conn, rig.d);
  rig.Pass(5000);
  rig.Exchange(c);
  rig.Pass(2900);
  EXPECT_FALSE(rig.Ended());
  rig.Pass(200);
  rig.Exchange(c);
  rig.Pass(100);
  EXPECT_TRUE(rig.Ended()) << "[check: early-stop-deadline]";
}

// ---- After on_open, and hooks ---------------------------------------------

// Paused during the handshake, the early bytes arrive after `on_open`, and are
// early still.
TEST(EarlyDriver, EarlyDataHeldByAPauseIsStillEarly) {
  Fixture f;
  Rig rig(f.ep);
  rig.on_request = Answer;
  rig.Start();
  ASSERT_EQ(gnio_conn_pause_read(rig.conn), GNIO_OK);
  Client c("http/1.1", f.session);
  c.Early(Request("/pay"));
  rig.Send(c);
  rig.Exchange(c);
  ASSERT_GE(rig.events.size(), 2u);
  ASSERT_EQ(rig.events[0], "open");
  ASSERT_EQ(rig.events[1], "early");
  ASSERT_EQ(rig.got.size(), 1u);
  EXPECT_EQ(rig.got[0]->early, GHSRV_EARLY_DEFERRED)
      << "[check: early-late-marked]";
  EXPECT_TRUE(Has(c.got, "200 OK"));
}

// A protocol hook is never given early bytes as ordinary ones.
TEST(EarlyDriver, AHookWithoutTheMemberIsClosedRatherThanGivenEarlyBytes) {
  Fixture f("x-hook");
  for (bool paused : {false, true}) {
    Rig rig(f.ep);
    rig.Start();
    if (paused) {
      ASSERT_EQ(gnio_conn_pause_read(rig.conn), GNIO_OK);
    }
    Client c("x-hook", f.session);
    c.Early("hello");
    rig.Send(c);
    if (paused) {
      rig.Exchange(c);
      // The hook is open, and reading resumes.
      ASSERT_EQ(rig.hook.opened, 1);
      ASSERT_EQ(gnio_conn_resume_read(rig.conn), GNIO_OK);
      rig.Run();
    }
    EXPECT_TRUE(rig.Ended()) << paused << " [check: early-hook-no-http]";
    EXPECT_EQ(rig.hook.data, "") << paused << " [check: early-hook-unmarked]";
    EXPECT_TRUE(rig.got.empty()) << paused;
  }
}

TEST(EarlyDriver, AHookWithTheMemberIsGivenThem) {
  Fixture f("x-hook");
  Rig rig(f.ep);
  rig.hook.takes_early = true;
  rig.Start();
  ASSERT_EQ(gnio_conn_pause_read(rig.conn), GNIO_OK);
  Client c("x-hook", f.session);
  c.Early("hello");
  rig.Send(c);
  rig.Exchange(c);
  ASSERT_EQ(rig.hook.opened, 1);
  ASSERT_EQ(gnio_conn_resume_read(rig.conn), GNIO_OK);
  rig.Run();
  EXPECT_EQ(rig.hook.early, "hello") << "[check: early-hook-forwarded]";
  EXPECT_EQ(rig.hook.data, "");
}

// ---- HTTP/2 ----------------------------------------------------------------

TEST(EarlyDriver, AnH2ConnectionBeginsInTheWindow) {
  Fixture f("h2");
  Rig rig(f.ep);
  rig.on_request = Answer;
  rig.Start();
  Client c("h2", f.session);
  h2rig::Fields safe = h2rig::Get({}, "/safe");
  safe[1].second = "https";
  safe[2].second = "toy.test";
  h2rig::Fields pay = safe;
  pay[3].second = "/pay";
  c.Early(h2rig::Preface() + h2rig::Headers(1, safe) + h2rig::Headers(3, pay));
  rig.Send(c);
  ASSERT_EQ(rig.got.size(), 1u) << "[check: early-driver-h2-runs]";
  rig.Exchange(c);
  ASSERT_EQ(rig.got.size(), 2u);
  h2rig::Reader reader;
  reader.Add(c.got);
  EXPECT_FALSE(reader.Sections(1).empty());
  EXPECT_FALSE(reader.Sections(3).empty());
  EXPECT_EQ(Count(rig.internal), 0u);
}

// ---- Combinations ----------------------------------------------------------

// The identity a ticket carries is the early request's.
TEST(EarlyDriver, AResumedClientIdentityIsOnAnEarlyRequest) {
  Endpoint ep(true);
  GTLS_Session * session = SessionFor(ep, "http/1.1");
  Rig rig(ep);
  rig.Start();
  Client c("http/1.1", session, true);
  c.Early(Request("/safe"));
  rig.Send(c);
  ASSERT_EQ(rig.got.size(), 1u);
  const GHSRV_TlsInfo * info = ghsrv_request_tls(rig.got[0]);
  ASSERT_NE(info, nullptr) << "[check: early-driver-identity]";
  EXPECT_EQ(info->client_auth, GTLS_CLIENT_AUTH_AUTHENTICATED);
  EXPECT_EQ(info->client_chain.resumed, 1);
  EXPECT_GE(info->client_chain.count, 1u);
  Answer(rig.got[0]);
  rig.Exchange(c);
  gtls_session_free(session);
}

// A name the certificate does not cover is refused before anything is asked of
// the application, early or not.
TEST(EarlyDriver, AnEarlyRequestForAnotherNameIs421) {
  Fixture f;
  Rig rig(f.ep);
  rig.Start();
  Client c("http/1.1", f.session);
  c.Early("GET /safe HTTP/1.1\r\nHost: rsa.test\r\n\r\n");
  rig.Send(c);
  rig.Exchange(c);
  EXPECT_TRUE(rig.got.empty()) << "[check: early-driver-misdirected]";
  EXPECT_TRUE(Has(c.got, " 421 ")) << c.got;
  EXPECT_EQ(Count(rig.run), 0u);
}

// The first flight of a connection, sent to a second server that has taken
// nothing: only what is safe runs, and the connection ends unfinished.
TEST(EarlyDriver, AReplayedFlightRunsOnlyWhatIsSafe) {
  Fixture f;
  std::string flight;
  {
    Rig rig(f.ep);
    rig.on_request = Answer;
    rig.Start();
    Client c("http/1.1", f.session);
    c.Early(Request("/safe") + Request("/pay"));
    const unsigned char * out = nullptr;
    size_t len = 0;
    ASSERT_EQ(gtls_conn_stream_output(c.conn, &out, &len), GTLS_OK);
    flight.assign(reinterpret_cast<const char *>(out), len);
    rig.Send(c);
    rig.Exchange(c);
    ASSERT_EQ(rig.got.size(), 2u);
  }
  Rig replayed(f.ep);
  replayed.on_request = Answer;
  replayed.Start();
  ASSERT_EQ(gnio_script_send(replayed.script,
                reinterpret_cast<const uint8_t *>(flight.data()),
                flight.size()),
      GNIO_OK);
  replayed.Run();
  ASSERT_EQ(replayed.got.size(), 1u) << "[check: early-replay-safe-only]";
  EXPECT_EQ(replayed.got[0]->early, GHSRV_EARLY_BEFORE_HANDSHAKE);
  // Whoever replays it cannot finish the handshake, and its time runs out.
  replayed.Pass(600000);
  EXPECT_TRUE(replayed.Ended());
  EXPECT_EQ(replayed.got.size(), 1u);
}

// A loaded server refuses early data whole, and serves the request sent again.
TEST(EarlyDriver, APressedServerRefusesAndTheResendIsServed) {
  Fixture f;
  GCU_Atomic_Size pressure;
  gcu_atomic_size_init(&pressure, 0);
  GHSRV_EarlyGate gate{};
  gate.pressed = [](void *) { return 1; };
  gate.pressure = &pressure;
  const GTLS_AntiReplayFn keep = f.ep.decide;
  f.ep.decide = ghsrv_early_gate;
  f.ep.decide_user = &gate;
  Rig rig(f.ep);
  rig.on_request = Answer;
  rig.Start();
  Client c("http/1.1", f.session);
  c.Early(Request("/safe"));
  rig.Send(c);
  rig.Exchange(c);
  f.ep.decide = keep;
  EXPECT_TRUE(rig.got.empty()) << "[check: early-pressed-refused]";
  EXPECT_EQ(Count(pressure), 1u);
  EXPECT_EQ(Count(rig.rejected), 1u);
  c.Write(Request("/safe"));
  rig.Exchange(c);
  EXPECT_EQ(rig.got.size(), 1u);
}

// A client that sends its whole allowance and then nothing holds no more
// than that, until the handshake's time runs out.
TEST(EarlyDriver, AStalledClientHoldsItsEarlyDataUntilTheHandshakeTimesOut) {
  Fixture f;
  counting_allocator::Counting memory;
  {
    Rig rig(f.ep);
    rig.allocator = &memory.allocator;
    rig.Start();
    Client c("http/1.1", f.session);
    c.Early("POST /safe HTTP/1.1\r\nHost: toy.test\r\n"
            "Content-Length: 100000\r\n\r\n" +
        std::string(16000, 'x'));
    rig.Send(c);
    ASSERT_EQ(rig.got.size(), 1u);
    // The content once, the request and the session's own.
    EXPECT_LT(memory.peak.load(), 128u << 10);
    // The client says no more, and the server writes nothing to it.
    rig.Pass(600000);
    EXPECT_TRUE(rig.Ended());
    EXPECT_EQ(Count(rig.accepted), 1u)
        << "[check: early-stalled-counted]";
  }
  EXPECT_EQ(memory.in_use.load(), 0u);
}

// ---- Allocation failure ----------------------------------------------------

// Whatever allocation of a connection with early data fails, its requests are
// served whole, or refused, or the connection ends: none is dropped quietly,
// and none reads the record of a handshake that had not completed.
TEST(EarlyDriver, EveryAllocationRefusedInTurnIsSeen) {
  Fixture f;
  size_t clean = 0;
  for (long n = 0; clean == 0 && n < 4000; n++) {
    counting_allocator::Counting memory;
    memory.fail_at = n;
    {
      Rig rig(f.ep);
      rig.allocator = &memory.allocator;
      // A response the handler itself could not make is one it was told of.
      int told = 0;
      rig.on_request = [&told](GHSRV_Request * r) {
        GHSRV_ResponseHead head{};
        head.status = 200;
        told += ghsrv_request_respond(r, &head, 1, nullptr) != GHSRV_OK;
      };
      rig.Start();
      if (rig.d == nullptr) {
        continue;
      }
      Client c("http/1.1", f.session);
      c.Early(Request("/safe") + Request("/pay"));
      rig.Send(c);
      rig.Exchange(c);
      const size_t first = c.got.find("200 OK");
      const bool both = first != std::string::npos &&
          c.got.find("200 OK", first + 1) != std::string::npos;
      EXPECT_TRUE(rig.Ended() || both || told > 0 || Has(c.got, " 503 ") ||
          Has(c.got, "Connection: close"))
          << n << " " << c.got << " [check: early-driver-oom-input]";
      if (!rig.Ended() && rig.got.size() == 2) {
        const GHSRV_TlsInfo * before = ghsrv_request_tls(rig.got[0]);
        const GHSRV_TlsInfo * after = ghsrv_request_tls(rig.got[1]);
        EXPECT_TRUE(before != nullptr && after != nullptr && before != after)
            << n << " [check: early-driver-oom-record]";
      }
      // Still set: the run made no such allocation.
      if (memory.fail_at.load() >= 0) {
        clean = static_cast<size_t>(n);
      }
    }
    EXPECT_EQ(memory.in_use.load(), 0u) << n;
  }
  EXPECT_GT(clean, 5u) << "the sweep did not reach the end";
}

// Every request held for the handshake reads its whole record.
TEST(EarlyDriver, EveryHeldRequestReadsTheHandshakesRecord) {
  Fixture f("h2");
  Rig rig(f.ep);
  rig.Start();
  Client c("h2", f.session);
  h2rig::Fields safe = h2rig::Get({}, "/safe");
  safe[1].second = "https";
  safe[2].second = "toy.test";
  h2rig::Fields pay = safe;
  pay[3].second = "/pay";
  c.Early(h2rig::Preface() + h2rig::Headers(1, safe) +
      h2rig::Headers(3, pay) + h2rig::Headers(5, pay));
  rig.Send(c);
  rig.Exchange(c);
  ASSERT_EQ(rig.got.size(), 3u);
  const GHSRV_TlsInfo * window = ghsrv_request_tls(rig.got[0]);
  const GHSRV_TlsInfo * one = ghsrv_request_tls(rig.got[1]);
  EXPECT_NE(window, one);
  EXPECT_EQ(ghsrv_request_tls(rig.got[2]), one)
      << "[check: early-driver-record-all]";
  for (GHSRV_Request * r : rig.got) {
    Answer(r);
  }
  rig.Exchange(c);
}

// The handshake's time is no timer's: not the content's, and not a stream's.
TEST(EarlyDriver, ASlowHandshakeSpendsNoContentOrStreamTimer) {
  for (const std::string protocol : {"http/1.1", "h2"}) {
    Fixture f(protocol);
    Rig rig(f.ep);
    rig.timeouts.body_stall_ms = 2000;
    rig.Start();
    Client c(protocol, f.session);
    std::string rest;
    if (protocol == "h2") {
      h2rig::Fields post = h2rig::Post({}, "/safe");
      post[1].second = "https";
      post[2].second = "toy.test";
      c.Early(h2rig::Preface() + h2rig::Headers(1, post, false));
      rest = h2rig::Data(1, "abc", true);
    } else {
      c.Early("POST /safe HTTP/1.1\r\nHost: toy.test\r\n"
              "Content-Length: 3\r\n\r\n");
      rest = "abc";
    }
    rig.Send(c);
    ASSERT_EQ(rig.got.size(), 1u);
    int ended = 0;
    ASSERT_EQ(ghsrv_request_read(
                  rig.got[0],
                  [](GHSRV_Request *, GHSRV_Result result, const uint8_t *,
                      size_t, int end, void * u) {
                    if (result == GHSRV_OK && end) {
                      *static_cast<int *>(u) = 1;
                    }
                  },
                  &ended, nullptr),
        GHSRV_OK);
    rig.Pass(5000);
    rig.Exchange(c);
    rig.Pass(1000);
    c.Write(rest);
    rig.Exchange(c);
    EXPECT_EQ(ended, 1) << protocol << " [check: early-clock-frozen-content]";
    Answer(rig.got[0]);
    rig.Exchange(c);
  }
}

}  // namespace

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
