/**
 * @file
 *
 * The revocation dialer's resolver: every address a name resolves to is
 * judged, in both families, before the dialer sees one, a name with an
 * address the policy refuses is refused whole, and what the dialer connects
 * to is what was judged (the name is looked up once).
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "responder.h"

#include "../../src/fetch/fetch_internal.h"
#include "../../src/server/revocation.h"

#include <ghoti.io/cutil/loop.h>
#include <ghoti.io/net/clock.h>
#include <ghoti.io/net/dial.h>

#include <atomic>
#include <chrono>
#include <thread>
#include <cstring>
#include <map>
#include <string>
#include <vector>

namespace {

struct Entry {
  std::vector<std::vector<uint8_t>> v4;
  std::vector<std::vector<uint8_t>> v6;
  // After the first lookup the name answers this instead (a rebinding name).
  std::vector<std::vector<uint8_t>> later_v4;
};

struct Hook {
  std::map<std::string, Entry> names;
  std::atomic<int> lookups{0};
  std::atomic<int> per_name_calls{0};
};

GCU_Resolver_Result Query(void * data, const char * name,
    GCU_Socket_Family family, GCU_Socket_Type, GCU_Socket_Address * out,
    size_t capacity, size_t * count, int *, int *) {
  Hook * h = static_cast<Hook *>(data);
  h->lookups++;
  *count = 0;
  auto it = h->names.find(name);
  if (it == h->names.end()) {
    return GCU_RESOLVER_NOT_FOUND;
  }
  const bool again = h->per_name_calls++ >= 2;
  const std::vector<std::vector<uint8_t>> & list = family == GCU_SOCKET_IPV6
      ? it->second.v6
      : (again && !it->second.later_v4.empty() ? it->second.later_v4
                                               : it->second.v4);
  for (const std::vector<uint8_t> & a : list) {
    if (*count == capacity) {
      return GCU_RESOLVER_ERR_LIMIT;
    }
    if (family == GCU_SOCKET_IPV6) {
      (void)gcu_socket_address_ipv6(&out[*count], a.data(), 0, 0);
    } else {
      (void)gcu_socket_address_ipv4(&out[*count], a.data(), 0);
    }
    (*count)++;
  }
  return *count == 0 ? GCU_RESOLVER_NOT_FOUND : GCU_RESOLVER_OK;
}

struct Outcome {
  bool done = false;
  GNIO_Result result = GNIO_ERR_INTERNAL;
  GNIO_Conn * conn = nullptr;
};

void NoData(GNIO_Conn *, void *, const uint8_t *, size_t) {}
void Dialed(void * user, GNIO_Dial *, GNIO_Result r, GNIO_Conn * conn,
    const GNIO_DialReport *) {
  Outcome * o = static_cast<Outcome *>(user);
  o->done = true;
  o->result = r;
  o->conn = conn;
}

struct Rig {
  Hook hook;
  GHSRV_FetchAddrPolicy policy{};
  responder::Responder resp;
  GCU_Loop * loop = nullptr;
  GNIO_Dialer * dialer = nullptr;
  GCU_Resolver_Config rc;

  void Make(unsigned allow) {
    policy.allow = allow;
    ASSERT_TRUE(resp.Start());
    ASSERT_EQ(gcu_loop_create(&loop, nullptr), GCU_LOOP_OK);
    gcu_resolver_config_default(&rc);
    rc.query = Query;
    rc.query_data = &hook;
    GNIO_Resolver r;
    ASSERT_EQ(ghsrv_revocation_resolver(
                  ghsrv_allocator_default(), &rc, &policy, resp.port, &r),
        GHSRV_OK);
    GNIO_DialerConfig dc;
    gnio_dialer_config_default(&dc);
    dc.resolver = &r;
    dc.own_resolver = true;
    dc.clock = gnio_clock_system();
    dc.timeouts.dial_ms = 3000;
    ASSERT_EQ(gnio_dialer_create(&dc, &dialer), GNIO_OK);
  }
  ~Rig() {
    if (dialer != nullptr) {
      for (int i = 0; i < 100 && gnio_dialer_outstanding(dialer) > 0; i++) {
        (void)gcu_loop_run_once(loop, 10);
      }
      (void)gnio_dialer_destroy(dialer, nullptr);
    }
    if (loop != nullptr) {
      (void)gcu_loop_destroy(loop);
    }
  }

  Outcome Dial(const std::string & name, unsigned port = 8080) {
    Outcome o;
    GNIO_DialOptions opt;
    std::memset(&opt, 0, sizeof opt);
    opt.handler.on_data = NoData;
    opt.on_dialed = Dialed;
    opt.user = &o;
    GNIO_Dial * d = nullptr;
    GNIO_Result r = gnio_dial_name(
        dialer, loop, name.data(), name.size(), port, &opt, &d);
    if (r != GNIO_OK) {
      o.done = true;
      o.result = r;
      return o;
    }
    for (int i = 0; i < 500 && !o.done; i++) {
      (void)gcu_loop_run_once(loop, 10);
    }
    if (o.conn != nullptr) {
      gnio_conn_destroy(o.conn);
    }
    // The responder's own thread counts what it accepted, a moment after the
    // connect completes here.
    if (o.result == GNIO_OK) {
      for (int i = 0; i < 200 && resp.accepted.load() == 0; i++) {
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
      }
    }
    return o;
  }
};

const std::vector<uint8_t> kLoop = {127, 0, 0, 1};
const std::vector<uint8_t> kPrivate = {10, 0, 0, 1};
const std::vector<uint8_t> kMeta = {169, 254, 169, 254};
const std::vector<uint8_t> kMapped = {0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0xff, 0xff, 10, 0, 0, 1};

TEST(RevocationResolve, AnAddressThePolicyAllowsIsConnectedTo) {
  Rig r;
  r.hook.names["ok.test"].v4 = {kLoop};
  r.Make(GHSRV_ADDR_LOOPBACK);
  Outcome o = r.Dial("ok.test");
  EXPECT_EQ(o.result, GNIO_OK);
  EXPECT_EQ(r.resp.accepted.load(), 1);
}

TEST(RevocationResolve, LoopbackIsRefusedByTheZeroPolicy) {
  Rig r;
  r.hook.names["lo.test"].v4 = {kLoop};
  r.Make(0);
  Outcome o = r.Dial("lo.test");
  EXPECT_NE(o.result, GNIO_OK);
  EXPECT_EQ(r.resp.accepted.load(), 0) << "[check: fetch-addr-unchecked]";
}

TEST(RevocationResolve, AMixedNameIsRefusedWhole) {
  // One address the policy allows and one it refuses: not connected to,
  // whichever the race would have picked.
  Rig r;
  r.hook.names["mixed.test"].v4 = {kLoop, kPrivate};
  r.Make(GHSRV_ADDR_LOOPBACK);
  Outcome o = r.Dial("mixed.test");
  EXPECT_NE(o.result, GNIO_OK);
  EXPECT_EQ(r.resp.accepted.load(), 0) << "[check: fetch-addr-mixed]";
}

TEST(RevocationResolve, AnAddressInTheOtherFamilyRefusesTheNameToo) {
  Rig r;
  r.hook.names["both.test"].v4 = {kLoop};
  r.hook.names["both.test"].v6 = {kMapped};
  r.Make(GHSRV_ADDR_LOOPBACK);
  Outcome o = r.Dial("both.test");
  EXPECT_NE(o.result, GNIO_OK);
  EXPECT_EQ(r.resp.accepted.load(), 0) << "[check: fetch-addr-families]";
}

TEST(RevocationResolve, TheMetadataAddressIsNotAllowedByAllowingLinkLocal) {
  Rig r;
  r.hook.names["meta.test"].v4 = {kMeta};
  r.Make(GHSRV_ADDR_LINK_LOCAL | GHSRV_ADDR_PRIVATE | GHSRV_ADDR_LOOPBACK);
  Outcome o = r.Dial("meta.test");
  EXPECT_NE(o.result, GNIO_OK);
  EXPECT_EQ(r.resp.accepted.load(), 0);
}

// The refusal above needs a control, or it would hold for any name the
// responder cannot be reached by (the responder is on loopback, the metadata
// address is not): a name with a loopback address beside the metadata one is
// refused whole until, and only until, the metadata class is allowed.
TEST(RevocationResolve, TheMetadataClassIsTheOnlyThingKeepingAMixedNameOut) {
  {
    Rig r;
    r.hook.names["meta-mixed.test"].v4 = {kLoop, kMeta};
    r.Make(GHSRV_ADDR_LINK_LOCAL | GHSRV_ADDR_PRIVATE | GHSRV_ADDR_LOOPBACK);
    Outcome o = r.Dial("meta-mixed.test");
    EXPECT_NE(o.result, GNIO_OK);
    EXPECT_EQ(r.resp.accepted.load(), 0);
  }
  {
    Rig r;
    r.hook.names["meta-mixed.test"].v4 = {kLoop, kMeta};
    r.Make(GHSRV_ADDR_LINK_LOCAL | GHSRV_ADDR_PRIVATE | GHSRV_ADDR_LOOPBACK |
        GHSRV_ADDR_METADATA);
    Outcome o = r.Dial("meta-mixed.test");
    EXPECT_EQ(o.result, GNIO_OK);
    EXPECT_EQ(r.resp.accepted.load(), 1);
  }
}

TEST(RevocationResolve, TheNameIsLookedUpOnceAndNeverAgain) {
  // A name that answers a refused address on a second query connects to the
  // address it answered the first time: the dialer is given the judged
  // addresses and does not resolve again.
  Rig r;
  r.hook.names["rebind.test"].v4 = {kLoop};
  r.hook.names["rebind.test"].later_v4 = {kPrivate};
  r.Make(GHSRV_ADDR_LOOPBACK);
  Outcome o = r.Dial("rebind.test");
  EXPECT_EQ(o.result, GNIO_OK);
  EXPECT_EQ(r.hook.lookups.load(), 2); // one per family
  EXPECT_EQ(r.resp.accepted.load(), 1);
}

TEST(RevocationResolve, ALiteralIsNotResolved) {
  Rig r;
  r.Make(GHSRV_ADDR_LOOPBACK);
  Outcome o = r.Dial("127.0.0.1", r.resp.port);
  EXPECT_EQ(o.result, GNIO_OK);
  EXPECT_EQ(r.hook.lookups.load(), 0);
}

} // namespace

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
