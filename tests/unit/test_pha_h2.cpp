/**
 * @file
 *
 * Post-handshake authentication over HTTP/2: `tls` is never asked (RFC 8740
 * section 3 and RFC 9113 section 9.2.3 forbid it), the stream is reset with
 * HTTP_1_1_REQUIRED (RFC 9113 section 7), the call fails and the request is over, and the reset
 * is the server's own, not the peer's.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "../pha_rig.h"
#include "../h2_rig.h"

namespace {

using h2rig::Get;
using h2rig::Headers;
using pharig::Rig;

struct H2Rig : Rig {
  h2rig::Reader wire;
  H2Rig() : Rig(nullptr, nullptr, GHSRV_ENGINE_HTTP2) {}
  void Open() {
    wire.Add(Take());
    Send(h2rig::Preface() + h2rig::SettingsAck());
  }
  void Send(const std::string & bytes) {
    In(bytes);
    wire.Add(Take());
  }
};

TEST(PhaH2, TheStreamIsResetHttp11RequiredAndTlsIsNotAsked) {
  H2Rig r;
  GHSRV_Result asked = GHSRV_OK;
  int told = 0;
  int told_inside = -1;
  r.on_request = [&](GHSRV_Request * q) {
    EXPECT_EQ(ghsrv_request_watch_cancel(q,
                  [](GHSRV_Request *, void * u) { (*static_cast<int *>(u))++; },
                  &told, nullptr, nullptr),
        GHSRV_OK);
    asked = ghsrv_request_request_client_auth(
        q, GTLS_CLIENT_AUTH_REQUEST, nullptr);
    told_inside = told;
  };
  r.Open();
  r.Send(Headers(1, Get({}, "/pha")));
  r.Spin();
  EXPECT_EQ(asked, GHSRV_ERR_UNSUPPORTED);
  // Never inside the call that canceled the request.
  EXPECT_EQ(told_inside, 0) << "[check: watch-inside-the-call]";
  EXPECT_EQ(told, 1) << "[check: watch-pha-h2]";
  EXPECT_EQ(r.starts, 0) << "[check: pha-h2-asks-tls]";
  const std::vector<h2rig::Frame> resets = r.wire.Of(GHTTP_H2_RST_STREAM, 1);
  ASSERT_EQ(resets.size(), 1u) << "[check: pha-h2-no-reset]";
  ASSERT_EQ(resets[0].payload.size(), 4u);
  EXPECT_EQ(static_cast<uint8_t>(resets[0].payload[3]),
      static_cast<uint8_t>(GHTTP_H2_HTTP_1_1_REQUIRED));
  // The request is over: its calls fail.
  ASSERT_EQ(r.got.size(), 1u);
  GHSRV_ResponseHead h{};
  h.status = 200;
  EXPECT_NE(ghsrv_request_respond(r.got[0], &h, 1, nullptr), GHSRV_OK);
  EXPECT_EQ(ghsrv_session_close_state(r.s), GHSRV_ENGINE_OPEN);
}

// A handler that asks after it has returned, or from another thread, asks
// outside any call of the driver. The reset is output the driver has to be
// told of, as it is for every other call that queues something.
TEST(PhaH2, AnAskMadeOutsideTheHandlerWakesTheDriverForTheReset) {
  H2Rig r;
  r.Open();
  r.Send(Headers(1, Get({}, "/pha")));
  r.Spin();
  ASSERT_EQ(r.got.size(), 1u);
  const int before = r.wakes.load();
  EXPECT_EQ(ghsrv_request_request_client_auth(
                r.got[0], GTLS_CLIENT_AUTH_REQUEST, nullptr),
      GHSRV_ERR_UNSUPPORTED);
  EXPECT_GT(r.wakes.load(), before) << "[check: pha-h2-reset-unwoken]";
  // What the driver comes for is there: the reset, and nothing was asked of
  // `tls`.
  r.wire.Add(r.Take());
  EXPECT_EQ(r.wire.Of(GHTTP_H2_RST_STREAM, 1).size(), 1u);
  EXPECT_EQ(r.starts, 0);
}

// The same ask on HTTP/1.1, which has always woken the driver: the control
// that the count above is of the right thing.
TEST(PhaH2, AnHttp1AskOutsideTheHandlerWakesTheDriverToo) {
  pharig::Rig r;
  r.In(pharig::Rig::Get("/pha"));
  r.Spin();
  ASSERT_EQ(r.got.size(), 1u);
  const int before = r.wakes.load();
  EXPECT_EQ(ghsrv_request_request_client_auth(
                r.got[0], GTLS_CLIENT_AUTH_REQUEST, nullptr),
      GHSRV_OK);
  EXPECT_GT(r.wakes.load(), before);
}

TEST(PhaH2, TheResetIsNotCountedAgainstThePeer) {
  H2Rig r;
  int unsupported = 0;
  r.on_request = [&](GHSRV_Request * q) {
    if (ghsrv_request_request_client_auth(
            q, GTLS_CLIENT_AUTH_REQUEST, nullptr) == GHSRV_ERR_UNSUPPORTED) {
      unsupported++;
    }
  };
  r.Open();
  // Far more than a peer that provokes resets is let send in one interval.
  const int kStreams = 400;
  for (int i = 0; i < kStreams; i++) {
    r.Send(Headers(static_cast<uint32_t>(2 * i + 1), Get({}, "/pha")));
    r.Spin();
  }
  EXPECT_EQ(unsupported, kStreams);
  EXPECT_EQ(ghsrv_session_close_state(r.s), GHSRV_ENGINE_OPEN)
      << "[check: pha-h2-counted-as-peer]";
}

} // namespace

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
