/**
 * @file
 *
 * Whether a connection answers for a request's scheme and authority
 * (src/authority/authority.c; RFC 9110 sections 4.2 and 7.4).
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "tls_files.h"

#include "../../src/authority/authority_internal.h"

#include <cstring>
#include <string>

namespace {

const uint16_t kLocalPort = 8443;

struct Origin {
  GCERT_X509 cert;
  GHSRV_Origin o;
  Origin() {
    const std::vector<uint8_t> & der = tls_files::pki().toy.der;
    EXPECT_EQ(gcert_x509_parse(der.data(), der.size(), &cert), GCERT_OK);
    std::memset(&o, 0, sizeof o);
    o.tls = 1;
    o.local_port = kLocalPort;
    o.cert = &cert;
  }
  bool Https(const std::string & authority) {
    return ghsrv_authority_served(
               &o, 1, authority.data(), authority.size()) != 0;
  }
  bool Http(const std::string & authority) {
    return ghsrv_authority_served(
               &o, 0, authority.data(), authority.size()) != 0;
  }
};

TEST(Authority, ANameAndAddressOfTheCertificateAreServed) {
  Origin a;
  EXPECT_TRUE(a.Https("toy.test:8443"));
  EXPECT_TRUE(a.Https("a.toy.test:8443"));
  EXPECT_TRUE(a.Https("127.0.0.1:8443"));
  EXPECT_TRUE(a.Https("[::1]:8443")) << "[check: brackets-removed]";
}

TEST(Authority, CaseAndOneTrailingDotAreTheSameName) {
  Origin a;
  EXPECT_TRUE(a.Https("TOY.Test:8443"));
  EXPECT_TRUE(a.Https("toy.test.:8443")) << "[check: trailing-dot]";
  EXPECT_FALSE(a.Https("toy.test..:8443"));
  EXPECT_FALSE(a.Https(".:8443"));
}

TEST(Authority, ANameOutsideTheCertificateIsNotServed) {
  Origin a;
  EXPECT_FALSE(a.Https("other.test:8443")) << "[check: uncovered-refused]";
  EXPECT_FALSE(a.Https("a.b.toy.test:8443"));
  EXPECT_FALSE(a.Https("127.0.0.2:8443"));
  EXPECT_FALSE(a.Https("toy%2etest:8443"));
  EXPECT_FALSE(a.Https("[v1.x]:8443"));
  EXPECT_FALSE(a.Https(""));
  EXPECT_FALSE(a.Https(":8443"));
  EXPECT_FALSE(a.Https("user@toy.test:8443"));
  EXPECT_FALSE(a.Https(std::string(300, 'a') + ".toy.test:8443"));
}

TEST(Authority, TheDefaultPortIsTheSchemes) {
  Origin a;
  EXPECT_FALSE(a.Https("toy.test")) << "[check: default-port-443]";
  EXPECT_FALSE(a.Https("toy.test:"));
  EXPECT_FALSE(a.Https("toy.test:443"));
  a.o.local_port = 443;
  EXPECT_TRUE(a.Https("toy.test"));
  EXPECT_TRUE(a.Https("toy.test:"));
  EXPECT_TRUE(a.Https("toy.test:443"));
  EXPECT_FALSE(a.Https("toy.test:8443"));
}

TEST(Authority, ListedPortsReplaceTheLocalPort) {
  Origin a;
  const uint16_t ports[2] = {443, 9000};
  a.o.ports = ports;
  a.o.port_count = 2;
  EXPECT_TRUE(a.Https("toy.test"));
  EXPECT_TRUE(a.Https("toy.test:9000"));
  EXPECT_FALSE(a.Https("toy.test:8443")) << "[check: listed-ports-only]";
}

TEST(Authority, TheSchemeMustBeTheTransports) {
  Origin a;
  EXPECT_FALSE(a.Http("toy.test:8443")) << "[check: http-over-tls]";
  a.o.tls = 0;
  a.o.cert = nullptr;
  EXPECT_FALSE(a.Https("toy.test:8443")) << "[check: https-in-clear]";
  // In the clear nothing else is asked.
  EXPECT_TRUE(a.Http("anything.example:1"));
  EXPECT_TRUE(a.Http(""));
}

TEST(Authority, ATrustedGatewayIsNotAsked) {
  Origin a;
  a.o.gateway = 1;
  EXPECT_TRUE(a.Https("other.test:1"));
  EXPECT_TRUE(a.Http("other.test:1"));
}

TEST(Authority, WithoutACertificateNothingIsServedOverTls) {
  Origin a;
  a.o.cert = nullptr;
  EXPECT_FALSE(a.Https("toy.test:8443"));
}

} // namespace
int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
