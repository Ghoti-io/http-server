/**
 * @file
 *
 * The certificates and keys in tests/data/tls
 * (tools/make-tls-fixtures.sh), loaded once for the program.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#ifndef GHOTI_IO_GHSRV_TESTS_TLS_FILES_H
#define GHOTI_IO_GHSRV_TESTS_TLS_FILES_H

#include <gtest/gtest.h>

#include <ghoti.io/certificate/key.h>
#include <ghoti.io/certificate/trust.h>
#include <ghoti.io/certificate/x509.h>

#include <cstdint>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

namespace tls_files {

inline std::vector<uint8_t> Load(const std::string & name) {
  std::ifstream f("tests/data/tls/" + name, std::ios::binary);
  EXPECT_TRUE(f.good()) << "missing fixture tests/data/tls/" << name;
  return std::vector<uint8_t>(std::istreambuf_iterator<char>(f),
      std::istreambuf_iterator<char>());
}

// One certificate and its key.
struct Identity {
  std::vector<uint8_t> der;
  GCERT_Key * key = nullptr;
  const void * chain[1];
  size_t lens[1];

  explicit Identity(const std::string & name) : der(Load(name + ".der")) {
    std::vector<uint8_t> pkcs8 = Load(name + ".pkcs8");
    EXPECT_EQ(gcert_key_from_pkcs8(nullptr, pkcs8.data(), pkcs8.size(), &key),
        GCERT_OK);
    chain[0] = der.data();
    lens[0] = der.size();
  }
  ~Identity() {
    gcert_key_free(key);
  }
  Identity(const Identity &) = delete;
  Identity & operator=(const Identity &) = delete;
};

// toy (toy.test, *.toy.test, 127.0.0.1, ::1; P-256), rsa (rsa.test), other
// (other.test) and client, all signed by root, which the trust store holds.
struct Pki {
  Identity toy{"toy"};
  Identity rsa{"rsa"};
  Identity other{"other"};
  Identity client{"client"};
  std::vector<uint8_t> root = Load("root.der");
  GCERT_TrustStore * trust = nullptr;
  Pki() {
    EXPECT_EQ(gcert_trust_new(nullptr, nullptr, &trust), GCERT_OK);
    EXPECT_EQ(gcert_trust_add_der(trust, root.data(), root.size()), GCERT_OK);
  }
  ~Pki() {
    gcert_trust_free(trust);
  }
};

inline Pki & pki() {
  static Pki p;
  return p;
}

} // namespace tls_files

#endif // GHOTI_IO_GHSRV_TESTS_TLS_FILES_H
