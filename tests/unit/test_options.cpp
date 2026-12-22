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
 * What the example programs share: numbers on the command line, certificates
 * from files, and the log that nothing waits for.
 */

#include <gtest/gtest.h>

#include "../../examples/options.h"
#include "../pipe.h"
#include "../temp_name.h"
#include "../tls_files.h"
#include "../tls_loopback.h"

#include <chrono>
#include <cstdio>
#include <cstring>
#include <string>
#include <thread>
#include <vector>

namespace {

std::string Base64(const std::vector<uint8_t> & in) {
  static const char set[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string out;
  for (size_t i = 0; i < in.size(); i += 3) {
    uint32_t n = static_cast<uint32_t>(in[i]) << 16;
    n |= i + 1 < in.size() ? static_cast<uint32_t>(in[i + 1]) << 8 : 0;
    n |= i + 2 < in.size() ? in[i + 2] : 0;
    out += set[n >> 18];
    out += set[n >> 12 & 63];
    out += i + 1 < in.size() ? set[n >> 6 & 63] : '=';
    out += i + 2 < in.size() ? set[n & 63] : '=';
  }
  return out;
}

std::string Pem(const std::string & name, const char * label = "CERTIFICATE") {
  const std::string all = Base64(tls_files::Load(name));
  std::string out = std::string("-----BEGIN ") + label + "-----\n";
  for (size_t i = 0; i < all.size(); i += 64) {
    out += all.substr(i, 64) + "\n";
  }
  return out + "-----END " + label + "-----\n";
}

struct File {
  std::string path = TempName("ghsrv-options");
  void Has(const std::string & text) const {
    std::FILE * f = std::fopen(path.c_str(), "wb");
    ASSERT_NE(f, nullptr);
    EXPECT_EQ(std::fwrite(text.data(), 1, text.size(), f), text.size());
    std::fclose(f);
  }
  ~File() {
    (void)std::remove(path.c_str());
  }
};

// The options, with their log in a file.
struct Options {
  OptListen o;
  std::FILE * said = std::tmpfile();
  Options() {
    opt_default(&o, "program");
    o.log = log_open(said);
    EXPECT_NE(o.log, nullptr);
  }
  std::string Said() {
    EXPECT_EQ(log_close(o.log, 20000), 1);
    o.log = nullptr;
    std::string all(static_cast<size_t>(std::ftell(said)), '\0');
    std::rewind(said);
    EXPECT_EQ(std::fread(all.data(), 1, all.size(), said), all.size());
    return all;
  }
  ~Options() {
    EXPECT_EQ(log_close(o.log, 20000), 1);
    std::fclose(said);
    opt_free(&o);
  }
};

size_t Count(const std::string & all, const std::string & what) {
  size_t n = 0;
  for (size_t at = 0; (at = all.find(what, at)) != std::string::npos;
       at += what.size()) {
    n++;
  }
  return n;
}

} // namespace

// ---- Numbers ------------------------------------------------------------------

TEST(Options, ANumberIsDigitsAlone) {
  struct Case {
    const char * text;
    int ok;
    uint64_t value;
  } cases[] = {
      {"0", 1, 0}, {"007", 1, 7}, {"8443", 1, 8443},
      {"18446744073709551615", 1, UINT64_MAX},
      {"18446744073709551616", 0, 0}, {"18446744073709551620", 0, 0},
      {"99999999999999999999999", 0, 0}, {"", 0, 0}, {"-1", 0, 0},
      {"+2", 0, 0}, {" 2", 0, 0}, {"2 ", 0, 0}, {"\t2", 0, 0}, {"0x10", 0, 0},
      {"1e3", 0, 0}, {"-18446744073709533536", 0, 0}, {"5:", 0, 0},
      {"5/", 0, 0},
  };
  for (const Case & k : cases) {
    SCOPED_TRACE(k.text);
    uint64_t got = 77;
    EXPECT_EQ(opt_number(k.text, &got), k.ok) << "[check: option-number]";
    EXPECT_EQ(got, k.ok ? k.value : 77) << "[check: option-number-value]";
  }
  OptListen o;
  opt_default(&o, "program");
  EXPECT_EQ(opt_take(&o, "--port", "65535"), 2);
  EXPECT_EQ(o.port, 65535u);
  for (const char * bad : {"65536", "-1", "-18446744073709533536", "+80"}) {
    EXPECT_EQ(opt_take(&o, "--port", bad), -1) << bad;
  }
  EXPECT_EQ(opt_take(&o, "--threads", "0"), -1);
  EXPECT_EQ(opt_take(&o, "--threads", " +2"), -1);
  GNIO_AddressPrefix prefix;
  EXPECT_EQ(opt_prefix("10.0.0.0/8", &prefix), 1);
  EXPECT_EQ(prefix.bits, 8u);
  // Bits beyond the length: that host, or the network it is in?
  for (const char * bad : {"10.0.0.0/+8", "10.0.0.1", "10.0.0.1/8", "::1/64"}) {
    EXPECT_EQ(opt_prefix(bad, &prefix), 0)
        << bad << " [check: option-prefix-strict]";
  }
}

// ---- Certificates ---------------------------------------------------------------

TEST(Options, AChainIsTheWholeFile) {
  const std::string leaf = Pem("toy.der");
  const std::string next = Pem("root.der");
  const auto read = [](const std::string & text, size_t * out_count) {
    OptIdentity id;
    std::memset(&id, 0, sizeof id);
    const char * problem = opt_read_chain(&id, text.data(), text.size());
    *out_count = id.chain_count;
    opt_free_chain(&id);
    return std::string(problem == nullptr ? "" : problem);
  };
  size_t n = 0;
  EXPECT_EQ(read(leaf, &n), "");
  EXPECT_EQ(n, 1u);
  EXPECT_EQ(read("a remark\n" + leaf + "another\n" + next + "\n", &n), "");
  EXPECT_EQ(n, 2u) << "[check: chain-whole]";
  EXPECT_EQ(read(leaf + Pem("toy.pkcs8", "PRIVATE KEY") + next, &n), "");
  EXPECT_EQ(n, 2u) << "a key in it is no certificate";
  std::string damaged = leaf + next;
  damaged[leaf.size() + next.size() / 2] = '!';
  EXPECT_NE(read(damaged, &n), "") << "[check: chain-damaged]";
  // Cut anywhere within the second certificate. Only the octets of its line
  // break can go, and the first five are not yet the beginning of a block.
  for (size_t cut = leaf.size() + 5; cut < leaf.size() + next.size() - 1;
       cut++) {
    ASSERT_NE(read((leaf + next).substr(0, cut), &n), "")
        << cut << "[check: chain-cut]";
  }
  // Good armor around what is no certificate.
  std::vector<uint8_t> der = tls_files::Load("root.der");
  der.resize(der.size() / 2);
  EXPECT_EQ(read(leaf + "-----BEGIN CERTIFICATE-----\n" + Base64(der) +
                    "\n-----END CERTIFICATE-----\n",
                &n),
      "a certificate in it cannot be read")
      << "[check: chain-not-one]";
  std::string many;
  for (size_t i = 0; i < OPT_CHAIN_MAX; i++) {
    many += leaf;
  }
  EXPECT_EQ(read(many, &n), "");
  EXPECT_EQ(n, size_t{OPT_CHAIN_MAX});
  EXPECT_EQ(read(many + leaf, &n), "it holds too many certificates")
      << "[check: chain-too-many]";
  EXPECT_EQ(read("", &n), "it holds no certificate");
  EXPECT_EQ(read("nothing of the kind\n", &n), "it holds no certificate");
}

// One of two files is caught half written by a reload: neither is taken, and
// it is said which it was and why.
TEST(Options, AReloadIsOfEveryFileOrNone) {
  File cert[2];
  File key;
  Options t;
  cert[0].Has(Pem("toy.der"));
  cert[1].Has(Pem("toy.der") + Pem("root.der"));
  key.Has(Pem("toy.pkcs8", "PRIVATE KEY"));
  for (const File & c : cert) {
    ASSERT_EQ(opt_take(&t.o, "--cert", c.path.c_str()), 2);
    ASSERT_EQ(opt_take(&t.o, "--key", key.path.c_str()), 2);
  }
  ASSERT_EQ(opt_load_tls(&t.o), 1);
  const void * leaf = t.o.id[0].chain[0];
  const auto as_it_was = [&] {
    return t.o.id[0].chain[0] == leaf && t.o.identities[0].chain_count == 1 &&
        t.o.identities[1].chain_count == 2;
  };
  EXPECT_TRUE(as_it_was());
  cert[0].Has(Pem("toy.der") + Pem("root.der"));
  cert[1].Has((Pem("toy.der") + Pem("root.der")).substr(0, 1200));
  EXPECT_EQ(opt_reload_tls(&t.o, nullptr, nullptr), GHSRV_ERR_INVALID);
  EXPECT_TRUE(as_it_was()) << "[check: reload-half]";
  // Good files, and the library will not have them: there is no server here.
  cert[1].Has(Pem("toy.der"));
  EXPECT_NE(opt_reload_tls(&t.o, nullptr, nullptr), GHSRV_OK);
  EXPECT_TRUE(as_it_was()) << "[check: reload-refused]";
  const std::string said = t.Said();
  EXPECT_EQ(Count(said, "\n"), 1u) << said;
  EXPECT_EQ(said.rfind("program: " + cert[1].path + ": ", 0), 0u)
      << said << "[check: chain-says-which]";
}

// Read again while the server runs: whoever connects from then on is given
// what the file now holds, and a connection that is open serves on.
TEST(Options, AReloadIsServedToWhoComesNext) {
  File cert;
  File key;
  Options t;
  cert.Has(Pem("toy.der"));
  key.Has(Pem("toy.pkcs8", "PRIVATE KEY"));
  ASSERT_EQ(opt_take(&t.o, "--cert", cert.path.c_str()), 2);
  ASSERT_EQ(opt_take(&t.o, "--key", key.path.c_str()), 2);
  ASSERT_EQ(opt_load_tls(&t.o), 1);
  GHSRV_ListenerConfig config;
  ghsrv_listener_config_default(&config);
  opt_listener(&t.o, &config);
  loopback::Server s;
  s.on_request = [](GHSRV_Request * r) {
    GHSRV_ResponseHead h{};
    h.status = 204;
    EXPECT_EQ(ghsrv_request_respond(r, &h, 1, nullptr), GHSRV_OK);
    ghsrv_request_release(r);
  };
  s.Start(&config);
  const std::string get = "GET / HTTP/1.1\r\nHost: toy.test:" +
      std::to_string(s.port) + "\r\n\r\n";
  // How many certificates the server sent, the first being the one it has.
  const auto sent = [](const tls_loopback::Client & c) {
    GTLS_PeerChain chain;
    EXPECT_EQ(gtls_conn_peer_chain(c.conn, &chain), GTLS_OK);
    const std::vector<uint8_t> leaf = tls_files::Load("toy.der");
    EXPECT_GE(chain.count, 1u);
    EXPECT_EQ(std::vector<uint8_t>(
                  chain.der[0], chain.der[0] + chain.der_len[0]),
        leaf);
    return chain.count;
  };
  tls_loopback::Client before;
  ASSERT_TRUE(before.Connect(s.port));
  EXPECT_EQ(sent(before), 1u);
  cert.Has(Pem("toy.der") + Pem("root.der"));
  EXPECT_EQ(opt_reload_tls(&t.o, s.server, s.listener), GHSRV_OK);
  tls_loopback::Client after;
  ASSERT_TRUE(after.Connect(s.port));
  EXPECT_EQ(sent(after), 2u) << "[check: reload-served]";
  for (tls_loopback::Client * c : {&before, &after}) {
    ASSERT_TRUE(c->Send(get));
    EXPECT_TRUE(c->Until([&] {
      return c->got.find("HTTP/1.1 204 ") == 0;
    })) << c->got;
  }
  // The server borrows from the options, which go before it here.
  before.sock.Close();
  after.sock.Close();
  s.StopAndJoin();
}

// ---- The log ----------------------------------------------------------------------

namespace {

// A log to a pipe that is read when the test says.
struct Pipe : TestPipe {
  Log * log = nullptr;
  Pipe() {
    EXPECT_TRUE(Open());
    log = log_open(in);
    EXPECT_NE(log, nullptr);
  }
  void Put(const std::string & line) {
    char * data = static_cast<char *>(std::malloc(line.size()));
    std::memcpy(data, line.data(), line.size());
    log_put(log, data, line.size());
  }
  // All that comes until the log is closed, which this does.
  std::string ReadAll() {
    std::string all;
    std::thread reads([&] {
      char some[65536];
      for (size_t n = 0; (n = Read(some, sizeof some)) > 0;) {
        all.append(some, n);
      }
    });
    EXPECT_EQ(log_close(log, 20000), 1);
    std::fclose(in);
    reads.join();
    CloseRead();
    return all;
  }
};

} // namespace

// More than fits the pipe and the queue, and nobody reads: whoever logs goes
// on, what did not fit is counted, and the log says so where it is missing.
TEST(Options, ALogThatIsNotReadDropsLines) {
  Pipe p;
  const size_t lines = LOG_LINES_MAX + 20000;
  for (size_t i = 0; i < lines; i++) {
    p.Put("line " + std::to_string(i) + "\n");
  }
  const uint64_t dropped = log_dropped(p.log);
  EXPECT_GT(dropped, 0u);
  EXPECT_LT(dropped, 20001u) << "the queue took none";
  // Nor does closing wait for ever.
  EXPECT_EQ(log_close(p.log, 100), 0) << "[check: log-close-waits]";
  const std::string all = p.ReadAll();
  EXPECT_EQ(Count(all, "line "), lines - dropped);
  // Said wherever some are missing: once here, or more often when the log's
  // thread took a few while the rest came.
  uint64_t told = 0;
  const std::string says = "log dropped=";
  for (size_t at = 0; (at = all.find(says, at)) != std::string::npos;) {
    at += says.size();
    told += std::strtoull(all.c_str() + at, nullptr, 10);
  }
  EXPECT_EQ(told, dropped) << "[check: log-says-dropped]";
}

// Large lines are bounded by what they hold.
TEST(Options, ALogHoldsSoManyOctets) {
  Pipe p;
  const std::string line(100000, 'x');
  for (int i = 0; i < 200; i++) {
    p.Put(line + "\n");
  }
  const uint64_t dropped = log_dropped(p.log);
  EXPECT_GE(dropped, 200 - LOG_BYTES_MAX / line.size() - 1)
      << "[check: log-octets]";
  p.Put("after\n");
  const std::string all = p.ReadAll();
  EXPECT_EQ(Count(all, "\n") - Count(all, "log dropped=") -
          Count(all, "after\n"),
      200 - dropped);
}

// The reader goes away. That is no end of the process, and what could not be
// written is counted.
TEST(Options, ALogNobodyHasAnyMore) {
#ifndef _WIN32 // which has no such signal
  struct sigaction was;
  struct sigaction fallback;
  std::memset(&fallback, 0, sizeof fallback);
  fallback.sa_handler = SIG_DFL;
  ASSERT_EQ(sigaction(SIGPIPE, &fallback, &was), 0);
  opt_ignore_pipe();
  struct sigaction now;
  ASSERT_EQ(sigaction(SIGPIPE, nullptr, &now), 0);
  ASSERT_EQ(now.sa_handler, SIG_IGN) << "[check: log-sigpipe]";
#endif
  // Each line lost before the next is there, which then says that lines are
  // missing and is lost too; or all of them at once.
  for (const bool apart : {true, false}) {
    SCOPED_TRACE(apart);
    Pipe p;
    p.CloseRead();
    for (uint64_t i = 1; i <= 3; i++) {
      p.Put("line\n");
      const auto until =
          std::chrono::steady_clock::now() + std::chrono::seconds(10);
      while ((apart || i == 3) && log_dropped(p.log) < i &&
          std::chrono::steady_clock::now() < until) {
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
      }
      if (apart) {
        EXPECT_EQ(log_dropped(p.log), i) << "[check: log-lost-once]";
      }
    }
    EXPECT_EQ(log_dropped(p.log), 3u) << "[check: log-lost]";
    EXPECT_EQ(log_close(p.log, 20000), 1);
    std::fclose(p.in);
  }
#ifndef _WIN32
  ASSERT_EQ(sigaction(SIGPIPE, &was, nullptr), 0);
#endif
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
