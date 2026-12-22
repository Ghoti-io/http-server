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
 * The fit example's streams: a form of files read as it arrives, the reader
 * alone and over sockets; an export written as the client takes it; and
 * answers that take their time.
 */

#include "../counting_allocator.h"
#include "../fit_rig.h"
#include "../needs_fibers.h"

#include <cstring>

namespace {

using namespace fitrig;

struct Part {
  std::string head; // its lines, each ended
  std::string data;
};

struct Expected {
  std::string name;
  std::string filename;
  bool has_filename;
  std::string data;
};

const char kType[] = "multipart/form-data; boundary=";

std::string Form(const std::string & boundary, const std::vector<Part> & parts,
    const std::string & before = "", const std::string & after = "\r\n") {
  std::string s = before;
  for (const Part & p : parts) {
    s += "--" + boundary + "\r\n" + p.head + "\r\n" + p.data + "\r\n";
  }
  return s + "--" + boundary + "--" + after;
}

std::string Named(const std::string & name) {
  return "Content-Disposition: form-data; name=\"" + name + "\"\r\n";
}

uint64_t Hash(const std::string & s) {
  uint64_t h = 14695981039346656037ull;
  for (const char c : s) {
    h = (h ^ static_cast<unsigned char>(c)) * 1099511628211ull;
  }
  return h;
}

int Begin(FitUpload * u, const std::string & type) {
  return fit_upload_begin(u, type.data(), type.size());
}

// The content in pieces, cut at @p cuts.
FitUploadResult Read(FitUpload * u, const std::string & boundary,
    const std::string & content, const std::vector<size_t> & cuts = {}) {
  EXPECT_EQ(Begin(u, kType + ("\"" + boundary + "\"")), 1);
  const auto * p = reinterpret_cast<const uint8_t *>(content.data());
  size_t at = 0;
  for (const size_t cut : cuts) {
    (void)fit_upload_feed(u, p + at, cut - at);
    at = cut;
  }
  (void)fit_upload_feed(u, p + at, content.size() - at);
  return fit_upload_end(u);
}

void ExpectParts(const FitUpload & u, const std::vector<Expected> & parts) {
  ASSERT_EQ(u.part_count, parts.size()) << "[check: upload-parts]";
  for (size_t i = 0; i < parts.size(); i++) {
    SCOPED_TRACE(i);
    EXPECT_EQ(u.parts[i].name, parts[i].name) << "[check: upload-name]";
    EXPECT_EQ(u.parts[i].filename, parts[i].filename)
        << "[check: upload-filename]";
    EXPECT_EQ(u.parts[i].has_filename, parts[i].has_filename);
    EXPECT_EQ(u.parts[i].bytes, parts[i].data.size())
        << "[check: upload-bytes]";
    EXPECT_EQ(u.parts[i].hash, Hash(parts[i].data)) << "[check: upload-hash]";
  }
}

} // namespace

// ---- The reader ------------------------------------------------------------------

// A form whose every part holds something that looks like a delimiter and is
// none, cut in two at every octet, in three at every pair near a delimiter's
// length, and given an octet at a time: always the same.
TEST(FitUpload, WhereverItIsCut) {
  const std::string b = "a-b--a";
  const std::vector<Expected> want = {
      {"one", "", false, "plain"},
      {"two", "x.txt", true, "\r\n--a-b--\r\n--a-b-\r\r\n\r\n--a-\r\n-"},
      {"three", "", true, ""},
      {"four", "", false, "\r\n"},
      {"five", "", false, "\r"},
      {"six", "", false, std::string("\0\r\n--\0", 6)},
      {"seven", "", false, "x--a-b--a"},
  };
  std::vector<Part> parts;
  for (const Expected & e : want) {
    parts.push_back({"X-Other: name=\"no\"\r\nContent-Disposition: form-data; "
                     "name=\"" +
            e.name + "\"" +
            (e.has_filename ? "; filename=\"" + e.filename + "\"" : "") +
            "\r\nContent-Type: text/plain\r\n",
        e.data});
  }
  const std::string content = Form(b, parts, "ignored\r\n--a-b\r\n", "\r\nmore");
  {
    FitUpload u;
    ASSERT_EQ(Read(&u, b, content), FIT_UPLOAD_OK) << "[check: upload-whole]";
    ExpectParts(u, want);
  }
  for (size_t i = 0; i <= content.size(); i++) {
    SCOPED_TRACE(i);
    FitUpload u;
    // With both cuts in one place it is cut in two.
    for (size_t k = i; k <= content.size() && k < i + 12; k++) {
      ASSERT_EQ(Read(&u, b, content, {i, k}), FIT_UPLOAD_OK)
          << "[check: upload-cut]";
      ExpectParts(u, want);
    }
    if (HasFailure()) {
      return;
    }
  }
  std::vector<size_t> all;
  for (size_t i = 0; i < content.size(); i++) {
    all.push_back(i);
  }
  FitUpload u;
  ASSERT_EQ(Read(&u, b, content, all), FIT_UPLOAD_OK);
  ExpectParts(u, want);
}

// The least there is of each thing the grammar has.
TEST(FitUpload, TheSmallestForms) {
  FitUpload u;
  // No part.
  EXPECT_EQ(Read(&u, "b", "--b--"), FIT_UPLOAD_OK);
  EXPECT_EQ(u.part_count, 0u);
  // The empty line is the delimiter's own.
  EXPECT_EQ(Read(&u, "b", "--b\r\n" + Named("n") + "\r\n--b--"),
      FIT_UPLOAD_OK);
  ExpectParts(u, {{"n", "", false, ""}});
  // Which it is not when what follows only begins like one.
  EXPECT_EQ(Read(&u, "b", "--b\r\n" + Named("n") + "\r\n--c\r\n--b--"),
      FIT_UPLOAD_OK);
  ExpectParts(u, {{"n", "", false, "--c"}});
  EXPECT_FALSE(u.borrowed) << "[check: upload-borrowed]";
  // Blanks after a delimiter are none of the part's.
  EXPECT_EQ(
      Read(&u, "b", "--b \t \r\n" + Named("n") + "\r\nx\r\n--b--"),
      FIT_UPLOAD_OK);
  ExpectParts(u, {{"n", "", false, "x"}});
  // A delimiter in the first line only at its start.
  EXPECT_EQ(Read(&u, "b", "x--b--"), FIT_UPLOAD_MALFORMED)
      << "[check: upload-preamble]";
}

TEST(FitUpload, WhatIsNoForm) {
  const std::string head = "--b\r\n";
  const std::string part = Named("n") + "\r\nx";
  const std::string end = "\r\n--b--";
  struct Case {
    const char * what;
    std::string content;
    FitUploadResult result;
  } cases[] = {
      {"whole", head + part + end, FIT_UPLOAD_OK},
      {"empty", "", FIT_UPLOAD_MALFORMED},
      {"no last delimiter", head + part + "\r\n--b\r\n", FIT_UPLOAD_MALFORMED},
      {"its last delimiter cut", head + part + "\r\n--b-",
          FIT_UPLOAD_MALFORMED},
      {"one dash and another octet", head + part + "\r\n--b-x",
          FIT_UPLOAD_MALFORMED},
      {"cut in a part", head + part, FIT_UPLOAD_MALFORMED},
      {"cut in a head", head + Named("n"), FIT_UPLOAD_MALFORMED},
      {"more on the delimiter's line", "--bc\r\n" + part + end,
          FIT_UPLOAD_MALFORMED},
      {"a delimiter's CR with no LF", "--b\rx\n" + part + end,
          FIT_UPLOAD_MALFORMED},
      {"no head", head + "\r\nx" + end, FIT_UPLOAD_MALFORMED},
      {"no name", head + "Content-Disposition: form-data\r\n\r\nx" + end,
          FIT_UPLOAD_MALFORMED},
      {"no disposition", head + "Content-Type: a/b\r\n\r\nx" + end,
          FIT_UPLOAD_MALFORMED},
      {"another disposition",
          head + "Content-Disposition: attachment; name=\"n\"\r\n\r\nx" + end,
          FIT_UPLOAD_MALFORMED},
      {"one that only begins so",
          head + "Content-Disposition: form-dat\r\n\r\nx" + end,
          FIT_UPLOAD_MALFORMED},
      {"two dispositions", head + Named("n") + Named("n") + "\r\nx" + end,
          FIT_UPLOAD_MALFORMED},
      {"two names",
          head +
              "Content-Disposition: form-data; name=\"n\"; name=\"m\"\r\n"
              "\r\nx" +
              end,
          FIT_UPLOAD_MALFORMED},
      {"two file names",
          head +
              "Content-Disposition: form-data; name=\"n\"; filename=a; "
              "filename=b\r\n\r\nx" +
              end,
          FIT_UPLOAD_MALFORMED},
      {"a quote not closed",
          head + "Content-Disposition: form-data; name=\"n\r\n\r\nx" + end,
          FIT_UPLOAD_MALFORMED},
      {"no semicolon",
          head + "Content-Disposition: form-data name=\"n\"\r\n\r\nx" + end,
          FIT_UPLOAD_MALFORMED},
      {"no value",
          head + "Content-Disposition: form-data; name\r\n\r\nx" + end,
          FIT_UPLOAD_MALFORMED},
      {"a line with no colon", head + "nothing\r\n" + part + end,
          FIT_UPLOAD_MALFORMED},
      {"a line with no name", head + ": x\r\n" + part + end,
          FIT_UPLOAD_MALFORMED},
      {"a folded line", head + "A: b\r\n c: d\r\n" + part + end,
          FIT_UPLOAD_MALFORMED},
      {"a CR alone in a head", head + "A: b\rc\r\n" + part + end,
          FIT_UPLOAD_MALFORMED},
      {"a NUL in a head",
          head + std::string("A: b\0c\r\n", 8) + part + end,
          FIT_UPLOAD_MALFORMED},
  };
  for (const Case & k : cases) {
    SCOPED_TRACE(k.what);
    FitUpload u;
    EXPECT_EQ(Read(&u, "b", k.content), k.result)
        << "[check: upload-malformed]";
  }
}

// Each bound at itself, and one past it.
TEST(FitUpload, Bounds) {
  const auto form = [](const std::string & line) {
    return "--b\r\n" + line + "\r\nx\r\n--b--";
  };
  const auto named = [](size_t n, size_t file) {
    return "Content-Disposition: form-data; name=\"" + std::string(n, 'n') +
        "\"; filename=\"" + std::string(file, 'f') + "\"\r\n";
  };
  const auto padded = [&](size_t whole) {
    const std::string line = named(1, 1);
    // `X: ` and the two line ends.
    return line + "X: " + std::string(whole - line.size() - 7, 'x') + "\r\n";
  };
  struct Case {
    const char * what;
    std::string content;
    FitUploadResult result;
  } cases[] = {
      {"names", form(named(FIT_FIELD_MAX, FIT_FILENAME_MAX)), FIT_UPLOAD_OK},
      {"a longer name", form(named(FIT_FIELD_MAX + 1, 1)),
          FIT_UPLOAD_TOO_LARGE},
      {"a longer file name", form(named(1, FIT_FILENAME_MAX + 1)),
          FIT_UPLOAD_TOO_LARGE},
      {"a head", form(padded(FIT_PART_HEAD_MAX)), FIT_UPLOAD_OK},
      {"a longer head", form(padded(FIT_PART_HEAD_MAX + 1)),
          FIT_UPLOAD_TOO_LARGE},
      {"parts",
          Form("b", std::vector<Part>(FIT_PARTS_MAX, {Named("n"), "x"})),
          FIT_UPLOAD_OK},
      {"more parts",
          Form("b", std::vector<Part>(FIT_PARTS_MAX + 1, {Named("n"), "x"})),
          FIT_UPLOAD_TOO_LARGE},
  };
  for (const Case & k : cases) {
    SCOPED_TRACE(k.what);
    FitUpload u;
    EXPECT_EQ(Read(&u, "b", k.content), k.result) << "[check: upload-bound]";
  }
}

TEST(FitUpload, WhichTypesAreTaken) {
  const std::string longest(FIT_BOUNDARY_MAX, 'b');
  struct Case {
    std::string type;
    std::string delimiter; // "" when it is refused
  } cases[] = {
      {"multipart/form-data; boundary=abc", "\r\n--abc"},
      {"Multipart/Form-Data;BOUNDARY=\"a b:c\" ; x=y", "\r\n--a b:c"},
      {"multipart/form-data; x=\"boundary=no\"; boundary=abc", "\r\n--abc"},
      {kType + longest, "\r\n--" + longest},
      {kType + longest + "b", ""},
      {"multipart/form-data", ""},
      {"multipart/form-data; boundary=", ""},
      {"multipart/form-data; boundary=\"\"", ""},
      {"multipart/form-data; boundary=\"a \"", ""},
      {"multipart/form-data; boundary=a@b", ""},
      {"multipart/form-data; boundary=\"a\rb\"", ""},
      {"multipart/form-data; boundary=a; boundary=a", ""},
      {"multipart/form-data; boundary=\"a", ""},
      {"multipart/form-data boundary=a", ""},
      {"multipart/form-datax; boundary=a", ""},
      {"multipart/mixed; boundary=a", ""},
      {"text/plain; boundary=a", ""},
      {"", ""},
  };
  for (const Case & k : cases) {
    SCOPED_TRACE(k.type);
    FitUpload u;
    ASSERT_EQ(Begin(&u, k.type), k.delimiter.empty() ? 0 : 1)
        << "[check: upload-type]";
    if (!k.delimiter.empty()) {
      EXPECT_EQ(std::string(u.delimiter, u.delimiter_len), k.delimiter);
    }
  }
}

// Names as clients write them: quotes and backslashes escaped by some, not by
// browsers, which escape a quote their own way and send a backslash as it is.
TEST(FitUpload, NamesAreAsSent) {
  struct Case {
    const char * value;
    const char * name;
    const char * filename;
  } cases[] = {
      {"form-data; name=\"a;b\"; filename=\"c\\\"d.txt\"", "a;b", "c\"d.txt"},
      {"form-data; name=n; filename=\"C:\\dir\\x\"", "n", "C:\\dir\\x"},
      {"form-data; name=n; filename=\"a\\\\\"", "n", "a\\"},
      {"form-data; name=n; filename=\"a%22b\"", "n", "a%22b"},
      {"Form-Data ;Name=n;FILENAME=../../x", "n", "../../x"},
      {"form-data; name=\"\"; filename=\"\"", "", ""},
  };
  for (const Case & k : cases) {
    SCOPED_TRACE(k.value);
    FitUpload u;
    ASSERT_EQ(Read(&u, "b",
                  std::string("--b\r\ncontent-DISPOSITION:\t") + k.value +
                      "\r\n\r\nx\r\n--b--"),
        FIT_UPLOAD_OK);
    ExpectParts(u, {{k.name, k.filename, true, "x"}});
  }
}

// ---- Over sockets ----------------------------------------------------------------

TEST(FitStreams, AnUpload) {
  NEEDS_FIBERS();
  Site s;
  s.Start();
  const uint16_t port = s.srv->port;
  const std::string typed = std::string("Content-Type: ") + kType + "b\r\n";
  const auto post = [&](const std::string & fields, const std::string & form) {
    return Ask(port, Request("POST /t/upload", "one.test", fields, form));
  };
  const Response r = post(typed,
      Form("b",
          {{Named("note"), "hi"},
              {"Content-Disposition: form-data; name=\"f\"; "
               "filename=\"a\\\"\x01.txt\"\r\n",
                  "hello"}}));
  EXPECT_EQ(Status(r), 200);
  // FNV-1a's own published value for "hello".
  char first[17];
  (void)std::snprintf(first, sizeof first, "%016llx",
      static_cast<unsigned long long>(Hash("hi")));
  EXPECT_EQ(r.body,
      "part=1 name=\"note\" bytes=2 fnv1a=" + std::string(first) +
          "\npart=2 name=\"f\" filename=\"a\\\"\\x01.txt\" bytes=5 "
          "fnv1a=a430d84680aabd0b\n")
      << "[check: upload-answer]";
  EXPECT_EQ(Status(post(typed, "--b\r\n")), 400) << "[check: upload-400]";
  EXPECT_EQ(Status(post(typed,
                Form("b", std::vector<Part>(9, {Named("n"), "x"})))),
      413)
      << "[check: upload-413]";
  EXPECT_EQ(Status(post("", Form("b", {}))), 415);
  EXPECT_EQ(Status(post(typed + typed, Form("b", {}))), 415)
      << "[check: upload-415]";
  EXPECT_EQ(Status(post(typed + "Origin: http://two.test\r\n", Form("b", {}))),
      403)
      << "[check: upload-origin]";
  EXPECT_EQ(Status(post(typed + "Origin: http://one.test\r\n", Form("b", {}))),
      200);
}

// 64 MiB, of which the server never holds more than a fixed share.
TEST(FitStreams, ALargeUploadIsNotHeld) {
  NEEDS_FIBERS();
  counting_allocator::Counting memory;
  constexpr size_t kPiece = 1 << 20;
  constexpr size_t kPieces = 64;
  std::string piece(kPiece, '\0');
  for (size_t i = 0; i < piece.size(); i++) {
    piece[i] = static_cast<char>("\r\n--b"[i % 6] + (i / 6 % 7 == 0 ? 1 : 0));
  }
  uint64_t hash = 14695981039346656037ull;
  for (size_t i = 0; i < kPieces; i++) {
    for (const char c : piece) {
      hash = (hash ^ static_cast<unsigned char>(c)) * 1099511628211ull;
    }
  }
  const std::string before = "--b9\r\n" + Named("f") + "\r\n";
  const std::string after = "\r\n--b9--\r\n";
  Site s;
  s.srv->config.allocator = &memory.allocator;
  s.srv->config.limits.body_max_bytes = kPieces * kPiece + 1000;
  s.Start();
  Client c;
  ASSERT_TRUE(c.Connect(s.srv->port));
  const size_t idle = memory.in_use;
  memory.peak = idle;
  ASSERT_TRUE(c.Send("POST /t/upload HTTP/1.1\r\nHost: one.test\r\n"
                     "Content-Type: multipart/form-data; boundary=b9\r\n"
                     "Content-Length: " +
      std::to_string(before.size() + after.size() + kPieces * kPiece) +
      "\r\n\r\n" + before));
  for (size_t i = 0; i < kPieces; i++) {
    ASSERT_TRUE(c.Send(piece));
  }
  ASSERT_TRUE(c.Send(after));
  ASSERT_TRUE(c.ReadUntil(
      [](const std::string & g) { return loopback::HasResponses(g, 1); },
      60000));
  char line[96];
  (void)std::snprintf(line, sizeof line,
      "part=1 name=\"f\" bytes=%zu fnv1a=%016llx\n", kPieces * kPiece,
      static_cast<unsigned long long>(hash));
  EXPECT_NE(c.got.find(line), std::string::npos)
      << "[check: upload-large]" << c.got;
  EXPECT_LT(memory.peak - idle, size_t{2} << 20) << "[check: upload-held]";
  RecordProperty(
      "peak_bytes", std::to_string(memory.peak - idle));
}

// A client that stops sending, and one that sends an octet now and then: the
// library's own clocks over the content end the exchange, which wakes the
// fiber that waits for more.
TEST(FitStreams, ATrickledUpload) {
  NEEDS_FIBERS();
  for (const bool trickles : {false, true}) {
    SCOPED_TRACE(trickles);
    Site s;
    if (trickles) {
      s.srv->config.timeouts.body_rate_grace_ms = 100;
      s.srv->config.timeouts.body_rate_window_ms = 300;
    } else {
      s.srv->config.timeouts.body_stall_ms = 300;
    }
    s.Start();
    Client c;
    ASSERT_TRUE(c.Connect(s.srv->port));
    ASSERT_TRUE(c.Send("POST /t/upload HTTP/1.1\r\nHost: one.test\r\n"
                       "Content-Type: multipart/form-data; boundary=b\r\n"
                       "Content-Length: 1000\r\n\r\n--b\r\n"));
    ASSERT_TRUE(WaitFor([&] { return s.Fibers() == 1; }));
    for (int i = 0; trickles && i < 200 && s.Fibers() == 1; i++) {
      (void)c.Send("X");
      std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    EXPECT_TRUE(c.ReadToEnd());
    EXPECT_EQ(c.got.substr(0, 12), "HTTP/1.1 408")
        << "[check: upload-trickled]";
    EXPECT_TRUE(WaitFor([&] { return s.Fibers() == 0; }));
    const std::vector<std::string> lines = s.Lines("request");
    ASSERT_EQ(lines.size(), 1u);
    EXPECT_NE(
        lines[0].find(" cancel=timeout timeout=body_"), std::string::npos)
        << lines[0];
  }
}

namespace {

std::string Rows(size_t n) {
  std::string all;
  for (size_t i = 0; i < n; i++) {
    all += std::to_string(i) + ",row " + std::to_string(i) + "\n";
  }
  return all;
}

// The content of a chunked response held whole; "(cut)" when it is not.
std::string Unchunked(const std::string & s) {
  std::string all;
  size_t at = s.find("\r\n\r\n");
  if (at == std::string::npos) {
    return "(no head)";
  }
  for (at += 4;;) {
    const size_t line = s.find("\r\n", at);
    if (line == std::string::npos) {
      return "(cut)";
    }
    const size_t n = std::stoul(s.substr(at, line - at), nullptr, 16);
    if (n == 0) {
      return s.substr(line) == "\r\n\r\n" ? all : "(cut)";
    }
    if (s.size() < line + 4 + n) {
      return "(cut)";
    }
    all += s.substr(line + 2, n);
    at = line + 4 + n;
  }
}

} // namespace

TEST(FitStreams, AnExport) {
  NEEDS_FIBERS();
  Site s;
  s.Start();
  struct Case {
    const char * query;
    size_t rows;
  } cases[] = {
      {"", FIT_ROWS}, {"?rows=0", 0}, {"?rows=1", 1}, {"?x=2&rows=20000", 20000}};
  for (const Case & k : cases) {
    SCOPED_TRACE(k.query);
    Client c;
    ASSERT_TRUE(c.Connect(s.srv->port));
    ASSERT_TRUE(c.Send(Request(std::string("GET /t/export") + k.query,
        "one.test", "Connection: close\r\n")));
    ASSERT_TRUE(c.ReadToEnd());
    EXPECT_EQ(c.got.substr(0, 12), "HTTP/1.1 200");
    EXPECT_TRUE(Unchunked(c.got) == Rows(k.rows))
        << "[check: export-rows]" << c.got.substr(0, 300);
  }
  for (const char * bad :
      {"?rows=", "?rows=-1", "?rows=1x", "?rows=100000001",
          "?rows=99999999999999999999999"}) {
    SCOPED_TRACE(bad);
    EXPECT_EQ(Status(Ask(s.srv->port,
                  Request(std::string("GET /t/export") + bad, "one.test"))),
        400)
        << "[check: export-number]";
  }
  // As much as may be asked for, of which nothing is sent, nor made: that would
  // take many seconds.
  const auto began = std::chrono::steady_clock::now();
  const Response head = Ask(
      s.srv->port, Request("HEAD /t/export?rows=100000000", "one.test"));
  EXPECT_EQ(Status(head), 200) << "[check: export-most]";
  EXPECT_EQ(head.body, "");
  EXPECT_TRUE(WaitFor([&] { return s.Fibers() == 0; }));
  EXPECT_LT(std::chrono::steady_clock::now() - began, std::chrono::seconds(3))
      << "[check: export-head]";
}

// A client that takes nothing: the export stops where the library has no more
// room, however much there is of it, and goes with the client.
TEST(FitStreams, AnExportNobodyReads) {
  NEEDS_FIBERS();
  counting_allocator::Counting memory;
  Site s;
  s.srv->config.allocator = &memory.allocator;
  s.Start();
  {
    Client c;
    c.rcvbuf = 4096;
    ASSERT_TRUE(c.Connect(s.srv->port));
    ASSERT_TRUE(
        c.Send(Request("GET /t/export?rows=100000000", "one.test")));
    ASSERT_TRUE(WaitFor([&] { return s.Fibers() == 1; }));
    // Until nothing more goes out: the octets stand still.
    uint64_t last = 0;
    ASSERT_TRUE(WaitFor([&] {
      std::this_thread::sleep_for(std::chrono::milliseconds(100));
      const uint64_t now = s.srv->Stats().net.bytes_out;
      const bool still = now == last && now > 0;
      last = now;
      return still;
    }));
    EXPECT_EQ(s.Fibers(), 1u) << "[check: export-waits]";
    EXPECT_LT(memory.peak, size_t{2} << 20) << "[check: export-held]";
    // And goes on when some of it is taken.
    ASSERT_TRUE(c.ReadUntil(
        [](const std::string & g) { return g.size() > (size_t{16} << 20); }));
  }
  EXPECT_TRUE(WaitFor([&] { return s.Fibers() == 0; }))
      << "[check: export-ends]";
}

TEST(FitStreams, AnAnswerThatTakesItsTime) {
  NEEDS_FIBERS();
  Site s;
  s.config.request_deadline_ms = 400;
  s.Start();
  const uint16_t port = s.srv->port;
  const auto timed = [&](const char * line, int status, int least) {
    const auto from = std::chrono::steady_clock::now();
    const Response r = Ask(port, Request(line, "one.test"));
    EXPECT_EQ(Status(r), status) << line << "[check: slow-status]";
    EXPECT_GE(std::chrono::steady_clock::now() - from,
        std::chrono::milliseconds(least))
        << line << "[check: slow-time]";
  };
  timed("GET /t/slow", 200, 0);
  timed("GET /t/slow?ms=100", 200, 100);
  timed("GET /t/slow?ms=10000", 504, 400);
  timed("GET /t/slow?ms=10001", 400, 0);
  // The client resets while it sleeps: so does the fiber, long before its time.
  Site other;
  other.Start();
  {
    Client c;
    ASSERT_TRUE(c.Connect(other.srv->port));
    ASSERT_TRUE(c.Send(Request("GET /t/slow?ms=10000", "one.test")));
    ASSERT_TRUE(WaitFor([&] { return other.Fibers() == 1; }));
    c.Reset();
  }
  EXPECT_TRUE(WaitFor([&] { return other.Fibers() == 0; }))
      << "[check: slow-canceled]";
}

// Out of time with its response begun: there is no status left to say so, and
// the client must not take what it has for the whole.
TEST(FitStreams, AnExportOutOfTime) {
  NEEDS_FIBERS();
  Site s;
  s.config.request_deadline_ms = 300;
  s.Start();
  Client c;
  c.rcvbuf = 4096;
  ASSERT_TRUE(c.Connect(s.srv->port));
  ASSERT_TRUE(c.Send(Request("GET /t/export?rows=100000000", "one.test")));
  ASSERT_TRUE(WaitFor([&] { return s.Fibers() == 1; }));
  ASSERT_TRUE(WaitFor([&] { return s.Fibers() == 0; }))
      << "[check: export-out-of-time]";
  EXPECT_TRUE(c.ReadToEnd());
  EXPECT_EQ(c.got.substr(0, 12), "HTTP/1.1 200");
  EXPECT_EQ(c.got.find("504"), c.got.find("504,row 504"));
  EXPECT_EQ(Unchunked(c.got), "(cut)") << "[check: export-cut]";
  const std::vector<std::string> lines = s.Lines("request");
  ASSERT_EQ(lines.size(), 1u);
  EXPECT_NE(lines[0].find(" outcome=aborted "), std::string::npos)
      << lines[0];
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
