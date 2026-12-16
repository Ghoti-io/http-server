/**
 * @file
 *
 * The rules a conformance suite for WebSocket servers checks (message sizes,
 * ping and pong, reserved bits and opcodes, fragmentation, UTF-8, the closing
 * handshake and its codes), expressed as cases of the engine: the same octets
 * a peer would send, fed whole, one octet at a time and in odd-sized pieces,
 * with the deliveries and the octets written compared with what the rules
 * say. The engine's own events, not the codec's, are what is judged.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include "../ws_rig.h"

#include <string>
#include <vector>

namespace {

using wsrig::frame;

struct Case {
  std::string name;
  std::string in;
  std::vector<std::string> deliveries; // "T:text", "B:binary", "C:code"
  std::vector<std::string> output;     // "pong:payload", "close:code", "close:none"
};

std::string Rep(char c, size_t n) {
  return std::string(n, c);
}

std::string Utf8Of(uint32_t cp) {
  std::string s;
  if (cp < 0x80) {
    s.push_back(static_cast<char>(cp));
  } else if (cp < 0x800) {
    s.push_back(static_cast<char>(0xc0 | (cp >> 6)));
    s.push_back(static_cast<char>(0x80 | (cp & 0x3f)));
  } else if (cp < 0x10000) {
    s.push_back(static_cast<char>(0xe0 | (cp >> 12)));
    s.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3f)));
    s.push_back(static_cast<char>(0x80 | (cp & 0x3f)));
  } else {
    s.push_back(static_cast<char>(0xf0 | (cp >> 18)));
    s.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3f)));
    s.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3f)));
    s.push_back(static_cast<char>(0x80 | (cp & 0x3f)));
  }
  return s;
}

std::string CloseBody(uint16_t code, const std::string & reason = "") {
  std::string b;
  b.push_back(static_cast<char>(code >> 8));
  b.push_back(static_cast<char>(code));
  return b + reason;
}

std::vector<Case> Cases() {
  std::vector<Case> c;
  // 1: messages of every size class, text and binary.
  for (size_t n : {0, 1, 125, 126, 127, 128, 1000, 65535, 65536}) {
    c.push_back({"1 text of " + std::to_string(n), frame(1, Rep('t', n)),
        {"T:" + Rep('t', n)}, {}});
    c.push_back({"1 binary of " + std::to_string(n), frame(2, Rep('b', n)),
        {"B:" + Rep('b', n)}, {}});
  }
  // 2: ping and pong.
  c.push_back({"2 ping", frame(9, "Hello, world!"), {}, {"pong:Hello, world!"}});
  c.push_back({"2 ping empty", frame(9, ""), {}, {"pong:"}});
  c.push_back({"2 ping of 125", frame(9, Rep('p', 125)), {}, {"pong:" + Rep('p', 125)}});
  c.push_back({"2 ping of 126", frame(9, Rep('p', 126)), {"C:1002"}, {"close:1002"}});
  c.push_back({"2 unsolicited pong", frame(10, "x"), {}, {}});
  c.push_back({"2 pong, ping, text",
      frame(10, "x") + frame(9, "ping") + frame(1, "after"),
      {"T:after"}, {"pong:ping"}});
  c.push_back({"2 five pings", frame(9, "0") + frame(9, "1") + frame(9, "2") +
      frame(9, "3") + frame(9, "4"),
      {}, {"pong:4"}});
  // 3: reserved bits.
  for (int rsv = 1; rsv <= 7; rsv++) {
    c.push_back({"3 reserved bits " + std::to_string(rsv),
        frame(1, "x", true, true, rsv), {"C:1002"}, {"close:1002"}});
  }
  c.push_back({"3 a message before the reserved bits",
      frame(1, "ok") + frame(1, "x", true, true, 1), {"T:ok", "C:1002"},
      {"close:1002"}});
  // 4: reserved opcodes.
  for (int op : {3, 4, 5, 6, 7, 11, 12, 13, 14, 15}) {
    c.push_back({"4 opcode " + std::to_string(op), frame(op, ""), {"C:1002"},
        {"close:1002"}});
  }
  c.push_back({"4 a message before a reserved opcode",
      frame(1, "ok") + frame(3, "x"), {"T:ok", "C:1002"}, {"close:1002"}});
  // 5: fragmentation.
  c.push_back({"5 a fragmented ping", frame(9, "x", false), {"C:1002"}, {"close:1002"}});
  c.push_back({"5 a text in three frames",
      frame(1, "fragment1", false) + frame(0, "fragment2", false) +
      frame(0, "fragment3", true),
      {"T:fragment1fragment2fragment3"}, {}});
  c.push_back({"5 empty fragments",
      frame(1, "", false) + frame(0, "", false) + frame(0, "", true),
      {"T:"}, {}});
  c.push_back({"5 a ping between fragments",
      frame(1, "ab", false) + frame(9, "mid") + frame(0, "cd", true),
      {"T:abcd"}, {"pong:mid"}});
  c.push_back({"5 a continuation of nothing", frame(0, "x", true), {"C:1002"},
      {"close:1002"}});
  c.push_back({"5 a continuation after a message",
      frame(1, "x") + frame(0, "y", true), {"T:x", "C:1002"}, {"close:1002"}});
  c.push_back({"5 a new message inside a fragmented one",
      frame(1, "a", false) + frame(1, "b", true), {"C:1002"}, {"close:1002"}});
  c.push_back({"5 control frames among fragments",
      frame(1, "a", false) + frame(9, "1") + frame(0, "b", false) +
      frame(10, "2") + frame(0, "c", true),
      {"T:abc"}, {"pong:1"}});
  // 6: UTF-8.
  const std::string kosme = "\xce\xba\xe1\xbd\xb9\xcf\x83\xce\xbc\xce\xb5";
  c.push_back({"6 valid text", frame(1, kosme), {"T:" + kosme}, {}});
  c.push_back({"6 a lone surrogate", frame(1, kosme + "\xed\xa0\x80" + "edited"),
      {"C:1007"}, {"close:1007"}});
  c.push_back({"6 an invalid octet", frame(1, "ab\xff" "cd"), {"C:1007"},
      {"close:1007"}});
  {
    // Valid text cut at every octet across frames.
    std::string in;
    for (size_t i = 0; i < kosme.size(); i++) {
      in += frame(i == 0 ? 1 : 0, kosme.substr(i, 1), i + 1 == kosme.size());
    }
    c.push_back({"6 valid text one octet per frame", in, {"T:" + kosme}, {}});
  }
  for (uint32_t cp : {0x7fu, 0x80u, 0x7ffu, 0x800u, 0xd7ffu, 0xe000u, 0xfffdu,
           0x10000u, 0x10ffffu}) {
    c.push_back({"6 boundary " + std::to_string(cp), frame(1, Utf8Of(cp)),
        {"T:" + Utf8Of(cp)}, {}});
  }
  for (const std::string & bad : {std::string("\xed\xa0\x80"), std::string("\xf4\x90\x80\x80"),
           std::string("\xc0\x80"), std::string("\xe0\x80\x80"), std::string("\x80"),
           std::string("\xf8\x88\x80\x80\x80"), std::string("\xc2")}) {
    c.push_back({"6 invalid " + std::to_string(static_cast<uint8_t>(bad[0])) + "/" +
                     std::to_string(bad.size()),
        frame(1, bad), {"C:1007"}, {"close:1007"}});
  }
  // 7: the closing handshake and its codes.
  c.push_back({"7 close 1000 with a reason",
      frame(8, CloseBody(1000, "bye")), {"C:1000"}, {"close:1000"}});
  c.push_back({"7 close with no body", frame(8, ""), {"C:1005"}, {"close:none"}});
  c.push_back({"7 close with one octet", frame(8, "x"), {"C:1002"}, {"close:1002"}});
  c.push_back({"7 a message then a close", frame(1, "m") + frame(8, CloseBody(1000)),
      {"T:m", "C:1000"}, {"close:1000"}});
  c.push_back({"7 a reason of 123", frame(8, CloseBody(1000, Rep('r', 123))),
      {"C:1000"}, {"close:1000"}});
  c.push_back({"7 a reason of 124", frame(8, CloseBody(1000, Rep('r', 124))),
      {"C:1002"}, {"close:1002"}});
  c.push_back({"7 a reason that is not UTF-8", frame(8, CloseBody(1000, "\xff\xfe")),
      {"C:1007"}, {"close:1007"}});
  for (uint16_t code : {1000, 1001, 1002, 1003, 1007, 1008, 1009, 1010, 1011, 3000, 3999, 4000, 4999}) {
    c.push_back({"7 valid code " + std::to_string(code), frame(8, CloseBody(code)),
        {"C:" + std::to_string(code)}, {"close:" + std::to_string(code)}});
  }
  for (uint16_t code : {0, 999, 1004, 1005, 1006, 1016, 1100, 2000, 2999}) {
    c.push_back({"7 invalid code " + std::to_string(code), frame(8, CloseBody(code)),
        {"C:1002"}, {"close:1002"}});
  }
  return c;
}

struct Result {
  std::vector<std::string> deliveries;
  std::vector<std::string> output;
};

Result Drive(const Case & c, int piece) {
  wsrig::Rig r;
  EXPECT_EQ(r.Make(), GHSRV_OK);
  if (piece == 0) {
    r.Feed(c.in);
  } else {
    for (size_t i = 0; i < c.in.size(); i += static_cast<size_t>(piece)) {
      r.Feed(c.in.substr(i, static_cast<size_t>(piece)));
    }
  }
  Result out;
  for (const wsrig::Delivery & d : r.Joined()) {
    if (d.type == GHSRV_WS_EV_CLOSE) {
      out.deliveries.push_back("C:" + std::to_string(d.code));
    } else {
      out.deliveries.push_back((d.binary ? "B:" : "T:") + d.data);
    }
  }
  for (const wsrig::Frame & f : r.Frames()) {
    if (f.opcode == 10) {
      out.output.push_back("pong:" + f.payload);
    } else if (f.opcode == 8) {
      out.output.push_back(f.payload.size() >= 2 ? "close:" + std::to_string(f.code())
                                                 : "close:none");
    } else {
      out.output.push_back("other:" + std::to_string(f.opcode));
    }
  }
  return out;
}

TEST(WsEngineAutobahn, EveryRuleHoldsThroughTheEngineWholeAndAnOctetAtATime) {
  size_t cases = 0;
  for (const Case & c : Cases()) {
    cases++;
    const Result whole = Drive(c, 0);
    EXPECT_EQ(whole.deliveries, c.deliveries)
        << c.name << " [check: autobahn-deliveries]";
    EXPECT_EQ(whole.output, c.output) << c.name << " [check: autobahn-output]";
    // The octets in pieces of one and of seven are the same events and output.
    for (int piece : {1, 7}) {
      const Result cut = Drive(c, piece);
      EXPECT_EQ(cut.deliveries, whole.deliveries)
          << c.name << " in pieces of " << piece << " [check: autobahn-pieces]";
      if (c.name == "2 five pings") {
        // A pong may answer only the most recent of the pings that came
        // before it was sent (RFC 6455 section 5.5.3): cut finely, more are
        // answered, and the last always is.
        ASSERT_FALSE(cut.output.empty()) << c.name << " in pieces of " << piece;
        EXPECT_EQ(cut.output.back(), whole.output.back())
            << c.name << " in pieces of " << piece;
      } else {
        EXPECT_EQ(cut.output, whole.output) << c.name << " in pieces of " << piece;
      }
    }
  }
  EXPECT_GE(cases, 90u);
}

} // namespace

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
