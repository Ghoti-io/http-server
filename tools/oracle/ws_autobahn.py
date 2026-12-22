#!/usr/bin/env python3
#
# SPDX-License-Identifier: LGPL-3.0-only
#
# Copyright (C) 2026 Corey Pennycuff
#
# This file is part of Ghoti.io HTTP Server.
#
# Ghoti.io HTTP Server is free software: you can redistribute it and/or modify
# it under the terms of the GNU Lesser General Public License version 3 as
# published by the Free Software Foundation.
#
"""The Autobahn|Testsuite against the echo example's `/ws/echo`.

`wstest -m fuzzingclient` (the pinned image of containers/IMAGES, which is
also asked what it is) connects to the example and runs its 517 cases of
RFC 6455 and RFC 7692. One run is a *mode*:

  ws-default     the server as the example's defaults make it, over ws:
  ws-raised      the message and frame caps at 32 MiB (`--ws-raised`), over ws:
  wss-default    the defaults over TLS
  h2ws-default   the defaults, over HTTP/2 Extended CONNECT, through the
                 bridge (ws_h2_bridge.py), over a cleartext connection
  h2wss-default  the same over TLS

autobahn-known-differences.tsv lists, per mode, every case whose result is
not `OK`, each with the clause or the decision that makes it right, and
`#count` lines pin how many cases are `OK`. A run fails for a case the suite
has and the report lacks (or the reverse), a case that differs from its line
in behavior, closing behavior or close code, a case that passes and is listed,
a case that fails and is not listed, an OK count other than the pinned one,
and a suite that is not 517 cases. The list of cases is the suite's own,
asked inside the container.
"""

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

import lifetime
from common import (AUTOBAHN_PROBE as PROBE, Beside, ENGINE, EchoServer,
                    Failure, PROBE_LIFETIME, SERVER_LIFETIME, STOPPED,
                    engine_args, images, never_started, pins)
from tls_cases import tls_args

HERE = os.path.dirname(os.path.abspath(__file__))
KNOWN = os.path.join(HERE, "autobahn-known-differences.tsv")
AGENT = "ghoti-http-server"
SUITE_CASES = 517
NAME = "toy.test"
BEHAVIORS = ("OK", "NON-STRICT", "INFORMATIONAL", "UNIMPLEMENTED", "FAILED")
CLASSES = ("policy", "informational", "carrier", "lawful")

# Each mode: the example's flags (a function of the tree), whether the
# connection is TLS, and the carrier.
MODES = {
    "ws-default": ([], False, "h1"),
    "ws-raised": (["--ws-raised"], False, "h1"),
    "wss-default": (None, True, "h1"),
    "h2ws-default": ([], False, "h2"),
    "h2wss-default": (None, True, "h2"),
}

# A mode runs in parts, side by side, by the suite's groups: whole, one takes
# longer than everything else that is run, and nearly all of that is group 12:
# 90 cases of a thousand compressed messages each. Group 13 is most of the rest,
# and the other 301 cases take seconds. The last part is what the others leave,
# so that no case is in none.
PARTS = dict([("12.%d" % n, "12.%d." % n) for n in range(1, 6)] +
             [("13", "13."), ("rest", None)])


def part_of(part, suite_ids):
    """The cases of @p suite_ids that @p part runs."""
    mine = PARTS[part]
    others = tuple(p for p in PARTS.values() if p)
    return [c for c in suite_ids if (
        c.startswith(mine) if mine else not c.startswith(others))]


def part_problems(part, suite_ids, selected):
    """What is wrong with @p selected, the cases the suite takes the patterns
    of @p part for: it is to be the part's own list, each once; and the parts
    together are to be the suite."""
    problems = []
    whole = [c for p in PARTS for c in part_of(p, suite_ids)]
    if sorted(whole) != sorted(suite_ids):
        problems.append("the parts have %d cases, %d of them once, and the "
                        "suite %d" % (len(whole), len(set(whole)),
                                      len(suite_ids)))
    mine = part_of(part, suite_ids)
    for what, ids in (("not selected by the suite", set(mine) - set(selected)),
                      ("selected and of another part",
                       set(selected) - set(mine))):
        problems += ["part %s: %s: %s" % (part, c, what)
                     for c in sorted(ids, key=case_key)]
    if len(selected) != len(set(selected)):
        problems.append("part %s: a case is selected twice" % part)
    return problems


LIST_SCRIPT = (
    "import json, sys\n"
    "from autobahntestsuite import case as c\n"
    "from autobahntestsuite.caseset import CaseSet\n"
    "cs = CaseSet(c.CaseSetname, c.CaseBasename, c.Cases, c.CaseCategories,"
    " c.CaseSubCategories)\n"
    "print(json.dumps(cs.parseSpecCases(json.loads(sys.argv[1]))))\n")


def case_key(case_id):
    return tuple(int(p) for p in case_id.split("."))


# ---- The pin, asked of the running container -----------------------------------

def image():
    return images()["autobahn"]


def ask_suite():
    """The suite's own answer: its image's version line, and its case ids."""
    r = subprocess.run(
        lifetime.command(ENGINE, image(), ["python", "-c", PROBE],
                         PROBE_LIFETIME), capture_output=True, text=True)
    never_started("Autobahn", r.returncode, r.stderr)
    said = r.stdout.strip().splitlines()[-1:] or [""]
    version = pins()["autobahn"][1]
    if r.returncode != 0 or said[0] != version:
        raise Failure("autobahn: IMAGES says %r and the container answers %r"
                      % (version, said[0]))
    return said[0]


def list_cases(patterns, exclude=()):
    spec = json.dumps({"cases": list(patterns), "exclude-cases": list(exclude)})
    r = subprocess.run(
        lifetime.command(ENGINE, image(), ["python", "-c", LIST_SCRIPT, spec],
                         PROBE_LIFETIME), capture_output=True, text=True)
    never_started("Autobahn", r.returncode, r.stderr)
    if r.returncode != 0:
        raise Failure("autobahn: could not ask the suite for its cases: "
                      + r.stderr.strip()[-300:])
    return json.loads(r.stdout.strip().splitlines()[-1])


# ---- The known differences ------------------------------------------------------

class Row:
    def __init__(self, behavior, close, code, klass, note, line):
        self.behavior, self.close, self.code = behavior, close, code
        self.klass, self.note, self.line = klass, note, line


def load_known(path=KNOWN):
    """({(mode, case): Row}, {mode: ok_count}). A malformed line fails."""
    rows, counts = {}, {}
    with open(path, encoding="utf-8") as f:
        for number, line in enumerate(f, 1):
            line = line.rstrip("\n")
            where = "%s:%d" % (os.path.basename(path), number)
            if not line.strip() or (line.startswith("#") and
                                    not line.startswith("#count")):
                continue
            parts = line.split("\t")
            if parts[0] == "#count":
                if len(parts) != 3 or parts[1] not in MODES \
                        or not parts[2].isdigit() or parts[1] in counts:
                    raise Failure("%s: a #count line wants a mode and a number, once" % where)
                counts[parts[1]] = int(parts[2])
                continue
            if len(parts) < 7:
                raise Failure("%s: want mode, case, behavior, behaviorClose, "
                              "closeCode, class, note" % where)
            mode, case, behavior, close, code, klass, note = parts[:7]
            if mode not in MODES or not re.fullmatch(r"\d+(\.\d+)+", case):
                raise Failure("%s: mode %r case %r" % (where, mode, case))
            if behavior not in BEHAVIORS or close not in BEHAVIORS:
                raise Failure("%s: behavior %r / %r" % (where, behavior, close))
            if behavior == "OK" and close == "OK":
                raise Failure("%s: an OK case is not a difference" % where)
            if klass not in CLASSES:
                raise Failure("%s: class %r is not one of %s"
                              % (where, klass, ", ".join(CLASSES)))
            if not re.fullmatch(r"(\d+|None)(\|(\d+|None))*", code):
                raise Failure("%s: close code %r" % (where, code))
            if len(note.strip()) < 20:
                raise Failure("%s: a difference needs its clause or decision" % where)
            if (mode, case) in rows:
                raise Failure("%s: %s %s twice" % (where, mode, case))
            rows[(mode, case)] = Row(behavior, close, code, klass, note, number)
    return rows, counts


# Ten Pings at once, and the same octet by octet. A server that reads several
# Pings before it has answered may answer the last alone (RFC 6455 section
# 5.5.3), which the suite calls FAILED: 2.10 always goes so here and is listed;
# 2.11 does when the machine is slow enough for its octets to be read together.
PINGS = ("2.10", "2.11")
PINGS_SENT = 10


def pongs_lawful(received):
    """Whether the frames @p received answer PINGS_SENT Pings as section 5.5.3
    has it: Pongs alone, each of a Ping that was sent, in their order, none
    twice, and the last Ping's among them."""
    sent = ["payload-%d" % n for n in range(PINGS_SENT)]
    try:
        at = [sent.index(payload) for kind, payload in
              (r[:2] for r in received) if kind == "pong"]
    except ValueError:
        return False
    return len(at) == len(received) and at == sorted(set(at)) and \
        at[-1:] == [PINGS_SENT - 1]


def compare(mode, known, counts, suite_ids, selected, results, full):
    """The problems, as strings; empty is green."""
    problems = []
    if len(suite_ids) != SUITE_CASES:
        problems.append("the suite has %d cases, not %d" % (len(suite_ids), SUITE_CASES))
    if not selected:
        problems.append("no case was selected: an empty run is not a pass")
    for c in sorted(set(selected) - set(results), key=case_key):
        problems.append("%s %s: asked for and absent from the report" % (mode, c))
    for c in sorted(set(results) - set(selected), key=case_key):
        problems.append("%s %s: in the report and not asked for" % (mode, c))
    mine = {c for (m, c) in known if m == mode}
    for c in sorted(mine - set(suite_ids), key=case_key):
        problems.append("%s %s: a line for a case the suite does not have" % (mode, c))
    # Every case not listed has to be OK, so what is pinned for the whole mode
    # is held by each part of it.
    if mode not in counts:
        problems.append("%s: no #count line" % mode)
    elif counts[mode] + len(mine) != SUITE_CASES:
        problems.append("%s: #count says %d cases are OK and %d are listed, of "
                        "%d" % (mode, counts[mode], len(mine), SUITE_CASES))
    ok = 0
    for c in sorted(set(selected) & set(results), key=case_key):
        got = results[c]
        row = known.get((mode, c))
        plain = got["behavior"] == "OK" and got["behaviorClose"] == "OK"
        if c in PINGS and not plain and not pongs_lawful(got.get("received", [])):
            problems.append("%s %s: the Pongs were %r" % (
                mode, c, got.get("received")))
            continue
        if c == PINGS[1] and got["behaviorClose"] == "OK":
            plain = True
        if plain:
            ok += 1
        if row is None:
            if not plain:
                problems.append("%s %s: %s/%s and not listed" % (
                    mode, c, got["behavior"], got["behaviorClose"]))
            continue
        if plain:
            problems.append("%s %s: passes and is listed (line %d)" % (mode, c, row.line))
            continue
        diffs = []
        if got["behavior"] != row.behavior:
            diffs.append("behavior %s, listed %s" % (got["behavior"], row.behavior))
        if got["behaviorClose"] != row.close:
            diffs.append("behaviorClose %s, listed %s" % (got["behaviorClose"], row.close))
        # `1009|None`: the server's Close may be lost with the connection's reset
        # when more than the lingering bound is still coming.
        if str(got.get("remoteCloseCode")) not in row.code.split("|"):
            diffs.append("close code %s, listed %s" % (got.get("remoteCloseCode"), row.code))
        if diffs:
            problems.append("%s %s: %s" % (mode, c, "; ".join(diffs)))
    if full:
        if ok != counts.get(mode):
            problems.append("%s: %d cases are OK, #count says %d" % (mode, ok, counts.get(mode, 0)))
    return problems


def selftest():
    """The comparator sees each kind of deviation, or nothing it says is evidence."""
    ids = ["1.1.%d" % n for n in range(1, SUITE_CASES + 1)]
    good = {c: {"behavior": "OK", "behaviorClose": "OK", "remoteCloseCode": 1000}
            for c in ids}
    known = {("ws-default", "1.1.2"): Row("FAILED", "OK", "1009", "policy", "x" * 20, 1)}
    clean = dict(good)
    clean["1.1.2"] = {"behavior": "FAILED", "behaviorClose": "OK", "remoteCloseCode": 1009}
    counts = {"ws-default": SUITE_CASES - 1}
    if compare("ws-default", known, counts, ids, ids, clean, True):
        raise Failure("autobahn self-test: a clean run is reported as deviating")
    cases = [
        ("a listed case that passes", good, known, counts),
        ("an unlisted failure", {**clean, "1.1.3": {"behavior": "FAILED",
            "behaviorClose": "OK", "remoteCloseCode": 1002}}, known, counts),
        ("a changed close code", {**clean, "1.1.2": {"behavior": "FAILED",
            "behaviorClose": "OK", "remoteCloseCode": 1002}}, known, counts),
        ("a changed closing behavior", {**clean, "1.1.2": {"behavior": "FAILED",
            "behaviorClose": "UNCLEAN", "remoteCloseCode": 1009}}, known, counts),
        ("a case absent from the report", {k: v for k, v in clean.items()
                                           if k != "1.1.9"}, known, counts),
        ("a wrong OK count", clean, known, {"ws-default": SUITE_CASES}),
    ]
    for what, results, k, cnt in cases:
        if not compare("ws-default", k, cnt, ids, ids, results, True):
            raise Failure("autobahn self-test: the comparator did not see " + what)
    pongs = [["pong", "payload-%d" % n] for n in range(PINGS_SENT)]
    for got, want in ((pongs, True), (pongs[-1:], True),
                      (pongs[2:4] + pongs[-1:], True), ([], False),
                      (pongs[:-1], False), (pongs[:1] + pongs, False),
                      (pongs[-1:] + pongs[:1], False),
                      (pongs + [["message", "x", False]], False),
                      (pongs[:3] + [["pong", "payload-77"]], False)):
        if pongs_lawful(got) is not want:
            raise Failure("autobahn self-test: Pongs %r" % (got,))
    some = ["1.1.1", "9.2.1", "12.1.1", "12.5.18", "12.10.1", "13.7.1", "1.2.13"]
    parts = [c for p in PARTS for c in part_of(p, some)]
    if sorted(parts) != sorted(some):
        raise Failure("autobahn self-test: the parts are not the whole: %r" % parts)
    twelve = part_of("12.1", some)
    for got, want in ((twelve, 0), ([], 1), (twelve + ["12.10.1"], 1),
                      (twelve * 2, 1)):
        if len(part_problems("12.1", some, got)) != want:
            raise Failure("autobahn self-test: a part selected as %r: %r"
                          % (got, part_problems("12.1", some, got)))
    if not compare("ws-default", known, counts, ids[:-1], ids[:-1], clean, True):
        raise Failure("autobahn self-test: a suite of the wrong size passed")


# ---- The bridge to HTTP/2 ---------------------------------------------------------

class Bridge(Beside):
    """ws_h2_bridge.py, running in the h2 peers' image on the host's network:
    the suite connects to its port with RFC 6455 and the example is spoken to
    with RFC 8441."""

    def __init__(self, tree, work, server, tls):
        command = ["python3", "-B", "/work/ws_h2_bridge.py",
                   "--server", "127.0.0.1:%d" % server.port]
        if tls:
            shutil.copy2(os.path.join(os.path.dirname(tls_args(tree)[1]), "root.pem"),
                         os.path.join(work, "root.pem"))
            command += ["--tls", "--ca", "/work/root.pem", "--name", NAME]
        super().__init__("the bridge", lifetime.command(
            ENGINE, images()["h2"], command, SERVER_LIFETIME,
            ["-i", "--network", "host"] + engine_args(user=False) +
            ["--add-host", "%s:127.0.0.1" % NAME, "-v", "%s:/work:z" % work,
             "-w", "/work"]), STOPPED)
        shutil.copy2(os.path.join(HERE, "ws_h2_bridge.py"), work)
        self.port = None

    def __enter__(self):
        self.launch()
        line = self.proc.stdout.readline()
        m = re.match(r"listening (\d+)", line)
        if not m:
            if not line:
                try:
                    self.proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    pass
            self.proc.kill()
            why = self.proc.stderr.read()
            never_started("the bridge", self.proc.wait(), why)
            raise Failure("the bridge did not start: %r %s" % (line, why))
        self.port = int(m.group(1))
        return self

    def check(self):
        """Stops the bridge and fails if it reported anything unexpected."""
        self.stop()
        bad = [l for l in self.words.splitlines() if l.startswith("BRIDGE-ERROR")]
        if bad:
            raise Failure("the bridge reported %d problem(s): %s" % (len(bad), "; ".join(bad[:5])))


# ---- Running one mode -------------------------------------------------------------

def run_wstest(work, url, patterns, extra, timeout):
    """fuzzingclient against @p url; returns the report of the agent."""
    out = os.path.join(work, "reports")
    shutil.rmtree(out, ignore_errors=True)
    os.makedirs(out)
    os.chmod(work, 0o777)
    os.chmod(out, 0o777)
    spec = {"outdir": "/work/reports", "cases": patterns, "exclude-cases": [],
            "exclude-agent-cases": {},
            "servers": [{"agent": AGENT, "url": url}]}
    with open(os.path.join(work, "fuzzingclient.json"), "w") as f:
        json.dump(spec, f)
    cmd = lifetime.command(
        ENGINE, image(),
        ["wstest", "-m", "fuzzingclient", "-s", "/work/fuzzingclient.json"] +
        list(extra), timeout + 300,
        ["--network", "host", "-e", "PYTHONUNBUFFERED=1",
         "--add-host", "%s:127.0.0.1" % NAME, "-v", "%s:/work:z" % work])
    log = os.path.join(work, "fuzzingclient.log")
    with open(log, "w") as f:
        try:
            done = subprocess.run(cmd, stdout=f, stderr=subprocess.STDOUT,
                                  timeout=timeout)
        except subprocess.TimeoutExpired:
            lifetime.end(cmd)
            raise Failure("wstest did not finish in %d s (%s)" % (timeout, log))
    if done.returncode != 0:
        with open(log) as f:
            never_started("wstest", done.returncode, f.read()[-900:])
        raise Failure("wstest exited %d (%s)" % (done.returncode, log))
    index = os.path.join(out, "index.json")
    if not os.path.exists(index):
        raise Failure("the suite wrote no index.json (%s)" % log)
    with open(index) as f:
        data = json.load(f)
    if AGENT not in data:
        raise Failure("index.json has no entry for %s" % AGENT)
    return data[AGENT]


def propose_line(mode, case, entry):
    return "\t".join([mode, case, entry["behavior"], entry["behaviorClose"],
                      str(entry.get("remoteCloseCode")), "?", ""])


def run_mode(tree, prefix, app_dir, mode, patterns=("*",), timeout=7200,
             part=None):
    """One mode, against the example, with the cases @p patterns, or with
    those of @p part. With
    $GHSRV_AUTOBAHN_PROPOSE naming a directory, the run writes what it saw
    there and judges nothing."""
    flags, tls, carrier = MODES[mode]
    narrowed = os.environ.get("GHSRV_AUTOBAHN_PATTERNS")
    if narrowed and os.environ.get("GHSRV_AUTOBAHN_PROPOSE"):
        patterns = narrowed.split(",")
    if tls:
        flags = tls_args(tree)
    selftest()
    ask_suite()
    suite_ids = list_cases(["*"])
    if part:
        patterns = part_of(part, suite_ids)
    selected = list_cases(list(patterns))
    if part:
        wrong = part_problems(part, suite_ids, selected)
        if wrong:
            raise Failure("autobahn %s: %s" % (mode, "; ".join(wrong[:20])))
    full = list(patterns) == ["*"]
    work = tempfile.mkdtemp(prefix="ghsrv-autobahn-")
    try:
        with EchoServer(tree, prefix, app_dir,
                        list(flags) + ["--log-closes"]) as server:
            scheme = "wss" if tls else "ws"
            host = NAME if tls else "127.0.0.1"
            if carrier == "h2":
                with Bridge(tree, work, server, tls) as bridge:
                    results = run_wstest(work, "ws://127.0.0.1:%d/ws/echo" % bridge.port,
                                         list(patterns), (), timeout)
                    bridge.check()
            else:
                url = "%s://%s:%d/ws/echo" % (scheme, host, server.port)
                results = run_wstest(work, url, list(patterns), (), timeout)
            server.stop()
            ended_1009 = server.words.split("\n").count("ws-close 1009")
        for case in set(PINGS) & set(results):
            with open(os.path.join(work, "reports",
                                   results[case]["reportfile"])) as f:
                results[case]["received"] = json.load(f)["received"]
        propose = os.environ.get("GHSRV_AUTOBAHN_PROPOSE")
        if propose:
            os.makedirs(propose, exist_ok=True)
            with open(os.path.join(propose, "%s.tsv" % mode), "w") as f:
                ok = 0
                for case in sorted(results, key=case_key):
                    e = results[case]
                    if e["behavior"] == "OK" and e["behaviorClose"] == "OK":
                        ok += 1
                        continue
                    f.write(propose_line(mode, case, e) + "\n")
                f.write("#count\t%s\t%d\n" % (mode, ok))
            for case in sorted(results, key=case_key):
                e = results[case]
                if e["behavior"] != "OK" or e["behaviorClose"] != "OK":
                    p = os.path.join(work, "reports", e["reportfile"])
                    try:
                        full_report = json.load(open(p))
                        with open(os.path.join(propose, "%s.detail" % mode), "a") as f:
                            f.write("%s %s | %s | %s | peer: %s\n" % (
                                mode, case, full_report.get("result"),
                                full_report.get("resultClose"),
                                full_report.get("remoteCloseReason")))
                    except (OSError, ValueError):
                        pass
            print("autobahn %s: proposal written, %d cases" % (mode, len(results)))
            return
        known, counts = load_known()
        problems = compare(mode, known, counts, suite_ids, selected, results, full)
        # A case listed as `1009|None` also passes when the connection is lost
        # for another reason, so the server's own account is asked: it ended
        # at least that many WebSockets with 1009.
        expected_1009 = sum(
            1 for case in selected
            if (mode, case) in known
            and "1009" in known[(mode, case)].code.split("|"))
        if ended_1009 < expected_1009:
            problems.append("the server ended %d WebSockets with 1009 and %d "
                            "cases are listed as ending so"
                            % (ended_1009, expected_1009))
        if problems:
            raise Failure("autobahn %s: %d problem(s):\n  %s" % (
                mode, len(problems), "\n  ".join(problems[:40])))
        for case in sorted(set(PINGS) & set(results)):
            # Which of the two lawful ways it went, since only one is OK to
            # the suite: a server that changed would show here.
            e = results[case]
            print("autobahn %s: %s: %d of %d Pings answered, which the suite "
                  "calls %s" % (mode, case, len(e["received"]), PINGS_SENT,
                                e["behavior"]))
        took = sum(e.get("duration") or 0 for e in results.values()) / 1000
        print("autobahn %s: %d cases as listed, %d s of the suite's own time"
              % (mode, len(selected), took))
    finally:
        shutil.rmtree(work, ignore_errors=True)


def mode_case(mode, patterns=("*",), part=None):
    def case(tree, prefix, app_dir):
        run_mode(tree, prefix, app_dir, mode, patterns, part=part)
    return case


# What check runs: every mode, whole.
CASES = [("autobahn-%s-%s" % (m, p), mode_case(m, part=p))
         for m in MODES for p in PARTS]

# What a plant runs: the cases written to see it, in one mode.
PLANT_CASES = [
    ("autobahn-ws-default-9", mode_case("ws-default", ["9.1.*", "9.2.*"])),
    ("autobahn-ws-default-6", mode_case("ws-default", ["6.*"])),
    ("autobahn-ws-default-2", mode_case("ws-default", ["2.*"])),
    ("autobahn-ws-default-7", mode_case("ws-default", ["7.1.*", "7.3.*"])),
    ("autobahn-ws-default-1", mode_case("ws-default", ["1.*"])),
    # Over the bridge to HTTP/2.
    ("autobahn-h2ws-default-7",
     mode_case("h2ws-default", ["7.1.*", "7.3.*"])),
    ("autobahn-h2wss-default-1", mode_case("h2wss-default", ["1.*"])),
]
