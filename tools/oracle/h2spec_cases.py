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
"""h2spec, strict, against the echo example over TLS and in the clear.

h2spec follows RFC 7540's section numbers and rules, and this server follows
RFC 9113, which replaced it. h2spec-known-differences.tsv names each case that
fails for that reason, or for a decision of this library's, and says which.
A failing case the file does not name fails the gate, and so does a case it
names that now passes."""

import os
import xml.etree.ElementTree as ET

from common import Failure
from tls_cases import peer, tls_args, with_server

HERE = os.path.dirname(os.path.abspath(__file__))
NAME = "toy.test"
NAMED = ("--add-host", "%s:127.0.0.1" % NAME)


def known(mode):
    """{(section, case): why} of h2spec-known-differences.tsv for @p mode."""
    out = {}
    with open(os.path.join(HERE, "h2spec-known-differences.tsv")) as f:
        for line in f:
            if not line.strip() or line.startswith("#"):
                continue
            modes, section, case, why = line.rstrip("\n").split("\t")
            if mode in modes.split(","):
                out[(section, case)] = why
    return out


def results(path):
    """{(section, case): what went wrong, or None} of a JUnit report, and how
    many were skipped."""
    out = {}
    skipped = 0
    for suite in ET.parse(path).getroot().iter("testsuite"):
        section = suite.get("package") or suite.get("name")
        for case in suite.iter("testcase"):
            key = (section, case.get("classname"))
            if case.find("skipped") is not None:
                skipped += 1
                continue
            bad = case.find("failure")
            if bad is None:
                bad = case.find("error")
            out[key] = None if bad is None else " ".join(
                (bad.text or bad.get("message") or "failed").split())
    return out, skipped


def judge(mode, got, skipped, said):
    if len(got) < 140:
        raise Failure("h2spec %s: only %d cases ran: %s"
                      % (mode, len(got), said[-1500:]))
    listed = known(mode)
    wrong = ["failed and not listed: %s\t%s\t(%s)" % (key + (why,))
             for key, why in sorted(got.items())
             if why is not None and key not in listed]
    wrong += ["listed and %s: %s\t%s" % (
        "now passes" if key in got else "did not run", key[0], key[1])
        for key in sorted(listed) if got.get(key) is None]
    if skipped:
        wrong.append("%d cases skipped" % skipped)
    if wrong:
        raise Failure("h2spec %s: %d cases\n  %s"
                      % (mode, len(got), "\n  ".join(wrong)))
    print("interop: h2spec %s: %d cases, %d known differences"
          % (mode, len(got), len(listed)))


def h2spec(server, work, mode):
    os.chmod(work, 0o777)
    command = ["h2spec", "-h", NAME, "-p", str(server.port), "-P",
               "/slow/200", "-S", "-o", "3", "-j", "report.xml"] + \
        (["-t", "-k"] if mode == "tls" else []) + ["generic", "http2", "hpack"]
    _rc, out, err = peer("h2spec", work, command, timeout=600, extra=NAMED)
    path = os.path.join(work, "report.xml")
    if not os.path.exists(path):
        raise Failure("h2spec %s wrote no report: %s" % (mode,
                                                         (out + err)[-1500:]))
    got, skipped = results(path)
    judge(mode, got, skipped, out + err)


def h2spec_tls(tree, prefix, app_dir):
    with_server(tree, prefix, app_dir, tls_args(tree),
                lambda server, work: h2spec(server, work, "tls"))


def h2spec_cleartext(tree, prefix, app_dir):
    with_server(tree, prefix, app_dir, [],
                lambda server, work: h2spec(server, work, "cleartext"))


CASES = [
    ("h2spec-tls", h2spec_tls),
    ("h2spec-cleartext", h2spec_cleartext),
]
