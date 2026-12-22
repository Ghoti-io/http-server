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
"""The files of what is known to differ between a peer and this server.

    differences.py [--plants]

    h2spec-known-differences.tsv     cases h2spec fails
    autobahn-known-differences.tsv   cases Autobahn does not call OK (read by
                                     ws_autobahn.py, which has its own fields)
    testssl-known-differences.tsv    findings testssl.sh calls HIGH or CRITICAL
    ws-browser-carriers.tsv          what each browser carries a WebSocket on

A row is believed only while a run bears it out. The case that reads a file
fails on a difference with no row, on a row whose difference is gone, and on a
row its peer has no case or finding for. A row that could match nothing in any
run - a mode, peer or field nobody has - is refused here, when the file is
read, and `make check-interop-differences` reads all four without a container;
--plants spoils each file in each way and requires it to be refused.
"""

import os
import re
import sys
import tempfile

from common import Failure, pins

HERE = os.path.dirname(os.path.abspath(__file__))
# What stands for a reason has to say something.
LEAST_REASON = 20


def path_of(name):
    return os.path.join(HERE, name)


def read(path, fields, modes, key):
    """({mode: {the @p key fields after the mode: every field after it}},
    {mode: n of its `#count mode n` line}). A line is the modes, joined by
    commas, and @p fields more, the last of them the reason."""
    rows, counts = {m: {} for m in modes}, {}
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            where = "%s:%d" % (os.path.basename(path), n)
            line = line.rstrip("\n")
            if line.startswith("#count"):
                words = line.split()
                if len(words) != 3 or words[1] not in modes or \
                        not words[2].isdigit() or words[1] in counts:
                    raise Failure("%s: a #count line wants a mode and a "
                                  "number, once" % where)
                counts[words[1]] = int(words[2])
                continue
            if not line.strip() or line.startswith("#"):
                continue
            cols = line.split("\t")
            if len(cols) != fields + 1 or not all(c.strip() for c in cols):
                raise Failure("%s: not %d fields" % (where, fields + 1))
            if len(cols[-1]) < LEAST_REASON:
                raise Failure("%s: a difference needs its reason" % where)
            for mode in cols[0].split(","):
                if mode not in modes:
                    raise Failure("%s: no run is called %r" % (where, mode))
                name = tuple(cols[1:1 + key])
                if name in rows[mode]:
                    raise Failure("%s: %s %s twice" % (where, mode, name))
                rows[mode][name] = tuple(cols[1:])
    return rows, counts


H2SPEC = path_of("h2spec-known-differences.tsv")
H2SPEC_MODES = ("tls", "cleartext")


def h2spec(path=H2SPEC):
    rows, counts = read(path, 3, H2SPEC_MODES, 2)
    for mode in H2SPEC_MODES:
        if mode not in counts:
            raise Failure("%s has no #count line for %s"
                          % (os.path.basename(path), mode))
    return rows, counts


TESTSSL = path_of("testssl-known-differences.tsv")
TESTSSL_MODES = ("own", "native", "nist")


def begins(text, start):
    """Whether @p text is what a row's "begins with" column @p start says."""
    return text == "" if start == "(empty)" else text.startswith(start)


def testssl(path=TESTSSL):
    """{mode: {finding: (finding, severity, what it begins with, why)}}."""
    rows, _ = read(path, 4, TESTSSL_MODES, 1)
    out = {}
    for mode, mine in rows.items():
        for (name,), row in mine.items():
            if row[1] not in ("HIGH", "CRITICAL"):
                raise Failure("%s: %s is %s, and only HIGH and CRITICAL need "
                              "a row" % (os.path.basename(path), name, row[1]))
            out.setdefault(mode, {})[name] = row
    return out


CARRIERS = path_of("ws-browser-carriers.tsv")
BROWSERS = {"chromium": "chromium", "firefox": "firefox-esr"}


def carriers(path=CARRIERS):
    """{browser: carrier}, one for each browser and no other."""
    rows, _ = read(path, 2, tuple(BROWSERS), 0)
    out = {}
    for browser, mine in rows.items():
        if () not in mine:
            raise Failure("%s has no line in %s"
                          % (browser, os.path.basename(path)))
        out[browser] = mine[()][0]
        if out[browser] not in ("h1", "h2"):
            raise Failure("%s: %s carried by %r" % (
                os.path.basename(path), browser, out[browser]))
    if not set(BROWSERS.values()) <= set(pins()):
        raise Failure("a browser with no line in containers/IMAGES")
    return out


def autobahn(path=None):
    # Imported here: it is this file's reader, and imports more than the
    # others need.
    import ws_autobahn
    rows, counts = ws_autobahn.load_known(path or ws_autobahn.KNOWN)
    for mode in ws_autobahn.MODES:
        if mode not in counts:
            raise Failure("no #count line for %s" % mode)
    return rows, counts


READERS = [("h2spec-known-differences.tsv", h2spec),
           ("testssl-known-differences.tsv", testssl),
           ("ws-browser-carriers.tsv", carriers),
           ("autobahn-known-differences.tsv", autobahn)]


def spoiled(text):
    """(what was done, the text after it) for each way of spoiling a file."""
    lines = text.splitlines(keepends=True)
    at = next(i for i, l in enumerate(lines)
              if l.strip() and not l.startswith("#"))
    cols = lines[at].rstrip("\n").split("\t")

    def with_row(*new):
        return "".join(lines[:at] + ["\t".join(new) + "\n"] + lines[at + 1:])
    yield "a mode no run has", with_row("nowhere", *cols[1:])
    yield "a row twice", "".join(lines[:at + 1] + lines[at:])
    yield "a field missing", with_row(*cols[:-1])
    yield "a reason that says nothing", with_row(*(cols[:-1] + ["it differs"]))
    if len(cols) > 3:
        yield "a field left empty", with_row(*(cols[:2] + [""] + cols[3:]))
    if re.search(r"^#count", text, re.M):
        yield "a count left out", re.sub(r"(?m)^#count.*\n", "", text, count=1)


def main(argv):
    bad = seen = 0
    for name, reader in READERS:
        try:
            reader()
        except Failure as why:
            print("check-interop-differences: %s" % why)
            bad = 1
            continue
        if argv != ["--plants"]:
            continue
        with open(path_of(name), encoding="utf-8") as f:
            text = f.read()
        for what, after in spoiled(text):
            with tempfile.NamedTemporaryFile("w", suffix="-" + name) as copy:
                copy.write(after)
                copy.flush()
                try:
                    reader(copy.name)
                    print("check-interop-differences: %s with %s PASSED"
                          % (name, what))
                    bad = 1
                except Failure:
                    seen += 1
    if not bad:
        print("check-interop-differences: %d files hold together, and each "
              "of %d ways of spoiling one is refused" % (len(READERS), seen))
    return bad


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
