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
"""containers/PEERS: for each peer of containers/IMAGES a case, the planted
defect that case catches by what the peer says, what the peer can see and what
it cannot. interop.py's combined run reads it.

    peers.py            the file holds together, and fits IMAGES and the plants
    peers.py --plants   ... and each way of spoiling it is refused
"""

import os
import sys
import tempfile

import common
from common import Failure

PEERS = os.path.join(common.HERE, "containers", "PEERS")
LEAST = 20


def read(path=PEERS):
    """[(peer, case, plant)] of the peers that have a case, in order."""
    import interop
    plants = {p[0]: p for p in interop.PLANTS}
    cases = dict(interop.CASES + interop.PLANT_CASES)
    out, seen = [], []
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            if not line.strip() or line.startswith("#"):
                continue
            where = "PEERS:%d" % n
            cols = line.rstrip("\n").split("\t")
            if len(cols) != 5 or not all(c.strip() for c in cols):
                raise Failure("%s: not 5 fields" % where)
            peer, case, plant, sees, blind = cols
            if peer in seen:
                raise Failure("%s: %s twice" % (where, peer))
            seen.append(peer)
            if (case, plant) == ("-", "-"):
                if not sees.startswith("Nothing by itself: "):
                    raise Failure("%s: %s has no case and does not say what "
                                  "it is a part of" % (where, peer))
                continue
            if case not in cases:
                raise Failure("%s: no case named %s" % (where, case))
            if plant not in plants:
                raise Failure("%s: no plant named %s" % (where, plant))
            if plants[plant][2] != case:
                raise Failure("%s: %s is caught by %s, not by %s"
                              % (where, plant, plants[plant][2], case))
            if plants[plant][1].startswith(("http:", "tools/")):
                raise Failure("%s: %s is not in the tree the peers are "
                              "pointed at" % (where, plant))
            if len(sees) < LEAST or len(blind) < LEAST:
                raise Failure("%s: what can %s see, and what not?"
                              % (where, peer))
            out.append((peer, case, plant))
    wrong = ["%s has no line" % p for p in common.pins() if p not in seen] + \
        ["%s is no peer of IMAGES" % p for p in seen if p not in common.pins()]
    if wrong:
        raise Failure("PEERS: " + "; ".join(wrong))
    return out


def edits(rows):
    """The edits of the plants of @p rows, each once: (file, old, new)."""
    import interop
    out = []
    for _peer, _case, plant in rows:
        _name, path, _c, pairs = next(
            p for p in interop.PLANTS if p[0] == plant)
        for old, new in pairs:
            if (path, old, new) not in out:
                out.append((path, old, new))
    return out


def groups(rows):
    """The peers of @p rows, each with those whose plant shares an edit with
    its own: to leave one's defect out is to leave out all of theirs."""
    out = []
    for row in rows:
        mine = set(edits([row]))
        group = [r[0] for r in rows if mine & set(edits([r]))]
        if group not in out:
            out.append(group)
    return out


def spoiled(text):
    lines = text.splitlines(keepends=True)
    at = next(i for i, l in enumerate(lines)
              if l.strip() and not l.startswith("#"))
    cols = lines[at].rstrip("\n").split("\t")

    def with_row(*new):
        return "".join(lines[:at] + ["\t".join(new) + "\n"] + lines[at + 1:])
    yield "a peer without a line", "".join(lines[:at] + lines[at + 1:])
    yield "a line for no peer", text + "\t".join(["nobody"] + cols[1:]) + "\n"
    yield "a line twice", "".join(lines[:at + 1] + lines[at:])
    yield "a field missing", with_row(*cols[:-1])
    yield "a case that is none", with_row(cols[0], "nowhere", *cols[2:])
    yield "a plant that is none", with_row(*(cols[:2] + ["none"] + cols[3:]))
    yield "a plant of another case", with_row(
        *([cols[0], "curl-get"] + cols[2:]))
    yield "a peer that sees something", with_row(*(cols[:3] + ["TLS", cols[4]]))
    yield "a peer with no case", with_row(cols[0], "-", "-", *cols[3:])


def main(argv):
    try:
        rows = read()
    except Failure as why:
        print("check-interop-peers: %s" % why)
        return 1
    if argv != ["--plants"]:
        print("check-interop-peers: %d peers" % len(rows))
        return 0
    with open(PEERS, encoding="utf-8") as f:
        text = f.read()
    bad = seen = 0
    for what, after in spoiled(text):
        with tempfile.NamedTemporaryFile("w", suffix="-PEERS") as copy:
            copy.write(after)
            copy.flush()
            try:
                read(copy.name)
                print("check-interop-peers: %s PASSED" % what)
                bad = 1
            except Failure:
                seen += 1
    if not bad:
        print("check-interop-peers: %d peers each have a plant, and each of "
              "%d ways of spoiling the file is refused" % (len(rows), seen))
    return bad


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
