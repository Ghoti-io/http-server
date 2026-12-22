#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-3.0-only
#
# Copyright (C) 2026 Corey Pennycuff
#
# This file is part of Ghoti.io HTTP Server.
#
# Ghoti.io HTTP Server is free software: you can redistribute it and/or modify it
# under the terms of the GNU Lesser General Public License version 3 as
# published by the Free Software Foundation.
"""Show that each heavy gate can fail, by a fault planted for it.

    check-gate-plants.py GATE|all --prefix DIR [--only NAME] [--jobs N]
    check-gate-plants.py --anchors

The gates that `make test` does not run (the sanitizers, Valgrind, the fuzz
campaigns, the allocation sweep) say nothing when they pass that they would
not say if they measured nothing. tools/gate-plants.tsv has the faults, one
a line, tab-separated:

    name    what the fault is called here
    gate    the make target that has to catch it
    with    the variables that narrow the target to what is needed
    file    the source it goes into
    find    the text to replace, which is there exactly once (\\n, \\t)
    put     what takes its place
    says    a regular expression the gate's output has to match

The tree is copied. In the copy the target first runs as it is, once for each
`with`, and has to pass; then with each fault alone it has to fail, and to say
what it is: a gate that fails for another reason has not seen the fault.
DIR holds the dependencies as that gate needs them (for test-tsan, built with
ThreadSanitizer). --anchors checks only that each `find` is there once and
that each gate is a target, which needs no build.
"""

import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIELDS = ("name", "gate", "with", "file", "find", "put", "says")


def rows():
    out = []
    with open(os.path.join(ROOT, "tools", "gate-plants.tsv")) as f:
        for number, line in enumerate(f, 1):
            line = line.rstrip("\n")
            if not line or line.startswith("#"):
                continue
            parts = line.split("\t")
            if len(parts) != len(FIELDS):
                sys.exit("gate-plants.tsv:%d: %d fields, not %d" % (number, len(parts), len(FIELDS)))
            row = dict(zip(FIELDS, parts))
            for k in ("find", "put"):
                row[k] = row[k].replace("\\n", "\n").replace("\\t", "\t")
            out.append(row)
    return out


def text(tree, row):
    with open(os.path.join(tree, row["file"])) as f:
        return f.read()


def anchors(plants):
    wrong = []
    with open(os.path.join(ROOT, "Makefile")) as f:
        targets = set(re.findall(r"^([\w-]+):", f.read(), re.M))
    for row in plants:
        count = text(ROOT, row).count(row["find"])
        if count != 1:
            wrong.append("%s: its text is in %s %d times" % (row["name"], row["file"], count))
        if row["gate"] not in targets and not row["gate"].startswith("fuzz-run-"):
            wrong.append("%s: no target %s" % (row["name"], row["gate"]))
        if row["find"] == row["put"]:
            wrong.append("%s: changes nothing" % row["name"])
    if len({r["name"] for r in plants}) != len(plants) or not plants:
        wrong.append("two faults of one name, or none at all")
    for w in wrong:
        print("check-gate-plants: " + w, file=sys.stderr)
    print("check-gate-plants: %d faults, %d of them wrongly placed" % (len(plants), len(wrong)))
    return 1 if wrong else 0


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("gate", nargs="?", default="all")
    p.add_argument("--prefix")
    p.add_argument("--only")
    p.add_argument("--jobs", type=int, default=len(os.sched_getaffinity(0)))
    p.add_argument("--anchors", action="store_true")
    o = p.parse_args()
    plants = rows()
    if o.anchors:
        return anchors(plants)
    plants = [r for r in plants if o.gate in ("all", r["gate"]) and o.only in (None, r["name"])]
    if not plants or not o.prefix:
        sys.exit("check-gate-plants: no such fault, or no --prefix")
    with tempfile.TemporaryDirectory(prefix="gate-plants.") as scratch:
        tree = os.path.join(scratch, "tree")
        shutil.copytree(ROOT, tree, symlinks=True, ignore=shutil.ignore_patterns("build", ".git", "docs"))
        log = os.path.join(scratch, "log")

        def gate(row):
            command = ["make", "--no-print-directory", "-j%d" % o.jobs, row["gate"], "PREFIX=" + o.prefix]
            command += [w for w in re.findall(r"\w+=(?:'[^']*'|\S+)", row["with"])]
            command = [w.replace("'", "") for w in command]
            with open(log, "wb") as out:
                status = subprocess.run(command, cwd=tree, stdin=subprocess.DEVNULL, stdout=out,
                    stderr=subprocess.STDOUT).returncode
            with open(log, errors="replace") as f:
                return status, f.read()

        def tail(said):
            for line in said.splitlines()[-25:]:
                print("    " + line)

        sound = {}
        caught = 0
        for row in plants:
            key = row["gate"], row["with"]
            if key not in sound:
                status, said = gate(row)
                sound[key] = status == 0
                print("%-28s %-24s %s" % ("(nothing planted)", row["gate"],
                    "passes" if status == 0 else "FAILS, so nothing can be shown"), flush=True)
                if status != 0:
                    tail(said)
            if not sound[key]:
                continue
            path = os.path.join(tree, row["file"])
            before = text(tree, row)
            if before.count(row["find"]) != 1:
                print("%-28s %-24s ERROR: its text is not there once" % (row["name"], row["gate"]))
                continue
            with open(path, "w") as f:
                f.write(before.replace(row["find"], row["put"]))
            status, said = gate(row)
            with open(path, "w") as f:
                f.write(before)
            match = re.search(row["says"], said)
            if status != 0 and match:
                caught += 1
                print("%-28s %-24s caught: %s" % (row["name"], row["gate"], " ".join(match.group(0).split())), flush=True)
            else:
                print("%-28s %-24s %s" % (row["name"], row["gate"], "SURVIVED" if status == 0
                    else "ERROR: failed and did not say what was planted"), flush=True)
                tail(said)
    print("check-gate-plants: %d planted, %d caught" % (len(plants), caught))
    return 0 if caught == len(plants) else 1


if __name__ == "__main__":
    sys.exit(main())
