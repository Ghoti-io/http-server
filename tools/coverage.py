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
"""Line coverage of the library by its unit tests, and every line not run.

    coverage.py OBJECTS [--reasons FILE] [--min PERCENT] [--write] [--report FILE]
    coverage.py --selftest

Run from the project root over the objects of a build made with --coverage
whose tests have run. Prints each file's share, the total, and the growth and
resize lines that never ran: a dynamic structure whose reallocation no test
reaches is untested, not working. Then every line that did not run is held
against FILE, where each has a reason. A row of FILE is

    file <tab> function <tab> the line's text <tab> how many <tab> class <tab> reason

A line is known by its function and its text, not its number, so an edit
above it changes nothing here; `how many` is the number of lines not run in
that function with that text. The classes:

    memory       an answer to an allocation refused; the allocation sweep or
                 a test that refuses by number may still reach it
    platform     another operating system, processor or kernel
    guard        cannot happen unless this library or one below it is wrong
    argument     refuses a caller's mistake
    elsewhere    reached by a gate that is not a unit test, which is named

A line with no row, a row for a line that ran or is gone, a wrong count and an
unknown class each fail. Without FILE the lines are listed and not judged.
--write puts what is missing into FILE with the class `?`, which fails until
someone has read the line and said why. --min fails a total under PERCENT.
"""

import argparse
import collections
import json
import os
import re
import subprocess
import sys

CLASSES = {"memory", "platform", "guard", "argument", "elsewhere"}
GROWTH = re.compile(r"realloc|capacity|[Gg]row|GROW|rehash|resize|reserve")


def gather(objects):
    """{file: {line: [count, function]}} for the library's own sources."""
    data = [os.path.join(d, f) for d, _, fs in os.walk(objects) for f in fs if f.endswith(".gcda")]
    if not data:
        sys.exit("coverage: no profile data under %s; the tests must run in an instrumented build" % objects)
    lines = {}
    for name in sorted(data):
        done = subprocess.run(["gcov", "--json-format", "--stdout", name], stdout=subprocess.PIPE,
            stderr=subprocess.PIPE)
        if done.returncode != 0:
            sys.exit("coverage: gcov failed on %s: %s" % (name, done.stderr.decode(errors="replace").strip()))
        for text in done.stdout.decode().splitlines():
            if text.strip():
                merge(lines, json.loads(text))
    return lines


def merge(lines, report):
    for f in report["files"]:
        path = os.path.normpath(f["file"])
        if os.path.isabs(path):
            path = os.path.relpath(path, os.path.realpath("."))
        if not path.startswith(("src/", "include/")):
            continue
        known = lines.setdefault(path, {})
        for line in f["lines"]:
            entry = known.setdefault(line["line_number"], [0, line.get("function_name", "")])
            entry[0] += line["count"]


def unexecuted(lines, text_of):
    """{(file, function, text): [line numbers]}"""
    out = collections.defaultdict(list)
    for path, known in lines.items():
        text = text_of(path)
        for number, (count, function) in sorted(known.items()):
            if count == 0:
                out[path, function, " ".join(text[number - 1].split())].append(number)
    return out


def read_reasons(path):
    rows, wrong = {}, []
    with open(path) as f:
        for number, line in enumerate(f, 1):
            line = line.rstrip("\n")
            if not line or line.startswith("#"):
                continue
            parts = line.split("\t")
            if len(parts) != 6 or not parts[3].isdigit():
                wrong.append("%s:%d: not six fields with a count" % (path, number))
                continue
            key = tuple(parts[:3])
            if key in rows:
                wrong.append("%s:%d: given twice" % (path, number))
            rows[key] = (int(parts[3]), parts[4], parts[5])
    return rows, wrong


def judge(missed, rows):
    wrong = []
    for key, numbers in sorted(missed.items()):
        where = "%s:%s %s: %s" % (key[0], ",".join(map(str, numbers)), key[1], key[2])
        if key not in rows:
            wrong.append("not run and no reason: " + where)
            continue
        count, kind, reason = rows[key]
        if count != len(numbers):
            wrong.append("%d not run, %d have a reason: %s" % (len(numbers), count, where))
        if kind not in CLASSES or not reason.strip():
            wrong.append("not classified: " + where)
    for key in sorted(set(rows) - set(missed)):
        wrong.append("a reason for a line that ran or is gone: %s %s: %s" % key)
    return wrong


def write_reasons(path, missed, rows):
    with open(path + ".new", "w") as f:
        f.write("# file\tfunction\tline\thow many\tclass\treason (see tools/coverage.py)\n")
        for key, numbers in sorted(missed.items()):
            count, kind, reason = rows.get(key, (0, "?", ""))
            if count != len(numbers):
                kind = "?"
            f.write("\t".join(key + (str(len(numbers)), kind, reason)) + "\n")
    os.replace(path + ".new", path)


def source(path):
    with open(path, errors="replace") as f:
        return f.read().split("\n")


def selftest():
    lines = {}
    text = {"src/a.c": ["int f(int x) {", "  if (x)", "    return grow(x);", "  return 0;", "  return 0;", "}"]}
    merge(lines, {"files": [
        {"file": "src/a.c", "lines": [{"line_number": n, "count": c, "function_name": "f"}
            for n, c in ((1, 2), (2, 2), (3, 0), (4, 0), (5, 0))]},
        {"file": "tests/t.cpp", "lines": [{"line_number": 1, "count": 0}]}]})
    # The same line in another object ran: it ran.
    merge(lines, {"files": [{"file": "src/a.c", "lines": [{"line_number": 2, "count": 0, "function_name": "f"}]}]})
    missed = unexecuted(lines, text.get)
    a, b = ("src/a.c", "f", "return grow(x);"), ("src/a.c", "f", "return 0;")
    good = {a: (1, "memory", "why"), b: (2, "guard", "why")}
    cases = [
        ("every line with a reason", good, 0),
        ("a line without one", {a: good[a]}, 1),
        ("a wrong count", {a: good[a], b: (1, "guard", "why")}, 1),
        ("an unknown class", {a: (1, "?", ""), b: good[b]}, 1),
        ("no reason given", {a: (1, "memory", " "), b: good[b]}, 1),
        ("a stale row", {**good, ("src/a.c", "f", "gone();"): (1, "guard", "why")}, 1),
    ]
    bad = [name for name, rows, want in cases if len(judge(missed, rows)) != want]
    if set(missed) != {a, b} or missed[b] != [4, 5]:
        bad.append("the lines not run")
    for name in bad:
        print("coverage: selftest: told wrongly: " + name, file=sys.stderr)
    print("coverage: %d cases, %d told wrongly" % (len(cases) + 1, len(bad)))
    return 1 if bad else 0


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("objects", nargs="?")
    p.add_argument("--reasons")
    p.add_argument("--min", type=float, default=0.0)
    p.add_argument("--write", action="store_true")
    p.add_argument("--report", help="also write every line not run to this file")
    p.add_argument("--selftest", action="store_true")
    o = p.parse_args()
    if o.selftest:
        return selftest()
    if not o.objects:
        p.error("the object directory is missing")
    lines = gather(o.objects)
    share = {f: (sum(1 for c, _ in k.values() if c), len(k)) for f, k in lines.items() if k}
    if not share:
        sys.exit("coverage: the profile names no file of src/")
    print("\n%-52s %8s %s" % ("FILE", "LINES", "COVERED"))
    for f, (ran, total) in sorted(share.items(), key=lambda i: (i[1][0] / i[1][1], i[0])):
        print("%-52s %8d %6.1f%%" % (f, total, 100.0 * ran / total))
    ran, total = (sum(s[i] for s in share.values()) for i in (0, 1))
    percent = 100.0 * ran / total
    print("%-52s %8d %6.1f%%" % ("TOTAL", total, percent))
    missed = unexecuted(lines, source)
    growth = [(k, n) for k, n in sorted(missed.items()) if GROWTH.search(k[2])]
    print("\n%d growth or capacity lines never ran" % sum(len(n) for _, n in growth))
    for key, numbers in growth:
        print("  %s:%s %s" % (key[0], ",".join(map(str, numbers)), key[2]))
    listing = ["%s:%s\t%s\t%s" % (k[0], ",".join(map(str, n)), k[1], k[2]) for k, n in sorted(missed.items())]
    if o.report:
        with open(o.report, "w") as f:
            f.write("".join(line + "\n" for line in listing))
    status = 0
    rows, wrong = read_reasons(o.reasons) if o.reasons and os.path.exists(o.reasons) else ({}, [])
    if o.write:
        write_reasons(o.reasons, missed, rows)
    elif o.reasons and os.path.exists(o.reasons):
        wrong += judge(missed, rows)
        print("\n%d lines not run, %d faults in %s" % (total - ran, len(wrong), o.reasons))
        for w in wrong:
            print("  " + w)
        status = 1 if wrong else 0
    else:
        print("\n%d lines not run, with no file of reasons to hold them against:" % (total - ran))
        for line in listing:
            print("  " + line)
    if percent < o.min:
        print("coverage: %.2f%% is under the floor of %g%%" % (percent, o.min))
        status = 1
    return status


if __name__ == "__main__":
    sys.exit(main())
