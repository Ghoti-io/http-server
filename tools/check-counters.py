#!/usr/bin/env python3
"""Fail if a number a server counts has no exact test or no row in the manual.

src/observe/counters.def names every number of the server's statistics. For
each name this requires, under tests/unit/, either

  - COUNTER_CASE("name"), a row of a table whose runner drives an exact number
    of its events and a control, or
  - COUNTER_READS("name", ...), an exact number read, and
    COUNTER_CONTROL("name", ...), 0 read where something near it happens;

and, in documentation/design.md, exactly one row of the table between the
markers "<!-- counters -->" and "<!-- /counters -->", whose first cell names it
(or its family, as `family.*`) and whose control cell is not empty. The numbers
under `net.` are the connection layer's, which tests that they are exact: they
need a row, and their names are held by a test of the table they come from.

A test or a row that names no number of the server's fails too. A name in a
comment is no test. What this cannot see is what a test does with the number:
that is the tests' own word, and documentation/design.md says what drives each.

Usage: check-counters.py [root]
"""

import re
import sys
from pathlib import Path

root = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parent.parent
problems = []

names = re.findall(r'^STAT\([^"]*"([^"]+)"',
                   (root / "src/observe/counters.def").read_text(), re.M)
if not names:
    sys.exit("check-counters: no name found in src/observe/counters.def")
if len(set(names)) != len(names):
    problems.append("a name is listed twice")


def without_comments(text):
    """@p text with its comments blank, and its strings as they were."""
    return re.sub(
        r'"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])+\'|//[^\n]*|/\*.*?\*/',
        lambda m: " " if m.group(0).startswith(("//", "/*")) else m.group(0),
        text, flags=re.S)


marks = {"CASE": set(), "READS": set(), "CONTROL": set()}
for path in sorted((root / "tests/unit").glob("*.cpp")):
    for kind, name in re.findall(
            r'\bCOUNTER_(CASE|READS|CONTROL)\(\s*"([^"]+)"', without_comments(path.read_text())):
        marks[kind].add(name)
        if name not in names:
            problems.append("%s: COUNTER_%s names %s, which is not counted"
                            % (path.name, kind, name))

design = (root / "documentation/design.md").read_text()
table = re.search(r"<!-- counters -->(.*?)<!-- /counters -->", design, re.S)
rows = []
if table is None:
    problems.append("design.md has no table of counters")
else:
    for line in table.group(1).splitlines():
        if not line.startswith("|") or re.match(r"\|[\s|:-]*$", line):
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        listed = re.findall(r"`([^`]+)`", cells[0])
        if not listed:
            continue  # the heading
        if len(cells) != 3 or not cells[1]:
            problems.append("design.md: the row of %s has no meaning" % listed[0])
        elif not cells[2]:
            problems.append("design.md: the row of %s has no control" % listed[0])
        rows += listed


def covers(pattern, name):
    if pattern.endswith("*"):
        return name.startswith(pattern[:-1])
    return name == pattern


for name in names:
    ours = not name.startswith("net.")
    if ours and name not in marks["CASE"]:
        if name not in marks["READS"]:
            problems.append("%s: no test drives an exact number of it" % name)
        if name not in marks["CONTROL"]:
            problems.append("%s: no test shows what does not move it" % name)
    found = sum(covers(r, name) for r in rows)
    if table is not None and found != 1:
        problems.append("%s: %d rows of design.md's table" % (name, found))
for row in rows:
    if not any(covers(row, name) for name in names):
        problems.append("design.md: a row for %s, which is not counted" % row)

for problem in problems:
    print("check-counters: " + problem, file=sys.stderr)
if problems:
    sys.exit(1)
print("check-counters: %d numbers, each with its tests and its row" % len(names))
