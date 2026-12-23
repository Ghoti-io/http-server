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
"""Run GoogleTest programs under an instrument, several at once.

    run-tests.py [options] PROGRAM...
    run-tests.py --selftest

  --title TEXT      what the report calls the run
  --wrapper WORDS   put before each program (valgrind and its options)
  --logs DIR        one log for each program (default: a temporary directory)
  --jobs N          programs at a time (default: the processors this may use)
  --timeout S       the longest one program may take (default 1800)
  --env NAME=VALUE  set for the programs and not for this one; may be repeated
  --filter F        passed to every program as --gtest_filter

Every program is run, whatever the ones before it did, so that one run names
everything that is wrong. A program passes when it exits 0 and says that it
ran at least one test and that every one it ran passed or was skipped. One
that fails, is ended by a signal, runs past its time, runs no test, or stops
without a summary is a failure, and the end of its log is printed. Skipped
tests are named: a gate that skips is measuring less than its name says.

Exit 0: every program passed. Exit 1: one
did not. Exit 2: nothing could be run.
"""

import argparse
import concurrent.futures
import os
import re
import shlex
import signal
import subprocess
import sys
import tempfile
import time

RAN = re.compile(r"^\[=+\] (\d+) tests? from \d+ test suites? ran\.", re.M)
PASSED = re.compile(r"^\[  PASSED  \] (\d+) tests?\.", re.M)
SKIPPED = re.compile(r"^\[  SKIPPED \] ([\w/]+\.[\w/]+)$", re.M)
FAILED = re.compile(r"^\[  FAILED  \] ([\w/]+\.[\w/]+)(?:,.*)?$", re.M)
FOUND = re.compile(r"ERROR: \w+Sanitizer|WARNING: \w+Sanitizer|runtime error:|Failure$|^terminate called"
    # Valgrind's own.
    r"|^==\d+== (?:Invalid |Conditional jump|Use of uninit|Syscall param|Mismatched |Source and dest|Argument |Process terminating)")
TAIL = 60


def judge(status, text):
    """(why it failed or None, tests run, skipped names) of one log."""
    ran = RAN.findall(text)
    passed = PASSED.findall(text)
    skipped = sorted(set(SKIPPED.findall(text)))
    count = int(ran[-1]) if ran else 0
    if status is None:
        return "ran past its time", count, skipped
    if status < 0:
        try:
            name = signal.Signals(-status).name
        except ValueError:
            name = "signal %d" % -status
        return "ended by %s" % name, count, skipped
    if status != 0:
        names = sorted(set(FAILED.findall(text)))
        return "exit %d%s" % (status, (": " + " ".join(names)) if names else ""), count, skipped
    if not ran or not passed:
        return "exit 0 with no summary", count, skipped
    if count == 0:
        return "ran no test", count, skipped
    if int(passed[-1]) + len(skipped) != count:
        return "%d ran, %s passed, %d skipped" % (count, passed[-1], len(skipped)), count, skipped
    return None, count, skipped


def run(program, options):
    log = os.path.join(options.logs, os.path.basename(program) + ".log")
    command = shlex.split(options.wrapper) + [program, "--gtest_color=no"]
    if options.filter:
        command.append("--gtest_filter=" + options.filter)
    began = time.monotonic()
    with open(log, "wb") as out:
        try:
            # A session of its own, so that what a program started ends with it.
            process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=out,
                stderr=subprocess.STDOUT, start_new_session=True,
                env=dict(os.environ, **dict(e.split("=", 1) for e in options.env)))
        except OSError as e:
            out.write(("cannot start: %s\n" % e).encode())
            return program, "cannot start: %s" % e.strerror, 0, [], 0.0, log
        try:
            status = process.wait(options.timeout)
        except subprocess.TimeoutExpired:
            status = None
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
        process.wait()
    with open(log, errors="replace") as f:
        why, count, skipped = judge(status, f.read())
    return program, why, count, skipped, time.monotonic() - began, log


def run_all(options, out):
    os.makedirs(options.logs, exist_ok=True)
    total = 0
    failures = []
    skips = []
    began = time.monotonic()
    names = [os.path.basename(p) for p in options.programs]
    if len(set(names)) != len(names):
        print("run-tests: a program is named twice", file=out)
        return 2
    with concurrent.futures.ThreadPoolExecutor(options.jobs) as pool:
        futures = [pool.submit(run, p, options) for p in options.programs]
        for done in concurrent.futures.as_completed(futures):
            program, why, count, skipped, seconds, log = done.result()
            name = os.path.basename(program)
            total += count
            skips += ["%s: %s" % (name, s) for s in skipped]
            print("%-34s %6d tests %8.1fs  %s" % (name, count, seconds,
                "ok" if why is None else "FAILED (%s)" % why), file=out, flush=True)
            if why is not None:
                failures.append((name, why, log))
    for name, why, log in sorted(failures):
        print("\n=== %s: %s (%s)" % (name, why, log), file=out)
        with open(log, errors="replace") as f:
            lines = f.read().splitlines()
        # An instrument says what it found first and where last, so the lines
        # that name the finding are shown even when they are not at the end.
        found = [line for line in lines[:-TAIL] if FOUND.search(line)]
        for line in found[:3] + lines[-TAIL:]:
            print("    " + line, file=out)
    for s in sorted(skips):
        print("skipped: %s" % s, file=out)
    print("\n%s: %d programs, %d tests, %d skipped, %d programs failed, %.0fs" % (
        options.title, len(names), total, len(skips), len(failures),
        time.monotonic() - began), file=out)
    if failures:
        print("%s: FAILED, again with TEST_ONLY='%s'" % (options.title,
            " ".join(sorted(f[0] for f in failures))), file=out)
    return 1 if failures else 0


FAKE = """#!/bin/sh
summary() { echo "[==========] $1 tests from 1 test suite ran. (1 ms total)"; echo "[  PASSED  ] $2 tests."; }
case $(basename "$0") in
good) summary 3 3;;
skips) summary 3 2; echo "[  SKIPPED ] 1 test, listed below:"; echo "[  SKIPPED ] A.B";;
fails) summary 3 2; echo "[  FAILED  ] 1 test, listed below:"; echo "[  FAILED  ] A.C"; exit 1;;
crashes) kill -SEGV $$;;
hangs) sleep 30;;
none) summary 0 0;;
silent) ;;
short) summary 3 2;;
reports) echo "==1==ERROR: AddressSanitizer: planted"; yes | head -200; summary 3 3; exit 66;;
esac
"""


def selftest():
    """Each way a program can fail to pass, and the two ways it passes."""
    import io
    want = {"good": None, "skips": None, "fails": "exit 1: A.C", "crashes": "ended by SIGSEGV",
        "hangs": "ran past its time", "none": "ran no test", "silent": "exit 0 with no summary",
        "short": "3 ran, 2 passed, 0 skipped", "reports": "exit 66", "absent": "cannot start"}
    wrong = []
    with tempfile.TemporaryDirectory() as d:
        for name in want:
            if name != "absent":
                path = os.path.join(d, name)
                with open(path, "w") as f:
                    f.write(FAKE)
                os.chmod(path, 0o755)
        for name, why in want.items():
            options = argparse.Namespace(title="selftest", wrapper="", filter="", timeout=2, env=[],
                jobs=2, logs=os.path.join(d, "logs"), programs=[os.path.join(d, name)])
            out = io.StringIO()
            status = run_all(options, out)
            text = out.getvalue()
            if status != (0 if why is None else 1) or (why and "FAILED (%s" % why not in text):
                wrong.append("%s: status %d, wanted %s\n%s" % (name, status, why or "ok", text))
            if name == "reports" and "AddressSanitizer: planted" not in text:
                wrong.append("what an instrument found is not shown when much follows it")
        # A failure does not end the run, and the tally holds everything.
        options.programs = [os.path.join(d, n) for n in ("fails", "good", "skips")]
        options.jobs = 1
        out = io.StringIO()
        if run_all(options, out) != 1 or "3 programs, 9 tests, 1 skipped, 1 programs failed" not in out.getvalue():
            wrong.append("after a failure: " + out.getvalue())
        if "skipped: skips: A.B" not in out.getvalue():
            wrong.append("a skipped test is not named")
    for w in wrong:
        print("run-tests: selftest: " + w, file=sys.stderr)
    print("run-tests: %d ways to pass or fail, %d told wrongly" % (len(want), len(wrong)))
    return 1 if wrong else 0


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--title", default="tests")
    p.add_argument("--wrapper", default="")
    p.add_argument("--logs")
    p.add_argument("--jobs", type=int, default=0)
    p.add_argument("--timeout", type=float, default=1800)
    p.add_argument("--filter", default="")
    p.add_argument("--env", action="append", default=[])
    p.add_argument("--selftest", action="store_true")
    p.add_argument("programs", nargs="*")
    options = p.parse_args()
    if options.selftest:
        return selftest()
    if not options.programs:
        print("run-tests: no program to run", file=sys.stderr)
        return 2
    options.jobs = options.jobs or len(os.sched_getaffinity(0))
    options.logs = options.logs or tempfile.mkdtemp(prefix="run-tests.")
    return run_all(options, sys.stdout)


if __name__ == "__main__":
    sys.exit(main())
