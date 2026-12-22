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
"""What a server was doing that had not ended when its time to stop was up.

look() writes it down before anything is done to the server, and says which of
these it was, since each is another's fault:

  UNDELIVERED  the server still waits for the signal, and has none pending: it
               was lost between the engine's client and the server;
  UNENDED      the server has the signal, taken or pending, and did not end;
  UNRETURNED   the container has ended, and the engine's client has not.

Where the evidence does not say, it says so (UNTOLD). It reads /proc as whoever
runs the harness: what that may not read is written down as such.

The examples wait for their signals with sigwait(), every thread having them
blocked. So SigCgt never has them, and what tells that one was taken is that the
main thread is no longer in that wait.
"""

import json
import os
import subprocess
import time

UNDELIVERED = "the signal was never delivered to the server"
UNENDED = "the server received the signal and did not end"
UNRETURNED = "the server ended and the engine did not return"
UNTOLD = "whether the server received the signal is not known"

# How long the engine may take to answer one question.
ENGINE_LIMIT = 20
FIELDS = ("State", "Threads", "SigPnd", "ShdPnd", "SigBlk", "SigIgn", "SigCgt")


def read(path):
    try:
        with open(path, errors="replace") as f:
            return f.read().strip()
    except OSError as why:
        return "<%s>" % why.strerror


def status_of(path):
    """FIELDS of a /proc status file, as far as it has them."""
    pairs = (l.split(":", 1) for l in read(path).split("\n") if ":" in l)
    return {k: v.strip() for k, v in pairs if k in FIELDS}


def process(pid):
    """The lines that say what process @p pid is doing, each thread of it."""
    base = "/proc/%d/" % pid
    s = status_of(base + "status")
    lines = ["pid %d (%s): %s" % (
        pid, read(base + "comm"),
        ", ".join("%s %s" % (f, s[f]) for f in FIELDS if f in s) or "gone")]
    try:
        threads = sorted(os.listdir(base + "task"), key=int)
    except OSError:
        threads = []
    for tid in threads:
        t = base + "task/%s/" % tid
        lines.append("  thread %s (%s): %s, SigPnd %s, wchan %s, syscall %s, "
                     "stack %s" % (
                         tid, read(t + "comm"),
                         status_of(t + "status").get("State", "gone"),
                         status_of(t + "status").get("SigPnd", "?"),
                         read(t + "wchan") or "-",
                         read(t + "syscall")[:60] or "-",
                         " < ".join(read(t + "stack").split("\n"))[:400]
                         or "-"))
    return lines


def below(pid):
    """@p pid and every process under it, parents first."""
    children = {}
    for name in os.listdir("/proc"):
        if name.isdigit():
            # The name in it may have spaces, and ends at the last parenthesis.
            stat = read("/proc/%s/stat" % name).rpartition(")")[2].split()
            # One that has just gone leaves the reason it could not be read.
            if len(stat) > 1 and stat[1].isdigit():
                children.setdefault(int(stat[1]), []).append(int(name))
    found = [pid]
    for p in found:
        found += sorted(children.get(p, []))
    return found


def ask(command):
    """(what the engine said, or None if it never did; its error; seconds)."""
    t0 = time.monotonic()
    try:
        r = subprocess.run(command, capture_output=True, text=True,
                           timeout=ENGINE_LIMIT)
        said, err = r.stdout.strip(), r.stderr.strip()
    except subprocess.TimeoutExpired:
        said, err = None, "no answer in %d s" % ENGINE_LIMIT
    return said, err, time.monotonic() - t0


def has(mask, sig):
    try:
        return bool(int(mask, 16) >> (sig - 1) & 1)
    except (TypeError, ValueError):
        return False


def judge(state, err, server, sig):
    """Which of the four it was. @p state is the engine's of the container, or
    None; @p err what it said instead; @p server the server's process id, or
    None."""
    if state is None:
        return UNRETURNED if "no such" in err.lower() else UNTOLD
    if not state.get("Running"):
        return UNRETURNED
    if server is None:
        return UNTOLD
    base = "/proc/%d/" % server
    s = status_of(base + "status")
    if has(s.get("SigPnd"), sig) or has(s.get("ShdPnd"), sig):
        return UNENDED
    wait = read(base + "task/%d/wchan" % server)
    if "sigtimedwait" in wait:
        return UNDELIVERED
    if not wait.startswith("<") and wait not in ("", "0") and \
            has(s.get("SigBlk"), sig):
        return UNENDED
    # Its first thread runs, or may not be looked into, or it is no program
    # that waits for its signals.
    return UNENDED if has(s.get("SigBlk"), sig) and \
        s.get("State", "").startswith("R") else UNTOLD


def look(cmd, program, client, sig, since, log=None):
    """(which it was, all that was seen) of the container that @p cmd, a
    command line made by lifetime.py, runs the server @p program in. The
    engine's client is the process @p client and was sent @p sig @p since
    seconds ago. @p log is the file the server writes its events to, if any."""
    at = cmd.index("--name")
    engine, name = cmd[at - 4], cmd[at + 1]
    said, err, took = ask([engine, "inspect", "--type", "container", "-f",
                           "{{json .State}}", name])
    try:
        state = json.loads(said) if said else None
    except ValueError:
        state = None
    lines = ["signal %d was sent %.1f s ago and the engine's client has not "
             "returned" % (sig, since),
             "the engine's answer on %s, in %.2f s: %s" % (
                 name, took, " ".join((said or err or "nothing").split()))]
    server = None
    if state and state.get("Running") and state.get("Pid"):
        for pid in below(int(state["Pid"])):
            lines += process(pid)
            if read("/proc/%d/comm" % pid) == program[:15]:
                server = pid
    lines.append("the engine's client:")
    for pid in below(client):
        lines += process(pid)
    if log:
        begun = [l for l in read(log).split("\n") if "kind=stop_begun" in l]
        lines.append("the server's log of its stop: %s"
                     % (begun[-1] if begun else "nothing"))
    return judge(state, err, server, sig), "\n  ".join(lines)
