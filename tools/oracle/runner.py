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
"""Runs many named commands at once and counts what came of each name.

    runner.py --selftest    the controls below, against this file
    runner.py --plants      the same controls against copies of this file with
                            one of its safeguards taken away: each must fail

interop.py runs its cases and plants through this; nothing here knows what
they are. A task is a command and a name. The command says how it went by
writing one word, "ok" or "failed", to the file $RUNNER_VERDICT names, and
that word is the only thing believed: a command that ends without it, whatever
its exit status, was lost, and one that is still running at its limit is
stopped and has failed. A third word, "no container", says that the engine
started nothing: it fails the run under that name, and nothing is tried again.

What a run is worth is not asked of the tasks that ran but of the names that
were to run (tally): each must have its verdicts, "ok" every one, exactly as
many as were asked for. A name nobody scheduled, a worker that died and a
verdict given twice are each a problem that says the name.

A task also says how many containers it has at the same time at most, and those
that run together never say more than the run's bound: an engine asked for many
at once fails some of them, and a bound on the tasks alone does not say how many
that is. The task is given that many slots ($RUNNER_SLOTS, a directory), and
lifetime.py starts no container without one, so what it said is held to. All
the tasks of a run, and of a run inside one of them, start their containers
one at a time ($RUNNER_STARTS, a file).

A task's output goes to a file and is shown when the task ends (all of it when
it failed). A line is printed when a task starts and ends and, each minute,
for what is still running, so that a run that hangs shows where.

Quiet tasks, those that judge seconds, run after every other has ended, a few
together and nothing beside them.
"""

import argparse
import collections
import concurrent.futures
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))

# The copies that --plants makes of this file are elsewhere; this is not.
LIFETIME = os.environ.get("RUNNER_LIFETIME") or \
    os.path.join(HERE, "lifetime.py")

QUIET_JOBS = 4
# Past its limit a task has this long, after SIGTERM, to put away what it
# started (its containers) before it is killed.
GRACE = 90
BEAT = 60
CPUS_PER_JOB = 4
GIB_PER_JOB = 3
MOST_JOBS = 12

OK, FAILED, LOST, STUCK, UNRUN = "ok", "failed", "lost", "stuck", "not run"
# The engine made no container: neither ok nor the case's own failure.
NO_CONTAINER = "no container"
CONTAINERS_PER_JOB = 2


class Task:
    """@p name is what is counted. @p needs names tasks that must have ended
    "ok" before this one starts: when one has not, this one is not run and has
    failed. @p containers is how many containers it has at once at most. @p
    cost is about how long it takes, in seconds: the longest start
    first."""

    def __init__(self, name, argv, limit, cost=10, quiet=False, needs=(),
                 env=None, cleanup=None, containers=0):
        self.containers = containers
        self.name, self.argv, self.limit = name, list(argv), limit
        self.cost, self.quiet, self.needs = cost, quiet, tuple(needs)
        self.env, self.cleanup = env or {}, cleanup


class Result:
    def __init__(self, name, word, seconds, said, why=""):
        self.name, self.word, self.seconds = name, word, seconds
        self.said, self.why = said, why


def memory_available():
    """GiB that can be used now, or None where the system does not say."""
    try:
        with open("/proc/meminfo") as f:
            for line in f:
                if line.startswith("MemAvailable:"):
                    return int(line.split()[1]) / (1 << 20)
    except OSError:
        pass
    return None


def default_jobs(cpus=None, memory=None):
    """A quarter of the CPUs, one job for each 3 GiB available, at most 12."""
    cpus = cpus or len(os.sched_getaffinity(0))
    memory = memory if memory is not None else memory_available()
    jobs = min(cpus // CPUS_PER_JOB, MOST_JOBS)
    if memory is not None:
        jobs = min(jobs, int(memory // GIB_PER_JOB))
    return max(1, jobs)


def default_containers(jobs):
    """Two for each job, a server and its peer; inside a task of another run,
    what that task may have."""
    slots = os.environ.get("RUNNER_SLOTS")
    if slots:
        return max(1, len(os.listdir(slots)))
    return CONTAINERS_PER_JOB * max(2, jobs)


def tally(names, results):
    """What is wrong with @p results as an account of @p names, in which a
    name stands as often as it was to be run; empty when nothing is."""
    problems = []
    want = collections.Counter(names)
    got = {}
    for r in results:
        got.setdefault(r.name, []).append(r)
    if not want:
        problems.append("nothing was to be run, which is not a pass")
    for name, n in want.items():
        mine = got.get(name, [])
        for r in mine:
            if r.word != OK:
                problems.append("%s: %s%s" % (
                    name, r.word, ": " + r.why if r.why else ""))
        if len(mine) != n:
            problems.append("%s: %d verdicts, not %d" % (name, len(mine), n))
    for name in got:
        if name not in want:
            problems.append("%s: a verdict for a name that was not to be run"
                            % name)
    return problems


class Run:
    def __init__(self, tasks, jobs, quiet_jobs=QUIET_JOBS, say=None,
                 grace=GRACE, beat=BEAT, prefix="runner", containers=None):
        self.containers = containers or default_containers(jobs)
        self.waiting = sorted(tasks, key=lambda t: -t.cost)
        self.jobs, self.quiet_jobs = max(1, jobs), max(1, quiet_jobs)
        self.grace, self.beat, self.prefix = grace, beat, prefix
        self.say = say or (lambda line: print(line, flush=True))
        self.running = []
        self.results = []
        self.work = tempfile.mkdtemp(prefix="ghsrv-runner-")
        self.count = 0

    # ---- one task ----

    def start(self, task):
        self.count += 1
        base = os.path.join(self.work, "%04d" % self.count)
        verdict, log = base + ".verdict", base + ".log"
        env = dict(os.environ, PYTHONUNBUFFERED="1", **task.env)
        env["RUNNER_VERDICT"] = verdict
        env["RUNNER_SLOTS"] = slots = base + ".slots"
        env.setdefault("RUNNER_STARTS", os.path.join(self.work, "starts"))
        os.mkdir(slots)
        for n in range(task.containers):
            open(os.path.join(slots, "%02d" % n), "w").close()
        with open(log, "wb") as out:
            proc = subprocess.Popen(task.argv, stdin=subprocess.DEVNULL,
                                    stdout=out, stderr=subprocess.STDOUT,
                                    env=env, start_new_session=True)
        self.running.append((task, proc, verdict, log, time.monotonic()))
        self.say("%s: %s: started (%d running, %d waiting)" % (
            self.prefix, task.name, len(self.running), len(self.waiting)))

    def stop(self, proc):
        """End @p proc and everything in its group: all of it is asked first,
        so that each can put away what it started, then killed."""
        self.signal_group(proc, signal.SIGTERM)
        end = time.monotonic() + self.grace
        while time.monotonic() < end:
            proc.poll()     # The leader is ours to reap; the rest are not.
            if not self.signal_group(proc, 0):
                break
            time.sleep(0.05)
        self.signal_group(proc, signal.SIGKILL)
        proc.wait()

    @staticmethod
    def signal_group(proc, sig):
        """Whether anything was there to be sent @p sig."""
        try:
            os.killpg(proc.pid, sig)
        except (ProcessLookupError, PermissionError):
            return False
        return True

    def ended(self, entry, stuck):
        task, proc, verdict, log, began = entry
        self.running.remove(entry)
        seconds = time.monotonic() - began
        self.signal_group(proc, signal.SIGKILL)
        try:
            with open(verdict) as f:
                word = f.read().strip()
        except OSError:
            word = ""
        with open(log, errors="replace") as f:
            said = f.read()
        why = ""
        if stuck:
            word, why = STUCK, "it did not end in %d s" % task.limit
        elif word not in (OK, FAILED, NO_CONTAINER):
            word, why = LOST, "it ended with status %s and no verdict" % (
                proc.returncode)
        self.record(task, word, seconds, said, why)

    def record(self, task, word, seconds, said, why=""):
        self.results.append(Result(task.name, word, seconds, said, why))
        if task.cleanup is not None:
            task.cleanup()
        if said and not said.endswith("\n"):
            said += "\n"
        self.say("%s%s: %s: %s%s (%d s; %d running, %d waiting)" % (
            said, self.prefix, task.name,
            word if word == OK else word.upper(), ": " + why if why else "",
            seconds, len(self.running), len(self.waiting)))

    # ---- all of them ----

    def ready(self):
        """The next task that may start now, taken from the queue; None when
        there is none. One whose need did not end well is recorded."""
        done = {r.name: r.word for r in self.results}
        loud_left = any(not t.quiet for t in self.waiting) or \
            any(not e[0].quiet for e in self.running)
        for task in list(self.waiting):
            bad = [n for n in task.needs if done.get(n, OK) != OK]
            if bad:
                self.waiting.remove(task)
                self.record(task, UNRUN, 0, "", "%s was not ok" % bad[0])
                continue
            if any(n not in done for n in task.needs):
                continue
            if task.quiet and loud_left:
                continue
            if task.containers > self.containers:
                self.waiting.remove(task)
                self.record(task, UNRUN, 0, "", "it has %d containers at "
                            "once, and %d is the bound"
                            % (task.containers, self.containers))
                continue
            if task.containers + sum(
                    e[0].containers for e in self.running) > self.containers:
                continue
            if len(self.running) >= (self.quiet_jobs if task.quiet
                                     else self.jobs):
                return None
            self.waiting.remove(task)
            return task
        return None

    def go(self):
        """Runs everything; returns the results."""
        said_at = time.monotonic()
        try:
            while self.waiting or self.running:
                task = self.ready()
                while task is not None:
                    self.start(task)
                    task = self.ready()
                if not self.running and self.waiting:
                    # Only what waits for a name that is not in the run.
                    for task in list(self.waiting):
                        self.waiting.remove(task)
                        self.record(task, UNRUN, 0, "", "what it needs is "
                                    "not to be run")
                    break
                time.sleep(0.05)
                now = time.monotonic()
                for entry in list(self.running):
                    if entry[1].poll() is not None:
                        self.ended(entry, False)
                    elif now - entry[4] > entry[0].limit:
                        self.stop(entry[1])
                        self.ended(entry, True)
                if now - said_at >= self.beat:
                    said_at = now
                    self.say("%s: running: %s; %d waiting" % (
                        self.prefix, ", ".join("%s %d s" % (
                            e[0].name, now - e[4]) for e in self.running),
                        len(self.waiting)))
            return self.results
        finally:
            # Interrupted: every worker is asked before any is waited for.
            for entry in self.running:
                self.signal_group(entry[1], signal.SIGTERM)
            for entry in list(self.running):
                self.stop(entry[1])
            shutil.rmtree(self.work, ignore_errors=True)


# ---- The controls ------------------------------------------------------------------

def _python(code):
    return [sys.executable, "-c", "import os, sys, time, signal, subprocess\n"
            "def verdict(w):\n"
            "  open(os.environ['RUNNER_VERDICT'], 'w').write(w)\n" + code]


def _alive(path):
    """Whether the process whose number is in @p path is there."""
    try:
        with open(path) as f:
            pid = int(f.read())
        with open("/proc/%d/stat" % pid) as f:
            return f.read().rpartition(")")[2].split()[0] != "Z"
    except (OSError, ValueError):
        return False


# Puts something away when it is asked to stop, which takes it a moment.
_AWAY = '''
import signal, sys, time
def away(*_):
    time.sleep(0.5)
    open(%r, "w").close()
    sys.exit(0)
signal.signal(signal.SIGTERM, away)
time.sleep(300)
'''


def selftest():
    """{control: None, or what is wrong}."""
    out = {}
    quiet = []
    scratch = tempfile.mkdtemp(prefix="ghsrv-runner-control-")
    good = _python("verdict('ok')")

    def run(tasks, jobs=4, **how):
        return Run(tasks, jobs, say=quiet.append, grace=how.pop("grace", 2),
                   **how).go()

    def expect(control, names, results, *want):
        """The tally must have as many problems as @p want, each beginning
        with one of them."""
        got = tally(names, results)
        ok = len(got) == len(want) and all(
            g.startswith(w) for g, w in zip(got, want))
        out[control] = None if ok else "the tally says %r, not %r" % (
            got, list(want))

    try:
        three = [Task(n, good, 30) for n in "abc"]
        expect("clean", list("abc"), run(three))
        # A worker that dies, by a signal and quietly, before it says how it
        # went; exit status 0 is no verdict.
        expect("lost", ["a", "killed", "quit"], run([
            Task("a", good, 30),
            Task("killed", _python("os.kill(os.getpid(), signal.SIGKILL)"), 30),
            Task("quit", _python("sys.exit(0)"), 30)]),
            "killed: lost: it ended with status -9", "quit: lost")
        expect("failed", ["a", "bad"], run([
            Task("a", good, 30), Task("bad", _python("verdict('failed')"), 30)]),
            "bad: failed")
        expect("word", ["odd"], run([Task("odd", _python("verdict('okay')"),
                                          30)]), "odd: lost")
        expect("skipped", list("abcd"), run(three), "d: 0 verdicts, not 1")
        expect("twice", list("abc"), run(three + [Task("b", good, 30)]),
               "b: 2 verdicts, not 1")
        expect("unlisted", list("ab"), run(three), "c: a verdict for a name")
        expect("empty", [], run([]), "nothing was to be run")
        # One that never ends, deaf to SIGTERM, and has said "ok" already; and
        # a child of its own, which must go with it.
        pid = os.path.join(scratch, "pid")
        began = time.monotonic()
        stuck = run([Task("a", good, 30), Task("stuck", _python(
            "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
            "p = subprocess.Popen(['sleep', '300'])\n"
            "open(%r, 'w').write(str(p.pid))\nverdict('ok')\ntime.sleep(300)"
            % pid), 2)], grace=1)
        expect("stuck", ["a", "stuck"], stuck, "stuck: stuck: it did not end")
        if out["stuck"] is None and time.monotonic() - began > 15:
            out["stuck"] = "it took %d s to stop it" % (time.monotonic() - began)
        time.sleep(0.2)
        out["stuck-child"] = None if os.path.exists(pid) and not _alive(pid) \
            else "the child of a task that was stopped is still there"
        # What a stopped task started is asked too, and given time: a child
        # that puts something away when asked has done it.
        away = os.path.join(scratch, "away")
        run([Task("asked", _python(
            "subprocess.Popen([sys.executable, '-c', %r])\n"
            "time.sleep(300)" % (_AWAY % away)), 2)], grace=5)
        out["stuck-child-asked"] = None if os.path.exists(away) else \
            "a child was killed before it put away what it had"
        # A child that outlives its task and holds its output open.
        began = time.monotonic()
        held = run([Task("a", _python(
            "subprocess.Popen(['sleep', '60'])\nverdict('ok')"), 40)])
        expect("held-output", ["a"], held)
        if out["held-output"] is None and time.monotonic() - began > 20:
            out["held-output"] = "the run waited for a child's output"
        # A quiet task has nothing loud beside it, and starts after all of it.
        marks = os.path.join(scratch, "marks")
        note = "open(%r, 'a').write(%%r + ' ')\n" % marks
        both = [Task("quiet", _python(note % "Q" + "verdict('ok')"), 30,
                     cost=99, quiet=True)] + [
            Task("loud%d" % i, _python("time.sleep(0.3)\n" + note % "L"
                                       + "verdict('ok')"), 30)
            for i in range(3)]
        expect("quiet", [t.name for t in both], run(both))
        with open(marks) as f:
            order = f.read().split()
        if out["quiet"] is None and order != ["L", "L", "L", "Q"]:
            out["quiet"] = "the order was %r" % order
        # What needs a task that failed does not run and does not pass.
        expect("needs", ["bad", "after"], run([
            Task("after", good, 30, cost=99, needs=["bad"]),
            Task("bad", _python("verdict('failed')"), 30)]),
            "bad: failed", "after: not run: bad was not ok")
        # The bound on how many run at once.
        most = os.path.join(scratch, "most")
        os.mkdir(most)
        crowd = [Task("t%d" % i, _python(
            "p = os.path.join(%r, str(os.getpid()))\nopen(p, 'w').close()\n"
            "time.sleep(0.4)\nn = len(os.listdir(%r))\nos.unlink(p)\n"
            "verdict('ok' if n <= 2 else 'failed')" % (most, most)), 30)
            for i in range(6)]
        expect("jobs", [t.name for t in crowd], run(crowd, jobs=2))
        # And on the containers they have, by what each says of itself.
        big = [Task("c%d" % i, _python(
            "p = os.path.join(%r, 'c%%d' %% os.getpid())\nopen(p, 'w').close()\n"
            "time.sleep(0.4)\nn = len(os.listdir(%r))\nos.unlink(p)\n"
            "k = len(os.listdir(os.environ['RUNNER_SLOTS']))\n"
            "verdict('ok' if n <= 2 and k == 3 else 'failed')"
            % (most, most)), 30, containers=3) for i in range(5)]
        expect("containers", [t.name for t in big],
               run(big, jobs=5, containers=7))
        expect("containers-over", ["wide"], run(
            [Task("wide", good, 30, containers=9)], containers=8),
            "wide: not run: it has 9 containers")
        expect("no-container", ["none"], run(
            [Task("none", _python("verdict('no container')"), 30)]),
            "none: no container")
        # A command holds its slot while it runs, and one too many is refused.
        slots = os.path.join(scratch, "slots")
        os.mkdir(slots)
        open(os.path.join(slots, "00"), "w").close()
        inside = [sys.executable, "-B", LIFETIME, "--within", slots]
        first = subprocess.Popen(inside + ["sh", "-c", "echo in; read x"],
                                 stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        first.stdout.readline()
        second = subprocess.run(inside + ["true"], capture_output=True)
        first.communicate(b"\n")
        third = subprocess.run(inside + ["true"], capture_output=True)
        seen = (first.returncode, second.returncode, third.returncode)
        out["slots"] = None if seen == (0, 120, 0) else "%r" % (seen,)
        # Two tasks at once start their containers one after the other. This
        # engine says that one runs half a second after it was asked for it,
        # and the container of the first outlasts the start of the second.
        engine = os.path.join(scratch, "engine")
        with open(engine, "w") as f:
            f.write("#!/bin/sh\ncd %s\nif [ $1 = run ]; then\n"
                    "echo S >>starts; sleep 0.5; echo R >>starts; >$3.runs\n"
                    "sleep 1.5; echo E >>starts\n"
                    "elif [ -e $4.runs ]; then echo running; fi\n" % scratch)
        os.chmod(engine, 0o755)
        run([Task("s%d" % n, [sys.executable, "-B", "-c",
                              "import os, subprocess, sys\n"
                              "subprocess.run([sys.executable, '-B', %r, "
                              "'--within', os.environ['RUNNER_SLOTS'], %r, "
                              "'run', '--name', 'n%d'])" % (
                                  LIFETIME, engine, n)], 30,
                  containers=1)
             for n in range(2)], jobs=2)
        with open(os.path.join(scratch, "starts")) as f:
            order = "".join(f.read().split())
        out["starts"] = None if order == "SRSREE" else "the order was " + order
        sizes = [default_jobs(32, 100), default_jobs(4, 100),
                 default_jobs(1, 0.5), default_jobs(64, 7),
                 default_jobs(256, 999)]
        out["default-jobs"] = None if sizes == [8, 1, 1, 2, 12] \
            else "%r" % sizes
        shown = "\n".join(quiet)
        out["live"] = None if "runner: stuck: started" in shown and \
            "runner: bad: FAILED" in shown else "a task's lines are missing"
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
    return out


# name: (text, replacement, the control that must fail). Each text is split
# so that an entry's own is not a second occurrence.
PLANTS = {
    "lost-taken-for-ok": (
        "            word, why = LOST, " '"it ended with status %s and no verdict" % (\n'
        "                proc.returncode)",
        "            word = OK", "lost"),
    "skipped-name-unseen": (
        "        if len(mine) " "!= n:", "        if len(mine) > n:", "skipped"),
    "verdict-twice-unseen": (
        "        if len(mine) " "!= n:", "        if len(mine) < n:", "twice"),
    "unlisted-name-unseen": (
        "        if name not " "in want:", "        if False:", "unlisted"),
    "empty-run-passes": (
        "    if not " "want:", "    if False:", "empty"),
    "limit-not-kept": (
        "elif now - entry[4] > " "entry[0].limit:",
        "elif now - entry[4] > 10 * entry[0].limit:", "stuck"),
    "stuck-verdict-believed": (
        "        if " "stuck:\n", "        if stuck and word != OK:\n", "stuck"),
    "child-left": (
        "            os.killpg(proc.pid, " "sig)",
        "            os.kill(proc.pid, sig)", "stuck-child"),
    "child-unasked": (
        "        self.signal_group(proc, " "signal.SIGTERM)",
        "        proc.send_signal(signal.SIGTERM)", "stuck-child-asked"),
    "child-not-waited-for": (
        "            if not " "self.signal_group(proc, 0):",
        "            if proc.returncode is not None:", "stuck-child-asked"),
    "quiet-in-the-crowd": (
        "            if task.quiet and " "loud_left:", "            if False:",
        "quiet"),
    "need-not-looked-at": (
        "            if " "bad:\n", "            if False:\n", "needs"),
    "jobs-unbounded": (
        "            if len(self.running) >= " "(self.quiet_jobs if task.quiet\n",
        "            if len(self.running) >= 99 + (self.quiet_jobs if task.quiet\n",
        "jobs"),
    "containers-unbounded": (
        "                    e[0].containers for e in " "self.running) > ",
        "                    0 * e[0].containers for e in self.running) > ",
        "containers"),
    "starts-together": (
        '        env.setdefault("RUNNER_STARTS", ' 'os.path.join(self.work, "starts"))\n',
        "", "starts"),
    "containers-over-forever": (
        "            if task.containers > " "self.containers:",
        "            if False:", "containers-over"),
    "no-container-believed": (
        "            if r.word != " "OK:",
        "            if r.word not in (OK, NO_CONTAINER):", "no-container"),
}


def report(results, out=sys.stdout):
    for name, why in results.items():
        print("  %s  runner/%s%s" % ("ok  " if why is None else "FAIL", name,
                                     "" if why is None else ": " + why), file=out)
    return 1 if any(results.values()) or not results else 0


def plant(name, text):
    """What came of plant @p name: (whether it was caught, what to say)."""
    old, new, must = PLANTS[name]
    if text.count(old) != 1:
        return False, "its text occurs %d times (a stale plant)" % \
            text.count(old)
    scratch = tempfile.mkdtemp(prefix="ghsrv-runner-plant-")
    try:
        path = os.path.join(scratch, "runner.py")
        with open(path, "w") as f:
            f.write(text.replace(old, new))
        r = subprocess.run([sys.executable, "-B", path, "--selftest"],
                           capture_output=True, text=True, timeout=600,
                           env=dict(os.environ, RUNNER_LIFETIME=LIFETIME))
        if r.returncode != 0 and "FAIL  runner/%s:" % must in r.stdout:
            return True, "caught by %s" % must
        return False, "NOT caught by %s:\n%s%s" % (must, r.stdout,
                                                   r.stderr[-800:])
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


def plants():
    with open(os.path.abspath(__file__)) as f:
        text = f.read()
    bad = 0
    # Each is nearly all waiting.
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        for name, (ok, said) in zip(PLANTS, pool.map(
                lambda n: plant(n, text), PLANTS)):
            print("runner-plants: %s: %s" % (name, said))
            bad |= not ok
    return int(bad)


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--plants", action="store_true")
    a = ap.parse_args(argv)
    if not (a.selftest or a.plants):
        ap.error("one of --selftest, --plants")
    bad = report(selftest()) if a.selftest else 0
    return bad or (plants() if a.plants else 0)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
