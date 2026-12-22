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
"""No container a harness starts may outlive it for long.

A container belongs to the engine, not to the process that asked for it: a
harness that is killed, crashes or stops early leaves it running. So each one
gets two things:

  a lifetime bound INSIDE it: `--init`, and its command run under coreutils
  `timeout --signal=KILL`, which holds even when the harness is SIGKILLed.
  `--foreground` has it pass a signal on once: without it the command gets it
  from `timeout` and again as one of its process group;

  removal by name on exit, on an exception, on SIGTERM and on SIGINT, of the
  names this process registered and no others.

A third thing keeps the engine from being asked for more than it can do at
once. A scheduler that bounds the containers of a whole run gives each harness
a directory of slots ($RUNNER_SLOTS), one file for each container it said it
would have at the same time. A command line then takes a slot and becomes the
engine's client, which holds the slot's lock until it ends; with none free
it starts nothing and exits TOO_MANY, so a harness that said too few is
told of, and none ever waits for another's end.

They do wait for each other's start. docker has now and then found the file
system of a container busy as it mounted it, and started nothing: 3 of some
2500 starts with others beside them, none of 2200 one at a time. So where the
scheduler names a file for it ($RUNNER_STARTS) one container of the run starts
at a time: its lock is held from before the engine is asked until it says that
the container runs, or is no more. That makes it rarer and does not rule it out:
the containers of others start when they like.

command() builds an engine command line with both. The bounds are far past any
legitimate run: they are for a harness that is gone, never a test's timeout.

    lifetime.py --anchors                     the plants apply, and no harness
                                              starts a container another way
    lifetime.py --control IMAGE [--engine E]  kill a harness holding a container
                                              and require the container to go
    lifetime.py --within DIR COMMAND...       run COMMAND in a slot of DIR
    lifetime.py --plants IMAGE [--engine E]   remove each safeguard in a scratch
                                              copy and require the control to fail

E is used when $GHSRV_CONTAINER is unset; without either it is podman where
there is one, else docker.
"""

import argparse
import atexit
import fcntl
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
SELF = "tools/oracle/lifetime.py"

# The bound the control gives its container, and how long past it the engine
# may take to show the container gone.
CONTROL_BOUND = 20
CONTROL_GRACE = 40

# What a command line exits with when its harness has no slot left for it. The
# engines' clients use 125 to 127.
TOO_MANY = 120

# How long one start may keep the others waiting, whatever the engine says.
START_LIMIT = 15

_names = {}   # name: engine


def start_alone(starts, argv):
    """Wait until no other container of the run is being started, and leave a
    process that keeps the next one waiting until @p argv's, which this
    process is about to become, runs or has ended."""
    fd = os.open(starts, os.O_RDWR | os.O_CREAT, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX)
    client = os.getpid()
    if os.fork():
        return      # The descriptor closes as the command line takes over.
    # Nothing of the client's may stay open here: whoever reads its output
    # waits for the last one who has it.
    null = os.open(os.devnull, os.O_RDWR)
    for n in range(3):
        os.dup2(null, n)
    os.closerange(3, fd)
    os.closerange(fd + 1, 256)
    try:
        inspect = [argv[0], "inspect", "-f", "{{.State.Status}}",
                   argv[argv.index("--name") + 1]]
        end = time.monotonic() + START_LIMIT
        while os.getppid() == client and time.monotonic() < end:
            said = subprocess.run(inspect, capture_output=True, text=True,
                                  timeout=START_LIMIT).stdout.strip()
            if said not in ("", "created", "configured", "initialized"):
                break
            time.sleep(0.05)
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    finally:
        os._exit(0)


def within(slots, argv):
    """Become @p argv in a free slot of the directory @p slots."""
    for name in sorted(os.listdir(slots)):
        fd = os.open(os.path.join(slots, name), os.O_RDWR)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            os.close(fd)
            continue
        # What it runs, for one that finds no slot to say.
        os.ftruncate(fd, 0)
        os.write(fd, " ".join(argv)[-300:].encode())
        if os.environ.get("RUNNER_STARTS"):
            start_alone(os.environ["RUNNER_STARTS"], argv)
        os.set_inheritable(fd, True)
        os.execvp(argv[0], argv)
    said = []
    for name in sorted(os.listdir(slots)):
        with open(os.path.join(slots, name), errors="replace") as f:
            said.append("..." + f.read())
    sys.stderr.write("lifetime: more containers at once than the %d this "
                     "case said; there are: %s\n"
                     % (len(said), "; ".join(said)))
    return TOO_MANY


def register(name, engine):
    """Record a container name this process is about to create."""
    _names[name] = engine
    return name


def new_name(engine, prefix="ghsrv-oracle"):
    """A registered name no other run has."""
    return register("%s-%d-%s" % (prefix, os.getpid(), uuid.uuid4().hex[:8]), engine)


def bound(seconds):
    """What goes between the image and its command: the lifetime bound."""
    return ["timeout", "--foreground", "--signal=KILL", str(int(seconds))]


def command(engine, image, inner, seconds, opts=(), name=None):
    """The command line that runs @p inner in a container of @p image for at
    most @p seconds, under a registered name (@p name, or a new one)."""
    name = register(name, engine) if name else new_name(engine)
    slots = os.environ.get("RUNNER_SLOTS")
    slot = [sys.executable, "-B", os.path.abspath(__file__), "--within",
            slots] if slots else []
    return (slot + [engine, "run", "--rm", "--init", "--name", name] + list(opts) + [image]
            + bound(seconds) + list(inner))


def end(cmd):
    """End the container of @p cmd, a command line of command()'s whose own
    process is gone: a client that was killed leaves its container running,
    and what is in it, a peer, still talking to the server."""
    engine = cmd[cmd.index("--name") - 4]
    subprocess.run([engine, "kill", cmd[cmd.index("--name") + 1]],
                   capture_output=True, timeout=120)


def remove_all():
    """Remove whichever registered containers still exist, by name."""
    for engine in set(_names.values()):
        mine = {n for n, e in _names.items() if e == engine}
        try:
            listed = subprocess.run([engine, "ps", "-a", "--format", "{{.Names}}"],
                                    capture_output=True, text=True, timeout=120)
            left = sorted(mine.intersection(listed.stdout.split()))
            if left:
                subprocess.run([engine, "kill"] + left, capture_output=True, timeout=120)
                subprocess.run([engine, "rm", "-f"] + left, capture_output=True, timeout=120)
        except (OSError, subprocess.SubprocessError) as why:
            sys.stderr.write("lifetime: could not remove containers: %s\n" % why)


def _on_signal(signum, _frame):
    remove_all()
    if signum == signal.SIGINT:
        raise KeyboardInterrupt
    raise SystemExit(128 + signum)


def install():
    """Remove the registered containers at exit and on SIGTERM and SIGINT. A
    signal the process was told to ignore stays ignored."""
    atexit.register(remove_all)
    if threading.current_thread() is not threading.main_thread():
        return
    for sig in (signal.SIGTERM, signal.SIGINT):
        if signal.getsignal(sig) != signal.SIG_IGN:
            signal.signal(sig, _on_signal)


install()


# ---- the control --------------------------------------------------------------

# A container that would never end by itself, printing without end. It ignores
# SIGPIPE, so that the loss of whoever reads it does not end it either.
ENDLESS = ["sh", "-c", "trap '' PIPE; while :; do echo lifetime-control; sleep 1; done"]


def child(engine, image, seconds):
    """What the control kills: a process holding one endless container."""
    cmd = command(engine, image, ENDLESS, seconds, opts=["--log-driver=none"])
    hold(cmd)


def hold(cmd):
    """Start @p cmd, say the container's name, and wait to be killed."""
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL)
    print("orphan %s" % cmd[cmd.index("--name") + 1], flush=True)
    proc.wait()


def _listed(engine, name, running=False):
    cmd = [engine, "ps", "--format", "{{.Names}}"] + ([] if running else ["-a"])
    return name in subprocess.run(cmd, capture_output=True, text=True, timeout=120).stdout.split()


def _wait(predicate, seconds):
    end = time.time() + seconds
    while True:
        if predicate():
            return True
        if time.time() >= end:
            return False
        time.sleep(0.5)


def _kill_and_watch(engine, child_argv, seconds, sig):
    """Start a child holding a container bounded at @p seconds, send it @p sig,
    and say why the container did not go as it should, or None."""
    proc = subprocess.Popen(child_argv + [str(seconds)], stdout=subprocess.PIPE, text=True,
                            preexec_fn=lambda: signal.signal(signal.SIGINT, signal.SIG_DFL))
    name = None
    try:
        said = proc.stdout.readline().split()
        if len(said) != 2 or said[0] != "orphan":
            return "the child started no container"
        name = said[1]
        if not _wait(lambda: _listed(engine, name, running=True), 60):
            return "the container %s never ran" % name
        proc.send_signal(sig)
        proc.wait(timeout=60)
        if sig == signal.SIGKILL:
            # Nothing but the bound may end it, or the control shows nothing.
            time.sleep(2)
            if not _listed(engine, name, running=True):
                return "the container ended with its harness, so the bound was not tested"
            if not _wait(lambda: not _listed(engine, name), seconds + CONTROL_GRACE):
                return "the container is still there %d s after its %d s bound" % (CONTROL_GRACE, seconds)
        elif not _wait(lambda: not _listed(engine, name), CONTROL_GRACE):
            return "the container is still there after its harness was signalled"
        return None
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        proc.stdout.close()
        if name:
            subprocess.run([engine, "rm", "-f", name], capture_output=True, timeout=120)


def control(engine, child_argv):
    """{"bounded", "sigterm", "sigint": None or why it failed}. @p child_argv
    is a command that takes the bound in seconds as one more argument, starts
    a container, and prints `orphan NAME` (see hold())."""
    return {
        "bounded": _kill_and_watch(engine, child_argv, CONTROL_BOUND, signal.SIGKILL),
        # A bound no signal test can reach: only the handler removes these.
        "sigterm": _kill_and_watch(engine, child_argv, 600, signal.SIGTERM),
        "sigint": _kill_and_watch(engine, child_argv, 600, signal.SIGINT),
    }


# ---- the plants and the drift rules ------------------------------------------

# name: (text, replacement, the control's check that must fail). The texts are
# split so that an entry's own text is not a second occurrence.
PLANTS = {
    "container-unbounded": (
        '    return ["timeout", ' '"--foreground", "--signal=KILL", str(int(seconds))]',
        '    return []',
        "bounded"),
    "container-signal-unhandled": (
        '            signal.signal(sig, ' '_on_signal)',
        '            pass',
        "sigterm"),
}

STARTS = re.compile(r"""\b(?:ENGINE|engine)\b["}]?\s*,?\s*["']?run\b""")


def logical_lines(path):
    """(first line number, text) of each line, a continued one joined whole."""
    start, parts = 0, []
    with open(path) as handle:
        for n, line in enumerate(handle, 1):
            start = start or n
            text = line.strip()
            if text.endswith("\\"):
                parts.append(text[:-1])
                continue
            yield start, " ".join(parts + [text])
            start, parts = 0, []


def anchor_problems(root):
    """Stale plants, and harness lines that start a container without a bound."""
    problems = []
    with open(os.path.join(root, SELF)) as f:
        text = f.read()
    for name, (old, _new, _check) in sorted(PLANTS.items()):
        if text.count(old) != 1:
            problems.append("plant %s: its text occurs %d times in %s (a stale plant)"
                            % (name, text.count(old), SELF))
    for top, _dirs, files in os.walk(os.path.join(root, "tools")):
        for f in sorted(files):
            path = os.path.join(top, f)
            rel = os.path.relpath(path, root)
            if rel == SELF or not f.endswith((".py", ".sh")):
                continue
            for n, code in logical_lines(path):
                if (not code.startswith("#") and STARTS.search(code)
                        and "lifetime: bounded" not in code and "timeout --signal=KILL" not in code):
                    problems.append("%s:%d starts a container without lifetime.command()" % (rel, n))
            with open(path) as harness:
                said = harness.read()
            if said.count("lifetime." "command(") > said.count("never_" "started("):
                problems.append("%s starts a container and does not ask whether it did "
                                "(never_started())" % rel)
    return problems


def report(results):
    for key, why in results.items():
        print("  %s  container-lifetime/%s%s" % ("ok  " if why is None else "FAIL", key,
                                                 "" if why is None else ": " + why))
    return 1 if any(results.values()) else 0


def plant_run(name, engine, image):
    old, new, must = PLANTS[name]
    scratch = tempfile.mkdtemp(prefix="ghoti-lifetime-plant.")
    try:
        os.makedirs(os.path.join(scratch, "tools", "oracle"))
        planted = os.path.join(scratch, SELF)
        with open(os.path.join(ROOT, SELF)) as f:
            text = f.read()
        if text.count(old) != 1:
            print("plant %s: stale" % name)
            return 1
        with open(planted, "w") as f:
            f.write(text.replace(old, new))
        results = control(engine, [sys.executable, planted, "--child", engine, image])
        if results[must] is None:
            print("plant %s: NOT shown: the control's %s check passed" % (name, must))
            return 1
        print("plant %s: caught by %s: %s" % (name, must, results[must]))
        return 0
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


def main(argv):
    if argv[:1] == ["--within"]:
        return within(argv[1], argv[2:])
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--anchors", action="store_true")
    ap.add_argument("--control", metavar="IMAGE")
    ap.add_argument("--plants", metavar="IMAGE")
    ap.add_argument("--child", nargs=3, metavar=("ENGINE", "IMAGE", "SECONDS"))
    ap.add_argument("--engine",
                    default=shutil.which("podman") and "podman" or "docker")
    a = ap.parse_args(argv)
    engine = os.environ.get("GHSRV_CONTAINER") or a.engine
    if a.child:
        child(a.child[0], a.child[1], int(a.child[2]))
        return 0
    if a.anchors:
        problems = anchor_problems(ROOT)
        for p in problems:
            print("check-lifetime-anchors: %s" % p)
        if not problems:
            print("check-lifetime-anchors: each plant applies once, and every container is bounded")
        return 1 if problems else 0
    if a.control:
        return report(control(engine, [sys.executable, os.path.abspath(__file__),
                                       "--child", engine, a.control]))
    if a.plants:
        return max(plant_run(n, engine, a.plants) for n in sorted(PLANTS))
    ap.error("one of --anchors, --control, --plants")


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
