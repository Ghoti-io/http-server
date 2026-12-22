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
"""What the interoperability harnesses share: the container engine, the pins
of containers/IMAGES, and the echo example run for a case."""

import functools
import hashlib
import os
import random
import re
import shutil
import socket
import subprocess
import time
import types

import lifetime

HERE = os.path.dirname(os.path.abspath(__file__))

ENGINE = os.environ.get("GHSRV_CONTAINER") or (
    shutil.which("podman") and "podman") or "docker"
BUILD_IMAGE = os.environ.get("GHSRV_BUILD_IMAGE",
                             "localhost/ghoti-build:gcc16")

# The most a container lives, enforced inside it (lifetime.py): far past any
# use of it, so it ends only a container nothing else will. A version probe,
# and the example, which a whole Autobahn mode (7200 s at most per run) keeps.
PROBE_LIFETIME = 600
SERVER_LIFETIME = 6 * 3600


class Failure(Exception):
    pass


class NotStarted(Failure):
    """The engine made no container, so nothing was asked of the server."""


def engine_args(user=True):
    """The flags the two engines differ in. With @p user, what the container
    writes is this user's; without, the image's own user runs."""
    if os.path.basename(ENGINE) == "podman":
        return ["--userns=keep-id"] if user else []
    out = ["--log-opt", "max-size=4m", "--log-opt", "max-file=1"]
    if user:
        out += ["--user", "%d:%d" % (os.getuid(), os.getgid())]
    return out


# Below the ports Linux gives an outgoing connection (32768 and up unless it
# is told otherwise): nothing takes one of these unasked.
PORTS = range(20000, 32000)
_reserved = []


def free_port():
    """A port of 127.0.0.1 nothing is listening on, and which no other process
    that asks here is given while this one lives: many cases run at once, and
    between this answer and the listener that uses it another would be told
    the same. The reservation is an abstract socket of the port's name, which
    the kernel forgets with the process."""
    for port in random.sample(PORTS, 200):
        held = socket.socket(socket.AF_UNIX)
        try:
            held.bind("\0ghsrv-oracle-port-%d" % port)
            with socket.socket() as s:
                s.bind(("127.0.0.1", port))
        except OSError:
            held.close()
            continue
        _reserved.append(held)
        return port
    raise Failure("no free port among 200 of %d-%d" % (PORTS[0], PORTS[-1]))


# ---- The pins ----------------------------------------------------------------

def pins():
    """containers/IMAGES as {name: (image, version)}."""
    out = {}
    with open(os.path.join(HERE, "containers", "IMAGES")) as f:
        for line in f:
            if not line.strip() or line.startswith("#"):
                continue
            name, image, version, _what = line.rstrip("\n").split("\t")
            out[name] = (image, version)
    return out


def images():
    """{peer: image}."""
    return {name: image for name, (image, _) in pins().items()}


def peers_image():
    """The image built here: curl, slowhttptest, testssl.sh and haproxy."""
    return images()["curl"]


# How a peer that is not one of the peers' image's Debian packages says its
# version: the command, and what its output must begin with.
AUTOBAHN_PROBE = (
    "import sys, autobahntestsuite, autobahn, twisted; "
    "print('autobahntestsuite %s autobahn %s twisted %s pypy %s' % "
    "(autobahntestsuite.version, autobahn.version, twisted.version.short(), "
    "'.'.join(map(str, sys.pypy_version_info[:3]))))")

ASKED = {
    "autobahn": (["python", "-c", AUTOBAHN_PROBE], "%s\n"),
    "openssl": (["openssl", "version"], "OpenSSL %s "),
    "openssl-ocsp": (["openssl", "version"], "OpenSSL %s "),
    "gnutls-cli": (["gnutls-cli", "--version"], "gnutls-cli %s\n"),
    "h2verify": (["h2verify", "-version"], "h2verify %s\n"),
    "h2": (["h2-version"], "h2 %s\n"),
    "h2spec": (["h2spec-version"], "h2spec %s\n"),
    "websockets": (["websockets-version"], "%s\n"),
    "gorilla": (["wsgorilla", "-version"], "%s\n"),
    "wstunnel": (["wstunnel", "-version"], "%s\n"),
}


# What a case needs of a peer beyond its version: the command that lists its
# options, and the option the cases use. A peer that no longer has it fails the
# run, as a version that differs does; none is skipped.
OPTIONS = {
    "openssl": (["openssl", "s_client", "-help"], "-early_data"),
    "curl": (["curl", "--help", "all"], "--tls-earlydata"),
    "gnutls-cli": (["gnutls-cli", "--help"], "--earlydata"),
}


@functools.lru_cache(maxsize=None)
def asked(image, command):
    """What @p command, a tuple, says in @p image: (status, stdout, stderr).
    Asked once: a check of a pin that is made to drift needs no new answer."""
    r = subprocess.run(
        lifetime.command(ENGINE, image, list(command), PROBE_LIFETIME),
        capture_output=True, text=True)
    return r.returncode, r.stdout, r.stderr


def option_problems(pinned, options=None):
    """{peer: why} for each peer of @p pinned ({name: (image, version)}) that
    has an entry in @p options (OPTIONS) and does not list the option its
    cases use."""
    wrong = {}
    for name, (image, _version) in sorted(pinned.items()):
        if name not in (options or OPTIONS):
            continue
        command, option = (options or OPTIONS)[name]
        _status, out, err = asked(image, tuple(command))
        if option not in out + err:
            wrong[name] = "`%s` does not list %s in %s" % (
                " ".join(command), option, image)
    return wrong


def pin_problems(pinned):
    """{peer: why} for each peer of @p pinned that is not the version named
    there. Every peer is asked, whatever the ones before it said."""
    wrong = {}
    for name, (image, version) in sorted(pinned.items()):
        command, form = ASKED.get(name, (
            ["dpkg-query", "-W", "-f", "${Version}\n", name], "%s\n"))
        status, out, err = asked(image, tuple(command))
        if status != 0 or not out.startswith(form % version):
            wrong[name] = "IMAGES says %s and %s has %r (%s)" % (
                version, image, out.split("\n")[0].strip(), err.strip())
    return wrong


# The directory each image built here is built from, and where the image has
# the copy its Containerfile makes of it.
CONTEXTS = {"curl": "peers", "h2": "h2peers", "chromium": "browsers"}
INPUTS = "/usr/local/share/oracle-inputs"


def tree_inputs(context, root=None):
    """{path: SHA-256} of the build context @p context (a directory of
    containers/)."""
    root = os.path.join(root or os.path.join(HERE, "containers"), context)
    out = {}
    for top, _dirs, files in os.walk(root):
        for f in files:
            path = os.path.join(top, f)
            with open(path, "rb") as data:
                out[os.path.relpath(path, root)] = hashlib.sha256(
                    data.read()).hexdigest()
    return out


def input_problems(pinned, trees=None):
    """{context: why} for each image built here from other files than the
    tree has now (or @p trees, {context: tree_inputs()})."""
    wrong = {}
    for peer, context in sorted(CONTEXTS.items()):
        image = pinned[peer][0]
        want = (trees or {}).get(context) or tree_inputs(context)
        status, out, err = asked(image, (
            "sh", "-c", "cd %s && find . -type f -exec sha256sum {} +"
            % INPUTS))
        have = {path[2:]: digest for digest, path in (
            line.split("  ", 1) for line in out.splitlines())}
        if status != 0 or not have:
            wrong[context] = "%s does not say what it was built from (%s)" % (
                image, err.strip())
        elif have != want:
            wrong[context] = "%s was built from other files than the tree " \
                "has: %s" % (image, ", ".join(sorted(
                    f for f in set(have) | set(want)
                    if have.get(f) != want.get(f))))
    return wrong


def check_pins():
    """Fail, naming every peer that is not the version IMAGES pins or lacks an
    option its cases use, and every image that was built from other files."""
    pinned = pins()
    wrong = ["%s: %s" % why for problems in (
        pin_problems(pinned), option_problems(pinned),
        input_problems(pinned))
        for why in problems.items()]
    if wrong:
        raise Failure("\n".join(wrong))
    return "peers: " + ", ".join(
        "%s %s" % (name, version)
        for name, (_image, version) in sorted(pinned.items()))


# ---- The controls of the pins ---------------------------------------------------
# Each returns what is wrong, a line for each thing; nothing when it holds.

def drifted():
    """IMAGES with every version another than its image holds."""
    return {name: (image, version + "-drifted")
            for name, (image, version) in pins().items()}


def drift_unseen():
    """Every pin moved at once: the check must name every peer."""
    named = pin_problems(drifted())
    return ["a drifted pin of %s PASSED" % name
            for name in sorted(set(pins()) - set(named))]


def input_drift_unseen():
    """Every file of every context changed at once, and one more file: the
    check must name each."""
    trees = {c: {f: "0" * 64 for f in tree_inputs(c)}
             for c in CONTEXTS.values()}
    named = input_problems(pins(), trees)
    wrong = ["%s with %s changed PASSED" % (c, f) for c, files in
             sorted(trees.items()) for f in sorted(files)
             if f not in named.get(c, "")]
    more = {c: dict(tree_inputs(c), unlisted="0" * 64) for c in trees}
    named = input_problems(pins(), more)
    return wrong + ["%s with a file more PASSED" % c for c in sorted(more)
                    if not named.get(c, "").endswith(": unlisted")]


def option_drift_unseen():
    """Every peer whose options are asked, asked for one none has had."""
    named = option_problems(pins(), {
        name: (command, "--no-such-option-in-any-peer")
        for name, (command, _option) in OPTIONS.items()})
    return ["%s without the option its cases use PASSED" % name
            for name in sorted(set(OPTIONS) - set(named))]


def skipped_pin_unseen():
    """A check that leaves one peer out passes that peer's drifted pin, and no
    other's: so drift_unseen would say of it what it is there to say. The
    plant is in this file's own text, for each peer in turn."""
    anchor = ("    for name, (image, version) in "
              "sorted(pinned.items()):\n        command, form")
    with open(__file__) as f:
        source = f.read()
    if source.count(anchor) != 1:
        return ["the anchor in pin_problems is gone"]
    wrong = []
    head, tail = anchor.split("\n")
    for name in sorted(pins()):
        planted = types.ModuleType("common_planted")
        planted.__file__ = __file__
        exec(compile(source.replace(anchor, "%s\n        if name == %r:\n"
                                    "            continue\n%s"
                                    % (head, name, tail)), __file__, "exec"),
             planted.__dict__)
        planted.asked = asked
        said = planted.drift_unseen()
        if said != ["a drifted pin of %s PASSED" % name]:
            wrong.append("with %s left out of the check its control says %r"
                         % (name, said))
    return wrong


# ---- The server ----------------------------------------------------------------

# Where the prefix is mounted inside the containers, when that is not its path
# on the host (a prefix installed from inside a container has that path in its
# pkg-config files).
PREFIX_AS = os.environ.get("GHSRV_PREFIX_AS")


def pfx(prefix):
    return PREFIX_AS or prefix


def prefix_mount(prefix):
    return ["-v", "%s:%s:z" % (prefix, pfx(prefix))]


# Prefixes put ahead of the main one when a plant has rebuilt a library: the
# example finds that copy first, and it is mounted and on the library path.
EXTRA_PREFIXES = []


# An engine that could not start a container exits with this and says why.
ENGINE_FAILED = 125


def never_started(what, status, said):
    """Raises NotStarted if @p status, of an engine's command line that was to
    run @p what, says that no container came of it. That is neither the
    server's failure nor the peer's, and is not to be taken for one."""
    if status in (ENGINE_FAILED, lifetime.TOO_MANY):
        if isinstance(said, bytes):
            said = said.decode(errors="replace")
        raise NotStarted("the container of %s never started: %s"
                         % (what, " ".join((said or "").split())[-900:]))


class EchoServer:
    """An example server, the echo example unless @p example names another,
    running in the build image on the host's network."""

    def __init__(self, tree, prefix, app_dir, args=(), network="host",
                 name=None, options=(), example="echo_server"):
        self.what = example
        self.exe = os.path.join(tree, app_dir, "examples", example)
        if not os.path.exists(self.exe):
            raise Failure("%s is not built (make examples)" % self.exe)
        mounts = []
        for extra in EXTRA_PREFIXES:
            mounts += ["-v", "%s:%s:z" % (extra, extra)]
        libs = ":".join("%s/lib/ghoti.io" % d for d in EXTRA_PREFIXES + [pfx(prefix)])
        opts = ["--network", network] + engine_args() + list(options) + [
            "-v", "%s:%s:z" % (tree, tree),
        ] + prefix_mount(prefix) + mounts + ["-e", "LD_LIBRARY_PATH=" + libs]
        self.cmd = lifetime.command(
            ENGINE, BUILD_IMAGE, [self.exe, "--port", "0"] + list(args),
            SERVER_LIFETIME, opts, name=name)
        self.proc = None
        self.port = None

    def __enter__(self):
        self.proc = subprocess.Popen(self.cmd, stdout=subprocess.PIPE,
                                     stderr=subprocess.PIPE, text=True)
        line = self.proc.stdout.readline()
        m = re.match(r"listening on 127\.0\.0\.1:(\d+)", line)
        if not m:
            if not line:
                # Its output has ended, and so it has, or is about to.
                try:
                    self.proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    pass
            self.proc.kill()
            why = self.proc.stderr.read()
            never_started(self.what, self.proc.wait(), why)
            raise Failure("%s did not start: %r %s" % (self.what, line, why))
        self.port = int(m.group(1))
        return self

    def url(self, path="/"):
        return "http://127.0.0.1:%d%s" % (self.port, path)

    def stop(self, sig):
        """Sends @p sig (through the engine, to the example) and returns its
        exit status and the seconds it took to exit."""
        t0 = time.monotonic()
        self.proc.send_signal(sig)
        try:
            rc = self.proc.wait(timeout=30)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
            raise Failure("%s did not stop on signal %d" % (self.what, sig))
        return rc, time.monotonic() - t0

    def __exit__(self, *exc):
        if self.proc.poll() is not None:
            return
        # SIGTERM reaches the example through the engine; it stops, drains
        # and destroys its server, and must exit 0.
        self.proc.terminate()
        try:
            rc = self.proc.wait(timeout=30)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
            # What went wrong first is said first: this may only follow from it.
            raise Failure("%s%s did not stop on SIGTERM" % (
                "" if exc[0] is None else "%s; and " % exc[1], self.what))
        if exc[0] is None and rc != 0:
            raise Failure("%s exited %d: %s"
                          % (self.what, rc, self.proc.stderr.read()))
