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

import os
import re
import shutil
import socket
import subprocess
import time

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


def engine_args(user=True):
    """The flags the two engines differ in. With @p user, what the container
    writes is this user's; without, the image's own user runs."""
    if os.path.basename(ENGINE) == "podman":
        return ["--userns=keep-id"] if user else []
    out = ["--log-opt", "max-size=4m", "--log-opt", "max-file=1"]
    if user:
        out += ["--user", "%d:%d" % (os.getuid(), os.getgid())]
    return out


def free_port():
    """A port nothing is listening on now."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]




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


def check_options(pinned, options=None):
    """Fail unless each peer of @p pinned ({name: (image, version)}) that has
    an entry in @p options (OPTIONS) lists the option its cases use."""
    for name, (image, _version) in sorted(pinned.items()):
        if name not in (options or OPTIONS):
            continue
        command, option = (options or OPTIONS)[name]
        r = subprocess.run(
            lifetime.command(ENGINE, image, command, PROBE_LIFETIME),
            capture_output=True, text=True)
        if option not in r.stdout + r.stderr:
            raise Failure("%s: `%s` does not list %s in %s"
                          % (name, " ".join(command), option, image))


def option_drift_is_caught():
    """The peers whose option check does not fail when the option it asks for
    is one the peer has never had."""
    missed = []
    for name, (command, _option) in sorted(OPTIONS.items()):
        try:
            check_options({name: pins()[name]},
                          {name: (command, "--no-such-option-in-any-peer")})
        except Failure as why:
            if str(why).startswith(name + ":"):
                continue
        missed.append(name)
    return missed


def check_pins(pinned=None):
    """Fail unless every peer is the version IMAGES pins (or @p pinned), and
    has the options the early data cases use."""
    found = []
    for name, (image, version) in sorted((pinned or pins()).items()):
        if name in ASKED:
            command, form = ASKED[name]
            r = subprocess.run(
                lifetime.command(ENGINE, image, command, PROBE_LIFETIME),
                capture_output=True, text=True)
            right = r.returncode == 0 and r.stdout.startswith(form % version)
            got = r.stdout.split("\n")[0].strip()
        else:
            r = subprocess.run(
                lifetime.command(ENGINE, image,
                                 ["dpkg-query", "-W", "-f", "${Version}", name],
                                 PROBE_LIFETIME),
                capture_output=True, text=True)
            got = r.stdout.strip()
            right = r.returncode == 0 and got == version
        if not right:
            raise Failure("%s: IMAGES says %s and %s has %r (%s)"
                          % (name, version, image, got, r.stderr.strip()))
        found.append("%s %s" % (name, version))
    check_options(pinned or pins())
    return "peers: " + ", ".join(found)


def drift_is_caught(check=None):
    """The peers whose drift check does not fail when the pin names another
    version than the image holds. @p check is the check asked (check_pins)."""
    check = check or check_pins
    missed = []
    for name, (image, version) in sorted(pins().items()):
        try:
            check({name: (image, version + "-drifted")})
        except Failure as why:
            if str(why).startswith(name + ":"):
                continue
        missed.append(name)
    return missed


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
            self.proc.kill()
            raise Failure("%s did not start: %r %s"
                          % (self.what, line, self.proc.stderr.read()))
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
