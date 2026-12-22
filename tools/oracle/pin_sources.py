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
"""Fail unless the peers' files agree with each other, with no container.

    pin_sources.py [--plants]

One manifest (containers/IMAGES) and three images built here: every version the
manifest names must be one its image's own files install, the three must start
from one base and one archive snapshot, and each must carry its context, which
is what the run-time check (common.check_pins) compares. An image whose name
is one of those built here and which no context builds is a mistake too, and so
is one that containers/HELD does not hold, or holds to another base.

--plants spoils a copy of the files in each of those ways and requires the
check to say so.
"""

import os
import re
import shutil
import sys
import tempfile

import common

OURS = "ghoti-http-server-oracle-"
VERSION = re.compile(r"\d+(?:\.\d+)+")
COMMIT = re.compile(r"\b[0-9a-f]{40}\b")


def manifest(root):
    out = {}
    with open(os.path.join(root, "IMAGES")) as f:
        for n, line in enumerate(f, 1):
            if not line.strip() or line.startswith("#"):
                continue
            cols = line.rstrip("\n").split("\t")
            if len(cols) != 4 or not all(cols):
                raise common.Failure("IMAGES:%d is not four fields" % n)
            if cols[0] in out:
                raise common.Failure("IMAGES:%d: %s again" % (n, cols[0]))
            out[cols[0]] = (cols[1], cols[2])
    return out


def problems(root):
    try:
        pinned = manifest(root)
    except common.Failure as why:
        return [str(why)]
    wrong = []
    built = {}
    bases, snapshots = {}, {}
    for peer, context in common.CONTEXTS.items():
        if peer not in pinned:
            wrong.append("IMAGES has no %s" % peer)
            continue
        built[pinned[peer][0]] = context
        with open(os.path.join(root, context, "Containerfile")) as f:
            text = f.read()
        # A stage may name nothing but the shared base, or one before it.
        stages = {m.group(1) for m in re.finditer(r"^FROM \S+ AS (\S+)", text,
                                                  re.M)}
        for name in re.findall(r"^FROM (\S+)", text, re.M):
            if name != "${BASE}" and name not in stages:
                wrong.append("%s: FROM %s, not the shared base"
                             % (context, name))
        for what, seen in (("BASE", bases), ("SNAPSHOT", snapshots)):
            said = re.findall(r"^ARG %s=(\S+)$" % what, text, re.M)
            if len(said) != 1:
                wrong.append("%s: %d values of %s" % (context, len(said), what))
            seen.setdefault(tuple(said), []).append(context)
        if "\nCOPY . %s/\n" % common.INPUTS not in text:
            wrong.append("%s: the image does not carry its context" % context)
    for what, seen in (("base", bases), ("snapshot", snapshots)):
        if len(seen) > 1:
            wrong.append("more than one %s: %s" % (what, "; ".join(
                "%s: %s" % (",".join(c), v[0] if v else "none")
                for v, c in seen.items())))
    if not any("@sha256:" in v for said in bases for v in said):
        wrong.append("the base is not pinned by digest")
    # Every image is held by its publisher's digest or by what it is made of.
    held = {}
    with open(os.path.join(root, "HELD")) as f:
        for n, line in enumerate(f, 1):
            if not line.strip() or line.startswith("#"):
                continue
            cols = line.rstrip("\n").split("\t")
            if len(cols) != 5 or not cols[2].isdigit() or \
                    not re.fullmatch(r"\S+@sha256:[0-9a-f]{64}", cols[1]) or \
                    not re.fullmatch(r"[0-9a-f]{64}", cols[3]) or \
                    not re.fullmatch(r"-|[0-9a-f]{64}", cols[4]):
                return wrong + ["HELD:%d is not a line of it" % n]
            held[cols[0]] = cols[1].partition("@")[2]
            if cols[4] == "-" and cols[0] not in built and cols[0] != "build":
                wrong.append("HELD: %s is held by no list of packages"
                             % cols[0])
    images = {i for i, _v in pinned.values()
              if i in built or not (OURS in i or "@sha256:" in i)}
    wrong += ["HELD has no %s" % i for i in sorted((images | {"build"})
                                                    - set(held))]
    wrong += ["HELD: %s is no image of IMAGES" % i
              for i in sorted(set(held) - images - {"build"})]
    base = {v.partition("@")[2] for said in bases for v in said}
    wrong += ["HELD: %s has another base than its Containerfile" % i
              for i in sorted(built) if i in held and held[i] not in base]
    for name, (image, version) in sorted(pinned.items()):
        if image not in built:
            if OURS in image:
                wrong.append("%s: no context builds %s" % (name, image))
            continue
        context = built[image]
        text = ""
        for top, _dirs, files in os.walk(os.path.join(root, context)):
            for f in files:
                if f in ("Containerfile", "requirements.txt", "go.mod"):
                    with open(os.path.join(top, f)) as g:
                        text += "".join(l for l in g if not l.startswith("#"))
        if name in common.ASKED:
            # Built from source or a wheel: a commit where there is one, and
            # otherwise every version number the peer says.
            wants = COMMIT.findall(version) or VERSION.findall(version)
        else:
            wants = ["%s=%s" % (name, version)]
        for want in wants:
            if not re.search(r"(?<![\w.])v?%s(?![\w.])" % re.escape(want),
                             text):
                wrong.append("%s: IMAGES says %s, which containers/%s does "
                             "not install" % (name, version, context))
    return wrong


def substitute(root, path, old, new):
    path = os.path.join(root, path)
    with open(path) as f:
        text = f.read()
    if old not in text:
        raise common.Failure("a stale plant: %r is not in %s" % (old, path))
    with open(path, "w") as f:
        f.write(text.replace(old, new, 1))


# (what is spoiled, file, text, replacement, what the check must say)
PLANTS = [
    ("a package's version", "IMAGES", "8.14.1-2+deb13u5", "8.14.1-2+deb13u6",
     "curl: IMAGES says"),
    ("a wheel's version", "IMAGES", "\twebsockets 17.2\t", "\twebsockets 17.3\t",
     "websockets: IMAGES says"),
    ("a module's version", "h2peers/ws/go.mod", "gorilla/websocket v1.5.3",
     "gorilla/websocket v1.5.4", "gorilla: IMAGES says"),
    ("a commit", "h2peers/Containerfile", "checkout -q 70ac2294",
     "checkout -q 80ac2294", "h2spec: IMAGES says"),
    ("a base", "browsers/Containerfile", "sha256:7792", "sha256:8792",
     "more than one base"),
    ("a snapshot", "peers/Containerfile", "SNAPSHOT=20260918",
     "SNAPSHOT=20260919", "more than one snapshot"),
    ("a stage of its own", "h2peers/Containerfile", "FROM ${BASE}\n",
     "FROM debian:13\n", "not the shared base"),
    ("the copy of the context", "browsers/Containerfile", "\nCOPY . ",
     "\nCOPY Containerfile ", "does not carry its context"),
    ("a tag", "IMAGES", "nghttp2-client\tlocalhost/ghoti-http-server-oracle-"
     "peers:deb13-", "nghttp2-client\tlocalhost/ghoti-http-server-oracle-"
     "peers:deb13-9", "nghttp2-client: no context builds"),
    ("an image not held", "HELD", "\nlocalhost/ghoti-tls-oracle-gnutls:",
     "\n# localhost/ghoti-tls-oracle-gnutls:", "HELD has no localhost/ghoti-tls"),
    ("the base an image is held to", "HELD",
     "h2:deb13-6\tdocker.io/library/debian@sha256:7792",
     "h2:deb13-6\tdocker.io/library/debian@sha256:8792",
     "h2:deb13-6 has another base"),
    ("a peer twice", "IMAGES", "\nhaproxy\t", "\ncurl\t", "curl again"),
]


def main(argv):
    root = os.path.join(common.HERE, "containers")
    wrong = problems(root)
    for why in wrong:
        print("check-interop-pins: " + why)
    if argv == ["--plants"] and not wrong:
        for what, path, old, new, must in PLANTS:
            scratch = tempfile.mkdtemp(prefix="ghsrv-pins-")
            try:
                copy = os.path.join(scratch, "containers")
                shutil.copytree(root, copy)
                substitute(copy, path, old, new)
                said = problems(copy)
            finally:
                shutil.rmtree(scratch, ignore_errors=True)
            if len(said) != 1 or must not in said[0]:
                wrong.append("%s changed, and the check says %r" % (what, said))
                print("check-interop-pins: " + wrong[-1])
        if not wrong:
            print("check-interop-pins: the manifest and the images' sources "
                  "agree, and each of %d changes is seen" % len(PLANTS))
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
