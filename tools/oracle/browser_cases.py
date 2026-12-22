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
"""Chromium and Firefox ESR against the echo example over TLS."""

import os
import shutil

from common import Failure
from tls_cases import peer, tls_args, with_server

HERE = os.path.dirname(os.path.abspath(__file__))
NAMES = ("toy.test", "a.toy.test", "b.toy.test")


def with_browser(tree, prefix, app_dir, name, package, args, fn,
                 network="none", options=(), example="echo_server"):
    """Starts @p example with @p args and calls @p fn(server, work, drive),
    where drive(*more, timeout=) runs browser_client.py for the browser @p name
    against it, with @p more after its arguments, and returns (exit status,
    stdout, stderr).

    Both browsers close every connection they hold when an address on their
    host's network comes or goes, as one does when any container starts.
    Chromium and the example therefore share a network of their own, @p network:
    "none", which has only the loopback, or "bridge", a private one that
    Chromium takes to be online. With only the loopback, Chromium keeps the
    sockets of a page that was left open and answering Pings, so the WebSocket
    case needs the bridge. Firefox ESR stays on the host's: its profile (in
    browser_client.py) turns the watch for changes off, and with only the
    loopback it makes a second connection to the example now and then."""
    holder = "ghsrv-%s-%d" % (name, os.getpid())
    alone = name == "chromium"

    def run(server, work):
        os.chmod(work, 0o777)
        shutil.copy2(os.path.join(HERE, "browser_client.py"), work)
        if alone:
            # A container that joins another's network cannot be given host
            # names by a flag, so it is given the file.
            with open(os.path.join(work, "hosts"), "w") as f:
                f.write("127.0.0.1 localhost %s\n" % " ".join(NAMES))
            joined = "container:" + holder
            names = ["-v", "%s/hosts:/etc/hosts:z" % work]
        else:
            joined = "host"
            names = []
            for host in NAMES:
                names += ["--add-host", "%s:127.0.0.1" % host]

        def drive(*more, timeout=300):
            return peer(
                package, work, ["python3", "-B", "browser_client.py", name,
                                str(server.port), "root.pem"] + list(more),
                timeout=timeout, extra=("--shm-size", "512m") + tuple(names),
                network=joined)

        fn(server, work, drive)

    where = {"example": example}
    if options:
        where["options"] = list(options)
    if alone:
        where.update({"network": network, "name": holder})
        if network == "bridge":
            # An address made for the interface after the start would be a
            # change on this network too.
            where["options"] = where.get("options", []) + [
                "--sysctl", "net.ipv6.conf.all.disable_ipv6=1"]
    with_server(tree, prefix, app_dir, args, run, **where)


def browser(name, package):
    def case(tree, prefix, app_dir):
        def run(server, work, drive):
            rc, out, err = drive()
            if rc != 0 or "every check holds" not in out:
                raise Failure("%s: %s" % (name, (out + err)[-1500:]))
        with_browser(tree, prefix, app_dir, name, package, tls_args(tree), run)
    return case


CASES = [
    ("h2-chromium", browser("chromium", "chromium")),
    ("h2-firefox", browser("firefox", "firefox-esr")),
]
