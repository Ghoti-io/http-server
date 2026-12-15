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


def browser(name, package):
    def case(tree, prefix, app_dir):
        def run(server, work):
            shutil.copy2(os.path.join(HERE, "browser_client.py"), work)
            extra = ["--shm-size", "512m"]
            for host in NAMES:
                extra += ["--add-host", "%s:127.0.0.1" % host]
            rc, out, err = peer(
                package, work, ["python3", "-B", "browser_client.py", name,
                             str(server.port), "root.pem"],
                timeout=300, extra=tuple(extra))
            if rc != 0 or "every check holds" not in out:
                raise Failure("%s: %s" % (name, (out + err)[-1500:]))
        with_server(tree, prefix, app_dir, tls_args(tree), run)
    return case


CASES = [
    ("h2-chromium", browser("chromium", "chromium")),
    ("h2-firefox", browser("firefox", "firefox-esr")),
]
