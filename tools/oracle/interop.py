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
"""Interoperability: curl and slowhttptest against the echo example.

    interop.py check  --tree DIR --prefix DIR [--app-dir DIR] [--only CASE]... [--repeat N]
    interop.py plants --tree DIR --prefix DIR [--app-dir DIR] [--only PLANT]...

`check` builds the tree's echo example in the build image (`make examples`,
into --app-dir, by default build/linux/release/apps), runs every case once
(--repeat N times) against it, and fails if any run of any case does. `plants` copies the tree once per plant,
plants one defect by an exact textual edit, builds the example in the copy,
and requires that the case written for that defect fail; an anchor that does
not match exactly once is an error of its own, never a pass. `--only` runs
the cases or plants it names and no others, for working on one; the make
targets run them all.

Runs on a host with a container engine (podman or docker; $GHSRV_CONTAINER
names one), never inside the build image. The echo example runs in the build
image ($GHSRV_BUILD_IMAGE, default localhost/ghoti-build:gcc16), against the
libraries under --prefix, and the peers in the image of
containers/IMAGES; all of them share the host's network, so the peers reach
the example on 127.0.0.1.

Before anything runs, the peers' image is asked for the version of each peer
package (dpkg), and any that is not the version containers/IMAGES names
fails the run: a drift is never skipped.
"""

import argparse
import hashlib
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import slowhttp  # noqa: E402

ENGINE = os.environ.get("GHSRV_CONTAINER") or (
    shutil.which("podman") and "podman") or "docker"
BUILD_IMAGE = os.environ.get("GHSRV_BUILD_IMAGE",
                             "localhost/ghoti-build:gcc16")


class Failure(Exception):
    pass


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


def peers_image():
    images = {image for image, _ in pins().values()}
    if len(images) != 1:
        raise Failure("containers/IMAGES names %d images, not one" % len(images))
    return images.pop()


def check_pins():
    """Fail unless every peer in the image is the version IMAGES pins."""
    found = []
    for name, (image, version) in sorted(pins().items()):
        r = subprocess.run([ENGINE, "run", "--rm", image, "dpkg-query", "-W",
                            "-f", "${Version}", name],
                           capture_output=True, text=True)
        got = r.stdout.strip()
        if r.returncode != 0 or got != version:
            raise Failure("%s: IMAGES says %s and the image has %r (%s)"
                          % (name, version, got, r.stderr.strip()))
        found.append("%s %s" % (name, got))
    return "peers: " + ", ".join(found) + " in " + peers_image()


# ---- The server ----------------------------------------------------------------

class EchoServer:
    """The echo example, running in the build image on the host's network."""

    def __init__(self, tree, prefix, app_dir, args=()):
        self.exe = os.path.join(tree, app_dir, "examples", "echo_server")
        if not os.path.exists(self.exe):
            raise Failure("%s is not built (make examples)" % self.exe)
        self.cmd = [ENGINE, "run", "--rm", "--init", "--network", "host",
                    "--userns=keep-id", "-v", "%s:%s:z" % (tree, tree),
                    "-v", "%s:%s:z" % (prefix, prefix),
                    "-e", "LD_LIBRARY_PATH=%s/lib/ghoti.io" % prefix,
                    BUILD_IMAGE, self.exe, "--port", "0"] + list(args)
        self.proc = None
        self.port = None

    def __enter__(self):
        self.proc = subprocess.Popen(self.cmd, stdout=subprocess.PIPE,
                                     stderr=subprocess.PIPE, text=True)
        line = self.proc.stdout.readline()
        m = re.match(r"listening on 127\.0\.0\.1:(\d+)", line)
        if not m:
            self.proc.kill()
            raise Failure("the echo example did not start: %r %s"
                          % (line, self.proc.stderr.read()))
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
            raise Failure("the echo example did not stop on signal %d" % sig)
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
            raise Failure("the echo example did not stop on SIGTERM")
        if exc[0] is None and rc != 0:
            raise Failure("the echo example exited %d: %s"
                          % (rc, self.proc.stderr.read()))


# ---- curl ------------------------------------------------------------------------

def curl(work, *args):
    """Runs curl in the peers' image; returns (headers, body, stderr)."""
    cmd = [ENGINE, "run", "--rm", "--network", "host",
           "-v", "%s:/work:z" % work, "-w", "/work", peers_image(),
           "curl", "-sS", "-v", "-D", "/work/headers", "-o", "/work/body",
           "--max-time", "30"] + list(args)
    r = subprocess.run(cmd, capture_output=True)
    if r.returncode != 0:
        raise Failure("curl %s exited %d: %s" % (" ".join(args), r.returncode,
                                                 r.stderr.decode(errors="replace")))
    with open(os.path.join(work, "headers"), "rb") as f:
        headers = f.read().decode("latin-1")
    with open(os.path.join(work, "body"), "rb") as f:
        body = f.read()
    return headers, body, r.stderr.decode(errors="replace")


def responses(headers):
    """The final responses' header blocks, interim (1xx) ones left out."""
    blocks = [b for b in headers.split("\r\n\r\n") if b.strip()]
    return [b for b in blocks if not re.match(r"HTTP/1\.[01] 1\d\d ", b)]


def expect_common(name, block, status=200, kept=True):
    """The status, a Date and no Server; and, for a response on a connection
    that is kept (every case but HTTP/1.0 and a stop), no Connection field:
    persistence is HTTP/1.1's default and the server says nothing of it."""
    if not block.startswith("HTTP/1.1 %d " % status):
        raise Failure("%s: status line %r" % (name, block.split("\r\n")[0]))
    if kept and field(block, "connection") is not None:
        raise Failure("%s: Connection: %s on a kept connection"
                      % (name, field(block, "connection")))
    lines = [l.lower() for l in block.split("\r\n")[1:]]
    if not any(l.startswith("date: ") for l in lines):
        raise Failure("%s: no Date" % name)
    if any(l.startswith("server:") for l in lines):
        raise Failure("%s: a Server field" % name)


def field(block, name):
    for line in block.split("\r\n")[1:]:
        k, _, v = line.partition(":")
        if k.strip().lower() == name:
            return v.strip()
    return None


def body_file(work, n, seed):
    data = bytes((seed + i * 7 + (i >> 9)) % 251 for i in range(n))
    with open(os.path.join(work, "payload"), "wb") as f:
        f.write(data)
    return data


def sha(data):
    return hashlib.sha256(data).hexdigest()


def case_get(server, work):
    headers, body, _ = curl(work, server.url("/a?b=c"))
    [block] = responses(headers)
    expect_common("GET", block)
    if body != b"" or field(block, "content-length") != "0":
        raise Failure("GET: body %r" % body[:40])


def case_head(server, work):
    # Two on one connection: body bytes after the first head would be read
    # as the start of the second response. (curl -I writes the head to its
    # output too, so the output is no witness.)
    headers, _body, err = curl(work, "-I", server.url("/1"), server.url("/2"))
    blocks = responses(headers)
    if len(blocks) != 2:
        raise Failure("HEAD: %d responses" % len(blocks))
    for b in blocks:
        expect_common("HEAD", b)
    if len(re.findall(r"Connected to 127\.0\.0\.1", err)) != 1:
        raise Failure("HEAD: curl connected more than once")


# The drain bound (GHSRV_DEFAULT_H1_MAX_DRAIN_BYTES): the echo begins its
# response at its first read, and a response begun with more content than
# this still to come says close, in case the handler never reads it. An
# upload below it is answered on a kept connection; one well above it may or
# may not be, by how much has arrived when the echo begins, so its response
# may say close and, when it does, the connection must close. Chunked
# content still to come has no length to set against the bound, so a
# chunked upload's response may say close at any size.
DRAIN_BOUND = 64 << 10


def kept_or_closed(name, block, err):
    connection = field(block, "connection")
    if connection is None:
        return
    if connection.lower() != "close":
        raise Failure("%s: Connection: %s" % (name, connection))
    if "Closing connection" not in err and "shutting down connection" not in err:
        raise Failure("%s: Connection: close, and the connection was kept"
                      % name)


def case_post_length(server, work):
    small = body_file(work, DRAIN_BOUND // 2, 4)
    headers, body, _ = curl(work, "--data-binary", "@payload",
                            "-H", "Expect:", server.url("/post"))
    [block] = responses(headers)
    expect_common("POST below the drain bound", block)
    if sha(body) != sha(small):
        raise Failure("POST below the drain bound: the body came back changed")
    data = body_file(work, 300000, 1)
    headers, body, err = curl(work, "--data-binary", "@payload",
                              "-H", "Expect:", server.url("/post"))
    [block] = responses(headers)
    expect_common("POST", block, kept=False)
    kept_or_closed("POST", block, err)
    if field(block, "content-length") != str(len(data)):
        raise Failure("POST: Content-Length %r" % field(block, "content-length"))
    if sha(body) != sha(data):
        raise Failure("POST: the body came back changed")


def case_chunked(server, work):
    # Chunked content still to come when the echo begins has no length to
    # set against the drain bound, so that response says close whatever the
    # size; kept_or_closed then requires the close.
    data = body_file(work, 200000, 2)
    headers, body, err = curl(work, "--data-binary", "@payload", "-H", "Expect:",
                              "-H", "Transfer-Encoding: chunked",
                              server.url("/chunked"))
    [block] = responses(headers)
    expect_common("chunked", block, kept=False)
    kept_or_closed("chunked", block, err)
    if (field(block, "transfer-encoding") or "").lower() != "chunked":
        raise Failure("chunked: response not chunked")
    if sha(body) != sha(data):
        raise Failure("chunked: the body came back changed")


def case_expect(server, work):
    data = body_file(work, 5000, 3)
    headers, body, err = curl(work, "--data-binary", "@payload",
                              "-H", "Expect: 100-continue",
                              "--expect100-timeout", "20",
                              server.url("/expect"))
    if not re.search(r"^HTTP/1\.1 100 ", headers, re.M):
        raise Failure("Expect: no 100 Continue before the final response")
    [block] = responses(headers)
    expect_common("Expect", block)
    if sha(body) != sha(data):
        raise Failure("Expect: the body came back changed")
    if "Done waiting for 100-continue" in err:
        raise Failure("Expect: curl gave up waiting for the 100")


def case_reuse(server, work):
    headers, _body, err = curl(work, server.url("/1"), server.url("/2"),
                               server.url("/3"))
    blocks = responses(headers)
    if len(blocks) != 3:
        raise Failure("one connection: %d responses" % len(blocks))
    for b in blocks:
        expect_common("one connection", b)
    if len(re.findall(r"Connected to 127\.0\.0\.1", err)) != 1:
        raise Failure("one connection: curl connected more than once")


def case_http10(server, work):
    headers, _body, err = curl(work, "--http1.0", server.url())
    [block] = responses(headers)
    expect_common("HTTP/1.0", block, kept=False)
    if (field(block, "connection") or "").lower() != "close":
        raise Failure("HTTP/1.0: no Connection: close")
    if "Closing connection" not in err and "shutting down connection" not in err:
        raise Failure("HTTP/1.0: the connection was kept")


def stop_case(sig, busy):
    """The example stopped by @p sig, idle or with a download under way. It
    stops with five seconds for exchanges under way: idle, it exits 0 at
    once; busy, the download (STOP_SIZE at STOP_RATE, about two seconds)
    finishes whole and the example then exits 0, having waited for it. The
    download's head went out before the stop, as a kept connection's, so it
    carries no Connection field; the stop's close follows it."""
    def run(tree, prefix, app_dir):
        work = tempfile.mkdtemp(prefix="ghsrv-stop-")
        label = "%s %s" % ({signal.SIGINT: "SIGINT", signal.SIGTERM: "SIGTERM"}[sig],
                           "busy" if busy else "idle")
        try:
            with EchoServer(tree, prefix, app_dir,
                            ["--size", str(STOP_SIZE)]) as server:
                dl = None
                if busy:
                    dl = subprocess.Popen(
                        [ENGINE, "run", "--rm", "--network", "host",
                         "-v", "%s:/work:z" % work, "-w", "/work",
                         peers_image(), "curl", "-sS", "-D", "/work/headers",
                         "-o", "/work/body", "--limit-rate", STOP_RATE,
                         "--max-time", "30", server.url("/big")],
                        stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                    # Under way: the first bytes are in.
                    deadline = time.monotonic() + 20
                    body = os.path.join(work, "body")
                    while time.monotonic() < deadline and (
                            not os.path.exists(body) or
                            os.path.getsize(body) == 0):
                        time.sleep(0.05)
                    if not os.path.exists(body) or os.path.getsize(body) == 0:
                        dl.kill()
                        raise Failure("%s: the download never began" % label)
                rc, took = server.stop(sig)
                if busy and took < 1.0:
                    raise Failure("%s: the example exited %.1f s after the "
                                  "signal, before a download of about two "
                                  "seconds could finish" % (label, took))
                if rc != 0:
                    raise Failure("%s: the example exited %d" % (label, rc))
                if not busy and took > 5:
                    raise Failure("%s: an idle example took %.1f s to stop"
                                  % (label, took))
                if busy:
                    _out, err = dl.communicate(timeout=60)
                    if dl.returncode != 0:
                        raise Failure("%s: curl exited %d: %s" % (
                            label, dl.returncode, err.decode(errors="replace")))
                    with open(os.path.join(work, "headers"), "rb") as f:
                        [block] = responses(f.read().decode("latin-1"))
                    expect_common(label, block)
                    if os.path.getsize(os.path.join(work, "body")) != STOP_SIZE:
                        raise Failure("%s: %d of %d bytes" % (
                            label, os.path.getsize(os.path.join(work, "body")),
                            STOP_SIZE))
        finally:
            shutil.rmtree(work, ignore_errors=True)
    return run


# 2 MB at 1 MB a second: long enough that an example which does not wait
# for it exits well before it could finish.
STOP_SIZE = 2000000
STOP_RATE = "1M"

STOP_CASES = [
    ("stop-sigint-idle", stop_case(signal.SIGINT, False)),
    ("stop-sigterm-idle", stop_case(signal.SIGTERM, False)),
    ("stop-sigint-busy", stop_case(signal.SIGINT, True)),
    ("stop-sigterm-busy", stop_case(signal.SIGTERM, True)),
]


CURL_CASES = [
    ("curl-get", case_get),
    ("curl-head", case_head),
    ("curl-post-length", case_post_length),
    ("curl-chunked", case_chunked),
    ("curl-expect-100", case_expect),
    ("curl-one-connection", case_reuse),
    ("curl-http10", case_http10),
]


def case_names():
    return ([n for n, _ in CURL_CASES] + [n for n, _ in STOP_CASES] +
            [n for n, _ in slowhttp.CASES])


def run_stop(tree, prefix, app_dir, only=None):
    failed = []
    for name, fn in STOP_CASES:
        if only is not None and name != only:
            continue
        try:
            fn(tree, prefix, app_dir)
            print("interop: %s: ok" % name)
        except Failure as why:
            print("interop: %s: FAILED: %s" % (name, why))
            failed.append(name)
    return failed


def run_curl(tree, prefix, app_dir, only=None):
    failed = []
    work = tempfile.mkdtemp(prefix="ghsrv-interop-")
    try:
        with EchoServer(tree, prefix, app_dir) as server:
            for name, fn in CURL_CASES:
                if only is not None and name != only:
                    continue
                try:
                    fn(server, work)
                    print("interop: %s: ok" % name)
                except Failure as why:
                    print("interop: %s: FAILED: %s" % (name, why))
                    failed.append(name)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    return failed


# ---- The cases and the plants -------------------------------------------------------

def run_slow(tree, prefix, app_dir, only=None):
    failed = []
    for name, case in slowhttp.CASES:
        if only is not None and name != only:
            continue
        work = tempfile.mkdtemp(prefix="ghsrv-slow-")
        try:
            with EchoServer(tree, prefix, app_dir, case.server_args) as srv:
                case.run(ENGINE, peers_image(), srv.url(), work)
            print("interop: %s: ok (first close on second %d, last on %d; "
                  "timeout %d s, bound %d s)" % (
                      name, case.first_close, case.last_close,
                      case.timeout_s, case.bound_s))
        except (Failure, slowhttp.Failure) as why:
            print("interop: %s: FAILED: %s" % (name, why))
            failed.append(name)
        finally:
            shutil.rmtree(work, ignore_errors=True)
    return failed


# Each plant: (name, file, case it must fail, [(old, new), ...]). Each takes
# the mechanism away whole: a timer is both armed (the deadline) and run.
PLANTS = [
    ("interop-curl-100-dropped", "src/message/message.c", "curl-expect-100",
     [("          !state->no_content) {\n        a = GHSRV_EXPECT_CONTINUE;",
       "          !state->no_content) {\n        a = GHSRV_EXPECT_NONE;")]),
    ("interop-head-timeout-removed", "src/engine/h1.c", "slow-head",
     [("  case H1_READ_HEAD:\n    d = min_u64(d, add_sat(h->head_start, t->h1_head_ms));\n",
       "  case H1_READ_HEAD:\n"),
      ("  if (h->rd == H1_READ_HEAD && now >= add_sat(h->head_start, t->h1_head_ms)) {",
       "  if (0) {")]),
    ("interop-body-floor-removed", "src/engine/h1.c", "slow-body",
     [("      if (h->body_win_bytes * 1000u <\n          (uint64_t)t->body_min_bytes_per_second * t->body_rate_window_ms) {",
       "      if (0) {")]),
    ("interop-slow-read-write-timeout-removed", "src/engine/h1.c", "slow-read",
     [("      if (h->write_win_bytes * 1000u <\n          (uint64_t)t->write_min_bytes_per_second * t->write_rate_window_ms) {",
       "      if (0) {")]),
    # The head timer at a quarter of its time: every connection is closed
    # well inside the upper bound, so only the lower bound can catch it.
    ("interop-head-timeout-early", "src/engine/h1.c", "slow-head",
     [("    d = min_u64(d, add_sat(h->head_start, t->h1_head_ms));",
       "    d = min_u64(d, add_sat(h->head_start, t->h1_head_ms / 4));"),
      ("  if (h->rd == H1_READ_HEAD && now >= add_sat(h->head_start, t->h1_head_ms)) {",
       "  if (h->rd == H1_READ_HEAD && now >= add_sat(h->head_start, t->h1_head_ms / 4)) {")]),
    # The example stopping with no drain: the download under way is cut off.
    ("interop-stop-without-drain", "examples/echo_server.c", "stop-sigterm-busy",
     [("  (void)ghsrv_server_stop(server, 5000);",
       "  (void)ghsrv_server_stop(server, 0);")]),
]


def copy_sources(tree, copy):
    """The tree's files as git sees them (tracked, and untracked but not
    ignored), so the copy builds from nothing."""
    r = subprocess.run(["git", "-C", tree, "ls-files", "-z", "-c", "-o",
                        "--exclude-standard"], capture_output=True, check=True)
    for rel in r.stdout.decode().split("\0"):
        if not rel or not os.path.isfile(os.path.join(tree, rel)):
            continue
        dest = os.path.join(copy, rel)
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        shutil.copy2(os.path.join(tree, rel), dest)


def build_example(tree, prefix):
    cmd = [ENGINE, "run", "--rm", "--init", "--userns=keep-id",
           "-v", "%s:%s:z" % (tree, tree), "-v", "%s:%s:z" % (prefix, prefix),
           "-w", tree, "-e", "PKG_CONFIG_PATH=%s/share/pkgconfig" % prefix,
           BUILD_IMAGE, "make", "-j2", "examples", "PREFIX=" + prefix]
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        raise Failure("the planted copy did not build:\n" + r.stdout[-3000:]
                      + r.stderr[-3000:])


def run_plants(tree, prefix, app_dir, only=None):
    bad = []
    for name, path, case, edits in PLANTS:
        if only is not None and name not in only:
            continue
        scratch = tempfile.mkdtemp(prefix="ghsrv-plant-")
        copy = os.path.join(scratch, "tree")
        try:
            copy_sources(tree, copy)
            target = os.path.join(copy, path)
            text = open(target).read()
            for old, new in edits:
                if text.count(old) != 1:
                    raise Failure("THE PATCH DID NOT APPLY (anchor matched %d "
                                  "times), nothing was tested" % text.count(old))
                text = text.replace(old, new)
            open(target, "w").write(text)
            build_example(copy, prefix)
            runner = {n: run_curl for n, _ in CURL_CASES}
            runner.update({n: run_stop for n, _ in STOP_CASES})
            runner.update({n: run_slow for n, _ in slowhttp.CASES})
            if case not in runner:
                raise Failure("no case named %s, nothing was tested" % case)
            failed = runner[case](copy, prefix, app_dir, only=case)
            if case in failed:
                print("interop-plants: %s: caught by %s" % (name, case))
            else:
                print("interop-plants: %s: %s PASSED with the defect planted"
                      % (name, case))
                bad.append(name)
        except Failure as why:
            print("interop-plants: %s: %s" % (name, why))
            bad.append(name)
        finally:
            shutil.rmtree(scratch, ignore_errors=True)
    return bad


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=["check", "plants"])
    ap.add_argument("--tree", required=True)
    ap.add_argument("--prefix", required=True)
    ap.add_argument("--app-dir", default="build/linux/release/apps")
    ap.add_argument("--only", action="append",
                    help="run only this case (check) or plant (plants); "
                         "may be repeated. A name that matches nothing is "
                         "an error, never an empty pass")
    ap.add_argument("--repeat", type=int, default=1,
                    help="run the cases this many times (check), to see "
                         "whether a timing case flakes; each failure counts")
    a = ap.parse_args()
    if a.repeat < 1:
        ap.error("--repeat must be at least 1")
    tree = os.path.abspath(a.tree)
    prefix = os.path.abspath(a.prefix)
    try:
        print("interop: " + check_pins())
        known = ([n for n, _, _, _ in PLANTS] if a.mode == "plants"
                 else case_names())
        for name in a.only or []:
            if name not in known:
                raise Failure("no %s named %s" % (
                    "plant" if a.mode == "plants" else "case", name))
        if a.mode == "check":
            build_example(tree, prefix)
            failed = []
            curl_only = [n for n in a.only or [] if n.startswith("curl-")]
            stop_only = [n for n in a.only or [] if n.startswith("stop-")]
            slow_only = [n for n in a.only or []
                         if not n.startswith(("curl-", "stop-"))]
            for _ in range(a.repeat):
                if a.only is None or curl_only:
                    for n in curl_only or [None]:
                        failed += run_curl(tree, prefix, a.app_dir, only=n)
                if a.only is None or stop_only:
                    for n in stop_only or [None]:
                        failed += run_stop(tree, prefix, a.app_dir, only=n)
                if a.only is None or slow_only:
                    for n in slow_only or [None]:
                        failed += run_slow(tree, prefix, a.app_dir, only=n)
            if failed:
                print("interop: FAILED: " + ", ".join(failed))
                return 1
            print("interop: every case passed")
            return 0
        bad = run_plants(tree, prefix, a.app_dir, only=a.only)
        if bad:
            print("interop-plants: FAILED: " + ", ".join(bad))
            return 1
        print("interop-plants: every planted defect fails its case")
        return 0
    except Failure as why:
        print("interop: " + str(why))
        return 1


if __name__ == "__main__":
    sys.exit(main())
