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
"""Interoperability over TLS and behind a proxy: curl, `openssl s_client`,
`gnutls-cli`, testssl.sh and haproxy against the echo example.

interop.py runs these; CASES is what it reads. Each case starts the example
with the flags it needs and asks a peer. The certificates are the ones in
tests/data/tls (tools/make-tls-fixtures.sh); none of them is public, so every
peer is given the root.
"""

import json
import os
import re
import shutil
import subprocess
import tempfile
import time

import differences
import lifetime
from common import (ENGINE, EchoServer, Failure, engine_args, free_port,
                    images, NotStarted, never_started)

LOCAL = "127.0.0.1"
# The address a client behind haproxy connects from, so that it can be told
# from haproxy, which connects to the example from 127.0.0.1.
CLIENT = "127.0.0.2"


def fixtures(tree):
    return os.path.join(tree, "tests", "data", "tls")


def tls_args(tree, *more):
    """The flags of a TLS listener serving toy.test."""
    d = fixtures(tree)
    return ["--cert", os.path.join(d, "toy.pem"),
            "--key", os.path.join(d, "toy.key.pem"),
            "--name", "toy.test", "--name", "*.toy.test"] + list(more)


def peer(name, work, command, stdin=None, timeout=120, extra=(),
         network="host"):
    """Runs @p command in the pinned image of peer @p name, with @p work at
    /work and @p extra given to the engine; returns (exit status, stdout,
    stderr)."""
    # The bound is past the wait below, which is the case's own timeout.
    cmd = lifetime.command(
        ENGINE, images()[name], command, timeout + 300,
        ["-i", "--network", network] + engine_args(user=False) + list(extra) +
        ["-v", "%s:/work:z" % work, "-w", "/work"])
    try:
        r = subprocess.run(cmd, input=stdin, capture_output=True,
                           timeout=timeout)
    except subprocess.TimeoutExpired as late:
        said = (late.stdout or b"") + (late.stderr or b"")
        raise Failure("%s did not finish in %d s; it had said: %s" % (
            command[0], timeout, said.decode(errors="replace")[:1500]))
    never_started(command[0], r.returncode, r.stderr)
    return (r.returncode, r.stdout.decode(errors="replace"),
            r.stderr.decode(errors="replace"))


def workdir(tree):
    work = tempfile.mkdtemp(prefix="ghsrv-tls-")
    for name in ("root.pem", "client.pem", "client.key.pem"):
        shutil.copy2(os.path.join(fixtures(tree), name),
                     os.path.join(work, name))
    # A peer's image may run as another user than this one.
    os.chmod(work, 0o755)
    return work


def said(body):
    """A /whoami answer as a dict."""
    return dict(line.split("=", 1) for line in body.split("\n") if "=" in line)


def expect(what, facts, **want):
    for key, value in want.items():
        key = key.replace("_", "-")
        if facts.get(key) != value:
            raise Failure("%s: %s is %r, not %r (%r)"
                          % (what, key, facts.get(key), value, facts))


# ---- curl ------------------------------------------------------------------------

def curl(work, port, *args, path="/whoami", name="toy.test", url=None,
         address=LOCAL):
    """curl to the example as https://name:port, over HTTP/1.1 unless @p args
    say otherwise; returns (headers, body, stderr)."""
    command = ["curl", "-sS", "-v", "--http1.1", "--cacert", "root.pem", "--resolve",
               "%s:%d:%s" % (name, port, address), "--max-time", "30",
               "-D", "-", "-o", "body"] + list(args) + \
        [url or "https://%s:%d%s" % (name, port, path)]
    rc, out, err = peer("curl", work, command)
    if rc != 0:
        raise Failure("curl exited %d: %s" % (rc, err[-1500:]))
    body = ""
    if os.path.exists(os.path.join(work, "body")):
        with open(os.path.join(work, "body"), "rb") as f:
            body = f.read().decode("latin-1")
        os.remove(os.path.join(work, "body"))
    return out, body, err


def status(headers):
    lines = [l for l in headers.split("\r\n") if l.startswith("HTTP/")]
    return lines[-1] if lines else ""


def with_server(tree, prefix, app_dir, args, fn, **where):
    """Runs @p fn with the example started with @p args, and a directory for a
    peer; @p where goes to the example's container."""
    work = workdir(tree)
    try:
        with EchoServer(tree, prefix, app_dir, args, **where) as server:
            fn(server, work)
    finally:
        shutil.rmtree(work, ignore_errors=True)


def curl_tls_get(tree, prefix, app_dir):
    def run(server, work):
        headers, body, _ = curl(work, server.port)
        if not status(headers).startswith("HTTP/1.1 200"):
            raise Failure("TLS GET: %r" % status(headers))
        expect("TLS GET", said(body), scheme="https", alpn="http/1.1",
               sni="toy.test", tls="0304", client="direct",
               authority="toy.test:%d" % server.port)
        _h, body, _ = curl(work, server.port, "--tls-max", "1.2")
        expect("TLS 1.2 GET", said(body), tls="0303", scheme="https")
        data = os.urandom(200000)
        with open(os.path.join(work, "payload"), "wb") as f:
            f.write(data)
        _h, body, _ = curl(work, server.port, "--data-binary", "@payload",
                           "-H", "Expect:", path="/upload")
        if body.encode("latin-1") != data:
            raise Failure("TLS upload: the body came back changed")
    with_server(tree, prefix, app_dir, tls_args(tree), run)


def curl_tls_http10(tree, prefix, app_dir):
    def run(server, work):
        headers, body, err = curl(work, server.port, "--http1.0")
        if not status(headers).startswith("HTTP/1.1 200"):
            raise Failure("--http1.0: %r" % status(headers))
        if "> GET /whoami HTTP/1.0" not in err:
            raise Failure("--http1.0: curl sent %r" % err[-600:])
        expect("--http1.0", said(body), scheme="https")
        headers, body, _ = curl(work, server.port, "--no-alpn")
        if not status(headers).startswith("HTTP/1.1 200"):
            raise Failure("--no-alpn: %r" % status(headers))
        expect("--no-alpn", said(body), scheme="https", alpn="")
    with_server(tree, prefix, app_dir, tls_args(tree), run)


def curl_tls_hsts(tree, prefix, app_dir):
    def run(server, work):
        headers, _body, _ = curl(work, server.port)
        got = re.findall(r"(?im)^strict-transport-security: (.*?)\r?$",
                         headers)
        if got != ["max-age=31536000"]:
            raise Failure("HSTS: %r" % got)
    with_server(tree, prefix, app_dir, tls_args(tree, "--hsts"), run)


def curl_tls_421(tree, prefix, app_dir):
    def run(server, work):
        headers, body, _ = curl(work, server.port, "-H",
                                "Host: other.test:%d" % server.port)
        if not status(headers).startswith("HTTP/1.1 421"):
            raise Failure("a Host outside the certificate: %r, %r"
                          % (status(headers), body[:200]))
        headers, _body, _ = curl(work, server.port, "-H",
                                 "Host: TOY.TEST.:%d" % server.port)
        if not status(headers).startswith("HTTP/1.1 200"):
            raise Failure("TOY.TEST.: %r" % status(headers))
    with_server(tree, prefix, app_dir, tls_args(tree), run)


# ---- openssl s_client ---------------------------------------------------------------

def s_client(work, port, args, request=b"", hold=0, name="toy.test"):
    """openssl s_client to the example, asking for @p name (None: for none);
    returns everything it said. With @p hold, its input stays open that many
    seconds after @p request."""
    command = ["openssl", "s_client", "-connect", "%s:%d" % (LOCAL, port),
               "-CAfile", "root.pem", "-verify_return_error"] + \
        (["-servername", name] if name else ["-noservername"]) + args
    with open(os.path.join(work, "request"), "wb") as f:
        f.write(request)
    script = "(cat request; sleep %d) | %s 2>&1; true" % (
        hold, " ".join(command))
    _rc, out, err = peer("openssl", work, ["sh", "-c", script])
    return out + err


def get(port, extra=""):
    return ("GET /whoami HTTP/1.1\r\nHost: toy.test:%d\r\n%s\r\n"
            % (port, extra)).encode()


def s_client_alpn(tree, prefix, app_dir):
    def run(server, work):
        out = s_client(work, server.port, ["-alpn", "http/1.1", "-ign_eof"],
                       get(server.port, "Connection: close\r\n"))
        if "ALPN protocol: http/1.1" not in out:
            raise Failure("s_client: ALPN not http/1.1: %s" % out[-800:])
        if "scheme=https" not in out:
            raise Failure("s_client: no answer: %s" % out[-800:])
        out = s_client(work, server.port, ["-alpn", "h2"])
        if "ALPN protocol: h2" not in out:
            raise Failure("s_client: h2 was not selected: %s" % out[-800:])
        out = s_client(work, server.port, ["-alpn", "h2c"])
        if "SSL alert number 120" not in out:
            raise Failure("s_client: h2c was not refused with "
                          "no_application_protocol: %s" % out[-800:])
    with_server(tree, prefix, app_dir, tls_args(tree), run)


def s_client_client_cert(tree, prefix, app_dir):
    def run(server, work):
        os.chmod(os.path.join(work, "client.key.pem"), 0o644)
        out = s_client(work, server.port,
                       ["-cert", "client.pem", "-key", "client.key.pem",
                        "-ign_eof"],
                       get(server.port, "Connection: close\r\n"))
        if "client-certificate=authenticated" not in out:
            raise Failure("s_client: the certificate was not reported: %s"
                          % out[-800:])
        out = s_client(work, server.port, ["-ign_eof"],
                       get(server.port, "Connection: close\r\n"))
        if "client-certificate=none" not in out:
            raise Failure("s_client: no certificate, reported otherwise: %s"
                          % out[-800:])
    root = os.path.join(fixtures(tree), "root.pem")
    with_server(tree, prefix, app_dir,
                tls_args(tree, "--client-ca", root), run)


def s_client_pha(tree, prefix, app_dir):
    """A route asks the client for a certificate after the handshake
    (RFC 8446 section 4.6.2); `openssl s_client -enable_pha` answers it, and
    the asking request and the request after it read the identity the answer
    made."""
    def run(server, work):
        os.chmod(os.path.join(work, "client.key.pem"), 0o644)
        request = (("GET /pha HTTP/1.1\r\nHost: toy.test:%d\r\n\r\n"
                    "GET /whoami HTTP/1.1\r\nHost: toy.test:%d\r\n"
                    "Connection: close\r\n\r\n")
                   % (server.port, server.port)).encode()
        out = s_client(work, server.port,
                       ["-tls1_3", "-enable_pha", "-cert", "client.pem",
                        "-key", "client.key.pem", "-ign_eof"], request,
                       hold=2)
        parts = out.split("HTTP/1.1 200 OK")
        if len(parts) != 3:
            raise Failure("s_client: two answers were expected: %s"
                          % out[-1200:])
        asking, behind = parts[1], parts[2]
        for want in ("pha=ok", "client-auth=authenticated", "post-handshake=1"):
            if want not in asking:
                raise Failure("s_client: the asking request did not read "
                              "%r: %s" % (want, asking[-800:]))
        # The request behind it was read after the answer: authenticated.
        for want in ("client-auth=authenticated", "post-handshake=1"):
            if want not in behind:
                raise Failure("s_client: the request behind the question "
                              "was not judged under the answer (%r): %s"
                              % (want, behind[-800:]))
        # A client that did not offer it is told so, and still served.
        out = s_client(work, server.port, ["-tls1_3", "-ign_eof"],
                       get(server.port, "Connection: close\r\n").replace(
                           b"/whoami", b"/pha"))
        if "pha=unsupported" not in out:
            raise Failure("s_client: a client that did not offer it was not "
                          "refused as unsupported: %s" % out[-800:])
    root = os.path.join(fixtures(tree), "root.pem")
    with_server(tree, prefix, app_dir,
                tls_args(tree, "--client-ca", root, "--pha"), run)


def s_client_close_notify(tree, prefix, app_dir):
    def run(server, work):
        out = s_client(work, server.port, ["-ign_eof", "-msg"],
                       get(server.port), hold=4)
        received = [l for l in out.split("\n")
                    if l.startswith("<<<") and "close_notify" in l]
        if "scheme=https" not in out or not received:
            raise Failure("s_client: no close_notify on the idle close: %s"
                          % out[-800:])
    with_server(tree, prefix, app_dir,
                tls_args(tree, "--idle-ms", "1000"), run)


# ---- gnutls-cli -------------------------------------------------------------------

def gnutls(work, port, args, request=b""):
    command = ["gnutls-cli", "--port", str(port), "--x509cafile",
               "root.pem"] + args + [LOCAL]
    with open(os.path.join(work, "request"), "wb") as f:
        f.write(request)
    script = "(cat request; sleep 2) | %s 2>&1" % " ".join(
        "'%s'" % a for a in command)
    rc, out, err = peer("gnutls-cli", work, ["sh", "-c", script])
    return rc, out + err


def gnutls_versions(tree, prefix, app_dir):
    def run(server, work):
        for version, wire in (("TLS1.3", "0304"), ("TLS1.2", "0303")):
            rc, out = gnutls(
                work, server.port,
                ["--priority", "NORMAL:-VERS-ALL:+VERS-%s" % version,
                 "--sni-hostname", "toy.test", "--verify-hostname",
                 "toy.test", "--alpn", "http/1.1"],
                get(server.port, "Connection: close\r\n"))
            if (rc != 0 or "tls=%s" % wire not in out
                    or "alpn=http/1.1" not in out):
                raise Failure("gnutls-cli %s: exit %d: %s"
                              % (version, rc, out[-800:]))
    with_server(tree, prefix, app_dir, tls_args(tree), run)


def gnutls_unknown_sni(tree, prefix, app_dir):
    def run(server, work):
        rc, out = gnutls(work, server.port,
                         ["--sni-hostname", "unknown.example",
                          "--no-ca-verification"])
        if rc == 0 or "not recognized" not in out.lower() and \
                "unrecognized" not in out.lower() and "[112]" not in out:
            raise Failure("gnutls-cli: an unknown server name was not "
                          "refused: exit %d: %s" % (rc, out[-800:]))
    with_server(tree, prefix, app_dir, tls_args(tree), run)


# ---- testssl.sh -------------------------------------------------------------------

def testssl_report(work, port, name, extra):
    rc, out, err = peer(
        "testssl.sh", work,
        ["testssl", "--quiet", "--color", "0", "--warnings", "off"] + extra +
        ["--add-ca", "root.pem", "--ip", LOCAL, "--jsonfile", name,
         "https://toy.test:%d" % port], timeout=600)
    path = os.path.join(work, name)
    if not os.path.exists(path):
        raise Failure("testssl.sh exited %d with no report: %s"
                      % (rc, (out + err)[-1500:]))
    with open(path) as f:
        return json.load(f)


def testssl_judge(found, mode, wanted):
    """Fails unless each finding of @p wanted starts as it says, and what is
    HIGH or CRITICAL is what testssl-known-differences.tsv lists for @p mode:
    no more, and no less."""
    by_id = {}
    for f in found:
        by_id.setdefault(f["id"].split(" <")[0], f)
    wrong = []
    for name, start in wanted:
        if name not in by_id:
            wrong.append("no %s is reported" % name)
        elif not by_id[name]["finding"].startswith(start):
            wrong.append("%s %s, not %r" % (name, by_id[name]["finding"],
                                            start))
    listed = differences.testssl().get(mode, {})
    seen = set()
    for f in found:
        if f["severity"] not in ("HIGH", "CRITICAL"):
            continue
        name = f["id"].split(" <")[0]
        row = listed.get(name)
        if row is None:
            wrong.append("not listed: %s\t%s\t%s"
                         % (name, f["severity"], f["finding"]))
        elif f["severity"] != row[1] or \
                not differences.begins(f["finding"], row[2]):
            wrong.append("listed as %s %r: %s\t%s\t%s" % (
                row[1], row[2], name, f["severity"], f["finding"]))
        seen.add(name)
    wrong += ["listed and %s: %s" % (
        "now %s" % by_id[name]["severity"] if name in by_id
        else "not a finding of this run", name)
        for name in sorted(set(listed) - seen)]
    if wrong:
        raise Failure("testssl.sh, %s: %s" % (mode, "; ".join(wrong)))
    return by_id


def testssl(tree, prefix, app_dir):
    """Two runs. With testssl.sh's own ClientHellos, which reach what the
    local OpenSSL cannot ask (SSL 2 and 3) but no TLS 1.2 here, for want of
    the extended master secret; and with OpenSSL making the handshakes, which
    reaches TLS 1.2. What either finds is said, not the first one's alone."""
    def own(server, work):
        by_id = testssl_judge(
            testssl_report(work, server.port, "own.json", []),
            "own",
            [("SSLv2", "not offered"), ("SSLv3", "not offered"),
             ("TLS1", "not offered"), ("TLS1_1", "not offered"),
             ("TLS1_3", "offered")])
        # testssl.sh asks for ALPN over TLS 1.2, where this ECDSA identity
        # is not offered h2 (RFC 9113 section 9.2.2); s_client-alpn has h2.
        if by_id.get("ALPN", {}).get("finding", "") != "http/1.1":
            raise Failure("testssl.sh: ALPN %r" % by_id.get("ALPN"))
        hsts = by_id.get("HSTS_time", {}).get("finding", "")
        if "31536000" not in hsts:
            raise Failure("testssl.sh: HSTS for a year is not offered (%r)"
                          % hsts)

    def native(server, work):
        testssl_judge(
            testssl_report(work, server.port, "native.json",
                           ["--ssl-native"]),
            "native",
            [("TLS1", "not offered"), ("TLS1_1", "not offered"),
             ("TLS1_2", "offered"), ("TLS1_3", "offered")])

    def run(server, work):
        wrong = []
        for judge in (own, native):
            try:
                judge(server, work)
            except NotStarted:
                raise
            except Failure as why:
                wrong.append(str(why))
        if wrong:
            raise Failure("; ".join(wrong))
    # testssl.sh names no port in Host, which means 443.
    port = str(free_port())
    with_server(tree, prefix, app_dir,
                tls_args(tree, "--hsts", "--port", port, "--authority-port",
                         "443", "--authority-port", port), run)


# ---- haproxy ----------------------------------------------------------------------

class Haproxy:
    """haproxy in the peers' image with the frontends and backends of
    @p config, on the host's network."""

    def __init__(self, work, config, ports):
        self.ports = ports
        self.name = "ghsrv-haproxy-%d-%d" % (os.getpid(), ports[0])
        with open(os.path.join(work, "haproxy.cfg"), "w") as f:
            f.write("global\n  log stdout format raw local0\n"
                    "defaults\n  timeout connect 5s\n  timeout client 30s\n"
                    "  timeout server 30s\n" + config)
        os.chmod(os.path.join(work, "haproxy.cfg"), 0o644)
        self.cmd = lifetime.command(
            ENGINE, images()["haproxy"],
            ["haproxy", "-db", "-f", "/work/haproxy.cfg"], 1200,
            ["--network", "host"] + engine_args(user=False) +
            ["-v", "%s:/work:z" % work, "-w", "/work"], name=self.name)
        self.proc = None

    def __enter__(self):
        import socket
        self.proc = subprocess.Popen(self.cmd, stdout=subprocess.PIPE,
                                     stderr=subprocess.STDOUT)
        deadline = time.monotonic() + 30
        for port in self.ports:
            while True:
                if self.proc.poll() is not None:
                    why = self.proc.stdout.read().decode(errors="replace")
                    never_started("haproxy", self.proc.returncode, why)
                    raise Failure("haproxy did not start: %s" % why[-1500:])
                try:
                    socket.create_connection((LOCAL, port), 1).close()
                    break
                except OSError:
                    if time.monotonic() > deadline:
                        raise Failure("haproxy is not listening")
                    time.sleep(0.1)
        return self

    def __exit__(self, *exc):
        subprocess.run([ENGINE, "rm", "-f", self.name], capture_output=True)
        try:
            self.proc.wait(timeout=30)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()


def pem_bundle(tree, work):
    """The certificate and key haproxy serves."""
    with open(os.path.join(work, "haproxy.pem"), "wb") as out:
        for name in ("toy.pem", "toy.key.pem"):
            with open(os.path.join(fixtures(tree), name), "rb") as f:
                out.write(f.read())
    os.chmod(os.path.join(work, "haproxy.pem"), 0o644)


def haproxy_proxy_protocol(tree, prefix, app_dir):
    """PROXY v1 and v2 into a TLS listener: the client is the one the header
    names."""
    def run(server, work):
        v1, v2 = free_port(), free_port()
        config = ""
        for name, port, send in (("v1", v1, "send-proxy"),
                                 ("v2", v2, "send-proxy-v2")):
            config += ("frontend %s\n  mode tcp\n  bind %s:%d\n"
                       "  default_backend b%s\n"
                       "backend b%s\n  mode tcp\n  server s %s:%d %s\n"
                       % (name, LOCAL, port, name, name, LOCAL, server.port,
                          send))
        with Haproxy(work, config, [v1, v2]):
            for port in (v1, v2):
                _h, body, _ = curl(work, port, "--interface", CLIENT,
                                   url="https://toy.test:%d/whoami" % port)
                facts = said(body)
                expect("PROXY", facts, scheme="https", client="direct")
                if not facts.get("peer", "").startswith(CLIENT + ":"):
                    raise Failure("PROXY: the peer is %r" % facts.get("peer"))
    with_server(tree, prefix, app_dir, tls_args(tree, "--proxy"), run)


def haproxy_gateway(tree, prefix, app_dir, syntax="forwarded"):
    """haproxy terminating TLS in front of a cleartext listener, which lists it
    as a gateway; and a client's own forwarding field, not believed."""
    def run(server, work):
        pem_bundle(tree, work)
        port = free_port()
        if syntax == "forwarded":
            option = "  option forwarded proto host for\n"
            forged = "Forwarded: for=10.9.9.9;proto=http;host=evil.example"
        else:
            option = ("  option forwardfor\n"
                      "  http-request set-header X-Forwarded-Proto https\n"
                      "  http-request set-header X-Forwarded-Host "
                      "%[req.hdr(host)]\n")
            forged = "X-Forwarded-For: 10.9.9.9"
        config = ("frontend f\n  mode http\n  bind %s:%d ssl crt "
                  "/work/haproxy.pem alpn http/1.1\n  default_backend b\n"
                  "backend b\n  mode http\n%s  server s %s:%d\n"
                  % (LOCAL, port, option, LOCAL, server.port))
        with Haproxy(work, config, [port]):
            for extra in ([], ["-H", forged]):
                _h, body, _ = curl(work, port, "--interface", CLIENT, *extra)
                facts = said(body)
                expect("gateway " + syntax, facts, scheme="https",
                       client=("x-forwarded-for" if syntax == "x-forwarded"
                               else syntax), node=CLIENT, tls="none",
                       authority="toy.test:%d" % port)
    with_server(tree, prefix, app_dir,
                ["--trusted-proxy", LOCAL + "/32", "--forwarded", syntax,
                 "--gateway"], run)


def haproxy_x_forwarded(tree, prefix, app_dir):
    haproxy_gateway(tree, prefix, app_dir, syntax="x-forwarded")


def haproxy_reencrypt(tree, prefix, app_dir):
    """haproxy terminating TLS and opening TLS to the example, forwarding the
    client with `Forwarded`: with the example trusting it as a gateway, and
    with the example checking the authority itself."""
    for gateway in (True, False):
        port = free_port()

        def run(server, work, port=port, gateway=gateway):
            pem_bundle(tree, work)
            config = (
                "frontend f\n  mode http\n  bind %s:%d ssl crt "
                "/work/haproxy.pem alpn http/1.1\n  default_backend b\n"
                "backend b\n  mode http\n"
                "  option forwarded proto host for\n"
                "  server s %s:%d ssl ca-file /work/root.pem verify required "
                "verifyhost toy.test sni str(toy.test) alpn http/1.1\n"
                % (LOCAL, port, LOCAL, server.port))
            with Haproxy(work, config, [port]):
                _h, body, _ = curl(work, port, "--interface", CLIENT, "-H",
                                   "Forwarded: for=10.9.9.9")
                expect("re-encrypt", said(body), scheme="https",
                       client="forwarded", node=CLIENT, tls="0304",
                       authority="toy.test:%d" % port)
                # A host the certificate does not cover: the gateway's to
                # judge, or the example's.
                headers, _b, _ = curl(work, port, "-H",
                                      "Host: evil.example:%d" % port)
                want = "200" if gateway else "421"
                if status(headers).split()[1:2] != [want]:
                    raise Failure("re-encrypt%s: another host: %r, not %s"
                                  % (" as a gateway" if gateway else "",
                                     status(headers), want))
        # The authority the client names has haproxy's port, which the
        # example, checking for itself, is told it may be asked for.
        with_server(tree, prefix, app_dir,
                    tls_args(tree, "--trusted-proxy", LOCAL + "/32",
                             "--forwarded", "forwarded",
                             *(["--gateway"] if gateway else
                               ["--authority-port", str(port)])), run)


CASES = [
    ("curl-tls-get", curl_tls_get),
    ("curl-tls-http10", curl_tls_http10),
    ("curl-tls-hsts", curl_tls_hsts),
    ("curl-tls-421", curl_tls_421),
    ("s_client-alpn", s_client_alpn),
    ("s_client-client-cert", s_client_client_cert),
    ("s_client-pha", s_client_pha),
    ("s_client-close-notify", s_client_close_notify),
    ("gnutls-versions", gnutls_versions),
    ("gnutls-unknown-sni", gnutls_unknown_sni),
    ("testssl", testssl),
    ("haproxy-proxy-protocol", haproxy_proxy_protocol),
    ("haproxy-forwarded-gateway", haproxy_gateway),
    ("haproxy-x-forwarded-gateway", haproxy_x_forwarded),
    ("haproxy-reencrypt", haproxy_reencrypt),
]
