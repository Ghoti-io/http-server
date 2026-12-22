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
"""What a TLS handshake settles, asked by peers of three TLS stacks: which
versions are served, which server name gets which certificate or none, what
ALPN refuses, a client certificate over each protocol, a renegotiation asked
for and declined, and the posture of the NIST SP 800-52 Rev. 2 preset.

interop.py runs these (CASES, joined to tls_cases.CASES)."""

import os

from common import Failure, free_port
from fit_cases import served
from tls_cases import (curl, expect, fixtures, get, gnutls, peer, s_client,
                       said, status, testssl_judge, testssl_report, tls_args,
                       with_server)

# The connection preface and an empty SETTINGS frame (RFC 9113 section 3.4).
H2_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + b"\0\0\0\4\0\0\0\0\0"


def rsa_args(tree):
    """A further identity, of an RSA key: with it HTTP/2 can be chosen over
    TLS 1.2, whose one suite everybody must have is an RSA one (RFC 9113
    section 9.2.2)."""
    d = fixtures(tree)
    return ["--cert", os.path.join(d, "rsa.pem"),
            "--key", os.path.join(d, "rsa.key.pem"), "--name", "rsa.test"]


# ---- curl -------------------------------------------------------------------------

def curl_client_cert(tree, prefix, app_dir):
    """curl presents a certificate, and does not, over HTTP/1.1 and HTTP/2:
    each request is told whose connection it came on, and the chain as it was
    sent: OpenSSL completes the leaf from the trust store curl was given, so
    the root is the second certificate."""
    def run(server, work):
        for protocol, alpn in (("--http1.1", "http/1.1"), ("--http2", "h2")):
            for more, who in ((("--cert", "client.pem", "--key",
                                "client.key.pem"), "authenticated"),
                              ((), "none")):
                headers, body, _ = curl(work, server.port, protocol, *more)
                what = "curl %s %s a certificate" % (
                    protocol, "with" if more else "without")
                if " 200" not in status(headers) + " ":
                    raise Failure("%s: %r" % (what, status(headers)))
                expect(what, said(body), client_certificate=who, alpn=alpn,
                       chain="2" if more else "0")
    with_server(tree, prefix, app_dir, tls_args(
        tree, "--client-ca", os.path.join(fixtures(tree), "root.pem")), run)


# ---- openssl s_client ----------------------------------------------------------------

def s_client_versions(tree, prefix, app_dir):
    """TLS 1.2 and 1.3 are served; 1.0 and 1.1, which this OpenSSL still
    offers when its security level lets it, are refused protocol_version
    (RFC 8446 appendix D.5, RFC 8996)."""
    def run(server, work):
        for flag, wire in (("-tls1_2", "0303"), ("-tls1_3", "0304")):
            out = s_client(work, server.port, [flag, "-ign_eof"],
                           get(server.port, "Connection: close\r\n"))
            if "tls=%s" % wire not in out:
                raise Failure("s_client %s was not served: %s"
                              % (flag, out[-800:]))
        for flag in ("-tls1", "-tls1_1"):
            out = s_client(work, server.port,
                           [flag, "-cipher", "DEFAULT@SECLEVEL=0"])
            if "SSL alert number 70" not in out:
                raise Failure("s_client %s was not refused with "
                              "protocol_version: %s" % (flag, out[-800:]))
    with_server(tree, prefix, app_dir, tls_args(tree), run)


def s_client_sni(tree, prefix, app_dir):
    """Each name gets the certificate that answers to it, a client that names
    nothing gets the first, and a name nobody has is refused
    unrecognized_name (RFC 6066 section 3)."""
    def run(server, work):
        for name, subject in (("toy.test", "CN=toy test"),
                              ("a.toy.test", "CN=toy test"),
                              ("rsa.test", "CN=rsa test"),
                              (None, "CN=toy test")):
            out = s_client(work, server.port, ["-tls1_3"], name=name)
            if "subject=%s\n" % subject not in out:
                raise Failure("s_client: the name %s did not get %s: %s"
                              % (name, subject, out[-800:]))
        out = s_client(work, server.port, ["-tls1_3"], name="unknown.example")
        if "SSL alert number 112" not in out:
            raise Failure("s_client: an unknown server name was not refused: "
                          "%s" % out[-800:])
    with_server(tree, prefix, app_dir, tls_args(tree) + rsa_args(tree), run)


def renegotiate(site, request, args, name):
    """s_client sends @p request over TLS 1.2 and then asks to renegotiate;
    returns what it said. It gives a connection up when it is declined, so
    only what came before can be asked of it, and the rest of the server."""
    with open(os.path.join(site.work, "request"), "wb") as f:
        f.write(request)
    # `R` alone, at the beginning of what s_client reads, is the command.
    script = ("(cat request; sleep 2; echo R; sleep 2) | openssl s_client "
              "-connect 127.0.0.1:%d -CAfile root.pem -servername %s -tls1_2 "
              "-msg %s 2>&1; true" % (site.port, name, " ".join(args)))
    _rc, out, _err = peer("openssl", site.work, ["sh", "-c", script])
    # What the server sent before it need not have ended its line.
    if "RENEGOTIATING\n" not in out:
        raise Failure("s_client did not ask to renegotiate: %s" % out[-800:])
    if "warning no_renegotiation" not in out:
        raise Failure("the renegotiation was not declined with a warning: %s"
                      % out[-1200:])
    if out.count(", ServerHello\n") != 1:
        raise Failure("the server answered a renegotiation: %s" % out[-1200:])
    return out


def s_client_renegotiation(tree, prefix, app_dir):
    """A renegotiation is declined with no_renegotiation (RFC 5246 section
    7.2.2) over both protocols, and over HTTP/2 the connection is ended as
    well, PROTOCOL_ERROR (RFC 9113 section 9.2.1), which the server's counts
    say, since s_client is gone by then."""
    def run(site):
        def goaways():
            return site.settled()["h2_goaways_sent.protocol_error"]
        out = renegotiate(
            site, ("GET /t/page HTTP/1.1\r\nHost: toy.test:%d\r\n\r\n"
                   % site.port).encode(), [], "toy.test")
        if "HTTP/1.1 200" not in out:
            raise Failure("s_client: no answer before the renegotiation: %s"
                          % out[-800:])
        if goaways() != 0:
            raise Failure("a GOAWAY over HTTP/1.1")
        out = renegotiate(site, H2_PREFACE, ["-alpn", "h2"], "rsa.test")
        if "ALPN protocol: h2" not in out:
            raise Failure("s_client: h2 was not selected over TLS 1.2: %s"
                          % out[-800:])
        if goaways() != 1:
            raise Failure("a renegotiation under HTTP/2 did not end its "
                          "connection PROTOCOL_ERROR")
    served(tree, prefix, app_dir, run, tls_from=tls_args(tree) +
           rsa_args(tree))


# ---- gnutls-cli ------------------------------------------------------------------------

def gnutls_alpn(tree, prefix, app_dir):
    """h2 is chosen for a client that offers it first, and one that offers
    nothing the server has is refused no_application_protocol (RFC 7301
    section 3.2)."""
    def run(server, work):
        def ask(*protocols):
            args = ["--sni-hostname", "toy.test", "--verify-hostname",
                    "toy.test"]
            for p in protocols:
                args += ["--alpn", p]
            return gnutls(work, server.port, args)
        _rc, out = ask("h2", "http/1.1")
        if "Application protocol: h2" not in out:
            raise Failure("gnutls-cli: h2 was not selected: %s" % out[-800:])
        rc, out = ask("h2c")
        if rc == 0 or "[120]" not in out:
            raise Failure("gnutls-cli: h2c was not refused with "
                          "no_application_protocol: exit %d: %s"
                          % (rc, out[-800:]))
    with_server(tree, prefix, app_dir, tls_args(tree), run)


def gnutls_renegotiation(tree, prefix, app_dir):
    """The same request from another stack: declined."""
    def run(server, work):
        _rc, out = gnutls(
            work, server.port,
            ["--priority", "NORMAL:-VERS-ALL:+VERS-TLS1.2", "--rehandshake",
             "--debug", "5", "--sni-hostname", "toy.test",
             "--verify-hostname", "toy.test"],
            get(server.port, "Connection: close\r\n"))
        if "Handshake was completed" not in out:
            raise Failure("gnutls-cli did not connect: %s" % out[-800:])
        if "[100]" not in out and "No renegotiation" not in out:
            raise Failure("gnutls-cli: the renegotiation was not declined "
                          "with a warning: %s" % out[-1500:])
        if out.count("SERVER HELLO (2) was received") != 1:
            raise Failure("gnutls-cli: the server answered a renegotiation: "
                          "%s" % out[-1500:])
    with_server(tree, prefix, app_dir, tls_args(tree), run)


# ---- testssl.sh -------------------------------------------------------------------------

def testssl_nist(tree, prefix, app_dir):
    """The preset of NIST SP 800-52 Rev. 2, with OpenSSL making the
    handshakes: AES-GCM with forward secrecy and the NIST curves alone."""
    def run(server, work):
        by_id = testssl_judge(
            testssl_report(work, server.port, "nist.json",
                           ["--ssl-native"]), "nist",
            [("TLS1", "not offered"), ("TLS1_1", "not offered"),
             ("TLS1_2", "offered"), ("TLS1_3", "offered")])
        suites = " ".join(f["finding"] for name, f in by_id.items()
                          if name.startswith("cipher"))
        if "AES_256_GCM_SHA384" not in suites.replace("-", "_") or \
                "CHACHA20" in suites:
            raise Failure("testssl.sh: the NIST preset's suites: %s"
                          % suites[-1500:])
        curves = by_id.get("FS_ECDHE_curves", {}).get("finding", "").split()
        if sorted(curves) != ["prime256v1", "secp384r1"]:
            raise Failure("testssl.sh: the NIST preset's curves: %r" % curves)
    port = str(free_port())
    with_server(tree, prefix, app_dir,
                tls_args(tree, "--nist", "--hsts", "--port", port,
                         "--authority-port", "443", "--authority-port", port),
                run)


CASES = [
    ("curl-client-cert", curl_client_cert),
    ("s_client-versions", s_client_versions),
    ("s_client-sni", s_client_sni),
    ("s_client-renegotiation", s_client_renegotiation),
    ("gnutls-alpn", gnutls_alpn),
    ("gnutls-renegotiation", gnutls_renegotiation),
    ("testssl-nist", testssl_nist),
]
