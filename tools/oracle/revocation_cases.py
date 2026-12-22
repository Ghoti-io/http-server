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
"""Interoperability of the revocation fetcher and of post-handshake
authentication: `openssl ocsp` as an OCSP responder, a server of lists that
misbehaves on request (fetch_server.py), `openssl s_client` and `gnutls-cli`
presenting client certificates, and curl over HTTP/2.

interop.py runs these (CASES, joined to tls_cases.CASES). Each case makes a
certificate authority and leaves with `openssl` in the pinned image, at run
time, so that their URLs name the ports of this run; starts the echo example
with the flags it needs; and asks a peer. The example's `/whoami` says what
the connection was judged to be.
"""

import os
import shutil
import subprocess
import tempfile
import time

import lifetime
from common import (ENGINE, EchoServer, Failure, engine_args, free_port,
                    images, never_started)
from fetch_server import FetchServer
from tls_cases import (LOCAL, get, peer, s_client, said, tls_args, workdir,
                       gnutls)

SERIALS = {}


def pki(tree, work, leaves):
    """A CA and, for each (name, extensions) of @p leaves, a client leaf
    (clientAuth) in @p work, made by the pinned openssl; the CA's list of the
    leaves named `*-revoked`, and the index `openssl ocsp` answers from."""
    lines = ["set -e",
             "openssl ecparam -name prime256v1 -genkey -noout -out ca.key",
             "openssl req -x509 -new -key ca.key -sha256 -subj '/CN=Interop CA' "
             "-days 3650 -addext basicConstraints=critical,CA:TRUE "
             "-addext keyUsage=critical,keyCertSign,cRLSign -out ca.pem",
             "printf '[ca]\\ndefault_ca=d\\n[d]\\ndatabase=index.txt\\n"
             "crlnumber=crlnumber\\ndefault_md=sha256\\ndefault_crl_days=30\\n"
             "crl_extensions=x\\n[x]\\nauthorityKeyIdentifier=keyid:always\\n' "
             "> ca.cnf",
             "echo 01 > crlnumber"]
    index = []
    for serial, (name, ext) in enumerate(leaves, start=16):
        lines += [
            "openssl ecparam -name prime256v1 -genkey -noout -out %s.key" % name,
            "openssl req -new -key %s.key -subj '/CN=%s' -out %s.csr"
            % (name, name, name),
            "printf 'basicConstraints=CA:FALSE\\nextendedKeyUsage=clientAuth\\n"
            "keyUsage=digitalSignature\\n%s' > %s.ext" % (ext, name),
            "openssl x509 -req -in %s.csr -CA ca.pem -CAkey ca.key "
            "-set_serial %d -days 3650 -sha256 -extfile %s.ext -out %s.pem "
            "2>/dev/null" % (name, serial, name, name)]
        revoked = name.endswith("-revoked")
        index.append("%s\t491231235959Z\t%s\t%02X\tunknown\t/CN=%s\n" % (
            "R" if revoked else "V",
            "261201000000Z" if revoked else "", serial, name))
    with open(os.path.join(work, "index.txt"), "w") as f:
        f.writelines(index)
    lines += ["openssl ca -config ca.cnf -cert ca.pem -keyfile ca.key "
              "-gencrl -out ca.crl 2>/dev/null",
              "openssl crl -in ca.crl -outform DER -out ca.crl.der",
              "chmod 644 *.key *.pem *.crl *.der index.txt"]
    rc, out, err = peer("openssl-ocsp", work, ["sh", "-c", "; ".join(lines)])
    if rc != 0:
        raise Failure("making the interoperability CA: %s %s" % (out, err))


class Responder:
    """`openssl ocsp` answering from the index, in the pinned image."""

    def __init__(self, work, port):
        self.port = port
        opts = ["--network", "host"] + engine_args(user=False) + [
            "-v", "%s:/work:z" % work, "-w", "/work"]
        self.cmd = lifetime.command(
            ENGINE, images()["openssl-ocsp"],
            ["openssl", "ocsp", "-index", "index.txt", "-CA", "ca.pem",
             "-rsigner", "ca.pem", "-rkey", "ca.key", "-ndays", "7",
             "-port", str(port)], 600, opts)

    def __enter__(self):
        self.proc = subprocess.Popen(self.cmd, stdout=subprocess.DEVNULL,
                                     stderr=subprocess.PIPE, text=True)
        # A probe connection would be a request the responder takes in turn
        # (it serves one connection at a time), so it is given time instead,
        # and must still be running.
        time.sleep(4)
        if self.proc.poll() is not None:
            why = self.proc.communicate()[1]
            never_started("the OCSP responder", self.proc.returncode, why)
            raise Failure("the OCSP responder did not start: %s" % why[-800:])
        return self

    def __exit__(self, *exc):
        self.proc.terminate()
        try:
            self.proc.wait(timeout=30)
        except subprocess.TimeoutExpired:
            self.proc.kill()


def fetch_args(tree, work, hard, allow_loopback=True):
    args = tls_args(tree, "--client-ca", os.path.join(work, "ca.pem"),
                    "--revocation-fetch")
    if hard:
        args.append("--revocation-hard")
    if allow_loopback:
        args += ["--revocation-allow-class", "loopback"]
    return args


def serve(tree, prefix, app_dir, work, args, fn):
    mount = ["-v", "%s:%s:z" % (work, work)]
    with EchoServer(tree, prefix, app_dir, args, options=mount) as server:
        fn(server)


def whoami(work, port, leaf):
    """What the example says of a client that presents @p leaf, or None when
    it was refused (no answer)."""
    out = s_client(work, port, ["-tls1_3", "-cert", leaf + ".pem", "-key",
                                leaf + ".key", "-ign_eof"],
                   get(port, "Connection: close\r\n"))
    if "HTTP/1.1 200" not in out:
        return None
    return said(out[out.index("HTTP/1.1 200"):].replace("\r", ""))


HITS = []


def expect_served(what, facts, **want):
    if facts is None:
        raise Failure("%s: the client was refused (the list server was asked "
                      "for %r)" % (what, HITS[-1].hits if HITS else None))
    for key, value in want.items():
        key = key.replace("_", "-")
        if facts.get(key) != value:
            raise Failure("%s: %s is %r, not %r (%r)"
                          % (what, key, facts.get(key), value, facts))


def ext(ocsp=None, crl=None):
    s = ""
    if ocsp:
        s += "authorityInfoAccess=OCSP;URI:%s\\n" % ocsp
    if crl:
        s += "crlDistributionPoints=URI:%s\\n" % crl
    return s


def ocsp_openssl(tree, prefix, app_dir):
    work = workdir(tree)
    try:
        port = free_port()
        url = "http://%s:%d/" % (LOCAL, port)
        pki(tree, work, [("good", ext(ocsp=url)),
                         ("good-revoked", ext(ocsp=url))])
        with Responder(work, port):
            def run(server):
                f = whoami(work, server.port, "good")
                if f is None:
                    _rc, o, e = peer(
                        "openssl-ocsp", work,
                        ["openssl", "ocsp", "-issuer", "ca.pem", "-cert",
                         "good.pem", "-url", url, "-CAfile", "ca.pem",
                         "-resp_text"])
                    raise Failure("OCSP good: refused; the responder says: "
                                  "%s %s" % (o[-1500:], e[-500:]))
                expect_served("OCSP good", f, client_auth="authenticated",
                              revocation="checked")
                if whoami(work, server.port, "good-revoked") is not None:
                    raise Failure("OCSP: a revoked client was served")
            serve(tree, prefix, app_dir, work,
                  fetch_args(tree, work, hard=True), run)
    finally:
        shutil.rmtree(work, ignore_errors=True)


def crl_server(tree, prefix, app_dir):
    work = workdir(tree)
    try:
        with FetchServer() as fs:
            crl = "http://%s:%d/ca.crl" % (LOCAL, fs.port)
            pki(tree, work, [("good", ext(crl=crl)),
                             ("good-revoked", ext(crl=crl))])
            fs.load(os.path.join(work, "ca.crl.der"))
            HITS.append(fs)

            def run(server):
                f = whoami(work, server.port, "good")
                if f is None:
                    _rc, o, e = peer(
                        "openssl-ocsp", work,
                        ["sh", "-c", "openssl crl -in ca.crl -noout -text; "
                         "openssl verify -crl_check -CAfile ca.pem "
                         "-CRLfile ca.crl good.pem; "
                         "openssl x509 -in ca.pem -noout -text | head -40"])
                    raise Failure("CRL good: refused (asked for %r): %s %s"
                                  % (fs.hits, o[-2500:], e[-500:]))
                expect_served("CRL good", f, client_auth="authenticated",
                              revocation="checked")
                if whoami(work, server.port, "good-revoked") is not None:
                    raise Failure("CRL: a revoked client was served")
                if fs.count("/ca.crl") < 1:
                    raise Failure("CRL: the list was never fetched")
            serve(tree, prefix, app_dir, work,
                  fetch_args(tree, work, hard=True), run)
    finally:
        shutil.rmtree(work, ignore_errors=True)


PATHOLOGIES = ["/slow.crl", "/huge.crl", "/redirect.crl", "/garbage.crl",
               "/status500.crl", "/empty.crl"]


def crl_pathologies(tree, prefix, app_dir):
    work = workdir(tree)
    try:
        with FetchServer() as fs:
            leaves = [("p%d" % i, ext(crl="http://%s:%d%s" % (LOCAL, fs.port, p)))
                      for i, p in enumerate(PATHOLOGIES)]
            pki(tree, work, leaves)
            fs.load(os.path.join(work, "ca.crl.der"))

            def soft(server):
                for i, p in enumerate(PATHOLOGIES):
                    f = whoami(work, server.port, "p%d" % i)
                    expect_served("soft %s" % p, f,
                                  client_auth="authenticated")
                    if f.get("revocation") == "checked":
                        raise Failure("soft %s: reported as checked" % p)
                    # A server that never fetches serves the same client
                    # unchecked: only the hit shows the pathology was met.
                    if fs.count(p) < 1:
                        raise Failure("soft %s: the server never asked for it"
                                      % p)
            serve(tree, prefix, app_dir, work,
                  fetch_args(tree, work, hard=False), soft)

            def hard(server):
                for i, p in enumerate(PATHOLOGIES):
                    before = fs.count(p)
                    if whoami(work, server.port, "p%d" % i) is not None:
                        raise Failure("hard %s: the client was served" % p)
                    if fs.count(p) <= before:
                        raise Failure("hard %s: refused without asking for it"
                                      % p)
            serve(tree, prefix, app_dir, work,
                  fetch_args(tree, work, hard=True), hard)
            if fs.count("/ca.crl") != 0:
                raise Failure("a redirect was followed to /ca.crl")
    finally:
        shutil.rmtree(work, ignore_errors=True)


def crl_address_policy(tree, prefix, app_dir):
    work = workdir(tree)
    try:
        with FetchServer() as fs:
            crl = "http://%s:%d/ca.crl" % (LOCAL, fs.port)
            pki(tree, work, [("good", ext(crl=crl))])
            fs.load(os.path.join(work, "ca.crl.der"))

            def run(server):
                # The default policy allows public addresses only.
                if whoami(work, server.port, "good") is not None:
                    raise Failure("a fetch to loopback was allowed by default")
                if fs.count("/ca.crl") != 0:
                    raise Failure("loopback was dialed under the default policy")
            serve(tree, prefix, app_dir, work,
                  fetch_args(tree, work, hard=True, allow_loopback=False), run)

            def allowed(server):
                # The same list, the same client, the address allowed: the
                # fetch is made and the client is served on its answer. A
                # server that never fetches fails here, not above.
                f = whoami(work, server.port, "good")
                expect_served("loopback allowed", f,
                              client_auth="authenticated",
                              revocation="checked")
                if fs.count("/ca.crl") < 1:
                    raise Failure("loopback was allowed and never dialed")
            serve(tree, prefix, app_dir, work,
                  fetch_args(tree, work, hard=True, allow_loopback=True),
                  allowed)
    finally:
        shutil.rmtree(work, ignore_errors=True)


def non_http_urls(tree, prefix, app_dir):
    """ldap: and https: URLs beside the http: URL are skipped; an ldap: URL
    alone leaves nothing to fetch."""
    work = workdir(tree)
    try:
        with FetchServer() as fs:
            http = "http://%s:%d/ca.crl" % (LOCAL, fs.port)
            pki(tree, work, [
                ("mixed", "crlDistributionPoints=URI:ldap://%s:%d/ldap.crl,"
                 "URI:https://%s:%d/https.crl,URI:%s\\n"
                 % (LOCAL, fs.port, LOCAL, fs.port, http)),
                ("ldap", "crlDistributionPoints=URI:ldap://%s/cn=ca\\n"
                 % LOCAL)])
            fs.load(os.path.join(work, "ca.crl.der"))
            HITS.append(fs)

            def run(server):
                f = whoami(work, server.port, "mixed")
                expect_served("mixed", f, client_auth="authenticated",
                              revocation="checked")
                # The URLs that are not http: name the list server's own
                # port, so a fetcher that dialed one would be seen to.
                for path in ("/ldap.crl", "/https.crl"):
                    if fs.count(path) != 0:
                        raise Failure("mixed: %s was fetched, though its "
                                      "scheme is not http (%r)"
                                      % (path, fs.hits))
                if fs.count("/ca.crl") < 1:
                    raise Failure("mixed: the http: URL was never fetched "
                                  "(%r)" % fs.hits)
                if whoami(work, server.port, "ldap") is not None:
                    raise Failure("hard: an ldap-only client was served")
            serve(tree, prefix, app_dir, work,
                  fetch_args(tree, work, hard=True), run)

            def soft(server):
                f = whoami(work, server.port, "ldap")
                expect_served("soft ldap", f, client_auth="authenticated")
                if f.get("revocation") == "checked":
                    raise Failure("soft: an ldap-only client was 'checked'")
            serve(tree, prefix, app_dir, work,
                  fetch_args(tree, work, hard=False), soft)
    finally:
        shutil.rmtree(work, ignore_errors=True)


def gnutls_client_cert(tree, prefix, app_dir):
    work = workdir(tree)
    try:
        with FetchServer() as fs:
            crl = "http://%s:%d/ca.crl" % (LOCAL, fs.port)
            pki(tree, work, [("good", ext(crl=crl)),
                             ("good-revoked", ext(crl=crl))])
            fs.load(os.path.join(work, "ca.crl.der"))

            def ask(server, leaf):
                _rc, out = gnutls(
                    work, server.port,
                    ["--priority", "NORMAL:-VERS-ALL:+VERS-TLS1.3",
                     "--sni-hostname", "toy.test", "--verify-hostname",
                     "toy.test", "--x509certfile", leaf + ".pem",
                     "--x509keyfile", leaf + ".key"],
                    get(server.port, "Connection: close\r\n"))
                return out

            def run(server):
                out = ask(server, "good")
                if "client-auth=authenticated" not in out or \
                        "revocation=checked" not in out:
                    raise Failure("gnutls-cli: a good client: %s" % out[-800:])
                out = ask(server, "good-revoked")
                if "HTTP/1.1 200" in out:
                    raise Failure("gnutls-cli: a revoked client was served: "
                                  "%s" % out[-800:])
            # gnutls reads the files it is given from /work, and the example
            # the CA from where it is mounted.
            serve(tree, prefix, app_dir, work,
                  fetch_args(tree, work, hard=True), run)
    finally:
        shutil.rmtree(work, ignore_errors=True)


def gnutls_pha(tree, prefix, app_dir):
    work = workdir(tree)
    try:
        pki(tree, work, [("good", "")])

        def run(server):
            _rc, out = gnutls(
                work, server.port,
                ["--priority", "NORMAL:-VERS-ALL:+VERS-TLS1.3",
                 "--sni-hostname", "toy.test", "--verify-hostname",
                 "toy.test", "--post-handshake-auth", "--x509certfile",
                 "good.pem", "--x509keyfile", "good.key"],
                (("GET /pha HTTP/1.1\r\nHost: toy.test:%d\r\n"
                  "Connection: close\r\n\r\n") % server.port).encode())
            if "pha=ok" not in out or "client-auth=authenticated" not in out:
                raise Failure("gnutls-cli: the question was not answered: %s"
                              % out[-1200:])
        serve(tree, prefix, app_dir, work,
              tls_args(tree, "--client-ca", os.path.join(work, "ca.pem"),
                       "--pha"), run)
    finally:
        shutil.rmtree(work, ignore_errors=True)


def curl_h2_pha(tree, prefix, app_dir):
    """Over HTTP/2 the example never asks: the stream is reset
    HTTP_1_1_REQUIRED (RFC 8740 section 3, RFC 9113 sections 7 and 9.2.3)."""
    work = workdir(tree)
    try:
        pki(tree, work, [("good", "")])

        def run(server):
            command = ["curl", "-sS", "-v", "--http2", "--cacert",
                       "root.pem", "--resolve",
                       "toy.test:%d:%s" % (server.port, LOCAL), "--max-time",
                       "30", "--retry", "0", "-o", "body",
                       "https://toy.test:%d/pha" % server.port]
            rc, out, err = peer("curl", work, command)
            if "using HTTP/2" not in err:
                raise Failure("curl did not speak HTTP/2: %s" % err[-800:])
            if "HTTP_1_1_REQUIRED" not in err and "err 13" not in err:
                raise Failure("curl: the stream was not reset "
                              "HTTP_1_1_REQUIRED: %s" % err[-1200:])
            # What a client does with the reset is the client's: observed,
            # not required. curl repeats the request on a new HTTP/1.1
            # connection, where the question can be asked; the body it ends
            # with must have come from there, never from the reset stream.
            reset_at = max(err.rfind("HTTP_1_1_REQUIRED"), err.rfind("err 13"))
            again = err.find("using HTTP/1.x", reset_at)
            retried = again >= 0 and "Connection #1" in err
            body = os.path.join(work, "body")
            has_body = os.path.exists(body) and os.path.getsize(body) > 0
            if has_body and not retried:
                raise Failure("curl was given a body on the reset stream")
            if has_body:
                with open(body, "rb") as f:
                    got = f.read(200)
                if not got.startswith(b"pha=ok"):
                    raise Failure("curl's repeat over HTTP/1.1 was given %r"
                                  % got)
            elif rc == 0:
                raise Failure("curl ended well on a reset stream")
            _rc, ver, _e = peer("curl", work, ["curl", "--version"])
            print("curl-h2-pha: observed %s: exit %d, repeated over "
                  "HTTP/1.1 %s"
                  % (ver.split("\n")[0].strip(), rc,
                     "yes" if retried else "no"))
        serve(tree, prefix, app_dir, work,
              tls_args(tree, "--client-ca", os.path.join(work, "ca.pem"),
                       "--pha"), run)
    finally:
        shutil.rmtree(work, ignore_errors=True)


CASES = [
    ("openssl-ocsp-responder", ocsp_openssl),
    ("crl-server", crl_server),
    ("crl-pathologies", crl_pathologies),
    ("crl-address-policy", crl_address_policy),
    ("revocation-non-http-urls", non_http_urls),
    ("gnutls-client-cert-revocation", gnutls_client_cert),
    ("gnutls-pha", gnutls_pha),
    ("curl-h2-pha", curl_h2_pha),
]
