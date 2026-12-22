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
import re
import shutil
import tempfile
import threading
import time

import lifetime
import ocsp_relay
import replay_relay
from common import (ENGINE, STOPPED, Beside, EchoServer, Failure,
                    engine_args, free_port,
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


class Responder(Beside):
    """`openssl ocsp` answering from the index, in the pinned image."""

    def __init__(self, work, port):
        self.port = port
        opts = ["--network", "host"] + engine_args(user=False) + [
            "-v", "%s:/work:z" % work, "-w", "/work"]
        super().__init__("the OCSP responder", lifetime.command(
            ENGINE, images()["openssl-ocsp"],
            ["openssl", "ocsp", "-index", "index.txt", "-CA", "ca.pem",
             "-rsigner", "ca.pem", "-rkey", "ca.key", "-ndays", "7",
             "-port", str(port)], 600, opts), STOPPED)

    def __enter__(self):
        self.launch()
        # A probe connection would be a request the responder takes in turn
        # (it serves one connection at a time), so it is given time instead,
        # and must still be running.
        time.sleep(4)
        if self.proc.poll() is not None:
            why = self.proc.communicate()[1]
            never_started("the OCSP responder", self.proc.returncode, why)
            raise Failure("the OCSP responder did not start: %s" % why[-800:])
        return self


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


def present(work, port, leaf):
    return s_client(work, port, ["-tls1_3", "-cert", leaf + ".pem", "-key",
                                 leaf + ".key", "-ign_eof"],
                    get(port, "Connection: close\r\n"))


def alert(work, port, leaf):
    """The alert a client that presents @p leaf is refused with, or None."""
    found = re.search(r"alert ([a-z ]+)", present(work, port, leaf))
    return found and found.group(1)


def whoami(work, port, leaf):
    """What the example says of a client that presents @p leaf, or None when
    it was refused (no answer)."""
    out = present(work, port, leaf)
    if "HTTP/1.1 200" not in out:
        return None
    return said(out[out.index("HTTP/1.1 200"):].replace("\r", ""))


def expect_served(what, facts, **want):
    if facts is None:
        raise Failure("%s: the client was refused (the list server was asked "
                      "for %r)" % (what, FetchServer.last.hits if FetchServer.last else None))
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
                    raise Failure("OCSP good: refused with the alert %s; the "
                                  "responder says: %s %s" % (
                                      alert(work, server.port, "good"),
                                      o[-1500:], e[-500:]))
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
               "/status500.crl", "/empty.crl", "/endless.crl",
               "/trickle.crl"]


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
            # The head is bounded in octets as well as in time: what a socket
            # holds on the way to a fetcher that stopped reading is far less
            # than what one that read for its whole two seconds would take.
            if fs.fields * 100 > 8 << 20:
                raise Failure("/endless.crl: %d fields of a head were taken"
                              % fs.fields)
    finally:
        shutil.rmtree(work, ignore_errors=True)


def crl_content_type(tree, prefix, app_dir):
    """A list served as another type is the list: nothing in a response but
    its status and its framing is read, and what the octets are is for the
    certificate library to say (they are signed)."""
    work = workdir(tree)
    try:
        with FetchServer() as fs:
            url = "http://%s:%d/type.crl" % (LOCAL, fs.port)
            pki(tree, work, [("good", ext(crl=url)),
                             ("good-revoked", ext(crl=url))])
            fs.load(os.path.join(work, "ca.crl.der"))

            def run(server):
                expect_served("a list as text/html",
                              whoami(work, server.port, "good"),
                              client_auth="authenticated",
                              revocation="checked")
                if whoami(work, server.port, "good-revoked") is not None:
                    raise Failure("a list as text/html: a revoked client was "
                                  "served")
            serve(tree, prefix, app_dir, work,
                  fetch_args(tree, work, hard=True), run)
    finally:
        shutil.rmtree(work, ignore_errors=True)


def with_responder(tree, prefix, app_dir, leaves, fn, more=(), hold=0.0,
                   unknown=()):
    """fn(server, relay, work) with the example checking, hard, client
    certificates whose OCSP URLs lead through a relay (ocsp_relay.py) to
    `openssl ocsp`. @p leaves are (name, what follows the port in its URL);
    the responder's index does not have those of @p unknown."""
    work = workdir(tree)
    try:
        port, upstream = free_port(), free_port()
        pki(tree, work, [
            (name, ext(ocsp="http://%s:%d%s" % (LOCAL, port, path)))
            for name, path in leaves])
        index = os.path.join(work, "index.txt")
        with open(index) as f:
            lines = [l for l in f
                     if not l.rstrip("\n").endswith(
                         tuple("/CN=" + n for n in unknown) or "\0")]
        with open(index, "w") as f:
            f.writelines(lines)
        with Responder(work, upstream), \
                ocsp_relay.Relay(port, upstream, hold) as relay:
            serve(tree, prefix, app_dir, work,
                  fetch_args(tree, work, hard=True) + list(more),
                  lambda server: fn(server, relay, work))
    finally:
        shutil.rmtree(work, ignore_errors=True)


def ocsp_post(tree, prefix, app_dir):
    """A request whose URL would pass 255 octets is a POST, and a shorter one
    a GET (RFC 6960 appendix A.1, RFC 5019 section 5)."""
    long = "/" + "a" * 230

    def run(server, relay, work):
        for name, method in (("good", "GET"), ("long", "POST")):
            before = len(relay.asked)
            facts = whoami(work, server.port, name)
            asked = relay.asked[before:]
            if [a.method for a in asked] != [method]:
                raise Failure("OCSP for %s was asked %r, not one %s" % (
                    name, [(a.method, len(a.target)) for a in asked], method))
            expect_served("OCSP by " + method, facts,
                          client_auth="authenticated", revocation="checked")
        if (asked[0].target, asked[0].type) != (
                long, "application/ocsp-request") or not asked[0].body:
            raise Failure("OCSP: the POST was %r" % (asked[0],))
        if whoami(work, server.port, "long-revoked") is not None:
            raise Failure("OCSP by POST: a revoked client was served")
    with_responder(tree, prefix, app_dir, [
        ("good", "/"), ("long", long), ("long-revoked", long)], run)


def ocsp_unknown(tree, prefix, app_dir):
    """`unknown` is no answer (RFC 6960 section 2.2): the client is refused
    where one is demanded."""
    def run(server, relay, work):
        expect_served("OCSP good", whoami(work, server.port, "good"),
                      revocation="checked")
        if whoami(work, server.port, "stranger") is not None:
            raise Failure("OCSP: a client of unknown status was served")
        if len(relay.asked) != 2 or b"200 OK" not in relay.answers[-1]:
            raise Failure("OCSP: the responder was not asked of the stranger")
    with_responder(tree, prefix, app_dir, [("good", "/"), ("stranger", "/")],
                   run, unknown=["stranger"])


def ocsp_nonce(tree, prefix, app_dir):
    """Every request carries a nonce of its own (RFC 8954), and an answer that
    carries another, the one to the request before, is refused. An answer
    with none is taken: a responder that signs ahead of time sends none (RFC
    5019 section 4), and this mode does not require one."""
    def run(server, relay, work):
        for _ in range(2):
            expect_served("OCSP with a nonce",
                          whoami(work, server.port, "good"),
                          client_auth="authenticated", revocation="checked")
        first, second = relay.asked
        if first[1:] == second[1:]:
            raise Failure("OCSP: two requests carried one nonce, or none")
        relay.replay()
        if whoami(work, server.port, "good") is not None:
            raise Failure("OCSP: the answer to another nonce was taken")
        rc, out, err = peer("openssl-ocsp", work, [
            "openssl", "ocsp", "-issuer", "ca.pem", "-cert", "good.pem",
            "-url", "http://%s:%d/" % (LOCAL, relay.upstream), "-CAfile",
            "ca.pem", "-no_nonce", "-respout", "bare.der"])
        if rc != 0 or "good.pem: good" not in out:
            raise Failure("openssl ocsp: %s %s" % (out, err))
        with open(os.path.join(work, "bare.der"), "rb") as f:
            relay.give(f.read())
        expect_served("OCSP, an answer with no nonce",
                      whoami(work, server.port, "good"),
                      revocation="checked")
        if len(relay.asked) != 4:
            raise Failure("OCSP: %d requests, not 4" % len(relay.asked))
    with_responder(tree, prefix, app_dir, [("good", "/")], run,
                   more=["--revocation-nonce"])


def ocsp_shared(tree, prefix, app_dir):
    """Two clients that wait for the same answer at once are one request at
    the responder."""
    def run(server, relay, work):
        got = [None, None]

        def ask(n):
            try:
                got[n] = whoami(work, server.port, "good")
            except Failure as why:
                got[n] = why
        clients = [threading.Thread(target=ask, args=(n,)) for n in (0, 1)]
        for c in clients:
            c.start()
        for c in clients:
            c.join()
        for facts in got:
            if isinstance(facts, Failure):
                raise facts
            expect_served("OCSP, two at once", facts,
                          client_auth="authenticated", revocation="checked")
        if len(relay.asked) != 1:
            raise Failure("OCSP: two clients at once were %d requests"
                          % len(relay.asked))
    # Within the server's two seconds for a URL, and long enough for the
    # second client to have come.
    with_responder(tree, prefix, app_dir, [("good", "/")], run, hold=1.5)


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


def pha_request(port, behind=False):
    """/pha, and with @p behind a /whoami pipelined after it."""
    ask = "GET /pha HTTP/1.1\r\nHost: toy.test:%d\r\n" % port
    if not behind:
        return (ask + "Connection: close\r\n\r\n").encode()
    return (ask + "\r\n").encode() + get(port, "Connection: close\r\n")


def pha_args(tree, work, *more):
    return tls_args(tree, "--client-ca", os.path.join(work, "ca.pem"),
                    "--pha", *more)


PHA_CLIENT = ["-tls1_3", "-enable_pha", "-ign_eof"]


def s_client_pha_declined(tree, prefix, app_dir):
    """A client that answers the question with an empty certificate goes on,
    unauthenticated, where one was requested, and is refused
    certificate_required where one was demanded (RFC 8446 section 4.4.2.4)."""
    work = workdir(tree)
    try:
        pki(tree, work, [("good", "")])

        def request(server):
            out = s_client(work, server.port, PHA_CLIENT,
                           pha_request(server.port, behind=True), hold=2)
            parts = out.split("HTTP/1.1 200 OK")
            if len(parts) != 3 or "pha=ok" not in parts[1] or \
                    "client-auth=declined" not in parts[1] or \
                    "client-auth=declined" not in parts[2]:
                raise Failure("s_client: declining a question that may be "
                              "declined: %s" % out[-1200:])

        def require(server):
            out = s_client(work, server.port, PHA_CLIENT,
                           pha_request(server.port, behind=True), hold=2)
            if "HTTP/1.1 " in out:
                raise Failure("s_client: a client that declined a demand was "
                              "answered: %s" % out[-1200:])
            if "SSL alert number 116" not in out:
                raise Failure("s_client: declining a demand was not refused "
                              "certificate_required: %s" % out[-1200:])
        serve(tree, prefix, app_dir, work, pha_args(tree, work), request)
        serve(tree, prefix, app_dir, work,
              pha_args(tree, work, "--pha-mode", "require"), require)
    finally:
        shutil.rmtree(work, ignore_errors=True)


def s_client_pha_revoked(tree, prefix, app_dir):
    """The certificate that answers the question is checked for revocation as
    one of the handshake is."""
    work = workdir(tree)
    try:
        with FetchServer() as fs:
            crl = "http://%s:%d/ca.crl" % (LOCAL, fs.port)
            pki(tree, work, [("good", ext(crl=crl)),
                             ("good-revoked", ext(crl=crl))])
            fs.load(os.path.join(work, "ca.crl.der"))

            def run(server):
                def ask(leaf):
                    return s_client(
                        work, server.port, PHA_CLIENT +
                        ["-cert", leaf + ".pem", "-key", leaf + ".key"],
                        pha_request(server.port, behind=True), hold=3)
                out = ask("good")
                if out.count("client-auth=authenticated") != 2 or \
                        "revocation=checked" not in out:
                    raise Failure("s_client: a good client was not checked "
                                  "after the handshake: %s" % out[-1200:])
                if fs.count("/ca.crl") < 1:
                    raise Failure("the list was never fetched")
                out = ask("good-revoked")
                if "HTTP/1.1 " in out:
                    raise Failure("s_client: a client revoked after the "
                                  "handshake was answered: %s" % out[-1200:])
                if "SSL alert number 44" not in out:
                    raise Failure("s_client: a revoked client was not refused "
                                  "certificate_revoked: %s" % out[-1200:])
            serve(tree, prefix, app_dir, work,
                  fetch_args(tree, work, hard=True) + ["--pha"], run)
    finally:
        shutil.rmtree(work, ignore_errors=True)


# pha_answer_ms is ten seconds; what the client and the machine add.
PHA_ANSWER_S = 10
PHA_SLACK_S = 3


def s_client_pha_clock(tree, prefix, app_dir):
    """A client whose answer never comes is let go when its time is up: what
    s_client says after its request is kept from the server."""
    work = workdir(tree)
    try:
        pki(tree, work, [("good", "")])

        def run(server):
            # Its Finished and its request are the two records let through.
            relay = replay_relay.Muted(server.port, 2)
            try:
                out = s_client(work, relay.port, PHA_CLIENT + [
                    "-cert", "good.pem", "-key", "good.key"],
                    pha_request(server.port), hold=PHA_ANSWER_S + 8)
            finally:
                relay.close()
            if "HTTP/1.1 " in out:
                raise Failure("s_client: a question with no answer was "
                              "answered: %s" % out[-1200:])
            took = relay.closed_after
            if took is None or not PHA_ANSWER_S - 1 <= took <= \
                    PHA_ANSWER_S + PHA_SLACK_S:
                raise Failure("a client that did not answer was let go after "
                              "%s s, not %d" % (
                                  took and round(took, 1), PHA_ANSWER_S))
            return "let go after %.1f s" % took
        serve(tree, prefix, app_dir, work, pha_args(tree, work), run)
    finally:
        shutil.rmtree(work, ignore_errors=True)


def gnutls_pha_declined(tree, prefix, app_dir):
    """gnutls-cli with nothing to present, and with a request pipelined behind
    the question it answers."""
    work = workdir(tree)
    try:
        pki(tree, work, [("good", "")])

        def run(server):
            def ask(*more):
                _rc, out = gnutls(
                    work, server.port,
                    ["--priority", "NORMAL:-VERS-ALL:+VERS-TLS1.3",
                     "--sni-hostname", "toy.test", "--verify-hostname",
                     "toy.test", "--post-handshake-auth"] + list(more),
                    pha_request(server.port, behind=True))
                return out.split("HTTP/1.1 200 OK")
            for who, more in (
                    ("declined", ()),
                    ("authenticated", ("--x509certfile", "good.pem",
                                       "--x509keyfile", "good.key"))):
                parts = ask(*more)
                if len(parts) != 3 or "pha=ok" not in parts[1] or any(
                        "client-auth=" + who not in p for p in parts[1:]):
                    raise Failure("gnutls-cli: not %s in both answers: %s"
                                  % (who, "".join(parts)[-1500:]))
        serve(tree, prefix, app_dir, work, pha_args(tree, work), run)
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
    ("crl-content-type", crl_content_type),
    ("crl-address-policy", crl_address_policy),
    ("openssl-ocsp-post", ocsp_post),
    ("openssl-ocsp-unknown", ocsp_unknown),
    ("openssl-ocsp-nonce", ocsp_nonce),
    ("openssl-ocsp-shared", ocsp_shared),
    ("revocation-non-http-urls", non_http_urls),
    ("gnutls-client-cert-revocation", gnutls_client_cert),
    ("gnutls-pha", gnutls_pha),
    ("gnutls-pha-declined", gnutls_pha_declined),
    ("s_client-pha-declined", s_client_pha_declined),
    ("s_client-pha-revoked", s_client_pha_revoked),
    ("s_client-pha-clock", s_client_pha_clock),
    ("curl-h2-pha", curl_h2_pha),
]
