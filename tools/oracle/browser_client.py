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
"""Drives a headless browser against the echo example, in the browsers' image.

usage: browser_client.py chromium|firefox PORT ROOT.pem

The names toy.test, a.toy.test and b.toy.test must resolve to the server, and
ROOT.pem signs its certificate, which covers all three. Chromium is driven
over its debugging protocol and Firefox over WebDriver BiDi: each navigates,
and runs the page's own script, so what is measured is what the browser does
with a page's requests. Exits 0 when every check holds, and otherwise says
which did not."""

import json
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.request

from websockets.sync.client import connect

COOKIES = 150
RESOURCES = 100
UPLOAD = 1 << 20

# Run on https://toy.test/: subresources, an upload and a jar of cookies.
PAGE = """(async () => {
  const get = (path, init) =>
    fetch(path, Object.assign({cache: 'no-store'}, init));
  const out = {};
  out.navigation = performance.getEntriesByType('navigation')[0]
    .nextHopProtocol;
  out.first = document.body.textContent;
  const sizes = Array.from({length: %(resources)d}, (_, i) => 1000 + i * 7);
  out.short = (await Promise.all(sizes.map(async (n) => {
    const got = await (await get('/large/' + n)).arrayBuffer();
    return got.byteLength === n ? 0 : 1;
  }))).reduce((a, b) => a + b, 0);
  const loaded = performance.getEntriesByType('resource');
  out.loaded = loaded.length;
  out.protocols = Array.from(new Set(loaded.map((e) => e.nextHopProtocol)));
  const body = new Uint8Array(%(upload)d);
  let digest = 0xcbf29ce484222325n;
  for (let i = 0; i < body.length; i++) {
    body[i] = (i * 31 + 7) & 255;
    digest = BigInt.asUintN(64, (digest ^ BigInt(body[i])) * 0x100000001b3n);
  }
  out.sent = 'length=' + body.length + '\\nfnv1a64=' +
    digest.toString(16).padStart(16, '0') + '\\n';
  out.digest = await (await get('/digest', {method: 'POST', body})).text();
  for (let i = 0; i < %(cookies)d; i++) {
    document.cookie = 'c' + i + '=v' + i;
  }
  try {
    const after = await get('/whoami');
    out.jar = after.status + '\\n' + await after.text();
  } catch (e) {
    out.jar = String(e);
  }
  return JSON.stringify(out);
})()""" % {"resources": RESOURCES, "upload": UPLOAD, "cookies": COOKIES}

# The document a navigation arrived at.
DOCUMENT = """JSON.stringify({
  navigation: performance.getEntriesByType('navigation')[0].nextHopProtocol,
  text: document.body ? document.body.textContent : ''})"""


def fail(what):
    print("browser_client: " + what, file=sys.stderr)
    sys.exit(1)


def trust(db, root):
    """Makes the NSS database at @p db trust @p root for servers."""
    os.makedirs(db, exist_ok=True)
    if not os.path.exists(os.path.join(db, "cert9.db")):
        subprocess.run(["certutil", "-N", "-d", "sql:" + db,
                        "--empty-password"], check=True)
    subprocess.run(["certutil", "-A", "-d", "sql:" + db, "-t", "C,,",
                    "-n", "test-root", "-i", root], check=True)


class Protocol:
    """One websocket of numbered commands and their answers."""

    def __init__(self, url):
        self.ws = connect(url, max_size=None, proxy=None, open_timeout=30)
        self.n = 0

    def call(self, method, params=None):
        self.n += 1
        self.ws.send(json.dumps(
            {"id": self.n, "method": method, "params": params or {}}))
        while True:
            said = json.loads(self.ws.recv(timeout=90))
            if said.get("id") != self.n:
                continue
            if "error" in said:
                fail("%s: %s %s" % (method, said["error"],
                                    said.get("message", "")))
            return said.get("result", {})


class Chromium:
    def __init__(self, home, root):
        for db in (".pki/nssdb", ".local/share/pki/nssdb"):
            trust(os.path.join(home, db), root)
        data = os.path.join(home, "chromium")
        self.proc = subprocess.Popen(
            ["chromium", "--headless=new", "--no-sandbox", "--disable-gpu",
             "--disable-dev-shm-usage", "--no-proxy-server", "--no-first-run",
             "--disable-background-networking", "--disable-quic",
             "--remote-debugging-port=0", "--user-data-dir=" + data,
             "about:blank"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        active = os.path.join(data, "DevToolsActivePort")
        for _ in range(600):
            if os.path.exists(active) and len(open(active).read().split()) > 1:
                break
            time.sleep(0.1)
        else:
            fail("chromium did not open its debugging port")
        port = open(active).read().split()[0]
        for _ in range(100):
            pages = [t for t in json.load(urllib.request.urlopen(
                "http://127.0.0.1:%s/json/list" % port, timeout=10))
                if t["type"] == "page"]
            if pages:
                break
            time.sleep(0.1)
        else:
            fail("chromium has no page")
        self.p = Protocol(pages[0]["webSocketDebuggerUrl"])
        self.p.call("Page.enable")

    def evaluate(self, script):
        got = self.p.call("Runtime.evaluate", {
            "expression": script, "awaitPromise": True,
            "returnByValue": True})
        if "exceptionDetails" in got:
            fail("the page's script threw: %s" % got["exceptionDetails"])
        return got["result"]["value"]

    def navigate(self, url):
        said = self.p.call("Page.navigate", {"url": url})
        if said.get("errorText"):
            fail("navigating to %s: %s" % (url, said["errorText"]))
        for _ in range(600):
            try:
                if self.evaluate("location.href + ' ' + document.readyState") \
                        == url + " complete":
                    return
            except SystemExit:
                raise
            time.sleep(0.1)
        fail("%s did not finish loading" % url)


class Firefox:
    def __init__(self, home, root):
        profile = os.path.join(home, "firefox")
        trust(profile, root)
        prefs = {
            "network.proxy.type": 0,
            "network.trr.mode": 5,
            "network.http.http3.enable": False,
            "network.captive-portal-service.enabled": False,
            "network.connectivity-service.enabled": False,
            "browser.shell.checkDefaultBrowser": False,
            "datareporting.policy.dataSubmissionEnabled": False,
        }
        with open(os.path.join(profile, "user.js"), "w") as f:
            for name, value in prefs.items():
                f.write("user_pref(%s, %s);\n" % (json.dumps(name),
                                                  json.dumps(value)))
        log = os.path.join(home, "firefox.log")
        self.proc = subprocess.Popen(
            ["firefox-esr", "--headless", "--no-remote", "--profile", profile,
             "--remote-debugging-port", "0"],
            stdout=open(log, "w"), stderr=subprocess.STDOUT)
        for _ in range(600):
            m = re.search(r"WebDriver BiDi listening on (ws://\S+)",
                          open(log).read())
            if m:
                break
            time.sleep(0.1)
        else:
            fail("firefox did not open its debugging port: %s"
                 % open(log).read()[-1500:])
        self.p = Protocol(m.group(1) + "/session")
        self.p.call("session.new", {"capabilities": {}})
        self.context = self.p.call(
            "browsingContext.getTree")["contexts"][0]["context"]

    def evaluate(self, script):
        got = self.p.call("script.evaluate", {
            "expression": script, "awaitPromise": True,
            "target": {"context": self.context}})
        if got["type"] != "success":
            fail("the page's script threw: %s" % got)
        return got["result"]["value"]

    def navigate(self, url):
        self.p.call("browsingContext.navigate",
                    {"context": self.context, "url": url, "wait": "complete"})


def said(text):
    return dict(line.split("=", 1) for line in text.splitlines()
                if "=" in line)


def need(what, ok, seen):
    if not ok:
        fail("%s: %r" % (what, seen))


def run(browser, port):
    origin = "https://%%s:%d" % port
    browser.navigate(origin % "toy.test" + "/whoami")
    page = json.loads(browser.evaluate(PAGE))
    first = said(page["first"])
    need("the page is HTTP/2", page["navigation"] == "h2" and
         first.get("protocol") == "HTTP/2" and first.get("alpn") == "h2",
         (page["navigation"], first))
    need("%d subresources" % RESOURCES,
         page["short"] == 0 and page["loaded"] >= RESOURCES and
         page["protocols"] == ["h2"],
         (page["short"], page["loaded"], page["protocols"]))
    need("the upload's digest", page["digest"] == page["sent"],
         (page["digest"], page["sent"]))
    jar = said(page["jar"])
    need("a jar of %d cookies" % COOKIES,
         page["jar"].startswith("200\n") and
         jar.get("cookies") == str(COOKIES), page["jar"][:400])
    need("one connection for the page", jar.get("peer") == first.get("peer"),
         (first.get("peer"), jar.get("peer")))

    browser.navigate(origin % "a.toy.test" + "/whoami")
    other = json.loads(browser.evaluate(DOCUMENT))
    two = said(other["text"])
    need("one connection across two covered names",
         other["navigation"] == "h2" and two.get("sni") == "toy.test" and
         two.get("authority") == "a.toy.test:%d" % port and
         two.get("peer") == first.get("peer"), (first.get("peer"), two))

    browser.navigate(origin % "b.toy.test" + "/own-name")
    again = json.loads(browser.evaluate(DOCUMENT))
    three = said(again["text"])
    need("sent again on its own connection after 421",
         again["navigation"] == "h2" and three.get("sni") == "b.toy.test" and
         three.get("peer") not in (None, first.get("peer")),
         (first.get("peer"), again))
    # Told it was misdirected, not merely on another connection from the
    # start: the server counts the 421s it sent.
    browser.navigate(origin % "b.toy.test" + "/misdirected")
    count = said(json.loads(browser.evaluate(DOCUMENT))["text"])
    need("a 421 was sent and obeyed", int(count.get("misdirected", "0")) >= 1,
         count)


def main():
    name, port, root = sys.argv[1], int(sys.argv[2]), sys.argv[3]
    home = tempfile.mkdtemp(prefix="browser-")
    os.environ["HOME"] = home
    browser = {"chromium": Chromium, "firefox": Firefox}[name](home, root)
    try:
        run(browser, port)
    finally:
        browser.proc.kill()
        browser.proc.wait()
    print("browser_client: %s: every check holds" % name)


if __name__ == "__main__":
    main()
