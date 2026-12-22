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

    def call(self, method, params=None, may_fail=False):
        self.n += 1
        self.ws.send(json.dumps(
            {"id": self.n, "method": method, "params": params or {}}))
        while True:
            said = json.loads(self.ws.recv(timeout=90))
            if said.get("id") != self.n:
                continue
            if "error" in said and may_fail:
                return {}
            if "error" in said:
                fail("%s: %s %s" % (method, said["error"],
                                    said.get("message", "")))
            return said.get("result", {})


class Chromium:
    def __init__(self, home, root):
        for db in (".pki/nssdb", ".local/share/pki/nssdb"):
            trust(os.path.join(home, db), root)
        data = os.path.join(home, "chromium")
        self.log = os.path.join(home, "net-log.json")
        self.proc = subprocess.Popen(
            ["chromium", "--headless=new", "--no-sandbox", "--disable-gpu",
             "--disable-dev-shm-usage", "--no-proxy-server", "--no-first-run",
             "--disable-background-networking", "--disable-quic",
             # A page that is left is kept for the way back with its sockets
             # open and answering Pings, for as long as a minute.
             "--disable-features=BackForwardCache",
             "--log-net-log=" + self.log,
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

    def ends(self):
        """Ends the browser: why its own network log says each HTTP/2 session
        closed, and what changed on its network."""
        self.p.call("Browser.close", may_fail=True)
        try:
            self.proc.wait(timeout=20)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
        with open(self.log) as f:
            text = f.read()
        try:
            log = json.loads(text)
        except ValueError:  # cut off in the last event
            log = json.loads(text[:text.rindex("\n{")].rstrip(",\r\n") + "]}")
        types = {n: t for t, n in log["constants"]["logEventTypes"].items()}
        errors = {n: t for t, n in log["constants"]["netError"].items()}
        why = []
        for e in log["events"]:
            kind, p = types.get(e["type"], ""), e.get("params") or {}
            if kind == "HTTP2_SESSION_CLOSE" and "Closing all" not in \
                    p.get("description", ""):
                why.append("%s (%s)" % (p.get("description"), errors.get(
                    p.get("net_error"), p.get("net_error"))))
            elif kind.startswith("NETWORK_") and kind.endswith("_CHANGED"):
                why.append(kind)
        return why

    def evaluate(self, script, moving=False):
        """The value of @p script; with @p moving, '' where the page it was
        asked of has gone."""
        got = self.p.call("Runtime.evaluate", {
            "expression": script, "awaitPromise": True,
            "returnByValue": True}, moving)
        if moving and ("result" not in got or "exceptionDetails" in got):
            return ""
        if "exceptionDetails" in got:
            fail("the page's script threw: %s" % got["exceptionDetails"])
        return got["result"].get("value")

    def navigate(self, url):
        # Chromium drops a navigation when it reads the trust store again.
        for _ in range(5):
            said = self.p.call("Page.navigate", {"url": url})
            if said.get("errorText") != "net::ERR_CERT_VERIFIER_CHANGED":
                break
            time.sleep(1)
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
            # Told that an address on the host's network changed, as one does
            # when any container starts, Firefox closes every connection it
            # holds; what is measured here is which connection it used.
            "network.notify.changed": False,
            "network.notify.IPv6": False,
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

    def evaluate(self, script, moving=False):
        got = self.p.call("script.evaluate", {
            "expression": script, "awaitPromise": True,
            "target": {"context": self.context}}, moving)
        if moving and got.get("type") != "success":
            return ""
        if got["type"] != "success":
            fail("the page's script threw: %s" % got)
        return got["result"].get("value")

    def navigate(self, url):
        self.p.call("browsingContext.navigate",
                    {"context": self.context, "url": url, "wait": "complete"})


# Run on a page of the example: what a page's own script does with WebSocket.
WS_HELPERS = """
const connect = (url, protocols) => new Promise((resolve) => {
  const ws = protocols ? new WebSocket(url, protocols) : new WebSocket(url);
  ws.binaryType = 'arraybuffer';
  ws.queue = [];
  ws.waiters = [];
  ws.onmessage = (e) => {
    const w = ws.waiters.shift();
    if (w) { w(e.data); } else { ws.queue.push(e.data); }
  };
  ws.closePromise = new Promise((res) => {
    ws.onclose = (e) => {
      res({code: e.code, clean: e.wasClean});
      if (!ws.opened) { resolve({opened: false, code: e.code}); }
    };
  });
  ws.onopen = () => { ws.opened = true; resolve({opened: true, ws}); };
});
const next = (ws) => ws.queue.length ? Promise.resolve(ws.queue.shift()) :
  new Promise((r) => ws.waiters.push(r));
const same = (a, b) => {
  if (typeof a === 'string' || typeof b === 'string') { return a === b; }
  const x = new Uint8Array(a), y = new Uint8Array(b);
  if (x.length !== y.length) { return false; }
  for (let i = 0; i < x.length; i++) { if (x[i] !== y[i]) { return false; } }
  return true;
};
"""

WS_PAGE = """(async () => {
%(helpers)s
  const base = 'wss://toy.test:%(port)d';
  const out = {};
  const info = await connect(base + '/ws/info');
  out.info = await next(info.ws);
  out.info_close = await info.ws.closePromise;

  out.echo = [];
  const echo = await connect(base + '/ws/echo');
  for (const n of [0, 1, 125, 126, 127, 65535, 65536, 1 << 20]) {
    const text = 'a'.repeat(n);
    echo.ws.send(text);
    out.echo.push(same(await next(echo.ws), text) ? 0 : 1);
    const bin = new Uint8Array(n);
    for (let i = 0; i < n; i++) { bin[i] = (i * 31 + n) & 255; }
    echo.ws.send(bin);
    out.echo.push(same(await next(echo.ws), bin.buffer) ? 0 : 1);
  }
  echo.ws.send('\u00e9\u4e2d\ud83d\ude00');
  out.utf8 = (await next(echo.ws)) === '\u00e9\u4e2d\ud83d\ude00';
  out.extensions = echo.ws.extensions;
  echo.ws.close(1000, 'bye');
  out.client_close = await echo.ws.closePromise;

  const sub = await connect(base + '/ws/echo?protocol=chat', ['other', 'chat']);
  out.protocol = sub.ws.protocol;
  sub.ws.close();
  await sub.ws.closePromise;

  const closer = await connect(base + '/ws/close/4003');
  out.server_close = await closer.ws.closePromise;

  // A browser does not end its half of a tunnel whose closing handshake is
  // over (seen at the server: no END_STREAM and no RST_STREAM), yet opens
  // streams as though the tunnel were gone, which RFC 9113 section 5.1.2
  // does not allow. The server counts it until its close timeout resets it
  // (5 s), and refuses the stream over the limit with REFUSED_STREAM. The
  // count of 100 is taken after that.
  await new Promise((r) => setTimeout(r, 6000));

  const many = await Promise.all(Array.from({length: 100}, async (_, i) => {
    const c = await connect(base + '/ws/echo');
    if (!c.opened) { return {i, code: c.code}; }
    c.ws.send('socket ' + i);
    window.__many = (window.__many || []).concat([c.ws]);
    const got = await Promise.race([next(c.ws),
      c.ws.closePromise.then((r) => ({closed: r}))]);
    return got === 'socket ' + i ? null : {i, got: JSON.stringify(got)};
  }));
  out.many_bad = many.filter((x) => x);
  return JSON.stringify(out);
})()"""

# Run on a page of another origin of the example.
WS_CROSS = """(async () => {
%(helpers)s
  const base = 'wss://toy.test:%(port)d';
  const out = {};
  const refused = await connect(base + '/ws/echo');
  out.refused_opened = refused.opened;
  out.refused_code = refused.code;
  const allowed = await connect(base + '/ws/origin');
  out.allowed_opened = allowed.opened;
  if (allowed.opened) {
    allowed.ws.send('hello from another origin');
    out.allowed_echo = await next(allowed.ws);
    allowed.ws.close();
  }
  return JSON.stringify(out);
})()"""

# After the page that held 100 sockets is left: how many does the example count.
WS_COUNT = """(async () => {
%(helpers)s
  const base = 'wss://toy.test:%(port)d';
  let last = '';
  for (let i = 0; i < 40; i++) {
    const c = await connect(base + '/ws/count');
    if (!c.opened) { return 'not opened: ' + c.code; }
    last = await next(c.ws);
    await c.ws.closePromise;
    const m = /open=(\\d+)/.exec(last);
    if (m && Number(m[1]) <= 1) { break; }
    await new Promise((r) => setTimeout(r, 500));
  }
  return last;
})()"""

# Left open, to be closed by the example's stop.
WS_HOLD = """(async () => {
%(helpers)s
  const c = await connect('wss://toy.test:%(port)d/ws/echo');
  window.__held = c.ws;
  window.__heldClose = null;
  c.ws.closePromise.then((r) => { window.__heldClose = r; });
  c.ws.send('held');
  return await next(c.ws);
})()"""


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


def run_ws(browser, port, name):
    """The WebSocket cases: what a page sees, from the same origin, from
    another, with 100 sockets, and at the example's stop."""
    sub = {"helpers": WS_HELPERS, "port": port}
    own = "https://toy.test:%d" % port
    browser.navigate(own + "/whoami")
    page = json.loads(browser.evaluate(WS_PAGE % sub))
    info = said(page["info"].replace(" ", "\n"))
    carrier = info.get("carrier")
    need("the carrier is HTTP/1.1 or HTTP/2", carrier in ("h1", "h2")
         and info.get("scheme") in ("https", "wss"), page["info"])
    print("browser_client: %s carries WebSocket over %s" % (name, carrier))
    if name == "chromium" and carrier == "h1":
        # It takes HTTP/1.1 when the page's HTTP/2 session is gone, as after a
        # change of the browser's network, which is not the server's doing.
        fail("chromium did not use the page's HTTP/2 connection for the "
             "WebSocket; why its sessions closed: %s" % (browser.ends() or "none that did"))
    need("/ws/info closes 1000", page["info_close"]["code"] == 1000, page)
    need("every message echoed whole", page["echo"] == [0] * 16, page["echo"])
    need("UTF-8 echoed", page["utf8"], page)
    need("a client Close is answered", page["client_close"] == {"code": 1000, "clean": True},
         page["client_close"])
    need("the subprotocol", page["protocol"] == "chat", page["protocol"])
    need("the server's close code", page["server_close"] == {"code": 4003, "clean": True},
         page["server_close"])
    need("100 sockets", page["many_bad"] == [], page["many_bad"])
    print("browser_client: %s extensions %r" % (name, page["extensions"]))

    # Leaving the page with 100 sockets open: the example sees them go. The
    # page is left for a blank one first: the next origin is carried on the same
    # connection, whose 100 streams the sockets hold, and a tunnel the browser
    # left is held until the close timeout (see WS_PAGE).
    browser.navigate("about:blank")
    time.sleep(6)
    browser.navigate(own + "/whoami")
    count = browser.evaluate(WS_COUNT % sub)
    need("the sockets of a page that was left are gone", "open=1" in count or "open=0" in count, count)
    # From another origin: refused unless the hook allows it.
    browser.navigate("https://a.toy.test:%d/whoami" % port)
    cross = json.loads(browser.evaluate(WS_CROSS % sub))
    need("a page on another origin is refused", cross["refused_opened"] is False
         and cross["refused_code"] == 1006, cross)
    need("the origin the hook allows is accepted", cross["allowed_opened"] is True
         and cross["allowed_echo"] == "hello from another origin", cross)

    # The example's stop, with a socket open.
    browser.navigate(own + "/whoami")
    held = browser.evaluate(WS_HOLD % sub)
    need("a held socket echoes", held == "held", held)
    open("ready", "w").close()
    for _ in range(300):
        got = browser.evaluate("JSON.stringify(window.__heldClose)")
        if got != "null":
            break
        time.sleep(0.1)
    need("the stop's Close reaches the page as 1001",
         json.loads(got) is not None and json.loads(got)["code"] == 1001, got)
    return carrier



# The early-data routes of the example, loaded one after another with the
# server closing an idle connection after a second, so that a page after the
# first can be a resumption, which a browser may send its request on as early
# data. Not every one is.
ROUND = ("/early/state", "/early/safe", "/early/unsafe", "/early/refuse")
EARLY_PATHS = ROUND * 4 + ("/early/count",)


def run_early(browser, port, name):
    """Loads each of EARLY_PATHS on a connection of its own and prints what the
    server said of it as JSON: [[path, status of the page, facts]]. Nothing
    here says the browser must send early data; the caller reads what it
    did."""
    time.sleep(6)  # the server takes no early data just after it starts
    seen = []
    for path in EARLY_PATHS:
        browser.navigate("https://toy.test:%d%s" % (port, path))
        page = json.loads(browser.evaluate(DOCUMENT))
        seen.append([path, page["navigation"], said(page["text"])])
        time.sleep(3)
    print("browser_client: %s early %s" % (name, json.dumps(seen)))


# A form of the page's filled in and sent as one who pressed its button would;
# what comes is a page of its own.
FIT_FORM = """(() => {
  const form = document.getElementById('form');
  form.elements.name.value = '%s';
  if ('%s') { form.action = '%s'; }
  form.querySelector('button').click();
})()"""

FIT_UPLOAD = """(() => {
  const data = new Uint8Array(%d);
  for (let i = 0; i < data.length; i++) {
    data[i] = (i * 31 + (i >> 8) * 17 + 7) & 255;
  }
  const form = document.getElementById('upload');
  form.elements.note.value = 'a \u00e9 note';
  const held = new DataTransfer();
  held.items.add(new File([data], 'big file.bin'));
  form.elements.file.files = held.files;
  form.querySelector('button').click();
})()"""

FIT_WHERE = """(document.readyState === 'complete' ?
  location.href + '\\n' + (document.body ? document.body.textContent : '') : '')"""

FIT_BYTES = 20 << 20


def fnv1a(data):
    h = 0xcbf29ce484222325
    for b in data:
        h = ((h ^ b) * 0x100000001b3) & 0xFFFFFFFFFFFFFFFF
    return "%016x" % h


def run_fit(browser, port):
    """The application example's page: its forms, sent as a person sends them,
    and the session and the origin that go with them."""
    own = "https://toy.test:%d" % port
    other = "https://a.toy.test:%d" % port

    def arrived(url, seconds=120):
        """What the document at @p url says, once a form has led there."""
        for _ in range(seconds * 10):
            where, _, text = browser.evaluate(FIT_WHERE, True).partition("\n")
            if where == url and text:
                return text
            time.sleep(0.1)
        fail("no answer came at %s, but %r at %r" % (url, text[:200], where))

    def text_of(url):
        browser.navigate(url)
        return browser.evaluate("document.body.textContent")

    said_ = text_of(own + "/t/session")
    need("no session before there is one", said_ == "no session\n", said_)
    browser.navigate(own + "/t/page")
    browser.evaluate(FIT_FORM % ("Ada", "", ""))
    said_ = arrived(own + "/t/form")
    need("the form was taken", said_ == "begun\n", said_)
    said_ = text_of(own + "/t/session")
    need("the session the form began", said_ == "name=Ada\n", said_)

    browser.navigate(own + "/t/page")
    browser.evaluate(FIT_UPLOAD % FIT_BYTES)
    said_ = arrived(own + "/t/upload")
    note = "a \u00e9 note".encode()
    data = bytes((i * 31 + (i >> 8) * 17 + 7) & 255 for i in range(FIT_BYTES))
    want = ('part=1 name="note" bytes=%d fnv1a=%s\n'
            'part=2 name="file" filename="big file.bin" bytes=%d fnv1a=%s\n'
            % (len(note), fnv1a(note), FIT_BYTES, fnv1a(data)))
    need("the upload's parts", said_ == want, (said_, want))

    # The other site has no session of this one's, and may not post to it.
    said_ = text_of(other + "/t/session")
    need("another site's session", said_ == "no session\n", said_)
    browser.navigate(other + "/t/page")
    browser.evaluate(FIT_FORM % ("Eve", "x", own + "/t/form"))
    said_ = arrived(own + "/t/form")
    need("a form from another origin is refused",
         said_ == "not from another site\n", said_)
    said_ = text_of(own + "/t/session")
    need("the session it left alone", said_ == "name=Ada\n", said_)


def main():
    name, port, root = sys.argv[1], int(sys.argv[2]), sys.argv[3]
    mode = sys.argv[4] if len(sys.argv) > 4 else "h2"
    home = tempfile.mkdtemp(prefix="browser-")
    os.environ["HOME"] = home
    browser = {"chromium": Chromium, "firefox": Firefox}[name](home, root)
    try:
        if mode == "early":
            run_early(browser, port, name)
        elif mode == "fit":
            run_fit(browser, port)
        elif mode == "ws":
            print("browser_client: carrier=%s" % run_ws(browser, port, name))
        else:
            run(browser, port)
    finally:
        browser.proc.kill()
        browser.proc.wait()
    if mode != "early":
        print("browser_client: %s: every check holds" % name)


if __name__ == "__main__":
    main()
