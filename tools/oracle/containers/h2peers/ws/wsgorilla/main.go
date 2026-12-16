// SPDX-License-Identifier: LGPL-3.0-only
//
// Copyright (C) 2026 Corey Pennycuff
//
// This file is part of Ghoti.io HTTP Server.
//
// Ghoti.io HTTP Server is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License version 3 as
// published by the Free Software Foundation.

// wsgorilla is a WebSocket client (gorilla/websocket) for the echo example's
// routes over HTTP/1.1, with ws: or wss:. It runs the scenarios below in
// order, prints "ok NAME" for each that holds, and exits 1 at the first that
// does not.
//
//	wsgorilla -host 127.0.0.1:PORT [-ca root.pem -name toy.test]
package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"flag"
	"fmt"
	"math/rand"
	"net"
	"net/http"
	"os"
	"runtime"
	"runtime/debug"
	"strings"
	"time"

	"github.com/gorilla/websocket"
)

var (
	host    = flag.String("host", "", "where the server listens")
	name    = flag.String("name", "toy.test", "the name asked for over TLS")
	ca      = flag.String("ca", "", "roots, for wss")
	version = flag.Bool("version", false, "say the version")
)

func fail(f string, a ...any) {
	fmt.Fprintf(os.Stderr, "wsgorilla: FAILED: "+f+"\n", a...)
	os.Exit(1)
}

// dialHost connects to the example whatever name was asked for.
func dialHost(network, _ string) (net.Conn, error) {
	return net.DialTimeout(network, *host, 10*time.Second)
}

func must(err error, what string) {
	if err != nil {
		fail("%s: %v", what, err)
	}
}

func goVersion() string {
	bi, ok := debug.ReadBuildInfo()
	if ok {
		for _, d := range bi.Deps {
			if d.Path == "github.com/gorilla/websocket" {
				return d.Version
			}
		}
	}
	return "unknown"
}

func main() {
	flag.Parse()
	if *version {
		fmt.Printf("gorilla/websocket %s %s\n", goVersion(), runtime.Version())
		return
	}
	scheme, authority := "ws", *host
	d := websocket.Dialer{HandshakeTimeout: 10 * time.Second}
	if *ca != "" {
		pem, err := os.ReadFile(*ca)
		roots := x509.NewCertPool()
		if err != nil || !roots.AppendCertsFromPEM(pem) {
			fail("no roots in %s", *ca)
		}
		d.TLSClientConfig = &tls.Config{RootCAs: roots, ServerName: *name, NextProtos: []string{"http/1.1"}}
		scheme = "wss"
		_, port, _ := strings.Cut(*host, ":")
		authority = *name + ":" + port
	}
	dial := func(path string, header http.Header, compress bool) (*websocket.Conn, *http.Response, error) {
		dd := d
		dd.EnableCompression = compress
		url := scheme + "://" + authority + path
		if *ca != "" {
			dd.NetDial = dialHost
		}
		return dd.Dial(url, header)
	}

	sizes := []int{0, 1, 125, 126, 127, 65535, 65536, 1 << 20}
	for _, compress := range []bool{false, true} {
		tag := "plain"
		if compress {
			tag = "deflate"
		}
		c, resp, err := dial("/ws/echo", nil, compress)
		must(err, "dial "+tag)
		got := resp.Header.Get("Sec-WebSocket-Extensions")
		if compress && !strings.Contains(got, "permessage-deflate") {
			fail("deflate offered and not negotiated: %q", got)
		}
		if !compress && got != "" {
			fail("an extension %q with none offered", got)
		}
		if compress {
			c.EnableWriteCompression(true)
		}
		for i, n := range sizes {
			for _, kind := range []int{websocket.TextMessage, websocket.BinaryMessage} {
				m := make([]byte, n)
				if kind == websocket.TextMessage {
					for j := range m {
						m[j] = byte('a' + (i+j)%26)
					}
				} else {
					rand.Read(m)
				}
				must(c.WriteMessage(kind, m), "write")
				k, back, err := c.ReadMessage()
				must(err, fmt.Sprintf("read the echo of %d (%s)", n, tag))
				if k != kind || !bytes.Equal(back, m) {
					fail("the echo of %d octets (%s, kind %d) differs: kind %d, %d octets", n, tag, kind, k, len(back))
				}
			}
		}
		must(c.WriteControl(websocket.PingMessage, []byte("hello"), time.Now().Add(time.Second)), "ping")
		pong := make(chan string, 1)
		c.SetPongHandler(func(s string) error { pong <- s; return nil })
		must(c.WriteMessage(websocket.TextMessage, []byte("after ping")), "write")
		_, _, err = c.ReadMessage()
		must(err, "read after ping")
		select {
		case s := <-pong:
			if s != "hello" {
				fail("the pong carries %q", s)
			}
		default:
			fail("no pong for the ping")
		}
		must(c.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(1000, "bye"), time.Now().Add(time.Second)), "close")
		_, _, err = c.ReadMessage()
		ce, ok := err.(*websocket.CloseError)
		if !ok || ce.Code != 1000 {
			fail("the server's answer to a Close 1000 is %v", err)
		}
		c.Close()
		fmt.Printf("ok echo-%s\n", tag)
	}

	// A subprotocol chosen from the offer.
	dd := d
	dd.Subprotocols = []string{"other", "chat"}
	if *ca != "" {
		dd.NetDial = dialHost
	}
	c, _, err := dd.Dial(scheme+"://"+authority+"/ws/echo?protocol=chat", nil)
	must(err, "dial with subprotocols")
	if c.Subprotocol() != "chat" {
		fail("the subprotocol is %q", c.Subprotocol())
	}
	c.Close()
	fmt.Println("ok subprotocol")

	// The server closes, with its own code.
	c, _, err = dial("/ws/close/4001", nil, false)
	must(err, "dial /ws/close")
	_, _, err = c.ReadMessage()
	ce, ok := err.(*websocket.CloseError)
	if !ok || ce.Code != 4001 {
		fail("the server's Close is %v, not 4001", err)
	}
	c.Close()
	fmt.Println("ok server-close")

	// Origin: the page's own is accepted, another is a 403.
	own := "http://" + authority
	if scheme == "wss" {
		own = "https://" + authority
	}
	c, _, err = dial("/ws/echo", http.Header{"Origin": {own}}, false)
	must(err, "same-origin dial")
	c.Close()
	_, resp, err := dial("/ws/echo", http.Header{"Origin": {"https://elsewhere.test"}}, false)
	if err == nil || resp == nil || resp.StatusCode != 403 {
		fail("a cross-origin handshake is %v (%v), not 403", resp, err)
	}
	fmt.Println("ok origin")
}
