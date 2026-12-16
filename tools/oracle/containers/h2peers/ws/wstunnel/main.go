// SPDX-License-Identifier: LGPL-3.0-only
//
// Copyright (C) 2026 Corey Pennycuff
//
// This file is part of Ghoti.io HTTP Server.
//
// Ghoti.io HTTP Server is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License version 3 as
// published by the Free Software Foundation.

// wstunnel opens many Extended CONNECT tunnels (RFC 8441) at once on one
// HTTP/2 connection to the echo example's /ws/echo, with Go's
// golang.org/x/net/http2 as the client. Each tunnel sends binary messages whose
// octets name the tunnel and the message and are otherwise its own
// pseudo-random content, reads the echoes, and keeps a digest of what it sent
// and of what it received: another tunnel's octets arriving on it, a message
// out of place, or a short echo fails it. Every seventh tunnel is canceled
// part way (a RST_STREAM) and must not disturb the others. The tunnels end
// with a Close from the client, the server's Close and END_STREAM both ways.
//
//	wstunnel -addr 127.0.0.1:PORT [-ca root.pem -name toy.test] \
//	         -tunnels 64 -window 16384 -big 1048576
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"os"
	"runtime"
	"runtime/debug"
	"sync"
	"time"

	"golang.org/x/net/http2"
)

var (
	addr    = flag.String("addr", "", "where the server listens")
	name    = flag.String("name", "toy.test", "the name asked for")
	ca      = flag.String("ca", "", "roots, for TLS")
	tunnels = flag.Int("tunnels", 64, "tunnels at once")
	window  = flag.Int("window", 16384, "each tunnel's receive window")
	big     = flag.Int("big", 0, "octets in a message sent by tunnel 0, both ways")
	version = flag.Bool("version", false, "say the version")
)

func netVersion() string {
	bi, ok := debug.ReadBuildInfo()
	if ok {
		for _, d := range bi.Deps {
			if d.Path == "golang.org/x/net" {
				return d.Version
			}
		}
	}
	return "unknown"
}

// frame builds one masked client frame.
func frame(op byte, payload []byte, key [4]byte) []byte {
	var b bytes.Buffer
	b.WriteByte(0x80 | op)
	switch n := len(payload); {
	case n < 126:
		b.WriteByte(0x80 | byte(n))
	case n < 65536:
		b.WriteByte(0x80 | 126)
		var l [2]byte
		binary.BigEndian.PutUint16(l[:], uint16(n))
		b.Write(l[:])
	default:
		b.WriteByte(0x80 | 127)
		var l [8]byte
		binary.BigEndian.PutUint64(l[:], uint64(n))
		b.Write(l[:])
	}
	b.Write(key[:])
	m := make([]byte, len(payload))
	for i := range payload {
		m[i] = payload[i] ^ key[i%4]
	}
	b.Write(m)
	return b.Bytes()
}

// message reads one data message (or a Close) the server sent.
func message(r io.Reader) (op byte, data []byte, err error) {
	for first := true; ; first = false {
		var h [2]byte
		if _, err = io.ReadFull(r, h[:]); err != nil {
			return
		}
		fin, code := h[0]&0x80 != 0, h[0]&0x0f
		if h[1]&0x80 != 0 {
			return 0, nil, fmt.Errorf("the server's frame is masked")
		}
		n := uint64(h[1] & 0x7f)
		if n == 126 {
			var l [2]byte
			if _, err = io.ReadFull(r, l[:]); err != nil {
				return
			}
			n = uint64(binary.BigEndian.Uint16(l[:]))
		} else if n == 127 {
			var l [8]byte
			if _, err = io.ReadFull(r, l[:]); err != nil {
				return
			}
			n = binary.BigEndian.Uint64(l[:])
		}
		p := make([]byte, n)
		if _, err = io.ReadFull(r, p); err != nil {
			return
		}
		if code == 8 {
			return 8, p, nil
		}
		if code == 9 || code == 10 {
			continue
		}
		if first {
			op = code
		}
		data = append(data, p...)
		if fin {
			return
		}
	}
}

// content is message i of tunnel t: its name, then its own pseudo-random octets.
func content(t, i, n int, seed int64) []byte {
	head := []byte(fmt.Sprintf("tunnel=%05d message=%05d ", t, i))
	if n < len(head) {
		n = len(head)
	}
	out := make([]byte, n)
	copy(out, head)
	rng := rand.New(rand.NewSource(seed ^ int64(t)<<20 ^ int64(i)))
	rng.Read(out[len(head):])
	return out
}

type result struct {
	sent, got [sha256.Size]byte
	octets    int
	err       error
}

func tunnel(cc *http2.ClientConn, url string, t int, canceled bool, size int) (res result) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pr, pw := io.Pipe()
	req, _ := http.NewRequestWithContext(ctx, "CONNECT", url, pr)
	req.Header.Set(":protocol", "websocket")
	req.Header.Set("Sec-WebSocket-Version", "13")
	resp, err := cc.RoundTrip(req)
	if err != nil {
		res.err = fmt.Errorf("tunnel %d: %v", t, err)
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		res.err = fmt.Errorf("tunnel %d: status %d", t, resp.StatusCode)
		return
	}
	sh, gh := sha256.New(), sha256.New()
	rng := rand.New(rand.NewSource(int64(t) + 77))
	count := 12
	sizes := make([]int, count)
	for i := range sizes {
		sizes[i] = []int{0, 1, 125, 126, 1000, 65535, 70000}[rng.Intn(7)]
	}
	if size > 0 {
		sizes = []int{size}
		count = 1
	}
	werr := make(chan error, 1)
	// The Close goes once every echo has come back: a server that has read a
	// Close may send nothing after its own (RFC 6455 section 5.5.1), so a
	// client that wants its answers asks for the end after them.
	echoed := make(chan struct{})
	go func() {
		var key [4]byte
		for i := 0; i < count; i++ {
			rng.Read(key[:])
			m := content(t, i, sizes[i], 5)
			sh.Write(m)
			if _, err := pw.Write(frame(2, m, key)); err != nil {
				werr <- err
				return
			}
			if canceled && i == count/2 {
				cancel()
				// x/net/http2 sees the cancel only once its read of the body
				// returns, so the body ends too; without this no RST_STREAM
				// is sent and the tunnel waits for the server's idle clock.
				pw.CloseWithError(context.Canceled)
				werr <- nil
				return
			}
		}
		select {
		case <-echoed:
		case <-ctx.Done():
			werr <- ctx.Err()
			return
		}
		rng.Read(key[:])
		_, err := pw.Write(frame(8, []byte{0x03, 0xe8}, key))
		werr <- err
	}()
	for i := 0; i < count; i++ {
		op, data, err := message(resp.Body)
		if err != nil {
			if canceled {
				return
			}
			res.err = fmt.Errorf("tunnel %d: message %d: %v", t, i, err)
			return
		}
		want := content(t, i, sizes[i], 5)
		if op != 2 || !bytes.Equal(data, want) {
			other := ""
			if len(data) >= 12 && bytes.HasPrefix(data, []byte("tunnel=")) {
				other = " (it says " + string(data[:12]) + ")"
			}
			if op == 8 && len(data) >= 2 {
				other = fmt.Sprintf(" (a Close with %d %q)", binary.BigEndian.Uint16(data), data[2:])
			}
			res.err = fmt.Errorf("tunnel %d: message %d is not its own: op %d, %d octets, wanted %d%s",
				t, i, op, len(data), len(want), other)
			return
		}
		gh.Write(data)
		res.octets += len(data)
	}
	if canceled {
		cancel()
		<-werr
		return
	}
	close(echoed)
	op, _, err := message(resp.Body)
	if err != nil || op != 8 {
		res.err = fmt.Errorf("tunnel %d: no Close from the server (op %d, %v)", t, op, err)
		return
	}
	if e := <-werr; e != nil {
		res.err = fmt.Errorf("tunnel %d: write: %v", t, e)
		return
	}
	pw.Close() // END_STREAM from the client
	if _, err := io.Copy(io.Discard, resp.Body); err != nil {
		res.err = fmt.Errorf("tunnel %d: the server's end: %v", t, err)
		return
	}
	copy(res.sent[:], sh.Sum(nil))
	copy(res.got[:], gh.Sum(nil))
	return
}

func main() {
	flag.Parse()
	if *version {
		fmt.Printf("wstunnel x/net %s %s\n", netVersion(), runtime.Version())
		return
	}
	// One connection carries every tunnel: x/net/http2's own ClientConn, which
	// is what lets a request say :protocol.
	var cc *http2.ClientConn
	scheme := "http"
	if *ca == "" {
		conn, err := net.Dial("tcp", *addr)
		if err == nil {
			cc, err = (&http2.Transport{AllowHTTP: true}).NewClientConn(conn)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "wstunnel:", err)
			os.Exit(2)
		}
	} else {
		pem, err := os.ReadFile(*ca)
		roots := x509.NewCertPool()
		if err != nil || !roots.AppendCertsFromPEM(pem) {
			fmt.Fprintln(os.Stderr, "wstunnel: no roots")
			os.Exit(2)
		}
		t1 := &http.Transport{
			HTTP2: &http.HTTP2Config{
				MaxReceiveBufferPerStream:     *window,
				MaxReceiveBufferPerConnection: 4 * *window,
			},
		}
		t2, err := http2.ConfigureTransports(t1)
		if err != nil {
			fmt.Fprintln(os.Stderr, "wstunnel:", err)
			os.Exit(2)
		}
		conn, err := tls.Dial("tcp", *addr, &tls.Config{RootCAs: roots, ServerName: *name, NextProtos: []string{"h2"}})
		if err == nil {
			cc, err = t2.NewClientConn(conn)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "wstunnel:", err)
			os.Exit(2)
		}
		scheme = "https"
	}
	_, port, _ := net.SplitHostPort(*addr)
	url := fmt.Sprintf("%s://%s:%s/ws/echo", scheme, *name, port)
	results := make([]result, *tunnels)
	var wg sync.WaitGroup
	start := time.Now()
	for t := 0; t < *tunnels; t++ {
		wg.Add(1)
		go func(t int) {
			defer wg.Done()
			size := 0
			if t == 0 {
				size = *big
			}
			results[t] = tunnel(cc, url, t, t%7 == 3, size)
		}(t)
	}
	wg.Wait()
	failed, finished, octets := 0, 0, 0
	for t, r := range results {
		if r.err != nil {
			fmt.Fprintln(os.Stderr, "wstunnel: FAILED:", r.err)
			failed++
			continue
		}
		if t%7 != 3 {
			finished++
			octets += r.octets
			if r.sent != r.got {
				fmt.Fprintf(os.Stderr, "wstunnel: FAILED: tunnel %d: the digest of what it received is not that of what it sent\n", t)
				failed++
			}
		}
	}
	if failed > 0 {
		os.Exit(1)
	}
	fmt.Printf("wstunnel: ok tunnels=%d finished=%d octets=%d in %.1fs\n", *tunnels, finished, octets, time.Since(start).Seconds())
}
