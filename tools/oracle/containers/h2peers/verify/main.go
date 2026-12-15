// SPDX-License-Identifier: LGPL-3.0-only
//
// Copyright (C) 2026 Corey Pennycuff
//
// This file is part of Ghoti.io HTTP Server.
//
// Ghoti.io HTTP Server is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License version 3 as
// published by the Free Software Foundation.

// h2verify is a client that checks what it is answered. It sends many requests
// at once over HTTP/2 to the echo example's /trailers, each with content no
// other request has, and requires each response to be exactly its own content
// with the digest of it in the trailer section: a byte of one stream on
// another cannot pass. Some requests are canceled on the way and some read
// their responses slowly, under several sizes of flow-control window.
//
// h2verify -addr 127.0.0.1:PORT -name NAME [-ca FILE] [-requests N]
// [-concurrency N] [-seed N]. With -ca it speaks TLS and chooses h2 by ALPN;
// without, it begins in the clear with the preface.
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
	"hash/fnv"
	"io"
	"math/rand"
	"net"
	"net/http"
	"os"
	"runtime"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/http2"
)

var (
	addr        = flag.String("addr", "", "where the server listens")
	name        = flag.String("name", "toy.test", "the name asked for")
	ca          = flag.String("ca", "", "roots, for TLS")
	requests    = flag.Int("requests", 300, "requests in each round")
	concurrency = flag.Int("concurrency", 64, "at once")
	seed        = flag.Int64("seed", 1, "of the sizes and cancels")
	version     = flag.Bool("version", false, "say the version")
)

// content is the request's own: no two requests share a run of it.
func content(round, i, n int) []byte {
	out := make([]byte, 0, n+sha256.Size)
	var at [24]byte
	binary.BigEndian.PutUint64(at[0:], uint64(round))
	binary.BigEndian.PutUint64(at[8:], uint64(i))
	for k := 0; len(out) < n; k++ {
		binary.BigEndian.PutUint64(at[16:], uint64(k))
		sum := sha256.Sum256(at[:])
		out = append(out, sum[:]...)
	}
	return out[:n]
}

// pieces hands its bytes over a little at a time, so that streams interleave.
type pieces struct{ r *bytes.Reader }

func (p pieces) Read(b []byte) (int, error) {
	if len(b) > 7000 {
		b = b[:7000]
	}
	runtime.Gosched()
	return p.r.Read(b)
}

type round struct {
	client      *http.Client
	url         string
	connections *atomic.Int32
}

func setUp(window int) (round, error) {
	r := round{connections: new(atomic.Int32)}
	var dialer net.Dialer
	if *ca == "" {
		r.url = "http://" + *name + "/trailers"
		r.client = &http.Client{Transport: &http2.Transport{
			AllowHTTP:                  true,
			StrictMaxConcurrentStreams: true,
			DialTLSContext: func(ctx context.Context, network, _ string,
				_ *tls.Config) (net.Conn, error) {
				r.connections.Add(1)
				return dialer.DialContext(ctx, network, *addr)
			},
		}}
		return r, nil
	}
	pem, err := os.ReadFile(*ca)
	if err != nil {
		return r, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return r, fmt.Errorf("no certificate in %s", *ca)
	}
	_, port, err := net.SplitHostPort(*addr)
	if err != nil {
		return r, err
	}
	r.url = "https://" + *name + ":" + port + "/trailers"
	t1 := &http.Transport{
		MaxConnsPerHost: 1,
		TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: *name},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn,
			error) {
			r.connections.Add(1)
			return dialer.DialContext(ctx, network, *addr)
		},
		HTTP2: &http.HTTP2Config{
			MaxReceiveBufferPerStream:     window,
			MaxReceiveBufferPerConnection: 4 * window,
		},
	}
	t2, err := http2.ConfigureTransports(t1)
	if err != nil {
		return r, err
	}
	t2.StrictMaxConcurrentStreams = true
	r.client = &http.Client{Transport: t1}
	return r, nil
}

// one request; "" when its answer was its own, or when it was canceled.
func (r round) one(number, i int, size int, cancel, slow bool) string {
	sent := content(number, i, size)
	ctx, stop := context.WithTimeout(context.Background(), 60*time.Second)
	defer stop()
	req, err := http.NewRequestWithContext(ctx, "POST", r.url,
		pieces{bytes.NewReader(sent)})
	if err != nil {
		return err.Error()
	}
	req.ContentLength = int64(size)
	res, err := r.client.Do(req)
	if err != nil {
		return err.Error()
	}
	defer res.Body.Close()
	if res.ProtoMajor != 2 || res.StatusCode != 200 {
		return fmt.Sprintf("%s %d", res.Proto, res.StatusCode)
	}
	if cancel {
		var some [100]byte
		_, _ = res.Body.Read(some[:])
		stop()
		return ""
	}
	var got bytes.Buffer
	buffer := make([]byte, 32<<10)
	if slow {
		buffer = buffer[:2048]
	}
	for {
		n, err := res.Body.Read(buffer)
		got.Write(buffer[:n])
		if err == io.EOF {
			break
		}
		if err != nil {
			return err.Error()
		}
		if slow {
			time.Sleep(time.Millisecond)
		}
	}
	if !bytes.Equal(got.Bytes(), sent) {
		return fmt.Sprintf("answered with %d bytes that are not the %d sent",
			got.Len(), size)
	}
	digest := fnv.New64a()
	digest.Write(sent)
	want := fmt.Sprintf("%016x", digest.Sum64())
	if res.Trailer.Get("x-echo-digest") != want {
		return fmt.Sprintf("trailer digest %q, not %q",
			res.Trailer.Get("x-echo-digest"), want)
	}
	return ""
}

func main() {
	flag.Parse()
	if *version {
		fmt.Println("h2verify x/net " + netVersion() + " " + runtime.Version())
		return
	}
	random := rand.New(rand.NewSource(*seed))
	failed := false
	for number, window := range []int{64 << 10, 256 << 10, 4 << 20} {
		r, err := setUp(window)
		if err != nil {
			fmt.Println(err)
			os.Exit(1)
		}
		var wait sync.WaitGroup
		var verified, canceled, bad atomic.Int32
		slots := make(chan struct{}, *concurrency)
		for i := 0; i < *requests; i++ {
			size := random.Intn(20000)
			if i%20 == 7 {
				size = 1<<20 + random.Intn(1<<20)
			}
			cancel := i%25 == 3
			if cancel {
				size = 100000 + random.Intn(400000)
			}
			slow := i%37 == 11
			slots <- struct{}{}
			wait.Add(1)
			go func(i, size int, cancel, slow bool) {
				defer func() { <-slots; wait.Done() }()
				why := r.one(number, i, size, cancel, slow)
				switch {
				case why != "":
					if bad.Add(1) <= 5 {
						fmt.Printf("request %d: %s\n", i, why)
					}
				case cancel:
					canceled.Add(1)
				default:
					verified.Add(1)
				}
			}(i, size, cancel, slow)
		}
		wait.Wait()
		// What was canceled left its place free: as many requests as the
		// server allows at once, with the same connection, are all served.
		var settled sync.WaitGroup
		var late atomic.Int32
		for i := 0; i < 100; i++ {
			settled.Add(1)
			go func(i int) {
				defer settled.Done()
				if why := r.one(number, 100000+i, 500, false, false); why != "" {
					if late.Add(1) <= 5 {
						fmt.Printf("after the storm, request %d: %s\n", i, why)
					}
				}
			}(i)
		}
		settled.Wait()
		bad.Add(late.Load())
		fmt.Printf("window %d: verified %d, canceled %d, wrong %d, "+
			"connections %d\n", window, verified.Load(), canceled.Load(),
			bad.Load(), r.connections.Load())
		if bad.Load() != 0 || r.connections.Load() != 1 ||
			int(verified.Load()+canceled.Load()) != *requests {
			failed = true
		}
		r.client.CloseIdleConnections()
	}
	if failed {
		os.Exit(1)
	}
}

// netVersion is the version of golang.org/x/net this binary was built with,
// as the build recorded it, so that a binary built against another cannot
// say it is the pinned one.
func netVersion() string {
	info, ok := debug.ReadBuildInfo()
	if ok {
		for _, dep := range info.Deps {
			if dep.Path == "golang.org/x/net" {
				return dep.Version
			}
		}
	}
	return "unknown"
}
