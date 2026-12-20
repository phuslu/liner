package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/phuslu/log"
)

func netGatewayRows() string {
	return netDeviceHeader + "\n" +
		"nas," + consoleDigest(netTestToken) + ",home,240.1.0.10,1,0,22,,10.0.0.0/24,0,,3128\n" +
		"box," + consoleDigest(netTestToken) + ",home,240.1.0.11,1,0,80,,,1,,8080\n" +
		"desk," + consoleDigest(netTestToken) + ",default,240.128.0.10,0,1,,*,,0,box,\n"
}

func TestNetExitSelection(t *testing.T) {
	s, _, view := netTestExposed(t, newNetConfig(t))
	snap := netTestPublish(t, s, netGatewayRows())
	nas, box, desk := snap.byAddr[snap.byName["nas"]], snap.byAddr[snap.byName["box"]], snap.byAddr[snap.byName["desk"]]
	for path, want := range map[string]int{"exit.liner/3128/": 0, "nas.liner/3128/": 403, ".liner/3128/": 403, "exit.liner/22/": 403, "exit.liner/03128/": 400} {
		if _, code := netTunnelPort(HTTPTunnelReverseTCPPathPrefix+path, nas); code != want {
			t.Errorf("%s: %d", path, code)
		}
	}
	full := netTestOnline(t, s, box, box.exitPort)
	if got, _, reason := s.target(snap, desk, "10.0.0.5:5432"); got != nil || reason != "offline" {
		t.Fatal("offline route fell through", reason)
	}
	route := netTestOnline(t, s, nas, nas.exitPort)
	service := netTestOnline(t, s, nas, 22)
	for _, r := range []*netRegistration{route, full} {
		if _, ok := view.Load(r.md.Address); ok {
			t.Fatal("exposed exit")
		}
		if _, ok := s.services.Load(r.md.Address); ok {
			t.Fatal("exit in service table")
		}
	}
	for host, want := range map[string]*netRegistration{
		"nas.liner:22": service, "240.1.0.10:22": service,
		"10.0.0.0:22": route, "[::ffff:10.0.0.255]:80": route,
		"example.org:443": full, "1.1.1.1:443": full, "[2606:4700:4700::1111]:443": full,
		"unknown.LINER.:22": nil, "invalid.name.liner:22": nil, "exit.liner:3128": nil, "nas.liner:3128": nil,
		"240.1.0.10:3128": nil, "240.1.0.19:22": nil, "[::ffff:240.1.0.19]:22": nil,
		"10.0.1.5:80": nil, "[fc00::1]:80": nil, "169.254.169.254:80": nil, "225.1.1.1:22": nil,
		"012.0.0.1:22": nil, "example.org:0": nil, "example.org:65536": nil, "[example.org]:443": nil,
		"example.org\r\nx:80": nil, "example.org:80\r\n": nil,
	} {
		if got, _, reason := s.target(snap, desk, host); got != want {
			t.Errorf("%q: got %p want %p (%s)", host, got, want, reason)
		}
	}
	limited := *desk
	limited.allowNames = []string{"box"}
	if got, _, reason := s.target(snap, &limited, "10.0.0.5:22"); got != nil || reason != "outside allow_names" {
		t.Fatal("unauthorized route fell through", reason)
	}
	limited.exit = ""
	if got, _, _ := s.target(snap, &limited, "example.org:443"); got != nil {
		t.Fatal("exit without selection")
	}
	snap = netTestPublish(t, s, strings.Replace(netGatewayRows(), "10.0.0.0/24", "", 1))
	if _, ok := s.exits.Load("nas"); ok || route.streams.Load() >= 0 {
		t.Fatal("withdrawn exit still online")
	}
	if _, code := netTunnelPort(HTTPTunnelReverseTCPPathPrefix+"exit.liner/3128/", snap.byAddr[nas.address]); code != 403 {
		t.Fatal("withdrawn exit accepted")
	}
	if got, _, _ := s.target(snap, desk, "10.0.0.5:5432"); got != nil {
		t.Fatal("withdrawn private route fell through")
	}
	if got, _, _ := s.target(snap, desk, "nas.liner:22"); got != service {
		t.Fatal("ordinary service detached")
	}
}

func TestNetExitHTTP3(t *testing.T) {
	s := netTestState(t)
	netTestPublish(t, s, netGatewayRows())
	ctx, qconn, register := netTestHTTP3(t, s)
	resp := register("exit.liner/3128")
	defer resp.Body.Close()
	if resp.StatusCode != 200 || resp.Header.Get("x-tunnel-listen") != "240.1.0.10:3128" || resp.Header.Get("x-tunnel-name") != "exit.liner:3128" {
		t.Fatal("wrong H3 exit response", resp.StatusCode)
	}
	var r *netRegistration
	for ctx.Err() == nil {
		if r, _ = s.exits.Load("nas"); r != nil {
			break
		}
		runtime.Gosched()
	}
	if r == nil {
		t.Fatal("exit not published")
	}
	ln := &QuicTunnelListener{conn: qconn, ctx: ctx, idle: 5 * time.Second}
	// Cancel one CONNECT, then receive the next response and FIN together.
	for _, abort := range []bool{true, false} {
		setup, cancel := context.WithCancel(ctx)
		done := make(chan error, 1)
		go func() {
			peer, err := ln.Accept()
			if err == nil {
				defer peer.Close()
				if _, err = http.ReadRequest(bufio.NewReader(peer)); err == nil {
					if abort {
						cancel()
					} else {
						_, err = io.WriteString(peer, "HTTP/1.1 200 OK\r\n\r\nready")
					}
				}
			}
			done <- err
		}()
		conn, err := r.dialExit(setup, "10.0.0.5:5432")
		cancel()
		if peerErr := <-done; peerErr != nil {
			t.Fatal(peerErr)
		}
		if abort {
			if err == nil || conn != nil {
				t.Fatal("accepted canceled CONNECT")
			}
		} else {
			if err != nil {
				t.Fatal(err)
			}
			data := make([]byte, 5)
			_, err = io.ReadFull(conn, data)
			conn.Close()
			if err != nil || string(data) != "ready" {
				t.Fatal("lost final QUIC data", err)
			}
		}
		if r.streams.Load() != 0 {
			t.Fatal("leaked exit stream")
		}
	}
}

func TestNetExitHTTP1(t *testing.T) {
	s := netTestState(t)
	netTestPublish(t, s, netGatewayRows())
	server := httptest.NewTLSServer(netTestServer(s))
	defer server.Close()
	_, port, _ := net.SplitHostPort(server.Listener.Addr().String())
	for _, tc := range []struct{ name, port, host, target string }{
		{"nas", "3128", "[::ffff:10.0.0.5]:5432", "10.0.0.5:5432"},
		{"box", "8080", "example.org:443", "example.org:443"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			remote := "exit.liner:" + tc.port
			node := &TunnelHandler{LocalDialer: &net.Dialer{}, Config: TunnelConfig{RemoteListen: []string{remote}, Dialer: "net"}, Dialers: map[string]string{"net": "https://net.example.com"}}
			if err := node.Load(); err != nil {
				t.Fatal(err)
			}
			// The loopback test server uses a self-signed certificate.
			ln, err := node.h1tunnel(t.Context(), "net", "https://"+tc.name+".liner:"+netTestToken+"@net.example.com:"+port+"?resolve=127.0.0.1&insecure=true")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			deadline := time.Now().Add(5 * time.Second)
			for {
				if _, ok := s.exits.Load(tc.name); ok {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("exit not published")
				}
				runtime.Gosched()
			}
			done := make(chan error, 1)
			go func() {
				c, err := ln.Accept()
				if err == nil {
					defer c.Close()
					c.SetDeadline(deadline)
					var req *http.Request
					req, err = http.ReadRequest(bufio.NewReader(c))
					if err == nil {
						if req.Method != "CONNECT" || req.Host != tc.target || req.Header.Get("Proxy-Authorization") != "" {
							err = fmt.Errorf("wrong upstream request")
						} else {
							_, err = io.WriteString(c, "HTTP/1.1 200 OK\r\n\r\nready")
						}
					}
				}
				done <- err
			}()
			req, _ := netTestRequest("desk")
			req.Host, req.RequestURI, req.ProtoMajor = tc.host, tc.host, 2
			w := httptest.NewRecorder()
			var buf strings.Builder
			h := NetForwardHandler{State: s, DataLogger: log.Logger{Writer: log.IOWriter{Writer: &buf}}}
			h.Config.Forward.Log = true
			h.ServeHTTP(w, req)
			if w.Code != 200 || w.Body.String() != "ready" {
				t.Fatalf("forward %d %q", w.Code, w.Body.String())
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			var row map[string]any
			if json.Unmarshal([]byte(buf.String()), &row) != nil || row["exit_device"] != tc.name || row["target"] != tc.target || strings.Contains(buf.String(), netTestToken) {
				t.Fatal("invalid exit log")
			}
			if tc.name == "nas" && row["route"] != "10.0.0.0/24" || tc.name == "box" && row["exit_node"] != true {
				t.Fatal("missing route or exit_node")
			}
		})
	}
}
