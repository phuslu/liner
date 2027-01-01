package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/phuslu/log"
	"github.com/quic-go/quic-go/http3"
)

const relayForwardHost = "db.liner:5432"

func relayForwardConsole(t *testing.T) *HTTPWebConsoleHandler {
	t.Helper()
	cfg := newNetConfig(t)
	c := cfg.Https[0].Web[0].Console
	c.Groups["home"] = HTTPConsoleGroup{Subnet: "240.1.0.0/24", LAN: "10.201.0.0/24", Expose: true}
	writeNetFile(t, c.DeviceTable, netRelayRows()+"desk,"+consoleDigest(netTestToken)+",home,240.1.0.12,0,1,,*,,0,nas,,,\n")
	return testConsole(t, cfg)
}

func relayForwardRequest(h *NetForwardHandler, host string) *httptest.ResponseRecorder {
	req, _ := netTestRequest("desk")
	req.Host, req.RequestURI, req.ProtoMajor = host, host, 2
	req.Header.Add("X-Liner-Hops", "0")
	req.Header.Add("X-Liner-Hops", "99")
	ctx := MemoryDialersWith(req.Context(), &MemoryDialers{Fallback: func(string) (*MemoryDialer, bool) {
		panic("looked up registration in shared dialers")
	}})
	ctx = context.WithValue(ctx, DialerHTTPHeaderContextKey, http.Header{"X-Liner-Hops": {"4"}, "X-Extra": {"unexpected"}})
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req.WithContext(ctx))
	return w
}

func TestNetRelayForwardSelection(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := relayForwardConsole(t)
		s := h.State
		snap := s.snapshot.Load()
		nas := snap.byAddr[snap.byName["nas"]]
		exit := netTestOnline(t, s, nas, nas.exitPort)
		other := testOnlineRelay(t, s, "box", testRelaySession)
		r := testOnlineRelay(t, s, "nas", testRelaySession)
		for _, via := range []string{"nas", "box"} {
			consoleCheck(t, h, advertiseRequest(via, advertiseBody(1, testDBRoute)), 204)
		}
		for _, bad := range []*netRegistration{exit, other} {
			bad.open = func(context.Context) (net.Conn, error) {
				t.Error("unexpected fallback to", bad.md.Address)
				return nil, net.ErrClosed
			}
		}
		forward := &NetForwardHandler{State: s}
		check := func(host string, want int) {
			t.Helper()
			w := relayForwardRequest(forward, host)
			if w.Code != want || w.Body.Len() != 0 {
				t.Fatalf("%s: got %d %q, want %d", host, w.Code, w.Body.String(), want)
			}
		}
		for _, allow := range []string{"@own", "@home", "nas", "", "db", "@own|db", "*"} {
			consoleAPI(t, h, "set", `{"name":"desk","allow":"`+allow+`"}`, 200)
			snap = s.snapshot.Load()
			got, _, reason := s.target(snap, snap.byAddr[snap.byName["desk"]], relayForwardHost)
			if allow == "db" || allow == "@own|db" || allow == "*" {
				if got != r || reason != "" {
					t.Fatalf("allow %q: wrong relay (%s)", allow, reason)
				}
			} else {
				if got != nil || reason != "outside allow_names" {
					t.Fatalf("allow %q: %s", allow, reason)
				}
				check(relayForwardHost, 404)
				check("unknown.liner:5432", 404)
			}
		}
		checkConsoleNames(t, h, "desk", [2]string{"nas.liner", "10.201.0.10"})
		if _, ok := s.exposedService(relayForwardHost); ok || s.services.Size() != 0 {
			t.Fatal("learned route exposed as a local service")
		}
		for _, host := range []string{"240.1.0.10:5432", "10.201.0.10:5432", "db.liner:0", "db.liner:65536", "a.db.liner:80"} {
			check(host, 404)
		}
		if got, out, _ := s.target(snap, snap.byAddr[snap.byName["desk"]], "db.liner:065535"); got != r || out.target != "db.liner:65535" {
			t.Fatalf("expected normalized relay port, got %q", out.target)
		}
		check(relayForwardHost, 502) // Open fails.
		// Simulate a registration disappearing before binding.
		s.mu.Lock()
		s.relays.Delete("nas")
		s.mu.Unlock()
		check(relayForwardHost, 502)
		s.mu.Lock()
		s.relays.Store("nas", r)
		s.mu.Unlock()
		time.Sleep(time.Second)
		consoleCheck(t, h, advertiseRequest("nas", advertiseBody(2)), 204)
		check(relayForwardHost, 404)
	})
}

func TestNetRelayForwardLocalFirst(t *testing.T) {
	h := relayForwardConsole(t)
	s := h.State
	testOnlineRelay(t, s, "nas", testRelaySession)
	consoleCheck(t, h, advertiseRequest("nas", advertiseBody(1, testDBRoute)), 204)
	learned := s.learned.Load()
	snap := netTestPublish(t, s, netRelayRows()+"db,"+testNetDigest+",home,240.1.0.12,1,0,5432,,,0,,,,\n")
	// Exercise the publication window where the device snapshot is newer.
	s.mu.Lock()
	s.learned.Store(learned)
	s.mu.Unlock()
	src := snap.byAddr[snap.byName["nas"]]
	if got, _, reason := s.target(snap, src, relayForwardHost); got != nil || reason != "offline" {
		t.Fatal("offline local device fell through", reason)
	}
	local := netTestOnline(t, s, snap.byAddr[snap.byName["db"]], 5432)
	for host, want := range map[string]*netRegistration{relayForwardHost: local, "DB.LINER.:05432": local, "db.liner:22": nil, "240.1.0.12:5432": local} {
		if got, _, reason := s.target(snap, src, host); got != want {
			t.Errorf("%s: wrong target (%s)", host, reason)
		}
	}
}

func relayForwardBytes(host string) string {
	return "CONNECT " + host + " HTTP/1.1\r\nhost: " + host + "\r\nx-liner-hops: 8\r\nuser-agent: " + DefaultUserAgent + "\r\n\r\n"
}

func TestNetRelayForwardResponses(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := relayForwardConsole(t)
		s := h.State
		r := testOnlineRelay(t, s, "nas", testRelaySession)
		consoleCheck(t, h, advertiseRequest("nas", advertiseBody(1, `{"name":"db","hops":2,"path":["edge.example","child.example"]}`)), 204)
		var data, failures bytes.Buffer
		prev := log.DefaultLogger
		log.DefaultLogger = log.Logger{Level: log.WarnLevel, Writer: log.IOWriter{Writer: &failures}}
		defer func() { log.DefaultLogger = prev }()
		forward := &NetForwardHandler{State: s, DataLogger: log.Logger{Writer: log.IOWriter{Writer: &data}}}
		forward.Config.Forward.Log = true
		checkLog := func(b *bytes.Buffer, host string) {
			t.Helper()
			var row map[string]any
			if json.Unmarshal(b.Bytes(), &row) != nil || row["relay_device"] != "nas" || row["hops"] != float64(2) || row["exit_device"] != nil || strings.Contains(b.String(), netTestToken) {
				t.Fatal("wrong relay log fields")
			}
			if row["target"] != relayForwardHost || row["http_host"] != host {
				t.Errorf("input %q: target=%v http_host=%v", host, row["target"], row["http_host"])
			}
			b.Reset()
		}
		for _, status := range []int{0, 100, 101, 201, 204, 302, 403, 404, 429, 500, 502, 200} {
			r.open = func(context.Context) (net.Conn, error) {
				c, peer := net.Pipe()
				go func() {
					defer peer.Close()
					if _, err := http.ReadRequest(bufio.NewReader(peer)); err != nil {
						t.Error(err)
						return
					}
					if status != 0 {
						io.WriteString(peer, "HTTP/1.1 ")
						fmt.Fprintf(peer, "%d %s\r\n\r\n", status, http.StatusText(status))
						// Keep net.Pipe open until the dialer has cleared its deadlines.
						io.WriteString(peer, "ready")
					}
				}()
				return c, nil
			}
			host := "DB.LINER:5432"
			if status == 200 {
				host = "db.liner.:5432"
			}
			w := relayForwardRequest(forward, host)
			synctest.Wait()
			if status == 200 {
				if w.Code != 200 || w.Body.String() != "ready" || failures.Len() != 0 {
					t.Fatalf("lost payload: %d %q", w.Code, w.Body.String())
				}
			} else {
				if w.Code != 502 || w.Body.Len() != 0 {
					t.Fatalf("downstream %d: got %d %q", status, w.Code, w.Body.String())
				}
				checkLog(&failures, host)
			}
			checkLog(&data, host)
			if r.streams.Load() != 0 {
				t.Fatalf("downstream %d: streams %d", status, r.streams.Load())
			}
		}
	})
}

func TestNetRelayForwardWire(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := relayForwardConsole(t)
		s := h.State
		snap := s.snapshot.Load()
		exit := netTestOnline(t, s, snap.byAddr[snap.byName["nas"]], 3128)
		r := testOnlineRelay(t, s, "nas", testRelaySession)
		consoleCheck(t, h, advertiseRequest("nas", advertiseBody(1, testDBRoute)), 204)
		for _, tc := range []struct {
			r                  *netRegistration
			host, want, status string
			code               int
		}{
			{r, relayForwardHost, relayForwardBytes(relayForwardHost), "200 OK", 200},
			{r, "db.liner:65535", relayForwardBytes("db.liner:65535"), "101 Switching Protocols", 502},
			{exit, "example.org:443", "CONNECT example.org:443 HTTP/1.1\r\nhost: example.org:443\r\nuser-agent: " + DefaultUserAgent + "\r\n\r\n", "101 Switching Protocols", 200},
		} {
			a, b := net.Pipe()
			b.Close()
			c := &netExitTestConn{Conn: a, response: "HTTP/1.1 " + tc.status + "\r\n\r\n"}
			if tc.code == 502 {
				c.fin = make(chan struct{})
				defer close(c.fin)
			}
			tc.r.open = func(ctx context.Context) (net.Conn, error) {
				if _, ok := ctx.(netExitContext); !ok {
					t.Error("lost QUIC setup context")
				}
				return c, nil
			}
			conn, err := tc.r.dialExit(context.WithValue(t.Context(), DialerHTTPHeaderContextKey, http.Header{"X-Liner-Hops": {"1"}, "Cookie": {"unexpected"}}), tc.host)
			if conn != nil {
				conn.Close()
				conn.Close()
			}
			synctest.Wait()
			if (err == nil) != (tc.code == 200) || c.request != tc.want || tc.r.streams.Load() != 0 || c.closes != 1 {
				t.Fatalf("%s: err %v, wire match %v, streams %d closes %d", tc.host, err, c.request == tc.want, tc.r.streams.Load(), c.closes)
			}
		}
	})
}

func TestNetRelayForwardTimeout(t *testing.T) {
	for _, stage := range []string{"open", "write", "response"} {
		t.Run(stage, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := relayForwardConsole(t)
				r := testOnlineRelay(t, h.State, "nas", testRelaySession)
				consoleCheck(t, h, advertiseRequest("nas", advertiseBody(1, testDBRoute)), 204)
				c, peer := net.Pipe()
				defer peer.Close()
				proceed := make(chan struct{})
				r.open = func(context.Context) (net.Conn, error) {
					if stage == "open" {
						<-proceed // Ignore cancellation like a blocked yamux opener.
					} else {
						time.Sleep(3 * time.Second)
					}
					if stage == "response" {
						go func() {
							time.Sleep(3 * time.Second)
							if _, err := http.ReadRequest(bufio.NewReader(peer)); err != nil {
								t.Error(err)
							}
						}()
					}
					return c, nil
				}
				start := time.Now()
				w := relayForwardRequest(&NetForwardHandler{State: h.State}, relayForwardHost)
				close(proceed)
				synctest.Wait()
				if w.Code != 502 || time.Since(start) != 10*time.Second || r.streams.Load() != 0 {
					t.Fatalf("status %d after %v, streams %d", w.Code, time.Since(start), r.streams.Load())
				}
				if _, err := peer.Read(make([]byte, 1)); err != io.EOF {
					t.Fatal("stream not closed", err)
				}
			})
		})
	}
}

func TestNetRelayForwardTLS(t *testing.T) {
	h := relayForwardConsole(t)
	s := h.State
	handler := netTestServer(s)
	server := httptest.NewUnstartedServer(handler)
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	_, port, _ := net.SplitHostPort(server.Listener.Addr().String())
	node := TunnelHandler{LocalDialer: &net.Dialer{}, Config: TunnelConfig{RemoteListen: []string{"relay.liner:3129"}, Dialer: "net"}, Dialers: map[string]string{"net": "https://net.example.com"}}
	if err := node.Load(); err != nil {
		t.Fatal(err)
	}
	node.relaySession = testRelaySession
	ln, err := node.h1tunnel(t.Context(), "net", "https://nas.liner:"+netTestToken+"@net.example.com:"+port+"?resolve=127.0.0.1&insecure=true")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	netTestWaitRelay(t, s, nil)
	consoleCheck(t, h, advertiseRequest("nas", advertiseBody(1, testDBRoute)), 204)
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	quicServer := &http3.Server{TLSConfig: &tls.Config{Certificates: server.TLS.Certificates}, Handler: handler}
	go quicServer.Serve(pc)
	defer quicServer.Close()
	_, udpPort, _ := net.SplitHostPort(pc.LocalAddr().String())
	h2 := &HTTP2Dialer{Host: "net.example.com", Port: port, Resolve: "127.0.0.1", Insecure: true, Username: "desk.liner", Password: netTestToken}
	defer h2.CloseIdleConnections()
	h3 := &HTTP3Dialer{Host: "net.example.com", Port: udpPort, Resolve: "127.0.0.1", Insecure: true, Username: "desk.liner", Password: netTestToken}
	defer h3.CloseIdleConnections()
	for name, access := range map[string]Dialer{
		"H1": &HTTPDialer{Host: "net.example.com", Port: port, Resolve: "127.0.0.1", TLS: true, Insecure: true, Username: "desk.liner", Password: netTestToken, Dialer: &net.Dialer{}},
		"H2": h2, "H3": h3,
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			deadline, _ := ctx.Deadline()
			done := make(chan error, 1)
			go func() {
				peer, err := ln.Accept()
				if err == nil {
					defer peer.Close()
					peer.SetDeadline(deadline)
					want := relayForwardBytes(relayForwardHost)
					b := make([]byte, len(want))
					if _, err = io.ReadFull(peer, b); err == nil && string(b) != want {
						err = fmt.Errorf("wrong CONNECT bytes")
					}
					if err == nil {
						_, err = io.WriteString(peer, "HTTP/1.1 200 OK\r\n\r\nready")
					}
					if err == nil {
						_, err = io.CopyN(peer, peer, 4)
					}
				}
				done <- err
			}()
			ctx = context.WithValue(ctx, DialerHTTPHeaderContextKey, http.Header{"X-Liner-Hops": {"1", "200"}, "X-Extra": {"unexpected"}})
			host := map[string]string{"H1": "DB.LINER:5432", "H2": "db.liner.:5432", "H3": "DB.LINER.:05432"}[name]
			conn, err := access.DialContext(ctx, "tcp", host)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			stop := context.AfterFunc(ctx, func() { conn.Close() })
			defer stop()
			if _, err = io.WriteString(conn, "ping"); err != nil {
				t.Fatal(err)
			}
			var b [9]byte
			if _, err = io.ReadFull(conn, b[:]); err != nil || string(b[:]) != "readyping" {
				t.Fatal("relay echo", err)
			}
			if err = <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestNetRelayForwardConcurrentRevoke(t *testing.T) {
	h := relayForwardConsole(t)
	s := h.State
	r := testOnlineRelay(t, s, "nas", testRelaySession)
	consoleCheck(t, h, advertiseRequest("nas", advertiseBody(1, testDBRoute)), 204)
	forward := &NetForwardHandler{State: s}
	opened := make(chan struct{}, 1)
	resume := make(chan struct{})
	r.open = func(context.Context) (net.Conn, error) {
		select {
		case opened <- struct{}{}:
		default:
		}
		<-resume
		c, peer := net.Pipe()
		go func() {
			defer peer.Close()
			if _, err := http.ReadRequest(bufio.NewReader(peer)); err == nil {
				io.WriteString(peer, "HTTP/1.1 200 OK\r\n\r\n")
				io.WriteString(peer, "ready")
			}
		}()
		return c, nil
	}
	var wg sync.WaitGroup
	request := func() {
		w := relayForwardRequest(forward, relayForwardHost)
		if w.Code != 404 && w.Code != 502 && (w.Code != 200 || w.Body.String() != "ready") {
			t.Error("bad reply", w.Code)
		}
	}
	wg.Go(func() {
		if w := relayForwardRequest(forward, relayForwardHost); w.Code != 200 || w.Body.String() != "ready" {
			t.Error("in-flight stream did not drain", w.Code)
		}
	})
	select {
	case <-opened:
	case <-time.After(3 * time.Second):
		t.Fatal("no relay stream")
	}
	for range 16 {
		wg.Go(request)
	}
	consoleAPI(t, h, "revoke", `{"name":"nas"}`, 200)
	close(resume)
	wg.Wait()
	if w := relayForwardRequest(forward, relayForwardHost); w.Code != 404 {
		t.Fatal("revoked name still reachable", w.Code)
	}
	select {
	case <-r.idle:
	default:
		t.Fatal("relay not drained")
	}
	s.wait(r, nil, nil, time.Minute)
}

func TestNetRelayForwardReplacement(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := relayForwardConsole(t)
		s := h.State
		r := testOnlineRelay(t, s, "nas", testRelaySession)
		consoleCheck(t, h, advertiseRequest("nas", advertiseBody(1, testDBRoute)), 204)
		snap := s.snapshot.Load()
		desk := snap.byAddr[snap.byName["desk"]]
		old := s.learned.Load()
		bound, _, _ := s.target(snap, desk, relayForwardHost)
		if bound != r {
			t.Fatal("wrong original registration")
		}
		session := strings.Repeat("b", 32)
		next := testOnlineRelay(t, s, "nas", session)
		if got, _, _ := s.target(snap, desk, relayForwardHost); got != nil {
			t.Fatal("replacement inherited old routes")
		}
		// Reproduce the interval between publishing the replacement and
		// withdrawing the previous session's learned table.
		s.mu.Lock()
		current := s.learned.Swap(old)
		got, _, _ := s.target(snap, desk, relayForwardHost)
		s.learned.Store(current)
		s.mu.Unlock()
		if got != nil {
			t.Fatal("old advertisement bound to a new session")
		}
		if _, err := bound.dialExit(t.Context(), relayForwardHost); err == nil {
			t.Fatal("opened on a detached registration")
		}
		s.wait(r, nil, nil, time.Minute)
		time.Sleep(time.Second)
		consoleCheck(t, h, advertiseRequest("nas", strings.Replace(advertiseBody(1, testDBRoute), testRelaySession, session, 1)), 204)
		if got, _, reason := s.target(snap, desk, relayForwardHost); got != next {
			t.Fatal("wrong replacement registration", reason)
		}
	})
}
