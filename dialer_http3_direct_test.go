package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"runtime/pprof"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

const accessTarget = "NAS.LINER.:022"

type directAccessTest struct {
	d               *HTTP3Dialer
	node            *TunnelHandler
	console         *HTTPWebConsoleHandler
	addr            net.Addr
	dropEntry       func()
	stopEntry       func()
	hook            func(http.ResponseWriter, *http.Request, http.Handler)
	connects, posts atomic.Int32
}

func newDirectAccess(t *testing.T, enabled bool, post func(http.ResponseWriter, *http.Request, http.Handler), local Dialer) *directAccessTest {
	t.Helper()
	if enabled {
		safe := false
		for _, addr := range directAddresses(1) {
			if directRoute(netip.MustParseAddrPort(addr)) {
				safe = true
				break
			}
		}
		if !safe {
			t.Skip("no local address allowed by directRoute")
		}
	}
	a := &directAccessTest{hook: post}
	a.entry(t, enabled)
	a.node = directTestNode(t, 22)
	if local != nil {
		a.node.LocalDialer = local
	}
	a.register(t)
	host, port, _ := net.SplitHostPort(a.addr.String())
	a.d = &HTTP3Dialer{Host: "net.example.com", Resolve: host, Port: port, Username: "desk.liner", Password: netTestToken, Insecure: true}
	t.Cleanup(a.d.CloseIdleConnections)
	return a
}

func (a *directAccessTest) entry(t *testing.T, enabled bool) {
	t.Helper()
	cfg := newNetConfig(t)
	cfg.Https[0].Forward.Log = false
	c := cfg.Https[0].Web[0].Console
	c.Direct = &enabled
	c.Groups["home"] = HTTPConsoleGroup{Subnet: "240.1.0.0/24", LAN: "10.201.0.0/24"}
	writeNetFile(t, c.DeviceTable, netTestRows())
	a.console = testConsole(t, cfg)
	// The entry's process-wide UserAgentMap worker is not a QUIC goroutine.
	var handler *HTTPServerHandler
	pprof.Do(t.Context(), pprof.Labels(), func(context.Context) { handler = netTestServer(a.console.State) })
	handler.WebHandler = a.console
	handler.TunnelHandler.(*NetTunnelHandler).Config = cfg.Https[0]
	handler.ForwardHandler.(*NetForwardHandler).Config = cfg.Https[0]
	bind := "127.0.0.1:0"
	if a.addr != nil {
		bind = a.addr.String()
	} else {
		checkHTTP3Goroutines(t)
	}
	pc, err := net.ListenPacket("udp4", bind)
	if err != nil {
		t.Fatal(err)
	}
	a.addr = pc.LocalAddr()
	cert := httptest.NewTLSServer(nil)
	cert.Close()
	server := &http3.Server{TLSConfig: &tls.Config{Certificates: cert.TLS.Certificates}, ConnContext: func(ctx context.Context, q *quic.Conn) context.Context {
		return context.WithValue(ctx, TLSClientHelloInfoContextKey, &TLSClientInfo{ConnOps: &ConnOps{QuicConn: q}})
	}}
	server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "CONNECT" && r.Header.Get("Proxy-Authorization") != "" {
			a.connects.Add(1)
		}
		if r.Method == "POST" {
			a.posts.Add(1)
			if r.URL.Path != "/console/api/direct" || r.Host != "net.example.com" {
				t.Errorf("unexpected POST to %s%s", r.Host, r.URL.Path)
			}
			if a.hook != nil {
				a.hook(w, r, handler)
				return
			}
		}
		handler.ServeHTTP(w, r)
	})
	go server.Serve(pc)
	a.stopEntry = sync.OnceFunc(func() { server.Close(); pc.Close() })
	a.dropEntry = func() { pc.Close(); a.stopEntry() } // No socket left to send CONNECTION_CLOSE.
	t.Cleanup(a.stopEntry)
}

func (a *directAccessTest) register(t *testing.T) {
	t.Helper()
	ctx := t.Context()
	_, port, _ := net.SplitHostPort(a.addr.String())
	l, err := a.node.h3tunnel(ctx, "test", "http3://nas.liner:"+netTestToken+"@net.example.com:"+port+"?resolve=127.0.0.1&insecure=true")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go a.node.handle(ctx, c, a.node.Config.ProxyPass)
		}
	}()
	netTestWaitOnline(t, a.console.State)
}

func (a *directAccessTest) dial(t *testing.T, target string) net.Conn {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	c, err := a.d.DialContext(ctx, "tcp", target)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(5 * time.Second))
	directTestRead(t, c, "hi")
	return c
}

func waitDirectAccess(t *testing.T, ready func() bool) {
	t.Helper()
	until := time.Now().Add(12 * time.Second)
	for !ready() {
		if time.Now().After(until) {
			t.Fatal("direct wait timed out")
		}
		time.Sleep(time.Millisecond)
	}
}

func (a *directAccessTest) wait(t *testing.T, target string, ready func(*http3Direct) bool) *http3Direct {
	t.Helper()
	var s *http3Direct
	waitDirectAccess(t, func() bool {
		a.d.directMu.Lock()
		defer a.d.directMu.Unlock()
		s = a.d.direct[target]
		return s != nil && ready(s)
	})
	return s
}

func connected(s *http3Direct) bool { return s.conn != nil }

func backedOff(s *http3Direct) bool { return !s.retry.IsZero() }

func (a *directAccessTest) open(t *testing.T) (*http3Direct, net.Conn) {
	t.Helper()
	first := a.dial(t, accessTarget)
	if _, ok := first.(*http3Stream); !ok {
		t.Fatal("first CONNECT bypassed entry")
	}
	s := a.wait(t, accessTarget, connected)
	next := a.dial(t, accessTarget)
	if a.connects.Load() != 1 || a.posts.Load() != 1 || first.LocalAddr().String() != next.LocalAddr().String() {
		t.Fatal("did not reuse the entry socket for a direct second stream", a.connects.Load(), a.posts.Load())
	}
	first.Close()
	return s, next
}

func TestHTTP3DirectAccess(t *testing.T) {
	a := newDirectAccess(t, true, func(w http.ResponseWriter, r *http.Request, h http.Handler) {
		data, _ := io.ReadAll(r.Body)
		var req struct {
			Target string `json:"target"`
			netDirectPeer
		}
		if decodeConsole(bytes.NewReader(data), &req) != nil || req.Target != accessTarget || r.Header.Get("Proxy-Authorization") != "" {
			t.Error("unexpected direct request")
		}
		for _, addr := range req.Addrs {
			if netip.MustParseAddrPort(addr).Port() != netip.MustParseAddrPort(r.RemoteAddr).Port() {
				t.Error("candidate port differs from entry connection")
			}
		}
		r.Body = io.NopCloser(bytes.NewReader(data))
		h.ServeHTTP(w, r)
	}, nil)
	s, next := a.open(t)
	if s.conn.ConnectionState().TLS.DidResume || s.conn.ConnectionState().TLS.NegotiatedProtocol != "liner-direct" {
		t.Fatal("unexpected direct TLS")
	}
	io.WriteString(next, "ping")
	directTestRead(t, next, "ping")
	checkDirectHalfClose(t, next)
	next.Close()
	next.Close()
	a.d.directMu.Lock()
	n := s.streams
	a.d.directMu.Unlock()
	if n != 0 {
		t.Fatal("unbalanced stream count", n)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if c, err := a.d.DialContext(ctx, "tcp", "nas.liner:23"); err == nil {
		c.Close()
		t.Fatal("other port reused direct grant")
	}
	if a.connects.Load() != 2 || a.posts.Load() != 1 {
		t.Fatal("wrong counts for unpublished port")
	}
}

func checkDirectHalfClose(t *testing.T, c net.Conn) {
	t.Helper()
	if err := c.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	var b [1]byte
	if n, err := c.Read(b[:]); n != 0 || err != io.EOF {
		t.Fatalf("%T after CloseWrite: got %q, %v; want EOF", c, b[:n], err)
	}
}

func TestHTTP3DirectHalfClose(t *testing.T) {
	a := newDirectAccess(t, true, nil, nil)
	first := a.dial(t, accessTarget)
	if _, ok := first.(*http3Stream); !ok {
		t.Fatalf("expected entry stream, got %T", first)
	}
	checkDirectHalfClose(t, first)
	a.wait(t, accessTarget, connected)
	next := a.dial(t, accessTarget)
	if _, ok := next.(*http3DirectStream); !ok {
		t.Fatalf("expected direct stream, got %T", next)
	}
	checkDirectHalfClose(t, next)
}

func TestHTTP3DirectNoHint(t *testing.T) {
	a := newDirectAccess(t, false, nil, nil)
	for range 3 {
		a.dial(t, accessTarget).Close()
	}
	a.d.directMu.Lock()
	defer a.d.directMu.Unlock()
	if a.connects.Load() != 3 || a.posts.Load() != 0 || a.d.direct != nil || a.d.directTLS != nil {
		t.Fatal("unprompted negotiation")
	}
}

func TestHTTP3DirectConcurrent(t *testing.T) {
	gate := make(chan struct{})
	a := newDirectAccess(t, true, func(w http.ResponseWriter, r *http.Request, h http.Handler) {
		select {
		case <-r.Context().Done():
			return
		case <-gate:
		}
		h.ServeHTTP(w, r)
	}, nil)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	done := make(chan error, 12)
	for range cap(done) {
		go func() {
			c, err := a.d.DialContext(ctx, "tcp", accessTarget)
			if err == nil {
				c.Close()
			}
			done <- err
		}()
	}
	for range cap(done) {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	close(gate)
	a.wait(t, accessTarget, connected)
	a.dial(t, accessTarget).Close()
	if a.connects.Load() != int32(cap(done)) || a.posts.Load() != 1 {
		t.Fatalf("connects %d posts %d", a.connects.Load(), a.posts.Load())
	}
}

func TestHTTP3DirectCancelAndReset(t *testing.T) {
	var calls atomic.Int32
	started := make(chan struct{})
	a := newDirectAccess(t, true, nil, tunTestDialer(func(ctx context.Context, network, addr string) (net.Conn, error) {
		switch calls.Add(1) {
		case 3:
			close(started)
			<-ctx.Done()
			return nil, ctx.Err()
		case 4:
			return nil, net.ErrClosed
		}
		return new(net.Dialer).DialContext(ctx, network, addr)
	}))
	s, c := a.open(t)
	c.Close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	result := make(chan error, 1)
	go func() {
		conn, err := a.d.DialContext(ctx, "tcp", accessTarget)
		if conn != nil {
			conn.Close()
		}
		result <- err
	}()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("missing pending direct stream")
	}
	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) || a.connects.Load() != 1 {
			t.Fatalf("unexpected fallback on cancel: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("cancel stuck")
	}
	a.dial(t, accessTarget).Close()
	if a.connects.Load() != 2 {
		t.Fatal("missing fallback on reset")
	}
	a.dial(t, accessTarget).Close()
	if a.connects.Load() != 2 || a.posts.Load() != 1 || s.conn.Context().Err() != nil {
		t.Fatal("local failure killed direct connection")
	}
}

func TestHTTP3DirectRestart(t *testing.T) {
	a := newDirectAccess(t, true, nil, nil)
	s, c := a.open(t)
	old := a.d.conn.Load()
	port := old.conn.LocalAddr().(*net.UDPAddr).Port
	a.d.directMu.Lock()
	before := s.expires
	a.d.directMu.Unlock()
	a.stopEntry()
	waitDirectAccess(t, func() bool { return old.conn.Context().Err() != nil && old.transportRefs.Load() == 1 })
	io.WriteString(c, "still up")
	directTestRead(t, c, "still up")
	a.dial(t, accessTarget).Close()
	a.entry(t, true)
	a.register(t)
	s.renew.Reset(0)
	a.wait(t, accessTarget, func(cur *http3Direct) bool { return cur == s && cur.expires.After(before) })
	if a.d.conn.Load() == old || a.connects.Load() != 1 || a.posts.Load() != 2 {
		t.Fatal("did not renew via replacement entry")
	}
	io.WriteString(c, "renewed")
	directTestRead(t, c, "renewed")
	c.Close()
	a.d.CloseIdleConnections()
	checkHTTP3UDPReleased(t, port)
	if old.transportRefs.Load() != 0 {
		t.Fatal("leaked transport reference")
	}
}

func recordDirectStatus(status *atomic.Int32) func(http.ResponseWriter, *http.Request, http.Handler) {
	return func(w http.ResponseWriter, r *http.Request, h http.Handler) {
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, r)
		status.Store(int32(rr.Code))
		w.WriteHeader(rr.Code)
		w.Write(rr.Body.Bytes())
	}
}

func TestHTTP3DirectSilentRestart(t *testing.T) {
	var status atomic.Int32
	a := newDirectAccess(t, true, recordDirectStatus(&status), nil)
	s, live := a.open(t)
	d := a.d
	old := d.conn.Load()
	t.Cleanup(func() { old.conn.CloseWithError(0, "") })
	d.directMu.Lock()
	before, cfg := s.expires, d.directTLS
	s.renew.Stop()
	d.directMu.Unlock()
	a.dropEntry()
	// Absorb the client's datagrams without replying or generating ICMP errors.
	sink, err := net.ListenPacket("udp4", a.addr.String())
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()
	fp := directFingerprint(s.conn.ConnectionState().TLS.PeerCertificates[0].Raw)
	d.renewDirect(s, cfg, fp, 300*time.Millisecond)
	if err := old.conn.Context().Err(); err != nil {
		t.Fatal("entry disconnect was not silent", err)
	}
	if d.conn.Load() == old {
		t.Fatal("timed-out renewal retained stale entry connection")
	}
	io.WriteString(live, "during")
	directTestRead(t, live, "during")
	sink.Close()
	a.entry(t, true)
	// The new entry is reachable before the node notices its old session is lost.
	d.directMu.Lock()
	pending := s.renew.Stop()
	d.directMu.Unlock()
	if !pending {
		t.Fatal("no retry scheduled after transport failure")
	}
	d.renewDirect(s, cfg, fp, 10*time.Second)
	if status.Load() != 503 || s.ctx.Err() != nil {
		t.Fatalf("before registration: POST %d, direct stopped=%v", status.Load(), s.ctx.Err())
	}
	d.directMu.Lock()
	unchanged := d.direct[accessTarget] == s && s.expires == before && s.renewFailures == 2
	d.directMu.Unlock()
	if !unchanged {
		t.Fatal("temporary outage changed the grant")
	}
	io.WriteString(live, "offline")
	directTestRead(t, live, "offline")
	a.register(t)
	d.directMu.Lock()
	pending = s.renew.Reset(0)
	d.directMu.Unlock()
	if !pending {
		t.Fatal("renewal did not schedule a retry")
	}
	a.wait(t, accessTarget, func(cur *http3Direct) bool { return cur == s && cur.expires.After(before) })
	if next := d.conn.Load(); next == nil || next == old || !time.Now().Before(before) || status.Load() != 200 || a.posts.Load() != 3 || a.connects.Load() != 1 {
		t.Fatal("did not renew via fresh entry before expiry")
	}
	io.WriteString(live, "after")
	directTestRead(t, live, "after")
}

func TestHTTP3DirectRenewNearExpiry(t *testing.T) {
	for _, mode := range []string{"503", "503-last-second", "slow", "reset"} {
		t.Run(mode, func(t *testing.T) {
			var renewing atomic.Bool
			release := make(chan struct{})
			a := newDirectAccess(t, true, func(w http.ResponseWriter, r *http.Request, h http.Handler) {
				if !renewing.Load() {
					h.ServeHTTP(w, r)
					return
				}
				switch mode {
				case "slow":
					<-release
				case "reset":
					panic(http.ErrAbortHandler)
				}
				w.WriteHeader(503)
			}, nil)
			defer close(release)
			s, live := a.open(t)
			d := a.d
			entry := d.conn.Load()
			t.Cleanup(func() { entry.conn.CloseWithError(0, "") })
			fp := directFingerprint(s.conn.ConnectionState().TLS.PeerCertificates[0].Raw)
			io.WriteString(live, "live")
			directTestRead(t, live, "live")
			renewing.Store(true)
			d.directMu.Lock()
			cfg := d.directTLS
			s.renew.Stop()
			// Hold the expiry callback until RoundTrip returns: expiry must not
			// mask eviction by canceling the generation first.
			s.expiry.Stop()
			s.expires = time.Now().Add(500 * time.Millisecond)
			if mode == "503" {
				// A retry five seconds later would have only one second left.
				s.expires = time.Now().Add(6 * time.Second)
			}
			d.directMu.Unlock()
			d.renewDirect(s, cfg, fp, 10*time.Second)
			d.directMu.Lock()
			pending := s.renew.Stop()
			d.directMu.Unlock()
			if pending || a.posts.Load() != 2 {
				t.Errorf("retry pending=%v, POSTs=%d", pending, a.posts.Load())
			}
			want := entry
			if mode == "reset" {
				want = nil
			}
			if d.conn.Load() != want {
				t.Errorf("wrong entry retention after %s: cached=%v", mode, d.conn.Load() == entry)
			}
			d.directMu.Lock()
			s.expires = time.Now()
			s.expiry.Reset(0)
			d.directMu.Unlock()
			waitDirectAccess(t, func() bool { return s.conn.Context().Err() != nil })
			if _, err := live.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatal("grant expiry did not close live stream", err)
			}
			if mode != "reset" {
				renewing.Store(false)
				if next := a.dial(t, accessTarget).(*http3Stream); next.client != entry {
					t.Fatal("fresh CONNECT did not reuse the healthy entry")
				}
			}
		})
	}
}

func TestHTTP3DirectPostReset(t *testing.T) {
	a := newDirectAccess(t, true, func(http.ResponseWriter, *http.Request, http.Handler) {
		panic(http.ErrAbortHandler) // Reset just the POST, before response headers.
	}, nil)
	ip := netip.MustParseAddr(a.d.Resolve)
	a.d.meshPin = new(tunMeshPin)
	a.d.meshPin.ip.Store(&ip)
	live := a.dial(t, accessTarget)
	old := live.(*http3Stream).client
	a.wait(t, accessTarget, backedOff)
	if a.d.conn.Load() != nil || old.refs.Load() != 1 {
		t.Fatal("POST reset did not release just the cache reference", old.refs.Load())
	}
	io.WriteString(live, "still up")
	directTestRead(t, live, "still up")
	live.Close()
	waitDirectAccess(t, func() bool { return old.conn.Context().Err() != nil })
}

func TestHTTP3DirectPostCanceled(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	a := newDirectAccess(t, true, func(w http.ResponseWriter, r *http.Request, _ http.Handler) {
		close(started)
		<-release
	}, nil)
	defer close(release)
	live := a.dial(t, accessTarget)
	old := live.(*http3Stream).client
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("missing direct POST")
	}
	a.d.directMu.Lock()
	a.d.drainDirect()
	a.d.directMu.Unlock()
	waitDirectAccess(t, func() bool { return old.transportRefs.Load() == 1 })
	if a.d.conn.Load() != old {
		t.Fatal("intentional cancellation discarded the entry")
	}
}

func TestHTTP3DirectMeshPin(t *testing.T) {
	for _, mode := range []string{"unpin", "replace", "idle"} {
		t.Run(mode, func(t *testing.T) {
			a := newDirectAccess(t, true, nil, nil)
			d := a.d
			d.meshPin = new(tunMeshPin)
			ip := netip.MustParseAddr(d.Resolve)
			d.Resolve = "::1"
			d.meshPin.ip.Store(&ip)
			h := TunHandler{meshPin: d.meshPin, Dialers: map[string]Dialer{"net": d}, meshRoutes: []netip.Prefix{netip.MustParsePrefix("10.201.0.0/24")}}
			h.static.Dialer = d
			h.static.DialerName = "net"
			const target = "10.201.0.10:22"
			req := TunRequest{Network: "tcp", ServerAddr: netip.MustParseAddrPort(target)}
			if _, got, name, ok := h.prepareDial(&req); !ok || got != d || name != "net" {
				t.Fatal("mesh dialer not selected")
			}
			first := a.dial(t, target)
			old := d.conn.Load()
			port := first.LocalAddr().(*net.UDPAddr).Port
			s := a.wait(t, target, connected)
			next := a.dial(t, target)
			if old.refs.Load() != 2 || a.connects.Load() != 1 {
				t.Fatal("pin reference changed")
			}
			switch mode {
			case "replace":
				other := ip
				d.meshPin.ip.Store(&other)
			case "unpin":
				if err := h.unpinMeshEntry(); err != nil {
					t.Fatal(err)
				}
			case "idle":
				d.CloseIdleConnections()
			}
			if mode == "unpin" {
				if c, err := d.DialContext(t.Context(), "tcp", target); err == nil {
					c.Close()
					t.Fatal("accepted unpinned stream")
				}
			} else {
				a.dial(t, target).Close()
				if a.connects.Load() != 2 {
					t.Fatal("new stream on retired generation")
				}
			}
			if old.refs.Load() != 1 {
				t.Fatal("old pinned entry did not drain")
			}
			first.Close()
			waitDirectAccess(t, func() bool { return old.conn.Context().Err() != nil && old.transportRefs.Load() == 1 })
			io.WriteString(next, "data")
			directTestRead(t, next, "data")
			next.Close()
			next.Close()
			waitDirectAccess(t, func() bool { return s.conn.Context().Err() != nil })
			checkHTTP3UDPReleased(t, port)
		})
	}
}

type directTestLog struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *directTestLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func TestHTTP3DirectRevokeDevice(t *testing.T) {
	for _, tc := range []struct {
		name string
		want int
	}{{"desk", 401}, {"nas", 404}} {
		t.Run(tc.name, func(t *testing.T) {
			var status atomic.Int32
			a := newDirectAccess(t, true, recordDirectStatus(&status), nil)
			s, live := a.open(t)
			// Stream backoff must not mask a denied renewal.
			other := a.dial(t, accessTarget)
			a.d.failDirect(s, errDirectTimeout)
			other.Close()
			consoleAPI(t, a.console, "revoke", `{"name":"`+tc.name+`"}`, 200)
			s.renew.Reset(0)
			select {
			case <-s.conn.Context().Done():
			case <-time.After(3 * time.Second):
				t.Fatalf("direct connection survived HTTP %d", status.Load())
			}
			if int(status.Load()) != tc.want || a.posts.Load() != 2 {
				t.Fatalf("expected immediate shutdown on %d, got %d after %d POSTs", tc.want, status.Load(), a.posts.Load())
			}
			if _, err := live.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatal("revoked stream not closed", err)
			}
			if conn, err := a.d.dialDirect(t.Context(), accessTarget); conn != nil || err != nil {
				t.Fatal("revoked connection still selected", err)
			}
		})
	}
}

func TestHTTP3DirectLifetime(t *testing.T) {
	for _, mode := range []string{"revoke", "expiry", "idle", "drain", "retry", "disconnect"} {
		t.Run(mode, func(t *testing.T) {
			var logs directTestLog
			// Registered before checkHTTP3Goroutines, so callbacks have also returned.
			t.Cleanup(func() {
				if t.Skipped() {
					return
				}
				logs.mu.Lock()
				defer logs.mu.Unlock()
				text := logs.b.String()
				if strings.Contains(text, "http3 direct failed") != (mode == "revoke" || mode == "disconnect") || strings.Contains(text, netTestToken) {
					t.Error("incorrect direct failure logging")
				}
				if n := strings.Count(text, "http3 direct grant expired"); n > 1 || (n == 1) != (mode == "expiry") {
					t.Error("incorrect grant expiry logging")
				}
				if mode == "expiry" && !strings.Contains(text, `level=WARN msg="http3 direct grant expired" target=`+accessTarget+` streams=1 reason="renewal did not succeed before expiry"`) {
					t.Error("missing expiry warning fields")
				}
				if mode == "disconnect" && (!strings.Contains(text, `reason="http3dialer: direct status 429" attempt=2 retry_after=5s`) || !strings.Contains(text, `attempt=1 retry_after=30s`)) {
					t.Error("wrong renewal or connection failure count")
				}
				for _, field := range []string{"level=INFO", "http3 direct connected", "remote_addr=", "elapsed="} {
					if !strings.Contains(text, field) {
						t.Errorf("missing success field %s", field)
					}
				}
			})
			var fail atomic.Int32
			a := newDirectAccess(t, true, func(w http.ResponseWriter, r *http.Request, h http.Handler) {
				if code := fail.Load(); code != 0 {
					w.WriteHeader(int(code))
					return
				}
				rr := httptest.NewRecorder()
				h.ServeHTTP(rr, r)
				w.WriteHeader(rr.Code)
				w.Write(bytes.ReplaceAll(rr.Body.Bytes(), []byte(`"expires_in":90`), []byte(`"expires_in":90000000`)))
			}, nil)
			a.d.Logger = slog.New(slog.NewTextHandler(&logs, nil))
			start := time.Now()
			s, c := a.open(t)
			d := a.d
			d.directMu.Lock()
			expires := s.expires
			d.directMu.Unlock()
			if expires.Before(start.Add(90*time.Second)) || expires.After(time.Now().Add(90*time.Second)) {
				t.Fatal("unbounded grant", expires.Sub(start))
			}
			switch mode {
			case "idle":
				c.Close()
				d.directMu.Lock()
				s.last = time.Now().Add(-5 * time.Minute)
				d.directMu.Unlock()
				s.renew.Reset(0)
			case "revoke":
				netTestPublish(t, a.console.State, strings.Replace(netTestRows(), ",,*\n", ",,box\n", 1))
				s.renew.Reset(0)
				a.wait(t, accessTarget, backedOff)
			case "drain", "expiry":
				if mode == "drain" {
					d.CloseIdleConnections()
					if s.ctx.Err() == nil || s.renew.Stop() {
						t.Fatal("explicit drain did not stop renewal")
					}
				} else {
					fail.Store(503)
					s.renew.Reset(0)
					a.wait(t, accessTarget, func(cur *http3Direct) bool { return cur == s && cur.renewFailures == 1 })
				}
				io.WriteString(c, "live")
				directTestRead(t, c, "live")
				// Move the grant to the end of the verified 90-second interval.
				d.directMu.Lock()
				s.expires = time.Now()
				s.expiry.Reset(0)
				d.directMu.Unlock()
			case "retry", "disconnect":
				for i, code := range []int32{502, 429} {
					fail.Store(code)
					s.renew.Reset(0)
					a.wait(t, accessTarget, func(cur *http3Direct) bool { return cur == s && cur.renewFailures == i+1 && cur.expires == expires })
					io.WriteString(c, "live")
					directTestRead(t, c, "live")
				}
				if mode == "disconnect" {
					start := time.Now()
					a.node.stopDirect()
					next := a.wait(t, accessTarget, backedOff)
					if next.attempts != 1 || next.retry.Before(start.Add(30*time.Second)) || next.retry.After(time.Now().Add(30*time.Second)) {
						t.Fatal("renewal failures inflated backoff", next.attempts, next.retry.Sub(start))
					}
					return
				}
				fail.Store(0)
				s.renew.Reset(0)
				a.wait(t, accessTarget, func(cur *http3Direct) bool { return cur == s && cur.renewFailures == 0 && cur.expires.After(expires) })
				io.WriteString(c, "new")
				directTestRead(t, c, "new")
				return
			}
			waitDirectAccess(t, func() bool { return s.conn.Context().Err() != nil })
			if mode != "revoke" {
				d.directMu.Lock()
				_, exists := d.direct[accessTarget]
				d.directMu.Unlock()
				if exists {
					t.Fatal("intentional close installed backoff")
				}
			}
			if mode == "idle" || mode == "drain" {
				if a.posts.Load() != 1 {
					t.Fatal("unexpected renewal")
				}
			}
			if _, err := c.Read(make([]byte, 1)); err == nil {
				t.Fatal("stream survived grant")
			}
		})
	}
}

func TestHTTP3DirectFailures(t *testing.T) {
	for _, mode := range []string{"404", "429", "503", "bad", "fingerprint", "unknown", "extra", "size", "addresses", "ttl"} {
		t.Run(mode, func(t *testing.T) {
			a := newDirectAccess(t, true, func(w http.ResponseWriter, r *http.Request, h http.Handler) {
				switch mode {
				case "404":
					w.WriteHeader(404)
					return
				case "429":
					w.WriteHeader(429)
					return
				case "503":
					w.WriteHeader(503)
					return
				case "bad":
					io.WriteString(w, "{")
					return
				}
				rr := httptest.NewRecorder()
				h.ServeHTTP(rr, r)
				var out netDirectResult
				if rr.Code != 200 || json.Unmarshal(rr.Body.Bytes(), &out) != nil {
					t.Error("missing grant")
					return
				}
				switch mode {
				case "fingerprint":
					out.Fingerprint = directTestFP
					// Test TLS rejection independently of unrelated unreachable candidates.
					for _, addr := range out.Addrs {
						if directRoute(netip.MustParseAddrPort(addr)) {
							out.Addrs = []string{addr}
							break
						}
					}
				case "unknown":
					io.WriteString(w, `{"unexpected":1,`+rr.Body.String()[1:])
					return
				case "extra":
					io.WriteString(w, rr.Body.String()+"{}")
					return
				case "size":
					io.WriteString(w, rr.Body.String()+strings.Repeat(" ", netDirectMaxSize))
					return
				case "addresses":
					out.Addrs = append(out.Addrs, "8.8.8.8:53")
				case "ttl":
					out.ExpiresIn = 0
				}
				json.NewEncoder(w).Encode(out)
			}, nil)
			start := time.Now()
			first := a.dial(t, accessTarget).(*http3Stream)
			first.Close()
			s := a.wait(t, accessTarget, backedOff)
			if a.d.conn.Load() != first.client {
				t.Fatal("discarded entry despite receiving an HTTP response")
			}
			want := 30 * time.Second
			if mode == "404" {
				want = 10 * time.Minute
			}
			if s.retry.Before(start.Add(want)) || s.retry.After(time.Now().Add(want)) {
				t.Fatal("wrong backoff", s.retry.Sub(start))
			}
			a.dial(t, accessTarget).Close()
			if a.posts.Load() != 1 || a.connects.Load() != 2 {
				t.Fatal("no backoff")
			}
			if mode != "404" {
				return
			}
			a.d.CloseIdleConnections()
			a.dial(t, accessTarget).Close()
			a.wait(t, accessTarget, backedOff)
			if a.posts.Load() != 2 {
				t.Fatal("stale backoff")
			}
		})
	}
}

func TestHTTP3DirectBackoff(t *testing.T) {
	var logs bytes.Buffer
	d := &HTTP3Dialer{Logger: slog.New(slog.NewTextHandler(&logs, nil)), direct: make(map[string]*http3Direct)}
	for i, sec := range []int{30, 60, 120, 240, 480, 600, 600} {
		s := &http3Direct{target: accessTarget, attempts: i}
		d.direct[accessTarget] = s
		start := time.Now()
		d.failDirect(s, errors.New("handshake failed"))
		next := d.direct[accessTarget]
		if next.attempts != i+1 || next.retry.Before(start.Add(time.Duration(sec)*time.Second)) || next.retry.After(time.Now().Add(time.Duration(sec)*time.Second)) {
			t.Fatal("wrong retry", next)
		}
	}
	for _, field := range []string{"target=" + accessTarget, `reason="handshake failed"`, "attempt=7", "retry_after=10m0s"} {
		if !strings.Contains(logs.String(), field) {
			t.Fatal("missing", field)
		}
	}
	a := newDirectAccess(t, true, func(w http.ResponseWriter, r *http.Request, _ http.Handler) { w.WriteHeader(429) }, nil)
	a.d.direct = make(map[string]*http3Direct)
	for i := range 256 {
		key := fmt.Sprint(i)
		a.d.direct[key] = &http3Direct{target: key, retry: time.Now().Add(time.Minute)}
	}
	a.dial(t, accessTarget).Close()
	a.d.directMu.Lock()
	full := len(a.d.direct) == 256 && a.d.direct[accessTarget] == nil
	a.d.direct["0"].retry = time.Now().Add(-time.Second)
	a.d.directMu.Unlock()
	if !full {
		t.Fatal("table exceeded limit")
	}
	a.dial(t, accessTarget).Close()
	a.wait(t, accessTarget, backedOff)
	if a.posts.Load() != 1 {
		t.Fatal("idle slot not reused")
	}
}

func TestHTTP3DirectSlowConfirmation(t *testing.T) {
	t.Run("confirmed", func(t *testing.T) { testHTTP3DirectSlowConfirmation(t, true) })
	t.Run("pendingOnly", func(t *testing.T) { testHTTP3DirectSlowConfirmation(t, false) })
}

func testHTTP3DirectSlowConfirmation(t *testing.T, confirmed bool) {
	t.Parallel()
	var calls atomic.Int32
	slow := make(chan struct{}, 2)
	a := newDirectAccess(t, true, nil, tunTestDialer(func(ctx context.Context, network, addr string) (net.Conn, error) {
		if n := calls.Add(1); n == 3 || n == 4 {
			slow <- struct{}{}
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return new(net.Dialer).DialContext(ctx, network, addr)
	}))
	var logs directTestLog
	a.d.Logger = slog.New(slog.NewTextHandler(&logs, nil))
	old, live := a.open(t)
	if !confirmed {
		live.Close()
	}
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	start := time.Now()
	result := make(chan net.Conn, cap(slow))
	for range cap(result) {
		go func() { c, _ := a.d.DialContext(ctx, "tcp", accessTarget); result <- c }()
		select {
		case <-slow:
		case <-ctx.Done():
			t.Fatal("missing pending direct stream")
		}
	}
	echo := func(c net.Conn) {
		t.Helper()
		c.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := io.WriteString(c, "live"); err != nil {
			t.Fatal(err)
		}
		directTestRead(t, c, "live")
	}
	if confirmed {
		echo(live)
	}
	for n := 0; n < cap(result); {
		select {
		case fallback := <-result:
			if _, ok := fallback.(*http3Stream); !ok {
				t.Fatalf("expected entry fallback, got %T", fallback)
			}
			fallback.Close()
			n++
		case <-time.After(100 * time.Millisecond):
			if confirmed {
				echo(live)
			}
		case <-ctx.Done():
			t.Fatal("entry fallback stuck")
		}
	}
	if elapsed := time.Since(start); elapsed < 2*time.Second || elapsed > 5*time.Second || a.connects.Load() != 3 || a.posts.Load() != 1 {
		t.Fatalf("fallback after %v: CONNECT %d POST %d", elapsed, a.connects.Load(), a.posts.Load())
	}
	logs.mu.Lock()
	text := logs.b.String()
	logs.mu.Unlock()
	if strings.Count(text, "http3 direct failed") != 1 || !strings.Contains(text, `reason="http3dialer: direct confirmation timeout" attempt=1 retry_after=30s`) {
		t.Fatal("expected one timeout backoff", text)
	}
	d := a.d
	d.directMu.Lock()
	remaining := old.pending
	d.directMu.Unlock()
	if remaining != 0 {
		t.Fatalf("pending after fallback: %d", remaining)
	}
	if !confirmed {
		d.directMu.Lock()
		retry := d.direct[accessTarget]
		retired := retry != nil && retry != old && retry.conn == nil && retry.attempts == 1 && time.Now().Before(retry.retry)
		d.directMu.Unlock()
		if !retired {
			t.Fatal("concurrent timeouts without a confirmed stream did not replace the connection with backoff")
		}
		waitDirectAccess(t, func() bool { return old.conn.Context().Err() != nil })
		d.directMu.Lock()
		retry.retry = time.Now()
		d.directMu.Unlock()
		a.dial(t, accessTarget).Close()
		fresh := a.wait(t, accessTarget, connected)
		if fresh.conn == old.conn || a.posts.Load() != 2 || a.connects.Load() != 4 {
			t.Fatal("did not renegotiate after backoff")
		}
		return
	}
	// Compress the remaining grant, keeping the real renewal and expiry callbacks.
	d.directMu.Lock()
	expires := time.Now().Add(2 * time.Second)
	old.expires = expires
	old.expiry.Reset(time.Until(expires))
	pending := old.renew.Reset(0)
	d.directMu.Unlock()
	waitDirectAccess(t, func() bool {
		echo(live)
		d.directMu.Lock()
		defer d.directMu.Unlock()
		return a.posts.Load() == 2 && old.expires.After(expires)
	})
	for time.Now().Before(expires) {
		echo(live)
		time.Sleep(50 * time.Millisecond)
	}
	if !pending || a.posts.Load() != 2 {
		t.Errorf("timeout stopped renewal: pending=%v POSTs=%d", pending, a.posts.Load())
	}
	echo(live)
	entry := a.dial(t, accessTarget)
	if _, ok := entry.(*http3Stream); !ok || a.posts.Load() != 2 {
		t.Fatalf("expected entry during backoff, got %T", entry)
	}
	d.directMu.Lock()
	retained := d.direct[accessTarget] == old && old.expires.After(expires) && old.attempts == 1
	old.retry = time.Now()
	d.directMu.Unlock()
	if !retained {
		t.Fatal("renewal lost the connection or reset stream backoff")
	}
	d.startDirect(d.conn.Load(), accessTarget)
	next := a.dial(t, accessTarget)
	if c, ok := next.(*http3DirectStream); !ok || c.conn != old.conn || a.connects.Load() != 4 || a.posts.Load() != 2 {
		t.Fatal("did not reuse direct connection after backoff")
	}
	d.directMu.Lock()
	reset := old.pending == 0 && old.attempts == 0 && old.retry.IsZero()
	d.directMu.Unlock()
	if !reset {
		t.Fatal("successful confirmation did not clear backoff")
	}
	echo(next)
	echo(live)
}

func TestHTTP3DirectTimeoutBackoff(t *testing.T) {
	a := newDirectAccess(t, true, nil, nil)
	old, opening := a.open(t)
	d := a.d
	live := a.dial(t, accessTarget)
	// Stand in for an unconfirmed stream at each call to failDirect.
	d.directMu.Lock()
	old.pending = 1
	d.directMu.Unlock()
	for i, delay := range []time.Duration{30 * time.Second, time.Minute} {
		start := time.Now()
		d.failDirect(old, errDirectTimeout)
		if i == 1 {
			live.Close()
			// The last timeout in the same batch must not retire the connection.
			d.failDirect(old, errDirectTimeout)
		}
		d.directMu.Lock()
		ok := d.direct[accessTarget] == old && old.attempts == i+1 && !old.retry.Before(start.Add(delay)) && !old.retry.After(time.Now().Add(delay))
		old.retry = time.Now()
		d.directMu.Unlock()
		if !ok {
			t.Fatal("wrong connected backoff", delay)
		}
	}
	// A full table must not reclaim a connected target whose retry is due.
	d.directMu.Lock()
	for i := range 255 {
		key := fmt.Sprint(i)
		d.direct[key] = &http3Direct{target: key, retry: time.Now().Add(time.Minute)}
	}
	d.directMu.Unlock()
	d.startDirect(d.conn.Load(), "other")
	d.directMu.Lock()
	full := len(d.direct) == 256 && d.direct[accessTarget] == old && d.direct["other"] == nil
	d.directMu.Unlock()
	if !full {
		t.Fatal("reclaimed a live connection")
	}
	// With only the timing-out stream left, retire and renegotiate as before.
	d.failDirect(old, errDirectTimeout)
	d.directMu.Lock()
	old.pending--
	d.directMu.Unlock()
	opening.Close()
	waitDirectAccess(t, func() bool { return old.conn.Context().Err() != nil })
	d.directMu.Lock()
	retry := d.direct[accessTarget]
	retry.retry = time.Now()
	d.directMu.Unlock()
	a.dial(t, accessTarget).Close()
	fresh := a.wait(t, accessTarget, connected)
	next := a.dial(t, accessTarget)
	if fresh.conn == old.conn || a.connects.Load() != 2 || a.posts.Load() != 2 {
		t.Fatal("missing replacement")
	}
	// Even a queued expiry callback from the retired generation must be harmless.
	d.directMu.Lock()
	old.expires = time.Now()
	d.directMu.Unlock()
	d.expireDirect(old)
	io.WriteString(next, "live")
	directTestRead(t, next, "live")
	a.dial(t, accessTarget).Close()
	if a.connects.Load() != 2 {
		t.Fatal("old connection evicted its replacement")
	}
}

// Count payload at the local service, across both forwarded and direct sockets.
type directCountingConn struct {
	net.Conn
	received *atomic.Int64
}

func (c directCountingConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	c.received.Add(int64(n))
	return n, err
}

func TestHTTP3DirectPacketLoss(t *testing.T) {
	// Forward actual QUIC packets until the path disappears, without sending
	// CONNECTION_CLOSE or disturbing the reverse tunnel on the same UDP socket.
	var addr netip.AddrPort
	for _, v := range directAddresses(1) {
		ap := netip.MustParseAddrPort(v)
		if ap.Addr().Is4() && directRoute(ap) {
			addr = netip.AddrPortFrom(ap.Addr(), 0)
			break
		}
	}
	if !addr.IsValid() {
		t.Skip("no routable local private IPv4")
	}
	pc, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(addr))
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	var drop atomic.Bool
	var received atomic.Int64
	a := newDirectAccess(t, true, func(w http.ResponseWriter, r *http.Request, h http.Handler) {
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, r)
		var out netDirectResult
		if rr.Code != 200 || json.Unmarshal(rr.Body.Bytes(), &out) != nil || len(out.Addrs) == 0 {
			t.Error("no direct reply")
			w.WriteHeader(502)
			return
		}
		node := netip.AddrPortFrom(addr.Addr(), netip.MustParseAddrPort(out.Addrs[0]).Port())
		client := netip.AddrPortFrom(addr.Addr(), netip.MustParseAddrPort(r.RemoteAddr).Port())
		go func() {
			var buf [65536]byte
			for {
				n, src, err := pc.ReadFromUDPAddrPort(buf[:])
				if err != nil {
					return
				}
				if drop.Load() {
					continue
				}
				switch src {
				case node:
					pc.WriteToUDPAddrPort(buf[:n], client)
				case client:
					pc.WriteToUDPAddrPort(buf[:n], node)
				}
			}
		}()
		out.Addrs = []string{pc.LocalAddr().String()}
		json.NewEncoder(w).Encode(out)
	}, tunTestDialer(func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := new(net.Dialer).DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		return directCountingConn{c, &received}, nil
	}))
	s, live := a.open(t)
	drop.Store(true)
	start := time.Now()
	fallback := a.dial(t, accessTarget)
	elapsed := time.Since(start)
	// The two-second budget ends before the entry CONNECT and banner.
	if elapsed < 2*time.Second || elapsed > 5*time.Second || a.connects.Load() != 2 || a.posts.Load() != 1 {
		t.Fatalf("fallback took %v, CONNECT %d POST %d", elapsed, a.connects.Load(), a.posts.Load())
	}
	const payload = "once"
	if _, err := io.WriteString(fallback, payload); err != nil {
		t.Fatal(err)
	}
	directTestRead(t, fallback, payload)
	fallback.Close()
	if s.conn.Context().Err() != nil {
		t.Fatal("timeout force-closed live connection")
	}
	select {
	case <-s.conn.Context().Done():
		if _, ok := errors.AsType[*quic.IdleTimeoutError](context.Cause(s.conn.Context())); !ok || time.Since(start) < 14*time.Second {
			t.Fatal("expected QUIC idle timeout", context.Cause(s.conn.Context()))
		}
	case <-time.After(16 * time.Second):
		t.Fatal("lost connection did not time out")
	}
	live.Close()
	if received.Load() != int64(len(payload)) {
		t.Fatal("payload duplicated or lost", received.Load())
	}
	t.Logf("entry banner after %s, idle timeout after %s, received %d bytes", elapsed, time.Since(start), received.Load())
}

func TestHTTP3DirectDisconnected(t *testing.T) {
	a := newDirectAccess(t, true, nil, nil)
	s, c := a.open(t)
	c.Close()
	a.node.stopDirect()
	directTestClosed(t, s.conn)
	a.wait(t, accessTarget, backedOff)
	a.dial(t, accessTarget).Close()
	if a.posts.Load() != 1 || a.connects.Load() != 2 {
		t.Fatal("did not fall back after peer close")
	}
}
