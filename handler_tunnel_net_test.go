package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/phuslu/chrometls/http2"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

func TestTunnelNetLoad(t *testing.T) {
	for _, tc := range []struct {
		scheme, remote, query string
		port                  uint16
		reject                bool
	}{
		{"https", ".liner:22", "", 22, false},
		{"wss", "a-b.liner:1", "", 1, false},
		{"http2", "nas.liner:65535", "?insecure=false", 65535, false},
		{"http3", ".liner:22", "", 22, false},
		{"quic", ".liner:22", "", 22, false},
		{"http", ".liner:22", "", 0, true},
		{"ws", "nas.liner:22", "", 0, true},
		{"https", ".liner:22", "?insecure=true", 0, true},
		{"quic", ".liner:22", "?insecure=false&insecure=true", 0, true},
		{"ssh", ".liner:22", "", 0, false},
		{"ssh2", "nas.liner:0", "?insecure=true", 0, false},
		{"http", "240.1.0.10:0", "", 0, false},
		{"ws", "127.0.0.1:22", "?insecure=true", 0, false},
		{"https", "nas.liner.example:22", "?insecure=true", 0, false},
		{"http2", "[::1]:0", "?insecure=true", 0, false},
		{"http3", "foo.bar.liner:22", "", 0, true},
		{"https", "Nas.liner:22", "", 0, true},
		{"https", "-nas.liner:22", "", 0, true},
		{"https", "relay.liner:22", "", 22, false},
		{"https", "relay.liner:3129", "?insecure=true", 0, true},
		{"http", "relay.liner:3129", "", 0, true},
		{"http3", "exit.liner:3128", "", 3128, false},
		{"https", "exit.liner:3128", "?insecure=true", 0, true},
		{"https", "[nas.liner]:22", "", 0, true},
		{"https", ".liner:022", "", 0, true},
		{"https", ".liner:0", "", 0, true},
		{"https", ".liner:65536", "", 0, true},
		{"https", ".liner:+22", "", 0, true},
		{"https", ".liner", "", 0, true},
		{"https", ".liner:", "", 0, true},
	} {
		h := TunnelHandler{
			Config:  TunnelConfig{RemoteListen: []string{tc.remote}, Dialer: "edge", ProxyPass: "nas.liner:22"},
			Dialers: map[string]string{"edge": tc.scheme + "://nas.liner:secret@edge.liner" + tc.query},
		}
		if err := h.Load(); (err != nil) != tc.reject || h.netPort != tc.port {
			t.Errorf("%+v: port %d, err %v", tc, h.netPort, err)
		}
	}

	h := TunnelHandler{
		Config:  TunnelConfig{RemoteListen: []string{".liner:22"}, Dialer: "edge"},
		Dialers: map[string]string{"edge": "https://nas.liner:secret@edge.liner:bad"},
	}
	if err := h.Load(); err == nil || strings.Contains(err.Error(), "secret") {
		t.Fatal("invalid dialer URL accepted or password exposed")
	}
}

func TestTunnelNetResponse(t *testing.T) {
	const listen, name = "240.1.0.10:22", "nas.liner:22"
	for _, tc := range []struct {
		remote, user, listen, name string
		status, want               int
	}{
		{".liner:22", "nas.liner", listen, name, 101, 0},
		{name, "nas.liner", listen, name, 200, 0},
		{"exit.liner:22", "nas.liner", listen, "exit.liner:22", 200, 0},
		{"exit.liner:22", "nas.liner", listen, name, 200, 400},
		{"exit.liner:22", "exit.liner", listen, "exit.liner:22", 200, 400},
		{".liner:22", "nas.liner", listen, "exit.liner:22", 200, 400},
		{name, "nas", listen, name, 200, 400},
		{".liner:22", "nas.liner", listen, "desk.liner:22", 200, 400},
		{name, "desk.liner", listen, name, 101, 400},
		{name, "desk.liner", listen, "desk.liner:22", 101, 400},
		{name, "nas.liner", listen, "nas.liner:022", 200, 400},
		{name, "nas.liner", listen, "nas.liner:23", 200, 400},
		{name, "nas.liner", "240.1.0.10:23", name, 200, 400},
		{name, "nas.liner", "240.1.0.10:022", name, 200, 400},
		{name, "nas.liner", "241.1.0.10:22", name, 200, 400},
		{name, "nas.liner", "[::ffff:240.1.0.10]:22", name, 200, 400},
		{name, "nas.liner", "bad", name, 200, 400},
		{name, "nas.liner", "", name, 101, 400},
		{name, "nas.liner", listen, "", 101, 400},
		{name, "nas.liner", listen, name, 204, 204},
		{name, "nas.liner", listen, name, 302, 302},
		{name, "nas.liner", "", "", 403, 403},
		{name, "nas.liner", "", "", 429, 429},
	} {
		h := TunnelHandler{Config: TunnelConfig{RemoteListen: []string{tc.remote}}, netPort: 22}
		resp := &http.Response{StatusCode: tc.status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("secret"))}
		if tc.listen != "" {
			resp.Header.Set("x-tunnel-listen", tc.listen)
		}
		if tc.name != "" {
			resp.Header.Set("x-tunnel-name", tc.name)
		}
		resp.Header.Set("Retry-After", "secret")
		err := h.checkNetResponse(resp, tc.user)
		if tc.want == 0 {
			if err != nil {
				t.Errorf("%+v: %v", tc, err)
			}
			continue
		}
		e, ok := errors.AsType[*tunnelStatusError](err)
		if !ok || e.status != tc.want || err.Error() != fmt.Sprintf("tunnel: status %d", tc.want) ||
			tc.want == 429 && e.retryAfter != "secret" || tc.want != 429 && e.retryAfter != "" {
			t.Errorf("%+v: %v", tc, err)
		}
	}

	h := TunnelHandler{Config: TunnelConfig{RemoteListen: []string{name}}, netPort: 22}
	for _, key := range []string{"X-Tunnel-Listen", "X-Tunnel-Name"} {
		resp := &http.Response{StatusCode: 200, Header: http.Header{"X-Tunnel-Listen": {listen}, "X-Tunnel-Name": {name}}}
		resp.Header.Add(key, resp.Header.Get(key))
		err := h.checkNetResponse(resp, "nas.liner")
		if e, ok := errors.AsType[*tunnelStatusError](err); !ok || e.status != 400 {
			t.Errorf("duplicate %s: got %v, want 400", key, err)
		}
	}
}

func TestTunnelNetSetupError(t *testing.T) {
	for _, err := range []error{
		http2.GoAwayError{DebugData: netTestToken},
		&quic.ApplicationError{ErrorMessage: netTestToken},
		&http3.Error{ErrorMessage: netTestToken},
	} {
		var h TunnelHandler
		if h.netSetupError("connect", "edge", err) != err {
			t.Errorf("legacy error changed for %T", err)
		}
		h.netPort = 22
		got := h.netSetupError("connect", "edge", err).Error()
		if strings.Contains(got, netTestToken) || !strings.Contains(got, "connect edge") {
			t.Errorf("unsafe or missing setup error context for %T", err)
		}
	}
}

func TestTunnelNetRetry(t *testing.T) {
	for _, status := range []int{400, 401, 403, 404, 409} {
		if got := tunnelRetryDelay(1, status, "15"); got != time.Minute {
			t.Errorf("%d: %v", status, got)
		}
	}
	for raw, want := range map[string]int{"": 60, "-1": 60, "+15": 60, "1.5": 60, "invalid": 60, "0": 10, "9": 10, "10": 10, "27": 27, "300": 300, "301": 300} {
		if got := tunnelRetryDelay(1, 429, raw); got != time.Duration(want)*time.Second {
			t.Errorf("429 %q: %v", raw, got)
		}
	}
	for _, status := range []int{0, 425, 500, 503, 599} {
		for attempt, limit := range map[int]int{1: 1, 2: 2, 3: 4, 4: 8, 5: 16, 6: 32, 7: 60, 1000: 60} {
			for range 64 {
				got := tunnelRetryDelay(attempt, status, "")
				if got < time.Duration(max(1, limit/2))*time.Second || got > time.Duration(limit)*time.Second {
					t.Fatalf("status %d attempt %d: %v", status, attempt, got)
				}
			}
		}
	}
}

func TestTunnelNetCancelWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := TunnelHandler{
			Config:  TunnelConfig{RemoteListen: []string{".liner:22"}, Dialer: "edge"},
			Dialers: map[string]string{"edge": "https://nas.liner@net.example.com"},
		}
		if err := h.Load(); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		start := time.Now()
		time.AfterFunc(time.Second, cancel)
		h.waitRetry(ctx, time.Minute)
		if got := time.Since(start); got != time.Second {
			t.Fatalf("canceled wait took %v", got)
		}
	})
}

func testTunnelNetH1Headers(t *testing.T) {
	const header = "HTTP/1.1 101 Switching Protocols\r\nX-Tunnel-Listen: 240.1.0.10:22\r\nX-Tunnel-Name: nas.liner:22\r\nX-Pad: "
	for _, size := range []int{16384, 16385} {
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			conn, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			defer conn.Close()
			io.WriteString(conn, header+strings.Repeat("x", size-len(header)-4)+"\r\n\r\n")
		}))
		defer server.Close()
		_, port, _ := net.SplitHostPort(server.Listener.Addr().String())
		h := TunnelHandler{
			Config:      TunnelConfig{RemoteListen: []string{".liner:22"}, Dialer: "edge", DisableKeepalive: true},
			Dialers:     map[string]string{"edge": "https://nas.liner:" + netTestToken + "@net.example.com:" + port + "?resolve=127.0.0.1"},
			LocalDialer: &net.Dialer{},
		}
		if err := h.Load(); err != nil {
			t.Fatal(err)
		}
		ln, err := h.h1tunnel(t.Context(), "edge", h.Dialers["edge"])
		if ln != nil {
			ln.Close()
		}
		if size == 16384 {
			if err != nil || ln == nil {
				t.Fatalf("%d-byte header: %v", size, err)
			}
		} else if e, ok := errors.AsType[*tunnelStatusError](err); !ok || e.status != 400 {
			t.Fatalf("%d-byte header: got %v, want 400", size, err)
		}
	}
}

func testTunnelNetH1RequestBytes(t *testing.T, config *tls.Config) {
	// Read below net/http so ordering, case and whitespace are part of the assertion.
	ln, err := tls.Listen("tcp", "127.0.0.1:0", config)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	dialer := "https://nas.liner:" + netTestToken + "@net.example.com:" + port + "?resolve=127.0.0.1"
	for _, remote := range []string{"127.0.0.1:3129", ".liner:3129", "nas.liner:3129", "exit.liner:3129", "relay.liner:3129"} {
		h := TunnelHandler{
			Config:      TunnelConfig{RemoteListen: []string{remote}, Dialer: "edge"},
			Dialers:     map[string]string{"edge": dialer},
			LocalDialer: &net.Dialer{},
		}
		if err := h.Load(); err != nil {
			t.Fatal(err)
		}
		// Even a supplied session must not affect non-relay registrations.
		h.relaySession = testRelaySession
		ctx := context.WithValue(t.Context(), DialerHTTPHeaderContextKey, http.Header{"X-Liner-Relay-Session": {testRelaySession}})
		request := make(chan string, 1)
		go func() {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(5 * time.Second))
			reader := bufio.NewReader(conn)
			var raw strings.Builder
			for {
				line, err := reader.ReadString('\n')
				if err != nil {
					return
				}
				raw.WriteString(line)
				if line == "\r\n" {
					break
				}
			}
			request <- raw.String()
			io.WriteString(conn, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
		}()
		if listener, err := h.h1tunnel(ctx, "edge", dialer); err == nil {
			listener.Close()
			t.Fatal("accepted rejected registration")
		}
		path := "/.well-known/reverse/tcp/" + strings.Replace(remote, ":", "/", 1) + "/"
		want := "GET /.well-known/base64/" + base64.StdEncoding.EncodeToString([]byte(path)) + " HTTP/1.1\r\n" +
			"host: net.example.com\r\n" +
			"authorization: Basic " + base64.StdEncoding.EncodeToString([]byte("nas.liner:"+netTestToken)) + "\r\n" +
			"user-agent: " + TunnelUserAgent + "\r\nconnection: Upgrade\r\nupgrade: reverse\r\n"
		if remote == "relay.liner:3129" {
			want += "x-liner-relay-session: " + testRelaySession + "\r\n"
		}
		select {
		case got := <-request:
			if got != want+"\r\n" {
				t.Errorf("%s: unexpected H1 request bytes", remote)
			}
		default:
			t.Fatalf("%s: no H1 request received", remote)
		}
	}
}

func TestTunnelNetEndToEnd(t *testing.T) {
	// net/http reads http2xconnect at init. Isolate the test root pool as well.
	if os.Getenv("LINER_TEST_NET_NODE") != "1" {
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestTunnelNetEndToEnd$", "-test.timeout=45s")
		debug := os.Getenv("GODEBUG")
		if debug != "" {
			debug += ","
		}
		cmd.Env = append(os.Environ(), "LINER_TEST_NET_NODE=1", "GODEBUG="+debug+"http2xconnect=1,x509usefallbackroots=1")
		out, err := cmd.CombinedOutput()
		output := string(out)
		if strings.Contains(output, netTestToken) {
			t.Fatal("tunnel output contains plaintext token")
		}
		for _, prefix := range []string{"", "nas.liner:", "desk.liner:"} {
			if strings.Contains(output, base64.StdEncoding.EncodeToString([]byte(prefix+netTestToken))) {
				t.Fatal("tunnel output contains base64 credentials")
			}
		}
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		for _, scheme := range []string{"https", "http2", "http3"} {
			var failed, assigned, forbidden, reset bool
			for line := range strings.Lines(output) {
				var e struct {
					Level, Message, Dialer, Reason string
					Error                          string
					Attempt, Status                int
					Remote                         string `json:"remote_listen"`
					Retry                          int    `json:"retry_after"`
				}
				if json.Unmarshal([]byte(line), &e) != nil || e.Dialer != scheme || e.Remote != ".liner:22" {
					continue
				}
				if e.Level == "info" && e.Message == "tunnel assigned 240.1.0.10:22 (nas.liner:22)" {
					assigned = true
				}
				if e.Level == "warn" && e.Attempt == 1 && e.Reason != "" {
					if e.Reason == "network error" && e.Status == 0 && e.Error != "" {
						failed = true
					}
					if e.Status == 403 && e.Retry == 60 && e.Error == "" {
						forbidden = true
					}
					if assigned && e.Reason == "session ended" && e.Status == 0 && e.Retry == 1 && e.Error == "" {
						reset = true
					}
				}
			}
			if !failed || !assigned || !forbidden || !reset {
				t.Fatalf("%s: missing assignment or retry log\n%s", scheme, out)
			}
		}
		return
	}

	cert := httptest.NewTLSServer(http.NotFoundHandler())
	cert.Close()
	roots := x509.NewCertPool()
	roots.AddCert(cert.Certificate())
	x509.SetFallbackRoots(roots)
	t.Run("H1Headers", testTunnelNetH1Headers)
	t.Run("H1RequestBytes", func(t *testing.T) { testTunnelNetH1RequestBytes(t, cert.TLS) })
	for _, scheme := range []string{"https", "http2", "http3"} {
		t.Run(scheme, func(t *testing.T) {
			s := netTestState(t)
			denied := strings.Replace(netTestRows(), "5|22", "5", 1)
			netTestPublish(t, s, denied)
			handler := netTestServer(s)
			server := httptest.NewUnstartedServer(handler)
			server.EnableHTTP2 = scheme == "http2"
			server.StartTLS()
			defer server.Close()
			_, port, _ := net.SplitHostPort(server.Listener.Addr().String())
			nodePort := port
			if scheme == "http3" {
				pc, err := net.ListenPacket("udp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				defer pc.Close()
				h3 := &http3.Server{
					TLSConfig: &tls.Config{Certificates: server.TLS.Certificates},
					Handler:   handler,
					ConnContext: func(ctx context.Context, c *quic.Conn) context.Context {
						return context.WithValue(ctx, TLSClientHelloInfoContextKey, &TLSClientInfo{ConnOps: &ConnOps{QuicConn: c}})
					},
				}
				go h3.Serve(pc)
				defer h3.Close()
				_, nodePort, _ = net.SplitHostPort(pc.LocalAddr().String())
			}
			echo, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer echo.Close()
			go func() {
				c, err := echo.Accept()
				if err != nil {
					return
				}
				defer c.Close()
				c.SetDeadline(time.Now().Add(5 * time.Second))
				io.CopyN(c, c, 4)
			}()

			h := TunnelHandler{
				Config:      TunnelConfig{RemoteListen: []string{".liner:22"}, Dialer: scheme, ProxyPass: echo.Addr().String(), DisableKeepalive: true},
				Dialers:     map[string]string{scheme: scheme + "://nas.liner:" + netTestToken + "@wrong.invalid:" + nodePort + "?resolve=127.0.0.1"},
				LocalDialer: &net.Dialer{},
			}
			// Fail certificate verification once to exercise the non-status retry log.
			if err := h.Load(); err != nil {
				t.Fatal(err)
			}
			failCtx, stop := context.WithTimeout(t.Context(), 5*time.Second)
			h.waitRetry = func(context.Context, time.Duration) { stop() }
			h.Serve(failCtx)
			stop()

			h.Dialers[scheme] = strings.Replace(h.Dialers[scheme], "wrong.invalid", "net.example.com", 1)
			if err := h.Load(); err != nil {
				t.Fatal(err)
			}
			wait := make(chan time.Duration)
			resume := make(chan struct{})
			h.waitRetry = func(ctx context.Context, d time.Duration) {
				select {
				case wait <- d:
				case <-ctx.Done():
					return
				}
				select {
				case <-resume:
				case <-ctx.Done():
				}
			}
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			done := make(chan struct{})
			go func() { defer close(done); h.Serve(ctx) }()
			defer func() { cancel(); <-done }()
			checkWait := func(want time.Duration) {
				t.Helper()
				select {
				case got := <-wait:
					if got != want {
						t.Fatalf("wait %v, want %v", got, want)
					}
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				}
			}
			checkWait(time.Minute)
			netTestPublish(t, s, netTestRows())
			select {
			case resume <- struct{}{}:
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			netTestWaitOnline(t, s)

			access := HTTPDialer{Host: "net.example.com", Port: port, Resolve: "127.0.0.1", TLS: true, Username: "desk.liner", Password: netTestToken, Dialer: &net.Dialer{}}
			conn, err := access.DialContext(ctx, "tcp", "nas.liner:22")
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(5 * time.Second))
			if _, err = io.WriteString(conn, "ping"); err != nil {
				t.Fatal(err)
			}
			var buf [4]byte
			if _, err = io.ReadFull(conn, buf[:]); err != nil || string(buf[:]) != "ping" {
				t.Fatal("echo failed", err)
			}
			conn.Close()
			netTestPublish(t, s, denied)
			checkWait(time.Second)
			t.Run("Relay", func(t *testing.T) {
				testTunnelNetRelay(t, s, scheme, h.Dialers[scheme])
			})
		})
	}
}

func testTunnelNetRelay(t *testing.T, s *netState, scheme, dialer string) {
	h := TunnelHandler{
		Config:      TunnelConfig{RemoteListen: []string{"relay.liner:3129"}, Dialer: scheme},
		Dialers:     map[string]string{scheme: dialer},
		LocalDialer: &net.Dialer{},
	}
	if err := h.Load(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	wait := make(chan time.Duration)
	resume := make(chan struct{})
	h.waitRetry = func(ctx context.Context, d time.Duration) {
		select {
		case wait <- d:
		case <-ctx.Done():
			return
		}
		select {
		case <-resume:
		case <-ctx.Done():
		}
	}
	netTestPublish(t, s, netRelayRows())
	done := make(chan struct{})
	go func() { defer close(done); h.Serve(ctx) }()
	defer func() { cancel(); <-done }()
	first := netTestWaitRelay(t, s, nil)
	if len(first.relaySession) != 32 || (first.qconn != nil) != (scheme == "http3") {
		t.Fatal("wrong relay transport or session")
	}
	netTestPublish(t, s, netTestRows())
	select {
	case delay := <-wait:
		if delay != time.Second {
			t.Fatalf("unexpected retry delay %v", delay)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	netTestPublish(t, s, netRelayRows())
	close(resume)
	second := netTestWaitRelay(t, s, first)
	if second.relaySession == first.relaySession || len(second.relaySession) != 32 {
		t.Fatal("session id reused")
	}
}

func TestTunnelNetRelayResponse(t *testing.T) {
	const remote = "relay.liner:3129"
	h := TunnelHandler{Config: TunnelConfig{RemoteListen: []string{remote}}, netPort: 3129, relaySession: testRelaySession}
	for _, tc := range []struct {
		name    string
		session []string
		valid   bool
	}{
		{remote, []string{testRelaySession}, true},
		{remote, nil, false},
		{remote, []string{testRelaySession, testRelaySession}, false},
		{remote, []string{strings.Repeat("a", 32)}, false},
		{"nas.liner:3129", []string{testRelaySession}, false},
		{"exit.liner:3129", []string{testRelaySession}, false},
	} {
		resp := &http.Response{StatusCode: 200, Header: http.Header{"X-Tunnel-Listen": {"240.1.0.10:3129"}, "X-Tunnel-Name": {tc.name}, "X-Liner-Relay-Session": tc.session}}
		err := h.checkNetResponse(resp, "nas.liner")
		if tc.valid {
			if err != nil {
				t.Fatal(err)
			}
			continue
		}
		if e, ok := errors.AsType[*tunnelStatusError](err); !ok || e.status != 400 || tunnelRetryDelay(1, e.status, e.retryAfter) != time.Minute {
			t.Errorf("unexpected response for %+v: %v", tc, err)
		}
	}
}
