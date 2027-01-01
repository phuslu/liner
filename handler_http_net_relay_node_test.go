package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/phuslu/log"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

func TestNetRelayNodeConfig(t *testing.T) {
	t.Chdir(t.TempDir())
	writeNetFile(t, "server.yaml", `
dialer: {parent: 'https://parent.example'}
tunnel:
  - remote_listen: ['relay.liner:3129']
    dialer: parent
`)
	cfg, err := NewConfig("server.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if CheckNet(cfg) == nil {
		t.Error("relay without console")
	}
	if err := os.Mkdir("server.d", 0700); err != nil {
		t.Fatal(err)
	}
	load := func(export string) *Config {
		writeNetFile(t, "server.d/mesh.yaml", `
https:
  - server_name: ['edge.example']
    tunnel: {enabled: true}
    web:
      - location: /console/
        console:
          enabled: true
          admin_table: admins.csv
          device_table: devices.csv
          subnet: 240.128.0.0/16
          export: '`+export+`'
`)
		c, err := NewConfig("server.yaml")
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	for _, value := range []string{"", "*", "@home|db"} {
		cfg = load(value)
		if cfg.Https[0].Web[0].Console.Export != value {
			t.Fatal("export changed during overlay or @ expansion")
		}
		if err := CheckNet(cfg); err != nil {
			t.Fatal(err)
		}
	}
	cfg.Tunnel[0].ProxyPass = "127.0.0.1:22"
	if CheckNet(cfg) == nil {
		t.Error("relay with proxy_pass")
	}
	for _, value := range []string{"db|*", "@", "Foo", "db||pc", "exit"} {
		if CheckNet(load(value)) == nil {
			t.Errorf("accepted export %q", value)
		}
	}
}

func TestNetRelayNodeRoutes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := testAdvertiseConsole(t)
		s := h.State
		snap := s.snapshot.Load()
		nas := snap.byAddr[snap.byName["nas"]]
		r := testOnlineRelay(t, s, "nas", testRelaySession)
		netTestOnline(t, s, nas, 3128)
		netTestOnline(t, s, nas, 22)
		consoleCheck(t, h, advertiseRequest("nas", advertiseBody(1, testDBRoute)), 204)
		check := func(want string) {
			t.Helper()
			routes, _ := s.exportRoutes()
			b, _ := json.Marshal(routes)
			if string(b) != want {
				t.Fatalf("routes: %s, want %s", b, want)
			}
		}
		const local = `{"name":"nas","hops":1,"path":["net.example.com"]}`
		const learned = `{"name":"db","hops":2,"path":["child.example","net.example.com"]}`
		check("[]")
		s.setExport("@home")
		check("[" + local + "]")
		s.setExport("db")
		check("[" + learned + "]")
		s.setExport("*")
		check("[" + learned + "," + local + "]")
		time.Sleep(time.Second)
		consoleCheck(t, h, advertiseRequest("nas", advertiseBody(2, strings.Replace(testDBRoute, "child.example", s.serverName, 1))), 204)
		if len(*s.learned.Load()) != 0 {
			t.Fatal("accepted a loop")
		}
		// Exercise the outbound guard even if a loop is injected past the receiver.
		s.mu.Lock()
		r.relayRoutes = []netAdvertisedRoute{{"db", 1, []string{s.serverName}}, {"cache", 8, strings.Fields("a b c d e f g h")}}
		s.rebuildLearnedLocked("test")
		s.mu.Unlock()
		check("[" + local + "]")
	})
}

func relayNodeRequest(target, hops string) string {
	return "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\nX-Liner-Hops: " + hops + "\r\n\r\n"
}

func TestNetRelayNodeRefusal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := testAdvertiseConsole(t)
		s := h.State
		snap := s.snapshot.Load()
		nas := snap.byAddr[snap.byName["nas"]]
		service := netTestOnline(t, s, nas, 22)
		exit := netTestOnline(t, s, nas, 3128)
		relay := testOnlineRelay(t, s, "nas", testRelaySession)
		consoleCheck(t, h, advertiseRequest("nas", advertiseBody(1, testDBRoute)), 204)
		for _, r := range []*netRegistration{service, exit, relay} {
			r.open = func(context.Context) (net.Conn, error) {
				t.Error("unauthorized open", r.md.Address)
				return nil, net.ErrClosed
			}
		}
		node := &NetRelayHandler{State: s}
		check := func(wire string, status int) {
			t.Helper()
			a, b := net.Pipe()
			defer a.Close()
			go node.handle(t.Context(), b)
			if _, err := io.WriteString(a, wire); err != nil {
				t.Fatal(err)
			}
			reply, err := io.ReadAll(a)
			if err != nil || string(reply) != fmt.Sprintf("HTTP/1.1 %d %s\r\n\r\n", status, http.StatusText(status)) {
				t.Fatalf("%q: %q %v", wire, reply, err)
			}
			synctest.Wait()
		}
		const target = "nas.liner:22"
		good := relayNodeRequest(target, "8")
		check(good, 403)
		s.setExport("*")
		for _, addr := range []string{"example.org:443", "127.0.0.1:80", "240.1.0.10:22", "[::1]:22", "nas.liner:0", "nas.liner:65536", "nas.liner:022", "NAS.liner:22", "nas.liner.:22", "relay.liner:3129", "exit.liner:3128", "nas.liner:22/", "a.b.liner:22", "nas.liner"} {
			check(relayNodeRequest(addr, "8"), 400)
		}
		for _, hops := range []string{"", "0", "9", "+1", "-1", "1.0", "8, 8", "8\r\nx-liner-hops: 7"} {
			check(relayNodeRequest(target, hops), 400)
		}
		for _, wire := range []string{strings.Replace(good, "CONNECT", "GET", 1), strings.Replace(good, "1.1", "1.0", 1), strings.Replace(good, "X-Liner-Hops", "Other", 1), relayNodeRequest(target, "8\r\nContent-Length: 1"), relayNodeRequest(target, "8\r\nTransfer-Encoding: chunked")} {
			check(wire, 400)
		}
		for _, addr := range []string{"unknown.liner:22", "box.liner:22", "nas.liner:23", "nas.liner:3128", "nas.liner:3129"} {
			check(relayNodeRequest(addr, "8"), 403)
		}
		check(relayNodeRequest(relayForwardHost, "1"), 403)
		s.setExport("@home")
		check(relayNodeRequest(relayForwardHost, "8"), 403)
		s.setExport("db")
		check(good, 403)
		relay.open = func(context.Context) (net.Conn, error) {
			a, b := net.Pipe()
			go func() {
				defer b.Close()
				req, err := http.ReadRequest(bufio.NewReader(b))
				if err != nil || req.Header.Get("X-Liner-Hops") != "1" || req.RequestURI != relayForwardHost {
					t.Error("did not decrement hops")
				}
				io.WriteString(b, "HTTP/1.1 403 Forbidden\r\n\r\n")
			}()
			return a, nil
		}
		check(relayNodeRequest(relayForwardHost, "2"), 403)
	})
}

func TestNetRelayNodeLifetime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := netTestState(t)
		s.setExport("*")
		snap := s.snapshot.Load()
		r := netTestOnline(t, s, snap.byAddr[snap.byName["nas"]], 22)
		node := &NetRelayHandler{State: s}
		for _, stage := range []string{"read", "open", "response", "copy"} {
			a, b := net.Pipe()
			c, d := net.Pipe()
			release := make(chan struct{})
			r.open = func(ctx context.Context) (net.Conn, error) {
				if stage == "open" {
					<-release
				}
				return c, nil
			}
			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan struct{})
			go func() { defer close(done); node.handle(ctx, b) }()
			start := time.Now()
			if stage != "read" {
				if _, err := io.WriteString(a, relayNodeRequest("nas.liner:22", "1")+"ping"); err != nil {
					t.Fatal(err)
				}
			}
			if stage == "copy" {
				req, err := http.ReadResponse(bufio.NewReader(a), nil)
				if err != nil || req.StatusCode != 200 {
					t.Fatal("response", err)
				}
				time.Sleep(time.Minute)
				var data [4]byte
				if _, err := io.ReadFull(d, data[:]); err != nil || string(data[:]) != "ping" {
					t.Fatal("buffered data", err)
				}
				cancel()
			}
			<-done
			if stage != "copy" && time.Since(start) != 10*time.Second {
				t.Fatal(stage, time.Since(start))
			}
			cancel()
			close(release)
			synctest.Wait()
			if r.streams.Load() != 0 {
				t.Fatal("leaked stream", stage)
			}
			if stage != "read" {
				if _, err := d.Read(make([]byte, 1)); err != io.EOF {
					t.Fatal("stream still open", err)
				}
			}
			a.Close()
			c.Close()
			d.Close()
		}
	})
}

func TestNetRelayNodeResponseAbort(t *testing.T) {
	parent := netTestState(t)
	ctx, qconn, register := netTestHTTP3(t, parent)
	resp := register(".liner/22")
	defer resp.Body.Close()
	up, err := netTestWaitOnline(t, parent).Open(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()
	ln := &QuicTunnelListener{conn: qconn, ctx: ctx, idle: 5 * time.Second}
	peer, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	s := netTestState(t)
	s.setExport("*")
	snap := s.snapshot.Load()
	r := netTestOnline(t, s, snap.byAddr[snap.byName["nas"]], 22)
	a, b := net.Pipe()
	defer b.Close()
	r.open = func(context.Context) (net.Conn, error) {
		// Only the response write fails, after the service is connected.
		return a, peer.SetWriteDeadline(time.Now().Add(-time.Second))
	}
	go (&NetRelayHandler{State: s}).handle(ctx, peer)
	if _, err := io.WriteString(up, relayNodeRequest("nas.liner:22", "1")); err != nil {
		t.Fatal(err)
	}
	deadline, _ := ctx.Deadline()
	up.SetReadDeadline(deadline)
	b.SetReadDeadline(deadline)
	if _, err := b.Read(make([]byte, 1)); err != io.EOF {
		t.Fatal("service not closed", err)
	}
	_, err = up.Read(make([]byte, 1))
	if reset, ok := errors.AsType[*quic.StreamError](err); !ok || !reset.Remote {
		t.Fatalf("expected a remote QUIC reset, got %v", err)
	}
}

type relayNodeTransport func(*http.Request) (*http.Response, error)

func (f relayNodeTransport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestNetRelayNodeAdvertise(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := netTestState(t)
		s.setExport("@home")
		node := &NetRelayHandler{State: s}
		snap := s.snapshot.Load()
		nas := snap.byAddr[snap.byName["nas"]]
		endpoint, _ := url.Parse("https://nas.liner:" + netTestToken + "@root.example/console/api/advertise")
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		posts := make(chan string, 10)
		client := &http.Client{Transport: relayNodeTransport(func(req *http.Request) (*http.Response, error) {
			b, _ := io.ReadAll(req.Body)
			req.Body.Close()
			user, pw, _ := req.BasicAuth()
			if user != "nas.liner" || pw != netTestToken || req.Method != "POST" || req.URL.String() != "https://root.example/console/api/advertise" {
				t.Error("wrong advertisement request")
			}
			posts <- string(b)
			return &http.Response{StatusCode: 204, Body: http.NoBody}, nil
		})}
		go node.advertise(ctx, client, endpoint, testRelaySession)
		var sent []string
		const local = `{"name":"nas","hops":1,"path":["net.example.com"]}`
		check := func(count int, routes ...string) {
			t.Helper()
			synctest.Wait()
			for len(posts) != 0 {
				sent = append(sent, <-posts)
			}
			if len(sent) != count || sent[count-1] != advertiseBody(count, routes...) {
				t.Fatal("unexpected advertisements", sent)
			}
		}
		check(1)
		a := netTestOnline(t, s, nas, 22)
		b := netTestOnline(t, s, nas, 5)
		s.setExport("")
		s.setExport("nas")
		time.Sleep(time.Second - time.Nanosecond)
		check(1)
		time.Sleep(time.Nanosecond)
		check(2, local)
		done := make(chan struct{})
		close(done)
		s.wait(a, done, nil, time.Minute)
		time.Sleep(29 * time.Second)
		check(2, local)
		time.Sleep(time.Second)
		check(3, local)
		s.setExport("")
		time.Sleep(time.Second)
		check(4)
		s.setExport("*")
		time.Sleep(time.Second)
		check(5, local)
		s.wait(b, done, nil, time.Minute)
		time.Sleep(time.Second)
		check(6)
		cancel()
		time.Sleep(time.Minute)
		check(6)
		// Sequence numbers belong to a session, not the handler.
		newSession := strings.Repeat("c", 32)
		ctx, stop := context.WithCancel(t.Context())
		defer stop()
		go node.advertise(ctx, client, endpoint, newSession)
		if got := <-posts; got != strings.Replace(advertiseBody(1), testRelaySession, newSession, 1) {
			t.Fatal("new session inherited the old sequence")
		}
	})
}

func TestNetRelayNodeAdvertiseLimits(t *testing.T) {
	for _, limit := range []string{"routes", "bytes"} {
		t.Run(limit, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				parent := testAdvertiseConsole(t)
				testOnlineRelay(t, parent.State, "box", testRelaySession)
				s := netTestState(t)
				s.serverName = "child.example"
				s.setExport("*")
				path := []string{"a"}
				total := 1025
				if limit == "bytes" {
					total = 64
					path = nil
					for i := range 7 {
						path = append(path, strings.Repeat(strings.Repeat("a", 63)+".", 3)+strings.Repeat("b", 60)+fmt.Sprint(i))
					}
				}
				learned := make(map[string]netLearnedRoute)
				for i := total - 1; i >= 0; i-- {
					learned[fmt.Sprintf("pc%04d", i)] = netLearnedRoute{path: path}
				}
				s.mu.Lock()
				s.learned.Store(&learned)
				s.mu.Unlock()

				var logs bytes.Buffer
				old := log.DefaultLogger
				log.DefaultLogger = log.Logger{Level: log.WarnLevel, Writer: log.IOWriter{Writer: &logs}}
				defer func() { log.DefaultLogger = old }()
				posts := make(chan []byte, 2)
				client := &http.Client{Transport: relayNodeTransport(func(req *http.Request) (*http.Response, error) {
					b, _ := io.ReadAll(req.Body)
					req.Body.Close()
					posts <- b
					return &http.Response{StatusCode: 204, Body: http.NoBody}, nil
				})}
				dialer, _ := url.Parse("https://box.liner:" + netTestToken + "@net.example.com")
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				go (&NetRelayHandler{State: s}).advertise(ctx, client, dialer, testRelaySession)
				var first []byte
				for seq := 1; seq <= 2; seq++ {
					synctest.Wait()
					if len(posts) != 1 {
						t.Fatal("missing snapshot", seq)
					}
					body := <-posts
					consoleCheck(t, parent, advertiseRequest("box", string(body)), 204)
					var in struct {
						Seq    int
						Routes []netAdvertisedRoute
					}
					if json.Unmarshal(body, &in) != nil || in.Seq != seq {
						t.Fatal("invalid snapshot", seq)
					}
					n := len(in.Routes)
					if n == 0 || n >= total || len(*parent.State.learned.Load()) != n || limit == "routes" && n != 1024 {
						t.Fatal("unexpected prefix length", n)
					}
					for i, route := range in.Routes {
						if route.Name != fmt.Sprintf("pc%04d", i) {
							t.Fatal("wrong prefix at", i)
						}
					}
					extra, _ := json.Marshal(in.Routes[0])
					if limit == "bytes" && len(body)+1+len(extra) <= 64<<10 {
						t.Fatal("another route would fit", len(body))
					}
					if seq == 1 {
						first = body
						// Changing only the truncated tail still costs a full rebuild.
						changeTail := func(node string) {
							next := maps.Clone(learned)
							next[fmt.Sprintf("pc%04d", total-1)] = netLearnedRoute{path: []string{node}}
							s.mu.Lock()
							s.learned.Store(&next)
							s.notifyExportLocked()
							s.mu.Unlock()
						}
						// exportRoutes subscribes again only when it recomputes.
						recomputed := func() bool {
							synctest.Wait()
							s.mu.Lock()
							defer s.mu.Unlock()
							return s.exportChanged != nil
						}
						keepalive := time.Now().Add(30 * time.Second)
						changeTail("first.example")
						time.Sleep(time.Second)
						if !recomputed() || len(posts) != 0 {
							t.Fatal("expected one unchanged recomputation without a POST")
						}
						changeTail("second.example")
						time.Sleep(time.Second - time.Nanosecond)
						if recomputed() {
							t.Fatal("recomputed unchanged snapshot within one second")
						}
						time.Sleep(time.Nanosecond)
						if !recomputed() || len(posts) != 0 {
							t.Fatal("expected a fresh computation after one second without a POST")
						}
						time.Sleep(time.Until(keepalive))
					} else if !bytes.Equal(body, bytes.Replace(first, []byte(`"seq":1`), []byte(`"seq":2`), 1)) {
						t.Fatal("unstable keepalive snapshot")
					}
				}
				if strings.Count(logs.String(), `"level":"warn"`) != 1 || !strings.Contains(logs.String(), fmt.Sprintf(`"total":%d`, total)) || !strings.Contains(logs.String(), fmt.Sprintf(`"sent":%d`, len(*parent.State.learned.Load()))) {
					t.Fatal("expected one truncation warning", logs.String())
				}
			})
		})
	}
}

func TestNetRelayNodeAdvertiseRetry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := netTestState(t)
		var logs bytes.Buffer
		old := log.DefaultLogger
		log.DefaultLogger = log.Logger{Writer: log.IOWriter{Writer: &logs}}
		defer func() { log.DefaultLogger = old }()
		endpoint, _ := url.Parse("https://nas.liner:" + netTestToken + "@root.example/console/api/advertise")
		start := time.Now()
		var times []time.Duration
		client := &http.Client{Transport: relayNodeTransport(func(req *http.Request) (*http.Response, error) {
			times = append(times, time.Since(start))
			b, _ := io.ReadAll(req.Body)
			req.Body.Close()
			if string(b) != advertiseBody(len(times)) {
				t.Error("wrong seq")
			}
			resp := &http.Response{Body: http.NoBody, Header: make(http.Header)}
			switch len(times) {
			case 1:
				return nil, errors.New(netTestToken)
			case 2:
				resp.StatusCode = 429
				resp.Header.Set("Retry-After", "3")
			case 3:
				resp.StatusCode = 403
			case 4:
				resp.StatusCode = 204
			case 5:
				resp.StatusCode = 500
			case 11: // Break the streak after five conflicts without resetting attempt.
				resp.StatusCode = 429
				resp.Header.Set("Retry-After", "1")
			default:
				resp.StatusCode = 409
			}
			return resp, nil
		})}
		node := &NetRelayHandler{State: s}
		go node.advertise(t.Context(), client, endpoint, testRelaySession)
		synctest.Wait()
		time.Sleep(2 * time.Second)
		s.setExport("*")
		time.Sleep(3 * time.Minute)
		synctest.Wait()
		want := []time.Duration{0, time.Second, 4 * time.Second, 64 * time.Second}
		for sec := 94; sec <= 106; sec++ {
			want = append(want, time.Duration(sec)*time.Second)
		}
		if !slices.Equal(times, want) {
			t.Fatal(times)
		}
		if strings.Count(logs.String(), `"status":409`) != 11 || !strings.Contains(logs.String(), `"attempt":13`) {
			t.Fatal("missing conflict warnings", logs.String())
		}
		if strings.Contains(logs.String(), netTestToken) || strings.Contains(logs.String(), base64.StdEncoding.EncodeToString([]byte("nas.liner:"+netTestToken))) || !strings.Contains(logs.String(), `"attempt":3`) {
			t.Fatal("unsafe or missing retry log")
		}
	})
}

func TestNetRelayNodeTLS(t *testing.T) {
	// Isolate the test roots and extended CONNECT flag just like TestTunnelNetEndToEnd.
	if os.Getenv("LINER_TEST_RELAY_NODE") != "1" {
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestNetRelayNodeTLS$", "-test.timeout=30s")
		cmd.Env = append(os.Environ(), "LINER_TEST_RELAY_NODE=1", "GODEBUG="+os.Getenv("GODEBUG")+",http2xconnect=1,x509usefallbackroots=1")
		out, err := cmd.CombinedOutput()
		for _, prefix := range []string{"", "desk.liner:", "db.liner:", "nas.liner:"} {
			if bytes.Contains(out, []byte(netTestToken)) || bytes.Contains(out, []byte(base64.StdEncoding.EncodeToString([]byte(prefix+netTestToken)))) {
				t.Fatal("credentials in log")
			}
		}
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	type entry struct {
		s          *netState
		name, port string
	}
	start := func(name, rows string, h3 bool) entry {
		cfg := newNetConfig(t)
		cfg.Https[0].ServerName = []string{name}
		c := cfg.Https[0].Web[0].Console
		c.Export = "*"
		writeNetFile(t, c.DeviceTable, rows)
		console := testConsole(t, cfg)
		handler := netTestServer(console.State)
		handler.Hostnames = []string{name}
		handler.WebHandler = console
		server := httptest.NewUnstartedServer(handler)
		server.EnableHTTP2 = true
		server.StartTLS()
		t.Cleanup(server.Close)
		if name == "root.example.com" {
			roots := x509.NewCertPool()
			roots.AddCert(server.Certificate())
			x509.SetFallbackRoots(roots)
		}
		if h3 {
			pc, err := net.ListenPacket("udp", server.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { pc.Close() })
			q := &http3.Server{TLSConfig: &tls.Config{Certificates: server.TLS.Certificates}, Handler: handler, ConnContext: func(ctx context.Context, q *quic.Conn) context.Context {
				return context.WithValue(ctx, TLSClientHelloInfoContextKey, &TLSClientInfo{ConnOps: &ConnOps{QuicConn: q}})
			}}
			go q.Serve(pc)
			t.Cleanup(func() { q.Close() })
		}
		_, port, _ := net.SplitHostPort(server.Listener.Addr().String())
		return entry{console.State, name, port}
	}
	parentRows := netRelayRows() + "desk," + consoleDigest(netTestToken) + ",default,240.128.0.10,0,1,,*,,0,,,,\n"
	root := start("root.example.com", parentRows, false)
	t.Run("conflict", func(t *testing.T) {
		parent := testAdvertiseConsole(t).State
		handler := netTestServer(parent) // Its user-agent cache outlives the fake clock.
		cert := httptest.NewTLSServer(http.NotFoundHandler())
		cert.Close()
		synctest.Test(t, func(t *testing.T) { testRelayNodeConflict(t, parent, handler, cert.TLS) })
	})
	other := start("other.example.com", parentRows, false)
	mid := start("mid.example.com", parentRows, true)
	leaf := start("leaf.example.com", netDeviceHeader+"\ndb,"+consoleDigest(netTestToken)+",home,240.1.0.20,1,0,5432,,,0,,,,\n", false)
	tunnel := func(parent entry, scheme, device, remote string) *TunnelHandler {
		h := &TunnelHandler{
			Config:      TunnelConfig{RemoteListen: []string{remote}, Dialer: scheme},
			LocalDialer: &net.Dialer{},
			Dialers:     map[string]string{scheme: scheme + "://" + device + ".liner:" + netTestToken + "@" + parent.name + ":" + parent.port + "?resolve=127.0.0.1"},
		}
		if err := h.Load(); err != nil {
			t.Fatal(err)
		}
		return h
	}
	link := func(parent, child entry, scheme string) func() {
		h := tunnel(parent, scheme, "nas", "relay.liner:3129")
		h.RelayHandler = &NetRelayHandler{State: child.s}
		session, stop := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() { defer close(done); h.Serve(session) }()
		shutdown := func() { stop(); <-done }
		t.Cleanup(shutdown)
		return shutdown
	}
	wait := func(parent entry, path ...string) {
		t.Helper()
		for {
			_, changed := parent.s.exportRoutes()
			got := (*parent.s.learned.Load())["db"]
			if slices.Equal(got.path, path) {
				return
			}
			select {
			case <-ctx.Done():
				t.Fatalf("%s: path %v want %v", parent.name, got.path, path)
			case <-changed:
			}
		}
	}
	db := tunnel(leaf, "https", "db", ".liner:5432")
	ln, err := db.h1tunnel(ctx, "https", db.Dialers["https"])
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	// Check the actual session transport before substituting test responses.
	client, dialer := db.advertiseClient(ctx, ln.(*TunnelListener), db.Dialers["https"])
	defer client.CloseIdleConnections()
	if _, err := client.Get("https://wrong.invalid:" + leaf.port + "/console/api/advertise"); err == nil {
		t.Fatal("advertisement accepted wrong TLS hostname")
	}
	if client.Timeout != 5*time.Second {
		t.Fatal("advertisement timeout")
	}
	client.Transport = relayNodeTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path != "/console/api/advertise" {
			t.Fatal("followed advertisement redirect")
		}
		return &http.Response{StatusCode: 307, Header: http.Header{"Location": {"/redirected"}}, Body: http.NoBody}, nil
	})
	if resp, err := client.Get("https://" + dialer.Host + "/console/api/advertise"); err != nil || resp.StatusCode != 307 {
		t.Fatal("redirect", err)
	} else {
		resp.Body.Close()
	}
	_, changed := leaf.s.exportRoutes()
	if leaf.s.services.Size() == 0 {
		select {
		case <-changed:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	stopOther := link(other, leaf, "https")
	stopMid := link(mid, leaf, "http3")
	wait(other, leaf.name)
	wait(mid, leaf.name)
	link(root, mid, "http2")
	wait(root, leaf.name, mid.name)
	connect := func(parent entry) net.Conn {
		t.Helper()
		access := HTTPDialer{Host: parent.name, Port: parent.port, Resolve: "127.0.0.1", TLS: true, Username: "desk.liner", Password: netTestToken, Dialer: &net.Dialer{}}
		conn, err := access.DialContext(ctx, "tcp", relayForwardHost)
		if err != nil {
			t.Fatal(err)
		}
		deadline, _ := ctx.Deadline()
		conn.SetDeadline(deadline)
		return conn
	}
	echo := func(parent entry) {
		t.Helper()
		done := make(chan error, 1)
		go func() {
			c, err := ln.Accept()
			if err == nil {
				defer c.Close()
				deadline, _ := ctx.Deadline()
				c.SetDeadline(deadline)
				var data []byte
				if data, err = io.ReadAll(c); err == nil {
					_, err = c.Write(data)
				}
			}
			done <- err
		}()
		c := connect(parent)
		defer c.Close()
		if _, err := io.WriteString(c, "ping"); err != nil {
			t.Fatal(err)
		}
		// The service replies only after EOF, through both yamux and raw QUIC.
		if err := c.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
			t.Fatal(err)
		}
		if data, err := io.ReadAll(c); err != nil || string(data) != "ping" {
			t.Fatal("echo", err)
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	echo(other)
	echo(root)
	leaf.s.setExport("")
	wait(other)
	wait(mid)
	wait(root)
	leaf.s.setExport("@home")
	wait(other, leaf.name)
	wait(mid, leaf.name)
	wait(root, leaf.name, mid.name)
	stopOther()
	wait(other)
	echo(root)
	// A live stream must not survive the upstream session.
	c := connect(root)
	defer c.Close()
	service, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()
	deadline, _ := ctx.Deadline()
	service.SetDeadline(deadline)
	stopMid()
	wait(mid)
	if _, err := service.Read(make([]byte, 1)); err != io.EOF {
		t.Fatal("orphan service stream", err)
	}
	wait(root)
}

// Use the isolated test roots and run both TLS endpoints on the same fake clock.
func testRelayNodeConflict(t *testing.T, parent *netState, handler http.Handler, config *tls.Config) {
	ln := &MemoryListener{Address: "127.0.0.1:443"}
	type post struct {
		Session string
		Seq     int
	}
	posts := make(chan post, 10)
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path != "/console/api/advertise" {
			handler.ServeHTTP(w, req)
			return
		}
		var in post
		if err := json.NewDecoder(req.Body).Decode(&in); err != nil {
			t.Error(err)
		}
		posts <- in
		w.WriteHeader(http.StatusConflict)
	})}
	go server.Serve(tls.NewListener(ln, config))
	defer server.Close()
	h := &TunnelHandler{
		Config:  TunnelConfig{RemoteListen: []string{"relay.liner:3129"}, Dialer: "parent"},
		Dialers: map[string]string{"parent": "https://nas.liner:" + netTestToken + "@net.example.com?resolve=127.0.0.1"},
		LocalDialer: netExitDialer(func(context.Context, string, string) (net.Conn, error) {
			a, b := net.Pipe()
			return a, ln.SendConn(b)
		}),
		RelayHandler: &NetRelayHandler{State: netTestState(t)},
	}
	if err := h.Load(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go h.Serve(ctx)
	synctest.Wait()
	first, ok := parent.relays.Load("nas")
	if !ok {
		t.Fatal("missing initial registration")
	}
	for seq := 1; seq <= 6; seq++ {
		if len(posts) != 1 || <-posts != (post{first.relaySession, seq}) {
			t.Fatalf("missing or incorrect post %d", seq)
		}
		time.Sleep(time.Second)
		synctest.Wait()
	}
	select {
	case <-first.detached:
	default:
		t.Fatal("conflicted session still registered")
	}
	second, ok := parent.relays.Load("nas")
	if !ok || second.relaySession == first.relaySession || len(posts) != 1 || <-posts != (post{second.relaySession, 1}) {
		t.Fatal("no fresh session with sequence 1")
	}
}

func TestNetRelayNodeAdvertiseDelivery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		parent := testAdvertiseConsole(t)
		statuses := make(chan int, 10)
		cfg := newNetConfig(t)
		cfg.Https[0].ServerName = []string{"child.example.com"}
		cfg.Https[0].Web[0].Console.Export = "@home"
		rows := strings.Replace(netTestRows(), "box,", "pc,", 1)
		writeNetFile(t, cfg.Https[0].Web[0].Console.DeviceTable, rows)
		child := testConsole(t, cfg)
		s := child.State
		dialer, _ := url.Parse("http3://box.liner:" + netTestToken + "@net.example.com?resolve=127.0.0.1")
		client := &http.Client{Transport: relayNodeTransport(func(req *http.Request) (*http.Response, error) {
			b, _ := io.ReadAll(req.Body)
			req.Body.Close()
			r := consoleRequest("advertise", string(b), "")
			r.Header = req.Header.Clone()
			w := serveConsole(parent, r)
			statuses <- w.Code
			return w.Result(), nil
		})}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go (&NetRelayHandler{State: s}).advertise(ctx, client, dialer, testRelaySession)
		check := func(want bool, status int) {
			t.Helper()
			synctest.Wait()
			if len(statuses) != 1 || <-statuses != status {
				t.Fatalf("expected one advertisement with status %d", status)
			}
			got, ok := (*parent.State.learned.Load())["pc"]
			if ok != want || ok && !slices.Equal(got.path, []string{s.serverName}) {
				t.Fatalf("parent path %v, want online=%v", got.path, want)
			}
		}
		check(false, 409) // The first POST beats finishHandshake.
		testOnlineRelay(t, parent.State, "box", testRelaySession)
		snap := s.snapshot.Load()
		pc := netTestOnline(t, s, snap.byAddr[snap.byName["pc"]], 22)
		time.Sleep(time.Second)
		check(true, 204)
		s.setExport("nas")
		time.Sleep(time.Second)
		check(false, 204)
		s.setExport("*")
		time.Sleep(time.Second)
		check(true, 204)
		done := make(chan struct{})
		close(done)
		s.wait(pc, done, nil, time.Minute)
		time.Sleep(time.Second)
		check(false, 204)
		pc = netTestOnline(t, s, snap.byAddr[snap.byName["pc"]], 22)
		time.Sleep(time.Second)
		check(true, 204)
		consoleAPI(t, child, "set", `{"name":"pc","ports":[]}`, 200)
		time.Sleep(time.Second)
		check(false, 204)
		s.wait(pc, done, nil, time.Minute)
	})
}

func TestNetRelayNodeAdvertiseCancel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := netTestState(t)
		dialer, _ := url.Parse("https://nas.liner:" + netTestToken + "@parent.example")
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		blocked := make(chan struct{})
		stopped := make(chan struct{})
		client := &http.Client{Transport: relayNodeTransport(func(req *http.Request) (*http.Response, error) {
			req.Body.Close()
			close(blocked)
			<-req.Context().Done()
			return nil, req.Context().Err()
		})}
		go func() {
			defer close(stopped)
			(&NetRelayHandler{State: s}).advertise(ctx, client, dialer, testRelaySession)
		}()
		<-blocked
		for range 16 {
			go func() { s.setExport("*"); s.exportRoutes(); s.setExport("") }()
		}
		cancel()
		<-stopped
	})
}
