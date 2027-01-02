package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/pprof"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/phuslu/log"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

func TestHTTPDialerMeshPin(t *testing.T) {
	const host, resolve = "entry.example", "192.0.2.1"
	var got string
	d := &HTTPDialer{
		Host: host, Resolve: resolve, Port: "8443", TLS: true,
		Dialer: tunTestDialer(func(_ context.Context, _, addr string) (net.Conn, error) {
			got = addr
			return nil, net.ErrClosed
		}),
	}
	check := func(want string) {
		t.Helper()
		got = ""
		_, err := d.DialContext(t.Context(), "tcp", "target.example:22")
		if err == nil || got != want || errors.Is(err, net.ErrClosed) != (want != "") {
			t.Fatalf("underlay = %q, want %q, err = %v", got, want, err)
		}
		if d.Host != host || d.Resolve != resolve || d.tlsConfig.ServerName != host || d.tlsConfig.InsecureSkipVerify {
			t.Fatal("proxy identity changed")
		}
	}
	check("192.0.2.1:8443")
	d.meshPin = new(tunMeshPin)
	check("")
	ip := netip.MustParseAddr("192.0.2.2")
	d.meshPin.ip.Store(&ip)
	check("192.0.2.2:8443")
	ip6 := netip.MustParseAddr("2001:db8::1")
	d.meshPin.ip.Store(&ip6)
	check("[2001:db8::1]:8443")
	d.meshPin.ip.Store(nil)
	check("")
}

func TestHTTPDialerMeshPinMemory(t *testing.T) {
	const address = "240.0.0.1:443"
	ctx := MemoryDialersWith(t.Context(), &MemoryDialers{
		Fallback: func(key string) (*MemoryDialer, bool) {
			if key != address {
				t.Fatalf("memory lookup = %q, want %q", key, address)
			}
			return &MemoryDialer{Address: key}, true
		},
	})
	d := &HTTPDialer{Host: "entry.example", Resolve: "240.0.0.1", TLS: true, meshPin: new(tunMeshPin)}
	ip := netip.MustParseAddr("192.0.2.2")
	d.meshPin.ip.Store(&ip)
	if _, err := d.DialContext(ctx, "tcp", "240.0.0.2:22"); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("expected closed memory session, got %v", err)
	}
}

func TestHTTP3DialerMeshPin(t *testing.T) {
	const host = "entry.example"
	pin := new(tunMeshPin)
	first := netip.MustParseAddr("127.0.0.1")
	second := first
	cert := httptest.NewTLSServer(http.NotFoundHandler())
	cert.Close()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	server := &http3.Server{
		EnableDatagrams: true,
		TLSConfig: &tls.Config{
			GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
				if hello.ServerName != host {
					return nil, errors.New("wrong mesh SNI")
				}
				// Both racing QUIC dials belong to the first generation.
				pin.ip.CompareAndSwap(&first, &second)
				return &cert.TLS.Certificates[0], nil
			},
		},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Host == "withdraw.example:22" {
				pin.ip.Store(nil)
			}
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
			var b [1]byte
			for {
				if _, err := io.ReadFull(r.Body, b[:]); err != nil {
					return
				}
				if _, err := w.Write(b[:]); err != nil {
					return
				}
				w.(http.Flusher).Flush()
			}
		}),
	}
	go server.Serve(pc)
	t.Cleanup(func() { server.Close() })

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	_, port, _ := net.SplitHostPort(pc.LocalAddr().String())
	d := &HTTP3Dialer{Host: host, Resolve: "::1", Port: port, Insecure: true, meshPin: pin}
	checkHTTP3Goroutines(t)
	t.Cleanup(d.CloseIdleConnections)
	reject := func(network, target string) {
		t.Helper()
		conn, err := d.DialContext(ctx, network, target)
		if err == nil {
			conn.Close()
			t.Fatal("accepted stale or missing mesh pin")
		}
		if ctx.Err() != nil || d.conn.Load() != nil {
			t.Fatalf("failed to invalidate mesh connection: %v", err)
		}
	}
	reject("tcp", "target.example:22")
	pin.ip.Store(&first)
	reject("tcp", "target.example:22")
	if pin.ip.Load() != &second {
		t.Fatal("pin did not change during QUIC handshake")
	}
	dial := func(network string) net.Conn {
		t.Helper()
		conn, err := d.DialContext(ctx, network, "target.example:22")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		deadline, _ := ctx.Deadline()
		conn.SetDeadline(deadline)
		return conn
	}
	old := dial("tcp")
	q := old.(*http3Stream).QuicConn()
	oldPort := q.LocalAddr().(*net.UDPAddr).Port
	udp := dial("udp")
	if udp.(*http3Datagram).QuicConn() != q {
		t.Fatal("same generation did not reuse QUIC connection")
	}
	// CloseIdleConnections loaded this generation before the rebind evicted it.
	retired := d.conn.Load()
	third := second
	pin.ip.Store(&third)
	current := dial("tcp")
	if current.(*http3Stream).QuicConn() == q || d.Host != host || d.Resolve != "::1" {
		t.Fatal("same-IP rebind reused a connection or changed proxy identity")
	}
	d.closeHTTP3ClientConn(retired)
	if retired.refs.Load() != 2 || d.conn.Load() != current.(*http3Stream).client {
		t.Fatal("stale close dropped a stream reference or evicted the replacement")
	}
	udp.Close()
	udp.Close()
	echo := func(conn net.Conn) {
		t.Helper()
		if _, err := conn.Write([]byte{42}); err != nil {
			t.Fatal(err)
		}
		var b [1]byte
		if _, err := io.ReadFull(conn, b[:]); err != nil || b[0] != 42 {
			t.Fatalf("active stream lost after rebind: %v", err)
		}
	}
	echo(old)
	old.Close()
	select {
	case <-q.Context().Done():
	case <-ctx.Done():
		t.Fatal("retired QUIC connection still alive after last stream closed")
	}
	checkHTTP3UDPReleased(t, oldPort)
	reject("tcp", "withdraw.example:22")
	if pin.ip.Load() != nil {
		t.Fatal("pin did not change during CONNECT")
	}
	reject("udp", "target.example:22")
	echo(current)
	fourth := third
	pin.ip.Store(&fourth)
	active := dial("tcp")
	pin.ip.Store(nil)
	reject("udp", "target.example:22")
	echo(active)
	fifth := fourth
	pin.ip.Store(&fifth)
	last := dial("tcp")
	d.CloseIdleConnections()
	echo(last)
	for _, conn := range []net.Conn{current, active, last} {
		port := conn.LocalAddr().(*net.UDPAddr).Port
		conn.Close()
		checkHTTP3UDPReleased(t, port)
	}
}

// Label only the client and its descendants, not unrelated background goroutines.
func checkHTTP3Goroutines(t *testing.T) {
	t.Helper()
	pprof.SetGoroutineLabels(pprof.WithLabels(t.Context(), pprof.Labels("http3Dial", t.Name())))
	t.Cleanup(func() {
		pprof.SetGoroutineLabels(t.Context())
		deadline := time.Now().Add(3 * time.Second)
		for {
			var stacks strings.Builder
			if err := pprof.Lookup("goroutine").WriteTo(&stacks, 1); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(stacks.String(), `"http3Dial":"`+t.Name()+`"`) {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("HTTP/3 goroutines still running:\n%s", stacks.String())
			}
			time.Sleep(10 * time.Millisecond)
		}
	})
}

func checkHTTP3UDPReleased(t *testing.T, port int) {
	t.Helper()
	// Test just the socket's native family. On macOS a dual-stack ephemeral
	// port can overlap an unrelated IPv4 bind that blocks a dual-stack rebind.
	probe, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero})
	if err != nil {
		t.Fatal(err)
	}
	addr := *probe.LocalAddr().(*net.UDPAddr)
	probe.Close()
	network := "udp4"
	if addr.IP.To4() == nil {
		network = "udp6"
	}
	addr.Port = port
	deadline := time.Now().Add(3 * time.Second)
	for {
		pc, err := net.ListenUDP(network, &addr)
		if err == nil {
			pc.Close()
			return
		}
		if time.Now().After(deadline) {
			t.Fatal(err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestHTTP3DialCancel(t *testing.T) {
	for _, tc := range []struct {
		name     string
		username string
		netPort  uint16
		attempts int
		cidLen   byte
	}{
		{"dialer", "user", 0, 2, 0},
		{"mesh-dialer", "desk.liner", 0, 2, 4},
		{"tunnel", "", 0, 4, 0},
		{"mesh-tunnel", "", 22, 4, 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer pc.Close()
			checkHTTP3Goroutines(t)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			deadline, _ := ctx.Deadline()
			pc.SetReadDeadline(deadline)
			h := &TunnelHandler{netPort: tc.netPort}
			done := make(chan error, 1)
			go func() {
				if tc.username != "" {
					host, port, _ := net.SplitHostPort(pc.LocalAddr().String())
					d := &HTTP3Dialer{Host: host, Port: port, Username: tc.username}
					_, err := d.dialClientConn(ctx)
					done <- err
				} else {
					_, err := h.h3tunnel(ctx, "test", "http3://user@"+pc.LocalAddr().String())
					done <- err
				}
			}()
			ports := make(map[int]bool)
			for len(ports) < tc.attempts {
				var b [2048]byte
				n, addr, err := pc.ReadFromUDP(b[:])
				if err != nil {
					t.Fatal(err)
				}
				// Initial: flags, version, destination CID length and bytes, source CID length.
				if ports[addr.Port] {
					continue
				}
				if n < 7+int(b[5]) || b[0]&0xf0 != 0xc0 || string(b[1:5]) != "\x00\x00\x00\x01" {
					t.Fatalf("expected QUIC v1 Initial from %v", addr)
				}
				if got := b[6+int(b[5])]; got != tc.cidLen {
					t.Errorf("source CID length from %v: got %d, want %d", addr, got, tc.cidLen)
				}
				ports[addr.Port] = true
			}
			cancel()
			// Mesh tunnels redact the underlying cancellation error.
			want := h.netSetupError("QUIC dial", pc.LocalAddr().String(), context.Canceled)
			if err := <-done; !errors.Is(err, context.Canceled) && (tc.netPort == 0 || err == nil || err.Error() != want.Error()) {
				t.Fatalf("dial: %v", err)
			}
			for port := range ports {
				checkHTTP3UDPReleased(t, port)
			}
		})
	}
}

// The tunnel can cancel a dial before the server sees its Initial. The client
// records its local port before checking cancellation. Read after all dials exit.
func checkHTTP3TunnelPorts(t *testing.T, attempts int) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("QLOGDIR", dir)
	t.Cleanup(func() {
		files, err := filepath.Glob(filepath.Join(dir, "*_client.sqlog"))
		if err != nil || len(files) != attempts {
			t.Fatalf("got %d client traces, want %d: %v", len(files), attempts, err)
		}
		for _, file := range files {
			data, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			var port int
			for record := range bytes.SplitSeq(data, []byte{0x1e}) {
				if !bytes.Contains(record, []byte(`"quic:connection_started"`)) {
					continue
				}
				var event struct {
					Data struct {
						Local map[string]struct{ Port int }
					}
				}
				if err := json.Unmarshal(record, &event); err != nil {
					t.Fatal(err)
				}
				for _, addr := range event.Data.Local {
					if addr.Port != 0 {
						port = addr.Port
						break
					}
				}
				if port != 0 {
					break
				}
			}
			if port == 0 {
				t.Fatalf("missing local port in %s", file)
			}
			checkHTTP3UDPReleased(t, port)
		}
	})
}

func TestHTTP3TransportLifetime(t *testing.T) {
	cert := httptest.NewTLSServer(http.NotFoundHandler())
	cert.Close()
	for name, attempts := range map[string]int{"dialer": 2, "tunnel": 4} {
		modes := []string{"close", "peer", "handshake", "late"}
		if name == "tunnel" {
			modes = append(modes, "cancelPending", "rejected")
		} else {
			modes = append(modes, "forgotten")
		}
		for _, mode := range modes {
			t.Run(name+"/"+mode, func(t *testing.T) {
				// Isolate the synchronous log barrier from other users of the global logger.
				if name == "tunnel" && mode == "late" && os.Getenv("LINER_TEST_LATE_TUNNEL") != "1" {
					ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
					defer cancel()
					cmd := exec.CommandContext(ctx, os.Args[0], "-test.v", "-test.run=^TestHTTP3TransportLifetime$/^tunnel$/^late$")
					cmd.Env = append(os.Environ(), "LINER_TEST_LATE_TUNNEL=1", "GORACE="+os.Getenv("GORACE")+" atexit_sleep_ms=0")
					if out, err := cmd.CombinedOutput(); err != nil || !bytes.Contains(out, []byte("--- PASS: TestHTTP3TransportLifetime/tunnel/late (")) {
						t.Fatalf("late tunnel dial: %v\n%s", err, out)
					}
					return
				}
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				pc, err := net.ListenPacket("udp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				defer pc.Close()
				ports := make(chan int, attempts)
				peers := make(chan *quic.Conn, attempts)
				resume := make(chan struct{})
				var first atomic.Bool
				if name == "tunnel" {
					checkHTTP3TunnelPorts(t, attempts)
					if mode == "late" {
						// Hold the first success after the cancellation select but before
						// sending its result. Only the timeout drain can receive it.
						log.DefaultLogger.Writer = log.WriterFunc(func(e *log.Entry) (int, error) {
							var b bytes.Buffer
							n, err := (log.IOWriter{Writer: &b}).WriteEntry(e)
							if bytes.Contains(b.Bytes(), []byte(`"dial quic conn ok"`)) && first.CompareAndSwap(false, true) {
								select {
								case <-resume:
								case <-ctx.Done():
								}
							}
							return n, err
						})
					}
				}
				server := &http3.Server{
					TLSConfig: &tls.Config{GetCertificate: func(info *tls.ClientHelloInfo) (*tls.Certificate, error) {
						if info.ServerName != "entry.example" {
							t.Errorf("unexpected SNI: %q", info.ServerName)
						}
						if name == "dialer" {
							ports <- info.Conn.RemoteAddr().(*net.UDPAddr).Port
						}
						if mode == "handshake" {
							return nil, errors.New("reject handshake")
						}
						if (mode == "cancelPending" || name == "dialer" && mode == "late") && !first.CompareAndSwap(false, true) {
							select {
							case <-resume:
							case <-ctx.Done():
								return nil, ctx.Err()
							}
						}
						return &cert.TLS.Certificates[0], nil
					}},
					ConnContext: func(ctx context.Context, c *quic.Conn) context.Context {
						peers <- c
						return ctx
					},
					Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						if mode == "rejected" {
							w.WriteHeader(http.StatusForbidden)
							return
						}
						w.WriteHeader(http.StatusOK)
						w.(http.Flusher).Flush()
						<-r.Context().Done()
					}),
				}
				go server.Serve(pc)
				defer server.Close()
				checkHTTP3Goroutines(t)
				_, port, _ := net.SplitHostPort(pc.LocalAddr().String())
				var tr *quic.Transport
				var conn *quic.Conn
				var closeClient func()
				if name == "dialer" {
					d := &HTTP3Dialer{Host: "entry.example", Resolve: "127.0.0.1", Port: port, Insecure: true}
					var c *http3ClientConn
					c, err = d.dialClientConn(ctx)
					if err == nil {
						conn, tr, closeClient = c.conn, c.transport, d.CloseIdleConnections
						if mode == "forgotten" {
							// Pause CloseIdleConnections after Load. A stream error wins
							// the CAS and a redial replaces the still-live connection.
							old := d.conn.Load()
							d.forgetHTTP3ClientConn(old)
							if d.conn.Load() != nil || old.conn.Context().Err() != nil {
								t.Fatal("forget must only evict a live unpinned connection")
							}
							next := new(http3ClientConn)
							d.conn.Store(next)
							defer old.conn.CloseWithError(0, "")
							closeClient = func() {
								d.closeHTTP3ClientConn(old)
								if d.conn.Load() != next || old.conn.Context().Err() == nil {
									t.Fatal("stale close must close only the old unpinned connection")
								}
							}
						}
					}
				} else {
					h := TunnelHandler{Config: TunnelConfig{RemoteListen: []string{"127.0.0.1:22"}}}
					var ln net.Listener
					for attempt := 1; ; attempt++ {
						ln, err = h.h3tunnel(ctx, "test", "http3://user@entry.example:"+port+"?resolve=127.0.0.1&insecure=true")
						// macOS can give one dual-stack racer an IPv4 port
						// already bound on loopback. Retry on fresh sockets only
						// for the all-handshakes-rejected case, checking every batch.
						if mode != "handshake" || ctx.Err() != context.DeadlineExceeded || err == nil || attempt == 3 {
							break
						}
						cancel()
						checkHTTP3TunnelPorts(t, attempts)
						ctx, cancel = context.WithTimeout(t.Context(), 5*time.Second)
						defer cancel()
					}
					if err == nil {
						l := ln.(*TunnelListener).Listener.(*QuicTunnelListener)
						conn, tr, closeClient = l.conn, l.transport, func() { ln.Close() }
					}
				}
				close(resume)
				if mode == "late" && !first.Load() {
					t.Fatal("late dial barrier was not reached")
				}
				if closeClient != nil && mode != "forgotten" {
					defer closeClient()
				}
				if (err != nil) != (mode == "handshake" || mode == "rejected") || ctx.Err() != nil {
					t.Fatalf("unexpected dial result: %v", err)
				}
				winner := 0
				if conn != nil {
					winner = conn.LocalAddr().(*net.UDPAddr).Port
					if tr == nil || tr.Conn.LocalAddr().(*net.UDPAddr).Port != winner {
						t.Fatal("wrong transport for winning connection")
					}
				}
				if name == "dialer" {
					for range attempts {
						select {
						case port := <-ports:
							if port != winner {
								checkHTTP3UDPReleased(t, port)
							}
						case <-ctx.Done():
							t.Fatal("missing racing dial")
						}
					}
				}
				if conn == nil {
					return
				}
				var peer *quic.Conn
				for peer == nil || peer.RemoteAddr().(*net.UDPAddr).Port != winner {
					select {
					case peer = <-peers:
					case <-ctx.Done():
						t.Fatal("missing winning peer")
					}
				}
				if mode == "peer" {
					peer.CloseWithError(0, "")
				} else {
					closeClient()
					select {
					case <-peer.Context().Done():
						e, ok := errors.AsType[*quic.ApplicationError](context.Cause(peer.Context()))
						if !ok || !e.Remote || e.ErrorCode != 0 {
							t.Fatalf("missing CONNECTION_CLOSE: %v", context.Cause(peer.Context()))
						}
					case <-ctx.Done():
						t.Fatal("peer did not receive CONNECTION_CLOSE")
					}
				}
				checkHTTP3UDPReleased(t, winner)
			})
		}
	}
}
