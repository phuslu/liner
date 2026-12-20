package main

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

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
	udp := dial("udp")
	if udp.(*http3Datagram).QuicConn() != q {
		t.Fatal("same generation did not reuse QUIC connection")
	}
	third := second
	pin.ip.Store(&third)
	current := dial("tcp")
	if current.(*http3Stream).QuicConn() == q || d.Host != host || d.Resolve != "::1" {
		t.Fatal("same-IP rebind reused a connection or changed proxy identity")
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
}
