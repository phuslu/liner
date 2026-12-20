package main

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"
)

func TestTunnelMeshPinLoad(t *testing.T) {
	for _, scheme := range []string{"wss", "http2", "quic"} {
		h := TunnelHandler{
			Config:  TunnelConfig{Dialer: "net", RemoteListen: []string{".liner:22"}},
			Dialers: map[string]string{"net": scheme + "://nas.liner@entry.invalid"},
			meshPin: new(tunMeshPin),
		}
		if err := h.Load(); !errors.Is(err, errors.ErrUnsupported) {
			t.Errorf("%s: got %v, want unsupported", scheme, err)
		}
	}
}

func TestTunnelMeshPinRedial(t *testing.T) {
	const raw = "https://nas.liner@entry.invalid?resolve=127.0.0.1"
	var got string
	h := TunnelHandler{
		Config:  TunnelConfig{Dialer: "net", RemoteListen: []string{".liner:22"}},
		Dialers: map[string]string{"net": raw},
		meshPin: new(tunMeshPin),
		LocalDialer: tunTestDialer(func(_ context.Context, network, addr string) (net.Conn, error) {
			got = network + " " + addr
			return nil, net.ErrClosed
		}),
	}
	if err := h.Load(); err != nil {
		t.Fatal(err)
	}
	check := func(want string) {
		t.Helper()
		got = ""
		if _, err := h.h1tunnel(t.Context(), "net", raw); err == nil || got != want {
			t.Fatalf("dial %q, want %q, err %v", got, want, err)
		}
	}
	check("")
	for _, addr := range []string{"127.0.0.2", "::1"} {
		ip := netip.MustParseAddr(addr)
		h.meshPin.ip.Store(&ip)
		check("tcp " + net.JoinHostPort(addr, "443"))
	}
	h.meshPin.ip.Store(nil)
	check("")
	h.netPort = 0
	check("tcp 127.0.0.1:443")
	h.netPort, h.meshPin = 22, nil
	check("tcp 127.0.0.1:443")
}

func TestTunnelMeshPinSNI(t *testing.T) {
	for _, scheme := range []string{"https", "http3"} {
		t.Run(scheme, func(t *testing.T) {
			hello := make(chan string, 1)
			config := &tls.Config{GetConfigForClient: func(info *tls.ClientHelloInfo) (*tls.Config, error) {
				select {
				case hello <- info.ServerName:
				default:
				}
				return nil, errors.New("stop after ClientHello")
			}}
			h := TunnelHandler{
				Config:      TunnelConfig{Dialer: "net", RemoteListen: []string{"exit.liner:3128"}},
				LocalDialer: &net.Dialer{},
				meshPin:     new(tunMeshPin),
			}
			var addr net.Addr
			dial := h.h1tunnel
			if scheme == "https" {
				s := httptest.NewUnstartedServer(nil)
				s.TLS = config
				s.StartTLS()
				defer s.Close()
				addr = s.Listener.Addr()
			} else {
				pc, err := net.ListenPacket("udp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				defer pc.Close()
				s := &http3.Server{TLSConfig: config}
				go s.Serve(pc)
				defer s.Close()
				addr = pc.LocalAddr()
				dial = h.h3tunnel
			}
			host, port, err := net.SplitHostPort(addr.String())
			if err != nil {
				t.Fatal(err)
			}
			raw := scheme + "://nas.liner@entry.invalid:" + port
			h.Dialers = map[string]string{"net": raw}
			if err := h.Load(); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			_, want := h.meshPin.host()
			if _, err := dial(ctx, "net", raw); want == nil || err == nil || err.Error() != want.Error() {
				t.Fatalf("unpublished pin: got %v, want %v", err, want)
			}
			ip := netip.MustParseAddr(host)
			h.meshPin.ip.Store(&ip)
			_, err = dial(ctx, "net", raw)
			select {
			case sni := <-hello:
				if sni != "entry.invalid" {
					t.Fatalf("SNI %q, want entry.invalid", sni)
				}
			default:
				t.Fatalf("no ClientHello at pinned address: %v", err)
			}
		})
	}
}
