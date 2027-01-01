package main

import (
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"testing"
)

func TestTunMeshPreview(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "preview.yaml")
	writeNetFile(t, path, "tun:\n  - enabled: false\n    mesh: true\n    forward: {dialer: net}\n    routes: ['10.201.0.0/16']\n")
	cfg, err := NewConfig(path)
	if err != nil || len(cfg.Tun) != 1 || !cfg.Tun[0].Mesh || cfg.Tun[0].Enabled == nil || *cfg.Tun[0].Enabled {
		t.Fatal("disabled mesh preview failed to load", err)
	}
	h := TunHandler{Config: cfg.Tun[0], Dialers: map[string]Dialer{"net": new(HTTPDialer)}}
	h.Config.Enabled = nil
	// A second preflight error keeps this test away from device setup even
	// if the mesh guard is removed.
	h.Config.CaptivePortalProbeURL = "invalid"
	if err := h.Load(t.Context()); !errors.Is(err, errors.ErrUnsupported) {
		t.Fatal("expected mesh rejection before normal TUN setup", err)
	}
	// A second block from an overlay must fail before startup can install a fence.
	overlay := filepath.Join(dir, "preview.d")
	if err := os.Mkdir(overlay, 0700); err != nil {
		t.Fatal(err)
	}
	for _, enabled := range []string{"", "    enabled: true\n"} {
		writeNetFile(t, filepath.Join(overlay, "active.yaml"), "tun:\n  - mesh: true\n"+enabled+"    killswitch: true\n    routes: ['0.0.0.0/0']\n")
		if _, err := NewConfig(path); !errors.Is(err, errors.ErrUnsupported) {
			t.Fatal("expected active mesh rejection during config loading", err)
		}
	}
}

func TestTunMeshRoutes(t *testing.T) {
	h := TunHandler{Dialers: map[string]Dialer{"net": new(HTTPDialer)}}
	h.Config.Mesh = true
	h.Config.Forward.Dialer = "net"
	h.Config.Routes = []string{
		"192.168.5.0/24", " 0.0.0.0/0 ", "- 172.16.0.0/16",
		"10.201.0.0/16", "-entry.example.org", "100.64.1.8/32",
	}
	original := slices.Clone(h.Config.Routes)
	if err := h.loadMeshRoutes(); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(h.Config.Routes, original) {
		t.Fatal("mesh lookup changed the original routes")
	}
	for _, ip := range []string{"10.201.0.0", "10.201.255.255", "100.64.1.8", "192.168.5.42"} {
		if !h.meshTarget(netip.MustParseAddr(ip)) {
			t.Errorf("missing mesh target %s", ip)
		}
	}
	for _, ip := range []string{"1.1.1.1", "10.202.0.0", "100.64.1.9", "172.16.0.1", "198.18.0.1", "2001:db8::1"} {
		if h.meshTarget(netip.MustParseAddr(ip)) {
			t.Errorf("unexpected mesh target %s", ip)
		}
	}
	h.Config.Routes = []string{"0.0.0.0/0"}
	if err := h.loadMeshRoutes(); err != nil || len(h.meshRoutes) != 0 {
		t.Fatalf("default only: routes=%v err=%v", h.meshRoutes, err)
	}
}

func TestTunMeshInvalidRoutes(t *testing.T) {
	for _, tc := range []struct {
		address string
		routes  []string
	}{
		{"", nil},
		{"", []string{"-192.168.0.0/16"}},
		{"", []string{""}},
		{"", []string{"invalid"}},
		{"", []string{"10.201.0.1/16"}},
		{"", []string{"10.0.0.0/8|172.16.0.0/16"}},
		{"", []string{"10.0.0.0/16 via 10.1.0.0/16"}},
		{"", []string{"::/0"}},
		{"", []string{"2001:db8::/32"}},
		{"", []string{"::ffff:10.201.0.0/112"}},
		{"", []string{"127.0.0.0/8"}},
		{"", []string{"240.1.0.0/16"}},
		{"", []string{"0.0.0.0/1"}},
		{"", []string{"128.0.0.0/1"}},
		{"", []string{"10.201.0.0/16", "10.0.0.0/8"}},
		{"", []string{"198.19.0.0/24"}},
		{"", []string{"198.16.0.0/12"}},
		{"10.201.1.1/24", []string{"10.201.0.0/16"}},
		{"invalid", []string{"10.201.0.0/16"}},
	} {
		h := TunHandler{Dialers: map[string]Dialer{"net": new(HTTPDialer)}}
		h.Config = TunConfig{Mesh: true, Address: tc.address, Routes: tc.routes}
		h.Config.Forward.Dialer = "net"
		if err := h.loadMeshRoutes(); err == nil {
			t.Errorf("accepted address %q routes %v", tc.address, tc.routes)
		}
	}
}

func TestTunMeshStaticDialer(t *testing.T) {
	h := TunHandler{Config: TunConfig{Mesh: true, Routes: []string{"10.201.0.0/16"}}}
	h.Config.Forward.Dialer = "net"
	if err := h.loadMeshRoutes(); err == nil {
		t.Fatal("accepted missing net dialer")
	}
	h.Dialers = map[string]Dialer{"net": new(HTTPDialer), "other": new(HTTPDialer)}
	for _, s := range []string{"", "direct", "other", "{{if .Request}}net{{end}}"} {
		h.Config.Forward.Dialer = s
		if err := h.loadMeshRoutes(); err == nil {
			t.Errorf("accepted forward.dialer %q", s)
		}
	}
}

func TestTunMeshPrepareDial(t *testing.T) {
	proxy := new(HTTPDialer)
	h := TunHandler{
		Config:         TunConfig{Mesh: true, Routes: []string{"10.201.0.0/16", "8.8.8.8/32", "0.0.0.0/0"}},
		Dialers:        map[string]Dialer{"net": proxy},
		domainDialers:  []tunDomainDialer{{domain: regexp.MustCompile(".*"), dialerName: "domain"}},
		processDialers: []tunProcessDialer{{name: regexp.MustCompile(".*"), dialerName: "process"}},
	}
	h.Config.Forward.Dialer = "net"
	h.Config.Forward.PreferIpv6 = true
	if err := h.loadMeshRoutes(); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"10.201.0.10:22", "10.201.0.10:53", "8.8.8.8:53", "8.8.8.8:443"} {
		addr := netip.MustParseAddrPort(target)
		req := TunRequest{
			Network: "tcp", ServerAddr: addr, Host: addr.Addr().String(), Port: addr.Port(),
			TLSClientHello: func() (*tls.ClientHelloInfo, error) {
				t.Fatalf("inspected TLS for %s", target)
				return nil, nil
			},
			ProcessInfo: func() (*ConnProcessInfo, error) {
				t.Fatalf("inspected process for %s", target)
				return nil, nil
			},
		}
		ctx, d, name, ok := h.prepareDial(&req)
		if !ok || d != proxy || name != "net" || ctx.Value(DialerPreferIPv6ContextKey) == nil {
			t.Fatalf("tcp %s: dialer=%q ok=%v", target, name, ok)
		}
		if req.ServerAddr != addr || req.dialHost != "" || req.Host != addr.Addr().String() {
			t.Fatalf("tcp %s: target rewritten", target)
		}
		req.Network = "udp"
		if _, d, name, ok := h.prepareDial(&req); ok || d != nil || name != "" {
			t.Fatalf("udp %s: dialer=%q ok=%v", target, name, ok)
		}
	}
	for _, network := range []string{"tcp", "udp"} {
		req := TunRequest{Network: network, ServerAddr: netip.MustParseAddrPort("192.168.1.1:80")}
		if _, d, name, ok := h.prepareDial(&req); !ok || name != "direct" || d != (tunLocalDialer{&h}) {
			t.Errorf("non-mesh private %s: dialer=%q ok=%v", network, name, ok)
		}
	}
	req := TunRequest{
		Network: "tcp", ServerAddr: netip.MustParseAddrPort("1.1.1.1:443"),
		TLSClientHello: func() (*tls.ClientHelloInfo, error) {
			return &tls.ClientHelloInfo{ServerName: "example.org"}, nil
		},
	}
	if _, _, name, ok := h.prepareDial(&req); !ok || name != "domain" || req.dialHost != "example.org" {
		t.Errorf("default route bypassed domain rule: dialer=%q host=%q", name, req.dialHost)
	}
}

func TestTunMeshInterfaceSubnets(t *testing.T) {
	ifis := []net.Interface{{Name: "eth0"}, {Name: "vpn0"}}
	got, err := tunMeshInterfaceSubnets(ifis, func(ifi *net.Interface) ([]net.Addr, error) {
		if ifi.Name == "vpn0" {
			return []net.Addr{&net.IPNet{IP: net.ParseIP("10.0.0.9"), Mask: net.CIDRMask(32, 32)}}, nil
		}
		return []net.Addr{
			&net.IPNet{IP: net.ParseIP("192.168.12.5"), Mask: net.CIDRMask(24, 32)},
			&net.IPNet{IP: net.ParseIP("2001:db8::1"), Mask: net.CIDRMask(64, 128)},
		}, nil
	})
	want := []tunMeshSubnet{{prefix: netip.MustParsePrefix("192.168.12.0/24"), name: "eth0", ip: netip.MustParseAddr("192.168.12.5")}, {prefix: netip.MustParsePrefix("10.0.0.9/32"), name: "vpn0", ip: netip.MustParseAddr("10.0.0.9")}}
	if err != nil || !slices.Equal(got, want) {
		t.Fatal(got, err)
	}
	if _, err := tunMeshInterfaceSubnets(ifis, func(*net.Interface) ([]net.Addr, error) { return nil, os.ErrPermission }); !errors.Is(err, os.ErrPermission) {
		t.Fatal(err)
	}
}
