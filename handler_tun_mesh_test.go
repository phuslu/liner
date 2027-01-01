package main

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"testing"
)

func TestTunMeshDeviceName(t *testing.T) {
	want := "tun%d"
	if runtime.GOOS == "darwin" {
		want = "utun"
	}
	for _, mesh := range []bool{false, true} {
		cfg := TunConfig{Mesh: mesh}
		if got := cfg.deviceName(); got != want {
			t.Errorf("mesh=%t: default device name = %q, want %q", mesh, got, want)
		}
		cfg.Name = "utun53"
		if got := cfg.deviceName(); got != cfg.Name {
			t.Errorf("mesh=%t: device name = %q, want %q", mesh, got, cfg.Name)
		}
	}
}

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
	// A supported platform must reach the snapshot, never device setup.
	supported := runtime.GOOS == "linux" || runtime.GOOS == "darwin"
	stop := errors.New("stop at snapshot")
	h.meshPin = new(tunMeshPin)
	h.meshSnapshot = func() ([]tunMeshSubnet, error) { return nil, stop }
	h.Config.CaptivePortalProbeURL = "invalid"
	want := errTunMeshUnsupported
	if supported {
		want = stop
	}
	if err := h.Load(t.Context()); !errors.Is(err, want) {
		t.Errorf("mesh load: got %v, want %v", err, want)
	}
	// Check active overlays before startup can install a fence.
	overlay := filepath.Join(dir, "preview.d")
	if err := os.Mkdir(overlay, 0700); err != nil {
		t.Fatal(err)
	}
	for _, enabled := range []string{"", "    enabled: true\n"} {
		writeNetFile(t, filepath.Join(overlay, "active.yaml"), "tun:\n  - mesh: true\n"+enabled+"    killswitch: true\n    routes: ['0.0.0.0/0']\n")
		if cfg, err := NewConfig(path); supported {
			if err != nil || len(cfg.Tun) != 2 || !cfg.Tun[1].Mesh {
				t.Errorf("active mesh overlay rejected or missing: %v", err)
			}
		} else if !errors.Is(err, errTunMeshUnsupported) {
			t.Errorf("active mesh overlay: got %v, want unsupported", err)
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
		{"198.18.0.1/32", []string{"10.201.0.0/16"}},
		{"198.18.0.3/30", []string{"10.201.0.0/16"}},
		{"198.18.0.2/30", []string{"10.201.0.0/16"}},
		{"198.19.255.254/15", []string{"10.201.0.0/16"}},
		{"255.255.255.255/24", []string{"10.201.0.0/16"}},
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

func TestTunMeshDNSRoute(t *testing.T) {
	lan := netip.MustParsePrefix("10.201.0.0/16")
	for address, peer := range map[string]string{"": "198.18.0.2/32", "192.0.2.1/30": "192.0.2.2/32", "198.18.0.255/15": "198.18.1.0/32"} {
		h := TunHandler{meshPin: new(tunMeshPin), meshEntry: &url.URL{Host: "entry.invalid"}, Dialers: map[string]Dialer{"net": new(HTTPDialer)}}
		h.Config = TunConfig{Address: address, Routes: []string{lan.String()}}
		h.Config.Forward.Dialer = "net"
		if err := h.loadMeshRoutes(); err != nil {
			t.Fatal(err)
		}
		dns := netip.MustParsePrefix(peer)
		h.routes = h.withMeshDNSRoute([]netip.Prefix{lan})
		if !slices.Equal(h.routes, []netip.Prefix{lan, dns}) || !slices.Equal(h.withMeshDNSRoute(h.meshRoutes), h.routes) {
			t.Fatalf("wrong capture for %q: %v", address, h.routes)
		}
		if h.meshTarget(dns.Addr()) || !h.interceptTunDNS(53, dns.Addr()) || !slices.Equal(h.meshRoutes, []netip.Prefix{lan}) {
			t.Fatal("DNS peer classified as mesh traffic")
		}
		h.meshSnapshot = func() ([]tunMeshSubnet, error) { return []tunMeshSubnet{{prefix: dns}}, nil }
		if conflicts, err := h.meshConflicts(); err != nil || len(conflicts) != 0 {
			t.Fatalf("DNS route caused a conflict: %v %v", conflicts, err)
		}
	}
	var plain TunHandler
	if len(plain.withMeshDNSRoute(nil)) != 0 {
		t.Fatal("ordinary TUN added DNS route")
	}
	if err := plain.installMeshDNS(t.Context(), func(string, netip.Addr) (func() error, error) {
		t.Fatal("ordinary TUN installed mesh DNS")
		return nil, nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestTunMeshDNSUnload(t *testing.T) {
	for _, mode := range []string{"success", "install failure", "canceled", "retry DNS", "retry bypass"} {
		t.Run(mode, func(t *testing.T) {
			var calls []string
			failed, busy := errors.New("install failed"), errors.New("busy")
			dev := &tunTestDevice{closed: make(chan struct{})}
			h := TunHandler{name: "test0", address: netip.MustParsePrefix("192.0.2.5/24"), meshPin: new(tunMeshPin), device: dev}
			h.ctx, h.cancel = context.WithCancel(t.Context())
			remove := func(what string) func() error {
				return func() error {
					calls = append(calls, what)
					if mode == "retry "+what && len(calls) < 4 {
						return busy
					}
					return nil
				}
			}
			h.meshCleanup = remove("bypass")
			h.meshHosts = map[netip.Addr]func() error{netip.MustParseAddr("192.0.2.7"): remove("host")}
			h.cleanup = func() { calls = append(calls, "routes") }
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			err := h.installMeshDNS(ctx, func(name string, ip netip.Addr) (func() error, error) {
				if name != h.name || ip.String() != "192.0.2.6" {
					t.Fatalf("unexpected install: %s %v", name, ip)
				}
				switch mode {
				case "install failure":
					return remove("DNS"), failed
				case "canceled":
					cancel()
				}
				return remove("DNS"), nil
			})
			want := []string{"DNS", "bypass", "host", "routes"}
			switch mode {
			case "install failure":
				if !errors.Is(err, failed) {
					t.Fatal(err)
				}
			case "canceled":
				if !errors.Is(err, context.Canceled) {
					t.Fatal(err)
				}
			default:
				if err != nil || len(calls) != 0 {
					t.Fatal(err, calls)
				}
				err = h.Unload()
				if mode == "success" && err != nil || mode != "success" && !errors.Is(err, busy) {
					t.Fatal(err)
				}
			}
			if !slices.Equal(calls, want) || h.ctx.Err() == nil {
				t.Fatal("rollback order", calls)
			}
			select {
			case <-dev.closed:
			default:
				t.Fatal("device not closed")
			}
			if mode == "retry DNS" {
				want = append(want, "DNS")
			}
			if mode == "retry bypass" {
				want = append(want, "bypass")
			}
			for range 2 {
				if err := h.Unload(); err != nil || !slices.Equal(calls, want) {
					t.Fatal("retry", err, calls)
				}
			}
		})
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
