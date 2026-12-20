package main

import (
	"context"
	"errors"
	"maps"
	"net"
	"net/netip"
	"net/url"
	"testing"
	"time"

	"github.com/phuslu/fastdns"
	"github.com/phuslu/lru"
)

func TestTunMeshEntry(t *testing.T) {
	for _, tc := range []struct {
		host                 string
		full, bypass, reject bool
	}{
		{"192.0.2.6", false, false, false},
		{"192.0.2.6", true, true, false},
		{"10.201.0.8", false, true, false},
		{"10.201.0.8", true, true, false},
		{"192.0.2.7", true, false, true},
		{"192.0.2.8", true, false, true},
		{"198.18.1.2", false, false, true},
		{"240.1.1.3", true, false, true},
		{"127.0.0.1", false, false, true},
		{"::1", true, false, true},
		{"entry.invalid", true, false, true},
	} {
		h := TunHandler{name: "tun-test", meshPin: new(tunMeshPin), meshEntry: &url.URL{Host: net.JoinHostPort(tc.host, "443")},
			Dialers: map[string]Dialer{"net": new(HTTPDialer)}, bypass: []netip.Prefix{netip.MustParsePrefix("192.0.2.7/32")}}
		h.Config.Forward.Dialer = "net"
		h.Config.Routes = []string{"10.201.0.0/16", "192.0.2.8/32"}
		if tc.full {
			h.Config.Routes = append(h.Config.Routes, " 0.0.0.0/0 ")
		}
		if err := h.loadMeshRoutes(); err != nil {
			t.Fatal(err)
		}
		var installed, bound bool
		install := func(name string, ip netip.Addr) (func() error, error) {
			if name != h.name || ip.String() != tc.host || installed || h.meshPin.ip.Load() != nil {
				t.Fatal("bad bypass installation", ip)
			}
			installed = true
			return func() error {
				if h.meshPin.ip.Load() != nil || !installed {
					t.Fatal("cleanup while published or already removed")
				}
				installed = false
				return nil
			}, nil
		}
		bind := func(addr string) (netip.Addr, string, error) {
			if addr != tc.host || installed != tc.bypass || h.meshPin.ip.Load() != nil {
				t.Fatal("bad bind order", addr)
			}
			bound = true
			return netip.MustParseAddr("192.0.2.10"), "en-test", nil
		}
		_, _, err := h.pinMeshEntry(t.Context(), install, bind)
		first := h.meshPin.ip.Load()
		if tc.reject {
			if err == nil || installed || bound || first != nil {
				t.Fatal("accepted invalid entry", tc.host)
			}
			continue
		}
		if err != nil || !bound || first == nil || first.String() != tc.host || h.egressAddr != *first {
			t.Fatal(tc.host, err)
		}
		if err := h.unpinMeshEntry(); err != nil || installed {
			t.Fatal(err)
		}
		if _, _, err := h.pinMeshEntry(t.Context(), install, bind); err != nil || h.meshPin.ip.Load() == first {
			t.Fatal("generation reused", err)
		}
		if err := h.Unload(); err != nil || installed || h.meshPin.ip.Load() != nil {
			t.Fatal("unload", err)
		}
	}
}

func TestTunMeshEntryRollback(t *testing.T) {
	h := TunHandler{meshPin: new(tunMeshPin), meshDefault: true, meshEntry: &url.URL{Host: "192.0.2.6:443"}}
	fail := errors.New("bind failed")
	conflict := errors.New("already exists")
	busy := errors.New("busy")
	var installs, removes int
	install := func(string, netip.Addr) (func() error, error) {
		installs++
		if installs == 1 {
			return nil, conflict
		}
		return func() error {
			removes++
			if removes == 1 {
				return busy
			}
			return nil
		}, nil
	}
	bind := func(string) (netip.Addr, string, error) { return netip.Addr{}, "", fail }
	if _, _, err := h.pinMeshEntry(t.Context(), install, bind); !errors.Is(err, conflict) || removes != 0 {
		t.Fatal(err)
	}
	if _, _, err := h.pinMeshEntry(t.Context(), install, bind); !errors.Is(err, fail) || !errors.Is(err, busy) || h.meshPin.ip.Load() != nil {
		t.Fatal(err)
	}
	if _, _, err := h.pinMeshEntry(t.Context(), install, bind); err == nil || installs != 2 {
		t.Fatal("lost pending cleanup")
	}
	if err := h.unpinMeshEntry(); err != nil || removes != 2 {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	_, _, err := h.pinMeshEntry(ctx, install, func(string) (netip.Addr, string, error) {
		cancel()
		return netip.MustParseAddr("192.0.2.10"), "en-test", nil
	})
	if !errors.Is(err, context.Canceled) || removes != 3 || h.meshPin.ip.Load() != nil {
		t.Fatal("cancelled pin", err)
	}
}

func TestTunMeshEntryResolve(t *testing.T) {
	if godebugnetdns {
		t.Skip("requires configured DNS client")
	}
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	go func() {
		var buf [512]byte
		for last := byte(10); ; last++ {
			n, peer, err := pc.ReadFrom(buf[:])
			if err != nil || n < 12 {
				return
			}
			buf[2], buf[3], buf[7] = 0x81, 0x80, 1
			reply := append(buf[:n], 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, last)
			if _, err := pc.WriteTo(reply, peer); err != nil {
				return
			}
		}
	}()
	r := &DnsResolver{Client: &fastdns.Client{Addr: pc.LocalAddr().String(), Timeout: time.Second}, Cache: lru.NewTTLCache[DnsResolverCacheKey, []netip.Addr](10)}
	r.Cache.Set(DnsResolverCacheKey{r.Client.Addr, "entry.invalid"}, []netip.Addr{netip.MustParseAddr("192.0.2.99")}, time.Minute)
	h := TunHandler{meshPin: new(tunMeshPin), meshDefault: true, meshEntry: &url.URL{Host: "entry.invalid:443"}, DnsResolver: r}
	for _, want := range []string{"192.0.2.10", "192.0.2.11"} {
		var installed netip.Addr
		_, _, err := h.pinMeshEntry(t.Context(), func(_ string, ip netip.Addr) (func() error, error) {
			installed = ip
			return func() error { return nil }, nil
		}, func(addr string) (netip.Addr, string, error) {
			if addr != want {
				t.Fatal("wrong bind", addr)
			}
			return netip.MustParseAddr("192.0.2.1"), "en-test", nil
		})
		if err != nil || installed.String() != want || *h.meshPin.ip.Load() != installed {
			t.Fatal("wrong entry", installed, err)
		}
		if err := h.unpinMeshEntry(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestTunMeshHostBypasses(t *testing.T) {
	entry := netip.MustParseAddr("192.0.2.10")
	other := netip.MustParseAddr("192.0.2.11")
	subnet := netip.MustParsePrefix("10.0.0.0/24")
	prefixes := []netip.Prefix{netip.PrefixFrom(entry, 32), subnet, netip.PrefixFrom(other, 32)}
	h := TunHandler{meshEntry: &url.URL{Host: entry.String()}, meshDefault: true, bypass: prefixes}
	got, err := h.meshHostBypasses(prefixes, nil)
	if err != nil || len(got) != len(prefixes) {
		t.Fatal("changed ordinary bypasses", err)
	}
	h.meshPin = new(tunMeshPin)
	conflict := errors.New("existing route")
	busy := errors.New("busy")
	var installs, removes int
	install := func(_ string, ip netip.Addr) (func() error, error) {
		if ip == other {
			return nil, conflict
		}
		installs++
		return func() error {
			removes++
			if h.meshPin.ip.Load() != nil {
				t.Fatal("removed before withdrawal")
			}
			if removes == 1 {
				return busy
			}
			return nil
		}, nil
	}
	if rest, err := h.meshHostBypasses(prefixes, install); !errors.Is(err, conflict) || len(rest) != 0 {
		t.Fatal("conflict fell through", rest, err)
	}
	h.bypass = prefixes[:2]
	rest, err := h.meshHostBypasses(h.bypass, install)
	if err != nil || len(rest) != 1 || rest[0] != subnet {
		t.Fatal("host sent to legacy installer", rest, err)
	}
	_, _, err = h.pinMeshEntry(t.Context(), install, func(string) (netip.Addr, string, error) { return netip.MustParseAddr("192.0.2.1"), "en-test", nil })
	if err != nil || installs != 1 || h.meshPin.ip.Load() == nil {
		t.Fatal("shared entry installed twice", err)
	}
	if err := h.Unload(); !errors.Is(err, busy) {
		t.Fatal("lost cleanup error", err)
	}
	for range 2 {
		if err := h.Unload(); err != nil {
			t.Fatal(err)
		}
	}
	if removes != 2 || len(h.meshHosts) != 0 {
		t.Fatal("cleanup retry", removes)
	}
}

func TestTunMeshLateHostBypass(t *testing.T) {
	entry := netip.MustParseAddr("192.0.2.10")
	h := TunHandler{meshPin: new(tunMeshPin), meshDefault: true, meshEntry: &url.URL{Host: entry.String()}}
	var installs, removes int
	install := func(_ string, ip netip.Addr) (func() error, error) {
		installs++
		return func() error { removes++; return nil }, nil
	}
	bind := func(string) (netip.Addr, string, error) {
		return netip.MustParseAddr("192.0.2.20"), "en-test", nil
	}
	if _, _, err := h.pinMeshEntry(t.Context(), install, bind); err != nil {
		t.Fatal(err)
	}
	h.bypass = []netip.Prefix{netip.PrefixFrom(entry, 32)}
	for round := 1; round <= 2; round++ {
		rest, err := h.meshHostBypasses(h.bypass, install)
		if err != nil || len(rest) != 0 {
			t.Fatal(rest, err)
		}
		if round == 2 {
			if _, _, err := h.pinMeshEntry(t.Context(), install, bind); err != nil {
				t.Fatal(err)
			}
		}
		if err := h.clearMeshBypasses(); err != nil || installs != round || removes != round {
			t.Fatal(round, installs, removes, err)
		}
	}
}

func TestTunMeshBypassRollback(t *testing.T) {
	old := netip.MustParseAddr("192.0.2.1")
	added := netip.MustParseAddr("192.0.2.2")
	var attempts int
	busy := errors.New("busy")
	h := TunHandler{meshPin: new(tunMeshPin), meshHosts: map[netip.Addr]func() error{
		old: func() error { t.Fatal("removed a working bypass"); return nil },
	}}
	keep := maps.Clone(h.meshHosts)
	h.meshHosts[added] = func() error {
		attempts++
		if attempts == 1 {
			return busy
		}
		return nil
	}
	if err := h.rollbackMeshHosts(keep); !errors.Is(err, busy) || len(h.meshHosts) != 2 {
		t.Fatal("lost failed cleanup", err)
	}
	if err := h.rollbackMeshHosts(keep); err != nil || attempts != 2 || len(h.meshHosts) != 1 || h.meshHosts[old] == nil {
		t.Fatal("bad rollback", err)
	}
}

func TestTunMeshPendingRetry(t *testing.T) {
	busy := errors.New("entry cleanup failed")
	old := netip.MustParseAddr("192.0.2.1")
	var removed int
	h := TunHandler{
		ctx: t.Context(), meshPin: new(tunMeshPin), meshPending: true,
		gateway: old, gatewayIndex: 2,
		meshCleanup: func() error { return busy },
		meshHosts: map[netip.Addr]func() error{
			old: func() error { removed++; return busy },
		},
	}
	// Both paths stop at mocked cleanup, before any system operation.
	if _, _, err := h.repin("", false); !errors.Is(err, busy) || removed != 0 {
		t.Fatal("retry disturbed resolver route", err)
	}
	if _, _, err := h.repin("", true); !errors.Is(err, busy) || removed != 1 {
		t.Fatal("network change skipped rebind", err)
	}
}
