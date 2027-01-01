package main

import (
	"errors"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"testing"
)

func TestTunMeshConflicts(t *testing.T) {
	mesh := []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/16"),
		netip.MustParsePrefix("10.0.0.0/16"),
		netip.MustParsePrefix("198.18.0.0/15"),
	}
	local := []tunMeshSubnet{
		{prefix: netip.MustParsePrefix("0.0.0.0/0"), name: "default"},
		{prefix: netip.MustParsePrefix("198.18.0.0/15"), name: "tun0", ip: tunMeshDefaultAddress},
		{prefix: netip.MustParsePrefix("10.0.0.0/24"), name: "eth0"},
		{prefix: netip.MustParsePrefix("10.0.0.0/24"), name: "eth0"},
		{prefix: netip.MustParsePrefix("10.0.0.7/32"), name: "eth1"},
	}
	got := tunMeshConflicts(mesh, local, "tun0", netip.MustParsePrefix("10.0.0.7/32"))
	if len(got) != 1 || got[0].mesh.prefix.String() != "10.0.0.0/16" || got[0].local.prefix.String() != "10.0.0.0/24" || got[0].local.name != "eth0" {
		t.Fatalf("conflicts = %+v", got)
	}
}

func TestTunMeshConflictWidest(t *testing.T) {
	mesh := []netip.Prefix{netip.MustParsePrefix("10.201.0.0/16"), netip.MustParsePrefix("10.202.0.0/16")}
	local := []tunMeshSubnet{
		{prefix: netip.MustParsePrefix("10.201.5.1/32"), name: "eth0"},
		{prefix: netip.MustParsePrefix("10.201.5.0/24"), name: "eth0"},
		{prefix: netip.MustParsePrefix("10.201.5.255/32"), name: "eth0"},
		{prefix: netip.MustParsePrefix("10.201.5.9/32"), name: "eth1"},
		{prefix: netip.MustParsePrefix("10.201.6.1/32"), name: "eth0"},
		{prefix: netip.MustParsePrefix("10.202.5.1/32"), name: "eth0"},
	}
	var got []string
	for _, c := range tunMeshConflicts(mesh, local, "tun0") {
		got = append(got, c.local.prefix.String()+" "+c.local.name)
	}
	if want := []string{"10.201.5.0/24 eth0", "10.201.5.9/32 eth1", "10.201.6.1/32 eth0", "10.202.5.1/32 eth0"}; !slices.Equal(got, want) {
		t.Fatalf("conflicts = %v, want %v", got, want)
	}
}

func TestTunMeshOwnInterface(t *testing.T) {
	local := []tunMeshSubnet{
		{prefix: netip.MustParsePrefix("128.0.0.0/1"), name: "en0"},
		{prefix: netip.MustParsePrefix("128.0.0.0/1"), name: "utun9"},
		{prefix: netip.MustParsePrefix("198.18.0.0/15"), name: "utun9", ip: tunMeshDefaultAddress},
		{prefix: netip.MustParsePrefix("192.168.1.0/24"), name: "en0"},
	}
	if got := tunMeshOwnInterface(local); got != "utun9" {
		t.Fatalf("own interface = %q", got)
	}
	if got := tunMeshConflicts([]netip.Prefix{netip.MustParsePrefix("198.18.0.0/15")}, local, tunMeshOwnInterface(local)); len(got) != 0 {
		t.Fatalf("own TUN conflict = %+v", got)
	}
}

func TestTunMeshLoadProtectionAndSnapshot(t *testing.T) {
	called := false
	h := TunHandler{Config: TunConfig{Mesh: true}, meshSnapshot: func() ([]tunMeshSubnet, error) {
		called = true
		return nil, errors.New("snapshot called")
	}}
	unsupported := runtime.GOOS != "linux" && runtime.GOOS != "darwin"
	if err := h.Load(t.Context()); err == nil || errors.Is(err, errTunMeshUnsupported) != unsupported || called {
		t.Fatalf("mesh protection err=%v snapshot=%v", err, called)
	}

	called = false
	h = TunHandler{Config: TunConfig{CaptivePortalProbeURL: "://bad"}, meshSnapshot: func() ([]tunMeshSubnet, error) {
		called = true
		return nil, nil
	}}
	if err := h.Load(t.Context()); err == nil || called {
		t.Fatalf("ordinary TUN snapshot=%v err=%v", called, err)
	}
}

func TestTunMeshLoadConflict(t *testing.T) {
	// No tun exists yet, so even the default tun address belongs to another device.
	local := []tunMeshSubnet{{prefix: netip.MustParsePrefix("10.1.2.0/24"), name: "eth0", ip: tunMeshDefaultAddress}}
	var failure error
	h := TunHandler{meshPin: new(tunMeshPin), meshRoutes: []netip.Prefix{netip.MustParsePrefix("10.1.0.0/16")}, meshSnapshot: func() ([]tunMeshSubnet, error) {
		return local, failure
	}}
	err := h.Load(t.Context())
	if err == nil {
		t.Fatal("conflict accepted")
	}
	for _, s := range []string{"10.1.0.0/16", "10.1.2.0/24", "eth0", "alias"} {
		if !strings.Contains(err.Error(), s) {
			t.Fatalf("missing %q in %v", s, err)
		}
	}
	failure = errors.New("snapshot failed")
	if err := h.Load(t.Context()); !errors.Is(err, failure) {
		t.Fatal(err)
	}
}

func TestTunMeshConflictRules(t *testing.T) {
	mesh := []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/1"),
		netip.MustParsePrefix("128.0.0.0/1"),
		netip.MustParsePrefix("10.0.0.0/8"),
	}
	local := []tunMeshSubnet{{prefix: netip.MustParsePrefix("0.0.0.0/1"), name: "eth0"}, {prefix: netip.MustParsePrefix("10.1.0.0/16"), name: "eth0"}}
	if got := tunMeshConflicts(mesh, local, ""); len(got) != 1 {
		t.Fatalf("default conflicts or named route was skipped: %+v", got)
	}
	local = []tunMeshSubnet{{prefix: netip.MustParsePrefix("10.1.0.0/16")}}
	if got := tunMeshConflicts([]netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}, local, ""); len(got) != 1 {
		t.Fatalf("unnamed route conflict = %+v", got)
	}

	c := tunMeshConflict{mesh: tunMeshSubnet{prefix: netip.MustParsePrefix("10.0.0.0/8")}, local: tunMeshSubnet{prefix: netip.MustParsePrefix("10.1.0.0/16")}}
	if got := tunMeshConflictProbe(c); got != netip.MustParseAddr("10.1.0.1") {
		t.Fatalf("probe = %s", got)
	}
}

func TestTunMeshCurrentEntryExcluded(t *testing.T) {
	ip := netip.MustParseAddr("10.0.0.9")
	pin := &tunMeshPin{}
	pin.ip.Store(&ip)
	h := TunHandler{meshPin: pin, meshRoutes: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}, meshSnapshot: func() ([]tunMeshSubnet, error) {
		return []tunMeshSubnet{{prefix: netip.PrefixFrom(ip, 32), name: "eth0"}}, nil
	}}
	if got, err := h.meshConflicts(); err != nil || len(got) != 0 {
		t.Fatalf("current entry conflict = %v, %v", got, err)
	}
	pin.ip.Store(nil)
	if got, err := h.meshConflicts(); err != nil || len(got) != 1 {
		t.Fatalf("unowned host route = %v, %v", got, err)
	}
	h.bypass = []netip.Prefix{netip.PrefixFrom(ip, 32)}
	if got, err := h.meshConflicts(); err != nil || len(got) != 0 {
		t.Fatalf("configured bypass conflict = %v, %v", got, err)
	}
	h = TunHandler{meshPin: pin, meshDefault: true, meshSnapshot: func() ([]tunMeshSubnet, error) {
		t.Error("default-only TUN read a snapshot")
		return nil, nil
	}}
	if _, err := h.meshConflicts(); err != nil {
		t.Fatal(err)
	}
}
