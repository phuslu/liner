//go:build linux

package main

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestTunnelDirectLinuxBridges(t *testing.T) {
	root := filepath.Join(t.TempDir(), "sys/class/net")
	mkdir := func(path string) {
		t.Helper()
		if err := os.MkdirAll(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	bridge := func(name string, ports ...string) {
		mkdir(filepath.Join(root, name, "bridge"))
		dir := filepath.Join(root, name, "brif")
		mkdir(dir)
		for _, p := range ports {
			mkdir(filepath.Join(dir, p))
		}
	}
	// brif contains port names, not driver names. Substitute only the ioctl.
	drivers := map[string]string{
		"uplink": "veth", "guest": "tun", "lan": "igb", "tagged": "802.1Q VLAN Support",
		"team": "bonding", "eth0": "veth", "virbr0-nic": "dummy", "overlay": "vxlan", "ovs": "openvswitch",
	}
	driver := func(port string) string { return drivers[port] }
	allowed := func(name string, primary bool) bool {
		return linuxDirectInterface(root, net.Interface{Name: name, Flags: net.FlagUp | net.FlagBroadcast}, primary, driver)
	}
	bridge("empty")
	bridge("custom", "uplink")
	bridge("guests", "uplink", "guest")
	bridge("virbr0", "virbr0-nic", "guest")
	bridge("br-lan", "uplink", "lan")
	bridge("tagged-lan", "tagged")
	bridge("bond-lan", "team")
	bridge("unknown", "unreadable")
	bridge("ovs", "uplink")
	mkdir(filepath.Join(root, "missing-brif", "bridge"))
	for _, name := range []string{"eth0", "guest", "overlay", "virbr0-nic", "lan"} {
		mkdir(filepath.Join(root, name))
	}
	for _, name := range []string{"empty", "custom", "guests", "virbr0"} {
		if allowed(name, false) || !allowed(name, true) {
			t.Errorf("%s: expected only the default bridge to be retained", name)
		}
	}
	for _, name := range []string{"br-lan", "tagged-lan", "bond-lan", "lan", "eth0", "missing-brif", "unknown", "missing", "ovs"} {
		if !allowed(name, false) || !allowed(name, true) {
			t.Errorf("%s: lost possible LAN interface", name)
		}
	}
	for _, name := range []string{"guest", "virbr0-nic", "overlay"} {
		if allowed(name, false) || allowed(name, true) {
			t.Errorf("%s: accepted virtual driver %s", name, driver(name))
		}
	}
	var local []netip.Addr
	for i := range 10 {
		name := fmt.Sprintf("br-%012x", i)
		if i == 0 {
			name = "docker0"
		}
		if i < 9 {
			bridge(name, "uplink")
		} else {
			name = "eth0"
		}
		if allowed(name, false) {
			local = append(local, netip.MustParseAddr(fmt.Sprintf("172.16.%d.1", i)))
		}
	}
	if got := directCandidates(443, netip.Addr{}, netip.Addr{}, nil, local); !slices.Equal(got, []string{"172.16.9.1:443"}) {
		t.Fatal(got)
	}
}

func TestTunnelDirectLinuxPPP(t *testing.T) {
	root := t.TempDir()
	for _, tc := range []struct {
		name, kind string
		ppp        bool
	}{
		{"wan", "512\n", true}, {"ppp0", "65534\n", false}, {"wg0", "65534\n", false},
		{"tun0", "65534\n", false}, {"invalid", "512x", false}, {"unreadable", "", false},
	} {
		dir := filepath.Join(root, tc.name)
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
		if tc.kind != "" {
			if err := os.WriteFile(filepath.Join(dir, "type"), []byte(tc.kind), 0600); err != nil {
				t.Fatal(err)
			}
		}
		ifi := net.Interface{Name: tc.name, Flags: net.FlagUp | net.FlagPointToPoint}
		for _, primary := range []bool{false, true} {
			if got := linuxDirectInterface(root, ifi, primary, nil); got != (primary && tc.ppp) {
				t.Errorf("%s primary=%t allowed=%t", tc.name, primary, got)
			}
		}
	}
}
