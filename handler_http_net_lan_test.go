package main

import (
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/goccy/go-yaml"
)

func TestNetLANParse(t *testing.T) {
	base := netip.MustParseAddr("240.0.0.0")
	subnet := netip.MustParsePrefix("240.1.0.0/24")
	if p, err := parseNetLAN("", subnet); err != nil || p != (netip.Prefix{}) {
		t.Fatalf("empty lan: %v, %v", p, err)
	}
	for _, raw := range []string{
		"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10",
		"10.255.255.252/30", "172.31.255.252/30", "192.168.255.252/30", "100.127.255.252/30",
	} {
		want := netip.MustParsePrefix(raw)
		if got, err := parseNetLAN(raw, netip.PrefixFrom(base, want.Bits())); err != nil || got != want {
			t.Errorf("%q: got %v, %v", raw, got, err)
		}
	}
	for _, raw := range []string{
		" ", "10.1.0.0", "10.1.0.1/24", "10.1.0.0/23", "10.1.0.0/25", " 10.1.0.0/24", "10.1.0.0/24 ",
		"fd00::/24", "::ffff:10.1.0.0/120", "127.0.0.0/24", "169.254.0.0/24", "240.1.0.0/24",
		"9.255.255.0/24", "11.0.0.0/24", "172.15.255.0/24", "172.32.0.0/24",
		"192.167.255.0/24", "192.169.0.0/24", "100.63.255.0/24", "100.128.0.0/24",
	} {
		if _, err := parseNetLAN(raw, subnet); err == nil {
			t.Errorf("accepted lan %q for %s", raw, subnet)
		}
	}
	for _, raw := range []string{"172.0.0.0/11", "192.168.0.0/15", "100.0.0.0/9"} {
		p := netip.MustParsePrefix(raw)
		if _, err := parseNetLAN(raw, netip.PrefixFrom(base, p.Bits())); err == nil {
			t.Errorf("accepted lan spanning private range boundary: %s", raw)
		}
	}
}

func TestNetLANGroups(t *testing.T) {
	var c HTTPConsoleConfig
	if err := yaml.Unmarshal([]byte(`
subnet: 240.128.0.0/16
lan: 192.168.0.0/16
groups:
  home: {subnet: 240.1.0.0/24, lan: 10.201.9.0/24}
  lab: {subnet: 240.2.0.0/24, lan: 10.201.10.0/24}
  office: {subnet: 240.3.0.0/24}
`), &c); err != nil {
		t.Fatal(err)
	}
	groups, err := parseNetGroups(&Config{}, &c)
	if err != nil {
		t.Fatal(err)
	}
	snap, err := parseNetDevices(strings.NewReader(testDeviceHeader), groups)
	if err != nil {
		t.Fatal(err)
	}
	want := []netLAN{
		{prefix: netip.MustParsePrefix("10.201.9.0/24"), subnet: netip.MustParsePrefix("240.1.0.0/24")},
		{prefix: netip.MustParsePrefix("10.201.10.0/24"), subnet: netip.MustParsePrefix("240.2.0.0/24")},
		{prefix: netip.MustParsePrefix("192.168.0.0/16"), subnet: netip.MustParsePrefix("240.128.0.0/16")},
	}
	if !slices.Equal(snap.lans, want) {
		t.Fatalf("empty device table: got lans %v, want %v", snap.lans, want)
	}
	if groups["default"].lan != want[2].prefix || groups["home"].lan != want[0].prefix || groups["office"].lan.IsValid() {
		t.Fatal("incorrect group lan")
	}
	for _, lan := range []string{"10.201.9.0/24", "192.168.255.0/24", "10.202.0.0/16", "203.0.113.0/24"} {
		c.Groups["lab"] = HTTPConsoleGroup{Subnet: "240.2.0.0/24", LAN: lan}
		if _, err := parseNetGroups(&Config{}, &c); err == nil {
			t.Errorf("accepted lab lan %q", lan)
		}
	}
	delete(c.Groups, "lab")
	for _, lan := range []string{"10.201.0.0/16", "10.202.0.0/24", "192.168.0.1/16"} {
		c.LAN = lan
		if _, err := parseNetGroups(&Config{}, &c); err == nil {
			t.Errorf("accepted default lan %q", c.LAN)
		}
	}
	cfg := newNetConfig(t)
	cfg.Https[0].Web[0].Console = &HTTPConsoleConfig{LAN: "10.201.0.0/16"}
	if CheckNet(cfg) == nil {
		t.Error("accepted lan on disabled console")
	}
}

func TestNetLANRoutes(t *testing.T) {
	cfg := newNetConfig(t)
	c := cfg.Https[0].Web[0].Console
	c.LAN = "10.201.0.0/16"
	c.Groups["home"] = HTTPConsoleGroup{Subnet: "240.1.0.0/24", LAN: "100.64.1.0/24"}
	for _, route := range []string{
		"10.201.0.0/16", "10.201.255.255/32", "10.200.0.0/15", "::ffff:10.201.1.0/120",
		"100.64.1.0/24", "100.64.0.0/23", "10.0.0.0/24|100.64.1.128/25",
	} {
		writeNetFile(t, c.DeviceTable, strings.Replace(netGatewayRows(), "10.0.0.0/24", route, 1))
		if CheckNet(cfg) == nil {
			t.Errorf("CheckNet accepted overlapping route %s", route)
		}
		if _, _, err := LoadNet(cfg, netTestDialers()); err == nil {
			t.Errorf("LoadNet accepted overlapping route %s", route)
		}
	}
	adjacent := "10.200.0.0/16|10.202.0.0/16|100.64.0.0/24|100.64.2.0/24"
	writeNetFile(t, c.DeviceTable, strings.Replace(netGatewayRows(), "10.0.0.0/24", adjacent, 1))
	if err := CheckNet(cfg); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadNet(cfg, netTestDialers()); err != nil {
		t.Fatal(err)
	}
}

func TestNetLANDisabled(t *testing.T) {
	s := netTestState(t)
	snap := netTestPublish(t, s, netGatewayRows())
	if len(snap.lans) != 0 {
		t.Fatalf("implicit lans: %v", snap.lans)
	}
	nas := snap.byAddr[snap.byName["nas"]]
	desk := snap.byAddr[snap.byName["desk"]]
	service := netTestOnline(t, s, nas, 22)
	route := netTestOnline(t, s, nas, nas.exitPort)
	for host, want := range map[string]*netRegistration{
		"240.1.0.10:22": service, "nas.liner:22": service, "10.0.0.10:22": route, "10.201.0.10:22": nil,
	} {
		if got, _, reason := s.target(snap, desk, host); got != want {
			t.Errorf("%s: got %p, want %p (%s)", host, got, want, reason)
		}
	}
}

func TestNetLANTarget(t *testing.T) {
	cfg := newNetConfig(t)
	c := cfg.Https[0].Web[0].Console
	c.LAN = "192.168.0.0/16"
	c.Groups["home"] = HTTPConsoleGroup{Subnet: "240.1.0.0/24", LAN: "10.201.0.0/24"}
	c.Groups["lab"] = HTTPConsoleGroup{Subnet: "240.2.40.0/21", LAN: "172.19.208.0/21"}
	s, _, view := netTestExposed(t, cfg)
	snap := netTestPublish(t, s, netGatewayRows()+
		"web,"+testNetDigest+",default,240.128.1.10,1,0,22,,,0,,\n"+
		"first,"+testNetDigest+",lab,240.2.40.1,1,0,22,,,0,,\n"+
		"mid,"+testNetDigest+",lab,240.2.45.0,1,0,22,,,0,,\n"+
		"last,"+testNetDigest+",lab,240.2.47.254,1,0,22,,,0,,\n")
	desk := snap.byAddr[snap.byName["desk"]]
	nas := snap.byAddr[snap.byName["nas"]]
	box := snap.byAddr[snap.byName["box"]]
	service := netTestOnline(t, s, nas, 22)
	route := netTestOnline(t, s, nas, nas.exitPort)
	full := netTestOnline(t, s, box, box.exitPort)
	for host, want := range map[string]*netRegistration{
		"10.0.0.10:22": route, "example.org:443": full, "[::ffff:10.0.0.10]:22": route,
	} {
		if got, _, reason := s.target(snap, desk, host); got != want {
			t.Errorf("%s: got %p, want %p (%s)", host, got, want, reason)
		}
	}
	web := netTestOnline(t, s, snap.byAddr[snap.byName["web"]], 22)
	first := netTestOnline(t, s, snap.byAddr[snap.byName["first"]], 22)
	mid := netTestOnline(t, s, snap.byAddr[snap.byName["mid"]], 22)
	last := netTestOnline(t, s, snap.byAddr[snap.byName["last"]], 22)
	for host, want := range map[string]*netRegistration{
		"nas.liner:22": service, "240.1.0.10:22": service, "10.201.0.10:22": service,
		"192.168.1.10:22": web, "172.19.208.1:22": first, "172.19.213.0:22": mid, "172.19.215.254:22": last,
		"172.19.207.254:22": nil, "172.19.216.1:22": nil, "172.19.208.0:22": nil, "172.19.215.255:22": nil,
		"10.201.0.0:22": nil, "10.201.0.255:22": nil, "10.201.0.12:22": nil, "10.201.1.10:22": nil,
		"10.201.0.10:23": nil, "10.201.0.10:3128": nil, "10.201.0.11:80": nil, "10.201.0.11:8080": nil,
		"[::ffff:10.201.0.10]:22": nil, "[::ffff:10.201.0.12]:22": nil, "[::ffff:240.1.0.10]:22": nil,
	} {
		got, exit, reason := s.target(snap, desk, host)
		if got != want || (reason == "") != (want != nil) || exit != (netExitTarget{}) {
			t.Errorf("%s: got %p, want %p, exit %+v (%s)", host, got, want, exit, reason)
		}
	}
	if _, ok := view.Load("10.201.0.10:22"); ok {
		t.Error("lan mapping leaked into exposed dialers")
	}
	for _, tc := range []struct {
		allow, host string
		want        *netRegistration
	}{
		{"@home", "10.201.0.10:22", service}, {"nas", "10.201.0.10:22", service},
		{"@own", "192.168.1.10:22", web}, {"@own", "10.201.0.10:22", nil},
		{"box", "10.201.0.10:22", nil}, {"@home", "192.168.1.10:22", nil},
	} {
		src := *desk
		src.allowNames = []string{tc.allow}
		got, exit, reason := s.target(snap, &src, tc.host)
		if got != tc.want || (reason == "") != (tc.want != nil) || exit != (netExitTarget{}) {
			t.Errorf("%s allowing %s: got %p, want %p, exit %+v (%s)", tc.host, tc.allow, got, tc.want, exit, reason)
		}
	}
	service.generation.Add(1)
	if got, exit, _ := s.target(snap, desk, "10.201.0.10:22"); got != nil || exit != (netExitTarget{}) {
		t.Error("stale lan registration reached a service or exit")
	}
}
