package main

import (
	"maps"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const testExitHeader = netDeviceRequired + ",routes,exit_node,exit,exit_port"

const netRouteRows = testExitHeader + "\n" +
	"desk," + testNetDigest + ",default,240.128.0.10,0,1,,*,,0,gw,\n" +
	"gw," + testNetDigest + ",home,240.1.0.11,1,0,22,,192.168.1.0/24|10.0.0.0/25,1,,8123\n" +
	"other," + testNetDigest + ",home,240.1.0.12,1,1,,*,::ffff:10.0.0.128/121,1,gw,\n" +
	"pc," + testNetDigest + ",home,240.1.0.13,0,1,,*,,0,other,\n"

func TestNetRouteColumns(t *testing.T) {
	s := netTestState(t)
	d := s.snapshot.Load().byAddr[netip.MustParseAddr("240.1.0.10")]
	if d.hasExit() || d.exitPort != 0 || d.exit != "" {
		t.Fatal("legacy row acquired exit settings")
	}
	header := strings.TrimSpace(testDeviceHeader)
	row := "gw," + testNetDigest + ",home,240.1.0.11,1,0,22,"
	for _, tc := range []struct {
		column, value string
		port          uint16
		active        bool
	}{
		{"routes", "10.0.0.0/24", 3128, true},
		{"exit_node", "1", 3128, true},
		{"exit_port", "65535", 65535, false},
		{"exit", "", 0, false},
	} {
		snap := netTestPublish(t, s, tc.column+","+header+"\n"+tc.value+","+row+"\n")
		d := snap.byAddr[snap.byName["gw"]]
		if d.exitPort != tc.port || d.hasExit() != tc.active {
			t.Errorf("incorrect defaults for %s", tc.column)
		}
	}
	for _, bad := range []string{header + ",routes,routes", header + ",exit,unknown", strings.TrimSuffix(header, ",allow_names") + ",exit"} {
		if _, err := parseNetDevices(strings.NewReader(bad), s.groups); err == nil {
			t.Errorf("accepted header %s", bad)
		}
	}
}

func TestNetRouteValidation(t *testing.T) {
	s := netTestState(t)
	check := func(fields string, valid bool) {
		t.Helper()
		data := testExitHeader + "\ngw," + testNetDigest + ",home,240.1.0.11," + fields + "\n"
		_, err := parseNetDevices(strings.NewReader(data), s.groups)
		if (err == nil) != valid {
			t.Errorf("fields %q: want valid=%v, got %v", fields, valid, err)
		}
	}
	for _, route := range []string{
		"10.0.0.1/24", "10.0.0.0/33", "10.0.0.0", "10.0.0.0/24|", "2001:db8::/32",
		"0.0.0.0/0", "0.1.2.3/32", "126.0.0.0/7", "169.0.0.0/8", "225.0.0.0/8",
		"239.255.255.255/32", "241.0.0.0/8", "::ffff:255.255.255.255/128",
		"10.0.0.0/24|10.0.0.0/24", "10.0.0.128/25|192.168.0.0/16|10.0.0.0/24",
	} {
		check("1,0,,,"+route+",0,,3128", false)
	}
	for _, fields := range []string{
		"0,1,,,10.0.0.0/24,0,,3128", "0,1,,,,1,,3128", "1,0,,,,true,,", "1,0,,,,,,",
		"1,0,3128,,,1,,", "1,0,22,,,0,,22", "0,1,,*,,0,missing,",
	} {
		check(fields, false)
	}
	for _, port := range []string{"0", "01", "65536", "-1", "1|2"} {
		check("1,0,,,,1,,"+port, false)
	}
	var ports, routes []string
	for i := 1; i <= 32; i++ {
		ports = append(ports, strconv.Itoa(i))
		routes = append(routes, "10.0.0."+strconv.Itoa(i)+"/32")
	}
	check("1,0,"+strings.Join(ports[:31], "|")+",,"+strings.Join(routes[:16], "|")+",1,,", true)
	check("1,0,,,"+strings.Join(routes[:17], "|")+",0,,", false)
	check("1,0,"+strings.Join(ports, "|")+",,,1,,", false)
	check("1,0,"+strings.Join(ports, "|")+",,,0,,3128", true)
	for _, data := range []string{
		strings.Replace(netRouteRows, "10.0.0.0/25", "10.0.0.0/24", 1),
		strings.Replace(netRouteRows, ",1,,8123", ",0,,8123", 1),
		strings.Replace(netRouteRows, "0,1,,*,,0,gw", "1,0,,*,,0,gw", 1),
	} {
		if _, err := parseNetDevices(strings.NewReader(data), s.groups); err == nil {
			t.Error("accepted conflicting routes or invalid exit reference")
		}
	}
}

func TestNetRouteLookupPublish(t *testing.T) {
	s := netTestState(t)
	first := netTestPublish(t, s, netRouteRows)
	snap := netTestPublish(t, s, netRouteRows)
	for _, tc := range []struct{ ip, name, prefix string }{
		{"10.0.0.0", "gw", "10.0.0.0/25"},
		{"::ffff:10.0.0.127", "gw", "10.0.0.0/25"},
		{"10.0.0.128", "other", "10.0.0.128/25"},
		{"192.168.1.255", "gw", "192.168.1.0/24"},
	} {
		d, p := snap.lookupRoute(netip.MustParseAddr(tc.ip))
		addr := snap.byName[tc.name]
		if d == nil || d != snap.byAddr[addr] || d != first.byAddr[addr] || d.generation == 0 || p.String() != tc.prefix {
			t.Errorf("wrong route or device generation for %s", tc.ip)
		}
	}
	for _, ip := range []string{"9.255.255.255", "10.0.1.0", "192.168.2.0", "::1"} {
		if d, p := snap.lookupRoute(netip.MustParseAddr(ip)); d != nil || p != (netip.Prefix{}) {
			t.Errorf("unexpected route for %s", ip)
		}
	}
	base := strings.Replace(netRouteRows, ",0,other,", ",0,gw,", 1)
	for _, tc := range []struct{ name, from, to string }{
		{"gw", "10.0.0.0/25", "10.0.0.0/26"},
		{"other", "/121,1,gw", "/121,0,gw"},
		{"desk", ",0,gw,", ",0,other,"},
		{"gw", "8123", "8124"},
	} {
		old := netTestPublish(t, s, base)
		next := netTestPublish(t, s, strings.Replace(base, tc.from, tc.to, 1))
		addr := next.byName[tc.name]
		d := next.byAddr[addr]
		if d.generation == old.byAddr[addr].generation {
			t.Errorf("generation unchanged for %s", tc.from)
		}
		if len(d.routes) != 0 {
			if got, _ := next.lookupRoute(d.routes[0].Addr()); got != d {
				t.Error("route points to stale device")
			}
		}
	}
}

func TestConsoleRouteSave(t *testing.T) {
	cfg := newNetConfig(t)
	c := cfg.Https[0].Web[0].Console
	writeNetFile(t, c.DeviceTable, netRouteRows)
	h := testConsole(t, cfg)
	s := h.State
	reload := func() *netSnapshot {
		t.Helper()
		state, _, err := LoadNet(cfg, netTestDialers())
		if err != nil {
			t.Fatal(err)
		}
		return state.snapshot.Load()
	}
	consoleAPI(t, h, "set", `{"name":"gw","address":"240.1.0.14","ports":[]}`, 200)
	consoleAPI(t, h, "set", `{"name":"desk","allow":"@own"}`, 200)
	snap := reload()
	gw, p := snap.lookupRoute(netip.MustParseAddr("10.0.0.5"))
	if gw == nil || gw.address.String() != "240.1.0.14" || p.String() != "10.0.0.0/25" ||
		len(gw.ports) != 0 || len(gw.routes) != 2 || !gw.exitNode || gw.exitPort != 8123 ||
		snap.byAddr[snap.byName["desk"]].exit != "gw" || snap.byAddr[snap.byName["other"]].exitPort != 3128 {
		t.Fatal("set lost exit settings")
	}
	old := s.snapshot.Load()
	save := func(d netDevice, rename func(string, string) error) error {
		s.writeMu.Lock()
		defer s.writeMu.Unlock()
		rows := maps.Clone(s.snapshot.Load().byAddr)
		rows[d.address] = &d
		return h.save(rows, rename)
	}
	changed := *gw
	changed.exitPort = 3128
	if err := save(changed, os.Rename); err == nil {
		t.Fatal("changed established exit port")
	}
	changed = *gw
	changed.routes = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")}
	if err := save(changed, os.Rename); err == nil {
		t.Fatal("saved overlapping routes")
	}
	changed = *gw
	changed.exitNode = false
	if err := save(changed, func(string, string) error { return os.ErrPermission }); err != os.ErrPermission ||
		s.snapshot.Load() != old || old.byAddr[old.byName["desk"]].exit != "gw" {
		t.Fatal("failed save changed snapshot")
	}
	if err := save(changed, os.Rename); err != nil {
		t.Fatal(err)
	}
	snap = reload()
	d := snap.byAddr[snap.byName["gw"]]
	if d.exitNode || !d.hasExit() || !slices.Equal(d.routes, gw.routes) || d.exitPort != 8123 ||
		snap.byAddr[snap.byName["desk"]].exit != "" || snap.byAddr[snap.byName["other"]].exit != "" ||
		snap.byAddr[snap.byName["pc"]].exit != "other" || old.byAddr[old.byName["desk"]].exit != "gw" {
		t.Fatal("incorrect exit_node cascade")
	}
	changed.routes = nil
	if err := save(changed, os.Rename); err != nil {
		t.Fatal(err)
	}
	consoleAPI(t, h, "revoke", `{"name":"other"}`, 200)
	for _, snap := range []*netSnapshot{s.snapshot.Load(), reload()} {
		d := snap.byAddr[snap.byName["gw"]]
		if d.hasExit() || d.exitPort != 8123 || len(snap.routes) != 0 || snap.byAddr[snap.byName["pc"]].exit != "" {
			t.Fatal("revocation lost reserved port or left an exit reference")
		}
	}
}
