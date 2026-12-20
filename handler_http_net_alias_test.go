package main

import (
	"context"
	"fmt"
	"net"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func netAliasRows(nas, edge string) string {
	return strings.Replace(netGatewayRows(), "10.0.0.0/24", nas, 1) +
		"edge," + testNetDigest + ",default,240.128.0.11,1,0,,," + edge + ",0,,3128\n"
}

func TestNetAliasRoutes(t *testing.T) {
	const route = "192.168.1.0/24 via 10.202.1.0/24"
	if _, err := parseNetRoutes(route); err == nil {
		t.Fatal("device route parser accepted via")
	}
	for _, raw := range []string{"", "::ffff:192.168.1.0/120", "192.168.1.0/24|::ffff:10.0.0.128/121"} {
		want, err := parseNetRoutes(raw)
		got, aliases, parseErr := parseNetAliasRoutes(raw)
		if err != nil || parseErr != nil || aliases != nil || !slices.Equal(got, want) {
			t.Errorf("legacy routes %q: got %v, %v, %v", raw, got, aliases, parseErr)
		}
	}
	real := netip.MustParsePrefix("192.168.1.0/24")
	plain := netip.MustParsePrefix("172.16.0.0/16")
	routes, aliases, err := parseNetAliasRoutes(route + "|" + plain.String())
	if err != nil || len(routes) != 2 || !slices.Contains(routes, plain) || !slices.Contains(routes, real) ||
		len(aliases) != 1 || aliases[real] != netip.MustParsePrefix("10.202.1.0/24") {
		t.Fatalf("mixed routes: %v, %v, %v", routes, aliases, err)
	}
	for _, raw := range []string{
		"192.168.1.1/24 via 10.202.1.0/24", "127.0.0.0/24 via 10.202.1.0/24",
		"192.168.1.0/24 via 10.202.1.1/24", "192.168.1.0/24 via 10.202.1.0/25",
		"192.168.1.0/24 via 192.168.1.0/24", "192.168.1.0/24 via 2001:db8::/24",
		"::ffff:192.168.1.0/120 via 10.202.1.0/24", "192.168.1.0/24 via ::ffff:10.202.1.0/120",
		"::ffff:192.168.1.0/120 via ::ffff:10.202.1.0/120",
		"192.168.1.0/24 via ", " via 10.202.1.0/24", route + " via 10.203.1.0/24", route + "|",
		"10.0.0.0/8 via 0.0.0.0/8", "10.0.0.0/7 via 126.0.0.0/7", "10.0.0.0/8 via 169.0.0.0/8",
		"10.0.0.0/8 via 225.0.0.0/8", "10.0.0.0/8 via 240.0.0.0/8",
	} {
		if _, _, err := parseNetAliasRoutes(raw); err == nil {
			t.Errorf("accepted %q", raw)
		}
	}
	var parts []string
	for i := range 17 {
		parts = append(parts, fmt.Sprintf("192.168.%d.0/24 via 10.202.%d.0/24", i, i))
	}
	if routes, aliases, err := parseNetAliasRoutes(strings.Join(parts[:16], "|")); err != nil || len(routes) != 16 || len(aliases) != 16 {
		t.Fatal("16 aliases must count as 16 routes")
	}
	if _, _, err := parseNetAliasRoutes(strings.Join(parts, "|")); err == nil {
		t.Fatal("accepted 17 routes")
	}
}

func TestNetAliasConflicts(t *testing.T) {
	cfg := newNetConfig(t)
	c := cfg.Https[0].Web[0].Console
	c.LAN = "10.201.0.0/16"
	const route = "192.168.1.0/24 via 10.202.1.0/24"
	writeNetFile(t, c.DeviceTable, netAliasRows(route, "192.168.1.0/24 via 10.203.1.0/24"))
	if err := CheckNet(cfg); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ nas, edge string }{
		{route, "172.16.0.0/16 via 10.202.0.0/16"},
		{route, "10.202.1.128/25"},
		{"10.202.0.0/16", route},
		{route, "172.16.0.0/16 via 10.201.0.0/16"},
		{route, "192.168.2.0/24 via 10.201.255.0/24"},
		{route + "|192.168.1.128/25 via 10.203.1.128/25", ""},
		{route + "|192.168.1.0/24", ""},
		{route + "|172.16.0.0/24 via 10.202.1.0/24", ""},
		{route + "|10.202.1.0/25", ""},
	} {
		writeNetFile(t, c.DeviceTable, netAliasRows(tc.nas, tc.edge))
		if CheckNet(cfg) == nil {
			t.Errorf("CheckNet accepted %q and %q", tc.nas, tc.edge)
		}
		if _, _, err := LoadNet(cfg, netTestDialers()); err == nil {
			t.Errorf("LoadNet accepted %q and %q", tc.nas, tc.edge)
		}
	}
}

func TestNetAliasTarget(t *testing.T) {
	s := netTestState(t)
	// Public literals make a fallthrough to the online full exit observable.
	snap := netTestPublish(t, s, netAliasRows(
		"192.168.1.0/24 via 10.202.1.0/24|11.0.0.0/16 via 12.0.0.0/16|172.19.208.0/21 via 10.204.40.0/21",
		"192.168.1.0/24 via 10.203.1.0/24|11.0.1.0/24 via 10.203.2.0/24|11.0.2.0/24"))
	desk := snap.byAddr[snap.byName["desk"]]
	online := func(name string) *netRegistration {
		t.Helper()
		d := snap.byAddr[snap.byName[name]]
		return netTestOnline(t, s, d, d.exitPort)
	}
	full, edge := online("box"), online("edge")
	check := func(allow, host string, want *netRegistration, target string) {
		t.Helper()
		src := *desk
		src.allowNames = strings.Split(allow, "|")
		got, exit, reason := s.target(snap, &src, host)
		if got != want || (reason == "") != (want != nil) ||
			want != nil && (exit.target != target || exit.device != want.name || exit.route.IsValid() != (want != full)) {
			t.Errorf("%s allowing %s: got %p %+v (%s), want %p %s", host, allow, got, exit, reason, want, target)
		}
	}
	check("*", "11.1.0.9:443", full, "11.1.0.9:443")
	check("*", "12.0.1.9:443", nil, "")
	check("*", "10.202.1.5:80", nil, "")
	check("*", "192.168.1.5:80", nil, "")
	nas := online("nas")
	if r, out, reason := s.target(snap, desk, "10.202.1.5:80"); r != nas || reason != "" || out.route.String() != "10.202.1.0/24" {
		t.Fatal("wrong visible route", out.route)
	}
	check("@home", "10.202.1.5:80", nas, "192.168.1.5:80")
	check("@own", "10.203.1.5:80", edge, "192.168.1.5:80")
	check("edge|box", "10.202.1.5:80", nil, "")
	check("nas|box", "10.203.1.5:80", nil, "")
	check("box|edge", "12.0.2.9:443", nil, "")
	check("nas|box", "11.0.2.9:443", nil, "")
	check("*", "12.0.2.9:443", nas, "11.0.2.9:443")
	check("*", "11.0.2.9:443", edge, "11.0.2.9:443")
	check("*", "10.203.2.9:443", edge, "11.0.1.9:443")
	for _, host := range []string{"192.168.1.5:80", "11.0.0.1:80", "11.0.1.9:80", "[::ffff:11.0.255.255]:80"} {
		check("*", host, nil, "")
	}
	check("*", "10.204.40.0:1", nas, "172.19.208.0:1")
	check("*", "[::ffff:10.204.45.71]:8080", nas, "172.19.213.71:8080")
	check("*", "10.204.47.255:65535", nas, "172.19.215.255:65535")
	check("*", "172.19.213.71:8080", nas, "172.19.213.71:8080")
	check("edge|box", "172.19.213.71:8080", nil, "")

	// Two aliased reals sharing a start address hide the entire wider prefix.
	const wide = "11.0.0.0/16 via 12.0.0.0/16"
	snap = netTestPublish(t, s, netAliasRows(wide, "11.0.0.0/24 via 10.203.0.0/24"))
	check("*", "11.0.0.1:443", nil, "")
	check("*", "11.0.255.1:443", nil, "")
	check("*", "10.203.0.1:443", edge, "11.0.0.1:443")
	check("*", "12.0.255.1:443", nas, "11.0.255.1:443")
	snap = netTestPublish(t, s, netAliasRows(wide, ""))
	check("*", "11.0.0.1:443", nas, "11.0.0.1:443")
	check("*", "12.0.0.1:443", nas, "11.0.0.1:443")
}

func TestNetAliasLANAndVisibleRoute(t *testing.T) {
	cfg := newNetConfig(t)
	c := cfg.Https[0].Web[0].Console
	c.LAN = "10.201.0.0/16"
	writeNetFile(t, c.DeviceTable, netAliasRows(
		"10.200.0.0/15 via 172.20.0.0/15|11.0.0.0/16 via 10.202.0.0/16",
		"192.168.1.0/24 via 11.0.1.0/24"))
	s, _, err := LoadNet(cfg, netTestDialers())
	if err != nil {
		t.Fatal(err)
	}
	snap := s.snapshot.Load()
	desk := snap.byAddr[snap.byName["desk"]]
	for _, name := range []string{"nas", "edge", "box"} {
		d := snap.byAddr[snap.byName[name]]
		netTestOnline(t, s, d, d.exitPort)
	}
	for _, tc := range []struct{ host, name, target string }{
		{"172.21.0.11:22", "nas", "10.201.0.11:22"},
		{"10.202.1.5:80", "nas", "11.0.1.5:80"},
		{"11.0.1.5:80", "edge", "192.168.1.5:80"},
		{"10.201.0.11:22", "", ""}, {"10.200.0.11:22", "", ""}, {"11.0.2.5:80", "", ""},
	} {
		r, exit, reason := s.target(snap, desk, tc.host)
		if (reason == "") != (tc.name != "") || exit.target != tc.target ||
			tc.name == "" && r != nil || tc.name != "" && (r == nil || r.name != tc.name) {
			t.Errorf("%s: got %+v (%s), want %s %s", tc.host, exit, reason, tc.name, tc.target)
		}
	}
}

func TestNetAliasPublish(t *testing.T) {
	s := netTestState(t)
	rows := netAliasRows("192.168.1.0/24 via 10.202.1.0/24", "")
	old := netTestPublish(t, s, rows)
	nas := old.byAddr[old.byName["nas"]]
	desk := old.byAddr[old.byName["desk"]]
	r := netTestOnline(t, s, nas, nas.exitPort)
	if again := netTestPublish(t, s, rows); again.byAddr[nas.address].generation != nas.generation {
		t.Fatal("unchanged mapping advanced generation")
	}
	next := netTestPublish(t, s, strings.Replace(rows, "10.202.", "10.203.", 1))
	if next.byAddr[nas.address].generation == nas.generation || next.byAddr[desk.address].generation != desk.generation {
		t.Fatal("alias-only change did not advance just the exit generation")
	}
	for _, snap := range []*netSnapshot{old, next} {
		if got, _, _ := s.target(snap, desk, "10.202.1.5:80"); got != nil {
			t.Error("old alias still reaches a registration")
		}
	}
	if got, exit, _ := s.target(next, desk, "10.203.1.5:80"); got != r || exit.target != "192.168.1.5:80" {
		t.Fatal("new mapping lost authorized registration")
	}
}

func TestNetAliasConnect(t *testing.T) {
	s := netTestState(t)
	snap := netTestPublish(t, s, netAliasRows("192.168.1.128/25 via 10.202.1.0/25", "192.168.1.128/25"))
	for _, name := range []string{"box", "edge"} {
		d := snap.byAddr[snap.byName[name]]
		r := netTestOnline(t, s, d, d.exitPort)
		r.open = func(context.Context) (net.Conn, error) {
			t.Errorf("unexpected fallback to %s", name)
			return nil, net.ErrClosed
		}
	}
	a, peer := net.Pipe()
	defer peer.Close()
	c := &netExitTestConn{Conn: a, response: "HTTP/1.1 403 Forbidden\r\n\r\n"}
	nas := snap.byAddr[snap.byName["nas"]]
	r := netTestOnline(t, s, nas, nas.exitPort)
	r.open = func(context.Context) (net.Conn, error) { return c, nil }
	req, _ := netTestRequest("desk")
	req.Host = "10.202.1.17:8443"
	req.URL.Host, req.RequestURI = req.Host, req.Host
	w := httptest.NewRecorder()
	h := NetForwardHandler{State: s}
	h.ServeHTTP(w, req)
	if w.Code != 502 || !strings.HasPrefix(c.request, "CONNECT 192.168.1.145:8443 HTTP/1.1\r\n") ||
		strings.Contains(c.request, "10.202.1.17") {
		t.Fatalf("expected real CONNECT and terminal upstream rejection, status %d", w.Code)
	}
}
