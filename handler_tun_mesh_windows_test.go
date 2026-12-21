//go:build windows

package main

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func TestWindowsTunMeshBypass(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.7")
	gw := windowsIPv4Route{prefix: netip.MustParsePrefix("0.0.0.0/0"), next: netip.MustParseAddr("192.0.2.1"), name: "Ethernet", adapter: "A", index: 7, up: true, metric: 5, interfaceMetric: 10}
	tun, other := gw, gw
	tun.name, tun.adapter, tun.index, tun.metric = "Tun0", "T", 8, 0
	capture := tun
	capture.prefix = netip.MustParsePrefix("128.0.0.0/1")
	capture.next = netip.IPv4Unspecified()
	other.index, other.adapter, other.metric, other.interfaceMetric = 9, "B", 1, 30

	for _, tc := range []string{"remove", "gone", "adapter", "gateway", "metric", "retry", "race"} {
		t.Run(tc, func(t *testing.T) {
			rows := []windowsIPv4Route{tun, capture, other, gw}
			routes := func() ([]windowsIPv4Route, error) { return rows, nil }
			const target = " route prefix=203.0.113.7/32 interface=7 nexthop=192.0.2.1 store=active"
			var deletes int
			run := func(args ...string) (string, error) {
				cmd := strings.Join(args, " ")
				if value, ok := strings.CutPrefix(cmd, "interface ipv4 add"+target+" metric="); ok {
					r := gw
					r.prefix = netip.PrefixFrom(ip, 32)
					if _, err := fmt.Sscan(value, &r.metric); err != nil {
						t.Fatal(err)
					}
					rows = append(rows, r)
					return "", nil
				}
				if cmd != "interface ipv4 delete"+target {
					t.Fatalf("unexpected command %q", cmd)
				}
				deletes++
				if tc == "retry" && deletes == 1 {
					return "", errors.New("busy")
				}
				rows = rows[:4]
				if tc == "race" {
					return "", errors.New("already gone")
				}
				return "", nil
			}
			cleanup, err := windowsTunMeshBypass("tun0", ip, routes, run)
			if err != nil || cleanup == nil || len(rows) != 5 {
				t.Fatalf("add: rows=%d err=%v", len(rows), err)
			}
			want := 0
			switch tc {
			case "remove", "race":
				want = 1
			case "gone":
				rows = rows[:4]
			case "adapter":
				rows[4].adapter = ""
				if cleanup() == nil {
					t.Fatal("missing adapter identity")
				}
				rows[4].adapter = "C"
			case "gateway":
				rows[4].next = netip.MustParseAddr("192.0.2.2")
			case "metric":
				rows[4].metric = 1
			case "retry":
				if cleanup() == nil {
					t.Fatal("ignored delete failure")
				}
				want = 2
			}
			for range 2 {
				if err := cleanup(); err != nil || deletes != want {
					t.Fatalf("cleanup: deletes=%d want=%d err=%v", deletes, want, err)
				}
			}
		})
	}

	conflict := windowsIPv4Route{prefix: netip.PrefixFrom(ip, 32), next: netip.IPv4Unspecified()}
	for _, tc := range []struct {
		rows      []windowsIPv4Route
		wantCalls int
	}{
		{[]windowsIPv4Route{gw, conflict}, 0},
		{[]windowsIPv4Route{tun, capture}, 0},
		{[]windowsIPv4Route{gw}, 1},
	} {
		calls := 0
		routes := func() ([]windowsIPv4Route, error) { return tc.rows, nil }
		cleanup, err := windowsTunMeshBypass("tun0", ip, routes, func(args ...string) (string, error) {
			calls++
			if args[2] != "add" {
				t.Fatalf("unexpected command %v", args)
			}
			return "already exists", errors.New("add failed")
		})
		if err == nil || cleanup != nil || calls != tc.wantCalls {
			t.Fatalf("rows=%v calls=%d err=%v", tc.rows, calls, err)
		}
	}
}

func TestWindowsTunMeshBypassRoute(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.7")
	gw := windowsIPv4Route{prefix: netip.MustParsePrefix("0.0.0.0/0"), next: netip.MustParseAddr("192.0.2.1"), name: "Ethernet", adapter: "A", index: 7, up: true}
	subnet := gw
	subnet.prefix = netip.MustParsePrefix("203.0.113.0/24")
	subnet.next, subnet.metric = netip.MustParseAddr("192.0.2.2"), 20
	direct := subnet
	direct.name, direct.adapter, direct.index = "Wi-Fi", "B", 9
	direct.next, direct.metric, direct.interfaceMetric = netip.IPv4Unspecified(), 1, 30
	down, unrelated := gw, gw
	down.name, down.adapter, down.index = "Ethernet 2", "C", 10
	down.prefix, down.up = netip.MustParsePrefix("203.0.113.0/28"), false
	unrelated.prefix = netip.MustParsePrefix("203.0.113.16/28")
	capture := windowsIPv4Route{prefix: down.prefix, next: netip.IPv4Unspecified(), name: "Tunnel", adapter: "TUN0", index: 8, up: true}
	for _, tc := range []struct {
		name string
		rows []windowsIPv4Route
		want windowsIPv4Route
	}{
		{"longest", []windowsIPv4Route{gw, subnet, down, unrelated, capture}, subnet},
		{"metric", []windowsIPv4Route{direct, subnet, gw}, subnet},
		{"on-link", []windowsIPv4Route{direct}, direct},
		{"on-link over default", []windowsIPv4Route{gw, direct}, direct},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rows := tc.rows
			routes := func() ([]windowsIPv4Route, error) { return rows, nil }
			target := fmt.Sprintf(" route prefix=%s/32 interface=%d nexthop=%s store=active", ip, tc.want.index, tc.want.next)
			run := func(args ...string) (string, error) {
				cmd := strings.Join(args, " ")
				if m, ok := strings.CutPrefix(cmd, "interface ipv4 add"+target+" metric="); ok {
					r := tc.want
					r.prefix = netip.PrefixFrom(ip, 32)
					if _, err := fmt.Sscan(m, &r.metric); err != nil {
						t.Fatal(err)
					}
					rows = append(rows, r)
				} else if cmd == "interface ipv4 delete"+target {
					rows = rows[:len(rows)-1]
				} else {
					t.Fatalf("unexpected command %q", cmd)
				}
				return "", nil
			}
			cleanup, err := windowsTunMeshBypass("tun0", ip, routes, run)
			if err != nil || cleanup == nil || len(rows) != len(tc.rows)+1 {
				t.Fatalf("install: rows=%v err=%v", rows, err)
			}
			if err := cleanup(); err != nil || len(rows) != len(tc.rows) {
				t.Fatalf("cleanup: rows=%v err=%v", rows, err)
			}
		})
	}
}

func TestWindowsTunMeshLocalRoutes(t *testing.T) {
	ifis := []net.Interface{{Index: 7, Name: "Ethernet"}}
	got := windowsTunMeshLocalRoutes(ifis, []windowsIPv4Route{
		{prefix: netip.MustParsePrefix("0.0.0.0/0"), index: 7},
		{prefix: netip.MustParsePrefix("10.2.0.0/16"), index: 8, name: "Tun0"},
		{prefix: netip.MustParsePrefix("192.0.2.2/32"), index: 7},
		{prefix: netip.MustParsePrefix("10.3.0.0/16"), index: 9},
		{prefix: netip.MustParsePrefix("2001:db8::/32"), index: 7},
	})
	want := []tunMeshSubnet{
		{prefix: netip.MustParsePrefix("10.2.0.0/16"), name: "Tun0"},
		{prefix: netip.MustParsePrefix("192.0.2.2/32"), name: "Ethernet"},
		{prefix: netip.MustParsePrefix("10.3.0.0/16")},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("routes = %v, want %v", got, want)
	}
}
