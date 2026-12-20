//go:build windows

package main

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"
)

func TestWindowsTunMeshBypass(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.7")
	gw := windowsIPv4Route{prefix: netip.MustParsePrefix("0.0.0.0/0"), next: netip.MustParseAddr("192.0.2.1"), name: "Ethernet", adapter: "A", index: 7, up: true, metric: 5, interfaceMetric: 10}
	tun, capture, other := gw, gw, gw
	tun.name, tun.adapter, tun.index, tun.metric = "Tun0", "T", 8, 0
	capture.prefix = netip.MustParsePrefix("128.0.0.0/1")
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
