//go:build linux

package main

import (
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func TestLinuxTunMeshBypass(t *testing.T) {
	ip := netip.MustParseAddr("192.0.2.9")
	const dst = "192.0.2.9/32"
	const hop = "via 192.0.2.1 dev eth0 proto static metric "
	var route, metric string
	var deleted bool
	var deleteErr error
	gone := errors.New("route gone")
	run := func(args ...string) (string, error) {
		cmd := strings.Join(args, " ")
		switch cmd {
		case "-4 route show table all exact " + dst:
			return "", nil
		case "-4 route get 192.0.2.9":
			return "192.0.2.9 dev tun0 src 198.18.0.1", nil
		case "-4 route show match " + dst:
			return "default dev tun0\ndefault via 192.0.2.2 dev eth1 metric 50 linkdown\ndefault via 192.0.2.1 dev eth0 metric 100", nil
		case "-4 route show exact " + dst:
			return route, nil
		case "-4 route delete " + dst + " " + hop + metric:
			if deleteErr == gone {
				route = ""
			}
			deleted = deleteErr == nil
			return "", deleteErr
		}
		if m, ok := strings.CutPrefix(cmd, "-4 route add "+dst+" "+hop); ok && m != "" && m != "0" {
			metric = m
			return "", nil
		}
		t.Fatalf("unexpected ip %s", cmd)
		return "", nil
	}
	cleanup, err := linuxTunMeshBypass("tun0", ip, run)
	if err != nil || cleanup == nil || metric == "" {
		t.Fatalf("install: metric=%q err=%v", metric, err)
	}
	own := "192.0.2.9 " + hop + metric
	for _, route = range []string{
		"",
		strings.Replace(own, "eth0", "eth1", 1),
		strings.Replace(own, "192.0.2.1", "192.0.2.2", 1),
		strings.Replace(own, "static", "boot", 1),
		own + "0",
		own + " onlink",
	} {
		if err := cleanup(); err != nil || deleted {
			t.Fatalf("cleanup %q: deleted=%v err=%v", route, deleted, err)
		}
	}
	route = own
	deleteErr = errors.New("delete failed")
	if err := cleanup(); err == nil {
		t.Fatal("ignored delete failure while route still present")
	}
	deleteErr = gone
	if err := cleanup(); err != nil || route != "" {
		t.Fatalf("route disappeared during delete: %v", err)
	}
	route, deleteErr = own, nil
	if err := cleanup(); err != nil || !deleted {
		t.Fatalf("cleanup: deleted=%v err=%v", deleted, err)
	}
}

func TestLinuxTunMeshBypassRoute(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.7")
	const dst = "203.0.113.7/32"
	const capture = "203.0.113.7 dev tun0 src 198.18.0.1"
	const cloud = "via 192.0.2.1 dev eth0"
	for _, tc := range []struct {
		name, get, match, hop string
		onlink                bool
	}{
		{"gateway", "203.0.113.7 " + cloud + " src 192.0.2.9 onlink\n    cache", "default " + cloud, cloud, true},
		{"resolved", "203.0.113.7 " + cloud + " src 192.0.2.9\n    cache",
			"203.0.113.0/24 dev eth1\ndefault " + cloud + " proto static onlink", cloud, true},
		{"policy", "203.0.113.7 " + cloud + " table 123", "default via 192.0.2.2 dev eth1 onlink", cloud, false},
		{"policy-ecmp", "203.0.113.7 " + cloud + " table 123 src 192.0.2.9",
			"default " + cloud + " linkdown\n203.0.113.0/24 metric 50\n    nexthop dev eth1 weight 1\n    nexthop " + cloud + " weight 1 onlink", cloud, true},
		{"direct-down", "203.0.113.7 dev eth1", "default dev eth1\n203.0.113.0/24 dev eth1 linkdown\ndefault " + cloud, cloud, false},
		{"onlink-down", "203.0.113.7 " + cloud + " table 123 onlink",
			"203.0.113.0/24 " + cloud + " metric 50 linkdown\n203.0.113.0/24 " + cloud + " metric 100\ndefault dev eth1", "dev eth1", false},
		{"ecmp", capture + " table 123", "default dev eth1\n203.0.113.0/24 dev eth2 metric 100\n" +
			"203.0.113.0/24 metric 200\n    nexthop dev eth4 weight 1\n" +
			"203.0.113.0/24 metric 50\n    nexthop dev eth3 weight 1 linkdown\n    nexthop " + cloud + " weight 1 onlink\n" +
			"203.0.113.16/28\n    nexthop dev eth5 weight 1", cloud, true},
		{"ecmp-down", "203.0.113.7 " + cloud, "203.0.113.0/24 metric 50\n    nexthop " + cloud +
			" weight 1 linkdown\n    nexthop dev eth1 weight 1\ndefault dev eth2", "dev eth1", false},
		{"default", capture, "default " + cloud + " onlink", cloud, true},
		{"subnet", capture, "default dev eth1\n203.0.113.0/24 via 192.0.2.2 dev eth2 metric 200\n" +
			"203.0.113.0/24 " + cloud + " metric 100 onlink\n203.0.113.0/28 dev eth3 linkdown\n203.0.113.0/28 dev tun0", cloud, true},
		{"direct", capture, "203.0.113.0/24 dev eth2 proto kernel scope link\n203.0.113.16/28 dev eth1", "dev eth2", false},
		{"linkdown", "203.0.113.7 " + cloud + " onlink linkdown", "default " + cloud + " onlink linkdown\ndefault dev eth1", "dev eth1", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var installed, route string
			var matched, deleted bool
			lookup := "-4 route show match " + dst
			if strings.Contains(tc.get, " table 123") && !strings.Contains(tc.get, " dev tun0") {
				lookup = "-4 route show table 123 match " + dst
			}
			run := func(args ...string) (string, error) {
				cmd := strings.Join(args, " ")
				switch cmd {
				case "-4 route show table all exact " + dst:
					return "", nil
				case "-4 route get " + ip.String():
					return tc.get, nil
				case lookup:
					matched = true
					return tc.match, nil
				case "-4 route show exact " + dst:
					return route, nil
				case "-4 route delete " + installed:
					deleted = true
					return "", nil
				}
				m, ok := strings.CutPrefix(cmd, "-4 route add "+dst+" "+tc.hop+" proto static metric ")
				metric, onlink := strings.CutSuffix(m, " onlink")
				if !ok || onlink != tc.onlink || metric == "" || strings.Contains(metric, " ") {
					t.Fatalf("unexpected ip %s", cmd)
				}
				installed = strings.TrimPrefix(cmd, "-4 route add ")
				return "", nil
			}
			cleanup, err := linuxTunMeshBypass("tun0", ip, run)
			if err != nil || cleanup == nil || installed == "" || !matched {
				t.Fatalf("install: route=%q matched=%v err=%v", installed, matched, err)
			}
			if tc.onlink {
				route = strings.TrimSuffix(installed, " onlink")
				if err := cleanup(); err != nil || deleted {
					t.Fatalf("changed onlink: deleted=%v err=%v", deleted, err)
				}
			}
			route = installed
			if err := cleanup(); err != nil || !deleted {
				t.Fatalf("cleanup: deleted=%v err=%v", deleted, err)
			}
		})
	}
}

func TestLinuxTunMeshBypassReject(t *testing.T) {
	const ip = "192.0.2.9"
	for _, tc := range []struct {
		addr, exact, dev string
		calls            int
	}{
		{"::ffff:192.0.2.9", "", "", 0},
		{ip, "192.0.2.9 dev eth0 metric 7", "", 1},
		{ip, "", "", 1},
		{ip, "", "tun0", 3},
		{ip, "", "eth1", 3},
		{ip, "", "eth0", 3},
		{ip, "", "eth2", 4},
	} {
		calls := 0
		cleanup, err := linuxTunMeshBypass("tun0", netip.MustParseAddr(tc.addr), func(args ...string) (string, error) {
			calls++
			cmd := strings.Join(args, " ")
			switch cmd {
			case "-4 route show table all exact 192.0.2.9/32":
				if tc.exact == "" && tc.dev == "" {
					return "", errors.New("lookup failed")
				}
				return tc.exact, nil
			case "-4 route get 192.0.2.9":
				if tc.dev == "eth1" {
					return ip + " via 192.0.2.1 dev eth1", nil
				}
				return ip + " dev " + tc.dev, nil
			case "-4 route show match 192.0.2.9/32":
				if tc.dev == "eth2" {
					return "192.0.2.0/24 dev eth2 scope link", nil
				}
				return "default dev tun0\n192.0.2.0/24 dev eth0 linkdown\ndefault via 192.0.2.1 dev eth1 linkdown", nil
			}
			if strings.HasPrefix(cmd, "-4 route add 192.0.2.9/32 dev eth2 proto static metric ") {
				return "File exists", errors.New("add failed")
			}
			t.Fatalf("unexpected ip %s", cmd)
			return "", nil
		})
		if err == nil || cleanup != nil || calls != tc.calls {
			t.Fatalf("%+v: cleanup=%v err=%v calls=%d", tc, cleanup != nil, err, calls)
		}
	}
}

func TestLinuxTunMeshLocalRoutes(t *testing.T) {
	got, err := linuxTunMeshLocalRoutes(func(args ...string) (string, error) {
		if strings.Join(args, " ") != "-4 route show table all" {
			t.Fatalf("unexpected ip %v", args)
		}
		return `default via 192.0.2.1 dev eth0
192.0.2.9 dev tun0 table 123
local 192.0.2.2 dev eth0 table local proto kernel scope host
blackhole 10.2.0.0/16 table 201
local 10.4.0.0/16 dev eth9 table local
throw 10.5.0.0/16 table 200
 nexthop via 192.0.2.8 dev eth9 weight 1
10.3.0.0/16 table 202 proto static metric 50
 nexthop via 192.0.2.1 dev eth0 weight 1
 nexthop via 192.0.2.3 dev eth1 weight 1
0.0.0.0/0 table 203
 nexthop via 192.0.2.4 dev eth2 weight 1
2001:db8::/32 dev eth3`, nil
	})
	want := []tunMeshSubnet{
		{prefix: netip.MustParsePrefix("192.0.2.9/32"), name: "tun0"},
		{prefix: netip.MustParsePrefix("192.0.2.2/32"), name: "eth0"},
		{prefix: netip.MustParsePrefix("10.2.0.0/16")},
		{prefix: netip.MustParsePrefix("10.4.0.0/16"), name: "eth9"},
		{prefix: netip.MustParsePrefix("10.3.0.0/16"), name: "eth0"},
		{prefix: netip.MustParsePrefix("10.3.0.0/16"), name: "eth1"},
	}
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("routes = %v, %v, want %v", got, err, want)
	}
	failed := errors.New("exit status 1")
	_, err = linuxTunMeshLocalRoutes(func(...string) (string, error) { return "private output", failed })
	if !errors.Is(err, failed) || strings.Contains(err.Error(), "private output") {
		t.Fatalf("route error = %v", err)
	}
}

func TestLinuxTunMeshDNS(t *testing.T) {
	ip := netip.MustParseAddr("198.18.0.2")
	steps := []string{"default-route tun0 false", "domain tun0 liner", "dnssec tun0 no", "dnsovertls tun0 no", "dns tun0 198.18.0.2"}
	const revert = "revert tun0"
	failure, busy := errors.New("setup failed"), errors.New("revert failed")
	for _, mode := range append(slices.Clone(steps), "success", "retry", "gone", "unknown", "rollback failure") {
		t.Run(mode, func(t *testing.T) {
			interfaces := func() ([]net.Interface, error) {
				switch mode {
				case "gone":
					return []net.Interface{{Name: "eth0"}}, nil
				case "unknown":
					return nil, errors.New("list failed")
				}
				return []net.Interface{{Name: "tun0"}}, nil
			}
			var calls []string
			run := func(args ...string) error {
				cmd := strings.Join(args, " ")
				calls = append(calls, cmd)
				if cmd == mode || mode == "rollback failure" && cmd == steps[4] {
					return failure
				}
				if cmd == revert && len(calls) == 6 && mode != "success" && !slices.Contains(steps, mode) {
					return busy
				}
				return nil
			}
			cleanup, err := linuxTunMeshDNS("tun0", ip, interfaces, run)
			if i := slices.Index(steps, mode); i >= 0 {
				want := append(slices.Clone(steps[:i+1]), revert)
				if !errors.Is(err, failure) || !strings.Contains(err.Error(), "systemd-resolved") || cleanup != nil || !slices.Equal(calls, want) {
					t.Fatal("rollback", err, calls)
				}
				return
			}
			want := append(slices.Clone(steps), revert)
			if mode == "rollback failure" {
				if !errors.Is(err, failure) || !errors.Is(err, busy) || cleanup == nil {
					t.Fatal("lost rollback", err)
				}
			} else {
				if err != nil || cleanup == nil || !slices.Equal(calls, steps) {
					t.Fatal("install", err, calls)
				}
				err = cleanup()
			}
			if mode == "success" || mode == "gone" {
				if err != nil || !slices.Equal(calls, want) {
					t.Fatal("cleanup", err, calls)
				}
				return
			}
			if !errors.Is(err, busy) || !slices.Equal(calls, want) {
				t.Fatal("missed revert error", err, calls)
			}
			if err := cleanup(); err != nil || !slices.Equal(calls, append(want, revert)) {
				t.Fatal("retry", err, calls)
			}
		})
	}
}
