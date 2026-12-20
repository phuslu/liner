//go:build linux

package main

import (
	"errors"
	"net/netip"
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
		case "-4 route show default":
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
		{ip, "", "eth0", 3},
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
				return ip + " dev " + tc.dev, nil
			case "-4 route show default":
				return "default dev tun0", nil
			}
			if strings.HasPrefix(cmd, "-4 route add 192.0.2.9/32 dev eth0 proto static metric ") {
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
