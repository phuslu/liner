package main

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

// Feed the actual Darwin configurator route(8) transcripts. No child processes,
// routing socket writes, real utun devices or privilege are involved.
func TestTunDarwinOfflineHandoff(t *testing.T) {
	addr := netip.MustParsePrefix("198.18.0.1/15")
	routes := []netip.Prefix{netip.MustParsePrefix("0.0.0.0/1"), netip.MustParsePrefix("128.0.0.0/1")}
	bypass := []netip.Prefix{netip.MustParsePrefix("203.0.113.7/32")}
	var gateway string
	var captured, fail, repin bool
	var commands []string
	run := func(cmd string, args ...string) (string, error) {
		line := strings.Join(args, " ")
		commands = append(commands, line)
		switch {
		case cmd == "ifconfig":
			if repin {
				t.Fatal("reconfigured utun")
			}
		case strings.Contains(line, "get -ifscope"):
			return "not in table", errors.New("missing")
		case strings.HasPrefix(line, "-n get "):
			if captured && line != "-n get default" {
				return "interface: utun53", nil
			}
			if gateway == "" {
				return "route: writing to routing socket: not in table", errors.New("routing socket refused the request")
			}
			return "gateway: " + gateway + "\ninterface: en0", nil
		case strings.Contains(line, "delete -net") && strings.HasSuffix(line, "-interface utun53"):
			if repin {
				t.Fatalf("lost capture during re-pin: %s", line)
			}
		case strings.Contains(line, "add -net -ifscope en0 128.0.0.0/1") && fail:
			return "", errors.New("simulated gateway loss")
		case strings.Contains(line, "add -net 0.0.0.0/1") && captured:
			return "File exists", errors.New("exists")
		}
		return "", nil
	}
	configure := func() (func(), error) {
		commands = nil
		return darwinConfigureTunInterface("utun53", addr, routes, bypass, repin, run)
	}
	if _, err := configure(); err != nil {
		t.Fatal(err)
	}
	for _, prefix := range routes {
		if !slices.Contains(commands, "-n add -net "+prefix.String()+" -interface utun53") {
			t.Fatalf("missing capture in %v", commands)
		}
	}
	captured, repin = true, true
	if _, err := configure(); err == nil {
		t.Fatal("re-pin without a gateway succeeded")
	}
	gateway, fail = "192.0.2.1", true
	if _, err := configure(); err == nil {
		t.Fatal("ignored failed escape route")
	}
	fail = false
	for _, gateway = range []string{"192.0.2.1", "192.0.2.254"} {
		cleanup, err := configure()
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{"-n add -host 203.0.113.7 " + gateway, "-n add -net -ifscope en0 0.0.0.0/1 " + gateway} {
			if !slices.Contains(commands, want) {
				t.Fatalf("missing %q in %v", want, commands)
			}
		}
		if gateway == "192.0.2.254" {
			repin = false
			cleanup()
			if !slices.Contains(commands, "-n delete -net 0.0.0.0/1 -interface utun53") {
				t.Fatal("lost cleanup ownership")
			}
		}
	}
}

func TestTunDarwinDefaultRoute(t *testing.T) {
	for _, tc := range []struct {
		mask  byte
		flags int
		want  bool
	}{
		{0, 0, true}, {128, 0, false}, {0, unix.RTF_IFSCOPE, false}, {0, unix.RTF_HOST, false},
	} {
		msg := &route.RouteMessage{Type: unix.RTM_GET, Index: 3, Flags: tc.flags, Addrs: []route.Addr{
			unix.RTAX_DST:     &route.Inet4Addr{},
			unix.RTAX_NETMASK: &route.Inet4Addr{IP: [4]byte{tc.mask}},
		}}
		if got := darwinDefaultRoute(msg); got != tc.want {
			t.Errorf("%+v: got %v", tc, got)
		}
	}
}

func TestTunDarwinFenceHandoff(t *testing.T) {
	var rules string
	var enabled, failed bool
	run := func(input string, args ...string) (string, error) {
		switch strings.Join(args, " ") {
		case "-a com.apple/liner -f -":
			if failed {
				return "", errors.New("simulated pfctl failure")
			}
			rules = input
		case "-sr":
			return "anchor \"com.apple/*\"", nil
		case "-s info":
			if enabled {
				return "Status: Enabled", nil
			}
		case "-e":
			enabled = true
		case "-a com.apple/liner -F rules":
			rules = ""
		default:
			t.Fatalf("unexpected pfctl arguments %v", args)
		}
		return "", nil
	}
	for _, device := range []string{"", "utun53", "", "", "utun54", ""} {
		if err := darwinTunFence(device, run); err != nil {
			t.Fatal(err)
		}
		if !enabled || !strings.HasSuffix(rules, "block drop out quick all\n") ||
			strings.Contains(rules, "user root") != (device != "") || strings.Contains(rules, "on utun") != (device != "") {
			t.Fatal(rules)
		}
	}
	locked := rules
	failed = true
	if err := darwinTunFence("utun55", run); err == nil || rules != locked {
		t.Fatal("failed restart released PF")
	}
	if err := darwinTunFence("release", run); err != nil || rules != "" {
		t.Fatal("explicit release failed")
	}
}
