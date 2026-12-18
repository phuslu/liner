package main

import (
	"errors"
	"net"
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
		if strings.Contains(line, "add -net -ifscope") && strings.Contains(line, "/1 ") {
			t.Fatalf("scoped capture half: %s", line)
		}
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
		case strings.Contains(line, "add -net -ifscope en0 -proto1 -proto2 default") && fail:
			return "", errors.New("simulated gateway loss")
		case strings.Contains(line, "add -net 0.0.0.0/1") && captured:
			return "File exists", errors.New("exists")
		}
		return "", nil
	}
	configure := func() (func(), error) {
		commands = nil
		return darwinConfigureTunInterface("utun53", addr, routes, bypass, repin, []net.Interface{{Name: "en0"}}, run)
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
		for _, want := range []string{"-n add -host 203.0.113.7 " + gateway, "-n add -net -ifscope en0 -proto1 -proto2 default " + gateway} {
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
	const base = `pass out quick on lo0 all no state
pass out quick inet proto udp from any port 68 to any port 67 no state
pass out quick inet6 proto udp from any port 546 to any port 547 no state
pass out quick inet6 proto icmp6 icmp6-type { 133, 135, 136 } no state
`
	const block = "block drop out quick all\n"
	exclude := []string{
		" - 10.2.3.4/8 ", "-10.0.0.0/8", "-172.31.255.255", "-192.168.1.2/24",
		"-100.64.0.0/10", "-169.254.10.1", "-224.0.0.255", "-fd12::1/7", "-fe80::1",
		"-::ffff:10.1.2.3", "-10.1.2.3/32", "-::ffff:10.1.2.4/128", "-::ffff:10.1.2.5%en0",
		"10.2.3.4", "-example.org", "-fe80::2%en0", "-fe80::3%en0/128", "-8.8.8.0/24",
		"-0.0.0.0/0", "-::/0", "-10.0.0.0/7", "-172.32.0.0/12", "-100.128.0.0",
		"-224.0.1.0/24", "-fe00::/8", "-fec0::1",
	}
	for _, device := range []string{"", "utun53", "", "", "utun54", ""} {
		if err := darwinTunFence(device, exclude, run); err != nil {
			t.Fatal(err)
		}
		want := base
		if device != "" {
			want += `pass out quick proto { tcp udp } from any to any port 53 user _mdnsresponder no state
pass out quick from any to 10.0.0.0/8 no state
pass out quick from any to 172.31.255.255/32 no state
pass out quick from any to 192.168.1.0/24 no state
pass out quick from any to 100.64.0.0/10 no state
pass out quick from any to 169.254.10.1/32 no state
pass out quick from any to 224.0.0.255/32 no state
pass out quick from any to fc00::/7 no state
pass out quick from any to fe80::1/128 no state
pass out quick from any to 10.1.2.3/32 no state
pass out quick on ` + device + ` all no state
pass out quick proto { tcp udp } from any to any user root no state
`
		}
		if !enabled || rules != want+block {
			t.Fatalf("device %q: enabled=%t, rules:\n%s", device, enabled, rules)
		}
	}
	locked := rules
	failed = true
	if err := darwinTunFence("utun55", nil, run); err == nil || rules != locked {
		t.Fatal("failed restart released PF")
	}
	if err := darwinTunFence("release", exclude, run); err != nil || rules != "" {
		t.Fatal("explicit release failed")
	}
}

func TestTunDarwinScopedDefaults(t *testing.T) {
	addr := netip.MustParsePrefix("198.18.0.1/15")
	routes := []netip.Prefix{netip.MustParsePrefix("128.0.0.0/1"), netip.MustParsePrefix("0.0.0.0/1"), netip.MustParsePrefix("::/1"), netip.MustParsePrefix("8000::/1")}
	for _, flags := range []string{"STATIC,PROTO2,PROTO1,IFSCOPE", "STATIC,IFSCOPE", "STATIC,PROTO1,PROTO2", "IFSCOPE"} {
		t.Run(flags, func(t *testing.T) {
			var adds, deletes, captures int
			var cleaned [2]bool
			run := func(cmd string, args ...string) (string, error) {
				line := strings.Join(args, " ")
				v6 := strings.Contains(line, "-inet6")
				switch {
				case strings.Contains(line, "get") && strings.Contains(line, "-ifscope"):
					if !strings.HasSuffix(line, "en0 default") || cleaned[btoi(v6)] {
						return "", errors.New("missing")
					}
					dst := "default"
					if v6 {
						dst = "::"
					}
					return "destination: " + dst + "\nmask: default\ninterface: en0\nflags: <UP," + flags + ">", nil
				case strings.Contains(line, "get"):
					if !strings.HasSuffix(line, " default") {
						t.Fatal(line)
					}
					if v6 {
						return "gateway: fe80::1%en0\ninterface: en0", nil
					}
					return "gateway: 192.0.2.1\ninterface: en0", nil
				case strings.Contains(line, "delete") && strings.Contains(line, "-ifscope"):
					if !strings.HasSuffix(line, "-ifscope en0 default") {
						t.Fatal(line)
					}
					deletes++
					cleaned[btoi(v6)] = true
				case strings.Contains(line, "add") && strings.Contains(line, "-ifscope"):
					if !strings.Contains(line, "-ifscope en0 -proto1 -proto2 default ") {
						t.Fatal(line)
					}
					adds++
					if flags != "STATIC,PROTO2,PROTO1,IFSCOPE" {
						return "File exists", errors.New("exists")
					}
					cleaned[btoi(v6)] = false
				case strings.Contains(line, "add") && strings.HasSuffix(line, "-interface utun53"):
					captures++
				}
				return "", nil
			}
			cleanup, err := darwinConfigureTunInterface("utun53", addr, routes, nil, true, []net.Interface{{Name: "en0"}}, run)
			if err != nil {
				t.Fatal(err)
			}
			cleanup()
			want := 0
			if flags == "STATIC,PROTO2,PROTO1,IFSCOPE" {
				want = 4
			}
			if adds != 2 || captures != 4 || deletes != want {
				t.Fatalf("adds=%d captures=%d deletes=%d want %d", adds, captures, deletes, want)
			}
		})
	}
}

func TestTunDarwinRepinFailure(t *testing.T) {
	addr := netip.MustParsePrefix("198.18.0.1/15")
	routes := []netip.Prefix{netip.MustParsePrefix("0.0.0.0/1"), netip.MustParsePrefix("128.0.0.0/1")}
	var online, fail bool
	var removed int
	run := func(cmd string, args ...string) (string, error) {
		line := strings.Join(args, " ")
		switch {
		case strings.Contains(line, "get -ifscope"):
			return "", errors.New("missing")
		case line == "-n get default":
			if !online {
				return "not in table", errors.New("offline")
			}
			return "gateway: 192.0.2.1\ninterface: en0", nil
		case strings.HasPrefix(line, "-n add -net 128.") && fail:
			return "", errors.New("failed to repair second half")
		case strings.HasPrefix(line, "-n delete -net") && strings.HasSuffix(line, "-interface utun53"):
			removed++
		}
		return "", nil
	}
	configure := func() (func(), error) {
		return darwinConfigureTunInterface("utun53", addr, routes, nil, true, []net.Interface{{Name: "en0"}}, run)
	}
	if _, err := configure(); err == nil {
		t.Fatal("accepted missing default without bypass hosts")
	}
	online, fail = true, true
	if _, err := configure(); err == nil || removed != 0 {
		t.Fatalf("err=%v removed=%d", err, removed)
	}
	fail = false
	cleanup, err := configure()
	if err != nil {
		t.Fatal(err)
	}
	cleanup()
	if removed != 2 {
		t.Fatalf("removed=%d", removed)
	}
}

func TestTunDarwinBypassOwnership(t *testing.T) {
	addr := netip.MustParsePrefix("198.18.0.1/15")
	bypass := []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}
	for _, tc := range []struct {
		iface, flags     string
		wantAdd, wantDel int
	}{
		{"lo0", "STATIC,GATEWAY", 0, 0},
		{"utun9", "STATIC,GATEWAY", 0, 0},
		{"utun9", "STATIC", 0, 0},
		{"en0", "STATIC,CLONING", 1, 0},
		{"en0", "STATIC,GATEWAY,CLONING", 1, 0},
		{"en0", "STATIC,GATEWAY,WASCLONED", 1, 0},
		{"en0", "STATIC,GATEWAY,LLINFO", 1, 0},
		{"en0", "STATIC,GATEWAY,PRCLONING", 1, 1},
		{"en0", "missing", 1, 0},
	} {
		t.Run(tc.iface+"/"+tc.flags, func(t *testing.T) {
			var adds, deletes int
			run := func(cmd string, args ...string) (string, error) {
				switch args[1] {
				case "get":
					flags := tc.flags
					if adds == 0 && tc.iface == "en0" {
						flags = "CLONING"
					}
					if flags == "missing" {
						return "", errors.New("gone")
					}
					return "destination: 192.168.1.0\nmask: 255.255.255.0\ngateway: 192.168.1.1\ninterface: " + tc.iface + "\nflags: <UP," + flags + ">", nil
				case "add":
					adds++
					return "File exists", errors.New("exists")
				case "delete":
					deletes++
				}
				return "", nil
			}
			cleanup, err := darwinConfigureTunInterface("utun53", addr, nil, bypass, true, []net.Interface{{Name: "en0"}, {Name: "lo0", Flags: net.FlagLoopback}, {Name: "utun9", Flags: net.FlagPointToPoint}}, run)
			if err != nil {
				t.Fatal(err)
			}
			cleanup()
			if adds != tc.wantAdd || deletes != tc.wantDel {
				t.Fatalf("adds=%d deletes=%d", adds, deletes)
			}
		})
	}
}

func TestTunDarwinScopedGatewayChange(t *testing.T) {
	addr := netip.MustParsePrefix("198.18.0.1/15")
	routes := []netip.Prefix{netip.MustParsePrefix("0.0.0.0/1"), netip.MustParsePrefix("128.0.0.0/1")}
	bypass := []netip.Prefix{netip.MustParsePrefix("203.0.113.7/32")}
	var table = "default 192.0.2.1 UGS12cIg en0\n"
	var adds []string
	run := func(cmd string, args ...string) (string, error) {
		line := strings.Join(args, " ")
		switch {
		case cmd == "netstat":
			if line != "-nr -f inet" {
				t.Fatal(line)
			}
			return table, nil
		case line == "-n get default":
			return "gateway: 192.0.2.1\ninterface: en0\nflags: <UP,GATEWAY,STATIC,PROTO2,PROTO1,IFSCOPE>", nil
		case line == "-n get 203.0.113.7":
			return "interface: utun53", nil
		case strings.Contains(line, "get -ifscope"):
			return "", errors.New("missing")
		case strings.HasPrefix(line, "-n add"):
			adds = append(adds, line)
		}
		return "", nil
	}
	if _, err := darwinConfigureTunInterface("utun53", addr, routes, bypass, true, []net.Interface{{Name: "en0"}}, run); err == nil || len(adds) != 0 {
		t.Fatalf("reused stale gateway: %v %v", adds, err)
	}
	table += "default 192.0.2.254 UGScg en1\n"
	if _, err := darwinConfigureTunInterface("utun53", addr, routes, bypass, true, []net.Interface{{Name: "en0"}}, run); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"-n add -host 203.0.113.7 192.0.2.254", "-n add -net -ifscope en1 -proto1 -proto2 default 192.0.2.254"} {
		if !slices.Contains(adds, want) {
			t.Fatalf("missing %s in %v", want, adds)
		}
	}
}

func TestTunDarwinLegacyEscapeRoutes(t *testing.T) {
	addr := netip.MustParsePrefix("198.18.0.1/15")
	routes := []netip.Prefix{netip.MustParsePrefix("0.0.0.0/1"), netip.MustParsePrefix("128.0.0.0/1")}
	ifis := []net.Interface{{Name: "en0"}, {Name: "utun9", Flags: net.FlagPointToPoint}}
	legacy := map[string]string{
		"0.0.0.1":   "destination: default\nmask: 128.0.0.0",
		"128.0.0.1": "destination: 128.0.0.0\nmask: 128.0.0.0",
		"4000::":    "destination: ::\nmask: 8000::",
		"c000::":    "destination: 8000::\nmask: 8000::",
	}
	run := func(cmd string, args ...string) (string, error) {
		if cmd == "ifconfig" {
			return "", nil
		}
		line := strings.Join(args, " ")
		if strings.Contains(line, "utun9") {
			t.Fatal(line)
		}
		switch {
		case strings.Contains(line, "-ifscope en0") && args[1] == "get":
			if msg := legacy[args[len(args)-1]]; msg != "" {
				return msg + "\ninterface: en0\nflags: <UP,STATIC,GATEWAY,IFSCOPE>", nil
			}
			return "", errors.New("missing")
		case strings.Contains(line, "-ifscope en0") && args[1] == "delete":
			switch args[len(args)-1] {
			case "0.0.0.0/1":
				delete(legacy, "0.0.0.1")
			case "128.0.0.0/1":
				delete(legacy, "128.0.0.1")
			case "::/1":
				delete(legacy, "4000::")
			case "8000::/1":
				delete(legacy, "c000::")
			default:
				t.Fatal(line)
			}
		case line == "-n get default":
			if len(legacy) != 0 {
				t.Fatalf("legacy routes at gateway lookup: %v", legacy)
			}
			return "gateway: 192.0.2.1\ninterface: en0", nil
		}
		return "", nil
	}
	if _, err := darwinConfigureTunInterface("utun53", addr, routes, nil, false, ifis, run); err != nil || len(legacy) != 0 {
		t.Fatalf("legacy=%v err=%v", legacy, err)
	}
}
