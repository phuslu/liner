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

func TestTunDarwinMeshBypass(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.7")
	ifis := []net.Interface{
		{Index: 3, Name: "en0", Flags: net.FlagUp},
		{Index: 4, Name: "en1", Flags: net.FlagUp},
		{Index: 5, Name: "utun53", Flags: net.FlagUp},
	}
	entry := func(index, flags int, dst, gateway, mask string) *route.RouteMessage {
		return &route.RouteMessage{Index: index, Flags: flags | unix.RTF_UP, Addrs: []route.Addr{
			unix.RTAX_DST:     &route.Inet4Addr{IP: netip.MustParseAddr(dst).As4()},
			unix.RTAX_GATEWAY: &route.Inet4Addr{IP: netip.MustParseAddr(gateway).As4()},
			unix.RTAX_NETMASK: &route.Inet4Addr{IP: netip.MustParseAddr(mask).As4()},
		}}
	}
	const zero = "0.0.0.0"
	const flags = unix.RTF_GATEWAY | unix.RTF_HOST | unix.RTF_STATIC | unix.RTF_PROTO1 | unix.RTF_PROTO2
	physical := entry(4, unix.RTF_GATEWAY, zero, "192.0.2.254", zero)
	captured := []route.Message{
		entry(5, 0, "128.0.0.0", "198.18.0.1", "128.0.0.0"),
		entry(5, unix.RTF_HOST|unix.RTF_WASCLONED, ip.String(), "198.18.0.1", zero),
		entry(5, unix.RTF_GATEWAY, zero, "198.18.0.1", zero),
		entry(3, unix.RTF_GATEWAY|unix.RTF_IFSCOPE|unix.RTF_PROTO1|unix.RTF_PROTO2, zero, "192.0.2.1", zero),
	}
	rows := captured
	var readErr, addErr, deleteErr error
	table := func() ([]route.Message, error) { return rows, readErr }
	var adds, deletes int
	run := func(cmd string, args ...string) (string, error) {
		switch cmd + " " + strings.Join(args, " ") {
		case "route -n add -host -proto1 -proto2 203.0.113.7 192.0.2.254 -ifp en1":
			adds++
			return "", addErr
		case "route -n delete -host 203.0.113.7 192.0.2.254":
			deletes++
			return "", deleteErr
		default:
			t.Fatalf("unexpected command %s %v", cmd, args)
			return "", nil
		}
	}
	install := func() (func() error, error) {
		return darwinTunMeshBypass("utun53", ip, ifis, table, run)
	}
	if cleanup, err := install(); err == nil || cleanup != nil {
		t.Fatal("accepted a tun or scoped default")
	}
	base := append([]route.Message{physical}, captured...)
	rows = base
	if cleanup, err := darwinTunMeshBypass("utun53", netip.MustParseAddr("::ffff:203.0.113.7"), ifis, table, run); err == nil || cleanup != nil {
		t.Fatal("accepted IPv4-mapped IPv6")
	}
	for _, existing := range []*route.RouteMessage{
		entry(4, flags, ip.String(), "192.0.2.254", zero),
		entry(3, unix.RTF_STATIC|unix.RTF_HOST, ip.String(), "192.0.2.1", zero),
		entry(3, unix.RTF_STATIC, ip.String(), "192.0.2.1", "255.255.255.255"),
	} {
		rows = append(base, existing)
		if cleanup, err := install(); err == nil || cleanup != nil {
			t.Fatal("adopted an existing host route")
		}
	}
	if adds != 0 || deletes != 0 {
		t.Fatalf("changed routes before resolving conflicts: adds=%d deletes=%d", adds, deletes)
	}
	rows = base
	addErr = errors.New("File exists")
	if cleanup, err := install(); !errors.Is(err, addErr) || cleanup != nil || deletes != 0 {
		t.Fatalf("concurrent add: %v, deletes=%d", err, deletes)
	}
	addErr = nil
	cleanup, err := install()
	if err != nil || cleanup == nil || adds != 2 {
		t.Fatalf("install: %v, adds=%d", err, adds)
	}
	// The physical default may already be gone at cleanup.
	readErr = errors.New("read failed")
	if err := cleanup(); !errors.Is(err, readErr) {
		t.Fatalf("read: %v", err)
	}
	readErr = nil
	for _, replacement := range []*route.RouteMessage{
		entry(4, flags&^unix.RTF_PROTO1, ip.String(), "192.0.2.254", zero),
		entry(4, flags&^unix.RTF_PROTO2, ip.String(), "192.0.2.254", zero),
		entry(3, flags, ip.String(), "192.0.2.254", zero),
		entry(4, flags, ip.String(), "192.0.2.1", zero),
	} {
		rows = base
		remove, err := install()
		if err != nil {
			t.Fatal(err)
		}
		rows = append(captured, replacement)
		if err := remove(); err != nil || deletes != 0 {
			t.Fatalf("replacement: %v, deletes=%d", err, deletes)
		}
	}
	rows = append(captured, entry(4, flags, ip.String(), "192.0.2.254", zero))
	deleteErr = errors.New("delete failed")
	if err := cleanup(); !errors.Is(err, deleteErr) {
		t.Fatalf("delete: %v", err)
	}
	deleteErr = nil
	for range 2 {
		if err := cleanup(); err != nil {
			t.Fatal(err)
		}
	}
	if deletes != 2 {
		t.Fatalf("delete attempts=%d", deletes)
	}
	rows = base
	cleanup, err = install()
	if err != nil {
		t.Fatal(err)
	}
	rows = captured
	if err := cleanup(); err != nil || deletes != 2 {
		t.Fatalf("already gone: %v, deletes=%d", err, deletes)
	}
}

func darwinMeshRoute(index, flags int, cidr, gateway string) *route.RouteMessage {
	p := netip.MustParsePrefix(cidr)
	var gw route.Addr = &route.LinkAddr{Index: index}
	if gateway != "" {
		gw = &route.Inet4Addr{IP: netip.MustParseAddr(gateway).As4()}
		flags |= unix.RTF_GATEWAY
	}
	return &route.RouteMessage{Index: index, Flags: flags | unix.RTF_UP, Addrs: []route.Addr{
		unix.RTAX_DST:     &route.Inet4Addr{IP: p.Addr().As4()},
		unix.RTAX_GATEWAY: gw,
		unix.RTAX_NETMASK: &route.Inet4Addr{IP: [4]byte(net.CIDRMask(p.Bits(), 32))},
	}}
}

func TestTunDarwinMeshBypassRoute(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.7")
	ifis := []net.Interface{
		{Index: 1, Name: "lo0", Flags: net.FlagUp | net.FlagLoopback},
		{Index: 2, Name: "en2", Flags: net.FlagBroadcast},
		{Index: 3, Name: "en0", Flags: net.FlagUp},
		{Index: 4, Name: "en1", Flags: net.FlagUp},
		{Index: 5, Name: "mesh0", Flags: net.FlagUp},
		{Index: 6, Name: "utun9", Flags: net.FlagUp | net.FlagPointToPoint},
		{Index: 7, Name: "ppp0", Flags: net.FlagUp | net.FlagPointToPoint},
	}
	const subnet = "203.0.113.0/24"
	const host = "203.0.113.7/32"
	def := darwinMeshRoute(4, 0, "0.0.0.0/0", "192.0.2.1")
	def.Addrs[unix.RTAX_NETMASK] = nil
	via := darwinMeshRoute(3, 0, subnet, "198.51.100.1")
	direct := darwinMeshRoute(4, unix.RTF_CLONING, "203.0.113.0/25", "")
	scoped := darwinMeshRoute(4, unix.RTF_IFSCOPE|unix.RTF_HOST|unix.RTF_STATIC, host, "192.0.2.1")
	down := darwinMeshRoute(3, 0, subnet, "")
	down.Flags &^= unix.RTF_UP
	badMask := darwinMeshRoute(3, 0, subnet, "")
	badMask.Addrs[unix.RTAX_NETMASK] = &route.Inet4Addr{IP: [4]byte{255, 0, 255, 0}}
	badLink := darwinMeshRoute(3, 0, subnet, "")
	badLink.Addrs[unix.RTAX_GATEWAY] = &route.LinkAddr{Index: 6}
	unusable := []route.Message{
		down, badMask, badLink,
		darwinMeshRoute(1, 0, subnet, ""),
		darwinMeshRoute(2, 0, subnet, ""),
		darwinMeshRoute(5, 0, subnet, ""),
		darwinMeshRoute(6, 0, subnet, "198.51.100.2"),
		darwinMeshRoute(3, unix.RTF_IFSCOPE, subnet, ""),
		darwinMeshRoute(3, unix.RTF_BLACKHOLE, subnet, ""),
		darwinMeshRoute(3, unix.RTF_REJECT, subnet, ""),
		darwinMeshRoute(3, unix.RTF_GATEWAY, subnet, ""),
		darwinMeshRoute(3, 0, subnet, "0.0.0.0"),
		darwinMeshRoute(3, 0, subnet, "127.0.0.1"),
		darwinMeshRoute(3, 0, "203.0.113.0/0", ""),
		darwinMeshRoute(3, 0, "203.0.113.128/25", ""),
	}
	for _, tc := range []struct {
		name string
		rows []route.Message
		want string
	}{
		{"no physical route", unusable, ""},
		{"fallback", append(unusable, def), "192.0.2.1 -ifp en1"},
		{"non-default", []route.Message{def, via}, "198.51.100.1 -ifp en0"},
		{"direct", []route.Message{def, via, direct}, "-interface en1"},
		{"direct first", []route.Message{direct, via, def}, "-interface en1"},
		{"on-link gateway", []route.Message{darwinMeshRoute(3, 0, "0.0.0.0/0", ip.String())}, "-interface en0"},
		{"point-to-point", []route.Message{darwinMeshRoute(7, 0, "0.0.0.0/0", "")}, "-interface ppp0"},
		{"point-to-point gateway", []route.Message{darwinMeshRoute(7, 0, subnet, "192.0.2.2")}, "192.0.2.2 -ifp ppp0"},
		{"unrelated scope", []route.Message{scoped, def, via}, "198.51.100.1 -ifp en0"},
		{"selected scope", []route.Message{via, scoped, direct}, ""},
		{"existing direct", []route.Message{direct, darwinMeshRoute(3, unix.RTF_STATIC, host, "")}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var commands []string
			cleanup, err := darwinTunMeshBypass("mesh0", ip, ifis, func() ([]route.Message, error) {
				return tc.rows, nil
			}, func(cmd string, args ...string) (string, error) {
				commands = append(commands, cmd+" "+strings.Join(args, " "))
				return "", nil
			})
			if tc.want == "" {
				if err == nil || cleanup != nil || len(commands) != 0 {
					t.Fatalf("expected rejection, got %v, %v", err, commands)
				}
				return
			}
			want := "route -n add -host -proto1 -proto2 203.0.113.7 " + tc.want
			if err != nil || cleanup == nil || len(commands) != 1 || commands[0] != want {
				t.Fatalf("want %s, got %v, %v", want, commands, err)
			}
		})
	}
}

func TestTunDarwinMeshBypassDirectCleanup(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.7")
	ifis := []net.Interface{{Index: 3, Name: "en0", Flags: net.FlagUp}}
	const own = unix.RTF_HOST | unix.RTF_STATIC | unix.RTF_PROTO1 | unix.RTF_PROTO2
	for _, tc := range []struct {
		flags, index int
		gateway      route.Addr
		remove       bool
	}{
		{own, 3, &route.LinkAddr{Index: 3}, true},
		{own, 3, &route.LinkAddr{Index: 3, Name: "en0"}, true},
		{own, 4, &route.LinkAddr{Index: 3}, false},
		{own, 3, &route.LinkAddr{Index: 4}, false},
		{own, 3, &route.LinkAddr{Index: 3, Name: "en1"}, false},
		{own, 3, &route.Inet4Addr{IP: [4]byte{192, 0, 2, 1}}, false},
		{own | unix.RTF_GATEWAY, 3, &route.LinkAddr{Index: 3}, false},
		{own | unix.RTF_IFSCOPE, 3, &route.LinkAddr{Index: 3}, false},
		{own | unix.RTF_WASCLONED, 3, &route.LinkAddr{Index: 3}, false},
		{own &^ unix.RTF_HOST, 3, &route.LinkAddr{Index: 3}, false},
		{own &^ unix.RTF_STATIC, 3, &route.LinkAddr{Index: 3}, false},
		{own &^ unix.RTF_PROTO1, 3, &route.LinkAddr{Index: 3}, false},
		{own &^ unix.RTF_PROTO2, 3, &route.LinkAddr{Index: 3}, false},
	} {
		rows := []route.Message{darwinMeshRoute(3, 0, "203.0.113.0/24", "")}
		var deletes int
		cleanup, err := darwinTunMeshBypass("utun53", ip, ifis, func() ([]route.Message, error) {
			return rows, nil
		}, func(cmd string, args ...string) (string, error) {
			switch cmd + " " + strings.Join(args, " ") {
			case "route -n add -host -proto1 -proto2 203.0.113.7 -interface en0":
			case "route -n delete -host 203.0.113.7 -interface en0":
				deletes++
			default:
				t.Fatalf("unexpected command %s %v", cmd, args)
			}
			return "", nil
		})
		if err != nil {
			t.Fatal(err)
		}
		row := darwinMeshRoute(tc.index, tc.flags, "203.0.113.7/32", "")
		row.Addrs[unix.RTAX_GATEWAY] = tc.gateway
		rows = []route.Message{row}
		for range 2 {
			if err := cleanup(); err != nil {
				t.Fatal(err)
			}
		}
		if deletes != btoi(tc.remove) {
			t.Fatalf("%+v: deletes=%d", tc, deletes)
		}
	}
}

func TestTunDarwinMeshCapture(t *testing.T) {
	addr := netip.MustParsePrefix("198.18.0.1/15")
	mesh := netip.MustParsePrefix("10.201.0.0/16")
	ifis := []net.Interface{{Name: "en0"}, {Name: "utun53"}}
	conflict := errors.New("exists")
	_, err := darwinConfigureTunInterface("utun53", addr, []netip.Prefix{mesh}, nil, false, ifis, func(cmd string, args ...string) (string, error) {
		if cmd == "ifconfig" {
			return "", nil
		}
		if strings.Join(args, " ") != "-n add -net 10.201.0.0/16 -interface utun53" {
			t.Fatalf("unexpected command on conflict: %s %v", cmd, args)
		}
		return "File exists", conflict
	}, mesh)
	if !errors.Is(err, conflict) {
		t.Fatal("accepted conflicting mesh route", err)
	}
	for _, repin := range []bool{false, true} {
		for _, mixed := range []bool{false, true} {
			h := TunHandler{address: addr, meshPin: new(tunMeshPin), meshRoutes: []netip.Prefix{mesh}}
			routes := h.withMeshDNSRoute([]netip.Prefix{mesh})
			if mixed {
				routes = append(routes, netip.MustParsePrefix("0.0.0.0/1"), netip.MustParsePrefix("128.0.0.0/1"))
			}
			var commands []string
			run := func(cmd string, args ...string) (string, error) {
				line := cmd + " " + strings.Join(args, " ")
				commands = append(commands, line)
				if cmd == "ifconfig" {
					return "", nil
				}
				if !mixed || strings.Contains(line, "10.201.") || strings.Contains(line, "198.18.0.2") {
					switch line {
					case "route -n add -net 10.201.0.0/16 -interface utun53", "route -n add -net 198.18.0.2/32 -interface utun53":
						if repin {
							return "File exists", errors.New("exists")
						}
					case "route -n delete -net 10.201.0.0/16 -interface utun53", "route -n delete -net 198.18.0.2/32 -interface utun53":
					default:
						t.Fatalf("unexpected mesh probe or escape: %s", line)
					}
				}
				if line == "route -n get default" {
					return "gateway: 192.0.2.1\ninterface: en0", nil
				}
				if strings.Contains(line, "get -ifscope") {
					return "", errors.New("missing")
				}
				return "", nil
			}
			cleanup, err := darwinConfigureTunInterface("utun53", addr, routes, nil, repin, ifis, run, h.withMeshDNSRoute(h.meshRoutes)...)
			if err != nil {
				t.Fatal(err)
			}
			if mixed && !slices.Contains(commands, "route -n add -net -ifscope en0 -proto1 -proto2 default 192.0.2.1") {
				t.Fatalf("lost scoped default: %v", commands)
			}
			for _, p := range routes {
				if !slices.Contains(commands, "route -n add -net "+p.String()+" -interface utun53") ||
					repin && slices.Contains(commands, "route -n delete -net "+p.String()+" -interface utun53") {
					t.Fatalf("capture %s: %v", p, commands)
				}
			}
			commands = nil
			cleanup()
			if !slices.Contains(commands, "route -n delete -net 10.201.0.0/16 -interface utun53") || !slices.Contains(commands, "route -n delete -net 198.18.0.2/32 -interface utun53") {
				t.Fatalf("missing mesh cleanup: %v", commands)
			}
		}
	}
}

func TestDarwinTunMeshLocalRoutes(t *testing.T) {
	ifis := []net.Interface{{Index: 5, Name: "utun53"}, {Index: 3, Name: "en0"}}
	entry := func(index, flags int, dst, mask string) *route.RouteMessage {
		return &route.RouteMessage{Index: index, Flags: flags | unix.RTF_UP, Addrs: []route.Addr{
			unix.RTAX_DST:     &route.Inet4Addr{IP: netip.MustParseAddr(dst).As4()},
			unix.RTAX_NETMASK: &route.Inet4Addr{IP: netip.MustParseAddr(mask).As4()},
		}}
	}
	const zero = "0.0.0.0"
	got := darwinTunMeshLocalRoutes(ifis, []route.Message{
		entry(3, 0, zero, zero),
		entry(3, unix.RTF_IFSCOPE, zero, zero),
		entry(5, unix.RTF_IFSCOPE, zero, "128.0.0.0"),
		entry(3, unix.RTF_HOST|unix.RTF_WASCLONED, "192.0.2.1", zero),
		entry(3, unix.RTF_HOST|unix.RTF_STATIC, "192.0.2.2", zero),
		entry(7, 0, "10.1.0.0", "255.255.0.0"),
		&route.RouteMessage{Addrs: []route.Addr{&route.Inet6Addr{}}},
	})
	want := []tunMeshSubnet{
		{prefix: netip.MustParsePrefix("0.0.0.0/1"), name: "utun53"},
		{prefix: netip.MustParsePrefix("192.0.2.2/32"), name: "en0"},
		{prefix: netip.MustParsePrefix("10.1.0.0/16")},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("routes = %v, want %v", got, want)
	}
}

func TestTunDarwinMeshDNS(t *testing.T) {
	ip := netip.MustParseAddr("198.18.0.2")
	const key = "State:/Network/Service/LinerMesh/DNS"
	const write = "d.init\nd.add ServerAddresses * 198.18.0.2\nd.add SupplementalMatchDomains * liner\nd.add SearchDomains * liner\nset " + key + "\n"
	const show = "show " + key + "\n"
	const remove = "remove " + key + "\n"
	const readback = `<dictionary> {
  SearchDomains : <array> {
    0 : liner
  }
  ServerAddresses : <array> {
    0 : 198.18.0.2
  }
  SupplementalMatchDomains : <array> {
    0 : liner
  }
}`
	for _, bad := range []string{"", "No such key", strings.Replace(readback, "0.2", "0.20", 1),
		strings.Replace(readback, "liner", "other", 1), strings.Replace(readback, "<array>", "<dictionary>", 1),
		strings.Replace(readback, "SearchDomains", "SupplementalMatchDomains", 1), strings.Replace(readback, "0.2", "0.2\n    1 : 192.0.2.9", 1)} {
		if darwinTunMeshDNSMatches(bad, ip) {
			t.Fatalf("accepted %q", bad)
		}
	}
	for _, mode := range []string{"overwrite", "write", "write diagnostic", "read", "mismatch", "remove", "still present", "verify", "already gone", "rollback failure"} {
		t.Run(mode, func(t *testing.T) {
			var scripts []string
			failed := errors.New("scutil failed")
			stored := "stale"
			first := true
			run := func(script string) (string, error) {
				scripts = append(scripts, script)
				switch script {
				case write:
					stored = readback
					switch mode {
					case "write", "rollback failure":
						return "", failed
					case "write diagnostic":
						return "permission denied", nil
					case "mismatch":
						stored = "stale"
					}
				case show:
					if mode == "read" && len(scripts) == 2 || mode == "verify" && len(scripts) == 4 {
						return "", failed
					}
					return stored, nil
				case remove:
					if first {
						first = false
						switch mode {
						case "remove", "rollback failure":
							return "", failed
						case "still present":
							return "access denied", nil
						case "already gone":
							stored = "  No such key\n"
							return "No such key", nil
						}
					}
					stored = "No such key"
				default:
					t.Fatalf("unexpected script: %q", script)
				}
				return "", nil
			}
			cleanup, err := darwinTunMeshDNS(ip, run)
			want := []string{write, show}
			switch mode {
			case "write", "write diagnostic", "read", "mismatch":
				if mode == "write" || mode == "write diagnostic" {
					want = want[:1]
				}
				if err == nil || cleanup != nil || !slices.Equal(scripts, append(want, remove, show)) {
					t.Fatal("rollback", err, scripts)
				}
				return
			case "rollback failure":
				if !errors.Is(err, failed) || cleanup == nil {
					t.Fatal("lost rollback", err)
				}
				want = []string{write, remove}
			default:
				if err != nil || cleanup == nil || !slices.Equal(scripts, want) {
					t.Fatal("install", err, scripts)
				}
				if mode == "remove" || mode == "still present" || mode == "verify" {
					if err := cleanup(); err == nil {
						t.Fatal("accepted failed removal")
					}
					want = append(want, remove)
					if mode != "remove" {
						want = append(want, show)
					}
				}
			}
			if err := cleanup(); err != nil || !slices.Equal(scripts, append(want, remove, show)) {
				t.Fatal("cleanup", err, scripts)
			}
		})
	}
}
