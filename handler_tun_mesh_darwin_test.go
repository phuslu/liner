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
	ifis := []net.Interface{{Index: 3, Name: "en0"}, {Index: 4, Name: "en1"}, {Index: 5, Name: "utun53"}}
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
			routes := []netip.Prefix{mesh}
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
				if !mixed || strings.Contains(line, "10.201.") {
					switch line {
					case "route -n add -net 10.201.0.0/16 -interface utun53":
						if repin {
							return "File exists", errors.New("exists")
						}
					case "route -n delete -net 10.201.0.0/16 -interface utun53":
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
			cleanup, err := darwinConfigureTunInterface("utun53", addr, routes, nil, repin, ifis, run, mesh)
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
			if !slices.Contains(commands, "route -n delete -net 10.201.0.0/16 -interface utun53") {
				t.Fatalf("missing mesh cleanup: %v", commands)
			}
		}
	}
}
