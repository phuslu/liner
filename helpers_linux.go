//go:build linux

package main

import (
	"cmp"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/user"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/phuslu/log"
	"golang.org/x/sys/unix"
)

type ListenConfig struct {
	ReusePort   bool
	FastOpen    bool
	DeferAccept bool
	Transparent bool
}

func (lc ListenConfig) Listen(ctx context.Context, network, address string) (net.Listener, error) {
	const SO_REUSEPORT = 15
	const TCP_FASTOPEN = 23
	ln := &net.ListenConfig{
		Control: func(network, address string, conn syscall.RawConn) error {
			var controlErr error
			if err := conn.Control(func(fd uintptr) {
				if lc.ReusePort {
					syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, SO_REUSEPORT, 1)
				}
				if lc.FastOpen {
					syscall.SetsockoptInt(int(fd), syscall.SOL_TCP, TCP_FASTOPEN, 16*1024)
				}
				if lc.DeferAccept {
					syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, syscall.TCP_DEFER_ACCEPT, 1)
				}
				if lc.Transparent {
					controlErr = linuxSetTransparentSocketOptions(fd, false)
				}
			}); err != nil {
				return err
			}
			return controlErr
		},
	}

	return ln.Listen(ctx, network, address)
}

func (lc ListenConfig) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	const SO_REUSEPORT = 15
	ln := &net.ListenConfig{
		Control: func(network, address string, conn syscall.RawConn) error {
			var controlErr error
			if err := conn.Control(func(fd uintptr) {
				if lc.ReusePort {
					syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, SO_REUSEPORT, 1)
				}
				if lc.Transparent {
					controlErr = linuxSetTransparentSocketOptions(fd, true)
				}
			}); err != nil {
				return err
			}
			return controlErr
		},
	}

	return ln.ListenPacket(ctx, network, address)
}

func linuxSetTransparentSocketOptions(fd uintptr, packet bool) error {
	s := int(fd)
	sa, err := unix.Getsockname(s)
	if err != nil {
		return os.NewSyscallError("getsockname", err)
	}

	set := func(level, name int, opname string, optional bool) error {
		err := unix.SetsockoptInt(s, level, name, 1)
		if err == nil {
			return nil
		}
		if optional && (errors.Is(err, unix.EAFNOSUPPORT) || errors.Is(err, unix.EINVAL) || errors.Is(err, unix.ENOPROTOOPT)) {
			return nil
		}
		return os.NewSyscallError("setsockopt "+opname, err)
	}

	switch sa.(type) {
	case *unix.SockaddrInet4:
		if err = set(unix.SOL_IP, unix.IP_TRANSPARENT, "IP_TRANSPARENT", false); err != nil {
			return err
		}
		if packet {
			return set(unix.SOL_IP, unix.IP_RECVORIGDSTADDR, "IP_RECVORIGDSTADDR", false)
		}
	case *unix.SockaddrInet6:
		if err = set(unix.SOL_IPV6, unix.IPV6_TRANSPARENT, "IPV6_TRANSPARENT", false); err != nil {
			return err
		}
		if err = set(unix.SOL_IP, unix.IP_TRANSPARENT, "IP_TRANSPARENT", true); err != nil {
			return err
		}
		if packet {
			if err = set(unix.SOL_IPV6, unix.IPV6_RECVORIGDSTADDR, "IPV6_RECVORIGDSTADDR", false); err != nil {
				return err
			}
			return set(unix.SOL_IP, unix.IP_RECVORIGDSTADDR, "IP_RECVORIGDSTADDR", true)
		}
	default:
		return errors.ErrUnsupported
	}

	return nil
}

type DailerController struct {
	Interface   string
	Transparent bool
}

func (dc DailerController) Control(network, addr string, c syscall.RawConn) (err error) {
	const SO_REUSEPORT = 15
	if err = c.Control(func(fd uintptr) {
		if dc.Transparent {
			if err = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1); err != nil {
				return
			}
			if err = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, SO_REUSEPORT, 1); err != nil {
				return
			}
			err = linuxSetTransparentSocketOptions(fd, false)
			if err != nil {
				return
			}
		}
		if ip, _ := netip.ParseAddr(dc.Interface); ip.IsValid() {
			// LocalDialer passes IP bindings through net.Dialer.LocalAddr.
			return
		}
		if dc.Interface != "" {
			err = syscall.BindToDevice(int(fd), dc.Interface)
		}
	}); err != nil {
		return err
	}
	return err
}

type TCPInfo syscall.TCPInfo

func (tcpinfo *TCPInfo) RTT() time.Duration {
	if tcpinfo == nil || tcpinfo.Rtt == 0 {
		return 0
	}
	return time.Duration(tcpinfo.Rtt) * time.Microsecond
}

func (ci *ConnOps) GetTcpInfo() (tcpinfo *TCPInfo, err error) {
	if ci == nil || ci.TCPConn == nil {
		return
	}
	var c syscall.RawConn
	c, err = ci.TCPConn.SyscallConn()
	if err != nil {
		return
	}
	err = c.Control(func(fd uintptr) {
		var info TCPInfo
		var size uint32 = syscall.SizeofTCPInfo
		_, _, errno := syscall.Syscall6(
			syscall.SYS_GETSOCKOPT,
			fd,
			uintptr(syscall.IPPROTO_TCP),
			uintptr(syscall.TCP_INFO),
			uintptr(unsafe.Pointer(&info)),
			uintptr(unsafe.Pointer(&size)),
			0,
		)
		if errno != 0 {
			err = errno
		} else {
			tcpinfo = &info
		}
	})
	return
}

func (ci *ConnOps) GetOriginalDST() (addrport netip.AddrPort, err error) {
	if ci == nil {
		return netip.AddrPort{}, errors.ErrUnsupported
	}
	return linuxGetOriginalDST(ci.TCPConn)
}

func linuxGetOriginalDST(conn *net.TCPConn) (addrport netip.AddrPort, err error) {
	if conn == nil {
		return
	}
	var c syscall.RawConn
	c, err = conn.SyscallConn()
	if err != nil {
		return
	}

	if ip := AddrPortFromNetAddr(conn.LocalAddr()).Addr(); ip.Is6() && !ip.Is4In6() {
		err = c.Control(func(fd uintptr) {
			const IP6T_SO_ORIGINAL_DST = 80 // Linux netfilter original destination
			var sa syscall.RawSockaddrInet6
			size := uint32(unsafe.Sizeof(sa))
			_, _, errno := syscall.Syscall6(syscall.SYS_GETSOCKOPT, fd, uintptr(syscall.SOL_IP), uintptr(IP6T_SO_ORIGINAL_DST), uintptr(unsafe.Pointer(&sa)), uintptr(unsafe.Pointer(&size)), 0)
			if errno != 0 {
				err = errno
				return
			}
			port := binary.BigEndian.Uint16((*[2]byte)(unsafe.Pointer(&sa.Port))[:])
			addrport = netip.AddrPortFrom(netip.AddrFrom16(sa.Addr), port)
		})
	} else {
		err = c.Control(func(fd uintptr) {
			const SO_ORIGINAL_DST = 80 // Linux netfilter original destination
			var sa syscall.RawSockaddrInet4
			size := uint32(unsafe.Sizeof(sa))
			_, _, errno := syscall.Syscall6(syscall.SYS_GETSOCKOPT, fd, uintptr(syscall.SOL_IP), uintptr(SO_ORIGINAL_DST), uintptr(unsafe.Pointer(&sa)), uintptr(unsafe.Pointer(&size)), 0)
			if errno != 0 {
				err = errno
				return
			}
			port := binary.BigEndian.Uint16((*[2]byte)(unsafe.Pointer(&sa.Port))[:])
			addrport = netip.AddrPortFrom(netip.AddrFrom4(sa.Addr), port)
		})
	}

	return
}

//go:linkname setsockopt syscall.setsockopt
func setsockopt(s int, level int, name int, val unsafe.Pointer, vallen uintptr) (err error)

func intof(n any) int {
	switch n := n.(type) {
	case int:
		return int(n)
	case int8:
		return int(n)
	case int16:
		return int(n)
	case int32:
		return int(n)
	case int64:
		return int(n)
	case uint:
		return int(n)
	case uint8:
		return int(n)
	case uint16:
		return int(n)
	case uint32:
		return int(n)
	case uint64:
		return int(n)
	case uintptr:
		return int(n)
	}
	return 0
}

func (ci *ConnOps) SetTcpCongestion(name string, values ...any) (err error) {
	if ci == nil || ci.TCPConn == nil {
		err = errors.ErrUnsupported
		return
	}
	var c syscall.RawConn
	c, err = ci.TCPConn.SyscallConn()
	if err != nil {
		return
	}
	c.Control(func(fd uintptr) {
		err = syscall.SetsockoptString(int(fd), syscall.IPPROTO_TCP, syscall.TCP_CONGESTION, name)
		if err != nil {
			err = os.NewSyscallError("setsockopt IPPROTO_TCP TCP_CONGESTION brutal", err)
		}
		switch name {
		case "brutal":
			params := struct {
				Rate     uint64
				CwndGain uint32
			}{
				Rate:     uint64(intof(values[0])),
				CwndGain: uint32(cmp.Or(intof(values[1]), 20)), // 20, hysteria2 default
			}
			const TCP_BRUTAL_PARAMS = 23301
			err = setsockopt(int(fd), syscall.IPPROTO_TCP, TCP_BRUTAL_PARAMS, unsafe.Pointer(&params), unsafe.Sizeof(params))
			if err != nil {
				err = os.NewSyscallError("setsockopt IPPROTO_TCP TCP_BRUTAL_PARAMS", err)
			}
		}
	})
	return
}

func (ci *ConnOps) setTcpNotsentLowat(n int) (err error) {
	if ci == nil || ci.TCPConn == nil {
		err = errors.ErrUnsupported
		return
	}
	var c syscall.RawConn
	c, err = ci.TCPConn.SyscallConn()
	if err != nil {
		return
	}
	c.Control(func(fd uintptr) {
		err = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, unix.TCP_NOTSENT_LOWAT, n)
		if err != nil {
			err = os.NewSyscallError("setsockopt IPPROTO_TCP TCP_NOTSENT_LOWAT "+strconv.Itoa(n), err)
		}
	})
	return
}

func (ci *ConnOps) setTcpMaxPacingRate(rate int) (err error) {
	if ci == nil || ci.TCPConn == nil {
		err = errors.ErrUnsupported
		return
	}
	const SO_MAX_PACING_RATE = 47
	var c syscall.RawConn
	c, err = ci.TCPConn.SyscallConn()
	if err != nil {
		return
	}
	c.Control(func(fd uintptr) {
		err = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, SO_MAX_PACING_RATE, rate)
		if err != nil {
			err = os.NewSyscallError("setsockopt SOL_SOCKET SO_MAX_PACING_RATE "+strconv.Itoa(rate), err)
		}
	})
	return
}

func KillPid(pid int, sig syscall.Signal) error {
	return syscall.Kill(pid, sig)
}

func GetLinerUINotifyFile() (*os.File, error) {
	return nil, errors.ErrUnsupported
}

func RedirectOutputToFile(filename string, flag int) error {
	file, err := os.OpenFile(filename, os.O_WRONLY|os.O_CREATE|flag, 0644)
	if err != nil {
		return err
	}
	defer file.Close()
	if err := syscall.Dup3(int(file.Fd()), 1, 0); err != nil {
		return err
	}
	if err := syscall.Dup3(int(file.Fd()), 2, 0); err != nil {
		return err
	}
	return nil
}

func SetProcessName(name string) error {
	n := -1
	for _, arg := range os.Args {
		n += len(arg) + 1
	}
	if n < len(name) {
		name = name[:n]
	}

	argv0 := unsafe.Slice(unsafe.StringData(os.Args[0]), n)

	n = copy(argv0, name+strings.Repeat("\x00", n+1-len(name)))
	if n < len(argv0) {
		argv0[n] = 0
	}

	if n := strings.LastIndexByte(name, '/'); n > 0 {
		name = name[n+1:]
	}

	err := os.WriteFile("/proc/"+strconv.Itoa(os.Getpid())+"/comm", []byte(name), 0644)

	return err
}

func linuxRunIP(args ...string) (string, error) {
	data, err := exec.Command("ip", args...).CombinedOutput()
	return strings.TrimSpace(string(data)), err
}

func linuxParseRoute(line string) (via, dev, proto, metric string) {
	fields := strings.Fields(line)
	for i := 0; i+1 < len(fields); i++ {
		switch fields[i] {
		case "via":
			via = fields[i+1]
		case "dev":
			dev = fields[i+1]
		case "proto":
			proto = fields[i+1]
		case "metric":
			metric = fields[i+1]
		default:
			continue
		}
		i++
	}
	return
}

func linuxTunNextHop(name string, ip netip.Addr, run func(...string) (string, error)) (via, dev string, err error) {
	msg, err := run("-4", "route", "get", ip.String())
	if err != nil {
		return "", "", fmt.Errorf("ip -4 route get %s: %w: %s", ip, err, msg)
	}
	via, dev, _, _ = linuxParseRoute(msg)
	if dev == "" {
		return "", "", fmt.Errorf("route to %s has no device: %s", ip, msg)
	}
	if dev != name {
		return via, dev, nil
	}
	// The default route names the physical gateway even while the tun routes
	// cover every destination.
	msg, err = run("-4", "route", "show", "default")
	if err != nil {
		return "", "", fmt.Errorf("ip -4 route show default: %w: %s", err, msg)
	}
	for line := range strings.Lines(msg) {
		if strings.Contains(" "+strings.TrimSpace(line)+" ", " linkdown ") {
			continue
		}
		if via, dev, _, _ = linuxParseRoute(line); dev != "" && dev != name {
			return via, dev, nil
		}
	}
	return "", "", fmt.Errorf("ip -4 route show default: no physical default route: %s", msg)
}

func tunMeshLocalRoutes(ifis []net.Interface) ([]tunMeshSubnet, error) {
	return linuxTunMeshLocalRoutes(linuxRunIP)
}

func linuxTunMeshLocalRoutes(run func(...string) (string, error)) ([]tunMeshSubnet, error) {
	msg, err := run("-4", "route", "show", "table", "all")
	if err != nil {
		return nil, fmt.Errorf("ip -4 route show table all: %w", err)
	}
	var routes []tunMeshSubnet
	var p netip.Prefix
	for line := range strings.Lines(msg) {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if f[0] != "nexthop" {
			switch f[0] {
			case "throw":
				// The lookup continues with the next policy rule.
				p = netip.Prefix{}
				continue
			case "unicast", "local", "broadcast", "anycast", "multicast", "blackhole", "unreachable", "prohibit", "nat", "xresolve":
				f = f[1:]
			}
			p = netip.Prefix{}
			if len(f) == 0 || f[0] == "default" {
				continue
			}
			if addr, err := netip.ParseAddr(f[0]); err == nil {
				p = netip.PrefixFrom(addr, 32)
			} else {
				p, _ = netip.ParsePrefix(f[0])
			}
			if !p.Addr().Is4() || p.Bits() <= 0 {
				p = netip.Prefix{}
				continue
			}
			p = p.Masked()
			routes = append(routes, tunMeshSubnet{prefix: p})
		}
		if !p.IsValid() {
			continue
		}
		// ECMP nexthops can follow on separate lines. Keep device-less routes too.
		for i := 0; i+1 < len(f); i++ {
			if f[i] != "dev" {
				continue
			}
			if last := &routes[len(routes)-1]; last.name == "" {
				last.name = f[i+1]
			} else {
				routes = append(routes, tunMeshSubnet{prefix: p, name: f[i+1]})
			}
			i++
		}
	}
	return routes, nil
}

func tunMeshDNS(name string, ip netip.Addr) (func() error, error) {
	return linuxTunMeshDNS(name, ip, net.Interfaces, func(args ...string) error {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, "resolvectl", args...).CombinedOutput()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
		}
		return nil
	})
}

func linuxTunMeshDNS(name string, ip netip.Addr, interfaces func() ([]net.Interface, error), run func(...string) error) (func() error, error) {
	cleanup := func() error {
		if err := run("revert", name); err != nil {
			// resolved drops all per-link settings when the link disappears.
			if ifis, e := interfaces(); e == nil && !slices.ContainsFunc(ifis, func(ifi net.Interface) bool { return ifi.Name == name }) {
				return nil
			}
			return fmt.Errorf("resolvectl revert: %w", err)
		}
		return nil
	}
	// Set the server last. A link with a server but no default-route setting
	// would receive every other lookup until the remaining steps are done.
	for _, step := range [][2]string{
		{"default-route", "false"}, {"domain", "liner"}, {"dnssec", "no"}, {"dnsovertls", "no"}, {"dns", ip.String()},
	} {
		if err := run(step[0], name, step[1]); err != nil {
			err = fmt.Errorf("tun mesh DNS requires systemd-resolved: resolvectl %s: %w", step[0], err)
			if rollback := cleanup(); rollback != nil {
				return cleanup, errors.Join(err, rollback)
			}
			return nil, err
		}
	}
	return cleanup, nil
}

func tunMeshBypass(name string, ip netip.Addr) (func() error, error) {
	return linuxTunMeshBypass(name, ip, linuxRunIP)
}

func linuxTunMeshNextHop(name string, ip netip.Addr, run func(...string) (string, error)) (via, dev string, onlink bool, err error) {
	msg, err := run("-4", "route", "get", ip.String())
	if err != nil {
		return "", "", false, fmt.Errorf("ip -4 route get %s: %w: %s", ip, err, msg)
	}
	gw, iface, _, _ := linuxParseRoute(msg)
	if iface == "" {
		return "", "", false, fmt.Errorf("route to %s has no device: %s", ip, msg)
	}
	fields := strings.Fields(msg)
	down := slices.Contains(fields, "linkdown")
	// A resolved lookup can omit both onlink and linkdown. Check the
	// selected table, or look behind the tun in the main table.
	args := []string{"-4", "route", "show"}
	if i := slices.Index(fields, "table"); iface != name && i >= 0 && i+1 < len(fields) {
		args = append(args, "table", fields[i+1])
	}
	args = append(args, "match", netip.PrefixFrom(ip, 32).String())
	msg, err = run(args...)
	if err != nil {
		return "", "", false, fmt.Errorf("ip %s: %w: %s", strings.Join(args, " "), err, msg)
	}
	selectedBits, selectedMetric := -1, uint64(0)
	var selectedDown, selectedOnlink bool
	bestBits, bestMetric := -1, uint64(0)
	bits, metric := -1, uint64(0)
	var routeDown bool
	for line := range strings.Lines(msg) {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		g, d, _, m := linuxParseRoute(line)
		// ECMP nexthop lines share the preceding route's prefix and metric.
		if f[0] != "nexthop" {
			bits = -1
			metric, err = strconv.ParseUint(cmp.Or(m, "0"), 10, 32)
			if err != nil {
				continue
			}
			if f[0] == "default" {
				bits = 0
			} else if p, e := netip.ParsePrefix(f[0]); e == nil && p.Contains(ip) && p.Bits() < 32 {
				bits = p.Bits()
			}
			routeDown = slices.Contains(f, "linkdown")
		}
		if bits < 0 || d == "" || d == name || down && d == iface {
			continue
		}
		linkdown := routeDown || slices.Contains(f, "linkdown")
		if d == iface && g == gw {
			if bits > selectedBits || bits == selectedBits && metric < selectedMetric {
				selectedBits, selectedMetric = bits, metric
				selectedDown, selectedOnlink = linkdown, slices.Contains(f, "onlink")
			}
			continue
		}
		if linkdown || bits < bestBits || bits == bestBits && metric >= bestMetric {
			continue
		}
		via, dev, onlink = g, d, g != "" && slices.Contains(f, "onlink")
		bestBits, bestMetric = bits, metric
	}
	if iface != name && !down && !selectedDown {
		return gw, iface, gw != "" && (selectedOnlink || slices.Contains(fields, "onlink")), nil
	}
	if dev == "" {
		return "", "", false, fmt.Errorf("no physical IPv4 route to %s", ip)
	}
	return via, dev, onlink, nil
}

func linuxTunMeshBypass(name string, ip netip.Addr, run func(...string) (string, error)) (func() error, error) {
	if !ip.Is4() {
		return nil, fmt.Errorf("mesh bypass requires IPv4: %s", ip)
	}
	dst := netip.PrefixFrom(ip, 32).String()
	if msg, err := run("-4", "route", "show", "table", "all", "exact", dst); err != nil {
		return nil, fmt.Errorf("check mesh bypass %s: %w: %s", dst, err, msg)
	} else if msg != "" {
		return nil, fmt.Errorf("mesh bypass %s conflicts with existing route: %s", dst, msg)
	}
	via, dev, onlink, err := linuxTunMeshNextHop(name, ip, run)
	if err != nil {
		return nil, fmt.Errorf("set mesh bypass %s: %w", dst, err)
	}
	// A nonzero metric identifies this installation even across same-gateway rebinds.
	metric := strconv.Itoa(1 + rand.IntN(1<<30))
	args := []string{"-4", "route", "add", dst}
	if via != "" {
		args = append(args, "via", via)
	}
	args = append(args, "dev", dev, "proto", "static", "metric", metric)
	if onlink {
		args = append(args, "onlink")
	}
	if msg, err := run(args...); err != nil {
		return nil, fmt.Errorf("ip %s: %w: %s", strings.Join(args, " "), err, msg)
	}
	args[2] = "delete"
	owned := func() (bool, error) {
		msg, err := run("-4", "route", "show", "exact", dst)
		if err != nil {
			return false, fmt.Errorf("check mesh bypass %s: %w: %s", dst, err, msg)
		}
		for line := range strings.Lines(msg) {
			gw, iface, proto, m := linuxParseRoute(line)
			if gw == via && iface == dev && proto == "static" && m == metric && slices.Contains(strings.Fields(line), "onlink") == onlink {
				return true, nil
			}
		}
		return false, nil
	}
	return func() error {
		if ok, err := owned(); !ok {
			return err
		}
		if msg, err := run(args...); err != nil {
			// The interface may have disappeared between show and delete.
			if ok, checkErr := owned(); checkErr != nil || ok {
				return fmt.Errorf("ip %s: %w: %s", strings.Join(args, " "), err, msg)
			}
		}
		return nil
	}, nil
}

func ConfigureTunInterface(name string, addressPrefix netip.Prefix, routePrefixes []netip.Prefix, metric int, bypassPrefixes []netip.Prefix, meshRoutes ...netip.Prefix) (func(), error) {
	if !addressPrefix.Addr().Is4() {
		return nil, errors.ErrUnsupported
	}
	for _, prefix := range bypassPrefixes {
		if !prefix.Addr().Is4() {
			return nil, errors.ErrUnsupported
		}
	}
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return nil, err
	}
	// A later call re-pins the routes that follow the physical network. The tun
	// address and the routes into the tun are already in place then and must
	// stay untouched, so traffic never falls back to the physical interface.
	reconf := false
	if addrs, err := iface.Addrs(); err == nil {
		for _, a := range addrs {
			if ipnet, ok := a.(*net.IPNet); ok && ipnet.IP.Equal(net.IP(addressPrefix.Addr().AsSlice())) {
				reconf = true
			}
		}
	}
	var addedBypass [][]string
	var addedRoutes []netip.Prefix
	var keptRoutes []netip.Prefix
	cleanup := func() {
		remove := func(args ...string) {
			if msg, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
				log.Warn().Err(err).Str("tun_name", name).Strs("cmd_args", args).Str("output", strings.TrimSpace(string(msg))).Msg("delete tun route failed")
			}
		}
		for i := len(addedRoutes) - 1; i >= 0; i-- {
			family := "-4"
			if addedRoutes[i].Addr().Is6() {
				family = "-6"
			}
			remove(family, "route", "delete", addedRoutes[i].String(), "dev", name)
		}
		for _, args := range addedBypass {
			remove(args...)
		}
	}
	ok := false
	defer func() {
		if !ok {
			cleanup()
		}
	}()

	attr := func(typ uint16, data []byte) []byte {
		n := unix.SizeofRtAttr + len(data)
		b := make([]byte, (n+unix.RTA_ALIGNTO-1)&^(unix.RTA_ALIGNTO-1))
		rtattr := (*unix.RtAttr)(unsafe.Pointer(&b[0]))
		rtattr.Len = uint16(n)
		rtattr.Type = typ
		copy(b[unix.SizeofRtAttr:], data)
		return b
	}
	uint32attr := func(typ uint16, value uint32) []byte {
		var b [4]byte
		binary.NativeEndian.PutUint32(b[:], value)
		return attr(typ, b[:])
	}
	update := func(typ, flags uint16, data []byte, attrs ...[]byte) error {
		fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
		if err != nil {
			return err
		}
		defer unix.Close(fd)

		n := unix.SizeofNlMsghdr + len(data)
		for _, attr := range attrs {
			n += len(attr)
		}
		b := make([]byte, n)
		hdr := (*unix.NlMsghdr)(unsafe.Pointer(&b[0]))
		hdr.Len = uint32(len(b))
		hdr.Type = typ
		hdr.Flags = unix.NLM_F_REQUEST | flags
		hdr.Seq = 1

		off := unix.SizeofNlMsghdr
		off += copy(b[off:], data)
		for _, attr := range attrs {
			off += copy(b[off:], attr)
		}
		if err = unix.Sendto(fd, b, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
			return err
		}

		reply := make([]byte, 8192)
		for {
			n, _, err = unix.Recvfrom(fd, reply, 0)
			if err != nil {
				return err
			}
			for remain := reply[:n]; len(remain) >= unix.SizeofNlMsghdr; {
				h := *(*unix.NlMsghdr)(unsafe.Pointer(&remain[0]))
				if h.Len < unix.SizeofNlMsghdr || int(h.Len) > len(remain) {
					return unix.EINVAL
				}
				if h.Type == unix.NLMSG_ERROR {
					if int(h.Len) < unix.SizeofNlMsghdr+unix.SizeofNlMsgerr {
						return unix.EINVAL
					}
					e := *(*unix.NlMsgerr)(unsafe.Pointer(&remain[unix.SizeofNlMsghdr]))
					if e.Error == 0 {
						return nil
					}
					return unix.Errno(-e.Error)
				}
				if h.Type == unix.NLMSG_DONE {
					return nil
				}
				step := (int(h.Len) + unix.NLMSG_ALIGNTO - 1) & ^(unix.NLMSG_ALIGNTO - 1)
				if step > len(remain) {
					step = len(remain)
				}
				remain = remain[step:]
			}
		}
	}

	ip4 := addressPrefix.Addr().As4()
	addrmsg := unix.IfAddrmsg{
		Family:    unix.AF_INET,
		Prefixlen: uint8(addressPrefix.Bits()),
		Scope:     unix.RT_SCOPE_UNIVERSE,
		Index:     uint32(iface.Index),
	}
	err = update(unix.RTM_NEWADDR, unix.NLM_F_ACK|unix.NLM_F_CREATE|unix.NLM_F_REPLACE, unsafe.Slice((*byte)(unsafe.Pointer(&addrmsg)), unix.SizeofIfAddrmsg),
		attr(unix.IFA_LOCAL, ip4[:]),
		attr(unix.IFA_ADDRESS, ip4[:]),
	)
	if err != nil && !errors.Is(err, unix.EEXIST) {
		return nil, fmt.Errorf("set tun address: %w", err)
	}

	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("set tun link up: %w", err)
	}
	defer unix.Close(fd)

	ifr, err := unix.NewIfreq(name)
	if err != nil {
		return nil, fmt.Errorf("set tun link up: %w", err)
	}
	if err = unix.IoctlIfreq(fd, unix.SIOCGIFFLAGS, ifr); err != nil {
		return nil, fmt.Errorf("set tun link up: %w", err)
	}
	if flags := ifr.Uint16(); flags&uint16(unix.IFF_UP) == 0 {
		ifr.SetUint16(flags | uint16(unix.IFF_UP))
		if err = unix.IoctlIfreq(fd, unix.SIOCSIFFLAGS, ifr); err != nil {
			return nil, fmt.Errorf("set tun link up: %w", err)
		}
	}

	if len(bypassPrefixes) > 0 {
		run := linuxRunIP
		for _, prefix := range bypassPrefixes {
			// A gateway route to exactly this prefix was pinned by an earlier call
			// or run and may name a gateway the network no longer has.
			if msg, err := run("-4", "route", "show", "exact", prefix.Masked().String()); err == nil && strings.Contains(msg, " via ") {
				run("-4", "route", "delete", prefix.Masked().String())
			}
			via, dev, err := linuxTunNextHop(name, prefix.Addr(), run)
			if err != nil {
				return nil, fmt.Errorf("set tun bypass route: %w", err)
			}
			args := []string{"-4", "route", "replace", prefix.Masked().String()}
			if via != "" {
				args = append(args, "via", via)
			}
			args = append(args, "dev", dev)
			if msg, err := run(args...); err != nil {
				if strings.Contains(msg, "File exists") {
					continue
				}
				return nil, fmt.Errorf("set tun bypass route: ip %s: %w: %s", strings.Join(args, " "), err, msg)
			}
			args[2] = "delete"
			addedBypass = append(addedBypass, args)
		}
	}

	if len(routePrefixes) > 0 {
		for _, route := range routePrefixes {
			route = route.Masked()
			family := uint8(unix.AF_INET)
			if route.Addr().Is6() {
				family = unix.AF_INET6
			}
			rmsg := unix.RtMsg{
				Family:   family,
				Dst_len:  uint8(route.Bits()),
				Table:    unix.RT_TABLE_MAIN,
				Protocol: unix.RTPROT_STATIC,
				Scope:    unix.RT_SCOPE_LINK,
				Type:     unix.RTN_UNICAST,
			}
			attrs := [][]byte{uint32attr(unix.RTA_OIF, uint32(iface.Index))}
			if metric > 0 {
				attrs = append(attrs, uint32attr(unix.RTA_PRIORITY, uint32(metric)))
			}
			if route.Bits() > 0 {
				if route.Addr().Is4() {
					ip4 = route.Addr().As4()
					attrs = append(attrs, attr(unix.RTA_DST, ip4[:]))
				} else {
					ip6 := route.Addr().As16()
					attrs = append(attrs, attr(unix.RTA_DST, ip6[:]))
				}
			}
			if route.Addr().Is6() && !reconf {
				exec.Command("ip", "-6", "route", "delete", route.String(), "dev", name).Run()
			}
			err = update(unix.RTM_NEWROUTE, unix.NLM_F_ACK|unix.NLM_F_CREATE|unix.NLM_F_EXCL, unsafe.Slice((*byte)(unsafe.Pointer(&rmsg)), unix.SizeofRtMsg), attrs...)
			if err != nil && !errors.Is(err, unix.EEXIST) {
				return nil, fmt.Errorf("set tun route %s: %w", route, err)
			}
			if err == nil {
				addedRoutes = append(addedRoutes, route)
			} else if reconf {
				// Still in place from the first call. A failed re-pin must not
				// remove it, so it only joins the cleanup list once this call succeeds.
				keptRoutes = append(keptRoutes, route)
			}
		}
	}

	addedRoutes = append(addedRoutes, keptRoutes...)
	ok = true
	return cleanup, nil
}

func AppendSetSidToSysProcAttr(old *syscall.SysProcAttr, uid, gid int) *syscall.SysProcAttr {
	if caps, _ := getcap(); !caps.SetUID || !caps.SetGID {
		return old
	}

	spa := *old
	spa.Setsid = true
	spa.Setctty = true
	spa.Ctty = 0
	spa.Credential = &syscall.Credential{
		Uid: uint32(uid),
		Gid: uint32(gid),
	}

	return &spa
}

func AppendCredentialToSysProcAttr(old *syscall.SysProcAttr, u *user.User) (*syscall.SysProcAttr, error) {
	uid, err := strconv.ParseUint(u.Uid, 10, 32)
	if err != nil {
		return nil, err
	}
	gid, err := strconv.ParseUint(u.Gid, 10, 32)
	if err != nil {
		return nil, err
	}
	// supplementary groups must be replaced, otherwise the child keeps root's groups.
	groups := []uint32{}
	if ids, err := u.GroupIds(); err == nil {
		for _, id := range ids {
			if n, err := strconv.ParseUint(id, 10, 32); err == nil {
				groups = append(groups, uint32(n))
			}
		}
	}

	var spa syscall.SysProcAttr
	if old != nil {
		spa = *old
	}
	spa.Credential = &syscall.Credential{
		Uid:    uint32(uid),
		Gid:    uint32(gid),
		Groups: groups,
	}

	return &spa, nil
}

func sshSignalByName(name string) (os.Signal, bool) {
	switch name {
	case "HUP":
		return syscall.SIGHUP, true
	case "INT":
		return syscall.SIGINT, true
	case "QUIT":
		return syscall.SIGQUIT, true
	case "KILL":
		return syscall.SIGKILL, true
	case "TERM":
		return syscall.SIGTERM, true
	case "USR1":
		return syscall.SIGUSR1, true
	case "USR2":
		return syscall.SIGUSR2, true
	case "ABRT":
		return syscall.SIGABRT, true
	case "ALRM":
		return syscall.SIGALRM, true
	case "PIPE":
		return syscall.SIGPIPE, true
	case "FPE":
		return syscall.SIGFPE, true
	case "ILL":
		return syscall.SIGILL, true
	case "SEGV":
		return syscall.SIGSEGV, true
	}
	return nil, false
}

type linuxcapability struct {
	SetUID bool
	SetGID bool
}

func getcap() (caps linuxcapability, err error) {
	// <linux/capability.h>
	const (
		_LINUX_CAPABILITY_VERSION_3 = 0x20080522
		CAP_SETUID                  = 7
		CAP_SETGID                  = 6
	)

	var header struct {
		Version uint32
		Pid     int32
	}

	var data struct {
		Effective   uint32
		Permitted   uint32
		Inheritable uint32
	}

	header.Version = _LINUX_CAPABILITY_VERSION_3
	header.Pid = 0 // 0 = self

	_, _, errno := syscall.Syscall(syscall.SYS_CAPGET, uintptr(unsafe.Pointer(&header)), uintptr(unsafe.Pointer(&data)), 0)
	if errno != 0 {
		return linuxcapability{}, errno
	}

	caps.SetGID = (data.Effective & (1 << CAP_SETUID)) != 0
	caps.SetGID = (data.Effective & (1 << CAP_SETGID)) != 0

	return caps, nil
}
