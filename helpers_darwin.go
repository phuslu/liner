//go:build darwin

package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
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
	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

type ListenConfig struct {
	FastOpen    bool
	ReusePort   bool // macOS not supported
	DeferAccept bool // macOS not supported
	Transparent bool // macOS not supported
}

func (lc ListenConfig) Listen(ctx context.Context, network, address string) (net.Listener, error) {
	const TCP_FASTOPEN = 0x105 // macOS: /usr/include/netinet/tcp.h

	ln := &net.ListenConfig{
		Control: func(network, address string, conn syscall.RawConn) error {
			return conn.Control(func(fd uintptr) {
				if lc.FastOpen {
					syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, TCP_FASTOPEN, 1)
				}
				// ReusePort: macos not supported，skip
				// DeferAccept: macos not supported，skip
			})
		},
	}

	return ln.Listen(ctx, network, address)
}

func (lc ListenConfig) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	return (&net.ListenConfig{}).ListenPacket(ctx, network, address)
}

type DailerController struct {
	Interface   string
	Transparent bool
}

func (dc DailerController) Control(network, addr string, c syscall.RawConn) (err error) {
	if dc.Transparent {
		return errors.ErrUnsupported
	}
	if dc.Interface == "" {
		return nil
	}

	text := strings.TrimSpace(dc.Interface)
	if ip, parseErr := netip.ParseAddr(text); parseErr == nil && ip.IsValid() {
		// LocalDialer passes IP bindings through net.Dialer.LocalAddr.
		return nil
	}

	ifi, err := net.InterfaceByName(text)
	if err != nil {
		if idx, convErr := strconv.Atoi(text); convErr == nil && idx > 0 {
			ifi, err = net.InterfaceByIndex(idx)
		}
	}
	if err != nil {
		return fmt.Errorf("network interface not found: %s", text)
	}
	if ifi.Index <= 0 {
		return fmt.Errorf("invalid interface index for %s", text)
	}

	var controlErr error
	if err = c.Control(func(fd uintptr) {
		family := 0
		host := addr
		if h, _, splitErr := net.SplitHostPort(addr); splitErr == nil {
			host = h
		}
		if ip, err := netip.ParseAddr(host); err == nil && ip.IsValid() {
			if ip.Is6() && !ip.Is4In6() {
				family = 6
			} else {
				family = 4
			}
		} else {
			switch strings.ToLower(network) {
			case "tcp4", "udp4", "ip4":
				family = 4
			case "tcp6", "udp6", "ip6":
				family = 6
			}
		}

		switch family {
		case 4:
			if soErr := syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_BOUND_IF, ifi.Index); soErr != nil {
				controlErr = os.NewSyscallError("setsockopt IP_BOUND_IF", soErr)
			}
		case 6:
			if soErr := syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_BOUND_IF, ifi.Index); soErr != nil {
				controlErr = os.NewSyscallError("setsockopt IPV6_BOUND_IF", soErr)
			}
		default:
			if soErr := syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_BOUND_IF, ifi.Index); soErr == nil {
				controlErr = nil
				return
			} else {
				ignore := false
				if errno, ok := soErr.(syscall.Errno); ok {
					switch errno {
					case syscall.EAFNOSUPPORT, syscall.EPROTONOSUPPORT, syscall.ENOPROTOOPT, syscall.EOPNOTSUPP, syscall.ENOTSUP:
						ignore = true
					}
				}
				if !ignore {
					controlErr = os.NewSyscallError("setsockopt IP_BOUND_IF", soErr)
					return
				}
			}
			if soErr := syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_BOUND_IF, ifi.Index); soErr == nil {
				controlErr = nil
				return
			} else {
				ignore := false
				if errno, ok := soErr.(syscall.Errno); ok {
					switch errno {
					case syscall.EAFNOSUPPORT, syscall.EPROTONOSUPPORT, syscall.ENOPROTOOPT, syscall.EOPNOTSUPP, syscall.ENOTSUP:
						ignore = true
					}
				}
				if !ignore {
					controlErr = os.NewSyscallError("setsockopt IPV6_BOUND_IF", soErr)
					return
				}
				controlErr = errors.New("failed to bind socket to interface")
			}
		}
	}); err != nil {
		return err
	}
	return controlErr
}

type TCPInfo unix.TCPConnectionInfo

func (tcpinfo *TCPInfo) RTT() time.Duration {
	if tcpinfo == nil {
		return 0
	}
	if tcpinfo.Srtt > 0 {
		return time.Duration(tcpinfo.Srtt) * time.Millisecond
	}
	if tcpinfo.Rttcur > 0 {
		return time.Duration(tcpinfo.Rttcur) * time.Millisecond
	}
	return 0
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
		var info *unix.TCPConnectionInfo
		info, err = unix.GetsockoptTCPConnectionInfo(int(fd), syscall.IPPROTO_TCP, unix.TCP_CONNECTION_INFO)
		if err != nil {
			return
		}
		v := TCPInfo(*info)
		tcpinfo = &v
	})
	return
}

func (ci *ConnOps) GetOriginalDST() (addrport netip.AddrPort, err error) {
	if ci == nil {
		return netip.AddrPort{}, errors.ErrUnsupported
	}
	return darwinGetOriginalDST(ci.TCPConn)
}

func darwinGetOriginalDST(conn *net.TCPConn) (addrport netip.AddrPort, err error) {
	if conn == nil {
		return netip.AddrPort{}, errors.ErrUnsupported
	}

	// Keep these local PF ioctl definitions in sync with Apple XNU:
	// https://github.com/apple-oss-distributions/xnu/blob/main/bsd/net/pfvar.h
	// https://github.com/apple-oss-distributions/xnu/blob/main/bsd/net/pf_ioctl.c
	const (
		PF_OUT      = 2
		DIOCNATLOOK = 0xc0544417 // _IOWR('D', 23, struct pfioc_natlook)
	)

	type PFINatLook struct {
		SAddr        [16]byte
		DAddr        [16]byte
		RSAddr       [16]byte
		RDAddr       [16]byte
		SXPort       [4]byte
		DXPort       [4]byte
		RSXPort      [4]byte
		RDXPort      [4]byte
		AF           byte
		Proto        byte
		ProtoVariant byte
		Direction    byte
	}

	raddr := AddrPortFromNetAddr(conn.RemoteAddr())
	laddr := AddrPortFromNetAddr(conn.LocalAddr())
	if !raddr.IsValid() || !laddr.IsValid() {
		err = errors.ErrUnsupported
		return
	}

	var nl PFINatLook
	rip, lip := raddr.Addr(), laddr.Addr()
	switch {
	case rip.Is4() && lip.Is4():
		rip4 := rip.As4()
		lip4 := lip.As4()
		copy(nl.SAddr[:4], rip4[:])
		copy(nl.DAddr[:4], lip4[:])
		nl.AF = unix.AF_INET
	case rip.Is6() && lip.Is6():
		rip6 := rip.As16()
		lip6 := lip.As16()
		copy(nl.SAddr[:], rip6[:])
		copy(nl.DAddr[:], lip6[:])
		nl.AF = unix.AF_INET6
	default:
		err = fmt.Errorf("pf nat lookup: %w", errors.ErrUnsupported)
		return
	}
	binary.BigEndian.PutUint16(nl.SXPort[:2], raddr.Port())
	binary.BigEndian.PutUint16(nl.DXPort[:2], laddr.Port())
	nl.Proto = unix.IPPROTO_TCP
	nl.Direction = PF_OUT

	file, lookupErr := os.OpenFile("/dev/pf", os.O_RDONLY, 0)
	if lookupErr != nil {
		err = fmt.Errorf("pf nat lookup: %w", lookupErr)
		return
	}
	defer file.Close()

	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, file.Fd(), DIOCNATLOOK, uintptr(unsafe.Pointer(&nl)))
	if errno != 0 {
		err = fmt.Errorf("pf nat lookup: %w", errno)
		return
	}

	var addr netip.Addr
	switch nl.AF {
	case unix.AF_INET:
		var v [4]byte
		copy(v[:], nl.RDAddr[:4])
		addr = netip.AddrFrom4(v)
	case unix.AF_INET6:
		addr = netip.AddrFrom16(nl.RDAddr)
	default:
		err = fmt.Errorf("pf nat lookup: %w", errors.ErrUnsupported)
		return
	}
	port := binary.BigEndian.Uint16(nl.RDXPort[:2])
	if !addr.IsValid() || port == 0 {
		err = fmt.Errorf("pf nat lookup: %w", errors.ErrUnsupported)
		return
	}
	addrport = netip.AddrPortFrom(addr, port)
	return
}

func (ci *ConnOps) SetTcpCongestion(name string, values ...any) (err error) {
	return errors.ErrUnsupported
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

func (ci *ConnOps) setTcpMaxPacingRate(rate int) error {
	return errors.ErrUnsupported
}

func darwinTunRun(command string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	data, err := exec.CommandContext(ctx, command, args...).CombinedOutput()
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	msg := strings.TrimSpace(string(data))
	// route(8) exits 0 even when the routing socket refuses the request.
	if err == nil && command == "route" && strings.Contains(msg, "writing to routing socket") {
		err = errors.New("routing socket refused the request")
	}
	return msg, err
}

func darwinIPv4Routes() ([]route.Message, error) {
	b, err := route.FetchRIB(unix.AF_INET, unix.NET_RT_DUMP, 0)
	if err != nil {
		return nil, err
	}
	return route.ParseRIB(unix.NET_RT_DUMP, b)
}

func darwinTunMeshPrefix(m *route.RouteMessage) netip.Prefix {
	// Ignore ephemeral host clones of a covering route.
	if len(m.Addrs) == 0 || (m.Flags&unix.RTF_WASCLONED != 0 && m.Flags&unix.RTF_STATIC == 0) {
		return netip.Prefix{}
	}
	dst, ok := m.Addrs[unix.RTAX_DST].(*route.Inet4Addr)
	if !ok {
		return netip.Prefix{}
	}
	addr := netip.AddrFrom4(dst.IP)
	if m.Flags&unix.RTF_HOST != 0 {
		return netip.PrefixFrom(addr, 32)
	}
	if len(m.Addrs) <= unix.RTAX_NETMASK {
		return netip.Prefix{}
	}
	if addr.IsUnspecified() && darwinDefaultRoute(m) {
		return netip.PrefixFrom(addr, 0)
	}
	mask, ok := m.Addrs[unix.RTAX_NETMASK].(*route.Inet4Addr)
	if !ok {
		return netip.Prefix{}
	}
	ones, bits := net.IPMask(mask.IP[:]).Size()
	if bits != 32 {
		return netip.Prefix{}
	}
	p := netip.PrefixFrom(addr, ones)
	if p != p.Masked() {
		return netip.Prefix{}
	}
	return p
}

func tunMeshLocalRoutes(ifis []net.Interface) ([]tunMeshSubnet, error) {
	msgs, err := darwinIPv4Routes()
	if err != nil {
		return nil, fmt.Errorf("read tun mesh routes: %w", err)
	}
	return darwinTunMeshLocalRoutes(ifis, msgs), nil
}

func darwinTunMeshLocalRoutes(ifis []net.Interface, msgs []route.Message) []tunMeshSubnet {
	names := make(map[int]string, len(ifis))
	for _, ifi := range ifis {
		names[ifi.Index] = ifi.Name
	}
	var routes []tunMeshSubnet
	for _, msg := range msgs {
		m, ok := msg.(*route.RouteMessage)
		if !ok {
			continue
		}
		if p := darwinTunMeshPrefix(m); p.Bits() > 0 {
			routes = append(routes, tunMeshSubnet{prefix: p, name: names[m.Index]})
		}
	}
	return routes
}

func tunMeshDNS(_ string, ip netip.Addr) (func() error, error) {
	return darwinTunMeshDNS(ip, func(script string) (string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "/usr/sbin/scutil")
		cmd.Stdin = strings.NewReader(script)
		out, err := cmd.CombinedOutput()
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		return strings.TrimSpace(string(out)), err
	})
}

func darwinTunMeshDNS(ip netip.Addr, run func(string) (string, error)) (func() error, error) {
	const key = "State:/Network/Service/LinerMesh/DNS"
	const show = "show " + key + "\n"
	// scutil can report an error with a zero exit status. Read the key in
	// a separate invocation, including after removal of an already absent key.
	cleanup := func() error {
		if _, err := run("remove " + key + "\n"); err != nil {
			return fmt.Errorf("scutil remove: %w", err)
		}
		out, err := run(show)
		if err != nil {
			return fmt.Errorf("scutil verify removal: %w", err)
		}
		if strings.TrimSpace(out) != "No such key" {
			return errors.New("scutil did not confirm removal of " + key)
		}
		return nil
	}
	script := "d.init\nd.add ServerAddresses * " + ip.String() + "\n" +
		"d.add SupplementalMatchDomains * liner\nd.add SearchDomains * liner\nset " + key + "\n"
	out, err := run(script)
	if err != nil {
		err = fmt.Errorf("scutil set: %w", err)
	} else if strings.TrimSpace(out) != "" {
		err = fmt.Errorf("scutil set: %s", out)
	} else if out, err = run(show); err != nil {
		err = fmt.Errorf("scutil verify: %w", err)
	} else if !darwinTunMeshDNSMatches(out, ip) {
		err = errors.New("scutil returned unexpected DNS settings for " + key)
	}
	if err != nil {
		if rollback := cleanup(); rollback != nil {
			return cleanup, errors.Join(err, rollback)
		}
		return nil, err
	}
	return cleanup, nil
}

func darwinTunMeshDNSMatches(out string, ip netip.Addr) bool {
	// Match the complete dictionary in any key order. Each array must have
	// exactly one element, so a stale second resolver cannot go unnoticed.
	fields := strings.Fields(out)
	want := map[string]string{"ServerAddresses": ip.String(), "SupplementalMatchDomains": "liner", "SearchDomains": "liner"}
	if len(fields) != 3+8*len(want) || fields[0] != "<dictionary>" || fields[1] != "{" || fields[len(fields)-1] != "}" {
		return false
	}
	for i := 2; i < len(fields)-1; i += 8 {
		key := fields[i]
		if !slices.Equal(fields[i+1:i+8], []string{":", "<array>", "{", "0", ":", want[key], "}"}) {
			return false
		}
		delete(want, key)
	}
	return len(want) == 0
}

func tunMeshBypass(name string, ip netip.Addr) (func() error, error) {
	ifis, err := net.Interfaces()
	if err != nil {
		return nil, fmt.Errorf("list tun mesh bypass interfaces: %w", err)
	}
	return darwinTunMeshBypass(name, ip, ifis, darwinIPv4Routes, darwinTunRun)
}

func darwinTunMeshBypass(name string, ip netip.Addr, ifis []net.Interface, table func() ([]route.Message, error), run func(string, ...string) (string, error)) (func() error, error) {
	if !ip.Is4() {
		return nil, fmt.Errorf("tun mesh bypass requires IPv4: %s", ip)
	}
	// A destination lookup can hit the tun or an old scoped exit. Select the
	// longest physical prefix and check conflicts in the same IPv4 snapshot.
	msgs, err := table()
	if err != nil {
		return nil, fmt.Errorf("read tun mesh bypass routes: %w", err)
	}
	active := make(map[int]net.Interface, len(ifis))
	for _, ifi := range ifis {
		if ifi.Index > 0 && ifi.Name != "" && ifi.Flags&net.FlagUp != 0 && ifi.Flags&net.FlagLoopback == 0 {
			active[ifi.Index] = ifi
		}
	}
	var best netip.Prefix
	var gateway netip.Addr
	var iface net.Interface
	var capture tunMeshSubnet
	var scopedHosts []int
	host := netip.PrefixFrom(ip, 32)
	for _, msg := range msgs {
		m, ok := msg.(*route.RouteMessage)
		if !ok {
			continue
		}
		p := darwinTunMeshPrefix(m)
		if !p.Contains(ip) {
			continue
		}
		if m.Flags&unix.RTF_IFSCOPE != 0 {
			if p == host {
				scopedHosts = append(scopedHosts, m.Index)
			}
			continue
		}
		ifi, ok := active[m.Index]
		usable := ok && m.Flags&unix.RTF_UP != 0 && m.Flags&(unix.RTF_REJECT|unix.RTF_BLACKHOLE|unix.RTF_WASCLONED) == 0
		isTun := ifi.Name == name || strings.HasPrefix(ifi.Name, "utun")
		if p == host {
			// Darwin installs unscoped UCS network /32s for on-link routers
			// and local addresses. They outrank shorter routes on any interface.
			const cloning = unix.RTF_CLONING | unix.RTF_STATIC
			var link *route.LinkAddr
			if len(m.Addrs) > unix.RTAX_GATEWAY {
				link, _ = m.Addrs[unix.RTAX_GATEWAY].(*route.LinkAddr)
			}
			if !usable || isTun || best == host || m.Flags&(cloning|unix.RTF_HOST|unix.RTF_GATEWAY) != cloning ||
				link == nil || link.Index != ifi.Index || (link.Name != "" && link.Name != ifi.Name) {
				return nil, fmt.Errorf("tun mesh bypass %s: route already exists", host)
			}
			best, gateway, iface = host, netip.Addr{}, ifi
			continue
		}
		if !usable {
			continue
		}
		if isTun {
			if p.Bits() > capture.prefix.Bits() {
				capture = tunMeshSubnet{prefix: p, name: ifi.Name}
			}
			continue
		}
		if p.Bits() <= best.Bits() {
			continue
		}
		var next netip.Addr
		if m.Flags&unix.RTF_GATEWAY != 0 {
			gw, ok := m.Addrs[unix.RTAX_GATEWAY].(*route.Inet4Addr)
			if !ok {
				continue
			}
			next = netip.AddrFrom4(gw.IP)
			if next.IsUnspecified() || next.IsLoopback() || next.IsMulticast() || gw.IP == [4]byte{255, 255, 255, 255} {
				continue
			}
		} else if link, ok := m.Addrs[unix.RTAX_GATEWAY].(*route.LinkAddr); ok && link.Index != 0 && link.Index != m.Index {
			continue
		}
		best, gateway, iface = p, next, ifi
	}
	if !best.IsValid() {
		return nil, fmt.Errorf("tun mesh bypass %s: no physical IPv4 route", ip)
	}
	if gateway == ip {
		return nil, fmt.Errorf("tun mesh bypass %s: no direct route to gateway on %s", ip, iface.Name)
	}
	if slices.Contains(scopedHosts, iface.Index) {
		return nil, fmt.Errorf("tun mesh bypass %s/32: scoped route already exists on %s", ip, iface.Name)
	}
	if !gateway.IsValid() && (best == host || iface.Flags&net.FlagPointToPoint == 0) {
		// On ARP links -interface pins our MAC as the peer's. The direct
		// route must beat both current captures and the /1s added at startup.
		if capture.prefix.Bits() >= best.Bits() {
			return nil, fmt.Errorf("tun mesh bypass %s: tun route %s on %s conflicts with direct route %s on %s", ip, capture.prefix, capture.name, best, iface.Name)
		}
		if best.Bits() <= 1 {
			return nil, fmt.Errorf("tun mesh bypass %s: direct route %s on %s cannot outrank /1 capture", ip, best, iface.Name)
		}
		return func() error { return nil }, nil
	}
	add := []string{"-n", "add", "-host", "-proto1", "-proto2", ip.String()}
	del := []string{"-n", "delete", "-host", ip.String()}
	if gateway.IsValid() {
		add = append(add, gateway.String(), "-ifp", iface.Name)
		del = append(del, gateway.String())
	} else {
		add = append(add, "-interface", iface.Name)
		del = append(del, "-interface", iface.Name)
	}
	if msg, err := run("route", add...); err != nil {
		return nil, fmt.Errorf("add tun mesh bypass %s: %w: %s", ip, err, msg)
	}
	done := false
	return func() error {
		if done {
			return nil
		}
		msgs, err := table()
		if err != nil {
			return fmt.Errorf("read tun mesh bypass routes: %w", err)
		}
		for _, msg := range msgs {
			m, ok := msg.(*route.RouteMessage)
			if !ok || m.Flags&(unix.RTF_IFSCOPE|unix.RTF_WASCLONED|unix.RTF_REJECT|unix.RTF_BLACKHOLE) != 0 || darwinTunMeshPrefix(m) != host {
				continue
			}
			const own = unix.RTF_HOST | unix.RTF_STATIC | unix.RTF_PROTO1 | unix.RTF_PROTO2
			if m.Index != iface.Index || m.Flags&own != own || len(m.Addrs) <= unix.RTAX_GATEWAY {
				continue
			}
			if gateway.IsValid() {
				gw, ok := m.Addrs[unix.RTAX_GATEWAY].(*route.Inet4Addr)
				if m.Flags&unix.RTF_GATEWAY == 0 || !ok || gw.IP != gateway.As4() {
					continue
				}
			} else {
				link, ok := m.Addrs[unix.RTAX_GATEWAY].(*route.LinkAddr)
				if m.Flags&unix.RTF_GATEWAY != 0 || !ok || link.Index != iface.Index || (link.Name != "" && link.Name != iface.Name) {
					continue
				}
			}
			if out, err := run("route", del...); err != nil && !strings.Contains(out, "not in table") {
				return fmt.Errorf("delete tun mesh bypass %s: %w: %s", ip, err, out)
			}
			break
		}
		done = true
		return nil
	}, nil
}

func ConfigureTunInterface(name string, addressPrefix netip.Prefix, routePrefixes []netip.Prefix, metric int, bypassPrefixes []netip.Prefix, meshRoutes ...netip.Prefix) (func(), error) {
	if !addressPrefix.Addr().Is4() {
		return nil, errors.ErrUnsupported
	}
	// A later call re-pins the routes that follow the physical network. The tun
	// address and the routes into the tun are already in place then and must
	// stay untouched, so traffic never falls back to the physical interface.
	reconf := false
	if ifi, err := net.InterfaceByName(name); err == nil {
		addrs, _ := ifi.Addrs()
		reconf = slices.ContainsFunc(addrs, func(a net.Addr) bool {
			ipnet, ok := a.(*net.IPNet)
			return ok && ipnet.IP.Equal(net.IP(addressPrefix.Addr().AsSlice()))
		})
	}
	ifis, err := net.Interfaces()
	if err != nil {
		return nil, fmt.Errorf("list tun route interfaces: %w", err)
	}
	return darwinConfigureTunInterface(name, addressPrefix, routePrefixes, bypassPrefixes, reconf, ifis, darwinTunRun, meshRoutes...)
}

func darwinConfigureTunInterface(name string, addressPrefix netip.Prefix, routePrefixes, bypassPrefixes []netip.Prefix, reconf bool, ifis []net.Interface, run func(string, ...string) (string, error), meshRoutes ...netip.Prefix) (func(), error) {
	routeProbeAddr := func(prefix netip.Prefix) netip.Addr {
		addr := prefix.Addr()
		if addr.Is6() && prefix.Bits() < addr.BitLen() {
			// The first addresses of ::/1 are loopback and ::/96, which carry
			// their own routes, so probe the middle of the prefix instead.
			b := addr.As16()
			b[prefix.Bits()/8] |= 0x80 >> (prefix.Bits() % 8)
			return netip.AddrFrom16(b)
		}
		if prefix.Bits() < addr.BitLen() {
			if next := addr.Next(); next.IsValid() && prefix.Contains(next) {
				addr = next
			}
		}
		return addr
	}
	type tunRoute struct {
		prefix netip.Prefix
		scoped bool
	}
	type scopedRoute struct {
		prefix netip.Prefix
		iface  string
	}
	var addedBypass [][]string
	var addedRoutes []tunRoute
	var keptRoutes []tunRoute
	var addedScopedRoutes []scopedRoute
	parseRouteGetPrefix := func(msg string) (netip.Prefix, bool) {
		var destination, mask string
		for line := range strings.Lines(msg) {
			key, value, ok := strings.Cut(strings.TrimSpace(line), ":")
			if !ok {
				continue
			}
			switch strings.TrimSpace(key) {
			case "destination":
				destination = strings.TrimSpace(value)
			case "mask":
				mask = strings.TrimSpace(value)
			}
		}
		if destination == "" {
			return netip.Prefix{}, false
		}
		if prefix, err := netip.ParsePrefix(destination); err == nil {
			return prefix.Masked(), true
		}
		if destination == "default" {
			// route get prints 0.0.0.0/1 as "destination: default" with "mask: 128.0.0.0".
			if mask == "" || mask == "default" {
				return netip.PrefixFrom(netip.AddrFrom4([4]byte{}), 0), true
			}
			destination = "0.0.0.0"
		}
		addr, err := netip.ParseAddr(destination)
		if err != nil {
			return netip.Prefix{}, false
		}
		bits := addr.BitLen()
		if addr.Is6() {
			// route get prints ::/1 as "destination: ::" with "mask: 8000::",
			// and the default route with "mask: default".
			switch ip, err := netip.ParseAddr(mask); {
			case mask == "default":
				bits = 0
			case err == nil && ip.Is6():
				raw := ip.As16()
				if ones, size := net.IPMask(raw[:]).Size(); size == 128 {
					bits = ones
				}
			}
			return netip.PrefixFrom(addr, bits).Masked(), true
		}
		if mask != "" && mask != "default" {
			if ip, err := netip.ParseAddr(mask); err == nil && ip.Is4() {
				raw := ip.As4()
				if ones, size := net.IPMask(raw[:]).Size(); size == 32 {
					bits = ones
				}
			} else if value, err := strconv.ParseUint(strings.TrimPrefix(mask, "0x"), 16, 32); err == nil {
				var raw [4]byte
				binary.BigEndian.PutUint32(raw[:], uint32(value))
				if ones, size := net.IPMask(raw[:]).Size(); size == 32 {
					bits = ones
				}
			}
		}
		return netip.PrefixFrom(addr, bits).Masked(), true
	}
	routeHasFlags := func(msg string, flags ...string) bool {
		for line := range strings.Lines(msg) {
			key, value, ok := strings.Cut(strings.TrimSpace(line), ":")
			if !ok || strings.TrimSpace(key) != "flags" {
				continue
			}
			value = "," + strings.Trim(strings.TrimSpace(value), "<>") + ","
			for _, flag := range flags {
				if !strings.Contains(value, ","+flag+",") {
					return false
				}
			}
			return true
		}
		return false
	}
	hasScopedRoute := func(prefix netip.Prefix, iface string) bool {
		probeAddr := routeProbeAddr(prefix)
		args := []string{"-n", "get"}
		if probeAddr.Is6() {
			args = append(args, "-inet6")
		}
		target := probeAddr.String()
		if prefix.Bits() == 0 {
			target = "default"
		}
		msg, err := run("route", append(args, "-ifscope", iface, target)...)
		if err != nil {
			return false
		}
		var routeIface, routeIfscope string
		for line := range strings.Lines(msg) {
			key, value, ok := strings.Cut(strings.TrimSpace(line), ":")
			if !ok {
				continue
			}
			switch strings.TrimSpace(key) {
			case "interface":
				routeIface = strings.TrimSpace(value)
			case "ifscope":
				routeIfscope = strings.TrimSpace(value)
			}
		}
		switch {
		case routeIfscope != "":
			if routeIfscope != iface {
				return false
			}
		case routeIface != iface:
			return false
		}
		got, ok := parseRouteGetPrefix(msg)
		if !ok || got != prefix.Masked() || !routeHasFlags(msg, "IFSCOPE") {
			return false
		}
		// A scoped default can also belong to macOS. Only remove our tagged
		// static entries, never a system default or an unscoped fallback.
		if prefix.Bits() == 0 {
			return routeHasFlags(msg, "STATIC", "PROTO1", "PROTO2")
		}
		return routeHasFlags(msg, "STATIC")
	}
	deleteScopedRoute := func(prefix netip.Prefix, iface string) error {
		for range 8 {
			if !hasScopedRoute(prefix, iface) {
				return nil
			}
			args := []string{"-n", "delete"}
			if prefix.Addr().Is6() {
				args = append(args, "-inet6")
			}
			target := prefix.Masked().String()
			if prefix.Bits() == 0 {
				target = "default"
			}
			args = append(args, "-net", "-ifscope", iface, target)
			if msg, err := run("route", args...); err != nil && hasScopedRoute(prefix, iface) {
				return fmt.Errorf("route %s: %w: %s", strings.Join(args, " "), err, msg)
			}
		}
		if hasScopedRoute(prefix, iface) {
			return fmt.Errorf("route -n delete -net -ifscope %s %s: scoped route still exists after 8 attempts", iface, prefix.Masked())
		}
		return nil
	}
	// dropEscapeRoutes deletes the scoped escape routes for route on every
	// physical interface but keep.
	dropEscapeRoutes := func(route netip.Prefix, keep string) {
		for _, ifi := range ifis {
			if ifi.Name == keep || ifi.Name == name || ifi.Flags&(net.FlagLoopback|net.FlagPointToPoint) != 0 {
				continue
			}
			if err := deleteScopedRoute(route, ifi.Name); err != nil {
				log.Warn().Err(err).Str("tun_name", name).Str("tun_route", route.String()).Str("tun_route_iface", ifi.Name).Msg("delete tun scoped route failed")
			}
		}
	}
	trackScopedRoute := func(route scopedRoute) {
		if !slices.Contains(addedScopedRoutes, route) {
			addedScopedRoutes = append(addedScopedRoutes, route)
		}
	}
	cleanup := func() {
		remove := func(args ...string) {
			if msg, err := run("route", args...); err != nil {
				log.Warn().Err(err).Str("tun_name", name).Strs("cmd_args", args).Str("output", msg).Msg("delete tun route failed")
			}
		}
		for i := len(addedScopedRoutes) - 1; i >= 0; i-- {
			route := addedScopedRoutes[i]
			if err := deleteScopedRoute(route.prefix, route.iface); err != nil {
				log.Warn().Err(err).Str("tun_name", name).Str("tun_route", route.prefix.String()).Str("tun_route_iface", route.iface).Msg("delete tun scoped route failed")
			}
		}
		for i := len(addedRoutes) - 1; i >= 0; i-- {
			route := addedRoutes[i]
			dst := route.prefix.Masked().String()
			args := []string{"-n", "delete"}
			if route.prefix.Addr().Is6() {
				args = append(args, "-inet6")
			}
			args = append(args, "-net")
			if route.scoped {
				args = append(args, "-ifscope", name)
			}
			remove(append(args, dst, "-interface", name)...)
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

	var args []string
	if !reconf {
		mask := net.IP(net.CIDRMask(addressPrefix.Bits(), 32)).String()
		ip := addressPrefix.Addr().String()
		args = []string{name, "inet", ip, ip, "netmask", mask, "up"}
		if msg, err := run("ifconfig", args...); err != nil {
			return nil, fmt.Errorf("set tun address: ifconfig %s: %w: %s", strings.Join(args, " "), err, msg)
		}
		if slices.ContainsFunc(routePrefixes, func(prefix netip.Prefix) bool { return prefix.Addr().Is6() }) {
			// A utun has no IPv6 until it gets an inet6 address, and the kernel
			// refuses inet6 routes into it with ENETUNREACH. The address goes
			// away with the utun, so it needs no cleanup.
			args = []string{name, "inet6", "fdfe:dcba:9876::1", "prefixlen", "126", "alias"}
			if msg, err := run("ifconfig", args...); err != nil {
				return nil, fmt.Errorf("set tun ipv6 address: ifconfig %s: %w: %s", strings.Join(args, " "), err, msg)
			}
		}
		args = []string{name, "up"}
		if msg, err := run("ifconfig", args...); err != nil {
			return nil, fmt.Errorf("set tun link up: ifconfig %s: %w: %s", strings.Join(args, " "), err, msg)
		}
	}

	routeGet := func(inet6 bool, target string) (gateway, iface, msg string, err error) {
		args := []string{"-n", "get"}
		if inet6 {
			args = append(args, "-inet6")
		}
		msg, err = run("route", append(args, target)...)
		if err != nil {
			return
		}
		for line := range strings.Lines(msg) {
			key, value, ok := strings.Cut(strings.TrimSpace(line), ":")
			if !ok {
				continue
			}
			switch strings.TrimSpace(key) {
			case "gateway":
				gateway = strings.TrimSpace(value)
			case "interface":
				iface = strings.TrimSpace(value)
			case "ifscope":
				if iface == "" {
					iface = strings.TrimSpace(value)
				}
			}
		}
		return
	}
	lookupRoute := func(prefix netip.Prefix) (probeAddr netip.Addr, gateway, iface, msg string, err error) {
		probeAddr = routeProbeAddr(prefix)
		gateway, iface, msg, err = routeGet(probeAddr.Is6(), probeAddr.String())
		return
	}
	// Read the physical gateway once per family, even during a re-pin.
	var physical [2]struct {
		gateway, iface string
		err            error
		done           bool
		missing        bool
	}
	lookupDefault := func(inet6 bool) (string, string, error) {
		p := &physical[btoi(inet6)]
		if !p.done {
			p.done = true
			gateway, iface, msg, err := routeGet(inet6, "default")
			if err == nil && routeHasFlags(msg, "IFSCOPE") {
				// Even an unscoped RTM_GET can return our old scoped default.
				// Read the unscoped row instead of re-pinning the old gateway.
				family := "inet"
				if inet6 {
					family = "inet6"
				}
				table, e := run("netstat", "-nr", "-f", family)
				if e != nil {
					p.err = fmt.Errorf("netstat -nr -f %s: %w", family, e)
					return "", "", p.err
				}
				gateway, iface = "", ""
				for line := range strings.Lines(table) {
					if !strings.HasPrefix(line, "default ") {
						continue
					}
					fields := strings.Fields(line)
					if len(fields) >= 4 && !strings.Contains(fields[2], "I") {
						gateway, iface = fields[1], fields[3]
						break
					}
				}
				p.missing = iface == ""
			}
			switch {
			case err != nil:
				p.missing = strings.Contains(msg, "not in table")
				p.err = fmt.Errorf("route -n get default: %w: %s", err, msg)
			case iface == "" || iface == name:
				p.err = fmt.Errorf("route -n get default: no physical default route: %s", msg)
			default:
				p.gateway, p.iface = gateway, iface
			}
		}
		return p.gateway, p.iface, p.err
	}

	var split [2]int
	routes := make([]netip.Prefix, 0, len(routePrefixes))
	var escapes []netip.Prefix
	for _, route := range routePrefixes {
		route = route.Masked()
		if slices.Contains(routes, route) {
			continue
		}
		routes = append(routes, route)
		if slices.Contains(meshRoutes, route) {
			continue
		}
		escapes = append(escapes, route)
		if route.Bits() == 1 {
			split[btoi(route.Addr().Is6())]++
		}
	}
	if !reconf && len(escapes) != 0 {
		// A run that ended without cleanup, a crash or a kill, leaves its
		// escape routes behind, still naming the gateway of the network it ran
		// on. Lookups below would find them and pin the gone gateway again, so
		// drop them before any lookup.
		for _, route := range escapes {
			dropEscapeRoutes(route, "")
		}
		// A previous run may have captured a different address family. For
		// unconfigured families only migrate a complete legacy pair.
		for family, pair := range [][2]string{{"0.0.0.0/1", "128.0.0.0/1"}, {"::/1", "8000::/1"}} {
			lo, hi := netip.MustParsePrefix(pair[0]), netip.MustParsePrefix(pair[1])
			dropEscapeRoutes(netip.PrefixFrom(lo.Addr(), 0), "")
			if split[family] != 0 || slices.Contains(meshRoutes, lo) || slices.Contains(meshRoutes, hi) {
				continue
			}
			for _, ifi := range ifis {
				if ifi.Name == name || ifi.Flags&(net.FlagPointToPoint|net.FlagLoopback) != 0 {
					continue
				}
				if !hasScopedRoute(lo, ifi.Name) || !hasScopedRoute(hi, ifi.Name) {
					continue
				}
				for _, prefix := range []netip.Prefix{lo, hi} {
					if err := deleteScopedRoute(prefix, ifi.Name); err != nil {
						log.Warn().Err(err).Str("tun_name", name).Str("tun_route", prefix.String()).Str("tun_route_iface", ifi.Name).Msg("delete tun scoped route failed")
					}
				}
			}
		}
	}

	for _, prefix := range bypassPrefixes {
		if prefix.Addr().IsLoopback() {
			continue
		}
		inet6 := prefix.Addr().Is6()
		host := prefix.Bits() == prefix.Addr().BitLen()
		dst := []string{"-host", prefix.Addr().String()}
		if !host {
			dst = []string{"-net", prefix.Masked().String()}
		}
		if inet6 {
			dst = append([]string{"-inet6"}, dst...)
		}
		delargs := append([]string{"-n", "delete"}, dst...)
		probeAddr, gateway, iface, msg, err := lookupRoute(prefix)
		// An exact static gateway route on a physical interface is treated
		// as a pin from an earlier run. After a network change the old
		// gateway fails with EADDRNOTAVAIL, so look the route up again.
		pinned := err != nil && host
		if got, ok := parseRouteGetPrefix(msg); err == nil && ok && got == prefix.Masked() && iface != name {
			if !slices.ContainsFunc(ifis, func(ifi net.Interface) bool {
				return ifi.Name == iface && ifi.Flags&(net.FlagPointToPoint|net.FlagLoopback) == 0
			}) {
				continue
			}
			pinned = routeHasFlags(msg, "GATEWAY", "STATIC")
		}
		if pinned {
			run("route", delargs...)
			probeAddr, gateway, iface, msg, err = lookupRoute(prefix)
		}
		if err == nil && (iface == name || routeHasFlags(msg, "IFSCOPE", "PROTO1", "PROTO2")) {
			// The tun or a cloned escape route hides the physical gateway.
			if gateway, iface, err = lookupDefault(inet6); err != nil {
				msg = err.Error()
			}
		}
		if err != nil {
			if inet6 {
				// A network without IPv6 has no way out for it; the IPv4 routes
				// still carry the upstream connections.
				log.Warn().Err(err).Str("tun_name", name).Str("tun_route", prefix.String()).Str("output", msg).Msg("skip tun ipv6 bypass route")
				continue
			}
			// DHCP may not have installed a default yet. Capture traffic now;
			// the egress watch pins these hosts once the gateway appears.
			if !reconf && len(routes) != 0 && strings.Contains(msg, "not in table") {
				lookupDefault(false)
				if physical[0].missing {
					continue
				}
			}
			return nil, fmt.Errorf("set tun bypass route: route -n get %s: %w: %s", probeAddr, err, msg)
		}
		args = append([]string{"-n", "add"}, dst...)
		if gateway != "" && !strings.HasPrefix(gateway, "link#") {
			args = append(args, gateway)
		} else if iface != "" {
			args = append(args, "-interface", iface)
		} else if indexText, ok := strings.CutPrefix(gateway, "link#"); ok {
			index, err := strconv.Atoi(indexText)
			if err != nil {
				return nil, fmt.Errorf("set tun bypass route: route to %s has invalid link gateway %s: %w", probeAddr, gateway, err)
			}
			ifi, err := net.InterfaceByIndex(index)
			if err != nil {
				return nil, fmt.Errorf("set tun bypass route: route to %s has invalid link gateway %s: %w", probeAddr, gateway, err)
			}
			args = append(args, "-interface", ifi.Name)
		} else {
			return nil, fmt.Errorf("set tun bypass route: route to %s has no gateway or interface: %s", probeAddr, msg)
		}
		if msg, err := run("route", args...); err != nil {
			if !strings.Contains(msg, "File exists") {
				return nil, fmt.Errorf("set tun bypass route: route %s: %w: %s", strings.Join(args, " "), err, msg)
			}
			// A connected subnet or a cloned neighbor belongs to the system.
			_, gw, dev, existing, err := lookupRoute(prefix)
			got, found := parseRouteGetPrefix(existing)
			if err != nil || !found || got != prefix.Masked() || dev != iface || gw != gateway ||
				!routeHasFlags(existing, "GATEWAY", "STATIC") || routeHasFlags(existing, "CLONING") ||
				routeHasFlags(existing, "WASCLONED") || routeHasFlags(existing, "LLINFO") {
				continue
			}
		}
		args[1] = "delete"
		addedBypass = append(addedBypass, args)
	}

	var handled [2]bool
	for _, route := range routes {
		// A network without IPv6 has no IPv6 escape routes; that must not fail a
		// re-pin, which would stall the IPv4 traffic as well.
		inet6 := route.Addr().Is6()
		family := btoi(inet6)
		mesh := slices.Contains(meshRoutes, route)
		// A scoped 128/1 overrides even the connected LAN on the primary
		// interface. Keep both capture halves, but use one scoped default
		// for IP_BOUND_IF sockets, which otherwise fail with ENETUNREACH.
		useDefault := route.Bits() == 1 && split[family] == 2
		var gateway, iface string
		var lookupErr error
		if !mesh && !useDefault {
			_, gateway, iface, _, lookupErr = lookupRoute(route)
		}
		if useDefault || (lookupErr == nil && iface == name) {
			// Already captured by the tun, so the way out is the physical default route.
			if gateway, iface, lookupErr = lookupDefault(inet6); lookupErr != nil && reconf && !inet6 {
				return nil, fmt.Errorf("set tun scoped escape route %s: %w", route, lookupErr)
			}
		}

		args = []string{"-n", "add"}
		if route.Addr().Is6() {
			args = append(args, "-inet6")
		}
		args = append(args, "-net", route.String(), "-interface", name)

		if !reconf && !mesh {
			delargs := append([]string(nil), args...)
			delargs[1] = "delete"
			run("route", delargs...)
			// Older builds added ifscoped copies; remove them to keep split defaults single.
			if err := deleteScopedRoute(route, name); err != nil {
				return nil, fmt.Errorf("delete old tun ifscoped route %s on %s: %w", route, name, err)
			}
		}

		if msg, err := run("route", args...); err != nil {
			if mesh && !reconf || !strings.Contains(msg, "File exists") {
				return nil, fmt.Errorf("set tun route: route %s: %w: %s", strings.Join(args, " "), err, msg)
			}
			if !reconf {
				continue
			}
		}
		// Even a repaired /1 must survive a later failure in this re-pin.
		if reconf {
			keptRoutes = append(keptRoutes, tunRoute{route, false})
		} else {
			addedRoutes = append(addedRoutes, tunRoute{route, false})
		}
		if mesh {
			continue
		}

		if useDefault {
			if handled[family] {
				continue
			}
			route = netip.PrefixFrom(route.Addr(), 0).Masked()
			if reconf && lookupErr != nil && physical[family].missing {
				// IPv6 disappeared. The next cleanup will no longer own its exit.
				dropEscapeRoutes(route, "")
				handled[family] = true
			}
		}
		if lookupErr == nil && iface != "" && iface != name {
			if reconf && !hasScopedRoute(route, iface) {
				// The physical interface changed; the escape routes left on the
				// old one would keep breaking sockets bound to it.
				dropEscapeRoutes(route, iface)
			}
			if err := deleteScopedRoute(route, iface); err != nil {
				return nil, fmt.Errorf("delete old tun scoped escape route %s on %s: %w", route, iface, err)
			}
			scopedArgs := []string{"-n", "add"}
			if inet6 {
				scopedArgs = append(scopedArgs, "-inet6")
			}
			scopedArgs = append(scopedArgs, "-net", "-ifscope", iface)
			if useDefault {
				scopedArgs = append(scopedArgs, "-proto1", "-proto2", "default")
			} else {
				scopedArgs = append(scopedArgs, route.String())
			}
			if gateway != "" && !strings.HasPrefix(gateway, "link#") {
				scopedArgs = append(scopedArgs, gateway)
			} else {
				scopedArgs = append(scopedArgs, "-interface", iface)
			}
			if msg, err := run("route", scopedArgs...); err != nil {
				if strings.Contains(msg, "File exists") {
					if useDefault {
						// Leave an existing system scoped default in place.
						handled[family] = true
						continue
					}
					if err := deleteScopedRoute(route, iface); err != nil {
						return nil, fmt.Errorf("delete existing tun scoped escape route %s on %s: %w", route, iface, err)
					}
					msg, err = run("route", scopedArgs...)
				}
				if err != nil {
					if reconf && !inet6 {
						return nil, fmt.Errorf("set tun scoped escape route: route %s: %w: %s", strings.Join(scopedArgs, " "), err, msg)
					}
					log.Warn().Err(err).Str("tun_name", name).Str("tun_route", route.String()).Str("tun_route_iface", iface).Str("tun_route_gateway", gateway).Str("command", "route "+strings.Join(scopedArgs, " ")).Str("output", msg).Msg("set tun scoped escape route failed")
					continue
				}
			}
			if useDefault {
				handled[family] = true
			}
			trackScopedRoute(scopedRoute{route, iface})
		}
	}

	addedRoutes = append(addedRoutes, keptRoutes...)
	ok = true
	return cleanup, nil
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

	written := copy(argv0, name+strings.Repeat("\x00", n+1-len(name)))
	if written < len(argv0) {
		argv0[written] = 0
	}

	return nil
}

func KillPid(pid int, sig syscall.Signal) error {
	return syscall.Kill(pid, sig)
}

func GetLinerUINotifyFile() (*os.File, error) {
	fd, err := unix.FcntlInt(2, unix.F_DUPFD_CLOEXEC, 3)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), "liner-ui-notify"), nil
}

func RedirectOutputToFile(filename string, flag int) error {
	file, err := os.OpenFile(filename, os.O_WRONLY|os.O_CREATE|flag, 0644)
	if err != nil {
		return err
	}
	defer file.Close()
	if err := syscall.Dup2(int(file.Fd()), 1); err != nil {
		return err
	}
	if err := syscall.Dup2(int(file.Fd()), 2); err != nil {
		return err
	}
	return nil
}

func AppendSetSidToSysProcAttr(old *syscall.SysProcAttr, uid, gid int) *syscall.SysProcAttr {
	return old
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
