//go:build windows

package main

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"math/bits"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/user"
	"slices"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/phuslu/log"
	"golang.org/x/sys/windows"
)

var _ = fmt.Printf // for debugging log

type ListenConfig struct {
	ReusePort   bool
	FastOpen    bool
	DeferAccept bool
	Transparent bool
}

func (ln ListenConfig) Listen(ctx context.Context, network, address string) (net.Listener, error) {
	return net.Listen(network, address)
}

func (ln ListenConfig) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	laddr, err := net.ResolveUDPAddr(network, address)
	if err != nil {
		return nil, err
	}

	return net.ListenUDP(network, laddr)
}

type DailerController struct {
	Interface   string
	Transparent bool
}

func (dc DailerController) Control(network, address string, c syscall.RawConn) (err error) {
	if dc.Transparent {
		return errors.ErrUnsupported
	}
	if dc.Interface == "" {
		return nil
	}

	if ip, _ := netip.ParseAddr(dc.Interface); ip.IsValid() {
		// LocalDialer passes IP bindings through net.Dialer.LocalAddr.
		// Binding here would conflict with Go's ConnectEx setup bind.
		return nil
	}

	var controlErr error
	if err = c.Control(func(fd uintptr) {
		controlErr = dc.bindHandleToInterface(windows.Handle(fd), network, address)
	}); err != nil {
		return err
	}
	return controlErr
}

func (dc DailerController) bindHandleToInterface(handle windows.Handle, network, address string) error {
	name := strings.TrimSpace(dc.Interface)
	if name == "" {
		return errors.New("empty interface name")
	}
	size := uint32(15 * 1024)
	var ipv4Idx, ipv6Idx uint32
	for {
		buf := make([]byte, size)
		adapter := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))
		err := windows.GetAdaptersAddresses(syscall.AF_UNSPEC, windows.GAA_FLAG_INCLUDE_PREFIX, 0, adapter, &size)
		if err == nil {
			for aa := adapter; aa != nil; aa = aa.Next {
				friendly := windows.UTF16PtrToString(aa.FriendlyName)
				adapterName := windows.BytePtrToString(aa.AdapterName)
				if strings.EqualFold(name, friendly) || strings.EqualFold(name, adapterName) {
					ipv4Idx = aa.IfIndex
					ipv6Idx = aa.Ipv6IfIndex
					if ipv4Idx == 0 {
						ipv4Idx = ipv6Idx
					}
					if ipv6Idx == 0 {
						ipv6Idx = ipv4Idx
					}
					if ipv4Idx == 0 && ipv6Idx == 0 {
						return fmt.Errorf("interface %s has no usable index", dc.Interface)
					}
					goto indicesReady
				}
			}
			return fmt.Errorf("network interface not found: %s", dc.Interface)
		}
		if err != syscall.ERROR_BUFFER_OVERFLOW {
			return os.NewSyscallError("GetAdaptersAddresses", err)
		}
	}

indicesReady:
	family := byte(0)
	switch strings.ToLower(network) {
	case "tcp4", "udp4":
		family = 4
	case "tcp6", "udp6":
		family = 6
	default:
		host, _, err := net.SplitHostPort(address)
		if err == nil {
			if addr, perr := netip.ParseAddr(host); perr == nil {
				if addr.Is6() && !addr.Is4In6() {
					family = 6
				} else {
					family = 4
				}
			}
		}
	}

	const (
		IP_UNICAST_IF   = 31
		IPV6_UNICAST_IF = 31
	)

	setIPv4 := family != 6 && ipv4Idx != 0
	setIPv6 := family != 4 && ipv6Idx != 0
	if setIPv4 {
		if err := windows.SetsockoptInt(handle, int(syscall.IPPROTO_IP), IP_UNICAST_IF, int(bits.ReverseBytes32(ipv4Idx))); err != nil {
			switch err {
			case windows.WSAEINVAL, windows.WSAENOPROTOOPT, windows.WSAEFAULT:
				// ignored; OS doesn't support the option for this socket
			default:
				return os.NewSyscallError("setsockopt IP_UNICAST_IF", err)
			}
		}
	}
	if setIPv6 {
		if err := windows.SetsockoptInt(handle, int(windows.IPPROTO_IPV6), IPV6_UNICAST_IF, int(ipv6Idx)); err != nil {
			switch err {
			case windows.WSAEINVAL, windows.WSAENOPROTOOPT, windows.WSAEFAULT:
				// ignored; OS doesn't support the option for this socket
			default:
				return os.NewSyscallError("setsockopt IPV6_UNICAST_IF", err)
			}
		}
	}
	if !setIPv4 && !setIPv6 {
		return errors.New("no interface index available for requested family")
	}
	return nil
}

// TCPInfo mirrors the TCP_INFO_v0 structure that SIO_TCP_INFO returns on
// Windows. Only commonly used counters are exposed so templates can inspect
// basic congestion and RTT data similar to other platforms.
type TCPInfo struct {
	State             uint32  // TCPSTATE (通常是 enum -> ULONG)
	Mss               uint32  // ULONG
	ConnectionTimeMs  uint64  // ULONG64
	TimestampsEnabled uint8   // BOOLEAN (UCHAR)
	_                 [3]byte // padding 对齐到 4 字节

	RttUs         uint32 // ULONG
	MinRttUs      uint32 // ULONG
	BytesInFlight uint32 // ULONG
	Cwnd          uint32 // ULONG
	SndWnd        uint32 // ULONG
	RcvWnd        uint32 // ULONG
	RcvBuf        uint32 // ULONG

	BytesOut uint64 // ULONG64
	BytesIn  uint64 // ULONG64

	BytesReordered  uint32 // ULONG
	BytesRetrans    uint32 // ULONG
	FastRetrans     uint32 // ULONG
	DupAcksIn       uint32 // ULONG
	TimeoutEpisodes uint32 // ULONG

	SynRetrans uint8   // UCHAR
	_          [3]byte // padding (结构体对齐)
}

func (tcpinfo *TCPInfo) RTT() time.Duration {
	if tcpinfo == nil || tcpinfo.RttUs == 0 {
		return 0
	}
	return time.Duration(tcpinfo.RttUs) * time.Microsecond
}

func (ci *ConnOps) GetTcpInfo() (tcpinfo *TCPInfo, err error) {
	if ci == nil || ci.TCPConn == nil || ci.TCPConn.RemoteAddr() == nil {
		return
	}

	const SIO_TCP_INFO uint32 = windows.IOC_INOUT | windows.IOC_VENDOR | 39

	var c syscall.RawConn
	c, err = ci.TCPConn.SyscallConn()
	if err != nil {
		return
	}
	err = c.Control(func(fd uintptr) {
		var info TCPInfo
		var version uint32 = 0 // TCP_INFO_v0
		var bytesReturned uint32
		errno := windows.WSAIoctl(
			windows.Handle(fd),
			SIO_TCP_INFO,
			(*byte)(unsafe.Pointer(&version)),
			uint32(unsafe.Sizeof(version)),
			(*byte)(unsafe.Pointer(&info)),
			uint32(unsafe.Sizeof(info)),
			&bytesReturned,
			nil,
			0,
		)
		if errno != nil {
			err = os.NewSyscallError("WSAIoctl SIO_TCP_INFO", errno)
			return
		}
		tcpinfo = &info
	})
	return
}

func (ci *ConnOps) GetOriginalDST() (addrport netip.AddrPort, err error) {
	return netip.AddrPort{}, errors.ErrUnsupported
}

func (ci *ConnOps) SetTcpCongestion(name string, values ...any) (err error) {
	if ci == nil || ci.TCPConn == nil {
		return errors.ErrUnsupported
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return errors.New("empty congestion algorithm")
	}
	alg, err := windows.UTF16FromString(name)
	if err != nil {
		return err
	}
	var c syscall.RawConn
	c, err = ci.TCPConn.SyscallConn()
	if err != nil {
		return err
	}
	err = c.Control(func(fd uintptr) {
		sz := int32(len(alg) * int(unsafe.Sizeof(alg[0])))
		if sz == 0 {
			err = errors.New("invalid congestion algorithm buffer")
			return
		}
		b := (*byte)(unsafe.Pointer(&alg[0]))
		err = windows.Setsockopt(
			windows.Handle(fd),
			int32(syscall.IPPROTO_TCP),
			int32(windows.TCP_CONGESTION_ALGORITHM),
			b,
			sz,
		)
		if err != nil {
			err = os.NewSyscallError("setsockopt IPPROTO_TCP TCP_CONGESTION_ALGORITHM "+name, err)
		}
	})
	return
}

func (ci *ConnOps) setTcpNotsentLowat(n int) error {
	return errors.ErrUnsupported
}

func (ci *ConnOps) setTcpMaxPacingRate(rate int) error {
	return errors.ErrUnsupported
}

type windowsIPv4Route struct {
	prefix                         netip.Prefix
	next                           netip.Addr
	index, metric, interfaceMetric uint32
	name, adapter                  string
	up                             bool
}

func windowsIPv4Routes() ([]windowsIPv4Route, error) {
	size := uint32(15 * 1024)
	adapters := make(map[uint32]*windows.IpAdapterAddresses)
	for {
		buf := make([]byte, size)
		adapter := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))
		err := windows.GetAdaptersAddresses(syscall.AF_INET, windows.GAA_FLAG_INCLUDE_PREFIX, 0, adapter, &size)
		if err == nil {
			for aa := adapter; aa != nil; aa = aa.Next {
				if aa.IfIndex != 0 {
					adapters[aa.IfIndex] = aa
				}
			}
			break
		}
		if err != syscall.ERROR_BUFFER_OVERFLOW {
			return nil, os.NewSyscallError("GetAdaptersAddresses", err)
		}
	}

	var table *windows.MibIpForwardTable2
	if err := windows.GetIpForwardTable2(syscall.AF_INET, &table); err != nil {
		return nil, os.NewSyscallError("GetIpForwardTable2", err)
	}
	defer windows.FreeMibTable(unsafe.Pointer(table))

	addrFromSockaddr := func(sa windows.RawSockaddrInet) netip.Addr {
		if sa.Family != syscall.AF_INET {
			return netip.Addr{}
		}
		raw := (*windows.RawSockaddrInet4)(unsafe.Pointer(&sa))
		return netip.AddrFrom4(raw.Addr)
	}
	routes := make([]windowsIPv4Route, 0, len(table.Rows()))
	for _, row := range table.Rows() {
		dst := addrFromSockaddr(row.DestinationPrefix.Prefix)
		if !dst.IsValid() || row.DestinationPrefix.PrefixLength > 32 {
			continue
		}
		r := windowsIPv4Route{
			prefix: netip.PrefixFrom(dst, int(row.DestinationPrefix.PrefixLength)).Masked(),
			next:   addrFromSockaddr(row.NextHop),
			index:  row.InterfaceIndex,
			metric: row.Metric,
		}
		if row.NextHop.Family == 0 {
			r.next = netip.IPv4Unspecified()
		}
		if aa := adapters[r.index]; aa != nil {
			r.name = windows.UTF16PtrToString(aa.FriendlyName)
			r.adapter = windows.BytePtrToString(aa.AdapterName)
			r.interfaceMetric = aa.Ipv4Metric
			r.up = aa.OperStatus == windows.IfOperStatusUp
		}
		routes = append(routes, r)
	}
	return routes, nil
}

func windowsNetsh(args ...string) (string, error) {
	data, err := exec.Command("netsh", args...).CombinedOutput()
	return strings.TrimSpace(string(data)), err
}

func tunMeshLocalRoutes(ifis []net.Interface) ([]tunMeshSubnet, error) {
	rows, err := windowsIPv4Routes()
	if err != nil {
		return nil, fmt.Errorf("read tun mesh routes: %w", err)
	}
	return windowsTunMeshLocalRoutes(ifis, rows), nil
}

func windowsTunMeshLocalRoutes(ifis []net.Interface, rows []windowsIPv4Route) []tunMeshSubnet {
	names := make(map[uint32]string, len(ifis))
	for _, ifi := range ifis {
		names[uint32(ifi.Index)] = ifi.Name
	}
	var routes []tunMeshSubnet
	for _, r := range rows {
		if r.prefix.Addr().Is4() && r.prefix.Bits() > 0 {
			routes = append(routes, tunMeshSubnet{prefix: r.prefix, name: cmp.Or(r.name, names[r.index])})
		}
	}
	return routes
}

func tunMeshDNS(name string, ip netip.Addr) (func() error, error) {
	ifi, err := net.InterfaceByName(name)
	if err != nil {
		return nil, fmt.Errorf("find tun DNS interface: %w", err)
	}
	return windowsTunMeshDNS(*ifi, ip, net.Interfaces, func(args ...string) error {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "powershell", args...)
		cmd.WaitDelay = time.Second
		out, err := cmd.CombinedOutput()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
		}
		return nil
	})
}

func windowsTunMeshDNS(ifi net.Interface, ip netip.Addr, interfaces func() ([]net.Interface, error), run func(...string) error) (func() error, error) {
	if !ip.Is4() || ifi.Index <= 0 {
		return nil, errors.New("invalid tun mesh DNS address or interface index")
	}
	ps := func(script string) error {
		return run("-NoProfile", "-NonInteractive", "-Command", "$ErrorActionPreference = 'Stop'; "+script)
	}
	const comment = "LinerMeshDNS"
	const rules = "Get-DnsClientNrptRule | Where-Object { $_.Comment -eq '" + comment + "' }"
	const remove = rules + " | ForEach-Object { Remove-DnsClientNrptRule -Name $_.Name -Force }; " +
		"if (" + rules + ") { throw 'Liner NRPT rule still present' }"
	set := fmt.Sprintf("Set-DnsClient -InterfaceIndex %d ", ifi.Index)
	nrpt, suffix := true, false
	cleanup := func() error {
		var err error
		if nrpt {
			if e := ps(remove); e != nil {
				err = fmt.Errorf("remove tun NRPT rules: %w", e)
			} else {
				nrpt = false
			}
		}
		if suffix {
			// Don't reset another adapter if the TUN disappeared before retry.
			ifis, e := interfaces()
			if e == nil && slices.ContainsFunc(ifis, func(i net.Interface) bool { return i.Index == ifi.Index && i.Name == ifi.Name }) {
				e = ps(set + "-ResetConnectionSpecificSuffix")
			}
			if e != nil {
				err = errors.Join(err, fmt.Errorf("reset tun DNS suffix: %w", e))
			} else {
				suffix = false
			}
		}
		return err
	}
	err := ps(remove)
	if err != nil {
		err = fmt.Errorf("remove stale tun NRPT rules: %w", err)
	} else if err = ps("Add-DnsClientNrptRule -Namespace '.liner' -NameServers '" + ip.String() + "' -Comment '" + comment + "'"); err != nil {
		err = fmt.Errorf("add tun NRPT rule: %w", err)
	} else {
		suffix = true // even a timed-out Set-DnsClient may have taken effect
		if err = ps(set + "-ConnectionSpecificSuffix 'liner'"); err != nil {
			err = fmt.Errorf("set tun DNS suffix: %w", err)
		}
	}
	if err != nil {
		if rollback := cleanup(); rollback != nil {
			return cleanup, errors.Join(err, rollback)
		}
		return nil, err
	}
	return cleanup, nil
}

func tunMeshBypass(name string, ip netip.Addr) (func() error, error) {
	return windowsTunMeshBypass(name, ip, windowsIPv4Routes, windowsNetsh)
}

func windowsTunMeshBypass(name string, ip netip.Addr, routes func() ([]windowsIPv4Route, error), run func(...string) (string, error)) (func() error, error) {
	if !ip.Is4() {
		return nil, errors.ErrUnsupported
	}
	prefix := netip.PrefixFrom(ip, 32)
	rows, err := routes()
	if err != nil {
		return nil, err
	}
	var best windowsIPv4Route
	bestMetric := ^uint64(0)
	for _, r := range rows {
		if r.prefix == prefix {
			return nil, fmt.Errorf("mesh bypass route %s already exists on interface %d", prefix, r.index)
		}
		if !r.prefix.Contains(ip) || !r.up || r.index == 0 || !r.next.Is4() {
			continue
		}
		if r.name == "" || r.adapter == "" || strings.EqualFold(r.name, name) || strings.EqualFold(r.adapter, name) {
			continue
		}
		m := uint64(r.metric) + uint64(r.interfaceMetric)
		if r.prefix.Bits() > best.prefix.Bits() || r.prefix.Bits() == best.prefix.Bits() && m < bestMetric {
			best, bestMetric = r, m
		}
	}
	if best.index == 0 {
		return nil, fmt.Errorf("no physical IPv4 route for mesh bypass %s", prefix)
	}

	// A unique /32 wins by prefix length. Vary the metric to distinguish a
	// replacement on the same adapter and gateway before issuing delete.
	metric := 1000 + rand.Uint32N(9000)
	args := []string{"interface", "ipv4", "add", "route", "prefix=" + prefix.String(), fmt.Sprintf("interface=%d", best.index), "nexthop=" + best.next.String(), "store=active"}
	if msg, err := run(append(args, fmt.Sprintf("metric=%d", metric))...); err != nil {
		return nil, fmt.Errorf("add mesh bypass %s: %w: %s", prefix, err, msg)
	}
	owned := func() (bool, error) {
		rows, err := routes()
		if err != nil {
			return false, err
		}
		for _, r := range rows {
			if r.prefix != prefix || r.index != best.index || r.next != best.next || r.metric != metric {
				continue
			}
			if r.adapter == "" {
				return false, fmt.Errorf("cannot verify interface %d for mesh bypass %s", r.index, prefix)
			}
			return r.adapter == best.adapter, nil
		}
		return false, nil
	}
	args[2] = "delete"
	return func() error {
		if args == nil {
			return nil
		}
		ok, err := owned()
		if err != nil {
			return err
		}
		if ok {
			if msg, err := run(args...); err != nil {
				if exists, checkErr := owned(); checkErr != nil || exists {
					return fmt.Errorf("delete mesh bypass %s: %w: %s", prefix, err, msg)
				}
			}
		}
		args = nil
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

	run := windowsNetsh
	var addedBypass [][]string
	var addedRoutes []netip.Prefix
	var keptRoutes []netip.Prefix
	cleanup := func() {
		remove := func(args ...string) {
			if msg, err := exec.Command("netsh", args...).CombinedOutput(); err != nil {
				log.Warn().Err(err).Str("tun_name", name).Strs("cmd_args", args).Str("output", strings.TrimSpace(string(msg))).Msg("delete tun route failed")
			}
		}
		for _, route := range slices.Backward(addedRoutes) {

			if route.Addr().Is4() {
				remove("interface", "ipv4", "delete", "route", "prefix="+route.String(), "interface="+name)
			} else {
				remove("interface", "ipv6", "delete", "route", "prefix="+route.String(), "interface="+name)
			}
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
	if metric <= 0 {
		metric = 32767
	}
	var args []string
	if !reconf {
		args = []string{"interface", "ipv4", "set", "address", "name=" + name, "source=static", "address=" + addressPrefix.Addr().String(), "mask=" + net.IP(net.CIDRMask(addressPrefix.Bits(), 32)).String(), "gateway=none", "store=active"}
		if msg, err := run(args...); err != nil {
			return nil, fmt.Errorf("set tun address: netsh %s: %w: %s", strings.Join(args, " "), err, msg)
		}
		args = []string{"interface", "set", "interface", "name=" + name, "admin=enabled"}
		if msg, err := run(args...); err != nil {
			return nil, fmt.Errorf("set tun link up: netsh %s: %w: %s", strings.Join(args, " "), err, msg)
		}
		interfaceMetric := min(metric, 9999)
		args = []string{"interface", "ipv4", "set", "interface", "interface=" + name, fmt.Sprintf("metric=%d", interfaceMetric), "store=active"}
		if msg, err := run(args...); err != nil {
			return nil, fmt.Errorf("set tun interface metric: netsh %s: %w: %s", strings.Join(args, " "), err, msg)
		}
	}

	if len(bypassPrefixes) > 0 {
		rows, err := windowsIPv4Routes()
		if err != nil {
			return nil, err
		}
		routeTo := func(prefix netip.Prefix) (iface, gateway string, pinned []string, ok bool) {
			bestBits := -1
			bestMetric := ^uint64(0)
			for _, r := range rows {
				if strings.EqualFold(r.name, name) || !r.prefix.Contains(prefix.Addr()) || !r.next.IsValid() {
					continue
				}
				if r.prefix == prefix.Masked() && !r.next.IsUnspecified() {
					// A gateway route to exactly this prefix was pinned by an earlier
					// call or run and may name a gateway the network no longer has.
					pinned = append(pinned, cmp.Or(r.name, fmt.Sprint(r.index)))
					continue
				}
				bits := r.prefix.Bits()
				metric := uint64(r.metric) + uint64(r.interfaceMetric)
				if bits < bestBits || bits == bestBits && metric >= bestMetric {
					continue
				}
				iface = cmp.Or(r.name, fmt.Sprint(r.index))
				gateway = r.next.String()
				bestBits = bits
				bestMetric = metric
			}
			return iface, gateway, pinned, iface != ""
		}
		for _, prefix := range bypassPrefixes {
			iface, gateway, pinned, ok := routeTo(prefix)
			for _, old := range pinned {
				run("interface", "ipv4", "delete", "route", "prefix="+prefix.Masked().String(), "interface="+old)
			}
			if !ok {
				continue
			}
			args = []string{"interface", "ipv4", "add", "route", "prefix=" + prefix.Masked().String(), "interface=" + iface, "metric=1", "store=active"}
			if gateway != "" && gateway != "0.0.0.0" {
				args = append(args, "nexthop="+gateway)
			}
			if msg, err := run(args...); err != nil {
				if strings.Contains(strings.ToLower(msg), "exist") {
					continue
				}
				return nil, fmt.Errorf("set tun bypass route: netsh %s: %w: %s", strings.Join(args, " "), err, msg)
			}
			args[2] = "delete"
			args = slices.Delete(args, 6, 7) // delete route does not accept metric
			addedBypass = append(addedBypass, args)
		}
	}

	for _, route := range routePrefixes {
		route = route.Masked()
		family := "ipv4"
		if route.Addr().Is6() {
			family = "ipv6"
		}
		if !reconf {
			exec.Command("netsh", "interface", family, "delete", "route", "prefix="+route.String(), "interface="+name).Run()
		}
		args = []string{"interface", family, "add", "route", "prefix=" + route.String(), "interface=" + name, fmt.Sprintf("metric=%d", metric), "store=active"}
		if msg, err := run(args...); err != nil {
			if strings.Contains(strings.ToLower(msg), "exist") {
				if reconf {
					// Still in place from the first call. A failed re-pin must not
					// remove it, so it only joins the cleanup list once this call succeeds.
					keptRoutes = append(keptRoutes, route)
					continue
				}
				args = []string{"interface", family, "set", "route", "prefix=" + route.String(), "interface=" + name, fmt.Sprintf("metric=%d", metric), "store=active"}
				if msg, err = run(args...); err != nil {
					return nil, fmt.Errorf("set tun route: netsh %s: %w: %s", strings.Join(args, " "), err, msg)
				}
			} else {
				return nil, fmt.Errorf("set tun route: netsh %s: %w: %s", strings.Join(args, " "), err, msg)
			}
		}
		addedRoutes = append(addedRoutes, route)
	}

	addedRoutes = append(addedRoutes, keptRoutes...)
	ok = true
	return cleanup, nil
}

func SetProcessName(name string) error {
	return errors.ErrUnsupported
}

func KillPid(pid int, sig syscall.Signal) error {
	if sig != syscall.SIGTERM {
		return errors.ErrUnsupported
	}
	p, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	return p.Kill()
}

func GetLinerUINotifyFile() (*os.File, error) {
	return nil, errors.ErrUnsupported
}

func RedirectOutputToFile(filename string, flag int) error {
	file, err := os.OpenFile(filename, os.O_WRONLY|os.O_CREATE|flag, 0644)
	if err != nil {
		return err
	}

	h := windows.Handle(file.Fd())

	if err := windows.SetStdHandle(windows.STD_OUTPUT_HANDLE, h); err != nil {
		return err
	}

	if err := windows.SetStdHandle(windows.STD_ERROR_HANDLE, h); err != nil {
		return err
	}

	// sync to Go runtime
	os.Stdout = file
	os.Stderr = file

	return nil
}

func AppendSetSidToSysProcAttr(old *syscall.SysProcAttr, uid, gid int) *syscall.SysProcAttr {
	if old == nil {
		old = &syscall.SysProcAttr{}
	}

	spa := *old
	spa.CreationFlags |= syscall.CREATE_NEW_PROCESS_GROUP

	return &spa
}

func AppendCredentialToSysProcAttr(old *syscall.SysProcAttr, u *user.User) (*syscall.SysProcAttr, error) {
	return nil, errors.ErrUnsupported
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

func createPrivateFile(path string) (*os.File, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	// Protect the DACL from parent directory inheritance at creation time.
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;" + u.User.Sid.String() + ")")
	if err != nil {
		return nil, err
	}
	sa := windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(sa))
	handle, err := windows.CreateFile(name, windows.GENERIC_READ|windows.GENERIC_WRITE, windows.FILE_SHARE_READ,
		&sa, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, &os.PathError{Op: "create", Path: path, Err: err}
	}
	return os.NewFile(uintptr(handle), path), nil
}
