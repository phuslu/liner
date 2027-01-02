package main

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/phuslu/fastdns"
	"github.com/phuslu/log"
)

// Mesh TUN requires verified entry bypass and split DNS on each platform.
const tunMeshSupported = runtime.GOOS == "linux" || runtime.GOOS == "darwin"

type tunMeshSubnet struct {
	prefix netip.Prefix
	name   string
	ip     netip.Addr
}

type tunMeshConflict struct {
	mesh, local tunMeshSubnet
}

// tunMeshConflicts compares the routes a mesh TUN will take over with one
// local snapshot. The snapshot may contain both interface prefixes and routes;
// a default route is not a useful conflict, and the caller's own TUN is not a
// local network for this check.
func tunMeshConflicts(mesh []netip.Prefix, local []tunMeshSubnet, ownName string, bypass ...netip.Prefix) []tunMeshConflict {
	seen := make(map[string]int)
	var conflicts []tunMeshConflict
	for _, p := range mesh {
		p = p.Masked()
		if !p.IsValid() || !p.Addr().Is4() || p.Bits() == 0 ||
			p == netip.MustParsePrefix("0.0.0.0/1") || p == netip.MustParsePrefix("128.0.0.0/1") {
			continue
		}
		for _, subnet := range local {
			q := subnet.prefix.Masked()
			if !q.IsValid() || !q.Addr().Is4() || q.Bits() == 0 ||
				q == netip.MustParsePrefix("0.0.0.0/1") || q == netip.MustParsePrefix("128.0.0.0/1") ||
				ownName != "" && subnet.name == ownName {
				continue
			}
			if !p.Overlaps(q) || slices.Contains(bypass, q) {
				continue
			}
			key := p.String() + "\x00" + q.String()
			if i, ok := seen[key]; ok {
				if conflicts[i].local.name == "" && subnet.name != "" {
					conflicts[i].local.name = subnet.name
				}
				continue
			}
			seen[key] = len(conflicts)
			conflicts = append(conflicts, tunMeshConflict{
				mesh:  tunMeshSubnet{prefix: p},
				local: tunMeshSubnet{prefix: q, name: subnet.name},
			})
		}
	}
	// Linux also lists the address and broadcast of each subnet as routes.
	// Report only the widest prefix per interface.
	all := slices.Clone(conflicts)
	return slices.DeleteFunc(conflicts, func(c tunMeshConflict) bool {
		return slices.ContainsFunc(all, func(o tunMeshConflict) bool {
			return o.mesh == c.mesh && o.local.name == c.local.name && o.local.prefix.Bits() < c.local.prefix.Bits() && o.local.prefix.Contains(c.local.prefix.Addr())
		})
	})
}

func tunMeshOwnInterface(local []tunMeshSubnet) string {
	for _, subnet := range local {
		if subnet.name != "" && subnet.ip == tunMeshDefaultAddress {
			return subnet.name
		}
	}
	return ""
}

func tunMeshLocalSubnets() ([]tunMeshSubnet, error) {
	ifis, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	subnets, err := tunMeshInterfaceSubnets(ifis, (*net.Interface).Addrs)
	if err != nil {
		return nil, err
	}
	routes, err := tunMeshLocalRoutes(ifis)
	if err != nil {
		return nil, err
	}
	return append(subnets, routes...), nil
}

func tunMeshInterfaceSubnets(ifis []net.Interface, addresses func(*net.Interface) ([]net.Addr, error)) ([]tunMeshSubnet, error) {
	var subnets []tunMeshSubnet
	for _, ifi := range ifis {
		addrs, err := addresses(&ifi)
		if err != nil {
			return nil, err
		}
		for _, addr := range addrs {
			n, ok := addr.(*net.IPNet)
			if !ok || n.IP.To4() == nil {
				continue
			}
			p, err := netip.ParsePrefix(n.String())
			if err != nil {
				return nil, err
			}
			if p.Bits() > 0 {
				subnets = append(subnets, tunMeshSubnet{prefix: p.Masked(), name: ifi.Name, ip: p.Addr()})
			}
		}
	}
	return subnets, nil
}

func (h *TunHandler) loadMeshRoutes() error {
	if strings.TrimSpace(h.Config.Forward.Dialer) != "net" || h.Dialers["net"] == nil {
		return errors.New("tun mesh requires static forward.dialer net")
	}
	address, err := h.Config.addressPrefix()
	if err != nil || !address.Addr().Is4() {
		return errors.New("tun mesh requires an IPv4 tun address")
	}
	// The last address is the subnet broadcast, not a usable DNS peer.
	if dns := address.Addr().Next(); !address.Contains(dns) || !address.Contains(dns.Next()) {
		return fmt.Errorf("tun mesh address %s has no following DNS host address", address)
	}

	// Read the original routes before default routes are split into /1s.
	var routes []netip.Prefix
	var hasDefault bool
	for i, raw := range h.Config.Routes {
		route := strings.TrimSpace(raw)
		if route == "0.0.0.0/0" {
			hasDefault = true
			continue
		}
		if bypass, ok := strings.CutPrefix(route, "-"); ok && strings.TrimSpace(bypass) != "" {
			continue
		}
		// Each item is one visible IPv4 prefix. The list spans many devices.
		p, err := parseNetRoutes(route)
		if err != nil || len(p) != 1 || p[0].String() != route {
			return fmt.Errorf("invalid tun mesh route[%d]", i)
		}
		if p[0].Overlaps(address) {
			return fmt.Errorf("tun mesh route %s overlaps tun address %s", p[0], address.Masked())
		}
		routes = append(routes, p[0])
	}
	if len(routes) == 0 && !hasDefault {
		return errors.New("tun mesh requires a route")
	}
	slices.SortFunc(routes, func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) })
	for i, p := range routes {
		if i > 0 && routes[i-1].Overlaps(p) {
			return fmt.Errorf("overlapping tun mesh routes %s and %s", routes[i-1], p)
		}
	}
	h.address = address
	h.meshRoutes = routes
	h.meshDefault = hasDefault
	h.static.Dialer = h.Dialers["net"]
	h.static.DialerName = "net"
	h.static.DisableIPv6 = h.Config.Forward.DisableIpv6
	h.static.PreferIPv6 = h.Config.Forward.PreferIpv6
	return nil
}

// A fresh pointer identifies each successful route installation, even if
// the entry IP did not change. No address is usable during a rebind.
type tunMeshPin struct {
	ip atomic.Pointer[netip.Addr]
}

func (p *tunMeshPin) host() (string, error) {
	if ip := p.ip.Load(); ip != nil {
		return ip.String(), nil
	}
	return "", errors.New("tun mesh entry unavailable")
}

// The entry bypass is owned separately from the static bypass list. Retain
// its cleanup on failure so the next attempt cannot accumulate host routes.
func (h *TunHandler) unpinMeshEntry() error {
	if h.meshPin.ip.Swap(nil) != nil {
		h.meshNames.Store(nil)
		h.closeIdleConnections()
	}
	if h.meshCleanup != nil {
		if err := h.meshCleanup(); err != nil {
			return fmt.Errorf("remove tun mesh bypass: %w", err)
		}
		h.meshCleanup = nil
	}
	return nil
}

func (h *TunHandler) pinMeshEntry(ctx context.Context, install func(string, netip.Addr) (func() error, error), bind func(string) (netip.Addr, string, error)) (netip.Addr, string, error) {
	if err := ctx.Err(); err != nil {
		return netip.Addr{}, "", err
	}
	if h.meshEntry == nil || h.meshCleanup != nil || h.meshPin.ip.Load() != nil {
		return netip.Addr{}, "", errors.New("invalid tun mesh entry state")
	}
	host := h.meshEntry.Hostname()
	entry, err := netip.ParseAddr(host)
	if err != nil {
		if h.DnsResolver == nil || h.DnsResolver.Client == nil {
			return netip.Addr{}, "", errors.New("tun mesh entry resolver unavailable")
		}
		// A cached answer may belong to the previous physical network.
		resolver := *h.DnsResolver
		resolver.Cache = nil
		lookup, cancel := context.WithTimeout(ctx, 5*time.Second)
		ips, err := resolver.LookupNetIP(lookup, "ip4", host)
		cancel()
		if err != nil {
			return netip.Addr{}, "", fmt.Errorf("resolve tun mesh entry: %w", err)
		}
		for _, ip := range ips {
			if ip.Unmap().Is4() {
				entry = ip.Unmap()
				break
			}
		}
	}
	entry = entry.Unmap()
	if !entry.Is4() {
		return netip.Addr{}, "", fmt.Errorf("tun mesh entry requires IPv4: %w", errors.ErrUnsupported)
	}
	p := netip.PrefixFrom(entry, 32)
	if !entry.IsGlobalUnicast() || entry.As4()[0] == 0 || entry.As4()[0] >= 240 || h.address.Contains(entry) ||
		slices.Contains(h.meshRoutes, p) || slices.Contains(h.bypass, p) && h.meshHosts[entry] == nil {
		return netip.Addr{}, "", fmt.Errorf("invalid or conflicting tun mesh entry %s", entry)
	}
	if h.meshHosts[entry] == nil && (h.meshDefault || h.meshTarget(entry)) {
		cleanup, err := install(h.name, entry)
		if err != nil {
			return netip.Addr{}, "", fmt.Errorf("install tun mesh bypass: %w", err)
		}
		h.meshCleanup = cleanup
	}
	local, iface, err := bind(entry.String())
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		return netip.Addr{}, "", errors.Join(err, h.unpinMeshEntry())
	}
	h.egressAddr = entry
	h.meshPin.ip.Store(&entry)
	return local, iface, nil
}

type tunMeshSelf struct {
	pin     *netip.Addr
	address netip.Addr
	ports   map[uint16]netip.AddrPort
	expires time.Time
}

func (h *TunHandler) setupMeshSelf(raw string, tunnels []TunnelConfig) error {
	u, err := url.Parse(raw)
	if err != nil || u.User == nil || u.Scheme != "https" && u.Scheme != "http3" ||
		u.Path != "" || u.RawQuery != "" || u.Fragment != "" || ctlEndpoint(u) == "" {
		return errors.New("tun mesh requires a verified net dialer")
	}
	name, ok := strings.CutSuffix(u.User.Username(), ".liner")
	token, _ := u.User.Password()
	if _, valid := netTokenDigest(token); !valid || !ok || !validNetDeviceName(name) {
		return errors.New("invalid tun mesh device credentials")
	}
	u.Scheme, u.Host, u.Path, u.RawQuery = "https", ctlEndpoint(u), "/console/api/self", "tun=1"
	h.meshEntry, h.meshTunnels = u, tunnels
	dial := tunLocalDialer{h}.DialContext
	if h.meshPin != nil {
		dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
			host, err := h.meshPin.host()
			if err != nil {
				return nil, err
			}
			return (tunLocalDialer{h}).DialContext(ctx, network, net.JoinHostPort(host, u.Port()))
		}
	}
	h.meshClient = &http.Client{
		Transport:     &http.Transport{DialContext: dial, DisableKeepAlives: true},
		Timeout:       10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return nil
}

func (h *TunHandler) meshGrant(j consoleJoinResult) (*tunMeshSelf, error) {
	if _, ok := ctlGrantCapabilities(j.ConsoleGrant); !ok || j.Status != "approved" ||
		j.Name+".liner" != h.meshEntry.User.Username() || !slices.Contains(j.Roles, "access") ||
		j.TunRoutes == nil || !validNetLabel(j.Group) {
		return nil, errors.New("invalid tun mesh self grant")
	}
	addr, err := netip.ParseAddr(j.Address)
	var group netGroup
	for _, g := range j.Groups {
		if g.Name != j.Group {
			continue
		}
		p, parseErr := netip.ParsePrefix(g.Subnet)
		if group.subnet.IsValid() || parseErr != nil || !p.Addr().Is4() || !IsMemoryAddress(p.Addr()) ||
			p != p.Masked() || p.Bits() < 8 || p.Bits() > 30 {
			return nil, errors.New("invalid tun mesh self group")
		}
		group.subnet = p
		group.lan, parseErr = parseNetLAN(g.LAN, p)
		if parseErr != nil {
			return nil, parseErr
		}
	}
	if err != nil || !group.subnet.IsValid() || !group.host(addr) {
		return nil, errors.New("invalid tun mesh self address")
	}
	self := new(tunMeshSelf)
	if !group.lan.IsValid() {
		return self, nil
	}
	if !slices.Contains(h.meshRoutes, group.lan) {
		return nil, errors.New("tun mesh self LAN changed, refresh configuration")
	}
	self.address = replaceNetPrefix(addr, group.subnet, group.lan)
	d := netDevice{name: j.Name, group: j.Group, allowNames: strings.Split(j.Allow, "|")}
	if !slices.Contains(j.Roles, "service") || !d.allows(&d) {
		return self, nil
	}
	self.ports = make(map[uint16]netip.AddrPort)
	seen := make(map[uint16]bool)
	for _, t := range h.meshTunnels {
		if t.Dialer != "net" || len(t.RemoteListen) != 1 {
			continue
		}
		host, port, err := net.SplitHostPort(t.RemoteListen[0])
		if err != nil || t.RemoteListen[0][0] == '[' || host != ".liner" && host != h.meshEntry.User.Username() {
			continue
		}
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 || strconv.Itoa(int(n)) != port || !slices.Contains(j.Ports, uint16(n)) {
			continue
		}
		// An ambiguous or non-loopback target disables only this port.
		p := uint16(n)
		if seen[p] {
			delete(self.ports, p)
			continue
		}
		seen[p] = true
		dst, err := netip.ParseAddrPort(t.ProxyPass)
		if err == nil && dst.Addr().IsLoopback() && dst.Addr().Zone() == "" && dst.Port() != 0 {
			self.ports[p] = dst
		}
	}
	return self, nil
}

// Only a fresh entry grant can authorize a local shortcut. Never reuse an
// expired address after a timeout, revoke or failed refresh.
func (h *TunHandler) currentMeshSelf(ctx context.Context) (self *tunMeshSelf) {
	var pin *netip.Addr
	if h.meshPin != nil {
		pin = h.meshPin.ip.Load()
		if pin == nil {
			return nil
		}
	}
	self = h.meshSelf.Load()
	if self != nil && self.pin == pin && time.Now().Before(self.expires) {
		return self
	}
	h.meshSelfMu.Lock()
	defer h.meshSelfMu.Unlock()
	if h.meshPin != nil {
		pin = h.meshPin.ip.Load()
		if pin == nil {
			return nil
		}
	}
	if self = h.meshSelf.Load(); self != nil && self.pin == pin && time.Now().Before(self.expires) {
		return self
	}
	start := time.Now()
	if ctx.Err() != nil || h.meshRetryPin == pin && start.Before(h.meshRetryAfter) {
		return nil
	}
	defer func() {
		if self == nil && ctx.Err() == nil && (h.meshPin == nil || h.meshPin.ip.Load() == pin) {
			// Do not serialize a full HTTPS timeout for every queued connection.
			h.meshRetryPin = pin
			h.meshRetryAfter = time.Now().Add(time.Second)
			log.Warn().Str("tun_name", h.name).Msg("tun mesh self refresh failed")
		}
	}()
	u := *h.meshEntry
	user := u.User
	u.User = nil
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil
	}
	token, _ := user.Password()
	req.SetBasicAuth(user.Username(), token)
	res, err := h.meshClient.Do(req)
	if err != nil {
		return nil
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil
	}
	const limit = 4 << 20
	body, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	var reply consoleResult[consoleJoinResult]
	if err != nil || len(body) > limit || json.Unmarshal(body, &reply) != nil {
		return nil
	}
	self, err = h.meshGrant(reply.Result)
	if err != nil {
		return nil
	}
	self.pin = pin
	self.expires = start.Add(netNameTTL * time.Second)
	if ctx.Err() != nil || !time.Now().Before(self.expires) || h.meshPin != nil && h.meshPin.ip.Load() != pin {
		return nil
	}
	h.meshSelf.Store(self)
	return self
}

type tunMeshNames struct {
	pin     *netip.Addr
	expires time.Time
	items   map[string]netip.Addr
}

func (h *TunHandler) currentMeshNames(ctx context.Context) (names *tunMeshNames) {
	var pin *netip.Addr
	if h.meshPin != nil {
		pin = h.meshPin.ip.Load()
	}
	names = h.meshNames.Load()
	if names != nil && names.pin == pin && time.Until(names.expires) >= time.Second {
		return names
	}
	h.meshNamesMu.Lock()
	defer h.meshNamesMu.Unlock()
	if h.meshPin != nil {
		pin = h.meshPin.ip.Load()
	}
	if names = h.meshNames.Load(); names != nil && names.pin == pin && time.Until(names.expires) >= time.Second {
		return names
	}
	start := time.Now()
	if ctx.Err() != nil || h.namesRetryPin == pin && start.Before(h.namesRetryAt) {
		return nil
	}
	defer func() {
		if names == nil && ctx.Err() == nil && (h.meshPin == nil || h.meshPin.ip.Load() == pin) {
			h.namesRetryPin = pin
			h.namesRetryAt = time.Now().Add(time.Second)
			log.Warn().Str("tun_name", h.name).Msg("tun mesh names refresh failed")
		}
	}()
	h.meshNames.Store(nil)
	if h.meshPin != nil && pin == nil || h.meshClient == nil || h.meshEntry.User == nil {
		return nil
	}
	u := *h.meshEntry
	user := u.User
	u.User, u.Path, u.RawQuery, u.ForceQuery = nil, "/console/api/names", "", false
	// A request left over from the previous network holds the mutex, so keep
	// it within the usual stub resolver timeout.
	reqCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil
	}
	token, _ := user.Password()
	req.SetBasicAuth(user.Username(), token)
	res, err := h.meshClient.Do(req)
	if err != nil {
		return nil
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil
	}
	const limit = 4 << 20
	body, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	var reply consoleNames
	if err != nil || len(body) > limit || json.Unmarshal(body, &reply) != nil || reply.TTL <= 0 || reply.Items == nil {
		return nil
	}
	expires := start.Add(time.Duration(min(reply.TTL, netNameTTL)) * time.Second)
	items := make(map[string]netip.Addr, len(reply.Items))
	for _, item := range reply.Items {
		name, ok := strings.CutSuffix(item.Name, ".liner")
		if !ok || !validNetDeviceName(name) || !item.Address.Is4() || items[name].IsValid() {
			return nil
		}
		items[name] = item.Address
	}
	// Check duplicates even for addresses we cannot safely advertise.
	for name, addr := range items {
		if !h.meshTarget(addr) {
			delete(items, name)
		}
	}
	if skipped := len(reply.Items) - len(items); skipped > 0 {
		log.Warn().Str("tun_name", h.name).Int("skipped", skipped).Msg("tun mesh names outside routes, refresh configuration")
	}
	if ctx.Err() != nil || !time.Now().Before(expires) || h.meshPin != nil && h.meshPin.ip.Load() != pin {
		return nil
	}
	names = &tunMeshNames{pin: pin, expires: expires, items: items}
	h.meshNames.Store(names)
	// Unpin does not wait for a refresh. Don't republish a retired generation.
	if h.meshPin != nil && h.meshPin.ip.Load() != pin {
		h.meshNames.CompareAndSwap(names, nil)
		return nil
	}
	return names
}

func (h *TunHandler) meshLocalSubnets() ([]tunMeshSubnet, error) {
	if h.meshSnapshot != nil {
		return h.meshSnapshot()
	}
	return tunMeshLocalSubnets()
}

func (h *TunHandler) meshConflicts() ([]tunMeshConflict, error) {
	if len(h.meshRoutes) == 0 {
		return nil, nil
	}
	local, err := h.meshLocalSubnets()
	if err != nil {
		return nil, err
	}
	h.mu.Lock()
	bypass := slices.Clone(h.bypass)
	for ip := range h.meshHosts {
		bypass = append(bypass, netip.PrefixFrom(ip, 32))
	}
	h.mu.Unlock()
	if h.meshPin != nil {
		if ip := h.meshPin.ip.Load(); ip != nil {
			bypass = append(bypass, netip.PrefixFrom(*ip, 32))
		} else if h.meshEntry != nil {
			if ip, err := netip.ParseAddr(h.meshEntry.Hostname()); err == nil {
				ip = ip.Unmap()
				bypass = append(bypass, netip.PrefixFrom(ip, ip.BitLen()))
			}
		}
	}
	return tunMeshConflicts(h.meshRoutes, local, h.name, bypass...), nil
}

func tunMeshConflictProbe(conflict tunMeshConflict) netip.Addr {
	p := conflict.mesh.prefix
	if p.Bits() < conflict.local.prefix.Bits() {
		p = conflict.local.prefix
	}
	ip := p.Addr()
	if p.Bits() < 31 {
		ip = ip.Next()
	}
	return ip
}

func (h *TunHandler) logMeshConflicts() {
	conflicts, err := h.meshConflicts()
	if err != nil {
		log.Warn().Err(err).Str("tun_name", h.name).Msg("tun mesh conflict snapshot failed")
		return
	}
	for _, conflict := range conflicts {
		probe := tunMeshConflictProbe(conflict)
		path := "unknown"
		var routeErr error
		if ip, err := GetPreferedLocalIP(probe.String()); err != nil {
			routeErr = err
		} else if iface, err := GetNetInterfaceByLocalIP(ip); err != nil {
			routeErr = err
		} else if iface == h.name {
			path = "tun"
		} else {
			path = iface
		}
		e := log.Warn().Str("tun_name", h.name).Str("tun_mesh_subnet", conflict.mesh.prefix.String()).Str("tun_local_subnet", conflict.local.prefix.String()).Str("tun_local_interface", cmp.Or(conflict.local.name, "unknown interface")).Str("tun_route", path)
		if routeErr != nil {
			e = e.Err(routeErr)
		}
		e.Msg("tun mesh subnet conflicts with local subnet")
	}
}

// fastdns flattens labels into Domain without checking their boundaries. Match
// the final wire label, not a dot inside another label, before forwarding.
func (h *TunHandler) answerMeshDNS(msg *fastdns.Message) (bool, error) {
	if msg.Header.Flags.QR() != 0 || msg.Header.Flags.Opcode() != fastdns.OpcodeQuery {
		return false, fastdns.ErrInvalidHeader
	}
	name := msg.Question.Name
	if len(name) > 255 {
		return false, fastdns.ErrInvalidName
	}
	var last []byte
	labels := 0
	for len(name) > 1 {
		n := int(name[0])
		if n > 63 || n+1 >= len(name) {
			return false, fastdns.ErrInvalidName
		}
		last, name = name[1:n+1], name[n+1:]
		labels++
	}
	if !bytes.EqualFold(last, []byte("liner")) {
		if h.DnsResolver == nil || h.DnsResolver.Client == nil {
			tunMeshDNSHeader(msg, fastdns.RcodeRefused, 0)
			return true, nil
		}
		if h.Config.DisableIpv6 && msg.Question.Type == fastdns.TypeAAAA {
			msg.SetResponseHeader(fastdns.RcodeNoError, 0)
			return true, nil
		}
		return false, nil
	}
	if msg.Question.Class != fastdns.ClassINET {
		tunMeshDNSHeader(msg, fastdns.RcodeRefused, 0)
		return true, nil
	}
	names := h.currentMeshNames(cmp.Or(h.ctx, context.Background()))
	if names == nil || h.meshPin != nil && names.pin != h.meshPin.ip.Load() {
		tunMeshDNSHeader(msg, fastdns.RcodeServFail, 0)
		return true, nil
	}
	var addr netip.Addr
	if labels == 2 {
		label := msg.Question.Name[1 : 1+msg.Question.Name[0]]
		key := AppendToLower(msg.Domain[:0], b2s(label))
		addr = names.items[b2s(key)]
	}
	remaining := time.Until(names.expires)
	switch {
	case remaining <= 0:
		tunMeshDNSHeader(msg, fastdns.RcodeServFail, 0)
	case labels != 1 && !addr.IsValid():
		tunMeshDNSHeader(msg, fastdns.RcodeNXDomain, 0)
	case labels == 1 || msg.Question.Type != fastdns.TypeA:
		// NXDOMAIN for the parent would deny every name below it (RFC 8020).
		tunMeshDNSHeader(msg, fastdns.RcodeNoError, 0)
	default:
		tunMeshDNSHeader(msg, fastdns.RcodeNoError, 1)
		msg.AppendHOST1(uint32(remaining/time.Second), addr)
	}
	return true, nil
}

func tunMeshDNSHeader(msg *fastdns.Message, code fastdns.Rcode, answers uint16) {
	// fastdns drops the question for error codes. Keep it for stub resolvers.
	msg.Header.Flags = msg.Header.Flags&0x0100 | 0x0080 // RD, RA
	msg.SetResponseHeader(fastdns.RcodeNoError, answers)
	msg.Raw[3] |= byte(code)
}
