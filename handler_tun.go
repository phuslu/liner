package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"text/template"
	"time"

	"github.com/phuslu/fastdns"
	"github.com/phuslu/log"
	"github.com/quic-go/quic-go/quicvarint"
	"github.com/valyala/bytebufferpool"
	"golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

type TunRequest struct {
	TunName        string
	Network        string
	RemoteAddr     netip.AddrPort
	ServerAddr     netip.AddrPort
	Host           string
	Port           uint16
	TraceID        log.XID
	ServerName     string
	TLSClientHello func() (*tls.ClientHelloInfo, error)
	ProcessInfo    func() (*ConnProcessInfo, error)

	// dialHost is the server name a domain rule matched. tcp dials it instead
	// of ServerAddr, so the dialer resolves the name, remotely for a proxy,
	// rather than reusing an address the client may have got poisoned.
	dialHost  string
	meshProxy netip.AddrPort
}

type TunHandler struct {
	Config      TunConfig
	DataLogger  log.Logger
	GeoResolver *GeoResolver
	DnsResolver *DnsResolver
	LocalDialer *LocalDialer
	Functions   *Functions
	Dialers     map[string]Dialer

	device   tun.Device
	endpoint *channel.Endpoint
	stack    *stack.Stack
	name     string
	mtu      atomic.Int64
	cleanup  func()
	once     sync.Once
	address  netip.Prefix
	ctx      context.Context
	cancel   context.CancelFunc

	// The routes that carry the handler's own upstream connections name the
	// physical gateway they were created with. watchEgress probes egressAddr
	// and re-pins them when the network changes; mu guards cleanup against it.
	mu             sync.Mutex
	local          atomic.Pointer[LocalDialer]
	routes         []netip.Prefix
	meshRoutes     []netip.Prefix
	meshPin        *tunMeshPin
	meshDefault    bool
	meshPending    bool // base routes ready, entry still unavailable
	meshCleanup    func() error
	meshDNSCleanup func() error
	meshHosts      map[netip.Addr]func() error
	meshClient     *http.Client
	meshEntry      *url.URL
	meshTunnels    []TunnelConfig
	meshSelf       atomic.Pointer[tunMeshSelf]
	meshSelfMu     sync.Mutex
	meshSnapshot   func() ([]tunMeshSubnet, error)
	meshRetryAfter time.Time
	meshRetryPin   *netip.Addr
	meshNames      atomic.Pointer[tunMeshNames]
	meshNamesMu    sync.Mutex
	namesRetryAt   time.Time
	namesRetryPin  *netip.Addr
	bypass         []netip.Prefix
	egressAddr     netip.Addr
	egressIP       netip.Addr
	gateway        netip.Addr
	gatewayIndex   int
	retryBypass    func(context.Context) bool
	probe          chan struct{}
	// After a short drop the pinned routes can stay unusable while address,
	// gateway and interface all look unchanged; a dial that fails before any
	// packet leaves is the only sign, so it asks watchEgress for a re-pin.
	dialFailed atomic.Int64

	dialer         *template.Template
	processDialers []tunProcessDialer
	domainDialers  []tunDomainDialer
	static         struct {
		Dialer      Dialer
		DialerName  string
		DisableIPv6 bool
		PreferIPv6  bool
	}
}

var tunEnvRegexp = regexp.MustCompile(`\$\{env:([^}]+)\}`)

type tunProcessDialer struct {
	path        *regexp.Regexp
	name        *regexp.Regexp
	dialer      Dialer
	dialerName  string
	disableIPv6 bool
	preferIPv6  bool
}

type tunDomainDialer struct {
	domain      *regexp.Regexp
	dialer      Dialer
	dialerName  string
	disableIPv6 bool
	preferIPv6  bool
}

func (tc *TunConfig) checkKillswitch() error {
	if tc.Killswitch && !slices.ContainsFunc(tc.Routes, func(route string) bool {
		route = strings.TrimSpace(route)
		return route == "0.0.0.0/0" || route == "::/0"
	}) {
		return errors.New("tun killswitch requires a default route")
	}
	return nil
}

// Mesh TUN requires verified entry bypass and split DNS on each platform.
const tunMeshSupported = runtime.GOOS == "linux" || runtime.GOOS == "darwin"

var errTunMeshUnsupported = fmt.Errorf("tun mesh platform protections are not ready: %w", errors.ErrUnsupported)

func (tc *TunConfig) addressPrefix() (netip.Prefix, error) {
	return netip.ParsePrefix(cmp.Or(strings.TrimSpace(tc.Address), "198.18.0.1/15"))
}

func (tc *TunConfig) deviceName() string {
	if runtime.GOOS == "darwin" {
		return cmp.Or(tc.Name, "utun")
	}
	return cmp.Or(tc.Name, "tun%d")
}

type tunMeshSubnet struct {
	prefix netip.Prefix
	name   string
	ip     netip.Addr
}

type tunMeshConflict struct {
	mesh, local tunMeshSubnet
}

var tunMeshDefaultAddress = netip.MustParseAddr("198.18.0.1")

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

// A resolver or another proxy can share the entry IP. Never pass a mesh
// host bypass to legacy code that replaces existing gateway routes.
func (h *TunHandler) meshHostBypasses(prefixes []netip.Prefix, install func(string, netip.Addr) (func() error, error)) ([]netip.Prefix, error) {
	if h.meshPin == nil {
		return prefixes, nil
	}
	var rest []netip.Prefix
	for _, p := range prefixes {
		ip := p.Addr()
		if !ip.Is4() || p.Bits() != 32 {
			rest = append(rest, p)
			continue
		}
		if ip.IsLoopback() || h.meshHosts[ip] != nil {
			continue
		}
		// A bootstrap lookup retried after startup can discover the active
		// entry. Its existing cleanup owns the route until the next rebind.
		if entry := h.meshPin.ip.Load(); h.meshCleanup != nil && entry != nil && *entry == ip {
			continue
		}
		remove, err := install(h.name, ip)
		if err != nil {
			return nil, fmt.Errorf("install tun mesh host bypass %s: %w", ip, err)
		}
		if h.meshHosts == nil {
			h.meshHosts = make(map[netip.Addr]func() error)
		}
		h.meshHosts[ip] = remove
	}
	return rest, nil
}

func (h *TunHandler) clearMeshBypasses() error {
	if h.meshPin == nil {
		return nil
	}
	return errors.Join(h.unpinMeshEntry(), h.rollbackMeshHosts(nil))
}

func (h *TunHandler) rollbackMeshHosts(keep map[netip.Addr]func() error) error {
	var err error
	for ip, remove := range h.meshHosts {
		if keep[ip] != nil {
			continue
		}
		if e := remove(); e != nil {
			err = errors.Join(err, fmt.Errorf("remove tun mesh host bypass %s: %w", ip, e))
			continue
		}
		delete(h.meshHosts, ip)
	}
	return err
}

// The DNS peer needs capture without a scoped escape, but is not a mesh
// destination: meshTarget would drop UDP before the DNS responder sees it.
func (h *TunHandler) withMeshDNSRoute(routes []netip.Prefix) []netip.Prefix {
	if h.meshPin == nil {
		return routes
	}
	return append(slices.Clip(routes), netip.PrefixFrom(h.address.Addr().Next(), 32))
}

func (h *TunHandler) configureRoutes(address netip.Prefix, routes, bypass []netip.Prefix) (func(), error) {
	before := maps.Clone(h.meshHosts)
	rest, err := h.meshHostBypasses(bypass, tunMeshBypass)
	if err == nil {
		var cleanup func()
		cleanup, err = ConfigureTunInterface(h.name, address, routes, cmp.Or(h.Config.RouteMetric, 32767), rest, h.withMeshDNSRoute(h.meshRoutes)...)
		if err == nil {
			return cleanup, nil
		}
	}
	return nil, errors.Join(err, h.rollbackMeshHosts(before))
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

func (h *TunHandler) meshTarget(addr netip.Addr) bool {
	if len(h.meshRoutes) == 0 {
		return false
	}
	_, ok := slices.BinarySearchFunc(h.meshRoutes, addr, func(p netip.Prefix, ip netip.Addr) int {
		if p.Contains(ip) {
			return 0
		}
		return p.Addr().Compare(ip)
	})
	return ok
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

// Bypass hosts given as names are resolved after the literal ones are
// collected. Names of the dns servers go through the system resolver, the
// way the DoH transports dial them; the others go through the tun resolver.
type bypassName struct {
	host   string
	system bool
}

func appendBypassName(names []bypassName, resolver *DnsResolver, host string, system bool) []bypassName {
	// Local tunnel names have no physical route and must not enter DNS retries.
	name := bypassName{host, system}
	if resolver.localName(host) || slices.Contains(names, name) {
		return names
	}
	return append(names, name)
}

func (h *TunHandler) Load(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if h.Config.Mesh {
		if !tunMeshSupported {
			return errTunMeshUnsupported
		}
		if err := h.loadMeshRoutes(); err != nil {
			return err
		}
		if h.meshPin == nil {
			return errors.New("tun mesh requires an entry")
		}
	}

	if h.meshPin != nil {
		if conflicts, err := h.meshConflicts(); err != nil {
			return fmt.Errorf("read tun mesh local snapshot: %w", err)
		} else if len(conflicts) > 0 {
			c := conflicts[0]
			return fmt.Errorf("tun mesh route %s overlaps local subnet %s on %q; use an exit alias (real via alias)", c.mesh.prefix, c.local.prefix, cmp.Or(c.local.name, "unknown interface"))
		}
	}

	var loaded bool
	var err error
	if err := h.Config.checkKillswitch(); err != nil {
		return err
	}
	if target := h.Config.CaptivePortalProbeURL; target != "" {
		u, err := url.Parse(target)
		if err != nil || u.Hostname() == "" || u.User != nil || (u.Scheme != "http" && u.Scheme != "https") {
			return errors.New("invalid tun captive_portal_probe_url")
		}
	}

	if h.LocalDialer != nil {
		h.local.Store(h.LocalDialer)
	}
	h.Config.Forward.Dialer = strings.TrimSpace(h.Config.Forward.Dialer)
	if s := h.Config.Forward.Dialer; strings.Contains(s, "{{") {
		if h.dialer, err = h.Functions.ParseTemplate("tun_dialer", s); err != nil {
			return err
		}
	}
	if h.dialer == nil {
		if h.static.Dialer, h.static.DialerName, h.static.DisableIPv6, h.static.PreferIPv6, err = h.parseForwardDialer(h.Config.Forward.Dialer); err != nil {
			return err
		}
	} else {
		h.static.DisableIPv6 = h.Config.Forward.DisableIpv6
		h.static.PreferIPv6 = h.Config.Forward.PreferIpv6
	}
	for i, config := range h.Config.Forward.ProcessDialer {
		var err error
		var pd tunProcessDialer
		pd.dialer, pd.dialerName, pd.disableIPv6, pd.preferIPv6, err = h.parseForwardDialer(config.Dialer)
		if err != nil {
			return fmt.Errorf("parse tun process_dialer[%d].dialer: %w", i, err)
		}
		switch {
		case config.Path != "":
			// expand vscode-style ${env:NAME}, values are quoted as regex literals
			var missing string
			path := tunEnvRegexp.ReplaceAllStringFunc(config.Path, func(s string) string {
				name := s[len("${env:") : len(s)-1]
				value, ok := os.LookupEnv(name)
				if !ok {
					missing = cmp.Or(missing, name)
				}
				return regexp.QuoteMeta(value)
			})
			if missing != "" {
				return fmt.Errorf("parse tun process_dialer[%d].path: env %q not set", i, missing)
			}
			if pd.path, err = regexp.Compile(path); err != nil {
				return fmt.Errorf("parse tun process_dialer[%d].path: %w", i, err)
			}
		case config.Name != "":
			if pd.name, err = regexp.Compile(config.Name); err != nil {
				return fmt.Errorf("parse tun process_dialer[%d].name: %w", i, err)
			}
		}
		if pd.path != nil || pd.name != nil {
			h.processDialers = append(h.processDialers, pd)
		}
	}
	for i, config := range h.Config.Forward.DomainDialer {
		var err error
		var dd tunDomainDialer
		dd.dialer, dd.dialerName, dd.disableIPv6, dd.preferIPv6, err = h.parseForwardDialer(config.Dialer)
		if err != nil {
			return fmt.Errorf("parse tun domain_dialer[%d].dialer: %w", i, err)
		}
		if config.Domain == "" {
			continue
		}
		if dd.domain, err = regexp.Compile(config.Domain); err != nil {
			return fmt.Errorf("parse tun domain_dialer[%d].domain: %w", i, err)
		}
		h.domainDialers = append(h.domainDialers, dd)
	}
	if h.DnsResolver == nil && h.LocalDialer != nil {
		h.DnsResolver = h.LocalDialer.DnsResolver
	}

	h.mtu.Store(int64(cmp.Or(h.Config.MTU, map[bool]int{false: 9000, true: 4064}[runtime.GOOS == "darwin"])))
	h.device, err = tun.CreateTUN(h.Config.deviceName(), int(h.mtu.Load()))
	if err != nil {
		return err
	}
	h.device = tunNewBatchDevice(h.device)
	if h.name, err = h.device.Name(); err != nil {
		h.name = cmp.Or(h.Config.Name, "tun")
	}
	if mtu, err := h.device.MTU(); err == nil && mtu > 0 {
		h.mtu.Store(int64(mtu))
	}

	defer func() {
		if !loaded {
			h.device.Close()
		}
	}()

	addressPrefix, err := h.Config.addressPrefix()
	if err != nil {
		return fmt.Errorf("parse tun address: %w", err)
	}
	h.address = addressPrefix

	routePrefixes := make([]netip.Prefix, 0)
	bypassPrefixes := make([]netip.Prefix, 0)
	addRoutePrefix := func(prefix netip.Prefix) {
		prefix = prefix.Masked()
		if slices.Contains(routePrefixes, prefix) {
			return
		}
		routePrefixes = append(routePrefixes, prefix)
	}

	resolver := h.DnsResolver
	if resolver == nil && h.LocalDialer != nil {
		resolver = h.LocalDialer.DnsResolver
	}
	var bypassNames []bypassName
	addBypassPrefix := func(value string, system bool) error {
		value = strings.TrimSpace(value)
		if value == "" {
			return nil
		}
		if u, err := url.Parse(value); err == nil && u.Host != "" {
			value = u.Host
		}
		if host, _, err := net.SplitHostPort(value); err == nil {
			value = host
		}
		value = strings.Trim(value, "[]")

		var prefix netip.Prefix
		if strings.Contains(value, "/") {
			var err error
			if prefix, err = netip.ParsePrefix(value); err != nil {
				return err
			}
		} else {
			ip, err := netip.ParseAddr(value)
			if err != nil {
				bypassNames = appendBypassName(bypassNames, resolver, value, system)
				return nil
			}
			ip = ip.Unmap()
			prefix = netip.PrefixFrom(ip, ip.BitLen())
		}
		// IPv6 bypass routes are left to ConfigureTunInterface, which returns
		// errors.ErrUnsupported where the platform has none.
		if prefix = prefix.Masked(); !slices.Contains(bypassPrefixes, prefix) {
			// log.Info().Str("tun_name", h.name).NetIPPrefix("tun_bypass_prefix", prefix).Msg("add bypass prefix")
			bypassPrefixes = append(bypassPrefixes, prefix)
		}
		return nil
	}

	isDefaultRoute := func(route string) bool {
		route = strings.TrimSpace(route)
		return route == "0.0.0.0/0" || route == "::/0"
	}
	routes := h.Config.Routes[:]
	if slices.ContainsFunc(routes, isDefaultRoute) {
		routes = make([]string, 0, len(h.Config.Routes)+2)
		for _, route := range h.Config.Routes {
			switch strings.TrimSpace(route) {
			case "0.0.0.0/0":
				routes = append(routes, "0.0.0.0/1", "128.0.0.0/1")
			case "::/0":
				routes = append(routes, "::/1", "8000::/1")
			default:
				routes = append(routes, route)
			}
		}
	}
	for _, route := range routes {
		route = strings.TrimSpace(route)
		if strings.HasPrefix(route, "-") {
			route = strings.TrimSpace(route[1:])
			if err := addBypassPrefix(route, false); err != nil {
				return fmt.Errorf("parse tun bypass route %q: %w", route, err)
			}
			continue
		}
		prefix, err := netip.ParsePrefix(route)
		if err != nil {
			return fmt.Errorf("parse tun route %q: %w", route, err)
		}
		addRoutePrefix(prefix)
	}
	routePrefixes = h.withMeshDNSRoute(routePrefixes)
	if runtime.GOOS == "windows" && len(h.Config.Routes) == 0 {
		// Windows still needs a destination route for sockets bound only to the
		// TUN source address. Keep it as a high-metric /0 so normal routing wins.
		addRoutePrefix(netip.PrefixFrom(netip.AddrFrom4([4]byte{}), 0))
	}
	var tcpDNS []*dnsTCPDialer
	// has default route
	if slices.ContainsFunc(h.Config.Routes, isDefaultRoute) {
		if h.Config.DisableIpv6 {
			for _, prefix := range []netip.Prefix{netip.MustParsePrefix("::/1"), netip.MustParsePrefix("8000::/1")} {
				addRoutePrefix(prefix)
			}
		}
		for key, dialer := range h.Dialers {
			if h.meshPin != nil && key == "net" {
				continue
			}
			for dialer != nil {
				v := reflect.ValueOf(dialer)
				if v.Kind() != reflect.Pointer || v.IsNil() {
					break
				}
				if v = v.Elem(); v.Kind() != reflect.Struct {
					break
				}
				for _, key := range []string{"Resolve", "Host"} {
					if f := v.FieldByName(key); f.Kind() == reflect.String {
						if host := f.String(); host != "" {
							if err := addBypassPrefix(host, false); err != nil {
								return fmt.Errorf("parse tun bypass route %q: %w", host, err)
							}
							break
						}
					}
				}
				if f := v.FieldByName("Dialer"); f.IsValid() && f.CanInterface() {
					if next, ok := f.Interface().(Dialer); ok {
						dialer = next
						continue
					}
				}
				dialer = nil
			}
		}
		resolvers := []*DnsResolver{h.DnsResolver}
		if h.LocalDialer != nil && h.LocalDialer.DnsResolver != h.DnsResolver {
			resolvers = append(resolvers, h.LocalDialer.DnsResolver)
		}
		for _, resolver := range resolvers {
			if resolver != nil && resolver.Client != nil {
				if d, ok := resolver.Client.Dialer.(*dnsTCPDialer); ok && !slices.Contains(tcpDNS, d) {
					tcpDNS = append(tcpDNS, d)
				}
				if err := addBypassPrefix(resolver.Client.Addr, true); err != nil {
					return fmt.Errorf("parse tun bypass route %q: %w", resolver.Client.Addr, err)
				}
			}
		}
	}

	// Publish the exact bootstrap address only after its bypass is installed.
	pendingDNS := make(map[*dnsTCPDialer]netip.Addr)
	publishDNS := func() {
		for d, ip := range pendingDNS {
			d.pool.Store(d.newPool(ip))
		}
		clear(pendingDNS)
	}
	h.gateway, h.gatewayIndex = tunDefaultGateway()
	var cleanup func()
	defer func() {
		if !loaded {
			if err := h.clearMeshBypasses(); err != nil {
				log.Warn().Err(err).Str("tun_name", h.name).Msg("tun mesh setup rollback failed")
			}
			if cleanup != nil {
				cleanup()
			}
		}
	}()
	configured := -1
	configure := func() error {
		if configured == len(bypassPrefixes) {
			return nil
		}
		c, err := h.configureRoutes(addressPrefix, routePrefixes, bypassPrefixes)
		if err != nil {
			return fmt.Errorf("configure tun interface: %w", err)
		}
		cleanup, configured = c, len(bypassPrefixes)
		return nil
	}
	// Upstream hosts need IPv6 bypass routes only when the tun forwards IPv6,
	// and only darwin installs them; elsewhere IPv4 is enough, as before.
	lookupNetwork := "ip4"
	if runtime.GOOS == "darwin" && !h.Config.DisableIpv6 && slices.ContainsFunc(routePrefixes, func(prefix netip.Prefix) bool { return prefix.Addr().Is6() }) {
		lookupNetwork = "ip"
	}
	lookupBypass := func(ctx context.Context, name bypassName) (retry, err error) {
		timeout := 5 * time.Second
		lookup := net.DefaultResolver.LookupNetIP
		if !name.system {
			if resolver == nil || resolver.Client == nil {
				return nil, errors.New("dns resolver unavailable")
			}
			timeout = cmp.Or(resolver.Client.Timeout, timeout)
			lookup = resolver.LookupNetIP
		}
		lookupCtx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		ips, retry := lookup(lookupCtx, lookupNetwork, name.host)
		if retry != nil {
			return retry, nil
		}
		for _, ip := range ips {
			if err := addBypassPrefix(ip.Unmap().String(), false); err != nil {
				return nil, err
			}
		}
		if name.system {
			for _, d := range tcpDNS {
				if d.host != name.host {
					continue
				}
				for _, ip := range ips {
					if ip = ip.Unmap(); ip.Is4() || d.network != "tcp4" {
						pendingDNS[d] = ip
						break
					}
				}
				if !pendingDNS[d].IsValid() {
					return &net.DNSError{Name: name.host, Err: "no usable address"}, nil
				}
			}
		}
		return nil, nil
	}
	// Only darwin pins a bypass route per dns server address.
	var watchedDNS []*dnsTCPDialer
	if runtime.GOOS == "darwin" {
		for _, d := range tcpDNS {
			if _, err := netip.ParseAddr(d.host); err != nil {
				watchedDNS = append(watchedDNS, d)
			}
		}
	}
	for _, d := range tcpDNS {
		d.tun.Store(true)
	}
	retries, resolves := 0, 0
	// retryBypass runs on the egress watch. It also looks a failing dns
	// server host up again, since a captive portal may have answered the
	// first lookup; the new address is used once its bypass route is in.
	retryBypass := func(ctx context.Context) bool {
		for _, d := range watchedDNS {
			if d.fails.Load() >= 3 && !slices.Contains(bypassNames, bypassName{d.host, true}) {
				resolves++
				e := log.Debug()
				switch {
				case resolves == 1:
					e = log.Warn()
				case resolves%10 == 0:
					e = log.Info()
				}
				e.Str("tun_name", h.name).Str("dns_server", d.host).Int32("fails", d.fails.Load()).Int("attempt", resolves).Msg("tun dns server failing, resolving it again")
				d.fails.Store(0)
				d.pool.Store(&fastdns.TCPDialer{})
				bypassNames = slices.Insert(bypassNames, 0, bypassName{d.host, true})
			}
		}
		// Resolve bootstrap names before domains that need the resolver.
		pending := bypassNames[:0]
		for _, name := range bypassNames {
			if ctx.Err() != nil || !name.system && len(pendingDNS) != 0 {
				pending = append(pending, name)
				continue
			}
			if retry, err := lookupBypass(ctx, name); retry != nil || err != nil {
				pending = append(pending, name)
				retries++
				e := log.Debug()
				switch {
				case retries == 1:
					e = log.Warn()
				case retries%10 == 0:
					e = log.Info()
				}
				e.Err(cmp.Or(err, retry)).Str("tun_name", h.name).Str("tun_host", name.host).Bool("tun_system_dns", name.system).Int("attempt", retries).Msg("tun bypass host lookup failed, retrying")
			}
		}
		bypassNames = pending
		h.mu.Lock()
		defer h.mu.Unlock()
		if h.ctx.Err() != nil {
			return false
		}
		if len(h.bypass) != len(bypassPrefixes) {
			if h.meshCleanup != nil && h.meshPin.ip.Load() == nil {
				log.Warn().Str("tun_name", h.name).Msg("tun mesh bypass cleanup pending")
				return false
			}
			cleanup, err := h.configureRoutes(h.address, h.routes, bypassPrefixes)
			if err != nil {
				log.Warn().Err(err).Str("tun_name", h.name).Msg("refresh tun bypass routes failed")
				return false
			}
			h.cleanup = cleanup
			h.bypass = slices.Clone(bypassPrefixes)
		}
		publishDNS()
		return len(bypassNames) == 0 && len(watchedDNS) == 0
	}
	for attempt := 1; len(bypassNames) > 0; attempt++ {
		var lastErr error
		var lastHost, lastServer string
		var failed [2]bool
		pending := make([]bypassName, 0, len(bypassNames))
		for _, name := range bypassNames {
			// A locked PF fence permits no upstream traffic during setup.
			// Defer DNS until Serve, when the capture routes are in place.
			if h.Config.Killswitch && runtime.GOOS == "darwin" {
				pending = append(pending, name)
				continue
			}
			// One failure says enough about a resolver for this round.
			if failed[btoi(name.system)] {
				pending = append(pending, name)
				continue
			}
			retry, err := lookupBypass(ctx, name)
			if err != nil {
				return fmt.Errorf("parse tun bypass route %q: %w", name.host, err)
			}
			if retry != nil {
				pending = append(pending, name)
				failed[btoi(name.system)] = true
				lastErr, lastHost, lastServer = retry, name.host, "system"
				if !name.system {
					lastServer = resolver.Client.Addr
				}
			}
		}
		if bypassNames = pending; len(bypassNames) == 0 {
			break
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if lastErr != nil {
			e := log.Debug()
			switch {
			case attempt == 1:
				e = log.Warn()
			case attempt%6 == 0:
				e = log.Info()
			}
			e.Err(lastErr).Str("tun_name", h.name).Str("tun_host", lastHost).Str("dns_server", lastServer).Int("attempt", attempt).Msg("tun bypass host lookup failed")
		}
		if runtime.GOOS == "darwin" {
			// The lookup may fail only because routes left by an earlier run still
			// name a gone gateway, or because a captive portal black-holes DoH
			// until authorized. Configuring what is known replaces those routes
			// and takes over traffic, so the wait is an outage instead of a leak.
			// With split capture, sockets bound to the physical interface use
			// a scoped default. Other platforms have no such routes and keep
			// waiting with no tun route installed.
			if err := configure(); err != nil {
				return err
			}
			for _, d := range tcpDNS {
				if slices.Contains(bypassNames, bypassName{d.host, true}) {
					d.pool.Store(&fastdns.TCPDialer{})
				}
			}
			slices.SortStableFunc(bypassNames, func(a, b bypassName) int {
				return btoi(b.system) - btoi(a.system)
			})
			h.retryBypass = retryBypass
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(5 * time.Second):
		}
	}
	if err := configure(); err != nil {
		return err
	}
	if len(watchedDNS) != 0 {
		h.retryBypass = retryBypass
	}

	publishDNS()
	log.Info().Str("tun_name", h.name).Str("tun_address", addressPrefix.String()).Msg("wait tun address update")
	deadline := time.Now().Add(10 * time.Second)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		addr := addressPrefix.Addr().Unmap()
		ready := false
		ifis, err := net.Interfaces()
		if err != nil {
			return fmt.Errorf("wait tun address ready: %w", err)
		}
		for _, ifi := range ifis {
			if !strings.EqualFold(ifi.Name, h.name) {
				continue
			}
			addrs, err := ifi.Addrs()
			if err != nil {
				return fmt.Errorf("wait tun address ready: %w", err)
			}
			for _, a := range addrs {
				ipNet, ok := a.(*net.IPNet)
				if !ok {
					continue
				}
				ip := ipNet.IP
				if ip4 := ip.To4(); ip4 != nil {
					ip = ip4
				}
				ipaddr, ok := netip.AddrFromSlice(ip)
				if ok && ipaddr.Unmap() == addr {
					ln, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IP(addr.AsSlice())})
					if err != nil {
						break
					}
					ln.Close()
					ready = true
					break
				}
			}
			break
		}
		if ready {
			break
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("wait tun address %s ready timeout: interface=%s", addressPrefix, h.name)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
	log.Info().Str("tun_name", h.name).Str("tun_address", addressPrefix.String()).Msg("tun address updated")
	log.Info().Str("tun_name", h.name).Msg("tun link up")
	for _, prefix := range bypassPrefixes {
		log.Info().Str("tun_name", h.name).Str("tun_route", prefix.String()).Msg("tun bypass route updated")
	}
	for _, prefix := range routePrefixes {
		log.Info().Str("tun_name", h.name).Str("tun_route", prefix.String()).Msg("tun route updated")
	}
	if len(routePrefixes) == 0 {
		log.Info().Str("tun_name", h.name).Str("tun_route", "none").Msg("tun route updated")
	}

	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	var ep *channel.Endpoint
	defer func() {
		if !loaded {
			if ep != nil {
				ep.Close()
			}
			s.Close()
			s.Wait()
		}
	}()

	sackEnabledOpt := tcpip.TCPSACKEnabled(true)
	if err := s.SetTransportProtocolOption(tcp.ProtocolNumber, &sackEnabledOpt); err != nil {
		return fmt.Errorf("enable tcp sack: %s", err)
	}
	// gvisor defaults to reno; cubic recovers faster from drops on the
	// stack-to-tun path (channel queue or tun ring overflow).
	congestionControlOpt := tcpip.CongestionControlOption("cubic")
	if err := s.SetTransportProtocolOption(tcp.ProtocolNumber, &congestionControlOpt); err != nil {
		return fmt.Errorf("set tcp congestion control: %s", err)
	}
	tcpBufferSize := max(cmp.Or(h.Config.Forward.TcpBufferSize, tcp.MaxBufferSize), tcp.MinBufferSize)
	tcpBufferSizeOpt := tcpip.TCPSendBufferSizeRangeOption{
		Min:     tcp.MinBufferSize,
		Default: tcpBufferSize,
		Max:     max(tcpBufferSize, tcp.MaxBufferSize),
	}
	if err := s.SetTransportProtocolOption(tcp.ProtocolNumber, &tcpBufferSizeOpt); err != nil {
		return fmt.Errorf("set tcp send buffer size: %s", err)
	}
	tcpReceiveBufferSizeOpt := tcpip.TCPReceiveBufferSizeRangeOption(tcpBufferSizeOpt)
	if err := s.SetTransportProtocolOption(tcp.ProtocolNumber, &tcpReceiveBufferSizeOpt); err != nil {
		return fmt.Errorf("set tcp receive buffer size: %s", err)
	}

	ep = channel.New(cmp.Or(h.Config.StackQueueSize, 4096), uint32(h.mtu.Load()), "")
	ep.LinkEPCapabilities = stack.CapabilityRXChecksumOffload
	// With gVisor GSO the tcp sender builds super-segments up to the
	// endpoint GSOMaxSize (32KB) and splits them into MSS-sized packets
	// only at write time, amortizing the per-segment send-loop, route and
	// packet-delivery costs. Packets reaching the tun write loop are still
	// at most MSS bytes, so the device-level GRO/GSO offload is unaffected.
	ep.SupportedGSOKind = stack.GVisorGSOSupported
	if err := s.CreateNIC(1, ep); err != nil {
		return fmt.Errorf("create tun stack nic: %s", err)
	}
	if err := s.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol:          header.IPv4ProtocolNumber,
		AddressWithPrefix: addressPrefix,
	}, stack.AddressProperties{}); err != nil {
		return fmt.Errorf("add tun stack address: %s", err)
	}
	if err := s.SetPromiscuousMode(1, true); err != nil {
		return fmt.Errorf("enable tun promiscuous mode: %s", err)
	}
	if err := s.SetSpoofing(1, true); err != nil {
		return fmt.Errorf("enable tun spoofing mode: %s", err)
	}

	s.AddRoute(tcpip.Route{Destination: header.IPv4EmptySubnet, NIC: 1})
	s.AddRoute(tcpip.Route{Destination: header.IPv6EmptySubnet, NIC: 1})

	tcpForwarder := tcp.NewForwarder(s, tcpBufferSize, cmp.Or(h.Config.Forward.TcpMaxInFlight, 1024), h.forwardTCP)
	udpForwarder := udp.NewForwarder(s, h.forwardUDP)
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpForwarder.HandlePacket)
	s.SetTransportProtocolHandler(udp.ProtocolNumber, udpForwarder.HandlePacket)

	h.stack = s
	h.endpoint = ep
	h.cleanup = cleanup
	h.routes = routePrefixes
	h.bypass = slices.Clone(bypassPrefixes)
	for _, prefix := range bypassPrefixes {
		if prefix.Addr().Is4() && prefix.Bits() == 32 && !prefix.Addr().IsLoopback() {
			h.egressAddr = prefix.Addr()
			break
		}
	}
	if addr := netip.AddrFrom4([4]byte{1, 1, 1, 1}); !h.egressAddr.IsValid() && !slices.ContainsFunc(routePrefixes, func(prefix netip.Prefix) bool { return prefix.Contains(addr) }) {
		h.egressAddr = addr
	}
	if h.meshPin == nil && h.egressAddr.IsValid() {
		// The routes are repaired by now, so the egress names the interface
		// main could not bind when an earlier run left stale routes behind.
		if ip, iface, err := h.bindLocal(h.egressAddr.String()); err != nil {
			log.Warn().Err(err).Str("tun_name", h.name).Str("tun_egress_addr", h.egressAddr.String()).Msg("tun bind local dialer failed, waiting for egress watch")
		} else {
			log.Info().Str("tun_name", h.name).NetIPAddr("tun_local_ip", ip).Str("tun_local_interface", iface).Msg("tun bind local dialer")
		}
	}
	if h.Config.Killswitch {
		if err := tunApplyFence(ctx, h.name, h.Config.Routes...); err != nil {
			if lockErr := tunApplyFence(context.WithoutCancel(ctx), ""); lockErr != nil {
				log.Error().Err(lockErr).Str("tun_name", h.name).Msg("lock tun fence failed")
			}
			return fmt.Errorf("enable tun fence: %w", err)
		}
	}
	// Load's context bounds setup; returned streams live until Unload.
	h.ctx, h.cancel = context.WithCancel(context.Background())
	if h.meshPin != nil {
		if _, _, err := h.pinMeshEntry(ctx, tunMeshBypass, h.bindLocal); err != nil {
			h.meshPending = true
			log.Warn().Err(err).Str("tun_name", h.name).Msg("tun mesh entry unavailable, waiting for egress watch")
		}
	}
	// From here Unload owns the device, stack, fence and routes, including
	// rollback if publishing the system resolver fails.
	loaded = true
	if err := h.installMeshDNS(ctx, tunMeshDNS); err != nil {
		s.Wait()
		return err
	}
	return nil
}

func (h *TunHandler) installMeshDNS(ctx context.Context, install func(string, netip.Addr) (func() error, error)) error {
	if h.meshPin == nil {
		return nil
	}
	dns := h.address.Addr().Next()
	err := ctx.Err()
	if err == nil {
		h.meshDNSCleanup, err = install(h.name, dns)
		if err == nil {
			err = ctx.Err()
		}
	}
	if err != nil {
		log.Error().Err(err).Str("tun_name", h.name).NetIPAddr("dns_server", dns).Msg("install tun mesh dns failed")
		return errors.Join(fmt.Errorf("install tun mesh dns: %w", err), h.Unload())
	}
	log.Info().Str("tun_name", h.name).NetIPAddr("dns_server", dns).Msg("tun mesh dns installed")
	return nil
}

func (h *TunHandler) clearMeshDNS() error {
	if h.meshDNSCleanup != nil {
		if err := h.meshDNSCleanup(); err != nil {
			log.Warn().Err(err).Str("tun_name", h.name).NetIPAddr("dns_server", h.address.Addr().Next()).Msg("remove tun mesh dns failed")
			return fmt.Errorf("remove tun mesh dns: %w", err)
		}
		h.meshDNSCleanup = nil
	}
	return nil
}

func (h *TunHandler) Unload() error {
	var err error
	first := false
	h.once.Do(func() {
		first = true
		if h.cancel != nil {
			h.cancel()
		}
		if h.Config.Killswitch {
			if err := tunApplyFence(context.Background(), ""); err != nil {
				log.Error().Err(err).Str("tun_name", h.name).Msg("lock tun fence failed")
			}
		}
		h.mu.Lock()
		err = errors.Join(h.clearMeshDNS(), h.clearMeshBypasses())
		if h.cleanup != nil {
			h.cleanup()
		}
		h.mu.Unlock()
		if h.device != nil {
			h.device.Close()
		}
		if h.endpoint != nil {
			h.endpoint.Close()
		}
		if h.stack != nil {
			h.stack.Close()
		}
	})
	if !first && h.meshPin != nil {
		h.mu.Lock()
		err = errors.Join(h.clearMeshDNS(), h.clearMeshBypasses())
		h.mu.Unlock()
	}
	return err
}

// watchEgress re-pins the routes that carry the handler's own upstream
// connections when the physical network changes. The routes into the tun are
// left in place meanwhile, so traffic fails until the re-pin succeeds instead
// of falling back to the physical interface.
func (h *TunHandler) watchEgress(ctx context.Context) {
	timer := time.NewTimer(0)
	defer timer.Stop()
	attempt := 0
	repinned := time.Now().UnixNano()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		timer.Reset(3 * time.Second)
		gateway, index := tunDefaultGateway()
		changed := gateway != h.gateway || index != h.gatewayIndex
		// Dials that started before the last re-pin may still fail after it;
		// the 10s floor also keeps a dead destination from re-pinning forever.
		if failed := h.dialFailed.Load(); (attempt == 0 || h.meshPending) && !changed && failed > repinned+int64(10*time.Second) {
			log.Warn().Str("tun_name", h.name).Time("tun_dial_failed", time.Unix(0, failed)).Msg("tun egress dial failed locally, repinning")
			changed = true
		}
		addr := ""
		if h.egressAddr.IsValid() {
			addr = h.egressAddr.String()
		} else if gateway.IsValid() {
			addr = gateway.String()
		}
		if addr != "" && attempt == 0 && !changed && !h.meshPending {
			ip, err := GetPreferedLocalIP(addr)
			if err == nil && ip == h.egressIP {
				_, err = GetNetInterfaceByLocalIP(ip)
			}
			if err != nil || ip != h.egressIP {
				log.Warn().Err(err).Str("tun_name", h.name).Str("tun_egress_addr", addr).NetIPAddr("tun_local_ip", h.egressIP).NetIPAddr("tun_egress_ip", ip).Msg("tun egress route lost, repinning")
				changed = true
			}
		}
		if changed || attempt != 0 || h.meshPending {
			// Entry lookup needs the resolver's own bootstrap bypass. A failed
			// rebind skips the normal retry below.
			if attempt != 0 && h.meshPin != nil && h.retryBypass != nil {
				lookupCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
				if h.retryBypass(lookupCtx) {
					h.retryBypass = nil
				}
				cancel()
			}
			attempt++
			// Some platforms do not report a gateway change. Periodically
			// repair stale resolver routes even while entry DNS is failing.
			repair := !h.meshPending || changed || attempt%10 == 0
			ip, iface, err := h.repin(addr, repair)
			if h.meshPending {
				h.gateway, h.gatewayIndex = gateway, index
				if repair {
					repinned = time.Now().UnixNano()
				}
			}
			if err != nil {
				e := log.Debug()
				switch {
				case attempt == 1:
					e = log.Warn()
				case attempt%10 == 0:
					e = log.Info()
				}
				e.Err(err).Str("tun_name", h.name).Int("attempt", attempt).Msg("tun egress route repin failed, retrying")
				if h.meshPin != nil && (attempt == 1 || attempt%10 == 0) {
					h.logMeshConflicts()
				}
				continue
			}
			log.Info().Str("tun_name", h.name).NetIPAddr("tun_local_ip", ip).Str("tun_local_interface", iface).Int("attempt", attempt).Msg("tun egress route repinned")
			if h.meshPin != nil {
				h.logMeshConflicts()
			}
			h.gateway, h.gatewayIndex = gateway, index
			attempt = 0
			repinned = time.Now().UnixNano()
			select {
			case h.probe <- struct{}{}:
			default:
			}
		}
		if h.retryBypass != nil {
			// Bound the whole round, not each outstanding name.
			lookupCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
			done := h.retryBypass(lookupCtx)
			cancel()
			if done {
				h.retryBypass = nil
			}
			if !h.egressAddr.IsValid() {
				for _, prefix := range h.bypass {
					if prefix.Addr().Is4() && prefix.Bits() == 32 && !prefix.Addr().IsLoopback() {
						h.egressAddr = prefix.Addr()
						break
					}
				}
			}
		}
	}
}

func (h *TunHandler) repin(addr string, repair bool) (netip.Addr, string, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if err := h.ctx.Err(); err != nil {
		return netip.Addr{}, "", err
	}
	// A failed entry lookup must not tear down working DNS bypasses on
	// every retry. A changed gateway still requires a full rebind.
	if h.meshPending && !repair {
		if err := h.unpinMeshEntry(); err != nil {
			return netip.Addr{}, "", err
		}
	} else {
		h.meshPending = false
		if err := h.clearMeshBypasses(); err != nil {
			return netip.Addr{}, "", err
		}
		cleanup, err := h.configureRoutes(h.address, h.routes, h.bypass)
		if err != nil {
			return netip.Addr{}, "", err
		}
		h.cleanup = cleanup
	}
	if h.meshPin != nil {
		ip, iface, err := h.pinMeshEntry(h.ctx, tunMeshBypass, h.bindLocal)
		h.meshPending = err != nil
		return ip, iface, err
	}
	if addr == "" {
		h.closeIdleConnections()
		return netip.Addr{}, "", nil
	}
	ip, iface, err := h.bindLocal(addr)
	if err != nil {
		return netip.Addr{}, "", err
	}
	h.closeIdleConnections()
	return ip, iface, nil
}

// bindLocal binds the local dialer to the interface the egress address
// leaves through, so direct dials go out of the physical network and never
// back into the tun.
func (h *TunHandler) bindLocal(addr string) (netip.Addr, string, error) {
	ip, err := GetPreferedLocalIP(addr)
	if err != nil {
		return netip.Addr{}, "", err
	}
	if h.address.Contains(ip) {
		return netip.Addr{}, "", fmt.Errorf("route to %s still uses %s", addr, h.name)
	}
	iface, err := GetNetInterfaceByLocalIP(ip)
	if err != nil {
		return netip.Addr{}, "", err
	}
	h.egressIP = ip
	if d := h.local.Load(); d != nil {
		bind := ip.String()
		if runtime.GOOS == "darwin" {
			bind = iface
		}
		if d.Interface != bind {
			d := *d
			d.Interface = bind
			h.local.Store(&d)
		}
	}
	return ip, iface, nil
}

// closeIdleConnections drops the upstream sessions bound to the previous
// local address; the next dial opens a fresh one.
func (h *TunHandler) closeIdleConnections() {
	for _, dialer := range h.Dialers {
		for dialer != nil {
			v := reflect.ValueOf(dialer)
			if v.Kind() != reflect.Pointer || v.IsNil() {
				break
			}
			if c, ok := dialer.(interface{ CloseIdleConnections() }); ok {
				c.CloseIdleConnections()
			}
			if v = v.Elem(); v.Kind() != reflect.Struct {
				break
			}
			f := v.FieldByName("Dialer")
			if !f.IsValid() || !f.CanInterface() {
				break
			}
			dialer, _ = f.Interface().(Dialer)
		}
	}
	resolvers := []*DnsResolver{h.DnsResolver}
	if h.LocalDialer != nil && h.LocalDialer.DnsResolver != h.DnsResolver {
		resolvers = append(resolvers, h.LocalDialer.DnsResolver)
	}
	for _, resolver := range resolvers {
		if resolver == nil || resolver.Client == nil {
			continue
		}
		if d, ok := resolver.Client.Dialer.(*dnsTCPDialer); ok {
			if pool := d.pool.Load(); pool != nil && pool.Addr != nil {
				d.pool.CompareAndSwap(pool, d.newPool(pool.Addr.AddrPort().Addr().Unmap()))
			}
		}
		if d, ok := resolver.Client.Dialer.(*fastdns.HTTPDialer); ok {
			if t, ok := d.Transport.(interface{ CloseIdleConnections() }); ok {
				t.CloseIdleConnections()
			}
		}
	}
}

// tunLocalDialer dials through the handler's current local dialer, which
// repin replaces when the physical interface changes.
type tunLocalDialer struct {
	h *TunHandler
}

func (d tunLocalDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	local := cmp.Or(d.h.local.Load(), d.h.LocalDialer)
	if local == nil {
		return nil, errors.New("tun: local dialer unavailable")
	}
	// An unbound socket follows the routes back into the tun, or past it. Fail
	// until main or the egress watch binds the physical interface.
	if local.Interface == "" {
		return nil, errors.New("tun: local dialer not bound to an interface yet")
	}
	return local.DialContext(ctx, network, address)
}

var tunPacketOffset = func() int {
	switch runtime.GOOS {
	case "windows":
		return 0
	case "darwin":
		return 4
	default:
		return 16
	}
}()

func (h *TunHandler) Serve(ctx context.Context) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg sync.WaitGroup
	errc := make(chan error, 2)
	wg.Go(func() {
		batchSize := cmp.Or(h.device.BatchSize(), 1)
		bufs := make([][]byte, batchSize)
		sizes := make([]int, batchSize)
		views := make([]*buffer.View, batchSize)
		releaseViews := func() {
			for i, view := range views {
				if view != nil {
					view.Release()
					views[i] = nil
				}
			}
		}
		defer releaseViews()

		for {
			select {
			case <-ctx.Done():
				errc <- ctx.Err()
				return
			default:
			}

			size := tunPacketOffset + cmp.Or(int(h.mtu.Load()), 1500)
			for i := range views {
				view := views[i]
				if view == nil {
					view = buffer.NewViewSize(size)
					views[i] = view
				} else if view.Capacity() < size {
					view.Release()
					view = buffer.NewViewSize(size)
					views[i] = view
				} else {
					view.Reset()
					view.Grow(size)
				}
				bufs[i] = view.AsSlice()
				sizes[i] = 0
			}

			n, err := h.device.Read(bufs, sizes, tunPacketOffset)
			if errors.Is(err, tun.ErrTooManySegments) {
				log.Warn().Err(err).Str("tun_name", h.name).Msg("tun read too many segments")
				continue
			}
			if err != nil {
				errc <- err
				return
			}

			for i := range n {
				view := views[i]
				views[i] = nil
				if sizes[i] == 0 {
					view.Release()
					continue
				}
				if tunPacketOffset+sizes[i] > view.Size() {
					log.Debug().Str("tun_name", h.name).Int("packet_size", sizes[i]).Int("buffer_size", view.Size()-tunPacketOffset).Msg("tun drop oversized packet")
					view.Release()
					continue
				}
				packet := view.AsSlice()[tunPacketOffset : tunPacketOffset+sizes[i]]
				var network tcpip.NetworkProtocolNumber
				switch packet[0] >> 4 {
				case 4:
					network = header.IPv4ProtocolNumber
				case 6:
					network = header.IPv6ProtocolNumber
				default:
					log.Debug().Str("tun_name", h.name).Int("packet_size", len(packet)).Msg("tun drop unknown ip packet")
					view.Release()
					continue
				}
				view.CapLength(tunPacketOffset + sizes[i])
				view.TrimFront(tunPacketOffset)
				pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
					Payload: buffer.MakeWithView(view),
				})
				pkt.NetworkProtocolNumber = network
				pkt.RXChecksumValidated = true
				h.endpoint.InjectInbound(network, pkt)
				pkt.DecRef()
			}
		}
	})
	wg.Go(func() {
		batchSize := cmp.Or(h.device.BatchSize(), 1)
		pkts := make([]*stack.PacketBuffer, 0, batchSize)
		bufs := make([][]byte, 0, batchSize)
		copyBufs := make([][]byte, 0, batchSize)
		writePkts := make([]*stack.PacketBuffer, 0, batchSize)
		for {
			pkt := h.endpoint.ReadContext(ctx)
			if pkt == nil {
				errc <- ctx.Err()
				return
			}

			pkts = append(pkts[:0], pkt)
			for len(pkts) < batchSize {
				pkt = h.endpoint.Read()
				if pkt == nil {
					break
				}
				pkts = append(pkts, pkt)
			}

			bufs = bufs[:0]
			copyBufs = copyBufs[:0]
			writePkts = writePkts[:0]
			for _, pkt := range pkts {
				pktSize := pkt.Size()
				if pktSize == 0 {
					pkt.DecRef()
					continue
				}
				if buf, ok := tunPacketHeadroomSlice(pkt, pktSize); ok {
					bufs = append(bufs, buf)
				} else {
					buf := tunGetCopyBuffer(tunPacketOffset + pktSize)
					n := tunPacketOffset + tunCopyPacket(buf[tunPacketOffset:tunPacketOffset+pktSize], pkt)
					bufs = append(bufs, buf[:n])
					copyBufs = append(copyBufs, buf)
				}
				writePkts = append(writePkts, pkt)
			}
			if len(bufs) == 0 {
				continue
			}
			_, err := h.device.Write(bufs, tunPacketOffset)
			for _, pkt := range writePkts {
				pkt.DecRef()
			}
			for _, buf := range copyBufs {
				tunPutCopyBuffer(buf)
			}
			if err != nil {
				errc <- err
				return
			}
		}
	})
	wg.Go(func() {
		for {
			select {
			case <-ctx.Done():
				return
			case event, ok := <-h.device.Events():
				if !ok {
					return
				}
				if event&tun.EventUp != 0 {
					log.Info().Str("tun_name", h.name).Msg("tun device up")
				}
				if event&tun.EventDown != 0 {
					log.Info().Str("tun_name", h.name).Msg("tun device down")
				}
				if event&tun.EventMTUUpdate != 0 {
					mtu, err := h.device.MTU()
					if err != nil {
						log.Error().Err(err).Str("tun_name", h.name).Msg("tun mtu update error")
						continue
					}
					if mtu > 0 {
						h.mtu.Store(int64(mtu))
						h.endpoint.SetMTU(uint32(mtu))
					}
					log.Info().Str("tun_name", h.name).Int("tun_mtu", mtu).Msg("tun mtu updated")
				}
			}
		}
	})

	if h.Config.CaptivePortalProbeURL != "" {
		h.probe = make(chan struct{}, 1)
		wg.Go(func() {
			for {
				h.probeNetwork(ctx)
				select {
				case <-ctx.Done():
					return
				case <-h.probe:
				}
			}
		})
	}
	if h.meshPin != nil || h.egressAddr.IsValid() || h.retryBypass != nil || runtime.GOOS == "darwin" && len(h.routes) > 0 {
		wg.Go(func() { h.watchEgress(ctx) })
	}

	select {
	case <-ctx.Done():
	case err := <-errc:
		if err != nil && !errors.Is(err, os.ErrClosed) && !errors.Is(err, context.Canceled) {
			log.Error().Err(err).Str("tun_name", h.name).Msg("tun handler stopped")
		}
	}

	cancel()
	h.Unload()
	wg.Wait()
	if h.stack != nil {
		h.stack.Wait()
	}
}

func (h *TunHandler) probeNetwork(ctx context.Context) {
	if target := h.Config.CaptivePortalProbeURL; target != "" {
		transport := &http.Transport{DialContext: tunLocalDialer{h}.DialContext, DisableKeepAlives: true}
		client := &http.Client{Transport: transport, Timeout: 3 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if err != nil {
			return
		}
		resp, err := client.Do(req)
		if err != nil {
			log.Warn().Str("tun_name", h.name).Msg("tun physical network probe unavailable")
			return
		}
		resp.Body.Close()
		log.Info().Str("tun_name", h.name).Int("status", resp.StatusCode).Msg("tun physical network probe response")
	}
}

func (h *TunHandler) forwardTCP(r *tcp.ForwarderRequest) {
	id := r.ID()
	serverIP := id.Local.Addr()
	var tcpTimeout time.Duration
	if timeout := cmp.Or(h.Config.Forward.TcpTimeout, 600); timeout > 0 {
		tcpTimeout = time.Duration(timeout) * time.Second
	}
	req := TunRequest{
		TunName:    h.name,
		Network:    "tcp",
		RemoteAddr: id.Remote,
		ServerAddr: id.Local,
		Host:       serverIP.String(),
		Port:       id.Local.Port(),
		TraceID:    log.NewXID(),
	}
	var (
		wq           waiter.Queue
		lconn        net.Conn
		completed    bool
		localConnErr error
		stopLocal    func() bool
	)
	defer func() {
		if stopLocal != nil {
			stopLocal()
		}
		if lconn != nil {
			lconn.Close()
		}
	}()

	ensureLocalConn := func() (net.Conn, error) {
		if lconn != nil {
			return lconn, nil
		}
		if completed {
			if localConnErr != nil {
				return nil, localConnErr
			}
			return nil, errors.New("tun tcp forwarder request already completed")
		}
		ep, tcpipErr := r.CreateEndpoint(&wq)
		if tcpipErr != nil {
			log.Error().Xid("trace_id", req.TraceID).Str("tun_name", h.name).NetIPAddr("remote_ip", req.RemoteAddr.Addr()).NetIPAddrPort("req_hostport", req.ServerAddr).Str("tun_host", req.Host).Uint16("tun_port", req.Port).Str("forward_dialer_name", h.Config.Forward.Dialer).Str("error", tcpipErr.String()).Msg("tun tcp create endpoint error")
			r.Complete(true)
			completed = true
			localConnErr = fmt.Errorf("create tun tcp endpoint: %s", tcpipErr.String())
			return nil, localConnErr
		}
		r.Complete(false)
		completed = true
		conn := gonet.NewTCPConn(&wq, ep)
		lconn = conn
		stopLocal = context.AfterFunc(cmp.Or(h.ctx, context.Background()), func() { conn.Close() })
		if tcpTimeout > 0 {
			_ = lconn.SetDeadline(time.Now().Add(tcpTimeout))
		}
		return lconn, nil
	}

	addr := req.ServerAddr.Addr()
	if !addr.IsValid() || addr.IsUnspecified() || addr.IsMulticast() || addr.Is4() && addr.As4() == [4]byte{255, 255, 255, 255} {
		log.Debug().Xid("trace_id", req.TraceID).Str("tun_name", h.name).Str("tun_network", req.Network).NetIPAddr("remote_ip", req.RemoteAddr.Addr()).NetIPAddrPort("req_hostport", req.ServerAddr).Str("tun_host", req.Host).Uint16("tun_port", req.Port).Msg("reject tun local request")
		r.Complete(true)
		return
	}
	if h.interceptTunDNS(req.Port, addr) {
		if _, err := ensureLocalConn(); err != nil {
			return
		}
		h.serveTCPDNS(req, lconn)
		return
	}

	if h.Config.DisableIpv6 && req.ServerAddr.Addr().Is6() {
		log.Debug().Xid("trace_id", req.TraceID).Str("tun_name", h.name).Str("tun_network", req.Network).NetIPAddr("remote_ip", req.RemoteAddr.Addr()).NetIPAddrPort("req_hostport", req.ServerAddr).Str("tun_host", req.Host).Uint16("tun_port", req.Port).Msg("reject tun ipv6 request")
		r.Complete(true)
		return
	}
	if h.address.Contains(addr) {
		log.Debug().Xid("trace_id", req.TraceID).Str("tun_name", h.name).Str("tun_network", req.Network).NetIPAddr("remote_ip", req.RemoteAddr.Addr()).NetIPAddrPort("req_hostport", req.ServerAddr).Str("tun_host", req.Host).Uint16("tun_port", req.Port).Msg("reject tun local request")
		r.Complete(true)
		return
	}

	var (
		clientHelloOnce sync.Once
		clientHello     *tls.ClientHelloInfo
		clientHelloErr  error
	)
	req.TLSClientHello = func() (*tls.ClientHelloInfo, error) {
		clientHelloOnce.Do(func() {
			c, err := ensureLocalConn()
			if err != nil {
				clientHelloErr = err
				return
			}
			// server-first protocols (smtp, ftp, mysql) never send, so bound the peek
			_ = c.SetReadDeadline(time.Now().Add(time.Second))
			data := make([]byte, 0, 2048)
			for {
				n, err := c.Read(data[len(data):cap(data)])
				data = data[:len(data)+n]
				if err != nil {
					if !errors.Is(err, io.EOF) && !errors.Is(err, os.ErrDeadlineExceeded) {
						log.Error().Err(err).Xid("trace_id", req.TraceID).Str("tun_name", h.name).NetIPAddr("remote_ip", req.RemoteAddr.Addr()).NetIPAddrPort("req_hostport", req.ServerAddr).Msg("failed to peek data from tun tcp connection")
						clientHelloErr = err
					}
					break
				}
				// read the whole tls record, post-quantum client hellos often exceed one segment
				if len(data) < 5 || data[0] != 0x16 || data[1] != 0x03 {
					break
				}
				size := 5 + (int(data[3])<<8 | int(data[4]))
				if len(data) >= size || size > 5+16384 {
					break
				}
				if cap(data) < size {
					data = slices.Grow(data, size-len(data))
				}
			}
			if tcpTimeout > 0 {
				_ = c.SetReadDeadline(time.Now().Add(tcpTimeout))
			} else {
				_ = c.SetReadDeadline(time.Time{})
			}
			if len(data) > 0 {
				lconn = &ConnWithData{Conn: c, Data: data}
			}
			if clientHelloErr == nil && len(data) > 40 && data[0] == 0x16 && data[1] == 0x03 {
				clientHello = tunParseClientHello(data)
				if clientHello == nil {
					log.Debug().Xid("trace_id", req.TraceID).Str("tun_name", h.name).NetIPAddr("remote_ip", req.RemoteAddr.Addr()).NetIPAddrPort("req_hostport", req.ServerAddr).Msg("parse tls client hello failed")
				}
			}
		})
		return clientHello, clientHelloErr
	}

	var (
		processInfoOnce sync.Once
		processInfo     *ConnProcessInfo
	)
	req.ProcessInfo = func() (*ConnProcessInfo, error) {
		processInfoOnce.Do(func() {
			c, err := ensureLocalConn()
			if err != nil {
				return
			}
			info, err := GetTCPConnProcessInfo(c)
			if err == nil {
				processInfo = &info
			}
		})
		return processInfo, nil
	}

	ctx, dialer, dialerName, ok := h.prepareDial(&req)
	if !ok {
		if !completed {
			r.Complete(true)
		}
		return
	}
	if localConnErr != nil {
		return
	}

	dialAddr := req.ServerAddr.String()
	if req.meshProxy.IsValid() {
		dialAddr = req.meshProxy.String()
	} else if req.dialHost != "" {
		dialAddr = net.JoinHostPort(req.dialHost, strconv.Itoa(int(req.Port)))
	}
	dialCtx, dialCancel := h.forwardDialContext(ctx)
	rconn, err := dialer.DialContext(dialCtx, "tcp", dialAddr)
	dialCancel()
	if err != nil {
		var oe *net.OpError
		if errors.As(err, &oe) && AddrPortFromNetAddr(oe.Addr).Addr().Unmap().Is4() && (errors.Is(err, syscall.EADDRNOTAVAIL) || errors.Is(err, syscall.ENETUNREACH)) {
			h.dialFailed.Store(time.Now().UnixNano())
		}
		log.Error().Err(err).Xid("trace_id", req.TraceID).Str("tun_name", h.name).NetIPAddr("remote_ip", req.RemoteAddr.Addr()).NetIPAddrPort("req_hostport", req.ServerAddr).Str("tun_host", req.Host).Uint16("tun_port", req.Port).Str("tun_dial_addr", dialAddr).Str("forward_dialer_name", dialerName).Msg("tun tcp dial error")
		if !completed {
			r.Complete(true)
		}
		if rconn != nil {
			rconn.Close()
		}
		return
	}
	defer rconn.Close()
	stopRemote := context.AfterFunc(ctx, func() { rconn.Close() })
	defer stopRemote()

	if _, err = ensureLocalConn(); err != nil {
		return
	}
	if tcpTimeout > 0 {
		_ = lconn.SetDeadline(time.Time{})
	}

	h.logForward(req, dialerName)

	touch, stop := tunStartIdleTimer(tcpTimeout, lconn, rconn)
	defer stop()

	tunRelayTCP(lconn, rconn, touch)

	h.logData(context.Background(), req, dialerName)
}

func (h *TunHandler) forwardUDP(r *udp.ForwarderRequest) bool {
	id := r.ID()
	serverIP := id.Local.Addr()
	if h.meshTarget(serverIP) {
		return false
	}
	req := TunRequest{
		TunName:    h.name,
		Network:    "udp",
		RemoteAddr: id.Remote,
		ServerAddr: id.Local,
		Host:       serverIP.String(),
		Port:       id.Local.Port(),
		TraceID:    log.NewXID(),
	}
	addr := req.ServerAddr.Addr()
	if !addr.IsValid() || addr.IsUnspecified() || addr.IsMulticast() || addr.Is4() && addr.As4() == [4]byte{255, 255, 255, 255} {
		log.Debug().Xid("trace_id", req.TraceID).Str("tun_name", h.name).Str("tun_network", req.Network).NetIPAddr("remote_ip", req.RemoteAddr.Addr()).NetIPAddrPort("req_hostport", req.ServerAddr).Str("tun_host", req.Host).Uint16("tun_port", req.Port).Msg("reject tun local request")
		var wq waiter.Queue
		ep, tcpipErr := r.CreateEndpoint(&wq)
		if tcpipErr != nil {
			log.Error().Xid("trace_id", req.TraceID).Str("tun_name", h.name).NetIPAddr("remote_ip", req.RemoteAddr.Addr()).NetIPAddrPort("req_hostport", req.ServerAddr).Str("tun_host", req.Host).Uint16("tun_port", req.Port).Str("error", tcpipErr.String()).Msg("tun udp create endpoint error")
		} else {
			ep.Close()
		}
		return false
	}
	if h.interceptTunDNS(req.Port, addr) {
		var wq waiter.Queue
		ep, tcpipErr := r.CreateEndpoint(&wq)
		if tcpipErr != nil {
			log.Error().Xid("trace_id", req.TraceID).Str("tun_name", h.name).NetIPAddr("remote_ip", req.RemoteAddr.Addr()).NetIPAddrPort("req_hostport", req.ServerAddr).Str("tun_host", req.Host).Uint16("tun_port", req.Port).Str("error", tcpipErr.String()).Msg("tun udp create endpoint error")
			return false
		}
		lconn := gonet.NewUDPConn(&wq, ep)
		go h.serveUDP(req, lconn)
		return true
	}
	if h.Config.DisableUdp {
		log.Debug().Xid("trace_id", req.TraceID).Str("tun_name", h.name).Str("tun_network", req.Network).NetIPAddr("remote_ip", req.RemoteAddr.Addr()).NetIPAddrPort("req_hostport", req.ServerAddr).Str("tun_host", req.Host).Uint16("tun_port", req.Port).Msg("reject tun udp request")
		return false
	}
	if h.Config.DisableIpv6 && req.ServerAddr.Addr().Is6() {
		log.Debug().Xid("trace_id", req.TraceID).Str("tun_name", h.name).Str("tun_network", req.Network).NetIPAddr("remote_ip", req.RemoteAddr.Addr()).NetIPAddrPort("req_hostport", req.ServerAddr).Str("tun_host", req.Host).Uint16("tun_port", req.Port).Msg("reject tun ipv6 request")
		var wq waiter.Queue
		ep, tcpipErr := r.CreateEndpoint(&wq)
		if tcpipErr != nil {
			log.Error().Xid("trace_id", req.TraceID).Str("tun_name", h.name).NetIPAddr("remote_ip", req.RemoteAddr.Addr()).NetIPAddrPort("req_hostport", req.ServerAddr).Str("tun_host", req.Host).Uint16("tun_port", req.Port).Str("error", tcpipErr.String()).Msg("tun udp create endpoint error")
		} else {
			ep.Close()
		}
		return false
	}
	if h.address.Contains(addr) {
		log.Debug().Xid("trace_id", req.TraceID).Str("tun_name", h.name).Str("tun_network", req.Network).NetIPAddr("remote_ip", req.RemoteAddr.Addr()).NetIPAddrPort("req_hostport", req.ServerAddr).Str("tun_host", req.Host).Uint16("tun_port", req.Port).Msg("reject tun local request")
		var wq waiter.Queue
		ep, tcpipErr := r.CreateEndpoint(&wq)
		if tcpipErr != nil {
			log.Error().Xid("trace_id", req.TraceID).Str("tun_name", h.name).NetIPAddr("remote_ip", req.RemoteAddr.Addr()).NetIPAddrPort("req_hostport", req.ServerAddr).Str("tun_host", req.Host).Uint16("tun_port", req.Port).Str("error", tcpipErr.String()).Msg("tun udp create endpoint error")
		} else {
			ep.Close()
		}
		return false
	}

	var wq waiter.Queue
	ep, tcpipErr := r.CreateEndpoint(&wq)
	if tcpipErr != nil {
		log.Error().Xid("trace_id", req.TraceID).Str("tun_name", h.name).NetIPAddr("remote_ip", req.RemoteAddr.Addr()).NetIPAddrPort("req_hostport", req.ServerAddr).Str("tun_host", req.Host).Uint16("tun_port", req.Port).Str("error", tcpipErr.String()).Msg("tun udp create endpoint error")
		return false
	}
	lconn := gonet.NewUDPConn(&wq, ep)

	go h.serveUDP(req, lconn)
	return true
}

func (h *TunHandler) serveUDP(req TunRequest, lconn net.Conn) {
	defer lconn.Close()
	stopLocal := context.AfterFunc(cmp.Or(h.ctx, context.Background()), func() { lconn.Close() })
	defer stopLocal()

	var (
		processInfoOnce sync.Once
		processInfo     *ConnProcessInfo
	)
	req.ProcessInfo = func() (*ConnProcessInfo, error) {
		processInfoOnce.Do(func() {
			info, err := GetUDPConnProcessInfo(lconn)
			if err == nil {
				processInfo = &info
			}
		})
		return processInfo, nil
	}

	if h.interceptTunDNS(req.Port, req.ServerAddr.Addr()) {
		server := h.tunDNSServer()
		h.logForward(req, server)
		defer h.logData(context.Background(), req, server)

		buf := tunGetCopyBuffer(tunCopyBufferSize)
		defer tunPutCopyBuffer(buf)
		timeout := time.Duration(cmp.Or(h.Config.Forward.UdpTimeout, 120)) * time.Second
		for {
			if timeout > 0 {
				_ = lconn.SetReadDeadline(time.Now().Add(timeout))
			}
			n, err := lconn.Read(buf)
			if err != nil {
				return
			}
			n, err = h.exchangeTunDNS(req, buf[:n], buf)
			if err != nil {
				return
			}
			if _, err = lconn.Write(buf[:n]); err != nil {
				return
			}
		}
	}

	var (
		clientHelloOnce sync.Once
		clientHello     *tls.ClientHelloInfo
		sniffBuf        []byte
		sniffed         [][]byte
	)
	defer func() {
		if sniffBuf != nil {
			tunPutCopyBuffer(sniffBuf)
		}
	}()
	req.TLSClientHello = func() (*tls.ClientHelloInfo, error) {
		clientHelloOnce.Do(func() {
			sniffBuf = tunGetCopyBuffer(tunCopyBufferSize)
			clientHello, sniffed = h.sniffQUICClientHello(lconn, sniffBuf)
		})
		return clientHello, nil
	}

	ctx, dialer, dialerName, ok := h.prepareDial(&req)
	if !ok {
		return
	}

	dialCtx, dialCancel := h.forwardDialContext(ctx)
	rconn, err := dialer.DialContext(dialCtx, "udp", req.ServerAddr.String())
	dialCancel()
	if err != nil {
		if !errors.Is(err, errors.ErrUnsupported) {
			log.Error().Err(err).Xid("trace_id", req.TraceID).Str("tun_name", h.name).NetIPAddr("remote_ip", req.RemoteAddr.Addr()).NetIPAddrPort("req_hostport", req.ServerAddr).Str("tun_host", req.Host).Uint16("tun_port", req.Port).Str("forward_dialer_name", dialerName).Msg("tun udp dial error")
		}
		if rconn != nil {
			rconn.Close()
		}
		return
	}
	defer rconn.Close()

	for _, b := range sniffed {
		if _, err = rconn.Write(b); err != nil {
			return
		}
	}

	h.logForward(req, dialerName)

	timeout := time.Duration(cmp.Or(h.Config.Forward.UdpTimeout, 120)) * time.Second
	done := make(chan struct{}, 2)
	touch, stop := tunStartIdleTimer(timeout, lconn, rconn)
	defer stop()

	copyPacket := func(dst, src net.Conn) {
		defer func() { done <- struct{}{} }()
		buf := tunGetCopyBuffer(cmp.Or(int(h.mtu.Load()), 1500))
		defer tunPutCopyBuffer(buf)
		for {
			n, err := src.Read(buf)
			if err != nil {
				return
			}
			if n == 0 {
				continue
			}
			if _, err = dst.Write(buf[:n]); err != nil {
				return
			}
			touch()
		}
	}

	go copyPacket(rconn, lconn)
	go copyPacket(lconn, rconn)
	<-done
	lconn.Close()
	rconn.Close()
	<-done

	h.logData(context.Background(), req, dialerName)
}

func (h *TunHandler) interceptTunDNS(port uint16, addr netip.Addr) bool {
	return port == 53 && (h.meshEntry != nil || h.DnsResolver != nil && h.DnsResolver.Client != nil) && !h.meshTarget(addr)
}

func (h *TunHandler) tunDNSServer() string {
	if h.DnsResolver != nil && h.DnsResolver.Client != nil {
		return h.DnsResolver.Client.Addr
	}
	return "mesh"
}

func (h *TunHandler) serveTCPDNS(req TunRequest, lconn net.Conn) {
	server := h.tunDNSServer()
	h.logForward(req, server)
	defer h.logData(context.Background(), req, server)

	buf := tunGetCopyBuffer(tunCopyBufferSize)
	defer tunPutCopyBuffer(buf)
	resp := tunGetCopyBuffer(tunCopyBufferSize)
	defer tunPutCopyBuffer(resp)
	var header [2]byte
	timeout := time.Duration(cmp.Or(h.Config.Forward.UdpTimeout, 120)) * time.Second
	for {
		if timeout > 0 {
			_ = lconn.SetReadDeadline(time.Now().Add(timeout))
		}
		if _, err := io.ReadFull(lconn, header[:]); err != nil {
			return
		}
		n := int(header[0])<<8 | int(header[1])
		if n == 0 {
			continue
		}
		if n > len(buf) {
			log.Error().Xid("trace_id", req.TraceID).Str("tun_name", h.name).NetIPAddr("remote_ip", req.RemoteAddr.Addr()).NetIPAddrPort("req_hostport", req.ServerAddr).Int("dns_query_size", n).Msg("tun dns query too large")
			return
		}
		if _, err := io.ReadFull(lconn, buf[:n]); err != nil {
			return
		}
		n, err := h.exchangeTunDNS(req, buf[:n], resp)
		if err != nil {
			return
		}
		header[0], header[1] = byte(n>>8), byte(n)
		if _, err = lconn.Write(header[:]); err != nil {
			return
		}
		if _, err = lconn.Write(resp[:n]); err != nil {
			return
		}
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

func (h *TunHandler) exchangeTunDNS(req TunRequest, query, response []byte) (int, error) {
	if h.meshEntry == nil && h.Config.DisableIpv6 {
		var msg fastdns.Message
		msg.Raw = query
		if err := fastdns.ParseMessage(&msg, query, false); err == nil && msg.Question.Type == fastdns.TypeAAAA {
			msg.SetResponseHeader(fastdns.RcodeNoError, 0)
			return copy(response, msg.Raw), nil
		}
	}

	// query and response may share one buffer, so the query is copied out.
	msg := fastdns.AcquireMessage()
	defer fastdns.ReleaseMessage(msg)
	if err := fastdns.ParseMessage(msg, query, true); err != nil {
		log.Error().Err(err).Xid("trace_id", req.TraceID).Str("tun_name", h.name).NetIPAddr("remote_ip", req.RemoteAddr.Addr()).NetIPAddrPort("req_hostport", req.ServerAddr).Str("dns_server", h.tunDNSServer()).Msg("tun dns parse error")
		return 0, err
	}
	if h.meshEntry != nil {
		answered, err := h.answerMeshDNS(msg)
		if err != nil {
			return 0, err
		}
		if answered {
			if len(response) < len(msg.Raw) {
				return 0, io.ErrShortBuffer
			}
			return copy(response, msg.Raw), nil
		}
	}
	client := h.DnsResolver.Client
	ctx, cancel := h.forwardDialContext(context.Background())
	defer cancel()

	// The answer is read straight into response, which is larger than the
	// pooled message buffer; the pooled buffer goes back with the message.
	resp := fastdns.AcquireMessage()
	raw := resp.Raw
	resp.Raw = response[:0]
	defer func() {
		resp.Raw = raw
		fastdns.ReleaseMessage(resp)
	}()
	// Client.Exchange owns the transport details: pooled tcp and tls
	// connections connect lazily inside Write, so a deadline set before it hits
	// a nil conn; DoH bounds the request itself; and a failed exchange closes
	// the stream instead of returning it to the pool.
	if err := client.Exchange(ctx, msg, resp); err != nil {
		log.Error().Err(err).Xid("trace_id", req.TraceID).Str("tun_name", h.name).NetIPAddr("remote_ip", req.RemoteAddr.Addr()).NetIPAddrPort("req_hostport", req.ServerAddr).Str("dns_server", client.Addr).Msg("tun dns exchange error")
		return 0, err
	}
	return len(resp.Raw), nil
}

const tunCopyBufferSize = 64 * 1024

var tunCopyBufferPool = sync.Pool{
	New: func() any {
		b := make([]byte, tunCopyBufferSize)
		return &b
	},
}

func tunGetCopyBuffer(size int) []byte {
	if size <= 0 {
		size = tunCopyBufferSize
	}
	p := tunCopyBufferPool.Get().(*[]byte)
	b := *p
	if cap(b) < size {
		tunCopyBufferPool.Put(p)
		return make([]byte, size)
	}
	return b[:size]
}

func tunRelayTCP(lconn, rconn net.Conn, touch func()) {
	copyConn := func(dst, src net.Conn) {
		if err := tunCopyConnWithActivity(dst, src, touch); errors.Is(err, io.EOF) {
			if c, ok := dst.(interface{ CloseWrite() error }); ok && c.CloseWrite() == nil {
				return
			}
		}
		lconn.Close()
		rconn.Close()
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		copyConn(rconn, lconn)
	}()
	copyConn(lconn, rconn)
	<-done
}

func tunCopyConnWithActivity(dst, src net.Conn, touch func()) error {
	buf := tunGetCopyBuffer(tunCopyBufferSize)
	defer tunPutCopyBuffer(buf)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			touch()
			if nw, werr := dst.Write(buf[:n]); werr != nil {
				return werr
			} else if nw != n {
				return io.ErrShortWrite
			}
			touch()
		}
		if err != nil {
			return err
		}
	}
}

func tunStartIdleTimer(timeout time.Duration, conns ...net.Conn) (func(), func()) {
	if timeout <= 0 {
		return func() {}, func() {}
	}
	var mu sync.Mutex
	var stopped bool
	var lastTouch atomic.Int64
	start := time.Now()
	var timer *time.Timer
	mu.Lock()
	timer = time.AfterFunc(timeout, func() {
		mu.Lock()
		defer mu.Unlock()
		if stopped {
			return
		}
		if remaining := timeout - (time.Since(start) - time.Duration(lastTouch.Load())); remaining > 0 {
			timer.Reset(remaining)
			return
		}
		stopped = true
		for _, conn := range conns {
			_ = conn.Close()
		}
	})
	mu.Unlock()
	touch := func() {
		now := time.Since(start).Nanoseconds()
		for last := lastTouch.Load(); now > last; last = lastTouch.Load() {
			if lastTouch.CompareAndSwap(last, now) {
				break
			}
		}
	}
	stop := func() {
		mu.Lock()
		stopped = true
		timer.Stop()
		mu.Unlock()
	}
	return touch, stop
}

func tunPacketHeadroomSlice(pkt *stack.PacketBuffer, pktSize int) ([]byte, bool) {
	views, offset := pkt.AsViewList()
	for v := views.Front(); v != nil; v = v.Next() {
		s := v.AsSlice()
		if offset >= len(s) {
			offset -= len(s)
			continue
		}
		if offset < tunPacketOffset || len(s)-offset < pktSize {
			return nil, false
		}
		return s[offset-tunPacketOffset : offset+pktSize], true
	}
	return nil, false
}

func tunCopyPacket(dst []byte, pkt *stack.PacketBuffer) int {
	views, offset := pkt.AsViewList()
	n := 0
	for v := views.Front(); v != nil; v = v.Next() {
		s := v.AsSlice()
		if offset >= len(s) {
			offset -= len(s)
			continue
		}
		if offset > 0 {
			s = s[offset:]
			offset = 0
		}
		n += copy(dst[n:], s)
	}
	return n
}

func tunPutCopyBuffer(b []byte) {
	if cap(b) > 1024*1024 {
		return
	}
	b = b[:cap(b)]
	tunCopyBufferPool.Put(&b)
}

func (h *TunHandler) parseForwardDialer(dialerValue string) (Dialer, string, bool, bool, error) {
	dialerName := dialerValue
	// disableIPv6 := cmp.Or(h.Config.Forward.DisableIpv6, h.Config.DisableIpv6)
	disableIPv6 := h.Config.Forward.DisableIpv6
	preferIPv6 := h.Config.Forward.PreferIpv6
	switch {
	case strings.HasPrefix(dialerValue, "{\""):
		var v struct {
			Dialer      string `json:"dialer"`
			DisableIPv6 bool   `json:"disable_ipv6"`
			PreferIPv6  bool   `json:"prefer_ipv6"`
		}
		err := json.Unmarshal([]byte(dialerValue), &v)
		if err != nil {
			return nil, dialerName, disableIPv6, preferIPv6, fmt.Errorf("parse tun_dialer json: %w", err)
		}
		dialerName = v.Dialer
		disableIPv6 = v.DisableIPv6
		preferIPv6 = v.PreferIPv6
	case strings.Contains(dialerValue, "="):
		u, err := url.ParseQuery(dialerValue)
		if err != nil {
			return nil, dialerName, disableIPv6, preferIPv6, fmt.Errorf("parse tun_dialer query: %w", err)
		}
		dialerName = u.Get("dialer")
		if s := u.Get("disable_ipv6"); s != "" {
			disableIPv6, _ = strconv.ParseBool(s)
		}
		if s := u.Get("prefer_ipv6"); s != "" {
			preferIPv6, _ = strconv.ParseBool(s)
		}
	}
	var dialer Dialer
	switch dialerName {
	case "", "direct", "local":
		dialer = tunLocalDialer{h}
	default:
		dialer = h.Dialers[dialerName]
		if dialer == nil {
			return nil, dialerName, disableIPv6, preferIPv6, fmt.Errorf("dialer %q not exists", dialerName)
		}
	}
	return dialer, dialerName, disableIPv6, preferIPv6, nil
}

func (h *TunHandler) prepareDial(req *TunRequest) (context.Context, Dialer, string, bool) {
	req.meshProxy = netip.AddrPort{}
	addr := req.ServerAddr.Addr()
	mesh := h.meshTarget(addr)
	if mesh && req.Network != "tcp" {
		return nil, nil, "", false
	}
	if mesh || IsReservedIP(addr) && !IsMemoryAddress(addr) {
		ctx := cmp.Or(h.ctx, context.Background())
		switch {
		case h.static.DisableIPv6:
			ctx = context.WithValue(ctx, DialerDisableIPv6ContextKey, struct{}{})
		case h.static.PreferIPv6:
			ctx = context.WithValue(ctx, DialerPreferIPv6ContextKey, struct{}{})
		}
		if mesh {
			req.dialHost = ""
			if h.meshEntry != nil {
				self := h.currentMeshSelf(ctx)
				if self == nil {
					return nil, nil, "", false
				}
				if addr == self.address {
					dst, ok := self.ports[req.ServerAddr.Port()]
					if !ok || h.LocalDialer == nil {
						return nil, nil, "", false
					}
					local := *h.LocalDialer
					local.Interface = ""
					req.meshProxy = dst
					return ctx, &local, "loopback", true
				}
			}
			return ctx, h.static.Dialer, h.static.DialerName, true
		}
		return ctx, tunLocalDialer{h}, "direct", true
	}

	dialer := h.static.Dialer
	dialerName := h.static.DialerName
	disableIPv6 := h.static.DisableIPv6
	preferIPv6 := h.static.PreferIPv6

	if req.TLSClientHello == nil {
		req.TLSClientHello = func() (*tls.ClientHelloInfo, error) { return nil, nil }
	}
	if req.ProcessInfo == nil {
		req.ProcessInfo = func() (*ConnProcessInfo, error) { return nil, nil }
	}
	// Domain rules come before process rules: the name a client asked for is
	// more specific than the program asking, and a domain match is dialed by
	// name, out of reach of a poisoned local answer.
	matched := false
	if len(h.domainDialers) > 0 {
		if hello, err := req.TLSClientHello(); err == nil && hello != nil && hello.ServerName != "" {
			req.ServerName = hello.ServerName
			serverName := strings.ToLower(hello.ServerName)
			for _, dd := range h.domainDialers {
				if dd.domain.MatchString(serverName) {
					dialer = dd.dialer
					dialerName = dd.dialerName
					disableIPv6 = dd.disableIPv6
					preferIPv6 = dd.preferIPv6
					req.dialHost = hello.ServerName
					matched = true
					break
				}
			}
		}
	}
	if !matched && len(h.processDialers) > 0 {
		if info, err := req.ProcessInfo(); err == nil && info != nil && info.Path != "" {
			for _, pd := range h.processDialers {
				if (pd.path != nil && pd.path.MatchString(info.Path)) || (pd.name != nil && pd.name.MatchString(info.Name)) {
					dialer = pd.dialer
					dialerName = pd.dialerName
					disableIPv6 = pd.disableIPv6
					preferIPv6 = pd.preferIPv6
					matched = true
					break
				}
			}
		}
	}
	if !matched && h.dialer != nil {
		bb := bytebufferpool.Get()
		defer bytebufferpool.Put(bb)
		bb.Reset()
		var err error
		if obfuscated {
			err = h.dialer.Execute(bb, map[string]any{
				"Request":        *req,
				"ServerAddr":     req.ServerAddr,
				"TLSClientHello": req.TLSClientHello,
				"ProcessInfo":    req.ProcessInfo,
			})
		} else {
			err = h.dialer.Execute(bb, struct {
				Request        TunRequest
				ServerAddr     netip.AddrPort
				TLSClientHello func() (*tls.ClientHelloInfo, error)
				ProcessInfo    func() (*ConnProcessInfo, error)
			}{
				Request:        *req,
				ServerAddr:     req.ServerAddr,
				TLSClientHello: req.TLSClientHello,
				ProcessInfo:    req.ProcessInfo,
			})
		}
		if err != nil {
			log.Error().Err(err).Xid("trace_id", req.TraceID).Str("tun_name", h.name).NetIPAddr("remote_ip", req.RemoteAddr.Addr()).NetIPAddrPort("req_hostport", req.ServerAddr).Str("forward_dialer_name", h.Config.Forward.Dialer).Msg("execute tun_dialer error")
			return nil, nil, "", false
		}
		var parseErr error
		dialer, dialerName, disableIPv6, preferIPv6, parseErr = h.parseForwardDialer(strings.TrimSpace(bb.String()))
		if parseErr != nil {
			log.Error().Err(parseErr).Xid("trace_id", req.TraceID).Str("tun_name", h.name).NetIPAddr("remote_ip", req.RemoteAddr.Addr()).NetIPAddrPort("req_hostport", req.ServerAddr).Str("forward_dialer_name", h.Config.Forward.Dialer).Msg("parse tun_dialer error")
			return nil, nil, "", false
		}
	}

	ctx := cmp.Or(h.ctx, context.Background())
	switch {
	case disableIPv6:
		ctx = context.WithValue(ctx, DialerDisableIPv6ContextKey, struct{}{})
	case preferIPv6:
		ctx = context.WithValue(ctx, DialerPreferIPv6ContextKey, struct{}{})
	}
	// ctx = context.WithValue(ctx, DialerHTTPHeaderContextKey, http.Header{
	// 	"X-Forwarded-For": []string{req.RemoteAddr.Addr().String()},
	// })

	return ctx, dialer, dialerName, true
}

func (h *TunHandler) forwardDialContext(ctx context.Context) (context.Context, context.CancelFunc) {
	if h.Config.Forward.DialTimeout <= 0 {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, time.Duration(h.Config.Forward.DialTimeout)*time.Second)
}

func (h *TunHandler) logForward(req TunRequest, dialerName string) {
	e := log.Debug()
	if h.Config.Forward.Log {
		e = log.Info()
	}
	e.Xid("trace_id", req.TraceID).
		Str("tun_name", h.name).
		Str("tun_network", req.Network).
		NetIPAddr("remote_ip", req.RemoteAddr.Addr()).
		NetIPAddrPort("req_hostport", req.ServerAddr).
		Str("tun_host", req.Host).
		Uint16("tun_port", req.Port).
		Str("tun_server_name", req.ServerName).
		Str("tun_dial_host", req.dialHost).
		Str("forward_dialer_name", dialerName).
		Msg("forward tun request")
}

func (h *TunHandler) logData(ctx context.Context, req TunRequest, dialerName string) {
	if !h.Config.Forward.Log {
		return
	}

	var info GeoIPInfo
	if h.GeoResolver != nil && h.GeoResolver.CityReader != nil {
		info = h.GeoResolver.GetGeoIPInfo(ctx, req.RemoteAddr.Addr())
	}
	h.DataLogger.Log().
		Str("logger", "tun").
		Xid("trace_id", req.TraceID).
		Str("tun_name", h.name).
		Str("tun_network", req.Network).
		NetIPAddr("remote_ip", req.RemoteAddr.Addr()).
		Str("remote_country", info.Country).
		Str("remote_city", info.City).
		Str("remote_isp", info.ISP).
		Str("remote_connection_type", info.ConnectionType).
		Str("tun_host", req.Host).
		Uint16("tun_port", req.Port).
		Str("tun_server_name", req.ServerName).
		Str("forward_dialer_name", dialerName).
		Msg("")
}

func tunParseClientHello(record []byte) (hello *tls.ClientHelloInfo) {
	_ = tls.Server(&ConnWithData{Data: record}, &tls.Config{
		GetConfigForClient: func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
			hello = chi
			return nil, nil
		},
	}).HandshakeContext(context.Background())
	return
}

// QUIC v1 initial salt, see RFC 9001 section 5.2
var tunQUICInitialSalt = []byte{0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a}

func tunHKDFExpandLabel(secret []byte, label string, length int) []byte {
	info := make([]byte, 0, 4+len("tls13 ")+len(label))
	info = append(info, byte(length>>8), byte(length), byte(len("tls13 ")+len(label)))
	info = append(info, "tls13 "...)
	info = append(info, label...)
	info = append(info, 0)
	return must(hkdf.Expand(sha256.New, secret, b2s(info), length))
}

// sniffQUICClientHello decrypts QUIC v1 Initial packets (RFC 9001 section 5) until the
// CRYPTO stream holds a whole ClientHello. Read datagrams are returned for replay.
// Post-quantum client hellos span 2+ Initial packets and chrome shuffles CRYPTO frames.
func (h *TunHandler) sniffQUICClientHello(conn net.Conn, buf []byte) (*tls.ClientHelloInfo, [][]byte) {
	defer conn.SetReadDeadline(time.Time{})

	var (
		datagrams [][]byte
		dcid      []byte
		aead      cipher.AEAD
		iv        []byte
		hp        cipher.Block
		pkt       []byte
		crypto    []byte
		ranges    [][2]int
		off       int
	)
	mtu := cmp.Or(int(h.mtu.Load()), 1500)
	for range 4 {
		if len(buf)-off < mtu {
			break
		}
		_ = conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		n, err := conn.Read(buf[off:])
		if err != nil {
			break
		}
		p := buf[off : off+n]
		off += n
		datagrams = append(datagrams, p)

		// coalesced packets
		for len(p) > 0 {
			// long header, fixed bit, Initial type, version 1
			if len(p) < 7 || p[0]&0xf0 != 0xc0 || binary.BigEndian.Uint32(p[1:5]) != 1 {
				if aead == nil {
					return nil, datagrams
				}
				break // coalesced 0-RTT or trailing padding
			}
			i := 6 + int(p[5])
			if p[5] > 20 || i >= len(p) {
				return nil, datagrams
			}
			if aead == nil {
				dcid = p[6:i]
				secret := tunHKDFExpandLabel(must(hkdf.Extract(sha256.New, dcid, tunQUICInitialSalt)), "client in", sha256.Size)
				aead = must(cipher.NewGCM(must(aes.NewCipher(tunHKDFExpandLabel(secret, "quic key", 16)))))
				iv = tunHKDFExpandLabel(secret, "quic iv", 12)
				hp = must(aes.NewCipher(tunHKDFExpandLabel(secret, "quic hp", 16)))
			} else if !bytes.Equal(dcid, p[6:i]) {
				return nil, datagrams
			}
			i += 1 + int(p[i])
			if i >= len(p) {
				return nil, datagrams
			}
			token, n, err := quicvarint.Parse(p[i:])
			if err != nil || token > uint64(len(p)) {
				return nil, datagrams
			}
			i += n + int(token)
			if i >= len(p) {
				return nil, datagrams
			}
			length, n, err := quicvarint.Parse(p[i:])
			if err != nil || length > uint64(len(p)-i-n) || length < 20 {
				return nil, datagrams
			}
			i += n
			// work on a copy, the datagram is replayed untouched
			pkt = append(pkt[:0], p[:i+int(length)]...)
			p = p[i+int(length):]

			var mask [aes.BlockSize]byte
			hp.Encrypt(mask[:], pkt[i+4:i+4+aes.BlockSize])
			pkt[0] ^= mask[0] & 0x0f
			pnlen := int(pkt[0]&0x03) + 1
			var nonce [12]byte
			copy(nonce[:], iv)
			// the first Initial packet numbers are small, so the truncated number is the full one
			for j := range pnlen {
				pkt[i+j] ^= mask[1+j]
				nonce[12-pnlen+j] ^= pkt[i+j]
			}
			i += pnlen
			payload, err := aead.Open(pkt[i:i], nonce[:], pkt[i:], pkt[:i])
			if err != nil {
				return nil, datagrams
			}

		frames:
			for len(payload) > 0 {
				switch payload[0] {
				case 0x00, 0x01: // PADDING, PING
					payload = payload[1:]
				case 0x06: // CRYPTO
					offset, n1, err1 := quicvarint.Parse(payload[1:])
					if err1 != nil {
						return nil, datagrams
					}
					size, n2, err2 := quicvarint.Parse(payload[1+n1:])
					if err2 != nil || size > uint64(len(payload)-1-n1-n2) || offset+size > 4+16384 {
						return nil, datagrams
					}
					payload = payload[1+n1+n2:]
					if end := int(offset + size); end > len(crypto) {
						crypto = append(crypto, make([]byte, end-len(crypto))...)
					}
					copy(crypto[offset:], payload[:size])
					ranges = append(ranges, [2]int{int(offset), int(offset + size)})
					payload = payload[size:]
				default:
					break frames
				}
			}
		}

		slices.SortFunc(ranges, func(a, b [2]int) int { return a[0] - b[0] })
		end := 0
		for _, r := range ranges {
			if r[0] > end {
				break
			}
			end = max(end, r[1])
		}
		if end < 4 {
			continue
		}
		if crypto[0] != 0x01 { // ClientHello
			return nil, datagrams
		}
		size := 4 + (int(crypto[1])<<16 | int(crypto[2])<<8 | int(crypto[3]))
		if size > 16384 {
			return nil, datagrams
		}
		if end < size {
			continue
		}
		record := make([]byte, 5+size)
		record[0], record[1], record[2], record[3], record[4] = 0x16, 0x03, 0x01, byte(size>>8), byte(size)
		copy(record[5:], crypto[:size])
		return tunParseClientHello(record), datagrams
	}
	return nil, datagrams
}
