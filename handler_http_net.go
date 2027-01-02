package main

import (
	"bufio"
	"bytes"
	"cmp"
	"container/list"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/libp2p/go-yamux/v5"
	"github.com/phuslu/log"
	"github.com/puzpuzpuz/xsync/v4"
	"github.com/quic-go/quic-go"
	"go4.org/netipx"
)

type netGroup struct {
	expose   bool
	subnet   netip.Prefix
	lan      netip.Prefix
	reserved map[string]netip.Addr
	owners   map[netip.Addr]string
}

// The indexes and their records are read-only after parsing.
type netSnapshot struct {
	byName      map[string]netip.Addr
	relayOwners map[string]string
	byAddr      map[netip.Addr]*netDevice
	lans        []netLAN
	routes      []netRoute // Visible prefixes only.
	realByAlias map[netip.Prefix]netip.Prefix
	direct      []netRoute // Aliased real prefixes. An invalid address blocks fallback.
}

type netLAN struct {
	prefix netip.Prefix
	subnet netip.Prefix
}

func (snap *netSnapshot) searchLAN(ip netip.Addr) (int, bool) {
	return slices.BinarySearchFunc(snap.lans, ip, func(l netLAN, ip netip.Addr) int {
		if l.prefix.Contains(ip) {
			return 0
		}
		return l.prefix.Addr().Compare(ip)
	})
}

func (snap *netSnapshot) overlapsLAN(p netip.Prefix) bool {
	if p.Addr().Is4In6() {
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	// Either the route starts inside a LAN or it covers the next LAN's start.
	i, found := snap.searchLAN(p.Masked().Addr())
	return found || i < len(snap.lans) && p.Contains(snap.lans[i].prefix.Addr())
}

func (l netLAN) internalAddr(ip netip.Addr) netip.Addr {
	return replaceNetPrefix(ip, l.prefix, l.subnet)
}

func replaceNetPrefix(ip netip.Addr, prefix, subnet netip.Prefix) netip.Addr {
	// Equal-length network prefixes have zero host bits, even across partial bytes.
	addr, from, to := ip.As4(), prefix.Addr().As4(), subnet.Addr().As4()
	for i := range addr {
		addr[i] ^= from[i] ^ to[i]
	}
	return netip.AddrFrom4(addr)
}

type netRoute struct {
	prefix  netip.Prefix
	address netip.Addr // publish may replace the device pointer in byAddr.
}

func searchNetRoute(routes []netRoute, ip netip.Addr) (int, bool) {
	return slices.BinarySearchFunc(routes, ip, func(r netRoute, ip netip.Addr) int {
		if r.prefix.Contains(ip) {
			return 0
		}
		return r.prefix.Addr().Compare(ip)
	})
}

// A prefix without a device is a hidden real network, never a full-exit miss.
func (snap *netSnapshot) lookupRoute(ip netip.Addr) (*netDevice, netip.Prefix) {
	ip = ip.Unmap()
	if i, ok := searchNetRoute(snap.routes, ip); ok {
		r := snap.routes[i]
		return snap.byAddr[r.address], r.prefix
	}
	if i, ok := searchNetRoute(snap.direct, ip); ok {
		r := snap.direct[i]
		return snap.byAddr[r.address], r.prefix
	}
	return nil, netip.Prefix{}
}

type netDevice struct {
	name        string
	password    [sha256.Size]byte
	group       string
	address     netip.Addr
	allowTunnel bool
	allowProxy  bool
	ports       []uint16
	allowNames  []string
	routes      []netip.Prefix
	aliases     map[netip.Prefix]netip.Prefix
	exitNode    bool
	exit        string
	exitPort    uint16
	relay       []string
	relayPort   uint16
	generation  uint64
	recent      *atomic.Pointer[netAuth]
}

func (src *netDevice) allows(dst *netDevice) bool {
	return src.allowsName(dst.name, dst.group)
}

func (src *netDevice) allowsName(name, localGroup string) bool {
	for _, allow := range src.allowNames {
		if group, ok := strings.CutPrefix(allow, "@"); ok {
			if group == "own" {
				group = src.group
			}
			if localGroup != "" && group == localGroup {
				return true
			}
		} else if allow == "*" || allow == name {
			return true
		}
	}
	return false
}

func (d *netDevice) hasExit() bool {
	return d.exitNode || len(d.routes) != 0
}

func (d *netDevice) setRelay(grant string) {
	d.relay = nil
	if grant == "" {
		return
	}
	d.relay = strings.Split(grant, "|")
	if d.relayPort == 0 {
		d.relayPort = 3129
		for d.relayPort == d.exitPort || slices.Contains(d.ports, d.relayPort) {
			d.relayPort++
		}
	}
}

func (d *netDevice) validRelay() bool {
	if d.relayPort != 0 && (d.relayPort == d.exitPort || slices.Contains(d.ports, d.relayPort)) {
		return false
	}
	return len(d.relay) == 0 || d.allowTunnel && len(d.ports) < 32 && (!d.hasExit() || len(d.ports) < 31)
}

type netAdmin struct {
	password     [sha256.Size]byte
	allowConsole bool
}

func (c *HTTPConsoleConfig) directEnabled() bool {
	return c != nil && c.Enabled && (c.Direct == nil || *c.Direct)
}

func checkHosts(hosts map[string]string, groups map[string]netGroup, devices *netSnapshot) error {
	seen := make(map[netip.Addr]bool, len(hosts))
	for name, value := range hosts {
		if !validNetDeviceName(name) || name == "240" {
			return fmt.Errorf("invalid global.hosts name %q", name)
		}
		ip, err := netip.ParseAddr(value)
		if err != nil || !IsMemoryAddress(ip) {
			return fmt.Errorf("invalid global.hosts address for %s: expected 240.0.0.0/8", name)
		}
		if seen[ip] {
			return fmt.Errorf("duplicate global.hosts address %s", ip)
		}
		seen[ip] = true
		for group, g := range groups {
			if g.subnet.Contains(ip) || g.reserved[name].IsValid() {
				return fmt.Errorf("global.hosts entry %s conflicts with group %s", name, group)
			}
		}
		if devices != nil && devices.byName[name].IsValid() {
			return fmt.Errorf("global.hosts name %s conflicts with device_table", name)
		}
	}
	return nil
}

func CheckNet(config *Config) error {
	for _, server := range config.Http {
		for _, web := range server.Web {
			if web.Console != nil {
				return errors.New("console requires https")
			}
		}
	}

	var server *HTTPConfig
	for i := range config.Https {
		for _, web := range config.Https[i].Web {
			c := web.Console
			if c == nil {
				continue
			}
			if !c.Enabled {
				if c.Direct != nil || c.TinyAuth != "" || c.AdminTable != "" || c.DeviceTable != "" || c.DefaultAllow != nil || c.Export != "" ||
					c.Subnet != "" || c.LAN != "" || c.Reserved != nil || c.Groups != nil {
					return fmt.Errorf("https[%d]: disabled console has other fields", i)
				}
				continue
			}
			if server != nil {
				return errors.New("only one console may be enabled")
			}
			server = &config.Https[i]
		}
	}
	for _, tunnel := range config.Tunnel {
		for _, addr := range tunnel.RemoteListen {
			if !strings.HasPrefix(addr, "relay.liner:") {
				continue
			}
			if server == nil || tunnel.ProxyPass != "" {
				return errors.New("relay tunnel requires an enabled console and empty proxy_pass")
			}
			h := TunnelHandler{Config: tunnel, Dialers: config.Dialer}
			if err := h.Load(); err != nil {
				return err
			}
			if h.netPort == 0 {
				return errors.New("relay tunnel requires a verified HTTP dialer")
			}
		}
	}
	if server == nil {
		return checkHosts(config.Global.Hosts, nil, nil)
	}
	c, err := checkNetServer(config, server)
	if err != nil {
		return err
	}

	groups, err := parseNetGroups(config, c)
	if err != nil {
		return err
	}
	if c.DefaultAllow != nil && !validNetAllow(*c.DefaultAllow) {
		return errors.New("invalid console default_allow")
	}
	if !validNetAllow(c.Export) {
		return errors.New("invalid console export")
	}

	if !validNetTablePath(c.DeviceTable) {
		return errors.New("invalid console device_table path")
	}
	if !validNetTablePath(c.AdminTable) {
		return errors.New("invalid console admin_table path")
	}
	devices, err := filepath.Abs(c.DeviceTable)
	if err != nil {
		return errors.New("invalid console device_table path")
	}
	admins, err := filepath.Abs(c.AdminTable)
	if err != nil {
		return errors.New("invalid console admin_table path")
	}
	samePath := devices == admins
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		samePath = strings.EqualFold(devices, admins)
	}
	if samePath {
		return errors.New("device_table and admin_table must be different files")
	}

	df, di, err := openNetTable(c.DeviceTable)
	if err != nil {
		return fmt.Errorf("device_table: %w", err)
	}
	if df != nil {
		defer df.Close()
	}
	af, ai, err := openNetTable(c.AdminTable)
	if err != nil {
		return fmt.Errorf("admin_table: %w", err)
	}
	if af != nil {
		defer af.Close()
	}
	if di != nil && ai != nil && os.SameFile(di, ai) {
		return errors.New("device_table and admin_table must be different files")
	}
	var snap *netSnapshot
	if df != nil {
		if snap, err = parseNetDevices(df, groups); err != nil {
			return fmt.Errorf("device_table: %w", err)
		}
	}
	if af != nil {
		if _, err := parseNetAdmins(af); err != nil {
			return fmt.Errorf("admin_table: %w", err)
		}
	}
	return checkHosts(config.Global.Hosts, groups, snap)
}

func checkNetServer(config *Config, server *HTTPConfig) (*HTTPConsoleConfig, error) {
	if len(server.ServerName) != 1 {
		return nil, errors.New("console requires exactly one server_name")
	}
	name := server.ServerName[0]
	if err := checkNetServerName(name); err != nil {
		return nil, err
	}
	for i := range config.Https {
		if &config.Https[i] == server {
			continue
		}
		for _, pattern := range config.Https[i].ServerName {
			pattern = strings.TrimSuffix(strings.ToLower(pattern), ".")
			// Match the single-star prefix/suffix rules in TLSInspector.LookupEntry.
			before, after, wild := strings.Cut(pattern, "*")
			if pattern == name || (wild && strings.HasPrefix(name, before) && strings.HasSuffix(name, after)) {
				return nil, fmt.Errorf("console server_name conflicts with https[%d]", i)
			}
		}
	}

	if !server.Tunnel.Enabled {
		return nil, errors.New("console requires tunnel.enabled")
	}
	if len(server.Web) != 1 || server.Web[0].Location != "/console/" {
		return nil, errors.New("console requires a single web entry at /console/")
	}
	// Reflect once at startup after clearing allowed fields so new handler options fail closed.
	forward, tunnel, web := server.Forward, server.Tunnel, server.Web[0]
	forward.Log = false
	tunnel.Enabled = false
	web.Location, web.Console = "", nil
	if !reflect.ValueOf(forward).IsZero() {
		return nil, errors.New("console only allows forward.log")
	}
	if !reflect.ValueOf(tunnel).IsZero() {
		return nil, errors.New("console only allows tunnel.enabled")
	}
	if !reflect.ValueOf(web).IsZero() {
		return nil, errors.New("console cannot share web with other handlers")
	}
	return server.Web[0].Console, nil
}

func parseNetLAN(raw string, subnet netip.Prefix) (netip.Prefix, error) {
	if raw == "" {
		return netip.Prefix{}, nil
	}
	p, err := netip.ParsePrefix(raw)
	if err != nil || !p.Addr().Is4() || p != p.Masked() || !subnet.Addr().Is4() || p.Bits() != subnet.Bits() {
		return netip.Prefix{}, errors.New("lan must be an IPv4 network with the same prefix length as subnet")
	}
	for _, block := range [...]netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("100.64.0.0/10"),
	} {
		if p.Bits() >= block.Bits() && block.Contains(p.Addr()) {
			return p, nil
		}
	}
	return netip.Prefix{}, errors.New("lan must be within RFC1918 or 100.64.0.0/10")
}

func parseNetGroups(config *Config, c *HTTPConsoleConfig) (map[string]netGroup, error) {
	var listeners []netip.Addr
	addListeners := func(listen []string) {
		for _, s := range listen {
			if ap, err := netip.ParseAddrPort(s); err == nil && IsMemoryAddress(ap.Addr()) {
				listeners = append(listeners, ap.Addr())
			}
		}
	}
	for _, server := range config.Http {
		addListeners(server.Listen)
	}
	for _, server := range config.Ssh {
		addListeners(server.Listen)
	}

	groups := make(map[string]netGroup, len(c.Groups)+1)
	add := func(name, subnet, rawLAN string, reserved map[string]string, expose bool) error {
		p, err := netip.ParsePrefix(subnet)
		if err != nil || !IsMemoryAddress(p.Addr()) || p.Bits() < 8 || p.Bits() > 30 || p != p.Masked() {
			return fmt.Errorf("invalid subnet for group %s", name)
		}
		lan, err := parseNetLAN(rawLAN, p)
		if err != nil {
			return fmt.Errorf("invalid lan for group %s: %w", name, err)
		}
		for other, g := range groups {
			if p.Overlaps(g.subnet) {
				return fmt.Errorf("subnets overlap for groups %s and %s", name, other)
			}
			if lan.Overlaps(g.lan) {
				return fmt.Errorf("lan prefixes overlap for groups %s and %s", name, other)
			}
		}
		for _, addr := range listeners {
			if p.Contains(addr) {
				return fmt.Errorf("subnet for group %s overlaps MemoryListener %s", name, addr)
			}
		}

		g := netGroup{
			expose:   expose,
			subnet:   p,
			lan:      lan,
			reserved: make(map[string]netip.Addr, len(reserved)),
			owners:   make(map[netip.Addr]string, len(reserved)),
		}
		for device, s := range reserved {
			if !validNetDeviceName(device) {
				return fmt.Errorf("invalid reserved device name in group %s", name)
			}
			addr, err := netip.ParseAddr(s)
			if err != nil || !g.host(addr) {
				return fmt.Errorf("invalid reserved address in group %s", name)
			}
			// Disjoint subnets also guarantee uniqueness across groups.
			if g.owners[addr] != "" {
				return fmt.Errorf("duplicate reserved address in group %s", name)
			}
			g.reserved[device] = addr
			g.owners[addr] = device
		}
		groups[name] = g
		return nil
	}
	if err := add("default", c.Subnet, c.LAN, c.Reserved, false); err != nil {
		return nil, err
	}
	for name, group := range c.Groups {
		if name == "default" || name == "own" || !validNetLabel(name) {
			return nil, errors.New("invalid console group name")
		}
		if err := add(name, group.Subnet, group.LAN, group.Reserved, group.Expose); err != nil {
			return nil, err
		}
	}
	return groups, nil
}

func (g netGroup) host(addr netip.Addr) bool {
	return g.subnet.Contains(addr) && addr != g.subnet.Addr() && addr != netipx.RangeOfPrefix(g.subnet).To()
}

func checkNetServerName(name string) error {
	if _, err := netip.ParseAddr(name); err == nil || len(name) > 253 {
		return errors.New("console requires an exact domain name")
	}
	for label := range strings.SplitSeq(name, ".") {
		if !validNetLabel(label) {
			return errors.New("invalid console server_name")
		}
	}
	return nil
}

func validNetLabel(s string) bool {
	if len(s) == 0 || len(s) > 63 || s[0] == '-' || s[len(s)-1] == '-' {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

func validNetDeviceName(name string) bool {
	return name != "none" && name != "exit" && name != "relay" && validNetLabel(name)
}

func validNetAllow(s string) bool {
	if s == "" || s == "*" {
		return true
	}
	for item := range strings.SplitSeq(s, "|") {
		if group, ok := strings.CutPrefix(item, "@"); ok {
			if !validNetLabel(group) {
				return false
			}
		} else if !validNetDeviceName(item) {
			return false
		}
	}
	return true
}

func validNetRelay(s string) bool {
	return !strings.Contains(s, "@") && validNetAllow(s)
}

func normalizeNetName(s string) (string, bool) {
	raw, port, err := net.SplitHostPort(s)
	// Reject Unicode before case folding (e.g. Kelvin sign to ASCII k).
	if err != nil || s[0] == '[' || utf8.RuneCountInString(raw) != len(raw) {
		return "", false
	}
	host := strings.ToLower(strings.TrimSuffix(raw, "."))
	name, ok := strings.CutSuffix(host, ".liner")
	if !ok || !validNetDeviceName(name) {
		return "", false
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 {
		return "", false
	}
	if raw == host && port[0] != '0' {
		return s, true
	}
	return host + ":" + strings.TrimLeft(port, "0"), true
}

func validNetTablePath(path string) bool {
	if strings.TrimSpace(path) == "" || strings.ContainsAny(path, "\r\n\x00") ||
		strings.Contains(path, "://") || os.IsPathSeparator(path[len(path)-1]) {
		return false
	}
	if base := filepath.Base(path); base == "." || base == ".." {
		return false
	}
	if runtime.GOOS == "windows" {
		if strings.HasPrefix(filepath.ToSlash(path), "//") {
			return false
		}
		if len(path) > 2 && path[1] == ':' && ('A' <= path[0] && path[0] <= 'Z' || 'a' <= path[0] && path[0] <= 'z') {
			path = path[2:]
		}
		for _, c := range path {
			if c < 32 || strings.ContainsRune(`<>:"|?*`, c) {
				return false
			}
		}
	}
	return true
}

// Missing tables are created only by the startup loader, never by CheckNet.
func openNetTable(path string) (*os.File, os.FileInfo, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, errors.New("cannot stat table")
	}
	if !info.Mode().IsRegular() {
		return nil, nil, errors.New("expected a regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, errors.New("cannot open table")
	}
	opened, err := f.Stat()
	if err != nil || !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
		f.Close()
		return nil, nil, errors.New("cannot verify table identity")
	}
	return f, opened, nil
}

const (
	netDeviceRequired = "username,password,group,address,allow_tunnel,allow_proxy,ports,allow_names"
	netDeviceHeader   = netDeviceRequired + ",routes,exit_node,exit,exit_port,relay,relay_port"
	netAdminHeader    = "username,password,allow_console"
)

func netCSVError(err error) error {
	if e, ok := errors.AsType[*csv.ParseError](err); ok {
		return fmt.Errorf("invalid CSV at line %d, column %d", e.Line, e.Column)
	}
	return errors.New("cannot read CSV")
}

func parseNetPassword(s string) (digest [sha256.Size]byte, ok bool) {
	if len(s) != 2+2*len(digest) || !strings.HasPrefix(s, "0x") {
		return digest, false
	}
	_, err := hex.Decode(digest[:], []byte(s[2:]))
	return digest, err == nil
}

func parseNetPorts(s string) ([]uint16, error) {
	if s == "" {
		return nil, nil
	}
	var ports []uint16
	for part := range strings.SplitSeq(s, "|") {
		if part == "" || part[0] == '0' {
			return nil, errors.New("invalid port")
		}
		port, err := strconv.ParseUint(part, 10, 16)
		if err != nil {
			return nil, errors.New("invalid port")
		}
		if len(ports) == 32 {
			return nil, errors.New("too many ports")
		}
		if len(ports) != 0 && ports[len(ports)-1] >= uint16(port) {
			return nil, errors.New("ports must be strictly increasing")
		}
		ports = append(ports, uint16(port))
	}
	return ports, nil
}

func parseNetRoutes(s string) ([]netip.Prefix, error) {
	routes, _, err := parseNetRouteList(s, false)
	return routes, err
}

func parseNetAliasRoutes(raw string) ([]netip.Prefix, map[netip.Prefix]netip.Prefix, error) {
	routes, aliases, err := parseNetRouteList(raw, true)
	if err != nil || len(routes) < 2 {
		return routes, aliases, err
	}
	// Preserve the device's CSV order for grants and generation comparisons.
	sorted := slices.Clone(routes)
	slices.SortFunc(sorted, func(a, b netip.Prefix) int {
		return a.Addr().Compare(b.Addr())
	})
	for i, p := range sorted {
		if i > 0 && sorted[i-1].Overlaps(p) {
			return nil, nil, errors.New("overlapping device routes")
		}
	}
	return routes, aliases, nil
}

func parseNetRouteList(s string, allowAliases bool) ([]netip.Prefix, map[netip.Prefix]netip.Prefix, error) {
	if s == "" {
		return nil, nil, nil
	}
	excluded := [...]netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),
		netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("169.254.0.0/16"),
		netip.MustParsePrefix("224.0.0.0/4"),
		netip.MustParsePrefix("240.0.0.0/4"),
	}
	parse := func(part string, allowMapped bool) (netip.Prefix, error) {
		p, err := netip.ParsePrefix(part)
		if err != nil || p != p.Masked() {
			return netip.Prefix{}, errors.New("invalid route prefix")
		}
		if allowMapped && p.Addr().Is4In6() {
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		if !p.Addr().Is4() {
			return netip.Prefix{}, errors.New("route must be IPv4")
		}
		for _, block := range excluded {
			if p.Overlaps(block) {
				return netip.Prefix{}, errors.New("route overlaps reserved range")
			}
		}
		return p, nil
	}
	var routes []netip.Prefix
	var aliases map[netip.Prefix]netip.Prefix
	for part := range strings.SplitSeq(s, "|") {
		if len(routes) == 16 {
			return nil, nil, errors.New("too many routes")
		}
		real, via, ok := strings.Cut(part, " via ")
		if ok && !allowAliases {
			return nil, nil, errors.New("invalid route prefix")
		}
		p, err := parse(real, !ok)
		if err != nil {
			return nil, nil, err
		}
		if ok {
			alias, err := parse(via, false)
			if err != nil || alias.Bits() != p.Bits() || alias.Overlaps(p) {
				return nil, nil, errors.New("invalid route alias")
			}
			if aliases == nil {
				aliases = make(map[netip.Prefix]netip.Prefix)
			}
			aliases[p] = alias
		}
		routes = append(routes, p)
	}
	return routes, aliases, nil
}

var errNetRelayConflict = errors.New("overlapping relay grants")

func parseNetDevices(r io.Reader, groups map[string]netGroup) (*netSnapshot, error) {
	reader := csv.NewReader(r)
	header, err := reader.Read()
	if err != nil {
		return nil, errors.New("missing or invalid device header")
	}
	columns := make(map[string]int, len(header))
	known := strings.Split(netDeviceHeader, ",")
	for i, name := range header {
		if !slices.Contains(known, name) {
			return nil, errors.New("unknown device column")
		}
		if _, ok := columns[name]; ok {
			return nil, errors.New("duplicate device column")
		}
		columns[name] = i
	}
	for name := range strings.SplitSeq(netDeviceRequired, ",") {
		if _, ok := columns[name]; !ok {
			return nil, fmt.Errorf("missing device column %s", name)
		}
	}

	snapshot := &netSnapshot{
		relayOwners: make(map[string]string),
		byName:      make(map[string]netip.Addr),
		byAddr:      make(map[netip.Addr]*netDevice),
	}
	for _, g := range groups {
		if g.lan.IsValid() {
			snapshot.lans = append(snapshot.lans, netLAN{g.lan, g.subnet})
		}
	}
	slices.SortFunc(snapshot.lans, func(a, b netLAN) int {
		return a.prefix.Addr().Compare(b.prefix.Addr())
	})
	for {
		row, err := reader.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, netCSVError(err)
		}
		line, _ := reader.FieldPos(0)
		name := row[columns["username"]]
		if !validNetDeviceName(name) {
			return nil, fmt.Errorf("line %d: invalid username", line)
		}
		if _, ok := snapshot.byName[name]; ok {
			return nil, fmt.Errorf("line %d: duplicate username", line)
		}
		password, ok := parseNetPassword(row[columns["password"]])
		if !ok {
			return nil, fmt.Errorf("line %d: invalid password format", line)
		}
		group := row[columns["group"]]
		g, ok := groups[group]
		if !ok {
			return nil, fmt.Errorf("line %d: unknown group", line)
		}
		addr, err := netip.ParseAddr(row[columns["address"]])
		if err != nil || !g.host(addr) {
			return nil, fmt.Errorf("line %d: invalid address for group", line)
		}
		if _, ok := snapshot.byAddr[addr]; ok {
			return nil, fmt.Errorf("line %d: duplicate address", line)
		}
		if owner := g.owners[addr]; owner != "" && owner != name {
			return nil, fmt.Errorf("line %d: address reserved for another device", line)
		}
		if reserved, ok := g.reserved[name]; ok && reserved != addr {
			return nil, fmt.Errorf("line %d: address differs from reservation", line)
		}

		tunnel, proxy := row[columns["allow_tunnel"]], row[columns["allow_proxy"]]
		if tunnel != "0" && tunnel != "1" {
			return nil, fmt.Errorf("line %d: invalid allow_tunnel", line)
		}
		if proxy != "0" && proxy != "1" {
			return nil, fmt.Errorf("line %d: invalid allow_proxy", line)
		}
		if tunnel == "0" && proxy == "0" {
			return nil, fmt.Errorf("line %d: device requires allow_tunnel or allow_proxy", line)
		}
		ports, err := parseNetPorts(row[columns["ports"]])
		if err != nil {
			return nil, fmt.Errorf("line %d: ports: %w", line, err)
		}
		allow := row[columns["allow_names"]]
		if !validNetAllow(allow) {
			return nil, fmt.Errorf("line %d: invalid allow_names", line)
		}
		d := &netDevice{
			name:        name,
			password:    password,
			group:       group,
			address:     addr,
			allowTunnel: tunnel == "1",
			allowProxy:  proxy == "1",
			ports:       ports,
		}
		if allow != "" {
			d.allowNames = strings.Split(allow, "|")
		}
		if i, ok := columns["routes"]; ok {
			d.routes, d.aliases, err = parseNetAliasRoutes(row[i])
			if err != nil {
				return nil, fmt.Errorf("line %d: routes: %w", line, err)
			}
			for _, p := range d.routes {
				if alias, ok := d.aliases[p]; ok {
					if snapshot.realByAlias == nil {
						snapshot.realByAlias = make(map[netip.Prefix]netip.Prefix)
					}
					snapshot.realByAlias[alias] = p
					snapshot.direct = append(snapshot.direct, netRoute{p, addr})
					p = alias
				}
				if snapshot.overlapsLAN(p) {
					return nil, fmt.Errorf("line %d: route %s overlaps lan", line, p)
				}
				snapshot.routes = append(snapshot.routes, netRoute{p, addr})
			}
		}
		if i, ok := columns["exit_node"]; ok {
			if row[i] != "0" && row[i] != "1" {
				return nil, fmt.Errorf("line %d: invalid exit_node", line)
			}
			d.exitNode = row[i] == "1"
		}
		if i, ok := columns["exit"]; ok {
			d.exit = row[i]
		}
		if i, ok := columns["exit_port"]; ok && row[i] != "" {
			port, err := strconv.ParseUint(row[i], 10, 16)
			if err != nil || row[i][0] == '0' {
				return nil, fmt.Errorf("line %d: invalid exit_port", line)
			}
			d.exitPort = uint16(port)
		}
		if d.hasExit() {
			if !d.allowTunnel || len(d.ports) == 32 {
				return nil, fmt.Errorf("line %d: exit requires an available service slot", line)
			}
			d.exitPort = cmp.Or(d.exitPort, 3128)
		}
		if slices.Contains(d.ports, d.exitPort) {
			return nil, fmt.Errorf("line %d: exit_port conflicts with ports", line)
		}
		if i, ok := columns["relay_port"]; ok && row[i] != "" {
			port, err := strconv.ParseUint(row[i], 10, 16)
			if err != nil || row[i][0] == '0' {
				return nil, fmt.Errorf("line %d: invalid relay_port", line)
			}
			d.relayPort = uint16(port)
		}
		if i, ok := columns["relay"]; ok && row[i] != "" {
			if !validNetRelay(row[i]) {
				return nil, fmt.Errorf("line %d: invalid relay", line)
			}
			d.setRelay(row[i])
			// The wildcard is itself a unique grant, not a claim on explicit names.
			for _, item := range d.relay {
				if owner := snapshot.relayOwners[item]; owner != "" && owner != name {
					return nil, fmt.Errorf("line %d: %w", line, errNetRelayConflict)
				}
				snapshot.relayOwners[item] = name
			}
		}
		if !d.validRelay() {
			return nil, fmt.Errorf("line %d: relay requires a distinct port and an available service slot", line)
		}
		snapshot.byName[name] = addr
		snapshot.byAddr[addr] = d
	}
	for _, d := range snapshot.byAddr {
		if d.exit != "" {
			dst := snapshot.byAddr[snapshot.byName[d.exit]]
			if !d.allowProxy || dst == nil || !dst.exitNode {
				return nil, errors.New("invalid device exit")
			}
		}
	}
	slices.SortFunc(snapshot.routes, func(a, b netRoute) int {
		return a.prefix.Addr().Compare(b.prefix.Addr())
	})
	for i, r := range snapshot.routes {
		if i > 0 && snapshot.routes[i-1].prefix.Overlaps(r.prefix) {
			return nil, errors.New("overlapping device routes")
		}
	}

	// Overlapping CIDRs nest. Sort parents first and keep the entire outer
	// prefix blocked, including addresses outside any conflicting child.
	slices.SortFunc(snapshot.direct, func(a, b netRoute) int {
		return cmp.Or(a.prefix.Addr().Compare(b.prefix.Addr()), cmp.Compare(a.prefix.Bits(), b.prefix.Bits()))
	})
	direct := snapshot.direct[:0]
	for _, r := range snapshot.direct {
		if n := len(direct); n > 0 && direct[n-1].prefix.Overlaps(r.prefix) {
			direct[n-1].address = netip.Addr{}
			continue
		}
		// Search returns the containing visible route or the next one.
		i, _ := searchNetRoute(snapshot.routes, r.prefix.Addr())
		if snapshot.overlapsLAN(r.prefix) || i < len(snapshot.routes) && snapshot.routes[i].prefix.Overlaps(r.prefix) {
			r.address = netip.Addr{}
		}
		direct = append(direct, r)
	}
	snapshot.direct = direct
	return snapshot, nil
}

func parseNetAdmins(r io.Reader) (map[string]netAdmin, error) {
	reader := csv.NewReader(r)
	header, err := reader.Read()
	if err != nil || !slices.Equal(header, strings.Split(netAdminHeader, ",")) {
		return nil, errors.New("missing or invalid admin header")
	}
	admins := make(map[string]netAdmin)
	seen := make(map[[sha256.Size]byte]bool)
	for {
		row, err := reader.Read()
		if err == io.EOF {
			return admins, nil
		}
		if err != nil {
			return nil, netCSVError(err)
		}
		line, _ := reader.FieldPos(0)
		name := row[0]
		if !validNetLabel(name) {
			return nil, fmt.Errorf("line %d: invalid username", line)
		}
		if _, ok := admins[name]; ok {
			return nil, fmt.Errorf("line %d: duplicate username", line)
		}
		password, ok := parseNetPassword(row[1])
		if !ok {
			return nil, fmt.Errorf("line %d: invalid password format", line)
		}
		if seen[password] {
			return nil, fmt.Errorf("line %d: duplicate password digest", line)
		}
		if row[2] != "0" && row[2] != "1" {
			return nil, fmt.Errorf("line %d: invalid allow_console", line)
		}
		admins[name] = netAdmin{password: password, allowConsole: row[2] == "1"}
		seen[password] = true
	}
}

type netAuth struct {
	at time.Time
	ip netip.Addr
}

const netNameTTL = 30 // seconds

type netState struct {
	serverName            string
	console               *HTTPConsoleConfig
	export                atomic.Pointer[netDevice] // Name policy only; an upstream has no local group or exit.
	hosts                 map[string]string
	groups                map[string]netGroup
	admins                map[string]netAdmin
	deviceFile, adminFile os.FileInfo
	snapshot              atomic.Pointer[netSnapshot]
	generation            atomic.Uint64
	services              *xsync.Map[string, *netRegistration]
	exits                 *xsync.Map[string, *netRegistration]
	relays                *xsync.Map[string, *netRegistration]
	learned               atomic.Pointer[map[string]netLearnedRoute]

	writeMu    sync.Mutex               // Management writers take this before mu.
	reuseAfter map[netip.Addr]time.Time // LAN addresses, protected by writeMu

	mu            sync.Mutex
	exportChanged chan struct{}
	accounts      map[string]*netAccount
	pending       map[string]*netRegistration
	quic          map[*quic.Conn]*netRegistration
	draining      list.List
	occupied      map[netip.Addr]int
	conflicts     map[netRelayConflict]string // Complete, immutable routes view.
	conflictLogs  map[netRelayConflict]string // Conflicts already reported for the current owner.
	learnedCount  int                         // Before truncation.
	relayLimits   map[string]*netRelayLimit   // Per device, across relay reconnects.
}

type netAccount struct {
	online                                         map[string]*netRegistration
	pending, replacing, draining, closing, forcing int
}

func loadNetTable(path, header string) (*os.File, os.FileInfo, error) {
	f, info, err := openNetTable(path)
	if err != nil || f != nil {
		return f, info, err
	}
	f, err = createPrivateFile(path)
	if err != nil {
		return nil, nil, errors.New("cannot create table")
	}
	if _, err = f.WriteString(header + "\n"); err == nil {
		_, err = f.Seek(0, io.SeekStart)
	}
	if err == nil {
		info, err = f.Stat()
	}
	if err != nil {
		f.Close()
		return nil, nil, errors.New("cannot initialize table")
	}
	return f, info, nil
}

// CheckNet has already checked the configuration. Read both files from
// the same descriptors used to record their identities.
func LoadNet(config *Config, raw *MemoryDialers) (*netState, *MemoryDialers, error) {
	var c *HTTPConsoleConfig
	var serverName string
	for _, server := range config.Https {
		if len(server.Web) == 1 && server.Web[0].Console != nil && server.Web[0].Console.Enabled {
			c = server.Web[0].Console
			serverName = server.ServerName[0]
			break
		}
	}
	if raw != nil {
		raw.mesh = nil
		raw.hosts = config.Global.Hosts
		raw.localNames = c != nil || len(raw.hosts) != 0
	}
	if c == nil {
		return nil, raw, checkHosts(config.Global.Hosts, nil, nil)
	}
	groups, err := parseNetGroups(config, c)
	if err != nil {
		return nil, nil, err
	}
	df, di, err := loadNetTable(c.DeviceTable, netDeviceHeader)
	if err != nil {
		return nil, nil, fmt.Errorf("device_table: %w", err)
	}
	defer df.Close()
	af, ai, err := loadNetTable(c.AdminTable, netAdminHeader)
	if err != nil {
		return nil, nil, fmt.Errorf("admin_table: %w", err)
	}
	defer af.Close()
	if os.SameFile(di, ai) {
		return nil, nil, errors.New("device_table and admin_table must be different files")
	}
	devices, err := parseNetDevices(df, groups)
	if err != nil {
		return nil, nil, fmt.Errorf("device_table: %w", err)
	}
	if err := checkHosts(config.Global.Hosts, groups, devices); err != nil {
		return nil, nil, err
	}
	admins, err := parseNetAdmins(af)
	if err != nil {
		return nil, nil, fmt.Errorf("admin_table: %w", err)
	}
	s := &netState{
		serverName:  serverName,
		hosts:       config.Global.Hosts,
		console:     c,
		groups:      groups,
		admins:      admins,
		adminFile:   ai,
		services:    xsync.NewMap[string, *netRegistration](),
		exits:       xsync.NewMap[string, *netRegistration](),
		relays:      xsync.NewMap[string, *netRegistration](),
		accounts:    make(map[string]*netAccount),
		pending:     make(map[string]*netRegistration),
		quic:        make(map[*quic.Conn]*netRegistration),
		occupied:    make(map[netip.Addr]int),
		relayLimits: make(map[string]*netRelayLimit),
	}
	s.setExport(c.Export)
	s.publish(devices, di)
	log.Info().Int("devices", len(devices.byName)).Int("admins", len(admins)).Msg("loaded net tables")
	for _, servers := range [][]HTTPConfig{config.Http, config.Https} {
		for _, server := range servers {
			if !server.Tunnel.Enabled || len(server.Web) == 1 && server.Web[0].Console == c {
				continue
			}
			if netOverlaps(groups, server.Tunnel.AllowListens) {
				log.Warn().Strs("server_name", server.ServerName).Msg("tunnel allow_listens overlaps device subnet")
			}
		}
	}
	view := raw
	for name, g := range groups {
		if !g.expose {
			continue
		}
		log.Warn().Str("group", name).Str("subnet", g.subnet.String()).
			Msg("expose grants process-wide access to mesh services through existing handlers. These paths bypass allow_names and use their own access rules")
		if view == raw {
			view = &MemoryDialers{Fallback: s.exposedService, hosts: s.hosts, localNames: true}
			if raw != nil {
				view.Map = raw.Map
			}
		}
	}
	if view != nil {
		// Even without expose, local devices must not fall through to a proxy.
		view.mesh = s
	}
	return s, view, nil
}

func (s *netState) exposedService(key string) (*MemoryDialer, bool) {
	return s.exposedServiceFor(key, "")
}

func (s *netState) exposedServiceFor(key, name string) (*MemoryDialer, bool) {
	r, ok := s.services.Load(key)
	if !ok || name != "" && r.name != name {
		return nil, false
	}
	d := s.snapshot.Load().byAddr[r.listen.Addr()]
	if d == nil || d.name != r.name || d.generation != r.generation.Load() || !s.groups[d.group].expose {
		return nil, false
	}
	return r.md, true
}

func netOverlaps(groups map[string]netGroup, listens []string) bool {
	if len(listens) == 0 {
		return true
	}
	for _, listen := range listens {
		var r netipx.IPRange
		if p, err := netip.ParsePrefix(listen); err == nil {
			r = netipx.RangeOfPrefix(p)
		} else if ip, err := netip.ParseAddr(listen); err == nil {
			r = netipx.IPRangeFrom(ip, ip)
		} else if r, err = netipx.ParseIPRange(listen); err != nil {
			continue
		}
		for _, g := range groups {
			if r.Overlaps(netipx.RangeOfPrefix(g.subnet)) {
				return true
			}
		}
	}
	return false
}

func netTokenDigest(token string) (digest [sha256.Size]byte, ok bool) {
	// The last base32 digit of 256 bits carries only one bit.
	if len(token) != 52 || token[51] != 'a' && token[51] != 'q' {
		return digest, false
	}
	for i := range len(token) {
		c := token[i]
		if !(c >= 'a' && c <= 'z' || c >= '2' && c <= '7') {
			return digest, false
		}
	}
	return sha256.Sum256(s2b(token)), true
}

func checkNetPassword(token string, password [sha256.Size]byte) bool {
	digest, ok := netTokenDigest(token)
	return ok && subtle.ConstantTimeCompare(digest[:], password[:]) == 1
}

func (snap *netSnapshot) authenticate(u *AuthUserInfo, ip netip.Addr) *netDevice {
	name, ok := strings.CutSuffix(u.Username, ".liner")
	if !ok {
		return nil
	}
	d := snap.byAddr[snap.byName[name]]
	if d == nil || !checkNetPassword(u.Password, d.password) {
		return nil
	}
	now := time.Now()
	for {
		last := d.recent.Load()
		if last != nil && last.at.Unix() >= now.Unix() {
			break
		}
		if d.recent.CompareAndSwap(last, &netAuth{now, ip}) {
			break
		}
	}
	return d
}

// Called after rename under writeMu. Unchanged rows share their generation's
// recent-auth slot. A late reader can only update its own generation.
func (s *netState) publish(next *netSnapshot, info os.FileInfo) {
	old := s.snapshot.Load()
	for addr, d := range next.byAddr {
		if old != nil {
			prev := old.byAddr[addr]
			if prev != nil && prev.name == d.name && prev.group == d.group && prev.password == d.password &&
				prev.allowTunnel == d.allowTunnel && prev.allowProxy == d.allowProxy &&
				slices.Equal(prev.ports, d.ports) && slices.Equal(prev.allowNames, d.allowNames) &&
				slices.Equal(prev.routes, d.routes) && maps.Equal(prev.aliases, d.aliases) && prev.exitNode == d.exitNode &&
				prev.exit == d.exit && prev.exitPort == d.exitPort &&
				slices.Equal(prev.relay, d.relay) && prev.relayPort == d.relayPort {
				next.byAddr[addr] = prev
				continue
			}
		}
		d.generation = s.generation.Add(1)
		d.recent = new(atomic.Pointer[netAuth])
	}
	s.mu.Lock()
	for name, a := range s.accounts {
		d := next.byAddr[next.byName[name]]
		if d != nil && old != nil && old.byAddr[d.address] == d {
			continue
		}
		for _, r := range a.online {
			if r.authorized(d) {
				r.generation.Store(d.generation)
			} else {
				s.detachLocked(r, true)
			}
		}
	}
	for name := range s.relayLimits {
		if _, ok := next.byName[name]; !ok {
			delete(s.relayLimits, name)
		}
	}
	s.deviceFile = info
	s.snapshot.Store(next)
	s.rebuildLearnedLocked("grant")
	s.notifyExportLocked()
	s.mu.Unlock()

	// Start the hold after publication, even if the last port was withdrawn
	// before the device moved. Readers may still have its previous DNS answer.
	if old != nil && len(old.lans) != 0 {
		now := time.Now()
		for addr, until := range s.reuseAfter {
			if !now.Before(until) {
				delete(s.reuseAfter, addr)
			}
		}
		for addr, d := range old.byAddr {
			if next.byAddr[addr] == nil && s.groups[d.group].lan.IsValid() {
				if s.reuseAfter == nil {
					s.reuseAfter = make(map[netip.Addr]time.Time)
				}
				s.reuseAfter[addr] = now.Add(netNameTTL * time.Second)
			}
		}
	}
}

type netRegistration struct {
	direct       bool
	exit         bool
	relay        bool
	relaySession string
	md           *MemoryDialer
	name         string
	listen       netip.AddrPort
	remoteIP     netip.Addr
	generation   atomic.Uint64
	qconn        *quic.Conn
	replacing    bool

	// Protected by netState.mu. Expiration withdraws routes, not the sequence.
	relaySeq      int64
	relayAccepted time.Time
	relayRoutes   []netAdvertisedRoute
	relayTimer    *time.Timer

	open          func(context.Context) (net.Conn, error)
	close         func() error
	interrupt     func()
	streams       atomic.Int64 // Sign bit stops Open, low bits count streams including opens in flight.
	idle          chan struct{}
	detached      chan struct{}
	forced        chan struct{}
	since         time.Time
	element       *list.Element
	reason        string
	forcedStreams int64
}

type netAdvertisedRoute struct {
	Name string   `json:"name"`
	Hops int      `json:"hops"`
	Path []string `json:"path"`
}

func (s *netState) setExport(value string) {
	policy := new(netDevice)
	if value != "" {
		policy.allowNames = strings.Split(value, "|")
	}
	s.mu.Lock()
	s.export.Store(policy)
	s.notifyExportLocked()
	s.mu.Unlock()
}

// Broadcast once per snapshot. Slow upstreams coalesce changes independently.
func (s *netState) notifyExportLocked() {
	if s.exportChanged != nil {
		close(s.exportChanged)
		s.exportChanged = nil
	}
}

func (s *netState) exportRoutes() ([]netAdvertisedRoute, <-chan struct{}) {
	s.mu.Lock()
	if s.exportChanged == nil {
		s.exportChanged = make(chan struct{})
	}
	changed := s.exportChanged
	policy, snap, learned := s.export.Load(), s.snapshot.Load(), s.learned.Load()
	routes := make([]netAdvertisedRoute, 0)
	if len(policy.allowNames) == 0 {
		s.mu.Unlock()
		return routes, changed
	}
	for name, a := range s.accounts {
		for _, r := range a.online {
			if r.exit || r.relay {
				continue
			}
			if policy.allows(snap.byAddr[r.listen.Addr()]) {
				routes = append(routes, netAdvertisedRoute{name, 1, []string{s.serverName}})
			}
			break
		}
	}
	s.mu.Unlock()
	for name, route := range *learned {
		if len(route.path) >= 8 || slices.Contains(route.path, s.serverName) || !policy.allowsName(name, "") {
			continue
		}
		path := append(slices.Clip(route.path), s.serverName)
		routes = append(routes, netAdvertisedRoute{name, len(path), path})
	}
	slices.SortFunc(routes, func(a, b netAdvertisedRoute) int { return cmp.Compare(a.Name, b.Name) })
	return routes, changed
}

// Match HTTPWebConsoleHandler.advertise. Count the actual envelope, including
// the sequence number, before filling its empty routes array in name order.
func encodeNetAdvertisement(session string, seq int64, routes []netAdvertisedRoute) ([]byte, int) {
	const maxRoutes, maxBody = 1024, 64 << 10
	body, _ := json.Marshal(struct {
		Session string               `json:"session"`
		Seq     int64                `json:"seq"`
		Routes  []netAdvertisedRoute `json:"routes"`
	}{session, seq, []netAdvertisedRoute{}})
	const end = `]}`
	body = body[:len(body)-len(end)]
	sent := 0
	for _, route := range routes[:min(len(routes), maxRoutes)] {
		data, _ := json.Marshal(route)
		if len(body)+min(sent, 1)+len(data)+len(end) > maxBody {
			break
		}
		if sent != 0 {
			body = append(body, ',')
		}
		body = append(body, data...)
		sent++
	}
	return append(body, end...), sent
}

type netLearnedRoute struct {
	nextHop      string
	path         []string         // Immutable, one node per hop.
	registration *netRegistration // A replacement can have the same name and generation.
}

type netRelayConflict struct {
	name, nextHop string
}

const netAdvertiseTTL = 90 * time.Second

func validNetRelaySession(session string) bool {
	return len(session) == 32 && strings.Trim(session, "0123456789abcdef") == ""
}

type netRelayLimit struct {
	attempt, conflictWarn        time.Time
	rate, size, routes, conflict int
}

// Like invalidPoll, emit one count for the whole minute, even if the burst stops.
func (s *netState) warnRelayLocked(name string, l *netRelayLimit) {
	if l.rate+l.size+l.routes+l.conflict != 1 {
		return
	}
	time.AfterFunc(time.Minute, func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.relayLimits[name] != l {
			return
		}
		log.Warn().Str("next_hop", name).Int("count", l.rate+l.size+l.routes+l.conflict).
			Int("rate_limited", l.rate).Int("too_large", l.size).Int("too_many_routes", l.routes).Int("conflict", l.conflict).
			Msg("net advertisement limits in last minute")
		l.rate, l.size, l.routes, l.conflict = 0, 0, 0, 0
	})
}

// Recheck the authenticated identity after reading the body. An unrelated
// device edit may have advanced its generation without changing credentials.
func (s *netState) relayLimitLocked(d *netDevice) (*netRelayLimit, int) {
	snap := s.snapshot.Load()
	cur := snap.byAddr[snap.byName[d.name]]
	if cur == nil || subtle.ConstantTimeCompare(cur.password[:], d.password[:]) != 1 {
		return nil, http.StatusUnauthorized
	}
	if len(cur.relay) == 0 {
		return nil, http.StatusForbidden
	}
	l := s.relayLimits[d.name]
	if l == nil {
		l = new(netRelayLimit)
		s.relayLimits[d.name] = l
	}
	return l, 0
}

func (s *netState) rejectAdvertisement(d *netDevice, reason string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	l, status := s.relayLimitLocked(d)
	if status != 0 {
		return status
	}
	l.attempt = time.Now()
	switch reason {
	case "size":
		l.size++
	case "routes":
		l.routes++
	default:
		return http.StatusBadRequest
	}
	s.warnRelayLocked(d.name, l)
	return http.StatusRequestEntityTooLarge
}

func (s *netState) advertise(d *netDevice, session string, seq int64, routes []netAdvertisedRoute) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	l, status := s.relayLimitLocked(d)
	if status != 0 {
		return status
	}
	r, ok := s.relays.Load(d.name)
	if !ok || session != r.relaySession || seq <= r.relaySeq {
		l.conflict++
		s.warnRelayLocked(d.name, l)
		return http.StatusConflict
	}
	if now.Sub(l.attempt) < time.Second {
		l.rate++
		s.warnRelayLocked(d.name, l)
		return http.StatusTooManyRequests
	}
	// Charge a rebuild attempt, not retries rejected before it.
	l.attempt = now
	old := r.relayRoutes
	r.relayRoutes = routes
	if !s.rebuildLearnedLocked("advertise") {
		r.relayRoutes = old
		return http.StatusTooManyRequests
	}
	r.relaySeq, r.relayAccepted = seq, now
	if r.relayTimer == nil {
		r.relayTimer = time.AfterFunc(time.Until(now.Add(netAdvertiseTTL)), func() { s.expireRelay(r) })
	} else {
		r.relayTimer.Reset(time.Until(now.Add(netAdvertiseTTL)))
	}
	return 0
}

func (s *netState) expireRelay(r *netRegistration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	// A callback may already be waiting for mu at Reset or Stop.
	if current, _ := s.relays.Load(r.name); current != r || r.relayTimer == nil || time.Since(r.relayAccepted) < netAdvertiseTTL {
		return
	}
	r.relayTimer = nil
	r.relayRoutes = nil
	s.rebuildLearnedLocked("expired")
}

func (s *netState) rebuildLearnedLocked(reason string) bool {
	snap := s.snapshot.Load()
	learned := make(map[string]netLearnedRoute)
	conflicts := make(map[netRelayConflict]string)
	for via, r := range s.relays.All() {
		for _, route := range r.relayRoutes {
			name := route.Name
			// Explicit grants reserve a name even when their relay is offline.
			owner := snap.relayOwners[name]
			if owner != via && snap.relayOwners["*"] != via {
				continue
			}
			if _, local := snap.byName[name]; local {
				conflicts[netRelayConflict{name, via}] = "local"
			} else if owner != "" && owner != via {
				conflicts[netRelayConflict{name, via}] = owner
			} else {
				learned[name] = netLearnedRoute{nextHop: via, path: route.Path, registration: r}
			}
		}
	}
	const limit = 8192
	count := len(learned)
	if count > limit {
		// Grants give each name a unique owner. During one advertisement
		// only this relay can change the count, including names past the cut.
		if count > s.learnedCount {
			log.Warn().Str("reason", reason).Int("names", count).Msg("net learned name limit exceeded")
			if reason == "advertise" {
				return false
			}
		}
		for _, name := range slices.Sorted(maps.Keys(learned))[limit:] {
			delete(learned, name)
		}
	}
	s.learnedCount = count
	prev := s.learned.Swap(&learned)
	s.conflicts = conflicts
	// Cooldown filters only the log history, never the published view.
	var reported map[netRelayConflict]string
	if len(conflicts) != 0 {
		reported = maps.Clone(conflicts)
		s.logRelayConflictsLocked(reported, reason)
	}
	s.conflictLogs = reported
	if prev != nil && logLearnedChanges(*prev, learned, reason) {
		s.notifyExportLocked()
	}
	return true
}

const netRouteLogLimit = 32

func (s *netState) logRelayConflictsLocked(conflicts map[netRelayConflict]string, reason string) {
	now := time.Now()
	var pending []netRelayConflict
	count := 0
	for key, owner := range conflicts {
		if s.conflictLogs[key] == owner {
			continue
		}
		if now.Sub(s.relayLimits[key.nextHop].conflictWarn) < time.Minute {
			// Only reported conflicts carry over to the next rebuild.
			delete(conflicts, key)
			continue
		}
		count++
		if count <= netRouteLogLimit {
			pending = append(pending, key)
		}
	}
	if count > netRouteLogLimit {
		for key, owner := range conflicts {
			if s.conflictLogs[key] != owner {
				s.relayLimits[key.nextHop].conflictWarn = now
			}
		}
		log.Warn().Int("count", count).Str("reason", reason).Msg("net relay name conflicts")
		return
	}
	for _, key := range pending {
		s.relayLimits[key.nextHop].conflictWarn = now
		log.Warn().Str("name", key.name).Str("next_hop", key.nextHop).Str("owner", conflicts[key]).Str("reason", reason).Msg("net relay name conflict")
	}
}

func logLearnedChanges(old, learned map[string]netLearnedRoute, reason string) bool {
	var added, removed []string
	var n, m int
	for name, route := range learned {
		if before := old[name]; before.nextHop != route.nextHop || !slices.Equal(before.path, route.path) {
			n++
			if n <= netRouteLogLimit {
				added = append(added, name)
			}
		}
	}
	for name := range old {
		if _, ok := learned[name]; !ok {
			m++
			if n+m <= netRouteLogLimit {
				removed = append(removed, name)
			}
		}
	}
	if n+m > netRouteLogLimit {
		log.Info().Int("learned", n).Int("withdrawn", m).Str("reason", reason).Msg("net route changes")
		return true
	}
	for _, name := range added {
		route := learned[name]
		log.Info().Str("name", name).Str("next_hop", route.nextHop).Int("hops", len(route.path)).Strs("path", route.path).Str("reason", reason).Msg("net route learned")
	}
	for _, name := range removed {
		route := old[name]
		log.Info().Str("name", name).Str("next_hop", route.nextHop).Int("hops", len(route.path)).Strs("path", route.path).Str("reason", reason).Msg("net route withdrawn")
	}
	return n+m != 0
}

func (r *netRegistration) authorized(d *netDevice) bool {
	if d == nil || d.name != r.name || d.address != r.listen.Addr() || !d.allowTunnel {
		return false
	}
	if r.exit {
		return d.hasExit() && d.exitPort == r.listen.Port()
	}
	if r.relay {
		return len(d.relay) != 0 && d.relayPort == r.listen.Port()
	}
	return slices.Contains(d.ports, r.listen.Port())
}

func (s *netState) reserve(d *netDevice, port uint16, ip netip.Addr, qconn *quic.Conn) (*netRegistration, int) {
	listen := netip.AddrPortFrom(d.address, port)
	key := listen.String()
	s.mu.Lock()
	defer s.mu.Unlock()
	cur := s.snapshot.Load().byAddr[d.address]
	if cur == nil || cur.generation != d.generation {
		return nil, http.StatusUnauthorized
	}
	// netTunnelPort checked the wire name. Both special ports stay reserved
	// for the lifetime of the device, even after withdrawal.
	exit := port != 0 && port == cur.exitPort
	relay := port != 0 && port == cur.relayPort
	if !cur.allowTunnel || exit && !cur.hasExit() || relay && len(cur.relay) == 0 ||
		!exit && !relay && !slices.Contains(cur.ports, port) {
		return nil, http.StatusForbidden
	}
	a := s.accounts[d.name]
	if a != nil && a.forcing >= 8 {
		return nil, http.StatusTooManyRequests
	}
	if s.pending[key] != nil || qconn != nil && s.quic[qconn] != nil {
		return nil, http.StatusConflict
	}
	replacing := a != nil && a.online[key] != nil
	if a != nil && (a.pending >= 4 || replacing && a.draining+a.replacing >= 8) {
		return nil, http.StatusTooManyRequests
	}
	// A pending replacement may outlive its old session. Count the union of keys.
	if a != nil && !replacing && len(a.online)+a.pending >= 32 {
		ports := a.pending
		for k := range a.online {
			if s.pending[k] == nil {
				ports++
			}
		}
		if ports >= 32 {
			return nil, http.StatusTooManyRequests
		}
	}
	r := &netRegistration{
		exit:      exit,
		relay:     relay,
		name:      d.name,
		listen:    listen,
		remoteIP:  ip,
		qconn:     qconn,
		replacing: replacing,
		idle:      make(chan struct{}),
		detached:  make(chan struct{}),
		forced:    make(chan struct{}),
	}
	r.md = &MemoryDialer{Address: key, Session: r}
	r.generation.Store(d.generation)
	if a == nil {
		a = &netAccount{online: make(map[string]*netRegistration)}
		s.accounts[d.name] = a
	}
	s.pending[key] = r
	a.pending++
	if replacing {
		a.replacing++
	}
	if qconn != nil {
		s.quic[qconn] = r
	}
	return r, 0
}

func (s *netState) forgetLocked(r *netRegistration, a *netAccount) {
	if r.qconn != nil && s.quic[r.qconn] == r {
		delete(s.quic, r.qconn)
	}
	if len(a.online) == 0 && a.pending == 0 && a.draining == 0 && a.closing == 0 && a.forcing == 0 {
		delete(s.accounts, r.name)
	}
}

func (s *netState) finishHandshake(r *netRegistration, ok bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := r.md.Address
	if s.pending[key] != r {
		return false
	}
	delete(s.pending, key)
	a := s.accounts[r.name]
	a.pending--
	if r.replacing {
		a.replacing--
	}
	d := s.snapshot.Load().byAddr[r.listen.Addr()]
	if !ok || !r.authorized(d) || d.generation != r.generation.Load() {
		s.forgetLocked(r, a)
		return false
	}
	prev := a.online[key]
	withdraw := prev != nil && len(prev.relayRoutes) != 0
	if prev != nil {
		s.detachLocked(prev, true)
	}
	r.md.CreatedAt = time.Now().UnixNano()
	a.online[key] = r
	if r.exit {
		s.exits.Store(r.name, r)
	} else if r.relay {
		s.relays.Store(r.name, r)
		if withdraw {
			s.rebuildLearnedLocked("replace")
		}
	} else {
		s.services.Store(key, r)
		s.notifyExportLocked()
	}
	return true
}

func (r *netRegistration) acquire() bool {
	for {
		n := r.streams.Load()
		if n < 0 {
			return false
		}
		if r.streams.CompareAndSwap(n, n+1) {
			return true
		}
	}
}

func (r *netRegistration) Open(ctx context.Context) (net.Conn, error) {
	if !r.acquire() {
		return nil, net.ErrClosed
	}
	var conn net.Conn
	var err error
	_, connect := ctx.(netExitContext)
	setup := r.exit || r.relay && connect
	if r.exit || connect {
		// yamux observes ctx on the SYN queues, but not while taking
		// streamLock. A late result still belongs to the opener.
		type result struct {
			conn net.Conn
			err  error
		}
		opened := make(chan result)
		go func() {
			c, err := r.open(ctx)
			select {
			case opened <- result{c, err}:
			case <-ctx.Done():
				if c != nil {
					abortNetConn(c)
				}
			}
		}()
		select {
		case res := <-opened:
			conn, err = res.conn, res.err
		case <-ctx.Done():
			err = ctx.Err()
		}
	} else {
		conn, err = r.open(ctx)
	}
	if err != nil {
		r.release()
		return nil, err
	}
	c := &netHalfStream{netStream{Conn: conn, r: r, handedOff: !setup}}
	if q, ok := conn.(*netQuicStreamConn); ok && connect && !setup {
		// Direct service opened by a relay: only the open frame used the budget.
		q.setup = false
		_ = q.SetWriteDeadline(time.Time{})
	}
	if _, raw := conn.(*netQuicStreamConn); setup && !raw {
		if deadline, ok := ctx.Deadline(); ok {
			if err := conn.SetWriteDeadline(deadline); err != nil {
				c.abort()
				return nil, err
			}
		}
	}
	if _, ok := conn.(interface{ CloseWrite() error }); ok {
		return c, nil
	}
	return &c.netStream, nil
}

func (r *netRegistration) release() {
	if r.streams.Add(-1) == math.MinInt64 {
		close(r.idle)
	}
}

type netStream struct {
	net.Conn
	r             *netRegistration
	state         atomic.Uint32
	handedOff     bool
	checkedStatus bool
}

const (
	netStreamActive = iota
	netStreamClosed
	netStreamAborted
)

func (c *netStream) Read(b []byte) (int, error) {
	if c.handedOff {
		return c.Conn.Read(b)
	}
	// HTTPDialer has exhausted its response buffer without a header terminator.
	if len(b) == 0 {
		return 0, io.ErrShortBuffer
	}
	// HTTPDialer also accepts 101 for upgrades. A relay requires a 200,
	// even if the status line arrives split across reads.
	if c.r.relay && !c.checkedStatus {
		const prefix = "HTTP/1.1 200"
		n, err := io.ReadAtLeast(c.Conn, b, len(prefix)+1)
		if err != nil {
			return 0, err
		}
		status, sep := string(b[:len(prefix)]), b[len(prefix)]
		if (status != prefix && status != "HTTP/1.0 200") || (sep != ' ' && sep != '\r') {
			return 0, errors.New("net relay CONNECT failed")
		}
		c.checkedStatus = true
		return n, nil
	}
	n, err := c.Conn.Read(b)
	// QUIC can deliver FIN with the CONNECT response. HTTPDialer checks
	// errors before consuming bytes, so let it parse the final data first.
	if n > 0 && err == io.EOF {
		err = nil
	}
	return n, err
}

func (c *netStream) Close() error {
	if !c.handedOff {
		c.abort()
		return nil
	}
	if !c.state.CompareAndSwap(netStreamActive, netStreamClosed) {
		return nil
	}
	c.r.release()
	return c.Conn.Close()
}

func (c *netStream) abort() {
	if !c.state.CompareAndSwap(netStreamActive, netStreamAborted) {
		return
	}
	c.r.release()
	abortNetConn(c.Conn)
}

func abortNetConn(conn net.Conn) {
	if c, ok := conn.(*netQuicStreamConn); ok {
		c.abort()
		return
	}
	// yamux queues FIN without a deadline, even on an expired stream.
	_ = conn.SetDeadline(time.Now().Add(-time.Second))
	go conn.Close()
}

type netHalfStream struct{ netStream }

func (c *netHalfStream) CloseWrite() error {
	return c.Conn.(interface{ CloseWrite() error }).CloseWrite()
}

type netExitDialer func(context.Context, string, string) (net.Conn, error)

func (f netExitDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return f(ctx, network, address)
}

type netExitContext struct {
	context.Context
	hops int
}

func (ctx netExitContext) Value(key any) any {
	// Only the authorized registration may carry this CONNECT.
	switch key {
	case DialerMemoryDialersContextKey:
		return nil
	case DialerHTTPHeaderContextKey:
		if ctx.hops != 0 {
			return http.Header{"x-liner-hops": {strconv.Itoa(ctx.hops)}}
		}
		return nil
	}
	return ctx.Context.Value(key)
}

// Exits and relays share the same CONNECT setup budget and stream handoff.
func (r *netRegistration) dialExit(ctx context.Context, target string) (net.Conn, error) {
	hops := 0
	if r.relay {
		hops = 8
	}
	return r.dialConnect(ctx, target, hops)
}

func (r *netRegistration) dialConnect(ctx context.Context, target string, hops int) (net.Conn, error) {
	if !r.exit && !r.relay {
		return nil, net.ErrClosed
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	host, port, err := net.SplitHostPort(r.md.Address)
	if err != nil {
		return nil, err
	}
	var stream *netStream
	var stop func() bool
	aborted := make(chan struct{})
	d := HTTPDialer{Host: host, Port: port}
	d.Dialer = netExitDialer(func(ctx context.Context, _, address string) (net.Conn, error) {
		if address != r.md.Address {
			return nil, net.InvalidAddrError(address)
		}
		conn, err := r.Open(ctx)
		if err != nil {
			return nil, err
		}
		if half, ok := conn.(*netHalfStream); ok {
			stream = &half.netStream
		} else {
			stream = conn.(*netStream)
		}
		stop = context.AfterFunc(ctx, func() {
			stream.abort()
			close(aborted)
		})
		return conn, nil
	})
	conn, err := d.DialContext(netExitContext{ctx, hops}, "tcp", target)
	if stop == nil {
		return nil, err
	}
	if !stop() {
		<-aborted
		return nil, ctx.Err()
	}
	// HTTPDialer may return ConnWithData. Keep its buffered bytes intact.
	if err == nil && ctx.Err() == nil {
		err = stream.SetWriteDeadline(time.Time{})
	}
	// The timer callback may still be waiting to run at the deadline.
	if deadline, _ := ctx.Deadline(); err == nil && !time.Now().Before(deadline) {
		err = context.DeadlineExceeded
	}
	if err = cmp.Or(ctx.Err(), err); err != nil {
		stream.abort()
		return nil, err
	}
	if q, ok := stream.Conn.(*netQuicStreamConn); ok {
		q.setup = false
	}
	stream.handedOff = true
	return conn, nil
}

// The registration handler owns the session until Close returns. Detaching
// only signals it, even if the oldest session has to be forced out.
func (s *netState) detachLocked(r *netRegistration, drain bool) {
	a := s.accounts[r.name]
	key := r.md.Address
	if a.online[key] != r {
		return
	}
	if r.streams.Or(math.MinInt64) == 0 {
		close(r.idle)
	}
	delete(a.online, key)
	if r.exit {
		s.exits.Delete(r.name)
	} else if r.relay {
		s.relays.Delete(r.name)
		if r.relayTimer != nil {
			r.relayTimer.Stop()
			r.relayTimer = nil
			r.relayRoutes = nil
		}
		// Replacement and grant changes rebuild once after the whole update.
		if !drain {
			s.rebuildLearnedLocked("disconnect")
		}
	} else {
		s.services.Delete(key)
		s.notifyExportLocked()
	}
	s.occupied[r.listen.Addr()]++
	r.since = time.Now()
	if drain {
		a.draining++
		r.element = s.draining.PushBack(r)
		if s.draining.Len() > 1024 {
			s.forceLocked(s.draining.Front().Value.(*netRegistration), "drain limit")
		}
	} else {
		// Keep the account alive through Close without using a drain slot.
		a.closing++
	}
	close(r.detached)
}

func (s *netState) forceLocked(r *netRegistration, reason string) {
	if r.reason != "" {
		return
	}
	a := s.accounts[r.name]
	if r.element != nil {
		s.draining.Remove(r.element)
		r.element = nil
		a.draining--
	} else {
		a.closing--
	}
	a.forcing++
	r.reason = reason
	r.forcedStreams = r.streams.Load() & math.MaxInt64
	close(r.forced)
}

func (s *netState) wait(r *netRegistration, requestDone, peerDone <-chan struct{}, limit time.Duration) {
	var quicDone <-chan struct{}
	if r.qconn != nil {
		quicDone = r.qconn.Context().Done()
	}
	select {
	case <-quicDone:
	case <-r.detached:
	case <-requestDone:
	case <-peerDone:
	}
	s.mu.Lock()
	s.detachLocked(r, false)
	drain := r.element != nil
	s.mu.Unlock()

	done := make(chan struct{})
	timer := time.AfterFunc(time.Until(r.since.Add(limit)), func() {
		s.mu.Lock()
		select {
		case <-done:
		default:
			s.forceLocked(r, "drain timeout")
		}
		s.mu.Unlock()
	})
	defer timer.Stop()
	if drain {
		select {
		case <-r.idle:
		case <-quicDone:
		case <-requestDone:
		case <-peerDone:
		case <-r.forced:
		}
	}

	// CloseChan can fire before yamux's send loop exits. Keep the timer
	// armed through Close so a stalled H2 write can still be interrupted.
	go func() {
		r.close()
		close(done)
	}()
	warn := func() {
		log.Warn().Str("device", r.name).Str("listen", r.md.Address).Int64("active_streams", r.forcedStreams).Str("reason", r.reason).Msg("forced net tunnel close")
	}
	warned := false
	select {
	case <-r.forced:
		warn()
		warned = true
		if r.interrupt != nil {
			r.interrupt()
		}
		<-done
	case <-done:
	}

	s.mu.Lock()
	a := s.accounts[r.name]
	if r.element != nil {
		s.draining.Remove(r.element)
		r.element = nil
		a.draining--
	} else if r.reason != "" {
		a.forcing--
	} else {
		a.closing--
	}
	addr := r.listen.Addr()
	s.occupied[addr]--
	if s.occupied[addr] == 0 {
		delete(s.occupied, addr)
	}
	s.forgetLocked(r, a)
	s.mu.Unlock()
	if !warned && r.reason != "" {
		warn()
	}
}

type netNotFound struct{}

func (netNotFound) Load(context.Context) error                          { return nil }
func (netNotFound) ServeHTTP(rw http.ResponseWriter, req *http.Request) { http.NotFound(rw, req) }

type NetTunnelHandler struct {
	Config HTTPConfig
	State  *netState
}

func (h *NetTunnelHandler) Load(context.Context) error { return nil }

func netTunnelPort(path string, d *netDevice) (uint16, int) {
	path, ok := strings.CutPrefix(path, HTTPTunnelReverseTCPPathPrefix)
	if !ok {
		return 0, http.StatusBadRequest
	}
	host, rest, _ := strings.Cut(path, "/")
	port, tail, slash := strings.Cut(rest, "/")
	if host == "" || !slash || tail != "" || port == "" || port[0] == '0' {
		return 0, http.StatusBadRequest
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return 0, http.StatusBadRequest
	}
	if host == "exit.liner" {
		if uint16(n) != d.exitPort || !d.hasExit() {
			return 0, http.StatusForbidden
		}
	} else if host == "relay.liner" {
		if uint16(n) != d.relayPort || len(d.relay) == 0 {
			return 0, http.StatusForbidden
		}
	} else if host != ".liner" && host != d.name+".liner" || !slices.Contains(d.ports, uint16(n)) {
		return 0, http.StatusForbidden
	}
	return uint16(n), 0
}

func (h *NetTunnelHandler) ServeHTTP(rw http.ResponseWriter, req *http.Request) {
	if req.TLS == nil || !req.TLS.HandshakeComplete {
		rw.WriteHeader(http.StatusTooEarly)
		return
	}
	ri := req.Context().Value(HTTPRequestInfoContextKey).(*HTTPRequestInfo)
	ip := ri.RemoteAddr.Addr()
	d := h.State.snapshot.Load().authenticate(&ri.AuthUserInfo, ip)
	if d == nil {
		rw.WriteHeader(http.StatusUnauthorized)
		return
	}
	if !d.allowTunnel {
		rw.WriteHeader(http.StatusForbidden)
		return
	}
	port, status := netTunnelPort(req.URL.Path, d)
	if status != 0 {
		rw.WriteHeader(status)
		return
	}
	var relaySession string
	if port == d.relayPort {
		values := req.Header.Values("X-Liner-Relay-Session")
		if len(values) != 1 || !validNetRelaySession(values[0]) {
			rw.WriteHeader(http.StatusBadRequest)
			return
		}
		relaySession = values[0]
	}
	var qconn *quic.Conn
	if req.ProtoMajor == 3 {
		if ri.ConnOps == nil || ri.ConnOps.QuicConn == nil {
			rw.WriteHeader(http.StatusBadRequest)
			return
		}
		qconn = ri.ConnOps.QuicConn
	}
	r, status := h.State.reserve(d, port, ip, qconn)
	if status != 0 {
		if status == http.StatusTooManyRequests {
			rw.Header().Set("Retry-After", "60")
		}
		rw.WriteHeader(status)
		return
	}

	name := d.name + ".liner:" + strconv.Itoa(int(port))
	if r.exit {
		name = "exit.liner:" + strconv.Itoa(int(port))
	} else if r.relay {
		name = "relay.liner:" + strconv.Itoa(int(port))
		r.relaySession = relaySession
	}
	peerDone, err := h.handshake(rw, req, ri, r, name)
	if !h.State.finishHandshake(r, err == nil) {
		log.Warn().Xid("trace_id", ri.TraceID).NetIPAddr("remote_ip", ip).Str("device", d.name).Str("listen", r.md.Address).Msg("net tunnel handshake failed or authorization changed")
		if r.close != nil {
			r.close()
		}
		return
	}
	log.Info().Xid("trace_id", ri.TraceID).NetIPAddr("remote_ip", ip).Str("device", d.name).Str("tunnel_listen", r.md.Address).Msg("net tunnel online")
	h.State.wait(r, req.Context().Done(), peerDone, 10*time.Minute)
}

func (h *NetTunnelHandler) handshake(rw http.ResponseWriter, req *http.Request, ri *HTTPRequestInfo, r *netRegistration, name string) (<-chan struct{}, error) {
	rc := http.NewResponseController(rw)
	var conn net.Conn
	if req.ProtoAtLeast(2, 0) {
		raw := req.ProtoMajor == 3 && strings.Contains(req.UserAgent(), " quic-go/v")
		rw.Header().Set("x-tunnel-listen", r.md.Address)
		rw.Header().Set("x-tunnel-name", name)
		if r.relay {
			rw.Header().Set("X-Liner-Relay-Session", r.relaySession)
		}
		if raw && h.Config.Tunnel.IdleTimeout > 0 {
			rw.Header().Set("x-tunnel-idletimeout", strconv.FormatInt(h.Config.Tunnel.IdleTimeout, 10))
		}
		if key := req.Header.Get("Sec-WebSocket-Key"); key != "" {
			sum := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
			rw.Header().Set("sec-websocket-accept", base64.StdEncoding.EncodeToString(sum[:]))
		}
		rw.WriteHeader(http.StatusOK)
		if err := rc.Flush(); err != nil {
			return nil, err
		}
		if raw {
			if !r.exit && !r.relay && len(h.Config.Web) == 1 && h.Config.Web[0].Console.directEnabled() {
				values := req.Header.Values("X-Liner-Direct")
				r.direct = len(values) == 1 && values[0] == "1"
			}
			session := netQuicMemorySession{conn: r.qconn, idle: time.Duration(cmp.Or(h.Config.Tunnel.IdleTimeout, 900)) * time.Second}
			r.open = session.Open
			r.close = session.Close
			return nil, nil
		}
		body := req.Body
		conn = HTTPRequestStream{body, rw, rc, net.TCPAddrFromAddrPort(ri.RemoteAddr), net.TCPAddrFromAddrPort(ri.ServerAddr)}
		r.interrupt = func() {
			_ = rc.SetWriteDeadline(time.Now().Add(-time.Second))
			_ = body.Close()
		}
	} else {
		var err error
		conn, _, err = rc.Hijack()
		if err != nil {
			rw.WriteHeader(http.StatusInternalServerError)
			return nil, err
		}
		b := AppendableBytes(make([]byte, 0, 512))
		switch req.Header.Get("Connection") {
		case "upgrade", "Upgrade":
			b = b.Str("HTTP/1.1 101 Switching Protocols\r\n")
			switch req.Header.Get("Upgrade") {
			case "websocket":
				key := sha1.Sum([]byte(req.Header.Get("Sec-WebSocket-Key") + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
				b = b.Str("sec-websocket-accept: ").Base64(key[:]).Str("\r\nconnection: Upgrade\r\nupgrade: websocket\r\n")
			case "reverse":
				b = b.Str("connection: Upgrade\r\nupgrade: reverse\r\n")
			}
		default:
			b = b.Str("HTTP/1.1 200 Connection Established\r\n")
		}
		if r.relay {
			b = b.Str("x-liner-relay-session: ").Str(r.relaySession).Str("\r\n")
		}
		b = b.Str("x-tunnel-listen: ").Str(r.md.Address).Str("\r\nx-tunnel-name: ").Str(name).Str("\r\n\r\n")
		if _, err = conn.Write(b); err != nil {
			conn.Close()
			return nil, err
		}
	}
	conn = &AutoCloseConn{
		Conn:    conn,
		CloseAt: time.Now().Add(time.Duration(72000+fastrandn(14400)) * time.Second),
	}

	session, err := yamux.Client(conn, &yamux.Config{
		AcceptBacklog:           256,
		PingBacklog:             32,
		EnableKeepAlive:         req.ProtoMajor != 3,
		KeepAliveInterval:       30 * time.Second,
		MeasureRTTInterval:      30 * time.Second,
		ConnectionWriteTimeout:  10 * time.Second,
		MaxIncomingStreams:      1000,
		InitialStreamWindowSize: 256 * 1024,
		MaxStreamWindowSize:     16 * 1024 * 1024,
		LogOutput:               SlogWriter{Logger: log.DefaultLogger.Slog()},
		ReadBufSize:             4096,
		MaxMessageSize:          64 * 1024,
		WriteCoalesceDelay:      100 * time.Microsecond,
	}, nil)
	if err != nil {
		conn.Close()
		return nil, err
	}
	r.open = session.Open
	r.close = session.Close
	return session.CloseChan(), nil
}

const (
	netDirectTTL     = 90 // seconds
	netDirectMaxSize = 4 << 10
)

type netDirectPeer struct {
	Fingerprint string   `json:"fingerprint"`
	Addrs       []string `json:"addrs"`
}

func (p netDirectPeer) valid() bool {
	return len(p.Fingerprint) == sha256.Size*2 && strings.Trim(p.Fingerprint, "0123456789abcdef") == "" &&
		p.Addrs != nil && len(p.Addrs) <= 8
}

var (
	netDirectTeredo = netip.MustParsePrefix("2001::/32")
	netDirect6to4   = netip.MustParsePrefix("2002::/16")
)

// Only the observed QUIC peer can supply a public IPv4 endpoint. Exclude
// IPv6 transition prefixes that could direct probes to an embedded IPv4.
func (p *netDirectPeer) candidates(peer netip.AddrPort) {
	addrs := []string{peer.String()}
	globalIPv6 := 0
	for _, addr := range p.Addrs {
		ap, err := netip.ParseAddrPort(addr)
		if err != nil || ap.Port() == 0 || ap.Addr().Zone() != "" {
			continue
		}
		ip := ap.Addr().Unmap()
		if ip != ap.Addr() {
			continue
		}
		canonical := ap.String()
		if slices.Contains(addrs, canonical) {
			continue
		}
		if !ip.IsPrivate() {
			if globalIPv6 >= 2 || !publicIPv6.Contains(ip) || netDirectTeredo.Contains(ip) || netDirect6to4.Contains(ip) {
				continue
			}
			globalIPv6++
		}
		addrs = append(addrs, canonical)
	}
	p.Addrs = addrs
}

// The first address is observed at the peer's own entry. Never replace it
// with the address of a relay, or treat the remainder as observed endpoints.
func (p netDirectPeer) validCandidates() bool {
	if len(p.Addrs) == 0 {
		return false
	}
	peer := netDirectPeer{p.Fingerprint, p.Addrs[1:]}
	observed, err := netip.ParseAddrPort(p.Addrs[0])
	ip := observed.Addr()
	if !peer.valid() || err != nil || observed.Port() == 0 || ip.Zone() != "" || ip.Is4In6() || !ip.IsGlobalUnicast() && !ip.IsLoopback() {
		return false
	}
	peer.candidates(observed)
	return slices.Equal(peer.Addrs, p.Addrs)
}

type netDirectGrant struct {
	Name   string `json:"name"`
	Parent string `json:"parent,omitempty"`
	netDirectPeer
	ExpiresIn int `json:"expires_in"`
}

type netDirectResult struct {
	netDirectPeer
	ExpiresIn int `json:"expires_in"`
}

const netRelayDirectPath = "/console/api/direct"

type netRelayDirectRequest struct {
	Name   string `json:"name"`
	Target string `json:"target"`
	netDirectPeer
}

func (s *netState) directTarget(snap *netSnapshot, src *netDevice, target string) (*netRegistration, string, int, string) {
	r, exit, reason := s.target(snap, src, target)
	switch {
	case reason == netInvalidTarget || reason == netInvalidAddress:
		return nil, "", 400, reason
	case exit.device != "":
		return nil, exit.device, 404, "exit not supported"
	case r != nil:
		if !r.relay && !r.direct {
			return nil, r.name, 404, "direct not supported"
		}
		return r, r.name, 200, ""
	case reason == netOffline && exit.relay == "":
		return nil, "", 503, reason
	case reason == netUnknownName || exit.relay != "":
		// Withdrawal (including an export change) and a restarting child
		// look identical. With a valid owner, let the old grant expire in
		// at most 90s. Never open a stream without a learned route.
		normalized, _ := normalizeNetName(target)
		name, _, _ := strings.Cut(normalized, ".liner:")
		owner := cmp.Or(snap.relayOwners[name], snap.relayOwners["*"])
		if owner != "" && src.allowsName(name, "") {
			return nil, owner, 503, "relay route unavailable"
		}
	}
	return nil, "", 404, reason
}

func (s *netState) directCurrent(snap *netSnapshot, r *netRegistration, src *netDevice) bool {
	now := s.snapshot.Load()
	if src.address.IsValid() {
		if now.byAddr[src.address] != src {
			return false
		}
	} else if s.export.Load() != src {
		return false
	}
	d := snap.byAddr[r.listen.Addr()]
	return d != nil && now.byAddr[r.listen.Addr()] == d && r.generation.Load() == d.generation && r.streams.Load() >= 0
}

func (s *netState) relayDirect(ctx context.Context, snap *netSnapshot, src *netDevice, r *netRegistration, in netRelayDirectRequest, hops int) (netDirectResult, int, string) {
	var out netDirectResult
	if hops <= 0 {
		return out, 404, "relay hop limit"
	}
	learned := s.learned.Load()
	current := func() bool {
		if !s.directCurrent(snap, r, src) || s.snapshot.Load() != snap || s.learned.Load() != learned {
			return false
		}
		next, _, _ := s.target(snap, src, in.Target)
		return next == r
	}
	if !current() {
		return out, 503, "relay route changed"
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	// Ordinary stream, including the regular QUIC open frame. Old relays
	// reject POST on just this stream; an unknown frame kills the tunnel.
	conn, err := r.Open(netExitContext{Context: ctx})
	if err != nil {
		return out, 502, "open relay stream failed"
	}
	var stream *netStream
	if half, ok := conn.(*netHalfStream); ok {
		stream = &half.netStream
	} else {
		stream = conn.(*netStream)
	}
	// Parse all statuses ourselves, not the CONNECT-only 200 check.
	stream.handedOff = true
	deadline, _ := ctx.Deadline()
	_ = stream.SetDeadline(deadline)
	if _, raw := stream.Conn.(*netQuicStreamConn); raw {
		// Finish the regular open frame even on cancellation. QUIC Close
		// must not race Write; interrupt I/O with a deadline first.
		defer stream.Close()
	} else {
		defer stream.abort() // yamux FIN can block.
	}
	defer context.AfterFunc(ctx, func() { _ = stream.SetDeadline(time.Now()) })()
	if ctx.Err() != nil || !current() {
		return out, 503, "relay route changed or request canceled"
	}
	body, err := json.Marshal(in)
	if err != nil || len(body) > netDirectMaxSize {
		return out, 502, "invalid relay request"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+r.md.Address+netRelayDirectPath, bytes.NewReader(body))
	if err != nil {
		return out, 502, "invalid relay address"
	}
	req.Header.Set("X-Liner-Hops", strconv.Itoa(hops))
	req.Header.Set("Content-Type", "application/json")
	if err = req.Write(stream); err != nil {
		return out, 502, "write relay request failed"
	}
	resp, err := http.ReadResponse(bufio.NewReader(io.LimitReader(stream, 16<<10)), req)
	if errors.Is(ctx.Err(), context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) {
		return out, 502, "relay response timeout"
	}
	if err != nil || ctx.Err() != nil {
		return out, 502, "read relay response failed or canceled"
	}
	// One request per stream. Closing the stream instead of draining an
	// untrusted body also bounds malformed or unsupported replies.
	if !current() {
		return out, 503, "relay route changed"
	}
	switch resp.StatusCode {
	case 400:
		return out, 404, "relay direct not supported"
	case 401, 403, 404:
		return out, 404, "relay direct denied"
	case 503:
		return out, 503, "relay unavailable"
	case 200:
	default:
		return out, 502, "relay direct failed"
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, netDirectMaxSize+1))
	if err != nil || len(data) > netDirectMaxSize || decodeConsole(bytes.NewReader(data), &out) != nil ||
		!out.validCandidates() || out.ExpiresIn <= 0 || out.ExpiresIn > netDirectTTL {
		return out, 502, "invalid relay response"
	}
	if ctx.Err() != nil {
		return out, 502, "relay request canceled"
	}
	if !current() {
		return out, 503, "relay route changed"
	}
	return out, 200, ""
}

func (h *NetRelayHandler) direct(ctx context.Context, upstream net.Conn, reader *bufio.Reader, req *http.Request) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	_ = upstream.SetDeadline(deadline)
	var in netRelayDirectRequest
	var out netDirectResult
	var next string
	reply := func(status int, reason string) {
		var data []byte
		if status == 200 {
			data, _ = json.Marshal(out)
		}
		_, err := fmt.Fprintf(upstream, "HTTP/1.1 %d %s\r\nContent-Length: %d\r\n\r\n%s", status, http.StatusText(status), len(data), data)
		if err != nil {
			reason = "relay response failed"
		}
		log.Info().Str("parent", h.parent).Str("relay_device", in.Name).Str("target", in.Target).Str("next_hop", next).Int("status", status).Str("reason", reason).Msg("net relay direct")
	}
	if req.Proto != "HTTP/1.1" || req.ContentLength <= 0 || req.ContentLength > netDirectMaxSize || len(req.TransferEncoding) != 0 ||
		decodeConsole(req.Body, &in) != nil || !validNetDeviceName(in.Name) || !in.validCandidates() {
		in = netRelayDirectRequest{}
		reply(400, "invalid relay request")
		return
	}
	target, ok := normalizeNetName(in.Target)
	if !ok || target != in.Target {
		in.Target = ""
		reply(404, "expected service name")
		return
	}
	s := h.State
	if !s.console.directEnabled() {
		reply(404, "direct disabled")
		return
	}
	values := req.Header.Values("X-Liner-Hops")
	if len(values) != 1 || len(values[0]) != 1 || values[0][0] < '1' || values[0][0] > '8' {
		reply(404, "relay hop limit")
		return
	}
	snap, src := s.snapshot.Load(), s.export.Load()
	r, next, status, reason := s.directTarget(snap, src, target)
	if r == nil {
		reply(status, reason)
		return
	}
	// Content-Length ends the body. The parent keeps its write side open
	// until the response; FIN/reset means cancel, including on yamux.
	go func() { _, _ = reader.ReadByte(); cancel() }()
	if r.relay {
		out, status, reason = s.relayDirect(ctx, snap, src, r, in, int(values[0][0]-'1'))
	} else {
		out, status, reason = s.grantDirect(ctx, snap, r, src, netDirectGrant{Name: in.Name, Parent: h.parent, netDirectPeer: in.netDirectPeer})
	}
	reply(status, reason)
}

func (s *netState) grantDirect(ctx context.Context, snap *netSnapshot, r *netRegistration, src *netDevice, grant netDirectGrant) (netDirectResult, int, string) {
	var out netDirectResult
	current := func() bool { return s.directCurrent(snap, r, src) }
	if !current() {
		return out, 503, "authorization changed"
	}
	if !r.acquire() {
		return out, 503, "registration detached"
	}
	defer r.release()
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	stream, err := r.qconn.OpenStreamSync(ctx)
	if err != nil {
		return out, 502, "open control stream failed"
	}
	c := &netQuicStreamConn{stream: stream, conn: r.qconn, setup: true}
	defer c.abort()
	deadline, _ := ctx.Deadline()
	_ = c.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, c.abort)
	defer stop()
	if ctx.Err() != nil || !current() {
		return out, 503, "authorization changed or request canceled"
	}
	if _, err := c.Write(s2b(HTTP3TunnelDirectFrame)); err != nil {
		return out, 502, "write control frame failed"
	}
	grant.ExpiresIn = netDirectTTL
	if json.NewEncoder(c).Encode(grant) != nil || c.CloseWrite() != nil {
		return out, 502, "write direct grant failed"
	}
	data, err := io.ReadAll(io.LimitReader(c, netDirectMaxSize+1))
	if ctx.Err() == context.DeadlineExceeded || errors.Is(err, os.ErrDeadlineExceeded) {
		return out, 502, "direct reply timeout"
	}
	if ctx.Err() != nil {
		return out, 502, "request canceled"
	}
	if err != nil {
		return out, 502, "read direct reply failed"
	}
	if len(data) > netDirectMaxSize || decodeConsole(bytes.NewReader(data), &out.netDirectPeer) != nil || !out.valid() {
		return out, 502, "invalid direct reply"
	}
	out.candidates(AddrPortFromNetAddr(r.qconn.RemoteAddr()))
	if !current() {
		return out, 503, "authorization changed"
	}
	out.ExpiresIn = netDirectTTL
	return out, 200, ""
}

type netQuicMemorySession struct {
	conn *quic.Conn
	idle time.Duration
}

func (s netQuicMemorySession) Open(ctx context.Context) (net.Conn, error) {
	stream, err := s.conn.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	c := &netQuicStreamConn{stream: stream, conn: s.conn, idle: s.idle}
	if _, setup := ctx.(netExitContext); setup {
		c.setup = true
		if err := s.writeOpenFrame(ctx, c); err != nil {
			abortNetConn(c)
			return nil, err
		}
		return c, nil
	}
	if s.idle > 0 {
		_ = stream.SetWriteDeadline(time.Now().Add(s.idle))
	}
	if _, err := stream.Write(s2b(HTTP3TunnelOpenFrame)); err != nil {
		stream.CancelRead(0)
		_ = stream.Close()
		return nil, err
	}
	return c, nil
}

func (s netQuicMemorySession) writeOpenFrame(ctx context.Context, conn net.Conn) error {
	deadline, _ := ctx.Deadline()
	if idle := time.Now().Add(s.idle); s.idle > 0 && (deadline.IsZero() || idle.Before(deadline)) {
		deadline = idle
	}
	if err := conn.SetWriteDeadline(deadline); err != nil {
		return err
	}
	_, err := conn.Write(s2b(HTTP3TunnelOpenFrame))
	return err
}

func (s netQuicMemorySession) Close() error {
	return s.conn.CloseWithError(0, "")
}

type netQuicStreamConn struct {
	stream    *quic.Stream
	conn      *quic.Conn
	idle      time.Duration
	setup     bool        // Don't extend the CONNECT deadline on first I/O.
	writeDone atomic.Bool // FIN and CancelWrite are mutually exclusive.

	// internal absolute timestamp
	deadline atomic.Int64
}

func (c *netQuicStreamConn) Read(b []byte) (int, error) {
	c.touch()
	return c.stream.Read(b)
}

func (c *netQuicStreamConn) Write(b []byte) (int, error) {
	c.touch()
	return c.stream.Write(b)
}

func (c *netQuicStreamConn) touch() {
	if c.setup || c.idle <= 0 {
		return
	}
	now := time.Now()
	ts := now.Unix()
	last := c.deadline.Load()
	if ts <= last || !c.deadline.CompareAndSwap(last, ts) {
		return
	}
	_ = c.stream.SetDeadline(now.Add(c.idle))
}

func (c *netQuicStreamConn) Close() error {
	c.stream.CancelRead(0)
	return c.CloseWrite()
}

func (c *netQuicStreamConn) CloseWrite() error {
	if !c.writeDone.CompareAndSwap(false, true) {
		return nil
	}
	return c.stream.Close()
}

func (c *netQuicStreamConn) abort() {
	if c.writeDone.CompareAndSwap(false, true) {
		c.stream.CancelWrite(0)
	}
	c.stream.CancelRead(0)
}

func (c *netQuicStreamConn) LocalAddr() net.Addr {
	return c.conn.LocalAddr()
}

func (c *netQuicStreamConn) RemoteAddr() net.Addr {
	return c.conn.RemoteAddr()
}

func (c *netQuicStreamConn) SetDeadline(t time.Time) error {
	return c.stream.SetDeadline(t)
}

func (c *netQuicStreamConn) SetReadDeadline(t time.Time) error {
	return c.stream.SetReadDeadline(t)
}

func (c *netQuicStreamConn) SetWriteDeadline(t time.Time) error {
	return c.stream.SetWriteDeadline(t)
}

func (c *netQuicStreamConn) QuicConn() *quic.Conn {
	return c.conn
}

type NetForwardHandler struct {
	Config     HTTPConfig
	State      *netState
	DataLogger log.Logger
}

func (h *NetForwardHandler) Load(context.Context) error { return nil }

type netExitTarget struct {
	device string
	relay  string
	hops   int
	target string
	route  netip.Prefix
}

const (
	netInvalidAddress = "invalid address"
	netInvalidTarget  = "invalid target"
	netOffline        = "offline"
	netUnknownName    = "unknown name"
)

func (s *netState) target(snap *netSnapshot, src *netDevice, host string) (*netRegistration, netExitTarget, string) {
	var dst *netDevice
	var exit netExitTarget
	var target netip.AddrPort
	var buf [21]byte
	var key string
	if normalized, ok := normalizeNetName(host); ok {
		name, port, _ := strings.Cut(normalized, ".liner:")
		dst = snap.byAddr[snap.byName[name]]
		if dst == nil {
			learned := s.learned.Load()
			route, ok := (*learned)[name]
			if !ok {
				return nil, exit, netUnknownName
			}
			if !src.allowsName(name, "") {
				return nil, exit, "outside allow_names"
			}
			exit.relay, exit.hops, exit.target = route.nextHop, len(route.path), normalized
			// Device grants are published before the learned table is rebuilt.
			// Never bind a previous owner's route under the new grant.
			via := snap.byAddr[snap.byName[route.nextHop]]
			if via == nil || cmp.Or(snap.relayOwners[name], snap.relayOwners["*"]) != route.nextHop {
				return nil, exit, netOffline
			}
			r, _ := s.relays.Load(route.nextHop)
			if r == nil || r != route.registration || r.generation.Load() != via.generation || s.learned.Load() != learned {
				return nil, exit, netOffline
			}
			return r, exit, ""
		}
		b := dst.address.AppendTo(buf[:0])
		key = string(append(append(b, ':'), port...))
	} else if ap, err := netip.ParseAddrPort(host); err == nil {
		if ap.Port() == 0 || ap.Addr().Zone() != "" {
			return nil, exit, netInvalidAddress
		}
		ip := ap.Addr().Unmap()
		if len(snap.lans) != 0 && ip.Is4() {
			if i, ok := snap.searchLAN(ip); ok {
				ip = snap.lans[i].internalAddr(ip)
			}
		}
		if IsMemoryAddress(ip) {
			// Mesh services require an IPv4 authority, as in Phase 0.
			if !ap.Addr().Is4() {
				return nil, exit, netInvalidAddress
			}
			dst = snap.byAddr[ip]
			if dst == nil {
				return nil, exit, "unknown address"
			}
			key = string(netip.AddrPortFrom(ip, ap.Port()).AppendTo(buf[:0]))
		} else {
			dst, exit.route = snap.lookupRoute(ip)
			if dst == nil && exit.route.IsValid() {
				return nil, exit, "hidden route"
			}
			if dst == nil && !isPublicIP(ip) {
				return nil, exit, "non-public address"
			}
			target = netip.AddrPortFrom(ip, ap.Port())
			exit.target = host
		}
	} else {
		// The HTTP dialer writes the authority directly into its CONNECT line.
		name, port, err := net.SplitHostPort(host)
		n, parseErr := strconv.ParseUint(port, 10, 16)
		if err != nil || parseErr != nil || n == 0 || host[0] == '[' || len(name) > 254 || utf8.RuneCountInString(name) != len(name) {
			return nil, exit, netInvalidTarget
		}
		domain := strings.ToLower(strings.TrimSuffix(name, "."))
		if len(domain) > 253 || strings.HasSuffix(domain, ".liner") || domain == "liner" {
			return nil, exit, netInvalidTarget
		}
		numeric := true
		for label := range strings.SplitSeq(domain, ".") {
			if !validNetLabel(label) {
				return nil, exit, netInvalidTarget
			}
			if strings.Trim(label, "0123456789") != "" {
				numeric = false
			}
		}
		if numeric {
			return nil, exit, netInvalidAddress
		}
		exit.target = host
	}
	if exit.target != "" {
		if dst == nil {
			dst = snap.byAddr[snap.byName[src.exit]]
			if dst == nil || !dst.exitNode {
				return nil, exit, "no exit selected"
			}
		}
		exit.device = dst.name
	}
	if !src.allows(dst) {
		return nil, exit, "outside allow_names"
	}
	var r *netRegistration
	if exit.device != "" {
		r, _ = s.exits.Load(dst.name)
	} else {
		r, _ = s.services.Load(key)
	}
	if r == nil || r.name != dst.name || r.generation.Load() != dst.generation {
		// A missing registration alone doesn't mean the service port is granted.
		if exit.device == "" {
			_, port, _ := net.SplitHostPort(host)
			n, err := strconv.ParseUint(port, 10, 16)
			if err != nil || !dst.allowTunnel || !slices.Contains(dst.ports, uint16(n)) {
				return nil, exit, "service not granted"
			}
		}
		return nil, exit, netOffline
	}
	if target.IsValid() {
		// Translate only on the authorized exit. Never route the restored IP again.
		if real, ok := snap.realByAlias[exit.route]; ok {
			ip := replaceNetPrefix(target.Addr(), exit.route, real)
			target = netip.AddrPortFrom(ip, target.Port())
		}
		exit.target = target.String()
	}
	return r, exit, ""
}

func (h *NetForwardHandler) ServeHTTP(rw http.ResponseWriter, req *http.Request) {
	ri := req.Context().Value(HTTPRequestInfoContextKey).(*HTTPRequestInfo)
	ip := ri.RemoteAddr.Addr()
	var reason, username string
	var exit netExitTarget
	var receive, transmit int64
	defer func() {
		if reason != "" {
			event := log.Warn().Xid("trace_id", ri.TraceID).NetIPAddrPort("server_addr", ri.ServerAddr).
				NetIPAddr("remote_ip", ip).Str("username", username).Str("http_host", req.Host).
				Str("reason", reason)
			if exit.relay != "" {
				event.Str("relay_device", exit.relay).Int("hops", exit.hops).Str("target", exit.target)
			} else if exit.device != "" && exit.target != req.Host {
				event.Str("exit_device", exit.device).Str("target", exit.target)
			}
			event.Msg("net forward failed")
		}
		if h.Config.Forward.Log {
			event := h.DataLogger.Log().Str("logger", "forward").Xid("trace_id", ri.TraceID).
				NetIPAddrPort("server_addr", ri.ServerAddr).Str("server_name", ri.TLSServerName).
				NetIPAddr("remote_ip", ip).Str("username", username).
				Str("http_proto", req.Proto).Str("http_method", req.Method).Str("http_host", req.Host).
				Int64("receive_bytes", receive).Int64("transmit_bytes", transmit).Str("reason", reason)
			if exit.relay != "" {
				event.Str("relay_device", exit.relay).Int("hops", exit.hops).Str("target", exit.target)
			} else if exit.device != "" {
				event.Str("exit_device", exit.device).Str("target", exit.target)
				if exit.route.IsValid() {
					event.Str("route", exit.route.String())
				} else {
					event.Bool("exit_node", true)
				}
			}
			event.Msg("")
		}
	}()
	if req.TLS == nil || !req.TLS.HandshakeComplete {
		reason = "early data"
		rw.WriteHeader(http.StatusTooEarly)
		return
	}
	if req.Method != http.MethodConnect || req.URL.Path != "" || req.URL.RawQuery != "" || req.URL.User != nil ||
		req.RequestURI == "" || strings.Contains(req.RequestURI, "/") ||
		req.Header.Get(":protocol") != "" || req.ProtoMajor == 3 && req.Proto != "HTTP/3.0" {
		reason = "expected plain CONNECT"
		RejectRequest(rw, req)
		return
	}
	snap := h.State.snapshot.Load()
	src := snap.authenticate(&ri.ProxyUserInfo, ip)
	if src == nil {
		reason = "authentication failed"
		RejectRequest(rw, req)
		return
	}
	username = ri.ProxyUserInfo.Username
	if !src.allowProxy {
		reason = "allow_proxy disabled"
		RejectRequest(rw, req)
		return
	}
	r, exit, reason := h.State.target(snap, src, req.Host)
	if r == nil {
		if exit.relay != "" {
			rw.WriteHeader(http.StatusBadGateway)
			return
		}
		rw.WriteHeader(http.StatusNotFound)
		return
	}
	var conn net.Conn
	var err error
	if r.exit || r.relay {
		conn, err = r.dialExit(req.Context(), exit.target)
	} else {
		conn, err = r.md.DialContext(req.Context(), "tcp", r.md.Address)
	}
	if err != nil {
		reason = "open stream failed"
		rw.WriteHeader(http.StatusBadGateway)
		return
	}
	defer conn.Close()
	var reader io.ReadCloser
	var w io.Writer
	rc := http.NewResponseController(rw)
	if req.ProtoAtLeast(2, 0) {
		if req.ProtoMajor == 3 && (r.direct || r.relay && h.State.console.directEnabled()) {
			rw.Header().Set("X-Liner-Direct", "1")
		}
		rw.WriteHeader(http.StatusOK)
		if err := rc.Flush(); err != nil {
			reason = "flush failed"
			return
		}
		w = HTTPFlushWriter{rw, rc}
		reader = req.Body
	} else {
		lconn, buf, err := rc.Hijack()
		if err != nil {
			reason = "hijack failed"
			rw.WriteHeader(http.StatusBadGateway)
			return
		}
		defer lconn.Close()
		if _, err := io.WriteString(lconn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			reason = "response failed"
			return
		}
		reader = lconn
		if n := buf.Reader.Buffered(); n != 0 {
			data, _ := buf.Reader.Peek(n)
			reader = &ConnWithData{lconn, data}
		}
		w = lconn
	}
	stop := context.AfterFunc(req.Context(), func() { _ = conn.Close() })
	defer stop()
	done := make(chan int64, 1)
	go func() {
		n, err := io.Copy(conn, reader)
		if err != nil {
			_ = conn.Close()
		} else if cw, ok := conn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		done <- n
	}()
	if req.ProtoAtLeast(2, 0) {
		transmit, err = io.CopyBuffer(w, conn, make([]byte, 128*1024))
	} else {
		transmit, err = io.Copy(w, conn)
	}
	_ = conn.Close()
	_ = reader.Close()
	receive = <-done
	log.Debug().Xid("trace_id", ri.TraceID).NetIPAddr("remote_ip", ip).Str("username", username).
		Str("http_host", req.Host).Int64("receive_bytes", receive).Int64("transmit_bytes", transmit).Bool("copy_failed", err != nil).Msg("net forward log")
}

// Only a registered upstream session can supply these streams. Its authority
// is the current export policy, never the peer's headers or a selected exit.
type NetRelayHandler struct {
	State  *netState
	parent string // From this tunnel dialer, not a request header.
}

func (h *NetRelayHandler) handle(ctx context.Context, upstream net.Conn) {
	// Apply mesh setup and half-close semantics only to this raw QUIC stream.
	if q, ok := upstream.(*QuicStreamConn); ok {
		upstream = &netQuicStreamConn{stream: q.stream, conn: q.conn, idle: q.idle, setup: true}
	}
	defer upstream.Close()
	setup, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	stop := context.AfterFunc(setup, func() { _ = upstream.SetDeadline(time.Now()) })
	defer stop()

	reader := bufio.NewReader(io.LimitReader(upstream, 16<<10))
	req, err := http.ReadRequest(reader)
	if err == nil && req.Method == http.MethodPost && req.RequestURI == netRelayDirectPath {
		h.direct(setup, upstream, reader, req)
		return
	}
	if err != nil || req.Method != http.MethodConnect || req.Proto != "HTTP/1.1" || req.ContentLength != 0 || len(req.TransferEncoding) != 0 {
		io.WriteString(upstream, "HTTP/1.1 400 Bad Request\r\n\r\n")
		return
	}
	target, ok := normalizeNetName(req.RequestURI)
	values := req.Header.Values("X-Liner-Hops")
	if !ok || target != req.RequestURI || len(values) != 1 || len(values[0]) != 1 || values[0][0] < '1' || values[0][0] > '8' {
		io.WriteString(upstream, "HTTP/1.1 400 Bad Request\r\n\r\n")
		return
	}
	hops := int(values[0][0] - '0')
	s := h.State
	r, _, _ := s.target(s.snapshot.Load(), s.export.Load(), target)
	var conn net.Conn
	switch {
	case r == nil || r.exit || r.relay && hops == 1:
		err = net.ErrClosed
	case r.relay:
		conn, err = r.dialConnect(setup, target, hops-1)
	default:
		conn, err = r.md.DialContext(netExitContext{Context: setup}, "tcp", r.md.Address)
	}
	if err != nil {
		io.WriteString(upstream, "HTTP/1.1 403 Forbidden\r\n\r\n")
		return
	}
	defer conn.Close()
	// HTTPDialer can wrap the stream with buffered CONNECT response data.
	stream := conn
	if buffered, ok := stream.(*ConnWithData); ok {
		stream = buffered.Conn
	}
	abort := stream.(interface{ abort() }).abort
	// A QUIC idle refresh can overwrite a deadline. Abort the stream itself.
	interrupt := func() {
		abort()
		if q, ok := upstream.(*netQuicStreamConn); ok {
			q.abort()
		} else {
			_ = upstream.SetDeadline(time.Now())
		}
	}
	if err = setup.Err(); err == nil {
		_, err = io.WriteString(upstream, "HTTP/1.1 200 Connection Established\r\n\r\n")
	}
	if err != nil || !stop() || setup.Err() != nil {
		interrupt()
		return
	}
	cancel()
	if q, ok := upstream.(*netQuicStreamConn); ok {
		q.setup = false
	}
	var input io.Reader = upstream
	if n := reader.Buffered(); n != 0 {
		data, _ := reader.Peek(n)
		input = &ConnWithData{upstream, data}
	}
	defer context.AfterFunc(ctx, interrupt)()
	copyStream := func(dst net.Conn, src io.Reader) {
		if _, err := io.Copy(dst, src); err == nil {
			if cw, ok := dst.(interface{ CloseWrite() error }); ok && cw.CloseWrite() == nil {
				return
			}
		}
		interrupt()
	}
	done := make(chan struct{})
	go func() { defer close(done); copyStream(conn, input) }()
	copyStream(upstream, conn)
	<-done
}
