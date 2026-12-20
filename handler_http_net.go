package main

import (
	"cmp"
	"container/list"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/csv"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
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
	byName map[string]netip.Addr
	byAddr map[netip.Addr]*netDevice
	lans   []netLAN
	routes []netRoute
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
	// Equal-length network prefixes have zero host bits, even across partial bytes.
	addr, from, to := ip.As4(), l.prefix.Addr().As4(), l.subnet.Addr().As4()
	for i := range addr {
		addr[i] ^= from[i] ^ to[i]
	}
	return netip.AddrFrom4(addr)
}

type netRoute struct {
	prefix  netip.Prefix
	address netip.Addr // publish may replace the device pointer in byAddr.
}

func (snap *netSnapshot) lookupRoute(ip netip.Addr) (*netDevice, netip.Prefix) {
	ip = ip.Unmap()
	i, found := slices.BinarySearchFunc(snap.routes, ip, func(r netRoute, ip netip.Addr) int {
		return r.prefix.Addr().Compare(ip)
	})
	if !found {
		i--
	}
	if i < 0 || !snap.routes[i].prefix.Contains(ip) {
		return nil, netip.Prefix{}
	}
	r := snap.routes[i]
	return snap.byAddr[r.address], r.prefix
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
	exitNode    bool
	exit        string
	exitPort    uint16
	generation  uint64
	recent      *atomic.Pointer[netAuth]
}

func (d *netDevice) hasExit() bool {
	return d.exitNode || len(d.routes) != 0
}

type netAdmin struct {
	password     [sha256.Size]byte
	allowConsole bool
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
				if c.TinyAuth != "" || c.AdminTable != "" || c.DeviceTable != "" || c.DefaultAllow != nil ||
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
	if server == nil {
		return nil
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
	if df != nil {
		if _, err := parseNetDevices(df, groups); err != nil {
			return fmt.Errorf("device_table: %w", err)
		}
	}
	if af != nil {
		if _, err := parseNetAdmins(af); err != nil {
			return fmt.Errorf("admin_table: %w", err)
		}
	}
	return nil
}

func checkNetServer(config *Config, server *HTTPConfig) (*HTTPConsoleConfig, error) {
	if len(server.ServerName) != 1 {
		return nil, errors.New("console requires exactly one server_name")
	}
	name := server.ServerName[0]
	if _, err := netip.ParseAddr(name); err == nil || len(name) > 253 {
		return nil, errors.New("console requires an exact domain name")
	}
	for label := range strings.SplitSeq(name, ".") {
		if !validNetLabel(label) {
			return nil, errors.New("invalid console server_name")
		}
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
	netDeviceHeader   = netDeviceRequired + ",routes,exit_node,exit,exit_port"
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
	if s == "" {
		return nil, nil
	}
	excluded := [...]netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),
		netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("169.254.0.0/16"),
		netip.MustParsePrefix("224.0.0.0/4"),
		netip.MustParsePrefix("240.0.0.0/4"),
	}
	var routes []netip.Prefix
	for part := range strings.SplitSeq(s, "|") {
		if len(routes) == 16 {
			return nil, errors.New("too many routes")
		}
		p, err := netip.ParsePrefix(part)
		if err != nil || p != p.Masked() {
			return nil, errors.New("invalid route prefix")
		}
		if p.Addr().Is4In6() {
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		if !p.Addr().Is4() {
			return nil, errors.New("route must be IPv4")
		}
		for _, block := range excluded {
			if p.Overlaps(block) {
				return nil, errors.New("route overlaps reserved range")
			}
		}
		routes = append(routes, p)
	}
	return routes, nil
}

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
		byName: make(map[string]netip.Addr),
		byAddr: make(map[netip.Addr]*netDevice),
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
			d.routes, err = parseNetRoutes(row[i])
			if err != nil {
				return nil, fmt.Errorf("line %d: routes: %w", line, err)
			}
			for _, p := range d.routes {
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

type netState struct {
	groups                map[string]netGroup
	admins                map[string]netAdmin
	deviceFile, adminFile os.FileInfo
	snapshot              atomic.Pointer[netSnapshot]
	generation            atomic.Uint64
	services              *xsync.Map[string, *netRegistration]
	exits                 *xsync.Map[string, *netRegistration]

	writeMu  sync.Mutex // Management writers take this before mu.
	mu       sync.Mutex
	accounts map[string]*netAccount
	pending  map[string]*netRegistration
	quic     map[*quic.Conn]*netRegistration
	draining list.List
	occupied map[netip.Addr]int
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
	for _, server := range config.Https {
		if len(server.Web) == 1 && server.Web[0].Console != nil && server.Web[0].Console.Enabled {
			c = server.Web[0].Console
			break
		}
	}
	if c == nil {
		return nil, raw, nil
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
	admins, err := parseNetAdmins(af)
	if err != nil {
		return nil, nil, fmt.Errorf("admin_table: %w", err)
	}
	s := &netState{
		groups:    groups,
		admins:    admins,
		adminFile: ai,
		services:  xsync.NewMap[string, *netRegistration](),
		exits:     xsync.NewMap[string, *netRegistration](),
		accounts:  make(map[string]*netAccount),
		pending:   make(map[string]*netRegistration),
		quic:      make(map[*quic.Conn]*netRegistration),
		occupied:  make(map[netip.Addr]int),
	}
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
			view = &MemoryDialers{Fallback: s.exposedService}
			if raw != nil {
				view.Map = raw.Map
			}
		}
	}
	return s, view, nil
}

func (s *netState) exposedService(key string) (*MemoryDialer, bool) {
	r, ok := s.services.Load(key)
	if !ok {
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
				slices.Equal(prev.routes, d.routes) && prev.exitNode == d.exitNode &&
				prev.exit == d.exit && prev.exitPort == d.exitPort {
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
	s.deviceFile = info
	s.snapshot.Store(next)
	s.mu.Unlock()
}

type netRegistration struct {
	exit       bool
	md         *MemoryDialer
	name       string
	listen     netip.AddrPort
	remoteIP   netip.Addr
	generation atomic.Uint64
	qconn      *quic.Conn
	replacing  bool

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

func (r *netRegistration) authorized(d *netDevice) bool {
	if d == nil || d.name != r.name || d.address != r.listen.Addr() || !d.allowTunnel {
		return false
	}
	if r.exit {
		return d.hasExit() && d.exitPort == r.listen.Port()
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
	// netTunnelPort checked the wire name. The exit port is reserved for
	// the lifetime of the device, even after all routes are withdrawn.
	exit := port != 0 && port == cur.exitPort
	if !cur.allowTunnel || exit && !cur.hasExit() || !exit && !slices.Contains(cur.ports, port) {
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
	if prev := a.online[key]; prev != nil {
		s.detachLocked(prev, true)
	}
	r.md.CreatedAt = time.Now().UnixNano()
	a.online[key] = r
	if r.exit {
		s.exits.Store(r.name, r)
	} else {
		s.services.Store(key, r)
	}
	return true
}

func (r *netRegistration) Open(ctx context.Context) (net.Conn, error) {
	for {
		n := r.streams.Load()
		if n < 0 {
			return nil, net.ErrClosed
		}
		if r.streams.CompareAndSwap(n, n+1) {
			break
		}
	}
	var conn net.Conn
	var err error
	if r.exit {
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
	c := &netHalfStream{netStream{Conn: conn, r: r, handedOff: !r.exit}}
	if _, raw := conn.(*netQuicStreamConn); r.exit && !raw {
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
	r         *netRegistration
	state     atomic.Uint32
	handedOff bool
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
		c.stream.CancelWrite(0)
		c.stream.CancelRead(0)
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

type netExitContext struct{ context.Context }

func (ctx netExitContext) Value(key any) any {
	// Only the authorized registration may carry this CONNECT.
	switch key {
	case DialerMemoryDialersContextKey, DialerHTTPHeaderContextKey:
		return nil
	}
	return ctx.Context.Value(key)
}

func (r *netRegistration) dialExit(ctx context.Context, target string) (net.Conn, error) {
	if !r.exit {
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
	conn, err := d.DialContext(netExitContext{ctx}, "tcp", target)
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
	} else {
		s.services.Delete(key)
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
	if _, exit := ctx.(netExitContext); exit {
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
	stream *quic.Stream
	conn   *quic.Conn
	idle   time.Duration
	setup  bool // Don't extend the CONNECT deadline on first I/O.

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
	return c.stream.Close()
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
	target string
	route  netip.Prefix
}

func (s *netState) target(snap *netSnapshot, src *netDevice, host string) (*netRegistration, netExitTarget, string) {
	var dst *netDevice
	var exit netExitTarget
	var buf [21]byte
	var key string
	if normalized, ok := normalizeNetName(host); ok {
		name, port, _ := strings.Cut(normalized, ".liner:")
		dst = snap.byAddr[snap.byName[name]]
		if dst == nil {
			return nil, exit, "unknown name"
		}
		b := dst.address.AppendTo(buf[:0])
		key = string(append(append(b, ':'), port...))
	} else if ap, err := netip.ParseAddrPort(host); err == nil {
		if ap.Port() == 0 || ap.Addr().Zone() != "" {
			return nil, exit, "invalid address"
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
				return nil, exit, "invalid address"
			}
			dst = snap.byAddr[ip]
			if dst == nil {
				return nil, exit, "unknown address"
			}
			key = string(netip.AddrPortFrom(ip, ap.Port()).AppendTo(buf[:0]))
		} else {
			dst, exit.route = snap.lookupRoute(ip)
			if dst == nil && !isPublicIP(ip) {
				return nil, exit, "non-public address"
			}
			exit.target = netip.AddrPortFrom(ip, ap.Port()).String()
		}
	} else {
		// The HTTP dialer writes the authority directly into its CONNECT line.
		name, port, err := net.SplitHostPort(host)
		n, parseErr := strconv.ParseUint(port, 10, 16)
		if err != nil || parseErr != nil || n == 0 || host[0] == '[' || len(name) > 254 || utf8.RuneCountInString(name) != len(name) {
			return nil, exit, "invalid target"
		}
		domain := strings.ToLower(strings.TrimSuffix(name, "."))
		if len(domain) > 253 || strings.HasSuffix(domain, ".liner") || domain == "liner" {
			return nil, exit, "invalid target"
		}
		numeric := true
		for label := range strings.SplitSeq(domain, ".") {
			if !validNetLabel(label) {
				return nil, exit, "invalid target"
			}
			if strings.Trim(label, "0123456789") != "" {
				numeric = false
			}
		}
		if numeric {
			return nil, exit, "invalid address"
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
	for _, allow := range src.allowNames {
		if group, ok := strings.CutPrefix(allow, "@"); ok {
			if group == "own" {
				group = src.group
			}
			if group != dst.group {
				continue
			}
		} else if allow != "*" && allow != dst.name {
			continue
		}
		var r *netRegistration
		if exit.device != "" {
			r, _ = s.exits.Load(dst.name)
		} else {
			r, _ = s.services.Load(key)
		}
		if r == nil || r.name != dst.name || r.generation.Load() != dst.generation {
			return nil, exit, "offline"
		}
		return r, exit, ""
	}
	return nil, exit, "outside allow_names"
}

func (h *NetForwardHandler) ServeHTTP(rw http.ResponseWriter, req *http.Request) {
	ri := req.Context().Value(HTTPRequestInfoContextKey).(*HTTPRequestInfo)
	ip := ri.RemoteAddr.Addr()
	var reason, username string
	var exit netExitTarget
	var receive, transmit int64
	defer func() {
		if reason != "" {
			log.Warn().Xid("trace_id", ri.TraceID).NetIPAddrPort("server_addr", ri.ServerAddr).
				NetIPAddr("remote_ip", ip).Str("username", username).Str("http_host", req.Host).
				Str("reason", reason).Msg("net forward failed")
		}
		if h.Config.Forward.Log {
			event := h.DataLogger.Log().Str("logger", "forward").Xid("trace_id", ri.TraceID).
				NetIPAddrPort("server_addr", ri.ServerAddr).Str("server_name", ri.TLSServerName).
				NetIPAddr("remote_ip", ip).Str("username", username).
				Str("http_proto", req.Proto).Str("http_method", req.Method).Str("http_host", req.Host).
				Int64("receive_bytes", receive).Int64("transmit_bytes", transmit).Str("reason", reason)
			if exit.device != "" {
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
		rw.WriteHeader(http.StatusNotFound)
		return
	}
	var conn net.Conn
	var err error
	if r.exit {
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
