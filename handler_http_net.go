package main

import (
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"go4.org/netipx"
)

type netGroup struct {
	subnet   netip.Prefix
	reserved map[string]netip.Addr
	owners   map[netip.Addr]string
}

// The indexes and their records are read-only after parsing.
type netSnapshot struct {
	byName map[string]netip.Addr
	byAddr map[netip.Addr]*netDevice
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
	generation  uint64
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
					c.Subnet != "" || c.Reserved != nil || c.Groups != nil {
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
	add := func(name, subnet string, reserved map[string]string) error {
		p, err := netip.ParsePrefix(subnet)
		if err != nil || !IsMemoryAddress(p.Addr()) || p.Bits() < 8 || p.Bits() > 30 || p != p.Masked() {
			return fmt.Errorf("invalid subnet for group %s", name)
		}
		for other, g := range groups {
			if p.Overlaps(g.subnet) {
				return fmt.Errorf("subnets overlap for groups %s and %s", name, other)
			}
		}
		for _, addr := range listeners {
			if p.Contains(addr) {
				return fmt.Errorf("subnet for group %s overlaps MemoryListener %s", name, addr)
			}
		}

		g := netGroup{
			subnet:   p,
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
	if err := add("default", c.Subnet, c.Reserved); err != nil {
		return nil, err
	}
	for name, group := range c.Groups {
		if name == "default" || name == "own" || !validNetLabel(name) {
			return nil, errors.New("invalid console group name")
		}
		if err := add(name, group.Subnet, group.Reserved); err != nil {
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
	netDeviceHeader = "username,password,group,address,allow_tunnel,allow_proxy,ports,allow_names"
	netAdminHeader  = "username,password,allow_console"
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

func parseNetDevices(r io.Reader, groups map[string]netGroup) (*netSnapshot, error) {
	reader := csv.NewReader(r)
	header, err := reader.Read()
	if err != nil {
		return nil, errors.New("missing or invalid device header")
	}
	columns := make(map[string]int, len(header))
	for i, name := range header {
		if _, ok := columns[name]; ok {
			return nil, errors.New("duplicate device column")
		}
		columns[name] = i
	}
	required := strings.Split(netDeviceHeader, ",")
	for _, name := range required {
		if _, ok := columns[name]; !ok {
			return nil, fmt.Errorf("missing device column %s", name)
		}
	}
	if len(columns) != len(required) {
		return nil, errors.New("unknown device column")
	}

	snapshot := &netSnapshot{
		byName: make(map[string]netip.Addr),
		byAddr: make(map[netip.Addr]*netDevice),
	}
	for {
		row, err := reader.Read()
		if err == io.EOF {
			return snapshot, nil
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
		snapshot.byName[name] = addr
		snapshot.byAddr[addr] = d
	}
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
