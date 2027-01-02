package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/mileusna/useragent"
	"github.com/phuslu/log"
	"github.com/puzpuzpuz/xsync/v4"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

func newNetConfig(t *testing.T) *Config {
	t.Helper()
	dir := t.TempDir()
	var config Config
	err := json.Unmarshal([]byte(`{"https":[{
		"listen":[":443"],"server_name":["net.example.com"],
		"forward":{"log":true},"tunnel":{"enabled":true},
		"web":[{"location":"/console/","console":{
			"enabled":true,"subnet":"240.128.0.0/16",
			"reserved":{"desk":"240.128.0.10"},
			"groups":{"home":{"subnet":"240.1.0.0/24","reserved":{"nas":"240.1.0.10"}}}
		}}]
	}]}`), &config)
	if err != nil {
		t.Fatal(err)
	}
	c := config.Https[0].Web[0].Console
	c.DeviceTable = filepath.Join(dir, "devices.csv")
	c.AdminTable = filepath.Join(dir, "admins.csv")
	return &config
}

func writeNetFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestCheckNetConfig(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	writeNetFile(t, "server.yaml", `
https:
  - listen: [':443']
    server_name: ['other.example.com', '*.elsewhere.com']
    forward: {policy: verify_auth}
    web:
      - location: /
        console: {enabled: false}
        index: {root: www}
http:
  - listen: ['127.0.0.1:80', '240.3.0.1:80']
`)
	if err := os.Mkdir("server.d", 0700); err != nil {
		t.Fatal(err)
	}
	writeNetFile(t, "server.d/net.yaml", `
https:
  - listen: [':443']
    server_name: ['net.example.com']
    forward: {log: true}
    tunnel: {enabled: true}
    web:
      - location: /console/
        console:
          enabled: true
          direct: true
          tiny_auth: auth.example.com
          admin_table: admins.csv
          device_table: devices.csv
          default_allow: '@own|@home'
          subnet: 240.128.0.0/16
          reserved: {desk: 240.128.0.10}
          groups:
            home: {subnet: 240.1.0.0/24, expose: true, reserved: {nas: 240.1.0.10}}
`)
	config, err := NewConfig("server.yaml")
	if err != nil {
		t.Fatal(err)
	}
	before, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckNet(config); err != nil {
		t.Fatal(err)
	}
	after, err := json.Marshal(config)
	if err != nil || string(before) != string(after) {
		t.Fatal("CheckNet modified config")
	}
	c := config.Https[1].Web[0].Console
	if c.Direct == nil || !*c.Direct || c.TinyAuth != "auth.example.com" || c.DefaultAllow == nil || *c.DefaultAllow != "@own|@home" ||
		c.DeviceTable != "devices.csv" || c.AdminTable != "admins.csv" ||
		c.Reserved["desk"] != "240.128.0.10" || !c.Groups["home"].Expose || c.Groups["home"].Reserved["nas"] != "240.1.0.10" {
		t.Fatal("console fields lost in overlay")
	}
	for _, path := range []string{c.DeviceTable, c.AdminTable} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("unexpected stat result for %s: %v", path, err)
		}
	}
	config.Https = config.Https[:1]
	if err := CheckNet(config); err != nil {
		t.Fatal(err)
	}
}

func TestNetDirectConfigOverlay(t *testing.T) {
	t.Chdir(t.TempDir())
	writeNetFile(t, "server.yaml", "https: [{server_name: [other.example.com]}]\n")
	if err := os.Mkdir("server.d", 0700); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		field string
		want  bool
	}{{"", true}, {", direct: true", true}, {", direct: false", false}} {
		writeNetFile(t, "server.d/net.yaml", "https: [{web: [{console: {enabled: true"+tc.field+"}}]}]\n")
		cfg, err := NewConfig("server.yaml")
		if err != nil {
			t.Fatal(err)
		}
		c := cfg.Https[1].Web[0].Console
		if (c.Direct == nil) != (tc.field == "") || c.directEnabled() != tc.want {
			t.Fatalf("overlay %q: direct omitted=%t, enabled=%t", tc.field, c.Direct == nil, c.directEnabled())
		}
	}
}

func TestCheckNetServer(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*HTTPConfig)
	}{
		{"no name", func(s *HTTPConfig) { s.ServerName = nil }},
		{"multiple names", func(s *HTTPConfig) { s.ServerName = append(s.ServerName, "alt.example.com") }},
		{"no tunnel", func(s *HTTPConfig) { s.Tunnel.Enabled = false }},
		{"forward policy", func(s *HTTPConfig) { s.Forward.Policy = "verify_auth" }},
		{"forward auth", func(s *HTTPConfig) { s.Forward.AuthTable = "secret" }},
		{"forward dialer", func(s *HTTPConfig) { s.Forward.Dialer = "local" }},
		{"forward log interval", func(s *HTTPConfig) { s.Forward.LogInterval = 1 }},
		{"tunnel log", func(s *HTTPConfig) { s.Tunnel.Log = true }},
		{"tunnel auth", func(s *HTTPConfig) { s.Tunnel.AuthTable = "secret" }},
		{"tunnel listens", func(s *HTTPConfig) { s.Tunnel.AllowListens = []string{"240.0.0.0/8"} }},
		{"location", func(s *HTTPConfig) { s.Web[0].Location = "/console" }},
		{"extra web", func(s *HTTPConfig) { w := s.Web[0]; w.Console = nil; s.Web = append(s.Web, w) }},
		{"console at web[1]", func(s *HTTPConfig) { s.Web = append(s.Web, s.Web[0]); s.Web[0].Console = nil }},
		{"duplicate console", func(s *HTTPConfig) { s.Web = append(s.Web, s.Web[0]) }},
		{"proxy", func(s *HTTPConfig) { s.Web[0].Proxy.Pass = "secret" }},
		{"index", func(s *HTTPConfig) { s.Web[0].Index.Root = "www" }},
		{"dav", func(s *HTTPConfig) { s.Web[0].Dav.Enabled = true }},
		{"doh", func(s *HTTPConfig) { s.Web[0].Doh.Policy = "test" }},
		{"cgi", func(s *HTTPConfig) { s.Web[0].Cgi.Env = map[string]string{"key": "secret"} }},
		{"shell", func(s *HTTPConfig) { s.Web[0].Shell.Command = "secret" }},
		{"logtail", func(s *HTTPConfig) { s.Web[0].Logtail.Enabled = true }},
		{"disabled with fields", func(s *HTTPConfig) { s.Web[0].Console.Enabled = false }},
		{"disabled explicit empty allow", func(s *HTTPConfig) { s.Web[0].Console = &HTTPConsoleConfig{DefaultAllow: new(string)} }},
		{"disabled with direct true", func(s *HTTPConfig) { s.Web[0].Console = &HTTPConsoleConfig{Direct: new(true)} }},
		{"disabled with direct false", func(s *HTTPConfig) { s.Web[0].Console = &HTTPConsoleConfig{Direct: new(false)} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := newNetConfig(t)
			tc.change(&config.Https[0])
			if err := CheckNet(config); err == nil || strings.Contains(err.Error(), "secret") {
				t.Fatalf("expected safe validation error, got %v", err)
			}
		})
	}
	config := newNetConfig(t)
	server := &config.Https[0]
	for _, name := range []string{
		"", "*", "*.example.com", "net*.com", "127.0.0.1", "::1", "[::1]", "a..b", "-net.com",
		"Net.example.com", "net.example.com.", "example.com:443", strings.Repeat("a", 64) + ".com",
	} {
		server.ServerName = []string{name}
		if CheckNet(config) == nil {
			t.Errorf("accepted server_name %q", name)
		}
	}
	server.ServerName = []string{"net.example.com"}
	config.Https = append(config.Https, HTTPConfig{})
	for _, name := range []string{"net.example.com", "NET.EXAMPLE.COM.", "*", "*.example.com", "net.*", "n*e.com"} {
		config.Https[1].ServerName = []string{"other.test", name}
		if CheckNet(config) == nil {
			t.Errorf("accepted conflict with %q", name)
		}
	}
	config.Https[1].ServerName = []string{"net.example.org", "web.*.com", "*.net.example.com"}
	if err := CheckNet(config); err != nil {
		t.Fatal(err)
	}
	config.Https[1].Web = config.Https[0].Web
	config.Https[1].Tunnel.Enabled = true
	config.Https[1].ServerName = []string{"second.example.com"}
	if CheckNet(config) == nil {
		t.Fatal("accepted two enabled blocks")
	}
	config.Http = config.Https[:1]
	config.Https = nil
	if CheckNet(config) == nil {
		t.Fatal("accepted console over http")
	}
	config.Http[0].Web[0].Console = &HTTPConsoleConfig{}
	if CheckNet(config) == nil {
		t.Fatal("accepted disabled console over http")
	}
}

func TestCheckNetGroups(t *testing.T) {
	config := newNetConfig(t)
	c := config.Https[0].Web[0].Console
	config.Http = []HTTPConfig{{Listen: []string{"240.1.0.128:80"}}}
	if CheckNet(config) == nil {
		t.Fatal("missed http listener")
	}
	config.Http[0].Listen = []string{"240.128.255.255:65535"}
	if CheckNet(config) == nil {
		t.Fatal("missed listener at subnet boundary")
	}
	config.Http = nil
	config.Ssh = []SshConfig{{Listen: []string{"240.1.0.1:22"}}}
	if CheckNet(config) == nil {
		t.Fatal("missed ssh listener")
	}
	config.Ssh = nil

	home := c.Groups["home"]
	c.Groups["home"] = HTTPConsoleGroup{Subnet: "240.1.0.5/24", Reserved: home.Reserved}
	if CheckNet(config) == nil {
		t.Fatal("accepted subnet with host bits set")
	}
	c.Groups["home"] = home

	for _, s := range []string{"", "bad", "2001:db8::/64", "241.0.0.0/16", "240.0.0.0/7", "240.2.0.0/31", "240.2.0.0/32", "240.128.1.0/24", "240.1.0.0/16", "240.1.0.0/24"} {
		c.Groups["other"] = HTTPConsoleGroup{Subnet: s}
		if CheckNet(config) == nil {
			t.Errorf("accepted subnet %q", s)
		}
	}
	delete(c.Groups, "other")
	for _, name := range []string{"default", "own", "UPPER", "home.work", "bad-", ""} {
		c.Groups[name] = HTTPConsoleGroup{Subnet: "240.2.0.0/16"}
		if CheckNet(config) == nil {
			t.Errorf("accepted group %q", name)
		}
		delete(c.Groups, name)
	}
	for _, name := range []string{"none", "exit", "relay", "bad_name"} {
		c.Reserved[name] = "240.128.0.11"
		if CheckNet(config) == nil {
			t.Errorf("accepted reservation for %q", name)
		}
		delete(c.Reserved, name)
	}
	for _, addr := range []string{"bad", "::1", "240.128.0.10", "240.1.0.10", "240.128.0.0", "240.128.255.255"} {
		c.Reserved["test"] = addr
		if CheckNet(config) == nil {
			t.Errorf("accepted reservation %q", addr)
		}
	}
	delete(c.Reserved, "test")
	c.Groups["home"].Reserved["other"] = "240.1.0.255"
	if CheckNet(config) == nil {
		t.Fatal("accepted reserved broadcast in group")
	}
	c.Groups["home"].Reserved["other"] = "240.1.0.254"
	c.Groups["exit"] = HTTPConsoleGroup{Subnet: "240.1.1.0/30", Reserved: map[string]string{"nas": "240.1.1.2"}}
	if err := CheckNet(config); err != nil {
		t.Fatal(err)
	}
	c.Groups = nil
	c.Reserved = nil
	c.Subnet = ""
	if CheckNet(config) == nil {
		t.Fatal("accepted missing default subnet")
	}
	c.Subnet = "240.0.0.0/8"
	if err := CheckNet(config); err != nil {
		t.Fatal(err)
	}
}

const (
	testDeviceHeader = "username,password,group,address,allow_tunnel,allow_proxy,ports,allow_names\n"
	testAdminHeader  = "username,password,allow_console\n"
	testNetDigest    = "0xabcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
)

func TestCheckNetTables(t *testing.T) {
	config := newNetConfig(t)
	c := config.Https[0].Web[0].Console
	device, admin := c.DeviceTable, c.AdminTable
	c.DeviceTable, c.AdminTable = "", ""
	if err := CheckNet(config); err == nil || !strings.Contains(err.Error(), "device_table path") {
		t.Fatalf("empty table paths got %v", err)
	}
	c.AdminTable = admin
	for _, path := range []string{
		"", " ", "https://secret@example.com/table.csv", "a\rb", "a\nb", "a\x00b", device + "/.", device + "/..",
		filepath.Dir(device), device + "/", admin, filepath.Dir(admin) + "/./admins.csv",
	} {
		c.DeviceTable = path
		if err := CheckNet(config); err == nil || strings.Contains(err.Error(), "secret") {
			t.Errorf("invalid path got %v", err)
		}
	}
	c.DeviceTable = device
	c.AdminTable = filepath.Join(filepath.Dir(device), "DEVICES.csv")
	wantConflict := runtime.GOOS == "windows" || runtime.GOOS == "darwin"
	if err := CheckNet(config); (err != nil) != wantConflict {
		t.Fatalf("table paths differing only in case got %v", err)
	}
	c.AdminTable = ""
	if CheckNet(config) == nil {
		t.Fatal("missing admin_table")
	}
	c.AdminTable = admin
	writeNetFile(t, device, testDeviceHeader)
	if err := CheckNet(config); err != nil {
		t.Fatal(err)
	}
	writeNetFile(t, admin, testAdminHeader)
	if err := CheckNet(config); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{device, admin} {
		link := p + ".link"
		if err := os.Symlink(p, link); err != nil {
			t.Fatal(err)
		}
		if p == device {
			c.DeviceTable = link
		} else {
			c.AdminTable = link
		}
		if err := CheckNet(config); err == nil || !strings.Contains(err.Error(), "regular file") {
			t.Errorf("symlink got %v", err)
		}
		c.DeviceTable, c.AdminTable = device, admin
	}
	c.AdminTable = admin + ".hardlink"
	if err := os.Link(device, c.AdminTable); err != nil {
		t.Fatal(err)
	}
	if err := CheckNet(config); err == nil || !strings.Contains(err.Error(), "different files") {
		t.Errorf("hard link got %v", err)
	}
	c.AdminTable = admin
	writeNetFile(t, admin, "")
	if CheckNet(config) == nil {
		t.Fatal("accepted empty admin file")
	}
	writeNetFile(t, admin, testAdminHeader)
	writeNetFile(t, device, "")
	if CheckNet(config) == nil {
		t.Fatal("accepted empty device file")
	}
}

func TestNetWindowsTablePaths(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows file names")
	}
	if !validNetTablePath(`C:\net\devices.csv`) {
		t.Fatal("rejected local drive path")
	}
	for _, path := range []string{`\\host\share\devices.csv`, "//host/share/devices.csv", "net:443", "a|b", "a*b", "a?b", "a\tb"} {
		if validNetTablePath(path) {
			t.Errorf("accepted invalid Windows path %q", path)
		}
	}
}

func TestCheckNetUnixTablePaths(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix file names")
	}
	config := newNetConfig(t)
	c := config.Https[0].Web[0].Console
	dir := filepath.Join(t.TempDir(), "net:443")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	c.DeviceTable = filepath.Join(dir, "devices.csv")
	c.AdminTable = "/" + filepath.Join(dir, "admins|backup.csv")
	writeNetFile(t, c.DeviceTable, testDeviceHeader)
	writeNetFile(t, c.AdminTable, testAdminHeader)
	if err := CheckNet(config); err != nil {
		t.Fatal(err)
	}
}

func TestNetSnapshot(t *testing.T) {
	config := newNetConfig(t)
	c := config.Https[0].Web[0].Console
	groups, err := parseNetGroups(config, c)
	if err != nil {
		t.Fatal(err)
	}
	s, err := parseNetDevices(strings.NewReader(testDeviceHeader), groups)
	if err != nil || len(s.byName) != 0 || len(s.byAddr) != 0 {
		t.Fatal("expected empty device snapshot", err)
	}
	data := "password,username,group,address,allow_tunnel,allow_proxy,ports,allow_names\r\n" +
		testNetDigest + ",nas,home,240.1.0.10,1,1,1|22|65535,@own|@default|desk\r\n" +
		testNetDigest + ",desk,default,240.128.0.10,0,1,,*\r\n" +
		testNetDigest + ",a-1,home,240.1.0.2,1,0,,\r\n"
	writeNetFile(t, c.DeviceTable, data)
	if err := CheckNet(config); err != nil {
		t.Fatal(err)
	}
	s, err = parseNetDevices(strings.NewReader(data), groups)
	if err != nil {
		t.Fatal(err)
	}
	addr := netip.MustParseAddr("240.1.0.10")
	d := s.byAddr[addr]
	if len(s.byName) != 3 || len(s.byAddr) != 3 || s.byName["nas"] != addr || d == nil || d.address != addr ||
		d.name != "nas" || d.group != "home" || !d.allowTunnel || !d.allowProxy || d.password[0] != 0xab ||
		!slices.Equal(d.ports, []uint16{1, 22, 65535}) || !slices.Equal(d.allowNames, []string{"@own", "@default", "desk"}) {
		t.Fatal("incorrect device snapshot")
	}
	if d := s.byAddr[s.byName["a-1"]]; d == nil || !d.allowTunnel || d.allowProxy || len(d.ports) != 0 || len(d.allowNames) != 0 {
		t.Fatal("service with empty ports and access list")
	}
	writeNetFile(t, c.DeviceTable, testDeviceHeader+"nas,"+testNetDigest+",default,240.128.0.3,1,0,22,\n")
	if err := CheckNet(config); err != nil {
		t.Fatalf("reservation after group change: %v", err)
	}
}

func TestCheckNetDevices(t *testing.T) {
	config := newNetConfig(t)
	c := config.Https[0].Web[0].Console
	check := func(t *testing.T, data string, valid bool) {
		t.Helper()
		writeNetFile(t, c.DeviceTable, data)
		err := CheckNet(config)
		if (err == nil) != valid {
			t.Fatalf("want valid=%v, got %v", valid, err)
		}
		if err != nil && (strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), testNetDigest)) {
			t.Fatal("sensitive device data in error")
		}
	}
	for _, s := range []string{
		strings.TrimSuffix(testDeviceHeader, ",allow_names\n"),
		strings.TrimSpace(testDeviceHeader) + ",unknown",
		strings.TrimSpace(testDeviceHeader) + ",username",
		strings.Replace(testDeviceHeader, "ports", "address", 1),
		testDeviceHeader + "pc," + testNetDigest,
		testDeviceHeader + "pc,\"secret",
	} {
		check(t, s, false)
	}

	row := []string{"pc", testNetDigest, "home", "240.1.0.1", "1", "1", "22|80", "@own"}
	base := testDeviceHeader + strings.Join(row, ",") + "\n"
	check(t, base, true)
	check(t, base+"pc,"+testNetDigest+",home,240.1.0.2,1,0,,", false)
	check(t, base+"pc2,"+testNetDigest+",home,240.1.0.1,1,0,,", false)
	var ports []string
	for i := 1; i <= 32; i++ {
		ports = append(ports, strconv.Itoa(i))
	}
	maxPorts := strings.Join(ports, "|")
	columns := strings.Split(strings.TrimSpace(testDeviceHeader), ",")
	for i, values := range [][]string{
		{"", "none", "exit", "relay", "-pc", "pc-", "P", "a.b", "a_b", "é", strings.Repeat("a", 64)},
		{"secret", testNetDigest[2:], testNetDigest[:65], testNetDigest + "0", "0X" + testNetDigest[2:], testNetDigest[:65] + "g"},
		{"", "other", "own"},
		{"bad", "::1", "::ffff:240.1.0.1", "240.128.0.1", "240.1.0.0", "240.1.0.255", "240.1.0.10"},
		{"", "-1", "true", "2"},
		{"", "-1", "true", "2"},
		{"0", "022", "022|80", "65536", "-1", "+22", "ssh", "0xff", "22|22", "22|022", "80|22", "22||80", "|22", "22|", maxPorts + "|33"},
		{"@", "@a.b", "@@home", "@HOME", "none", "relay", "exit", "pc.liner", "a b", "*|pc", "pc|*", "*|*", "pc||nas", "|pc", "pc|", "\"pc,nas\""},
	} {
		for j, value := range values {
			fields := slices.Clone(row)
			fields[i] = value
			t.Run(columns[i]+"/"+strconv.Itoa(j), func(t *testing.T) {
				check(t, testDeviceHeader+strings.Join(fields, ","), false)
			})
		}
	}
	check(t, strings.Replace(base, ",1,1,", ",0,0,", 1), false)
	check(t, strings.Replace(base, "pc,", "nas,", 1), false)
	check(t, strings.Replace(base, "22|80", maxPorts, 1), true)
	check(t, strings.Replace(base, "pc,", strings.Repeat("a", 63)+",", 1), true)
	for _, allow := range []string{"", "*", "@home", "@own", "nas", "@default|nas|@own"} {
		c.DefaultAllow = &allow
		check(t, strings.Replace(base, "@own", allow, 1), true)
	}
	c.DefaultAllow = new("*|nas")
	check(t, base, false)
}

func TestCheckNetAdmins(t *testing.T) {
	config := newNetConfig(t)
	c := config.Https[0].Web[0].Console
	other := "0x" + strings.Repeat("B", 64)
	base := testAdminHeader + "alice," + testNetDigest + ",1\n"
	for _, data := range []string{
		"password,username,allow_console",
		"username,password",
		"username,password,allow_console,secret",
		testAdminHeader + "alice," + testNetDigest,
		testAdminHeader + "alice,\"secret",
		testAdminHeader + "Alice," + testNetDigest + ",1",
		testAdminHeader + "alice,secret,1",
		testAdminHeader + "alice," + testNetDigest + ",true",
		base + "alice," + other + ",0",
		base + "bob," + testNetDigest + ",0",
		base + "bob,0x" + strings.ToUpper(testNetDigest[2:]) + ",1",
	} {
		writeNetFile(t, c.AdminTable, data)
		err := CheckNet(config)
		if err == nil {
			t.Fatal("accepted invalid admin table")
		}
		if strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), testNetDigest) {
			t.Fatal("sensitive admin data in error")
		}
	}
	admins, err := parseNetAdmins(strings.NewReader(testAdminHeader))
	if err != nil || len(admins) != 0 {
		t.Fatal("expected empty admin table", err)
	}
	data := base + "exit," + other + ",0\n"
	writeNetFile(t, c.AdminTable, data)
	if err := CheckNet(config); err != nil {
		t.Fatal(err)
	}
	admins, err = parseNetAdmins(strings.NewReader(data))
	if err != nil || len(admins) != 2 || !admins["alice"].allowConsole || admins["exit"].allowConsole || admins["exit"].password[0] != 0xbb {
		t.Fatal("incorrect admin records", err)
	}
}

func TestNormalizeNetName(t *testing.T) {
	for input, want := range map[string]string{
		"nas.liner:22":     "nas.liner:22",
		"NaS.LINER.:00022": "nas.liner:22",
		"a-1.liner.:1":     "a-1.liner:1",
		"9.liner:065535":   "9.liner:65535",
	} {
		if got, ok := normalizeNetName(input); !ok || got != want {
			t.Errorf("%q got %q, %v", input, got, ok)
		}
	}
	for _, s := range []string{
		"", "nas", "nas:22", "nas.liner", "nas.liner:", "nas.liner:0", "nas.liner:65536", "nas.liner:+22",
		"nas.liner:http", "nas.liner:22:80", "nas.liner..:1", "a.b.liner:22", ".liner:22", "240.1.0.10:22",
		"[nas.liner]:22", "-bad.liner:22", "K.liner:22", "NONE.liner:1", "exit.liner:22", "relay.liner:80",
	} {
		if _, ok := normalizeNetName(s); ok {
			t.Errorf("accepted %q", s)
		}
	}
	if n := testing.AllocsPerRun(1000, func() {
		if got, ok := normalizeNetName("nas.liner:22"); !ok || got != "nas.liner:22" {
			t.Fatal("invalid canonical result")
		}
	}); n != 0 {
		t.Errorf("canonical name: %v allocations", n)
	}
}

const netTestToken = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

func netTestRows() string {
	digest := fmt.Sprintf("0x%x", sha256.Sum256([]byte(netTestToken)))
	return testDeviceHeader +
		"nas," + digest + ",home,240.1.0.10,1,1,1|2|3|4|5|22,@own\n" +
		"desk," + digest + ",default,240.128.0.10,0,1,,*\n" +
		"box," + digest + ",home,240.1.0.11,1,0,22,\n"
}

func netTestState(t *testing.T) *netState {
	t.Helper()
	cfg := newNetConfig(t)
	writeNetFile(t, cfg.Https[0].Web[0].Console.DeviceTable, netTestRows())
	s, _, err := LoadNet(cfg, netTestDialers())
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func netTestPublish(t *testing.T, s *netState, rows string) *netSnapshot {
	t.Helper()
	next, err := parseNetDevices(strings.NewReader(rows), s.groups)
	if err != nil {
		t.Fatal(err)
	}
	s.publish(next, s.deviceFile)
	return next
}

func netTestOnline(t *testing.T, s *netState, d *netDevice, port uint16) *netRegistration {
	t.Helper()
	r, status := s.reserve(d, port, netip.Addr{}, nil)
	if status != 0 {
		t.Fatalf("reserve: %d", status)
	}
	r.open = func(context.Context) (net.Conn, error) { return nil, net.ErrClosed }
	r.close = func() error { return nil }
	if !s.finishHandshake(r, true) {
		t.Fatal("publication failed")
	}
	return r
}

func netTestDialers() *MemoryDialers {
	return &MemoryDialers{Map: xsync.NewMap[string, *MemoryDialer]()}
}

func netTestExposed(t *testing.T, cfg *Config) (*netState, *MemoryDialers, *MemoryDialers) {
	t.Helper()
	c := cfg.Https[0].Web[0].Console
	home := c.Groups["home"]
	home.Expose = true
	c.Groups["home"] = home
	writeNetFile(t, c.DeviceTable, strings.Replace(netTestRows(), "5|22", "5|22|80", 1))
	raw := netTestDialers()
	s, view, err := LoadNet(cfg, raw)
	if err != nil {
		t.Fatal(err)
	}
	if view == raw || view.Map != raw.Map || view.Fallback == nil || raw.Fallback != nil {
		t.Fatal("expected a separate view sharing only the original map")
	}
	return s, raw, view
}

func TestNetExpose(t *testing.T) {
	cfg := newNetConfig(t)
	s, raw, view := netTestExposed(t, cfg)
	snap := s.snapshot.Load()
	nas := snap.byAddr[snap.byName["nas"]]
	r := netTestOnline(t, s, nas, 22)
	key := r.md.Address
	if got, ok := view.Load(key); !ok || got != r.md {
		t.Fatal("missing exposed registration")
	}
	if _, ok := raw.Load(key); ok || raw.Size() != 0 {
		t.Fatal("mesh registration occupied the legacy tunnel address")
	}
	if got, err := view.lookup("nas.liner:22"); err != nil || got != r.md {
		t.Fatal("missing exposed device by name", err)
	}
	for _, addr := range []string{"240.1.0.10:80", "240.1.0.10:022", "240.1.0.11:22"} {
		if _, ok := view.Load(addr); ok {
			t.Errorf("exposed %s without an exact online service", addr)
		}
	}
	if got, _, reason := s.target(snap, &netDevice{group: "default", allowNames: []string{"@own"}}, key); got != nil || reason != "outside allow_names" {
		t.Fatal("exposure widened mesh authorization")
	}
	legacy := &MemoryDialer{Address: key}
	raw.Store(key, legacy)
	if got, ok := view.Load(key); !ok || got != legacy {
		t.Fatal("legacy entry lost priority")
	}
	if got, _, _ := s.target(snap, nas, key); got != r {
		t.Fatal("legacy entry shadowed mesh registration")
	}
	if got, ok := raw.LoadAndDelete(key); !ok || got != legacy {
		t.Fatal("legacy cleanup lost its entry")
	}
	if got, ok := view.Load(key); !ok || got != r.md {
		t.Fatal("legacy cleanup disturbed mesh service")
	}
	r.generation.Add(1)
	if _, ok := view.Load(key); ok {
		t.Fatal("exposed stale registration")
	}

	c := cfg.Https[0].Web[0].Console
	home := c.Groups["home"]
	home.Expose = false
	c.Groups["home"] = home
	restarted, off, err := LoadNet(cfg, raw)
	if err != nil {
		t.Fatal(err)
	}
	snap = restarted.snapshot.Load()
	netTestOnline(t, restarted, snap.byAddr[nas.address], 22)
	if got, err := off.lookup("nas.liner:22"); got != nil || err == nil {
		t.Fatal("device name remained exposed after restart")
	}
	if _, ok := off.Load(key); ok || off != raw {
		t.Fatal("service remained exposed after restart")
	}
}

func TestNetExposeMove(t *testing.T) {
	s, raw, view := netTestExposed(t, newNetConfig(t))
	snap := s.snapshot.Load()
	r := netTestOnline(t, s, snap.byAddr[snap.byName["nas"]], 22)
	key := r.md.Address
	netTestPublish(t, s, strings.Replace(netTestRows(), "@own", "@default", 1))
	if got, ok := view.Load(key); !ok || got != r.md {
		t.Fatal("allow_names change hid an exposed service")
	}
	legacy := &MemoryDialer{Address: key}
	raw.Store(key, legacy)
	next := netTestPublish(t, s, strings.Replace(netTestRows(), "home,240.1.0.10", "default,240.128.0.11", 1))
	if got, ok := view.Load(key); !ok || got != legacy {
		t.Fatal("move disturbed same-key legacy tunnel")
	}
	raw.Delete(key)
	moved := netTestOnline(t, s, next.byAddr[next.byName["nas"]], 22)
	if got, err := view.lookup("nas.liner:22"); got != nil || err == nil {
		t.Fatal("device name visible after move to unexposed group")
	}
	for _, addr := range []string{key, moved.md.Address} {
		if _, ok := view.Load(addr); ok {
			t.Fatalf("service visible after move: %s", addr)
		}
	}
	if _, err := r.md.DialContext(t.Context(), "tcp", key); !errors.Is(err, net.ErrClosed) || r.streams.Load() >= 0 {
		t.Fatal("old registration still accepting streams")
	}
	if got, _, _ := s.target(next, next.byAddr[next.byName["desk"]], moved.md.Address); got != moved {
		t.Fatal("unexposed service offline within mesh")
	}
}

func TestNetExposeForward(t *testing.T) {
	s, _, view := netTestExposed(t, newNetConfig(t))
	snap := s.snapshot.Load()
	r := netTestOnline(t, s, snap.byAddr[snap.byName["nas"]], 22)
	r.open = func(context.Context) (net.Conn, error) {
		client, peer := net.Pipe()
		go func() {
			defer peer.Close()
			io.WriteString(peer, "SSH banner")
		}()
		return client, nil
	}
	h := HTTPForwardHandler{MemoryDialers: view, GeoResolver: &GeoResolver{}, LocalDialer: &LocalDialer{DnsResolver: &DnsResolver{}}}
	h.Functions = &Functions{}
	for _, policy := range []string{"proxy_pass", "bypass_auth"} {
		h.Config.Forward.Policy = fmt.Sprintf("{{%q}}", policy)
		if err := h.Load(t.Context()); err != nil {
			t.Fatal(err)
		}
		for _, target := range []string{r.md.Address, "nas.liner:22"} {
			ctx := context.WithValue(t.Context(), HTTPRequestInfoContextKey, &HTTPRequestInfo{})
			req := httptest.NewRequestWithContext(ctx, "CONNECT", target, nil)
			req.ProtoMajor = 2
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			if policy == "proxy_pass" && w.Code != 404 || policy == "bypass_auth" && (w.Code != 200 || w.Body.String() != "SSH banner") {
				t.Fatalf("%s policy %q: %d %q", target, policy, w.Code, w.Body.String())
			}
		}
	}
}

func TestNetExposeProxyRevoke(t *testing.T) {
	s, _, view := netTestExposed(t, newNetConfig(t))
	snap := s.snapshot.Load()
	r := netTestOnline(t, s, snap.byAddr[snap.byName["nas"]], 80)
	r.open = func(context.Context) (net.Conn, error) {
		client, peer := net.Pipe()
		go func() {
			defer peer.Close()
			br := bufio.NewReader(peer)
			for {
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				req.Body.Close()
				if _, err := io.WriteString(peer, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"); err != nil {
					return
				}
			}
		}()
		return client, nil
	}
	local := &LocalDialer{DnsResolver: &DnsResolver{}}
	tr := &http.Transport{DialContext: local.DialContext}
	defer tr.CloseIdleConnections()
	h := HTTPWebProxyHandler{Pass: "http://" + r.md.Address, MemoryDialers: view, Transport: tr}
	if err := h.Load(t.Context()); err != nil {
		t.Fatal(err)
	}
	get := func(want int) {
		t.Helper()
		ctx := context.WithValue(t.Context(), HTTPRequestInfoContextKey, &HTTPRequestInfo{})
		req := httptest.NewRequestWithContext(ctx, "GET", "/", nil)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != want || want == 200 && w.Body.String() != "ok" {
			t.Fatalf("proxy: %d %q", w.Code, w.Body.String())
		}
	}
	get(200)
	netTestPublish(t, s, netDeviceHeader+"\n")
	if _, ok := view.Load(r.md.Address); ok {
		t.Fatal("revoked service still visible")
	}
	if _, err := r.md.DialContext(t.Context(), "tcp", r.md.Address); !errors.Is(err, net.ErrClosed) {
		t.Fatal("cached dialer accepted a new stream")
	}
	get(200) // Existing HTTP connection drains until closed.
	tr.CloseIdleConnections()
	get(502)
}

func TestLoadNet(t *testing.T) {
	raw := netTestDialers()
	if s, view, err := LoadNet(&Config{}, raw); s != nil || view != raw || err != nil {
		t.Fatal("unexpected network")
	}
	cfg := newNetConfig(t)
	c := cfg.Https[0].Web[0].Console
	s, view, err := LoadNet(cfg, raw)
	if view != raw || raw.Fallback != nil {
		t.Fatal("unexpected exposure without opt-in")
	}
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		path, header string
		info         os.FileInfo
	}{
		{c.DeviceTable, netDeviceHeader, s.deviceFile}, {c.AdminTable, netAdminHeader, s.adminFile},
	} {
		data, err := os.ReadFile(tc.path)
		if err != nil || string(data) != tc.header+"\n" {
			t.Fatal("bad table", err)
		}
		fi, err := os.Stat(tc.path)
		if err != nil || !os.SameFile(fi, tc.info) || runtime.GOOS != "windows" && fi.Mode().Perm() != 0600 {
			t.Fatal("bad table identity or permissions", err)
		}
	}
	for _, v := range [][]string{nil, {"240.1.0.1"}, {"240.1.0.0/16"}, {"240.0.255.255-240.1.0.1"}} {
		if !netOverlaps(s.groups, v) {
			t.Errorf("missed overlap %v", v)
		}
	}
	if netOverlaps(s.groups, []string{"240.1.1.0/24", "127.0.0.1"}) {
		t.Error("unexpected overlap")
	}
	writeNetFile(t, c.DeviceTable, "")
	if _, _, err := LoadNet(cfg, raw); err == nil {
		t.Fatal("loaded corrupt table")
	}
}

func TestNetTarget(t *testing.T) {
	s := netTestState(t)
	snap := s.snapshot.Load()
	nas := snap.byAddr[snap.byName["nas"]]
	r := netTestOnline(t, s, nas, 22)
	for _, tc := range []struct {
		host, allow, group string
		ok                 bool
	}{
		{"nas.liner:22", "*", "default", true}, {"NAS.LINER.:0022", "nas", "default", true},
		{"240.1.0.10:22", "@home", "default", true}, {"240.1.0.10:22", "@own", "default", false},
		{"nas.liner:22", "@own", "home", true}, {"nas.liner:22", "@own", "default", false},
		{"nas.liner:22", "@default", "default", false}, {"nas.liner:22", "box", "home", false},
		{"nas.liner:22", "", "home", false}, {"nas.liner:23", "*", "home", false},
		{"bad.liner:22", "*", "home", false}, {"240.1.0.12:22", "*", "home", false},
		{"127.0.0.1:22", "*", "home", false}, {"nas.example:22", "*", "home", false},
		{"[::ffff:240.1.0.10]:22", "*", "home", false},
	} {
		src := &netDevice{group: tc.group, allowNames: []string{tc.allow}}
		got, _, reason := s.target(snap, src, tc.host)
		if (got == r) != tc.ok || (reason == "") != tc.ok {
			t.Errorf("%+v: %q", tc, reason)
		}
	}
	for _, host := range []string{"nas.liner:22", "240.1.0.10:22"} {
		if n := testing.AllocsPerRun(100, func() { s.target(snap, nas, host) }); n != 0 {
			t.Errorf("%s: %v allocations", host, n)
		}
	}
	r.generation.Add(1)
	if got, _, _ := s.target(snap, nas, "nas.liner:22"); got != nil {
		t.Fatal("bound stale registration")
	}
}

func netTestRequest(user string) (*http.Request, *HTTPRequestInfo) {
	u := AuthUserInfo{Username: user + ".liner", Password: netTestToken}
	ri := &HTTPRequestInfo{AuthUserInfo: u, ProxyUserInfo: u, RemoteAddr: netip.MustParseAddrPort("192.0.2.1:1234"), RealIP: netip.MustParseAddr("203.0.113.9")}
	req := httptest.NewRequestWithContext(context.WithValue(context.Background(), HTTPRequestInfoContextKey, ri), "CONNECT", "nas.liner:22", nil)
	req.TLS = &tls.ConnectionState{HandshakeComplete: true}
	return req, ri
}

func TestNetForwardResponses(t *testing.T) {
	s := netTestState(t)
	h := &NetForwardHandler{State: s}
	snap := s.snapshot.Load()
	netTestOnline(t, s, snap.byAddr[snap.byName["nas"]], 22)
	for _, tc := range []struct {
		kind string
		code int
	}{
		{"early", 425}, {"method", 400}, {"masque", 400}, {"h2", 400}, {"h3", 400}, {"password", 400}, {"role", 400},
		{"unknown", 404}, {"offline", 404}, {"open", 502},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				req, ri := netTestRequest("desk")
				switch tc.kind {
				case "early":
					req.TLS.HandshakeComplete = false
				case "method":
					req.Method = "GET"
				case "masque":
					req.URL.Path = HTTPTunnelConnectUDPPathPrefix + "nas.liner/22/"
				case "h2":
					req.ProtoMajor = 2
					req.Header.Set(":protocol", "websocket")
				case "h3":
					req.ProtoMajor = 3
					req.Proto = "connect-udp"
				case "password":
					ri.ProxyUserInfo.Password = testNetDigest
				case "role":
					ri.ProxyUserInfo.Username = "box.liner"
				case "unknown":
					req.Host = "missing.liner:22"
				case "offline":
					req.Host = "nas.liner:5"
				}
				w := httptest.NewRecorder()
				h.ServeHTTP(w, req)
				if w.Code != tc.code {
					t.Fatalf("got %d", w.Code)
				}
			})
		})
	}
	if last := snap.byAddr[snap.byName["desk"]].recent.Load(); last == nil || last.ip.String() != "192.0.2.1" {
		t.Fatal("wrong source")
	}
}

func TestNetForwardRejectNonAuthority(t *testing.T) {
	s := netTestState(t)
	h := netTestServer(s)
	snap := s.snapshot.Load()
	r := netTestOnline(t, s, snap.byAddr[snap.byName["nas"]], 22)
	r.open = func(context.Context) (net.Conn, error) {
		t.Error("non-authority CONNECT reached device")
		return nil, net.ErrClosed
	}
	for _, target := range []string{HTTPWellknownBase64PathPrefix, "http://nas.liner:22"} {
		t.Run(target, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx := context.WithValue(t.Context(), http.LocalAddrContextKey, &net.TCPAddr{Port: 443})
				req := httptest.NewRequestWithContext(ctx, "CONNECT", target, nil)
				req.Host = "nas.liner:22"
				req.TLS = &tls.ConnectionState{HandshakeComplete: true}
				req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("desk.liner:"+netTestToken)))
				w := httptest.NewRecorder()
				h.ServeHTTP(w, req)
				if w.Code != 400 {
					t.Fatalf("got %d", w.Code)
				}
				if target == HTTPWellknownBase64PathPrefix && (req.RequestURI != "" || req.URL.Path != "") {
					t.Fatal("expected empty decoded target")
				}
			})
		})
	}
}

func TestNetTunnelResponses(t *testing.T) {
	s := netTestState(t)
	h := &NetTunnelHandler{State: s}
	snap := s.snapshot.Load()
	d := snap.byAddr[snap.byName["nas"]]
	for _, host := range []string{".liner", "nas.liner"} {
		if port, code := netTunnelPort(HTTPTunnelReverseTCPPathPrefix+host+"/22/", d); port != 22 || code != 0 {
			t.Fatal(host, port, code)
		}
	}
	for _, tc := range []struct {
		user, path string
		code       int
	}{
		{"early", "", 425}, {"none", "", 401}, {"desk", ".liner/22/", 403}, {"nas", "desk.liner/22/", 403},
		{"nas", "240.1.0.10/22/", 403}, {"nas", ".liner/23/", 403}, {"nas", ".liner/22", 400},
		{"nas", ".liner/22//", 400}, {"nas", ".liner/0/", 400}, {"nas", ".liner/65536/", 400},
		{"nas", ".liner/abc/", 400}, {"nas", "/22/", 400}, {"nas", "a/.liner/22/", 400},
		{"nas", "bad prefix", 400}, {"hash", ".liner/22/", 401}, {"suffix", ".liner/22/", 401},
	} {
		req, ri := netTestRequest(tc.user)
		req.URL.Path = HTTPTunnelReverseTCPPathPrefix + tc.path
		if tc.user == "early" {
			req.TLS.HandshakeComplete = false
		}
		if tc.user == "hash" {
			ri.AuthUserInfo = AuthUserInfo{Username: "nas.liner", Password: fmt.Sprintf("0x%x", d.password)}
		}
		if tc.user == "suffix" {
			ri.AuthUserInfo.Username = "nas"
		}
		if tc.path == "bad prefix" {
			req.URL.Path = "/.liner/22/"
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != tc.code {
			t.Errorf("%+v: got %d", tc, w.Code)
		}
	}
	if last := d.recent.Load(); last == nil || last.ip.String() != "192.0.2.1" {
		t.Fatal("wrong source")
	}
}

func netTestServer(s *netState) *HTTPServerHandler {
	h := &HTTPServerHandler{
		Hostnames:      []string{"net.example.com"},
		GeoResolver:    &GeoResolver{},
		UserAgentMap:   NewCachingMap(func(key string) (useragent.UserAgent, error) { return useragent.Parse(key), nil }, 16, time.Minute),
		ForwardHandler: &NetForwardHandler{State: s},
		TunnelHandler:  &NetTunnelHandler{State: s},
		WebHandler:     netNotFound{},
	}
	h.Config.Tunnel.Enabled = true
	return h
}

func netTestWaitOnline(t *testing.T, s *netState) *netRegistration {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if r, ok := s.services.Load("240.1.0.10:22"); ok {
			return r
		}
		if time.Now().After(deadline) {
			t.Fatal("registration not published")
		}
		runtime.Gosched()
	}
}

func TestNetHTTP1Tunnel(t *testing.T) {
	s := netTestState(t)
	server := httptest.NewTLSServer(netTestServer(s))
	defer server.Close()
	addr := server.Listener.Addr().String()
	dial := func() net.Conn {
		conn, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true})
		if err != nil {
			t.Fatal(err)
		}
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		t.Cleanup(func() { conn.Close() })
		return conn
	}
	auth := func(user string) string {
		return base64.StdEncoding.EncodeToString([]byte(user + ".liner:" + netTestToken))
	}

	// The existing client discards response headers, so inspect a second port directly.
	probe := dial()
	fmt.Fprintf(probe, "GET %s.liner/1/ HTTP/1.1\r\nHost: net.example.com\r\nAuthorization: Basic %s\r\nConnection: Upgrade\r\nUpgrade: reverse\r\n\r\n", HTTPTunnelReverseTCPPathPrefix, auth("nas"))
	resp, err := http.ReadResponse(bufio.NewReader(probe), nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 101 || resp.Header.Get("x-tunnel-listen") != "240.1.0.10:1" || resp.Header.Get("x-tunnel-name") != "nas.liner:1" {
		t.Fatal("incorrect tunnel response", resp.StatusCode)
	}
	probe.Close()

	_, port, _ := net.SplitHostPort(addr)
	node := &TunnelHandler{LocalDialer: &net.Dialer{}}
	node.Config.RemoteListen = []string{".liner:22"}
	ln, err := node.h1tunnel(t.Context(), "net", "https://nas.liner:"+netTestToken+"@net.example.com:"+port+"?resolve=127.0.0.1&insecure=true")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	netTestWaitOnline(t, s)
	done := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			defer c.Close()
			b := make([]byte, 4)
			if _, err = io.ReadFull(c, b); err == nil {
				_, err = c.Write(b)
			}
		}
		done <- err
	}()
	conn := dial()
	fmt.Fprintf(conn, "CONNECT nas.liner:22 HTTP/1.1\r\nHost: nas.liner:22\r\nProxy-Authorization: Basic %s\r\nX-Forwarded-Network: udp\r\n\r\n", auth("desk"))
	br := bufio.NewReader(conn)
	resp, err = http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 200 {
		t.Fatal(resp.StatusCode)
	}
	if _, err = io.WriteString(conn, "ping"); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 4)
	if _, err = io.ReadFull(br, b); err != nil || string(b) != "ping" {
		t.Fatal("echo failed", err)
	}
	if err = <-done; err != nil {
		t.Fatal(err)
	}
}

func netTestStatus(t *testing.T, s *netState, port uint16, qconn *quic.Conn, want int) {
	t.Helper()
	req, ri := netTestRequest("nas")
	req.URL.Path = HTTPTunnelReverseTCPPathPrefix + ".liner/" + strconv.Itoa(int(port)) + "/"
	if qconn != nil {
		req.ProtoMajor = 3
		req.Header.Set("User-Agent", TunnelUserAgent)
		ri.ConnOps = &ConnOps{QuicConn: qconn}
	}
	w := httptest.NewRecorder()
	(&NetTunnelHandler{State: s}).ServeHTTP(w, req)
	if w.Code != want || want == 429 && w.Header().Get("Retry-After") != "60" {
		t.Fatalf("wanted %d got %d, retry %q", want, w.Code, w.Header().Get("Retry-After"))
	}
}

func TestNetReservations(t *testing.T) {
	s := netTestState(t)
	snap := s.snapshot.Load()
	d := snap.byAddr[snap.byName["nas"]]
	qconn := new(quic.Conn)
	r, status := s.reserve(d, 1, netip.Addr{}, qconn)
	if status != 0 {
		t.Fatal(status)
	}
	netTestStatus(t, s, 2, qconn, 409)
	s.finishHandshake(r, false)
	if len(s.quic) != 0 {
		t.Fatal("failed handshake retained QUIC connection")
	}
	r, status = s.reserve(d, 1, netip.Addr{}, qconn)
	if status != 0 || !s.finishHandshake(r, true) {
		t.Fatal("QUIC registration failed")
	}
	netTestStatus(t, s, 2, qconn, 409)
	var pending []*netRegistration
	for port := uint16(2); port <= 5; port++ {
		r, status := s.reserve(d, port, netip.Addr{}, nil)
		if status != 0 {
			t.Fatal(status)
		}
		pending = append(pending, r)
	}
	netTestStatus(t, s, 2, nil, 409)
	netTestStatus(t, s, 22, nil, 429)
	for _, r := range pending {
		s.finishHandshake(r, false)
	}
	if s.accounts["nas"].pending != 0 {
		t.Fatal("leaked handshake slots")
	}

	netTestOnline(t, s, d, 2)
	netTestOnline(t, s, d, 3)
	for range 7 {
		netTestOnline(t, s, d, 2)
	}
	p, status := s.reserve(d, 2, netip.Addr{}, nil)
	if status != 0 {
		t.Fatal(status)
	}
	netTestStatus(t, s, 3, nil, 429)
	s.finishHandshake(p, false)
	netTestOnline(t, s, d, 3)
	netTestStatus(t, s, 2, nil, 429)
	netTestOnline(t, s, d, 4)
	if a := s.accounts["nas"]; a.draining != 8 || a.replacing != 0 || len(a.online) != 4 {
		t.Fatal("wrong replacement counts")
	}
}

func TestNetPublish(t *testing.T) {
	s := netTestState(t)
	old := s.snapshot.Load()
	d := old.byAddr[old.byName["nas"]]
	_, ri := netTestRequest("nas")
	if old.authenticate(&ri.AuthUserInfo, ri.RemoteAddr.Addr()) != d {
		t.Fatal("authenticate")
	}
	r := netTestOnline(t, s, d, 22)
	other := netTestOnline(t, s, d, 2)
	p, status := s.reserve(d, 1, netip.Addr{}, nil)
	if status != 0 {
		t.Fatal(status)
	}
	next := netTestPublish(t, s, strings.Replace(netTestRows(), "@own", "@default", 1))
	updated := next.byAddr[d.address]
	if updated.generation == d.generation || r.generation.Load() != updated.generation || updated.recent.Load() != nil {
		t.Fatal("generation or auth record not updated")
	}
	if got, _ := s.services.Load(r.md.Address); got != r || r.streams.Load() != 0 || len(s.occupied) != 0 {
		t.Fatal("allow change disturbed registration")
	}
	if s.finishHandshake(p, true) || len(s.pending) != 0 {
		t.Fatal("stale handshake published")
	}
	if _, status := s.reserve(d, 1, netip.Addr{}, nil); status != 401 {
		t.Fatal("stale reservation", status)
	}
	if old.authenticate(&ri.AuthUserInfo, ri.RealIP) != d || updated.recent.Load() != nil {
		t.Fatal("late auth crossed generations")
	}

	prev := r
	r = netTestOnline(t, s, updated, 22)
	netTestPublish(t, s, strings.Replace(netTestRows(), "1|2|3|4|5|22", "22", 1))
	if s.occupied[d.address] != 2 || other.streams.Load() >= 0 || prev.streams.Load() >= 0 {
		t.Fatal("removed port or replacement not draining")
	}
	s.wait(prev, nil, nil, time.Minute)
	if got, _ := s.services.Load(r.md.Address); got != r || s.occupied[d.address] != 1 {
		t.Fatal("old cleanup removed replacement")
	}
	next = netTestPublish(t, s, strings.Replace(netTestRows(), "home,240.1.0.10", "default,240.128.0.11", 1))
	if s.occupied[d.address] != 2 || s.services.Size() != 0 {
		t.Fatal("moved device still reachable")
	}
	s.wait(other, nil, nil, time.Minute)
	s.wait(r, nil, nil, time.Minute)
	if len(s.occupied) != 0 || len(s.accounts) != 0 {
		t.Fatal("leaked address or account")
	}

	moved := next.byAddr[next.byName["nas"]]
	r = netTestOnline(t, s, moved, 22)
	p, status = s.reserve(moved, 1, netip.Addr{}, nil)
	if status != 0 {
		t.Fatal(status)
	}
	empty := netTestPublish(t, s, netDeviceHeader+"\n")
	if empty.authenticate(&ri.AuthUserInfo, ri.RealIP) != nil || s.services.Size() != 0 {
		t.Fatal("revocation failed")
	}
	s.wait(r, nil, nil, time.Minute)
	rebuilt := netTestPublish(t, s, strings.Replace(netTestRows(), "home,240.1.0.10", "default,240.128.0.11", 1))
	if rebuilt.byAddr[moved.address].generation <= moved.generation || s.finishHandshake(p, true) {
		t.Fatal("recreated account inherited handshake")
	}
}

type netTestHalf struct {
	net.Conn
	writes int
}

func (c *netTestHalf) CloseWrite() error { c.writes++; return nil }

func TestNetStreams(t *testing.T) {
	s := netTestState(t)
	snap := s.snapshot.Load()
	d := snap.byAddr[snap.byName["nas"]]
	r := netTestOnline(t, s, d, 22)
	if _, err := r.Open(t.Context()); err == nil || r.streams.Load() != 0 {
		t.Fatal("open failure leaked stream")
	}
	a, b := net.Pipe()
	half := &netTestHalf{Conn: a}
	r.open = func(context.Context) (net.Conn, error) { return half, nil }
	first, err := r.Open(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if err := first.(interface{ CloseWrite() error }).CloseWrite(); err != nil || half.writes != 1 || r.streams.Load() != 1 {
		t.Fatal("half close")
	}
	r.open = func(context.Context) (net.Conn, error) { return b, nil }
	second, err := r.Open(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := second.(interface{ CloseWrite() error }); ok {
		t.Fatal("unexpected CloseWrite")
	}
	netTestPublish(t, s, netDeviceHeader+"\n")
	if _, err := r.Open(t.Context()); !errors.Is(err, net.ErrClosed) {
		t.Fatal("open while draining")
	}
	first.Close()
	first.Close()
	select {
	case <-r.idle:
		t.Fatal("double decrement")
	default:
	}
	second.Close()
	select {
	case <-r.idle:
	default:
		t.Fatal("not drained")
	}
	s.wait(r, nil, nil, time.Minute)
}

func TestNetConcurrentSessions(t *testing.T) {
	s := netTestState(t)
	snap := s.snapshot.Load()
	d := snap.byAddr[snap.byName["nas"]]
	// Hold one pending handshake so all generations share the same counters.
	p, status := s.reserve(d, 2, netip.Addr{}, new(quic.Conn))
	if status != 0 {
		t.Fatal(status)
	}
	a := s.accounts[d.name]
	rows := netTestRows()
	updates := []string{
		strings.Replace(rows, "@own", "@default", 1),
		strings.Replace(rows, "|22,@own", ",@own", 1),
		netDeviceHeader + "\n",
		rows,
	}
	open := func(context.Context) (net.Conn, error) {
		conn, peer := net.Pipe()
		peer.Close()
		return conn, nil
	}
	disconnected := make(chan struct{})
	close(disconnected)
	for i := range 64 {
		snap := s.snapshot.Load()
		r := netTestOnline(t, s, snap.byAddr[d.address], 22)
		r.open = open
		src := snap.byAddr[d.address]
		target, _, reason := s.target(snap, src, "nas.liner:22")
		if target != r {
			t.Fatal("missing initial target", reason)
		}
		stream, err := target.Open(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Go(func() { s.wait(r, start, nil, time.Minute) })
		for j := range 3 {
			wg.Go(func() {
				<-start
				for k := range 4 {
					cur := s.snapshot.Load().byAddr[d.address]
					if cur == nil {
						continue
					}
					var qconn *quic.Conn
					if (i+j+k)%4 == 0 {
						qconn = new(quic.Conn) // Failed handshake, no live QUIC session.
					}
					next, status := s.reserve(cur, 22, netip.Addr{}, qconn)
					if status != 0 {
						if status != 401 && status != 403 && status != 409 {
							t.Errorf("unexpected reservation status %d", status)
						}
						continue
					}
					next.open = open
					next.close = func() error { return nil }
					runtime.Gosched()
					if s.finishHandshake(next, qconn == nil) {
						s.wait(next, nil, disconnected, time.Minute)
					}
				}
			})
		}
		wg.Go(func() {
			<-start
			stream.Close()
			for range 16 {
				snap := s.snapshot.Load()
				src := snap.byAddr[d.address]
				if src == nil {
					continue
				}
				target, _, _ := s.target(snap, src, "nas.liner:22")
				if target == nil {
					continue
				}
				conn, err := target.Open(t.Context())
				if err == nil {
					runtime.Gosched()
					conn.Close()
				} else if !errors.Is(err, net.ErrClosed) {
					t.Error(err)
				}
			}
		})
		close(start)
		for _, update := range updates {
			netTestPublish(t, s, update)
		}
		wg.Wait()
	}
	s.finishHandshake(p, false)
	if a.pending != 0 || a.replacing != 0 || a.draining != 0 || a.closing != 0 || a.forcing != 0 || len(a.online) != 0 ||
		len(s.occupied) != 0 || len(s.accounts) != 0 || len(s.quic) != 0 || len(s.pending) != 0 || s.draining.Len() != 0 || s.services.Size() != 0 {
		t.Fatalf("leaked session state: %+v, occupied=%v accounts=%d quic=%d pending=%d draining=%d services=%d",
			a, s.occupied, len(s.accounts), len(s.quic), len(s.pending), s.draining.Len(), s.services.Size())
	}
}

func TestNetDisconnect(t *testing.T) {
	s := netTestState(t)
	synctest.Test(t, func(t *testing.T) {
		snap := s.snapshot.Load()
		d := snap.byAddr[snap.byName["nas"]]
		disconnected, release := make(chan struct{}), make(chan struct{})
		close(disconnected)
		for i := range 8 {
			r := netTestOnline(t, s, d, 22)
			r.close = func() error { <-release; return nil }
			go s.wait(r, disconnected, nil, 10*time.Minute)
			synctest.Wait()
			a := s.accounts[d.name]
			if s.draining.Len() != 0 || a.draining != 0 || a.forcing != 0 || a.closing != i+1 ||
				s.occupied[d.address] != i+1 || len(a.online) != 0 || s.services.Size() != 0 {
				t.Fatal("disconnect used a drain slot or released the address before Close")
			}
			select {
			case <-r.idle:
			default:
				t.Fatal("idle session not signaled")
			}
			if _, err := r.Open(t.Context()); !errors.Is(err, net.ErrClosed) || r.streams.Load() >= 0 {
				t.Fatal("disconnected session accepted Open")
			}
		}
		// A replacement must still fit even with eight blocked Close calls.
		prev := netTestOnline(t, s, d, 22)
		cur := netTestOnline(t, s, d, 22)
		s.wait(prev, nil, nil, time.Minute)
		s.wait(cur, nil, disconnected, time.Minute)
		if s.accounts[d.name] == nil || s.occupied[d.address] != 8 {
			t.Fatal("lost closing sessions")
		}
		close(release)
		synctest.Wait()
		if len(s.occupied) != 0 || len(s.accounts) != 0 {
			t.Fatal("disconnect leaked address or account")
		}
	})
}

func TestNetDisconnectTimeout(t *testing.T) {
	s := netTestState(t)
	synctest.Test(t, func(t *testing.T) {
		snap := s.snapshot.Load()
		d := snap.byAddr[snap.byName["nas"]]
		r := netTestOnline(t, s, d, 22)
		a := s.accounts[d.name]
		conn, peer := net.Pipe()
		defer peer.Close()
		r.open = func(context.Context) (net.Conn, error) { return conn, nil }
		stream, err := r.Open(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		defer stream.Close()
		peerDone, release := make(chan struct{}), make(chan struct{})
		close(peerDone)
		start := time.Now()
		var started, interrupted time.Time
		r.close = func() error { started = time.Now(); <-release; return nil }
		r.interrupt = func() { interrupted = time.Now() }
		go s.wait(r, nil, peerDone, 10*time.Minute)
		time.Sleep(10 * time.Minute)
		synctest.Wait()
		if !started.Equal(start) || interrupted.Sub(start) != 10*time.Minute {
			t.Fatal("expected immediate Close and interrupt after ten minutes")
		}
		if a.draining != 0 || a.forcing != 1 || a.closing != 0 || r.forcedStreams != 1 || s.occupied[d.address] != 1 {
			t.Fatal("blocked Close not forced or address released early")
		}
		close(release)
		synctest.Wait()
		if a.forcing != 0 || len(s.occupied) != 0 || len(s.accounts) != 0 {
			t.Fatal("forced disconnect leaked state")
		}
	})
}

func TestNetDrainLimit(t *testing.T) {
	s := netTestState(t)
	var rows strings.Builder
	rows.WriteString(testDeviceHeader)
	for i := range 1025 {
		fmt.Fprintf(&rows, "node%d,%s,default,240.128.%d.%d,1,0,22,\n", i, testNetDigest, 1+i/256, i%256)
	}
	snap := netTestPublish(t, s, rows.String())
	var regs []*netRegistration
	for _, d := range snap.byAddr {
		if len(regs) == 1024 {
			disconnected := make(chan struct{})
			close(disconnected)
			s.wait(netTestOnline(t, s, d, 22), disconnected, nil, time.Minute)
			if s.draining.Len() != 1024 || s.draining.Front().Value != regs[0] || regs[0].reason != "" {
				t.Fatal("disconnect evicted the oldest draining session")
			}
		}
		r := netTestOnline(t, s, d, 22)
		s.mu.Lock()
		s.detachLocked(r, true)
		s.mu.Unlock()
		regs = append(regs, r)
	}
	first := regs[0]
	if s.draining.Len() != 1024 || s.draining.Front().Value != regs[1] || s.accounts[first.name].forcing != 1 ||
		s.occupied[first.listen.Addr()] != 1 || first.reason != "drain limit" {
		t.Fatal("oldest not forced")
	}
	s.wait(first, nil, nil, time.Minute)
	if len(s.occupied) != 1024 || s.accounts[first.name] != nil {
		t.Fatal("forced cleanup")
	}
}

func TestNetForcedClose(t *testing.T) {
	s := netTestState(t)
	rows := strings.Replace(netTestRows(), "1|2|3|4|5|22", "1|2|3|4|5|6|7|8|9|22", 1)
	snap := netTestPublish(t, s, rows)
	d := snap.byAddr[snap.byName["nas"]]
	var regs []*netRegistration
	for i := range 9 {
		regs = append(regs, netTestOnline(t, s, d, uint16(i+1)))
	}
	netTestPublish(t, s, strings.Replace(rows, "1|2|3|4|5|6|7|8|9|22", "22", 1))
	a := s.accounts[d.name]
	if a.draining != 9 || s.occupied[d.address] != 9 {
		t.Fatal("mandatory removal capped")
	}
	s.mu.Lock()
	for _, r := range regs[:7] {
		s.forceLocked(r, "drain timeout")
	}
	s.mu.Unlock()
	r := regs[7]
	interrupted, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	r.close = func() error { <-release; return nil }
	r.interrupt = func() { close(interrupted) }
	go func() { s.wait(r, nil, nil, time.Millisecond); close(done) }()
	select {
	case <-interrupted:
	case <-time.After(3 * time.Second):
		t.Fatal("blocked Close was not interrupted")
	}
	if a.forcing != 8 || a.draining != 1 || s.occupied[d.address] != 9 {
		t.Fatal("premature release")
	}
	netTestStatus(t, s, 22, nil, 429)
	close(release)
	<-done
	if a.forcing != 7 || s.occupied[d.address] != 8 {
		t.Fatal("wrong forced counts")
	}
	netTestOnline(t, s, s.snapshot.Load().byAddr[d.address], 22)
}

func TestNetPortQuota(t *testing.T) {
	s := netTestState(t)
	var ports []string
	for i := range 32 {
		ports = append(ports, strconv.Itoa(i+1))
	}
	rows := strings.Replace(netTestRows(), "1|2|3|4|5|22", strings.Join(ports, "|"), 1)
	snap := netTestPublish(t, s, rows)
	d := snap.byAddr[snap.byName["nas"]]
	for i := range 31 {
		netTestOnline(t, s, d, uint16(i+1))
	}
	p, status := s.reserve(d, 32, netip.Addr{}, nil)
	if status != 0 {
		t.Fatal(status)
	}
	snap = netTestPublish(t, s, strings.Replace(rows, "|32,", "|33,", 1))
	netTestStatus(t, s, 33, nil, 429)
	netTestOnline(t, s, snap.byAddr[d.address], 22)
	if s.finishHandshake(p, true) {
		t.Fatal("removed port published")
	}
	netTestOnline(t, s, snap.byAddr[d.address], 33)
}

func netTestHTTP3Server(t *testing.T, handler http.Handler) net.Addr {
	t.Helper()
	cert := httptest.NewTLSServer(http.NotFoundHandler())
	cert.Close()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	server := &http3.Server{
		TLSConfig: &tls.Config{Certificates: cert.TLS.Certificates},
		Handler:   handler,
		ConnContext: func(ctx context.Context, c *quic.Conn) context.Context {
			return context.WithValue(ctx, TLSClientHelloInfoContextKey, &TLSClientInfo{ConnOps: &ConnOps{QuicConn: c}})
		},
	}
	go server.Serve(pc)
	t.Cleanup(func() { server.Close() })
	return pc.LocalAddr()
}

func netTestHTTP3(t *testing.T, s *netState) (context.Context, *quic.Conn, func(string) *http.Response) {
	t.Helper()
	addr := netTestHTTP3Server(t, netTestServer(s))
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	t.Cleanup(cancel)
	qconn, err := quic.DialAddr(ctx, addr.String(), &tls.Config{NextProtos: []string{"h3"}, InsecureSkipVerify: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { qconn.CloseWithError(0, "") })
	cc := (&http3.Transport{}).NewClientConn(qconn)
	register := func(path string) *http.Response {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, "CONNECT", "https://net.example.com", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.SetBasicAuth("nas.liner", netTestToken)
		req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
		req.Header.Set("User-Agent", TunnelUserAgent)
		req.Header.Set("Location", HTTPTunnelReverseTCPPathPrefix+path+"/")
		st, err := cc.OpenRequestStream(ctx)
		if err != nil {
			t.Fatal(err)
		}
		deadline, _ := ctx.Deadline()
		st.SetDeadline(deadline)
		if err := st.SendRequestHeader(req); err != nil {
			t.Fatal(err)
		}
		st.Close()
		resp, err := st.ReadResponse()
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	return ctx, qconn, register
}

func TestNetHTTP3Tunnel(t *testing.T) {
	s := netTestState(t)
	ctx, qconn, register := netTestHTTP3(t, s)
	resp := register(".liner/22")
	defer resp.Body.Close()
	if resp.StatusCode != 200 || resp.Header.Get("x-tunnel-listen") != "240.1.0.10:22" || resp.Header.Get("x-tunnel-name") != "nas.liner:22" {
		t.Fatal("wrong H3 response", resp.StatusCode)
	}
	if resp.Header.Get("Sec-WebSocket-Accept") != "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" || resp.Header.Get("Upgrade") != "" || resp.Header.Get("Connection") != "" {
		t.Fatal("wrong H3 handshake headers")
	}
	second := register(".liner/2")
	second.Body.Close()
	if second.StatusCode != 409 {
		t.Fatal(second.StatusCode)
	}
	r := netTestWaitOnline(t, s)
	conn, err := r.Open(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	ln := &QuicTunnelListener{conn: qconn, ctx: ctx, idle: 5 * time.Second}
	peer, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	peer.Close()
	conn.Close()
	netTestPublish(t, s, netDeviceHeader+"\n")
	select {
	case <-qconn.Context().Done():
	case <-ctx.Done():
		t.Fatal("QUIC session not closed")
	}
}

type netBlockedResponse struct {
	*httptest.ResponseRecorder
	writing chan struct{}
	expired chan struct{}
}

func (w *netBlockedResponse) Write([]byte) (int, error) {
	select {
	case <-w.writing:
	default:
		close(w.writing)
	}
	<-w.expired
	return 0, os.ErrDeadlineExceeded
}
func (w *netBlockedResponse) SetWriteDeadline(d time.Time) error {
	if !d.IsZero() && d.Before(time.Now()) {
		close(w.expired)
	}
	return nil
}

func TestNetHTTP2Force(t *testing.T) {
	s := netTestState(t)
	snap := s.snapshot.Load()
	d := snap.byAddr[snap.byName["nas"]]
	req, ri := netTestRequest("nas")
	req.ProtoMajor = 2
	req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	body, pw := io.Pipe()
	defer pw.Close()
	req.Body = body
	w := &netBlockedResponse{httptest.NewRecorder(), make(chan struct{}), make(chan struct{})}
	r, status := s.reserve(d, 22, ri.RemoteAddr.Addr(), nil)
	if status != 0 {
		t.Fatal(status)
	}
	peerDone, err := (&NetTunnelHandler{State: s}).handshake(w, req, ri, r, "nas.liner:22")
	if err != nil || !s.finishHandshake(r, true) {
		t.Fatal("H2 handshake", err)
	}
	if w.Code != 200 || w.Header().Get("x-tunnel-listen") != r.md.Address || w.Header().Get("x-tunnel-name") != "nas.liner:22" {
		t.Fatal("wrong H2 response")
	}
	if w.Header().Get("Sec-WebSocket-Accept") != "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" || w.Header().Get("Upgrade") != "" || w.Header().Get("Connection") != "" {
		t.Fatal("wrong H2 handshake headers")
	}
	stream, err := r.Open(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	select {
	case <-w.writing:
	case <-time.After(3 * time.Second):
		t.Fatal("no write")
	}
	select {
	case <-w.expired:
		t.Fatal("deadline set while online")
	default:
	}
	done := make(chan struct{})
	go func() { s.wait(r, nil, peerDone, time.Millisecond); close(done) }()
	netTestPublish(t, s, netDeviceHeader+"\n")
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("failed to unblock H2")
	}
	if r.reason != "drain timeout" || r.forcedStreams != 1 || len(s.occupied) != 0 {
		t.Fatal("wrong forced state")
	}
}

func TestNetForwardLog(t *testing.T) {
	s := netTestState(t)
	req, ri := netTestRequest("desk")
	ri.TraceID = log.NewXID()
	req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("desk.liner:"+netTestToken)))
	var buf strings.Builder
	h := &NetForwardHandler{State: s, DataLogger: log.Logger{Writer: log.IOWriter{Writer: &buf}}}
	h.ServeHTTP(httptest.NewRecorder(), req)
	if buf.Len() != 0 {
		t.Fatal("logging disabled")
	}
	h.Config.Forward.Log = true
	h.ServeHTTP(httptest.NewRecorder(), req)
	var row map[string]any
	if json.Unmarshal([]byte(buf.String()), &row) != nil || row["logger"] != "forward" || row["reason"] != "offline" ||
		row["remote_ip"] != ri.RemoteAddr.Addr().String() || row["trace_id"] != ri.TraceID.String() ||
		strings.Contains(buf.String(), netTestToken) || strings.Contains(buf.String(), req.Header.Get("Proxy-Authorization")) {
		t.Fatal("incorrect forward record")
	}
}

func TestNetRecentAuth(t *testing.T) {
	s := netTestState(t)
	synctest.Test(t, func(t *testing.T) {
		snap := s.snapshot.Load()
		_, ri := netTestRequest("nas")
		d := snap.authenticate(&ri.AuthUserInfo, ri.RemoteAddr.Addr())
		last := d.recent.Load()
		ip := netip.MustParseAddr("192.0.2.2")
		snap.authenticate(&ri.AuthUserInfo, ip)
		if d.recent.Load() != last {
			t.Fatal("same-second auth overwrote source")
		}
		time.Sleep(time.Second)
		next := netTestPublish(t, s, netTestRows())
		if cur := next.authenticate(&ri.AuthUserInfo, ip); cur.generation != d.generation || cur.recent.Load().ip != ip {
			t.Fatal("unchanged account lost generation or new source")
		}
	})
}

func TestNetRevokeDuringOpen(t *testing.T) {
	s := netTestState(t)
	snap := s.snapshot.Load()
	d := snap.byAddr[snap.byName["nas"]]
	r := netTestOnline(t, s, d, 22)
	started, proceed, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	r.open = func(context.Context) (net.Conn, error) {
		close(started)
		<-proceed
		return nil, net.ErrClosed
	}
	go func() { s.wait(r, nil, nil, time.Minute); close(done) }()
	result := make(chan error, 1)
	go func() { _, err := r.Open(t.Context()); result <- err }()
	<-started
	netTestPublish(t, s, netDeviceHeader+"\n")
	select {
	case <-r.idle:
		t.Fatal("lost in-flight Open")
	default:
	}
	close(proceed)
	if !errors.Is(<-result, net.ErrClosed) {
		t.Fatal("open failed unexpectedly")
	}
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("failed Open kept session alive")
	}
	if len(s.occupied) != 0 {
		t.Fatal("address not released")
	}
}
