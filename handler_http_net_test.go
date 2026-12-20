package main

import (
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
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
          tiny_auth: auth.example.com
          admin_table: admins.csv
          device_table: devices.csv
          default_allow: '@own|@home'
          subnet: 240.128.0.0/16
          reserved: {desk: 240.128.0.10}
          groups:
            home: {subnet: 240.1.0.0/24, reserved: {nas: 240.1.0.10}}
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
	if c.TinyAuth != "auth.example.com" || c.DefaultAllow == nil || *c.DefaultAllow != "@own|@home" ||
		c.DeviceTable != "devices.csv" || c.AdminTable != "admins.csv" ||
		c.Reserved["desk"] != "240.128.0.10" || c.Groups["home"].Reserved["nas"] != "240.1.0.10" {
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
		strings.TrimSpace(testDeviceHeader) + ",routes",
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
