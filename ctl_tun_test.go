package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/goccy/go-yaml"
	"github.com/mileusna/useragent"
)

func checkCtlTun(t *testing.T, path string, declared bool, routes ...string) Config {
	t.Helper()
	data := must(os.ReadFile(path))
	line, _, _ := strings.Cut(string(data), "\n")
	if !strings.HasPrefix(line, "# liner-join: ") || strings.Contains(line, " tun=") != declared ||
		declared && !slices.Contains(strings.Fields(line), "tun=true") {
		t.Fatal("incorrect TUN declaration")
	}
	var cfg Config
	if yaml.Unmarshal(data, &cfg) != nil || cfg.Dialer["net"] == "" {
		t.Fatal("invalid configuration or missing device dialer")
	}
	if len(routes) == 0 {
		if len(cfg.Tun) != 0 {
			t.Fatal("unexpected TUN preview")
		}
		return cfg
	}
	if len(cfg.Tun) != 1 {
		t.Fatalf("got %d TUN blocks, want one", len(cfg.Tun))
	}
	tun := cfg.Tun[0]
	if tun.Enabled == nil || *tun.Enabled || !tun.Mesh || tun.Forward.Dialer != "net" || !slices.Equal(tun.Routes, routes) {
		t.Fatalf("expected disabled mesh preview via net with routes %v", routes)
	}
	return cfg
}

func TestCtlTunRoutes(t *testing.T) {
	cfg := newNetConfig(t)
	c := cfg.Https[0].Web[0].Console
	c.LAN = "10.200.0.0/16"
	home := c.Groups["home"]
	home.LAN = "10.201.0.0/24"
	c.Groups["home"] = home
	h := testConsole(t, cfg)
	srv := httptest.NewTLSServer(&HTTPServerHandler{
		Hostnames: []string{"127.0.0.1"}, WebHandler: h, GeoResolver: &GeoResolver{},
		UserAgentMap: &CachingMap[string, useragent.UserAgent]{maps: [2]map[string]useragent.UserAgent{{"Go-http-client/1.1": {}}}},
	})
	defer srv.Close()
	join := func(body string, args ...string) string {
		t.Helper()
		k := issueConsoleKey(t, h, body, 200)
		dir := t.TempDir()
		key, path := filepath.Join(dir, "join.key"), filepath.Join(dir, "mesh.yaml")
		writeNetFile(t, key, k.Key)
		runCtl(srv, 5*time.Second, append([]string{"join", srv.URL, path, "--tun", "--key-file", key}, args...)...).check(t, 0, k.Key)
		if strings.Contains(string(must(os.ReadFile(path))), k.Key) {
			t.Fatal("join key persisted in configuration")
		}
		return path
	}
	client := join(`{"name":"client","roles":["access"]}`)
	if got := checkCtlTun(t, client, true, c.LAN, home.LAN); len(got.Http) != 1 || len(got.Tunnel) != 0 {
		t.Fatal("expected access only")
	}
	exit := join(`{"name":"exitgw","roles":["service","access"],"exit_node":true}`, "--exit")
	if got := checkCtlTun(t, exit, true, c.LAN, home.LAN); len(got.Http) != 2 || len(got.Tunnel) != 1 {
		t.Fatal("expected full exit and access without a default route")
	}
	// Both gateways publish the same real prefix under different aliases.
	gw := issueConsoleKey(t, h, `{"name":"gw","roles":["service"],"routes":["192.168.1.0/24 via 10.203.0.0/24"]}`, 200)
	joinWithKey(t, h, gw.Key, keyJoinBody(`"roles":["service"],"routes":["192.168.1.0/24"]`), 200)
	path := join(`{"name":"pc","roles":["service","access"],"routes":["192.168.1.0/24 via 10.202.0.0/24"],"allow":"*"}`, "--route=192.168.1.0/24")
	const alias = "10.203.0.0/24"
	got := checkCtlTun(t, path, true, c.LAN, home.LAN, alias)
	if len(got.Tunnel) != 1 || !slices.ContainsFunc(got.Http, func(h HTTPConfig) bool {
		return h.Forward.Dialer == "net" && strings.Contains(h.Forward.Policy, "10.202.0.0/24")
	}) {
		t.Fatal("own alias must remain available to the proxy and excluded from TUN")
	}
	consoleAPI(t, h, "set", `{"name":"pc","exit":"exitgw"}`, 200)
	runCtl(srv, 0, "join", "--refresh", srv.URL, path).check(t, 0)
	checkCtlTun(t, path, true, c.LAN, home.LAN, alias, "0.0.0.0/0")
	consoleAPI(t, h, "set", `{"name":"pc","exit":"none","allow":"pc"}`, 200)
	runCtl(srv, 0, "join", "--refresh", srv.URL, path).check(t, 0)
	checkCtlTun(t, path, true, c.LAN, home.LAN)
}

func TestCtlTunRefresh(t *testing.T) {
	const id = "abcdefghijklmnopqrstuvwxyz"
	const lan = "10.200.0.0/16"
	const route = "10.1.0.0/16"
	grant := ConsoleGrant{Roles: []string{"service", "access"}, Ports: []uint16{22}}
	old := ctlRouteResult(grant, route)
	old.Groups[0].LAN = lan
	upgraded := old
	upgraded.TunRoutes = []string{route}
	empty := ctlRouteResult(grant)
	empty.AvailableRoutes, empty.TunRoutes = []string{}, []string{}
	service := ctlRouteResult(ConsoleGrant{Roles: []string{"service"}, Ports: grant.Ports})
	service.Groups[0].LAN = lan
	requests := []struct {
		action string
		result consoleJoinResult
	}{
		{"join?tun=1", consoleJoinResult{Status: "pending", ID: id, Code: "ABCDEFGH"}},
		{"join/" + id + "?tun=1", old},
		{"self?tun=1", upgraded},
		{"self", old},
		{"self?tun=1", empty},
		{"self?tun=1", service},
	}
	var calls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		i := int(calls.Add(1)) - 1
		if i >= len(requests) || r.URL.RequestURI() != "/console/api/"+requests[i].action {
			t.Errorf("unexpected request at step %d", i)
			w.WriteHeader(400)
			return
		}
		if i == 0 {
			var in consoleJoinRequest
			if r.Method != "POST" || json.NewDecoder(r.Body).Decode(&in) != nil || !slices.Equal(in.Roles, grant.Roles) {
				t.Error("expected inferred service and access roles")
			}
		} else if r.Method != "GET" {
			t.Error("expected read-only poll or refresh")
		}
		json.NewEncoder(w).Encode(consoleResult[consoleJoinResult]{requests[i].result})
	}))
	defer srv.Close()
	path := filepath.Join(t.TempDir(), "gw.yaml")
	runCtl(srv, time.Second, "join", srv.URL, path, "--tun", "--transport=wss").check(t, 2)
	runCtl(srv, time.Second, "join", srv.URL, path, "--tun", "--role=service", "--port=22").check(t, 2)
	runCtl(srv, time.Second, "join", srv.URL, path, "--tun=false", "--role=access").check(t, 2)
	run := func(args ...string) ctlOutput {
		t.Helper()
		out := runCtl(srv, 5*time.Second, append([]string{"join", srv.URL, path}, args...)...)
		out.check(t, 0)
		return out
	}
	checkOmitted := func(out ctlOutput, proxies int) string {
		t.Helper()
		cfg := checkCtlTun(t, path, true)
		msg := strings.ToLower(out.err)
		if !strings.Contains(msg, "warn") || !strings.Contains(msg, "tun") || len(cfg.Tunnel) != 1 || len(cfg.Http) != proxies {
			t.Fatal("missing TUN warning or incorrect remaining listeners")
		}
		return cfg.Dialer["net"]
	}
	dialer := checkOmitted(run("--tun", "--port=22"), 1)
	run("--refresh")
	checkCtlTun(t, path, true, lan, route)
	run("--refresh", "--tun=false")
	if got := checkCtlTun(t, path, false); got.Dialer["net"] != dialer || len(got.Http) != 1 {
		t.Fatal("disabling TUN changed device credentials or removed the proxy")
	}
	checkOmitted(run("--refresh", "--tun"), 1)
	checkOmitted(run("--refresh"), 0)
	if int(calls.Load()) != len(requests) {
		t.Fatal("expected join, poll and four read-only refreshes")
	}
}

func TestCtlTunKeepEnabled(t *testing.T) {
	help := runCtl(nil, 0, "help", "join")
	help.check(t, 0)
	if !strings.Contains(help.out, "Linux and macOS") || strings.Contains(help.out, "Linux only") {
		t.Error("missing mesh TUN platforms in join help")
	}
	const lan = "10.201.0.0/16"
	result := ctlRouteResult(ConsoleGrant{Roles: []string{"access"}})
	result.Groups[0].LAN = lan
	result.TunRoutes = []string{}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reply := result
		if r.Method == "POST" {
			reply = consoleJoinResult{Status: "pending", ID: "abcdefghijklmnopqrstuvwxyz", Code: "ABCDEFGH"}
		}
		json.NewEncoder(w).Encode(consoleResult[consoleJoinResult]{reply})
	}))
	defer srv.Close()
	path := filepath.Join(t.TempDir(), "laptop.yaml")
	checkNotice := func(out ctlOutput, enabled bool) {
		t.Helper()
		out.check(t, 0)
		if !strings.Contains(out.err, "Linux and macOS") || !strings.Contains(out.err, "No system routes or DNS settings were changed") {
			t.Error("missing mesh TUN platform or system changes notice")
		}
		switch {
		case runtime.GOOS != "linux" && runtime.GOOS != "darwin":
			if !strings.Contains(out.err, "unsupported") || strings.Contains(out.err, "stays enabled") {
				t.Error("missing unsupported platform warning")
			}
		case enabled:
			if !strings.Contains(out.err, "stays enabled (enabled: true)") || strings.Contains(out.err, "enabled: false") {
				t.Error("missing enabled TUN notice")
			}
		default:
			if !strings.Contains(out.err, "enabled: false") || !strings.Contains(out.err, "enabled: true") ||
				!strings.Contains(out.err, "root") || strings.Contains(out.err, "systemd-resolved") != (runtime.GOOS == "linux") {
				t.Error("incorrect platform prerequisites for disabled TUN")
			}
		}
	}
	checkNotice(runCtl(srv, 5*time.Second, "join", srv.URL, path, "--tun"), false)
	staged := string(must(os.ReadFile(path)))
	checkCtlTun(t, path, true, lan)
	for _, line := range []string{"  - enabled: true\n    mesh: true\n", "  - mesh: true\n"} {
		edited := strings.Replace(staged, "  - enabled: false\n    mesh: true\n", line, 1)
		if edited == staged {
			t.Fatal("generated TUN block changed")
		}
		writeNetFile(t, path, edited)
		checkNotice(runCtl(srv, 5*time.Second, "join", "--refresh", srv.URL, path), true)
		if got := string(must(os.ReadFile(path))); got != strings.Replace(staged, "enabled: false", "enabled: true", 1) {
			t.Fatal("refresh turned off an enabled TUN")
		}
	}
	// Losing the routes drops the block, so say that it must be enabled again.
	result.Groups[0].LAN = ""
	out := runCtl(srv, 5*time.Second, "join", "--refresh", srv.URL, path)
	out.check(t, 0)
	checkCtlTun(t, path, true)
	if !strings.Contains(out.err, "enabled TUN was removed") {
		t.Fatal("missing warning about the removed TUN")
	}
	result.Groups[0].LAN = lan
	checkNotice(runCtl(srv, 5*time.Second, "join", "--refresh", srv.URL, path), false)
	if string(must(os.ReadFile(path))) != staged {
		t.Fatal("restored TUN is not disabled")
	}
	// An enabled block that the declaration does not own is not adopted.
	writeNetFile(t, path, strings.Replace(strings.Replace(staged, "enabled: false", "enabled: true", 1), " tun=true", "", 1))
	runCtl(srv, 5*time.Second, "join", "--refresh", srv.URL, path, "--tun").check(t, 0)
	if string(must(os.ReadFile(path))) != staged {
		t.Fatal("adopted an undeclared enabled TUN")
	}
	// Removing the preview forgets the setting.
	runCtl(srv, 5*time.Second, "join", "--refresh", srv.URL, path, "--tun=false").check(t, 0)
	runCtl(srv, 5*time.Second, "join", "--refresh", srv.URL, path, "--tun").check(t, 0)
	if string(must(os.ReadFile(path))) != staged {
		t.Fatal("restored preview is not disabled")
	}
}

func TestCtlTunBadResponse(t *testing.T) {
	d := ctlDeclaration{roles: []string{"access"}, transport: "https", tun: true}
	const a, b = "10.1.0.0/16", "10.2.0.0/16"
	for _, tc := range []struct {
		lan    string
		routes []string
	}{
		{"8.8.0.0/16", []string{}},
		{"10.3.0.0/24", []string{}},
		{"10.3.0.1/16", []string{}},
		{a, []string{a}},
		{"", []string{"0.0.0.0/0"}},
		{"", []string{"10.3.0.0/16"}},
		{"", []string{b, a}},
		{"", []string{a, a}},
	} {
		j := ctlRouteResult(ConsoleGrant{Roles: d.roles}, a, b)
		j.Groups[0].LAN, j.TunRoutes = tc.lan, tc.routes
		if data, e := d.config("net.example.com:443", "test", j, emptyCtlSubnets); e == nil || data != "" {
			t.Errorf("accepted LAN %q and routes %v", tc.lan, tc.routes)
		}
	}
}

func TestCtlTunAddressConflict(t *testing.T) {
	const route = "198.19.0.0/24"
	grant := ConsoleGrant{Roles: []string{"access"}}
	result := ctlRouteResult(grant, route)
	result.TunRoutes = []string{route}
	var calls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reply := result
		switch calls.Add(1) {
		case 1:
			reply = consoleJoinResult{Status: "pending", ID: "abcdefghijklmnopqrstuvwxyz", Code: "ABCDEFGH"}
		case 2, 4:
		case 3:
			reply = ctlRouteResult(grant, "10.200.0.0/24")
			reply.TunRoutes = reply.AvailableRoutes
		default:
			t.Error("unexpected request")
		}
		json.NewEncoder(w).Encode(consoleResult[consoleJoinResult]{reply})
	}))
	defer srv.Close()
	path := filepath.Join(t.TempDir(), "mesh.yaml")
	check := func(out ctlOutput) {
		t.Helper()
		out.check(t, 2)
		for _, want := range []string{route, "198.18.0.0/15", "via"} {
			if !strings.Contains(out.err, want) {
				t.Errorf("missing conflict detail %s", want)
			}
		}
	}
	check(runCtl(srv, time.Second, "join", srv.URL, path, "--role=access", "--tun"))
	proxy := checkCtlTun(t, path, true)
	runCtl(srv, time.Second, "join", srv.URL, path, "--refresh").check(t, 0)
	refreshed := checkCtlTun(t, path, true, "10.200.0.0/24")
	if proxy.Dialer["net"] != refreshed.Dialer["net"] {
		t.Fatal("changed device credentials")
	}
	before := must(os.ReadFile(path))
	check(runCtl(srv, time.Second, "join", srv.URL, path, "--refresh"))
	if string(before) != string(must(os.ReadFile(path))) {
		t.Fatal("conflict overwrote working configuration")
	}
}

func TestCtlTunConflictScope(t *testing.T) {
	d := ctlDeclaration{roles: []string{"access"}, transport: "https", tun: true}
	for _, route := range []string{"198.18.0.0/15", "198.18.0.1/32", "198.16.0.0/14"} {
		j := ctlRouteResult(ConsoleGrant{Roles: d.roles}, route)
		j.TunRoutes = []string{route}
		if data, e := d.config("entry.example:443", "test", j, emptyCtlSubnets); data != "" || e == nil || e.Code != "tun_conflict" {
			t.Fatal("missed conflict", route)
		}
		j.TunRoutes = []string{}
		j.Exit = "gateway"
		cfg, _ := ctlRouteConfig(t, d, j)
		if len(cfg.Tun) != 1 || !slices.Equal(cfg.Tun[0].Routes, []string{"0.0.0.0/0"}) {
			t.Fatal("excluded or default route caused conflict")
		}
	}
}

func TestCtlTunLocalConflict(t *testing.T) {
	const lan = "10.201.0.0/16"
	const alias = "10.202.1.0/24"
	const own = "10.203.1.0/24"
	result := ctlRouteResult(ConsoleGrant{Roles: []string{"access"}}, alias, own)
	result.Groups[0].LAN = lan
	result.TunRoutes = []string{alias}
	var requests atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reply := result
		if requests.Add(1) == 1 {
			reply = consoleJoinResult{Status: "pending", ID: "abcdefghijklmnopqrstuvwxyz", Code: "ABCDEFGH"}
		}
		json.NewEncoder(w).Encode(consoleResult[consoleJoinResult]{reply})
	}))
	defer srv.Close()
	path := filepath.Join(t.TempDir(), "mesh.yaml")
	var calls int
	var local string
	snapshot := func() ([]tunMeshSubnet, error) {
		calls++
		if local == "" {
			return nil, errors.New("private snapshot detail")
		}
		return []tunMeshSubnet{{prefix: netip.MustParsePrefix("0.0.0.0/0"), name: "default"}, {prefix: netip.MustParsePrefix(local), name: "test0"}}, nil
	}
	join := func(flag string) ctlOutput {
		return runCtlWithSubnets(srv, time.Second, snapshot, "join", srv.URL, path, flag)
	}
	join("--tun").check(t, 1, "private snapshot detail")
	proxy := checkCtlTun(t, path, true)
	local = own
	join("--refresh").check(t, 0)
	refreshed := checkCtlTun(t, path, true, lan, alias)
	if proxy.Dialer["net"] != refreshed.Dialer["net"] {
		t.Fatal("changed credentials after snapshot failure")
	}
	before := must(os.ReadFile(path))
	for _, tc := range []struct{ mesh, subnet string }{{lan, "10.201.2.0/24"}, {alias, "10.202.0.0/16"}, {alias, "10.202.1.3/32"}, {alias, alias}} {
		local = tc.subnet
		out := join("--refresh")
		out.check(t, 2)
		for _, want := range []string{tc.mesh, local, "test0", "via"} {
			if !strings.Contains(out.err, want) {
				t.Errorf("missing conflict detail %s", want)
			}
		}
	}
	local = ""
	join("--refresh").check(t, 1, "private snapshot detail")
	if calls != 7 || string(before) != string(must(os.ReadFile(path))) {
		t.Fatal("expected one snapshot per preview and unchanged configuration")
	}
}

func TestCtlTunRunning(t *testing.T) {
	d := ctlDeclaration{roles: []string{"access"}, transport: "https", tun: true}
	j := ctlRouteResult(ConsoleGrant{Roles: d.roles}, "10.201.0.0/16")
	j.TunRoutes = []string{"10.201.0.0/16"}
	local := []tunMeshSubnet{
		{prefix: netip.MustParsePrefix("198.18.0.0/15"), name: "tun0", ip: tunMeshDefaultAddress},
		{prefix: netip.MustParsePrefix("10.201.0.0/16"), name: "tun0"},
		{prefix: netip.MustParsePrefix("10.201.0.9/32"), name: "eth0"},
	}
	snapshot := func() ([]tunMeshSubnet, error) { return local, nil }
	if _, e := d.config("10.201.0.9:443", "test", j, snapshot); e != nil {
		t.Fatal("own routes caused conflict", e.Code)
	}
	if _, e := d.config("10.201.0.8:443", "test", j, snapshot); e == nil || e.Code != "tun_conflict" {
		t.Fatal("missed foreign host route")
	}
}

func TestCtlTunSkipSnapshot(t *testing.T) {
	d := ctlDeclaration{roles: []string{"access"}, transport: "https", tun: true}
	j := ctlRouteResult(ConsoleGrant{Roles: d.roles, Exit: "gateway"}, "10.201.0.0/16")
	for _, routes := range [][]string{nil, {}} {
		j.TunRoutes = routes
		if _, e := d.config("entry.example:443", "test", j, func() ([]tunMeshSubnet, error) { t.Fatal("snapshot without explicit mesh routes"); return nil, nil }); e != nil {
			t.Fatal(e.Code)
		}
	}
}
