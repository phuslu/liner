package main

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mileusna/useragent"
	"github.com/puzpuzpuz/xsync/v4"
)

type ctlOutput struct {
	exit     int
	out, err string
}

func runCtl(server *httptest.Server, timeout time.Duration, args ...string) ctlOutput {
	return runCtlWithSubnets(server, timeout, emptyCtlSubnets, args...)
}

func emptyCtlSubnets() ([]tunMeshSubnet, error) { return nil, nil }

func runCtlWithSubnets(server *httptest.Server, timeout time.Duration, snapshot func() ([]tunMeshSubnet, error), args ...string) ctlOutput {
	var stdout, stderr bytes.Buffer
	c := ctlRun{
		localSubnets: snapshot,
		stdout:       &stdout, stderr: &stderr, joinTimeout: timeout,
		pollInterval: 10 * time.Millisecond, progressInterval: time.Millisecond,
	}
	if server != nil {
		c.roots = x509.NewCertPool()
		c.roots.AddCert(server.Certificate())
	}
	exit := c.run(args)
	return ctlOutput{exit, stdout.String(), stderr.String()}
}

func (o ctlOutput) check(t *testing.T, exit int, secrets ...string) {
	t.Helper()
	for _, secret := range append(secrets, consoleAdminToken) {
		if secret == "" || strings.Contains(o.out+o.err, secret) || strings.Contains(o.out+o.err, base64.StdEncoding.EncodeToString([]byte(secret))) {
			t.Fatal("credential in ctl output or missing test secret")
		}
	}
	if o.exit != exit {
		t.Fatalf("exit %d, want %d: %s", o.exit, exit, o.err)
	}
	if exit != 0 && (!strings.Contains(o.err, "error: ") || !strings.Contains(o.err, "\nhint: ")) {
		t.Fatal("missing error or hint")
	}
}

func TestCtlHelpAndUsage(t *testing.T) {
	t.Setenv("LINER_SERVER", "http://invalid")
	t.Setenv("LINER_TOKEN_FILE", "missing")
	cases := [][]string{{"help"}, {"--help"}, {"help", "list", "devices"}, {"join", "--unknown", "--help", "extra"}, {"--help", "join"}, {"list", "--help"}}
	for _, cmd := range ctlCommands {
		cases = append(cases, append(strings.Fields(cmd.name), "--help"))
	}
	for _, args := range cases {
		o := runCtl(nil, 0, args...)
		o.check(t, 0)
		if args[0] == "approve" || args[0] == "set" {
			if !strings.Contains(o.out, "'|' or ','") || !strings.Contains(o.out, "--allow '@home,@work'") {
				t.Fatalf("%v missing allow separators or example", args)
			}
		}
		for _, want := range []string{"Purpose:", "Usage:", "Parameters:", "Global options", "Examples:", "Exit codes:"} {
			if !strings.Contains(o.out, want) {
				t.Fatalf("%v missing %q", args, want)
			}
		}
		for _, s := range []string{"--expose", "--allow *", "change approve"} {
			if strings.Contains(o.out, s) {
				t.Errorf("%v unexpected %q", args, s)
			}
		}
	}
	for _, args := range [][]string{
		{}, {"list"}, {"help", "missing"}, {"list", "missing"}, {"list", "devices", "extra"}, {"list", "pending", "--port=22"}, {"list", "groups", "--group", "x", "--group", "y"},
		{"join", "--role", "service", "https://example.com", "a.yaml", "--yes"}, {"join", "https://example.com", "a.yaml", "--role", "service"},
		{"set", "nas", "--allow", "@own", "--yes"}, {"set", "nas", "--yes=false"}, {"approve", "id", "--yes"}, {"--timeout", "bad", "list", "pending"}, {"-o", "bad", "list", "groups"},
		{"join", "https://example.com", "a.yaml", "--role", "service", "--port", strings.Repeat("22,", 32) + "80"},
		{"join", "https://example.com", "a.yml", "--role", "access"}, {"join", "https://example.com", "https://example.com/a.yaml", "--role", "access"},
		{"join", "https://example.com", "a.yaml", "--role", "access", "--port=22"},
	} {
		o := runCtl(nil, 0, args...)
		o.check(t, 2)
	}
	for _, server := range []string{"http://example.com", "https://host/path", "https://host//", "https://host?", "https://host#", "https://host?q=1", "https://host:0", "https://user:" + consoleAdminToken + "@host"} {
		runCtl(nil, 0, "join", server, filepath.Join(t.TempDir(), "a.yaml"), "--role", "access").check(t, 2)
		runCtl(nil, 0, "list", "devices", "--server", server).check(t, 2)
	}
	for _, args := range [][]string{{"deny", "id"}, {"revoke", "nas"}, {"set", "nas", "--port", ""}, {"set", "nas", "--port=22"}, {"set", "nas", "--allow", "*"}, {"set", "nas", "--relay", "*"}} {
		o := runCtl(nil, 0, args...)
		o.check(t, 2)
		if !strings.Contains(o.err, "liner ctl "+args[0]) || !strings.Contains(o.err, " --yes\n") {
			t.Fatal("missing confirmation command")
		}
		if args[len(args)-1] == "*" && !strings.Contains(o.err, "'*'") {
			t.Fatal("unquoted wildcard")
		}
	}
}

func TestCtlEndpoint(t *testing.T) {
	for _, tc := range []struct{ server, want string }{
		{"https://Net.Example.COM./", "net.example.com:443"},
		{"https://net.example.com:443", "net.example.com:443"},
		{"https://[2001:0DB8:0:0:0:0:0:1]:8443", "[2001:db8::1]:8443"},
		{"https://[2001:db8::1]:8443", "[2001:db8::1]:8443"},
		{"https://[fe80::1%25en0]", ""},
		{"https://host..", ""},
	} {
		if got := ctlEndpoint(must(url.Parse(tc.server))); got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.server, got, tc.want)
		}
	}
}

func TestCtlAdminToken(t *testing.T) {
	path := filepath.Join(t.TempDir(), "admin")
	args := []string{"admin-token", "--out", path, "alice"}
	o := runCtl(nil, 0, args...)
	token := strings.TrimSpace(string(must(os.ReadFile(path))))
	o.check(t, 0, token)
	if _, ok := netTokenDigest(token); !ok || o.out != "alice,"+consoleDigest(token)+",1\n"+path+"\n" {
		t.Fatal("bad admin file or CSV row")
	}
	if runtime.GOOS != "windows" && must(os.Stat(path)).Mode().Perm() != 0600 {
		t.Error("token file permissions")
	}
	runCtl(nil, 0, args...).check(t, 2, token)
	if strings.TrimSpace(string(must(os.ReadFile(path)))) != token {
		t.Fatal("overwrote token")
	}
}

func TestCtlHTTP(t *testing.T) {
	tokenFile := filepath.Join(t.TempDir(), "admin")
	writeNetFile(t, tokenFile, consoleAdminToken)
	t.Setenv("LINER_TOKEN_FILE", "missing")
	t.Setenv("LINER_SERVER", "http://invalid")
	for _, tc := range []struct {
		status, exit   int
		write, recover bool
	}{
		{400, 2, false, false}, {401, 5, false, false}, {403, 5, false, false}, {404, 3, false, false}, {409, 4, false, false}, {429, 6, false, false},
		{425, 1, false, false}, {425, 0, false, true}, {425, 1, true, false}, {503, 1, false, false}, {302, 1, false, false}, {200, 0, false, false},
	} {
		t.Run(fmt.Sprint(tc), func(t *testing.T) {
			var calls atomic.Int32
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				n := calls.Add(1)
				if consoleBearer(r) != consoleAdminToken {
					t.Error("missing admin authentication")
				}
				if tc.status == 302 {
					w.Header().Set("Location", "/elsewhere")
				}
				if tc.status == 200 || tc.recover && n > 1 {
					fmt.Fprintf(w, `{"items":[],"extra":%q}`, consoleAdminToken)
					return
				}
				w.WriteHeader(tc.status)
				fmt.Fprintf(w, `{"error":{"code":"bad","message":%q,"retry_after":17}}`, consoleAdminToken)
			}))
			defer srv.Close()
			args := []string{"--server", srv.URL, "--timeout=3s", "list", "devices"}
			if tc.write {
				args = []string{"revoke", "nas", "--yes", "--server", srv.URL}
			}
			args = append(args, "-o", "json", "--token-file", tokenFile)
			o := runCtl(srv, 0, args...)
			o.check(t, tc.exit)
			if !json.Valid([]byte(o.out)) {
				t.Fatal("expected one JSON value")
			}
			if tc.exit != 0 {
				var response struct{ Error ctlError }
				if json.Unmarshal([]byte(o.out), &response) != nil || response.Error.Code == "" || response.Error.Hint == "" || response.Error.Message == "" {
					t.Fatal("bad JSON error")
				}
				if tc.status == 425 && response.Error.Code != "too_early" {
					t.Fatal("bad 425 code")
				}
			}
			want := int32(1)
			if tc.status == 425 && !tc.write {
				want = 2
				if strings.Count(o.err, "retry 1/1: 425 too early") != 1 {
					t.Fatal("missing retry notice")
				}
			} else if tc.exit != 0 && strings.Count(o.err, "\n") != 2 {
				t.Fatal("unexpected stderr")
			}
			if calls.Load() != want {
				t.Fatal("unexpected request count")
			}
			if tc.status == 429 && !strings.Contains(o.err, "retry_after=17") {
				t.Fatal("missing retry_after")
			}
		})
	}
}

func TestCtlTableAndTokenFile(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if consoleBearer(r) != consoleAdminToken || r.URL.Path != "/console/api/devices" {
			t.Error("unexpected request")
		}
		io.WriteString(w, `{"items":[{"name":"nas","group":"home","address":"240.1.0.10","roles":["service","access"],"ports":[22,80],"allow":"@home|@work","online":true,"last_auth":"2026-01-01T00:00:00Z","remote_ip":"192.0.2.1","forcing":1,"relay":"db|cache","relay_port":3129}]}`)
	}))
	defer srv.Close()
	path := filepath.Join(t.TempDir(), "admin")
	args := []string{"list", "devices", "--server", srv.URL + "/", "--token-file", path}
	runCtl(srv, 0, args...).check(t, 1)
	writeNetFile(t, path, "invalid-token")
	runCtl(srv, 0, args...).check(t, 2, "invalid-token")
	writeNetFile(t, path, consoleAdminToken)
	o := runCtl(srv, 0, args...)
	o.check(t, 0)
	lines := strings.Split(strings.TrimSuffix(o.out, "\n"), "\n")
	if o.err != "" || len(lines) != 2 ||
		strings.Join(strings.Fields(lines[0]), " ") != "NAME GROUP ADDRESS ROLES PORTS ALLOW ONLINE LAST_AUTH REMOTE_IP FORCING ROUTES EXIT_NODE EXIT_PORT EXIT RELAY RELAY_PORT" ||
		strings.Join(strings.Fields(lines[1]), " ") != "nas home 240.1.0.10 service,access 22,80 @home|@work true 2026-01-01T00:00:00Z 192.0.2.1 1 false 0 db|cache 3129" {
		t.Fatal("unexpected device table")
	}
}

func TestCtlPatch(t *testing.T) {
	path := filepath.Join(t.TempDir(), "admin")
	writeNetFile(t, path, consoleAdminToken)
	t.Setenv("LINER_TOKEN_FILE", path)
	bodies := make(chan string, 1)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bodies <- string(must(io.ReadAll(r.Body)))
		io.WriteString(w, `{"result":{"status":"approved","name":"nas"}}`)
	}))
	defer srv.Close()
	t.Setenv("LINER_SERVER", srv.URL)
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"--relay", ""}, `{"name":"nas","relay":""}`},
		{[]string{"--relay", "db|cache"}, `{"name":"nas","relay":"db|cache"}`},
		{[]string{"--relay", "*", "--yes"}, `{"name":"nas","relay":"*"}`},
		{[]string{"--allow", ""}, `{"name":"nas","allow":""}`},
		{[]string{"--allow", "@home,@work"}, `{"name":"nas","allow":"@home|@work"}`},
		{[]string{"--allow", "nas|@work"}, `{"name":"nas","allow":"nas|@work"}`},
		{[]string{"--allow", "*", "--yes"}, `{"name":"nas","allow":"*"}`},
		{[]string{"--port", "", "--yes"}, `{"name":"nas","ports":[]}`},
		{[]string{"--port=22", "--yes"}, `{"name":"nas","ports":[22]}`},
		{[]string{"--address", "auto"}, `{"name":"nas","address":"auto"}`},
	} {
		o := runCtl(srv, 0, append([]string{"set", "nas"}, tc.args...)...)
		o.check(t, 0)
		if got := <-bodies; got != tc.want {
			t.Errorf("patch = %s", got)
		}
	}
	runCtl(srv, 0, "approve", "id", "--name", "nas", "--role", "access", "--allow", "@home,@work").check(t, 0)
	if got := <-bodies; got != `{"id":"id","name":"nas","roles":["access"],"allow":"@home|@work"}` {
		t.Errorf("approve = %s", got)
	}
	runCtl(srv, 0, "set", "nas", "--allow", "@home,,@work").check(t, 2)
	for _, v := range []string{"@home", "db,pc", "db||pc", "*|pc", "relay"} {
		runCtl(srv, 0, "set", "nas", "--relay", v).check(t, 2)
	}
	runCtl(nil, 0, "list", "devices").check(t, 1)
}

func TestCtlJoin(t *testing.T) {
	for _, status := range []string{"approved", "denied", "expired", "timeout"} {
		t.Run(status, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "nas.yaml")
			overlay := filepath.Join(dir, "nas.d", "manual.yaml")
			if err := os.Mkdir(filepath.Dir(overlay), 0700); err != nil {
				t.Fatal(err)
			}
			writeNetFile(t, overlay, "# manual\n")
			h := testConsole(t, nil)
			handler := &HTTPServerHandler{
				Hostnames: []string{"127.0.0.1"}, WebHandler: h, GeoResolver: &GeoResolver{},
				UserAgentMap: &CachingMap[string, useragent.UserAgent]{maps: [2]map[string]useragent.UserAgent{{"Go-http-client/1.1": {}}}},
			}
			submitted := make(chan struct{}, 1)
			polls := make(chan string, 1)
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/console/api/join" && r.Header.Get("Authorization") != "" {
					t.Error("credentials on anonymous join")
				}
				id, poll := strings.CutPrefix(r.URL.Path, "/console/api/join/")
				if poll {
					// The test clock polls faster than the console's one-second per-ID limit.
					h.limitMu.Lock()
					delete(h.pollID, id)
					h.limitMu.Unlock()
				}
				handler.ServeHTTP(w, r)
				if r.URL.Path == "/console/api/join" {
					submitted <- struct{}{}
				}
				if poll {
					select {
					case polls <- consoleBearer(r):
					default:
					}
				}
			}))
			defer srv.Close()
			tokenFile := filepath.Join(dir, "admin")
			writeNetFile(t, tokenFile, consoleAdminToken)
			t.Setenv("LINER_TOKEN_FILE", tokenFile)
			t.Setenv("LINER_SERVER", srv.URL)
			args := []string{"-o", "json", "join", srv.URL + "/", path, "--role", "service,access", "--port=22,80", "--name", "nas"}
			if status == "timeout" {
				o := runCtl(srv, time.Millisecond, args...)
				o.check(t, 8)
				if _, err := os.Stat(path); !os.IsNotExist(err) {
					t.Fatal("timeout left file")
				}
				return
			}
			done := make(chan ctlOutput, 1)
			go func() { done <- runCtl(srv, 15*time.Second, args...) }()
			select {
			case <-submitted:
			case o := <-done:
				t.Fatalf("join exited early: %d %s", o.exit, o.err)
			case <-time.After(5 * time.Second):
				t.Fatal("join never submitted")
			}
			pending := runCtl(srv, 0, "list", "pending", "-o", "json")
			pending.check(t, 0)
			var requests []consolePending
			if json.Unmarshal([]byte(pending.out), &requests) != nil || len(requests) != 1 || requests[0].Name != "nas" {
				t.Fatal("missing pending request")
			}
			j := requests[0]
			var pair string
			switch status {
			case "approved":
				select {
				case pair = <-polls:
				case <-time.After(5 * time.Second):
					t.Fatal("no pending poll")
				}
				runCtl(srv, 0, "approve", j.ID, "--role", "service,access", "--name", "nas", "--port", "22,80", "--group", "home").check(t, 0)
			case "denied":
				runCtl(srv, 0, "deny", j.ID, "--yes").check(t, 0)
			case "expired":
				h.State.writeMu.Lock()
				h.joins[j.ID].Submitted = time.Now().Add(-11 * time.Minute)
				h.State.writeMu.Unlock()
			}
			o := <-done
			select {
			case key := <-polls:
				if pair != "" && pair != key {
					t.Fatal("different pairing keys")
				}
				pair = key
			default:
				t.Fatal("no terminal poll")
			}
			if _, ok := netTokenDigest(pair); !ok {
				t.Fatal("invalid pairing key")
			}
			if !json.Valid([]byte(o.out)) || !strings.Contains(o.err, "/console/#join="+j.ID) || !strings.Contains(o.err, j.Code) || !strings.Contains(o.err, "liner ctl approve "+j.ID) {
				t.Fatal("missing join progress or invalid JSON")
			}
			if status != "approved" {
				o.check(t, 7, pair)
				if _, err := os.Stat(path); !os.IsNotExist(err) || !strings.Contains(o.out, status) {
					t.Fatal("bad terminal status or leftover file")
				}
				return
			}
			o.check(t, 0, pair)
			if !strings.Contains(o.err, " elapsed)") || !strings.Contains(o.err, "add to ~/.ssh/config:") || !strings.Contains(o.err, "browser PAC:") {
				t.Fatal("missing approval progress or access hints on stderr")
			}
			cfg, err := NewConfig(path)
			if err != nil || len(cfg.Tunnel) != 2 || len(cfg.Http) != 1 {
				t.Fatal("generated configuration failed to load")
			}
			u := must(url.Parse(cfg.Dialer["net"]))
			token, _ := u.User.Password()
			o.check(t, 0, token, pair)
			if _, ok := netTokenDigest(token); !ok || token == pair || u.User.Username() != "nas.liner" || u.Scheme != "http3" {
				t.Fatal("invalid device identity")
			}
			if runtime.GOOS != "windows" && must(os.Stat(path)).Mode().Perm() != 0600 {
				t.Fatal("device file permissions")
			}
			var summary map[string]string
			if json.Unmarshal([]byte(o.out), &summary) != nil || len(summary) != 4 || summary["name"] != "nas" || summary["group"] != "home" || summary["address"] != "240.1.0.10" || summary["file"] != path {
				t.Fatal("bad join summary")
			}
			for i, conf := range cfg.Tunnel {
				th := TunnelHandler{Config: conf, Dialers: cfg.Dialer}
				if th.Load() != nil || th.netPort != []uint16{22, 80}[i] {
					t.Fatal("invalid tunnel")
				}
			}
			funcs := &Functions{RegexpCache: xsync.NewMap[string, *regexp.Regexp]()}
			if funcs.Load() != nil {
				t.Fatal("template functions failed")
			}
			web := cfg.Http[0].Web[0]
			pac := HTTPWebIndexHandler{Location: web.Location, Headers: web.Index.Headers, Body: web.Index.Body, Functions: funcs}
			if pac.Load(t.Context()) != nil || pac.Location != "/proxy.pac" || !strings.Contains(pac.Body, `isInNet(host, "240.1.0.0", "255.255.255.0")`) {
				t.Fatal("invalid PAC template")
			}
			forward := HTTPForwardHandler{Config: cfg.Http[0], Functions: funcs}
			if err := forward.Load(t.Context()); err != nil {
				t.Fatal("invalid access policy", err)
			}
			for host, want := range map[string]string{"NAS.LINER.:22": "bypass_auth", "240.128.0.5": "bypass_auth", "240.1.0.5": "bypass_auth", "240.1.1.5": "reject", "example.com": "reject"} {
				var b bytes.Buffer
				if err := forward.policy.Execute(&b, map[string]any{"Request": &http.Request{Host: host}}); err != nil || strings.TrimSpace(b.String()) != want {
					t.Fatalf("policy for %s failed: %v", host, err)
				}
			}
			read := func() string { return string(must(os.ReadFile(path))) }
			original := read()
			exists := runCtl(srv, 0, args...)
			exists.check(t, 2, token, pair)
			if !strings.Contains(exists.err, "rename") || original != read() {
				t.Fatal("exclusive join")
			}
			for _, kind := range []string{"devices", "groups", "services"} {
				list := runCtl(srv, 0, "list", kind, "--group", "home", "-o", "json")
				list.check(t, 0, token, pair)
				if !json.Valid([]byte(list.out)) || strings.Contains(list.out, "default") {
					t.Fatal("list projection")
				}
			}
			runCtl(srv, 0, "set", "nas", "--port=22", "--yes").check(t, 0)
			writeNetFile(t, overlay, "dialer: [invalid\n")
			refresh := []string{"join", "--refresh", srv.URL, path}
			before := must(os.Stat(path))
			updated := runCtl(srv, 0, refresh...)
			updated.check(t, 0, token, pair)
			if strings.Contains(updated.err, ".ssh/config") || strings.Contains(updated.err, "browser PAC:") {
				t.Fatal("access hints on refresh")
			}
			narrowed := read()
			if os.SameFile(before, must(os.Stat(path))) || !strings.Contains(updated.err, "restart Liner") || !strings.HasPrefix(narrowed, "# liner-join: role=service,access ports=22,80 transport=http3\n") || !strings.Contains(narrowed, ".liner:22") || strings.Contains(narrowed, ".liner:80") || !strings.Contains(narrowed, token) {
				t.Fatal("refresh failed to narrow ports or preserve declaration")
			}
			runCtl(srv, 0, append(refresh, "--transport", "https")...).check(t, 0, token, pair)
			if read() != strings.ReplaceAll(narrowed, "http3", "https") {
				t.Fatal("transport changed other fields")
			}
			for _, bad := range [][]string{append(refresh, "--name=nas"), append(refresh, "--address=240.1.0.10"), {"join", "--refresh", "https://example.com", path}} {
				prior := read()
				failed := runCtl(srv, 0, bad...)
				failed.check(t, 2, token, pair)
				if read() != prior {
					t.Fatal("failed refresh changed original")
				}
			}
			_, body, _ := strings.Cut(read(), "\n")
			for _, bad := range []string{
				"# liner-join: role=service unknown=1\n" + body,
				"# liner-join: role=service transport=invalid\n" + body,
				"dialer:\n  net: " + u.String() + "/\n",
				"dialer:\n  net: " + u.String() + "?k=v\n",
				"dialer:\n  net: " + u.String() + "#fragment\n",
			} {
				writeNetFile(t, path, bad)
				runCtl(srv, 0, append(refresh, "--transport", "https")...).check(t, 2, token, pair)
				if read() != bad {
					t.Fatal("invalid configuration overwritten")
				}
			}
			writeNetFile(t, path, body)
			runCtl(srv, 0, refresh...).check(t, 0, token, pair)
			if !strings.HasPrefix(read(), "# liner-join: role=service,access ports=22 transport=https\n") || string(must(os.ReadFile(overlay))) != "dialer: [invalid\n" {
				t.Fatal("missing declaration or modified overlay")
			}
			writeNetFile(t, path, "# liner-join: role=service transport=http3\n"+body)
			runCtl(srv, 0, refresh...).check(t, 0, token, pair)
			if strings.Contains(read(), "tunnel:") || strings.Contains(read(), "http:") || !strings.Contains(read(), "http3://") {
				t.Fatal("declaration intersection or transport precedence")
			}
			runCtl(srv, 0, "revoke", "nas", "--yes").check(t, 0)
			prior := read()
			runCtl(srv, 0, refresh...).check(t, 5, token, pair)
			if read() != prior {
				t.Fatal("revoked refresh changed original")
			}
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			writeNetFile(t, overlay, "# manual\n")
			go func() {
				done <- runCtl(srv, 10*time.Second, "join", srv.URL, path, "--role", "service,access", "--port", "22,443", "--name", "nas")
			}()
			select {
			case <-submitted:
			case <-time.After(5 * time.Second):
				t.Fatal("rejoin never submitted")
			}
			pending = runCtl(srv, 0, "list", "pending", "-o", "json")
			pending.check(t, 0, token, pair)
			if json.Unmarshal([]byte(pending.out), &requests) != nil || len(requests) != 1 || requests[0].ID == j.ID {
				t.Fatal("missing new join request")
			}
			runCtl(srv, 0, "approve", requests[0].ID, "--name", "nas", "--role", "service", "--group", "home").check(t, 0)
			rejoined := <-done
			rejoined.check(t, 0, token, pair)
			if strings.Contains(rejoined.err, ".ssh/config") || strings.Contains(rejoined.err, "browser PAC:") {
				t.Fatal("access hints for service-only grant")
			}
			cfg, err = NewConfig(path)
			if err != nil || len(cfg.Tunnel) != 2 || cfg.Tunnel[1].RemoteListen[0] != ".liner:443" ||
				strings.Contains(read(), token) || !strings.Contains(rejoined.out, "240.1.0.10") {
				t.Fatal("rejoin failed to rotate identity, reclaim reserved address or publish new port")
			}
		})
	}
}

func TestCtlTemplates(t *testing.T) {
	groups := []consoleSubnet{{Name: "default", Subnet: "240.128.0.0/16"}, {Name: "home", Subnet: "240.1.0.0/16"}, {Name: "work", Subnet: "240.2.0.0/16"}}
	for _, tc := range []struct {
		name, role string
		ports      []uint16
		want       string
	}{
		{"nas", "service", []uint16{22}, ctlServiceExample},
		{"laptop", "access", nil, ctlAccessExample},
	} {
		d := ctlDeclaration{roles: []string{tc.role}, ports: tc.ports, transport: "http3"}
		j := consoleJoinResult{Status: "approved", Groups: groups, ConsoleGrant: &ConsoleGrant{Name: tc.name, Address: "240.1.0.10", Group: "home", Roles: d.roles, Ports: d.ports}}
		got, e := d.config("net.example.com:443", "<令牌>", j, emptyCtlSubnets)
		if e != nil || got != tc.want {
			t.Fatalf("%s template differs from section 4.2:\n%s", tc.role, got)
		}
	}
}

func TestCtlResponseLimits(t *testing.T) {
	file := filepath.Join(t.TempDir(), "admin")
	writeNetFile(t, file, consoleAdminToken)
	t.Setenv("LINER_TOKEN_FILE", file)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/console/api/devices":
			fmt.Fprintf(w, `{"items":[{"name":%q}]}`, consoleAdminToken)
		case "/console/api/pending":
			fmt.Fprintf(w, `{"items":[{"name":%q}]}`, base64.StdEncoding.EncodeToString([]byte(consoleAdminToken)))
		case "/console/api/groups":
			io.WriteString(w, `{"items":[]}`+strings.Repeat(" ", 4<<20))
		default:
			<-r.Context().Done()
		}
	}))
	defer srv.Close()
	for _, kind := range []string{"devices", "pending", "groups", "services"} {
		o := runCtl(srv, 0, "-o=json", "list", kind, "--server", srv.URL, "--timeout", "250ms")
		o.check(t, 1)
		if !json.Valid([]byte(o.out)) {
			t.Error("invalid JSON error")
		}
	}
}

func TestCtlRejectExpandedGrant(t *testing.T) {
	d := ctlDeclaration{roles: []string{"service"}, ports: []uint16{22}}
	for _, g := range []ConsoleGrant{
		{Name: "nas", Roles: []string{"service"}, Ports: []uint16{23}},
		{Name: "nas", Roles: []string{"access"}},
		{Name: "other", Roles: []string{"service"}, Ports: []uint16{22}},
		{Name: "none", Roles: []string{"service"}, Ports: []uint16{22}},
	} {
		if d.accepts("nas", &g) {
			t.Error("accepted invalid grant")
		}
	}
}

const ctlServiceExample = `# liner-join: role=service ports=22 transport=http3
dialer:
  net: http3://nas.liner:<令牌>@net.example.com:443
tunnel:
  - remote_listen: ['.liner:22']
    proxy_pass: '127.0.0.1:22'
    dialer: net
`

const ctlAccessExample = `# liner-join: role=access transport=http3
dialer:
  net: http3://laptop.liner:<令牌>@net.example.com:443
http:
  - listen: ['127.0.0.1:8087']
    forward:
      policy: |
        {{- $h := lower (trimSuffix "." (host .Request.Host)) -}}
        {{- if or (hasSuffix ".liner" $h) (and (regexMatch ` + "`" + `^((25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])$` + "`" + ` $h) (or (isInNet $h "240.128.0.0/16") (isInNet $h "240.1.0.0/16") (isInNet $h "240.2.0.0/16"))) -}}
        bypass_auth
        {{- else -}}
        reject
        {{- end -}}
      dialer: net
    web:
      - location: /proxy.pac
        index:
          headers: "Content-Type: application/x-ns-proxy-autoconfig"
          body: |
            function FindProxyForURL(url, host) {
              host = host.toLowerCase().replace(/\.$/, "");
              if (dnsDomainIs(host, ".liner")) return "PROXY 127.0.0.1:8087";
              if (/^\d+\.\d+\.\d+\.\d+$/.test(host) &&
                  (isInNet(host, "240.128.0.0", "255.255.0.0") || isInNet(host, "240.1.0.0", "255.255.0.0") ||
                   isInNet(host, "240.2.0.0", "255.255.0.0")))
                return "PROXY 127.0.0.1:8087";
              return "DIRECT";
            }
`
