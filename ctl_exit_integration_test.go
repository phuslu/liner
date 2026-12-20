package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mileusna/useragent"
)

func TestCtlExitLifecycle(t *testing.T) {
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "admin")
	writeNetFile(t, tokenFile, consoleAdminToken)
	t.Setenv("LINER_TOKEN_FILE", tokenFile)
	h := testConsole(t, nil)
	handler := &HTTPServerHandler{
		Hostnames: []string{"127.0.0.1"}, WebHandler: h, GeoResolver: &GeoResolver{},
		UserAgentMap: &CachingMap[string, useragent.UserAgent]{maps: [2]map[string]useragent.UserAgent{{"Go-http-client/1.1": {}}}},
	}
	submitted := make(chan struct{}, 1)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if id, ok := strings.CutPrefix(r.URL.Path, "/console/api/join/"); ok {
			h.limitMu.Lock()
			delete(h.pollID, id)
			h.limitMu.Unlock()
		}
		handler.ServeHTTP(w, r)
		if r.URL.Path == "/console/api/join" {
			submitted <- struct{}{}
		}
	}))
	defer srv.Close()
	t.Setenv("LINER_SERVER", srv.URL)
	ctl := func(args ...string) string {
		t.Helper()
		out := runCtl(srv, 0, args...)
		out.check(t, 0)
		return out.out
	}
	join := func(name, role string, declare, approve []string) string {
		t.Helper()
		args := append([]string{"join", srv.URL, filepath.Join(dir, name+".yaml"), "--role", role, "--name", name}, declare...)
		done := make(chan ctlOutput, 1)
		go func() { done <- runCtl(srv, 10*time.Second, args...) }()
		select {
		case <-submitted:
		case out := <-done:
			t.Fatalf("join exited before submitting: %d", out.exit)
		case <-time.After(5 * time.Second):
			t.Fatal("join did not submit")
		}
		var pending []consolePending
		if json.Unmarshal([]byte(ctl("list", "pending", "-o", "json")), &pending) != nil || len(pending) != 1 || pending[0].Name != name {
			t.Fatal("missing request")
		}
		ctl(append([]string{"approve", pending[0].ID, "--name", name, "--role", role}, approve...)...)
		out := <-done
		out.check(t, 0)
		return out.err
	}
	join("gw", "service", []string{"--route", "10.0.0.0/23", "--exit", "--exit-port", "8123"}, []string{"--route", "10.0.0.0/24"})
	path := filepath.Join(dir, "gw.yaml")
	cfg, err := NewConfig(path)
	if err != nil || len(cfg.Tunnel) != 1 || cfg.Tunnel[0].RemoteListen[0] != "exit.liner:8123" || cfg.Tunnel[0].ProxyPass != "240.0.0.1:8123" || cfg.Dialer["exitlocal"] != "local://?public_only=true" {
		t.Fatal("invalid generated gateway")
	}
	var routes []consoleRoute
	if json.Unmarshal([]byte(ctl("list", "routes", "-o", "json")), &routes) != nil || len(routes) != 1 || routes[0].Online || !routes[0].ExitNode || routes[0].ExitPort != 8123 || strings.Join(routes[0].Routes, ",") != "10.0.0.0/24" {
		t.Fatal("incorrect route list")
	}
	hints := join("client", "access", nil, []string{"--allow", "gw"})
	if !strings.Contains(hints, "10.0.0.*") || strings.Contains(hints, "10.0.1.*") {
		t.Fatal("SSH hints not scoped to approved routes")
	}
	client := filepath.Join(dir, "client.yaml")
	read := func(path string) string { return string(must(os.ReadFile(path))) }
	if !strings.Contains(read(client), "10.0.0.0/24") {
		t.Fatal("approved route missing from access policy")
	}
	ctl("set", "client", "--exit", "gw")
	ctl("join", "--refresh", srv.URL, client)
	if strings.Contains(read(client), "DIRECT") {
		t.Fatal("selected exit did not cover all PAC traffic")
	}
	ctl("set", "gw", "--route", "10.0.0.0/25", "--exit-node=false", "--yes")
	ctl("join", "--refresh", srv.URL, path)
	ctl("join", "--refresh", srv.URL, client)
	if !strings.Contains(read(client), "10.0.0.0/25") || !strings.Contains(read(client), "DIRECT") || !strings.Contains(read(path), "10.0.0.0/25") || strings.Contains(read(path), "exitlocal") {
		t.Fatal("exit withdrawal did not narrow both configurations")
	}
	ctl("set", "gw", "--route=", "--yes")
	ctl("join", "--refresh", srv.URL, path)
	if strings.Contains(read(path), "exit.liner:") || !strings.Contains(read(path), "exit_port=8123") {
		t.Fatal("last route removal lost declaration or left an exit")
	}
}
