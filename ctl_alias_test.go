package main

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mileusna/useragent"
)

func TestCtlAliasLifecycle(t *testing.T) {
	dir := t.TempDir()
	admin := filepath.Join(dir, "admin")
	writeNetFile(t, admin, consoleAdminToken)
	t.Setenv("LINER_TOKEN_FILE", admin)
	srv := httptest.NewTLSServer(&HTTPServerHandler{
		Hostnames: []string{"127.0.0.1"}, WebHandler: testConsole(t, nil), GeoResolver: &GeoResolver{},
		UserAgentMap: &CachingMap[string, useragent.UserAgent]{maps: [2]map[string]useragent.UserAgent{{"Go-http-client/1.1": {}}}},
	})
	defer srv.Close()
	t.Setenv("LINER_SERVER", srv.URL)
	run := func(args ...string) string {
		t.Helper()
		out := runCtl(srv, 5*time.Second, args...)
		if out.exit != 0 {
			t.Fatalf("%s exited %d", args[0], out.exit)
		}
		return out.out + out.err
	}
	const real = "10.0.0.0/24"
	const mapped = real + " via 10.202.1.0/24"
	key, gw := filepath.Join(dir, "gw.key"), filepath.Join(dir, "gw.yaml")
	run("key", "create", "--name", "gw", "--role", "service", "--route", mapped, "--out", key)
	if !strings.Contains(run("list", "keys"), mapped) {
		t.Fatal("missing key alias")
	}
	runCtl(srv, 0, "join", srv.URL, gw, "--role", "service", "--route", mapped, "--key-file", key).check(t, 2)
	run("join", srv.URL, gw, "--role", "service", "--route", real, "--key-file", key)
	run("join", "--refresh", srv.URL, gw)
	if data := string(must(os.ReadFile(gw))); !strings.Contains(data, real) || strings.Contains(data, "10.202.") {
		t.Fatal("gateway must use real network only")
	}
	access, laptop := filepath.Join(dir, "access.key"), filepath.Join(dir, "laptop.yaml")
	run("key", "create", "--name", "laptop", "--role", "access", "--allow", "gw", "--out", access)
	hints := run("join", srv.URL, laptop, "--role", "access", "--key-file", access)
	if !strings.Contains(hints, "10.202.1.*") || strings.Contains(hints, "10.0.0.*") {
		t.Fatal("wrong SSH host pattern")
	}
	if data := string(must(os.ReadFile(laptop))); strings.Count(data, "10.202.1.0") < 2 || strings.Contains(data, "10.0.0.0") {
		t.Fatal("access policy and PAC must use visible prefix only")
	}
	run("join", "--refresh", srv.URL, gw, "--route", "10.0.0.128/25")
	if !strings.Contains(run("list", "routes"), "10.0.0.128/25 via 10.202.1.128/25") {
		t.Fatal("lost alias offset on narrowing")
	}
	run("set", "gw", "--route", "10.0.0.128/25 via 10.203.0.0/25", "--yes")
	run("join", "--refresh", srv.URL, laptop)
	if data := string(must(os.ReadFile(laptop))); !strings.Contains(data, "10.203.0.0") || strings.Contains(data, "10.202.") {
		t.Fatal("stale alias on refresh")
	}
}
